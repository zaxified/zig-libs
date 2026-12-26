// SPDX-License-Identifier: MIT

//! aaa-gate — bearer-token authentication, an audit hook and a
//! denied-request throttle as a `router` middleware: the AAA layer of the
//! Web/API cluster.
//!
//! Provenance: original work of the zig-libs authors (MIT). Behavior
//! modeled (design only) after envoy's ext_authz + oauth2-proxy's bearer
//! handling; bearer semantics per RFC 6750.
//!
//! ## What the gate does
//!
//! - **Authentication.** Requests in the protected scope must present
//!   `Authorization: Bearer <token>` matching one of the configured
//!   tokens. Verification hashes both sides (SHA-256) and compares the
//!   fixed-size digests with `std.crypto.timing_safe.eql`, scanning the
//!   whole token set without early exit — constant-time in the token
//!   content, the candidate length and which slot matched. A miss falls
//!   through to the optional `token_verify` callback (the dynamic-store
//!   escape hatch — an operator token file edited at runtime; use
//!   `secretEqual` inside it, never `std.mem.eql`), the exact mirror of
//!   `api_key_verify`. Missing, malformed or wrong credentials answer
//!   **401** with `WWW-Authenticate: Bearer` and the chain is
//!   short-circuited (`next` never runs). A valid request gets an
//!   `Identity` attached to `ctx.data` and a typed `router.Ctx` slot
//!   (`identityOf` reads the typed one) and flows on.
//! - **Denial response.** The 401 body defaults to `Unauthorized\n` as
//!   `text/plain`; `Options.deny_body` / `deny_content_type` replace both
//!   (a JSON API answers denials in its own error shape without an outer
//!   middleware rewriting the response). Status, challenge header, audit
//!   and throttle are unaffected by the override.
//! - **API-key scheme.** `Options.auth_mode` selects the accepted
//!   scheme(s): `.bearer` (default — the behavior above, unchanged),
//!   `.api_key`, or `.either`. The API key arrives in the `X-Api-Key`
//!   header (configurable via `api_key_header`) or, when
//!   `api_key_query_param` is set, as that query parameter (verbatim, not
//!   percent-decoded — the header wins when both are present). It is
//!   verified against the configured key set (`api_key` ∪
//!   `extra_api_keys`) with the *same* constant-time digest compare as
//!   bearer, or by a caller-supplied `api_key_verify` callback (an escape
//!   hatch for a dynamic store — use `secretEqual` inside it, never
//!   `std.mem.eql`, to avoid a timing leak). A failed API-key attempt is
//!   audited and throttled exactly like a failed bearer attempt (401,
//!   same challenge, same denied-request coalescing). In `.either` mode a
//!   valid bearer **or** a valid API key passes; **bearer takes
//!   precedence** — it is checked first and its `Identity.scheme` wins
//!   when both are valid. The open plane (below) applies per mode: the
//!   plane is open only when *no* credential for the active mode(s) is
//!   configured.
//! - **Scope.** `Options.protect` picks what needs auth: `.all` (the
//!   default — secure by default) or `.mutations` (the read/write
//!   boundary: only POST/PUT/PATCH/DELETE are gated; GET/HEAD/OPTIONS
//!   stay open).
//!   Under `.all`, register `cors` *before* the gate so browser
//!   preflights (which cannot carry Authorization) are intercepted
//!   before they would 401. `Options.exempt` is a per-request predicate
//!   that takes individual routes out of the protected scope whatever
//!   `protect` says (a liveness probe on an otherwise fully gated
//!   service): an exempt request is handled exactly like an out-of-scope
//!   one — no credential check, no identity, no audit.
//! - **Open plane.** An empty credential set fails **closed** (denies
//!   everything) by default — a config mistake never silently exposes a
//!   protected plane. To get the old dev/demo behavior where an
//!   unconfigured gate passes every request with `Identity.scheme ==
//!   .open`, set `Options.allow_when_unconfigured = true` explicitly.
//! - **Audit.** `Options.on_audit` is a hook, not a logger: it fires
//!   synchronously with an `AuditEntry` for every **authenticated
//!   mutation** (after the handler, with the final status and the
//!   `target`/`detail` the handler put on the Identity) and for every
//!   **denial** (401, any method). Reads are not audited. Entry slices
//!   borrow request-scoped memory — copy what you keep.
//! - **Denied-request throttle** (per-key).
//!   Repeated 401s from one client are coalesced to ~1 audit entry per
//!   `throttle_window_ms` (default 5 s), folding the suppressed count
//!   into the next admitted entry (`AuditEntry.suppressed`).
//!   ⚠ **That bounds a flood only as far as the KEY is trustworthy.**
//!   Behind a proxy that rewrites `X-Forwarded-For` the rightmost hop is
//!   genuine and the coalescing holds. On a directly reachable server the
//!   whole header is the client's to write, so an attacker who varies it
//!   per request lands a fresh key every time, misses the map, and reaches
//!   the synchronous `on_audit` hook on every single denial — and the
//!   churn evicts other clients' pending `suppressed` counts. Set
//!   `Options.throttle_key` (or front the server with a proxy) if the
//!   sink must be bounded against that — `KeyFn` is handed a scratch
//!   buffer precisely so the peer-only policy can be written without a
//!   shared buffer, and `formatPeerKey` renders the address for it. SPEC.md states this; the summary
//!   here used to claim the opposite ("an unauthenticated flood cannot
//!   flood the audit sink").
//!   Keys follow the
//!   same client-IP trust rule as `ratelimit`: rightmost element of the
//!   last `X-Forwarded-For` header (the one hop a client cannot forge
//!   when a trusted proxy fronts the server), else `X-Real-IP`, else the
//!   socket peer IP (port excluded, IPv4-mapped IPv6 unified with plain
//!   IPv4), else one shared fallback key. The store is bounded
//!   (`throttle_max_keys`, LRU eviction); its hash is seeded per instance (`Options.io` /
//!   `Options.throttle_seed`) so crafted keys cannot collide on purpose. The clock is injected
//!   (`Options.clock`) so tests are deterministic; only the default
//!   `.monotonic` clock ever touches the OS.
//! - **Rotation.** The token set = `Options.token` ∪
//!   `Options.extra_tokens`, mutable at runtime via `addToken` /
//!   `removeToken` — token-file rotation as an API (add the new token,
//!   migrate clients, remove the old; no file, no restart). A store the
//!   gate cannot mirror (a token file another process rewrites) is
//!   answered by `token_verify` instead, so the secrets never have to be
//!   kept in plaintext just to diff them into the gate.
//!
//! ## Thread-safety
//!
//! Internally synchronized: token set and throttle store sit behind one
//! spinlock (`std.atomic.Mutex` + `spinLoopHint`, the std SmpAllocator
//! pattern — Zig 0.16 std has no io-less blocking mutex); critical
//! sections are a digest scan / hash-map touch, never an allocation
//! larger than one throttle entry. All public calls may race from
//! `http.Server`'s connection threads. Token hashing happens outside the
//! lock. The `Gate` must outlive the `Router` serving requests, at a
//! stable address (the middleware's `state` points at it).

const std = @import("std");
const keyedhash = @import("keyedhash");
const clock_lib = @import("clock");
const testkit = @import("testkit");
const builtin = @import("builtin");
const router = @import("router");
const http = @import("http");
const HeaderValue = http.Server.ResponseWriter.HeaderValue;
const b64ct = @import("b64ct");
const cookies = @import("cookies");
const burn = @import("burn.zig");

pub const meta = .{
    // The module catalog's one-line entry. This IS the source of truth:
    // README.md's table is rendered from it by `zig build gen-catalog`.
    .doc = "Bearer + API-key (header/query/cookie) + HTTP Basic auth (constant-time) + audit hook + denied-request throttle",
    // The catalog's Platform cell. Prose, because it carries nuance the
    // `platform` enum below cannot -- "any (packer: linux)", "amd64 asm +
    // portable fallback". Rendered by `gen-catalog` alongside `doc`.
    .platform_note = "any",
    .targets = .{.linux64},
    .platform = .any,
    .role = .server,
    // Internally synchronized (documented spinlock over token set +
    // throttle store); safe from all connection threads at once.
    .concurrency = .threadsafe,
    .model_after = "envoy ext_authz / oauth2-proxy (bearer behavior only); RFC 6750",
    .deps = .{ "router", "http", "b64ct", "cookies", "clock", "keyedhash" },
};

const Allocator = std.mem.Allocator;
const Sha256 = std.crypto.hash.sha2.Sha256;

// ── clock injection ─────────────────────────────────────────────────────────

/// Monotonic time source, injected so the throttle is deterministic under
/// test. Implementations must be non-decreasing; the absolute origin is
/// irrelevant (only differences are used).
pub const Clock = clock_lib.Clock;

// ── the per-request vocabulary ──────────────────────────────────────────────

/// Which methods require authentication.
pub const Protect = enum {
    /// Every method is gated (the default — secure by default). Put
    /// `cors` before the gate so preflights don't 401.
    all,
    /// Only mutations (POST/PUT/PATCH/DELETE) are gated; GET/HEAD/OPTIONS
    /// stay open (the read/write boundary).
    mutations,
};

/// Which authentication scheme(s) the gate accepts.
pub const AuthMode = enum {
    /// Only `Authorization: Bearer <token>` (the default — unchanged
    /// behavior). API-key options are ignored.
    bearer,
    /// Only the API key (`X-Api-Key` header / query-param fallback).
    /// Bearer options are ignored.
    api_key,
    /// A valid bearer **or** a valid API key passes. Bearer is checked
    /// first and takes precedence — its `Identity.scheme` wins when both
    /// are valid.
    either,
    /// Only `Authorization: Basic <base64(user:password)>` (RFC 7617). The
    /// bearer and API-key options are ignored.
    basic,
    /// A valid bearer, API key **or** Basic credential passes (checked in
    /// that order; the first valid scheme's `Identity.scheme` wins).
    any,
};

/// Where an API key is looked for. `Options.api_key_sources` lists them in
/// order; the first source that carries a non-empty value is THE presented
/// key and decides: a wrong key there is not rescued by a valid one in a later
/// source (echo's `KeyLookup` order).
pub const KeySource = struct {
    kind: Kind,
    /// Header name (case-insensitive), query parameter name or cookie name
    /// (both exact).
    name: []const u8,
    /// `.header` only: a prefix the value must start with (matched
    /// case-insensitively) and which is stripped before verification, e.g.
    /// `"Token "` for `Authorization: Token <key>`. A value without the
    /// prefix is absent. Empty = no prefix.
    prefix: []const u8 = "",

    pub const Kind = enum {
        /// A request header. The first field line of that name is read.
        header,
        /// A query parameter, taken verbatim (not percent-decoded); first
        /// occurrence wins.
        query,
        /// A cookie in the `Cookie` header(s) (all field lines are scanned:
        /// HTTP/2 clients send one per cookie). Surrounding double quotes
        /// are stripped, the value is not percent-decoded.
        cookie,
    };
};

/// One Basic credential for `Options.basic_users` / `Gate.addBasicUser`.
pub const BasicUser = struct {
    /// Must not contain `:` (RFC 7617 §2).
    user: []const u8,
    password: []const u8,
};

/// Default realm of the `Basic` challenge (echo's default).
pub const default_basic_realm = "Restricted";

/// Largest decoded `user:password` the gate looks at; a longer credential is
/// treated as absent (denied).
pub const basic_credentials_max = 512;

/// Default header carrying the API key (`Options.api_key_header`).
pub const default_api_key_header = "X-Api-Key";

/// Default 401 body (`Options.deny_body`).
pub const default_deny_body = "Unauthorized\n";

/// Default 401 body media type (`Options.deny_content_type`).
pub const default_deny_content_type = "text/plain";

/// Caller-supplied API-key verifier — the escape hatch mirroring the
/// bearer set for a dynamic key store. Receives the presented key
/// verbatim; returns whether it is valid. **Must** compare in constant
/// time (see `secretEqual`); never `std.mem.eql` on the secret. Called on
/// the serving thread, after the static key set misses. `ctx` is
/// `Options.api_key_verify_ctx` verbatim.
pub const ApiKeyVerifyFn = *const fn (ctx: ?*anyopaque, presented_key: []const u8) bool;

/// Caller-supplied bearer-token verifier — the exact mirror of
/// `ApiKeyVerifyFn` for a dynamic token store (an operator token file
/// rewritten at runtime, an external secret store). Receives the presented
/// token verbatim; returns whether it is valid. **Must** compare in
/// constant time (see `secretEqual`); never `std.mem.eql` on the secret.
/// Called on the serving thread, after the static token set misses, and
/// outside the gate's lock — so it may take its own locks. `ctx` is
/// `Options.token_verify_ctx` verbatim.
pub const TokenVerifyFn = *const fn (ctx: ?*anyopaque, presented_token: []const u8) bool;

/// Caller-supplied Basic verifier for a dynamic user store. Receives the
/// presented user and password verbatim; **must** compare in constant time
/// (see `secretEqual`), never `std.mem.eql`. Called after the static set
/// misses, outside the gate's lock. `ctx` is `Options.basic_verify_ctx`.
pub const BasicVerifyFn = *const fn (ctx: ?*anyopaque, user: []const u8, password: []const u8) bool;

/// Constant-time equality for secret material (compares fixed-size
/// SHA-256 digests via `std.crypto.timing_safe.eql`, so neither content
/// nor length leaks). Exposed for `api_key_verify` callbacks so a custom
/// key store reuses the module's timing-safe compare instead of the
/// leaky `std.mem.eql`.
pub fn secretEqual(a: []const u8, b: []const u8) bool {
    return std.crypto.timing_safe.eql([Sha256.digest_length]u8, fingerprint(a), fingerprint(b));
}

/// What the gate attaches to `ctx.data` for requests it lets through.
/// Lives on the middleware's stack frame — valid for the duration of the
/// inner chain + handler call only; `ctx.data` is restored afterwards.
pub const Identity = struct {
    /// How the request passed the gate.
    scheme: Scheme,
    /// Handlers may fill these so the audit entry records *what* the
    /// mutation touched, not just the route.
    /// Slices must stay valid until the handler returns (request-scoped
    /// or static memory).
    audit_target: []const u8 = "",
    audit_detail: []const u8 = "",
    /// The user name of a `.basic` identity (fiber's
    /// `basicauth.UsernameFromContext`); "" for every other scheme. Points
    /// into the middleware's frame: valid until the handler returns, like
    /// the identity itself. The password is never kept.
    user: []const u8 = "",

    pub const Scheme = enum {
        /// A configured bearer token, verified in constant time.
        bearer,
        /// A configured API key (from the `X-Api-Key` header or the
        /// optional query-param fallback), verified in constant time.
        api_key,
        /// A configured Basic user:password pair, verified in constant time.
        basic,
        /// No credentials configured and `allow_when_unconfigured` set — the
        /// opt-in open plane (fails closed by default; see that option).
        open,
    };
};

/// The identity the gate attached to this request, or null when no gate
/// ran / the method was out of the protected scope. Only meaningful below
/// a `Gate.middleware()` in the chain. Read from the gate's own typed
/// `router.Ctx` slot, so a pointer another middleware parks in the raw
/// `ctx.data` is never mistaken for an `Identity`.
pub fn identityOf(ctx: *const router.Ctx) ?*Identity {
    return ctx.getTyped(Identity);
}

/// One audited request (the audit-record fields, minus storage
/// concerns — persisting is the hook's job). All slices borrow
/// request-scoped memory: valid for the duration of the hook call only.
pub const AuditEntry = struct {
    method: http.Method,
    /// Request path (no query).
    path: []const u8,
    /// Resource the mutation touched — `Identity.audit_target` as filled
    /// by the handler; "" for denials (no handler ran).
    target: []const u8,
    /// Op-specific extra — `Identity.audit_detail`; "" for denials.
    detail: []const u8,
    /// False exactly for denials (401 short-circuits).
    authed: bool,
    /// Final response status. For an authenticated mutation whose handler
    /// errored before sending, this is the 500 the server will emit.
    status: u16,
    /// Denials only: how many earlier denials from the same client key
    /// were coalesced (not individually reported) since the last admitted
    /// entry — the "+N suppressed" fold, as data. 0 otherwise.
    suppressed: u64,
};

/// The audit hook. Called synchronously on the serving thread (keep it
/// cheap or hand off); it must not touch `ctx`/the response. `ctx` is
/// `Options.on_audit_ctx` verbatim.
pub const AuditFn = *const fn (ctx: ?*anyopaque, entry: AuditEntry) void;

/// Custom throttle-key extraction (overrides the forwarded-IP chain).
/// Must return a key valid for the duration of the call (the store copies
/// what it keeps).
///
/// `buf` is scratch owned by the calling thread, for a key that has to be
/// FORMATTED rather than borrowed from the request. It exists because the
/// obvious safe policy — key by the socket peer and ignore forwarded headers
/// — needs somewhere to render the address, and the alternatives are all
/// wrong: `router.Ctx` carries no allocator or scratch, a buffer owned by the
/// `KeyFn` itself is shared across the server's per-connection threads, and a
/// slice of a stack local does not outlive the callback. Without it this
/// module documented a mitigation no caller could implement race-free
/// (reported by a consumer). Returning a slice that borrows the
/// request (`ctx.req.path`, a header value) is still fine — ignore `buf` then.
///
///     fn peerOnly(_: ?*anyopaque, c: *router.Ctx, buf: *[client_key_len_max]u8) []const u8 {
///         const peer = c.req.peerAddress() orelse return "(no-client-ip)";
///         return formatPeerKey(peer, buf);
///     }
pub const KeyFn = struct {
    ctx: ?*anyopaque = null,
    keyFor: *const fn (?*anyopaque, *router.Ctx, *[client_key_len_max]u8) []const u8,
};

/// Route exemption: a predicate over the request (same shape as `KeyFn`).
/// Returning true takes the request out of the protected scope whatever
/// `Options.protect` says — no credential check, no `Identity`, no audit,
/// exactly as for a method `protect` never covered. Called on the serving
/// thread, before any credential is looked at; `ctx.matchedPattern()` is
/// the bounded-cardinality way to name a route (`ctx.req.path` is the raw
/// one). This is the escape hatch for a service that needs ONE open
/// endpoint — a liveness probe on a store whose reads must stay gated,
/// where `.mutations` would wrongly open every read.
pub const ExemptFn = struct {
    ctx: ?*anyopaque = null,
    isExempt: *const fn (?*anyopaque, *router.Ctx) bool,
};

/// Throttle key when neither a forwarded/real-IP header nor a socket peer
/// address exists — only possible when the codec is driven socket-free
/// (`http.Server.serveStream` without `StreamOptions.peer`).
pub const fallback_key = "(no-client-ip)";

/// Buffer size for peer-IP key formatting (fits a full uncompressed IPv6).
pub const client_key_len_max = 48;

pub const Options = struct {
    /// The primary bearer token. Not retained — only its SHA-256 digest
    /// is stored. Null + empty `extra_tokens` + no `token_verify` ⇒
    /// **open plane** (documented above). Must be non-empty when set.
    token: ?[]const u8 = null,
    /// Additional valid tokens (rotation set). Not retained.
    extra_tokens: []const []const u8 = &.{},
    /// Caller-supplied bearer verifier (dynamic store); tried after the
    /// static token set. See `TokenVerifyFn` — must compare in constant
    /// time. Its presence alone closes the bearer open plane, and that
    /// presence is fixed at `init`: `token_verify`/`token_verify_ctx` are
    /// read only from `Options` — there is no `addToken`-style call to
    /// attach or detach a verifier on a running gate. So *whether the
    /// plane is open at all* is a startup decision, made once when the
    /// gate is built; nothing here changes it later. What *does* stay live
    /// is *which* credentials an already-configured verifier accepts, if
    /// it reads its own backing store dynamically (e.g. re-reading a token
    /// file per call) — that rotates with zero gate-side action, the same
    /// way `addToken`/`removeToken` rotate the static set. The reason a
    /// verifier closes the plane even with an empty static set: its mere
    /// presence is a statement that credentials exist somewhere the gate
    /// cannot enumerate, so "the static set is empty" must not be read as
    /// "nothing is configured" — that misreading is exactly what would
    /// silently reopen the plane out from under a caller who thought a
    /// verifier meant auth was on.
    token_verify: ?TokenVerifyFn = null,
    /// Opaque pointer handed to every `token_verify` call.
    token_verify_ctx: ?*anyopaque = null,
    /// Which methods require auth. Default `.all` (see `Protect`).
    protect: Protect = .all,
    /// Per-request exemption from the protected scope, whatever `protect`
    /// says; null = nothing is exempt. See `ExemptFn`.
    exempt: ?ExemptFn = null,
    /// Optional authentication (fiber's "public route with extras for
    /// signed-in users", echo's `ContinueOnIgnoredError`): a request that
    /// presents **no** credential at all — no `Authorization` header for
    /// a mode that reads it, no API-key value for a mode that reads keys —
    /// runs the handler with no `Identity` (`identityOf` is null) and no
    /// audit entry, as an out-of-scope request does. A request that presents
    /// a credential still has to pass: a wrong, malformed or repeated one
    /// is a 401 as without this option, so a bad password never turns into
    /// an anonymous request and guessing stays audited. Default false.
    credentials_optional: bool = false,
    /// Accepted authentication scheme(s). Default `.bearer` (existing
    /// behavior). See `AuthMode`; the `api_key*` options below apply when
    /// this is `.api_key` or `.either`.
    auth_mode: AuthMode = .bearer,
    /// Whether a *fully unconfigured* scheme (no tokens / no API keys and no
    /// verifier) is an **open plane** that admits every request, or fails
    /// **closed** (denies). Defaults to `false` — a gate built with no
    /// credentials denies everything, so a config mistake never silently
    /// exposes a protected plane. Set `true` to opt into the documented
    /// dev/open-plane behavior. A scheme that *does* have credentials is
    /// unaffected either way.
    allow_when_unconfigured: bool = false,
    /// The primary API key. Not retained — only its SHA-256 digest is
    /// stored. Must be non-empty when set. With an empty key set and no
    /// `api_key_verify`, the API-key scheme is an open plane only when
    /// `allow_when_unconfigured` is set (else it denies).
    api_key: ?[]const u8 = null,
    /// Additional valid API keys (rotation set). Not retained.
    extra_api_keys: []const []const u8 = &.{},
    /// Caller-supplied API-key verifier (dynamic store); tried after the
    /// static key set. See `ApiKeyVerifyFn` — must compare in constant
    /// time. Its presence alone closes the API-key open plane. Same
    /// startup-vs-live split as `token_verify` (see there): whether this
    /// plane is open is decided once at `init`, while which keys an
    /// already-configured verifier accepts can still change live.
    api_key_verify: ?ApiKeyVerifyFn = null,
    /// Opaque pointer handed to every `api_key_verify` call.
    api_key_verify_ctx: ?*anyopaque = null,
    /// Header the API key is read from (case-insensitive). Copied into the
    /// gate. Default `X-Api-Key`.
    api_key_header: []const u8 = default_api_key_header,
    /// When set, the API key may also arrive as this query parameter
    /// (value taken verbatim — not percent-decoded); the header wins when
    /// both are present. Copied into the gate. Null ⇒ header only.
    api_key_query_param: ?[]const u8 = null,
    /// Ordered API-key sources (`KeySource`); when non-empty they REPLACE
    /// `api_key_header` / `api_key_query_param`. Names and prefixes are
    /// copied into the gate. The first source with a non-empty value
    /// is the presented key and is the one verified; later sources are not
    /// consulted.
    api_key_sources: []const KeySource = &.{},
    /// Valid Basic user:password pairs (`.basic` / `.any`). Not retained —
    /// only the SHA-256 of `user:password` is stored. Users must not
    /// contain `:`; passwords must be non-empty.
    basic_users: []const BasicUser = &.{},
    /// Caller-supplied Basic verifier (dynamic user store); tried after the
    /// static set. See `BasicVerifyFn`. Its presence alone closes the Basic
    /// open plane (same rule as the other verifiers).
    basic_verify: ?BasicVerifyFn = null,
    /// Opaque pointer handed to every `basic_verify` call.
    basic_verify_ctx: ?*anyopaque = null,
    /// Optional realm for the challenge: `WWW-Authenticate: Bearer
    /// realm="<realm>"` (and `Basic realm="<realm>"` for the Basic
    /// schemes; there the default realm is `Restricted`). Must be
    /// quoted-string-safe (no `"` or `\`). Null ⇒ plain
    /// `WWW-Authenticate: Bearer`.
    realm: ?[]const u8 = null,
    /// Body of the 401 response. Copied into the gate (so a caller's
    /// buffer need not outlive `init`). Default `Unauthorized\n`; set it
    /// to e.g. `{"error":"unauthorized"}` so a JSON API answers denials in
    /// its own error shape. May be empty (a bodiless 401). The status,
    /// the `WWW-Authenticate` challenge, the audit entry and the
    /// denied-request throttle are unaffected.
    deny_body: []const u8 = default_deny_body,
    /// `Content-Type` of the 401 response. Copied into the gate. Default
    /// `text/plain`; must be non-empty.
    deny_content_type: []const u8 = default_deny_content_type,
    /// Audit hook; null disables auditing (and the throttle with it).
    on_audit: ?AuditFn = null,
    /// Opaque pointer handed to every `on_audit` call.
    on_audit_ctx: ?*anyopaque = null,
    /// Denied-audit coalescing window per client key: within it, repeated
    /// 401s add to the suppressed count instead of reaching the hook.
    /// 0 disables coalescing (every denial is reported).
    throttle_window_ms: u64 = 5 * std.time.ms_per_s,
    /// At most this many distinct client keys tracked by the throttle
    /// (memory bound); beyond it the least-recently-seen key is evicted
    /// (its pending suppressed count is dropped — bounded memory wins).
    /// Must be ≥ 1.
    throttle_max_keys: usize = 1024,
    /// Time source for the throttle — inject a fake for deterministic
    /// tests.
    clock: Clock = .monotonic,
    /// Throttle-key extraction override; null = the forwarded-IP chain
    /// (`ratelimit`'s trust rule, see the module doc).
    throttle_key: ?KeyFn = null,
    /// Entropy source for the throttle map's per-instance hash seed (one
    /// 64-bit `io.random` draw in `init`; no secrecy is needed, the seed
    /// only has to be unpredictable to a peer). Null = a seed mixed from
    /// the instance address (ASLR), a process-wide counter and the clock —
    /// still different per instance, weaker against a peer that can read
    /// addresses. Ignored when `throttle_seed` is set.
    io: ?std.Io = null,
    /// Fixed hash seed for the throttle map (reproducible tests, bench);
    /// null = draw one as described at `io`.
    throttle_seed: ?u64 = null,
};

// ── the gate ────────────────────────────────────────────────────────────────

pub const Gate = struct {
    gpa: Allocator,
    protect: Protect,
    auth_mode: AuthMode = .bearer,
    /// See `Options.allow_when_unconfigured`. When false (default) an empty
    /// credential set fails closed (denies) instead of opening the plane.
    allow_when_unconfigured: bool = false,
    on_audit: ?AuditFn,
    on_audit_ctx: ?*anyopaque,
    window_ns: u64,
    max_keys: usize,
    clock: Clock,
    throttle_key: ?KeyFn,
    /// Precomputed `WWW-Authenticate` value, gpa-owned (stable across the
    /// response lifetime — no per-request formatting on the deny path).
    challenge: []const u8,
    /// Denial body + its media type — gpa-owned copies when the gate was
    /// built by `init`, so the deny path writes stable memory and formats
    /// nothing per request.
    deny_body: []const u8 = default_deny_body,
    deny_content_type: []const u8 = default_deny_content_type,
    /// `challenge` and `deny_content_type` checked once by `init`, lent to
    /// every 401 (`setHeaderBorrowed`); null = not checked (an invalid
    /// value, or a gate not built by `init`) -- then the deny path checks
    /// it per request, and an invalid one fails as `setHeader` would.
    challenge_value: ?HeaderValue = null,
    deny_content_type_value: ?HeaderValue = null,
    /// Route-exemption predicate, or null when nothing is exempt.
    exempt: ?ExemptFn = null,
    /// See `Options.credentials_optional`.
    credentials_optional: bool = false,
    /// Bearer-token verifier callback (dynamic store) + its ctx.
    token_verify: ?TokenVerifyFn = null,
    token_verify_ctx: ?*anyopaque = null,
    /// API-key verifier callback (dynamic store) + its ctx.
    api_key_verify: ?ApiKeyVerifyFn = null,
    api_key_verify_ctx: ?*anyopaque = null,
    /// Resolved ordered API-key sources — gpa-owned deep copy (legacy
    /// header/query options expand into this list).
    key_sources: []KeySource = &.{},
    basic_verify: ?BasicVerifyFn = null,
    basic_verify_ctx: ?*anyopaque = null,
    lock: std.atomic.Mutex = .unlocked,
    /// SHA-256 digests of the valid `user:password` Basic pairs.
    basics: std.ArrayList([Sha256.digest_length]u8) = .empty,
    /// SHA-256 digests of the valid tokens (never the tokens themselves).
    tokens: std.ArrayList([Sha256.digest_length]u8) = .empty,
    /// SHA-256 digests of the valid API keys (never the keys themselves).
    api_keys: std.ArrayList([Sha256.digest_length]u8) = .empty,
    throttle: Throttle = .{},

    /// `init`'s errors: `OutOfMemory`, or `InvalidOptions` for an option that
    /// breaks its documented contract (see `init`).
    pub const InitError = error{ OutOfMemory, InvalidOptions };

    /// `addToken` / `addApiKey` / `addBasicUser`'s errors: `OutOfMemory`, or
    /// `InvalidArgument` for an empty credential or a Basic user with `:`.
    pub const AddError = error{ OutOfMemory, InvalidArgument };

    /// Build a gate. Token/realm slices are consumed (hashed / formatted),
    /// never retained. `error.InvalidOptions` (checked in every build mode,
    /// before anything is allocated) for an option that breaks its documented
    /// contract: `throttle_max_keys` 0; an empty `token`, `extra_tokens` entry,
    /// `api_key`, `extra_api_keys` entry, `api_key_sources` name,
    /// `api_key_header`, `api_key_query_param` (when set) or
    /// `deny_content_type`; a `realm` with `"`, `\` or a control byte; a Basic
    /// user with `:` or an empty password.
    pub fn init(gpa: Allocator, options: Options) InitError!Gate {
        if (!optionsValid(&options)) return error.InvalidOptions;
        var tokens: std.ArrayList([Sha256.digest_length]u8) = .empty;
        errdefer tokens.deinit(gpa);
        if (options.token) |t| try tokens.append(gpa, fingerprint(t));
        for (options.extra_tokens) |t| {
            const fp = fingerprint(t);
            if (!containsFp(tokens.items, fp)) try tokens.append(gpa, fp);
        }
        var api_keys: std.ArrayList([Sha256.digest_length]u8) = .empty;
        errdefer api_keys.deinit(gpa);
        if (options.api_key) |k| try api_keys.append(gpa, fingerprint(k));
        for (options.extra_api_keys) |k| {
            const fp = fingerprint(k);
            if (!containsFp(api_keys.items, fp)) try api_keys.append(gpa, fp);
        }
        var basics: std.ArrayList([Sha256.digest_length]u8) = .empty;
        errdefer basics.deinit(gpa);
        for (options.basic_users) |u| {
            const fp = basicFingerprint(u.user, u.password);
            if (!containsFp(basics.items, fp)) try basics.append(gpa, fp);
        }
        const challenge = try buildChallenge(gpa, options.auth_mode, options.realm);
        errdefer gpa.free(challenge);
        const key_sources = try buildSources(gpa, &options);
        errdefer freeSources(gpa, key_sources);
        const deny_body = try gpa.dupe(u8, options.deny_body);
        errdefer gpa.free(deny_body);
        const deny_content_type = try gpa.dupe(u8, options.deny_content_type);
        return .{
            .gpa = gpa,
            .protect = options.protect,
            .exempt = options.exempt,
            .credentials_optional = options.credentials_optional,
            .auth_mode = options.auth_mode,
            .allow_when_unconfigured = options.allow_when_unconfigured,
            .on_audit = options.on_audit,
            .on_audit_ctx = options.on_audit_ctx,
            .window_ns = options.throttle_window_ms *| std.time.ns_per_ms,
            .max_keys = options.throttle_max_keys,
            .clock = options.clock,
            .throttle_key = options.throttle_key,
            .challenge = challenge,
            .deny_body = deny_body,
            .deny_content_type = deny_content_type,
            .challenge_value = HeaderValue.init(challenge) catch null,
            .deny_content_type_value = HeaderValue.init(deny_content_type) catch null,
            .token_verify = options.token_verify,
            .token_verify_ctx = options.token_verify_ctx,
            .api_key_verify = options.api_key_verify,
            .api_key_verify_ctx = options.api_key_verify_ctx,
            .key_sources = key_sources,
            .basic_verify = options.basic_verify,
            .basic_verify_ctx = options.basic_verify_ctx,
            .basics = basics,
            .tokens = tokens,
            .api_keys = api_keys,
            .throttle = .{ .key = if (options.throttle_seed) |s| seedKey(s) else drawKey(options.io) },
        };
    }

    /// The throttle map's hash key: keys are peer-influenced, so the hash must
    /// be one a peer cannot compute. With an `io` a random key, without one
    /// `keyedhash.Key.local` (read its limits there).
    fn drawKey(io: ?std.Io) keyedhash.Key {
        if (io) |i| return .random(i);
        return .local();
    }

    /// The key `Options.throttle_seed` pins: the same for the same seed.
    fn seedKey(s: u64) keyedhash.Key {
        var k: keyedhash.Key = .{ .bytes = @splat(0) };
        std.mem.writeInt(u64, k.bytes[0..8], s, .little);
        return k;
    }

    pub fn deinit(g: *Gate) void {
        g.gpa.free(g.challenge);
        g.gpa.free(g.deny_body);
        g.gpa.free(g.deny_content_type);
        freeSources(g.gpa, g.key_sources);
        g.basics.deinit(g.gpa);
        g.tokens.deinit(g.gpa);
        g.api_keys.deinit(g.gpa);
        g.throttle.deinit(g.gpa);
        g.* = undefined;
    }

    /// A `router.Middleware` enforcing this gate (`state` = the Gate —
    /// per-instance state, no globals). Register it once, before routes;
    /// the Gate must outlive the Router, at a stable address.
    pub fn middleware(g: *Gate) router.Middleware {
        return .{ .state = g, .run = middlewareRun };
    }

    pub const Verdict = enum {
        /// A configured bearer token matched (constant-time).
        ok_bearer,
        /// A configured API key matched (constant-time).
        ok_api_key,
        /// A configured Basic user:password pair matched (constant-time).
        ok_basic,
        /// No credentials configured for the checked scheme — open plane.
        ok_open,
        denied,
    };

    /// The pure auth decision for a presented bearer token (null = none
    /// presented). Thread-safe; hashing happens outside the lock, the
    /// digest scan visits every configured token without early exit. On a
    /// miss the `token_verify` callback (if any) is consulted outside the
    /// lock. With no token set and no callback, returns `.ok_open` only
    /// when `allow_when_unconfigured` is set, else `.denied` (fail closed).
    pub fn verify(g: *Gate, presented: ?[]const u8) Verdict {
        const has_verify = g.token_verify != null;
        const fp: ?[Sha256.digest_length]u8 = if (presented) |p| fingerprint(p) else null;
        // Nothing presented: only an empty set with no verifier and
        // `allow_when_unconfigured` admits it (`.ok_open`); everything else
        // is `.denied` whatever the set holds -- decided without the lock
        // (both inputs are fixed at `init`).
        if (presented == null and (has_verify or !g.allow_when_unconfigured)) return .denied;
        {
            lockSpin(&g.lock);
            defer g.lock.unlock();
            if (g.tokens.items.len == 0 and !has_verify)
                return if (g.allow_when_unconfigured) .ok_open else .denied;
            if (fp) |got| {
                if (containsFp(g.tokens.items, got)) return .ok_bearer;
            }
        }
        // Static set missed; consult the dynamic verifier (caller code —
        // kept outside the lock). Its own compare must be constant-time.
        if (has_verify) {
            if (presented) |p| {
                if (g.token_verify.?(g.token_verify_ctx, p)) return .ok_bearer;
            }
        }
        return .denied;
    }

    /// The pure auth decision for a presented API key (null = none
    /// presented). Reuses the *same* constant-time digest compare as
    /// `verify` — never `std.mem.eql` on the secret. The static key set is
    /// scanned in full (no early exit); on a miss the `api_key_verify`
    /// callback (if any) is consulted outside the lock. With no key set and
    /// no callback, returns `.ok_open` only when `allow_when_unconfigured` is
    /// set, else `.denied` (fail closed).
    pub fn verifyApiKey(g: *Gate, presented: ?[]const u8) Verdict {
        const has_verify = g.api_key_verify != null;
        const fp: ?[Sha256.digest_length]u8 = if (presented) |p| fingerprint(p) else null;
        // Nothing presented: only an empty set with no verifier and
        // `allow_when_unconfigured` admits it (`.ok_open`); everything else
        // is `.denied` whatever the set holds -- decided without the lock
        // (both inputs are fixed at `init`).
        if (presented == null and (has_verify or !g.allow_when_unconfigured)) return .denied;
        {
            lockSpin(&g.lock);
            defer g.lock.unlock();
            if (g.api_keys.items.len == 0 and !has_verify)
                return if (g.allow_when_unconfigured) .ok_open else .denied;
            if (fp) |got| {
                if (containsFp(g.api_keys.items, got)) return .ok_api_key;
            }
        }
        // Static set missed; consult the dynamic verifier (caller code —
        // kept outside the lock). Its own compare must be constant-time.
        if (has_verify) {
            if (presented) |p| {
                if (g.api_key_verify.?(g.api_key_verify_ctx, p)) return .ok_api_key;
            }
        }
        return .denied;
    }

    /// The pure auth decision for presented Basic credentials (null = none
    /// presented). The static set stores SHA-256(`user:password`) and is
    /// scanned in full without early exit, so neither the user's existence,
    /// the password's content nor any length leaks through timing. On a miss
    /// the `basic_verify` callback is consulted outside the lock. With no
    /// pairs and no callback: `.ok_open` only under
    /// `allow_when_unconfigured`, else `.denied`.
    pub fn verifyBasic(g: *Gate, presented: ?BasicCredentials) Verdict {
        const has_verify = g.basic_verify != null;
        const fp: ?[Sha256.digest_length]u8 = if (presented) |c| basicFingerprint(c.user, c.password) else null;
        // Nothing presented: only an empty set with no verifier and
        // `allow_when_unconfigured` admits it (`.ok_open`); everything else
        // is `.denied` whatever the set holds -- decided without the lock
        // (both inputs are fixed at `init`).
        if (presented == null and (has_verify or !g.allow_when_unconfigured)) return .denied;
        {
            lockSpin(&g.lock);
            defer g.lock.unlock();
            if (g.basics.items.len == 0 and !has_verify)
                return if (g.allow_when_unconfigured) .ok_open else .denied;
            if (fp) |got| {
                if (containsFp(g.basics.items, got)) return .ok_basic;
            }
        }
        if (has_verify) {
            if (presented) |c| {
                if (g.basic_verify.?(g.basic_verify_ctx, c.user, c.password)) return .ok_basic;
            }
        }
        return .denied;
    }

    /// Add a Basic user (rotation, mirrors `addToken`). Idempotent; hashed,
    /// not retained. `error.InvalidArgument` when `user` contains `:` or
    /// `password` is empty (nothing is stored).
    pub fn addBasicUser(g: *Gate, user: []const u8, password: []const u8) AddError!void {
        return burn.run(burn.hash_burn, AddError!void, addBasicUserBody, .{ g, user, password });
    }

    fn addBasicUserBody(g: *Gate, user: []const u8, password: []const u8) AddError!void {
        if (!basicUserValid(user, password)) return error.InvalidArgument;
        const fp = basicFingerprint(user, password);
        lockSpin(&g.lock);
        defer g.lock.unlock();
        if (containsFp(g.basics.items, fp)) return;
        try g.basics.append(g.gpa, fp);
    }

    /// Remove a Basic user:password pair (no-op when absent).
    pub fn removeBasicUser(g: *Gate, user: []const u8, password: []const u8) void {
        burn.run(burn.hash_burn, void, removeBasicUserBody, .{ g, user, password });
    }

    fn removeBasicUserBody(g: *Gate, user: []const u8, password: []const u8) void {
        const fp = basicFingerprint(user, password);
        lockSpin(&g.lock);
        defer g.lock.unlock();
        var i: usize = 0;
        while (i < g.basics.items.len) {
            if (std.crypto.timing_safe.eql([Sha256.digest_length]u8, g.basics.items[i], fp)) {
                _ = g.basics.swapRemove(i);
            } else i += 1;
        }
    }

    /// Number of currently valid Basic pairs (diagnostics / tests).
    pub fn basicCount(g: *Gate) usize {
        lockSpin(&g.lock);
        defer g.lock.unlock();
        return g.basics.items.len;
    }

    /// Add an API key to the valid set (rotation, mirrors `addToken`).
    /// Idempotent; `key` is hashed, not retained; an empty key is
    /// `error.InvalidArgument` (nothing is stored).
    pub fn addApiKey(g: *Gate, key: []const u8) AddError!void {
        return burn.run(burn.hash_burn, AddError!void, addApiKeyBody, .{ g, key });
    }

    fn addApiKeyBody(g: *Gate, key: []const u8) AddError!void {
        if (key.len == 0) return error.InvalidArgument;
        const fp = fingerprint(key);
        lockSpin(&g.lock);
        defer g.lock.unlock();
        if (containsFp(g.api_keys.items, fp)) return;
        try g.api_keys.append(g.gpa, fp);
    }

    /// Remove an API key from the valid set (mirrors `removeToken`; no-op
    /// when absent).
    pub fn removeApiKey(g: *Gate, key: []const u8) void {
        burn.run(burn.hash_burn, void, removeApiKeyBody, .{ g, key });
    }

    fn removeApiKeyBody(g: *Gate, key: []const u8) void {
        const fp = fingerprint(key);
        lockSpin(&g.lock);
        defer g.lock.unlock();
        var i: usize = 0;
        while (i < g.api_keys.items.len) {
            if (std.crypto.timing_safe.eql([Sha256.digest_length]u8, g.api_keys.items[i], fp)) {
                _ = g.api_keys.swapRemove(i);
            } else i += 1;
        }
    }

    /// Number of currently valid API keys (diagnostics / tests).
    pub fn apiKeyCount(g: *Gate) usize {
        lockSpin(&g.lock);
        defer g.lock.unlock();
        return g.api_keys.items.len;
    }

    /// Add a token to the valid set (rotation step 1: add the new token,
    /// migrate clients, then `removeToken` the old). Idempotent — adding
    /// a token that is already valid is a no-op. `token` is hashed, not
    /// retained; an empty token is `error.InvalidArgument` (nothing is stored).
    pub fn addToken(g: *Gate, token: []const u8) AddError!void {
        return burn.run(burn.hash_burn, AddError!void, addTokenBody, .{ g, token });
    }

    fn addTokenBody(g: *Gate, token: []const u8) AddError!void {
        if (token.len == 0) return error.InvalidArgument;
        const fp = fingerprint(token);
        lockSpin(&g.lock);
        defer g.lock.unlock();
        if (containsFp(g.tokens.items, fp)) return;
        try g.tokens.append(g.gpa, fp);
    }

    /// Remove a token from the valid set (no-op when absent). Removing
    /// the last token leaves the static set empty: the gate then denies
    /// everything (fail closed) unless `allow_when_unconfigured` is set, in
    /// which case it becomes the open plane — see the open-plane note. A
    /// `token_verify` callback keeps the plane closed either way.
    pub fn removeToken(g: *Gate, token: []const u8) void {
        burn.run(burn.hash_burn, void, removeTokenBody, .{ g, token });
    }

    fn removeTokenBody(g: *Gate, token: []const u8) void {
        const fp = fingerprint(token);
        lockSpin(&g.lock);
        defer g.lock.unlock();
        var i: usize = 0;
        while (i < g.tokens.items.len) {
            if (std.crypto.timing_safe.eql([Sha256.digest_length]u8, g.tokens.items[i], fp)) {
                _ = g.tokens.swapRemove(i);
            } else i += 1;
        }
    }

    /// Number of currently valid tokens (diagnostics / tests).
    pub fn tokenCount(g: *Gate) usize {
        lockSpin(&g.lock);
        defer g.lock.unlock();
        return g.tokens.items.len;
    }

    /// Distinct client keys currently tracked by the denied-request
    /// throttle (diagnostics / tests).
    pub fn throttleKeyCount(g: *Gate) usize {
        lockSpin(&g.lock);
        defer g.lock.unlock();
        return g.throttle.map.count();
    }

    // ── internals ───────────────────────────────────────────────────────

    /// Denied-audit admission for `key` at the injected clock's now:
    /// null = coalesced (within the window — the hook stays quiet), else
    /// the number of previously suppressed denials to fold into the entry
    /// written now (the per-key denied-request decision).
    /// OOM tracking a new key fails open (the entry is admitted,
    /// untracked — an allocator hiccup must not silence the audit trail).
    fn deniedDecision(g: *Gate, key: []const u8) ?u64 {
        const now = g.clock.now();
        lockSpin(&g.lock);
        defer g.lock.unlock();
        return g.throttle.decide(g.gpa, key, now, g.window_ns, g.max_keys);
    }

    fn emit(g: *Gate, entry: AuditEntry) void {
        g.on_audit.?(g.on_audit_ctx, entry);
    }
};

/// SHA-256 fingerprint of a token. Verifying via fixed-size digests and
/// `std.crypto.timing_safe.eql` keeps the compare constant-time in both
/// branches and never leaks the candidate's length or content.
fn fingerprint(token: []const u8) [Sha256.digest_length]u8 {
    var out: [Sha256.digest_length]u8 = undefined;
    Sha256.hash(token, &out, .{});
    return out;
}

/// SHA-256 of `user ":" password` — a user holds no `:` (RFC 7617), so the
/// pair is unambiguous. The digest hides user existence and both lengths.
fn basicFingerprint(user: []const u8, password: []const u8) [Sha256.digest_length]u8 {
    var h = Sha256.init(.{});
    h.update(user);
    h.update(":");
    h.update(password);
    var out: [Sha256.digest_length]u8 = undefined;
    h.final(&out);
    return out;
}

fn buildChallenge(gpa: Allocator, mode: AuthMode, realm: ?[]const u8) Allocator.Error![]u8 {
    const basic_realm = realm orelse default_basic_realm;
    return switch (mode) {
        .bearer, .api_key, .either => if (realm) |r|
            gpa.print("Bearer realm=\"{s}\"", .{r})
        else
            gpa.dupe(u8, "Bearer"),
        .basic => gpa.print("Basic realm=\"{s}\"", .{basic_realm}),
        .any => if (realm) |r|
            gpa.print("Bearer realm=\"{s}\", Basic realm=\"{s}\"", .{ r, r })
        else
            gpa.print("Bearer, Basic realm=\"{s}\"", .{basic_realm}),
    };
}

fn freeSources(gpa: Allocator, srcs: []KeySource) void {
    for (srcs) |s| {
        gpa.free(s.name);
        gpa.free(s.prefix);
    }
    gpa.free(srcs);
}

/// The gate-owned source list: `api_key_sources` when given, else the legacy
/// header (+ optional query) pair.
fn buildSources(gpa: Allocator, options: *const Options) Allocator.Error![]KeySource {
    const legacy: [2]KeySource = .{
        .{ .kind = .header, .name = options.api_key_header },
        .{ .kind = .query, .name = options.api_key_query_param orelse "" },
    };
    const given: []const KeySource = if (options.api_key_sources.len != 0)
        options.api_key_sources
    else
        legacy[0..@as(usize, if (options.api_key_query_param != null) 2 else 1)];
    const out = try gpa.alloc(KeySource, given.len);
    var done: usize = 0;
    errdefer {
        for (out[0..done]) |s| {
            gpa.free(s.name);
            gpa.free(s.prefix);
        }
        gpa.free(out);
    }
    for (given) |s| {
        const name = try gpa.dupe(u8, s.name);
        errdefer gpa.free(name);
        const prefix = try gpa.dupe(u8, s.prefix);
        out[done] = .{ .kind = s.kind, .name = name, .prefix = prefix };
        done += 1;
    }
    return out;
}

fn containsFp(list: []const [Sha256.digest_length]u8, fp: [Sha256.digest_length]u8) bool {
    var found = false;
    for (list) |t| found = std.crypto.timing_safe.eql([Sha256.digest_length]u8, t, fp) or found;
    return found;
}

/// The `Options` contract `Gate.init` checks (every build mode, before any
/// allocation). The conditions look at lengths, the realm and the non-secret
/// user name only, and a failing check never reaches the hash or the store.
fn optionsValid(o: *const Options) bool {
    if (o.throttle_max_keys < 1) return false;
    if (o.token) |t| if (t.len == 0) return false;
    for (o.extra_tokens) |t| if (t.len == 0) return false;
    if (o.api_key) |k| if (k.len == 0) return false;
    for (o.extra_api_keys) |k| if (k.len == 0) return false;
    // A `:` in the user would let a stored pair match a different
    // (user, password) split.
    for (o.basic_users) |u| if (!basicUserValid(u.user, u.password)) return false;
    if (o.realm) |r| {
        // Rendered inside a quoted-string of the challenge: a `"` or `\` would
        // end or escape it, a CR/LF/NUL/control byte would make every 401 an
        // error (`HeaderValue.init` fails per request on the deny path).
        if (std.mem.findAny(u8, r, "\"\\") != null) return false;
        _ = HeaderValue.init(r) catch return false;
    }
    for (o.api_key_sources) |src| if (src.name.len == 0) return false;
    if (o.api_key_header.len == 0) return false;
    if (o.api_key_query_param) |q| if (q.len == 0) return false;
    if (o.deny_content_type.len == 0) return false;
    return true;
}

/// A Basic pair the static set can store unambiguously (RFC 7617 §2).
fn basicUserValid(user: []const u8, password: []const u8) bool {
    return std.mem.findScalar(u8, user, ':') == null and password.len != 0;
}

fn lockSpin(m: *std.atomic.Mutex) void {
    while (!m.tryLock()) std.atomic.spinLoopHint();
}

// ── the denied-request throttle store ───────────────────────────────────────

/// Per-key coalescing state (keyed + bounded).
/// Guarded by the Gate's lock — no locking of its own.
const Throttle = struct {
    /// Keyed by `Entry.key` (gpa-owned copies), hashed under `key`.
    /// An array hash map: keys are evicted for as long as the gate runs, and
    /// `swapRemove` leaves no tombstone (`std.HashMap`'s fill the table until
    /// every new key walks all of it under the gate's lock).
    map: std.ArrayHashMapUnmanaged([]const u8, *Entry, keyedhash.StringArrayContext, true) = .empty,
    /// Per-instance hash key (see `Gate.drawKey`); zero only in direct tests.
    key: keyedhash.Key = .{ .bytes = @splat(0) },
    /// Front = most recently seen; evictions pop the back.
    lru: std.DoublyLinkedList = .{},

    fn ctx(t: *const Throttle) keyedhash.StringArrayContext {
        return .{ .key = t.key };
    }

    const Entry = struct {
        node: std.DoublyLinkedList.Node = .{},
        key: []u8,
        /// Instant of the last admitted (hook-reaching) denial.
        last_ns: u64,
        /// Denials coalesced since then.
        suppressed: u64,
    };

    fn deinit(t: *Throttle, gpa: Allocator) void {
        for (t.map.values()) |e| {
            gpa.free(e.key);
            gpa.destroy(e);
        }
        t.map.deinit(gpa);
        t.* = undefined;
    }

    /// See `Gate.deniedDecision`. `now_ns` non-decreasing (a backwards
    /// step counts as no time passing — suppresses, never underflows).
    fn decide(t: *Throttle, gpa: Allocator, key: []const u8, now_ns: u64, window_ns: u64, max_keys: usize) ?u64 {
        if (t.map.getContext(key, t.ctx())) |e| {
            t.lru.remove(&e.node);
            t.lru.prepend(&e.node);
            if (window_ns != 0 and now_ns -| e.last_ns < window_ns) {
                e.suppressed += 1;
                return null;
            }
            const folded = e.suppressed;
            e.suppressed = 0;
            e.last_ns = now_ns;
            return folded;
        }

        // New key. First sweep entries that are past the window with
        // nothing pending (lossless memory release), then enforce the cap
        // (evicting the LRU tail may drop its pending count — documented).
        while (t.lru.last) |tail| {
            // `Entry.last_ns`/`suppressed` (u64) give `Entry` a stricter
            // alignment than `std.DoublyLinkedList.Node`'s own fields alone
            // would require on a 32-bit target, so `@fieldParentPtr` cannot
            // prove the recovered `*Entry` meets it from `tail`'s declared
            // type alone. `@alignCast` is safe here (not a truncation/cast
            // risk like the usize-narrowing sites) because every `Entry` in
            // this map is allocated via `gpa.create(Entry)`, which always
            // returns `Entry`-aligned storage with `node` at offset 0 — this
            // is the same `@alignCast(@fieldParentPtr(...))` idiom already
            // used throughout http/ipcbus/zipstream for identical intrusive
            // lists.
            const e: *Entry = @alignCast(@fieldParentPtr("node", tail));
            if (e.suppressed != 0 or now_ns -| e.last_ns < window_ns) break;
            t.removeEntry(gpa, e);
        }
        // The tail is unwrapped, not asserted. `Options.throttle_max_keys`
        // documents "must be ≥ 1" and `init` checks it with
        // `std.debug.assert` — which ReleaseFast compiles out, along with
        // the `.?` unwrap's own null check. A `throttle_max_keys` of 0 then
        // made `0 >= 0` true against an empty store, and the unwrap of a
        // null tail fed `@fieldParentPtr` a garbage pointer that
        // `removeEntry` proceeded to `map.remove` and `gpa.destroy`: heap
        // corruption in the release build from a config the safe build
        // rejects loudly. A guard that only exists under `runtime_safety`
        // is not a guard, so the cap enforcement now simply does nothing
        // when there is no tail to evict.
        if (t.map.count() >= max_keys) {
            if (t.lru.last) |tail|
                t.removeEntry(gpa, @alignCast(@fieldParentPtr("node", tail)));
        }

        t.insert(gpa, key, now_ns) catch {}; // OOM → fail open (documented)
        return 0;
    }

    fn insert(t: *Throttle, gpa: Allocator, key: []const u8, now_ns: u64) Allocator.Error!void {
        const e = try gpa.create(Entry);
        errdefer gpa.destroy(e);
        e.* = .{ .key = try gpa.dupe(u8, key), .last_ns = now_ns, .suppressed = 0 };
        errdefer gpa.free(e.key);
        try t.map.putContext(gpa, e.key, e, t.ctx());
        t.lru.prepend(&e.node);
    }

    fn removeEntry(t: *Throttle, gpa: Allocator, e: *Entry) void {
        const removed = t.map.swapRemoveContext(e.key, t.ctx());
        std.debug.assert(removed);
        t.lru.remove(&e.node);
        gpa.free(e.key);
        gpa.destroy(e);
    }
};

// ── request parsing helpers ─────────────────────────────────────────────────

/// A mutating method (the write half of the read/write boundary).
fn isMutating(m: http.Method) bool {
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

/// The bearer token of the request, or null when the Authorization header
/// is absent — the request-typed wrapper over `bearerTokenOf`.
fn bearerToken(req: *const http.Server.Request) ?[]const u8 {
    return bearerTokenOf(req.header("authorization") orelse return null);
}

/// Whether a credential field the gate reads appears on more than one line.
/// `Authorization` (and an API-key header) is a singleton field (RFC 9110
/// §5.3): two lines are a malformed request, and a proxy in front may read
/// the other one than we do -- so such a request is DENIED, whatever either
/// line holds (fiber v3 refuses it too). Only a present
/// field is looked at twice: the second lookup scans the block after the
/// first line, so a request without the field pays nothing.
fn repeatedField(req: *const http.Server.Request, name: []const u8) bool {
    const first = req.header(name) orelse return false;
    const block = req.head.header_block;
    const start = @intFromPtr(block.ptr);
    const at = @intFromPtr(first.ptr) + first.len;
    if (at < start or at > start + block.len) return false; // not a slice of the block
    return http.h1.blockHeader(block[at - start ..], name) != null;
}

/// `repeatedField` over every credential field `g`'s mode reads.
fn repeatedCredential(g: *const Gate, req: *const http.Server.Request) bool {
    const reads_authorization = switch (g.auth_mode) {
        .bearer, .basic, .any, .either => true,
        .api_key => false,
    };
    if (reads_authorization and repeatedField(req, "authorization")) return true;
    const reads_keys = switch (g.auth_mode) {
        .api_key, .any, .either => true,
        .bearer, .basic => false,
    };
    if (reads_keys) for (g.key_sources) |src| {
        if (src.kind == .header and repeatedField(req, src.name)) return true;
    };
    return false;
}

/// The bearer token in a raw `Authorization` header value, or null when it
/// uses another scheme or is malformed (never panics — any byte sequence
/// maps to a token or to null). Pure and string-level on purpose: the
/// extraction half of the middleware, public for a server with its own
/// request type (the decision half is `verify`). Scheme match is
/// case-insensitive per RFC 9110; surrounding whitespace is tolerated.
pub fn bearerTokenOf(authorization: []const u8) ?[]const u8 {
    const value = std.mem.trim(u8, authorization, " \t");
    if (value.len < "Bearer ".len) return null;
    if (!std.ascii.eqlIgnoreCase(value[0..6], "Bearer")) return null;
    if (value[6] != ' ') return null;
    const tok = std.mem.trim(u8, value[7..], " \t");
    if (tok.len == 0) return null;
    return tok;
}

/// The API key presented on the request: the first of the gate's ordered
/// sources (`Options.api_key_sources`; by default the `api_key_header` and,
/// when configured, the `api_key_query_param`) that carries a non-empty
/// value after trimming SP/TAB, else null. **The first present source
/// decides** -- a wrong key there is not rescued by a valid one in a later
/// source (header wins over query, as before). An empty value (or a header
/// lacking its `prefix`) counts as absent and falls through. Query values
/// are taken verbatim (no percent-decoding), so prefer the header for keys
/// with reserved characters.
fn apiKeyPresented(g: *const Gate, req: *const http.Server.Request) ?[]const u8 {
    for (g.key_sources) |src| {
        const raw: ?[]const u8 = switch (src.kind) {
            .header => headerKey(req.header(src.name), src.prefix),
            .query => queryValue(req.query, src.name),
            .cookie => blk: {
                var lines = req.headerAll("cookie");
                while (lines.next()) |line| {
                    if (cookieValue(line, src.name)) |v| break :blk v;
                }
                break :blk null;
            },
        };
        const k = std.mem.trim(u8, raw orelse continue, " \t");
        if (k.len != 0) return k;
    }
    return null;
}

/// A header value with the source's `prefix` (case-insensitive) stripped;
/// null when the header is absent or lacks the prefix.
fn headerKey(value: ?[]const u8, prefix: []const u8) ?[]const u8 {
    const v = std.mem.trim(u8, value orelse return null, " \t");
    if (prefix.len == 0) return v;
    if (v.len < prefix.len or !std.ascii.eqlIgnoreCase(v[0..prefix.len], prefix)) return null;
    return v[prefix.len..];
}

/// Value of the first cookie named `name` in one `Cookie` field value
/// (`a=1; b=2`), or null: `cookies.find`.
/// The name compare is exact (case-sensitive, RFC 6265 section 5.4);
/// surrounding SP/TAB is trimmed and one pair of surrounding double quotes
/// stripped; a `;` inside quotes does not end the value; the value is not
/// percent-decoded; a pair with no `=` is a cookie with an empty value
/// (which the key sources treat as absent). Pure and total. Public for
/// callers with their own request type.
pub const cookieValue = cookies.find;

pub const BasicCredentials = http.BasicCredentials;

/// Basic credentials in a raw `Authorization` value (RFC 7617), or null when
/// it uses another scheme or is malformed: scheme case-insensitive, one
/// space, standard padded base64 (decoded by `b64ct`, constant-time in the
/// content), split at the first `:`. `out` receives the decoded
/// `user:password` (the returned slices point into it; wipe it after use);
/// a credential decoding to more than `out.len` bytes is null. Outer SP/TAB
/// is tolerated as for `bearerTokenOf`. Never panics.
pub fn basicCredentialsOf(authorization: []const u8, out: []u8) ?BasicCredentials {
    const value = std.mem.trim(u8, authorization, " \t");
    if (value.len < "Basic ".len) return null;
    if (!std.ascii.eqlIgnoreCase(value[0..5], "Basic")) return null;
    if (value[5] != ' ') return null;
    const enc = std.mem.trim(u8, value[6..], " \t");
    if (enc.len == 0) return null;
    const dec = b64ct.standard.decode(out, enc) catch return null;
    const colon = std.mem.findScalar(u8, dec, ':') orelse {
        std.crypto.secureZero(u8, dec);
        return null;
    };
    return .{ .user = dec[0..colon], .password = dec[colon + 1 ..] };
}

/// First value of query parameter `name` in a raw query string
/// (`key=val&key2=val2`), or null. The name compare is a plain byte
/// compare (the parameter name is not a secret); the value is returned
/// **verbatim — no percent-decoding** (prefer the header for keys with
/// reserved characters). Public as the string-level piece of API-key
/// extraction for callers with their own request type; pair it with
/// `verifyApiKey`.
pub fn queryValue(query: []const u8, name: []const u8) ?[]const u8 {
    var it = std.mem.splitScalar(u8, query, '&');
    while (it.next()) |pair| {
        const eq = std.mem.findScalar(u8, pair, '=') orelse continue;
        if (std.mem.eql(u8, pair[0..eq], name)) return pair[eq + 1 ..];
    }
    return null;
}

/// The throttle's client key — the request-typed wrapper over
/// `clientKeyFrom`: finds the **last** `X-Forwarded-For` header and the
/// `X-Real-IP` value, then applies the shared trust rule.
fn clientKey(req: *const http.Server.Request, buf: *[client_key_len_max]u8) []const u8 {
    var xff: ?[]const u8 = null;
    var it = req.iterateHeaders();
    while (it.next()) |h| {
        if (std.ascii.eqlIgnoreCase(h.name, "x-forwarded-for")) xff = h.value;
    }
    return clientKeyFrom(xff, req.header("x-real-ip"), req.peerAddress(), buf);
}

/// The client key per the trust rule shared with `ratelimit` (see the
/// module doc), over raw values: the rightmost element of `last_xff` (pass
/// the value of the **last** `X-Forwarded-For` header — picking it is the
/// caller's, it is the request-type-dependent half), else `x_real_ip`, else
/// the socket peer IP (formatted into `buf`, port excluded; IPv4-mapped
/// IPv6 unified with plain IPv4), else `fallback_key`. Header-derived keys
/// are clamped to `client_key_len_max`. Public for callers with their own
/// request type; never panics on any byte sequence.
pub fn clientKeyFrom(last_xff: ?[]const u8, x_real_ip: ?[]const u8, peer: ?std.Io.net.IpAddress, buf: *[client_key_len_max]u8) []const u8 {
    if (last_xff) |v| {
        const start = if (std.mem.findScalarLast(u8, v, ',')) |i| i + 1 else 0;
        const ip = std.mem.trim(u8, v[start..], " \t");
        if (ip.len != 0) return clampKey(ip, buf);
    }
    if (x_real_ip) |v| {
        const ip = std.mem.trim(u8, v, " \t");
        if (ip.len != 0) return clampKey(ip, buf);
    }
    if (peer) |p| return formatPeerIp(p, buf);
    return fallback_key;
}

/// Clamp an attacker-controlled, header-derived key candidate to
/// `client_key_len_max` bytes (copied into `buf`) so a forged
/// `X-Forwarded-For`/`X-Real-IP` value of unbounded length can't blow up the
/// bounded throttle store's per-entry key cost or evade coalescing by varying
/// only past the cap — same bound the peer-IP path already gets from
/// `formatPeerIp`/`formatV4`.
fn clampKey(v: []const u8, buf: *[client_key_len_max]u8) []const u8 {
    const n = @min(v.len, client_key_len_max);
    @memcpy(buf[0..n], v[0..n]);
    return buf[0..n];
}

/// Format a peer IP as a stable key: dotted quad for IPv4 (including
/// IPv4-mapped IPv6, unmapped), full uncompressed hex groups for IPv6
/// (RFC 5952 compression is irrelevant for a map key — determinism is).
///
/// Public as `formatPeerKey` because `KeyFn`'s whole reason for existing is
/// the peer-only policy, and a caller writing that callback would otherwise
/// re-derive the IPv4-mapped-IPv6 unification by hand.
pub const formatPeerKey = formatPeerIp;

fn formatPeerIp(peer: std.Io.net.IpAddress, buf: *[client_key_len_max]u8) []const u8 {
    switch (peer) {
        .ip4 => |a| return formatV4(a.bytes, buf),
        .ip6 => |a| {
            const b = a.bytes;
            const v4_mapped = std.mem.allEqual(u8, b[0..10], 0) and b[10] == 0xff and b[11] == 0xff;
            if (v4_mapped) return formatV4(b[12..16].*, buf);
            var w: std.Io.Writer = .fixed(buf);
            for (0..8) |i| {
                const group = (@as(u16, b[2 * i]) << 8) | b[2 * i + 1];
                w.print("{s}{x:0>4}", .{ if (i == 0) "" else ":", group }) catch unreachable;
            }
            return w.buffered();
        },
    }
}

fn formatV4(bytes: [4]u8, buf: *[client_key_len_max]u8) []const u8 {
    return std.mem.print(buf, "{d}.{d}.{d}.{d}", .{ bytes[0], bytes[1], bytes[2], bytes[3] }) catch unreachable;
}

// ── the middleware ──────────────────────────────────────────────────────────

/// The combined auth decision for a request under `g.auth_mode`. Returns
/// the winning `Identity.Scheme`, or null when the request must be denied.
/// Every configured scheme is checked with the module's constant-time
/// digest compare. In `.either`, bearer is checked first and wins when
/// both credentials are valid (documented precedence); the plane is open
/// only when no credential is configured for the active mode(s).
///
/// For a `.basic` result the user name is copied into `user_out` (the
/// decoded credential buffer, password included, is zeroed on return) and
/// its length stored in `user_len`; 0 otherwise.
fn authorize(g: *Gate, req: *const http.Server.Request, user_out: *[basic_credentials_max]u8, user_len: *usize) ?Identity.Scheme {
    user_len.* = 0;
    if (repeatedCredential(g, req)) return null;
    switch (g.auth_mode) {
        .basic => {
            var basic_user_len: usize = 0;
            const scheme = schemeOf(basicCheck(g, req, user_out, &basic_user_len));
            if (scheme == .basic) user_len.* = basic_user_len;
            return scheme;
        },
        .any => {
            const bearer_v = g.verify(bearerToken(req));
            const key_v = g.verifyApiKey(apiKeyPresented(g, req));
            var basic_user_len: usize = 0;
            const basic_v = basicCheck(g, req, user_out, &basic_user_len);
            if (bearer_v == .ok_open and key_v == .ok_open and basic_v == .ok_open) return .open;
            if (bearer_v == .ok_bearer) return .bearer;
            if (key_v == .ok_api_key) return .api_key;
            if (basic_v == .ok_basic) {
                user_len.* = basic_user_len;
                return .basic;
            }
            return null;
        },
        .bearer => return schemeOf(g.verify(bearerToken(req))),
        .api_key => return schemeOf(g.verifyApiKey(apiKeyPresented(g, req))),
        .either => {
            const bearer_v = g.verify(bearerToken(req)); // ok_open ⇒ no tokens/verifier
            const key_v = g.verifyApiKey(apiKeyPresented(g, req)); // ok_open ⇒ no keys/verifier
            if (bearer_v == .ok_open and key_v == .ok_open) return .open;
            if (bearer_v == .ok_bearer) return .bearer; // precedence
            if (key_v == .ok_api_key) return .api_key;
            return null;
        },
    }
}

/// The Basic verdict for the request's `Authorization` header. With a header
/// present the decode + digest compare run one frame down and the stack they
/// dirtied is burned afterwards (`burn.request_burn`): the decoded
/// `user:password` and the SHA-256 state that absorbed it must not survive
/// in a dead frame (found by the request-path stack probe). On
/// `.ok_basic` the user name is copied to `user_out`/`user_len`.
fn basicCheck(g: *Gate, req: *const http.Server.Request, user_out: *[basic_credentials_max]u8, user_len: *usize) Gate.Verdict {
    if (req.header("authorization") == null) return g.verifyBasic(null);
    return burn.run(burn.request_burn, Gate.Verdict, basicCheckBody, .{ g, req, user_out, user_len });
}

fn basicCheckBody(g: *Gate, req: *const http.Server.Request, user_out: *[basic_credentials_max]u8, user_len: *usize) Gate.Verdict {
    var cred_buf: [basic_credentials_max]u8 = undefined;
    defer std.crypto.secureZero(u8, &cred_buf);
    const presented = basicPresented(req, &cred_buf);
    const v = g.verifyBasic(presented);
    if (v == .ok_basic) keepUser(presented.?.user, user_out, user_len);
    return v;
}

/// The user part of the credential outlives the zeroed decode buffer.
fn keepUser(user: []const u8, out: *[basic_credentials_max]u8, len: *usize) void {
    // `user` is a slice of a `basic_credentials_max` buffer: it fits.
    @memcpy(out[0..user.len], user);
    len.* = user.len;
}

/// No credential at all for the active mode (`Options.credentials_optional`):
/// no `Authorization` header where it is read, no API-key value where keys
/// are read. Anything present, valid or not, is a credential -- except an
/// empty (blank) API-key value, which is missing in every source alike:
/// header, query and cookie (echo's extractors). A non-blank key header that lacks its `prefix` is still presented
/// (malformed, so a 401).
fn noCredential(g: *const Gate, req: *const http.Server.Request) bool {
    const reads_authorization = switch (g.auth_mode) {
        .bearer, .basic, .any, .either => true,
        .api_key => false,
    };
    if (reads_authorization and req.header("authorization") != null) return false;
    const reads_keys = switch (g.auth_mode) {
        .api_key, .any, .either => true,
        .bearer, .basic => false,
    };
    if (reads_keys) {
        if (apiKeyPresented(g, req) != null) return false;
        for (g.key_sources) |src| {
            if (src.kind != .header) continue;
            const v = req.header(src.name) orelse continue;
            if (std.mem.trim(u8, v, " \t").len != 0) return false;
        }
    }
    return true;
}

fn basicPresented(req: *const http.Server.Request, buf: *[basic_credentials_max]u8) ?BasicCredentials {
    return basicCredentialsOf(req.header("authorization") orelse return null, buf);
}

/// Whether the caller's exemption predicate takes this request out of the
/// protected scope (null predicate ⇒ nothing is exempt).
fn isExempt(g: *Gate, ctx: *router.Ctx) bool {
    const e = g.exempt orelse return false;
    return e.isExempt(e.ctx, ctx);
}

/// Map a single-scheme `Verdict` to the identity scheme it admits, or null
/// for `.denied`.
fn schemeOf(v: Gate.Verdict) ?Identity.Scheme {
    return switch (v) {
        .ok_bearer => .bearer,
        .ok_api_key => .api_key,
        .ok_basic => .basic,
        .ok_open => .open,
        .denied => null,
    };
}

fn middlewareRun(state: ?*anyopaque, ctx: *router.Ctx, next: router.Next) anyerror!void {
    const g: *Gate = @ptrCast(@alignCast(state.?));

    const in_scope = switch (g.protect) {
        .all => true,
        .mutations => isMutating(ctx.req.method),
    } and !isExempt(g, ctx);
    if (!in_scope) return next.run(ctx); // open read / exempt route: no auth, no audit
    // Optional auth, nothing presented: as out of scope (no Identity, no audit).
    if (g.credentials_optional and noCredential(g, ctx.req)) return next.run(ctx);

    var user_buf: [basic_credentials_max]u8 = undefined;
    var user_len: usize = 0;
    const scheme = authorize(g, ctx.req, &user_buf, &user_len) orelse {
        // Denied: 401, chain short-circuited. Header values and the body
        // are gate-owned stable memory, so no early end() is needed -- and
        // the values are lent to the response, not copied into it.
        ctx.res.setStatus(401);
        try ctx.res.setHeaderBorrowed("WWW-Authenticate", g.challenge_value orelse try HeaderValue.init(g.challenge));
        try ctx.res.setHeaderBorrowed("Content-Type", g.deny_content_type_value orelse try HeaderValue.init(g.deny_content_type));
        try ctx.res.writeAll(g.deny_body);
        auditDenied(g, ctx);
        return;
    };

    var ident: Identity = .{ .scheme = scheme, .user = user_buf[0..user_len] };
    const saved = ctx.data;
    ctx.data = &ident;
    defer ctx.data = saved;
    const saved_typed = try ctx.setTyped(Identity, &ident);
    defer _ = ctx.setTyped(Identity, saved_typed) catch {};

    const audited = g.on_audit != null and isMutating(ctx.req.method);
    next.run(ctx) catch |err| {
        // The server answers 500 when nothing was sent yet; otherwise the
        // head already on the wire carries the status that counts.
        if (audited) g.emit(authedEntry(ctx, &ident, if (ctx.res.headSent()) ctx.res.status else 500));
        return err;
    };
    if (audited) g.emit(authedEntry(ctx, &ident, ctx.res.status));
}

fn authedEntry(ctx: *router.Ctx, ident: *const Identity, status: u16) AuditEntry {
    return .{
        .method = ctx.req.method,
        .path = ctx.req.path,
        .target = ident.audit_target,
        .detail = ident.audit_detail,
        .authed = true,
        .status = status,
        .suppressed = 0,
    };
}

fn auditDenied(g: *Gate, ctx: *router.Ctx) void {
    if (g.on_audit == null) return; // no sink — nothing to protect either
    var key_buf: [client_key_len_max]u8 = undefined;
    const key = if (g.throttle_key) |k| k.keyFor(k.ctx, ctx, &key_buf) else clientKey(ctx.req, &key_buf);
    const folded = g.deniedDecision(key) orelse return; // coalesced
    g.emit(.{
        .method = ctx.req.method,
        .path = ctx.req.path,
        .target = "",
        .detail = "",
        .authed = false,
        .status = 401,
        .suppressed = folded,
    });
}

// ── tests: pure pieces (no HTTP) ────────────────────────────────────────────

const testing = std.testing;

/// Deterministic test clock.
const TestClock = struct {
    ns: u64 = 0,

    fn clock(t: *TestClock) Clock {
        return .{ .ctx = t, .nowFn = nowFn };
    }
    fn nowFn(ctx: ?*anyopaque) u64 {
        const t: *TestClock = @ptrCast(@alignCast(ctx.?));
        return t.ns;
    }
    fn advanceMs(t: *TestClock, ms: u64) void {
        t.ns += ms * std.time.ns_per_ms;
    }
};

test "verify: constant-time compare — both branches, plus length mismatch and no-token" {
    var g = try Gate.init(testing.allocator, .{ .token = "s3cr3t" });
    defer g.deinit();

    // Match branch and mismatch branch go through the same digest
    // compare (timing_safe.eql over SHA-256 fingerprints).
    try testing.expectEqual(Gate.Verdict.ok_bearer, g.verify("s3cr3t"));
    try testing.expectEqual(Gate.Verdict.denied, g.verify("s3cr3T")); // same length
    try testing.expectEqual(Gate.Verdict.denied, g.verify("s3cr3")); // shorter
    try testing.expectEqual(Gate.Verdict.denied, g.verify("s3cr3t-and-more")); // longer
    try testing.expectEqual(Gate.Verdict.denied, g.verify(null)); // nothing presented
    try testing.expectEqual(Gate.Verdict.denied, g.verify("")); // empty candidate
}

test "verify: open plane when no tokens are configured AND explicitly opted in" {
    var g = try Gate.init(testing.allocator, .{ .allow_when_unconfigured = true });
    defer g.deinit();
    try testing.expectEqual(@as(usize, 0), g.tokenCount());
    try testing.expectEqual(Gate.Verdict.ok_open, g.verify(null));
    try testing.expectEqual(Gate.Verdict.ok_open, g.verify("anything"));
}

test "verify: empty token set fails CLOSED by default (no fail-open)" {
    // Regression: a gate built with no credentials must DENY, not admit
    // everything. Only the explicit opt-in above reopens the plane.
    var g = try Gate.init(testing.allocator, .{});
    defer g.deinit();
    try testing.expectEqual(@as(usize, 0), g.tokenCount());
    try testing.expectEqual(Gate.Verdict.denied, g.verify(null));
    try testing.expectEqual(Gate.Verdict.denied, g.verify("anything"));
}

test "rotation: extra tokens, addToken/removeToken, old works until removed" {
    var g = try Gate.init(testing.allocator, .{
        .token = "primary",
        .extra_tokens = &.{ "spare-1", "spare-1", "spare-2" }, // dup collapses
    });
    defer g.deinit();
    try testing.expectEqual(@as(usize, 3), g.tokenCount());
    try testing.expectEqual(Gate.Verdict.ok_bearer, g.verify("primary"));
    try testing.expectEqual(Gate.Verdict.ok_bearer, g.verify("spare-1"));
    try testing.expectEqual(Gate.Verdict.ok_bearer, g.verify("spare-2"));

    // Rotation: add the new token — the old one still works…
    try g.addToken("fresh");
    try g.addToken("fresh"); // idempotent
    try testing.expectEqual(@as(usize, 4), g.tokenCount());
    try testing.expectEqual(Gate.Verdict.ok_bearer, g.verify("fresh"));
    try testing.expectEqual(Gate.Verdict.ok_bearer, g.verify("primary"));

    // …until it is removed.
    g.removeToken("primary");
    g.removeToken("never-was"); // absent → no-op
    try testing.expectEqual(@as(usize, 3), g.tokenCount());
    try testing.expectEqual(Gate.Verdict.denied, g.verify("primary"));
    try testing.expectEqual(Gate.Verdict.ok_bearer, g.verify("fresh"));
}

/// A dynamic verifier that records how often it was consulted, so a test
/// can prove the static set is scanned FIRST (a static hit must never
/// reach the callback). Compares with the module's constant-time helper —
/// the escape hatch must not reintroduce a timing leak via
/// `std.mem.eql`.
const CountingVerifier = struct {
    want: []const u8,
    calls: usize = 0,

    fn verify(ctx: ?*anyopaque, presented: []const u8) bool {
        const v: *CountingVerifier = @ptrCast(@alignCast(ctx.?));
        v.calls += 1;
        return secretEqual(presented, v.want);
    }
};

test "verify: caller-supplied token verifier (escape hatch), consulted only after the static set misses" {
    var dyn: CountingVerifier = .{ .want = "rotated-elsewhere" };
    var g = try Gate.init(testing.allocator, .{
        .token = "static-tok",
        .token_verify = CountingVerifier.verify,
        .token_verify_ctx = &dyn,
    });
    defer g.deinit();

    // Static hit: admitted without the callback being consulted at all.
    try testing.expectEqual(Gate.Verdict.ok_bearer, g.verify("static-tok"));
    try testing.expectEqual(@as(usize, 0), dyn.calls);

    // Static miss → the dynamic store decides: accept, then reject.
    try testing.expectEqual(Gate.Verdict.ok_bearer, g.verify("rotated-elsewhere"));
    try testing.expectEqual(@as(usize, 1), dyn.calls);
    try testing.expectEqual(Gate.Verdict.denied, g.verify("rotated-elsewherE")); // same length
    try testing.expectEqual(@as(usize, 2), dyn.calls);

    // Nothing presented: no candidate to hand the store → denied, uncalled.
    try testing.expectEqual(Gate.Verdict.denied, g.verify(null));
    try testing.expectEqual(@as(usize, 2), dyn.calls);
}

test "verify: a token verifier alone closes the bearer open plane" {
    // The consumer case: no static tokens at all, every token living in an
    // external store. `allow_when_unconfigured` must NOT reopen the plane
    // just because the static set is empty — the verifier IS the
    // configuration (mirrors `api_key_verify`).
    var dyn: CountingVerifier = .{ .want = "from-the-store" };
    var g = try Gate.init(testing.allocator, .{
        .allow_when_unconfigured = true, // would admit everything on its own…
        .token_verify = CountingVerifier.verify,
        .token_verify_ctx = &dyn,
    });
    defer g.deinit();
    try testing.expectEqual(@as(usize, 0), g.tokenCount());
    try testing.expectEqual(Gate.Verdict.denied, g.verify("wrong")); // …and does not
    try testing.expectEqual(Gate.Verdict.denied, g.verify(null));
    try testing.expectEqual(Gate.Verdict.ok_bearer, g.verify("from-the-store"));

    // The same gate WITHOUT the verifier admits everything — that
    // difference is exactly what the verifier's presence buys.
    var open = try Gate.init(testing.allocator, .{ .allow_when_unconfigured = true });
    defer open.deinit();
    try testing.expectEqual(Gate.Verdict.ok_open, open.verify("wrong"));
}

test "init: every allocation failure unwinds the ones before it (no leak on any path)" {
    // `init` performs six independent allocations in sequence (tokens, api
    // keys, challenge, api_key_header, api_key_query_param, deny_body,
    // deny_content_type); each needs an `errdefer` covering everything
    // already taken. Nothing but this notices a missing one -- the ordinary
    // tests never fail an allocation, so the unwinding path is only ever
    // executed here. Verified decisive by deleting the `deny_body` errdefer:
    // this test then reports the leak and no other test moves.
    //
    // Options deliberately maximal: every optional allocation is taken, so
    // the failure index sweeps across all of them.
    var i: usize = 0;
    while (i < 32) : (i += 1) {
        var failing = std.testing.FailingAllocator.init(testing.allocator, .{ .fail_index = i });
        var g = Gate.init(failing.allocator(), .{
            .token = "t",
            .extra_tokens = &.{ "t2", "t3" },
            .api_key = "k",
            .extra_api_keys = &.{"k2"},
            .realm = "r",
            .api_key_query_param = "q",
            .deny_body = "{\"error\":\"unauthorized\"}",
            .deny_content_type = "application/json",
        }) catch continue; // OOM at step i — errdefers must have freed steps < i
        g.deinit();
    }
}

test "throttle: coalesces one key within the window, folds the suppressed count (seed semantics)" {
    var tc: TestClock = .{};
    var g = try Gate.init(testing.allocator, .{
        .token = "t",
        .throttle_window_ms = 5_000,
        .clock = tc.clock(),
    });
    defer g.deinit();

    tc.ns = 1000;
    // First denial always reaches the hook (folds 0 prior).
    try testing.expectEqual(@as(?u64, 0), g.deniedDecision("1.2.3.4"));
    // Within the window: suppressed.
    try testing.expectEqual(@as(?u64, null), g.deniedDecision("1.2.3.4"));
    tc.advanceMs(4_999);
    try testing.expectEqual(@as(?u64, null), g.deniedDecision("1.2.3.4"));
    // A different key has its own window.
    try testing.expectEqual(@as(?u64, 0), g.deniedDecision("5.6.7.8"));
    // Past the window: admitted, folding the 2 suppressed denials.
    tc.advanceMs(1);
    try testing.expectEqual(@as(?u64, 2), g.deniedDecision("1.2.3.4"));
    // Counter reset after an admitted entry.
    try testing.expectEqual(@as(?u64, null), g.deniedDecision("1.2.3.4"));
}

/// A `throttle_key` that goes straight to the socket peer and ignores every
/// forwarded header — the policy the module doc recommends for a service that
/// nothing proxies. It is written here to prove the recommendation can be
/// FOLLOWED: before the scratch buffer existed, `keyFor` had nowhere to render
/// the address, and the alternatives were a buffer shared across the server's
/// per-connection threads or a slice of a dead stack frame.
fn peerOnlyKey(_: ?*anyopaque, ctx: *router.Ctx, buf: *[client_key_len_max]u8) []const u8 {
    if (ctx.req.peerAddress()) |peer| return formatPeerKey(peer, buf);
    return fallback_key;
}

test "throttle_key: a peer-keyed extractor coalesces denials a rotating X-Forwarded-For would split" {
    // Reproduces a consumer's measurement (a service reachable
    // directly with nothing in front of it): with the default forwarded-IP
    // chain, a client rotating a FORGED X-Forwarded-For lands a fresh key per
    // denial, so every one of them reaches the synchronous `on_audit` hook and
    // the coalescing the module advertises does nothing. They reported 20
    // denials arriving as 19 records.
    const peer: std.Io.net.IpAddress = .{ .ip4 = .{ .bytes = .{ 203, 0, 113, 7 }, .port = 40001 } };
    // Comptime tuple: `wire` builds the request at comptime, and `inline for`
    // keeps each header line comptime-known.
    const forged = .{
        "X-Forwarded-For: 10.0.0.1\r\n",
        "X-Forwarded-For: 10.0.0.2\r\n",
        "X-Forwarded-For: 10.0.0.3\r\n",
    };

    // Default key: the forged header picks the key, so nothing coalesces.
    {
        var sink: Sink = .{};
        var g = try Gate.init(testing.allocator, .{
            .token = "s3cr3t",
            .protect = .all,
            .on_audit = Sink.hook,
            .on_audit_ctx = &sink,
            .throttle_window_ms = 60_000,
        });
        defer g.deinit();
        var gr = try GatedRouter.init(&g, &sink);
        defer gr.deinit();
        var buf: [1024]u8 = undefined;
        inline for (forged) |h| {
            _ = runWirePeer(&gr.r, wire("GET", "/t", h), &buf, peer);
        }
        try testing.expectEqual(@as(usize, 3), sink.len);
    }

    // Peer-keyed: same three requests, same forged headers, one record.
    {
        var sink: Sink = .{};
        var g = try Gate.init(testing.allocator, .{
            .token = "s3cr3t",
            .protect = .all,
            .on_audit = Sink.hook,
            .on_audit_ctx = &sink,
            .throttle_window_ms = 60_000,
            .throttle_key = .{ .keyFor = peerOnlyKey },
        });
        defer g.deinit();
        var gr = try GatedRouter.init(&g, &sink);
        defer gr.deinit();
        var buf: [1024]u8 = undefined;
        inline for (forged) |h| {
            _ = runWirePeer(&gr.r, wire("GET", "/t", h), &buf, peer);
        }
        try testing.expectEqual(@as(usize, 1), sink.len);
        // ⭐ And it is the SUPPRESSED count that carries the other two, not a
        // silent drop: the gate still knows how many denials it folded.
        try testing.expectEqual(@as(u64, 0), sink.recs[0].suppressed);
    }

    // ⭐ A different peer is still a different key -- the extractor coarsens
    // nothing it should not. Without this, `return "one-key"` would pass.
    {
        var sink: Sink = .{};
        var g = try Gate.init(testing.allocator, .{
            .token = "s3cr3t",
            .protect = .all,
            .on_audit = Sink.hook,
            .on_audit_ctx = &sink,
            .throttle_window_ms = 60_000,
            .throttle_key = .{ .keyFor = peerOnlyKey },
        });
        defer g.deinit();
        var gr = try GatedRouter.init(&g, &sink);
        defer gr.deinit();
        var buf: [1024]u8 = undefined;
        const other: std.Io.net.IpAddress = .{ .ip4 = .{ .bytes = .{ 198, 51, 100, 9 }, .port = 40002 } };
        _ = runWirePeer(&gr.r, wire("GET", "/t", forged[0]), &buf, peer);
        _ = runWirePeer(&gr.r, wire("GET", "/t", forged[0]), &buf, other);
        try testing.expectEqual(@as(usize, 2), sink.len);
    }
}

test "throttle: window 0 disables coalescing and keeps no state" {
    var tc: TestClock = .{};
    var g = try Gate.init(testing.allocator, .{
        .token = "t",
        .throttle_window_ms = 0,
        .clock = tc.clock(),
    });
    defer g.deinit();

    try testing.expectEqual(@as(?u64, 0), g.deniedDecision("a"));
    try testing.expectEqual(@as(?u64, 0), g.deniedDecision("a")); // window 0: never coalesced
    try testing.expectEqual(@as(?u64, 0), g.deniedDecision("b"));
    try testing.expectEqual(@as(?u64, 0), g.deniedDecision("c"));
    // With no window every entry is instantly stale-with-nothing-pending,
    // so each new key sweeps the rest — no state accumulates.
    try testing.expectEqual(@as(usize, 1), g.throttleKeyCount());
}

test "throttle: store bounded by max_keys (LRU eviction); evicted keys restart fresh" {
    var tc: TestClock = .{};
    var g = try Gate.init(testing.allocator, .{
        .token = "t",
        .throttle_window_ms = 60_000,
        .throttle_max_keys = 2,
        .clock = tc.clock(),
    });
    defer g.deinit();

    try testing.expectEqual(@as(?u64, 0), g.deniedDecision("a"));
    try testing.expectEqual(@as(?u64, 0), g.deniedDecision("b"));
    try testing.expectEqual(@as(?u64, 0), g.deniedDecision("c")); // at cap → evicts a (LRU)
    try testing.expectEqual(@as(usize, 2), g.throttleKeyCount());
    // a was evicted → its next denial is admitted again (fresh window)…
    try testing.expectEqual(@as(?u64, 0), g.deniedDecision("a"));
    // …while a surviving key is still coalescing.
    try testing.expectEqual(@as(?u64, null), g.deniedDecision("c"));
    try testing.expectEqual(@as(usize, 2), g.throttleKeyCount());
}

test "throttle: idle keys with nothing pending are swept; pending counts survive the sweep" {
    var tc: TestClock = .{};
    var g = try Gate.init(testing.allocator, .{
        .token = "t",
        .throttle_window_ms = 1_000,
        .clock = tc.clock(),
    });
    defer g.deinit();

    _ = g.deniedDecision("a"); // admitted; nothing pending
    _ = g.deniedDecision("b"); // admitted
    _ = g.deniedDecision("b"); // suppressed → b has a pending count
    try testing.expectEqual(@as(usize, 2), g.throttleKeyCount());

    tc.advanceMs(1_500); // both past the window
    _ = g.deniedDecision("c"); // insert sweeps the stale a, keeps b (pending)
    try testing.expectEqual(@as(usize, 2), g.throttleKeyCount());
    // b's pending count was preserved and folds on its next denial.
    try testing.expectEqual(@as(?u64, 1), g.deniedDecision("b"));
}

test "throttle: fail-open when the allocator is exhausted (audit not silenced)" {
    var tc: TestClock = .{};
    var failing = std.testing.FailingAllocator.init(testing.allocator, .{ .fail_index = 0 });
    var g = Gate{
        .gpa = failing.allocator(),
        .protect = .all,
        .on_audit = null,
        .on_audit_ctx = null,
        .window_ns = std.time.ns_per_s,
        .max_keys = 8,
        .clock = tc.clock(),
        .throttle_key = null,
        .challenge = "",
        .tokens = .empty,
    };
    // Tracking fails → the denial is still admitted, nothing stored.
    try testing.expectEqual(@as(?u64, 0), g.deniedDecision("k"));
    try testing.expectEqual(@as(?u64, 0), g.deniedDecision("k"));
    try testing.expectEqual(@as(usize, 0), g.throttleKeyCount());
    g.throttle.deinit(testing.allocator);
    g.tokens.deinit(testing.allocator);
    g.api_keys.deinit(testing.allocator);
}

test "throttle: the map hash is seeded per instance (fixed seed, io draw, and the io-less fallback)" {
    var tc: TestClock = .{};
    const k = "203.0.113.7";
    // A fixed seed is reproducible; different seeds hash one key differently.
    var a = try Gate.init(testing.allocator, .{ .token = "t", .throttle_seed = 1, .clock = tc.clock() });
    defer a.deinit();
    var b = try Gate.init(testing.allocator, .{ .token = "t", .throttle_seed = 1, .clock = tc.clock() });
    defer b.deinit();
    var c = try Gate.init(testing.allocator, .{ .token = "t", .throttle_seed = 2, .clock = tc.clock() });
    defer c.deinit();
    try testing.expectEqual(a.throttle.ctx().hash(k), b.throttle.ctx().hash(k));
    try testing.expect(a.throttle.ctx().hash(k) != c.throttle.ctx().hash(k));
    // The fixed seed wins over an `io`.
    var th: std.Io.Threaded = .init_single_threaded;
    var d = try Gate.init(testing.allocator, .{ .token = "t", .throttle_seed = 1, .io = th.io(), .clock = tc.clock() });
    defer d.deinit();
    try testing.expectEqual(a.throttle.key.bytes, d.throttle.key.bytes);
    // Unseeded instances differ from one another, with and without an `io`
    // (two equal keys are not to be expected).
    var seeds: [4][16]u8 = undefined;
    for (&seeds, 0..) |*sd, i| {
        var g = try Gate.init(testing.allocator, .{ .token = "t", .io = if (i < 2) th.io() else null, .clock = tc.clock() });
        defer g.deinit();
        sd.* = g.throttle.key.bytes;
    }
    for (seeds, 0..) |x, i| for (seeds[i + 1 ..]) |y| try testing.expect(!std.mem.eql(u8, &x, &y));
}

test "throttle: drawing the hash key does not touch the clock, with an io or without" {
    const Counting = struct {
        calls: usize = 0,
        fn nowFn(ctx: ?*anyopaque) u64 {
            const c: *@This() = @ptrCast(@alignCast(ctx.?));
            c.calls += 1;
            return 7;
        }
    };
    var cc: Counting = .{};
    const clk: Clock = .{ .ctx = &cc, .nowFn = Counting.nowFn };
    var th: std.Io.Threaded = .init_single_threaded;
    var with_io = try Gate.init(testing.allocator, .{ .token = "t", .io = th.io(), .clock = clk });
    defer with_io.deinit();
    try testing.expectEqual(@as(usize, 0), cc.calls);
    var without = try Gate.init(testing.allocator, .{ .token = "t", .clock = clk });
    defer without.deinit();
    try testing.expectEqual(@as(usize, 0), cc.calls);
}

test "throttle: with an io the hash key is the octets io.random gives" {
    const Fixed = struct {
        fn random(_: ?*anyopaque, buffer: []u8) void {
            @memset(buffer, 0x5a);
        }
    };
    var th: std.Io.Threaded = .init_single_threaded;
    var vtable = th.io().vtable.*;
    vtable.random = Fixed.random;
    const io: std.Io = .{ .userdata = th.io().userdata, .vtable = &vtable };
    var g = try Gate.init(testing.allocator, .{ .token = "t", .io = io });
    defer g.deinit();
    try testing.expectEqualSlices(u8, &@as([16]u8, @splat(0x5a)), &g.throttle.key.bytes);
}

test "throttle: behaves the same under any seed (coalesce, fold, LRU cap)" {
    for ([_]u64{ 0, 1, 0xdeadbeefcafef00d }) |seed_v| {
        var tc: TestClock = .{};
        var g = try Gate.init(testing.allocator, .{
            .token = "t",
            .throttle_seed = seed_v,
            .throttle_window_ms = 1_000,
            .throttle_max_keys = 2,
            .clock = tc.clock(),
        });
        defer g.deinit();
        try testing.expectEqual(@as(?u64, 0), g.deniedDecision("a"));
        try testing.expectEqual(@as(?u64, null), g.deniedDecision("a"));
        try testing.expectEqual(@as(?u64, null), g.deniedDecision("a"));
        try testing.expectEqual(@as(?u64, 0), g.deniedDecision("b"));
        try testing.expectEqual(@as(usize, 2), g.throttleKeyCount());
        // "c" evicts the least recently seen key ("b" after the touch of "a").
        try testing.expectEqual(@as(?u64, null), g.deniedDecision("a"));
        try testing.expectEqual(@as(?u64, 0), g.deniedDecision("c"));
        try testing.expectEqual(@as(usize, 2), g.throttleKeyCount());
        // "a" survived with its pending count folded into the next window.
        tc.advanceMs(1_000);
        try testing.expectEqual(@as(?u64, 3), g.deniedDecision("a"));
    }
}

// ── tests: API-key scheme (pure pieces) ─────────────────────────────────────

test "verifyApiKey: same constant-time compare — same-length wrong key rejected" {
    var g = try Gate.init(testing.allocator, .{ .auth_mode = .api_key, .api_key = "k3y-abcdef" });
    defer g.deinit();

    try testing.expectEqual(Gate.Verdict.ok_api_key, g.verifyApiKey("k3y-abcdef"));
    // Same length, single byte differs → must be denied (proves the
    // decision is not a length/prefix check but the full digest compare).
    try testing.expectEqual(Gate.Verdict.denied, g.verifyApiKey("k3y-abcdeF"));
    try testing.expectEqual(Gate.Verdict.denied, g.verifyApiKey("k3y-abcde")); // shorter
    try testing.expectEqual(Gate.Verdict.denied, g.verifyApiKey("k3y-abcdef-plus")); // longer
    try testing.expectEqual(Gate.Verdict.denied, g.verifyApiKey(null)); // none presented
    try testing.expectEqual(Gate.Verdict.denied, g.verifyApiKey("")); // empty candidate
}

test "verifyApiKey: open plane when no keys/verifier AND explicitly opted in" {
    var g = try Gate.init(testing.allocator, .{ .auth_mode = .api_key, .allow_when_unconfigured = true });
    defer g.deinit();
    try testing.expectEqual(@as(usize, 0), g.apiKeyCount());
    try testing.expectEqual(Gate.Verdict.ok_open, g.verifyApiKey(null));
    try testing.expectEqual(Gate.Verdict.ok_open, g.verifyApiKey("anything"));
}

test "verifyApiKey: no keys/verifier fails CLOSED by default" {
    var g = try Gate.init(testing.allocator, .{ .auth_mode = .api_key });
    defer g.deinit();
    try testing.expectEqual(@as(usize, 0), g.apiKeyCount());
    try testing.expectEqual(Gate.Verdict.denied, g.verifyApiKey(null));
    try testing.expectEqual(Gate.Verdict.denied, g.verifyApiKey("anything"));
}

test "secretEqual: constant-time helper matches only equal secrets (incl. same length)" {
    try testing.expect(secretEqual("hunter2", "hunter2"));
    try testing.expect(!secretEqual("hunter2", "hunter3")); // same length, differs
    try testing.expect(!secretEqual("hunter2", "hunter")); // shorter
    try testing.expect(secretEqual("", "")); // equal (matching digests) — documented edge
}

test "api-key rotation: extra_api_keys, addApiKey/removeApiKey (mirrors bearer)" {
    var g = try Gate.init(testing.allocator, .{
        .auth_mode = .api_key,
        .api_key = "primary-key",
        .extra_api_keys = &.{ "spare-a", "spare-a", "spare-b" }, // dup collapses
    });
    defer g.deinit();
    try testing.expectEqual(@as(usize, 3), g.apiKeyCount());
    try testing.expectEqual(Gate.Verdict.ok_api_key, g.verifyApiKey("primary-key"));
    try testing.expectEqual(Gate.Verdict.ok_api_key, g.verifyApiKey("spare-b"));

    try g.addApiKey("fresh-key");
    try g.addApiKey("fresh-key"); // idempotent
    try testing.expectEqual(@as(usize, 4), g.apiKeyCount());
    try testing.expectEqual(Gate.Verdict.ok_api_key, g.verifyApiKey("fresh-key"));

    g.removeApiKey("primary-key");
    g.removeApiKey("never-was"); // no-op
    try testing.expectEqual(@as(usize, 3), g.apiKeyCount());
    try testing.expectEqual(Gate.Verdict.denied, g.verifyApiKey("primary-key"));
    try testing.expectEqual(Gate.Verdict.ok_api_key, g.verifyApiKey("fresh-key"));
}

/// A dynamic API-key verifier using the module's constant-time helper (the
/// escape hatch: it must not leak timing via `std.mem.eql`).
fn dynVerify(ctx: ?*anyopaque, presented: []const u8) bool {
    const want: *const []const u8 = @ptrCast(@alignCast(ctx.?));
    return secretEqual(presented, want.*);
}

test "verifyApiKey: caller-supplied verifier (escape hatch), consulted after the static set" {
    var expected: []const u8 = "dyn-secret";
    var g = try Gate.init(testing.allocator, .{
        .auth_mode = .api_key,
        .api_key = "static-key",
        .api_key_verify = dynVerify,
        .api_key_verify_ctx = @ptrCast(&expected),
    });
    defer g.deinit();

    try testing.expectEqual(Gate.Verdict.ok_api_key, g.verifyApiKey("static-key")); // static set
    try testing.expectEqual(Gate.Verdict.ok_api_key, g.verifyApiKey("dyn-secret")); // dynamic
    try testing.expectEqual(Gate.Verdict.denied, g.verifyApiKey("dyn-secreT")); // same-length wrong
    try testing.expectEqual(Gate.Verdict.denied, g.verifyApiKey(null));
}

// ── tests: middleware over the socket-free server codec ─────────────────────

const Reader = std.Io.Reader;
const Writer = std.Io.Writer;

/// Drive a router through `http.Server.serveStream` with canned wire
/// bytes (same harness as router/ratelimit), optionally with a socket
/// peer; returns the full response byte stream.
fn runWirePeer(r: *router.Router, bytes: []const u8, out_buf: []u8, peer: ?std.Io.net.IpAddress) []const u8 {
    var in: Reader = .fixed(bytes);
    var out: Writer = .fixed(out_buf);
    var head_buf: [2048]u8 = undefined;
    var request_body_buf: [256]u8 = undefined;
    var response_body_buf: [512]u8 = undefined;
    var chunk_buf: [128]u8 = undefined;
    http.Server.serveStream(.{
        .handler = r.handler(),
        .context = r,
        .server_name = null, // keep goldens free of Server/Date noise
        .peer = peer,
    }, &in, &out, .{
        .head = &head_buf,
        .request_body = &request_body_buf,
        .response_body = &response_body_buf,
        .chunk = &chunk_buf,
    });
    return out.buffered();
}

fn runWire(r: *router.Router, bytes: []const u8, out_buf: []u8) []const u8 {
    return runWirePeer(r, bytes, out_buf, null);
}

fn wire(comptime method: []const u8, comptime target: []const u8, comptime headers: []const u8) []const u8 {
    return method ++ " " ++ target ++ " HTTP/1.1\r\nHost: t\r\n" ++ headers ++ "Connection: close\r\n\r\n";
}

fn expectStatus(got: []const u8, comptime status: []const u8) !void {
    try testing.expect(std.mem.startsWith(u8, got, "HTTP/1.1 " ++ status));
}

fn expectHeaderLine(got: []const u8, comptime line: []const u8) !void {
    try testing.expect(std.mem.find(u8, got, "\r\n" ++ line ++ "\r\n") != null);
}

fn bodyOf(got: []const u8) []const u8 {
    return got[std.mem.find(u8, got, "\r\n\r\n").? + 4 ..];
}

/// Audit sink recording entries (copies — entry slices are
/// request-scoped) plus a handler hit counter, wired through
/// `on_audit_ctx` / `Ctx.state`.
const Sink = struct {
    recs: [16]Rec = undefined,
    len: usize = 0,
    hits: u32 = 0,

    const Rec = struct {
        method: http.Method,
        authed: bool,
        status: u16,
        suppressed: u64,
        path_buf: [64]u8 = undefined,
        path_len: usize = 0,
        target_buf: [64]u8 = undefined,
        target_len: usize = 0,
        detail_buf: [64]u8 = undefined,
        detail_len: usize = 0,

        fn path(r: *const Rec) []const u8 {
            return r.path_buf[0..r.path_len];
        }
        fn target(r: *const Rec) []const u8 {
            return r.target_buf[0..r.target_len];
        }
        fn detail(r: *const Rec) []const u8 {
            return r.detail_buf[0..r.detail_len];
        }
    };

    fn hook(ctx: ?*anyopaque, entry: AuditEntry) void {
        const s: *Sink = @ptrCast(@alignCast(ctx.?));
        var rec: Rec = .{
            .method = entry.method,
            .authed = entry.authed,
            .status = entry.status,
            .suppressed = entry.suppressed,
        };
        rec.path_len = copyInto(&rec.path_buf, entry.path);
        rec.target_len = copyInto(&rec.target_buf, entry.target);
        rec.detail_len = copyInto(&rec.detail_buf, entry.detail);
        s.recs[s.len] = rec;
        s.len += 1;
    }

    fn copyInto(buf: []u8, s: []const u8) usize {
        const n = @min(buf.len, s.len);
        @memcpy(buf[0..n], s[0..n]);
        return n;
    }
};

fn hHello(ctx: *router.Ctx) anyerror!void {
    if (ctx.state) |st| {
        const s: *Sink = @ptrCast(@alignCast(st));
        s.hits += 1;
    }
    try ctx.res.writeAll("hello");
}

/// Handler that requires the bearer identity and fills the audit fields
/// (a failed expectation errors → 500, so 200 proves the identity).
fn hSecretMutation(ctx: *router.Ctx) anyerror!void {
    const id = identityOf(ctx) orelse return error.NoIdentity;
    try testing.expectEqual(Identity.Scheme.bearer, id.scheme);
    id.audit_target = "device-7";
    id.audit_detail = "reboot";
    if (ctx.state) |st| {
        const s: *Sink = @ptrCast(@alignCast(st));
        s.hits += 1;
    }
    ctx.res.setStatus(201);
    try ctx.res.writeAll("done");
}

/// Handler asserting the gate attached NO identity (out-of-scope method).
fn hNoIdentity(ctx: *router.Ctx) anyerror!void {
    try testing.expectEqual(@as(?*Identity, null), identityOf(ctx));
    try ctx.res.writeAll("open");
}

/// Handler asserting the open-plane identity.
fn hOpenIdentity(ctx: *router.Ctx) anyerror!void {
    const id = identityOf(ctx) orelse return error.NoIdentity;
    try testing.expectEqual(Identity.Scheme.open, id.scheme);
    try ctx.res.writeAll("open-plane");
}

fn hBoom(_: *router.Ctx) anyerror!void {
    return error.Boom;
}

const GatedRouter = struct {
    r: router.Router,

    fn init(g: *Gate, sink: ?*Sink) !GatedRouter {
        var r = router.Router.init(testing.allocator);
        errdefer r.deinit();
        if (sink) |s| r.state = s;
        try r.use(g.middleware());
        try r.get("/t", hHello);
        try r.post("/t", hSecretMutation);
        return .{ .r = r };
    }

    fn deinit(gr: *GatedRouter) void {
        gr.r.deinit();
    }
};

test "middleware: golden 401 with WWW-Authenticate; valid Bearer → 200 + identity; handler never runs on deny" {
    var sink: Sink = .{};
    var g = try Gate.init(testing.allocator, .{ .token = "s3cr3t" });
    defer g.deinit();
    var gr = try GatedRouter.init(&g, &sink);
    defer gr.deinit();
    var buf: [1024]u8 = undefined;

    // No credentials: the full golden 401.
    try testing.expectEqualStrings("HTTP/1.1 401 Unauthorized\r\n" ++
        "WWW-Authenticate: Bearer\r\n" ++
        "Content-Type: text/plain\r\n" ++
        "Connection: close\r\n" ++
        "Content-Length: 13\r\n" ++
        "\r\n" ++
        "Unauthorized\n", runWire(&gr.r, wire("GET", "/t", ""), &buf));
    try testing.expectEqual(@as(u32, 0), sink.hits); // handler never ran

    // Valid token: 200 and the handler saw the bearer identity (POST
    // handler asserts it; 201 proves the assertions passed).
    const got = runWire(&gr.r, wire("POST", "/t", "Authorization: Bearer s3cr3t\r\n"), &buf);
    try expectStatus(got, "201");
    try testing.expectEqualStrings("done", bodyOf(got));
    try testing.expectEqual(@as(u32, 1), sink.hits);

    // Scheme is case-insensitive (RFC 9110); GET works too under .all.
    try expectStatus(runWire(&gr.r, wire("GET", "/t", "Authorization: bearer s3cr3t\r\n"), &buf), "200");
    try testing.expectEqual(@as(u32, 2), sink.hits);

    // Wrong token: 401 + WWW-Authenticate, handler hit count unchanged.
    const denied = runWire(&gr.r, wire("POST", "/t", "Authorization: Bearer wrong\r\n"), &buf);
    try expectStatus(denied, "401");
    try expectHeaderLine(denied, "WWW-Authenticate: Bearer");
    try testing.expectEqual(@as(u32, 2), sink.hits);
}

test "middleware: malformed Authorization never panics, always 401" {
    var g = try Gate.init(testing.allocator, .{ .token = "s3cr3t" });
    defer g.deinit();
    var gr = try GatedRouter.init(&g, null);
    defer gr.deinit();
    var buf: [1024]u8 = undefined;

    inline for (.{
        "Authorization: Bearer\r\n", // scheme only
        "Authorization: Bearer \r\n", // scheme + space, empty token
        "Authorization: Bearer   \t \r\n", // whitespace token
        "Authorization: Bearers3cr3t\r\n", // missing separator
        "Authorization: Basic czNjcjN0\r\n", // wrong scheme
        "Authorization: B\r\n", // shorter than the scheme
        "Authorization: \r\n", // empty value
        "Authorization: Bearer\ts3cr3t\r\n", // tab separator (not SP)
        "Authorization: =?!@ garbage\r\n", // junk, but printable
    }) |h| {
        const got = runWire(&gr.r, wire("GET", "/t", h), &buf);
        try expectStatus(got, "401");
        try expectHeaderLine(got, "WWW-Authenticate: Bearer");
    }
    // A control byte in the value is not a malformed credential, it is a
    // malformed HEADER (RFC 9110 §5.5): the codec answers 400 and the gate
    // never sees the request. Still no panic, still not a 200.
    const ctl = runWire(&gr.r, wire("GET", "/t", "Authorization: =?!@ \x01 garbage\r\n"), &buf);
    try expectStatus(ctl, "400");

    // Surrounding whitespace around a well-formed credential is fine.
    try expectStatus(runWire(&gr.r, wire("GET", "/t", "Authorization:   Bearer s3cr3t  \r\n"), &buf), "200");
}

test "isMutating: every http.Method classified — the write verbs, CONNECT and extension methods fail closed, the safe ones read" {
    // Direct unit test of the private classifier: the wire-level
    // protect=.mutations test below only exercises POST as "the" mutating
    // method, which would not notice PUT/PATCH/DELETE silently falling
    // into the read bucket.
    inline for (.{ .post, .put, .patch, .delete, .connect, .query, .other }) |m| {
        try testing.expect(isMutating(m));
    }
    inline for (.{ .get, .head, .options, .trace }) |m| {
        try testing.expect(!isMutating(m));
    }
}

test "middleware: protect=.mutations gates PUT/PATCH/DELETE too, not just POST" {
    var g = try Gate.init(testing.allocator, .{ .token = "s3cr3t", .protect = .mutations });
    defer g.deinit();

    var r = router.Router.init(testing.allocator);
    defer r.deinit();
    try r.use(g.middleware());
    try r.put("/t", hHello);
    try r.patch("/t", hHello);
    try r.delete("/t", hHello);
    var buf: [1024]u8 = undefined;

    inline for (.{ "PUT", "PATCH", "DELETE" }) |method| {
        try expectStatus(runWire(&r, wire(method, "/t", ""), &buf), "401");
        try expectStatus(runWire(&r, wire(method, "/t", "Authorization: Bearer s3cr3t\r\n"), &buf), "200");
    }
}

test "middleware: protect=.mutations lets reads through unauthenticated (no identity), gates writes" {
    var sink: Sink = .{};
    var g = try Gate.init(testing.allocator, .{ .token = "s3cr3t", .protect = .mutations });
    defer g.deinit();

    var r = router.Router.init(testing.allocator);
    defer r.deinit();
    r.state = &sink;
    try r.use(g.middleware());
    try r.get("/t", hNoIdentity);
    try r.post("/t", hSecretMutation);
    var buf: [1024]u8 = undefined;

    // GET passes with no token; the handler proves ctx.data stayed null.
    const got = runWire(&r, wire("GET", "/t", ""), &buf);
    try expectStatus(got, "200");
    try testing.expectEqualStrings("open", bodyOf(got));
    // HEAD (auto-routed to GET) and OPTIONS are reads too → open.
    try expectStatus(runWire(&r, wire("HEAD", "/t", ""), &buf), "200");

    // POST without a token → 401; with the token → 201.
    try expectStatus(runWire(&r, wire("POST", "/t", ""), &buf), "401");
    try testing.expectEqual(@as(u32, 0), sink.hits);
    try expectStatus(runWire(&r, wire("POST", "/t", "Authorization: Bearer s3cr3t\r\n"), &buf), "201");
    try testing.expectEqual(@as(u32, 1), sink.hits);
}

test "middleware: open plane (no tokens, opted in) passes everything with the .open identity" {
    var g = try Gate.init(testing.allocator, .{ .allow_when_unconfigured = true });
    defer g.deinit();

    var r = router.Router.init(testing.allocator);
    defer r.deinit();
    try r.use(g.middleware());
    try r.get("/t", hOpenIdentity);
    var buf: [1024]u8 = undefined;

    const got = runWire(&r, wire("GET", "/t", ""), &buf);
    try expectStatus(got, "200");
    try testing.expectEqualStrings("open-plane", bodyOf(got));
}

test "middleware: no tokens fails CLOSED by default (unconfigured gate denies)" {
    var g = try Gate.init(testing.allocator, .{});
    defer g.deinit();

    var r = router.Router.init(testing.allocator);
    defer r.deinit();
    try r.use(g.middleware());
    try r.get("/t", hOpenIdentity);
    var buf: [1024]u8 = undefined;

    // Default (fail-closed) gate with zero credentials must reject, not admit.
    try expectStatus(runWire(&r, wire("GET", "/t", ""), &buf), "401");
}

test "middleware: realm appears in the challenge" {
    var g = try Gate.init(testing.allocator, .{ .token = "s3cr3t", .realm = "api" });
    defer g.deinit();
    var gr = try GatedRouter.init(&g, null);
    defer gr.deinit();
    var buf: [1024]u8 = undefined;

    const got = runWire(&gr.r, wire("GET", "/t", ""), &buf);
    try expectStatus(got, "401");
    try expectHeaderLine(got, "WWW-Authenticate: Bearer realm=\"api\"");
}

test "audit: authed mutation carries handler-filled target/detail + final status; reads unaudited" {
    var sink: Sink = .{};
    var g = try Gate.init(testing.allocator, .{
        .token = "s3cr3t",
        .on_audit = Sink.hook,
        .on_audit_ctx = &sink,
    });
    defer g.deinit();
    var gr = try GatedRouter.init(&g, &sink);
    defer gr.deinit();
    var buf: [1024]u8 = undefined;

    // Authed GET: passes, not audited (reads are not mutations).
    try expectStatus(runWire(&gr.r, wire("GET", "/t", "Authorization: Bearer s3cr3t\r\n"), &buf), "200");
    try testing.expectEqual(@as(usize, 0), sink.len);

    // Authed POST: audited with the handler's audit ctx + the 201.
    try expectStatus(runWire(&gr.r, wire("POST", "/t", "Authorization: Bearer s3cr3t\r\n"), &buf), "201");
    try testing.expectEqual(@as(usize, 1), sink.len);
    const rec = &sink.recs[0];
    try testing.expectEqual(http.Method.post, rec.method);
    try testing.expect(rec.authed);
    try testing.expectEqual(@as(u16, 201), rec.status);
    try testing.expectEqual(@as(u64, 0), rec.suppressed);
    try testing.expectEqualStrings("/t", rec.path());
    try testing.expectEqualStrings("device-7", rec.target());
    try testing.expectEqualStrings("reboot", rec.detail());
}

test "audit: denied mutation audited as unauthenticated 401 with empty target/detail" {
    var sink: Sink = .{};
    var g = try Gate.init(testing.allocator, .{
        .token = "s3cr3t",
        .on_audit = Sink.hook,
        .on_audit_ctx = &sink,
    });
    defer g.deinit();
    var gr = try GatedRouter.init(&g, &sink);
    defer gr.deinit();
    var buf: [1024]u8 = undefined;

    try expectStatus(runWire(&gr.r, wire("POST", "/t", "Authorization: Bearer wrong\r\n"), &buf), "401");
    try testing.expectEqual(@as(usize, 1), sink.len);
    const rec = &sink.recs[0];
    try testing.expectEqual(http.Method.post, rec.method);
    try testing.expect(!rec.authed);
    try testing.expectEqual(@as(u16, 401), rec.status);
    try testing.expectEqual(@as(u64, 0), rec.suppressed);
    try testing.expectEqualStrings("/t", rec.path());
    try testing.expectEqualStrings("", rec.target());
    try testing.expectEqualStrings("", rec.detail());
    try testing.expectEqual(@as(u32, 0), sink.hits); // handler never ran
}

test "audit: a handler error is audited with the 500 the server will send" {
    var sink: Sink = .{};
    var g = try Gate.init(testing.allocator, .{
        .token = "s3cr3t",
        .on_audit = Sink.hook,
        .on_audit_ctx = &sink,
    });
    defer g.deinit();

    var r = router.Router.init(testing.allocator);
    defer r.deinit();
    try r.use(g.middleware());
    try r.post("/boom", hBoom);
    var buf: [1024]u8 = undefined;

    try expectStatus(runWire(&r, wire("POST", "/boom", "Authorization: Bearer s3cr3t\r\n"), &buf), "500");
    try testing.expectEqual(@as(usize, 1), sink.len);
    try testing.expect(sink.recs[0].authed);
    try testing.expectEqual(@as(u16, 500), sink.recs[0].status);
}

test "audit throttle over the wire: one key coalesces, keys are isolated by the XFF trust rule" {
    var tc: TestClock = .{};
    var sink: Sink = .{};
    var g = try Gate.init(testing.allocator, .{
        .token = "s3cr3t",
        .on_audit = Sink.hook,
        .on_audit_ctx = &sink,
        .throttle_window_ms = 5_000,
        .clock = tc.clock(),
    });
    defer g.deinit();
    var gr = try GatedRouter.init(&g, &sink);
    defer gr.deinit();
    var buf: [1024]u8 = undefined;

    tc.ns = std.time.ns_per_s;
    const client_a = "X-Forwarded-For: 9.9.9.9, 1.2.3.4\r\n"; // spoofed prefix, real 1.2.3.4
    const client_a2 = "X-Forwarded-For: 8.8.8.8, 1.2.3.4\r\n"; // same real client
    const client_b = "X-Forwarded-For: 9.9.9.9, 5.6.7.8\r\n";

    // Every request still answers 401 — the throttle bounds the AUDIT
    // trail, never the HTTP responses.
    try expectStatus(runWire(&gr.r, wire("POST", "/t", client_a), &buf), "401");
    try testing.expectEqual(@as(usize, 1), sink.len); // first denial audited
    try expectStatus(runWire(&gr.r, wire("POST", "/t", client_a), &buf), "401");
    try expectStatus(runWire(&gr.r, wire("POST", "/t", client_a2), &buf), "401"); // forged prefix, same key
    try testing.expectEqual(@as(usize, 1), sink.len); // coalesced

    // A different real client (different rightmost element) is its own key.
    try expectStatus(runWire(&gr.r, wire("POST", "/t", client_b), &buf), "401");
    try testing.expectEqual(@as(usize, 2), sink.len);

    // Documented contract: when a request carries MULTIPLE X-Forwarded-For
    // header lines, the LAST one wins (not the first) — a proxy chain
    // rewriting XFF is expected to append a new header line, and only the
    // outermost trusted hop's is authoritative. Exercise it with two
    // distinct XFF headers pointing at otherwise-untested client "9.9.0.1".
    const client_multi_first = "X-Forwarded-For: 1.2.3.4\r\nX-Forwarded-For: 9.9.0.1\r\n";
    const client_multi_again = "X-Forwarded-For: 9.9.9.9\r\nX-Forwarded-For: 9.9.0.1\r\n";
    try expectStatus(runWire(&gr.r, wire("POST", "/t", client_multi_first), &buf), "401");
    try testing.expectEqual(@as(usize, 3), sink.len); // last header's IP is new -> admitted
    try expectStatus(runWire(&gr.r, wire("POST", "/t", client_multi_again), &buf), "401");
    // Different FIRST header, same LAST header -> same throttle key -> coalesced.
    try testing.expectEqual(@as(usize, 3), sink.len);

    // Past the window the next denial is admitted, folding the 2
    // suppressed attempts into its entry.
    tc.advanceMs(5_001);
    try expectStatus(runWire(&gr.r, wire("POST", "/t", client_a), &buf), "401");
    try testing.expectEqual(@as(usize, 4), sink.len);
    try testing.expectEqual(@as(u64, 2), sink.recs[3].suppressed);
    try testing.expect(!sink.recs[3].authed);
}

test "throttle keying: X-Real-IP fallback, socket peer (port-insensitive, v4-mapped unified), fallback key" {
    var tc: TestClock = .{};
    var sink: Sink = .{};
    var g = try Gate.init(testing.allocator, .{
        .token = "s3cr3t",
        .on_audit = Sink.hook,
        .on_audit_ctx = &sink,
        .throttle_window_ms = 60_000,
        .clock = tc.clock(),
    });
    defer g.deinit();
    var gr = try GatedRouter.init(&g, &sink);
    defer gr.deinit();
    var buf: [1024]u8 = undefined;

    tc.ns = std.time.ns_per_s;
    const ip = std.Io.net.IpAddress;
    const peer_a1: ip = ip.parseIp4("10.0.0.1", 1111) catch unreachable;
    const peer_a2: ip = ip.parseIp4("10.0.0.1", 2222) catch unreachable;
    const peer_a6: ip = ip.parseIp6("::ffff:10.0.0.1", 3333) catch unreachable;
    const peer_b6: ip = ip.parseIp6("2001:db8::1", 443) catch unreachable;

    // X-Real-IP keys when no XFF is present: second denial coalesced.
    try expectStatus(runWire(&gr.r, wire("POST", "/t", "X-Real-IP: 7.7.7.7\r\n"), &buf), "401");
    try expectStatus(runWire(&gr.r, wire("POST", "/t", "X-Real-IP: 7.7.7.7\r\n"), &buf), "401");
    try testing.expectEqual(@as(usize, 1), sink.len);

    // Socket peer: port excluded, IPv4-mapped IPv6 unified with IPv4.
    try expectStatus(runWirePeer(&gr.r, wire("POST", "/t", ""), &buf, peer_a1), "401");
    try expectStatus(runWirePeer(&gr.r, wire("POST", "/t", ""), &buf, peer_a2), "401");
    try expectStatus(runWirePeer(&gr.r, wire("POST", "/t", ""), &buf, peer_a6), "401");
    try testing.expectEqual(@as(usize, 2), sink.len); // all three = one key

    // A real IPv6 peer is its own key.
    try expectStatus(runWirePeer(&gr.r, wire("POST", "/t", ""), &buf, peer_b6), "401");
    try testing.expectEqual(@as(usize, 3), sink.len);

    // No headers, no peer (socket-free): the shared fallback key.
    try expectStatus(runWire(&gr.r, wire("POST", "/t", ""), &buf), "401");
    try expectStatus(runWire(&gr.r, wire("POST", "/t", ""), &buf), "401");
    try testing.expectEqual(@as(usize, 4), sink.len);
}

test "throttle keying: an oversized X-Forwarded-For is clamped to client_key_len_max, not stored unbounded" {
    // Two distinct XFF values that agree on the first client_key_len_max
    // bytes and differ only afterward must collapse to the SAME throttle
    // key (proving the key is truncated, not the full attacker-controlled
    // header) — otherwise an attacker could send unique multi-KB XFF values
    // to blow up the bounded store and evade per-key audit coalescing.
    var tc: TestClock = .{};
    var sink: Sink = .{};
    var g = try Gate.init(testing.allocator, .{
        .token = "s3cr3t",
        .on_audit = Sink.hook,
        .on_audit_ctx = &sink,
        .throttle_window_ms = 60_000,
        .clock = tc.clock(),
    });
    defer g.deinit();
    var gr = try GatedRouter.init(&g, &sink);
    defer gr.deinit();
    var buf: [4096]u8 = undefined;

    tc.ns = std.time.ns_per_s;
    const prefix = strRepeat("9", client_key_len_max);
    const xff_a = "X-Forwarded-For: " ++ prefix ++ "-tail-one\r\n";
    const xff_b = "X-Forwarded-For: " ++ prefix ++ "-tail-two-is-much-longer\r\n";

    try expectStatus(runWire(&gr.r, wire("POST", "/t", xff_a), &buf), "401");
    try expectStatus(runWire(&gr.r, wire("POST", "/t", xff_b), &buf), "401");
    // Both truncate to the same client_key_len_max-byte prefix -> one
    // throttle key -> the second denial is coalesced, not a fresh entry.
    try testing.expectEqual(@as(usize, 1), sink.len);
    try testing.expectEqual(@as(usize, 1), g.throttleKeyCount());
}

test "rotation over the wire: new token works, old works until removed" {
    var g = try Gate.init(testing.allocator, .{ .token = "old-tok" });
    defer g.deinit();
    var gr = try GatedRouter.init(&g, null);
    defer gr.deinit();
    var buf: [1024]u8 = undefined;

    try expectStatus(runWire(&gr.r, wire("GET", "/t", "Authorization: Bearer old-tok\r\n"), &buf), "200");
    try g.addToken("new-tok");
    try expectStatus(runWire(&gr.r, wire("GET", "/t", "Authorization: Bearer new-tok\r\n"), &buf), "200");
    try expectStatus(runWire(&gr.r, wire("GET", "/t", "Authorization: Bearer old-tok\r\n"), &buf), "200");
    g.removeToken("old-tok");
    try expectStatus(runWire(&gr.r, wire("GET", "/t", "Authorization: Bearer old-tok\r\n"), &buf), "401");
    try expectStatus(runWire(&gr.r, wire("GET", "/t", "Authorization: Bearer new-tok\r\n"), &buf), "200");
}

/// A token store the gate does not own — the operator token file another
/// process rewrites. The gate never holds these secrets; it asks.
const FileTokenStore = struct {
    current: []const u8,

    fn verify(ctx: ?*anyopaque, presented: []const u8) bool {
        const s: *FileTokenStore = @ptrCast(@alignCast(ctx.?));
        return secretEqual(presented, s.current);
    }
};

test "dynamic token store over the wire: rotation behind the gate's back, no addToken/removeToken" {
    var store: FileTokenStore = .{ .current = "tok-v1" };
    var g = try Gate.init(testing.allocator, .{
        // No static token at all, and the open plane explicitly opted into:
        // the verifier's presence still closes it.
        .allow_when_unconfigured = true,
        .token_verify = FileTokenStore.verify,
        .token_verify_ctx = &store,
    });
    defer g.deinit();
    var gr = try GatedRouter.init(&g, null);
    defer gr.deinit();
    var buf: [1024]u8 = undefined;

    try expectStatus(runWire(&gr.r, wire("GET", "/t", "Authorization: Bearer tok-v1\r\n"), &buf), "200");
    try expectStatus(runWire(&gr.r, wire("GET", "/t", ""), &buf), "401"); // plane stayed closed
    try expectStatus(runWire(&gr.r, wire("GET", "/t", "Authorization: Bearer tok-v2\r\n"), &buf), "401");

    // The external store rotates; the gate is never told and never held
    // the plaintext to diff.
    store.current = "tok-v2";
    try expectStatus(runWire(&gr.r, wire("GET", "/t", "Authorization: Bearer tok-v1\r\n"), &buf), "401");
    try expectStatus(runWire(&gr.r, wire("GET", "/t", "Authorization: Bearer tok-v2\r\n"), &buf), "200");
    try testing.expectEqual(@as(usize, 0), g.tokenCount());
}

test "deny response: body/content-type override is byte-exact and leaves audit + throttle untouched" {
    var tc: TestClock = .{};
    var sink: Sink = .{};
    var g = try Gate.init(testing.allocator, .{
        .token = "s3cr3t",
        .deny_body = "{\"error\":\"unauthorized\"}",
        .deny_content_type = "application/json",
        .on_audit = Sink.hook,
        .on_audit_ctx = &sink,
        .throttle_window_ms = 5_000,
        .clock = tc.clock(),
    });
    defer g.deinit();
    var gr = try GatedRouter.init(&g, &sink);
    defer gr.deinit();
    var buf: [1024]u8 = undefined;

    tc.ns = std.time.ns_per_s;
    // Only the body and its media type move — status, challenge and framing
    // are the same bytes the default golden asserts.
    try testing.expectEqualStrings("HTTP/1.1 401 Unauthorized\r\n" ++
        "WWW-Authenticate: Bearer\r\n" ++
        "Content-Type: application/json\r\n" ++
        "Connection: close\r\n" ++
        "Content-Length: 24\r\n" ++
        "\r\n" ++
        "{\"error\":\"unauthorized\"}", runWire(&gr.r, wire("POST", "/t", "X-Real-IP: 4.4.4.4\r\n"), &buf));

    // Audit unchanged: still one unauthenticated 401 entry…
    try testing.expectEqual(@as(usize, 1), sink.len);
    try testing.expect(!sink.recs[0].authed);
    try testing.expectEqual(@as(u16, 401), sink.recs[0].status);
    try testing.expectEqual(@as(u32, 0), sink.hits); // handler never ran
    // …and the throttle still coalesces the next denial from that client.
    try expectStatus(runWire(&gr.r, wire("POST", "/t", "X-Real-IP: 4.4.4.4\r\n"), &buf), "401");
    try testing.expectEqual(@as(usize, 1), sink.len);
    // An authenticated request is untouched by the override.
    try expectStatus(runWire(&gr.r, wire("POST", "/t", "Authorization: Bearer s3cr3t\r\n"), &buf), "201");
}

test "deny response: an empty body is allowed (bodiless 401)" {
    var g = try Gate.init(testing.allocator, .{ .token = "s3cr3t", .deny_body = "" });
    defer g.deinit();
    var gr = try GatedRouter.init(&g, null);
    defer gr.deinit();
    var buf: [1024]u8 = undefined;

    const got = runWire(&gr.r, wire("GET", "/t", ""), &buf);
    try expectStatus(got, "401");
    try expectHeaderLine(got, "WWW-Authenticate: Bearer");
    try testing.expectEqualStrings("", bodyOf(got));
}

/// Exempt every request under `/healthz` — the liveness probe of an
/// otherwise fully gated service.
fn exemptHealthz(_: ?*anyopaque, ctx: *router.Ctx) bool {
    return std.mem.startsWith(u8, ctx.req.path, "/healthz");
}

test "middleware: exempt routes bypass the gate entirely (no identity, no audit); the rest stays gated" {
    var sink: Sink = .{};
    var g = try Gate.init(testing.allocator, .{
        .token = "s3cr3t",
        .protect = .all,
        .exempt = .{ .isExempt = exemptHealthz },
        .on_audit = Sink.hook,
        .on_audit_ctx = &sink,
    });
    defer g.deinit();

    var r = router.Router.init(testing.allocator);
    defer r.deinit();
    r.state = &sink;
    try r.use(g.middleware());
    try r.get("/healthz", hNoIdentity); // asserts ctx.data stayed null
    try r.post("/healthz", hNoIdentity);
    try r.get("/t", hHello);
    var buf: [1024]u8 = undefined;

    // Exempt read: passes with no credentials and gets no identity…
    const got = runWire(&r, wire("GET", "/healthz", ""), &buf);
    try expectStatus(got, "200");
    try testing.expectEqualStrings("open", bodyOf(got));
    // …and an exempt MUTATION is neither gated nor audited.
    try expectStatus(runWire(&r, wire("POST", "/healthz", ""), &buf), "200");
    try testing.expectEqual(@as(usize, 0), sink.len);

    // Everything else is still gated — which `.mutations` could not have
    // achieved without opening every read.
    try expectStatus(runWire(&r, wire("GET", "/t", ""), &buf), "401");
    try expectStatus(runWire(&r, wire("GET", "/t", "Authorization: Bearer s3cr3t\r\n"), &buf), "200");
}

/// Handler requiring the API-key identity (like `hSecretMutation` but for
/// the api_key scheme); 201 proves the assertions passed.
fn hApiKeyMutation(ctx: *router.Ctx) anyerror!void {
    const id = identityOf(ctx) orelse return error.NoIdentity;
    try testing.expectEqual(Identity.Scheme.api_key, id.scheme);
    id.audit_target = "device-9";
    id.audit_detail = "rekey";
    if (ctx.state) |st| {
        const s: *Sink = @ptrCast(@alignCast(st));
        s.hits += 1;
    }
    ctx.res.setStatus(201);
    try ctx.res.writeAll("done");
}

test "middleware api_key: valid X-Api-Key → 200/201 + api_key identity; missing/wrong → 401 audited + throttled" {
    var tc: TestClock = .{};
    var sink: Sink = .{};
    var g = try Gate.init(testing.allocator, .{
        .auth_mode = .api_key,
        .api_key = "k3y-abcdef",
        .on_audit = Sink.hook,
        .on_audit_ctx = &sink,
        .throttle_window_ms = 5_000,
        .clock = tc.clock(),
    });
    defer g.deinit();

    var r = router.Router.init(testing.allocator);
    defer r.deinit();
    r.state = &sink;
    try r.use(g.middleware());
    try r.get("/t", hHello);
    try r.post("/t", hApiKeyMutation);
    var buf: [1024]u8 = undefined;

    tc.ns = std.time.ns_per_s;

    // Valid key: GET → 200, POST → 201 (handler saw .api_key identity).
    try expectStatus(runWire(&r, wire("GET", "/t", "X-Api-Key: k3y-abcdef\r\n"), &buf), "200");
    const ok = runWire(&r, wire("POST", "/t", "X-Api-Key: k3y-abcdef\r\n"), &buf);
    try expectStatus(ok, "201");
    try testing.expectEqualStrings("done", bodyOf(ok));
    try testing.expectEqual(@as(u32, 2), sink.hits);
    // Authed mutation was audited with the handler's target.
    try testing.expectEqual(@as(usize, 1), sink.len);
    try testing.expect(sink.recs[0].authed);
    try testing.expectEqualStrings("device-9", sink.recs[0].target());

    // Missing key (client 1.1.1.1) → 401 + challenge, handler untouched,
    // denial audited (new client key → admitted).
    const miss = runWire(&r, wire("POST", "/t", "X-Forwarded-For: 1.1.1.1\r\n"), &buf);
    try expectStatus(miss, "401");
    try expectHeaderLine(miss, "WWW-Authenticate: Bearer");
    try testing.expectEqual(@as(u32, 2), sink.hits);
    try testing.expectEqual(@as(usize, 2), sink.len);
    try testing.expect(!sink.recs[1].authed);
    try testing.expectEqual(@as(u16, 401), sink.recs[1].status);

    // Wrong same-length key from a different client (2.2.2.2) → 401,
    // audited; a second wrong attempt from the SAME key is throttled
    // (coalesced within the window — no new audit entry).
    const cw = "X-Forwarded-For: 2.2.2.2\r\nX-Api-Key: k3y-abcdeF\r\n";
    try expectStatus(runWire(&r, wire("POST", "/t", cw), &buf), "401");
    try testing.expectEqual(@as(usize, 3), sink.len); // first wrong: admitted
    try expectStatus(runWire(&r, wire("POST", "/t", cw), &buf), "401");
    try testing.expectEqual(@as(usize, 3), sink.len); // coalesced within window
}

test "middleware api_key: custom header name and query-param fallback (header wins)" {
    var g = try Gate.init(testing.allocator, .{
        .auth_mode = .api_key,
        .api_key = "sekret",
        .api_key_header = "X-Company-Key",
        .api_key_query_param = "api_key",
    });
    defer g.deinit();

    var r = router.Router.init(testing.allocator);
    defer r.deinit();
    try r.use(g.middleware());
    try r.get("/t", hHello);
    var buf: [1024]u8 = undefined;

    // Default X-Api-Key is NOT accepted when a custom header is configured.
    try expectStatus(runWire(&r, wire("GET", "/t", "X-Api-Key: sekret\r\n"), &buf), "401");
    // The configured custom header works.
    try expectStatus(runWire(&r, wire("GET", "/t", "X-Company-Key: sekret\r\n"), &buf), "200");
    // Query-param fallback works when no header present.
    try expectStatus(runWire(&r, wire("GET", "/t?api_key=sekret", ""), &buf), "200");
    try expectStatus(runWire(&r, wire("GET", "/t?api_key=wrong", ""), &buf), "401");
    // Header wins over the query param (bad header, good query → header used → 401).
    try expectStatus(runWire(&r, wire("GET", "/t?api_key=sekret", "X-Company-Key: wrong\r\n"), &buf), "401");
}

test "middleware either: a valid bearer OR a valid api key admits; bearer takes precedence" {
    var g = try Gate.init(testing.allocator, .{
        .auth_mode = .either,
        .token = "b3arer",
        .api_key = "ap1key",
    });
    defer g.deinit();

    var r = router.Router.init(testing.allocator);
    defer r.deinit();
    try r.use(g.middleware());
    try r.get("/t", hHello);
    var buf: [1024]u8 = undefined;

    // Bearer alone passes.
    try expectStatus(runWire(&r, wire("GET", "/t", "Authorization: Bearer b3arer\r\n"), &buf), "200");
    // API key alone passes.
    try expectStatus(runWire(&r, wire("GET", "/t", "X-Api-Key: ap1key\r\n"), &buf), "200");
    // Neither → 401.
    try expectStatus(runWire(&r, wire("GET", "/t", ""), &buf), "401");
    // Wrong both → 401.
    try expectStatus(runWire(&r, wire("GET", "/t", "Authorization: Bearer no\r\nX-Api-Key: no\r\n"), &buf), "401");
    // Both valid → passes; a bearer-asserting handler proves precedence.
    var r2 = router.Router.init(testing.allocator);
    defer r2.deinit();
    try r2.use(g.middleware());
    try r2.post("/t", hSecretMutation); // asserts .bearer scheme
    try expectStatus(runWire(&r2, wire("POST", "/t", "Authorization: Bearer b3arer\r\nX-Api-Key: ap1key\r\n"), &buf), "201");
}

// ── tests: in-process integration (router + http.Server + http.Client) ──────

fn serveWrap(s: *http.Server) void {
    s.serve() catch {};
}

test "integration: protected route over loopback — 401 / valid Bearer 200 with identity / wrong token 401" {
    var threaded = std.Io.Threaded.init(testing.allocator, .{});
    defer threaded.deinit();
    const io = threaded.io();

    var sink: Sink = .{};
    var g = try Gate.init(testing.allocator, .{
        .token = "s3cr3t-token",
        .on_audit = Sink.hook,
        .on_audit_ctx = &sink,
    });
    defer g.deinit();

    var r = router.Router.init(testing.allocator);
    defer r.deinit();
    r.state = &sink;
    try r.use(g.middleware());
    try r.get("/secret", hHello);
    try r.post("/secret", hSecretMutation);

    var server = http.Server.init(io, testing.allocator, .{
        .handler = r.handler(),
        .context = &r,
    });
    defer server.deinit();
    server.bind() catch |err| {
        return testkit.loopbackSkip("loopback bind failed ({t})", .{err});
    };
    const thread = try std.Thread.spawn(.{}, serveWrap, .{&server});
    defer thread.join();
    defer server.shutdown();

    const port = server.boundAddress().getPort();
    var client = http.Client.init(io, testing.allocator, .{});
    defer client.deinit();
    var url_buf: [64]u8 = undefined;
    const url = try std.mem.print(&url_buf, "http://127.0.0.1:{d}/secret", .{port});

    { // no token → 401 with the challenge, handler untouched
        var res = try client.request(.get, url, .{});
        defer res.deinit();
        try testing.expectEqual(@as(u16, 401), res.status);
        try testing.expectEqualStrings("Bearer", res.header("www-authenticate").?);
        const body = try res.readAllAlloc(testing.allocator, 1024);
        defer testing.allocator.free(body);
        try testing.expectEqualStrings("Unauthorized\n", body);
        try testing.expectEqual(@as(u32, 0), sink.hits);
    }

    { // valid Bearer → 200; POST handler asserts the identity (201 proves it)
        const auth: []const http.Header = &.{.{ .name = "Authorization", .value = "Bearer s3cr3t-token" }};
        var res = try client.request(.get, url, .{ .headers = auth });
        defer res.deinit();
        try testing.expectEqual(@as(u16, 200), res.status);
        const body = try res.readAllAlloc(testing.allocator, 1024);
        defer testing.allocator.free(body);
        try testing.expectEqualStrings("hello", body);

        var res2 = try client.request(.post, url, .{ .headers = auth });
        defer res2.deinit();
        try testing.expectEqual(@as(u16, 201), res2.status);
        try testing.expectEqual(@as(u32, 2), sink.hits);
    }

    { // wrong token → 401 again
        const bad: []const http.Header = &.{.{ .name = "Authorization", .value = "Bearer wrong-token" }};
        var res = try client.request(.get, url, .{ .headers = bad });
        defer res.deinit();
        try testing.expectEqual(@as(u16, 401), res.status);
        try testing.expectEqualStrings("Bearer", res.header("www-authenticate").?);
    }

    // The authed POST was audited with the handler's audit context.
    var authed_muts: usize = 0;
    for (sink.recs[0..sink.len]) |rec| {
        if (rec.authed) {
            authed_muts += 1;
            try testing.expectEqual(http.Method.post, rec.method);
            try testing.expectEqual(@as(u16, 201), rec.status);
            try testing.expectEqualStrings("device-7", rec.target());
        }
    }
    try testing.expectEqual(@as(usize, 1), authed_muts);
}

// ── fuzz: untrusted header/query string parsers never panic ────────────────

/// Build a socket-free `Request` with a caller-supplied raw header block and
/// query string (mirrors `http`'s own `evalWith`-style test harness — see
/// `http/src/conditional.zig`). Fields other than what the fuzzed decoders
/// read are fixed dummies.
fn fuzzRequest(header_block: []const u8, query: []const u8, body: *http.Server.RequestBody) http.Server.Request {
    return .{
        .method = .get,
        .target = "/",
        .path = "/",
        .query = query,
        .head = .{
            .method = "GET",
            .target = "/",
            .http1_0 = false,
            .header_block = header_block,
        },
        .body = body,
        .context = null,
    };
}

// ⚠ All three harnesses below used to open with `smith.bytes(&buf)` followed
// by `smith.valueRangeAtMost(u16, 0, buf.len)`. `bytes` copies `min(buf.len,
// in.len)` octets and the ranged draw then reads EIGHT more as a little-endian
// u64, returning the range minimum when fewer remain -- so `len` was 0 for
// every input a corpus can carry, and all three extractors were handed an EMPTY
// slice while the header block sat unread in `buf`.
//
// ⛔ `fuzzApiKeyPresented` was the worse of the two shapes: it drew `len` and
// then `split` from a range bounded by `len`, so with `len == 0` BOTH the
// header block and the query string were empty and neither of the two
// extraction paths this harness exists to compare could run. A corpus alone
// would not have fixed it either -- a knob drawn after the byte draw reads an
// exhausted input and returns its range minimum for ever. The split now comes
// from the bytes themselves: a US octet (0x1F) inside the seed, which is not
// legal in a header block or a query string, so a seed spells out where it
// divides and `--fuzz` still drives it.

/// The offset of the header-block/query split inside a drawn buffer: the first
/// US (0x1F), or the whole buffer when there is none.
fn fuzzSplitAt(bytes: []const u8) usize {
    return std.mem.findScalar(u8, bytes, 0x1F) orelse bytes.len;
}

/// `testkit.fuzz.seed`, aliased so the corpora below read as the header blocks
/// and query strings they are. A corpus entry is not the frame: the length draw
/// reads a little-endian `u32` first, so a raw header block would arrive minus
/// its own first four octets. `testkit/src/fuzz.zig` carries the other two
/// hazards.
const seed = @import("testkit").fuzz.seed;

/// Raw header blocks, in the format the length draw reads. `bearerToken` looks
/// up `authorization` through `http`'s header iterator, so the corpus has to
/// carry a header BLOCK, not a header value -- which is why the block framing
/// shapes (no CRLF, a bare LF, an empty name, a header with no colon) belong
/// here as much as the RFC 9110 scheme shapes do.
const bearer_seeds = [_][]const u8{
    seed("Authorization: Bearer abc123\r\n"), // the ordinary bearer credential
    seed("authorization: bearer abc123\r\n"), // the scheme match is case-INSENSITIVE
    seed("Authorization:   Bearer   abc123  \r\n"), // surrounding SP/TAB is trimmed
    seed("Authorization: Bearer\tabc123\r\n"), // TAB after the scheme: not a space, so null
    seed("Host: h\r\nAuthorization: Bearer tok\r\nAccept: */*\r\n"), // not the first header
    seed("Authorization: Bearer a\r\nAuthorization: Bearer b\r\n"), // duplicated: the FIRST wins
    seed("Authorization: Basic dXNlcjpwdw==\r\n"), // another scheme entirely
    seed("Authorization: Bearer\r\n"), // the scheme with no credential
    seed("Authorization: Bearer    \r\n"), // whitespace where the credential belongs
    seed("Authorization: Bearerabc\r\n"), // no delimiter after the scheme
    seed("Authorization: \r\n"), // an empty header value
    seed("Authorization: Bearer \xff\xfe\xfd\r\n"), // a non-ASCII credential
    seed("Proxy-Authorization: Bearer abc\r\n"), // the wrong header name
    seed("Host: h\r\n"), // no Authorization header at all
    seed("Authorization: Bearer abc123"), // no CRLF at the end of the block
    seed("Authorization: Bearer abc123\n"), // a bare LF terminator
    seed(": Bearer abc\r\n"), // an empty header name
    seed("Authorization Bearer abc\r\n"), // no colon
    seed("\r\n"), // an empty header block
};

const fz = @import("fuzz_test.zig");
const BearerMark = fz.Marker(enum { absent, found });
const ApiKeyMark = fz.Marker(enum { absent, found });
const QueryMark = fz.Marker(enum { absent, found });
const BearerValueMark = fz.Marker(enum { absent, found });
const ClientKeyMark = fz.Marker(enum { fallback, forwarded, clamped });

test "fuzz bearerToken never panics" {
    try testing.fuzz({}, fuzzBearerTokenSmith, .{ .corpus = &bearer_seeds });
}

test "fuzz driver: AAA_GATE_FUZZ (bearer header block)" {
    try fz.fuzz_driver.run(fuzzBearerToken, .{ .prefix = "AAA_GATE_FUZZ", .name = "aaa-gate-bearer" });
}

test "fuzz harness: bearer header block, 300 seeds, reaches every outcome" {
    try BearerMark.reach(fuzzBearerToken, "aaa-gate-bearer", 300);
}

fn fuzzBearerTokenSmith(_: void, smith: *std.testing.Smith) !void {
    var script: [fz.script_cap]u8 = undefined;
    const n = smith.slice(&script);
    try fz.runFrom(fuzzBearerToken, smith, script[0..n]);
}

fn fuzzBearerToken(comptime S: type, smith: *S, gpa: std.mem.Allocator) anyerror!void {
    _ = gpa;
    var buf: [256]u8 = undefined;
    const len: usize = fz.drawInput(S, smith, &buf, &bearer_seeds);
    var body: http.Server.RequestBody = .{ .none = .fixed("") };
    const req = fuzzRequest(buf[0..len], "", &body);
    if (bearerToken(&req)) |_| BearerMark.mark(.found) else BearerMark.mark(.absent);
}

test "corpus: every bearer seed reaches the extractor, and the tokens found are pinned" {
    // ⭐ The measurement, executable rather than written in a comment.
    // `bearerToken` returns an OPTIONAL, never an error, so there is no
    // "accepted" to count and a reach guard has to pin what it produced: the
    // seeds that yielded a token, and the octets of credential recovered. Both
    // are 0 for the empty header block, which is the input this harness ran on
    // every iteration for its whole life.
    var nonempty: usize = 0;
    var tokens_found: usize = 0;
    var token_octets: usize = 0;
    for (bearer_seeds) |sd| {
        var smith: std.testing.Smith = .{ .in = sd };
        var buf: [256]u8 = undefined;
        const len: usize = smith.slice(&buf);
        if (len != 0) nonempty += 1;
        var body: http.Server.RequestBody = .{ .none = .fixed("") };
        const req = fuzzRequest(buf[0..len], "", &body);
        const tok = bearerToken(&req) orelse continue;
        tokens_found += 1;
        token_octets += tok.len;
    }
    try testing.expectEqual(bearer_seeds.len, nonempty);
    // Measured: 0 of 19 seeds non-empty, 0 tokens found and 0 octets
    // recovered before the draw was fixed.
    try testing.expectEqual(@as(usize, 8), tokens_found);
    try testing.expectEqual(@as(usize, 37), token_octets);
}

/// Header block + query string in one seed, divided by a US octet (0x1F) --
/// `\x1f` below. Everything before it is the header block, everything after it
/// is the query string; a seed with no US is all header block.
///
/// The point of the corpus is the PRECEDENCE rule: the header wins over the
/// query, and an empty-after-trim value counts as absent and falls through. A
/// seed that only ever carries one of the two sides cannot see that rule at all.
const api_key_seeds = [_][]const u8{
    seed("X-Api-Key: secret\r\n"), // the header form
    seed("x-api-key: secret\r\n"), // the header lookup is case-INSENSITIVE
    seed("Host: h\r\n\x1fapi_key=secret"), // the query form
    seed("X-Api-Key: from-header\r\n\x1fapi_key=from-query"), // both present: the HEADER wins
    seed("X-Api-Key:    \r\n\x1fapi_key=from-query"), // empty after trim: falls through to the query
    seed("X-Api-Key: \t secret \t\r\n"), // SP/TAB around the header value is trimmed
    seed("Host: h\r\n\x1ffoo=1&api_key=secret&bar=2"), // not the first query pair
    seed("Host: h\r\n\x1fapi_key=v1&api_key=v2"), // duplicated: the FIRST wins
    seed("Host: h\r\n\x1fapi_key=a%20b"), // taken VERBATIM: no percent-decoding
    seed("Host: h\r\n\x1fapi_key="), // an empty query value counts as absent
    seed("Host: h\r\n\x1fapi_key"), // a pair with no '=' is skipped
    seed("Host: h\r\n\x1fapi_keyx=secret"), // the name compare is exact, not a prefix
    seed("Host: h\r\n\x1fxapi_key=secret"), // ... and not a suffix either
    seed("Host: h\r\n\x1f&&&=&=&"), // degenerate separators
    seed("X-Api-Key: secret\r\n\x1f"), // a US with nothing after it: an empty query
    seed("\x1fapi_key=secret"), // a US at offset 0: an empty header block
    seed("Host: h\r\n"), // neither side carries a key
    seed("X-Api-Key: \xff\xfe\r\n\x1fapi_key=\xfd\xfc"), // non-ASCII on both sides
};

test "fuzz apiKeyPresented never panics" {
    try testing.fuzz({}, fuzzApiKeyPresentedSmith, .{ .corpus = &api_key_seeds });
}

test "fuzz driver: AAA_GATE_FUZZ (api key presented)" {
    try fz.fuzz_driver.run(fuzzApiKeyPresented, .{ .prefix = "AAA_GATE_FUZZ", .name = "aaa-gate-api-key" });
}

test "fuzz harness: api key presented, 300 seeds, reaches every outcome" {
    try ApiKeyMark.reach(fuzzApiKeyPresented, "aaa-gate-api-key", 300);
}

fn fuzzApiKeyPresentedSmith(_: void, smith: *std.testing.Smith) !void {
    var script: [fz.script_cap]u8 = undefined;
    const n = smith.slice(&script);
    try fz.runFrom(fuzzApiKeyPresented, smith, script[0..n]);
}

fn fuzzApiKeyPresented(comptime S: type, smith: *S, gpa: std.mem.Allocator) anyerror!void {
    var buf: [256]u8 = undefined;
    const len: usize = fz.drawInput(S, smith, &buf, &api_key_seeds);
    // ⛔ Not a second ranged draw: after `slice` the input is exhausted, so
    // any further draw is its range minimum for ever. The divide is a US octet
    // in the bytes themselves, which the fuzzer drives along with everything
    // else.
    const split: usize = fuzzSplitAt(buf[0..len]);
    var body: http.Server.RequestBody = .{ .none = .fixed("") };
    const req = fuzzRequest(buf[0..split], buf[@min(split + 1, len)..len], &body);

    var g = try Gate.init(gpa, .{
        .auth_mode = .api_key,
        .api_key_query_param = "api_key",
    });
    defer g.deinit();
    if (apiKeyPresented(&g, &req)) |_| ApiKeyMark.mark(.found) else ApiKeyMark.mark(.absent);
}

test "corpus: every api-key seed reaches both extraction paths, and the split is real" {
    // ⭐ Four numbers, and the last two are the reason this guard exists.
    // `keys_found` alone would not notice that the harness had collapsed BOTH
    // sides into empty slices -- it would just read 0, the same as a corpus of
    // requests carrying no key. `header_side` and `query_side` count which of
    // the two paths produced the key, and a non-zero pair is the only evidence
    // that the split actually divided anything: before the fix `split` was
    // always 0 AND `len` was always 0, so the query string was `buf[0..0]` on
    // every iteration and the query branch of `apiKeyPresented` -- half of what
    // the function does -- had never run once.
    var nonempty: usize = 0;
    var keys_found: usize = 0;
    var header_side: usize = 0;
    var query_side: usize = 0;
    var g = try Gate.init(testing.allocator, .{
        .auth_mode = .api_key,
        .api_key_query_param = "api_key",
    });
    defer g.deinit();
    for (api_key_seeds) |sd| {
        var smith: std.testing.Smith = .{ .in = sd };
        var buf: [256]u8 = undefined;
        const len: usize = smith.slice(&buf);
        if (len != 0) nonempty += 1;
        const split: usize = fuzzSplitAt(buf[0..len]);
        const header_block = buf[0..split];
        const query = buf[@min(split + 1, len)..len];
        var body: http.Server.RequestBody = .{ .none = .fixed("") };
        const req = fuzzRequest(header_block, query, &body);
        const key = apiKeyPresented(&g, &req) orelse continue;
        keys_found += 1;
        // Which side it came from: a slice into the header block or into the
        // query string. Compared by ADDRESS, because both sides can legally
        // carry the same value -- and the whole point of the precedence rule
        // is which one is returned when they do.
        if (@intFromPtr(key.ptr) < @intFromPtr(query.ptr)) header_side += 1 else query_side += 1;
    }
    try testing.expectEqual(api_key_seeds.len, nonempty);
    // Measured: 0 of 18 seeds non-empty and every counter 0 before
    // the draw was fixed.
    try testing.expectEqual(@as(usize, 12), keys_found);
    try testing.expectEqual(@as(usize, 6), header_side);
    try testing.expectEqual(@as(usize, 6), query_side);
}

test "queryValue: finds a param that isn't the first pair in a multi-param query" {
    // The wire-level tests only ever send a single-param query string, so a
    // wrong split delimiter (or a "only check pair 0" bug) would slip
    // through unnoticed. Exercise the actual multi-pair split directly.
    try testing.expectEqualStrings("sekret", queryValue("foo=1&api_key=sekret", "api_key").?);
    try testing.expectEqualStrings("sekret", queryValue("api_key=sekret&foo=1", "api_key").?);
    try testing.expectEqualStrings("sekret", queryValue("foo=1&api_key=sekret&bar=2", "api_key").?);
    try testing.expectEqual(@as(?[]const u8, null), queryValue("foo=1&bar=2", "api_key"));
}

/// Raw query strings, in the format the length draw reads. `queryValue` is the
/// string-level half of the API-key extraction above and is public, so it gets
/// its own corpus rather than borrowing the request-level one.
const query_seeds = [_][]const u8{
    seed("api_key=secret"), // the single pair
    seed("foo=1&api_key=secret"), // not the first pair
    seed("api_key=secret&foo=1"), // first of several
    seed("foo=1&api_key=secret&bar=2"), // in the middle
    seed("api_key=v1&api_key=v2"), // duplicated: the FIRST value wins
    seed("api_key=a%20b"), // returned VERBATIM: no percent-decoding
    seed("api_key=a=b=c"), // '=' inside the value: only the first splits
    seed("api_key="), // present but empty
    seed("api_key"), // no '=': the pair is skipped
    seed("foo=1&bar=2"), // no such parameter
    seed("api_keyx=1"), // an exact name compare, not a prefix
    seed("xapi_key=1"), // ... and not a suffix
    seed("&&&"), // separators only
    seed("=v"), // an empty name
    seed("api_key=\xff\xfe\xfd"), // a non-ASCII value
    seed("api_key=" ++ (strRepeat("k", 200))), // a value most of the buffer wide
};

test "fuzz queryValue never panics" {
    try testing.fuzz({}, fuzzQueryValueSmith, .{ .corpus = &query_seeds });
}

test "fuzz driver: AAA_GATE_FUZZ (query value)" {
    try fz.fuzz_driver.run(fuzzQueryValue, .{ .prefix = "AAA_GATE_FUZZ", .name = "aaa-gate-query" });
}

test "fuzz harness: query value, 300 seeds, reaches every outcome" {
    try QueryMark.reach(fuzzQueryValue, "aaa-gate-query", 300);
}

fn fuzzQueryValueSmith(_: void, smith: *std.testing.Smith) !void {
    var script: [fz.script_cap]u8 = undefined;
    const n = smith.slice(&script);
    try fz.runFrom(fuzzQueryValue, smith, script[0..n]);
}

fn fuzzQueryValue(comptime S: type, smith: *S, gpa: std.mem.Allocator) anyerror!void {
    _ = gpa;
    var buf: [256]u8 = undefined;
    const len: usize = fz.drawInput(S, smith, &buf, &query_seeds);
    if (queryValue(buf[0..len], "api_key")) |_| QueryMark.mark(.found) else QueryMark.mark(.absent);
}

test "corpus: every query seed reaches queryValue, and what it returned is pinned" {
    // `queryValue` returns an optional, so the numbers are the hits and the
    // octets returned. The octet count is the discriminating one: `api_key=`
    // is a HIT with a zero-length value, so a corpus of empty values would
    // score full marks on hits while never returning a single octet.
    var nonempty: usize = 0;
    var hits: usize = 0;
    var value_octets: usize = 0;
    for (query_seeds) |sd| {
        var smith: std.testing.Smith = .{ .in = sd };
        var buf: [256]u8 = undefined;
        const len: usize = smith.slice(&buf);
        if (len != 0) nonempty += 1;
        const v = queryValue(buf[0..len], "api_key") orelse continue;
        hits += 1;
        value_octets += v.len;
    }
    try testing.expectEqual(query_seeds.len, nonempty);
    // Measured: 0 of 16 seeds non-empty, 0 hits and 0 octets before
    // the draw was fixed.
    try testing.expectEqual(@as(usize, 10), hits);
    try testing.expectEqual(@as(usize, 239), value_octets);
}

/// Raw `Authorization` header VALUES (not blocks — `bearerTokenOf` is the
/// string-level half below `bearerToken`'s header lookup). Public per Z4, so
/// it gets its own direct corpus rather than only being reached indirectly
/// through `fuzzBearerToken`'s block-parsing detour.
const bearer_value_seeds = [_][]const u8{
    seed("Bearer abc123"), // the ordinary credential
    seed("bearer abc123"), // case-INSENSITIVE scheme match
    seed("  Bearer   abc123  "), // surrounding SP/TAB trimmed
    seed("Bearer\tabc123"), // TAB after the scheme: not a space, so null
    seed("Bearer"), // scheme only, nothing after
    seed("Bearer "), // scheme + one space, empty credential
    seed("Bearerabc"), // no delimiter after the scheme
    seed("Basic dXNlcjpwdw=="), // another scheme entirely
    seed(""), // empty value
    seed("Bearer \xff\xfe\xfd"), // non-ASCII credential
};

test "fuzz bearerTokenOf never panics" {
    try testing.fuzz({}, fuzzBearerTokenOfSmith, .{ .corpus = &bearer_value_seeds });
}

test "fuzz driver: AAA_GATE_FUZZ (bearer value)" {
    try fz.fuzz_driver.run(fuzzBearerTokenOf, .{ .prefix = "AAA_GATE_FUZZ", .name = "aaa-gate-bearer-value" });
}

test "fuzz harness: bearer value, 300 seeds, reaches every outcome" {
    try BearerValueMark.reach(fuzzBearerTokenOf, "aaa-gate-bearer-value", 300);
}

fn fuzzBearerTokenOfSmith(_: void, smith: *std.testing.Smith) !void {
    var script: [fz.script_cap]u8 = undefined;
    const n = smith.slice(&script);
    try fz.runFrom(fuzzBearerTokenOf, smith, script[0..n]);
}

fn fuzzBearerTokenOf(comptime S: type, smith: *S, gpa: std.mem.Allocator) anyerror!void {
    _ = gpa;
    var buf: [256]u8 = undefined;
    const len: usize = fz.drawInput(S, smith, &buf, &bearer_value_seeds);
    if (bearerTokenOf(buf[0..len])) |_| BearerValueMark.mark(.found) else BearerValueMark.mark(.absent);
}

test "corpus: every bearer-value seed reaches bearerTokenOf, and what it returned is pinned" {
    var nonempty: usize = 0;
    var tokens_found: usize = 0;
    var token_octets: usize = 0;
    for (bearer_value_seeds) |sd| {
        var smith: std.testing.Smith = .{ .in = sd };
        var buf: [256]u8 = undefined;
        const len: usize = smith.slice(&buf);
        if (len != 0) nonempty += 1;
        const tok = bearerTokenOf(buf[0..len]) orelse continue;
        tokens_found += 1;
        token_octets += tok.len;
    }
    // Measured: 9 of 10 seeds non-empty (the empty-value seed is the one
    // intentional zero), 4 tokens recovered, 21 octets total.
    try testing.expectEqual(@as(usize, 9), nonempty);
    try testing.expectEqual(@as(usize, 4), tokens_found);
    try testing.expectEqual(@as(usize, 21), token_octets);
}

/// Raw `X-Forwarded-For`/`X-Real-IP` values — the attacker-controlled half of
/// `clientKeyFrom`'s trust chain (the module doc's own caveat: a client that
/// varies these per request picks its own throttle key). `clientKeyFrom` had
/// **no** fuzz target at all before this; the peer-address fallback stays on
/// the deterministic unit test above (`std.Io.net.IpAddress` is not a byte
/// string to draw).
const client_key_seeds = [_][]const u8{
    seed("203.0.113.7"), // a single XFF hop, no X-Real-IP
    seed("10.0.0.1, 203.0.113.7"), // multiple hops: the rightmost is trusted
    seed("a, \x1f198.51.100.2"), // empty XFF tail falls through to X-Real-IP
    seed("\x1f198.51.100.2"), // XFF absent (empty before the split), X-Real-IP present
    seed(""), // neither side present: falls all the way to the shared fallback
    seed((strRepeat("x", 100))), // a forged value past the 48-byte cap: must clamp, never overflow
    seed(" 198.51.100.2 \x1f"), // SP around the XFF value is trimmed
    seed(",,,"), // degenerate separators only
    seed("\xff\xfe\xfd\x1f\xfc\xfb"), // non-ASCII on both sides
};

test "fuzz clientKeyFrom never panics" {
    try testing.fuzz({}, fuzzClientKeyFromSmith, .{ .corpus = &client_key_seeds });
}

test "fuzz driver: AAA_GATE_FUZZ (client key)" {
    try fz.fuzz_driver.run(fuzzClientKeyFrom, .{ .prefix = "AAA_GATE_FUZZ", .name = "aaa-gate-client-key" });
}

test "fuzz harness: client key, 300 seeds, reaches every outcome" {
    try ClientKeyMark.reach(fuzzClientKeyFrom, "aaa-gate-client-key", 300);
}

fn fuzzClientKeyFromSmith(_: void, smith: *std.testing.Smith) !void {
    var script: [fz.script_cap]u8 = undefined;
    const n = smith.slice(&script);
    try fz.runFrom(fuzzClientKeyFrom, smith, script[0..n]);
}

fn fuzzClientKeyFrom(comptime S: type, smith: *S, gpa: std.mem.Allocator) anyerror!void {
    _ = gpa;
    var buf: [256]u8 = undefined;
    const len: usize = fz.drawInput(S, smith, &buf, &client_key_seeds);
    const split: usize = fuzzSplitAt(buf[0..len]);
    const xff = buf[0..split];
    const real_ip = buf[@min(split + 1, len)..len];
    var key_buf: [client_key_len_max]u8 = undefined;
    const key = clientKeyFrom(
        if (xff.len != 0) xff else null,
        if (real_ip.len != 0) real_ip else null,
        null,
        &key_buf,
    );
    // Never panics AND never exceeds the bound the throttle store relies on.
    try testing.expect(key.len <= client_key_len_max);
    if (std.mem.eql(u8, key, fallback_key)) ClientKeyMark.mark(.fallback) else ClientKeyMark.mark(.forwarded);
    if (key.len == client_key_len_max) ClientKeyMark.mark(.clamped);
}

test "corpus: every client-key seed reaches clientKeyFrom, and the split is real" {
    var nonempty: usize = 0;
    var from_fallback: usize = 0;
    var max_len_hits: usize = 0;
    for (client_key_seeds) |sd| {
        var smith: std.testing.Smith = .{ .in = sd };
        var buf: [256]u8 = undefined;
        const len: usize = smith.slice(&buf);
        if (len != 0) nonempty += 1;
        const split: usize = fuzzSplitAt(buf[0..len]);
        const xff = buf[0..split];
        const real_ip = buf[@min(split + 1, len)..len];
        var key_buf: [client_key_len_max]u8 = undefined;
        const key = clientKeyFrom(
            if (xff.len != 0) xff else null,
            if (real_ip.len != 0) real_ip else null,
            null,
            &key_buf,
        );
        if (std.mem.eql(u8, key, fallback_key)) from_fallback += 1;
        if (key.len == client_key_len_max) max_len_hits += 1;
    }
    // Measured: 8 of 9 seeds non-empty (the empty seed is the one
    // intentional zero; the >256-byte over-length draw the corpus format
    // itself cannot carry is not this one), 2 hit the shared fallback, and
    // the 100-byte forged value clamps to `client_key_len_max` exactly once.
    try testing.expectEqual(@as(usize, 8), nonempty);
    try testing.expectEqual(@as(usize, 2), from_fallback);
    try testing.expectEqual(@as(usize, 1), max_len_hits);
}

// ── tests (string-level extractors — no request type) ───────────────────────

test "bearerTokenOf: RFC 9110 shapes map to a token or to null, never panic" {
    try testing.expectEqualStrings("abc123", bearerTokenOf("Bearer abc123").?);
    try testing.expectEqualStrings("abc123", bearerTokenOf("  bearer   abc123  ").?);
    try testing.expect(bearerTokenOf("Basic abc123") == null);
    try testing.expect(bearerTokenOf("Bearer") == null);
    try testing.expect(bearerTokenOf("Bearer    ") == null);
    try testing.expect(bearerTokenOf("Bearerabc") == null);
    try testing.expect(bearerTokenOf("") == null);
}

test "queryValue: first match, verbatim value, no percent-decoding" {
    try testing.expectEqualStrings("v1", queryValue("k=v1&k=v2", "k").?);
    try testing.expectEqualStrings("a%20b", queryValue("x=1&key=a%20b", "key").?);
    try testing.expect(queryValue("x=1", "key") == null);
    try testing.expect(queryValue("", "key") == null);
    try testing.expect(queryValue("key", "key") == null); // no '=': skipped
}

test "clientKeyFrom: XFF rightmost, then X-Real-IP, then peer, then fallback; clamped" {
    var buf: [client_key_len_max]u8 = undefined;
    try testing.expectEqualStrings(
        "203.0.113.7",
        clientKeyFrom("10.0.0.1, 203.0.113.7", null, null, &buf),
    );
    try testing.expectEqualStrings("198.51.100.2", clientKeyFrom(null, " 198.51.100.2 ", null, &buf));
    // Empty XFF tail falls through to X-Real-IP.
    try testing.expectEqualStrings("198.51.100.2", clientKeyFrom("a, ", "198.51.100.2", null, &buf));
    try testing.expectEqualStrings(fallback_key, clientKeyFrom(null, null, null, &buf));
    // A forged, unbounded header value is clamped to the key cap.
    const huge = strRepeat("x", 300);
    try testing.expectEqual(client_key_len_max, clientKeyFrom(huge, null, null, &buf).len);
    // The peer path unifies IPv4-mapped IPv6 with plain IPv4.
    const peer: std.Io.net.IpAddress = .{ .ip4 = .{ .bytes = .{ 192, 0, 2, 9 }, .port = 4433 } };
    try testing.expectEqualStrings("192.0.2.9", clientKeyFrom(null, null, peer, &buf));
}

// ── audit: tests asked for by mutation survivors ──────────────────

test "verifyApiKey: a key verifier alone closes the api-key open plane" {
    // `verifyApiKey` doc: `.ok_open` only "with no key set and no callback"
    // — the callback IS the configuration (mirror of the bearer test above).
    const want: []const u8 = "from-the-store";
    var g = try Gate.init(testing.allocator, .{
        .auth_mode = .api_key,
        .allow_when_unconfigured = true,
        .api_key_verify = dynVerify,
        .api_key_verify_ctx = @ptrCast(@constCast(&want)),
    });
    defer g.deinit();
    try testing.expectEqual(Gate.Verdict.denied, g.verifyApiKey("wrong"));
    try testing.expectEqual(Gate.Verdict.denied, g.verifyApiKey(null));
    try testing.expectEqual(Gate.Verdict.ok_api_key, g.verifyApiKey("from-the-store"));
}

test "throttle: an admitted entry resets the suppressed count — the next window folds only its own" {
    // `deniedDecision`: an admitted entry carries "the number of previously
    // suppressed denials". After window 1's fold of 2, window 2 saw exactly
    // one suppressed denial, so its admission must fold 1, not 3.
    var tc: TestClock = .{};
    var g = try Gate.init(testing.allocator, .{ .token = "t", .throttle_window_ms = 1_000, .clock = tc.clock() });
    defer g.deinit();
    tc.ns = 1000;
    try testing.expectEqual(@as(?u64, 0), g.deniedDecision("k"));
    try testing.expectEqual(@as(?u64, null), g.deniedDecision("k"));
    try testing.expectEqual(@as(?u64, null), g.deniedDecision("k"));
    tc.advanceMs(1_000);
    try testing.expectEqual(@as(?u64, 2), g.deniedDecision("k"));
    try testing.expectEqual(@as(?u64, null), g.deniedDecision("k"));
    tc.advanceMs(1_000);
    try testing.expectEqual(@as(?u64, 1), g.deniedDecision("k"));
}

test "bearerTokenOf: a scheme with only whitespace after it carries no token" {
    // RFC 6750 §2.1: `credentials = "Bearer" 1*SP b64token`, and b64token is
    // one or more characters — `Bearer` followed by blanks presents nothing.
    try testing.expectEqual(@as(?[]const u8, null), bearerTokenOf("Bearer    "));
    try testing.expectEqual(@as(?[]const u8, null), bearerTokenOf("Bearer \t "));
    try testing.expectEqualStrings("x", bearerTokenOf("Bearer  x ").?);
}

test "middleware either: one configured scheme keeps the plane closed even with allow_when_unconfigured" {
    // `authorize` doc: in `.either` "the plane is open only when no
    // credential is configured for the active mode(s)" — a configured bearer
    // token must not be bypassed because the api-key side is unconfigured.
    var g = try Gate.init(testing.allocator, .{
        .auth_mode = .either,
        .token = "b3arer",
        .allow_when_unconfigured = true,
    });
    defer g.deinit();
    var r = router.Router.init(testing.allocator);
    defer r.deinit();
    try r.use(g.middleware());
    try r.get("/t", hHello);
    var buf: [1024]u8 = undefined;
    try expectStatus(runWire(&r, wire("GET", "/t", ""), &buf), "401");
    try expectStatus(runWire(&r, wire("GET", "/t", "X-Api-Key: anything\r\n"), &buf), "401");
    try expectStatus(runWire(&r, wire("GET", "/t", "Authorization: Bearer b3arer\r\n"), &buf), "200");
}

// ── tests: HTTP Basic, key sources, cookies (echo parity) ───────

test "basicCredentialsOf: RFC 7617 shapes, split at the FIRST colon, malformed is null" {
    var out: [64]u8 = undefined;
    const c = basicCredentialsOf("Basic YWxpY2U6czNjcmV0", &out).?;
    try testing.expectEqualStrings("alice", c.user);
    try testing.expectEqualStrings("s3cret", c.password);
    // scheme case-insensitive, outer blanks tolerated, extra blanks before the credential too
    try testing.expectEqualStrings("alice", basicCredentialsOf("  bAsIc   YWxpY2U6czNjcmV0 \t", &out).?.user);
    // a password may hold colons
    const k = basicCredentialsOf("Basic Ym9iOnB3OndpdGg6Y29sb24=", &out).?;
    try testing.expectEqualStrings("bob", k.user);
    try testing.expectEqualStrings("pw:with:colon", k.password);
    // empty password is a credential (the colon is there)
    try testing.expectEqualStrings("", basicCredentialsOf("Basic YWxpY2U6", &out).?.password);
    // nulls: other scheme, no colon, bad base64, bad padding, no credential, tab separator, too long
    try testing.expectEqual(@as(?BasicCredentials, null), basicCredentialsOf("Bearer YWxpY2U6czNjcmV0", &out));
    try testing.expectEqual(@as(?BasicCredentials, null), basicCredentialsOf("Basic bm9jb2xvbg==", &out));
    try testing.expectEqual(@as(?BasicCredentials, null), basicCredentialsOf("Basic !!!!", &out));
    try testing.expectEqual(@as(?BasicCredentials, null), basicCredentialsOf("Basic YWxpY2U6czNjcmV0=", &out));
    try testing.expectEqual(@as(?BasicCredentials, null), basicCredentialsOf("Basic Ym9iOnB3OndpdGg6Y29sb24", &out));
    try testing.expectEqual(@as(?BasicCredentials, null), basicCredentialsOf("Basic ", &out));
    try testing.expectEqual(@as(?BasicCredentials, null), basicCredentialsOf("Basic\tYWxpY2U6czNjcmV0", &out));
    try testing.expectEqual(@as(?BasicCredentials, null), basicCredentialsOf("Basicx YWxpY2U6czNjcmV0", &out));
    var tiny: [4]u8 = undefined;
    try testing.expectEqual(@as(?BasicCredentials, null), basicCredentialsOf("Basic YWxpY2U6czNjcmV0", &tiny));
}

test "verifyBasic: constant-time pair compare; wrong password / wrong user / swapped / none are denied" {
    var g = try Gate.init(testing.allocator, .{
        .auth_mode = .basic,
        .basic_users = &.{.{ .user = "alice", .password = "s3cret" }},
    });
    defer g.deinit();
    try testing.expectEqual(Gate.Verdict.ok_basic, g.verifyBasic(.{ .user = "alice", .password = "s3cret" }));
    try testing.expectEqual(Gate.Verdict.denied, g.verifyBasic(.{ .user = "alice", .password = "s3creT" }));
    try testing.expectEqual(Gate.Verdict.denied, g.verifyBasic(.{ .user = "alicf", .password = "s3cret" }));
    try testing.expectEqual(Gate.Verdict.denied, g.verifyBasic(.{ .user = "s3cret", .password = "alice" }));
    try testing.expectEqual(Gate.Verdict.denied, g.verifyBasic(.{ .user = "", .password = "" }));
    try testing.expectEqual(Gate.Verdict.denied, g.verifyBasic(null));
}

fn basicDyn(_: ?*anyopaque, user: []const u8, password: []const u8) bool {
    return secretEqual(user, "dyn") and secretEqual(password, "pw");
}

test "verifyBasic: open plane only when opted in; unconfigured fails closed; a verifier closes it" {
    var closed = try Gate.init(testing.allocator, .{ .auth_mode = .basic });
    defer closed.deinit();
    try testing.expectEqual(Gate.Verdict.denied, closed.verifyBasic(null));
    var open = try Gate.init(testing.allocator, .{ .auth_mode = .basic, .allow_when_unconfigured = true });
    defer open.deinit();
    try testing.expectEqual(Gate.Verdict.ok_open, open.verifyBasic(null));
    var v = try Gate.init(testing.allocator, .{
        .auth_mode = .basic,
        .allow_when_unconfigured = true,
        .basic_verify = basicDyn,
    });
    defer v.deinit();
    try testing.expectEqual(Gate.Verdict.denied, v.verifyBasic(.{ .user = "x", .password = "y" }));
    try testing.expectEqual(Gate.Verdict.ok_basic, v.verifyBasic(.{ .user = "dyn", .password = "pw" }));
}

test "basic rotation: basic_users + addBasicUser/removeBasicUser, idempotent" {
    var g = try Gate.init(testing.allocator, .{
        .auth_mode = .basic,
        .basic_users = &.{
            .{ .user = "a", .password = "1" },
            .{ .user = "a", .password = "1" },
        },
    });
    defer g.deinit();
    try testing.expectEqual(@as(usize, 1), g.basicCount());
    try g.addBasicUser("b", "2");
    try g.addBasicUser("b", "2");
    try testing.expectEqual(@as(usize, 2), g.basicCount());
    try testing.expectEqual(Gate.Verdict.ok_basic, g.verifyBasic(.{ .user = "b", .password = "2" }));
    g.removeBasicUser("a", "1");
    try testing.expectEqual(Gate.Verdict.denied, g.verifyBasic(.{ .user = "a", .password = "1" }));
    try testing.expectEqual(Gate.Verdict.ok_basic, g.verifyBasic(.{ .user = "b", .password = "2" }));
}

fn hBasicIdentity(ctx: *router.Ctx) anyerror!void {
    const id = identityOf(ctx) orelse return error.NoIdentity;
    try testing.expectEqual(Identity.Scheme.basic, id.scheme);
    try ctx.res.writeAll("basic-ok");
}

test "middleware basic: wire goldens — 401 + Basic challenge (default and custom realm), valid pair 200 + basic identity" {
    var sink: Sink = .{};
    var g = try Gate.init(testing.allocator, .{
        .auth_mode = .basic,
        .basic_users = &.{.{ .user = "alice", .password = "s3cret" }},
        .on_audit = Sink.hook,
        .on_audit_ctx = &sink,
    });
    defer g.deinit();
    var r = router.Router.init(testing.allocator);
    defer r.deinit();
    try r.use(g.middleware());
    try r.get("/t", hBasicIdentity);
    var buf: [1024]u8 = undefined;

    const ok = runWire(&r, wire("GET", "/t", "Authorization: Basic YWxpY2U6czNjcmV0\r\n"), &buf);
    try expectStatus(ok, "200");
    try testing.expectEqualStrings("basic-ok", bodyOf(ok));

    const miss = runWire(&r, wire("GET", "/t", ""), &buf);
    try expectStatus(miss, "401");
    try expectHeaderLine(miss, "WWW-Authenticate: Basic realm=\"Restricted\"");
    try testing.expectEqualStrings("Unauthorized\n", bodyOf(miss));
    try testing.expectEqual(@as(usize, 1), sink.len);
    try testing.expect(!sink.recs[0].authed);

    // wrong password, a Bearer header, malformed base64: all 401
    try expectStatus(runWire(&r, wire("GET", "/t", "Authorization: Basic YWxpY2U6czNjcmVU\r\n"), &buf), "401");
    try expectStatus(runWire(&r, wire("GET", "/t", "Authorization: Bearer YWxpY2U6czNjcmV0\r\n"), &buf), "401");
    try expectStatus(runWire(&r, wire("GET", "/t", "Authorization: Basic ***\r\n"), &buf), "401");

    var g2 = try Gate.init(testing.allocator, .{
        .auth_mode = .basic,
        .realm = "ops",
        .basic_users = &.{.{ .user = "alice", .password = "s3cret" }},
    });
    defer g2.deinit();
    var r2 = router.Router.init(testing.allocator);
    defer r2.deinit();
    try r2.use(g2.middleware());
    try r2.get("/t", hBasicIdentity);
    try expectHeaderLine(runWire(&r2, wire("GET", "/t", ""), &buf), "WWW-Authenticate: Basic realm=\"ops\"");
}

test "middleware basic: protect=.mutations and the audit hook work for Basic too" {
    var sink: Sink = .{};
    var g = try Gate.init(testing.allocator, .{
        .auth_mode = .basic,
        .protect = .mutations,
        .basic_users = &.{.{ .user = "alice", .password = "s3cret" }},
        .on_audit = Sink.hook,
        .on_audit_ctx = &sink,
    });
    defer g.deinit();
    var r = router.Router.init(testing.allocator);
    defer r.deinit();
    try r.use(g.middleware());
    try r.get("/t", hHello);
    try r.post("/t", hHello);
    var buf: [1024]u8 = undefined;
    try expectStatus(runWire(&r, wire("GET", "/t", ""), &buf), "200");
    try expectStatus(runWire(&r, wire("POST", "/t", ""), &buf), "401");
    try expectStatus(runWire(&r, wire("POST", "/t", "Authorization: Basic YWxpY2U6czNjcmV0\r\n"), &buf), "200");
    try testing.expectEqual(@as(usize, 2), sink.len); // denial + authed mutation
    try testing.expect(sink.recs[1].authed);
}

test "middleware any: bearer, api key and Basic each admit; combined challenge" {
    var g = try Gate.init(testing.allocator, .{
        .auth_mode = .any,
        .token = "b3arer",
        .api_key = "ap1key",
        .basic_users = &.{.{ .user = "alice", .password = "s3cret" }},
    });
    defer g.deinit();
    var r = router.Router.init(testing.allocator);
    defer r.deinit();
    try r.use(g.middleware());
    try r.get("/t", hHello);
    var buf: [1024]u8 = undefined;
    try expectStatus(runWire(&r, wire("GET", "/t", "Authorization: Bearer b3arer\r\n"), &buf), "200");
    try expectStatus(runWire(&r, wire("GET", "/t", "X-Api-Key: ap1key\r\n"), &buf), "200");
    try expectStatus(runWire(&r, wire("GET", "/t", "Authorization: Basic YWxpY2U6czNjcmV0\r\n"), &buf), "200");
    const bad = runWire(&r, wire("GET", "/t", "Authorization: Basic YWxpY2U6czNjcmVU\r\nX-Api-Key: no\r\n"), &buf);
    try expectStatus(bad, "401");
    try expectHeaderLine(bad, "WWW-Authenticate: Bearer, Basic realm=\"Restricted\"");
    // a valid key beside a wrong Basic: the key admits
    try expectStatus(runWire(&r, wire("GET", "/t", "Authorization: Basic YWxpY2U6czNjcmVU\r\nX-Api-Key: ap1key\r\n"), &buf), "200");
    // one configured scheme keeps the plane closed under allow_when_unconfigured
    var g2 = try Gate.init(testing.allocator, .{
        .auth_mode = .any,
        .allow_when_unconfigured = true,
        .basic_users = &.{.{ .user = "alice", .password = "s3cret" }},
        .realm = "r",
    });
    defer g2.deinit();
    var r2 = router.Router.init(testing.allocator);
    defer r2.deinit();
    try r2.use(g2.middleware());
    try r2.get("/t", hHello);
    const closed = runWire(&r2, wire("GET", "/t", ""), &buf);
    try expectStatus(closed, "401");
    try expectHeaderLine(closed, "WWW-Authenticate: Bearer realm=\"r\", Basic realm=\"r\"");
}

fn hWhoAmI(ctx: *router.Ctx) anyerror!void {
    const id = identityOf(ctx) orelse return ctx.res.writeAll("anon");
    try ctx.res.writeAll(@tagName(id.scheme));
    try ctx.res.writeAll(":");
    try ctx.res.writeAll(id.user);
}

fn anyUserWithPw(_: ?*anyopaque, _: []const u8, password: []const u8) bool {
    return secretEqual(password, "pw");
}

test "Identity.user: the Basic user name, empty for other schemes, survives the zeroed decode buffer" {
    var g = try Gate.init(testing.allocator, .{
        .auth_mode = .any,
        .token = "b3arer",
        .basic_users = &.{.{ .user = "alice", .password = "s3cret" }},
        .basic_verify = anyUserWithPw,
    });
    defer g.deinit();
    var r = router.Router.init(testing.allocator);
    defer r.deinit();
    try r.use(g.middleware());
    try r.get("/t", hWhoAmI);
    var buf: [2048]u8 = undefined;
    try testing.expectEqualStrings("basic:alice", bodyOf(runWire(&r, wire("GET", "/t", "Authorization: Basic YWxpY2U6czNjcmV0\r\n"), &buf)));
    try testing.expectEqualStrings("bearer:", bodyOf(runWire(&r, wire("GET", "/t", "Authorization: Bearer b3arer\r\n"), &buf)));
    // Via the verifier, and a user name of 400 bytes (the decode buffer's
    // size class): copied whole.
    const long = runWire(&r, wire("GET", "/t", "Authorization: Basic dXV1dXV1dXV1dXV1dXV1dXV1dXV1dXV1dXV1dXV1dXV1dXV1dXV1dXV1dXV1dXV1dXV1dXV1dXV1dXV1dXV1dXV1dXV1dXV1dXV1dXV1dXV1dXV1dXV1dXV1dXV1dXV1dXV1dXV1dXV1dXV1dXV1dXV1dXV1dXV1dXV1dXV1dXV1dXV1dXV1dXV1dXV1dXV1dXV1dXV1dXV1dXV1dXV1dXV1dXV1dXV1dXV1dXV1dXV1dXV1dXV1dXV1dXV1dXV1dXV1dXV1dXV1dXV1dXV1dXV1dXV1dXV1dXV1dXV1dXV1dXV1dXV1dXV1dXV1dXV1dXV1dXV1dXV1dXV1dXV1dXV1dXV1dXV1dXV1dXV1dXV1dXV1dXV1dXV1dXV1dXV1dXV1dXV1dXV1dXV1dXV1dXV1dXV1dXV1dXV1dXV1dXV1dXV1dXV1dXV1dXV1dXV1dXV1dXV1dXV1dXV1dXV1dXV1dXV1dXV1dXV1dXV1dXV1dXV1dXV1dXV1dXV1dXV1dXV1dXV1dXV1dXV1dXV1dTpwdw==\r\n"), &buf);
    try expectStatus(long, "200");
    try testing.expectEqualStrings("basic:" ++ "uuuuuuuuuuuuuuuuuuuuuuuuuuuuuuuuuuuuuuuuuuuuuuuuuuuuuuuuuuuuuuuuuuuuuuuuuuuuuuuuuuuuuuuuuuuuuuuuuuuuuuuuuuuuuuuuuuuuuuuuuuuuuuuuuuuuuuuuuuuuuuuuuuuuuuuuuuuuuuuuuuuuuuuuuuuuuuuuuuuuuuuuuuuuuuuuuuuuuuuuuuuuuuuuuuuuuuuuuuuuuuuuuuuuuuuuuuuuuuuuuuuuuuuuuuuuuuuuuuuuuuuuuuuuuuuuuuuuuuuuuuuuuuuuuuuuuuuuuuuuuuuuuuuuuuuuuuuuuuuuuuuuuuuuuuuuuuuuuuuuuuuuuuuuuuuuuuuuuuuuuuuuuuuuuuuuuuuuuuuuuuuuuuuuuuuuuuuuuuuu", bodyOf(long));
    // The empty user RFC 7617 allows.
    try testing.expectEqualStrings("basic:", bodyOf(runWire(&r, wire("GET", "/t", "Authorization: Basic OnB3\r\n"), &buf)));

    var gb = try Gate.init(testing.allocator, .{
        .auth_mode = .basic,
        .basic_users = &.{.{ .user = "alice", .password = "s3cret" }},
    });
    defer gb.deinit();
    var rb = router.Router.init(testing.allocator);
    defer rb.deinit();
    try rb.use(gb.middleware());
    try rb.get("/t", hWhoAmI);
    try testing.expectEqualStrings("basic:alice", bodyOf(runWire(&rb, wire("GET", "/t", "Authorization: Basic YWxpY2U6czNjcmV0\r\n"), &buf)));
}

test "credentials_optional: nothing presented passes without Identity; a bad credential is still 401" {
    var sink: Sink = .{};
    var g = try Gate.init(testing.allocator, .{
        .auth_mode = .any,
        .token = "b3arer",
        .api_key = "ap1key",
        .basic_users = &.{.{ .user = "alice", .password = "s3cret" }},
        .credentials_optional = true,
        .on_audit = Sink.hook,
        .on_audit_ctx = &sink,
    });
    defer g.deinit();
    var r = router.Router.init(testing.allocator);
    defer r.deinit();
    try r.use(g.middleware());
    try r.get("/t", hWhoAmI);
    try r.post("/t", hWhoAmI);
    var buf: [1024]u8 = undefined;

    // Nothing presented: the handler runs anonymously, nothing is audited.
    const anon = runWire(&r, wire("GET", "/t", ""), &buf);
    try expectStatus(anon, "200");
    try testing.expectEqualStrings("anon", bodyOf(anon));
    try testing.expectEqualStrings("anon", bodyOf(runWire(&r, wire("POST", "/t", ""), &buf)));
    try testing.expectEqual(@as(usize, 0), sink.len);
    // Valid credentials attach the Identity as before.
    try testing.expectEqualStrings("bearer:", bodyOf(runWire(&r, wire("GET", "/t", "Authorization: Bearer b3arer\r\n"), &buf)));
    try testing.expectEqualStrings("api_key:", bodyOf(runWire(&r, wire("GET", "/t", "X-Api-Key: ap1key\r\n"), &buf)));
    try testing.expectEqualStrings("basic:alice", bodyOf(runWire(&r, wire("GET", "/t", "Authorization: Basic YWxpY2U6czNjcmV0\r\n"), &buf)));
    // Anything presented that does not pass: 401, audited.
    inline for ([_][]const u8{
        "Authorization: Bearer wrong\r\n",
        "Authorization: Basic YWxpY2U6czNjcmVU\r\n", // wrong password
        "Authorization: Basic ***\r\n", // malformed
        "Authorization: Digest x\r\n", // another scheme
        "Authorization:\r\n", // empty
        "X-Api-Key: nope\r\n",
        "Authorization: Bearer b3arer\r\nAuthorization: Bearer b3arer\r\n", // repeated
    }) |h| try expectStatus(runWire(&r, wire("POST", "/t", h), &buf), "401");
    try testing.expect(sink.len >= 1);
    for (sink.recs[0..sink.len]) |rec| try testing.expect(!rec.authed);

    // Off (the default): nothing presented is a 401.
    var g2 = try Gate.init(testing.allocator, .{ .token = "b3arer" });
    defer g2.deinit();
    var r2 = router.Router.init(testing.allocator);
    defer r2.deinit();
    try r2.use(g2.middleware());
    try r2.get("/t", hWhoAmI);
    try expectStatus(runWire(&r2, wire("GET", "/t", ""), &buf), "401");

    // A mode that reads only keys ignores an Authorization header: with the
    // key absent the request is anonymous.
    var g3 = try Gate.init(testing.allocator, .{ .auth_mode = .api_key, .api_key = "ap1key", .credentials_optional = true });
    defer g3.deinit();
    var r3 = router.Router.init(testing.allocator);
    defer r3.deinit();
    try r3.use(g3.middleware());
    try r3.get("/t", hWhoAmI);
    try testing.expectEqualStrings("anon", bodyOf(runWire(&r3, wire("GET", "/t", "Authorization: Bearer x\r\n"), &buf)));
    try expectStatus(runWire(&r3, wire("GET", "/t", "X-Api-Key: nope\r\n"), &buf), "401");
}

test "credentials_optional per mode: what counts as a credential follows what the mode reads (delta audit 2026-11-05)" {
    var buf: [1024]u8 = undefined;
    // .bearer: only Authorization is read; any value there is a credential.
    {
        var g = try Gate.init(testing.allocator, .{ .token = "b3arer", .credentials_optional = true });
        defer g.deinit();
        var r = router.Router.init(testing.allocator);
        defer r.deinit();
        try r.use(g.middleware());
        try r.post("/t", hWhoAmI);
        try testing.expectEqualStrings("anon", bodyOf(runWire(&r, wire("POST", "/t", "X-Api-Key: x\r\n"), &buf)));
        try testing.expectEqualStrings("bearer:", bodyOf(runWire(&r, wire("POST", "/t", "Authorization: Bearer b3arer\r\n"), &buf)));
        try expectStatus(runWire(&r, wire("POST", "/t", "Authorization: Bearer nope\r\n"), &buf), "401");
        try expectStatus(runWire(&r, wire("POST", "/t", "Authorization: Basic YTpi\r\n"), &buf), "401");
    }
    // .basic: Authorization is read, API-key headers are not.
    {
        var g = try Gate.init(testing.allocator, .{
            .auth_mode = .basic,
            .basic_users = &.{.{ .user = "alice", .password = "s3cret" }},
            .credentials_optional = true,
        });
        defer g.deinit();
        var r = router.Router.init(testing.allocator);
        defer r.deinit();
        try r.use(g.middleware());
        try r.post("/t", hWhoAmI);
        try testing.expectEqualStrings("anon", bodyOf(runWire(&r, wire("POST", "/t", "X-Api-Key: x\r\n"), &buf)));
        try expectStatus(runWire(&r, wire("POST", "/t", "Authorization: Bearer b3arer\r\n"), &buf), "401");
        try expectStatus(runWire(&r, wire("POST", "/t", "Authorization: Basic YWxpY2U6czNjcmVU\r\n"), &buf), "401");
    }
    // .either: Authorization and the key sources are read.
    {
        var g = try Gate.init(testing.allocator, .{
            .auth_mode = .either,
            .token = "b3arer",
            .api_key = "ap1key",
            .credentials_optional = true,
        });
        defer g.deinit();
        var r = router.Router.init(testing.allocator);
        defer r.deinit();
        try r.use(g.middleware());
        try r.post("/t", hWhoAmI);
        try testing.expectEqualStrings("anon", bodyOf(runWire(&r, wire("POST", "/t", ""), &buf)));
        try expectStatus(runWire(&r, wire("POST", "/t", "Authorization: Bearer nope\r\n"), &buf), "401");
        try expectStatus(runWire(&r, wire("POST", "/t", "X-Api-Key: nope\r\n"), &buf), "401");
    }
    // Key sources: a header present without its prefix, and a wrong cookie
    // or query value, are credentials that fail; an empty header is missing.
    {
        var g = try Gate.init(testing.allocator, .{
            .auth_mode = .api_key,
            .api_key = "ap1key",
            .api_key_sources = &.{
                .{ .kind = .header, .name = "Authorization", .prefix = "ApiKey " },
                .{ .kind = .header, .name = "X-Company-Key" },
                .{ .kind = .cookie, .name = "session" },
                .{ .kind = .query, .name = "k" },
            },
            .credentials_optional = true,
        });
        defer g.deinit();
        var r = router.Router.init(testing.allocator);
        defer r.deinit();
        try r.use(g.middleware());
        try r.post("/t", hWhoAmI);
        try testing.expectEqualStrings("anon", bodyOf(runWire(&r, wire("POST", "/t", "Cookie: other=1\r\n"), &buf)));
        try expectStatus(runWire(&r, wire("POST", "/t", "Authorization: Bearer x\r\n"), &buf), "401"); // present, no prefix
        try testing.expectEqualStrings("anon", bodyOf(runWire(&r, wire("POST", "/t", "X-Company-Key:\r\n"), &buf))); // empty = missing (2026-11-07)
        try expectStatus(runWire(&r, wire("POST", "/t", "Cookie: session=nope\r\n"), &buf), "401");
        try expectStatus(runWire(&r, wire("POST", "/t?k=nope", ""), &buf), "401");
        try testing.expectEqualStrings("api_key:", bodyOf(runWire(&r, wire("POST", "/t", "Cookie: session=ap1key\r\n"), &buf)));
        try testing.expectEqualStrings("api_key:", bodyOf(runWire(&r, wire("POST", "/t?k=ap1key", ""), &buf)));
        try testing.expectEqualStrings("api_key:", bodyOf(runWire(&r, wire("POST", "/t", "Authorization: ApiKey ap1key\r\n"), &buf)));
    }
}

test "Identity.user: an open Basic plane names nobody, even when a Basic header is sent (delta audit 2026-11-05)" {
    var g = try Gate.init(testing.allocator, .{ .auth_mode = .basic, .allow_when_unconfigured = true });
    defer g.deinit();
    var r = router.Router.init(testing.allocator);
    defer r.deinit();
    try r.use(g.middleware());
    try r.post("/t", hWhoAmI);
    var buf: [1024]u8 = undefined;
    try testing.expectEqualStrings("open:", bodyOf(runWire(&r, wire("POST", "/t", "Authorization: Basic YWxpY2U6czNjcmV0\r\n"), &buf)));
    try testing.expectEqualStrings("open:", bodyOf(runWire(&r, wire("POST", "/t", ""), &buf)));
}

test "cookieValue: exact name, trims, strips one pair of quotes, no decoding, skips junk pairs" {
    // `cookies.find`: every `;` ends a pair, quoted or not (Go
    // net/http, browsers; the cookie-sandwich fix), so a quoted `;` cuts the value.
    try testing.expectEqualStrings("\"x", cookieValue("a=1; sid=\"x;y\"; b=2", "sid").?);
    try testing.expectEqualStrings("abc", cookieValue("sid=abc", "sid").?);
    try testing.expectEqualStrings("abc", cookieValue("a=1; sid=abc; b=2", "sid").?);
    try testing.expectEqualStrings("abc", cookieValue("a=1;\tsid = \"abc\" ;b=2", "sid").?);
    try testing.expectEqualStrings("a%20b", cookieValue("sid=a%20b", "sid").?);
    try testing.expectEqualStrings("x=y", cookieValue("sid=x=y", "sid").?);
    try testing.expectEqualStrings("first", cookieValue("sid=first; sid=second", "sid").?);
    try testing.expectEqualStrings("", cookieValue("sid=", "sid").?);
    try testing.expectEqual(@as(?[]const u8, null), cookieValue("Sid=abc", "sid")); // case-sensitive
    try testing.expectEqual(@as(?[]const u8, null), cookieValue("xsid=abc; sidx=abc", "sid"));
    try testing.expectEqualStrings("", cookieValue("sid", "sid").?); // no '=': empty value (cookies.find)
    try testing.expectEqual(@as(?[]const u8, null), cookieValue(";;;=;", "sid"));
}

test "middleware key sources: header(prefix), query and cookie in order; first PRESENT source decides" {
    var g = try Gate.init(testing.allocator, .{
        .auth_mode = .api_key,
        .api_key = "sekret",
        .api_key_sources = &.{
            .{ .kind = .header, .name = "Authorization", .prefix = "Token " },
            .{ .kind = .query, .name = "api_key" },
            .{ .kind = .cookie, .name = "session" },
        },
    });
    defer g.deinit();
    var r = router.Router.init(testing.allocator);
    defer r.deinit();
    try r.use(g.middleware());
    try r.get("/t", hHello);
    var buf: [1024]u8 = undefined;

    try expectStatus(runWire(&r, wire("GET", "/t", "Authorization: Token sekret\r\n"), &buf), "200");
    try expectStatus(runWire(&r, wire("GET", "/t", "Authorization: token sekret\r\n"), &buf), "200"); // prefix is case-insensitive
    try expectStatus(runWire(&r, wire("GET", "/t?api_key=sekret", ""), &buf), "200");
    try expectStatus(runWire(&r, wire("GET", "/t", "Cookie: a=1; session=sekret\r\n"), &buf), "200");
    // several Cookie field lines (HTTP/2 style): the name is found on the second
    try expectStatus(runWire(&r, wire("GET", "/t", "Cookie: a=1\r\nCookie: session=sekret\r\n"), &buf), "200");
    // a header WITHOUT the prefix is absent, so the query is consulted
    try expectStatus(runWire(&r, wire("GET", "/t?api_key=sekret", "Authorization: Bearer nope\r\n"), &buf), "200");
    // a wrong value in the first present source is not rescued by a later valid one
    try expectStatus(runWire(&r, wire("GET", "/t?api_key=sekret", "Authorization: Token wrong\r\n"), &buf), "401");
    try expectStatus(runWire(&r, wire("GET", "/t", "Cookie: session=wrong\r\n"), &buf), "401");
    try expectStatus(runWire(&r, wire("GET", "/t", "Cookie: session=\r\n"), &buf), "401"); // empty = absent
    try expectStatus(runWire(&r, wire("GET", "/t", "Cookie: sessionx=sekret\r\n"), &buf), "401");
    // X-Api-Key is not a configured source any more (sources replace the legacy options)
    try expectStatus(runWire(&r, wire("GET", "/t", "X-Api-Key: sekret\r\n"), &buf), "401");
}

test "init: api_key_sources copied (caller buffers may die) and freed on every allocation failure" {
    var name_buf = "session".*;
    var g = try Gate.init(testing.allocator, .{
        .auth_mode = .api_key,
        .api_key = "k",
        .api_key_sources = &.{.{ .kind = .cookie, .name = &name_buf }},
        .basic_users = &.{.{ .user = "u", .password = "p" }},
        .realm = "x",
    });
    @memset(&name_buf, 'z');
    try testing.expectEqualStrings("session", g.key_sources[0].name);
    g.deinit();

    const opts: Options = .{
        .auth_mode = .any,
        .api_key_sources = &.{ .{ .kind = .cookie, .name = "s" }, .{ .kind = .query, .name = "q" } },
        .basic_users = &.{.{ .user = "u", .password = "p" }},
    };
    var fa = testing.FailingAllocator.init(testing.allocator, .{});
    var probe = try Gate.init(fa.allocator(), opts);
    probe.deinit();
    const n = fa.alloc_index;
    var i: usize = 0;
    while (i < n) : (i += 1) {
        var f = testing.FailingAllocator.init(testing.allocator, .{ .fail_index = i });
        try testing.expectError(error.OutOfMemory, Gate.init(f.allocator(), opts));
    }
}

// Basic header parsing: header blocks, the same framing as `bearer_seeds`.
const basic_seeds = [_]struct { seed: []const u8, found: bool }{
    .{ .seed = seed("Authorization: Basic YWxpY2U6czNjcmV0\r\n"), .found = true },
    .{ .seed = seed("authorization: bASIC YWxpY2U6czNjcmV0\r\n"), .found = true },
    .{ .seed = seed("Authorization:  Basic   YWxpY2U6czNjcmV0  \r\n"), .found = true },
    .{ .seed = seed("Host: h\r\nAuthorization: Basic Ym9iOnB3OndpdGg6Y29sb24=\r\n"), .found = true },
    .{ .seed = seed("Authorization: Basic YWxpY2U6\r\n"), .found = true }, // empty password
    .{ .seed = seed("Authorization: Basic bm9jb2xvbg==\r\n"), .found = false }, // no colon
    .{ .seed = seed("Authorization: Basic YWxpY2U6czNjcmV0=\r\n"), .found = false }, // bad padding
    .{ .seed = seed("Authorization: Basic Ym9iOnB3OndpdGg6Y29sb24\r\n"), .found = false }, // padding stripped
    .{ .seed = seed("Authorization: Basic \xff\xfe\xfd\r\n"), .found = false },
    .{ .seed = seed("Authorization: Basic\r\n"), .found = false },
    .{ .seed = seed("Authorization: Basic\tYWxpY2U6czNjcmV0\r\n"), .found = false },
    .{ .seed = seed("Authorization: Bearer YWxpY2U6czNjcmV0\r\n"), .found = false },
    .{ .seed = seed("Proxy-Authorization: Basic YWxpY2U6czNjcmV0\r\n"), .found = false },
    .{ .seed = seed("Authorization: Basic YWxpY2U6czNjcmV0"), .found = true }, // no CRLF
    .{ .seed = seed("Host: h\r\n"), .found = false },
    .{ .seed = seed("\r\n"), .found = false },
};
const basic_corpus = blk: {
    var c: [basic_seeds.len][]const u8 = undefined;
    for (basic_seeds, 0..) |b, i| c[i] = b.seed;
    break :blk c;
};
const BasicMark = fz.Marker(enum { absent, found });

test "fuzz basic credentials never panic" {
    try testing.fuzz({}, fuzzBasicCredentialsSmith, .{ .corpus = &basic_corpus });
}

test "fuzz driver: AAA_GATE_FUZZ (basic credentials)" {
    try fz.fuzz_driver.run(fuzzBasicCredentials, .{ .prefix = "AAA_GATE_FUZZ", .name = "aaa-gate-basic" });
}

test "fuzz harness: basic credentials, 300 seeds, reaches every outcome" {
    try BasicMark.reach(fuzzBasicCredentials, "aaa-gate-basic", 300);
}

fn fuzzBasicCredentialsSmith(_: void, smith: *std.testing.Smith) !void {
    var script: [fz.script_cap]u8 = undefined;
    const n = smith.slice(&script);
    try fz.runFrom(fuzzBasicCredentials, smith, script[0..n]);
}

fn fuzzBasicCredentials(comptime S: type, smith: *S, gpa: std.mem.Allocator) anyerror!void {
    var buf: [256]u8 = undefined;
    const len: usize = fz.drawInput(S, smith, &buf, &basic_corpus);
    var body: http.Server.RequestBody = .{ .none = .fixed("") };
    const req = fuzzRequest(buf[0..len], "", &body);
    var out: [basic_credentials_max]u8 = undefined;
    const c = basicPresented(&req, &out) orelse {
        BasicMark.mark(.absent);
        return;
    };
    // The user never holds the separator; both halves live inside `out`.
    try testing.expect(std.mem.findScalar(u8, c.user, ':') == null);
    try testing.expect(@intFromPtr(c.password.ptr) + c.password.len <= @intFromPtr(&out) + out.len);
    // The decision half must also be total on whatever came out.
    var g = try Gate.init(gpa, .{ .auth_mode = .basic, .basic_users = &.{.{ .user = "alice", .password = "s3cret" }} });
    defer g.deinit();
    _ = g.verifyBasic(c);
    BasicMark.mark(.found);
}

test "corpus: every basic seed reaches basicPresented and the found/absent split is pinned" {
    for (basic_seeds) |b| {
        var smith: std.testing.Smith = .{ .in = b.seed };
        var buf: [256]u8 = undefined;
        const len: usize = smith.slice(&buf);
        try testing.expect(len != 0);
        var body: http.Server.RequestBody = .{ .none = .fixed("") };
        const req = fuzzRequest(buf[0..len], "", &body);
        var out: [basic_credentials_max]u8 = undefined;
        try testing.expectEqual(b.found, basicPresented(&req, &out) != null);
    }
}

// Cookie extraction through the gate's source list: header blocks with
// `Cookie` lines, one or several.
const cookie_seeds = [_][]const u8{
    seed("Cookie: session=abc\r\n"),
    seed("Cookie: a=1; session=abc; b=2\r\n"),
    seed("cookie: session=\"abc\"\r\n"),
    seed("Cookie: a=1\r\nCookie: session=abc\r\n"), // second field line
    seed("Cookie: session=first; session=second\r\n"),
    seed("Cookie: session=\r\n"), // empty: absent
    seed("Cookie: session =  abc \r\n"),
    seed("Cookie: sessionx=abc\r\n"),
    seed("Cookie: Session=abc\r\n"),
    seed("Cookie: session\r\n"), // no '='
    seed("Cookie: ;;;===;\r\n"),
    seed("Cookie: session=\xff\xfe;\r\n"),
    seed("Cookie: session=abc"), // no CRLF
    seed("Host: h\r\n"),
    seed("\r\n"),
};
const CookieMark = fz.Marker(enum { absent, found });

test "fuzz cookie key extraction never panics" {
    try testing.fuzz({}, fuzzCookieKeySmith, .{ .corpus = &cookie_seeds });
}

test "fuzz driver: AAA_GATE_FUZZ (cookie key)" {
    try fz.fuzz_driver.run(fuzzCookieKey, .{ .prefix = "AAA_GATE_FUZZ", .name = "aaa-gate-cookie" });
}

test "fuzz harness: cookie key, 300 seeds, reaches every outcome" {
    try CookieMark.reach(fuzzCookieKey, "aaa-gate-cookie", 300);
}

fn fuzzCookieKeySmith(_: void, smith: *std.testing.Smith) !void {
    var script: [fz.script_cap]u8 = undefined;
    const n = smith.slice(&script);
    try fz.runFrom(fuzzCookieKey, smith, script[0..n]);
}

fn fuzzCookieKey(comptime S: type, smith: *S, gpa: std.mem.Allocator) anyerror!void {
    var buf: [256]u8 = undefined;
    const len: usize = fz.drawInput(S, smith, &buf, &cookie_seeds);
    // A US octet divides the header block from the query string, as for the
    // api-key harness, so cookie and query sources are exercised together.
    const split: usize = fuzzSplitAt(buf[0..len]);
    var body: http.Server.RequestBody = .{ .none = .fixed("") };
    const req = fuzzRequest(buf[0..split], buf[@min(split + 1, len)..len], &body);
    var g = try Gate.init(gpa, .{
        .auth_mode = .api_key,
        .api_key_sources = &.{
            .{ .kind = .cookie, .name = "session" },
            .{ .kind = .query, .name = "api_key" },
        },
    });
    defer g.deinit();
    const k = apiKeyPresented(&g, &req) orelse {
        CookieMark.mark(.absent);
        return;
    };
    try testing.expect(k.len != 0);
    try testing.expect(k[0] != ' ' and k[0] != '\t' and k[k.len - 1] != ' ' and k[k.len - 1] != '\t');
    CookieMark.mark(.found);
}

test "corpus: every cookie seed reaches the extractor and the found/absent split is pinned" {
    const expect_found = [_]bool{ true, true, true, true, true, false, true, false, false, false, false, true, true, false, false };
    var g = try Gate.init(testing.allocator, .{
        .auth_mode = .api_key,
        .api_key_sources = &.{.{ .kind = .cookie, .name = "session" }},
    });
    defer g.deinit();
    for (cookie_seeds, expect_found) |sd, want| {
        var smith: std.testing.Smith = .{ .in = sd };
        var buf: [256]u8 = undefined;
        const len: usize = smith.slice(&buf);
        try testing.expect(len != 0);
        var body: http.Server.RequestBody = .{ .none = .fixed("") };
        const req = fuzzRequest(buf[0..len], "", &body);
        try testing.expectEqual(want, apiKeyPresented(&g, &req) != null);
    }
}

// ── audit: tests asked for by mutation survivors ──────────────────

test "basicFingerprint: the user/password boundary is part of the digest" {
    // Without the ':' separator ("a","bc") and ("ab","c") hash the same bytes.
    var g = try Gate.init(testing.allocator, .{ .auth_mode = .basic, .basic_users = &.{.{ .user = "a", .password = "bc" }} });
    defer g.deinit();
    try testing.expectEqual(Gate.Verdict.ok_basic, g.verifyBasic(.{ .user = "a", .password = "bc" }));
    try testing.expectEqual(Gate.Verdict.denied, g.verifyBasic(.{ .user = "ab", .password = "c" }));
    try testing.expect(!std.mem.eql(u8, &basicFingerprint("a", "bc"), &basicFingerprint("ab", "c")));
}

test "challenge: the exact WWW-Authenticate value for every mode, with and without a realm" {
    const Case = struct { mode: AuthMode, realm: ?[]const u8, want: []const u8 };
    const cases = [_]Case{
        .{ .mode = .bearer, .realm = null, .want = "Bearer" },
        .{ .mode = .bearer, .realm = "r", .want = "Bearer realm=\"r\"" },
        .{ .mode = .api_key, .realm = "r", .want = "Bearer realm=\"r\"" },
        .{ .mode = .either, .realm = null, .want = "Bearer" },
        .{ .mode = .basic, .realm = null, .want = "Basic realm=\"Restricted\"" },
        .{ .mode = .basic, .realm = "r", .want = "Basic realm=\"r\"" },
        .{ .mode = .any, .realm = null, .want = "Bearer, Basic realm=\"Restricted\"" },
        .{ .mode = .any, .realm = "r", .want = "Bearer realm=\"r\", Basic realm=\"r\"" },
    };
    for (cases) |c| {
        var g = try Gate.init(testing.allocator, .{ .auth_mode = c.mode, .realm = c.realm });
        defer g.deinit();
        try testing.expectEqualStrings(c.want, g.challenge);
    }
}

test "bearerTokenOf: a TAB around the whole value is trimmed like a space" {
    try testing.expectEqualStrings("x", bearerTokenOf("\tBearer x\t").?);
    try testing.expectEqualStrings("x", bearerTokenOf(" \t Bearer \t x \t ").?);
    var out: [32]u8 = undefined;
    const c = basicCredentialsOf("\tBasic \tYWxpY2U6czNjcmV0\t", &out).?;
    try testing.expectEqualStrings("alice", c.user);
}

test "key sources: blanks around the value and after the prefix are trimmed" {
    var g = try Gate.init(testing.allocator, .{
        .auth_mode = .api_key,
        .api_key = "sekret",
        .api_key_sources = &.{
            .{ .kind = .header, .name = "Authorization", .prefix = "Token " },
            .{ .kind = .header, .name = "X-Api-Key" },
        },
    });
    defer g.deinit();
    var r = router.Router.init(testing.allocator);
    defer r.deinit();
    try r.use(g.middleware());
    try r.get("/t", hHello);
    var buf: [1024]u8 = undefined;
    // two blanks after the prefix: the second one is not part of the key
    try expectStatus(runWire(&r, wire("GET", "/t", "Authorization: Token  \t sekret\r\n"), &buf), "200");
    try expectStatus(runWire(&r, wire("GET", "/t", "X-Api-Key: \t sekret \t\r\n"), &buf), "200");
    // a prefix and nothing after it is an absent key, not a wrong one: the next source decides
    try expectStatus(runWire(&r, wire("GET", "/t", "Authorization: Token \r\nX-Api-Key: sekret\r\n"), &buf), "200");
    try expectStatus(runWire(&r, wire("GET", "/t", "Authorization: Token\r\nX-Api-Key: sekret\r\n"), &buf), "200");
}

test "clientKeyFrom: a blank X-Real-IP (or XFF) falls through to the socket peer" {
    var buf: [client_key_len_max]u8 = undefined;
    const peer = std.Io.net.IpAddress.parseIp4("192.0.2.9", 1) catch unreachable;
    try testing.expectEqualStrings("192.0.2.9", clientKeyFrom(null, "  \t", peer, &buf));
    try testing.expectEqualStrings("192.0.2.9", clientKeyFrom(" , ", "", peer, &buf));
    try testing.expectEqualStrings("198.51.100.2", clientKeyFrom(null, "\t198.51.100.2", peer, &buf));
}

test "formatPeerKey: IPv6 keys are full zero-padded groups; only ::ffff:a.b.c.d is unmapped" {
    var buf: [client_key_len_max]u8 = undefined;
    const ip = std.Io.net.IpAddress;
    try testing.expectEqualStrings("2001:0db8:0000:0000:0000:0000:0000:0001", formatPeerKey(ip.parseIp6("2001:db8::1", 1) catch unreachable, &buf));
    try testing.expectEqualStrings("192.0.2.9", formatPeerKey(ip.parseIp6("::ffff:192.0.2.9", 1) catch unreachable, &buf));
    // bytes 10..11 = ff 00: not the mapped prefix
    try testing.expectEqualStrings("0000:0000:0000:0000:0000:ff00:0102:0304", formatPeerKey(ip.parseIp6("::ff00:102:304", 1) catch unreachable, &buf));
    // a non-zero byte just below the mapped marker (index 9)
    try testing.expectEqualStrings("0000:0000:0000:0000:0001:ffff:0102:0304", formatPeerKey(ip.parseIp6("0:0:0:0:1:ffff:102:304", 1) catch unreachable, &buf));
}

test "authorize: in .any / .either one configured scheme keeps the plane closed, whichever it is" {
    var r_buf: [1024]u8 = undefined;
    const Case = struct { mode: AuthMode, token: ?[]const u8 = null, key: ?[]const u8 = null, basic: bool = false, hdr: []const u8 };
    inline for (.{
        Case{ .mode = .any, .token = "tok", .hdr = "Authorization: Bearer tok\r\n" },
        Case{ .mode = .any, .key = "key", .hdr = "X-Api-Key: key\r\n" },
        Case{ .mode = .any, .basic = true, .hdr = "Authorization: Basic YWxpY2U6czNjcmV0\r\n" },
        Case{ .mode = .either, .key = "key", .hdr = "X-Api-Key: key\r\n" },
        Case{ .mode = .either, .token = "tok", .hdr = "Authorization: Bearer tok\r\n" },
    }) |c| {
        var g = try Gate.init(testing.allocator, .{
            .auth_mode = c.mode,
            .token = c.token,
            .api_key = c.key,
            .basic_users = @as([]const BasicUser, if (c.basic) &.{.{ .user = "alice", .password = "s3cret" }} else &.{}),
            .allow_when_unconfigured = true,
        });
        defer g.deinit();
        var r = router.Router.init(testing.allocator);
        defer r.deinit();
        try r.use(g.middleware());
        try r.get("/t", hHello);
        try expectStatus(runWire(&r, wire("GET", "/t", ""), &r_buf), "401");
        try expectStatus(runWire(&r, wire("GET", "/t", c.hdr), &r_buf), "200");
    }
}

fn hFlushThenBoom(ctx: *router.Ctx) anyerror!void {
    ctx.res.setStatus(201);
    try ctx.res.writeAll("partial");
    try ctx.res.flush();
    return error.Boom;
}

test "audit: a handler error AFTER the head went out is audited with the status that was sent" {
    var sink: Sink = .{};
    var g = try Gate.init(testing.allocator, .{ .token = "s3cr3t", .on_audit = Sink.hook, .on_audit_ctx = &sink });
    defer g.deinit();
    var r = router.Router.init(testing.allocator);
    defer r.deinit();
    try r.use(g.middleware());
    try r.post("/late", hFlushThenBoom);
    var buf: [1024]u8 = undefined;
    try expectStatus(runWire(&r, wire("POST", "/late", "Authorization: Bearer s3cr3t\r\n"), &buf), "201");
    try testing.expectEqual(@as(usize, 1), sink.len);
    try testing.expectEqual(@as(u16, 201), sink.recs[0].status);
}

fn outerSeesNoIdentity(state: ?*anyopaque, ctx: *router.Ctx, next: router.Next) anyerror!void {
    const flag: *bool = @ptrCast(@alignCast(state.?));
    try next.run(ctx);
    flag.* = identityOf(ctx) == null;
}

test "middleware: ctx.data is restored when the gate returns (an outer middleware sees no identity)" {
    var g = try Gate.init(testing.allocator, .{ .token = "s3cr3t" });
    defer g.deinit();
    var r = router.Router.init(testing.allocator);
    defer r.deinit();
    var seen_none = false;
    try r.use(.{ .state = &seen_none, .run = outerSeesNoIdentity });
    try r.use(g.middleware());
    try r.get("/t", hHello);
    var buf: [1024]u8 = undefined;
    try expectStatus(runWire(&r, wire("GET", "/t", "Authorization: Bearer s3cr3t\r\n"), &buf), "200");
    try testing.expect(seen_none);
}

var look_alike: Identity = .{ .scheme = .bearer, .user = "forged" };

fn outerForgesData(_: ?*anyopaque, ctx: *router.Ctx, next: router.Next) anyerror!void {
    ctx.data = &look_alike;
    try next.run(ctx);
}

test "identityOf: a look-alike Identity written to the raw ctx.data slot is not seen" {
    var g = try Gate.init(testing.allocator, .{ .token = "s3cr3t", .protect = .mutations });
    defer g.deinit();
    var r = router.Router.init(testing.allocator);
    defer r.deinit();
    try r.use(.{ .run = outerForgesData });
    try r.use(g.middleware());
    // GET is out of the gate's scope here: it attaches nothing, so identityOf must be null
    // although `ctx.data` points at an `Identity`.
    try r.get("/t", hNoIdentity);
    var buf: [1024]u8 = undefined;
    try expectStatus(runWire(&r, wire("GET", "/t", ""), &buf), "200");
}

// ── tests added by the grade-1 audit (each kills a surviving mutant) ──

test "Clock.monotonic: nanoseconds of CLOCK_MONOTONIC, not milliseconds" {
    if (builtin.os.tag == .windows) return error.SkipZigTest;
    const a = Clock.monotonic.now();
    var ts: std.posix.timespec = undefined;
    try testing.expect(std.posix.errno(std.posix.system.clock_gettime(.MONOTONIC, &ts)) == .SUCCESS);
    const b = @as(u64, @intCast(ts.sec)) * std.time.ns_per_s + @as(u64, @intCast(ts.nsec));
    try testing.expect(b >= a);
    try testing.expect(b - a < std.time.ns_per_s);
}

fn basicCtxVerify(ctx: ?*anyopaque, user: []const u8, password: []const u8) bool {
    const want: *const []const u8 = @ptrCast(@alignCast(ctx.?));
    return secretEqual(user, want.*) and secretEqual(password, "pw");
}

test "verifyBasic: basic_verify receives basic_verify_ctx verbatim" {
    const want: []const u8 = "from-ctx";
    var g = try Gate.init(testing.allocator, .{
        .auth_mode = .basic,
        .basic_verify = basicCtxVerify,
        .basic_verify_ctx = @ptrCast(@constCast(&want)),
    });
    defer g.deinit();
    try testing.expectEqual(Gate.Verdict.ok_basic, g.verifyBasic(.{ .user = "from-ctx", .password = "pw" }));
    try testing.expectEqual(Gate.Verdict.denied, g.verifyBasic(.{ .user = "other", .password = "pw" }));
}

test "throttle: a clock stepping backwards counts as no time passing — suppresses, never underflows" {
    var tc: TestClock = .{};
    var g = try Gate.init(testing.allocator, .{ .token = "t", .throttle_window_ms = 1_000, .clock = tc.clock() });
    defer g.deinit();
    tc.ns = 10 * std.time.ns_per_s;
    try testing.expectEqual(@as(?u64, 0), g.deniedDecision("k"));
    tc.ns = 5 * std.time.ns_per_s; // behind the admitted instant
    try testing.expectEqual(@as(?u64, null), g.deniedDecision("k"));
    tc.ns = 10 * std.time.ns_per_s + 1_000 * std.time.ns_per_ms;
    try testing.expectEqual(@as(?u64, 1), g.deniedDecision("k"));
}

test "basicCredentialsOf: a credential without a colon is wiped from the caller's buffer" {
    var out: [32]u8 = @splat(0xAA);
    try testing.expectEqual(@as(?BasicCredentials, null), basicCredentialsOf("Basic bm9jb2xvbg==", &out)); // "nocolon"
    for (out[0.."nocolon".len]) |c| try testing.expectEqual(@as(u8, 0), c);
}

test "queryValue: a pair without '=' is skipped, the search goes on" {
    try testing.expectEqualStrings("v", queryValue("flag&k=v", "k").?);
    try testing.expectEqualStrings("v", queryValue("a=1&&flag&k=v&k=w", "k").?);
    try testing.expectEqual(@as(?[]const u8, null), queryValue("flag&kk=v", "k"));
}

test "headerKey: the value is trimmed first, the prefix is stripped exactly (no byte of it stays)" {
    try testing.expectEqualStrings("secret", headerKey("  K=secret \t", "K=").?);
    try testing.expectEqualStrings("secret", headerKey("k=secret", "K=").?);
    try testing.expectEqualStrings("secret", headerKey("secret", "").?);
    try testing.expectEqual(@as(?[]const u8, null), headerKey("secret", "K="));
    try testing.expectEqual(@as(?[]const u8, null), headerKey(null, "K="));
}

test "formatPeerKey: ::ff:a.b.c.d (b[10] = 0, b[11] = 0xff) is not IPv4-mapped" {
    var buf: [client_key_len_max]u8 = undefined;
    const ip = std.Io.net.IpAddress;
    try testing.expectEqualStrings("0000:0000:0000:0000:0000:00ff:0102:0304", formatPeerKey(ip.parseIp6("::ff:102:304", 1) catch unreachable, &buf));
}

fn hAnyOpen(ctx: *router.Ctx) anyerror!void {
    const id = identityOf(ctx) orelse return error.NoIdentity;
    try testing.expectEqual(Identity.Scheme.open, id.scheme);
    try ctx.res.writeAll("open-plane");
}

test "middleware .any / .either: nothing configured + allow_when_unconfigured admits as the .open identity" {
    inline for (.{ AuthMode.any, AuthMode.either }) |mode| {
        var g = try Gate.init(testing.allocator, .{ .auth_mode = mode, .allow_when_unconfigured = true });
        defer g.deinit();
        var r = router.Router.init(testing.allocator);
        defer r.deinit();
        try r.use(g.middleware());
        try r.get("/t", hAnyOpen);
        var buf: [1024]u8 = undefined;
        const got = runWire(&r, wire("GET", "/t", ""), &buf);
        try expectStatus(got, "200");
        try testing.expectEqualStrings("open-plane", bodyOf(got));
    }
}

test {
    _ = @import("model_test.zig");
}

// ── lead tests: header-confusion behaviour pinned over the wire ──
// The `**Ahead:**` line of the maturity card cites these by name; the same
// cases run against labstack/echo v5.4.0, gofiber/fiber v2.52.16 / v3.6.1 and
// gin v1.12.0 in the field report (modules/aaa-gate/tools/go_fast_bench).

test "lead: Bearer scheme is case-insensitive and tolerates runs of spaces; a tab or a suffixed token does not admit" {
    var g = try Gate.init(testing.allocator, .{ .token = "s3cr3t" });
    defer g.deinit();
    var gr = try GatedRouter.init(&g, null);
    defer gr.deinit();
    var buf: [1024]u8 = undefined;
    // RFC 9110 11.1: auth-scheme is case-insensitive; RFC 7235 2.1 `1*SP` separates it.
    try expectStatus(runWire(&gr.r, wire("GET", "/t", "Authorization: Bearer s3cr3t\r\n"), &buf), "200");
    try expectStatus(runWire(&gr.r, wire("GET", "/t", "Authorization: bearer s3cr3t\r\n"), &buf), "200");
    try expectStatus(runWire(&gr.r, wire("GET", "/t", "Authorization: BEARER s3cr3t\r\n"), &buf), "200");
    try expectStatus(runWire(&gr.r, wire("GET", "/t", "Authorization: Bearer    s3cr3t\r\n"), &buf), "200");
    // not admitted: HTAB between scheme and token, the token with a suffix or a
    // prefix, no separator, a different scheme
    try expectStatus(runWire(&gr.r, wire("GET", "/t", "Authorization: Bearer\ts3cr3t\r\n"), &buf), "401");
    try expectStatus(runWire(&gr.r, wire("GET", "/t", "Authorization: Bearer s3cr3tx\r\n"), &buf), "401");
    try expectStatus(runWire(&gr.r, wire("GET", "/t", "Authorization: Bearer xs3cr3t\r\n"), &buf), "401");
    try expectStatus(runWire(&gr.r, wire("GET", "/t", "Authorization: Bearers3cr3t\r\n"), &buf), "401");
    try expectStatus(runWire(&gr.r, wire("GET", "/t", "Authorization: Token s3cr3t\r\n"), &buf), "401");
    try expectStatus(runWire(&gr.r, wire("GET", "/t", "Authorization: Bearer \r\n"), &buf), "401");
}

test "lead: two Authorization headers (or two API-key headers) are denied, whatever either line holds" {
    var g = try Gate.init(testing.allocator, .{ .token = "s3cr3t" });
    defer g.deinit();
    var gr = try GatedRouter.init(&g, null);
    defer gr.deinit();
    var buf: [1024]u8 = undefined;
    // valid first, wrong second: denied (previously the first decided and this was a 200)
    try expectStatus(runWire(&gr.r, wire("GET", "/t", "Authorization: Bearer s3cr3t\r\nAuthorization: Bearer wrong\r\n"), &buf), "401");
    // two valid lines: still denied -- the field is a singleton
    try expectStatus(runWire(&gr.r, wire("GET", "/t", "Authorization: Bearer s3cr3t\r\nauthorization: Bearer s3cr3t\r\n"), &buf), "401");
    try expectStatus(runWire(&gr.r, wire("GET", "/t", "Authorization: Bearer wrong\r\nX-Other: 1\r\nAuthorization: Bearer s3cr3t\r\n"), &buf), "401");
    try expectStatus(runWire(&gr.r, wire("GET", "/t", "Authorization: \r\nAuthorization: Bearer s3cr3t\r\n"), &buf), "401");
    // one line: admitted
    try expectStatus(runWire(&gr.r, wire("GET", "/t", "X-Other: 1\r\nAuthorization: Bearer s3cr3t\r\n"), &buf), "200");

    var gk = try Gate.init(testing.allocator, .{ .auth_mode = .api_key, .api_key = "k3y" });
    defer gk.deinit();
    var grk = try GatedRouter.init(&gk, null);
    defer grk.deinit();
    try expectStatus(runWire(&grk.r, wire("GET", "/t", "X-Api-Key: k3y\r\n"), &buf), "200");
    try expectStatus(runWire(&grk.r, wire("GET", "/t", "X-Api-Key: k3y\r\nX-Api-Key: k3y\r\n"), &buf), "401");
    // an api_key gate does not read Authorization: two of them do not matter there
    try expectStatus(runWire(&grk.r, wire("GET", "/t", "X-Api-Key: k3y\r\nAuthorization: a\r\nAuthorization: b\r\n"), &buf), "200");
}

test "lead: a bearer token in the query string or in X-Api-Key is not a bearer credential" {
    var g = try Gate.init(testing.allocator, .{ .token = "s3cr3t" });
    defer g.deinit();
    var gr = try GatedRouter.init(&g, null);
    defer gr.deinit();
    var buf: [1024]u8 = undefined;
    try expectStatus(runWire(&gr.r, wire("GET", "/t?access_token=s3cr3t", ""), &buf), "401");
    try expectStatus(runWire(&gr.r, wire("GET", "/t?api_key=s3cr3t", ""), &buf), "401");
    try expectStatus(runWire(&gr.r, wire("GET", "/t", "X-Api-Key: s3cr3t\r\n"), &buf), "401");
    // header wrong + query right: the header is what is read, and it is wrong
    try expectStatus(runWire(&gr.r, wire("GET", "/t?access_token=s3cr3t", "Authorization: Bearer wrong\r\n"), &buf), "401");
}

test "lead: Basic over the wire — scheme case, spaces, a colon in the password, unpadded base64, two headers denied" {
    var g = try Gate.init(testing.allocator, .{
        .auth_mode = .basic,
        .basic_users = &.{
            .{ .user = "alice", .password = "s3cret" },
            .{ .user = "bob", .password = "pw:with:colon" },
        },
    });
    defer g.deinit();
    var r = router.Router.init(testing.allocator);
    defer r.deinit();
    try r.use(g.middleware());
    try r.get("/t", hBasicIdentity);
    var buf: [1024]u8 = undefined;
    // alice:s3cret = YWxpY2U6czNjcmV0, bob:pw:with:colon = Ym9iOnB3OndpdGg6Y29sb24=
    try expectStatus(runWire(&r, wire("GET", "/t", "Authorization: Basic YWxpY2U6czNjcmV0\r\n"), &buf), "200");
    try expectStatus(runWire(&r, wire("GET", "/t", "Authorization: basic YWxpY2U6czNjcmV0\r\n"), &buf), "200");
    try expectStatus(runWire(&r, wire("GET", "/t", "Authorization: Basic   YWxpY2U6czNjcmV0\r\n"), &buf), "200");
    // RFC 7617 2: the password may hold colons, the user may not
    try expectStatus(runWire(&r, wire("GET", "/t", "Authorization: Basic Ym9iOnB3OndpdGg6Y29sb24=\r\n"), &buf), "200");
    // not admitted: HTAB separator, unpadded base64, trailing junk, another user's password
    try expectStatus(runWire(&r, wire("GET", "/t", "Authorization: Basic\tYWxpY2U6czNjcmV0\r\n"), &buf), "401");
    try expectStatus(runWire(&r, wire("GET", "/t", "Authorization: Basic Ym9iOnB3OndpdGg6Y29sb24\r\n"), &buf), "401");
    try expectStatus(runWire(&r, wire("GET", "/t", "Authorization: Basic YWxpY2U6czNjcmV0x\r\n"), &buf), "401");
    // bob's password under alice's name (base64 of alice:pw:with:colon)
    try expectStatus(runWire(&r, wire("GET", "/t", "Authorization: Basic YWxpY2U6cHc6d2l0aDpjb2xvbg==\r\n"), &buf), "401");
    // two headers: denied, whichever is valid
    try expectStatus(runWire(&r, wire("GET", "/t", "Authorization: Basic YWxpY2U6czNjcmV0\r\nAuthorization: Basic eDp5\r\n"), &buf), "401");
    try expectStatus(runWire(&r, wire("GET", "/t", "Authorization: Basic eDp5\r\nAuthorization: Basic YWxpY2U6czNjcmV0\r\n"), &buf), "401");
}

test "repeated credential fields: only the fields the mode reads count, and a longer name is not a repeat" {
    var buf: [1024]u8 = undefined;
    // `.either`: both Authorization and X-Api-Key are read
    var ge = try Gate.init(testing.allocator, .{ .auth_mode = .either, .token = "s3cr3t", .api_key = "k3y" });
    defer ge.deinit();
    var gre = try GatedRouter.init(&ge, null);
    defer gre.deinit();
    try expectStatus(runWire(&gre.r, wire("GET", "/t", "Authorization: Bearer s3cr3t\r\n"), &buf), "200");
    try expectStatus(runWire(&gre.r, wire("GET", "/t", "Authorization: Bearer s3cr3t\r\nAuthorization: Bearer s3cr3t\r\n"), &buf), "401");
    try expectStatus(runWire(&gre.r, wire("GET", "/t", "X-Api-Key: k3y\r\nX-Api-Key: k3y\r\n"), &buf), "401");
    try expectStatus(runWire(&gre.r, wire("GET", "/t", "Authorization: Bearer s3cr3t\r\nX-Api-Key: k3y\r\nX-Api-Key: k3y\r\n"), &buf), "401");
    // a header whose name merely starts with the credential field is another field
    try expectStatus(runWire(&gre.r, wire("GET", "/t", "Authorization: Bearer s3cr3t\r\nAuthorization-Extra: 1\r\n"), &buf), "200");
    try expectStatus(runWire(&gre.r, wire("GET", "/t", "X-Api-Key: k3y\r\nX-Api-Key-Extra: 1\r\n"), &buf), "200");
    // `.any`
    var ga = try Gate.init(testing.allocator, .{ .auth_mode = .any, .token = "s3cr3t", .api_key = "k3y", .basic_users = &.{.{ .user = "a", .password = "b" }} });
    defer ga.deinit();
    var gra = try GatedRouter.init(&ga, null);
    defer gra.deinit();
    try expectStatus(runWire(&gra.r, wire("GET", "/t", "Authorization: Bearer s3cr3t\r\nAuthorization: Bearer s3cr3t\r\n"), &buf), "401");
    try expectStatus(runWire(&gra.r, wire("GET", "/t", "X-Api-Key: k3y\r\nX-Api-Key: k3y\r\n"), &buf), "401");
    try expectStatus(runWire(&gra.r, wire("GET", "/t", "X-Api-Key: k3y\r\n"), &buf), "200");
    // `.bearer` does not read X-Api-Key; `.basic` neither
    var gb = try Gate.init(testing.allocator, .{ .token = "s3cr3t" });
    defer gb.deinit();
    var grb = try GatedRouter.init(&gb, null);
    defer grb.deinit();
    try expectStatus(runWire(&grb.r, wire("GET", "/t", "Authorization: Bearer s3cr3t\r\nX-Api-Key: 1\r\nX-Api-Key: 2\r\n"), &buf), "200");
    var gs = try Gate.init(testing.allocator, .{ .auth_mode = .basic, .basic_users = &.{.{ .user = "a", .password = "b" }} });
    defer gs.deinit();
    var r = router.Router.init(testing.allocator);
    defer r.deinit();
    try r.use(gs.middleware());
    try r.get("/t", hBasicIdentity);
    try expectStatus(runWire(&r, wire("GET", "/t", "Authorization: Basic YTpi\r\nX-Api-Key: 1\r\nX-Api-Key: 2\r\n"), &buf), "200");
    // a custom (non-default) header source is the one checked
    var gc = try Gate.init(testing.allocator, .{ .auth_mode = .api_key, .api_key = "k3y", .api_key_sources = &.{ .{ .kind = .header, .name = "X-Company-Key" }, .{ .kind = .query, .name = "k" } } });
    defer gc.deinit();
    var grc = try GatedRouter.init(&gc, null);
    defer grc.deinit();
    try expectStatus(runWire(&grc.r, wire("GET", "/t", "X-Company-Key: k3y\r\n"), &buf), "200");
    try expectStatus(runWire(&grc.r, wire("GET", "/t", "X-Company-Key: k3y\r\nX-Company-Key: k3y\r\n"), &buf), "401");
    try expectStatus(runWire(&grc.r, wire("GET", "/t?k=k3y&k=zz", ""), &buf), "200");
}

test "deny path: a challenge or content type that is not a legal header value fails the request (500), never reaches the wire" {
    var buf: [1024]u8 = undefined;
    // A `realm` with CR/LF no longer reaches this path: `init` panics on it
    // (a checked panic cannot be asserted in-process). The content type is not
    // checked at init beyond non-empty, so the deny-path error stays covered.
    var g2 = try Gate.init(testing.allocator, .{ .token = "s3cr3t", .deny_content_type = "text/plain\r\nX-Injected: 1" });
    defer g2.deinit();
    var gr2 = try GatedRouter.init(&g2, null);
    defer gr2.deinit();
    const got2 = runWire(&gr2.r, wire("GET", "/t", ""), &buf);
    try expectStatus(got2, "500");
    try testing.expect(std.mem.find(u8, got2, "X-Injected") == null);
    // a valid request is unaffected
    try expectStatus(runWire(&gr2.r, wire("GET", "/t", "Authorization: Bearer s3cr3t\r\n"), &buf), "200");
}

/// Comptime string repetition; replaces the `**` operator removed in Zig 0.17.
inline fn strRepeat(comptime s: []const u8, comptime n: usize) *const [s.len * n:0]u8 {
    // One @splat + @bitCast, not a loop: a comptime loop writing into an
    // array var costs O(n^2) in Sema (40 000 bytes: 8.7 s; http's test
    // binary spent ~5 min in Sema on these).
    const rep_result = comptime blk: {
        const unit: [s.len]u8 = s[0..s.len].*;
        const grid: [n][s.len]u8 = @splat(unit);
        const flat: [s.len * n]u8 = @bitCast(grid);
        break :blk (flat ++ [_:0]u8{})[0 .. s.len * n :0].*;
    };
    return &rep_result;
}

// ── option/argument contracts (mutation run) ─────────────────────
// Errors (they panicked before: consumer-reachable).

/// One documented option violation per `case` (0..13, 18, 19); anything else
/// is a valid control.
fn contractOptions(case: usize) Options {
    const empty_tokens: []const []const u8 = &.{""};
    const colon_user: []const BasicUser = &.{.{ .user = "a:b", .password = "p" }};
    const empty_pw: []const BasicUser = &.{.{ .user = "a", .password = "" }};
    const empty_src: []const KeySource = &.{.{ .kind = .header, .name = "" }};
    const named_src: []const KeySource = &.{.{ .kind = .header, .name = "X-K" }};
    return switch (case) {
        0 => .{ .throttle_max_keys = 0 },
        1 => .{ .token = "" },
        2 => .{ .extra_tokens = empty_tokens },
        3 => .{ .api_key = "" },
        4 => .{ .extra_api_keys = empty_tokens },
        5 => .{ .basic_users = colon_user },
        6 => .{ .basic_users = empty_pw },
        7 => .{ .realm = "a\"b" },
        8 => .{ .realm = "a\\b" },
        9 => .{ .realm = "a\rb" },
        10 => .{ .api_key_header = "" },
        11 => .{ .api_key_query_param = "" },
        12 => .{ .deny_content_type = "" },
        13 => .{ .api_key_sources = empty_src },
        // With explicit sources the legacy header/query names are not
        // sources, so only their own checks see them.
        18 => .{ .api_key_sources = named_src, .api_key_header = "" },
        19 => .{ .api_key_sources = named_src, .api_key_query_param = "" },
        else => .{ .token = "t" },
    };
}

test "contract: every documented option/argument violation is an error, nothing is stored or leaked" {
    // Valid control: the same shape of options is accepted.
    var ok = try Gate.init(testing.allocator, contractOptions(255));
    defer ok.deinit();
    for ([_]usize{ 0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 18, 19 }) |c| {
        if (Gate.init(testing.allocator, contractOptions(c))) |g_| {
            var g = g_;
            g.deinit();
            std.debug.print("contract case {d} accepted\n", .{c});
            return error.ContractNotEnforced;
        } else |err| try testing.expectEqual(error.InvalidOptions, err);
    }
    // Cases 14..17: the rotation entry points.
    try testing.expectError(error.InvalidArgument, ok.addToken(""));
    try testing.expectError(error.InvalidArgument, ok.addApiKey(""));
    try testing.expectError(error.InvalidArgument, ok.addBasicUser("a:b", "p"));
    try testing.expectError(error.InvalidArgument, ok.addBasicUser("a", ""));
    try testing.expectEqual(@as(usize, 1), ok.tokenCount());
    try testing.expectEqual(@as(usize, 0), ok.apiKeyCount());
    try testing.expectEqual(@as(usize, 0), ok.basicCount());
    // Boundary values are accepted.
    try ok.addBasicUser("", "p"); // an empty user is legal (RFC 7617)
    var g1 = try Gate.init(testing.allocator, .{ .throttle_max_keys = 1, .realm = "a b" });
    g1.deinit();
}

// ── mutation run: survivors of the whole-module run ───────────────

test "scheme names: another scheme of the same length is not Bearer / Basic, on the wire too" {
    // A 6-letter scheme + space + a valid token, a 5-letter scheme + space +
    // a valid pair: only the scheme name tells them apart.
    try testing.expectEqual(@as(?[]const u8, null), bearerTokenOf("Digest b3arer"));
    try testing.expectEqual(@as(?[]const u8, null), bearerTokenOf("Tokens b3arer"));
    var out: [64]u8 = undefined;
    try testing.expectEqual(@as(?BasicCredentials, null), basicCredentialsOf("Token YWxpY2U6czNjcmV0", &out));
    try testing.expectEqual(@as(?BasicCredentials, null), basicCredentialsOf("Basix YWxpY2U6czNjcmV0", &out));

    var g = try Gate.init(testing.allocator, .{
        .auth_mode = .any,
        .token = "b3arer",
        .basic_users = &.{.{ .user = "alice", .password = "s3cret" }},
    });
    defer g.deinit();
    var r = router.Router.init(testing.allocator);
    defer r.deinit();
    try r.use(g.middleware());
    try r.get("/t", hWhoAmI);
    var buf: [1024]u8 = undefined;
    try expectStatus(runWire(&r, wire("GET", "/t", "Authorization: Digest b3arer\r\n"), &buf), "401");
    try expectStatus(runWire(&r, wire("GET", "/t", "Authorization: Token YWxpY2U6czNjcmV0\r\n"), &buf), "401");
    try testing.expectEqualStrings("bearer:", bodyOf(runWire(&r, wire("GET", "/t", "Authorization: Bearer b3arer\r\n"), &buf)));
}

test "basicCredentialsOf: a credential that exactly fills out is decoded, one byte more is null" {
    var out3: [3]u8 = undefined;
    const c = basicCredentialsOf("Basic YTpi", &out3).?; // "a:b"
    try testing.expectEqualStrings("a", c.user);
    try testing.expectEqualStrings("b", c.password);
    var out2: [2]u8 = undefined;
    try testing.expectEqual(@as(?BasicCredentials, null), basicCredentialsOf("Basic YTpi", &out2));
}

test "middleware .any: a valid bearer AND a valid API key -> the bearer identity (precedence)" {
    var g = try Gate.init(testing.allocator, .{ .auth_mode = .any, .token = "b3arer", .api_key = "ap1key" });
    defer g.deinit();
    var r = router.Router.init(testing.allocator);
    defer r.deinit();
    try r.use(g.middleware());
    try r.get("/t", hWhoAmI);
    var buf: [1024]u8 = undefined;
    try testing.expectEqualStrings("bearer:", bodyOf(runWire(&r, wire("GET", "/t", "Authorization: Bearer b3arer\r\nX-Api-Key: ap1key\r\n"), &buf)));
    try testing.expectEqualStrings("api_key:", bodyOf(runWire(&r, wire("GET", "/t", "Authorization: Bearer nope\r\nX-Api-Key: ap1key\r\n"), &buf)));
}

test "empty API-key value = no credential in every source: anonymous under credentials_optional, 401 without" {
    // header, query, cookie; each blank (empty or SP/TAB only). Echo's
    // extractors treat an empty value as missing (aligned: the
    // header used to count as presented).
    const Src = struct { src: KeySource, req: []const u8 };
    const cases = [_]Src{
        .{ .src = .{ .kind = .header, .name = "X-K" }, .req = wire("POST", "/t", "X-K:\r\n") },
        .{ .src = .{ .kind = .header, .name = "X-K" }, .req = wire("POST", "/t", "X-K: \t \r\n") },
        .{ .src = .{ .kind = .header, .name = "X-K", .prefix = "Key " }, .req = wire("POST", "/t", "X-K:\r\n") },
        .{ .src = .{ .kind = .query, .name = "k" }, .req = wire("POST", "/t?k=", "") },
        .{ .src = .{ .kind = .cookie, .name = "s" }, .req = wire("POST", "/t", "Cookie: s=\r\n") },
    };
    var buf: [1024]u8 = undefined;
    for (cases) |c| {
        inline for (.{ true, false }) |optional| {
            var sink: Sink = .{};
            var g = try Gate.init(testing.allocator, .{
                .auth_mode = .api_key,
                .api_key = "ap1key",
                .api_key_sources = &.{c.src},
                .credentials_optional = optional,
                .on_audit = Sink.hook,
                .on_audit_ctx = &sink,
            });
            defer g.deinit();
            var r = router.Router.init(testing.allocator);
            defer r.deinit();
            try r.use(g.middleware());
            try r.post("/t", hWhoAmI);
            const got = runWire(&r, c.req, &buf);
            if (optional) {
                try testing.expectEqualStrings("anon", bodyOf(got));
                try testing.expectEqual(@as(usize, 0), sink.len);
            } else {
                try expectStatus(got, "401");
                try testing.expectEqual(@as(usize, 1), sink.len);
            }
        }
    }
}

// ── dead-stack probe of the request path ───────────────────────
// ReleaseFast only (`testkit.stackprobe`): after a Basic request through the
// middleware, the decoded `user:password` must not survive in a dead frame
// below it (decode buffer, SHA-256 state of the digest compare). The wire
// carries only its base64, so a plaintext needle can come from the gate
// alone. (A bearer token cannot be probed this way: the raw request in the
// server's head buffer is the needle itself.)

const ProbeSP = testkit.stackprobe.Probe(.{ .window = 128 * 1024 });
const probe_basic_plain = "probe-user-name:Pr0be-passw0rd-#42-xyz";
const probe_basic_req = wire("GET", "/t", "Authorization: Basic cHJvYmUtdXNlci1uYW1lOlByMGJlLXBhc3N3MHJkLSM0Mi14eXo=\r\n");
var probe_out: [2048]u8 = undefined;

fn probeBasicRequest(r: *router.Router) void {
    _ = runWire(r, probe_basic_req, &probe_out);
}

test "STACKPROBE: no user:password residue below the middleware after a Basic request" {
    try testkit.stackprobe.skipUnlessOptimized();
    var g = try Gate.init(testing.allocator, .{
        .auth_mode = .basic,
        .basic_users = &.{.{ .user = "probe-user-name", .password = "Pr0be-passw0rd-#42-xyz" }},
    });
    defer g.deinit();
    var r = router.Router.init(testing.allocator);
    defer r.deinit();
    try r.use(g.middleware());
    try r.get("/t", hWhoAmI);
    // The request is admitted: the probe measures the real path.
    try testing.expectEqualStrings("basic:probe-user-name", bodyOf(runWire(&r, probe_basic_req, &probe_out)));
    // No burn/residue rule (the frames below hold the parsed request, which
    // is public); the needle decides.
    const secrets = [_][]const u8{probe_basic_plain};
    _ = try ProbeSP.run("basic request", probeBasicRequest, .{&r}, &secrets, .{ .burn = false, .residue = false });
}

// ── whole-module mutation run: tests for the survivors ───────────

test "init: a throttle window beyond the u64 range in nanoseconds saturates, it does not overflow" {
    var clk: TestClock = .{};
    var g = try Gate.init(testing.allocator, .{ .token = "s3cr3t", .throttle_window_ms = std.math.maxInt(u64), .clock = clk.clock() });
    defer g.deinit();
    try testing.expectEqual(@as(u64, std.math.maxInt(u64)), g.window_ns);
    // and the window then holds for good: the second denial a day later is still coalesced
    try testing.expectEqual(@as(?u64, 0), g.deniedDecision("k"));
    clk.advanceMs(24 * 60 * 60 * 1000);
    try testing.expectEqual(@as(?u64, null), g.deniedDecision("k"));
}

test "basicFingerprint: ':' is the one separator — for every other byte two pairs that move it do not collide" {
    // A user holds no ':' (RFC 7617), so ("a:c", ...) cannot exist; with any other byte b as the
    // separator, ("a" b "c", "x") and ("a", "c" b "x") would hash the same bytes.
    for (0..256) |i| {
        const b: u8 = @intCast(i);
        if (b == ':') continue;
        const u1_ = [_]u8{ 'a', b, 'c' };
        const p2 = [_]u8{ 'c', b, 'x' };
        try testing.expect(!std.mem.eql(u8, &basicFingerprint(&u1_, "x"), &basicFingerprint("a", &p2)));
    }
    // the digest is SHA-256 of exactly user ":" password
    var want: [Sha256.digest_length]u8 = undefined;
    Sha256.hash("alice:s3cret", &want, .{});
    try testing.expectEqualSlices(u8, &want, &basicFingerprint("alice", "s3cret"));
}

test "api_key without api_key_query_param reads no query pair: an empty or header-like name is not a credential" {
    var g = try Gate.init(testing.allocator, .{ .auth_mode = .api_key, .api_key = "k3y" });
    defer g.deinit();
    try testing.expectEqual(@as(usize, 1), g.key_sources.len);
    var gr = try GatedRouter.init(&g, null);
    defer gr.deinit();
    var buf: [1024]u8 = undefined;
    try expectStatus(runWire(&gr.r, wire("GET", "/t", "X-Api-Key: k3y\r\n"), &buf), "200");
    try expectStatus(runWire(&gr.r, wire("GET", "/t?=k3y", ""), &buf), "401");
    try expectStatus(runWire(&gr.r, wire("GET", "/t?X-Api-Key=k3y", ""), &buf), "401");
    try expectStatus(runWire(&gr.r, wire("GET", "/t?api_key=k3y&k=k3y", ""), &buf), "401");
    // configured, the query parameter is the second source
    var gq = try Gate.init(testing.allocator, .{ .auth_mode = .api_key, .api_key = "k3y", .api_key_query_param = "api_key" });
    defer gq.deinit();
    try testing.expectEqual(@as(usize, 2), gq.key_sources.len);
    var grq = try GatedRouter.init(&gq, null);
    defer grq.deinit();
    try expectStatus(runWire(&grq.r, wire("GET", "/t?api_key=k3y", ""), &buf), "200");
    try expectStatus(runWire(&grq.r, wire("GET", "/t?=k3y", ""), &buf), "401");
}

test "repeated credential fields: a header named like a query or cookie key source is not a repeat" {
    var buf: [1024]u8 = undefined;
    // only a HEADER source names a field the gate reads
    var g = try Gate.init(testing.allocator, .{
        .auth_mode = .api_key,
        .api_key = "k3y",
        .api_key_sources = &.{ .{ .kind = .query, .name = "k" }, .{ .kind = .cookie, .name = "sid" } },
    });
    defer g.deinit();
    var gr = try GatedRouter.init(&g, null);
    defer gr.deinit();
    try expectStatus(runWire(&gr.r, wire("GET", "/t?k=k3y", "K: a\r\nK: b\r\n"), &buf), "200");
    try expectStatus(runWire(&gr.r, wire("GET", "/t", "Cookie: sid=k3y\r\nSid: a\r\nSid: b\r\n"), &buf), "200");
}

test "credentials_optional: a header named like a query or cookie key source is no credential" {
    var buf: [1024]u8 = undefined;
    inline for (.{ KeySource.Kind.query, KeySource.Kind.cookie }) |kind| {
        var g = try Gate.init(testing.allocator, .{
            .auth_mode = .api_key,
            .api_key = "k3y",
            .credentials_optional = true,
            .api_key_sources = &.{.{ .kind = kind, .name = "tok" }},
        });
        defer g.deinit();
        var r = router.Router.init(testing.allocator);
        defer r.deinit();
        try r.use(g.middleware());
        try r.get("/t", hWhoAmI);
        try testing.expectEqualStrings("anon", bodyOf(runWire(&r, wire("GET", "/t", "Tok: whatever\r\n"), &buf)));
    }
}

test "scheme names: one wrong byte anywhere in Bearer / Basic makes it another scheme" {
    var out: [16]u8 = undefined;
    inline for (.{ "Bearer", "Basic" }) |name| {
        for (0..name.len) |i| {
            var s: [name.len]u8 = undefined;
            @memcpy(&s, name);
            s[i] = if (s[i] == 'x') 'y' else 'x';
            var hdr: [32]u8 = undefined;
            const h = std.mem.print(&hdr, "{s} YTpi", .{&s}) catch unreachable;
            if (name.len == 6) {
                try testing.expectEqual(@as(?[]const u8, null), bearerTokenOf(h));
            } else {
                try testing.expectEqual(@as(?BasicCredentials, null), basicCredentialsOf(h, &out));
            }
        }
    }
}

test "headerKey: a value that is exactly the prefix has it, with nothing after (not absent)" {
    try testing.expectEqualStrings("", headerKey("Bearer", "Bearer").?);
    try testing.expectEqualStrings("", headerKey("  key  ", "KEY").?);
    try testing.expectEqual(@as(?[]const u8, null), headerKey("Bear", "Bearer"));
    // a TAB around the value is trimmed like a space
    try testing.expectEqualStrings("k", headerKey("\tBearer k\t", "Bearer ").?);
}

test "clientKeyFrom: SP and TAB around the rightmost X-Forwarded-For element and the X-Real-IP value are trimmed" {
    var buf: [client_key_len_max]u8 = undefined;
    try testing.expectEqualStrings("198.51.100.7", clientKeyFrom("10.0.0.1,\t198.51.100.7\t", null, null, &buf));
    try testing.expectEqualStrings("198.51.100.7", clientKeyFrom("10.0.0.1, 198.51.100.7 ", null, null, &buf));
    try testing.expectEqualStrings("203.0.113.5", clientKeyFrom(null, "\t203.0.113.5\t", null, &buf));
    try testing.expectEqualStrings("203.0.113.5", clientKeyFrom(null, " 203.0.113.5 ", null, &buf));
}

test "authorize: the user length is 0 for every non-Basic result, whatever the caller left in it" {
    var body: http.Server.RequestBody = .{ .none = .fixed("") };
    var g = try Gate.init(testing.allocator, .{ .token = "tok" });
    defer g.deinit();
    var user_buf: [basic_credentials_max]u8 = undefined;
    var user_len: usize = 77;
    const good = fuzzRequest("Authorization: Bearer tok\r\n", "", &body);
    try testing.expectEqual(@as(?Identity.Scheme, .bearer), authorize(&g, &good, &user_buf, &user_len));
    try testing.expectEqual(@as(usize, 0), user_len);
    user_len = 77;
    const bad = fuzzRequest("Authorization: Bearer nope\r\n", "", &body);
    try testing.expectEqual(@as(?Identity.Scheme, null), authorize(&g, &bad, &user_buf, &user_len));
    try testing.expectEqual(@as(usize, 0), user_len);
    // a repeated credential field is denied before anything is read
    user_len = 77;
    const twice = fuzzRequest("Authorization: Bearer tok\r\nAuthorization: Bearer tok\r\n", "", &body);
    try testing.expectEqual(@as(?Identity.Scheme, null), authorize(&g, &twice, &user_buf, &user_len));
    try testing.expectEqual(@as(usize, 0), user_len);
}

test "middleware .any: a valid API key AND a valid Basic credential -> the API key identity (precedence), no user name" {
    var g = try Gate.init(testing.allocator, .{
        .auth_mode = .any,
        .api_key = "ap1key",
        .basic_users = &.{.{ .user = "alice", .password = "s3cret" }},
    });
    defer g.deinit();
    var r = router.Router.init(testing.allocator);
    defer r.deinit();
    try r.use(g.middleware());
    try r.get("/t", hWhoAmI);
    var buf: [1024]u8 = undefined;
    try testing.expectEqualStrings("api_key:", bodyOf(runWire(&r, wire("GET", "/t", "Authorization: Basic YWxpY2U6czNjcmV0\r\nX-Api-Key: ap1key\r\n"), &buf)));
    try testing.expectEqualStrings("basic:alice", bodyOf(runWire(&r, wire("GET", "/t", "Authorization: Basic YWxpY2U6czNjcmV0\r\n"), &buf)));
}

test "init: the gate keeps its own copies of api_key_header and api_key_query_param (in the key sources)" {
    var hdr = "X-Company-Key".*;
    var q = "api_key".*;
    var g = try Gate.init(testing.allocator, .{ .api_key = "k", .auth_mode = .api_key, .api_key_header = &hdr, .api_key_query_param = &q });
    defer g.deinit();
    @memset(&hdr, 'x');
    @memset(&q, 'y');
    try testing.expectEqual(@as(usize, 2), g.key_sources.len);
    try testing.expectEqualStrings("X-Company-Key", g.key_sources[0].name);
    try testing.expectEqualStrings("api_key", g.key_sources[1].name);
    var d = try Gate.init(testing.allocator, .{ .api_key = "k", .auth_mode = .api_key });
    defer d.deinit();
    try testing.expectEqual(@as(usize, 1), d.key_sources.len);
    try testing.expectEqualStrings(default_api_key_header, d.key_sources[0].name);
}

test "deny path: without the cached header values the 401 carries the same challenge and media type" {
    var g = try Gate.init(testing.allocator, .{ .token = "s3cr3t", .realm = "r" });
    defer g.deinit();
    g.challenge_value = null; // as for a gate not built by `init`: checked per request
    g.deny_content_type_value = null;
    var gr = try GatedRouter.init(&g, null);
    defer gr.deinit();
    var buf: [1024]u8 = undefined;
    const got = runWire(&gr.r, wire("GET", "/t", ""), &buf);
    try expectStatus(got, "401");
    try expectHeaderLine(got, "WWW-Authenticate: Bearer realm=\"r\"");
    try expectHeaderLine(got, "Content-Type: text/plain");
    try testing.expectEqualStrings("Unauthorized\n", bodyOf(got));
}

test "init: key sources with non-empty prefixes are freed on every allocation failure" {
    // An empty prefix is a zero-length dupe (no allocation), so the earlier unwinding test
    // never reached the prefix copies.
    const opts: Options = .{
        .auth_mode = .api_key,
        .api_key = "k",
        .api_key_sources = &.{
            .{ .kind = .header, .name = "Authorization", .prefix = "Token " },
            .{ .kind = .header, .name = "X-K", .prefix = "Key " },
            .{ .kind = .cookie, .name = "s" },
        },
    };
    var fa = testing.FailingAllocator.init(testing.allocator, .{});
    var probe = try Gate.init(fa.allocator(), opts);
    probe.deinit();
    const n = fa.alloc_index;
    var i: usize = 0;
    while (i < n) : (i += 1) {
        var f = testing.FailingAllocator.init(testing.allocator, .{ .fail_index = i });
        try testing.expectError(error.OutOfMemory, Gate.init(f.allocator(), opts));
    }
}

test "throttle: tracking a new key unwinds each of its allocation failures and still admits the denial" {
    // entry, key copy, map slot: the failure at each one must leave nothing behind
    // (testing.allocator reports a leak) and nothing tracked.
    inline for (0..3) |fail_at| {
        var f = testing.FailingAllocator.init(testing.allocator, .{ .fail_index = fail_at });
        var t: Throttle = .{};
        defer t.deinit(testing.allocator);
        try testing.expectEqual(@as(?u64, 0), t.decide(f.allocator(), "client-key", 0, std.time.ns_per_s, 8));
        try testing.expectEqual(@as(usize, 0), t.map.count());
        try testing.expect(t.lru.first == null);
    }
}

// 16 octets that `std.hash.Wyhash` sends to one value under every seed.
fn collidingName(buf: *[16]u8, i: usize) []const u8 {
    buf.* = "____0000____abcd".*;
    buf[0..4].* = .{ 0xd1, 0x7e, 0x03, 0xe7 };
    buf[8..12].* = .{ 0xdb, 0x28, 0xb4, 0xa0 };
    var v = i;
    var at: usize = 8;
    while (at > 4) : (v /= 10) {
        at -= 1;
        buf[at] = '0' + @as(u8, @intCast(v % 10));
    }
    return buf;
}

test "hash flooding: throttle keys that collide under any Wyhash seed stay cheap" {
    const n = 2000;
    var tc: TestClock = .{};
    var g = try Gate.init(testing.allocator, .{ .token = "t", .throttle_seed = 1, .throttle_max_keys = n, .clock = tc.clock() });
    defer g.deinit();
    var buf: [16]u8 = undefined;
    keyedhash.test_compares = 0;
    for (0..n) |i| _ = g.deniedDecision(collidingName(&buf, i));
    try testing.expectEqual(@as(usize, n), g.throttle.map.count());
    try testing.expect(keyedhash.test_compares < 4 * n);
}

/// Slots of a std map's table that are not empty. A removed key must leave
/// none behind: `std.HashMap` keeps a tombstone there (its `metadata`), which
/// every later lookup walks over. An array hash map small enough for byte
/// slots is read through its index header: (entry, distance) pairs, entry
/// 0xff = empty; with no index yet it is searched linearly.
fn slotsInUse(map: anytype) !usize {
    var n: usize = 0;
    if (comptime @hasField(@TypeOf(map.*), "metadata")) {
        for (0..map.capacity()) |i| {
            if (!map.metadata.?[i].isFree()) n += 1;
        }
    } else {
        const header = map.index_header orelse return map.count();
        try testing.expect(header.bit_index <= 8);
        const pairs = @as([*]const u8, @ptrCast(header)) + @sizeOf(@TypeOf(header.*));
        for (0..@as(usize, 1) << @intCast(header.bit_index)) |i| {
            if (pairs[2 * i] != 0xff) n += 1;
        }
    }
    return n;
}

test "throttle: keys that come and go leave no dead slot in the store" {
    var t: Throttle = .{};
    defer t.deinit(testing.allocator);
    var buf: [16]u8 = undefined;
    for (0..10_000) |i| _ = t.decide(testing.allocator, try std.mem.print(&buf, "k{d}", .{i}), 0, std.time.ns_per_s, 100);
    try testing.expectEqual(@as(usize, 100), t.map.count());
    try testing.expectEqual(@as(usize, 100), try slotsInUse(&t.map));
}
