// SPDX-License-Identifier: MIT

//! cors — Cross-Origin Resource Sharing (preflight + response headers) as a
//! global `router` middleware.
//!
//! Browsers gate cross-origin JavaScript on CORS response headers: a
//! "preflight" `OPTIONS` request asks permission before non-simple requests,
//! and every actual response needs `Access-Control-Allow-Origin` for the
//! script to read it. `Cors.init` precomputes the header values once;
//! `middleware()` plugs into the router. Register it as a **global**
//! middleware (`router.use`), first or near-first: the global chain also
//! wraps the router's 404/405 fallbacks, so a preflight to a GET-only route
//! is intercepted here *before* it would 405 (the router does not
//! synthesize `OPTIONS` routes).
//!
//! Behavior (modeled after rs/cors, the Go reference implementation):
//!
//! - **Preflight** = `OPTIONS` + an `Access-Control-Request-Method` header.
//!   Always intercepted and answered **204, no body** — `next` is never
//!   called, no handler runs, regardless of whether the path/method has a
//!   route. The CORS headers (`Access-Control-Allow-Origin/-Methods/
//!   -Headers/-Max-Age`, `Allow-Credentials`) are added only when the
//!   request passes all three gates: Origin allowed, requested method
//!   allowed, requested headers allowed. A failing preflight is still a 204
//!   — just without the headers, which is how the browser learns "no"
//!   (rs/cors semantics). Every intercepted preflight carries
//!   `Vary: Origin, Access-Control-Request-Method,
//!   Access-Control-Request-Headers` so caches never reuse it across
//!   origins.
//! - **Actual requests**: when the `Origin` header is present, allowed, and
//!   the request method is in `allowed_methods` (rs/cors gate; `OPTIONS`
//!   always passes it), the middleware sets `Access-Control-Allow-Origin`
//!   (the literal `*` for `.any`, else the specific origin echoed back —
//!   then also `Vary: Origin`), `Access-Control-Allow-Credentials` when
//!   enabled and `Access-Control-Expose-Headers` when configured — then
//!   calls `next`. Origin absent (a same-origin/non-browser request) or not
//!   allowed → nothing is set, the chain just runs: CORS never blocks
//!   server-side handling, it only withholds the headers that would let a
//!   cross-origin script read the response.
//!
//! Secure defaults: `allowed_origins = .none` — the middleware emits
//! nothing until origins are explicitly configured (deviation from
//! rs/cors's permissive `*` default, deliberate). Combining the `*` origin
//! (`.any`) with `allow_credentials` is **rejected at `init`**
//! (`error.CredentialsWithWildcardOrigin`): the Fetch spec forbids
//! `Access-Control-Allow-Origin: *` on credentialed responses, and the
//! reflect-any-origin-with-credentials workaround grants every website
//! credentialed access — if you truly need it, write a `.predicate` that
//! opts in explicitly.
//!
//! Origin matching is an exact byte compare against the configured list (or
//! your predicate; `Origins.patterns` adds `https://*.example.com` subdomain
//! patterns, validated at init and stricter than rs/cors's, see
//! `OriginPatterns`): configure the canonical serialization browsers send —
//! lowercase scheme + host, no trailing slash, port only when non-default
//! (e.g. "https://app.example", "http://localhost:5173").
//!
//! Hot path: no allocation, no locks, no clock — the `Allow-Methods`/
//! `Allow-Headers`/`Expose-Headers`/`Max-Age` values are joined once at
//! `init` (the only allocation; freed by `deinit`), and header reflection
//! (origin echo, `.reflect` mode) borrows the request's own slices, which
//! outlive the response head. An initialized `Cors` is immutable —
//! reentrant across all of `http.Server`'s connection threads. It must
//! outlive the router serving requests, at a stable address (the
//! middleware's `state` points at it).

const std = @import("std");
const testkit = @import("testkit");
const router = @import("router");
const http = @import("http");

pub const meta = .{
    // The module catalog's one-line entry. This IS the source of truth:
    // README.md's table is rendered from it by `zig build gen-catalog`.
    .doc = "CORS preflight + header injection (secure defaults)",
    // The catalog's Platform cell. Prose, because it carries nuance the
    // `platform` enum below cannot -- "any (packer: linux)", "amd64 asm +
    // portable fallback". Rendered by `gen-catalog` alongside `doc`.
    .platform_note = "any",
    .targets = .{.linux64},
    .platform = .any,
    .role = .util,
    // An initialized Cors is immutable; the middleware only reads it and
    // writes per-request response state owned by the connection task.
    .concurrency = .reentrant,
    .model_after = "rs/cors (Go) + expressjs/cors",
    .deps = .{ "router", "http" },
};

const Allocator = std.mem.Allocator;

// ── configuration ───────────────────────────────────────────────────────────

/// Caller-supplied origin check for anything a static list cannot express
/// (subdomain wildcards, port ranges, dynamic tenant lists). Runs on the
/// hot path from every connection thread — must be fast and thread-safe.
pub const OriginPredicate = struct {
    ctx: ?*anyopaque = null,
    /// `origin` is the raw `Origin` header value. Return true to allow (the
    /// specific origin is echoed back, never `*`).
    allow: *const fn (ctx: ?*anyopaque, origin: []const u8) bool,
};

/// Which `Origin` values are allowed.
pub const Origins = union(enum) {
    /// Nobody (the default): no CORS headers are ever emitted — explicit
    /// opt-in posture.
    none,
    /// Every origin: responses carry the literal `Access-Control-Allow-
    /// Origin: *`. Incompatible with `allow_credentials` (rejected at init).
    any,
    /// Exact allow-list, matched by byte compare (use the canonical
    /// lowercase serialization, e.g. "https://app.example").
    list: []const []const u8,
    /// Custom check; an allowed origin is echoed back specifically.
    predicate: OriginPredicate,
    /// Exact origins plus subdomain patterns (`https://*.example.com`), the
    /// rs/cors `AllowedOrigins` wildcard form; see `OriginPatterns`.
    patterns: OriginPatterns,
};

/// An allow-list with subdomain patterns (SPEC.md "Origin patterns").
///
/// `exact` entries are matched by byte compare, exactly like `Origins.list`.
/// `subdomains` entries have the shape `scheme://*.host[:port]` with ONE `*`
/// that must be the whole leftmost host label position, directly after `://`
/// and directly before a `.`; `Cors.init` rejects anything else with
/// `error.InvalidOriginPattern`. The `*` stands for one or more complete
/// DNS labels (`[a-z0-9_-]+` separated by single dots — the lower-case form browsers send), so
/// `https://*.example.com` grants `https://a.example.com` and
/// `https://a.b.example.com`, but never `https://example.com`,
/// `https://example.com.evil.net`, `https://evil.com/.example.com`,
/// `http://a.example.com` (scheme), or `https://a.example.com:8443` (port;
/// the pattern's port, or its absence, must equal the origin's).
/// Matching is byte-exact like the rest of the module (no case folding).
pub const OriginPatterns = struct {
    exact: []const []const u8 = &.{},
    subdomains: []const []const u8 = &.{},
};

/// Which request headers a preflight may approve.
pub const AllowedHeaders = union(enum) {
    /// Echo the preflight's `Access-Control-Request-Headers` verbatim (the
    /// default; expressjs/cors behavior — rs/cors's `*` mode). Header
    /// *names* are not sensitive and the origin gate stays the security
    /// boundary, so reflecting maximizes compatibility (no "Authorization
    /// not allowed" surprises).
    reflect,
    /// Fixed allow-list: a preflight requesting anything outside it fails
    /// (no CORS headers on the 204); successful preflights advertise the
    /// joined list. Matching is case-insensitive. Include every header the
    /// client will send beyond the CORS-safelisted ones (`Content-Type`,
    /// `Authorization`, `X-Requested-With`, ...).
    list: []const []const u8,
};

/// All strings are borrowed and must outlive the `Cors`. Values go onto the
/// wire verbatim — they must not contain CR/LF/NUL (`Cors.init` panics, `cors: ...`, in every build mode, on an allowed origin, allowed header or exposed header that does).
pub const Options = struct {
    /// Default `.none`: explicit opt-in (deviation from rs/cors's `*`).
    allowed_origins: Origins = .none,
    /// Methods advertised by preflights (`Access-Control-Allow-Methods`)
    /// and required of actual cross-origin requests. Default = the
    /// CORS-safelisted set (rs/cors default). `OPTIONS` is always
    /// implicitly allowed.
    allowed_methods: []const http.Method = &.{ .get, .head, .post },
    /// Default `.reflect` — see `AllowedHeaders`.
    allowed_headers: AllowedHeaders = .reflect,
    /// Response headers cross-origin JS may read beyond the CORS-safelisted
    /// set (`Access-Control-Expose-Headers` on actual responses); empty =
    /// omit the header.
    exposed_headers: []const []const u8 = &.{},
    /// Emit `Access-Control-Allow-Credentials: true` (cookies/TLS client
    /// certs/Authorization travel cross-origin). Requires specific origins:
    /// combined with `.any` it is spec-forbidden and init fails with
    /// `error.CredentialsWithWildcardOrigin`.
    allow_credentials: bool = false,
    /// `Access-Control-Max-Age` — how long the browser may cache a
    /// preflight, in seconds. null (default) = omit the header (browsers
    /// then use their own default, typically 5 s); 0 = disable caching.
    max_age_s: ?u32 = null,
    /// **Deviation from spec-correct CORS — off by default.** See SPEC.md
    /// "Unconditional wildcard CORS" for the full rationale. Requires
    /// `allowed_origins = .any` (`Cors.init` rejects any other combination
    /// with `error.UnconditionalWildcardRequiresAnyOrigin`): this is not a
    /// generic "skip the gates" switch, it is the one named posture "wide
    /// open, always" that lets an existing always-open API adopt this
    /// module without changing what's on the wire. When true:
    ///   - every actual (non-preflight) response gets
    ///     `Access-Control-Allow-Origin: *`, even when `Origin` is absent or
    ///     the method isn't in `allowed_methods`;
    ///   - every `OPTIONS` request is intercepted and answered `204` with
    ///     the same wildcard header — not only a true preflight (one that
    ///     carries `Access-Control-Request-Method`).
    /// The two behaviours are one field, not two: both are facets of the
    /// same legacy posture (a CORS gate that never conditioned on `Origin`),
    /// and a consumer enabling only one half would still change the wire
    /// shape for the other kind of request — exactly the problem this
    /// option exists to avoid.
    allow_unconditional_wildcard: bool = false,
    /// Private Network Access (rs/cors `AllowPrivateNetwork`): a preflight
    /// that passes every gate and carries `Access-Control-Request-Private-
    /// Network: true` is answered with `Access-Control-Allow-Private-
    /// Network: true`, and the preflight `Vary` also names
    /// `Access-Control-Request-Private-Network`. Off by default: granting
    /// a public site access to the intranet is an explicit decision.
    allow_private_network: bool = false,
    /// Preflight pass-through (rs/cors `OptionsPassthrough`, expressjs
    /// `preflightContinue`): after the CORS preflight headers are set the
    /// handler chain still runs and answers the `OPTIONS` itself (no 204 is
    /// forced). Off by default: a preflight is answered here and routes
    /// nowhere. The handler's own `Vary` replaces the preflight `Vary`, the
    /// same hazard as for actual requests (SPEC.md "Threat model").
    preflight_passthrough: bool = false,
    /// Status of an intercepted preflight answer (rs/cors
    /// `OptionsSuccessStatus`, expressjs `optionsSuccessStatus`): 204 by
    /// default; a few legacy clients (old browsers, some proxies) choke on a
    /// 204 and want `200`. Only 2xx is accepted (`init` returns
    /// `InvalidPreflightStatus` otherwise): a redirect or an error status is
    /// not "success" and a browser would fail the preflight on it. Does not
    /// apply with `preflight_passthrough` (the handler picks the status).
    preflight_status: u16 = 204,
};

pub const InitError = error{
    OutOfMemory,
    /// `allowed_origins = .any` + `allow_credentials = true`: the Fetch
    /// spec forbids `Access-Control-Allow-Origin: *` with credentials.
    /// List the origins (or use a predicate) instead.
    CredentialsWithWildcardOrigin,
    /// `allow_unconditional_wildcard = true` with `allowed_origins != .any`:
    /// the option means "wildcard on every response" — it has nothing to
    /// gate on without `.any`, so it is rejected rather than silently
    /// downgraded to a no-op.
    UnconditionalWildcardRequiresAnyOrigin,
    /// `allowed_methods` named no method at all. `joinMethods` would happily
    /// return `""`, and every preflight would then emit a bare
    /// `Access-Control-Allow-Methods: ` — a silently degenerate policy
    /// instead of a config error. The comptime twin (`StaticOptions`,
    /// `validateStatic`) already refuses this with a `@compileError`; this
    /// is the runtime API's equivalent.
    EmptyAllowedMethods,
    /// `allowed_methods` holds `.other`, which names no method: a preflight
    /// grants method tokens, and an extension method has none here.
    UnnamedAllowedMethod,
    /// A `Origins.patterns.subdomains` entry is not `scheme://*.host[:port]`
    /// with exactly one `*` in the leftmost-label position and at least two
    /// host labels after it (`https://*.com` is refused: it would grant a
    /// whole public suffix).
    InvalidOriginPattern,
    /// `preflight_status` is outside 200..299.
    InvalidPreflightStatus,
};

// Digits of maxInt(u32) — the precomputed Access-Control-Max-Age value.
const HeaderValue = http.Server.ResponseWriter.HeaderValue;

const max_age_digits = std.fmt.count("{d}", .{std.math.maxInt(u32)});

/// Preflight responses vary by all three request inputs that shape them.
const preflight_vary = "Origin, Access-Control-Request-Method, Access-Control-Request-Headers";
/// ... plus the private-network request header when `allow_private_network`
/// is on (rs/cors cors.go:231-232).
const preflight_vary_pna = preflight_vary ++ ", Access-Control-Request-Private-Network";

// ── the middleware ──────────────────────────────────────────────────────────

/// Immutable, precomputed CORS policy + the `router.Middleware` over it.
/// Init once (any thread), then share freely; see the module doc.
pub const Cors = struct {
    gpa: Allocator,
    options: Options,
    /// `allowed_methods` joined as "GET, HEAD, POST" (owned).
    allow_methods_value: []const u8,
    /// `.list` allowed headers joined (owned); "" in `.reflect` mode.
    allow_headers_value: []const u8,
    /// `exposed_headers` joined (owned); "" when none.
    expose_headers_value: []const u8,
    /// Preformatted `max_age_s` digits (embedded — `Cors` must not move
    /// while serving).
    max_age_buf: [max_age_digits]u8 = undefined,
    max_age_len: usize = 0,

    /// Validate the configuration and precompute the joined header values
    /// (the only allocations this module ever makes). Configured strings
    /// are borrowed — they must outlive the returned `Cors`. Panics (`cors: ...`)
    /// on a configured origin or header containing CR/LF/NUL/a control byte.
    pub fn init(gpa: Allocator, options: Options) InitError!Cors {
        if (options.allowed_origins == .any and options.allow_credentials)
            return error.CredentialsWithWildcardOrigin;
        // `.any` is only the first spelling of "wildcard". A LIST entry can
        // be one too, and the tag check above cannot see it:
        //
        //   - `"null"` is the origin serialization of every *opaque* origin,
        //     which any attacker page can mint at will with
        //     `<iframe sandbox="allow-scripts">`. Granting it with
        //     credentials hands every site on the internet credentialed read
        //     access — the precise outcome this check exists to prevent, and
        //     it is a plausible-looking entry for an app that also runs from
        //     a sandboxed frame or `file://`.
        //   - `"*"` in a list is emitted verbatim by the exact-byte matcher,
        //     producing the literal `Access-Control-Allow-Origin: *` that the
        //     Fetch spec forbids alongside credentials.
        //
        // Rejected rather than downgraded, for the same reason as `.any`:
        // the documented way to opt into reflect-with-credentials is a
        // `.predicate`, which is explicit and greppable. Without credentials
        // both entries stay legal — `ACAO: null` is then just a public grant,
        // and the exact-byte-compare behaviour is deliberate.
        if (options.allow_credentials) {
            switch (options.allowed_origins) {
                .list => |l| for (l) |o| {
                    if (std.mem.eql(u8, o, "null") or std.mem.eql(u8, o, "*"))
                        return error.CredentialsWithWildcardOrigin;
                },
                .patterns => |p| for (p.exact) |o| {
                    if (std.mem.eql(u8, o, "null") or std.mem.eql(u8, o, "*"))
                        return error.CredentialsWithWildcardOrigin;
                },
                else => {},
            }
        }
        // A pattern is validated, never "best effort" matched: a typo such as
        // `https://*example.com` would otherwise silently grant
        // `https://evilexample.com`.
        switch (options.allowed_origins) {
            .patterns => |p| for (p.subdomains) |pat| {
                if (!validSubdomainPattern(pat)) return error.InvalidOriginPattern;
            },
            else => {},
        }
        if (options.allow_unconditional_wildcard and options.allowed_origins != .any)
            return error.UnconditionalWildcardRequiresAnyOrigin;
        if (options.preflight_status < 200 or options.preflight_status > 299)
            return error.InvalidPreflightStatus;
        if (options.allowed_methods.len == 0)
            return error.EmptyAllowedMethods;
        for (options.allowed_methods) |m| if (m == .other) return error.UnnamedAllowedMethod;
        // Configured values go onto the wire without a second check (borrowed,
        // see `HeaderValue`), so a CR/LF/NUL/control byte is refused here, in
        // every build mode. Origins are checked one by one, headers through
        // their joined form below.
        switch (options.allowed_origins) {
            .list => |l| for (l) |o| requireValue(o, "cors: an allowed origin contains a CR/LF/NUL/control byte"),
            .patterns => |p| for (p.exact) |o| requireValue(o, "cors: an allowed origin contains a CR/LF/NUL/control byte"),
            else => {},
        }

        const methods = try joinMethods(gpa, options.allowed_methods);
        errdefer gpa.free(methods);
        const allow_headers: []const u8 = switch (options.allowed_headers) {
            .reflect => "",
            .list => |l| try std.mem.join(gpa, ", ", l),
        };
        errdefer gpa.free(allow_headers);
        const expose_headers: []const u8 = if (options.exposed_headers.len == 0)
            ""
        else
            try std.mem.join(gpa, ", ", options.exposed_headers);

        requireValue(allow_headers, "cors: an allowed header contains a CR/LF/NUL/control byte");
        requireValue(expose_headers, "cors: an exposed header contains a CR/LF/NUL/control byte");
        var c: Cors = .{
            .gpa = gpa,
            .options = options,
            .allow_methods_value = methods,
            .allow_headers_value = allow_headers,
            .expose_headers_value = expose_headers,
        };
        if (options.max_age_s) |s| {
            // The buffer is sized for the largest u32.
            c.max_age_len = (std.mem.print(&c.max_age_buf, "{d}", .{s}) catch unreachable).len;
        }
        return c;
    }

    pub fn deinit(c: *Cors) void {
        c.gpa.free(c.allow_methods_value);
        c.gpa.free(c.allow_headers_value);
        c.gpa.free(c.expose_headers_value);
        c.* = undefined;
    }

    /// The `router.Middleware` (`state` = this immutable Cors — per
    /// instance, no globals; never mutated by `run`). Register it
    /// **globally** (`router.use`, before routes) so preflights are
    /// intercepted even where the route would 404/405.
    pub fn middleware(c: *const Cors) router.Middleware {
        // Middleware.state is a mutable pointer by type only — run() never
        // writes through it.
        return .{ .state = @constCast(c), .run = middlewareRun };
    }

    // ── the two request shapes ──────────────────────────────────────────

    /// Preflight: answer 204 (no body) and stop — the router never sees it.
    /// CORS headers only when origin + requested method + requested headers
    /// all pass; `Vary` always (rs/cors semantics).
    ///
    /// **Public on purpose** (`applyActual`'s twin): a server that is not
    /// routing through the middleware — its own dispatch, no `router` at
    /// all — intercepts `OPTIONS` + `Access-Control-Request-Method` itself
    /// and hands the pair here; this writes the complete preflight response
    /// head (status included). The caller ends the response and must not
    /// run a handler afterwards — a preflight is answered, never routed.
    pub fn applyPreflight(c: *const Cors, req: *const http.Server.Request, res: *http.Server.ResponseWriter) http.Server.ResponseWriter.SetHeaderError!void {
        res.setStatus(c.options.preflight_status);
        return c.writePreflightHeaders(PreflightIn.gather(req), res);
    }

    /// The request headers a preflight answer reads, found in ONE pass over
    /// the head instead of a `req.header` scan each (bench-cors `preflight`,
    /// 2026-10-23: the scans were the largest cost of the answer). First
    /// occurrence wins and values are OWS-trimmed, exactly as `req.header`.
    const PreflightIn = struct {
        origin: ?[]const u8 = null,
        acrm: ?[]const u8 = null,
        acrh: ?[]const u8 = null,
        pna: ?[]const u8 = null,

        fn gather(req: *const http.Server.Request) PreflightIn {
            var in: PreflightIn = .{};
            var it = req.iterateHeaders();
            while (it.next()) |h| {
                const slot: *?[]const u8 = switch (h.name.len) {
                    "Origin".len => if (std.ascii.eqlIgnoreCase(h.name, "Origin")) &in.origin else continue,
                    "Access-Control-Request-Method".len => if (std.ascii.eqlIgnoreCase(h.name, "Access-Control-Request-Method")) &in.acrm else continue,
                    "Access-Control-Request-Headers".len => if (std.ascii.eqlIgnoreCase(h.name, "Access-Control-Request-Headers")) &in.acrh else continue,
                    "Access-Control-Request-Private-Network".len => if (std.ascii.eqlIgnoreCase(h.name, "Access-Control-Request-Private-Network")) &in.pna else continue,
                    else => continue,
                };
                if (slot.* == null) slot.* = h.value;
            }
            return in;
        }
    };

    /// `applyPreflight` minus the status: what `preflight_passthrough` runs
    /// before handing the request on (the handler chooses the status).
    fn writePreflightHeaders(c: *const Cors, in: PreflightIn, res: *http.Server.ResponseWriter) http.Server.ResponseWriter.SetHeaderError!void {
        // Constant values: `setHeaderStatic` skips the run-time validation
        // and the copy into the response's header store.
        if (c.options.allow_private_network)
            try res.setHeaderStatic("Vary", preflight_vary_pna)
        else
            try res.setHeaderStatic("Vary", preflight_vary);

        // The `allow_unconditional_wildcard` deviation: every intercepted
        // OPTIONS — preflight or bare — gets the wildcard, unconditionally.
        // `allowed_origins = .any` is enforced at init, so there is exactly
        // one value to emit and no origin/method/header gate to run; a bare
        // OPTIONS (no ACRM) only ever reaches here because of this flag
        // (see `middlewareRun`), and it has no requested method/headers to
        // gate on regardless.
        //
        // SPEC.md frames this as skipping the origin/method/header GATES —
        // not skipping the emission. A `return` right after the origin
        // header used to do exactly that: a REAL preflight (ACRM present)
        // came back with only `Access-Control-Allow-Origin: *` and nothing
        // else. Per the Fetch CORS-preflight algorithm an absent
        // Allow-Methods yields an empty method set, so the browser fails a
        // preflighted DELETE/PUT/PATCH (or any non-safelisted header)
        // client-side — precisely the wire change this option exists to
        // avoid for a legacy always-open API (SPEC.md, README.md).
        if (c.options.allow_unconditional_wildcard) {
            try res.setHeaderStatic("Access-Control-Allow-Origin", "*");
            if (in.acrm == null) return; // bare OPTIONS: nothing more to advertise
            try res.setHeaderBorrowed("Access-Control-Allow-Methods", .{ .bytes = c.allow_methods_value });
            const acrh = in.acrh;
            switch (c.options.allowed_headers) {
                // Same HeaderBytesExhausted handling as the gated path below
                // (root.zig, long-ACRH MEDIUM finding): a failed reflect
                // omits the header rather than turning the promised 204
                // into a 500.
                .reflect => if (acrh) |h| {
                    if (h.len != 0) res.setHeader("Access-Control-Allow-Headers", h) catch |e| switch (e) {
                        error.HeaderBytesExhausted, error.TooManyHeaders => {},
                        else => return e,
                    };
                },
                .list => if (c.allow_headers_value.len != 0)
                    try res.setHeaderBorrowed("Access-Control-Allow-Headers", .{ .bytes = c.allow_headers_value }),
            }
            // `allow_credentials` is unreachable here — rejected together
            // with `.any` at init (same as `applyActual`).
            try c.privateNetworkGrant(in.pna, res);
            if (c.options.max_age_s != null)
                try res.setHeaderBorrowed("Access-Control-Max-Age", .{ .bytes = c.max_age_buf[0..c.max_age_len] });
            return;
        }

        emit: {
            const origin = in.origin orelse break :emit;
            const grant = c.grantOrigin(origin) orelse break :emit;
            // The middleware only routes true preflights (ACRM present)
            // here, but a direct `applyPreflight` caller might not honor
            // that contract — an absent ACRM is then a failed preflight
            // (headerless 204), never a crash.
            const req_method = in.acrm orelse break :emit;
            if (!c.methodTokenAllowed(req_method)) break :emit;
            const acrh = in.acrh;
            if (c.options.allowed_headers == .list) {
                if (acrh) |h| if (!c.requestedHeadersAllowed(h)) break :emit;
            }

            // Only a request-derived echo spends the response's copy budget (and
            // can fail on it): a failed echo is a failed preflight, not a 500, and
            // `putHeader` leaves the response as it was on that error. Everything
            // that lives on `Cors` is borrowed or static, so nothing below can
            // run out of bytes.
            if (!try setAllowOrigin(res, grant)) break :emit;
            try res.setHeaderBorrowed("Access-Control-Allow-Methods", .{ .bytes = c.allow_methods_value });
            switch (c.options.allowed_headers) {
                // Echo the request's own slice — it outlives the response
                // head (written before the handler scope ends).
                // A reflected value is the one header whose SIZE is chosen by
                // the client, and the response's header-copy store is much
                // smaller than the head the parser will accept — so a long
                // enough `Access-Control-Request-Headers` cannot be echoed
                // back. Propagating that error turned this module's promised
                // 204 into a 500 straight out of `serveStream`'s handler-error
                // path: an unauthenticated remote could pick the status code.
                // Omitting the header instead IS the documented failure mode
                // (a failed preflight is a 204 without the CORS headers) and
                // the browser reads it as the "no" it is.
                .reflect => if (acrh) |h| {
                    if (h.len != 0) res.setHeader("Access-Control-Allow-Headers", h) catch |e| switch (e) {
                        error.HeaderBytesExhausted, error.TooManyHeaders => {},
                        else => return e,
                    };
                },
                .list => if (c.allow_headers_value.len != 0)
                    try res.setHeaderBorrowed("Access-Control-Allow-Headers", .{ .bytes = c.allow_headers_value }),
            }
            if (c.options.allow_credentials)
                try res.setHeaderStatic("Access-Control-Allow-Credentials", "true");
            try c.privateNetworkGrant(in.pna, res);
            if (c.options.max_age_s != null)
                try res.setHeaderBorrowed("Access-Control-Max-Age", .{ .bytes = c.max_age_buf[0..c.max_age_len] });
        }
        // Short-circuit: 204, no body — `next` is never called for a
        // preflight, so no downstream handler runs. This used to force an
        // early `end()`, but nothing written above needs it: the reflected
        // `Access-Control-Allow-Headers` is the *request's* own header
        // slice (outlives the response head regardless of copying — see the
        // comment above), and every other value here lives on `c`, not on
        // this stack frame. The early `end()` bought nothing and cost the
        // same thing it cost `ratelimit`/`throttle`: this call happens
        // *inside* the middleware chain (via `next.run`, unlike the
        // router's trailing-slash redirect, which answers outside it), so
        // an OUTER middleware doing work after `next.run` — `sessions`
        // saves its cookie there, `csrf` issues its token there — could not
        // touch a preflight response whose head had already gone out.
    }

    /// Private Network Access answer (rs/cors cors.go:390): only when the
    /// option is on and the request says exactly `true`.
    fn privateNetworkGrant(c: *const Cors, pna: ?[]const u8, res: *http.Server.ResponseWriter) http.Server.ResponseWriter.SetHeaderError!void {
        if (!c.options.allow_private_network) return;
        const v = pna orelse return;
        if (std.mem.eql(u8, v, "true"))
            try res.setHeaderStatic("Access-Control-Allow-Private-Network", "true");
    }

    /// Actual request: set the response CORS headers when Origin + method
    /// pass; otherwise leave the response untouched. The chain runs either
    /// way (CORS withholds readability, it never blocks handling).
    ///
    /// **Public on purpose, beyond `middlewareRun`'s automatic call before
    /// `next.run`.** `cors` sets these headers *before* the handler chain
    /// runs (see SPEC.md "Header timing vs. `ResponseWriter.reset()`" for
    /// why: setting them after `next.run` would error `HeadersSent` on any
    /// handler that has already started streaming). A response-rewriting
    /// middleware that calls `ResponseWriter.reset()` *after* `next.run` —
    /// e.g. to replace a `text/plain` denial body with JSON — wipes
    /// everything `cors` set, `reset` included, since it clears the header
    /// list wholesale. Call `your_cors.applyActual(ctx.req, ctx.res)` again
    /// right after your `reset()`, before writing the new body: it re-runs
    /// the exact same gate (idempotent, safe to call twice).
    pub fn applyActual(c: *const Cors, req: *const http.Server.Request, res: *http.Server.ResponseWriter) http.Server.ResponseWriter.SetHeaderError!void {
        if (c.options.allow_unconditional_wildcard) {
            // Deviation (SPEC.md): every actual response gets the wildcard,
            // regardless of Origin presence or the method gate.
            // `allow_credentials` is unreachable here — rejected together
            // with `.any` at init — so there is nothing to gate on it either.
            try res.setHeaderStatic("Access-Control-Allow-Origin", "*");
            if (c.expose_headers_value.len != 0)
                try res.setHeaderBorrowed("Access-Control-Expose-Headers", .{ .bytes = c.expose_headers_value });
            return;
        }

        // A non-`*` policy makes every actual response depend on `Origin` —
        // granted, refused or absent — so `Vary: Origin` goes on all of
        // them, before any gate (rs/cors `handleActualRequest`: "Always set
        // Vary"). Set only on a grant, a shared cache could store a response
        // without CORS headers (no or a refused Origin) and serve it to an
        // allowed cross-origin page, which the browser then blocks (audit
        // 2026-10-19 S8-2). The literal `*` does not vary, and `.none`
        // answers every Origin the same (nothing). On a grant `Vary` follows
        // `Access-Control-Allow-Origin`, as before (the frozen browser-oracle
        // answers pin that order).
        const varies = switch (c.options.allowed_origins) {
            .none, .any => false,
            .list, .predicate, .patterns => true,
        };
        const grant = grant: {
            const origin = req.header("Origin") orelse break :grant null;
            const g = c.grantOrigin(origin) orelse break :grant null;
            // rs/cors gate: an actual method outside allowed_methods gets no
            // CORS headers either (OPTIONS always passes, see methodTokenAllowed).
            if (!c.methodTokenAllowed(req.methodName())) break :grant null;
            break :grant g;
        } orelse {
            if (varies) try res.setHeaderStatic("Vary", "Origin");
            return;
        };

        if (!try setAllowOrigin(res, grant)) {
            // Cannot echo: no grant, but the response still varies by Origin.
            if (varies) try res.setHeaderStatic("Vary", "Origin");
            return;
        }
        if (varies) try res.setHeaderStatic("Vary", "Origin");
        if (c.options.allow_credentials)
            try res.setHeaderStatic("Access-Control-Allow-Credentials", "true");
        if (c.expose_headers_value.len != 0)
            try res.setHeaderBorrowed("Access-Control-Expose-Headers", .{ .bytes = c.expose_headers_value });
    }

    // ── the gates — pure, string-level, public ─────────────────────────
    //
    // The decision half of both request shapes, decoupled from any request
    // or response type: a consumer with its own HTTP plumbing runs the same
    // policy over the raw header values and emits whatever it emits.

    /// The `Access-Control-Allow-Origin` value for this request, or null
    /// when the origin is not allowed: `*` for `.any`, else the specific
    /// origin echoed back. Exact byte compare for `.list` (see module doc).
    /// Pure — `origin` is the raw `Origin` header value.
    pub fn allowOriginValue(c: *const Cors, origin: []const u8) ?[]const u8 {
        return (c.grantOrigin(origin) orelse return null).value;
    }

    /// An origin grant: `value` is what goes into `Access-Control-Allow-Origin`.
    /// `owned` = it is a slice of the configuration (or the static `*`), checked
    /// at init and valid as long as the `Cors`, so it is lent to the response;
    /// otherwise it is the request's own Origin and goes through the copying
    /// `setHeader`.
    const Grant = struct { value: []const u8, owned: bool };

    fn grantOrigin(c: *const Cors, origin: []const u8) ?Grant {
        return switch (c.options.allowed_origins) {
            .none => null,
            .any => .{ .value = "*", .owned = true }, // .any + credentials is rejected at init
            .list => |l| for (l) |o| {
                if (std.mem.eql(u8, o, origin)) break .{ .value = o, .owned = true };
            } else null,
            .predicate => |p| if (p.allow(p.ctx, origin)) .{ .value = origin, .owned = false } else null,
            .patterns => |p| blk: {
                for (p.exact) |o| {
                    if (std.mem.eql(u8, o, origin)) break :blk .{ .value = o, .owned = true };
                }
                for (p.subdomains) |pat| {
                    if (matchSubdomain(pat, origin)) break :blk .{ .value = origin, .owned = false };
                }
                break :blk null;
            },
        };
    }

    /// Method-token check against `allowed_methods`, byte for byte: a
    /// method is case-sensitive (RFC 9110 §9.1), and so is the browser's
    /// own check of a preflight answer. OPTIONS is always allowed (rs/cors:
    /// the preflight vehicle itself is never the thing being permitted).
    /// Pure — `token` is a raw method token (an actual request's method, or
    /// a preflight's `Access-Control-Request-Method` value).
    ///
    /// ⛔ It used to ignore case, so a preflight for `patch` -- which
    /// `fetch()` does not upper-case, unlike GET/POST/PUT/DELETE -- was
    /// granted with `Access-Control-Allow-Methods: ..., PATCH`, an answer
    /// Chrome then refused (`patch` is not in it). A grant no browser
    /// honours; the browser oracle, 2026-10-05.
    pub fn methodTokenAllowed(c: *const Cors, token: []const u8) bool {
        if (std.mem.eql(u8, token, "OPTIONS")) return true;
        for (c.options.allowed_methods) |m| {
            if (std.mem.eql(u8, token, m.token())) return true;
        }
        return false;
    }

    /// Every header named in the preflight's `Access-Control-Request-Headers`
    /// (comma-separated, OWS-tolerant) must be allowed by the policy. Pure —
    /// `acrh` is the raw header value.
    ///
    /// In `.reflect` mode the answer is `true` for any input: reflection
    /// grants whatever was asked for, so there is no list to fail against.
    /// This used to read `.list` unconditionally and merely *document* that
    /// it "asserts `.list` mode" — but nothing asserted it, and the only
    /// thing standing between a `.reflect` policy and 16 undefined bytes
    /// read as a `ptr`/`len` pair was Zig's inactive-field safety check,
    /// which ReleaseFast removes. That was reachable from the default
    /// configuration (`allowed_headers` defaults to `.reflect`) through an
    /// API the README advertises with no precondition, so the mode is now
    /// answered instead of assumed.
    pub fn requestedHeadersAllowed(c: *const Cors, acrh: []const u8) bool {
        const list = switch (c.options.allowed_headers) {
            .reflect => return true,
            .list => |l| l,
        };
        var it = std.mem.splitScalar(u8, acrh, ',');
        while (it.next()) |raw| {
            const name = std.mem.trim(u8, raw, " \t");
            if (name.len == 0) continue;
            const ok = for (list) |h| {
                // A configured name is trimmed as a requested one is: `" X-A"`
                // used to match nothing, while the browser reads the joined
                // `Access-Control-Allow-Headers` with the spaces stripped
                // (the browser oracle, 2026-10-05).
                if (std.ascii.eqlIgnoreCase(std.mem.trim(u8, h, " \t"), name)) break true;
            } else false;
            if (!ok) return false;
        }
        return true;
    }
};

/// Write `Access-Control-Allow-Origin` for a grant. False = a request-derived
/// echo that the response's header-copy store cannot hold (the caller treats it
/// as no grant); the response is unchanged then.
fn setAllowOrigin(res: *http.Server.ResponseWriter, g: Cors.Grant) http.Server.ResponseWriter.SetHeaderError!bool {
    if (g.owned) {
        try res.setHeaderBorrowed("Access-Control-Allow-Origin", .{ .bytes = g.value });
        return true;
    }
    res.setHeader("Access-Control-Allow-Origin", g.value) catch |e| switch (e) {
        error.HeaderBytesExhausted, error.TooManyHeaders => return false,
        else => return e,
    };
    return true;
}

fn middlewareRun(state: ?*anyopaque, ctx: *router.Ctx, next: router.Next) anyerror!void {
    const c: *const Cors = @ptrCast(@alignCast(state.?));
    // A preflight is OPTIONS *with* Access-Control-Request-Method — a plain
    // OPTIONS request (no ACRM) is an actual request and routes normally.
    // `allow_unconditional_wildcard` deviates: it treats EVERY OPTIONS as
    // interceptable, ACRM or not (see the module doc + SPEC.md).
    if (ctx.req.method == .options) {
        const in = Cors.PreflightIn.gather(ctx.req);
        if (in.acrm != null or c.options.allow_unconditional_wildcard) {
            if (c.options.preflight_passthrough) {
                // rs/cors OptionsPassthrough (cors.go:281): headers, then the chain.
                try c.writePreflightHeaders(in, ctx.res);
                return next.run(ctx);
            }
            // short-circuit: next is never called
            ctx.res.setStatus(c.options.preflight_status);
            return c.writePreflightHeaders(in, ctx.res);
        }
    }
    try c.applyActual(ctx.req, ctx.res);
    return next.run(ctx);
}

// ── static CORS (deliberate deviation, comptime) ────────────────────────────
//
// The second named posture beside `allow_unconditional_wildcard`, for the
// same adoption reason (SPEC.md): a public read-only API whose grant is a
// BUILD-TIME CONSTANT — one origin value (`*` or one fixed origin) stamped
// on every response and every preflight, regardless of `Origin`. No gates
// run, so there is nothing to precompute, nothing to allocate and no `Vary`
// to emit (the response never varies by request); the whole policy compiles
// to `setHeaderStatic` slot writes. Spelled as its own option set rather
// than a comptime twin of `Options` because the semantics genuinely differ:
// gated CORS decides per request, static CORS decided when the binary was
// built. A deployment that needs different answers for different origins
// needs the gated `Cors`, not a flag here.
//
// `allow_credentials` is structurally absent on purpose: a constant grant
// with credentials would hand every website credentialed access — the exact
// combination `Cors.init` rejects — so the knob does not exist to misuse.

/// The static-grant policy. Every field is comptime data; validation
/// happens at compile time inside the apply functions.
pub const StaticOptions = struct {
    /// The `Access-Control-Allow-Origin` value: `"*"`, or one fixed origin
    /// such as `"https://app.example"`. Sent on every actual response and
    /// every preflight answer, regardless of the request's `Origin`.
    allow_origin: []const u8 = "*",
    /// Preflight `Access-Control-Allow-Methods`, verbatim. The default is
    /// the read-only pair — the shape this posture exists for; a server
    /// that takes writes names them explicitly ("GET, HEAD, POST").
    allow_methods: []const u8 = "GET, HEAD",
    /// Preflight `Access-Control-Allow-Headers`. Null reflects the
    /// request's `Access-Control-Request-Headers` verbatim (the `.reflect`
    /// stance of the gated middleware; header names are not sensitive and
    /// the codec refuses CR/LF, so a hostile value fails the preflight
    /// instead of splitting the response).
    allow_headers: ?[]const u8 = null,
    /// Preflight `Access-Control-Max-Age`, seconds. 0 omits the header.
    /// A day by default, because the grant is static — it cannot change
    /// without a new binary.
    max_age_s: u32 = 86_400,
    /// `Access-Control-Expose-Headers` on actual responses; null omits.
    expose_headers: ?[]const u8 = null,
    /// Status of the preflight answer (see `Options.preflight_status`);
    /// 2xx only, checked at compile time.
    preflight_status: u16 = 204,
};

/// True for a real preflight: `OPTIONS` carrying
/// `Access-Control-Request-Method`. The interception test a router-free
/// consumer runs before choosing `applyPreflightStatic` over
/// `applyActualStatic`.
pub fn isPreflight(req: *const http.Server.Request) bool {
    return req.method == .options and req.header("Access-Control-Request-Method") != null;
}

/// The actual-response half of the static posture: the constant grant (and
/// the optional expose list), paid at compile time. Call it before anything
/// else touches the response head, on every response the server chooses to
/// give.
pub fn applyActualStatic(comptime o: StaticOptions, res: *http.Server.ResponseWriter) error{ HeadersSent, TooManyHeaders }!void {
    comptime validateStatic(o);
    try res.setHeaderStatic("Access-Control-Allow-Origin", o.allow_origin);
    if (comptime o.expose_headers) |v| try res.setHeaderStatic("Access-Control-Expose-Headers", v);
}

/// The preflight half of the static posture: writes the complete 204 head —
/// always a grant, no gates. The caller intercepts (`isPreflight`), ends
/// the response afterwards, and never routes it. The one runtime path is
/// header reflection (`allow_headers = null`), which echoes the request's
/// own slice through the validating `setHeader`.
pub fn applyPreflightStatic(comptime o: StaticOptions, req: *const http.Server.Request, res: *http.Server.ResponseWriter) http.Server.ResponseWriter.SetHeaderError!void {
    comptime validateStatic(o);
    res.setStatus(o.preflight_status);
    try res.setHeaderStatic("Access-Control-Allow-Origin", o.allow_origin);
    try res.setHeaderStatic("Access-Control-Allow-Methods", o.allow_methods);
    if (comptime o.allow_headers) |h| {
        try res.setHeaderStatic("Access-Control-Allow-Headers", h);
    } else {
        // Reflection is the one runtime path in this posture, and it makes
        // the response depend on a request header — so this response, alone
        // among the static ones, has to say so. Without it a shared cache
        // stores one client's `Access-Control-Allow-Headers` and replays it
        // to the next, whose requested set is different; `max_age_s` defaults
        // to a day, so the wrong answer sticks. The gated middleware already
        // names this header in `preflight_vary` for exactly this reason.
        //
        // It stays comptime-conditional: a policy that pins `allow_headers`
        // is genuinely constant and keeps the posture's no-`Vary` promise.
        try res.setHeaderStatic("Vary", "Access-Control-Request-Headers");
        if (req.header("Access-Control-Request-Headers")) |h| {
            // Same reasoning as the gated `.reflect` branch: the client picks
            // this value's length, the header-copy store is smaller than the
            // head the parser accepts, and a `try` here would answer 500 to a
            // request this posture documents as "always a grant". Dropping
            // the echoed header leaves the 204 intact.
            if (h.len != 0) res.setHeader("Access-Control-Allow-Headers", h) catch |e| switch (e) {
                error.HeaderBytesExhausted, error.TooManyHeaders => {},
                else => return e,
            };
        }
    }
    if (comptime o.max_age_s != 0) try res.setHeaderStatic(
        "Access-Control-Max-Age",
        std.fmt.comptimePrint("{d}", .{o.max_age_s}),
    );
}

fn validateStatic(comptime o: StaticOptions) void {
    if (o.preflight_status < 200 or o.preflight_status > 299) @compileError(
        "cors.StaticOptions.preflight_status must be a 2xx status.",
    );
    // Value bytes and header-name rules are enforced by setHeaderStatic's
    // own compile errors; what it cannot know is that an empty grant or
    // method list is never what a CORS policy means.
    if (o.allow_origin.len == 0) @compileError(
        "cors.StaticOptions.allow_origin must be \"*\" or one origin — an empty value grants nothing and confuses caches.",
    );
    if (o.allow_methods.len == 0) @compileError(
        "cors.StaticOptions.allow_methods must name at least one method token.",
    );
}

/// `scheme://*.host[:port]`: one `*`, directly after `://` and before a `.`,
/// at least two host labels after it, an optional all-digit port, nothing
/// else (no path, userinfo, query, second `*`).
fn validSubdomainPattern(p: []const u8) bool {
    const sep = std.mem.find(u8, p, "://") orelse return false;
    if (sep == 0) return false;
    for (p[0..sep]) |ch| {
        if (!(std.ascii.isAlphanumeric(ch) or ch == '+' or ch == '-' or ch == '.')) return false;
    }
    const rest = p[sep + 3 ..];
    if (rest.len < 4 or rest[0] != '*' or rest[1] != '.') return false;
    const authority = rest[2..];
    var host = authority;
    if (std.mem.findScalar(u8, authority, ':')) |colon| {
        host = authority[0..colon];
        const port = authority[colon + 1 ..];
        if (port.len == 0 or port.len > 5) return false;
        for (port) |ch| if (!std.ascii.isDigit(ch)) return false;
    }
    var labels: usize = 0;
    var it = std.mem.splitScalar(u8, host, '.');
    while (it.next()) |label| {
        if (!validLabel(label)) return false;
        labels += 1;
    }
    return labels >= 2;
}

fn validLabel(label: []const u8) bool {
    if (label.len == 0) return false;
    for (label) |ch| {
        // Lower case only: browsers serialize the host lower-cased (WHATWG
        // URL host parsing), so an upper-case label is not one a browser
        // sends, and a pattern holding one would never match.
        if (!(std.ascii.isLower(ch) or std.ascii.isDigit(ch) or ch == '-' or ch == '_')) return false;
    }
    return true;
}

/// Does `origin` match a pattern `validSubdomainPattern` accepted? The text
/// before the `*` (scheme and `://`) and after it (`.host[:port]`) must be the
/// origin's exact start and end, and what the `*` covers must be one or more
/// complete labels: so the match can neither leave the host (`/`, `@`, `:`,
/// `?` are not label bytes) nor be empty (`https://.example.com`).
/// rs/cors (utils.go:12-16) accepts ANY bytes for the `*` and lowercases both
/// sides; ours is stricter on the first and byte-exact on the second.
fn matchSubdomain(pattern: []const u8, origin: []const u8) bool {
    const star = std.mem.findScalar(u8, pattern, '*') orelse return false;
    const prefix = pattern[0..star];
    const suffix = pattern[star + 1 ..];
    if (origin.len <= prefix.len + suffix.len) return false;
    if (!std.mem.startsWith(u8, origin, prefix) or !std.mem.endsWith(u8, origin, suffix)) return false;
    const mid = origin[prefix.len .. origin.len - suffix.len];
    var it = std.mem.splitScalar(u8, mid, '.');
    while (it.next()) |label| {
        if (!validLabel(label)) return false;
    }
    return true;
}

/// Join method tokens with ", " into one owned slice.
fn joinMethods(gpa: Allocator, methods: []const http.Method) Allocator.Error![]const u8 {
    var total: usize = 0;
    for (methods, 0..) |m, i| {
        if (i != 0) total += 2;
        total += m.token().len;
    }
    const buf = try gpa.alloc(u8, total);
    var w: std.Io.Writer = .fixed(buf);
    for (methods, 0..) |m, i| {
        if (i != 0) w.writeAll(", ") catch unreachable;
        w.writeAll(m.token()) catch unreachable;
    }
    return buf;
}

/// Header values go onto the wire verbatim — refuse response-splitting
/// characters in configuration, in every build mode (the same rule as
/// `HeaderValue.init`, which is what the borrowed values were promised).
fn requireValue(v: []const u8, comptime msg: []const u8) void {
    _ = HeaderValue.init(v) catch @panic(msg);
}

// ── tests (offline — through http.Server.serveStream, no socket) ────────────

const testing = std.testing;
const fuzzseed = @import("testkit").fuzz;
const Reader = std.Io.Reader;
const Writer = std.Io.Writer;

/// Drive a router through `http.Server.serveStream` with canned wire bytes
/// (same harness as the router/security-headers tests).
fn runWire(r: *router.Router, bytes: []const u8, out_buf: []u8) []const u8 {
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
    }, &in, &out, .{
        .head = &head_buf,
        .request_body = &request_body_buf,
        .response_body = &response_body_buf,
        .chunk = &chunk_buf,
    });
    return out.buffered();
}

/// "METHOD target" request with extra header lines ("" or "Name: v\r\n"...).
fn wire(comptime method: []const u8, comptime target: []const u8, comptime extra: []const u8) []const u8 {
    return method ++ " " ++ target ++ " HTTP/1.1\r\nHost: t\r\n" ++ extra ++ "Connection: close\r\n\r\n";
}

fn expectStatus(got: []const u8, comptime status: []const u8) !void {
    try testing.expect(std.mem.startsWith(u8, got, "HTTP/1.1 " ++ status));
}

fn expectHeaderLine(got: []const u8, comptime line: []const u8) !void {
    try testing.expect(std.mem.find(u8, got, "\r\n" ++ line ++ "\r\n") != null);
}

fn expectNoHeader(got: []const u8, comptime name: []const u8) !void {
    try testing.expect(std.ascii.findIgnoreCase(got, "\r\n" ++ name ++ ":") == null);
}

fn expectNoCorsHeaders(got: []const u8) !void {
    try expectNoHeader(got, "Access-Control-Allow-Origin");
    try expectNoHeader(got, "Access-Control-Allow-Methods");
    try expectNoHeader(got, "Access-Control-Allow-Headers");
    try expectNoHeader(got, "Access-Control-Allow-Credentials");
    try expectNoHeader(got, "Access-Control-Expose-Headers");
    try expectNoHeader(got, "Access-Control-Max-Age");
}

/// Handler-invocation flag, carried via `Ctx.state` — no globals.
const Flag = struct {
    hit: bool = false,

    fn of(ctx: *router.Ctx) *Flag {
        return @ptrCast(@alignCast(ctx.state.?));
    }
};

fn hOk(ctx: *router.Ctx) anyerror!void {
    if (ctx.state != null) Flag.of(ctx).hit = true;
    try ctx.res.writeAll("ok");
}

/// A router with the given cors middleware installed globally + GET/POST /t.
fn testRouter(c: *const Cors, flag: ?*Flag) !router.Router {
    var r = router.Router.init(testing.allocator);
    errdefer r.deinit();
    if (flag) |f| r.state = f;
    try r.use(c.middleware());
    try r.get("/t", hOk);
    try r.post("/t", hOk);
    return r;
}

const preflight_wire = wire("OPTIONS", "/t", "Origin: https://app.example\r\n" ++
    "Access-Control-Request-Method: POST\r\n" ++
    "Access-Control-Request-Headers: content-type, authorization\r\n");

test "preflight: golden 204 with the full header set; handler not invoked" {
    var c: Cors = try .init(testing.allocator, .{
        .allowed_origins = .{ .list = &.{"https://app.example"} },
        .allowed_methods = &.{ .get, .post },
        .allowed_headers = .{ .list = &.{ "Content-Type", "Authorization" } },
        .max_age_s = 600,
    });
    defer c.deinit();
    var flag: Flag = .{};
    var r = try testRouter(&c, &flag);
    defer r.deinit();

    var buf: [2048]u8 = undefined;
    // Byte-exact: 204, no body, exactly these headers in this order. The
    // Allow line is the router's: /t has no OPTIONS route, so dispatch's
    // 405 path sets it before the global chain runs — the interception
    // keeps it (harmless and informative on a 204).
    try testing.expectEqualStrings("HTTP/1.1 204 No Content\r\n" ++
        "Allow: GET, HEAD, POST\r\n" ++
        "Vary: Origin, Access-Control-Request-Method, Access-Control-Request-Headers\r\n" ++
        "Access-Control-Allow-Origin: https://app.example\r\n" ++
        "Access-Control-Allow-Methods: GET, POST\r\n" ++
        "Access-Control-Allow-Headers: Content-Type, Authorization\r\n" ++
        "Access-Control-Max-Age: 600\r\n" ++
        "Connection: close\r\n" ++
        "\r\n", runWire(&r, preflight_wire, &buf));
    try testing.expect(!flag.hit);
}

/// A synthetic "outer" middleware shaped like `sessions`/`csrf`: it lets the
/// chain run, then tries to write a header afterward, swallowing failure
/// the way `csrf.issue` swallows `addSetCookie`'s error with `catch {}`.
/// Registered *before* `cors` in the chain, so it wraps it — its own
/// `next.run` call is what runs `cors`'s `middlewareRun`, preflight
/// short-circuit included.
fn mwOuterCookie(_: ?*anyopaque, ctx: *router.Ctx, next: router.Next) anyerror!void {
    try next.run(ctx);
    ctx.res.addSetCookie("session=abc") catch {};
}

test "preflight: an OUTER middleware writing after next.run still lands its header" {
    // Before this task, `handlePreflight` forced an early `end()`, so an
    // outer middleware working after `next.run` — exactly `sessions`
    // (save/destroy) and `csrf` (issue) — would have this call return
    // `error.HeadersSent`, swallowed silently by the `catch {}` both use.
    // This is the preflight analogue of the defect `6ba5d7d` found and
    // fixed for `ratelimit`'s 429 and `throttle`'s 503.
    var c: Cors = try .init(testing.allocator, .{
        .allowed_origins = .{ .list = &.{"https://app.example"} },
        .allowed_methods = &.{ .get, .post },
    });
    defer c.deinit();

    var r = router.Router.init(testing.allocator);
    defer r.deinit();
    try r.use(.{ .run = mwOuterCookie });
    try r.use(c.middleware());
    try r.get("/t", hOk);

    var buf: [2048]u8 = undefined;
    const got = runWire(&r, preflight_wire, &buf);
    try expectStatus(got, "204");
    try expectHeaderLine(got, "Set-Cookie: session=abc");
}

test "preflight: .reflect echoes Access-Control-Request-Headers verbatim; absent ACRH emits none" {
    var c: Cors = try .init(testing.allocator, .{
        .allowed_origins = .{ .list = &.{"https://app.example"} },
    });
    defer c.deinit();
    var r = try testRouter(&c, null);
    defer r.deinit();

    var buf: [2048]u8 = undefined;
    const got = runWire(&r, preflight_wire, &buf);
    try expectStatus(got, "204");
    try expectHeaderLine(got, "Access-Control-Allow-Headers: content-type, authorization");
    // No max_age_s configured → no Max-Age header.
    try expectNoHeader(got, "Access-Control-Max-Age");

    const got2 = runWire(&r, wire("OPTIONS", "/t", "Origin: https://app.example\r\n" ++
        "Access-Control-Request-Method: GET\r\n"), &buf);
    try expectStatus(got2, "204");
    try expectHeaderLine(got2, "Access-Control-Allow-Origin: https://app.example");
    try expectNoHeader(got2, "Access-Control-Allow-Headers");
}

test "preflight: failing any gate → 204 with Vary but zero CORS headers" {
    var c: Cors = try .init(testing.allocator, .{
        .allowed_origins = .{ .list = &.{"https://app.example"} },
        .allowed_methods = &.{ .get, .post },
        .allowed_headers = .{ .list = &.{"Content-Type"} },
    });
    defer c.deinit();
    var flag: Flag = .{};
    var r = try testRouter(&c, &flag);
    defer r.deinit();
    var buf: [2048]u8 = undefined;

    { // disallowed origin (byte compare: case matters)
        const got = runWire(&r, wire("OPTIONS", "/t", "Origin: https://evil.example\r\n" ++
            "Access-Control-Request-Method: POST\r\n"), &buf);
        try expectStatus(got, "204");
        try expectHeaderLine(got, "Vary: " ++ preflight_vary);
        try expectNoCorsHeaders(got);
        const got_case = runWire(&r, wire("OPTIONS", "/t", "Origin: HTTPS://APP.EXAMPLE\r\n" ++
            "Access-Control-Request-Method: POST\r\n"), &buf);
        try expectNoCorsHeaders(got_case);
    }
    { // disallowed requested method
        const got = runWire(&r, wire("OPTIONS", "/t", "Origin: https://app.example\r\n" ++
            "Access-Control-Request-Method: DELETE\r\n"), &buf);
        try expectStatus(got, "204");
        try expectNoCorsHeaders(got);
    }
    { // disallowed requested header in .list mode
        const got = runWire(&r, wire("OPTIONS", "/t", "Origin: https://app.example\r\n" ++
            "Access-Control-Request-Method: POST\r\n" ++
            "Access-Control-Request-Headers: content-type, x-evil\r\n"), &buf);
        try expectStatus(got, "204");
        try expectNoCorsHeaders(got);
    }
    { // no Origin at all (not a real browser preflight)
        const got = runWire(&r, wire("OPTIONS", "/t", "Access-Control-Request-Method: POST\r\n"), &buf);
        try expectStatus(got, "204");
        try expectNoCorsHeaders(got);
    }
    try testing.expect(!flag.hit); // intercepted every time
}

test "preflight: .list allowed_headers with NO Access-Control-Request-Headers still emits Allow-Headers" {
    // The gate at handlePreflight only checks requestedHeadersAllowed when
    // ACRH is present — a preflight requesting no extra headers at all must
    // still pass and advertise the configured list. Every other .list test
    // sends an ACRH, so this "absent" branch was never exercised.
    var c: Cors = try .init(testing.allocator, .{
        .allowed_origins = .{ .list = &.{"https://app.example"} },
        .allowed_headers = .{ .list = &.{"Content-Type"} },
    });
    defer c.deinit();
    var r = try testRouter(&c, null);
    defer r.deinit();
    var buf: [2048]u8 = undefined;

    const got = runWire(&r, wire("OPTIONS", "/t", "Origin: https://app.example\r\n" ++
        "Access-Control-Request-Method: POST\r\n"), &buf);
    try expectStatus(got, "204");
    try expectHeaderLine(got, "Access-Control-Allow-Origin: https://app.example");
    try expectHeaderLine(got, "Access-Control-Allow-Headers: Content-Type");
}

test "methodTokenAllowed is case-sensitive, as the browser's check is" {
    // `fetch()` upper-cases only DELETE/GET/HEAD/OPTIONS/POST/PUT; a script's
    // `patch` reaches the preflight as `patch`, and Chrome refuses an answer
    // that lists `PATCH` (browser_oracle_test.zig). Granting it was a grant
    // no browser honours.
    var c: Cors = try .init(testing.allocator, .{
        .allowed_origins = .any,
        .allowed_methods = &.{ .get, .patch },
    });
    defer c.deinit();
    try testing.expect(c.methodTokenAllowed("GET"));
    try testing.expect(c.methodTokenAllowed("PATCH"));
    try testing.expect(!c.methodTokenAllowed("patch"));
    try testing.expect(!c.methodTokenAllowed("GeT"));
    try testing.expect(c.methodTokenAllowed("OPTIONS"));
    try testing.expect(!c.methodTokenAllowed("POST"));
}

test "actual: a list policy sends Vary: Origin even without an Origin header (audit S8-2)" {
    var c: Cors = try .init(testing.allocator, .{
        .allowed_origins = .{ .list = &.{"https://app.example"} },
    });
    defer c.deinit();
    var r = try testRouter(&c, null);
    defer r.deinit();
    var buf: [2048]u8 = undefined;
    const got = runWire(&r, wire("GET", "/t", ""), &buf);
    try expectStatus(got, "200");
    try expectNoCorsHeaders(got);
    try expectHeaderLine(got, "Vary: Origin");
}

test "actual: a failed method gate withholds Allow-Origin but still sends Vary: Origin" {
    // rs/cors sets Vary before every gate; since 2026-10-20 (audit S8-2) so
    // does this module — the response still depends on Origin.
    var c: Cors = try .init(testing.allocator, .{
        .allowed_origins = .{ .list = &.{"https://app.example"} },
        .allowed_methods = &.{.get},
    });
    defer c.deinit();
    var r = try testRouter(&c, null);
    defer r.deinit();
    var buf: [2048]u8 = undefined;

    const got = runWire(&r, wire("POST", "/t", "Origin: https://app.example\r\n"), &buf);
    try expectStatus(got, "200");
    try expectNoHeader(got, "Access-Control-Allow-Origin");
    try expectHeaderLine(got, "Vary: Origin");
}

test "preflight: intercepted before 405 and 404 (the global-middleware point)" {
    var c: Cors = try .init(testing.allocator, .{
        .allowed_origins = .{ .list = &.{"https://app.example"} },
        .allowed_methods = &.{ .get, .post },
    });
    defer c.deinit();
    var flag: Flag = .{};
    var r = router.Router.init(testing.allocator);
    defer r.deinit();
    r.state = &flag;
    try r.use(c.middleware());
    try r.get("/get-only", hOk); // no OPTIONS route → would 405

    var buf: [2048]u8 = undefined;
    { // would-be 405: the preflight wins
        const got = runWire(&r, wire("OPTIONS", "/get-only", "Origin: https://app.example\r\n" ++
            "Access-Control-Request-Method: POST\r\n"), &buf);
        try expectStatus(got, "204");
        try expectHeaderLine(got, "Access-Control-Allow-Origin: https://app.example");
        try expectHeaderLine(got, "Access-Control-Allow-Methods: GET, POST");
    }
    { // would-be 404: still intercepted (the actual request will 404 with
        // CORS headers, readable by the calling script)
        const got = runWire(&r, wire("OPTIONS", "/nope", "Origin: https://app.example\r\n" ++
            "Access-Control-Request-Method: GET\r\n"), &buf);
        try expectStatus(got, "204");
        try expectHeaderLine(got, "Access-Control-Allow-Origin: https://app.example");
    }
    try testing.expect(!flag.hit);
}

test "plain OPTIONS without ACRM is NOT a preflight: routes normally (405 here) with actual-request CORS headers" {
    var c: Cors = try .init(testing.allocator, .{
        .allowed_origins = .{ .list = &.{"https://app.example"} },
    });
    defer c.deinit();
    var r = try testRouter(&c, null);
    defer r.deinit();

    var buf: [2048]u8 = undefined;
    const got = runWire(&r, wire("OPTIONS", "/t", "Origin: https://app.example\r\n"), &buf);
    try expectStatus(got, "405"); // no OPTIONS route; global chain ran anyway
    try expectHeaderLine(got, "Allow: GET, HEAD, POST");
    try expectHeaderLine(got, "Access-Control-Allow-Origin: https://app.example");
}

test "actual: allowed list origin → echo + Vary: Origin; credentials + exposed headers when configured" {
    var c: Cors = try .init(testing.allocator, .{
        .allowed_origins = .{ .list = &.{ "https://app.example", "http://localhost:5173" } },
        .allow_credentials = true,
        .exposed_headers = &.{ "X-Request-Id", "X-Total-Count" },
    });
    defer c.deinit();
    var flag: Flag = .{};
    var r = try testRouter(&c, &flag);
    defer r.deinit();

    var buf: [2048]u8 = undefined;
    const got = runWire(&r, wire("GET", "/t", "Origin: http://localhost:5173\r\n"), &buf);
    try expectStatus(got, "200");
    try expectHeaderLine(got, "Access-Control-Allow-Origin: http://localhost:5173");
    try expectHeaderLine(got, "Vary: Origin");
    try expectHeaderLine(got, "Access-Control-Allow-Credentials: true");
    try expectHeaderLine(got, "Access-Control-Expose-Headers: X-Request-Id, X-Total-Count");
    try testing.expect(std.mem.endsWith(u8, got, "\r\n\r\nok"));
    try testing.expect(flag.hit); // handler ran (next was called)
}

/// Handler that overwrites `Vary` with its own single value — the exact shape
/// F2 (audit 2026-08-06) describes.
fn hVaryClobber(ctx: *router.Ctx) anyerror!void {
    try ctx.res.setHeader("Vary", "Accept-Encoding");
    try ctx.res.writeAll("ok");
}

/// The same handler written the safe way: it keeps `Origin` in the list.
fn hVaryMerged(ctx: *router.Ctx) anyerror!void {
    try ctx.res.setHeader("Vary", "Accept-Encoding, Origin");
    try ctx.res.writeAll("ok");
}

test "actual: a handler's own Vary CLOBBERS Vary: Origin — pinned, and the safe shape beside it" {
    // This is audit finding F2, pinned rather than fixed: `http`'s
    // `ResponseWriter` has no append-or-read primitive for response headers
    // (`setHeader` replaces by case-insensitive name, `addSetCookie` is the one
    // append path and is Set-Cookie-specific, and nothing can read a header
    // back), so `cors` CANNOT merge — not before `next` (the handler has not
    // written yet) and not after it (it cannot see what the handler set, and by
    // then the head is usually on the wire). Making it fixable is an `http` API
    // change, deliberately out of this module.
    //
    // Why it matters enough to pin: the response still carries a PER-ORIGIN
    // `Access-Control-Allow-Origin`, so a shared cache that keys only on the
    // remaining `Vary` list can hand one origin's ACAO to another origin's
    // request. This test is the tripwire — the day `http` grows an append, the
    // first assertion below is what has to be flipped, on purpose.
    var c: Cors = try .init(testing.allocator, .{
        .allowed_origins = .{ .list = &.{"https://app.example"} },
    });
    defer c.deinit();

    var buf: [2048]u8 = undefined;
    { // the hazard
        var r = router.Router.init(testing.allocator);
        defer r.deinit();
        try r.use(c.middleware());
        try r.get("/t", hVaryClobber);
        const got = runWire(&r, wire("GET", "/t", "Origin: https://app.example\r\n"), &buf);
        try expectStatus(got, "200");
        // The per-origin echo ships…
        try expectHeaderLine(got, "Access-Control-Allow-Origin: https://app.example");
        // …but its Vary does not: exactly one Vary header, and Origin is not in it.
        try expectHeaderLine(got, "Vary: Accept-Encoding");
        try testing.expectEqual(@as(usize, 1), std.mem.count(u8, got, "\r\nVary: "));
        try testing.expectEqual(@as(?usize, null), std.mem.find(u8, got, "\r\nVary: Origin\r\n"));
    }
    { // the shape the README tells such a handler to use instead
        var r = router.Router.init(testing.allocator);
        defer r.deinit();
        try r.use(c.middleware());
        try r.get("/t", hVaryMerged);
        const got = runWire(&r, wire("GET", "/t", "Origin: https://app.example\r\n"), &buf);
        try expectHeaderLine(got, "Access-Control-Allow-Origin: https://app.example");
        try expectHeaderLine(got, "Vary: Accept-Encoding, Origin");
        try testing.expectEqual(@as(usize, 1), std.mem.count(u8, got, "\r\nVary: "));
    }
}

/// A handler that denies with a plain-text body — the exact shape the
/// README/SPEC.md `ResponseWriter.reset()` recipe describes: a route that
/// answers a plain-text denial an outer middleware wants to rewrite as JSON.
fn hDenyPlain(ctx: *router.Ctx) anyerror!void {
    ctx.res.setStatus(403);
    try ctx.res.setHeader("Content-Type", "text/plain");
    try ctx.res.writeAll("Forbidden");
}

/// Outer middleware that reproduces the hazard verbatim: on a 403 it calls
/// `reset()` to swap the body for JSON, but — unlike the documented recipe —
/// does NOT call `applyActual` again afterward. `reset()` wipes the whole
/// header table, `cors`'s Access-Control-* headers included, since they were
/// set by `cors`'s own `middlewareRun` *before* `next.run` reached this
/// handler (see SPEC.md "Header timing vs. `ResponseWriter.reset()`").
fn mwRewriteDenialNoReapply(_: ?*anyopaque, ctx: *router.Ctx, next: router.Next) anyerror!void {
    try next.run(ctx);
    if (ctx.res.status == 403) {
        try ctx.res.reset();
        ctx.res.setStatus(403);
        try ctx.res.setHeader("Content-Type", "application/json");
        try ctx.res.writeAll("{\"error\":\"forbidden\"}");
    }
}

/// The documented fix (README "Header timing vs. `ResponseWriter.reset()`"):
/// identical to `mwRewriteDenialNoReapply` except it calls
/// `your_cors.applyActual(ctx.req, ctx.res)` again immediately after
/// `reset()`, before writing the new body. `state` is the `*const Cors`
/// (registered via the middleware's own `state`, the same mechanism `cors`
/// uses for itself).
fn mwRewriteDenialWithReapply(state: ?*anyopaque, ctx: *router.Ctx, next: router.Next) anyerror!void {
    const c: *const Cors = @ptrCast(@alignCast(state.?));
    try next.run(ctx);
    if (ctx.res.status == 403) {
        try ctx.res.reset();
        try c.applyActual(ctx.req, ctx.res); // the documented recipe
        ctx.res.setStatus(403);
        try ctx.res.setHeader("Content-Type", "application/json");
        try ctx.res.writeAll("{\"error\":\"forbidden\"}");
    }
}

test "actual: outer middleware's ResponseWriter.reset() wipes CORS headers; the documented applyActual re-call restores them" {
    // Reproduces the real consumer scenario the README/SPEC.md recipe
    // describes end to end through a real middleware chain — not a
    // synthetic call sequence that happens to touch the same two
    // functions: `cors` (registered global, so it runs before the route
    // and sets Access-Control-* on the way in) wraps a handler that denies
    // with a `text/plain` body; an OUTER middleware lets the chain run,
    // then rewrites that denial as JSON via `reset()`, exactly the
    // consumer's motivating case named in the doc comment on `applyActual`.
    var c: Cors = try .init(testing.allocator, .{
        .allowed_origins = .{ .list = &.{"https://app.example"} },
        .allow_credentials = true,
    });
    defer c.deinit();
    var buf: [2048]u8 = undefined;
    const req_wire = wire("GET", "/deny", "Origin: https://app.example\r\n");

    { // THE HAZARD, proven real: bare reset() with no re-apply. Without
        // this half, "the CORS headers survive reset()+applyActual" would
        // be unfalsifiable — a test that only checked the fixed path could
        // never distinguish "the recipe works" from "reset() never
        // actually touched the headers in the first place".
        var r = router.Router.init(testing.allocator);
        defer r.deinit();
        try r.use(.{ .run = mwRewriteDenialNoReapply });
        try r.use(c.middleware());
        try r.get("/deny", hDenyPlain);

        const got = runWire(&r, req_wire, &buf);
        try expectStatus(got, "403");
        try expectHeaderLine(got, "Content-Type: application/json");
        // The headers `cors` set before `next.run` are GONE: `reset()`
        // cleared the header table wholesale and nothing put them back.
        try expectNoCorsHeaders(got);
        try testing.expect(std.mem.endsWith(u8, got, "\r\n\r\n{\"error\":\"forbidden\"}"));
    }
    { // THE DOCUMENTED FIX: reset() followed by a fresh applyActual() call.
        var r = router.Router.init(testing.allocator);
        defer r.deinit();
        try r.use(.{ .state = @constCast(&c), .run = mwRewriteDenialWithReapply });
        try r.use(c.middleware());
        try r.get("/deny", hDenyPlain);

        const got = runWire(&r, req_wire, &buf);
        try expectStatus(got, "403");
        try expectHeaderLine(got, "Content-Type: application/json");
        // PRESENT again: the re-applied gate restores exactly what the
        // first pass set (same origin, same credentials flag).
        try expectHeaderLine(got, "Access-Control-Allow-Origin: https://app.example");
        try expectHeaderLine(got, "Vary: Origin");
        try expectHeaderLine(got, "Access-Control-Allow-Credentials: true");
        try testing.expect(std.mem.endsWith(u8, got, "\r\n\r\n{\"error\":\"forbidden\"}"));
    }
}

test "actual: .any emits literal * and no Vary; no credentials header unless enabled" {
    var c: Cors = try .init(testing.allocator, .{ .allowed_origins = .any });
    defer c.deinit();
    var r = try testRouter(&c, null);
    defer r.deinit();

    var buf: [2048]u8 = undefined;
    const got = runWire(&r, wire("GET", "/t", "Origin: https://anyone.example\r\n"), &buf);
    try expectStatus(got, "200");
    try expectHeaderLine(got, "Access-Control-Allow-Origin: *");
    try expectNoHeader(got, "Vary");
    try expectNoHeader(got, "Access-Control-Allow-Credentials");
}

test "actual: disallowed origin / absent Origin / default .none → no CORS headers, handler still runs" {
    var buf: [2048]u8 = undefined;
    { // disallowed origin
        var c: Cors = try .init(testing.allocator, .{
            .allowed_origins = .{ .list = &.{"https://app.example"} },
        });
        defer c.deinit();
        var flag: Flag = .{};
        var r = try testRouter(&c, &flag);
        defer r.deinit();
        const got = runWire(&r, wire("GET", "/t", "Origin: https://evil.example\r\n"), &buf);
        try expectStatus(got, "200");
        try expectNoCorsHeaders(got);
        try expectHeaderLine(got, "Vary: Origin"); // audit S8-2: a refusal varies too
        try testing.expect(std.mem.endsWith(u8, got, "\r\n\r\nok"));
        try testing.expect(flag.hit);
    }
    { // absent Origin: a same-origin / non-browser request passes through
        var c: Cors = try .init(testing.allocator, .{ .allowed_origins = .any });
        defer c.deinit();
        var r = try testRouter(&c, null);
        defer r.deinit();
        const got = runWire(&r, wire("GET", "/t", ""), &buf);
        try expectStatus(got, "200");
        try expectNoCorsHeaders(got);
    }
    { // secure default: .none never emits anything
        var c: Cors = try .init(testing.allocator, .{});
        defer c.deinit();
        var r = try testRouter(&c, null);
        defer r.deinit();
        const got = runWire(&r, wire("GET", "/t", "Origin: https://app.example\r\n"), &buf);
        try expectStatus(got, "200");
        try expectNoCorsHeaders(got);
        try expectNoHeader(got, "Vary"); // nothing varies under .none
    }
}

test "actual: method outside allowed_methods gets no CORS headers (rs/cors gate)" {
    var c: Cors = try .init(testing.allocator, .{
        .allowed_origins = .{ .list = &.{"https://app.example"} },
        .allowed_methods = &.{.get},
    });
    defer c.deinit();
    var r = try testRouter(&c, null);
    defer r.deinit();

    var buf: [2048]u8 = undefined;
    const got = runWire(&r, wire("POST", "/t", "Origin: https://app.example\r\n"), &buf);
    try expectStatus(got, "200"); // the handler still serves it
    try expectNoCorsHeaders(got);
    const got2 = runWire(&r, wire("GET", "/t", "Origin: https://app.example\r\n"), &buf);
    try expectHeaderLine(got2, "Access-Control-Allow-Origin: https://app.example");
}

test "allow_unconditional_wildcard requires .any (rejected at init otherwise)" {
    try testing.expectError(error.UnconditionalWildcardRequiresAnyOrigin, Cors.init(testing.allocator, .{
        .allowed_origins = .{ .list = &.{"https://app.example"} },
        .allow_unconditional_wildcard = true,
    }));
    try testing.expectError(error.UnconditionalWildcardRequiresAnyOrigin, Cors.init(testing.allocator, .{
        .allow_unconditional_wildcard = true, // default allowed_origins = .none
    }));
    // The .any pairing is what it exists for.
    var ok: Cors = try .init(testing.allocator, .{
        .allowed_origins = .any,
        .allow_unconditional_wildcard = true,
    });
    ok.deinit();
}

test "init rejects an empty allowed_methods — the comptime twin (StaticOptions) already does" {
    // A1 finding (LOW): `joinMethods(gpa, &.{})` returns a zero-length slice
    // and `init` used to succeed, so every preflight emitted a bare
    // `Access-Control-Allow-Methods: ` (an empty value passes
    // `validHeaderValue`). `validateStatic` (root.zig) refuses precisely
    // this with `@compileError("cors.StaticOptions.allow_methods must name
    // at least one method token.")` — the runtime `Options` path, the
    // primary API, had no equivalent, so a config-driven consumer whose
    // method list came out empty got a silently degenerate policy instead
    // of an error.
    try testing.expectError(error.EmptyAllowedMethods, Cors.init(testing.allocator, .{
        .allowed_origins = .{ .list = &.{"https://app.example"} },
        .allowed_methods = &.{},
    }));
    // `.other` (an extension method) has no token a preflight could grant.
    try testing.expectError(error.UnnamedAllowedMethod, Cors.init(testing.allocator, .{
        .allowed_origins = .{ .list = &.{"https://app.example"} },
        .allowed_methods = &.{ .get, .other },
    }));
    // A non-empty list is untouched by the check.
    var ok: Cors = try .init(testing.allocator, .{
        .allowed_origins = .{ .list = &.{"https://app.example"} },
        .allowed_methods = &.{.get},
    });
    ok.deinit();
}

test "actual: allow_unconditional_wildcard emits the wildcard on every response, Origin absent or not (default withholds it)" {
    var buf: [2048]u8 = undefined;
    { // default posture: absent Origin is a same-origin/non-browser request
        // and gets nothing, same as the existing "absent Origin" coverage —
        // reproduced here so the two postures sit side by side.
        var c: Cors = try .init(testing.allocator, .{ .allowed_origins = .any });
        defer c.deinit();
        var r = try testRouter(&c, null);
        defer r.deinit();
        const got = runWire(&r, wire("GET", "/t", ""), &buf);
        try expectStatus(got, "200");
        try expectNoCorsHeaders(got);
    }
    { // allow_unconditional_wildcard: the deviation — every response gets it.
        var c: Cors = try .init(testing.allocator, .{
            .allowed_origins = .any,
            .allow_unconditional_wildcard = true,
            .exposed_headers = &.{"X-Request-Id"},
        });
        defer c.deinit();
        var flag: Flag = .{};
        var r = try testRouter(&c, &flag);
        defer r.deinit();
        const got = runWire(&r, wire("GET", "/t", ""), &buf);
        try expectStatus(got, "200");
        try expectHeaderLine(got, "Access-Control-Allow-Origin: *");
        try expectHeaderLine(got, "Access-Control-Expose-Headers: X-Request-Id");
        try testing.expect(flag.hit); // the chain still runs
        // A literal `*` never varies, deviation or not.
        try expectNoHeader(got, "Vary");
    }
}

test "OPTIONS interception: default requires Access-Control-Request-Method; allow_unconditional_wildcard intercepts every OPTIONS" {
    var buf: [2048]u8 = undefined;
    { // default: a bare OPTIONS (no ACRM) is not a preflight, routes normally.
        var c: Cors = try .init(testing.allocator, .{ .allowed_origins = .any });
        defer c.deinit();
        var flag: Flag = .{};
        var r = try testRouter(&c, &flag);
        defer r.deinit();
        const got = runWire(&r, wire("OPTIONS", "/t", ""), &buf);
        try expectStatus(got, "405"); // no OPTIONS route registered on /t
        try testing.expect(!flag.hit); // OPTIONS isn't GET/POST either
    }
    { // allow_unconditional_wildcard: a bare OPTIONS is intercepted too.
        var c: Cors = try .init(testing.allocator, .{
            .allowed_origins = .any,
            .allow_unconditional_wildcard = true,
        });
        defer c.deinit();
        var flag: Flag = .{};
        var r = try testRouter(&c, &flag);
        defer r.deinit();
        const got = runWire(&r, wire("OPTIONS", "/t", ""), &buf);
        try expectStatus(got, "204");
        try expectHeaderLine(got, "Access-Control-Allow-Origin: *");
        try testing.expect(!flag.hit); // short-circuited like a real preflight

        // A true preflight (ACRM present) still works, through the same
        // early-return — no origin/method/header gate to fail either.
        const got2 = runWire(&r, wire("OPTIONS", "/t", "Access-Control-Request-Method: POST\r\n"), &buf);
        try expectStatus(got2, "204");
        try expectHeaderLine(got2, "Access-Control-Allow-Origin: *");
    }
}

test "allow_unconditional_wildcard: a real preflight (ACRM present) still needs Allow-Methods/-Headers/-Max-Age" {
    // A1 finding (MEDIUM): the deviation is documented (SPEC.md) as skipping
    // the origin/method/header GATES, not the emission -- but the early
    // return in `applyPreflight` skipped the whole block, so a real
    // preflight (ACRM present) got only `Access-Control-Allow-Origin: *`
    // and nothing else. Per the Fetch CORS-preflight algorithm, an absent
    // Allow-Methods yields an empty method set, so the browser fails a
    // preflighted DELETE/PUT/PATCH client-side, before ever sending the
    // request this flag exists to permit "without changing what is on the
    // wire" (SPEC.md).
    var c: Cors = try .init(testing.allocator, .{
        .allowed_origins = .any,
        .allow_unconditional_wildcard = true,
        .allowed_methods = &.{ .get, .post, .delete },
        .allowed_headers = .{ .list = &.{"content-type"} },
        .max_age_s = 600,
    });
    defer c.deinit();
    var flag: Flag = .{};
    var r = try testRouter(&c, &flag);
    defer r.deinit();
    var buf: [2048]u8 = undefined;
    const got = runWire(&r, wire("OPTIONS", "/t", "Access-Control-Request-Method: DELETE\r\n" ++
        "Access-Control-Request-Headers: content-type\r\n"), &buf);
    try expectStatus(got, "204");
    try expectHeaderLine(got, "Access-Control-Allow-Origin: *");
    try expectHeaderLine(got, "Access-Control-Allow-Methods: GET, POST, DELETE");
    try expectHeaderLine(got, "Access-Control-Allow-Headers: content-type");
    try expectHeaderLine(got, "Access-Control-Max-Age: 600");
    try testing.expect(!flag.hit); // still short-circuited, never routed
}

fn allowDevOrigins(_: ?*anyopaque, origin: []const u8) bool {
    return std.mem.endsWith(u8, origin, ".dev.example");
}

test "predicate origins: allowed echoes the specific origin (both request shapes); denied gets nothing" {
    var c: Cors = try .init(testing.allocator, .{
        .allowed_origins = .{ .predicate = .{ .allow = allowDevOrigins } },
        .allow_credentials = true, // fine with a predicate — never `*`
    });
    defer c.deinit();
    var r = try testRouter(&c, null);
    defer r.deinit();

    var buf: [2048]u8 = undefined;
    const got = runWire(&r, wire("GET", "/t", "Origin: https://alice.dev.example\r\n"), &buf);
    try expectHeaderLine(got, "Access-Control-Allow-Origin: https://alice.dev.example");
    try expectHeaderLine(got, "Access-Control-Allow-Credentials: true");
    try expectHeaderLine(got, "Vary: Origin");

    const pf = runWire(&r, wire("OPTIONS", "/t", "Origin: https://alice.dev.example\r\n" ++
        "Access-Control-Request-Method: POST\r\n"), &buf);
    try expectStatus(pf, "204");
    try expectHeaderLine(pf, "Access-Control-Allow-Origin: https://alice.dev.example");
    try expectHeaderLine(pf, "Access-Control-Allow-Credentials: true");

    const denied = runWire(&r, wire("GET", "/t", "Origin: https://prod.example\r\n"), &buf);
    try expectNoCorsHeaders(denied);
}

test "wildcard + credentials is rejected at init (spec-forbidden combination)" {
    try testing.expectError(error.CredentialsWithWildcardOrigin, Cors.init(testing.allocator, .{
        .allowed_origins = .any,
        .allow_credentials = true,
    }));
    // The safe variants of each half still initialize.
    var a: Cors = try .init(testing.allocator, .{ .allowed_origins = .any });
    a.deinit();
    var b: Cors = try .init(testing.allocator, .{
        .allowed_origins = .{ .list = &.{"https://app.example"} },
        .allow_credentials = true,
    });
    b.deinit();
}

test "preflight: credentials + max-age 0 emitted for a specific origin" {
    var c: Cors = try .init(testing.allocator, .{
        .allowed_origins = .{ .list = &.{"https://app.example"} },
        .allow_credentials = true,
        .max_age_s = 0, // "disable preflight caching" — 0 is a real value
    });
    defer c.deinit();
    var r = try testRouter(&c, null);
    defer r.deinit();

    var buf: [2048]u8 = undefined;
    const got = runWire(&r, wire("OPTIONS", "/t", "Origin: https://app.example\r\n" ++
        "Access-Control-Request-Method: POST\r\n"), &buf);
    try expectStatus(got, "204");
    try expectHeaderLine(got, "Access-Control-Allow-Credentials: true");
    try expectHeaderLine(got, "Access-Control-Max-Age: 0");
}

test "config joins: default methods, dedup-free caller order, requested-header OWS tolerance" {
    var c: Cors = try .init(testing.allocator, .{
        .allowed_origins = .any,
        .allowed_headers = .{ .list = &.{ "Content-Type", "X-Api-Key" } },
    });
    defer c.deinit();
    try testing.expectEqualStrings("GET, HEAD, POST", c.allow_methods_value);
    try testing.expectEqualStrings("Content-Type, X-Api-Key", c.allow_headers_value);
    // Tokenizer: spaces + tabs around names, trailing comma, case folding.
    try testing.expect(c.requestedHeadersAllowed("content-type ,\tX-API-KEY,"));
    try testing.expect(!c.requestedHeadersAllowed("content-type, x-other"));

    var d: Cors = try .init(testing.allocator, .{
        .allowed_origins = .any,
        .allowed_methods = &.{ .delete, .put, .get },
        .max_age_s = std.math.maxInt(u32),
    });
    defer d.deinit();
    try testing.expectEqualStrings("DELETE, PUT, GET", d.allow_methods_value);
    // The largest value exactly fills the embedded buffer.
    try testing.expectEqualStrings("4294967295", d.max_age_buf[0..d.max_age_len]);
    try testing.expectEqual(max_age_digits, d.max_age_len);
}

// ── tests (in-process integration — http.Server + http.Client) ──────────────

fn serveWrap(s: *http.Server) void {
    s.serve() catch {};
}

/// Handler-invocation counter for the loopback test, carried via
/// `Ctx.state` (atomic: handlers run on the server's connection threads).
fn hInteg(ctx: *router.Ctx) anyerror!void {
    const hits: *std.atomic.Value(u32) = @ptrCast(@alignCast(ctx.state.?));
    _ = hits.fetchAdd(1, .monotonic);
    try ctx.res.writeAll("hello");
}

test "integration: preflight 204 (handler not invoked), allowed GET gets Allow-Origin, disallowed gets none" {
    var threaded = std.Io.Threaded.init(testing.allocator, .{});
    defer threaded.deinit();
    const io = threaded.io();

    var c: Cors = try .init(testing.allocator, .{
        .allowed_origins = .{ .list = &.{"https://app.example"} },
        .allowed_methods = &.{ .get, .post },
        .max_age_s = 300,
    });
    defer c.deinit();
    var hits: std.atomic.Value(u32) = .init(0);
    var r = router.Router.init(testing.allocator);
    defer r.deinit();
    r.state = &hits;
    try r.use(c.middleware());
    try r.get("/hello", hInteg);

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
    const url = try std.mem.print(&url_buf, "http://127.0.0.1:{d}/hello", .{port});

    { // preflight OPTIONS → 204 + the CORS headers, handler never invoked
        var res = try client.request(.options, url, .{ .headers = &.{
            .{ .name = "Origin", .value = "https://app.example" },
            .{ .name = "Access-Control-Request-Method", .value = "POST" },
            .{ .name = "Access-Control-Request-Headers", .value = "content-type" },
        } });
        defer res.deinit();
        try testing.expectEqual(@as(u16, 204), res.status);
        try testing.expectEqualStrings("https://app.example", res.header("access-control-allow-origin").?);
        try testing.expectEqualStrings("GET, POST", res.header("access-control-allow-methods").?);
        try testing.expectEqualStrings("content-type", res.header("access-control-allow-headers").?);
        try testing.expectEqualStrings("300", res.header("access-control-max-age").?);
        try testing.expectEqual(@as(u32, 0), hits.load(.monotonic));
    }

    { // actual GET with the allowed Origin → Allow-Origin + Vary, body served
        var res = try client.request(.get, url, .{ .headers = &.{
            .{ .name = "Origin", .value = "https://app.example" },
        } });
        defer res.deinit();
        try testing.expectEqual(@as(u16, 200), res.status);
        try testing.expectEqualStrings("https://app.example", res.header("access-control-allow-origin").?);
        try testing.expectEqualStrings("Origin", res.header("vary").?);
        const body = try res.readAllAlloc(testing.allocator, 1024);
        defer testing.allocator.free(body);
        try testing.expectEqualStrings("hello", body);
        try testing.expectEqual(@as(u32, 1), hits.load(.monotonic));
    }

    { // disallowed origin → served, but zero CORS headers
        var res = try client.request(.get, url, .{ .headers = &.{
            .{ .name = "Origin", .value = "https://evil.example" },
        } });
        defer res.deinit();
        try testing.expectEqual(@as(u16, 200), res.status);
        try testing.expect(res.header("access-control-allow-origin") == null);
        // audit S8-2: a refused Origin still varies the response.
        try testing.expectEqualStrings("Origin", res.header("vary").?);
        try testing.expectEqual(@as(u32, 2), hits.load(.monotonic));
    }
}

// ── external anchor: flask_cors (independent Fetch/CORS-algorithm oracle) ───
//
// `rs/cors` and `expressjs/cors` (the module doc's `model_after`) are DESIGN
// references only, never test oracles — this whole file has been our own
// assertions about our own output until now. `flask_cors` 6.0.5 (on Flask
// 3.1.3, Python 3.14.4) is an independent third-party implementation of the
// same W3C/Fetch CORS algorithm, run here purely as a black-box test oracle
// (root `NOTICE` §0's black-box-oracle carve-out applies — no flask_cors
// source was read to write these tests, only its observable request/response
// behavior; confirmed via `check-catalog`, no NOTICE entry needed).
//
// Captured ONCE, offline, via a throwaway Python script driving flask_cors's
// Flask test client (in-process WSGI calls — no socket even at capture time)
// against configurations chosen to mirror this module's own. Reproduction:
//   ~/.cache/zig-libs-misc/bin/python -c "import flask, flask_cors; ..."
// (see this campaign's session notes for the exact script). The tests below
// assert our module's ACTUAL output against those frozen values — offline,
// no socket, no Python at test time. Every AGREEMENT is asserted as byte
// equality; every DIVERGENCE is asserted as OUR OWN behavior with the
// oracle's answer quoted in a comment and judged against the Fetch spec /
// RFC 9110 / RFC 7231 — never adjusted to match the oracle (a mature library
// is an oracle, not an authority).
//
// ── full divergence ledger (captured bytes in parentheses) ──────────────────
//
// 1. Allow-Headers casing/ordering (`.list` mode). Ours advertises the
//    CONFIGURED list verbatim (case + order as configured) on every
//    successful preflight, regardless of what was requested. flask_cors
//    instead advertises the *intersection* with the actually-REQUESTED
//    headers, lower-cased and alphabetically sorted (config
//    `["Content-Type","Authorization"]`, request "content-type,
//    authorization" → flask_cors answers "authorization, content-type"; see
//    the agreement test below, which asserts our differing value). Both are
//    Fetch-spec compliant (the browser only checks case-insensitive
//    presence); this is a cheaper, simpler design choice on our side (no
//    per-request filtering), not a bug.
//
// 2. `Vary: Origin` on actual responses. Ours ALWAYS emits it for a
//    non-wildcard echoed origin. flask_cors only emits it when the
//    configured origin set is ambiguous (more than one literal origin, or a
//    regex) — a SINGLE configured origin gets no `Vary` at all from
//    flask_cors (captured: single-origin config → no Vary header;
//    multi-origin config → `Vary: Origin`). Judged: our unconditional Vary
//    is the more correct reading of RFC 7231 §7.1.4 — even with one
//    configured origin, the response genuinely differs by Origin (absent or
//    mismatched Origin gets NO CORS headers at all; a matching one gets
//    `Access-Control-Allow-Origin`), so a downstream cache still needs the
//    hint. flask_cors's narrower heuristic is a known-common simplification
//    across CORS libraries, not something to adopt. See the divergence test
//    below.
//
// 3. Credentials + wildcard origin. Ours REJECTS the combination at `init`,
//    unconditionally (`error.CredentialsWithWildcardOrigin`) — see the
//    existing "wildcard + credentials is rejected at init" test above.
//    flask_cors only hard-errors when the caller ALSO sets its
//    `send_wildcard=True` knob; with `origins="*", supports_credentials=True`
//    and its default `send_wildcard=False`, flask_cors does NOT raise —
//    captured: it silently REFLECTS the specific request origin (not the
//    literal `*`) plus `Access-Control-Allow-Credentials: true` and
//    `Vary: Origin`. That default configuration is the textbook
//    reflect-any-origin-with-credentials anti-pattern (OWASP's CORS
//    misconfiguration class): it grants every website on the internet
//    credentialed access, which is exactly what the Fetch spec's wildcard/
//    credentials prohibition exists to prevent. This is not something our
//    module can even express (no `send_wildcard`-equivalent knob — `.any` +
//    `allow_credentials` is refused unconditionally, full stop) and is not
//    adopted; it confirms our stricter posture is justified, not an
//    oversight.
//
// 4. Disallowed preflight METHOD: partial leak vs. fail-closed. flask_cors
//    still emits `Access-Control-Allow-Origin` (+ configured
//    `Access-Control-Expose-Headers` / `Access-Control-Allow-Credentials`)
//    on a preflight whose `Access-Control-Request-Method` isn't in its
//    allow-list — only `-Allow-Methods`/`-Allow-Headers`/`-Max-Age` are
//    withheld (captured: origin `https://app.example`, methods=[GET],
//    credentials on, expose=[X-Request-Id], ACRM: DELETE → 200 with
//    `Access-Control-Allow-Origin: https://app.example`,
//    `Access-Control-Expose-Headers: X-Request-Id`,
//    `Access-Control-Allow-Credentials: true`, no Allow-Methods/Max-Age).
//    Ours withholds EVERY CORS header on ANY gate failure (see "preflight:
//    failing any gate → 204 with Vary but zero CORS headers" above, whose
//    "disallowed requested method" sub-case is the same scenario). Judged:
//    the Fetch spec only defines what the BROWSER checks against the
//    advertised lists — a missing Allow-Methods already fails the browser's
//    preflight regardless of what else leaked, so flask_cors's partial leak
//    is not unsafe to a conformant browser, but it does leak an
//    origin-allowlist oracle (and credentials/expose-headers configuration)
//    to a probing, non-browser client. Our fail-closed, zero-information
//    posture is the more conservative design; not adopted from flask_cors,
//    kept as-is.
//
// 5. Disallowed preflight HEADER (`.list` mode): partial-allow vs.
//    fail-closed. flask_cors advertises the INTERSECTION of what was
//    requested and what is configured, dropping only the disallowed names —
//    the preflight still "succeeds" overall (Allow-Origin + Allow-Methods
//    present). Captured: configured `["Content-Type"]`, requested
//    "content-type, x-evil" → `Access-Control-Allow-Headers: content-type`
//    (x-evil silently dropped, everything else still emitted); requested
//    "x-evil, x-also-evil" (nothing allowed) → `Access-Control-Allow-Headers`
//    omitted entirely, but Allow-Origin + Allow-Methods still present. Ours
//    treats ANY disallowed requested header as an all-or-nothing preflight
//    failure (see "disallowed requested header in .list mode" in the
//    existing "failing any gate" test — exact same request bytes). Judged:
//    both postures are Fetch-spec compliant (the spec only requires the
//    advertised Allow-Headers value to be accurate; a browser then refuses
//    to send any of ITS future headers not covered by it, regardless of
//    server posture) — this is a server design choice, not a spec violation
//    either way. Our SPEC.md documents the fail-closed posture as
//    deliberate; not adopted.
//
// 6. Actual (non-preflight) requests are NOT gated by method in flask_cors
//    at all — only preflight OPTIONS checks `methods`. Captured: config
//    `methods=["GET"]`, actual DELETE request with the allowed origin still
//    gets `Access-Control-Allow-Origin`. Ours withholds CORS headers on an
//    actual request whose method isn't in `allowed_methods` too (see
//    "actual: method outside allowed_methods gets no CORS headers (rs/cors
//    gate)" above). Judged: the Fetch spec's actual-response CORS check is
//    only about Origin (and credentials-mode consistency) — the method
//    allow-list is properly a preflight-only concept, so flask_cors's
//    narrower gating is the more literal spec reading. Our extra gate is a
//    deliberate, documented (`model_after` rs/cors) defense-in-depth
//    margin beyond what the spec requires: it never lets a script read a
//    response for a method the policy never declared. Not adopted away.
//
// 7. `Access-Control-Allow-Methods` ordering. flask_cors ALWAYS sorts
//    alphabetically regardless of configured order (captured: config
//    `["POST","GET","DELETE"]` → advertised "DELETE, GET, POST"). Ours
//    preserves caller order verbatim (see "config joins: ... dedup-free
//    caller order" above). Cosmetic only — a browser checks membership, not
//    order — not adopted.
//
// 8. `.reflect` allow-headers mode. flask_cors's default (`allow_headers:
//    "*"`) matches any requested header but re-serializes the response as
//    the SORTED, lower-cased request list (captured: request order "x-zeta,
//    content-type, x-alpha" → answered "content-type, x-alpha, x-zeta"). Our
//    `.reflect` echoes the request's `Access-Control-Request-Headers` value
//    byte-for-byte, same order, same case (see "preflight: .reflect echoes
//    Access-Control-Request-Headers verbatim" above). Not adopted (verbatim
//    echo is simpler and, per the module doc, deliberate).

test "interop (flask_cors oracle): baseline preflight agrees on Origin echo, Methods, Max-Age; Allow-Headers casing/order diverges by design (see ledger #1)" {
    var c: Cors = try .init(testing.allocator, .{
        .allowed_origins = .{ .list = &.{"https://app.example"} },
        .allowed_methods = &.{ .get, .post },
        .allowed_headers = .{ .list = &.{ "Content-Type", "Authorization" } },
        .max_age_s = 600,
    });
    defer c.deinit();
    var r = try testRouter(&c, null);
    defer r.deinit();
    var buf: [2048]u8 = undefined;

    // Identical request bytes to the captured flask_cors scenario "1a": a
    // preflight for POST with ACRH "content-type, authorization".
    const got = runWire(&r, preflight_wire, &buf);
    try expectStatus(got, "204");
    // AGREES with flask_cors byte-for-byte on these three:
    try expectHeaderLine(got, "Access-Control-Allow-Origin: https://app.example");
    try expectHeaderLine(got, "Access-Control-Allow-Methods: GET, POST");
    try expectHeaderLine(got, "Access-Control-Max-Age: 600");
    // DIVERGES (ledger #1): flask_cors answered
    // "Access-Control-Allow-Headers: authorization, content-type" (the
    // requested subset, lower-cased + sorted); we answer the configured
    // list verbatim.
    try expectHeaderLine(got, "Access-Control-Allow-Headers: Content-Type, Authorization");
}

test "interop (flask_cors oracle): Vary is emitted even for a SINGLE configured origin — flask_cors omits it there (ledger #2)" {
    // Captured "2a": origins=["https://app.example"] (ONE origin), actual GET
    // with that Origin → flask_cors answered Allow-Origin WITHOUT Vary at
    // all. We always emit it (see module doc: "the literal `*` does not [get
    // Vary]" — everything else does, regardless of list length).
    var c: Cors = try .init(testing.allocator, .{
        .allowed_origins = .{ .list = &.{"https://app.example"} },
    });
    defer c.deinit();
    var r = try testRouter(&c, null);
    defer r.deinit();
    var buf: [2048]u8 = undefined;

    const got = runWire(&r, wire("GET", "/t", "Origin: https://app.example\r\n"), &buf);
    try expectStatus(got, "200");
    try expectHeaderLine(got, "Access-Control-Allow-Origin: https://app.example");
    // Divergence: flask_cors's captured answer here had NO Vary header at
    // all. RFC 7231 §7.1.4 judgment favors emitting it regardless (see the
    // ledger above) — not adopting flask_cors's narrower heuristic.
    try expectHeaderLine(got, "Vary: Origin");
}

test "interop (flask_cors oracle): null/opaque Origin — exact byte compare, no special-casing, agrees both directions" {
    // Captured "6a"/"6b": flask_cors treats the literal string "null" as an
    // ordinary origin value with no special-casing whatsoever — denied when
    // not configured, echoed back when explicitly (if unusually) configured
    // to allow it. This is the classic implementer trap (some CORS
    // middlewares special-case "null" — either always denying it even when
    // configured, or worse treating it as a global allow — neither of which
    // flask_cors does, and neither of which we do either).
    var buf: [2048]u8 = undefined;
    { // not configured to allow it → denied, agrees with flask_cors's "6a"
        // (captured: no Access-Control-Allow-Origin at all).
        var c: Cors = try .init(testing.allocator, .{
            .allowed_origins = .{ .list = &.{"https://app.example"} },
        });
        defer c.deinit();
        var r = try testRouter(&c, null);
        defer r.deinit();
        const got = runWire(&r, wire("GET", "/t", "Origin: null\r\n"), &buf);
        try expectStatus(got, "200");
        try expectNoCorsHeaders(got);
    }
    { // explicitly configured to allow "null" → echoed, agrees with
        // flask_cors's "6b" (captured: Access-Control-Allow-Origin: null).
        var c: Cors = try .init(testing.allocator, .{
            .allowed_origins = .{ .list = &.{"null"} },
        });
        defer c.deinit();
        var r = try testRouter(&c, null);
        defer r.deinit();
        const got = runWire(&r, wire("GET", "/t", "Origin: null\r\n"), &buf);
        try expectStatus(got, "200");
        try expectHeaderLine(got, "Access-Control-Allow-Origin: null");
    }
}

// ── tests (router-free — the policy on a bare handler) ──────────────────────

/// What a server with its own dispatch does: intercept true preflights into
/// `applyPreflight`, run `applyActual` before everything else. No `router`
/// anywhere in this handler.
fn bareHandler(req: *http.Server.Request, res: *http.Server.ResponseWriter) anyerror!void {
    const c: *const Cors = @ptrCast(@alignCast(req.context.?));
    if (req.method == .options and req.header("Access-Control-Request-Method") != null)
        return c.applyPreflight(req, res); // answered, never routed
    try c.applyActual(req, res);
    try res.writeAll("ok");
    try res.end();
}

fn runWireBare(c: *const Cors, bytes: []const u8, out_buf: []u8) []const u8 {
    var in: Reader = .fixed(bytes);
    var out: Writer = .fixed(out_buf);
    var head_buf: [2048]u8 = undefined;
    var request_body_buf: [256]u8 = undefined;
    var response_body_buf: [512]u8 = undefined;
    var chunk_buf: [128]u8 = undefined;
    http.Server.serveStream(.{
        .handler = bareHandler,
        .context = @constCast(c),
        .server_name = null,
    }, &in, &out, .{
        .head = &head_buf,
        .request_body = &request_body_buf,
        .response_body = &response_body_buf,
        .chunk = &chunk_buf,
    });
    return out.buffered();
}

test "router-free: applyPreflight + applyActual carry the whole policy" {
    var c: Cors = try .init(testing.allocator, .{
        .allowed_origins = .{ .list = &.{"https://app.example"} },
        .max_age_s = 600,
    });
    defer c.deinit();
    var buf: [2048]u8 = undefined;

    { // passing preflight: full grant, 204, no body ("ok" never written)
        const got = runWireBare(&c, wire("OPTIONS", "/t", "Origin: https://app.example\r\nAccess-Control-Request-Method: POST\r\n"), &buf);
        try expectStatus(got, "204");
        try expectHeaderLine(got, "Access-Control-Allow-Origin: https://app.example");
        try expectHeaderLine(got, "Access-Control-Allow-Methods: GET, HEAD, POST");
        try expectHeaderLine(got, "Access-Control-Max-Age: 600");
        try expectHeaderLine(got, "Vary: " ++ preflight_vary);
        try testing.expect(std.mem.find(u8, got, "ok") == null);
    }
    { // failing preflight (foreign origin): headerless 204, Vary still on
        const got = runWireBare(&c, wire("OPTIONS", "/t", "Origin: https://evil.example\r\nAccess-Control-Request-Method: POST\r\n"), &buf);
        try expectStatus(got, "204");
        try expectNoCorsHeaders(got);
        try expectHeaderLine(got, "Vary: " ++ preflight_vary);
    }
    { // actual request through the same handler
        const got = runWireBare(&c, wire("GET", "/t", "Origin: https://app.example\r\n"), &buf);
        try expectStatus(got, "200");
        try expectHeaderLine(got, "Access-Control-Allow-Origin: https://app.example");
    }
}

test "applyPreflight: a direct caller breaking the ACRM contract gets a failed preflight, not a crash" {
    var c: Cors = try .init(testing.allocator, .{
        .allowed_origins = .{ .list = &.{"https://app.example"} },
    });
    defer c.deinit();
    var out_buf: [1024]u8 = undefined;
    var out: Writer = .fixed(&out_buf);
    var body_buf: [256]u8 = undefined;
    var chunk_buf: [64]u8 = undefined;
    var rw: http.Server.ResponseWriter = .init(&out, &body_buf, &chunk_buf, .{});

    // A Request with an allowed Origin but no Access-Control-Request-Method
    // — the middleware never sends this here; a direct caller might.
    var in: Reader = .fixed(wire("OPTIONS", "/t", "Origin: https://app.example\r\n"));
    var head_buf: [1024]u8 = undefined;
    var req_body_buf: [64]u8 = undefined;
    var resp_body_buf: [256]u8 = undefined;
    var chunk2_buf: [64]u8 = undefined;
    var out2_buf: [512]u8 = undefined;
    var out2: Writer = .fixed(&out2_buf);
    const Probe = struct {
        var cors_ptr: *const Cors = undefined;
        var rw_ptr: *http.Server.ResponseWriter = undefined;
        fn h(rq: *http.Server.Request, _: *http.Server.ResponseWriter) anyerror!void {
            // Drive applyPreflight against the OUTER writer so the emitted
            // head can be inspected without this stream's own framing.
            try cors_ptr.applyPreflight(rq, rw_ptr);
        }
    };
    Probe.cors_ptr = &c;
    Probe.rw_ptr = &rw;
    http.Server.serveStream(.{ .handler = Probe.h, .server_name = null }, &in, &out2, .{
        .head = &head_buf,
        .request_body = &req_body_buf,
        .response_body = &resp_body_buf,
        .chunk = &chunk2_buf,
    });
    try rw.end();
    const got = out.buffered();
    try expectStatus(got, "204");
    try expectNoCorsHeaders(got);
    try expectHeaderLine(got, "Vary: " ++ preflight_vary);
}

// ── fuzz: the pure gates never panic on hostile header bytes ────────────────

fn fuzzGates(_: void, smith: *std.testing.Smith) !void {
    // The harness body lives in fuzz_test.zig (generic over its source, so the
    // deterministic driver runs it too). ⚠ ONE byte-first `slice` draw here.
    const ft = @import("fuzz_test.zig");
    var buf: [gate_buf_len]u8 = undefined;
    const len: usize = smith.slice(&buf);
    var src: ft.ScriptSource = .{ .cur = .{ .bytes = buf[0..len] } };
    try ft.gatesHarness(ft.ScriptSource, &src, testing.allocator);
}

test "the pure gates are total: .reflect answers instead of reading a dead union field" {
    // Regression for a ReleaseFast wild read. In safe modes the old code
    // panicked with "access of union field 'list' while field 'reflect' is
    // active"; with the safety check compiled out it walked an undefined
    // ptr/len pair. Reachable straight from the README's router-free usage,
    // because `allowed_headers` defaults to `.reflect`.
    var c: Cors = try .init(testing.allocator, .{
        .allowed_origins = .{ .list = &.{"https://app.example"} },
    });
    defer c.deinit();
    try testing.expect(c.requestedHeadersAllowed("authorization"));
    try testing.expect(c.requestedHeadersAllowed(""));
    try testing.expect(c.requestedHeadersAllowed("x-anything, whatever"));
}
/// 96 octets against the longest value any of the three gates is handed in
/// this module's own wire tests — the 61-octet
/// `Access-Control-Request-Headers: content-type, authorization\r\n` line,
/// whose *value* is 27 — with room for a comma list naming both allowed
/// headers several times over.
const gate_buf_len = 96;

/// What the three gates are handed on the wire: an `Origin`, an
/// `Access-Control-Request-Method` token, an `Access-Control-Request-Headers`
/// list. Every seed goes to all three, so most of them are a refusal for two
/// gates and the interesting input for the third.
const gate_seeds = [_][]const u8{
    fuzzseed.seed(""), // the empty string: exactly what the collapsed draw ran, for ever
    fuzzseed.seed("https://app.example"), // the listed origin — the only granting one
    fuzzseed.seed("https://APP.example"), // origin matching is byte-exact, unlike the other two gates
    fuzzseed.seed("null"), // the second listed origin: the opaque one browsers send
    fuzzseed.seed("https://evil.example"), // an unlisted origin
    fuzzseed.seed("OPTIONS"), // the preflight vehicle: always allowed, whatever the method list says
    fuzzseed.seed("options"), // ⭐ refused: methods compare byte for byte (`OPTIONS` is the token)
    fuzzseed.seed("GET"), // a listed method token
    fuzzseed.seed("TRACE"), // an unlisted method token
    fuzzseed.seed("content-type, authorization"), // both listed headers, lowercased as a browser sends them
    fuzzseed.seed("Content-Type,\tAuthorization ,, "), // OWS, a tab, and the empty items the split has to skip
    fuzzseed.seed("Content-Type, X-Not-Allowed"), // ⭐ one allowed, one not: the refusal must win
    fuzzseed.seed(",,,   ,\t,"), // separators only — every item empty, so nothing is refused
    fuzzseed.seed("\x00\xff\r\n:\x7f " ++ strRepeat("A", 80)), // non-token bytes and a value filling the buffer
};

test "fuzz: allowOriginValue/methodTokenAllowed/requestedHeadersAllowed never panic" {
    try testing.fuzz({}, fuzzGates, .{ .corpus = &gate_seeds });
}

test "corpus: every gate seed reaches all three gates, and their verdicts are pinned" {
    // ⭐ An `accepted > 0` guard is meaningless here: `requestedHeadersAllowed`
    // answers `true` for the empty string and `true` for ANY string under the
    // default `.reflect` policy, so "something was allowed" would have read
    // 100% while the harness walked one empty slice for ever. The numbers the
    // empty input cannot produce are the origins GRANTED and the header lists
    // REFUSED — `allowOriginValue("")` is null against the list, and
    // `requestedHeadersAllowed("")` never reaches the comma split.
    const listed: Cors = .{
        .gpa = testing.failing_allocator,
        .options = .{
            .allowed_origins = .{ .list = &.{ "https://app.example", "null" } },
            .allowed_headers = .{ .list = &.{ "Content-Type", "Authorization" } },
        },
        .allow_methods_value = "",
        .allow_headers_value = "",
        .expose_headers_value = "",
    };

    var nonempty: usize = 0;
    var origins_granted: usize = 0;
    var methods_allowed: usize = 0;
    var headers_refused: usize = 0;
    for (gate_seeds) |sd| {
        var smith: std.testing.Smith = .{ .in = sd };
        var buf: [gate_buf_len]u8 = undefined;
        const len: usize = smith.slice(&buf);
        if (len != 0) nonempty += 1;
        const bytes = buf[0..len];
        if (listed.allowOriginValue(bytes) != null) origins_granted += 1;
        if (listed.methodTokenAllowed(bytes)) methods_allowed += 1;
        if (!listed.requestedHeadersAllowed(bytes)) headers_refused += 1;
    }
    // One seed is deliberately the empty string.
    try testing.expectEqual(gate_seeds.len - 1, nonempty);
    // Measured 2026-09-07. Before the draw was restructured every round ran
    // the empty string: 0 origins granted, 0 methods allowed, 0 header lists
    // refused — the refusal branch of `requestedHeadersAllowed` had never run.
    try testing.expectEqual(@as(usize, 2), origins_granted);
    // 3 → 2 on 2026-10-05: the `options` seed no longer passes -- methods
    // compare byte for byte now (`methodTokenAllowed`).
    try testing.expectEqual(@as(usize, 2), methods_allowed);
    try testing.expectEqual(@as(usize, 10), headers_refused);
}

// ── tests (static posture) ──────────────────────────────────────────────────

fn staticHandler(req: *http.Server.Request, res: *http.Server.ResponseWriter) anyerror!void {
    const o: StaticOptions = .{
        .allow_origin = "https://app.example",
        .expose_headers = "ETag",
        .max_age_s = 600,
    };
    if (isPreflight(req)) return applyPreflightStatic(o, req, res);
    try applyActualStatic(o, res);
    try res.writeAll("ok");
    try res.end();
}

// The same posture with `allow_headers` PINNED — nothing about the response
// then depends on the request, which is the configuration the posture's
// no-`Vary` promise is actually about.
fn staticPinnedHandler(req: *http.Server.Request, res: *http.Server.ResponseWriter) anyerror!void {
    const o: StaticOptions = .{
        .allow_origin = "https://app.example",
        .allow_headers = "Content-Type",
        .max_age_s = 600,
    };
    if (isPreflight(req)) return applyPreflightStatic(o, req, res);
    try applyActualStatic(o, res);
    try res.writeAll("ok");
    try res.end();
}

fn runWirePinned(bytes: []const u8, out_buf: []u8) []const u8 {
    var in: Reader = .fixed(bytes);
    var out: Writer = .fixed(out_buf);
    var head_buf: [2048]u8 = undefined;
    var request_body_buf: [256]u8 = undefined;
    var response_body_buf: [512]u8 = undefined;
    var chunk_buf: [128]u8 = undefined;
    http.Server.serveStream(.{
        .handler = staticPinnedHandler,
        .server_name = null,
    }, &in, &out, .{
        .head = &head_buf,
        .request_body = &request_body_buf,
        .response_body = &response_body_buf,
        .chunk = &chunk_buf,
    });
    return out.buffered();
}

fn runWireStatic(bytes: []const u8, out_buf: []u8) []const u8 {
    var in: Reader = .fixed(bytes);
    var out: Writer = .fixed(out_buf);
    var head_buf: [2048]u8 = undefined;
    var request_body_buf: [256]u8 = undefined;
    var response_body_buf: [512]u8 = undefined;
    var chunk_buf: [128]u8 = undefined;
    http.Server.serveStream(.{
        .handler = staticHandler,
        .server_name = null,
    }, &in, &out, .{
        .head = &head_buf,
        .request_body = &request_body_buf,
        .response_body = &response_body_buf,
        .chunk = &chunk_buf,
    });
    return out.buffered();
}

test "static posture: constant grant on every response, Origin or not, no Vary" {
    var buf: [2048]u8 = undefined;
    { // no Origin at all — the grant is stamped anyway (the posture's point)
        const got = runWireStatic(wire("GET", "/t", ""), &buf);
        try expectStatus(got, "200");
        try expectHeaderLine(got, "Access-Control-Allow-Origin: https://app.example");
        try expectHeaderLine(got, "Access-Control-Expose-Headers: ETag");
        try expectNoHeader(got, "Vary");
    }
    { // a foreign Origin changes nothing — no gate exists
        const got = runWireStatic(wire("GET", "/t", "Origin: https://evil.example\r\n"), &buf);
        try expectHeaderLine(got, "Access-Control-Allow-Origin: https://app.example");
    }
}

test "static posture: preflight is always a full 204 grant; ACRH reflected" {
    var buf: [2048]u8 = undefined;
    const got = runWireStatic(wire("OPTIONS", "/t", "Origin: https://whoever.example\r\nAccess-Control-Request-Method: GET\r\n" ++
        "Access-Control-Request-Headers: authorization\r\n"), &buf);
    try expectStatus(got, "204");
    try expectHeaderLine(got, "Access-Control-Allow-Origin: https://app.example");
    try expectHeaderLine(got, "Access-Control-Allow-Methods: GET, HEAD");
    try expectHeaderLine(got, "Access-Control-Allow-Headers: authorization");
    try expectHeaderLine(got, "Access-Control-Max-Age: 600");
    // Reflecting ACRH makes THIS response vary by a request header, so the
    // posture's blanket "no Vary" does not extend to it — a shared cache would
    // otherwise replay one client's allowed-header set to the next.
    try expectHeaderLine(got, "Vary: Access-Control-Request-Headers");
    try testing.expect(std.mem.find(u8, got, "ok") == null);
}

test "static posture: a bare OPTIONS is not a preflight and routes normally" {
    var buf: [2048]u8 = undefined;
    const got = runWireStatic(wire("OPTIONS", "/t", ""), &buf);
    try expectStatus(got, "200"); // the handler's own answer, grant included
    try expectHeaderLine(got, "Access-Control-Allow-Origin: https://app.example");
}

test "static posture: a PINNED allow_headers keeps the no-Vary promise" {
    // The complement of the reflecting case: with the header list fixed at
    // compile time nothing in the response depends on the request, so the
    // posture emits no `Vary` at all -- and the ACRH the client asked for is
    // ignored rather than echoed.
    var buf: [2048]u8 = undefined;
    const got = runWirePinned(wire("OPTIONS", "/t", "Origin: https://whoever.example\r\nAccess-Control-Request-Method: GET\r\n" ++
        "Access-Control-Request-Headers: authorization\r\n"), &buf);
    try expectStatus(got, "204");
    try expectHeaderLine(got, "Access-Control-Allow-Headers: Content-Type");
    try expectNoHeader(got, "Vary");
}

test "init rejects a credentialed wildcard spelled as a LIST entry, not just as .any" {
    // `Origin: null` is what every opaque origin serializes to, and any page
    // can mint one with <iframe sandbox="allow-scripts">. Paired with
    // credentials it is the same grant-the-internet footgun as `*`, but it
    // reaches `init` through `.list`, where the tag check cannot see it.
    try testing.expectError(error.CredentialsWithWildcardOrigin, Cors.init(testing.allocator, .{
        .allowed_origins = .{ .list = &.{ "https://app.example", "null" } },
        .allow_credentials = true,
    }));
    try testing.expectError(error.CredentialsWithWildcardOrigin, Cors.init(testing.allocator, .{
        .allowed_origins = .{ .list = &.{"*"} },
        .allow_credentials = true,
    }));

    // Without credentials both stay legal: a public `ACAO: null` grants no
    // credentialed access, and exact-byte matching of "null" is deliberate.
    var ok: Cors = try .init(testing.allocator, .{
        .allowed_origins = .{ .list = &.{ "https://app.example", "null" } },
    });
    ok.deinit();

    // And the documented escape hatch still works — an explicit, greppable
    // opt-in is exactly what the posture asks for.
    var pred: Cors = try .init(testing.allocator, .{
        .allowed_origins = .{ .predicate = .{ .allow = allowAnyOrigin } },
        .allow_credentials = true,
    });
    pred.deinit();
}

fn allowAnyOrigin(_: ?*anyopaque, _: []const u8) bool {
    return true;
}

/// A server whose head buffer is larger than the response's header-copy
/// store — the configuration in which a client-chosen reflected value can be
/// parsed on the way in but not echoed on the way out.
fn runWireBigHead(handler: http.Server.Handler, ctx: ?*anyopaque, bytes: []const u8, out_buf: []u8) []const u8 {
    var in: Reader = .fixed(bytes);
    var out: Writer = .fixed(out_buf);
    var head_buf: [16384]u8 = undefined;
    var request_body_buf: [256]u8 = undefined;
    var response_body_buf: [512]u8 = undefined;
    var chunk_buf: [128]u8 = undefined;
    http.Server.serveStream(.{
        .handler = handler,
        .context = ctx,
        .server_name = null,
    }, &in, &out, .{
        .head = &head_buf,
        .request_body = &request_body_buf,
        .response_body = &response_body_buf,
        .chunk = &chunk_buf,
    });
    return out.buffered();
}

fn hugeAcrhRequest(buf: []u8) []const u8 {
    var w: std.Io.Writer = .fixed(buf);
    w.writeAll("OPTIONS /t HTTP/1.1\r\nHost: t\r\nOrigin: https://app.example\r\n") catch unreachable;
    w.writeAll("Access-Control-Request-Method: GET\r\nAccess-Control-Request-Headers: ") catch unreachable;
    var i: usize = 0;
    while (i < 2100) : (i += 1) w.writeAll("a,") catch unreachable;
    w.writeAll("b\r\nConnection: close\r\n\r\n") catch unreachable;
    return w.buffered();
}

test "an un-echoable reflected ACRH stays a 204, it does not become a 500" {
    // Regression: the reflected value's length is the client's choice, and the
    // header-copy store is smaller than the head the parser accepts, so
    // `setHeader` can fail on a perfectly well-formed request. A bare `try`
    // let that error out of the handler, and serveStream answers 500 -- an
    // unauthenticated remote picking the status code, on the path both the
    // module doc and SPEC call "always a 204".
    var req: [5200]u8 = undefined;
    const bytes = hugeAcrhRequest(&req);
    var buf: [8192]u8 = undefined;

    { // static posture
        const got = runWireBigHead(staticHandler, null, bytes, &buf);
        try expectStatus(got, "204");
        try expectNoHeader(got, "Access-Control-Allow-Headers");
        try expectHeaderLine(got, "Access-Control-Allow-Origin: https://app.example");
    }
    { // gated middleware, .reflect (the default)
        var c: Cors = try .init(testing.allocator, .{
            .allowed_origins = .{ .list = &.{"https://app.example"} },
        });
        defer c.deinit();
        var flag: Flag = .{};
        var r = try testRouter(&c, &flag);
        defer r.deinit();
        const got = runWireBigHead(r.handler(), &r, bytes, &buf);
        try expectStatus(got, "204");
        try expectNoHeader(got, "Access-Control-Allow-Headers");
        try expectHeaderLine(got, "Access-Control-Allow-Origin: https://app.example");
    }
}

fn longOriginRequest(buf: []u8, method: []const u8, origin_len: usize, preflight: bool) []const u8 {
    var w: std.Io.Writer = .fixed(buf);
    w.print("{s} /t HTTP/1.1\r\nHost: t\r\nOrigin: https://", .{method}) catch unreachable;
    w.splatByteAll('a', origin_len - "https://".len - ".example.com".len) catch unreachable;
    w.writeAll(".example.com\r\n") catch unreachable;
    if (preflight) w.writeAll("Access-Control-Request-Method: GET\r\n") catch unreachable;
    w.writeAll("Connection: close\r\n\r\n") catch unreachable;
    return w.buffered();
}

fn expectGranted(got: []const u8) !void {
    try testing.expect(std.mem.find(u8, got, "\r\nAccess-Control-Allow-Origin: https://") != null);
}

test "a client-chosen Origin that fits is granted with every CORS header, one that cannot be echoed is not (sweep CO-1)" {
    // `.predicate` and `.patterns` echo the client's own Origin. Its length is
    // the client's choice and the response's header-copy store (4096) is much
    // smaller than the head the parser accepts. What `Cors` owns (Vary, Methods,
    // Credentials, Expose, Max-Age) is lent to the response, so a 4060-byte
    // origin, which leaves no room for any copy of those, is still granted in
    // full (4040 on a preflight, where the router's `Allow` took 20 bytes); 4200 does not fit at all and is no grant, never a 500 that also
    // skips the handler.
    var buf: [9000]u8 = undefined;
    var req: [5000]u8 = undefined;
    for ([_]Origins{
        .{ .predicate = .{ .allow = allowAnyOrigin } },
        .{ .patterns = .{ .subdomains = &.{"https://*.example.com"} } },
    }) |origins| {
        var c: Cors = try .init(testing.allocator, .{
            .allowed_origins = origins,
            .allow_credentials = true,
            .exposed_headers = &.{"X-Total"},
            .max_age_s = 600,
        });
        defer c.deinit();
        for ([_]usize{ 3000, 4040, 4060, 4200 }) |n| {
            // The router's own `Allow` copy spends 20 bytes of the store on a
            // preflight, so 4060 is the last echo that fits an actual response
            // and 4040 the last that fits a preflight.
            const fits = n != 4200;
            const fits_pre = n <= 4040;
            var flag: Flag = .{};
            var r = try testRouter(&c, &flag);
            defer r.deinit();
            const actual = runWireBigHead(r.handler(), &r, longOriginRequest(&req, "GET", n, false), &buf);
            try expectStatus(actual, "200");
            try expectHeaderLine(actual, "Vary: Origin");
            try testing.expect(flag.hit);
            if (fits) {
                try expectGranted(actual);
                try expectHeaderLine(actual, "Access-Control-Allow-Credentials: true");
                try expectHeaderLine(actual, "Access-Control-Expose-Headers: X-Total");
            } else try expectNoHeader(actual, "Access-Control-Allow-Origin");
            const pre = runWireBigHead(r.handler(), &r, longOriginRequest(&req, "OPTIONS", n, true), &buf);
            try expectStatus(pre, "204");
            if (fits_pre) {
                try expectGranted(pre);
                try expectHeaderLine(pre, "Access-Control-Allow-Credentials: true");
                try expectHeaderLine(pre, "Access-Control-Max-Age: 600");
            } else try expectNoHeader(pre, "Access-Control-Allow-Origin");
        }
    }
}

test "an echo the header store cannot hold is no grant even for a configured origin (sweep CO-1)" {
    // A configured `.list` entry is lent to the response (not copied), so it
    // is granted whatever its size; the copying path is what the request echo
    // above exercises. Here the echo path alone: a `.patterns` match.
    var buf: [9000]u8 = undefined;
    var req: [5000]u8 = undefined;
    var c: Cors = try .init(testing.allocator, .{ .allowed_origins = .{ .patterns = .{ .subdomains = &.{"https://*.example.com"} } } });
    defer c.deinit();
    var flag: Flag = .{};
    var r = try testRouter(&c, &flag);
    defer r.deinit();
    const actual = runWireBigHead(r.handler(), &r, longOriginRequest(&req, "GET", 4200, false), &buf);
    try expectStatus(actual, "200");
    try expectNoHeader(actual, "Access-Control-Allow-Origin");
    try testing.expect(flag.hit);
}

fn longAcrhRequest(buf: []u8, comptime extra: []const u8, acrh_len: usize) []const u8 {
    var w: std.Io.Writer = .fixed(buf);
    w.writeAll("OPTIONS /t HTTP/1.1\r\nHost: t\r\nOrigin: https://app.example\r\n" ++ extra) catch unreachable;
    w.writeAll("Access-Control-Request-Method: GET\r\nAccess-Control-Request-Headers: ") catch unreachable;
    w.splatByteAll('a', acrh_len) catch unreachable;
    w.writeAll("\r\nConnection: close\r\n\r\n") catch unreachable;
    return w.buffered();
}

test "a reflected ACRH that fits leaves the rest of the grant intact: Credentials and Max-Age are not starved (sweep R2-1)" {
    // A 4030-byte reflected ACRH (copy 28 + 4030, plus the router's 20-byte
    // `Allow`) fits the 4096-byte store; the Credentials / Max-Age copies after it did not, and the bare `try`
    // answered 500. They are static / borrowed now.
    var buf: [9000]u8 = undefined;
    var req: [5000]u8 = undefined;
    {
        var c: Cors = try .init(testing.allocator, .{
            .allowed_origins = .{ .list = &.{"https://app.example"} },
            .allow_credentials = true,
            .max_age_s = 600,
        });
        defer c.deinit();
        var r = try testRouter(&c, null);
        defer r.deinit();
        const got = runWireBigHead(r.handler(), &r, longAcrhRequest(&req, "", 4030), &buf);
        try expectStatus(got, "204");
        try expectHeaderLine(got, "Access-Control-Allow-Origin: https://app.example");
        try expectHeaderLine(got, "Access-Control-Allow-Credentials: true");
        try expectHeaderLine(got, "Access-Control-Max-Age: 600");
        try testing.expect(std.mem.find(u8, got, "\r\nAccess-Control-Allow-Headers: aaaa") != null);
    }
    { // the unconditional-wildcard preflight, same band
        var c: Cors = try .init(testing.allocator, .{
            .allowed_origins = .any,
            .allow_unconditional_wildcard = true,
            .max_age_s = 600,
        });
        defer c.deinit();
        var r = try testRouter(&c, null);
        defer r.deinit();
        const got = runWireBigHead(r.handler(), &r, longAcrhRequest(&req, "", 4030), &buf);
        try expectStatus(got, "204");
        try expectHeaderLine(got, "Access-Control-Max-Age: 600");
    }
}

// ── audit 2026-10-04: tests asked for by mutation survivors ──────────────────

test "list origins match the whole serialization: a prefix or a longer host is not the same origin" {
    // An origin is compared as its full ASCII serialization (RFC 6454 §5,
    // Fetch "same origin"): `https://app.example` grants neither
    // `https://app.example.evil` nor `https://app.example:8443`.
    var c: Cors = try .init(testing.allocator, .{ .allowed_origins = .{ .list = &.{"https://app.example"} } });
    defer c.deinit();
    try testing.expectEqualStrings("https://app.example", c.allowOriginValue("https://app.example").?);
    try testing.expectEqual(@as(?[]const u8, null), c.allowOriginValue("https://app.example.evil"));
    try testing.expectEqual(@as(?[]const u8, null), c.allowOriginValue("https://app.example:8443"));
    try testing.expectEqual(@as(?[]const u8, null), c.allowOriginValue("https://app.exampl"));
}

test "allow_unconditional_wildcard: a bare OPTIONS gets only the wildcard, no preflight grant" {
    // `applyPreflight`: a bare OPTIONS (no Access-Control-Request-Method)
    // "has no requested method/headers to gate on" and gets "nothing more
    // to advertise" — Allow-Methods/-Headers/Max-Age answer a preflight's
    // questions (Fetch, CORS-preflight fetch), and this was not one.
    var c: Cors = try .init(testing.allocator, .{
        .allowed_origins = .any,
        .allow_unconditional_wildcard = true,
        .max_age_s = 600,
    });
    defer c.deinit();
    var r = try testRouter(&c, null);
    defer r.deinit();
    var buf: [2048]u8 = undefined;
    const got = runWire(&r, wire("OPTIONS", "/t", ""), &buf);
    try expectStatus(got, "204");
    try expectHeaderLine(got, "Access-Control-Allow-Origin: *");
    try expectNoHeader(got, "Access-Control-Allow-Methods");
    try expectNoHeader(got, "Access-Control-Max-Age");
}

// ── 2026-10-11: rs/cors parity (origin patterns, PNA, pass-through) ─────────

const pattern_origins: Origins = .{ .patterns = .{
    .exact = &.{"https://app.example"},
    .subdomains = &.{ "https://*.example.com", "http://*.dev.example:8080" },
} };

test "patterns: a subdomain pattern grants whole labels and nothing else (rs/cors utils.go:12 wildcard, tightened)" {
    var c: Cors = try .init(testing.allocator, .{ .allowed_origins = pattern_origins });
    defer c.deinit();
    // Granted, echoed specifically.
    for ([_][]const u8{
        "https://a.example.com",
        "https://a.b.example.com", // `*` spans labels, as in rs/cors
        "https://my-app_1.example.com",
        "http://x.dev.example:8080", // the pattern's own port
        "https://app.example", // the exact entry beside the patterns
    }) |o| try testing.expectEqualStrings(o, c.allowOriginValue(o).?);
    // Refused. rs/cors's prefix+suffix test (utils.go:12) would grant the
    // empty-label, `/`-escape and `@`-userinfo shapes below; none is a subdomain.
    for ([_][]const u8{
        "https://example.com", // no label for the `*`
        "https://.example.com", // empty label
        "https://a..example.com", // empty label inside
        "https://example.com.evil.net", // suffix is not the end
        "https://evil.com/.example.com", // `/` leaves the host
        "https://evil.com:443/.example.com",
        "https://user@evil.com/.example.com", // userinfo
        "https://evil.com@a.example.com", // `@` is not a label byte
        "https://evil.com:80@a.example.com",
        "https://a.example.com:8443", // port differs from the pattern's (none)
        "https://a.example.com:",
        "http://a.example.com", // scheme differs
        "ftp://a.example.com",
        "https://a.example.com.", // trailing dot
        "https://A.example.com", // byte-exact: no case folding
        "https://aexample.com", // the dot is part of the suffix
        "https://a.example.comx",
        "xhttps://a.example.com",
        "http://x.dev.example", // pattern demands :8080
        "http://x.dev.example:8081",
        "http://x.dev.example:80809",
        "",
        "*",
        "null",
    }) |o| try testing.expectEqual(@as(?[]const u8, null), c.allowOriginValue(o));
}

test "patterns: init validates every subdomain pattern; a bad one is an error, never a loose match" {
    for ([_][]const u8{
        "*", // bare wildcard belongs to `.any`
        "https://*", // no host after it
        "https://*.", // no labels
        "https://*.com", // a whole public suffix
        "https://*example.com", // `*` not followed by a dot: would grant evilexample.com
        "https://a.*.example.com", // `*` not in the leftmost position
        "https://*.*.example.com", // two
        "*.example.com", // no scheme
        "://*.example.com",
        "https://*.example.com/", // path
        "https://*.example.com/x",
        "https://*.example.com:", // empty port
        "https://*.example.com:80a",
        "https://*.example.com:123456",
        "https://*.exam ple.com",
        "https://*..example.com",
        "https://*.example..com",
        "https://*.@example.com",
        "ht tp://*.example.com",
    }) |bad| {
        try testing.expectError(error.InvalidOriginPattern, Cors.init(testing.allocator, .{
            .allowed_origins = .{ .patterns = .{ .subdomains = &.{bad} } },
        }));
    }
    var ok: Cors = try .init(testing.allocator, .{ .allowed_origins = .{ .patterns = .{ .subdomains = &.{ "https://*.a.io", "chrome-extension://*.x.y:1" } } } });
    ok.deinit();
}

test "patterns: credentials are legal with patterns (a specific origin is echoed); a bare * or null in .exact is still refused" {
    var c: Cors = try .init(testing.allocator, .{
        .allowed_origins = pattern_origins,
        .allow_credentials = true,
    });
    c.deinit();
    try testing.expectError(error.CredentialsWithWildcardOrigin, Cors.init(testing.allocator, .{
        .allowed_origins = .{ .patterns = .{ .exact = &.{"*"}, .subdomains = &.{"https://*.example.com"} } },
        .allow_credentials = true,
    }));
    try testing.expectError(error.CredentialsWithWildcardOrigin, Cors.init(testing.allocator, .{
        .allowed_origins = .{ .patterns = .{ .exact = &.{"null"} } },
        .allow_credentials = true,
    }));
    // The unconditional wildcard still needs `.any`.
    try testing.expectError(error.UnconditionalWildcardRequiresAnyOrigin, Cors.init(testing.allocator, .{
        .allowed_origins = pattern_origins,
        .allow_unconditional_wildcard = true,
    }));
}

test "patterns: wire — a pattern-matched origin is echoed with Vary on an actual request and a preflight; a lookalike gets nothing" {
    var c: Cors = try .init(testing.allocator, .{
        .allowed_origins = pattern_origins,
        .allowed_methods = &.{ .get, .post },
        .allow_credentials = true,
        .max_age_s = 60,
    });
    defer c.deinit();
    var r = try testRouter(&c, null);
    defer r.deinit();
    var buf: [2048]u8 = undefined;

    var got = runWire(&r, wire("GET", "/t", "Origin: https://tenant.example.com\r\n"), &buf);
    try expectStatus(got, "200");
    try expectHeaderLine(got, "Access-Control-Allow-Origin: https://tenant.example.com");
    try expectHeaderLine(got, "Vary: Origin");
    try expectHeaderLine(got, "Access-Control-Allow-Credentials: true");

    got = runWire(&r, wire("OPTIONS", "/t", "Origin: https://tenant.example.com\r\n" ++
        "Access-Control-Request-Method: POST\r\n"), &buf);
    try expectStatus(got, "204");
    try expectHeaderLine(got, "Access-Control-Allow-Origin: https://tenant.example.com");
    try expectHeaderLine(got, "Access-Control-Allow-Methods: GET, POST");

    got = runWire(&r, wire("GET", "/t", "Origin: https://example.com.evil.net\r\n"), &buf);
    try expectStatus(got, "200");
    try expectNoCorsHeaders(got);
    got = runWire(&r, wire("OPTIONS", "/t", "Origin: https://evil.com/.example.com\r\n" ++
        "Access-Control-Request-Method: GET\r\n"), &buf);
    try expectStatus(got, "204");
    try expectNoCorsHeaders(got);
}

const pna_preflight_wire = wire("OPTIONS", "/t", "Origin: https://app.example\r\n" ++
    "Access-Control-Request-Method: POST\r\n" ++
    "Access-Control-Request-Private-Network: true\r\n");

test "private network: golden preflight carries Allow-Private-Network and the extended Vary (rs/cors cors.go:231,390)" {
    var c: Cors = try .init(testing.allocator, .{
        .allowed_origins = .{ .list = &.{"https://app.example"} },
        .allowed_methods = &.{ .get, .post },
        .max_age_s = 600,
        .allow_private_network = true,
    });
    defer c.deinit();
    var r = try testRouter(&c, null);
    defer r.deinit();
    var buf: [2048]u8 = undefined;
    try testing.expectEqualStrings("HTTP/1.1 204 No Content\r\n" ++
        "Allow: GET, HEAD, POST\r\n" ++
        "Vary: Origin, Access-Control-Request-Method, Access-Control-Request-Headers, Access-Control-Request-Private-Network\r\n" ++
        "Access-Control-Allow-Origin: https://app.example\r\n" ++
        "Access-Control-Allow-Methods: GET, POST\r\n" ++
        "Access-Control-Allow-Private-Network: true\r\n" ++
        "Access-Control-Max-Age: 600\r\n" ++
        "Connection: close\r\n" ++
        "\r\n", runWire(&r, pna_preflight_wire, &buf));
}

test "private network: no grant when the option is off, the request header is absent or not exactly true, or another gate fails" {
    var buf: [2048]u8 = undefined;
    { // option off: header ignored, Vary is the plain one
        var c: Cors = try .init(testing.allocator, .{ .allowed_origins = .{ .list = &.{"https://app.example"} } });
        defer c.deinit();
        var r = try testRouter(&c, null);
        defer r.deinit();
        const got = runWire(&r, pna_preflight_wire, &buf);
        try expectStatus(got, "204");
        try expectHeaderLine(got, "Access-Control-Allow-Origin: https://app.example");
        try expectNoHeader(got, "Access-Control-Allow-Private-Network");
        try expectHeaderLine(got, "Vary: Origin, Access-Control-Request-Method, Access-Control-Request-Headers");
    }
    var c: Cors = try .init(testing.allocator, .{
        .allowed_origins = .{ .list = &.{"https://app.example"} },
        .allow_private_network = true,
    });
    defer c.deinit();
    var r = try testRouter(&c, null);
    defer r.deinit();
    { // header absent: ordinary grant, no PNA line
        const got = runWire(&r, preflight_wire, &buf);
        try expectHeaderLine(got, "Access-Control-Allow-Origin: https://app.example");
        try expectNoHeader(got, "Access-Control-Allow-Private-Network");
    }
    { // header not "true"
        const got = runWire(&r, wire("OPTIONS", "/t", "Origin: https://app.example\r\n" ++
            "Access-Control-Request-Method: GET\r\n" ++
            "Access-Control-Request-Private-Network: TRUE\r\n"), &buf);
        try expectHeaderLine(got, "Access-Control-Allow-Origin: https://app.example");
        try expectNoHeader(got, "Access-Control-Allow-Private-Network");
    }
    { // origin refused: nothing, though the Vary still names the header
        const got = runWire(&r, wire("OPTIONS", "/t", "Origin: https://evil.example\r\n" ++
            "Access-Control-Request-Method: GET\r\n" ++
            "Access-Control-Request-Private-Network: true\r\n"), &buf);
        try expectStatus(got, "204");
        try expectNoCorsHeaders(got);
        try expectNoHeader(got, "Access-Control-Allow-Private-Network");
        try expectHeaderLine(got, "Vary: Origin, Access-Control-Request-Method, Access-Control-Request-Headers, Access-Control-Request-Private-Network");
    }
}

fn hOptionsAnswer(ctx: *router.Ctx) anyerror!void {
    if (ctx.state != null) Flag.of(ctx).hit = true;
    ctx.res.setStatus(200);
    try ctx.res.writeAll("mine");
}

fn passthroughRouter(c: *const Cors, flag: *Flag) !router.Router {
    var r = router.Router.init(testing.allocator);
    errdefer r.deinit();
    r.state = flag;
    try r.use(c.middleware());
    try r.options("/t", hOptionsAnswer);
    try r.get("/t", hOk);
    return r;
}

test "preflight_passthrough: CORS headers are set, then the handler answers the OPTIONS itself (rs/cors cors.go:281)" {
    var c: Cors = try .init(testing.allocator, .{
        .allowed_origins = .{ .list = &.{"https://app.example"} },
        .allowed_methods = &.{ .get, .post },
        .max_age_s = 600,
        .preflight_passthrough = true,
    });
    defer c.deinit();
    var flag: Flag = .{};
    var r = try passthroughRouter(&c, &flag);
    defer r.deinit();
    var buf: [2048]u8 = undefined;
    const got = runWire(&r, preflight_wire, &buf);
    try expectStatus(got, "200"); // the handler's status, not the forced 204
    try expectHeaderLine(got, "Vary: Origin, Access-Control-Request-Method, Access-Control-Request-Headers");
    try expectHeaderLine(got, "Access-Control-Allow-Origin: https://app.example");
    try expectHeaderLine(got, "Access-Control-Allow-Methods: GET, POST");
    try expectHeaderLine(got, "Access-Control-Max-Age: 600");
    try testing.expect(std.mem.endsWith(u8, got, "\r\n\r\nmine"));
    try testing.expect(flag.hit);
}

test "preflight_passthrough: a failed preflight also reaches the handler, headerless; off (default) never does" {
    var buf: [2048]u8 = undefined;
    {
        var c: Cors = try .init(testing.allocator, .{
            .allowed_origins = .{ .list = &.{"https://other.example"} },
            .preflight_passthrough = true,
        });
        defer c.deinit();
        var flag: Flag = .{};
        var r = try passthroughRouter(&c, &flag);
        defer r.deinit();
        const got = runWire(&r, preflight_wire, &buf);
        try expectStatus(got, "200");
        try expectNoCorsHeaders(got);
        try testing.expect(flag.hit);
    }
    {
        var c: Cors = try .init(testing.allocator, .{ .allowed_origins = .{ .list = &.{"https://app.example"} } });
        defer c.deinit();
        var flag: Flag = .{};
        var r = try passthroughRouter(&c, &flag);
        defer r.deinit();
        const got = runWire(&r, preflight_wire, &buf);
        try expectStatus(got, "204");
        try testing.expect(!flag.hit);
    }
}

// ── audit 2026-10-23 (mutation round): gaps the schemata run exposed ───────

test "preflight: request header NAMES are matched case-insensitively, and the first occurrence wins (PreflightIn.gather vs req.header)" {
    var c: Cors = try .init(testing.allocator, .{
        .allowed_origins = .{ .list = &.{"https://app.example"} },
        .allowed_methods = &.{ .get, .post },
        .allow_private_network = true,
    });
    defer c.deinit();
    var r = try testRouter(&c, null);
    defer r.deinit();
    var buf: [2048]u8 = undefined;
    // All-lower and all-upper spellings of the four names `gather` reads.
    var got = runWire(&r, wire("OPTIONS", "/t", "origin: https://app.example\r\n" ++
        "access-control-request-method: POST\r\n" ++
        "access-control-request-headers: x-a\r\n" ++
        "access-control-request-private-network: true\r\n"), &buf);
    try expectStatus(got, "204");
    try expectHeaderLine(got, "Access-Control-Allow-Origin: https://app.example");
    try expectHeaderLine(got, "Access-Control-Allow-Methods: GET, POST");
    try expectHeaderLine(got, "Access-Control-Allow-Headers: x-a");
    try expectHeaderLine(got, "Access-Control-Allow-Private-Network: true");
    got = runWire(&r, wire("OPTIONS", "/t", "ORIGIN: https://app.example\r\n" ++
        "ACCESS-CONTROL-REQUEST-METHOD: POST\r\n" ++
        "ACCESS-CONTROL-REQUEST-HEADERS: x-a\r\n" ++
        "ACCESS-CONTROL-REQUEST-PRIVATE-NETWORK: true\r\n"), &buf);
    try expectHeaderLine(got, "Access-Control-Allow-Origin: https://app.example");
    try expectHeaderLine(got, "Access-Control-Allow-Methods: GET, POST");
    try expectHeaderLine(got, "Access-Control-Allow-Headers: x-a");
    try expectHeaderLine(got, "Access-Control-Allow-Private-Network: true");
    // First occurrence wins, as `req.header` does: a refused Origin first,
    // an allowed one second must NOT be granted (and the reverse is).
    got = runWire(&r, wire("OPTIONS", "/t", "Origin: https://evil.example\r\n" ++
        "Origin: https://app.example\r\n" ++
        "Access-Control-Request-Method: POST\r\n"), &buf);
    try expectStatus(got, "204");
    try expectNoCorsHeaders(got);
    got = runWire(&r, wire("OPTIONS", "/t", "Origin: https://app.example\r\n" ++
        "Origin: https://evil.example\r\n" ++
        "Access-Control-Request-Method: POST\r\n"), &buf);
    try expectHeaderLine(got, "Access-Control-Allow-Origin: https://app.example");
    // Same for the requested method: DELETE first is refused, POST second is not consulted.
    got = runWire(&r, wire("OPTIONS", "/t", "Origin: https://app.example\r\n" ++
        "Access-Control-Request-Method: DELETE\r\n" ++
        "Access-Control-Request-Method: POST\r\n"), &buf);
    try expectStatus(got, "204");
    try expectNoCorsHeaders(got);
    // ... and the first Access-Control-Request-Private-Network decides.
    got = runWire(&r, wire("OPTIONS", "/t", "Origin: https://app.example\r\n" ++
        "Access-Control-Request-Method: POST\r\n" ++
        "Access-Control-Request-Private-Network: false\r\n" ++
        "Access-Control-Request-Private-Network: true\r\n"), &buf);
    try expectHeaderLine(got, "Access-Control-Allow-Origin: https://app.example");
    try expectNoHeader(got, "Access-Control-Allow-Private-Network");
}

test "preflight: `.any` without an Origin header is not a grant; an empty reflected ACRH emits no Allow-Headers" {
    var buf: [2048]u8 = undefined;
    { // .any, no Origin: the gate needs an Origin to answer (headerless 204)
        var c: Cors = try .init(testing.allocator, .{ .allowed_origins = .any });
        defer c.deinit();
        var r = try testRouter(&c, null);
        defer r.deinit();
        const got = runWire(&r, wire("OPTIONS", "/t", "Access-Control-Request-Method: GET\r\n"), &buf);
        try expectStatus(got, "204");
        try expectNoCorsHeaders(got);
    }
    { // gated .reflect: an empty ACRH value is not echoed as an empty header
        var c: Cors = try .init(testing.allocator, .{ .allowed_origins = .{ .list = &.{"https://app.example"} } });
        defer c.deinit();
        var r = try testRouter(&c, null);
        defer r.deinit();
        const got = runWire(&r, wire("OPTIONS", "/t", "Origin: https://app.example\r\n" ++
            "Access-Control-Request-Method: GET\r\n" ++
            "Access-Control-Request-Headers:\r\n"), &buf);
        try expectHeaderLine(got, "Access-Control-Allow-Origin: https://app.example");
        try expectNoHeader(got, "Access-Control-Allow-Headers");
    }
    { // unconditional wildcard: same, and PNA is answered on this path too
        var c: Cors = try .init(testing.allocator, .{
            .allowed_origins = .any,
            .allow_unconditional_wildcard = true,
            .allow_private_network = true,
        });
        defer c.deinit();
        var r = try testRouter(&c, null);
        defer r.deinit();
        var got = runWire(&r, wire("OPTIONS", "/t", "Access-Control-Request-Method: GET\r\n" ++
            "Access-Control-Request-Headers:\r\n" ++
            "Access-Control-Request-Private-Network: true\r\n"), &buf);
        try expectHeaderLine(got, "Access-Control-Allow-Origin: *");
        try expectHeaderLine(got, "Access-Control-Allow-Private-Network: true");
        try expectNoHeader(got, "Access-Control-Allow-Headers");
        got = runWire(&r, wire("OPTIONS", "/t", "Access-Control-Request-Method: GET\r\n"), &buf);
        try expectNoHeader(got, "Access-Control-Allow-Private-Network");
    }
}

test "patterns: exact entries are byte-compared, and a pattern's scheme prefix must match even when the lengths line up" {
    var c: Cors = try .init(testing.allocator, .{ .allowed_origins = pattern_origins });
    defer c.deinit();
    try testing.expectEqual(@as(?[]const u8, null), c.allowOriginValue("https://APP.example"));
    // `http://ab.example.com` is longer than the `https://*.example.com`
    // frame, so only the prefix compare (not the length) refuses it.
    try testing.expectEqual(@as(?[]const u8, null), c.allowOriginValue("http://ab.example.com"));
    try testing.expectEqual(@as(?[]const u8, null), c.allowOriginValue("httpx://ab.example.com"));
}

// ── external anchor: headless Chrome against this middleware ───────────────
// See browser_oracle_test.zig / tools/interop.zig / tools/browser_oracle.js.
test {
    _ = @import("browser_oracle_test.zig");
    _ = @import("fuzz_test.zig");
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

/// An outer middleware that spends the response's header-copy store before
/// cors runs (a big cookie, a long CSP), leaving `fill_leave` bytes.
const fill_leave = 20;
fn fillHeaderStore(_: ?*anyopaque, ctx: *router.Ctx, next: router.Next) anyerror!void {
    const room = ctx.res.header_buf.len - ctx.res.header_buf_len;
    const filler: [http.Server.header_copy_bytes]u8 = @splat('f');
    try ctx.res.setHeader("X-Fill", filler[0 .. room - fill_leave - "X-Fill".len]);
    return next.run(ctx);
}

test "what cors owns needs no header-copy room: a full store still gets the whole grant (sweep R2-1)" {
    // Only a request echo is copied into the response; Methods, a configured
    // header list, Credentials, Max-Age, Vary, Expose and a configured origin
    // are lent. So an outer middleware that left 20 bytes of the store still
    // gets every CORS header, on the gated paths and the wildcard one.
    var buf: [9000]u8 = undefined;
    const gated: Options = .{
        .allowed_origins = .{ .list = &.{"https://app.example"} },
        .allowed_methods = &.{ .get, .post, .delete },
        .allowed_headers = .{ .list = &.{"X-Alpha"} },
        .exposed_headers = &.{"X-Total"},
        .allow_credentials = true,
        .max_age_s = 600,
    };
    const wildcard: Options = .{
        .allowed_origins = .any,
        .allow_unconditional_wildcard = true,
        .allowed_methods = &.{ .get, .post, .delete },
        .allowed_headers = .{ .list = &.{"X-Alpha"} },
        .exposed_headers = &.{"X-Total"},
        .max_age_s = 600,
    };
    for ([_]Options{ gated, wildcard }) |opts| {
        var c: Cors = try .init(testing.allocator, opts);
        defer c.deinit();
        var flag: Flag = .{};
        var r = router.Router.init(testing.allocator);
        defer r.deinit();
        r.state = &flag;
        try r.use(.{ .run = fillHeaderStore });
        try r.use(c.middleware());
        try r.get("/t", hOk);

        const pre = runWireBigHead(r.handler(), &r, wire("OPTIONS", "/t", "Origin: https://app.example\r\n" ++
            "Access-Control-Request-Method: DELETE\r\nAccess-Control-Request-Headers: x-alpha\r\n"), &buf);
        try expectStatus(pre, "204");
        try testing.expect(std.mem.find(u8, pre, "\r\nAccess-Control-Allow-Origin: ") != null);
        try testing.expect(std.mem.find(u8, pre, "\r\nAccess-Control-Allow-Methods: ") != null);
        try testing.expect(std.mem.find(u8, pre, "\r\nAccess-Control-Allow-Headers: ") != null);
        try expectHeaderLine(pre, "Access-Control-Max-Age: 600");
        if (opts.allow_credentials) try expectHeaderLine(pre, "Access-Control-Allow-Credentials: true");

        flag.hit = false;
        const actual = runWireBigHead(r.handler(), &r, wire("GET", "/t", "Origin: https://app.example\r\n"), &buf);
        try expectStatus(actual, "200");
        try testing.expect(flag.hit);
        try testing.expect(std.mem.find(u8, actual, "\r\nAccess-Control-Allow-Origin: ") != null);
        try expectHeaderLine(actual, "Access-Control-Expose-Headers: X-Total");
        if (opts.allow_credentials) {
            try expectHeaderLine(actual, "Access-Control-Allow-Credentials: true");
            try expectHeaderLine(actual, "Vary: Origin");
        }
    }
}

// ── tests (preflight_status — rs/cors OptionsSuccessStatus) ─────────────────

test "preflight_status: 200 answers the intercepted preflight (middleware); default stays 204" {
    var c: Cors = try .init(testing.allocator, .{
        .allowed_origins = .{ .list = &.{"https://app.example"} },
        .preflight_status = 200,
    });
    defer c.deinit();
    var flag: Flag = .{};
    var r = try testRouter(&c, &flag);
    defer r.deinit();
    var buf: [2048]u8 = undefined;
    const got = runWire(&r, preflight_wire, &buf);
    try expectStatus(got, "200 OK");
    try expectHeaderLine(got, "Access-Control-Allow-Origin: https://app.example");
    try testing.expect(!flag.hit);
    // A failed gate keeps the configured status too (rs/cors: always the option).
    const bad = runWire(&r, wire("OPTIONS", "/t", "Origin: https://evil.example\r\n" ++
        "Access-Control-Request-Method: GET\r\n"), &buf);
    try expectStatus(bad, "200 OK");
    try expectNoHeader(bad, "Access-Control-Allow-Origin");

    var d: Cors = try .init(testing.allocator, .{ .allowed_origins = .{ .list = &.{"https://app.example"} } });
    defer d.deinit();
    var r2 = try testRouter(&d, null);
    defer r2.deinit();
    try expectStatus(runWire(&r2, preflight_wire, &buf), "204 No Content");
}

test "preflight_status: applyPreflight (router-free) and the unconditional wildcard use it" {
    var c: Cors = try .init(testing.allocator, .{
        .allowed_origins = .{ .list = &.{"https://app.example"} },
        .preflight_status = 202,
    });
    defer c.deinit();
    var buf: [2048]u8 = undefined;
    const got = runWireBare(&c, preflight_wire, &buf);
    try expectStatus(got, "202 Accepted");

    var w: Cors = try .init(testing.allocator, .{
        .allowed_origins = .any,
        .allow_unconditional_wildcard = true,
        .preflight_status = 200,
    });
    defer w.deinit();
    var r = try testRouter(&w, null);
    defer r.deinit();
    try expectStatus(runWire(&r, wire("OPTIONS", "/t", ""), &buf), "200 OK");
}

test "preflight_status: only 2xx is accepted at init" {
    for ([_]u16{ 0, 100, 199, 300, 302, 400, 500, 999, 65535 }) |s| {
        try testing.expectError(error.InvalidPreflightStatus, Cors.init(testing.allocator, .{
            .allowed_origins = .any,
            .preflight_status = s,
        }));
    }
    for ([_]u16{ 200, 204, 299 }) |s| {
        var c: Cors = try .init(testing.allocator, .{ .allowed_origins = .any, .preflight_status = s });
        c.deinit();
    }
}

fn staticStatusHandler(req: *http.Server.Request, res: *http.Server.ResponseWriter) anyerror!void {
    const o: StaticOptions = .{ .preflight_status = 200 };
    if (isPreflight(req)) return applyPreflightStatic(o, req, res);
    try applyActualStatic(o, res);
    try res.end();
}

test "preflight_status: static posture" {
    var in: Reader = .fixed(preflight_wire);
    var buf: [2048]u8 = undefined;
    var out: Writer = .fixed(&buf);
    var head_buf: [2048]u8 = undefined;
    var request_body_buf: [256]u8 = undefined;
    var response_body_buf: [512]u8 = undefined;
    var chunk_buf: [128]u8 = undefined;
    http.Server.serveStream(.{
        .handler = staticStatusHandler,
        .server_name = null,
    }, &in, &out, .{
        .head = &head_buf,
        .request_body = &request_body_buf,
        .response_body = &response_body_buf,
        .chunk = &chunk_buf,
    });
    try expectStatus(out.buffered(), "200 OK");
}
