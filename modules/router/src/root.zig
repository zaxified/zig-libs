// SPDX-License-Identifier: MIT

//! router — REST routing on top of `http.Server`.
//!
//! Maps `(method, path pattern)` to handlers: static segments, named params
//! (`/users/:id` or chi's `/users/{id}`), captures inside a segment
//! (`/files/{name}.{ext}`) and a trailing wildcard (`/static/*path`), with
//! the deterministic precedence static > in-segment pattern > param >
//! wildcard (chi-style backtracking). Routers compose: `group` (prefix +
//! middleware), `with` (middleware for single routes), `mount` (a built
//! router under a prefix); `HostRouter` picks a router by host. The matcher is a per-segment trie precomputed at `add`
//! time; `dispatch` is read-only, lock-free and allocation-free (params
//! live on the stack), so one Router safely serves all of `http.Server`'s
//! connection threads at once.
//!
//! Middleware composes outer→inner in registration order: router-level
//! `use` first, then each group's middleware root→leaf, then the handler.
//! Chains are precomputed per route at add time, so middleware must be
//! registered before routes (chi's rule, surfaced as an error instead of a
//! panic). The 404/405/auto-OPTIONS defaults and the trailing-slash
//! redirect are overridable and run the middleware chain of whichever
//! group's prefix the request path falls under (router-level `use` alone
//! when it falls under none) — a miss inside `group("/api")` runs `/api`'s
//! own middleware, not just the router-level chain, so an auth gate
//! registered via `group().use()` sees every response for its subtree,
//! including the ones no route actually served.
//!
//! Documented policies (matching Go chi / julienschmidt/httprouter):
//! - **HEAD → GET:** HEAD auto-routes to the GET handler when no explicit
//!   HEAD route exists (`ResponseWriter` already suppresses the body and
//!   frames the response correctly for HEAD).
//! - **405 Allow:** when the path matches but the method has no handler,
//!   the router sets `Allow` (registered methods in `http.Method` order;
//!   HEAD implied by GET) *before* invoking the 405 handler, so overrides
//!   inherit it. RFC 9110 §15.5.6 requires this `Allow` to list every
//!   method the target resource — the path, not one particular trie node —
//!   supports. See `method_precedence` (default `.backtrack`) for how that
//!   set is computed when more than one registered pattern has the same
//!   shape (audit finding router-F5).
//! - **Auto OPTIONS:** opt-in via `auto_options` (default off). When on and
//!   an `OPTIONS` request hits a path that has routes but *no* explicit
//!   OPTIONS handler, the router answers `204 No Content` with the same
//!   `Allow` set the 405 path computes (runs behind the router-level
//!   middleware, like the 404/405 fallbacks). An explicit OPTIONS route
//!   always wins. A root `OPTIONS /*path` route does NOT substitute for
//!   this: precedence never backtracks across methods, only across
//!   segments, so a path with any other route registered never falls
//!   through to the wildcard — see README's worked example.
//! - **Trailing slash:** `.redirect` (default, httprouter semantics)
//!   answers 301 for GET/HEAD and 308 for other methods toward the slash
//!   variant that has the route, preserving the query string; `.strict`
//!   (chi semantics) treats `/x` and `/x/` as distinct → 404. `/x` and
//!   `/x/` can always be registered as two distinct routes.
//! - **Raw matching:** paths match byte-for-byte — no percent-decoding, no
//!   case folding. `:param` never matches an empty segment; `*wildcard`
//!   matches the whole remainder (without the leading slash), possibly "".
//! - **Path normalization:** `normalize_path` (default `.remove_dot_segments`)
//!   decides how `dispatch` treats dot segments: normalize `req.target`
//!   itself, RFC 3986 §5.2.4, before matching (`.remove_dot_segments`,
//!   default — redundant but harmless when `http.Server` already did this,
//!   and correct on its own for a caller driving `Router` directly, which
//!   is a supported use), reject a non-canonical target with 400 before
//!   matching (`.reject_non_canonical`), or bypass normalization entirely
//!   and dispatch on the raw, un-rewritten path (`.off`). See
//!   `NormalizePath` and README's "Path normalization" section.
//!
//! Introspection (what `openapi`/`metrics` build on): `Router.routes()`
//! enumerates the registered route table in registration order, `addDoc`
//! attaches optional plain-data `RouteDoc` metadata to a route, and
//! `Ctx.matchedPattern()` reports the matched route's pattern during
//! dispatch (null in the 404/405 fallbacks).

const std = @import("std");
const testkit = @import("testkit");
const http = @import("http");
const regex = @import("regex");

pub const meta = .{
    // The module catalog's one-line entry. This IS the source of truth:
    // README.md's table is rendered from it by `zig build gen-catalog`.
    .doc = "REST routing, go-chi/chi parity — trie matcher ({name}, in-segment, regexp, wildcard), middleware, groups/mount, host routing, 404/405",
    // The catalog's Platform cell. Prose, because it carries nuance the
    // `platform` enum below cannot -- "any (packer: linux)", "amd64 asm +
    // portable fallback". Rendered by `gen-catalog` alongside `doc`.
    .platform_note = "any",
    .targets = .{.linux64},
    .platform = .any,
    .role = .server,
    // Building (add/use/group) is single-owner; a built Router is immutable
    // and dispatch is read-only + allocation-free — reentrant across all
    // connection threads.
    .concurrency = .reentrant,
    .model_after = "Go chi / julienschmidt/httprouter (segment trie, middleware chain, 404/405 semantics)",
    .deps = .{ "http", "regex" },
};

const Allocator = std.mem.Allocator;

/// Upper bound of `:param` + `*wildcard` captures in a single pattern
/// (enforced at `add` time, so matching never overflows). 8, not 16 (audit
/// finding router-F6): no in-repo pattern (or consumer) has ever used more
/// than 2, and `Params.entries`' `Entry` is two slices (32 B), so this alone
/// halves `@sizeOf(Params)` from 520 B to 264 B -- paid on every `dispatch`
/// stack frame, twice (once for the local, once copied into `Ctx` before
/// this fix -- see `Ctx.params`).
pub const max_params = 8;

/// Upper bound on the number of path segments `matchRec` will descend through.
/// A path with more segments than this cannot match anything and is refused as
/// a 404 without recursing further.
///
/// This exists so the recursion depth is bounded by THIS module rather than by
/// whatever the transport in front of it happens to cap a path at. `matchRec`
/// recurses once per segment, so with only the server's own path-length cap
/// (2 KiB) to stop it, a path of `"/a/a/…"` drives ~1024 frames — safe on a
/// default 8-16 MiB thread stack, but safe by an argument that lives in a
/// different module and could be re-tuned there
/// (or bypassed entirely by a caller invoking `dispatch` directly, which is a
/// supported use: `Router` does not require `http.Server`).
///
/// 256 is far past anything routable: the deepest registered pattern is what
/// actually decides a match, and a real one is a handful of segments. A path
/// deeper than this has no pattern to hit.
pub const max_path_segments = 256;

/// Scratch buffer size for `.remove_dot_segments`' own normalization pass
/// (see `dispatch`). `http.Server.checkOriginPath` rejects anything longer
/// before `normalizePathInto` ever runs, and `removeDotSegments` never
/// grows a path — so every `raw` this buffer receives already fits.
const normalize_buf_len = 2048;

const method_count = @typeInfo(http.Method).@"enum".field_names.len;

/// One bit per `http.Method`, used to accumulate the union of methods a
/// path shape supports across every candidate `matchIn` visits (audit
/// finding router-F5) -- HEAD-implied-by-GET is applied once, at format
/// time (`writeAllow`), not baked into the stored bits, so union stays a
/// plain bitwise OR.
const AllowSet = std.bit_set.IntegerBitSet(method_count);

fn methodBits(node: *const Node) AllowSet {
    var bits: AllowSet = .empty;
    for (node.endpoints, 0..) |ep, i| {
        if (ep != null) bits.set(i);
    }
    return bits;
}

/// Format `bits` (HEAD implied by GET) into `buf`, `http.Method`-ordered,
/// comma-separated -- the same layout `rebuildAllow` always produced, now
/// shared with the request-time merged Allow (`dispatch`, `.backtrack`).
fn writeAllow(buf: []u8, bits: AllowSet) []const u8 {
    var w: std.Io.Writer = .fixed(buf);
    const has_get = bits.isSet(@backingInt(http.Method.get));
    inline for (@typeInfo(http.Method).@"enum".field_values, 0..) |fv, i| {
        const m: http.Method = @fromBackingInt(@intCast(fv));
        // `.other` has no token to list: a route for it serves extension
        // methods, which `Allow` cannot name.
        if (m != .other and (bits.isSet(i) or (m == .head and has_get))) {
            if (w.end != 0) w.writeAll(", ") catch unreachable;
            w.writeAll(comptime m.token()) catch unreachable;
        }
    }
    return w.buffered();
}

// ── the per-request vocabulary ──────────────────────────────────────────────

/// Path params captured by the matched route, in pattern order. Values are
/// slices into the request path — valid for the handler call only.
pub const Params = struct {
    len: usize = 0,
    entries: [max_params]Entry = undefined,

    pub const Entry = struct { name: []const u8, value: []const u8 };

    /// Value of the named `:param` / `*wildcard`, or null when the matched
    /// pattern has no such name.
    pub fn get(p: *const Params, name: []const u8) ?[]const u8 {
        for (p.entries[0..p.len]) |e| {
            if (std.mem.eql(u8, e.name, name)) return e.value;
        }
        return null;
    }

    fn push(p: *Params, name: []const u8, value: []const u8) void {
        std.debug.assert(p.len < max_params); // bounded at add time
        p.entries[p.len] = .{ .name = name, .value = value };
        p.len += 1;
    }
};

/// Everything a handler/middleware gets for one request. Lives on the
/// dispatching thread's stack — never retain it past the call.
pub const Ctx = struct {
    req: *http.Server.Request,
    res: *http.Server.ResponseWriter,
    /// Params of the matched route (empty for the 404 handler). A pointer
    /// into `dispatch`'s own stack frame, not a copy (audit finding
    /// router-F6 -- `Params` used to live TWICE on every dispatch's stack,
    /// once here and once in the local that built it, ~520 B each before
    /// `max_params` also dropped 16 -> 8): valid strictly for the handler
    /// call, exactly like the `[]const u8` values it hands out, so the
    /// existing "never retain past the call" rule already covers it.
    params: *const Params,
    /// `Router.state` passthrough — the application's shared state. (When
    /// served through `handler()`, `req.context` is the Router itself, so
    /// app state travels here instead.)
    state: ?*anyopaque,
    /// Per-request scratch slot, null at dispatch. Middleware may point it
    /// at request-scoped data for inner middleware/handlers (e.g. aaa-gate
    /// attaching the authenticated identity).
    data: ?*anyopaque = null,
    /// Pattern of the matched route — see `matchedPattern`.
    matched_pattern: ?[]const u8 = null,
    /// Router-internal: set only when `answerRedirect` is the chain's
    /// endpoint (see `tryRedirect`). Deliberately not `data` above —
    /// middleware conventionally writes `ctx.data` before calling
    /// `next.run`, which would clobber a value stashed there.
    _redirect: ?*const RedirectInfo = null,
    /// Typed per-request slots (`setTyped` / `getTyped`); separate from `data`.
    _typed: [typed_slots]TypedSlot = @splat(.{}),

    /// Number of distinct typed values one request can carry at a time.
    pub const typed_slots = 4;

    const TypedSlot = struct { tag: ?*const anyopaque = null, ptr: ?*anyopaque = null };

    /// A tag unique to `T` (the address of a per-type static), unforgeable
    /// by anything that cannot name `T`.
    fn typeTag(comptime T: type) *const anyopaque {
        const S = struct {
            var anchor: u8 = 0;
            comptime {
                _ = T;
            }
        };
        return &S.anchor;
    }

    /// Store `value` under the key type `T` and return what was stored there
    /// before (restore it with `defer`, as middleware does with `data`).
    /// Unlike `data`, a typed slot is only ever read back as the `T` it was
    /// stored as: a middleware that writes some other pointer into `data`
    /// cannot make `getTyped(T)` return it (Go's typed context keys).
    /// Storing null clears the slot. `error.TypedSlotsFull` when `typed_slots`
    /// other keys are already set (restoring never fails).
    pub fn setTyped(ctx: *Ctx, comptime T: type, value: ?*T) error{TypedSlotsFull}!?*T {
        const tag = typeTag(T);
        var free: ?*TypedSlot = null;
        for (&ctx._typed) |*s| {
            if (s.tag == tag) {
                const old: ?*T = @ptrCast(@alignCast(s.ptr));
                if (value) |v| {
                    s.ptr = v;
                } else {
                    s.* = .{};
                }
                return old;
            }
            if (s.tag == null and free == null) free = s;
        }
        const v = value orelse return null;
        const s = free orelse return error.TypedSlotsFull;
        s.* = .{ .tag = tag, .ptr = v };
        return null;
    }

    /// The value stored under key type `T` by `setTyped`, or null.
    pub fn getTyped(ctx: *const Ctx, comptime T: type) ?*T {
        const tag = typeTag(T);
        for (ctx._typed) |s| if (s.tag == tag) return @ptrCast(@alignCast(s.ptr));
        return null;
    }

    /// The pattern of the route serving this request (e.g. "/users/:id"),
    /// router-owned. Null in the 404 and 405 fallback handlers (no route
    /// endpoint matched). A HEAD request auto-routed to the GET handler
    /// reports the GET route's pattern. Middleware see it too — the value
    /// is stashed before the chain runs (this is the bounded-cardinality
    /// label `metrics`/`openapi` need, unlike the raw request path).
    pub fn matchedPattern(ctx: *const Ctx) ?[]const u8 {
        return ctx.matched_pattern;
    }
};

/// A route endpoint. Errors propagate to `http.Server`, which turns them
/// into a 500 when nothing was sent yet.
pub const Handler = *const fn (*Ctx) anyerror!void;

/// One middleware link: `run` is called with the middleware's own `state`
/// (its private, per-instance context — how ratelimit/metrics carry their
/// buckets/counters without globals) and must call `next.run(ctx)` to
/// continue the chain — or not, to short-circuit.
pub const Middleware = struct {
    state: ?*anyopaque = null,
    run: *const fn (state: ?*anyopaque, ctx: *Ctx, next: Next) anyerror!void,
};

/// The rest of the chain from a middleware's point of view.
pub const Next = struct {
    chain: []const Middleware,
    endpoint: Handler,

    /// Invoke the next middleware, or the endpoint once the chain is done.
    pub fn run(next: Next, ctx: *Ctx) anyerror!void {
        if (next.chain.len == 0) return next.endpoint(ctx);
        const mw = next.chain[0];
        return mw.run(mw.state, ctx, .{ .chain = next.chain[1..], .endpoint = next.endpoint });
    }
};

pub const TrailingSlash = enum {
    /// httprouter semantics: `/x/` ↔ `/x` redirect (301 GET/HEAD, 308
    /// otherwise) toward the variant that has the route.
    redirect,
    /// chi semantics: no slash tolerance — the other variant is a 404.
    strict,
};

/// How `dispatch` resolves a path shape that more than one registered
/// pattern can produce, when the candidates disagree on which HTTP methods
/// they serve (audit finding router-F5). RFC 9110 §15.5.6 requires a 405's
/// `Allow` to list every method the *target resource* supports, but is
/// silent on whether the matcher should keep searching past a candidate
/// that has an endpoint for some OTHER method -- both readings below are
/// spec-compliant; `Allow` is always the union of every candidate visited
/// either way.
pub const MethodPrecedence = enum {
    /// Keep trying sibling candidates (static, then `:param`, then
    /// `*wildcard`, at every level) until one has the requested method or
    /// none are left -- chi semantics, and this module's `model_after`.
    /// Safe default: the alternative lets a route added anywhere else in
    /// the tree silently take over dispatch for a method an existing,
    /// unrelated route already served (e.g. registering `POST /users/new`
    /// turns a working `GET /users/new` -- served today by `GET
    /// /users/:id` -- into a 405, with nothing in the diff that touched
    /// `/users/:id` saying so). Costs more when a miss is deep: `min_reach`
    /// still prunes subtrees that cannot reach ANY endpoint, but it cannot
    /// prune by method, so an adversarial table (see `A1/router.md` F4) can
    /// make a 405 visit every same-shaped candidate before giving up.
    backtrack,
    /// Commit to the first candidate with ANY registered method, exactly
    /// like this module before the F5 fix (httprouter semantics): once a
    /// node has an endpoint for some method, its siblings are never tried,
    /// even for a method that node doesn't serve. Cheaper — matching never
    /// explores past the first hit — at the cost of the shadowing above.
    first_match,
};

/// How `dispatch` treats `req.path` relative to `req.target`. `http.Server`
/// runs RFC 3986 §5.2.4 dot-segment removal on `req.path` unconditionally
/// and silently before this module (or any handler) ever sees the request —
/// see the module doc and README's "Path normalization" section for the
/// full story, including why that is invisible and why it matters for a
/// route whose path segments are caller data (an object key, a device
/// name) rather than route structure.
pub const NormalizePath = enum {
    /// Normalize `req.target`'s path portion (RFC 3986 §5.2.4) before
    /// matching, and hand the handler the normalized result:
    /// `/a/../b` dispatches exactly like `/b`. Right when path segments are
    /// route structure and a `..` walking a prefix is meaningless anyway.
    ///
    /// This runs the normalization itself rather than trusting the caller
    /// to have already done it — `http.Server` does (so this reproduces its
    /// rewrite exactly and is redundant work, not a behavior change, for
    /// that caller), but a caller driving `Router` directly (a supported
    /// use: `Router` does not require `http.Server`) does not, and
    /// previously got no normalization at all under this option despite its
    /// name and doc promising one (audit finding router-F3).
    remove_dot_segments,
    /// Refuse a request whose target path is not already canonical (i.e.
    /// `removeDotSegments` would rewrite it) with 400, before any route is
    /// matched or handler runs. The right posture for a key-in-path API: a
    /// `..` segment must be an error, never a silent reroute to a different
    /// resource. Checked directly against `req.target`, so — like
    /// `.remove_dot_segments` above — this holds for a direct caller too,
    /// not only one sitting behind `http.Server`.
    reject_non_canonical,
    /// Bypass the rewrite for routing purposes: dispatch on — and hand the
    /// handler — the raw, un-rewritten path straight off the wire (`req.path`
    /// is overwritten to match, so a handler reading `ctx.req.path` sees the
    /// same value dispatch matched on). No canonicalization and no
    /// rejection; a `..` segment is just bytes, and the handler owns
    /// deciding what they mean.
    off,
};

pub const AddError = error{
    OutOfMemory,
    /// Pattern must start with '/'; `:`/`*` only introduce whole segments;
    /// `*wildcard` must be the last segment; a `/`-separated segment must
    /// not be empty other than a single trailing one (audit finding
    /// router-F11 — `//evil.example/x` used to be accepted, and a
    /// trailing-slash redirect for a path under it emitted a
    /// protocol-relative `Location` a browser reads as `http://evil.example/x`;
    /// `/x/` itself, one trailing empty segment, is still a valid, distinct
    /// route, per the module doc).
    InvalidPattern,
    /// This (method, pattern) already has a handler.
    DuplicateRoute,
    /// A different param/wildcard name is already registered at this
    /// position (e.g. `/u/:id` vs `/u/:name`).
    ParamNameConflict,
    /// The same `:name`/`*name` capture name is used more than once in one
    /// pattern (e.g. `/:a/:a`) — audit finding router-F8. Before this,
    /// such a pattern was accepted and `params.get("a")` silently returned
    /// only the FIRST value; a handler reading the second capture under
    /// its own name got the first one's value instead.
    DuplicateParamName,
    /// More than `max_params` captures in one pattern.
    TooManyParams,
    /// The regexp of a `{name:regexp}` capture does not compile (see
    /// `regex.Error`; RE2 syntax).
    InvalidConstraint,
};

pub const UseError = error{
    OutOfMemory,
    /// Middleware chains are frozen into routes at add time — register all
    /// middleware first (chi's rule).
    RoutesAlreadyRegistered,
};

pub const GroupError = error{
    OutOfMemory,
    /// Prefix must start with '/' and not end with '/' (e.g. "/api"), and
    /// no segment may be a `*wildcard`.
    InvalidPrefix,
};

// ── route metadata ──────────────────────────────────────────────────────────

/// Optional per-route documentation, attached via `addDoc`. Plain data the
/// router copies (deep, into its arena) and returns through `routes()` —
/// the router itself never interprets it; `openapi` renders it. All fields
/// are optional (empty defaults).
pub const RouteDoc = struct {
    /// Short one-line summary (OpenAPI `summary`).
    summary: ?[]const u8 = null,
    /// Longer free-form description (OpenAPI `description`).
    description: ?[]const u8 = null,
    /// Grouping tags (OpenAPI `tags`).
    tags: []const []const u8 = &.{},
    /// JSON Schema for the request body, as JSON text — `openapi` validates
    /// and embeds it (normalized) under
    /// `requestBody.content."application/json".schema`.
    request_schema: ?[]const u8 = null,
    /// JSON Schema of the query string, as JSON text: an object schema whose
    /// `properties` are the query parameters and whose `required` lists the
    /// required ones, or `allOf` of such -- what `validate.writeJsonSchemaFor(T)`
    /// writes for the `T` of `validate.parseQueryLeaky`. `openapi` emits one
    /// `in: query` parameter per property.
    query_schema: ?[]const u8 = null,
    /// Documented responses; empty ⇒ consumers fall back to a default 200.
    responses: []const Response = &.{},
    deprecated: bool = false,

    pub const Response = struct {
        /// HTTP status code (the OpenAPI responses key).
        status: u16,
        description: []const u8,
        /// JSON Schema of the response body, as JSON text; `openapi`
        /// validates and embeds it under `content."<media_type>".schema`.
        /// Null: a response described by its status alone.
        schema: ?[]const u8 = null,
        /// The body's media type, when `schema` is set.
        media_type: []const u8 = "application/json",
    };
};

/// One registered route, as enumerated by `Router.routes()`.
pub const Route = struct {
    method: http.Method,
    /// Full pattern (group prefixes included), arena-owned by the Router.
    pattern: []const u8,
    /// Metadata attached via `addDoc`, null for plain registrations.
    doc: ?*const RouteDoc = null,
};

// ── the router ──────────────────────────────────────────────────────────────

pub const Router = struct {
    arena: std.heap.ArenaAllocator,
    root: Node,
    /// Router-level middleware, outermost first.
    mws: std.ArrayList(Middleware),
    /// Handed to every handler as `Ctx.state` (application state).
    state: ?*anyopaque = null,
    /// Overridable no-route handler (runs behind the router-level chain).
    not_found: Handler = defaultNotFound,
    /// Overridable wrong-method handler; `Allow` is already set on the
    /// response when it runs.
    method_not_allowed: Handler = defaultMethodNotAllowed,
    /// Overridable handler for a `normalize_path = .reject_non_canonical`
    /// rejection (runs behind the router-level chain, like 404/405). Unused
    /// under the other two `normalize_path` postures.
    bad_request: Handler = defaultBadRequest,
    /// Opt-in automatic OPTIONS: when true, an `OPTIONS` request on a path
    /// that has registered routes but no explicit OPTIONS handler is
    /// answered `204 No Content` with the same `Allow` the 405 path builds.
    /// Off by default (existing behavior: such a request is a 405). A path
    /// with an explicit OPTIONS route keeps using that handler.
    auto_options: bool = false,
    trailing_slash: TrailingSlash = .redirect,
    /// See `NormalizePath`. Default `.remove_dot_segments` reproduces
    /// today's behavior exactly: `http.Server` already ran the rewrite
    /// before `dispatch` is ever called, and this posture just trusts it.
    normalize_path: NormalizePath = .remove_dot_segments,
    /// See `MethodPrecedence`. Default `.backtrack` changes observable
    /// behavior from this module's previous releases (audit finding
    /// router-F5) — set `.first_match` to keep the old shadowing behavior
    /// verbatim, including its performance characteristics.
    method_precedence: MethodPrecedence = .backtrack,
    routes_added: bool = false,
    /// Registered routes in registration order (see `routes`).
    route_list: std.ArrayList(Route),
    /// Every group ever created (flat, creation order) — used by
    /// `groupFor` to find which group's middleware should wrap a fallback
    /// (404/405/auto-OPTIONS/400/redirect) for a path that didn't reach an
    /// endpoint. Not a tree: `Group` only points at its parent, so the
    /// router keeps the flat index.
    groups: std.ArrayList(*Group),
    /// Every registration as it was made (group + pattern relative to it +
    /// handler + doc), in registration order — what `mount` replays into
    /// another router. `route_list` is the public view; this is the recipe.
    defs: std.ArrayList(RouteDef),

    /// All registration state (nodes, patterns, chains, groups) lives in an
    /// internal arena owned by the Router — `deinit` frees everything.
    pub fn init(gpa: Allocator) Router {
        return .{
            .arena = std.heap.ArenaAllocator.init(gpa),
            .root = .{},
            .mws = .empty,
            .route_list = .empty,
            .groups = .empty,
            .defs = .empty,
        };
    }

    pub fn deinit(r: *Router) void {
        r.arena.deinit();
        r.* = undefined;
    }

    /// Append router-level middleware (outermost = first registered). Must
    /// precede all route registration.
    pub fn use(r: *Router, mw: Middleware) UseError!void {
        if (r.routes_added) return error.RoutesAlreadyRegistered;
        try r.mws.append(r.arena.allocator(), mw);
    }

    /// Register `(method, pattern) → handler`. Pattern grammar: `/`-joined
    /// segments; `:name` captures one non-empty segment; a final `*name`
    /// captures the whole remainder. See the module doc for precedence.
    pub fn add(r: *Router, method: http.Method, pattern: []const u8, h: Handler) AddError!void {
        return addRoute(r, null, method, pattern, h, null);
    }

    /// `add` with attached documentation metadata. `doc` is deep-copied
    /// into the router's arena — stack temporaries are safe.
    pub fn addDoc(r: *Router, method: http.Method, pattern: []const u8, h: Handler, doc: RouteDoc) AddError!void {
        return addRoute(r, null, method, pattern, h, doc);
    }

    /// All registered routes, in registration order (deterministic). The
    /// slice and everything it references are router-owned (arena) — valid
    /// until `deinit`, do not free; a later `add` may grow (reallocate) the
    /// slice, so re-fetch after registering. Group routes appear with their
    /// full (prefixed) pattern.
    pub fn routes(r: *const Router) []const Route {
        return r.route_list.items;
    }

    pub fn get(r: *Router, pattern: []const u8, h: Handler) AddError!void {
        return r.add(.get, pattern, h);
    }
    pub fn post(r: *Router, pattern: []const u8, h: Handler) AddError!void {
        return r.add(.post, pattern, h);
    }
    pub fn put(r: *Router, pattern: []const u8, h: Handler) AddError!void {
        return r.add(.put, pattern, h);
    }
    pub fn delete(r: *Router, pattern: []const u8, h: Handler) AddError!void {
        return r.add(.delete, pattern, h);
    }
    pub fn patch(r: *Router, pattern: []const u8, h: Handler) AddError!void {
        return r.add(.patch, pattern, h);
    }
    pub fn head(r: *Router, pattern: []const u8, h: Handler) AddError!void {
        return r.add(.head, pattern, h);
    }
    pub fn options(r: *Router, pattern: []const u8, h: Handler) AddError!void {
        return r.add(.options, pattern, h);
    }
    pub fn query(r: *Router, pattern: []const u8, h: Handler) AddError!void {
        return r.add(.query, pattern, h);
    }

    /// Register `h` for every standard `http.Method` at `pattern` (chi's
    /// `Handle`) — not `.other`: an extension method is a 405 there, as in
    /// chi, unless a route for `.other` exists (`add(.other, …)`; the
    /// handler reads `Request.method_token`). An explicit route for one
    /// method registered before or after is a `error.DuplicateRoute` —
    /// `any` claims them all. Not atomic: on an
    /// error the methods before the failing one stay registered — treat it
    /// as a startup failure, like every `add` error.
    pub fn any(r: *Router, pattern: []const u8, h: Handler) AddError!void {
        return addAny(r, null, pattern, h);
    }

    /// An inline group (chi's `With`): no prefix, `mws` appended to the chain
    /// of every route registered through it — per-route middleware without
    /// a group of its own. `r.with(&.{auth}).get("/admin", h)`. Allowed
    /// after routes exist (it changes no other route's chain). An inline
    /// group never scopes a fallback: a 404/405/redirect for a path it
    /// would have served runs the chain of the enclosing (prefixed) group,
    /// because no route of the inline group was reached. `mws` is copied.
    pub fn with(r: *Router, mws: []const Middleware) error{OutOfMemory}!*Group {
        return makeInline(r, null, mws);
    }

    /// Attach a copy of the fully built `sub` under `prefix` (chi's `Mount`):
    /// every route of `sub` at `prefix ++ pattern`, behind this router's
    /// chain (plus, for `Group.mount`, the group's), then `sub`'s own `use`
    /// middleware, then its groups' — exactly the chain `sub` would have
    /// run on its own. `sub`'s groups, inline groups and docs come along,
    /// and so do its `not_found`/`method_not_allowed` when it overrode
    /// them: they answer the fallbacks under `prefix` (see
    /// `Group.not_found`). `prefix` is a group prefix (`"/api"`), or `"/"`
    /// to merge `sub` at the root.
    ///
    /// A snapshot: routes added to `sub` afterwards are not served here,
    /// and `sub` may be deinitialized once this returns (every string and
    /// chain is copied; handlers and middleware `state` pointers are the
    /// caller's, as always). `sub`'s dispatch-wide settings (`state`,
    /// `trailing_slash`, `normalize_path`, `method_precedence`,
    /// `auto_options`, `bad_request`) do not travel — this router's apply.
    /// Patterns join like a group's: `sub`'s `"/"` becomes `"/api/"`, and
    /// `"/api"` reaches it through the trailing-slash policy (chi serves
    /// both). On error the router holds whatever was inserted before it —
    /// treat a failed mount as a startup failure.
    pub fn mount(r: *Router, prefix: []const u8, sub: *const Router) MountError!void {
        return mountInto(r, null, prefix, sub);
    }

    /// A prefixed sub-router with its own middleware. Routes added through
    /// the group get `prefix ++ pattern` and the chain router-mws + group
    /// mws (root→leaf for nested groups). The Group is arena-owned — no
    /// separate deinit.
    pub fn group(r: *Router, prefix: []const u8) GroupError!*Group {
        return makeGroup(r, null, prefix);
    }

    /// The `http.Server.Handler` adapter. Wire it as
    /// `Server.init(io, gpa, .{ .handler = router.handler(), .context = &router })`
    /// — the server's `context` MUST be the Router. Works identically
    /// against the socket-free `http.Server.serveStream`.
    pub fn handler(_: *const Router) http.Server.Handler {
        return serverAdapter;
    }

    /// Route one already-parsed request. This is the whole runtime: find
    /// the endpoint (or 404/405/redirect) and run its middleware chain.
    /// Read-only — safe concurrently once building is done.
    pub fn dispatch(r: *Router, req: *http.Server.Request, rw: *http.Server.ResponseWriter) anyerror!void {
        // Non-origin-form targets ("*" from OPTIONS) route nowhere.
        if (req.path.len == 0 or req.path[0] != '/')
            return r.runFallback(req, rw, r.not_found);

        // `normalize_path` decides what happens to dot segments — see
        // `NormalizePath`. `.remove_dot_segments` and `.reject_non_canonical`
        // both work from `req.target` directly (not from `req.path`, which a
        // caller driving `Router` without `http.Server` in front never had
        // normalized in the first place — audit finding router-F3).
        // `req.path` may be pointed into `normalize_buf` below: give the
        // caller back what it passed in, so nothing read after `dispatch`
        // returns sees a dead frame (no-panic sweep 2026-10-28, R-2).
        const caller_path = req.path;
        defer req.path = caller_path;
        var normalize_buf: [normalize_buf_len]u8 = undefined;
        switch (r.normalize_path) {
            .remove_dot_segments => {
                const raw = originPath(req);
                http.Server.checkOriginPath(raw) catch return r.runFallback(req, rw, r.bad_request);
                req.path = if (http.Server.pathHasDotSegments(raw))
                    http.Server.normalizePathInto(&normalize_buf, raw) catch return r.runFallback(req, rw, r.bad_request)
                else
                    raw;
            },
            .reject_non_canonical => {
                const raw = originPath(req);
                http.Server.checkOriginPath(raw) catch return r.runFallback(req, rw, r.bad_request);
                if (http.Server.pathHasDotSegments(raw))
                    return r.runFallback(req, rw, r.bad_request);
            },
            .off => {
                req.path = originPath(req);
                if (req.path.len == 0 or req.path[0] != '/')
                    return r.runFallback(req, rw, r.not_found);
            },
        }

        var params: Params = .{};
        // `matched`/`miss_allow` unify the two `MethodPrecedence` postures
        // below into one shared tail (audit finding router-F5): whichever
        // posture ran, `matched` means "run this endpoint", a non-empty
        // `miss_allow` means "path shape exists, method doesn't" (405 /
        // auto-OPTIONS), and neither means a genuine 404 (try the
        // trailing-slash redirect, then `not_found`).
        var matched: ?Endpoint = null;
        var miss_allow_buf: [Allow.max_len]u8 = undefined;
        var miss_allow: ?[]const u8 = null;
        switch (r.method_precedence) {
            .first_match => if (matchRec(&r.root, req.path[1..], false, &params)) |node| {
                if (endpointFor(node, req.method)) |ep|
                    matched = ep
                else
                    miss_allow = node.allow;
            },
            .backtrack => {
                var allow_bits: AllowSet = .empty;
                if (matchRecMethod(&r.root, req.path[1..], &params, req.method, &allow_bits)) |node|
                    matched = endpointFor(node, req.method).? // guaranteed: see matchIn
                else if (allow_bits.count() != 0)
                    miss_allow = writeAllow(&miss_allow_buf, allow_bits);
            },
        }

        if (matched) |ep| {
            var ctx: Ctx = .{
                .req = req,
                .res = rw,
                .params = &params,
                .state = r.state,
                .matched_pattern = ep.pattern,
            };
            const next: Next = .{ .chain = ep.chain, .endpoint = ep.handler };
            return next.run(&ctx);
        }
        if (miss_allow) |allow| {
            // Path exists, method doesn't: 405 (or auto-204 for OPTIONS).
            // Allow goes on first so an overridden handler inherits it.
            try rw.setHeader("Allow", allow);
            // No explicit OPTIONS endpoint reached endpointFor above, so when
            // auto_options is on we synthesize a 204 here instead of a 405.
            const endpoint = if (r.auto_options and req.method == .options)
                defaultAutoOptions
            else
                r.fallbackHandler(req.path, .method_not_allowed);
            var ctx: Ctx = .{ .req = req, .res = rw, .params = &params, .state = r.state };
            const next: Next = .{ .chain = r.fallbackChain(req.path), .endpoint = endpoint };
            return next.run(&ctx);
        }

        if (r.trailing_slash == .redirect)
            if (try r.tryRedirect(req, rw)) return;

        return r.runFallback(req, rw, r.fallbackHandler(req.path, .not_found));
    }

    fn runFallback(r: *Router, req: *http.Server.Request, rw: *http.Server.ResponseWriter, h: Handler) anyerror!void {
        var empty_params: Params = .{};
        var ctx: Ctx = .{ .req = req, .res = rw, .params = &empty_params, .state = r.state };
        const next: Next = .{ .chain = r.fallbackChain(req.path), .endpoint = h };
        return next.run(&ctx);
    }

    /// The deepest group (by prefix length) whose prefix is a
    /// segment-boundary prefix of `path` and which has at least one route
    /// registered somewhere under it (`own_chain` gets cached — see
    /// `addRoute` — exactly when that first happens): the group whose
    /// middleware would wrap a route at this path if one existed. `"/api"`
    /// matches `"/api/x"` and `"/api"` itself, but not `"/apix"`.
    ///
    /// The prefix is compared segment by segment: a static segment must be
    /// equal, a capture segment (`:id`, `{tenant}`, `v{n}`) takes any
    /// non-empty one — a constraint is not checked here, so a fallback may
    /// run a group's middleware for a path its routes would refuse, which
    /// errs toward MORE gating, never less. Ties go to the more deeply
    /// nested group, then the later one: `api.mount("/", &sub)` (prefix
    /// `/api`, nested in `api`) wins over `api` itself, so the mounted
    /// router's middleware and overrides answer its fallbacks.
    fn groupFor(r: *const Router, path: []const u8) ?*Group {
        var best: ?*Group = null;
        var best_rank: [3]usize = undefined;
        for (r.groups.items) |g| {
            if (g.own_chain == null) continue; // no route ever reached it
            if (g.is_inline) continue; // scopes routes, never a path
            const segs = prefixCovers(g.prefix, path) orelse continue;
            var depth: usize = 0;
            var it = g.parent;
            while (it) |p| : (it = p.parent) depth += 1;
            const rank = [3]usize{ segs, depth, g.index };
            if (best == null or std.mem.order(usize, &rank, &best_rank) == .gt) {
                best = g;
                best_rank = rank;
            }
        }
        return best;
    }

    /// Middleware chain for a request that will NOT reach a route endpoint
    /// — 404, `.reject_non_canonical`'s 400, a matched-path 405/auto-OPTIONS,
    /// and a trailing-slash redirect all go through this (F1/F2): the
    /// deepest enclosing group's own chain, or router-level `use` alone
    /// when `path` falls under no group. Precomputed per group at
    /// registration time (see `addRoute`), so — like the rest of
    /// `dispatch` — this does no allocation.
    fn fallbackChain(r: *const Router, path: []const u8) []const Middleware {
        if (r.groupFor(path)) |g| return g.own_chain.?;
        return r.mws.items;
    }

    /// The 404 or 405 handler for a fallback at `path`: the override of the
    /// deepest enclosing group that has one (`Group.not_found` /
    /// `method_not_allowed` — a mounted router's own overrides land there),
    /// else the router's.
    fn fallbackHandler(r: *const Router, path: []const u8, comptime which: enum { not_found, method_not_allowed }) Handler {
        var it = r.groupFor(path);
        while (it) |g| : (it = g.parent) {
            if (g.is_inline) continue;
            if (@field(g, @tagName(which))) |h| return h;
        }
        return @field(r, @tagName(which));
    }

    /// Probe the other trailing-slash variant; when it has this route,
    /// run the enclosing group's middleware chain (F2 — this used to answer
    /// straight from `dispatch`, outside any chain, which let an
    /// unauthenticated request enumerate the route table via the 301/404
    /// difference) and answer 301 (GET/HEAD) / 308 with a Location
    /// preserving the query. Paths beyond the fixed buffer just fall
    /// through to 404.
    /// `noinline` (audit finding router-F6): `loc_buf` below is 4 KiB and
    /// used to cost dispatch's OWN stack frame that much even when
    /// `trailing_slash == .strict` (this function never called) or a
    /// request matches on the first try (`dispatch` returns before ever
    /// reaching the call site) — LLVM sizes a frame for every path an
    /// inlined callee could take, not the one a given request takes. A
    /// real function call only pays for `loc_buf` on the stack while this
    /// function is actually running.
    noinline fn tryRedirect(r: *Router, req: *http.Server.Request, rw: *http.Server.ResponseWriter) anyerror!bool {
        const path = req.path;
        var probe: Params = .{};
        var loc_buf: [4096]u8 = undefined;
        var w: std.Io.Writer = .fixed(&loc_buf);
        if (path.len > 1 and path[path.len - 1] == '/') {
            const alt = path[0 .. path.len - 1];
            const node = matchRec(&r.root, alt[1..], false, &probe) orelse return false;
            if (endpointFor(node, req.method) == null) return false;
            w.writeAll(alt) catch return false;
        } else {
            // Match with one virtual "" segment appended = the path + "/".
            const node = matchRec(&r.root, path[1..], true, &probe) orelse return false;
            if (endpointFor(node, req.method) == null) return false;
            w.print("{s}/", .{path}) catch return false;
        }
        if (req.query.len != 0) w.print("?{s}", .{req.query}) catch return false;

        var redirect: RedirectInfo = .{
            .location = w.buffered(),
            .status = if (req.method == .get or req.method == .head) 301 else 308,
        };
        // `setHeader` (inside `answerRedirect`) copies `loc_buf` into the
        // writer, so the head no longer has to be forced out before this
        // frame dies — safe to let `loc_buf`/`redirect` live only here:
        // `next.run` below completes synchronously, entirely inside this
        // call, before either goes out of scope.
        var ctx: Ctx = .{ .req = req, .res = rw, .params = &probe, .state = r.state, ._redirect = &redirect };
        const next: Next = .{ .chain = r.fallbackChain(path), .endpoint = answerRedirect };
        try next.run(&ctx);
        return true;
    }

    // ── registration internals ──────────────────────────────────────────

    fn addRoute(r: *Router, g: ?*Group, method: http.Method, pattern: []const u8, h: Handler, doc: ?RouteDoc) AddError!void {
        if (pattern.len == 0 or pattern[0] != '/') return error.InvalidPattern;
        // The per-pattern grammar, shared with `Static`. `insert` checks the
        // full, prefixed pattern again as it walks the trie.
        try validatePattern(pattern);
        const a = r.arena.allocator();
        // Arena-duplicated: the full pattern is stored in the route table
        // and stashed as Ctx.matched_pattern — the caller's slice may be a
        // stack temporary.
        const full = if (g) |gr|
            try std.mem.concat(a, u8, &.{ gr.prefix, pattern })
        else
            try a.dupe(u8, pattern);
        const chain = try r.buildChain(g);
        const doc_copy: ?*const RouteDoc = if (doc) |d| try dupeDoc(a, d) else null;
        try r.insert(method, full, h, chain);
        try r.route_list.append(a, .{ .method = method, .pattern = full, .doc = doc_copy });
        try r.defs.append(a, .{
            .group = g,
            .pattern = full[full.len - pattern.len ..],
            .method = method,
            .handler = h,
            .doc = doc_copy,
        });
        r.routes_added = true;
        var it: ?*Group = g;
        while (it) |gr| : (it = gr.parent) {
            gr.routes_added = true;
            // First route to reach this group (directly, or via a nested
            // subgroup) — `gr.mws` and every ancestor's are frozen from
            // here on (routes_added blocks further `use()`), so this is the
            // one safe, allocation-at-registration-time moment to cache it.
            if (gr.own_chain == null) gr.own_chain = try r.buildChain(gr);
        }
    }

    /// Deep-copy a RouteDoc into the arena (strings, tags, responses), so
    /// callers may pass stack temporaries.
    fn dupeDoc(a: Allocator, d: RouteDoc) Allocator.Error!*const RouteDoc {
        const tags = try a.alloc([]const u8, d.tags.len);
        for (tags, d.tags) |*slot, t| slot.* = try a.dupe(u8, t);
        const responses = try a.alloc(RouteDoc.Response, d.responses.len);
        for (responses, d.responses) |*slot, resp| slot.* = .{
            .status = resp.status,
            .description = try a.dupe(u8, resp.description),
            .schema = if (resp.schema) |s| try a.dupe(u8, s) else null,
            .media_type = try a.dupe(u8, resp.media_type),
        };
        const copy = try a.create(RouteDoc);
        copy.* = .{
            .summary = if (d.summary) |s| try a.dupe(u8, s) else null,
            .description = if (d.description) |s| try a.dupe(u8, s) else null,
            .tags = tags,
            .request_schema = if (d.request_schema) |s| try a.dupe(u8, s) else null,
            .query_schema = if (d.query_schema) |s| try a.dupe(u8, s) else null,
            .responses = responses,
            .deprecated = d.deprecated,
        };
        return copy;
    }

    /// Concatenate router-mws ++ group-mws (root→leaf) into an arena-owned
    /// chain, frozen into the route.
    fn buildChain(r: *Router, g: ?*Group) Allocator.Error![]const Middleware {
        const a = r.arena.allocator();
        var total: usize = r.mws.items.len;
        var it: ?*const Group = g;
        while (it) |gr| : (it = gr.parent) total += gr.mws.items.len;

        const chain = try a.alloc(Middleware, total);
        @memcpy(chain[0..r.mws.items.len], r.mws.items);
        // Fill groups back-to-front: leaf-to-root iteration writes the leaf
        // (innermost) last.
        var off = total;
        it = g;
        while (it) |gr| : (it = gr.parent) {
            off -= gr.mws.items.len;
            @memcpy(chain[off..][0..gr.mws.items.len], gr.mws.items);
        }
        return chain;
    }

    /// Walk/extend the trie along `pattern`'s segments and place the
    /// endpoint. All stored strings are arena-duplicated.
    fn insert(r: *Router, method: http.Method, pattern: []const u8, h: Handler, chain: []const Middleware) AddError!void {
        const a = r.arena.allocator();
        var node: *Node = &r.root;
        var nparams: usize = 0;
        var rest: ?[]const u8 = pattern[1..];
        // F4 (A1/router.md): every node visited on the way down, in order —
        // NOT including the final endpoint node itself — so `min_reach` can
        // be updated bottom-up once the route's total length is known
        // (`ancestors_len`, i.e. how many segments this pattern has).
        // `max_path_segments` already bounds pattern depth (`error` below is
        // unreachable in practice since a pattern longer than that could
        // never `dispatch` a match anyway, but the array is sized to it for
        // an honest bound rather than an assumed one).
        var ancestors: [max_path_segments]*Node = undefined;
        var ancestors_len: usize = 0;
        var total_segments: u32 = 0;
        // F8 (A1/router.md): capture names seen so far in THIS pattern.
        // Independent of trie structure -- unlike `ParamNameConflict`
        // below, which only fires when the SAME position was already
        // registered under a DIFFERENT name by some earlier route,
        // `/:a/:a` reuses one name at two DIFFERENT positions, and nothing
        // about the trie catches that; `params.get` would just return the
        // first value silently forever.
        var seen_names: [max_params][]const u8 = undefined;
        var seen_names_len: usize = 0;
        while (rest) |cur| {
            if (ancestors_len < ancestors.len) {
                ancestors[ancestors_len] = node;
                ancestors_len += 1;
            }
            total_segments += 1;
            var seg = cur;
            var next: ?[]const u8 = null;
            if (std.mem.findScalar(u8, cur, '/')) |i| {
                seg = cur[0..i];
                next = cur[i + 1 ..];
            }
            const kind = try classifySegment(seg);
            // F8: every capture of the segment against the names seen so far.
            var caps: CaptureIter = .{ .text = if (kind == .pattern) seg else "" };
            const single: ?[]const u8 = switch (kind) {
                .param, .wildcard => |name| name,
                else => null,
            };
            var single_done = false;
            while (true) {
                const name = if (!single_done and single != null) blk: {
                    single_done = true;
                    break :blk single.?;
                } else if (caps.next()) |c| c.name else break;
                for (seen_names[0..seen_names_len]) |sn| {
                    if (std.mem.eql(u8, sn, name)) return error.DuplicateParamName;
                }
                nparams += 1;
                if (nparams > max_params) return error.TooManyParams;
                seen_names[seen_names_len] = name;
                seen_names_len += 1;
            }
            switch (kind) {
                .wildcard => |name| {
                    if (next != null) return error.InvalidPattern;
                    if (node.wildcard) |wc| {
                        if (!std.mem.eql(u8, wc.name, name)) return error.ParamNameConflict;
                        node = wc.node;
                    } else {
                        const child = try a.create(Node);
                        child.* = .{};
                        node.wildcard = .{ .name = try a.dupe(u8, name), .node = child };
                        node = child;
                    }
                    rest = null;
                },
                .param => |name| {
                    if (node.param) |p| {
                        if (!std.mem.eql(u8, p.name, name)) return error.ParamNameConflict;
                        node = p.node;
                    } else {
                        const child = try a.create(Node);
                        child.* = .{};
                        node.param = .{ .name = try a.dupe(u8, name), .node = child };
                        node = child;
                    }
                    rest = next;
                },
                .pattern => {
                    node = try insertPattern(a, r.arena.child_allocator, node, seg);
                    rest = next;
                },
                .static => {
                    // F11 (A1/router.md): an empty segment is legal ONLY as the
                    // final one -- a trailing slash, e.g. `/x/`, is a real,
                    // distinct route per the module doc ("a trailing slash is
                    // a normal (empty) static segment"). A LEADING or INTERIOR
                    // empty segment (`//x`, `/a//b`) used to be silently
                    // accepted into the trie; dispatching it later made
                    // `tryRedirect` emit a protocol-relative `Location`
                    // (`//evil.example/x`), which a browser reads as
                    // `http://evil.example/x` -- an open redirect.
                    if (seg.len == 0 and next != null) return error.InvalidPattern;
                    if (node.static.get(seg)) |child| {
                        node = child;
                    } else {
                        const child = try a.create(Node);
                        child.* = .{};
                        try node.static.put(a, try a.dupe(u8, seg), child);
                        node = child;
                    }
                    rest = next;
                },
            }
        }
        const idx = @backingInt(method);
        if (node.endpoints[idx] != null) return error.DuplicateRoute;
        node.endpoints[idx] = .{ .handler = h, .chain = chain, .pattern = pattern };
        try r.rebuildAllow(node);

        // F4 (A1/router.md): this endpoint is `total_segments` segments deep;
        // `node` itself needs 0 more to reach it, and each recorded ancestor
        // needs one more per step back toward the root. `@min` because a
        // shared ancestor may already have a SHORTER route through some
        // other branch — only ever shrinks, so insertion order never matters.
        node.min_reach = @min(node.min_reach, 0);
        var i: usize = ancestors_len;
        while (i > 0) {
            i -= 1;
            const distance = total_segments - @as(u32, @intCast(i));
            ancestors[i].min_reach = @min(ancestors[i].min_reach, distance);
        }
    }

    /// The child of `node` for the in-segment pattern `seg` (created, in
    /// precedence order, when new). Two patterns that differ only in their
    /// capture names cannot both live at one position — the second could
    /// never match — so that is a `ParamNameConflict`, as for `:a` vs `:b`.
    fn insertPattern(a: Allocator, scratch_gpa: Allocator, node: *Node, seg: []const u8) AddError!*Node {
        for (node.patterns.items) |e| {
            if (std.mem.eql(u8, e.text, seg)) return e.node;
            if (samePatternShape(e.text, seg)) return error.ParamNameConflict;
        }
        const text = try a.dupe(u8, seg);
        const regexes = try compileConstraints(a, scratch_gpa, text);
        const child = try a.create(Node);
        child.* = .{};
        const at = patternSlot(Node.PatEdge, node.patterns.items, seg);
        try node.patterns.insert(a, at, .{ .text = text, .regexes = regexes, .node = child });
        return child;
    }

    comptime {
        // `rebuildAllow`'s buffer below must fit every registered method's
        // token, comma-separated -- its `catch unreachable` would otherwise
        // be an actual runtime panic in `add()` the day `http.Method` grows
        // past what fits today (audit finding router-F9: the 10 named
        // methods use 69 of 80 bytes since QUERY joined in 2026-12; `.other`
        // is never listed).
        var worst: usize = 0;
        for (@typeInfo(http.Method).@"enum".field_values) |fv| {
            const m: http.Method = @fromBackingInt(@intCast(fv));
            if (m != .other) worst += m.token().len + 2; // ", " separator; one spare is fine
        }
        if (worst > Allow.max_len) @compileError(std.fmt.comptimePrint(
            "router: http.Method has grown to {d} members ({d} bytes worst-case " ++
                "Allow, ', '-joined) -- past Allow.max_len, widen it",
            .{ @typeInfo(http.Method).@"enum".field_names.len, worst },
        ));
    }

    /// Recompute the node's `Allow` value and its bitset twin (`allow`:
    /// registered methods in `http.Method` order, HEAD implied by GET;
    /// `allow_bits`: the same set of methods, raw -- `dispatch`'s
    /// `.backtrack` posture unions these across candidates at request
    /// time, audit finding router-F5, where a single precomputed string
    /// can't be merged).
    fn rebuildAllow(r: *Router, node: *Node) error{OutOfMemory}!void {
        node.allow_bits = methodBits(node);
        var buf: [Allow.max_len]u8 = undefined;
        node.allow = try r.arena.allocator().dupe(u8, writeAllow(&buf, node.allow_bits));
    }
};

/// A prefixed sub-router (see `Router.group`). Arena-owned; all methods
/// mirror the Router's.
pub const Group = struct {
    router: *Router,
    parent: ?*Group,
    /// Full accumulated prefix (parents included), arena-owned.
    prefix: []const u8,
    /// This group's own middleware (parents' are collected at add time).
    mws: std.ArrayList(Middleware),
    routes_added: bool,
    /// This group's own chain (router-level `use` ++ every ancestor's
    /// `use`, root→leaf, ++ this group's own `use`) — cached the first time
    /// a route anywhere under this group makes `routes_added` true (see
    /// `addRoute`), at which point `mws` here and on every ancestor is
    /// frozen for good. Used by `Router.fallbackChain` (F1/F2) so a
    /// fallback for a path under this group's prefix still runs its
    /// middleware, even when no route actually matched.
    own_chain: ?[]const Middleware = null,
    /// The prefix this group added to its parent's (`""` for an inline
    /// group) — what `mount` re-creates the group from.
    own_prefix: []const u8,
    /// Position in `Router.groups` (creation order).
    index: usize,
    /// Made by `with`: adds middleware, no prefix, never scopes a fallback.
    is_inline: bool = false,
    /// Overrides `Router.not_found` for a 404 whose path falls under this
    /// group's prefix (the deepest group with an override wins; chi's
    /// sub-router `NotFound`). Runs behind the group's chain, like the
    /// router's. Ignored on an inline group.
    not_found: ?Handler = null,
    /// Overrides `Router.method_not_allowed` the same way; `Allow` is set
    /// before it runs.
    method_not_allowed: ?Handler = null,

    /// Append group middleware; must precede routes added through this
    /// group (or its children).
    pub fn use(g: *Group, mw: Middleware) UseError!void {
        if (g.routes_added) return error.RoutesAlreadyRegistered;
        try g.mws.append(g.router.arena.allocator(), mw);
    }

    pub fn add(g: *Group, method: http.Method, pattern: []const u8, h: Handler) AddError!void {
        return Router.addRoute(g.router, g, method, pattern, h, null);
    }

    /// `add` with attached documentation metadata (see `Router.addDoc`).
    pub fn addDoc(g: *Group, method: http.Method, pattern: []const u8, h: Handler, doc: RouteDoc) AddError!void {
        return Router.addRoute(g.router, g, method, pattern, h, doc);
    }

    pub fn get(g: *Group, pattern: []const u8, h: Handler) AddError!void {
        return g.add(.get, pattern, h);
    }
    pub fn post(g: *Group, pattern: []const u8, h: Handler) AddError!void {
        return g.add(.post, pattern, h);
    }
    pub fn put(g: *Group, pattern: []const u8, h: Handler) AddError!void {
        return g.add(.put, pattern, h);
    }
    pub fn delete(g: *Group, pattern: []const u8, h: Handler) AddError!void {
        return g.add(.delete, pattern, h);
    }
    pub fn patch(g: *Group, pattern: []const u8, h: Handler) AddError!void {
        return g.add(.patch, pattern, h);
    }
    pub fn head(g: *Group, pattern: []const u8, h: Handler) AddError!void {
        return g.add(.head, pattern, h);
    }
    pub fn options(g: *Group, pattern: []const u8, h: Handler) AddError!void {
        return g.add(.options, pattern, h);
    }
    pub fn query(g: *Group, pattern: []const u8, h: Handler) AddError!void {
        return g.add(.query, pattern, h);
    }

    /// `Router.any` under this group.
    pub fn any(g: *Group, pattern: []const u8, h: Handler) AddError!void {
        return addAny(g.router, g, pattern, h);
    }

    /// A nested group: prefixes and middleware accumulate.
    pub fn group(g: *Group, prefix: []const u8) GroupError!*Group {
        return makeGroup(g.router, g, prefix);
    }

    /// `Router.with` under this group: this group's prefix and chain, plus
    /// `mws`.
    pub fn with(g: *Group, mws: []const Middleware) error{OutOfMemory}!*Group {
        return makeInline(g.router, g, mws);
    }

    /// `Router.mount` under this group: `sub`'s routes at
    /// `g.prefix ++ prefix ++ pattern`, behind this group's chain.
    pub fn mount(g: *Group, prefix: []const u8, sub: *const Router) MountError!void {
        return mountInto(g.router, g, prefix, sub);
    }
};

pub const MountError = AddError || error{
    /// As for `group`; `"/"` is also accepted (merge at the root).
    InvalidPrefix,
    /// A router mounted into itself.
    SelfMount,
};

/// How many segments of group prefix `prefix` cover `path`, or null when the
/// path is not under it (see `Router.groupFor`).
fn prefixCovers(prefix: []const u8, path: []const u8) ?usize {
    if (prefix.len == 0) return 0;
    var pre: ?[]const u8 = prefix[1..];
    var rest: ?[]const u8 = if (path.len != 0 and path[0] == '/') path[1..] else return null;
    var n: usize = 0;
    while (pre) |pc| {
        var ps = pc;
        pre = null;
        if (std.mem.findScalar(u8, pc, '/')) |i| {
            ps = pc[0..i];
            pre = pc[i + 1 ..];
        }
        const cur = rest orelse return null;
        var seg = cur;
        rest = null;
        if (std.mem.findScalar(u8, cur, '/')) |i| {
            seg = cur[0..i];
            rest = cur[i + 1 ..];
        }
        switch (classifySegment(ps) catch return null) {
            .static => if (!std.mem.eql(u8, ps, seg)) return null,
            .wildcard => return null, // refused by `makeGroup`
            .param, .pattern => if (seg.len == 0) return null,
        }
        n += 1;
    }
    return n;
}

/// One registration as `addRoute` received it — see `Router.defs`.
const RouteDef = struct {
    group: ?*Group,
    /// Relative to `group` (a suffix of the stored full pattern).
    pattern: []const u8,
    method: http.Method,
    handler: Handler,
    doc: ?*const RouteDoc,
};

fn makeGroup(r: *Router, parent: ?*Group, prefix: []const u8) GroupError!*Group {
    if (prefix.len < 2 or prefix[0] != '/' or prefix[prefix.len - 1] == '/')
        return error.InvalidPrefix;
    // A wildcard segment can never carry a route below it (chi refuses a
    // `*` that is not the last segment of a route pattern), so refuse it
    // here instead of at the first `add`.
    var segs = std.mem.splitScalar(u8, prefix[1..], '/');
    while (segs.next()) |seg| {
        if (seg.len != 0 and seg[0] == '*') return error.InvalidPrefix;
    }
    return newGroup(r, parent, prefix, false);
}

fn makeInline(r: *Router, parent: ?*Group, mws: []const Middleware) error{OutOfMemory}!*Group {
    const g = try newGroup(r, parent, "", true);
    try g.mws.appendSlice(r.arena.allocator(), mws);
    return g;
}

fn newGroup(r: *Router, parent: ?*Group, prefix: []const u8, is_inline: bool) error{OutOfMemory}!*Group {
    const a = r.arena.allocator();
    const g = try a.create(Group);
    const own = try a.dupe(u8, prefix);
    g.* = .{
        .router = r,
        .parent = parent,
        .prefix = try std.mem.concat(a, u8, &.{ if (parent) |p| p.prefix else "", own }),
        .mws = .empty,
        .routes_added = false,
        .own_chain = null,
        .own_prefix = own,
        .index = r.groups.items.len,
        .is_inline = is_inline,
    };
    try r.groups.append(a, g);
    return g;
}

fn addAny(r: *Router, g: ?*Group, pattern: []const u8, h: Handler) AddError!void {
    for (std.enums.values(http.Method)) |m| {
        if (m != .other) try Router.addRoute(r, g, m, pattern, h, null);
    }
}

fn mountInto(r: *Router, parent: ?*Group, prefix: []const u8, sub: *const Router) MountError!void {
    if (sub == r) return error.SelfMount;
    const root_mount = prefix.len == 1 and prefix[0] == '/';
    const mg = if (root_mount)
        try newGroup(r, parent, "", false)
    else
        try makeGroup(r, parent, prefix);
    const a = r.arena.allocator();
    try mg.mws.appendSlice(a, sub.mws.items);
    if (sub.not_found != defaultNotFound) mg.not_found = sub.not_found;
    if (sub.method_not_allowed != defaultMethodNotAllowed) mg.method_not_allowed = sub.method_not_allowed;

    // `sub.groups` is in creation order, so a parent is mapped before its
    // children.
    const mapped = try a.alloc(*Group, sub.groups.items.len);
    for (sub.groups.items, mapped) |sg, *slot| {
        const p = if (sg.parent) |sp| mapped[sp.index] else mg;
        const ng = try newGroup(r, p, sg.own_prefix, sg.is_inline);
        try ng.mws.appendSlice(a, sg.mws.items);
        ng.not_found = sg.not_found;
        ng.method_not_allowed = sg.method_not_allowed;
        slot.* = ng;
    }
    for (sub.defs.items) |d| {
        const g = if (d.group) |sg| mapped[sg.index] else mg;
        const doc: ?RouteDoc = if (d.doc) |p| p.* else null;
        try Router.addRoute(r, g, d.method, d.pattern, d.handler, doc);
    }
}

// ── host routing ────────────────────────────────────────────────────────────

pub const HostError = error{
    OutOfMemory,
    /// Empty, contains '/', ':' or whitespace, or a `*` anywhere but a
    /// leading `*.` label (`*.example.com`).
    InvalidHost,
    /// This host pattern is already mapped.
    DuplicateHost,
};

/// Dispatch on the request's host to one `Router` per site (chi's
/// `hostrouter`, gorilla/mux's `Host`). Matching is on the `Host` header
/// (HTTP/2: `:authority`, which `http.Server` presents as `Host`), ASCII
/// case-insensitive, with the port and one trailing dot removed — `Example.COM:8080`
/// and `example.com.` both reach `example.com`; an IPv6 literal keeps its
/// brackets (`[::1]`). Precedence: the exact host, then the `*.suffix`
/// pattern with the longest suffix (`*.example.com` matches any host with at
/// least one more label: `a.example.com`, `a.b.example.com`, not
/// `example.com` itself), then `default`, then `not_found`. Building is
/// single-owner; a built `HostRouter` is read-only — reentrant, like `Router`.
pub const HostRouter = struct {
    arena: std.heap.ArenaAllocator,
    entries: std.ArrayList(HostEntry),
    /// Serves a request no mapped host matches (including one with no `Host`).
    default: ?*Router = null,
    /// Answers when nothing matched and there is no `default`. Runs with no
    /// middleware — no router claimed the request.
    not_found: Handler = defaultNotFound,
    /// `Ctx.state` for `not_found` (each `Router` keeps its own `state`).
    state: ?*anyopaque = null,

    const HostEntry = struct {
        /// Lowercased; for a wildcard, the suffix with its leading dot
        /// (`".example.com"`).
        host: []const u8,
        wildcard: bool,
        router: *Router,
    };

    pub fn init(gpa: Allocator) HostRouter {
        return .{ .arena = std.heap.ArenaAllocator.init(gpa), .entries = .empty };
    }

    pub fn deinit(hr: *HostRouter) void {
        hr.arena.deinit();
        hr.* = undefined;
    }

    /// Route requests for `host` (`"api.example.com"` or `"*.example.com"`)
    /// to `router`, which must outlive the `HostRouter`.
    pub fn map(hr: *HostRouter, host: []const u8, router: *Router) HostError!void {
        const wildcard = std.mem.startsWith(u8, host, "*.");
        const name = if (wildcard) host[1..] else host;
        if (name.len == 0 or (wildcard and name.len == 1)) return error.InvalidHost;
        // An IPv6 literal keeps its brackets and may hold ':'; nothing else may.
        const literal = !wildcard and name.len > 2 and name[0] == '[' and name[name.len - 1] == ']';
        for (name, 0..) |c, i| switch (c) {
            '/', '*', ' ', '\t', '\r', '\n' => return error.InvalidHost,
            ':' => if (!literal) return error.InvalidHost,
            '[', ']' => if (!literal or (i != 0 and i != name.len - 1)) return error.InvalidHost,
            else => {},
        };
        const a = hr.arena.allocator();
        const lower = try std.ascii.allocLowerString(a, std.mem.trimEnd(u8, name, "."));
        if (lower.len == 0 or (wildcard and lower.len == 1)) return error.InvalidHost;
        for (hr.entries.items) |e| {
            if (e.wildcard == wildcard and std.mem.eql(u8, e.host, lower)) return error.DuplicateHost;
        }
        try hr.entries.append(a, .{ .host = lower, .wildcard = wildcard, .router = router });
    }

    /// The router `host` (a raw `Host` value) dispatches to, or null.
    pub fn routerFor(hr: *const HostRouter, raw_host: ?[]const u8) ?*Router {
        const host = normalizeHost(raw_host orelse return hr.default);
        var best: ?HostEntry = null;
        for (hr.entries.items) |e| {
            if (e.wildcard) {
                if (host.len <= e.host.len or !std.ascii.endsWithIgnoreCase(host, e.host)) continue;
                if (best) |b| if (!b.wildcard or b.host.len >= e.host.len) continue;
                best = e;
            } else if (std.ascii.eqlIgnoreCase(host, e.host)) {
                return e.router;
            }
        }
        if (best) |b| return b.router;
        return hr.default;
    }

    /// The `http.Server.Handler` adapter; the server's `context` MUST be the
    /// `HostRouter`.
    pub fn handler(_: *const HostRouter) http.Server.Handler {
        return hostAdapter;
    }

    pub fn dispatch(hr: *HostRouter, req: *http.Server.Request, rw: *http.Server.ResponseWriter) anyerror!void {
        if (hr.routerFor(req.header("Host"))) |r| return r.dispatch(req, rw);
        var empty: Params = .{};
        var ctx: Ctx = .{ .req = req, .res = rw, .params = &empty, .state = hr.state };
        return hr.not_found(&ctx);
    }
};

/// `Host` without its port and one trailing dot (case is left alone — the
/// comparisons fold it).
fn normalizeHost(raw: []const u8) []const u8 {
    var h = std.mem.trim(u8, raw, " \t");
    if (h.len != 0 and h[0] == '[') {
        // `[v6]` or `[v6]:port`; anything else after `]` stays, and matches no
        // mapping (`map` refuses it).
        const i = std.mem.findScalar(u8, h, ']') orelse return h;
        if (i + 1 == h.len or isPort(h[i + 1 ..])) return h[0 .. i + 1];
        return h;
    }
    if (std.mem.findScalarLast(u8, h, ':')) |i| {
        // Only a numeric port is cut; `a.example.com:xyz` stays whole and
        // matches nothing.
        if (!isPort(h[i..])) return h;
        h = h[0..i];
    }
    if (h.len > 1 and h[h.len - 1] == '.') h = h[0 .. h.len - 1];
    return h;
}

/// `:` followed by at least one decimal digit and nothing else.
fn isPort(s: []const u8) bool {
    if (s.len < 2 or s[0] != ':') return false;
    for (s[1..]) |c| if (!std.ascii.isDigit(c)) return false;
    return true;
}

fn hostAdapter(req: *http.Server.Request, rw: *http.Server.ResponseWriter) anyerror!void {
    const hr: *HostRouter = @ptrCast(@alignCast(req.context orelse
        @panic("router: HostRouter.handler() needs the server context set to the HostRouter")));
    return hr.dispatch(req, rw);
}

// ── the comptime table ─────────────────────────────────────────────────────

/// The methods a path serves, as a 405's `Allow` lists them (HEAD implied by
/// GET, `http.Method` order). What `Static.match` reports for a path whose
/// shape exists but whose method does not.
pub const Allow = struct {
    bits: AllowSet = .empty,

    /// Longest `write` output: every method token, comma-separated.
    pub const max_len = 80;

    pub fn has(a: Allow, m: http.Method) bool {
        if (a.bits.isSet(@backingInt(m))) return true;
        return m == .head and a.bits.isSet(@backingInt(http.Method.get));
    }

    /// The header value into `buf` -- the same bytes `Router`'s 405 sends.
    pub fn write(a: Allow, buf: *[max_len]u8) []const u8 {
        return writeAllow(buf, a.bits);
    }
};

/// One route of a comptime table. Its index in the slice handed to `Static`
/// is what a match returns: the caller keeps its own handler, doc and policy
/// per route in a parallel table of the same order.
pub const StaticRoute = struct {
    method: http.Method,
    /// Same grammar as `Router.add`.
    pattern: []const u8,
};

pub const StaticOptions = struct {
    /// See `MethodPrecedence`; same default as `Router`.
    method_precedence: MethodPrecedence = .backtrack,
};

/// What `Static.match` found.
pub const Match = union(enum) {
    /// The index of the matched route in the table. HEAD reaches a GET
    /// route when no HEAD route exists, as with `Router`.
    found: usize,
    /// The path shape exists, the method does not: answer 405 (or 204 to an
    /// OPTIONS) with this `Allow`.
    method_not_allowed: Allow,
    not_found,
};

/// A route table built at compile time: the same matcher (`matchIn`), the same
/// precedence, backtracking and pruning as `Router`, with no allocator, no
/// hash map, no `Ctx` and no middleware -- a function from `(method, path)` to
/// a route index and its params. Every pattern error `Router.add` would
/// return at startup is a compile error here instead.
///
/// `path` is matched byte-for-byte, as `Router` matches: it must be
/// origin-form (start with '/'), and the caller decides normalization first
/// (`http.Server` has already removed dot segments from `req.path`; see
/// `NormalizePath` and `rawPath`). No trailing-slash redirect is issued --
/// `trailingSlashVariant` says whether one would exist.
pub fn Static(comptime routes: []const StaticRoute, comptime options: StaticOptions) type {
    const table = comptime buildStatic(routes);
    return struct {
        pub const route_count = routes.len;
        const Tree = StaticTree(table);
        const tree: Tree = .{};

        /// Match `path` (origin-form) for `method`. `params` receives the
        /// captures of the matched route; they are slices of `path`.
        pub fn match(method: http.Method, path: []const u8, params: *Params) Match {
            params.len = 0;
            if (path.len == 0 or path[0] != '/') return .not_found;
            const rest = path[1..];
            var allow: AllowSet = .empty;
            switch (options.method_precedence) {
                .backtrack => {
                    if (matchAt(Tree, Tree.root, rest, false, params, 0, Scan.init(rest, false), method, &allow)) |n|
                        return .{ .found = tree.routeFor(n, method).? };
                    if (allow.count() != 0) return .{ .method_not_allowed = .{ .bits = allow } };
                    return .not_found;
                },
                .first_match => {
                    const n = matchAt(Tree, Tree.root, rest, false, params, 0, Scan.init(rest, false), null, &allow) orelse
                        return .not_found;
                    if (tree.routeFor(n, method)) |i| return .{ .found = i };
                    return .{ .method_not_allowed = .{ .bits = n.allow_bits } };
                },
            }
        }

        pub const SlashVariant = enum { add_slash, drop_slash };

        /// For a path that matched nothing: would the other trailing-slash
        /// form serve `method`? The probe `Router`'s `.redirect` posture runs
        /// before its 404, as a pure function -- the caller builds the
        /// `Location` and decides whether to redirect at all.
        pub fn trailingSlashVariant(method: http.Method, path: []const u8) ?SlashVariant {
            if (path.len == 0 or path[0] != '/') return null;
            var probe: Params = .{};
            var unused: AllowSet = .empty;
            if (path.len > 1 and path[path.len - 1] == '/') {
                const alt = path[1 .. path.len - 1];
                const n = matchAt(Tree, Tree.root, alt, false, &probe, 0, Scan.init(alt, false), null, &unused) orelse return null;
                return if (tree.serves(n, method)) .drop_slash else null;
            }
            const rest = path[1..];
            const n = matchAt(Tree, Tree.root, rest, true, &probe, 0, Scan.init(rest, true), null, &unused) orelse return null;
            return if (tree.serves(n, method)) .add_slash else null;
        }
    };
}

/// A comptime table node. Children are indices into the same table.
const StaticNode = struct {
    statics: []const StaticEdge = &.{},
    patterns: []const StaticPatEdge = &.{},
    param: ?StaticEdge = null,
    wildcard: ?StaticEdge = null,
    /// Route index per method.
    routes: [method_count]?u32 = @splat(null),
    allow_bits: AllowSet = .empty,
    min_reach: u32 = std.math.maxInt(u32),
};

/// A static child (`seg` = its segment) or a named capture (`seg` = the name).
const StaticEdge = struct { seg: []const u8, child: u32 };
/// An in-segment pattern child (`text` = the pattern segment).
const StaticPatEdge = struct { text: []const u8, regexes: []const ?regex.Regex, child: u32 };

/// The comptime table as `matchStep` sees it: a `Ref` points at a node of
/// the table, and every node `matchStep` walks is comptime-known -- each node
/// is its own `matchAt` instance, so the static children become literal
/// compares and the absent edges vanish (`is_comptime`). A pointer, not an
/// index: `?*const` comes back in a register, a `?u32` through memory (two
/// narrow stores read back as one wide load, a store-forwarding stall after
/// every level). `routeFor`/`serves` also take a run-time `Ref`: what a match
/// returned.
fn StaticTree(comptime nodes: []const StaticNode) type {
    return struct {
        const T = @This();
        pub const Ref = *const StaticNode;
        pub const Edge = struct { name: []const u8, ref: Ref };
        pub const is_comptime = true;
        pub const root: Ref = &nodes[0];

        inline fn at(_: T, comptime i: u32) Ref {
            return &nodes[i];
        }
        inline fn statics(_: T, comptime n: Ref) []const StaticEdge {
            return n.statics;
        }
        inline fn patterns(_: T, comptime n: Ref) []const StaticPatEdge {
            return n.patterns;
        }
        inline fn patChild(_: T, comptime e: StaticPatEdge) Ref {
            return &nodes[e.child];
        }
        inline fn param(_: T, comptime n: Ref) ?Edge {
            const e = n.param orelse return null;
            return .{ .name = e.seg, .ref = &nodes[e.child] };
        }
        inline fn wildcard(_: T, comptime n: Ref) ?Edge {
            const e = n.wildcard orelse return null;
            return .{ .name = e.seg, .ref = &nodes[e.child] };
        }
        inline fn routeFor(_: T, n: Ref, m: http.Method) ?usize {
            // By pointer: a copy of the array is a 184-byte stack copy per call.
            const rs = &n.routes;
            if (rs[@backingInt(m)]) |i| return i;
            if (m == .head) if (rs[@backingInt(http.Method.get)]) |i| return i;
            return null;
        }
        inline fn serves(t: T, n: Ref, m: http.Method) bool {
            return t.routeFor(n, m) != null;
        }
        inline fn allowBits(_: T, comptime n: Ref) AllowSet {
            return n.allow_bits;
        }
        inline fn minReach(_: T, comptime n: Ref) u32 {
            return n.min_reach;
        }
        inline fn paramChild(_: T, comptime n: Ref) Ref {
            return &nodes[n.param.?.child];
        }
        inline fn wildcardChild(_: T, comptime n: Ref) Ref {
            return &nodes[n.wildcard.?.child];
        }
        inline fn descend(_: T, comptime child: Ref, rest: ?[]const u8, extra: bool, params: *Params, depth: u32, scan: Scan, method: ?http.Method, allow: *AllowSet) ?Ref {
            return matchAt(T, child, rest, extra, params, depth, scan, method, allow);
        }
    };
}

/// One comptime node's matcher (see `StaticTree`).
fn matchAt(comptime T: type, comptime n: T.Ref, rest: ?[]const u8, extra: bool, params: *Params, depth: u32, scan: Scan, method: ?http.Method, allow: *AllowSet) ?T.Ref {
    return matchStep(T{}, n, rest, extra, params, depth, scan, method, allow);
}

/// `seg == lit` for a comptime literal: a length check, then byte compares
/// LLVM merges into word loads (no `mem.eql` call per sibling).
inline fn eqlLit(seg: []const u8, comptime lit: []const u8) bool {
    if (seg.len != lit.len) return false;
    inline for (lit, 0..) |c, i| {
        if (seg[i] != c) return false;
    }
    return true;
}

/// Build the table, refusing at compile time what `Router.add` refuses at
/// startup. Mirrors `Router.insert` step for step; the differential test
/// holds the two to the same answers.
fn buildStatic(comptime routes: []const StaticRoute) []const StaticNode {
    comptime {
        var segments: usize = 1;
        for (routes) |rt| segments += std.mem.count(u8, rt.pattern, "/") + 1;
        @setEvalBranchQuota(10_000 + 2_000 * segments);
        var nodes: [segments]StaticNode = @splat(.{});
        var len: usize = 1;
        for (routes, 0..) |rt, ri| {
            validatePattern(rt.pattern) catch |err| @compileError(std.fmt.comptimePrint(
                "router.Static: route {d} ({s} {s}): {s} -- see router.AddError.{s}",
                .{ ri, @tagName(rt.method), rt.pattern, @errorName(err), @errorName(err) },
            ));
            var node: u32 = 0;
            var ancestors: [max_path_segments]u32 = undefined;
            var ancestors_len: usize = 0;
            var total_segments: u32 = 0;
            var rest: ?[]const u8 = rt.pattern[1..];
            while (rest) |cur| {
                ancestors[ancestors_len] = node;
                ancestors_len += 1;
                total_segments += 1;
                var seg = cur;
                var next: ?[]const u8 = null;
                if (std.mem.findScalar(u8, cur, '/')) |i| {
                    seg = cur[0..i];
                    next = cur[i + 1 ..];
                }
                const kind = classifySegment(seg) catch unreachable; // validated above
                switch (kind) {
                    .pattern => {
                        var found: ?u32 = null;
                        for (nodes[node].patterns) |e| {
                            if (std.mem.eql(u8, e.text, seg)) found = e.child;
                            if (found == null and samePatternShape(e.text, seg)) @compileError(std.fmt.comptimePrint(
                                "router.Static: route {d} ({s}): pattern '{s}' conflicts with '{s}' at the same position -- see router.AddError.ParamNameConflict",
                                .{ ri, rt.pattern, seg, e.text },
                            ));
                        }
                        node = found orelse blk: {
                            const child: u32 = len;
                            len += 1;
                            const ps = nodes[node].patterns;
                            const at = patternSlot(StaticPatEdge, ps, seg);
                            nodes[node].patterns = ps[0..at] ++ &[_]StaticPatEdge{.{ .text = seg, .regexes = comptimeConstraints(seg), .child = child }} ++ ps[at..];
                            break :blk child;
                        };
                    },
                    .static => {
                        var found: ?u32 = null;
                        for (nodes[node].statics) |e| {
                            if (std.mem.eql(u8, e.seg, seg)) found = e.child;
                        }
                        node = found orelse blk: {
                            const child: u32 = len;
                            len += 1;
                            nodes[node].statics = nodes[node].statics ++ &[_]StaticEdge{.{ .seg = seg, .child = child }};
                            break :blk child;
                        };
                    },
                    .param, .wildcard => |name| {
                        const slot = if (kind == .param) &nodes[node].param else &nodes[node].wildcard;
                        if (slot.*) |e| {
                            if (!std.mem.eql(u8, e.seg, name)) @compileError(std.fmt.comptimePrint(
                                "router.Static: route {d} ({s}): capture '{s}' conflicts with '{s}' at the same position -- see router.AddError.ParamNameConflict",
                                .{ ri, rt.pattern, name, e.seg },
                            ));
                            node = e.child;
                        } else {
                            const child: u32 = len;
                            len += 1;
                            slot.* = .{ .seg = name, .child = child };
                            node = child;
                        }
                    },
                }
                rest = if (kind == .wildcard) null else next;
            }
            const m = @backingInt(rt.method);
            if (nodes[node].routes[m]) |prev| @compileError(std.fmt.comptimePrint(
                "router.Static: route {d} ({s} {s}) duplicates route {d} -- see router.AddError.DuplicateRoute",
                .{ ri, @tagName(rt.method), rt.pattern, prev },
            ));
            nodes[node].routes[m] = ri;
            nodes[node].allow_bits.set(m);
            nodes[node].min_reach = 0;
            var i: usize = ancestors_len;
            while (i > 0) {
                i -= 1;
                const distance = total_segments - @as(u32, @intCast(i));
                nodes[ancestors[i]].min_reach = @min(nodes[ancestors[i]].min_reach, distance);
            }
        }
        const final: [len]StaticNode = nodes[0..len].*;
        return &final;
    }
}

/// The per-pattern rules of `AddError` -- everything that can be decided from
/// one pattern alone, without the rest of the table. Shared by `Router.add`
/// and `Static`, so the grammar is stated once.
pub fn validatePattern(pattern: []const u8) AddError!void {
    if (pattern.len == 0 or pattern[0] != '/') return error.InvalidPattern;
    // Nothing deeper than `max_path_segments` can ever match (and `Static`
    // sizes its tables by it).
    if (std.mem.count(u8, pattern, "/") > max_path_segments) return error.InvalidPattern;
    var names: [max_params][]const u8 = undefined;
    var n: usize = 0;
    var rest: ?[]const u8 = pattern[1..];
    while (rest) |cur| {
        var seg = cur;
        var next: ?[]const u8 = null;
        if (std.mem.findScalar(u8, cur, '/')) |i| {
            seg = cur[0..i];
            next = cur[i + 1 ..];
        }
        const kind = try classifySegment(seg);
        switch (kind) {
            .static => {
                // F11: an empty segment only as the final one (a trailing slash).
                if (seg.len == 0 and next != null) return error.InvalidPattern;
            },
            .wildcard => if (next != null) return error.InvalidPattern,
            .param => {},
            .pattern => {},
        }
        var caps: CaptureIter = .{ .text = if (kind == .pattern) seg else "" };
        var single: ?[]const u8 = switch (kind) {
            .param, .wildcard => |name| name,
            else => null,
        };
        while (true) {
            const name = if (single) |x| blk: {
                single = null;
                break :blk x;
            } else if (caps.next()) |c| c.name else break;
            for (names[0..n]) |x| if (std.mem.eql(u8, x, name)) return error.DuplicateParamName;
            if (n == max_params) return error.TooManyParams;
            names[n] = name;
            n += 1;
        }
        rest = next;
    }
}

// ── pattern segments ────────────────────────────────────────────────────────

/// The capture names of a registered pattern, left to right — `:id`, `{id}`,
/// each `{name}` inside a segment, `*rest`, and a bare `*` as `"*"`. For
/// what `routes()` returns (a pattern `add` accepted); an invalid pattern
/// yields an unspecified subset.
pub const PatternCaptures = struct {
    rest: ?[]const u8,
    inner: CaptureIter = .{ .text = "" },

    pub fn init(pattern: []const u8) PatternCaptures {
        return .{ .rest = if (pattern.len != 0) pattern[1..] else null };
    }

    pub fn next(pc: *PatternCaptures) ?[]const u8 {
        while (true) {
            if (pc.inner.next()) |c| return c.name;
            const cur = pc.rest orelse return null;
            var seg = cur;
            pc.rest = null;
            if (std.mem.findScalar(u8, cur, '/')) |i| {
                seg = cur[0..i];
                pc.rest = cur[i + 1 ..];
            }
            switch (classifySegment(seg) catch continue) {
                .param, .wildcard => |name| return name,
                .pattern => pc.inner = .{ .text = seg },
                .static => {},
            }
        }
    }
};

/// What one `/`-separated pattern segment is.
const SegKind = union(enum) {
    /// Literal bytes (possibly empty: a trailing slash).
    static,
    /// `:name` or `{name}` — one whole, non-empty segment.
    param: []const u8,
    /// `*name`, or a bare `*` (captured as `"*"`, chi's spelling) — the
    /// remainder of the path; last segment only.
    wildcard: []const u8,
    /// Literal text around `{name}` captures inside one segment
    /// (`{name}.{ext}`, `v{major}`, `{id}.json`). See `matchSegPattern`.
    pattern,
};

/// Classify `seg` and check its grammar: a capture name is non-empty and
/// holds none of `/:*{}`; a constraint after `:` is non-empty (its regexp
/// syntax is checked when it is compiled — `Router.add`, `Static`); two
/// captures need literal text between them (`{a}{b}` has no defined split);
/// literal text holds no `:`, `*`, `{` or `}`.
fn classifySegment(seg: []const u8) AddError!SegKind {
    if (seg.len != 0 and (seg[0] == '*' or seg[0] == ':')) {
        const name = seg[1..];
        if (seg[0] == '*' and name.len == 0) return .{ .wildcard = "*" };
        if (!validCaptureName(name)) return error.InvalidPattern;
        return if (seg[0] == '*') .{ .wildcard = name } else .{ .param = name };
    }
    if (std.mem.findAny(u8, seg, "{}") == null) {
        if (std.mem.findAny(u8, seg, ":*") != null) return error.InvalidPattern;
        return .static;
    }
    var i: usize = 0;
    var prev_capture = false;
    var captures: usize = 0;
    var constrained = false;
    while (i < seg.len) {
        switch (seg[i]) {
            '{' => {
                if (prev_capture) return error.InvalidPattern;
                const close = closeBrace(seg, i) orelse return error.InvalidPattern;
                const c = splitCapture(seg[i + 1 .. close]);
                if (!validCaptureName(c.name)) return error.InvalidPattern;
                if (c.constraint) |re| {
                    if (re.len == 0) return error.InvalidPattern;
                    constrained = true;
                }
                captures += 1;
                prev_capture = true;
                i = close + 1;
            },
            '}', ':', '*' => return error.InvalidPattern,
            else => {
                prev_capture = false;
                i += 1;
            },
        }
    }
    // `{name}` alone is `:name`; `{name:re}` alone stays a pattern (it has a
    // constraint to check).
    if (captures == 1 and !constrained and seg[0] == '{' and seg[seg.len - 1] == '}')
        return .{ .param = seg[1 .. seg.len - 1] };
    return .pattern;
}

/// The `}` closing the `{` at `open`: braces nest (a constraint may hold
/// `{2}` or `{1,3}`), a backslash escapes the next byte (`\}`).
fn closeBrace(text: []const u8, open: usize) ?usize {
    var depth: usize = 0;
    var i = open;
    while (i < text.len) : (i += 1) {
        switch (text[i]) {
            '\\' => i += 1,
            '{' => depth += 1,
            '}' => {
                depth -= 1;
                if (depth == 0) return i;
            },
            else => {},
        }
    }
    return null;
}

/// `name` or `name:regexp` (the text between a capture's braces).
fn splitCapture(inner: []const u8) struct { name: []const u8, constraint: ?[]const u8 } {
    if (std.mem.findScalar(u8, inner, ':')) |c| return .{ .name = inner[0..c], .constraint = inner[c + 1 ..] };
    return .{ .name = inner, .constraint = null };
}

fn validCaptureName(name: []const u8) bool {
    return name.len != 0 and std.mem.findAny(u8, name, "/:*{}") == null;
}

/// The captures of a validated pattern segment, left to right.
const CaptureIter = struct {
    text: []const u8,
    i: usize = 0,

    const Capture = struct {
        name: []const u8,
        /// The regexp after `:`, or null.
        constraint: ?[]const u8,
        /// Index of the `{` in `text`.
        start: usize,
        /// Index just past the `}`.
        end: usize,
    };

    fn next(it: *CaptureIter) ?Capture {
        // Literal text holds no braces, so the next `{` opens a capture.
        const open = std.mem.findScalarPos(u8, it.text, it.i, '{') orelse return null;
        const close = closeBrace(it.text, open).?;
        it.i = close + 1;
        const c = splitCapture(it.text[open + 1 .. close]);
        return .{ .name = c.name, .constraint = c.constraint, .start = open, .end = close + 1 };
    }
};

/// Match one path segment against a validated pattern segment, pushing its
/// captures. Deterministic, one pass, no backtracking inside the segment:
/// a capture that is followed by more of the pattern ends at the FIRST
/// occurrence of the literal after it (at least one byte in: no capture is
/// ever empty), and the last capture takes everything up to the literal
/// suffix, which must end the segment. So `{name}.{ext}` splits `a.b.c` into
/// `a` + `b.c`, and `{id}.json` reads `a.b.json` as `a.b`. A constrained
/// capture's value must then match its regexp whole (`regexes[i]`, one per
/// capture) — the split is not retried. On false the caller restores
/// `params.len`.
fn matchSegPattern(text: []const u8, regexes: []const ?regex.Regex, seg: []const u8, params: *Params) bool {
    var it: CaptureIter = .{ .text = text };
    var ti: usize = 0; // into text
    var si: usize = 0; // into seg
    var ci: usize = 0; // capture index
    while (it.next()) |c| : (ci += 1) {
        const lead = text[ti..c.start];
        if (!std.mem.startsWith(u8, seg[si..], lead)) return false;
        si += lead.len;
        // The literal that follows this capture, up to the next one or the end.
        var peek = it;
        const lit_end = if (peek.next()) |nc| nc.start else text.len;
        const lit = text[c.end..lit_end];
        const value_end = if (lit.len == 0)
            seg.len // last capture, nothing after it
        else if (lit_end == text.len) blk: {
            // Last capture: the literal is the segment's suffix.
            if (!std.mem.endsWith(u8, seg, lit) or seg.len - lit.len < si) return false;
            break :blk seg.len - lit.len;
        } else std.mem.findPos(u8, seg, @min(si + 1, seg.len), lit) orelse return false;
        if (value_end <= si) return false; // never empty
        if (regexes[ci]) |*re| if (!constraintHolds(re, seg[si..value_end])) return false;
        params.push(c.name, seg[si..value_end]);
        si = value_end;
        ti = c.end;
    }
    return std.mem.eql(u8, seg[si..], text[ti..]);
}

/// `noinline`: the regex VM's stack scratch (~6 KiB) must stay out of the
/// recursive `matchIn` frame, which an inlined call would grow at every level.
noinline fn constraintHolds(re: *const regex.Regex, value: []const u8) bool {
    return re.fullMatch(value);
}

/// Same literals, capture count and constraints, names aside — two such
/// patterns accept exactly the same segments.
fn samePatternShape(a: []const u8, b: []const u8) bool {
    var ia: CaptureIter = .{ .text = a };
    var ib: CaptureIter = .{ .text = b };
    var pa: usize = 0;
    var pb: usize = 0;
    while (true) {
        const ca = ia.next();
        const cb = ib.next();
        if ((ca == null) != (cb == null)) return false;
        const ea = if (ca) |c| c.start else a.len;
        const eb = if (cb) |c| c.start else b.len;
        if (!std.mem.eql(u8, a[pa..ea], b[pb..eb])) return false;
        if (ca == null) return true;
        const ka = ca.?.constraint orelse "";
        const kb = cb.?.constraint orelse "";
        if ((ca.?.constraint == null) != (cb.?.constraint == null) or !std.mem.eql(u8, ka, kb)) return false;
        pa = ca.?.end;
        pb = cb.?.end;
    }
}

/// Where a new pattern goes among its siblings: they are tried in order, the
/// longer literal prefix first (`v{n}.json` before `{a}.json`), then the
/// more literal bytes in all, then the more constrained captures
/// (`{id:[0-9]+}` before `{id}`), then registration order. The order decides
/// only between patterns that accept the same segment.
fn patternSlot(comptime E: type, edges: []const E, text: []const u8) usize {
    const key = patternRank(text);
    for (edges, 0..) |e, i| {
        if (std.mem.order(usize, &key, &patternRank(e.text)) == .gt) return i;
    }
    return edges.len;
}

fn patternRank(text: []const u8) [3]usize {
    const lead = std.mem.findScalar(u8, text, '{') orelse text.len;
    var literal: usize = text.len;
    var constrained: usize = 0;
    var it: CaptureIter = .{ .text = text };
    while (it.next()) |c| {
        literal -= c.end - c.start;
        if (c.constraint != null) constrained += 1;
    }
    return .{ lead, literal, constrained };
}

/// Compile the constraints of pattern segment `text`, one slot per capture,
/// into `a` (the router's arena); the compile scratch comes from `scratch_gpa`.
fn compileConstraints(a: Allocator, scratch_gpa: Allocator, text: []const u8) AddError![]const ?regex.Regex {
    var n: usize = 0;
    var it: CaptureIter = .{ .text = text };
    while (it.next()) |_| n += 1;
    const out = try a.alloc(?regex.Regex, n);
    var builder: ?*regex.Builder = null;
    defer if (builder) |b| scratch_gpa.destroy(b);
    it = .{ .text = text };
    for (out) |*slot| {
        const c = it.next().?;
        const re = c.constraint orelse {
            slot.* = null;
            continue;
        };
        if (builder == null) builder = try scratch_gpa.create(regex.Builder);
        slot.* = regex.Regex.compileUsing(a, builder.?, re) catch |e| switch (e) {
            error.OutOfMemory => return error.OutOfMemory,
            else => return error.InvalidConstraint,
        };
    }
    return out;
}

/// `compileConstraints` at compile time (a bad regexp is a compile error).
fn comptimeConstraints(comptime text: []const u8) []const ?regex.Regex {
    comptime {
        var n: usize = 0;
        var it: CaptureIter = .{ .text = text };
        while (it.next()) |_| n += 1;
        var out: [n]?regex.Regex = undefined;
        it = .{ .text = text };
        for (&out) |*slot| {
            const c = it.next().?;
            slot.* = if (c.constraint) |re| regex.comptimeCompile(re) else null;
        }
        const final = out;
        return &final;
    }
}

/// The target's path portion -- up to '?', or the whole target when there is
/// none -- i.e. `req.path` as it stood *before* `http.Server`'s dot-segment
/// rewrite ran. `req.target` is preserved raw by `http.Server` specifically
/// so a private copy could be normalized without losing this.
pub fn rawPath(target: []const u8) []const u8 {
    if (std.mem.findScalar(u8, target, '?')) |i| return target[0..i];
    return target;
}

/// The raw path `dispatch` routes on: `rawPath(req.target)` for an
/// origin-form target. Any other form (absolute-form `http://h/x`, RFC 9112
/// §3.2.2) has no raw path to recover, so the server's own `req.path` is
/// used -- `rawPath` of it routed `ttp://h/x` (no-panic sweep 2026-10-28, R-1).
fn originPath(req: *const http.Server.Request) []const u8 {
    if (req.target.len != 0 and req.target[0] == '/') return rawPath(req.target);
    return req.path;
}

fn serverAdapter(req: *http.Server.Request, rw: *http.Server.ResponseWriter) anyerror!void {
    const r: *Router = @ptrCast(@alignCast(req.context orelse
        @panic("router: Router.handler() needs the server context set to the Router")));
    return r.dispatch(req, rw);
}

fn defaultNotFound(ctx: *Ctx) anyerror!void {
    ctx.res.setStatus(404);
    try ctx.res.setHeader("Content-Type", "text/plain");
    try ctx.res.writeAll("Not Found\n");
}

fn defaultMethodNotAllowed(ctx: *Ctx) anyerror!void {
    // dispatch already set the Allow header.
    ctx.res.setStatus(405);
    try ctx.res.setHeader("Content-Type", "text/plain");
    try ctx.res.writeAll("Method Not Allowed\n");
}

fn defaultBadRequest(ctx: *Ctx) anyerror!void {
    ctx.res.setStatus(400);
    try ctx.res.setHeader("Content-Type", "text/plain");
    try ctx.res.writeAll("Bad Request\n");
}

fn defaultAutoOptions(ctx: *Ctx) anyerror!void {
    // dispatch already set the Allow header; 204 carries no body.
    ctx.res.setStatus(204);
}

/// A trailing-slash redirect's answer, computed by `tryRedirect` and handed
/// down through `Ctx._redirect` so `answerRedirect` can run as an ordinary
/// chain endpoint (see `tryRedirect` for why: F2).
const RedirectInfo = struct {
    location: []const u8,
    status: u16,
};

fn answerRedirect(ctx: *Ctx) anyerror!void {
    const info = ctx._redirect.?;
    ctx.res.setStatus(info.status);
    try ctx.res.setHeader("Location", info.location);
}

// ── the matcher ─────────────────────────────────────────────────────────────

/// One trie level = one path segment. A trailing slash is a normal (empty)
/// static segment, so `/x` and `/x/` are naturally distinct routes.
const Node = struct {
    static: std.StringArrayHashMapUnmanaged(*Node) = .empty,
    /// In-segment patterns (`{name}.{ext}`), in precedence order — see
    /// `patternSlot`.
    patterns: std.ArrayList(PatEdge) = .empty,
    param: ?Edge = null,
    wildcard: ?Edge = null,
    endpoints: [method_count]?Endpoint = @splat(null),
    /// Precomputed Allow header value (non-empty iff any endpoint).
    allow: []const u8 = "",
    /// `allow`'s bitset twin -- see `rebuildAllow`.
    allow_bits: AllowSet = .empty,
    /// Fewest ADDITIONAL segments a query needs, from this node, to reach any
    /// endpoint in this node's subtree (0 once the node holds an endpoint). Maintained
    /// incrementally by `insert` (a route can only ever shrink an ancestor's
    /// value, never grow it, so `@min` on every insert along the new route's
    /// path keeps it correct without a separate rebuild pass). `maxInt` for a
    /// node no successful `insert` has reached yet — never observed by
    /// `matchIn` in practice, since a node only exists because some
    /// `insert` walked through it, and that same call finalizes this field
    /// before returning (see `insert`'s bottom-up update).
    ///
    /// F4 (A1/router.md): `matchIn`'s backtracking search is
    /// O(#nodes reachable at the query's own length), which a route table
    /// with the same static segment name repeated at many depths plus a
    /// `:param` sibling at each one can blow up to O(k²) — measured 64,000
    /// node visits / 3.98 ms for k=250 routes, an adversarial table a
    /// prior session's memoization attempt could NOT fix (measured 20-25x
    /// SLOWER: the adversarial construction's param subtrees are disjoint,
    /// so no node is ever revisited — there is no redundant work to cache).
    /// This field lets `matchIn` reject a subtree in O(1) BEFORE
    /// descending into it whenever the query's remaining segment count
    /// cannot possibly reach ANY endpoint under it — sound (never rejects a
    /// subtree that could still match) because it is a strictly NECESSARY
    /// condition, not a guess.
    min_reach: u32 = std.math.maxInt(u32),

    const Edge = struct { name: []const u8, node: *Node };
    const PatEdge = struct { text: []const u8, regexes: []const ?regex.Regex, node: *Node };
};

const Endpoint = struct {
    handler: Handler,
    chain: []const Middleware,
    /// Full arena-owned route pattern (what `Ctx.matchedPattern` reports).
    pattern: []const u8,
};

fn endpointFor(node: *const Node, method: http.Method) ?Endpoint {
    if (node.endpoints[@backingInt(method)]) |ep| return ep;
    if (method == .head) return node.endpoints[@backingInt(http.Method.get)];
    return null;
}

/// Segment-wise recursive match with backtracking: try the static child,
/// then the param child (non-empty segments only), then the wildcard —
/// each only counts when the remainder also matches a node that has at
/// least one endpoint (so an endpoint-less static prefix falls back to a
/// param sibling), REGARDLESS of which HTTP method that endpoint is for
/// (`MethodPrecedence.first_match` semantics — `dispatch` checks the
/// method itself afterward). `rest` is the remaining path after the
/// leading '/'; null = all segments consumed. `extra` appends one virtual
/// "" segment (used to probe `path ++ "/"` without building the string).
/// Recursion depth = segment count, bounded by this module's own
/// `max_path_segments` (see `matchIn`) — not by whatever caps the
/// path upstream.
fn matchRec(node: *const Node, rest: ?[]const u8, extra: bool, params: *Params) ?*const Node {
    var unused_allow: AllowSet = .empty;
    return matchIn(node, rest, extra, params, 0, Scan.init(rest, extra), null, &unused_allow);
}

/// `matchRec`'s `MethodPrecedence.backtrack` twin (audit finding
/// router-F5): a candidate only counts as a match when it serves `method`
/// specifically; every candidate that matches the path SHAPE but not
/// `method` instead unions its node's `allow_bits` into `allow` and lets
/// the search keep going — static, then `:param`, then `*wildcard`, at
/// every level — so a route registered elsewhere in the tree can no
/// longer silently shadow an existing route for a method it doesn't even
/// serve. A null return with `allow.count() != 0` means "the path shape
/// exists, just not for this method" (405/auto-OPTIONS); empty means a
/// genuine 404.
fn matchRecMethod(node: *const Node, rest: ?[]const u8, params: *Params, method: http.Method, allow: *AllowSet) ?*const Node {
    return matchIn(node, rest, false, params, 0, Scan.init(rest, false), method, allow);
}

/// What `matchStep` knows about the slashes of the remainder it is handed —
/// computed ONCE per top-level match (`init`; not per recursion level, which
/// would turn an O(1)-per-level count into an O(depth) rescan and
/// reintroduce an O(depth²) cost of its own) and shifted by one segment per
/// level (`after`). `remaining` is the total segment count `rest`/`extra`
/// still represent (F4, see `Node.min_reach`); `bits` marks the '/' bytes
/// among the first `known` bytes of the remainder, so a segment's end is one
/// `@ctz` rather than a byte scan per level. Past the first 64 bytes of a
/// path the end falls back to `findScalar`.
const Scan = struct {
    remaining: u32,
    known: u32,
    bits: u64,

    fn init(rest: ?[]const u8, extra: bool) Scan {
        var s: Scan = .{ .remaining = if (extra) 1 else 0, .known = 0, .bits = 0 };
        const r = rest orelse return s;
        s.remaining += 1;
        const head = r[0..@min(r.len, 64)];
        // Whole chunks, then one chunk overlapping the end (a byte seen twice
        // sets the same bit), so no byte loop for anything 4 bytes or longer.
        if (head.len >= 16) {
            var i: usize = 0;
            while (i + 16 <= head.len) : (i += 16) s.bits |= slashMask(16, head, i);
            s.bits |= slashMask(16, head, head.len - 16);
        } else if (head.len >= 8) {
            s.bits = slashMask(8, head, 0) | slashMask(8, head, head.len - 8);
        } else if (head.len >= 4) {
            s.bits = slashMask(4, head, 0) | slashMask(4, head, head.len - 4);
        } else {
            for (head, 0..) |c, i| s.bits |= @as(u64, @intFromBool(c == '/')) << @intCast(i);
        }
        s.known = @intCast(head.len);
        s.remaining += @popCount(s.bits);
        for (r[head.len..]) |c| {
            if (c == '/') s.remaining += 1;
        }
        return s;
    }

    /// Bit i set for each '/' in `head[at..][0..w]`, shifted to bit `at + i`.
    inline fn slashMask(comptime w: usize, head: []const u8, at: usize) u64 {
        const V = @Vector(w, u8);
        const v: V = head[at..][0..w].*;
        const m: @Int(.unsigned, w) = @bitCast(v == @as(V, @splat('/')));
        return @as(u64, m) << @intCast(at);
    }

    /// The index of the first '/' in `r`, the remainder this scan describes.
    inline fn slash(s: Scan, r: []const u8) ?usize {
        if (s.bits != 0) return @ctz(s.bits);
        if (s.known >= r.len) return null;
        const j = std.mem.findScalar(u8, r[s.known..], '/') orelse return null;
        return s.known + j;
    }

    /// The scan of what follows a segment of `len` bytes and its '/' (or of
    /// nothing, when it was the last segment).
    inline fn after(s: Scan, len: usize) Scan {
        const step = len + 1;
        return .{
            .remaining = s.remaining - 1,
            .known = if (step >= s.known) 0 else s.known - @as(u32, @intCast(step)),
            .bits = if (step >= 64) 0 else s.bits >> @intCast(step),
        };
    }
};

/// The runtime trie as `matchStep` sees it: a `Ref` is a node pointer.
///
/// ⭐ `matchStep` is the ONE matching algorithm in this module. The runtime
/// `Router` and the comptime `Static` table differ only in how a node is
/// stored -- a heap `Node` with a hash map of static children here, a
/// comptime-known node per generated function there (`StaticTree`, which
/// unrolls the sibling loops) -- and each supplies these few accessors and
/// `descend`. Precedence, backtracking, the F4 `min_reach` pruning and the
/// F5 Allow union exist once, so the two cannot drift.
const RuntimeTree = struct {
    pub const Ref = *const Node;
    pub const Edge = struct { name: []const u8, ref: Ref };

    inline fn static(_: RuntimeTree, n: Ref, seg: []const u8) ?Ref {
        return n.static.get(seg);
    }
    inline fn patterns(_: RuntimeTree, n: Ref) []const Node.PatEdge {
        return n.patterns.items;
    }
    inline fn patChild(_: RuntimeTree, e: Node.PatEdge) Ref {
        return e.node;
    }
    inline fn param(_: RuntimeTree, n: Ref) ?Edge {
        const e = n.param orelse return null;
        return .{ .name = e.name, .ref = e.node };
    }
    inline fn wildcard(_: RuntimeTree, n: Ref) ?Edge {
        const e = n.wildcard orelse return null;
        return .{ .name = e.name, .ref = e.node };
    }
    inline fn serves(_: RuntimeTree, n: Ref, m: http.Method) bool {
        return endpointFor(n, m) != null;
    }
    inline fn allowBits(_: RuntimeTree, n: Ref) AllowSet {
        return n.allow_bits;
    }
    inline fn minReach(_: RuntimeTree, n: Ref) u32 {
        return n.min_reach;
    }
    inline fn paramChild(_: RuntimeTree, n: Ref) Ref {
        return n.param.?.node;
    }
    inline fn wildcardChild(_: RuntimeTree, n: Ref) Ref {
        return n.wildcard.?.node;
    }
    inline fn descend(_: RuntimeTree, child: Ref, rest: ?[]const u8, extra: bool, params: *Params, depth: u32, scan: Scan, method: ?http.Method, allow: *AllowSet) ?Ref {
        return matchIn(child, rest, extra, params, depth, scan, method, allow);
    }
};
const runtime_tree: RuntimeTree = .{};

/// One runtime node's matcher.
fn matchIn(node: *const Node, rest: ?[]const u8, extra: bool, params: *Params, depth: u32, scan: Scan, method: ?http.Method, allow: *AllowSet) ?*const Node {
    return matchStep(runtime_tree, node, rest, extra, params, depth, scan, method, allow);
}

/// The matcher, one level of it. `tree` supplies the node accessors (see
/// `RuntimeTree`, `StaticTree`) and `descend`, the recursion into a child;
/// `node` is where this level starts.
inline fn matchStep(
    tree: anytype,
    node: @TypeOf(tree).Ref,
    rest: ?[]const u8,
    extra: bool,
    params: *Params,
    depth: u32,
    scan: Scan,
    // null = `MethodPrecedence.first_match`: a candidate matches as soon as
    // it has ANY endpoint (`matchRec`'s historical contract, still used by
    // `tryRedirect`'s own path-shape probe, which checks the method itself
    // afterward either way). Non-null = `.backtrack` (audit finding
    // router-F5): a candidate matches only when it serves THIS method;
    // every candidate that matches the shape but not the method instead
    // unions its `allow_bits` into `allow` and the search keeps going.
    method: ?http.Method,
    allow: *AllowSet,
) ?@TypeOf(tree).Ref {
    // Router-owned recursion bound (see `max_path_segments`). A path this deep
    // cannot match a registered pattern, so refusing it costs nothing and the
    // frame count stops depending on the transport's path cap.
    if (depth > max_path_segments) return null;
    const r = rest orelse {
        // The virtual "" segment `extra` appends has not been consumed yet
        // here -- `Scan.init` already counted it, so `scan` is passed
        // through UNCHANGED; its count is decremented below, the same as any
        // other segment, once this call re-enters with `rest = ""`.
        // `depth` stays: the virtual segment is not a real one, so it must not
        // cost a level of the `max_path_segments` budget (a route of exactly
        // that depth would lose its trailing-slash redirect). Recursion is
        // still bounded: `extra` is false from here on.
        if (extra) return tree.descend(node, "", false, params, depth, scan, method, allow);
        const bits = tree.allowBits(node);
        if (method) |m| {
            if (tree.serves(node, m)) return node;
            if (bits.count() != 0) allow.setUnion(bits);
            return null;
        }
        return if (bits.count() != 0) node else null;
    };
    var seg = r;
    var next: ?[]const u8 = null;
    if (scan.slash(r)) |i| {
        seg = r[0..i];
        next = r[i + 1 ..];
    }
    // F4 (A1/router.md): `seg` is about to be consumed, so every subtree
    // reached from here has exactly `scan.remaining - 1` segments left to
    // work with -- computed once, shared by the static AND param checks below.
    const scan_after = scan.after(seg.len);
    const remaining_after_seg = scan_after.remaining;
    // The comptime tree unrolls the two sibling loops (each child is its own
    // `matchAt`); the bodies are the same.
    const unrolled = @hasDecl(@TypeOf(tree), "is_comptime");
    if (unrolled) {
        statics: inline for (tree.statics(node)) |e| {
            if (eqlLit(seg, e.seg)) {
                if (tree.minReach(tree.at(e.child)) <= remaining_after_seg) {
                    if (tree.descend(tree.at(e.child), next, extra, params, depth + 1, scan_after, method, allow)) |n| return n;
                }
                break :statics;
            }
        }
        inline for (tree.patterns(node)) |pe| {
            if (tryPattern(tree, pe, seg, next, extra, params, depth, scan_after, method, allow)) |n| return n;
        }
    } else {
        if (tree.static(node, seg)) |child| {
            if (tree.minReach(child) <= remaining_after_seg) {
                if (tree.descend(child, next, extra, params, depth + 1, scan_after, method, allow)) |n| return n;
            }
        }
        for (tree.patterns(node)) |pe| {
            if (tryPattern(tree, pe, seg, next, extra, params, depth, scan_after, method, allow)) |n| return n;
        }
    }
    // The child is re-read from the node, not from the capture: a capture is
    // never comptime-known, the node of the comptime tree is.
    if (seg.len != 0) if (tree.param(node)) |p| {
        const child = tree.paramChild(node);
        if (tree.minReach(child) <= remaining_after_seg) {
            const saved = params.len;
            params.push(p.name, seg);
            if (tree.descend(child, next, extra, params, depth + 1, scan_after, method, allow)) |n| return n;
            params.len = saved;
        }
    };
    if (tree.wildcard(node)) |wc| {
        const child = tree.wildcardChild(node);
        const bits = tree.allowBits(child);
        if (method) |m| {
            if (tree.serves(child, m)) {
                params.push(wc.name, r);
                return child;
            }
            if (bits.count() != 0) allow.setUnion(bits);
        } else if (bits.count() != 0) {
            params.push(wc.name, r);
            return child;
        }
    }
    return null;
}

/// `matchStep`'s in-segment pattern sibling: its captures stay only when
/// the remainder matches too.
inline fn tryPattern(tree: anytype, pe: anytype, seg: []const u8, next: ?[]const u8, extra: bool, params: *Params, depth: u32, scan_after: Scan, method: ?http.Method, allow: *AllowSet) ?@TypeOf(tree).Ref {
    const child = tree.patChild(pe);
    if (tree.minReach(child) > scan_after.remaining) return null;
    const saved = params.len;
    if (matchSegPattern(pe.text, pe.regexes, seg, params)) {
        if (tree.descend(child, next, extra, params, depth + 1, scan_after, method, allow)) |n| return n;
    }
    params.len = saved;
    return null;
}

// ── tests (offline — through http.Server.serveStream, no socket) ────────────

const testing = std.testing;
const Reader = std.Io.Reader;
const Writer = std.Io.Writer;

/// Drive the router through the socket-free server codec with canned wire
/// bytes; returns the full response byte stream.
fn runWire(r: *Router, bytes: []const u8, out_buf: []u8) []const u8 {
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

fn wire(comptime method: []const u8, comptime target: []const u8) []const u8 {
    return method ++ " " ++ target ++ " HTTP/1.1\r\nHost: t\r\nConnection: close\r\n\r\n";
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

// Test handlers.
fn hRoot(ctx: *Ctx) anyerror!void {
    try ctx.res.writeAll("root");
}
fn hHello(ctx: *Ctx) anyerror!void {
    try ctx.res.writeAll("hello");
}
fn hCreated(ctx: *Ctx) anyerror!void {
    ctx.res.setStatus(201);
    try ctx.res.writeAll("created");
}
fn hUser(ctx: *Ctx) anyerror!void {
    try ctx.res.writeAll("user=");
    try ctx.res.writeAll(ctx.params.get("id").?);
}
fn hBook(ctx: *Ctx) anyerror!void {
    try ctx.res.writeAll(ctx.params.get("id").?);
    try ctx.res.writeAll(",");
    try ctx.res.writeAll(ctx.params.get("bid").?);
    // Absent name → null (not a crash, not "").
    try testing.expectEqual(@as(?[]const u8, null), ctx.params.get("nope"));
}
fn hWildPath(ctx: *Ctx) anyerror!void {
    try ctx.res.writeAll("w=");
    try ctx.res.writeAll(ctx.params.get("path").?);
}
fn hS(ctx: *Ctx) anyerror!void {
    try ctx.res.writeAll("S");
}
fn hP(ctx: *Ctx) anyerror!void {
    try ctx.res.writeAll("P:");
    try ctx.res.writeAll(ctx.params.get("name").?);
}
fn hW(ctx: *Ctx) anyerror!void {
    try ctx.res.writeAll("W:");
    try ctx.res.writeAll(ctx.params.get("rest").?);
}
fn hQuery(ctx: *Ctx) anyerror!void {
    try ctx.res.writeAll("q=");
    try ctx.res.writeAll(ctx.req.query);
}
fn hExplicitHead(ctx: *Ctx) anyerror!void {
    try ctx.res.setHeader("X-Explicit-Head", "1");
}
fn hNfCustom(ctx: *Ctx) anyerror!void {
    ctx.res.setStatus(404);
    try ctx.res.writeAll("custom-nf");
}
fn hMnaCustom(ctx: *Ctx) anyerror!void {
    ctx.res.setStatus(405);
    try ctx.res.writeAll("custom-mna");
}
fn hRewritten(ctx: *Ctx) anyerror!void {
    try ctx.res.writeAll("rewritten");
}
fn hRawCatch(ctx: *Ctx) anyerror!void {
    try ctx.res.writeAll("raw:");
    try ctx.res.writeAll(ctx.params.get("rest").?);
}
fn hCaptureLen(ctx: *Ctx) anyerror!void {
    // F7: only the winning branch's capture should be live.
    try testing.expectEqual(@as(usize, 1), ctx.params.len);
    try ctx.res.writeAll(ctx.params.get("p").?);
}

// Middleware order recording — via Ctx.state, zero process globals.
const Trace = struct {
    buf: [64]u8 = undefined,
    len: usize = 0,

    fn mark(t: *Trace, c: u8) void {
        t.buf[t.len] = c;
        t.len += 1;
    }
    fn get(t: *const Trace) []const u8 {
        return t.buf[0..t.len];
    }
    fn of(ctx: *Ctx) *Trace {
        return @ptrCast(@alignCast(ctx.state.?));
    }
};

fn hTrace(ctx: *Ctx) anyerror!void {
    Trace.of(ctx).mark('H');
    try ctx.res.writeAll("ok");
}
fn mwA(_: ?*anyopaque, ctx: *Ctx, next: Next) anyerror!void {
    Trace.of(ctx).mark('A');
    try next.run(ctx);
    Trace.of(ctx).mark('a');
}
fn mwB(_: ?*anyopaque, ctx: *Ctx, next: Next) anyerror!void {
    Trace.of(ctx).mark('B');
    try next.run(ctx);
    Trace.of(ctx).mark('b');
}
fn mwG(_: ?*anyopaque, ctx: *Ctx, next: Next) anyerror!void {
    Trace.of(ctx).mark('G');
    try next.run(ctx);
    Trace.of(ctx).mark('g');
}
fn mwV(_: ?*anyopaque, ctx: *Ctx, next: Next) anyerror!void {
    Trace.of(ctx).mark('V');
    try next.run(ctx);
    Trace.of(ctx).mark('v');
}
fn mwDeny(_: ?*anyopaque, ctx: *Ctx, next: Next) anyerror!void {
    _ = next; // short-circuit: never reaches the handler
    Trace.of(ctx).mark('D');
    ctx.res.setStatus(403);
    try ctx.res.writeAll("denied");
}
fn mwCount(state: ?*anyopaque, ctx: *Ctx, next: Next) anyerror!void {
    const n: *u32 = @ptrCast(@alignCast(state.?));
    n.* += 1;
    try next.run(ctx);
}
fn mwStamp(_: ?*anyopaque, ctx: *Ctx, next: Next) anyerror!void {
    try ctx.res.setHeader("X-Router", "v1");
    try next.run(ctx);
}

test "static routes: golden dispatch by method and path" {
    var r = Router.init(testing.allocator);
    defer r.deinit();
    try r.get("/", hRoot);
    try r.get("/hello", hHello);
    try r.post("/hello", hCreated);

    var buf: [1024]u8 = undefined;
    try testing.expectEqualStrings("HTTP/1.1 200 OK\r\n" ++
        "Connection: close\r\n" ++
        "Content-Length: 5\r\n" ++
        "\r\n" ++
        "hello", runWire(&r, wire("GET", "/hello"), &buf));
    try testing.expectEqualStrings("root", bodyOf(runWire(&r, wire("GET", "/"), &buf)));
    const posted = runWire(&r, wire("POST", "/hello"), &buf);
    try expectStatus(posted, "201");
    try testing.expectEqualStrings("created", bodyOf(posted));
}

test "params: single and multiple, values into the path" {
    var r = Router.init(testing.allocator);
    defer r.deinit();
    try r.get("/users/:id", hUser);
    // Same position must reuse the same param name (":uid" here would be
    // error.ParamNameConflict — httprouter semantics).
    try r.get("/users/:id/books/:bid", hBook);

    var buf: [1024]u8 = undefined;
    try testing.expectEqualStrings("user=42", bodyOf(runWire(&r, wire("GET", "/users/42"), &buf)));
    try testing.expectEqualStrings("7,neuromancer", bodyOf(runWire(&r, wire("GET", "/users/7/books/neuromancer"), &buf)));
}

test "wildcard captures the remainder (possibly empty)" {
    var r = Router.init(testing.allocator);
    defer r.deinit();
    try r.get("/static/*path", hWildPath);

    var buf: [1024]u8 = undefined;
    try testing.expectEqualStrings("w=css/app.css", bodyOf(runWire(&r, wire("GET", "/static/css/app.css"), &buf)));
    try testing.expectEqualStrings("w=", bodyOf(runWire(&r, wire("GET", "/static/"), &buf)));
}

test "precedence: static > param > wildcard" {
    var r = Router.init(testing.allocator);
    defer r.deinit();
    try r.get("/files/readme", hS);
    try r.get("/files/:name", hP);
    try r.get("/files/*rest", hW);

    var buf: [1024]u8 = undefined;
    try testing.expectEqualStrings("S", bodyOf(runWire(&r, wire("GET", "/files/readme"), &buf)));
    try testing.expectEqualStrings("P:notes", bodyOf(runWire(&r, wire("GET", "/files/notes"), &buf)));
    // Two segments: param (one segment) can't take it → wildcard.
    try testing.expectEqualStrings("W:a/b", bodyOf(runWire(&r, wire("GET", "/files/a/b"), &buf)));
}

test "backtracking: endpoint-less static prefix falls back to param" {
    var r = Router.init(testing.allocator);
    defer r.deinit();
    try r.get("/users/:id", hUser);
    try r.get("/users/new/edit", hS); // creates endpoint-less "new" node

    var buf: [1024]u8 = undefined;
    try testing.expectEqualStrings("S", bodyOf(runWire(&r, wire("GET", "/users/new/edit"), &buf)));
    // "new" node exists but has no endpoint → :id serves it.
    try testing.expectEqualStrings("user=new", bodyOf(runWire(&r, wire("GET", "/users/new"), &buf)));
}

test "404: golden default and override" {
    var r = Router.init(testing.allocator);
    defer r.deinit();
    try r.get("/hello", hHello);

    var buf: [1024]u8 = undefined;
    try testing.expectEqualStrings("HTTP/1.1 404 Not Found\r\n" ++
        "Content-Type: text/plain\r\n" ++
        "Connection: close\r\n" ++
        "Content-Length: 10\r\n" ++
        "\r\n" ++
        "Not Found\n", runWire(&r, wire("GET", "/nope"), &buf));

    r.not_found = hNfCustom;
    const got = runWire(&r, wire("GET", "/nope"), &buf);
    try expectStatus(got, "404");
    try testing.expectEqualStrings("custom-nf", bodyOf(got));
}

test "405: Allow lists registered methods (HEAD implied by GET); override keeps Allow" {
    var r = Router.init(testing.allocator);
    defer r.deinit();
    try r.get("/thing", hHello);
    try r.post("/thing", hCreated);
    try r.delete("/thing", hHello);

    var buf: [1024]u8 = undefined;
    const got = runWire(&r, wire("PATCH", "/thing"), &buf);
    try testing.expectEqualStrings("HTTP/1.1 405 Method Not Allowed\r\n" ++
        "Allow: GET, HEAD, POST, DELETE\r\n" ++
        "Content-Type: text/plain\r\n" ++
        "Connection: close\r\n" ++
        "Content-Length: 19\r\n" ++
        "\r\n" ++
        "Method Not Allowed\n", got);

    r.method_not_allowed = hMnaCustom;
    const got2 = runWire(&r, wire("PUT", "/thing"), &buf);
    try expectStatus(got2, "405");
    try expectHeaderLine(got2, "Allow: GET, HEAD, POST, DELETE");
    try testing.expectEqualStrings("custom-mna", bodyOf(got2));
}

test "405 without GET: Allow has no implied HEAD" {
    var r = Router.init(testing.allocator);
    defer r.deinit();
    try r.post("/submit", hCreated);

    var buf: [1024]u8 = undefined;
    const got = runWire(&r, wire("GET", "/submit"), &buf);
    try expectStatus(got, "405");
    try expectHeaderLine(got, "Allow: POST");
}

test "auto_options off (default): OPTIONS on a routed path is a 405" {
    var r = Router.init(testing.allocator);
    defer r.deinit();
    try r.get("/thing", hHello);
    try r.post("/thing", hCreated);

    var buf: [1024]u8 = undefined;
    const got = runWire(&r, wire("OPTIONS", "/thing"), &buf);
    try expectStatus(got, "405");
    try expectHeaderLine(got, "Allow: GET, HEAD, POST");
}

test "auto_options on: OPTIONS → 204 with Allow; runs router middleware" {
    var count: u32 = 0;
    var r = Router.init(testing.allocator);
    defer r.deinit();
    r.auto_options = true;
    try r.use(.{ .state = &count, .run = mwCount });
    try r.get("/thing", hHello);
    try r.post("/thing", hCreated);
    try r.delete("/thing", hHello);

    var buf: [1024]u8 = undefined;
    const got = runWire(&r, wire("OPTIONS", "/thing"), &buf);
    try expectStatus(got, "204");
    try expectHeaderLine(got, "Allow: GET, HEAD, POST, DELETE");
    // Router-level middleware wraps the auto-OPTIONS response (like 404/405).
    try testing.expectEqual(@as(u32, 1), count);

    // A non-OPTIONS wrong method on the same path is still a 405.
    try expectStatus(runWire(&r, wire("PATCH", "/thing"), &buf), "405");
}

test "auto_options on: an explicit OPTIONS handler still wins" {
    var r = Router.init(testing.allocator);
    defer r.deinit();
    r.auto_options = true;
    try r.get("/thing", hHello);
    try r.options("/thing", hCreated); // explicit → 201 "created", not 204

    var buf: [1024]u8 = undefined;
    const got = runWire(&r, wire("OPTIONS", "/thing"), &buf);
    try expectStatus(got, "201");
    try testing.expectEqualStrings("created", bodyOf(got));
}

test "HEAD auto-routes to GET; explicit HEAD route wins" {
    var r = Router.init(testing.allocator);
    defer r.deinit();
    try r.get("/hello", hHello);
    try r.get("/both", hHello);
    try r.head("/both", hExplicitHead);

    var buf: [1024]u8 = undefined;
    // GET framing (Content-Length: 5) with no body bytes.
    try testing.expectEqualStrings("HTTP/1.1 200 OK\r\n" ++
        "Connection: close\r\n" ++
        "Content-Length: 5\r\n" ++
        "\r\n", runWire(&r, wire("HEAD", "/hello"), &buf));

    const got = runWire(&r, wire("HEAD", "/both"), &buf);
    try expectStatus(got, "200");
    try expectHeaderLine(got, "X-Explicit-Head: 1");
}

test "trailing slash: redirect policy (301 GET / 308 other, query preserved)" {
    var r = Router.init(testing.allocator);
    defer r.deinit();
    try r.get("/users/:id", hUser);
    try r.post("/users/:id", hCreated);
    try r.get("/static/*path", hWildPath);
    try r.get("/docs/", hHello); // registered WITH the slash

    var buf: [1024]u8 = undefined;
    // Extra slash → 301 to the slashless route.
    const got = runWire(&r, wire("GET", "/users/42/"), &buf);
    try expectStatus(got, "301");
    try expectHeaderLine(got, "Location: /users/42");
    // Query survives the redirect.
    const gotq = runWire(&r, wire("GET", "/users/42/?x=1&y=2"), &buf);
    try expectStatus(gotq, "301");
    try expectHeaderLine(gotq, "Location: /users/42?x=1&y=2");
    // Non-GET → 308.
    const gotp = runWire(&r, wire("POST", "/users/42/"), &buf);
    try expectStatus(gotp, "308");
    try expectHeaderLine(gotp, "Location: /users/42");
    // Missing slash → 301 toward the registered slash variant.
    const gotd = runWire(&r, wire("GET", "/docs"), &buf);
    try expectStatus(gotd, "301");
    try expectHeaderLine(gotd, "Location: /docs/");
    // Wildcard root: /static → /static/ (httprouter behavior).
    const gots = runWire(&r, wire("GET", "/static"), &buf);
    try expectStatus(gots, "301");
    try expectHeaderLine(gots, "Location: /static/");
    // No redirect when the method wouldn't be served there either.
    try expectStatus(runWire(&r, wire("DELETE", "/docs"), &buf), "404");
}

/// Dispatch through a frame that is then abandoned — see the test below.
/// `noinline` so `tryRedirect`'s `loc_buf` really lives in the frame the
/// clobber reuses.
noinline fn dispatchInDoomedFrame(
    r: *Router,
    req: *http.Server.Request,
    rw: *http.Server.ResponseWriter,
) anyerror!void {
    return r.dispatch(req, rw);
}

/// Reuse it, bigger than the 4 KiB `loc_buf` the `Location` used to point at.
noinline fn clobberDoomedFrame() void {
    var scratch: [8192]u8 = undefined;
    @memset(&scratch, '#');
    std.mem.doNotOptimizeAway(&scratch);
}

test "trailing slash: the redirect's Location outlives the frame it was built in" {
    var r = Router.init(testing.allocator);
    defer r.deinit();
    try r.get("/users/:id", hUser);

    // `tryRedirect` used to force an early `end()` because its `Location`
    // pointed into its own stack frame; `http`'s `setHeader` copies the bytes
    // now, so the head is left to the serving loop. That makes this router
    // depend on the copy — and `runWire` cannot see it, because the loop
    // offers no seam between the handler returning and `end()` in which to
    // reuse the dead frame. So the request and the writer are built by hand
    // here and the two are driven in the loop's own order, with the scribble
    // in between.
    var in: Reader = .fixed("GET /users/42/?x=1 HTTP/1.1\r\nHost: t\r\n\r\n");
    var head_buf: [512]u8 = undefined;
    const head = try http.h1.RequestHead.parse(try http.h1.readHead(&in, &head_buf));
    var body_scratch: [64]u8 = undefined;
    var body: http.Server.RequestBody = .init(&head, &in, &body_scratch);
    const q = std.mem.findScalar(u8, head.target, '?');
    var req: http.Server.Request = .{
        .method = .get,
        .target = head.target,
        .path = if (q) |i| head.target[0..i] else head.target,
        .query = if (q) |i| head.target[i + 1 ..] else "",
        .head = head,
        .body = &body,
        .context = &r,
    };

    var out_buf: [1024]u8 = undefined;
    var out: Writer = .fixed(&out_buf);
    var response_body_buf: [256]u8 = undefined;
    var chunk_buf: [64]u8 = undefined;
    var rw: http.Server.ResponseWriter = .init(&out, &response_body_buf, &chunk_buf, .{});

    try dispatchInDoomedFrame(&r, &req, &rw);
    clobberDoomedFrame();
    try rw.end();

    const got = out.buffered();
    try expectStatus(got, "301");
    try expectHeaderLine(got, "Location: /users/42?x=1");
    try testing.expect(std.mem.find(u8, got, "#") == null);
}

test "trailing slash: strict policy and distinct slash routes" {
    var r = Router.init(testing.allocator);
    defer r.deinit();
    r.trailing_slash = .strict;
    try r.get("/a", hS);
    try r.get("/b/", hHello);

    var buf: [1024]u8 = undefined;
    try testing.expectEqualStrings("S", bodyOf(runWire(&r, wire("GET", "/a"), &buf)));
    // No slash tolerance in either direction.
    try expectStatus(runWire(&r, wire("GET", "/a/"), &buf), "404");
    try expectStatus(runWire(&r, wire("GET", "/b"), &buf), "404");
}

test "trailing slash: /x and /x/ can be two real routes (no redirect between)" {
    var r = Router.init(testing.allocator);
    defer r.deinit();
    try r.get("/a", hS);
    try r.get("/a/", hRoot);

    var buf: [1024]u8 = undefined;
    try testing.expectEqualStrings("S", bodyOf(runWire(&r, wire("GET", "/a"), &buf)));
    try testing.expectEqualStrings("root", bodyOf(runWire(&r, wire("GET", "/a/"), &buf)));
}

test "params never match empty segments" {
    var r = Router.init(testing.allocator);
    defer r.deinit();
    try r.get("/users/:id", hUser);

    var buf: [1024]u8 = undefined;
    // "/users/" has an empty final segment; :id refuses it, no probe target
    // exists ("/users" is endpoint-less) → 404.
    try expectStatus(runWire(&r, wire("GET", "/users/"), &buf), "404");
    try expectStatus(runWire(&r, wire("GET", "/users//"), &buf), "404");
}

test "normalize_path: default dispatches the rewritten route; reject_non_canonical answers 400; off reaches the raw path" {
    // The blob-store scenario from the module doc: a raw target containing
    // `..` is silently rewritten by http.Server before this module ever
    // sees it. `/v1/blob/../other` RFC-3986-normalizes to `/v1/other` — a
    // DIFFERENT registered route, not an error.
    var buf: [1024]u8 = undefined;

    { // .remove_dot_segments (default): trust the rewrite, same as before
        // this option existed.
        var r = Router.init(testing.allocator);
        defer r.deinit();
        try r.get("/v1/other", hRewritten);
        try r.get("/v1/blob/*rest", hRawCatch);
        const got = runWire(&r, wire("GET", "/v1/blob/../other"), &buf);
        try expectStatus(got, "200");
        try testing.expectEqualStrings("rewritten", bodyOf(got));
    }
    { // .reject_non_canonical: not already canonical → 400, no route hit.
        var r = Router.init(testing.allocator);
        defer r.deinit();
        r.normalize_path = .reject_non_canonical;
        try r.get("/v1/other", hRewritten);
        try r.get("/v1/blob/*rest", hRawCatch);
        const got = runWire(&r, wire("GET", "/v1/blob/../other"), &buf);
        try expectStatus(got, "400");
        // A target that was already canonical still dispatches normally.
        const ok = runWire(&r, wire("GET", "/v1/other"), &buf);
        try expectStatus(ok, "200");
        try testing.expectEqualStrings("rewritten", bodyOf(ok));
    }
    { // .off: dispatch on — and hand the handler — the raw, un-rewritten
        // path; the wildcard capture is the literal, un-collapsed bytes.
        var r = Router.init(testing.allocator);
        defer r.deinit();
        r.normalize_path = .off;
        try r.get("/v1/other", hRewritten);
        try r.get("/v1/blob/*rest", hRawCatch);
        const got = runWire(&r, wire("GET", "/v1/blob/../other"), &buf);
        try expectStatus(got, "200");
        try testing.expectEqualStrings("raw:../other", bodyOf(got));
    }
}

test "documented: reject_non_canonical does not decode percent-encoding, so %2e%2e dispatches instead of 400" {
    // README's caveat, pinned: `.reject_non_canonical` byte-compares the raw
    // target against `removeDotSegments`'s literal-byte rewrite. Neither side
    // of that comparison percent-decodes, so a percent-encoded traversal is
    // already "canonical" and is dispatched — the literal bytes `%2e%2e` land
    // in the wildcard capture, unlike the literal `..` case above which 400s.
    var buf: [1024]u8 = undefined;
    var r = Router.init(testing.allocator);
    defer r.deinit();
    r.normalize_path = .reject_non_canonical;
    try r.get("/v1/blob/*rest", hRawCatch);
    const got = runWire(&r, wire("GET", "/v1/blob/%2e%2e/other"), &buf);
    try expectStatus(got, "200");
    try testing.expectEqualStrings("raw:%2e%2e/other", bodyOf(got));
}

test "documented: MethodPrecedence.first_match — a root OPTIONS wildcard does NOT catch OPTIONS on a path with other methods registered" {
    // .first_match reproduces this module's pre-F5 behavior exactly:
    // matchRec commits to the "/thing" node — it already has a GET
    // endpoint — before dispatch even looks at the request's method, so
    // the OPTIONS-only wildcard sibling below is never tried for this
    // path. See the `.backtrack` (default) twin below for the F5 fix.
    var r = Router.init(testing.allocator);
    defer r.deinit();
    r.method_precedence = .first_match;
    try r.get("/thing", hHello);
    try r.options("/*catchall", hCreated); // a "catch every OPTIONS" attempt

    var buf: [1024]u8 = undefined;
    const got = runWire(&r, wire("OPTIONS", "/thing"), &buf);
    try expectStatus(got, "405");
    try expectHeaderLine(got, "Allow: GET, HEAD");

    // A path with no other routes at all DOES fall through to the wildcard
    // — the catch-all itself works, it just never backtracks INTO a node
    // that already has an endpoint for some other method.
    const got2 = runWire(&r, wire("OPTIONS", "/nope/at/all"), &buf);
    try expectStatus(got2, "201");
    try testing.expectEqualStrings("created", bodyOf(got2));
}

test "MethodPrecedence.backtrack (default): the same table now DOES fall through to the wildcard (F5)" {
    // Same fixture as the .first_match test above. Under the new default,
    // a "/thing" node with a GET endpoint but no OPTIONS is no longer a
    // dead end for OPTIONS: the search backtracks past it to the
    // OPTIONS-only wildcard, which DOES serve this method.
    var r = Router.init(testing.allocator);
    defer r.deinit();
    try testing.expectEqual(MethodPrecedence.backtrack, r.method_precedence); // the default
    try r.get("/thing", hHello);
    try r.options("/*catchall", hCreated);

    var buf: [1024]u8 = undefined;
    const got = runWire(&r, wire("OPTIONS", "/thing"), &buf);
    try expectStatus(got, "201");
    try testing.expectEqualStrings("created", bodyOf(got));
}

test "F5: a static sibling for one method no longer shadows a working :param route for another" {
    // The audit's own repro: `GET /users/:id` works; registering an
    // unrelated `POST /users/new` elsewhere used to turn `GET /users/new`
    // into a 405, purely because `new` (static) matches before `:id`
    // (param) and the OLD matcher stopped at the first node with ANY
    // endpoint, regardless of method.
    var r = Router.init(testing.allocator);
    defer r.deinit();
    try r.get("/users/:id", hUser);
    try r.post("/users/new", hCreated);

    var buf: [1024]u8 = undefined;
    // Still works before AND after the unrelated POST route exists.
    try testing.expectEqualStrings("user=new", bodyOf(runWire(&r, wire("GET", "/users/new"), &buf)));
    try testing.expectEqualStrings("user=other", bodyOf(runWire(&r, wire("GET", "/users/other"), &buf)));
    // The static route's own method still works and still wins over :id.
    const posted = runWire(&r, wire("POST", "/users/new"), &buf);
    try expectStatus(posted, "201");
    try testing.expectEqualStrings("created", bodyOf(posted));
    // A method neither candidate serves is a genuine 405, Allow the union
    // of BOTH candidates the request's path shape could have reached
    // (RFC 9110 §15.5.6 — router-F5's other half): GET/HEAD from `:id`,
    // POST from the static sibling.
    const del = runWire(&r, wire("DELETE", "/users/new"), &buf);
    try expectStatus(del, "405");
    try expectHeaderLine(del, "Allow: GET, HEAD, POST");
    // .first_match keeps the OLD shadowing behavior verbatim.
    var legacy = Router.init(testing.allocator);
    defer legacy.deinit();
    legacy.method_precedence = .first_match;
    try legacy.get("/users/:id", hUser);
    try legacy.post("/users/new", hCreated);
    const shadowed = runWire(&legacy, wire("GET", "/users/new"), &buf);
    try expectStatus(shadowed, "405");
    try expectHeaderLine(shadowed, "Allow: POST");
}

test "middleware: outer→inner deterministic order, recorded via ctx.state" {
    var trace: Trace = .{};
    var r = Router.init(testing.allocator);
    defer r.deinit();
    r.state = &trace;
    try r.use(.{ .run = mwA });
    try r.use(.{ .run = mwB });
    try r.get("/t", hTrace);

    var buf: [1024]u8 = undefined;
    try testing.expectEqualStrings("ok", bodyOf(runWire(&r, wire("GET", "/t"), &buf)));
    try testing.expectEqualStrings("ABHba", trace.get());
}

test "middleware: short-circuit skips inner middleware and the handler" {
    var trace: Trace = .{};
    var r = Router.init(testing.allocator);
    defer r.deinit();
    r.state = &trace;
    try r.use(.{ .run = mwA });
    try r.use(.{ .run = mwDeny });
    try r.use(.{ .run = mwB }); // never reached
    try r.get("/t", hTrace);

    var buf: [1024]u8 = undefined;
    const got = runWire(&r, wire("GET", "/t"), &buf);
    try expectStatus(got, "403");
    try testing.expectEqualStrings("denied", bodyOf(got));
    try testing.expectEqualStrings("ADa", trace.get());
}

test "middleware: per-instance state (the ratelimit/metrics hook)" {
    var count: u32 = 0;
    var r = Router.init(testing.allocator);
    defer r.deinit();
    try r.use(.{ .state = &count, .run = mwCount });
    try r.get("/t", hHello);

    var buf: [1024]u8 = undefined;
    _ = runWire(&r, wire("GET", "/t"), &buf);
    _ = runWire(&r, wire("GET", "/t"), &buf);
    try testing.expectEqual(@as(u32, 2), count);
}

test "middleware: response headers set by middleware reach the wire" {
    var r = Router.init(testing.allocator);
    defer r.deinit();
    try r.use(.{ .run = mwStamp });
    try r.get("/t", hHello);

    var buf: [1024]u8 = undefined;
    const got = runWire(&r, wire("GET", "/t"), &buf);
    try expectHeaderLine(got, "X-Router: v1");
    try testing.expectEqualStrings("hello", bodyOf(got));
}

test "middleware: router-level chain also wraps 404 and 405" {
    var count: u32 = 0;
    var r = Router.init(testing.allocator);
    defer r.deinit();
    try r.use(.{ .state = &count, .run = mwCount });
    try r.get("/only-get", hHello);

    var buf: [1024]u8 = undefined;
    try expectStatus(runWire(&r, wire("GET", "/nope"), &buf), "404");
    try expectStatus(runWire(&r, wire("POST", "/only-get"), &buf), "405");
    try testing.expectEqual(@as(u32, 2), count);
}

test "group middleware runs on 405, auto-OPTIONS, an in-group 404, and a redirect (F1/F2)" {
    var trace: Trace = .{};
    var r = Router.init(testing.allocator);
    defer r.deinit();
    r.state = &trace;
    r.auto_options = true;
    const api = try r.group("/api");
    try api.use(.{ .run = mwG });
    try api.get("/things/:id", hUser);

    var buf: [1024]u8 = undefined;

    // 405: path matches, method doesn't -- group middleware must still run
    // (README teaches `group().use(.{ .run = requireAuth })` as an
    // authorization boundary; before the fix it never saw this response).
    trace = .{};
    try expectStatus(runWire(&r, wire("DELETE", "/api/things/7"), &buf), "405");
    try testing.expectEqualStrings("Gg", trace.get());

    // auto-OPTIONS: path matches, no explicit OPTIONS route -- same requirement.
    trace = .{};
    try expectStatus(runWire(&r, wire("OPTIONS", "/api/things/7"), &buf), "204");
    try testing.expectEqualStrings("Gg", trace.get());

    // 404 entirely inside the group's subtree -- group middleware must run too.
    trace = .{};
    try expectStatus(runWire(&r, wire("GET", "/api/nope"), &buf), "404");
    try testing.expectEqualStrings("Gg", trace.get());

    // A path that only shares a textual prefix, not a '/'-bounded one, is
    // NOT inside the group: "/apix" is not under "/api".
    trace = .{};
    try expectStatus(runWire(&r, wire("GET", "/apix"), &buf), "404");
    try testing.expectEqualStrings("", trace.get());

    // Redirect: "/api/things/7/" only matches with the slash stripped --
    // group middleware must run before the 301 leaks that the route exists.
    trace = .{};
    const got = runWire(&r, wire("GET", "/api/things/7/"), &buf);
    try expectStatus(got, "301");
    try expectHeaderLine(got, "Location: /api/things/7");
    try testing.expectEqualStrings("Gg", trace.get());
}

test "group middleware can deny a redirect before it reveals a route exists (F2)" {
    var trace: Trace = .{};
    var r = Router.init(testing.allocator);
    defer r.deinit();
    r.state = &trace;
    const api = try r.group("/api");
    try api.use(.{ .run = mwDeny }); // short-circuits 403, never calls next
    try api.get("/secret", hHello);

    var buf: [1024]u8 = undefined;
    // Before the fix this answered 301 `Location: /api/secret` straight
    // from `dispatch`, outside any chain -- proof, to a caller `mwDeny` was
    // registered specifically to keep out, that the route exists at all.
    const got = runWire(&r, wire("GET", "/api/secret/"), &buf);
    try expectStatus(got, "403");
    try testing.expectEqualStrings("denied", bodyOf(got));
}

test "normalize_path holds for a caller driving dispatch() directly, not only behind http.Server (F3)" {
    // `Router.dispatch` is a documented, supported entry point without
    // `http.Server` in front. Unlike `runWire` (which drives the full h1
    // codec, so `req.path` already arrives pre-normalized), this builds
    // `Request` by hand with `req.path` exactly as raw as `req.target` --
    // what a direct caller actually has.
    var r = Router.init(testing.allocator);
    defer r.deinit();
    try r.get("/v1/other", hRewritten);
    try r.get("/v1/blob/*rest", hRawCatch);

    var in: Reader = .fixed("GET /v1/blob/../other HTTP/1.1\r\nHost: t\r\n\r\n");
    var head_buf: [512]u8 = undefined;
    const head = try http.h1.RequestHead.parse(try http.h1.readHead(&in, &head_buf));
    var body_scratch: [64]u8 = undefined;
    var body: http.Server.RequestBody = .init(&head, &in, &body_scratch);
    var req: http.Server.Request = .{
        .method = .get,
        .target = head.target,
        .path = head.target, // raw -- nobody normalized it first
        .query = "",
        .head = head,
        .body = &body,
        .context = &r,
    };

    var out_buf: [1024]u8 = undefined;
    var out: Writer = .fixed(&out_buf);
    var response_body_buf: [256]u8 = undefined;
    var chunk_buf: [64]u8 = undefined;
    var rw: http.Server.ResponseWriter = .init(&out, &response_body_buf, &chunk_buf, .{});

    try r.dispatch(&req, &rw);
    try rw.end();

    // Before the fix, `.remove_dot_segments` was a no-op for this caller:
    // the raw path (literal ".." bytes) went straight to the matcher, hit
    // the wildcard, and never reached `/v1/other` at all.
    const got = out.buffered();
    try expectStatus(got, "200");
    try testing.expectEqualStrings("rewritten", bodyOf(got));
}

test "reject_non_canonical rejects a raw dot-segment target from a direct caller too (F3)" {
    var r = Router.init(testing.allocator);
    defer r.deinit();
    r.normalize_path = .reject_non_canonical;
    try r.get("/v1/other", hRewritten);

    var in: Reader = .fixed("GET /v1/../other HTTP/1.1\r\nHost: t\r\n\r\n");
    var head_buf: [512]u8 = undefined;
    const head = try http.h1.RequestHead.parse(try http.h1.readHead(&in, &head_buf));
    var body_scratch: [64]u8 = undefined;
    var body: http.Server.RequestBody = .init(&head, &in, &body_scratch);
    var req: http.Server.Request = .{
        .method = .get,
        .target = head.target,
        .path = head.target, // never normalized, unlike runWire
        .query = "",
        .head = head,
        .body = &body,
        .context = &r,
    };

    var out_buf: [1024]u8 = undefined;
    var out: Writer = .fixed(&out_buf);
    var response_body_buf: [256]u8 = undefined;
    var chunk_buf: [64]u8 = undefined;
    var rw: http.Server.ResponseWriter = .init(&out, &response_body_buf, &chunk_buf, .{});

    try r.dispatch(&req, &rw);
    try rw.end();

    // Before the fix this compared `req.target`'s path against `req.path`
    // -- for a direct caller they start out equal (neither has been
    // normalized by anyone), so the check silently never fired.
    try expectStatus(out.buffered(), "400");
}

test "backtracking never leaves a failed param branch's capture in params (F7)" {
    // Mutation audit: `params.len = saved;` on the failed `:p` branch has no
    // test of its own, and the suite stays green without it -- because
    // `Params.get` returns the FIRST match by name, a stale leftover entry
    // from the branch that didn't pan out is invisible to `get`, even though
    // `params.len` is wrong. Assert the length, not just the value.
    var r = Router.init(testing.allocator);
    defer r.deinit();
    try r.get("/x/:p/a/end", hHello); // "/x/A/B" never reaches "end" -- no match
    try r.get("/x/*p", hCaptureLen);

    var buf: [1024]u8 = undefined;
    try testing.expectEqualStrings("A/B", bodyOf(runWire(&r, wire("GET", "/x/A/B"), &buf)));
}

test "reject_non_canonical only inspects the path, not the query string (F12a)" {
    // Mutation audit (pre-F3): deleting `rawPath`'s '?' truncation was
    // GREEN against the old suite, because `.reject_non_canonical` was the
    // only posture that ran with query strings, and it byte-compared raw
    // against `req.path` directly -- a query string alone made them differ,
    // 400ing a request with nothing non-canonical in its path. F3's fix
    // moved every posture onto `rawPath`, including `.remove_dot_segments`
    // (the default), which several PRE-EXISTING tests already exercise with
    // a query string ("trailing slash: redirect policy", "...outlives the
    // frame", "query string stays available") -- verified: mutating
    // `rawPath` the same way now fails 3 tests, not 0. This test adds the
    // one query+`.reject_non_canonical` combination none of those cover.
    var r = Router.init(testing.allocator);
    defer r.deinit();
    r.normalize_path = .reject_non_canonical;
    try r.get("/v1/other", hQuery);

    var buf: [1024]u8 = undefined;
    const got = runWire(&r, wire("GET", "/v1/other?x=1&y=2"), &buf);
    try expectStatus(got, "200");
    try testing.expectEqualStrings("q=x=1&y=2", bodyOf(got));
}

test "OPTIONS * (asterisk-form) never matches a root route (F12b)" {
    var r = Router.init(testing.allocator);
    defer r.deinit();
    try r.get("/", hRoot);

    var buf: [1024]u8 = undefined;
    // Mutation audit: dropping dispatch's `req.path[0] != '/'` guard lets
    // `OPTIONS *`'s literal target ("*") fall through to `matchRec` and hit
    // "/" as if an empty remainder had matched it -- it must not.
    try expectStatus(runWire(&r, wire("OPTIONS", "*"), &buf), "404");
}

test "a ':'/'*' inside a capture's own name is rejected, not silently merged (F12c)" {
    var r = Router.init(testing.allocator);
    defer r.deinit();
    // Mutation audit: dropping the `indexOfAny(name, ":*")` guard on the
    // `:name` branch lets a typo like this register as ONE capture named
    // "name*ext" instead of erroring -- which then 404s on every real
    // request, silently, because nothing ever routes to that name.
    try testing.expectError(error.InvalidPattern, r.get("/files/:name*ext", hHello));
}

test "use after a route → error.RoutesAlreadyRegistered" {
    var r = Router.init(testing.allocator);
    defer r.deinit();
    try r.get("/t", hHello);
    try testing.expectError(error.RoutesAlreadyRegistered, r.use(.{ .run = mwA }));

    // Group routes freeze the router-level chain too.
    var r2 = Router.init(testing.allocator);
    defer r2.deinit();
    const g = try r2.group("/api");
    try g.get("/t", hHello);
    try testing.expectError(error.RoutesAlreadyRegistered, r2.use(.{ .run = mwA }));
    try testing.expectError(error.RoutesAlreadyRegistered, g.use(.{ .run = mwA }));
}

test "groups: prefixes nest; middleware order router→group→subgroup→handler" {
    var trace: Trace = .{};
    var r = Router.init(testing.allocator);
    defer r.deinit();
    r.state = &trace;
    try r.use(.{ .run = mwA });
    const api = try r.group("/api");
    try api.use(.{ .run = mwG });
    const v1 = try api.group("/v1");
    try v1.use(.{ .run = mwV });
    try v1.get("/things/:id", hTrace);
    try r.get("/plain", hTrace); // non-group route: no G/V

    var buf: [1024]u8 = undefined;
    try testing.expectEqualStrings("ok", bodyOf(runWire(&r, wire("GET", "/api/v1/things/7"), &buf)));
    try testing.expectEqualStrings("AGVHvga", trace.get());

    trace = .{};
    try testing.expectEqualStrings("ok", bodyOf(runWire(&r, wire("GET", "/plain"), &buf)));
    try testing.expectEqualStrings("AHa", trace.get());

    // The group prefix alone is not a route.
    try expectStatus(runWire(&r, wire("GET", "/api/v1"), &buf), "404");
}

test "groups: params work inside prefixes and patterns" {
    var r = Router.init(testing.allocator);
    defer r.deinit();
    const g = try r.group("/users/:id");
    try g.get("/profile", hUser);

    var buf: [1024]u8 = undefined;
    try testing.expectEqualStrings("user=42", bodyOf(runWire(&r, wire("GET", "/users/42/profile"), &buf)));
}

test "groups: prefix validation" {
    var r = Router.init(testing.allocator);
    defer r.deinit();
    try testing.expectError(error.InvalidPrefix, r.group("api"));
    try testing.expectError(error.InvalidPrefix, r.group("/api/"));
    try testing.expectError(error.InvalidPrefix, r.group("/"));
    try testing.expectError(error.InvalidPrefix, r.group(""));
    // A wildcard segment can never hold a route: refused at group(), not at add().
    try testing.expectError(error.InvalidPrefix, r.group("/x/*"));
    try testing.expectError(error.InvalidPrefix, r.group("/x/*rest"));
    try testing.expectError(error.InvalidPrefix, r.group("/*/x"));
    const outer = try r.group("/ok");
    try testing.expectError(error.InvalidPrefix, outer.group("/y/*"));
    var sub = Router.init(testing.allocator);
    defer sub.deinit();
    try testing.expectError(error.InvalidPrefix, r.mount("/m/*", &sub));
}

test "add: pattern validation, duplicates, param conflicts, caps" {
    var r = Router.init(testing.allocator);
    defer r.deinit();
    try testing.expectError(error.InvalidPattern, r.get("nope", hHello));
    try testing.expectError(error.InvalidPattern, r.get("", hHello));
    try testing.expectError(error.InvalidPattern, r.get("/x/:", hHello)); // empty param name
    try testing.expectError(error.InvalidPattern, r.get("/x/{}", hHello)); // empty capture name
    try testing.expectError(error.InvalidPattern, r.get("/x/{a}{b}", hHello)); // no literal between captures
    try testing.expectError(error.InvalidPattern, r.get("/x/{a", hHello)); // unclosed
    try testing.expectError(error.InvalidPattern, r.get("/x/a}", hHello)); // stray '}'
    try testing.expectError(error.InvalidPattern, r.get("/x/*w/y", hHello)); // wildcard not last
    try testing.expectError(error.InvalidPattern, r.get("/x/a:b", hHello)); // ':' inside a segment
    try testing.expectError(error.InvalidPattern, r.get("/x/a*b", hHello)); // '*' inside a segment

    try r.get("/dup", hHello);
    try testing.expectError(error.DuplicateRoute, r.get("/dup", hRoot));
    try r.post("/dup", hCreated); // same pattern, other method: fine

    try r.get("/u/:id", hUser);
    try testing.expectError(error.ParamNameConflict, r.get("/u/:name", hHello));
    try r.get("/w/*rest", hW);
    try testing.expectError(error.ParamNameConflict, r.get("/w/*tail", hHello));

    // Unique names, comptime-generated: max_params + 1 = the cap PLUS one,
    // never colliding with the DuplicateParamName check below (F8), whose
    // own test wants a REPEATED name specifically.
    {
        comptime var pattern: []const u8 = "";
        inline for (0..max_params + 1) |i| pattern = pattern ++ std.fmt.comptimePrint("/:p{d}", .{i});
        try testing.expectError(error.TooManyParams, r.get(pattern, hHello));
    }
}

test "add: duplicate capture name in one pattern is rejected (F8)" {
    var r = Router.init(testing.allocator);
    defer r.deinit();
    // The exact audit repro: `/:a/:a` -- two DIFFERENT positions, same
    // name. `params.get("a")` would silently return only the first value.
    try testing.expectError(error.DuplicateParamName, r.get("/:a/:a", hHello));
    try testing.expectError(error.DuplicateParamName, r.get("/x/:id/y/:id", hHello));
    try testing.expectError(error.DuplicateParamName, r.get("/x/:id/*id", hHello)); // mixed :/*
    // Distinct names at distinct positions: fine (not the same defect).
    try r.get("/x/:id/y/:sub_id", hHello);
}

test "add: an empty pattern segment is rejected unless it is the trailing one (F11)" {
    var r = Router.init(testing.allocator);
    defer r.deinit();
    // Leading and interior empty segments used to be silently accepted,
    // and a trailing-slash redirect under one emitted a protocol-relative
    // `Location` (`//evil.example/x`) -- an open redirect.
    try testing.expectError(error.InvalidPattern, r.get("//evil.example/x", hHello));
    try testing.expectError(error.InvalidPattern, r.get("/a//b", hHello));
    try testing.expectError(error.InvalidPattern, r.get("//", hHello));
    // A SINGLE trailing empty segment is the documented, distinct
    // trailing-slash route and must keep working.
    try r.get("/x/", hHello);
    try r.get("/", hRoot);
}

// ── tests: route enumeration + matched pattern ──────────────────────────────

fn hMatchedUser(ctx: *Ctx) anyerror!void {
    // A failed expectation errors → 500, so the 200 assertion below proves it.
    try testing.expectEqualStrings("/users/:id", ctx.matchedPattern().?);
    try ctx.res.writeAll("ok");
}
fn hMatchedWild(ctx: *Ctx) anyerror!void {
    try testing.expectEqualStrings("/static/*path", ctx.matchedPattern().?);
    try ctx.res.writeAll("ok");
}
fn hNfNullPattern(ctx: *Ctx) anyerror!void {
    try testing.expectEqual(@as(?[]const u8, null), ctx.matchedPattern());
    ctx.res.setStatus(404);
    try ctx.res.writeAll("nf");
}
fn hMnaNullPattern(ctx: *Ctx) anyerror!void {
    try testing.expectEqual(@as(?[]const u8, null), ctx.matchedPattern());
    ctx.res.setStatus(405);
    try ctx.res.writeAll("mna");
}
fn mwSeesPattern(_: ?*anyopaque, ctx: *Ctx, next: Next) anyerror!void {
    // Middleware run before the handler already see the stashed pattern.
    if (ctx.matchedPattern()) |p| try testing.expect(p[0] == '/');
    try next.run(ctx);
}

test "routes(): registration-order enumeration with docs and group prefixes" {
    var r = Router.init(testing.allocator);
    defer r.deinit();
    try r.get("/hello", hHello);
    try r.addDoc(.post, "/users", hCreated, .{
        .summary = "Create a user",
        .description = "Creates one user.",
        .tags = &.{ "users", "write" },
        .request_schema = "{\"type\":\"object\"}",
        .query_schema = "{\"type\":\"object\",\"properties\":{}}",
        .responses = &.{.{ .status = 201, .description = "Created", .schema = "{\"type\":\"string\"}", .media_type = "text/plain" }},
    });
    const api = try r.group("/api");
    try api.get("/things/:id", hUser);
    try api.addDoc(.delete, "/things/:id", hUser, .{ .deprecated = true });

    const rs = r.routes();
    try testing.expectEqual(@as(usize, 4), rs.len);

    try testing.expectEqual(http.Method.get, rs[0].method);
    try testing.expectEqualStrings("/hello", rs[0].pattern);
    try testing.expect(rs[0].doc == null);

    try testing.expectEqual(http.Method.post, rs[1].method);
    try testing.expectEqualStrings("/users", rs[1].pattern);
    const doc = rs[1].doc.?;
    try testing.expectEqualStrings("Create a user", doc.summary.?);
    try testing.expectEqualStrings("Creates one user.", doc.description.?);
    try testing.expectEqual(@as(usize, 2), doc.tags.len);
    try testing.expectEqualStrings("users", doc.tags[0]);
    try testing.expectEqualStrings("write", doc.tags[1]);
    try testing.expectEqualStrings("{\"type\":\"object\"}", doc.request_schema.?);
    try testing.expectEqual(@as(usize, 1), doc.responses.len);
    try testing.expectEqual(@as(u16, 201), doc.responses[0].status);
    try testing.expectEqualStrings("Created", doc.responses[0].description);
    // Every field survives the copy -- `query_schema`, `schema` and
    // `media_type` were once dropped by it.
    try testing.expectEqualStrings("{\"type\":\"object\",\"properties\":{}}", doc.query_schema.?);
    try testing.expectEqualStrings("{\"type\":\"string\"}", doc.responses[0].schema.?);
    try testing.expectEqualStrings("text/plain", doc.responses[0].media_type);
    try testing.expect(!doc.deprecated);

    // Group routes carry the full prefixed pattern.
    try testing.expectEqual(http.Method.get, rs[2].method);
    try testing.expectEqualStrings("/api/things/:id", rs[2].pattern);
    try testing.expect(rs[2].doc == null);
    try testing.expectEqual(http.Method.delete, rs[3].method);
    try testing.expect(rs[3].doc.?.deprecated);

    // Failed registrations never enter the table.
    try testing.expectError(error.DuplicateRoute, r.get("/hello", hRoot));
    try testing.expectEqual(@as(usize, 4), r.routes().len);
}

test "routes(): empty router enumerates nothing" {
    var r = Router.init(testing.allocator);
    defer r.deinit();
    try testing.expectEqual(@as(usize, 0), r.routes().len);
}

test "addDoc/add copy their inputs (stack temporaries are safe)" {
    var r = Router.init(testing.allocator);
    defer r.deinit();
    {
        var pat_buf: [16]u8 = undefined;
        var sum_buf: [16]u8 = undefined;
        var tag_buf: [8]u8 = undefined;
        const pat = try std.mem.print(&pat_buf, "/v{d}/users", .{1});
        const sum = try std.mem.print(&sum_buf, "Sum {d}", .{7});
        const tag = try std.mem.print(&tag_buf, "t{d}", .{9});
        try r.addDoc(.get, pat, hHello, .{ .summary = sum, .tags = &.{tag} });
        pat_buf = @splat(0xAA); // scribble the caller's memory
        sum_buf = @splat(0xAA);
        tag_buf = @splat(0xAA);
    }
    const rt = r.routes()[0];
    try testing.expectEqualStrings("/v1/users", rt.pattern);
    try testing.expectEqualStrings("Sum 7", rt.doc.?.summary.?);
    try testing.expectEqualStrings("t9", rt.doc.?.tags[0]);
    // ...and the route still dispatches.
    var buf: [1024]u8 = undefined;
    try testing.expectEqualStrings("hello", bodyOf(runWire(&r, wire("GET", "/v1/users"), &buf)));
}

test "matchedPattern: the matched route's pattern on hit, null on 404/405" {
    var r = Router.init(testing.allocator);
    defer r.deinit();
    try r.use(.{ .run = mwSeesPattern });
    try r.get("/users/:id", hMatchedUser);
    try r.get("/static/*path", hMatchedWild);
    r.not_found = hNfNullPattern;
    r.method_not_allowed = hMnaNullPattern;

    var buf: [1024]u8 = undefined;
    // Hit: handler asserts the pattern, then answers 200 "ok".
    var got = runWire(&r, wire("GET", "/users/42"), &buf);
    try expectStatus(got, "200");
    try testing.expectEqualStrings("ok", bodyOf(got));
    got = runWire(&r, wire("GET", "/static/a/b.css"), &buf);
    try expectStatus(got, "200");
    try testing.expectEqualStrings("ok", bodyOf(got));
    // HEAD auto-routed to GET reports the GET route's pattern.
    try expectStatus(runWire(&r, wire("HEAD", "/users/42"), &buf), "200");
    // Miss: overridden fallbacks assert null.
    got = runWire(&r, wire("GET", "/nope"), &buf);
    try expectStatus(got, "404");
    try testing.expectEqualStrings("nf", bodyOf(got));
    got = runWire(&r, wire("POST", "/users/42"), &buf);
    try expectStatus(got, "405");
    try testing.expectEqualStrings("mna", bodyOf(got));
}

test "query string stays available to handlers" {
    var r = Router.init(testing.allocator);
    defer r.deinit();
    try r.get("/q", hQuery);

    var buf: [1024]u8 = undefined;
    try testing.expectEqualStrings("q=a=1&b=2", bodyOf(runWire(&r, wire("GET", "/q?a=1&b=2"), &buf)));
    try testing.expectEqualStrings("q=", bodyOf(runWire(&r, wire("GET", "/q"), &buf)));
}

test "keep-alive: one connection dispatches to two different routes" {
    var r = Router.init(testing.allocator);
    defer r.deinit();
    try r.get("/hello", hHello);
    try r.get("/users/:id", hUser);

    var buf: [2048]u8 = undefined;
    const got = runWire(&r, "GET /hello HTTP/1.1\r\nHost: t\r\n\r\n" ++
        "GET /users/9 HTTP/1.1\r\nHost: t\r\nConnection: close\r\n\r\n", &buf);
    try testing.expectEqual(@as(usize, 2), std.mem.count(u8, got, "HTTP/1.1 200 OK\r\n"));
    try testing.expect(std.mem.find(u8, got, "\r\n\r\nhello") != null);
    try testing.expect(std.mem.endsWith(u8, got, "\r\n\r\nuser=9"));
}

// ── tests (in-process integration — http.Server + Phase-1 http.Client) ──────

fn serveWrap(s: *http.Server) void {
    s.serve() catch {};
}

test "integration: router behind http.Server, driven by http.Client" {
    var threaded = std.Io.Threaded.init(testing.allocator, .{});
    defer threaded.deinit();
    const io = threaded.io();

    var r = Router.init(testing.allocator);
    defer r.deinit();
    try r.use(.{ .run = mwStamp }); // header-setting middleware over the wire
    try r.get("/hello", hHello);
    try r.get("/users/:id", hUser);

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

    { // static route + middleware header
        const url = try std.mem.print(&url_buf, "http://127.0.0.1:{d}/hello", .{port});
        var res = try client.request(.get, url, .{});
        defer res.deinit();
        try testing.expectEqual(@as(u16, 200), res.status);
        try testing.expectEqualStrings("v1", res.header("x-router").?);
        const body = try res.readAllAlloc(testing.allocator, 1024);
        defer testing.allocator.free(body);
        try testing.expectEqualStrings("hello", body);
    }

    { // path param extraction
        const url = try std.mem.print(&url_buf, "http://127.0.0.1:{d}/users/42", .{port});
        var res = try client.request(.get, url, .{});
        defer res.deinit();
        try testing.expectEqual(@as(u16, 200), res.status);
        const body = try res.readAllAlloc(testing.allocator, 1024);
        defer testing.allocator.free(body);
        try testing.expectEqualStrings("user=42", body);
    }

    { // 404 — middleware header still applied (chain wraps not_found)
        const url = try std.mem.print(&url_buf, "http://127.0.0.1:{d}/nope", .{port});
        var res = try client.request(.get, url, .{});
        defer res.deinit();
        try testing.expectEqual(@as(u16, 404), res.status);
        try testing.expectEqualStrings("v1", res.header("x-router").?);
    }

    { // 405 with Allow
        const url = try std.mem.print(&url_buf, "http://127.0.0.1:{d}/hello", .{port});
        var res = try client.request(.post, url, .{});
        defer res.deinit();
        try testing.expectEqual(@as(u16, 405), res.status);
        try testing.expectEqualStrings("GET, HEAD", res.header("allow").?);
    }
}

test "match depth is bounded by the router, not by whatever caps the path upstream" {
    // Audit finding router-F1: `matchRec` recurses once per segment and the
    // only thing that stopped it was the server's own path-length cap (2 KiB)
    // — a bound in a different module, which a caller driving the router
    // directly (a supported use; `Router` does not require `http.Server`) never
    // passes through at all. The bound is now the router's own, so this test
    // goes at `matchRec` rather than through the wire: the point is precisely
    // that it holds without a server in front.
    const gpa = testing.allocator;
    var r = Router.init(gpa);
    defer r.deinit();

    // Two routes: one exactly AT the depth limit, one just past it. Since
    // 2026-10-07 `add` refuses the second (review L2: `Static` sizes its
    // tables by the limit); it goes into the trie by `insert` directly, so the
    // match-time cap is still what this test pins.
    var at_limit: std.ArrayList(u8) = .empty;
    defer at_limit.deinit(gpa);
    for (0..max_path_segments) |_| try at_limit.appendSlice(gpa, "/a");
    var past_limit: std.ArrayList(u8) = .empty;
    defer past_limit.deinit(gpa);
    try past_limit.appendSlice(gpa, at_limit.items);
    try past_limit.appendSlice(gpa, "/a");

    try r.get(at_limit.items, hRoot);
    try testing.expectError(error.InvalidPattern, r.get(past_limit.items, hHello));
    try r.insert(.get, past_limit.items, hHello, &.{});

    // At the limit: matched.
    {
        var params: Params = .{};
        try testing.expect(matchRec(&r.root, at_limit.items[1..], false, &params) != null);
    }
    // One segment deeper: refused, even though the pattern is registered and
    // the path is its exact spelling. Without the cap this returns the node.
    {
        var params: Params = .{};
        try testing.expectEqual(
            @as(?*const Node, null),
            matchRec(&r.root, past_limit.items[1..], false, &params),
        );
    }
    // Depth is the only thing being refused: ordinary routes still match, so
    // the cap cannot have been set somewhere that breaks real routing.
    try r.get("/hello", hHello);
    try r.get("/users/:id", hUser);
    var buf: [1024]u8 = undefined;
    try testing.expectEqualStrings("hello", bodyOf(runWire(&r, wire("GET", "/hello"), &buf)));
    try testing.expectEqualStrings("user=42", bodyOf(runWire(&r, wire("GET", "/users/42"), &buf)));

    // The value itself, pinned — every assertion above is written in terms of
    // `max_path_segments`, so this is what stops the constant drifting.
    try testing.expectEqual(@as(usize, 256), max_path_segments);
}

fn processCpuNs() u64 {
    var ts: std.os.linux.timespec = undefined;
    _ = std.os.linux.clock_gettime(.PROCESS_CPUTIME_ID, &ts);
    return @as(u64, @intCast(ts.sec)) * std.time.ns_per_s + @as(u64, @intCast(ts.nsec));
}

test "F4: a route table with the same static segment repeated at every depth plus a :param sibling matches in bounded time" {
    // A1/router.md F4: `matchIn`'s backtracking search cost used to be
    // O(#nodes reachable within the query's own length) rather than O(query
    // length) -- a route table with the same static segment name repeated at
    // many depths, each with a `:param` sibling, is the adversarial shape:
    // measured (audit + this campaign's own re-measurement) at ~64,000 node
    // visits / ~2 ms CPU time for k=250 such routes probed with a
    // (k+1)-segment path. A prior fix attempt this same day (memoizing
    // visited nodes within one `matchRec` call) measured 20-25x SLOWER, not
    // faster -- this construction's `:param` subtrees are disjoint, so
    // backtracking never revisits a node and there is nothing to cache.
    //
    // Fixed instead by `Node.min_reach` (see its doc comment): every route
    // in THIS construction has the exact same total length (`k+2` segments:
    // `i` "a"s + one param + `(k-i)` "a"s + "end"), while the probe path has
    // `k+1` -- one short of every single route -- so the fix rejects the
    // ENTIRE table at the first descent from the root, before visiting
    // anything.
    const gpa = testing.allocator;
    var r = Router.init(gpa);
    defer r.deinit();

    const k = 250;
    var pat_buf: [4096]u8 = undefined;
    for (0..k) |i| {
        var w: Writer = .fixed(&pat_buf);
        for (0..i) |_| w.writeAll("/a") catch unreachable;
        w.writeAll("/:p") catch unreachable;
        for (0..(k - i)) |_| w.writeAll("/a") catch unreachable;
        w.writeAll("/end") catch unreachable;
        try r.get(w.buffered(), hRoot);
    }

    var probe: std.ArrayList(u8) = .empty;
    defer probe.deinit(gpa);
    for (0..(k + 1)) |_| try probe.appendSlice(gpa, "/a");

    // No match exists (every route ends in "/end", the probe never does) --
    // this measures the cost of correctly REJECTING an adversarial path, not
    // finding one.
    var params: Params = .{};
    try testing.expectEqual(@as(?*const Node, null), matchRec(&r.root, probe.items[1..], false, &params));

    // Process CPU time, not wall time -- immune to a concurrent peer
    // session's load on this machine (the audit's own measurement
    // technique for this exact construction), averaged over reps so a
    // single scheduling hiccup cannot flip the result.
    const reps = 20;
    const start = processCpuNs();
    for (0..reps) |_| {
        params.len = 0;
        _ = matchRec(&r.root, probe.items[1..], false, &params);
    }
    const avg_ns = (processCpuNs() - start) / reps;

    // Pre-fix this measured ~2,000,000 ns/call at k=250 (audit: ~4,000,000
    // for the ~2x-costlier default `.redirect` trailing-slash path this
    // test does not exercise). A 200 us ceiling is ~10x a fast machine's
    // actual post-fix cost (single-digit microseconds) and ~10x below the
    // pre-fix cost, wide enough to absorb ordinary noise while still
    // catching a regression back to the O(k^2) shape.
    errdefer std.debug.print("F4 probe: avg {d} ns/call over {d} reps (k={d})\n", .{ avg_ns, reps, k });
    try testing.expect(avg_ns < 200_000);
}

// ── Static: the comptime table ──────────────────────────────────────────────

const static_demo = [_]StaticRoute{
    .{ .method = .get, .pattern = "/users/new" },
    .{ .method = .get, .pattern = "/users/:id" },
    .{ .method = .post, .pattern = "/users" },
    .{ .method = .delete, .pattern = "/users/:id" },
    .{ .method = .get, .pattern = "/static/*path" },
    .{ .method = .get, .pattern = "/dir/" },
};

test "Static: precedence, captures, HEAD -> GET, 405 with Router's Allow, 404" {
    const S = Static(&static_demo, .{});
    var p: Params = .{};

    try testing.expectEqual(Match{ .found = 0 }, S.match(.get, "/users/new", &p));
    try testing.expectEqual(@as(usize, 0), p.len);

    try testing.expectEqual(Match{ .found = 1 }, S.match(.get, "/users/42", &p));
    try testing.expectEqualStrings("42", p.get("id").?);
    try testing.expectEqual(Match{ .found = 1 }, S.match(.head, "/users/42", &p));
    try testing.expectEqual(Match{ .found = 3 }, S.match(.delete, "/users/42", &p));

    try testing.expectEqual(Match{ .found = 4 }, S.match(.get, "/static/css/a.css", &p));
    try testing.expectEqualStrings("css/a.css", p.get("path").?);

    const m = S.match(.put, "/users/42", &p);
    var buf: [Allow.max_len]u8 = undefined;
    try testing.expectEqualStrings("GET, HEAD, DELETE", m.method_not_allowed.write(&buf));
    try testing.expect(m.method_not_allowed.has(.head));
    try testing.expect(!m.method_not_allowed.has(.put));

    try testing.expectEqual(Match.not_found, S.match(.get, "/nope", &p));
    try testing.expectEqual(Match.not_found, S.match(.get, "users", &p));
    // `:id` never matches an empty segment.
    try testing.expectEqual(Match.not_found, S.match(.get, "/users/", &p));
}

test "Static: trailing-slash variant mirrors Router's redirect probe" {
    const S = Static(&static_demo, .{});
    try testing.expectEqual(S.SlashVariant.add_slash, S.trailingSlashVariant(.get, "/dir").?);
    try testing.expectEqual(S.SlashVariant.drop_slash, S.trailingSlashVariant(.post, "/users/").?);
    try testing.expectEqual(@as(?S.SlashVariant, null), S.trailingSlashVariant(.post, "/dir"));
    try testing.expectEqual(@as(?S.SlashVariant, null), S.trailingSlashVariant(.get, "/nope"));
}

test "validatePattern and Router.add refuse the same patterns" {
    const bad = [_][]const u8{
        "",                            "x",      "//x",     "/a//b",                            "/:",  "/*/x",     "/*w/x",     "/a:b",      "/:a/:a", "/:a/*a", "/:x:y",
        "/:a/:b/:c/:d/:e/:f/:g/:h/:i", "/{}",    "/{a}{b}", "/{a",                              "/a}", "/{a}.{a}", "/:a/{a}.x", "/{a}.x/*a", "/{a/b}", "/x{a}*", "/{a:}",
        "/{a:[0-9]+",                  "/{a}:x", "/{:x}",   "/{a}.{b}/{c}-{d}/{e}_{f}/:g/*h/i",
    };
    for (bad) |pat| {
        var r = Router.init(testing.allocator);
        defer r.deinit();
        const want = if (r.add(.get, pat, hRoot)) |_| return error.RouterAcceptedABadPattern else |e| e;
        try testing.expectError(want, validatePattern(pat));
    }
    try validatePattern("/x/");
    try validatePattern("/a/:b/*c");
    try validatePattern("/a/*");
    try validatePattern("/f/{name}.{ext}/v{n}/{id}");
}

// M2.2 -- the differential test: the comptime table against the runtime trie,
// on generated tables, every method, both precedence postures.

const diff_vocab = [_][]const u8{ "a", "b", "users", "x" };

/// A comptime-generated table: `count` patterns of 1..4 segments drawn from
/// static words, one capture name per depth (`:p<depth>`, so no two routes
/// can conflict on a name) and a final `*w`, deduplicated per (method,
/// pattern).
fn diffTable(comptime seed: u64, comptime count: usize) []const StaticRoute {
    comptime {
        @setEvalBranchQuota(200_000);
        var state = seed;
        var out: [count]StaticRoute = undefined;
        var n: usize = 0;
        const methods = [_]http.Method{ .get, .post, .put, .delete, .head };
        while (n < count) {
            var pat: []const u8 = "";
            state = state *% 6364136223846793005 +% 1442695040888963407;
            const depth = 1 + (state >> 33) % 4;
            var d: usize = 0;
            while (d < depth) : (d += 1) {
                state = state *% 6364136223846793005 +% 1442695040888963407;
                const pick = (state >> 33) % 13;
                const ds = std.fmt.comptimePrint("{d}", .{d});
                const seg: []const u8 = if (pick < 6)
                    diff_vocab[pick % diff_vocab.len]
                else if (pick < 9)
                    ":p" ++ ds
                else if (pick < 12)
                    // In-segment patterns; names fixed per depth, so two
                    // tables entries never conflict on a name.
                    ([_][]const u8{ "{p" ++ ds ++ "}.x", "v{p" ++ ds ++ "}", "{p" ++ ds ++ "}.{q" ++ ds ++ "}" })[pick - 9]
                else if (d + 1 == depth) "*w" else diff_vocab[0];
                pat = pat ++ "/" ++ seg;
            }
            state = state *% 6364136223846793005 +% 1442695040888963407;
            if ((state >> 40) % 8 == 0 and !std.mem.endsWith(u8, pat, "*w")) pat = pat ++ "/";
            state = state *% 6364136223846793005 +% 1442695040888963407;
            const m = methods[(state >> 33) % methods.len];
            var dup = false;
            for (out[0..n]) |o| {
                if (o.method == m and std.mem.eql(u8, o.pattern, pat)) dup = true;
            }
            if (!dup) {
                out[n] = .{ .method = m, .pattern = pat };
                n += 1;
            }
        }
        const final = out;
        return &final;
    }
}

fn diffPath(rng: std.Random, buf: []u8) []const u8 {
    const words = diff_vocab ++ [_][]const u8{ "42", "", "a.x", "v42", "x.y.x", "1.2", "v", ".x" };
    var w: std.Io.Writer = .fixed(buf);
    const depth = 1 + rng.uintLessThan(usize, 5);
    for (0..depth) |_| {
        w.writeByte('/') catch unreachable;
        w.writeAll(words[rng.uintLessThan(usize, words.len)]) catch unreachable;
    }
    return w.buffered();
}

fn diffOne(comptime routes: []const StaticRoute, comptime prec: MethodPrecedence) !void {
    const S = Static(routes, .{ .method_precedence = prec });
    var r = Router.init(testing.allocator);
    defer r.deinit();
    for (routes) |rt| try r.add(rt.method, rt.pattern, hRoot);

    var prng: std.Random.DefaultPrng = .init(0x5eed ^ routes.len);
    const rng = prng.random();
    var buf: [128]u8 = undefined;
    var checked: usize = 0;
    for (0..3000) |_| {
        const path = diffPath(rng, &buf);
        inline for (@typeInfo(http.Method).@"enum".field_values) |fv| {
            const m: http.Method = @fromBackingInt(@intCast(fv));
            var ps: Params = .{};
            const got = S.match(m, path, &ps);

            var pr: Params = .{};
            var allow_bits: AllowSet = .empty;
            var want_pattern: ?[]const u8 = null;
            switch (prec) {
                .backtrack => {
                    if (matchRecMethod(&r.root, path[1..], &pr, m, &allow_bits)) |node|
                        want_pattern = endpointFor(node, m).?.pattern;
                },
                .first_match => if (matchRec(&r.root, path[1..], false, &pr)) |node| {
                    if (endpointFor(node, m)) |ep| want_pattern = ep.pattern else allow_bits = node.allow_bits;
                },
            }

            errdefer std.debug.print("differential: {s} {s} (table of {d}, {s})\n", .{ @tagName(m), path, routes.len, @tagName(prec) });
            if (want_pattern) |wp| {
                if (got != .found) return error.StaticMissedARouterMatch;
                try testing.expectEqualStrings(wp, routes[got.found].pattern);
                try testing.expectEqual(pr.len, ps.len);
                for (pr.entries[0..pr.len], ps.entries[0..ps.len]) |a, b| {
                    try testing.expectEqualStrings(a.name, b.name);
                    try testing.expectEqualStrings(a.value, b.value);
                }
                checked += 1;
            } else if (allow_bits.count() != 0) {
                if (got != .method_not_allowed) return error.StaticDisagreesOn405;
                try testing.expectEqual(allow_bits, got.method_not_allowed.bits);
            } else {
                try testing.expectEqual(Match.not_found, got);
            }
        }
    }
    // A table that never matches anything would pass vacuously.
    try testing.expect(checked > 0);
}

test "M2.2 differential: Static answers exactly as the runtime Router, generated tables" {
    inline for (.{ 1, 2, 3, 4, 5, 6, 7, 8 }) |seed| {
        const routes = comptime diffTable(@as(u64, seed) *% 0x9e3779b97f4a7c15, 12 + seed * 3);
        try diffOne(routes, .backtrack);
        try diffOne(routes, .first_match);
    }
}

// ── audit 2026-10-04: tests asked for by mutation survivors ──────────────────

/// Dispatch a raw GET of `target` straight into `r` — a caller driving `Router`
/// without `http.Server` in front, so nothing has checked or normalized the
/// target before the router sees it.
fn dispatchRawGet(r: *Router, comptime target: []const u8, out_buf: []u8) ![]const u8 {
    var in: Reader = .fixed("GET " ++ target ++ " HTTP/1.1\r\nHost: t\r\n\r\n");
    var head_buf: [1024]u8 = undefined;
    const head = try http.h1.RequestHead.parse(try http.h1.readHead(&in, &head_buf));
    var body_scratch: [64]u8 = undefined;
    var body: http.Server.RequestBody = .init(&head, &in, &body_scratch);
    var req: http.Server.Request = .{
        .method = .get,
        .target = head.target,
        .path = head.target,
        .query = "",
        .head = head,
        .body = &body,
        .context = r,
    };
    var out: Writer = .fixed(out_buf);
    var response_body_buf: [256]u8 = undefined;
    var chunk_buf: [64]u8 = undefined;
    var rw: http.Server.ResponseWriter = .init(&out, &response_body_buf, &chunk_buf, .{});
    try r.dispatch(&req, &rw);
    try rw.end();
    return out.buffered();
}

test "a direct caller's %00 path is refused (400) before matching, in both normalizing postures" {
    // `http.Server.checkOriginPath` refuses NUL and `%00` in a path (a
    // truncation point for any C-string consumer behind the route). The
    // router runs it itself because a direct caller has no server to do it;
    // a route whose pattern contains the same bytes proves the 400 is that
    // check and not a 404.
    inline for (.{ NormalizePath.remove_dot_segments, NormalizePath.reject_non_canonical }) |mode| {
        var r = Router.init(testing.allocator);
        defer r.deinit();
        r.normalize_path = mode;
        try r.get("/a%00b", hHello);
        var buf: [1024]u8 = undefined;
        try expectStatus(try dispatchRawGet(&r, "/a%00b", &buf), "400");
    }
}

test "trailing-slash redirect: never from \"/\" itself, never toward a variant without this method" {
    // `tryRedirect`: redirect "toward the variant that has the route" for
    // the request's method (httprouter's RedirectTrailingSlash), so a GET to
    // "/x/" when only POST /x exists is a 404, not a 301 into a 405; and
    // the root "/" has no slash-less variant to probe.
    var r = Router.init(testing.allocator);
    defer r.deinit();
    try r.post("/x", hCreated);
    var buf: [1024]u8 = undefined;
    try expectStatus(runWire(&r, wire("GET", "/x/"), &buf), "404");
    try expectStatus(runWire(&r, wire("GET", "/"), &buf), "404");
    try expectStatus(runWire(&r, wire("POST", "/x/"), &buf), "308"); // control
}

test "fallbacks run the DEEPEST enclosing group's middleware" {
    // `groupFor`: "the deepest group (by prefix length) whose prefix is a
    // segment-boundary prefix of `path`" — a 404 under /api/v1 must pass
    // /api/v1's own middleware (V, inside G), not only /api's.
    var trace: Trace = .{};
    var r = Router.init(testing.allocator);
    defer r.deinit();
    r.state = &trace;
    const api = try r.group("/api");
    try api.use(.{ .run = mwG });
    const v1 = try api.group("/v1");
    try v1.use(.{ .run = mwV });
    try v1.get("/ok", hTrace);
    try api.get("/top", hTrace);
    var buf: [1024]u8 = undefined;
    trace = .{};
    try expectStatus(runWire(&r, wire("GET", "/api/v1/missing"), &buf), "404");
    try testing.expectEqualStrings("GVvg", trace.get());
    trace = .{};
    try expectStatus(runWire(&r, wire("GET", "/api/missing"), &buf), "404");
    try testing.expectEqualStrings("Gg", trace.get());
}

fn hOneCapture(ctx: *Ctx) anyerror!void {
    // Only the winning branch's capture may be live (F7).
    try testing.expectEqual(@as(usize, 1), ctx.params.len);
    try testing.expectEqual(@as(?[]const u8, null), ctx.params.get("p"));
    try ctx.res.writeAll(ctx.params.get("w").?);
}

test "backtracking out of an ENTERED param branch drops its capture (F7, past the F4 pruning)" {
    // The F7 test above stopped reaching the param branch once F4's
    // `min_reach` pruning landed ("/x/:p/a/end" needs two more segments,
    // "/x/A/B" has one). Here the param child IS reachable by length
    // ("/x/:p/a" needs exactly one more), is entered, captures p = "A",
    // fails on "B", and must leave `params` as it found it before the
    // wildcard sibling captures.
    var r = Router.init(testing.allocator);
    defer r.deinit();
    try r.get("/x/:p/a", hHello);
    try r.get("/x/*w", hOneCapture);
    var buf: [1024]u8 = undefined;
    try testing.expectEqualStrings("A/B", bodyOf(runWire(&r, wire("GET", "/x/A/B"), &buf)));
}

fn hNamePrefix(ctx: *Ctx) anyerror!void {
    try testing.expectEqual(@as(?[]const u8, null), ctx.params.get("user"));
    try ctx.res.writeAll(ctx.params.get("user_id").?);
}

test "Params.get matches the whole name, not a prefix of it" {
    // `get`: "value of the NAMED :param" — `user` is not `user_id`.
    var r = Router.init(testing.allocator);
    defer r.deinit();
    try r.get("/u/:user_id", hNamePrefix);
    var buf: [1024]u8 = undefined;
    try testing.expectEqualStrings("42", bodyOf(runWire(&r, wire("GET", "/u/42"), &buf)));
}

// ── With / any / Mount / per-group fallbacks (parity with chi, 2026-10-07) ───

test "with: inline middleware for one route, after routes exist, never on a fallback" {
    var trace: Trace = .{};
    var r = Router.init(testing.allocator);
    defer r.deinit();
    r.state = &trace;
    try r.use(.{ .run = mwA });
    try r.get("/open", hTrace);
    // `with` after a route is fine: it changes no other route's chain.
    const gated = try r.with(&.{ .{ .run = mwG }, .{ .run = mwV } });
    try gated.get("/admin", hTrace);
    try (try gated.with(&.{.{ .run = mwB }})).get("/admin/deep", hTrace);

    var buf: [1024]u8 = undefined;
    _ = runWire(&r, wire("GET", "/admin"), &buf);
    try testing.expectEqualStrings("AGVHvga", trace.get());
    trace = .{};
    _ = runWire(&r, wire("GET", "/admin/deep"), &buf);
    try testing.expectEqualStrings("AGVBHbvga", trace.get());
    trace = .{};
    _ = runWire(&r, wire("GET", "/open"), &buf);
    try testing.expectEqualStrings("AHa", trace.get());
    // A 405 on the inline route's path and a 404 run the router chain only.
    trace = .{};
    try expectStatus(runWire(&r, wire("POST", "/admin"), &buf), "405");
    try testing.expectEqualStrings("Aa", trace.get());
    trace = .{};
    try expectStatus(runWire(&r, wire("GET", "/nope"), &buf), "404");
    try testing.expectEqualStrings("Aa", trace.get());
    // Router-level `use` is still frozen by a route added through `with`.
    try testing.expectError(error.RoutesAlreadyRegistered, r.use(.{ .run = mwB }));
}

test "with under a group: the group's prefix and chain, plus the inline middleware" {
    var trace: Trace = .{};
    var r = Router.init(testing.allocator);
    defer r.deinit();
    r.state = &trace;
    const api = try r.group("/api");
    try api.use(.{ .run = mwG });
    try (try api.with(&.{.{ .run = mwV }})).get("/x/:id", hTrace);

    var buf: [1024]u8 = undefined;
    try testing.expectEqualStrings("ok", bodyOf(runWire(&r, wire("GET", "/api/x/1"), &buf)));
    try testing.expectEqualStrings("GVHvg", trace.get());
    // The 405 under /api runs /api's chain, not the inline one.
    trace = .{};
    try expectStatus(runWire(&r, wire("PUT", "/api/x/1"), &buf), "405");
    try testing.expectEqualStrings("Gg", trace.get());
    try testing.expectEqualStrings("/api/x/:id", r.routes()[0].pattern);
}

test "any: every method at one pattern; a second registration is a duplicate" {
    var r = Router.init(testing.allocator);
    defer r.deinit();
    try r.any("/hook", hHello);
    var buf: [1024]u8 = undefined;
    inline for (.{ "GET", "POST", "PUT", "DELETE", "PATCH", "OPTIONS", "CONNECT", "TRACE", "QUERY" }) |m|
        try testing.expectEqualStrings("hello", bodyOf(runWire(&r, wire(m, "/hook"), &buf)));
    // Every standard method, not `.other`: an extension method is a 405
    // (chi), whose Allow names the standard ones.
    try testing.expectEqual(std.enums.values(http.Method).len - 1, r.routes().len);
    const purge = runWire(&r, wire("PURGE", "/hook"), &buf);
    try expectStatus(purge, "405");
    try expectHeaderLine(purge, "Allow: GET, HEAD, POST, PUT, DELETE, PATCH, OPTIONS, CONNECT, TRACE, QUERY");
    try testing.expectError(error.DuplicateRoute, r.post("/hook", hHello));
    const g = try r.group("/g");
    try g.any("/x", hHello);
    try testing.expectEqualStrings("hello", bodyOf(runWire(&r, wire("PATCH", "/g/x"), &buf)));
}

test "query: a QUERY route by name, named in Allow, apart from .other" {
    var r = Router.init(testing.allocator);
    defer r.deinit();
    try r.query("/search", hHello);
    const g = try r.group("/g");
    try g.query("/search", hHello);
    try r.add(.other, "/dav", hMethodToken);
    var buf: [1024]u8 = undefined;
    for ([_][]const u8{ "/search", "/g/search" }) |path| {
        var line: [128]u8 = undefined;
        const query = try std.mem.print(&line, "QUERY {s} HTTP/1.1\r\nHost: t\r\nContent-Length: 3\r\nConnection: close\r\n\r\nq=1", .{path});
        try testing.expectEqualStrings("hello", bodyOf(runWire(&r, query, &buf)));
        const get = try std.mem.print(&line, "GET {s} HTTP/1.1\r\nHost: t\r\nConnection: close\r\n\r\n", .{path});
        const refused = runWire(&r, get, &buf);
        try expectStatus(refused, "405");
        try expectHeaderLine(refused, "Allow: QUERY");
    }
    // Until 2026-12-25 QUERY was an extension method and came here.
    try expectStatus(runWire(&r, wire("QUERY", "/dav"), &buf), "405");
}

fn hMethodToken(ctx: *Ctx) anyerror!void {
    try ctx.res.writeAll(ctx.req.methodName());
}

test "an .other route serves every extension method; Allow never names it" {
    var r = Router.init(testing.allocator);
    defer r.deinit();
    try r.add(.other, "/dav", hMethodToken);
    try r.get("/dav", hMethodToken);
    var buf: [1024]u8 = undefined;
    try testing.expectEqualStrings("PROPFIND", bodyOf(runWire(&r, wire("PROPFIND", "/dav"), &buf)));
    try testing.expectEqualStrings("get", bodyOf(runWire(&r, wire("get", "/dav"), &buf)));
    try testing.expectEqualStrings("GET", bodyOf(runWire(&r, wire("GET", "/dav"), &buf)));
    const put = runWire(&r, wire("PUT", "/dav"), &buf);
    try expectStatus(put, "405");
    try expectHeaderLine(put, "Allow: GET, HEAD");
}

fn hNfSub(ctx: *Ctx) anyerror!void {
    ctx.res.setStatus(404);
    try ctx.res.writeAll("sub-nf");
}
fn hMnaSub(ctx: *Ctx) anyerror!void {
    ctx.res.setStatus(405);
    try ctx.res.writeAll("sub-mna");
}

test "mount: a built router under a prefix — routes, chains, groups, docs, fallbacks" {
    var trace: Trace = .{};
    var sub = Router.init(testing.allocator);
    try sub.use(.{ .run = mwB });
    try sub.get("/", hTrace);
    try sub.addDoc(.get, "/users/:id", hUser, .{ .summary = "user" });
    const v = try sub.group("/v1");
    try v.use(.{ .run = mwV });
    try v.get("/things", hTrace);
    try (try sub.with(&.{.{ .run = mwG }})).post("/things", hTrace);
    sub.not_found = hNfSub;
    sub.method_not_allowed = hMnaSub;

    var r = Router.init(testing.allocator);
    defer r.deinit();
    r.state = &trace;
    try r.use(.{ .run = mwA });
    try r.get("/", hRoot);
    try r.mount("/api", &sub);
    // A snapshot: the sub-router can go away, and later additions to it
    // are not served by `r`.
    sub.deinit();

    var buf: [1024]u8 = undefined;
    _ = runWire(&r, wire("GET", "/api/"), &buf);
    try testing.expectEqualStrings("ABHba", trace.get());
    trace = .{};
    _ = runWire(&r, wire("GET", "/api/v1/things"), &buf);
    try testing.expectEqualStrings("ABVHvba", trace.get());
    trace = .{};
    _ = runWire(&r, wire("POST", "/things"), &buf);
    try testing.expectEqualStrings("Aa", trace.get()); // not mounted at the root
    trace = .{};
    _ = runWire(&r, wire("POST", "/api/things"), &buf);
    try testing.expectEqualStrings("ABGHgba", trace.get());
    try testing.expectEqualStrings("user=7", bodyOf(runWire(&r, wire("GET", "/api/users/7"), &buf)));
    // `/api` reaches the sub-router's "/" through the trailing-slash policy.
    try expectStatus(runWire(&r, wire("GET", "/api"), &buf), "301");

    // The sub-router's overrides answer under its prefix, behind its chain.
    trace = .{};
    try testing.expectEqualStrings("sub-nf", bodyOf(runWire(&r, wire("GET", "/api/nope"), &buf)));
    try testing.expectEqualStrings("ABba", trace.get());
    try testing.expectEqualStrings("sub-mna", bodyOf(runWire(&r, wire("DELETE", "/api/users/7"), &buf)));
    try testing.expectEqualStrings("sub-nf", bodyOf(runWire(&r, wire("GET", "/api/v1/nope"), &buf)));
    // ... and only there.
    try testing.expectEqualStrings("Not Found\n", bodyOf(runWire(&r, wire("GET", "/nope"), &buf)));
    try testing.expectEqualStrings("Method Not Allowed\n", bodyOf(runWire(&r, wire("DELETE", "/"), &buf)));

    const rs = r.routes();
    try testing.expectEqual(@as(usize, 5), rs.len);
    try testing.expectEqualStrings("/api/users/:id", rs[2].pattern);
    try testing.expectEqualStrings("user", rs[2].doc.?.summary.?);
    try testing.expectEqualStrings("/api/v1/things", rs[3].pattern);
}

test "mount: under a group, at the root, nested, and the refusals" {
    var trace: Trace = .{};
    var leaf = Router.init(testing.allocator);
    defer leaf.deinit();
    try leaf.get("/x", hTrace);
    var mid = Router.init(testing.allocator);
    defer mid.deinit();
    try mid.use(.{ .run = mwV });
    try mid.mount("/leaf", &leaf);

    var r = Router.init(testing.allocator);
    defer r.deinit();
    r.state = &trace;
    const g = try r.group("/g");
    try g.use(.{ .run = mwG });
    try g.mount("/mid", &mid);
    try r.mount("/", &leaf);

    var buf: [1024]u8 = undefined;
    _ = runWire(&r, wire("GET", "/g/mid/leaf/x"), &buf);
    try testing.expectEqualStrings("GVHvg", trace.get());
    trace = .{};
    try testing.expectEqualStrings("ok", bodyOf(runWire(&r, wire("GET", "/x"), &buf)));

    try testing.expectError(error.SelfMount, r.mount("/self", &r));
    try testing.expectError(error.InvalidPrefix, r.mount("api", &leaf));
    try testing.expectError(error.InvalidPrefix, r.mount("/api/", &leaf));
    // A route the mount would add already exists.
    try testing.expectError(error.DuplicateRoute, r.mount("/", &leaf));
}

test "group overrides: the deepest group with a not_found wins; inline groups never scope one" {
    var r = Router.init(testing.allocator);
    defer r.deinit();
    const api = try r.group("/api");
    api.not_found = hNfSub;
    const v1 = try api.group("/v1");
    try v1.get("/a", hHello);
    const v2 = try api.group("/v2");
    v2.not_found = hNfCustom;
    try v2.get("/a", hHello);
    const inl = try r.with(&.{});
    inl.not_found = hNfCustom; // ignored: an inline group scopes no path
    try inl.get("/b", hHello);

    var buf: [1024]u8 = undefined;
    try testing.expectEqualStrings("sub-nf", bodyOf(runWire(&r, wire("GET", "/api/v1/zz"), &buf)));
    try testing.expectEqualStrings("custom-nf", bodyOf(runWire(&r, wire("GET", "/api/v2/zz"), &buf)));
    try testing.expectEqualStrings("Not Found\n", bodyOf(runWire(&r, wire("GET", "/zz"), &buf)));
}

fn runWireHost(hr: *HostRouter, bytes: []const u8, out_buf: []u8) []const u8 {
    var in: Reader = .fixed(bytes);
    var out: Writer = .fixed(out_buf);
    var head_buf: [2048]u8 = undefined;
    var request_body_buf: [256]u8 = undefined;
    var response_body_buf: [512]u8 = undefined;
    var chunk_buf: [128]u8 = undefined;
    http.Server.serveStream(.{ .handler = hr.handler(), .context = hr, .server_name = null }, &in, &out, .{
        .head = &head_buf,
        .request_body = &request_body_buf,
        .response_body = &response_body_buf,
        .chunk = &chunk_buf,
    });
    return out.buffered();
}

fn hostWire(comptime host: []const u8) []const u8 {
    return "GET /x HTTP/1.1\r\nHost: " ++ host ++ "\r\nConnection: close\r\n\r\n";
}

fn hA(ctx: *Ctx) anyerror!void {
    try ctx.res.writeAll("A");
}
fn hB(ctx: *Ctx) anyerror!void {
    try ctx.res.writeAll("B");
}
fn hC(ctx: *Ctx) anyerror!void {
    try ctx.res.writeAll("C");
}
fn hD(ctx: *Ctx) anyerror!void {
    try ctx.res.writeAll("D");
}

test "HostRouter: exact > longest wildcard > default > not_found; port, case, trailing dot" {
    var ra = Router.init(testing.allocator);
    defer ra.deinit();
    try ra.get("/x", hA);
    var rb = Router.init(testing.allocator);
    defer rb.deinit();
    try rb.get("/x", hB);
    var rc = Router.init(testing.allocator);
    defer rc.deinit();
    try rc.get("/x", hC);
    var rd = Router.init(testing.allocator);
    defer rd.deinit();
    try rd.get("/x", hD);

    var hr = HostRouter.init(testing.allocator);
    defer hr.deinit();
    try hr.map("api.example.com", &ra);
    try hr.map("*.example.com", &rb);
    try hr.map("*.eu.example.com", &rc);
    try hr.map("[::1]", &rd);

    var buf: [1024]u8 = undefined;
    try testing.expectEqualStrings("A", bodyOf(runWireHost(&hr, hostWire("api.example.com"), &buf)));
    try testing.expectEqualStrings("A", bodyOf(runWireHost(&hr, hostWire("API.Example.COM:8443"), &buf)));
    try testing.expectEqualStrings("A", bodyOf(runWireHost(&hr, hostWire("api.example.com."), &buf)));
    try testing.expectEqualStrings("B", bodyOf(runWireHost(&hr, hostWire("www.example.com"), &buf)));
    try testing.expectEqualStrings("B", bodyOf(runWireHost(&hr, hostWire("a.b.example.com"), &buf)));
    try testing.expectEqualStrings("C", bodyOf(runWireHost(&hr, hostWire("x.eu.example.com"), &buf)));
    // The wildcard needs at least one more label.
    try expectStatus(runWireHost(&hr, hostWire("example.com"), &buf), "404");
    try expectStatus(runWireHost(&hr, hostWire("badexample.com"), &buf), "404");
    try testing.expectEqualStrings("D", bodyOf(runWireHost(&hr, hostWire("[::1]:8080"), &buf)));

    hr.default = &rc;
    try testing.expectEqualStrings("C", bodyOf(runWireHost(&hr, hostWire("other.org"), &buf)));
    try testing.expectEqual(@as(?*Router, &rc), hr.routerFor(null));

    try testing.expectError(error.DuplicateHost, hr.map("API.example.com", &rb));
    try testing.expectError(error.DuplicateHost, hr.map("*.Example.com", &ra));
    inline for (.{ "", "*.", "a*.b", "a/b", "a:80", "**.x", "x.*", "[::1", "*.[::1]", "[a]b]" }) |bad|
        try testing.expectError(error.InvalidHost, hr.map(bad, &ra));
}

// ── in-segment patterns (chi's `{name}`, 2026-10-07) ─────────────────────────

fn hPat(ctx: *Ctx) anyerror!void {
    try ctx.res.writeAll(ctx.matchedPattern().?);
    for (ctx.params.entries[0..ctx.params.len]) |e| {
        try ctx.res.writeAll(" ");
        try ctx.res.writeAll(e.name);
        try ctx.res.writeAll("=");
        try ctx.res.writeAll(e.value);
    }
}

test "patterns: {name} is :name; captures split at the first literal, the last one at the suffix; never empty" {
    var r = Router.init(testing.allocator);
    defer r.deinit();
    try r.get("/files/{name}.{ext}", hPat);
    try r.get("/f/{a}--{b}", hPat);
    try r.get("/x/{id}suf", hPat);
    try r.get("/q/a{x}b{y}c", hPat);
    try r.get("/u/{id}", hPat);
    try r.get("/static/*", hPat);

    var buf: [1024]u8 = undefined;
    const cases = .{
        .{ "/files/a.b.c", "/files/{name}.{ext} name=a ext=b.c" },
        .{ "/f/a--b--c", "/f/{a}--{b} a=a b=b--c" },
        .{ "/x/asufsuf", "/x/{id}suf id=asuf" },
        .{ "/q/a1b2c", "/q/a{x}b{y}c x=1 y=2" },
        .{ "/q/a1b2cc", "/q/a{x}b{y}c x=1 y=2c" },
        .{ "/u/7", "/u/{id} id=7" },
        .{ "/static/a/b", "/static/* *=a/b" },
        .{ "/static/", "/static/* *=" },
    };
    inline for (cases) |c| try testing.expectEqualStrings(c[1], bodyOf(runWire(&r, wire("GET", c[0]), &buf)));
    // An empty capture is no match: chi would accept these (`name=`).
    inline for (.{ "/files/.b", "/files/a.", "/x/suf", "/q/abbc", "/f/--x" }) |miss|
        try expectStatus(runWire(&r, wire("GET", miss), &buf), "404");
    // `{id}` and `:id` are the same capture at the same position.
    try testing.expectError(error.DuplicateRoute, r.get("/u/:id", hPat));
    try testing.expectError(error.ParamNameConflict, r.get("/u/:other", hPat));
}

test "patterns: precedence static > pattern (longer literal prefix first) > param > wildcard, with backtracking" {
    var r = Router.init(testing.allocator);
    defer r.deinit();
    try r.get("/z/prefix", hPat);
    try r.get("/z/{id}", hPat);
    try r.get("/z/pre{id}", hPat);
    try r.get("/z/*rest", hPat);
    try r.get("/w/{a}.{b}", hPat);
    try r.get("/w/{a}.json", hPat);
    try r.get("/w/v{n}.json", hPat);
    // A pattern whose remainder fails backtracks to the param.
    try r.get("/b/{a}.{b}/end", hPat);
    try r.get("/b/{a}/x", hPat);

    var buf: [1024]u8 = undefined;
    const cases = .{
        .{ "/z/prefix", "/z/prefix" },
        .{ "/z/prez", "/z/pre{id} id=z" },
        .{ "/z/pre", "/z/{id} id=pre" },
        .{ "/z/abc", "/z/{id} id=abc" },
        .{ "/z/a/b", "/z/*rest rest=a/b" },
        .{ "/w/v2.json", "/w/v{n}.json n=2" },
        .{ "/w/a.b.json", "/w/{a}.json a=a.b" },
        .{ "/w/a.xml", "/w/{a}.{b} a=a b=xml" },
        .{ "/b/1.2/end", "/b/{a}.{b}/end a=1 b=2" },
        .{ "/b/1.2/x", "/b/{a}/x a=1.2" },
    };
    inline for (cases) |c| try testing.expectEqualStrings(c[1], bodyOf(runWire(&r, wire("GET", c[0]), &buf)));
    // Same shape, other names: the second could never match.
    try testing.expectError(error.ParamNameConflict, r.get("/w/{x}.{y}", hPat));
    try r.post("/w/{a}.{b}", hPat); // same pattern, another method
    // The 405 Allow unions every pattern candidate the path reaches.
    const got = runWire(&r, wire("DELETE", "/w/a.json"), &buf);
    try expectStatus(got, "405");
    try expectHeaderLine(got, "Allow: GET, HEAD, POST");
}

test "patterns: Static answers as Router does" {
    const routes = [_]StaticRoute{
        .{ .method = .get, .pattern = "/z/prefix" },
        .{ .method = .get, .pattern = "/z/{id}" },
        .{ .method = .get, .pattern = "/z/pre{id}" },
        .{ .method = .get, .pattern = "/w/{a}.{b}" },
        .{ .method = .get, .pattern = "/w/{a}.json" },
        .{ .method = .post, .pattern = "/w/v{n}.json" },
        .{ .method = .get, .pattern = "/s/*" },
    };
    const T = Static(&routes, .{});
    var p: Params = .{};
    try testing.expectEqual(Match{ .found = 2 }, T.match(.get, "/z/prez", &p));
    try testing.expectEqualStrings("z", p.get("id").?);
    try testing.expectEqual(Match{ .found = 4 }, T.match(.get, "/w/a.b.json", &p));
    try testing.expectEqualStrings("a.b", p.get("a").?);
    try testing.expectEqual(Match{ .found = 6 }, T.match(.get, "/s/x/y", &p));
    try testing.expectEqualStrings("x/y", p.get("*").?);
    // POST-only pattern: GET falls back to `{a}.json`.
    try testing.expectEqual(Match{ .found = 4 }, T.match(.get, "/w/v1.json", &p));
    try testing.expectEqual(Match{ .found = 5 }, T.match(.post, "/w/v1.json", &p));
}

test "PatternCaptures: every capture kind, in order" {
    var it: PatternCaptures = .init("/a/:id/{name}.{ext}/v{n}/{x}/*");
    for ([_][]const u8{ "id", "name", "ext", "n", "x", "*" }) |want| try testing.expectEqualStrings(want, it.next().?);
    try testing.expectEqual(@as(?[]const u8, null), it.next());
    var empty: PatternCaptures = .init("/");
    try testing.expectEqual(@as(?[]const u8, null), empty.next());
}

test {
    _ = @import("chi_oracle_test.zig");
    _ = @import("fuzz_test.zig");
}

// ── regexp constraints (chi's `{id:[0-9]+}`, 2026-10-07) ─────────────────────

test "constraints: {name:regexp} matches the whole capture, ahead of an unconstrained sibling" {
    var r = Router.init(testing.allocator);
    defer r.deinit();
    try r.get("/u/{id:[0-9]+}", hPat);
    try r.get("/u/{name}", hPat);
    try r.get("/f/{name:[a-z]+}.{ext:json|xml}", hPat);
    try r.get("/d/{date:[0-9]{4}-[0-9]{2}}", hPat);
    try r.get("/r/{x:a|b}", hPat);

    var buf: [1024]u8 = undefined;
    const cases = .{
        .{ "/u/123", "/u/{id:[0-9]+} id=123" },
        .{ "/u/12a", "/u/{name} name=12a" },
        .{ "/f/abc.json", "/f/{name:[a-z]+}.{ext:json|xml} name=abc ext=json" },
        .{ "/d/2026-10", "/d/{date:[0-9]{4}-[0-9]{2}} date=2026-10" },
        .{ "/r/a", "/r/{x:a|b} x=a" },
    };
    inline for (cases) |c| try testing.expectEqualStrings(c[1], bodyOf(runWire(&r, wire("GET", c[0]), &buf)));
    // The regexp is anchored at both ends (chi's `^a|b$` lets "ab" through).
    inline for (.{ "/f/abc.yaml", "/f/ab1.json", "/d/2026-1", "/r/ab", "/u/" }) |miss|
        try expectStatus(runWire(&r, wire("GET", miss), &buf), "404");
    try testing.expectError(error.InvalidConstraint, r.get("/x/{id:[0-9}", hPat));
    try testing.expectError(error.InvalidConstraint, r.get("/x/{id:(a}", hPat));
    // Same shape, another constraint: a different pattern, both allowed.
    try r.get("/u/{id:[a-f]+}x", hPat);
    try r.get("/u/{id:[0-9]+}x", hPat);
    try testing.expectEqualStrings("/u/{id:[a-f]+}x id=ab", bodyOf(runWire(&r, wire("GET", "/u/abx"), &buf)));
    try testing.expectEqualStrings("/u/{id:[0-9]+}x id=12", bodyOf(runWire(&r, wire("GET", "/u/12x"), &buf)));
    try testing.expectError(error.ParamNameConflict, r.get("/u/{other:[0-9]+}x", hPat));
}

test "constraints: Static compiles them at comptime and answers as Router does" {
    const routes = [_]StaticRoute{
        .{ .method = .get, .pattern = "/u/{id:[0-9]+}" },
        .{ .method = .get, .pattern = "/u/{name}" },
        .{ .method = .get, .pattern = "/f/{name}.{ext:json|xml}" },
    };
    const T = Static(&routes, .{});
    var p: Params = .{};
    try testing.expectEqual(Match{ .found = 0 }, T.match(.get, "/u/42", &p));
    try testing.expectEqual(Match{ .found = 1 }, T.match(.get, "/u/x42", &p));
    try testing.expectEqual(Match{ .found = 2 }, T.match(.get, "/f/a.xml", &p));
    try testing.expectEqual(Match.not_found, T.match(.get, "/f/a.txt", &p));
}

// ── tests asked for by the 2026-10-07 mutation run ───────────────────────────

test "patterns: a capture may start with its own delimiter — the search for the literal starts one byte in" {
    var r = Router.init(testing.allocator);
    defer r.deinit();
    try r.get("/files/{name}.{ext}", hPat);
    var buf: [1024]u8 = undefined;
    try testing.expectEqualStrings("/files/{name}.{ext} name=.b ext=c", bodyOf(runWire(&r, wire("GET", "/files/.b.c"), &buf)));
}

test "patterns: the longer literal prefix wins even against more literal bytes" {
    var r = Router.init(testing.allocator);
    defer r.deinit();
    try r.get("/w/{a}.json", hPat); // literal 5, prefix 0
    try r.get("/w/v{n}", hPat); // literal 1, prefix 1
    var buf: [1024]u8 = undefined;
    try testing.expectEqualStrings("/w/v{n} n=1.json", bodyOf(runWire(&r, wire("GET", "/w/v1.json"), &buf)));
    try testing.expectEqualStrings("/w/{a}.json a=x1", bodyOf(runWire(&r, wire("GET", "/w/x1.json"), &buf)));
}

test "constraints: a backslash escapes a brace inside the regexp" {
    var r = Router.init(testing.allocator);
    defer r.deinit();
    try r.get("/e/{x:a\\}}", hPat);
    var buf: [1024]u8 = undefined;
    try testing.expectEqualStrings("/e/{x:a\\}} x=a}", bodyOf(runWire(&r, wire("GET", "/e/a}"), &buf)));
}

test "mount: a group nested in a group of the sub-router keeps both prefixes" {
    var sub = Router.init(testing.allocator);
    defer sub.deinit();
    const v1 = try sub.group("/v1");
    const x = try v1.group("/x");
    try x.get("/y", hHello);
    var r = Router.init(testing.allocator);
    defer r.deinit();
    try r.mount("/api", &sub);
    try testing.expectEqualStrings("/api/v1/x/y", r.routes()[0].pattern);
    var buf: [1024]u8 = undefined;
    try testing.expectEqualStrings("hello", bodyOf(runWire(&r, wire("GET", "/api/v1/x/y"), &buf)));
}

test "HostRouter: a wildcard needs a label of its own — a host that IS the suffix does not match" {
    var ra = Router.init(testing.allocator);
    defer ra.deinit();
    try ra.get("/x", hA);
    var hr = HostRouter.init(testing.allocator);
    defer hr.deinit();
    try hr.map("*.example.com", &ra);
    try testing.expectEqual(@as(?*Router, null), hr.routerFor(".example.com"));
    try testing.expectEqual(@as(?*Router, &ra), hr.routerFor("a.example.com"));
}

// ── tests asked for by the 2026-10-07 review ────────────────────────────────

fn mwAuth(_: ?*anyopaque, ctx: *Ctx, next: Next) anyerror!void {
    _ = next;
    ctx.res.setStatus(401);
    try ctx.res.writeAll("auth");
}

test "review M1: a router mounted at a group's own prefix answers that prefix's fallbacks (no redirect leak)" {
    var sub = Router.init(testing.allocator);
    defer sub.deinit();
    try sub.use(.{ .run = mwAuth });
    try sub.get("/secret/", hHello);
    sub.not_found = hNfSub;
    var r = Router.init(testing.allocator);
    defer r.deinit();
    const api = try r.group("/api");
    try api.get("/open", hHello);
    try api.mount("/", &sub);

    var buf: [1024]u8 = undefined;
    // The trailing-slash redirect toward /api/secret/ runs the sub's gate.
    try expectStatus(runWire(&r, wire("GET", "/api/secret"), &buf), "401");
    // An unrouted path under /api is the sub's 404 behind its gate, too.
    try expectStatus(runWire(&r, wire("GET", "/api/nope"), &buf), "401");
    // A real route of the outer group is still served.
    try testing.expectEqualStrings("hello", bodyOf(runWire(&r, wire("GET", "/api/open"), &buf)));
}

test "review M2: a group prefix with a capture scopes fallbacks segment by segment" {
    var trace: Trace = .{};
    var r = Router.init(testing.allocator);
    defer r.deinit();
    r.state = &trace;
    const t = try r.group("/t/{tenant}");
    try t.use(.{ .run = mwG });
    t.not_found = hNfSub;
    try t.get("/items", hTrace);
    var buf: [1024]u8 = undefined;
    try testing.expectEqualStrings("sub-nf", bodyOf(runWire(&r, wire("GET", "/t/acme/nope"), &buf)));
    try testing.expectEqualStrings("Gg", trace.get());
    trace = .{};
    try expectStatus(runWire(&r, wire("POST", "/t/acme/items"), &buf), "405");
    try testing.expectEqualStrings("Gg", trace.get());
    // Not under the prefix: `/t/` with an empty tenant, `/tx/...`.
    try testing.expectEqualStrings("Not Found\n", bodyOf(runWire(&r, wire("GET", "/tx/acme"), &buf)));
}

test "review L2/L3: deeper than max_path_segments is refused; Host junk after ] or a non-numeric port routes nowhere" {
    try testing.expectError(error.InvalidPattern, validatePattern(strRepeat("/a", max_path_segments + 1)));
    try validatePattern(strRepeat("/a", max_path_segments));
    var ra = Router.init(testing.allocator);
    defer ra.deinit();
    var hr = HostRouter.init(testing.allocator);
    defer hr.deinit();
    try hr.map("[::1]", &ra);
    try hr.map("a.example.com", &ra);
    try testing.expectEqual(@as(?*Router, &ra), hr.routerFor("[::1]:8080"));
    try testing.expectEqual(@as(?*Router, null), hr.routerFor("[::1]evil"));
    try testing.expectEqual(@as(?*Router, null), hr.routerFor("a.example.com:xyz"));
    try testing.expectEqual(@as(?*Router, &ra), hr.routerFor("a.example.com:443"));
}

test "Scan: segment count and every segment end agree with a byte scan, all lengths 0..140" {
    // The chunk paths (4, 8, 16 bytes overlapping the end), the 64-byte
    // window and the `findScalar` fallback past it.
    var prng: std.Random.DefaultPrng = .init(0x5ca9);
    const rnd = prng.random();
    var buf: [140]u8 = undefined;
    for (0..buf.len + 1) |len| {
        for (0..40) |_| {
            const r = buf[0..len];
            const density = rnd.intRangeAtMost(u8, 1, 8);
            for (r) |*c| c.* = if (rnd.uintLessThan(u8, density) == 0) '/' else 'a';
            for ([_]bool{ false, true }) |extra| {
                var scan = Scan.init(r, extra);
                try testing.expectEqual(@as(u32, @intCast(1 + std.mem.count(u8, r, "/"))) + @intFromBool(extra), scan.remaining);
                var rest: []const u8 = r;
                while (true) {
                    const want = std.mem.findScalar(u8, rest, '/');
                    try testing.expectEqual(want, scan.slash(rest));
                    const cut = want orelse break;
                    scan = scan.after(cut);
                    rest = rest[cut + 1 ..];
                    try testing.expectEqual(@as(u32, @intCast(1 + std.mem.count(u8, rest, "/"))) + @intFromBool(extra), scan.remaining);
                }
            }
        }
    }
    try testing.expectEqual(@as(u32, 0), Scan.init(null, false).remaining);
    try testing.expectEqual(@as(u32, 1), Scan.init(null, true).remaining);
}

test "extra: the virtual trailing-slash segment costs no depth - a route at max_path_segments keeps its redirect (Router and Static)" {
    // "/a" x 255 + "/" is 256 segments: the deepest legal route. GET of its
    // slashless form probes it with the virtual "" segment, which used to be
    // charged one level of the depth budget -- 257 > max_path_segments, no redirect.
    const pat: []const u8 = strRepeat("/a", max_path_segments - 1) ++ "/";
    const bare = strRepeat("/a", max_path_segments - 1);
    var r = Router.init(testing.allocator);
    defer r.deinit();
    try r.get(pat, hRoot);
    var buf: [2048]u8 = undefined;
    const out = try dispatchRawGet(&r, bare, &buf);
    try testing.expect(std.mem.startsWith(u8, out, "HTTP/1.1 301 "));
    try testing.expect(std.mem.find(u8, out, "Location: " ++ bare ++ "/\r\n") != null);

    const S = Static(&.{.{ .method = .get, .pattern = pat }}, .{});
    try testing.expectEqual(S.SlashVariant.add_slash, S.trailingSlashVariant(.get, bare).?);
    var p: Params = .{};
    try testing.expectEqual(Match{ .found = 0 }, S.match(.get, pat, &p));
}

// ── audit 2026-10-25: tests asked for by mutation survivors ─────────────────

test "Scan: a 63-byte segment (step 64), slashes at bytes 61..65 (the window edge)" {
    var buf: [80]u8 = undefined;
    for (61..66) |first| {
        @memset(&buf, 'a');
        buf[first] = '/';
        buf[first + 8] = '/';
        const r: []const u8 = &buf;
        var scan = Scan.init(r, false);
        try testing.expectEqual(@as(u32, 3), scan.remaining);
        try testing.expectEqual(@as(?usize, first), scan.slash(r));
        scan = scan.after(first);
        const rest = r[first + 1 ..];
        try testing.expectEqual(@as(u32, 2), scan.remaining);
        try testing.expectEqual(@as(?usize, 7), scan.slash(rest));
        scan = scan.after(7);
        try testing.expectEqual(@as(u32, 1), scan.remaining);
        try testing.expectEqual(@as(?usize, null), scan.slash(rest[8..]));
    }
}

test "trailing-slash probe reaches a route through :param and in-segment pattern children" {
    var r = Router.init(testing.allocator);
    defer r.deinit();
    try r.get("/u/:id/", hRoot);
    try r.post("/u/:id/", hRoot);
    try r.get("/f/{n}.{e}/", hRoot);
    var buf: [1024]u8 = undefined;

    const got = runWire(&r, wire("GET", "/u/5"), &buf);
    try expectStatus(got, "301");
    try expectHeaderLine(got, "Location: /u/5/");
    try expectStatus(runWire(&r, wire("HEAD", "/u/5"), &buf), "301");
    try expectStatus(runWire(&r, wire("POST", "/u/5"), &buf), "308");
    const got2 = runWire(&r, wire("GET", "/f/a.b"), &buf);
    try expectStatus(got2, "301");
    try expectHeaderLine(got2, "Location: /f/a.b/");

    const S = Static(&.{
        .{ .method = .get, .pattern = "/u/:id/" },
        .{ .method = .get, .pattern = "/f/{n}.{e}/" },
    }, .{});
    try testing.expectEqual(S.SlashVariant.add_slash, S.trailingSlashVariant(.get, "/u/5").?);
    try testing.expectEqual(S.SlashVariant.add_slash, S.trailingSlashVariant(.get, "/f/a.b").?);
}

test "Static: params reset per call, a path not starting with '/' matches nothing, trailingSlashVariant edge inputs" {
    const S = Static(&static_demo, .{});
    var p: Params = .{};
    p.push("zz", "stale");
    try testing.expectEqual(Match{ .found = 0 }, S.match(.get, "/users/new", &p));
    try testing.expectEqual(@as(usize, 0), p.len);
    try testing.expectEqual(Match.not_found, S.match(.get, "Xusers/42", &p));
    try testing.expectEqual(Match.not_found, S.match(.get, "users/42", &p));
    try testing.expectEqual(@as(?S.SlashVariant, null), S.trailingSlashVariant(.get, "Xdir"));
    try testing.expectEqual(@as(?S.SlashVariant, null), S.trailingSlashVariant(.get, "/"));
    // "/users" exists (POST), "/users/" with PUT would redirect nowhere useful.
    try testing.expectEqual(@as(?S.SlashVariant, null), S.trailingSlashVariant(.put, "/users/"));
    // The first_match posture too.
    const F = Static(&static_demo, .{ .method_precedence = .first_match });
    var q: Params = .{};
    const m = F.match(.put, "/users", &q);
    try testing.expect(m == .method_not_allowed);
    try testing.expect(m.method_not_allowed.has(.post));
    try testing.expect(!m.method_not_allowed.has(.get));
}

test "first_match: a wildcard captures the whole remainder (Router and Static)" {
    var r = Router.init(testing.allocator);
    defer r.deinit();
    r.method_precedence = .first_match;
    try r.get("/static/*path", hWildPath);
    var buf: [1024]u8 = undefined;
    try testing.expectEqualStrings("w=css/a.css", bodyOf(runWire(&r, wire("GET", "/static/css/a.css"), &buf)));
    const S = Static(&static_demo, .{ .method_precedence = .first_match });
    var p: Params = .{};
    try testing.expectEqual(Match{ .found = 4 }, S.match(.get, "/static/css/a.css", &p));
    try testing.expectEqualStrings("css/a.css", p.get("path").?);
}

test "fallback scoping: a group without routes scopes nothing; deeper nesting beats a later flat group; a root mount does not beat a prefixed group; a capture needs a non-empty segment" {
    var trace: Trace = .{};
    var buf: [1024]u8 = undefined;
    {
        var r = Router.init(testing.allocator);
        defer r.deinit();
        r.state = &trace;
        const empty = try r.group("/empty");
        try empty.use(.{ .run = mwG });
        try r.get("/x", hTrace);
        trace = .{};
        try expectStatus(runWire(&r, wire("GET", "/empty/foo"), &buf), "404");
        try testing.expectEqualStrings("", trace.get());
    }
    {
        // Both groups have prefix /a/b (two segments); the nested one is
        // shallower in the list but deeper in the tree, the flat one comes later.
        var r = Router.init(testing.allocator);
        defer r.deinit();
        r.state = &trace;
        const ga = try r.group("/a");
        const gab = try ga.group("/b");
        try gab.use(.{ .run = mwV });
        try gab.get("/ok", hTrace);
        const gc = try r.group("/a/b");
        try gc.use(.{ .run = mwG });
        try gc.get("/ok2", hTrace);
        trace = .{};
        try expectStatus(runWire(&r, wire("GET", "/a/b/missing"), &buf), "404");
        try testing.expectEqualStrings("Vv", trace.get());
    }
    {
        var sub = Router.init(testing.allocator);
        defer sub.deinit();
        try sub.use(.{ .run = mwV });
        try sub.get("/z", hTrace);
        var r = Router.init(testing.allocator);
        defer r.deinit();
        r.state = &trace;
        const api = try r.group("/api");
        try api.use(.{ .run = mwG });
        try api.get("/y", hTrace);
        try r.mount("/", &sub);
        trace = .{};
        try expectStatus(runWire(&r, wire("GET", "/api/missing"), &buf), "404");
        try testing.expectEqualStrings("Gg", trace.get());
        trace = .{};
        try expectStatus(runWire(&r, wire("GET", "/elsewhere"), &buf), "404");
        try testing.expectEqualStrings("Vv", trace.get());
    }
    {
        var r = Router.init(testing.allocator);
        defer r.deinit();
        r.state = &trace;
        const t = try r.group("/t/:id");
        try t.use(.{ .run = mwG });
        try t.get("/x", hTrace);
        trace = .{};
        try expectStatus(runWire(&r, wire("GET", "/t/"), &buf), "404");
        try testing.expectEqualStrings("", trace.get());
        trace = .{};
        try expectStatus(runWire(&r, wire("GET", "/t/5/zz"), &buf), "404");
        try testing.expectEqualStrings("Gg", trace.get());
    }
}

test "an inline group's not_found is ignored for a group nested in it; a mounted sub-router's group overrides travel" {
    var buf: [1024]u8 = undefined;
    {
        var r = Router.init(testing.allocator);
        defer r.deinit();
        const inl = try r.with(&.{});
        inl.not_found = hNfCustom;
        const g = try inl.group("/p");
        try g.get("/x", hRoot);
        try testing.expectEqualStrings("Not Found\n", bodyOf(runWire(&r, wire("GET", "/p/zzz"), &buf)));
    }
    {
        var sub = Router.init(testing.allocator);
        defer sub.deinit();
        const sg = try sub.group("/g");
        sg.not_found = hNfCustom;
        sg.method_not_allowed = hMnaCustom;
        try sg.get("/x", hRoot);
        var r = Router.init(testing.allocator);
        defer r.deinit();
        try r.mount("/m", &sub);
        try testing.expectEqualStrings("custom-nf", bodyOf(runWire(&r, wire("GET", "/m/g/nope"), &buf)));
        try testing.expectEqualStrings("custom-mna", bodyOf(runWire(&r, wire("POST", "/m/g/x"), &buf)));
    }
}

test "insert re-checks the full prefixed pattern: empty interior segment, repeated capture, capture cap" {
    {
        var r = Router.init(testing.allocator);
        defer r.deinit();
        const g = try r.group("/a//b");
        try testing.expectError(error.InvalidPattern, g.get("/x", hRoot));
    }
    {
        var r = Router.init(testing.allocator);
        defer r.deinit();
        const g = try r.group("/:a");
        try testing.expectError(error.DuplicateParamName, g.get("/:a", hRoot));
    }
    {
        // Exactly max_params captures: accepted, whole or split over a prefix.
        var r = Router.init(testing.allocator);
        defer r.deinit();
        try r.get("/:a/:b/:c/:d/:e/:f/:g/:h", hRoot);
        var r2 = Router.init(testing.allocator);
        defer r2.deinit();
        const g8 = try r2.group("/:r1/:r2/:r3/:r4");
        try g8.get("/:s1/:s2/:s3/:s4", hRoot);
        var r3 = Router.init(testing.allocator);
        defer r3.deinit();
        const g9 = try r3.group("/:p1/:p2/:p3/:p4/:p5");
        try testing.expectError(error.TooManyParams, g9.get("/:q1/:q2/:q3/:q4", hRoot));
    }
}

test "samePatternShape: a pattern and the same pattern plus one more capture are different shapes; ':' inside a constraint" {
    var r = Router.init(testing.allocator);
    defer r.deinit();
    try r.get("/x/{a}-", hRoot);
    try r.get("/x/{a}-{b}", hRoot);
    var buf: [1024]u8 = undefined;
    try expectStatus(runWire(&r, wire("GET", "/x/p-q"), &buf), "200");
    try expectStatus(runWire(&r, wire("GET", "/x/p-"), &buf), "200");
    // A constrained and an unconstrained capture are different shapes too.
    try r.get("/c/{a:[0-9]+}.x", hRoot);
    try r.get("/c/{a}.x", hRoot);
    // The name ends at the FIRST ':'; a ':' inside the regexp stays in it.
    try r.get("/k/{k:[a-b:]+}", hRoot);
    try expectStatus(runWire(&r, wire("GET", "/k/a:b"), &buf), "200");
    try expectStatus(runWire(&r, wire("GET", "/k/c"), &buf), "404");
    try testing.expectError(error.InvalidPattern, validatePattern("/{a{b}}"));
}

test "HostRouter: '[]' is no host, a trailing dot is dropped when mapping, tab-padded Host, exact and wildcard may share a spelling; normalizeHost/isPort edges" {
    var hr = HostRouter.init(testing.allocator);
    defer hr.deinit();
    var ra = Router.init(testing.allocator);
    defer ra.deinit();
    var rb = Router.init(testing.allocator);
    defer rb.deinit();
    try testing.expectError(error.InvalidHost, hr.map("[]", &ra));
    try hr.map("example.com.", &ra);
    try testing.expectEqual(@as(?*Router, &ra), hr.routerFor("example.com"));
    try testing.expectEqual(@as(?*Router, &ra), hr.routerFor("\texample.com\t"));
    try hr.map(".example.com", &ra);
    try hr.map("*.example.com", &rb);
    try testing.expectEqualStrings("a:b", normalizeHost("a:b:80"));
    try testing.expectEqualStrings(".", normalizeHost("."));
    try testing.expectEqualStrings("a:", normalizeHost("a:"));
    try testing.expectEqualStrings("[::1]80", normalizeHost("[::1]80"));
    try testing.expect(!isPort(":"));
    try testing.expect(isPort(":8"));
}

const long_routes = [_]StaticRoute{
    .{ .method = .get, .pattern = "/" ++ strRepeat("a", 62) ++ "/:p" },
    .{ .method = .post, .pattern = "/" ++ strRepeat("a", 62) ++ "/:p" },
    .{ .method = .get, .pattern = "/" ++ strRepeat("b", 63) ++ "/:p/z/" },
    .{ .method = .get, .pattern = "/" ++ strRepeat("c", 64) ++ "/*w" },
    .{ .method = .put, .pattern = "/:p/" ++ strRepeat("d", 70) },
    .{ .method = .get, .pattern = "/q/{n}.{e}/" ++ strRepeat("e", 61) },
};

test "Static and Router agree on long paths (segments around the 64-byte window) and on the trailing-slash probe" {
    const pool = [_][]const u8{
        strRepeat("a", 62), strRepeat("b", 63), strRepeat("c", 64), strRepeat("d", 70), strRepeat("e", 61),
        "v",                strRepeat("v", 70), "n.e",              "z",                "",
        "q",                "w",
    };
    const methods = [_]http.Method{ .get, .post, .head, .put, .delete };
    var r = Router.init(testing.allocator);
    defer r.deinit();
    for (long_routes) |rt| try r.add(rt.method, rt.pattern, hRoot);
    var hits: usize = 0;
    inline for (.{ MethodPrecedence.backtrack, MethodPrecedence.first_match }) |prec| {
        const S = Static(&long_routes, .{ .method_precedence = prec });
        var prng: std.Random.DefaultPrng = .init(0x10a6);
        const rng = prng.random();
        var buf: [1024]u8 = undefined;
        for (0..6000) |_| {
            var w: std.Io.Writer = .fixed(&buf);
            for (0..1 + rng.uintLessThan(usize, 4)) |_| {
                w.writeByte('/') catch unreachable;
                w.writeAll(pool[rng.uintLessThan(usize, pool.len)]) catch unreachable;
            }
            const path = w.buffered();
            for (methods) |m| {
                var ps: Params = .{};
                const got = S.match(m, path, &ps);
                var pr: Params = .{};
                var allow_bits: AllowSet = .empty;
                var want: ?[]const u8 = null;
                switch (prec) {
                    .backtrack => if (matchRecMethod(&r.root, path[1..], &pr, m, &allow_bits)) |n| {
                        want = endpointFor(n, m).?.pattern;
                    },
                    .first_match => if (matchRec(&r.root, path[1..], false, &pr)) |n| {
                        if (endpointFor(n, m)) |ep| want = ep.pattern else allow_bits = n.allow_bits;
                    },
                }
                errdefer std.debug.print("long: {s} {s} ({s})\n", .{ @tagName(m), path, @tagName(prec) });
                if (want) |wp| {
                    try testing.expect(got == .found);
                    try testing.expectEqualStrings(wp, long_routes[got.found].pattern);
                    try testing.expectEqual(pr.len, ps.len);
                    for (pr.entries[0..pr.len], ps.entries[0..ps.len]) |a, b| {
                        try testing.expectEqualStrings(a.name, b.name);
                        try testing.expectEqualStrings(a.value, b.value);
                    }
                    hits += 1;
                } else if (allow_bits.count() != 0) {
                    try testing.expect(got == .method_not_allowed);
                    try testing.expectEqual(allow_bits, got.method_not_allowed.bits);
                } else {
                    try testing.expectEqual(Match.not_found, got);
                }

                // The trailing-slash probe, as `Router.tryRedirect` runs it.
                var probe: Params = .{};
                const want_variant: ?S.SlashVariant = blk: {
                    if (path.len > 1 and path[path.len - 1] == '/') {
                        const n = matchRec(&r.root, path[1 .. path.len - 1], false, &probe) orelse break :blk null;
                        break :blk if (endpointFor(n, m) != null) .drop_slash else null;
                    }
                    const n = matchRec(&r.root, path[1..], true, &probe) orelse break :blk null;
                    break :blk if (endpointFor(n, m) != null) .add_slash else null;
                };
                try testing.expectEqual(want_variant, S.trailingSlashVariant(m, path));
            }
        }
    }
    // A table nothing matches would pass vacuously.
    try testing.expect(hits > 50);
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

test "no-panic sweep R-1: an absolute-form target routes by its path, in every normalize_path posture" {
    for ([_]NormalizePath{ .remove_dot_segments, .reject_non_canonical, .off }) |np| {
        var r = Router.init(testing.allocator);
        defer r.deinit();
        r.normalize_path = np;
        try r.get("/users/:id", hUser);
        var buf: [1024]u8 = undefined;
        const got = runWire(&r, wire("GET", "http://t/users/7"), &buf);
        try expectStatus(got, "200");
        try testing.expectEqualStrings("user=7", bodyOf(got));
    }
}

fn hPathEcho(ctx: *Ctx) anyerror!void {
    try ctx.res.writeAll(ctx.req.path);
}

test "no-panic sweep R-2: dispatch hands req.path back as the caller passed it" {
    const W = struct {
        var same_ptr: ?bool = null;
        fn handle(req: *http.Server.Request, rw: *http.Server.ResponseWriter) anyerror!void {
            const before = req.path;
            const rr: *Router = @ptrCast(@alignCast(req.context.?));
            try rr.dispatch(req, rw);
            same_ptr = req.path.ptr == before.ptr and req.path.len == before.len;
        }
    };
    var r = Router.init(testing.allocator);
    defer r.deinit();
    try r.get("/b", hPathEcho);
    var in: Reader = .fixed(wire("GET", "/a/../b"));
    var out_buf: [1024]u8 = undefined;
    var out: Writer = .fixed(&out_buf);
    var head_buf: [2048]u8 = undefined;
    var request_body_buf: [256]u8 = undefined;
    var response_body_buf: [512]u8 = undefined;
    var chunk_buf: [128]u8 = undefined;
    http.Server.serveStream(.{ .handler = W.handle, .context = &r, .server_name = null }, &in, &out, .{
        .head = &head_buf,
        .request_body = &request_body_buf,
        .response_body = &response_body_buf,
        .chunk = &chunk_buf,
    });
    // The handler saw the normalized path; the caller got its own back
    // (dispatch had pointed it into its own, dead, normalize buffer).
    try expectStatus(out.buffered(), "200");
    try testing.expectEqualStrings("/b", bodyOf(out.buffered()));
    try testing.expectEqual(@as(?bool, true), W.same_ptr);
}

// ── mutation run 2026-11-07: tests asked for by survivors, and hostile-input checks ──

/// `dispatch` with a hand-built Request whose `target` and `path` are exactly
/// as given: a caller driving `Router` without `http.Server` in front.
fn dispatchDirect(r: *Router, method: http.Method, target: []const u8, path: []const u8, out_buf: []u8) ![]const u8 {
    var in: Reader = .fixed("GET / HTTP/1.1\r\nHost: t\r\n\r\n");
    var head_buf: [512]u8 = undefined;
    const head = try http.h1.RequestHead.parse(try http.h1.readHead(&in, &head_buf));
    var body_scratch: [64]u8 = undefined;
    var body: http.Server.RequestBody = .init(&head, &in, &body_scratch);
    var req: http.Server.Request = .{
        .method = method,
        .target = target,
        .path = path,
        .query = "",
        .head = head,
        .body = &body,
        .context = r,
    };
    var out: Writer = .fixed(out_buf);
    var response_body_buf: [256]u8 = undefined;
    var chunk_buf: [64]u8 = undefined;
    var rw: http.Server.ResponseWriter = .init(&out, &response_body_buf, &chunk_buf, .{});
    try r.dispatch(&req, &rw);
    try rw.end();
    return out.buffered();
}

fn hMutA(ctx: *Ctx) anyerror!void {
    try ctx.res.writeAll("A");
}
fn hMutB(ctx: *Ctx) anyerror!void {
    try ctx.res.writeAll("B");
}
fn hNameLen(ctx: *Ctx) anyerror!void {
    var b: [16]u8 = undefined;
    try ctx.res.writeAll(std.fmt.bufPrint(&b, "{d}", .{ctx.params.get("name").?.len}) catch unreachable);
}

test "direct caller: an origin-form target is routed raw, an empty path or target is a 404 or the path, never a panic" {
    for ([_]NormalizePath{ .remove_dot_segments, .reject_non_canonical, .off }) |np| {
        var r = Router.init(testing.allocator);
        defer r.deinit();
        r.normalize_path = np;
        try r.get("/raw", hS);
        try r.get("/x", hRoot);
        var buf: [1024]u8 = undefined;
        // Nothing to route.
        try expectStatus(try dispatchDirect(&r, .get, "", "", &buf), "404");
        // No target to recover a raw path from: the path is all there is.
        try expectStatus(try dispatchDirect(&r, .get, "", "/x", &buf), "200");
        // The two postures that work from the raw target ignore a stale `req.path`.
        if (np != .reject_non_canonical) {
            const got = try dispatchDirect(&r, .get, "/raw", "/other", &buf);
            try expectStatus(got, "200");
            try testing.expectEqualStrings("S", bodyOf(got));
        }
    }
}

test "groupFor ranking: the longest prefix, then the deeper nesting, then the later group scopes a fallback" {
    var tr: Trace = .{};
    var r = Router.init(testing.allocator);
    defer r.deinit();
    r.state = &tr;
    var buf: [1024]u8 = undefined;

    // Same prefix, same nesting: the later group.
    const a1 = try r.group("/a");
    try a1.use(.{ .run = mwA });
    try a1.get("/x", hTrace);
    const a2 = try r.group("/a");
    try a2.use(.{ .run = mwB });
    try a2.get("/y", hTrace);
    tr.len = 0;
    try expectStatus(runWire(&r, wire("GET", "/a/zz"), &buf), "404");
    try testing.expectEqualStrings("Bb", tr.get());

    // A longer prefix registered FIRST still beats a shorter one registered later.
    const p1 = try r.group("/p/q");
    try p1.use(.{ .run = mwA });
    try p1.get("/m", hTrace);
    const p2 = try r.group("/p");
    try p2.use(.{ .run = mwB });
    try p2.get("/n", hTrace);
    tr.len = 0;
    try expectStatus(runWire(&r, wire("GET", "/p/q/zz"), &buf), "404");
    try testing.expectEqualStrings("Aa", tr.get());

    // More prefix segments beat deeper nesting.
    const f1 = try r.group("/f/g/h");
    try f1.use(.{ .run = mwA });
    try f1.get("/m", hTrace);
    const fp = try r.group("/f");
    const f2 = try fp.group("/g");
    try f2.use(.{ .run = mwB });
    try f2.get("/n", hTrace);
    tr.len = 0;
    try expectStatus(runWire(&r, wire("GET", "/f/g/h/zz"), &buf), "404");
    try testing.expectEqualStrings("Aa", tr.get());
}

test "mount: a sub-router without overrides leaves the parent's 404 and 405 handlers in charge under the prefix" {
    var sub = Router.init(testing.allocator);
    defer sub.deinit();
    try sub.get("/x", hS);
    var r = Router.init(testing.allocator);
    defer r.deinit();
    r.not_found = hNfCustom;
    r.method_not_allowed = hMnaCustom;
    try r.mount("/api", &sub);
    var buf: [1024]u8 = undefined;
    try testing.expectEqualStrings("custom-nf", bodyOf(runWire(&r, wire("GET", "/api/zz"), &buf)));
    try testing.expectEqualStrings("custom-mna", bodyOf(runWire(&r, wire("POST", "/api/x"), &buf)));
}

test "mount: a one-byte prefix other than '/' and an empty one are InvalidPrefix" {
    var sub = Router.init(testing.allocator);
    defer sub.deinit();
    var r = Router.init(testing.allocator);
    defer r.deinit();
    try testing.expectError(error.InvalidPrefix, r.mount("x", &sub));
    try testing.expectError(error.InvalidPrefix, r.mount("", &sub));
}

test "HostRouter.map refuses '.', whitespace and a ':' without brackets; the longest wildcard wins in any registration order; an empty Host routes nowhere" {
    var ra = Router.init(testing.allocator);
    defer ra.deinit();
    var rb = Router.init(testing.allocator);
    defer rb.deinit();
    var hr = HostRouter.init(testing.allocator);
    defer hr.deinit();
    try testing.expectError(error.InvalidHost, hr.map(".", &ra));
    try testing.expectError(error.InvalidHost, hr.map("x:y]", &ra));
    try testing.expectError(error.InvalidHost, hr.map("a b", &ra));
    try testing.expectError(error.InvalidHost, hr.map("a\tb", &ra));
    try testing.expectError(error.InvalidHost, hr.map("a\rb", &ra));
    try testing.expectError(error.InvalidHost, hr.map("a\nb", &ra));
    // The longer suffix is registered FIRST.
    try hr.map("*.b.example.com", &ra);
    try hr.map("*.example.com", &rb);
    try testing.expectEqual(@as(?*Router, &ra), hr.routerFor("x.b.example.com"));
    try testing.expectEqual(@as(?*Router, &rb), hr.routerFor("x.example.com"));
    try testing.expectEqual(@as(?*Router, &rb), hr.routerFor("x.c.example.com"));
    // An empty Host (and the empty string normalizeHost gets) is no host.
    try testing.expectEqual(@as(?*Router, null), hr.routerFor(""));
    try testing.expectEqualStrings("", normalizeHost(""));
    // A literal in brackets: a dot after the `]` is junk, not a trailing dot.
    try hr.map("[v1.x]", &ra);
    try testing.expectEqual(@as(?*Router, &ra), hr.routerFor("[v1.x]"));
    try testing.expectEqual(@as(?*Router, null), hr.routerFor("[v1.x]."));
}

test "Allow.has: HEAD is implied by GET and by nothing else" {
    const S = Static(&.{
        .{ .method = .post, .pattern = "/p" },
        .{ .method = .get, .pattern = "/g" },
        .{ .method = .post, .pattern = "/g" },
    }, .{});
    var params: Params = .{};
    const mp = S.match(.put, "/p", &params);
    try testing.expect(mp == .method_not_allowed);
    try testing.expect(mp.method_not_allowed.has(.post));
    try testing.expect(!mp.method_not_allowed.has(.head));
    try testing.expect(!mp.method_not_allowed.has(.get));
    var abuf: [Allow.max_len]u8 = undefined;
    try testing.expectEqualStrings("POST", mp.method_not_allowed.write(&abuf));
    const mg = S.match(.put, "/g", &params);
    try testing.expect(mg == .method_not_allowed);
    try testing.expect(mg.method_not_allowed.has(.head));
}

test "first_match: a path that ends at an endpoint-less node is a 404, in Router and Static" {
    var r = Router.init(testing.allocator);
    defer r.deinit();
    r.method_precedence = .first_match;
    try r.get("/a/b", hS);
    var buf: [1024]u8 = undefined;
    try expectStatus(runWire(&r, wire("GET", "/a"), &buf), "404");
    try expectStatus(runWire(&r, wire("POST", "/a"), &buf), "404");
    const S = Static(&.{.{ .method = .get, .pattern = "/a/b" }}, .{ .method_precedence = .first_match });
    var p: Params = .{};
    try testing.expect(S.match(.get, "/a", &p) == .not_found);
}

test "patterns: equal-rank siblings keep registration order; more literal bytes outrank more constraints" {
    var r = Router.init(testing.allocator);
    defer r.deinit();
    try r.get("/r/{a:[0-9a-f]+}x", hMutA);
    try r.get("/r/{b:[0-9]+}x", hMutB);
    try r.get("/s/{a:[0-9a-z]+}z", hMutA);
    try r.get("/s/{b}yz", hMutB);
    var buf: [1024]u8 = undefined;
    try testing.expectEqualStrings("A", bodyOf(runWire(&r, wire("GET", "/r/5x"), &buf)));
    try testing.expectEqualStrings("B", bodyOf(runWire(&r, wire("GET", "/s/5yz"), &buf)));
}

test "OutOfMemory while compiling a constraint is OutOfMemory, never InvalidConstraint" {
    // A 120-byte literal constraint compiles to a few KiB, so the arena grows
    // while it is compiled: the failing index lands inside the regexp compile.
    const lit = strRepeat("a", 120);
    var saw_oom = false;
    var i: usize = 0;
    while (i < 300) : (i += 1) {
        var fa = std.testing.FailingAllocator.init(testing.allocator, .{ .fail_index = i });
        var r = Router.init(fa.allocator());
        defer r.deinit();
        var failed = false;
        for (0..12) |j| {
            var pat: [160]u8 = undefined;
            const p = std.fmt.bufPrint(&pat, "/r{d}/{{id:{s}}}", .{ j, lit }) catch unreachable;
            r.get(p, hS) catch |e| {
                try testing.expectEqual(error.OutOfMemory, e);
                failed = true;
                break;
            };
        }
        if (failed) saw_oom = true else break;
    }
    try testing.expect(saw_oom);
}

test "reject_non_canonical: the default 400 answers text/plain 'Bad Request'" {
    var r = Router.init(testing.allocator);
    defer r.deinit();
    r.normalize_path = .reject_non_canonical;
    try r.get("/b", hS);
    var buf: [1024]u8 = undefined;
    const got = runWire(&r, wire("GET", "/a/../b"), &buf);
    try expectStatus(got, "400");
    try expectHeaderLine(got, "Content-Type: text/plain");
    try testing.expectEqualStrings("Bad Request\n", bodyOf(got));
}

test "depth: a route past max_path_segments (through a group prefix) is unreachable whatever its last step; one at the limit is not" {
    var r = Router.init(testing.allocator);
    defer r.deinit();
    // A route that ends exactly at depth 256 keeps the node there reachable
    // for the pruning (`min_reach`), so only the depth bound itself stops
    // the routes one level below.
    try r.get(strRepeat("/a", max_path_segments), hRoot);
    const deep = try r.group(strRepeat("/a", max_path_segments));
    try deep.get("/s", hRoot);
    try deep.get("/:id", hRoot);
    try deep.get("/{n}.x", hRoot);
    var buf: [2048]u8 = undefined;
    try expectStatus(try dispatchRawGet(&r, strRepeat("/a", max_path_segments) ++ "/s", &buf), "404");
    try expectStatus(try dispatchRawGet(&r, strRepeat("/a", max_path_segments) ++ "/q", &buf), "404");
    try expectStatus(try dispatchRawGet(&r, strRepeat("/a", max_path_segments) ++ "/k.x", &buf), "404");
    // 256 segments in all: reachable.
    var r2 = Router.init(testing.allocator);
    defer r2.deinit();
    const edge = try r2.group(strRepeat("/a", max_path_segments - 1));
    try edge.get("/s", hRoot);
    try edge.get("/:id", hRoot);
    try edge.get("/{n}.x", hRoot);
    try expectStatus(try dispatchRawGet(&r2, strRepeat("/a", max_path_segments - 1) ++ "/s", &buf), "200");
    try expectStatus(try dispatchRawGet(&r2, strRepeat("/a", max_path_segments - 1) ++ "/q", &buf), "200");
    try expectStatus(try dispatchRawGet(&r2, strRepeat("/a", max_path_segments - 1) ++ "/k.x", &buf), "200");
}

test "capture names: a '{' or '}' reached through an escaped brace is an InvalidPattern" {
    var r = Router.init(testing.allocator);
    defer r.deinit();
    try testing.expectError(error.InvalidPattern, r.get("/x/{a\\{}", hS));
    try testing.expectError(error.InvalidPattern, r.get("/x/{a\\}}", hS));
    try testing.expectError(error.InvalidPattern, validatePattern("/x/{a\\{}"));
    try testing.expectError(error.InvalidPattern, validatePattern("/x/{a\\}}"));
}

test "hostile targets: %2F and %2E are bytes, never separators or dots; doubled slashes reach no route and no protocol-relative Location" {
    var r = Router.init(testing.allocator);
    defer r.deinit();
    try r.get("/a/b", hS);
    try r.get("/p/:name", hP);
    try r.get("/q/:name", hNameLen);
    try r.get("/", hRoot);
    try r.get("/w/", hHello);
    var buf: [4096]u8 = undefined;
    // `%2F` is part of one segment, not a second one.
    try expectStatus(runWire(&r, wire("GET", "/a%2Fb"), &buf), "404");
    const enc = runWire(&r, wire("GET", "/p/x%2Fy"), &buf);
    try expectStatus(enc, "200");
    try testing.expectEqualStrings("P:x%2Fy", bodyOf(enc));
    // `%2E%2E` is not a dot segment.
    try expectStatus(runWire(&r, wire("GET", "/a/%2E%2E/b"), &buf), "404");
    // A doubled leading slash: no route, no redirect.
    const dbl = runWire(&r, wire("GET", "//a/b"), &buf);
    try expectStatus(dbl, "404");
    try testing.expect(std.mem.find(u8, dbl, "Location:") == null);
    // `//` redirects to `/`, never to a `//` a browser reads as a host.
    const slashes = runWire(&r, wire("GET", "//"), &buf);
    try expectStatus(slashes, "301");
    try expectHeaderLine(slashes, "Location: /");
    // The query of a redirect travels as it came: still encoded, no header injection.
    const inj = runWire(&r, wire("GET", "/w?q=%0d%0aEvil:1"), &buf);
    try expectStatus(inj, "301");
    try expectHeaderLine(inj, "Location: /w/?q=%0d%0aEvil:1");
    try testing.expect(std.mem.find(u8, inj, "\r\nEvil") == null);
    // A long segment is captured whole.
    const long = runWire(&r, wire("GET", "/q/" ++ strRepeat("a", 1500)), &buf);
    try expectStatus(long, "200");
    try testing.expectEqualStrings("1500", bodyOf(long));
}

test "hostile captures: a regexp constraint is anchored at both ends and matches bytes, not Unicode digits" {
    var r = Router.init(testing.allocator);
    defer r.deinit();
    try r.get("/u/{id:[0-9]+}", hS);
    var buf: [1024]u8 = undefined;
    try expectStatus(try dispatchDirect(&r, .get, "/u/12", "/u/12", &buf), "200");
    try expectStatus(try dispatchDirect(&r, .get, "/u/12\n", "/u/12\n", &buf), "404");
    try expectStatus(try dispatchDirect(&r, .get, "/u/\n12", "/u/\n12", &buf), "404");
    try expectStatus(try dispatchDirect(&r, .get, "/u/\xe0\xa5\xa7\xe0\xa5\xa8", "/u/\xe0\xa5\xa7\xe0\xa5\xa8", &buf), "404");
}

test "mutation 2026-11-25: clearing an absent typed slot is a no-op even when all slots are taken; a wildcard prefix covers nothing" {
    const A = struct { n: u8 };
    const B = struct { n: u8 };
    const C = struct { n: u8 };
    const D = struct { n: u8 };
    const E = struct { n: u8 };
    var empty: Params = .{};
    var ctx: Ctx = .{ .req = undefined, .res = undefined, .params = &empty, .state = null };
    try testing.expectEqual(@as(?*E, null), try ctx.setTyped(E, null));
    var a: A = .{ .n = 1 };
    var b: B = .{ .n = 2 };
    var c: C = .{ .n = 3 };
    var d: D = .{ .n = 4 };
    _ = try ctx.setTyped(A, &a);
    _ = try ctx.setTyped(B, &b);
    _ = try ctx.setTyped(C, &c);
    _ = try ctx.setTyped(D, &d);
    // All four slots are in use: clearing a type that holds none is still `null`, not TypedSlotsFull.
    try testing.expectEqual(@as(?*E, null), try ctx.setTyped(E, null));
    // `makeGroup` refuses wildcard prefixes; the lookup helper must not treat one as covering a path anyway.
    try testing.expectEqual(@as(?usize, null), prefixCovers("/x/*", "/x/y"));
    try testing.expectEqual(@as(?usize, null), prefixCovers("/x/*rest", "/x/y/z"));
    try testing.expectEqual(@as(?usize, 1), prefixCovers("/x", "/x/y"));
}

test "typed slots: keyed by type, separate from data, restorable, bounded" {
    const A = struct { n: u8 };
    const B = struct { n: u8 };
    const C = struct { n: u8 };
    const D = struct { n: u8 };
    const E = struct { n: u8 };
    var empty: Params = .{};
    var ctx: Ctx = .{ .req = undefined, .res = undefined, .params = &empty, .state = null };
    var a: A = .{ .n = 1 };
    var b: B = .{ .n = 2 };
    try testing.expectEqual(@as(?*A, null), ctx.getTyped(A));
    // a raw `data` pointer is never read back as a typed value
    ctx.data = &b;
    try testing.expectEqual(@as(?*A, null), ctx.getTyped(A));
    try testing.expectEqual(@as(?*B, null), ctx.getTyped(B));
    try testing.expectEqual(@as(?*A, null), try ctx.setTyped(A, &a));
    try testing.expectEqual(@as(?*A, &a), ctx.getTyped(A));
    try testing.expectEqual(@as(?*B, null), ctx.getTyped(B));
    // replacing returns the previous value; restoring it works; null clears
    var a2: A = .{ .n = 9 };
    try testing.expectEqual(@as(?*A, &a), try ctx.setTyped(A, &a2));
    try testing.expectEqual(@as(?*A, &a2), try ctx.setTyped(A, &a));
    try testing.expectEqual(@as(?*A, &a), try ctx.setTyped(A, null));
    try testing.expectEqual(@as(?*A, null), ctx.getTyped(A));
    // the slots are bounded; restoring/clearing never fails
    var c: C = .{ .n = 3 };
    var d: D = .{ .n = 4 };
    var e: E = .{ .n = 5 };
    _ = try ctx.setTyped(A, &a);
    _ = try ctx.setTyped(B, &b);
    _ = try ctx.setTyped(C, &c);
    _ = try ctx.setTyped(D, &d);
    try testing.expectError(error.TypedSlotsFull, ctx.setTyped(E, &e));
    try testing.expectEqual(@as(?*A, &a), try ctx.setTyped(A, &a));
    _ = try ctx.setTyped(D, null);
    _ = try ctx.setTyped(E, &e);
    try testing.expectEqual(@as(?*E, &e), ctx.getTyped(E));
}
