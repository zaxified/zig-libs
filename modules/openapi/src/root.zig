// SPDX-License-Identifier: MIT

//! openapi — OpenAPI 3.1 document generation from a `router` route table,
//! plus a ready-made `GET /openapi.json` endpoint middleware.
//!
//! Model after **FastAPI's auto-generated spec** (the shape of the emitted
//! document — operation key order, path-parameter objects, the default
//! `"Successful Response"` 200) and **utoipa** (Rust; the
//! route-metadata-to-spec mapping). "Self-documentation": the spec is
//! derived from the live route table (`Router.routes()` + per-route
//! `RouteDoc`), so the docs cannot drift from the code.
//!
//! Layers:
//! - **`Generator`** — walks `Router.routes()` and emits a valid OpenAPI
//!   3.1 JSON document: `openapi: "3.1.0"`, `info` from `Info`, `paths`
//!   with router patterns converted to templates (`:id` → `{id}`,
//!   `*rest` → `{rest}`), methods grouped per path. Documented routes
//!   surface `summary`/`description`/`tags`/`requestBody`/`responses`/
//!   `deprecated`; undocumented ones get a minimal operation with a
//!   default `200`. Output is deterministic: paths in first-registration
//!   order, methods per path in `http.Method` declaration order, fixed key
//!   order inside every object (minified, no whitespace).
//! - **`Endpoint`** — an *intercepting* `router.Middleware` (the
//!   `metrics.Endpoint` pattern — `router.Handler` is a stateless fn
//!   pointer, it cannot close over state) serving the generated document
//!   on `GET /openapi.json` as `application/json`. The document is built
//!   once, lazily, on the first request and cached thereafter (the Router
//!   is immutable once serving), so the endpoint can (and must, chi's rule)
//!   be registered *before* the routes it documents.
//!   Optionally serves a tiny self-contained docs HTML page (`docs_path`)
//!   — **no external assets**: Swagger-UI needs CDN JS/CSS, so instead a
//!   minimal vanilla-JS viewer fetches the spec and lists the operations.
//!
//! Documented choices (matching FastAPI's generated-spec shape):
//! - Only registered routes are emitted — the implicit HEAD→GET auto-route
//!   and the 404/405 fallbacks are dispatch behavior, not operations.
//! - CONNECT and extension-method (`.other`) routes are not emitted: a Path
//!   Item has no fixed field for CONNECT, and a `.other` route names no method
//!   (3.2's `additionalOperations` is keyed by one). QUERY routes are written
//!   only in a 3.2 document (`Info.openapi_version`), as `query`.
//! - Path params always get `required: true` + `schema: {type: "string"}`
//!   (router captures are raw path bytes) unless `RouteExtra.path_parameters`
//!   declares a schema / description for the name. A `{name:re}` constraint is
//!   not turned into `pattern` (RE2 is not ECMA-262). A `*wildcard` becomes a regular
//!   `{param}` — OpenAPI has no cross-segment template, same compromise as
//!   FastAPI's `:path` converter.
//! - `RouteDoc.request_schema` (JSON Schema as text) is validated by
//!   parsing and re-emitted normalized (minified) under
//!   `requestBody.content."application/json".schema`, `required: true`;
//!   malformed text fails `build` with `error.InvalidRequestSchema`.
//!   `RouteExtra.request_bodies` adds further media types (multipart/form-data,
//!   application/x-www-form-urlencoded, application/octet-stream, any), each
//!   with its own schema / example.
//! - `RouteDoc.query_schema` (an object schema as text, or `allOf` of
//!   them) becomes one `in: query` parameter per property, after the path
//!   parameters, with `required` from the `required` lists and the
//!   property's schema as its `schema`; anything else fails with
//!   `error.InvalidQuerySchema`.
//! - `RouteExtra.response_streams` documents a streamed response
//!   (`text/event-stream`, NDJSON, JSON Lines, JSON text sequences) by the
//!   schema of one item: 3.2's `itemSchema`; in 3.1 the media type alone.
//! - Beyond `RouteDoc`, `Info` carries `servers`, a named-schema registry
//!   (`schemas` -> `components.schemas`, referenced by `$ref` via
//!   `schemaRef`), further `security_schemes` (apiKey, basic, bearer, OAuth2,
//!   OpenID Connect) with document-wide `security`, and `route_extras`
//!   (header/cookie parameters, request/response examples, per-operation
//!   `security`) for what `router.RouteDoc` has no field for. All of it is
//!   off by default, and then the output is byte-identical to before.
//!   `validateOpenApi31` resolves every local `$ref` and security-scheme use.
//! - Router patterns convert to OpenAPI templates: `:id`/`*rest` → `{id}`/
//!   `{rest}` (a bare `*` → `{*}`); `{name}` captures, whole or inside a
//!   segment (`/files/{name}.{ext}`), already are templates. `router`
//!   refuses a stray `{`/`}`, so a template with no parameter cannot come
//!   from a route; `build`'s own output check still refuses one
//!   (`error.UnresolvedPathParameter`).

const std = @import("std");
const jsontext = @import("jsontext");
const testkit = @import("testkit");
const router = @import("router");
const http = @import("http");

pub const meta = .{
    // The module catalog's one-line entry. This IS the source of truth:
    // README.md's table is rendered from it by `zig build gen-catalog`.
    .doc = "OpenAPI 3.1 spec generated from the route table + `/openapi.json`",
    // The catalog's Platform cell. Prose, because it carries nuance the
    // `platform` enum below cannot -- "any (packer: linux)", "amd64 asm +
    // portable fallback". Rendered by `gen-catalog` alongside `doc`.
    .platform_note = "any",
    .targets = .{.linux64},
    .platform = .any,
    .role = .util,
    // `Generator.build` itself is a pure function of an immutable
    // (post-build) Router — reentrant, no shared state. `Endpoint.spec`
    // adds one piece of shared mutable state (the cache) behind a spinlock,
    // so the middleware as a whole is `.threadsafe`, not `.reentrant`.
    .concurrency = .threadsafe,
    .model_after = "FastAPI auto-docs (generated-spec shape) + utoipa (Rust) / OpenAPI 3.1 spec",
    .deps = .{ "router", "http", "jsontext" },
};

const Allocator = std.mem.Allocator;
const Writer = std.Io.Writer;

// ── the document metadata ───────────────────────────────────────────────────

/// Which OpenAPI version `Generator` writes (`Info.openapi_version`).
pub const OpenApiVersion = enum {
    @"3.1",
    /// 3.2.0: as 3.1, plus the `query` operation of a Path Item for
    /// `router`'s QUERY routes and the `itemSchema` of a streamed response
    /// (`RouteExtra.response_streams`).
    @"3.2",
};

/// The OpenAPI `info` object (title + version are required by the spec).
pub const Info = struct {
    title: []const u8,
    version: []const u8,
    /// Optional `info.description` (omitted when null).
    description: ?[]const u8 = null,
    /// The version of the document written: 3.1 (the default) or, opt-in,
    /// 3.2. A 3.1 document has no field for a QUERY operation and leaves
    /// those routes out.
    openapi_version: OpenApiVersion = .@"3.1",
    /// Optional `info.contact` (omitted when null).
    contact: ?Contact = null,
    /// Optional `info.license` (omitted when null).
    license: ?License = null,
    /// Top-level `tags`: a description and external docs per tag name
    /// (FastAPI's `openapi_tags`, utoipa's `tags(...)`), in this order, which
    /// is the order UIs group operations in. Names must be unique
    /// (`error.InvalidTags`); a tag used by a route need not be listed.
    tags: []const Tag = &.{},
    /// Optional per-route filter: return `false` to omit a route from the
    /// generated document entirely (FastAPI's `include_in_schema=False`,
    /// utoipa's opt-in `#[utoipa::path(...)]`) — audit finding openapi-F11.
    /// `null` (default) includes every registered route, the pre-fix
    /// behavior. An excluded route's metadata is never even UTF-8-checked
    /// or written, so it also cannot trigger `error.InvalidUtf8` or
    /// `error.PathCollision` against a route that IS included.
    include: ?*const fn (router.Route) bool = null,
    /// Declare HTTP bearer authentication (`components.securitySchemes.
    /// bearerAuth`, RFC 6750) and require it on every operation (top-level
    /// `security`). For an API whose every route sits behind a bearer token.
    bearer_auth: bool = false,
    /// `servers` (url + optional description), in order; omitted when empty.
    servers: []const Server = &.{},
    /// The named-schema registry: each entry is emitted once under
    /// `components.schemas`, and routes point at it with `schemaRef(name)`
    /// (a `$ref`) inside their `request_schema` / `Response.schema` /
    /// `query_schema` text. Listing a name twice is fine when both bodies are
    /// the same JSON, `error.SchemaConflict` when they differ.
    schemas: []const NamedSchema = &.{},
    /// Further `components.securitySchemes`, after `bearerAuth` when that is
    /// on. A scheme is declared here and *used* by `security` (document-wide)
    /// or `RouteExtra.security` (one operation).
    security_schemes: []const SecurityScheme = &.{},
    /// Document-wide security requirements, appended after `bearerAuth` (when
    /// on) in the top-level `security`; each entry is one alternative (OR).
    security: []const SecurityRequirement = &.{},
    /// Per-route additions that `router.RouteDoc` has no field for (header
    /// and cookie parameters, examples, a per-operation `security`), matched
    /// to a registered route by method + raw pattern.
    route_extras: []const RouteExtra = &.{},
};

/// `info.contact`.
pub const Contact = struct {
    name: ?[]const u8 = null,
    url: ?[]const u8 = null,
    email: ?[]const u8 = null,
};

/// `info.license`: a name and at most one of an SPDX identifier or a URL
/// (OAS 3.1 makes the two mutually exclusive; a union rules out both).
pub const License = struct {
    name: []const u8,
    ref: ?union(enum) { identifier: []const u8, url: []const u8 } = null,
};

/// A top-level `tags` entry.
pub const Tag = struct {
    name: []const u8,
    description: ?[]const u8 = null,
    external_docs: ?ExternalDocs = null,
};

/// An `externalDocs` object.
pub const ExternalDocs = struct {
    url: []const u8,
    description: ?[]const u8 = null,
};

/// One `servers` entry.
pub const Server = struct {
    url: []const u8,
    description: ?[]const u8 = null,
};

/// A `components.schemas` member: `name` (letters, digits, `.`, `-`, `_`) and
/// the JSON Schema as JSON text.
pub const NamedSchema = struct {
    name: []const u8,
    schema: []const u8,
};

/// The JSON text `{"$ref":"#/components/schemas/<name>"}`, for a
/// `request_schema` / `Response.schema` that is just a registered model.
/// Inline, so that the result is known at compile time: a table of
/// `RouteExtra`s that holds it is a constant also where a function returns it,
/// and not a pointer into that function's stack.
pub inline fn schemaRef(comptime name: []const u8) []const u8 {
    return "{\"$ref\":\"#/components/schemas/" ++ name ++ "\"}";
}

pub const Scope = struct {
    name: []const u8,
    description: []const u8 = "",
};

/// One OAuth2 flow. Which URLs are required depends on the flow (implicit:
/// `authorization_url`; password and client credentials: `token_url`;
/// authorization code: both) -- a missing one fails the build's own check
/// with `error.InvalidSecurityScheme`.
pub const OAuthFlow = struct {
    authorization_url: ?[]const u8 = null,
    token_url: ?[]const u8 = null,
    refresh_url: ?[]const u8 = null,
    scopes: []const Scope = &.{},
};

pub const OAuthFlows = struct {
    implicit: ?OAuthFlow = null,
    password: ?OAuthFlow = null,
    client_credentials: ?OAuthFlow = null,
    authorization_code: ?OAuthFlow = null,
};

/// A named `components.securitySchemes` member.
pub const SecurityScheme = struct {
    name: []const u8,
    description: ?[]const u8 = null,
    kind: Kind,

    pub const ApiKeyIn = enum { header, query, cookie };

    pub const Kind = union(enum) {
        /// `type: apiKey` -- `name` is the header / query / cookie name.
        api_key: struct { in: ApiKeyIn, name: []const u8 },
        /// `type: http`, `scheme: basic`.
        http_basic,
        /// `type: http`, `scheme: bearer`, optional `bearerFormat`.
        http_bearer: struct { format: ?[]const u8 = null },
        /// `type: oauth2`; at least one flow.
        oauth2: OAuthFlows,
        /// `type: openIdConnect` with its discovery URL.
        openid_connect: []const u8,
    };
};

/// One security requirement: scheme `name` (declared in `security_schemes`, or
/// `"bearerAuth"`) with the scopes needed. A list of these is a list of
/// alternatives; AND-combinations of several schemes are not expressible.
pub const SecurityRequirement = struct {
    name: []const u8,
    scopes: []const []const u8 = &.{},
};

/// A header or cookie parameter (`RouteExtra`).
pub const Parameter = struct {
    name: []const u8,
    description: ?[]const u8 = null,
    required: bool = false,
    /// JSON Schema as JSON text.
    schema: []const u8 = "{\"type\":\"string\"}",
};

/// Documentation of one path parameter (`RouteExtra.path_parameters`):
/// FastAPI's `Path(..., description=, ge=)` / utoipa's `params(("id" = u32,
/// Path, description = "..."))`. The parameter is always `required: true`.
pub const PathParameter = struct {
    /// The capture name in the route pattern (`:id`, `{id}`, `*rest`).
    name: []const u8,
    description: ?[]const u8 = null,
    /// JSON Schema as JSON text (`{"type":"integer"}`,
    /// `{"type":"string","format":"uuid"}`, `{"enum":[...]}`,
    /// `{"type":"string","pattern":"^[a-z]+$"}`).
    schema: []const u8 = "{\"type\":\"string\"}",
    deprecated: bool = false,
};

/// One request body media type (`RouteExtra.request_bodies`), FastAPI's
/// `Body(media_type=...)` / `Form` / `File` and utoipa's
/// `request_body(content = ..., content_type = ...)`.
pub const RequestBody = struct {
    /// `application/json`, `multipart/form-data`,
    /// `application/x-www-form-urlencoded`, `application/octet-stream`, or
    /// any caller-given type. Non-empty, valid UTF-8.
    media_type: []const u8 = "application/json",
    /// JSON Schema as JSON text. Null: no `schema` member (any content).
    schema: ?[]const u8 = null,
    /// JSON text, emitted as the media type's `example`.
    example: ?[]const u8 = null,
};

/// An example body for the response with this `status`: JSON text, emitted as
/// `example` on that response's media type (`RouteDoc.Response.media_type`,
/// `application/json` by default), which the document then offers even where
/// the response has no schema. It is never an example of a `ResponseStream`: a
/// status that only streams takes none.
pub const ResponseExample = struct {
    status: u16,
    json: []const u8,
};

/// A response body that is a stream of items, each described by its own schema
/// (`RouteExtra.response_streams`): a 3.2 document's `itemSchema`. OpenAPI 3.1
/// cannot describe one item of a stream, so a 3.1 document names the media
/// type only (`"text/event-stream":{}`).
pub const ResponseStream = struct {
    /// A status the route documents (200 when it documents none).
    status: u16 = 200,
    content: Content,

    /// The media type and what one item is. The three JSON ones take the
    /// item's JSON Schema as JSON text.
    pub const Content = union(enum) {
        /// `text/event-stream` (server-sent events), one entry for each event
        /// name. Empty: any event, its `data` a plain string.
        event_stream: []const StreamEvent,
        /// `application/x-ndjson`.
        ndjson: []const u8,
        /// `application/jsonl`.
        jsonl: []const u8,
        /// `application/json-seq` (RFC 7464).
        json_seq: []const u8,

        pub fn mediaType(c: Content) []const u8 {
            return switch (c) {
                .event_stream => "text/event-stream",
                .ndjson => "application/x-ndjson",
                .jsonl => "application/jsonl",
                .json_seq => "application/json-seq",
            };
        }
    };
};

/// One kind of event of a `text/event-stream` response.
pub const StreamEvent = struct {
    /// The `event:` field. An event sent without that field has the name
    /// `message` (HTML, "dispatch the event"), so only under this name is the
    /// field optional in the document. Empty, with a line break, or given
    /// twice in one stream: `error.InvalidStreamEvent`.
    name: []const u8 = "message",
    description: ?[]const u8 = null,
    /// JSON Schema, as JSON text, of the JSON document in `data:`. Null:
    /// `data` is a plain string.
    data_schema: ?[]const u8 = null,
};

/// What `router.RouteDoc` cannot carry, for one route (`Info.route_extras`).
/// `method` + `pattern` (the raw `Router.add` pattern) pick the route; an
/// entry matching no registered route is `error.UnknownRouteExtra`, as is a
/// `response_examples` or `response_streams` status the route does not
/// document. First entry for a route wins.
pub const RouteExtra = struct {
    method: http.Method,
    pattern: []const u8,
    header_parameters: []const Parameter = &.{},
    cookie_parameters: []const Parameter = &.{},
    /// Null: the document-wide `security` applies. A slice (even empty, which
    /// emits `security: []` = public) replaces it for this operation.
    security: ?[]const SecurityRequirement = null,
    /// JSON text, emitted as `example` of the `application/json` request body
    /// (the body is emitted for it even without a `request_schema`).
    request_example: ?[]const u8 = null,
    response_examples: []const ResponseExample = &.{},
    /// Streamed response bodies, emitted after the content derived from
    /// `RouteDoc.Response` (when it has a schema or an example). One status
    /// may have several with different media types; the same media type twice
    /// for a status, the derived one included (compared without case and
    /// without parameters), is `error.DuplicateResponseContent`.
    response_streams: []const ResponseStream = &.{},
    /// The `operationId`, replacing the derived `<method>_<path>` one
    /// (FastAPI's `operation_id`, utoipa's `operation_id`). Derived ids of
    /// other routes step around it (`_2` ...); two routes given the same id
    /// fail the build's self-check (`error.DuplicateOperationId`).
    operation_id: ?[]const u8 = null,
    /// Typed path parameters (schema, description). Undeclared captures stay
    /// `{"type":"string"}`. A name that is no capture of the route's pattern
    /// is `error.UnknownPathParameter`; the first entry for a name wins.
    path_parameters: []const PathParameter = &.{},
    /// Request bodies by media type, emitted after the `application/json`
    /// body derived from `RouteDoc.request_schema` / `request_example` (when
    /// either is set). The same media type twice (compared case-insensitively,
    /// including against that derived body) is `error.DuplicateRequestBody`.
    request_bodies: []const RequestBody = &.{},
    /// `requestBody.required`.
    request_body_required: bool = true,
};

pub const BuildError = error{
    OutOfMemory,
    /// A `RouteDoc.request_schema` is not a JSON Schema (JSON text whose
    /// value is an object or a boolean).
    InvalidRequestSchema,
    /// A `RouteDoc.Response.schema`, or an item or `data_schema` of a
    /// `RouteExtra.response_streams` entry, is not a JSON Schema.
    InvalidResponseSchema,
    /// A `RouteDoc.query_schema` is not an object schema whose
    /// `properties` are the parameters (see `writeQueryParameters`).
    InvalidQuerySchema,
    /// Route/document metadata (`Info` field, `RouteDoc` field, or a route
    /// pattern) is not valid UTF-8 (audit finding openapi-F4). JSON text
    /// MUST be valid UTF-8 (RFC 8259 §8.1); `std.json.Stringify.write`
    /// does not enforce that for `[]const u8` — it silently switches a
    /// non-UTF-8 string to a JSON array of byte values instead, and via
    /// `objectField` (used for path/parameter/response-code keys, which
    /// skip that switch entirely) invalid bytes go out raw, unescaped, and
    /// unparseable. Checked up front, before any output is written, so a
    /// bad byte anywhere fails the whole build atomically rather than
    /// emitting a partial document.
    InvalidUtf8,
    /// Two different routes convert to the same `(path, method)` --
    /// e.g. `/f/:p` and `/f/*p` both become `/f/{p}`, or a literal
    /// `/f/{p}` collides with `/f/:p` (audit finding openapi-F5).
    /// `router` accepts both as distinct, independently dispatchable
    /// routes (different trie edge types), so silently keeping only the
    /// first (the pre-fix "first registration wins" rule, still correct
    /// for a genuinely duplicate key -- see F3/F6) would make a real,
    /// reachable route disappear from the document without a trace.
    PathCollision,
    /// This module's own generated JSON failed to parse back (F9's
    /// self-check, below) -- would mean a bug in the generator itself,
    /// not a caller input problem; surfaced rather than served.
    SelfCheckMalformed,
    /// A `schemas` entry is not a JSON Schema.
    InvalidComponentSchema,
    /// The same `schemas` name with two different bodies (compared as
    /// normalized JSON text, key order significant).
    SchemaConflict,
    /// Two security schemes with one name (`bearerAuth` counts when
    /// `bearer_auth` is on).
    DuplicateSecurityScheme,
    /// A `RouteExtra` parameter `schema` is not a JSON Schema.
    InvalidParameterSchema,
    /// A `RouteExtra` example is not valid JSON.
    InvalidExample,
    /// A `RouteExtra` that matches no registered route, or an example or a
    /// stream for a status the route does not document.
    UnknownRouteExtra,
    /// A `RouteExtra.path_parameters` name that is no capture of the route.
    UnknownPathParameter,
    /// A `RouteExtra.request_bodies` media type given twice (or equal to the
    /// derived `application/json` body).
    DuplicateRequestBody,
    /// A `RouteExtra.request_bodies` media type that is empty.
    InvalidMediaType,
    /// A `StreamEvent.name` that is empty, holds a line break, or names two
    /// events of one stream.
    InvalidStreamEvent,
    /// Two bodies of one response status with the same media type
    /// (`RouteExtra.response_streams`, `RouteDoc.Response`).
    DuplicateResponseContent,
} || ConformanceError;

// ── the generator ───────────────────────────────────────────────────────────

/// OpenAPI 3.1 document generation — see the module doc for the shape.
/// Namespace only (stateless): every call walks the Router's route table.
pub const Generator = struct {
    /// Build the document as owned JSON text (minified, deterministic).
    /// Caller frees with `gpa`. The Router must be done registering routes
    /// (a built Router is immutable, so this is safe from any thread).
    ///
    /// Runs this module's OWN `validateOpenApi31` on its OWN output before
    /// returning (audit finding openapi-F9): the checker already existed
    /// and already catches exactly the defects `write` cannot rule out by
    /// construction alone (F4's non-UTF-8-turned-array is caught up front
    /// instead, but an empty `info.title`/`info.version`, say, was not),
    /// yet used to run only in this module's own tests, never on a real
    /// document before it reached a client. Costs one extra parse of the
    /// whole document -- paid once per `Endpoint`'s lifetime, since F1's
    /// fix already caches the build outcome (success or failure) after the
    /// first call.
    pub fn build(gpa: Allocator, r: *const router.Router, info: Info) BuildError![]u8 {
        return buildRoutes(gpa, r.routes(), info);
    }

    /// `build` over a plain route slice -- for a server whose route table is
    /// not a `router.Router` (a comptime `router.Static` table, or its own),
    /// which describes its routes as `router.Route` values: method, full
    /// pattern in `Router.add` syntax, optional `RouteDoc`.
    pub fn buildRoutes(gpa: Allocator, routes: []const router.Route, info: Info) BuildError![]u8 {
        var out: Writer.Allocating = .init(gpa);
        defer out.deinit();
        emitRoutes(gpa, routes, info, &out.writer) catch |err| switch (err) {
            // The allocating writer fails only on allocation failure.
            error.WriteFailed => return error.OutOfMemory,
            else => |e| return e,
        };
        const json = out.writer.buffered();
        // An allocation failure is OutOfMemory, never a verdict on the
        // document: `Endpoint.spec` caches every other error for good.
        const parsed = std.json.parseFromSlice(std.json.Value, gpa, json, .{}) catch |e|
            return if (e == error.OutOfMemory) error.OutOfMemory else error.SelfCheckMalformed;
        defer parsed.deinit();
        try validateVersion(gpa, parsed.value, info.openapi_version);
        return out.toOwnedSlice();
    }

    /// The document written into any writer -- `build`'s, self-check
    /// included, so `w` receives either the whole validated document or
    /// nothing (an error before the first byte). It is built in memory
    /// first: streaming it straight into `w` handed a caller half a
    /// document on any error found mid-walk (`PathCollision`, a bad
    /// schema) and skipped the self-check (review 2026-10-23). `gpa` holds
    /// the document and scratch until this returns.
    pub fn write(gpa: Allocator, r: *const router.Router, info: Info, w: *Writer) (BuildError || Writer.Error)!void {
        return writeRoutes(gpa, r.routes(), info, w);
    }

    /// `write` over a plain route slice; see `buildRoutes`.
    pub fn writeRoutes(gpa: Allocator, routes: []const router.Route, info: Info, w: *Writer) (BuildError || Writer.Error)!void {
        const json = try buildRoutes(gpa, routes, info);
        defer gpa.free(json);
        try w.writeAll(json);
    }

    /// The document streamed into `w`, unchecked: an error found mid-walk
    /// leaves `w` holding a prefix. Only `buildRoutes` calls it, into a
    /// buffer it discards on error.
    fn emitRoutes(gpa: Allocator, routes: []const router.Route, info: Info, w: *Writer) (BuildError || Writer.Error)!void {
        var arena_state = std.heap.ArenaAllocator.init(gpa);
        defer arena_state.deinit();
        const arena = arena_state.allocator();

        // F4 (A1/openapi.md): every byte this function is about to hand to
        // `std.json.Stringify` must be valid UTF-8 BEFORE any output is
        // written -- checked here, atomically, rather than discovered
        // mid-document (a `[]const u8` field silently becomes a JSON array
        // of byte values instead of a string; an `objectField` key goes out
        // raw and unescaped, producing text `std.json` itself refuses to
        // re-parse).
        try checkUtf8(info.title);
        try checkUtf8(info.version);
        if (info.description) |d| try checkUtf8(d);
        try checkInfoExtrasUtf8(info);
        const registered = try registerSchemas(arena, info.schemas);
        try checkSchemeNames(arena, info);

        // F11 (A1/openapi.md): `info.include` filters BEFORE anything else
        // touches a route -- an excluded route's metadata is never
        // UTF-8-checked, converted, or written, so it cannot trigger
        // `error.InvalidUtf8`/`error.PathCollision` against a route that
        // IS included, and it never appears in the document at all.
        const rs: []const router.Route = if (info.include) |shouldInclude| blk: {
            var kept: std.ArrayList(router.Route) = .empty;
            for (routes) |rt| {
                if (shouldInclude(rt)) try kept.append(arena, rt);
            }
            break :blk kept.items;
        } else routes;
        for (rs) |rt| {
            try checkUtf8(rt.pattern); // covers the converted path too --
            // `convertPattern` only rewrites `:`/`*`/`{`/`}`, all ASCII
            if (rt.doc) |d| {
                if (d.summary) |s| try checkUtf8(s);
                if (d.description) |s| try checkUtf8(s);
                for (d.tags) |t| try checkUtf8(t);
                for (d.responses) |resp| {
                    try checkUtf8(resp.description);
                    try checkUtf8(resp.media_type);
                }
            }
        }

        const extra_of = try resolveExtras(arena, routes, rs, info.route_extras);

        // Converted (templated) path per route, index-aligned with `rs`.
        const converted = try arena.alloc([]const u8, rs.len);
        for (converted, rs) |*slot, rt| slot.* = try convertPattern(arena, rt.pattern);
        // Unique paths in first-registration order, with the (registration-
        // order) list of route indices at each path — one hashmap pass
        // instead of the old O(routes·paths) linear-scan dedup, and the
        // per-path route lists below turn the method-grouping loop from
        // O(paths·13·routes) into O(routes·13): each route is visited once
        // to build its group, then each group (summing to `routes` total)
        // is scanned once per HTTP method.
        var paths: std.ArrayList([]const u8) = .empty;
        var path_index: std.StringArrayHashMapUnmanaged(usize) = .empty;
        var route_groups: std.ArrayList(std.ArrayList(usize)) = .empty;
        for (converted, 0..) |p, i| {
            const gop = try path_index.getOrPut(arena, p);
            if (!gop.found_existing) {
                gop.value_ptr.* = paths.items.len;
                try paths.append(arena, p);
                try route_groups.append(arena, .empty);
            }
            try route_groups.items[gop.value_ptr.*].append(arena, i);
        }
        const op_ids = try operationIds(arena, rs, converted, route_groups.items, extra_of);

        var jw: std.json.Stringify = .{ .writer = w, .options = .{} };
        try jw.beginObject();
        try jw.objectField("openapi");
        try jw.write(switch (info.openapi_version) {
            .@"3.1" => "3.1.0",
            .@"3.2" => "3.2.0",
        });
        try jw.objectField("info");
        try jw.beginObject();
        try jw.objectField("title");
        try jw.write(info.title);
        try jw.objectField("version");
        try jw.write(info.version);
        if (info.description) |d| {
            try jw.objectField("description");
            try jw.write(d);
        }
        if (info.contact) |c| {
            try jw.objectField("contact");
            try jw.beginObject();
            inline for (.{ "name", "url", "email" }) |f| if (@field(c, f)) |v| {
                try jw.objectField(f);
                try jw.write(v);
            };
            try jw.endObject();
        }
        if (info.license) |l| {
            try jw.objectField("license");
            try jw.beginObject();
            try jw.objectField("name");
            try jw.write(l.name);
            if (l.ref) |r| switch (r) {
                inline else => |v, tag| {
                    try jw.objectField(@tagName(tag));
                    try jw.write(v);
                },
            };
            try jw.endObject();
        }
        try jw.endObject();
        if (info.tags.len != 0) {
            try jw.objectField("tags");
            try jw.beginArray();
            for (info.tags) |t| {
                try jw.beginObject();
                try jw.objectField("name");
                try jw.write(t.name);
                if (t.description) |d| {
                    try jw.objectField("description");
                    try jw.write(d);
                }
                if (t.external_docs) |e| {
                    try jw.objectField("externalDocs");
                    try jw.beginObject();
                    try jw.objectField("url");
                    try jw.write(e.url);
                    if (e.description) |d| {
                        try jw.objectField("description");
                        try jw.write(d);
                    }
                    try jw.endObject();
                }
                try jw.endObject();
            }
            try jw.endArray();
        }
        if (info.servers.len != 0) {
            try jw.objectField("servers");
            try jw.beginArray();
            for (info.servers) |s| {
                try jw.beginObject();
                try jw.objectField("url");
                try jw.write(s.url);
                if (s.description) |d| {
                    try jw.objectField("description");
                    try jw.write(d);
                }
                try jw.endObject();
            }
            try jw.endArray();
        }
        if (info.bearer_auth or info.security.len != 0) {
            try jw.objectField("security");
            try jw.beginArray();
            if (info.bearer_auth) try writeRequirement(&jw, .{ .name = "bearerAuth" });
            for (info.security) |req| try writeRequirement(&jw, req);
            try jw.endArray();
        }
        try jw.objectField("paths");
        try jw.beginObject();
        for (paths.items, route_groups.items) |path, group| {
            try jw.objectField(path);
            try jw.beginObject();
            // Methods in http.Method declaration order — deterministic
            // regardless of registration order. `group` already holds only
            // the routes at THIS path (registration order), so this inner
            // scan is bounded by that path's own route count, not by all
            // routes. F5 (A1/openapi.md): TWO DIFFERENT routes converting
            // to the same (path, method) -- e.g. `/f/:p` and `/f/*p`, both
            // `router`-legal, both independently dispatchable, both
            // becoming `/f/{p}` here -- used to silently keep only the
            // first and drop the other from the document entirely. That is
            // different from a genuinely duplicate key (F3/F6, where
            // "first wins" is correct because there is only ONE underlying
            // route/value); here it is `error.PathCollision`, not a silent
            // merge.
            inline for (@typeInfo(http.Method).@"enum".field_values) |fv| {
                const method: http.Method = @fromBackingInt(@intCast(fv));
                // A Path Item names eight methods, and 3.2 adds `query`.
                // CONNECT is not among them, and a `.other` route serves any
                // extension method without naming one, so there is nothing to
                // put under 3.2's `additionalOperations`: those routes stay
                // out of the document.
                if (comptime method == .connect or method == .other) continue;
                // Known only at run time: whether this document has `query`.
                const written = method != .query or info.openapi_version != .@"3.1";
                var match: ?usize = null;
                for (group.items) |i| {
                    if (written and rs[i].method == method) {
                        if (match != null) return error.PathCollision;
                        match = i;
                    }
                }
                if (match) |i| {
                    try writeOperation(&jw, arena, info.openapi_version, rs[i], op_ids[i], extra_of[i]);
                }
            }
            try jw.endObject();
        }
        try jw.endObject();
        if (info.bearer_auth or info.security_schemes.len != 0 or registered.len != 0) {
            try jw.objectField("components");
            try jw.beginObject();
            if (registered.len != 0) {
                try jw.objectField("schemas");
                try jw.beginObject();
                for (registered) |s| {
                    try jw.objectField(s.name);
                    try jw.write(s.value);
                }
                try jw.endObject();
            }
            if (info.bearer_auth or info.security_schemes.len != 0) {
                try jw.objectField("securitySchemes");
                try jw.beginObject();
                if (info.bearer_auth) {
                    try jw.objectField("bearerAuth");
                    try jw.beginObject();
                    try jw.objectField("type");
                    try jw.write("http");
                    try jw.objectField("scheme");
                    try jw.write("bearer");
                    try jw.endObject();
                }
                for (info.security_schemes) |s| try writeSecurityScheme(&jw, s);
                try jw.endObject();
            }
            try jw.endObject();
        }
        try jw.endObject();
    }
};

const Registered = struct { name: []const u8, value: std.json.Value };

/// The `schemas` registry parsed, in first-appearance order, a repeated name
/// with an identical (normalized) body folded into one entry.
fn registerSchemas(arena: Allocator, schemas: []const NamedSchema) BuildError![]const Registered {
    var out: std.ArrayList(Registered) = .empty;
    var texts: std.ArrayList([]const u8) = .empty;
    // name -> index in `out`/`texts` (a linear scan per entry was quadratic in
    // the registry size).
    var index: std.StringHashMapUnmanaged(usize) = .empty;
    for (schemas) |s| {
        const value = (try parseSchema(arena, s.schema)) orelse return error.InvalidComponentSchema;
        const norm = try std.json.Stringify.valueAlloc(arena, value, .{});
        if (index.get(s.name)) |at| {
            if (!std.mem.eql(u8, texts.items[at], norm)) return error.SchemaConflict;
            continue;
        }
        try index.put(arena, s.name, out.items.len);
        try out.append(arena, .{ .name = s.name, .value = value });
        try texts.append(arena, norm);
    }
    return out.items;
}

/// `text` as a JSON Schema, null when it is not one: JSON whose value is an
/// object or a boolean (JSON Schema 2020-12 §4.3.1, the OAS 3.1 dialect). Any
/// other JSON value (`null`, `5`, `[]`) went out as the `schema` before, a
/// document openapi-spec-validator refuses ("is not of type 'object',
/// 'boolean'", review 2026-10-23).
fn parseSchema(arena: Allocator, text: []const u8) Allocator.Error!?std.json.Value {
    const v = (try parseText(arena, text)) orelse return null;
    return if (isSchema(v)) v else null;
}

fn isSchema(v: std.json.Value) bool {
    return v == .object or v == .bool;
}

/// The deepest nesting of `[]` / `{}` accepted in any JSON text this module
/// takes from its caller (`request_schema`, `Response.schema`, `query_schema`,
/// `Parameter.schema`, `NamedSchema.schema`, the examples). `std.json.Value`
/// parses iteratively, but its writer (`Stringify`) recurses and asserts a
/// depth of 256 in safe builds (an unchecked stack overflow in fast ones), and
/// the text ends up inside the document a few levels down. Text deeper than
/// this is "not JSON" to the callers below (`Invalid*Schema` / `InvalidExample`).
const max_json_depth = 128;

/// Whether no container of `v` is nested more than `limit` deep. Iterative
/// (explicit stack in `arena`): the value may be as deep as its text is long.
fn depthWithin(arena: Allocator, v: std.json.Value, limit: usize) Allocator.Error!bool {
    const Item = struct { v: std.json.Value, depth: usize };
    var stack: std.ArrayList(Item) = .empty;
    try stack.append(arena, .{ .v = v, .depth = 0 });
    while (stack.pop()) |it| {
        const children: []const std.json.Value = switch (it.v) {
            .array => |a| a.items,
            .object => |o| o.values(),
            else => continue,
        };
        if (it.depth + 1 > limit) return false;
        for (children) |c| {
            if (c == .array or c == .object) try stack.append(arena, .{ .v = c, .depth = it.depth + 1 });
        }
    }
    return true;
}

/// `text` as a JSON value, null when it is not JSON (or nests deeper than
/// `max_json_depth`).
fn parseText(arena: Allocator, text: []const u8) Allocator.Error!?std.json.Value {
    const v = std.json.parseFromSliceLeaky(std.json.Value, arena, text, .{}) catch |err| switch (err) {
        error.OutOfMemory => return error.OutOfMemory,
        else => return null,
    };
    if (!try depthWithin(arena, v, max_json_depth)) return null;
    return v;
}

/// Security scheme names are unique, `bearerAuth` included when it is on.
fn checkSchemeNames(arena: Allocator, info: Info) BuildError!void {
    var seen: std.StringHashMapUnmanaged(void) = .empty;
    for (info.security_schemes) |s| {
        if (info.bearer_auth and std.mem.eql(u8, s.name, "bearerAuth")) return error.DuplicateSecurityScheme;
        if ((try seen.fetchPut(arena, s.name, {})) != null) return error.DuplicateSecurityScheme;
    }
}

/// UTF-8 (F4) for every string the new `Info` members hand to the writer.
fn checkInfoExtrasUtf8(info: Info) BuildError!void {
    for (info.servers) |s| {
        try checkUtf8(s.url);
        if (s.description) |d| try checkUtf8(d);
    }
    for (info.schemas) |s| {
        try checkUtf8(s.name);
        try checkUtf8(s.schema);
    }
    for (info.security_schemes) |s| {
        try checkUtf8(s.name);
        if (s.description) |d| try checkUtf8(d);
        switch (s.kind) {
            .api_key => |k| try checkUtf8(k.name),
            .http_basic => {},
            .http_bearer => |b| if (b.format) |f| try checkUtf8(f),
            .oauth2 => |f| inline for (.{ "implicit", "password", "client_credentials", "authorization_code" }) |field| {
                if (@field(f, field)) |flow| {
                    if (flow.authorization_url) |u| try checkUtf8(u);
                    if (flow.token_url) |u| try checkUtf8(u);
                    if (flow.refresh_url) |u| try checkUtf8(u);
                    for (flow.scopes) |sc| {
                        try checkUtf8(sc.name);
                        try checkUtf8(sc.description);
                    }
                }
            },
            .openid_connect => |u| try checkUtf8(u),
        }
    }
    try checkRequirementsUtf8(info.security);
    if (info.contact) |c| inline for (.{ "name", "url", "email" }) |f| {
        if (@field(c, f)) |v| try checkUtf8(v);
    };
    if (info.license) |l| {
        try checkUtf8(l.name);
        if (l.ref) |r| switch (r) {
            inline else => |v| try checkUtf8(v),
        };
    }
    for (info.tags) |t| {
        try checkUtf8(t.name);
        if (t.description) |d| try checkUtf8(d);
        if (t.external_docs) |e| {
            try checkUtf8(e.url);
            if (e.description) |d| try checkUtf8(d);
        }
    }
    for (info.route_extras) |x| {
        try checkUtf8(x.pattern);
        if (x.operation_id) |id| try checkUtf8(id);
        for (x.header_parameters) |p| try checkParameterUtf8(p);
        for (x.cookie_parameters) |p| try checkParameterUtf8(p);
        for (x.path_parameters) |p| {
            try checkUtf8(p.name);
            if (p.description) |d| try checkUtf8(d);
            try checkUtf8(p.schema);
        }
        for (x.request_bodies) |b| {
            try checkUtf8(b.media_type);
            if (b.schema) |t| try checkUtf8(t);
            if (b.example) |t| try checkUtf8(t);
        }
        if (x.security) |sec| try checkRequirementsUtf8(sec);
        if (x.request_example) |e| try checkUtf8(e);
        for (x.response_examples) |e| try checkUtf8(e.json);
        for (x.response_streams) |s| switch (s.content) {
            .event_stream => |events| for (events) |e| {
                try checkUtf8(e.name);
                if (e.description) |d| try checkUtf8(d);
                if (e.data_schema) |t| try checkUtf8(t);
            },
            .ndjson, .jsonl, .json_seq => |t| try checkUtf8(t),
        };
    }
}

fn checkRequirementsUtf8(reqs: []const SecurityRequirement) BuildError!void {
    for (reqs) |r| {
        try checkUtf8(r.name);
        for (r.scopes) |sc| try checkUtf8(sc);
    }
}

fn checkParameterUtf8(p: Parameter) BuildError!void {
    try checkUtf8(p.name);
    if (p.description) |d| try checkUtf8(d);
    try checkUtf8(p.schema);
}

const RouteKey = struct { method: http.Method, pattern: []const u8 };

const RouteKeyContext = struct {
    pub fn hash(_: RouteKeyContext, k: RouteKey) u64 {
        return std.hash.Wyhash.hash(@as(u64, @backingInt(k.method)), k.pattern);
    }
    pub fn eql(_: RouteKeyContext, a: RouteKey, b: RouteKey) bool {
        return a.method == b.method and std.mem.eql(u8, a.pattern, b.pattern);
    }
};

fn RouteKeyMap(comptime V: type) type {
    return std.HashMapUnmanaged(RouteKey, V, RouteKeyContext, std.hash_map.default_max_load_percentage);
}

/// The `RouteExtra` of each kept route (first matching entry), index-aligned
/// with `rs`. An entry that matches none of the registered `routes` (before
/// the `include` filter, so excluding a route does not orphan its entry) is
/// `error.UnknownRouteExtra`.
fn resolveExtras(
    arena: Allocator,
    routes: []const router.Route,
    rs: []const router.Route,
    extras: []const RouteExtra,
) BuildError![]const ?*const RouteExtra {
    const out = try arena.alloc(?*const RouteExtra, rs.len);
    if (extras.len == 0) {
        @memset(out, null);
        return out;
    }
    // Hash lookups by (method, pattern): scanning `routes` per extra and
    // `extras` per route was quadratic in the table sizes.
    var known: RouteKeyMap(void) = .empty;
    for (routes) |rt| try known.put(arena, .{ .method = rt.method, .pattern = rt.pattern }, {});
    var first: RouteKeyMap(*const RouteExtra) = .empty;
    for (extras) |*x| {
        const key: RouteKey = .{ .method = x.method, .pattern = x.pattern };
        if (!known.contains(key)) return error.UnknownRouteExtra;
        const gop = try first.getOrPut(arena, key);
        if (!gop.found_existing) gop.value_ptr.* = x; // first entry wins
    }
    for (out, rs) |*slot, rt| slot.* = first.get(.{ .method = rt.method, .pattern = rt.pattern });
    return out;
}

/// `{"<name>":[scopes]}`.
fn writeRequirement(jw: *std.json.Stringify, req: SecurityRequirement) Writer.Error!void {
    try jw.beginObject();
    try jw.objectField(req.name);
    try jw.write(req.scopes);
    try jw.endObject();
}

/// One `"<name>": {scheme}` member of `components.securitySchemes`.
fn writeSecurityScheme(jw: *std.json.Stringify, s: SecurityScheme) Writer.Error!void {
    try jw.objectField(s.name);
    try jw.beginObject();
    try jw.objectField("type");
    const type_name: []const u8 = switch (s.kind) {
        .api_key => "apiKey",
        .http_basic, .http_bearer => "http",
        .oauth2 => "oauth2",
        .openid_connect => "openIdConnect",
    };
    try jw.write(type_name);
    if (s.description) |d| {
        try jw.objectField("description");
        try jw.write(d);
    }
    switch (s.kind) {
        .api_key => |k| {
            try jw.objectField("name");
            try jw.write(k.name);
            try jw.objectField("in");
            try jw.write(@tagName(k.in));
        },
        .http_basic => {
            try jw.objectField("scheme");
            try jw.write("basic");
        },
        .http_bearer => |b| {
            try jw.objectField("scheme");
            try jw.write("bearer");
            if (b.format) |f| {
                try jw.objectField("bearerFormat");
                try jw.write(f);
            }
        },
        .oauth2 => |f| {
            try jw.objectField("flows");
            try jw.beginObject();
            // OAS 3.1 §4.8.29 key names, in the spec's order.
            inline for (.{
                .{ "implicit", "implicit" },
                .{ "password", "password" },
                .{ "clientCredentials", "client_credentials" },
                .{ "authorizationCode", "authorization_code" },
            }) |pair| {
                if (@field(f, pair[1])) |flow| {
                    try jw.objectField(pair[0]);
                    try jw.beginObject();
                    if (flow.authorization_url) |u| {
                        try jw.objectField("authorizationUrl");
                        try jw.write(u);
                    }
                    if (flow.token_url) |u| {
                        try jw.objectField("tokenUrl");
                        try jw.write(u);
                    }
                    if (flow.refresh_url) |u| {
                        try jw.objectField("refreshUrl");
                        try jw.write(u);
                    }
                    try jw.objectField("scopes");
                    try jw.beginObject();
                    for (flow.scopes) |sc| {
                        try jw.objectField(sc.name);
                        try jw.write(sc.description);
                    }
                    try jw.endObject();
                    try jw.endObject();
                }
            }
            try jw.endObject();
        },
        .openid_connect => |u| {
            try jw.objectField("openIdConnectUrl");
            try jw.write(u);
        },
    }
    try jw.endObject();
}

/// `"<media_type>": {schema?, example?}`.
fn writeMediaType(jw: *std.json.Stringify, media_type: []const u8, schema: ?std.json.Value, example: ?std.json.Value) Writer.Error!void {
    try jw.objectField(media_type);
    try jw.beginObject();
    if (schema) |s| {
        try jw.objectField("schema");
        try jw.write(s);
    }
    if (example) |e| {
        try jw.objectField("example");
        try jw.write(e);
    }
    try jw.endObject();
}

/// F4 (A1/openapi.md): JSON text MUST be valid UTF-8 (RFC 8259 §8.1).
fn checkUtf8(s: []const u8) BuildError!void {
    if (!std.unicode.utf8ValidateSlice(s)) return error.InvalidUtf8;
}

/// `:param` / `*wild` segments → `{param}` / `{wild}` OpenAPI templates (a
/// bare `*` → `{*}`); `{name}` captures, whole or inside a segment
/// (`{name}.{ext}`), already are templates; static segments pass through
/// byte-for-byte.
fn convertPattern(arena: Allocator, pattern: []const u8) Allocator.Error![]const u8 {
    var out: std.ArrayList(u8) = .empty;
    var it = std.mem.splitScalar(u8, pattern, '/');
    var first = true;
    while (it.next()) |seg| {
        if (!first) try out.append(arena, '/');
        first = false;
        if (seg.len != 0 and (seg[0] == ':' or seg[0] == '*')) {
            try out.append(arena, '{');
            try out.appendSlice(arena, if (seg.len == 1) "*" else seg[1..]);
            try out.append(arena, '}');
        } else {
            try appendTemplateSegment(arena, &out, seg);
        }
    }
    return out.items;
}

/// A segment with `{name}` / `{name:regexp}` captures (router's grammar) as an
/// OpenAPI template: the constraint is dropped (`{id:[0-9]+}` → `{id}`) —
/// OpenAPI has no place for it in the path, and its `pattern` keyword speaks
/// ECMA-262, not RE2. Braces in a constraint nest and `\` escapes, as in
/// router.
fn appendTemplateSegment(arena: Allocator, out: *std.ArrayList(u8), seg: []const u8) Allocator.Error!void {
    var i: usize = 0;
    while (i < seg.len) : (i += 1) {
        const c = seg[i];
        try out.append(arena, c);
        if (c != '{') continue;
        // Copy the name, skip a `:constraint` up to the matching `}`.
        var depth: usize = 1;
        var in_name = true;
        i += 1;
        while (i < seg.len) : (i += 1) {
            const d = seg[i];
            if (d == '\\') {
                i += 1;
                continue;
            }
            if (d == '{') depth += 1;
            if (d == '}') {
                depth -= 1;
                if (depth == 0) break;
            }
            if (d == ':' and depth == 1) in_name = false;
            if (in_name) try out.append(arena, d);
        }
        try out.append(arena, '}');
    }
}

/// One `"<method>": {operation}` member, FastAPI key order: tags, summary,
/// description, operationId, parameters, requestBody, responses, deprecated.
fn writeOperation(
    jw: *std.json.Stringify,
    arena: Allocator,
    version: OpenApiVersion,
    rt: router.Route,
    operation_id: []const u8,
    extra: ?*const RouteExtra,
) (BuildError || Writer.Error)!void {
    try jw.objectField(@tagName(rt.method)); // OpenAPI method keys are lowercase
    try jw.beginObject();
    if (rt.doc) |d| {
        if (d.tags.len != 0) {
            try jw.objectField("tags");
            try jw.write(d.tags);
        }
        if (d.summary) |s| {
            try jw.objectField("summary");
            try jw.write(s);
        }
        if (d.description) |s| {
            try jw.objectField("description");
            try jw.write(s);
        }
    }
    try jw.objectField("operationId");
    try jw.write(operation_id);
    try writeParameters(jw, arena, rt, extra);
    try writeRequestBody(jw, arena, rt, extra);
    if (extra) |x| try checkResponseStatuses(arena, rt, x);
    const examples = try responseExamples(arena, extra);
    const streams = try responseStreams(arena, extra);
    try jw.objectField("responses");
    try jw.beginObject();
    if (rt.doc != null and rt.doc.?.responses.len != 0) {
        // F3 (wave-2 audit): two `RouteDoc.Response`s sharing a `status`
        // used to both get written, producing a duplicate JSON object key
        // -- a document `std.json`, the very parser this module's own
        // tests and docs page use, refuses to re-read
        // (`error.DuplicateField`), contradicting this module's own doc
        // comment ("duplicate JSON keys are never emitted"). Same "first
        // registration wins" rule `writePathParameters` already applies to
        // a duplicate path-parameter name (F6) -- code brought in line
        // with the documented contract (P2), not a new error: the
        // pre-fix output was not valid JSON at all, so there is no
        // well-formed behavior being taken away.
        // A hash set of the statuses written so far (a capped "seen" buffer,
        // 32 used to be the cap, let a repeat past it out as a duplicate key,
        // review 2026-10-23; a scan of the earlier entries was quadratic in
        // the list, R-openapi-1).
        var seen: std.AutoHashMapUnmanaged(u16, void) = .empty;
        for (rt.doc.?.responses) |resp| {
            if ((try seen.getOrPut(arena, resp.status)).found_existing) continue;
            var code_buf: [5]u8 = undefined;
            const code = std.mem.print(&code_buf, "{d}", .{resp.status}) catch unreachable;
            try jw.objectField(code);
            try jw.beginObject();
            try jw.objectField("description");
            try jw.write(resp.description);
            try writeResponseContent(jw, arena, version, resp.media_type, resp.schema, examples.get(resp.status), streams.get(resp.status));
            try jw.endObject();
        }
    } else {
        // FastAPI's default for an undocumented (or response-less) route.
        try jw.objectField("200");
        try jw.beginObject();
        try jw.objectField("description");
        try jw.write("Successful Response");
        try writeResponseContent(jw, arena, version, "application/json", null, examples.get(200), streams.get(200));
        try jw.endObject();
    }
    try jw.endObject();
    if (rt.doc) |d| {
        if (d.deprecated) {
            try jw.objectField("deprecated");
            try jw.write(true);
        }
    }
    if (extra) |x| {
        if (x.security) |sec| {
            try jw.objectField("security");
            try jw.beginArray();
            for (sec) |req| try writeRequirement(jw, req);
            try jw.endArray();
        }
    }
    try jw.endObject();
}

/// `requestBody`: the `application/json` body from `RouteDoc.request_schema` /
/// `RouteExtra.request_example` (if any), then `RouteExtra.request_bodies`.
fn writeRequestBody(jw: *std.json.Stringify, arena: Allocator, rt: router.Route, extra: ?*const RouteExtra) (BuildError || Writer.Error)!void {
    const schema_text: ?[]const u8 = if (rt.doc) |d| d.request_schema else null;
    const example_text: ?[]const u8 = if (extra) |x| x.request_example else null;
    const bodies: []const RequestBody = if (extra) |x| x.request_bodies else &.{};
    const derived = schema_text != null or example_text != null;
    if (!derived and bodies.len == 0) return;
    for (bodies, 0..) |b, i| {
        if (b.media_type.len == 0) return error.InvalidMediaType;
        if (derived and std.ascii.eqlIgnoreCase(b.media_type, "application/json")) return error.DuplicateRequestBody;
        for (bodies[0..i]) |prev| {
            if (std.ascii.eqlIgnoreCase(prev.media_type, b.media_type)) return error.DuplicateRequestBody;
        }
    }
    try jw.objectField("requestBody");
    try jw.beginObject();
    try jw.objectField("content");
    try jw.beginObject();
    if (derived) {
        const schema: ?std.json.Value = if (schema_text) |t|
            (try parseSchema(arena, t)) orelse return error.InvalidRequestSchema
        else
            null;
        const example: ?std.json.Value = if (example_text) |t|
            (try parseText(arena, t)) orelse return error.InvalidExample
        else
            null;
        try writeMediaType(jw, "application/json", schema, example); // re-emitted normalized (minified)
    }
    for (bodies) |b| {
        const schema: ?std.json.Value = if (b.schema) |t|
            (try parseSchema(arena, t)) orelse return error.InvalidRequestSchema
        else
            null;
        const example: ?std.json.Value = if (b.example) |t|
            (try parseText(arena, t)) orelse return error.InvalidExample
        else
            null;
        try writeMediaType(jw, b.media_type, schema, example);
    }
    try jw.endObject();
    try jw.objectField("required");
    try jw.write(if (extra) |x| x.request_body_required else true);
    try jw.endObject();
}

/// The example text registered per status, first entry wins (a hash map, so a
/// route with many responses and examples stays linear, R-openapi-1).
fn responseExamples(arena: Allocator, extra: ?*const RouteExtra) Allocator.Error!std.AutoHashMapUnmanaged(u16, []const u8) {
    var map: std.AutoHashMapUnmanaged(u16, []const u8) = .empty;
    const x = extra orelse return map;
    for (x.response_examples) |e| {
        const gop = try map.getOrPut(arena, e.status);
        if (!gop.found_existing) gop.value_ptr.* = e.json;
    }
    return map;
}

const StreamMap = std.AutoHashMapUnmanaged(u16, []const *const ResponseStream);

/// The `response_streams` per status, in their order. One media type twice for
/// a status is an error, so a list is never longer than there are kinds.
fn responseStreams(arena: Allocator, extra: ?*const RouteExtra) BuildError!StreamMap {
    var map: StreamMap = .empty;
    const x = extra orelse return map;
    for (x.response_streams) |*s| {
        const gop = try map.getOrPut(arena, s.status);
        const earlier: []const *const ResponseStream = if (gop.found_existing) gop.value_ptr.* else &.{};
        for (earlier) |e| {
            if (std.meta.activeTag(e.content) == std.meta.activeTag(s.content)) return error.DuplicateResponseContent;
        }
        const list = try arena.alloc(*const ResponseStream, earlier.len + 1);
        @memcpy(list[0..earlier.len], earlier);
        list[earlier.len] = s;
        gop.value_ptr.* = list;
    }
    return map;
}

/// A response's `content`: the media type of its schema / example (when it has
/// either), then its streams. Nothing when it has none of them.
fn writeResponseContent(
    jw: *std.json.Stringify,
    arena: Allocator,
    version: OpenApiVersion,
    media_type: []const u8,
    schema_text: ?[]const u8,
    example_text: ?[]const u8,
    streams: ?[]const *const ResponseStream,
) (BuildError || Writer.Error)!void {
    const derived = schema_text != null or example_text != null;
    if (!derived and streams == null) return;
    try jw.objectField("content");
    try jw.beginObject();
    if (derived) {
        const schema: ?std.json.Value = if (schema_text) |t|
            (try parseSchema(arena, t)) orelse return error.InvalidResponseSchema
        else
            null;
        const example: ?std.json.Value = if (example_text) |t|
            (try parseText(arena, t)) orelse return error.InvalidExample
        else
            null;
        try writeMediaType(jw, media_type, schema, example);
    }
    for (streams orelse &.{}) |s| {
        const stream_type = s.content.mediaType();
        if (derived and std.ascii.eqlIgnoreCase(mediaTypeName(media_type), stream_type)) return error.DuplicateResponseContent;
        // Built for 3.1 too: a caller's mistake is the same error in both,
        // for a route that both have (3.1 leaves those for QUERY out).
        const item = try itemSchema(arena, s.content);
        try jw.objectField(stream_type);
        try jw.beginObject();
        // 3.1's Media Type Object has no field for one item, and its `schema`
        // is about the complete content: the media type alone is what it can
        // say that is true.
        if (version != .@"3.1") {
            try jw.objectField("itemSchema");
            try jw.write(item);
        }
        try jw.endObject();
    }
    try jw.endObject();
}

/// `text/event-stream` of `text/event-stream; charset=utf-8`.
fn mediaTypeName(media_type: []const u8) []const u8 {
    const end = std.mem.findScalar(u8, media_type, ';') orelse media_type.len;
    return std.mem.trim(u8, media_type[0..end], " \t");
}

/// The specification's own generic schema of one `text/event-stream` item
/// (OAS 3.2.0, "Special Considerations for Server-Sent Events"): the fields as
/// they are after parsing, `retry` an integer and the rest strings.
const event_envelope =
    \\{"type":"object","required":["data"],"properties":{"data":{"type":"string"},"event":{"type":"string"},"id":{"type":"string"},"retry":{"type":"integer","minimum":0}}}
;

/// The `itemSchema` of a stream. For events: the envelope, plus one `oneOf`
/// variant for each event name, whose `data` is described with
/// `contentMediaType` and `contentSchema` (OAS 3.2.0, "Server-Sent Event
/// Streams"). The names are constants and all different, so an event matches
/// at most one variant.
fn itemSchema(arena: Allocator, content: ResponseStream.Content) BuildError!std.json.Value {
    const events = switch (content) {
        .ndjson, .jsonl, .json_seq => |t| return (try parseSchema(arena, t)) orelse error.InvalidResponseSchema,
        .event_stream => |events| events,
    };
    var item = (try parseSchema(arena, event_envelope)).?;
    if (events.len == 0) return item; // `oneOf` may not be empty
    const names = try arena.alloc([]const u8, events.len);
    for (names, events) |*n, e| {
        if (e.name.len == 0 or std.mem.findAny(u8, e.name, "\r\n") != null) return error.InvalidStreamEvent;
        n.* = e.name;
    }
    std.mem.sort([]const u8, names, {}, lessThanBytes);
    for (names[1..], names[0 .. names.len - 1]) |n, before| {
        if (std.mem.eql(u8, n, before)) return error.InvalidStreamEvent;
    }
    var event_required: std.json.Array = .init(arena);
    try event_required.append(.{ .string = "event" });
    var variants: std.json.Array = .init(arena);
    for (events) |e| {
        var variant: std.json.ObjectMap = .empty;
        if (e.description) |d| try variant.put(arena, "description", .{ .string = d });
        if (!std.mem.eql(u8, e.name, "message")) try variant.put(arena, "required", .{ .array = event_required });
        var properties: std.json.ObjectMap = .empty;
        var name: std.json.ObjectMap = .empty;
        try name.put(arena, "const", .{ .string = e.name });
        try properties.put(arena, "event", .{ .object = name });
        if (e.data_schema) |t| {
            var data: std.json.ObjectMap = .empty;
            try data.put(arena, "contentMediaType", .{ .string = "application/json" });
            try data.put(arena, "contentSchema", (try parseSchema(arena, t)) orelse return error.InvalidResponseSchema);
            try properties.put(arena, "data", .{ .object = data });
        }
        try variant.put(arena, "properties", .{ .object = properties });
        try variants.append(.{ .object = variant });
    }
    try item.object.put(arena, "oneOf", .{ .array = variants });
    return item;
}

fn lessThanBytes(_: void, a: []const u8, b: []const u8) bool {
    return std.mem.lessThan(u8, a, b);
}

/// Every `response_examples` and `response_streams` status must be one the
/// operation documents (the default 200 when it documents none) -- an entry
/// for a response the document does not have would be silently dropped
/// otherwise.
fn checkResponseStatuses(arena: Allocator, rt: router.Route, x: *const RouteExtra) BuildError!void {
    if (x.response_examples.len == 0 and x.response_streams.len == 0) return;
    const responses: []const router.RouteDoc.Response = if (rt.doc) |d| d.responses else &.{};
    var statuses: std.AutoHashMapUnmanaged(u16, void) = .empty;
    if (responses.len == 0) try statuses.put(arena, 200, {});
    for (responses) |resp| try statuses.put(arena, resp.status, {});
    for (x.response_examples) |e| {
        if (!statuses.contains(e.status)) return error.UnknownRouteExtra;
    }
    for (x.response_streams) |s| {
        if (!statuses.contains(s.status)) return error.UnknownRouteExtra;
    }
}

/// Deterministic `operationId` (audit finding openapi-F13): lowercase
/// method + `_` + the converted path's segments joined by `_`, with a
/// templated segment's `{`/`}` stripped (keeping the capture's own name).
/// `/users/{id}` + GET -> `get_users_id`; root `/` + GET -> `get` (no
/// segments to append). This base is NOT injective (review 2026-10-23):
/// `/a/b` and `/a_b`, `/users` and `/users/`, `/u/:id` and `/u/id` all
/// share one, and openapi-spec-validator refuses the document
/// (`DuplicateOperationIDError`) -- see `operationIds` for the
/// disambiguation. `operationId` is optional
/// in OpenAPI 3.1, but omitting it (the pre-fix behavior, justified only
/// as "no stable naming source in a fn-pointer table") gave up a real one
/// most generators rely on: without it, SDK generators invent method
/// names themselves, and those names are not stable across regenerations.
fn operationIdBase(arena: Allocator, method: http.Method, converted_path: []const u8) Allocator.Error![]const u8 {
    var id: std.ArrayList(u8) = .empty;
    try id.appendSlice(arena, @tagName(method));
    var it = std.mem.splitScalar(u8, converted_path, '/');
    while (it.next()) |seg| {
        if (seg.len == 0) continue;
        try id.append(arena, '_');
        // Template braces dropped: `{id}` → `id`, `{name}.{ext}` → `name.ext`.
        for (seg) |c| if (c != '{' and c != '}') try id.append(arena, c);
    }
    return id.items;
}

/// The `operationId` of each route, index-aligned with `rs`: its
/// `operationIdBase`, unless an operation earlier in the document (paths in
/// first-registration order, methods in `http.Method` order) already holds
/// that id -- then the base plus the smallest `_<n>` (n >= 2) that is neither
/// another route's base nor already picked. Unique across the document (OAS
/// 3.1 §4.8.10), and a route whose base collides with nothing keeps it, so
/// the ids of existing documents do not move.
fn operationIds(
    arena: Allocator,
    rs: []const router.Route,
    converted: []const []const u8,
    groups: []const std.ArrayList(usize),
    extra_of: []const ?*const RouteExtra,
) Allocator.Error![]const []const u8 {
    const ids = try arena.alloc([]const u8, rs.len);
    var bases: std.StringHashMapUnmanaged(void) = .empty;
    // A caller's `operation_id` is fixed: reserved before any derived id is
    // picked, so a derived one steps around it, never the other way round.
    var taken: std.StringHashMapUnmanaged(void) = .empty;
    for (ids, rs, converted, extra_of) |*slot, rt, p, x| {
        if (x) |e| if (e.operation_id) |id| {
            slot.* = id;
            try taken.put(arena, id, {});
            continue;
        };
        slot.* = try operationIdBase(arena, rt.method, p);
        try bases.put(arena, slot.*, {});
    }
    // base -> the next `_<n>` to try. A candidate that was rejected stays
    // rejected (`bases` and `taken` only grow) and a chosen one is `taken`, so
    // resuming after the last pick gives the same "smallest free n" as
    // starting at 2 every time, without the quadratic re-probing when many
    // routes share one base (`/a/b`, `/a_b`, `/a/b_`... all `get_a_b`).
    var next_n: std.StringHashMapUnmanaged(usize) = .empty;
    for (groups) |group| {
        inline for (@typeInfo(http.Method).@"enum".field_values) |fv| {
            const method: http.Method = @fromBackingInt(@intCast(fv));
            for (group.items) |i| {
                if (rs[i].method != method) continue;
                if (extra_of[i]) |e| if (e.operation_id != null) continue;
                if (taken.contains(ids[i])) {
                    const base = ids[i];
                    const slot = try next_n.getOrPut(arena, base);
                    if (!slot.found_existing) slot.value_ptr.* = 2;
                    var n: usize = slot.value_ptr.*;
                    while (true) : (n += 1) {
                        const c = try arena.print("{s}_{d}", .{ base, n });
                        if (!bases.contains(c) and !taken.contains(c)) {
                            ids[i] = c;
                            slot.value_ptr.* = n + 1;
                            break;
                        }
                    }
                }
                try taken.put(arena, ids[i], {});
            }
        }
    }
    return ids;
}

/// `parameters` for every `:param`/`*wild` in the pattern — path params
/// are always `required: true` with a string schema (raw path bytes).
///
/// A pattern that captures the same name twice (`/:id/.../:id`) would
/// otherwise emit a duplicate `(name, in)` pair, which OAS 3.1 §4.8.10
/// explicitly forbids ("The list MUST NOT include duplicated
/// parameters."). `router` itself now refuses to register such a pattern
/// (audit finding router-F8, closing this module's own Š2 seam), so no
/// `Router` caller can reach this anymore (a `buildRoutes` slice still can)
/// — the re-walk of the earlier captures below stays as defense in depth,
/// deduping without allocating.
fn writePathParameters(jw: *std.json.Stringify, arena: Allocator, pattern: []const u8, declared: []const PathParameter, any: *bool) (BuildError || Writer.Error)!void {
    // A declared name must be a capture of this pattern.
    for (declared) |dp| {
        var cit: router.PatternCaptures = .init(pattern);
        const found = while (cit.next()) |n| {
            if (std.mem.eql(u8, n, dp.name)) break true;
        } else false;
        if (!found) return error.UnknownPathParameter;
    }
    var it: router.PatternCaptures = .init(pattern);
    // The names seen so far (no capped buffer: a repeat past its cap went out
    // twice, review 2026-10-23; and no re-walk of the earlier captures per
    // capture, which was quadratic in a `buildRoutes` pattern's capture count).
    var seen: std.StringHashMapUnmanaged(void) = .empty;
    while (it.next()) |name| {
        if ((try seen.fetchPut(arena, name, {})) != null) continue;
        try openParameters(jw, any);
        try jw.beginObject();
        try jw.objectField("name");
        try jw.write(name);
        try jw.objectField("in");
        try jw.write("path");
        const dp: ?PathParameter = for (declared) |d| {
            if (std.mem.eql(u8, d.name, name)) break d;
        } else null;
        if (dp) |d| if (d.description) |desc| {
            try jw.objectField("description");
            try jw.write(desc);
        };
        try jw.objectField("required");
        try jw.write(true);
        if (dp) |d| if (d.deprecated) {
            try jw.objectField("deprecated");
            try jw.write(true);
        };
        try jw.objectField("schema");
        if (dp) |d| {
            try jw.write((try parseSchema(arena, d.schema)) orelse return error.InvalidParameterSchema);
        } else {
            try jw.beginObject();
            try jw.objectField("type");
            try jw.write("string");
            try jw.endObject();
        }
        try jw.endObject();
    }
}

/// `parameters`: the pattern's path parameters, then one `in: query`
/// parameter per property of `RouteDoc.query_schema`, in the schema's
/// order, `required` from the schema's `required` list. Nothing when there
/// are neither.
fn writeParameters(jw: *std.json.Stringify, arena: Allocator, rt: router.Route, extra: ?*const RouteExtra) (BuildError || Writer.Error)!void {
    var any = false;
    try writePathParameters(jw, arena, rt.pattern, if (extra) |x| x.path_parameters else &.{}, &any);
    if (rt.doc) |d| if (d.query_schema) |text| try writeQueryParameters(jw, arena, text, &any);
    if (extra) |x| {
        try writeExtraParameters(jw, arena, x.header_parameters, "header", &any);
        try writeExtraParameters(jw, arena, x.cookie_parameters, "cookie", &any);
    }
    if (any) try jw.endArray();
}

/// Header / cookie parameters of a `RouteExtra`, after the query ones.
fn writeExtraParameters(
    jw: *std.json.Stringify,
    arena: Allocator,
    params: []const Parameter,
    comptime location: []const u8,
    any: *bool,
) (BuildError || Writer.Error)!void {
    for (params) |p| {
        const schema = (try parseSchema(arena, p.schema)) orelse return error.InvalidParameterSchema;
        try openParameters(jw, any);
        try jw.beginObject();
        try jw.objectField("name");
        try jw.write(p.name);
        try jw.objectField("in");
        try jw.write(location);
        if (p.description) |d| {
            try jw.objectField("description");
            try jw.write(d);
        }
        try jw.objectField("required");
        try jw.write(p.required);
        try jw.objectField("schema");
        try jw.write(schema);
        try jw.endObject();
    }
}

fn openParameters(jw: *std.json.Stringify, any: *bool) Writer.Error!void {
    if (any.*) return;
    try jw.objectField("parameters");
    try jw.beginArray();
    any.* = true;
}

/// A query schema is an object schema -- `properties` names the parameters
/// (each one's schema re-emitted normalized), `required`, if present, an
/// array of names -- or `allOf` of such schemas, which is what
/// `validate.writeJsonSchemaFor(T)` writes when `T` declares
/// `validate_rules` (the derived rules, then the declared ones). Parameters
/// come in order of first appearance; one named by several parts gets
/// `allOf` of its schemas, and is required when any part requires it. An
/// object with no `properties` is no parameters. Anything else is
/// `error.InvalidQuerySchema`, including a `required` name no part
/// describes (a parameter the document would promise and not describe).
/// Duplicate property names within one part cannot occur: the parse
/// refuses them.
fn writeQueryParameters(jw: *std.json.Stringify, arena: Allocator, text: []const u8, any: *bool) (BuildError || Writer.Error)!void {
    const schema = (try parseText(arena, text)) orelse return error.InvalidQuerySchema;
    if (schema != .object) return error.InvalidQuerySchema;
    // The schema's own `properties`/`required` count beside its `allOf`
    // parts. They used to be dropped once `allOf` was present (review
    // 2026-10-23) -- and `validate.writeJsonSchemaFor` puts its cross-field
    // rules exactly there (`{"properties":…,"allOf":[{"anyOf":[…]}]}`), so
    // every parameter of such a type vanished from the document.
    var parts: std.ArrayList(std.json.Value) = .empty;
    try parts.append(arena, schema);
    if (schema.object.get("allOf")) |all| switch (all) {
        .array => |a| try parts.appendSlice(arena, a.items),
        else => return error.InvalidQuerySchema,
    };

    const Param = struct { name: []const u8, schemas: std.ArrayList(std.json.Value) = .empty, required: bool = false };
    var params: std.ArrayList(Param) = .empty;
    // name -> index in `params`: a linear scan per property / required name
    // was quadratic in the number of parameters.
    var param_index: std.StringHashMapUnmanaged(usize) = .empty;
    for (parts.items) |part| {
        if (part != .object) return error.InvalidQuerySchema;
        // A `$ref` hides the properties it names (not followed here): refused
        // rather than read as "no parameters". `anyOf`/`oneOf`/`not`/`if`
        // parts are conditional constraints -- they add no parameter and
        // require none unconditionally, so they are skipped.
        if (part.object.get("$ref") != null) return error.InvalidQuerySchema;
        const props = if (part.object.get("properties")) |pv| switch (pv) {
            .object => |o| o,
            else => return error.InvalidQuerySchema,
        } else null;
        if (props) |o| {
            var it = o.iterator();
            while (it.next()) |e| {
                if (!isSchema(e.value_ptr.*)) return error.InvalidQuerySchema;
                const slot = try paramSlot(Param, arena, &params, &param_index, e.key_ptr.*);
                try slot.schemas.append(arena, e.value_ptr.*);
            }
        }
    }
    for (parts.items) |part| {
        const required = part.object.get("required") orelse continue;
        if (required != .array) return error.InvalidQuerySchema;
        for (required.array.items) |r| {
            if (r != .string) return error.InvalidQuerySchema;
            const at = param_index.get(r.string) orelse return error.InvalidQuerySchema;
            params.items[at].required = true;
        }
    }
    for (params.items) |q| {
        try openParameters(jw, any);
        try jw.beginObject();
        try jw.objectField("name");
        try jw.write(q.name);
        try jw.objectField("in");
        try jw.write("query");
        try jw.objectField("required");
        try jw.write(q.required);
        try jw.objectField("schema");
        if (q.schemas.items.len == 1) {
            try jw.write(q.schemas.items[0]);
        } else {
            try jw.beginObject();
            try jw.objectField("allOf");
            try jw.write(q.schemas.items);
            try jw.endObject();
        }
        try jw.endObject();
    }
}

/// The entry for parameter `name`, appended when it is new.
fn paramSlot(
    comptime P: type,
    arena: Allocator,
    params: *std.ArrayList(P),
    index: *std.StringHashMapUnmanaged(usize),
    name: []const u8,
) Allocator.Error!*P {
    const gop = try index.getOrPut(arena, name);
    if (gop.found_existing) return &params.items[gop.value_ptr.*];
    gop.value_ptr.* = params.items.len;
    try params.append(arena, .{ .name = name });
    return &params.items[params.items.len - 1];
}

// ── the /openapi.json endpoint ──────────────────────────────────────────────

/// The ready-made spec endpoint, as an *intercepting* `router.Middleware`
/// (the `metrics.Endpoint` pattern): `GET`/`HEAD` on `path` answers the
/// generated document (`application/json`) and never calls `next`; any
/// other method on `path` answers 405 + `Allow`; everything else passes
/// through. When `docs_path` is set, the same interception serves a tiny
/// **self-contained** docs HTML page there (vanilla JS fetching the spec —
/// deliberately not Swagger-UI, which would pull external JS/CSS).
///
/// The document is generated **once**, lazily, on the first request that
/// needs it — register the middleware router-level *before* the routes
/// (chi's rule). **All registration (`add`/`addDoc`/`group`) must finish
/// before the Router is handed to `http.Server`/any concurrent dispatch —
/// same precondition `Generator.build` itself documents, and the same
/// "building is single-owner" phase `router/SPEC.md` §Concurrency already
/// requires** (audit finding openapi-F10): `r.routes()` is read once,
/// unsynchronized, on whichever thread's request happens to trigger the
/// build, so a route registered concurrently with that read — not merely
/// *before* it in wall-clock time, but genuinely racing it — is a data
/// race on `Router`'s own backing slice, not something this module (or
/// `router`) makes safe. Once registration has fully completed and dispatch
/// begins, though, `router.Router` is immutable for the rest of its life
/// (`router/SPEC.md` §Concurrency), so a document generated once stays
/// correct for the Endpoint's whole lifetime — caching it removes the
/// per-request re-walk-and-re-parse cost with no invalidation to get wrong.
/// A build that FAILS (an invalid `RouteDoc.request_schema`) caches too —
/// it fails identically every time, so there is nothing to gain by paying
/// full cost again on the next request. The Endpoint must outlive the
/// Router, at a stable address.
pub const Endpoint = struct {
    /// Generation scratch and the cache's owner.
    gpa: Allocator,
    router: *const router.Router,
    info: Info,
    /// Byte-exact request path to intercept (router raw-matching rules).
    path: []const u8 = "/openapi.json",
    /// Optional docs-page path (e.g. "/docs"); null = no docs page.
    docs_path: ?[]const u8 = null,

    /// The cached build outcome, resolved on first access; `null` until
    /// then. Guarded by `lock` — `spec()` may race across the server's
    /// per-connection threads on the first request. A FAILED build is
    /// cached too (as `.err`): a `RouteDoc.request_schema` that fails to
    /// parse fails identically on every call (the Router is immutable
    /// once serving), so recomputing it per request buys nothing but cost
    /// — see the F1 regression test below.
    cached: ?CachedResult = null,
    lock: std.atomic.Mutex = .unlocked,

    pub fn middleware(e: *Endpoint) router.Middleware {
        return .{ .state = e, .run = endpointRun };
    }

    /// Free the cached document, if one was ever built. Call when the
    /// Endpoint is done serving.
    pub fn deinit(e: *Endpoint) void {
        if (e.cached) |c| switch (c) {
            .ok => |doc| e.gpa.free(doc.json),
            .err => {},
        };
        e.* = undefined;
    }

    /// The generated document (with its precomputed ETag), resolving it
    /// (once) on first use — success or failure both stick, so a later
    /// call never repeats the walk.
    fn spec(e: *Endpoint) BuildError!CachedDoc {
        // Fast path: someone already resolved it. Peek-under-lock only —
        // no work happens while `lock` is held, so this never blocks a
        // concurrent builder for longer than a pointer copy.
        lockSpin(&e.lock);
        const resolved = e.cached;
        e.lock.unlock();
        if (resolved) |c| return c.unwrap();

        // Slow path: build OUTSIDE the lock. Concurrent first-callers may
        // duplicate the walk once (bounded — never more than `nthreads`
        // rebuilds, never the O(N²) pile-up a build-under-lock produces),
        // but none of them spins on a lock held across hundreds of ms of
        // work; see F2 in the audit for the wall-time cost of that.
        const result: CachedResult = if (Generator.build(e.gpa, e.router, e.info)) |doc|
            .{ .ok = .{ .json = doc, .etag = etagOf(doc) } }
        else |err| switch (err) {
            // A transient condition, not a property of the route table:
            // caching it would answer every later request with it until a
            // restart (review 2026-10-23). The next request builds again.
            error.OutOfMemory => return error.OutOfMemory,
            else => .{ .err = err },
        };

        lockSpin(&e.lock);
        defer e.lock.unlock();
        if (e.cached == null) {
            e.cached = result;
        } else if (result == .ok) {
            // Lost the race — another thread already published. Free our
            // redundant copy rather than leak it.
            e.gpa.free(result.ok.json);
        }
        return e.cached.?.unwrap();
    }
};

/// The generated document plus its precomputed strong `ETag` (F14): the
/// document is immutable for the Endpoint's whole lifetime (that is the
/// entire premise of caching it — see the struct doc above), so hashing it
/// once at build time and handing 304s to clients that already have it is
/// the same insight the cache itself is built on, just applied to the wire
/// instead of the CPU.
const CachedDoc = struct {
    json: []const u8,
    /// Quoted strong ETag, e.g. `"0123456789abcdef"` — a fixed-seed Wyhash
    /// fingerprint of `json` (same pattern as `filestore.versionOf`).
    etag: [18]u8,
};

/// Fixed seed ("openapi__" truncated to 8 bytes) so the ETag is stable
/// across process restarts serving the identical document, not derived
/// from ASLR/pointer/PID.
const etag_seed: u64 = 0x6f70656e6170695f;

fn etagOf(json: []const u8) [18]u8 {
    const h = std.hash.Wyhash.hash(etag_seed, json);
    var buf: [18]u8 = undefined;
    buf[0] = '"';
    _ = std.mem.print(buf[1..17], "{x:0>16}", .{h}) catch unreachable;
    buf[17] = '"';
    return buf;
}

/// A resolved `Endpoint.spec()` outcome — success or the `BuildError` that
/// would otherwise have to be reproduced (at full cost) on every request.
const CachedResult = union(enum) {
    ok: CachedDoc,
    err: BuildError,

    fn unwrap(c: CachedResult) BuildError!CachedDoc {
        return switch (c) {
            .ok => |doc| doc,
            .err => |err| err,
        };
    }
};

fn lockSpin(m: *std.atomic.Mutex) void {
    while (!m.tryLock()) std.atomic.spinLoopHint();
}

fn endpointRun(state: ?*anyopaque, ctx: *router.Ctx, next: router.Next) anyerror!void {
    const e: *Endpoint = @ptrCast(@alignCast(state.?));
    if (std.mem.eql(u8, ctx.req.path, e.path)) return serveIntercepted(e, ctx, .spec);
    if (e.docs_path) |dp| {
        if (std.mem.eql(u8, ctx.req.path, dp)) return serveIntercepted(e, ctx, .docs);
    }
    return next.run(ctx);
}

fn serveIntercepted(e: *Endpoint, ctx: *router.Ctx, what: enum { spec, docs }) anyerror!void {
    switch (ctx.req.method) {
        .get, .head => switch (what) {
            .spec => {
                const doc = try e.spec();
                // F14: the document is provably immutable for the
                // Endpoint's whole lifetime (see CachedDoc doc comment), so
                // a client that already has it can be told so with a 304
                // instead of re-sending the whole body every scrape.
                // `http.conditional` already implements the RFC 9110 §8.8.3
                // comparison (weak match, `*`, multi-value lists) and stages
                // the 304 (with `ETag`, no body) on a match; reuse it rather
                // than re-deriving those rules here.
                if (try http.conditional.apply(ctx.req, ctx.res, .{ .etag = &doc.etag })) return;
                ctx.res.setStatus(200);
                try ctx.res.setHeader("Content-Type", "application/json");
                try ctx.res.writeAll(doc.json);
            },
            .docs => {
                ctx.res.setStatus(200);
                try ctx.res.setHeader("Content-Type", "text/html; charset=utf-8");
                try ctx.res.writeAll(docs_html_head);
                try writeScriptString(ctx.res.writer(), e.path);
                try ctx.res.writeAll(docs_html_tail);
            },
        },
        else => {
            ctx.res.setStatus(405);
            try ctx.res.setHeader("Allow", "GET, HEAD");
            try ctx.res.setHeader("Content-Type", "text/plain");
            try ctx.res.writeAll("Method Not Allowed\n");
        },
    }
}

// The minimal self-contained docs page: zero external assets, vanilla JS
// fetches the spec from the Endpoint's `path` (spliced between the two
// halves as a JS string literal) and lists every operation. The script and
// style are inline, so a strict `Content-Security-Policy` (no
// `'unsafe-inline'`) blocks them -- serve the page under a policy that
// allows them, or not at all.
const docs_html_head =
    \\<!doctype html>
    \\<meta charset="utf-8">
    \\<meta name="viewport" content="width=device-width,initial-scale=1">
    \\<title>API documentation</title>
    \\<style>
    \\body{font-family:system-ui,sans-serif;margin:2rem auto;max-width:60rem;padding:0 1rem;color:#1a1a2e}
    \\h1{margin-bottom:.25rem}#v{color:#666;margin-top:0}
    \\.op{border:1px solid #ddd;border-radius:6px;padding:.6rem .8rem;margin:.5rem 0}
    \\.m{display:inline-block;min-width:4.5rem;text-align:center;font-weight:700;border-radius:4px;padding:.1rem .4rem;margin-right:.6rem;background:#e8eef9}
    \\code{font-size:1.05em}.dep{text-decoration:line-through;opacity:.6}
    \\.sum{color:#444;margin:.3rem 0 0 5.1rem}.tags{color:#888;font-size:.85em;margin-left:.6rem}
    \\</style>
    \\<h1 id="t"></h1><p id="v"></p><p id="d"></p><div id="ops"></div>
    \\<script>
    \\fetch(
;
const docs_html_tail =
    \\).then(function(r){return r.json()}).then(function(s){
    \\document.getElementById("t").textContent=s.info.title;
    \\document.getElementById("v").textContent="version "+s.info.version+" — OpenAPI "+s.openapi;
    \\document.getElementById("d").textContent=s.info.description||"";
    \\var ops=document.getElementById("ops");
    \\Object.keys(s.paths).forEach(function(p){
    \\  Object.keys(s.paths[p]).forEach(function(m){
    \\    var o=s.paths[p][m],div=document.createElement("div");div.className="op";
    \\    var head=document.createElement("div");
    \\    var b=document.createElement("span");b.className="m";b.textContent=m.toUpperCase();head.appendChild(b);
    \\    var c=document.createElement("code");c.textContent=p;if(o.deprecated)c.className="dep";head.appendChild(c);
    \\    if(o.tags){var tg=document.createElement("span");tg.className="tags";tg.textContent=o.tags.join(", ");head.appendChild(tg);}
    \\    div.appendChild(head);
    \\    if(o.summary){var su=document.createElement("div");su.className="sum";su.textContent=o.summary;div.appendChild(su);}
    \\    ops.appendChild(div);
    \\  });
    \\});
    \\});
    \\</script>
;

/// `s` as a double-quoted JS string literal safe inside an HTML `<script>`:
/// `"`, `\\` and control bytes escaped, `<` as `\\u003c` so no `</script>`
/// can close the element. The path is the developer's, but it went out raw
/// before (review 2026-10-23): a `"` in it broke the page.
fn writeScriptString(w: *std.Io.Writer, s: []const u8) std.Io.Writer.Error!void {
    jsontext.writeString(w, s, .{
        .invalid_utf8 = .verbatim,
        .short_escapes = .none,
        .escape_chars = "<",
    }) catch |e| switch (e) {
        error.WriteFailed => return error.WriteFailed,
        error.InvalidUtf8 => unreachable, // only `.reject` returns it
    };
}

// ── conformance: a real OpenAPI 3.1 structural validator ────────────────────
//
// Every generation test below checked the emitted JSON only for (a) exact
// byte-identity with a hand-typed string and (b) `std.json` well-formedness —
// which proves the writer produces *some* JSON matching what a human typed,
// never that the document is *valid OpenAPI*. (When this was written no
// OpenAPI validator was installed; openapi-spec-validator now judges a
// generated corpus -- `spec_oracle_test.zig` -- and the checker below is
// held to its verdicts on mutated documents.)
//
// This module only ever *generates* documents — it has no parser for
// arbitrary third-party OpenAPI text, so "adopt an official example and feed
// it through our parser" (the suggested alternative) does not apply as
// written. What plays the equivalent role: `oai_webhook_example` below is a
// frozen, verbatim copy of the OpenAPI Initiative's OWN official example
// document (see NOTICE for provenance/license), and `validateOpenApi31`
// implements the structural rules a real OpenAPI 3.1 document must satisfy
// (info.title/version required; at least one of paths/webhooks/components —
// the actual 3.1 relaxation of 3.0's "paths always required"; every
// operation's `responses` non-empty with a `description` per response).
// That checker is run against BOTH the adopted official document — which
// deliberately omits `paths` entirely in favor of `webhooks`+`components`,
// exercising a shape none of this module's own tests produce — and this
// module's own generated goldens below, closing the actual gap: those
// goldens now assert structural OpenAPI validity, not merely a string match
// against what a human transcribed.
pub const ConformanceError = error{
    NotAnObject,
    MissingOpenApiVersion,
    UnsupportedOpenApiVersion,
    MissingInfo,
    MissingInfoTitle,
    MissingInfoVersion,
    /// `info.license` without a string `name`, or with both `identifier`
    /// and `url` (OAS 3.1 §4.8.4: mutually exclusive).
    InvalidLicense,
    /// Top-level `tags` not an array of objects with a string `name`, or a
    /// name listed twice (OAS 3.1 §4.8.1: "Each tag name in the list MUST be
    /// unique").
    InvalidTags,
    MissingTopLevelContent,
    InvalidPathKey,
    InvalidPathItem,
    InvalidOperation,
    MissingResponses,
    EmptyResponses,
    InvalidResponse,
    MissingResponseDescription,
    /// A template expression of a path key (`{id}` in `/users/{id}`) with no
    /// `in: path` parameter of that name on the operation or its path item
    /// (OAS 3.1 §4.8.12.1). What a literal `{x}` static route segment used
    /// to put in a generated document -- built and served, refused by every
    /// validator (openapi-spec-validator, `spec_oracle_test.zig`, 2026-10-05).
    UnresolvedPathParameter,
    /// An `in: path` parameter whose name is no template expression of its
    /// path (§4.8.12.1: it MUST correspond to one).
    UndeclaredPathParameter,
    /// An `in: path` parameter without `required: true` (§4.8.12.1).
    OptionalPathParameter,
    /// Two parameters with one name and one location in the same list.
    DuplicateParameter,
    /// A parameter that is not an object with a non-empty `name`, an `in` of
    /// query/header/path/cookie, and exactly one of `schema`/`content`.
    InvalidParameter,
    /// A `responses` key that is not `default`, a status code 100-599, or a
    /// range `1XX`-`5XX`.
    InvalidResponseKey,
    /// A local `$ref` (`#/...`) whose JSON Pointer does not resolve inside the
    /// document. References to other documents are not followed.
    DanglingRef,
    /// A security requirement (top-level or per operation) naming a scheme
    /// that `components.securitySchemes` does not declare.
    UnknownSecurityScheme,
    /// A security scheme without the members its `type` needs (apiKey: `name`
    /// + `in`; http: `scheme`; oauth2: `flows` with each flow's URLs and
    /// `scopes`; openIdConnect: `openIdConnectUrl`), or a malformed
    /// requirement list.
    InvalidSecurityScheme,
    /// A `servers` entry that is not an object with a non-empty string `url`.
    InvalidServer,
    /// A `components.schemas` / `securitySchemes` key outside
    /// `[A-Za-z0-9._-]+` (OAS 3.1 §4.8.7).
    InvalidComponentName,
    /// Two operations with one `operationId` (OAS 3.1 §4.8.10: unique among
    /// all operations); openapi-spec-validator refuses it
    /// (`DuplicateOperationIDError`).
    DuplicateOperationId,
    OutOfMemory,
};

/// `gpa` is scratch for the `operationId` uniqueness check, freed before
/// returning.
pub fn validateOpenApi31(gpa: Allocator, doc: std.json.Value) ConformanceError!void {
    return validateVersion(gpa, doc, .@"3.1");
}

/// `validateOpenApi31` for a 3.2.x document: the same checks, with a Path
/// Item's `query` operation among the operations.
pub fn validateOpenApi32(gpa: Allocator, doc: std.json.Value) ConformanceError!void {
    return validateVersion(gpa, doc, .@"3.2");
}

fn validateVersion(gpa: Allocator, doc: std.json.Value, version_kind: OpenApiVersion) ConformanceError!void {
    if (doc != .object) return error.NotAnObject;
    const root = doc.object;

    const openapi_val = root.get("openapi") orelse return error.MissingOpenApiVersion;
    if (openapi_val != .string) return error.MissingOpenApiVersion;
    const prefix, const method_keys: []const []const u8 = switch (version_kind) {
        .@"3.1" => .{ "3.1.", &http_method_keys },
        .@"3.2" => .{ "3.2.", &(http_method_keys ++ [_][]const u8{"query"}) },
    };
    if (!std.mem.startsWith(u8, openapi_val.string, prefix)) return error.UnsupportedOpenApiVersion;

    const info_val = root.get("info") orelse return error.MissingInfo;
    if (info_val != .object) return error.MissingInfo;
    const title = info_val.object.get("title") orelse return error.MissingInfoTitle;
    if (title != .string or title.string.len == 0) return error.MissingInfoTitle;
    const version = info_val.object.get("version") orelse return error.MissingInfoVersion;
    if (version != .string or version.string.len == 0) return error.MissingInfoVersion;
    if (info_val.object.get("license")) |l| {
        if (l != .object) return error.InvalidLicense;
        const name = l.object.get("name") orelse return error.InvalidLicense;
        if (name != .string) return error.InvalidLicense;
        if (l.object.get("identifier") != null and l.object.get("url") != null) return error.InvalidLicense;
    }
    if (root.get("tags")) |tags| {
        if (tags != .array) return error.InvalidTags;
        var names: std.StringHashMapUnmanaged(void) = .empty;
        defer names.deinit(gpa);
        for (tags.array.items) |t| {
            if (t != .object) return error.InvalidTags;
            const name = t.object.get("name") orelse return error.InvalidTags;
            if (name != .string) return error.InvalidTags;
            const gop = try names.getOrPut(gpa, name.string);
            if (gop.found_existing) return error.InvalidTags;
        }
    }

    // OAS 3.1 §4.8.1: unlike 3.0 (where `paths` was always required), 3.1
    // makes `paths` optional PROVIDED `webhooks` or `components` describes
    // something instead — a document with none of the three describes
    // nothing at all.
    if (root.get("paths") == null and root.get("webhooks") == null and root.get("components") == null) {
        return error.MissingTopLevelContent;
    }

    if (root.get("paths")) |v| try validatePathsObject(gpa, v, .paths, method_keys);
    if (root.get("webhooks")) |v| try validatePathsObject(gpa, v, .webhooks, method_keys);

    try validateServers(root.get("servers"));
    const schemes = try validateComponents(root.get("components"));
    try validateSecurityList(root.get("security"), schemes);
    var op_ids: std.StringHashMapUnmanaged(void) = .empty;
    defer op_ids.deinit(gpa);
    inline for (.{ "paths", "webhooks" }) |key| {
        if (root.get(key)) |items| {
            var it = items.object.iterator();
            while (it.next()) |entry| {
                for (method_keys) |m| {
                    const op = entry.value_ptr.*.object.get(m) orelse continue;
                    try validateSecurityList(op.object.get("security"), schemes);
                    const id = paramField(op, "operationId") orelse continue;
                    const gop = try op_ids.getOrPut(gpa, id);
                    if (gop.found_existing) return error.DuplicateOperationId;
                }
            }
        }
    }
    try validateRefs(gpa, doc);
}

fn validateServers(servers: ?std.json.Value) ConformanceError!void {
    const list = servers orelse return;
    if (list != .array) return error.InvalidServer;
    for (list.array.items) |s| {
        if (s != .object) return error.InvalidServer;
        const url = paramField(s, "url") orelse return error.InvalidServer;
        if (url.len == 0) return error.InvalidServer;
    }
}

fn validComponentName(name: []const u8) bool {
    if (name.len == 0) return false;
    for (name) |c| {
        if (!std.ascii.isAlphanumeric(c) and c != '.' and c != '-' and c != '_') return false;
    }
    return true;
}

/// `components`: schema and scheme names well formed, each scheme complete for
/// its `type`. Returns the `securitySchemes` object (null when absent).
fn validateComponents(components: ?std.json.Value) ConformanceError!?std.json.ObjectMap {
    const c = components orelse return null;
    if (c != .object) return null;
    if (c.object.get("schemas")) |s| {
        if (s == .object) {
            for (s.object.keys()) |k| if (!validComponentName(k)) return error.InvalidComponentName;
        }
    }
    const ss = c.object.get("securitySchemes") orelse return null;
    if (ss != .object) return error.InvalidSecurityScheme;
    var it = ss.object.iterator();
    while (it.next()) |e| {
        if (!validComponentName(e.key_ptr.*)) return error.InvalidComponentName;
        try validateSecurityScheme(e.value_ptr.*);
    }
    return ss.object;
}

fn nonEmptyString(obj: std.json.Value, comptime field: []const u8) bool {
    const s = paramField(obj, field) orelse return false;
    return s.len != 0;
}

fn validateSecurityScheme(v: std.json.Value) ConformanceError!void {
    if (v != .object) return error.InvalidSecurityScheme;
    if (v.object.get("$ref") != null) return; // a Reference Object, resolved by validateRefs
    const t = paramField(v, "type") orelse return error.InvalidSecurityScheme;
    if (std.mem.eql(u8, t, "apiKey")) {
        const in = paramField(v, "in") orelse return error.InvalidSecurityScheme;
        if (!nonEmptyString(v, "name")) return error.InvalidSecurityScheme;
        for ([_][]const u8{ "query", "header", "cookie" }) |loc| {
            if (std.mem.eql(u8, in, loc)) return;
        }
        return error.InvalidSecurityScheme;
    } else if (std.mem.eql(u8, t, "http")) {
        if (!nonEmptyString(v, "scheme")) return error.InvalidSecurityScheme;
    } else if (std.mem.eql(u8, t, "oauth2")) {
        const flows = v.object.get("flows") orelse return error.InvalidSecurityScheme;
        if (flows != .object or flows.object.count() == 0) return error.InvalidSecurityScheme;
        var it = flows.object.iterator();
        while (it.next()) |e| {
            const flow = e.value_ptr.*;
            const name = e.key_ptr.*;
            if (flow != .object) return error.InvalidSecurityScheme;
            const scopes = flow.object.get("scopes") orelse return error.InvalidSecurityScheme;
            if (scopes != .object) return error.InvalidSecurityScheme;
            const need_auth = std.mem.eql(u8, name, "implicit") or std.mem.eql(u8, name, "authorizationCode");
            const need_token = std.mem.eql(u8, name, "password") or std.mem.eql(u8, name, "clientCredentials") or
                std.mem.eql(u8, name, "authorizationCode");
            if (!need_auth and !need_token) return error.InvalidSecurityScheme;
            if (need_auth and !nonEmptyString(flow, "authorizationUrl")) return error.InvalidSecurityScheme;
            if (need_token and !nonEmptyString(flow, "tokenUrl")) return error.InvalidSecurityScheme;
        }
    } else if (std.mem.eql(u8, t, "openIdConnect")) {
        if (!nonEmptyString(v, "openIdConnectUrl")) return error.InvalidSecurityScheme;
    } else if (!std.mem.eql(u8, t, "mutualTLS")) {
        return error.InvalidSecurityScheme;
    }
}

/// A `security` list: an array of objects whose keys are declared schemes.
fn validateSecurityList(list: ?std.json.Value, schemes: ?std.json.ObjectMap) ConformanceError!void {
    const l = list orelse return;
    if (l != .array) return error.InvalidSecurityScheme;
    for (l.array.items) |req| {
        if (req != .object) return error.InvalidSecurityScheme;
        var it = req.object.iterator();
        while (it.next()) |e| {
            if (e.value_ptr.* != .array) return error.InvalidSecurityScheme;
            const declared = schemes orelse return error.UnknownSecurityScheme;
            if (!declared.contains(e.key_ptr.*)) return error.UnknownSecurityScheme;
        }
    }
}

/// Every `$ref` string beginning with `#` must resolve inside `root`. Applies
/// to the whole document, so a literal `{"$ref":"#/..."}` object inside
/// example data counts as a reference too. A subtree with its own string
/// `$id` is a schema resource with its own base URI (JSON Schema 2020-12
/// §8.2.1): a `#/...` inside it points into that resource, not the document,
/// so it is not followed (openapi-spec-validator accepts
/// `{"$id":…,"$defs":{"a":…},"$ref":"#/$defs/a"}`, review 2026-10-23).
///
/// Iterative (explicit stack in `gpa`): `root` is a caller-parsed value and
/// `std.json` parses to any depth, so a recursive walk was a stack overflow
/// for a document nested ~10^5 deep (sweep OA-1).
fn validateRefs(gpa: Allocator, root: std.json.Value) ConformanceError!void {
    var stack: std.ArrayList(std.json.Value) = .empty;
    defer stack.deinit(gpa);
    var token_buf: std.ArrayList(u8) = .empty;
    defer token_buf.deinit(gpa);
    try stack.append(gpa, root);
    while (stack.pop()) |v| switch (v) {
        .object => |o| {
            if (o.get("$id")) |id| if (id == .string) continue;
            if (o.get("$ref")) |r| {
                if (r == .string and !try refResolves(gpa, &token_buf, root, r.string)) return error.DanglingRef;
            }
            for (o.values()) |child| {
                if (child == .object or child == .array) try stack.append(gpa, child);
            }
        },
        .array => |a| for (a.items) |child| {
            if (child == .object or child == .array) try stack.append(gpa, child);
        },
        else => {},
    };
}

/// Whether the URI fragment `ref` (`#/a/b`) points at an existing value. Only
/// JSON-Pointer fragments are decided; `#` alone, `#anchor` and references to
/// other documents are taken as resolving. Each token is decoded once into
/// `token_buf` and looked up by hash (a linear key scan per token made a
/// document with many refs into one large object quadratic, sweep OA-2).
fn refResolves(gpa: Allocator, token_buf: *std.ArrayList(u8), root: std.json.Value, ref: []const u8) Allocator.Error!bool {
    if (ref.len < 2 or ref[0] != '#' or ref[1] != '/') return true;
    var cur = root;
    var it = std.mem.splitScalar(u8, ref[2..], '/');
    while (it.next()) |token| {
        switch (cur) {
            .object => |o| {
                const key = try decodePointerToken(gpa, token_buf, token);
                cur = o.get(key) orelse return false;
            },
            .array => |a| {
                const idx = std.fmt.parseInt(usize, token, 10) catch return false;
                if (idx >= a.items.len) return false;
                cur = a.items[idx];
            },
            else => return false,
        }
    }
    return true;
}

/// A JSON Pointer reference token from a URI fragment as the object key it
/// names: `%XX` percent-decoded first (RFC 6901 §6: the fragment is
/// URI-encoded, so `{`/`}` of a path key arrive as `%7B`/`%7D`), then `~1` is
/// `/` and `~0` is `~` (§4). A `%` not followed by two hex digits and a `~`
/// not followed by `0`/`1` stand for themselves. The result (at most
/// `token.len` bytes) lives in `buf` until its next use.
fn decodePointerToken(gpa: Allocator, buf: *std.ArrayList(u8), token: []const u8) Allocator.Error![]const u8 {
    buf.clearRetainingCapacity();
    try buf.ensureTotalCapacity(gpa, token.len);
    var i: usize = 0;
    while (i < token.len) {
        var c = token[i];
        i += 1;
        // RFC 3986 `"%" HEXDIG HEXDIG`: exactly two hex digits (parseInt would
        // also take a sign, `%+f`, R-openapi-3).
        if (c == '%' and i + 2 <= token.len) {
            const hi = std.fmt.charToDigit(token[i], 16) catch 16;
            const lo = std.fmt.charToDigit(token[i + 1], 16) catch 16;
            if (hi < 16 and lo < 16) {
                buf.appendAssumeCapacity(hi << 4 | lo);
                i += 2;
                continue;
            }
        }
        if (c == '~' and i < token.len) {
            switch (token[i]) {
                '0' => {
                    c = '~';
                    i += 1;
                },
                '1' => {
                    c = '/';
                    i += 1;
                },
                else => {},
            }
        }
        buf.appendAssumeCapacity(c); // capacity: one output byte per consumed input byte
    }
    return buf.items;
}

const PathsKind = enum { paths, webhooks };

fn validatePathsObject(gpa: Allocator, paths_val: std.json.Value, comptime kind: PathsKind, method_keys: []const []const u8) ConformanceError!void {
    if (paths_val != .object) return error.InvalidPathItem;
    var it = paths_val.object.iterator();
    while (it.next()) |entry| {
        if (kind == .paths and (entry.key_ptr.len == 0 or entry.key_ptr.*[0] != '/')) return error.InvalidPathKey;
        // A webhook's key is a name, not a templated path.
        try validatePathItem(gpa, entry.value_ptr.*, if (kind == .paths) entry.key_ptr.* else null, method_keys);
    }
}

/// The template expressions of a path key, in order: `{a}` and `{b}` of
/// `/x/{a}/{b}`. An unclosed `{` or a `}` outside one is `InvalidPathKey`.
const TemplateIterator = struct {
    path: []const u8,
    i: usize = 0,

    fn next(t: *TemplateIterator) ConformanceError!?[]const u8 {
        while (t.i < t.path.len) : (t.i += 1) {
            switch (t.path[t.i]) {
                '}' => return error.InvalidPathKey,
                '{' => {
                    const end = std.mem.findScalarPos(u8, t.path, t.i + 1, '}') orelse return error.InvalidPathKey;
                    const name = t.path[t.i + 1 .. end];
                    if (name.len == 0 or std.mem.findScalar(u8, name, '{') != null) return error.InvalidPathKey;
                    t.i = end + 1;
                    return name;
                },
                else => {},
            }
        }
        return null;
    }
};

const parameter_locations = [_][]const u8{ "query", "header", "path", "cookie" };

const ParamKey = struct { name: []const u8, in: []const u8 };

const ParamKeyContext = struct {
    pub fn hash(_: ParamKeyContext, k: ParamKey) u64 {
        return std.hash.Wyhash.hash(std.hash.Wyhash.hash(0, k.in), k.name);
    }
    pub fn eql(_: ParamKeyContext, a: ParamKey, b: ParamKey) bool {
        return std.mem.eql(u8, a.name, b.name) and std.mem.eql(u8, a.in, b.in);
    }
};

/// A `parameters` list: each entry well formed, no (name, in) twice, every
/// path parameter required. A `$ref` entry is not resolved here. The
/// duplicate check is a hash set (a scan of the earlier entries per entry was
/// quadratic in the list length, sweep OA-3).
fn validateParameterList(gpa: Allocator, list_val: std.json.Value) ConformanceError!void {
    if (list_val != .array) return error.InvalidParameter;
    const items = list_val.array.items;
    var seen: std.HashMapUnmanaged(ParamKey, void, ParamKeyContext, std.hash_map.default_max_load_percentage) = .empty;
    defer seen.deinit(gpa);
    for (items) |p| {
        if (p != .object) return error.InvalidParameter;
        if (p.object.get("$ref") != null) {
            // Not validated itself, but it still counts as an earlier entry
            // for the ones after it when it carries a name and a location.
            if (paramField(p, "name")) |qn| if (paramField(p, "in")) |qi| try seen.put(gpa, .{ .name = qn, .in = qi }, {});
            continue;
        }
        const name = paramField(p, "name") orelse return error.InvalidParameter;
        const in = paramField(p, "in") orelse return error.InvalidParameter;
        if (name.len == 0) return error.InvalidParameter;
        for (parameter_locations) |loc| {
            if (std.mem.eql(u8, in, loc)) break;
        } else return error.InvalidParameter;
        if ((p.object.get("schema") != null) == (p.object.get("content") != null)) return error.InvalidParameter;
        if (std.mem.eql(u8, in, "path")) {
            const req = p.object.get("required") orelse return error.OptionalPathParameter;
            if (req != .bool or !req.bool) return error.OptionalPathParameter;
        }
        if ((try seen.fetchPut(gpa, .{ .name = name, .in = in }, {})) != null) return error.DuplicateParameter;
    }
}

fn paramField(p: std.json.Value, comptime field: []const u8) ?[]const u8 {
    if (p != .object) return null;
    const v = p.object.get(field) orelse return null;
    return if (v == .string) v.string else null;
}

/// The names of `list`'s (a `parameters` array, or null) `in: path`
/// parameters, added to `names`; `has_ref` is set when it holds an unresolved
/// `$ref`.
fn collectPathParams(gpa: Allocator, list: ?std.json.Value, names: *std.StringHashMapUnmanaged(void), has_ref: *bool) Allocator.Error!void {
    const l = list orelse return;
    if (l != .array) return;
    for (l.array.items) |p| {
        if (p == .object and p.object.get("$ref") != null) has_ref.* = true;
        const n = paramField(p, "name") orelse continue;
        const in = paramField(p, "in") orelse continue;
        if (std.mem.eql(u8, in, "path")) try names.put(gpa, n, {});
    }
}

/// The operation's path parameters against its path key's template, both
/// ways (§4.8.12.1). An unresolved `$ref` in either list leaves the
/// "unresolved template variable" direction undecided, so it is skipped.
/// Both directions are set lookups (a scan of both lists per template
/// variable, and of the path per parameter, was quadratic, sweep OA-3).
fn validatePathTemplate(gpa: Allocator, path: []const u8, item_params: ?std.json.Value, op_params: ?std.json.Value) ConformanceError!void {
    var declared: std.StringHashMapUnmanaged(void) = .empty;
    defer declared.deinit(gpa);
    var has_ref = false;
    try collectPathParams(gpa, op_params, &declared, &has_ref);
    try collectPathParams(gpa, item_params, &declared, &has_ref);
    var templated: std.StringHashMapUnmanaged(void) = .empty;
    defer templated.deinit(gpa);
    var it: TemplateIterator = .{ .path = path };
    while (try it.next()) |v| {
        if (!declared.contains(v) and !has_ref) return error.UnresolvedPathParameter;
        try templated.put(gpa, v, {});
    }
    // The whole path is now known to be well formed (`it` ran to its end).
    for ([_]?std.json.Value{ item_params, op_params }) |list| {
        const l = list orelse continue;
        if (l != .array) continue;
        for (l.array.items) |p| {
            const n = paramField(p, "name") orelse continue;
            const in = paramField(p, "in") orelse continue;
            if (std.mem.eql(u8, in, "path") and !templated.contains(n)) return error.UndeclaredPathParameter;
        }
    }
}

fn validResponseKey(k: []const u8) bool {
    if (std.mem.eql(u8, k, "default")) return true;
    if (k.len != 3 or k[0] < '1' or k[0] > '5') return false;
    if (k[1] == 'X' and k[2] == 'X') return true;
    return std.ascii.isDigit(k[1]) and std.ascii.isDigit(k[2]);
}

const http_method_keys = [_][]const u8{ "get", "put", "post", "delete", "options", "head", "patch", "trace" };

fn validatePathItem(gpa: Allocator, item_val: std.json.Value, path: ?[]const u8, method_keys: []const []const u8) ConformanceError!void {
    if (item_val != .object) return error.InvalidPathItem;
    const item_params = item_val.object.get("parameters");
    if (item_params) |l| try validateParameterList(gpa, l);
    var it = item_val.object.iterator();
    while (it.next()) |entry| {
        var is_method = false;
        for (method_keys) |m| {
            if (std.mem.eql(u8, entry.key_ptr.*, m)) {
                is_method = true;
                break;
            }
        }
        // Non-method keys ($ref, summary, description, servers, parameters)
        // are legal path-item members this checker does not deeply verify.
        if (!is_method) continue;
        try validateOperation(entry.value_ptr.*);
        const op_params = entry.value_ptr.*.object.get("parameters");
        if (op_params) |l| try validateParameterList(gpa, l);
        if (path) |p| try validatePathTemplate(gpa, p, item_params, op_params);
    }
}

fn validateOperation(op_val: std.json.Value) ConformanceError!void {
    if (op_val != .object) return error.InvalidOperation;
    const responses_val = op_val.object.get("responses") orelse return error.MissingResponses;
    if (responses_val != .object) return error.MissingResponses;
    if (responses_val.object.count() == 0) return error.EmptyResponses;
    var rit = responses_val.object.iterator();
    while (rit.next()) |rentry| {
        if (!validResponseKey(rentry.key_ptr.*)) return error.InvalidResponseKey;
        if (rentry.value_ptr.* != .object) return error.InvalidResponse;
        const desc = rentry.value_ptr.*.object.get("description") orelse return error.MissingResponseDescription;
        if (desc != .string) return error.MissingResponseDescription;
    }
}

/// A frozen, verbatim copy of `examples/v3.1/webhook-example.json` from the
/// OpenAPI Initiative's own `OAI/OpenAPI-Specification` repository, pinned at
/// the `3.1.0` tag (fetched 2026-08-01; Apache License 2.0 — see NOTICE).
/// Deliberately chosen because it omits `paths` entirely (using `webhooks` +
/// `components` instead) — a shape this module's own generator never
/// produces (it always emits a `paths` key, even when empty), so validating
/// this document exercises a real branch of `validateOpenApi31` that this
/// module's own goldens below cannot reach on their own.
const oai_webhook_example =
    \\{
    \\  "openapi": "3.1.0",
    \\  "info": {
    \\    "title": "Webhook Example",
    \\    "version": "1.0.0"
    \\  },
    \\  "webhooks": {
    \\    "newPet": {
    \\      "post": {
    \\        "requestBody": {
    \\          "description": "Information about a new pet in the system",
    \\          "content": {
    \\            "application/json": {
    \\              "schema": {
    \\                "$ref": "#/components/schemas/Pet"
    \\              }
    \\            }
    \\          }
    \\        },
    \\        "responses": {
    \\          "200": {
    \\            "description": "Return a 200 status to indicate that the data was received successfully"
    \\          }
    \\        }
    \\      }
    \\    }
    \\  },
    \\  "components": {
    \\    "schemas": {
    \\      "Pet": {
    \\        "required": [
    \\          "id",
    \\          "name"
    \\        ],
    \\        "properties": {
    \\          "id": {
    \\            "type": "integer",
    \\            "format": "int64"
    \\          },
    \\          "name": {
    \\            "type": "string"
    \\          },
    \\          "tag": {
    \\            "type": "string"
    \\          }
    \\        }
    \\      }
    \\    }
    \\  }
    \\}
;

test "conformance: the checker accepts the OpenAPI Initiative's own published v3.1 example" {
    const parsed = try std.json.parseFromSlice(std.json.Value, std.testing.allocator, oai_webhook_example, .{});
    defer parsed.deinit();
    try validateOpenApi31(testing.allocator, parsed.value);
}

test "conformance: the checker rejects documents missing required structure (sanity: it is not vacuous)" {
    const allocator = std.testing.allocator;
    {
        const parsed = try std.json.parseFromSlice(std.json.Value, allocator, "{\"openapi\":\"3.1.0\",\"info\":{\"title\":\"T\",\"version\":\"1\"}}", .{});
        defer parsed.deinit();
        try testing.expectError(error.MissingTopLevelContent, validateOpenApi31(testing.allocator, parsed.value));
    }
    {
        const parsed = try std.json.parseFromSlice(std.json.Value, allocator, "{\"openapi\":\"3.1.0\",\"info\":{\"title\":\"T\",\"version\":\"1\"},\"paths\":{\"/x\":{\"get\":{}}}}", .{});
        defer parsed.deinit();
        try testing.expectError(error.MissingResponses, validateOpenApi31(testing.allocator, parsed.value));
    }
    {
        const parsed = try std.json.parseFromSlice(std.json.Value, allocator, "{\"openapi\":\"2.0\",\"info\":{\"title\":\"T\",\"version\":\"1\"},\"paths\":{}}", .{});
        defer parsed.deinit();
        try testing.expectError(error.UnsupportedOpenApiVersion, validateOpenApi31(testing.allocator, parsed.value));
    }
}

// ── tests: generation (offline) ─────────────────────────────────────────────

const testing = std.testing;

fn hOk(ctx: *router.Ctx) anyerror!void {
    try ctx.res.writeAll("ok");
}
fn hHello(ctx: *router.Ctx) anyerror!void {
    try ctx.res.writeAll("hello");
}

test "generate: golden OpenAPI 3.1 document for a known route set" {
    var r = router.Router.init(testing.allocator);
    defer r.deinit();
    try r.get("/health", hOk); // undocumented → minimal operation
    try r.addDoc(.get, "/users/:id", hOk, .{
        .summary = "Fetch a user",
        .description = "Returns one user by id.",
        .tags = &.{"users"},
        .responses = &.{
            .{ .status = 200, .description = "The user" },
            .{ .status = 404, .description = "No such user" },
        },
    });
    try r.addDoc(.post, "/users", hOk, .{
        .summary = "Create a user",
        .request_schema = "{\"type\":\"object\",\"required\":[\"name\"]}",
        .responses = &.{.{ .status = 201, .description = "Created" }},
    });
    try r.addDoc(.delete, "/users/:id", hOk, .{ .deprecated = true });
    try r.get("/static/*path", hOk);

    const json = try Generator.build(testing.allocator, &r, .{
        .title = "Test API",
        .version = "1.2.3",
        .description = "A test.",
    });
    defer testing.allocator.free(json);

    try testing.expectEqualStrings("{\"openapi\":\"3.1.0\"," ++
        "\"info\":{\"title\":\"Test API\",\"version\":\"1.2.3\",\"description\":\"A test.\"}," ++
        "\"paths\":{" ++
        "\"/health\":{\"get\":{\"operationId\":\"get_health\",\"responses\":{\"200\":{\"description\":\"Successful Response\"}}}}," ++
        "\"/users/{id}\":{" ++
        "\"get\":{\"tags\":[\"users\"],\"summary\":\"Fetch a user\",\"description\":\"Returns one user by id.\"," ++
        "\"operationId\":\"get_users_id\"," ++
        "\"parameters\":[{\"name\":\"id\",\"in\":\"path\",\"required\":true,\"schema\":{\"type\":\"string\"}}]," ++
        "\"responses\":{\"200\":{\"description\":\"The user\"},\"404\":{\"description\":\"No such user\"}}}," ++
        "\"delete\":{\"operationId\":\"delete_users_id\"," ++
        "\"parameters\":[{\"name\":\"id\",\"in\":\"path\",\"required\":true,\"schema\":{\"type\":\"string\"}}]," ++
        "\"responses\":{\"200\":{\"description\":\"Successful Response\"}},\"deprecated\":true}}," ++
        "\"/users\":{\"post\":{\"summary\":\"Create a user\",\"operationId\":\"post_users\"," ++
        "\"requestBody\":{\"content\":{\"application/json\":{\"schema\":{\"type\":\"object\",\"required\":[\"name\"]}}},\"required\":true}," ++
        "\"responses\":{\"201\":{\"description\":\"Created\"}}}}," ++
        "\"/static/{path}\":{\"get\":{\"operationId\":\"get_static_path\"," ++
        "\"parameters\":[{\"name\":\"path\",\"in\":\"path\",\"required\":true,\"schema\":{\"type\":\"string\"}}]," ++
        "\"responses\":{\"200\":{\"description\":\"Successful Response\"}}}}" ++
        "}}", json);

    // The golden text is also *valid JSON* with the right top-level shape.
    const parsed = try std.json.parseFromSlice(std.json.Value, testing.allocator, json, .{});
    defer parsed.deinit();
    try testing.expectEqualStrings("3.1.0", parsed.value.object.get("openapi").?.string);
    try testing.expectEqualStrings("Test API", parsed.value.object.get("info").?.object.get("title").?.string);
    try testing.expectEqual(@as(usize, 4), parsed.value.object.get("paths").?.object.count());
    // Byte-identity with our own hand-typed string, and bare JSON
    // well-formedness, prove nothing about real OpenAPI 3.1 validity (see the
    // conformance-checker section above) — also run the real structural
    // checker against it.
    try validateOpenApi31(testing.allocator, parsed.value);
}

test "generate: buildRoutes over a plain slice equals build over the Router with the same routes" {
    var r = router.Router.init(testing.allocator);
    defer r.deinit();
    const user_doc: router.RouteDoc = .{
        .summary = "Fetch a user",
        .tags = &.{"users"},
        .responses = &.{.{ .status = 200, .description = "The user" }},
    };
    try r.get("/health", hOk);
    try r.addDoc(.get, "/users/:id", hOk, user_doc);
    try r.get("/static/*path", hOk);

    const plain = [_]router.Route{
        .{ .method = .get, .pattern = "/health" },
        .{ .method = .get, .pattern = "/users/:id", .doc = &user_doc },
        .{ .method = .get, .pattern = "/static/*path" },
    };
    const info: Info = .{ .title = "T", .version = "1" };
    const from_router = try Generator.build(testing.allocator, &r, info);
    defer testing.allocator.free(from_router);
    const from_slice = try Generator.buildRoutes(testing.allocator, &plain, info);
    defer testing.allocator.free(from_slice);
    try testing.expectEqualStrings(from_router, from_slice);
}

test "generate: empty router → valid empty-paths document, no panic" {
    var r = router.Router.init(testing.allocator);
    defer r.deinit();
    const json = try Generator.build(testing.allocator, &r, .{ .title = "T", .version = "0.0.0" });
    defer testing.allocator.free(json);
    try testing.expectEqualStrings("{\"openapi\":\"3.1.0\",\"info\":{\"title\":\"T\",\"version\":\"0.0.0\"},\"paths\":{}}", json);
    // ...and it parses.
    const parsed = try std.json.parseFromSlice(std.json.Value, testing.allocator, json, .{});
    defer parsed.deinit();
    try testing.expectEqual(@as(usize, 0), parsed.value.object.get("paths").?.object.count());
    try validateOpenApi31(testing.allocator, parsed.value); // an empty `paths` object still satisfies §4.8.1
}

test "generate: method grouping is deterministic (enum order, not registration order)" {
    var r = router.Router.init(testing.allocator);
    defer r.deinit();
    try r.post("/thing", hOk); // registered before get...
    try r.get("/thing", hOk);
    const json = try Generator.build(testing.allocator, &r, .{ .title = "T", .version = "1" });
    defer testing.allocator.free(json);
    // ...but emitted in http.Method declaration order: get before post.
    try testing.expectEqualStrings("{\"openapi\":\"3.1.0\",\"info\":{\"title\":\"T\",\"version\":\"1\"}," ++
        "\"paths\":{\"/thing\":{" ++
        "\"get\":{\"operationId\":\"get_thing\",\"responses\":{\"200\":{\"description\":\"Successful Response\"}}}," ++
        "\"post\":{\"operationId\":\"post_thing\",\"responses\":{\"200\":{\"description\":\"Successful Response\"}}}" ++
        "}}}", json);
}

test "generate: TRACE is an operation; CONNECT, QUERY and extension-method routes are left out" {
    var r = router.Router.init(testing.allocator);
    defer r.deinit();
    try r.add(.other, "/thing", hOk);
    try r.add(.connect, "/thing", hOk);
    try r.query("/thing", hOk);
    try r.add(.trace, "/thing", hOk);
    const json = try Generator.build(testing.allocator, &r, .{ .title = "T", .version = "1" });
    defer testing.allocator.free(json);
    try testing.expectEqualStrings("{\"openapi\":\"3.1.0\",\"info\":{\"title\":\"T\",\"version\":\"1\"}," ++
        "\"paths\":{\"/thing\":{" ++
        "\"trace\":{\"operationId\":\"trace_thing\",\"responses\":{\"200\":{\"description\":\"Successful Response\"}}}" ++
        "}}}", json);
    const parsed = try std.json.parseFromSlice(std.json.Value, testing.allocator, json, .{});
    defer parsed.deinit();
    try validateOpenApi31(testing.allocator, parsed.value);
}

/// What `validate.writeJsonSchemaFor(T)` writes for a query struct
/// `{ q: []const u8, limit: u8 = 20 }` -- the text a consumer passes.
const query_schema_text =
    \\{"type":"object","properties":{"q":{"type":"string"},"limit":{"type":"integer","minimum":0,"maximum":255}},"required":["q"]}
;

// External anchor: `testdata/oas32_document.json` is this output, and it
// validates against the OpenAPI Initiative's 3.2 JSON Schema
// (`tools/oas_schema_check.py`, which pins the schema by hash).
test "generate: 3.2 is opt-in, adds the query operation and passes validateOpenApi32 only" {
    var r = router.Router.init(testing.allocator);
    defer r.deinit();
    try r.add(.other, "/items", hOk);
    try r.add(.connect, "/items", hOk);
    try r.addDoc(.query, "/items", hOk, .{
        .summary = "Search items",
        .request_schema = "{\"type\":\"object\",\"properties\":{\"q\":{\"type\":\"string\"}}}",
    });
    try r.add(.get, "/items", hOk);
    try r.query("/only/:id", hOk);
    const info: Info = .{ .title = "T", .version = "1", .openapi_version = .@"3.2" };
    const json = try Generator.build(testing.allocator, &r, info);
    defer testing.allocator.free(json);
    try testing.expectEqualStrings(std.mem.trimEnd(u8, @embedFile("testdata/oas32_document.json"), "\n"), json);

    const parsed = try std.json.parseFromSlice(std.json.Value, testing.allocator, json, .{});
    defer parsed.deinit();
    try validateOpenApi32(testing.allocator, parsed.value);
    try testing.expectError(error.UnsupportedOpenApiVersion, validateOpenApi31(testing.allocator, parsed.value));

    // The 3.1 document of the same table has no query operation anywhere.
    const old = try Generator.build(testing.allocator, &r, .{ .title = "T", .version = "1" });
    defer testing.allocator.free(old);
    try testing.expect(std.mem.startsWith(u8, old, "{\"openapi\":\"3.1.0\","));
    try testing.expect(std.mem.find(u8, old, "\"query\":{") == null);

    // The 3.2 checker reads the query operation: the same id on two is refused.
    var dup = try std.json.parseFromSlice(std.json.Value, testing.allocator, qj("{'openapi':'3.2.0','info':{'title':'T','version':'1'},'paths':{'/a':{'query':{'operationId':'x','responses':{'200':{'description':'d'}}}},'/b':{'get':{'operationId':'x','responses':{'200':{'description':'d'}}}}}}"), .{});
    defer dup.deinit();
    try testing.expectError(error.DuplicateOperationId, validateOpenApi32(testing.allocator, dup.value));
}

test "validate: the query operation is checked in 3.2 paths and webhooks, and is no operation in 3.1" {
    const gpa = testing.allocator;
    // A `query` operation without `responses`, under `paths` and `webhooks`.
    const bodies = [_][]const u8{
        "'paths':{'/a':{'query':{}}}",
        "'paths':{},'webhooks':{'w':{'query':{}}}",
    };
    inline for (bodies) |body| {
        var v32 = try std.json.parseFromSlice(std.json.Value, gpa, qj("{'openapi':'3.2.0','info':{'title':'T','version':'1'}," ++ body ++ "}"), .{});
        defer v32.deinit();
        try testing.expectError(error.MissingResponses, validateOpenApi32(gpa, v32.value));
        var v31 = try std.json.parseFromSlice(std.json.Value, gpa, qj("{'openapi':'3.1.0','info':{'title':'T','version':'1'}," ++ body ++ "}"), .{});
        defer v31.deinit();
        try validateOpenApi31(gpa, v31.value);
        try testing.expectError(error.UnsupportedOpenApiVersion, validateOpenApi32(gpa, v31.value));
    }
}

// External anchor, frozen 2026-09-28: the document this test expects,
// verbatim, is `OK` to `openapi-spec-validator --schema 3.1`; the same
// document with a parameter repeated is refused ("Duplicate parameter `x`"),
// and with `in: "querystring"` refused by the schema -- the validator does
// read the parameters, so its OK is about them.
test "generate: query_schema becomes in:query parameters after the path's, required from the schema" {
    var r = router.Router.init(testing.allocator);
    defer r.deinit();
    try r.addDoc(.get, "/orgs/:org/search", hOk, .{ .query_schema = query_schema_text });
    try r.addDoc(.get, "/all", hOk, .{ .query_schema = "{\"type\":\"object\",\"properties\":{\"x\":{\"type\":\"boolean\"}}}" });
    const json = try Generator.build(testing.allocator, &r, .{ .title = "T", .version = "1" });
    defer testing.allocator.free(json);
    try testing.expectEqualStrings("{\"openapi\":\"3.1.0\",\"info\":{\"title\":\"T\",\"version\":\"1\"}," ++
        "\"paths\":{" ++
        "\"/orgs/{org}/search\":{\"get\":{\"operationId\":\"get_orgs_org_search\",\"parameters\":[" ++
        "{\"name\":\"org\",\"in\":\"path\",\"required\":true,\"schema\":{\"type\":\"string\"}}," ++
        "{\"name\":\"q\",\"in\":\"query\",\"required\":true,\"schema\":{\"type\":\"string\"}}," ++
        "{\"name\":\"limit\",\"in\":\"query\",\"required\":false,\"schema\":{\"type\":\"integer\",\"minimum\":0,\"maximum\":255}}" ++
        "],\"responses\":{\"200\":{\"description\":\"Successful Response\"}}}}," ++
        "\"/all\":{\"get\":{\"operationId\":\"get_all\",\"parameters\":[" ++
        "{\"name\":\"x\",\"in\":\"query\",\"required\":false,\"schema\":{\"type\":\"boolean\"}}" ++
        "],\"responses\":{\"200\":{\"description\":\"Successful Response\"}}}}" ++
        "}}", json);
    const parsed = try std.json.parseFromSlice(std.json.Value, testing.allocator, json, .{});
    defer parsed.deinit();
    try validateOpenApi31(testing.allocator, parsed.value);
}

// External anchor, frozen 2026-09-28: the document this test expects is `OK`
// to `openapi-spec-validator --schema 3.1`.
test "generate: an allOf query_schema (derived + declared rules) merges parameters by name" {
    var r = router.Router.init(testing.allocator);
    defer r.deinit();
    // What `validate.writeJsonSchemaFor` writes for a `T` with
    // `validate_rules`: the declared part may add a bound, a requirement, or
    // a parameter `T` does not decode.
    try r.addDoc(.get, "/s", hOk, .{ .query_schema =
        \\{"allOf":[{"type":"object","properties":{"q":{"type":"string"},"limit":{"type":"integer","minimum":0,"maximum":255}},"required":["q"]},{"properties":{"limit":{"type":"integer","maximum":100},"token":{"type":"string"}},"required":["token"]}]}
    });
    // A struct with no fields: an object with no properties, no parameters.
    try r.addDoc(.get, "/none", hOk, .{ .query_schema = "{\"type\":\"object\"}" });
    const json = try Generator.build(testing.allocator, &r, .{ .title = "T", .version = "1" });
    defer testing.allocator.free(json);
    try testing.expectEqualStrings("{\"openapi\":\"3.1.0\",\"info\":{\"title\":\"T\",\"version\":\"1\"}," ++
        "\"paths\":{" ++
        "\"/s\":{\"get\":{\"operationId\":\"get_s\",\"parameters\":[" ++
        "{\"name\":\"q\",\"in\":\"query\",\"required\":true,\"schema\":{\"type\":\"string\"}}," ++
        "{\"name\":\"limit\",\"in\":\"query\",\"required\":false,\"schema\":{\"allOf\":[" ++
        "{\"type\":\"integer\",\"minimum\":0,\"maximum\":255},{\"type\":\"integer\",\"maximum\":100}]}}," ++
        "{\"name\":\"token\",\"in\":\"query\",\"required\":true,\"schema\":{\"type\":\"string\"}}" ++
        "],\"responses\":{\"200\":{\"description\":\"Successful Response\"}}}}," ++
        "\"/none\":{\"get\":{\"operationId\":\"get_none\",\"responses\":{\"200\":{\"description\":\"Successful Response\"}}}}" ++
        "}}", json);
    const parsed = try std.json.parseFromSlice(std.json.Value, testing.allocator, json, .{});
    defer parsed.deinit();
    try validateOpenApi31(testing.allocator, parsed.value);
}

test "generate: a query_schema that does not name parameters is error.InvalidQuerySchema" {
    const bad = [_][]const u8{
        "{nope",
        "[]",
        "{\"allOf\":{}}",
        "{\"allOf\":[1]}",
        "{\"allOf\":[{\"properties\":{\"a\":{}}},{\"required\":[\"b\"]}]}",
        "{\"properties\":[]}",
        "{\"properties\":{},\"required\":\"q\"}",
        "{\"properties\":{\"a\":{}},\"required\":[\"b\"]}",
        "{\"properties\":{\"a\":{}},\"required\":[1]}",
        "{\"properties\":{\"a\":{},\"a\":{}}}",
    };
    for (bad) |text| {
        var r = router.Router.init(testing.allocator);
        defer r.deinit();
        try r.addDoc(.get, "/x", hOk, .{ .query_schema = text });
        try testing.expectError(error.InvalidQuerySchema, Generator.build(testing.allocator, &r, .{ .title = "T", .version = "1" }));
    }
}

test "generate: router's `{name}` captures, whole and inside a segment, become path templates and parameters" {
    // Since router took chi's `{name}` spelling (2026-10-07), "/users/{id}"
    // is the same route as "/users/:id" -- the router refuses the second
    // registration itself, so this module's F5 collision check is left to
    // the pairs that still convert alike (`:p` vs `*p`, below).
    var r = router.Router.init(testing.allocator);
    defer r.deinit();
    try r.addDoc(.get, "/users/:id", hOk, .{ .summary = "First" });
    try testing.expectError(error.DuplicateRoute, r.addDoc(.get, "/users/{id}", hOk, .{ .summary = "Second" }));
    try r.get("/files/{name}.{ext}", hOk);
    try r.get("/static/*", hOk);
    try r.get("/d/{date:[0-9]{4}-[0-9]{2}}/{id:[0-9]+}.json", hOk);

    const json = try Generator.build(testing.allocator, &r, .{ .title = "T", .version = "1" });
    defer testing.allocator.free(json);
    const parsed = try std.json.parseFromSlice(std.json.Value, testing.allocator, json, .{});
    defer parsed.deinit();
    try validateOpenApi31(testing.allocator, parsed.value);
    const paths = parsed.value.object.get("paths").?.object;
    const files = paths.get("/files/{name}.{ext}").?.object.get("get").?.object;
    try testing.expectEqualStrings("get_files_name.ext", files.get("operationId").?.string);
    const params = files.get("parameters").?.array.items;
    try testing.expectEqual(@as(usize, 2), params.len);
    try testing.expectEqualStrings("name", params[0].object.get("name").?.string);
    try testing.expectEqualStrings("ext", params[1].object.get("name").?.string);
    try testing.expect(paths.get("/static/{*}") != null);
    // A regexp constraint is not part of the template.
    const d = paths.get("/d/{date}/{id}.json").?.object.get("get").?.object;
    try testing.expectEqualStrings("get_d_date_id.json", d.get("operationId").?.string);
    try testing.expectEqual(@as(usize, 2), d.get("parameters").?.array.items.len);
}

test "generate: /f/:p and /f/*p collide too (F5) — audit's own repro" {
    var r = router.Router.init(testing.allocator);
    defer r.deinit();
    try r.addDoc(.get, "/f/:p", hOk, .{ .summary = "param" });
    try r.addDoc(.get, "/f/*p", hOk, .{ .summary = "wildcard" });

    try testing.expectError(
        error.PathCollision,
        Generator.build(testing.allocator, &r, .{ .title = "T", .version = "1" }),
    );
}

test "generate: same converted path, DIFFERENT methods, is NOT a collision (F5 does not over-fire)" {
    var r = router.Router.init(testing.allocator);
    defer r.deinit();
    try r.addDoc(.get, "/f/:p", hOk, .{ .summary = "read" });
    try r.addDoc(.post, "/f/*p", hOk, .{ .summary = "write" });

    const json = try Generator.build(testing.allocator, &r, .{ .title = "T", .version = "1" });
    defer testing.allocator.free(json);
    const parsed = try std.json.parseFromSlice(std.json.Value, testing.allocator, json, .{});
    defer parsed.deinit();
    const path_item = parsed.value.object.get("paths").?.object.get("/f/{p}").?.object;
    try testing.expectEqual(@as(usize, 2), path_item.count()); // "get" AND "post", both present
    try testing.expectEqualStrings("read", path_item.get("get").?.object.get("summary").?.string);
    try testing.expectEqualStrings("write", path_item.get("post").?.object.get("summary").?.string);
}

test "generate: malformed request_schema → error.InvalidRequestSchema" {
    var r = router.Router.init(testing.allocator);
    defer r.deinit();
    try r.addDoc(.post, "/x", hOk, .{ .request_schema = "{nope" });
    try testing.expectError(
        error.InvalidRequestSchema,
        Generator.build(testing.allocator, &r, .{ .title = "T", .version = "1" }),
    );
}

fn excludeInternal(rt: router.Route) bool {
    return !std.mem.startsWith(u8, rt.pattern, "/internal");
}
test "generate: Info.include filters a route out of the document entirely (F11)" {
    var r = router.Router.init(testing.allocator);
    defer r.deinit();
    try r.get("/public", hOk);
    try r.get("/internal/rotate-key", hOk);

    // Without a filter: both routes appear (pre-fix, and still the default).
    {
        const json = try Generator.build(testing.allocator, &r, .{ .title = "T", .version = "1" });
        defer testing.allocator.free(json);
        const parsed = try std.json.parseFromSlice(std.json.Value, testing.allocator, json, .{});
        defer parsed.deinit();
        const paths = parsed.value.object.get("paths").?.object;
        try testing.expect(paths.get("/public") != null);
        try testing.expect(paths.get("/internal/rotate-key") != null);
    }
    // With a filter: the excluded route is gone, not merely marked.
    {
        const json = try Generator.build(testing.allocator, &r, .{
            .title = "T",
            .version = "1",
            .include = excludeInternal,
        });
        defer testing.allocator.free(json);
        const parsed = try std.json.parseFromSlice(std.json.Value, testing.allocator, json, .{});
        defer parsed.deinit();
        const paths = parsed.value.object.get("paths").?.object;
        try testing.expect(paths.get("/public") != null);
        try testing.expect(paths.get("/internal/rotate-key") == null);
        try testing.expectEqual(@as(usize, 1), paths.count());
    }
}

test "generate: non-UTF-8 metadata is rejected, not silently turned into a JSON array (F4)" {
    // Before this fix: `std.json.Stringify.write([]const u8)` does not
    // validate UTF-8 -- it switches a non-UTF-8 slice from a JSON string
    // to a JSON array of byte values instead, silently, contradicting a
    // PASS-log claim ("route metadata cannot break the document
    // structure") this audit round falsified. JSON text MUST be valid
    // UTF-8 (RFC 8259 §8.1).
    const bad = "Acme\xffAPI";
    try testing.expect(!std.unicode.utf8ValidateSlice(bad)); // the fixture is genuinely invalid

    {
        var r = router.Router.init(testing.allocator);
        defer r.deinit();
        try r.get("/x", hOk);
        try testing.expectError(
            error.InvalidUtf8,
            Generator.build(testing.allocator, &r, .{ .title = bad, .version = "1" }),
        );
    }
    {
        // Route metadata (not just Info), and the pattern/path itself.
        var r = router.Router.init(testing.allocator);
        defer r.deinit();
        try r.addDoc(.get, "/x", hOk, .{ .summary = bad });
        try testing.expectError(
            error.InvalidUtf8,
            Generator.build(testing.allocator, &r, .{ .title = "T", .version = "1" }),
        );
    }
    {
        var r = router.Router.init(testing.allocator);
        defer r.deinit();
        try r.addDoc(.get, "/bad" ++ "\xff" ++ "seg", hOk, .{});
        try testing.expectError(
            error.InvalidUtf8,
            Generator.build(testing.allocator, &r, .{ .title = "T", .version = "1" }),
        );
    }
    {
        // A response description, too (mutation 2026-10-04: dropping its
        // check survived -- only summary, title and pattern were tested).
        var r = router.Router.init(testing.allocator);
        defer r.deinit();
        try r.addDoc(.get, "/x", hOk, .{ .responses = &.{.{ .status = 200, .description = bad }} });
        try testing.expectError(
            error.InvalidUtf8,
            Generator.build(testing.allocator, &r, .{ .title = "T", .version = "1" }),
        );
    }
    // Valid UTF-8 (including non-ASCII) keeps working.
    {
        var r = router.Router.init(testing.allocator);
        defer r.deinit();
        try r.get("/x", hOk);
        const json = try Generator.build(testing.allocator, &r, .{ .title = "Acmé API", .version = "1" });
        defer testing.allocator.free(json);
        try testing.expect(std.unicode.utf8ValidateSlice(json));
    }
}

test "generate: Generator.build now runs its own validateOpenApi31 on its own output (F9), closing F12 (empty title) as a side effect" {
    // F9: the checker existed and already caught this class of defect
    // (`MissingInfoTitle`) in this module's own tests, but `build` never
    // ran it on a real document before handing it to a caller. F12 (empty
    // `info.title`/`version` silently emitted) is a strict subset of F9 --
    // wiring the checker in closes both with one fix, verified here.
    var r = router.Router.init(testing.allocator);
    defer r.deinit();
    try r.get("/x", hOk);
    try testing.expectError(
        error.MissingInfoTitle,
        Generator.build(testing.allocator, &r, .{ .title = "", .version = "1" }),
    );
    try testing.expectError(
        error.MissingInfoVersion,
        Generator.build(testing.allocator, &r, .{ .title = "T", .version = "" }),
    );
    // A well-formed document still builds and still passes the checker
    // (proving the self-check isn't just rejecting everything).
    const json = try Generator.build(testing.allocator, &r, .{ .title = "T", .version = "1" });
    defer testing.allocator.free(json);
    const parsed = try std.json.parseFromSlice(std.json.Value, testing.allocator, json, .{});
    defer parsed.deinit();
    try validateOpenApi31(testing.allocator, parsed.value);
}

// ── external anchor: independently validated by `openapi_spec_validator` ───
//
// The structural checker above (`validateOpenApi31`) and the adopted OAI
// example prove this module accepts a real document and that its own hand-
// written rules fire — neither proves a real, schema-driven OpenAPI 3.1
// validator agrees. `openapi_spec_validator` (the JSON-Schema-backed
// reference implementation, `/usr/bin/openapi-spec-validator`, installed by
// the user 2026-09-11 for exactly this — Q6, `QUESTIONS-ROUND-2.md`) was run
// offline against four documents:
//
//   1. The exact JSON this module's own `Generator.build` produces for the
//      route set in "generate: golden OpenAPI 3.1 document for a known
//      route set" below (reproduced verbatim as `own_generated_document`,
//      RE-VERIFIED 2026-09-11 after openapi-F13 added `operationId`):
//      `openapi-spec-validator --schema 3.1 own_generated_document.json` ->
//      `OK`, exit 0 — a real, independent, schema-based validator confirms
//      this module's own output, `operationId` included, is a genuinely
//      valid OpenAPI 3.1 document, not merely "well-formed JSON that
//      satisfies our own checker".
//   2. A deliberately invalid document, `response_missing_description`,
//      missing the (real, OAS-required) `description` on a response object.
//      `openapi_spec_validator` rejected it: `OpenAPIValidationError:
//      'description' is a required property` (2026-08-01, verbatim) — the
//      SAME reason this module's own `validateOpenApi31` already reports as
//      `error.MissingResponseDescription`, confirmed against the real spec
//      rather than assumed.
//   3. openapi-F13 (2026-09-11): a document with two operations sharing one
//      `operationId` (OAS 3.1 §4.8.10: "operationId... MUST be unique among
//      all operations described in the API") — `openapi_spec_validator`
//      REJECTED it: `Operation ID 'dupe' for 'get' in '/b' is not unique`,
//      exit 1. This is the property `writeOperationId`'s doc comment claims
//      "by construction" (`operationId` is textually `(method,
//      converted_path)`, and F5's `error.PathCollision` already guarantees
//      that pair cannot repeat in one document) — independently confirmed
//      to be a real, checked constraint, not an assumed one.
//   4. The SAME golden document with `operationId` REMOVED from one
//      operation, everything else unchanged — `openapi_spec_validator`
//      still accepts it (`operationId` is optional per OAS 3.1), confirming
//      #1's PASS is not an artifact of every operation having one.
//
// **No disagreement was found** for any of the four. Per the governing
// rule, the tool is run offline and its verdict frozen in this comment;
// the committed tests do not shell out or open a socket. No `/NOTICE`
// entry: `openapi_spec_validator` is used purely as a black-box validating
// oracle (root NOTICE §0, the relationship already recorded for
// `protobuf`/`syslog`/`opcua`/
// `wireguard`/`xmlsec1`) — the module's existing NOTICE for the adopted OAI
// example document is unrelated and unaffected.
const own_generated_document = "{\"openapi\":\"3.1.0\"," ++
    "\"info\":{\"title\":\"Test API\",\"version\":\"1.2.3\",\"description\":\"A test.\"}," ++
    "\"paths\":{" ++
    "\"/health\":{\"get\":{\"operationId\":\"get_health\",\"responses\":{\"200\":{\"description\":\"Successful Response\"}}}}," ++
    "\"/users/{id}\":{" ++
    "\"get\":{\"tags\":[\"users\"],\"summary\":\"Fetch a user\",\"description\":\"Returns one user by id.\"," ++
    "\"operationId\":\"get_users_id\"," ++
    "\"parameters\":[{\"name\":\"id\",\"in\":\"path\",\"required\":true,\"schema\":{\"type\":\"string\"}}]," ++
    "\"responses\":{\"200\":{\"description\":\"The user\"},\"404\":{\"description\":\"No such user\"}}}," ++
    "\"delete\":{\"operationId\":\"delete_users_id\"," ++
    "\"parameters\":[{\"name\":\"id\",\"in\":\"path\",\"required\":true,\"schema\":{\"type\":\"string\"}}]," ++
    "\"responses\":{\"200\":{\"description\":\"Successful Response\"}},\"deprecated\":true}}," ++
    "\"/users\":{\"post\":{\"summary\":\"Create a user\",\"operationId\":\"post_users\"," ++
    "\"requestBody\":{\"content\":{\"application/json\":{\"schema\":{\"type\":\"object\",\"required\":[\"name\"]}}},\"required\":true}," ++
    "\"responses\":{\"201\":{\"description\":\"Created\"}}}}," ++
    "\"/static/{path}\":{\"get\":{\"operationId\":\"get_static_path\"," ++
    "\"parameters\":[{\"name\":\"path\",\"in\":\"path\",\"required\":true,\"schema\":{\"type\":\"string\"}}]," ++
    "\"responses\":{\"200\":{\"description\":\"Successful Response\"}}}}" ++
    "}}";

test "external anchor: our generator's own output is genuinely valid OpenAPI 3.1 (frozen 2026-08-01)" {
    var r = router.Router.init(testing.allocator);
    defer r.deinit();
    try r.get("/health", hOk);
    try r.addDoc(.get, "/users/:id", hOk, .{
        .summary = "Fetch a user",
        .description = "Returns one user by id.",
        .tags = &.{"users"},
        .responses = &.{
            .{ .status = 200, .description = "The user" },
            .{ .status = 404, .description = "No such user" },
        },
    });
    try r.addDoc(.post, "/users", hOk, .{
        .summary = "Create a user",
        .request_schema = "{\"type\":\"object\",\"required\":[\"name\"]}",
        .responses = &.{.{ .status = 201, .description = "Created" }},
    });
    try r.addDoc(.delete, "/users/:id", hOk, .{ .deprecated = true });
    try r.get("/static/*path", hOk);

    const json = try Generator.build(testing.allocator, &r, .{
        .title = "Test API",
        .version = "1.2.3",
        .description = "A test.",
    });
    defer testing.allocator.free(json);

    // The exact bytes `openapi_spec_validator.validate()` accepted with no
    // exception raised.
    try testing.expectEqualStrings(own_generated_document, json);
}

test "external anchor: response schemas and bearer auth (frozen 2026-09-22)" {
    const routes = [_]router.Route{
        .{ .method = .post, .pattern = "/users", .doc = &.{
            .summary = "Create a user",
            .request_schema = "{\"type\":\"object\",\"properties\":{\"name\":{\"type\":\"string\"}},\"required\":[\"name\"]}",
            .responses = &.{
                .{ .status = 201, .description = "Created", .schema = "{\"type\":\"object\",\"properties\":{\"id\":{\"type\":\"integer\"}}}" },
                .{ .status = 422, .description = "Invalid body", .media_type = "application/problem+json", .schema = "{\"type\":\"object\"}" },
                .{ .status = 401, .description = "No valid token" },
            },
        } },
    };
    const json = try Generator.buildRoutes(testing.allocator, &routes, .{
        .title = "T",
        .version = "1",
        .bearer_auth = true,
    });
    defer testing.allocator.free(json);
    // The exact bytes `openapi_spec_validator.validate()` 0.7.1 accepted.
    try testing.expectEqualStrings(
        \\{"openapi":"3.1.0","info":{"title":"T","version":"1"},"security":[{"bearerAuth":[]}],"paths":{"/users":{"post":{"summary":"Create a user","operationId":"post_users","requestBody":{"content":{"application/json":{"schema":{"type":"object","properties":{"name":{"type":"string"}},"required":["name"]}}},"required":true},"responses":{"201":{"description":"Created","content":{"application/json":{"schema":{"type":"object","properties":{"id":{"type":"integer"}}}}}},"422":{"description":"Invalid body","content":{"application/problem+json":{"schema":{"type":"object"}}}},"401":{"description":"No valid token"}}}}},"components":{"securitySchemes":{"bearerAuth":{"type":"http","scheme":"bearer"}}}}
    , json);
}

test "generate: malformed response schema -> error.InvalidResponseSchema" {
    const routes = [_]router.Route{.{ .method = .get, .pattern = "/x", .doc = &.{
        .responses = &.{.{ .status = 200, .description = "ok", .schema = "{nope" }},
    } }};
    try testing.expectError(error.InvalidResponseSchema, Generator.buildRoutes(testing.allocator, &routes, .{ .title = "T", .version = "1" }));
}

test "external anchor: a document our checker rejects, a real validator rejects too — same reason (frozen 2026-08-01)" {
    const allocator = testing.allocator;
    const response_missing_description =
        \\{"openapi":"3.1.0","info":{"title":"Bad API","version":"1.0.0"},
        \\ "paths":{"/broken":{"get":{"responses":{"200":{}}}}}}
    ;
    const parsed = try std.json.parseFromSlice(std.json.Value, allocator, response_missing_description, .{});
    defer parsed.deinit();
    // Our own checker: error.MissingResponseDescription.
    // openapi_spec_validator (2026-08-01, verbatim): OpenAPIValidationError:
    // 'description' is a required property (validating
    // .paths./broken.get.responses.200 against the OAS 3.1 Response Object
    // schema) — the same structural defect, independently confirmed.
    try testing.expectError(error.MissingResponseDescription, validateOpenApi31(testing.allocator, parsed.value));
}

// ── tests: endpoint over the socket-free server codec ───────────────────────

const Reader = std.Io.Reader;

/// Drive a router through `http.Server.serveStream` with canned wire bytes
/// (same harness as the router/metrics tests).
fn runWire(r: *router.Router, bytes: []const u8, out_buf: []u8) []const u8 {
    var in: Reader = .fixed(bytes);
    var out: Writer = .fixed(out_buf);
    var head_buf: [2048]u8 = undefined;
    var request_body_buf: [256]u8 = undefined;
    var response_body_buf: [8192]u8 = undefined;
    var chunk_buf: [128]u8 = undefined;
    http.Server.serveStream(.{
        .handler = r.handler(),
        .context = r,
        .server_name = null, // keep assertions free of Server/Date noise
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

test "endpoint: serves the spec, 405 on other methods, passthrough elsewhere" {
    var r = router.Router.init(testing.allocator);
    defer r.deinit();
    var e: Endpoint = .{
        .gpa = testing.allocator,
        .router = &r,
        .info = .{ .title = "Wired API", .version = "2.0" },
    };
    defer e.deinit();
    // Middleware first (chi's rule) — the spec is generated lazily on first
    // request, so it still sees the routes registered below.
    try r.use(e.middleware());
    try r.get("/hello", hHello);
    try r.addDoc(.get, "/users/:id", hOk, .{ .summary = "Fetch" });

    var buf: [16384]u8 = undefined;
    { // GET /openapi.json → 200 application/json, parses, contains the routes
        const got = runWire(&r, wire("GET", "/openapi.json"), &buf);
        try expectStatus(got, "200");
        try expectHeaderLine(got, "Content-Type: application/json");
        const parsed = try std.json.parseFromSlice(std.json.Value, testing.allocator, bodyOf(got), .{});
        defer parsed.deinit();
        const paths = parsed.value.object.get("paths").?.object;
        try testing.expect(paths.get("/hello") != null);
        const get_users = paths.get("/users/{id}").?.object.get("get").?.object;
        try testing.expectEqualStrings("Fetch", get_users.get("summary").?.string);
        try testing.expectEqualStrings("Wired API", parsed.value.object.get("info").?.object.get("title").?.string);
    }
    { // wrong method on the spec path → 405 + Allow
        const got = runWire(&r, wire("POST", "/openapi.json"), &buf);
        try expectStatus(got, "405");
        try expectHeaderLine(got, "Allow: GET, HEAD");
    }
    { // HEAD is accepted too (the Allow header above advertises it)
        const got = runWire(&r, wire("HEAD", "/openapi.json"), &buf);
        try expectStatus(got, "200");
        try expectHeaderLine(got, "Content-Type: application/json");
    }
    { // other paths pass through to the routes
        const got = runWire(&r, wire("GET", "/hello"), &buf);
        try expectStatus(got, "200");
        try testing.expectEqualStrings("hello", bodyOf(got));
    }
    { // no docs page unless enabled
        try expectStatus(runWire(&r, wire("GET", "/docs"), &buf), "404");
    }
}

test "endpoint: the spec is built once and cached, not regenerated per request (F1)" {
    var r = router.Router.init(testing.allocator);
    defer r.deinit();
    var e: Endpoint = .{
        .gpa = testing.allocator,
        .router = &r,
        .info = .{ .title = "T", .version = "1" },
    };
    defer e.deinit();
    try r.use(e.middleware());
    try r.get("/hello", hHello);

    var buf: [16384]u8 = undefined;
    // First request builds (and caches) the document — "/late" is not
    // registered yet, so it must be absent.
    const first = runWire(&r, wire("GET", "/openapi.json"), &buf);
    try expectStatus(first, "200");
    try testing.expect(std.mem.find(u8, bodyOf(first), "/late") == null);

    // Register a route AFTER the cache was populated. A per-request
    // generator (the old behavior) would pick this up on the very next
    // request; a cache must not.
    try r.get("/late", hHello);
    const second = runWire(&r, wire("GET", "/openapi.json"), &buf);
    try expectStatus(second, "200");
    try testing.expect(std.mem.find(u8, bodyOf(second), "/late") == null);
}

fn clkNs(comptime which: std.os.linux.clockid_t) u64 {
    var ts: std.posix.timespec = undefined;
    if (std.posix.errno(std.posix.system.clock_gettime(which, &ts)) != .SUCCESS) return 0;
    return @as(u64, @intCast(ts.sec)) * 1_000_000_000 + @as(u64, @intCast(ts.nsec));
}
fn cpuNs() u64 {
    return clkNs(.PROCESS_CPUTIME_ID);
}
fn monoNs() u64 {
    return clkNs(.MONOTONIC);
}

fn addBenchRoutes(r: *router.Router, n: usize, poison_last: bool) !void {
    var name_buf: [64]u8 = undefined;
    var i: usize = 0;
    while (i < n) : (i += 1) {
        const p = try std.mem.print(&name_buf, "/api/v1/resource{d}/:id", .{i});
        const last = (i == n - 1);
        try r.addDoc(.get, p, hOk, .{
            .summary = "Fetch one",
            .description = "Returns a single resource by its identifier.",
            .tags = &.{"resources"},
            .request_schema = if (last and poison_last)
                "{\"type\":\"object\"," // truncated -> InvalidRequestSchema
            else
                "{\"type\":\"object\",\"properties\":{\"a\":{\"type\":\"string\"}}}",
            .responses = &.{.{ .status = 200, .description = "OK" }},
        });
    }
}

test "endpoint: a malformed request_schema fails once, then a CACHED error on every later call (F1)" {
    // Debug-mode timing is too noisy for the ratio assertion below (GC
    // pauses, no optimization); the correctness half (same error every
    // time) still runs, at a smaller N so Debug stays fast.
    const release = @import("builtin").mode != .debug;
    const n: usize = if (release) 3000 else 200;
    var r = router.Router.init(testing.allocator);
    defer r.deinit();
    try addBenchRoutes(&r, n, true);
    var e: Endpoint = .{ .gpa = testing.allocator, .router = &r, .info = .{ .title = "T", .version = "1" } };
    defer e.deinit();

    const c0 = cpuNs();
    try testing.expectError(error.InvalidRequestSchema, e.spec());
    const c1 = cpuNs();
    try testing.expectError(error.InvalidRequestSchema, e.spec());
    const c2 = cpuNs();
    try testing.expectError(error.InvalidRequestSchema, e.spec());
    const c3 = cpuNs();

    const first = c1 - c0;
    const second = c2 - c1;
    const third = c3 - c2;
    // Diagnostic only. The lane turns stderr from a PASSING test into a FAIL
    // (scripts/lib/test-lib.sh), so the number is opt-in; the assertions below run
    // either way.
    if (std.process.Environ.getPosix(std.testing.environ, "OPENAPI_VERBOSE") != null) {
        std.debug.print("\n[F1] {d} routes, first={d}ns second={d}ns third={d}ns\n", .{ n, first, second, third });
    }
    // Before the fix (`if (e.cached == null) e.cached = try Generator.build(...)`),
    // the error branch never populated `e.cached`, so EVERY call re-walked
    // the whole route table — measured in A1/openapi.md F1 as 173-191ms per
    // call, 5 calls straight, never converging. After it, only the first
    // call does that work; every later call returns the cached error.
    if (release) {
        try testing.expect(second * 20 < first);
        try testing.expect(third * 20 < first);
    }
}

const SpecWorkerCtx = struct { e: *Endpoint, err_count: std.atomic.Value(u32) = .init(0) };

fn specWorker(c: *SpecWorkerCtx) void {
    _ = c.e.spec() catch {
        _ = c.err_count.fetchAdd(1, .monotonic);
    };
}

/// An allocator that, on every call, records whether the Endpoint's lock was
/// held at that moment. `Generator.build` allocates through `Endpoint.gpa`,
/// so this sees the lock from INSIDE the build.
const LockProbeAllocator = struct {
    inner: Allocator,
    lock: *std.atomic.Mutex,
    calls: usize = 0,
    calls_under_lock: usize = 0,

    fn allocator(p: *LockProbeAllocator) Allocator {
        return .{ .ptr = p, .vtable = &.{ .alloc = alloc, .resize = resize, .remap = remap, .free = free } };
    }
    fn probe(p: *LockProbeAllocator) void {
        p.calls += 1;
        if (p.lock.tryLock()) p.lock.unlock() else p.calls_under_lock += 1;
    }
    fn alloc(ctx: *anyopaque, len: usize, a: std.mem.Alignment, ra: usize) ?[*]u8 {
        const p: *LockProbeAllocator = @ptrCast(@alignCast(ctx));
        p.probe();
        return p.inner.rawAlloc(len, a, ra);
    }
    fn resize(ctx: *anyopaque, m: []u8, a: std.mem.Alignment, n: usize, ra: usize) bool {
        const p: *LockProbeAllocator = @ptrCast(@alignCast(ctx));
        p.probe();
        return p.inner.rawResize(m, a, n, ra);
    }
    fn remap(ctx: *anyopaque, m: []u8, a: std.mem.Alignment, n: usize, ra: usize) ?[*]u8 {
        const p: *LockProbeAllocator = @ptrCast(@alignCast(ctx));
        p.probe();
        return p.inner.rawRemap(m, a, n, ra);
    }
    fn free(ctx: *anyopaque, m: []u8, a: std.mem.Alignment, ra: usize) void {
        const p: *LockProbeAllocator = @ptrCast(@alignCast(ctx));
        p.inner.rawFree(m, a, ra);
    }
};

test "endpoint: the document is built with the lock released (F2)" {
    // F2: `spec()` held its spinlock across the whole `Generator.build`, so
    // concurrent first callers spun behind hundreds of ms of work (932 ->
    // 1762 ms wall with more callers, A1/openapi.md F2). The fix builds
    // outside the lock. This checks that structurally rather than by wall
    // time, which a loaded CI runner cannot be trusted with: every
    // allocation the build makes looks at the lock, and none may find it
    // held. (The only allocation-free work under the lock is the cache peek
    // and publish.)
    var r = router.Router.init(testing.allocator);
    defer r.deinit();
    try addBenchRoutes(&r, 50, false);

    var e: Endpoint = .{ .gpa = undefined, .router = &r, .info = .{ .title = "T", .version = "1" } };
    var probe: LockProbeAllocator = .{ .inner = testing.allocator, .lock = &e.lock };
    e.gpa = probe.allocator();
    defer e.deinit();

    _ = try e.spec();
    try testing.expect(probe.calls > 0); // the build did allocate, so it was observed
    try testing.expectEqual(@as(usize, 0), probe.calls_under_lock);
}

test "endpoint: concurrent first callers all get the one cached document (F2)" {
    // testing.allocator is thread-safe and reports a leak, so a loser of the
    // publish race that kept its duplicate document fails this test.
    const gpa = testing.allocator;
    var r = router.Router.init(gpa);
    defer r.deinit();
    try addBenchRoutes(&r, 400, false);

    var e: Endpoint = .{ .gpa = gpa, .router = &r, .info = .{ .title = "T", .version = "1" } };
    defer e.deinit();
    var ctx: SpecWorkerCtx = .{ .e = &e };
    var threads: [8]std.Thread = undefined;
    for (&threads) |*t| t.* = try std.Thread.spawn(.{}, specWorker, .{&ctx});
    for (threads) |t| t.join();
    try testing.expectEqual(@as(u32, 0), ctx.err_count.load(.monotonic));
    // Every later call returns the one published document.
    const a = try e.spec();
    const b = try e.spec();
    try testing.expect(a.json.ptr == b.json.ptr);
}

test "generate: route-table build time scales linearly, not quadratically, with route count (F7)" {
    if (@import("builtin").mode == .debug) return; // timing assertion needs ReleaseFast
    const gpa = std.heap.smp_allocator;
    const small = try benchBuildNs(gpa, 500);
    const big = try benchBuildNs(gpa, 4000); // 8x the routes
    // Printed only when the bound below fails, as in F2.
    errdefer std.debug.print("\n[F7] 500 routes={d}ns, 4000 routes={d}ns, ratio={d:.2}\n", .{
        small, big, @as(f64, @floatFromInt(big)) / @as(f64, @floatFromInt(small)),
    });
    // The old O(routes·paths) dedup scan + O(paths·13·routes) grouping scan
    // cost ~4x per doubling (measured in A1/openapi.md F7: 11.2 -> 46.0 ->
    // 159.4 -> 728.4 ms across 1000/2000/4000/8000 routes) — an 8x route
    // increase would cost roughly 8^2 = 64x. A linear implementation costs
    // ~8x plus constant overhead. 20x is a generous ceiling that separates
    // the two without being sensitive to measurement noise.
    try testing.expect(big < small * 20);
}

fn benchBuildNs(gpa: Allocator, n: usize) !u64 {
    var r = router.Router.init(gpa);
    defer r.deinit();
    var name_buf: [64]u8 = undefined;
    var i: usize = 0;
    while (i < n) : (i += 1) {
        const p = try std.mem.print(&name_buf, "/api/v1/resource{d}/:id", .{i});
        try r.addDoc(.get, p, hOk, .{ .summary = "s", .responses = &.{.{ .status = 200, .description = "OK" }} });
    }
    const w0 = monoNs();
    const json = try Generator.build(gpa, &r, .{ .title = "T", .version = "1" });
    const dt = monoNs() - w0;
    gpa.free(json);
    return dt;
}

test "router: an empty pattern segment (\"//x\") is now rejected outright, so it can never reach openapi's paths object (F13, half of it)" {
    // Half of openapi-F13 was "`//x` passes as a key in `paths`" -- that
    // was `router`'s own gap (audit finding router-F11: an empty segment
    // anywhere but a single trailing one used to be silently accepted
    // into the trie), not something `openapi` could filter after the
    // fact without inventing its own pattern-syntax opinion. Closed at
    // the source: `router.add("//x", ...)` itself now refuses to
    // register, so `Router.routes()` can never contain such a pattern for
    // this module to convert into a `paths` key.
    var r = router.Router.init(testing.allocator);
    defer r.deinit();
    try testing.expectError(error.InvalidPattern, r.get("//x", hOk));
}

test "router: a repeated capture name is now rejected outright, not just deduped downstream (router F8 closes Š2)" {
    // `router`'s own audit finding F8 (A1/router.md) closes the seam this
    // test used to exercise from the openapi side: `/a/:id/b/:id` used to
    // be ACCEPTED by `router` (a footgun there — `params.get` silently
    // returned only the first value) and it was `openapi`'s job to not
    // turn that into a document violating OAS 3.1 §4.8.10 ("The list MUST
    // NOT include duplicated parameters."). Now `router.add` itself
    // refuses the pattern at registration time, so this module's own
    // `writePathParameters` dedup (kept below as defense in depth) is no
    // longer reachable through any live caller.
    var r = router.Router.init(testing.allocator);
    defer r.deinit();
    try testing.expectError(error.DuplicateParamName, r.get("/a/:id/b/:id", hOk));
}

test "generate: writePathParameters dedupes a repeated capture name (F6) — defense in depth, unreachable via router since router-F8" {
    var buf: [512]u8 = undefined;
    var aw: Writer = .fixed(&buf);
    var jw: std.json.Stringify = .{ .writer = &aw, .options = .{} };
    var arena_state = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena_state.deinit();
    try jw.beginObject();
    var any = false;
    try writePathParameters(&jw, arena_state.allocator(), "/a/:id/b/:id", &.{}, &any);
    try jw.endArray();
    try jw.endObject();

    const parsed = try std.json.parseFromSlice(std.json.Value, testing.allocator, aw.buffered(), .{});
    defer parsed.deinit();
    const params = parsed.value.object.get("parameters").?.array;
    try testing.expectEqual(@as(usize, 1), params.items.len);
    try testing.expectEqualStrings("id", params.items[0].object.get("name").?.string);
}

test "generate: request bodies by media type (multipart, urlencoded, octet-stream, custom) beside the default json one" {
    var r = router.Router.init(testing.allocator);
    defer r.deinit();
    try r.addDoc(.post, "/up", hOk, .{ .request_schema = "{\"type\":\"object\"}" });
    try r.post("/form", hOk);
    const json = try Generator.build(testing.allocator, &r, .{ .title = "T", .version = "1", .route_extras = &.{
        .{ .method = .post, .pattern = "/up", .request_bodies = &.{
            .{ .media_type = "multipart/form-data", .schema = "{\"type\":\"object\",\"properties\":{\"file\":{\"type\":\"string\",\"format\":\"binary\"}}}" },
            .{ .media_type = "application/octet-stream", .schema = "{\"type\":\"string\",\"format\":\"binary\"}" },
        } },
        .{ .method = .post, .pattern = "/form", .request_body_required = false, .request_bodies = &.{
            .{ .media_type = "application/x-www-form-urlencoded", .schema = "{\"type\":\"object\"}", .example = "{\"a\":1}" },
            .{ .media_type = "text/csv" },
        } },
    } });
    defer testing.allocator.free(json);
    const parsed = try std.json.parseFromSlice(std.json.Value, testing.allocator, json, .{});
    defer parsed.deinit();
    const paths = parsed.value.object.get("paths").?.object;
    const up = paths.get("/up").?.object.get("post").?.object.get("requestBody").?.object;
    const c = up.get("content").?.object;
    try testing.expectEqual(@as(usize, 3), c.count());
    try testing.expectEqualStrings("application/json", c.keys()[0]);
    try testing.expect(c.get("multipart/form-data").?.object.get("schema").?.object.get("properties") != null);
    try testing.expectEqualStrings("binary", c.get("application/octet-stream").?.object.get("schema").?.object.get("format").?.string);
    try testing.expect(up.get("required").?.bool);
    const f = paths.get("/form").?.object.get("post").?.object.get("requestBody").?.object;
    try testing.expect(!f.get("required").?.bool);
    const fc = f.get("content").?.object;
    try testing.expectEqual(@as(i64, 1), fc.get("application/x-www-form-urlencoded").?.object.get("example").?.object.get("a").?.integer);
    try testing.expectEqual(@as(usize, 0), fc.get("text/csv").?.object.count());
}

test "generate: request_bodies errors (duplicate media type, clash with derived json, empty type, bad schema)" {
    var r = router.Router.init(testing.allocator);
    defer r.deinit();
    try r.addDoc(.post, "/a", hOk, .{ .request_schema = "{}" });
    try r.post("/b", hOk);
    const T = struct {
        fn run(rr: *const router.Router, pat: []const u8, bodies: []const RequestBody) BuildError![]u8 {
            return Generator.build(testing.allocator, rr, .{ .title = "T", .version = "1", .route_extras = &.{
                .{ .method = .post, .pattern = pat, .request_bodies = bodies },
            } });
        }
    };
    try testing.expectError(error.DuplicateRequestBody, T.run(&r, "/a", &.{.{ .media_type = "Application/JSON" }}));
    try testing.expectError(error.DuplicateRequestBody, T.run(&r, "/b", &.{ .{ .media_type = "text/plain" }, .{ .media_type = "TEXT/plain" } }));
    try testing.expectError(error.InvalidMediaType, T.run(&r, "/b", &.{.{ .media_type = "" }}));
    try testing.expectError(error.InvalidRequestSchema, T.run(&r, "/b", &.{.{ .media_type = "text/plain", .schema = "5" }}));
    try testing.expectError(error.InvalidExample, T.run(&r, "/b", &.{.{ .media_type = "text/plain", .example = "{" }}));
    try testing.expectError(error.InvalidUtf8, T.run(&r, "/b", &.{.{ .media_type = "x/\xff" }}));
    // The default stays application/json, and a lone json entry on a route without a derived body is fine.
    const ok = try T.run(&r, "/b", &.{.{}});
    defer testing.allocator.free(ok);
    try testing.expect(std.mem.find(u8, ok, "\"application/json\":{}") != null);
}

test "generate: typed path parameters (schema, description, deprecated); undeclared stay string; unknown name refused" {
    var r = router.Router.init(testing.allocator);
    defer r.deinit();
    try r.get("/u/:id/f/:kind", hOk);
    const json = try Generator.build(testing.allocator, &r, .{
        .title = "T",
        .version = "1",
        .route_extras = &.{
            .{
                .method = .get,
                .pattern = "/u/:id/f/:kind",
                .path_parameters = &.{
                    .{ .name = "id", .description = "User id", .schema = "{\"type\":\"string\",\"format\":\"uuid\"}" },
                    .{ .name = "id", .schema = "{\"type\":\"integer\"}" }, // second entry for a name ignored
                },
            },
        },
    });
    defer testing.allocator.free(json);
    const parsed = try std.json.parseFromSlice(std.json.Value, testing.allocator, json, .{});
    defer parsed.deinit();
    const ps = parsed.value.object.get("paths").?.object.get("/u/{id}/f/{kind}").?.object.get("get").?.object.get("parameters").?.array.items;
    try testing.expectEqual(@as(usize, 2), ps.len);
    try testing.expectEqualStrings("uuid", ps[0].object.get("schema").?.object.get("format").?.string);
    try testing.expectEqualStrings("User id", ps[0].object.get("description").?.string);
    try testing.expect(ps[0].object.get("required").?.bool);
    try testing.expectEqualStrings("string", ps[1].object.get("schema").?.object.get("type").?.string);
    try testing.expect(ps[1].object.get("description") == null);

    const bad = [_]struct { err: BuildError, p: PathParameter }{
        .{ .err = error.UnknownPathParameter, .p = .{ .name = "nope" } },
        .{ .err = error.InvalidParameterSchema, .p = .{ .name = "id", .schema = "5" } },
        .{ .err = error.InvalidUtf8, .p = .{ .name = "id", .description = "\xff" } },
    };
    for (bad) |b| {
        try testing.expectError(b.err, Generator.build(testing.allocator, &r, .{ .title = "T", .version = "1", .route_extras = &.{
            .{ .method = .get, .pattern = "/u/:id/f/:kind", .path_parameters = &.{b.p} },
        } }));
    }
    // Brace captures and an enum schema.
    var r2 = router.Router.init(testing.allocator);
    defer r2.deinit();
    try r2.get("/v/{n:[0-9]+}", hOk);
    const j2 = try Generator.build(testing.allocator, &r2, .{ .title = "T", .version = "1", .route_extras = &.{
        .{ .method = .get, .pattern = "/v/{n:[0-9]+}", .path_parameters = &.{.{ .name = "n", .schema = "{\"enum\":[1,2]}", .deprecated = true }} },
    } });
    defer testing.allocator.free(j2);
    try testing.expect(std.mem.find(u8, j2, "\"deprecated\":true,\"schema\":{\"enum\":[1,2]}") != null);
}

test "validateOpenApi31 rejects a path parameter that is not in the template" {
    const doc =
        \\{"openapi":"3.1.0","info":{"title":"T","version":"1"},"paths":{"/u/{id}":{"get":{"parameters":[{"name":"id","in":"path","required":true,"schema":{"type":"integer"}},{"name":"x","in":"path","required":true,"schema":{"type":"string"}}],"responses":{"200":{"description":"ok"}}}}}}
    ;
    const parsed = try std.json.parseFromSlice(std.json.Value, testing.allocator, doc, .{});
    defer parsed.deinit();
    try testing.expectError(error.UndeclaredPathParameter, validateOpenApi31(testing.allocator, parsed.value));
}

test "generate: two responses sharing a status code dedupe (first wins) instead of emitting a duplicate JSON key (F3)" {
    // The pre-fix document here was not even well-formed: `std.json` --
    // the same parser this module uses everywhere else -- refuses to
    // re-parse an object with a duplicate key at all.
    var r = router.Router.init(testing.allocator);
    defer r.deinit();
    try r.addDoc(.get, "/dup", hOk, .{
        .responses = &.{
            .{ .status = 200, .description = "first" },
            .{ .status = 200, .description = "second" },
        },
    });
    const json = try Generator.build(testing.allocator, &r, .{ .title = "T", .version = "1" });
    defer testing.allocator.free(json);

    // The whole point: this must parse at all (DuplicateField would fail
    // it before the fix), and must round-trip through this module's own
    // conformance checker.
    const parsed = try std.json.parseFromSlice(std.json.Value, testing.allocator, json, .{});
    defer parsed.deinit();
    try validateOpenApi31(testing.allocator, parsed.value);
    const responses = parsed.value.object.get("paths").?.object.get("/dup").?.object
        .get("get").?.object.get("responses").?.object;
    try testing.expectEqual(@as(usize, 1), responses.count());
    try testing.expectEqualStrings("first", responses.get("200").?.object.get("description").?.string);
}

test "endpoint: byte-exact spec path — a neighboring route sharing the prefix is NOT shadowed (F15/M10)" {
    var r = router.Router.init(testing.allocator);
    defer r.deinit();
    var e: Endpoint = .{ .gpa = testing.allocator, .router = &r, .info = .{ .title = "T", .version = "1" } };
    defer e.deinit();
    try r.use(e.middleware());
    try r.get("/openapi.json.sig", hHello); // shares the PREFIX with e.path

    var buf: [16384]u8 = undefined;
    const got = runWire(&r, wire("GET", "/openapi.json.sig"), &buf);
    try expectStatus(got, "200");
    try testing.expectEqualStrings("hello", bodyOf(got));
}

test "endpoint: byte-exact docs path — a neighboring route sharing the prefix is NOT shadowed (F15/M16)" {
    var r = router.Router.init(testing.allocator);
    defer r.deinit();
    var e: Endpoint = .{
        .gpa = testing.allocator,
        .router = &r,
        .info = .{ .title = "T", .version = "1" },
        .docs_path = "/docs",
    };
    defer e.deinit();
    try r.use(e.middleware());
    try r.get("/docs-internal", hHello); // shares the PREFIX with e.docs_path

    var buf: [16384]u8 = undefined;
    const got = runWire(&r, wire("GET", "/docs-internal"), &buf);
    try expectStatus(got, "200");
    try testing.expectEqualStrings("hello", bodyOf(got));
}

test "endpoint: ETag is served, and a matching If-None-Match gets 304 with no body (F14)" {
    var r = router.Router.init(testing.allocator);
    defer r.deinit();
    var e: Endpoint = .{ .gpa = testing.allocator, .router = &r, .info = .{ .title = "T", .version = "1" } };
    defer e.deinit();
    try r.use(e.middleware());
    try r.get("/hello", hHello);

    var buf: [16384]u8 = undefined;
    const first = runWire(&r, wire("GET", "/openapi.json"), &buf);
    try expectStatus(first, "200");
    const etag_prefix = "\r\nETag: ";
    const at = std.mem.find(u8, first, etag_prefix).?;
    const rest = first[at + etag_prefix.len ..];
    const etag = rest[0..std.mem.find(u8, rest, "\r\n").?];

    var buf2: [16384]u8 = undefined;
    var req_buf: [256]u8 = undefined;
    const req = try std.mem.print(&req_buf, "GET /openapi.json HTTP/1.1\r\nHost: t\r\nConnection: close\r\nIf-None-Match: {s}\r\n\r\n", .{etag});
    const second = runWire(&r, req, &buf2);
    try expectStatus(second, "304");
    try testing.expectEqualStrings("", bodyOf(second));

    // A stale/mismatched ETag must still get the full 200 body.
    const third = runWire(&r, "GET /openapi.json HTTP/1.1\r\nHost: t\r\nConnection: close\r\nIf-None-Match: \"stale\"\r\n\r\n", &buf2);
    try expectStatus(third, "200");
    try testing.expect(bodyOf(third).len > 0);
}

test "conformance: the checker rejects an empty responses object (F16/M14)" {
    const parsed = try std.json.parseFromSlice(
        std.json.Value,
        testing.allocator,
        "{\"openapi\":\"3.1.0\",\"info\":{\"title\":\"T\",\"version\":\"1\"},\"paths\":{\"/x\":{\"get\":{\"responses\":{}}}}}",
        .{},
    );
    defer parsed.deinit();
    try testing.expectError(error.EmptyResponses, validateOpenApi31(testing.allocator, parsed.value));
}

test "conformance: the checker rejects a paths key that does not start with '/' (F16/M15)" {
    const parsed = try std.json.parseFromSlice(
        std.json.Value,
        testing.allocator,
        "{\"openapi\":\"3.1.0\",\"info\":{\"title\":\"T\",\"version\":\"1\"},\"paths\":{\"x\":{\"get\":{\"responses\":{\"200\":{\"description\":\"OK\"}}}}}}",
        .{},
    );
    defer parsed.deinit();
    try testing.expectError(error.InvalidPathKey, validateOpenApi31(testing.allocator, parsed.value));
}

test "conformance: a response description must be a string; non-operation path-item members are legal" {
    // OAS 3.1 §4.8.17: Response Object `description` is a REQUIRED string.
    // §4.8.9: a Path Item may carry `summary`, `description`, `servers` and
    // `parameters` besides its operations -- they are not operations and must
    // not be checked as such. Mutation 2026-10-04: both checks survived.
    const bad_desc = try std.json.parseFromSlice(
        std.json.Value,
        testing.allocator,
        "{\"openapi\":\"3.1.0\",\"info\":{\"title\":\"T\",\"version\":\"1\"},\"paths\":{\"/x\":{\"get\":{\"responses\":{\"200\":{\"description\":5}}}}}}",
        .{},
    );
    defer bad_desc.deinit();
    try testing.expectError(error.MissingResponseDescription, validateOpenApi31(testing.allocator, bad_desc.value));
    const members = try std.json.parseFromSlice(
        std.json.Value,
        testing.allocator,
        "{\"openapi\":\"3.1.0\",\"info\":{\"title\":\"T\",\"version\":\"1\"},\"paths\":{\"/x\":{\"summary\":\"s\",\"parameters\":[],\"get\":{\"responses\":{\"200\":{\"description\":\"OK\"}}}}}}",
        .{},
    );
    defer members.deinit();
    try validateOpenApi31(testing.allocator, members.value);
}

test "endpoint: self-contained docs page (no external assets)" {
    var r = router.Router.init(testing.allocator);
    defer r.deinit();
    var e: Endpoint = .{
        .gpa = testing.allocator,
        .router = &r,
        .info = .{ .title = "T", .version = "1" },
        .docs_path = "/docs",
    };
    defer e.deinit();
    try r.use(e.middleware());
    try r.get("/hello", hHello);

    var buf: [16384]u8 = undefined;
    const got = runWire(&r, wire("GET", "/docs"), &buf);
    try expectStatus(got, "200");
    try expectHeaderLine(got, "Content-Type: text/html; charset=utf-8");
    const body = bodyOf(got);
    try testing.expect(std.mem.startsWith(u8, body, "<!doctype html>"));
    // The page fetches the endpoint's spec path...
    try testing.expect(std.mem.find(u8, body, "fetch(\"/openapi.json\")") != null);
    // ...and pulls nothing external: no URLs, no src=/href= at all.
    try testing.expect(std.mem.find(u8, body, "http://") == null);
    try testing.expect(std.mem.find(u8, body, "https://") == null);
    try testing.expect(std.mem.find(u8, body, "src=") == null);
    try testing.expect(std.mem.find(u8, body, "href=") == null);
}

// ── tests: in-process integration (http.Server + http.Client) ───────────────

fn serveWrap(s: *http.Server) void {
    s.serve() catch {};
}

test "integration: GET /openapi.json over a real socket returns the documented routes" {
    var threaded = std.Io.Threaded.init(testing.allocator, .{});
    defer threaded.deinit();
    const io = threaded.io();

    var r = router.Router.init(testing.allocator);
    defer r.deinit();
    var e: Endpoint = .{
        .gpa = testing.allocator,
        .router = &r,
        .info = .{ .title = "Integration API", .version = "0.1.0" },
    };
    defer e.deinit();
    try r.use(e.middleware());
    try r.get("/hello", hHello);
    try r.addDoc(.post, "/users", hOk, .{
        .summary = "Create a user",
        .responses = &.{.{ .status = 201, .description = "Created" }},
    });
    try r.get("/users/:id", hOk);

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

    { // the spec endpoint
        const url = try std.mem.print(&url_buf, "http://127.0.0.1:{d}/openapi.json", .{port});
        var res = try client.request(.get, url, .{});
        defer res.deinit();
        try testing.expectEqual(@as(u16, 200), res.status);
        try testing.expectEqualStrings("application/json", res.header("content-type").?);
        const body = try res.readAllAlloc(testing.allocator, 65536);
        defer testing.allocator.free(body);

        const parsed = try std.json.parseFromSlice(std.json.Value, testing.allocator, body, .{});
        defer parsed.deinit();
        try testing.expectEqualStrings("3.1.0", parsed.value.object.get("openapi").?.string);
        const paths = parsed.value.object.get("paths").?.object;
        try testing.expect(paths.get("/hello") != null);
        try testing.expect(paths.get("/users/{id}") != null);
        const post_users = paths.get("/users").?.object.get("post").?.object;
        try testing.expectEqualStrings("Create a user", post_users.get("summary").?.string);
        try testing.expect(post_users.get("responses").?.object.get("201") != null);
    }
    { // documented routes still dispatch normally alongside the endpoint
        const url = try std.mem.print(&url_buf, "http://127.0.0.1:{d}/hello", .{port});
        var res = try client.request(.get, url, .{});
        defer res.deinit();
        try testing.expectEqual(@as(u16, 200), res.status);
        const body = try res.readAllAlloc(testing.allocator, 1024);
        defer testing.allocator.free(body);
        try testing.expectEqualStrings("hello", body);
    }
}

// ── external anchor: openapi-spec-validator on generated documents ─────────
// See spec_oracle_test.zig / tools/interop.zig / tools/spec_oracle.py.
test {
    _ = @import("spec_oracle_test.zig");
    _ = @import("parity_test.zig");
    _ = @import("stream_test.zig");
    _ = @import("fuzz_test.zig");
    _ = @import("sweep_test.zig");
}

// ── review 2026-10-23 (A1 re-audit) ─────────────────────────────────────────

/// `paths[path][method].operationId` of a built document.
fn opIdOf(paths: std.json.ObjectMap, path: []const u8, method: []const u8) []const u8 {
    return paths.get(path).?.object.get(method).?.object.get("operationId").?.string;
}

test "generate: routes whose operationId bases collide get unique ids, the first keeps its base" {
    var r = router.Router.init(testing.allocator);
    defer r.deinit();
    try r.get("/a/b", hOk);
    try r.get("/a_b", hOk); // base get_a_b; get_a_b_2 is /a/b/2's own base
    try r.get("/a/b/2", hOk);
    try r.get("/users", hOk);
    try r.get("/users/", hOk);
    try r.get("/u/:id", hOk);
    try r.get("/u/id", hOk);
    try r.post("/u/id", hOk); // another method: its own base, no suffix

    const json = try Generator.build(testing.allocator, &r, .{ .title = "T", .version = "1" });
    defer testing.allocator.free(json);
    const parsed = try std.json.parseFromSlice(std.json.Value, testing.allocator, json, .{});
    defer parsed.deinit();
    const paths = parsed.value.object.get("paths").?.object;
    try testing.expectEqualStrings("get_a_b", opIdOf(paths, "/a/b", "get"));
    try testing.expectEqualStrings("get_a_b_3", opIdOf(paths, "/a_b", "get"));
    try testing.expectEqualStrings("get_a_b_2", opIdOf(paths, "/a/b/2", "get"));
    try testing.expectEqualStrings("get_users", opIdOf(paths, "/users", "get"));
    try testing.expectEqualStrings("get_users_2", opIdOf(paths, "/users/", "get"));
    try testing.expectEqualStrings("get_u_id", opIdOf(paths, "/u/{id}", "get"));
    try testing.expectEqualStrings("get_u_id_2", opIdOf(paths, "/u/id", "get"));
    try testing.expectEqualStrings("post_u_id", opIdOf(paths, "/u/id", "post"));
}

test "conformance: two operations sharing an operationId are refused (openapi-spec-validator: DuplicateOperationIDError)" {
    const doc =
        \\{"openapi":"3.1.0","info":{"title":"T","version":"1"},"paths":{
        \\"/users":{"get":{"operationId":"get_users","responses":{"200":{"description":"ok"}}}},
        \\"/users/":{"get":{"operationId":"get_users","responses":{"200":{"description":"ok"}}}}}}
    ;
    const parsed = try std.json.parseFromSlice(std.json.Value, testing.allocator, doc, .{});
    defer parsed.deinit();
    try testing.expectError(error.DuplicateOperationId, validateOpenApi31(testing.allocator, parsed.value));
    // The same id on a webhook counts too (uniqueness is over ALL operations).
    const hook =
        \\{"openapi":"3.1.0","info":{"title":"T","version":"1"},
        \\"paths":{"/a":{"get":{"operationId":"x","responses":{"200":{"description":"ok"}}}}},
        \\"webhooks":{"w":{"post":{"operationId":"x","responses":{"200":{"description":"ok"}}}}}}
    ;
    const p2 = try std.json.parseFromSlice(std.json.Value, testing.allocator, hook, .{});
    defer p2.deinit();
    try testing.expectError(error.DuplicateOperationId, validateOpenApi31(testing.allocator, p2.value));
}

test "endpoint: an OutOfMemory build is not cached -- the next request builds again" {
    var r = router.Router.init(testing.allocator);
    defer r.deinit();
    try r.get("/hello", hHello);
    var failing: std.testing.FailingAllocator = .init(testing.allocator, .{ .fail_index = 0 });
    var e: Endpoint = .{ .gpa = failing.allocator(), .router = &r, .info = .{ .title = "T", .version = "1" } };
    defer e.deinit();
    try testing.expectError(error.OutOfMemory, e.spec());
    try testing.expect(e.cached == null);
    e.gpa = testing.allocator;
    const doc = try e.spec();
    try testing.expect(std.mem.find(u8, doc.json, "\"/hello\"") != null);
}

test "generate: a schema that is JSON but not a JSON Schema (not an object or boolean) is refused" {
    // openapi-spec-validator 0.7.1 (2026-10-23): `5`, `null`, `[]` as a schema
    // -> "is not of type 'object', 'boolean'"; `true` accepted.
    const info: Info = .{ .title = "T", .version = "1" };
    inline for (.{ "5", "null", "[]", "\"x\"" }) |bad| {
        var r = router.Router.init(testing.allocator);
        defer r.deinit();
        try r.addDoc(.post, "/a", hOk, .{ .request_schema = bad });
        try testing.expectError(error.InvalidRequestSchema, Generator.build(testing.allocator, &r, info));

        var r2 = router.Router.init(testing.allocator);
        defer r2.deinit();
        try r2.addDoc(.get, "/a", hOk, .{ .responses = &.{.{ .status = 200, .description = "ok", .schema = bad }} });
        try testing.expectError(error.InvalidResponseSchema, Generator.build(testing.allocator, &r2, info));

        var r3 = router.Router.init(testing.allocator);
        defer r3.deinit();
        try r3.get("/a", hOk);
        try testing.expectError(error.InvalidComponentSchema, Generator.build(testing.allocator, &r3, .{
            .title = "T",
            .version = "1",
            .schemas = &.{.{ .name = "M", .schema = bad }},
        }));
        try testing.expectError(error.InvalidParameterSchema, Generator.build(testing.allocator, &r3, .{
            .title = "T",
            .version = "1",
            .route_extras = &.{.{ .method = .get, .pattern = "/a", .header_parameters = &.{.{ .name = "X-A", .schema = bad }} }},
        }));

        var r4 = router.Router.init(testing.allocator);
        defer r4.deinit();
        try r4.addDoc(.get, "/a", hOk, .{ .query_schema = "{\"properties\":{\"q\":" ++ bad ++ "}}" });
        try testing.expectError(error.InvalidQuerySchema, Generator.build(testing.allocator, &r4, info));
    }
    // A boolean schema is a schema.
    var r = router.Router.init(testing.allocator);
    defer r.deinit();
    try r.addDoc(.post, "/a", hOk, .{ .request_schema = "true", .query_schema = "{\"properties\":{\"q\":true}}" });
    const json = try Generator.build(testing.allocator, &r, info);
    defer testing.allocator.free(json);
    try testing.expect(std.mem.find(u8, json, "\"schema\":true") != null);
}

test "generate: query_schema properties beside allOf count (validate's cross-field shape), a $ref is refused" {
    // `validate.writeJsonSchemaFor` of a type with a cross-field rule: the
    // parameters at the top, the rule in `allOf`.
    var r = router.Router.init(testing.allocator);
    defer r.deinit();
    try r.addDoc(.get, "/s", hOk, .{
        .query_schema =
        \\{"type":"object","properties":{"email":{"type":"string"},"phone":{"type":"string"}},"required":["email"],
        \\"allOf":[{"anyOf":[{"required":["email"]},{"required":["phone"]}]},{"properties":{"page":{"type":"integer"}}}]}
        ,
    });
    const json = try Generator.build(testing.allocator, &r, .{ .title = "T", .version = "1" });
    defer testing.allocator.free(json);
    try testing.expect(std.mem.find(u8, json,
        \\"parameters":[{"name":"email","in":"query","required":true,"schema":{"type":"string"}},{"name":"phone","in":"query","required":false,"schema":{"type":"string"}},{"name":"page","in":"query","required":false,"schema":{"type":"integer"}}]
    ) != null);

    var r2 = router.Router.init(testing.allocator);
    defer r2.deinit();
    try r2.addDoc(.get, "/s", hOk, .{ .query_schema = schemaRef("Q") });
    try testing.expectError(error.InvalidQuerySchema, Generator.build(testing.allocator, &r2, .{
        .title = "T",
        .version = "1",
        .schemas = &.{.{ .name = "Q", .schema = "{\"properties\":{\"a\":{}}}" }},
    }));
}

test "generate: write hands the writer nothing on an error found mid-document" {
    var r = router.Router.init(testing.allocator);
    defer r.deinit();
    try r.get("/ok", hOk);
    try r.get("/f/:p", hOk);
    try r.get("/f/*p", hOk);
    var buf: [4096]u8 = undefined;
    var w: Writer = .fixed(&buf);
    try testing.expectError(error.PathCollision, Generator.write(testing.allocator, &r, .{ .title = "T", .version = "1" }, &w));
    try testing.expectEqual(@as(usize, 0), w.buffered().len);
}

test "conformance: a $ref inside a schema with its own $id is not resolved against the document; %XX in a pointer is decoded" {
    // openapi-spec-validator 0.7.1 accepts this request schema (2026-10-23).
    var r = router.Router.init(testing.allocator);
    defer r.deinit();
    try r.addDoc(.post, "/a", hOk, .{
        .request_schema =
        \\{"$id":"https://example.com/s","$defs":{"a":{"type":"string"}},"$ref":"#/$defs/a"}
        ,
    });
    const json = try Generator.build(testing.allocator, &r, .{ .title = "T", .version = "1" });
    testing.allocator.free(json);
    // Without its own $id the same pointer is resolved against the document.
    var r2 = router.Router.init(testing.allocator);
    defer r2.deinit();
    try r2.addDoc(.post, "/a", hOk, .{ .request_schema = "{\"$defs\":{\"a\":{}},\"$ref\":\"#/$defs/a\"}" });
    try testing.expectError(error.DanglingRef, Generator.build(testing.allocator, &r2, .{ .title = "T", .version = "1" }));

    const doc =
        \\{"openapi":"3.1.0","info":{"title":"T","version":"1"},
        \\"paths":{"/u/{id}":{"get":{"parameters":[{"name":"id","in":"path","required":true,"schema":{"type":"string"}}],"responses":{"200":{"description":"ok"}}}}},
        \\"components":{"schemas":{"X":{"$ref":"#/paths/~1u~1%7Bid%7D/get"},"Y":{"$ref":"#/paths/~1u~1%7Bix%7D/get"}}}}
    ;
    const parsed = try std.json.parseFromSlice(std.json.Value, testing.allocator, doc, .{});
    defer parsed.deinit();
    // X resolves (decoded `{id}`), Y does not (`{ix}`).
    try testing.expectError(error.DanglingRef, validateOpenApi31(testing.allocator, parsed.value));
    _ = parsed.value.object.getPtr("components").?.object.getPtr("schemas").?.object.orderedRemove("Y");
    try validateOpenApi31(testing.allocator, parsed.value);
}

test "endpoint: the docs page splices its spec path as an escaped script string" {
    var r = router.Router.init(testing.allocator);
    defer r.deinit();
    var e: Endpoint = .{
        .gpa = testing.allocator,
        .router = &r,
        .info = .{ .title = "T", .version = "1" },
        .path = "/a\"b\\c</script>\x01",
        .docs_path = "/docs",
    };
    defer e.deinit();
    try r.use(e.middleware());
    var buf: [16384]u8 = undefined;
    const got = runWire(&r, wire("GET", "/docs"), &buf);
    try expectStatus(got, "200");
    try testing.expect(std.mem.find(u8, bodyOf(got), "fetch(\"/a\\\"b\\\\c\\u003c/script>\\u0001\")") != null);
    try testing.expect(std.mem.find(u8, bodyOf(got), "</script>\\u0001") == null);
}

test "generate: a response status repeated past the 32nd distinct one is still written once" {
    const responses = comptime blk: {
        var rs: [41]router.RouteDoc.Response = undefined;
        for (0..40) |i| rs[i] = .{ .status = 200 + i, .description = "ok" };
        rs[40] = .{ .status = 239, .description = "again" };
        break :blk rs;
    };
    var r = router.Router.init(testing.allocator);
    defer r.deinit();
    try r.addDoc(.get, "/a", hOk, .{ .responses = &responses });
    const json = try Generator.build(testing.allocator, &r, .{ .title = "T", .version = "1" });
    defer testing.allocator.free(json);
    try testing.expectEqual(@as(usize, 1), std.mem.count(u8, json, "\"239\":"));
    try testing.expect(std.mem.find(u8, json, "again") == null);
}

test "generate: a RouteExtra matches its method too, not only the pattern" {
    var r = router.Router.init(testing.allocator);
    defer r.deinit();
    try r.get("/x", hOk);
    try r.post("/x", hOk);
    const json = try Generator.build(testing.allocator, &r, .{
        .title = "T",
        .version = "1",
        .route_extras = &.{.{ .method = .post, .pattern = "/x", .header_parameters = &.{.{ .name = "X-Post" }} }},
    });
    defer testing.allocator.free(json);
    try testing.expectEqual(@as(usize, 1), std.mem.count(u8, json, "X-Post"));
    const parsed = try std.json.parseFromSlice(std.json.Value, testing.allocator, json, .{});
    defer parsed.deinit();
    const item = parsed.value.object.get("paths").?.object.get("/x").?.object;
    try testing.expect(item.get("get").?.object.get("parameters") == null);
    try testing.expect(item.get("post").?.object.get("parameters") != null);
}

test "generate: info.contact, info.license, top-level tags and a custom operationId" {
    var r = router.Router.init(testing.allocator);
    defer r.deinit();
    try r.get("/users", hOk);
    try r.get("/users/list", hOk);
    try r.post("/users", hOk);
    const json = try Generator.build(testing.allocator, &r, .{
        .title = "T",
        .version = "1",
        .contact = .{ .name = "Ops", .email = "ops@example.com" },
        .license = .{ .name = "MIT", .ref = .{ .identifier = "MIT" } },
        .tags = &.{
            .{ .name = "users", .description = "User accounts", .external_docs = .{ .url = "https://example.com/users" } },
            .{ .name = "admin" },
        },
        // `/users/list` takes the id `get_users`, which `/users` would have
        // derived: the derived one steps around it.
        .route_extras = &.{
            .{ .method = .get, .pattern = "/users/list", .operation_id = "get_users" },
            .{ .method = .post, .pattern = "/users", .operation_id = "createUser" },
        },
    });
    defer testing.allocator.free(json);
    try testing.expect(std.mem.find(u8, json,
        \\"info":{"title":"T","version":"1","contact":{"name":"Ops","email":"ops@example.com"},"license":{"name":"MIT","identifier":"MIT"}},"tags":[{"name":"users","description":"User accounts","externalDocs":{"url":"https://example.com/users"}},{"name":"admin"}]
    ) != null);
    const parsed = try std.json.parseFromSlice(std.json.Value, testing.allocator, json, .{});
    defer parsed.deinit();
    const paths = parsed.value.object.get("paths").?.object;
    try testing.expectEqualStrings("get_users_2", paths.get("/users").?.object.get("get").?.object.get("operationId").?.string);
    try testing.expectEqualStrings("get_users", paths.get("/users/list").?.object.get("get").?.object.get("operationId").?.string);
    try testing.expectEqualStrings("createUser", paths.get("/users").?.object.get("post").?.object.get("operationId").?.string);

    // A license by URL; two routes given one id fail the self-check;
    // a tag listed twice fails it too.
    const by_url = try Generator.build(testing.allocator, &r, .{ .title = "T", .version = "1", .license = .{ .name = "X", .ref = .{ .url = "https://example.com/l" } } });
    defer testing.allocator.free(by_url);
    try testing.expect(std.mem.find(u8, by_url, "\"license\":{\"name\":\"X\",\"url\":\"https://example.com/l\"}") != null);
    try testing.expectError(error.DuplicateOperationId, Generator.build(testing.allocator, &r, .{ .title = "T", .version = "1", .route_extras = &.{
        .{ .method = .get, .pattern = "/users", .operation_id = "same" },
        .{ .method = .post, .pattern = "/users", .operation_id = "same" },
    } }));
    try testing.expectError(error.InvalidTags, Generator.build(testing.allocator, &r, .{ .title = "T", .version = "1", .tags = &.{ .{ .name = "a" }, .{ .name = "a" } } }));
    try testing.expectError(error.InvalidUtf8, Generator.build(testing.allocator, &r, .{ .title = "T", .version = "1", .contact = .{ .url = "\xff" } }));
}

test "conformance: info.license and top-level tags" {
    const head = "{\"openapi\":\"3.1.0\",\"info\":{\"title\":\"T\",\"version\":\"1\"";
    const tail = "\"paths\":{}}";
    const Case = struct { err: ?ConformanceError, doc: []const u8 };
    const cases = [_]Case{
        .{ .err = null, .doc = head ++ ",\"license\":{\"name\":\"MIT\",\"identifier\":\"MIT\"}}," ++ tail },
        .{ .err = error.InvalidLicense, .doc = head ++ ",\"license\":{\"name\":\"MIT\",\"identifier\":\"MIT\",\"url\":\"https://x\"}}," ++ tail },
        .{ .err = error.InvalidLicense, .doc = head ++ ",\"license\":{\"url\":\"https://x\"}}," ++ tail },
        .{ .err = error.InvalidLicense, .doc = head ++ ",\"license\":\"MIT\"}," ++ tail },
        .{ .err = null, .doc = head ++ "},\"tags\":[{\"name\":\"a\"},{\"name\":\"b\"}]," ++ tail },
        .{ .err = error.InvalidTags, .doc = head ++ "},\"tags\":[{\"name\":\"a\"},{\"name\":\"a\"}]," ++ tail },
        .{ .err = error.InvalidTags, .doc = head ++ "},\"tags\":[{\"description\":\"x\"}]," ++ tail },
        .{ .err = error.InvalidTags, .doc = head ++ "},\"tags\":{}," ++ tail },
    };
    for (cases) |c| {
        const parsed = try std.json.parseFromSlice(std.json.Value, testing.allocator, c.doc, .{});
        defer parsed.deinit();
        if (c.err) |e|
            try testing.expectError(e, validateOpenApi31(testing.allocator, parsed.value))
        else
            try validateOpenApi31(testing.allocator, parsed.value);
    }
}

test "generate: an escaped brace inside a capture's constraint does not end the capture" {
    var r = router.Router.init(testing.allocator);
    defer r.deinit();
    try r.get("/e/{id:a\\}b}", hOk);
    const json = try Generator.build(testing.allocator, &r, .{ .title = "T", .version = "1" });
    defer testing.allocator.free(json);
    try testing.expect(std.mem.find(u8, json, "\"/e/{id}\":") != null);
}

test "conformance: each structural rule refuses on its own (mutation 2026-10-23)" {
    const Case = struct { err: ConformanceError, doc: []const u8 };
    const head = "{\"openapi\":\"3.1.0\",\"info\":{\"title\":\"T\",\"version\":\"1\"},";
    const ok_resp = "\"responses\":{\"200\":{\"description\":\"ok\"}}";
    const cases = [_]Case{
        // OAuth2 implicit flow needs an authorizationUrl (OAS 3.1 §4.8.30).
        .{ .err = error.InvalidSecurityScheme, .doc = head ++ "\"paths\":{},\"components\":{\"securitySchemes\":{\"o\":{\"type\":\"oauth2\",\"flows\":{\"implicit\":{\"scopes\":{}}}}}}}" },
        // A `}` outside a template expression, and an empty one.
        .{ .err = error.InvalidPathKey, .doc = head ++ "\"paths\":{\"/a}b\":{\"get\":{" ++ ok_resp ++ "}}}}" },
        .{ .err = error.InvalidPathKey, .doc = head ++ "\"paths\":{\"/a/{}\":{\"get\":{" ++ ok_resp ++ "}}}}" },
        // `in` outside query/header/path/cookie (Swagger 2.0's `body`).
        .{ .err = error.InvalidParameter, .doc = head ++ "\"paths\":{\"/a\":{\"get\":{\"parameters\":[{\"name\":\"b\",\"in\":\"body\",\"schema\":{}}]," ++ ok_resp ++ "}}}}" },
        // A query parameter named like the template variable does not resolve it.
        .{ .err = error.UnresolvedPathParameter, .doc = head ++ "\"paths\":{\"/u/{id}\":{\"get\":{\"parameters\":[{\"name\":\"id\",\"in\":\"query\",\"schema\":{}}]," ++ ok_resp ++ "}}}}" },
        // Status keys: 100-599 or 1XX-5XX.
        .{ .err = error.InvalidResponseKey, .doc = head ++ "\"paths\":{\"/a\":{\"get\":{\"responses\":{\"600\":{\"description\":\"x\"}}}}}}" },
        .{ .err = error.InvalidResponseKey, .doc = head ++ "\"paths\":{\"/a\":{\"get\":{\"responses\":{\"2ab\":{\"description\":\"x\"}}}}}}" },
    };
    for (cases) |c| {
        const parsed = try std.json.parseFromSlice(std.json.Value, testing.allocator, c.doc, .{});
        defer parsed.deinit();
        testing.expectError(c.err, validateOpenApi31(testing.allocator, parsed.value)) catch |e| {
            std.debug.print("case: {s}\n", .{c.doc});
            return e;
        };
    }
}

test "audit H: request body content map has exactly the declared types; required flag follows the extra; path parameter output is exact" {
    var r = router.Router.init(testing.allocator);
    defer r.deinit();
    try r.post("/form", hOk);
    try r.addDoc(.post, "/j", hOk, .{ .request_schema = "{}" });
    try r.get("/u/:id/*rest", hOk);
    const json = try Generator.build(testing.allocator, &r, .{ .title = "T", .version = "1", .route_extras = &.{
        .{ .method = .post, .pattern = "/form", .request_bodies = &.{
            .{ .media_type = "text/csv" },
            .{ .media_type = "application/json", .schema = "{\"type\":\"array\"}" },
        } },
        .{ .method = .post, .pattern = "/j", .request_example = "{\"a\":1}" },
        .{ .method = .get, .pattern = "/u/:id/*rest", .path_parameters = &.{
            .{ .name = "rest", .description = "tail", .deprecated = true, .schema = "{\"type\":\"string\",\"pattern\":\"^[a-z]+$\"}" },
            .{ .name = "id", .schema = "true" },
        } },
    } });
    defer testing.allocator.free(json);
    const parsed = try std.json.parseFromSlice(std.json.Value, testing.allocator, json, .{});
    defer parsed.deinit();
    const paths = parsed.value.object.get("paths").?.object;
    const form = paths.get("/form").?.object.get("post").?.object.get("requestBody").?.object;
    try testing.expectEqual(@as(usize, 2), form.get("content").?.object.count());
    try testing.expectEqualStrings("text/csv", form.get("content").?.object.keys()[0]);
    try testing.expect(form.get("required").?.bool);
    // a route with a derived body and an extra that adds none keeps required: true by default
    const j = paths.get("/j").?.object.get("post").?.object.get("requestBody").?.object;
    try testing.expectEqual(@as(usize, 1), j.get("content").?.object.count());
    try testing.expect(j.get("required").?.bool);
    const ps = paths.get("/u/{id}/{rest}").?.object.get("get").?.object.get("parameters").?.array.items;
    try testing.expectEqual(@as(usize, 2), ps.len);
    try testing.expectEqualStrings("id", ps[0].object.get("name").?.string);
    try testing.expect(ps[0].object.get("schema").?.bool);
    try testing.expect(ps[0].object.get("deprecated") == null and ps[0].object.get("description") == null);
    try testing.expectEqualStrings("rest", ps[1].object.get("name").?.string);
    try testing.expectEqualStrings("tail", ps[1].object.get("description").?.string);
    try testing.expect(ps[1].object.get("deprecated").?.bool);
    try testing.expectEqualStrings("^[a-z]+$", ps[1].object.get("schema").?.object.get("pattern").?.string);
}

test "audit H: every new text member is checked for UTF-8 on its own" {
    var r = router.Router.init(testing.allocator);
    defer r.deinit();
    try r.post("/u/:id", hOk);
    const T = struct {
        fn run(rr: *const router.Router, x: struct {
            path_parameters: []const PathParameter = &.{},
            request_bodies: []const RequestBody = &.{},
        }) BuildError![]u8 {
            return Generator.build(testing.allocator, rr, .{ .title = "T", .version = "1", .route_extras = &.{
                .{ .method = .post, .pattern = "/u/:id", .path_parameters = x.path_parameters, .request_bodies = x.request_bodies },
            } });
        }
    };
    // a declared name must equal a capture, not be a prefix of one
    try testing.expectError(error.UnknownPathParameter, T.run(&r, .{ .path_parameters = &.{.{ .name = "i" }} }));
    try testing.expectError(error.UnknownPathParameter, T.run(&r, .{ .path_parameters = &.{.{ .name = "idx" }} }));
    try testing.expectError(error.InvalidUtf8, T.run(&r, .{ .path_parameters = &.{.{ .name = "\xff" }} }));
    try testing.expectError(error.InvalidUtf8, T.run(&r, .{ .path_parameters = &.{.{ .name = "id", .schema = "{\"a\":\"\xff\"}" }} }));
    try testing.expectError(error.InvalidUtf8, T.run(&r, .{ .request_bodies = &.{.{ .media_type = "a/b", .schema = "{\"a\":\"\xff\"}" }} }));
    try testing.expectError(error.InvalidUtf8, T.run(&r, .{ .request_bodies = &.{.{ .media_type = "a/b", .example = "\"\xff\"" }} }));
}

// ── whole-module mutation run 2026-11-07: one case per surviving mutant ─────

/// `'` -> `"`, so JSON fixtures stay readable inside Zig strings.
fn qj(comptime s: []const u8) *const [s.len]u8 {
    const out = comptime blk: {
        var o: [s.len]u8 = undefined;
        for (s, 0..) |c, i| o[i] = if (c == '\'') '"' else c;
        break :blk o;
    };
    return &out;
}

fn validateText(text: []const u8) ConformanceError!void {
    const parsed = std.json.parseFromSlice(std.json.Value, testing.allocator, text, .{}) catch unreachable; // the fixtures are JSON
    defer parsed.deinit();
    return validateOpenApi31(testing.allocator, parsed.value);
}

const oa_head = "{'openapi':'3.1.0','info':{'title':'T','version':'1'}";
const oa_resp = "{'200':{'description':'d'}}";

fn oaResponseKey(comptime key: []const u8) []const u8 {
    return qj(oa_head ++ ",'paths':{'/a':{'get':{'responses':{'" ++ key ++ "':{'description':'d'}}}}}}");
}

test "validateOpenApi31: each structural refusal answers its own error, never a crash" {
    const Case = struct { want: ?ConformanceError, text: []const u8 };
    const cases = [_]Case{
        .{ .want = error.NotAnObject, .text = "[]" },
        .{ .want = error.MissingOpenApiVersion, .text = qj("{'openapi':31}") },
        .{ .want = error.MissingInfo, .text = qj("{'openapi':'3.1.0','info':5}") },
        .{ .want = error.InvalidServer, .text = qj(oa_head ++ ",'paths':{},'servers':[5]}") },
        .{ .want = error.InvalidSecurityScheme, .text = qj(oa_head ++ ",'components':{'securitySchemes':5}}") },
        .{ .want = error.InvalidSecurityScheme, .text = qj(oa_head ++ ",'components':{'securitySchemes':{'a':5}}}") },
        .{ .want = error.InvalidSecurityScheme, .text = qj(oa_head ++ ",'components':{'securitySchemes':{'a':{'type':'oauth2'}}}}") },
        .{ .want = error.InvalidSecurityScheme, .text = qj(oa_head ++ ",'components':{'securitySchemes':{'a':{'type':'oauth2','flows':{'implicit':5}}}}}") },
        .{ .want = error.InvalidSecurityScheme, .text = qj(oa_head ++ ",'components':{'securitySchemes':{'a':{'type':'oauth2','flows':{'implicit':{'authorizationUrl':'u'}}}}}}") },
        .{ .want = error.InvalidSecurityScheme, .text = qj(oa_head ++ ",'components':{'securitySchemes':{'a':{'type':'oauth2','flows':{'implicit':{'authorizationUrl':'u','scopes':5}}}}}}") },
        .{ .want = error.InvalidSecurityScheme, .text = qj(oa_head ++ ",'components':{'securitySchemes':{'a':{'type':'oauth2','flows':{'foo':{'scopes':{}}}}}}}") },
        .{ .want = error.InvalidSecurityScheme, .text = qj(oa_head ++ ",'components':{'securitySchemes':{'a':{'type':'oauth2','flows':{'authorizationCode':{'tokenUrl':'t','scopes':{}}}}}}}") },
        .{ .want = error.InvalidSecurityScheme, .text = qj(oa_head ++ ",'components':{'securitySchemes':{'a':{'type':'oauth2','flows':{'password':{'scopes':{}}}}}}}") },
        .{ .want = null, .text = qj(oa_head ++ ",'components':{'securitySchemes':{'a':{'type':'oauth2','flows':{'password':{'tokenUrl':'t','scopes':{}},'authorizationCode':{'authorizationUrl':'u','tokenUrl':'t','scopes':{}}}}}}}") },
        .{ .want = error.InvalidSecurityScheme, .text = qj(oa_head ++ ",'paths':{},'security':5}") },
        .{ .want = error.InvalidSecurityScheme, .text = qj(oa_head ++ ",'paths':{},'security':[5]}") },
        .{ .want = null, .text = qj(oa_head ++ ",'components':{'securitySchemes':{'a':{'$ref':'#/components/securitySchemes/b'},'b':{'type':'http','scheme':'basic'}}}}") },
        .{ .want = error.InvalidPathItem, .text = qj(oa_head ++ ",'paths':5}") },
        .{ .want = error.InvalidPathItem, .text = qj(oa_head ++ ",'webhooks':5}") },
        .{ .want = error.InvalidPathKey, .text = qj(oa_head ++ ",'paths':{'':{}}}") },
        .{ .want = error.InvalidPathItem, .text = qj(oa_head ++ ",'paths':{'/a':5}}") },
        .{ .want = error.InvalidOperation, .text = qj(oa_head ++ ",'paths':{'/a':{'get':5}}}") },
        .{ .want = error.MissingResponses, .text = qj(oa_head ++ ",'paths':{'/a':{'get':{'responses':[]}}}}") },
        .{ .want = error.InvalidResponse, .text = qj(oa_head ++ ",'paths':{'/a':{'get':{'responses':{'200':5}}}}}") },
        .{ .want = error.InvalidParameter, .text = qj(oa_head ++ ",'paths':{'/a':{'get':{'parameters':5,'responses':" ++ oa_resp ++ "}}}}") },
        .{ .want = error.InvalidParameter, .text = qj(oa_head ++ ",'paths':{'/a':{'get':{'parameters':[5],'responses':" ++ oa_resp ++ "}}}}") },
        .{ .want = error.InvalidParameter, .text = qj(oa_head ++ ",'paths':{'/a':{'get':{'parameters':[{'name':'a','schema':{}}],'responses':" ++ oa_resp ++ "}}}}") },
        .{ .want = error.InvalidParameter, .text = qj(oa_head ++ ",'paths':{'/a':{'get':{'parameters':[{'name':'','in':'query','schema':{}}],'responses':" ++ oa_resp ++ "}}}}") },
        .{ .want = error.OptionalPathParameter, .text = qj(oa_head ++ ",'paths':{'/a/{a}':{'get':{'parameters':[{'name':'a','in':'path','schema':{}}],'responses':" ++ oa_resp ++ "}}}}") },
        .{ .want = error.InvalidParameter, .text = qj(oa_head ++ ",'paths':{'/a':{'parameters':[5],'get':{'responses':" ++ oa_resp ++ "}}}}") },
        // path-item level `parameters` count for the template, both ways
        .{ .want = null, .text = qj(oa_head ++ ",'paths':{'/a/{id}':{'parameters':[{'name':'id','in':'path','required':true,'schema':{}}],'get':{'responses':" ++ oa_resp ++ "}}}}") },
        .{ .want = error.UndeclaredPathParameter, .text = qj(oa_head ++ ",'paths':{'/a':{'parameters':[{'name':'zz','in':'path','required':true,'schema':{}}],'get':{'responses':" ++ oa_resp ++ "}}}}") },
        .{ .want = error.InvalidPathKey, .text = qj(oa_head ++ ",'paths':{'/x/{a{b}':{'get':{'parameters':[{'name':'a{b','in':'path','required':true,'schema':{}}],'responses':" ++ oa_resp ++ "}}}}") },
        // response keys
        .{ .want = null, .text = oaResponseKey("default") },
        .{ .want = null, .text = oaResponseKey("2XX") },
        .{ .want = null, .text = oaResponseKey("1XX") },
        .{ .want = error.InvalidResponseKey, .text = oaResponseKey("2") },
        .{ .want = error.InvalidResponseKey, .text = oaResponseKey("20") },
        .{ .want = error.InvalidResponseKey, .text = oaResponseKey("2000") },
        .{ .want = error.InvalidResponseKey, .text = oaResponseKey("099") },
        .{ .want = error.InvalidResponseKey, .text = oaResponseKey("600") },
        // component names
        .{ .want = error.InvalidComponentName, .text = qj(oa_head ++ ",'components':{'schemas':{'':{}}}}") },
        .{ .want = null, .text = qj(oa_head ++ ",'components':{'schemas':{'a.b':{},'a-b':{},'a_b':{}}}}") },
        // operations without an operationId are not "the same id"
        .{ .want = null, .text = qj(oa_head ++ ",'paths':{'/a':{'get':{'responses':" ++ oa_resp ++ "},'put':{'responses':" ++ oa_resp ++ "}}}}") },
        // local references
        .{ .want = null, .text = qj(oa_head ++ ",'paths':{},'zz':{'r':{'$ref':'a/b'}}}") },
        .{ .want = null, .text = qj(oa_head ++ ",'paths':{},'zz':{'r':{'$ref':'#anchor'}}}") },
        .{ .want = error.DanglingRef, .text = qj(oa_head ++ ",'paths':{},'tags':[{'name':'n'}],'zz':{'$ref':'#/tags/x'}}") },
        .{ .want = null, .text = qj(oa_head ++ ",'paths':{},'tags':[{'name':'n'}],'zz':{'$ref':'#/tags/0'}}") },
        .{ .want = null, .text = qj(oa_head ++ ",'paths':{},'zz':{'a~':1,'r':{'$ref':'#/zz/a~'}}}") },
        .{ .want = error.DanglingRef, .text = qj(oa_head ++ ",'paths':{},'zz':{'a~':1,'r':{'$ref':'#/zz/b~'}}}") },
    };
    for (cases, 0..) |c, i| {
        const got = validateText(c.text);
        if (c.want) |w| {
            testing.expectError(w, got) catch |e| {
                std.debug.print("case {d}: {s}\n", .{ i, c.text });
                return e;
            };
        } else {
            got catch |e| {
                std.debug.print("case {d} unexpectedly refused with {s}: {s}\n", .{ i, @errorName(e), c.text });
                return e;
            };
        }
    }
    // A `components` that is not an object is not this checker's to judge; it must not crash.
    validateText(qj(oa_head ++ ",'components':5}")) catch {};
}

test "generate: invalid UTF-8 in any caller-supplied text is InvalidUtf8, whichever member carries it" {
    const bad = "a\xffb";
    const bad_json = "{\"a\":\"\xff\"}";
    var r = router.Router.init(testing.allocator);
    defer r.deinit();
    try r.get("/x", hOk);
    const T = struct {
        fn bad_info(rr: *const router.Router, info: Info) !void {
            try testing.expectError(error.InvalidUtf8, Generator.build(testing.allocator, rr, info));
        }
        fn scheme(rr: *const router.Router, kind: SecurityScheme.Kind, description: ?[]const u8) !void {
            try bad_info(rr, .{ .title = "T", .version = "1", .security_schemes = &.{.{ .name = "s", .description = description, .kind = kind }} });
        }
        fn extra(rr: *const router.Router, x: RouteExtra) !void {
            try bad_info(rr, .{ .title = "T", .version = "1", .route_extras = &.{x} });
        }
    };
    try T.bad_info(&r, .{ .title = "T", .version = bad });
    try T.bad_info(&r, .{ .title = "T", .version = "1", .description = bad });
    try T.bad_info(&r, .{ .title = "T", .version = "1", .servers = &.{.{ .url = bad }} });
    try T.bad_info(&r, .{ .title = "T", .version = "1", .schemas = &.{.{ .name = bad, .schema = "{}" }} });
    try T.bad_info(&r, .{ .title = "T", .version = "1", .schemas = &.{.{ .name = "A", .schema = bad_json }} });
    try T.bad_info(&r, .{ .title = "T", .version = "1", .security_schemes = &.{.{ .name = bad, .kind = .http_basic }} });
    try T.scheme(&r, .http_basic, bad);
    try T.scheme(&r, .{ .api_key = .{ .in = .header, .name = bad } }, null);
    try T.scheme(&r, .{ .http_bearer = .{ .format = bad } }, null);
    try T.scheme(&r, .{ .oauth2 = .{ .implicit = .{ .authorization_url = bad } } }, null);
    try T.scheme(&r, .{ .oauth2 = .{ .password = .{ .token_url = bad } } }, null);
    try T.scheme(&r, .{ .oauth2 = .{ .implicit = .{ .authorization_url = "u", .refresh_url = bad } } }, null);
    try T.scheme(&r, .{ .oauth2 = .{ .implicit = .{ .authorization_url = "u", .scopes = &.{.{ .name = bad }} } } }, null);
    try T.scheme(&r, .{ .oauth2 = .{ .implicit = .{ .authorization_url = "u", .scopes = &.{.{ .name = "s", .description = bad }} } } }, null);
    try T.scheme(&r, .{ .openid_connect = bad }, null);
    try T.bad_info(&r, .{ .title = "T", .version = "1", .security = &.{.{ .name = bad }} });
    try T.bad_info(&r, .{ .title = "T", .version = "1", .security = &.{.{ .name = "bearerAuth", .scopes = &.{bad} }} });
    try T.extra(&r, .{ .method = .get, .pattern = bad });
    try T.extra(&r, .{ .method = .get, .pattern = "/x", .request_example = "\"\xff\"" });
    try T.extra(&r, .{ .method = .get, .pattern = "/x", .response_examples = &.{.{ .status = 200, .json = "\"\xff\"" }} });
    try T.extra(&r, .{ .method = .get, .pattern = "/x", .header_parameters = &.{.{ .name = bad }} });
    try T.extra(&r, .{ .method = .get, .pattern = "/x", .header_parameters = &.{.{ .name = "h", .description = bad }} });
    try T.extra(&r, .{ .method = .get, .pattern = "/x", .header_parameters = &.{.{ .name = "h", .schema = bad_json }} });

    var r2 = router.Router.init(testing.allocator);
    defer r2.deinit();
    try r2.addDoc(.get, "/x", hOk, .{ .responses = &.{.{ .status = 200, .description = "d", .media_type = bad }} });
    try T.bad_info(&r2, .{ .title = "T", .version = "1" });
}

test "generate: an allocation failure anywhere in a build is OutOfMemory, never a verdict on the caller's JSON text" {
    const doc: router.RouteDoc = .{
        .request_schema = "{\"type\":\"object\",\"properties\":{\"a\":{\"type\":\"string\"}}}",
        .query_schema = "{\"properties\":{\"q\":{\"type\":\"string\"}},\"required\":[\"q\"]}",
        .responses = &.{.{ .status = 200, .description = "ok", .schema = "{\"type\":\"array\"}" }},
    };
    const routes = [_]router.Route{.{ .method = .post, .pattern = "/a/:id", .doc = &doc }};
    const info: Info = .{
        .title = "T",
        .version = "1",
        .schemas = &.{.{ .name = "M", .schema = "{\"type\":\"object\"}" }},
        .route_extras = &.{.{
            .method = .post,
            .pattern = "/a/:id",
            .request_example = "{\"a\":\"x\"}",
            .response_examples = &.{.{ .status = 200, .json = "[1]" }},
            .header_parameters = &.{.{ .name = "h", .schema = "{\"type\":\"string\"}" }},
            .path_parameters = &.{.{ .name = "id", .schema = "{\"type\":\"integer\"}" }},
            .request_bodies = &.{.{ .media_type = "text/plain", .schema = "{\"type\":\"string\"}", .example = "\"s\"" }},
        }},
    };
    var n: usize = 0;
    while (n < 20000) : (n += 1) {
        var failing: std.testing.FailingAllocator = .init(testing.allocator, .{ .fail_index = n });
        if (Generator.buildRoutes(failing.allocator(), &routes, info)) |json| {
            failing.allocator().free(json);
            return;
        } else |err| switch (err) {
            error.OutOfMemory => {},
            // openapi-O1 (mutation run 2026-11-07, fixed): the self-check parse's
            // OutOfMemory used to come back as `SelfCheckMalformed`, which
            // `Endpoint.spec` then cached for good.
            else => return err,
        }
    }
    return error.TestUnexpectedResult;
}

// The functions themselves, not a whole build: the generator's arena asks its
// backing allocator so rarely that a sweep over a build never fails in them.
test "response_streams: every allocation of the item schema and the stream map that fails is OutOfMemory" {
    const streams = [_]ResponseStream{
        .{ .content = .{ .event_stream = &.{
            .{ .description = "d" },
            .{ .name = "a", .data_schema = "{\"type\":\"object\"}" },
        } } },
        .{ .content = .{ .ndjson = "{\"type\":\"object\"}" } },
    };
    const extra: RouteExtra = .{ .method = .get, .pattern = "/", .response_streams = &streams };
    const T = struct {
        fn run(arena: Allocator, x: *const RouteExtra) BuildError!void {
            _ = try responseStreams(arena, x);
            for (x.response_streams) |s| _ = try itemSchema(arena, s.content);
        }
    };
    var n: usize = 0;
    while (n < 1000) : (n += 1) {
        var backing: std.heap.ArenaAllocator = .init(testing.allocator);
        defer backing.deinit();
        var failing: std.testing.FailingAllocator = .init(backing.allocator(), .{ .fail_index = n });
        if (T.run(failing.allocator(), &extra)) |_| {
            try testing.expect(n > 20); // it did fail inside them
            return;
        } else |err| try testing.expectEqual(error.OutOfMemory, err);
    }
    return error.TestUnexpectedResult;
}

test "generate: every OAuth2 flow is written under its OpenAPI key" {
    var r = router.Router.init(testing.allocator);
    defer r.deinit();
    try r.get("/x", hOk);
    const json = try Generator.build(testing.allocator, &r, .{ .title = "T", .version = "1", .security_schemes = &.{.{ .name = "o", .kind = .{ .oauth2 = .{
        .implicit = .{ .authorization_url = "https://a", .scopes = &.{.{ .name = "s", .description = "S" }} },
        .password = .{ .token_url = "https://t" },
        .client_credentials = .{ .token_url = "https://t" },
        .authorization_code = .{ .authorization_url = "https://a", .token_url = "https://t", .refresh_url = "https://r" },
    } } }} });
    defer testing.allocator.free(json);
    const parsed = try std.json.parseFromSlice(std.json.Value, testing.allocator, json, .{});
    defer parsed.deinit();
    const flows = parsed.value.object.get("components").?.object.get("securitySchemes").?.object.get("o").?.object.get("flows").?.object;
    try testing.expectEqual(@as(usize, 4), flows.count());
    try testing.expectEqualStrings("https://a", flows.get("implicit").?.object.get("authorizationUrl").?.string);
    try testing.expectEqualStrings("S", flows.get("implicit").?.object.get("scopes").?.object.get("s").?.string);
    try testing.expectEqualStrings("https://t", flows.get("password").?.object.get("tokenUrl").?.string);
    try testing.expectEqualStrings("https://t", flows.get("clientCredentials").?.object.get("tokenUrl").?.string);
    try testing.expectEqualStrings("https://r", flows.get("authorizationCode").?.object.get("refreshUrl").?.string);
}

test "generate: response_examples on a documented response must be JSON, and name a documented status" {
    var r = router.Router.init(testing.allocator);
    defer r.deinit();
    try r.addDoc(.get, "/a", hOk, .{ .responses = &.{.{ .status = 200, .description = "ok" }} });
    const T = struct {
        fn run(rr: *const router.Router, status: u16, text: []const u8) BuildError![]u8 {
            return Generator.build(testing.allocator, rr, .{ .title = "T", .version = "1", .route_extras = &.{.{
                .method = .get,
                .pattern = "/a",
                .response_examples = &.{.{ .status = status, .json = text }},
            }} });
        }
    };
    try testing.expectError(error.InvalidExample, T.run(&r, 200, "{"));
    try testing.expectError(error.UnknownRouteExtra, T.run(&r, 404, "1"));
    const ok = try T.run(&r, 200, "{\"k\":1}");
    defer testing.allocator.free(ok);
    try testing.expect(std.mem.find(u8, ok, "\"example\":{\"k\":1}") != null);
}

test "etagOf: the quoted, zero-padded hex of Wyhash under the fixed seed" {
    const doc = "{\"a\":1}";
    var want: [18]u8 = undefined;
    want[0] = '"';
    _ = std.mem.print(want[1..17], "{x:0>16}", .{std.hash.Wyhash.hash(0x6f70656e6170695f, doc)}) catch unreachable;
    want[17] = '"';
    try testing.expectEqualSlices(u8, &want, &etagOf(doc));
}

test "endpoint: a 405 carries a plain-text body and Allow" {
    var r = router.Router.init(testing.allocator);
    defer r.deinit();
    var e: Endpoint = .{ .gpa = testing.allocator, .router = &r, .info = .{ .title = "T", .version = "1" } };
    defer e.deinit();
    try r.use(e.middleware());
    var buf: [4096]u8 = undefined;
    const got = runWire(&r, wire("DELETE", "/openapi.json"), &buf);
    try expectStatus(got, "405");
    try expectHeaderLine(got, "Allow: GET, HEAD");
    try expectHeaderLine(got, "Content-Type: text/plain");
    try testing.expectEqualStrings("Method Not Allowed\n", bodyOf(got));
}

test "docs page: the spec path is spliced as a JS string -- only quote, backslash, controls and < are escaped" {
    var aw: std.Io.Writer.Allocating = .init(testing.allocator);
    defer aw.deinit();
    try writeScriptString(&aw.writer, "a b\x1f\x01\"\\<c");
    try testing.expectEqualStrings("\"a b\\u001f\\u0001\\\"\\\\\\u003cc\"", aw.written());
}

test "mutation 2026-11-25: docs page script string keeps every control as \\u00XX (no short escapes) and invalid UTF-8 verbatim" {
    var aw: std.Io.Writer.Allocating = .init(testing.allocator);
    defer aw.deinit();
    try writeScriptString(&aw.writer, "a\n\t\r\x08\x0cb\xff\xc3(c");
    try testing.expectEqualStrings("\"a\\u000a\\u0009\\u000d\\u0008\\u000cb\xff\xc3(c\"", aw.written());
}
