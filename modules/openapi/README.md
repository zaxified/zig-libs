# openapi

OpenAPI 3.1 document generation from a `router` route table, plus a
ready-made `GET /openapi.json` endpoint middleware. "Self-documentation":
the spec is derived from the live `Router.routes()` table and per-route
`RouteDoc` metadata (`Router.addDoc`), so the docs cannot drift from the
code. Closes the Web service / API cluster.

- Nothing comparable in Zig std; the ecosystem has only small experiments tied to their own
  frameworks (zchema, nilo, zapi — 2–4 GitHub stars on 2026-09-30). See `SPEC.md` § Compared with.
- **Model after:** FastAPI's auto-generated spec (the emitted document
  shape — operation key order, path-parameter objects, the default
  `"Successful Response"` 200) and utoipa (Rust; route-metadata→spec
  mapping). Document format per the OpenAPI Specification 3.1.0.
- **Platform:** any. **Role:** util. **Concurrency:** threadsafe —
  `Generator.build`/`Generator.write` are pure functions of an immutable
  (post-build) Router, but `Endpoint` builds the document lazily on the
  first request and publishes it once under a lock (concurrent first
  requests may each build it), so it is not reentrant: a route registered
  after that first request will not appear in the served document.
- **Deps:** `router`, `http`, `jsontext` (+ `std.json`).

Provenance: clean-room. Design references: FastAPI (MIT; generated-spec
shape + defaults), utoipa (MIT OR Apache-2.0), OpenAPI Specification 3.1.0
(Apache-2.0, OpenAPI Initiative). No third-party source copied. See
`NOTICE`. DATA: `src/spec_oracle_vectors.zig` holds route tables our tooling drew
(`tools/spec_oracle.py`), the documents this module built for them, mutations of
those, and openapi-spec-validator's verdicts (Apache-2.0) and FastAPI's path mapping
(MIT), both run as black boxes —
observed behaviour, no code copied.

## Usage

```zig
const router = @import("router");
const openapi = @import("openapi");

var r = router.Router.init(gpa);
defer r.deinit();

var docs: openapi.Endpoint = .{
    .gpa = gpa,
    .router = &r,
    .info = .{ .title = "My API", .version = "1.0.0" },
    // .docs_path = "/docs",           // optional self-contained HTML viewer
};
try r.use(docs.middleware());          // middleware BEFORE routes (chi rule);
                                       // the spec is built ONCE, lazily, on the
                                       // first request — finish ALL registration
                                       // (this and every other route) before the
                                       // Router starts serving ANY request, not
                                       // just before the first /openapi.json hit:
                                       // `Router.routes()` is read unsynchronized,
                                       // so a route added concurrently with that
                                       // read races it (audit finding openapi-F10)
try r.get("/health", health);          // undocumented → minimal operation
try r.get("/events", events);          // its stream is described below
try r.addDoc(.post, "/users", createUser, .{
    .summary = "Create a user",
    .tags = &.{"users"},
    .request_schema = "{\"type\":\"object\",\"required\":[\"name\"]}",
    .responses = &.{.{ .status = 201, .description = "Created" }},
});
// GET /openapi.json now serves the OpenAPI 3.1 document.

// Or generate without serving (CI artifact, file on disk, ...):
const json = try openapi.Generator.build(gpa, &r, .{ .title = "My API", .version = "1.0.0" });
defer gpa.free(json);

// Without a Router at all -- a comptime `router.Static` table, or your own --
// describe the routes as `router.Route` values; same document, same checks:
const json2 = try openapi.Generator.buildRoutes(gpa, &.{
    .{ .method = .get, .pattern = "/users/:id", .doc = &user_doc },
}, .{ .title = "My API", .version = "1.0.0" });
defer gpa.free(json2);

// The stream of `/events`, typed by event name (needs a 3.2 document):
const json3 = try openapi.Generator.build(gpa, &r, .{
    .title = "My API",
    .version = "1.0.0",
    .openapi_version = .@"3.2",
    .route_extras = &.{.{ .method = .get, .pattern = "/events", .response_streams = &.{.{
        .content = .{ .event_stream = &.{
            .{ .name = "progress", .data_schema = "{\"type\":\"object\",\"properties\":{\"done\":{\"type\":\"integer\"}}}" },
            .{ .name = "end", .description = "The last event." },
        } },
    }} }},
});
defer gpa.free(json3);
```

## Emitted document (documented choices)

| Topic | Behavior |
|---|---|
| Version | `openapi: "3.1.0"`, or `"3.2.0"` with `Info.openapi_version = .@"3.2"` (adds the `query` operation of QUERY routes; checked by `validateOpenApi32`); `info` from `Info` (title + version required; description, `contact`, `license` optional); `Info.tags` adds top-level `tags` (description, `externalDocs`; a duplicate name → `error.InvalidTags`) |
| Paths | router patterns → templates: `:id` → `{id}`, `*rest` → `{rest}`; methods grouped per path |
| Determinism | paths in first-registration order; methods per path in `http.Method` declaration order; fixed key order; minified |
| Path params | always `required: true`, `schema: {type: "string"}` (router captures raw path bytes) unless `RouteExtra.path_parameters` declares a schema/description for the name; a `*wildcard` becomes a plain `{param}` (OpenAPI has no cross-segment template — FastAPI's `:path` compromise) |
| `RouteDoc` | surfaces `summary`/`description`/`tags`/`requestBody`/`responses`/`deprecated`; `request_schema` must be JSON whose value is an object or a boolean (a JSON Schema) and is re-emitted normalized under `requestBody.content."application/json".schema` (malformed → `error.InvalidRequestSchema`); `query_schema` (an object schema) becomes one `in: query` parameter per property (malformed → `error.InvalidQuerySchema`) |
| `operationId` | deterministic: lowercase method + `_` + the converted path's segments joined by `_` (`GET /users/{id}` → `get_users_id`); an operation whose id an earlier one already holds (`/a/b` and `/a_b`, `/users` and `/users/`) gets the smallest free `_<n>` suffix (`get_a_b_2`), and the self-check refuses duplicates (`error.DuplicateOperationId`) |
| Undocumented routes | minimal operation with default `responses: {"200": {"description": "Successful Response"}}` (FastAPI's default) |
| Excluding a route | `Info.include: ?*const fn (router.Route) bool` — return `false` to omit a route from the document entirely (FastAPI's `include_in_schema=False`); `null` (default) includes everything |
| `servers` | `Info.servers`: `url` + optional `description`, after `info` |
| `components.schemas` | `Info.schemas` (name + JSON Schema text) is emitted once; routes point at it with `openapi.schemaRef("Name")` (`{"$ref":"#/components/schemas/Name"}`) in `request_schema` / `Response.schema` / `query_schema`. Same name with a different body → `error.SchemaConflict`; a `$ref` that resolves nowhere → `error.DanglingRef` |
| Security | `bearer_auth` as before; `Info.security_schemes` adds apiKey (header/query/cookie), http basic/bearer, OAuth2 (implicit/password/clientCredentials/authorizationCode), openIdConnect; `Info.security` makes requirements document-wide, `RouteExtra.security` replaces them for one operation (`&.{}` = public). An undeclared name → `error.UnknownSecurityScheme` |
| `route_extras` | `Info.route_extras` (matched by `method` + raw `pattern`, since `router.RouteDoc` is not ours to extend): `header_parameters`, `cookie_parameters`, `request_example`, `request_bodies` (further request media types, each with schema/example), `request_body_required`, `path_parameters` (schema/description per path parameter), `response_examples` (`example` on the media type), `security`, `operation_id` (replaces the derived id). An entry for no registered route → `error.UnknownRouteExtra`; a `path_parameters` name that is no capture → `error.UnknownPathParameter`; the same request media type twice → `error.DuplicateRequestBody`, an empty one → `error.InvalidMediaType` |
| Streamed responses | `RouteExtra.response_streams`: `text/event-stream` (one entry per event name, with the schema of the JSON in `data`), `application/x-ndjson`, `application/jsonl`, `application/json-seq`, each by the schema of one item. 3.2 writes it as `itemSchema`; 3.1 has no such field and gets the media type alone. A bad event name (empty, a line break, twice) → `error.InvalidStreamEvent`; a media type twice for one status → `error.DuplicateResponseContent` |
| Not emitted | the implicit HEAD→GET auto-route, 404/405 fallbacks, CONNECT and extension-method routes (no fixed field, and an `.other` route names no method for 3.2's `additionalOperations`), QUERY routes in a 3.1 document |
| Self-check | `Generator.build` parses its own output back and runs `validateOpenApi31` on it before returning — a malformed document is a `BuildError`, never served |
| `BuildError` | `InvalidRequestSchema` (bad `request_schema`), `InvalidQuerySchema` (bad `query_schema`), `InvalidResponseSchema` (bad response schema), `InvalidUtf8` (metadata/pattern isn't valid UTF-8 — JSON text must be), `PathCollision` (two different routes convert to the same `(path, method)`, e.g. `/f/:p` and `/f/*p` both → `/f/{p}`), `SelfCheckMalformed`, `InvalidComponentSchema`, `SchemaConflict`, `DuplicateSecurityScheme`, `InvalidParameterSchema`, `InvalidExample`, `UnknownRouteExtra`, `UnknownPathParameter`, `DuplicateRequestBody`, `InvalidMediaType`, `InvalidStreamEvent`, `DuplicateResponseContent`, `OutOfMemory` (never cached by `Endpoint`), plus every `ConformanceError` variant (the self-check above) |

**Endpoint** is an *intercepting* `router.Middleware` (the
`metrics.Endpoint` pattern — `router.Handler` is a stateless fn pointer and
cannot close over state): `GET`/`HEAD` on `path` answers the document, other
methods get 405 + `Allow`, everything else passes through. The response
carries a strong `ETag` (a fingerprint of the document, computed once when
it is built); a request with a matching `If-None-Match` gets `304` instead
of the full body.

**Docs page choice:** Swagger-UI needs external JS/CSS (CDN or bundling —
a CSP and provenance problem), so it is deliberately **not** served.
Instead, the optional `docs_path` serves a tiny self-contained HTML viewer
(inline CSS + vanilla JS, zero external assets) that fetches the spec and
lists every operation with method, path, tags, summary and deprecation.

## Not provided

OpenAPI 3.0 / Swagger 2.0 output, runtime request/response validation, client SDK generation, a Swagger-UI
page and automatic `pattern` from a router constraint are left out; see SPEC *What is deliberately not done* and
*Backlog / deferred*.

## Verification

- Offline: golden OpenAPI 3.1 JSON for a known route set (`:id`→`{id}`,
  path parameters present + required, doc fields surfaced, default 200 for
  undocumented, deterministic method order); empty router → valid
  empty-`paths` document; malformed `request_schema` → error; endpoint +
  docs page driven through the socket-free `http.Server.serveStream`.
- Parity members (`src/parity_test.zig`): golden documents for servers + shared
  `$ref` schemas, every security scheme kind with per-operation selection, header/cookie
  parameters and examples; each also passes `validateOpenApi31`; negative tests for the
  typed errors.
- Differential and fuzz: documents for drawn route tables replayed against
  openapi-spec-validator's frozen verdicts and FastAPI's path mapping
  (`src/spec_oracle_test.zig`), the `OPENAPI_FUZZ` driver over the generator
  and the checker (SPEC *Verification*).
- In-process integration: `http.Server` + router + endpoint on
  `127.0.0.1:0`, fetched with `http.Client` — the served document parses
  and contains the registered routes/operations.

`zig build test-openapi`
