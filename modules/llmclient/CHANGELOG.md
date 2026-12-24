# llmclient — changelog

Newest first. See the root [`CHANGELOG.md`](../../CHANGELOG.md) for which
release tag each entry shipped in, and `CONVENTIONS.md` §8 for the policy.

## Unreleased

- **2026-12-23** — **SECURITY, BEHAVIOURAL:** every response parser refuses, as `error.MalformedResponse` and before parsing, an object of more than `response.max_object_members` (10 000) members or a sum of members² over `jsontext`'s budget: colliding keys in an answer cost the square of their number. New dependency `jsontext`.
- **2026-12-23** — BEHAVIOURAL: `uploadFile` refuses (`InvalidArgument`) a file name holding a control byte other than CR or LF. Performance: the multipart boundary is chosen in one pass over the data.
- **2026-12-22** — **BREAKING, SECURITY:** Deeply nested JSON that a model chose and the program echoed back
  in a request crashed the process. Affected: tags v0.1.0 to 2026-12-19.
  `stringifyRequestAlloc`, `stringifyCountTokensAlloc` and `stringifyBatchAlloc` return
  `StringifyError`, which has a new member `NestingTooDeep`; `Client` calls report it as `InvalidArgument`. Refused:
  a `std.json.Value` of a request (`input`, `input_schema`, a server tool result's `content`) nested past
  `max_json_depth` (200), or `tool_result_blocks` past `max_block_depth` (8). Before, such a request panicked in
  `std.json.Stringify` (past 256 levels) or overflowed the stack in ReleaseFast, and a `tool_use.input` echoed from a
  response is the model's choice. ADDITIVE: the three names above.
- **2026-12-22** — **Fix, SECURITY:** Appending to a `std.json.Array` of a parsed result, such as a tool
  input, used memory after it was gone. Affected: tags 2026-11-25 to 2026-12-19.
  A `std.json.Array` in a parsed result kept an allocator on the dead stack; appending to it
  afterwards (a tool input, say) was a use after return.
- **2026-12-22** — **Fix, SECURITY:** A server sending blank lines or empty events could keep `next()` waiting
  for ever, past its read timeout. Affected: tags 2026-11-25 to 2026-12-19.
  Blank result lines and stream events without data renewed `read_timeout_ms`, so a peer
  sending them kept `next()` of both iterators waiting for as long as it liked; each call now has one deadline.
- **2026-12-03** — Internal: the deadline on a blocking call now comes from the new `deadline` module (`deadline.run`) instead of this module's own copy of the helper; same outcomes, plus: when the caller's own task is canceled and the call still succeeds in the cancelation window, the success is returned and the cancel is re-armed for the caller's next cancelation point (before, it was lost). With `read_timeout_ms = 0` the read now runs on the caller's task instead of a task of its own (no concurrency needed; cancelation reaches it the same way).
- **2026-11-21** — ADDED the Message Batches API (`Client.createBatch`, `getBatch`, `listBatches`, `cancelBatch`, `deleteBatch`, `batchResults` with `ResultIterator`; `BatchRequest`, `stringifyBatchAlloc`, `batch.*` types and parsers) and the Files API (`uploadFile` as multipart, `getFile`, `listFiles`, `fileContent`, `deleteFile`; `files.*`), `file` sources (`ImageSource.file`, `DocumentSource.file`, `imageFileBlock`, `documentFileBlock`), block-array tool results (`ContentBlockParam.tool_result_blocks`, `toolResultBlocks`), the request-level `MessageRequest.cache_control`, per-request betas (`Client.RequestOptions`, `createWith`, `streamWith`, `countTokensWith`; they replace `Client.betas` for the call) and typed server-tool blocks (`ContentBlock` / `ContentBlockStart` `.server_tool_use` and `.server_tool_result`, echoed back with `ContentBlockParam.server_tool_use` / `.server_tool_result`). **Source-breaking:** `Client.Error` has a new value `InvalidArgument` and `ContentBlock`, `ContentBlockStart`, `ContentBlockParam`, `ImageSource` and `DocumentSource` have new variants, so an exhaustive `switch` over any of them needs a prong. **Behaviour change:** a `server_tool_use` block and any `*_tool_result` block parse as `.server_tool_use` / `.server_tool_result` instead of `.other`; the URL buffer of every call is 512 bytes (was 256).




- **2026-10-18** — Ported to Zig 0.17.0. `writeRequestObject` reflects with `@typeInfo(T).@"struct".field_names/field_types`; test `ReadCueIo` uses `vtable.operate`; the `max_response_bytes` exact-count test moved one byte down (`L-1` refused / `L` accepted) because `http` `readAllAlloc(max)` now accepts exactly `max` (documented limit "over max" is unchanged).
- **2026-10-10** — tests: deterministic fuzz driver `LLMCLIENT_FUZZ`: `llmclient-sse-parse`, `llmclient-message`, `llmclient-stream-event`, `llmclient-token-count` over the existing harnesses (driver draws a corpus string with 0-3 octets damaged), each now also parsing a well-formed document whose fields must come back; and `llmclient-sse-stream` (events written the way a server writes them -- BOM, comments, LF/CRLF, event/id/retry/data fields -- parse back to exactly those events). A count above i64 max arriving as a `number_string` is refused by design and kept out of the genuine range. No source change.
- **2026-10-10** — docs: ct axis recorded as n/a: the only secret, the API key, is validated for header-safe bytes and copied into the `x-api-key` header; no MAC, key derivation or secret compare happens here (code review; TLS is `http`'s).
- **2026-10-06** — FIXED (review of PR #5): citations could be requested but not received. A
  streamed `citations_delta` was `error.MalformedResponse`, ending the stream at the first
  citation, and a non-streaming text block's `citations` array was dropped. Now
  `Delta.citations_delta` carries the raw citation object (`MalformedResponse` only without
  one) and `ContentBlock.text` has `citations: []const std.json.Value` (default empty).
  **BREAKING only for an exhaustive `switch`** on `Delta` (one new variant); any other
  unknown delta type stays `MalformedResponse`. Anchored on the citations docs' response and
  streaming examples.

- **2026-10-06** — ADDED: image and document content blocks, the `system` block-array form,
  `anthropic-beta` headers and `count_tokens`. **BREAKING only for an exhaustive `switch`** on
  `ContentBlockParam` (two new variants) or on `Client.Error` (new `InvalidBeta`); every
  existing request serializes byte-for-byte as before (golden tests unchanged).
  - `ContentBlockParam.image` (`ImageSource`: base64 with `ImageMediaType` jpeg/png/gif/webp,
    or url) and `.document` (`DocumentSource`: base64 PDF, plain text, or url; optional
    `title`, `context`, `citations`, `cache_control`); helpers `imageBlock`, `imageUrlBlock`,
    `pdfBlock`, `pdfUrlBlock`, `textDocumentBlock`. Such blocks echoed back in a response
    parse as `ContentBlock.other`, never an error.
  - `MessageRequest.system_blocks: ?[]const SystemBlock` — the array-of-text-blocks `system`
    with per-block `cache_control` (`systemBlock`, `systemBlockCached`). The plain `system`
    string still works; when both are set the string becomes an uncached first block.
  - `Client.betas` — sent as one comma-joined `anthropic-beta` header on every request; a name
    outside `A-Z a-z 0-9 . _ -` is `error.InvalidBeta` before anything is sent.
  - `Client.countTokens(gpa, CountTokensRequest) → TokenCount` on
    `POST /v1/messages/count_tokens` (same headers, bounds, redirect refusal as `create`);
    `CountTokensRequest.fromMessageRequest` drops `max_tokens`/`stream`;
    `stringifyCountTokensAlloc`, `parseTokenCount` (a body without a representable
    `input_tokens` is `error.MalformedResponse`, never 0), with a fuzz harness.
  - Anchored to Anthropic's published docs examples (vision, PDF, citations, prompt caching,
    token counting; JSON-compared). `scripts/modtest llmclient`: 51 → 71 pass (+1 skip).


- **2026-09-10** — **BEHAVIOURAL, not breaking — the remaining 16 A1 findings (F6-F8,
  F11-F14, F16-F24), all closed.** A stream event whose `event:` name disagrees with its
  JSON `"type"` is now `error.MalformedResponse` (F6) instead of silently dispatching on
  the JSON alone. `sse_parse` now requires `retry:` to be all-ASCII-digits per WHATWG
  (a leading `+`/`-` used to slip through `std.fmt.parseInt`), strips exactly the one
  line terminator instead of trimming every trailing `\r`/`\n` (which used to eat a
  legitimate trailing `\r` that belonged to a field value), and skips a leading UTF-8 BOM
  on the stream's first line (F24). `messagesUrl` (an oversized `base_url`) now returns
  a new error `error.BaseUrlTooLong` instead of reusing `error.MalformedResponse` — a
  caller configuration mistake no longer looks like a wire failure (F23). Docs corrected,
  not code: `SPEC.md`/`README.md` no longer claim `http.Client` opens "a fresh connection
  per request (`Connection: close`)" — that was never true (`http.Client.Options.pool`
  defaults to enabled and this module has no per-request lever over a caller-owned,
  shared transport) (F22); `SPEC.md` now documents the ~4088-byte SSE line ceiling that
  `http`'s own internal buffer imposes, previously unstated anywhere in this module (F13).
  The other twelve findings (F7, F8, F11, F12, F14, F16-F21) needed no code change — each
  guard already existed (several as a side effect of the entry below) but had no test that
  would fail if the guard were deleted or weakened; 19 new regression tests close that gap,
  each verified against the audit's own mutation. `scripts/modtest llmclient`: 32 → 51 pass
  (+1 unconditionally-skipped live test, unchanged).

- **2026-09-06** — **The key stays at `base_url`, the wire's numbers are checked, and
  what the peer sends is bounded in the quantity that costs.** The five HIGH findings
  of the A1 audit (2026-09-06), plus F9/F10/F15.
  - **BEHAVIOURAL, not breaking — redirects are never followed (F1).** A 3xx from
    `base_url` is `error.UnexpectedStatus` with its body in `lastErrorBody`. Before,
    one `Location:` sent `x-api-key` and the whole prompt to the host the peer named,
    and `create` returned `OK`. The API never answers 3xx; a proxy that does was
    getting the key forwarded through it.
  - **`error.MalformedResponse` instead of a panic (F2):** a content-block `index`
    above `u32`, or a `usage` count that is negative, ≥ 2^64 or non-finite, was
    `@intCast`/`@intFromFloat` on the raw value — exit 134 in Debug/ReleaseSafe, a
    wrong `index`/billing number in ReleaseFast.
  - **New knobs, new error `ResponseTooLarge`:** `max_parsed_bytes` [64 MiB] bounds
    the memory a response's or an event's parse may allocate (F5: 7.8 MB under the
    10 MiB wire cap parsed into 310 MiB and returned `OK`); `max_event_bytes` [1 MiB]
    bounds one SSE dispatch group (F3: 10 MB of legal 4 KiB lines in one group →
    2.4 GB live, kept after the error — the buffers are released now, F15);
    `read_timeout_ms` [60 s] bounds the body read on `create` and each `next()`
    (F4: a one-byte-a-second peer held `create` 30 s against a 2 s total timeout).
    `http`'s `BodyTooLarge` also maps to `ResponseTooLarge` now rather than
    `HttpFailed`. `EventIterator` gained an `io` field (copied from the transport).
  - `lastErrorBody` after `stream` keeps the first 512 bytes of a longer error body
    instead of returning null (F10).
  - The three fuzz harnesses use `smith.slice` and carry seeds (F9).

- **2026-08-22** — `EventIterator.next` now surfaces a canceled SSE body read as
  `Error.Canceled`, closing the gap the previous entry (below) flagged and left
  open. `http.Client.Response` gained a public `readFailure()` accessor (an
  `http`-side API addition, approved separately — see its changelog) that asks
  the same question `readAllAlloc`'s internal `Conn.readFailure` already
  answered; `next`'s `error.ReadFailed` arm now calls it through the existing
  `mapHttpError`, the same widener `create`/`stream` use for the connect phase.
  The stale doc comment this module carried since the gap was first found (it
  said the cancel was unrecoverable "because `http.Client` does not expose the
  concrete reader") is now false and has been replaced with what actually
  happens.
  New loopback test (`EventIterator.next: a canceled body read surfaces
  error.Canceled, not error.HttpFailed`), proven by mutation: reverting
  `Response.readFailure()` to unconditionally return `error.ReadFailed` turned
  it red (`expected error.Canceled, found error.HttpFailed`); restoring it is
  green.
  `zig build test-llmclient` — 24/25 (1 unconditionally-skipped live test).
- **2026-08-22** — No code change; verified and pinned. `Client.create`'s body read
  goes through `http.Client.Response.readAllAlloc`, and `mapHttpError` already
  named `error.Canceled` explicitly for it — so once `http` stopped laundering a
  canceled body read into `error.ReadFailed` (its own root fix, `Client.zig:552`),
  a cancel during `create`'s body wait started surfacing as `Error.Canceled`
  instead of `Error.HttpFailed`, for free, with nothing to change here. New
  loopback test proves it rather than assuming it: reverting `http`'s fix alone
  (with this file untouched) turns it red (`expected error.Canceled, found
  error.HttpFailed`); restoring it is green.
  **`EventIterator.next`'s own cancel gap is unchanged and is NOT fixed by any of
  this.** Its doc comment (added when the gap was found) says a cancel there
  cannot be told apart from `error.HttpFailed`, because `it.res.reader()` is a
  bare `*std.Io.Reader` with no accessible concrete reader to recover the cause
  from — `http.Client.Response.conn` is `*Conn`, and `Conn` is a private type
  local to `http`'s `Client.zig`, so nothing outside that file can call
  `readFailure()` on it (confirmed: a private method reached only through a
  public field's private type does not compile from another file). That remains
  true after the root fix, which only reaches `readAllAlloc`'s own internal call
  to `res.conn.readFailure()` — a path this module has no access to. Fixing
  `EventIterator.next` for real needs `http.Client.Response` to expose a new
  public accessor (e.g. a `canceled()` query, or widening `reader()`'s contract)
  — a deliberate API-widening decision, flagged here rather than made silently.
  `zig build test-llmclient` — 23/24 (1 unconditionally-skipped live test).
- **2026-07-18** — Security audit: one finding fixed (part of the collection-wide audit;
  the root changelog records no further detail than this).
- **2026-07-09** — New module: Anthropic Messages API client (buffered + streaming SSE)
  over `http` — no third-party SDK.
