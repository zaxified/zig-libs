# accesslog

Structured HTTP access-log formatter. One `Entry` per request, emitted to a `std.Io.Writer` in
**JSON Lines**, **logfmt**, or the ubiquitous Apache/NGINX **Combined Log Format** — with
log-injection-safe escaping rigorous enough that a crafted User-Agent or path can never forge a
second log line or break a field. `Entry` is a plain struct, so the formatters work standalone
(no live HTTP request required); `entryFromRequest` is a convenience bridge for the common case
of logging an `http` request/response pair.

- **Model after:** Apache `mod_log_config` (Combined Log Format + its `ap_escape_logitem`
  escaping rule) + Heroku/`kr/logfmt` (logfmt) + the common JSON-Lines access-log convention
  (Caddy/nginx json access log).
- **Platform:** any. **Role:** codec. **Concurrency:** threadsafe (`Sink`; the formatters are pure functions, no shared
  state). **Deps:** `http` (for the `entryFromRequest` bridge), `router` (the middleware), `datefmt` (`%{format}t`, backup names), `jsontext` (the JSON string escaper) + std only.

Provenance: original work of the zig-libs authors (MIT). No third-party code.
DATA: `src/json_oracle_vectors.zig` holds entries our tooling drew
(`tools/json_oracle.py`) and the JSON Lines this module wrote for them, read back by
Python json, Go encoding/json and jq, and the logfmt lines this module wrote, read
back by go-logfmt (all run as black boxes) — observed behaviour, exempt per root
`NOTICE` §0.

## Quick start — a hand-built `Entry`

```zig
const accesslog = @import("accesslog");

const entry: accesslog.Entry = .{
    .timestamp_ns = 1734000000000000000, // ns since Unix epoch — YOU supply this, no clock read
    .remote_addr = "192.0.2.1:54321",
    .method = "GET",
    .target = "/status?x=1",
    .status = 200,
    .response_bytes = 512,
    .latency_ns = 1_500_000,
    .user_agent = "curl/8.0",
};

var buf: [512]u8 = undefined;
var w: std.Io.Writer = .fixed(&buf);
try accesslog.writeJsonLines(entry, &w);
// {"ts":1734000000000000000,"remote_addr":"192.0.2.1:54321","method":"GET",
//  "target":"/status?x=1","protocol":"HTTP/1.1","status":200,"request_bytes":null,
//  "response_bytes":512,"latency_ns":1500000,"user_agent":"curl/8.0",
//  "referer":null,"request_id":null,"trace_id":null,"span_id":null}
```

Or pick the format at runtime with the `Format` enum:

```zig
try accesslog.write(entry, .logfmt, &w);
// ts=1734000000000000000 remote_addr=192.0.2.1:54321 method=GET target=/status?x=1
// protocol=HTTP/1.1 status=200 response_bytes=512 latency_ns=1500000 user_agent=curl/8.0

try accesslog.write(entry, .combined, &w);
// 192.0.2.1 - - [1734000000000000000] "GET /status?x=1 HTTP/1.1" 200 512 "-" "curl/8.0"
// (note: `%h` is the host alone — Combined-format consumers reject a port here)
```

(Combined's `[%t]` bracket falls back to the raw nanosecond epoch when `Entry.time_formatted`
is null — see "Time contract" below for the spec-shaped alternative.)

## Wiring it to a live request — `entryFromRequest`

```zig
const http = @import("http");
const accesslog = @import("accesslog");

fn handle(req: *http.Server.Request, res: *http.Server.ResponseWriter) !void {
    const t0 = myClock.nowNs(); // caller times it — this module never reads the clock
    defer {
        var addr_buf: [64]u8 = undefined;
        const entry = accesslog.entryFromRequest(req, res, &addr_buf, .{
            .timestamp_ns = t0,
            .latency_ns = myClock.nowNs() - t0,
        });
        accesslog.writeJsonLines(entry, &log_writer) catch {}; // never fail the request over a log line
    }
    // ... handle the request, set res.status, write the body ...
}
```

`entryFromRequest` pulls `method`/`target`/`protocol`/`status`/`User-Agent`/`Referer`/
`remote_addr`/`request_bytes` (declared `Content-Length`) automatically; `timestamp_ns` and
anything else the live types can't supply (latency, a correlation id, a preformatted Combined
time string) comes from `FromRequestOptions`.

## Extra fields, a template, a router middleware

```zig
// Entry.extra: more keys after the fixed ones (JSON Lines, logfmt). Key grammar
// [A-Za-z0-9_.-]{1,64}; a bad, repeated or fixed-name key is skipped, never written.
entry.extra = &.{ .{ .key = "tenant", .value = "acme" }, .{ .key = "cache", .value = "HIT" } };
// Typed values: JSON Lines writes them unquoted ("bytes_cached":512), logfmt / %{key}x the plain text.
// NaN and the infinities (no JSON form) are the strings "NaN", "+Inf", "-Inf", as zerolog does.
entry.extra = &.{ accesslog.Field.uint("bytes_cached", 512), accesslog.Field.float("ratio", 0.5), accesslog.Field.boolean("hit", true) };

// LogFormat: an Apache mod_log_config template, parsed once (comptime or runtime).
const clf = comptime accesslog.LogFormat.comptimeParse("%h %l %u %t \"%r\" %>s %b");
const mine = try accesslog.LogFormat.parse("%h %{tenant}x %>s %D \"%{User-Agent}i\"");
try mine.write(entry, w); // one line, every value escaped like Combined

// Logger: one line per request from a router chain; the clock is injected:
// nanoseconds since the Unix epoch. `context` is handed back to `now_ns`.
fn myNowNs(context: ?*anyopaque) i64 {
    const io: *const std.Io = @ptrCast(@alignCast(context.?));
    return @intCast(std.Io.Clock.real.now(io.*).toNanoseconds());
}

var clock_io = io; // `context` is a mutable pointer
var logger = accesslog.Logger{ .sink = &sink, .clock = .{ .context = &clock_io, .now_ns = myNowNs } };
try router.use(logger.middleware());
```

Directives: `%h %l %u %t %r %s %>s %b %B %D %T %m %U %q %H %%`, `%{Referer}i`,
`%{User-Agent}i`, `%{Name}i` (any other request header from `Entry.request_headers`, which
`Logger.request_headers` fills), `%{key}x` (an `extra` field), `%{Name}o` (a response header from
`Entry.response_headers`, see below), `%{format}t`. `%b` prints `-` only for an unknown size.
`Logger` takes its ids from optional functions (`request_id`, `trace_id`, `span_id`, `user`,
`extra_fn`), e.g. `requestid.fromCtx(ctx)` (register `requestid` outside the logger); the format is the `Sink`'s. `keep` makes logging
conditional (nginx `access_log if=`, Apache `CustomLog env=`): it sees the finished request and
whether the chain failed, so "only errors" or "one in N" is one function.

### Time formats, response headers, a rotating file

```zig
// %{format}t: strftime (rendered by datefmt), begin:/end:, sec msec usec msec_frac usec_frac.
const f = comptime accesslog.LogFormat.comptimeParse(
    "%h [%{%d/%b/%Y:%H:%M:%S %z}t] \"%r\" %>s %b \"%{Content-Type}o\" %{end:msec}t");
// A size-rotated file: access.log -> access.2026-11-06T14-05-09.log, 7 backups kept.
var rf = try accesslog.RotatingFile.open(dir, io, "access.log", .{ .max_size = 10 << 20, .max_backups = 7 });
var sink = accesslog.Sink.init(rf.interface(), .{ .template = &f });
var logger = accesslog.Logger{ .sink = &sink, .clock = clock, .response_headers = &.{"Content-Type"} };
```

`Entry.timestamp_ns` is the request start; `end:` adds `latency_ns`. The wall clock is UTC
shifted by `Entry.utc_offset_min` (`Logger.utc_offset_min`). Unsupported strftime directives
(`%Z %U %W %g`) are listed in `SPEC.md` ("What is deliberately not done"); the `RotatingFile`
failure policy is in the module docs of `timefmt.zig` / `filewriter.zig` and in `SPEC.md` ("Design notes by feature").

## Time contract — no system clock, ever

`Entry.timestamp_ns` is always caller-supplied (ns since the Unix epoch); this module never
calls into the clock. JSON/logfmt use it directly as a number. Combined's real `[%t]` shape
(`10/Oct/2000:13:55:36 -0700`) needs a timezone-aware calendar conversion this module
deliberately doesn't perform — format that string yourself (e.g. with the `datefmt` module) and
pass it as `Entry.time_formatted`; without it, Combined still emits one well-formed bracketed
field, just numeric instead of calendar-shaped.

## Log-injection safety

The primary design goal: a crafted `method`/`target`/`user_agent`/`referer` (or any string field
on a hand-built `Entry`) can never break out of its delimiter, inject a raw newline to forge a
second record, plant a fake `key=value` pair in logfmt, or put a raw control byte on the wire.
Each format has its own escaping rule (JSON string escaping, logfmt quote-when-needed +
backslash escaping, Apache's `ap_escape_logitem`) — see `SPEC.md` for the exact guarantee per
format and the adversarial vectors the test suite exercises (quotes, CR/LF, braces, a fake
`status=200` logfmt pair, control bytes, and a full forged-line attempt against Combined).

## The log is always readable — and what that costs

**Every JSON Lines record this module emits is valid JSON, whatever bytes the request
carried.** That is the mirror of the injection guarantee and it matters just as much: RFC 8259
requires a JSON text to be UTF-8, so a client sending a non-UTF-8 `User-Agent` or request
target used to be able to make its **own** record unparseable — and therefore droppable by the
log pipeline. Log evasion.

To get that, `writeJsonLines` replaces each ill-formed UTF-8 subsequence with **U+FFFD**
(`\u{fffd}`), one per subsequence — Unicode 16.0 §3.9's "U+FFFD Substitution of Maximal
Subparts" recommendation, the same rule the WHATWG Encoding Standard and Rust's
`String::from_utf8_lossy` follow, so a reader who re-decodes the field sees what this module
emitted. Lone surrogates, overlong encodings,
truncated sequences and bare continuation bytes are all covered.

⚠ **The round trip is byte-exact for valid UTF-8 only.** A field carrying arbitrary bytes comes
back with U+FFFD where those bytes were, and the originals are not recoverable from the JSON
output — that is the deliberate trade for a log that never loses a record. logfmt and Combined
are byte-oriented text formats with no encoding requirement of their own, are **not**
sanitized, and keep their byte-exact round trip. `SPEC.md` has the preserved/replaced table,
the exact substitution vectors, and what the choice means one hop downstream.

```zig
entry.user_agent = "curl\xffbad"; // a client's arbitrary bytes
try accesslog.writeJsonLines(entry, &w);
// ..."user_agent":"curl\u{fffd}bad"...   ← parses; the bad byte is marked, not passed on
try accesslog.writeCombined(entry, &w);
// ..."curl\xffbad"                       ← byte-exact; Combined has no encoding requirement
```

## Missing fields

Only `timestamp_ns`/`method`/`target`/`status` are required (`protocol` defaults to
`"HTTP/1.1"`); everything else is optional and renders per format's own convention: JSON emits
an explicit `null`, logfmt omits the key, Combined uses its `-` placeholder (`"-"` for the
quoted Referer/User-Agent fields, matching `mod_log_config`).

## Many threads, one log file — `Sink`

The `write*` functions format into whatever writer you hand them. A server logging from many
request threads or `std.Io` tasks into one file wants `Sink`: whole lines, never interleaved,
and no request stalls behind another's file write (a group commit — one caller writes the batch
with the lock released while the others only append).

```zig
var file_writer = log_file.writer(io, &buf);
var sink = accesslog.Sink.init(&file_writer.interface, .{ .format = .combined, .io = io });
// per request:
var addr_buf: [64]u8 = undefined;
sink.log(accesslog.entryFromRequest(req, res, &addr_buf, .{ .timestamp_ns = now_ns }));
```

Pass `.io` when the writer blocks in an `Io` that runs several tasks per thread (a waiting call
then parks instead of spinning). No `deinit`: when no `log` call is running, everything has been
written and flushed. Write errors are swallowed — the log never fails a request. That includes
a cancel of the calling task that stopped the writer: `Writer` reports it as `WriteFailed`, so
over a writer that blocks in an `Io` the request can be lost. `RotatingFile` blocks cancelation
while it writes a line.

## Never block on the log — `AsyncSink`

`Sink` makes a caller wait when its batch is full, so a stalled destination stalls requests.
`AsyncSink` is the other trade: a bounded queue (`max_bytes`, `max_lines`, allocated once) and
one writer task; `log`/`logEntry` never wait for the destination and, when the queue is full,
drop the line and count it.

```zig
var q: accesslog.AsyncSink = undefined;
try q.init(gpa, io, &file_writer.interface, .{ .max_bytes = 1 << 20, .max_lines = 4096 });
defer q.deinit(); // drains, then stops the writer
const queued = q.logEntry(entry); // or q.log("one line"); false = dropped and counted
_ = queued; // a caller with per-class drop counts counts the `false` returns
const lost = q.dropped(); // lines dropped so far
```

`flush()` waits for what was queued so far. `init` fails with `error.ConcurrencyUnavailable` when
`io` cannot run a concurrent task. For non-HTTP logfmt lines, `writeLogfmtValue(w, value,
.{ .max_len = 256 })` applies this module's quoting and escaping to one value; `.quote = .always`,
`.escape = .hex_x` (printable ASCII only, `\xNN`) and `.cut_marker = "..."` give the strict form.

### With `metrics`

`metrics.RequestMetrics` calls an `on_request` hook per request; its `AccessEntry` carries the
live `req`/`res`. Take `status` and `duration_ns` from the hook (a handler that failed before
sending is logged as the 500 the server sends):

```zig
fn logRequest(ctx: ?*anyopaque, e: metrics.AccessEntry) void {
    const sink: *accesslog.Sink = @ptrCast(@alignCast(ctx.?));
    var addr_buf: [64]u8 = undefined;
    var entry = accesslog.entryFromRequest(e.req, e.res, &addr_buf, .{
        .timestamp_ns = wallClockNs(),
        .latency_ns = e.duration_ns,
    });
    entry.status = e.status;
    sink.log(entry);
}
```

`Sink` replaced `metrics.AccessLog`, so there is one access-log implementation, with every field
and all three formats.

## Not provided

No PII redaction or maximum field length, no recovery of the original bytes of an ill-formed
field from JSON Lines, no time-based or compressed rotation, no `drop_oldest` queue mode, and
the strftime directives `%Z %U %W %g`: `SPEC.md` "What is deliberately not done" gives each
reason, "Backlog / deferred" what is open.

See `SPEC.md` for the full field table, the exact escaping guarantee per format, and the
`entryFromRequest`/`ResponseWriter.body` byte-count contract.
