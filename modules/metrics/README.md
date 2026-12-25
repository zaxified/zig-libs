# metrics

Thread-safe metrics registry (Counter / Gauge / Histogram), Prometheus text
exposition (`GET /metrics`), and a `router` middleware recording the golden
request signals — rate, errors, duration, in-flight. T5.8 of the Web/API
cluster.

Provenance: clean-room — original work of the zig-libs authors (MIT), no
third-party code; the module nevertheless carries required attribution in
[`NOTICE`](NOTICE) beside this file for a reproduced Prometheus documentation
excerpt. Design
references: Prometheus client_golang (Apache-2.0 — registry and instrument
semantics: get-or-register per (name, label values), lazy series creation,
`le`-inclusive buckets, NaN handling) and the Prometheus text exposition
format 0.0.4 / OpenMetrics spec (format only). Behavior and format modeled,
no source copied. DATA: `src/go_oracle_vectors.zig` holds operation scripts our
tooling generated (`tools/go_oracle`, `tools/interop.zig`) and this module's own
exposition after each, judged by client_golang, prometheus/common expfmt and
Prometheus model/textparse (Apache-2.0, run as black boxes) — observed behaviour,
exempt per root `NOTICE` §0; no Prometheus source or test corpus is reproduced.

- **Model after:** Prometheus client_golang + text exposition format 0.0.4.
- **Platform:** posix — the default latency clock is the posix
  `clock_gettime` errno form (CLOCK_MONOTONIC); everything else is
  platform-free, and the clock is injectable.
- **Role:** util. **Concurrency:** threadsafe — counters/gauges are single
  atomics (`.monotonic`); registration lookups (an O(1) name→family index,
  not a linear scan) and `Histogram.observe` take a documented spinlock
  (`std.atomic.Mutex` + `spinLoopHint`, the std SmpAllocator pattern — Zig
  0.17 std has no io-less blocking mutex) with string-compare-sized critical
  sections. `writeText` holds the registry lock only long enough to
  snapshot the family/children pointers (O(number of families)), then
  formats from that snapshot with the lock released, so a large registry's
  formatting cost is not paid while blocking concurrent registrations or
  other scrapers — this is not amortized by a cache, so the O(series)
  formatting work itself is still paid on every scrape. The middleware's
  **default** (`.status = .class`) steady-state hot path is lock-free
  (atomic per-method/class caches); `.status = .code` always takes the
  O(1) locked registry lookup — see below.
- **Deps:** `router` (Middleware/Ctx/Next), `http` (`Server.ResponseWriter`,
  `Method`, content negotiation), `procnet` (`ProcessCollector`), `clock` (`Clock`).

## Usage

```zig
const metrics = @import("metrics");
const router = @import("router");

var reg = metrics.Registry.init(gpa);
defer reg.deinit();

// Custom metrics anywhere in the app — get-or-register, stable pointers:
const jobs = try reg.counter("jobs_total", "Jobs processed.", &.{
    .{ .name = "kind", .value = "import" },
});
jobs.inc();

// The request middleware + the /metrics endpoint:
var rm = try metrics.RequestMetrics.init(&reg, .{});
var ep = metrics.Endpoint{ .registry = &reg }; // .path defaults to "/metrics"

var r = router.Router.init(gpa);
defer r.deinit();
try r.use(rm.middleware()); // default order: scrapes ARE counted
try r.use(ep.middleware()); // swap the two lines to opt out and keep scrapes uncounted instead
try r.get("/api/thing", handler);
```

Helpers modelled on client_golang:

```zig
const buckets = metrics.exponentialBuckets(0.001, 2, 12); // also linearBuckets, exponentialBucketsRange
const h = try reg.histogram("job_seconds", "Job time.", &.{}, &buckets);
const t = metrics.Timer.start(.monotonic);
defer _ = t.observeDuration(h);            // seconds into the histogram, returns ns
last_ok.setToCurrentTime(io);               // Gauge: Unix seconds from io's wall clock
var ep = metrics.Endpoint{ .registry = &reg, .max_in_flight = 4 }; // 5th concurrent scrape: 503
var rm2 = try metrics.RequestMetrics.init(&reg, .{
    .request_size_buckets = &metrics.exponentialBuckets(256, 4, 6),  // http_request_size_bytes
    .response_size_buckets = &metrics.exponentialBuckets(256, 4, 6), // http_response_size_bytes
});
```

`Registry`, `RequestMetrics` and `Endpoint` must outlive the Router, at
stable addresses (middleware `state` points at them). Everything passed to
`counter`/`gauge`/`histogram` (names, help, labels, buckets) is copied into
the registry arena — stack temporaries are fine.

## The cardinality footgun (read this)

Every distinct label-value combination is a separate time series that lives
for the life of the registry and is scraped forever. Label values must come
from a **small, fixed set** (method, status class, route pattern) — never
from request data (raw path, user id, query values, IPs). A high-cardinality
label turns the registry into an unbounded memory leak and blows up
Prometheus's index. This is why the middleware:

- labels status as a **class** (`code="2xx"`…) by default —
  `.status = .code` opts into exact codes (still bounded series count,
  ~×10; the per-request lookup cost is O(1) regardless of how many
  *other*, unrelated families the registry holds);
- does **not** label by path. `.route_label = true` opts into a `route` label
  carrying the matched route's pattern (`/users/:id`, so bounded by the route
  table; `unmatched` for the 404/405 fallbacks); labeling by raw path would be
  the footgun above.

Instruments cap at `max_labels` (8) label pairs. The registry also refuses a
new series past two limits, so a mistake is an error rather than a leak: a
label value longer than `max_label_value_len` (4096 B) is
`error.LabelValueTooLong`, and a family that already holds
`max_series_per_family` (10 000) series is `error.TooManySeries`. Both are
`Registry` fields; series that exist keep working, `delete` frees a slot.

## What the middleware records

Registered around `next`, so 404/405 fallbacks and inner short-circuits
(429/503) are measured too. A handler error is recorded as the status the
server sends (the already-sent status when the head is on the wire, else
500), and the in-flight decrement runs via `defer` even then. Series appear
lazily on first use (client_golang `WithLabelValues` behavior). Failure to
create a series (OOM) skips recording but never fails the request.

| Metric (default name) | Type | Labels |
|---|---|---|
| `http_requests_total` | counter | `method` (lowercase), `code` (`2xx`… or exact) |
| `http_request_duration_seconds` | histogram | `method`; buckets = client_golang `DefBuckets` |
| `http_requests_in_flight` | gauge | — |

Names, help, buckets, status granularity and the clock are configurable via
`RequestMetrics.Options`; bad names/buckets fail at `init`, not mid-request.

**Per-request hook:** `on_request` (+ `on_request_ctx`) gets an
`AccessEntry{ method, path, status, duration_ns, bytes, req, res }` per request —
a hook, not a logger: keep it fast and thread-safe. Everything in it is
borrowed for the callback only. `status` is what the server sends (500 for a
handler that failed before sending); `bytes` is the response body size when
knowable (exact for buffered bodies, declared Content-Length for identity
streams, 0 for HEAD/204/304, the octets sent so far for a chunked or compressed stream).

**Access log:** use the `accesslog` module — `req`/`res` give it every field
(client address, User-Agent, Referer, …) and its `Sink` writes whole lines from
many threads into one file.

```zig
fn logRequest(ctx: ?*anyopaque, e: metrics.AccessEntry) void {
    const sink: *accesslog.Sink = @ptrCast(@alignCast(ctx.?));
    var addr_buf: [64]u8 = undefined;
    var entry = accesslog.entryFromRequest(e.req, e.res, &addr_buf, .{
        .timestamp_ns = wallClockNs(), // accesslog reads no clock
        .latency_ns = e.duration_ns,
    });
    entry.status = e.status;
    sink.log(entry);
}

var sink = accesslog.Sink.init(&log_file_writer.interface, .{ .io = io });
var rm = try metrics.RequestMetrics.init(&reg, .{ .on_request = logRequest, .on_request_ctx = &sink });
```

## Exposition format

`Registry.writeText(writer)` emits exact Prometheus text format 0.0.4:
`# HELP` (backslash/newline escaped) and `# TYPE` once per family, then
every series: counters/gauges as one sample, histograms as **cumulative**
`_bucket{le="…"}` lines ending in `le="+Inf"`, then `_sum` and `_count`.
Label values escape `\`, `"` and newline. Specials render as `+Inf` /
`-Inf` / `NaN`. `Endpoint` serves it with
`Content-Type: text/plain; version=0.0.4; charset=utf-8` on `GET`/`HEAD`
(anything else on the path → 405 + `Allow`), other paths pass through.

With `Endpoint.open_metrics = true` a scraper that asks for OpenMetrics in
`Accept` gets it (`Format.negotiate`; `Registry.writeOpenMetrics` writes it
directly, exemplars included). Besides `Counter`/`Gauge`/`Histogram` the
registry has `Summary` (`Registry.summary`, `summaryVec`), callback series
(`counterFunc`/`gaugeFunc`), scrape-time collectors (`registerCollector`,
`ProcessCollector`) and per-series removal (`Vec.delete`/`reset`,
`Registry.unregister`); see `SPEC.md` *Design notes by feature*.

`ProcessCollector` writes client_golang's `process_*` set. With
`.cgroup_cpu = true` (set before `register`) it also reports how often and how
long the process's cgroup (v2) was CPU-throttled:
`process_cgroup_cpu_throttled_periods_total` and
`process_cgroup_cpu_throttled_seconds_total`, the kernel's own counts from
`cpu.stat`. Without the cpu controller they have no sample.

Deviations from client_golang (noted in doc comments):

- **Counters are integer-valued** (`u64` `inc`/`add`) — monotonic and never
  negative by construction; float `Add` is out of scope for event counts.
- **Emission order** is registration order for families and series;
  client_golang sorts by name/labels. Both are deterministic and Prometheus
  does not require sorted input.
- **Floats** render as decimal shortest-round-trip (`{d}`), not Go `%g`
  (which switches to exponent notation at extreme magnitudes) — both parse
  identically on the Prometheus side.
- **Bucket validation errors** (`error.InvalidBuckets`) instead of
  client_golang's silent trailing-`+Inf` strip / panic on unsorted.
- The SPEC's `metrics.handler(registry) → router.Handler` is not
  implementable — `router.Handler` is a stateless fn pointer and cannot
  close over a Registry. `Endpoint` (an intercepting middleware, the `cors`
  pattern) is the ready-made replacement; `Registry.respond(res)` covers
  hand-written handlers that reach the Registry via their own `ctx.state`.

## Not provided

Native histograms and the protobuf exposition, label currying, `Gatherers`,
the Go-runtime collector, a push gateway / remote-write, float counters (use
`counterFunc`), UTF-8 metric names, authentication of `/metrics` (put
`aaa-gate` in front) and an exact request size. `_created` samples are opt-in
(`Registry.created_clock`). Reasons and the open items: `SPEC.md` *What is
deliberately not done* and *Backlog / deferred*.

## Verification

`zig build test-metrics` — offline unit tests (counter monotonicity +
get-or-register identity; gauge set/inc/dec/add/sub; histogram cumulative
buckets with inclusive `le`, `_sum`/`_count`, empty bucket list, NaN;
name/label/bucket validation + type/help/label/bucket mismatch errors;
input-copy proof; **golden exact-bytes exposition** incl. escaping and
`le="+Inf"`; 8-thread stress on shared instruments with exact totals and a
concurrent get-or-register convergence stress), middleware tests over the
socket-free `http.Server.serveStream` (per-method/class counts incl. 404/
405/handler-error 500, injected-clock deterministic latency buckets,
in-flight observed mid-request, `.code` granularity, custom names/buckets,
per-request hook fields (incl. `req`/`res`), scrape-not-counted proof, endpoint goldens + HEAD +
405 + pass-through + custom path), plus an in-process integration run
(`router` + `http.Server` + `http.Client` over loopback: mixed 2xx/3xx/4xx/
5xx traffic → scrape asserts exact counter values, histogram presence with
correct `_count`s, in-flight back at 0, one TYPE line per family) that only
skips when loopback binding is unavailable.

`METRICS_FUZZ=<runs> scripts/modtest metrics` runs the deterministic fuzz
driver (`src/fuzz_test.zig`): six harnesses over the `Accept` header, the
scrape endpoint and request middleware on the wire, registration and
`Vec.with` label values and exemplars, collector samples, numeric extremes and
the process collector. Each scrape it produces is parsed back by an
independent checker; see the SPEC's *Fuzzing*.
