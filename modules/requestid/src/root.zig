// SPDX-License-Identifier: MIT

//! requestid — request / correlation ID as a `router` middleware.
//!
//! Every request gets a stable ID for log correlation and cross-service
//! tracing. The middleware, per request:
//!
//! 1. If the incoming request carries the correlation header (`X-Request-Id`
//!    by default) and `trust_incoming` is set, **adopts** that value (the
//!    edge/ingress already assigned it — keep the chain intact). A malformed
//!    or over-long incoming value is not trusted; a fresh one is generated.
//! 2. Otherwise **generates** one.
//! 3. Echoes the ID back on the response under the same header, and makes it
//!    available to handlers via `requestid.fromCtx(ctx)` (and, as a
//!    thread-local, via `requestid.current()`).
//!
//! It deliberately does NOT use `Ctx.data` (that single slot belongs to an
//! auth middleware like `aaa-gate`/`jwt`) — the ID goes into a typed slot of
//! `router.Ctx` (`setTyped`), so request-ID composes with authentication on
//! the same routes. Register it **first** (outermost) so every response, including
//! 401/404 short-circuits, carries the ID.
//!
//! ## Generated IDs
//!
//! The default generator produces a 32-hex-char token: a per-process prefix
//! and a process-wide atomic sequence number — unique within the process
//! across all threads, no allocation and no OS entropy call. It is a
//! **correlation** ID (unique for tracing), NOT an unpredictable security
//! token: do not use it where unguessability matters. For another scheme
//! (UUID, ULID, CSPRNG) plug in `Options.generator`, or adopt an
//! edge-assigned header (`trust_incoming`).
//!
//! ## Memory / concurrency
//!
//! The ID lives in the middleware's stack frame and is reachable through
//! `fromCtx(ctx)` for as long as the chain below the middleware runs, on any
//! `Io`. A copy also goes into thread-local storage for `current()`, which
//! is meaningful only while the thread runs one request at a time (one
//! thread per connection task): on an `Io` that interleaves requests on a
//! thread, the next request's middleware overwrites it. Prefer `fromCtx`.

const std = @import("std");
const clock_lib = @import("clock");
const builtin = @import("builtin");
const router = @import("router");
const http = @import("http");

pub const meta = .{
    // The module catalog's one-line entry. This IS the source of truth:
    // README.md's table is rendered from it by `zig build gen-catalog`.
    .doc = "Request/correlation-ID middleware — adopts incoming `X-Request-Id` or generates one, echoes on response, exposed via `current()`",
    // The catalog's Platform cell. Prose, because it carries nuance the
    // `platform` enum below cannot -- "any (packer: linux)", "amd64 asm +
    // portable fallback". Rendered by `gen-catalog` alongside `doc`.
    .platform_note = "any",
    .targets = .{.linux64},
    .platform = .any,
    .role = .util,
    // Per-request state lives in thread-local storage owned by the connection
    // task; the immutable config is only read.
    .concurrency = .threadsafe,
    .model_after = "X-Request-Id / correlation-id middleware (nginx request_id, Envoy x-request-id)",
    .deps = .{ "router", "http", "clock" },
};

/// Default correlation header (case-insensitive on read; emitted verbatim).
pub const default_header = "X-Request-Id";

/// Length of a generated ID (hex characters).
pub const generated_len = 32;

/// Longest incoming value that will be adopted; a longer one is regenerated.
pub const max_adopt_len = 200;

pub const Options = struct {
    /// The correlation header read and written. Default `X-Request-Id`.
    /// Must be an RFC 9110 token and not a framing header (`Content-Length`,
    /// `Transfer-Encoding`) — `middleware()` panics otherwise, because every
    /// echo would fail and every request with it.
    header_name: []const u8 = default_header,
    /// Adopt a valid incoming header value instead of always generating.
    trust_incoming: bool = true,
    /// Echo the ID back on the response. Off ⇒ the ID is only exposed via
    /// `current()` (e.g. for logging) and not sent to the client. Best
    /// effort: when the response's header table or header-byte budget is
    /// already full, the echo is skipped rather than failing the request.
    echo: bool = true,
    /// Produces an ID when none is adopted. Null ⇒ the built-in 32-hex
    /// generator (`generateInto`). See `Generator` for the contract.
    generator: ?Generator = null,
};

/// A caller-supplied ID scheme (UUIDv4/v7, ULID, a team's own format) —
/// echo's `Generator` and tower-http's `MakeRequestId` offer the same.
///
/// `run` writes into `buf` (thread-local, reused by the next request on the
/// thread) and returns the ID as a sub-slice of it. The result must pass
/// `isAdoptable` — the same shape an incoming ID needs, so `current()` stays
/// safe for an unescaped log sink and the echo never fails on the value
/// (`http` refuses a header value with CR/LF, which would fail the request;
/// a response header table an outer middleware already filled still fails it,
/// like any other header). A result that
/// does not (empty, bad byte, not inside `buf`) is discarded and the
/// built-in generator is used instead.
pub const Generator = struct {
    /// Passed back to `run` verbatim (an `Io`, a PRNG, a prefix…).
    context: ?*anyopaque = null,
    run: *const fn (context: ?*anyopaque, buf: *[max_adopt_len]u8) []const u8,
};

/// Why `validate` refused an `Options`.
pub const ValidateError = error{
    /// `header_name` is not an RFC 9110 token, or is a framing header
    /// (`Content-Length`, `Transfer-Encoding`): every echo would fail.
    InvalidHeaderName,
};

/// The non-panicking twin of `middleware()`'s check: `error.InvalidHeaderName`
/// exactly when `middleware()` would panic on `options`. Call it at startup
/// when the options come from configuration. (The panic stays: it is the
/// documented behaviour for a programmer error in a literal.)
pub fn validate(options: Options) ValidateError!void {
    if (!isUsableHeaderName(options.header_name)) return error.InvalidHeaderName;
}

/// Config + the middleware over it. Immutable; share one across threads.
pub const RequestId = struct {
    options: Options = .{},

    /// `ri` must outlive the router. Panics (in every build mode) on a
    /// `header_name` the echo could never set — see `Options.header_name`;
    /// `validate(ri.options)` reports the same condition as an error.
    pub fn middleware(ri: *const RequestId) router.Middleware {
        if (!isUsableHeaderName(ri.options.header_name)) @panic("requestid: Options.header_name is not a usable header name");
        return .{ .state = @constCast(ri), .run = middlewareRun };
    }
};

// Thread-local copy behind `current()` (see the module doc). Sized for a
// custom generator's output; the built-in one fills the first 32.
threadlocal var id_buf: [max_adopt_len]u8 = undefined;
threadlocal var current_id: []const u8 = &.{};

/// The request's own copy of the ID: it lives in the middleware's stack frame
/// and `router.Ctx` points to it through a typed slot, so it is exactly as
/// long-lived as the chain run by `next`.
const Held = struct {
    buf: [max_adopt_len]u8 = undefined,
    len: usize = 0,
};

/// The ID the `RequestId` middleware last assigned on this thread, or null if
/// it has not run on this thread yet. It stays set after the request (an
/// access log registered *outside* the middleware reads it once the chain
/// returns) until the next request the middleware runs for, so a request
/// that bypasses the middleware sees the previous one's ID: register it
/// first. The bytes are always this thread's own copy (an adopted ID is
/// copied, not a slice of the request head, which the next request on the
/// connection overwrites).
///
/// **Wrong when one thread runs several requests at once** (an `Io` that
/// switches tasks on a thread, e.g. a handler that waits on `Io` while
/// another request's middleware runs on the same thread): the second
/// request overwrites the value the first one reads afterwards. Use
/// `fromCtx` in any handler or middleware that holds a `router.Ctx`.
pub fn current() ?[]const u8 {
    return if (current_id.len == 0) null else current_id;
}

/// The ID of the request `ctx` belongs to, or null when the `RequestId`
/// middleware did not run for it (or is not an outer link of this chain).
/// Correct on any `Io`, whatever the threads do: the state travels with the
/// request. The slice is valid until the middleware's `next.run` returns,
/// i.e. for the handler and every inner middleware; copy it to keep it. An
/// outer middleware that reads it after its own `next.run` returns gets null.
pub fn fromCtx(ctx: *const router.Ctx) ?[]const u8 {
    const h = ctx.getTyped(Held) orelse return null;
    return h.buf[0..h.len];
}

fn middlewareRun(state: ?*anyopaque, ctx: *router.Ctx, next: router.Next) anyerror!void {
    const ri: *const RequestId = @ptrCast(@alignCast(state.?));
    var held: Held = .{};

    const id: []const u8 = blk: {
        if (ri.options.trust_incoming) {
            if (ctx.req.header(ri.options.header_name)) |incoming| {
                if (isAdoptable(incoming)) { // ≤ max_adopt_len = held.buf.len
                    @memcpy(held.buf[0..incoming.len], incoming);
                    break :blk held.buf[0..incoming.len];
                }
            }
        }
        if (ri.options.generator) |g| {
            if (customId(g, &held.buf)) |custom| break :blk custom;
        }
        break :blk generateInto(held.buf[0..generated_len]);
    };
    held.len = id.len;
    // The thread-local copy for `current()`. No suspension point between the
    // copy above and this one, so the pair is consistent.
    @memcpy(id_buf[0..id.len], id);
    current_id = id_buf[0..id.len];

    // `TypedSlotsFull` (four other typed values already set) propagates: a
    // chain that silently lost its `fromCtx` would be worse than a 500.
    const prev = try ctx.setTyped(Held, &held);
    defer _ = ctx.setTyped(Held, prev) catch {}; // restoring never fails

    // Best effort, like tracecontext's echo: the id may be peer-chosen (up
    // to `max_adopt_len` bytes), so a response whose header table or byte
    // budget an outer middleware already filled goes out without the echo
    // instead of failing as a 500; `current()` still has the id (review GJ
    // RID-1). Other errors cannot happen (name checked by `middleware()`,
    // id adoptable/generated) and still propagate.
    if (ri.options.echo) ctx.res.setHeader(ri.options.header_name, id) catch |err| switch (err) {
        error.TooManyHeaders, error.HeaderBytesExhausted => {},
        else => return err,
    };
    return next.run(ctx);
}

/// An RFC 9110 `token` that `http` will set as an ordinary header: the
/// framing headers it treats specially (Content-Length is parsed as a number,
/// Transfer-Encoding is dropped) would make every echo fail or vanish.
fn isUsableHeaderName(name: []const u8) bool {
    if (name.len == 0) return false;
    if (!http.h1.isToken(name)) return false;
    return !std.ascii.eqlIgnoreCase(name, "content-length") and
        !std.ascii.eqlIgnoreCase(name, "transfer-encoding");
}

/// The generator's ID when it honours the `Generator` contract, else null.
fn customId(g: Generator, buf: *[max_adopt_len]u8) ?[]const u8 {
    const id = g.run(g.context, buf);
    const start = @intFromPtr(id.ptr);
    const inside = start >= @intFromPtr(buf) and
        start + id.len <= @intFromPtr(buf) + buf.len;
    return if (inside and isAdoptable(id)) id else null;
}

/// An incoming ID is adopted only when it is non-empty, within
/// `max_adopt_len`, and every byte is a token-safe character.
///
/// `pub`, with `generateInto`, for servers that pass request state
/// explicitly instead of running the middleware — an engine whose
/// connections are fibers that migrate between threads cannot use
/// `current()`'s thread-local, but the adopt-or-generate policy is the
/// same. Continued:
/// `[A-Za-z0-9._-]`, the same charset nginx's own `$request_id` (hex) and
/// most upstream correlation-id conventions produce. This is narrower than
/// "printable ASCII, no space": the wider set still let a crafted
/// `X-Request-Id` carry `"`, `\`, `,`, `{`, `}` and other structured-log
/// metacharacters straight through to `current()` — no header/log-*line*
/// injection (CR/LF/NUL were always rejected), but a caller that reflects
/// `current()` into an unescaped JSON/logfmt sink could still get a malformed
/// record from an adopted ID (wave-2 audit `requestid` F1). Otherwise a fresh
/// ID is generated.
pub fn isAdoptable(v: []const u8) bool {
    if (v.len == 0 or v.len > max_adopt_len) return false;
    for (v) |c| {
        switch (c) {
            'A'...'Z', 'a'...'z', '0'...'9', '.', '_', '-' => {},
            else => return false,
        }
    }
    return true;
}

/// Write a 32-hex-char ID into `buf` and return it. Composition: 16 hex of a
/// per-process prefix · 16 hex of a process-wide sequence number. Unique
/// within the process for 2^64 calls, from any number of threads; across
/// processes (restarts, replicas) the prefix makes a clash improbable, not
/// impossible. A `fork()` child inherits the prefix AND the counter if the
/// parent generated an ID before forking, so parent and child then repeat
/// each other's IDs — a pre-fork server must not generate before it forks. No allocation and no OS-entropy call (see module doc).
///
/// `pub` for explicit-state servers (see `isAdoptable`); safe from a fiber,
/// unlike `current()`: it touches only process-wide atomics and the
/// caller-owned `buf`, nothing request-scoped.
pub fn generateInto(buf: *[generated_len]u8) []const u8 {
    // A process-wide counter, as chi's RequestID keeps. The earlier
    // design (monotonic ns + a thread-address nonce + a per-thread counter)
    // could repeat across connection threads: TLS blocks sit at a fixed
    // stride (128 distinct nonces over 300 threads), two threads read the
    // same nanosecond in ~2.6% of concurrent samples, and every thread's
    // counter started at 1.
    const seq = next_seq.fetchAdd(1, .monotonic);
    const printed = std.mem.print(buf, "{x:0>16}{x:0>16}", .{ processPrefix(), seq }) catch unreachable; // exactly 32 chars fit
    return printed;
}

var next_seq: std.atomic.Value(u64) = .init(0);
var prefix_cache: std.atomic.Value(u64) = .init(0);

/// The per-process half of a generated ID, computed on first use. It mixes
/// the wall clock, the monotonic clock, the process ID (Linux) and the
/// address of a static (ASLR), so two processes started in the same
/// nanosecond still differ. Racing first callers compute the same kind of
/// value and the first store wins; 0 is the "not yet" sentinel, so a mix
/// that lands on 0 is bumped to 1.
fn processPrefix() u64 {
    const cached = prefix_cache.load(.monotonic);
    if (cached != 0) return cached;
    var h = std.hash.Wyhash.init(0x7265_7169_6470_7265);
    std.hash.autoHash(&h, wallNs());
    std.hash.autoHash(&h, monoNs());
    std.hash.autoHash(&h, @intFromPtr(&prefix_cache));
    if (builtin.os.tag == .linux) std.hash.autoHash(&h, std.os.linux.getpid());
    const fresh = @max(h.final(), 1);
    return prefix_cache.cmpxchgStrong(0, fresh, .monotonic, .monotonic) orelse fresh;
}

fn wallNs() u64 {
    // Seed material only (hashed): the saturating Unix ns, reinterpreted as unsigned.
    return @bitCast(clock_lib.realtimeNs());
}

fn monoNs() u64 {
    return clock_lib.monotonicNs();
}

// ── tests (offline — through http.Server.serveStream) ───────────────────────

const testing = std.testing;
const Reader = std.Io.Reader;
const Writer = std.Io.Writer;

test "current() is null on a thread no middleware has run on" {
    // `current` doc: "or null if no `RequestId` middleware has run on this
    // thread yet". A fresh thread has fresh thread-locals. Mutation: returning the empty slice instead of null survived.
    const T = struct {
        fn run(out: *bool) void {
            out.* = current() == null;
        }
    };
    var was_null = false;
    const th = try std.Thread.spawn(.{}, T.run, .{&was_null});
    th.join();
    try testing.expect(was_null);
}

test "generateInto: same prefix, the last 16 hex digits are a sequence that steps by one" {
    // `generateInto` doc: "16 hex of a per-process prefix · 16 hex of a
    // process-wide sequence number". Mutation: a frozen counter
    // survived the first test set. Test blocks run one at a time, so no
    // other caller takes a number between the two calls.
    var a: [generated_len]u8 = undefined;
    var b: [generated_len]u8 = undefined;
    const ia = generateInto(&a);
    const ib = generateInto(&b);
    try testing.expectEqualStrings(ia[0..16], ib[0..16]);
    try testing.expect(!std.mem.eql(u8, ia[0..16], "0000000000000000")); // 0 = "not yet"
    const ca = try std.fmt.parseInt(u64, ia[16..32], 16);
    const cb = try std.fmt.parseInt(u64, ib[16..32], 16);
    try testing.expectEqual(ca +% 1, cb);
}

test "generateInto: no duplicate across many threads (the 2026-09-30 survey gap)" {
    // The old id (ns · thread-address nonce · per-thread counter starting at
    // 1) repeated across connection threads. Every thread takes ids at once
    // after a shared start flag, the case that collided. Negative control: a threadlocal sequence instead of the process-wide one
    // made this fail (same prefix, same sequence 0 on every thread).
    const n_threads = 32;
    const per_thread = 200;
    const T = struct {
        fn run(go: *std.atomic.Value(bool), out: *[per_thread][generated_len]u8) void {
            while (!go.load(.acquire)) std.atomic.spinLoopHint();
            for (out) |*slot| _ = generateInto(slot);
        }
    };
    const ids = try testing.allocator.alloc([per_thread][generated_len]u8, n_threads);
    defer testing.allocator.free(ids);
    var go: std.atomic.Value(bool) = .init(false);
    var threads: [n_threads]std.Thread = undefined;
    // Every thread races the FIRST prefix computation too (mutation: a cmpxchg loser returning its own value survived, the
    // prefix having been cached by an earlier test).
    prefix_cache.store(0, .monotonic);
    for (&threads, ids) |*th, *out| th.* = try std.Thread.spawn(.{}, T.run, .{ &go, out });
    go.store(true, .release);
    for (threads) |th| th.join();
    for (ids) |*per| for (per) |*id| try testing.expectEqualStrings(ids[0][0][0..16], id[0..16]);

    var seen: std.StringHashMapUnmanaged(void) = .empty;
    defer seen.deinit(testing.allocator);
    for (ids) |*per| for (per) |*id| {
        const gop = try seen.getOrPut(testing.allocator, id);
        if (gop.found_existing) {
            std.debug.print("duplicate generated id {s}\n", .{id});
            return error.TestUnexpectedResult;
        }
    };
    try testing.expectEqual(@as(usize, n_threads * per_thread), seen.count());
}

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
        .server_name = null,
    }, &in, &out, .{
        .head = &head_buf,
        .request_body = &request_body_buf,
        .response_body = &response_body_buf,
        .chunk = &chunk_buf,
    });
    return out.buffered();
}

fn bodyOf(got: []const u8) []const u8 {
    const i = std.mem.find(u8, got, "\r\n\r\n") orelse return "";
    return got[i + 4 ..];
}

/// Header value of `name` (case-insensitive) from a raw response, or null.
fn headerValue(got: []const u8, name: []const u8) ?[]const u8 {
    var it = std.mem.splitSequence(u8, got, "\r\n");
    while (it.next()) |line| {
        const colon = std.mem.findScalar(u8, line, ':') orelse continue;
        if (std.ascii.eqlIgnoreCase(std.mem.trim(u8, line[0..colon], " "), name))
            return std.mem.trim(u8, line[colon + 1 ..], " ");
    }
    return null;
}

/// Handler that echoes `current()` into the body so tests can assert it
/// matches the response header (proving handler-visible correlation).
fn hEchoCurrent(ctx: *router.Ctx) anyerror!void {
    try ctx.res.writeAll(current() orelse "<none>");
}

test "generates an ID, echoes it, and current() matches" {
    var ri = RequestId{};
    var r = router.Router.init(testing.allocator);
    defer r.deinit();
    try r.use(ri.middleware());
    try r.get("/", hEchoCurrent);

    var buf: [1024]u8 = undefined;
    const got = runWire(&r, "GET / HTTP/1.1\r\nHost: t\r\nConnection: close\r\n\r\n", &buf);
    const hdr = headerValue(got, "X-Request-Id").?;
    try testing.expectEqual(@as(usize, generated_len), hdr.len);
    for (hdr) |c| try testing.expect(std.ascii.isHex(c));
    // The handler saw the same ID via current().
    try testing.expectEqualStrings(hdr, bodyOf(got));
}

test "two requests get different generated IDs" {
    var ri = RequestId{};
    var r = router.Router.init(testing.allocator);
    defer r.deinit();
    try r.use(ri.middleware());
    try r.get("/", hEchoCurrent);

    var b1: [1024]u8 = undefined;
    var b2: [1024]u8 = undefined;
    const id1 = headerValue(runWire(&r, "GET / HTTP/1.1\r\nHost: t\r\nConnection: close\r\n\r\n", &b1), "X-Request-Id").?;
    const id2 = headerValue(runWire(&r, "GET / HTTP/1.1\r\nHost: t\r\nConnection: close\r\n\r\n", &b2), "X-Request-Id").?;
    try testing.expect(!std.mem.eql(u8, id1, id2));
}

test "adopts a valid incoming ID" {
    var ri = RequestId{};
    var r = router.Router.init(testing.allocator);
    defer r.deinit();
    try r.use(ri.middleware());
    try r.get("/", hEchoCurrent);

    var buf: [1024]u8 = undefined;
    const got = runWire(&r, "GET / HTTP/1.1\r\nHost: t\r\n" ++
        "X-Request-Id: edge-abc-123\r\nConnection: close\r\n\r\n", &buf);
    try testing.expectEqualStrings("edge-abc-123", headerValue(got, "X-Request-Id").?);
    try testing.expectEqualStrings("edge-abc-123", bodyOf(got));
}

test "isAdoptable: DEL (0x7f) and high-bit bytes are rejected" {
    try testing.expect(!isAdoptable("abc\x7fdef"));
    try testing.expect(!isAdoptable("abc\xffdef"));
    try testing.expect(!isAdoptable("")); // empty is never adoptable
}

test "isAdoptable: only the token-safe charset is adopted (F1 regression)" {
    // Regression for the wave-2 audit's F1: the old guard was "printable
    // ASCII, no space", which let `"`, `\`, `,`, `{`, `}` and other
    // structured-log metacharacters through an incoming X-Request-Id and out
    // through `current()` unescaped. The charset is now `[A-Za-z0-9._-]`,
    // matching nginx's own $request_id output.
    try testing.expect(isAdoptable("edge-abc_123.456")); // hyphen/underscore/dot: fine
    try testing.expect(isAdoptable("0123456789abcdef0123456789abcdef")); // hex, nginx's shape
    try testing.expect(!isAdoptable("abc\x7edef")); // '~' is printable ASCII but not token-safe
    try testing.expect(!isAdoptable("id,injected"));
    try testing.expect(!isAdoptable("id\"injected\""));
    try testing.expect(!isAdoptable("id\\injected"));
    try testing.expect(!isAdoptable("id{injected}"));
    try testing.expect(!isAdoptable("id injected")); // space, already rejected before the fix
}

test "adopt length boundary: exactly max_adopt_len is adopted, one over is regenerated" {
    var ri = RequestId{};
    var r = router.Router.init(testing.allocator);
    defer r.deinit();
    try r.use(ri.middleware());
    try r.get("/", hEchoCurrent);

    var req_buf: [1024]u8 = undefined;
    var resp_buf: [1024]u8 = undefined;

    // Exactly max_adopt_len ('a' * 200): must be adopted verbatim.
    {
        const val: [max_adopt_len]u8 = @splat('a');
        const req = std.mem.print(&req_buf, "GET / HTTP/1.1\r\nHost: t\r\nX-Request-Id: {s}\r\nConnection: close\r\n\r\n", .{val}) catch unreachable;
        const got = runWire(&r, req, &resp_buf);
        try testing.expectEqualStrings(&val, headerValue(got, "X-Request-Id").?);
    }
    // One byte over max_adopt_len: rejected, a fresh generated ID is used instead.
    {
        const val: [max_adopt_len + 1]u8 = @splat('a');
        const req = std.mem.print(&req_buf, "GET / HTTP/1.1\r\nHost: t\r\nX-Request-Id: {s}\r\nConnection: close\r\n\r\n", .{val}) catch unreachable;
        const got = runWire(&r, req, &resp_buf);
        const hdr = headerValue(got, "X-Request-Id").?;
        try testing.expectEqual(@as(usize, generated_len), hdr.len);
        try testing.expect(!std.mem.eql(u8, &val, hdr));
    }
}

test "regenerates when the incoming ID is malformed (spaces) or trust is off" {
    // Malformed incoming (contains a space) → not adopted, a fresh one is used.
    {
        var ri = RequestId{};
        var r = router.Router.init(testing.allocator);
        defer r.deinit();
        try r.use(ri.middleware());
        try r.get("/", hEchoCurrent);
        var buf: [1024]u8 = undefined;
        const got = runWire(&r, "GET / HTTP/1.1\r\nHost: t\r\n" ++
            "X-Request-Id: has spaces\r\nConnection: close\r\n\r\n", &buf);
        const hdr = headerValue(got, "X-Request-Id").?;
        try testing.expectEqual(@as(usize, generated_len), hdr.len);
    }
    // trust_incoming = false → the incoming value is ignored even if valid.
    {
        var ri = RequestId{ .options = .{ .trust_incoming = false } };
        var r = router.Router.init(testing.allocator);
        defer r.deinit();
        try r.use(ri.middleware());
        try r.get("/", hEchoCurrent);
        var buf: [1024]u8 = undefined;
        const got = runWire(&r, "GET / HTTP/1.1\r\nHost: t\r\n" ++
            "X-Request-Id: edge-xyz\r\nConnection: close\r\n\r\n", &buf);
        const hdr = headerValue(got, "X-Request-Id").?;
        try testing.expectEqual(@as(usize, generated_len), hdr.len); // a generated one, not just "not edge-xyz"
        for (hdr) |c| try testing.expect(std.ascii.isHex(c));
        try testing.expectEqualStrings(hdr, bodyOf(got));
    }
}

test "echo=false omits the response header but keeps current()" {
    var ri = RequestId{ .options = .{ .echo = false } };
    var r = router.Router.init(testing.allocator);
    defer r.deinit();
    try r.use(ri.middleware());
    try r.get("/", hEchoCurrent);

    var buf: [1024]u8 = undefined;
    const got = runWire(&r, "GET / HTTP/1.1\r\nHost: t\r\nConnection: close\r\n\r\n", &buf);
    try testing.expectEqual(@as(?[]const u8, null), headerValue(got, "X-Request-Id"));
    try testing.expectEqual(@as(usize, generated_len), bodyOf(got).len); // current() still set
}

fn fillHeaderTable(_: ?*anyopaque, ctx: *router.Ctx, next: router.Next) anyerror!void {
    const slots = @typeInfo(@FieldType(http.Server.ResponseWriter, "headers")).array.len;
    inline for (0..slots) |i| try ctx.res.setHeaderStatic(std.fmt.comptimePrint("X-Fill-{d}", .{i}), "1");
    return next.run(ctx);
}

test "echo is skipped, not a 500, when an outer middleware filled the header table (review GJ RID-1)" {
    var ri = RequestId{};
    var r = router.Router.init(testing.allocator);
    defer r.deinit();
    try r.use(.{ .state = null, .run = fillHeaderTable });
    try r.use(ri.middleware());
    try r.get("/", hEchoCurrent);

    var buf: [4096]u8 = undefined;
    const got = runWire(&r, "GET / HTTP/1.1\r\nHost: t\r\nX-Request-Id: peer-1\r\nConnection: close\r\n\r\n", &buf);
    try testing.expect(std.mem.startsWith(u8, got, "HTTP/1.1 200"));
    try testing.expectEqual(@as(?[]const u8, null), headerValue(got, "X-Request-Id"));
    try testing.expectEqualStrings("peer-1", bodyOf(got)); // current() still set
}

fn fillHeaderBytes(_: ?*anyopaque, ctx: *router.Ctx, next: router.Next) anyerror!void {
    // Leaves 16 bytes of the copy store: the 12-byte name of `X-Request-Id`
    // fits, the 6-byte value does not (`HeaderBytesExhausted` mid-pair).
    const fill: [http.Server.header_copy_bytes - "X-F".len - 16]u8 = @splat('a');
    try ctx.res.setHeader("X-F", &fill);
    return next.run(ctx);
}

test "echo is skipped, not a 500, when an outer middleware spent the header byte budget" {
    // Mutation: re-propagating `HeaderBytesExhausted` survived --
    // only the table-full case (`TooManyHeaders`) was exercised.
    var ri = RequestId{};
    var r = router.Router.init(testing.allocator);
    defer r.deinit();
    try r.use(.{ .state = null, .run = fillHeaderBytes });
    try r.use(ri.middleware());
    try r.get("/", hEchoCurrent);

    var buf: [8192]u8 = undefined;
    const got = runWire(&r, "GET / HTTP/1.1\r\nHost: t\r\nX-Request-Id: peer-1\r\nConnection: close\r\n\r\n", &buf);
    try testing.expect(std.mem.startsWith(u8, got, "HTTP/1.1 200"));
    try testing.expect(headerValue(got, "X-F") != null); // the outer header is intact
    try testing.expectEqual(@as(?[]const u8, null), headerValue(got, "X-Request-Id"));
    try testing.expectEqualStrings("peer-1", bodyOf(got)); // current() still set
}

const HeadSentOuter = struct {
    var inner_err: ?anyerror = null;
    fn run(_: ?*anyopaque, ctx: *router.Ctx, next: router.Next) anyerror!void {
        try ctx.res.writeAll("x");
        try ctx.res.flush(); // the head is on the wire: no header can be set any more
        next.run(ctx) catch |err| {
            inner_err = err;
        };
    }
};

test "an echo failure other than the budget errors propagates (head already sent)" {
    // Mutation: swallowing every other error survived. The only
    // reachable one is `HeadersSent`, an outer middleware that flushed first.
    var ri = RequestId{};
    var r = router.Router.init(testing.allocator);
    defer r.deinit();
    try r.use(.{ .state = null, .run = HeadSentOuter.run });
    try r.use(ri.middleware());
    try r.get("/", hEchoCurrent);

    HeadSentOuter.inner_err = null;
    var buf: [1024]u8 = undefined;
    _ = runWire(&r, "GET / HTTP/1.1\r\nHost: t\r\nConnection: close\r\n\r\n", &buf);
    try testing.expectEqual(@as(?anyerror, error.HeadersSent), HeadSentOuter.inner_err);
}

test "middleware() panics on a header name the echo could never set (child process)" {
    // `middleware()` @panics, in every build mode. A panic cannot be caught
    // in-process, so the test re-runs this test binary with the bad name in
    // the environment; the child takes the first branch and must die with
    // the panic message. Mutation: dropping the check survived.
    if (testing.environ.getPosix("REQUESTID_PANIC_CHILD")) |name| {
        var ri = RequestId{ .options = .{ .header_name = name } };
        _ = ri.middleware();
        return; // reached only when the guard is gone: the child exits 0
    }
    const gpa = testing.allocator;
    const exe = try std.process.executablePathAlloc(testing.io, gpa);
    defer gpa.free(exe);
    for ([_][]const u8{ "Content-Length", "transfer-encoding", "Bad Name", "" }) |bad| {
        var env = try testing.environ.createMap(gpa);
        defer env.deinit();
        try env.put("REQUESTID_PANIC_CHILD", bad);
        const res = try std.process.run(gpa, testing.io, .{ .argv = &.{exe}, .environ_map = &env });
        defer gpa.free(res.stdout);
        defer gpa.free(res.stderr);
        errdefer std.debug.print("child for header_name \"{s}\": {any}\n{s}\n", .{ bad, res.term, res.stderr });
        try testing.expect(!(res.term == .exited and res.term.exited == 0));
        try testing.expect(std.mem.find(u8, res.stderr, "Options.header_name is not a usable header name") != null);
    }
}

test "isAdoptable: every single byte value, alone and inside an id, against the charset" {
    // An exhaustive companion of the random model-fuzz: mutation
    // survivors accepted `[`, `{` and `/`, which random bytes rarely hit.
    var c: usize = 0;
    while (c < 256) : (c += 1) {
        const b: u8 = @intCast(c);
        const ok = (b >= 'A' and b <= 'Z') or (b >= 'a' and b <= 'z') or (b >= '0' and b <= '9') or b == '.' or b == '_' or b == '-';
        const one = [_]u8{b};
        const mid = [_]u8{ 'a', b, 'b' };
        const last = [_]u8{ 'a', 'b', b };
        try testing.expectEqual(ok, isAdoptable(&one));
        try testing.expectEqual(ok, isAdoptable(&mid));
        try testing.expectEqual(ok, isAdoptable(&last));
    }
}

test "generateInto: a prefix with leading zero digits is still 32 hex characters" {
    // Mutation: space padding on the prefix field survived (a real
    // prefix has a leading zero nibble only one time in sixteen).
    prefix_cache.store(0xab, .monotonic);
    defer prefix_cache.store(0, .monotonic);
    var a: [generated_len]u8 = undefined;
    const id = generateInto(&a);
    try testing.expectEqual(@as(usize, generated_len), id.len);
    try testing.expectEqualStrings("00000000000000ab", id[0..16]);
    try testing.expect(modelIsGenerated(id));
}

test "processPrefix: a fresh computation differs from an earlier one (it is not a constant)" {
    // Mutation: a constant prefix survived every other test.
    // Reset the cache and compute twice with the monotonic clock advanced
    // in between: the hash mixes the clocks, so the values must differ.
    defer prefix_cache.store(0, .monotonic);
    prefix_cache.store(0, .monotonic);
    const p1 = processPrefix();
    const t = monoNs();
    var spins: usize = 0;
    while (monoNs() == t) : (spins += 1) {
        try testing.expect(spins < 100_000_000); // a clock that never advances is a failure, not a hang
        std.atomic.spinLoopHint();
    }
    prefix_cache.store(0, .monotonic);
    const p2 = processPrefix();
    try testing.expect(p1 != 0 and p2 != 0);
    try testing.expect(p1 != p2);
}

test "custom header name" {
    var ri = RequestId{ .options = .{ .header_name = "X-Correlation-Id" } };
    var r = router.Router.init(testing.allocator);
    defer r.deinit();
    try r.use(ri.middleware());
    try r.get("/", hEchoCurrent);

    var buf: [1024]u8 = undefined;
    const got = runWire(&r, "GET / HTTP/1.1\r\nHost: t\r\n" ++
        "X-Correlation-Id: trace-42\r\nConnection: close\r\n\r\n", &buf);
    try testing.expectEqualStrings("trace-42", headerValue(got, "X-Correlation-Id").?);
    try testing.expectEqualStrings("trace-42", bodyOf(got)); // adopted through the custom name
    try testing.expectEqual(@as(?[]const u8, null), headerValue(got, "X-Request-Id"));
}

test "header_name: tokens only, framing headers refused (middleware() panics on them)" {
    // Review: a non-token name or Content-Length made every echo
    // fail (http parses Content-Length as a number), Transfer-Encoding was
    // dropped silently.
    try testing.expect(isUsableHeaderName(default_header));
    try testing.expect(isUsableHeaderName("x-correlation-id"));
    try testing.expect(isUsableHeaderName("X!#$%&'*+-.^_`|~9"));
    try testing.expect(!isUsableHeaderName(""));
    try testing.expect(!isUsableHeaderName("X Request"));
    try testing.expect(!isUsableHeaderName("X-Id:"));
    try testing.expect(!isUsableHeaderName("X-Id\r\n"));
    try testing.expect(!isUsableHeaderName("Content-Length"));
    try testing.expect(!isUsableHeaderName("transfer-ENCODING"));
}

test "validate: the error twin of middleware()'s header_name panic" {
    try validate(.{});
    try validate(.{ .header_name = "x-correlation-id" });
    try testing.expectError(error.InvalidHeaderName, validate(.{ .header_name = "" }));
    try testing.expectError(error.InvalidHeaderName, validate(.{ .header_name = "X Request" }));
    try testing.expectError(error.InvalidHeaderName, validate(.{ .header_name = "Content-Length" }));
    try testing.expectError(error.InvalidHeaderName, validate(.{ .header_name = "transfer-encoding" }));
}

test "an adopted ID is this thread's copy, still current() for an outer middleware after the chain" {
    // Review: `current` returned a slice of the request head,
    // which the next request on the connection overwrites. An access log
    // registered outside the middleware reads it after `next.run`.
    const Outer = struct {
        var seen: [max_adopt_len]u8 = undefined;
        var seen_len: usize = 0;
        fn run(_: ?*anyopaque, ctx: *router.Ctx, next: router.Next) anyerror!void {
            try next.run(ctx);
            const id = current().?;
            @memcpy(seen[0..id.len], id);
            seen_len = id.len;
        }
    };
    var ri = RequestId{};
    var r = router.Router.init(testing.allocator);
    defer r.deinit();
    try r.use(.{ .state = null, .run = Outer.run });
    try r.use(ri.middleware());
    try r.get("/", hEchoCurrent);
    var buf: [1024]u8 = undefined;
    _ = runWire(&r, "GET / HTTP/1.1\r\nHost: t\r\nX-Request-Id: edge-abc\r\nConnection: close\r\n\r\n", &buf);
    try testing.expectEqualStrings("edge-abc", Outer.seen[0..Outer.seen_len]);
    const id = current().?; // runWire's head buffer is gone; this must not point into it
    try testing.expectEqual(@intFromPtr(&id_buf), @intFromPtr(id.ptr));
    try testing.expectEqualStrings("edge-abc", id);
}

/// Test generator: "<prefix>-<n>" with a per-instance counter in `context`.
const PrefixGen = struct {
    prefix: []const u8,
    n: u32 = 0,
    /// When set, returns this instead (to exercise the contract checks):
    /// copied into `buf` when `copy`, else the literal itself (outside `buf`).
    bad: ?[]const u8 = null,
    copy: bool = false,

    fn run(context: ?*anyopaque, buf: *[max_adopt_len]u8) []const u8 {
        const self: *PrefixGen = @ptrCast(@alignCast(context.?));
        self.n += 1;
        const b = self.bad orelse
            return std.mem.print(buf, "{s}-{d}", .{ self.prefix, self.n }) catch unreachable;
        if (!self.copy) return b;
        @memcpy(buf[0..b.len], b);
        return buf[0..b.len];
    }

    fn generator(self: *PrefixGen) Generator {
        return .{ .context = self, .run = run };
    }
};

test "generator: a custom scheme is used, echoed and seen by current(); incoming still wins" {
    var gen: PrefixGen = .{ .prefix = "svc" };
    var ri = RequestId{ .options = .{ .generator = gen.generator() } };
    var r = router.Router.init(testing.allocator);
    defer r.deinit();
    try r.use(ri.middleware());
    try r.get("/", hEchoCurrent);

    var buf: [1024]u8 = undefined;
    var got = runWire(&r, "GET / HTTP/1.1\r\nHost: t\r\nConnection: close\r\n\r\n", &buf);
    try testing.expectEqualStrings("svc-1", headerValue(got, "X-Request-Id").?);
    try testing.expectEqualStrings("svc-1", bodyOf(got));
    got = runWire(&r, "GET / HTTP/1.1\r\nHost: t\r\nConnection: close\r\n\r\n", &buf);
    try testing.expectEqualStrings("svc-2", headerValue(got, "X-Request-Id").?);

    // A valid incoming ID is adopted; the generator is not called.
    got = runWire(&r, "GET / HTTP/1.1\r\nHost: t\r\nX-Request-Id: edge-7\r\nConnection: close\r\n\r\n", &buf);
    try testing.expectEqualStrings("edge-7", headerValue(got, "X-Request-Id").?);
    try testing.expectEqual(@as(u32, 2), gen.n);
}

test "customId: a result must lie inside buf at both ends (the whole of buf is fine)" {
    // Mutation: `<` for `<=` on the end bound and dropping the end
    // bound survived -- no generator filled buf or ran past it. `big` holds
    // `buf` in its middle so the overrunning results are real memory.
    var big: [3 * max_adopt_len]u8 = @splat('a');
    const buf: *[max_adopt_len]u8 = big[max_adopt_len..][0..max_adopt_len];
    const Ret = struct {
        fn run(context: ?*anyopaque, _: *[max_adopt_len]u8) []const u8 {
            return @as(*const []const u8, @ptrCast(@alignCast(context.?))).*;
        }
    };
    var whole: []const u8 = buf;
    var past_end: []const u8 = big[max_adopt_len + 100 ..][0..max_adopt_len];
    var before_start: []const u8 = big[max_adopt_len - 1 ..][0..10];
    try testing.expectEqual(@intFromPtr(buf), @intFromPtr(customId(.{ .context = @ptrCast(&whole), .run = Ret.run }, buf).?.ptr));
    try testing.expectEqual(@as(?[]const u8, null), customId(.{ .context = @ptrCast(&past_end), .run = Ret.run }, buf));
    try testing.expectEqual(@as(?[]const u8, null), customId(.{ .context = @ptrCast(&before_start), .run = Ret.run }, buf));
}

test "generator: a result breaking the contract falls back to the built-in id" {
    // Each case: (bad output, copy it into buf first?). Copied cases fail on
    // shape (isAdoptable); the literal case fails on "not inside buf".
    // Negative control: dropping the `isAdoptable` call in
    // `customId` failed this test (an empty id went out as the header).
    const cases = [_]struct { bad: []const u8, copy: bool }{
        .{ .bad = "", .copy = true },
        .{ .bad = "a\r\nX-Evil: 1", .copy = true },
        .{ .bad = "id,with,commas", .copy = true },
        .{ .bad = "static-literal", .copy = false },
    };
    for (cases) |c| {
        var gen: PrefixGen = .{ .prefix = "", .bad = c.bad, .copy = c.copy };
        var ri = RequestId{ .options = .{ .generator = gen.generator() } };
        var r = router.Router.init(testing.allocator);
        defer r.deinit();
        try r.use(ri.middleware());
        try r.get("/", hEchoCurrent);
        var buf: [1024]u8 = undefined;
        const got = runWire(&r, "GET / HTTP/1.1\r\nHost: t\r\nConnection: close\r\n\r\n", &buf);
        const hdr = headerValue(got, "X-Request-Id").?;
        errdefer std.debug.print("generator fallback case bad={s} got header {s}\n", .{ c.bad, hdr });
        try testing.expectEqual(@as(u32, 1), gen.n);
        try testing.expect(modelIsGenerated(hdr));
        try testing.expectEqualStrings(hdr, bodyOf(got));
        try testing.expect(std.mem.find(u8, got, "X-Evil") == null);
    }
}

// ── model-fuzz: seeded random requests vs. a naive reference model ──────────
//
// The model is a restatement of the documented policy (module doc + SPEC
// "Design & invariants"), written with its own logic: an explicit allowed
// character string, no call into `isAdoptable`.

const model_allowed = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789._-";

fn modelAdoptable(v: []const u8) bool {
    if (v.len < 1) return false;
    if (v.len > 200) return false;
    var i: usize = 0;
    while (i < v.len) : (i += 1) {
        if (std.mem.findScalar(u8, model_allowed, v[i]) == null) return false;
    }
    return true;
}

fn modelIsGenerated(v: []const u8) bool {
    if (v.len != 32) return false;
    for (v) |c| {
        const ok = (c >= '0' and c <= '9') or (c >= 'a' and c <= 'f');
        if (!ok) return false;
    }
    return true;
}

test "model-fuzz: isAdoptable matches the documented charset/length rule on random bytes" {
    var prng = std.Random.DefaultPrng.init(0x7265716964303031);
    const rnd = prng.random();
    var buf: [260]u8 = undefined;
    var adoptable: usize = 0;
    var rejected_len: usize = 0;
    var rejected_char: usize = 0;
    var case: usize = 0;
    while (case < 4000) : (case += 1) {
        // Length hits 0, 1, the 200/201 boundary and beyond.
        const len: usize = switch (rnd.uintLessThan(u8, 6)) {
            0 => 0,
            1 => 200,
            2 => 201,
            3 => rnd.uintLessThan(usize, 260),
            else => 1 + rnd.uintLessThan(usize, 40),
        };
        const style = rnd.uintLessThan(u8, 3);
        for (buf[0..len]) |*b| {
            b.* = switch (style) {
                0 => model_allowed[rnd.uintLessThan(usize, model_allowed.len)],
                1 => rnd.int(u8),
                else => if (rnd.uintLessThan(u8, 20) == 0) rnd.int(u8) else model_allowed[rnd.uintLessThan(usize, model_allowed.len)],
            };
        }
        const v = buf[0..len];
        const want = modelAdoptable(v);
        if (isAdoptable(v) != want) {
            std.debug.print("requestid model-fuzz mismatch: seed=0x7265716964303031 case={d} len={d} want={}\n", .{ case, len, want });
            return error.TestUnexpectedResult;
        }
        if (want) adoptable += 1 else if (len > 200) rejected_len += 1 else rejected_char += 1;
    }
    try testing.expect(adoptable > 0 and rejected_len > 0 and rejected_char > 0);
}

test "model-fuzz: middleware adopt-or-generate vs. model over random options and headers" {
    const seed: u64 = 0x7265716964303032;
    var prng = std.Random.DefaultPrng.init(seed);
    const rnd = prng.random();

    const names = [_][]const u8{ "X-Request-Id", "X-Correlation-Id", "Trace" };
    const req_spellings = [_][]const u8{ "X-Request-Id", "x-request-id", "X-REQUEST-ID", "X-Correlation-Id", "x-correlation-id", "Trace", "trace" };
    const wire_chars = model_allowed ++ "!#$%&'()*+,/:;<=>?@[]^`{|}~\"\\ ";

    var reach_adopted: usize = 0;
    var reach_regen_malformed: usize = 0;
    var reach_regen_long: usize = 0;
    var reach_regen_untrusted: usize = 0;
    var reach_absent: usize = 0;
    var reach_no_echo: usize = 0;
    var reach_boundary_adopted: usize = 0;
    var seen_generated: std.StringHashMapUnmanaged(void) = .empty;
    defer {
        var it = seen_generated.keyIterator();
        while (it.next()) |k| testing.allocator.free(k.*);
        seen_generated.deinit(testing.allocator);
    }

    var step: usize = 0;
    while (step < 400) : (step += 1) {
        const name = names[rnd.uintLessThan(usize, names.len)];
        const trust = rnd.boolean();
        const echo = rnd.uintLessThan(u8, 4) != 0;

        // Incoming header: absent, or a value. It travels on the wire, so no
        // CR/LF/NUL/high bytes and no leading/trailing blanks (the HTTP parser
        // trims those; the raw-byte charset is covered by the test above).
        var val_buf: [260]u8 = undefined;
        var present = rnd.uintLessThan(u8, 8) != 0;
        var len: usize = 0;
        if (present) {
            len = switch (rnd.uintLessThan(u8, 8)) {
                0 => 1,
                1 => 200,
                2 => 201,
                3 => 150 + rnd.uintLessThan(usize, 60),
                else => 1 + rnd.uintLessThan(usize, 40),
            };
            const dirty = rnd.uintLessThan(u8, 3) == 0;
            for (val_buf[0..len], 0..) |*b, i| {
                const dirty_here = dirty and rnd.uintLessThan(u8, 12) == 0;
                const pool: []const u8 = if (dirty_here) wire_chars else model_allowed;
                b.* = pool[rnd.uintLessThan(usize, pool.len)];
                if ((i == 0 or i == len - 1) and b.* == ' ') b.* = 'x';
            }
        } else {
            present = false;
        }
        const val = val_buf[0..len];

        // The request names the header with a random spelling, but it is only
        // the configured header when it matches case-insensitively.
        const spelling = if (present and rnd.boolean())
            req_spellings[rnd.uintLessThan(usize, req_spellings.len)]
        else
            name;
        const header_applies = present and std.ascii.eqlIgnoreCase(spelling, name);

        var req_buf: [1024]u8 = undefined;
        const req = if (present)
            std.mem.print(&req_buf, "GET / HTTP/1.1\r\nHost: t\r\n{s}: {s}\r\nConnection: close\r\n\r\n", .{ spelling, val }) catch unreachable
        else
            std.mem.print(&req_buf, "GET / HTTP/1.1\r\nHost: t\r\nConnection: close\r\n\r\n", .{}) catch unreachable;

        var ri = RequestId{ .options = .{ .header_name = name, .trust_incoming = trust, .echo = echo } };
        var r = router.Router.init(testing.allocator);
        defer r.deinit();
        try r.use(ri.middleware());
        try r.get("/", hEchoCurrent);
        var out: [2048]u8 = undefined;
        const got = runWire(&r, req, &out);

        const body = bodyOf(got);
        const hdr = headerValue(got, name);
        const should_adopt = trust and header_applies and modelAdoptable(val);

        errdefer std.debug.print("requestid model-fuzz mismatch: seed=0x{x} step={d} name={s} trust={} echo={} present={} applies={} len={d}\n", .{ seed, step, name, trust, echo, present, header_applies, len });

        if (should_adopt) {
            try testing.expectEqualStrings(val, body);
            if (echo) try testing.expectEqualStrings(val, hdr.?) else try testing.expect(hdr == null);
            reach_adopted += 1;
            if (len == 200) reach_boundary_adopted += 1;
        } else {
            try testing.expect(modelIsGenerated(body));
            if (echo) try testing.expectEqualStrings(body, hdr.?) else try testing.expect(hdr == null);
            // Generated ids are unique within one thread's run.
            const gop = try seen_generated.getOrPut(testing.allocator, body);
            if (gop.found_existing) return error.TestUnexpectedResult;
            gop.key_ptr.* = try testing.allocator.dupe(u8, body);
            if (!present or !header_applies) {
                reach_absent += 1;
            } else if (!trust) {
                reach_regen_untrusted += 1;
            } else if (len > 200) {
                reach_regen_long += 1;
            } else {
                reach_regen_malformed += 1;
            }
        }
        if (!echo) reach_no_echo += 1;
    }
    try testing.expect(reach_adopted > 0);
    try testing.expect(reach_boundary_adopted > 0);
    try testing.expect(reach_regen_malformed > 0);
    try testing.expect(reach_regen_long > 0);
    try testing.expect(reach_regen_untrusted > 0);
    try testing.expect(reach_absent > 0);
    try testing.expect(reach_no_echo > 0);
}

// Two requests in flight on one thread: the first handler "suspends" by
// serving the second request (through the same router) before it reads its
// ID, which is what an `Io` that switches tasks on a thread does.
var interleave_router: *router.Router = undefined;

fn hInterleaveOuter(ctx: *router.Ctx) anyerror!void {
    var inner_wire: [512]u8 = undefined;
    const inner = runWire(interleave_router, "GET /inner HTTP/1.1\r\nHost: t\r\nX-Request-Id: inner-2\r\nConnection: close\r\n\r\n", &inner_wire);
    try testing.expectEqualStrings("inner-2", bodyOf(inner)); // the inner request itself is right
    // fromCtx: this request's own ID. current(): the inner request's (documented).
    var out: [128]u8 = undefined;
    try ctx.res.writeAll(try std.mem.print(&out, "{s}|{s}", .{ fromCtx(ctx) orelse "<none>", current() orelse "<none>" }));
}

fn hInterleaveInner(ctx: *router.Ctx) anyerror!void {
    try ctx.res.writeAll(fromCtx(ctx) orelse "<none>");
}

test "fromCtx is right when a second request passes the middleware on the same thread; current() is not" {
    var ri = RequestId{};
    var r = router.Router.init(testing.allocator);
    defer r.deinit();
    try r.use(ri.middleware());
    try r.get("/outer", hInterleaveOuter);
    try r.get("/inner", hInterleaveInner);
    interleave_router = &r;

    var buf: [1024]u8 = undefined;
    const got = runWire(&r, "GET /outer HTTP/1.1\r\nHost: t\r\nX-Request-Id: outer-1\r\nConnection: close\r\n\r\n", &buf);
    try testing.expectEqualStrings("outer-1|inner-2", bodyOf(got));
    try testing.expectEqualStrings("outer-1", headerValue(got, "X-Request-Id").?);
}

test "fromCtx: null without the middleware, the adopted or generated ID inside it" {
    var r = router.Router.init(testing.allocator);
    defer r.deinit();
    const H = struct {
        fn h(ctx: *router.Ctx) anyerror!void {
            try ctx.res.writeAll(fromCtx(ctx) orelse "<none>");
        }
    };
    try r.get("/", H.h);
    var buf: [1024]u8 = undefined;
    var got = runWire(&r, "GET / HTTP/1.1\r\nHost: t\r\nX-Request-Id: x1\r\nConnection: close\r\n\r\n", &buf);
    try testing.expectEqualStrings("<none>", bodyOf(got));

    var ri = RequestId{};
    var r2 = router.Router.init(testing.allocator);
    defer r2.deinit();
    try r2.use(ri.middleware());
    try r2.get("/", H.h);
    got = runWire(&r2, "GET / HTTP/1.1\r\nHost: t\r\nX-Request-Id: x1\r\nConnection: close\r\n\r\n", &buf);
    try testing.expectEqualStrings("x1", bodyOf(got));
    // A generated ID too, and it equals the echo.
    got = runWire(&r2, "GET / HTTP/1.1\r\nHost: t\r\nConnection: close\r\n\r\n", &buf);
    try testing.expectEqualStrings(headerValue(got, "X-Request-Id").?, bodyOf(got));
}

// mutation 2026-12-15 (fromCtx delta): the typed slot is restored on the way
// out, a full slot table is an error, not a silently lost fromCtx.

test "mutation 2026-12-15: all typed slots taken is a 500, the handler does not run" {
    const A = struct { n: u8 };
    const B = struct { n: u8 };
    const C = struct { n: u8 };
    const D = struct { n: u8 };
    const Fill = struct {
        var a: A = .{ .n = 1 };
        var b: B = .{ .n = 2 };
        var c: C = .{ .n = 3 };
        var d: D = .{ .n = 4 };
        var ran: bool = false;
        fn run(_: ?*anyopaque, ctx: *router.Ctx, next: router.Next) anyerror!void {
            _ = try ctx.setTyped(A, &a);
            _ = try ctx.setTyped(B, &b);
            _ = try ctx.setTyped(C, &c);
            _ = try ctx.setTyped(D, &d);
            return next.run(ctx);
        }
        fn h(_: *router.Ctx) anyerror!void {
            ran = true;
        }
    };
    var ri = RequestId{};
    var r = router.Router.init(testing.allocator);
    defer r.deinit();
    try r.use(.{ .state = null, .run = Fill.run });
    try r.use(ri.middleware());
    try r.get("/", Fill.h);
    var buf: [1024]u8 = undefined;
    const got = runWire(&r, "GET / HTTP/1.1\r\nHost: t\r\nConnection: close\r\n\r\n", &buf);
    try testing.expect(std.mem.startsWith(u8, got, "HTTP/1.1 500"));
    try testing.expect(!Fill.ran);
}

test "mutation 2026-12-15: an outer middleware sees no ID after the chain; an outer RequestId's ID is back after an inner one" {
    const Probe = struct {
        var after_null: bool = false;
        var seen: [max_adopt_len]u8 = undefined;
        var seen_len: usize = 0;
        fn outerNull(_: ?*anyopaque, ctx: *router.Ctx, next: router.Next) anyerror!void {
            try next.run(ctx);
            after_null = fromCtx(ctx) == null;
        }
        fn between(_: ?*anyopaque, ctx: *router.Ctx, next: router.Next) anyerror!void {
            try next.run(ctx);
            const id = fromCtx(ctx) orelse return;
            @memcpy(seen[0..id.len], id);
            seen_len = id.len;
        }
        fn h(ctx: *router.Ctx) anyerror!void {
            try ctx.res.writeAll(fromCtx(ctx) orelse "<none>");
        }
    };
    var ri = RequestId{};
    var r = router.Router.init(testing.allocator);
    defer r.deinit();
    try r.use(.{ .state = null, .run = Probe.outerNull });
    try r.use(ri.middleware());
    try r.get("/", Probe.h);
    var buf: [1024]u8 = undefined;
    var got = runWire(&r, "GET / HTTP/1.1\r\nHost: t\r\nX-Request-Id: x1\r\nConnection: close\r\n\r\n", &buf);
    try testing.expectEqualStrings("x1", bodyOf(got));
    try testing.expect(Probe.after_null);

    // outer RequestId (X-A-Id) / middleware reading after its chain / inner RequestId (X-B-Id)
    var outer = RequestId{ .options = .{ .header_name = "X-A-Id" } };
    var inner = RequestId{ .options = .{ .header_name = "X-B-Id" } };
    var r2 = router.Router.init(testing.allocator);
    defer r2.deinit();
    try r2.use(outer.middleware());
    try r2.use(.{ .state = null, .run = Probe.between });
    try r2.use(inner.middleware());
    try r2.get("/", Probe.h);
    got = runWire(&r2, "GET / HTTP/1.1\r\nHost: t\r\nX-A-Id: a-1\r\nX-B-Id: b-2\r\nConnection: close\r\n\r\n", &buf);
    try testing.expectEqualStrings("b-2", bodyOf(got)); // the handler sees the innermost ID
    try testing.expectEqualStrings("a-1", Probe.seen[0..Probe.seen_len]); // after the inner chain the outer ID is back
}
