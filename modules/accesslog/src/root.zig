// SPDX-License-Identifier: MIT

//! accesslog — structured HTTP access-log formatter.
//!
//! One record (`Entry`) per request, emitted to a `std.Io.Writer` in any of
//! three formats: **JSON Lines** (one JSON object per line — the modern
//! structured default), **logfmt** (`key=value`, Heroku/Go
//! `kr/logfmt`-style), and the ubiquitous Apache/NGINX **Combined Log
//! Format** (`%h %l %u %t "%r" %>s %b "%{Referer}i" "%{User-Agent}i"`,
//! modeled after `mod_log_config`'s escaping — `ap_escape_logitem`).
//!
//! `Entry` is a plain struct: it carries no reference to a live HTTP
//! request, so it is usable standalone (tests, non-`http` transports,
//! replaying archived data). `entryFromRequest` is the convenience bridge
//! that pulls method/target/protocol/status/headers/peer out of an
//! `http.Server.Request` + `http.Server.ResponseWriter` for the common
//! case of logging one just-served request.
//!
//! ## Log-injection safety (the primary requirement)
//!
//! Every string field may originate from untrusted request data (path,
//! User-Agent, Referer, even the method on a hand-built `Entry`). Each
//! format's writer escapes rigorously so such a field can never: break out
//! of its JSON string / logfmt value / combined quoted field, inject a
//! newline that forges a second record, or emit a raw control byte. See
//! `writeJsonLines` / `writeLogfmt` / `writeCombined` for the per-format
//! escaping rule and the module tests for the adversarial vectors this was
//! verified against.
//!
//! ## The log must always be readable (the second requirement)
//!
//! Log EVASION is the mirror image of log injection and just as bad: a
//! record a pipeline cannot parse is a record the pipeline drops, and a
//! client that can make its OWN record undroppable-into-unparseable has
//! erased itself from the log. RFC 8259 requires a JSON text to be UTF-8,
//! so a request target or User-Agent carrying arbitrary bytes used to be
//! enough. **JSON Lines output is now unconditionally parseable**:
//! `writeJsonString` replaces every ill-formed UTF-8 subsequence with
//! U+FFFD (see its doc for the exact substitution policy). The cost is a
//! documented, deliberate one — the byte-exact round trip this module
//! guarantees now holds for valid-UTF-8 input only. logfmt and Combined are
//! byte-oriented text formats with no encoding requirement of their own and
//! pass such bytes through unchanged; see `SPEC.md` for what that does and
//! does not mean downstream.
//!
//! ## Time contract — no system clock
//!
//! This module never reads the clock. `Entry.timestamp_ns` is a caller-
//! supplied nanosecond Unix timestamp, used verbatim (JSON/logfmt) or as a
//! numeric fallback for Combined's `[%t]` bracket. Combined's real shape
//! (`10/Oct/2000:13:55:36 -0700`) additionally needs a timezone-aware
//! calendar conversion that this module deliberately does not perform
//! (that is a formatting concern, not a logging one, and pulling it in
//! would mean guessing at a timezone policy) — a caller that wants the
//! spec-shaped bracket formats the string itself (e.g. with the `datefmt`
//! module) and passes it as `Entry.time_formatted`.
//!
//! ## Extra fields, templates, middleware
//!
//! `Entry.extra` carries caller-defined key/value pairs (JSON Lines, logfmt);
//! `LogFormat` renders an Apache `mod_log_config`-style template; `Logger` is
//! the `router.Middleware` that logs each request to a `Sink` with an injected
//! clock. See `Field`, `logformat.zig` and `middleware.zig`.
//!
//! ## Writing lines from many threads — `Sink`
//!
//! The formatters are pure functions over a caller's `Writer`. A server that
//! logs from many request threads or tasks into one file wants `Sink`
//! (`sink.zig`): `sink.log(entry)` formats and writes whole lines through a
//! group commit — never a lock held across the file write, never a torn or
//! interleaved line. It came from `metrics.AccessLog` (2026-10-06), whose
//! formats it replaces; `metrics.RequestMetrics` keeps only the per-request
//! hook, which a caller wires to a `Sink` (README, "With `metrics`").

const std = @import("std");
const http = @import("http");
const jsontext = @import("jsontext");

pub const meta = .{
    // The module catalog's one-line entry. This IS the source of truth:
    // README.md's table is rendered from it by `zig build gen-catalog`.
    .doc = "Structured HTTP access-log formatter — JSON Lines/logfmt/Apache Combined with log-injection escaping (untrusted UA/path/referer can't forge a line); http-request→Entry bridge; thread-safe group-commit `Sink` for one shared log file",
    // The catalog's Platform cell. Prose, because it carries nuance the
    // `platform` enum below cannot -- "any (packer: linux)", "amd64 asm +
    // portable fallback". Rendered by `gen-catalog` alongside `doc`.
    .platform_note = "any",
    .targets = .{.linux64},
    .platform = .any,
    .role = .codec,
    // The formatters are pure functions over caller-supplied data and a
    // caller-supplied Writer; `Sink` synchronizes its own shared writer.
    .concurrency = .threadsafe,
    .model_after = "Apache mod_log_config (Combined Log Format + ap_escape_logitem escaping) + Heroku/kr logfmt + the common JSON-Lines access-log convention (Caddy/nginx json access log)",
    .deps = .{ "http", "router", "datefmt", "jsontext" },
};

// ── the record ───────────────────────────────────────────────────────────

/// One access-log record. Plain data — no allocation, no borrowed
/// lifetimes beyond "valid until you're done formatting it". Optional
/// fields render per format: JSON emits an explicit `null`; logfmt omits
/// the key; Combined uses the `-` placeholder (its own convention).
pub const Entry = struct {
    /// Caller-supplied timestamp, nanoseconds since the Unix epoch. This
    /// module never reads the system clock — see the module doc's "Time
    /// contract".
    timestamp_ns: i64,
    /// Preformatted time string for Combined's `[%t]` bracket (e.g.
    /// `"22/Jul/2026:10:00:00 +0000"`). Null falls back to writing the raw
    /// `timestamp_ns` inside the brackets — still one well-formed field,
    /// just not calendar-shaped. Ignored by JSON/logfmt (they use
    /// `timestamp_ns` directly, no ambiguity to resolve).
    time_formatted: ?[]const u8 = null,
    /// Client address (and port, when the caller includes one), e.g.
    /// `"192.0.2.1:54321"`. Null when unknown (no live connection, e.g. a
    /// trusted-proxy deployment with no forwarded-for signal parsed yet).
    remote_addr: ?[]const u8 = null,
    /// The authenticated caller -- a verified principal's id, a JWT `sub` --
    /// as the server established it, never a header the client asserted.
    /// Combined's `%u`; a `user` key in JSON Lines and logfmt. Null (the
    /// default) writes exactly what every format wrote before the field
    /// existed: `-` in Combined, no key in the other two -- JSON Lines too,
    /// which otherwise writes an explicit `null`, so no existing line
    /// changes. It is personal data: log it only where that is allowed.
    user: ?[]const u8 = null,
    /// Request method token, e.g. `"GET"`.
    method: []const u8,
    /// Raw request-target as sent, e.g. `"/path?q=1"` or `"*"`.
    target: []const u8,
    /// Protocol version string, e.g. `"HTTP/1.1"`.
    protocol: []const u8 = "HTTP/1.1",
    /// Response status code.
    status: u16,
    /// Request body byte count, when known (e.g. the declared
    /// `Content-Length`; null for chunked/unknown).
    request_bytes: ?u64 = null,
    /// Response body byte count, when known (null for streamed responses
    /// with no running total — see `entryFromRequest`'s helper for the
    /// exact contract against `http.Server.ResponseWriter`).
    response_bytes: ?u64 = null,
    /// Request→response latency in nanoseconds, when the caller timed it.
    latency_ns: ?u64 = null,
    /// `User-Agent` header value, if present.
    user_agent: ?[]const u8 = null,
    /// `Referer` header value, if present.
    referer: ?[]const u8 = null,
    /// Correlation / request id (e.g. from the `requestid` module), if any.
    request_id: ?[]const u8 = null,
    /// W3C Trace Context trace-id (32 lowercase hex chars, e.g. the
    /// `tracecontext` module's validated slice of an incoming traceparent),
    /// if any. JSON/logfmt only; Combined is a fixed format and carries
    /// neither this nor `request_id`.
    trace_id: ?[]const u8 = null,
    /// The span that made this request — traceparent's parent-id (16
    /// lowercase hex chars), if any. Same formats as `trace_id`.
    span_id: ?[]const u8 = null,
    /// Extra key/value pairs, rendered after the fixed fields in JSON Lines
    /// (more top-level keys) and logfmt (more pairs), values escaped like any
    /// other field. Combined is a fixed format and ignores them, except that a
    /// `LogFormat` template can print one with `%{key}x`. Fields with an
    /// invalid, colliding or repeated key are skipped -- see `Field` and
    /// `extraRenderable`. Empty (the default) changes no output byte.
    extra: []const Field = &.{},
    /// Response headers for `LogFormat`'s `%{Name}o` (Apache): `key` is the
    /// header name, matched case-insensitively, first match wins. Not
    /// written by JSON Lines, logfmt or Combined. Names must follow the
    /// `Field` key grammar to be found by a template. Empty = `-`.
    /// `Logger.response_headers` fills it from the router's response.
    response_headers: []const Field = &.{},
    /// Request headers for `LogFormat`'s `%{Name}i` (Apache), other than
    /// `Referer` and `User-Agent` (those have their own fields): `key` is the
    /// header name, matched case-insensitively, first match wins. Not written
    /// by JSON Lines, logfmt or Combined. Names must follow the `Field` key
    /// grammar to be found by a template. Empty = `-`.
    /// `Logger.request_headers` fills it from the request.
    request_headers: []const Field = &.{},
    /// Minutes east of UTC for `LogFormat`'s `%{format}t` wall clock and
    /// `%z` (`timestamp_ns` itself is always UTC). 0 (default) = UTC; values
    /// beyond +-23:59 are clamped. Used by nothing else.
    utc_offset_min: i16 = 0,
};

/// One caller-supplied extra key/value pair of `Entry.extra`.
///
/// **Key grammar** (`isValidExtraKey`): 1 to `max_extra_key_len` (64) bytes
/// from `[A-Za-z0-9_.-]`. Keys are written raw (no escaping), which is exactly
/// why the grammar is that narrow: a key can never carry a quote, `=`, space,
/// control byte or UTF-8, so it cannot close its JSON string, split a logfmt
/// pair or start a second line. The **value** is arbitrary bytes and goes
/// through the format's own value escaper, like every fixed field.
///
/// **Typed values.** `typed` (default null) makes the value an integer, a
/// float or a boolean: JSON Lines then writes it unquoted (`"bytes_cached":512`,
/// as Go slog, zerolog and phuslu/log do); logfmt and `%{key}x` print its plain
/// text. A typed field ignores `value` (there is one source of truth, so text
/// and number cannot disagree). Floats follow Go's `encoding/json` shape
/// (decimal for 1e-6 <= |x| < 1e21, else `1e21` / `1.5e-7`), and, like zerolog
/// (JSON has no NaN or infinity), NaN, +Inf and -Inf are written as the
/// STRINGS `"NaN"`, `"+Inf"`, `"-Inf"` (slog instead writes an `!ERROR` string
/// and loses the value). The text of a number never holds anything but
/// `[0-9.eE+-]`, so a typed value cannot break out of the line. Header lists
/// (`response_headers`, `request_headers`) are text only; `typed` is ignored there.
pub const Field = struct {
    key: []const u8,
    /// The text of an untyped field (arbitrary bytes). Ignored when `typed` is set.
    value: []const u8 = "",
    typed: ?Typed = null,

    pub const Typed = union(enum) {
        int: i64,
        uint: u64,
        float: f64,
        boolean: bool,
    };

    /// Longest `text` result (an `f64` in exponent form is at most 24 bytes).
    pub const max_text_len = 32;

    pub fn int(key: []const u8, v: i64) Field {
        return .{ .key = key, .typed = .{ .int = v } };
    }
    pub fn uint(key: []const u8, v: u64) Field {
        return .{ .key = key, .typed = .{ .uint = v } };
    }
    pub fn float(key: []const u8, v: f64) Field {
        return .{ .key = key, .typed = .{ .float = v } };
    }
    pub fn boolean(key: []const u8, v: bool) Field {
        return .{ .key = key, .typed = .{ .boolean = v } };
    }

    /// The plain text of the value: `value` for an untyped field; decimal,
    /// `true`/`false`, a float as described above (`NaN`, `+Inf`, `-Inf`
    /// included) for a typed one, rendered into `buf`.
    pub fn text(self: Field, buf: *[max_text_len]u8) []const u8 {
        const t = self.typed orelse return self.value;
        return switch (t) {
            .int => |v| std.fmt.bufPrint(buf, "{d}", .{v}) catch unreachable,
            .uint => |v| std.fmt.bufPrint(buf, "{d}", .{v}) catch unreachable,
            .boolean => |v| if (v) "true" else "false",
            .float => |v| floatText(buf, v),
        };
    }
};

fn floatText(buf: *[Field.max_text_len]u8, v: f64) []const u8 {
    if (std.math.isNan(v)) return "NaN";
    if (std.math.isInf(v)) return if (v > 0) "+Inf" else "-Inf";
    const a = @abs(v);
    if (a != 0 and (a < 1e-6 or a >= 1e21)) return std.fmt.bufPrint(buf, "{e}", .{v}) catch unreachable;
    return std.fmt.bufPrint(buf, "{d}", .{v}) catch unreachable;
}

/// Write a field value as JSON: a string for untyped fields and for the
/// non-finite floats, otherwise the bare number or boolean.
fn writeJsonField(w: *std.Io.Writer, f: Field) std.Io.Writer.Error!void {
    var buf: [Field.max_text_len]u8 = undefined;
    const t = f.typed orelse return writeJsonString(w, f.value);
    const txt = f.text(&buf);
    switch (t) {
        .float => |v| if (!std.math.isFinite(v)) return writeJsonString(w, txt),
        else => {},
    }
    try w.writeAll(txt);
}

/// Longest key `Entry.extra` accepts.
pub const max_extra_key_len = 64;

/// True when `key` matches the `Field` key grammar `[A-Za-z0-9_.-]{1,64}`.
pub fn isValidExtraKey(key: []const u8) bool {
    if (key.len == 0 or key.len > max_extra_key_len) return false;
    for (key) |c| switch (c) {
        'A'...'Z', 'a'...'z', '0'...'9', '_', '.', '-' => {},
        else => return false,
    };
    return true;
}

/// The keys the JSON Lines and logfmt writers emit themselves. An extra field
/// whose key equals one of these (ASCII case-insensitively, so a reader that
/// folds case cannot be fooled either) is skipped.
const fixed_keys = [_][]const u8{
    "ts",         "remote_addr", "user",          "method",         "target",
    "protocol",   "status",      "request_bytes", "response_bytes", "latency_ns",
    "user_agent", "referer",     "request_id",    "trace_id",       "span_id",
};

/// The one rule for `Entry.extra`: field `i` is **skipped** (nothing of it is
/// written) when its key is not a valid key, equals a fixed key, or repeats
/// the key of an earlier field (first one wins). Skipping, not prefixing or
/// renaming: a caller bug shows up as a missing key, never as a forged or
/// shadowed one.
fn extraRenderable(extra: []const Field, i: usize) bool {
    const key = extra[i].key;
    if (!isValidExtraKey(key)) return false;
    for (fixed_keys) |fk| if (std.ascii.eqlIgnoreCase(key, fk)) return false;
    for (extra[0..i]) |earlier| if (std.ascii.eqlIgnoreCase(key, earlier.key)) return false;
    return true;
}

/// A fixed-size Bloom filter over the case-folded keys of the fields seen so
/// far, so the duplicate check of a record with many extras stays linear: a
/// key whose bit is clear cannot repeat an earlier one; only a set bit pays
/// the scan of `extraRenderable`. Below `bloom_threshold` fields the filter is
/// not consulted (the scan is cheaper than hashing).
const ExtraSeen = struct {
    const bloom_threshold = 16;
    bits: [64]u64,

    fn bit(key: []const u8) u12 {
        var h = std.hash.Wyhash.init(0);
        var chunk: [max_extra_key_len]u8 = undefined;
        const n = @min(key.len, chunk.len);
        for (key[0..n], chunk[0..n]) |c, *o| o.* = std.ascii.toLower(c);
        h.update(chunk[0..n]);
        return @truncate(h.final());
    }

    /// `extraRenderable(extra, i)` and record field `i`; call with `i` ascending from 0.
    fn renderable(self: *ExtraSeen, extra: []const Field, i: usize) bool {
        if (i < bloom_threshold) return extraRenderable(extra, i);
        const key = extra[i].key;
        const b = bit(key);
        const word = &self.bits[b >> 6];
        const mask = @as(u64, 1) << @truncate(b);
        const maybe_dup = word.* & mask != 0;
        word.* |= mask;
        if (!isValidExtraKey(key)) return false;
        for (fixed_keys) |fk| if (std.ascii.eqlIgnoreCase(key, fk)) return false;
        if (maybe_dup) for (extra[0..i]) |earlier| if (std.ascii.eqlIgnoreCase(key, earlier.key)) return false;
        return true;
    }

    /// Record the keys of the first `bloom_threshold` fields (the scan path does not).
    fn prime(self: *ExtraSeen, extra: []const Field) void {
        self.bits = @splat(0);
        for (extra[0..@min(extra.len, bloom_threshold)]) |f| {
            const b = bit(f.key);
            self.bits[b >> 6] |= @as(u64, 1) << @truncate(b);
        }
    }
};

/// The text of the first field of `extra` with exactly this key, if that field
/// is untyped. A **typed** field has no stored text, so it yields null here
/// (not an empty string); `extraText` renders both kinds.
pub fn extraValue(extra: []const Field, key: []const u8) ?[]const u8 {
    for (extra) |f| if (std.mem.eql(u8, f.key, key)) return if (f.typed == null) f.value else null;
    return null;
}

/// Like `extraValue`, but a typed field is rendered into `buf` (what
/// `LogFormat`'s `%{key}x` prints).
pub fn extraText(extra: []const Field, key: []const u8, buf: *[Field.max_text_len]u8) ?[]const u8 {
    for (extra) |f| if (std.mem.eql(u8, f.key, key)) return f.text(buf);
    return null;
}

/// Selects which `write*` function `write` dispatches to. Each format is
/// also directly callable (`writeJsonLines`/`writeLogfmt`/`writeCombined`)
/// when the caller already knows which one it wants.
pub const Format = enum { json_lines, logfmt, combined };

/// The thread-safe line writer over one shared `std.Io.Writer` — see
/// `sink.zig` and the module doc's "Writing lines from many threads".
pub const Sink = @import("sink.zig").Sink;

/// A non-blocking sibling of `Sink`: a bounded queue and one writer task,
/// `log` never waits and counts what it drops -- see `async_sink.zig`.
pub const AsyncSink = @import("async_sink.zig").AsyncSink;

/// A parsed Apache `mod_log_config`-style line template -- see `logformat.zig`.
pub const LogFormat = @import("logformat.zig").LogFormat;

/// The `router` middleware that logs every request to a `Sink` -- see
/// `middleware.zig`.
pub const Logger = @import("middleware.zig").Logger;

/// A size-rotated log file as a `std.Io.Writer` (phuslu/log `FileWriter`) --
/// see `filewriter.zig`.
pub const RotatingFile = @import("filewriter.zig").RotatingFile;

/// Emit `entry` in `format` to `w`. See `writeJsonLines`/`writeLogfmt`/
/// `writeCombined` for the exact shape of each.
pub fn write(entry: Entry, format: Format, w: *std.Io.Writer) std.Io.Writer.Error!void {
    switch (format) {
        .json_lines => try writeJsonLines(entry, w),
        .logfmt => try writeLogfmt(entry, w),
        .combined => try writeCombined(entry, w),
    }
}

// ── JSON Lines ───────────────────────────────────────────────────────────

/// One JSON object per line (LF-terminated), fixed key order, every field
/// present (absent optionals as JSON `null`).
///
/// Escaping: every string field goes through `writeJsonString` — RFC 8259
/// `"`/`\`/control-byte escaping (the same rule `std.json` itself expects
/// on the way back in) plus UTF-8 sanitization. A crafted value can
/// therefore never close its string early, inject a sibling key, or emit a
/// raw newline: the whole record — no matter what a field contains — stays
/// exactly one line and one JSON object, provably so by round-tripping it
/// through `std.json.parseFromSlice` (see the tests).
///
/// **Unconditionally parseable, and what that costs.** RFC 8259 requires a
/// JSON text to be UTF-8, so `writeJsonString` replaces each ill-formed
/// UTF-8 subsequence with U+FFFD rather than passing the bytes through. The
/// emitted line therefore parses for ANY input bytes whatsoever — that is
/// the module's guarantee and its fuzz oracle. In exchange the round trip
/// is byte-exact **for valid-UTF-8 input only**: a field carrying arbitrary
/// bytes comes back with U+FFFD where those bytes were, and the originals
/// are not recoverable from the JSON output. See `writeJsonString` for the
/// exact substitution policy, pinned byte-for-byte by its own tests.
pub fn writeJsonLines(entry: Entry, w: *std.Io.Writer) std.Io.Writer.Error!void {
    try w.print("{{\"ts\":{d},\"remote_addr\":", .{entry.timestamp_ns});
    try writeJsonOptString(w, entry.remote_addr);
    if (entry.user) |u| {
        try w.writeAll(",\"user\":");
        try writeJsonString(w, u);
    }
    try w.writeAll(",\"method\":");
    try writeJsonString(w, entry.method);
    try w.writeAll(",\"target\":");
    try writeJsonString(w, entry.target);
    try w.writeAll(",\"protocol\":");
    try writeJsonString(w, entry.protocol);
    try w.print(",\"status\":{d},\"request_bytes\":", .{entry.status});
    try writeJsonOptU64(w, entry.request_bytes);
    try w.writeAll(",\"response_bytes\":");
    try writeJsonOptU64(w, entry.response_bytes);
    try w.writeAll(",\"latency_ns\":");
    try writeJsonOptU64(w, entry.latency_ns);
    try w.writeAll(",\"user_agent\":");
    try writeJsonOptString(w, entry.user_agent);
    try w.writeAll(",\"referer\":");
    try writeJsonOptString(w, entry.referer);
    try w.writeAll(",\"request_id\":");
    try writeJsonOptString(w, entry.request_id);
    try w.writeAll(",\"trace_id\":");
    try writeJsonOptString(w, entry.trace_id);
    try w.writeAll(",\"span_id\":");
    try writeJsonOptString(w, entry.span_id);
    var seen: ExtraSeen = undefined; // only read once `extra` has more than `bloom_threshold` fields
    if (entry.extra.len > ExtraSeen.bloom_threshold) seen.prime(entry.extra);
    for (entry.extra, 0..) |f, i| {
        if (!seen.renderable(entry.extra, i)) continue;
        try w.print(",\"{s}\":", .{f.key});
        try writeJsonField(w, f);
    }
    try w.writeAll("}\n");
}

/// Write `s` as a double-quoted JSON string (RFC 8259 §7), sanitized so the
/// result is always a valid JSON string for **any** input bytes. The writer is
/// `jsontext.writeString` with its default options:
///
///  * `"` and `\` are backslash-escaped, `\b\t\n\f\r` get their named short
///    escapes, every other byte in `0x00-0x1F` becomes `\u00XX`. `0x7F` (DEL)
///    is not a JSON control character per RFC 8259 §7 and passes through.
///  * every **ill-formed UTF-8 subsequence** is replaced by U+FFFD, one per
///    maximal subpart (Unicode 16.0 §3.9; the WHATWG / `from_utf8_lossy`
///    behaviour, not Go's per-byte one). RFC 8259 requires a JSON text to be
///    UTF-8 and conforming parsers enforce it (`std.json` answers
///    `error.SyntaxError`), so passing such bytes through would let a client make
///    its own record unparseable — log evasion. See the module doc; the exact
///    policy and its proofs live in `jsontext`.
fn writeJsonString(w: *std.Io.Writer, s: []const u8) std.Io.Writer.Error!void {
    jsontext.writeString(w, s, .{}) catch |e| switch (e) {
        error.WriteFailed => return error.WriteFailed,
        // Only `.invalid_utf8 = .reject` returns it; the default is `.replace`.
        error.InvalidUtf8 => unreachable,
    };
}

fn writeJsonOptString(w: *std.Io.Writer, s: ?[]const u8) std.Io.Writer.Error!void {
    if (s) |v| try writeJsonString(w, v) else try w.writeAll("null");
}

fn writeJsonOptU64(w: *std.Io.Writer, v: ?u64) std.Io.Writer.Error!void {
    if (v) |x| try w.print("{d}", .{x}) else try w.writeAll("null");
}

// ── logfmt ───────────────────────────────────────────────────────────────

/// `key=value` pairs, space-separated, LF-terminated. Fixed key order
/// matching `writeJsonLines`; absent optionals **omit** the key entirely
/// (the logfmt convention — there is no `null`).
///
/// Escaping: a value is quoted only when it needs to be — it contains a
/// space, tab, `"`, `=`, backslash, a control byte, or is empty
/// (`logfmtNeedsQuote`). When quoted, `"`/`\` are backslash-escaped, `\n`/
/// `\r`/`\t` get their short escapes, and any other control byte becomes
/// `\u00HH` -- the JSON-style escape go-logfmt, the de-facto reference
/// reader, decodes. (It used to be `\xHH`, which go-logfmt refuses as an
/// invalid quoted value: one control byte in a field made the whole line
/// unreadable -- the go-logfmt oracle, `json_oracle_test.zig`, 2026-10-05.)
/// Because *every* character that would ever need escaping is also
/// exactly the trigger set for quoting, an unquoted value is guaranteed
/// escape-free passthrough (a benign `GET`, a plain path) while anything
/// containing a quote, an `=` (which could otherwise read as a second
/// key=value pair), or a raw newline (which would otherwise forge a
/// second log line) is always wrapped and neutralized.
pub fn writeLogfmt(entry: Entry, w: *std.Io.Writer) std.Io.Writer.Error!void {
    try w.print("ts={d}", .{entry.timestamp_ns});
    if (entry.remote_addr) |v| {
        try w.writeAll(" remote_addr=");
        try writeLogfmtValue(w, v, .{});
    }
    if (entry.user) |v| {
        try w.writeAll(" user=");
        try writeLogfmtValue(w, v, .{});
    }
    try w.writeAll(" method=");
    try writeLogfmtValue(w, entry.method, .{});
    try w.writeAll(" target=");
    try writeLogfmtValue(w, entry.target, .{});
    try w.writeAll(" protocol=");
    try writeLogfmtValue(w, entry.protocol, .{});
    try w.print(" status={d}", .{entry.status});
    if (entry.request_bytes) |v| try w.print(" request_bytes={d}", .{v});
    if (entry.response_bytes) |v| try w.print(" response_bytes={d}", .{v});
    if (entry.latency_ns) |v| try w.print(" latency_ns={d}", .{v});
    if (entry.user_agent) |v| {
        try w.writeAll(" user_agent=");
        try writeLogfmtValue(w, v, .{});
    }
    if (entry.referer) |v| {
        try w.writeAll(" referer=");
        try writeLogfmtValue(w, v, .{});
    }
    if (entry.request_id) |v| {
        try w.writeAll(" request_id=");
        try writeLogfmtValue(w, v, .{});
    }
    if (entry.trace_id) |v| {
        try w.writeAll(" trace_id=");
        try writeLogfmtValue(w, v, .{});
    }
    if (entry.span_id) |v| {
        try w.writeAll(" span_id=");
        try writeLogfmtValue(w, v, .{});
    }
    var seen: ExtraSeen = undefined; // only read once `extra` has more than `bloom_threshold` fields
    if (entry.extra.len > ExtraSeen.bloom_threshold) seen.prime(entry.extra);
    for (entry.extra, 0..) |f, i| {
        if (!seen.renderable(entry.extra, i)) continue;
        try w.print(" {s}=", .{f.key});
        var tb: [Field.max_text_len]u8 = undefined;
        try writeLogfmtValue(w, f.text(&tb), .{});
    }
    try w.writeByte('\n');
}

/// True when `s` must be quoted in a logfmt value: contains a byte from the
/// trigger set (space/tab/`"`/`=`/backslash/any control byte; with
/// `.hex_x` also every byte >= 0x80, which that mode escapes). Kept in exact
/// lockstep with the escape set in `writeLogfmtValue` — see that function's
/// doc. The empty value is handled by the caller (it checks the total length).
fn logfmtNeedsQuote(s: []const u8, escape: LogfmtValueOptions.Escape) bool {
    for (s) |c| switch (c) {
        ' ', '"', '=', '\\', 0x00...0x1F, 0x7F => return true,
        0x80...0xFF => if (escape == .hex_x) return true,
        else => {},
    };
    return false;
}

/// Options for `writeLogfmtValue`.
pub const LogfmtValueOptions = struct {
    pub const Quote = enum {
        /// Quote only a value that needs it (empty, or holding a trigger byte).
        when_needed,
        /// Always write the value in double quotes.
        always,
    };
    pub const Escape = enum {
        /// `\n`/`\r`/`\t` as such, other control bytes (0x00-0x1F, 0x7F) as
        /// `\u00HH`; bytes >= 0x80 pass through unchanged.
        json_u,
        /// Every byte outside printable ASCII (0x20..0x7e) as `\xNN` (two
        /// lower-case hex digits; this includes `\n`, `\r`, `\t`, DEL and all
        /// bytes >= 0x80), so the output is pure printable ASCII. `"` and `\`
        /// stay `\"` and `\\` in both modes.
        hex_x,
    };

    /// Write at most this many bytes of the value (cut BEFORE quoting and
    /// escaping, byte-wise: logfmt is a byte-oriented format, so a multi-byte
    /// UTF-8 sequence may be cut). A value cut to zero bytes (and no
    /// `cut_marker`) is the empty value `""`. null: no limit.
    max_len: ?usize = null,
    /// Quoting policy (default: only when needed).
    quote: Quote = .when_needed,
    /// Escape style inside the quotes (default: `\u00HH`).
    escape: Escape = .json_u,
    /// Appended to the value when `max_len` actually cut it (not when the
    /// value fits). It is part of the value: it goes through the same
    /// quoting decision and escaping, and counts as value bytes. The
    /// pre-escape size of the value is therefore `<= max_len + marker.len`.
    /// null: no marker.
    cut_marker: ?[]const u8 = null,
};

/// Write one logfmt VALUE with this module's quoting and escaping, for
/// lines that are not HTTP entries (consumer request 2026-11-15).
///
/// With the default options a value with no byte needing escape is written
/// verbatim; an empty one, or one holding a space, tab, `"`, `=`, backslash
/// or any control byte, is written in double quotes with `"` and `\`
/// backslash-escaped, `\n`/`\r`/`\t` as such and every other control byte
/// (0x00-0x1F, 0x7F) as `\u00HH`. Bytes >= 0x80 pass through unchanged. The
/// result is therefore always a single token with no raw newline: it cannot
/// forge a second line or a second pair. `options.max_len` truncates first
/// (then `options.cut_marker` is appended if a cut happened);
/// `options.quote = .always` quotes every value; `options.escape = .hex_x`
/// switches the escape style to pure printable ASCII (see `LogfmtValueOptions`).
pub fn writeLogfmtValue(w: *std.Io.Writer, s: []const u8, options: LogfmtValueOptions) std.Io.Writer.Error!void {
    const cut = if (options.max_len) |m| m < s.len else false;
    const v = if (options.max_len) |m| s[0..@min(m, s.len)] else s;
    const marker: []const u8 = if (cut) (options.cut_marker orelse "") else "";
    const quoted = options.quote == .always or v.len + marker.len == 0 or
        logfmtNeedsQuote(v, options.escape) or logfmtNeedsQuote(marker, options.escape);
    if (!quoted) {
        // No byte needs escaping (that's exactly what `logfmtNeedsQuote`
        // just proved) — verbatim passthrough.
        try w.writeAll(v);
        return w.writeAll(marker);
    }
    try w.writeByte('"');
    for ([2][]const u8{ v, marker }) |part| for (part) |c| switch (c) {
        '"' => try w.writeAll("\\\""),
        '\\' => try w.writeAll("\\\\"),
        else => switch (options.escape) {
            .json_u => switch (c) {
                '\n' => try w.writeAll("\\n"),
                '\r' => try w.writeAll("\\r"),
                '\t' => try w.writeAll("\\t"),
                0x00...0x08, 0x0B, 0x0C, 0x0E...0x1F, 0x7F => try w.print("\\u{x:0>4}", .{c}),
                else => try w.writeByte(c),
            },
            .hex_x => switch (c) {
                0x20...0x7E => try w.writeByte(c),
                else => try w.print("\\x{x:0>2}", .{c}),
            },
        },
    };
    try w.writeByte('"');
}

// ── Apache/NGINX Combined Log Format ────────────────────────────────────

/// `%h %l %u %t "%r" %>s %b "%{Referer}i" "%{User-Agent}i"\n`.
///
/// `%l` (identity, RFC 1413) is always `-`. `%u` is `Entry.user`, or `-`
/// when null. It is an UNQUOTED field, so beside the escaping below every
/// Combined delimiter in it -- space, `"`, `[`, `]` -- is hex-escaped (a raw
/// space would shift every later field, a quote or bracket would give a
/// reader a false start of `"%r"` or `[%t]`), and an empty user is written
/// `""`, as Apache does. `%h` (`hostOnly(remote_addr)`) is unquoted too and
/// gets the same delimiters escaped; it is `-` when absent or empty. Inside
/// `[%t]` a `]` in `time_formatted` is hex-escaped. `%b` is `-` when `response_bytes` is null, the
/// decimal count otherwise (0 prints as `0`, matching real servers).
/// Referer/User-Agent print the literal `"-"` when absent, matching
/// `mod_log_config`'s own behavior for a missing header on a quoted field.
///
/// Escaping (`ap_escape_logitem` rule, applied to every field — not just
/// the quoted ones, so even `%h`/`%t` can't inject a raw control byte):
/// `"` and `\` are backslash-escaped, every other control byte (0x00–0x1F,
/// 0x7F — this includes `\n`/`\r`) becomes `\xHH`. A quote can therefore
/// never close a quoted field early, and a newline can never start a
/// second line — the record stays exactly one line no matter what the
/// caller's method/target/protocol/referer/user-agent/remote_addr contain.
pub fn writeCombined(entry: Entry, w: *std.Io.Writer) std.Io.Writer.Error!void {
    try writeClfHost(w, entry.remote_addr);
    try w.writeAll(" - ");
    try writeClfUser(w, entry.user);
    try w.writeAll(" [");
    try writeClfTime(w, entry);
    try w.writeAll("] \"");
    try writeClfEscaped(w, entry.method);
    try w.writeByte(' ');
    try writeClfEscaped(w, entry.target);
    try w.writeByte(' ');
    try writeClfEscaped(w, entry.protocol);
    try w.print("\" {d} ", .{entry.status});
    if (entry.response_bytes) |b| try w.print("{d}", .{b}) else try w.writeByte('-');
    try w.writeAll(" \"");
    if (entry.referer) |r| try writeClfEscaped(w, r) else try w.writeByte('-');
    try w.writeAll("\" \"");
    if (entry.user_agent) |u| try writeClfEscaped(w, u) else try w.writeByte('-');
    try w.writeAll("\"\n");
}

/// Combined's `%u`: `-` for null, `""` for empty, else the user with every
/// Combined delimiter hex-escaped (see `writeCombined`). Shared with `LogFormat`.
pub fn writeClfUser(w: *std.Io.Writer, user: ?[]const u8) std.Io.Writer.Error!void {
    const u = user orelse return w.writeByte('-');
    if (u.len == 0) try w.writeAll("\"\"");
    try writeClfUnquoted(w, u, " \"[]");
}

/// Combined's `%h`: `hostOnly(addr)`, `-` when that is absent or empty (as
/// Apache), else with the same delimiters as `%u` hex-escaped -- a
/// hand-built `remote_addr` holding a space must not shift the fields after
/// it. Shared with `LogFormat`.
pub fn writeClfHost(w: *std.Io.Writer, addr: ?[]const u8) std.Io.Writer.Error!void {
    const h = hostOnly(addr orelse "");
    if (h.len == 0) return w.writeByte('-');
    try writeClfUnquoted(w, h, " \"[]");
}

/// What goes between Combined's `[` and `]` (`%t`): `time_formatted` with
/// `]` hex-escaped as well, or the raw nanosecond timestamp. Shared with
/// `LogFormat`.
pub fn writeClfTime(w: *std.Io.Writer, entry: Entry) std.Io.Writer.Error!void {
    if (entry.time_formatted) |t| try writeClfUnquoted(w, t, "]") else try w.print("{d}", .{entry.timestamp_ns});
}

/// An unquoted Combined slot: the Combined escaper, plus every byte in
/// `delims` hex-escaped (not backslash-escaped: a literal `\]` still holds
/// the raw `]` a bracket-matching reader looks for), so no value can close
/// its slot early.
fn writeClfUnquoted(w: *std.Io.Writer, s: []const u8, comptime delims: []const u8) std.Io.Writer.Error!void {
    for (s) |c| {
        if (std.mem.findScalar(u8, delims, c) != null) try w.print("\\x{x:0>2}", .{c}) else try writeClfEscaped(w, &.{c});
    }
}

/// Combined's `%h` is the remote *host* — never `host:port`. `remote_addr`
/// carries the full peer address (`entryFromRequest` formats an
/// `IpAddress`, which includes the port), so the port is stripped here and
/// only here: the JSON/logfmt formats keep the address verbatim, where a
/// structured consumer wants the port.
///
/// Real Combined-format consumers reject a port in this slot outright —
/// goaccess 1.10.2 fails the whole line with `Token '192.0.2.1:54321'
/// doesn't match specifier '%h'`. IPv6 is logged bare (`::1`), matching
/// Apache, so the `[…]` brackets go too.
pub fn hostOnly(addr: []const u8) []const u8 {
    if (addr.len != 0 and addr[0] == '[') {
        // `[::1]:8080` / `[::1]` → `::1`
        if (std.mem.findScalar(u8, addr, ']')) |close| return addr[1..close];
        return addr;
    }
    // A bare IPv6 literal has several colons and no port — leave it alone.
    if (std.mem.count(u8, addr, ":") > 1) return addr;
    if (std.mem.findScalarLast(u8, addr, ':')) |colon| return addr[0..colon];
    return addr;
}

/// The Combined escaper (`ap_escape_logitem`'s rule), for the quoted fields;
/// the unquoted slots add their own delimiters (`writeClfUnquoted`). Shared
/// with `LogFormat`.
pub fn writeClfEscaped(w: *std.Io.Writer, s: []const u8) std.Io.Writer.Error!void {
    for (s) |c| switch (c) {
        '"' => try w.writeAll("\\\""),
        '\\' => try w.writeAll("\\\\"),
        // `]` is not escaped here: inside quotes it closes nothing, and
        // Apache keeps it (`/q?a[]=1` stays as sent). Only `[%t]` needs it
        // (`writeClfTime`; until 2026-10-25 every field hex-escaped it).
        0x00...0x1F, 0x7F => try w.print("\\x{x:0>2}", .{c}),
        else => try w.writeByte(c),
    };
}

// ── http request/response → Entry helper ────────────────────────────────

/// Options for `entryFromRequest` — everything the live `http.Server`
/// types cannot supply themselves (time, latency, correlation id) or that
/// the caller may want to override.
pub const FromRequestOptions = struct {
    /// Caller-supplied timestamp, ns since the Unix epoch — see the
    /// module doc's "Time contract". Required: this module never reads
    /// the clock.
    timestamp_ns: i64,
    /// Preformatted time string for Combined's `[%t]` — see
    /// `Entry.time_formatted`.
    time_formatted: ?[]const u8 = null,
    /// Request→response latency, if the caller timed it.
    latency_ns: ?u64 = null,
    /// Override for the request body byte count. Defaults to the
    /// request's declared `Content-Length` (null when chunked/absent —
    /// this module never drains the body to count it).
    request_bytes: ?u64 = null,
    /// Correlation / request id, e.g. from the `requestid` module.
    request_id: ?[]const u8 = null,
    /// W3C trace-id (32 hex), e.g. a `tracecontext`-validated slice of the
    /// incoming traceparent. See `Entry.trace_id`.
    trace_id: ?[]const u8 = null,
    /// The requesting span's id (16 hex). See `Entry.span_id`.
    span_id: ?[]const u8 = null,
    /// The authenticated caller, if the server knows one. See `Entry.user`.
    user: ?[]const u8 = null,
    /// Extra fields, borrowed. See `Entry.extra`.
    extra: []const Field = &.{},
    /// Response headers, borrowed. See `Entry.response_headers`.
    response_headers: []const Field = &.{},
    /// Request headers, borrowed. See `Entry.request_headers`.
    request_headers: []const Field = &.{},
};

/// Build an `Entry` from a served request + its response writer, pulling
/// method/target/protocol/status/User-Agent/Referer/peer address
/// automatically. Zero allocation: `addr_buf` is caller-supplied scratch
/// the peer address is formatted into (the returned `Entry.remote_addr`
/// borrows it) — 64 bytes comfortably covers the longest `IpAddress`
/// textual form (`"[xxxx:xxxx:xxxx:xxxx:xxxx:xxxx:xxxx:xxxx]:65535"`, 47
/// bytes). `addr_buf` must outlive the returned `Entry`.
///
/// `response_bytes` is `ResponseWriter.bodyBytesSent`: body octets on the
/// wire after any content coding, without chunk framing (`%b`) — exact for
/// a buffered, declared-length, chunked, until-close or compressed body
/// (the streamed ones counted since 2026-09-28; they used to log `-`), `0`
/// for HEAD/204/304 (`.discard`).
pub fn entryFromRequest(
    req: *const http.Server.Request,
    res: *const http.Server.ResponseWriter,
    addr_buf: []u8,
    opts: FromRequestOptions,
) Entry {
    var entry: Entry = .{
        .timestamp_ns = opts.timestamp_ns,
        .time_formatted = opts.time_formatted,
        .method = req.methodName(),
        .target = req.target,
        .protocol = switch (req.protocol) {
            .h3 => "HTTP/3.0",
            .h2 => "HTTP/2.0",
            .h1 => if (req.head.http1_0) "HTTP/1.0" else "HTTP/1.1",
        },
        .status = res.status,
        .request_bytes = opts.request_bytes orelse req.head.content_length,
        .response_bytes = responseBytesOf(res),
        .latency_ns = opts.latency_ns,
        .user_agent = req.header("User-Agent"),
        .referer = req.header("Referer"),
        .request_id = opts.request_id,
        .trace_id = opts.trace_id,
        .span_id = opts.span_id,
        .user = opts.user,
        .extra = opts.extra,
        .response_headers = opts.response_headers,
        .request_headers = opts.request_headers,
    };
    if (req.peerAddress()) |p| {
        var w: std.Io.Writer = .fixed(addr_buf);
        w.print("{f}", .{p}) catch {
            // addr_buf too small: leave remote_addr null rather than a
            // truncated/garbage address.
            return entry;
        };
        entry.remote_addr = w.buffered();
    }
    return entry;
}

/// See `entryFromRequest`'s doc for the exact contract.
fn responseBytesOf(res: *const http.Server.ResponseWriter) ?u64 {
    return res.bodyBytesSent();
}

// ── tests ────────────────────────────────────────────────────────────────

const testing = std.testing;

test "logfmt: a value holding DEL (0x7F) is quoted and the byte hex-escaped" {
    // `writeLogfmt` doc: a value is quoted when it holds "a control byte",
    // and `logfmtNeedsQuote` must stay in lockstep with the escape set in
    // `writeLogfmtValue`, which escapes 0x7F as `\x7f` (DEL is a control
    // character, C0/DEL, as in the Combined format's `ap_escape_logitem`).
    // Mutation 2026-10-04: leaving DEL out of the trigger set survived; the
    // raw byte then went out unquoted and unescaped.
    var buf: [1024]u8 = undefined;
    var w: std.Io.Writer = .fixed(&buf);
    var e = sampleEntry();
    e.method = "GE\x7fT";
    try writeLogfmt(e, &w);
    try testing.expect(std.mem.find(u8, w.buffered(), " method=\"GE\\u007fT\" ") != null);
    try testing.expect(std.mem.findScalar(u8, w.buffered(), 0x7f) == null);
}

fn sampleEntry() Entry {
    return .{
        .timestamp_ns = 1734000000000000000,
        .time_formatted = "22/Jul/2026:10:00:00 +0000",
        .remote_addr = "192.0.2.1:54321",
        .method = "GET",
        .target = "/status?x=1",
        .protocol = "HTTP/1.1",
        .status = 200,
        .request_bytes = 0,
        .response_bytes = 512,
        .latency_ns = 1500000,
        .user_agent = "curl/8.0",
        .referer = "https://example.org/",
        .request_id = "req-abc-123",
        .trace_id = "0af7651916cd43dd8448eb211c80319c",
        .span_id = "b7ad6b7169203331",
    };
}

test "writeJsonLines: byte-exact golden for a representative entry" {
    var buf: [512]u8 = undefined;
    var w: std.Io.Writer = .fixed(&buf);
    try writeJsonLines(sampleEntry(), &w);
    try testing.expectEqualStrings(
        "{\"ts\":1734000000000000000,\"remote_addr\":\"192.0.2.1:54321\"," ++
            "\"method\":\"GET\",\"target\":\"/status?x=1\",\"protocol\":\"HTTP/1.1\"," ++
            "\"status\":200,\"request_bytes\":0,\"response_bytes\":512," ++
            "\"latency_ns\":1500000,\"user_agent\":\"curl/8.0\"," ++
            "\"referer\":\"https://example.org/\",\"request_id\":\"req-abc-123\"," ++
            "\"trace_id\":\"0af7651916cd43dd8448eb211c80319c\"," ++
            "\"span_id\":\"b7ad6b7169203331\"}\n",
        w.buffered(),
    );
}

test "writeLogfmt: byte-exact golden for a representative entry" {
    var buf: [512]u8 = undefined;
    var w: std.Io.Writer = .fixed(&buf);
    try writeLogfmt(sampleEntry(), &w);
    try testing.expectEqualStrings(
        "ts=1734000000000000000 remote_addr=192.0.2.1:54321 method=GET " ++
            "target=\"/status?x=1\" protocol=HTTP/1.1 status=200 request_bytes=0 " ++
            "response_bytes=512 latency_ns=1500000 user_agent=curl/8.0 " ++
            "referer=https://example.org/ request_id=req-abc-123 " ++
            "trace_id=0af7651916cd43dd8448eb211c80319c span_id=b7ad6b7169203331\n",
        w.buffered(),
    );
}

test "writeCombined: byte-exact golden for a representative entry" {
    var buf: [512]u8 = undefined;
    var w: std.Io.Writer = .fixed(&buf);
    try writeCombined(sampleEntry(), &w);
    try testing.expectEqualStrings(
        "192.0.2.1 - - [22/Jul/2026:10:00:00 +0000] \"GET /status?x=1 HTTP/1.1\" " ++
            "200 512 \"https://example.org/\" \"curl/8.0\"\n",
        w.buffered(),
    );
}

test "writeCombined: null timestamp fallback prints raw ns inside the brackets" {
    var buf: [256]u8 = undefined;
    var w: std.Io.Writer = .fixed(&buf);
    var entry = sampleEntry();
    entry.time_formatted = null;
    try writeCombined(entry, &w);
    try testing.expect(std.mem.find(u8, w.buffered(), "[1734000000000000000]") != null);
}

test "combined: response_bytes of exactly 0 prints the digit '0', not the '-' absent-marker" {
    var buf: [512]u8 = undefined;
    var w: std.Io.Writer = .fixed(&buf);
    var entry = sampleEntry();
    entry.response_bytes = 0;
    try writeCombined(entry, &w);
    const out = w.buffered();
    try testing.expect(std.mem.find(u8, out, "\" 200 0 \"") != null);
}

test "write: enum dispatch matches the dedicated per-format functions" {
    inline for ([_]Format{ .json_lines, .logfmt, .combined }) |fmt| {
        var direct_buf: [512]u8 = undefined;
        var dispatch_buf: [512]u8 = undefined;
        var direct: std.Io.Writer = .fixed(&direct_buf);
        var dispatch: std.Io.Writer = .fixed(&dispatch_buf);
        switch (fmt) {
            .json_lines => try writeJsonLines(sampleEntry(), &direct),
            .logfmt => try writeLogfmt(sampleEntry(), &direct),
            .combined => try writeCombined(sampleEntry(), &direct),
        }
        try write(sampleEntry(), fmt, &dispatch);
        try testing.expectEqualStrings(direct.buffered(), dispatch.buffered());
    }
}

test "missing optional fields: JSON emits null, logfmt omits the key, combined uses '-'" {
    const entry: Entry = .{
        .timestamp_ns = 1,
        .method = "GET",
        .target = "/",
        .status = 204,
        // remote_addr, request_bytes, response_bytes, latency_ns,
        // user_agent, referer, request_id all left null.
    };

    var jbuf: [512]u8 = undefined;
    var jw: std.Io.Writer = .fixed(&jbuf);
    try writeJsonLines(entry, &jw);
    try testing.expectEqualStrings(
        "{\"ts\":1,\"remote_addr\":null,\"method\":\"GET\",\"target\":\"/\"," ++
            "\"protocol\":\"HTTP/1.1\",\"status\":204,\"request_bytes\":null," ++
            "\"response_bytes\":null,\"latency_ns\":null,\"user_agent\":null," ++
            "\"referer\":null,\"request_id\":null,\"trace_id\":null,\"span_id\":null}\n",
        jw.buffered(),
    );

    var lbuf: [256]u8 = undefined;
    var lw: std.Io.Writer = .fixed(&lbuf);
    try writeLogfmt(entry, &lw);
    try testing.expectEqualStrings("ts=1 method=GET target=/ protocol=HTTP/1.1 status=204\n", lw.buffered());

    var cbuf: [256]u8 = undefined;
    var cw: std.Io.Writer = .fixed(&cbuf);
    try writeCombined(entry, &cw);
    try testing.expectEqualStrings("- - - [1] \"GET / HTTP/1.1\" 204 - \"-\" \"-\"\n", cw.buffered());
}

test "user: %u in Combined, a user key in JSON Lines and logfmt" {
    var entry = sampleEntry();
    entry.user = "svc-billing";

    var jbuf: [512]u8 = undefined;
    var jw: std.Io.Writer = .fixed(&jbuf);
    try writeJsonLines(entry, &jw);
    const parsed = try std.json.parseFromSlice(std.json.Value, testing.allocator, jw.buffered(), .{});
    defer parsed.deinit();
    try testing.expectEqualStrings("svc-billing", parsed.value.object.get("user").?.string);

    var lbuf: [512]u8 = undefined;
    var lw: std.Io.Writer = .fixed(&lbuf);
    try writeLogfmt(entry, &lw);
    try testing.expect(std.mem.find(u8, lw.buffered(), " remote_addr=192.0.2.1:54321 user=svc-billing method=GET ") != null);

    var cbuf: [512]u8 = undefined;
    var cw: std.Io.Writer = .fixed(&cbuf);
    try writeCombined(entry, &cw);
    try testing.expect(std.mem.startsWith(u8, cw.buffered(), "192.0.2.1 - svc-billing [22/Jul/2026:10:00:00 +0000] \"GET "));

    // Empty: Apache's `""`, so the field is still there to count.
    entry.user = "";
    cw = .fixed(&cbuf);
    try writeCombined(entry, &cw);
    try testing.expect(std.mem.startsWith(u8, cw.buffered(), "192.0.2.1 - \"\" [22/Jul"));
}

test "user: null writes what the formats wrote before the field existed" {
    const entry = sampleEntry(); // user null
    var jbuf: [512]u8 = undefined;
    var jw: std.Io.Writer = .fixed(&jbuf);
    try writeJsonLines(entry, &jw);
    try testing.expect(std.mem.find(u8, jw.buffered(), "\"user\"") == null);
    var lbuf: [512]u8 = undefined;
    var lw: std.Io.Writer = .fixed(&lbuf);
    try writeLogfmt(entry, &lw);
    try testing.expect(std.mem.find(u8, lw.buffered(), " user=") == null);
    var cbuf: [512]u8 = undefined;
    var cw: std.Io.Writer = .fixed(&cbuf);
    try writeCombined(entry, &cw);
    try testing.expect(std.mem.startsWith(u8, cw.buffered(), "192.0.2.1 - - [22/Jul"));
}

test "user: a crafted user cannot add a field or a line to a Combined record" {
    var entry = sampleEntry();
    entry.user = "a b \"c\" [d] \r\nforged - - [1] \"GET / HTTP/1.1\" 200 0";
    var buf: [1024]u8 = undefined;
    var w: std.Io.Writer = .fixed(&buf);
    try writeCombined(entry, &w);
    const out = w.buffered();
    try testing.expectEqual(@as(usize, 1), std.mem.count(u8, out, "\n"));
    // `%h %l %u [` -- the user is still exactly the third space-separated field.
    var it = std.mem.splitScalar(u8, out, ' ');
    _ = it.next(); // %h
    try testing.expectEqualStrings("-", it.next().?); // %l
    const u = it.next().?;
    try testing.expect(std.mem.findAny(u8, u, " \r\n\"[]") == null);
    try testing.expect(std.mem.startsWith(u8, it.next().?, "[22/Jul/2026"));

    // And the JSON record carries it back byte for byte.
    w = .fixed(&buf);
    try writeJsonLines(entry, &w);
    const parsed = try std.json.parseFromSlice(std.json.Value, testing.allocator, w.buffered(), .{});
    defer parsed.deinit();
    try testing.expectEqualStrings(entry.user.?, parsed.value.object.get("user").?.string);
}

// ── log-injection teeth ──────────────────────────────────────────────────
//
// One shared adversarial payload exercised as method/target/user_agent/
// referer across every format: a quote (breakout attempt), CR+LF (line-
// forge attempt), braces (JSON-structure-confusion attempt), a fake
// `logfmt` key=value pair, and a spread of control bytes including DEL.

const evil_payload = "evil\"\r\n{fake}=1 status=200\x01\x1f\x7f";

test "JSON: injection payload stays one record, round-trips byte-exact through std.json" {
    var buf: [1024]u8 = undefined;
    var w: std.Io.Writer = .fixed(&buf);
    var entry = sampleEntry();
    entry.user_agent = evil_payload;
    entry.target = evil_payload;
    entry.method = evil_payload;
    try writeJsonLines(entry, &w);
    const out = w.buffered();

    // Exactly one newline: the record terminator. No forged second line.
    try testing.expectEqual(@as(usize, 1), std.mem.count(u8, out, "\n"));
    // No raw control byte reached the wire. (0x7F/DEL is not a JSON
    // "control character" per RFC 8259 §7 — 0x00-0x1F only — so it is
    // legitimately allowed to pass through unescaped; it cannot break the
    // string or the line either way.)
    for ([_]u8{ 0x00, 0x01, 0x0D, 0x1F }) |b| {
        try testing.expect(std.mem.findScalar(u8, out, b) == null);
    }

    // Structural validity + exact field round-trip via std.json.
    const without_nl = out[0 .. out.len - 1];
    var parsed = try std.json.parseFromSlice(std.json.Value, testing.allocator, without_nl, .{});
    defer parsed.deinit();
    const obj = parsed.value.object;
    try testing.expectEqualStrings(evil_payload, obj.get("user_agent").?.string);
    try testing.expectEqualStrings(evil_payload, obj.get("target").?.string);
    try testing.expectEqualStrings(evil_payload, obj.get("method").?.string);
}

test "JSON: benign field passes through unchanged (positive control)" {
    var buf: [512]u8 = undefined;
    var w: std.Io.Writer = .fixed(&buf);
    var entry = sampleEntry();
    entry.user_agent = "Mozilla/5.0 (X11; Linux x86_64)";
    try writeJsonLines(entry, &w);
    try testing.expect(std.mem.find(u8, w.buffered(), "\"user_agent\":\"Mozilla/5.0 (X11; Linux x86_64)\"") != null);
}

test "logfmt: injection payload is quoted+escaped, one record, no fake pair, no raw control bytes" {
    var buf: [1024]u8 = undefined;
    var w: std.Io.Writer = .fixed(&buf);
    var entry = sampleEntry();
    entry.user_agent = evil_payload;
    entry.referer = evil_payload;
    try writeLogfmt(entry, &w);
    const out = w.buffered();

    try testing.expectEqual(@as(usize, 1), std.mem.count(u8, out, "\n"));
    try testing.expect(std.mem.findScalar(u8, out, '\r') == null);
    for ([_]u8{ 0x01, 0x1F, 0x7F }) |b| {
        try testing.expect(std.mem.findScalar(u8, out, b) == null);
    }
    // The embedded quote is backslash-escaped (`\"`, not a bare `"`), so it
    // can never close the quoted value early and let `{fake}=1` or
    // `status=200` read as a sibling top-level key=value pair.
    try testing.expect(std.mem.find(u8, out, "user_agent=\"evil\\\"") != null);
    try testing.expect(std.mem.find(u8, out, "referer=\"evil\\\"") != null);
}

test "logfmt: benign field is unquoted verbatim (positive control)" {
    var buf: [320]u8 = undefined;
    var w: std.Io.Writer = .fixed(&buf);
    var entry = sampleEntry();
    entry.user_agent = "curl/8.0";
    try writeLogfmt(entry, &w);
    try testing.expect(std.mem.find(u8, w.buffered(), " user_agent=curl/8.0 ") != null);
}

test "logfmt: a value containing only '=' is quoted (no ambiguous bare key=value split)" {
    var buf: [128]u8 = undefined;
    var w: std.Io.Writer = .fixed(&buf);
    try writeLogfmtValue(&w, "a=b", .{});
    try testing.expectEqualStrings("\"a=b\"", w.buffered());
}

test "logfmt: an empty value is quoted (an unquoted empty value would vanish, misreading as an absent key)" {
    var buf: [16]u8 = undefined;
    var w: std.Io.Writer = .fixed(&buf);
    try writeLogfmtValue(&w, "", .{});
    try testing.expectEqualStrings("\"\"", w.buffered());
}

test "logfmt: control bytes escape to their own exact \\u00HH value, not just 'something'" {
    var buf: [64]u8 = undefined;
    var w: std.Io.Writer = .fixed(&buf);
    try writeLogfmtValue(&w, "\x01\x1f\x7f", .{});
    try testing.expectEqualStrings("\"\\u0001\\u001f\\u007f\"", w.buffered());
}

test "writeLogfmtValue: public, default options keep the verbatim/quoted/escaped behaviour" {
    var buf: [128]u8 = undefined;
    var w: std.Io.Writer = .fixed(&buf);
    try writeLogfmtValue(&w, "plain", .{});
    try testing.expectEqualStrings("plain", w.buffered());
    w = .fixed(&buf);
    try writeLogfmtValue(&w, "a \"b\\c\"\n\t\x00", .{});
    try testing.expectEqualStrings("\"a \\\"b\\\\c\\\"\\n\\t\\u0000\"", w.buffered());
}

test "writeLogfmtValue: max_len cuts before quoting and escaping" {
    var buf: [128]u8 = undefined;
    var w: std.Io.Writer = .fixed(&buf);
    // Cut inside a plain value: no quoting needed any more.
    try writeLogfmtValue(&w, "abcdef", .{ .max_len = 3 });
    try testing.expectEqualStrings("abc", w.buffered());
    // The cut drops the byte that would have forced quoting.
    w = .fixed(&buf);
    try writeLogfmtValue(&w, "abc def", .{ .max_len = 3 });
    try testing.expectEqualStrings("abc", w.buffered());
    // ... and keeps one that still does.
    w = .fixed(&buf);
    try writeLogfmtValue(&w, "ab c", .{ .max_len = 3 });
    try testing.expectEqualStrings("\"ab \"", w.buffered());
    // max_len counts raw bytes, not escaped bytes: 2 quotes -> 4 escaped bytes.
    w = .fixed(&buf);
    try writeLogfmtValue(&w, "\"\"\"\"", .{ .max_len = 2 });
    try testing.expectEqualStrings("\"\\\"\\\"\"", w.buffered());
    // Zero: the empty value; a limit above the length changes nothing.
    w = .fixed(&buf);
    try writeLogfmtValue(&w, "abc", .{ .max_len = 0 });
    try testing.expectEqualStrings("\"\"", w.buffered());
    w = .fixed(&buf);
    try writeLogfmtValue(&w, "abc", .{ .max_len = 99 });
    try testing.expectEqualStrings("abc", w.buffered());
    // A newline past the limit never appears.
    w = .fixed(&buf);
    try writeLogfmtValue(&w, "ok\nforged=1", .{ .max_len = 2 });
    try testing.expectEqualStrings("ok", w.buffered());
}

fn expectLogfmtValue(expected: []const u8, s: []const u8, options: LogfmtValueOptions) !void {
    var buf: [256]u8 = undefined;
    var w: std.Io.Writer = .fixed(&buf);
    try writeLogfmtValue(&w, s, options);
    try testing.expectEqualStrings(expected, w.buffered());
}

test "writeLogfmtValue: quote = always quotes plain, empty and cut values" {
    try expectLogfmtValue("\"plain\"", "plain", .{ .quote = .always });
    try expectLogfmtValue("\"\"", "", .{ .quote = .always });
    try expectLogfmtValue("\"ab\"", "abcd", .{ .quote = .always, .max_len = 2 });
    // Needed-quote values are unchanged by `.always`.
    try expectLogfmtValue("\"a b\"", "a b", .{ .quote = .always });
    // `.when_needed` is the default.
    try expectLogfmtValue("plain", "plain", .{ .quote = .when_needed });
}

test "writeLogfmtValue: escape = hex_x writes printable ASCII only, quoting what it escapes" {
    // Every control byte, DEL and >= 0x80 become \xNN; the value is quoted.
    try expectLogfmtValue("\"a\\x0ab\\x09\\x00\\x7f\\xc3\\xa9\\xff\"", "a\nb\t\x00\x7f\xc3\xa9\xff", .{ .escape = .hex_x });
    // `"` and backslash keep their json_u spelling.
    try expectLogfmtValue("\"q\\\"\\\\\"", "q\"\\", .{ .escape = .hex_x });
    // A lone >= 0x80 byte forces quoting under hex_x (json_u passes it bare).
    try expectLogfmtValue("\"\\x80\"", "\x80", .{ .escape = .hex_x });
    try expectLogfmtValue("\x80", "\x80", .{ .escape = .json_u });
    // Printable ASCII boundaries 0x20 and 0x7e: space needs quotes, tilde does not.
    try expectLogfmtValue("\" \"", " ", .{ .escape = .hex_x });
    try expectLogfmtValue("~", "~", .{ .escape = .hex_x });
    try expectLogfmtValue("\"\\x1f\"", "\x1f", .{ .escape = .hex_x });
    try expectLogfmtValue("plain", "plain", .{ .escape = .hex_x });
    try expectLogfmtValue("\"\"", "", .{ .escape = .hex_x });
    // json_u still spells the same byte \u001f.
    try expectLogfmtValue("\"\\u001f\"", "\x1f", .{ .escape = .json_u });
}

test "writeLogfmtValue: cut_marker is appended only after an actual cut" {
    const m: LogfmtValueOptions = .{ .max_len = 3, .cut_marker = "..." };
    try expectLogfmtValue("abc...", "abcdef", m);
    // Exactly max_len bytes: no cut, no marker. Shorter: likewise.
    try expectLogfmtValue("abc", "abc", m);
    try expectLogfmtValue("ab", "ab", m);
    // No max_len: never cut.
    try expectLogfmtValue("abcdef", "abcdef", .{ .cut_marker = "..." });
    // max_len 0 with a marker: the marker alone (not the empty value).
    try expectLogfmtValue("...", "abc", .{ .max_len = 0, .cut_marker = "..." });
    // Without a marker the cut is silent, as before.
    try expectLogfmtValue("abc", "abcdef", .{ .max_len = 3 });
    // Empty marker equals none.
    try expectLogfmtValue("abc", "abcdef", .{ .max_len = 3, .cut_marker = "" });
    // The total is max_len + marker.len before escaping.
    try expectLogfmtValue("\"a b...\"", "a bcd", m);
    // The marker goes through quoting/escaping like the value.
    try expectLogfmtValue("\"abc ~\"", "abcdef", .{ .max_len = 3, .cut_marker = " ~" });
    try expectLogfmtValue("\"abc\\x0a\"", "abcdef", .{ .max_len = 3, .cut_marker = "\n", .escape = .hex_x });
}

test "writeLogfmtValue: hex_x boundaries inside quotes, and a marker that only hex_x must quote (mutation 2026-11-15)" {
    // 0x7e stays literal inside a quoted hex_x value (0x7f is the first escaped byte).
    try expectLogfmtValue("\"a ~\"", "a ~", .{ .escape = .hex_x });
    try expectLogfmtValue("\"~\\x7f\"", "~\x7f", .{ .escape = .hex_x });
    // A marker with a byte >= 0x80 forces quoting under hex_x on its own...
    try expectLogfmtValue("\"abc\\xe2\"", "abcdef", .{ .max_len = 3, .cut_marker = "\xe2", .escape = .hex_x });
    // ...and passes bare under json_u.
    try expectLogfmtValue("abc\xe2", "abcdef", .{ .max_len = 3, .cut_marker = "\xe2", .escape = .json_u });
}

test "writeLogfmtValue: quote, escape and cut_marker combined (the strict parser-contract form)" {
    const strict: LogfmtValueOptions = .{ .quote = .always, .escape = .hex_x, .max_len = 4, .cut_marker = "..." };
    try expectLogfmtValue("\"ok\"", "ok", strict);
    try expectLogfmtValue("\"abcd...\"", "abcdefgh", strict);
    try expectLogfmtValue("\"a\\x0a\\xc3\\xa9...\"", "a\n\xc3\xa9zz", strict);
    try expectLogfmtValue("\"\"", "", strict);
    // max_len 0: only the marker, quoted.
    try expectLogfmtValue("\"...\"", "x", .{ .quote = .always, .escape = .hex_x, .max_len = 0, .cut_marker = "..." });
}

test "combined: injection payload cannot forge a second line or break the quoted fields" {
    var buf: [1024]u8 = undefined;
    var w: std.Io.Writer = .fixed(&buf);
    var entry = sampleEntry();
    // A payload aiming to close the quoted user-agent field, inject a
    // newline, and prepend what looks like a whole forged combined line.
    const forge = "Mozilla\" \r\n127.0.0.1 - - [x] \"GET / HTTP/1.1\" 200 1 \"-\" \"-";
    entry.user_agent = forge;
    entry.referer = forge;
    entry.method = evil_payload;
    entry.target = evil_payload;
    try writeCombined(entry, &w);
    const out = w.buffered();

    try testing.expectEqual(@as(usize, 1), std.mem.count(u8, out, "\n"));
    try testing.expect(std.mem.findScalar(u8, out, '\r') == null);
    for ([_]u8{ 0x01, 0x1F, 0x7F }) |b| {
        try testing.expect(std.mem.findScalar(u8, out, b) == null);
    }
    // The line still ends with the real closing `"\n` for user-agent, i.e.
    // it is still exactly the shape %h ... "referer" "user-agent"\n — the
    // embedded quote+newline never closed the field early.
    try testing.expect(std.mem.endsWith(u8, out, "\"\n"));
}

test "combined: benign fields render verbatim (positive control)" {
    var buf: [512]u8 = undefined;
    var w: std.Io.Writer = .fixed(&buf);
    try writeCombined(sampleEntry(), &w);
    const out = w.buffered();
    try testing.expect(std.mem.find(u8, out, "\"https://example.org/\"") != null);
    try testing.expect(std.mem.find(u8, out, "\"curl/8.0\"") != null);
    try testing.expect(std.mem.startsWith(u8, out, "192.0.2.1 - - ["));
}

// ── entryFromRequest ─────────────────────────────────────────────────────

fn testRequest(head_block: []const u8, target: []const u8, http1_0: bool, body: *http.Server.RequestBody, peer: ?std.Io.net.IpAddress) http.Server.Request {
    return .{
        .method = .get,
        .target = target,
        .path = target,
        .query = "",
        .head = .{
            .method = "GET",
            .target = target,
            .http1_0 = http1_0,
            .header_block = head_block,
            .content_length = 42,
            .has_content_length = true,
        },
        .body = body,
        .context = null,
        .peer = peer,
    };
}

test "entryFromRequest: an HTTP/2 or HTTP/3 request is logged as 2.0 or 3.0, as Apache logs it" {
    var body: http.Server.RequestBody = .{ .none = .fixed("") };
    var req = testRequest("", "/", false, &body, null);
    req.head.http2 = true;
    req.protocol = .h2;
    var out_buf: [64]u8 = undefined;
    var out: std.Io.Writer = .fixed(&out_buf);
    var chunk_buf: [16]u8 = undefined;
    var body_buf: [64]u8 = undefined;
    var res: http.Server.ResponseWriter = .init(&out, &body_buf, &chunk_buf, .{});
    var addr_buf: [64]u8 = undefined;
    try testing.expectEqualStrings("HTTP/2.0", entryFromRequest(&req, &res, &addr_buf, .{ .timestamp_ns = 0 }).protocol);
    req.head.http2 = false;
    req.protocol = .h3;
    try testing.expectEqualStrings("HTTP/3.0", entryFromRequest(&req, &res, &addr_buf, .{ .timestamp_ns = 0 }).protocol);
}

test "Combined: a ] in a quoted field is kept, the unquoted %h escapes its delimiters and is - when empty" {
    // Review 2026-10-25: `]` was hex-escaped in every field (`/q?a[]=1` came
    // out as `/q?a[\x5d=1`), and a space in a hand-built `remote_addr`
    // shifted every later field.
    var buf: [256]u8 = undefined;
    var w: std.Io.Writer = .fixed(&buf);
    var e: Entry = .{
        .timestamp_ns = 0,
        .time_formatted = "T]",
        .method = "GET",
        .target = "/q?a[]=1",
        .protocol = "HTTP/1.1",
        .status = 200,
        .remote_addr = "1.2.3.4 - - [x]",
        .user_agent = "UA [en]",
    };
    try writeCombined(e, &w);
    try testing.expectEqualStrings("1.2.3.4\\x20-\\x20-\\x20\\x5bx\\x5d - - [T\\x5d] \"GET /q?a[]=1 HTTP/1.1\" 200 - \"-\" \"UA [en]\"\n", w.buffered());
    for ([_][]const u8{ "", ":80", "[]" }) |a| {
        w = .fixed(&buf);
        e.remote_addr = a;
        try writeCombined(e, &w);
        try testing.expect(std.mem.startsWith(u8, w.buffered(), "- - - ["));
    }
}

test "entryFromRequest: pulls method/target/protocol/status/UA/referer/peer/content-length" {
    var body: http.Server.RequestBody = .{ .none = .fixed("") };
    const peer = try std.Io.net.IpAddress.parse("192.0.2.9", 5555);
    const req = testRequest(
        "User-Agent: curl/8.0\r\nReferer: https://example.org/\r\n",
        "/status?x=1",
        false,
        &body,
        peer,
    );

    var out_buf: [256]u8 = undefined;
    var out: std.Io.Writer = .fixed(&out_buf);
    var chunk_buf: [16]u8 = undefined;
    var body_buf: [256]u8 = undefined;
    var res: http.Server.ResponseWriter = .init(&out, &body_buf, &chunk_buf, .{});
    res.setStatus(201);
    try res.writeAll("hi");

    var addr_buf: [64]u8 = undefined;
    const entry = entryFromRequest(&req, &res, &addr_buf, .{
        .timestamp_ns = 99,
        .latency_ns = 12345,
        .request_id = "corr-1",
    });

    try testing.expectEqualStrings("GET", entry.method);
    try testing.expectEqualStrings("/status?x=1", entry.target);
    try testing.expectEqualStrings("HTTP/1.1", entry.protocol);
    try testing.expectEqual(@as(u16, 201), entry.status);
    try testing.expectEqualStrings("curl/8.0", entry.user_agent.?);
    try testing.expectEqualStrings("https://example.org/", entry.referer.?);
    try testing.expectEqualStrings("192.0.2.9:5555", entry.remote_addr.?);
    try testing.expectEqual(@as(?u64, 42), entry.request_bytes);
    try testing.expectEqual(@as(u64, 2), entry.response_bytes.?);
    try testing.expectEqual(@as(i64, 99), entry.timestamp_ns);
    try testing.expectEqual(@as(?u64, 12345), entry.latency_ns);
    try testing.expectEqualStrings("corr-1", entry.request_id.?);
}

test "entryFromRequest: HTTP/1.0 protocol, no peer, no UA/referer, request_bytes override" {
    var body: http.Server.RequestBody = .{ .none = .fixed("") };
    const req = testRequest("", "/", true, &body, null);

    var out_buf: [64]u8 = undefined;
    var out: std.Io.Writer = .fixed(&out_buf);
    var chunk_buf: [16]u8 = undefined;
    var body_buf: [64]u8 = undefined;
    var res: http.Server.ResponseWriter = .init(&out, &body_buf, &chunk_buf, .{});
    res.setStatus(404);

    var addr_buf: [64]u8 = undefined;
    const entry = entryFromRequest(&req, &res, &addr_buf, .{
        .timestamp_ns = 1,
        .request_bytes = 7,
    });

    try testing.expectEqualStrings("HTTP/1.0", entry.protocol);
    try testing.expectEqual(@as(?[]const u8, null), entry.remote_addr);
    try testing.expectEqual(@as(?[]const u8, null), entry.user_agent);
    try testing.expectEqual(@as(?[]const u8, null), entry.referer);
    try testing.expectEqual(@as(?u64, 7), entry.request_bytes); // override wins over content_length
}

test "entryFromRequest: addr_buf too small to hold the peer address leaves remote_addr null" {
    var body: http.Server.RequestBody = .{ .none = .fixed("") };
    const peer = try std.Io.net.IpAddress.parse("192.0.2.9", 5555);
    const req = testRequest("", "/", false, &body, peer);

    var out_buf: [64]u8 = undefined;
    var out: std.Io.Writer = .fixed(&out_buf);
    var chunk_buf: [16]u8 = undefined;
    var body_buf: [64]u8 = undefined;
    var res: http.Server.ResponseWriter = .init(&out, &body_buf, &chunk_buf, .{});
    res.setStatus(200);

    // "192.0.2.9:5555" is 14 bytes; 1 byte is nowhere near enough, forcing
    // the write-failure path instead of the happy path.
    var addr_buf: [1]u8 = undefined;
    const entry = entryFromRequest(&req, &res, &addr_buf, .{ .timestamp_ns = 1 });

    try testing.expectEqual(@as(?[]const u8, null), entry.remote_addr);
}

test "entryFromRequest output feeds straight into writeCombined without extra glue" {
    var body: http.Server.RequestBody = .{ .none = .fixed("") };
    const peer = try std.Io.net.IpAddress.parse("203.0.113.5", 443);
    const req = testRequest("User-Agent: probe\r\n", "/health", false, &body, peer);

    var out_buf: [64]u8 = undefined;
    var out: std.Io.Writer = .fixed(&out_buf);
    var chunk_buf: [16]u8 = undefined;
    var body_buf: [64]u8 = undefined;
    var res: http.Server.ResponseWriter = .init(&out, &body_buf, &chunk_buf, .{});
    res.setStatus(200);

    var addr_buf: [64]u8 = undefined;
    const entry = entryFromRequest(&req, &res, &addr_buf, .{ .timestamp_ns = 5 });

    var line_buf: [256]u8 = undefined;
    var w: std.Io.Writer = .fixed(&line_buf);
    try writeCombined(entry, &w);
    // The Entry still carries the full peer address — JSON/logfmt want the
    // port — but Combined's `%h` slot gets the host alone.
    try testing.expectEqualStrings("203.0.113.5:443", entry.remote_addr.?);
    try testing.expect(std.mem.startsWith(u8, w.buffered(), "203.0.113.5 - - "));
    try testing.expect(std.mem.find(u8, w.buffered(), "\"GET /health HTTP/1.1\" 200") != null);
}

test "entryFromRequest: 204 response streamed through .discard maps response_bytes to 0, not null" {
    // `responseBytesOf` has a 5-way switch over `res.body`; every other
    // test in this file only ever exercises the `.buffering` arm (the
    // default until the body is actually streamed). Force a `.discard`
    // body (HEAD/204/304, per `noBody()`) by flushing before `end()`, and
    // confirm the mapping is the documented `0` — not `null` (that would
    // read as "unknown", which is wrong: a discarded body's length is
    // exactly known to be zero) and not some other constant.
    var body: http.Server.RequestBody = .{ .none = .fixed("") };
    const req = testRequest("", "/", false, &body, null);

    var out_buf: [256]u8 = undefined;
    var out: std.Io.Writer = .fixed(&out_buf);
    var chunk_buf: [16]u8 = undefined;
    var body_buf: [64]u8 = undefined;
    var res: http.Server.ResponseWriter = .init(&out, &body_buf, &chunk_buf, .{});
    res.setStatus(204);
    try res.writeAll("ignored-per-noBody");
    try res.flush();

    var addr_buf: [64]u8 = undefined;
    const entry = entryFromRequest(&req, &res, &addr_buf, .{ .timestamp_ns = 1 });
    try testing.expectEqual(@as(?u64, 0), entry.response_bytes);
}

test "entryFromRequest: a chunked (streamed) response logs its body octets, not null" {
    var body: http.Server.RequestBody = .{ .none = .fixed("") };
    const req = testRequest("", "/", false, &body, null);

    var out_buf: [512]u8 = undefined;
    var out: std.Io.Writer = .fixed(&out_buf);
    var chunk_buf: [16]u8 = undefined;
    var body_buf: [16]u8 = undefined;
    var res: http.Server.ResponseWriter = .init(&out, &body_buf, &chunk_buf, .{});
    res.setStatus(200);
    try res.writeAll(strRepeat("x", 100)); // outgrows the buffer: chunked
    try res.end();

    var addr_buf: [64]u8 = undefined;
    const entry = entryFromRequest(&req, &res, &addr_buf, .{ .timestamp_ns = 1 });
    try testing.expectEqual(@as(?u64, 100), entry.response_bytes);
}

test "entryFromRequest: identity-framed response maps response_bytes to the declared Content-Length" {
    // The `.identity` arm reads `res.declared_len.?` — the original
    // declared total, not the shrinking remaining-bytes counter in
    // `res.body.identity`. Confirm it reports the full declared length
    // after the whole body has been written (remaining counter at 0).
    var body: http.Server.RequestBody = .{ .none = .fixed("") };
    const req = testRequest("", "/", false, &body, null);

    var out_buf: [256]u8 = undefined;
    var out: std.Io.Writer = .fixed(&out_buf);
    var chunk_buf: [16]u8 = undefined;
    var body_buf: [64]u8 = undefined;
    var res: http.Server.ResponseWriter = .init(&out, &body_buf, &chunk_buf, .{});
    res.setStatus(200);
    try res.setHeader("Content-Length", "2");
    try res.writeAll("hi");
    try res.flush();

    var addr_buf: [64]u8 = undefined;
    const entry = entryFromRequest(&req, &res, &addr_buf, .{ .timestamp_ns = 1 });
    try testing.expectEqual(@as(?u64, 2), entry.response_bytes);
}

// ── external anchor: goaccess ────────────────────────────────────────────
//
// Oracle: goaccess 1.10.2 (`GoAccess - version 1.10.2 - Apr  1 2026`), an
// independent Apache/NGINX log analyser. The exact bytes asserted below were
// written to a file and fed to it:
//
//     goaccess -f al.log --log-format=COMBINED --no-global-config -o report.json
//
// and its `general.valid_requests` / `general.failed_requests` counters plus
// the `requests` panel were read back. Verdicts are recorded per test. The
// tool is NOT invoked by the test suite — the bytes are frozen here so the
// gate stays offline; re-run the command above to re-derive.
//
// The finding that justified this anchor: with `remote_addr` emitted verbatim
// (`192.0.2.1:54321`) goaccess failed **every** line —
// `Token '192.0.2.1:54321' doesn't match specifier '%h'`, valid=0 failed=2.
// See `hostOnly`. With the port stripped: valid=3, failed=0.

test "Combined: external anchor — CRLF injection stays one line" {
    // goaccess verdict: valid=1, failed=0, and the requests panel shows a
    // single entry `crlf\x0d\x0ainjection crlf\x0d\x0ainjection HTTP/1.1` —
    // the escaped CRLF did not forge a second record.
    var buf: [512]u8 = undefined;
    var w: std.Io.Writer = .fixed(&buf);
    const entry: Entry = .{
        .timestamp_ns = 1000000005,
        .time_formatted = "22/Jul/2026:10:00:00 +0000",
        .remote_addr = "192.0.2.1:54321",
        .method = "crlf\r\ninjection",
        .target = "crlf\r\ninjection",
        .protocol = "HTTP/1.1",
        .status = 200,
        .response_bytes = 512,
        .user_agent = "crlf\r\ninjection",
        .referer = "crlf\r\ninjection",
    };
    try writeCombined(entry, &w);
    const out = w.buffered();

    // Exactly one final newline, no carriage returns, no raw LF bytes
    try testing.expectEqual(@as(usize, 1), std.mem.count(u8, out, "\n"));
    try testing.expect(std.mem.findScalar(u8, out, '\r') == null);

    // Ends with the real closing quote-newline
    try testing.expect(std.mem.endsWith(u8, out, "\"\n"));

    // Expected byte-exact output (CRLF escaped as \x0d\x0a per spec)
    try testing.expectEqualStrings(
        "192.0.2.1 - - [22/Jul/2026:10:00:00 +0000] \"crlf\\x0d\\x0ainjection crlf\\x0d\\x0ainjection HTTP/1.1\" 200 512 \"crlf\\x0d\\x0ainjection\" \"crlf\\x0d\\x0ainjection\"\n",
        out,
    );
}

test "Combined: %h carries the host without the port (goaccess rejects a port)" {
    // The regression this pins: `remote_addr` is `host:port`, but Combined's
    // `%h` slot is host-only. Emitting the port made goaccess fail 100% of
    // lines — see the anchor note above.
    try testing.expectEqualStrings("192.0.2.1", hostOnly("192.0.2.1:54321"));
    try testing.expectEqualStrings("192.0.2.1", hostOnly("192.0.2.1"));
    try testing.expectEqualStrings("::1", hostOnly("[::1]:8080"));
    try testing.expectEqualStrings("2001:db8::1", hostOnly("[2001:db8::1]:443"));
    // A bare IPv6 literal has no port to strip.
    try testing.expectEqualStrings("2001:db8::1", hostOnly("2001:db8::1"));
    try testing.expectEqualStrings("", hostOnly(""));

    var buf: [256]u8 = undefined;
    var w: std.Io.Writer = .fixed(&buf);
    try writeCombined(.{
        .timestamp_ns = 1,
        .time_formatted = "22/Jul/2026:10:00:00 +0000",
        .remote_addr = "[2001:db8::1]:443",
        .method = "GET",
        .target = "/a",
        .protocol = "HTTP/1.1",
        .status = 200,
        .response_bytes = 512,
    }, &w);
    try testing.expect(std.mem.startsWith(u8, w.buffered(), "2001:db8::1 - - ["));
}

test "Combined: external anchor — quote escape prevents field breakout" {
    // goaccess verdict: valid=1, failed=0; the requests panel shows the whole
    // `quote\"inside quote\"inside HTTP/1.1` as one request field, i.e. the
    // escaped quote did not terminate it early.
    var buf: [512]u8 = undefined;
    var w: std.Io.Writer = .fixed(&buf);
    const entry: Entry = .{
        .timestamp_ns = 1000000001,
        .time_formatted = "22/Jul/2026:10:00:00 +0000",
        .remote_addr = "192.0.2.1:54321",
        .method = "quote\"inside",
        .target = "quote\"inside",
        .protocol = "HTTP/1.1",
        .status = 200,
        .response_bytes = 512,
        .user_agent = "quote\"inside",
        .referer = "quote\"inside",
    };
    try writeCombined(entry, &w);
    try testing.expectEqualStrings(
        "192.0.2.1 - - [22/Jul/2026:10:00:00 +0000] \"quote\\\"inside quote\\\"inside HTTP/1.1\" 200 512 \"quote\\\"inside\" \"quote\\\"inside\"\n",
        w.buffered(),
    );
}

test "Combined: a `]` in time_formatted cannot close the [%t] bracket early" {
    // A1 finding (LOW): `writeClfEscaped` passed `]` through unescaped, so a
    // crafted `time_formatted` could close the real `[%t]` bracket wherever
    // it liked and splice fabricated content in before the genuine close.
    // Only reachable via a hand-built `Entry` -- `entryFromRequest` derives
    // `time_formatted` from trusted formatting code, never from a header --
    // but SPEC's threat model explicitly covers "any string field" of a
    // hand-built Entry, and the module's own blanket promise is that "no
    // value, however crafted, can close its delimiter early".
    var buf: [256]u8 = undefined;
    var w: std.Io.Writer = .fixed(&buf);
    try writeCombined(.{
        .timestamp_ns = 1,
        .time_formatted = "22/Jul/2026:10:00:00 +0000] FORGED",
        .remote_addr = "192.0.2.1",
        .method = "GET",
        .target = "/a",
        .protocol = "HTTP/1.1",
        .status = 200,
        .response_bytes = 512,
    }, &w);
    const out = w.buffered();
    // Exactly one raw `]` may reach the wire: the genuine bracket close this
    // function itself writes. A second one means the attacker's byte closed
    // the field early instead of being escaped.
    try testing.expectEqual(@as(usize, 1), std.mem.count(u8, out, "]"));
}

test "JSON Lines: round-trips through std.json — CRLF stays escaped" {
    // NOT a foreign-ecosystem anchor: the only parser here is `std.json`. That
    // is still an implementation written outside this module (so it catches
    // malformed output and raw control bytes per RFC 8259), but it cannot
    // catch a misreading this module and Zig's std would share. No external
    // JSON tool was run against these bytes.
    var buf: [512]u8 = undefined;
    var w: std.Io.Writer = .fixed(&buf);
    const entry: Entry = .{
        .timestamp_ns = 1000000005,
        .remote_addr = "192.0.2.1:54321",
        .method = "crlf\r\ninjection",
        .target = "crlf\r\ninjection",
        .protocol = "HTTP/1.1",
        .status = 200,
        .response_bytes = 512,
        .user_agent = "crlf\r\ninjection",
        .referer = "crlf\r\ninjection",
    };
    try writeJsonLines(entry, &w);
    const out = w.buffered();

    // Exactly one line (no raw control bytes)
    try testing.expectEqual(@as(usize, 1), std.mem.count(u8, out, "\n"));
    try testing.expect(std.mem.findScalar(u8, out, '\r') == null);

    // Parse back through std.json to verify round-trip matches original payload
    const without_nl = out[0 .. out.len - 1];
    var parsed = try std.json.parseFromSlice(std.json.Value, testing.allocator, without_nl, .{});
    defer parsed.deinit();
    const obj = parsed.value.object;
    try testing.expectEqualStrings("crlf\r\ninjection", obj.get("method").?.string);
    try testing.expectEqualStrings("crlf\r\ninjection", obj.get("target").?.string);
}

test "JSON Lines: round-trips through std.json — null byte escapes" {
    // Same caveat as above: `std.json` only, no external JSON tool.
    var buf: [512]u8 = undefined;
    var w: std.Io.Writer = .fixed(&buf);
    const entry: Entry = .{
        .timestamp_ns = 1000000007,
        .remote_addr = "192.0.2.1:54321",
        .method = "null\x00byte",
        .target = "null\x00byte",
        .protocol = "HTTP/1.1",
        .status = 200,
        .response_bytes = 512,
        .user_agent = "null\x00byte",
        .referer = "null\x00byte",
    };
    try writeJsonLines(entry, &w);
    const out = w.buffered();

    // No raw null bytes on wire
    try testing.expect(std.mem.findScalar(u8, out, 0x00) == null);

    // Verify null bytes are escaped as \\u0000
    try testing.expect(std.mem.find(u8, out, "\\u0000") != null);

    // Must round-trip exactly
    const without_nl = out[0 .. out.len - 1];
    var parsed = try std.json.parseFromSlice(std.json.Value, testing.allocator, without_nl, .{});
    defer parsed.deinit();
    try testing.expectEqualStrings("null\x00byte", parsed.value.object.get("method").?.string);
}

// ── fuzz: arbitrary attacker bytes in every field, one record stays one line ─
//
// The three `write*` functions are the module's whole security surface:
// `method`/`target`/`protocol`/`user_agent`/`referer`/`remote_addr`/
// `request_id` are copied verbatim off the wire by `entryFromRequest`, so a
// log-injection bug here forges log RECORDS, not just ugly output. The
// curated `evil_payload` tests above pin a handful of hand-picked byte
// sequences; this pushes arbitrary bytes — including every control byte, lone
// `\r`, `"`, `\`, `=`, and NUL — through all three escapers at once.
//
// Three invariants, one per format, all of them structural rather than
// cosmetic:
//   * every format: the record is exactly one line — a single trailing `\n`
//     and no other `\n` anywhere. This is the injection property itself.
//   * JSON Lines: the line PARSES. Unconditionally, for any input bytes —
//     the owner's "the log must always be readable" requirement stated as an
//     oracle. Plus: a field that was valid UTF-8 comes back BYTE-EXACT (an
//     escaper that mangled or dropped bytes would still parse), and one that
//     was not comes back valid UTF-8 carrying U+FFFD.
//   * logfmt / Combined: no raw control byte survives into the output, so no
//     field can smuggle a terminal escape or a delimiter past the escaper.
//
// Deliberately not a round trip against our own reader — this module has no
// reader. `std.json` is a foreign parser; for logfmt/Combined the byte-class
// assertions are what stands in for one.

/// The widest field this harness feeds, and the per-field slot in the byte
/// pool below. JSON's `\u00XX` is the worst expansion (6x), so the output
/// buffer is sized for every field being maximum-length control bytes.
const fuzz_field_max = 32;

/// Draw one `Entry` with every attacker-controlled field filled from arbitrary
/// bytes.
///
/// ⚠ **The draw KIND is load-bearing, not taste.** On a plain (non-`-ffuzz`)
/// build `std.testing.fuzz` generates nothing: it runs the declared corpus and
/// then one empty input. A corpus-driven `Smith` reads every *weighted* draw as
/// a little-endian u64 and falls back to `weights[0].min` unless that u64 lands
/// inside the declared range — so `value(bool)` (range 0..1) and
/// `valueRangeAtMost(u8, 0, 32)` are the CONSTANT minimum for any input that is
/// not a hand-placed 8-byte integer. A harness built from those draws is a
/// harness where, off `zig build fuzz`, every optional is absent and every field
/// is empty: half of it does not exist. `Smith.bytes` is the one primitive that
/// copies its input through verbatim under both regimes, so presence flags and
/// field lengths are drawn as single bytes here, and lengths are drawn BEFORE
/// their payloads (`Smith.bytes` consumes `min(out.len, in.len)` and pads the
/// rest, so a length drawn afterwards would be reading padding).
///
/// One corpus input is therefore a plain byte string in exactly this order:
///
///     [flags:1] then, per field, [len:1][len bytes of payload]
///     then the numerics: [ts:8][status:8][request_bytes:8][response_bytes:8][latency_ns:8]
///
/// Trailing draws may be omitted — `Smith` pads a short input with zeroes
/// instead of failing — so a corpus entry only spells out what it cares about.
/// ⛔ But "omitted" is not "free": an omitted numeric is not a random numeric,
/// it is the range MINIMUM for ever. `fuzzCaseNumeric` writes the tail for the
/// entries that need one, and the corpus guard pins how many carry it.
/// `fuzzCase` writes that encoding and the "corpus really reaches the fields"
/// test below pins the decode, so a change to this order goes red instead of
/// silently degenerating the corpus back to nothing.
fn fuzzEntry(comptime S: type, smith: *S, pool: *[10 * fuzz_field_max]u8) Entry {
    var flags: [1]u8 = undefined;
    smith.bytes(&flags);

    var fields: [10][]const u8 = undefined;
    // `inline` so each field gets its own call site: `Smith` keys the real
    // fuzzer's state on the caller's return address, and a runtime loop would
    // hand all ten fields the same draw.
    inline for (&fields, 0..) |*f, i| {
        var len_byte: [1]u8 = undefined;
        smith.bytes(&len_byte);
        const slot = pool[i * fuzz_field_max ..][0 .. len_byte[0] % (fuzz_field_max + 1)];
        smith.bytes(slot);
        f.* = slot;
    }

    // Numerics never reach an escaper (they render through `{d}`); they are
    // drawn unconditionally so the byte layout above does not depend on flags.
    const timestamp_ns = smith.value(i64);
    const status = smith.value(u16);
    const request_bytes = smith.value(u64);
    const response_bytes = smith.value(u64);
    const latency_ns = smith.value(u64);

    const present = flags[0];
    return .{
        .timestamp_ns = timestamp_ns,
        .time_formatted = if (present & 0x01 != 0) fields[0] else null,
        .remote_addr = if (present & 0x02 != 0) fields[1] else null,
        .method = fields[2],
        .target = fields[3],
        .protocol = fields[4],
        .status = status,
        .request_bytes = if (present & 0x20 != 0) request_bytes else null,
        .response_bytes = if (present & 0x40 != 0) response_bytes else null,
        .latency_ns = if (present & 0x80 != 0) latency_ns else null,
        .user_agent = if (present & 0x04 != 0) fields[5] else null,
        .referer = if (present & 0x08 != 0) fields[6] else null,
        .request_id = if (present & 0x10 != 0) fields[7] else null,
        // Always present: the flag byte's eight bits are already spoken for,
        // and unconditional presence is the stronger choice anyway -- these
        // two were added to `Entry` without being added here, so the fuzzers
        // and the anti-degeneracy guard below have never seen them carry a
        // single byte.
        .trace_id = fields[8],
        .span_id = fields[9],
    };
}

/// Encode one corpus input in `fuzzEntry`'s draw order. Field slots, in order:
/// `time_formatted`, `remote_addr`, `method`, `target`, `protocol`,
/// `user_agent`, `referer`, `request_id`, `trace_id`, `span_id`.
fn fuzzCase(comptime flags: u8, comptime fields: [10][]const u8) []const u8 {
    comptime {
        var out: []const u8 = &[_]u8{flags};
        for (fields) |f| {
            if (f.len > fuzz_field_max) @compileError("corpus field longer than the harness pool");
            out = out ++ [_]u8{@as(u8, @intCast(f.len))} ++ f;
        }
        return out;
    }
}

/// `fuzzCase` plus the five numeric words `fuzzEntry` draws AFTER the fields.
///
/// ⛔ Without this tail the numerics are dead on a corpus replay. `Smith`
/// reads eight octets per `value` draw and falls back to the weight minimum
/// when fewer remain, and every corpus entry used to stop at the last field
/// payload — so `status`, `request_bytes`, `response_bytes` and `latency_ns`
/// were **0 on every seed** and `timestamp_ns` was never negative. Measured
/// before this tail existed: 0 of 7 seeds carried a nonzero status, 0 of 7 a
/// negative timestamp, 0 of 7 a nonzero latency.
///
/// ⚠ `status` is a `u16`: its eight octets are read as one little-endian u64
/// and checked against the type's own weight range, so a value above 65535
/// comes back as 0 rather than truncated. The signed `timestamp_ns` is drawn
/// as its full 64-bit pattern, so a negative value is written as its bitcast.
fn fuzzCaseNumeric(
    comptime flags: u8,
    comptime fields: [10][]const u8,
    comptime timestamp_ns: i64,
    comptime status: u16,
    comptime request_bytes: u64,
    comptime response_bytes: u64,
    comptime latency_ns: u64,
) []const u8 {
    comptime {
        return fuzzCase(flags, fields) ++
            std.mem.toBytes(@as(u64, @bitCast(timestamp_ns))) ++
            std.mem.toBytes(@as(u64, status)) ++
            std.mem.toBytes(request_bytes) ++
            std.mem.toBytes(response_bytes) ++
            std.mem.toBytes(latency_ns);
    }
}

/// All eight slots present.
const all_fields: u8 = 0xFF;

/// The written corpus. **A weighted draw is not a random draw and a random
/// corpus is not a corpus** — off `zig build fuzz` these bytes are the only
/// thing that runs (plus one empty input), so every ill-formed UTF-8 shape the
/// policy has to handle is placed here by hand, in the fields that reach an
/// escaper. Under `zig build fuzz` they are the seeds the mutator starts from.
const fuzz_corpus = [_][]const u8{
    // Lone surrogates, truncated leads, bare continuations — one per slot, so
    // no single slot carries the whole burden.
    fuzzCaseNumeric(all_fields, .{ "\xff", "\x80", "GET", "/\xed\xa0\x80", "HTTP/1.1", "curl\xc3", "\xe2\x82", "\xf0\x9f\x98", "\xed\xa0", "\xc2" }, 1734000000000000000, 200, 512, 4096, 1500000),
    // Overlongs and out-of-range leads, with two realistic fields alongside so
    // the record is not uniformly hostile.
    fuzzCaseNumeric(all_fields, .{ "22/Jul/2026:10:00:00 +0000", "192.0.2.1:54321", "\xc0\xaf", "\xe0\x80\xaf", "\xf4\x90\x80\x80", "a\xffb", "\x80\x80\x80", "\xf5\xf6\xf7", "\xf5", "\x80\xbf" }, -1, 65535, std.math.maxInt(u64), std.math.maxInt(u64), std.math.maxInt(u64)),
    // Ill-formed bytes AND the injection payload in the same record: the two
    // defences have to hold at once, not one at a time.
    fuzzCase(all_fields, .{ "\"\r\n", "\\\xff", "\x00\x1f\x7f", "\xff\"\r\n{\"a\":1}", "\xf0", "\xed\xbf\xbf", "\xc2", "\xe2\x82\xac", "\"\r\n\xff", "\xe0\x80" }),
    // Every field at the pool maximum, all ill-formed: the widest expansion the
    // output buffer has to absorb (3 bytes of U+FFFD per input byte).
    fuzzCaseNumeric(all_fields, .{ strRepeat("\xff", 32), strRepeat("\x80", 32), strRepeat("\xed\xa0\x80", 10), strRepeat("\xc0", 32), strRepeat("\xf5", 32), strRepeat("\xfe", 32), strRepeat("\xe2\x82", 16), strRepeat("\xf0\x9f\x98", 10), strRepeat("\xc0", 32), strRepeat("\xed\xa0\x80", 10) }, std.math.minInt(i64), 599, std.math.maxInt(u64), std.math.maxInt(u64), std.math.maxInt(u64)),
    // Well-formed control: all-valid UTF-8 across the whole of Table 3-7, so a
    // sweep cannot pass by sanitizing everything into U+FFFD.
    fuzzCaseNumeric(all_fields, .{ "22/Jul/2026:10:00:00 +0000", "[2001:db8::1]:443", "GET", "/\u{00e9}\u{20ac}\u{1f600}", "HTTP/1.1", "curl/8.0 \u{fffd}", "https://example.org/", "req-1", "4bf92f3577b34da6a3ce929d0e0e4736", "00f067aa0ba902b7" }, 1, 404, 0, 1, 999999999),
    // ⭐ The three entries below keep NO numeric tail on purpose: the
    // all-minimum record — status 0, no byte counters, timestamp 0 — is a real
    // shape and used to be the ONLY one the corpus could produce.
    // No optionals at all: the `null` rendering path, with the three required
    // string fields still ill-formed.
    fuzzCase(0x00, .{ "", "", "\xff", "\xed\xa0\x80", "\xe2\x82", "", "", "", "", "" }),
    // Everything empty — the degenerate record, which must still be one line.
    fuzzCase(0x00, .{ "", "", "", "", "", "", "", "", "", "" }),
};

/// Three extra fields for the JSON/logfmt harnesses: one whose KEY is
/// arbitrary fuzz bytes (it must never become a key unless it is a valid one),
/// two with valid keys and fuzzed values.
fn fuzzExtra(buf: *[3]Field, e: Entry) []const Field {
    buf.* = .{
        .{ .key = e.protocol, .value = e.target },
        .{ .key = "k1", .value = e.method },
        .{ .key = "k2", .value = e.trace_id.? },
    };
    return buf;
}

/// `out` must end with exactly one `\n` and contain no other one: whatever the
/// fields carried, the reader downstream sees a single record.
fn expectOneLine(out: []const u8) !void {
    try testing.expect(out.len > 0);
    try testing.expectEqual(@as(u8, '\n'), out[out.len - 1]);
    try testing.expectEqual(@as(?usize, null), std.mem.findScalar(u8, out[0 .. out.len - 1], '\n'));
}

test "fuzz corpus: the written inputs really reach the fields that matter" {
    // Without this, a change to `fuzzEntry`'s draw order turns every corpus
    // entry into padding and all three sweeps below keep passing — on an empty
    // record. Degenerate input is exactly where a fixed and a broken escaper
    // agree, so the corpus being non-degenerate is itself an assertion.
    var pool: [10 * fuzz_field_max]u8 = undefined;

    // The first entry decodes to precisely what `fuzzCase` was handed.
    var smith: std.testing.Smith = .{ .in = fuzz_corpus[0] };
    const first = fuzzEntry(std.testing.Smith, &smith, &pool);
    try testing.expectEqualStrings("\xff", first.time_formatted.?);
    try testing.expectEqualStrings("\x80", first.remote_addr.?);
    try testing.expectEqualStrings("GET", first.method);
    try testing.expectEqualStrings("/\xed\xa0\x80", first.target);
    try testing.expectEqualStrings("HTTP/1.1", first.protocol);
    try testing.expectEqualStrings("curl\xc3", first.user_agent.?);
    try testing.expectEqualStrings("\xe2\x82", first.referer.?);
    try testing.expectEqualStrings("\xf0\x9f\x98", first.request_id.?);

    // …and the absent-optionals entry really leaves them absent.
    var smith2: std.testing.Smith = .{ .in = fuzz_corpus[5] };
    const bare = fuzzEntry(std.testing.Smith, &smith2, &pool);
    try testing.expectEqual(@as(?[]const u8, null), bare.user_agent);
    try testing.expectEqual(@as(?[]const u8, null), bare.remote_addr);
    try testing.expectEqual(@as(?u64, null), bare.latency_ns);
    try testing.expectEqualStrings("\xff", bare.method);

    // Across the corpus, every JSON-visible slot carries ill-formed UTF-8 at
    // least once, and at least one record is entirely well-formed.
    var ill_formed: [9]bool = @splat(false);
    var any_all_valid = false;
    for (fuzz_corpus) |input| {
        var s: std.testing.Smith = .{ .in = input };
        const e = fuzzEntry(std.testing.Smith, &s, &pool);
        const slots = [9]?[]const u8{
            e.method,     e.target,  e.protocol,   e.remote_addr,
            e.user_agent, e.referer, e.request_id, e.trace_id,
            e.span_id,
        };
        var all_valid = true;
        for (slots, 0..) |slot, i| if (slot) |v| {
            if (!std.unicode.utf8ValidateSlice(v)) {
                ill_formed[i] = true;
                all_valid = false;
            }
        };
        any_all_valid = any_all_valid or (all_valid and e.target.len != 0);
    }
    for (ill_formed, 0..) |seen, i| {
        testing.expect(seen) catch |err| {
            std.debug.print("corpus never puts ill-formed UTF-8 in slot {d}\n", .{i});
            return err;
        };
    }
    try testing.expect(any_all_valid);
}

test "corpus: the numeric tail is alive, and the drawn values are pinned" {
    var pool: [10 * fuzz_field_max]u8 = undefined;
    var nonzero_status: usize = 0;
    var negative_ts: usize = 0;
    var nonzero_latency: usize = 0;
    var widest_json: usize = 0;
    for (fuzz_corpus) |input| {
        var s: std.testing.Smith = .{ .in = input };
        const e = fuzzEntry(std.testing.Smith, &s, &pool);
        if (e.status != 0) nonzero_status += 1;
        if (e.timestamp_ns < 0) negative_ts += 1;
        if (e.latency_ns) |l| {
            if (l != 0) nonzero_latency += 1;
        }
        var buf: [4096]u8 = undefined;
        var w: std.Io.Writer = .fixed(&buf);
        try writeJsonLines(e, &w);
        widest_json = @max(widest_json, w.buffered().len);
    }
    // Measured, not guessed. Before the numeric tail existed all three counts
    // were 0 and the widest line was 937 octets: the numerics were the range
    // minimum on every seed, so `status` never left 200's column, the three
    // byte counters were never anything but 0 and `{d}` never had to render a
    // sign. ⛔ Not `> 0` — a pinned count notices a seed losing its tail.
    try testing.expectEqual(@as(usize, 4), nonzero_status);
    try testing.expectEqual(@as(usize, 2), negative_ts);
    try testing.expectEqual(@as(usize, 4), nonzero_latency);
    // The second number the empty input cannot produce: the widest JSON record
    // the corpus renders. It is also the standing check that the harness's
    // 4096-octet output buffer really does absorb the worst case.
    try testing.expectEqual(@as(usize, 1015), widest_json);
}

test "fuzz: JSON Lines always parses, whatever bytes the fields carry" {
    try testing.fuzz({}, fuzzJsonLines, .{ .corpus = &fuzz_corpus });
}

fn fuzzJsonLines(_: void, smith: *std.testing.Smith) !void {
    try jsonLinesHarness(std.testing.Smith, smith, testing.allocator);
}

const testkit = @import("testkit");
/// U+FFFD, UTF-8 encoded: what `jsontext` writes for an ill-formed subsequence.
const replacement = "\u{fffd}";
const fuzz_driver = testkit.fuzz.driver;

const FuzzLabel = enum { exact_roundtrip, replacement, optional_null, optional_present };
var fuzz_reach: [@typeInfo(FuzzLabel).@"enum".field_names.len]usize = @splat(0);

fn mark(comptime l: FuzzLabel) void {
    fuzz_reach[@backingInt(l)] += 1;
    fuzz_driver.hit(@tagName(l));
}

/// The harness bodies are generic over their source of choices: `testing.fuzz`
/// hands them a `*Smith`, the deterministic driver a `*fuzz_driver.Rng`.
fn jsonLinesHarness(comptime S: type, smith: *S, gpa: std.mem.Allocator) anyerror!void {
    var pool: [10 * fuzz_field_max]u8 = undefined;
    var extra_buf: [3]Field = undefined;
    var entry = fuzzEntry(S, smith, &pool);
    entry.extra = fuzzExtra(&extra_buf, entry);

    var buf: [4096]u8 = undefined;
    var w: std.Io.Writer = .fixed(&buf);
    try writeJsonLines(entry, &w);
    const out = w.buffered();
    try expectOneLine(out);

    // ⭐ ONE-SIDED AND ABSOLUTE. There is no `catch` here and no predicate
    // guarding it: for ANY input bytes the line parses. That single `try` is
    // the direct proof of the module's "the log must always be readable"
    // requirement, and it is a strictly stronger oracle than the two-sided
    // "parses iff the fields were UTF-8" it replaced — that one passed happily
    // on unparseable output as long as it could explain why.
    var parsed = try std.json.parseFromSlice(
        std.json.Value,
        gpa,
        out[0 .. out.len - 1],
        .{},
    );
    defer parsed.deinit();
    const obj = parsed.value.object;

    try expectFieldPolicy(entry.method, obj.get("method").?.string);
    try expectFieldPolicy(entry.target, obj.get("target").?.string);
    try expectFieldPolicy(entry.protocol, obj.get("protocol").?.string);
    // The extra fields: the valid-keyed ones come back under the same policy,
    // and the fuzzed (almost always invalid) key never became a key.
    try expectFieldPolicy(entry.method, obj.get("k1").?.string);
    try expectFieldPolicy(entry.trace_id.?, obj.get("k2").?.string);
    // 14 fixed keys (`user` is unset) + k1 + k2, + the fuzz key only if valid.
    try testing.expect(obj.count() == 16 or (obj.count() == 17 and isValidExtraKey(entry.protocol)));
    const opts = [_]struct { k: []const u8, v: ?[]const u8 }{
        .{ .k = "remote_addr", .v = entry.remote_addr },
        .{ .k = "user_agent", .v = entry.user_agent },
        .{ .k = "referer", .v = entry.referer },
        .{ .k = "request_id", .v = entry.request_id },
    };
    for (opts) |o| switch (obj.get(o.k).?) {
        .null => {
            try testing.expectEqual(@as(?[]const u8, null), o.v);
            mark(.optional_null);
        },
        .string => |s| {
            try expectFieldPolicy(o.v.?, s);
            mark(.optional_present);
        },
        else => return error.TestUnexpectedResult,
    };
}

/// What the parsed-back field must be, given what went in:
///   * always valid UTF-8 — that is what made the line parseable;
///   * byte-exact when the input was valid UTF-8 (the surviving half of the
///     round-trip guarantee);
///   * otherwise carrying at least one U+FFFD, so the loss is marked rather
///     than silent, and never longer than the 3x worst case.
fn expectFieldPolicy(in: []const u8, got: []const u8) !void {
    try testing.expect(std.unicode.utf8ValidateSlice(got));
    if (std.unicode.utf8ValidateSlice(in)) {
        try testing.expectEqualStrings(in, got);
        mark(.exact_roundtrip);
    } else {
        mark(.replacement);
        try testing.expect(std.mem.find(u8, got, replacement) != null);
        try testing.expect(got.len <= in.len * replacement.len);
    }
}

test "fuzz: logfmt stays one line with no raw control byte" {
    try testing.fuzz({}, fuzzLogfmt, .{ .corpus = &fuzz_corpus });
}

fn fuzzLogfmt(_: void, smith: *std.testing.Smith) !void {
    try logfmtHarness(std.testing.Smith, smith, testing.allocator);
}

fn logfmtHarness(comptime S: type, smith: *S, gpa: std.mem.Allocator) anyerror!void {
    _ = gpa;
    var pool: [10 * fuzz_field_max]u8 = undefined;
    var extra_buf: [3]Field = undefined;
    var entry = fuzzEntry(S, smith, &pool);
    entry.extra = fuzzExtra(&extra_buf, entry);

    var buf: [4096]u8 = undefined;
    var w: std.Io.Writer = .fixed(&buf);
    try writeLogfmt(entry, &w);
    const out = w.buffered();
    try expectOneLine(out);
    for (out[0 .. out.len - 1]) |c| try testing.expect(c >= 0x20);
}

test "fuzz: Combined stays one line with no raw control byte" {
    try testing.fuzz({}, fuzzCombined, .{ .corpus = &fuzz_corpus });
}

fn fuzzCombined(_: void, smith: *std.testing.Smith) !void {
    try combinedHarness(std.testing.Smith, smith, testing.allocator);
}

fn combinedHarness(comptime S: type, smith: *S, gpa: std.mem.Allocator) anyerror!void {
    _ = gpa;
    var pool: [10 * fuzz_field_max]u8 = undefined;
    const entry = fuzzEntry(S, smith, &pool);

    var buf: [4096]u8 = undefined;
    var w: std.Io.Writer = .fixed(&buf);
    try writeCombined(entry, &w);
    const out = w.buffered();
    try expectOneLine(out);
    for (out[0 .. out.len - 1]) |c| try testing.expect(c >= 0x20 and c != 0x7F);
}

test "fuzz driver: ACCESSLOG_FUZZ (jsonlines)" {
    try fuzz_driver.run(jsonLinesHarness, .{ .prefix = "ACCESSLOG_FUZZ", .name = "accesslog-jsonlines" });
}

test "fuzz driver: ACCESSLOG_FUZZ (logfmt)" {
    try fuzz_driver.run(logfmtHarness, .{ .prefix = "ACCESSLOG_FUZZ", .name = "accesslog-logfmt" });
}

test "fuzz driver: ACCESSLOG_FUZZ (combined)" {
    try fuzz_driver.run(combinedHarness, .{ .prefix = "ACCESSLOG_FUZZ", .name = "accesslog-combined" });
}

test "fuzz harnesses: 300 seeds each in every test run, and they get everywhere" {
    fuzz_reach = @splat(0);
    inline for (.{ jsonLinesHarness, logfmtHarness, combinedHarness }, 0..) |h, which| {
        for (0..300) |seed| {
            var prng = std.Random.DefaultPrng.init(seed);
            var rng: fuzz_driver.Rng = .{ .r = prng.random() };
            h(fuzz_driver.Rng, &rng, testing.allocator) catch |err| {
                std.debug.print("accesslog harness {d} seed {d}: {t}\n", .{ which, seed, err });
                return err;
            };
        }
    }
    for (fuzz_reach, 0..) |n, i| if (n == 0) {
        std.debug.print("reach: label {t} never hit in 300 seeds\n", .{@as(FuzzLabel, @fromBackingInt(@intCast(i)))});
        return error.HarnessDoesNotReach;
    };
}

// ── UTF-8 sanitization: the "always readable" requirement ────────────────
//
// The defect this closes was found by the fuzz harness above on its first
// sweep and was left open as a format-policy decision. The owner's verdict
// (2026-08-11): **the access log must always be readable; a bad byte must
// never break it.** `writeJsonString` therefore substitutes U+FFFD for
// ill-formed UTF-8, and the fuzz oracle above is now one-sided — the line
// parses, full stop.
//
// These tests assert the exact BYTES emitted, not "it parses". A test written
// in terms of the policy ("expect one replacement per maximal subpart") would
// re-assert the policy rather than pin it; only a literal expected string can
// tell maximal-subpart substitution from per-byte substitution.

/// Emit `field` as the `user_agent` of a JSON Lines record and return the
/// value between the quotes, so a test can assert the exact bytes written.
fn jsonUserAgentBody(out: []u8, field: []const u8) ![]const u8 {
    var w: std.Io.Writer = .fixed(out);
    var entry = sampleEntry();
    entry.user_agent = field;
    try writeJsonLines(entry, &w);
    const line = w.buffered();
    const key = "\"user_agent\":\"";
    const start = std.mem.find(u8, line, key).? + key.len;
    // Scan to the CLOSING quote, not the first one: `\"` is inside the value.
    var end = start;
    while (line[end] != '"') : (end += 1) {
        if (line[end] == '\\') end += 1;
    }
    return line[start..end];
}

test "JSON: ill-formed UTF-8 becomes U+FFFD, one per MAXIMAL SUBPART, exact bytes" {
    const R = replacement; // "\u{fffd}" = EF BF BD
    const cases = [_]struct { in: []const u8, want: []const u8, why: []const u8 }{
        // ── the discriminating cases: a truncated but otherwise valid prefix
        // is ONE ill-formed subsequence, so it costs ONE U+FFFD. Substituting
        // per byte — Go's `encoding/json`, whose `utf8.DecodeRune` reports
        // size 1 on every error — would emit two here and three below.
        .{ .in = "\xe2\x82", .want = R, .why = "truncated 3-byte lead of U+20AC" },
        .{ .in = "\xf0\x9f\x98", .want = R, .why = "truncated 4-byte lead of U+1F600" },
        .{ .in = "\xc3", .want = R, .why = "truncated 2-byte lead" },
        .{ .in = "\xf0\x9f", .want = R, .why = "4-byte lead truncated after two" },

        // ── lone surrogates: ill-formed in UTF-8 (Table 3-7 caps ED's second
        // byte at 9F). ED A0 is not a prefix of anything well-formed, so the
        // maximal subpart is ED alone and the two continuation bytes are each
        // their own — three U+FFFD, the same as a per-byte policy would give.
        // Enumerated precisely because the two policies AGREE here: this case
        // discriminates a correct table from a lazy "80..BF times n" check,
        // not one policy from the other.
        .{ .in = "\xed\xa0\x80", .want = R ++ R ++ R, .why = "U+D800 high surrogate" },
        .{ .in = "\xed\xbf\xbf", .want = R ++ R ++ R, .why = "U+DFFF low surrogate" },
        .{ .in = "\xed\xa0\xbd\xed\xb8\x80", .want = strRepeat(R, 6), .why = "CESU-8 surrogate pair" },

        // ── overlong encodings.
        .{ .in = "\xc0\xaf", .want = R ++ R, .why = "overlong '/' (C0 AF)" },
        .{ .in = "\xc1\xbf", .want = R ++ R, .why = "overlong U+007F" },
        .{ .in = "\xe0\x80\xaf", .want = strRepeat(R, 3), .why = "3-byte overlong '/'" },
        .{ .in = "\xf0\x80\x80\xaf", .want = strRepeat(R, 4), .why = "4-byte overlong '/'" },

        // ── past U+10FFFF.
        .{ .in = "\xf4\x90\x80\x80", .want = strRepeat(R, 4), .why = "U+110000" },
        .{ .in = "\xf5\x80\x80\x80", .want = strRepeat(R, 4), .why = "F5: no such lead byte" },
        .{ .in = "\xff", .want = R, .why = "FF: never appears in UTF-8" },
        .{ .in = "\xfe\xfe\xff\xff", .want = strRepeat(R, 4), .why = "a BOM-ish byte run" },

        // ── bare continuation bytes.
        .{ .in = "\x80", .want = R, .why = "lone continuation" },
        .{ .in = "\x80\xbf\x80", .want = strRepeat(R, 3), .why = "run of continuations" },

        // ── interleaving with well-formed text: only the bad part is touched.
        .{ .in = "curl\xffbad", .want = "curl" ++ R ++ "bad", .why = "the finding's own vector" },
        .{ .in = "a\xe2\x82b", .want = "a" ++ R ++ "b", .why = "truncated lead between letters" },
        .{ .in = "\xe2\x82\xac\xff\xe2\x82\xac", .want = "\u{20ac}" ++ R ++ "\u{20ac}", .why = "bad byte between two euros" },

        // ── well-formed input is passed through untouched, every sequence
        // length and every boundary of Table 3-7 (a degenerate all-ASCII
        // sample could not tell a sanitizing writer from a verbatim one).
        .{ .in = "curl/8.0", .want = "curl/8.0", .why = "ASCII" },
        .{ .in = "\xc2\x80", .want = "\u{0080}", .why = "shortest 2-byte" },
        .{ .in = "\xdf\xbf", .want = "\u{07ff}", .why = "longest 2-byte" },
        .{ .in = "\xe0\xa0\x80", .want = "\u{0800}", .why = "shortest 3-byte" },
        .{ .in = "\xed\x9f\xbf", .want = "\u{d7ff}", .why = "last before the surrogates" },
        .{ .in = "\xee\x80\x80", .want = "\u{e000}", .why = "first after the surrogates" },
        .{ .in = "\xef\xbf\xbf", .want = "\u{ffff}", .why = "longest 3-byte" },
        .{ .in = "\xf0\x90\x80\x80", .want = "\u{10000}", .why = "shortest 4-byte" },
        .{ .in = "\xf4\x8f\xbf\xbf", .want = "\u{10ffff}", .why = "the last code point" },
        .{ .in = R, .want = R, .why = "a U+FFFD the CLIENT sent is not touched" },
    };

    var buf: [1024]u8 = undefined;
    for (cases) |c| {
        const got = try jsonUserAgentBody(&buf, c.in);
        testing.expectEqualStrings(c.want, got) catch |err| {
            std.debug.print("case: {s}\n", .{c.why});
            return err;
        };
    }
}

// ── external anchor: CPython's `json`, on these exact vectors ────────────
//
// Oracle: `python3 -c "json.loads(line.decode('utf-8'))"` — a parser from
// another ecosystem that enforces RFC 8259's UTF-8 requirement at the decode
// step, not merely at the grammar. The 16 vectors of the test below were
// written to a file and fed to it. Verdict, captured 2026-08-11:
//
//   * with sanitization: **16/16 lines accepted**, the whole file decodes as
//     UTF-8, 155 U+FFFD emitted across it.
//   * with the pass-through escaper this replaced (the sanitizer's ill-formed
//     branch mutated back to `writeAll(s[i..][0..step.len])`): **14/16 lines
//     REJECTED**, `UnicodeDecodeError`.
//
// So the anchor discriminates — it is not a check that passes either way.
// ⚠ `jq` is NOT a usable oracle here: `jq -e . file` exits 0 on both versions,
// because jq substitutes U+FFFD for ill-formed input bytes itself while
// reading. A consumer that is lenient in exactly the way this module now is
// cannot testify that the module is.
//
// The tool is not invoked by the suite — the bytes are generated by the test
// below and the verdict is frozen here, so the gate stays offline.
test "JSON: every emitted line parses and every field is valid UTF-8, for the same vectors" {
    // The exact-bytes test above pins the policy; this one pins the PROPERTY
    // the policy exists for. Both are needed: exact bytes that nothing parses
    // would be a wrong policy pinned perfectly.
    const vectors = [_][]const u8{
        "\xff",                  "\x80",         "\xc0\xaf",
        "\xe0\x80\xaf",          "\xed\xa0\x80", "\xed\xbf\xbf",
        "\xf4\x90\x80\x80",      "\xe2\x82",     "\xf0\x9f\x98",
        "\xc3",                  "curl\xffbad",  "\xf5\xf6\xf7\xf8",
        "\x80\x80\x80\x80\x80",  evil_payload,   "\xff\"\r\n{\"a\":1}",
        "\u{20ac} ok \u{1f600}",
    };
    var buf: [2048]u8 = undefined;
    for (vectors) |v| {
        var w: std.Io.Writer = .fixed(&buf);
        var entry = sampleEntry();
        entry.user_agent = v;
        entry.target = v;
        entry.method = v;
        entry.remote_addr = v;
        entry.referer = v;
        entry.request_id = v;
        entry.protocol = v;
        entry.trace_id = v;
        entry.span_id = v;
        try writeJsonLines(entry, &w);
        const out = w.buffered();
        try expectOneLine(out);

        var parsed = try std.json.parseFromSlice(
            std.json.Value,
            testing.allocator,
            out[0 .. out.len - 1],
            .{},
        );
        defer parsed.deinit();
        for ([_][]const u8{ "method", "target", "protocol", "remote_addr", "user_agent", "referer", "request_id", "trace_id", "span_id" }) |k| {
            try testing.expect(std.unicode.utf8ValidateSlice(parsed.value.object.get(k).?.string));
        }
    }
}

test "JSON: sanitization does not weaken any escape — the C0 controls, quote and backslash" {
    // The sanitizer rewrote the whole loop; this asserts the escaping half of
    // it byte-for-byte, independently of the UTF-8 half. Every byte 0x00-0x1F
    // must leave as an escape and none of them as itself, `"` must never
    // appear bare inside the value, and `\` must always double.
    var buf: [1024]u8 = undefined;
    for (0..0x20) |b| {
        const raw = [_]u8{@intCast(b)};
        const got = try jsonUserAgentBody(&buf, &raw);
        // `\u00XX` in lower-case hex for everything without a short escape.
        var want_buf: [6]u8 = undefined;
        const want: []const u8 = switch (b) {
            0x08 => "\\b",
            0x09 => "\\t",
            0x0A => "\\n",
            0x0C => "\\f",
            0x0D => "\\r",
            else => try std.mem.print(&want_buf, "\\u{x:0>4}", .{b}),
        };
        try testing.expectEqualStrings(want, got);
    }
    try testing.expectEqualStrings("\\\"", try jsonUserAgentBody(&buf, "\""));
    try testing.expectEqualStrings("\\\\", try jsonUserAgentBody(&buf, "\\"));
    // 0x7F is not a JSON control character (RFC 8259 §7 stops at 0x1F) and is
    // valid UTF-8, so it still passes through — unchanged by this work.
    try testing.expectEqualStrings("\x7f", try jsonUserAgentBody(&buf, "\x7f"));
}

test "JSON: the byte-exact round trip still holds for every valid-UTF-8 field" {
    // What the module still guarantees after the change, stated as its own
    // test so the guarantee is not merely a sentence in a doc comment.
    var buf: [1024]u8 = undefined;
    var w: std.Io.Writer = .fixed(&buf);
    var entry = sampleEntry();
    const payload = "GET /π?q=\u{1f600}&x=\"a\\b\"\t\u{00ff}\u{10ffff}";
    entry.method = payload;
    entry.target = payload;
    entry.user_agent = payload;
    entry.referer = payload;
    entry.request_id = payload;
    try writeJsonLines(entry, &w);
    const out = w.buffered();
    var parsed = try std.json.parseFromSlice(
        std.json.Value,
        testing.allocator,
        out[0 .. out.len - 1],
        .{},
    );
    defer parsed.deinit();
    for ([_][]const u8{ "method", "target", "user_agent", "referer", "request_id" }) |k| {
        try testing.expectEqualStrings(payload, parsed.value.object.get(k).?.string);
    }
    // …and no replacement character was invented along the way.
    try testing.expectEqual(@as(?usize, null), std.mem.find(u8, out, replacement));
}

test "logfmt/Combined pass ill-formed bytes through — byte-oriented formats, deliberately" {
    // Scope statement, pinned: only JSON Lines carries an encoding requirement
    // (RFC 8259), so only JSON Lines sanitizes. logfmt and Combined are
    // byte-oriented text formats and a consumer of theirs (goaccess 1.10.2,
    // measured) reads such a line fine. Changing them would cost the byte-exact
    // round trip they still give. If this ever goes red, SPEC.md's
    // "what is preserved" table is wrong, not this test.
    var buf: [1024]u8 = undefined;
    var entry = sampleEntry();
    entry.user_agent = "curl\xffbad";

    var lw: std.Io.Writer = .fixed(&buf);
    try writeLogfmt(entry, &lw);
    try testing.expect(std.mem.findScalar(u8, lw.buffered(), 0xFF) != null);

    var cbuf: [1024]u8 = undefined;
    var cw: std.Io.Writer = .fixed(&cbuf);
    try writeCombined(entry, &cw);
    try testing.expect(std.mem.findScalar(u8, cw.buffered(), 0xFF) != null);

    // …while the same entry's JSON Lines record carries no such byte.
    var jbuf: [1024]u8 = undefined;
    var jw: std.Io.Writer = .fixed(&jbuf);
    try writeJsonLines(entry, &jw);
    try testing.expectEqual(@as(?usize, null), std.mem.findScalar(u8, jw.buffered(), 0xFF));
}

test {
    _ = @import("bench.zig");
    _ = @import("sink.zig");
    _ = @import("async_sink.zig");
    _ = @import("logformat.zig");
    _ = @import("middleware.zig");
    _ = @import("timefmt.zig");
    _ = @import("filewriter.zig");
}

test "writeJsonLines: target reads back as Python's decode('utf-8', 'replace') (tools/json_path_oracle.py)" {
    // External anchor for the substitution policy (moved from `metrics` with
    // its access-log writer, 2026-10-06): 333 paths -- 33 crafted at every
    // Unicode Table 3-7 edge, 300 drawn from bytes around them -- each
    // written as `target`, the line parsed, and the field compared with what
    // Python reads the same bytes as. Per-byte substitution fails on every
    // truncated prefix (`E2 82` -> two U+FFFD where Python gives one).
    const vectors = @import("json_path_vectors.zig").cases;
    var bad: usize = 0;
    for (vectors) |c| {
        var buf: [1024]u8 = undefined;
        var w: std.Io.Writer = .fixed(&buf);
        try writeJsonLines(.{ .timestamp_ns = 0, .method = "GET", .target = c.path, .status = 200 }, &w);
        const parsed = try std.json.parseFromSlice(std.json.Value, testing.allocator, w.buffered(), .{});
        defer parsed.deinit();
        const got = parsed.value.object.get("target").?.string;
        if (!std.mem.eql(u8, got, c.want)) {
            bad += 1;
            std.debug.print("target {any}: got {any}, want {any}\n", .{ c.path, got, c.want });
        }
    }
    try testing.expectEqual(@as(usize, 0), bad);
}

// ── external anchor: Python json + Go encoding/json + jq read JSON Lines ───
// See json_oracle_test.zig / tools/interop.zig / tools/json_oracle.py.
test {
    _ = @import("json_oracle_test.zig");
    _ = @import("lead_test.zig");
}

// ── Entry.extra ──────────────────────────────────────────────────────────

fn renderBoth(e: Entry, jbuf: []u8, lbuf: []u8) !struct { json: []const u8, logfmt: []const u8 } {
    var jw: std.Io.Writer = .fixed(jbuf);
    try writeJsonLines(e, &jw);
    var lw: std.Io.Writer = .fixed(lbuf);
    try writeLogfmt(e, &lw);
    return .{ .json = jw.buffered(), .logfmt = lw.buffered() };
}

test "extra: byte-exact goldens, appended after the fixed fields in JSON Lines and logfmt" {
    var e = sampleEntry();
    e.extra = &.{
        .{ .key = "tenant", .value = "acme" },
        .{ .key = "cache.status", .value = "HIT MISS" },
    };
    var jb: [1024]u8 = undefined;
    var lb: [1024]u8 = undefined;
    const out = try renderBoth(e, &jb, &lb);
    try testing.expect(std.mem.endsWith(u8, out.json, "\"span_id\":\"b7ad6b7169203331\",\"tenant\":\"acme\",\"cache.status\":\"HIT MISS\"}\n"));
    try testing.expect(std.mem.endsWith(u8, out.logfmt, " span_id=b7ad6b7169203331 tenant=acme cache.status=\"HIT MISS\"\n"));
    // Combined is a fixed format: it ignores extra.
    var cb1: [512]u8 = undefined;
    var cb2: [512]u8 = undefined;
    var c1: std.Io.Writer = .fixed(&cb1);
    var c2: std.Io.Writer = .fixed(&cb2);
    try writeCombined(e, &c1);
    try writeCombined(sampleEntry(), &c2);
    try testing.expectEqualStrings(c2.buffered(), c1.buffered());
}

test "extra: typed values, literal lines (JSON unquoted, logfmt plain text)" {
    var e = sampleEntry();
    e.extra = &.{
        Field.uint("bytes_cached", 512),
        Field.int("delta", -7),
        Field.float("ratio", 0.5),
        Field.float("big", 1e21),
        Field.float("tiny", 1.5e-7),
        Field.float("whole", 3),
        Field.boolean("hit", true),
        .{ .key = "off", .typed = .{ .boolean = false }, .value = "ignored" },
        .{ .key = "name", .value = "512" }, // an untyped "512" stays a string
    };
    var jb: [1024]u8 = undefined;
    var lb: [1024]u8 = undefined;
    const out = try renderBoth(e, &jb, &lb);
    try testing.expect(std.mem.endsWith(u8, out.json, ",\"bytes_cached\":512,\"delta\":-7,\"ratio\":0.5,\"big\":1e21,\"tiny\":1.5e-7,\"whole\":3,\"hit\":true,\"off\":false,\"name\":\"512\"}\n"));
    try testing.expect(std.mem.endsWith(u8, out.logfmt, " bytes_cached=512 delta=-7 ratio=0.5 big=1e21 tiny=1.5e-7 whole=3 hit=true off=false name=512\n"));
    const parsed = try std.json.parseFromSlice(std.json.Value, testing.allocator, out.json, .{});
    defer parsed.deinit();
    try testing.expectEqual(@as(i64, 512), parsed.value.object.get("bytes_cached").?.integer);
    try testing.expect(parsed.value.object.get("hit").?.bool);
}

test "extra: NaN and infinities are the strings \"NaN\", \"+Inf\", \"-Inf\" (zerolog's choice)" {
    var e = sampleEntry();
    e.extra = &.{
        Field.float("a", std.math.nan(f64)),
        Field.float("b", std.math.inf(f64)),
        Field.float("c", -std.math.inf(f64)),
        Field.float("d", -0.0),
    };
    var jb: [1024]u8 = undefined;
    var lb: [1024]u8 = undefined;
    const out = try renderBoth(e, &jb, &lb);
    try testing.expect(std.mem.endsWith(u8, out.json, ",\"a\":\"NaN\",\"b\":\"+Inf\",\"c\":\"-Inf\",\"d\":-0}\n"));
    try testing.expect(std.mem.endsWith(u8, out.logfmt, " a=NaN b=+Inf c=-Inf d=-0\n"));
}

test "extra: any integer or float bit pattern is one valid JSON number, never a line break-out" {
    var prng = std.Random.DefaultPrng.init(0x7e57);
    const r = prng.random();
    var jb: [1024]u8 = undefined;
    var lb: [1024]u8 = undefined;
    for (0..3000) |i| {
        const fv: f64 = @bitCast(r.int(u64));
        const iv: i64 = if (i == 0) std.math.minInt(i64) else r.int(i64);
        var e = sampleEntry();
        e.extra = &.{ Field.float("f", fv), Field.int("i", iv), Field.uint("u", @bitCast(iv)) };
        const out = try renderBoth(e, &jb, &lb);
        try testing.expectEqual(@as(usize, 1), std.mem.count(u8, out.json, "\n"));
        try testing.expectEqual(@as(usize, 1), std.mem.count(u8, out.logfmt, "\n"));
        const parsed = try std.json.parseFromSlice(std.json.Value, testing.allocator, out.json, .{});
        defer parsed.deinit();
        const got = parsed.value.object.get("f").?;
        if (std.math.isFinite(fv)) {
            const back: f64 = switch (got) {
                .float => |x| x,
                .integer => |x| @floatFromInt(x),
                .number_string => |x| try std.fmt.parseFloat(f64, x),
                else => return error.NotANumber,
            };
            try testing.expectEqual(fv, back);
        } else try testing.expect(got == .string);
        try testing.expectEqual(iv, parsed.value.object.get("i").?.integer);
    }
}

test "extra: extraValue is null for a typed field, extraText renders it" {
    const extra = [_]Field{ Field.uint("n", 42), .{ .key = "s", .value = "x" } };
    var buf: [Field.max_text_len]u8 = undefined;
    try testing.expectEqual(@as(?[]const u8, null), extraValue(&extra, "n"));
    try testing.expectEqualStrings("x", extraValue(&extra, "s").?);
    try testing.expectEqualStrings("42", extraText(&extra, "n", &buf).?);
    try testing.expectEqualStrings("x", extraText(&extra, "s", &buf).?);
    try testing.expectEqual(@as(?[]const u8, null), extraText(&extra, "m", &buf));
}

test "extra: typed numbers at their limits and floats at the decimal/exponent boundaries (Go encoding/json shape)" {
    var e = sampleEntry();
    // Expected texts by hand: the decimal digits of 2^64-1, -2^63 and 2^63-1; the
    // boundary rule of Go's encoding/json (exponent form iff |x| < 1e-6 or |x| >= 1e21),
    // a negative float keeps its sign in both forms.
    e.extra = &.{
        Field.uint("umax", std.math.maxInt(u64)),
        Field.int("imin", std.math.minInt(i64)),
        Field.int("imax", std.math.maxInt(i64)),
        Field.float("neg", -0.5),
        Field.float("negtiny", -1.5e-7),
        Field.float("negbig", -1e21),
        Field.float("lo", 1e-6),
        Field.float("below", 9.99999e-7),
        Field.float("hi", 1e20),
    };
    var jb: [1024]u8 = undefined;
    var lb: [1024]u8 = undefined;
    const out = try renderBoth(e, &jb, &lb);
    try testing.expect(std.mem.endsWith(u8, out.json, ",\"umax\":18446744073709551615,\"imin\":-9223372036854775808,\"imax\":9223372036854775807,\"neg\":-0.5,\"negtiny\":-1.5e-7,\"negbig\":-1e21,\"lo\":0.000001,\"below\":9.99999e-7,\"hi\":100000000000000000000}\n"));
    try testing.expect(std.mem.endsWith(u8, out.logfmt, " umax=18446744073709551615 imin=-9223372036854775808 imax=9223372036854775807 neg=-0.5 negtiny=-1.5e-7 negbig=-1e21 lo=0.000001 below=9.99999e-7 hi=100000000000000000000\n"));
}

test "extra: the many-fields path agrees with the plain scan on repeats, case folds and fixed keys" {
    var keys: [300][]const u8 = undefined;
    var store: [300][12]u8 = undefined;
    for (&keys, 0..) |*k, i| {
        // Repeats at several distances, some differing only in case, some fixed keys, some invalid.
        const n: usize = switch (i % 5) {
            0 => i / 5, // each repeated later by case 1
            1 => (i - 1) / 5,
            2 => i + 1000,
            3 => 7,
            else => i,
        };
        var text = std.mem.print(&store[i], "k{d}", .{n}) catch unreachable;
        if (i % 5 == 1) text[0] = 'K';
        k.* = switch (i) {
            40 => "STATUS",
            41 => "bad key",
            else => text,
        };
    }
    var extra: [300]Field = undefined;
    for (&extra, keys) |*f, k| f.* = .{ .key = k, .value = "v" };
    var seen: ExtraSeen = undefined;
    seen.prime(&extra);
    for (0..extra.len) |i| try testing.expectEqual(extraRenderable(&extra, i), seen.renderable(&extra, i));
}

/// Both writers on `extra` as given and on the fields the plain scan keeps: the bytes must agree.
fn expectExtraLikePlainScan(extra: []const Field) !void {
    var kept: [64]Field = undefined;
    var n: usize = 0;
    for (0..extra.len) |i| if (extraRenderable(extra, i)) {
        kept[n] = extra[i];
        n += 1;
    };
    var jb: [8192]u8 = undefined;
    var lb: [8192]u8 = undefined;
    var e = sampleEntry();
    e.extra = extra;
    const got = try renderBoth(e, &jb, &lb);
    var jb2: [8192]u8 = undefined;
    var lb2: [8192]u8 = undefined;
    e.extra = kept[0..n];
    const want = try renderBoth(e, &jb2, &lb2);
    try testing.expectEqualStrings(want.json, got.json);
    try testing.expectEqualStrings(want.logfmt, got.logfmt);
}

test "mutation 2026-11-25: extra: few fields never consult the filter; many fields prime it from the first sixteen" {
    var store: [40][8]u8 = undefined;
    var extra: [40]Field = undefined;
    // Up to sixteen fields: every key repeated in another case (the filter holds no data here).
    for (0..8) |i| {
        extra[i] = .{ .key = std.mem.print(&store[i], "g{d}", .{i}) catch unreachable, .value = "v" };
        extra[8 + i] = .{ .key = std.mem.print(&store[8 + i], "G{d}", .{i}) catch unreachable, .value = "w" };
    }
    try expectExtraLikePlainScan(extra[0..16]);
    // Past sixteen: the first sixteen unique, field 16 unique and repeated by 17,
    // then repeats of the first sixteen in another case, and a key past the 64-byte limit.
    for (0..16) |i| extra[i] = .{ .key = std.mem.print(&store[i], "g{d}", .{i}) catch unreachable, .value = "v" };
    extra[16] = .{ .key = "h16", .value = "v" };
    extra[17] = .{ .key = "H16", .value = "w" };
    for (0..10) |i| extra[18 + i] = .{ .key = std.mem.print(&store[18 + i], "G{d}", .{i}) catch unreachable, .value = "w" };
    extra[28] = .{ .key = strRepeat("a", 70), .value = "v" };
    extra[29] = .{ .key = "tail", .value = "v" };
    try expectExtraLikePlainScan(extra[0..30]);
}

test "extra: empty, and a list of only unusable keys, change no output byte" {
    var jb: [1024]u8 = undefined;
    var lb: [1024]u8 = undefined;
    const base = try renderBoth(sampleEntry(), &jb, &lb);
    var e = sampleEntry();
    e.extra = &.{ .{ .key = "", .value = "x" }, .{ .key = "status", .value = "x" }, .{ .key = "a b", .value = "x" } };
    var jb2: [1024]u8 = undefined;
    var lb2: [1024]u8 = undefined;
    const skipped = try renderBoth(e, &jb2, &lb2);
    try testing.expectEqualStrings(base.json, skipped.json);
    try testing.expectEqualStrings(base.logfmt, skipped.logfmt);
}

test "extra: a key cannot forge, shadow or duplicate a field -- it is skipped" {
    const long65 = strRepeat("k", 65);
    const bad_keys = [_][]const u8{
        "",         long65,        "a b",    "a=b",    "a\"b",   "a\nb",     "a\rb",   "a\x00b",        "{x}",            "k\xc3\xa9",  "a,b",        "a:b",     "\\",
        // Collisions with every fixed key, exact and case-folded.
        "ts",       "remote_addr", "user",   "method", "target", "protocol", "status", "request_bytes", "response_bytes", "latency_ns", "user_agent", "referer", "request_id",
        "trace_id", "span_id",     "STATUS", "Method",
    };
    var jb: [4096]u8 = undefined;
    var lb: [4096]u8 = undefined;
    const base = try renderBoth(sampleEntry(), &jb, &lb);
    for (bad_keys) |k| {
        var e = sampleEntry();
        e.extra = &.{.{ .key = k, .value = "FORGED" }};
        var jb2: [4096]u8 = undefined;
        var lb2: [4096]u8 = undefined;
        const out = try renderBoth(e, &jb2, &lb2);
        testing.expectEqualStrings(base.json, out.json) catch |err| {
            std.debug.print("key {any} was rendered in JSON\n", .{k});
            return err;
        };
        testing.expectEqualStrings(base.logfmt, out.logfmt) catch |err| {
            std.debug.print("key {any} was rendered in logfmt\n", .{k});
            return err;
        };
    }
    // Boundary: 64 bytes is the longest valid key (positive control for the bound).
    var e = sampleEntry();
    e.extra = &.{.{ .key = strRepeat("k", 64), .value = "v" }};
    var jb3: [4096]u8 = undefined;
    var lb3: [4096]u8 = undefined;
    const ok = try renderBoth(e, &jb3, &lb3);
    try testing.expect(std.mem.find(u8, ok.json, "\"" ++ strRepeat("k", 64) ++ "\":\"v\"") != null);
    // A repeated key: the first wins, the second is skipped (also case-folded).
    e.extra = &.{ .{ .key = "dup", .value = "first" }, .{ .key = "DUP", .value = "second" }, .{ .key = "dup", .value = "third" } };
    const dup = try renderBoth(e, &jb3, &lb3);
    try testing.expect(std.mem.endsWith(u8, dup.logfmt, " dup=first\n"));
    try testing.expect(std.mem.endsWith(u8, dup.json, ",\"dup\":\"first\"}\n"));
}

test "extra: values get the same escaping as the fixed fields (the adversarial corpus)" {
    var e = sampleEntry();
    e.extra = &.{ .{ .key = "a", .value = evil_payload }, .{ .key = "b", .value = "\xff\xed\xa0\x80\"\\" } };
    var jb: [2048]u8 = undefined;
    var lb: [2048]u8 = undefined;
    const out = try renderBoth(e, &jb, &lb);
    try expectOneLine(out.json);
    try expectOneLine(out.logfmt);
    const parsed = try std.json.parseFromSlice(std.json.Value, testing.allocator, out.json, .{});
    defer parsed.deinit();
    const obj = parsed.value.object;
    try testing.expectEqualStrings(evil_payload, obj.get("a").?.string); // byte-exact for valid UTF-8
    try testing.expect(std.mem.find(u8, obj.get("b").?.string, replacement) != null); // ill-formed -> U+FFFD
}

test "extra: a value cannot split a logfmt pair or start a second record" {
    var e = sampleEntry();
    e.extra = &.{.{ .key = "note", .value = "x\" status=999\nts=0 " }};
    var jb: [2048]u8 = undefined;
    var lb: [2048]u8 = undefined;
    const out = try renderBoth(e, &jb, &lb);
    try expectOneLine(out.logfmt);
    try testing.expect(std.mem.endsWith(u8, out.logfmt, " note=\"x\\\" status=999\\nts=0 \"\n"));
    for (out.logfmt[0 .. out.logfmt.len - 1]) |c| try testing.expect(c >= 0x20 and c != 0x7F);
}

test "entryFromRequest: user and extra options reach the Entry" {
    var body: http.Server.RequestBody = .{ .none = .fixed("") };
    const req = testRequest("", "/", false, &body, null);
    var out_buf: [64]u8 = undefined;
    var out: std.Io.Writer = .fixed(&out_buf);
    var chunk_buf: [16]u8 = undefined;
    var body_buf: [64]u8 = undefined;
    var res: http.Server.ResponseWriter = .init(&out, &body_buf, &chunk_buf, .{});
    res.setStatus(200);
    var addr_buf: [64]u8 = undefined;
    const extra = [_]Field{.{ .key = "k", .value = "v" }};
    const entry = entryFromRequest(&req, &res, &addr_buf, .{ .timestamp_ns = 1, .user = "u1", .extra = &extra });
    try testing.expectEqualStrings("u1", entry.user.?);
    try testing.expectEqual(@as(usize, 1), entry.extra.len);
}

// ── LogFormat == writeCombined / Common Log Format ───────────────────────

const combined_template = "%h %l %u %t \"%r\" %>s %b \"%{Referer}i\" \"%{User-agent}i\"";
const clf_template = "%h %l %u %t \"%r\" %>s %b";

fn expectCombinedEquivalent(e: Entry) !void {
    const f = comptime LogFormat.comptimeParse(combined_template);
    var b1: [8192]u8 = undefined;
    var b2: [8192]u8 = undefined;
    var w1: std.Io.Writer = .fixed(&b1);
    var w2: std.Io.Writer = .fixed(&b2);
    try writeCombined(e, &w1);
    try f.write(e, &w2);
    try testing.expectEqualStrings(w1.buffered(), w2.buffered());
    // CLF is exactly the Combined line up to the referer field.
    const clf = comptime LogFormat.comptimeParse(clf_template);
    var b3: [8192]u8 = undefined;
    var w3: std.Io.Writer = .fixed(&b3);
    try clf.write(e, &w3);
    const common = w3.buffered();
    try testing.expect(std.mem.startsWith(u8, w1.buffered(), common[0 .. common.len - 1]));
    try testing.expect(std.mem.startsWith(u8, w1.buffered()[common.len - 1 ..], " \""));
}

test "LogFormat: the Combined template renders byte-identical to writeCombined (goldens and corpus)" {
    try expectCombinedEquivalent(sampleEntry());
    var e = sampleEntry();
    e.time_formatted = null;
    e.remote_addr = null;
    e.response_bytes = null;
    e.user_agent = null;
    e.referer = null;
    try expectCombinedEquivalent(e);
    e.response_bytes = 0;
    e.remote_addr = "[2001:db8::1]:443";
    try expectCombinedEquivalent(e);
    for ([_]?[]const u8{ "svc-billing", "", "a b \"c\" [d] \r\nforged", null }) |u| {
        e.user = u;
        try expectCombinedEquivalent(e);
    }
    // The shared adversarial payloads in every escaped slot.
    e = sampleEntry();
    e.user_agent = evil_payload;
    e.referer = "Mozilla\" \r\n127.0.0.1 - - [x] \"GET / HTTP/1.1\" 200 1 \"-\" \"-";
    e.method = evil_payload;
    e.target = evil_payload;
    e.protocol = evil_payload;
    e.remote_addr = evil_payload;
    e.time_formatted = "x] \"forged\" [";
    e.user = evil_payload;
    try expectCombinedEquivalent(e);
    // The fuzz corpus (ill-formed UTF-8, overlongs, maximal fields, empties).
    for (fuzz_corpus) |input| {
        var smith: std.testing.Smith = .{ .in = input };
        var pool: [10 * fuzz_field_max]u8 = undefined;
        try expectCombinedEquivalent(fuzzEntry(std.testing.Smith, &smith, &pool));
    }
    // And 300 deterministic random draws, as the harnesses use.
    for (0..300) |seed| {
        var prng = std.Random.DefaultPrng.init(seed);
        var rng: fuzz_driver.Rng = .{ .r = prng.random() };
        var pool: [10 * fuzz_field_max]u8 = undefined;
        try expectCombinedEquivalent(fuzzEntry(fuzz_driver.Rng, &rng, &pool));
    }
}

test "LogFormat: Common Log Format golden, and a fixed %{key}x line over extra" {
    var buf: [512]u8 = undefined;
    var w: std.Io.Writer = .fixed(&buf);
    const clf = comptime LogFormat.comptimeParse(clf_template);
    try clf.write(sampleEntry(), &w);
    try testing.expectEqualStrings("192.0.2.1 - - [22/Jul/2026:10:00:00 +0000] \"GET /status?x=1 HTTP/1.1\" 200 512\n", w.buffered());

    var e = sampleEntry();
    e.extra = &.{.{ .key = "tenant", .value = "ac\"me" }};
    w = .fixed(&buf);
    const ex = comptime LogFormat.comptimeParse("%{tenant}x %D");
    try ex.write(e, &w);
    try testing.expectEqualStrings("ac\\\"me 1500\n", w.buffered());
}

// ── audit 2026-10-25 (axis A1): sweeps that pin every byte class of the escapers ──

test "isValidExtraKey: exactly [A-Za-z0-9_.-] over every byte value, alone and inside a longer key" {
    // Reference is the grammar in the `Field` doc, written as a predicate over
    // `std.ascii`, not the switch under test. A boundary neighbour of every
    // range ('@' '[' '`' '{' '/' ':' '}') is in the sweep.
    for (0..256) |b| {
        const c: u8 = @intCast(b);
        const want = std.ascii.isAlphanumeric(c) or c == '_' or c == '.' or c == '-';
        try testing.expectEqual(want, isValidExtraKey(&.{c}));
        try testing.expectEqual(want, isValidExtraKey(&.{ 'a', 'b', c, 'd' }));
    }
    try testing.expect(!isValidExtraKey(""));
    try testing.expect(isValidExtraKey("key"));
}

test "extraValue: the first of two equal keys wins, and the match is exact (case-sensitive)" {
    const ex = [_]Field{
        .{ .key = "k", .value = "first" },
        .{ .key = "k", .value = "second" },
        .{ .key = "Tenant", .value = "T" },
    };
    try testing.expectEqualStrings("first", extraValue(&ex, "k").?);
    try testing.expectEqualStrings("T", extraValue(&ex, "Tenant").?);
    try testing.expect(extraValue(&ex, "tenant") == null);
    try testing.expect(extraValue(&ex, "nope") == null);
    try testing.expect(extraValue(&.{}, "k") == null);
}

test "escapers: every ASCII byte as a lone value and between letters -- JSON, logfmt, Combined, Combined %u" {
    // One expectation per byte class, derived from the SPEC tables (not from
    // the switch arms): JSON RFC 8259 §7, logfmt "Log-injection escaping",
    // `ap_escape_logitem` + `]` for Combined.
    for (0..128) |b| {
        const c: u8 = @intCast(b);
        const ctl = c < 0x20 or c == 0x7F;
        for ([_][]const u8{ "", "a", "ab" }) |pre| {
            var vbuf: [8]u8 = undefined;
            const v = try std.fmt.bufPrint(&vbuf, "{s}{c}b", .{ pre, c });
            var exp_buf: [48]u8 = undefined;
            var out_buf: [64]u8 = undefined;

            // JSON string
            const ej = blk: {
                const body = switch (c) {
                    '"' => try std.fmt.bufPrint(&exp_buf, "\\\"", .{}),
                    '\\' => try std.fmt.bufPrint(&exp_buf, "\\\\", .{}),
                    0x08 => try std.fmt.bufPrint(&exp_buf, "\\b", .{}),
                    0x09 => try std.fmt.bufPrint(&exp_buf, "\\t", .{}),
                    0x0A => try std.fmt.bufPrint(&exp_buf, "\\n", .{}),
                    0x0C => try std.fmt.bufPrint(&exp_buf, "\\f", .{}),
                    0x0D => try std.fmt.bufPrint(&exp_buf, "\\r", .{}),
                    else => if (c < 0x20)
                        try std.fmt.bufPrint(&exp_buf, "\\u00{x:0>2}", .{c})
                    else
                        try std.fmt.bufPrint(&exp_buf, "{c}", .{c}),
                };
                var full: [64]u8 = undefined;
                break :blk try std.fmt.bufPrint(&full, "\"{s}{s}b\"", .{ pre, body });
            };
            var jw: std.Io.Writer = .fixed(&out_buf);
            try writeJsonString(&jw, v);
            try testing.expectEqualStrings(ej, jw.buffered());

            // logfmt value
            const quote = ctl or c == ' ' or c == '"' or c == '=' or c == '\\';
            const body_l = switch (c) {
                '"' => try std.fmt.bufPrint(&exp_buf, "\\\"", .{}),
                '\\' => try std.fmt.bufPrint(&exp_buf, "\\\\", .{}),
                '\n' => try std.fmt.bufPrint(&exp_buf, "\\n", .{}),
                '\r' => try std.fmt.bufPrint(&exp_buf, "\\r", .{}),
                '\t' => try std.fmt.bufPrint(&exp_buf, "\\t", .{}),
                else => if (ctl)
                    try std.fmt.bufPrint(&exp_buf, "\\u00{x:0>2}", .{c})
                else
                    try std.fmt.bufPrint(&exp_buf, "{c}", .{c}),
            };
            var full_l: [64]u8 = undefined;
            const el = if (quote)
                try std.fmt.bufPrint(&full_l, "\"{s}{s}b\"", .{ pre, body_l })
            else
                try std.fmt.bufPrint(&full_l, "{s}{c}b", .{ pre, c });
            var lw: std.Io.Writer = .fixed(&out_buf);
            try writeLogfmtValue(&lw, v, .{});
            try testing.expectEqualStrings(el, lw.buffered());

            // Combined escaper
            const body_c = switch (c) {
                '"' => try std.fmt.bufPrint(&exp_buf, "\\\"", .{}),
                '\\' => try std.fmt.bufPrint(&exp_buf, "\\\\", .{}),
                else => if (ctl)
                    try std.fmt.bufPrint(&exp_buf, "\\x{x:0>2}", .{c})
                else
                    try std.fmt.bufPrint(&exp_buf, "{c}", .{c}),
            };
            var full_c: [64]u8 = undefined;
            const ec = try std.fmt.bufPrint(&full_c, "{s}{s}b", .{ pre, body_c });
            var cw: std.Io.Writer = .fixed(&out_buf);
            try writeClfEscaped(&cw, v);
            try testing.expectEqualStrings(ec, cw.buffered());

            // Combined %u: the Combined escaper plus space, '"', '[' and ']' hex-escaped
            const body_u = if (c == ' ' or c == '"' or c == '[' or c == ']')
                try std.fmt.bufPrint(&exp_buf, "\\x{x:0>2}", .{c})
            else
                body_c;
            var full_u: [64]u8 = undefined;
            const eu = try std.fmt.bufPrint(&full_u, "{s}{s}b", .{ pre, body_u });
            var uw: std.Io.Writer = .fixed(&out_buf);
            try writeClfUser(&uw, v);
            try testing.expectEqualStrings(eu, uw.buffered());
        }
    }
    // Non-ASCII bytes are byte-oriented in logfmt/Combined (SPEC "Encoding contract").
    for (0x80..256) |b| {
        const c: u8 = @intCast(b);
        var out_buf: [16]u8 = undefined;
        var lw: std.Io.Writer = .fixed(&out_buf);
        try writeLogfmtValue(&lw, &.{ 'a', c, 'b' }, .{});
        try testing.expectEqualSlices(u8, &.{ 'a', c, 'b' }, lw.buffered());
        var cw: std.Io.Writer = .fixed(&out_buf);
        try writeClfEscaped(&cw, &.{ 'a', c, 'b' });
        try testing.expectEqualSlices(u8, &.{ 'a', c, 'b' }, cw.buffered());
    }
}

test "hostOnly: port stripped from host:port and [v6]:port, bare IPv6 and malformed input left alone" {
    const cases = [_][2][]const u8{
        .{ "192.0.2.1:54321", "192.0.2.1" },
        .{ "192.0.2.1", "192.0.2.1" },
        .{ "[::1]:8080", "::1" },
        .{ "[::1]", "::1" },
        .{ "[2001:db8::1]:443", "2001:db8::1" },
        .{ "::1", "::1" },
        .{ "fe80::1", "fe80::1" },
        .{ "2001:db8::1", "2001:db8::1" },
        .{ "a:b:c", "a:b:c" },
        .{ "[::1", "[::1" }, // unterminated bracket: kept whole, escaped later
        .{ "[", "[" },
        .{ "[]", "" },
        .{ "host:", "host" },
        .{ ":80", "" },
        .{ "", "" },
    };
    for (cases) |c| try testing.expectEqualStrings(c[1], hostOnly(c[0]));
}

test "writeClfUser: a user holding [ and ] gets both hex-escaped, lower-case hex" {
    var buf: [64]u8 = undefined;
    var w: std.Io.Writer = .fixed(&buf);
    try writeClfUser(&w, "x[y]z \"q\"");
    try testing.expectEqualStrings("x\\x5by\\x5dz\\x20\\x22q\\x22", w.buffered());
}

test "entryFromRequest: request_id, trace_id, span_id and user each land in their own field" {
    var body: http.Server.RequestBody = .{ .none = .fixed("") };
    const req = testRequest("", "/", false, &body, null);
    var out_buf: [64]u8 = undefined;
    var out: std.Io.Writer = .fixed(&out_buf);
    var chunk_buf: [16]u8 = undefined;
    var body_buf: [64]u8 = undefined;
    var res: http.Server.ResponseWriter = .init(&out, &body_buf, &chunk_buf, .{});
    res.setStatus(200);
    var addr_buf: [64]u8 = undefined;
    const e = entryFromRequest(&req, &res, &addr_buf, .{
        .timestamp_ns = 1,
        .time_formatted = "T",
        .request_id = "rid",
        .trace_id = "tid",
        .span_id = "sid",
        .user = "usr",
    });
    try testing.expectEqualStrings("rid", e.request_id.?);
    try testing.expectEqualStrings("tid", e.trace_id.?);
    try testing.expectEqualStrings("sid", e.span_id.?);
    try testing.expectEqualStrings("usr", e.user.?);
    try testing.expectEqualStrings("T", e.time_formatted.?);
    // Content-Length 42 from the head is the default; the override wins; null stays null.
    try testing.expectEqual(@as(?u64, 42), e.request_bytes);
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

// ── mutation run 2026-11-07 (whole module): tests for the survivors ──────

test "mutation 2026-11-07: a quoted logfmt value keeps non-ASCII and ill-formed bytes raw" {
    var buf: [64]u8 = undefined;
    var w: std.Io.Writer = .fixed(&buf);
    try writeLogfmtValue(&w, "a \xc3\xa9\x80\xff", .{});
    try testing.expectEqualStrings("\"a \xc3\xa9\x80\xff\"", w.buffered());
}

test "mutation 2026-11-07: %h escapes a quote and a backslash, [ in %t stays, hostOnly stops at the first ]" {
    var buf: [128]u8 = undefined;
    var w: std.Io.Writer = .fixed(&buf);
    try writeClfHost(&w, "a\"b\\c");
    try testing.expectEqualStrings("a\\x22b\\\\c", w.buffered());
    w = .fixed(&buf);
    try writeClfTime(&w, .{ .timestamp_ns = 0, .time_formatted = "a[b]c", .method = "GET", .target = "/", .status = 200 });
    try testing.expectEqualStrings("a[b\\x5dc", w.buffered());
    try testing.expectEqualStrings("::1", hostOnly("[::1]]:80"));
}

test "mutation 2026-11-07: entryFromRequest takes the method from the request" {
    var body: http.Server.RequestBody = .{ .none = .fixed("") };
    var req = testRequest("", "/", false, &body, null);
    req.method = .post;
    var out_buf: [64]u8 = undefined;
    var out: std.Io.Writer = .fixed(&out_buf);
    var chunk_buf: [16]u8 = undefined;
    var body_buf: [64]u8 = undefined;
    var res: http.Server.ResponseWriter = .init(&out, &body_buf, &chunk_buf, .{});
    var addr_buf: [64]u8 = undefined;
    try testing.expectEqualStrings("POST", entryFromRequest(&req, &res, &addr_buf, .{ .timestamp_ns = 0 }).method);
}
