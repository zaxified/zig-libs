// SPDX-License-Identifier: MIT

//! Content-Security-Policy builder: typed directives, helmet's `useDefaults`
//! merge semantics, validation, and per-response nonces.
//!
//! One rendering core serves both worlds:
//!
//! - `build(comptime spec)` -- the whole policy is rendered, merged and
//!   validated at compile time; the result is a `[]const u8` in rodata, fit
//!   for `Options.content_security_policy` (and therefore `applyStatic`).
//!   Every validation failure is a `@compileError`.
//! - `render(spec, out)` / `renderNonce(spec, nonce, nonce_in, out)` -- the
//!   same core at run time, into a caller buffer: no allocation, no globals.
//!   Failures are errors (`Error`).
//!
//! Output format is helmet's: directives joined by `;` with no space, values
//! joined by a single space, directives in helmet's default order first and
//! caller-added ones appended in the order given (an override keeps the
//! position of the default it replaces).
//!
//! Validation (helmet 8 refuses unquoted keywords; this goes further because
//! the value goes onto the wire verbatim):
//!
//! - a source-list value that is one of the CSP keywords written *without*
//!   quotes (`self`, `none`, `unsafe-inline`, ...) is `UnquotedKeyword` --
//!   in a browser `self` is a host named "self", never the keyword;
//! - quotes must be balanced (`'self'`), `MalformedQuote` otherwise;
//! - a quoted source must be a CSP3 keyword, `'nonce-<base64>'` or
//!   `'sha256|384|512-<base64>'` of the digest's length, else
//!   `UnknownQuotedSource` (a browser ignores `'selff'`); a directive naming
//!   `'none'` beside other sources is `NoneWithOtherSources` (CSP3 ignores
//!   the `'none'`); a directive outside `Name` is given by the raw string;
//! - a value is one token: no space, no `;` (would start a new directive),
//!   no `,` (would start a new policy), no control characters, no non-ASCII
//!   -- `InvalidCharacter`;
//! - an empty value, or a source-list directive with no value at all
//!   (silently `'none'` in a browser) -- `EmptyValue` / `EmptyDirective`;
//! - values on `upgrade-insecure-requests` / `block-all-mixed-content`
//!   -- `UnexpectedValues`; the same directive twice -- `DuplicateDirective`.

const std = @import("std");

/// Every directive this builder knows. The wire name is the tag name with
/// `_` turned into `-`.
pub const Name = enum {
    default_src,
    script_src,
    script_src_elem,
    script_src_attr,
    style_src,
    style_src_elem,
    style_src_attr,
    img_src,
    font_src,
    connect_src,
    media_src,
    object_src,
    child_src,
    frame_src,
    fenced_frame_src,
    worker_src,
    manifest_src,
    base_uri,
    form_action,
    frame_ancestors,
    sandbox,
    report_uri,
    report_to,
    require_trusted_types_for,
    trusted_types,
    webrtc,
    upgrade_insecure_requests,
    block_all_mixed_content,

    /// Fetch directives and navigation/ancestor source lists: these get the
    /// keyword-quoting check and must not be empty.
    fn isSourceList(n: Name) bool {
        return switch (n) {
            .sandbox, .report_uri, .report_to, .require_trusted_types_for, .trusted_types, .webrtc, .upgrade_insecure_requests, .block_all_mixed_content => false,
            else => true,
        };
    }

    fn isFlag(n: Name) bool {
        return n == .upgrade_insecure_requests or n == .block_all_mixed_content;
    }

    fn mayBeEmpty(n: Name) bool {
        return n.isFlag() or n == .sandbox;
    }
};

/// One directive: its name and its values (source expressions), already in
/// final spelling -- keywords with their quotes (`"'self'"`).
pub const Directive = struct {
    name: Name,
    values: []const []const u8 = &.{},
};

/// A policy description.
pub const Spec = struct {
    /// Start from helmet 8.3.0's `useDefaults` directives (`default_directives`).
    use_defaults: bool = true,
    /// Directives to add; one that is already present (from the defaults)
    /// replaces the default's values in place (helmet's merge rule).
    directives: []const Directive = &.{},
    /// Default directives to drop (helmet: `name: null`). Naming one that is
    /// also in `directives` is `ConflictingRemove`.
    remove: []const Name = &.{},
};

/// helmet 8.3.0's default directives, in its order.
pub const default_directives = [_]Directive{
    .{ .name = .default_src, .values = &.{"'self'"} },
    .{ .name = .base_uri, .values = &.{"'self'"} },
    .{ .name = .font_src, .values = &.{ "'self'", "https:", "data:" } },
    .{ .name = .form_action, .values = &.{"'self'"} },
    .{ .name = .frame_ancestors, .values = &.{"'self'"} },
    .{ .name = .img_src, .values = &.{ "'self'", "data:" } },
    .{ .name = .object_src, .values = &.{"'none'"} },
    .{ .name = .script_src, .values = &.{"'self'"} },
    .{ .name = .script_src_attr, .values = &.{"'none'"} },
    .{ .name = .style_src, .values = &.{ "'self'", "https:", "'unsafe-inline'" } },
    .{ .name = .upgrade_insecure_requests },
};

pub const Error = error{
    UnquotedKeyword,
    MalformedQuote,
    /// A quoted source that is none of the CSP3 keywords, a `'nonce-…'` with
    /// a base64 value, or a `'sha256|384|512-…'` of the right length
    /// (`'selff'`, `'nonce-'`, `'sha256-short'`): a browser ignores it.
    UnknownQuotedSource,
    /// `'none'` together with other sources: CSP3 ignores the `'none'`, so
    /// the policy allows what the rest names, never "nothing".
    NoneWithOtherSources,
    InvalidCharacter,
    EmptyValue,
    EmptyDirective,
    UnexpectedValues,
    DuplicateDirective,
    ConflictingRemove,
    /// The resulting policy has no directive at all.
    NoDirectives,
    /// `nonce_in` names a directive the policy does not contain (adding a
    /// lone `script-src 'nonce-..'` would silently drop what `default-src`
    /// allowed).
    NonceDirectiveMissing,
    /// `nonce_in` names a directive that is not a source list (`sandbox`,
    /// `report-to`, …) or whose source list is `'none'` — a nonce next to
    /// `'none'` silently turns "nothing" into "this nonce".
    NonceDirectiveInvalid,
    NoSpaceLeft,
};

const keywords = [_][]const u8{
    "self",                   "none",             "unsafe-inline",            "unsafe-eval",
    "unsafe-hashes",          "strict-dynamic",   "report-sample",            "wasm-unsafe-eval",
    "unsafe-allow-redirects", "allow-duplicates", "inline-speculation-rules", "trusted-types-eval",
};

/// CSP3 §2.3.1 source expressions that are written in quotes: a keyword
/// (`keywords`, any case), `nonce-<base64-value>` or
/// `sha256|384|512-<base64-value>` (the value's length is the digest's, with
/// or without `=` padding; the alphabet admits base64url too).
fn knownQuotedSource(inner: []const u8) bool {
    for (keywords) |k| if (std.ascii.eqlIgnoreCase(k, inner)) return true;
    if (inner.len > "nonce-".len and std.ascii.eqlIgnoreCase(inner[0.."nonce-".len], "nonce-"))
        return base64Value(inner["nonce-".len..]) != null;
    inline for (.{ .{ "sha256-", 32 }, .{ "sha384-", 48 }, .{ "sha512-", 64 } }) |h| {
        if (inner.len > h[0].len and std.ascii.eqlIgnoreCase(inner[0..h[0].len], h[0])) {
            const body = base64Value(inner[h[0].len..]) orelse return false;
            return body == (h[1] * 4 + 2) / 3;
        }
    }
    return false;
}

/// Length of the non-padding part when `t` is a CSP `base64-value`
/// (`1*( ALPHA / DIGIT / "+" / "/" / "-" / "_" ) *2"="`), else null.
fn base64Value(t: []const u8) ?usize {
    var end = t.len;
    while (end > 0 and t[end - 1] == '=') end -= 1;
    if (t.len - end > 2 or end == 0) return null;
    for (t[0..end]) |c| {
        if (!(std.ascii.isAlphanumeric(c) or c == '+' or c == '/' or c == '-' or c == '_')) return null;
    }
    return end;
}

fn checkValue(name: Name, v: []const u8) Error!void {
    if (v.len == 0) return error.EmptyValue;
    for (v) |c| {
        if (c <= 0x20 or c >= 0x7f or c == ';' or c == ',') return error.InvalidCharacter;
    }
    if (!name.isSourceList()) return;
    const q_first = v[0] == '\'';
    const q_last = v[v.len - 1] == '\'';
    if (q_first or q_last) {
        if (v.len < 2 or !q_first or !q_last) return error.MalformedQuote;
        const inner = v[1 .. v.len - 1];
        if (std.mem.findScalar(u8, inner, '\'') != null) return error.MalformedQuote;
        if (!knownQuotedSource(inner)) return error.UnknownQuotedSource;
        return;
    }
    for (keywords) |k| if (std.ascii.eqlIgnoreCase(k, v)) return error.UnquotedKeyword;
}

const n_names = @typeInfo(Name).@"enum".field_names.len;

/// Output sink: counts when `buf` is null, so one pass sizes and a second
/// fills (the comptime path needs the exact length for its array).
const Out = struct {
    buf: ?[]u8,
    n: usize = 0,

    fn put(o: *Out, s: []const u8) Error!void {
        if (o.buf) |b| {
            if (o.n + s.len > b.len) return error.NoSpaceLeft;
            @memcpy(b[o.n..][0..s.len], s);
        }
        o.n += s.len;
    }

    fn putName(o: *Out, n: Name) Error!void {
        const t = @tagName(n);
        if (o.buf) |b| {
            if (o.n + t.len > b.len) return error.NoSpaceLeft;
            for (t, 0..) |c, i| b[o.n + i] = if (c == '_') '-' else c;
        }
        o.n += t.len;
    }
};

fn renderImpl(spec: Spec, nonce: ?[]const u8, nonce_in: []const Name, buf: ?[]u8) Error!usize {
    var present = @as([n_names]bool, @splat(false));
    var vals: [n_names][]const []const u8 = undefined;
    var order: [n_names]Name = undefined;
    var count: usize = 0;

    if (spec.use_defaults) {
        for (default_directives) |d| {
            const i = @backingInt(d.name);
            present[i] = true;
            vals[i] = d.values;
            order[count] = d.name;
            count += 1;
        }
    }
    // Caller lists are untrusted-length: every pass below is linear in the
    // list (name sets are bitmaps over the closed `Name` enum), never
    // O(list x names). Duplicates in `remove` / `nonce_in` are idempotent
    // (set semantics, as in helmet where directives are object keys).
    var named = @as([n_names]bool, @splat(false));
    for (spec.directives) |d| named[@backingInt(d.name)] = true;
    var removed = @as([n_names]bool, @splat(false));
    for (spec.remove) |r| {
        const i = @backingInt(r);
        if (named[i]) return error.ConflictingRemove;
        removed[i] = true;
    }
    if (count != 0) {
        var k: usize = 0;
        for (order[0..count]) |o| {
            if (removed[@backingInt(o)]) {
                present[@backingInt(o)] = false;
            } else {
                order[k] = o;
                k += 1;
            }
        }
        count = k;
    }
    var seen = @as([n_names]bool, @splat(false));
    for (spec.directives) |d| {
        const i = @backingInt(d.name);
        if (seen[i]) return error.DuplicateDirective;
        seen[i] = true;
        if (!present[i]) {
            present[i] = true;
            order[count] = d.name;
            count += 1;
        }
        vals[i] = d.values;
    }
    if (count == 0) return error.NoDirectives;
    var nonced = @as([n_names]bool, @splat(false));
    for (nonce_in) |n| {
        const i = @backingInt(n);
        if (nonced[i]) continue;
        nonced[i] = true;
        if (!present[i]) return error.NonceDirectiveMissing;
        if (!n.isSourceList()) return error.NonceDirectiveInvalid;
        for (vals[i]) |v| if (std.ascii.eqlIgnoreCase(v, "'none'")) return error.NonceDirectiveInvalid;
    }
    // `Nonce.text` is a public field: a hand-built nonce holding `;`, a space
    // or a quote would inject a directive or a source. Only the CSP
    // `base64-value` alphabet passes(LOW).
    if (nonce) |t| for (t) |c| {
        if (!(std.ascii.isAlphanumeric(c) or c == '+' or c == '/' or c == '-' or c == '_' or c == '=')) return error.InvalidCharacter;
    };

    var out: Out = .{ .buf = buf };
    for (order[0..count], 0..) |name, idx| {
        const values = vals[@backingInt(name)];
        if (name.isFlag() and values.len != 0) return error.UnexpectedValues;
        const with_nonce = nonce != null and nonced[@backingInt(name)];
        if (values.len == 0 and !with_nonce and !name.mayBeEmpty()) return error.EmptyDirective;
        for (values) |v| try checkValue(name, v);
        if (name.isSourceList() and values.len > 1)
            for (values) |v| if (std.ascii.eqlIgnoreCase(v, "'none'")) return error.NoneWithOtherSources;

        if (idx != 0) try out.put(";");
        try out.putName(name);
        for (values) |v| {
            try out.put(" ");
            try out.put(v);
        }
        if (with_nonce) {
            try out.put(" 'nonce-");
            try out.put(nonce.?);
            try out.put("'");
        }
    }
    return out.n;
}

/// Render `spec` at compile time. Any validation failure is a compile error
/// (`csp: <ErrorName>`).
pub fn build(comptime spec: Spec) []const u8 {
    const result = comptime blk: {
        @setEvalBranchQuota(100_000);
        const n = renderImpl(spec, null, &.{}, null) catch |e| @compileError("csp: " ++ @errorName(e));
        var arr: [n]u8 = undefined;
        _ = renderImpl(spec, null, &.{}, &arr) catch unreachable;
        const final = arr;
        break :blk &final;
    };
    return result;
}

/// Render `spec` into `out` at run time; returns the used prefix.
pub fn render(spec: Spec, out: []u8) Error![]const u8 {
    const n = try renderImpl(spec, null, &.{}, out);
    return out[0..n];
}

/// Render `spec` with `'nonce-<nonce>'` appended to each directive in
/// `nonce_in` (typically `&.{ .script_src, .style_src }`), into `out`.
/// ⚠ CSP semantics, not a bug: a browser that understands nonces IGNORES
/// `'unsafe-inline'` in a directive that also carries one — helmet's default
/// `style-src ... 'unsafe-inline'` plus a nonce means un-nonced inline styles
/// stop working (the `'unsafe-inline'` stays only as the fallback for
/// pre-CSP2 browsers, the strict-CSP recommendation).
pub fn renderNonce(spec: Spec, nonce: *const Nonce, nonce_in: []const Name, out: []u8) Error![]const u8 {
    const n = try renderImpl(spec, nonce.slice(), nonce_in, out);
    return out[0..n];
}

/// A per-response CSP nonce: 128 random bits, base64 (RFC 4648 standard
/// alphabet, unpadded -- valid `base64-value` in CSP) = 22 characters.
/// Generate a FRESH one for every response; a reused nonce is no nonce.
pub const Nonce = struct {
    text: [text_len]u8,

    pub const raw_len = 16;
    pub const text_len = 22;

    /// Encode caller-supplied random bytes (any source the caller trusts:
    /// `io.randomSecure`, a test vector, an HSM).
    pub fn fromBytes(raw: *const [raw_len]u8) Nonce {
        var n: Nonce = .{ .text = undefined };
        _ = std.base64.standard_no_pad.Encoder.encode(&n.text, raw);
        return n;
    }

    /// Fresh nonce from the `std.Io` secure random source -- no global RNG.
    pub fn secure(io: std.Io) std.Io.RandomSecureError!Nonce {
        var raw: [raw_len]u8 = undefined;
        try io.randomSecure(&raw);
        defer std.crypto.secureZero(u8, &raw);
        return fromBytes(&raw);
    }

    /// The base64 text: put it in the HTML as `<script nonce="...">`.
    pub fn slice(n: *const Nonce) []const u8 {
        return &n.text;
    }
};

// ── tests ───────────────────────────────────────────────────────────────────

const testing = std.testing;

// helmet 8.3.0 README, "Content-Security-Policy" default, byte for byte
// (directives joined by ";" without a space).
const helmet_default_csp = "default-src 'self';base-uri 'self';font-src 'self' https: data:;" ++
    "form-action 'self';frame-ancestors 'self';img-src 'self' data:;" ++
    "object-src 'none';script-src 'self';script-src-attr 'none';" ++
    "style-src 'self' https: 'unsafe-inline';upgrade-insecure-requests";

test "renderNonce: a hand-built nonce outside the base64-value alphabet is refused" {
    var buf: [512]u8 = undefined;
    const spec: Spec = .{ .use_defaults = false, .directives = &.{.{ .name = .script_src, .values = &.{"'self'"} }} };
    for ([_]u8{ ';', ' ', '\'', ',', '"', '\r', '\n', 0, 0x7f, 0x80 }) |bad| {
        var n = Nonce.fromBytes(&@splat(7));
        n.text[5] = bad;
        try testing.expectError(error.InvalidCharacter, renderNonce(spec, &n, &.{.script_src}, &buf));
    }
    // Every alphabet character (standard and URL-safe base64, padding) passes.
    var n = Nonce.fromBytes(&@splat(7));
    for ("Az09+/-_=") |good| {
        n.text[5] = good;
        _ = try renderNonce(spec, &n, &.{.script_src}, &buf);
    }
}

test "renderNonce: a nonce on 'none' or on a non-source-list directive is refused" {
    var buf: [1024]u8 = undefined;
    const nonce = Nonce.fromBytes(&@splat(7));
    // helmet's defaults have script-src-attr 'none'.
    try testing.expectError(error.NonceDirectiveInvalid, renderNonce(.{}, &nonce, &.{.script_src_attr}, &buf));
    try testing.expectError(error.NonceDirectiveInvalid, renderNonce(.{ .directives = &.{.{ .name = .sandbox }} }, &nonce, &.{.sandbox}, &buf));
    _ = try renderNonce(.{}, &nonce, &.{ .script_src, .style_src }, &buf);
}

test "build: helmet useDefaults output, comptime" {
    try testing.expectEqualStrings(helmet_default_csp, comptime build(.{}));
}

test "build: override keeps the default's position, new directive appended, remove drops" {
    const got = comptime build(.{
        .directives = &.{
            .{ .name = .script_src, .values = &.{ "'self'", "https://cdn.example" } },
            .{ .name = .connect_src, .values = &.{"'self'"} },
        },
        .remove = &.{ .upgrade_insecure_requests, .font_src },
    });
    try testing.expectEqualStrings("default-src 'self';base-uri 'self';form-action 'self';" ++
        "frame-ancestors 'self';img-src 'self' data:;object-src 'none';" ++
        "script-src 'self' https://cdn.example;script-src-attr 'none';" ++
        "style-src 'self' https: 'unsafe-inline';connect-src 'self'", got);
}

test "build: without defaults only the given directives; flag and sandbox without values" {
    const got = comptime build(.{ .use_defaults = false, .directives = &.{
        .{ .name = .default_src, .values = &.{"'none'"} },
        .{ .name = .sandbox },
        .{ .name = .block_all_mixed_content },
        .{ .name = .report_uri, .values = &.{"/csp-report"} },
    } });
    try testing.expectEqualStrings("default-src 'none';sandbox;block-all-mixed-content;report-uri /csp-report", got);
}

test "render (runtime) equals build (comptime) and honours the buffer size" {
    const spec: Spec = .{ .directives = &.{.{ .name = .img_src, .values = &.{ "'self'", "https://i.example" } }} };
    var buf: [512]u8 = undefined;
    try testing.expectEqualStrings(comptime build(spec), try render(spec, &buf));
    var tiny: [10]u8 = undefined;
    try testing.expectError(error.NoSpaceLeft, render(spec, &tiny));
    // exact fit works, one byte less does not
    const want = comptime build(spec);
    var exact: [want.len]u8 = undefined;
    try testing.expectEqualStrings(want, try render(spec, &exact));
    var short: [want.len - 1]u8 = undefined;
    try testing.expectError(error.NoSpaceLeft, render(spec, &short));
}

fn one(name: Name, v: []const u8) Error!void {
    var buf: [512]u8 = undefined;
    const vs = [_][]const u8{v};
    _ = try render(.{ .use_defaults = false, .directives = &.{.{ .name = name, .values = &vs }} }, &buf);
}

test "validation: unquoted keywords are refused, every keyword, any case" {
    for (keywords) |k| try testing.expectError(error.UnquotedKeyword, one(.script_src, k));
    try testing.expectError(error.UnquotedKeyword, one(.default_src, "SELF"));
    try testing.expectError(error.UnquotedKeyword, one(.style_src, "Unsafe-Inline"));
    // quoted is fine; host that merely starts like a keyword is fine
    try one(.script_src, "'self'");
    try one(.script_src, "'unsafe-inline'");
    try one(.script_src, "selfish.example");
    try one(.script_src, "https:");
    // keyword check is for source lists: sandbox / trusted-types take plain tokens
    try one(.sandbox, "allow-scripts");
    try one(.trusted_types, "none");
}

test "validation: quotes must be balanced" {
    try testing.expectError(error.MalformedQuote, one(.script_src, "'self"));
    try testing.expectError(error.MalformedQuote, one(.script_src, "self'"));
    try testing.expectError(error.MalformedQuote, one(.script_src, "'"));
    try testing.expectError(error.MalformedQuote, one(.script_src, "'a'b'"));
}

test "validation: a quoted source is a CSP3 keyword, a nonce or a hash of the right length" {
    const h256: [43]u8 = @splat('A');
    const h384: [64]u8 = @splat('B');
    const h512: [86]u8 = @splat('C');
    try one(.script_src, "'nonce-" ++ "abcDEF012+/-_" ++ "'");
    try one(.script_src, "'NONCE-abc=='");
    try one(.script_src, "'sha256-" ++ &h256 ++ "'");
    try one(.script_src, "'sha256-" ++ h256 ++ "='");
    try one(.script_src, "'sha384-" ++ h384 ++ "'");
    try one(.script_src, "'sha512-" ++ h512 ++ "=='");
    try one(.script_src, "'Strict-Dynamic'");
    for ([_][]const u8{ "'selff'", "'nonce-'", "'nonce-a b'", "'nonce-a$'", "'nonce-==='", "'nonce-='", "'sha256-'", "'sha256-short'", "'sha256-" ++ h256 ++ "==='", "'sha384-" ++ h256 ++ "'", "'sha512-" ++ h384 ++ "'", "'sha1-" ++ h256 ++ "'", "''", "'unsafe'", "'self '" }) |v| {
        const e = one(.script_src, v);
        try testing.expect(std.meta.isError(e));
        try testing.expect(e == error.UnknownQuotedSource or e == error.MalformedQuote or e == error.InvalidCharacter);
    }
    try testing.expectError(error.UnknownQuotedSource, one(.script_src, "'selff'"));
    try testing.expectError(error.UnknownQuotedSource, one(.style_src, "'nonce-'"));
    try testing.expectError(error.UnknownQuotedSource, one(.style_src, "'sha256-short'"));
    // The padded length is not a second spelling of the unpadded one: 44 characters without `=` decode to 33 bytes (delta audit 2026-12-04).
    const h256_44: [44]u8 = @splat('A');
    const h512_88: [88]u8 = @splat('C');
    try testing.expectError(error.UnknownQuotedSource, one(.style_src, "'sha256-" ++ &h256_44 ++ "'"));
    try testing.expectError(error.UnknownQuotedSource, one(.style_src, "'sha512-" ++ &h512_88 ++ "'"));
    // The correct forms stay accepted: unpadded (43 / 64 / 86 characters), padded (44 / 88), base64url characters.
    const h512_86: [86]u8 = @splat('C');
    const url256: [43]u8 = "ab-_AB09ab-_AB09ab-_AB09ab-_AB09ab-_AB09abc".*;
    try one(.style_src, "'sha512-" ++ &h512_86 ++ "'");
    try one(.style_src, "'sha512-" ++ &h512_86 ++ "=='");
    try one(.style_src, "'sha256-" ++ &url256 ++ "'");
    try one(.style_src, "'sha256-" ++ &url256 ++ "='");
    try one(.style_src, "'sha384-" ++ &h384 ++ "'");
    try testing.expectError(error.UnknownQuotedSource, one(.style_src, "'sha384-" ++ h256 ++ "'"));
    // not a source list: the raw tokens stay free
    try one(.trusted_types, "'selff'");
    try one(.require_trusted_types_for, "'script'");
}

test "validation: 'none' beside other sources is refused, alone it is the policy" {
    var buf: [128]u8 = undefined;
    const bad: Spec = .{ .use_defaults = false, .directives = &.{.{ .name = .object_src, .values = &.{ "'none'", "https:" } }} };
    try testing.expectError(error.NoneWithOtherSources, render(bad, &buf));
    const bad2: Spec = .{ .use_defaults = false, .directives = &.{.{ .name = .object_src, .values = &.{ "https:", "'NONE'" } }} };
    try testing.expectError(error.NoneWithOtherSources, render(bad2, &buf));
    try one(.object_src, "'none'");
    // `none` in a token directive is a plain token, not the keyword
    const ok: Spec = .{ .use_defaults = false, .directives = &.{.{ .name = .trusted_types, .values = &.{ "'none'", "foo" } }} };
    _ = try render(ok, &buf);
}

test "directives beyond the first 26: fenced-frame-src is a source list, webrtc a token" {
    var buf: [128]u8 = undefined;
    const spec: Spec = .{ .use_defaults = false, .directives = &.{
        .{ .name = .fenced_frame_src, .values = &.{ "'self'", "https://a.example" } },
        .{ .name = .webrtc, .values = &.{"'block'"} },
    } };
    try testing.expectEqualStrings("fenced-frame-src 'self' https://a.example;webrtc 'block'", try render(spec, &buf));
    try testing.expectError(error.UnquotedKeyword, one(.fenced_frame_src, "self"));
    try testing.expectError(error.EmptyDirective, render(.{ .use_defaults = false, .directives = &.{.{ .name = .webrtc }} }, &buf));
}

test "validation: injection characters inside values are refused" {
    try testing.expectError(error.InvalidCharacter, one(.script_src, "a.example;script-src *"));
    try testing.expectError(error.InvalidCharacter, one(.script_src, "a.example,b.example"));
    try testing.expectError(error.InvalidCharacter, one(.script_src, "a b"));
    try testing.expectError(error.InvalidCharacter, one(.script_src, "a\r\nX-Evil: 1"));
    try testing.expectError(error.InvalidCharacter, one(.script_src, "a\x00b"));
    try testing.expectError(error.InvalidCharacter, one(.script_src, "a\x7fb"));
    try testing.expectError(error.InvalidCharacter, one(.script_src, "caf\xc3\xa9.example"));
    try testing.expectError(error.InvalidCharacter, one(.report_uri, "/r;x"));
    try testing.expectError(error.EmptyValue, one(.script_src, ""));
}

test "validation: structure errors" {
    var buf: [256]u8 = undefined;
    try testing.expectError(error.EmptyDirective, render(.{ .use_defaults = false, .directives = &.{.{ .name = .script_src }} }, &buf));
    try testing.expectError(error.UnexpectedValues, render(.{ .directives = &.{.{ .name = .upgrade_insecure_requests, .values = &.{"x"} }} }, &buf));
    try testing.expectError(error.DuplicateDirective, render(.{ .directives = &.{
        .{ .name = .img_src, .values = &.{"'self'"} },
        .{ .name = .img_src, .values = &.{"'none'"} },
    } }, &buf));
    try testing.expectError(error.ConflictingRemove, render(.{ .directives = &.{.{ .name = .img_src, .values = &.{"'self'"} }}, .remove = &.{.img_src} }, &buf));
    try testing.expectError(error.NoDirectives, render(.{ .use_defaults = false }, &buf));
}

test "nonce: fromBytes is base64 of the bytes, 22 chars, standard alphabet" {
    const raw = [_]u8{ 0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15 };
    const n = Nonce.fromBytes(&raw);
    try testing.expectEqualStrings("AAECAwQFBgcICQoLDA0ODw", n.slice());
    const ff = Nonce.fromBytes(&(@as([16]u8, @splat(0xfb))));
    try testing.expectEqual(@as(usize, Nonce.text_len), ff.slice().len);
    try testing.expectEqualStrings("+/v7+/v7+/v7+/v7+/v7+w", ff.slice());
}

test "nonce: secure() yields distinct well-formed values" {
    var threaded = std.Io.Threaded.init(testing.allocator, .{});
    defer threaded.deinit();
    const io = threaded.io();
    var prev: Nonce = try Nonce.secure(io);
    var i: usize = 0;
    while (i < 64) : (i += 1) {
        const n = try Nonce.secure(io);
        try testing.expect(!std.mem.eql(u8, &prev.text, &n.text));
        for (n.slice()) |c| try testing.expect(std.ascii.isAlphanumeric(c) or c == '+' or c == '/');
        prev = n;
    }
}

test "renderNonce: nonce appended to the named directives only; missing directive refused" {
    const nonce = Nonce.fromBytes(&(@as([16]u8, @splat(0))));
    const zero_nonce = strRepeat("A", 22);
    var buf: [1024]u8 = undefined;
    const got = try renderNonce(.{}, &nonce, &.{ .script_src, .style_src }, &buf);
    try testing.expectEqualStrings("default-src 'self';base-uri 'self';font-src 'self' https: data:;" ++
        "form-action 'self';frame-ancestors 'self';img-src 'self' data:;" ++
        "object-src 'none';script-src 'self' 'nonce-" ++ zero_nonce ++ "';script-src-attr 'none';" ++
        "style-src 'self' https: 'unsafe-inline' 'nonce-" ++ zero_nonce ++ "';upgrade-insecure-requests", got);
    try testing.expectError(error.NonceDirectiveMissing, renderNonce(.{ .use_defaults = false, .directives = &.{.{ .name = .default_src, .values = &.{"'self'"} }} }, &nonce, &.{.script_src}, &buf));
    // no nonce_in -> identical to render
    try testing.expectEqualStrings(helmet_default_csp, try renderNonce(.{}, &nonce, &.{}, &buf));
}

test "renderNonce: a '%' in a source is copied, never read as a format directive" {
    // unrolled/secure v1.17.0 passes the whole policy to fmt.Sprintf when it
    // carries $NONCE, so `a%20b` arrives as `a%!b(MISSING)` (tools/lead_probe).
    const nonce = Nonce.fromBytes(&(@as([16]u8, @splat(0))));
    const zero_nonce = strRepeat("A", 22);
    var buf: [256]u8 = undefined;
    const spec: Spec = .{ .use_defaults = false, .directives = &.{
        .{ .name = .script_src, .values = &.{"https://cdn.example/a%20b"} },
        .{ .name = .img_src, .values = &.{"https://img.example/100%"} },
    } };
    try testing.expectEqualStrings("script-src https://cdn.example/a%20b 'nonce-" ++ zero_nonce ++ "';img-src https://img.example/100%", try renderNonce(spec, &nonce, &.{.script_src}, &buf));
}

// ── audit: runtime-path tests asked for by mutation survivors ────
// (the comptime `build` tests above exercise the same core at compile time;
// these pin the rules through the run-time entry points `render` /
// `renderNonce`, where a defect in the shared core is also reachable.)

test "render (runtime): override position, append and remove equal the comptime build" {
    const spec: Spec = .{
        .directives = &.{
            .{ .name = .script_src, .values = &.{ "'self'", "https://cdn.example" } },
            .{ .name = .connect_src, .values = &.{"'self'"} },
        },
        .remove = &.{ .upgrade_insecure_requests, .font_src },
    };
    var buf: [512]u8 = undefined;
    const got = try render(spec, &buf);
    try testing.expectEqualStrings("default-src 'self';base-uri 'self';form-action 'self';" ++
        "frame-ancestors 'self';img-src 'self' data:;object-src 'none';" ++
        "script-src 'self' https://cdn.example;script-src-attr 'none';" ++
        "style-src 'self' https: 'unsafe-inline';connect-src 'self'", got);
    try testing.expectEqualStrings(comptime build(spec), got);
    // the defaults themselves, run-time
    try testing.expectEqualStrings(helmet_default_csp, try render(.{}, &buf));
}

test "render (runtime): flags and sandbox take no value and may stay empty; a flag with a value is refused" {
    var buf: [256]u8 = undefined;
    const got = try render(.{ .use_defaults = false, .directives = &.{
        .{ .name = .sandbox },
        .{ .name = .block_all_mixed_content },
        .{ .name = .upgrade_insecure_requests },
    } }, &buf);
    try testing.expectEqualStrings("sandbox;block-all-mixed-content;upgrade-insecure-requests", got);
    try testing.expectError(error.UnexpectedValues, render(.{ .use_defaults = false, .directives = &.{
        .{ .name = .block_all_mixed_content, .values = &.{"x"} },
    } }, &buf));
    // a source list may not stay empty
    try testing.expectError(error.EmptyDirective, render(.{ .use_defaults = false, .directives = &.{.{ .name = .img_src }} }, &buf));
}

test "validation: report-to / report-uri values are plain tokens, keyword look-alikes included" {
    // A reporting group may be named `self`; a relative URL may read `none`.
    // Only source lists get the keyword-quoting check.
    try one(.report_to, "self");
    try one(.report_uri, "none");
    try one(.report_to, "'q");
}

test "render: a buffer that fits exactly works when the LAST write is a value, one byte less does not" {
    const spec: Spec = .{ .use_defaults = false, .directives = &.{.{ .name = .img_src, .values = &.{"'self'"} }} };
    const want = "img-src 'self'";
    var exact: [want.len]u8 = undefined;
    try testing.expectEqualStrings(want, try render(spec, &exact));
    var short: [want.len - 1]u8 = undefined;
    try testing.expectError(error.NoSpaceLeft, render(spec, &short));
    // same for the closing quote of a nonce (the final write there)
    const nonce = Nonce.fromBytes(&(@as([16]u8, @splat(0))));
    const want_n = "script-src 'nonce-" ++ (strRepeat("A", 22)) ++ "'";
    const spec_n: Spec = .{ .use_defaults = false, .directives = &.{.{ .name = .script_src }} };
    var exact_n: [want_n.len]u8 = undefined;
    try testing.expectEqualStrings(want_n, try renderNonce(spec_n, &nonce, &.{.script_src}, &exact_n));
    var short_n: [want_n.len - 1]u8 = undefined;
    try testing.expectError(error.NoSpaceLeft, renderNonce(spec_n, &nonce, &.{.script_src}, &short_n));
}

test "renderNonce: an empty source list is allowed only because the nonce fills it; 'none' is refused in any case" {
    const nonce = Nonce.fromBytes(&(@as([16]u8, @splat(0))));
    var buf: [256]u8 = undefined;
    const spec: Spec = .{ .use_defaults = false, .directives = &.{.{ .name = .script_src }} };
    try testing.expectError(error.EmptyDirective, render(spec, &buf));
    try testing.expectError(error.EmptyDirective, renderNonce(spec, &nonce, &.{}, &buf));
    try testing.expectEqualStrings("script-src 'nonce-" ++ (strRepeat("A", 22)) ++ "'", try renderNonce(spec, &nonce, &.{.script_src}, &buf));
    // `'none'` is matched case-insensitively (CSP keywords are)
    try testing.expectError(error.NonceDirectiveInvalid, renderNonce(.{ .use_defaults = false, .directives = &.{
        .{ .name = .script_src, .values = &.{"'NONE'"} },
    } }, &nonce, &.{.script_src}, &buf));
}

// ── audit: tests asked for by the whole-module mutation run ──────

/// Each directive's class, restated here: the tests below must not read the
/// production predicates (`isSourceList`, `isFlag`, `mayBeEmpty`) they pin.
const Class = enum { source, flag, sandbox, token };

fn classOf(n: Name) Class {
    return switch (n) {
        .upgrade_insecure_requests, .block_all_mixed_content => .flag,
        .sandbox => .sandbox,
        .report_uri, .report_to, .require_trusted_types_for, .trusted_types, .webrtc => .token,
        else => .source,
    };
}

test "every directive follows its class: keyword check, values, emptiness and nonce" {
    // Before this test only a handful of the 26 names reached these rules, so
    // a name moved to the wrong class (a source list that lets `self` through,
    // a token directive that takes a nonce) passed every test.
    const nonce = Nonce.fromBytes(&(@as([16]u8, @splat(0))));
    var buf: [512]u8 = undefined;
    inline for (@typeInfo(Name).@"enum".field_names) |field| {
        const n = @field(Name, field);
        const class = comptime classOf(n);
        // values: a flag takes none, everything else takes a token
        if (class == .flag) {
            try testing.expectError(error.UnexpectedValues, one(n, "x"));
        } else {
            try one(n, "'self'");
            try one(n, "a.example");
        }
        // an unquoted keyword is a host name to a browser: refused in source lists only
        if (class == .source) {
            try testing.expectError(error.UnquotedKeyword, one(n, "self"));
        } else if (class != .flag) {
            try one(n, "self");
        }
        // no value at all: fine for flags and `sandbox`, `EmptyDirective` otherwise
        const empty: Spec = .{ .use_defaults = false, .directives = &.{.{ .name = n }} };
        if (class == .flag or class == .sandbox) {
            _ = try render(empty, &buf);
        } else {
            try testing.expectError(error.EmptyDirective, render(empty, &buf));
        }
        // a nonce goes into a source list, nowhere else
        const with_value: Spec = .{ .use_defaults = false, .directives = &.{.{ .name = n, .values = if (class == .flag) &.{} else &.{"'self'"} }} };
        if (class == .source) {
            _ = try renderNonce(with_value, &nonce, &.{n}, &buf);
        } else {
            try testing.expectError(error.NonceDirectiveInvalid, renderNonce(with_value, &nonce, &.{n}, &buf));
        }
    }
    // a default that was removed is absent: a nonce for it is refused, not silently dropped
    try testing.expectError(error.NonceDirectiveMissing, renderNonce(.{ .remove = &.{.script_src} }, &nonce, &.{.script_src}, &buf));
}

test "validation: every printable ASCII byte but ';' and ',' is a value byte, every other byte is refused" {
    var v: [3]u8 = .{ 'x', 0, 'x' };
    var c: usize = 0;
    while (c < 256) : (c += 1) {
        v[1] = @intCast(c);
        const allowed = c >= 0x21 and c <= 0x7e and c != ';' and c != ',';
        inline for (.{ .script_src, .report_uri }) |name| {
            if (allowed) {
                try one(name, &v);
            } else {
                try testing.expectError(error.InvalidCharacter, one(name, &v));
            }
        }
    }
}

test "validation: the CSP keywords, spelled out independently of the table, are refused unquoted" {
    // `keywords` is what the check reads, so a loop over it cannot see a
    // misspelled entry; these literals can.
    for ([_][]const u8{
        "self",                   "none",             "unsafe-inline",            "unsafe-eval",
        "unsafe-hashes",          "strict-dynamic",   "report-sample",            "wasm-unsafe-eval",
        "unsafe-allow-redirects", "allow-duplicates", "inline-speculation-rules", "trusted-types-eval",
    }) |k| {
        try testing.expectError(error.UnquotedKeyword, one(.script_src, k));
        try testing.expectError(error.UnquotedKeyword, one(.frame_ancestors, k));
    }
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

fn rep(comptime n: usize, comptime name: Name) [n]Name {
    return @splat(name);
}

test "caller lists: repeated names are set-idempotent and long lists stay linear (SH-3)" {
    var buf: [512]u8 = undefined;
    const nonce = Nonce.fromBytes(&(@as([16]u8, @splat(0x41))));
    // 5000 repeats of one name in `remove` and `nonce_in`: same output as one.
    const many_rm: [5000]Name = @splat(.img_src);
    const many_n: [5000]Name = @splat(.script_src);
    const spec_many: Spec = .{ .remove = &many_rm };
    const spec_one: Spec = .{ .remove = &.{.img_src} };
    var buf2: [512]u8 = undefined;
    try testing.expectEqualStrings(try render(spec_one, &buf), try render(spec_many, &buf2));
    const a = try renderNonce(.{}, &nonce, &many_n, &buf);
    const b = try renderNonce(.{}, &nonce, &.{.script_src}, &buf2);
    try testing.expectEqualStrings(b, a);
    // the nonce appears exactly once
    try testing.expectEqual(@as(usize, 1), std.mem.count(u8, a, "'nonce-"));
    // removing every default in one list, repeated, leaves the rest in order
    const all = comptime blk: {
        var l: [default_directives.len * 3]Name = undefined;
        for (&l, 0..) |*x, i| x.* = default_directives[i % default_directives.len].name;
        break :blk l;
    };
    try testing.expectError(error.NoDirectives, render(.{ .remove = &all }, &buf));
    // a remove list repeating a name that a directive carries is still a conflict, wherever it sits
    const conflict = rep(100, .img_src) ++ [_]Name{.font_src};
    try testing.expectError(error.ConflictingRemove, render(.{
        .directives = &.{.{ .name = .font_src, .values = &.{"'self'"} }},
        .remove = &conflict,
    }, &buf));
    // nonce_in: an invalid name behind 5000 valid repeats is still found
    const tail_bad = rep(5000, .script_src) ++ [_]Name{.sandbox};
    try testing.expectError(error.NonceDirectiveInvalid, renderNonce(.{ .directives = &.{.{ .name = .sandbox }} }, &nonce, &tail_bad, &buf));
    const tail_missing = rep(5000, .script_src) ++ [_]Name{.worker_src};
    try testing.expectError(error.NonceDirectiveMissing, renderNonce(.{}, &nonce, &tail_missing, &buf));
    // a directives list longer than the 26 names is refused (helmet: duplicate directive)
    const dir_list = comptime blk: {
        var l: [60]Directive = undefined;
        for (&l, 0..) |*d, i| d.* = .{ .name = @fromBackingInt(@intCast(i % n_names)), .values = &.{"'self'"} };
        break :blk l;
    };
    try testing.expectError(error.DuplicateDirective, render(.{ .directives = &dir_list }, &buf));
}
