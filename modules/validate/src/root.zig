// SPDX-License-Identifier: MIT

//! validate — request input validation (body / query / path params) with
//! aggregated, machine-readable errors, as `router` middleware + a standalone
//! validator core.
//!
//! An internet-facing API must reject malformed input uniformly at the edge,
//! not with ad-hoc per-handler checks. This module is that layer, in three
//! tiers that peel apart cleanly:
//!
//! - **Validator core** (no HTTP anywhere): a `Rule` set — `required`, type
//!   (`string`/`int`/`float`/`bool`/`array`/`object`), `min`/`max` (numeric, inclusive),
//!   `min_len`/`max_len` (string chars / array items), `one_of` (the JSON-Schema `enum` keyword —
//!   `enum` is a Zig keyword), `none_of`, exclusive `gt`/`lt`, `ignore_case`, `pattern` and
//!   `patterns` (literal, prefix, suffix, charset, contains, excludes and their negations —
//!   **regex is the caller's**, see below), `omit_empty`/`omit_zero`, `any_of`, per-rule
//!   `code`/`message`, `format` (the JSON Schema 2020-12 `format` vocabulary as assertions:
//!   `email`, `uri`/`uri_reference`, `uuid`, `ipv4`/`ipv6`, `hostname`, `date`/`time`/`date_time`,
//!   `duration`, `json_pointer`, and go-playground's `uuid3/4/5/7`, `http_url`, `base64*`, `hex`,
//!   `e164`, `alpha`, `alphanumeric`, `numeric`, `ascii`, `lowercase`/`uppercase`, `jwt`,
//!   `semver`, `cidr`, `mac` — also standalone via `validateFormat`), cross-field rules
//!   (`Rule.cross`: `eq_field` .. `excluded_without_all`) and a `custom` predicate — validated
//!   against a `std.json.Value`. A JSON array can be the document root (`validateJsonRoot`,
//!   `[]const T` bodies). Every error is **aggregated** into `{ path, code, message }` — never
//!   fail-fast; users hate fixing one field at a time (pydantic behavior).
//! - **Body**: the idiomatic **typed** style `parseInto(T, gpa, body)` — a
//!   comptime-reflected schema derived from struct `T` (field types → kinds,
//!   optionals → nullability, defaults → not-required, int bit-width → value
//!   bounds, enums → `one_of`), validated first so JSON type errors become
//!   pathed validation errors instead of parse crashes, then decoded into `T`
//!   with `std.json.parseFromValue`. And the **runtime schema** style:
//!   `validateJson(gpa, body, schema)` over `std.json.Value` for schemas not
//!   known at compile time. Malformed JSON is a clean `json_invalid` error,
//!   never a panic.
//! - **Middleware**: `Body` (runtime schema) / `TypedBody(T)` (typed) /
//!   `Query` / `PathParams` plug into `router` group or router chains. On
//!   failure they answer **400** with `{"errors":[{path,code,message},…]}`
//!   (pydantic-ish shape) and do **not** call `next`; on success the parsed
//!   data is available to the handler via the `ctx.data` slot (`bodyValue` /
//!   `TypedBody(T).get` / `queryValues` getters — stackable, see below).
//!
//! Error `code`s follow **pydantic v2** vocabulary (`missing`, `int_type`,
//! `greater_than_equal`, `string_too_short`, `too_long`, `enum`, `format`,
//! `string_pattern_mismatch`, `int_parsing`, `json_invalid`, …), with
//! `array_type`/`object_type` renamed from pydantic's `list_type`/`dict_type`
//! to match JSON vocabulary. Keyword *meanings* follow JSON Schema 2020-12:
//! `1.0` is a valid integer, `null` fails every typed kind (use `allow_null`),
//! extra fields are permitted, `min`/`max` are inclusive. See the README for
//! the full code table.
//!
//! Memory: allocator-explicit, no globals. A validation run allocates one
//! arena that the returned `Report` owns (`Report.deinit` frees everything);
//! codes are static strings; composed paths and formatted messages live in
//! the arena; simple paths borrow `Rule.field` — the schema (and any custom
//! rule's code/message strings) must outlive the Report. Middleware state is
//! an immutable struct the `router.Middleware.state` pointer references —
//! init once, share across all connection threads (reentrant).
//!
//! `ctx.data` protocol: each success slot is pushed with a `prev` link and
//! popped after `next` returns, so `Query` + `Body` middleware stack on one
//! route and both getters work. Getters walk only validate-owned slots
//! (magic-tagged); middleware from other modules sitting *between* a validate
//! middleware and the handler must preserve `ctx.data` (the router's
//! cooperative-scratch convention) or the getters return null.
//!
//! Regex `pattern`: this module does not depend on the repo's `regex` module,
//! so `Pattern.matcher` takes the caller's matcher (any `fn (ctx, string)
//! bool` — the `regex` module, another library, a hand-written check)
//! together with the expression's source text, which this module never
//! interprets: it is what the exported JSON Schema's `pattern` says and what
//! the error message quotes.

const std = @import("std");
const testkit = @import("testkit");
const router = @import("router");
const http = @import("http");
const netaddr = @import("netaddr");
const fmtx = @import("formats_extra.zig");
const case_tables = @import("case_tables.zig");

/// Postcode patterns per country (`postcode_iso3166_alpha2`); a program that never
/// names this declaration does not contain its table. See `postcode.zig`.
pub const postcode = @import("postcode.zig");
const datefmt = @import("datefmt");

pub const meta = .{
    // The module catalog's one-line entry. This IS the source of truth:
    // README.md's table is rendered from it by `zig build gen-catalog`.
    .doc = "Request body/query/params validation → aggregated 400 (typed + schema + string-format checks) + JSON DoS caps (depth/array/field size)",
    // The catalog's Platform cell. Prose, because it carries nuance the
    // `platform` enum below cannot -- "any (packer: linux)", "amd64 asm +
    // portable fallback". Rendered by `gen-catalog` alongside `doc`.
    .platform_note = "any",
    .targets = .{.linux64},
    .platform = .any,
    .role = .util,
    // The validator core is pure; middleware state is immutable after init
    // and every per-request allocation is request-scoped — reentrant across
    // all of http.Server's connection threads.
    .concurrency = .reentrant,
    .model_after = "pydantic v2 (error shape + codes) + JSON Schema 2020-12 (keyword semantics + format vocabulary) + go-playground/validator (middleware ergonomics)",
    .deps = .{ "router", "http", "netaddr", "datefmt", "bech32" }, // datefmt: the civil calendar under date / date-time; bech32: Base58Check and segwit checks of the btc formats
};

const Allocator = std.mem.Allocator;
const Value = std.json.Value;

// ── the rule vocabulary ─────────────────────────────────────────────────────

/// Expected JSON type of a field.
///
/// `.any` skips the TYPE GATE and nothing else: whatever type arrives is
/// still held to the constraints the rule states — a string to `min_len`,
/// `format`, `one_of`, `pattern`; a number to `min`/`max`; an array to
/// `items`; an object to `fields`.
///
/// ⛔ It used to skip every constraint, and since it is the DEFAULT `kind`
/// that made a forgotten `.kind = .string` into a silent no-op: a rule
/// carrying `required`, `format`, `min_len`, `max_len`, `one_of` and
/// `pattern` returned `ok() == true` for input that violated all of them.
/// A validator that fails open by default is worse than no validator, because
/// someone is relying on it. Audit.
pub const Kind = enum { string, int, float, bool, array, object, any };

/// String pattern: four built-in shapes, or a caller-supplied matcher (see
/// the module doc on regex).
pub const Pattern = union(enum) {
    /// Exact match.
    literal: []const u8,
    /// Must start with.
    prefix: []const u8,
    /// Must end with.
    suffix: []const u8,
    /// Every character (code point) must be in this set (e.g.
    /// "0123456789abcdef-"); a string that is not UTF-8 matches no set.
    charset: []const u8,
    /// Must contain this text (go-playground `contains`; a single character is
    /// its `containsrune`).
    contains: []const u8,
    /// Must contain at least one code point of this set (`containsany`). An
    /// empty set matches nothing; a string that is not UTF-8 fails.
    contains_any: []const u8,
    /// Must not contain this text (`excludes`, `excludesrune`).
    excludes: []const u8,
    /// Must contain no code point of this set (`excludesall`). An empty set
    /// refuses nothing; a string that is not UTF-8 fails.
    excludes_any: []const u8,
    /// Must not start with this (`startsnotwith`).
    not_prefix: []const u8,
    /// Must not end with this (`endsnotwith`).
    not_suffix: []const u8,
    /// The caller's matcher, typically a regex from a library of their
    /// choosing. `source` is carried for the exported JSON Schema
    /// (`"pattern": source`) and the error message only; whether `source`
    /// and `matchFn` agree is the caller's responsibility.
    matcher: Matcher,
};

/// A caller-supplied string test for `Pattern.matcher`.
pub const Matcher = struct {
    /// The expression as JSON Schema would state it (ECMA-262 regex syntax
    /// by that spec's convention).
    source: []const u8,
    /// Opaque state threaded to `matchFn` (a compiled regex, say).
    ctx: ?*const anyopaque = null,
    /// True when the whole string satisfies the pattern.
    matchFn: *const fn (ctx: ?*const anyopaque, s: []const u8) bool,
};

/// String format assertions — the JSON Schema 2020-12 `format` vocabulary
/// with **assertion** behavior (a mismatch is a validation error, not an
/// annotation). Checked by `validateFormat` and the `Rule.format` constraint.
/// Semantics per format (see the validators below for the exact profiles):
///
/// - `email` — practical RFC 5321 subset: dot-atom local part (1–64 chars,
///   no quoted strings) `@` a hostname containing a dot, ≤ 254 total.
/// - `uri` — RFC 3986 structural check: valid scheme + only URI characters,
///   well-formed `%XX` escapes, at most one `#`, `[`/`]` only around an
///   authority's IP-literal host (IPv6, no zone, or IPvFuture). `uri_reference`
///   is the same without requiring a scheme ("" and relative refs are valid).
/// - `uuid` — the 8-4-4-4-12 hex shape, case-insensitive. The variant and
///   version nibbles are deliberately **not** checked (any hex accepted).
/// - `ipv4` / `ipv6` — `netaddr.parseIp`, asserting the parsed family.
/// - `hostname` — RFC 1123: labels 1–63 alnum/hyphen chars, hyphen not at
///   label ends, ≤ 253 total, no empty labels.
/// - `date` / `time` / `date_time` — RFC 3339 profile with real range
///   checks (month 1–12, day per month incl. leap years, hour ≤ 23,
///   minute ≤ 59, second ≤ 60 — `:60` only at 23:59 UTC, RFC 3339 5.7
///   permits leap seconds). The UTC offset (`Z` / `±HH:MM`) is **required**
///   (RFC 3339 `full-time`, which JSON Schema's `time` / `date-time` cite)
///   and validated strictly; `local_time` / `local_date_time` are the ISO
///   8601 local forms, the offset optional.
/// - `duration` — the RFC 3339 appendix-A ISO 8601 grammar (`P…` with
///   ordered Y/M/D and T-separated H/M/S components, or the week form).
/// - `json_pointer` — RFC 6901: "" or `/`-prefixed, `~` only as `~0`/`~1`.
///
/// The formats below `json_pointer` are go-playground/validator's, not JSON
/// Schema's; each cites the baked-in it follows. All are pure
/// byte-level checks (no allocation, never a panic).
///
/// - `uuid3` / `uuid4` / `uuid5` — go's regexes: **lowercase** hex only, the
///   version nibble, and for 4 and 5 the variant nibble `8 9 a b`
///   (baked_in.go 650-668, regexes.go `uUID{3,4,5}RegexString`).
/// - `uuid7` — RFC 9562 version 7 + variant `10xx`, either case (go has no v7).
/// - `uuid_rfc4122` — any case, version nibble 1-8, variant `10xx`, or the
///   nil / max UUID (go's `uuid_rfc4122` checks shape only; this one is the RFC).
/// - `http_url` / `https_url` — `http(s)://` + a non-empty host (reg-name,
///   IPv4 or `[IPv6]`), optional `user@`, optional numeric port, then any
///   RFC 3986 path/query/fragment; ASCII only (baked_in.go `isHttpURL` 1654,
///   `isHttpsURL`; go also takes non-ASCII bytes, this does not).
/// - `base64` / `base64_url` / `base64_raw_url` — go's regexes: groups of 4,
///   `=` padding (none for `raw_url`), no canonical-bits check, and the empty
///   string is NOT valid (baked_in.go 1525-1540).
/// - `hex` — `^(0[xX])?[0-9a-fA-F]+$` (`isHexadecimal`, 1947).
/// - `e164` — `^\+?[1-9]\d{7,14}$` (`isE164`, 1903).
/// - `alpha` / `alphanumeric` / `numeric` — ASCII `[a-zA-Z]+`, `[a-zA-Z0-9]+`,
///   `[-+]?[0-9]+(\.[0-9]+)?` (`isAlpha` 1977, `isAlphanum` 1972, `isNumeric` 1962).
/// - `ascii` — every byte below 0x80, the empty string included (`isASCII`, 636).
/// - `lowercase` / `uppercase` — non-empty, equal to its own case mapping
///   (`isLowercase` 3063, `isUppercase` 3077), with Go's own `unicode.ToLower`
///   / `ToUpper` change-sets (`case_tables.zig`, Unicode 15.0.0): every script
///   Go maps, titlecase `ǅ` neither; a string that is not UTF-8 fails.
/// - `jwt` — three dot-separated base64url runs, the signature possibly empty
///   (`isJWT`, 3021; shape only, no signature or JSON check).
/// - `semver` — semver.org 2.0.0 (regexes.go `semverRegexString`).
/// - `cidr` — an IPv4/IPv6 address, `/`, a prefix length (`isCIDR`, 516;
///   the prefix has no leading zeros, which Go's `net.ParseCIDR` would take).
/// - `mac` — Go's `net.ParseMAC`: 6, 8 or 20 octets as `xx:xx:..`, `xx-xx-..`,
///   `xxxx.xxxx.xxxx` or unseparated hex (`isMAC`, 495).
///
/// Second wave, also go-playground's tags (names as there); the
/// bodies are `formats_extra.zig`, tables `format_tables.zig`. The `*_addr`
/// formats are SYNTAX ONLY: a literal IP (plus a numeric port where the tag has
/// one); the rival resolves names, a validator of untrusted input does no I/O.
///
/// - `hexcolor` — `#rgb`, `#rgba`, `#rrggbb`, `#rrggbbaa` (regexes.go `hexColorRegexString`).
/// - `rgb` — `rgb(r, g, b)`: three 0-255 integers or three percentages, spaces around the commas allowed (`rgbRegexString`).
/// - `rgba` — `rgba(r, g, b, a)` with a CSS alpha 0, 1, `0.d+` or `1.0+` (go's `0.[1-9]*` has an unescaped dot).
/// - `hsl` — `hsl(h, s%, l%)`, hue 0-360, 0-100 percentages (`hslRegexString`).
/// - `hsla` — `hsla(h, s%, l%, a)`, alpha as for `rgba`.
/// - `cmyk` — `cmyk(c%, m%, y%, k%)`, 0-100, no space inside the parentheses (`cmykRegexString`).
/// - `isbn` — `isbn10` or `isbn13`.
/// - `isbn10` — ten digits (the last may be `X`) with at most three hyphens and three spaces dropped, mod-11 checksum (`isISBN10`, 765).
/// - `isbn13` — `978` / `979` + ten digits, at most four hyphens and four spaces dropped, EAN checksum (`isISBN13`, 745).
/// - `issn` — `dddd-dddc`, `c` a digit or `X`, mod-11 checksum (`isISSN`, 789).
/// - `eth_addr` — `0x` + 40 hex digits, any case (`ethAddressRegexString`).
/// - `eth_addr_checksum` — `eth_addr` whose letters follow EIP-55 (Keccak-256 of the lower-case hex; `isEthereumAddressChecksum`, 822).
/// - `btc_addr` — Base58Check `1...` / `3...`, 26-35 characters, double-SHA-256 checksum (`isBitcoinAddress`, 848).
/// - `btc_addr_bech32` — mainnet segwit `bc1...` (BIP 173; BIP 350 bech32m for version 1-16, which go refuses).
/// - `uuid3_rfc4122` — any case, version nibble 3 (go checks no variant for v3).
/// - `uuid4_rfc4122` — any case, version 4, variant `8 9 a b`.
/// - `uuid5_rfc4122` — any case, version 5, variant `8 9 a b`.
/// - `ulid` — 26 Crockford base32 characters, either case, the first at most `7` (a ULID has 128 bits).
/// - `base32` — RFC 4648 upper-case with padding to whole 8-character groups (`base32RegexString`).
/// - `multibyte` — contains a byte outside ASCII; the empty string passes (`hasMultiByteCharacter`, 616).
/// - `datauri` — `data:` prefix, a comma, then padded base64 (`isDataURI`, 601).
/// - `alphaunicode` — non-empty, every code point `\p{L}` (Unicode 15.0.0).
/// - `alphanumunicode` — non-empty, every code point `\p{L}` or `\p{N}`.
/// - `non_control_character` — valid UTF-8, no code point of category Cc (Keats/validator's `non_control_character`; go-playground has none).
/// - `cidrv4` — an IPv4 prefix with zero host bits (`isCIDRv4`, 502).
/// - `cidrv6` — an IPv6 prefix (`isCIDRv6`, 509).
/// - `fqdn` — two or more labels, the last starting with a letter, optional trailing dot (`isFQDN`, 2917).
/// - `dns_rfc1035_label` — lower-case `[a-z]([-a-z0-9]*[a-z0-9])?`, at most 63.
/// - `hostname_rfc952` — `hostname` whose first character is a letter.
/// - `hostname_port` — `host:port` split as Go's `net.SplitHostPort`, port 1-65535, host empty or an RFC 1123 name (`isHostnamePort`, 3026).
/// - `origin` — `http(s)://host[:port]`, nothing after the authority (`isOrigin`, 1567).
/// - `urn_rfc2141` — `urn:` NID `:` NSS.
/// - `urn_rfc8141` — `urn:` NID `:` NSS with optional r-, q- and f-components.
/// - `html` — contains `<`, an optional `/`, a letter and a later `>` on one line (unanchored regex `<[/]?([a-zA-Z]+).*?>`, `hTMLRegexString`; `isHtml`).
/// - `html_encoded` — contains `&gt` `&lt` `&quot` `&amp` or `&#` + two hex digits (unanchored regex, `hTMLEncodedRegexString`).
/// - `url_encoded` — every `%` is followed by two hex digits (`uRLEncodedRegexString`).
/// - `tcp4_addr` — SYNTAX ONLY: `a.b.c.d:port`; the rival resolves names, this does no I/O.
/// - `tcp6_addr` — SYNTAX ONLY: `[v6]:port`.
/// - `tcp_addr` — SYNTAX ONLY: `tcp4_addr` or `tcp6_addr`.
/// - `udp4_addr` — SYNTAX ONLY: `a.b.c.d:port`.
/// - `udp6_addr` — SYNTAX ONLY: `[v6]:port`.
/// - `udp_addr` — SYNTAX ONLY: `udp4_addr` or `udp6_addr`.
/// - `ip4_addr` — SYNTAX ONLY: a literal IPv4 address (as `ipv4`).
/// - `ip6_addr` — SYNTAX ONLY: a literal IPv6 address (as `ipv6`).
/// - `ip_addr` — SYNTAX ONLY: a literal IPv4 or IPv6 address.
/// - `iso3166_1_alpha2` — upper-case two-letter code from go's table.
/// - `iso3166_1_alpha2_eu` — the EU member subset of `iso3166_1_alpha2`.
/// - `iso3166_1_alpha3` — three-letter code.
/// - `iso3166_1_alpha3_eu` — the EU subset of `iso3166_1_alpha3`.
/// - `iso3166_1_alpha_numeric` — exactly three digits.
/// - `iso3166_1_alpha_numeric_eu` — the EU subset of the numeric codes.
/// - `iso4217` — three upper-case letters from go's table.
/// - `iso4217_numeric` — exactly three digits.
/// - `bcp47_language_tag` — SYNTAX ONLY: RFC 5646 section 2.1 well-formed, no registry lookup.
/// - `bcp47_strict_language_tag` — well-formed, a 2-3 letter primary language, no repeated variant or extension singleton (RFC 5646 section 2.2.9).
/// - `bic_iso_9362_2014` — 8 or 11 characters, either case.
/// - `bic` — 8 or 11 characters, upper case (ISO 9362:2022).
/// - `credit_card` — 12-19 digits in space-separated groups of 3 or more, Luhn.
/// - `luhn_checksum` — two or more digits, Luhn.
/// - `cve` — `CVE-yyyy-nnnn+` (`cveRegexString`).
/// - `ssn` — `ddd-dd-dddd` with `-` or space (`isSSN`, 544).
/// - `ein` — `dd-ddddddd` (`isEIN`, 3528).
/// - `cron` — `@macro`, `@every` + durations, or 5-7 fields (`cronRegexString`).
/// - `hostname_label` — one DNS label: 1-63 letters, digits and hyphens, no hyphen at either end (`isHostnameLabel`).
pub const Format = enum {
    email,
    uri,
    uri_reference,
    uuid,
    ipv4,
    ipv6,
    hostname,
    date,
    time,
    date_time,
    duration,
    json_pointer,
    uuid3,
    uuid4,
    uuid5,
    uuid7,
    uuid_rfc4122,
    http_url,
    https_url,
    base64,
    base64_url,
    base64_raw_url,
    hex,
    e164,
    alpha,
    alphanumeric,
    numeric,
    ascii,
    lowercase,
    uppercase,
    jwt,
    semver,
    cidr,
    mac,
    hexcolor,
    rgb,
    rgba,
    hsl,
    hsla,
    cmyk,
    isbn,
    isbn10,
    isbn13,
    issn,
    eth_addr,
    eth_addr_checksum,
    btc_addr,
    btc_addr_bech32,
    uuid3_rfc4122,
    uuid4_rfc4122,
    uuid5_rfc4122,
    ulid,
    base32,
    multibyte,
    datauri,
    alphaunicode,
    alphanumunicode,
    non_control_character,
    cidrv4,
    cidrv6,
    fqdn,
    dns_rfc1035_label,
    hostname_rfc952,
    hostname_port,
    origin,
    urn_rfc2141,
    urn_rfc8141,
    html_encoded,
    url_encoded,
    tcp4_addr,
    tcp6_addr,
    tcp_addr,
    udp4_addr,
    udp6_addr,
    udp_addr,
    ip4_addr,
    ip6_addr,
    ip_addr,
    iso3166_1_alpha2,
    iso3166_1_alpha2_eu,
    iso3166_1_alpha3,
    iso3166_1_alpha3_eu,
    iso3166_1_alpha_numeric,
    iso3166_1_alpha_numeric_eu,
    iso4217,
    iso4217_numeric,
    bcp47_language_tag,
    bcp47_strict_language_tag,
    bic_iso_9362_2014,
    bic,
    credit_card,
    luhn_checksum,
    cve,
    ssn,
    ein,
    cron,
    /// Contains an HTML tag (go-playground `html`): see `isHtml`.
    html,
    /// `time` without the offset requirement: ISO 8601 local time (`23:59:59`),
    /// an offset allowed (`Z` / `±HH:MM`, validated strictly when present).
    local_time,
    /// `date_time` without the offset requirement: ISO 8601 local date-time.
    local_date_time,
    /// go-playground `iso3166_2`: an ISO 3166-2 subdivision code (`US-CA`,
    /// `CZ-10`), from go's table (5,001 entries), exact case.
    iso3166_2,
    /// go-playground `hostname_label`: a single label of a host name.
    hostname_label,
};

/// Caller-supplied predicate, run after all built-in checks pass the type
/// gate. Runs on the request thread — must be fast and thread-safe.
pub const Custom = struct {
    ctx: ?*anyopaque = null,
    /// For body validation `value` is the field's JSON value; for query/path
    /// validation it is the *coerced* value (`.integer`/`.float`/`.bool`/
    /// `.string` per the rule's kind).
    check: *const fn (ctx: ?*anyopaque, value: Value) bool,
    /// Error code/message emitted when `check` returns false. Both are
    /// borrowed — they must outlive any Report produced with this rule.
    code: []const u8 = "custom",
    message: []const u8 = "Invalid value",
};

/// One field rule. Constraints apply per kind: `min`/`max` to numerics,
/// `min_len`/`max_len` to strings (**Unicode code points**, pydantic's
/// contract) and arrays (items), `min_bytes`/`max_bytes` to a string's
/// ENCODED length, `one_of`, `pattern` and `format` to strings, `fields` to
/// objects, `items` to arrays.
///
/// ⚠ `kind = .any` does not switch the constraints off — see `Kind.any`.
pub const Rule = struct {
    /// Object key this rule applies to (ignored on `items` element rules).
    field: []const u8,
    kind: Kind = .any,
    /// Absent field → `missing` error. An explicit JSON `null` is *present*
    /// (it fails the type gate unless `allow_null`) — pydantic semantics.
    required: bool = false,
    /// Accept an explicit JSON `null` regardless of `kind` (constraints and
    /// `custom` are then skipped for the null).
    allow_null: bool = false,
    /// Inclusive numeric bounds (JSON Schema `minimum`/`maximum`). The value is
    /// compared with the bound exactly, but the bound is an f64: every integer
    /// up to 2^53, the nearest double beyond (`min_int`/`max_int` are exact).
    min: ?f64 = null,
    max: ?f64 = null,
    /// `min`/`max` as integers: compared, named in the message and in
    /// `Error.param`, and exported digit for digit, where an f64 would be
    /// rounded (`maxInt(u64)`). Same codes, same kinds; a float value is held
    /// to them too. A bound given both ways holds both ways, and the tighter of
    /// the two is the one reported (one error) and exported. An exclusive
    /// integer bound is the inclusive one a step further in.
    min_int: ?i128 = null,
    max_int: ?i128 = null,
    /// Exclusive numeric bounds (JSON Schema `exclusiveMinimum`/`exclusiveMaximum`,
    /// go-playground `gt`/`lt` on numbers; codes `greater_than`, `less_than`).
    /// Compared as `min`/`max` are. A length has `min_len`/`max_len`: go's `gt`
    /// on a string is `min_len` plus one.
    gt: ?f64 = null,
    lt: ?f64 = null,
    /// String length in Unicode code points (pydantic contract) / array
    /// length in items. Invalid UTF-8 fails closed (`string_unicode`).
    min_len: ?usize = null,
    max_len: ?usize = null,
    /// String length in BYTES, for the callers who mean bytes — a fixed-width
    /// buffer, a column width, a wire field.
    ///
    /// ⛔ It exists because the two are not interchangeable and the derived
    /// schema needs the byte one. `rulesFor(struct { fixed: [16]u8 })` used to
    /// emit `min_len = max_len = 16`, which after the code-point fix meant 16
    /// CHARACTERS while `std.json` still decodes 16 BYTES: `"éééééééé"` (16
    /// bytes, 8 code points) was rejected as too short although it decodes
    /// perfectly, and a 16-code-point/17-byte string passed the rule and then
    /// failed inside `parseFromValue` as an unpathed root `invalid`. Audit.
    min_bytes: ?usize = null,
    max_bytes: ?usize = null,
    /// One-of allow-list (the JSON Schema `enum` keyword; named `one_of`
    /// because `enum` is a Zig keyword). Strings by text; on an `.int` /
    /// `.float` rule the entries are JSON number texts compared by value
    /// (go-playground `oneof=5 7 9`), and one that is no number matches
    /// nothing. Under `.any` the entries are strings and refuse every
    /// non-string.
    one_of: ?[]const []const u8 = null,
    /// Refused values, `one_of`'s opposite (go-playground `noneof`; one entry
    /// is its `ne`; code `not_allowed`). Strings by text; on an `.int`/`.float`
    /// rule the entries are JSON number texts compared by value, and one that
    /// is no number refuses nothing. Under `.any` the entries are strings and
    /// have nothing to say to another type.
    none_of: ?[]const []const u8 = null,
    /// `one_of` and `none_of` compare strings under Unicode simple case folding,
    /// as Go's `strings.EqualFold` does (go-playground `oneofci`, `noneofci`,
    /// `eq_ignore_case`, `ne_ignore_case`). No effect on numbers, nor on
    /// `pattern`, which go-playground also leaves case-sensitive.
    ignore_case: bool = false,
    pattern: ?Pattern = null,
    /// More patterns, every one of which must hold, beside `pattern`
    /// (go-playground chains tags: `contains=a,excludes=b`). Same codes.
    patterns: []const Pattern = &.{},
    /// String format assertion (JSON Schema 2020-12 `format` keyword);
    /// a mismatch yields the `format` error code.
    format: ?Format = null,
    custom: ?Custom = null,
    /// Skip every constraint and `custom` when the value is empty: `null`, or
    /// the empty value of the rule's kind -- `""`, `0`, `false` (go-playground
    /// `omitempty`; a Go `null` decodes to the zero value too). `[]` and `{}`
    /// are present values here, as a non-nil empty slice is to go; `omit_zero`
    /// takes them as well. A value of another kind still fails the type gate
    /// (`0` on a `.string` rule), and `Rule.cross` still runs. On a query or
    /// path value the empty text is empty whatever the kind (`?age=`).
    omit_empty: bool = false,
    /// `omit_empty`, and `[]` and `{}` too (go-playground `omitzero`). The
    /// streaming paths materialize such a container, as for `custom`.
    omit_zero: bool = false,
    /// At least one of these rules must accept the value (JSON Schema `anyOf`,
    /// go-playground's `|`; code `any_of`, one error whatever the alternatives
    /// said). Each is a whole rule on this same value: its `field` and
    /// `required` mean nothing here. Empty = no constraint. Checked after this
    /// rule's own constraints. The streaming paths materialize a container that
    /// has it. On a query or path value the alternatives see what this rule's
    /// `kind` coerced.
    ///
    /// A rule graph may loop back through `any_of` (a recursive shape). Past
    /// `max_any_of_depth` nested alternatives, or `Limits.max_any_of_steps` rule
    /// evaluations inside alternatives in one validation, an alternative counts
    /// as not matching: a loop that consumes no input, or a document built to
    /// make two alternatives explore each other (2^depth), ends in the error and
    /// never in a stack overflow or a hang. The budget is about 12 evaluations
    /// per node of a 1 MiB body.
    any_of: []const Rule = &.{},
    /// Replaces the code of every error this rule reports at its own path
    /// (Rust validator's `code = ...`), nested rules' errors excluded. Borrowed:
    /// it must outlive the Report.
    code: ?[]const u8 = null,
    /// Replaces the message the same way (`message = ...`). Borrowed.
    message: ?[]const u8 = null,
    /// Nested rules for `.object` fields (JSON Schema `properties`); error
    /// paths become "parent.child".
    fields: ?[]const Rule = null,
    /// Rule applied to every element of an `.array` field (JSON Schema
    /// `items`); error paths become "field[i]".
    items: ?*const Rule = null,
    /// The items of an array must be pairwise distinct (JSON Schema
    /// `uniqueItems`, go-playground `unique`; code `unique_items`). Equality
    /// is JSON's: numbers by value (`1` equals `1.0`), strings by text,
    /// objects by their members whatever the order, arrays item by item.
    /// Integers are exact within i128; numbers past it compare as f64 (two
    /// spellings of one huge integer may then differ). Ignored on a value
    /// that is not an array. The streaming paths materialize such an array,
    /// as for `custom`.
    unique: bool = false,
    /// Cross-field rules: this field against its siblings in the same
    /// object (go-playground's `eqfield` .. `excluded_without_all`). Evaluated
    /// when the object is complete, on the tree and the streaming path
    /// alike. Empty = none, and a rule without them behaves exactly as it
    /// did before this field existed. Ignored on `items` element rules
    /// (an element has no sibling) and in the schema `rulesFor` derives (put
    /// them in `T.validate_rules`, where `parseQueryLeaky` runs them too, on
    /// the query's coerced values as `validateQuery` does).
    cross: []const Cross = &.{},
};

/// What a `Cross` rule demands of the field it is attached to.
///
/// "Present" means the key is in the object -- an explicit `null` is
/// present, as for `Rule.required` (go-playground tests the Go zero value
/// instead, which JSON cannot tell from absence).
///
/// The comparison ops (`eq_field` .. `lte_field`) run only on a present
/// field that passed its own type gate (a wrong-typed field has its one
/// `<kind>_type` error and no comparison noise) and is not `null`. The
/// presence ops (`required_*`, `skip_unless`) run only when the field is
/// absent; the `excluded_*` ops only when it is present (an explicit `null`
/// counts, and so does a wrong-typed value: the key is there), and report
/// the code `excluded` instead of the comparison.
pub const CrossOp = enum {
    /// The field equals the sibling `other` (code `field_mismatch`). Numbers
    /// compare by value, strings by text, booleans and `null` by identity;
    /// different JSON types are unequal; arrays and objects are never equal;
    /// a missing sibling fails. When the rule's `format` is `date_time` or
    /// `date`, two `date-time` strings compare as instants (as go-playground
    /// compares `time.Time`); without it they are plain strings.
    /// (baked_in.go `isEqField`, line 1372.)
    eq_field,
    /// The field differs from `other` (code `field_equal`); a missing
    /// sibling or a type mismatch passes. (`isNeField`, line 1042.)
    ne_field,
    /// Numbers by value; two `date-time` (or two `date`) strings
    /// chronologically; any other two strings by their LENGTH IN BYTES
    /// (go-playground compares `len`, not text); other types and a missing
    /// sibling fail.
    /// Codes `greater_than_field`, `greater_than_equal_field`,
    /// `less_than_field`, `less_than_equal_field`. (`isGtField` 2343,
    /// `isGteField` 2299, `isLtField` 2571, `isLteField` 2527.)
    gt_field,
    gte_field,
    lt_field,
    lte_field,
    /// The field, a string, must satisfy `Cross.match` applied to the text of the
    /// sibling `other` (code `field_match`): "this value is valid FOR that
    /// sibling's value". go-playground's `postcode_iso3166_alpha2_field` is
    /// `.{ .op = .match_field, .other = "country", .match = postcode.matches }`.
    /// A missing or non-string sibling, a non-string field and an entry with no
    /// `match` all fail (go: a missing sibling fails, a non-string one panics).
    /// Evaluated on a present field only; the code that names the function is
    /// the only thing linked in. (`isPostcodeByIso3166Alpha2Field`, line 1493.)
    match_field,
    /// The field is required (`missing`) when EVERY `required_if` entry's
    /// sibling holds `value`. (`requiredIf`, line 2120.)
    required_if,
    /// Required unless ANY `required_unless` entry's sibling holds `value`.
    /// (`requiredUnless`, line 2160.)
    required_unless,
    /// Required when ANY `required_with` entry's sibling is present.
    /// (`requiredWith`, line 2219.)
    required_with,
    /// Required when ANY `required_without` entry's sibling is absent.
    /// (`requiredWithout`, line 2264.)
    required_without,
    /// Required when EVERY `required_with_all` entry's sibling is present.
    /// (`requiredWithAll`.)
    required_with_all,
    /// Required when EVERY `required_without_all` entry's sibling is absent.
    /// (`requiredWithoutAll`.)
    required_without_all,
    /// Required when EVERY `skip_unless` entry's sibling holds `value`. go-playground
    /// v10.30.5 ships `skipUnless` with exactly `requiredIf`'s body (its comment copies
    /// `requiredUnless`'s): a field that is "skipped" unless the siblings match is, as
    /// shipped, REQUIRED when they all match and unchecked otherwise. This op does what
    /// the reference does.
    skip_unless,
    /// The field must be ABSENT (`excluded`) when EVERY `excluded_if` entry's sibling
    /// holds `value`. (`excludedIf`.)
    excluded_if,
    /// The field must be absent unless ANY `excluded_unless` entry's sibling holds
    /// `value`. (`excludedUnless`.)
    excluded_unless,
    /// The field must be absent when ANY `excluded_with` entry's sibling is present.
    /// (`excludedWith`.)
    excluded_with,
    /// The field must be absent when EVERY `excluded_with_all` entry's sibling is
    /// present. (`excludedWithAll`.)
    excluded_with_all,
    /// The field must be absent when ANY `excluded_without` entry's sibling is absent.
    /// Each entry names ONE sibling, as go's `excludedWithout` reads one name; several
    /// entries behave like several go tags (`excluded_without=A,excluded_without=B`),
    /// each judged alone, i.e. "any". (go's `excluded_without=A B` is the single name
    /// "A B", which exists nowhere; an `other` holding a space is that same literal
    /// key here.) (`excludedWithout`.)
    excluded_without,
    /// The field must be absent when EVERY `excluded_without_all` entry's sibling is
    /// absent. (`excludedWithoutAll`.)
    excluded_without_all,
};

/// One cross-field entry of `Rule.cross`. Several entries on a rule combine
/// per op as the CrossOp docs say; the comparison ops each hold on their own.
pub const Cross = struct {
    op: CrossOp,
    /// The sibling's key in the same object.
    other: []const u8,
    /// `required_if` / `required_unless` only: the text the sibling is
    /// compared to -- a string by text, a number by value (the text is
    /// parsed), a boolean as `"true"` (anything else means false), `null`
    /// as `"null"`. Arrays and objects never match. Ignored by other ops.
    value: []const u8 = "",
    /// `match_field` only: `match(sibling_text, field_text)`. Ignored by other ops.
    match: ?*const fn (other: []const u8, value: []const u8) bool = null,
};

// ── the error shape ─────────────────────────────────────────────────────────

/// One validation failure. Serialized field order is the wire shape:
/// `{"path":…,"code":…,"message":…}`.
pub const Error = struct {
    /// Dotted/indexed location: "name", "user.email", "items[2]"; "" = the
    /// input as a whole (root type error, malformed JSON).
    path: []const u8,
    /// Stable machine-readable code (pydantic v2 vocabulary — see README).
    code: []const u8,
    /// Human-readable explanation.
    message: []const u8,
    /// The constraint's parameter as text, for a caller writing its own message
    /// or translation (go-playground `FieldError.Param`): `"5"` for a bound or a
    /// length, the allow-list joined by `", "`, the pattern's text, the format's
    /// name, the sibling's key; `""` when the code says it all. Not on the wire:
    /// `writeJson` and `writeProblem` keep their three members.
    ///
    /// The rejected value itself is deliberately not here (`FieldError.Value`):
    /// the caller holds the input and `path` locates it, and a copy in the report
    /// is how passwords reach logs.
    param: []const u8 = "",
    /// The built-in code when `Rule.code` or `Rule.message` replaced something on
    /// this error, `""` otherwise (go-playground `FieldError.ActualTag`). Not on
    /// the wire.
    actual_code: []const u8 = "",

    /// The wire shape: `path`, `code`, `message`.
    pub fn jsonStringify(e: Error, jws: anytype) !void {
        try jws.write(.{ .path = e.path, .code = e.code, .message = e.message });
    }
};

/// The aggregated result of one validation run. Owns every allocation behind
/// `errors` (single arena); free with `deinit`.
pub const Report = struct {
    arena: std.heap.ArenaAllocator,
    errors: []const Error,

    /// True when the input passed every rule.
    pub fn ok(r: *const Report) bool {
        return r.errors.len == 0;
    }

    /// First error with this exact path, or null (test/introspection helper).
    pub fn find(r: *const Report, path: []const u8) ?*const Error {
        for (r.errors) |*e| {
            if (std.mem.eql(u8, e.path, path)) return e;
        }
        return null;
    }

    /// Serialize as the wire shape `{"errors":[{path,code,message},…]}`.
    pub fn writeJson(r: *const Report, w: *std.Io.Writer) std.Io.Writer.Error!void {
        return writeErrorsJson(r.errors, w);
    }

    /// Serialize as an RFC 9457 `application/problem+json` body: `p`'s
    /// standard members plus an `errors` extension member carrying the same
    /// `[{path,code,message},…]` list `writeJson` writes.
    pub fn writeProblem(r: *const Report, w: *std.Io.Writer, p: http.problem.Problem) std.Io.Writer.Error!void {
        return writeErrorsProblem(r.errors, p, w);
    }

    pub fn deinit(r: *Report) void {
        r.arena.deinit();
        r.* = undefined;
    }
};

/// The 400 wire shape, also usable standalone: `{"errors":[…]}`.
pub fn writeErrorsJson(errors: []const Error, w: *std.Io.Writer) std.Io.Writer.Error!void {
    return std.json.Stringify.value(.{ .errors = errors }, .{}, w);
}

/// The problem-details wire shape (RFC 9457), also usable standalone:
/// `{"type":…,"status":…,"title":…,…,"errors":[…]}`. Send it with
/// `Content-Type: http.problem.content_type` and the status in `p.status`.
/// Error paths and messages are valid UTF-8 whatever the input was: paths
/// come from the schema or from keys a JSON parser already validated, and
/// messages never quote the rejected value.
pub fn writeErrorsProblem(errors: []const Error, p: http.problem.Problem, w: *std.Io.Writer) std.Io.Writer.Error!void {
    return http.problem.write(w, p, .{ .errors = errors });
}

/// Hard cap on aggregated errors per `Report`. Bounds worst-case aggregation
/// work (see `dedupeFrom`) and keeps a maliciously huge failing body from
/// growing the error list — and the 400 response body — without limit.
const max_errors: usize = 1000;

/// Error accumulator: one arena for paths/messages/the list itself;
/// `finish` hands the arena to the Report, `abort` discards it.
const Builder = struct {
    arena: std.heap.ArenaAllocator,
    list: std.ArrayList(Error),
    /// Errors kept, at most: `max_errors`, or a caller's lower
    /// `Limits.max_errors`. Never 0 -- a builder that could keep nothing
    /// would report an invalid document as valid.
    cap: usize = max_errors,
    /// `Rule.any_of` nesting on the way to this builder, and the alternatives
    /// tried below the outermost level so far.
    any_depth: usize = 0,
    any_steps: usize = 0,
    any_limit: usize = max_any_of_steps,

    fn init(gpa: Allocator) Builder {
        return .{ .arena = std.heap.ArenaAllocator.init(gpa), .list = .empty };
    }

    fn initLimited(gpa: Allocator, limits: Limits) Builder {
        var b = initCapped(gpa, limits.max_errors);
        b.any_limit = limits.max_any_of_steps;
        return b;
    }

    fn initCapped(gpa: Allocator, cap: usize) Builder {
        var b = init(gpa);
        b.cap = @max(1, @min(cap, max_errors));
        return b;
    }

    fn a(b: *Builder) Allocator {
        return b.arena.allocator();
    }

    /// Append one error. A single `checkValue` pass over one schema never
    /// produces a duplicate (path, code) pair (each field/rule is visited
    /// once), so this does *not* dedupe — a per-append linear scan over the
    /// whole list made aggregation O(n^2) (reproduced: ~196ms ReleaseFast for
    /// a 10,000-element failing array). The one place a real duplicate can
    /// arise — the typed double-pass in `parseIntoLimited` (derived schema,
    /// then `T.validate_rules`, over the same document) — dedupes itself via
    /// `dedupeFrom` after the second pass, bounded by `max_errors` on both
    /// sides rather than by attacker-controlled input size.
    fn append(b: *Builder, path: []const u8, code: []const u8, message: []const u8) Allocator.Error!void {
        if (b.list.items.len >= b.cap) return;
        try b.list.append(b.a(), .{ .path = path, .code = code, .message = message });
    }

    /// Remove entries appended since `first_pass_len` that duplicate
    /// (path, code) with an entry from before it. Used only by the
    /// `parseIntoLimited` double-pass (derived schema + `T.validate_rules`)
    /// to restore "one error, not two" for a field failing the same way in
    /// both passes. Cost is O(first_pass_len * (list.items.len -
    /// first_pass_len)), both bounded by `max_errors`, so it stays cheap
    /// regardless of how large the failing input is.
    ///
    /// Compared on the built-in code, so `Rule.code` does not make one failure
    /// two errors. The caller's override wins: `T.validate_rules` is the second
    /// pass, the derived rule the first, and its message would hide the caller's.
    fn dedupeFrom(b: *Builder, first_pass_len: usize) void {
        if (first_pass_len == 0 or first_pass_len >= b.list.items.len) return;
        const prior = b.list.items[0..first_pass_len];
        var write = first_pass_len;
        for (b.list.items[first_pass_len..]) |e| {
            var dup = false;
            const key = if (e.actual_code.len != 0) e.actual_code else e.code;
            for (prior) |*p| {
                const p_key = if (p.actual_code.len != 0) p.actual_code else p.code;
                if (std.mem.eql(u8, p.path, e.path) and std.mem.eql(u8, p_key, key)) {
                    dup = true;
                    if (e.actual_code.len != 0) p.* = e;
                    break;
                }
            }
            if (!dup) {
                b.list.items[write] = e;
                write += 1;
            }
        }
        b.list.shrinkRetainingCapacity(write);
    }

    /// True once the error list is full: nothing more will be retained, so
    /// nothing more needs to be BUILT.
    fn full(b: *const Builder) bool {
        return b.list.items.len >= b.cap;
    }

    fn appendf(b: *Builder, path: []const u8, code: []const u8, comptime fmt: []const u8, args: anytype) Allocator.Error!void {
        // ⛔ The cap is checked BEFORE the message is formatted. It used to be
        // checked only inside `append`, so every error past the cap still
        // paid an `allocPrint` into the report arena and was then dropped on
        // the floor. Measured: a 996 KiB body of 340 000
        // nodes -- all of it inside the DEFAULT `Limits` -- built 339 000
        // formatted messages nobody could read and left an 18 802 KiB report
        // arena behind, for the 1000 errors it retained. `Builder.append`'s
        // own doc said the cap "bounds worst-case aggregation work"; it
        // bounded `dedupeFrom`.
        if (b.full()) return;
        try b.append(path, code, try b.a().print(fmt, args));
    }

    /// `append` with `Error.param`.
    fn appendParam(b: *Builder, path: []const u8, code: []const u8, param: []const u8, message: []const u8) Allocator.Error!void {
        if (b.list.items.len >= b.cap) return;
        try b.list.append(b.a(), .{ .path = path, .code = code, .message = message, .param = param });
    }

    /// `appendf` with `Error.param`.
    fn appendfParam(b: *Builder, path: []const u8, code: []const u8, param: []const u8, comptime fmt: []const u8, args: anytype) Allocator.Error!void {
        if (b.full()) return;
        try b.list.append(b.a(), .{ .path = path, .code = code, .message = try b.a().print(fmt, args), .param = param });
    }

    /// A bound or a length: `bound` is the message's one argument and the param.
    fn appendBound(b: *Builder, path: []const u8, code: []const u8, comptime fmt: []const u8, bound: anytype) Allocator.Error!void {
        if (b.full()) return;
        try b.list.append(b.a(), .{ .path = path, .code = code, .message = try b.a().print(fmt, .{bound}), .param = try b.a().print("{d}", .{bound}) });
    }

    /// The `enum` error, its message joined from the allow-list. Once the
    /// list is full the join is never built: it is the size of the whole
    /// allow-list, per failing value, and was formatted and dropped for every
    /// value past the cap (sweep V-2).
    fn appendEnumError(b: *Builder, path: []const u8, allowed: []const []const u8) Allocator.Error!void {
        if (b.full()) return;
        const joined = try std.mem.join(b.a(), ", ", allowed);
        try b.appendfParam(path, "enum", joined, "Input should be one of: {s}", .{joined});
    }

    /// `none_of`'s error; the join as in `appendEnumError`.
    fn appendNotAllowed(b: *Builder, path: []const u8, refused: []const []const u8) Allocator.Error!void {
        if (b.full()) return;
        const joined = try std.mem.join(b.a(), ", ", refused);
        try b.appendfParam(path, "not_allowed", joined, "Input should not be one of: {s}", .{joined});
    }

    fn fieldPath(b: *Builder, prefix: []const u8, field: []const u8) Allocator.Error![]const u8 {
        if (prefix.len == 0) return field; // borrows the schema's string
        return b.a().print("{s}.{s}", .{ prefix, field });
    }

    fn indexPath(b: *Builder, prefix: []const u8, i: usize) Allocator.Error![]const u8 {
        // Same reasoning as `appendf`: once the list is full this path can
        // only ever be discarded, and it was being allocated for EVERY array
        // element regardless of outcome -- 2 829 KiB of arena for a *valid*
        // 1015 KiB body. The empty path is safe here because a full builder
        // appends nothing that could carry it.
        if (b.full()) return "";
        return b.a().print("{s}[{d}]", .{ prefix, i });
    }

    fn finish(b: *Builder) Report {
        return .{ .arena = b.arena, .errors = b.list.items };
    }

    fn abort(b: *Builder) void {
        b.arena.deinit();
    }
};

// ── the validator core (no HTTP) ────────────────────────────────────────────

/// Validate an already-parsed JSON value against a schema, aggregating every
/// failure. The schema strings must outlive the Report (simple paths borrow
/// `Rule.field`); the Report never references `value`'s memory.
pub fn validateValue(gpa: Allocator, value: Value, schema: []const Rule) Allocator.Error!Report {
    var b = Builder.init(gpa);
    errdefer b.abort();
    try checkValue(&b, "", value, schema);
    return b.finish();
}

/// Parse a JSON document and validate it, with the default structural
/// `Limits` applied first. Malformed JSON (syntax error, truncation, empty
/// input) yields a single `json_invalid` error; a document that breaches a
/// structural limit yields the matching `too_deep` / `array_too_large` /
/// `too_many_fields` / `too_many_nodes` error (see `validateJsonLimited`) —
/// never a panic, never a parse crash.
pub fn validateJson(gpa: Allocator, body: []const u8, schema: []const Rule) Allocator.Error!Report {
    return validateJsonLimited(gpa, body, schema, .{});
}

/// Like `validateJson`, but with caller-chosen structural `Limits`. The body
/// is first scanned by a fail-fast token walk (`jsonLimitError`); a document
/// that exceeds any bound is rejected *before* it is materialized into a
/// value tree, so an over-limit payload cannot blow up memory/CPU (JSON DoS).
/// Only when the scan passes is the document parsed and validated normally.
pub fn validateJsonLimited(gpa: Allocator, body: []const u8, schema: []const Rule, limits: Limits) Allocator.Error!Report {
    if (try jsonLimitError(gpa, body, limits)) |e| return singleErrorReport(gpa, e);
    var parsed = std.json.parseFromSlice(Value, gpa, body, .{}) catch |err| switch (err) {
        error.OutOfMemory => return error.OutOfMemory,
        else => return jsonInvalidReport(gpa, err),
    };
    defer parsed.deinit();
    var b = Builder.initLimited(gpa, limits);
    errdefer b.abort();
    try checkValue(&b, "", parsed.value, schema);
    return b.finish();
}

fn jsonInvalidReport(gpa: Allocator, err: anyerror) Allocator.Error!Report {
    var b = Builder.init(gpa);
    errdefer b.abort();
    try b.appendf("", "json_invalid", "Invalid JSON: {s}", .{@errorName(err)});
    return b.finish();
}

/// A Report carrying exactly one (static-string) error — used for the
/// structural-limit rejections, which are not tied to any schema field.
fn singleErrorReport(gpa: Allocator, e: Error) Allocator.Error!Report {
    var b = Builder.init(gpa);
    errdefer b.abort();
    try b.append(e.path, e.code, e.message);
    return b.finish();
}

// ── JSON structural limits (DoS mitigation) ─────────────────────────────────
//
// The byte cap (`max_body_bytes` → 413) bounds size, not shape: a 1 MiB body
// that is deeply nested brackets, one gigantic array, or one object with a
// huge member count is cheap to send yet expensive to fully parse into a
// std.json.Value tree (unbounded recursion / allocation). These limits are
// enforced by a streaming token scan (`std.json.Scanner`) that rejects as
// soon as a bound is crossed — the over-limit document is never materialized.
// Clean-room: generic JSON-DoS mitigation, no third-party source.

/// Structural bounds enforced during a fail-fast token scan of a JSON body,
/// *before* it is parsed into a value tree. The defaults are generous enough
/// for ordinary API payloads while still cutting off pathological shapes, and
/// are applied by every JSON body path in this module out of the box.
pub const Limits = struct {
    /// Maximum nesting depth of objects/arrays (the top-level container is
    /// depth 1). Deeper → `too_deep`.
    max_depth: usize = 32,
    /// Maximum number of elements in any single array. Over → `array_too_large`.
    max_array_elements: usize = 10_000,
    /// Maximum number of members in any single object. Over → `too_many_fields`.
    max_object_members: usize = 1_000,
    /// Maximum total JSON value nodes (scalars + containers; object keys are
    /// not counted). Over → `too_many_nodes`. Set to a very large value to
    /// effectively disable this overall cap.
    max_total_nodes: usize = 1_000_000,
    /// Errors kept per report, at most; the rest are not built at all. Only
    /// lowers the module's own hard cap of 1000, and 0 counts as 1 (an
    /// invalid document always carries at least one error). A caller that
    /// holds the report in a fixed buffer sizes it with this: aggregating
    /// 1000 errors costs more memory than most bodies do.
    max_errors: usize = max_errors,
    /// `Rule.any_of`'s work budget: rule evaluations inside alternatives per
    /// validation. Past it an alternative counts as not matching, so the value
    /// gets the `any_of` error. The default is about 12 evaluations per node of a
    /// 1 MiB body. It bounds what a crafted document can make a recursive schema
    /// do, so raise it with the body cap, not past what a request may cost.
    max_any_of_steps: usize = max_any_of_steps,
};

const limit_too_deep: Error = .{ .path = "", .code = "too_deep", .message = "JSON nesting is too deep" };
const limit_array_too_large: Error = .{ .path = "", .code = "array_too_large", .message = "JSON array has too many elements" };
const limit_too_many_fields: Error = .{ .path = "", .code = "too_many_fields", .message = "JSON object has too many members" };
const limit_too_many_nodes: Error = .{ .path = "", .code = "too_many_nodes", .message = "JSON document has too many nodes" };

const ContainerKind = enum { object, array };

/// Streaming structural-scan state: one `Frame` per currently-open container.
/// The frame stack never grows past `max_depth` (we reject on the token that
/// would exceed it), so it is bounded regardless of input size.
const LimitScan = struct {
    gpa: Allocator,
    limits: Limits,
    frames: std.ArrayList(Frame),
    nodes: usize = 0,

    const Frame = struct {
        kind: ContainerKind,
        /// Array elements or object members seen so far in this container.
        count: usize = 0,
        /// Objects only: the next item token is a key (vs. that key's value).
        expect_key: bool = true,
    };

    fn top(s: *LimitScan) ?*Frame {
        if (s.frames.items.len == 0) return null;
        return &s.frames.items[s.frames.items.len - 1];
    }

    /// Register the start of one item — a value, or an object key. Sets
    /// `is_value` (false only for an object key) and returns the first limit
    /// violation, or null. Values bump the total-node count; keys do not.
    fn begin(s: *LimitScan, is_value: *bool) Allocator.Error!?Error {
        if (s.top()) |t| {
            if (t.kind == .object and t.expect_key) {
                t.count += 1;
                t.expect_key = false;
                is_value.* = false;
                if (t.count > s.limits.max_object_members) return limit_too_many_fields;
                return null;
            }
            if (t.kind == .array) {
                t.count += 1;
                if (t.count > s.limits.max_array_elements) return limit_array_too_large;
            }
        }
        is_value.* = true;
        s.nodes += 1;
        if (s.nodes > s.limits.max_total_nodes) return limit_too_many_nodes;
        return null;
    }

    /// Register that a value finished (a scalar just read, or a container just
    /// closed): its enclosing object may expect the next key again.
    fn complete(s: *LimitScan) void {
        if (s.top()) |t| {
            if (t.kind == .object) t.expect_key = true;
        }
    }

    /// Enter a nested container (always a value): count it, enforce depth,
    /// then push its frame.
    fn enter(s: *LimitScan, kind: ContainerKind) Allocator.Error!?Error {
        var is_value: bool = undefined;
        if (try s.begin(&is_value)) |v| return v;
        if (s.frames.items.len + 1 > s.limits.max_depth) return limit_too_deep;
        try s.frames.append(s.gpa, .{ .kind = kind });
        return null;
    }
};

/// Scan `body` for the first structural-limit violation without materializing
/// it, returning a ready-to-report `Error` (all-static strings, path "") or
/// null. A malformed document also returns null: the syntax error is left for
/// the real parser to surface as `json_invalid`, so this never changes the
/// diagnosis of bad JSON — it only adds the structural caps. Allocation is
/// transient (the scanner's bit-stack), freed before return.
pub fn jsonLimitError(gpa: Allocator, body: []const u8, limits: Limits) Allocator.Error!?Error {
    var scanner = std.json.Scanner.initCompleteInput(gpa, body);
    defer scanner.deinit();

    var scan: LimitScan = .{ .gpa = gpa, .limits = limits, .frames = .empty };
    defer scan.frames.deinit(gpa);

    // std.json.Scanner emits strings (and, across escapes, numbers) as a run
    // of partial_* tokens ending in the whole token, even for complete input.
    // Collapse each run to a single item: act on its first token only.
    var in_string = false;
    var in_number = false;
    var string_is_value = false;

    while (true) {
        const token = scanner.next() catch |err| switch (err) {
            error.OutOfMemory => return error.OutOfMemory,
            else => return null, // malformed JSON → defer to the parser's json_invalid
        };
        switch (token) {
            .object_begin => if (try scan.enter(.object)) |v| return v,
            .array_begin => if (try scan.enter(.array)) |v| return v,
            .object_end, .array_end => {
                _ = scan.frames.pop();
                scan.complete();
            },
            .true, .false, .null => {
                var is_value: bool = undefined;
                if (try scan.begin(&is_value)) |v| return v;
                scan.complete(); // scalars are always values, and complete at once
            },
            // A number is always a value; count it once at its first token.
            .number, .allocated_number => {
                if (!in_number) {
                    var is_value: bool = undefined;
                    if (try scan.begin(&is_value)) |v| return v;
                }
                in_number = false;
                scan.complete();
            },
            .partial_number => {
                if (!in_number) {
                    var is_value: bool = undefined;
                    if (try scan.begin(&is_value)) |v| return v;
                    in_number = true;
                }
            },
            // A string may be an object key or a value; count it once at its
            // first token, and only complete() the value case.
            .string, .allocated_string => {
                if (in_string) {
                    in_string = false;
                    if (string_is_value) scan.complete();
                } else {
                    var is_value: bool = undefined;
                    if (try scan.begin(&is_value)) |v| return v;
                    if (is_value) scan.complete();
                }
            },
            .partial_string,
            .partial_string_escaped_1,
            .partial_string_escaped_2,
            .partial_string_escaped_3,
            .partial_string_escaped_4,
            => {
                if (!in_string) {
                    var is_value: bool = undefined;
                    if (try scan.begin(&is_value)) |v| return v;
                    string_is_value = is_value;
                    in_string = true;
                }
            },
            .end_of_document => break,
        }
    }
    return null;
}

/// Apply object-field rules to `value` (which must itself be an object).
fn checkValue(b: *Builder, prefix: []const u8, value: Value, rules: []const Rule) Allocator.Error!void {
    if (value != .object) {
        try b.append(prefix, "object_type", "Input should be a valid object");
        return;
    }
    for (rules) |*rule| {
        const got = value.object.get(rule.field);
        // An absent field that nothing asks about needs no path. It used to
        // be rendered into the report arena for every rule of every object,
        // valid document or not: R optional fields over N small objects
        // cost N * R path strings (sweep V-1).
        if (got == null and !rule.required and rule.cross.len == 0) continue;
        const path = try b.fieldPath(prefix, rule.field);
        if (got) |v| {
            try checkRule(b, path, v, rule);
        } else if (rule.required) {
            try appendMissing(b, path, rule);
        }
        if (rule.cross.len != 0) {
            const self: CrossSlot = if (got) |v| slotOf(v) else .absent;
            const mark = b.list.items.len;
            try checkCross(b, path, rule, self, ObjectLookup{ .object = value.object });
            overrideSince(b, mark, rule, path);
        }
    }
}

// ── cross-field rules ───────────────────────────────────────────────────────
//
// `Rule.cross` compares a field with its siblings. One implementation
// (`checkCross`) serves both paths: the tree hands it the object's members,
// the streaming walker the scalars it captured while the object went by
// (`Walker.caps`), and it runs once the object is complete.

/// What a cross-field rule sees of one member.
const CrossSlot = union(enum) {
    absent,
    /// A string, number, boolean or null.
    scalar: Value,
    /// An array or an object: present, but not comparable.
    container,
};

fn slotOf(v: Value) CrossSlot {
    return switch (v) {
        .array, .object => .container,
        else => .{ .scalar = v },
    };
}

/// `CrossSlot` lookup over a parsed object (the tree path).
const ObjectLookup = struct {
    object: std.json.ObjectMap,

    fn get(l: ObjectLookup, name: []const u8) CrossSlot {
        return if (l.object.get(name)) |v| slotOf(v) else .absent;
    }
};

/// An integer-valued number exactly: an `.integer`, or a `.number_string`
/// of plain integer digits that fits i128 (every u64 does). Null otherwise.
fn exactInt(v: Value) ?i128 {
    return switch (v) {
        .integer => |i| i,
        .number_string => |s| std.fmt.parseInt(i128, s, 10) catch null,
        else => null,
    };
}

/// Order of the integer `a` against the float `f`, exactly (no rounding of
/// `a` to f64); null for NaN.
fn intFloatOrder(a: i128, f: f64) ?std.math.Order {
    if (std.math.isNan(f)) return null;
    if (f >= 0x1p127) return .lt;
    if (f < -0x1p127) return .gt;
    const fl = @floor(f);
    const b: i128 = @intFromFloat(fl);
    if (a != b) return std.math.order(a, b);
    return if (fl == f) .eq else .lt;
}

/// Order of two numeric values, null when either is not a number. Integers
/// -- past i64 too, as digits -- compare exactly with each other and with a
/// float (review M2: `18446744073709551615` and
/// `18446744073709551614` were equal as f64); anything else as f64.
fn numberOrder(x: Value, y: Value) ?std.math.Order {
    // An integer text past i128 against a value inside the i128 range (an
    // exact integer, or a float in [-2^127, 2^127)): the text is the larger
    // in magnitude, so its sign decides. f64 would round both and could call
    // them equal (review: `170141183460469231731687303715884105727`
    // == `170141183460469231731687303715884105728`).
    if (bigIntNegative(y)) |neg| if (inI128Domain(x)) return if (neg) .gt else .lt;
    if (bigIntNegative(x)) |neg| if (inI128Domain(y)) return if (neg) .lt else .gt;
    if (exactInt(x)) |a| {
        if (exactInt(y)) |b| return std.math.order(a, b);
        if (y == .float) return intFloatOrder(a, y.float);
    } else if (exactInt(y)) |b| if (x == .float) {
        return if (intFloatOrder(b, x.float)) |o| o.invert() else null;
    };
    const fx = switch (x) {
        .integer, .float, .number_string => numValue(x) orelse return null,
        else => return null,
    };
    const fy = switch (y) {
        .integer, .float, .number_string => numValue(y) orelse return null,
        else => return null,
    };
    return std.math.order(fx, fy);
}

/// `v` is an integer text past the i128 range: is it negative? Null when it
/// is anything else.
fn bigIntNegative(v: Value) ?bool {
    if (v != .number_string) return null;
    const s = v.number_string;
    if (!std.json.Scanner.isNumberFormattedLikeAnInteger(s) or exactInt(v) != null) return null;
    return s.len > 0 and s[0] == '-';
}

/// An exact integer, or a float with a value in [-2^127, 2^127) -- the
/// values `numberOrder` and `jsonHash` treat as i128.
fn inI128Domain(v: Value) bool {
    if (exactInt(v) != null) return true;
    return v == .float and v.float >= -0x1p127 and v.float < 0x1p127;
}

/// An instant: whole seconds since the epoch plus the fraction digits as
/// text (compared digit by digit, so no precision is lost).
const Instant = struct { secs: i64, frac: []const u8 };

/// `date-time` text (already `isDateTime`) as an instant; an offset-less
/// time counts as UTC, like the format check's profile admits it.
fn instantOf(s: []const u8) Instant {
    const y = parseDigits(s[0..4]) orelse 0;
    const mo = parseDigits(s[5..7]) orelse 1;
    const d = parseDigits(s[8..10]) orelse 1;
    const t = s[11..];
    const h = parseDigits(t[0..2]) orelse 0;
    const mi = parseDigits(t[3..5]) orelse 0;
    const sec = parseDigits(t[6..8]) orelse 0;
    var i: usize = 8;
    var frac: []const u8 = "";
    if (i < t.len and t[i] == '.') {
        i += 1;
        const start = i;
        while (i < t.len and std.ascii.isDigit(t[i])) i += 1;
        frac = t[start..i];
    }
    var offset: i64 = 0;
    if (i < t.len and (t[i] == '+' or t[i] == '-') and t.len - i == 6) {
        const oh = parseDigits(t[i + 1 .. i + 3]) orelse 0;
        const om = parseDigits(t[i + 4 .. i + 6]) orelse 0;
        offset = (@as(i64, oh) * 60 + @as(i64, om)) * 60;
        if (t[i] == '-') offset = -offset;
    }
    const secs = datefmt.ymdToEpochDay(@intCast(y), mo, d) * 86400 + @as(i64, h) * 3600 + @as(i64, mi) * 60 + @as(i64, sec) - offset;
    return .{ .secs = secs, .frac = frac };
}

fn fractionOrder(a: []const u8, b: []const u8) std.math.Order {
    const n = @max(a.len, b.len);
    var i: usize = 0;
    while (i < n) : (i += 1) {
        const ca: u8 = if (i < a.len) a[i] else '0';
        const cb: u8 = if (i < b.len) b[i] else '0';
        if (ca != cb) return if (ca < cb) .lt else .gt;
    }
    return .eq;
}

/// Order of two scalars for the comparison ops; null = not comparable.
/// Numbers by value; two date-times as instants when `instants` (the rule's
/// `format` is `date_time`/`date`, see `instantsFor`), two dates by text; any
/// other two strings by byte length (go-playground's `len`).
fn scalarOrder(x: Value, y: Value, instants: bool) ?std.math.Order {
    if (x == .string and y == .string) {
        if (instants and isDateTime(x.string, false) and isDateTime(y.string, false)) {
            const ix = instantOf(x.string);
            const iy = instantOf(y.string);
            const o = std.math.order(ix.secs, iy.secs);
            return if (o != .eq) o else fractionOrder(ix.frac, iy.frac);
        }
        if (isDate(x.string) and isDate(y.string)) return std.mem.order(u8, x.string, y.string);
        return std.math.order(x.string.len, y.string.len);
    }
    return numberOrder(x, y);
}

/// Whether a cross rule on `rule` compares date-time strings as instants:
/// only when the rule says it holds a date or date-time (`format`), the way
/// ajv-formats' `formatMinimum`/`formatMaximum` act on the `format` beside
/// them; with no such format a string is text (eq) or its length (ordering).
fn instantsFor(rule: *const Rule) bool {
    const f = rule.format orelse return false;
    return f == .date_time or f == .date;
}

/// `eq_field` / `ne_field`'s notion of equal. Strings are equal as text
/// (or as instants when `instants` and both are date-times -- the same
/// instant in two offsets is one value, as `time.Time.Equal` has it).
fn scalarsEqual(x: Value, y: Value, instants: bool) bool {
    switch (x) {
        .string => |s| {
            if (y != .string) return false;
            if (instants and isDateTime(s, false) and isDateTime(y.string, false)) return scalarOrder(x, y, true).? == .eq;
            return std.mem.eql(u8, s, y.string);
        },
        .bool => |p| return y == .bool and y.bool == p,
        .null => return y == .null,
        .integer, .float, .number_string => return if (numberOrder(x, y)) |o| o == .eq else false,
        .array, .object => return false,
    }
}

/// Does sibling `s` "hold" the text `want` (`required_if` / `required_unless`)?
fn slotHolds(s: CrossSlot, want: []const u8) bool {
    const v = switch (s) {
        .scalar => |v| v,
        else => return false,
    };
    return switch (v) {
        .string => |t| std.mem.eql(u8, t, want),
        .bool => |p| p == std.mem.eql(u8, want, "true"),
        .null => std.mem.eql(u8, want, "null"),
        .integer, .float, .number_string => blk: {
            const f = std.fmt.parseFloat(f64, want) catch break :blk false;
            const n = numValue(v) orelse break :blk false;
            break :blk n == f;
        },
        .array, .object => false,
    };
}

/// May the comparison ops look at this field at all? A wrong-typed field
/// already has its one `<kind>_type` error and gets no comparison noise on
/// top (as it gets no constraint noise).
fn crossGated(rule: *const Rule, self: CrossSlot) bool {
    if (self == .scalar and self.scalar == .null) return false;
    if (rule.kind == .any) return true;
    switch (self) {
        .absent => return false,
        .container => return rule.kind == .array or rule.kind == .object,
        .scalar => |v| {
            if (v == .null) return false; // an allowed null is not compared
            return typeGate(v, rule.kind);
        },
    }
}

fn crossOpPhrase(op: CrossOp) []const u8 {
    return switch (op) {
        .eq_field => "equal",
        .ne_field => "differ from",
        .gt_field => "be greater than",
        .gte_field => "be greater than or equal to",
        .lt_field => "be less than",
        .lte_field => "be less than or equal to",
        .match_field => "be valid for",
        else => unreachable,
    };
}

fn crossOpCode(op: CrossOp) []const u8 {
    return switch (op) {
        .eq_field => "field_mismatch",
        .ne_field => "field_equal",
        .gt_field => "greater_than_field",
        .gte_field => "greater_than_equal_field",
        .lt_field => "less_than_field",
        .lte_field => "less_than_equal_field",
        .match_field => "field_match",
        else => unreachable,
    };
}

/// The `excluded_*` ops on a PRESENT field: the first entry that forbids it is
/// reported (`excluded`, param = that sibling) and the answer is true. go-playground
/// reports the same as one failed tag per field.
fn checkExcluded(b: *Builder, path: []const u8, rule: *const Rule, lookup: anytype) Allocator.Error!bool {
    var has_if: ?*const Cross = null;
    var all_if = true;
    var has_unless: ?*const Cross = null;
    var unless_hit = false;
    var with_hit: ?*const Cross = null;
    var has_with_all: ?*const Cross = null;
    var all_with_present = true;
    var without_hit: ?*const Cross = null;
    var has_without_all: ?*const Cross = null;
    var all_without_absent = true;
    for (rule.cross) |*c| switch (c.op) {
        .excluded_if => {
            if (has_if == null) has_if = c;
            if (!slotHolds(lookup.get(c.other), c.value)) all_if = false;
        },
        .excluded_unless => {
            if (has_unless == null) has_unless = c;
            if (slotHolds(lookup.get(c.other), c.value)) unless_hit = true;
        },
        .excluded_with => {
            if (with_hit == null and lookup.get(c.other) != .absent) with_hit = c;
        },
        .excluded_with_all => {
            if (has_with_all == null) has_with_all = c;
            if (lookup.get(c.other) == .absent) all_with_present = false;
        },
        .excluded_without => {
            if (without_hit == null and lookup.get(c.other) == .absent) without_hit = c;
        },
        .excluded_without_all => {
            if (has_without_all == null) has_without_all = c;
            if (lookup.get(c.other) != .absent) all_without_absent = false;
        },
        else => {},
    };
    if (has_if) |c| if (all_if) {
        try b.appendfParam(path, "excluded", c.other, "Field must be absent when `{s}` is `{s}`", .{ c.other, c.value });
        return true;
    };
    if (has_unless) |c| if (!unless_hit) {
        try b.appendfParam(path, "excluded", c.other, "Field must be absent unless `{s}` is `{s}`", .{ c.other, c.value });
        return true;
    };
    if (with_hit) |c| {
        try b.appendfParam(path, "excluded", c.other, "Field must be absent when `{s}` is present", .{c.other});
        return true;
    }
    if (has_with_all) |c| if (all_with_present) {
        try b.appendfParam(path, "excluded", c.other, "Field must be absent when `{s}` and all other listed fields are present", .{c.other});
        return true;
    };
    if (without_hit) |c| {
        try b.appendfParam(path, "excluded", c.other, "Field must be absent when `{s}` is absent", .{c.other});
        return true;
    }
    if (has_without_all) |c| if (all_without_absent) {
        try b.appendfParam(path, "excluded", c.other, "Field must be absent when `{s}` and all other listed fields are absent", .{c.other});
        return true;
    };
    return false;
}

/// Run `rule.cross` for one member of a complete object. `self` is this
/// rule's own field; `lookup.get(name)` the siblings. Absent field: the
/// presence ops may demand it (`missing`) -- unless `rule.required` already
/// did. Present field: each comparison op must hold.
fn checkCross(b: *Builder, path: []const u8, rule: *const Rule, self: CrossSlot, lookup: anytype) Allocator.Error!void {
    if (self == .absent) {
        if (rule.required) return; // the caller reported `missing`
        var all_if = true;
        var has_if: ?*const Cross = null;
        var has_unless: ?*const Cross = null;
        var unless_hit = false;
        var with_hit: ?*const Cross = null;
        var without_hit: ?*const Cross = null;
        var all_skip = true;
        var has_skip: ?*const Cross = null;
        var has_with_all: ?*const Cross = null;
        var all_with_present = true;
        var has_without_all: ?*const Cross = null;
        var all_without_absent = true;
        for (rule.cross) |*c| switch (c.op) {
            .required_if => {
                if (has_if == null) has_if = c;
                if (!slotHolds(lookup.get(c.other), c.value)) all_if = false;
            },
            .required_unless => {
                if (has_unless == null) has_unless = c;
                if (slotHolds(lookup.get(c.other), c.value)) unless_hit = true;
            },
            .required_with => {
                if (with_hit == null and lookup.get(c.other) != .absent) with_hit = c;
            },
            .required_without => {
                if (without_hit == null and lookup.get(c.other) == .absent) without_hit = c;
            },
            .skip_unless => {
                if (has_skip == null) has_skip = c;
                if (!slotHolds(lookup.get(c.other), c.value)) all_skip = false;
            },
            .required_with_all => {
                if (has_with_all == null) has_with_all = c;
                if (lookup.get(c.other) == .absent) all_with_present = false;
            },
            .required_without_all => {
                if (has_without_all == null) has_without_all = c;
                if (lookup.get(c.other) != .absent) all_without_absent = false;
            },
            else => {},
        };
        if (has_if) |c| if (all_if)
            return b.appendfParam(path, "missing", c.other, "Field required when `{s}` is `{s}`", .{ c.other, c.value });
        if (has_unless) |c| if (!unless_hit)
            return b.appendfParam(path, "missing", c.other, "Field required unless `{s}` is `{s}`", .{ c.other, c.value });
        if (with_hit) |c|
            return b.appendfParam(path, "missing", c.other, "Field required when `{s}` is present", .{c.other});
        if (without_hit) |c|
            return b.appendfParam(path, "missing", c.other, "Field required when `{s}` is absent", .{c.other});
        if (has_skip) |c| if (all_skip)
            return b.appendfParam(path, "missing", c.other, "Field required when `{s}` is `{s}`", .{ c.other, c.value });
        if (has_with_all) |c| if (all_with_present)
            return b.appendfParam(path, "missing", c.other, "Field required when `{s}` and all other listed fields are present", .{c.other});
        if (has_without_all) |c| if (all_without_absent)
            return b.appendfParam(path, "missing", c.other, "Field required when `{s}` and all other listed fields are absent", .{c.other});
        return;
    }
    if (try checkExcluded(b, path, rule, lookup)) return;
    if (!crossGated(rule, self)) return;
    const instants = instantsFor(rule);
    for (rule.cross) |*c| {
        const holds = switch (c.op) {
            .eq_field, .ne_field, .gt_field, .gte_field, .lt_field, .lte_field => blk: {
                const other = lookup.get(c.other);
                const mine: ?Value = switch (self) {
                    .scalar => |v| v,
                    else => null,
                };
                const theirs: ?Value = switch (other) {
                    .scalar => |v| v,
                    else => null,
                };
                if (c.op == .ne_field) {
                    if (mine == null or theirs == null) break :blk true;
                    break :blk !scalarsEqual(mine.?, theirs.?, instants);
                }
                if (other == .absent or mine == null or theirs == null) break :blk false;
                if (c.op == .eq_field) break :blk scalarsEqual(mine.?, theirs.?, instants);
                const o = scalarOrder(mine.?, theirs.?, instants) orelse break :blk false;
                break :blk switch (c.op) {
                    .gt_field => o == .gt,
                    .gte_field => o != .lt,
                    .lt_field => o == .lt,
                    else => o != .gt,
                };
            },
            .match_field => blk: {
                const f = c.match orelse break :blk false;
                const mine = switch (self) {
                    .scalar => |v| if (v == .string) v.string else break :blk false,
                    else => break :blk false,
                };
                const theirs = switch (lookup.get(c.other)) {
                    .scalar => |v| if (v == .string) v.string else break :blk false,
                    else => break :blk false,
                };
                break :blk f(theirs, mine);
            },
            else => true,
        };
        if (!holds) try b.appendfParam(path, crossOpCode(c.op), c.other, "Input should {s} the value of `{s}`", .{ crossOpPhrase(c.op), c.other });
    }
}

/// Check one value against one rule: the type gate first (a wrong-typed
/// value gets exactly one `<kind>_type` error and no constraint noise —
/// pydantic behavior), then the kind's constraints, then `any_of`, then `custom`.
fn checkRule(b: *Builder, path: []const u8, v: Value, rule: *const Rule) Allocator.Error!void {
    if (b.any_depth != 0) {
        // Inside an `any_of` alternative: one error decides it, the rest of the
        // value is not worth walking. Every evaluation counts against the budget.
        if (b.full()) return;
        b.any_steps += 1;
    }
    if (rule.code == null and rule.message == null) return checkRuleBody(b, path, v, rule);
    const mark = b.list.items.len;
    try checkRuleBody(b, path, v, rule);
    overrideSince(b, mark, rule, path);
}

/// `Rule.code` and `Rule.message` on the errors since `mark` at this rule's
/// own `path`; a nested rule's error has a longer path. The streaming paths
/// call this where they report a rule's error outside `checkRule`.
fn overrideSince(b: *Builder, mark: usize, rule: *const Rule, path: []const u8) void {
    if (rule.code == null and rule.message == null) return;
    for (b.list.items[mark..]) |*e| {
        if (!std.mem.eql(u8, e.path, path)) continue;
        if (e.actual_code.len == 0) e.actual_code = e.code;
        if (rule.code) |c| e.code = c;
        if (rule.message) |m| e.message = m;
    }
}

fn appendMissing(b: *Builder, path: []const u8, rule: *const Rule) Allocator.Error!void {
    const mark = b.list.items.len;
    try b.append(path, "missing", "Field required");
    overrideSince(b, mark, rule, path);
}

/// The value is what `Rule.omit_empty` / `omit_zero` skip for this rule's kind.
fn isOmitted(v: Value, rule: *const Rule) bool {
    if (!rule.omit_empty and !rule.omit_zero) return false;
    const k = rule.kind;
    return switch (v) {
        .null => true,
        .string => |s| s.len == 0 and (k == .string or k == .any),
        .bool => |x| !x and (k == .bool or k == .any),
        .integer, .float, .number_string => (k == .int or k == .float or k == .any) and numValue(v) == @as(?f64, 0),
        .array => |x| rule.omit_zero and x.items.len == 0 and (k == .array or k == .any),
        .object => |x| rule.omit_zero and x.count() == 0 and (k == .object or k == .any),
    };
}

/// `Rule.any_of` nesting and work caps, see the field's doc. The depth is twice
/// the default `Limits.max_depth`; a caller who raises that past it gets the
/// error on a recursive shape deeper than this. The steps count rule evaluations
/// inside alternatives, so they bound the work, not the number of alternatives.
const max_any_of_depth = 64;
const max_any_of_steps = 1 << 22;

/// Does some alternative accept `v`? Each runs on a scratch builder that keeps
/// one error, which is all a verdict needs; none of them reaches the report.
fn anyOfMatches(b: *Builder, v: Value, alternatives: []const Rule) Allocator.Error!bool {
    if (b.any_depth >= max_any_of_depth) return false;
    var scratch = Builder.initCapped(b.arena.child_allocator, 1);
    defer scratch.abort();
    scratch.any_depth = b.any_depth + 1;
    scratch.any_steps = b.any_steps;
    scratch.any_limit = b.any_limit;
    defer b.any_steps = scratch.any_steps;
    for (alternatives) |*alt| {
        if (scratch.any_steps >= scratch.any_limit) return false;
        scratch.list.clearRetainingCapacity();
        try checkRule(&scratch, "", v, alt);
        if (scratch.list.items.len == 0) return true;
    }
    return false;
}

fn checkRuleBody(b: *Builder, path: []const u8, v: Value, rule: *const Rule) Allocator.Error!void {
    if (isOmitted(v, rule)) return;
    if (v == .null) {
        if (rule.allow_null) return; // explicit null accepted as-is
        if (rule.kind != .any) {
            try appendTypeError(b, path, rule.kind);
            return;
        }
    } else if (!typeGate(v, rule.kind)) {
        try appendTypeError(b, path, rule.kind);
        return;
    }
    if (rule.kind == .any and v != .string) try checkNotAString(b, path, rule);

    // ⛔ `.any` constrains the VALUE, not nothing. It is the DEFAULT `kind`,
    // and it used to skip every constraint on the rule -- so a rule that
    // forgot `.kind = .string` silently became a no-op: `format`, `min_len`,
    // `max_len`, `one_of` and `pattern` all present, `ok() == true` on input
    // that violates every one of them, with no comptime or runtime signal.
    // Fail-open by default is the worst shape a validator can have.
    //
    // `.any` now means "any TYPE is acceptable"; whatever type does arrive is
    // held to the constraints the rule states. A rule with no constraints is
    // unaffected, which is what `.any` was for. Audit.
    const effective: Kind = if (rule.kind != .any) rule.kind else switch (v) {
        .string => .string,
        .integer, .number_string => .int,
        .float => .float,
        .array => .array,
        .object => .object,
        .bool, .null => .bool,
    };

    switch (effective) {
        .int, .float => {
            if (numValue(v)) |n| {
                // Written as "not inside", so a NaN fails every bound it has.
                // ⛔ `n < m` / `n > m` are both false for NaN: query `x=nan`
                // passed `min = 0, max = 100` (pydantic refuses it;
                // `query_oracle_test.zig`). JSON cannot spell NaN.
                // An integer is held to the bound exactly (review
                // M8: `9007199254740993` passed `max = 9007199254740992` as
                // f64); a null order (NaN) fails both.
                // `min_int` beside `min`: both hold, one error names the tighter.
                const low = (if (rule.min_int) |m| (intBoundOrder(v, n, m) orelse .lt) != .lt else true) and
                    (if (rule.min) |m| (boundOrder(v, n, m) orelse .lt) != .lt else true);
                if (!low) switch (lowerBound(rule).?) {
                    inline else => |m| try b.appendBound(path, "greater_than_equal", "Input should be greater than or equal to {d}", m),
                };
                const high = (if (rule.max_int) |m| (intBoundOrder(v, n, m) orelse .gt) != .gt else true) and
                    (if (rule.max) |m| (boundOrder(v, n, m) orelse .gt) != .gt else true);
                if (!high) switch (upperBound(rule).?) {
                    inline else => |m| try b.appendBound(path, "less_than_equal", "Input should be less than or equal to {d}", m),
                };
                if (rule.gt) |m| if (boundOrder(v, n, m)) |o| {
                    if (o != .gt) try b.appendBound(path, "greater_than", "Input should be greater than {d}", m);
                } else try b.appendBound(path, "greater_than", "Input should be greater than {d}", m);
                if (rule.lt) |m| if (boundOrder(v, n, m)) |o| {
                    if (o != .lt) try b.appendBound(path, "less_than", "Input should be less than {d}", m);
                } else try b.appendBound(path, "less_than", "Input should be less than {d}", m);
            } else {
                // A value that survived the type gate but whose numeric text
                // cannot be parsed fails CLOSED — never silently treated as 0.
                // `effective`, not `rule.kind`: an `.any` rule has no type
                // of its own (review M1: a hand-built
                // `.number_string` reached `appendTypeError(.any)`).
                try appendTypeError(b, path, effective);
            }
            // go-playground's `oneof` on a number (`oneof=5 7 9`): each entry
            // is a JSON number text, compared by value (integers exactly).
            // ⛔ An `.int`/`.float` rule must honour `one_of`: the schema it
            // exports lists the entries as numbers (a string list would
            // refuse every number).
            if (rule.one_of) |allowed| if (rule.kind != .any and numValue(v) != null and !oneOfNumber(allowed, v)) {
                try b.appendEnumError(path, allowed);
            };
            if (rule.none_of) |refused| if (rule.kind != .any and numValue(v) != null and oneOfNumber(refused, v)) {
                try b.appendNotAllowed(path, refused);
            };
        },
        .string => {
            const s = v.string;
            // Length constraints count Unicode code points, not bytes — the
            // pydantic contract (Python `len(str)` is code points, and the
            // module doc advertises "string chars"). Invalid/truncated UTF-8
            // fails closed with `string_unicode` rather than being silently
            // measured in bytes.
            if (rule.min_len != null or rule.max_len != null) {
                if (std.unicode.utf8CountCodepoints(s)) |count| {
                    if (rule.min_len) |m| if (count < m)
                        try b.appendBound(path, "string_too_short", "String should have at least {d} characters", m);
                    if (rule.max_len) |m| if (count > m)
                        try b.appendBound(path, "string_too_long", "String should have at most {d} characters", m);
                } else |_| {
                    try b.append(path, "string_unicode", "Input should be a valid string, unable to parse as unicode");
                }
            }
            if (rule.min_bytes) |m| if (s.len < m)
                try b.appendBound(path, "string_bytes_too_short", "String should have at least {d} bytes", m);
            if (rule.max_bytes) |m| if (s.len > m)
                try b.appendBound(path, "string_bytes_too_long", "String should have at most {d} bytes", m);
            if (rule.one_of) |allowed| {
                if (!containsString(allowed, s, rule.ignore_case)) try b.appendEnumError(path, allowed);
            }
            if (rule.none_of) |refused| {
                if (containsString(refused, s, rule.ignore_case)) try b.appendNotAllowed(path, refused);
            }
            if (rule.pattern) |p| try checkPattern(b, path, s, p);
            for (rule.patterns) |p| try checkPattern(b, path, s, p);
            if (rule.format) |f| if (!validateFormat(f, s))
                try b.appendParam(path, "format", formatName(f), formatMessage(f));
        },
        .array => {
            const items = v.array.items;
            if (rule.min_len) |m| if (items.len < m)
                try b.appendBound(path, "too_short", "Array should have at least {d} items", m);
            if (rule.max_len) |m| if (items.len > m)
                try b.appendBound(path, "too_long", "Array should have at most {d} items", m);
            if (rule.unique and !b.full()) {
                // The hashes and sort buffer are scratch: in the report arena
                // they stayed until `deinit`, once per `unique` array and per
                // nesting level of them (sweep V-3).
                var tmp = std.heap.ArenaAllocator.init(b.arena.child_allocator);
                defer tmp.deinit();
                if (try firstDuplicate(tmp.allocator(), items)) |d|
                    try b.appendf(path, "unique_items", "Array items should be unique (items {d} and {d} are equal)", .{ d[0], d[1] });
            }
            if (rule.items) |item_rule| {
                for (items, 0..) |item, i| {
                    try checkRule(b, try b.indexPath(path, i), item, item_rule);
                }
            }
        },
        .object => {
            if (rule.fields) |fields| try checkValue(b, path, v, fields);
        },
        .bool, .any => {},
    }

    if (rule.any_of.len != 0 and !b.full()) {
        if (!try anyOfMatches(b, v, rule.any_of))
            try b.appendf(path, "any_of", "Input should match at least one of {d} alternatives", .{rule.any_of.len});
    }

    if (rule.custom) |c| {
        if (!c.check(c.ctx, v)) try b.append(path, c.code, c.message);
    }
}

/// JSON-Schema type semantics: `1.0` is a valid integer, and so is an integer
/// literal too large for an i64 (std.json keeps it as `number_string`), as
/// `1.5e300` -- a float with no fraction -- always was. A non-finite float is
/// a `number_string` too, and is no integer.
///
/// ⛔ The literal used to count as an int only when it parsed as an i64, so
/// `100000000000000000000000` was `int_type` while the same number spelled
/// `1e23` passed; JSON Schema says integer for both (python-jsonschema and
/// ajv, `schema_oracle_test.zig`). A typed `parseInto` bounds every integer
/// field by its bit width.
fn typeGate(v: Value, kind: Kind) bool {
    return switch (kind) {
        .any => true,
        .string => v == .string,
        .bool => v == .bool,
        .int => switch (v) {
            .integer => true,
            .float => |f| std.math.isFinite(f) and @floor(f) == f,
            .number_string => |s| std.json.Scanner.isNumberFormattedLikeAnInteger(s),
            else => false,
        },
        .float => v == .integer or v == .float or v == .number_string,
        .array => v == .array,
        .object => v == .object,
    };
}

fn appendTypeError(b: *Builder, path: []const u8, kind: Kind) Allocator.Error!void {
    const ce: struct { []const u8, []const u8 } = switch (kind) {
        .string => .{ "string_type", "Input should be a valid string" },
        .int => .{ "int_type", "Input should be a valid integer" },
        .float => .{ "float_type", "Input should be a valid number" },
        .bool => .{ "bool_type", "Input should be a valid boolean" },
        .array => .{ "array_type", "Input should be a valid array" },
        .object => .{ "object_type", "Input should be a valid object" },
        .any => unreachable, // .any has no type gate
    };
    try b.append(path, ce[0], ce[1]);
}

/// Order of `v` against the bound `m`, exactly; null for NaN. `n` is
/// `numValue(v)`, the f64 nearest to `v`: rounding keeps the order, so where
/// `n` and `m` differ `v` is on the same side of `m` as `n`. Only a tie needs
/// the integer itself, and the conversion of `m` to an i128 that goes with it.
fn boundOrder(v: Value, n: f64, m: f64) ?std.math.Order {
    if (n < m) return .lt;
    if (n > m) return .gt;
    if (std.math.isNan(n) or std.math.isNan(m)) return null;
    return if (exactInt(v)) |a| intFloatOrder(a, m) else .eq;
}

/// `boundOrder` against an integer bound: exact for an integer of any size
/// and for a float. Null for NaN, which the caller must count as outside.
fn intBoundOrder(v: Value, n: f64, m: i128) ?std.math.Order {
    if (exactInt(v)) |a| return std.math.order(a, m);
    if (bigIntNegative(v)) |neg| return if (neg) .lt else .gt; // past i128, so past `m`
    return if (intFloatOrder(m, n)) |o| o.invert() else null;
}

/// An inclusive bound as the rule states it.
const NumBound = union(enum) { int: i128, float: f64 };

/// The tighter of `min_int` and `min`, the integer when they are equal. A NaN
/// bound refuses everything, so it is the tighter one.
fn lowerBound(rule: *const Rule) ?NumBound {
    const i = rule.min_int orelse return if (rule.min) |f| .{ .float = f } else null;
    const f = rule.min orelse return .{ .int = i };
    return if ((intFloatOrder(i, f) orelse .lt) == .lt) .{ .float = f } else .{ .int = i };
}

/// `lowerBound` for `max_int` and `max`.
fn upperBound(rule: *const Rule) ?NumBound {
    const i = rule.max_int orelse return if (rule.max) |f| .{ .float = f } else null;
    const f = rule.max orelse return .{ .int = i };
    return if ((intFloatOrder(i, f) orelse .gt) == .gt) .{ .float = f } else .{ .int = i };
}

/// Numeric value for bounds checks. Returns `null` when the value has no
/// parseable numeric meaning — an unparseable `.number_string` — so the caller
/// can fail closed instead of silently substituting 0. Well-formed but
/// out-of-range number strings still saturate to ±inf, which orders correctly
/// against finite bounds.
fn numValue(v: Value) ?f64 {
    return switch (v) {
        .integer => |i| @floatFromInt(i),
        .float => |f| f,
        .number_string => |s| std.fmt.parseFloat(f64, s) catch null,
        else => null,
    };
}

/// True when `rule` holds a value that is not a string to anything: `one_of`
/// and a `literal` pattern name the only values allowed, and no number,
/// boolean, null, array or object is one of them. Every other string
/// constraint is about a string's text and has nothing to say to another type.
fn constrainsNonStrings(rule: *const Rule) bool {
    if (rule.one_of != null) return true;
    for (rule.patterns) |p| if (p == .literal) return true;
    const p = rule.pattern orelse return false;
    return p == .literal;
}

/// The rule needs a container whole, so the streaming paths materialize it.
fn needsWholeContainer(rule: *const Rule) bool {
    return rule.custom != null or rule.unique or rule.any_of.len != 0 or rule.omit_zero;
}

/// `.any` met a value that is not a string: `one_of` and a `literal` pattern
/// refuse it, as the exported `enum`/`const` does for every JSON type.
///
/// ⛔ They used to be checked on strings only, so `.{ .kind = .any, .one_of
/// = &.{"red", "green"} }` accepted `5`, `true`, `null`, `[]` and `{}` --
/// the `.any` fail-open of the audit, left on two constraints --
/// while the schema the module exports for the same rule refused them all
/// (python-jsonschema and ajv, `schema_oracle_test.zig`).
fn checkNotAString(b: *Builder, path: []const u8, rule: *const Rule) Allocator.Error!void {
    if (rule.one_of) |allowed| try b.appendEnumError(path, allowed);
    if (rule.pattern) |p| if (p == .literal)
        try b.appendfParam(path, "string_pattern_mismatch", p.literal, "String should be \"{s}\"", .{p.literal});
    for (rule.patterns) |p| if (p == .literal)
        try b.appendfParam(path, "string_pattern_mismatch", p.literal, "String should be \"{s}\"", .{p.literal});
}

/// The first pair of equal items `{i, j}` (i < j, the smallest such j), in
/// O(n log n): items are sorted by a structural hash and only neighbours
/// with equal hashes are compared. A quadratic scan would be a DoS lever: an
/// array may hold `max_array_elements` (10,000) items. The hash is 128-bit
/// SipHash, so a run of colliding but unequal items (which the inner loop
/// would compare pairwise) costs a crafter ~2^64 work even with the key public.
fn firstDuplicate(a: Allocator, items: []const Value) Allocator.Error!?[2]usize {
    if (items.len < 2) return null;
    const Entry = struct { h: u128, i: usize };
    const es = try a.alloc(Entry, items.len);
    for (items, es, 0..) |v, *e, i| e.* = .{ .h = try jsonHash(a, v), .i = i };
    std.mem.sort(Entry, es, {}, struct {
        fn lt(_: void, x: Entry, y: Entry) bool {
            return x.h < y.h or (x.h == y.h and x.i < y.i);
        }
    }.lt);
    var best: ?[2]usize = null;
    var run: usize = 0;
    while (run < es.len) {
        var end = run + 1;
        while (end < es.len and es[end].h == es[run].h) end += 1;
        // Within one hash run, pair each item with the earliest equal one.
        for (es[run..end], run..) |y, k| {
            for (es[run..k]) |x| if (countComparison() and jsonEqual(items[x.i], items[y.i])) {
                if (best == null or y.i < best.?[1]) best = .{ x.i, y.i };
                break;
            };
        }
        run = end;
    }
    return best;
}

/// Test-only count of the `jsonEqual` calls `firstDuplicate` makes, so a test
/// can pin that the hash keeps the cost n log n (a constant or weakened hash
/// still answers right, only quadratically).
var duplicate_comparisons: usize = 0;

fn countComparison() bool {
    if (@import("builtin").is_test) duplicate_comparisons += 1;
    return true;
}

/// Hash consistent with `jsonEqual`: equal values hash alike. A number in
/// the i128 domain that is integral hashes as that integer whatever its
/// spelling; any other number as its f64 (`numberOrder` compares those as
/// f64 too). Object members are hashed in the order of their own hashes, so
/// member order does not matter -- sorted, not summed: a sum of hashes under
/// a public key falls to a generalized-birthday attack,
/// which would put crafted objects in one run of `firstDuplicate`.
fn jsonHash(a: Allocator, v: Value) Allocator.Error!u128 {
    var h = JsonHasher.init(&json_hash_key);
    switch (v) {
        .null => h.update("n"),
        .bool => |p| h.update(if (p) "t" else "f"),
        .string => |s| {
            h.update("s");
            h.update(s);
        },
        .integer, .float, .number_string => {
            h.update("#");
            if (exactInt(v)) |i| {
                h.update(std.mem.asBytes(&i));
            } else if (numValue(v)) |f| {
                if (inI128Domain(v) and @floor(f) == f) {
                    const i: i128 = @intFromFloat(f);
                    h.update(std.mem.asBytes(&i));
                } else h.update(std.mem.asBytes(&f)); // never a zero: ±0 is in the i128 domain
            }
        },
        .array => |arr| {
            h.update("[");
            for (arr.items) |item| {
                const x = try jsonHash(a, item);
                h.update(std.mem.asBytes(&x));
            }
        },
        .object => |obj| {
            h.update("{");
            const members = try a.alloc(u128, obj.count());
            var it = obj.iterator();
            var i: usize = 0;
            while (it.next()) |e| : (i += 1) {
                var m = JsonHasher.init(&json_member_key);
                m.update(e.key_ptr.*);
                const x = try jsonHash(a, e.value_ptr.*);
                m.update(std.mem.asBytes(&x));
                members[i] = m.finalInt();
            }
            std.mem.sort(u128, members, {}, std.sort.asc(u128));
            const count: u64 = members.len;
            h.update(std.mem.asBytes(&count));
            h.update(std.mem.sliceAsBytes(members));
        },
    }
    return h.finalInt();
}

const JsonHasher = std.crypto.auth.siphash.SipHash128(1, 3);
const json_hash_key: [16]u8 = "validate.unique0".*;
const json_member_key: [16]u8 = "validate.member0".*;

/// JSON equality (JSON Schema `uniqueItems`): numbers by value, integers
/// exactly; objects by members whatever their order; arrays item by item.
fn jsonEqual(x: Value, y: Value) bool {
    switch (x) {
        .integer, .float, .number_string => return if (numberOrder(x, y)) |o| o == .eq else false,
        .null => return y == .null,
        .bool => |p| return y == .bool and y.bool == p,
        .string => |s| return y == .string and std.mem.eql(u8, s, y.string),
        .array => |xa| {
            if (y != .array or y.array.items.len != xa.items.len) return false;
            for (xa.items, y.array.items) |p, q| if (!jsonEqual(p, q)) return false;
            return true;
        },
        .object => |xo| {
            if (y != .object or y.object.count() != xo.count()) return false;
            var it = xo.iterator();
            while (it.next()) |e| {
                const other = y.object.get(e.key_ptr.*) orelse return false;
                if (!jsonEqual(e.value_ptr.*, other)) return false;
            }
            return true;
        },
    }
}

/// Is the number `v` one of `allowed` (JSON number texts; an entry that is
/// not one matches nothing)?
fn oneOfNumber(allowed: []const []const u8, v: Value) bool {
    for (allowed) |a| {
        if (!isJsonNumberText(a)) continue;
        if (numberOrder(v, .{ .number_string = a })) |o| if (o == .eq) return true;
    }
    return false;
}

/// RFC 8259 `number`: `-? (0 | [1-9][0-9]*) (. [0-9]+)? ([eE] [+-]? [0-9]+)?`.
fn isJsonNumberText(s: []const u8) bool {
    var i: usize = 0;
    if (i < s.len and s[i] == '-') i += 1;
    if (i == s.len) return false;
    if (s[i] == '0') {
        i += 1;
    } else if (s[i] >= '1' and s[i] <= '9') {
        while (i < s.len and std.ascii.isDigit(s[i])) i += 1;
    } else return false;
    if (i < s.len and s[i] == '.') {
        i += 1;
        const start = i;
        while (i < s.len and std.ascii.isDigit(s[i])) i += 1;
        if (i == start) return false;
    }
    if (i < s.len and (s[i] == 'e' or s[i] == 'E')) {
        i += 1;
        if (i < s.len and (s[i] == '+' or s[i] == '-')) i += 1;
        const start = i;
        while (i < s.len and std.ascii.isDigit(s[i])) i += 1;
        if (i == start) return false;
    }
    return i == s.len;
}

fn containsString(list: []const []const u8, s: []const u8, ignore_case: bool) bool {
    for (list) |candidate| {
        if (if (ignore_case) equalFold(candidate, s) else std.mem.eql(u8, candidate, s)) return true;
    }
    return false;
}

/// The smallest code point of `cp`'s simple case-folding orbit, so two code
/// points fold alike exactly when Go's `unicode.SimpleFold` connects them
/// (`K`, `k` and U+212A KELVIN SIGN). Table generated from Go's own.
fn foldCanonical(cp: u21) u21 {
    if (cp < 0x80) return if (cp >= 'a' and cp <= 'z') cp - 32 else cp;
    const table = &case_tables.fold_to_canonical;
    var lo: usize = 0;
    var hi: usize = table.len;
    while (lo < hi) {
        const mid = lo + (hi - lo) / 2;
        const f = table[mid];
        if (cp < f.lo) {
            hi = mid;
        } else if (cp > f.hi) {
            lo = mid + 1;
        } else {
            if ((cp - f.lo) % f.stride != 0) return cp;
            return @intCast(@as(i32, cp) + f.delta);
        }
    }
    return cp;
}

/// Go's `strings.EqualFold` for UTF-8 text. Text that is not UTF-8 is equal
/// only byte for byte (Go reads every bad byte as U+FFFD, so `\xff` equals
/// `\xfe` there); std.json and the query path refuse it before here. Decoded as
/// it goes: a long value against a list stops at its first differing character.
fn equalFold(a: []const u8, b: []const u8) bool {
    if (std.mem.eql(u8, a, b)) return true;
    var i: usize = 0;
    var j: usize = 0;
    while (i != a.len and j != b.len) {
        const x = decodeAt(a, &i) orelse return false;
        const y = decodeAt(b, &j) orelse return false;
        if (x != y and foldCanonical(x) != foldCanonical(y)) return false;
    }
    return i == a.len and j == b.len;
}

fn decodeAt(s: []const u8, i: *usize) ?u21 {
    const n = std.unicode.utf8ByteSequenceLength(s[i.*]) catch return null;
    if (n > s.len - i.*) return null;
    const cp = std.unicode.utf8Decode(s[i.*..][0..n]) catch return null;
    i.* += n;
    return cp;
}

/// Every code point of `s` occurs in `set`. A whole UTF-8 sequence found in a
/// UTF-8 `set` is found at a code point boundary (no sequence starts inside
/// another), so a substring search per code point is the membership test.
///
/// ⛔ It used to test BYTES: with the set `¢ü` (C2 A2 C3 BC) the string `â`
/// (C3 A2) passed, every byte being in the set, while the exported
/// `^[¢ü]*$` refuses it (python-jsonschema and ajv, schema_oracle_test.zig). ASCII sets answer as before.
fn inCharset(s: []const u8, set: []const u8) bool {
    const view = std.unicode.Utf8View.init(s) catch return false;
    var it = view.iterator();
    while (it.nextCodepointSlice()) |cp| {
        if (std.mem.find(u8, set, cp) == null) return false;
    }
    return true;
}

/// Does some code point of `s` occur in `set`? Null when `s` is not UTF-8.
fn hasCharOf(s: []const u8, set: []const u8) ?bool {
    const view = std.unicode.Utf8View.init(s) catch return null;
    var it = view.iterator();
    while (it.nextCodepointSlice()) |cp| {
        if (std.mem.find(u8, set, cp) != null) return true;
    }
    return false;
}

fn checkPattern(b: *Builder, path: []const u8, s: []const u8, p: Pattern) Allocator.Error!void {
    const code = "string_pattern_mismatch";
    switch (p) {
        .literal => |lit| if (!std.mem.eql(u8, s, lit))
            try b.appendfParam(path, code, lit, "String should be \"{s}\"", .{lit}),
        .prefix => |pre| if (!std.mem.startsWith(u8, s, pre))
            try b.appendfParam(path, code, pre, "String should start with \"{s}\"", .{pre}),
        .suffix => |suf| if (!std.mem.endsWith(u8, s, suf))
            try b.appendfParam(path, code, suf, "String should end with \"{s}\"", .{suf}),
        .charset => |set| if (!inCharset(s, set))
            try b.appendParam(path, code, set, "String contains characters outside the allowed set"),
        .contains => |t| if (std.mem.find(u8, s, t) == null)
            try b.appendfParam(path, code, t, "String should contain \"{s}\"", .{t}),
        .contains_any => |set| if (hasCharOf(s, set) != true)
            try b.appendfParam(path, code, set, "String should contain one of the characters \"{s}\"", .{set}),
        .excludes => |t| if (std.mem.find(u8, s, t) != null)
            try b.appendfParam(path, code, t, "String should not contain \"{s}\"", .{t}),
        .excludes_any => |set| if (hasCharOf(s, set) != false)
            try b.appendfParam(path, code, set, "String should not contain any of the characters \"{s}\"", .{set}),
        .not_prefix => |pre| if (std.mem.startsWith(u8, s, pre))
            try b.appendfParam(path, code, pre, "String should not start with \"{s}\"", .{pre}),
        .not_suffix => |suf| if (std.mem.endsWith(u8, s, suf))
            try b.appendfParam(path, code, suf, "String should not end with \"{s}\"", .{suf}),
        // pydantic's wording for its own regex `pattern`.
        .matcher => |m| if (!m.matchFn(m.ctx, s))
            try b.appendfParam(path, code, m.source, "String should match pattern '{s}'", .{m.source}),
    }
}

// ── string format validators (JSON Schema 2020-12 `format`) ─────────────────
//
// Clean-room from the JSON Schema 2020-12 format-annotation vocabulary and
// the underlying RFCs (5321, 3986, 4122, 1123, 3339, 6901). Pure functions:
// no allocation, never panic — any byte sequence (empty, huge, non-UTF-8)
// is simply valid or not.

/// True when `s` conforms to `format` (see `Format` for each profile).
/// Standalone entry point; the schema path uses it via `Rule.format`.
pub fn validateFormat(format: Format, s: []const u8) bool {
    return switch (format) {
        .email => isEmail(s),
        .uri => isUri(s, true),
        .uri_reference => isUri(s, false),
        .uuid => isUuid(s),
        .ipv4 => if (netaddr.parseIp(s)) |ip| ip == .v4 else false,
        .ipv6 => if (netaddr.parseIp(s)) |ip| ip == .v6 else false,
        .hostname => isHostname(s),
        .date => isDate(s),
        .time => isTime(s, true),
        .date_time => isDateTime(s, true),
        .local_time => isTime(s, false),
        .local_date_time => isDateTime(s, false),
        .iso3166_2 => fmtx.isIso(s, .subdivision),
        .duration => isDuration(s),
        .json_pointer => isJsonPointer(s),
        .uuid3 => isUuidVersion(s, '3', false, true),
        .uuid4 => isUuidVersion(s, '4', true, true),
        .uuid5 => isUuidVersion(s, '5', true, true),
        .uuid7 => isUuidVersion(s, '7', true, false),
        .uuid_rfc4122 => isUuidRfc4122(s),
        .http_url => isHttpUrl(s, false),
        .https_url => isHttpUrl(s, true),
        .base64 => isBase64(s, "+/", true),
        .base64_url => isBase64(s, "-_", true),
        .base64_raw_url => isBase64(s, "-_", false),
        .hex => isHex(s),
        .e164 => isE164(s),
        .alpha => allOfClass(s, .alpha),
        .alphanumeric => allOfClass(s, .alnum),
        .numeric => isNumeric(s),
        .ascii => isAscii(s),
        .lowercase => isCased(s, false),
        .uppercase => isCased(s, true),
        .jwt => isJwt(s),
        .semver => isSemver(s),
        .cidr => netaddr.parsePrefix(s) != null,
        .mac => isMac(s),
        .hexcolor => fmtx.isHexColor(s),
        .rgb => fmtx.isRgb(s, false),
        .rgba => fmtx.isRgb(s, true),
        .hsl => fmtx.isHsl(s, false),
        .hsla => fmtx.isHsl(s, true),
        .cmyk => fmtx.isCmyk(s),
        .isbn => fmtx.isIsbn10(s) or fmtx.isIsbn13(s),
        .isbn10 => fmtx.isIsbn10(s),
        .isbn13 => fmtx.isIsbn13(s),
        .issn => fmtx.isIssn(s),
        .eth_addr => fmtx.isEthAddr(s),
        .eth_addr_checksum => fmtx.isEthAddrChecksum(s),
        .btc_addr => fmtx.isBtcAddr(s),
        .btc_addr_bech32 => fmtx.isBtcBech32(s),
        .uuid3_rfc4122 => isUuidVersion(s, '3', false, false),
        .uuid4_rfc4122 => isUuidVersion(s, '4', true, false),
        .uuid5_rfc4122 => isUuidVersion(s, '5', true, false),
        .ulid => fmtx.isUlid(s),
        .base32 => fmtx.isBase32(s),
        .multibyte => fmtx.isMultibyte(s),
        .datauri => fmtx.isDataUri(s),
        .alphaunicode => fmtx.isUnicodeAlpha(s, false),
        .alphanumunicode => fmtx.isUnicodeAlpha(s, true),
        .non_control_character => fmtx.isNonControl(s),
        .cidrv4 => fmtx.isCidr(s, false),
        .cidrv6 => fmtx.isCidr(s, true),
        .fqdn => fmtx.isFqdn(s),
        .dns_rfc1035_label => fmtx.isDnsLabel(s),
        .hostname_rfc952 => fmtx.isHostnameRfc952(s),
        .hostname_port => fmtx.isHostnamePort(s),
        .origin => fmtx.isOrigin(s),
        .urn_rfc2141 => fmtx.isUrn2141(s),
        .urn_rfc8141 => fmtx.isUrn8141(s),
        .html_encoded => fmtx.isHtmlEncoded(s),
        .url_encoded => fmtx.isUrlEncoded(s),
        .tcp4_addr => fmtx.isSockAddr(s, 4),
        .tcp6_addr => fmtx.isSockAddr(s, 6),
        .tcp_addr => fmtx.isSockAddr(s, 0),
        .udp4_addr => fmtx.isSockAddr(s, 4),
        .udp6_addr => fmtx.isSockAddr(s, 6),
        .udp_addr => fmtx.isSockAddr(s, 0),
        .ip4_addr => fmtx.isIpAddr(s, 4),
        .ip6_addr => fmtx.isIpAddr(s, 6),
        .ip_addr => fmtx.isIpAddr(s, 0),
        .iso3166_1_alpha2 => fmtx.isIso(s, .alpha2),
        .iso3166_1_alpha2_eu => fmtx.isIso(s, .alpha2_eu),
        .iso3166_1_alpha3 => fmtx.isIso(s, .alpha3),
        .iso3166_1_alpha3_eu => fmtx.isIso(s, .alpha3_eu),
        .iso3166_1_alpha_numeric => fmtx.isIso(s, .numeric),
        .iso3166_1_alpha_numeric_eu => fmtx.isIso(s, .numeric_eu),
        .iso4217 => fmtx.isIso(s, .currency),
        .iso4217_numeric => fmtx.isIso(s, .currency_numeric),
        .bcp47_language_tag => fmtx.isLanguageTag(s, false),
        .bcp47_strict_language_tag => fmtx.isLanguageTag(s, true),
        .bic_iso_9362_2014 => fmtx.isBic(s, false),
        .bic => fmtx.isBic(s, true),
        .credit_card => fmtx.isCreditCard(s),
        .luhn_checksum => fmtx.isLuhn(s),
        .cve => fmtx.isCve(s),
        .ssn => fmtx.isSsn(s),
        .ein => fmtx.isEin(s),
        .cron => fmtx.isCron(s),
        .hostname_label => fmtx.isHostnameLabel(s),
        .html => fmtx.isHtml(s),
    };
}

/// Static (arena-free) message for the `format` error code.
fn formatMessage(format: Format) []const u8 {
    return switch (format) {
        .email => "Input should be a valid email address",
        .uri => "Input should be a valid URI",
        .uri_reference => "Input should be a valid URI reference",
        .uuid => "Input should be a valid UUID",
        .ipv4 => "Input should be a valid IPv4 address",
        .ipv6 => "Input should be a valid IPv6 address",
        .hostname => "Input should be a valid hostname",
        .date => "Input should be a valid date",
        .time => "Input should be a valid time",
        .date_time => "Input should be a valid date-time",
        .local_time => "Input should be a valid local time",
        .local_date_time => "Input should be a valid local date-time",
        .iso3166_2 => "Input should be a valid ISO 3166-2 subdivision code",
        .duration => "Input should be a valid duration",
        .json_pointer => "Input should be a valid JSON Pointer",
        .uuid3 => "Input should be a valid version 3 UUID",
        .uuid4 => "Input should be a valid version 4 UUID",
        .uuid5 => "Input should be a valid version 5 UUID",
        .uuid7 => "Input should be a valid version 7 UUID",
        .uuid_rfc4122 => "Input should be a valid RFC 4122 UUID",
        .http_url => "Input should be a valid HTTP or HTTPS URL",
        .https_url => "Input should be a valid HTTPS URL",
        .base64 => "Input should be valid base64",
        .base64_url => "Input should be valid URL-safe base64",
        .base64_raw_url => "Input should be valid unpadded URL-safe base64",
        .hex => "Input should be a hexadecimal string",
        .e164 => "Input should be a valid E.164 phone number",
        .alpha => "Input should contain only ASCII letters",
        .alphanumeric => "Input should contain only ASCII letters and digits",
        .numeric => "Input should be a valid numeric string",
        .ascii => "Input should contain only ASCII characters",
        .lowercase => "Input should be a non-empty lowercase string",
        .uppercase => "Input should be a non-empty uppercase string",
        .jwt => "Input should be a valid JWT",
        .semver => "Input should be a valid semantic version",
        .cidr => "Input should be a valid CIDR network",
        .mac => "Input should be a valid MAC address",
        .hexcolor => "Input should be a valid hexadecimal color",
        .rgb => "Input should be a valid RGB color",
        .rgba => "Input should be a valid RGBA color",
        .hsl => "Input should be a valid HSL color",
        .hsla => "Input should be a valid HSLA color",
        .cmyk => "Input should be a valid CMYK color",
        .isbn => "Input should be a valid ISBN",
        .isbn10 => "Input should be a valid ISBN-10",
        .isbn13 => "Input should be a valid ISBN-13",
        .issn => "Input should be a valid ISSN",
        .eth_addr => "Input should be a valid Ethereum address",
        .eth_addr_checksum => "Input should be a valid checksummed Ethereum address",
        .btc_addr => "Input should be a valid Bitcoin address",
        .btc_addr_bech32 => "Input should be a valid Bitcoin bech32 address",
        .uuid3_rfc4122 => "Input should be a valid version 3 RFC 4122 UUID",
        .uuid4_rfc4122 => "Input should be a valid version 4 RFC 4122 UUID",
        .uuid5_rfc4122 => "Input should be a valid version 5 RFC 4122 UUID",
        .ulid => "Input should be a valid ULID",
        .base32 => "Input should be valid base32",
        .multibyte => "Input should contain a multi-byte character",
        .datauri => "Input should be a valid data URI",
        .alphaunicode => "Input should contain only Unicode letters",
        .alphanumunicode => "Input should contain only Unicode letters and numbers",
        .non_control_character => "Input should contain no control characters",
        .cidrv4 => "Input should be a valid IPv4 CIDR network",
        .cidrv6 => "Input should be a valid IPv6 CIDR network",
        .fqdn => "Input should be a valid fully qualified domain name",
        .dns_rfc1035_label => "Input should be a valid RFC 1035 DNS label",
        .hostname_rfc952 => "Input should be a valid RFC 952 hostname",
        .hostname_port => "Input should be a valid host name and port",
        .origin => "Input should be a valid web origin",
        .urn_rfc2141 => "Input should be a valid RFC 2141 URN",
        .urn_rfc8141 => "Input should be a valid RFC 8141 URN",
        .html_encoded => "Input should contain an HTML entity",
        .url_encoded => "Input should be URL-encoded",
        .tcp4_addr => "Input should be a valid TCP IPv4 address and port",
        .tcp6_addr => "Input should be a valid TCP IPv6 address and port",
        .tcp_addr => "Input should be a valid TCP address and port",
        .udp4_addr => "Input should be a valid UDP IPv4 address and port",
        .udp6_addr => "Input should be a valid UDP IPv6 address and port",
        .udp_addr => "Input should be a valid UDP address and port",
        .ip4_addr => "Input should be a valid IPv4 address",
        .ip6_addr => "Input should be a valid IPv6 address",
        .ip_addr => "Input should be a valid IP address",
        .iso3166_1_alpha2 => "Input should be an ISO 3166-1 alpha-2 country code",
        .iso3166_1_alpha2_eu => "Input should be an EU ISO 3166-1 alpha-2 country code",
        .iso3166_1_alpha3 => "Input should be an ISO 3166-1 alpha-3 country code",
        .iso3166_1_alpha3_eu => "Input should be an EU ISO 3166-1 alpha-3 country code",
        .iso3166_1_alpha_numeric => "Input should be an ISO 3166-1 numeric country code",
        .iso3166_1_alpha_numeric_eu => "Input should be an EU ISO 3166-1 numeric country code",
        .iso4217 => "Input should be an ISO 4217 currency code",
        .iso4217_numeric => "Input should be an ISO 4217 numeric currency code",
        .bcp47_language_tag => "Input should be a valid BCP 47 language tag",
        .bcp47_strict_language_tag => "Input should be a valid strict BCP 47 language tag",
        .bic_iso_9362_2014 => "Input should be a valid BIC (ISO 9362:2014)",
        .bic => "Input should be a valid BIC",
        .credit_card => "Input should be a valid credit card number",
        .luhn_checksum => "Input should have a valid Luhn checksum",
        .cve => "Input should be a valid CVE identifier",
        .ssn => "Input should be a valid US social security number",
        .ein => "Input should be a valid US employer identification number",
        .cron => "Input should be a valid cron expression",
        .hostname_label => "Input should be a valid host name label",
        .html => "Input should contain an HTML tag",
    };
}

/// Practical RFC 5321 subset: dot-atom local part `@` dotted hostname.
/// No quoted-string locals, no address literals, no full RFC 5322.
fn isEmail(s: []const u8) bool {
    if (s.len < 3 or s.len > 254) return false;
    const at = std.mem.findScalar(u8, s, '@') orelse return false;
    if (std.mem.findScalarPos(u8, s, at + 1, '@') != null) return false;
    const local = s[0..at];
    const domain = s[at + 1 ..];
    if (local.len == 0 or local.len > 64) return false;
    if (local[0] == '.' or local[local.len - 1] == '.') return false;
    var prev_dot = false;
    for (local) |c| {
        if (c == '.') {
            if (prev_dot) return false; // no ".." (dot-atom)
            prev_dot = true;
        } else {
            prev_dot = false;
            if (!isAtext(c)) return false;
        }
    }
    // Deliverable addresses need a dotted FQDN, not a bare label.
    return isHostname(domain) and std.mem.findScalar(u8, domain, '.') != null;
}

/// RFC 5321 atext: the characters allowed in an unquoted local-part atom.
fn isAtext(c: u8) bool {
    return std.ascii.isAlphanumeric(c) or
        std.mem.findScalar(u8, "!#$%&'*+-/=?^_`{|}~", c) != null;
}

/// RFC 3986 structural check: every byte a valid URI character, `%XX`
/// escapes well-formed, at most one `#`. With `require_scheme` the string
/// must additionally start `scheme:` (ALPHA *(ALPHA/DIGIT/"+"/"-"/".")) —
/// that is `uri`; without, any (even empty) relative reference passes —
/// that is `uri_reference`. Not a full parser: component splitting and
/// authority shape are out of scope.
fn isUri(s: []const u8, require_scheme: bool) bool {
    var fragments: usize = 0;
    var i: usize = 0;
    while (i < s.len) : (i += 1) {
        const c = s[i];
        if (c == '%') {
            if (i + 2 >= s.len) return false;
            if (!std.ascii.isHex(s[i + 1]) or !std.ascii.isHex(s[i + 2])) return false;
            i += 2;
        } else if (c == '#') {
            fragments += 1;
            if (fragments > 1) return false;
        } else if (!isUriChar(c)) {
            return false;
        }
    }
    const scheme_len = uriSchemeLen(s);
    if (require_scheme and scheme_len == null) return false;
    const rest = if (scheme_len) |n| s[n + 1 ..] else s;
    return uriBracketsOk(rest) and uriPortOk(rest);
}

/// RFC 3986 §3.2.2/§3.2.3: a `reg-name` holds no ':' and `port = *DIGIT`, so
/// the host of an authority that is not an IP-literal ends in at most one
/// `:` followed by digits (`http://host:abc/` is no URI; Go's `net/url`, the
/// reference's parser, refuses it as an invalid port). `rest` is what follows
/// the scheme; an IP-literal host is `uriBracketsOk`'s.
fn uriPortOk(rest: []const u8) bool {
    if (!std.mem.startsWith(u8, rest, "//")) return true;
    const after = rest[2..];
    const auth = after[0 .. std.mem.findAny(u8, after, "/?#") orelse after.len];
    const host = auth[if (std.mem.findScalarLast(u8, auth, '@')) |at| at + 1 else 0..];
    if (host.len != 0 and host[0] == '[') return true;
    const colon = std.mem.findScalar(u8, host, ':') orelse return true;
    for (host[colon + 1 ..]) |c| if (!std.ascii.isDigit(c)) return false;
    return true;
}

/// Length of `s`'s scheme when it starts with `scheme ":"`, else null. The
/// first ':' must be the scheme separator, not part of a path/query/fragment.
fn uriSchemeLen(s: []const u8) ?usize {
    const colon = std.mem.findScalar(u8, s, ':') orelse return null;
    if (colon == 0 or !std.ascii.isAlphabetic(s[0])) return null;
    for (s[1..colon]) |c| {
        if (!std.ascii.isAlphanumeric(c) and c != '+' and c != '-' and c != '.') return null;
    }
    return colon;
}

/// `[` and `]` are gen-delims RFC 3986 admits in one place only: around the
/// IP-literal host of an authority (§3.2.2), `[` IPv6address `]` or
/// `[v` HEXDIG+ `.` … `]`. Anywhere else (`https://examp[e.com`, `[::1]]`)
/// the reference is not a URI; go-playground's `uri` refuses both (go format
/// oracle) and so does this. `rest` is what follows the scheme.
fn uriBracketsOk(rest: []const u8) bool {
    if (std.mem.findAny(u8, rest, "[]") == null) return true;
    if (!std.mem.startsWith(u8, rest, "//")) return false;
    const after = rest[2..];
    const auth = after[0 .. std.mem.findAny(u8, after, "/?#") orelse after.len];
    // Exactly one bracket pair, both inside the authority.
    if (std.mem.count(u8, rest, "[") != 1 or std.mem.count(u8, rest, "]") != 1) return false;
    const host = auth[if (std.mem.findScalarLast(u8, auth, '@')) |at| at + 1 else 0..];
    if (host.len == 0 or host[0] != '[') return false;
    const close = std.mem.findScalar(u8, host, ']') orelse return false;
    const port = host[close + 1 ..];
    if (port.len != 0) {
        if (port[0] != ':') return false;
        for (port[1..]) |c| if (!std.ascii.isDigit(c)) return false;
    }
    const lit = host[1..close];
    if (lit.len > 0 and (lit[0] == 'v' or lit[0] == 'V')) {
        // IPvFuture: "v" 1*HEXDIG "." 1*( unreserved / sub-delims / ":" )
        const dot = std.mem.findScalar(u8, lit, '.') orelse return false;
        if (dot < 2 or dot + 1 == lit.len) return false;
        for (lit[1..dot]) |c| if (!std.ascii.isHex(c)) return false;
        for (lit[dot + 1 ..]) |c| {
            if (!std.ascii.isAlphanumeric(c) and std.mem.findScalar(u8, "-._~!$&'()*+,;=:", c) == null) return false;
        }
        return true;
    }
    // IPv6address; RFC 3986 has no zone identifier (that is RFC 6874's `%25`).
    if (std.mem.findScalar(u8, lit, '%') != null) return false;
    return if (netaddr.parseIp(lit)) |ip| ip == .v6 else false;
}

/// unreserved / gen-delims / sub-delims ('%' and '#' are handled above).
fn isUriChar(c: u8) bool {
    return std.ascii.isAlphanumeric(c) or
        std.mem.findScalar(u8, "-._~:/?[]@!$&'()*+,;=", c) != null;
}

/// The canonical 8-4-4-4-12 hex shape, case-insensitive. Shape only: the
/// RFC 4122 variant/version nibbles are not asserted (documented choice —
/// JSON Schema test-suite behavior, and NIL/max UUIDs stay valid).
fn isUuid(s: []const u8) bool {
    if (s.len != 36) return false;
    for (s, 0..) |c, i| {
        switch (i) {
            8, 13, 18, 23 => if (c != '-') return false,
            else => if (!std.ascii.isHex(c)) return false,
        }
    }
    return true;
}

/// RFC 1123 hostname: dot-separated labels of 1–63 alphanumeric/hyphen
/// characters, hyphen not at label ends, 253 bytes total. No trailing dot
/// (an empty label anywhere is rejected); all-numeric labels are allowed.
fn isHostname(s: []const u8) bool {
    if (s.len == 0 or s.len > 253) return false;
    var it = std.mem.splitScalar(u8, s, '.');
    while (it.next()) |label| {
        if (label.len == 0 or label.len > 63) return false;
        if (label[0] == '-' or label[label.len - 1] == '-') return false;
        for (label) |c| {
            if (!std.ascii.isAlphanumeric(c) and c != '-') return false;
        }
    }
    return true;
}

/// RFC 3339 full-date `YYYY-MM-DD` with real calendar ranges: month 1–12,
/// day 1–{28,29,30,31} per month with Gregorian leap years.
fn isDate(s: []const u8) bool {
    if (s.len != 10 or s[4] != '-' or s[7] != '-') return false;
    const y = parseDigits(s[0..4]) orelse return false;
    const m = parseDigits(s[5..7]) orelse return false;
    const d = parseDigits(s[8..10]) orelse return false;
    if (m < 1 or m > 12) return false;
    return d >= 1 and d <= datefmt.daysInMonth(@intCast(y), m);
}

/// `HH:MM:SS[.frac][Z|±HH:MM]` with ranges: hour ≤ 23, minute ≤ 59,
/// second ≤ 60 (60 = leap second, RFC 3339 5.7: only at 23:59 UTC, which the
/// clock and the offset must give; the calendar day is not checked). The
/// offset is required (RFC 3339 `full-time`; JSON Schema's `time` cites it)
/// unless `require_offset` is false (the `local_*` formats: ISO 8601 local
/// time), and validated strictly when present.
fn isTime(s: []const u8, require_offset: bool) bool {
    if (s.len < 8 or s[2] != ':' or s[5] != ':') return false;
    const h = parseDigits(s[0..2]) orelse return false;
    const m = parseDigits(s[3..5]) orelse return false;
    const sec = parseDigits(s[6..8]) orelse return false;
    if (h > 23 or m > 59 or sec > 60) return false;
    // RFC 3339 5.7: a leap second (`:60`) is the last second of a UTC minute
    // 23:59 — the clock and the offset must say so (JSON-Schema-Test-Suite,
    // ajv, python-jsonschema). The calendar day is not checked (the leap-second
    // table is not ours).
    var leap_ok = sec != 60;
    var i: usize = 8;
    if (i < s.len and s[i] == '.') {
        i += 1;
        const start = i;
        while (i < s.len and std.ascii.isDigit(s[i])) i += 1;
        if (i == start) return false; // '.' needs at least one digit
    }
    if (i == s.len) { // offset-less local time
        if (sec == 60) leap_ok = h == 23 and m == 59;
        return !require_offset and leap_ok;
    }
    if (!isUtcOffset(s[i..])) return false;
    if (sec == 60) {
        var off: i32 = 0; // minutes east of UTC
        const o = s[i..];
        if (o.len == 6) {
            off = @intCast((parseDigits(o[1..3]) orelse 0) * 60 + (parseDigits(o[4..6]) orelse 0));
            if (o[0] == '-') off = -off;
        }
        const utc = @mod(@as(i32, @intCast(h * 60 + m)) - off, 1440);
        leap_ok = utc == 23 * 60 + 59;
    }
    return leap_ok;
}

/// `Z`/`z` or `±HH:MM` (hour ≤ 23, minute ≤ 59).
fn isUtcOffset(s: []const u8) bool {
    if (s.len == 1 and (s[0] == 'Z' or s[0] == 'z')) return true;
    if (s.len != 6 or (s[0] != '+' and s[0] != '-') or s[3] != ':') return false;
    const h = parseDigits(s[1..3]) orelse return false;
    const m = parseDigits(s[4..6]) orelse return false;
    return h <= 23 and m <= 59;
}

/// RFC 3339 date-time: `full-date "T" time` (`T` case-insensitive; a space
/// separator is rejected). Offset requirement as for `isTime`.
fn isDateTime(s: []const u8, require_offset: bool) bool {
    if (s.len < 12) return false;
    if (s[10] != 'T' and s[10] != 't') return false;
    return isDate(s[0..10]) and isTime(s[11..], require_offset);
}

/// ISO 8601 duration per the RFC 3339 appendix-A grammar (what JSON Schema
/// `duration` cites): `P` + date components and/or `T` + time components, or
/// the exclusive week form `P<n>W`. The grammar is not just "increasing
/// order" — each section (`dur-year = N "Y" [dur-month]`, `dur-month = N "M"
/// [dur-day]`; `dur-hour = N "H" [dur-minute]`, `dur-minute = N "M"
/// [dur-second]`) only ever permits the immediately NEXT unit, so a
/// component may START at any position (`Y`, `M`, or `D` alone are each a
/// valid `dur-date`) but once started, subsequent components must be
/// contiguous with no gaps: `P1Y2D` (year + day, no month) and `PT1H2S`
/// (hour + second, no minute) are both invalid, not merely "out of order".
fn isDuration(s: []const u8) bool {
    if (s.len < 3 or s[0] != 'P') return false;
    const body = s[1..];
    if (body[body.len - 1] == 'W') return allDigits(body[0 .. body.len - 1]);
    var i: usize = 0;
    var in_time = false;
    // The unit index the NEXT component must land on, or null if this
    // section (date/time) hasn't seen a component yet (any starting unit is
    // allowed once, per the grammar's YM D / HMS chain each being optional).
    var next: ?usize = null;
    var any = false;
    while (i < body.len) {
        if (!in_time and body[i] == 'T') {
            in_time = true;
            next = null;
            i += 1;
            if (i == body.len) return false; // bare trailing 'T'
            continue;
        }
        const start = i;
        while (i < body.len and std.ascii.isDigit(body[i])) i += 1;
        if (i == start or i == body.len) return false; // need digits + unit
        const units: []const u8 = if (in_time) "HMS" else "YMD";
        const pos = std.mem.findScalar(u8, units, body[i]) orelse return false;
        if (next) |want| {
            if (pos != want) return false; // gap or repeat: not the immediate next unit
        }
        next = pos + 1;
        i += 1;
        any = true;
    }
    return any;
}

/// RFC 6901 JSON Pointer: "" (whole document) or `/`-prefixed tokens where
/// `~` appears only as the escapes `~0` / `~1`.
fn isJsonPointer(s: []const u8) bool {
    if (s.len == 0) return true;
    if (s[0] != '/') return false;
    var i: usize = 0;
    while (i < s.len) : (i += 1) {
        if (s[i] == '~') {
            if (i + 1 >= s.len or (s[i + 1] != '0' and s[i + 1] != '1')) return false;
            i += 1;
        }
    }
    return true;
}

/// Fixed-width all-digit parse (≤ 4 chars at every call site — no overflow).
fn parseDigits(s: []const u8) ?u32 {
    var v: u32 = 0;
    for (s) |c| {
        if (!std.ascii.isDigit(c)) return null;
        v = v * 10 + (c - '0');
    }
    return v;
}

fn allDigits(s: []const u8) bool {
    if (s.len == 0) return false;
    for (s) |c| {
        if (!std.ascii.isDigit(c)) return false;
    }
    return true;
}

// ── go-playground formats ──────────────────────────────────────
//
// Each is a byte-level scan of `s`: no allocation, no recursion, a bounded
// loop over the input, and any byte sequence (empty, huge, not UTF-8) is simply
// valid or not.

/// 8-4-4-4-12 with the version nibble `version` (and, with `variant`, the
/// variant nibble in `8 9 a b`). `lower_only` = go's regex alphabet
/// `[0-9a-f]`; otherwise either case.
fn isUuidVersion(s: []const u8, version: u8, variant: bool, lower_only: bool) bool {
    if (s.len != 36) return false;
    for (s, 0..) |c, i| {
        switch (i) {
            8, 13, 18, 23 => if (c != '-') return false,
            14 => if (c != version) return false,
            19 => {
                if (variant) {
                    const l = std.ascii.toLower(c);
                    if (l != '8' and l != '9' and l != 'a' and l != 'b') return false;
                    if (lower_only and std.ascii.isUpper(c)) return false;
                } else if (!uuidHexDigit(c, lower_only)) return false;
            },
            else => if (!uuidHexDigit(c, lower_only)) return false,
        }
    }
    return true;
}

fn uuidHexDigit(c: u8, lower_only: bool) bool {
    if (lower_only) return (c >= '0' and c <= '9') or (c >= 'a' and c <= 'f');
    return std.ascii.isHex(c);
}

/// RFC 9562: any case, version nibble 1-8, variant `10xx`; the nil and the
/// max UUID are valid too.
fn isUuidRfc4122(s: []const u8) bool {
    if (!isUuid(s)) return false;
    const all_zero = for (s) |c| {
        if (c != '0' and c != '-') break false;
    } else true;
    if (all_zero) return true;
    const all_f = for (s) |c| {
        if (c != 'f' and c != 'F' and c != '-') break false;
    } else true;
    if (all_f) return true;
    const v = s[14];
    if (v < '1' or v > '8') return false;
    const l = std.ascii.toLower(s[19]);
    return l == '8' or l == '9' or l == 'a' or l == 'b';
}

/// `http://` or `https://` (scheme in either case), an authority with a
/// non-empty host, then the rest of an RFC 3986 URI.
fn isHttpUrl(s: []const u8, https_only: bool) bool {
    if (!isUri(s, true)) return false;
    const colon = std.mem.findScalar(u8, s, ':') orelse return false;
    const scheme = s[0..colon];
    const is_https = std.ascii.eqlIgnoreCase(scheme, "https");
    if (!is_https and (https_only or !std.ascii.eqlIgnoreCase(scheme, "http"))) return false;
    const rest = s[colon + 1 ..];
    if (!std.mem.startsWith(u8, rest, "//")) return false;
    const after = rest[2..];
    const end = std.mem.findAny(u8, after, "/?#") orelse after.len;
    var authority = after[0..end];
    if (std.mem.findScalarLast(u8, authority, '@')) |at| authority = authority[at + 1 ..];
    var host = authority;
    if (authority.len != 0 and authority[0] == '[') {
        const close = std.mem.findScalar(u8, authority, ']') orelse return false;
        const ip = netaddr.parseIp(authority[1..close]) orelse return false;
        if (ip != .v6) return false;
        const tail = authority[close + 1 ..];
        if (tail.len != 0 and (tail[0] != ':' or !allDigitsOrEmpty(tail[1..]))) return false;
        return true;
    }
    if (std.mem.findScalarLast(u8, authority, ':')) |c| {
        if (!allDigitsOrEmpty(authority[c + 1 ..])) return false;
        host = authority[0..c];
    }
    if (host.len == 0) return false;
    for (host) |ch| {
        if (ch == '[' or ch == ']' or ch == ':' or ch == '@') return false;
    }
    return true;
}

fn allDigitsOrEmpty(s: []const u8) bool {
    for (s) |c| if (!std.ascii.isDigit(c)) return false;
    return true;
}

/// Groups of four from `alphabet` (+ `A-Za-z0-9`), a final group of two
/// plus `==` or three plus `=` when `padded`; unpadded, a final group of two
/// to four. At least one group, so "" is invalid.
fn isBase64(s: []const u8, comptime extra: []const u8, padded: bool) bool {
    if (s.len == 0) return false;
    var body = s;
    if (padded) {
        if (s.len % 4 != 0) return false;
        var pad: usize = 0;
        while (pad < 2 and body.len > 0 and body[body.len - 1] == '=') : (pad += 1) body = body[0 .. body.len - 1];
    } else if (s.len % 4 == 1) return false;
    for (body) |c| {
        if (!std.ascii.isAlphanumeric(c) and std.mem.findScalar(u8, extra, c) == null) return false;
    }
    return true;
}

fn isHex(s: []const u8) bool {
    var rest = s;
    if (s.len >= 2 and s[0] == '0' and (s[1] == 'x' or s[1] == 'X')) rest = s[2..];
    if (rest.len == 0) return false;
    for (rest) |c| if (!std.ascii.isHex(c)) return false;
    return true;
}

fn isE164(s: []const u8) bool {
    var digits = s;
    if (digits.len != 0 and digits[0] == '+') digits = digits[1..];
    if (digits.len < 8 or digits.len > 15) return false;
    if (digits[0] < '1' or digits[0] > '9') return false;
    for (digits) |c| if (!std.ascii.isDigit(c)) return false;
    return true;
}

const ByteClass = enum { alpha, alnum };

fn allOfClass(s: []const u8, class: ByteClass) bool {
    if (s.len == 0) return false;
    for (s) |c| {
        const ok = switch (class) {
            .alpha => std.ascii.isAlphabetic(c),
            .alnum => std.ascii.isAlphanumeric(c),
        };
        if (!ok) return false;
    }
    return true;
}

/// `[-+]?[0-9]+(\.[0-9]+)?`
fn isNumeric(s: []const u8) bool {
    var rest = s;
    if (rest.len != 0 and (rest[0] == '-' or rest[0] == '+')) rest = rest[1..];
    const dot = std.mem.findScalar(u8, rest, '.');
    const int_part = if (dot) |d| rest[0..d] else rest;
    if (!allDigits(int_part)) return false;
    if (dot) |d| return allDigits(rest[d + 1 ..]);
    return true;
}

fn isAscii(s: []const u8) bool {
    for (s) |c| if (c >= 0x80) return false;
    return true;
}

/// Non-empty and unchanged by `toUpper` (`upper`) or `toLower` (not): a
/// string with a character that has a case mapping to the other case fails.
/// ASCII and Latin-1 carry case here; a string that is not UTF-8 fails.
/// go-playground's `lowercase` is `s == strings.ToLower(s)` (`uppercase`
/// likewise), and Go maps rune by rune with `unicode.ToLower`/`ToUpper`: a
/// string is lowercase when none of its code points is one `ToLower` changes.
/// The sets are Go's own (`case_tables.zig`, generated by tools/go_casetables),
/// so titlecase letters (`ǅ`: neither) and every script Go maps agree with it
/// (the go format oracle caught `ǅ` passing both when only Latin-1 was mapped).
fn isCased(s: []const u8, upper: bool) bool {
    if (s.len == 0) return false;
    const view = std.unicode.Utf8View.init(s) catch return false;
    const table: []const case_tables.Triple = if (upper)
        &case_tables.changes_when_uppered
    else
        &case_tables.changes_when_lowered;
    var it = view.iterator();
    while (it.nextCodepoint()) |cp| {
        if (cp < 0x80) {
            if (if (upper) cp >= 'a' and cp <= 'z' else cp >= 'A' and cp <= 'Z') return false;
        } else if (caseTableHas(table, cp)) return false;
    }
    return true;
}

fn caseTableHas(table: []const case_tables.Triple, cp: u21) bool {
    // Spans are sorted and disjoint (each holds only its own points).
    var lo: usize = 0;
    var hi: usize = table.len;
    while (lo < hi) {
        const mid = lo + (hi - lo) / 2;
        const t = table[mid];
        if (cp < t.lo) {
            hi = mid;
        } else if (cp > t.hi) {
            lo = mid + 1;
        } else return (cp - t.lo) % t.stride == 0;
    }
    return false;
}

fn isBase64UrlRun(s: []const u8, allow_empty: bool) bool {
    if (s.len == 0) return allow_empty;
    for (s) |c| {
        if (!std.ascii.isAlphanumeric(c) and c != '-' and c != '_') return false;
    }
    return true;
}

/// `A.B.C` with A, B non-empty and C possibly empty, all base64url bytes.
fn isJwt(s: []const u8) bool {
    const d1 = std.mem.findScalar(u8, s, '.') orelse return false;
    const d2 = std.mem.findScalarPos(u8, s, d1 + 1, '.') orelse return false;
    return isBase64UrlRun(s[0..d1], false) and isBase64UrlRun(s[d1 + 1 .. d2], false) and
        isBase64UrlRun(s[d2 + 1 ..], true);
}

/// semver.org 2.0.0: `MAJOR.MINOR.PATCH[-pre][+build]`, no leading zeros in
/// the numbers or in numeric pre-release identifiers.
fn isSemver(s: []const u8) bool {
    var rest = s;
    var core_parts: usize = 0;
    while (core_parts < 3) : (core_parts += 1) {
        var n: usize = 0;
        while (n < rest.len and std.ascii.isDigit(rest[n])) n += 1;
        if (n == 0 or (n > 1 and rest[0] == '0')) return false;
        rest = rest[n..];
        if (core_parts < 2) {
            if (rest.len == 0 or rest[0] != '.') return false;
            rest = rest[1..];
        }
    }
    var build: ?[]const u8 = null;
    if (std.mem.findScalar(u8, rest, '+')) |plus| {
        build = rest[plus + 1 ..];
        rest = rest[0..plus];
    }
    if (rest.len != 0) {
        if (rest[0] != '-') return false;
        var ids = std.mem.splitScalar(u8, rest[1..], '.');
        while (ids.next()) |id| {
            if (id.len == 0) return false;
            var numeric = true;
            for (id) |c| {
                if (!std.ascii.isAlphanumeric(c) and c != '-') return false;
                if (!std.ascii.isDigit(c)) numeric = false;
            }
            if (numeric and id.len > 1 and id[0] == '0') return false;
        }
    }
    if (build) |bd| {
        var ids = std.mem.splitScalar(u8, bd, '.');
        while (ids.next()) |id| {
            if (id.len == 0) return false;
            for (id) |c| if (!std.ascii.isAlphanumeric(c) and c != '-') return false;
        }
    }
    return true;
}

/// Go's `xtoi2`: two hex digits, and when more follows, `sep` right after.
fn macOctet(s: []const u8, sep: u8) bool {
    if (s.len < 2) return false;
    if (s.len > 2 and s[2] != sep) return false;
    return std.ascii.isHex(s[0]) and std.ascii.isHex(s[1]);
}

/// Go's `net.ParseMAC` (`mac.go`): 6, 8 or 20 octets, as `xx:xx:...`,
/// `xx-xx-...`, `xxxx.xxxx....` or `xxxxxxxxxxxx` (no separator).
fn isMac(s: []const u8) bool {
    if (s.len < 12) return false;
    if (s[2] == ':' or s[2] == '-') {
        if ((s.len + 1) % 3 != 0) return false;
        const n = (s.len + 1) / 3;
        if (n != 6 and n != 8 and n != 20) return false;
        var x: usize = 0;
        var i: usize = 0;
        while (i < n) : (i += 1) {
            if (!macOctet(s[x..], s[2])) return false;
            x += 3;
        }
        return true;
    }
    if (s[4] == '.') {
        if ((s.len + 1) % 5 != 0) return false;
        const n = 2 * (s.len + 1) / 5;
        if (n != 6 and n != 8 and n != 20) return false;
        var x: usize = 0;
        var i: usize = 0;
        while (i < n) : (i += 2) {
            if (!macOctet(s[x .. x + 2], 0)) return false;
            if (!macOctet(s[x + 2 ..], s[4])) return false;
            x += 5;
        }
        return true;
    }
    if (s.len % 2 != 0) return false;
    const n = s.len / 2;
    if (n != 6 and n != 8 and n != 20) return false;
    var x: usize = 0;
    var i: usize = 0;
    while (i < n) : (i += 1) {
        if (!macOctet(s[x .. x + 2], 0)) return false;
        x += 2;
    }
    return true;
}

// ── query + path params (strings → coerce + check) ──────────────────────────

/// Validate an `http.Server.Request.query` string ("a=1&b=x", no leading '?')
/// against a rule set. Names and values are percent-decoded ('+' = space,
/// invalid escapes pass through literally); for duplicate keys the first
/// occurrence wins (Go net/url semantics). Values are coerced per the rule's
/// kind — unparseable coercions yield `int_parsing`/`float_parsing`/
/// `bool_parsing` (pydantic codes); `.array`/`.object` kinds are not
/// representable in a query string and always fail their type gate.
pub fn validateQuery(gpa: Allocator, query: []const u8, schema: []const Rule) Allocator.Error!Report {
    var b = Builder.init(gpa);
    errdefer b.abort();
    const slots = try crossSlotsFor(&b, schema, QuerySource{ .query = query, .a = b.a() });
    for (schema, 0..) |*rule, i| {
        try checkQueryValue(&b, rule, try findQueryParam(b.a(), query, rule.field));
        try checkParamCross(&b, rule, slots, i);
    }
    return b.finish();
}

/// Where `crossSlotsFor` reads a parameter's raw text from.
const QuerySource = struct {
    query: []const u8,
    a: Allocator,
    fn raw(src: QuerySource, name: []const u8) Allocator.Error!?[]const u8 {
        return findQueryParam(src.a, src.query, name);
    }
};

const ParamsSource = struct {
    params: *const anyopaque,
    getFn: *const fn (*const anyopaque, []const u8) ?[]const u8,
    fn raw(src: ParamsSource, name: []const u8) Allocator.Error!?[]const u8 {
        return src.getFn(src.params, name);
    }
};

/// The coerced values `Rule.cross` looks at on a query or path-param
/// request: one slot per rule (in schema order), then one per sibling named
/// only by a `cross` entry (coerced as the kind of the rule that names it).
const CrossSlots = struct {
    names: []const []const u8,
    slots: []const CrossSlot,

    /// `lookup` for `checkCross`: absent when the parameter is not sent.
    fn get(c: CrossSlots, name: []const u8) CrossSlot {
        for (c.names, c.slots) |n, sl| if (std.mem.eql(u8, n, name)) return sl;
        return .absent;
    }
};

/// A parameter's raw text as the cross-field rules see it, coerced as the
/// rule's kind does. Not sent: `.absent`. Sent but not coercible (or a
/// kind a query cannot spell): `.container` -- present, never comparable
/// (its own error is reported by the ordinary check).
fn paramSlot(a: Allocator, raw: ?[]const u8, kind: Kind) Allocator.Error!CrossSlot {
    const s = raw orelse return .absent;
    const v: Value = switch (kind) {
        .string, .any => if (std.unicode.utf8ValidateSlice(s)) .{ .string = s } else return .container,
        .int => (try coerceInt(a, s)) orelse return .container,
        .float => .{ .float = coerceFloat(s) orelse return .container },
        .bool => .{ .bool = parseBool(s) orelse return .container },
        .array, .object => return .container,
    };
    return .{ .scalar = v };
}

/// Slots for every parameter a cross entry can touch; empty (no work) when
/// no rule has a `cross` entry. `src.raw(name)` reads one raw value.
fn crossSlotsFor(b: *Builder, schema: []const Rule, src: anytype) Allocator.Error!CrossSlots {
    var cap: usize = 0;
    for (schema) |r| if (r.cross.len != 0) {
        cap = schema.len;
        for (schema) |r2| cap += r2.cross.len;
        break;
    };
    if (cap == 0) return .{ .names = &.{}, .slots = &.{} };
    const names = try b.a().alloc([]const u8, cap);
    const slots = try b.a().alloc(CrossSlot, cap);
    for (schema, 0..) |r, i| {
        names[i] = r.field;
        slots[i] = try paramSlot(b.a(), try src.raw(r.field), r.kind);
    }
    var n = schema.len;
    for (schema) |r| for (r.cross) |c| {
        const known = for (names[0..n]) |x| {
            if (std.mem.eql(u8, x, c.other)) break true;
        } else false;
        if (known) continue;
        names[n] = c.other;
        slots[n] = try paramSlot(b.a(), try src.raw(c.other), r.kind);
        n += 1;
    };
    return .{ .names = names[0..n], .slots = slots[0..n] };
}

/// Run `rule.cross` of schema rule `i` over the coerced parameters. A value
/// that failed its own coercion (`.container`) gets no comparison noise.
fn checkParamCross(b: *Builder, rule: *const Rule, slots: CrossSlots, i: usize) Allocator.Error!void {
    if (rule.cross.len == 0) return;
    const self = slots.slots[i];
    if (self == .container) return;
    const mark = b.list.items.len;
    try checkCross(b, rule.field, rule, self, slots);
    overrideSince(b, mark, rule, rule.field);
}

/// One query value (decoded, or null when absent) against its rule.
fn checkQueryValue(b: *Builder, rule: *const Rule, value: ?[]const u8) Allocator.Error!void {
    if (value) |s| {
        try checkCoerced(b, rule.field, s, rule);
    } else if (rule.required) {
        try appendMissing(b, rule.field, rule);
    }
}

/// Validate the path params of a matched route. Values are the raw path
/// segments (the router matches byte-for-byte, no percent-decoding — its
/// documented policy), coerced per the rule's kind like `validateQuery`.
///
/// `params` is any name → value lookup: a value or pointer whose
/// `get(name: []const u8) ?[]const u8` returns the segment bound to `name`
/// — `*const router.Params`, or a server's own params type that does not
/// come from `router` at all.
pub fn validateParams(gpa: Allocator, params: anytype, schema: []const Rule) Allocator.Error!Report {
    comptime assertLookup(@TypeOf(params));
    var b = Builder.init(gpa);
    errdefer b.abort();
    const P = @TypeOf(params);
    const Adapter = struct {
        fn get(p: *const anyopaque, name: []const u8) ?[]const u8 {
            const typed: *const P = @ptrCast(@alignCast(p));
            return typed.*.get(name);
        }
    };
    const slots = try crossSlotsFor(&b, schema, ParamsSource{ .params = @ptrCast(&params), .getFn = Adapter.get });
    for (schema, 0..) |*rule, i| {
        if (params.get(rule.field)) |raw| {
            try checkCoerced(&b, rule.field, raw, rule);
        } else if (rule.required) {
            try appendMissing(&b, rule.field, rule);
        }
        try checkParamCross(&b, rule, slots, i);
    }
    return b.finish();
}

/// Compile error unless `P` (or what it points to) has
/// `get([]const u8) ?[]const u8` — says what is missing instead of failing
/// deep inside `validateParams`.
fn assertLookup(comptime P: type) void {
    const T = switch (@typeInfo(P)) {
        .pointer => |ptr| ptr.child,
        else => P,
    };
    const ok = switch (@typeInfo(T)) {
        .@"struct", .@"union", .@"enum", .@"opaque" => @hasDecl(T, "get") and
            @TypeOf(T.get(undefined, undefined)) == ?[]const u8,
        else => false,
    };
    if (!ok) @compileError("validateParams: " ++ @typeName(P) ++
        " is not a param lookup -- it needs `pub fn get(name: []const u8) ?[]const u8` (0.17: `@hasDecl` sees only `pub` decls)");
}

/// Coerce one string value to the rule's kind, then run the shared checks.
///
/// ⛔ Anchored on pydantic (lax mode, fed the decoded bytes), Go's strconv and
/// Python's `int()`/`float()` -- `query_oracle_test.zig`. Four
/// departures were fixed here: an integer past i64 was `int_parsing` (so a
/// `u64` query field refused 2^63..2^64-1; all three take any integer);
/// `1__0` passed as an integer and `0x10`/`0x1p3` as floats (`std.fmt`
/// grammar, refused by pydantic and Python); a value that is not UTF-8
/// passed as a string (pydantic: `string_unicode`). `t`/`f`/`on`/`yes`…
/// were `bool_parsing`; pydantic's whole vocabulary is taken now.
fn checkCoerced(b: *Builder, path: []const u8, s: []const u8, rule: *const Rule) Allocator.Error!void {
    if (s.len == 0 and (rule.omit_empty or rule.omit_zero)) return;
    const mark = b.list.items.len;
    try coerceAndCheck(b, path, s, rule);
    overrideSince(b, mark, rule, path);
}

fn coerceAndCheck(b: *Builder, path: []const u8, s: []const u8, rule: *const Rule) Allocator.Error!void {
    const v: Value = switch (rule.kind) {
        .string, .any => blk: {
            if (!std.unicode.utf8ValidateSlice(s)) {
                try b.append(path, "string_unicode", "Input should be a valid string, unable to parse as unicode");
                return;
            }
            break :blk .{ .string = s };
        },
        .int => try coerceInt(b.a(), s) orelse {
            try b.append(path, "int_parsing", "Input should be a valid integer, unable to parse string as an integer");
            return;
        },
        .float => .{ .float = coerceFloat(s) orelse {
            try b.append(path, "float_parsing", "Input should be a valid number, unable to parse string as a number");
            return;
        } },
        .bool => .{ .bool = parseBool(s) orelse {
            try b.append(path, "bool_parsing", "Input should be a valid boolean, unable to interpret input");
            return;
        } },
        .array, .object => {
            try appendTypeError(b, path, rule.kind);
            return;
        },
    };
    try checkRule(b, path, v, rule);
}

/// pydantic's string-to-bool vocabulary, compared without case. It holds
/// every spelling Go's `strconv.ParseBool` takes, plus what HTML forms and
/// config files say (`on`, `yes`); whitespace is not stripped.
fn parseBool(s: []const u8) ?bool {
    const words = [_]struct { []const u8, bool }{
        .{ "true", true },   .{ "1", true },  .{ "t", true },  .{ "y", true },  .{ "yes", true }, .{ "on", true },
        .{ "false", false }, .{ "0", false }, .{ "f", false }, .{ "n", false }, .{ "no", false }, .{ "off", false },
    };
    for (words) |w| if (std.ascii.eqlIgnoreCase(s, w[0])) return w[1];
    return null;
}

/// Decimal integer text: an optional sign, then digits with single `_`
/// between them (Python's and pydantic's grammar). An i64 becomes
/// `.integer`; a longer one a `.number_string` of its bare digits, which the
/// int gate takes and the bounds compare exactly (within i128) -- as a JSON
/// integer past i64 does. Null when the text is no integer. Whitespace is not stripped
/// (pydantic strips it; Go's strconv and the JSON number grammar do not).
fn coerceInt(a: Allocator, s: []const u8) Allocator.Error!?Value {
    const body = if (s.len != 0 and (s[0] == '+' or s[0] == '-')) s[1..] else s;
    if (body.len == 0 or !std.ascii.isDigit(body[0]) or !std.ascii.isDigit(body[body.len - 1])) return null;
    for (body, 0..) |c, i| {
        if (std.ascii.isDigit(c)) continue;
        if (c != '_' or body[i + 1] == '_') return null; // last byte is a digit, so i + 1 is in range
    }
    if (std.fmt.parseInt(i64, s, 10)) |n| return .{ .integer = n } else |err| switch (err) {
        error.Overflow => {},
        error.InvalidCharacter => return null,
    }
    const out = try a.alloc(u8, s.len);
    var n: usize = 0;
    if (s[0] == '-') {
        out[0] = '-';
        n = 1;
    }
    for (body) |c| if (c != '_') {
        out[n] = c;
        n += 1;
    };
    return .{ .number_string = out[0..n] };
}

/// Decimal float text, or `nan`/`inf`/`infinity` -- `std.fmt.parseFloat`'s
/// grammar without its hexadecimal form, which pydantic, Python's `float()`
/// and JSON all refuse.
fn coerceFloat(s: []const u8) ?f64 {
    const body = if (s.len != 0 and (s[0] == '+' or s[0] == '-')) s[1..] else s;
    if (body.len >= 2 and body[0] == '0' and (body[1] == 'x' or body[1] == 'X')) return null;
    return std.fmt.parseFloat(f64, s) catch null;
}

const RawPair = struct { name: []const u8, value: []const u8 };

/// Split "a=1&b=&c" into raw (undecoded) pairs; empty segments are skipped,
/// a segment without '=' is a name with value "".
const QueryIter = struct {
    rest: ?[]const u8,

    fn init(query: []const u8) QueryIter {
        return .{ .rest = if (query.len == 0) null else query };
    }

    fn next(it: *QueryIter) ?RawPair {
        while (it.rest) |r| {
            var seg = r;
            if (std.mem.findScalar(u8, r, '&')) |i| {
                seg = r[0..i];
                it.rest = r[i + 1 ..];
            } else {
                it.rest = null;
            }
            if (seg.len == 0) continue;
            if (std.mem.findScalar(u8, seg, '=')) |eq|
                return .{ .name = seg[0..eq], .value = seg[eq + 1 ..] };
            return .{ .name = seg, .value = "" };
        }
        return null;
    }
};

/// First (decoded) value of `name` in the query string, or null.
fn findQueryParam(a: Allocator, query: []const u8, name: []const u8) Allocator.Error!?[]const u8 {
    var it = QueryIter.init(query);
    while (it.next()) |p| {
        if (componentEql(p.name, name)) return try decodeComponent(a, p.value);
    }
    return null;
}

/// True iff the raw query component `raw` decodes (as `decodeComponent`
/// does) to exactly `name` -- compared as it decodes, so a query with many
/// keys costs no allocation per key.
fn componentEql(raw: []const u8, name: []const u8) bool {
    var n: usize = 0;
    var i: usize = 0;
    while (i < raw.len) : (n += 1) {
        if (n == name.len) return false;
        var c = raw[i];
        i += 1;
        if (c == '+') {
            c = ' ';
        } else if (c == '%' and i + 1 < raw.len) {
            const hi = std.fmt.charToDigit(raw[i], 16) catch 255;
            const lo = std.fmt.charToDigit(raw[i + 1], 16) catch 255;
            if (hi != 255 and lo != 255) {
                c = @intCast(hi * 16 + lo);
                i += 2;
            }
        }
        if (c != name[n]) return false;
    }
    return n == name.len;
}

/// Percent-decode a query component: '+' → space, %XX → byte; an invalid or
/// truncated escape passes through literally (lenient, like most parsers).
/// Returns the input slice unchanged when nothing needs decoding.
fn decodeComponent(a: Allocator, s: []const u8) Allocator.Error![]const u8 {
    if (std.mem.findAny(u8, s, "%+") == null) return s;
    const out = try a.alloc(u8, s.len);
    var n: usize = 0;
    var i: usize = 0;
    while (i < s.len) {
        const c = s[i];
        if (c == '+') {
            out[n] = ' ';
            n += 1;
            i += 1;
            continue;
        }
        if (c == '%' and i + 2 < s.len) {
            const hi = std.fmt.charToDigit(s[i + 1], 16) catch 255;
            const lo = std.fmt.charToDigit(s[i + 2], 16) catch 255;
            if (hi != 255 and lo != 255) {
                out[n] = @intCast(hi * 16 + lo);
                n += 1;
                i += 3;
                continue;
            }
        }
        out[n] = c;
        n += 1;
        i += 1;
    }
    return out[0..n];
}

// ── the typed style: comptime schema from a struct ──────────────────────────

/// One struct field as `std.builtin.Type.StructField` had it before Zig 0.17
/// dropped `Struct.fields`: rebuilt from `field_names` / `field_types` /
/// `field_attrs` so the reflection bodies below stay as they were.
const StructField = struct {
    name: [:0]const u8,
    type: type,
    default_value_ptr: ?*const anyopaque,

    inline fn defaultValue(comptime f: StructField) ?f.type {
        const dp: *const f.type = @ptrCast(@alignCast(f.default_value_ptr orelse return null));
        return dp.*;
    }
};

fn structFields(comptime T: type) [@typeInfo(T).@"struct".field_names.len]StructField {
    comptime {
        const info = @typeInfo(T).@"struct";
        var out: [info.field_names.len]StructField = undefined;
        for (&out, info.field_names, info.field_types, info.field_attrs) |*o, n, t, a| {
            o.* = .{ .name = n, .type = t, .default_value_ptr = a.default_value_ptr };
        }
        return out;
    }
}

/// Derive a validation schema from struct `T` by reflection (evaluated at
/// comptime, cached by the compiler):
///
/// - field with a default value → not required (matches std.json, which fills
///   defaults and errors on other missing fields);
/// - `?U` → `allow_null` (an explicit JSON null is accepted);
/// - `bool`/ints/floats → `.bool`/`.int`/`.float`; integer types get
///   `min`/`max` from their bit width, and a bound at or past ±2^53 in
///   `min_int`/`max_int` too, so a value past the type is a pathed error that
///   names the type's own limit. The upper end of a type wider than an `i128`
///   (`u128`) is the f64 alone: a value between it and the type's limit is
///   the decoder's unpathed `invalid`;
/// - `[]const u8` → `.string`; `[N]u8` → `.string` with exact length;
/// - other slices → `.array` with a recursive element rule; `[N]U` adds the
///   exact length;
/// - nested structs → `.object` with recursive `fields`;
/// - enums → `.string` with `one_of` = the enum's field names;
/// - anything else → compile error.
pub fn rulesFor(comptime T: type) []const Rule {
    comptime {
        const info = @typeInfo(T);
        if (info != .@"struct")
            @compileError("validate.rulesFor: " ++ @typeName(T) ++ " is not a struct");
        const fields = structFields(T);
        var rules: [fields.len]Rule = undefined;
        for (fields, 0..) |f, i| {
            var rule = ruleForType(f.type);
            rule.field = f.name;
            rule.required = f.default_value_ptr == null;
            rules[i] = rule;
        }
        const final = rules;
        return &final;
    }
}

/// The rule for the document root of a typed body `T`: a struct is an
/// `.object` with `rulesFor(T)` (exactly what the typed paths always
/// checked); a slice or an array `[N]U` is an `.array` whose elements follow
/// `ruleForType(U)` -- a JSON array root, errors at `[i].field`. Anything
/// else is a compile error.
pub fn rootRuleFor(comptime T: type) Rule {
    comptime {
        switch (@typeInfo(T)) {
            .@"struct" => return objectRoot(rulesFor(T)),
            .pointer, .array => {
                var rule = ruleForType(T);
                if (rule.kind != .array)
                    @compileError("validate.rootRuleFor: " ++ @typeName(T) ++ " is not an object or an array");
                rule.field = "";
                return rule;
            },
            else => @compileError("validate.rootRuleFor: " ++ @typeName(T) ++ " is not a struct, slice or array"),
        }
    }
}

/// `T.validate_rules` for a struct that declares it, else none. (Only an
/// object root has a second rule set: an array root's element constraints
/// belong to `validateJsonRoot`'s rule.)
fn typedExtra(comptime T: type) []const Rule {
    if (@typeInfo(T) != .@"struct") return &.{};
    return if (@hasDecl(T, "validate_rules")) T.validate_rules else &.{};
}

/// The integer form of a type's bound: null where the f64 says it digit for
/// digit, and past i128 (the upper end of a `u128`), where only the f64 can.
fn wideBound(comptime bound: comptime_int) ?i128 {
    if (@abs(bound) < 1 << 53) return null;
    return if (bound < std.math.minInt(i128) or bound > std.math.maxInt(i128)) null else bound;
}

fn ruleForType(comptime T: type) Rule {
    comptime {
        switch (@typeInfo(T)) {
            .optional => |oi| {
                var rule = ruleForType(oi.child);
                rule.allow_null = true;
                return rule;
            },
            .bool => return .{ .field = "", .kind = .bool },
            .int => {
                // The type gate takes any integer (JSON Schema's), so these
                // bounds are what keeps `1e20` out of an `i64` with a path.
                // `min`/`max` alone say a bound inside ±2^53; one outside is
                // in `min_int`/`max_int` as well, for an f64 rounds it or
                // prints it rounded.
                return .{
                    .field = "",
                    .kind = .int,
                    .min = @floatFromInt(std.math.minInt(T)),
                    .max = @floatFromInt(std.math.maxInt(T)),
                    .min_int = wideBound(std.math.minInt(T)),
                    .max_int = wideBound(std.math.maxInt(T)),
                };
            },
            .float => return .{ .field = "", .kind = .float },
            .@"enum" => |ei| {
                var names: [ei.field_names.len][]const u8 = undefined;
                for (ei.field_names, 0..) |f_name, i| names[i] = f_name;
                const final = names;
                return .{ .field = "", .kind = .string, .one_of = &final };
            },
            .pointer => |pi| {
                if (pi.size != .slice)
                    @compileError("validate: unsupported field type " ++ @typeName(T));
                if (pi.child == u8) return .{ .field = "", .kind = .string };
                const elem = ruleForType(pi.child);
                return .{ .field = "", .kind = .array, .items = &elem };
            },
            .array => |ai| {
                if (ai.child == u8)
                    // BYTES, not code points: `std.json` fills these `ai.len`
                    // bytes, so a code-point bound rejects strings that decode
                    // and accepts strings that do not. See `Rule.min_bytes`.
                    return .{ .field = "", .kind = .string, .min_bytes = ai.len, .max_bytes = ai.len };
                const elem = ruleForType(ai.child);
                return .{ .field = "", .kind = .array, .min_len = ai.len, .max_len = ai.len, .items = &elem };
            },
            .@"struct" => return .{ .field = "", .kind = .object, .fields = rulesFor(T) },
            else => @compileError("validate: unsupported field type " ++ @typeName(T)),
        }
    }
}

/// Outcome of `parseInto`: a fully decoded `T` or the aggregated errors.
/// Always `deinit` (both arms own memory).
pub fn ParseResult(comptime T: type) type {
    return union(enum) {
        /// `value` is valid against the derived schema (and `T.validate_rules`
        /// when declared). Owns its memory via the std.json arena.
        ok: std.json.Parsed(T),
        invalid: Report,

        pub fn deinit(self: *@This()) void {
            switch (self.*) {
                .ok => |parsed| parsed.deinit(),
                .invalid => |*report| report.deinit(),
            }
            self.* = undefined;
        }
    };
}

/// Does `T` hold an integer of at least `min_bits` bits anywhere a JSON number
/// can land (struct members, optionals, slices, arrays)?
fn wideInt(comptime T: type, comptime min_bits: u16) bool {
    comptime {
        @setEvalBranchQuota(100_000);
        switch (@typeInfo(T)) {
            .int => |i| return i.bits >= min_bits,
            .optional => |o| return wideInt(o.child, min_bits),
            .pointer => |p| return p.size == .slice and p.child != u8 and wideInt(p.child, min_bits),
            .array => |a| return a.child != u8 and wideInt(a.child, min_bits),
            .@"struct" => |st| {
                if (st.is_tuple or std.meta.hasFn(T, "jsonParse")) return false;
                for (st.field_types) |ft| if (wideInt(ft, min_bits)) return true;
                return false;
            },
            else => return false,
        }
    }
}

/// May the float `f` become a `T`? It must be integral and inside the type,
/// compared against the exact powers of two with an EXCLUSIVE upper end
/// (`@floatFromInt(maxInt(T))` rounds up to 2^bits, and `@intFromFloat` of
/// that is a safety panic in std's decoder). A 128-bit type stops at 2^127,
/// which is as far as std's token path (it goes through `i128`) can convert.
fn floatFitsInt(comptime T: type, f: f64) bool {
    const info = @typeInfo(T).int;
    if (!std.math.isFinite(f) or @floor(f) != f) return false;
    const hi_exp: i32 = if (info.signedness == .signed) @as(i32, info.bits) - 1 else @min(@as(i32, info.bits), 127);
    const hi = std.math.ldexp(@as(f64, 1), hi_exp);
    const lo: f64 = if (info.signedness == .signed) -hi else 0;
    return f >= lo and f < hi;
}

/// Every float-spelled number `v` holds for an integer of `T` (see
/// `floatFitsInt`); false when one cannot be decoded.
fn intEdgesOk(comptime T: type, v: Value) bool {
    switch (@typeInfo(T)) {
        .int => return switch (v) {
            .float => |f| floatFitsInt(T, f),
            else => true,
        },
        .optional => |o| return v == .null or intEdgesOk(o.child, v),
        .pointer, .array => {
            const E = if (@typeInfo(T) == .pointer) @typeInfo(T).pointer.child else @typeInfo(T).array.child;
            if (E == u8 or v != .array) return true;
            for (v.array.items) |item| if (!intEdgesOk(E, item)) return false;
            return true;
        },
        .@"struct" => |st| {
            if (v != .object or st.is_tuple or std.meta.hasFn(T, "jsonParse")) return true;
            inline for (st.field_names, st.field_types) |name, ft| {
                if (comptime wideInt(ft, 54)) {
                    if (v.object.get(name)) |fv| if (!intEdgesOk(ft, fv)) return false;
                }
            }
            return true;
        },
        else => return true,
    }
}

/// `std.json.parseFromValue`, except that a float-spelled integer std would
/// panic on (`@intFromFloat` past the type, sweep V-5) is `error.Overflow`.
fn parseValueGuarded(comptime T: type, gpa: Allocator, v: Value) !std.json.Parsed(T) {
    if (comptime wideInt(T, 54)) if (!intEdgesOk(T, v)) return error.Overflow;
    return std.json.parseFromValue(T, gpa, v, .{ .ignore_unknown_fields = true });
}

/// The typed body style: parse `body` as JSON, validate it against the
/// schema derived from `T` (see `rulesFor`) — plus `T.validate_rules`
/// (`pub const validate_rules: []const validate.Rule`) when declared, for
/// constraints reflection cannot see (lengths, patterns, one-of, custom) —
/// and decode into `T`. JSON type errors come back as pathed validation
/// errors, never as parse crashes; unknown fields are ignored (JSON Schema
/// default). Only allocation errors propagate as Zig errors.
///
/// A float-spelled integer (`9.3e18`) for an integer member is accepted only
/// when it is integral and, read as an f64, inside the type: one past it is
/// `greater_than_equal` / `less_than_equal` like an integer-spelled one, and so
/// is the limit of a 64-bit type spelled `9223372036854775807.0`, whose f64 is
/// 2^63. A `u128` member takes a float-spelled value only below 2^127; above
/// that, and for an integer just past the type, it answers `invalid` ("could
/// not be decoded"). `parseIntoLeaky` does the same.
pub fn parseInto(comptime T: type, gpa: Allocator, body: []const u8) Allocator.Error!ParseResult(T) {
    return parseIntoLimited(T, gpa, body, .{});
}

/// Like `parseInto`, but with caller-chosen structural `Limits`. The body is
/// scanned for limit breaches first (`jsonLimitError`) and rejected before it
/// is materialized, so an over-limit payload becomes a clean validation error
/// (`too_deep` / `array_too_large` / `too_many_fields` / `too_many_nodes`)
/// instead of an expensive parse.
pub fn parseIntoLimited(comptime T: type, gpa: Allocator, body: []const u8, limits: Limits) Allocator.Error!ParseResult(T) {
    if (try jsonLimitError(gpa, body, limits)) |e|
        return .{ .invalid = try singleErrorReport(gpa, e) };

    const root = comptime rootRuleFor(T);
    const extra = comptime typedExtra(T);

    var parsed = std.json.parseFromSlice(Value, gpa, body, .{}) catch |err| switch (err) {
        error.OutOfMemory => return error.OutOfMemory,
        else => return .{ .invalid = try jsonInvalidReport(gpa, err) },
    };
    defer parsed.deinit();

    // Scoped so the builder's `errdefer` ends with it: on the success path
    // the builder is aborted here, and an `errdefer` still armed below would
    // free its arena a SECOND time when the decode that follows runs out of
    // memory -- a double free, found by a sizing probe on a
    // FixedBufferAllocator, whose `free` asserts ownership.
    {
        var b = Builder.initLimited(gpa, limits);
        errdefer b.abort();
        try checkRoot(&b, &root, parsed.value);
        if (extra.len != 0) {
            const first_pass_len = b.list.items.len;
            try checkValue(&b, "", parsed.value, extra);
            b.dedupeFrom(first_pass_len);
        }
        if (b.list.items.len != 0) return .{ .invalid = b.finish() };
        b.abort();
    }

    const typed = parseValueGuarded(T, gpa, parsed.value) catch |err| switch (err) {
        error.OutOfMemory => return error.OutOfMemory,
        // Defensive: validation passed but the decode still refused (e.g. a
        // u128 field past its upper end, which the derived schema carries as
        // an f64). Surface as a validation error, never a crash.
        else => {
            var db = Builder.init(gpa);
            errdefer db.abort();
            try db.appendf("", "invalid", "Input could not be decoded: {s}", .{@errorName(err)});
            return .{ .invalid = db.finish() };
        },
    };
    return .{ .ok = typed };
}

/// The typed query style: decode an `http.Server.Request.query` string
/// ("a=1&b=x", no leading '?') into struct `T`, validated against the rules
/// `parseInto` derives (`rulesFor(T)` plus `T.validate_rules`), with the
/// decoding and coercion of `validateQuery`: names and values
/// percent-decoded ('+' = space, a malformed escape passes through
/// literally), the first of duplicate keys wins, unknown keys are ignored,
/// an unparseable value is `int_parsing`/`float_parsing`/`bool_parsing`.
///
/// `T`'s fields are what a query string can spell: `bool`, integers, floats,
/// enums (by field name), `[]const u8`, `[N]u8` (exactly N bytes), and `?U`
/// of those; anything else is a compile error. A field is optional when it
/// has a default -- `?U` alone is still required, as it is for `parseInto`,
/// and a query has no way to spell null: `limit: ?u32 = null` is the
/// optional-without-a-value spelling.
///
/// Like `parseIntoLeaky`, `arena` is arena-like (nothing is freed
/// piecemeal) and a decoded string points into `query` when it needed no
/// decoding, into `arena` otherwise -- both must outlive the value. The
/// query is walked once; what is allocated is the decoded values of `T`'s
/// fields (at most the query's length) and, when invalid, the report. Of
/// `limits`, only `max_errors` applies.
pub fn parseQueryLeaky(comptime T: type, arena: Allocator, query: []const u8, limits: Limits) Allocator.Error!LeakyResult(T) {
    comptime assertQueryStruct(T);
    const fields = comptime structFields(T);
    const schema = comptime rulesFor(T);
    const extra: []const Rule = if (@hasDecl(T, "validate_rules")) T.validate_rules else &.{};

    // One walk: the first raw value of every field.
    var raw: [fields.len]?[]const u8 = @splat(null);
    var it = QueryIter.init(query);
    while (it.next()) |p| {
        inline for (fields, 0..) |f, i| {
            if (raw[i] == null and componentEql(p.name, f.name)) raw[i] = p.value;
        }
    }
    var values: [fields.len]?[]const u8 = undefined;
    for (raw, &values) |r, *v| v.* = if (r) |s| try decodeComponent(arena, s) else null;

    // Scoped so the builder's `errdefer` ends with it (see `parseIntoLimited`).
    {
        var b = Builder.initLimited(arena, limits);
        errdefer b.abort();
        for (schema, values) |*rule, v| try checkQueryValue(&b, rule, v);
        const first_pass_len = b.list.items.len;
        const slots = try crossSlotsFor(&b, extra, QuerySource{ .query = query, .a = b.a() });
        for (extra, 0..) |*rule, i| {
            const v = for (std.meta.fieldNames(T), values) |name, fv| {
                if (std.mem.eql(u8, name, rule.field)) break fv;
            } else try findQueryParam(arena, query, rule.field);
            try checkQueryValue(&b, rule, v);
            try checkParamCross(&b, rule, slots, i);
        }
        b.dedupeFrom(first_pass_len);
        if (b.list.items.len != 0) return .{ .invalid = b.finish() };
        b.abort();
    }

    var out: T = undefined;
    inline for (fields, 0..) |f, i| {
        if (values[i]) |s| {
            @field(out, f.name) = queryScalar(f.type, s) orelse return .{ .invalid = try undecodable(arena, f.name) };
        } else if (f.defaultValue()) |d| {
            @field(out, f.name) = d;
        } else {
            // Unreachable while the derived rule is `required` (it said
            // "missing" above); defensive, never `undefined` in a field.
            return .{ .invalid = try undecodable(arena, f.name) };
        }
    }
    return .{ .ok = out };
}

/// Compile error unless every field of `T` is a type `parseQueryLeaky` can
/// decode from one query value.
fn assertQueryStruct(comptime T: type) void {
    if (@typeInfo(T) != .@"struct")
        @compileError("validate.parseQueryLeaky: " ++ @typeName(T) ++ " is not a struct");
    for (structFields(T)) |f| {
        const U = switch (@typeInfo(f.type)) {
            .optional => |o| o.child,
            else => f.type,
        };
        const ok = switch (@typeInfo(U)) {
            .bool, .int, .float, .@"enum" => true,
            .array => |a| a.child == u8,
            else => U == []const u8,
        };
        if (!ok) @compileError("validate.parseQueryLeaky: field `" ++ f.name ++ "` of " ++ @typeName(T) ++
            " is " ++ @typeName(f.type) ++ ", which one query value cannot spell -- " ++
            "bool, integers, floats, enums, []const u8, [N]u8, and ?U of those");
    }
}

/// One decoded query value as `U` (already validated by its derived rule);
/// null only when the rule could not see the failure.
fn queryScalar(comptime U: type, s: []const u8) ?U {
    return switch (@typeInfo(U)) {
        .optional => |o| if (queryScalar(o.child, s)) |v| v else null,
        .bool => parseBool(s),
        .int => std.fmt.parseInt(U, s, 10) catch null,
        .float => std.fmt.parseFloat(U, s) catch null,
        .@"enum" => std.meta.stringToEnum(U, s),
        .array => |a| if (s.len == a.len) s[0..a.len].* else null,
        else => s,
    };
}

/// The defensive answer when a validated value still does not decode.
fn undecodable(arena: Allocator, path: []const u8) Allocator.Error!Report {
    var b = Builder.init(arena);
    errdefer b.abort();
    try b.append(path, "invalid", "Input could not be decoded");
    return b.finish();
}

// ── the streaming path: no value tree ───────────────────────────────────────
//
// `parseIntoLimited` / `validateJsonLimited` build the whole document as a
// `std.json.Value` tree and then walk it. That tree is what their memory is:
// measured, the smallest FixedBufferAllocator `parseIntoLimited`
// completes in is 4.4 KiB for a 118-byte body, 47 KiB for 1.1 KiB and 955 KiB
// for 16.5 KiB (peak live bytes on a heap: 4.3 / 31 / 449 KiB) -- 30-60x the
// body, which rules out a server that decodes into a fixed per-request buffer.
//
// The streaming path validates straight off the `std.json.Scanner` tokens:
//
//  * a scalar becomes a one-node `Value` and goes through the SAME `checkRule`
//    as the tree path, so the type gate, every constraint and every message
//    are shared, not re-implemented;
//  * containers are walked in place: object members are matched to rules by
//    key, array items by position; `required` is settled at the object's end
//    and `min_len`/`max_len` at the array's end;
//  * a container whose rule carries `custom` is the one exception -- the
//    predicate takes a `Value`, so that subtree (and only it) is materialized
//    and handed to `checkRule` whole;
//  * error paths are a chain of stack frames, rendered into the report only
//    when an error is recorded -- a valid document allocates no path at all;
//  * duplicate object keys are refused at every depth, known field or not,
//    exactly as the tree parser refuses them (`DuplicateField` → json_invalid).
//
// What differs from the tree path, by design: errors come in DOCUMENT order
// (the tree path reports in schema order), and when more than `max_errors`
// are found a different subset may be kept. The set of errors is the same --
// a differential fuzz target pins that.

/// Outcome of `parseIntoLeaky`.
pub fn LeakyResult(comptime T: type) type {
    return union(enum) {
        /// Decoded and valid. Lives in the allocator passed in; its strings
        /// may point into `body` (they do whenever the JSON string had no
        /// escapes), so `body` must outlive it too.
        ok: T,
        /// Owns its memory like any Report (`deinit`).
        invalid: Report,
    };
}

/// `parseIntoLimited` without the value tree: the same rules (`rulesFor(T)`
/// plus `T.validate_rules`), the same error codes and messages, validated
/// and decoded in one tokenization (`parseCompiled` where `T` allows it,
/// else `parseOnePass`; an invalid document may take a second look,
/// `parseMultiPass`), with strings borrowed from
/// `body`. Memory is of the order of the body, not a
/// multiple of it, so `arena` can be a fixed per-request buffer. Pass an
/// arena-like allocator: the decoded `T` is never freed piecemeal (the
/// `Leaky` convention of `std.json`). Errors come in document order.
pub fn parseIntoLeaky(comptime T: type, arena: Allocator, body: []const u8, limits: Limits) Allocator.Error!LeakyResult(T) {
    const extra: []const Rule = comptime typedExtra(T);
    // A 128-bit member: std's token decoder panics on a float-spelled value
    // past `i128` (sweep V-5), so such a `T` takes the multi-pass path, which
    // decodes it through the checked `Value` route.
    if (comptime !wideInt(T, 113)) {
        if (comptime compiles(T, rootActives(T))) {
            if (try parseCompiled(T, arena, body, limits)) |r| return r;
        }
        if (try parseOnePass(T, arena, body, limits, extra)) |r| return r;
    }
    return parseMultiPass(T, arena, body, limits, extra);
}

/// The common case in ONE tokenization: `std.json`'s typed decoder pulls the
/// tokens through a `TokenTap`, which feeds each to a `Walker` that also
/// checks the structural limits on the way. A document that decodes -- valid,
/// or invalid against rules the decoder does not know -- is answered here.
/// Null when it does not decode, or the walker refused it (a duplicate key,
/// a limit): `parseMultiPass` then gives the exact report, in the precedence
/// it always had (limits first, then JSON errors, then rules). The walker's
/// own memory is a stack buffer first, so a body-sized arena still fits.
fn parseOnePass(comptime T: type, arena: Allocator, body: []const u8, limits: Limits, extra: []const Rule) Allocator.Error!?LeakyResult(T) {
    var scratch_buf: [2048]u8 align(16) = undefined; // 0.17: `stackFallback` is `BufferFirstAllocator`; aligned so the fit does not depend on the frame address
    var fallback = std.heap.BufferFirstAllocator.init(&scratch_buf, arena);
    const scratch = fallback.allocator();
    var b = Builder.initLimited(arena, limits);
    var w: Walker = undefined;
    w.startRoot(scratch, body.len, &b, comptime rootRuleFor(T), extra, limits);
    defer w.deinit();
    var tap: TokenTap = .{ .scanner = .initCompleteInput(scratch, body), .w = &w };
    defer tap.deinit();
    const value = std.json.parseFromTokenSourceLeaky(T, arena, &tap, .{
        .ignore_unknown_fields = true,
        .allocate = .alloc_if_needed,
        .max_value_len = body.len,
    }) catch |err| {
        b.abort();
        if (err == error.OutOfMemory) return error.OutOfMemory;
        return null;
    };
    w.finish() catch |err| {
        b.abort();
        return err;
    };
    var report = b.finish();
    if (!report.ok()) return .{ .invalid = report };
    report.deinit();
    return .{ .ok = value };
}

fn decodeLeaky(comptime T: type, arena: Allocator, body: []const u8) !T {
    if (comptime wideInt(T, 113)) {
        const tree = try std.json.parseFromSliceLeaky(Value, arena, body, .{});
        if (!intEdgesOk(T, tree)) return error.Overflow;
        return std.json.parseFromValueLeaky(T, arena, tree, .{ .ignore_unknown_fields = true });
    }
    return std.json.parseFromSliceLeaky(T, arena, body, .{
        .ignore_unknown_fields = true,
        .allocate = .alloc_if_needed,
        .max_value_len = body.len,
    });
}

/// Limits, then the streaming validation, then the decode: three
/// tokenizations. The path every document took before `parseOnePass`, kept
/// for the ones it hands back, so an invalid document is reported exactly
/// as it always was.
fn parseMultiPass(comptime T: type, arena: Allocator, body: []const u8, limits: Limits, extra: []const Rule) Allocator.Error!LeakyResult(T) {
    {
        var report = try streamValidate(arena, body, comptime rootRuleFor(T), extra, limits);
        if (!report.ok()) return .{ .invalid = report };
        report.deinit();
    }
    const value = decodeLeaky(T, arena, body) catch |err| switch (err) {
        error.OutOfMemory => return error.OutOfMemory,
        // Defensive, as in `parseIntoLimited`: valid against the schema, yet
        // the decode refused (a u128 past its upper end, an f64 bound).
        else => {
            var db = Builder.init(arena);
            errdefer db.abort();
            try db.appendf("", "invalid", "Input could not be decoded: {s}", .{@errorName(err)});
            return .{ .invalid = db.finish() };
        },
    };
    return .{ .ok = value };
}

// ── the compiled typed path ─────────────────────────────────────────────────
//
// `parseOnePass` interprets: every token goes through `Walker.feed`, which
// matches keys against both rule sets at run time and calls `checkRule` on
// rules it only knows as data. For a typed `T` all of that is known at
// compile time -- which rules apply to which field of which struct -- so
// `parseCompiled` is a decoder generated from `T` and its two rule sets: it
// drives the scanner itself (std's own decoding for every scalar, through
// `OneToken`), and at each value runs exactly the checks the walker would,
// in the walker's order, with `checkRule` inlined on a comptime rule (its
// option tests fold away). Reporting is the walker's own: the same `use` /
// `path` / `finish`, so the errors, their order, the cap and the second set's
// deduplication are the walker's by construction.
//
// It answers only documents it can answer exactly like `parseOnePass`; on
// anything else -- a syntax or decode error, a limit, a duplicate key, an
// escaped key, a value of a shape the type cannot hold -- it gives up (null)
// and `parseOnePass`/`parseMultiPass` answer as before. A differential fuzz
// target pins both: same verdict, same errors in the same order, equal values.

/// One rule applying to the value being decoded, as `Walker`'s `Active`, but
/// known at compile time.
const CActive = struct { rule: *const Rule, pass: u1 };

/// One rule set over an object's members (`Walker.Fields` at compile time).
const CSet = struct { rules: []const Rule, pass: u1 };

fn rootActives(comptime T: type) []const CActive {
    comptime {
        const Roots = struct {
            const schema = rootRuleFor(T);
            const extra = objectRoot(typedExtra(T));
        };
        if (typedExtra(T).len == 0) return &.{.{ .rule = &Roots.schema, .pass = 0 }};
        return &.{ .{ .rule = &Roots.schema, .pass = 0 }, .{ .rule = &Roots.extra, .pass = 1 } };
    }
}

/// The rule sets an object value is held to: `Walker.open`'s, the rules that
/// pass the container gate and have `fields`.
fn objectSets(comptime actives: []const CActive) []const CSet {
    comptime {
        @setEvalBranchQuota(100_000);
        var sets: []const CSet = &.{};
        for (actives) |a| {
            if (a.rule.kind != .any and a.rule.kind != .object) continue;
            const rules = a.rule.fields orelse continue;
            sets = sets ++ &[_]CSet{.{ .rules = rules, .pass = a.pass }};
        }
        return sets;
    }
}

/// The rules for member `name`: `Walker.key`'s, set by set, rule by rule.
fn memberActives(comptime sets: []const CSet, comptime name: []const u8) []const CActive {
    comptime {
        @setEvalBranchQuota(100_000);
        var out: []const CActive = &.{};
        for (sets) |set| {
            for (set.rules) |*r| {
                if (std.mem.eql(u8, r.field, name)) out = out ++ &[_]CActive{.{ .rule = r, .pass = set.pass }};
            }
        }
        return out;
    }
}

/// The rules an array's length is held to (`Walker.open`'s `gated`).
fn arrayGated(comptime actives: []const CActive) []const CActive {
    comptime {
        @setEvalBranchQuota(100_000);
        var out: []const CActive = &.{};
        for (actives) |a| {
            if (a.rule.kind == .any or a.rule.kind == .array) out = out ++ &[_]CActive{a};
        }
        return out;
    }
}

/// The rules for every element (`Walker.open`'s `children` of an array).
fn itemActives(comptime actives: []const CActive) []const CActive {
    comptime {
        @setEvalBranchQuota(100_000);
        var out: []const CActive = &.{};
        for (arrayGated(actives)) |a| {
            if (a.rule.items) |r| out = out ++ &[_]CActive{.{ .rule = r, .pass = a.pass }};
        }
        return out;
    }
}

fn memberIndex(comptime T: type, comptime name: []const u8) ?usize {
    comptime {
        @setEvalBranchQuota(100_000);
        for (@typeInfo(T).@"struct".field_names, 0..) |n, i| {
            if (std.mem.eql(u8, n, name)) return i;
        }
        return null;
    }
}

/// A type std's decoder reads from exactly one scalar token.
fn scalarType(comptime T: type) bool {
    return switch (@typeInfo(T)) {
        .bool, .int, .float => true,
        .@"enum" => !std.meta.hasFn(T, "jsonParse"),
        .pointer => |p| p.size == .slice and p.child == u8 and p.attrs.@"const" and p.sentinel() == null,
        .array => |a| a.child == u8 and a.sentinel() == null,
        .optional => |o| scalarType(o.child),
        else => false,
    };
}

/// Whether `parseCompiled` handles a `T` value held to `actives`: scalars,
/// structs, slices and optionals of them, with no `cross` rule anywhere and
/// no `custom`, `unique`, `any_of` or `omit_zero` one on a container (those need the walker's
/// captures and materialized subtrees),
/// and every rule naming a member `T` has (a rule for a member the decoder
/// skips is the walker's job).
fn compiles(comptime T: type, comptime actives: []const CActive) bool {
    comptime {
        @setEvalBranchQuota(100_000);
        for (actives) |a| if (a.rule.cross.len != 0) return false;
        // `checkRule` runs a scalar's `custom` as the walker does; a
        // container's needs the walker's materialized subtree.
        if (scalarType(T)) return true;
        for (actives) |a| if (needsWholeContainer(a.rule)) return false;
        switch (@typeInfo(T)) {
            .optional => |o| return compiles(o.child, actives),
            .@"struct" => |s| {
                if (s.is_tuple or std.meta.hasFn(T, "jsonParse")) return false;
                if (s.field_names.len > 64) return false;
                for (s.field_attrs) |fa| if (fa.@"comptime") return false;
                const sets = objectSets(actives);
                for (sets) |set| {
                    for (set.rules) |r| if (memberIndex(T, r.field) == null) return false;
                }
                for (s.field_names, s.field_types) |n, ft| {
                    if (!compiles(ft, memberActives(sets, n))) return false;
                }
                return true;
            },
            .pointer => |p| {
                if (p.size != .slice or p.child == u8 or p.sentinel() != null) return false;
                return compiles(p.child, itemActives(actives));
            },
            else => return false,
        }
    }
}

/// See the section comment. Null: not answered here.
fn parseCompiled(comptime T: type, arena: Allocator, body: []const u8, limits: Limits) Allocator.Error!?LeakyResult(T) {
    var scratch_buf: [2048]u8 align(16) = undefined; // as `parseOnePass`'s
    var fallback = std.heap.BufferFirstAllocator.init(&scratch_buf, arena);
    const scratch = fallback.allocator();
    var b = Builder.initLimited(arena, limits);
    // Only the reporting half of the walker is used: `use`, `path`, `gate`,
    // `finish`. Its frames stay empty.
    var w: Walker = undefined;
    w.startRoot(scratch, body.len, &b, comptime rootRuleFor(T), comptime typedExtra(T), null);
    defer w.deinit();
    var c: Compiled = .{
        .scanner = .initCompleteInput(scratch, body),
        .w = &w,
        .limit = .{ .gpa = scratch, .limits = limits, .frames = .empty },
        .arena = arena,
        .scratch = scratch,
    };
    defer c.deinit();
    const value = c.value(T, null, comptime rootActives(T)) catch |err| {
        b.abort();
        return if (err == error.OutOfMemory) error.OutOfMemory else null;
    };
    const end = c.scanner.next() catch |err| switch (err) {
        error.OutOfMemory => {
            b.abort();
            return error.OutOfMemory;
        },
        else => .object_end,
    };
    if (end != .end_of_document) {
        b.abort();
        return null;
    }
    w.done = true;
    w.finish() catch |err| {
        b.abort();
        return err;
    };
    var report = b.finish();
    if (!report.ok()) return .{ .invalid = report };
    report.deinit();
    return .{ .ok = value };
}

/// The decoder `parseCompiled` runs. `error.GiveUp`: the document is not
/// answered here (see the section comment).
const Compiled = struct {
    scanner: std.json.Scanner,
    w: *Walker,
    limit: LimitScan,
    arena: Allocator,
    /// Transient memory: the scanner's stack, a skipped member's escaped
    /// strings.
    scratch: Allocator,

    const DecodeError = Allocator.Error || error{GiveUp};

    /// What std's decoder is given for every scalar (`parseOnePass`'s options).
    const options: std.json.ParseOptions = .{
        .ignore_unknown_fields = true,
        .allocate = .alloc_if_needed,
        .max_value_len = std.math.maxInt(usize),
    };

    fn deinit(c: *Compiled) void {
        c.limit.frames.deinit(c.limit.gpa);
        c.scanner.deinit();
    }

    fn peek(c: *Compiled) DecodeError!std.json.TokenType {
        return c.scanner.peekNextTokenType() catch error.GiveUp;
    }

    fn next(c: *Compiled) DecodeError!std.json.Token {
        return c.scanner.next() catch |err| if (err == error.OutOfMemory) error.OutOfMemory else error.GiveUp;
    }

    // The walker's limit hooks (`Walker.limitBegin` ..), here unconditional.
    fn limitBegin(c: *Compiled) DecodeError!void {
        var is_value: bool = undefined;
        if (try c.limit.begin(&is_value) != null) return error.GiveUp;
    }

    fn limitEnter(c: *Compiled, kind: ContainerKind) DecodeError!void {
        if (try c.limit.enter(kind) != null) return error.GiveUp;
    }

    fn limitClose(c: *Compiled) void {
        _ = c.limit.frames.pop();
        c.limit.complete();
    }

    fn value(c: *Compiled, comptime T: type, seg: ?*Seg, comptime actives: []const CActive) DecodeError!T {
        if (comptime scalarType(T)) return c.scalar(T, seg, actives);
        switch (@typeInfo(T)) {
            .optional => |o| {
                if (try c.peek() == .null) {
                    _ = try c.scalar(?void, seg, actives);
                    return null;
                }
                return try c.value(o.child, seg, actives);
            },
            .@"struct" => return c.object(T, seg, actives),
            .pointer => |p| return c.array(p.child, seg, actives),
            else => comptime unreachable, // see `compiles`
        }
    }

    /// `Walker.check` on a comptime rule.
    inline fn check(c: *Compiled, seg: ?*Seg, v: Value, comptime a: CActive) Allocator.Error!void {
        const w = c.w;
        w.use(a.pass);
        if (w.b.full()) return;
        const mark = w.b.list.items.len;
        try @call(.always_inline, checkRuleBody, .{ w.b, "", v, a.rule });
        if (w.b.list.items.len == mark) return;
        overrideSince(w.b, mark, a.rule, "");
        const p = try w.path(seg);
        for (w.b.list.items[mark..]) |*e| e.path = p;
    }

    /// One scalar: the walker's checks on it, then std's decoding of it.
    fn scalar(c: *Compiled, comptime T: type, seg: ?*Seg, comptime actives: []const CActive) DecodeError!T {
        switch (try c.peek()) {
            .object_begin, .array_begin => return error.GiveUp, // the type holds no container
            else => {},
        }
        const token = c.scanner.nextAllocMax(c.arena, .alloc_if_needed, c.scanner.input.len) catch |err|
            return if (err == error.OutOfMemory) error.OutOfMemory else error.GiveUp;
        try c.limitBegin();
        const v: Value = switch (token) {
            .string, .allocated_string => |s| .{ .string = s },
            .number, .allocated_number => |n| Value.parseFromNumberSlice(n),
            .true => .{ .bool = true },
            .false => .{ .bool = false },
            .null => .null,
            else => unreachable, // `nextAllocMax` gives whole scalars
        };
        inline for (actives) |a| try c.check(seg, v, a);
        c.limit.complete();
        if (T == ?void) {
            return null; // a null for an optional container
        } else {
            var src: OneToken = .{ .token = token };
            return std.json.innerParse(T, c.arena, &src, options) catch |err|
                if (err == error.OutOfMemory) error.OutOfMemory else error.GiveUp;
        }
    }

    /// `Walker.open`/`key`/`closeObject` over a struct, and std's struct
    /// decoding (`ignore_unknown_fields`, defaults, a missing member without
    /// one gives up as std's `MissingField` does).
    fn object(c: *Compiled, comptime T: type, seg: ?*Seg, comptime actives: []const CActive) DecodeError!T {
        if (try c.next() != .object_begin) return error.GiveUp;
        try c.limitEnter(.object);
        inline for (actives) |a| _ = try c.w.gate(seg, .{ .rule = a.rule, .pass = a.pass }, .object);
        const sets = comptime objectSets(actives);
        const info = @typeInfo(T).@"struct";
        var r: T = undefined;
        var seen: [info.field_names.len]bool = @splat(false);
        // Keys no member has: kept to refuse a repeated one, as the walker
        // refuses every duplicate (std's decoder skips unknown keys unchecked).
        var unknown: [16][]const u8 = undefined;
        var n_unknown: usize = 0;
        while (true) {
            const key = switch (try c.next()) {
                .object_end => break,
                .string => |k| k,
                else => return error.GiveUp, // an escaped key comes in parts
            };
            try c.limitBegin();
            inline for (info.field_names, info.field_types, 0..) |name, FT, i| {
                if (std.mem.eql(u8, name, key)) {
                    if (seen[i]) return error.GiveUp;
                    seen[i] = true;
                    var child: Seg = .{ .parent = seg, .field = name };
                    @field(r, name) = try c.value(FT, &child, comptime memberActives(sets, name));
                    break;
                }
            } else {
                for (unknown[0..n_unknown]) |u| if (std.mem.eql(u8, u, key)) return error.GiveUp;
                if (n_unknown == unknown.len) return error.GiveUp;
                unknown[n_unknown] = key;
                n_unknown += 1;
                try c.skip();
            }
        }
        inline for (sets) |set| {
            inline for (set.rules) |rule| {
                if (rule.required and !seen[comptime memberIndex(T, rule.field).?]) {
                    c.w.use(set.pass);
                    if (!c.w.b.full()) {
                        var missing: Seg = .{ .parent = seg, .field = rule.field };
                        try appendMissing(c.w.b, try c.w.path(&missing), &rule);
                    }
                }
            }
        }
        inline for (info.field_names, info.field_types, info.field_attrs, 0..) |name, FT, fa, i| {
            if (!seen[i]) @field(r, name) = fa.defaultValue(FT) orelse return error.GiveUp;
        }
        c.limitClose();
        return r;
    }

    /// `Walker.open`/`closeArray` over a slice, and std's slice decoding.
    fn array(c: *Compiled, comptime E: type, seg: ?*Seg, comptime actives: []const CActive) DecodeError![]E {
        if (try c.next() != .array_begin) return error.GiveUp;
        try c.limitEnter(.array);
        inline for (actives) |a| _ = try c.w.gate(seg, .{ .rule = a.rule, .pass = a.pass }, .array);
        var list: std.array_list.Managed(E) = .init(c.arena);
        while (try c.peek() != .array_end) {
            var child: Seg = .{ .parent = seg, .index = list.items.len, .is_index = true };
            try list.ensureUnusedCapacity(1);
            list.appendAssumeCapacity(try c.value(E, &child, comptime itemActives(actives)));
        }
        _ = try c.next();
        const count = list.items.len;
        inline for (comptime arrayGated(actives)) |a| {
            c.w.use(a.pass);
            if (!c.w.b.full()) {
                const first = c.w.b.list.items.len;
                if (a.rule.min_len) |m| if (count < m)
                    try c.w.b.appendBound(try c.w.path(seg), "too_short", "Array should have at least {d} items", m);
                if (a.rule.max_len) |m| if (count > m)
                    try c.w.b.appendBound(try c.w.path(seg), "too_long", "Array should have at most {d} items", m);
                if (c.w.b.list.items.len != first) overrideSince(c.w.b, first, a.rule, try c.w.path(seg));
            }
        }
        c.limitClose();
        return list.toOwnedSlice();
    }

    /// Skip an unknown member's value with the walker's bookkeeping: the
    /// limits, and a duplicate key at any depth inside it gives up.
    fn skip(c: *Compiled) DecodeError!void {
        var keys: [32][]const u8 = undefined;
        var n_keys: usize = 0;
        // Per open container: where its keys start (objects), or none.
        var marks: [16]?usize = undefined;
        var depth: usize = 0;
        while (true) {
            // Whole tokens, as the walker gets them: an escaped string is
            // one `allocated_string` (in `scratch`, freed at once) instead
            // of a run of partials.
            const token = c.scanner.nextAllocMax(c.scratch, .alloc_if_needed, c.scanner.input.len) catch |err|
                return if (err == error.OutOfMemory) error.OutOfMemory else error.GiveUp;
            defer freeToken(c.scratch, token);
            switch (token) {
                .object_begin, .array_begin => {
                    try c.limitEnter(if (token == .object_begin) .object else .array);
                    if (depth == marks.len) return error.GiveUp;
                    marks[depth] = if (token == .object_begin) n_keys else null;
                    depth += 1;
                },
                .object_end, .array_end => {
                    depth -= 1;
                    if (marks[depth]) |m| n_keys = m;
                    c.limitClose();
                },
                .string, .allocated_string => |s| {
                    var is_value: bool = undefined;
                    if (try c.limit.begin(&is_value) != null) return error.GiveUp;
                    if (is_value) {
                        c.limit.complete();
                    } else {
                        if (token == .allocated_string) return error.GiveUp; // a key that would have to outlive its token
                        const from = marks[depth - 1].?;
                        for (keys[from..n_keys]) |k| if (std.mem.eql(u8, k, s)) return error.GiveUp;
                        if (n_keys == keys.len) return error.GiveUp;
                        keys[n_keys] = s;
                        n_keys += 1;
                    }
                },
                .number, .allocated_number, .true, .false, .null => {
                    try c.limitBegin();
                    c.limit.complete();
                },
                else => unreachable, // whole tokens only
            }
            if (depth == 0) return;
        }
    }
};

/// The one-token source `Compiled.scalar` hands std's decoder: the scalar it
/// has already read, as the scanner would give it.
const OneToken = struct {
    token: ?std.json.Token,

    pub const NextError = std.json.Scanner.NextError;
    pub const PeekError = std.json.Scanner.PeekError;
    pub const AllocError = std.json.Scanner.AllocError;

    /// Never an `allocated_*` variant: the decoder would free it, and the
    /// value may keep it.
    fn take(s: *OneToken) std.json.Token {
        const t = s.token.?;
        s.token = null;
        return switch (t) {
            .allocated_string => |x| .{ .string = x },
            .allocated_number => |x| .{ .number = x },
            else => t,
        };
    }

    pub fn peekNextTokenType(s: *OneToken) PeekError!std.json.TokenType {
        return switch (s.token.?) {
            .string, .allocated_string => .string,
            .number, .allocated_number => .number,
            .true => .true,
            .false => .false,
            .null => .null,
            else => unreachable,
        };
    }

    pub fn next(s: *OneToken) NextError!std.json.Token {
        return s.take();
    }

    pub fn nextAllocMax(s: *OneToken, _: Allocator, _: std.json.AllocWhen, _: usize) AllocError!std.json.Token {
        return s.take();
    }
};

/// `validateJsonLimited` without the value tree (see `parseIntoLeaky`). Any
/// allocator; every temporary is freed before return, and the Report owns
/// what it keeps. Errors come in document order.
pub fn validateJsonStreaming(gpa: Allocator, body: []const u8, schema: []const Rule, limits: Limits) Allocator.Error!Report {
    return streamValidate(gpa, body, objectRoot(schema), &.{}, limits);
}

/// `validateJsonLimited` for a document whose ROOT is described by one rule:
/// a batch endpoint's array (`.{ .field = "", .kind = .array, .items = &item }`,
/// errors at `[2].email`), an object (`.fields`), or a bare scalar. A root of
/// the wrong type is one `<kind>_type` error at path "". Limits apply as
/// everywhere. `root.field` and `root.required` mean nothing for a root.
pub fn validateJsonRoot(gpa: Allocator, body: []const u8, root: *const Rule, limits: Limits) Allocator.Error!Report {
    if (try jsonLimitError(gpa, body, limits)) |e| return singleErrorReport(gpa, e);
    var parsed = std.json.parseFromSlice(Value, gpa, body, .{}) catch |err| switch (err) {
        error.OutOfMemory => return error.OutOfMemory,
        else => return jsonInvalidReport(gpa, err),
    };
    defer parsed.deinit();
    var b = Builder.initLimited(gpa, limits);
    errdefer b.abort();
    try checkRoot(&b, root, parsed.value);
    return b.finish();
}

/// `validateJsonRoot` without the value tree (the streaming path of
/// `validateJsonStreaming`, same errors, document order).
pub fn validateJsonRootStreaming(gpa: Allocator, body: []const u8, root: *const Rule, limits: Limits) Allocator.Error!Report {
    return streamValidate(gpa, body, root.*, &.{}, limits);
}

/// A root that is an object keeps `checkValue`'s behaviour (and message) for
/// a document that is not one; every other root goes through `checkRule`.
fn checkRoot(b: *Builder, root: *const Rule, v: Value) Allocator.Error!void {
    if (root.kind == .object and !root.allow_null and root.custom == null) {
        const fields: []const Rule = root.fields orelse &.{};
        return checkValue(b, "", v, fields);
    }
    return checkRule(b, "", v, root);
}

fn objectRoot(rules: []const Rule) Rule {
    return .{ .field = "", .kind = .object, .fields = rules };
}

/// Validate `body` against `schema` and, as a second rule set over the same
/// document, `extra` (a typed `T.validate_rules`), deduplicating the second
/// set's (path, code) pairs against the first -- the `parseIntoLimited`
/// double-pass, done in one walk.
fn streamValidate(gpa: Allocator, body: []const u8, root: Rule, extra: []const Rule, limits: Limits) Allocator.Error!Report {
    if (try jsonLimitError(gpa, body, limits)) |e| return singleErrorReport(gpa, e);

    // No `errdefer` over the builder: the json_invalid branch below aborts it
    // and then allocates again, and an armed errdefer would free it twice on
    // that allocation's failure (the bug fixed in `parseIntoLimited`).
    var b = Builder.initLimited(gpa, limits);
    const bad_json = walkDocument(&b, gpa, body, root, extra) catch |err| {
        b.abort();
        return err;
    };
    if (bad_json) |err| {
        b.abort();
        return jsonInvalidReport(gpa, err);
    }
    return b.finish();
}

/// Walk the whole document into `b`. Returns the error a tree parse would
/// have failed with (syntax, truncation, duplicate key) -- the caller turns
/// it into json_invalid and drops whatever validation errors were found --
/// or null. Only `OutOfMemory` propagates.
fn walkDocument(b: *Builder, gpa: Allocator, body: []const u8, root: Rule, extra: []const Rule) Allocator.Error!?anyerror {
    var scanner = std.json.Scanner.initCompleteInput(gpa, body);
    defer scanner.deinit();
    // The walker's frames and key copies: a stack buffer first, as the
    // recursion's locals were.
    var scratch_buf: [1024]u8 align(16) = undefined; // 0.17: `stackFallback` is `BufferFirstAllocator`; aligned so the fit does not depend on the frame address
    var fallback = std.heap.BufferFirstAllocator.init(&scratch_buf, gpa);
    var w: Walker = undefined;
    w.startRoot(fallback.allocator(), body.len, b, root, extra, null);
    defer w.deinit();
    while (true) {
        // A non-OOM error here is the document's, not ours: it is the VALUE
        // this function returns, hence the `@as` -- a bare `return err` would
        // raise it.
        const token = scanner.nextAllocMax(gpa, .alloc_if_needed, body.len) catch |err| switch (err) {
            error.OutOfMemory => return error.OutOfMemory,
            else => return @as(?anyerror, err),
        };
        if (token == .end_of_document) break;
        defer freeToken(gpa, token);
        w.feed(token) catch |err| switch (err) {
            error.OutOfMemory => return error.OutOfMemory,
            error.DuplicateField => return @as(?anyerror, error.DuplicateField),
            error.LimitExceeded => unreachable, // no inline limits on this path
        };
    }
    try w.finish();
    return null;
}

fn freeToken(gpa: Allocator, token: std.json.Token) void {
    switch (token) {
        .allocated_string, .allocated_number => |s| gpa.free(s),
        else => {},
    }
}

/// One rule applying to the value being walked, and which rule set it came
/// from (0 = the schema, 1 = `T.validate_rules`).
const Active = struct { rule: *const Rule, pass: u1 };

/// A node's place in the document, as a chain up to the root. Rendered to the
/// report's path syntax ("a.b", "a[2].c") only when an error needs it.
const Seg = struct {
    parent: ?*Seg,
    /// A rule's `field` string (schema memory, so a rendered path may borrow
    /// it), or unused for an array item.
    field: []const u8 = "",
    index: usize = 0,
    is_index: bool = false,
    rendered: ?[]const u8 = null,
};

/// The streaming validator, push-shaped: `feed` it every token of one
/// document in order -- whole tokens, strings and numbers as `nextAllocMax`
/// gives them, never `partial_*` -- then `finish`. Push rather than pull so
/// that something else can drive the scanner: `parseIntoLeaky` lets
/// `std.json`'s typed decoder pull the tokens and hands each one here on the
/// way (`TokenTap`), which is what makes the typed path one pass. The
/// recursion a pull walker would use is an explicit stack of `Frame`s, heap
/// allocated one per depth and kept for reuse, so the `Seg` a child points
/// at never moves.
///
/// Rules and reporting are the pull walker's that this replaced, unchanged:
/// a scalar is a one-node `Value` checked by `checkRule`; containers are
/// walked in place (`required` at object end, lengths at array end); a
/// container under a `custom` rule is materialized (that subtree only) and
/// checked whole; duplicate keys are refused at every depth after their
/// value, as the tree parser refuses them.
const Walker = struct {
    /// Walker-internal memory: frames, key copies, materialized subtrees.
    gpa: Allocator,
    body_len: usize,
    b: *Builder,
    /// The list of the rule set NOT currently in `b.list` (see `use`).
    other: std.ArrayList(Error) = .empty,
    current: u1 = 0,
    /// Keys of every object currently open, innermost last -- the duplicate
    /// check. `owned` keys were copied into `gpa` and are freed when their
    /// object closes.
    keys: std.ArrayList(Key) = .empty,
    /// Structural limits checked on the way (the one-pass typed path). Null
    /// when the caller ran `jsonLimitError` first.
    limit: ?LimitScan = null,
    frames: std.ArrayList(*Frame) = .empty,
    depth: usize = 0,
    roots: [2]Rule = undefined,
    actives: [2]Active = undefined,
    root_active: []const Active = &.{},
    /// The root value is complete.
    done: bool = false,
    mat: Mat = .{},

    const Key = struct { name: []const u8, owned: bool };

    const WalkError = Allocator.Error || error{
        DuplicateField,
        /// A structural limit (see `limit`); the caller reports it.
        LimitExceeded,
    };

    const Fields = struct { rules: []const Rule, pass: u1, seen: std.ArrayList(bool) = .empty };

    /// One captured member: `slot` is what its value was. A string or a
    /// number's text is copied into `owned` -- the token it came from is
    /// freed right after `feed`.
    const Cap = struct { name: []const u8, slot: CrossSlot = .absent, owned: ?[]u8 = null };

    /// `CrossSlot` lookup over an object's captured members.
    const CapLookup = struct {
        caps: []const Cap,

        fn get(l: CapLookup, name: []const u8) CrossSlot {
            for (l.caps) |c| if (std.mem.eql(u8, c.name, name)) return c.slot;
            return .absent;
        }
    };

    const Frame = struct {
        kind: ContainerKind,
        /// This container's place (null = the root). Points into the parent
        /// frame's `child`, which stays put while this frame lives.
        seg: ?*Seg,
        /// Objects: one entry per rule that passed the gate and has fields.
        sets: std.ArrayList(Fields) = .empty,
        sets_len: usize = 0,
        /// Objects: `keys` length when this object opened.
        key_mark: usize = 0,
        /// Objects: the next token is a key; else that key's value.
        expect_key: bool = true,
        /// Objects: the key just read repeats one of this object's.
        dup: bool = false,
        /// Objects past `key_set_from` keys: this object's keys, so a
        /// duplicate check is one lookup, not a scan of every key before.
        key_set: std.StringHashMapUnmanaged(void) = .empty,
        /// Arrays: the rules that passed the gate (lengths are settled at the end).
        gated: std.ArrayList(Active) = .empty,
        /// The rules for the value at the current position: the matched
        /// fields' rules, or the array's `items` rules.
        children: std.ArrayList(Active) = .empty,
        count: usize = 0,
        /// The current child's place.
        child: Seg = .{ .parent = null },
        /// Objects: the members cross-field rules look at (`Rule.cross`),
        /// captured as they go by, and which of them the value now being
        /// read belongs to.
        caps: std.ArrayList(Cap) = .empty,
        cap_idx: ?usize = null,

        fn fieldSets(f: *Frame) []Fields {
            return f.sets.items[0..f.sets_len];
        }
    };

    /// A subtree some rule needs as a `Value` (its `custom` predicate), being
    /// built from the tokens as they arrive.
    const Mat = struct {
        arena: ?std.heap.ArenaAllocator = null,
        /// Open containers, innermost last; `key` is an object's pending key.
        stack: std.ArrayList(struct { v: Value, key: ?[]const u8 = null }) = .empty,
        seg: ?*Seg = null,
        active: []const Active = &.{},
    };

    /// In place: `actives` points at `roots`.
    /// `root` is the rule the document root is held to (an object rule for
    /// the schema, or an array of objects, say); `extra` is a second rule set
    /// for an OBJECT root.
    fn startRoot(w: *Walker, gpa: Allocator, body_len: usize, b: *Builder, root: Rule, extra: []const Rule, limits: ?Limits) void {
        w.* = .{ .gpa = gpa, .body_len = body_len, .b = b };
        if (limits) |l| w.limit = .{ .gpa = gpa, .limits = l, .frames = .empty };
        // The document root is held to an implicit `.object` rule per rule
        // set, which is `checkValue`'s root behaviour: a non-object root is
        // one `object_type` error at path "".
        w.roots = .{ root, objectRoot(extra) };
        w.actives = .{ .{ .rule = &w.roots[0], .pass = 0 }, .{ .rule = &w.roots[1], .pass = 1 } };
        w.root_active = if (extra.len == 0) w.actives[0..1] else w.actives[0..2];
    }

    fn deinit(w: *Walker) void {
        w.freeKeysFrom(0);
        w.keys.deinit(w.gpa);
        for (w.frames.items) |f| {
            w.capsClear(f);
            f.caps.deinit(w.gpa);
            for (f.sets.items) |*s| s.seen.deinit(w.gpa);
            f.sets.deinit(w.gpa);
            f.gated.deinit(w.gpa);
            f.children.deinit(w.gpa);
            f.key_set.deinit(w.gpa);
            w.gpa.destroy(f);
        }
        w.frames.deinit(w.gpa);
        w.matReset();
        w.mat.stack.deinit(w.gpa);
        if (w.limit) |*l| l.frames.deinit(w.gpa);
    }

    /// Free what the captured members own, and forget them.
    fn capsClear(w: *Walker, f: *Frame) void {
        for (f.caps.items) |c| if (c.owned) |o| w.gpa.free(o);
        f.caps.clearRetainingCapacity();
        f.cap_idx = null;
    }

    /// Capture the members `rules`' cross-field entries look at: each such
    /// rule's own field and every sibling it names.
    fn addCaps(w: *Walker, f: *Frame, rules: []const Rule) Allocator.Error!void {
        for (rules) |*r| {
            if (r.cross.len == 0) continue;
            try w.addCap(f, r.field);
            for (r.cross) |c| try w.addCap(f, c.other);
        }
    }

    fn addCap(w: *Walker, f: *Frame, name: []const u8) Allocator.Error!void {
        for (f.caps.items) |c| if (std.mem.eql(u8, c.name, name)) return;
        try f.caps.append(w.gpa, .{ .name = name });
    }

    /// The value just read for captured member `ci`.
    fn capture(w: *Walker, f: *Frame, ci: usize, v: Value) Allocator.Error!void {
        const c = &f.caps.items[ci];
        if (c.owned) |o| w.gpa.free(o);
        c.owned = null;
        switch (v) {
            .string => |s| {
                const d = try w.gpa.dupe(u8, s);
                c.owned = d;
                c.slot = .{ .scalar = .{ .string = d } };
            },
            .number_string => |s| {
                const d = try w.gpa.dupe(u8, s);
                c.owned = d;
                c.slot = .{ .scalar = .{ .number_string = d } };
            },
            else => c.slot = .{ .scalar = v },
        }
    }

    /// A container is the value of captured member `ci`.
    fn captureContainer(f: *Frame, ci: usize) void {
        const c = &f.caps.items[ci];
        c.slot = .container;
    }

    /// Merge the second rule set's errors after the first's, minus the pairs
    /// the first already reported.
    fn finish(w: *Walker) Allocator.Error!void {
        std.debug.assert(w.done);
        w.use(0);
        const first_len = w.b.list.items.len;
        for (w.other.items) |e| {
            if (w.b.full()) break;
            try w.b.list.append(w.b.a(), e);
        }
        w.b.dedupeFrom(first_len);
    }

    fn freeKeysFrom(w: *Walker, mark: usize) void {
        var i = w.keys.items.len;
        while (i > mark) {
            i -= 1;
            const k = w.keys.items[i];
            if (k.owned) w.gpa.free(k.name);
        }
        w.keys.shrinkRetainingCapacity(mark);
    }

    /// Point `b.list` at rule set `pass`'s error list. Both lists allocate
    /// from `b`'s arena, so either can end up in the Report.
    fn use(w: *Walker, pass: u1) void {
        if (w.current == pass) return;
        std.mem.swap(std.ArrayList(Error), &w.b.list, &w.other);
        w.current = pass;
    }

    fn path(w: *Walker, seg: ?*Seg) Allocator.Error![]const u8 {
        const node = seg orelse return "";
        if (node.rendered) |r| return r;
        const r = if (node.parent) |p| blk: {
            const prefix = try w.path(p);
            break :blk if (node.is_index)
                try w.b.a().print("{s}[{d}]", .{ prefix, node.index })
            else if (prefix.len == 0)
                node.field
            else
                try w.b.a().print("{s}.{s}", .{ prefix, node.field });
        } else if (node.is_index)
            try w.b.a().print("[{d}]", .{node.index})
        else
            node.field;
        node.rendered = r;
        return r;
    }

    /// Run `checkRule` for a value it can see whole. The path is rendered
    /// only if the rule reported something: `checkRule` is given a
    /// placeholder, and the entries it appended are repointed afterwards.
    /// A container's rule recurses with its path, so it gets the real one.
    fn check(w: *Walker, seg: ?*Seg, v: Value, a: Active) Allocator.Error!void {
        w.use(a.pass);
        if (w.b.full()) return;
        if (v == .array or v == .object) return checkRule(w.b, try w.path(seg), v, a.rule);
        const mark = w.b.list.items.len;
        try checkRule(w.b, "", v, a.rule);
        if (w.b.list.items.len == mark) return;
        const p = try w.path(seg);
        for (w.b.list.items[mark..]) |*e| e.path = p;
    }

    /// The container type gate of `checkRule`, for rule `a` and a container
    /// of `kind` (.array / .object): true when the rule's constraints apply.
    fn gate(w: *Walker, seg: ?*Seg, a: Active, kind: Kind) Allocator.Error!bool {
        if (a.rule.kind == .any) {
            // A container is not a string: `checkRule`'s `checkNotAString`.
            if (constrainsNonStrings(a.rule)) {
                w.use(a.pass);
                if (!w.b.full()) {
                    const p = try w.path(seg);
                    const first = w.b.list.items.len;
                    try checkNotAString(w.b, p, a.rule);
                    overrideSince(w.b, first, a.rule, p);
                }
            }
            return true;
        }
        if (a.rule.kind == kind) return true;
        w.use(a.pass);
        if (!w.b.full()) {
            const p = try w.path(seg);
            const first = w.b.list.items.len;
            try appendTypeError(w.b, p, a.rule.kind);
            overrideSince(w.b, first, a.rule, p);
        }
        return false;
    }

    fn top(w: *Walker) ?*Frame {
        return if (w.depth == 0) null else w.frames.items[w.depth - 1];
    }

    // ── limits, when checked on the way ────────────────────────────────────

    fn limitBegin(w: *Walker) WalkError!void {
        const l = &(w.limit orelse return);
        var is_value: bool = undefined;
        if (try l.begin(&is_value) != null) return error.LimitExceeded;
    }

    fn limitEnter(w: *Walker, kind: ContainerKind) WalkError!void {
        const l = &(w.limit orelse return);
        if (try l.enter(kind) != null) return error.LimitExceeded;
    }

    fn limitClose(w: *Walker) void {
        const l = &(w.limit orelse return);
        _ = l.frames.pop();
        l.complete();
    }

    fn limitComplete(w: *Walker) void {
        if (w.limit) |*l| l.complete();
    }

    // ── the push interface ─────────────────────────────────────────────────

    fn feed(w: *Walker, token: std.json.Token) WalkError!void {
        std.debug.assert(!w.done);
        if (w.mat.arena != null) return w.matFeed(token);
        if (w.top()) |f| switch (f.kind) {
            .object => if (f.expect_key) switch (token) {
                .object_end => return w.closeObject(f),
                .string => |k| return w.key(f, k, false),
                .allocated_string => |k| return w.key(f, k, true),
                else => unreachable, // the scanner only yields a key here
            },
            .array => if (token == .array_end) return w.closeArray(f),
        };

        // A value, at the current position.
        var seg: ?*Seg = null;
        var active: []const Active = w.root_active;
        if (w.top()) |f| {
            if (f.kind == .array) f.child = .{ .parent = f.seg, .index = f.count, .is_index = true };
            seg = &f.child;
            active = f.children.items;
        }
        switch (token) {
            .object_begin, .array_begin => {
                const kind: ContainerKind = if (token == .object_begin) .object else .array;
                try w.limitEnter(kind);
                if (w.top()) |f| if (f.kind == .object) if (f.cap_idx) |ci| captureContainer(f, ci);
                for (active) |a| if (needsWholeContainer(a.rule)) return w.matBegin(seg, active, kind);
                return w.open(seg, active, kind);
            },
            else => {
                try w.limitBegin();
                const v: Value = switch (token) {
                    .string, .allocated_string => |s| .{ .string = s },
                    .number, .allocated_number => |n| Value.parseFromNumberSlice(n),
                    .true => .{ .bool = true },
                    .false => .{ .bool = false },
                    .null => .null,
                    else => unreachable, // whole tokens only; ends handled above
                };
                for (active) |a| try w.check(seg, v, a);
                if (w.top()) |f| if (f.kind == .object) if (f.cap_idx) |ci| try w.capture(f, ci, v);
                w.limitComplete();
                return w.afterValue();
            },
        }
    }

    /// A value just completed at the current position.
    fn afterValue(w: *Walker) WalkError!void {
        const f = w.top() orelse {
            w.done = true;
            return;
        };
        switch (f.kind) {
            .object => {
                // Reported after the value, as the tree parser does: an error
                // inside the duplicate's value wins over the duplicate itself.
                if (f.dup) return error.DuplicateField;
                f.cap_idx = null;
                f.expect_key = true;
            },
            .array => f.count += 1,
        }
    }

    fn open(w: *Walker, seg: ?*Seg, active: []const Active, kind: ContainerKind) WalkError!void {
        if (w.depth == w.frames.items.len) {
            const f = try w.gpa.create(Frame);
            f.* = .{ .kind = kind, .seg = null };
            w.frames.append(w.gpa, f) catch |err| {
                w.gpa.destroy(f);
                return err;
            };
        }
        const f = w.frames.items[w.depth];
        // Reused: keep the lists' capacity, reset everything else.
        f.kind = kind;
        f.seg = seg;
        f.sets_len = 0;
        f.gated.clearRetainingCapacity();
        f.children.clearRetainingCapacity();
        f.count = 0;
        f.expect_key = true;
        f.dup = false;
        f.key_mark = w.keys.items.len;
        f.key_set.clearRetainingCapacity();
        w.capsClear(f);
        w.depth += 1;
        switch (kind) {
            .object => for (active) |a| {
                if (!try w.gate(seg, a, .object)) continue;
                const rules = a.rule.fields orelse continue;
                if (f.sets_len == f.sets.items.len) try f.sets.append(w.gpa, .{ .rules = rules, .pass = a.pass });
                const set = &f.sets.items[f.sets_len];
                set.rules = rules;
                set.pass = a.pass;
                try set.seen.resize(w.gpa, rules.len);
                @memset(set.seen.items, false);
                f.sets_len += 1;
                try w.addCaps(f, rules);
            },
            .array => for (active) |a| {
                if (!try w.gate(seg, a, .array)) continue;
                try f.gated.append(w.gpa, a);
                if (a.rule.items) |r| try f.children.append(w.gpa, .{ .rule = r, .pass = a.pass });
            },
        }
    }

    /// Keys of one object after which duplicates are found by a set.
    const key_set_from = 32;

    fn key(w: *Walker, f: *Frame, name: []const u8, allocated: bool) WalkError!void {
        try w.limitBegin();
        // An allocated key belongs to whoever drives the scanner, and a
        // decoder frees an unknown field's name at once: keep a copy.
        const k: Key = if (allocated) .{ .name = try w.gpa.dupe(u8, name), .owned = true } else .{ .name = name, .owned = false };
        w.keys.append(w.gpa, k) catch |err| {
            if (k.owned) w.gpa.free(k.name);
            return err;
        };
        f.dup = false;
        // A scan while the object is small; past `key_set_from` keys a set,
        // or one object of N keys cost N²/2 comparisons -- seconds of CPU at
        // a raised `max_object_members` (review M7). The tree
        // path's ObjectMap was never quadratic.
        const before = w.keys.items[f.key_mark .. w.keys.items.len - 1];
        if (before.len < key_set_from) {
            for (before) |prev| {
                if (std.mem.eql(u8, prev.name, k.name)) f.dup = true;
            }
        } else {
            if (f.key_set.count() == 0) for (before) |prev| try f.key_set.put(w.gpa, prev.name, {});
            if ((try f.key_set.getOrPut(w.gpa, k.name)).found_existing) f.dup = true;
        }
        f.children.clearRetainingCapacity();
        f.child = .{ .parent = f.seg };
        for (f.fieldSets()) |*set| {
            for (set.rules, set.seen.items) |*r, *seen| {
                if (!std.mem.eql(u8, r.field, k.name)) continue;
                seen.* = true;
                f.child.field = r.field;
                try f.children.append(w.gpa, .{ .rule = r, .pass = set.pass });
            }
        }
        f.cap_idx = null;
        for (f.caps.items, 0..) |c, i| {
            if (std.mem.eql(u8, c.name, k.name)) f.cap_idx = i;
        }
        f.expect_key = false;
    }

    fn closeObject(w: *Walker, f: *Frame) WalkError!void {
        for (f.fieldSets()) |set| {
            for (set.rules, set.seen.items) |r, seen| {
                if (seen or !r.required) continue;
                w.use(set.pass);
                if (w.b.full()) continue;
                var missing: Seg = .{ .parent = f.seg, .field = r.field };
                try appendMissing(w.b, try w.path(&missing), &r);
            }
        }
        // Cross-field rules, now that every member has been seen. The path
        // is rendered only if one of them reported.
        for (f.fieldSets()) |set| {
            for (set.rules) |*r| {
                if (r.cross.len == 0) continue;
                w.use(set.pass);
                if (w.b.full()) continue;
                const look: CapLookup = .{ .caps = f.caps.items };
                const mark = w.b.list.items.len;
                try checkCross(w.b, "", r, look.get(r.field), look);
                if (w.b.list.items.len == mark) continue;
                overrideSince(w.b, mark, r, "");
                var self_seg: Seg = .{ .parent = f.seg, .field = r.field };
                const p = try w.path(&self_seg);
                for (w.b.list.items[mark..]) |*e| e.path = p;
            }
        }
        w.capsClear(f);
        w.freeKeysFrom(f.key_mark);
        w.depth -= 1;
        w.limitClose();
        return w.afterValue();
    }

    fn closeArray(w: *Walker, f: *Frame) WalkError!void {
        for (f.gated.items) |a| {
            w.use(a.pass);
            if (w.b.full()) continue;
            const first = w.b.list.items.len;
            if (a.rule.min_len) |m| if (f.count < m)
                try w.b.appendBound(try w.path(f.seg), "too_short", "Array should have at least {d} items", m);
            if (a.rule.max_len) |m| if (f.count > m)
                try w.b.appendBound(try w.path(f.seg), "too_long", "Array should have at most {d} items", m);
            if (w.b.list.items.len != first) overrideSince(w.b, first, a.rule, try w.path(f.seg));
        }
        w.depth -= 1;
        w.limitClose();
        return w.afterValue();
    }

    // ── materialized subtrees ──────────────────────────────────────────────

    fn matBegin(w: *Walker, seg: ?*Seg, active: []const Active, kind: ContainerKind) WalkError!void {
        w.mat.arena = std.heap.ArenaAllocator.init(w.gpa);
        w.mat.seg = seg;
        w.mat.active = active;
        return w.matOpen(kind);
    }

    fn matReset(w: *Walker) void {
        if (w.mat.arena) |*a| a.deinit();
        w.mat.arena = null;
        w.mat.stack.clearRetainingCapacity();
    }

    fn matOpen(w: *Walker, kind: ContainerKind) WalkError!void {
        const a = w.mat.arena.?.allocator();
        const v: Value = switch (kind) {
            .object => .{ .object = .empty },
            .array => .{ .array = .init(a) },
        };
        try w.mat.stack.append(w.gpa, .{ .v = v });
    }

    /// `Value.jsonParse` with `.alloc_always`, one token at a time: strings
    /// and number texts are copied, a duplicate key fails once its value is
    /// complete.
    fn matFeed(w: *Walker, token: std.json.Token) WalkError!void {
        const a = w.mat.arena.?.allocator();
        const t = &w.mat.stack.items[w.mat.stack.items.len - 1];
        if (t.v == .object and t.key == null) {
            switch (token) {
                .object_end => return w.matClose(),
                .string, .allocated_string => |k| {
                    try w.limitBegin();
                    t.key = try a.dupe(u8, k);
                    return;
                },
                else => unreachable,
            }
        }
        if (t.v == .array and token == .array_end) return w.matClose();
        switch (token) {
            .object_begin => {
                try w.limitEnter(.object);
                return w.matOpen(.object);
            },
            .array_begin => {
                try w.limitEnter(.array);
                return w.matOpen(.array);
            },
            else => {
                try w.limitBegin();
                const v: Value = switch (token) {
                    .string, .allocated_string => |s| .{ .string = try a.dupe(u8, s) },
                    .number, .allocated_number => |n| Value.parseFromNumberSlice(try a.dupe(u8, n)),
                    .true => .{ .bool = true },
                    .false => .{ .bool = false },
                    .null => .null,
                    else => unreachable,
                };
                w.limitComplete();
                return w.matAttach(v);
            },
        }
    }

    fn matClose(w: *Walker) WalkError!void {
        const v = w.mat.stack.pop().?.v;
        w.limitClose();
        if (w.mat.stack.items.len != 0) return w.matAttach(v);
        // The subtree is whole: check it, then it is a value completed at
        // the position it started at.
        for (w.mat.active) |act| try w.check(w.mat.seg, v, act);
        w.matReset();
        return w.afterValue();
    }

    fn matAttach(w: *Walker, v: Value) WalkError!void {
        const t = &w.mat.stack.items[w.mat.stack.items.len - 1];
        switch (t.v) {
            .array => |*arr| try arr.append(v),
            .object => |*obj| {
                const gop = try obj.getOrPut(w.mat.arena.?.allocator(), t.key.?);
                if (gop.found_existing) return error.DuplicateField;
                gop.value_ptr.* = v;
                t.key = null;
            },
            else => unreachable,
        }
    }
};

/// The token source `parseIntoLeaky` hands `std.json`'s typed decoder: the
/// scanner's tokens, each also fed to a `Walker` on its way through, so that
/// validation and decoding share one tokenization. It answers every method
/// `std.json.parseFromTokenSourceLeaky` calls on a source. The walker gets
/// whole tokens only: where the decoder asks `next` for a string (a
/// fixed-size `[N]u8`), the whole string is read and fed, and handed over as
/// one `string` -- which that caller copies at once, before the next call
/// frees it -- where the scanner would have given a run of partials.
///
/// When the walker refuses the document (a duplicate key, a structural
/// limit), the decoder is stopped with `SyntaxError`; the caller then takes
/// the multi-pass path, which says exactly why.
const TokenTap = struct {
    scanner: std.json.Scanner,
    w: *Walker,
    /// Walker memory the last `next` handed out, freed on the next call.
    lent: ?[]const u8 = null,

    pub const NextError = std.json.Scanner.NextError;
    pub const PeekError = std.json.Scanner.PeekError;
    pub const AllocError = std.json.Scanner.AllocError;
    pub const SkipError = std.json.Scanner.SkipError;
    pub const AllocIntoArrayListError = std.json.Scanner.AllocIntoArrayListError;

    fn deinit(t: *TokenTap) void {
        t.giveBack();
        t.scanner.deinit();
    }

    fn giveBack(t: *TokenTap) void {
        if (t.lent) |l| t.w.gpa.free(l);
        t.lent = null;
    }

    fn tap(t: *TokenTap, token: std.json.Token) error{ SyntaxError, OutOfMemory }!void {
        if (token == .end_of_document) return;
        t.w.feed(token) catch |err| return if (err == error.OutOfMemory) error.OutOfMemory else error.SyntaxError;
    }

    pub fn peekNextTokenType(t: *TokenTap) PeekError!std.json.TokenType {
        return t.scanner.peekNextTokenType();
    }

    pub fn nextAllocMax(t: *TokenTap, allocator: Allocator, when: std.json.AllocWhen, max_value_len: usize) AllocError!std.json.Token {
        const token = try t.scanner.nextAllocMax(allocator, when, max_value_len);
        try t.tap(token);
        return token;
    }

    pub fn nextAlloc(t: *TokenTap, allocator: Allocator, when: std.json.AllocWhen) AllocError!std.json.Token {
        return t.nextAllocMax(allocator, when, std.json.default_max_value_len);
    }

    pub fn next(t: *TokenTap) NextError!std.json.Token {
        t.giveBack();
        switch (try t.scanner.peekNextTokenType()) {
            .string, .number => {
                const token = t.nextAllocMax(t.w.gpa, .alloc_if_needed, t.scanner.input.len) catch |err| switch (err) {
                    error.ValueTooLong => unreachable, // the max is the whole input
                    else => |e| return e,
                };
                switch (token) {
                    .allocated_string => |str| {
                        t.lent = str;
                        return .{ .string = str };
                    },
                    .allocated_number => |n| {
                        t.lent = n;
                        return .{ .number = n };
                    },
                    else => return token,
                }
            },
            else => {
                const token = try t.scanner.next();
                try t.tap(token);
                return token;
            },
        }
    }

    pub fn skipValue(t: *TokenTap) SkipError!void {
        var depth: usize = 0;
        while (true) {
            const token = t.nextAllocMax(t.w.gpa, .alloc_if_needed, t.scanner.input.len) catch |err| switch (err) {
                error.ValueTooLong => unreachable,
                else => |e| return e,
            };
            freeToken(t.w.gpa, token);
            switch (token) {
                .object_begin, .array_begin => depth += 1,
                .object_end, .array_end => depth -= 1,
                else => {},
            }
            if (depth == 0) return;
        }
    }

    pub fn allocNextIntoArrayList(t: *TokenTap, value_list: *std.array_list.Managed(u8), when: std.json.AllocWhen) AllocIntoArrayListError!?[]const u8 {
        return t.allocNextIntoArrayListMax(value_list, when, t.scanner.input.len);
    }

    /// What std's decoder calls for a sentinel-terminated slice field
    /// (`[:0]const u8`); without it such a `T` did not compile (review
    /// L10).
    pub fn allocNextIntoArrayListMax(t: *TokenTap, value_list: *std.array_list.Managed(u8), when: std.json.AllocWhen, max_value_len: usize) AllocIntoArrayListError!?[]const u8 {
        const token = try t.nextAllocMax(t.w.gpa, .alloc_if_needed, max_value_len);
        defer freeToken(t.w.gpa, token);
        const s = switch (token) {
            .string, .allocated_string => |s| s,
            else => return error.SyntaxError, // the decoder peeked a string
        };
        if (when == .alloc_if_needed and token == .string and value_list.items.len == 0) return s;
        try value_list.appendSlice(s);
        return null;
    }
};

// ── JSON Schema export ──────────────────────────────────────────────────────
//
// The rules as a JSON Schema 2020-12 document, for an API description
// (OpenAPI 3.1 embeds 2020-12 schemas as they are). Faithful where the two
// vocabularies meet, and they meet almost everywhere:
//
//  * `min_len`/`max_len` → `minLength`/`maxLength` on strings (both count
//    code points) and `minItems`/`maxItems` on arrays; a `.any` rule states
//    both, since each keyword applies only to its own type -- exactly how the
//    validator applies them;
//  * `.int` → `"integer"`, which in 2020-12 accepts `1.0` and an integer of
//    any size as the validator does;
//  * `allow_null` → a `["<type>", "null"]` type array, and null in the `enum`
//    when the rule names its values;
//  * `one_of` → `enum`, `pattern.literal` → `const` -- both refuse every
//    non-string, on `.any` too; `prefix`/`suffix`/`charset` → an anchored,
//    escaped ECMA-262 `pattern` (a `charset` is a class of code points);
//
// Checked, rule set by rule set, against python-jsonschema and ajv
// (`schema_oracle_test.zig`): the validator answers what its schema answers.
//  * `gt`/`lt` → `exclusiveMinimum`/`exclusiveMaximum`; `none_of` → `not` +
//    `enum`; `any_of` → `anyOf`; `omit_empty`/`omit_zero` → `anyOf` of the empty
//    values and the rest of the rule, under the rule's type plus null;
//  * `contains`/`contains_any` → an unanchored `pattern`; `excludes`,
//    `not_prefix`, `not_suffix` → `not` of a string `pattern`; `excludes_any` →
//    an anchored negated class; a negated pattern and each of `patterns` are
//    one `allOf` item;
//  * `format` → the 2020-12 format name (`uri-reference`, `date-time`, ...);
//  * two rules for one field in the same set → `allOf` of both.
//
// No 2020-12 keyword states a length in BYTES: `min_bytes`/`max_bytes` go out
// as the annotations `x-minBytes`/`x-maxBytes`, which a schema validator
// ignores, plus the code-point bounds they imply (at most N, at least
// ceil(N/4)) -- so a schema validator is looser there, never stricter. `ignore_case`
// lists go out as `x-oneOfIgnoreCase`/`x-noneOfIgnoreCase`, for the same reason
// and with the same effect. `Rule.code` and `Rule.message` are not in the schema.
// `custom` predicates are code and have no schema form at all; a
// field carrying one says so in `x-custom` (its error code).

/// The object schema a rule set describes: `{"type":"object","properties":
/// {...},"required":[...]}`.
pub fn writeJsonSchema(rules: []const Rule, w: *std.Io.Writer) std.Io.Writer.Error!void {
    var e: Export = .{ .s = .{ .writer = w } };
    e.scanFields(rules, 0);
    e.numberDefs();
    try schemaOfFields(&e, rules, true);
}

/// The schema of the typed body `T`: `rulesFor(T)`, and -- when `T` declares
/// `validate_rules` -- `allOf` of that and the extra set, which is what the
/// typed paths check.
pub fn writeJsonSchemaFor(comptime T: type, w: *std.Io.Writer) std.Io.Writer.Error!void {
    var e: Export = .{ .s = .{ .writer = w } };
    const s = &e.s;
    // An array root (`[]const Item`): `{"type":"array","items":{...}}`.
    if (comptime @typeInfo(T) != .@"struct") {
        const root = comptime rootRuleFor(T);
        e.scanRule(&root, 0);
        e.numberDefs();
        try writeRuleSchema(&e, &root);
    } else if (@hasDecl(T, "validate_rules")) {
        e.scanFields(comptime rulesFor(T), 0);
        e.scanFields(T.validate_rules, 0);
        e.numberDefs();
        try s.beginObject();
        try s.objectField("allOf");
        try s.beginArray();
        try schemaOfFields(&e, comptime rulesFor(T), true);
        try schemaOfFields(&e, T.validate_rules, false);
        try s.endArray();
        try endObjectWithDefs(&e);
    } else {
        e.scanFields(comptime rulesFor(T), 0);
        e.numberDefs();
        try schemaOfFields(&e, comptime rulesFor(T), true);
    }
}

/// The schema of a root described by one rule (see `validateJsonRoot`): an
/// array root is `{"type":"array","items":{...},"minItems":...}`.
pub fn writeJsonSchemaRoot(root: *const Rule, w: *std.Io.Writer) std.Io.Writer.Error!void {
    var e: Export = .{ .s = .{ .writer = w } };
    e.scanRule(root, 0);
    e.numberDefs();
    try writeRuleSchema(&e, root);
}

/// Most rules one export writes in full; past it, a rule is written as an
/// `x-truncated` stub, like a rule nested too deep. A rule reached along
/// more than one path is written once, under `$defs` (below), so only a rule
/// graph with this many DISTINCT rules reaches the bound (no-panic sweep GJ
/// F1 made the export exponential in the sharing depth; the `$defs` export
/// made it linear). Generous: a hand-written rule set is orders of magnitude
/// smaller.
pub const max_schema_rules = 65536;

// Shared sub-rules. A rule graph is a DAG (or has loops): one `Rule` reached
// along several paths -- the same `items` pointer, the same `fields` or
// `any_of` slice -- used to be written once per path. The export now scans the
// graph first (by `*const Rule` identity) and writes every rule that has
// children and is reached more than once ONCE, under `"$defs"` of the root
// object, as `"rule<N>"`; each place that reaches it holds
// `{"$ref":"#/$defs/rule<N>"}`. A loop (`.items = &self`) is a `$ref` to its
// own definition. A rule without children (a leaf) is cheap and stays inline.
// Same shape as pydantic, schemars and zod-to-json-schema for 2020-12: the
// definitions sit in `$defs` at the root and `$ref` is the JSON Pointer
// `#/$defs/<name>` (JSON Schema 2020-12 sections 8.2.4 and 8.2.3.1). The
// scan has a fixed capacity; rules past it are not tracked and written
// inline as before (still bounded by `max_schema_rules`).

const scan_cap = 1024;
const scan_slots = 2048;
const scan_depth = 1024;

/// One export's output, the shared-rule table and how many rules it has written.
const Export = struct {
    s: std.json.Stringify,
    rules: usize = 0,
    // Scan results. `order[i]` is the i-th distinct rule met, `refs[i]` how
    // many edges reach it, `def_no[i]` its number under `$defs` (0: inline).
    n: usize = 0,
    scanned: usize = 0,
    order: [scan_cap]*const Rule = undefined,
    refs: [scan_cap]u16 = undefined,
    def_no: [scan_cap]u16 = undefined,
    slots: [scan_slots]u16 = @splat(0), // index + 1 into `order`; 0 empty
    defs: u16 = 0,
    defs_done: bool = false,
    expanding: ?*const Rule = null,

    fn hashSlot(r: *const Rule) usize {
        const h = (@intFromPtr(r) >> 3) *% 0x9E3779B97F4A7C15;
        return @intCast((h >> 40) % scan_slots);
    }

    /// Index of `r` in `order`, or null when it is not tracked.
    fn find(e: *const Export, r: *const Rule) ?usize {
        var i = hashSlot(r);
        while (e.slots[i] != 0) : (i = (i + 1) % scan_slots) {
            if (e.order[e.slots[i] - 1] == r) return e.slots[i] - 1;
        }
        return null;
    }

    fn scanFields(e: *Export, rules: []const Rule, depth: usize) void {
        for (rules) |*r| e.scanRule(r, depth);
    }

    fn scanRule(e: *Export, r: *const Rule, depth: usize) void {
        if (depth >= scan_depth or e.scanned >= max_schema_rules) return;
        e.scanned += 1;
        if (e.find(r)) |i| {
            if (e.refs[i] < std.math.maxInt(u16)) e.refs[i] += 1;
            return;
        }
        if (e.n < scan_cap) {
            var i = hashSlot(r);
            while (e.slots[i] != 0) i = (i + 1) % scan_slots;
            e.order[e.n] = r;
            e.refs[e.n] = 1;
            e.slots[i] = @intCast(e.n + 1);
            e.n += 1;
        }
        // The children the writer reaches (see `writeRuleSchema`).
        for (r.any_of) |*alt| e.scanRule(alt, depth + 1);
        if (r.kind == .object or r.kind == .any) if (r.fields) |f| e.scanFields(f, depth + 1);
        if (r.kind == .array or r.kind == .any) if (r.items) |item| e.scanRule(item, depth + 1);
    }

    /// Number the tracked rules that are shared and have children.
    fn numberDefs(e: *Export) void {
        var k: u16 = 0;
        for (0..e.n) |i| {
            e.def_no[i] = 0;
            if (e.refs[i] >= 2 and hasChildren(e.order[i])) {
                k += 1;
                e.def_no[i] = k;
            }
        }
        e.defs = k;
    }
};

fn hasChildren(r: *const Rule) bool {
    if (r.any_of.len != 0) return true;
    if (r.kind == .object or r.kind == .any) if (r.fields) |f| if (f.len != 0) return true;
    if (r.kind == .array or r.kind == .any) if (r.items != null) return true;
    return false;
}

/// `endObject` of an object that may be the root of the document: the
/// root closes with `"$defs"` (the shared rules, each written in full) in it.
fn endObjectWithDefs(e: *Export) std.Io.Writer.Error!void {
    const s = &e.s;
    if (e.defs != 0 and !e.defs_done and s.indent_level == 1) {
        e.defs_done = true;
        try s.objectField("$defs");
        try s.beginObject();
        for (0..e.n) |i| {
            if (e.def_no[i] == 0) continue;
            var buf: [16]u8 = undefined;
            try s.objectField(std.fmt.bufPrint(&buf, "rule{d}", .{e.def_no[i]}) catch unreachable);
            e.expanding = e.order[i];
            try writeRuleSchema(e, e.order[i]);
        }
        try s.endObject();
    }
    try s.endObject();
}

fn schemaOfFields(e: *Export, rules: []const Rule, typed: bool) std.Io.Writer.Error!void {
    const s = &e.s;
    try s.beginObject();
    if (typed) {
        try s.objectField("type");
        try s.write("object");
    }
    try writeFieldsMembers(e, rules);
    try endObjectWithDefs(e);
}

/// `properties` and `required` for a rule set, into an object already open.
fn writeFieldsMembers(e: *Export, rules: []const Rule) std.Io.Writer.Error!void {
    const s = &e.s;
    if (rules.len == 0) return;
    try s.objectField("properties");
    try s.beginObject();
    for (rules, 0..) |*r, i| {
        if (firstIndexOf(rules, r.field) != i) continue; // grouped below
        try s.objectField(r.field);
        var count: usize = 0;
        for (rules) |o| {
            if (std.mem.eql(u8, o.field, r.field)) count += 1;
        }
        if (count == 1) {
            try writeRuleSchema(e, r);
        } else {
            try s.beginObject();
            try s.objectField("allOf");
            try s.beginArray();
            for (rules) |*o| {
                if (std.mem.eql(u8, o.field, r.field)) try writeRuleSchema(e, o);
            }
            try s.endArray();
            try s.endObject();
        }
    }
    try s.endObject();
    var any_required = false;
    for (rules, 0..) |r, i| {
        if (!r.required or firstRequiredIndexOf(rules, r.field) != i) continue;
        if (!any_required) {
            try s.objectField("required");
            try s.beginArray();
            any_required = true;
        }
        try s.write(r.field);
    }
    if (any_required) try s.endArray();
    try writeCrossMembers(s, rules);
}

// ── cross-field rules in the schema ─────────────────────────────────────────
//
// 2020-12 can say which members must be PRESENT given others: `required_with`
// is `dependentRequired`, `required_if` / `required_unless` /
// `required_without` are `allOf` items (`if`/`then`, `anyOf`). It cannot
// compare two members, so `eq_field` .. `lte_field` have no schema form and
// are not exported (they are checked by the validator all the same).

fn hasCrossOp(rules: []const Rule, op: CrossOp) bool {
    for (rules) |r| for (r.cross) |c| if (c.op == op) return true;
    return false;
}

/// Is the `required_with` entry (rule `i`, entry `j`) the first one that
/// names its `other`?
fn firstWithOther(rules: []const Rule, i: usize, j: usize) bool {
    const other = rules[i].cross[j].other;
    for (rules[0 .. i + 1], 0..) |r, k| {
        const end = if (k == i) j else r.cross.len;
        for (r.cross[0..end]) |c| if (c.op == .required_with and std.mem.eql(u8, c.other, other)) return false;
    }
    return true;
}

/// Is `other` named by an entry of `op` earlier in `r.cross[0..j]`?
fn namedBefore(r: *const Rule, j: usize, op: CrossOp, other: []const u8) bool {
    for (r.cross[0..j]) |c| if (c.op == op and std.mem.eql(u8, c.other, other)) return true;
    return false;
}

/// Is `r.cross[j]` repeated -- same `op`, sibling AND value -- earlier in
/// `r.cross`? `required_if`/`required_unless` entries differ by their value:
/// `required_unless = [{status,"a"},{status,"b"}]` is two alternatives, and
/// deduplicating by the sibling alone exported only the first (review
/// M6: `{"status":"b"}` exempt here, required by the schema).
fn sameBefore(r: *const Rule, j: usize) bool {
    const e = r.cross[j];
    for (r.cross[0..j]) |c| if (c.op == e.op and std.mem.eql(u8, c.other, e.other) and std.mem.eql(u8, c.value, e.value)) return true;
    return false;
}

/// The schema of "member `other` holds `text`" (see `slotHolds`): typed from
/// the sibling's own rule when there is one, else every JSON value that
/// would hold.
fn writeHoldsSchema(s: *std.json.Stringify, rules: []const Rule, other: []const u8, text: []const u8) std.Io.Writer.Error!void {
    var kind: Kind = .any;
    for (rules) |r| if (std.mem.eql(u8, r.field, other)) {
        kind = r.kind;
        break;
    };
    const num: ?f64 = std.fmt.parseFloat(f64, text) catch null;
    try s.beginObject();
    switch (kind) {
        .string => {
            try s.objectField("const");
            try s.write(text);
        },
        .int, .float => if (num) |n| {
            try s.objectField("const");
            try writeNumber(s, n);
        } else {
            try s.objectField("not");
            try s.beginObject();
            try s.endObject();
        },
        .bool => {
            try s.objectField("const");
            try s.write(std.mem.eql(u8, text, "true"));
        },
        else => {
            try s.objectField("enum");
            try s.beginArray();
            try s.write(text);
            if (num) |n| try writeNumber(s, n);
            try s.write(std.mem.eql(u8, text, "true"));
            if (std.mem.eql(u8, text, "null")) try s.write(null);
            try s.endArray();
        },
    }
    try s.endObject();
}

/// `{"properties":{other:<holds>},"required":[other]}`
fn writeHoldsEntry(s: *std.json.Stringify, rules: []const Rule, c: Cross) std.Io.Writer.Error!void {
    try s.beginObject();
    try s.objectField("properties");
    try s.beginObject();
    try s.objectField(c.other);
    try writeHoldsSchema(s, rules, c.other, c.value);
    try s.endObject();
    try s.objectField("required");
    try s.beginArray();
    try s.write(c.other);
    try s.endArray();
    try s.endObject();
}

fn writeRequiredField(s: *std.json.Stringify, field: []const u8) std.Io.Writer.Error!void {
    try s.beginObject();
    try s.objectField("required");
    try s.beginArray();
    try s.write(field);
    try s.endArray();
    try s.endObject();
}

/// Does `writeCrossMembers` write an `allOf` for these rules?
fn fieldsWriteAllOf(rules: []const Rule) bool {
    return hasCrossOp(rules, .required_if) or hasCrossOp(rules, .required_unless) or hasCrossOp(rules, .required_without) or hasExtraCross(rules);
}

/// The presence ops added after the first four (`required_*_all`, `skip_unless`,
/// `excluded_*`): each is an `allOf` item written by `writeExtraCross`.
fn isExtraOp(op: CrossOp) bool {
    return switch (op) {
        .required_with_all, .required_without_all, .skip_unless, .excluded_if, .excluded_unless, .excluded_with, .excluded_with_all, .excluded_without, .excluded_without_all => true,
        else => false,
    };
}

fn hasExtraCross(rules: []const Rule) bool {
    for (rules) |r| for (r.cross) |c| if (isExtraOp(c.op)) return true;
    return false;
}

/// `{"required":[field]}`, or with `forbid` `{"not":{"required":[field]}}`.
fn writeFieldState(s: *std.json.Stringify, field: []const u8, forbid: bool) std.Io.Writer.Error!void {
    if (!forbid) return writeRequiredField(s, field);
    try s.beginObject();
    try s.objectField("not");
    try writeRequiredField(s, field);
    try s.endObject();
}

/// `{"if":<cond>,"then":<field state>}` around a condition the caller writes.
fn writeThenState(s: *std.json.Stringify, field: []const u8, forbid: bool) std.Io.Writer.Error!void {
    try s.objectField("then");
    try writeFieldState(s, field, forbid);
}

/// The `allOf` items of the later presence ops of rule `r`. `forbid` ops (the
/// `excluded_*`) say "the field is absent" where the `required_*` say "present".
fn writeExtraCross(s: *std.json.Stringify, rules: []const Rule, r: *const Rule) std.Io.Writer.Error!void {
    // Value ops over all their entries: `if` every sibling holds -> state.
    for ([_]struct { op: CrossOp, forbid: bool }{ .{ .op = .skip_unless, .forbid = false }, .{ .op = .excluded_if, .forbid = true } }) |k| {
        var any = false;
        for (r.cross) |c| if (c.op == k.op) {
            any = true;
        };
        if (!any) continue;
        try s.beginObject();
        try s.objectField("if");
        try s.beginObject();
        try s.objectField("allOf");
        try s.beginArray();
        for (r.cross, 0..) |c, j| {
            if (c.op != k.op or sameBefore(r, j)) continue;
            try writeHoldsEntry(s, rules, c);
        }
        try s.endArray();
        try s.endObject();
        try writeThenState(s, r.field, k.forbid);
        try s.endObject();
    }
    // excluded_unless: the field is absent, or one sibling holds.
    {
        var any = false;
        for (r.cross) |c| if (c.op == .excluded_unless) {
            any = true;
        };
        if (any) {
            try s.beginObject();
            try s.objectField("anyOf");
            try s.beginArray();
            try writeFieldState(s, r.field, true);
            for (r.cross, 0..) |c, j| {
                if (c.op != .excluded_unless or sameBefore(r, j)) continue;
                try writeHoldsEntry(s, rules, c);
            }
            try s.endArray();
            try s.endObject();
        }
    }
    // Per entry: with -> if the sibling is present, state; without -> state or the sibling is present.
    for (r.cross, 0..) |c, j| {
        switch (c.op) {
            .excluded_with => {
                if (namedBefore(r, j, c.op, c.other)) continue;
                try s.beginObject();
                try s.objectField("if");
                try writeRequiredField(s, c.other);
                try writeThenState(s, r.field, true);
                try s.endObject();
            },
            .excluded_without => {
                if (namedBefore(r, j, c.op, c.other)) continue;
                try s.beginObject();
                try s.objectField("anyOf");
                try s.beginArray();
                try writeFieldState(s, r.field, true);
                try writeRequiredField(s, c.other);
                try s.endArray();
                try s.endObject();
            },
            else => {},
        }
    }
    // The `_all` ops over all their entries: with_all -> if every sibling is
    // present, state; without_all -> state or some sibling is present.
    for ([_]struct { op: CrossOp, forbid: bool }{ .{ .op = .required_with_all, .forbid = false }, .{ .op = .excluded_with_all, .forbid = true } }) |k| {
        var any = false;
        for (r.cross) |c| if (c.op == k.op) {
            any = true;
        };
        if (!any) continue;
        try s.beginObject();
        try s.objectField("if");
        try s.beginObject();
        try s.objectField("required");
        try s.beginArray();
        for (r.cross, 0..) |c, j| {
            if (c.op != k.op or namedBefore(r, j, k.op, c.other)) continue;
            try s.write(c.other);
        }
        try s.endArray();
        try s.endObject();
        try writeThenState(s, r.field, k.forbid);
        try s.endObject();
    }
    for ([_]struct { op: CrossOp, forbid: bool }{ .{ .op = .required_without_all, .forbid = false }, .{ .op = .excluded_without_all, .forbid = true } }) |k| {
        var any = false;
        for (r.cross) |c| if (c.op == k.op) {
            any = true;
        };
        if (!any) continue;
        try s.beginObject();
        try s.objectField("anyOf");
        try s.beginArray();
        try writeFieldState(s, r.field, k.forbid);
        for (r.cross, 0..) |c, j| {
            if (c.op != k.op or namedBefore(r, j, k.op, c.other)) continue;
            try writeRequiredField(s, c.other);
        }
        try s.endArray();
        try s.endObject();
    }
}

fn writeCrossMembers(s: *std.json.Stringify, rules: []const Rule) std.Io.Writer.Error!void {
    if (hasCrossOp(rules, .required_with)) {
        try s.objectField("dependentRequired");
        try s.beginObject();
        for (rules, 0..) |r, i| {
            for (r.cross, 0..) |c, j| {
                if (c.op != .required_with or !firstWithOther(rules, i, j)) continue;
                try s.objectField(c.other);
                try s.beginArray();
                for (rules, 0..) |r2, ia| {
                    for (r2.cross, 0..) |c2, ja| {
                        if (c2.op != .required_with or !std.mem.eql(u8, c2.other, c.other)) continue;
                        if (namedBefore(&r2, ja, .required_with, c2.other)) continue;
                        // one listing per field, even with two rules for it
                        if (ia != firstIndexOf(rules, r2.field)) continue;
                        try s.write(r2.field);
                    }
                }
                try s.endArray();
            }
        }
        try s.endObject();
    }
    if (!fieldsWriteAllOf(rules)) return;
    try s.objectField("allOf");
    try s.beginArray();
    for (rules) |*r| {
        var has_if = false;
        var has_unless = false;
        for (r.cross) |c| {
            if (c.op == .required_if) has_if = true;
            if (c.op == .required_unless) has_unless = true;
        }
        if (has_if) {
            // required when EVERY listed sibling holds its value
            try s.beginObject();
            try s.objectField("if");
            try s.beginObject();
            try s.objectField("allOf");
            try s.beginArray();
            for (r.cross, 0..) |c, j| {
                if (c.op != .required_if or sameBefore(r, j)) continue;
                try writeHoldsEntry(s, rules, c);
            }
            try s.endArray();
            try s.endObject();
            try s.objectField("then");
            try writeRequiredField(s, r.field);
            try s.endObject();
        }
        if (has_unless) {
            // present, or one of the listed siblings holds its value
            try s.beginObject();
            try s.objectField("anyOf");
            try s.beginArray();
            try writeRequiredField(s, r.field);
            for (r.cross, 0..) |c, j| {
                if (c.op != .required_unless or sameBefore(r, j)) continue;
                try writeHoldsEntry(s, rules, c);
            }
            try s.endArray();
            try s.endObject();
        }
        for (r.cross, 0..) |c, j| {
            if (c.op != .required_without or namedBefore(r, j, .required_without, c.other)) continue;
            // present, or this sibling is
            try s.beginObject();
            try s.objectField("anyOf");
            try s.beginArray();
            try writeRequiredField(s, r.field);
            try writeRequiredField(s, c.other);
            try s.endArray();
            try s.endObject();
        }
        try writeExtraCross(s, rules, r);
    }
    try s.endArray();
}

fn firstIndexOf(rules: []const Rule, field: []const u8) usize {
    for (rules, 0..) |r, i| if (std.mem.eql(u8, r.field, field)) return i;
    unreachable;
}

fn firstRequiredIndexOf(rules: []const Rule, field: []const u8) usize {
    for (rules, 0..) |r, i| if (r.required and std.mem.eql(u8, r.field, field)) return i;
    unreachable;
}

/// How deep the exported document may nest before a rule is cut off. The
/// output's own limit is `std.json.Stringify`'s 256 levels (a safe build
/// asserts past it), and one rule level adds at most 4 before the next check,
/// so a rule starting past 252 is not written.
// Stringify asserts past 256 open levels; a rule step can open up to 4
// (dup-field hop), so stop with room to spare (review GJ F3).
const max_schema_nesting = 240;

fn writeRuleSchema(e: *Export, r: *const Rule) std.Io.Writer.Error!void {
    const s = &e.s;
    // A shared rule is written once, under `$defs`; every other place that
    // reaches it holds a `$ref` (the one being defined is written in full).
    if (e.find(r)) |i| if (e.def_no[i] != 0) {
        if (e.expanding != r) {
            var buf: [32]u8 = undefined;
            try s.beginObject();
            try s.objectField("$ref");
            try s.write(std.fmt.bufPrint(&buf, "#/$defs/rule{d}", .{e.def_no[i]}) catch unreachable);
            return endObjectWithDefs(e);
        }
        e.expanding = null;
    };
    // A rule graph that loops back on itself (`.items = &self`), is nested
    // past the output's limit or is too large in all: write the cut-off as a
    // schema that says so, never recurse without end (sweep V-4) or blow up
    // (GJ F1). The schema is looser there, never stricter, like the byte
    // bounds below.
    const cut: ?[]const u8 = if (s.indent_level > max_schema_nesting)
        "rule nesting too deep to export"
    else if (e.rules >= max_schema_rules)
        "rule graph too large to export"
    else
        null;
    if (cut) |why| {
        try s.beginObject();
        try s.objectField("x-truncated");
        try s.write(why);
        return endObjectWithDefs(e);
    }
    e.rules += 1;
    if (r.omit_empty or r.omit_zero) return writeOmittingSchema(e, r);
    try s.beginObject();
    const type_name: ?[]const u8 = switch (r.kind) {
        .string => "string",
        .int => "integer",
        .float => "number",
        .bool => "boolean",
        .array => "array",
        .object => "object",
        .any => null,
    };
    if (type_name) |t| {
        try s.objectField("type");
        if (r.allow_null) {
            try s.beginArray();
            try s.write(t);
            try s.write("null");
            try s.endArray();
        } else try s.write(t);
    }
    if (lowerBound(r)) |m| {
        try s.objectField("minimum");
        try writeBound(s, m);
    }
    if (upperBound(r)) |m| {
        try s.objectField("maximum");
        try writeBound(s, m);
    }
    if (r.gt) |m| {
        try s.objectField("exclusiveMinimum");
        try writeNumber(s, m);
    }
    if (r.lt) |m| {
        try s.objectField("exclusiveMaximum");
        try writeNumber(s, m);
    }
    const strings = r.kind == .string or r.kind == .any;
    const arrays = r.kind == .array or r.kind == .any;
    // A byte bound implies a code-point bound -- N bytes of UTF-8 hold at
    // most N code points and at least ceil(N/4) -- so a byte-bounded string
    // also gets the (looser, never wrong) code-point keyword.
    const min_chars: ?usize = maxOpt(r.min_len, if (r.min_bytes) |b| (b + 3) / 4 else null);
    const max_chars: ?usize = minOpt(r.max_len, r.max_bytes);
    if (strings) if (min_chars) |m| {
        try s.objectField("minLength");
        try s.write(m);
    };
    if (arrays) if (r.min_len) |m| {
        try s.objectField("minItems");
        try s.write(m);
    };
    if (strings) if (max_chars) |m| {
        try s.objectField("maxLength");
        try s.write(m);
    };
    if (arrays) if (r.max_len) |m| {
        try s.objectField("maxItems");
        try s.write(m);
    };
    if (arrays and r.unique) {
        try s.objectField("uniqueItems");
        try s.write(true);
    }
    if (r.min_bytes) |m| {
        try s.objectField("x-minBytes");
        try s.write(m);
    }
    if (r.max_bytes) |m| {
        try s.objectField("x-maxBytes");
        try s.write(m);
    }
    // `allow_null` accepts null before any constraint, so the values `one_of`
    // and a `literal` allow are stated as ONE `enum` that lists null too (the
    // type array alone would let `enum`/`const` refuse it): `one_of`, kept to
    // the literal when both are set.
    //
    // A `bool`, `array` or `object` rule ignores the string constraints in
    // `checkRule`, and an `int`/`float` rule ignores the string patterns, so
    // an `enum`/`const` for them would refuse what the module accepts; they
    // are left out (the backlog item, same class for `one_of` and
    // `none_of` on `bool`/`array`/`object`).
    const strings_apply = r.kind == .string or r.kind == .any;
    const literal: ?[]const u8 = if (strings_apply) (if (r.pattern) |p| (if (p == .literal) p.literal else null) else null) else null;
    // On an `.int`/`.float` rule the entries are numbers (`oneOfNumber`) and
    // are written as such; one that is not a JSON number matches nothing and
    // is left out.
    const numeric = r.kind == .int or r.kind == .float;
    const lists_apply = strings_apply or numeric;
    // No 2020-12 keyword folds case: the lists go out as annotations, so a
    // schema validator is looser there, never stricter, as for the byte bounds.
    const folded = r.ignore_case and !numeric;
    const one_of: ?[]const []const u8 = if (folded or !lists_apply) null else r.one_of;
    if (!lists_apply) {
        // Nothing to state: the module ignores both lists on this kind.
    } else if (folded) {
        if (r.one_of) |allowed| {
            try s.objectField("x-oneOfIgnoreCase");
            try s.write(allowed);
        }
        if (r.none_of) |refused| {
            try s.objectField("x-noneOfIgnoreCase");
            try s.write(refused);
        }
    } else if (r.none_of) |refused| {
        // Left out when nothing in it can refuse: `enum` must not be empty.
        const some = for (refused) |a| {
            if (!numeric or isJsonNumberText(a)) break true;
        } else false;
        if (some) {
            try s.objectField("not");
            try s.beginObject();
            try s.objectField("enum");
            try s.beginArray();
            for (refused) |a| try writeEnumEntry(s, a, numeric);
            try s.endArray();
            try s.endObject();
        }
    }
    if (r.allow_null and (one_of != null or literal != null)) {
        try s.objectField("enum");
        try s.beginArray();
        if (one_of) |allowed| {
            for (allowed) |a| if (literal == null or std.mem.eql(u8, a, literal.?)) try writeEnumEntry(s, a, numeric);
        } else try s.write(literal.?);
        try s.write(null);
        try s.endArray();
    } else if (one_of) |allowed| {
        try s.objectField("enum");
        try s.beginArray();
        for (allowed) |a| try writeEnumEntry(s, a, numeric);
        try s.endArray();
    }
    // A negated pattern needs `not`, which `none_of` may hold, and `patterns`
    // may repeat any keyword: those go out one `allOf` item each.
    const negated_alone = if (r.pattern) |p| patternIsNegated(p) else false;
    if (r.pattern) |p| if (!negated_alone and exportsPattern(p, strings_apply)) {
        // Stated by the `enum` above under `allow_null`.
        if (!(p == .literal and r.allow_null)) try writePatternMembers(s, p, false);
    };
    // `fields` may write an `allOf` of its own for the presence ops: it moves
    // into an item here, or the object would hold the key twice and half the
    // constraints would be gone for most parsers.
    var extra_patterns = false;
    for (r.patterns) |p| extra_patterns = extra_patterns or exportsPattern(p, strings_apply);
    const has_all_of = negated_alone or extra_patterns;
    const fields_may_write = r.kind == .object or r.kind == .any;
    const fields_in_item = has_all_of and fields_may_write and r.fields != null and fieldsWriteAllOf(r.fields.?);
    if (has_all_of) {
        try s.objectField("allOf");
        try s.beginArray();
        if (negated_alone) try writePatternItem(s, r.pattern.?, r.allow_null);
        for (r.patterns) |p| if (exportsPattern(p, strings_apply)) try writePatternItem(s, p, r.allow_null);
        if (fields_in_item) {
            try s.beginObject();
            try writeFieldsMembers(e, r.fields.?);
            try s.endObject();
        }
        try s.endArray();
    }
    if (r.any_of.len != 0) {
        try s.objectField("anyOf");
        try s.beginArray();
        for (r.any_of) |*alt| try writeRuleSchema(e, alt);
        // `allow_null` accepts null before `any_of` is asked.
        if (r.allow_null) {
            try s.beginObject();
            try s.objectField("type");
            try s.write("null");
            try s.endObject();
        }
        try s.endArray();
    }
    if (r.format) |f| {
        try s.objectField("format");
        try s.write(formatName(f));
    }
    if (r.custom) |c| {
        try s.objectField("x-custom");
        try s.write(c.code);
    }
    if (fields_may_write and !fields_in_item) if (r.fields) |fields| try writeFieldsMembers(e, fields);
    if (r.kind == .array or r.kind == .any) if (r.items) |item| {
        try s.objectField("items");
        try writeRuleSchema(e, item);
    };
    try endObjectWithDefs(e);
}

/// `omit_empty`/`omit_zero`: the empty values, or the rule without the flag.
/// The outer `type` keeps a value of another kind refused (`0` on a string).
fn writeOmittingSchema(e: *Export, r: *const Rule) std.Io.Writer.Error!void {
    const s = &e.s;
    try s.beginObject();
    const type_name: ?[]const u8 = switch (r.kind) {
        .string => "string",
        .int => "integer",
        .float => "number",
        .bool => "boolean",
        .array => "array",
        .object => "object",
        .any => null,
    };
    if (type_name) |t| {
        try s.objectField("type");
        try s.beginArray();
        try s.write(t);
        try s.write("null");
        try s.endArray();
    }
    try s.objectField("anyOf");
    try s.beginArray();
    try s.beginObject();
    try s.objectField("enum");
    try s.beginArray();
    try s.write("");
    try s.write(0);
    try s.write(false);
    try s.write(null);
    if (r.omit_zero) {
        try s.beginArray();
        try s.endArray();
        try s.beginObject();
        try s.endObject();
    }
    try s.endArray();
    try s.endObject();
    var inner = r.*;
    inner.omit_empty = false;
    inner.omit_zero = false;
    try writeRuleSchema(e, &inner);
    try s.endArray();
    try endObjectWithDefs(e);
}

/// A `literal` is `const`, which refuses every other JSON type: stated only
/// where the module itself refuses them (`.string`, `.any`). Every other
/// pattern is a `pattern`/`not` over strings and says nothing to a non-string.
fn exportsPattern(p: Pattern, strings_apply: bool) bool {
    return strings_apply or p != .literal;
}

fn patternIsNegated(p: Pattern) bool {
    return switch (p) {
        .excludes, .excludes_any, .not_prefix, .not_suffix => true,
        else => false,
    };
}

/// One pattern as the members of a schema object. A negated one's `not` holds
/// `"type":"string"`, because `not` of a `pattern` would refuse every
/// non-string, which a pattern has nothing to say to. A regex too long for
/// `writeRegex`'s buffer says nothing here: `.*` under `not` would refuse all.
fn writePatternMembers(s: *std.json.Stringify, p: Pattern, allow_null: bool) std.Io.Writer.Error!void {
    switch (p) {
        .literal => |lit| {
            if (allow_null) {
                try s.objectField("enum");
                try s.beginArray();
                try s.write(lit);
                try s.write(null);
                return s.endArray();
            }
            try s.objectField("const");
            try s.write(lit);
        },
        .prefix => |pre| {
            try s.objectField("pattern");
            try writeRegex(s, "^", pre, "", false);
        },
        // The end of the string is `(?![\s\S])`, not `$`: Python `re`,
        // PCRE, Java and .NET let `$` match before a final "\n", so a
        // consumer of the schema on those engines accepted `"abc\n"` where
        // the module refuses it (review M5). ECMA-262 and every
        // one of those read the lookahead the same way.
        .suffix => |suf| {
            try s.objectField("pattern");
            try writeRegex(s, "", suf, end_of_text, false);
        },
        .charset => |set| {
            try s.objectField("pattern");
            // `[]` is no class in Python's `re`; an empty set allows only "".
            if (set.len == 0) return s.write("^" ++ end_of_text);
            try writeRegex(s, "^[", set, "]*" ++ end_of_text, true);
        },
        .contains => |t| {
            try s.objectField("pattern");
            try writeRegex(s, "", t, "", false);
        },
        // `[]` is no class in Python's `re`; this matches nothing in any dialect.
        .contains_any => |set| {
            try s.objectField("pattern");
            if (set.len == 0) return s.write("[^\\s\\S]");
            try writeRegex(s, "[", set, "]", true);
        },
        .excludes => |t| try writeNotPattern(s, "", t, "", false),
        .excludes_any => |set| if (set.len != 0) {
            try s.objectField("pattern");
            try writeRegex(s, "^[^", set, "]*" ++ end_of_text, true);
        },
        .not_prefix => |pre| try writeNotPattern(s, "^", pre, "", false),
        .not_suffix => |suf| try writeNotPattern(s, "", suf, end_of_text, false),
        .matcher => |m| {
            try s.objectField("pattern");
            try s.write(m.source);
        },
    }
}

fn writeNotPattern(s: *std.json.Stringify, lead: []const u8, text: []const u8, tail: []const u8, class: bool) std.Io.Writer.Error!void {
    if (!regexFits(lead, text, tail, class)) return;
    try s.objectField("not");
    try s.beginObject();
    try s.objectField("type");
    try s.write("string");
    try s.objectField("pattern");
    try writeRegex(s, lead, text, tail, class);
    try s.endObject();
}

fn writePatternItem(s: *std.json.Stringify, p: Pattern, allow_null: bool) std.Io.Writer.Error!void {
    try s.beginObject();
    try writePatternMembers(s, p, allow_null);
    try s.endObject();
}

fn maxOpt(a: ?usize, b: ?usize) ?usize {
    if (a == null) return b;
    if (b == null) return a;
    return @max(a.?, b.?);
}

fn minOpt(a: ?usize, b: ?usize) ?usize {
    if (a == null) return b;
    if (b == null) return a;
    return @min(a.?, b.?);
}

/// One `one_of` entry: a string, or on a numeric rule the number text as
/// written (an entry that is no JSON number matches nothing and is left out).
fn writeEnumEntry(s: *std.json.Stringify, a: []const u8, numeric: bool) std.Io.Writer.Error!void {
    if (!numeric) return s.write(a);
    if (!isJsonNumberText(a)) return;
    try s.print("{s}", .{a});
}

fn writeBound(s: *std.json.Stringify, m: NumBound) std.Io.Writer.Error!void {
    switch (m) {
        .int => |i| try s.print("{d}", .{i}),
        .float => |f| try writeNumber(s, f),
    }
}

/// An integral bound as an integer (`255`, not `2.55e2`), anything else as
/// the float it is.
fn writeNumber(s: *std.json.Stringify, x: f64) std.Io.Writer.Error!void {
    if (@floor(x) == x and @abs(x) < 9007199254740992.0) return s.write(@as(i64, @intFromFloat(x)));
    return s.write(x);
}

/// `lead ++ escape(text) ++ tail` as one JSON string: `text` taken literally
/// by an ECMA-262 regex, inside a character class when `class` is set.
/// The end of the text in every regex dialect (see the `.suffix` export).
const end_of_text = "(?![\\s\\S])";

/// Does `writeRegex` state this regex, rather than falling back to `.*`?
fn regexFits(lead: []const u8, text: []const u8, tail: []const u8, class: bool) bool {
    const special: []const u8 = if (class) regex_class_special else regex_special;
    var n = lead.len;
    for (text) |c| {
        if (n + 2 + tail.len > regex_buf_len) return false;
        n += if (std.mem.findScalar(u8, special, c) != null) 2 else 1;
    }
    return true;
}

const regex_buf_len = 512;
const regex_class_special = "\\]^-[";
const regex_special = "\\^$.|?*+()[]{}/";

fn writeRegex(s: *std.json.Stringify, lead: []const u8, text: []const u8, tail: []const u8, class: bool) std.Io.Writer.Error!void {
    var buf: [regex_buf_len]u8 = undefined;
    var n: usize = 0;
    var fits = true;
    for (lead) |c| {
        buf[n] = c;
        n += 1;
    }
    const special: []const u8 = if (class) regex_class_special else regex_special;
    for (text) |c| {
        if (n + 2 + tail.len > buf.len) {
            fits = false;
            break;
        }
        if (std.mem.findScalar(u8, special, c) != null) {
            buf[n] = '\\';
            n += 1;
        }
        buf[n] = c;
        n += 1;
    }
    if (!fits) {
        // A literal too long for the fixed buffer: say nothing rather than
        // state a truncated -- and so wrong -- pattern.
        return s.write(".*");
    }
    for (tail) |c| {
        buf[n] = c;
        n += 1;
    }
    return s.write(buf[0..n]);
}

fn formatName(f: Format) []const u8 {
    return switch (f) {
        .email => "email",
        .uri => "uri",
        .uri_reference => "uri-reference",
        .uuid => "uuid",
        .ipv4 => "ipv4",
        .ipv6 => "ipv6",
        .hostname => "hostname",
        .date => "date",
        .time => "time",
        .date_time => "date-time",
        .local_time => "local-time",
        .local_date_time => "local-date-time",
        .iso3166_2 => "iso3166_2",
        .duration => "duration",
        .json_pointer => "json-pointer",
        .uuid3 => "uuid3",
        .uuid4 => "uuid4",
        .uuid5 => "uuid5",
        .uuid7 => "uuid7",
        .uuid_rfc4122 => "uuid-rfc4122",
        .http_url => "http-url",
        .https_url => "https-url",
        .base64 => "base64",
        .base64_url => "base64url",
        .base64_raw_url => "base64rawurl",
        .hex => "hexadecimal",
        .e164 => "e164",
        .alpha => "alpha",
        .alphanumeric => "alphanum",
        .numeric => "numeric",
        .ascii => "ascii",
        .lowercase => "lowercase",
        .uppercase => "uppercase",
        .jwt => "jwt",
        .semver => "semver",
        .cidr => "cidr",
        .mac => "mac",
        .hexcolor => "hexcolor",
        .rgb => "rgb",
        .rgba => "rgba",
        .hsl => "hsl",
        .hsla => "hsla",
        .cmyk => "cmyk",
        .isbn => "isbn",
        .isbn10 => "isbn10",
        .isbn13 => "isbn13",
        .issn => "issn",
        .eth_addr => "eth_addr",
        .eth_addr_checksum => "eth_addr_checksum",
        .btc_addr => "btc_addr",
        .btc_addr_bech32 => "btc_addr_bech32",
        .uuid3_rfc4122 => "uuid3_rfc4122",
        .uuid4_rfc4122 => "uuid4_rfc4122",
        .uuid5_rfc4122 => "uuid5_rfc4122",
        .ulid => "ulid",
        .base32 => "base32",
        .multibyte => "multibyte",
        .datauri => "datauri",
        .alphaunicode => "alphaunicode",
        .alphanumunicode => "alphanumunicode",
        .non_control_character => "non_control_character",
        .cidrv4 => "cidrv4",
        .cidrv6 => "cidrv6",
        .fqdn => "fqdn",
        .dns_rfc1035_label => "dns_rfc1035_label",
        .hostname_rfc952 => "hostname_rfc952",
        .hostname_port => "hostname_port",
        .origin => "origin",
        .urn_rfc2141 => "urn_rfc2141",
        .urn_rfc8141 => "urn_rfc8141",
        .html_encoded => "html_encoded",
        .url_encoded => "url_encoded",
        .tcp4_addr => "tcp4_addr",
        .tcp6_addr => "tcp6_addr",
        .tcp_addr => "tcp_addr",
        .udp4_addr => "udp4_addr",
        .udp6_addr => "udp6_addr",
        .udp_addr => "udp_addr",
        .ip4_addr => "ip4_addr",
        .ip6_addr => "ip6_addr",
        .ip_addr => "ip_addr",
        .iso3166_1_alpha2 => "iso3166_1_alpha2",
        .iso3166_1_alpha2_eu => "iso3166_1_alpha2_eu",
        .iso3166_1_alpha3 => "iso3166_1_alpha3",
        .iso3166_1_alpha3_eu => "iso3166_1_alpha3_eu",
        .iso3166_1_alpha_numeric => "iso3166_1_alpha_numeric",
        .iso3166_1_alpha_numeric_eu => "iso3166_1_alpha_numeric_eu",
        .iso4217 => "iso4217",
        .iso4217_numeric => "iso4217_numeric",
        .bcp47_language_tag => "bcp47_language_tag",
        .bcp47_strict_language_tag => "bcp47_strict_language_tag",
        .bic_iso_9362_2014 => "bic_iso_9362_2014",
        .bic => "bic",
        .credit_card => "credit_card",
        .luhn_checksum => "luhn_checksum",
        .cve => "cve",
        .ssn => "ssn",
        .ein => "ein",
        .cron => "cron",
        .hostname_label => "hostname_label",
        .html => "html",
    };
}

// ── middleware (router + http) ──────────────────────────────────────────────

/// Runtime-schema JSON body validation middleware. Register on the group (or
/// router) whose routes carry JSON bodies — it validates every request it
/// sees, so keep it off bodyless GET/HEAD routes. The struct must outlive the
/// router at a stable address (`Middleware.state` points at it).
///
/// On success the parsed body is available to inner middleware/handlers via
/// `validate.bodyValue(ctx)`.
pub const Body = struct {
    gpa: Allocator,
    schema: []const Rule,
    /// Request bodies beyond this answer 413 (the middleware buffers the
    /// body to parse it; `http.Server.max_body_bytes` caps the wire side).
    max_body_bytes: usize = 1 << 20,
    /// Structural JSON caps enforced (fail-fast) before the body is parsed.
    limits: Limits = .{},
    /// Answer failures as RFC 9457 problem details (see `respondInvalid`): the
    /// template's `type`/`title`/`detail`/`instance`; status is always 400.
    problem: ?http.problem.Problem = null,

    pub fn middleware(v: *const Body) router.Middleware {
        // state is a mutable pointer by type only — run() never writes.
        return .{ .state = @constCast(v), .run = runBody };
    }

    fn runBody(state: ?*anyopaque, ctx: *router.Ctx, next: router.Next) anyerror!void {
        const v: *const Body = @ptrCast(@alignCast(state.?));
        const raw = (try readBody(ctx, v.gpa, v.max_body_bytes)) orelse return;
        defer v.gpa.free(raw);

        // Structural DoS caps, enforced before the value tree is built.
        if (try jsonLimitError(v.gpa, raw, v.limits)) |e|
            return respondInvalid(ctx.res, &.{e}, v.problem); // no next

        var parsed = std.json.parseFromSlice(Value, v.gpa, raw, .{}) catch |err| switch (err) {
            error.OutOfMemory => return error.OutOfMemory,
            else => {
                var report = try jsonInvalidReport(v.gpa, err);
                defer report.deinit();
                return respondInvalid(ctx.res, report.errors, v.problem);
            },
        };
        defer parsed.deinit();

        var report = try validateValue(v.gpa, parsed.value, v.schema);
        defer report.deinit();
        if (!report.ok()) return respondInvalid(ctx.res, report.errors, v.problem); // no next

        var validated: ValidatedBody = .{ .value = parsed.value, .raw = raw };
        var slot: Slot = .{ .kind = .body, .payload = &validated, .prev = ctx.data };
        ctx.data = &slot;
        defer ctx.data = slot.prev;
        try next.run(ctx);
    }
};

/// What `Body` leaves for the handler (valid for the handler call only).
pub const ValidatedBody = struct {
    /// The parsed JSON document, already validated against the schema.
    value: Value,
    /// The raw body bytes.
    raw: []const u8,
};

/// The `Body` middleware's parsed+validated request body, or null when no
/// `Body` middleware ran on this route.
pub fn bodyValue(ctx: *router.Ctx) ?*const ValidatedBody {
    const slot = findSlot(ctx, .body, null) orelse return null;
    return @ptrCast(@alignCast(slot.payload));
}

/// Typed JSON body validation middleware over `parseInto(T, …)` — the
/// pydantic-model shape. Same registration/lifetime rules as `Body`. On
/// success the decoded `T` is available via `TypedBody(T).get(ctx)`.
pub fn TypedBody(comptime T: type) type {
    return struct {
        gpa: Allocator,
        /// See `Body.max_body_bytes`.
        max_body_bytes: usize = 1 << 20,
        /// See `Body.limits`.
        limits: Limits = .{},
        /// See `Body.problem`.
        problem: ?http.problem.Problem = null,

        const Self = @This();

        pub fn middleware(v: *const Self) router.Middleware {
            return .{ .state = @constCast(v), .run = run };
        }

        /// The decoded body for handlers behind this middleware, or null
        /// when it did not run on this route.
        pub fn get(ctx: *router.Ctx) ?*const T {
            const slot = findSlot(ctx, .typed, @typeName(T)) orelse return null;
            return @ptrCast(@alignCast(slot.payload));
        }

        fn run(state: ?*anyopaque, ctx: *router.Ctx, next: router.Next) anyerror!void {
            const v: *const Self = @ptrCast(@alignCast(state.?));
            const raw = (try readBody(ctx, v.gpa, v.max_body_bytes)) orelse return;
            defer v.gpa.free(raw);

            var result = try parseIntoLimited(T, v.gpa, raw, v.limits);
            defer result.deinit();
            switch (result) {
                .invalid => |report| return respondInvalid(ctx.res, report.errors, v.problem), // no next
                .ok => |parsed| {
                    var slot: Slot = .{
                        .kind = .typed,
                        .type_name = @typeName(T),
                        .payload = &parsed.value,
                        .prev = ctx.data,
                    };
                    ctx.data = &slot;
                    defer ctx.data = slot.prev;
                    try next.run(ctx);
                },
            }
        }
    };
}

/// Query-string validation middleware (`validateQuery` semantics). On
/// success the decoded pairs are available via `validate.queryValues(ctx)`.
/// Same registration/lifetime rules as `Body`.
pub const Query = struct {
    gpa: Allocator,
    schema: []const Rule,
    /// See `Body.problem`.
    problem: ?http.problem.Problem = null,

    pub fn middleware(v: *const Query) router.Middleware {
        return .{ .state = @constCast(v), .run = runQuery };
    }

    fn runQuery(state: ?*anyopaque, ctx: *router.Ctx, next: router.Next) anyerror!void {
        const v: *const Query = @ptrCast(@alignCast(state.?));
        var report = try validateQuery(v.gpa, ctx.req.query, v.schema);
        defer report.deinit();
        if (!report.ok()) return respondInvalid(ctx.res, report.errors, v.problem); // no next

        var arena = std.heap.ArenaAllocator.init(v.gpa);
        defer arena.deinit();
        const values: ValidatedQuery = .{ .pairs = try decodePairs(arena.allocator(), ctx.req.query) };
        var slot: Slot = .{ .kind = .query, .payload = &values, .prev = ctx.data };
        ctx.data = &slot;
        defer ctx.data = slot.prev;
        try next.run(ctx);
    }
};

/// What `Query` leaves for the handler: all pairs, percent-decoded, in wire
/// order (valid for the handler call only).
pub const ValidatedQuery = struct {
    pairs: []const Pair,

    pub const Pair = struct { name: []const u8, value: []const u8 };

    /// First value of `name`, or null.
    pub fn get(q: *const ValidatedQuery, name: []const u8) ?[]const u8 {
        for (q.pairs) |p| {
            if (std.mem.eql(u8, p.name, name)) return p.value;
        }
        return null;
    }
};

/// The `Query` middleware's decoded pairs, or null when it did not run.
pub fn queryValues(ctx: *router.Ctx) ?*const ValidatedQuery {
    const slot = findSlot(ctx, .query, null) orelse return null;
    return @ptrCast(@alignCast(slot.payload));
}

fn decodePairs(a: Allocator, query: []const u8) Allocator.Error![]const ValidatedQuery.Pair {
    var list: std.ArrayList(ValidatedQuery.Pair) = .empty;
    var it = QueryIter.init(query);
    while (it.next()) |p| {
        try list.append(a, .{
            .name = try decodeComponent(a, p.name),
            .value = try decodeComponent(a, p.value),
        });
    }
    return list.items;
}

/// Path-param validation middleware (`validateParams` semantics). Handlers
/// keep reading `ctx.params` directly — the values are unchanged; this only
/// gates them. Named to avoid clashing with `router.Params`.
pub const PathParams = struct {
    gpa: Allocator,
    schema: []const Rule,
    /// See `Body.problem`.
    problem: ?http.problem.Problem = null,

    pub fn middleware(v: *const PathParams) router.Middleware {
        return .{ .state = @constCast(v), .run = runParams };
    }

    fn runParams(state: ?*anyopaque, ctx: *router.Ctx, next: router.Next) anyerror!void {
        const v: *const PathParams = @ptrCast(@alignCast(state.?));
        // `router` F6 (A1 audit): `ctx.params` is already `*const
        // router.Params` now, not a value -- no `&` needed (that used to
        // take `&Params`, now it would take `*const *const Params`).
        var report = try validateParams(v.gpa, ctx.params, v.schema);
        defer report.deinit();
        if (!report.ok()) return respondInvalid(ctx.res, report.errors, v.problem); // no next
        try next.run(ctx);
    }
};

/// Buffer the whole request body, or answer 413 and return null when it
/// exceeds `max` (the JSON must be in memory to parse). Wire-level read
/// failures propagate — the serving loop owns that connection's fate.
fn readBody(ctx: *router.Ctx, gpa: Allocator, max: usize) anyerror!?[]u8 {
    return ctx.req.reader().allocRemaining(gpa, .limited(max)) catch |err| switch (err) {
        error.StreamTooLong => {
            ctx.res.setStatus(413);
            try ctx.res.setHeader("Content-Type", "application/json");
            try ctx.res.writeAll(
                \\{"errors":[{"path":"","code":"too_large","message":"Request body too large"}]}
            );
            return null;
        },
        else => |e| return e,
    };
}

/// The 400 short-circuit: status + JSON error body, handler never runs.
fn respondInvalid(res: *http.Server.ResponseWriter, errors: []const Error, problem: ?http.problem.Problem) anyerror!void {
    if (problem) |template| {
        var p = template;
        p.status = 400; // the status of this answer, whatever the template said
        if (p.title == null) p.title = "Request validation failed";
        res.setStatus(400);
        try res.setHeader("Content-Type", http.problem.content_type);
        return writeErrorsProblem(errors, p, res.writer());
    }
    res.setStatus(400);
    try res.setHeader("Content-Type", "application/json");
    try writeErrorsJson(errors, res.writer());
}

// ── the ctx.data slot protocol ──────────────────────────────────────────────

/// Randomly-chosen tag so getters can tell validate-owned `ctx.data` slots
/// from foreign data without dereferencing blindly.
const slot_magic: u64 = 0x7f9c_51e3_76a1_d84b;

const SlotKind = enum { body, typed, query };

/// A stack-frame cell linking one middleware's payload into `ctx.data`;
/// `prev` restores the previous value after `next` returns, so validate
/// middleware stack freely.
const Slot = struct {
    magic: u64 = slot_magic,
    kind: SlotKind,
    /// `@typeName(T)` for `.typed` slots (distinguishes stacked TypedBody
    /// middleware of different T).
    type_name: []const u8 = "",
    payload: *const anyopaque,
    prev: ?*anyopaque,
};

fn findSlot(ctx: *router.Ctx, kind: SlotKind, type_name: ?[]const u8) ?*const Slot {
    var cur: ?*anyopaque = ctx.data;
    while (cur) |p| {
        // Unaligned probe first: a foreign ctx.data value may be less
        // aligned than Slot; only after the magic matches is it ours.
        const probe: *align(1) const u64 = @ptrCast(p);
        if (probe.* != slot_magic) return null;
        const slot: *const Slot = @ptrCast(@alignCast(p));
        if (slot.kind == kind and
            (type_name == null or std.mem.eql(u8, slot.type_name, type_name.?)))
            return slot;
        cur = slot.prev;
    }
    return null;
}

// ── tests: validator core ───────────────────────────────────────────────────

const testing = std.testing;

fn expectError(report: *const Report, path: []const u8, code: []const u8) !void {
    const e = report.find(path) orelse {
        std.debug.print("no error at path \"{s}\" (have {d} errors)\n", .{ path, report.errors.len });
        return error.TestExpectedError;
    };
    try testing.expectEqualStrings(code, e.code);
}

test "required: missing field → missing; present passes; valid input → ok" {
    const schema = [_]Rule{
        .{ .field = "name", .kind = .string, .required = true },
        .{ .field = "note", .kind = .string }, // optional
    };
    var bad = try validateJson(testing.allocator, "{}", &schema);
    defer bad.deinit();
    try testing.expectEqual(@as(usize, 1), bad.errors.len);
    try expectError(&bad, "name", "missing");
    try testing.expectEqualStrings("Field required", bad.errors[0].message);

    var good = try validateJson(testing.allocator, "{\"name\":\"x\"}", &schema);
    defer good.deinit();
    try testing.expect(good.ok());
}

test "type gates: every kind produces its <kind>_type code at the right path" {
    const schema = [_]Rule{
        .{ .field = "s", .kind = .string },
        .{ .field = "i", .kind = .int },
        .{ .field = "f", .kind = .float },
        .{ .field = "b", .kind = .bool },
        .{ .field = "a", .kind = .array },
        .{ .field = "o", .kind = .object },
    };
    var r = try validateJson(testing.allocator,
        \\{"s":1,"i":"x","f":true,"b":3,"a":{},"o":[]}
    , &schema);
    defer r.deinit();
    try testing.expectEqual(@as(usize, 6), r.errors.len);
    try expectError(&r, "s", "string_type");
    try expectError(&r, "i", "int_type");
    try expectError(&r, "f", "float_type");
    try expectError(&r, "b", "bool_type");
    try expectError(&r, "a", "array_type");
    try expectError(&r, "o", "object_type");
}

test "int gate: integral float accepted (JSON Schema), fractional rejected; int passes float" {
    const schema = [_]Rule{
        .{ .field = "n", .kind = .int },
        .{ .field = "x", .kind = .float },
    };
    var ok = try validateJson(testing.allocator, "{\"n\":2.0,\"x\":3}", &schema);
    defer ok.deinit();
    try testing.expect(ok.ok());

    var bad = try validateJson(testing.allocator, "{\"n\":2.5}", &schema);
    defer bad.deinit();
    try expectError(&bad, "n", "int_type");
}

test "null: typed kind rejects, allow_null accepts, .any accepts; constraint skipped on allowed null" {
    const schema = [_]Rule{
        .{ .field = "a", .kind = .int },
        .{ .field = "b", .kind = .int, .allow_null = true, .min = 5 },
        .{ .field = "c", .kind = .any },
    };
    var r = try validateJson(testing.allocator, "{\"a\":null,\"b\":null,\"c\":null}", &schema);
    defer r.deinit();
    try testing.expectEqual(@as(usize, 1), r.errors.len);
    try expectError(&r, "a", "int_type");
}

test "min/max: inclusive bounds → greater_than_equal / less_than_equal" {
    const schema = [_]Rule{
        .{ .field = "n", .kind = .int, .min = 1, .max = 10 },
    };
    var low = try validateJson(testing.allocator, "{\"n\":0}", &schema);
    defer low.deinit();
    try expectError(&low, "n", "greater_than_equal");
    try testing.expectEqualStrings("Input should be greater than or equal to 1", low.errors[0].message);

    var high = try validateJson(testing.allocator, "{\"n\":11}", &schema);
    defer high.deinit();
    try expectError(&high, "n", "less_than_equal");

    var edge = try validateJson(testing.allocator, "{\"n\":10}", &schema);
    defer edge.deinit();
    try testing.expect(edge.ok()); // inclusive
}

test "bounds: every lower bound accepts its exact edge, tree and streaming paths" {
    // Mutation: `n < min` → `n <= min`, and the same flip on the
    // array `min_len` of both the tree path (`checkRule`) and the streaming
    // path (`Walker.closeArray`), all survived -- only the upper edge was
    // pinned. WHY the edge passes: `Rule.min`/`min_len` are inclusive (the
    // JSON Schema `minimum`/`minItems`/`minLength` keywords, pydantic
    // `ge`/`min_length`): a value AT the bound satisfies it, one below fails.
    const schema = [_]Rule{
        .{ .field = "n", .kind = .int, .min = 1 },
        .{ .field = "s", .kind = .string, .min_len = 2 },
        .{ .field = "a", .kind = .array, .min_len = 2 },
    };
    const at_edge = "{\"n\":1,\"s\":\"ab\",\"a\":[1,2]}";
    var tree = try validateJson(testing.allocator, at_edge, &schema);
    defer tree.deinit();
    try testing.expect(tree.ok());
    var stream = try validateJsonStreaming(testing.allocator, at_edge, &schema, .{});
    defer stream.deinit();
    try testing.expect(stream.ok());

    const below = "{\"n\":0,\"s\":\"a\",\"a\":[1]}";
    var tree_bad = try validateJson(testing.allocator, below, &schema);
    defer tree_bad.deinit();
    try testing.expectEqual(@as(usize, 3), tree_bad.errors.len);
    try expectSchemaAgrees(below, &schema);
    try expectSchemaAgrees(at_edge, &schema);
}

test "int gate: an integer beyond i64 is an integer; a typed field bounds it" {
    // It also refused every `u64` above 2^63-1 in `parseInto`.
    const schema = [_]Rule{.{ .field = "n", .kind = .int }};
    var r = try validateJson(testing.allocator, "{\"n\":99999999999999999999}", &schema);
    defer r.deinit();
    try testing.expect(r.ok());
    var frac = try validateJson(testing.allocator, "{\"n\":1e400}", &schema);
    defer frac.deinit();
    try expectError(&frac, "n", "int_type"); // non-finite: no integer
    // What the old gate guarded: a typed field cannot be handed a value it
    // cannot hold -- its bit-width bounds answer, with the path.
    const I = struct { n: i64 };
    var big = try parseInto(I, testing.allocator, "{\"n\":99999999999999999999}");
    defer big.deinit();
    try testing.expect(big == .invalid);
    try expectError(&big.invalid, "n", "less_than_equal");
    const U = struct { n: u64 };
    var umax = try parseInto(U, testing.allocator, "{\"n\":18446744073709551615}");
    defer umax.deinit();
    try testing.expect(umax == .ok);
    try testing.expectEqual(@as(u64, std.math.maxInt(u64)), umax.ok.value.n);
}

test "length: string codes differ from array codes (pydantic)" {
    const schema = [_]Rule{
        .{ .field = "s", .kind = .string, .min_len = 2, .max_len = 4 },
        .{ .field = "a", .kind = .array, .min_len = 1, .max_len = 2 },
    };
    var short = try validateJson(testing.allocator, "{\"s\":\"x\",\"a\":[]}", &schema);
    defer short.deinit();
    try expectError(&short, "s", "string_too_short");
    try expectError(&short, "a", "too_short");

    var long = try validateJson(testing.allocator, "{\"s\":\"abcde\",\"a\":[1,2,3]}", &schema);
    defer long.deinit();
    try expectError(&long, "s", "string_too_long");
    try expectError(&long, "a", "too_long");
}

test "length: string constraints count code points, not bytes (pydantic)" {
    const schema = [_]Rule{
        .{ .field = "s", .kind = .string, .min_len = 4, .max_len = 4 },
    };
    // "café" = 4 code points but 5 UTF-8 bytes (é = 0xC3 0xA9). Byte counting
    // would flag string_too_long; code-point counting accepts it.
    var ok_cp = try validateJson(testing.allocator, "{\"s\":\"café\"}", &schema);
    defer ok_cp.deinit();
    try testing.expect(ok_cp.ok());

    // A 3-code-point multibyte string is below min_len = 4 → string_too_short,
    // even though its byte length (>4) would sneak past a byte comparison.
    var short = try validateJson(testing.allocator, "{\"s\":\"háj\"}", &schema);
    defer short.deinit();
    try expectError(&short, "s", "string_too_short");
}

test "length: invalid UTF-8 under a length rule fails closed (string_unicode)" {
    const schema = [_]Rule{
        .{ .field = "s", .kind = .string, .max_len = 100 },
    };
    // Build a Value with an invalid UTF-8 string directly (JSON parsing would
    // reject such bytes). Fail-closed: no silent byte-length pass.
    var obj: std.json.ObjectMap = .empty;
    defer obj.deinit(testing.allocator);
    try obj.put(testing.allocator, "s", .{ .string = "\xff\xfe\xff" });
    var rep = try validateValue(testing.allocator, .{ .object = obj }, &schema);
    defer rep.deinit();
    try expectError(&rep, "s", "string_unicode");
}

test "numeric: unparseable number_string fails closed, never silently 0" {
    const schema = [_]Rule{
        .{ .field = "x", .kind = .float, .min = -1000, .max = 1000 },
    };
    // A garbage number_string that passes the float type gate but cannot be
    // parsed used to fall back to 0.0 (inside [-1000, 1000]) and pass. It must
    // now produce a validation error instead.
    var obj: std.json.ObjectMap = .empty;
    defer obj.deinit(testing.allocator);
    try obj.put(testing.allocator, "x", .{ .number_string = "not-a-number" });
    var bad = try validateValue(testing.allocator, .{ .object = obj }, &schema);
    defer bad.deinit();
    try testing.expect(!bad.ok());
    try expectError(&bad, "x", "float_type");

    // A well-formed number_string still validates normally (regression guard).
    var obj2: std.json.ObjectMap = .empty;
    defer obj2.deinit(testing.allocator);
    try obj2.put(testing.allocator, "x", .{ .number_string = "42.5" });
    var good = try validateValue(testing.allocator, .{ .object = obj2 }, &schema);
    defer good.deinit();
    try testing.expect(good.ok());
}

test "one_of → enum code with the allowed list in the message" {
    const schema = [_]Rule{
        .{ .field = "color", .kind = .string, .one_of = &.{ "red", "green", "blue" } },
    };
    var bad = try validateJson(testing.allocator, "{\"color\":\"mauve\"}", &schema);
    defer bad.deinit();
    try expectError(&bad, "color", "enum");
    try testing.expectEqualStrings("Input should be one of: red, green, blue", bad.errors[0].message);

    var good = try validateJson(testing.allocator, "{\"color\":\"green\"}", &schema);
    defer good.deinit();
    try testing.expect(good.ok());
}

fn isUpperHex(_: ?*const anyopaque, s: []const u8) bool {
    if (s.len == 0) return false;
    for (s) |c| if (!(std.ascii.isDigit(c) or (c >= 'A' and c <= 'F'))) return false;
    return true;
}

fn hasPrefixCtx(ctx: ?*const anyopaque, s: []const u8) bool {
    const prefix: *const []const u8 = @ptrCast(@alignCast(ctx.?));
    return std.mem.startsWith(u8, s, prefix.*);
}

test "pattern: a caller-supplied matcher (regex stand-in) → string_pattern_mismatch, source in message and schema" {
    const prefix: []const u8 = "sk_";
    const schema = [_]Rule{
        .{ .field = "id", .kind = .string, .pattern = .{ .matcher = .{ .source = "^[0-9A-F]+$", .matchFn = &isUpperHex } } },
        .{ .field = "key", .kind = .string, .pattern = .{ .matcher = .{ .source = "^sk_", .ctx = @ptrCast(&prefix), .matchFn = &hasPrefixCtx } } },
    };
    var good = try validateJson(testing.allocator, "{\"id\":\"BEEF01\",\"key\":\"sk_live\"}", &schema);
    defer good.deinit();
    try testing.expect(good.ok());

    var bad = try validateJson(testing.allocator, "{\"id\":\"beef\",\"key\":\"pk_live\"}", &schema);
    defer bad.deinit();
    try testing.expectEqual(@as(usize, 2), bad.errors.len);
    try expectError(&bad, "id", "string_pattern_mismatch");
    try expectError(&bad, "key", "string_pattern_mismatch");
    try testing.expect(std.mem.find(u8, bad.errors[0].message, "^[0-9A-F]+$") != null);

    // A non-string never reaches the matcher (the kind check reports it).
    var wrong = try validateJson(testing.allocator, "{\"id\":5,\"key\":\"sk_\"}", &schema);
    defer wrong.deinit();
    try testing.expectEqual(@as(usize, 1), wrong.errors.len);

    // The exported JSON Schema states the source verbatim as `pattern`.
    var aw: std.Io.Writer.Allocating = .init(testing.allocator);
    defer aw.deinit();
    try writeJsonSchema(&schema, &aw.writer);
    try testing.expect(std.mem.find(u8, aw.written(), "\"pattern\":\"^[0-9A-F]+$\"") != null);
    try testing.expect(std.mem.find(u8, aw.written(), "\"pattern\":\"^sk_\"") != null);
}

test "pattern: literal / prefix / suffix / charset → string_pattern_mismatch" {
    const schema = [_]Rule{
        .{ .field = "lit", .kind = .string, .pattern = .{ .literal = "on" } },
        .{ .field = "pre", .kind = .string, .pattern = .{ .prefix = "usr_" } },
        .{ .field = "suf", .kind = .string, .pattern = .{ .suffix = ".txt" } },
        .{ .field = "hex", .kind = .string, .pattern = .{ .charset = "0123456789abcdef" } },
    };
    var good = try validateJson(testing.allocator,
        \\{"lit":"on","pre":"usr_7","suf":"a.txt","hex":"c0ffee"}
    , &schema);
    defer good.deinit();
    try testing.expect(good.ok());

    var bad = try validateJson(testing.allocator,
        \\{"lit":"off","pre":"grp_7","suf":"a.png","hex":"c0ffee!"}
    , &schema);
    defer bad.deinit();
    try testing.expectEqual(@as(usize, 4), bad.errors.len);
    for (bad.errors) |e| try testing.expectEqualStrings("string_pattern_mismatch", e.code);
}

test "pattern: charset stops at the FIRST bad byte — one error, not one per bad byte" {
    // The single-bad-char case above ("c0ffee!") can't distinguish a codec
    // that breaks on the first violation from one that keeps scanning and
    // appends once per violating byte — both produce exactly one error when
    // there is only one bad byte. A string with several bytes outside the
    // set is the only way to tell them apart.
    const schema = [_]Rule{
        .{ .field = "hex", .kind = .string, .pattern = .{ .charset = "0123456789abcdef" } },
    };
    var r = try validateJson(testing.allocator,
        \\{"hex":"c0!ffee!!"}
    , &schema);
    defer r.deinit();
    try testing.expectEqual(@as(usize, 1), r.errors.len);
    try expectError(&r, "hex", "string_pattern_mismatch");
}

// ── tests: string formats ───────────────────────────────────────────────────

fn expectFormat(f: Format, valid: []const []const u8, invalid: []const []const u8) !void {
    for (valid) |s| {
        if (!validateFormat(f, s)) {
            std.debug.print("{s}: expected VALID: \"{s}\"\n", .{ @tagName(f), s });
            return error.TestUnexpectedResult;
        }
    }
    for (invalid) |s| {
        if (validateFormat(f, s)) {
            std.debug.print("{s}: expected INVALID: \"{s}\"\n", .{ @tagName(f), s });
            return error.TestUnexpectedResult;
        }
    }
}

test "format truth table: email" {
    try expectFormat(.email, &.{
        "a@b.com",
        "user.name+tag@example.co.uk",
        "x_1!#$%&'*=?@foo-bar.example.com",
        "1@2.3", // all-numeric labels are RFC 1123 legal
    }, &.{
        "",
        "a@b", // no dot in domain
        "@b.com", // empty local
        "a@", // empty domain
        "a b@c.com", // space
        "a@@b.com", // two '@'
        "a@b..com", // empty domain label
        ".a@b.com", // dot at local start
        "a.@b.com", // dot at local end
        "a..b@c.com", // consecutive dots
        "a@-b.com", // hyphen at label start
        (strRepeat("a", 65)) ++ "@b.com", // local > 64
    });
}

test "format truth table: uri + uri_reference" {
    try expectFormat(.uri, &.{
        "https://example.com/path?q=1#frag",
        "mailto:user@example.com",
        "urn:isbn:0451450523",
        "ftp://ftp.example.com:21/files",
        "a+b-c.d://x", // exotic but legal scheme chars
    }, &.{
        "",
        "example.com/path", // no scheme
        "//host/path", // scheme-relative, not absolute
        "http://exa mple.com", // space
        "1http://x", // scheme starts with a digit
        "http://x/%zz", // bad percent escape
        "http://x/%4", // truncated percent escape
        "http://x#a#b", // two fragments
        "http://x/\x01", // control byte
    });
    try expectFormat(.uri_reference, &.{
        "", // empty relative ref is valid (RFC 3986)
        "/path/to?x=1",
        "//host/p",
        "#frag",
        "foo/bar",
        "https://e.com",
    }, &.{
        "a b", // space
        "%3", // truncated escape
        "%GG", // non-hex escape
        "\xff\xfe", // non-URI bytes
    });
}

test "format truth table: uuid (shape only, case-insensitive)" {
    try expectFormat(.uuid, &.{
        "123e4567-e89b-12d3-a456-426614174000",
        "123E4567-E89B-12D3-A456-426614174000",
        "00000000-0000-0000-0000-000000000000", // NIL — version not asserted
        "ffffffff-ffff-ffff-ffff-ffffffffffff",
    }, &.{
        "",
        "123e4567-e89b-12d3-a456-42661417400", // 35 chars
        "123e4567-e89b-12d3-a456-4266141740000", // 37 chars
        "123e4567e89b12d3a456426614174000", // no hyphens
        "123e4567-e89b-12d3-a456-42661417400g", // non-hex
        "123e4567_e89b_12d3_a456_426614174000", // wrong separators
    });
}

test "format truth table: ipv4 + ipv6 (via netaddr, family asserted)" {
    try expectFormat(.ipv4, &.{
        "192.0.2.1",
        "0.0.0.0",
        "255.255.255.255",
    }, &.{
        "",
        "256.0.0.1", // octet out of range
        "::1", // v6 is not v4
        "1.2.3",
        "1.2.3.4.5",
        "01.2.3.4", // leading zero
        "1.2.3.x",
    });
    try expectFormat(.ipv6, &.{
        "2001:db8::1",
        "::1",
        "::",
        "::ffff:192.0.2.1", // v4-mapped parses as the v6 family
        "2001:0db8:0000:0000:0000:0000:0000:0001",
    }, &.{
        "",
        "192.0.2.1", // v4 is not v6
        "2001:db8::1::2", // two '::'
        "gggg::1", // non-hex group
        "2001:db8", // too few groups
        "fe80::1%eth0", // zone rejected by netaddr policy
    });
}

test "format truth table: hostname" {
    try expectFormat(.hostname, &.{
        "foo.example.com",
        "localhost",
        "a",
        "xn--nxasmq6b.example", // punycode shape
        "123.example",
        (strRepeat("a", 63)) ++ ".example", // longest legal label
        // Exactly 253 bytes, the RFC 1035 §2.3.4 255-octet wire limit minus
        // the leading length octet and the root label (mutation:
        // a 254 cap survived, only a 257-byte name was tested):
        (strRepeat("a", 63)) ++ "." ++ (strRepeat("b", 63)) ++ "." ++ (strRepeat("c", 63)) ++ "." ++ (strRepeat("d", 61)),
    }, &.{
        "",
        "-bad.example", // hyphen at label start
        "bad-.example", // hyphen at label end
        "a..b", // empty label
        "foo.example.com.", // trailing dot = empty last label
        "foo_bar.example", // underscore
        (strRepeat("a", 64)) ++ ".example", // label > 63
        (strRepeat("a", 63)) ++ "." ++ (strRepeat("b", 63)) ++ "." ++ (strRepeat("c", 63)) ++ "." ++ (strRepeat("d", 62)), // 254 bytes
        // 257 bytes of valid labels → total-length limit trips:
        (strRepeat("a", 63)) ++ "." ++ (strRepeat("b", 63)) ++ "." ++ (strRepeat("c", 63)) ++ "." ++ (strRepeat("d", 63)) ++ ".e",
    });
}

test "format truth table: date (calendar-correct, incl. leap years)" {
    try expectFormat(.date, &.{
        "2024-02-29", // leap year
        "2000-02-29", // 400-rule leap year
        "2023-12-31",
        "2023-01-01",
        "2023-04-30",
    }, &.{
        "",
        "2023-02-29", // not a leap year
        "1900-02-29", // 100-rule non-leap
        "2024-13-01", // month 13
        "2024-00-10", // month 0
        "2024-01-00", // day 0
        "2024-01-32", // day 32
        "2024-04-31", // April has 30
        "2024-1-01", // not zero-padded
        "20240101", // no separators
        "2024/01/01",
    });
}

test "format truth table: time (a leap second only at 23:59 UTC, RFC 3339 5.7)" {
    try expectFormat(.time, &.{
        "00:00:00Z",
        "23:59:59Z",
        "23:59:60Z", // leap second, 23:59 UTC
        "01:29:60+01:30", // idem, 23:59:60Z
        "07:59:60-16:00",
        "12:30:45.123Z",
        "12:30:45Z",
        "12:30:45z",
        "12:30:45.5+02:00",
        "12:30:45-23:59",
    }, &.{
        "",
        "23:59:59", // no offset: RFC 3339 requires it (`local_time` takes it)
        "12:30:45.123", // idem
        "24:00:00", // hour 24
        "12:60:00", // minute 60
        "12:00:61", // second 61
        "12:00:60Z", // leap second off 23:59 UTC
        "23:59:60+01:00", // 22:59:60Z
        "12:00:00.", // empty fraction
        "12:00:00+2:00", // unpadded offset hour
        "12:00:00+24:00", // offset hour out of range
        "12:00:00+02:60", // offset minute out of range
        "12:00:00X", // junk suffix
        "1:00:00", // not zero-padded
    });
}

test "format truth table: date_time (combined form; T required)" {
    try expectFormat(.date_time, &.{
        "2024-01-02T03:04:05Z",
        "2024-01-02T03:04:05+02:00",
        "2024-01-02t03:04:05z", // lowercase t/z (RFC 3339 case-insensitive)
        "2024-02-29T23:59:60Z", // leap day + leap second
        "2024-01-02T03:04:05.123-07:00",
    }, &.{
        "",
        "2024-01-02T03:04:05", // no offset: RFC 3339 requires it (`local_date_time` takes it)
        "2024-01-02 03:04:05Z", // space instead of T
        "2024-01-0203:04:05Z", // missing separator entirely
        "2023-02-29T00:00:00Z", // invalid date part
        "2024-01-02T25:00:00Z", // invalid time part
        "2024-01-02T03:04:05+2:00", // bad offset
        "2024-01-02T", // no time
        "03:04:05Z", // no date
    });
}

test "format truth table: duration + json_pointer (optional formats)" {
    try expectFormat(.duration, &.{
        "P1Y2M3DT4H5M6S",
        "P1D",
        "PT1S",
        "PT0S",
        "P1W", // week form
        "P3Y6M4DT12H30M5S",
    }, &.{
        "",
        "P", // no components
        "PT", // bare T
        "1Y", // missing P
        "P1S", // time unit in the date part
        "P1D2Y", // out of order
        "PT1S2H", // out of order
        "P1Y1Y", // repeated unit
        "P1W2D", // week form is exclusive
        "-P1D",
        "P1.5D", // fractions not in the cited grammar
    });
    try expectFormat(.json_pointer, &.{
        "", // whole document
        "/",
        "/foo/bar",
        "/a~0b/c~1d", // ~0 and ~1 escapes
        "/foo/0",
    }, &.{
        "foo", // must start with '/'
        "/a~2", // bad escape
        "/a~", // dangling '~'
    });
}

test "format robustness: every format rejects hostile input without panicking" {
    const hostile = [_][]const u8{
        "", // empty
        "\xff\xfe\x80garbage\x00", // non-UTF-8 bytes + NUL
        strRepeat("a", 5000), // huge
        "%", "~", "-", ".", ":", "@", // lone specials near each grammar
    };
    inline for (@typeInfo(Format).@"enum".field_values) |f_value| {
        const format: Format = @fromBackingInt(@intCast(f_value));
        for (hostile) |s| _ = validateFormat(format, s);
    }
    // And the huge/garbage cases really are invalid everywhere.
    inline for (@typeInfo(Format).@"enum".field_values) |f_value| {
        const format: Format = @fromBackingInt(@intCast(f_value));
        // multibyte wants a non-ASCII byte, url_encoded refuses only a bad `%`.
        if (format == .multibyte or format == .url_encoded) continue;
        try testing.expect(!validateFormat(format, "\xff\xfe\x80garbage\x00"));
    }
}

test "format rule: aggregated errors with field paths + the format code" {
    const schema = [_]Rule{
        .{ .field = "email", .kind = .string, .required = true, .format = .email },
        .{ .field = "host", .kind = .string, .format = .hostname },
        .{ .field = "when", .kind = .string, .format = .date_time },
        .{ .field = "peer", .kind = .object, .fields = &.{
            .{ .field = "ip", .kind = .string, .format = .ipv6 },
        } },
    };
    var bad = try validateJson(testing.allocator,
        \\{"email":"not-an-email","host":"-x.example","when":"2024-13-01T00:00:00Z","peer":{"ip":"192.0.2.1"}}
    , &schema);
    defer bad.deinit();
    try testing.expectEqual(@as(usize, 4), bad.errors.len);
    try expectError(&bad, "email", "format");
    try expectError(&bad, "host", "format");
    try expectError(&bad, "when", "format");
    try expectError(&bad, "peer.ip", "format"); // nested path composes
    try testing.expectEqualStrings("Input should be a valid email address", bad.errors[0].message);
    try testing.expectEqualStrings("Input should be a valid IPv6 address", bad.errors[3].message);

    var good = try validateJson(testing.allocator,
        \\{"email":"a@b.com","host":"x.example","when":"2024-01-02T03:04:05Z","peer":{"ip":"2001:db8::1"}}
    , &schema);
    defer good.deinit();
    try testing.expect(good.ok());

    // Wrong type → one <kind>_type error, format never runs (type gate).
    var wrong = try validateJson(testing.allocator, "{\"email\":5}", &schema);
    defer wrong.deinit();
    try expectError(&wrong, "email", "string_type");
    try testing.expect(wrong.find("email").?.code.len > 0);
    for (wrong.errors) |e| try testing.expect(!std.mem.eql(u8, e.code, "format"));
}

test "format rule: applies to coerced query strings too" {
    const schema = [_]Rule{
        .{ .field = "cb", .kind = .string, .required = true, .format = .uri },
    };
    var bad = try validateQuery(testing.allocator, "cb=not%20a%20uri", &schema);
    defer bad.deinit();
    try expectError(&bad, "cb", "format");

    var good = try validateQuery(testing.allocator, "cb=https%3A%2F%2Fe.com%2Fhook", &schema);
    defer good.deinit();
    try testing.expect(good.ok());
}

fn evenCheck(ctx: ?*anyopaque, v: Value) bool {
    const counter: *u32 = @ptrCast(@alignCast(ctx.?));
    counter.* += 1;
    return v == .integer and @rem(v.integer, 2) == 0;
}

test "custom predicate: ctx passthrough, own code/message, runs after type gate" {
    var calls: u32 = 0;
    const schema = [_]Rule{
        .{ .field = "n", .kind = .int, .custom = .{
            .ctx = &calls,
            .check = evenCheck,
            .code = "not_even",
            .message = "Input should be even",
        } },
    };
    var bad = try validateJson(testing.allocator, "{\"n\":3}", &schema);
    defer bad.deinit();
    try expectError(&bad, "n", "not_even");
    try testing.expectEqualStrings("Input should be even", bad.errors[0].message);

    var good = try validateJson(testing.allocator, "{\"n\":4}", &schema);
    defer good.deinit();
    try testing.expect(good.ok());
    try testing.expectEqual(@as(u32, 2), calls);

    // Wrong type → type error only; the predicate never runs.
    var wrong = try validateJson(testing.allocator, "{\"n\":\"x\"}", &schema);
    defer wrong.deinit();
    try expectError(&wrong, "n", "int_type");
    try testing.expectEqual(@as(u32, 2), calls);
}

test "nesting: object fields → dotted paths, array items → indexed paths" {
    const schema = [_]Rule{
        .{ .field = "user", .kind = .object, .required = true, .fields = &.{
            .{ .field = "name", .kind = .string, .required = true },
            .{ .field = "age", .kind = .int, .min = 0 },
        } },
        .{ .field = "tags", .kind = .array, .items = &.{ .field = "", .kind = .string, .min_len = 2 } },
    };
    var r = try validateJson(testing.allocator,
        \\{"user":{"age":-1},"tags":["ok","x",3]}
    , &schema);
    defer r.deinit();
    try testing.expectEqual(@as(usize, 4), r.errors.len);
    try expectError(&r, "user.name", "missing");
    try expectError(&r, "user.age", "greater_than_equal");
    try expectError(&r, "tags[1]", "string_too_short");
    try expectError(&r, "tags[2]", "string_type");
}

test "aggregation: multi-field bad input → ALL errors, in schema order" {
    const schema = [_]Rule{
        .{ .field = "a", .kind = .string, .required = true },
        .{ .field = "b", .kind = .int, .min = 10 },
        .{ .field = "c", .kind = .bool, .required = true },
    };
    var r = try validateJson(testing.allocator, "{\"b\":3}", &schema);
    defer r.deinit();
    try testing.expectEqual(@as(usize, 3), r.errors.len);
    try testing.expectEqualStrings("a", r.errors[0].path);
    try testing.expectEqualStrings("missing", r.errors[0].code);
    try testing.expectEqualStrings("b", r.errors[1].path);
    try testing.expectEqualStrings("greater_than_equal", r.errors[1].code);
    try testing.expectEqualStrings("c", r.errors[2].path);
    try testing.expectEqualStrings("missing", r.errors[2].code);
}

test "root: non-object input → object_type at path \"\"" {
    const schema = [_]Rule{.{ .field = "x", .kind = .int }};
    inline for ([_][]const u8{ "[1,2]", "\"str\"", "42", "null", "true" }) |doc| {
        var r = try validateJson(testing.allocator, doc, &schema);
        defer r.deinit();
        try testing.expectEqual(@as(usize, 1), r.errors.len);
        try expectError(&r, "", "object_type");
    }
}

test "malformed JSON: clean json_invalid error, never a panic" {
    const schema = [_]Rule{.{ .field = "x", .kind = .int }};
    inline for ([_][]const u8{ "", "{", "{\"a\":}", "\x00", "{\"a\":1,}", "[1,", "nul" }) |doc| {
        var r = try validateJson(testing.allocator, doc, &schema);
        defer r.deinit();
        try testing.expectEqual(@as(usize, 1), r.errors.len);
        try expectError(&r, "", "json_invalid");
    }
}

// ── tests: JSON structural limits (DoS) ─────────────────────────────────────

test "limits: depth beyond max_depth → too_deep, rejected before schema runs" {
    // Schema demands a "name" field; the doc is over-deep AND lacks it. The
    // fail-fast scan must win, yielding ONLY too_deep — proof the document is
    // never parsed/validated against the schema.
    const schema = [_]Rule{.{ .field = "name", .kind = .string, .required = true }};
    var r = try validateJsonLimited(testing.allocator, "[[[[[[1]]]]]]", &schema, .{ .max_depth = 4 });
    defer r.deinit();
    try testing.expectEqual(@as(usize, 1), r.errors.len);
    try expectError(&r, "", "too_deep");
    try testing.expectEqualStrings("JSON nesting is too deep", r.errors[0].message);

    // At the boundary (exactly max_depth) the scan passes → normal validation
    // runs (root is an array, not an object → object_type, not too_deep).
    var ok = try validateJsonLimited(testing.allocator, "[[[[1]]]]", &schema, .{ .max_depth = 4 });
    defer ok.deinit();
    try expectError(&ok, "", "object_type");
}

test "limits: array beyond max_array_elements → array_too_large" {
    const schema = [_]Rule{.{ .field = "x", .kind = .int }};
    var r = try validateJsonLimited(testing.allocator, "{\"x\":[1,2,3,4]}", &schema, .{ .max_array_elements = 3 });
    defer r.deinit();
    try testing.expectEqual(@as(usize, 1), r.errors.len);
    try expectError(&r, "", "array_too_large");

    var ok = try validateJsonLimited(testing.allocator, "{\"x\":1}", &schema, .{ .max_array_elements = 3 });
    defer ok.deinit();
    try testing.expect(ok.ok()); // 3-or-fewer arrays fine; x=1 passes .int
}

test "limits: object beyond max_object_members → too_many_fields" {
    const schema = [_]Rule{.{ .field = "a", .kind = .int }};
    var r = try validateJsonLimited(testing.allocator, "{\"a\":1,\"b\":2,\"c\":3}", &schema, .{ .max_object_members = 2 });
    defer r.deinit();
    try testing.expectEqual(@as(usize, 1), r.errors.len);
    try expectError(&r, "", "too_many_fields");

    // Nested object members are counted per-object, not globally.
    var nested = try validateJsonLimited(testing.allocator, "{\"a\":1,\"b\":{\"p\":1,\"q\":2}}", &schema, .{ .max_object_members = 2 });
    defer nested.deinit();
    try testing.expect(nested.ok());
}

test "limits: total node cap → too_many_nodes" {
    const schema = [_]Rule{.{ .field = "x", .kind = .any }};
    // Object(node) + array(node) + 3 ints = 5 value nodes; keys don't count.
    var r = try validateJsonLimited(testing.allocator, "{\"x\":[1,2,3]}", &schema, .{ .max_total_nodes = 4 });
    defer r.deinit();
    try testing.expectEqual(@as(usize, 1), r.errors.len);
    try expectError(&r, "", "too_many_nodes");

    var ok = try validateJsonLimited(testing.allocator, "{\"x\":[1,2,3]}", &schema, .{ .max_total_nodes = 5 });
    defer ok.deinit();
    try testing.expect(ok.ok());
}

test "limits: a document within limits parses and validates as usual" {
    const schema = [_]Rule{
        .{ .field = "name", .kind = .string, .required = true, .min_len = 1 },
        .{ .field = "tags", .kind = .array, .items = &.{ .field = "", .kind = .string } },
    };
    // Well within every default bound.
    var good = try validateJson(testing.allocator,
        \\{"name":"ok","tags":["a","b","c"]}
    , &schema);
    defer good.deinit();
    try testing.expect(good.ok());

    // Escaped strings (which the scanner emits as partial-token runs) are
    // handled: keys and values both counted correctly, no false positive.
    var esc = try validateJsonLimited(testing.allocator,
        \\{"na\tme":"a\"b","tags":["x\ny"]}
    , &([_]Rule{.{ .field = "tags", .kind = .array }}), .{ .max_object_members = 2, .max_array_elements = 2 });
    defer esc.deinit();
    try testing.expect(esc.ok());
}

test "limits: defaults protect a caller who sets nothing (via validateJson)" {
    const schema = [_]Rule{.{ .field = "x", .kind = .int }};
    // 40 levels of nesting > the default max_depth of 32 → rejected out of the
    // box, no explicit Limits passed.
    const deep = (strRepeat("[", 40)) ++ (strRepeat("]", 40));
    var r = try validateJson(testing.allocator, deep, &schema);
    defer r.deinit();
    try testing.expectEqual(@as(usize, 1), r.errors.len);
    try expectError(&r, "", "too_deep");
}

test "limits: malformed JSON still surfaces json_invalid, not a limit code" {
    const schema = [_]Rule{.{ .field = "x", .kind = .int }};
    // Over-deep for this tiny limit AND truncated: the scan defers to the
    // parser, so the diagnosis stays json_invalid.
    var r = try validateJsonLimited(testing.allocator, "{\"a\":", &schema, .{ .max_depth = 1 });
    defer r.deinit();
    try expectError(&r, "", "json_invalid");
}

test "Builder.dedupeFrom: only a matching (path, code) PAIR is a duplicate" {
    // A second-pass entry that shares only the path (not the code) with a
    // first-pass entry, or only the code (not the path), is a genuinely
    // distinct error and must survive. Testing this only through
    // `parseIntoLimited`'s two real schema passes made it hard to force a
    // partial-match case on purpose, so this drives `dedupeFrom` directly.
    var b = Builder.init(testing.allocator);
    defer b.abort();
    try b.append("a", "code1", "first-pass entry on a");
    try b.append("b", "code2", "first-pass entry on b");
    const first_pass_len = b.list.items.len;
    try testing.expectEqual(@as(usize, 2), first_pass_len);

    // Second pass: same path as the first entry, but a different code —
    // NOT a duplicate of it.
    try b.append("a", "code2", "second-pass entry on a, different code");
    // Second pass: same code as the second entry, but a different path —
    // NOT a duplicate of it either.
    try b.append("c", "code2", "second-pass entry on c, same code as b");
    // Second pass: an exact (path, code) repeat of the first entry — THIS
    // one is the real duplicate `dedupeFrom` exists to remove.
    try b.append("a", "code1", "second-pass exact repeat of the first entry");

    b.dedupeFrom(first_pass_len);

    try testing.expectEqual(@as(usize, 4), b.list.items.len);
    try testing.expectEqualStrings("a", b.list.items[0].path);
    try testing.expectEqualStrings("code1", b.list.items[0].code);
    try testing.expectEqualStrings("b", b.list.items[1].path);
    try testing.expectEqualStrings("code2", b.list.items[1].code);
    try testing.expectEqualStrings("a", b.list.items[2].path);
    try testing.expectEqualStrings("code2", b.list.items[2].code);
    try testing.expectEqualStrings("c", b.list.items[3].path);
    try testing.expectEqualStrings("code2", b.list.items[3].code);
}

test "limits: parseIntoLimited rejects over-limit body before decoding T" {
    var result = try parseIntoLimited(Widget, testing.allocator,
        \\{"name":"n","qty":1,"tags":["a","b","c","d"]}
    , .{ .max_array_elements = 2 });
    defer result.deinit();
    try testing.expect(result == .invalid);
    try testing.expectEqual(@as(usize, 1), result.invalid.errors.len);
    try expectError(&result.invalid, "", "array_too_large");
}

test "limits: jsonLimitError is null within bounds, set past them" {
    try testing.expectEqual(@as(?Error, null), try jsonLimitError(testing.allocator, "{\"a\":[1,2,3]}", .{}));
    const v = (try jsonLimitError(testing.allocator, "[1,2,3,4,5]", .{ .max_array_elements = 4 })).?;
    try testing.expectEqualStrings("array_too_large", v.code);
    try testing.expectEqualStrings("", v.path);
}

test "golden: the 400 error-body JSON is well-formed and byte-stable" {
    const schema = [_]Rule{
        .{ .field = "name", .kind = .string, .required = true },
        .{ .field = "qty", .kind = .int, .min = 1 },
    };
    var r = try validateJson(testing.allocator, "{\"qty\":0}", &schema);
    defer r.deinit();

    var buf: [512]u8 = undefined;
    var w: std.Io.Writer = .fixed(&buf);
    try r.writeJson(&w);
    try testing.expectEqualStrings(
        \\{"errors":[{"path":"name","code":"missing","message":"Field required"},{"path":"qty","code":"greater_than_equal","message":"Input should be greater than or equal to 1"}]}
    , w.buffered());

    // And it round-trips as JSON.
    var parsed = try std.json.parseFromSlice(Value, testing.allocator, w.buffered(), .{});
    defer parsed.deinit();
    try testing.expectEqual(@as(usize, 2), parsed.value.object.get("errors").?.array.items.len);
}

// ── tests: query + path params ──────────────────────────────────────────────

fn isTrue(_: ?*anyopaque, v: Value) bool {
    return v == .bool and v.bool;
}

test "query: coercion int/float/bool + parsing-failure codes" {
    const schema = [_]Rule{
        .{ .field = "n", .kind = .int, .required = true },
        .{ .field = "x", .kind = .float },
        .{ .field = "b", .kind = .bool },
    };
    var good = try validateQuery(testing.allocator, "n=42&x=3.5&b=true", &schema);
    defer good.deinit();
    try testing.expect(good.ok());

    var good2 = try validateQuery(testing.allocator, "n=-7&b=0", &schema);
    defer good2.deinit();
    try testing.expect(good2.ok());

    // "1" coerces to TRUE, as "0" does to false -- pydantic's lax str→bool
    // set (mutation: dropping "1" survived). The custom check sees
    // the coerced value (`Custom.check` doc), so "1" → false would fail too.
    const want_true = [_]Rule{.{ .field = "b", .kind = .bool, .custom = .{ .check = isTrue, .code = "not_true", .message = "" } }};
    var one = try validateQuery(testing.allocator, "b=1", &want_true);
    defer one.deinit();
    try testing.expect(one.ok());

    var bad = try validateQuery(testing.allocator, "n=abc&x=1e&b=yep", &schema);
    defer bad.deinit();
    try testing.expectEqual(@as(usize, 3), bad.errors.len);
    try expectError(&bad, "n", "int_parsing");
    try expectError(&bad, "x", "float_parsing");
    try expectError(&bad, "b", "bool_parsing");
}

test "query: constraints run on the coerced values" {
    const schema = [_]Rule{
        .{ .field = "limit", .kind = .int, .min = 1, .max = 100 },
        .{ .field = "sort", .kind = .string, .one_of = &.{ "asc", "desc" } },
        .{ .field = "q", .kind = .string, .required = true, .min_len = 2 },
    };
    var bad = try validateQuery(testing.allocator, "limit=500&sort=up", &schema);
    defer bad.deinit();
    try testing.expectEqual(@as(usize, 3), bad.errors.len);
    try expectError(&bad, "limit", "less_than_equal");
    try expectError(&bad, "sort", "enum");
    try expectError(&bad, "q", "missing");
}

test "query: percent-decoding, '+' → space, first duplicate wins, valueless key" {
    const schema = [_]Rule{
        .{ .field = "name", .kind = .string, .pattern = .{ .literal = "John Doe" } },
        .{ .field = "sym", .kind = .string, .pattern = .{ .literal = "a&b=c" } },
        .{ .field = "n", .kind = .int, .max = 1 },
        .{ .field = "flag", .kind = .string, .max_len = 0 },
    };
    // name: '+' decodes; sym: %26='&' %3D='='; n twice → first (1) wins;
    // flag has no '=' → value "".
    var r = try validateQuery(testing.allocator, "name=John+Doe&sym=a%26b%3Dc&n=1&n=9&flag", &schema);
    defer r.deinit();
    try testing.expect(r.ok());

    // Invalid escapes pass through literally (lenient).
    const lenient = [_]Rule{.{ .field = "v", .kind = .string, .pattern = .{ .literal = "%zz%4" } }};
    var l = try validateQuery(testing.allocator, "v=%zz%4", &lenient);
    defer l.deinit();
    try testing.expect(l.ok());
}

const TypedQuery = struct {
    q: []const u8,
    limit: u8 = 20,
    offset: ?u32 = null,
    ratio: f32 = 1.0,
    exact: bool = false,
    sort: enum { asc, desc } = .asc,
    code: [2]u8 = "cz".*,

    pub const validate_rules: []const Rule = &.{
        .{ .field = "q", .kind = .string, .min_len = 2 },
        .{ .field = "limit", .kind = .int, .min = 1, .max = 100 },
    };
};

test "parseQueryLeaky: every field kind decodes; defaults fill the rest" {
    var arena: std.heap.ArenaAllocator = .init(testing.allocator);
    defer arena.deinit();
    const query = "q=zig&limit=50&offset=7&ratio=0.5&exact=true&sort=desc&code=de";
    const r = try parseQueryLeaky(TypedQuery, arena.allocator(), query, .{});
    const v = r.ok;
    try testing.expectEqualStrings("zig", v.q);
    // Needed no decoding: borrowed from the query, not copied.
    try testing.expect(v.q.ptr == query[2..].ptr);
    try testing.expectEqual(@as(u8, 50), v.limit);
    try testing.expectEqual(@as(?u32, 7), v.offset);
    try testing.expectEqual(@as(f32, 0.5), v.ratio);
    try testing.expect(v.exact);
    try testing.expectEqual(.desc, v.sort);
    try testing.expectEqualStrings("de", &v.code);

    const d = (try parseQueryLeaky(TypedQuery, arena.allocator(), "q=zig", .{})).ok;
    try testing.expectEqual(@as(u8, 20), d.limit);
    try testing.expectEqual(@as(?u32, null), d.offset);
    try testing.expectEqual(@as(f32, 1.0), d.ratio);
    try testing.expect(!d.exact);
    try testing.expectEqual(.asc, d.sort);
    try testing.expectEqualStrings("cz", &d.code);
}

test "parseQueryLeaky: Rule.cross in validate_rules runs on the coerced values" {
    const Range = struct {
        lo: u32 = 0,
        hi: u32 = 0,
        pub const validate_rules: []const Rule = &.{
            .{ .field = "hi", .kind = .int, .cross = &.{.{ .op = .gte_field, .other = "lo" }} },
        };
    };
    var arena: std.heap.ArenaAllocator = .init(testing.allocator);
    defer arena.deinit();
    const ok = (try parseQueryLeaky(Range, arena.allocator(), "lo=3&hi=9", .{})).ok;
    try testing.expectEqual(@as(u32, 9), ok.hi);
    const bad = try parseQueryLeaky(Range, arena.allocator(), "lo=9&hi=3", .{});
    try testing.expect(bad == .invalid);
    try testing.expectEqualStrings("hi", bad.invalid.errors[0].path);
    try testing.expectEqualStrings("greater_than_equal_field", bad.invalid.errors[0].code);
}

test "parseQueryLeaky: decoding, first duplicate wins, encoded key, unknown keys ignored" {
    var arena: std.heap.ArenaAllocator = .init(testing.allocator);
    defer arena.deinit();
    const v = (try parseQueryLeaky(TypedQuery, arena.allocator(), "x=1&%71=John+Doe%21&limit=3&limit=9&&flag", .{})).ok;
    try testing.expectEqualStrings("John Doe!", v.q);
    try testing.expectEqual(@as(u8, 3), v.limit);
}

test "parseQueryLeaky: the text coercions the query oracle found broken" {
    // Each assertion is one departure `query_oracle_test.zig` caught; see `checkCoerced` and the bounds in `checkRule`.
    const Q = struct {
        id: u64 = 0,
        price: f64 = 0,
        on: bool = false,
        name: []const u8 = "",

        pub const validate_rules: []const Rule = &.{.{ .field = "price", .kind = .float, .min = 0, .max = 100 }};
    };
    var arena: std.heap.ArenaAllocator = .init(testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();

    // A u64 past i64 decodes; it used to be `int_parsing`.
    const v = (try parseQueryLeaky(Q, a, "id=18446744073709551615&on=on&price=1_0.5", .{})).ok;
    try testing.expectEqual(std.math.maxInt(u64), v.id);
    try testing.expect(v.on); // pydantic's `on`
    try testing.expectEqual(@as(f64, 10.5), v.price);

    // NaN is inside no bound.
    const nan = (try parseQueryLeaky(Q, a, "price=nan", .{})).invalid;
    try testing.expectEqual(@as(usize, 2), nan.errors.len);
    try testing.expectEqualStrings("greater_than_equal", nan.errors[0].code);
    try testing.expectEqualStrings("less_than_equal", nan.errors[1].code);

    // `std.fmt` spellings no reference takes; bytes that are not UTF-8.
    const bad = (try parseQueryLeaky(Q, a, "id=1__0&price=0x10&name=%ff", .{})).invalid;
    try testing.expectEqual(@as(usize, 3), bad.errors.len);
    try expectError(&bad, "id", "int_parsing");
    try expectError(&bad, "price", "float_parsing");
    try expectError(&bad, "name", "string_unicode");
}

test "parseQueryLeaky: every broken field is reported, derived and declared rules deduped" {
    var arena: std.heap.ArenaAllocator = .init(testing.allocator);
    defer arena.deinit();
    const r = (try parseQueryLeaky(TypedQuery, arena.allocator(), "limit=300&offset=-1&ratio=x&exact=maybe&sort=up&code=abc", .{})).invalid;
    try testing.expectEqual(@as(usize, 7), r.errors.len);
    try expectError(&r, "q", "missing");
    // 300 breaks the derived bound (255) and the declared one (100) alike:
    // one error, not two.
    try expectError(&r, "limit", "less_than_equal");
    try expectError(&r, "offset", "greater_than_equal");
    try expectError(&r, "ratio", "float_parsing");
    try expectError(&r, "exact", "bool_parsing");
    try expectError(&r, "sort", "enum");
    try expectError(&r, "code", "string_bytes_too_long");

    // `validate_rules` runs too; a field failing both passes the same way
    // is one error.
    const short = (try parseQueryLeaky(TypedQuery, arena.allocator(), "q=z&limit=0", .{})).invalid;
    try testing.expectEqual(@as(usize, 2), short.errors.len);
    try expectError(&short, "q", "string_too_short");
    try expectError(&short, "limit", "greater_than_equal");

    // `?U` without a default is required, as it is for `parseInto`.
    const Opt = struct { page: ?u32 };
    const missing = (try parseQueryLeaky(Opt, arena.allocator(), "", .{})).invalid;
    try expectError(&missing, "page", "missing");

    const capped = (try parseQueryLeaky(TypedQuery, arena.allocator(), "ratio=x&exact=maybe", .{ .max_errors = 1 })).invalid;
    try testing.expectEqual(@as(usize, 1), capped.errors.len);
}

test "parseQueryLeaky: a declared rule for a parameter T does not decode still checks it" {
    const Paged = struct {
        page: u32 = 1,
        pub const validate_rules: []const Rule = &.{
            .{ .field = "token", .kind = .string, .required = true, .min_len = 8 },
        };
    };
    var arena: std.heap.ArenaAllocator = .init(testing.allocator);
    defer arena.deinit();
    const missing = (try parseQueryLeaky(Paged, arena.allocator(), "page=2", .{})).invalid;
    try expectError(&missing, "token", "missing");
    const short = (try parseQueryLeaky(Paged, arena.allocator(), "t%6Fken=abc", .{})).invalid;
    try expectError(&short, "token", "string_too_short");
    const v = (try parseQueryLeaky(Paged, arena.allocator(), "token=abcdefgh&page=2", .{})).ok;
    try testing.expectEqual(@as(u32, 2), v.page);
}

test "parseQueryLeaky: runs in a fixed buffer, and says so when it does not fit" {
    var buf: [256]u8 = undefined;
    var fba: std.heap.FixedBufferAllocator = .init(&buf);
    const v = (try parseQueryLeaky(TypedQuery, fba.allocator(), "q=a%20b", .{})).ok;
    try testing.expectEqualStrings("a b", v.q);

    var tiny: [4]u8 = undefined;
    var small: std.heap.FixedBufferAllocator = .init(&tiny);
    try testing.expectError(error.OutOfMemory, parseQueryLeaky(TypedQuery, small.allocator(), "q=%61%62%63%64%65", .{}));
}

test "componentEql agrees with decodeComponent" {
    var arena: std.heap.ArenaAllocator = .init(testing.allocator);
    defer arena.deinit();
    const raws = [_][]const u8{ "", "a", "a+b", "%41", "%4", "%", "%zz", "a%2", "%2B+", "user%5Fid", "%%41", "x%41%" };
    for (raws) |raw| {
        const decoded = try decodeComponent(arena.allocator(), raw);
        try testing.expect(componentEql(raw, decoded));
        const longer = try std.mem.concat(arena.allocator(), u8, &.{ decoded, "z" });
        try testing.expect(!componentEql(raw, longer));
        if (decoded.len != 0) {
            try testing.expect(!componentEql(raw, decoded[0 .. decoded.len - 1]));
            const other = try arena.allocator().dupe(u8, decoded);
            other[other.len - 1] +%= 1;
            try testing.expect(!componentEql(raw, other));
        }
    }
}

test "params: validateParams over router.Params (raw segments, coerce+check)" {
    var params: router.Params = .{};
    params.entries[0] = .{ .name = "id", .value = "42" };
    params.entries[1] = .{ .name = "slug", .value = "hello-world" };
    params.len = 2;

    const schema = [_]Rule{
        .{ .field = "id", .kind = .int, .required = true, .min = 1 },
        .{ .field = "slug", .kind = .string, .pattern = .{ .charset = "abcdefghijklmnopqrstuvwxyz-" } },
        .{ .field = "missing_one", .kind = .string, .required = true },
    };
    var r = try validateParams(testing.allocator, &params, &schema);
    defer r.deinit();
    try testing.expectEqual(@as(usize, 1), r.errors.len);
    try expectError(&r, "missing_one", "missing");

    params.entries[0].value = "0";
    var low = try validateParams(testing.allocator, &params, &schema);
    defer low.deinit();
    try expectError(&low, "id", "greater_than_equal");
}

test "params: validateParams over a lookup that is not router.Params" {
    // A server with its own params type (no `router` in its API) — anything
    // with `get(name) ?[]const u8`, by value or by pointer.
    const Pairs = struct {
        names: []const []const u8,
        values: []const []const u8,
        pub fn get(p: @This(), name: []const u8) ?[]const u8 {
            for (p.names, p.values) |n, v| if (std.mem.eql(u8, n, name)) return v;
            return null;
        }
    };
    const pairs: Pairs = .{ .names = &.{ "id", "tag" }, .values = &.{ "x7", "ok" } };
    const schema = [_]Rule{
        .{ .field = "id", .kind = .int, .required = true },
        .{ .field = "tag", .kind = .string, .one_of = &.{ "ok", "no" } },
        .{ .field = "absent", .kind = .string, .required = true },
    };
    inline for (.{ pairs, &pairs }) |lookup| {
        var r = try validateParams(testing.allocator, lookup, &schema);
        defer r.deinit();
        try testing.expectEqual(@as(usize, 2), r.errors.len);
        try expectError(&r, "id", "int_parsing");
        try expectError(&r, "absent", "missing");
    }
}

test "query: Rule.cross runs on the coerced values (eq, ne, orderings, presence ops)" {
    const schema = [_]Rule{
        .{ .field = "min", .kind = .int },
        .{ .field = "max", .kind = .int, .cross = &.{.{ .op = .gte_field, .other = "min" }} },
        .{ .field = "pw", .kind = .string },
        .{ .field = "pw2", .kind = .string, .cross = &.{.{ .op = .eq_field, .other = "pw" }} },
        .{ .field = "a", .kind = .string, .cross = &.{.{ .op = .ne_field, .other = "pw" }} },
        .{ .field = "mode", .kind = .string },
        .{ .field = "key", .kind = .string, .cross = &.{.{ .op = .required_if, .other = "mode", .value = "secure" }} },
        .{ .field = "plain", .kind = .string, .cross = &.{ .{ .op = .required_with, .other = "extra" }, .{ .op = .required_without, .other = "mode" } } },
    };
    var ok = try validateQuery(testing.allocator, "min=2&max=10&pw=x&pw2=x&a=y&mode=open&plain=1", &schema);
    defer ok.deinit();
    try testing.expect(ok.ok());

    // Numbers compare as numbers, not text: "9" vs "10".
    var num = try validateQuery(testing.allocator, "min=9&max=10&plain=1&mode=m", &schema);
    defer num.deinit();
    try testing.expect(num.ok());
    var low = try validateQuery(testing.allocator, "min=10&max=9&plain=1&mode=m", &schema);
    defer low.deinit();
    try testing.expectEqual(@as(usize, 1), low.errors.len);
    try expectError(&low, "max", "greater_than_equal_field");
    try testing.expectEqualStrings("min", low.errors[0].param);

    // eq: a mismatch and a missing sibling fail; ne: equal fails, missing passes.
    var bad = try validateQuery(testing.allocator, "pw=x&pw2=z&a=x&mode=m&plain=1", &schema);
    defer bad.deinit();
    try expectError(&bad, "pw2", "field_mismatch");
    try expectError(&bad, "a", "field_equal");
    try testing.expectEqual(@as(usize, 2), bad.errors.len);
    var gone = try validateQuery(testing.allocator, "pw2=z&a=q&mode=m&plain=1", &schema);
    defer gone.deinit();
    try expectError(&gone, "pw2", "field_mismatch");
    try testing.expectEqual(@as(usize, 1), gone.errors.len);

    // Presence ops: required_if, required_without.
    var pres = try validateQuery(testing.allocator, "mode=secure", &schema);
    defer pres.deinit();
    try expectError(&pres, "key", "missing");
    try testing.expectEqual(@as(usize, 1), pres.errors.len); // plain: `extra` absent, `mode` present -> not required
    var nomode = try validateQuery(testing.allocator, "", &schema);
    defer nomode.deinit();
    try expectError(&nomode, "plain", "missing"); // required_without: `mode` is absent
    try testing.expectEqual(@as(usize, 1), nomode.errors.len);
    var with = try validateQuery(testing.allocator, "mode=open&extra=1", &schema);
    defer with.deinit();
    try expectError(&with, "plain", "missing"); // required_with: `extra` is sent
}

test "query: Rule.cross -- a sibling that is no rule of the schema, a value that failed its own coercion" {
    const schema = [_]Rule{
        .{ .field = "n", .kind = .int, .cross = &.{.{ .op = .lt_field, .other = "limit" }} },
        .{ .field = "m", .kind = .int, .cross = &.{.{ .op = .eq_field, .other = "n" }} },
    };
    // `limit` is named only by the cross entry: coerced as `n`'s kind (int), compared by value.
    var a = try validateQuery(testing.allocator, "n=5&limit=12&m=5", &schema);
    defer a.deinit();
    try testing.expectEqual(@as(usize, 0), a.errors.len);
    // `n` is not an integer: its own error only, no comparison noise, and `m` sees an incomparable sibling.
    var b = try validateQuery(testing.allocator, "n=x&limit=12&m=5", &schema);
    defer b.deinit();
    try expectError(&b, "n", "int_parsing");
    try expectError(&b, "m", "field_mismatch");
    try testing.expectEqual(@as(usize, 2), b.errors.len);
    // A sibling-only name that does not coerce: incomparable, the ordering fails.
    var b2 = try validateQuery(testing.allocator, "n=5&limit=big&m=5", &schema);
    defer b2.deinit();
    try expectError(&b2, "n", "less_than_field");
    // Two sibling-only names: each keeps its own slot.
    const two = [_]Rule{
        .{ .field = "n", .kind = .int, .cross = &.{ .{ .op = .lt_field, .other = "hi" }, .{ .op = .gt_field, .other = "lo" } } },
    };
    var t1 = try validateQuery(testing.allocator, "n=5&hi=9&lo=1", &two);
    defer t1.deinit();
    try testing.expect(t1.ok());
    var t2 = try validateQuery(testing.allocator, "n=5&hi=9&lo=7", &two);
    defer t2.deinit();
    try expectError(&t2, "n", "greater_than_field");
    try testing.expectEqual(@as(usize, 1), t2.errors.len);
    // Invalid UTF-8 on a `.any` value: its own `string_unicode`, no comparison on top; a sibling like that is incomparable.
    const any = [_]Rule{
        .{ .field = "p", .kind = .any },
        .{ .field = "q", .kind = .any, .cross = &.{.{ .op = .eq_field, .other = "p" }} },
    };
    var w1 = try validateQuery(testing.allocator, "p=a&q=%FF", &any);
    defer w1.deinit();
    try expectError(&w1, "q", "string_unicode");
    try testing.expectEqual(@as(usize, 1), w1.errors.len);
    var w2 = try validateQuery(testing.allocator, "p=%FF&q=a", &any);
    defer w2.deinit();
    try expectError(&w2, "p", "string_unicode");
    try expectError(&w2, "q", "field_mismatch");
    // A present value that does not coerce is present but incomparable: a sibling like that still
    // triggers `required_with`, and as the rule's own value it is never treated as absent.
    const bad = [_]Rule{
        .{ .field = "ni", .kind = .int },
        .{ .field = "nf", .kind = .float },
        .{ .field = "nb", .kind = .bool },
        .{ .field = "r1", .kind = .string, .cross = &.{.{ .op = .required_with, .other = "ni" }} },
        .{ .field = "r2", .kind = .string, .cross = &.{.{ .op = .required_with, .other = "nf" }} },
        .{ .field = "r3", .kind = .string, .cross = &.{.{ .op = .required_with, .other = "nb" }} },
        .{ .field = "si", .kind = .int, .cross = &.{.{ .op = .required_without, .other = "zz" }} },
        .{ .field = "sf", .kind = .float, .cross = &.{.{ .op = .required_without, .other = "zz" }} },
        .{ .field = "sb", .kind = .bool, .cross = &.{.{ .op = .required_without, .other = "zz" }} },
    };
    var bd = try validateQuery(testing.allocator, "ni=x&nf=y&nb=z&si=x&sf=y&sb=z", &bad);
    defer bd.deinit();
    try testing.expectEqual(@as(usize, 9), bd.errors.len);
    for ([_][]const u8{ "r1", "r2", "r3" }) |f| try expectError(&bd, f, "missing");
    try expectError(&bd, "si", "int_parsing");
    try expectError(&bd, "sf", "float_parsing");
    try expectError(&bd, "sb", "bool_parsing");
    // A cross rule on an array kind (not a query shape): its type error only.
    const arr = [_]Rule{
        .{ .field = "p", .kind = .any },
        .{ .field = "q", .kind = .array, .cross = &.{ .{ .op = .eq_field, .other = "p" }, .{ .op = .required_if, .other = "p", .value = "a" } } },
    };
    var w3 = try validateQuery(testing.allocator, "p=a&q=a", &arr);
    defer w3.deinit();
    try expectError(&w3, "q", "array_type");
    try testing.expectEqual(@as(usize, 1), w3.errors.len);
    // Rule.code / message overrides apply to a cross error as in a body.
    const over = [_]Rule{
        .{ .field = "a", .kind = .int },
        .{ .field = "b", .kind = .int, .code = "bad_range", .cross = &.{.{ .op = .gt_field, .other = "a" }} },
    };
    var c = try validateQuery(testing.allocator, "a=3&b=3", &over);
    defer c.deinit();
    try expectError(&c, "b", "bad_range");
    // The middleware's entry point is the same function: no cross rule, no cost.
    var d = try validateQuery(testing.allocator, "", &over);
    defer d.deinit();
    try testing.expect(d.ok());
}

test "params: Rule.cross over validateParams (router.Params and a foreign lookup, by value and pointer)" {
    var params: router.Params = .{};
    params.entries[0] = .{ .name = "from", .value = "5" };
    params.entries[1] = .{ .name = "to", .value = "3" };
    params.len = 2;
    const schema = [_]Rule{
        .{ .field = "from", .kind = .int },
        .{ .field = "to", .kind = .int, .cross = &.{.{ .op = .gte_field, .other = "from" }} },
    };
    var r = try validateParams(testing.allocator, &params, &schema);
    defer r.deinit();
    try expectError(&r, "to", "greater_than_equal_field");
    params.entries[1].value = "5";
    var ok = try validateParams(testing.allocator, &params, &schema);
    defer ok.deinit();
    try testing.expect(ok.ok());

    const Pairs = struct {
        names: []const []const u8,
        values: []const []const u8,
        pub fn get(p: @This(), name: []const u8) ?[]const u8 {
            for (p.names, p.values) |n, v| if (std.mem.eql(u8, n, name)) return v;
            return null;
        }
    };
    const pairs: Pairs = .{ .names = &.{ "from", "to" }, .values = &.{ "9", "4" } };
    inline for (.{ pairs, &pairs }) |lookup| {
        var e = try validateParams(testing.allocator, lookup, &schema);
        defer e.deinit();
        try expectError(&e, "to", "greater_than_equal_field");
        try testing.expectEqual(@as(usize, 1), e.errors.len);
    }
}

test "every allocation failure point: no leak, no double free" {
    // `checkAllAllocationFailures` fails each allocation in turn; the testing
    // allocator reports a leak or a double free on any of those paths.
    const T = struct {
        name: []const u8,
        age: u8,
        tags: []const []const u8 = &.{},
        pub const validate_rules: []const Rule = &.{.{ .field = "name", .kind = .string, .min_len = 2 }};
    };
    const bodies = [_][]const u8{
        \\{"name":"Ada","age":36,"tags":["a","b"]}
        , // valid: fails inside the decode after validation passed
        \\{"name":"A","age":"x","tags":[1]}
        , // invalid: fails while aggregating errors
        \\{"name":
        , // malformed
    };
    const schema = [_]Rule{
        .{ .field = "name", .kind = .string, .required = true, .min_len = 2 },
        .{ .field = "age", .kind = .int, .min = 0 },
        .{ .field = "tags", .kind = .array, .max_len = 4 },
    };
    const S = struct {
        fn parse(gpa_in: Allocator, body: []const u8) !void {
            var no_resize: NoResize = .{ .inner = gpa_in };
            const gpa = no_resize.allocator();
            var r = try parseIntoLimited(T, gpa, body, .{});
            r.deinit();
        }
        fn json(gpa_in: Allocator, body: []const u8, rules: []const Rule) !void {
            var no_resize: NoResize = .{ .inner = gpa_in };
            const gpa = no_resize.allocator();
            var r = try validateJsonLimited(gpa, body, rules, .{});
            r.deinit();
        }
        fn query(gpa_in: Allocator, q: []const u8, rules: []const Rule) !void {
            var no_resize: NoResize = .{ .inner = gpa_in };
            const gpa = no_resize.allocator();
            var r = try validateQuery(gpa, q, rules);
            r.deinit();
        }
    };
    for (bodies) |body| {
        try testing.checkAllAllocationFailures(testing.allocator, S.parse, .{body});
        try testing.checkAllAllocationFailures(testing.allocator, S.json, .{ body, @as([]const Rule, &schema) });
    }
    const qschema = [_]Rule{
        .{ .field = "name", .kind = .string, .required = true, .min_len = 2 },
        .{ .field = "age", .kind = .int },
    };
    try testing.checkAllAllocationFailures(testing.allocator, S.query, .{ "name=a%20b&age=x", @as([]const Rule, &qschema) });
}

// ── tests: the streaming path agrees with the tree path ────────────────────

fn lessError(_: void, x: Error, y: Error) bool {
    return switch (std.mem.order(u8, x.path, y.path)) {
        .lt => true,
        .gt => false,
        .eq => switch (std.mem.order(u8, x.code, y.code)) {
            .lt => true,
            .gt => false,
            .eq => std.mem.lessThan(u8, x.message, y.message),
        },
    };
}

/// Same errors, order aside (the streaming path reports in document order).
fn expectSameErrors(want: []const Error, got: []const Error) !void {
    const a = try testing.allocator.dupe(Error, want);
    defer testing.allocator.free(a);
    const b = try testing.allocator.dupe(Error, got);
    defer testing.allocator.free(b);
    std.mem.sort(Error, a, {}, lessError);
    std.mem.sort(Error, b, {}, lessError);
    if (a.len != b.len) {
        std.debug.print("\ntree: {d} errors, stream: {d}\n", .{ a.len, b.len });
        for (a) |e| std.debug.print("  tree   {s} {s} {s}\n", .{ e.path, e.code, e.message });
        for (b) |e| std.debug.print("  stream {s} {s} {s}\n", .{ e.path, e.code, e.message });
        return error.TestExpectedEqual;
    }
    for (a, b) |x, y| {
        try testing.expectEqualStrings(x.path, y.path);
        try testing.expectEqualStrings(x.code, y.code);
        try testing.expectEqualStrings(x.message, y.message);
        try testing.expectEqualStrings(x.param, y.param);
    }
}

/// Run both runtime-schema paths on `body` and require the same outcome.
fn expectSchemaAgrees(body: []const u8, schema: []const Rule) !void {
    var tree = try validateJson(testing.allocator, body, schema);
    defer tree.deinit();
    var stream = try validateJsonStreaming(testing.allocator, body, schema, .{});
    defer stream.deinit();
    try expectSameErrors(tree.errors, stream.errors);
}

/// When `parseOnePass` answers `body`, require `parseMultiPass`'s answer:
/// the same errors, or equal decoded values. Returns whether it answered.
fn expectOnePassAgrees(comptime T: type, body: []const u8, limits: Limits) !bool {
    const extra: []const Rule = comptime typedExtra(T);
    var one_arena = std.heap.ArenaAllocator.init(testing.allocator);
    defer one_arena.deinit();
    const one = try parseOnePass(T, one_arena.allocator(), body, limits, extra) orelse return false;
    var multi_arena = std.heap.ArenaAllocator.init(testing.allocator);
    defer multi_arena.deinit();
    const multi = try parseMultiPass(T, multi_arena.allocator(), body, limits, extra);
    switch (multi) {
        .ok => |v| {
            if (one != .ok) {
                std.debug.print("\nmulti-pass ok, one pass invalid:\n", .{});
                for (one.invalid.errors) |e| std.debug.print("  {s} {s} {s}\n", .{ e.path, e.code, e.message });
                return error.TestExpectedEqual;
            }
            try testing.expectEqualDeep(v, one.ok);
        },
        .invalid => |r| {
            if (one != .invalid) {
                std.debug.print("\nmulti-pass invalid ({d} errors), one pass ok\n", .{r.errors.len});
                return error.TestExpectedEqual;
            }
            try expectSameErrors(r.errors, one.invalid.errors);
        },
    }
    return true;
}

/// Run both typed paths on `body` and require the same outcome: the same
/// errors, or equal decoded values -- and the one-pass path, where it
/// answers, the same as the multi-pass one it stands in for.
fn expectTypedAgrees(comptime T: type, body: []const u8) !void {
    _ = try expectOnePassAgrees(T, body, .{});
    var tree = try parseIntoLimited(T, testing.allocator, body, .{});
    defer tree.deinit();
    var arena = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena.deinit();
    var stream = try parseIntoLeaky(T, arena.allocator(), body, .{});
    switch (tree) {
        .ok => |parsed| {
            if (stream != .ok) {
                std.debug.print("\ntree ok, stream invalid:\n", .{});
                for (stream.invalid.errors) |e| std.debug.print("  {s} {s} {s}\n", .{ e.path, e.code, e.message });
                return error.TestExpectedEqual;
            }
            try testing.expectEqualDeep(parsed.value, stream.ok);
        },
        .invalid => |r| {
            if (stream != .invalid) {
                std.debug.print("\ntree invalid ({d} errors), stream ok\n", .{r.errors.len});
                return error.TestExpectedEqual;
            }
            defer stream.invalid.deinit();
            try expectSameErrors(r.errors, stream.invalid.errors);
        },
    }
}

const StreamAddr = struct { street: []const u8, city: []const u8, zip: ?[5]u8 = null };
const StreamColor = enum { red, green, blue };
const StreamUser = struct {
    name: []const u8,
    age: u8,
    score: f64 = 0,
    admin: bool = false,
    color: StreamColor = .red,
    tags: []const []const u8 = &.{},
    address: ?StreamAddr = null,
    history: []const StreamAddr = &.{},
    big: i64 = 0,

    fn noSpaces(_: ?*anyopaque, v: Value) bool {
        return v != .string or std.mem.findScalar(u8, v.string, ' ') == null;
    }
    fn fewerThanThree(_: ?*anyopaque, v: Value) bool {
        return v != .array or v.array.items.len < 3;
    }
    pub const validate_rules: []const Rule = &.{
        .{ .field = "name", .kind = .string, .min_len = 2, .custom = .{ .check = noSpaces, .code = "no_spaces", .message = "No spaces" } },
        // The same field, the same failure as the derived rule: deduplicated.
        .{ .field = "age", .kind = .int, .max = 150 },
        // `custom` on a container: this subtree is materialized.
        .{ .field = "history", .kind = .array, .custom = .{ .check = fewerThanThree, .code = "too_much_history", .message = "At most two" } },
        .{ .field = "address", .kind = .object, .allow_null = true, .fields = &.{
            .{ .field = "city", .kind = .string, .one_of = &.{ "Praha", "Brno" } },
        } },
    };
};

test "streaming: typed decode agrees with parseIntoLimited" {
    const bodies = [_][]const u8{
        \\{"name":"Ada","age":36}
        ,
        \\{"name":"Ada","age":36,"score":1,"admin":true,"color":"blue","tags":["a","b\"c"],"address":{"street":"S","city":"Brno","zip":"12345"},"history":[{"street":"x","city":"Praha"}],"big":9007199254740993,"extra":{"deep":[1,{"k":null}]}}
        ,
        // Escapes everywhere: in keys, in values, in unknown fields.
        \\{"n\u0061me":"\u0041da","age":1,"x\n":"\ud83d\ude00"}
        ,
        // Every kind wrong.
        \\{"name":1,"age":"x","score":"s","admin":0,"color":"pink","tags":[1,[]],"address":[],"history":{},"big":1.5}
        ,
        // Bounds: u8 overflow, float for an int, an integral float.
        \\{"name":"Ada","age":256}
        ,
        \\{"name":"Ada","age":36.0}
        ,
        \\{"name":"Ada","age":-1}
        ,
        // Missing required fields, at the root and nested.
        \\{}
        ,
        \\{"name":"Ada","age":1,"address":{"street":"s"}}
        ,
        \\{"name":"Ada","age":1,"history":[{"city":"Praha"},{"street":"x"}]}
        ,
        // validate_rules: custom on a scalar, custom on a container, nested one_of.
        \\{"name":"A B","age":1}
        ,
        \\{"name":"Ada","age":1,"history":[{"street":"a","city":"b"},{"street":"a","city":"b"},{"street":"a","city":"b"}]}
        ,
        \\{"name":"Ada","age":1,"address":{"street":"s","city":"Ostrava"}}
        ,
        \\{"name":"Ada","age":1,"address":null}
        ,
        // Fixed-size byte array: bytes, not code points.
        \\{"name":"Ada","age":1,"address":{"street":"s","city":"Brno","zip":"1234"}}
        ,
        \\{"name":"Ada","age":1,"address":{"street":"s","city":"Brno","zip":"éé1"}}
        ,
        // Huge numbers: number_string on the tree side.
        \\{"name":"Ada","age":1,"big":123456789012345678901234567890}
        ,
        \\{"name":"Ada","age":1,"score":1e400}
        ,
        // Not an object at the root.
        \\[1,2]
        ,
        \\null
        ,
        \\"x"
        ,
        // Malformed: json_invalid, whatever validation found first.
        "",
        \\{"name":1,
        ,
        \\{"name":"Ada","age":1}x
        ,
        \\{"age":"x","name":}
        ,
        // Duplicate keys: known, unknown, nested, escaped, and one whose
        // value is itself malformed (the syntax error wins, as in a tree parse).
        \\{"name":"Ada","age":1,"name":"Bob"}
        ,
        \\{"name":"Ada","age":1,"u":1,"u":2}
        ,
        \\{"name":"Ada","age":1,"extra":{"a":{"b":1,"b":2}}}
        ,
        \\{"name":"Ada","age":1,"a":1,"\u0061":2}
        ,
        \\{"name":"Ada","age":1,"d":1,"d":[1,}
        ,
        // Duplicate inside a materialized subtree.
        \\{"name":"Ada","age":1,"history":[{"street":"a","city":"b","city":"c"}]}
        ,
        // A duplicate of an ESCAPED unknown key: the decoder frees that key's
        // name at once, and the escaped value after it lands in the same
        // bytes -- the walker must have kept a copy to see the repeat.
        \\{"\u0078":1,"name":"\u0079da","age":1,"x":2}
        ,
    };
    for (bodies) |body| {
        expectTypedAgrees(StreamUser, body) catch |err| {
            std.debug.print("body: {s}\n", .{body});
            return err;
        };
    }
}

test "one pass: every document that decodes is answered in one tokenization, the rest by the multi-pass path" {
    const Case = struct { body: []const u8, one_pass: bool };
    const cases = [_]Case{
        // Valid: the common case this path exists for.
        .{ .body =
        \\{"name":"Ada","age":36}
        , .one_pass = true },
        .{ .body =
        \\{"name":"Ada","age":36,"tags":["a","b\"c"],"address":{"street":"S","city":"Brno","zip":"12345"},"extra":{"deep":[1,{"k":null}]}}
        , .one_pass = true },
        // A fixed-size byte array read through `next` (the partial-string emulation), escaped.
        .{ .body =
        \\{"name":"Ada","age":1,"address":{"street":"s","city":"Brno","zip":"1\u00323\u00345"}}
        , .one_pass = true },
        // Invalid only against rules the decoder does not know: still one pass.
        .{ .body =
        \\{"name":"A B","age":151}
        , .one_pass = true },
        .{ .body =
        \\{"name":"Ada","age":1,"history":[{"street":"a","city":"b"},{"street":"a","city":"b"},{"street":"a","city":"b"}]}
        , .one_pass = true },
        .{ .body =
        \\{"name":"Ada","age":1,"address":{"street":"s","city":"Ostrava"}}
        , .one_pass = true },
        // The decoder refuses: the multi-pass path reports.
        .{ .body =
        \\{"name":"Ada","age":"x"}
        , .one_pass = false },
        .{ .body =
        \\{}
        , .one_pass = false },
        // The walker refuses: a duplicate key, known or not.
        .{ .body =
        \\{"name":"Ada","age":1,"u":1,"u":2}
        , .one_pass = false },
        .{ .body =
        \\{"name":"Ada","age":1,"name":"Bob"}
        , .one_pass = false },
        // Malformed.
        .{ .body =
        \\{"name":"Ada","age":1}x
        , .one_pass = false },
    };
    for (cases) |c| {
        const answered = expectOnePassAgrees(StreamUser, c.body, .{}) catch |err| {
            std.debug.print("body: {s}\n", .{c.body});
            return err;
        };
        if (answered != c.one_pass) {
            std.debug.print("body: {s}\none pass answered: {}, wanted {}\n", .{ c.body, answered, c.one_pass });
            return error.TestExpectedEqual;
        }
    }
    // A structural limit: the walker stops the decoder, and the multi-pass
    // path's pre-scan reports it, as before.
    const deep = "{\"name\":\"Ada\",\"age\":1,\"extra\":[[[[1]]]]}";
    try testing.expect(!try expectOnePassAgrees(StreamUser, deep, .{ .max_depth = 3 }));
    var arena = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena.deinit();
    const r = try parseIntoLeaky(StreamUser, arena.allocator(), deep, .{ .max_depth = 3 });
    try testing.expectEqualStrings("too_deep", r.invalid.errors[0].code);
}

test "streaming: a sentinel-terminated string field decodes (review 2026-10-24 L10)" {
    const T = struct { s: [:0]const u8, t: []const u8 };
    var arena = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena.deinit();
    const r = try parseIntoLeaky(T, arena.allocator(), "{\"s\":\"a\\u0062c\",\"t\":\"d\"}", .{});
    try testing.expectEqualStrings("abc", r.ok.s);
    try testing.expectEqual(@as(u8, 0), r.ok.s.ptr[3]);
    try testing.expectEqualStrings("d", r.ok.t);
}

test "streaming: runtime schema agrees with validateJson" {
    const schema = [_]Rule{
        .{ .field = "a", .kind = .any, .min_len = 2, .max = 3, .format = .email },
        .{ .field = "b", .kind = .array, .min_len = 1, .max_len = 2, .items = &.{ .field = "", .kind = .object, .fields = &.{
            .{ .field = "c", .kind = .int, .required = true },
        } } },
        .{ .field = "d", .kind = .object, .required = true, .fields = &.{
            .{ .field = "e", .kind = .any, .fields = &.{.{ .field = "f", .kind = .bool, .required = true }} },
        } },
        // Two rules for one field: both apply.
        .{ .field = "g", .kind = .string, .pattern = .{ .prefix = "x" } },
        .{ .field = "g", .kind = .string, .max_len = 2 },
        .{ .field = "h", .kind = .float, .allow_null = true, .min = 0 },
    };
    const bodies = [_][]const u8{
        \\{"d":{}}
        ,
        \\{"a":"x","b":[],"d":{"e":{}},"g":"yyy","h":null}
        ,
        \\{"a":5,"b":[{"c":1},{"c":"2"},{}],"d":{"e":{"f":1}},"g":"x","h":-1}
        ,
        \\{"a":[1],"b":{},"d":[],"g":1,"h":"1"}
        ,
        \\{"a":{"x":1},"d":{"e":[1,2]}}
        ,
        \\{"a":null,"b":null,"d":null}
        ,
        \\{"a":"bad@","d":{"e":"s"},"b":[{"c":1.5},{"c":1e2}]}
        ,
    };
    for (bodies) |body| {
        expectSchemaAgrees(body, &schema) catch |err| {
            std.debug.print("body: {s}\n", .{body});
            return err;
        };
    }
}

test "streaming: a valid document allocates no error path, and decodes into a body-sized buffer" {
    // The measurement that motivated the streaming path, pinned: a 16.5 KiB
    // body of 1500 strings decoded into a FixedBufferAllocator of 3x its size.
    // The tree path needs 955 KiB for the same body.
    const T = struct { name: []const u8, tags: []const []const u8 };
    var body_buf: [20000]u8 = undefined;
    var w: std.Io.Writer = .fixed(&body_buf);
    try w.writeAll("{\"name\":\"n\",\"tags\":[");
    for (0..1500) |i| try w.print("{s}\"tag-{d:0>4}\"", .{ if (i == 0) "" else ",", i });
    try w.writeAll("]}");
    const body = w.buffered();

    const mem = try testing.allocator.alloc(u8, 3 * body.len);
    defer testing.allocator.free(mem);
    var fba: std.heap.FixedBufferAllocator = .init(mem);
    const r = try parseIntoLeaky(T, fba.allocator(), body, .{});
    try testing.expect(r == .ok);
    try testing.expectEqual(@as(usize, 1500), r.ok.tags.len);
    try testing.expectEqualStrings("tag-1499", r.ok.tags[1499]);
    // Unescaped strings are borrowed from the body, not copied.
    try testing.expect(@intFromPtr(r.ok.name.ptr) >= @intFromPtr(body.ptr) and
        @intFromPtr(r.ok.name.ptr) < @intFromPtr(body.ptr) + body.len);
}

test "writeJsonSchemaFor: golden, checked against an independent JSON Schema implementation" {
    // The golden below was checked with Python `jsonschema` 4.19.2 (Draft
    // 2020-12, format assertions on) against `parseIntoLimited` on 33 bodies
    // covering every mapping here: the two agreed on 32. The one
    // difference is by design -- `"ab"` for `[3]u8` passes the schema (which
    // can only say "1..3 code points") and fails the byte bound.
    const T = struct {
        name: []const u8,
        age: u8,
        score: ?f64 = null,
        color: enum { red, green } = .red,
        tags: []const []const u8 = &.{},
        code: [3]u8 = .{ 'a', 'b', 'c' },
        addr: ?struct { city: []const u8, zip: ?[]const u8 = null } = null,
        pub const validate_rules: []const Rule = &.{
            .{ .field = "name", .kind = .string, .min_len = 2, .max_len = 5, .pattern = .{ .prefix = "a.b" } },
            .{ .field = "tags", .kind = .array, .max_len = 2, .items = &.{ .field = "", .kind = .string, .pattern = .{ .charset = "xy-]" } } },
            .{ .field = "email", .kind = .string, .format = .email },
            .{ .field = "misc", .kind = .any, .min_len = 2 },
            .{ .field = "lit", .kind = .string, .pattern = .{ .literal = "q" } },
            .{ .field = "suf", .kind = .string, .pattern = .{ .suffix = "$z" } },
            .{ .field = "when", .kind = .string, .format = .date },
        };
    };
    var buf: [2048]u8 = undefined;
    var w: std.Io.Writer = .fixed(&buf);
    try writeJsonSchemaFor(T, &w);
    try testing.expectEqualStrings(
        \\{"allOf":[{"type":"object","properties":{"name":{"type":"string"},"age":{"type":"integer","minimum":0,"maximum":255},"score":{"type":["number","null"]},"color":{"type":"string","enum":["red","green"]},"tags":{"type":"array","items":{"type":"string"}},"code":{"type":"string","minLength":1,"maxLength":3,"x-minBytes":3,"x-maxBytes":3},"addr":{"type":["object","null"],"properties":{"city":{"type":"string"},"zip":{"type":["string","null"]}},"required":["city"]}},"required":["name","age"]},{"properties":{"name":{"type":"string","minLength":2,"maxLength":5,"pattern":"^a\\.b"},"tags":{"type":"array","maxItems":2,"items":{"type":"string","pattern":"^[xy\\-\\]]*(?![\\s\\S])"}},"email":{"type":"string","format":"email"},"misc":{"minLength":2,"minItems":2},"lit":{"type":"string","const":"q"},"suf":{"type":"string","pattern":"\\$z(?![\\s\\S])"},"when":{"type":"string","format":"date"}}}]}
    , w.buffered());
}

test "writeJsonSchema: two rules for one field are allOf, required listed once, bounds as integers" {
    const rules = [_]Rule{
        .{ .field = "a", .kind = .string, .required = true, .max_len = 3 },
        .{ .field = "a", .kind = .string, .required = true, .format = .uri_reference },
        .{ .field = "n", .kind = .float, .min = -1.5, .max = 1e3, .allow_null = true },
        .{ .field = "c", .kind = .int, .custom = .{ .check = undefined, .code = "odd" } },
    };
    var buf: [512]u8 = undefined;
    var w: std.Io.Writer = .fixed(&buf);
    try writeJsonSchema(&rules, &w);
    try testing.expectEqualStrings(
        \\{"type":"object","properties":{"a":{"allOf":[{"type":"string","maxLength":3},{"type":"string","format":"uri-reference"}]},"n":{"type":["number","null"],"minimum":-1.5,"maximum":1000},"c":{"type":"integer","x-custom":"odd"}},"required":["a"]}
    , w.buffered());
}

test "one_of on a number: entries compared by value, integers exactly (go-playground oneof=5 7 9)" {
    const schema = [_]Rule{
        .{ .field = "n", .kind = .int, .one_of = &.{ "5", "7", "9", "18446744073709551617", "x" } },
        .{ .field = "f", .kind = .float, .one_of = &.{ "0.5", "2" } },
    };
    try expectBoth("{\"n\":7,\"f\":0.5}", &schema, &.{});
    try expectBoth("{\"n\":7.0,\"f\":2}", &schema, &.{}); // 7.0 is the integer 7; 2 equals 2.0
    try expectBoth("{\"n\":18446744073709551617,\"f\":2e0}", &schema, &.{});
    try expectBoth("{\"n\":6,\"f\":0.25}", &schema, &.{ .{ "n", "enum" }, .{ "f", "enum" } });
    // Past 2^53, value equality is exact: ...616 is not ...617.
    try expectBoth("{\"n\":18446744073709551616}", &schema, &.{.{ "n", "enum" }});
    // A string is still a type error, not an enum one.
    try expectBoth("{\"n\":\"7\"}", &schema, &.{.{ "n", "int_type" }});
    // Exported as numbers; an entry that is no JSON number matches nothing
    // and is left out.
    var buf: [256]u8 = undefined;
    var w: std.Io.Writer = .fixed(&buf);
    try writeJsonSchema(&schema, &w);
    try testing.expectEqualStrings(
        \\{"type":"object","properties":{"n":{"type":"integer","enum":[5,7,9,18446744073709551617]},"f":{"type":"number","enum":[0.5,2]}}}
    , w.buffered());
    const nullable = [_]Rule{.{ .field = "n", .kind = .int, .allow_null = true, .one_of = &.{"1"} }};
    w = .fixed(&buf);
    try writeJsonSchema(&nullable, &w);
    try testing.expectEqualStrings(
        \\{"type":"object","properties":{"n":{"type":["integer","null"],"enum":[1,null]}}}
    , w.buffered());
    try expectBoth("{\"n\":null}", &nullable, &.{});
}

test "unique: items pairwise distinct by JSON equality (uniqueItems, go-playground unique)" {
    const schema = [_]Rule{
        .{ .field = "a", .kind = .array, .unique = true },
        .{ .field = "t", .kind = .array, .unique = true, .items = &.{ .field = "", .kind = .string, .min_len = 2 } },
    };
    try expectBoth("{\"a\":[]}", &schema, &.{});
    try expectBoth("{\"a\":[1,\"1\",true,null,[1],{\"x\":1}]}", &schema, &.{});
    try expectBoth("{\"a\":[1,2,1.0]}", &schema, &.{.{ "a", "unique_items" }});
    try expectBoth("{\"a\":[{\"x\":1,\"y\":[2]},{\"y\":[2.0],\"x\":1}]}", &schema, &.{.{ "a", "unique_items" }});
    try expectBoth("{\"a\":[[1,2],[2,1]]}", &schema, &.{});
    try expectBoth("{\"a\":[{\"x\":1},{\"x\":1,\"y\":null}]}", &schema, &.{});
    try expectBoth("{\"a\":[false,false]}", &schema, &.{.{ "a", "unique_items" }});
    // The item rules still run inside a unique array.
    try expectBoth("{\"t\":[\"ab\",\"c\",\"ab\"]}", &schema, &.{ .{ "t", "unique_items" }, .{ "t[1]", "string_too_short" } });
    // The message names the first equal pair: the smallest later index.
    var r = try validateJson(testing.allocator, "{\"a\":[3,1,2,1,3]}", &schema);
    defer r.deinit();
    try testing.expectEqualStrings("Array items should be unique (items 1 and 3 are equal)", r.errors[0].message);
    var buf: [256]u8 = undefined;
    var w: std.Io.Writer = .fixed(&buf);
    try writeJsonSchema(schema[0..1], &w);
    try testing.expectEqualStrings(
        \\{"type":"object","properties":{"a":{"type":"array","uniqueItems":true}}}
    , w.buffered());
}

test "unique: hash and equality agree at the i128 edge (review 2026-10-24 LOW-1)" {
    const schema = [_]Rule{.{ .field = "a", .kind = .array, .unique = true }};
    // -2^127 as an integer and as the float that is exactly it: equal.
    try expectBoth("{\"a\":[-170141183460469231731687303715884105728,-1.7014118346046924e38]}", &schema, &.{.{ "a", "unique_items" }});
    // 2^127-1 (an i128) and 2^127 (past it): different, though one f64.
    try expectBoth("{\"a\":[170141183460469231731687303715884105727,170141183460469231731687303715884105728]}", &schema, &.{});
    try expectBoth("{\"a\":[-170141183460469231731687303715884105728,-170141183460469231731687303715884105729]}", &schema, &.{});
    // `numberOrder` itself (also behind the cross-field comparisons).
    const big: Value = .{ .number_string = "170141183460469231731687303715884105728" };
    try testing.expectEqual(std.math.Order.lt, numberOrder(.{ .number_string = "170141183460469231731687303715884105727" }, big).?);
    try testing.expectEqual(std.math.Order.gt, numberOrder(big, .{ .float = 1.0e38 }).?);
    try testing.expectEqual(std.math.Order.gt, numberOrder(.{ .float = -0x1p127 }, .{ .number_string = "-170141183460469231731687303715884105729" }).?);
}

test "case tables: sorted, disjoint runs whose stride divides their span; Go's verdicts beyond Latin-1" {
    inline for (.{ &case_tables.changes_when_lowered, &case_tables.changes_when_uppered }) |t| {
        for (t, 0..) |r, i| {
            try testing.expect(r.stride > 0 and r.lo <= r.hi and (r.hi - r.lo) % r.stride == 0);
            if (i > 0) try testing.expect(t[i - 1].hi < r.lo);
            try testing.expect(caseTableHas(t, r.lo) and caseTableHas(t, r.hi));
            if (r.stride > 1) try testing.expect(!caseTableHas(t, r.lo + 1));
        }
    }
    // Cyrillic, Greek, Armenian, Deseret (4-byte UTF-8), titlecase.
    try testing.expect(validateFormat(.lowercase, "дом ω ա \u{10428}"));
    try testing.expect(!validateFormat(.lowercase, "Дом"));
    try testing.expect(validateFormat(.uppercase, "ДОМ Ω Ա \u{10400}"));
    try testing.expect(!validateFormat(.uppercase, "ДОм"));
    try testing.expect(!validateFormat(.lowercase, "\u{1C5}") and !validateFormat(.uppercase, "\u{1C5}"));
    // Caseless scripts and symbols are both.
    try testing.expect(validateFormat(.lowercase, "漢字 123 !") and validateFormat(.uppercase, "漢字 123 !"));
}

// ── pinned by the (wave 8) mutation audit ────────────────────────
// Each assertion below kills a mutant of the new code that survived the rest
// of the suite (report: the mutation report for `validate`).

test "mutation wave 8: case tables -- ASCII upper in a lowercase string, the last run of each table" {
    try testing.expect(!validateFormat(.lowercase, "Z") and !validateFormat(.lowercase, "aZ"));
    try testing.expect(!validateFormat(.uppercase, "z") and !validateFormat(.uppercase, "Az"));
    try testing.expect(!validateFormat(.lowercase, "\u{1E900}")); // Adlam capital
    try testing.expect(!validateFormat(.uppercase, "\u{1E922}")); // Adlam small
    try testing.expect(validateFormat(.lowercase, "\u{1E922}") and validateFormat(.uppercase, "\u{1E900}"));
}

test "mutation wave 8: uri brackets only around an authority's IP-literal host" {
    const yes = [_][]const u8{ "http://[V1.x]", "http://[va.x]", "http://[v1.a:b]", "http://[::1]:", "//[::1]/a" };
    const no = [_][]const u8{
        "a_b:x",            "a:x/[::1]",  "http://[::1]/[", "http://[::1]/]", "http://[@x::1]",   "http://[::1]x",
        "http://[::1]:80a", "http://[]/", "http://[v.a]",   "http://[v1.]",   "http://[1.2.3.4]", "http://[::1%25eth0]/",
    };
    for (yes) |u| if (!validateFormat(.uri_reference, u)) {
        std.debug.print("uri_reference should accept {s}\n", .{u});
        return error.TestExpectedEqual;
    };
    for (yes[0..4]) |u| try testing.expect(validateFormat(.uri, u));
    for (no) |u| if (validateFormat(.uri, u)) {
        std.debug.print("uri should refuse {s}\n", .{u});
        return error.TestExpectedEqual;
    };
}

test "mutation wave 8: one_of on numbers -- entry grammar, spellings, export, one error under .any" {
    const schema = [_]Rule{
        .{ .field = "n", .kind = .int, .one_of = &.{ "+5", "0x5", "-", "1E2", "1.", "1e", "5x" } },
        .{ .field = "f", .kind = .float, .one_of = &.{"5e-1"} },
        .{ .field = "c", .one_of = &.{"red"} },
    };
    try expectBoth("{\"n\":100,\"f\":0.5}", &schema, &.{});
    try expectBoth("{\"n\":5}", &schema, &.{.{ "n", "enum" }}); // `+5` and `0x5` are no JSON numbers
    try expectBoth("{\"n\":1}", &schema, &.{.{ "n", "enum" }}); // nor are `1.` and `1e`
    try expectBoth("{\"c\":6}", &schema, &.{.{ "c", "enum" }}); // ONE error, not one per branch
    var buf: [256]u8 = undefined;
    var w: std.Io.Writer = .fixed(&buf);
    try writeJsonSchema(&schema, &w);
    try testing.expectEqualStrings(
        \\{"type":"object","properties":{"n":{"type":"integer","enum":[1E2]},"f":{"type":"number","enum":[5e-1]},"c":{"enum":["red"]}}}
    , w.buffered());
    for ([_][]const u8{ "0", "-0", "1.5", "1e5", "1E+5", "-2.5e-3" }) |t| try testing.expect(isJsonNumberText(t));
    for ([_][]const u8{ "", "-", "+1", "01", "1.", ".5", "1e", "1e+", "5x", "0x5", "--1" }) |t| try testing.expect(!isJsonNumberText(t));
}

test "mutation wave 8: unique -- spellings of one number, objects with disjoint keys" {
    const schema = [_]Rule{.{ .field = "a", .kind = .array, .unique = true }};
    try expectBoth("{\"a\":[1000000,1e6]}", &schema, &.{.{ "a", "unique_items" }});
    try expectBoth("{\"a\":[{\"x\":1},{\"y\":1}]}", &schema, &.{});
    try expectBoth("{\"a\":[{\"x\":1},{\"x\":2}]}", &schema, &.{});
}

test "mutation wave 8: jsonEqual on objects needs every key in both; a hand-built unparseable number gets only its type error" {
    var arena = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    var x: std.json.ObjectMap = .empty;
    try x.put(a, "x", .{ .integer = 1 });
    var y: std.json.ObjectMap = .empty;
    try y.put(a, "y", .{ .integer = 1 });
    try testing.expect(!jsonEqual(.{ .object = x }, .{ .object = y }));
    try testing.expect(jsonEqual(.{ .object = x }, .{ .object = x }));
    // `.number_string = "abc"` only from a hand-built Value: one error, no `enum` beside it.
    var r = try validateValue(testing.allocator, .{ .object = obj: {
        var o: std.json.ObjectMap = .empty;
        try o.put(a, "n", .{ .number_string = "abc" });
        break :obj o;
    } }, &.{.{ .field = "n", .kind = .int, .one_of = &.{"5"} }});
    defer r.deinit();
    try testing.expectEqual(@as(usize, 1), r.errors.len);
    try testing.expectEqualStrings("int_type", r.errors[0].code);
}

test "mutation wave 8: unique -- the hash separates what differs, so comparisons stay few" {
    // Each shape differs in exactly one hashed component: member values,
    // member keys, array items. A hash that dropped that component would put
    // all 2,000 items in one run and make ~2 million comparisons.
    const shapes = [_][]const u8{ "{{\"k\":{d}}}", "{{\"k{d}\":0}}", "[{d}]", "{{\"k\":0,\"v\":{d}}}" };
    inline for (shapes) |shape| {
        var body: std.Io.Writer.Allocating = .init(testing.allocator);
        defer body.deinit();
        try body.writer.writeAll("{\"a\":[");
        for (0..2000) |i| {
            if (i != 0) try body.writer.writeByte(',');
            try body.writer.print(shape, .{i});
        }
        try body.writer.writeAll("]}");
        const schema = [_]Rule{.{ .field = "a", .kind = .array, .unique = true }};
        duplicate_comparisons = 0;
        var r = try validateJson(testing.allocator, body.written(), &schema);
        defer r.deinit();
        try testing.expect(r.ok());
        try testing.expect(duplicate_comparisons < 16);
    }
}

test "unique: 10,000 distinct items cost n log n, not n^2" {
    var body: std.Io.Writer.Allocating = .init(testing.allocator);
    defer body.deinit();
    try body.writer.writeAll("{\"a\":[");
    for (0..10_000) |i| try body.writer.print("{s}{d}", .{ if (i == 0) "" else ",", i });
    try body.writer.writeAll(",9999]}");
    const schema = [_]Rule{.{ .field = "a", .kind = .array, .unique = true }};
    duplicate_comparisons = 0;
    var r = try validateJsonLimited(testing.allocator, body.written(), &schema, .{ .max_array_elements = 10_001 });
    defer r.deinit();
    try testing.expect(duplicate_comparisons < 16);
    try testing.expectEqual(@as(usize, 1), r.errors.len);
    try testing.expectEqualStrings("Array items should be unique (items 9999 and 10000 are equal)", r.errors[0].message);
}

test "unique on a typed slice: the compiled path gives up, the walker materializes, all paths agree" {
    const T = struct {
        tags: []const []const u8,
        pub const validate_rules: []const Rule = &.{.{ .field = "tags", .kind = .array, .unique = true }};
    };
    comptime std.debug.assert(!compiles(T, rootActives(T)));
    try expectTypedAgrees(T, "{\"tags\":[\"a\",\"b\"]}");
    try expectTypedAgrees(T, "{\"tags\":[\"a\",\"b\",\"a\"]}");
}

test "Limits.max_errors lowers the cap on every limited path, and never to zero" {
    const schema = [_]Rule{.{ .field = "a", .kind = .array, .items = &.{ .field = "", .kind = .string } }};
    const body = "{\"a\":[1,2,3,4,5,6,7,8,9,10]}";
    var tree = try validateJsonLimited(testing.allocator, body, &schema, .{ .max_errors = 3 });
    defer tree.deinit();
    try testing.expectEqual(@as(usize, 3), tree.errors.len);
    var stream = try validateJsonStreaming(testing.allocator, body, &schema, .{ .max_errors = 3 });
    defer stream.deinit();
    try testing.expectEqual(@as(usize, 3), stream.errors.len);
    const T = struct { a: []const []const u8 };
    var typed = try parseIntoLimited(T, testing.allocator, body, .{ .max_errors = 2 });
    defer typed.deinit();
    try testing.expectEqual(@as(usize, 2), typed.invalid.errors.len);
    // 0 is 1: an invalid document is never reported valid.
    var zero = try validateJsonStreaming(testing.allocator, body, &schema, .{ .max_errors = 0 });
    defer zero.deinit();
    try testing.expectEqual(@as(usize, 1), zero.errors.len);
    // Above the module's own cap: the module's cap.
    var many = try validateJsonLimited(testing.allocator, "{\"a\":[" ++ strRepeat("1,", 1200) ++ "1]}", &schema, .{ .max_errors = 5000 });
    defer many.deinit();
    try testing.expectEqual(max_errors, many.errors.len);
}

/// Wraps the allocator `checkAllAllocationFailures` hands out so that
/// resize/remap always refuse and every growth goes through `alloc`, which is
/// what the check counts.
// zig 0.17.1: 7c793c2 — remove once checkAllAllocationFailures refuses resizes itself
const NoResize = struct {
    inner: Allocator,

    fn allocator(self: *NoResize) Allocator {
        return .{ .ptr = self, .vtable = &.{ .alloc = alloc, .resize = resize, .remap = remap, .free = free } };
    }
    fn alloc(ctx: *anyopaque, len: usize, al: std.mem.Alignment, ra: usize) ?[*]u8 {
        const self: *NoResize = @ptrCast(@alignCast(ctx));
        return self.inner.rawAlloc(len, al, ra);
    }
    fn resize(_: *anyopaque, _: []u8, _: std.mem.Alignment, _: usize, _: usize) bool {
        return false;
    }
    fn remap(_: *anyopaque, _: []u8, _: std.mem.Alignment, _: usize, _: usize) ?[*]u8 {
        return null;
    }
    fn free(ctx: *anyopaque, m: []u8, al: std.mem.Alignment, ra: usize) void {
        const self: *NoResize = @ptrCast(@alignCast(ctx));
        self.inner.rawFree(m, al, ra);
    }
};

test "streaming: every allocation failure point, no leak, no double free" {
    const S = struct {
        fn stream(gpa_in: Allocator, body: []const u8) !void {
            var no_resize: NoResize = .{ .inner = gpa_in };
            const gpa = no_resize.allocator();
            var r = try validateJsonStreaming(gpa, body, &fuzz_schema, .{});
            r.deinit();
        }
        fn typed(gpa_in: Allocator, body: []const u8) !void {
            var no_resize: NoResize = .{ .inner = gpa_in };
            const gpa = no_resize.allocator();
            var arena = std.heap.ArenaAllocator.init(gpa);
            defer arena.deinit();
            var r = try parseIntoLeaky(StreamUser, arena.allocator(), body, .{});
            if (r == .invalid) r.invalid.deinit();
        }
    };
    const bodies = [_][]const u8{
        \\{"name":"ok","age":1,"tags":["a","b"],"meta":{"id":1,"active":true},"x\u0041":{"k":[1,"\u00e9"]}}
        ,
        \\{"name":7,"age":"x","tags":[1,2,3,4,5,6],"meta":{"active":1}}
        ,
        \\{"name":"A B","age":300,"history":[{"street":"a","city":"b"},{},{}],"address":{"city":"x"}}
        ,
        \\{"name":"a","name":"b"}
        ,
        \\{"name":
        ,
    };
    for (bodies) |body| {
        try testing.checkAllAllocationFailures(testing.allocator, S.stream, .{body});
        try testing.checkAllAllocationFailures(testing.allocator, S.typed, .{body});
    }
}

test "writeProblem: RFC 9457 body carrying the aggregated errors" {
    var r = try validateJson(testing.allocator, "{\"age\":\"x\"}", &.{
        .{ .field = "age", .kind = .int },
        .{ .field = "name", .kind = .string, .required = true },
    });
    defer r.deinit();
    var buf: [512]u8 = undefined;
    var w: std.Io.Writer = .fixed(&buf);
    try r.writeProblem(&w, .{ .status = 422 });
    try testing.expectEqualStrings(
        \\{"type":"about:blank","status":422,"title":"Unprocessable Content","errors":[{"path":"age","code":"int_type","message":"Input should be a valid integer"},{"path":"name","code":"missing","message":"Field required"}]}
    , w.buffered());

    // Same `errors` array as the plain 400 shape.
    var plain_buf: [512]u8 = undefined;
    var plain: std.Io.Writer = .fixed(&plain_buf);
    try r.writeJson(&plain);
    const list = plain.buffered()["{\"errors\":".len .. plain.buffered().len - 1];
    try testing.expect(std.mem.find(u8, w.buffered(), list) != null);
}

// ── tests: the typed style ──────────────────────────────────────────────────

const Color = enum { red, green, blue };

const Widget = struct {
    name: []const u8,
    qty: u8,
    price: ?f64 = null,
    color: Color = .red,
    tags: []const []const u8 = &.{},
    dims: Dims = .{},

    const Dims = struct {
        w: u32 = 1,
        h: u32 = 1,
    };

    pub const validate_rules: []const Rule = &.{
        .{ .field = "name", .kind = .string, .min_len = 1, .max_len = 32 },
    };
};

test "rulesFor: derived schema shape (required/defaults/bounds/enum/nesting)" {
    const schema = comptime rulesFor(Widget);
    try testing.expectEqual(@as(usize, 6), schema.len);

    try testing.expectEqualStrings("name", schema[0].field);
    try testing.expectEqual(Kind.string, schema[0].kind);
    try testing.expect(schema[0].required);

    try testing.expectEqual(Kind.int, schema[1].kind);
    try testing.expectEqual(@as(?f64, 0), schema[1].min);
    try testing.expectEqual(@as(?f64, 255), schema[1].max);

    try testing.expect(!schema[2].required); // has default
    try testing.expect(schema[2].allow_null); // optional
    try testing.expectEqual(Kind.float, schema[2].kind);

    try testing.expectEqual(Kind.string, schema[3].kind); // enum → string
    try testing.expectEqual(@as(usize, 3), schema[3].one_of.?.len);
    try testing.expectEqualStrings("red", schema[3].one_of.?[0]);

    try testing.expectEqual(Kind.array, schema[4].kind);
    try testing.expectEqual(Kind.string, schema[4].items.?.kind);

    try testing.expectEqual(Kind.object, schema[5].kind);
    try testing.expectEqual(@as(usize, 2), schema[5].fields.?.len);
}

test "parseInto: valid body → fully decoded T (nested, slice, enum, optional, defaults)" {
    var result = try parseInto(Widget, testing.allocator,
        \\{"name":"gear","qty":7,"price":9.5,"color":"blue","tags":["a","b"],"dims":{"w":2,"h":3}}
    );
    defer result.deinit();
    try testing.expect(result == .ok);
    const w = result.ok.value;
    try testing.expectEqualStrings("gear", w.name);
    try testing.expectEqual(@as(u8, 7), w.qty);
    try testing.expectEqual(@as(?f64, 9.5), w.price);
    try testing.expectEqual(Color.blue, w.color);
    try testing.expectEqual(@as(usize, 2), w.tags.len);
    try testing.expectEqualStrings("b", w.tags[1]);
    try testing.expectEqual(@as(u32, 2), w.dims.w);

    // Defaults fill; explicit null accepted for the optional.
    var minimal = try parseInto(Widget, testing.allocator,
        \\{"name":"n","qty":1,"price":null}
    );
    defer minimal.deinit();
    try testing.expect(minimal == .ok);
    try testing.expectEqual(Color.red, minimal.ok.value.color);
    try testing.expectEqual(@as(?f64, null), minimal.ok.value.price);
    try testing.expectEqual(@as(u32, 1), minimal.ok.value.dims.h);
}

test "parseInto: JSON type errors become pathed validation errors, aggregated" {
    var result = try parseInto(Widget, testing.allocator,
        \\{"name":5,"qty":"x","tags":[1],"dims":{"w":"wide"}}
    );
    defer result.deinit();
    try testing.expect(result == .invalid);
    const r = &result.invalid;
    try testing.expectEqual(@as(usize, 4), r.errors.len);
    try expectError(r, "name", "string_type");
    try expectError(r, "qty", "int_type");
    try expectError(r, "tags[0]", "string_type");
    try expectError(r, "dims.w", "int_type");
}

test "parseInto: missing required → missing; type-derived int bounds enforced" {
    var missing = try parseInto(Widget, testing.allocator, "{}");
    defer missing.deinit();
    try testing.expect(missing == .invalid);
    try expectError(&missing.invalid, "name", "missing");
    try expectError(&missing.invalid, "qty", "missing");

    // u8 → max 255 from the bit width.
    var big = try parseInto(Widget, testing.allocator,
        \\{"name":"n","qty":300}
    );
    defer big.deinit();
    try testing.expect(big == .invalid);
    try expectError(&big.invalid, "qty", "less_than_equal");
}

test "parseInto: enum field rejects unknown value with the one_of message" {
    var result = try parseInto(Widget, testing.allocator,
        \\{"name":"n","qty":1,"color":"mauve"}
    );
    defer result.deinit();
    try testing.expect(result == .invalid);
    try expectError(&result.invalid, "color", "enum");
    try testing.expectEqualStrings("Input should be one of: red, green, blue", result.invalid.errors[0].message);
}

test "parseInto: T.validate_rules constraints apply on top of the derived schema" {
    var result = try parseInto(Widget, testing.allocator,
        \\{"name":"","qty":1}
    );
    defer result.deinit();
    try testing.expect(result == .invalid);
    try expectError(&result.invalid, "name", "string_too_short");
}

fn nowNsMonotonic() u64 {
    var ts: std.os.linux.timespec = undefined;
    _ = std.os.linux.clock_gettime(.MONOTONIC, &ts);
    return @as(u64, @intCast(ts.sec)) * 1_000_000_000 + @as(u64, @intCast(ts.nsec));
}

test "aggregation: a 10,000-element failing array completes fast and is capped at max_errors" {
    // Reproduces the audit's O(n^2) scenario: a body that complies with the
    // default structural limits (array elements <= Limits.max_array_elements
    // == 10_000) but fails a per-element rule, so every element produces a
    // distinct-path error. Before the fix, `Builder.append`'s per-append
    // linear dedupe scan made aggregating N such errors O(n^2) (~196ms
    // ReleaseFast at N=10,000). This locks in that the error list no longer
    // grows unbounded (capped at `max_errors`) and that building the report
    // completes without the quadratic blowup.
    const schema = [_]Rule{
        .{ .field = "items", .kind = .array, .items = &.{ .field = "", .kind = .string, .min_len = 1 } },
    };

    const n = 10_000;
    var body: std.ArrayList(u8) = try .initCapacity(testing.allocator, n * 3 + 16);
    defer body.deinit(testing.allocator);
    try body.appendSlice(testing.allocator, "{\"items\":[");
    for (0..n) |i| {
        if (i != 0) try body.append(testing.allocator, ',');
        try body.appendSlice(testing.allocator, "\"\"");
    }
    try body.appendSlice(testing.allocator, "]}");

    const start_ns = nowNsMonotonic();
    var r = try validateJson(testing.allocator, body.items, &schema);
    defer r.deinit();
    const elapsed_ns = nowNsMonotonic() -| start_ns;

    // Every element is "" and fails min_len=1, so the pre-fix code would
    // have produced 10,000 distinct errors via an O(n^2) dedupe scan; the
    // fix caps aggregation at `max_errors` regardless of input size.
    try testing.expectEqual(max_errors, r.errors.len);
    try expectError(&r, "items[0]", "string_too_short");

    // Generous linear-time bound: the reproduced quadratic path took
    // ~196ms in ReleaseFast at this size (and much longer in Debug); a
    // linear/capped pass is expected to be well under a second even in
    // Debug. This is a loose regression trip-wire, not a tight benchmark.
    try testing.expect(elapsed_ns < 5 * std.time.ns_per_s);
}

test "parseInto: malformed JSON → json_invalid, unknown fields ignored" {
    var bad = try parseInto(Widget, testing.allocator, "{\"name\":");
    defer bad.deinit();
    try testing.expect(bad == .invalid);
    try expectError(&bad.invalid, "", "json_invalid");

    var extra = try parseInto(Widget, testing.allocator,
        \\{"name":"n","qty":1,"totally_unknown":123}
    );
    defer extra.deinit();
    try testing.expect(extra == .ok);
}

test "parseInto: 54+-bit int fields fall back to a defensive decode error, not a crash" {
    const Wide = struct { n: u64 };
    // Negative value: passes the schema (u64 keeps only min=0 → -1 < 0 caught)…
    var neg = try parseInto(Wide, testing.allocator, "{\"n\":-1}");
    defer neg.deinit();
    try testing.expect(neg == .invalid);
    try expectError(&neg.invalid, "n", "greater_than_equal");

    const WideSigned = struct { n: i64 };
    var ok = try parseInto(WideSigned, testing.allocator, "{\"n\":9007199254740993}");
    defer ok.deinit();
    try testing.expect(ok == .ok);
    try testing.expectEqual(@as(i64, 9007199254740993), ok.ok.value.n);
}

// ── tests: middleware, offline over http.Server.serveStream ─────────────────

const Reader = std.Io.Reader;
const Writer = std.Io.Writer;

/// Drive a router through the socket-free server codec with canned wire
/// bytes; returns the full response byte stream (router test harness shape).
fn runWire(r: *router.Router, bytes: []const u8, out_buf: []u8) []const u8 {
    var in: Reader = .fixed(bytes);
    var out: Writer = .fixed(out_buf);
    var head_buf: [2048]u8 = undefined;
    var request_body_buf: [1024]u8 = undefined;
    var response_body_buf: [1024]u8 = undefined;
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

fn postWire(comptime target: []const u8, comptime body: []const u8) []const u8 {
    return "POST " ++ target ++ " HTTP/1.1\r\nHost: t\r\n" ++
        "Content-Type: application/json\r\n" ++
        std.fmt.comptimePrint("Content-Length: {d}\r\n", .{body.len}) ++
        "Connection: close\r\n\r\n" ++ body;
}

fn getWire(comptime target: []const u8) []const u8 {
    return "GET " ++ target ++ " HTTP/1.1\r\nHost: t\r\nConnection: close\r\n\r\n";
}

fn expectStatus(got: []const u8, comptime status: []const u8) !void {
    try testing.expect(std.mem.startsWith(u8, got, "HTTP/1.1 " ++ status));
}

fn bodyOf(got: []const u8) []const u8 {
    return got[std.mem.find(u8, got, "\r\n\r\n").? + 4 ..];
}

/// Shared per-test probe, reachable from handlers via ctx.state.
const Probe = struct {
    invoked: bool = false,

    fn of(ctx: *router.Ctx) *Probe {
        return @ptrCast(@alignCast(ctx.state.?));
    }
};

const thing_schema = [_]Rule{
    .{ .field = "name", .kind = .string, .required = true, .min_len = 1 },
    .{ .field = "qty", .kind = .int, .required = true, .min = 1, .max = 100 },
};

fn hEchoBody(ctx: *router.Ctx) anyerror!void {
    Probe.of(ctx).invoked = true;
    const vb = bodyValue(ctx).?;
    // The validated document is directly usable — no re-checking.
    const name = vb.value.object.get("name").?.string;
    try ctx.res.writeAll("name=");
    try ctx.res.writeAll(name);
}

test "Body middleware: invalid POST → golden 400 JSON, handler NOT invoked" {
    var probe: Probe = .{};
    var r = router.Router.init(testing.allocator);
    defer r.deinit();
    r.state = &probe;
    const body_mw: Body = .{ .gpa = testing.allocator, .schema = &thing_schema };
    try r.use(body_mw.middleware());
    try r.post("/things", hEchoBody);

    var buf: [2048]u8 = undefined;
    const got = runWire(&r, postWire("/things",
        \\{"qty":0}
    ), &buf);
    try testing.expectEqualStrings("HTTP/1.1 400 Bad Request\r\n" ++
        "Content-Type: application/json\r\n" ++
        "Connection: close\r\n" ++
        "Content-Length: 170\r\n" ++
        "\r\n" ++
        \\{"errors":[{"path":"name","code":"missing","message":"Field required"},{"path":"qty","code":"greater_than_equal","message":"Input should be greater than or equal to 1"}]}
    , got);
    try testing.expect(!probe.invoked);
}

test "Body middleware: valid POST → handler runs and reads the parsed body" {
    var probe: Probe = .{};
    var r = router.Router.init(testing.allocator);
    defer r.deinit();
    r.state = &probe;
    const body_mw: Body = .{ .gpa = testing.allocator, .schema = &thing_schema };
    try r.use(body_mw.middleware());
    try r.post("/things", hEchoBody);

    var buf: [2048]u8 = undefined;
    const got = runWire(&r, postWire("/things",
        \\{"name":"gizmo","qty":5}
    ), &buf);
    try expectStatus(got, "200");
    try testing.expectEqualStrings("name=gizmo", bodyOf(got));
    try testing.expect(probe.invoked);
}

test "Body middleware: malformed / empty body → 400 json_invalid, no panic" {
    var probe: Probe = .{};
    var r = router.Router.init(testing.allocator);
    defer r.deinit();
    r.state = &probe;
    const body_mw: Body = .{ .gpa = testing.allocator, .schema = &thing_schema };
    try r.use(body_mw.middleware());
    try r.post("/things", hEchoBody);

    var buf: [2048]u8 = undefined;
    const garbled = runWire(&r, postWire("/things", "{\"name\":"), &buf);
    try expectStatus(garbled, "400");
    try testing.expect(std.mem.find(u8, garbled, "\"code\":\"json_invalid\"") != null);
    try testing.expect(!probe.invoked);

    const empty = runWire(&r, postWire("/things", ""), &buf);
    try expectStatus(empty, "400");
    try testing.expect(std.mem.find(u8, empty, "\"code\":\"json_invalid\"") != null);
    try testing.expect(!probe.invoked);
}

test "Body middleware: over-limit body → 413" {
    var probe: Probe = .{};
    var r = router.Router.init(testing.allocator);
    defer r.deinit();
    r.state = &probe;
    const body_mw: Body = .{ .gpa = testing.allocator, .schema = &thing_schema, .max_body_bytes = 8 };
    try r.use(body_mw.middleware());
    try r.post("/things", hEchoBody);

    var buf: [2048]u8 = undefined;
    const got = runWire(&r, postWire("/things",
        \\{"name":"gizmo","qty":5}
    ), &buf);
    try expectStatus(got, "413");
    try testing.expect(std.mem.find(u8, got, "\"code\":\"too_large\"") != null);
    try testing.expect(!probe.invoked);
}

test "Body middleware: max_body_bytes boundary - exactly the cap passes, one byte over → 413" {
    // Zig 0.17 `allocRemaining(.limited(n))` accepts exactly n bytes; the
    // documented `max_body_bytes` is the largest accepted body.
    var probe: Probe = .{};
    var r = router.Router.init(testing.allocator);
    defer r.deinit();
    r.state = &probe;
    const body_mw: Body = .{ .gpa = testing.allocator, .schema = &thing_schema, .max_body_bytes = 8 };
    try r.use(body_mw.middleware());
    try r.post("/things", hEchoBody);

    var buf: [2048]u8 = undefined;
    // 8 bytes: past the size gate (any other status than 413).
    const at = runWire(&r, postWire("/things", "{\"a\":10}"), &buf);
    try testing.expect(!std.mem.startsWith(u8, at, "HTTP/1.1 413"));
    // 9 bytes: refused.
    const over = runWire(&r, postWire("/things", "{\"a\":100}"), &buf);
    try expectStatus(over, "413");
}

test "Body middleware: max_body_bytes = maxInt(usize) means no cap" {
    // `.limited(maxInt(usize))` is `.unlimited` in std.Io.Limit; pinned so a
    // std change to that mapping shows up here.
    var probe: Probe = .{};
    var r = router.Router.init(testing.allocator);
    defer r.deinit();
    r.state = &probe;
    const body_mw: Body = .{ .gpa = testing.allocator, .schema = &thing_schema, .max_body_bytes = std.math.maxInt(usize) };
    try r.use(body_mw.middleware());
    try r.post("/things", hEchoBody);

    var buf: [2048]u8 = undefined;
    const got = runWire(&r, postWire("/things", "{\"name\":\"gizmo\",\"qty\":5}"), &buf);
    try testing.expect(!std.mem.startsWith(u8, got, "HTTP/1.1 413"));
    try testing.expect(probe.invoked);
}

test "Body middleware: structurally over-limit body → 400 too_deep, handler NOT invoked" {
    var probe: Probe = .{};
    var r = router.Router.init(testing.allocator);
    defer r.deinit();
    r.state = &probe;
    const body_mw: Body = .{
        .gpa = testing.allocator,
        .schema = &thing_schema,
        .limits = .{ .max_depth = 3 },
    };
    try r.use(body_mw.middleware());
    try r.post("/things", hEchoBody);

    var buf: [2048]u8 = undefined;
    const got = runWire(&r, postWire("/things",
        \\{"a":{"b":{"c":{"d":1}}}}
    ), &buf);
    try expectStatus(got, "400");
    try testing.expect(std.mem.find(u8, got, "\"code\":\"too_deep\"") != null);
    try testing.expect(!probe.invoked);
}

const contact_schema = [_]Rule{
    .{ .field = "email", .kind = .string, .required = true, .format = .email },
    .{ .field = "website", .kind = .string, .format = .uri },
};

fn hContact(ctx: *router.Ctx) anyerror!void {
    Probe.of(ctx).invoked = true;
    try ctx.res.writeAll("contact ok");
}

test "Body middleware: format failure → aggregated 400 with path + format code" {
    var probe: Probe = .{};
    var r = router.Router.init(testing.allocator);
    defer r.deinit();
    r.state = &probe;
    const body_mw: Body = .{ .gpa = testing.allocator, .schema = &contact_schema };
    try r.use(body_mw.middleware());
    try r.post("/contacts", hContact);

    var buf: [2048]u8 = undefined;
    const bad = runWire(&r, postWire("/contacts",
        \\{"email":"nope","website":"not a uri"}
    ), &buf);
    try expectStatus(bad, "400");
    try testing.expectEqualStrings(
        \\{"errors":[{"path":"email","code":"format","message":"Input should be a valid email address"},{"path":"website","code":"format","message":"Input should be a valid URI"}]}
    , bodyOf(bad));
    try testing.expect(!probe.invoked);

    const good = runWire(&r, postWire("/contacts",
        \\{"email":"a@b.com","website":"https://example.com/x"}
    ), &buf);
    try expectStatus(good, "200");
    try testing.expectEqualStrings("contact ok", bodyOf(good));
    try testing.expect(probe.invoked);
}

const TypedThing = TypedBody(Widget);

fn hTypedThing(ctx: *router.Ctx) anyerror!void {
    Probe.of(ctx).invoked = true;
    const w = TypedThing.get(ctx).?;
    try ctx.res.writer().print("name={s} qty={d} color={s}", .{
        w.name, w.qty, @tagName(w.color),
    });
}

test "TypedBody middleware: valid POST → handler gets *const T; invalid → 400" {
    var probe: Probe = .{};
    var r = router.Router.init(testing.allocator);
    defer r.deinit();
    r.state = &probe;
    const typed_mw: TypedThing = .{ .gpa = testing.allocator };
    try r.use(typed_mw.middleware());
    try r.post("/widgets", hTypedThing);

    var buf: [2048]u8 = undefined;
    const good = runWire(&r, postWire("/widgets",
        \\{"name":"gear","qty":7,"color":"blue"}
    ), &buf);
    try expectStatus(good, "200");
    try testing.expectEqualStrings("name=gear qty=7 color=blue", bodyOf(good));
    try testing.expect(probe.invoked);

    probe = .{};
    const bad = runWire(&r, postWire("/widgets",
        \\{"name":"gear","qty":"many"}
    ), &buf);
    try expectStatus(bad, "400");
    try testing.expect(std.mem.find(u8, bad, "\"path\":\"qty\",\"code\":\"int_type\"") != null);
    try testing.expect(!probe.invoked);
}

const search_schema = [_]Rule{
    .{ .field = "q", .kind = .string, .required = true, .min_len = 2 },
    .{ .field = "limit", .kind = .int, .min = 1, .max = 100 },
};

fn hSearch(ctx: *router.Ctx) anyerror!void {
    Probe.of(ctx).invoked = true;
    const qv = queryValues(ctx).?;
    try ctx.res.writeAll("q=");
    try ctx.res.writeAll(qv.get("q").?);
}

test "Query middleware: bad param → 400; good → handler + decoded queryValues" {
    var probe: Probe = .{};
    var r = router.Router.init(testing.allocator);
    defer r.deinit();
    r.state = &probe;
    const query_mw: Query = .{ .gpa = testing.allocator, .schema = &search_schema };
    try r.use(query_mw.middleware());
    try r.get("/search", hSearch);

    var buf: [2048]u8 = undefined;
    const bad = runWire(&r, getWire("/search?q=ab&limit=999"), &buf);
    try expectStatus(bad, "400");
    try testing.expect(std.mem.find(u8, bad, "\"path\":\"limit\",\"code\":\"less_than_equal\"") != null);
    try testing.expect(!probe.invoked);

    const missing = runWire(&r, getWire("/search"), &buf);
    try expectStatus(missing, "400");
    try testing.expect(std.mem.find(u8, missing, "\"path\":\"q\",\"code\":\"missing\"") != null);

    // '+' decodes to a space in the value the handler sees.
    const good = runWire(&r, getWire("/search?q=zig+libs&limit=5"), &buf);
    try expectStatus(good, "200");
    try testing.expectEqualStrings("q=zig libs", bodyOf(good));
    try testing.expect(probe.invoked);
}

const id_schema = [_]Rule{
    .{ .field = "id", .kind = .int, .required = true, .min = 1 },
};

fn hUserById(ctx: *router.Ctx) anyerror!void {
    Probe.of(ctx).invoked = true;
    try ctx.res.writeAll("user=");
    try ctx.res.writeAll(ctx.params.get("id").?);
}

test "PathParams middleware: bad path param → 400; good → handler runs" {
    var probe: Probe = .{};
    var r = router.Router.init(testing.allocator);
    defer r.deinit();
    r.state = &probe;
    const params_mw: PathParams = .{ .gpa = testing.allocator, .schema = &id_schema };
    try r.use(params_mw.middleware());
    try r.get("/users/:id", hUserById);

    var buf: [2048]u8 = undefined;
    const bad = runWire(&r, getWire("/users/abc"), &buf);
    try expectStatus(bad, "400");
    try testing.expect(std.mem.find(u8, bad, "\"path\":\"id\",\"code\":\"int_parsing\"") != null);
    try testing.expect(!probe.invoked);

    const good = runWire(&r, getWire("/users/42"), &buf);
    try expectStatus(good, "200");
    try testing.expectEqualStrings("user=42", bodyOf(good));
}

fn hBoth(ctx: *router.Ctx) anyerror!void {
    Probe.of(ctx).invoked = true;
    // Both slots resolve through the ctx.data chain.
    const vb = bodyValue(ctx).?;
    const qv = queryValues(ctx).?;
    try ctx.res.writer().print("q={s} name={s}", .{
        qv.get("q").?,
        vb.value.object.get("name").?.string,
    });
}

test "stacked Query + Body middleware: both getters work via the slot chain" {
    var probe: Probe = .{};
    var r = router.Router.init(testing.allocator);
    defer r.deinit();
    r.state = &probe;
    const query_mw: Query = .{ .gpa = testing.allocator, .schema = &search_schema };
    const body_mw: Body = .{ .gpa = testing.allocator, .schema = &thing_schema };
    try r.use(query_mw.middleware());
    try r.use(body_mw.middleware());
    try r.post("/combo", hBoth);

    var buf: [2048]u8 = undefined;
    const got = runWire(&r, postWire("/combo?q=ok&limit=3",
        \\{"name":"n","qty":2}
    ), &buf);
    try expectStatus(got, "200");
    try testing.expectEqualStrings("q=ok name=n", bodyOf(got));
    try testing.expect(probe.invoked);

    // A failing outer (query) short-circuits before the body is touched.
    probe = .{};
    const bad = runWire(&r, postWire("/combo?q=x",
        \\{"name":"n","qty":2}
    ), &buf);
    try expectStatus(bad, "400");
    try testing.expect(std.mem.find(u8, bad, "string_too_short") != null);
    try testing.expect(!probe.invoked);
}

test "middleware `problem`: a failed Query/PathParams/Body answers RFC 9457 problem+json, the default stays application/json" {
    var probe: Probe = .{};
    var r = router.Router.init(testing.allocator);
    defer r.deinit();
    r.state = &probe;
    const plain: Query = .{ .gpa = testing.allocator, .schema = &search_schema };
    const prob: Query = .{ .gpa = testing.allocator, .schema = &search_schema, .problem = .{ .type = "https://example.test/problems/invalid", .title = "Bad search" } };
    const g1 = try r.group("/plain");
    try g1.use(plain.middleware());
    try g1.get("/run", hSearch);
    const g2 = try r.group("/prob");
    try g2.use(prob.middleware());
    try g2.get("/run", hSearch);
    const body_prob: Body = .{ .gpa = testing.allocator, .schema = &.{.{ .field = "name", .kind = .string, .required = true }}, .problem = .{} };
    const g3 = try r.group("/body");
    try g3.use(body_prob.middleware());
    try g3.post("/run", hSearch);

    var buf: [2048]u8 = undefined;
    const a = runWire(&r, getWire("/plain/run?q=zig&limit=0"), &buf);
    try expectStatus(a, "400");
    try testing.expect(std.mem.find(u8, a, "Content-Type: application/json\r\n") != null);
    try testing.expect(std.mem.startsWith(u8, bodyOf(a), "{\"errors\":["));

    const b = runWire(&r, getWire("/prob/run?q=zig&limit=0"), &buf);
    try expectStatus(b, "400");
    try testing.expect(std.mem.find(u8, b, "Content-Type: application/problem+json\r\n") != null);
    try testing.expect(std.mem.find(u8, bodyOf(b), "\"type\":\"https://example.test/problems/invalid\"") != null);
    try testing.expect(std.mem.find(u8, bodyOf(b), "\"status\":400") != null);
    try testing.expect(std.mem.find(u8, bodyOf(b), "\"title\":\"Bad search\"") != null);
    try testing.expect(std.mem.find(u8, bodyOf(b), "\"errors\":[{\"path\":\"limit\"") != null);

    var buf2: [2048]u8 = undefined;
    const c = runWire(&r, postWire("/body/run", "{}"), &buf2);
    try expectStatus(c, "400");
    try testing.expect(std.mem.find(u8, c, "application/problem+json") != null);
    try testing.expect(std.mem.find(u8, bodyOf(c), "\"title\":\"Request validation failed\"") != null);
    try testing.expect(!probe.invoked);
}

test "getters return null when no validate middleware ran" {
    var req: http.Server.Request = undefined;
    var res: http.Server.ResponseWriter = undefined;
    // `router` F6 (A1 audit): `Ctx.params` is now `*const router.Params`,
    // not a value -- needs an addressable local.
    var empty_params: router.Params = .{};
    var ctx: router.Ctx = .{ .req = &req, .res = &res, .params = &empty_params, .state = null };
    try testing.expectEqual(@as(?*const ValidatedBody, null), bodyValue(&ctx));
    try testing.expectEqual(@as(?*const ValidatedQuery, null), queryValues(&ctx));
    try testing.expectEqual(@as(?*const Widget, null), TypedThing.get(&ctx));
}

// ── tests: in-process integration (router + http.Server + http.Client) ──────

fn serveWrap(s: *http.Server) void {
    s.serve() catch {};
}

test "integration: 400 on invalid body/query over a real socket; valid body reaches the handler" {
    var threaded = std.Io.Threaded.init(testing.allocator, .{});
    defer threaded.deinit();
    const io = threaded.io();

    var probe: Probe = .{};
    var r = router.Router.init(testing.allocator);
    defer r.deinit();
    r.state = &probe;

    const typed_mw: TypedThing = .{ .gpa = testing.allocator };
    const query_mw: Query = .{ .gpa = testing.allocator, .schema = &search_schema };
    const things = try r.group("/things");
    try things.use(typed_mw.middleware());
    try things.post("/create", hTypedThing);
    const search = try r.group("/search");
    try search.use(query_mw.middleware());
    try search.get("/run", hSearch);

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
    const json_hdr = [_]http.Header{.{ .name = "Content-Type", .value = "application/json" }};

    { // invalid body → 400 with the field-error JSON; handler not invoked
        const url = try std.mem.print(&url_buf, "http://127.0.0.1:{d}/things/create", .{port});
        var res = try client.request(.post, url, .{
            .body =
            \\{"name":"gear","qty":"lots"}
            ,
            .headers = &json_hdr,
        });
        defer res.deinit();
        try testing.expectEqual(@as(u16, 400), res.status);
        try testing.expectEqualStrings("application/json", res.header("content-type").?);
        const body = try res.readAllAlloc(testing.allocator, 4096);
        defer testing.allocator.free(body);
        try testing.expectEqualStrings(
            \\{"errors":[{"path":"qty","code":"int_type","message":"Input should be a valid integer"}]}
        , body);
        try testing.expect(!probe.invoked);
    }

    { // valid body → handler runs and sees the decoded struct
        const url = try std.mem.print(&url_buf, "http://127.0.0.1:{d}/things/create", .{port});
        var res = try client.request(.post, url, .{
            .body =
            \\{"name":"gear","qty":7,"color":"green"}
            ,
            .headers = &json_hdr,
        });
        defer res.deinit();
        try testing.expectEqual(@as(u16, 200), res.status);
        const body = try res.readAllAlloc(testing.allocator, 4096);
        defer testing.allocator.free(body);
        try testing.expectEqualStrings("name=gear qty=7 color=green", body);
        try testing.expect(probe.invoked);
    }

    { // bad query param → 400; handler not invoked
        probe = .{};
        const url = try std.mem.print(&url_buf, "http://127.0.0.1:{d}/search/run?q=zig&limit=0", .{port});
        var res = try client.request(.get, url, .{});
        defer res.deinit();
        try testing.expectEqual(@as(u16, 400), res.status);
        const body = try res.readAllAlloc(testing.allocator, 4096);
        defer testing.allocator.free(body);
        try testing.expect(std.mem.find(u8, body, "\"path\":\"limit\",\"code\":\"greater_than_equal\"") != null);
        try testing.expect(!probe.invoked);
    }

    { // good query → 200 through the middleware
        const url = try std.mem.print(&url_buf, "http://127.0.0.1:{d}/search/run?q=zig&limit=10", .{port});
        var res = try client.request(.get, url, .{});
        defer res.deinit();
        try testing.expectEqual(@as(u16, 200), res.status);
        const body = try res.readAllAlloc(testing.allocator, 4096);
        defer testing.allocator.free(body);
        try testing.expectEqualStrings("q=zig", body);
        try testing.expect(probe.invoked);
    }
}

// ── fuzz: validateJson / validateFormat never panic on arbitrary input ────
//
// This module is the edge gate for request bodies/query/path params — every
// byte `validateJson` sees is an untrusted client-supplied body, and every
// string `validateFormat` checks is a client-supplied field value (email/
// URI/UUID/hostname/date/…). Two harnesses:
//
//  1. `validateJson` against a FIXED schema that exercises string/int/array/
//     object/format/pattern/nested-object/nested-array rules all at once —
//     the schema stays constant so only the body varies, and the body is
//     either raw random bytes (rejects at `json_invalid`, the cheap half) or
//     built from a small set of JSON skeletons whose shape matches the
//     schema (object with the right keys) but whose values are randomized —
//     this is what actually reaches the per-kind/format/pattern/nested
//     validators instead of bailing out at the parse step.
//  2. `validateFormat` over every `Format` value with both raw random
//     strings and near-miss structured strings (containing the separators
//     each format's validator looks for: `@`, `.`, `:`, `-`), so the deeper
//     per-character validators in each format run, not just the trivial
//     empty/too-long rejections.

const fuzz_schema = [_]Rule{
    .{ .field = "name", .kind = .string, .required = true, .min_len = 1, .max_len = 32 },
    .{ .field = "age", .kind = .int, .min = 0, .max = 150 },
    .{ .field = "email", .kind = .string, .format = .email },
    .{ .field = "code", .kind = .string, .pattern = .{ .prefix = "ID-" } },
    .{ .field = "tags", .kind = .array, .min_len = 0, .max_len = 5, .items = &.{ .field = "", .kind = .string } },
    .{ .field = "meta", .kind = .object, .fields = &.{
        .{ .field = "id", .kind = .int, .required = true },
        .{ .field = "active", .kind = .bool },
    } },
};

const fuzzseed = @import("testkit").fuzz;
const fz = @import("fuzz_test.zig");
const fuzz_driver = fuzzseed.driver;

// ⛔ Neither of these two targets had a corpus, so outside `--fuzz` the runner
// gave each ONE input: `in = ""`. Every draw then returned its minimum.
// `fuzzValidateJson`'s opening `smith.value(bool)` was false, every per-field
// `smith.value(bool)` was false too, and the body it built was `"{}"` — so
// the type gate, the format and pattern checks, the min_len/max_len bounds and
// the nested object/array walk, which the comment above lists as the whole
// reason the shape generator exists, had never run once. `fuzzValidateFormat`
// was worse: `smith.value(Format)` gave `.email` for ever and the string was
// empty, so **eleven of the twelve formats had never been called at all**.
// Measured: 1 body, 1 format, 0 non-empty strings.

const json_buf_len = 512;
const format_buf_len = 128;

/// Octet 0 selects: `0x00` means the rest of the seed IS the body, verbatim;
/// anything else means the rest is a script assembling an object from the
/// schema's own field names.
const json_seeds = [_][]const u8{
    fuzzseed.seed("\x00" ++ "{}"), // the empty object: what this target ran for ever
    fuzzseed.seed("\x00" ++ "{\"name\":\"ok\",\"meta\":{\"id\":1}}"), // ⭐ the minimum that satisfies both required rules
    fuzzseed.seed("\x00" ++ "{\"name\":\"ok\",\"age\":42,\"email\":\"a@b.co\",\"code\":\"ID-7\",\"tags\":[\"x\"],\"meta\":{\"id\":1,\"active\":true}}"), // ⭐ every rule satisfied
    fuzzseed.seed("\x00" ++ "{\"name\":\"\",\"meta\":{\"id\":1}}"), // ⭐ `min_len` 1 violated by the empty string
    fuzzseed.seed("\x00" ++ "{\"name\":\"" ++ strRepeat("x", 40) ++ "\",\"meta\":{\"id\":1}}"), // `max_len` 32 exceeded
    fuzzseed.seed("\x00" ++ "{\"name\":\"ok\",\"age\":151,\"meta\":{\"id\":1}}"), // ⭐ `max` 150 exceeded by one
    fuzzseed.seed("\x00" ++ "{\"name\":\"ok\",\"age\":-1,\"meta\":{\"id\":1}}"), // `min` 0 violated
    fuzzseed.seed("\x00" ++ "{\"name\":\"ok\",\"email\":\"not-an-email\",\"meta\":{\"id\":1}}"), // ⭐ the `.email` format check
    fuzzseed.seed("\x00" ++ "{\"name\":\"ok\",\"code\":\"XX-7\",\"meta\":{\"id\":1}}"), // ⭐ the `ID-` prefix pattern
    fuzzseed.seed("\x00" ++ "{\"name\":\"ok\",\"tags\":[\"a\",\"b\",\"c\",\"d\",\"e\",\"f\"],\"meta\":{\"id\":1}}"), // the array `max_len` of 5
    fuzzseed.seed("\x00" ++ "{\"name\":\"ok\",\"tags\":[1,2],\"meta\":{\"id\":1}}"), // ⭐ items of the wrong kind inside the array
    fuzzseed.seed("\x00" ++ "{\"name\":\"ok\",\"meta\":{\"active\":true}}"), // the nested required `id` missing
    fuzzseed.seed("\x00" ++ "{\"name\":123,\"meta\":{\"id\":\"x\"}}"), // both kinds wrong: the type gate at two depths
    fuzzseed.seed("\x00" ++ "[1,2,3]"), // JSON, but not an object
    fuzzseed.seed("\x00" ++ "{not json"), // not JSON at all
    fuzzseed.seed("\x00"), // the empty body
    fuzzseed.seed("\x01" ++ "\x3f\x01\x00\x02\x03\x04\x05"), // script: all six fields, one value kind each
    fuzzseed.seed("\x01" ++ "\x21\x01\x05"), // script: `name` and `meta` only, with the nested-object value
};

/// Octet 0 picks the `Format`, octet 1 picks arbitrary vs near-miss, the rest
/// is the string.
const format_seeds = [_][]const u8{
    fuzzseed.seed("\x00\x00" ++ "user@example.com"), // ⭐ email, valid
    fuzzseed.seed("\x00\x00" ++ "user@@example.com"), // email, two at-signs
    fuzzseed.seed("\x00\x00" ++ "@example.com"), // email with an empty local part
    fuzzseed.seed("\x01\x00" ++ "https://example.com/a?b=c#d"), // ⭐ uri
    fuzzseed.seed("\x02\x00" ++ "/a/b?c"), // uri_reference
    fuzzseed.seed("\x03\x00" ++ "f81d4fae-7dec-11d0-a765-00a0c91e6bf6"), // ⭐ uuid
    fuzzseed.seed("\x03\x00" ++ "f81d4fae7dec11d0a76500a0c91e6bf6"), // uuid without its dashes
    fuzzseed.seed("\x04\x00" ++ "192.168.0.1"), // ⭐ ipv4
    fuzzseed.seed("\x04\x00" ++ "256.1.1.1"), // ipv4 with an octet out of range
    fuzzseed.seed("\x05\x00" ++ "2001:db8::1"), // ⭐ ipv6
    fuzzseed.seed("\x06\x00" ++ "host.example.com"), // hostname
    fuzzseed.seed("\x07\x00" ++ "2026-09-07"), // ⭐ date
    fuzzseed.seed("\x07\x00" ++ "2026-02-30"), // a date that does not exist
    fuzzseed.seed("\x08\x00" ++ "23:59:60Z"), // ⭐ time, with a leap second
    fuzzseed.seed("\x09\x00" ++ "2026-09-07T12:00:00Z"), // ⭐ date_time
    fuzzseed.seed("\x0a\x00" ++ "P3Y6M4DT12H30M5S"), // ⭐ duration
    fuzzseed.seed("\x0b\x00" ++ "/foo/0/a~1b~0c"), // ⭐ json_pointer with both escapes
    fuzzseed.seed("\x0b\x00" ++ "/foo/~2"), // an escape that does not exist
    fuzzseed.seed("\x00\x01" ++ "\x01\x02\x03\x04\x05"), // near-miss alphabet, email
    fuzzseed.seed("\x05\x01" ++ "\x0a\x0b\x0c\x0d\x0e\x0f\x10\x11"), // near-miss alphabet, ipv6
    fuzzseed.seed("\x0b\x01" ++ "\x11\x12\x13"), // near-miss alphabet, json_pointer
    // go-playground formats: octet 0 is the `Format` index, one valid string each
    fuzzseed.seed("\x0c\x00" ++ "6fa459ea-ee8a-3ca4-894e-db77e160355e"), // uuid3
    fuzzseed.seed("\x0d\x00" ++ "550e8400-e29b-41d4-a716-446655440000"), // uuid4
    fuzzseed.seed("\x0d\x00" ++ "550e8400-e29b-11d4-a716-446655440000"), // uuid4, but version 1
    fuzzseed.seed("\x0e\x00" ++ "886313e1-3b8a-5372-9b90-0c9aee199e5d"), // uuid5
    fuzzseed.seed("\x0f\x00" ++ "018f3a2c-7b1e-7d3a-8c1f-5b2e9a4d6c10"), // uuid7
    fuzzseed.seed("\x10\x00" ++ "00000000-0000-0000-0000-000000000000"), // uuid_rfc4122, the nil UUID
    fuzzseed.seed("\x11\x00" ++ "https://user@example.com:8080/a?b=c#d"), // http_url
    fuzzseed.seed("\x12\x00" ++ "http://example.com"), // https_url refusing http
    fuzzseed.seed("\x13\x00" ++ "SGVsbG8="), // base64
    fuzzseed.seed("\x14\x00" ++ "SGVsbG8_"), // base64_url
    fuzzseed.seed("\x15\x00" ++ "SGVsbG8"), // base64_raw_url
    fuzzseed.seed("\x15\x00" ++ "S"), // base64_raw_url, one character
    fuzzseed.seed("\x16\x00" ++ "0xDEADbeef"), // hex
    fuzzseed.seed("\x17\x00" ++ "+420123456789"), // e164
    fuzzseed.seed("\x18\x00" ++ "Hello"), // alpha
    fuzzseed.seed("\x19\x00" ++ "abc123"), // alphanumeric
    fuzzseed.seed("\x1a\x00" ++ "-12.5"), // numeric
    fuzzseed.seed("\x1b\x00" ++ "plain ascii"), // ascii
    fuzzseed.seed("\x1c\x00" ++ "hello"), // lowercase
    fuzzseed.seed("\x1d\x00" ++ "HELLO"), // uppercase
    fuzzseed.seed("\x1e\x00" ++ "aaa.bbb.ccc"), // jwt
    fuzzseed.seed("\x1f\x00" ++ "1.2.3-rc.1+build.5"), // semver
    fuzzseed.seed("\x20\x00" ++ "10.0.0.0/8"), // cidr
    fuzzseed.seed("\x21\x00" ++ "00:1a:2b:3c:4d:5e"), // mac
    // second wave: one valid string per new format, octet 0 = the `Format` index
    fuzzseed.seed("\x22\x00" ++ "#a1b2c3"), // hexcolor
    fuzzseed.seed("\x23\x00" ++ "rgb(1, 2, 3)"), // rgb
    fuzzseed.seed("\x24\x00" ++ "rgba(1,2,3,0.5)"), // rgba
    fuzzseed.seed("\x25\x00" ++ "hsl(120, 50%, 50%)"), // hsl
    fuzzseed.seed("\x26\x00" ++ "hsla(120,50%,50%,0.5)"), // hsla
    fuzzseed.seed("\x27\x00" ++ "cmyk(0%,10%,20%,30%)"), // cmyk
    fuzzseed.seed("\x28\x00" ++ "978-3-16-148410-0"), // isbn
    fuzzseed.seed("\x29\x00" ++ "0-306-40615-2"), // isbn10
    fuzzseed.seed("\x2a\x00" ++ "978-3-16-148410-0"), // isbn13
    fuzzseed.seed("\x2b\x00" ++ "0378-5955"), // issn
    fuzzseed.seed("\x2c\x00" ++ "0x52908400098527886E0F7030069857D2E4169EE7"), // eth_addr
    fuzzseed.seed("\x2d\x00" ++ "0x5aAeb6053F3E94C9b9A09f33669435E7Ef1BeAed"), // eth_addr_checksum
    fuzzseed.seed("\x2e\x00" ++ "1A1zP1eP5QGefi2DMPTfTL5SLmv7DivfNa"), // btc_addr
    fuzzseed.seed("\x2f\x00" ++ "bc1qar0srrr7xfkvy5l643lydnw9re59gtzzwf5mdq"), // btc_addr_bech32
    fuzzseed.seed("\x30\x00" ++ "6ba7b810-9dad-31d1-80b4-00c04fd430c8"), // uuid3_rfc4122
    fuzzseed.seed("\x31\x00" ++ "550e8400-e29b-41d4-a716-446655440000"), // uuid4_rfc4122
    fuzzseed.seed("\x32\x00" ++ "886313e1-3b8a-5372-9b90-0c9aee199e5d"), // uuid5_rfc4122
    fuzzseed.seed("\x33\x00" ++ "01ARZ3NDEKTSV4RRFFQ69G5FAV"), // ulid
    fuzzseed.seed("\x34\x00" ++ "MFRGGZDF"), // base32
    fuzzseed.seed("\x35\x00" ++ "h\xc3\xa9llo"), // multibyte
    fuzzseed.seed("\x36\x00" ++ "data:text/plain;base64,SGVsbG8="), // datauri
    fuzzseed.seed("\x37\x00" ++ "\xc3\x9cn\xc3\xafc\xc3\xb6d\xc3\xa9"), // alphaunicode
    fuzzseed.seed("\x38\x00" ++ "abc\xd9\xa1"), // alphanumunicode
    fuzzseed.seed("\x39\x00" ++ "plain text"), // non_control_character
    fuzzseed.seed("\x3a\x00" ++ "10.0.0.0/8"), // cidrv4
    fuzzseed.seed("\x3b\x00" ++ "2001:db8::/32"), // cidrv6
    fuzzseed.seed("\x3c\x00" ++ "example.com"), // fqdn
    fuzzseed.seed("\x3d\x00" ++ "my-label"), // dns_rfc1035_label
    fuzzseed.seed("\x3e\x00" ++ "host-1.example"), // hostname_rfc952
    fuzzseed.seed("\x3f\x00" ++ "example.com:8080"), // hostname_port
    fuzzseed.seed("\x40\x00" ++ "https://example.com:8443"), // origin
    fuzzseed.seed("\x41\x00" ++ "urn:isbn:0451450523"), // urn_rfc2141
    fuzzseed.seed("\x42\x00" ++ "urn:example:a123,z456?+r=1?=q=2#f"), // urn_rfc8141
    fuzzseed.seed("\x43\x00" ++ "&lt;b&gt;"), // html_encoded
    fuzzseed.seed("\x44\x00" ++ "a%20b%2Fc"), // url_encoded
    fuzzseed.seed("\x45\x00" ++ "192.0.2.1:80"), // tcp4_addr
    fuzzseed.seed("\x46\x00" ++ "[2001:db8::1]:443"), // tcp6_addr
    fuzzseed.seed("\x47\x00" ++ "192.0.2.1:80"), // tcp_addr
    fuzzseed.seed("\x48\x00" ++ "192.0.2.1:53"), // udp4_addr
    fuzzseed.seed("\x49\x00" ++ "[2001:db8::1]:53"), // udp6_addr
    fuzzseed.seed("\x4a\x00" ++ "[2001:db8::1]:53"), // udp_addr
    fuzzseed.seed("\x4b\x00" ++ "192.0.2.1"), // ip4_addr
    fuzzseed.seed("\x4c\x00" ++ "2001:db8::1"), // ip6_addr
    fuzzseed.seed("\x4d\x00" ++ "192.0.2.1"), // ip_addr
    fuzzseed.seed("\x4e\x00" ++ "CZ"), // iso3166_1_alpha2
    fuzzseed.seed("\x4f\x00" ++ "DE"), // iso3166_1_alpha2_eu
    fuzzseed.seed("\x50\x00" ++ "CZE"), // iso3166_1_alpha3
    fuzzseed.seed("\x51\x00" ++ "DEU"), // iso3166_1_alpha3_eu
    fuzzseed.seed("\x52\x00" ++ "203"), // iso3166_1_alpha_numeric
    fuzzseed.seed("\x53\x00" ++ "276"), // iso3166_1_alpha_numeric_eu
    fuzzseed.seed("\x54\x00" ++ "CZK"), // iso4217
    fuzzseed.seed("\x55\x00" ++ "203"), // iso4217_numeric
    fuzzseed.seed("\x56\x00" ++ "en-US"), // bcp47_language_tag
    fuzzseed.seed("\x57\x00" ++ "zh-Hant-TW"), // bcp47_strict_language_tag
    fuzzseed.seed("\x58\x00" ++ "DEUTDEFF500"), // bic_iso_9362_2014
    fuzzseed.seed("\x59\x00" ++ "DEUTDEFF"), // bic
    fuzzseed.seed("\x5a\x00" ++ "4111 1111 1111 1111"), // credit_card
    fuzzseed.seed("\x5b\x00" ++ "79927398713"), // luhn_checksum
    fuzzseed.seed("\x5c\x00" ++ "CVE-2021-44228"), // cve
    fuzzseed.seed("\x5d\x00" ++ "123-45-6789"), // ssn
    fuzzseed.seed("\x5e\x00" ++ "12-3456789"), // ein
    fuzzseed.seed("\x5f\x00" ++ "*/5 * * * *"), // cron
    fuzzseed.seed("\x60\x00" ++ "a <b>bold</b> text"), // html
    fuzzseed.seed("\x61\x00" ++ "23:59:59"), // local_time
    fuzzseed.seed("\x62\x00" ++ "2026-09-07T12:00:00"), // local_date_time
    fuzzseed.seed("\x63\x00" ++ "US-CA"), // iso3166_2
    fuzzseed.seed("\x64\x00" ++ "host-1"), // hostname_label
    fuzzseed.seed(""), // the empty seed: `.email` and the empty string, which is what this target ran
};

test "fuzz: validateJson never panics on arbitrary bytes" {
    try testing.fuzz({}, fuzzValidateJson, .{ .corpus = &json_seeds });
}

/// Turn a drawn seed into a request body. Shared with the corpus guard so the
/// guard measures the same bodies the harness builds.
fn buildJsonBody(seed: []const u8, buf: []u8) []const u8 {
    if (seed.len == 0) return buf[0..0];
    if (seed[0] == 0) {
        const body = seed[1..];
        const n = @min(body.len, buf.len);
        @memcpy(buf[0..n], body[0..n]);
        return buf[0..n];
    }
    // Shape-matching skeleton: an object with (some of) the schema's keys,
    // varied-typed values, so the field-level validators (type gate, format,
    // pattern, min_len/max_len, nested object/array) run instead of
    // json_invalid. Octet 1 of the script is a bitmask over the six fields;
    // one octet per included field then picks its value kind.
    var script: fuzzseed.Cursor = .{ .bytes = seed[1..] };
    const present = script.byte();
    var w: std.Io.Writer = .fixed(buf);
    w.writeByte('{') catch return buf[0..0];
    const fields = [_][]const u8{ "name", "age", "email", "code", "tags", "meta" };
    var first = true;
    for (fields, 0..) |f, i| {
        if (present & (@as(u8, 1) << @intCast(i)) == 0) continue;
        if (!first) w.writeByte(',') catch return w.buffered();
        first = false;
        w.print("\"{s}\":", .{f}) catch return w.buffered();
        switch (script.ranged(0, 5)) {
            0 => w.print("{d}", .{@as(i32, @bitCast((@as(u32, script.word()) << 16) | @as(u32, script.word())))}) catch return w.buffered(),
            1 => {
                const n = script.ranged(0, 24);
                w.writeByte('"') catch return w.buffered();
                var j: u32 = 0;
                while (j < n) : (j += 1) {
                    // Keep it valid-ish JSON string content (skip the two
                    // bytes that would need escaping); this is a shape
                    // generator, not a JSON-string fuzzer.
                    const c = script.byte();
                    if (c == '"' or c == '\\') continue;
                    w.writeByte(c) catch return w.buffered();
                }
                w.writeByte('"') catch return w.buffered();
            },
            2 => w.writeAll(if (script.byte() & 1 == 1) "true" else "false") catch return w.buffered(),
            3 => w.writeAll("null") catch return w.buffered(),
            4 => {
                w.writeByte('[') catch return w.buffered();
                const n_items = script.ranged(0, 4);
                var k: u32 = 0;
                while (k < n_items) : (k += 1) {
                    if (k != 0) w.writeByte(',') catch return w.buffered();
                    w.print("\"t{d}\"", .{script.byte()}) catch return w.buffered();
                }
                w.writeByte(']') catch return w.buffered();
            },
            else => w.writeAll("{\"id\":1,\"active\":true}") catch return w.buffered(),
        }
    }
    w.writeByte('}') catch return w.buffered();
    return w.buffered();
}

fn fuzzValidateJson(_: void, smith: *std.testing.Smith) !void {
    // ⚠ ONE byte-first draw. See the note above the corpus for what the
    // `smith.value(bool)` chain did with no corpus at all.
    var raw: [1 + json_buf_len]u8 = undefined;
    const n: usize = smith.slice(&raw);
    var src: fz.ScriptSource = .{ .cur = .{ .bytes = raw[0..n] } };
    try jsonHarness(fz.ScriptSource, &src, testing.allocator);
}

fn jsonHarness(comptime S: type, src: *S, gpa: std.mem.Allocator) anyerror!void {
    var raw: [1 + json_buf_len]u8 = undefined;
    const n: usize = src.slice(&raw);
    var buf: [json_buf_len]u8 = undefined;
    const body = buildJsonBody(raw[0..n], &buf);

    // Malformed JSON is a report (`json_invalid`), not an error: only OOM is.
    var r = validateJson(gpa, body, &fuzz_schema) catch return;
    defer r.deinit();
    // A body satisfying every rule (required `name` and `meta.id`, all else
    // well-typed) is not reachable from random scripts; only the corpus has it.
    if (!r.ok() and r.errors.len == 1 and std.mem.eql(u8, r.errors[0].code, "json_invalid")) {
        fz.mark(.json_invalid);
    } else if (!r.ok()) fz.mark(.json_violations);
}

/// The fuzz schema as a typed struct, carrying the schema itself as
/// `validate_rules` -- so the typed differential also runs the second rule set
/// and its deduplication on every input.
const FuzzTyped = struct {
    name: []const u8,
    age: ?i32 = null,
    email: ?[]const u8 = null,
    code: []const u8 = "",
    tags: []const []const u8 = &.{},
    meta: ?struct { id: i64, active: bool = false } = null,
    pub const validate_rules: []const Rule = &fuzz_schema;
};

test "fuzz: the streaming path agrees with the tree path" {
    try testing.fuzz({}, fuzzStreamingAgrees, .{ .corpus = &json_seeds });
}

fn fuzzStreamingAgrees(_: void, smith: *std.testing.Smith) !void {
    var raw: [1 + json_buf_len]u8 = undefined;
    const n: usize = smith.slice(&raw);
    var src: fz.ScriptSource = .{ .cur = .{ .bytes = raw[0..n] } };
    try streamingHarness(fz.ScriptSource, &src, testing.allocator);
}

fn streamingHarness(comptime S: type, src: *S, gpa: std.mem.Allocator) anyerror!void {
    _ = gpa; // the agreement helpers use `testing.allocator` themselves
    var raw: [1 + json_buf_len]u8 = undefined;
    const n: usize = src.slice(&raw);
    var buf: [json_buf_len]u8 = undefined;
    const body = buildJsonBody(raw[0..n], &buf);
    try expectSchemaAgrees(body, &fuzz_schema);
    try expectTypedAgrees(FuzzTyped, body);
    fz.mark(.streaming_agreed);
}

test "corpus: every body reaches validateJson, and the violations reported are pinned" {
    // ⭐ Acceptance is the wrong number twice over: `{}` is refused (two
    // required rules), and a body that satisfies every rule is refused by
    // nothing — so a corpus stuck on either extreme reads as a clean pass.
    // What is pinned is the total number of VIOLATIONS reported, which counts
    // how many distinct rules the corpus actually reached.
    var nonempty: usize = 0;
    var octets: usize = 0;
    var valid: usize = 0;
    var violations: usize = 0;
    for (json_seeds) |sd| {
        var smith: std.testing.Smith = .{ .in = sd };
        var raw: [1 + json_buf_len]u8 = undefined;
        const n: usize = smith.slice(&raw);
        var buf: [json_buf_len]u8 = undefined;
        const body = buildJsonBody(raw[0..n], &buf);
        if (body.len != 0) nonempty += 1;
        octets += body.len;
        var r = validateJson(testing.allocator, body, &fuzz_schema) catch continue;
        defer r.deinit();
        if (r.ok()) valid += 1;
        violations += r.errors.len;
    }
    // Measured. The single body this target used to build was
    // `"{}"`, which reports exactly the two missing required fields.
    try testing.expectEqual(@as(usize, 17), nonempty);
    try testing.expectEqual(@as(usize, 692), octets);
    try testing.expectEqual(@as(usize, 2), valid);
    try testing.expectEqual(@as(usize, 23), violations);
}

test "fuzz: validateFormat never panics on any Format + arbitrary/near-miss strings" {
    try testing.fuzz({}, fuzzValidateFormat, .{ .corpus = &format_seeds });
}

/// Octet 0 picks the format, octet 1 picks the string mode (0 = the rest is
/// the string verbatim, anything else = build it from the near-miss
/// alphabet), and the rest is the payload.
fn buildFormatCase(seed: []const u8, buf: []u8) struct { Format, []const u8 } {
    const formats = std.enums.values(Format);
    if (seed.len == 0) return .{ formats[0], buf[0..0] };
    const format = formats[seed[0] % formats.len];
    if (seed.len == 1) return .{ format, buf[0..0] };
    const payload = seed[2..];
    if (seed[1] == 0) {
        const n = @min(payload.len, buf.len);
        @memcpy(buf[0..n], payload[0..n]);
        return .{ format, buf[0..n] };
    }
    // Near-miss: a string built from an alphabet that includes the separators
    // each format's grammar hinges on, so the deeper per-character walk (not
    // just a length/emptiness bail-out) actually runs.
    const alphabet = "abcAZ09@.:-_[]%/T+ \t#(),;=&?*~!$'";
    var script: fuzzseed.Cursor = .{ .bytes = payload };
    const n = @min(@as(usize, script.ranged(0, @intCast(buf.len))), buf.len);
    for (buf[0..n]) |*b| b.* = alphabet[script.ranged(0, alphabet.len - 1)];
    return .{ format, buf[0..n] };
}

fn fuzzValidateFormat(_: void, smith: *std.testing.Smith) !void {
    // ⚠ ONE byte-first draw. `smith.value(Format)` used to come first, which
    // meant `.email` on every input the ordinary lane can carry — eleven of
    // the twelve formats were never called.
    var raw: [2 + format_buf_len]u8 = undefined;
    const n: usize = smith.slice(&raw);
    var src: fz.ScriptSource = .{ .cur = .{ .bytes = raw[0..n] } };
    try formatHarness(fz.ScriptSource, &src, testing.allocator);
}

fn formatHarness(comptime S: type, src: *S, gpa: std.mem.Allocator) anyerror!void {
    _ = gpa;
    var raw: [2 + format_buf_len]u8 = undefined;
    const n: usize = src.slice(&raw);
    var buf: [format_buf_len]u8 = undefined;
    const case = buildFormatCase(raw[0..n], &buf);
    fz.mark(if (validateFormat(case[0], case[1])) .format_accepted else .format_rejected);
}

test "fuzz driver: VALIDATE_FUZZ (json, streaming, format)" {
    try fuzz_driver.runAll(.{
        .{ jsonHarness, .{ .prefix = "VALIDATE_FUZZ", .name = "json" } },
        .{ streamingHarness, .{ .prefix = "VALIDATE_FUZZ", .name = "streaming" } },
        .{ formatHarness, .{ .prefix = "VALIDATE_FUZZ", .name = "format" } },
    });
}

test "fuzz harnesses: 500 seeds each in every test run, and they get everywhere" {
    fz.resetReach();
    inline for (.{ jsonHarness, streamingHarness, formatHarness, crossHarness, compiledHarness, uniqueHarness, rulesHarness }, .{ "json", "streaming", "format", "cross", "compiled", "unique", "rules" }) |h, name| {
        for (0..500) |seed| {
            var prng = std.Random.DefaultPrng.init(seed);
            var rng: fuzz_driver.Rng = .{ .r = prng.random() };
            h(fuzz_driver.Rng, &rng, testing.allocator) catch |err| {
                std.debug.print("validate {s} seed {d}: {t}\n", .{ name, seed, err });
                return err;
            };
        }
    }
    try fz.expectAllReached();
}

test "corpus: every Format is exercised, and the strings each accepts are pinned" {
    // ⭐ The number that was 1 before, and the only one that says this target
    // is no longer stuck on `.email`: how many DISTINCT formats the corpus
    // selects. All of them, and the accepted count beside it so a corpus of
    // refusals only would be visible.
    const formats = std.enums.values(Format);
    var seen = @as([101]bool, @splat(false));
    var nonempty: usize = 0;
    var accepted: usize = 0;
    for (format_seeds) |sd| {
        var smith: std.testing.Smith = .{ .in = sd };
        var raw: [2 + format_buf_len]u8 = undefined;
        const n: usize = smith.slice(&raw);
        var buf: [format_buf_len]u8 = undefined;
        const case = buildFormatCase(raw[0..n], &buf);
        seen[@backingInt(case[0])] = true;
        if (case[1].len != 0) nonempty += 1;
        if (validateFormat(case[0], case[1])) accepted += 1;
    }
    try testing.expectEqual(@as(usize, 101), formats.len);
    for (seen) |v| try testing.expect(v);
    // Measured (21 / 12; before: 1 format, 0 non-empty strings, 0
    // accepted).: +24 seeds for the go-playground formats, 21 of
    // them valid by hand-check (uuid4-as-v1, https_url-on-http and the
    // one-character base64_raw_url are the refusals).
    try testing.expectEqual(@as(usize, 112), nonempty);
    try testing.expectEqual(@as(usize, 100), accepted);
}

// ── external anchor: json-schema-org/JSON-Schema-Test-Suite (format) ───────
// See json_schema_format_test.zig / json_schema_format_vectors.zig / NOTICE.
test {
    _ = @import("json_schema_format_vectors.zig");
    _ = @import("json_schema_format_test.zig");
}

// ── external anchor: python-jsonschema + ajv on the exported schema ────────
// See schema_oracle_test.zig / tools/schema_oracle.py.
test {
    _ = @import("schema_oracle_test.zig");
}

// ── external anchor: query decoding + coercion (pydantic, Go, WHATWG) ──────
// See query_oracle_test.zig / tools/query_oracle.py.
test {
    _ = @import("query_oracle_test.zig");
}

// ── external anchor: go-playground's own verdicts on its formats ───────────
// See go_format_test.zig / tools/format_oracle.py.
test {
    _ = @import("go_format_test.zig");
    _ = @import("go_rule_test.zig");
    _ = @import("go_cross_test.zig");
    _ = @import("go_postcode_test.zig");
    _ = @import("formats_extra_test.zig");
}

test "a rule that forgot its kind is not a no-op: .any constrains the value" {
    // ⛔ MEDIUM regression. `.any` is the DEFAULT kind and
    // used to void every constraint, so one omitted `.kind = .string` turned
    // a fully specified rule into nothing at all — with no signal.
    const rules = [_]Rule{.{
        .field = "email",
        .required = true,
        .format = .email,
        .min_len = 5,
        .max_len = 10,
        .one_of = &.{"x"},
        .pattern = .{ .literal = "zz" },
    }};
    var report = try validateJson(testing.allocator, "{\"email\":\"not-an-email at all, way too long\"}", &rules);
    defer report.deinit();
    try testing.expect(!report.ok());

    // Nested rules too: `.any` with `fields` used to skip the object.
    const inner = [_]Rule{.{ .field = "id", .kind = .int, .required = true }};
    const outer = [_]Rule{.{ .field = "u", .fields = &inner }};
    var r2 = try validateJson(testing.allocator, "{\"u\":{}}", &outer);
    defer r2.deinit();
    try testing.expect(!r2.ok());

    // And a rule with NO constraints still accepts anything, which is what
    // `.any` is for — the fix must not have turned it into a type gate.
    const loose = [_]Rule{.{ .field = "whatever" }};
    var r3 = try validateJson(testing.allocator, "{\"whatever\":[1,2,3]}", &loose);
    defer r3.deinit();
    try testing.expect(r3.ok());
    var r4 = try validateJson(testing.allocator, "{\"whatever\":\"a string\"}", &loose);
    defer r4.deinit();
    try testing.expect(r4.ok());
}

test "a derived [N]u8 rule counts BYTES, because that is what the decoder fills" {
    // The code-point fix silently broke the derived rule: 16 code points is
    // not 16 bytes, so a string that decodes perfectly was rejected and one
    // that does not was passed through to fail unpathed inside
    // `parseFromValue`. Audit.
    const T = struct { fixed: [16]u8 };
    const rules = comptime rulesFor(T);
    try testing.expectEqual(@as(?usize, 16), rules[0].min_bytes);
    try testing.expectEqual(@as(?usize, 16), rules[0].max_bytes);
    try testing.expectEqual(@as(?usize, null), rules[0].min_len);

    // 16 bytes, 8 code points: decodes, and must validate.
    var ok_report = try validateJson(testing.allocator, "{\"fixed\":\"éééééééé\"}", rules);
    defer ok_report.deinit();
    try testing.expect(ok_report.ok());

    // 16 code points, 17 bytes: does NOT decode, and must be rejected here
    // rather than deeper down with no path.
    var bad = try validateJson(testing.allocator, "{\"fixed\":\"0123456789abcdéf\"}", rules);
    defer bad.deinit();
    try testing.expect(!bad.ok());
    try testing.expectEqualStrings("string_bytes_too_long", bad.errors[0].code);
}

test "the Limits defaults are the security control, so each one is pinned" {
    // ⛔ Three of the four defaults SPEC names as the control had nothing
    // behind them: raising `max_array_elements` 10 000 → 1e8,
    // `max_object_members` 1 000 → 1e8 or `max_total_nodes` 1e6 → 1e11 each
    // left the whole suite green. The one test that
    // claimed to cover this exercised `max_depth` alone; every other limit
    // test passes its own `Limits`. The defaults worked — nothing would have
    // noticed them stopping.
    const gpa = testing.allocator;

    // An array one past the default element cap, in a body that is otherwise
    // trivially valid.
    {
        var body: std.ArrayList(u8) = .empty;
        defer body.deinit(gpa);
        try body.appendSlice(gpa, "{\"a\":[");
        for (0..10_001) |i| {
            if (i != 0) try body.append(gpa, ',');
            try body.append(gpa, '0');
        }
        try body.appendSlice(gpa, "]}");
        var report = try validateJson(gpa, body.items, &.{});
        defer report.deinit();
        try testing.expect(!report.ok());
        try testing.expectEqualStrings("array_too_large", report.errors[0].code);
    }

    // An object one past the default member cap.
    {
        var body: std.ArrayList(u8) = .empty;
        defer body.deinit(gpa);
        try body.append(gpa, '{');
        for (0..1001) |i| {
            if (i != 0) try body.append(gpa, ',');
            var key_buf: [32]u8 = undefined;
            const key = try std.mem.print(&key_buf, "\"k{d}\":0", .{i});
            try body.appendSlice(gpa, key);
        }
        try body.append(gpa, '}');
        var report = try validateJson(gpa, body.items, &.{});
        defer report.deinit();
        try testing.expect(!report.ok());
        try testing.expectEqualStrings("too_many_fields", report.errors[0].code);
    }
}

test "isEmail's documented 254-byte ceiling is enforced" {
    // Documented, and nothing pinned it: removing the check left the suite
    // green while 255..318-byte addresses became acceptable. The corpus has no long-address case.
    const gpa = testing.allocator;
    // local(60) + '@' + labels of 'b' separated by dots + ".com", built to
    // exactly 254 bytes and then to 255.
    var addr: std.ArrayList(u8) = .empty;
    defer addr.deinit(gpa);
    try addr.appendNTimes(gpa, 'a', 60);
    try addr.append(gpa, '@');
    while (addr.items.len < 254 - 4) {
        // 60-byte labels keep every label inside the 63-byte hostname cap.
        const room = 254 - 4 - addr.items.len;
        const chunk = @min(room, @as(usize, 60));
        try addr.appendNTimes(gpa, 'b', chunk);
        if (addr.items.len < 254 - 4) try addr.append(gpa, '.');
    }
    try addr.appendSlice(gpa, ".com");
    try testing.expectEqual(@as(usize, 254), addr.items.len);
    try testing.expect(validateFormat(.email, addr.items));

    try addr.insert(gpa, 61, 'b');
    try testing.expectEqual(@as(usize, 255), addr.items.len);
    try testing.expect(!validateFormat(.email, addr.items));
}

test "the error cap bounds the WORK, not just the list" {
    // ⛔ MEDIUM regression. `max_errors` capped the error
    // LIST inside `append`, but `appendf` formatted its message first — so a
    // 996 KiB body of 340 000 nodes, every part of it inside the DEFAULT
    // `Limits`, built 339 000 messages nobody could read and left an 18 802
    // KiB report arena behind for the 1000 errors it kept.
    //
    // Measured here as bytes still outstanding when the report comes back:
    // the parse arena is freed by then, so what remains IS the report arena.
    // The ceiling is ~5x the fixed cost, and the defect overshoots it by an
    // order of magnitude.
    const Counting = struct {
        inner: Allocator,
        outstanding: usize = 0,

        fn allocator(self: *@This()) Allocator {
            return .{ .ptr = self, .vtable = &.{ .alloc = alloc, .resize = resize, .remap = remap, .free = free } };
        }
        fn alloc(ctx: *anyopaque, len: usize, al: std.mem.Alignment, ra: usize) ?[*]u8 {
            const self: *@This() = @ptrCast(@alignCast(ctx));
            const p = self.inner.rawAlloc(len, al, ra) orelse return null;
            self.outstanding += len;
            return p;
        }
        fn resize(ctx: *anyopaque, m: []u8, al: std.mem.Alignment, new_len: usize, ra: usize) bool {
            const self: *@This() = @ptrCast(@alignCast(ctx));
            if (!self.inner.rawResize(m, al, new_len, ra)) return false;
            self.outstanding = self.outstanding + new_len - m.len;
            return true;
        }
        fn remap(ctx: *anyopaque, m: []u8, al: std.mem.Alignment, new_len: usize, ra: usize) ?[*]u8 {
            const self: *@This() = @ptrCast(@alignCast(ctx));
            const p = self.inner.rawRemap(m, al, new_len, ra) orelse return null;
            self.outstanding = self.outstanding + new_len - m.len;
            return p;
        }
        fn free(ctx: *anyopaque, m: []u8, al: std.mem.Alignment, ra: usize) void {
            const self: *@This() = @ptrCast(@alignCast(ctx));
            self.inner.rawFree(m, al, ra);
            self.outstanding -= m.len;
        }
    };

    var counting: Counting = .{ .inner = testing.allocator };
    const gpa = counting.allocator();

    // 34 arrays of 10 000 empty strings: 340 000 nodes, every one of which
    // fails a `min_len` rule on the element.
    var body: std.ArrayList(u8) = .empty;
    defer body.deinit(testing.allocator);
    try body.appendSlice(testing.allocator, "{\"g\":[");
    for (0..34) |outer| {
        if (outer != 0) try body.append(testing.allocator, ',');
        try body.append(testing.allocator, '[');
        for (0..10_000) |i| {
            if (i != 0) try body.append(testing.allocator, ',');
            try body.appendSlice(testing.allocator, "\"\"");
        }
        try body.append(testing.allocator, ']');
    }
    try body.appendSlice(testing.allocator, "]}");

    const elem: Rule = .{ .field = "", .kind = .string, .min_len = 1 };
    const inner: Rule = .{ .field = "", .kind = .array, .items = &elem };
    const rules = [_]Rule{.{ .field = "g", .kind = .array, .items = &inner }};

    var report = try validateJson(gpa, body.items, &rules);
    const held = counting.outstanding;
    report.deinit();
    try testing.expectEqual(@as(usize, 0), counting.outstanding); // no leak either

    try testing.expect(!report.ok());
    if (held > 4 * 1024 * 1024) {
        std.debug.print("\nreport arena held {d} KiB for {d} errors — the cap is bounding the list, not the work\n", .{ held / 1024, report.errors.len });
        return error.ErrorCapDoesNotBoundWork;
    }
}

test "the offset is required by date_time/time (RFC 3339) and optional only in the local_* formats" {
    // The default formats follow RFC 3339 (JSON Schema's `time` / `date-time`
    // cite it; ajv, python-jsonschema and the suite refuse an offset-less
    // value). The ISO 8601 local forms are their own formats.
    try testing.expect(!validateFormat(.date_time, "1998-12-31T23:59:59"));
    try testing.expect(validateFormat(.date_time, "1998-12-31T23:59:59Z"));
    try testing.expect(validateFormat(.date_time, "1998-12-31T23:59:59+01:00"));
    try testing.expect(!validateFormat(.time, "23:59:59"));
    try testing.expect(validateFormat(.time, "23:59:59Z"));
    try testing.expect(validateFormat(.local_date_time, "1998-12-31T23:59:59"));
    try testing.expect(validateFormat(.local_date_time, "1998-12-31T23:59:59.5"));
    try testing.expect(validateFormat(.local_date_time, "1998-12-31T23:59:59+01:00"));
    try testing.expect(validateFormat(.local_time, "23:59:59"));
    try testing.expect(validateFormat(.local_time, "23:59:59Z"));

    // What is NOT lax: the offset is still validated when it is there, and
    // the calendar/clock ranges are real, in every one of them.
    for ([_]Format{ .date_time, .local_date_time }) |f| {
        try testing.expect(!validateFormat(f, "1998-12-31T23:59:59+99:00"));
        try testing.expect(!validateFormat(f, "1998-13-31T23:59:59Z"));
    }
    for ([_]Format{ .time, .local_time }) |f| try testing.expect(!validateFormat(f, "24:00:00Z"));
    try testing.expect(!validateFormat(.local_time, "24:00:00"));
    try testing.expect(!validateFormat(.local_date_time, "1998-12-31 23:59:59"));
}

// ── tests: cross-field rules ───────────────────────────────────
//
// Every case runs on the tree AND the streaming path and must give the same
// errors (`expectBoth`), at the (path, code) pairs the case lists.

fn expectPairs(report: *const Report, want: []const [2][]const u8) !void {
    var ok = report.errors.len == want.len;
    if (ok) {
        for (want) |w| {
            var found = false;
            for (report.errors) |e| {
                if (std.mem.eql(u8, e.path, w[0]) and std.mem.eql(u8, e.code, w[1])) {
                    found = true;
                    break;
                }
            }
            if (!found) ok = false;
        }
    }
    if (!ok) {
        std.debug.print("\nwanted {d} errors:\n", .{want.len});
        for (want) |w| std.debug.print("  want {s} {s}\n", .{ w[0], w[1] });
        for (report.errors) |e| std.debug.print("  got  {s} {s} ({s})\n", .{ e.path, e.code, e.message });
        return error.TestExpectedEqual;
    }
}

fn expectBoth(body: []const u8, schema: []const Rule, want: []const [2][]const u8) !void {
    var tree = try validateJson(testing.allocator, body, schema);
    defer tree.deinit();
    var stream = try validateJsonStreaming(testing.allocator, body, schema, .{});
    defer stream.deinit();
    try expectPairs(&tree, want);
    try expectPairs(&stream, want);
    try expectSameErrors(tree.errors, stream.errors);
}

fn expectRootBoth(body: []const u8, root: *const Rule, limits: Limits, want: []const [2][]const u8) !void {
    var tree = try validateJsonRoot(testing.allocator, body, root, limits);
    defer tree.deinit();
    var stream = try validateJsonRootStreaming(testing.allocator, body, root, limits);
    defer stream.deinit();
    try expectPairs(&tree, want);
    try expectPairs(&stream, want);
    try expectSameErrors(tree.errors, stream.errors);
}

test "cross: a rule without cross entries is exactly what it was" {
    const r: Rule = .{ .field = "x" };
    try testing.expectEqual(@as(usize, 0), r.cross.len);
    // The derived schema never carries cross rules.
    const T = struct { a: u8, b: u8 };
    inline for (comptime rulesFor(T)) |d| try testing.expectEqual(@as(usize, 0), d.cross.len);
}

const pw_schema = [_]Rule{
    .{ .field = "password", .kind = .string, .required = true, .cross = &.{.{ .op = .eq_field, .other = "confirm" }} },
    .{ .field = "confirm", .kind = .string },
};

test "cross: eq_field — a password and its confirmation (baked_in.go isEqField)" {
    try expectBoth("{\"password\":\"hunter2\",\"confirm\":\"hunter2\"}", &pw_schema, &.{});
    try expectBoth("{\"confirm\":\"hunter2\",\"password\":\"hunter2\"}", &pw_schema, &.{});
    try expectBoth("{\"password\":\"hunter2\",\"confirm\":\"hunter3\"}", &pw_schema, &.{.{ "password", "field_mismatch" }});
    // The sibling is missing: the comparison fails (isEqField: `!ok` -> false).
    try expectBoth("{\"password\":\"hunter2\"}", &pw_schema, &.{.{ "password", "field_mismatch" }});
    // An escaped string reaches the streaming walker as an allocated token.
    try expectBoth("{\"password\":\"hunt\\u0065r2\",\"confirm\":\"hunter2\"}", &pw_schema, &.{});
    // One is a number: unequal types are unequal (and `confirm` has its own error).
    try expectBoth("{\"password\":\"1\",\"confirm\":1}", &pw_schema, &.{ .{ "confirm", "string_type" }, .{ "password", "field_mismatch" } });
    // The same member twice is the tree parser's duplicate-key refusal.
    try expectBoth("{\"password\":\"a\",\"confirm\":\"a\",\"confirm\":\"b\"}", &pw_schema, &.{.{ "", "json_invalid" }});
}

test "streaming: a duplicate key in a large object is found by the key set, escaped or not, at any depth (review 2026-10-24 M7)" {
    const gpa = testing.allocator;
    const s = [_]Rule{.{ .field = "k3", .kind = .int }};
    // `dup`: which key (by index) is repeated at the end; null = none.
    for ([_]?usize{ null, 0, 31, 32, 33, 199 }) |dup| for ([_]bool{ false, true }) |nested| {
        var body: std.ArrayList(u8) = .empty;
        defer body.deinit(gpa);
        if (nested) try body.appendSlice(gpa, "{\"outer\":");
        try body.append(gpa, '{');
        for (0..200) |i| {
            if (i != 0) try body.append(gpa, ',');
            try body.print(gpa, "\"k{d}\":{d}", .{ i, i });
        }
        // The repeat spelled with an escape: an allocated key on the streaming side.
        if (dup) |d| try body.print(gpa, ",\"\\u006b{d}\":0", .{d});
        try body.append(gpa, '}');
        if (nested) try body.append(gpa, '}');
        const want: []const [2][]const u8 = if (dup != null) &.{.{ "", "json_invalid" }} else &.{};
        try expectBoth(body.items, &s, want);
    };
}

test "cross: integers compare exactly past 2^53 and past i64, also against a float (review 2026-10-24 M2)" {
    const eq = [_]Rule{ .{ .field = "a", .cross = &.{.{ .op = .eq_field, .other = "b" }} }, .{ .field = "b" } };
    const gt = [_]Rule{ .{ .field = "a", .cross = &.{.{ .op = .gt_field, .other = "b" }} }, .{ .field = "b" } };
    // Equal as f64; not equal as integers.
    try expectBoth("{\"a\":18446744073709551615,\"b\":18446744073709551614}", &eq, &.{.{ "a", "field_mismatch" }});
    try expectBoth("{\"a\":9007199254740993,\"b\":9007199254740992}", &eq, &.{.{ "a", "field_mismatch" }});
    try expectBoth("{\"a\":9007199254740993,\"b\":9007199254740992.0}", &eq, &.{.{ "a", "field_mismatch" }});
    try expectBoth("{\"a\":18446744073709551615,\"b\":18446744073709551615}", &eq, &.{});
    try expectBoth("{\"a\":5,\"b\":5.0}", &eq, &.{});
    try expectBoth("{\"a\":18446744073709551615,\"b\":18446744073709551614}", &gt, &.{});
    try expectBoth("{\"a\":9007199254740993,\"b\":9007199254740992.5}", &gt, &.{});
    try expectBoth("{\"a\":-3,\"b\":-2.5}", &gt, &.{.{ "a", "greater_than_field" }});
}

test "min/max: an integer is held to the bound exactly (review 2026-10-24 M8)" {
    const s = [_]Rule{.{ .field = "n", .kind = .int, .min = -9007199254740992, .max = 9007199254740992 }};
    try expectBoth("{\"n\":9007199254740992}", &s, &.{});
    try expectBoth("{\"n\":9007199254740993}", &s, &.{.{ "n", "less_than_equal" }});
    try expectBoth("{\"n\":-9007199254740993}", &s, &.{.{ "n", "greater_than_equal" }});
    try expectBoth("{\"n\":18446744073709551616}", &s, &.{.{ "n", "less_than_equal" }});
}

test "an .any rule with a hand-built unparseable number_string is a type error, not unreachable (review 2026-10-24 M1)" {
    var obj: std.json.ObjectMap = .empty;
    defer obj.deinit(testing.allocator);
    try obj.put(testing.allocator, "x", .{ .number_string = "abc" });
    var r = try validateValue(testing.allocator, .{ .object = obj }, &.{.{ .field = "x", .min = 0 }});
    defer r.deinit();
    try expectError(&r, "x", "int_type");
}

test "cross: eq_field on containers and null — never equal; null is not compared" {
    const any_schema = [_]Rule{
        .{ .field = "a", .cross = &.{.{ .op = .eq_field, .other = "b" }} },
        .{ .field = "b" },
    };
    try expectBoth("{\"a\":[1],\"b\":[1]}", &any_schema, &.{.{ "a", "field_mismatch" }});
    try expectBoth("{\"a\":{},\"b\":{}}", &any_schema, &.{.{ "a", "field_mismatch" }});
    try expectBoth("{\"a\":null,\"b\":null}", &any_schema, &.{});
    try expectBoth("{\"a\":true,\"b\":true}", &any_schema, &.{});
    try expectBoth("{\"a\":true,\"b\":false}", &any_schema, &.{.{ "a", "field_mismatch" }});
    // 1 and 1.0 are one number.
    try expectBoth("{\"a\":1,\"b\":1.0}", &any_schema, &.{});
    try expectBoth("{\"a\":1,\"b\":\"1\"}", &any_schema, &.{.{ "a", "field_mismatch" }});
    // A nullable field holding null is not compared, whatever the sibling is.
    const nullable = [_]Rule{
        .{ .field = "a", .kind = .int, .allow_null = true, .cross = &.{.{ .op = .eq_field, .other = "b" }} },
        .{ .field = "b", .kind = .int },
    };
    try expectBoth("{\"a\":null,\"b\":2}", &nullable, &.{});
}

test "cross: ne_field — a missing or differently typed sibling passes (isNeField)" {
    const ne = [_]Rule{
        .{ .field = "new", .kind = .string, .cross = &.{.{ .op = .ne_field, .other = "old" }} },
        .{ .field = "old", .kind = .string },
    };
    try expectBoth("{\"new\":\"a\",\"old\":\"a\"}", &ne, &.{.{ "new", "field_equal" }});
    try expectBoth("{\"new\":\"a\",\"old\":\"b\"}", &ne, &.{});
    try expectBoth("{\"new\":\"a\"}", &ne, &.{});
    try expectBoth("{\"new\":\"a\",\"old\":5}", &ne, &.{.{ "old", "string_type" }});
}

const range_schema = [_]Rule{
    .{ .field = "lo", .kind = .int },
    .{ .field = "hi", .kind = .int, .cross = &.{.{ .op = .gte_field, .other = "lo" }} },
    .{ .field = "above", .kind = .float, .cross = &.{.{ .op = .gt_field, .other = "lo" }} },
    .{ .field = "below", .kind = .float, .cross = &.{ .{ .op = .lt_field, .other = "hi" }, .{ .op = .lte_field, .other = "lo" } } },
};

test "cross: gt/gte/lt/lte_field on numbers (isGtField, isGteField, isLtField, isLteField)" {
    try expectBoth("{\"lo\":1,\"hi\":1}", &range_schema, &.{});
    try expectBoth("{\"lo\":2,\"hi\":1}", &range_schema, &.{.{ "hi", "greater_than_equal_field" }});
    try expectBoth("{\"lo\":1,\"above\":1}", &range_schema, &.{.{ "above", "greater_than_field" }});
    try expectBoth("{\"lo\":1,\"above\":1.5}", &range_schema, &.{});
    try expectBoth("{\"lo\":5,\"hi\":9,\"below\":5}", &range_schema, &.{});
    try expectBoth("{\"lo\":5,\"hi\":9,\"below\":9.5}", &range_schema, &.{ .{ "below", "less_than_field" }, .{ "below", "less_than_equal_field" } });
    // A sibling that is missing fails every ordering (the `!ok` of isGtField).
    try expectBoth("{\"hi\":3}", &range_schema, &.{.{ "hi", "greater_than_equal_field" }});
    // Integers compare exactly, not as doubles: 2^53 + 1 is above 2^53.
    try expectBoth("{\"lo\":9007199254740992,\"hi\":9007199254740993}", &range_schema, &.{});
    try expectBoth("{\"lo\":9007199254740993,\"hi\":9007199254740992}", &range_schema, &.{.{ "hi", "greater_than_equal_field" }});
    // A wrong-typed field has its one type error and no comparison on top.
    try expectBoth("{\"lo\":1,\"hi\":\"x\"}", &range_schema, &.{.{ "hi", "int_type" }});
}

test "cross: ordering strings — by length, and date-times as instants (isGtField's len / time.Time)" {
    const s = [_]Rule{
        .{ .field = "a", .kind = .string, .cross = &.{.{ .op = .gt_field, .other = "b" }} },
        .{ .field = "b", .kind = .string },
    };
    try expectBoth("{\"a\":\"abcd\",\"b\":\"xyz\"}", &s, &.{});
    try expectBoth("{\"a\":\"ab\",\"b\":\"xyz\"}", &s, &.{.{ "a", "greater_than_field" }});
    // 2026-01-01T01:00+02:00 is 2025-12-31T23:00Z: BEFORE the start.
    const span = [_]Rule{
        .{ .field = "start", .kind = .string },
        .{ .field = "end", .kind = .string, .format = .date_time, .cross = &.{.{ .op = .gte_field, .other = "start" }} },
    };
    try expectBoth("{\"start\":\"2026-01-01T00:00:00Z\",\"end\":\"2026-01-01T01:00:00+02:00\"}", &span, &.{.{ "end", "greater_than_equal_field" }});
    try expectBoth("{\"start\":\"2026-01-01T00:00:00Z\",\"end\":\"2026-01-01T00:30:00+00:00\"}", &span, &.{});
    try expectBoth("{\"start\":\"2026-01-01T00:00:00Z\",\"end\":\"2026-01-01T00:00:00Z\"}", &span, &.{});
    // Fractions of a second count.
    try expectBoth("{\"start\":\"2026-01-01T00:00:00.5Z\",\"end\":\"2026-01-01T00:00:00.25Z\"}", &span, &.{.{ "end", "greater_than_equal_field" }});
    // Plain dates order as dates (same length, so a `len` comparison could not).
    const dates = [_]Rule{
        .{ .field = "start", .kind = .string },
        .{ .field = "end", .kind = .string, .format = .date, .cross = &.{.{ .op = .gte_field, .other = "start" }} },
    };
    try expectBoth("{\"start\":\"2026-02-01\",\"end\":\"2026-01-31\"}", &dates, &.{.{ "end", "greater_than_equal_field" }});
    try expectBoth("{\"start\":\"2026-02-01\",\"end\":\"2026-02-01\"}", &dates, &.{});
    // The same instant in two offsets is equal.
    const same = [_]Rule{
        .{ .field = "a", .format = .date_time, .cross = &.{.{ .op = .eq_field, .other = "b" }} },
        .{ .field = "b" },
    };
    try expectBoth("{\"a\":\"2026-01-01T01:00:00+01:00\",\"b\":\"2026-01-01T00:00:00Z\"}", &same, &.{});
}

const req_schema = [_]Rule{
    .{ .field = "mode", .kind = .string },
    .{ .field = "role", .kind = .string },
    .{ .field = "card", .kind = .string, .cross = &.{.{ .op = .required_if, .other = "mode", .value = "card" }} },
    .{ .field = "reason", .kind = .string, .cross = &.{.{ .op = .required_unless, .other = "role", .value = "admin" }} },
    .{ .field = "email", .kind = .string, .cross = &.{.{ .op = .required_without, .other = "phone" }} },
    .{ .field = "phone", .kind = .string, .cross = &.{.{ .op = .required_with, .other = "email" }} },
};

test "cross: required_if / required_unless / required_with / required_without (requiredIf 2120, requiredUnless 2160, requiredWith 2219, requiredWithout 2264)" {
    // Nothing given: `reason` (role is not admin) and `email` (phone is absent).
    try expectBoth("{}", &req_schema, &.{ .{ "reason", "missing" }, .{ "email", "missing" } });
    try expectBoth("{\"role\":\"admin\",\"phone\":\"1\",\"email\":\"a\"}", &req_schema, &.{});
    try expectBoth("{\"mode\":\"card\",\"role\":\"admin\",\"email\":\"e\"}", &req_schema, &.{ .{ "card", "missing" }, .{ "phone", "missing" } });
    try expectBoth("{\"mode\":\"cash\",\"role\":\"admin\",\"email\":\"e\",\"phone\":\"p\"}", &req_schema, &.{});
    try expectBoth("{\"mode\":\"card\",\"role\":\"user\"}", &req_schema, &.{ .{ "card", "missing" }, .{ "reason", "missing" }, .{ "email", "missing" } });
    // A present field is never "missing", whatever it is.
    try expectBoth("{\"mode\":\"card\",\"card\":\"\",\"role\":\"admin\",\"phone\":\"\"}", &req_schema, &.{});
    // The message names the sibling.
    var r = try validateJson(testing.allocator, "{\"mode\":\"card\",\"role\":\"admin\",\"phone\":\"p\"}", &req_schema);
    defer r.deinit();
    try testing.expectEqualStrings("Field required when `mode` is `card`", r.find("card").?.message);
}

test "cross: required_if needs EVERY entry, required_unless ANY, required_with ANY present, required_without ANY absent" {
    const s = [_]Rule{
        .{ .field = "tier" },
        .{ .field = "mode" },
        .{ .field = "a" },
        .{ .field = "b" },
        .{ .field = "card", .cross = &.{ .{ .op = .required_if, .other = "mode", .value = "card" }, .{ .op = .required_if, .other = "tier", .value = "gold" } } },
        .{ .field = "pin", .cross = &.{ .{ .op = .required_unless, .other = "mode", .value = "cash" }, .{ .op = .required_unless, .other = "tier", .value = "free" } } },
        .{ .field = "w", .cross = &.{ .{ .op = .required_with, .other = "a" }, .{ .op = .required_with, .other = "b" } } },
        .{ .field = "wo", .cross = &.{ .{ .op = .required_without, .other = "a" }, .{ .op = .required_without, .other = "b" } } },
    };
    // pin: neither exemption holds (both siblings absent) -> required; wo: a and b absent -> required.
    try expectBoth("{}", &s, &.{ .{ "pin", "missing" }, .{ "wo", "missing" } });
    try expectBoth("{\"mode\":\"card\",\"pin\":1,\"a\":1,\"b\":1,\"w\":1}", &s, &.{});
    try expectBoth("{\"mode\":\"card\",\"tier\":\"gold\",\"pin\":1,\"a\":1,\"b\":1,\"w\":1}", &s, &.{.{ "card", "missing" }});
    try expectBoth("{\"mode\":\"cash\",\"a\":1,\"b\":1,\"w\":1}", &s, &.{});
    try expectBoth("{\"tier\":\"free\",\"a\":1,\"b\":1,\"w\":1}", &s, &.{});
    // required_with: ONE of the siblings present is enough.
    try expectBoth("{\"a\":1,\"pin\":1,\"wo\":1}", &s, &.{.{ "w", "missing" }});
    try expectBoth("{\"b\":1,\"pin\":1,\"wo\":1}", &s, &.{.{ "w", "missing" }});
    // required_without: ONE of the siblings absent is enough.
    try expectBoth("{\"a\":1,\"pin\":1,\"w\":1}", &s, &.{.{ "wo", "missing" }});
}

test "cross: required_if compares the sibling's JSON type — number by value, boolean as \"true\"" {
    const s = [_]Rule{
        .{ .field = "n" },
        .{ .field = "flag" },
        .{ .field = "by_n", .cross = &.{.{ .op = .required_if, .other = "n", .value = "5" }} },
        .{ .field = "by_flag", .cross = &.{.{ .op = .required_if, .other = "flag", .value = "true" }} },
        .{ .field = "by_null", .cross = &.{.{ .op = .required_if, .other = "n", .value = "null" }} },
    };
    try expectBoth("{\"n\":5}", &s, &.{.{ "by_n", "missing" }});
    try expectBoth("{\"n\":5.0}", &s, &.{.{ "by_n", "missing" }});
    try expectBoth("{\"n\":6}", &s, &.{});
    try expectBoth("{\"n\":\"5\"}", &s, &.{.{ "by_n", "missing" }}); // a string, by text
    try expectBoth("{\"flag\":true}", &s, &.{.{ "by_flag", "missing" }});
    try expectBoth("{\"flag\":false}", &s, &.{});
    try expectBoth("{\"n\":null}", &s, &.{.{ "by_null", "missing" }});
    try expectBoth("{\"n\":[5]}", &s, &.{}); // a container holds nothing
    // An exponent spelling is the same number.
    try expectBoth("{\"n\":5e0}", &s, &.{.{ "by_n", "missing" }});
}

test "cross: `required` and a presence op report one `missing`, not two" {
    const s = [_]Rule{
        .{ .field = "mode" },
        .{ .field = "card", .required = true, .cross = &.{.{ .op = .required_if, .other = "mode", .value = "card" }} },
    };
    try expectBoth("{\"mode\":\"card\"}", &s, &.{.{ "card", "missing" }});
    try expectBoth("{}", &s, &.{.{ "card", "missing" }});
}

fn alwaysOk(_: ?*anyopaque, _: Value) bool {
    return true;
}

test "cross: nested objects and array items — paths, and a materialized (custom) object" {
    const inner_rules = [_]Rule{
        .{ .field = "x", .kind = .int },
        .{ .field = "y", .kind = .int, .cross = &.{.{ .op = .lt_field, .other = "x" }} },
    };
    const row_item: Rule = .{ .field = "", .kind = .object, .fields = &.{
        .{ .field = "a" },
        .{ .field = "b", .cross = &.{.{ .op = .eq_field, .other = "a" }} },
    } };
    const body =
        \\{"inner":{"x":1,"y":2},"rows":[{"a":1,"b":1},{"b":2,"a":1}]}
    ;
    const plain = [_]Rule{
        .{ .field = "inner", .kind = .object, .fields = &inner_rules },
        .{ .field = "rows", .kind = .array, .items = &row_item },
    };
    try expectBoth(body, &plain, &.{ .{ "inner.y", "less_than_field" }, .{ "rows[1].b", "field_mismatch" } });
    // `custom` on the container materializes that subtree; the tree code decides there.
    const mat = [_]Rule{
        .{ .field = "inner", .kind = .object, .fields = &inner_rules, .custom = .{ .check = alwaysOk } },
        .{ .field = "rows", .kind = .array, .items = &row_item },
    };
    try expectBoth(body, &mat, &.{ .{ "inner.y", "less_than_field" }, .{ "rows[1].b", "field_mismatch" } });
    // A cross rule on a nested object whose parent is also a sibling of a captured member.
    const deep = [_]Rule{
        .{ .field = "pw", .kind = .string, .cross = &.{.{ .op = .eq_field, .other = "pw2" }} },
        .{ .field = "pw2" },
        .{ .field = "inner", .kind = .object, .fields = &inner_rules },
    };
    try expectBoth("{\"inner\":{\"x\":3,\"y\":1},\"pw\":\"a\",\"pw2\":\"b\"}", &deep, &.{.{ "pw", "field_mismatch" }});
}

test "cross: a captured sibling that is a container (streaming marks it, tree sees it)" {
    const s = [_]Rule{
        .{ .field = "a", .cross = &.{.{ .op = .ne_field, .other = "b" }} },
        .{ .field = "b" },
    };
    try expectBoth("{\"b\":{\"k\":[1,2,{\"z\":null}]},\"a\":\"x\"}", &s, &.{});
    try expectBoth("{\"b\":[1,2],\"a\":[1,2]}", &s, &.{});
}

test "cross: both rule sets of a typed body (derived + validate_rules) with cross rules agree on both paths" {
    const Signup = struct {
        password: []const u8,
        confirm: []const u8,
        newsletter: bool = false,
        email: ?[]const u8 = null,
        pub const validate_rules: []const Rule = &.{
            .{ .field = "confirm", .cross = &.{.{ .op = .eq_field, .other = "password" }} },
            .{ .field = "email", .kind = .string, .allow_null = true, .cross = &.{.{ .op = .required_if, .other = "newsletter", .value = "true" }} },
        };
    };
    const bodies = [_][]const u8{
        \\{"password":"a","confirm":"a"}
        ,
        \\{"confirm":"b","password":"a"}
        ,
        \\{"password":"a","confirm":"a","newsletter":true}
        ,
        \\{"password":"a","confirm":"a","newsletter":true,"email":"x@y.co"}
        ,
        \\{"password":"a","confirm":"a","newsletter":true,"email":null}
        ,
        \\{"password":1}
        ,
    };
    for (bodies) |body| try expectTypedAgrees(Signup, body);

    var arena = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena.deinit();
    const r = try parseIntoLeaky(Signup, arena.allocator(), bodies[1], .{});
    try testing.expect(r == .invalid);
    try testing.expectEqual(@as(usize, 1), r.invalid.errors.len);
    try testing.expectEqualStrings("confirm", r.invalid.errors[0].path);
    try testing.expectEqualStrings("field_mismatch", r.invalid.errors[0].code);
    const ok = try parseIntoLeaky(Signup, arena.allocator(), bodies[0], .{});
    try testing.expect(ok == .ok);
    try testing.expectEqualStrings("a", ok.ok.confirm);
}

test "cross: streaming allocation failures at every point, no leak" {
    const S = struct {
        fn run(gpa_in: Allocator, body: []const u8) !void {
            var no_resize: NoResize = .{ .inner = gpa_in };
            const gpa = no_resize.allocator();
            var r = try validateJsonStreaming(gpa, body, &req_schema, .{});
            r.deinit();
            var r2 = try validateJsonStreaming(gpa, body, &pw_schema, .{});
            r2.deinit();
        }
    };
    const bodies = [_][]const u8{
        \\{"password":"hunt\u0065r2","confirm":"hunter3","mode":"card","role":"user","phone":"5\u0030"}
        ,
        \\{"mode":{"k":[1]},"role":"x","password":5}
        ,
    };
    for (bodies) |body| try testing.checkAllAllocationFailures(testing.allocator, S.run, .{body});
}

fn expectJsonEq(want: []const u8, rules: []const Rule) !void {
    var buf: [2048]u8 = undefined;
    var w: std.Io.Writer = .fixed(&buf);
    try writeJsonSchema(rules, &w);
    try testing.expectEqualStrings(want, w.buffered());
}

test "cross: excluded_* — a present field is refused (code excluded, param = the sibling), an absent one never is" {
    const s = [_]Rule{
        .{ .field = "a" },
        .{ .field = "b" },
        .{ .field = "mode" },
        .{ .field = "x_if", .cross = &.{ .{ .op = .excluded_if, .other = "mode", .value = "off" }, .{ .op = .excluded_if, .other = "a", .value = "1" } } },
        .{ .field = "x_unless", .cross = &.{ .{ .op = .excluded_unless, .other = "mode", .value = "on" }, .{ .op = .excluded_unless, .other = "a", .value = "1" } } },
        .{ .field = "x_with", .cross = &.{ .{ .op = .excluded_with, .other = "a" }, .{ .op = .excluded_with, .other = "b" } } },
        .{ .field = "x_with_all", .cross = &.{ .{ .op = .excluded_with_all, .other = "a" }, .{ .op = .excluded_with_all, .other = "b" } } },
        .{ .field = "x_without", .cross = &.{ .{ .op = .excluded_without, .other = "a" }, .{ .op = .excluded_without, .other = "b" } } },
        .{ .field = "x_without_all", .cross = &.{ .{ .op = .excluded_without_all, .other = "a" }, .{ .op = .excluded_without_all, .other = "b" } } },
    };
    // Nothing present: no excluded field is there, so nothing to refuse.
    try expectBoth("{}", &s, &.{});
    // excluded_if needs EVERY entry to hold; x_unless is refused only when NO exemption holds.
    try expectBoth("{\"mode\":\"off\",\"a\":\"1\",\"b\":1,\"x_if\":1}", &s, &.{.{ "x_if", "excluded" }});
    try expectBoth("{\"mode\":\"off\",\"a\":\"2\",\"b\":1,\"x_if\":1}", &s, &.{});
    try expectBoth("{\"mode\":\"x\",\"a\":\"2\",\"b\":1,\"x_unless\":1}", &s, &.{.{ "x_unless", "excluded" }});
    try expectBoth("{\"mode\":\"on\",\"a\":\"2\",\"b\":1,\"x_unless\":1}", &s, &.{});
    try expectBoth("{\"mode\":\"x\",\"a\":1,\"b\":1,\"x_unless\":1}", &s, &.{});
    // excluded_with: ANY sibling present; excluded_with_all: EVERY sibling present.
    try expectBoth("{\"a\":1,\"x_with\":1,\"x_with_all\":1}", &s, &.{.{ "x_with", "excluded" }});
    try expectBoth("{\"b\":1,\"x_with\":1,\"x_with_all\":1}", &s, &.{.{ "x_with", "excluded" }});
    try expectBoth("{\"a\":1,\"b\":1,\"x_with_all\":1}", &s, &.{.{ "x_with_all", "excluded" }});
    // excluded_without: ANY sibling absent; excluded_without_all: EVERY sibling absent.
    try expectBoth("{\"a\":1,\"x_without\":1,\"x_without_all\":1}", &s, &.{.{ "x_without", "excluded" }});
    try expectBoth("{\"a\":1,\"b\":1,\"x_without\":1,\"x_without_all\":1}", &s, &.{});
    try expectBoth("{\"x_without_all\":1}", &s, &.{.{ "x_without_all", "excluded" }});
    // A present key is present whatever it holds: null and a wrong-typed value are refused too.
    try expectBoth("{\"a\":1,\"b\":1,\"x_with\":null}", &s, &.{.{ "x_with", "excluded" }});
    const typed = [_]Rule{
        .{ .field = "a" },
        .{ .field = "n", .kind = .int, .cross = &.{.{ .op = .excluded_with, .other = "a" }} },
    };
    var r = try validateJson(testing.allocator, "{\"a\":1,\"n\":\"s\"}", &typed);
    defer r.deinit();
    try testing.expect(r.find("n") != null); // one error for the field; the type error or the exclusion, never a panic
}

test "cross: excluded_* message and param name the sibling; code/message overrides apply" {
    const s = [_]Rule{
        .{ .field = "a" },
        .{ .field = "mode" },
        .{ .field = "f1", .cross = &.{.{ .op = .excluded_if, .other = "mode", .value = "off" }} },
        .{ .field = "f2", .cross = &.{.{ .op = .excluded_unless, .other = "mode", .value = "on" }} },
        .{ .field = "f3", .cross = &.{.{ .op = .excluded_with, .other = "a" }} },
        .{ .field = "f4", .cross = &.{.{ .op = .excluded_with_all, .other = "a" }} },
        .{ .field = "f5", .cross = &.{.{ .op = .excluded_without, .other = "z" }} },
        .{ .field = "f6", .cross = &.{.{ .op = .excluded_without_all, .other = "z" }} },
        .{ .field = "f7", .code = "nope", .message = "go away", .cross = &.{.{ .op = .excluded_with, .other = "a" }} },
    };
    var r = try validateJson(testing.allocator, "{\"a\":1,\"mode\":\"off\",\"f1\":1,\"f2\":1,\"f3\":1,\"f4\":1,\"f5\":1,\"f6\":1,\"f7\":1}", &s);
    defer r.deinit();
    try testing.expectEqual(@as(usize, 7), r.errors.len);
    const want = [_][3][]const u8{
        .{ "f1", "mode", "Field must be absent when `mode` is `off`" },
        .{ "f2", "mode", "Field must be absent unless `mode` is `on`" },
        .{ "f3", "a", "Field must be absent when `a` is present" },
        .{ "f4", "a", "Field must be absent when `a` and all other listed fields are present" },
        .{ "f5", "z", "Field must be absent when `z` is absent" },
        .{ "f6", "z", "Field must be absent when `z` and all other listed fields are absent" },
    };
    for (want) |w| {
        const e = r.find(w[0]).?;
        try testing.expectEqualStrings("excluded", e.code);
        try testing.expectEqualStrings(w[1], e.param);
        try testing.expectEqualStrings(w[2], e.message);
    }
    const o = r.find("f7").?;
    try testing.expectEqualStrings("nope", o.code);
    try testing.expectEqualStrings("excluded", o.actual_code);
    try testing.expectEqualStrings("go away", o.message);
}

test "cross: required_with_all / required_without_all / skip_unless (as shipped by go-playground: skip_unless is required_if)" {
    const s = [_]Rule{
        .{ .field = "a" },
        .{ .field = "b" },
        .{ .field = "mode" },
        .{ .field = "wa", .cross = &.{ .{ .op = .required_with_all, .other = "a" }, .{ .op = .required_with_all, .other = "b" } } },
        .{ .field = "woa", .cross = &.{ .{ .op = .required_without_all, .other = "a" }, .{ .op = .required_without_all, .other = "b" } } },
        .{ .field = "su", .cross = &.{ .{ .op = .skip_unless, .other = "mode", .value = "card" }, .{ .op = .skip_unless, .other = "a", .value = "1" } } },
    };
    // Nothing present: woa is required (every sibling absent); wa and su are not.
    try expectBoth("{}", &s, &.{.{ "woa", "missing" }});
    // required_with_all needs EVERY sibling present.
    try expectBoth("{\"a\":1,\"woa\":1}", &s, &.{});
    try expectBoth("{\"a\":1,\"b\":1,\"woa\":1}", &s, &.{.{ "wa", "missing" }});
    // required_without_all: ONE sibling present is enough to exempt.
    try expectBoth("{\"b\":1}", &s, &.{});
    // skip_unless: required when EVERY entry holds, otherwise nothing.
    try expectBoth("{\"mode\":\"card\",\"a\":\"1\",\"b\":1,\"wa\":1}", &s, &.{.{ "su", "missing" }});
    try expectBoth("{\"mode\":\"card\",\"a\":\"2\",\"b\":1,\"wa\":1}", &s, &.{});
    var r = try validateJson(testing.allocator, "{\"mode\":\"card\",\"a\":\"1\",\"b\":1,\"wa\":1}", &s);
    defer r.deinit();
    try testing.expectEqualStrings("Field required when `mode` is `card`", r.find("su").?.message);
    var r2 = try validateJson(testing.allocator, "{\"a\":1,\"b\":1}", &s);
    defer r2.deinit();
    try testing.expectEqualStrings("Field required when `a` and all other listed fields are present", r2.find("wa").?.message);
    var r3 = try validateJson(testing.allocator, "{}", &s);
    defer r3.deinit();
    try testing.expectEqualStrings("Field required when `a` and all other listed fields are absent", r3.find("woa").?.message);
}

test "cross: the later presence ops on a query string and in the schema export" {
    const q = [_]Rule{
        .{ .field = "a", .kind = .string },
        .{ .field = "f", .kind = .string, .cross = &.{.{ .op = .excluded_with, .other = "a" }} },
        .{ .field = "g", .kind = .string, .cross = &.{.{ .op = .required_without_all, .other = "a" }} },
    };
    var bad = try validateQuery(testing.allocator, "a=1&f=2&g=3", &q);
    defer bad.deinit();
    try expectError(&bad, "f", "excluded");
    var gone = try validateQuery(testing.allocator, "x=1", &q);
    defer gone.deinit();
    try expectError(&gone, "g", "missing");

    try expectJsonEq(
        \\{"type":"object","properties":{"a":{"type":"string"},"f":{"type":"string"}},"allOf":[{"if":{"required":["a"]},"then":{"not":{"required":["f"]}}}]}
    , &.{
        .{ .field = "a", .kind = .string },
        .{ .field = "f", .kind = .string, .cross = &.{.{ .op = .excluded_with, .other = "a" }} },
    });
    try expectJsonEq(
        \\{"type":"object","properties":{"F":{"type":"string"}},"allOf":[{"anyOf":[{"not":{"required":["F"]}},{"required":["A"]},{"required":["B"]}]}]}
    , &.{
        .{ .field = "F", .kind = .string, .cross = &.{ .{ .op = .excluded_without_all, .other = "A" }, .{ .op = .excluded_without_all, .other = "B" } } },
    });
    try expectJsonEq(
        \\{"type":"object","properties":{"F":{"type":"string"}},"allOf":[{"if":{"required":["A","B"]},"then":{"required":["F"]}}]}
    , &.{
        .{ .field = "F", .kind = .string, .cross = &.{ .{ .op = .required_with_all, .other = "A" }, .{ .op = .required_with_all, .other = "B" } } },
    });
    try expectJsonEq(
        \\{"type":"object","properties":{"F":{"type":"string"}},"allOf":[{"anyOf":[{"not":{"required":["F"]}},{"properties":{"A":{"enum":["x",false]}},"required":["A"]}]}]}
    , &.{
        .{ .field = "F", .kind = .string, .cross = &.{.{ .op = .excluded_unless, .other = "A", .value = "x" }} },
    });
    try expectJsonEq(
        \\{"type":"object","properties":{"F":{"type":"string"}},"allOf":[{"if":{"allOf":[{"properties":{"A":{"enum":["x",false]}},"required":["A"]}]},"then":{"not":{"required":["F"]}}}]}
    , &.{
        .{ .field = "F", .kind = .string, .cross = &.{.{ .op = .excluded_if, .other = "A", .value = "x" }} },
    });
    try expectJsonEq(
        \\{"type":"object","properties":{"F":{"type":"string"}},"allOf":[{"if":{"allOf":[{"properties":{"A":{"enum":["x",false]}},"required":["A"]}]},"then":{"required":["F"]}}]}
    , &.{
        .{ .field = "F", .kind = .string, .cross = &.{.{ .op = .skip_unless, .other = "A", .value = "x" }} },
    });
    try expectJsonEq(
        \\{"type":"object","properties":{"F":{"type":"string"}},"allOf":[{"anyOf":[{"not":{"required":["F"]}},{"required":["A"]}]}]}
    , &.{
        .{ .field = "F", .kind = .string, .cross = &.{.{ .op = .excluded_without, .other = "A" }} },
    });
    try expectJsonEq(
        \\{"type":"object","properties":{"F":{"type":"string"}},"allOf":[{"if":{"required":["A","B"]},"then":{"not":{"required":["F"]}}}]}
    , &.{
        .{ .field = "F", .kind = .string, .cross = &.{ .{ .op = .excluded_with_all, .other = "A" }, .{ .op = .excluded_with_all, .other = "B" } } },
    });
    try expectJsonEq(
        \\{"type":"object","properties":{"F":{"type":"string"}},"allOf":[{"anyOf":[{"required":["F"]},{"required":["A"]},{"required":["B"]}]}]}
    , &.{
        .{ .field = "F", .kind = .string, .cross = &.{ .{ .op = .required_without_all, .other = "A" }, .{ .op = .required_without_all, .other = "B" } } },
    });
    // A repeated sibling is one entry in the schema, as for required_without.
    try expectJsonEq(
        \\{"type":"object","properties":{"F":{"type":"string"}},"allOf":[{"if":{"required":["A"]},"then":{"not":{"required":["F"]}}}]}
    , &.{
        .{ .field = "F", .kind = .string, .cross = &.{ .{ .op = .excluded_with, .other = "A" }, .{ .op = .excluded_with, .other = "A" } } },
    });
}

test "cross: the schema export — required_with is dependentRequired, the other presence ops are allOf items" {
    try expectJsonEq(
        \\{"type":"object","properties":{"email":{"type":"string"},"phone":{"type":"string"}},"dependentRequired":{"email":["phone"]}}
    , &.{
        .{ .field = "email", .kind = .string },
        .{ .field = "phone", .kind = .string, .cross = &.{.{ .op = .required_with, .other = "email" }} },
    });
    try expectJsonEq(
        \\{"type":"object","properties":{"mode":{"type":"string"},"card":{"type":"string"}},"allOf":[{"if":{"allOf":[{"properties":{"mode":{"const":"card"}},"required":["mode"]}]},"then":{"required":["card"]}}]}
    , &.{
        .{ .field = "mode", .kind = .string },
        .{ .field = "card", .kind = .string, .cross = &.{.{ .op = .required_if, .other = "mode", .value = "card" }} },
    });
    try expectJsonEq(
        \\{"type":"object","properties":{"role":{"type":"string"},"reason":{"type":"string"}},"allOf":[{"anyOf":[{"required":["reason"]},{"properties":{"role":{"const":"admin"}},"required":["role"]}]}]}
    , &.{
        .{ .field = "role", .kind = .string },
        .{ .field = "reason", .kind = .string, .cross = &.{.{ .op = .required_unless, .other = "role", .value = "admin" }} },
    });
    try expectJsonEq(
        \\{"type":"object","properties":{"email":{"type":"string"},"phone":{"type":"string"}},"allOf":[{"anyOf":[{"required":["email"]},{"required":["phone"]}]}]}
    , &.{
        .{ .field = "email", .kind = .string, .cross = &.{.{ .op = .required_without, .other = "phone" }} },
        .{ .field = "phone", .kind = .string },
    });
    // A sibling with no rule of its own: every JSON value that would hold.
    try expectJsonEq(
        \\{"type":"object","properties":{"c":{}},"allOf":[{"if":{"allOf":[{"properties":{"n":{"enum":["5",5,false]}},"required":["n"]}]},"then":{"required":["c"]}}]}
    , &.{
        .{ .field = "c", .cross = &.{.{ .op = .required_if, .other = "n", .value = "5" }} },
    });
    // Two values for one sibling are two entries (review M6: the
    // second was dropped, so `{"role":"auditor"}` was exempt here and
    // required by the schema); an exact repeat stays one.
    try expectJsonEq(
        \\{"type":"object","properties":{"role":{"type":"string"},"reason":{"type":"string"}},"allOf":[{"anyOf":[{"required":["reason"]},{"properties":{"role":{"const":"admin"}},"required":["role"]},{"properties":{"role":{"const":"auditor"}},"required":["role"]}]}]}
    , &.{
        .{ .field = "role", .kind = .string },
        .{ .field = "reason", .kind = .string, .cross = &.{
            .{ .op = .required_unless, .other = "role", .value = "admin" },
            .{ .op = .required_unless, .other = "role", .value = "auditor" },
            .{ .op = .required_unless, .other = "role", .value = "admin" },
        } },
    });
    // The comparison ops have no 2020-12 form: nothing is exported for them.
    try expectJsonEq(
        \\{"type":"object","properties":{"a":{},"b":{}}}
    , &.{
        .{ .field = "a", .cross = &.{.{ .op = .eq_field, .other = "b" }} },
        .{ .field = "b" },
    });
}

// ── tests: pinned by the mutation audit ──────────────────────────
//
// Each one names the mutation that survived the suite without it.

test "min/max: an integer at the i128 edges is ordered exactly against a bound of ±2^127 (intFloatOrder)" {
    // 2^127 is outside i128: every i128 is below it. A bound AT 2^127 takes
    // the range branch; converting it instead overflows (`>=` -> `>` panicked).
    const min = [_]Rule{.{ .field = "n", .kind = .int, .min = 0x1p127 }};
    try expectBoth("{\"n\":5}", &min, &.{.{ "n", "greater_than_equal" }});
    try expectBoth("{\"n\":170141183460469231731687303715884105727}", &min, &.{.{ "n", "greater_than_equal" }});
    // -2^127 is i128's minimum: equal to it, not above (`<` -> `<=` said greater).
    const max = [_]Rule{.{ .field = "n", .kind = .int, .max = -0x1p127 }};
    try expectBoth("{\"n\":-170141183460469231731687303715884105728}", &max, &.{});
    try expectBoth("{\"n\":-170141183460469231731687303715884105727}", &max, &.{.{ "n", "less_than_equal" }});
}

test "cross: a float field is ordered exactly against an integer sibling (numberOrder float-vs-integer)" {
    const lt = [_]Rule{ .{ .field = "a", .cross = &.{.{ .op = .lt_field, .other = "b" }} }, .{ .field = "b" } };
    // 2^53 + 1 is not representable: as doubles the two are equal.
    try expectBoth("{\"a\":9007199254740992.0,\"b\":9007199254740993}", &lt, &.{});
    try expectBoth("{\"a\":9007199254740992.0,\"b\":9007199254740992}", &lt, &.{.{ "a", "less_than_field" }});
}

test "cross: lt_field is strict, and an .any rule does not compare a null" {
    const lt = [_]Rule{ .{ .field = "a", .kind = .int, .cross = &.{.{ .op = .lt_field, .other = "b" }} }, .{ .field = "b", .kind = .int } };
    try expectBoth("{\"a\":3,\"b\":4}", &lt, &.{});
    try expectBoth("{\"a\":3,\"b\":3}", &lt, &.{.{ "a", "less_than_field" }});
    // A null is not compared whatever the rule's kind (crossGated: an .any
    // rule must not skip that check).
    const any = [_]Rule{
        .{ .field = "a", .cross = &.{.{ .op = .eq_field, .other = "b" }} },
        .{ .field = "b" },
    };
    try expectBoth("{\"a\":null,\"b\":2}", &any, &.{});
}

test "cross: date-time shaped strings are instants only under format date_time/date (ajv-formats shape)" {
    // No `format` on the rule: plain strings. The same instant in two
    // offsets differs as text, and orders by byte length.
    const plain_eq = [_]Rule{ .{ .field = "a", .cross = &.{.{ .op = .eq_field, .other = "b" }} }, .{ .field = "b" } };
    try expectBoth("{\"a\":\"2026-01-01T01:00:00+01:00\",\"b\":\"2026-01-01T00:00:00Z\"}", &plain_eq, &.{.{ "a", "field_mismatch" }});
    try expectBoth("{\"a\":\"2026-01-01T00:00:00Z\",\"b\":\"2026-01-01T00:00:00Z\"}", &plain_eq, &.{});
    const plain_ne = [_]Rule{ .{ .field = "a", .cross = &.{.{ .op = .ne_field, .other = "b" }} }, .{ .field = "b" } };
    try expectBoth("{\"a\":\"2026-01-01T01:00:00+01:00\",\"b\":\"2026-01-01T00:00:00Z\"}", &plain_ne, &.{});
    const plain_gt = [_]Rule{ .{ .field = "a", .cross = &.{.{ .op = .gt_field, .other = "b" }} }, .{ .field = "b" } };
    // 25 bytes against 20: longer wins although it is the EARLIER instant.
    try expectBoth("{\"a\":\"2026-01-01T00:00:00+02:00\",\"b\":\"2026-01-01T00:00:00Z\"}", &plain_gt, &.{});
    // With the format: instants.
    const inst_eq = [_]Rule{ .{ .field = "a", .format = .date_time, .cross = &.{.{ .op = .eq_field, .other = "b" }} }, .{ .field = "b" } };
    try expectBoth("{\"a\":\"2026-01-01T01:00:00+01:00\",\"b\":\"2026-01-01T00:00:00Z\"}", &inst_eq, &.{});
    const inst_gt = [_]Rule{ .{ .field = "a", .format = .date_time, .cross = &.{.{ .op = .gt_field, .other = "b" }} }, .{ .field = "b" } };
    try expectBoth("{\"a\":\"2026-01-01T00:00:00+02:00\",\"b\":\"2026-01-01T00:00:00Z\"}", &inst_gt, &.{.{ "a", "greater_than_field" }});
}

test "cross: date-times order as instants — fraction digits padded, offset sign and minutes, versus a plain string" {
    const eq = [_]Rule{ .{ .field = "a", .format = .date_time, .cross = &.{.{ .op = .eq_field, .other = "b" }} }, .{ .field = "b" } };
    // .5 and .50 are one fraction (padded with zeros, not with anything else).
    try expectBoth("{\"a\":\"2026-01-01T00:00:00.5Z\",\"b\":\"2026-01-01T00:00:00.50Z\"}", &eq, &.{});
    // A negative offset is behind UTC; the minutes of an offset count.
    try expectBoth("{\"a\":\"2026-01-01T00:00:00-05:00\",\"b\":\"2026-01-01T05:00:00Z\"}", &eq, &.{});
    try expectBoth("{\"a\":\"2026-01-01T05:30:00+05:30\",\"b\":\"2026-01-01T00:00:00Z\"}", &eq, &.{});
    // One date-time and one other string: ordered by length, not as instants.
    const gt = [_]Rule{ .{ .field = "a", .cross = &.{.{ .op = .gt_field, .other = "b" }} }, .{ .field = "b" } };
    try expectBoth("{\"a\":\"2026-01-01T00:00:00Z\",\"b\":\"xyz\"}", &gt, &.{});
    try expectBoth("{\"a\":\"xyz\",\"b\":\"2026-01-01T00:00:00Z\"}", &gt, &.{.{ "a", "greater_than_field" }});
}

test "cross: required_if on a numeric sibling holds only for the equal number (slotHolds)" {
    const s = [_]Rule{
        .{ .field = "n" },
        .{ .field = "c", .cross = &.{.{ .op = .required_if, .other = "n", .value = "5" }} },
    };
    try expectBoth("{\"n\":4}", &s, &.{});
    try expectBoth("{\"n\":5}", &s, &.{.{ "c", "missing" }});
    try expectBoth("{\"n\":6}", &s, &.{});
}

test "format email: a local part of 64 characters is valid, 65 is not (isEmail)" {
    const l64: [64]u8 = @splat('a');
    const l65: [65]u8 = @splat('a');
    const ok = l64 ++ "@b.co";
    const bad = l65 ++ "@b.co";
    try expectFormat(.email, &.{ok}, &.{bad});
}

test "format uuid: the fourth hyphen is checked too (isUuid)" {
    try expectFormat(
        .uuid,
        &.{"12345678-1234-1234-1234-123456789012"},
        &.{ "12345678-1234-1234-1234x123456789012", "12345678-1234-1234-123x-123456789012" },
    );
}

test "query: a hexadecimal float is float_parsing in either case of the prefix (coerceFloat)" {
    const schema = [_]Rule{ .{ .field = "x", .kind = .float }, .{ .field = "y", .kind = .float } };
    var r = try validateQuery(testing.allocator, "x=0X10&y=0x10", &schema);
    defer r.deinit();
    try testing.expectEqual(@as(usize, 2), r.errors.len);
    try expectError(&r, "x", "float_parsing");
    try expectError(&r, "y", "float_parsing");
}

test "streaming: a frame reused by a sibling object starts with an empty key set (Walker.open)" {
    // Two sibling objects of 40 distinct keys, the same in both: the second
    // reuses the first's frame, and a key set left over from it would call
    // every key from the 33rd on a repeat.
    const gpa = testing.allocator;
    var body: std.ArrayList(u8) = .empty;
    defer body.deinit(gpa);
    try body.append(gpa, '{');
    for ([_][]const u8{ "p", "q" }, 0..) |name, n| {
        if (n != 0) try body.append(gpa, ',');
        try body.print(gpa, "\"{s}\":{{", .{name});
        for (0..40) |i| {
            if (i != 0) try body.append(gpa, ',');
            try body.print(gpa, "\"k{d}\":{d}", .{ i, i });
        }
        try body.append(gpa, '}');
    }
    try body.append(gpa, '}');
    try expectBoth(body.items, &.{.{ .field = "k3", .kind = .int }}, &.{});
}

test "streaming limits: the one-pass walker counts every member, whatever its value is (Walker.key / limitComplete / limitClose)" {
    const T = struct { a: i64 = 0 };
    const extra: []const Rule = comptime typedExtra(T);
    // Three members against a limit of two: the walker refuses (null) and
    // the multi-pass path reports. Scalars, objects and arrays as values.
    for ([_][]const u8{
        "{\"a\":1,\"b\":2,\"c\":3}",
        "{\"a\":1,\"b\":{},\"c\":{}}",
        "{\"a\":1,\"b\":[],\"c\":[]}",
    }) |body| {
        var arena = std.heap.ArenaAllocator.init(testing.allocator);
        defer arena.deinit();
        try testing.expect(try parseOnePass(T, arena.allocator(), body, .{ .max_object_members = 2 }, extra) == null);
        try testing.expect(!try expectOnePassAgrees(T, body, .{ .max_object_members = 2 }));
    }
    // Two members are within it.
    try testing.expect(try expectOnePassAgrees(T, "{\"a\":1,\"b\":{}}", .{ .max_object_members = 2 }));
    // Values count as nodes, one each, beside the object itself: 4 here.
    try testing.expect(!try expectOnePassAgrees(T, "{\"a\":1,\"b\":2,\"c\":3}", .{ .max_total_nodes = 3 }));
    try testing.expect(try expectOnePassAgrees(T, "{\"a\":1,\"b\":2,\"c\":3}", .{ .max_total_nodes = 4 }));
}

fn expectExportHas(rules: []const Rule, needle: []const u8) !void {
    var aw: std.Io.Writer.Allocating = .init(testing.allocator);
    defer aw.deinit();
    try writeJsonSchema(rules, &aw.writer);
    if (std.mem.find(u8, aw.written(), needle) == null) {
        std.debug.print("\nexport lacks: {s}\nexport is:    {s}\n", .{ needle, aw.written() });
        return error.TestExpectedEqual;
    }
}

fn expectExportLacks(rules: []const Rule, needle: []const u8) !void {
    var aw: std.Io.Writer.Allocating = .init(testing.allocator);
    defer aw.deinit();
    try writeJsonSchema(rules, &aw.writer);
    if (std.mem.find(u8, aw.written(), needle) != null) {
        std.debug.print("\nexport has: {s}\nexport is:  {s}\n", .{ needle, aw.written() });
        return error.TestExpectedEqual;
    }
}

test "format truth table: html is go-playground's <[/]?([a-zA-Z]+).*?> unanchored, no newline in `.` (isHtml)" {
    // Accepted: an opening or closing tag, a letter run any length, anywhere in the text.
    for ([_][]const u8{ "<b>", "</b>", "x <a href=\"u\">y", "<a>", "<ab>", "<ab c>", "<a>>", "<<a>", "<1<a>", "</a<>", "<a\n<b>", "\n\n<i>\n" }) |s|
        try fmtOk(.html, s);
    // Refused: no letter right after `<` or `</`, no `>` after the letter on the same line, newline in between.
    for ([_][]const u8{ "", "<", ">", "<>", "</>", "<1>", "</ a>", "< a>", "<a", "a>", ">a<", "<a\n>", "<\na>", "<//a>", "<a\n>\n<b", "&lt;b&gt;", "<\xc3\xa9>", "a < b > c" }) |s|
        try fmtBad(.html, s);
    // `>` must come after the first letter, not just after `<`.
    try fmtBad(.html, "><a");
    try fmtOk(.html, "><a>");
    // The earliest opening decides: a later `<` on the line cannot do better.
    try fmtOk(.html, "<1 <a b>");
    // Linear on adversarial input: many openings with no `>`.
    const many = try testing.allocator.alloc(u8, 200_000);
    defer testing.allocator.free(many);
    for (many, 0..) |*c, i| c.* = if (i % 2 == 0) '<' else 'a';
    try fmtBad(.html, many);
    // And exported by name.
    try expectExportHas(&.{.{ .field = "f", .kind = .string, .format = .html }}, "\"format\":\"html\"");
    var rep = try validateJson(testing.allocator, "{\"f\":\"plain\"}", &.{.{ .field = "f", .kind = .string, .format = .html }});
    defer rep.deinit();
    try testing.expectEqual(@as(usize, 1), rep.errors.len);
    try testing.expectEqualStrings("format", rep.errors[0].code);
    try testing.expectEqualStrings("html", rep.errors[0].param);
    try testing.expectEqualStrings("Input should contain an HTML tag", rep.errors[0].message);
}

test "uri: the port of a registered-name host is digits, as RFC 3986 and net/url (uriPortOk)" {
    const ok = [_][]const u8{
        "http://host:8080/", "http://host:/",    "http://host",       "http://u:p@host:80/x", "http://u:p@host",
        "//host:1",          "http://host/a:b",  "http://host?q=a:b", "http://host#a:b",      "urn:a:b",
        "mailto:u@h:x",      "http://1.2.3.4:5", "http://[::1]:80/",  "file:///etc/hosts",    "http://u@[::1]:80/",
    };
    for (ok) |u| {
        try testing.expect(isUri(u, false));
    }
    const bad = [_][]const u8{
        "http://host:abc/", "http://host:80a", "http://host:a",   "http://host:8:9", "http://u:p@host:x/", "//host:x",
        "http://host::",    "http://host:-1/", "http://host:80 ", "ftp://u@h:p?x",
    };
    for (bad) |u| {
        try testing.expect(!isUri(u, false));
    }
    // A scheme-less reference that merely has a colon later is not an authority.
    try testing.expect(isUri("a/b://c:d", false));
}

test "export: string lists and a literal pattern are stated only where the module enforces them (exportsPattern, lists_apply)" {
    // The module ignores them on these kinds, so `const`/`enum` would refuse what it accepts.
    const lit: Pattern = .{ .literal = "x" };
    const ignored = [_]Kind{ .bool, .array, .object, .int, .float };
    inline for (ignored) |k| {
        try expectExportLacks(&.{.{ .field = "f", .kind = k, .pattern = lit }}, "\"const\"");
        try expectExportLacks(&.{.{ .field = "f", .kind = k, .pattern = lit, .allow_null = true }}, "\"enum\"");
        // `patterns` alone must not leave an empty `allOf` (invalid in 2020-12).
        try expectExportLacks(&.{.{ .field = "f", .kind = k, .patterns = &.{lit} }}, "allOf");
        try expectExportLacks(&.{.{ .field = "f", .kind = k, .patterns = &.{lit} }}, "\"const\"");
    }
    const bare = [_]Kind{ .bool, .array, .object };
    inline for (bare) |k| {
        try expectExportLacks(&.{.{ .field = "f", .kind = k, .one_of = &.{"a"} }}, "\"enum\"");
        try expectExportLacks(&.{.{ .field = "f", .kind = k, .one_of = &.{"a"}, .allow_null = true }}, "\"enum\"");
        try expectExportLacks(&.{.{ .field = "f", .kind = k, .none_of = &.{"a"} }}, "\"not\"");
        try expectExportLacks(&.{.{ .field = "f", .kind = k, .one_of = &.{"a"}, .ignore_case = true }}, "x-oneOfIgnoreCase");
        try expectExportLacks(&.{.{ .field = "f", .kind = k, .none_of = &.{"a"}, .ignore_case = true }}, "x-noneOfIgnoreCase");
    }
    // A literal beside a non-literal in `patterns`: only the literal is left out.
    try expectExportLacks(&.{.{ .field = "f", .kind = .int, .patterns = &.{ lit, .{ .prefix = "a" } } }}, "\"const\"");
    try expectExportHas(&.{.{ .field = "f", .kind = .int, .patterns = &.{ lit, .{ .prefix = "a" } } }}, "\"allOf\":[{\"pattern\":\"^a\"}]");
    // Kept where they are enforced.
    try expectExportHas(&.{.{ .field = "f", .kind = .string, .pattern = lit }}, "\"const\":\"x\"");
    try expectExportHas(&.{.{ .field = "f", .kind = .any, .pattern = lit }}, "\"const\":\"x\"");
    try expectExportHas(&.{.{ .field = "f", .kind = .string, .patterns = &.{lit} }}, "\"allOf\":[{\"const\":\"x\"}]");
    try expectExportHas(&.{.{ .field = "f", .kind = .string, .one_of = &.{"a"} }}, "\"enum\":[\"a\"]");
    try expectExportHas(&.{.{ .field = "f", .kind = .int, .one_of = &.{"5"} }}, "\"enum\":[5]");
    try expectExportHas(&.{.{ .field = "f", .kind = .int, .none_of = &.{"5"} }}, "\"not\":{\"enum\":[5]}");
    // A non-literal pattern is a string keyword, harmless on any kind, and stays.
    try expectExportHas(&.{.{ .field = "f", .kind = .int, .pattern = .{ .prefix = "a" } }}, "\"pattern\"");
    try expectExportHas(&.{.{ .field = "f", .kind = .int, .pattern = lit, .patterns = &.{.{ .prefix = "a" }} }}, "\"allOf\":[{\"pattern\"");
    // And the module really accepts those values (the exported schema must not be stricter).
    var rep = try validateJson(testing.allocator, "{\"i\":5,\"b\":true,\"o\":{}}", &.{
        .{ .field = "i", .kind = .int, .pattern = lit },
        .{ .field = "b", .kind = .bool, .one_of = &.{"a"} },
        .{ .field = "o", .kind = .object, .none_of = &.{"a"} },
    });
    defer rep.deinit();
    try testing.expectEqual(@as(usize, 0), rep.errors.len);
}

test "export: a charset escapes '[' and ']' inside the class, and the end of text is the lookahead (writeRegex)" {
    try expectExportHas(
        &.{.{ .field = "f", .kind = .string, .pattern = .{ .charset = "[a]" } }},
        \\"pattern":"^[\\[a\\]]*(?![\\s\\S])"
        ,
    );
}

test "export: a suffix fits the regex buffer up to 501 bytes, a longer one is stated as .* (writeRegex)" {
    var a501: [501]u8 = @splat('a');
    var a502: [502]u8 = @splat('a');
    const fits = try std.fmt.allocPrint(testing.allocator, "\"pattern\":\"{s}(?![\\\\s\\\\S])\"", .{&a501});
    defer testing.allocator.free(fits);
    try expectExportHas(&.{.{ .field = "f", .kind = .string, .pattern = .{ .suffix = &a501 } }}, fits);
    try expectExportHas(&.{.{ .field = "f", .kind = .string, .pattern = .{ .suffix = &a502 } }}, "\"pattern\":\".*\"");
}

test "export: one presence entry per distinct (op, sibling, value) — repeats and other ops are not dropped or doubled (sameBefore, namedBefore)" {
    // An entry of another op for the same sibling and value is not a repeat.
    try expectJsonEq(
        \\{"type":"object","properties":{"role":{"type":"string"},"reason":{"type":"string"}},"allOf":[{"if":{"allOf":[{"properties":{"role":{"const":"admin"}},"required":["role"]}]},"then":{"required":["reason"]}},{"anyOf":[{"required":["reason"]},{"properties":{"role":{"const":"admin"}},"required":["role"]}]}]}
    , &.{
        .{ .field = "role", .kind = .string },
        .{ .field = "reason", .kind = .string, .cross = &.{
            .{ .op = .required_unless, .other = "role", .value = "admin" },
            .{ .op = .required_if, .other = "role", .value = "admin" },
        } },
    });
    // An exact repeat of required_if stays one.
    try expectJsonEq(
        \\{"type":"object","properties":{"mode":{"type":"string"},"card":{"type":"string"}},"allOf":[{"if":{"allOf":[{"properties":{"mode":{"const":"card"}},"required":["mode"]}]},"then":{"required":["card"]}}]}
    , &.{
        .{ .field = "mode", .kind = .string },
        .{ .field = "card", .kind = .string, .cross = &.{
            .{ .op = .required_if, .other = "mode", .value = "card" },
            .{ .op = .required_if, .other = "mode", .value = "card" },
        } },
    });
    // And of required_without.
    try expectJsonEq(
        \\{"type":"object","properties":{"email":{"type":"string"},"phone":{"type":"string"}},"allOf":[{"anyOf":[{"required":["email"]},{"required":["phone"]}]}]}
    , &.{
        .{ .field = "email", .kind = .string, .cross = &.{
            .{ .op = .required_without, .other = "phone" },
            .{ .op = .required_without, .other = "phone" },
        } },
        .{ .field = "phone", .kind = .string },
    });
}

test "export: dependentRequired lists a field once, with two rules for it or two entries in one rule" {
    // Two rules for `phone`, both requiring it with `email`.
    try expectExportHas(&.{
        .{ .field = "email", .kind = .string },
        .{ .field = "phone", .kind = .string, .cross = &.{.{ .op = .required_with, .other = "email" }} },
        .{ .field = "phone", .kind = .string, .cross = &.{.{ .op = .required_with, .other = "email" }} },
    }, "\"dependentRequired\":{\"email\":[\"phone\"]}");
    // One rule naming `email` twice.
    try expectExportHas(&.{
        .{ .field = "email", .kind = .string },
        .{ .field = "phone", .kind = .string, .cross = &.{
            .{ .op = .required_with, .other = "email" },
            .{ .op = .required_with, .other = "email" },
        } },
    }, "\"dependentRequired\":{\"email\":[\"phone\"]}");
}

// ── tests: a JSON array as the document root ────────────────────────────────

const batch_item: Rule = .{ .field = "", .kind = .object, .fields = &.{
    .{ .field = "email", .kind = .string, .required = true, .format = .email },
    .{ .field = "age", .kind = .int, .min = 0 },
} };
const batch_root: Rule = .{ .field = "", .kind = .array, .min_len = 1, .max_len = 3, .items = &batch_item };

test "root array: validateJsonRoot — batch items, [i].field paths, tree == streaming" {
    try expectRootBoth("[{\"email\":\"a@b.co\"},{\"email\":\"c@d.org\",\"age\":3}]", &batch_root, .{}, &.{});
    try expectRootBoth(
        "[{\"email\":\"a@b.co\"},{\"age\":-1},{\"email\":\"nope\"}]",
        &batch_root,
        .{},
        &.{ .{ "[1].email", "missing" }, .{ "[1].age", "greater_than_equal" }, .{ "[2].email", "format" } },
    );
    // Not an array.
    try expectRootBoth("{\"email\":\"a@b.co\"}", &batch_root, .{}, &.{.{ "", "array_type" }});
    try expectRootBoth("null", &batch_root, .{}, &.{.{ "", "array_type" }});
    // Lengths of the root array itself.
    try expectRootBoth("[]", &batch_root, .{}, &.{.{ "", "too_short" }});
    try expectRootBoth("[{\"email\":\"a@b.co\"},{\"email\":\"a@b.co\"},{\"email\":\"a@b.co\"},{\"email\":\"a@b.co\"}]", &batch_root, .{}, &.{.{ "", "too_long" }});
    // An item that is not an object.
    try expectRootBoth("[1]", &batch_root, .{}, &.{.{ "[0]", "object_type" }});
    // Escapes in keys and values.
    try expectRootBoth("[{\"em\\u0061il\":\"a@b.co\"}]", &batch_root, .{}, &.{});
}

test "root array: limits are enforced and malformed JSON is json_invalid, on both paths" {
    try expectRootBoth("[{\"email\":\"a@b.co\"},{\"email\":\"a@b.co\"}]", &batch_root, .{ .max_array_elements = 1 }, &.{.{ "", "array_too_large" }});
    try expectRootBoth("[[[[1]]]]", &batch_root, .{ .max_depth = 3 }, &.{.{ "", "too_deep" }});
    try expectRootBoth("[{\"email\"", &batch_root, .{}, &.{.{ "", "json_invalid" }});
    try expectRootBoth("", &batch_root, .{}, &.{.{ "", "json_invalid" }});
    // One duplicate key anywhere in the array is the parser's refusal.
    try expectRootBoth("[{\"email\":\"a@b.co\",\"email\":\"a@b.co\"}]", &batch_root, .{}, &.{.{ "", "json_invalid" }});
}

test "root array: scalar items, nested arrays, and a scalar root" {
    const ints: Rule = .{ .field = "", .kind = .array, .items = &.{ .field = "", .kind = .int, .min = 0 } };
    try expectRootBoth("[1,2,3]", &ints, .{}, &.{});
    try expectRootBoth("[1,\"x\",-5,2.5]", &ints, .{}, &.{ .{ "[1]", "int_type" }, .{ "[2]", "greater_than_equal" }, .{ "[3]", "int_type" } });
    const grid: Rule = .{ .field = "", .kind = .array, .items = &ints };
    try expectRootBoth("[[1],[2,\"x\"],7]", &grid, .{}, &.{ .{ "[1][1]", "int_type" }, .{ "[2]", "array_type" } });
    const one: Rule = .{ .field = "", .kind = .string, .min_len = 2 };
    try expectRootBoth("\"a\"", &one, .{}, &.{.{ "", "string_too_short" }});
    try expectRootBoth("5", &one, .{}, &.{.{ "", "string_type" }});
    // An object root through the same function answers as validateJson does.
    const obj: Rule = .{ .field = "", .kind = .object, .fields = &.{.{ .field = "n", .kind = .int, .required = true }} };
    try expectRootBoth("[]", &obj, .{}, &.{.{ "", "object_type" }});
    try expectRootBoth("{}", &obj, .{}, &.{.{ "n", "missing" }});
}

const BatchRow = struct { id: u32, name: []const u8, note: ?[]const u8 = null };

test "root array: a typed body — parseInto / parseIntoLeaky decode []const T and report [i].field" {
    const T = []const BatchRow;
    const good =
        \\[{"id":1,"name":"a"},{"id":2,"name":"b\u0021","note":"n"}]
    ;
    try expectTypedAgrees(T, good);
    var arena = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena.deinit();
    const r = try parseIntoLeaky(T, arena.allocator(), good, .{});
    try testing.expect(r == .ok);
    try testing.expectEqual(@as(usize, 2), r.ok.len);
    try testing.expectEqualStrings("b!", r.ok[1].name);
    try testing.expectEqualStrings("n", r.ok[1].note.?);

    const bad =
        \\[{"id":1,"name":"a"},{"id":"x"},{"name":7}]
    ;
    try expectTypedAgrees(T, bad);
    const r2 = try parseIntoLeaky(T, arena.allocator(), bad, .{});
    try testing.expect(r2 == .invalid);
    try expectPairs(&r2.invalid, &.{ .{ "[1].id", "int_type" }, .{ "[1].name", "missing" }, .{ "[2].id", "missing" }, .{ "[2].name", "string_type" } });

    // The tree path says the same.
    var tree = try parseInto(T, testing.allocator, bad);
    defer tree.deinit();
    try testing.expect(tree == .invalid);
    try expectPairs(&tree.invalid, &.{ .{ "[1].id", "int_type" }, .{ "[1].name", "missing" }, .{ "[2].id", "missing" }, .{ "[2].name", "string_type" } });

    // Not an array, not JSON, empty: one error each.
    try expectTypedAgrees(T, "{\"id\":1}");
    try expectTypedAgrees(T, "[");
    try expectTypedAgrees(T, "[]");
    // A fixed-size array root carries its length as bounds.
    try expectTypedAgrees([2]BatchRow, "[{\"id\":1,\"name\":\"a\"},{\"id\":2,\"name\":\"b\"}]");
    try expectTypedAgrees([2]BatchRow, "[{\"id\":1,\"name\":\"a\"}]");
    // Array limits stop the typed paths too.
    var capped = try parseIntoLeaky(T, arena.allocator(), good, .{ .max_array_elements = 1 });
    try testing.expect(capped == .invalid);
    try testing.expectEqualStrings("array_too_large", capped.invalid.errors[0].code);
    capped.invalid.deinit();
}

test "root array: the exported schema — writeJsonSchemaRoot and writeJsonSchemaFor" {
    var buf: [1024]u8 = undefined;
    var w: std.Io.Writer = .fixed(&buf);
    try writeJsonSchemaRoot(&batch_root, &w);
    try testing.expectEqualStrings(
        \\{"type":"array","minItems":1,"maxItems":3,"items":{"type":"object","properties":{"email":{"type":"string","format":"email"},"age":{"type":"integer","minimum":0}},"required":["email"]}}
    , w.buffered());

    var w2: std.Io.Writer = .fixed(&buf);
    try writeJsonSchemaFor([]const BatchRow, &w2);
    try testing.expectEqualStrings(
        \\{"type":"array","items":{"type":"object","properties":{"id":{"type":"integer","minimum":0,"maximum":4294967295},"name":{"type":"string"},"note":{"type":["string","null"]}},"required":["id","name"]}}
    , w2.buffered());
}

// ── tests: the go-playground formats ───────────────────────────

test "format truth table: uuid3 / uuid4 / uuid5 / uuid7 — version and variant (baked_in.go 650-668, regexes.go)" {
    try expectFormat(.uuid3, &.{"6fa459ea-ee8a-3ca4-894e-db77e160355e"}, &.{
        "6FA459EA-EE8A-3CA4-894E-DB77E160355E", // go's regex is lowercase only
        "6fa459ea-ee8a-4ca4-894e-db77e160355e",
        "6fa459eaee8a3ca4894edb77e160355e",
        "",
    });
    try expectFormat(.uuid4, &.{
        "550e8400-e29b-41d4-a716-446655440000",
        "550e8400-e29b-41d4-8716-446655440000",
        "550e8400-e29b-41d4-b716-446655440000",
    }, &.{
        "550e8400-e29b-41d4-c716-446655440000",
        "550e8400-e29b-41d4-A716-446655440000",
        "550E8400-e29b-41d4-a716-446655440000",
        "550e8400-e29b-51d4-a716-446655440000",
    });
    try expectFormat(.uuid5, &.{"886313e1-3b8a-5372-9b90-0c9aee199e5d"}, &.{
        "886313e1-3b8a-4372-9b90-0c9aee199e5d",
        "886313e1-3b8a-5372-7b90-0c9aee199e5d",
    });
    try expectFormat(.uuid7, &.{
        "018f3a2c-7b1e-7d3a-8c1f-5b2e9a4d6c10",
        "018F3A2C-7B1E-7D3A-BC1F-5B2E9A4D6C10",
    }, &.{
        "018f3a2c-7b1e-4d3a-8c1f-5b2e9a4d6c10",
        "018f3a2c-7b1e-7d3a-cc1f-5b2e9a4d6c10",
    });
    try expectFormat(.uuid_rfc4122, &.{
        "00000000-0000-0000-0000-000000000000",
        "ffffffff-ffff-ffff-ffff-ffffffffffff",
        "f81d4fae-7dec-11d0-a765-00a0c91e6bf6",
        "F81D4FAE-7DEC-11D0-A765-00A0C91E6BF6",
        "018f3a2c-7b1e-7d3a-8c1f-5b2e9a4d6c10",
    }, &.{
        "f81d4fae-7dec-91d0-a765-00a0c91e6bf6",
        "f81d4fae-7dec-11d0-c765-00a0c91e6bf6",
        "f81d4fae-7dec-01d0-a765-00a0c91e6bf6",
        "not-a-uuid",
    });
}

test "format truth table: http_url / https_url (baked_in.go isHttpURL 1654)" {
    try expectFormat(.http_url, &.{
        "http://example.com",
        "HTTPS://Example.COM/path?q=1#frag",
        "https://user:pw@example.com:8443/a/b",
        "http://127.0.0.1:80/",
        "http://[2001:db8::1]:8080/x",
        "http://localhost",
        "http://example.com:/",
    }, &.{
        "ftp://example.com",
        "http:example.com",
        "http://",
        "http:///path",
        "http://exa mple.com",
        "//example.com",
        "example.com",
        "http://example.com:80a/",
        "http://[::1",
        "http://[1.2.3.4]/",
        "mailto:a@b.co",
        "http://user@/",
        "",
    });
    try expectFormat(.https_url, &.{"https://example.com/x"}, &.{ "http://example.com/x", "https:/x" });
}

test "format truth table: base64 / base64_url / base64_raw_url (baked_in.go 1525-1540)" {
    try expectFormat(.base64, &.{ "SGVsbG8=", "SGVsbG8h", "SGk=", "QQ==", "AAAA", "+/+/" }, &.{
        "", "SGVsbG8", "SGVsbG8==", "=SGVsbG8", "SG=k", "A===", "====", "SGVs bG8=", "-_-_",
    });
    try expectFormat(.base64_url, &.{ "SGVsbG8_", "-_-_", "SGk=", "QQ==" }, &.{ "+/+/", "SGVsbG8", "" });
    try expectFormat(.base64_raw_url, &.{ "SGVsbG8", "SGk", "QQ", "SGVs", "-_-_" }, &.{ "", "S", "SGVsbG8_=", "SGk=", "SGVsb" });
}

test "format truth table: hex, e164, alpha, alphanumeric, numeric, ascii (baked_in.go 1947 1903 1977 1972 1962 636)" {
    try expectFormat(.hex, &.{ "a", "0", "DEADbeef", "0x1f", "0X1F", "00" }, &.{ "", "0x", "0xg", "xyz", "12 34", "0x0x1" });
    try expectFormat(.e164, &.{ "+14155552671", "14155552671", "+420123456789", "12345678" }, &.{
        "+0123456789", "1234567", "+1234567890123456", "+1 415 555 2671", "++14155552671", "+", "", "+1415555267a",
    });
    try expectFormat(.alpha, &.{ "a", "Hello", "ZZ" }, &.{ "", "a1", "a b", "é", "hello!" });
    try expectFormat(.alphanumeric, &.{ "a1", "123", "Abc9" }, &.{ "", "a-1", " ", "é1" });
    try expectFormat(.numeric, &.{ "0", "-12", "+3.5", "10.25" }, &.{ "", "-", "1.", "1.2.3", ".5", "1e5", "a" });
    try expectFormat(.ascii, &.{ "", "plain", "tab\there", "\x00\x7f" }, &.{ "é", "\x80", "ok\xff" });
}

test "format truth table: lowercase / uppercase (isLowercase 3063, isUppercase 3077)" {
    try expectFormat(.lowercase, &.{ "abc", "abc123 !", "ß", "é", "µ", "日本" }, &.{ "", "Abc", "ABC", "aBc", "É", "\xff" });
    try expectFormat(.uppercase, &.{ "ABC", "ABC 123", "É", "日本" }, &.{ "", "Abc", "abc", "é", "µ", "\xff" });
}

test "format truth table: jwt and semver (isJWT 3021, regexes.go semverRegexString)" {
    try expectFormat(.jwt, &.{ "a.b.c", "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxIn0.", "a-_.B_-.0" }, &.{ "", "a.b", "a.b.c.d", ".b.c", "a..c", "a.b.c=", "a b.c.d" });
    try expectFormat(.semver, &.{
        "0.0.0",                "1.2.3",                      "10.20.30",       "1.0.0-alpha",
        "1.0.0-alpha.1",        "1.0.0-0.3.7",                "1.0.0-x.7.z.92", "1.0.0-alpha+001",
        "1.0.0+20130313144700", "1.0.0-beta+exp.sha.5114f85", "1.0.0-a-b",
    }, &.{
        "",         "1",              "1.2",    "1.2.3.4",    "01.2.3", "1.02.3",        "1.2.03", "1.2.3-",
        "1.2.3-01", "1.2.3-alpha..1", "1.2.3+", "1.2.3+a..b", "v1.2.3", "1.2.3-alpha_1", "1.2.a",
    });
}

test "format truth table: cidr and mac (isCIDR 516, isMAC 495 -> net.ParseCIDR / net.ParseMAC)" {
    try expectFormat(.cidr, &.{ "10.0.0.0/8", "192.0.2.5/24", "0.0.0.0/0", "2001:db8::/32", "::1/128", "::/0" }, &.{
        "10.0.0.0", "10.0.0.0/33", "2001:db8::/129", "10.0.0.0/", "10.0.0.0/08", "10.0.0.256/8", "/8", "10.0.0.0/8/9", "10.0.0.0/-1", "fe80::1%eth0/64",
    });
    try expectFormat(.mac, &.{
        "00:00:5e:00:53:01",
        "02:00:5e:10:00:00:00:01",
        "00:00:00:00:fe:80:00:00:00:00:00:00:02:00:5e:10:00:00:00:01",
        "00-00-5e-00-53-01",
        "0000.5e00.5301",
        "0200.5e10.0000.0001",
        "00005e005301",
        "AA:BB:CC:DD:EE:FF",
    }, &.{
        "",                  "00:00:5e:00:53", "00:00:5e:00:53:01:02", "00:00:5e:00:53:0g",
        "00:00-5e:00:53:01", "0000.5e00.53",   "00005e00530",          "00:00:5e:00:53:01:",
        "gg:00:5e:00:53:01",
    });
}

test "format rule: a go-playground format on a rule reports the `format` code on both paths" {
    const s = [_]Rule{
        .{ .field = "id", .kind = .string, .format = .uuid4 },
        .{ .field = "site", .kind = .string, .format = .https_url },
    };
    try expectBoth("{\"id\":\"550e8400-e29b-41d4-a716-446655440000\",\"site\":\"https://x.org\"}", &s, &.{});
    try expectBoth("{\"id\":\"550e8400-e29b-11d4-a716-446655440000\",\"site\":\"http://x.org\"}", &s, &.{ .{ "id", "format" }, .{ "site", "format" } });
}

// ── fuzz: cross-field rules and array roots, tree == streaming ──────────────

const cross_schema = [_]Rule{
    .{ .field = "password", .kind = .string },
    .{ .field = "confirm", .cross = &.{.{ .op = .eq_field, .other = "password" }} },
    .{ .field = "lo", .kind = .int },
    .{ .field = "hi", .kind = .int, .cross = &.{ .{ .op = .gte_field, .other = "lo" }, .{ .op = .ne_field, .other = "password" } } },
    .{ .field = "mode", .kind = .string },
    .{ .field = "card", .cross = &.{.{ .op = .required_if, .other = "mode", .value = "card" }} },
    .{ .field = "email", .kind = .string, .cross = &.{.{ .op = .required_without, .other = "phone" }} },
    .{ .field = "phone", .kind = .string, .cross = &.{.{ .op = .required_with, .other = "email" }} },
    .{ .field = "inner", .kind = .object, .fields = &.{
        .{ .field = "x", .kind = .int },
        .{ .field = "y", .cross = &.{.{ .op = .lt_field, .other = "x" }} },
    } },
    .{ .field = "rows", .kind = .array, .items = &.{ .field = "", .kind = .object, .fields = &.{
        .{ .field = "a" },
        .{ .field = "b", .cross = &.{.{ .op = .eq_field, .other = "a" }} },
    } } },
};

const cross_array_root: Rule = .{ .field = "", .kind = .array, .max_len = 3, .items = &.{ .field = "", .kind = .object, .fields = &cross_schema } };

const cross_fields = [_][]const u8{ "password", "confirm", "lo", "hi", "mode", "card", "email", "phone", "inner", "rows" };

/// Octet 0 = 0: the rest is the body. Otherwise a script: a bitmask word over
/// `cross_fields`, then one octet per present field choosing a value from a
/// small pool, so equal and unequal siblings of every JSON type come up.
fn buildCrossBody(seed: []const u8, buf: []u8) []const u8 {
    if (seed.len == 0) return buf[0..0];
    if (seed[0] == 0) {
        const body = seed[1..];
        const n = @min(body.len, buf.len);
        @memcpy(buf[0..n], body[0..n]);
        return buf[0..n];
    }
    var script: fuzzseed.Cursor = .{ .bytes = seed[1..] };
    const present = script.word();
    var w: std.Io.Writer = .fixed(buf);
    w.writeByte('{') catch return buf[0..0];
    var first = true;
    for (cross_fields, 0..) |f, i| {
        if (present & (@as(u16, 1) << @intCast(i)) == 0) continue;
        if (!first) w.writeByte(',') catch return w.buffered();
        first = false;
        w.print("\"{s}\":", .{f}) catch return w.buffered();
        const written = switch (script.ranged(0, 9)) {
            0 => w.writeAll("1"),
            1 => w.writeAll("2"),
            2 => w.writeAll("2.0"),
            3 => w.writeAll("\"card\""),
            4 => w.writeAll("\"a\""),
            5 => w.writeAll("\"2026-01-01T00:00:00Z\""),
            6 => w.writeAll("true"),
            7 => w.writeAll("null"),
            8 => w.writeAll("[1]"),
            else => w.writeAll(if (i == 8) "{\"x\":2,\"y\":1}" else "{\"a\":1,\"b\":1}"),
        };
        written catch return w.buffered();
    }
    w.writeByte('}') catch return w.buffered();
    return w.buffered();
}

const cross_seeds = [_][]const u8{
    fuzzseed.seed("\x00" ++ "{}"),
    fuzzseed.seed("\x00" ++ "{\"password\":\"a\",\"confirm\":\"a\"}"),
    fuzzseed.seed("\x00" ++ "{\"password\":\"a\",\"confirm\":\"b\",\"lo\":2,\"hi\":1}"),
    fuzzseed.seed("\x00" ++ "{\"mode\":\"card\",\"email\":\"e\",\"inner\":{\"x\":1,\"y\":5},\"rows\":[{\"a\":1,\"b\":2}]}"),
    fuzzseed.seed("\x01" ++ "\x03\xff" ++ "\x00\x01\x02\x03\x04\x05\x06\x07\x08\x09"),
    fuzzseed.seed("\x01" ++ "\x01\x5a" ++ "\x04\x04\x00\x01\x03\x03\x09\x08"),
};

fn isCrossCode(code: []const u8) bool {
    const codes = [_][]const u8{ "field_mismatch", "field_equal", "greater_than_field", "greater_than_equal_field", "less_than_field", "less_than_equal_field" };
    for (codes) |c| if (std.mem.eql(u8, c, code)) return true;
    return false;
}

fn crossHarness(comptime S: type, src: *S, gpa: std.mem.Allocator) anyerror!void {
    _ = gpa;
    var raw: [1 + json_buf_len]u8 = undefined;
    const n: usize = src.slice(&raw);
    var buf: [json_buf_len]u8 = undefined;
    const body = buildCrossBody(raw[0..n], &buf);
    try expectSchemaAgrees(body, &cross_schema);
    // The same object as every element of a root array.
    var wrapped: [2 * json_buf_len + 4]u8 = undefined;
    if (std.mem.print(&wrapped, "[{s},{s}]", .{ body, body })) |arr| {
        var tree = try validateJsonRoot(testing.allocator, arr, &cross_array_root, .{});
        defer tree.deinit();
        var stream = try validateJsonRootStreaming(testing.allocator, arr, &cross_array_root, .{});
        defer stream.deinit();
        try expectSameErrors(tree.errors, stream.errors);
    } else |_| {}
    var r = validateJson(testing.allocator, body, &cross_schema) catch return;
    defer r.deinit();
    for (r.errors) |e| {
        if (isCrossCode(e.code) or std.mem.eql(u8, e.code, "missing")) {
            fz.mark(.cross_violations);
            break;
        }
    }
    fz.mark(.cross_agreed);
}

test "fuzz: cross-field rules and array roots — the streaming path agrees with the tree path" {
    try testing.fuzz({}, fuzzCrossAgrees, .{ .corpus = &cross_seeds });
}

fn fuzzCrossAgrees(_: void, smith: *std.testing.Smith) !void {
    var raw: [1 + json_buf_len]u8 = undefined;
    const n: usize = smith.slice(&raw);
    var src: fz.ScriptSource = .{ .cur = .{ .bytes = raw[0..n] } };
    try crossHarness(fz.ScriptSource, &src, testing.allocator);
}

test "fuzz driver: VALIDATE_FUZZ (cross)" {
    try fuzz_driver.run(crossHarness, .{ .prefix = "VALIDATE_FUZZ", .name = "cross" });
}

// ── fuzz: `unique` == a quadratic model ────────────────────────────────────
//
// `firstDuplicate` sorts by a structural hash and compares only equal-hash
// neighbours; the model compares every pair with `jsonEqual`. The atoms are
// chosen to collide under JSON equality in many spellings (`1`, `1.0`, `1e0`,
// `-0`/`0`, member order, integers past 2^53), so a hash that disagrees with
// `jsonEqual` shows up as a missed or a wrong pair.

const unique_atoms = [_][]const u8{
    "1",                                       "1.0",                                     "1e0",                                      "10e-1",                                    "-0",                     "0",                     "0.0",                 "2",
    "\"a\"",                                   "\"b\"",                                   "\"1\"",                                    "true",                                     "false",                  "null",                  "[]",                  "{}",
    "[1]",                                     "[1.0]",                                   "[1,2]",                                    "[2,1]",                                    "[[1]]",                  "[[1e0]]",               "{\"x\":1,\"y\":[2]}", "{\"y\":[2.0],\"x\":1}",
    "{\"x\":1}",                               "{\"x\":null}",                            "18446744073709551617",                     "18446744073709551616",                     "1e400",                  "1E400",                 "9007199254740993",    "9007199254740992",
    // the i128 edge (review LOW-1)
    "170141183460469231731687303715884105727", "170141183460469231731687303715884105728", "-170141183460469231731687303715884105728", "-170141183460469231731687303715884105729", "-1.7014118346046924e38", "1.7014118346046923e38",
};

const unique_schema = [_]Rule{.{ .field = "a", .kind = .array, .unique = true }};

fn uniqueHarness(comptime S: type, src: *S, gpa: std.mem.Allocator) anyerror!void {
    _ = gpa;
    var buf: [1024]u8 = undefined;
    var w: std.Io.Writer = .fixed(&buf);
    try w.writeAll("{\"a\":[");
    const n = src.valueRangeAtMost(u8, 0, 12);
    for (0..n) |i| {
        if (i != 0) try w.writeByte(',');
        try w.writeAll(unique_atoms[src.valueRangeAtMost(u8, 0, unique_atoms.len - 1)]);
    }
    try w.writeAll("]}");
    const body = w.buffered();
    try expectSchemaAgrees(body, &unique_schema);

    var parsed = try std.json.parseFromSlice(Value, testing.allocator, body[5 .. body.len - 1], .{});
    defer parsed.deinit();
    const items = parsed.value.array.items;
    var arena = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena.deinit();
    const got = try firstDuplicate(arena.allocator(), items);
    var want: ?[2]usize = null;
    outer: for (items, 0..) |y, j| for (items[0..j], 0..) |x, i| if (jsonEqual(x, y)) {
        want = .{ i, j };
        break :outer;
    };
    if (want == null) {
        try testing.expectEqual(@as(?[2]usize, null), got);
        fz.mark(.unique_none);
    } else {
        try testing.expectEqual(want, got);
        fz.mark(.unique_dup);
    }
}

fn fuzzUniqueAgrees(_: void, smith: *std.testing.Smith) !void {
    var raw: [64]u8 = undefined;
    const n: usize = smith.slice(&raw);
    var src: fz.ScriptSource = .{ .cur = .{ .bytes = raw[0..n] } };
    try uniqueHarness(fz.ScriptSource, &src, testing.allocator);
}

test "fuzz: unique agrees with a quadratic model" {
    try testing.fuzz({}, fuzzUniqueAgrees, .{});
}

test "fuzz driver: VALIDATE_FUZZ (unique)" {
    try fuzz_driver.run(uniqueHarness, .{ .prefix = "VALIDATE_FUZZ", .name = "unique" });
}

// ── fuzz: the compiled typed path == the walker's ───────────────────────────

const CompiledItem = struct {
    sku: []const u8,
    qty: u16 = 1,
    price: ?f64 = null,
    color: StreamColor = .red,
};

/// Every shape `parseCompiled` handles: nested structs (one optional, one
/// with a default), a slice of structs, an optional slice of strings, a
/// fixed `[4]u8`, enums, defaults, and a second rule set that names members
/// with and without a default as required, holds lengths, bounds, formats,
/// a pattern, and `.any` rules with bounds and with `one_of`.
const CompiledOrder = struct {
    id: []const u8,
    owner: ?struct { name: []const u8, email: ?[]const u8 = null } = null,
    items: []const CompiledItem = &.{},
    tags: ?[]const []const u8 = null,
    note: [4]u8 = "none".*,
    level: i8 = 0,
    /// Held to rules of the wrong container kind, and to `one_of` under
    /// `.any`: the container gate's own errors.
    extra: ?CompiledItem = null,
    extra_list: ?[]const u16 = null,

    pub const validate_rules: []const Rule = &.{
        .{ .field = "id", .kind = .string, .min_len = 1, .max_len = 8 },
        .{ .field = "owner", .kind = .object, .required = true, .fields = &.{
            .{ .field = "name", .kind = .string, .min_len = 2 },
            .{ .field = "email", .kind = .string, .format = .email, .required = true },
        } },
        .{ .field = "items", .kind = .array, .min_len = 1, .max_len = 4, .items = &.{ .field = "", .kind = .object, .fields = &.{
            .{ .field = "sku", .kind = .string, .min_len = 3, .max_len = 8, .pattern = .{ .prefix = "S" } },
            .{ .field = "qty", .kind = .int, .min = 1, .max = 100 },
            .{ .field = "price", .kind = .float, .min = 0 },
        } } },
        .{ .field = "tags", .kind = .array, .max_len = 3, .items = &.{ .field = "", .kind = .string, .min_len = 1 } },
        .{ .field = "level", .min = -5, .max = 5 },
        .{ .field = "note", .one_of = &.{ "abcd", "\u{e9}\u{e9}", "none" } },
        .{ .field = "id", .kind = .string, .pattern = .{ .prefix = "o" } },
        .{ .field = "extra", .kind = .array },
        .{ .field = "extra", .one_of = &.{"x"} },
        .{ .field = "extra_list", .kind = .object },
        .{ .field = "extra_list", .one_of = &.{"x"}, .max_len = 1 },
    };
};

comptime {
    // The harness proves nothing about a type the compiled path declines.
    std.debug.assert(compiles(CompiledOrder, rootActives(CompiledOrder)));
    std.debug.assert(compiles(FuzzTyped, rootActives(FuzzTyped)));
    std.debug.assert(compiles([]const CompiledItem, rootActives([]const CompiledItem)));
}

const Outcome = enum { not_compiled, gave_up, ok, invalid };

/// When `parseCompiled` answers `body`, require exactly the answer of the
/// path it stands in for (`parseOnePass`, else `parseMultiPass`): equal
/// values, or the same errors IN THE SAME ORDER.
fn expectCompiledAgrees(comptime T: type, body: []const u8, limits: Limits) !Outcome {
    if (comptime !compiles(T, rootActives(T))) return .not_compiled;
    const extra: []const Rule = comptime typedExtra(T);
    var c_arena = std.heap.ArenaAllocator.init(testing.allocator);
    defer c_arena.deinit();
    const got = try parseCompiled(T, c_arena.allocator(), body, limits) orelse return .gave_up;
    var r_arena = std.heap.ArenaAllocator.init(testing.allocator);
    defer r_arena.deinit();
    const want = try parseOnePass(T, r_arena.allocator(), body, limits, extra) orelse
        try parseMultiPass(T, r_arena.allocator(), body, limits, extra);
    switch (want) {
        .ok => |v| {
            if (got != .ok) {
                std.debug.print("\nwalker ok, compiled invalid:\n", .{});
                for (got.invalid.errors) |e| std.debug.print("  {s} {s} {s}\n", .{ e.path, e.code, e.message });
                return error.TestExpectedEqual;
            }
            try testing.expectEqualDeep(v, got.ok);
            return .ok;
        },
        .invalid => |r| {
            if (got != .invalid) {
                std.debug.print("\nwalker invalid ({d} errors, first {s} {s}), compiled ok\n", .{ r.errors.len, r.errors[0].path, r.errors[0].code });
                return error.TestExpectedEqual;
            }
            const e = got.invalid.errors;
            if (e.len != r.errors.len) {
                std.debug.print("\nwalker {d} errors, compiled {d}\n", .{ r.errors.len, e.len });
                for (r.errors) |x| std.debug.print("  walker   {s} {s} {s}\n", .{ x.path, x.code, x.message });
                for (e) |x| std.debug.print("  compiled {s} {s} {s}\n", .{ x.path, x.code, x.message });
                return error.TestExpectedEqual;
            }
            for (r.errors, e) |x, y| {
                try testing.expectEqualStrings(x.path, y.path);
                try testing.expectEqualStrings(x.code, y.code);
                try testing.expectEqualStrings(x.message, y.message);
            }
            return .invalid;
        },
    }
}

/// Values a member may get instead of the one its type wants: every JSON
/// type, numbers std's decoder reads into an int (`1.0`, `1e2`, `"5"`) or
/// refuses (`1.5`, `70000`), escapes, and containers with a duplicate key
/// at depth.
const compiled_junk = [_][]const u8{
    "1",    "-1",                "1.0",                                   "1e2",          "70000",                                       "1.5", "\"5\"",
    "\"\"", "\"x\\u0041\"",      "true",                                  "false",        "null",                                        "[]",  "[1,\"a\"]",
    "{}",   "{\"a\":1,\"a\":2}", "{\"b\":{\"c\":[1,{\"d\":1,\"d\":2}]}}", "\"S\\u00e9\"", "{\"b\":{\"c\":[1,{\"d\":1,\"e\":\"\\n\"}]}}", "-0",  "\"order-1\"",
};

/// The valid body (`g.valid`) takes the first value of every pool.
fn pick(comptime S: type, src: *S, pool: []const []const u8) []const u8 {
    if (gen_valid) return pool[0];
    return pool[src.index(pool.len)];
}

/// Mostly from `decodes` (values std's decoder reads into the member's type,
/// many of them against a rule), rarely from `breaks` (values it refuses).
fn pick2(comptime S: type, src: *S, decodes: []const []const u8, breaks: []const []const u8) []const u8 {
    if (!gen_valid and breaks.len != 0 and src.index(16) == 0) return pick(S, src, breaks);
    return pick(S, src, decodes);
}

/// Most of the time a value of the right shape (but not always a valid
/// one), else junk.
fn genCompiledValue(comptime S: type, src: *S, w: *std.Io.Writer, member: []const u8, depth: u8) std.Io.Writer.Error!void {
    if (!gen_valid and (src.index(30) == 0 or depth > 3)) return w.writeAll(pick(S, src, &compiled_junk));
    const eql = std.mem.eql;
    if (eql(u8, member, "id")) return w.writeAll(pick(S, src, &.{ "\"o1\"", "\"order-12\"", "\"\"", "\"x\"", "\"o\\u0031\"", "\"ordering-too-long\"" }));
    if (eql(u8, member, "note")) return w.writeAll(pick2(S, src, &.{ "\"abcd\"", "\"\\u00e9\\u00e9\"" }, &.{ "\"abc\"", "\"abcde\"" }));
    if (eql(u8, member, "level")) return w.writeAll(pick2(S, src, &.{ "1", "2", "\"1\"", "-128", "127", "6", "1.0" }, &.{ "128", "1.5" }));
    if (eql(u8, member, "sku")) return w.writeAll(pick(S, src, &.{ "\"S100\"", "\"SK\"", "\"X100\"", "\"S1234567890\"", "\"S\\u00e91\"", "\"S\\u00e9\"" }));
    if (eql(u8, member, "qty")) return w.writeAll(pick2(S, src, &.{ "1", "100", "0", "101", "65535", "2.0", "\"7\"", "1e2" }, &.{ "65536", "-1" }));
    if (eql(u8, member, "price")) return w.writeAll(pick(S, src, &.{ "0", "1.5", "-0.5", "1e300", "null", "\"2.5\"", "3" }));
    if (eql(u8, member, "color")) return w.writeAll(pick2(S, src, &.{ "\"red\"", "\"blue\"", "1" }, &.{ "\"pink\"", "7" }));
    if (eql(u8, member, "name")) return w.writeAll(pick(S, src, &.{ "\"Grace\"", "\"G\"", "\"\"" }));
    if (eql(u8, member, "email")) return w.writeAll(pick(S, src, &.{ "\"g@example.com\"", "\"nope\"", "null" }));
    if (eql(u8, member, "owner")) {
        if (!gen_valid and src.index(6) == 0) return w.writeAll(pick2(S, src, &.{"null"}, &.{ "false", "[]" }));
        return genCompiledObject(S, src, w, &.{ "name", "email" }, depth + 1);
    }
    if (eql(u8, member, "item") or eql(u8, member, "extra")) return genCompiledObject(S, src, w, &.{ "sku", "qty", "price", "color" }, depth + 1);
    if (eql(u8, member, "extra_list")) return w.writeAll(pick(S, src, &.{ "[]", "[1]", "[1,2]", "null" }));
    if (eql(u8, member, "items") or eql(u8, member, "tags")) {
        if (eql(u8, member, "tags") and !gen_valid and src.index(6) == 0) return w.writeAll("null");
        try w.writeByte('[');
        const n = if (gen_valid) 1 + src.index(3) else src.index(6);
        for (0..n) |i| {
            if (i != 0) try w.writeByte(',');
            if (eql(u8, member, "items"))
                try genCompiledValue(S, src, w, "item", depth + 1)
            else
                try w.writeAll(pick2(S, src, &.{ "\"t\"", "\"\"", "\"t\\u0032\"" }, &.{"2"}));
        }
        return w.writeByte(']');
    }
    return w.writeAll(pick(S, src, &compiled_junk));
}

/// An object over `members`, each present or not, starting at a drawn one;
/// now and then one quirk: an unknown member, a repeated one, or a member
/// under an escaped key.
fn genCompiledObject(comptime S: type, src: *S, w: *std.Io.Writer, members: []const []const u8, depth: u8) std.Io.Writer.Error!void {
    try w.writeByte('{');
    var first = true;
    const start = src.index(members.len);
    const quirk = src.index(members.len + 1);
    for (0..members.len) |k| {
        const m = members[(start + k) % members.len];
        const rare = std.mem.startsWith(u8, m, "extra");
        if (if (rare) !gen_valid and src.index(4) == 0 else gen_valid or src.index(8) != 0) {
            if (!first) try w.writeByte(',');
            first = false;
            try w.print("\"{s}\":", .{m});
            try genCompiledValue(S, src, w, m, depth);
        }
        if (gen_valid or k != quirk or src.index(3) != 0) continue;
        if (!first) try w.writeByte(',');
        first = false;
        switch (src.index(3)) {
            0 => {
                // an unknown member, once or twice
                const name = pick(S, src, &.{ "\"x\":", "\"meta\":" });
                try w.writeAll(name);
                try w.writeAll(pick(S, src, &compiled_junk));
                if (src.index(2) == 0) {
                    try w.writeByte(',');
                    try w.writeAll(pick(S, src, &.{ "\"x\":", "\"meta\":" }));
                    try w.writeAll(pick(S, src, &compiled_junk));
                }
            },
            1 => {
                try w.print("\"{s}\":", .{m});
                try genCompiledValue(S, src, w, m, depth);
            },
            else => {
                try w.print("\"\\u{x:0>4}{s}\":", .{ @as(u16, m[0]), m[1..] });
                try genCompiledValue(S, src, w, m, depth);
            },
        }
    }
    try w.writeByte('}');
}

/// Set by `compiledHarness` for one body in eight: a document every rule
/// accepts, so the `ok` arm is reached at all. (The harness runs one input
/// at a time.)
var gen_valid = false;

fn genCompiledLimits(comptime S: type, src: *S) Limits {
    if (src.index(3) != 0) return .{};
    return .{
        .max_depth = 1 + src.index(4),
        .max_array_elements = 1 + src.index(5),
        .max_object_members = 1 + src.index(6),
        .max_total_nodes = 5 + src.index(60),
        .max_errors = 1 + src.index(4),
    };
}

fn compiledHarness(comptime S: type, src: *S, gpa: std.mem.Allocator) anyerror!void {
    _ = gpa;
    var buf: [2048]u8 = undefined;
    var w: std.Io.Writer = .fixed(&buf);
    gen_valid = src.index(8) == 0;
    defer gen_valid = false;
    const as_array = src.index(4) == 0;
    if (as_array) {
        w.writeByte('[') catch {};
        const n = src.index(4);
        for (0..n) |i| {
            if (i != 0) w.writeByte(',') catch {};
            genCompiledValue(S, src, &w, "item", 1) catch {};
        }
        w.writeByte(']') catch {};
    } else {
        genCompiledObject(S, src, &w, &.{ "id", "owner", "items", "tags", "note", "level", "extra", "extra_list" }, 0) catch {};
    }
    var body = w.buffered();
    switch (if (gen_valid) 2 else src.index(12)) {
        0 => body = body[0..src.index(body.len + 1)], // truncated
        1 => {
            w.writeAll(pick(S, src, &.{ " ", "x", "{}", " 1" })) catch {};
            body = w.buffered();
        },
        else => {},
    }
    const limits = if (gen_valid) Limits{} else genCompiledLimits(S, src);
    const outcome = if (as_array)
        try expectCompiledAgrees([]const CompiledItem, body, limits)
    else
        try expectCompiledAgrees(CompiledOrder, body, limits);
    fz.mark(switch (outcome) {
        .not_compiled => unreachable, // the comptime asserts above
        .gave_up => .compiled_gave_up,
        .ok => .compiled_ok,
        .invalid => .compiled_invalid,
    });
}

test "fuzz driver: VALIDATE_FUZZ (compiled)" {
    try fuzz_driver.run(compiledHarness, .{ .prefix = "VALIDATE_FUZZ", .name = "compiled" });
}

test "compiled path: which typed bodies it takes, and that it answers them" {
    // A scalar's `custom` is `checkRule`'s; a container's, `cross`, a rule
    // for a member the type lacks, a fixed-length array of structs: the
    // walker's.
    try testing.expect(comptime compiles(StreamUser, rootActives(StreamUser)) == false); // `history` has a custom
    const yes = struct {
        fn f(_: ?*anyopaque, _: Value) bool {
            return true;
        }
    }.f;
    const ScalarCustom = struct {
        a: i64,
        pub const validate_rules: []const Rule = &.{.{ .field = "a", .custom = .{ .check = yes } }};
    };
    const WithCustom = struct {
        a: []const i64,
        pub const validate_rules: []const Rule = &.{.{ .field = "a", .custom = .{ .check = yes } }};
    };
    try testing.expect(comptime compiles(ScalarCustom, rootActives(ScalarCustom)));
    const WithCross = struct {
        a: i64,
        b: i64,
        pub const validate_rules: []const Rule = &.{.{ .field = "b", .cross = &.{.{ .op = .gt_field, .other = "a" }} }};
    };
    const Phantom = struct {
        a: i64,
        pub const validate_rules: []const Rule = &.{.{ .field = "zz", .required = true }};
    };
    try testing.expect(!comptime compiles(WithCustom, rootActives(WithCustom)));
    try testing.expect(!comptime compiles(WithCross, rootActives(WithCross)));
    try testing.expect(!comptime compiles(Phantom, rootActives(Phantom)));
    try testing.expect(!comptime compiles([2]BatchRow, rootActives([2]BatchRow)));

    const good = "{\"id\":\"o1\",\"owner\":{\"name\":\"Grace\",\"email\":\"g@example.com\"},\"items\":[{\"sku\":\"S100\",\"qty\":3,\"price\":1.5}],\"level\":1}";
    try testing.expectEqual(Outcome.ok, try expectCompiledAgrees(CompiledOrder, good, .{}));
    const bad = "{\"id\":\"x\",\"owner\":{\"name\":\"G\"},\"items\":[{\"sku\":\"X1\",\"qty\":0},{\"sku\":\"S100\",\"qty\":\"7\"}],\"level\":3}";
    try testing.expectEqual(Outcome.invalid, try expectCompiledAgrees(CompiledOrder, bad, .{}));
    // The container gate's errors: a kind that is not the container's, and
    // `one_of` under `.any` meeting a container.
    try testing.expectEqual(Outcome.invalid, try expectCompiledAgrees(CompiledOrder, "{\"id\":\"o1\",\"owner\":null,\"extra\":{\"sku\":\"S100\"},\"extra_list\":[1,2]}", .{}));
    // Given up, answered by the walker: an escaped key, a duplicate inside
    // an unknown member, a limit, trailing data.
    try testing.expectEqual(Outcome.gave_up, try expectCompiledAgrees(CompiledOrder, "{\"\\u0069d\":\"o1\"}", .{}));
    try testing.expectEqual(Outcome.gave_up, try expectCompiledAgrees(CompiledOrder, "{\"id\":\"o1\",\"x\":{\"a\":1,\"a\":2}}", .{}));
    try testing.expectEqual(Outcome.gave_up, try expectCompiledAgrees(CompiledOrder, "{\"id\":\"o1\",\"x\":1,\"x\":2}", .{}));
    try testing.expectEqual(Outcome.gave_up, try expectCompiledAgrees(CompiledOrder, good, .{ .max_depth = 2 }));
    try testing.expectEqual(Outcome.gave_up, try expectCompiledAgrees(CompiledOrder, "{\"id\":\"o1\"} 1", .{}));
}

test "compiled path: an allocation failure is OutOfMemory, never another answer" {
    // Its own fail_index loop: `checkAllAllocationFailures` over an arena
    // reports NondeterministicMemoryUsage.
    const bodies = [_][]const u8{
        "{\"id\":\"o1\",\"owner\":{\"name\":\"Grace\",\"email\":\"g@example.com\"},\"items\":[{\"sku\":\"S\\u00e91\",\"qty\":3}],\"x\":{\"y\":[\"a\\nb\",{\"z\":1}]}}",
        "{\"id\":\"x\",\"owner\":{\"name\":\"G\"},\"items\":[{\"sku\":\"X1\",\"qty\":0},{\"sku\":\"S100\",\"qty\":\"7\"}],\"level\":9}",
    };
    for (bodies) |body| {
        const want = try expectCompiledAgrees(CompiledOrder, body, .{});
        try testing.expect(want == .ok or want == .invalid);
        var i: usize = 0;
        while (true) : (i += 1) {
            var fa = std.testing.FailingAllocator.init(testing.allocator, .{ .fail_index = i });
            var arena = std.heap.ArenaAllocator.init(fa.allocator());
            defer arena.deinit();
            const got = parseCompiled(CompiledOrder, arena.allocator(), body, .{}) catch |err| {
                try testing.expectEqual(error.OutOfMemory, err);
                continue;
            };
            try testing.expect(got != null);
            try testing.expectEqual(want == .ok, got.? == .ok);
            if (!fa.has_induced_failure) break;
        }
        try testing.expect(i > 0);
    }
}

test "fuzz: the cross corpus reaches cross-field violations" {
    var hit_corpus = false;
    for (cross_seeds) |sd| {
        var smith: std.testing.Smith = .{ .in = sd };
        var raw: [1 + json_buf_len]u8 = undefined;
        const n: usize = smith.slice(&raw);
        var buf: [json_buf_len]u8 = undefined;
        const body = buildCrossBody(raw[0..n], &buf);
        var r = try validateJson(testing.allocator, body, &cross_schema);
        defer r.deinit();
        for (r.errors) |e| if (isCrossCode(e.code)) {
            hit_corpus = true;
        };
    }
    try testing.expect(hit_corpus);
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

// ── sweep GJ ───────────────────────────────────

/// Bytes the arena of a finished report holds (the capacity it grew to).
fn reportBytes(r: *const Report) usize {
    return r.arena.queryCapacity();
}

test "absent optional fields cost the report arena no path strings (sweep V-1)" {
    const field_rules = comptime blk: {
        var r: [40]Rule = undefined;
        for (&r, 0..) |*x, i| x.* = .{ .field = std.fmt.comptimePrint("field_number_{d}", .{i}), .kind = .string };
        break :blk r;
    };
    const item: Rule = .{ .field = "", .kind = .object, .fields = &field_rules };
    const schema = [_]Rule{.{ .field = "xs", .kind = .array, .items = &item }};

    var body: std.Io.Writer.Allocating = .init(testing.allocator);
    defer body.deinit();
    try body.writer.writeAll("{\"xs\":[");
    for (0..5000) |i| try body.writer.writeAll(if (i == 0) "{}" else ",{}");
    try body.writer.writeAll("]}");

    // 5000 objects x 40 absent fields: 200 000 paths of ~25 bytes (5 MB)
    // before; the 5000 element paths alone (~60 KB) after.
    var r = try validateJson(testing.allocator, body.written(), &schema);
    defer r.deinit();
    try testing.expect(r.ok());
    try testing.expect(reportBytes(&r) < 256 * 1024);
}

test "an enum error past the cap does not join the allow-list (sweep V-2)" {
    const allowed = comptime blk: {
        @setEvalBranchQuota(100_000);
        var a: [100][]const u8 = undefined;
        for (&a, 0..) |*x, i| x.* = std.fmt.comptimePrint("allowed-value-{d:0>4}", .{i});
        break :blk a;
    };
    var strings: std.Io.Writer.Allocating = .init(testing.allocator);
    defer strings.deinit();
    var numbers: std.Io.Writer.Allocating = .init(testing.allocator);
    defer numbers.deinit();
    try strings.writer.writeAll("{\"xs\":[");
    try numbers.writer.writeAll("{\"xs\":[");
    for (0..5000) |i| {
        try strings.writer.writeAll(if (i == 0) "\"zz\"" else ",\"zz\"");
        try numbers.writer.writeAll(if (i == 0) "7" else ",7");
    }
    try strings.writer.writeAll("]}");
    try numbers.writer.writeAll("]}");

    // Each join is ~2 KB; 5000 of them are 10 MB, the one that is kept is not.
    const limits: Limits = .{ .max_errors = 1 };
    const kinds = [_]Kind{ .string, .int, .any };
    for (kinds) |k| {
        const item: Rule = .{ .field = "", .kind = k, .one_of = &allowed };
        const schema = [_]Rule{.{ .field = "xs", .kind = .array, .items = &item }};
        const body = if (k == .string) strings.written() else numbers.written();
        var r = try validateJsonLimited(testing.allocator, body, &schema, limits);
        defer r.deinit();
        try testing.expectEqual(@as(usize, 1), r.errors.len);
        try testing.expectEqualStrings("enum", r.errors[0].code);
        try testing.expect(reportBytes(&r) < 256 * 1024);
    }
}

test "unique: the hash scratch is not kept in the report (sweep V-3)" {
    const schema = [_]Rule{.{ .field = "xs", .kind = .array, .unique = true }};
    var body: std.Io.Writer.Allocating = .init(testing.allocator);
    defer body.deinit();
    try body.writer.writeAll("{\"xs\":[");
    for (0..5000) |i| try body.writer.print("{s}{{\"a\":{d}}}", .{ if (i == 0) "" else ",", i });
    try body.writer.writeAll("]}");

    // 5000 hashed objects: a 32-byte sort entry and a member list each, 240 KB.
    var r = try validateJson(testing.allocator, body.written(), &schema);
    defer r.deinit();
    try testing.expect(r.ok());
    try testing.expect(reportBytes(&r) < 32 * 1024);
}

const cyclic_items: Rule = .{ .field = "", .kind = .array, .items = &cyclic_items };
const cyclic_fields: [1]Rule = .{.{ .field = "next", .kind = .object, .fields = &cyclic_fields }};

test "exporting a rule graph that loops back on itself is a $ref to its own definition (sweep V-4)" {
    var w: std.Io.Writer.Allocating = .init(testing.allocator);
    defer w.deinit();
    try writeJsonSchemaRoot(&cyclic_items, &w.writer);
    try testing.expectEqualStrings(
        \\{"$ref":"#/$defs/rule1","$defs":{"rule1":{"type":"array","items":{"$ref":"#/$defs/rule1"}}}}
    , w.written());

    var w2: std.Io.Writer.Allocating = .init(testing.allocator);
    defer w2.deinit();
    try writeJsonSchema(&cyclic_fields, &w2.writer);
    try testing.expectEqualStrings(
        \\{"type":"object","properties":{"next":{"$ref":"#/$defs/rule1"}},"$defs":{"rule1":{"type":"object","properties":{"next":{"$ref":"#/$defs/rule1"}}}}}
    , w2.written());

    // A rule set nested within the limit is written whole.
    const leaf: Rule = .{ .field = "", .kind = .string };
    const mid: Rule = .{ .field = "", .kind = .array, .items = &leaf };
    var w3: std.Io.Writer.Allocating = .init(testing.allocator);
    defer w3.deinit();
    try writeJsonSchemaRoot(&mid, &w3.writer);
    try testing.expect(std.mem.find(u8, w3.written(), "x-truncated") == null);
}

/// A rule set of two fields that both share the set one level down: `k` + 1
/// levels, 2^(k+2) - 2 rules when every path is written out.
fn sharedRuleSet(comptime k: usize) []const Rule {
    return &struct {
        const v: [2]Rule = if (k == 0)
            .{ .{ .field = "a", .kind = .string }, .{ .field = "b", .kind = .string } }
        else
            .{ .{ .field = "a", .kind = .object, .fields = sharedRuleSet(k - 1) }, .{ .field = "b", .kind = .object, .fields = sharedRuleSet(k - 1) } };
    }.v;
}

fn exportSharedLen(comptime k: usize) !usize {
    var w: std.Io.Writer.Allocating = .init(testing.allocator);
    defer w.deinit();
    try writeJsonSchema(sharedRuleSet(k), &w.writer);
    try testing.expect(std.mem.find(u8, w.written(), "x-truncated") == null);
    return w.written().len;
}

test "exporting a rule graph that shares sub-rules writes each shared rule once, under $defs (sweep GJ F1)" {
    // Two levels: the leaves are shared but have no children, stay inline.
    var w0: std.Io.Writer.Allocating = .init(testing.allocator);
    defer w0.deinit();
    try writeJsonSchema(sharedRuleSet(1), &w0.writer);
    try testing.expectEqualStrings(
        \\{"type":"object","properties":{"a":{"type":"object","properties":{"a":{"type":"string"},"b":{"type":"string"}}},"b":{"type":"object","properties":{"a":{"type":"string"},"b":{"type":"string"}}}}}
    , w0.written());

    // Three levels: the middle level is reached twice, written once each.
    var w1: std.Io.Writer.Allocating = .init(testing.allocator);
    defer w1.deinit();
    try writeJsonSchema(sharedRuleSet(2), &w1.writer);
    try testing.expectEqualStrings(
        \\{"type":"object","properties":{"a":{"type":"object","properties":{"a":{"$ref":"#/$defs/rule1"},"b":{"$ref":"#/$defs/rule2"}}},"b":{"type":"object","properties":{"a":{"$ref":"#/$defs/rule1"},"b":{"$ref":"#/$defs/rule2"}}}},"$defs":{"rule1":{"type":"object","properties":{"a":{"type":"string"},"b":{"type":"string"}}},"rule2":{"type":"object","properties":{"a":{"type":"string"},"b":{"type":"string"}}}}}
    , w1.written());

    // Sharing depth 20 was 2^22 - 2 rules inlined (cut at max_schema_rules,
    // megabytes); now the size grows with the depth, not with 2^depth.
    const l5 = try exportSharedLen(5);
    const l10 = try exportSharedLen(10);
    const l20 = try exportSharedLen(20);
    try testing.expect(l20 < 3 * l10);
    try testing.expect(l10 < 3 * l5);
    try testing.expect(l20 < 8 * 1024);
}

test "more distinct rules than the scan table tracks are written inline, none lost" {
    const n = scan_cap + 76;
    const set = comptime blk: {
        @setEvalBranchQuota(2_000_000);
        var rules: [n]Rule = undefined;
        for (0..n) |i| rules[i] = .{
            .field = std.fmt.comptimePrint("f{d}", .{i}),
            .kind = .object,
            .fields = &.{.{ .field = "x", .kind = .int }},
        };
        break :blk rules;
    };
    var w: std.Io.Writer.Allocating = .init(testing.allocator);
    defer w.deinit();
    try writeJsonSchema(&set, &w.writer);
    try testing.expect(std.mem.find(u8, w.written(), "\"f1099\":{\"type\":\"object\"") != null);
    try testing.expect(std.mem.find(u8, w.written(), "x-truncated") == null);
    try testing.expect(std.mem.find(u8, w.written(), "$defs") == null);
}

const SharedDeep = struct { x: i64 };
const SharedInner = struct { c: SharedDeep, d: SharedDeep };
const SharedTyped = struct { a: SharedInner, b: SharedInner };
const SharedTypedExtra = struct {
    a: SharedInner,
    b: SharedInner,
    const shared_item: Rule = .{ .field = "", .kind = .object, .fields = &.{.{ .field = "k", .kind = .int }} };
    pub const validate_rules: []const Rule = &.{
        .{ .field = "p", .kind = .array, .items = &shared_item },
        .{ .field = "q", .kind = .array, .items = &shared_item },
    };
};

fn expectSharedDefsOnce(comptime T: type, defs: usize, refs: usize) !void {
    var w: std.Io.Writer.Allocating = .init(testing.allocator);
    defer w.deinit();
    try writeJsonSchemaFor(T, &w.writer);
    const out = w.written();
    try testing.expectEqual(@as(usize, 1), std.mem.count(u8, out, "\"$defs\":{"));
    try testing.expectEqual(defs, std.mem.count(u8, out, "\"rule"));
    try testing.expectEqual(refs, std.mem.count(u8, out, "\"$ref\":\"#/$defs/rule"));
    try testing.expect(std.mem.find(u8, out, "x-truncated") == null);
    // The `$defs` member is on the root object, the last member of it.
    try testing.expect(std.mem.find(u8, out, "\"$defs\":{") != null);
    try testing.expect(out[out.len - 2] == '}' and out[out.len - 1] == '}');
}

test "writeJsonSchemaFor: shared sub-rules go under the root's $defs (struct, struct + validate_rules, array root)" {
    // `SharedInner`'s two fields are each reached from `a` and from `b`.
    try expectSharedDefsOnce(SharedTyped, 2, 4);
    try expectSharedDefsOnce([]const SharedTyped, 2, 4);
    // validate_rules: `shared_item` reached from `p` and `q`; the derived
    // set shares `c` and `d` as above. 3 definitions, the root object is the
    // `allOf` holder.
    try expectSharedDefsOnce(SharedTypedExtra, 3, 6);
}

fn sharedBlock(comptime k: usize) []const Rule {
    return &struct {
        const v: [50]Rule = blk: {
            @setEvalBranchQuota(100_000);
            var rules: [50]Rule = undefined;
            for (0..50) |j| rules[j] = .{
                .field = std.fmt.comptimePrint("g{d}_{d}", .{ k, j }),
                .kind = .object,
                .fields = &.{.{ .field = "x", .kind = .int }},
            };
            break :blk rules;
        };
    }.v;
}

test "sharing past the scan table: tracked shared rules are definitions, the rest is bounded" {
    // 400 distinct non-leaf rules in 8 separate arrays (so their addresses
    // are not one arithmetic progression, which a multiplicative hash spreads
    // without a single collision), each reached from both of two parents,
    // among 2048 table slots: the lookup must find each after a collision.
    const outer = comptime blk: {
        @setEvalBranchQuota(2_000_000);
        var rules: [16]Rule = undefined;
        for (0..8) |i| {
            const block = sharedBlock(i);
            rules[2 * i] = .{ .field = std.fmt.comptimePrint("a{d}", .{i}), .kind = .object, .fields = block };
            rules[2 * i + 1] = .{ .field = std.fmt.comptimePrint("b{d}", .{i}), .kind = .object, .fields = block };
        }
        break :blk rules;
    };
    // The table really probes: two rules whose home slot is the same. More
    // than `scan_slots` distinct rules cannot all have distinct home slots
    // (pigeonhole), whatever addresses the linker gave them, so a pair exists.
    const pool = try testing.allocator.alloc(Rule, scan_slots + 1);
    defer testing.allocator.free(pool);
    for (pool) |*r| r.* = .{ .field = "x", .kind = .string };
    var first_of: [scan_slots]?usize = @splat(null);
    var pair: [2]usize = undefined;
    for (pool, 0..) |*r, i| {
        const h = Export.hashSlot(r);
        if (first_of[h]) |j| {
            pair = .{ j, i };
            break;
        }
        first_of[h] = i;
    } else return error.TestUnexpectedResult;
    var probe: Export = .{ .s = undefined };
    const ra = &pool[pair[0]];
    const rb = &pool[pair[1]];
    probe.scanRule(ra, 0);
    probe.scanRule(rb, 0);
    probe.scanRule(ra, 0);
    probe.scanRule(rb, 0);
    try testing.expectEqual(@as(usize, 2), probe.n);
    try testing.expectEqual(@as(?usize, 0), probe.find(ra));
    try testing.expectEqual(@as(?usize, 1), probe.find(rb)); // found after the collision
    try testing.expectEqual(@as(u16, 2), probe.refs[0]);
    try testing.expectEqual(@as(u16, 2), probe.refs[1]); // the second sighting hit the entry, did not add one
    try testing.expect(probe.slots[Export.hashSlot(rb)] != 2); // rb sits off its home slot
    try testing.expectEqual(@as(?usize, null), probe.find(&pool[(pair[1] + 1) % pool.len]));

    var w: std.Io.Writer.Allocating = .init(testing.allocator);
    defer w.deinit();
    try writeJsonSchema(&outer, &w.writer);
    try testing.expectEqual(@as(usize, 400), std.mem.count(u8, w.written(), "\"rule"));
    try testing.expectEqual(@as(usize, 800), std.mem.count(u8, w.written(), "\"$ref\":\"#/$defs/rule"));

    // 1100 distinct rules fill the table; a graph with sharing at every level
    // behind them is untracked, so it is scanned and written per path -- the
    // scan budget and the rule budget stop it.
    const big = comptime blk: {
        @setEvalBranchQuota(2_000_000);
        var rules: [scan_cap + 77]Rule = undefined;
        for (0..scan_cap + 76) |i| rules[i] = .{
            .field = std.fmt.comptimePrint("p{d}", .{i}),
            .kind = .string,
        };
        rules[scan_cap + 76] = .{ .field = "s", .kind = .object, .fields = sharedRuleSet(30) };
        break :blk rules;
    };
    var w2: std.Io.Writer.Allocating = .init(testing.allocator);
    defer w2.deinit();
    try writeJsonSchema(&big, &w2.writer);
    try testing.expect(std.mem.find(u8, w2.written(), "rule graph too large to export") != null);
    try testing.expect(w2.written().len < 8 * 1024 * 1024);
}

test "a shared rule without children stays inline: empty fields, an array without items" {
    const empty: Rule = .{ .field = "", .kind = .object, .fields = &.{} };
    const bare: Rule = .{ .field = "", .kind = .array };
    const rules = [_]Rule{
        .{ .field = "p", .kind = .array, .items = &empty },
        .{ .field = "q", .kind = .array, .items = &empty },
        .{ .field = "r", .kind = .array, .items = &bare },
        .{ .field = "t", .kind = .array, .items = &bare },
    };
    var w: std.Io.Writer.Allocating = .init(testing.allocator);
    defer w.deinit();
    try writeJsonSchema(&rules, &w.writer);
    try testing.expect(std.mem.find(u8, w.written(), "$") == null);
}

test "a shared rule behind omit_empty, an array item and an any_of alternative is one definition each" {
    const item: Rule = .{ .field = "", .kind = .object, .fields = &.{.{ .field = "x", .kind = .int, .required = true }} };
    const alt: Rule = .{ .field = "", .kind = .array, .items = &item };
    const rules = [_]Rule{
        .{ .field = "p", .kind = .array, .items = &item },
        .{ .field = "q", .kind = .array, .items = &item, .omit_empty = true },
        .{ .field = "r", .any_of = &.{ alt, alt } },
    };
    var w: std.Io.Writer.Allocating = .init(testing.allocator);
    defer w.deinit();
    try writeJsonSchema(&rules, &w.writer);
    const out = w.written();
    // `item` is reached by pointer from p, q and both alternatives: one definition.
    try testing.expect(std.mem.find(u8, out, "\"x-truncated\"") == null);
    try testing.expectEqual(@as(usize, 1), std.mem.count(u8, out, "\"rule1\":{"));
    try testing.expect(std.mem.find(u8, out, "\"rule3\":{") == null);
    try testing.expectEqual(@as(usize, 1), std.mem.count(u8, out, "\"required\":[\"x\"]"));
}

test "a float-spelled integer at the edge of a wide int is refused, not decoded by std's panic (sweep V-5)" {
    const arena_t = std.heap.ArenaAllocator;
    // i64: 2^63-1024 is the largest f64 below 2^63; 2^63 used to panic.
    const I = struct { n: i64 };
    inline for (.{
        .{ "{\"n\":9.223372036854774784e18}", true },
        .{ "{\"n\":9.223372036854775808e18}", false },
        .{ "{\"n\":-9.223372036854775808e18}", true },
        .{ "{\"n\":-9.223372036854777856e18}", false },
        .{ "{\"n\":9223372036854775807}", true },
    }) |c| {
        var r = try parseInto(I, testing.allocator, c[0]);
        defer r.deinit();
        try testing.expectEqual(c[1], r == .ok);
        var ar = arena_t.init(testing.allocator);
        defer ar.deinit();
        const l = try parseIntoLeaky(I, ar.allocator(), c[0], .{});
        try testing.expectEqual(c[1], l == .ok);
    }
    const U = struct { n: u64 };
    inline for (.{
        .{ "{\"n\":1.8446744073709549568e19}", true },
        .{ "{\"n\":1.8446744073709551616e19}", false },
        .{ "{\"n\":18446744073709551615}", true },
    }) |c| {
        var r = try parseInto(U, testing.allocator, c[0]);
        defer r.deinit();
        try testing.expectEqual(c[1], r == .ok);
        var ar = arena_t.init(testing.allocator);
        defer ar.deinit();
        const l = try parseIntoLeaky(U, ar.allocator(), c[0], .{});
        try testing.expectEqual(c[1], l == .ok);
    }
    // 128 bits: both entry points agree; below 2^127 decodes, from there on it is refused.
    // u113..u126 bound at 2^N, not 2^127 (review GJ F2).
    const V = struct { n: u120 };
    inline for (.{
        .{ "{\"n\":1.329227995784915872903807060280344576e36}", false }, // 2^120
        .{ "{\"n\":1.3292279957849157e36}", true }, // largest f64 below 2^120
    }) |c| {
        var r = try parseInto(V, testing.allocator, c[0]);
        defer r.deinit();
        try testing.expectEqual(c[1], r == .ok);
        var ar = arena_t.init(testing.allocator);
        defer ar.deinit();
        const l = try parseIntoLeaky(V, ar.allocator(), c[0], .{});
        try testing.expectEqual(c[1], l == .ok);
    }
    const W = struct { n: u128, m: ?[]const i128 = null };
    inline for (.{
        .{ "{\"n\":1e38}", true },
        .{ "{\"n\":2e38}", false },
        .{ "{\"n\":340282366920938463463374607431768211455}", true },
        .{ "{\"n\":1,\"m\":[1.7014118346046923e38]}", false },
        .{ "{\"n\":1,\"m\":[-1.7014118346046923e38]}", true },
    }) |c| {
        var r = try parseInto(W, testing.allocator, c[0]);
        defer r.deinit();
        try testing.expectEqual(c[1], r == .ok);
        var ar = arena_t.init(testing.allocator);
        defer ar.deinit();
        const l = try parseIntoLeaky(W, ar.allocator(), c[0], .{});
        try testing.expectEqual(c[1], l == .ok);
    }
}

// ── the rule vocabulary ───────────────────────────────────────

test "gt, lt: exclusive bounds, inclusive ones beside them, codes and params" {
    const schema = [_]Rule{.{ .field = "n", .kind = .int, .gt = 5, .lt = 7 }};
    try expectBoth("{\"n\":6}", &schema, &.{});
    try expectBoth("{\"n\":5}", &schema, &.{.{ "n", "greater_than" }});
    try expectBoth("{\"n\":7}", &schema, &.{.{ "n", "less_than" }});
    const f = [_]Rule{.{ .field = "n", .kind = .float, .gt = 2.5 }};
    try expectBoth("{\"n\":2.5}", &f, &.{.{ "n", "greater_than" }});
    try expectBoth("{\"n\":2.5000001}", &f, &.{});
    // Past 2^53 an integer is held to the bound exactly, as for `min`/`max`.
    const big = [_]Rule{.{ .field = "n", .kind = .int, .lt = 9007199254740992 }};
    try expectBoth("{\"n\":9007199254740992}", &big, &.{.{ "n", "less_than" }});
    try expectBoth("{\"n\":9007199254740993}", &big, &.{.{ "n", "less_than" }});
    try expectBoth("{\"n\":9007199254740991}", &big, &.{});
    // A NaN from a query fails an exclusive bound too.
    const q = [_]Rule{.{ .field = "x", .kind = .float, .gt = 0 }};
    var r = try validateQuery(testing.allocator, "x=nan", &q);
    defer r.deinit();
    try expectError(&r, "x", "greater_than");
    try testing.expectEqualStrings("0", r.errors[0].param);
    // `.any` holds a number to them and has nothing to say to a string.
    const any = [_]Rule{.{ .field = "n", .gt = 0 }};
    try expectBoth("{\"n\":\"x\"}", &any, &.{});
    try expectBoth("{\"n\":0}", &any, &.{.{ "n", "greater_than" }});
}

test "none_of: strings by text, numbers by value, non-strings left alone under any" {
    const s1 = [_]Rule{.{ .field = "c", .kind = .string, .none_of = &.{ "red", "green" } }};
    try expectBoth("{\"c\":\"blue\"}", &s1, &.{});
    try expectBoth("{\"c\":\"Red\"}", &s1, &.{});
    try expectBoth("{\"c\":\"red\"}", &s1, &.{.{ "c", "not_allowed" }});
    const n = [_]Rule{.{ .field = "n", .kind = .int, .none_of = &.{ "5", "1e1", "x" } }};
    try expectBoth("{\"n\":5.0}", &n, &.{.{ "n", "not_allowed" }});
    try expectBoth("{\"n\":10}", &n, &.{.{ "n", "not_allowed" }});
    try expectBoth("{\"n\":6}", &n, &.{});
    const any = [_]Rule{.{ .field = "c", .none_of = &.{"1"} }};
    try expectBoth("{\"c\":\"1\"}", &any, &.{.{ "c", "not_allowed" }});
    try expectBoth("{\"c\":1}", &any, &.{});
    var r = try validateJson(testing.allocator, "{\"c\":\"red\"}", &s1);
    defer r.deinit();
    try testing.expectEqualStrings("red, green", r.errors[0].param);
}

test "ignore_case: one_of and none_of fold as strings.EqualFold, pattern does not" {
    const one = [_]Rule{.{ .field = "c", .kind = .string, .one_of = &.{"Kelvin"}, .ignore_case = true }};
    try expectBoth("{\"c\":\"kELVIN\"}", &one, &.{});
    try expectBoth("{\"c\":\"\u{212A}elvin\"}", &one, &.{}); // U+212A KELVIN SIGN folds to k
    try expectBoth("{\"c\":\"Kelvi\"}", &one, &.{.{ "c", "enum" }});
    try expectBoth("{\"c\":\"Kelvins\"}", &one, &.{.{ "c", "enum" }});
    const none = [_]Rule{.{ .field = "c", .kind = .string, .none_of = &.{"σ"}, .ignore_case = true }};
    try expectBoth("{\"c\":\"Σ\"}", &none, &.{.{ "c", "not_allowed" }});
    try expectBoth("{\"c\":\"ς\"}", &none, &.{.{ "c", "not_allowed" }});
    try expectBoth("{\"c\":\"s\"}", &none, &.{});
    const lit = [_]Rule{.{ .field = "c", .kind = .string, .ignore_case = true, .pattern = .{ .literal = "a" } }};
    try expectBoth("{\"c\":\"A\"}", &lit, &.{.{ "c", "string_pattern_mismatch" }});
    // Not UTF-8: equal only byte for byte.
    try testing.expect(!equalFold("\xff", "\xfe"));
    try testing.expect(equalFold("\xff", "\xff"));
    try testing.expect(!equalFold("a\xff", "A\xff"));
    // The ASCII fast path and the table agree on the only non-ASCII members of ASCII orbits.
    try testing.expectEqual(foldCanonical('s'), foldCanonical(0x17F));
    try testing.expectEqual(foldCanonical('k'), foldCanonical(0x212A));
    try testing.expectEqual(@as(u21, 'S'), foldCanonical(0x17F));
    // A code point of a stride-2 run's gap is its own canonical form.
    try testing.expectEqual(@as(u21, 0x100), foldCanonical(0x101));
    try testing.expectEqual(@as(u21, 0x100), foldCanonical(0x100));
}

test "mutation run 2026-11-05: what the survivors asked for" {
    // omit_empty does not take `{}` (only omit_zero does).
    const oe = [_]Rule{.{ .field = "o", .kind = .object, .omit_empty = true, .fields = &.{.{ .field = "x", .kind = .int, .required = true }} }};
    try expectBoth("{\"o\":{}}", &oe, &.{.{ "o.x", "missing" }});
    // An override touches only its own rule's errors, not an earlier rule's at the same path.
    const two = [_]Rule{ .{ .field = "v", .kind = .int, .min = 5 }, .{ .field = "v", .kind = .int, .max = 0, .code = "bad" } };
    try expectBoth("{\"v\":3}", &two, &.{ .{ "v", "greater_than_equal" }, .{ "v", "bad" } });
    // `lt` fails a NaN.
    const qlt = [_]Rule{.{ .field = "x", .kind = .float, .lt = 0 }};
    var rl = try validateQuery(testing.allocator, "x=nan", &qlt);
    defer rl.deinit();
    try expectError(&rl, "x", "less_than");
    // `omit_zero` alone skips an empty query value.
    const qz = [_]Rule{.{ .field = "age", .kind = .int, .omit_zero = true, .min = 18 }};
    var rz = try validateQuery(testing.allocator, "age=", &qz);
    defer rz.deinit();
    try testing.expect(rz.ok());
    // `ignore_case` means nothing to numbers: the export keeps the `enum`.
    const num = [_]Rule{.{ .field = "n", .kind = .int, .one_of = &.{ "1", "2" }, .ignore_case = true }};
    var o: std.Io.Writer.Allocating = .init(testing.allocator);
    defer o.deinit();
    try writeJsonSchema(&num, &o.writer);
    try testing.expect(std.mem.find(u8, o.written(), "x-oneOfIgnoreCase") == null);
    try testing.expect(std.mem.find(u8, o.written(), "\"enum\"") != null);
    // The ASCII arm's ends, and a truncated sequence at the end of either side.
    try testing.expect(equalFold("zebra", "ZEBRA"));
    try testing.expect(equalFold("Aa", "aA"));
    try testing.expect(!equalFold("{", "["));
    try testing.expect(!equalFold("\xe2", "\xe2\x82"));
    try testing.expect(!equalFold("a\xe2", "A\xe2\x82"));
    try testing.expect(!equalFold("ab", "a"));
}

test "the fold table is sorted and disjoint, as foldCanonical's search needs" {
    var last: u21 = 0;
    for (case_tables.fold_to_canonical, 0..) |f, i| {
        if (i != 0) try testing.expect(f.lo > last);
        try testing.expect(f.hi >= f.lo and f.stride >= 1);
        try testing.expect((f.hi - f.lo) % f.stride == 0);
        try testing.expectEqual(@as(i32, f.lo) + f.delta, @as(i32, foldCanonical(f.lo)));
        last = f.hi;
    }
}

test "patterns: the new shapes, code points in sets, several at once" {
    const code = "string_pattern_mismatch";
    const cases = [_]struct { Pattern, []const u8, bool }{
        .{ .{ .contains = "a.b" }, "xa.by", true },
        .{ .{ .contains = "a.b" }, "axb", false },
        .{ .{ .contains = "" }, "", true },
        .{ .{ .contains_any = "x\xc3\xa9" }, "aé", true },
        .{ .{ .contains_any = "x\xc3\xa9" }, "e", false },
        // é is C3 A9, â is C3 A2: a set is code points, not bytes.
        .{ .{ .contains_any = "é" }, "â", false },
        .{ .{ .contains_any = "" }, "a", false },
        .{ .{ .excludes = "ab" }, "xaby", false },
        .{ .{ .excludes = "ab" }, "ba", true },
        .{ .{ .excludes = "" }, "a", false },
        .{ .{ .excludes_any = "é" }, "â", true },
        .{ .{ .excludes_any = "é" }, "aé", false },
        .{ .{ .excludes_any = "" }, "a", true },
        .{ .{ .not_prefix = "ab" }, "abc", false },
        .{ .{ .not_prefix = "ab" }, "cab", true },
        .{ .{ .not_prefix = "ab" }, "ab", false },
        .{ .{ .not_suffix = "ab" }, "cab", false },
        .{ .{ .not_suffix = "ab" }, "abc", true },
    };
    for (cases) |c| {
        const schema = [_]Rule{.{ .field = "s", .kind = .string, .pattern = c[0] }};
        var buf: [64]u8 = undefined;
        const body = try std.mem.print(&buf, "{{\"s\":\"{s}\"}}", .{c[1]});
        try expectBoth(body, &schema, if (c[2]) &.{} else &.{.{ "s", code }});
    }
    // A string that is not UTF-8 fails both set shapes: fail closed, never "no char found".
    var b = Builder.init(testing.allocator);
    defer b.abort();
    try checkPattern(&b, "s", "\xff", .{ .excludes_any = "a" });
    try checkPattern(&b, "s", "\xff", .{ .contains_any = "a" });
    try testing.expectEqual(@as(usize, 2), b.list.items.len);

    const several = [_]Rule{.{ .field = "s", .kind = .string, .pattern = .{ .prefix = "x" }, .patterns = &.{ .{ .suffix = "y" }, .{ .excludes = "z" } } }};
    try expectBoth("{\"s\":\"xay\"}", &several, &.{});
    try expectBoth("{\"s\":\"azb\"}", &several, &.{ .{ "s", code }, .{ "s", code }, .{ "s", code } });
    // A `literal` among `patterns` refuses a non-string under `.any`, as `pattern` does.
    const lit = [_]Rule{.{ .field = "s", .patterns = &.{.{ .literal = "x" }} }};
    try expectBoth("{\"s\":1}", &lit, &.{.{ "s", code }});
    try expectBoth("{\"s\":[]}", &lit, &.{.{ "s", code }});
    try expectBoth("{\"s\":\"x\"}", &lit, &.{});
}

test "omit_empty, omit_zero: which values are empty for which kind" {
    const str = [_]Rule{.{ .field = "s", .kind = .string, .omit_empty = true, .min_len = 3, .format = .email }};
    try expectBoth("{\"s\":\"\"}", &str, &.{});
    try expectBoth("{\"s\":null}", &str, &.{});
    try expectBoth("{\"s\":0}", &str, &.{.{ "s", "string_type" }});
    try expectBoth("{\"s\":\"ab\"}", &str, &.{ .{ "s", "string_too_short" }, .{ "s", "format" } });
    const int = [_]Rule{.{ .field = "n", .kind = .int, .omit_empty = true, .min = 5 }};
    try expectBoth("{\"n\":0}", &int, &.{});
    try expectBoth("{\"n\":0.0}", &int, &.{});
    try expectBoth("{\"n\":1}", &int, &.{.{ "n", "greater_than_equal" }});
    try expectBoth("{\"n\":\"\"}", &int, &.{.{ "n", "int_type" }});
    try expectBoth("{\"n\":false}", &int, &.{.{ "n", "int_type" }});
    const boolean = [_]Rule{.{ .field = "b", .kind = .bool, .omit_empty = true, .custom = .{ .check = alwaysFalse } }};
    try expectBoth("{\"b\":false}", &boolean, &.{});
    try expectBoth("{\"b\":true}", &boolean, &.{.{ "b", "custom" }});
    const arr = [_]Rule{.{ .field = "a", .kind = .array, .omit_empty = true, .min_len = 2 }};
    try expectBoth("{\"a\":[]}", &arr, &.{.{ "a", "too_short" }});
    try expectBoth("{\"a\":null}", &arr, &.{});
    const arr0 = [_]Rule{.{ .field = "a", .kind = .array, .omit_zero = true, .min_len = 2 }};
    try expectBoth("{\"a\":[]}", &arr0, &.{});
    try expectBoth("{\"a\":[1]}", &arr0, &.{.{ "a", "too_short" }});
    try expectBoth("{\"a\":{}}", &arr0, &.{.{ "a", "array_type" }});
    const obj0 = [_]Rule{.{ .field = "o", .kind = .object, .omit_zero = true, .fields = &.{.{ .field = "x", .required = true }} }};
    try expectBoth("{\"o\":{}}", &obj0, &.{});
    try expectBoth("{\"o\":{\"y\":1}}", &obj0, &.{.{ "o.x", "missing" }});
    const any0 = [_]Rule{.{ .field = "v", .omit_zero = true, .one_of = &.{"a"} }};
    for ([_][]const u8{ "{\"v\":\"\"}", "{\"v\":0}", "{\"v\":false}", "{\"v\":[]}", "{\"v\":{}}", "{\"v\":null}", "{\"v\":\"a\"}" }) |d|
        try expectBoth(d, &any0, &.{});
    try expectBoth("{\"v\":1}", &any0, &.{.{ "v", "enum" }});
    // `required` is about the key, and an empty value is present.
    const req = [_]Rule{.{ .field = "s", .kind = .string, .required = true, .omit_empty = true, .min_len = 1 }};
    try expectBoth("{\"s\":\"\"}", &req, &.{});
    try expectBoth("{}", &req, &.{.{ "s", "missing" }});
    // `cross` still runs.
    const crossed = [_]Rule{ .{ .field = "a", .kind = .string, .omit_empty = true, .cross = &.{.{ .op = .eq_field, .other = "b" }} }, .{ .field = "b", .kind = .string } };
    try expectBoth("{\"a\":\"\",\"b\":\"x\"}", &crossed, &.{.{ "a", "field_mismatch" }});
    // Query and path: the empty text is empty whatever the kind.
    const q = [_]Rule{.{ .field = "age", .kind = .int, .omit_empty = true, .min = 18 }};
    var r0 = try validateQuery(testing.allocator, "age=", &q);
    defer r0.deinit();
    try testing.expect(r0.ok());
    var r1 = try validateQuery(testing.allocator, "age=x", &q);
    defer r1.deinit();
    try expectError(&r1, "age", "int_parsing");
    var r2 = try validateQuery(testing.allocator, "age=0", &q);
    defer r2.deinit();
    try testing.expect(r2.ok());
    const p0 = [_]Rule{.{ .field = "age", .kind = .int, .min = 18 }};
    var r3 = try validateQuery(testing.allocator, "age=", &p0);
    defer r3.deinit();
    try expectError(&r3, "age", "int_parsing");
}

fn alwaysFalse(_: ?*anyopaque, _: Value) bool {
    return false;
}

test "any_of: one error whatever the alternatives said, containers on every path" {
    const v = [_]Rule{.{ .field = "v", .any_of = &.{ .{ .field = "", .kind = .int, .min = 0 }, .{ .field = "", .kind = .string, .min_len = 2 } } }};
    try expectBoth("{\"v\":1}", &v, &.{});
    try expectBoth("{\"v\":\"ab\"}", &v, &.{});
    try expectBoth("{\"v\":-1}", &v, &.{.{ "v", "any_of" }});
    try expectBoth("{\"v\":null}", &v, &.{.{ "v", "any_of" }});
    try expectBoth("{\"v\":[]}", &v, &.{.{ "v", "any_of" }});
    try expectBoth("{}", &v, &.{});
    const shapes = [_]Rule{.{ .field = "v", .any_of = &.{
        .{ .field = "", .kind = .object, .fields = &.{.{ .field = "x", .kind = .int, .required = true }} },
        .{ .field = "", .kind = .array, .min_len = 1, .items = &.{ .field = "", .kind = .string } },
    } }};
    try expectBoth("{\"v\":{\"x\":1}}", &shapes, &.{});
    try expectBoth("{\"v\":{\"x\":\"s\"}}", &shapes, &.{.{ "v", "any_of" }});
    try expectBoth("{\"v\":[\"a\"]}", &shapes, &.{});
    try expectBoth("{\"v\":[1]}", &shapes, &.{.{ "v", "any_of" }});
    try expectBoth("{\"v\":[]}", &shapes, &.{.{ "v", "any_of" }});
    // In array elements, at the right path; the rule's own constraints are checked too.
    const el = [_]Rule{.{ .field = "a", .kind = .array, .items = &.{ .field = "", .kind = .string, .max_len = 2, .any_of = &.{.{ .field = "", .kind = .string, .pattern = .{ .prefix = "x" } }} } }};
    try expectBoth("{\"a\":[\"xy\",\"ab\",\"xyz\"]}", &el, &.{ .{ "a[1]", "any_of" }, .{ "a[2]", "string_too_long" } });
    // `allow_null` answers first.
    const nullable = [_]Rule{.{ .field = "v", .kind = .string, .allow_null = true, .any_of = &.{.{ .field = "", .kind = .string, .min_len = 9 }} }};
    try expectBoth("{\"v\":null}", &nullable, &.{});
    // Nothing from an alternative reaches the report's arena or the caller's cap.
    var low = try validateJsonLimited(testing.allocator, "{\"v\":-1}", &v, .{ .max_errors = 1 });
    defer low.deinit();
    try testing.expectEqual(@as(usize, 1), low.errors.len);
    // Query: the alternatives see what the rule's kind coerced.
    const q = [_]Rule{.{ .field = "n", .kind = .int, .any_of = &.{.{ .field = "", .kind = .int, .gt = 5 }} }};
    var q1 = try validateQuery(testing.allocator, "n=6", &q);
    defer q1.deinit();
    try testing.expect(q1.ok());
    var q2 = try validateQuery(testing.allocator, "n=5", &q);
    defer q2.deinit();
    try expectError(&q2, "n", "any_of");
}

const any_loop: [2]Rule = .{
    .{ .field = "", .any_of = &any_loop },
    .{ .field = "", .any_of = &any_loop },
};
const any_self: [1]Rule = .{.{ .field = "", .any_of = &any_self }};
const any_recursive: Rule = .{ .field = "", .any_of = &.{
    .{ .field = "", .kind = .int },
    .{ .field = "", .kind = .array, .items = &any_recursive },
} };

test "any_of: a rule graph that loops ends in the error, a recursive shape works" {
    // Two alternatives that are themselves: 2^64 evaluations and a stack past
    // anything without the caps, an error with them.
    const loop = [_]Rule{.{ .field = "v", .any_of = &any_loop }};
    const low: Limits = .{ .max_any_of_steps = 1 << 14 };
    var t = try validateJsonLimited(testing.allocator, "{\"v\":1}", &loop, low);
    defer t.deinit();
    try expectError(&t, "v", "any_of");
    var st = try validateJsonStreaming(testing.allocator, "{\"v\":1}", &loop, low);
    defer st.deinit();
    try expectError(&st, "v", "any_of");
    // The depth cap alone: one alternative that is itself, far under the budget.
    const self = [_]Rule{.{ .field = "v", .any_of = any_self[0..1] }};
    try expectBoth("{\"v\":1}", &self, &.{.{ "v", "any_of" }});
    // JSON Schema has this shape, and it consumes the value on each level.
    const tree = [_]Rule{.{ .field = "v", .any_of = any_recursive.any_of }};
    try expectBoth("{\"v\":[1,[2,[3,[4,[5,[6,[7]]]]]]]}", &tree, &.{});
    try expectBoth("{\"v\":[1,[2,[3,[\"x\"]]]]}", &tree, &.{.{ "v", "any_of" }});
    // The export of the loop is a `$ref` to the shared alternatives.
    var out: std.Io.Writer.Allocating = .init(testing.allocator);
    defer out.deinit();
    try writeJsonSchema(&loop, &out.writer);
    try testing.expect(std.mem.find(u8, out.written(), "\"$ref\":\"#/$defs/rule") != null);
    try testing.expect(std.mem.find(u8, out.written(), "x-truncated") == null);
}

const any_two: Rule = .{ .field = "", .any_of = &.{
    .{ .field = "", .kind = .array, .items = &any_two },
    .{ .field = "", .kind = .array, .items = &any_two },
} };

test "any_of: the budget counts work, a hostile document is refused, a big valid one is not" {
    // `testing.allocator` costs microseconds per scratch arena: this one is about
    // the budget, and it runs 1.6 million evaluations.
    const gpa = std.heap.smp_allocator;
    // 400,000 scalars under two levels of alternatives, three tried for each.
    var body: std.ArrayList(u8) = .empty;
    defer body.deinit(gpa);
    try body.appendSlice(gpa, "{\"v\":[");
    for (0..40) |i| {
        if (i != 0) try body.append(gpa, ',');
        try body.append(gpa, '[');
        for (0..10_000) |j| {
            if (j != 0) try body.append(gpa, ',');
            try body.appendSlice(gpa, "true");
        }
        try body.append(gpa, ']');
    }
    try body.appendSlice(gpa, "]}");
    const scalars: Rule = .{ .field = "", .any_of = &.{ .{ .field = "", .kind = .int }, .{ .field = "", .kind = .string }, .{ .field = "", .kind = .bool } } };
    const big = [_]Rule{.{ .field = "v", .any_of = &.{.{ .field = "", .kind = .array, .items = &.{ .field = "", .kind = .array, .items = &scalars } }} }};
    var ok_tree = try validateJson(gpa, body.items, &big);
    defer ok_tree.deinit();
    try testing.expect(ok_tree.ok());
    var ok_stream = try validateJsonStreaming(gpa, body.items, &big, .{});
    defer ok_stream.deinit();
    try testing.expect(ok_stream.ok());
    // The same document, with a budget it does not fit: the limit is what decides.
    var tight = try validateJsonLimited(gpa, body.items, &big, .{ .max_any_of_steps = 100_000 });
    defer tight.deinit();
    try expectError(&tight, "v", "any_of");
    // Two alternatives of one recursive rule, a leaf neither accepts: 2^30 without
    // the budget, inside the default limits. The answer must still come, at the default.
    const hostile = "{\"v\":[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[\"x\"]]]]]]]]]]]]]]]]]]]]]]]]]]]]]]}";
    const two = [_]Rule{.{ .field = "v", .any_of = any_two.any_of }};
    var r = try validateJson(gpa, hostile, &two);
    defer r.deinit();
    try expectError(&r, "v", "any_of");
}

test "any_of: every allocation failure is an error, on both paths" {
    const schema = [_]Rule{.{ .field = "v", .any_of = &.{ .{ .field = "", .kind = .array, .min_len = 9 }, .{ .field = "", .kind = .array, .items = &.{ .field = "", .kind = .string, .min_len = 2 } } } }};
    const Check = struct {
        fn run(gpa: Allocator, body: []const u8, rules: []const Rule) !void {
            var t = try validateJson(gpa, body, rules);
            t.deinit();
            var s = try validateJsonStreaming(gpa, body, rules, .{});
            s.deinit();
        }
    };
    try testing.checkAllAllocationFailures(testing.allocator, Check.run, .{ "{\"v\":[\"a\",\"bb\"]}", @as([]const Rule, &schema) });
}

test "code, message: override at the rule's own path, on every reporting site" {
    const code = "bad";
    const msg = "Fix this";
    const all: Rule = .{ .field = "v", .kind = .string, .required = true, .min_len = 2, .code = code, .message = msg };
    const s = [_]Rule{all};
    try expectBoth("{\"v\":\"a\"}", &s, &.{.{ "v", code }}); // a constraint
    try expectBoth("{\"v\":1}", &s, &.{.{ "v", code }}); // the scalar type gate
    try expectBoth("{\"v\":[]}", &s, &.{.{ "v", code }}); // the container type gate
    try expectBoth("{}", &s, &.{.{ "v", code }}); // missing
    var r = try validateJson(testing.allocator, "{}", &s);
    defer r.deinit();
    try testing.expectEqualStrings(msg, r.errors[0].message);
    // Array bounds, reported at the container's end on the streaming path.
    const arr = [_]Rule{.{ .field = "a", .kind = .array, .min_len = 2, .code = code }};
    try expectBoth("{\"a\":[1]}", &arr, &.{.{ "a", code }});
    // `.any` meeting a container with a `one_of`.
    const any = [_]Rule{.{ .field = "c", .one_of = &.{"x"}, .code = code }};
    try expectBoth("{\"c\":[]}", &any, &.{.{ "c", code }});
    // Cross-field.
    const crossed = [_]Rule{ .{ .field = "a", .kind = .string, .code = code, .cross = &.{.{ .op = .eq_field, .other = "b" }} }, .{ .field = "b", .kind = .string } };
    try expectBoth("{\"a\":\"x\",\"b\":\"y\"}", &crossed, &.{.{ "a", code }});
    // A nested rule's error keeps its own code; the override is the parent's.
    const nested = [_]Rule{.{ .field = "o", .kind = .object, .code = code, .fields = &.{.{ .field = "x", .kind = .int }} }};
    try expectBoth("{\"o\":{\"x\":\"s\"}}", &nested, &.{.{ "o.x", "int_type" }});
    const items = [_]Rule{.{ .field = "a", .kind = .array, .code = code, .items = &.{ .field = "", .kind = .int } }};
    try expectBoth("{\"a\":[\"s\"]}", &items, &.{.{ "a[0]", "int_type" }});
    // Query and path: the coercion error and `missing`.
    const q = [_]Rule{.{ .field = "n", .kind = .int, .required = true, .code = code }};
    var q1 = try validateQuery(testing.allocator, "n=x", &q);
    defer q1.deinit();
    try expectError(&q1, "n", code);
    var q2 = try validateQuery(testing.allocator, "", &q);
    defer q2.deinit();
    try expectError(&q2, "n", code);
    const P = struct {
        pub fn get(_: @This(), _: []const u8) ?[]const u8 {
            return null;
        }
    };
    var p1 = try validateParams(testing.allocator, P{}, &q);
    defer p1.deinit();
    try expectError(&p1, "n", code);
    // The compiled typed path: a scalar, an array bound at the array's end, missing.
    const T = struct {
        n: u8 = 0,
        a: []const u8 = "",
        l: []const u32 = &.{},
        r: u8 = 0, // with no default the compiled path gives up on its absence
        pub const validate_rules: []const Rule = &.{
            .{ .field = "n", .kind = .int, .gt = 5, .code = code },
            .{ .field = "a", .kind = .string, .min_len = 2, .message = msg },
            .{ .field = "l", .kind = .array, .min_len = 2, .code = "l_bad" },
            .{ .field = "r", .kind = .int, .required = true, .code = "r_bad", .message = msg },
        };
    };
    try testing.expect(comptime compiles(T, rootActives(T)));
    const body = "{\"n\":1,\"a\":\"x\",\"l\":[1]}";
    try testing.expect(try expectCompiledAgrees(T, body, .{}) == .invalid);
    var ar = std.heap.ArenaAllocator.init(testing.allocator);
    defer ar.deinit();
    const out = try parseIntoLeaky(T, ar.allocator(), body, .{});
    try testing.expect(out == .invalid);
    const es = out.invalid.errors;
    const want = [_]struct { []const u8, []const u8, []const u8 }{
        .{ "n", code, "greater_than" },
        .{ "a", "string_too_short", "string_too_short" },
        .{ "l", "l_bad", "too_short" },
        .{ "r", "r_bad", "missing" },
    };
    try testing.expectEqual(want.len, es.len);
    for (want) |w| {
        const e = for (es) |*x| {
            if (std.mem.eql(u8, x.path, w[0])) break x;
        } else return error.TestExpectedEqual;
        try testing.expectEqualStrings(w[1], e.code);
        try testing.expectEqualStrings(w[2], e.actual_code);
    }
}

test "code, message: one failure stays one error across the derived rules and validate_rules" {
    const T = struct {
        n: u8,
        pub const validate_rules: []const Rule = &.{.{ .field = "n", .kind = .int, .required = true, .code = "bad", .message = "Mine" }};
    };
    const M = struct {
        n: u8,
        pub const validate_rules: []const Rule = &.{.{ .field = "n", .kind = .int, .message = "Mine" }};
    };
    inline for (.{ "{\"n\":\"x\"}", "{}" }, .{ "int_type", "missing" }) |body, base| {
        var t = try parseInto(T, testing.allocator, body);
        defer t.deinit();
        try testing.expect(t == .invalid);
        try testing.expectEqual(@as(usize, 1), t.invalid.errors.len);
        try testing.expectEqualStrings("bad", t.invalid.errors[0].code);
        try testing.expectEqualStrings("Mine", t.invalid.errors[0].message);
        try testing.expectEqualStrings(base, t.invalid.errors[0].actual_code);
        var ar = std.heap.ArenaAllocator.init(testing.allocator);
        defer ar.deinit();
        const l = try parseIntoLeaky(T, ar.allocator(), body, .{});
        try testing.expect(l == .invalid);
        try testing.expectEqual(@as(usize, 1), l.invalid.errors.len);
        try testing.expectEqualStrings("bad", l.invalid.errors[0].code);
    }
    // A message alone keeps the code and still wins over the derived rule's.
    var m = try parseInto(M, testing.allocator, "{\"n\":\"x\"}");
    defer m.deinit();
    try testing.expect(m == .invalid);
    try testing.expectEqual(@as(usize, 1), m.invalid.errors.len);
    try testing.expectEqualStrings("int_type", m.invalid.errors[0].code);
    try testing.expectEqualStrings("Mine", m.invalid.errors[0].message);
    // Different failures stay two.
    var b = Builder.init(testing.allocator);
    defer b.abort();
    try b.append("n", "int_type", "x");
    try b.append("n", "bad", "y");
    b.list.items[1].actual_code = "too_short";
    b.dedupeFrom(1);
    try testing.expectEqual(@as(usize, 2), b.list.items.len);
}

test "Error.param: what each constraint carries, and it stays off the wire" {
    const Case = struct { Rule, []const u8, []const u8 };
    const cases = [_]Case{
        .{ .{ .field = "v", .kind = .int, .min = 5 }, "{\"v\":1}", "5" },
        .{ .{ .field = "v", .kind = .float, .max = 2.5 }, "{\"v\":3}", "2.5" },
        .{ .{ .field = "v", .kind = .string, .min_len = 3 }, "{\"v\":\"a\"}", "3" },
        .{ .{ .field = "v", .kind = .string, .max_bytes = 1 }, "{\"v\":\"ab\"}", "1" },
        .{ .{ .field = "v", .kind = .array, .max_len = 0 }, "{\"v\":[1]}", "0" },
        .{ .{ .field = "v", .kind = .string, .one_of = &.{ "a", "b" } }, "{\"v\":\"c\"}", "a, b" },
        .{ .{ .field = "v", .kind = .string, .format = .date_time }, "{\"v\":\"c\"}", "date-time" },
        .{ .{ .field = "v", .kind = .string, .pattern = .{ .charset = "ab" } }, "{\"v\":\"c\"}", "ab" },
        .{ .{ .field = "v", .kind = .string, .pattern = .{ .prefix = "ab" } }, "{\"v\":\"c\"}", "ab" },
        .{ .{ .field = "v", .kind = .string, .pattern = .{ .not_suffix = "c" } }, "{\"v\":\"c\"}", "c" },
        .{ .{ .field = "v", .kind = .int }, "{\"v\":\"c\"}", "" },
        .{ .{ .field = "v", .kind = .string, .cross = &.{.{ .op = .eq_field, .other = "w" }} }, "{\"v\":\"c\"}", "w" },
    };
    for (&cases) |*c| {
        const rules: *const [1]Rule = &c[0];
        var t = try validateJson(testing.allocator, c[1], rules);
        defer t.deinit();
        var s = try validateJsonStreaming(testing.allocator, c[1], rules, .{});
        defer s.deinit();
        try testing.expectEqualStrings(c[2], t.errors[0].param);
        try testing.expectEqualStrings(c[2], s.errors[0].param);
    }
    var r = try validateJson(testing.allocator, "{\"v\":1}", &[_]Rule{.{ .field = "v", .kind = .int, .min = 5 }});
    defer r.deinit();
    var out: std.Io.Writer.Allocating = .init(testing.allocator);
    defer out.deinit();
    try r.writeJson(&out.writer);
    try testing.expectEqualStrings("{\"errors\":[{\"path\":\"v\",\"code\":\"greater_than_equal\",\"message\":\"Input should be greater than or equal to 5\"}]}", out.written());
}

test "export: patterns and presence ops beside fields keep one allOf per object" {
    const inner = [_]Rule{.{ .field = "x", .cross = &.{.{ .op = .required_if, .other = "y", .value = "1" }} }};
    inline for (.{
        Rule{ .field = "v", .patterns = &.{.{ .contains = "a" }}, .fields = &inner },
        Rule{ .field = "v", .pattern = .{ .excludes = "a" }, .fields = &inner },
        Rule{ .field = "v", .kind = .object, .patterns = &.{.{ .contains = "a" }}, .fields = &inner },
    }) |rule| {
        const rules = [_]Rule{rule};
        var out: std.Io.Writer.Allocating = .init(testing.allocator);
        defer out.deinit();
        try writeJsonSchema(&rules, &out.writer);
        var parsed = try std.json.parseFromSlice(Value, testing.allocator, out.written(), .{ .duplicate_field_behavior = .@"error" });
        defer parsed.deinit();
        const v = parsed.value.object.get("properties").?.object.get("v").?.object;
        const items = v.get("allOf").?.array.items;
        try testing.expectEqual(@as(usize, 2), items.len);
        try testing.expect(items[1].object.get("properties") != null);
        try testing.expect(items[1].object.get("allOf") != null);
        try testing.expect(v.get("properties") == null);
    }
    // Without a presence op, `properties` stays where it always was.
    const plain = [_]Rule{.{ .field = "v", .patterns = &.{.{ .contains = "a" }}, .fields = &.{.{ .field = "x" }} }};
    var out: std.Io.Writer.Allocating = .init(testing.allocator);
    defer out.deinit();
    try writeJsonSchema(&plain, &out.writer);
    try testing.expect(std.mem.find(u8, out.written(), "\"allOf\":[{\"pattern\":\"a\"}],\"properties\"") != null);
}

test "export: a negated pattern too long to state says nothing, never `.*` under `not`" {
    const long: [600]u8 = @splat('a');
    inline for (.{ Pattern{ .excludes = &long }, Pattern{ .not_prefix = &long }, Pattern{ .not_suffix = &long } }) |p| {
        const rules = [_]Rule{.{ .field = "s", .kind = .string, .pattern = p }};
        var out: std.Io.Writer.Allocating = .init(testing.allocator);
        defer out.deinit();
        try writeJsonSchema(&rules, &out.writer);
        try testing.expect(std.mem.find(u8, out.written(), "\"not\"") == null);
    }
    // A hair under the limit is stated; regexFits and writeRegex agree on the edge,
    // escaped bytes (two each) included.
    const dots: [600]u8 = @splat('.');
    for ([_]usize{ 505, 506, 507, 508, 509, 510, 511, 512, 253, 254, 255, 256, 257 }) |n| {
        const text = if (n < 300) dots[0..n] else long[0..n];
        var s_buf: std.Io.Writer.Allocating = .init(testing.allocator);
        defer s_buf.deinit();
        var s: std.json.Stringify = .{ .writer = &s_buf.writer };
        try writeRegex(&s, "^", text, "", false);
        try testing.expectEqual(regexFits("^", text, "", false), !std.mem.eql(u8, s_buf.written(), "\".*\""));
    }
}

// ── fuzz: the rule vocabulary, tree == streaming == compiled ────────────────

const rules_atoms = [_][]const u8{
    "\"\"",               "\"a\"",  "\"abc\"",          "\"ABC\"",   "\"red\"",       "\"RED\"", "\"\\u212A\"", "\"xaby\"",
    "\"é\"",
    "\"\\ud83d\\ude00\"", "0",      "0.0",              "-0",        "1",             "5",       "6",           "-1",
    "2.5",                "1e400",  "9007199254740993", "true",      "false",         "null",    "[]",          "[1]",
    "[\"a\"]",            "[0,[]]", "{}",               "{\"x\":1}", "{\"x\":\"s\"}",
};

const rules_schema = [_]Rule{
    .{ .field = "a", .kind = .int, .gt = 0, .lt = 6, .none_of = &.{"1"}, .code = "a_bad" },
    .{ .field = "b", .kind = .string, .one_of = &.{ "abc", "red", "k" }, .ignore_case = true, .omit_empty = true },
    .{ .field = "c", .kind = .string, .none_of = &.{"RED"}, .ignore_case = true, .patterns = &.{ .{ .excludes = "ab" }, .{ .not_prefix = "x" } } },
    .{ .field = "d", .pattern = .{ .contains_any = "aé" }, .patterns = &.{.{ .literal = "a" }}, .allow_null = true },
    .{ .field = "e", .kind = .array, .omit_zero = true, .min_len = 2, .message = "e message" },
    .{ .field = "f", .kind = .object, .omit_zero = true, .fields = &.{.{ .field = "x", .kind = .int, .required = true }} },
    .{ .field = "g", .any_of = &.{ .{ .field = "", .kind = .int, .gt = 0 }, .{ .field = "", .kind = .string, .pattern = .{ .excludes_any = "a" } }, .{ .field = "", .kind = .object, .fields = &.{.{ .field = "x", .kind = .string, .required = true }} } } },
    .{ .field = "h", .kind = .array, .items = &.{ .field = "", .omit_empty = true, .any_of = &.{.{ .field = "", .kind = .array, .max_len = 1 }} } },
    .{ .field = "i", .omit_zero = true, .any_of = &.{.{ .field = "", .kind = .string, .pattern = .{ .not_suffix = "c" } }}, .required = true, .code = "i_bad", .message = "i message" },
};

/// The same rules on a type, so the compiled path answers: scalars only have them
/// compiled (a container's `any_of`/`omit_zero` makes it decline).
const RulesTyped = struct {
    a: i64 = 3,
    b: []const u8 = "",
    c: []const u8 = "",
    d: ?[]const u8 = null,
    n: ?i64 = null,
    pub const validate_rules: []const Rule = &.{
        rules_schema[0],
        rules_schema[1],
        rules_schema[2],
        .{ .field = "d", .kind = .string, .allow_null = true, .pattern = .{ .not_suffix = "c" }, .any_of = &.{.{ .field = "", .kind = .string, .min_len = 2 }} },
        .{ .field = "n", .kind = .int, .omit_empty = true, .gt = 2, .message = "n message" },
    };
};

fn rulesHarness(comptime S: type, src: *S, gpa: std.mem.Allocator) anyerror!void {
    _ = gpa;
    var buf: [2048]u8 = undefined;
    var w: std.Io.Writer = .fixed(&buf);
    // Random atoms almost never satisfy nine rules at once: one body in four is
    // built from an atom each rule accepts, or the `ok` arm is never reached.
    const valid = [_][]const u8{ "5", "\"RED\"", "\"é\"", "null", "[]", "{}", "6", "[0,[]]", "\"\"" };
    const gen_ok = src.index(4) == 0;
    try w.writeByte('{');
    var first = true;
    for (rules_schema, valid) |r, good| {
        if (!std.mem.eql(u8, r.field, "i") and src.index(4) == 0) continue;
        if (!first) try w.writeByte(',');
        first = false;
        try w.print("\"{s}\":", .{r.field});
        try w.writeAll(if (gen_ok) good else rules_atoms[src.index(rules_atoms.len)]);
    }
    try w.writeByte('}');
    const body = w.buffered();
    try expectSchemaAgrees(body, &rules_schema);

    // Every element of a root array, and the cap at one error.
    var wrapped: [2 * buf.len + 4]u8 = undefined;
    const arr = try std.mem.print(&wrapped, "[{s},{s}]", .{ body, body });
    const root: Rule = .{ .field = "", .kind = .array, .items = &.{ .field = "", .kind = .object, .fields = &rules_schema } };
    var tree = try validateJsonRoot(testing.allocator, arr, &root, .{});
    defer tree.deinit();
    var stream = try validateJsonRootStreaming(testing.allocator, arr, &root, .{});
    defer stream.deinit();
    try expectSameErrors(tree.errors, stream.errors);

    var r = try validateJson(testing.allocator, body, &rules_schema);
    defer r.deinit();
    var refused = false;
    for (r.errors) |e| refused = refused or std.mem.eql(u8, e.code, "any_of") or std.mem.eql(u8, e.code, "i_bad");
    if (refused) fz.mark(.rules_any_of_refused);
    fz.mark(if (r.ok()) .rules_ok else .rules_violations);

    // The compiled path, on the fields a typed body can hold.
    var tbuf: [256]u8 = undefined;
    var t: std.Io.Writer = .fixed(&tbuf);
    if (gen_ok) {
        try t.writeAll("{\"n\":0,\"b\":\"\"}");
    } else {
        try t.writeByte('{');
        first = true;
        for ([_][]const u8{ "a", "b", "c", "d", "n" }) |f| {
            if (src.index(3) == 0) continue;
            if (!first) try t.writeByte(',');
            first = false;
            try t.print("\"{s}\":", .{f});
            try t.writeAll(rules_atoms[src.index(rules_atoms.len)]);
        }
        try t.writeByte('}');
    }
    const outcome = try expectCompiledAgrees(RulesTyped, t.buffered(), .{});
    if (outcome == .ok or outcome == .invalid) fz.mark(.rules_compiled);
    if (std.mem.find(u8, t.buffered(), "\"n\":0") != null and outcome == .ok) fz.mark(.rules_omitted);
}

fn fuzzRulesAgree(_: void, smith: *std.testing.Smith) !void {
    var raw: [64]u8 = undefined;
    const n: usize = smith.slice(&raw);
    var src: fz.ScriptSource = .{ .cur = .{ .bytes = raw[0..n] } };
    try rulesHarness(fz.ScriptSource, &src, testing.allocator);
}

test "fuzz: the rule vocabulary — tree, streaming and compiled agree" {
    try testing.fuzz({}, fuzzRulesAgree, .{});
}

test "fuzz driver: VALIDATE_FUZZ (rules)" {
    try fuzz_driver.run(rulesHarness, .{ .prefix = "VALIDATE_FUZZ", .name = "rules" });
}

// ── whole-module mutation run: tests for the survivors ───────────
// Truth tables below were written from the RFC/grammar each validator names
// (and the go-playground tag it mirrors), not from the code under test.

fn fmtOk(f: Format, s: []const u8) !void {
    try testing.expect(validateFormat(f, s));
}

fn fmtBad(f: Format, s: []const u8) !void {
    try testing.expect(!validateFormat(f, s));
}

fn dotted(buf: []u8, lens: []const usize) []const u8 {
    var n: usize = 0;
    for (lens, 0..) |l, i| {
        if (i != 0) {
            buf[n] = '.';
            n += 1;
        }
        @memset(buf[n..][0..l], 'a');
        n += l;
    }
    return buf[0..n];
}

test "a1 mutation: IP-literal hosts of a URI (one bracket pair inside the authority, IPvFuture)" {
    try fmtBad(.uri, "http://[::1/x]"); // ']' outside the authority
    try fmtBad(.uri, "http://[v1]"); // IPvFuture needs its dot
    try fmtBad(.uri, "http://[vg.a]"); // 'g' is not HEXDIG
    try fmtBad(.uri, "http://[v1.a%41]"); // '%' is neither unreserved nor a sub-delim
    try fmtOk(.uri, "http://[v1.a-_~!$&'()*+,;=:]");
    try fmtOk(.uri, "http://[::1]:80/x");
    // http_url takes the IPvFuture syntax of a URI but not as a host it can use
    try fmtBad(.http_url, "http://[v1.a]");
    try fmtBad(.https_url, "https://[v1.a]");
    try fmtOk(.http_url, "http://[::1]:80/");
    try fmtBad(.http_url, "http://a:b:80/"); // ':' inside the host part
    try fmtOk(.http_url, "http://a.example:80/");
}

test "a1 mutation: date, time offset and date-time refuse what their grammar refuses" {
    try fmtBad(.date, "2020-00-10");
    try fmtBad(.date, "2020-13-10");
    try fmtOk(.date, "2020-12-31");
    try fmtOk(.date, "2020-01-01");
    try fmtBad(.time, "10:00:00+1x:00");
    try fmtBad(.time, "10:00:00+01:0x");
    try fmtBad(.date_time, "2020-01-01T10:00:00+1x:00");
    try fmtOk(.time, "10:00:00+23:59");
    try fmtBad(.time, "10:00:00+24:00");
    try fmtBad(.time, "10:00:00+00:60");
}

test "a1 mutation: duration ends on a unit, never on digits" {
    try fmtBad(.duration, "P12");
    try fmtBad(.duration, "P1Y2");
    try fmtBad(.duration, "PT5");
    try fmtOk(.duration, "P12Y");
    try fmtOk(.duration, "PT5S");
}

test "a1 mutation: uuid hex digits at every position, RFC 4122 versions 1..8" {
    try fmtBad(.uuid3, "123e4567-e89b-32d3-a456-42661417400g");
    try fmtBad(.uuid4, "123e4567-e89b-42d3-a456-42661417400g");
    try fmtBad(.uuid5, "123e4567-e89b-52d3-a456-42661417400g");
    try fmtBad(.uuid7, "123e4567-e89b-72d3-a456-42661417400g");
    try fmtBad(.uuid4, "123e4567-e89b-42d3-a456-4266141740g0");
    try fmtOk(.uuid_rfc4122, "123e4567-e89b-82d3-a456-426614174000"); // version 8
    try fmtBad(.uuid_rfc4122, "123e4567-e89b-92d3-a456-426614174000");
    try fmtBad(.uuid_rfc4122, "123e4567-e89b-02d3-a456-426614174000");
    try fmtOk(.uuid_rfc4122, "123e4567-e89b-12d3-a456-426614174000");
}

test "a1 mutation: e164 first digit 1..9, MAC group counts and spellings" {
    try fmtOk(.e164, "+912345678");
    try fmtBad(.e164, "+012345678");
    try fmtBad(.mac, "00:00:00:00:00:00:00"); // 7 octets
    try fmtBad(.mac, "00:00:00:00:00"); // 5 octets
    try fmtBad(.mac, "0000.0000.0000.0000.0000"); // 10 octets
    try fmtBad(.mac, "0000000000000"); // odd number of digits
    try fmtBad(.mac, "0000000000000000000000"); // 11 octets
    try fmtBad(.mac, "00-00-00-00-00-00-00");
    try fmtOk(.mac, "00:00:00:00:00:00");
    try fmtOk(.mac, "00:00:00:00:00:00:00:00");
    try fmtOk(.mac, "00-00-00-00-00-00-00-00-00-00-00-00-00-00-00-00-00-00-00-00");
    try fmtOk(.mac, "0000.0000.0000");
    try fmtOk(.mac, "0000.0000.0000.0000");
    try fmtOk(.mac, "000000000000");
    try fmtOk(.mac, "0000000000000000");
    try fmtOk(.mac, "0000000000000000000000000000000000000000");
}

test "a1 mutation: ISBN, Ethereum, bech32 and base32 edges" {
    try fmtBad(.isbn10, &@as([49]u8, @splat('1')));
    try fmtBad(.isbn13, &@as([49]u8, @splat('9')));
    try fmtOk(.isbn13, "9780306406157");
    try fmtOk(.isbn13, "9790306406156");
    try fmtBad(.isbn13, "9700306406155"); // checksum right, prefix 970
    try fmtBad(.isbn13, "9600306406158"); // checksum right, prefix 960
    try fmtBad(.isbn13, "9770306406158"); // checksum right, prefix 977
    // EIP-55: the letter at index 11 has hash nibble exactly 7, so it must be lower case
    try fmtOk(.eth_addr_checksum, "0xdAeeb975729fAE923D5A4fd12aAbFe228F219e9C");
    try fmtBad(.eth_addr_checksum, "0xdAeeb975729FAE923D5A4fd12aAbFe228F219e9C");
    // BIP 173 / 350 vectors; only the human-readable part "bc" is accepted
    try fmtOk(.btc_addr_bech32, "bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t4");
    try fmtOk(.btc_addr_bech32, "BC1QW508D6QEJXTDG4Y5R3ZARVARY0C5XW7KV8F3T4");
    try fmtOk(.btc_addr_bech32, "bc1qrp33g0q5c5txsp9arysrx4k6zdkfs4nce4xj0gdcccefvpysxf3qccfmv3");
    try fmtOk(.btc_addr_bech32, "bc1p0xlxvlhemja6c4dqv22uapctqupfhlxm9h8z3k2e72q4k9hcz7vqzk5jj0");
    try fmtBad(.btc_addr_bech32, "xc1qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t4");
    try fmtBad(.btc_addr_bech32, "bd1qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t4");
    try fmtOk(.base32, "AAAAAAAA");
    try fmtOk(.base32, "77777777");
    try fmtBad(.base32, "11111111");
    try fmtBad(.base32, "@AAAAAAA");
}

test "a1 mutation: data URI media type, host:port, origin, fqdn and RFC 1035 label edges" {
    try fmtBad(.datauri, "data:/plain,abc"); // empty type
    try fmtBad(.datauri, "data:text/,abc"); // empty subtype
    try fmtOk(.datauri, "data:text/plain;charset=utf-8,abc");
    try fmtBad(.hostname_port, "");
    try fmtBad(.hostname_port, "[a.b]");
    try fmtBad(.hostname_port, "[::1]:80"); // an IP literal is not a host name
    try fmtOk(.hostname_port, "[a.b]:80");
    try fmtBad(.hostname_port, "[a.b]x:80");
    try fmtBad(.hostname_port, "a.b:0");
    try fmtOk(.hostname_port, "a.b:1");
    try fmtOk(.hostname_port, "a.b:65535");
    try fmtBad(.hostname_port, "a.b:65536");
    try fmtOk(.origin, "https://example.com:8443");
    try fmtOk(.origin, "http://[::1]:80");
    try fmtBad(.origin, "http://[fe80::1%eth0]");
    try fmtBad(.origin, "http://example.com/");
    try fmtBad(.origin, "http://user@example.com");
    try fmtBad(.origin, "http://a:0");
    try fmtOk(.dns_rfc1035_label, "abc");
    try fmtOk(.dns_rfc1035_label, "a1");
    try fmtBad(.dns_rfc1035_label, "1a");
    var buf: [300]u8 = undefined;
    try fmtOk(.hostname_rfc952, dotted(&buf, &.{ 63, 63, 63, 61 })); // 253
    try fmtBad(.hostname_rfc952, dotted(&buf, &.{ 63, 63, 63, 62 })); // 254
    try fmtOk(.fqdn, dotted(&buf, &.{ 63, 63, 63, 61 }));
    try fmtBad(.fqdn, dotted(&buf, &.{ 63, 63, 63, 62 }));
    // a trailing '?' of an r-component must not be read past
    _ = validateFormat(.urn_rfc8141, "urn:example:a?+b?");
}

test "a1 mutation: BCP 47 extlang and extension edges, cron" {
    try fmtOk(.bcp47_language_tag, "zho-yue");
    try fmtOk(.bcp47_language_tag, "en-a-12345678");
    try fmtBad(.bcp47_language_tag, "en-a-123456789");
    try fmtBad(.bcp47_language_tag, "en-a-1");
    try fmtBad(.cron, "");
    try fmtOk(.cron, "@every 1h30m");
    try fmtOk(.cron, "*/5 * * * *");
}

test "a1 mutation: query value of a container rule, float spelling, empty pairs" {
    {
        const schema = [_]Rule{.{ .field = "x", .kind = .array }};
        var r = try validateQuery(testing.allocator, "x=1", &schema);
        defer r.deinit();
        try testing.expectEqual(@as(usize, 1), r.errors.len);
        try expectError(&r, "x", "array_type");
    }
    {
        const schema = [_]Rule{.{ .field = "f", .kind = .float }};
        var r = try validateQuery(testing.allocator, "f=%2B0x10", &schema); // "+0x10": a hex float, not a JSON number
        defer r.deinit();
        try expectError(&r, "f", "float_parsing");
        var g = try validateQuery(testing.allocator, "f=%2B1.5", &schema);
        defer g.deinit();
        try testing.expect(g.ok());
    }
    var it = QueryIter.init("a=1&&b=2&");
    const p1 = it.next().?;
    try testing.expectEqualStrings("a", p1.name);
    const p2 = it.next().?;
    try testing.expectEqualStrings("b", p2.name);
    try testing.expect(it.next() == null);
}

test "a1 mutation: every table entry is reached by its lookup" {
    const ft = @import("format_tables.zig");
    var nbuf: [3]u8 = undefined;
    for (ft.iso3166_1_alpha2) |c| try fmtOk(.iso3166_1_alpha2, c);
    for (ft.iso3166_1_alpha2_eu) |c| try fmtOk(.iso3166_1_alpha2_eu, c);
    for (ft.iso3166_1_alpha3) |c| try fmtOk(.iso3166_1_alpha3, c);
    for (ft.iso3166_1_alpha3_eu) |c| try fmtOk(.iso3166_1_alpha3_eu, c);
    for (ft.iso4217) |c| try fmtOk(.iso4217, c);
    for (ft.iso3166_1_numeric) |n| try fmtOk(.iso3166_1_alpha_numeric, try std.fmt.bufPrint(&nbuf, "{d:0>3}", .{n}));
    for (ft.iso3166_1_numeric_eu) |n| try fmtOk(.iso3166_1_alpha_numeric_eu, try std.fmt.bufPrint(&nbuf, "{d:0>3}", .{n}));
    for (ft.iso4217_numeric) |n| try fmtOk(.iso4217_numeric, try std.fmt.bufPrint(&nbuf, "{d:0>3}", .{n}));
    var u: [4]u8 = undefined;
    for (ft.unicode_l) |r| {
        for ([_]u21{ r[0], r[1] }) |cp| {
            const n = try std.unicode.utf8Encode(cp, &u);
            try fmtOk(.alphaunicode, u[0..n]);
            try fmtOk(.alphanumunicode, u[0..n]);
        }
    }
    for (ft.unicode_n) |r| {
        for ([_]u21{ r[0], r[1] }) |cp| {
            const n = try std.unicode.utf8Encode(cp, &u);
            try fmtOk(.alphanumunicode, u[0..n]);
        }
    }
    // a code point of a case span changes when cased, so the same-case format refuses it
    for (case_tables.changes_when_lowered) |t| {
        for ([_]u21{ t.lo, t.lo + ((t.hi - t.lo) / t.stride) * t.stride }) |cp| {
            const n = try std.unicode.utf8Encode(cp, &u);
            try fmtBad(.lowercase, u[0..n]);
        }
    }
    for (case_tables.changes_when_uppered) |t| {
        for ([_]u21{ t.lo, t.lo + ((t.hi - t.lo) / t.stride) * t.stride }) |cp| {
            const n = try std.unicode.utf8Encode(cp, &u);
            try fmtBad(.uppercase, u[0..n]);
        }
    }
    for (case_tables.fold_to_canonical) |f| {
        for ([_]u21{ f.lo, f.lo + ((f.hi - f.lo) / f.stride) * f.stride }) |cp| {
            try testing.expectEqual(@as(u21, @intCast(@as(i32, cp) + f.delta)), foldCanonical(cp));
        }
    }
}

const format_name_table = [_]struct { Format, []const u8 }{
    .{ .email, "email" },
    .{ .uri, "uri" },
    .{ .uri_reference, "uri-reference" },
    .{ .uuid, "uuid" },
    .{ .ipv4, "ipv4" },
    .{ .ipv6, "ipv6" },
    .{ .hostname, "hostname" },
    .{ .date, "date" },
    .{ .time, "time" },
    .{ .date_time, "date-time" },
    .{ .duration, "duration" },
    .{ .json_pointer, "json-pointer" },
    .{ .uuid3, "uuid3" },
    .{ .uuid4, "uuid4" },
    .{ .uuid5, "uuid5" },
    .{ .uuid7, "uuid7" },
    .{ .uuid_rfc4122, "uuid-rfc4122" },
    .{ .http_url, "http-url" },
    .{ .https_url, "https-url" },
    .{ .base64, "base64" },
    .{ .base64_url, "base64url" },
    .{ .base64_raw_url, "base64rawurl" },
    .{ .hex, "hexadecimal" },
    .{ .e164, "e164" },
    .{ .alpha, "alpha" },
    .{ .alphanumeric, "alphanum" },
    .{ .numeric, "numeric" },
    .{ .ascii, "ascii" },
    .{ .lowercase, "lowercase" },
    .{ .uppercase, "uppercase" },
    .{ .jwt, "jwt" },
    .{ .semver, "semver" },
    .{ .cidr, "cidr" },
    .{ .mac, "mac" },
    .{ .hexcolor, "hexcolor" },
    .{ .rgb, "rgb" },
    .{ .rgba, "rgba" },
    .{ .hsl, "hsl" },
    .{ .hsla, "hsla" },
    .{ .cmyk, "cmyk" },
    .{ .isbn, "isbn" },
    .{ .isbn10, "isbn10" },
    .{ .isbn13, "isbn13" },
    .{ .issn, "issn" },
    .{ .eth_addr, "eth_addr" },
    .{ .eth_addr_checksum, "eth_addr_checksum" },
    .{ .btc_addr, "btc_addr" },
    .{ .btc_addr_bech32, "btc_addr_bech32" },
    .{ .uuid3_rfc4122, "uuid3_rfc4122" },
    .{ .uuid4_rfc4122, "uuid4_rfc4122" },
    .{ .uuid5_rfc4122, "uuid5_rfc4122" },
    .{ .ulid, "ulid" },
    .{ .base32, "base32" },
    .{ .multibyte, "multibyte" },
    .{ .datauri, "datauri" },
    .{ .alphaunicode, "alphaunicode" },
    .{ .alphanumunicode, "alphanumunicode" },
    .{ .non_control_character, "non_control_character" },
    .{ .cidrv4, "cidrv4" },
    .{ .cidrv6, "cidrv6" },
    .{ .fqdn, "fqdn" },
    .{ .dns_rfc1035_label, "dns_rfc1035_label" },
    .{ .hostname_rfc952, "hostname_rfc952" },
    .{ .hostname_port, "hostname_port" },
    .{ .origin, "origin" },
    .{ .urn_rfc2141, "urn_rfc2141" },
    .{ .urn_rfc8141, "urn_rfc8141" },
    .{ .html_encoded, "html_encoded" },
    .{ .url_encoded, "url_encoded" },
    .{ .tcp4_addr, "tcp4_addr" },
    .{ .tcp6_addr, "tcp6_addr" },
    .{ .tcp_addr, "tcp_addr" },
    .{ .udp4_addr, "udp4_addr" },
    .{ .udp6_addr, "udp6_addr" },
    .{ .udp_addr, "udp_addr" },
    .{ .ip4_addr, "ip4_addr" },
    .{ .ip6_addr, "ip6_addr" },
    .{ .ip_addr, "ip_addr" },
    .{ .iso3166_1_alpha2, "iso3166_1_alpha2" },
    .{ .iso3166_1_alpha2_eu, "iso3166_1_alpha2_eu" },
    .{ .iso3166_1_alpha3, "iso3166_1_alpha3" },
    .{ .iso3166_1_alpha3_eu, "iso3166_1_alpha3_eu" },
    .{ .iso3166_1_alpha_numeric, "iso3166_1_alpha_numeric" },
    .{ .iso3166_1_alpha_numeric_eu, "iso3166_1_alpha_numeric_eu" },
    .{ .iso4217, "iso4217" },
    .{ .iso4217_numeric, "iso4217_numeric" },
    .{ .bcp47_language_tag, "bcp47_language_tag" },
    .{ .bcp47_strict_language_tag, "bcp47_strict_language_tag" },
    .{ .bic_iso_9362_2014, "bic_iso_9362_2014" },
    .{ .bic, "bic" },
    .{ .credit_card, "credit_card" },
    .{ .luhn_checksum, "luhn_checksum" },
    .{ .cve, "cve" },
    .{ .ssn, "ssn" },
    .{ .ein, "ein" },
    .{ .cron, "cron" },
    .{ .hostname_label, "hostname_label" },
    .{ .html, "html" },
    .{ .local_time, "local-time" },
    .{ .local_date_time, "local-date-time" },
    .{ .iso3166_2, "iso3166_2" },
};

test "a1 mutation: JSON Schema `format` name of every Format (the go-playground tag, or the JSON Schema name)" {
    var seen: usize = 0;
    for (format_name_table) |e| {
        try testing.expectEqualStrings(e[1], formatName(e[0]));
        seen += 1;
    }
    try testing.expectEqual(@typeInfo(Format).@"enum".field_names.len, seen); // a new Format needs its name here
}

test "a1 mutation: any_of nesting depth and the step budget are enforced exactly at their limits" {
    var chain: [66]Rule = undefined;
    chain[0] = .{ .field = "", .kind = .string };
    for (1..chain.len) |i| chain[i] = .{ .field = "", .kind = .any, .any_of = chain[i - 1 .. i] };
    var deep_ok = try validateJsonRoot(testing.allocator, "\"x\"", &chain[64], .{});
    defer deep_ok.deinit();
    try testing.expect(deep_ok.ok()); // 64 nested any_of: the last level the limit admits
    var too_deep = try validateJsonRoot(testing.allocator, "\"x\"", &chain[65], .{});
    defer too_deep.deinit();
    try testing.expect(!too_deep.ok()); // the 65th is refused, not accepted

    const alts = [_]Rule{ .{ .field = "", .kind = .int }, .{ .field = "", .kind = .string } };
    const root: Rule = .{ .field = "", .kind = .any, .any_of = &alts };
    var two = try validateJsonRoot(testing.allocator, "\"x\"", &root, .{ .max_any_of_steps = 2 });
    defer two.deinit();
    try testing.expect(two.ok());
    var one = try validateJsonRoot(testing.allocator, "\"x\"", &root, .{ .max_any_of_steps = 1 });
    defer one.deinit();
    try testing.expect(!one.ok()); // budget spent on the first alternative: the second never runs
}

test "a1 mutation: scalar order of date-times (no offset, fractions of any length, one-sided dates)" {
    const O = std.math.Order;
    const S = struct {
        fn s(t: []const u8) Value {
            return .{ .string = t };
        }
    };
    try testing.expectEqual(@as(O, .lt), scalarOrder(S.s("2020-01-01T00:00:00"), S.s("2020-01-01T00:00:01"), true).?);
    try testing.expectEqual(@as(O, .gt), scalarOrder(S.s("2020-01-01T00:00:00.5"), S.s("2020-01-01T00:00:00.25"), true).?);
    try testing.expectEqual(@as(O, .lt), scalarOrder(S.s("2020-01-01T00:00:00.5"), S.s("2020-01-01T00:00:00.51"), true).?);
    try testing.expectEqual(@as(O, .gt), scalarOrder(S.s("2020-01-01T00:00:00.51"), S.s("2020-01-01T00:00:00.5"), true).?);
    try testing.expectEqual(@as(O, .eq), scalarOrder(S.s("2020-01-01T00:00:00.5Z"), S.s("2020-01-01T00:00:00.50Z"), true).?);
    try testing.expectEqual(@as(O, .eq), scalarOrder(S.s("2020-01-01T01:00:00+01:00"), S.s("2020-01-01T00:00:00Z"), true).?);
    try testing.expectEqual(@as(O, .eq), scalarOrder(S.s("2019-12-31T23:00:00-01:00"), S.s("2020-01-01T00:00:00Z"), true).?);
    // a date against a non-date string is compared by length, not by text
    try testing.expectEqual(@as(O, .lt), scalarOrder(S.s("2020-01-01"), S.s("0000000000000"), true).?);
    try testing.expect(!scalarsEqual(S.s("2020-01-01T00:00:00Z"), S.s("xxxxxxxxxxxxxxxxxxxx"), true));
    try testing.expect(scalarsEqual(S.s("2020-01-01T01:00:00+01:00"), S.s("2020-01-01T00:00:00Z"), true));
}

test "a1 mutation: exact integer against float order never converts what does not fit" {
    const O = std.math.Order;
    try testing.expectEqual(@as(?O, null), intFloatOrder(5, std.math.nan(f64)));
    try testing.expectEqual(@as(?O, .gt), intFloatOrder(0, -1e300));
    try testing.expectEqual(@as(?O, .gt), intFloatOrder(0, -std.math.inf(f64)));
    try testing.expectEqual(@as(?O, .lt), intFloatOrder(0, 1e300));
    try testing.expectEqual(@as(?O, .eq), intFloatOrder(std.math.minInt(i128), -0x1p127));
    try testing.expectEqual(@as(?O, .lt), intFloatOrder(5, 5.5));
    try testing.expectEqual(@as(?O, .gt), intFloatOrder(6, 5.5));
}

test "a1 mutation: text that is not UTF-8 never matches a fold or a charset" {
    try testing.expect(!equalFold("a", "\xff"));
    try testing.expect(!equalFold("\xff", "a"));
    try testing.expect(equalFold("\xff", "\xff"));
    try testing.expect(!inCharset("\xff", "a"));
    try testing.expect(inCharset("aab", "ab"));
}

test "a1 mutation: required_if export states the sibling's value by the sibling's kind" {
    const cases = [_]struct { kind: Kind, value: []const u8, want: []const u8 }{
        .{ .kind = .string, .value = "abc", .want = "\"const\":\"abc\"" },
        .{ .kind = .int, .value = "5", .want = "\"const\":5" },
        .{ .kind = .int, .value = "-0", .want = "\"const\":0" },
        .{ .kind = .int, .value = "x", .want = "\"not\":{}" },
        .{ .kind = .bool, .value = "true", .want = "\"const\":true" },
        .{ .kind = .bool, .value = "no", .want = "\"const\":false" },
        .{ .kind = .any, .value = "5", .want = "\"enum\":[\"5\",5,false]" },
        .{ .kind = .any, .value = "null", .want = "\"enum\":[\"null\",false,null]" },
    };
    for (cases) |c| {
        const rules = [_]Rule{
            .{ .field = "a", .cross = &.{.{ .op = .required_if, .other = "b", .value = c.value }} },
            .{ .field = "b", .kind = c.kind },
        };
        var aw: std.Io.Writer.Allocating = .init(testing.allocator);
        defer aw.deinit();
        try writeJsonSchema(&rules, &aw.writer);
        if (std.mem.find(u8, aw.written(), c.want) == null) {
            std.debug.print("missing {s} in {s}\n", .{ c.want, aw.written() });
            return error.TestUnexpectedResult;
        }
    }
}

test "a1 mutation: the 413 answer is JSON, and a foreign ctx.data is not mistaken for a slot" {
    var probe: Probe = .{};
    var r = router.Router.init(testing.allocator);
    defer r.deinit();
    r.state = &probe;
    const body_mw: Body = .{ .gpa = testing.allocator, .schema = &thing_schema, .max_body_bytes = 8 };
    try r.use(body_mw.middleware());
    try r.post("/things", hEchoBody);
    var buf: [2048]u8 = undefined;
    const got = runWire(&r, postWire("/things",
        \\{"name":"gizmo","qty":5}
    ), &buf);
    try expectStatus(got, "413");
    try testing.expect(std.mem.find(u8, got, "Content-Type: application/json") != null);

    var ctx: router.Ctx = undefined;
    var foreign: [8]u64 = @splat(0); // looks like a Slot of kind .body, minus the magic
    ctx.data = &foreign;
    try testing.expect(findSlot(&ctx, .body, null) == null);
}

test "a1 mutation: last letters and digits of the base32 and RFC 1035 alphabets" {
    try fmtOk(.base32, "22222222");
    try fmtOk(.base32, "ZZZZZZZZ");
    try fmtBad(.base32, "11111111");
    try fmtBad(.base32, "[[[[[[[[");
    try fmtOk(.dns_rfc1035_label, "z1");
    try fmtOk(.dns_rfc1035_label, "z");
}

test "a1 mutation: an empty rule list exports no empty properties object" {
    var aw: std.Io.Writer.Allocating = .init(testing.allocator);
    defer aw.deinit();
    try writeJsonSchema(&[_]Rule{}, &aw.writer);
    try testing.expect(std.mem.find(u8, aw.written(), "\"properties\":{}") == null);
}

test "a1 mutation: required_with export lists each field once, only for entries of that op and sibling" {
    const rules = [_]Rule{
        .{ .field = "a", .cross = &.{ .{ .op = .required_with, .other = "b" }, .{ .op = .required_with, .other = "b" }, .{ .op = .required_with, .other = "c" } } },
        .{ .field = "c", .cross = &.{.{ .op = .required_with, .other = "b" }} },
        .{ .field = "d", .cross = &.{.{ .op = .required_if, .other = "b", .value = "1" }} },
        .{ .field = "b" },
    };
    var aw: std.Io.Writer.Allocating = .init(testing.allocator);
    defer aw.deinit();
    try writeJsonSchema(&rules, &aw.writer);
    if (std.mem.find(u8, aw.written(), "\"dependentRequired\":{\"b\":[\"a\",\"c\"],\"c\":[\"a\"]}") == null) {
        std.debug.print("{s}\n", .{aw.written()});
        return error.TestUnexpectedResult;
    }
}

test "a1 mutation: streaming walk counts nodes inside a materialized array, a 33rd key finds a duplicate, escaped keys are freed" {
    {
        const schema = [_]Rule{.{ .field = "items", .kind = .array, .unique = true }};
        const body = "{\"items\":[1,2,3,4,5,6]}";
        var tree = try validateJsonLimited(testing.allocator, body, &schema, .{ .max_total_nodes = 4 });
        defer tree.deinit();
        var stream = try validateJsonStreaming(testing.allocator, body, &schema, .{ .max_total_nodes = 4 });
        defer stream.deinit();
        try testing.expect(!tree.ok());
        try expectSameErrors(tree.errors, stream.errors);
        const deep = "{\"items\":[[[1]]]}";
        var t2 = try validateJsonLimited(testing.allocator, deep, &schema, .{ .max_depth = 3 });
        defer t2.deinit();
        var s2 = try validateJsonStreaming(testing.allocator, deep, &schema, .{ .max_depth = 3 });
        defer s2.deinit();
        try testing.expect(!t2.ok());
        try expectSameErrors(t2.errors, s2.errors);
        const wide = "{\"items\":[[1],[2]]}";
        var t3 = try validateJsonLimited(testing.allocator, wide, &schema, .{ .max_array_elements = 1 });
        defer t3.deinit();
        var s3 = try validateJsonStreaming(testing.allocator, wide, &schema, .{ .max_array_elements = 1 });
        defer s3.deinit();
        try testing.expect(!t3.ok());
        try expectSameErrors(t3.errors, s3.errors);
    }
    {
        var aw: std.Io.Writer.Allocating = .init(testing.allocator);
        defer aw.deinit();
        try aw.writer.writeAll("{");
        for (0..40) |i| try aw.writer.print("\"k{d}\":1,", .{i});
        try aw.writer.writeAll("\"k0\":2}");
        const schema = [_]Rule{.{ .field = "k0", .kind = .int }};
        var tree = try validateJson(testing.allocator, aw.written(), &schema);
        defer tree.deinit();
        var stream = try validateJsonStreaming(testing.allocator, aw.written(), &schema, .{});
        defer stream.deinit();
        try expectSameErrors(tree.errors, stream.errors);
        try testing.expect(!stream.ok());
    }
    {
        const schema = [_]Rule{.{ .field = "k\n1", .kind = .int }};
        var r = try validateJsonStreaming(testing.allocator, "{\"k\\n1\":1,\"z\\n\":2}", &schema, .{});
        defer r.deinit();
        try testing.expect(r.ok());
    }
    {
        // cross-field captures: a string captured twice (duplicate key), a digit run past i64 kept as text
        const schema = [_]Rule{
            .{ .field = "a", .cross = &.{.{ .op = .eq_field, .other = "b" }} },
            .{ .field = "b" },
        };
        var r1 = try validateJsonStreaming(testing.allocator, "{\"a\":\"x\",\"a\":1,\"b\":\"x\"}", &schema, .{});
        defer r1.deinit();
        var r2 = try validateJsonStreaming(testing.allocator, "{\"a\":18446744073709551616,\"b\":18446744073709551616}", &schema, .{});
        defer r2.deinit();
        try testing.expect(r2.ok());
    }
}

// ── a1 mutation follow-up: ownership and inline limits ─────────
//
// The streaming walker's scratch is a 1 KiB stack buffer (the one-pass
// decoder's 2 KiB) in front of the caller's allocator, so a leak or a double
// free is visible to `testing.allocator` only for a block too big for it:
// the values below are longer than the buffer on purpose.

test "a1 follow-up: a captured member's copy is freed once, whatever replaces it" {
    const schema = [_]Rule{
        .{ .field = "a", .cross = &.{.{ .op = .eq_field, .other = "b" }} },
        .{ .field = "b" },
    };
    const long = @as([1100]u8, @splat('x'));
    // A long string captured, then the duplicate's integer: the first copy
    // is freed when the second value is captured, and never again.
    const dup = "{\"a\":\"" ++ long ++ "\",\"a\":1,\"b\":\"x\"}";
    var r1 = try validateJsonStreaming(testing.allocator, dup, &schema, .{});
    defer r1.deinit();
    try testing.expect(!r1.ok());
    try testing.expectEqualStrings("json_invalid", r1.errors[0].code);
    // A digit run past i64 is captured as text, and that copy is owned.
    const big = @as([1100]u8, @splat('9'));
    var r2 = try validateJsonStreaming(testing.allocator, "{\"a\":" ++ big ++ ",\"b\":" ++ big ++ "}", &schema, .{});
    defer r2.deinit();
    try testing.expect(r2.ok());
}

test "a1 follow-up: an escaped key's copy is freed with its object" {
    const schema = [_]Rule{.{ .field = "z", .kind = .int }};
    const key = "\\n" ++ @as([1100]u8, @splat('k'));
    var r = try validateJsonStreaming(testing.allocator, "{\"" ++ key ++ "\":1,\"z\":2}", &schema, .{});
    defer r.deinit();
    try testing.expect(r.ok());
}

test "a1 follow-up: the 33rd key, a duplicate of the first, is found" {
    var aw: std.Io.Writer.Allocating = .init(testing.allocator);
    defer aw.deinit();
    try aw.writer.writeAll("{");
    for (0..32) |i| try aw.writer.print("\"k{d}\":1,", .{i});
    try aw.writer.writeAll("\"k0\":2}");
    const schema = [_]Rule{.{ .field = "k1", .kind = .int }};
    var tree = try validateJson(testing.allocator, aw.written(), &schema);
    defer tree.deinit();
    var stream = try validateJsonStreaming(testing.allocator, aw.written(), &schema, .{});
    defer stream.deinit();
    try testing.expect(!tree.ok());
    try expectSameErrors(tree.errors, stream.errors);
}

test "a1 follow-up: the one-pass decoder frees an unescaped fixed-size string" {
    // `[1]i64` keeps `T` off the compiled decoder, so `TokenTap.next` hands
    // the decoder the walker's unescaped copy of `s`. `testing.allocator`
    // as the "arena": a T that allocates nothing must leave nothing behind.
    const T = struct { s: [3000]u8, pad: [1]i64 };
    const body = "{\"s\":\"\\n" ++ @as([2999]u8, @splat('a')) ++ "\",\"pad\":[0]}";
    const r = try parseIntoLeaky(T, testing.allocator, body, .{});
    try testing.expect(r == .ok);
    try testing.expectEqual(@as(u8, '\n'), r.ok.s[0]);
    try testing.expectEqual(@as(u8, 'a'), r.ok.s[2999]);
}

fn expectLeakyLimit(comptime T: type, body: []const u8, limits: Limits, code: []const u8) !void {
    var arena: std.heap.ArenaAllocator = .init(testing.allocator);
    defer arena.deinit();
    const r = try parseIntoLeaky(T, arena.allocator(), body, limits);
    try testing.expect(r == .invalid);
    try testing.expectEqual(@as(usize, 1), r.invalid.errors.len);
    try testing.expectEqualStrings(code, r.invalid.errors[0].code);
}

test "a1 follow-up: the one-pass walker counts every token of a materialized subtree against the limits" {
    // `unique` makes the walker materialize `tags`; the decoder would accept
    // each body, so only the walker's inline limits stop them (no prescan on
    // this path).
    const Flat = struct {
        tags: []const i64,
        pub const validate_rules: []const Rule = &.{.{ .field = "tags", .kind = .array, .unique = true }};
    };
    try expectLeakyLimit(Flat, "{\"tags\":[1,2,3]}", .{ .max_array_elements = 2 }, "array_too_large");
    const Item = struct { a: i64, b: i64 };
    const Objs = struct {
        tags: []const Item,
        pub const validate_rules: []const Rule = &.{.{ .field = "tags", .kind = .array, .unique = true }};
    };
    // root, tags, the item, 1, 2: five nodes (keys are not nodes)
    try expectLeakyLimit(Objs, "{\"tags\":[{\"a\":1,\"b\":2}]}", .{ .max_total_nodes = 4 }, "too_many_nodes");
    try expectLeakyLimit(Objs, "{\"tags\":[{\"a\":1,\"b\":2}]}", .{ .max_depth = 2 }, "too_deep");
    const Nested = struct {
        tags: []const []const i64,
        pub const validate_rules: []const Rule = &.{.{ .field = "tags", .kind = .array, .unique = true }};
    };
    try expectLeakyLimit(Nested, "{\"tags\":[[1]]}", .{ .max_depth = 2 }, "too_deep");
}

test "a1 follow-up: the shortest P2PKH addresses are 26 characters" {
    // version 0, a hash160 of 19 zero bytes and 1..8: twenty `1`s + six digits
    try fmtOk(.btc_addr, "11111111111111111111BZbvjr");
    try fmtOk(.btc_addr, "11111111111111111111ufYVpS");
    try fmtBad(.btc_addr, "11111111111111111111BZbvjs");
    try fmtOk(.btc_addr, "1111111111111111111114oLvT2"); // the all-zero hash160
}

test "a1 follow-up: a version-3 UUID's variant position takes hex digits only" {
    // uuid3 checks no variant nibble, so position 19 is an ordinary hex digit
    try fmtOk(.uuid3, "a3bb189e-8bf9-3888-c912-ace4e6543002");
    try fmtBad(.uuid3, "a3bb189e-8bf9-3888-g912-ace4e6543002");
    try fmtBad(.uuid3, "a3bb189e-8bf9-3888-C912-ace4e6543002"); // the lower-case alphabet
    try fmtOk(.uuid3_rfc4122, "a3bb189e-8bf9-3888-C912-ace4e6543002");
    try fmtBad(.uuid3_rfc4122, "a3bb189e-8bf9-3888-x912-ace4e6543002");
}

test "a1 follow-up: an origin whose authority ends in a non-port after a colon is refused" {
    // Unbracketed, the text after the last colon must be a port: an IPv6
    // literal without brackets is no host, whatever netaddr makes of it.
    try fmtBad(.origin, "http://::a");
    try fmtBad(.origin, "http://fe80::1x");
    try fmtBad(.origin, "https://a:b");
    try fmtOk(.origin, "http://[::a]");
}

test "origin: an unbracketed IPv6 literal is refused, with or without a port (mutation 2026-11-07, F1)" {
    for ([_][]const u8{ "http://::1:80", "http://::1:", "http://fe80::1:8080", "https://::ffff:1.2.3.4:443", "http://1:::", "http://::1" }) |v| {
        try fmtBad(.origin, v);
    }
    try fmtOk(.origin, "http://[::1]:80");
    try fmtOk(.origin, "https://[fe80::1]");
    try fmtOk(.origin, "http://127.0.0.1:8080");
}

test "cross: excluded_* with several entries report the FIRST entry that decides; excluded beats the comparison ops" {
    const s = [_]Rule{
        .{ .field = "a" },
        .{ .field = "b" },
        .{ .field = "mode" },
        .{ .field = "i", .cross = &.{ .{ .op = .excluded_if, .other = "mode", .value = "off" }, .{ .op = .excluded_if, .other = "a", .value = "1" } } },
        .{ .field = "u", .cross = &.{ .{ .op = .excluded_unless, .other = "mode", .value = "on" }, .{ .op = .excluded_unless, .other = "a", .value = "2" } } },
        .{ .field = "w", .cross = &.{ .{ .op = .excluded_with, .other = "a" }, .{ .op = .excluded_with, .other = "b" } } },
        .{ .field = "wa", .cross = &.{ .{ .op = .excluded_with_all, .other = "a" }, .{ .op = .excluded_with_all, .other = "b" } } },
        .{ .field = "wo", .cross = &.{ .{ .op = .excluded_without, .other = "x" }, .{ .op = .excluded_without, .other = "y" } } },
        .{ .field = "woa", .cross = &.{ .{ .op = .excluded_without_all, .other = "x" }, .{ .op = .excluded_without_all, .other = "y" } } },
        .{ .field = "cmp", .cross = &.{ .{ .op = .eq_field, .other = "a" }, .{ .op = .excluded_with, .other = "b" } } },
    };
    var r = try validateJson(testing.allocator, "{\"a\":\"1\",\"b\":2,\"mode\":\"off\",\"i\":1,\"u\":1,\"w\":1,\"wa\":1,\"wo\":1,\"woa\":1,\"cmp\":\"zzz\"}", &s);
    defer r.deinit();
    const want = [_][2][]const u8{ .{ "i", "mode" }, .{ "u", "mode" }, .{ "w", "a" }, .{ "wa", "a" }, .{ "wo", "x" }, .{ "woa", "x" }, .{ "cmp", "b" } };
    try testing.expectEqual(want.len, r.errors.len);
    for (want) |w| {
        const e = r.find(w[0]).?;
        try testing.expectEqualStrings("excluded", e.code);
        try testing.expectEqualStrings(w[1], e.param);
    }
    // The comparison alone still reports.
    var c = try validateJson(testing.allocator, "{\"a\":\"1\",\"cmp\":\"zzz\"}", &s);
    defer c.deinit();
    try expectError(&c, "cmp", "field_mismatch");
}

test "export: a repeated entry of the later presence ops is written once" {
    try expectJsonEq(
        \\{"type":"object","properties":{"F":{"type":"string"}},"allOf":[{"if":{"allOf":[{"properties":{"A":{"enum":["x",false]}},"required":["A"]}]},"then":{"required":["F"]}}]}
    , &.{
        .{ .field = "F", .kind = .string, .cross = &.{ .{ .op = .skip_unless, .other = "A", .value = "x" }, .{ .op = .skip_unless, .other = "A", .value = "x" } } },
    });
    try expectJsonEq(
        \\{"type":"object","properties":{"F":{"type":"string"}},"allOf":[{"anyOf":[{"not":{"required":["F"]}},{"properties":{"A":{"enum":["x",false]}},"required":["A"]}]}]}
    , &.{
        .{ .field = "F", .kind = .string, .cross = &.{ .{ .op = .excluded_unless, .other = "A", .value = "x" }, .{ .op = .excluded_unless, .other = "A", .value = "x" } } },
    });
    try expectJsonEq(
        \\{"type":"object","properties":{"F":{"type":"string"}},"allOf":[{"anyOf":[{"not":{"required":["F"]}},{"required":["A"]}]}]}
    , &.{
        .{ .field = "F", .kind = .string, .cross = &.{ .{ .op = .excluded_without, .other = "A" }, .{ .op = .excluded_without, .other = "A" } } },
    });
    try expectJsonEq(
        \\{"type":"object","properties":{"F":{"type":"string"}},"allOf":[{"if":{"required":["A"]},"then":{"required":["F"]}}]}
    , &.{
        .{ .field = "F", .kind = .string, .cross = &.{ .{ .op = .required_with_all, .other = "A" }, .{ .op = .required_with_all, .other = "A" } } },
    });
    try expectJsonEq(
        \\{"type":"object","properties":{"F":{"type":"string"}},"allOf":[{"anyOf":[{"required":["F"]},{"required":["A"]}]}]}
    , &.{
        .{ .field = "F", .kind = .string, .cross = &.{ .{ .op = .required_without_all, .other = "A" }, .{ .op = .required_without_all, .other = "A" } } },
    });
}

// ── tests: pinned by the 2026-11-27 delta mutation run ──────────────────────

test "mutation 2026-11-27: date-time cross rules are instants only under format date_time/date" {
    // `ne_field` on a `date_time` rule: the same instant in two offsets is equal, so the rule fails.
    const ne = [_]Rule{
        .{ .field = "a", .format = .date_time, .cross = &.{.{ .op = .ne_field, .other = "b" }} },
        .{ .field = "b" },
    };
    try expectBoth("{\"a\":\"2026-01-01T01:00:00+01:00\",\"b\":\"2026-01-01T00:00:00Z\"}", &ne, &.{.{ "a", "field_equal" }});
    try expectBoth("{\"a\":\"2026-01-01T01:00:00+01:00\",\"b\":\"2026-01-01T00:00:01Z\"}", &ne, &.{});
    // A format that is neither `date_time` nor `date` leaves the strings as text, even when they
    // are shaped like date-times (`ascii` holds for both).
    const ascii = [_]Rule{
        .{ .field = "a", .format = .ascii, .cross = &.{.{ .op = .eq_field, .other = "b" }} },
        .{ .field = "b" },
    };
    try expectBoth("{\"a\":\"2026-01-01T01:00:00+01:00\",\"b\":\"2026-01-01T00:00:00Z\"}", &ascii, &.{.{ "a", "field_mismatch" }});
    // A `date` rule counts as one that holds a date or date-time: the instants apply (the value is
    // no `date`, so its own format error stays, but the cross rule must not add a second one).
    const date = [_]Rule{
        .{ .field = "a", .format = .date, .cross = &.{.{ .op = .eq_field, .other = "b" }} },
        .{ .field = "b" },
    };
    try expectBoth("{\"a\":\"2026-01-01T01:00:00+01:00\",\"b\":\"2026-01-01T00:00:00Z\"}", &date, &.{.{ "a", "format" }});
    // Offset-less date-times are instants too (as UTC) on either side of `eq_field`; a fraction of
    // zeros is the same instant.
    const dt = [_]Rule{
        .{ .field = "a", .format = .date_time, .cross = &.{.{ .op = .eq_field, .other = "b" }} },
        .{ .field = "b" },
    };
    try expectBoth("{\"a\":\"2026-01-01T00:00:00Z\",\"b\":\"2026-01-01T00:00:00.0\"}", &dt, &.{});
    try expectBoth("{\"a\":\"2026-01-01T00:00:00\",\"b\":\"2026-01-01T00:00:00.0Z\"}", &dt, &.{.{ "a", "format" }});
}

test "mutation 2026-11-27: a leap second needs 23:59 on the local clock too, and local_* keep the other limits" {
    for ([_]Format{ .local_time, .time }) |f| {
        const sfx: []const u8 = if (f == .time) "Z" else "";
        var buf: [32]u8 = undefined;
        const ok = try std.fmt.bufPrint(&buf, "23:59:60{s}", .{sfx});
        try testing.expect(validateFormat(f, ok));
        const bad1 = try std.fmt.bufPrint(&buf, "23:58:60{s}", .{sfx});
        try testing.expect(!validateFormat(f, bad1));
        const bad2 = try std.fmt.bufPrint(&buf, "12:59:60{s}", .{sfx});
        try testing.expect(!validateFormat(f, bad2));
        const bad3 = try std.fmt.bufPrint(&buf, "12:00:60{s}", .{sfx});
        try testing.expect(!validateFormat(f, bad3));
    }
    try testing.expect(validateFormat(.local_date_time, "2026-12-31T23:59:60"));
    try testing.expect(!validateFormat(.local_date_time, "2026-12-31T12:00:60"));
    try testing.expect(!validateFormat(.local_date_time, "2026-12-31T23:58:60"));
    // With an offset the instant is what counts, also across midnight (RFC 3339 5.7 Appendix D).
    try testing.expect(validateFormat(.local_time, "00:29:60+00:30"));
    try testing.expect(validateFormat(.time, "00:29:60+00:30"));
    try testing.expect(validateFormat(.date_time, "2026-01-01T00:29:60+00:30"));
}

test "mutation 2026-11-27: the messages of local_time, local_date_time and iso3166_2" {
    const cases = [_]struct { f: Format, want: []const u8 }{
        .{ .f = .local_time, .want = "Input should be a valid local time" },
        .{ .f = .local_date_time, .want = "Input should be a valid local date-time" },
        .{ .f = .iso3166_2, .want = "Input should be a valid ISO 3166-2 subdivision code" },
    };
    for (cases) |c| {
        const rules = [_]Rule{.{ .field = "t", .kind = .string, .format = c.f }};
        var rep = try validateJson(testing.allocator, "{\"t\":\"x\"}", &rules);
        defer rep.deinit();
        try testing.expectEqual(@as(usize, 1), rep.errors.len);
        try testing.expectEqualStrings("format", rep.errors[0].code);
        try testing.expectEqualStrings(c.want, rep.errors[0].message);
    }
}

test "mutation 2026-11-27: a userinfo may hold '@' and ':' (Go splits the authority at the last '@')" {
    // RFC 3986 gives `userinfo` no '@', Go's net/url (the reference) accepts one and splits at the
    // last: the host is `host`, which has no port to check.
    try testing.expect(validateFormat(.uri, "http://a@b:c@host/"));
    try testing.expect(validateFormat(.uri, "http://u:p@host:8080/"));
    try testing.expect(!validateFormat(.uri, "http://u:p@host:80x/"));
}

test "mutation 2026-11-27: parseQueryLeaky runs the cross rule of the rule it belongs to" {
    const Range = struct {
        lo: u32 = 0,
        hi: u32 = 0,
        pub const validate_rules: []const Rule = &.{
            .{ .field = "lo", .kind = .int },
            .{ .field = "hi", .kind = .int, .cross = &.{.{ .op = .gte_field, .other = "lo" }} },
        };
    };
    var arena: std.heap.ArenaAllocator = .init(testing.allocator);
    defer arena.deinit();
    const ok = (try parseQueryLeaky(Range, arena.allocator(), "lo=3&hi=9", .{})).ok;
    try testing.expectEqual(@as(u32, 9), ok.hi);
    const bad = try parseQueryLeaky(Range, arena.allocator(), "lo=9&hi=3", .{});
    try testing.expect(bad == .invalid);
    try testing.expectEqual(@as(usize, 1), bad.invalid.errors.len);
    try testing.expectEqualStrings("hi", bad.invalid.errors[0].path);
    try testing.expectEqualStrings("greater_than_equal_field", bad.invalid.errors[0].code);
}

test "mutation 2026-11-27: every middleware answers problem+json, for the limit, parse and typed paths too" {
    var probe: Probe = .{};
    var r = router.Router.init(testing.allocator);
    defer r.deinit();
    r.state = &probe;
    const shallow: Body = .{ .gpa = testing.allocator, .schema = &thing_schema, .limits = .{ .max_depth = 1 }, .problem = .{} };
    const g1 = try r.group("/limit");
    try g1.use(shallow.middleware());
    try g1.post("/run", hEchoBody);
    const plain_body: Body = .{ .gpa = testing.allocator, .schema = &thing_schema, .problem = .{} };
    const g2 = try r.group("/parse");
    try g2.use(plain_body.middleware());
    try g2.post("/run", hEchoBody);
    const typed: TypedThing = .{ .gpa = testing.allocator, .problem = .{} };
    const g3 = try r.group("/typed");
    try g3.use(typed.middleware());
    try g3.post("/run", hTypedThing);
    const params_mw: PathParams = .{ .gpa = testing.allocator, .schema = &id_schema, .problem = .{} };
    const g4 = try r.group("/users");
    try g4.use(params_mw.middleware());
    try g4.get("/:id", hUserById);

    var buf: [2048]u8 = undefined;
    const answers = [_][]const u8{
        runWire(&r, postWire("/limit/run", "{\"a\":{\"b\":1}}"), &buf),
    };
    try expectStatus(answers[0], "400");
    try testing.expect(std.mem.find(u8, answers[0], "Content-Type: application/problem+json\r\n") != null);
    try testing.expect(std.mem.find(u8, bodyOf(answers[0]), "\"status\":400") != null);

    var buf2: [2048]u8 = undefined;
    const parse = runWire(&r, postWire("/parse/run", "{\"name\":"), &buf2);
    try expectStatus(parse, "400");
    try testing.expect(std.mem.find(u8, parse, "Content-Type: application/problem+json\r\n") != null);

    var buf3: [2048]u8 = undefined;
    const ty = runWire(&r, postWire("/typed/run", "{\"name\":\"gear\",\"qty\":\"many\"}"), &buf3);
    try expectStatus(ty, "400");
    try testing.expect(std.mem.find(u8, ty, "Content-Type: application/problem+json\r\n") != null);

    var buf4: [2048]u8 = undefined;
    const pp = runWire(&r, getWire("/users/abc"), &buf4);
    try expectStatus(pp, "400");
    try testing.expect(std.mem.find(u8, pp, "Content-Type: application/problem+json\r\n") != null);
    try testing.expect(!probe.invoked);
}

// ── integer bounds, digit for digit ─────────────────────────────────────────
//
// Each test holds one path to the values around both ends of every type in
// `edge_types`. A miss is printed and counted, not returned at once, so a run
// against a broken bound names every type and value it breaks.

const edge_types = .{ i64, u64, u63, i54, u53, u54, i128 };

/// A value and what it must answer: accepted when `code` is empty.
const EdgeCase = struct { text: []const u8, code: []const u8 = "", param: []const u8 = "" };

fn digitsOf(comptime n: comptime_int) []const u8 {
    return std.fmt.comptimePrint("{d}", .{n});
}

/// The integers around both ends of `T`, and a float-spelled value on and past
/// each end (`spelled`: a query or path integer has no such spelling).
fn edgeCases(comptime T: type, comptime spelled: bool) []const EdgeCase {
    comptime {
        @setEvalBranchQuota(1_000_000);
        const lo: comptime_int = std.math.minInt(T);
        const hi: comptime_int = std.math.maxInt(T);
        const below: EdgeCase = .{ .text = digitsOf(lo - 1), .code = "greater_than_equal", .param = digitsOf(lo) };
        const above: EdgeCase = .{ .text = digitsOf(hi + 1), .code = "less_than_equal", .param = digitsOf(hi) };
        const ints = [_]EdgeCase{
            below,
            .{ .text = digitsOf(lo) },
            .{ .text = digitsOf(hi) },
            above,
            .{ .text = digitsOf(lo * 1000 - 1), .code = below.code, .param = below.param },
            .{ .text = digitsOf(hi * 1000), .code = above.code, .param = above.param },
        };
        if (!spelled) return &ints;
        return &(ints ++ [_]EdgeCase{
            .{ .text = digitsOf(lo) ++ ".0" },
            .{ .text = digitsOf(lo * 2 - 1) ++ ".0", .code = below.code, .param = below.param },
            .{ .text = digitsOf(hi + 1) ++ ".0", .code = above.code, .param = above.param },
            .{ .text = "-1e40", .code = below.code, .param = below.param },
            .{ .text = "1e40", .code = above.code, .param = above.param },
        });
    }
}

/// 0 when `report` (null: accepted) is exactly what `c` asks for at `path`,
/// else 1, with both printed.
fn edgeMiss(comptime T: type, what: []const u8, c: EdgeCase, path: []const u8, report: ?*const Report) !usize {
    const errors: []const Error = if (report) |r| r.errors else &.{};
    var buf: [160]u8 = undefined;
    const side: []const u8 = if (std.mem.eql(u8, c.code, "less_than_equal")) "less" else "greater";
    const message = try std.mem.print(&buf, "Input should be {s} than or equal to {s}", .{ side, c.param });
    const right = if (c.code.len == 0) errors.len == 0 else errors.len == 1 and
        std.mem.eql(u8, errors[0].path, path) and std.mem.eql(u8, errors[0].code, c.code) and
        std.mem.eql(u8, errors[0].param, c.param) and std.mem.eql(u8, errors[0].message, message);
    if (right) return 0;
    std.debug.print("\n{s} {s} {s}: want '{s}' {s} {s}\n", .{ @typeName(T), what, c.text, path, c.code, c.param });
    for (errors) |e| std.debug.print("  got '{s}' {s} {s}: {s}\n", .{ e.path, e.code, e.param, e.message });
    if (errors.len == 0) std.debug.print("  got no error\n", .{});
    return 1;
}

/// Both typed entry points and every path under them on the body `{"n":<text>}`,
/// `{"a":[0,<text>]}` or, with `B` a slice, `[0,<text>]`.
fn edgeTyped(comptime T: type, comptime B: type, comptime c: EdgeCase, comptime body: []const u8, path: []const u8) !usize {
    var misses: usize = 0;
    var tree = try parseInto(B, testing.allocator, body);
    defer tree.deinit();
    misses += try edgeMiss(T, "parseInto", c, path, if (tree == .invalid) &tree.invalid else null);
    var arena: std.heap.ArenaAllocator = .init(testing.allocator);
    defer arena.deinit();
    const leaky = try parseIntoLeaky(B, arena.allocator(), body, .{});
    misses += try edgeMiss(T, "parseIntoLeaky", c, path, if (leaky == .invalid) &leaky.invalid else null);
    const multi = try parseMultiPass(B, arena.allocator(), body, .{}, &.{});
    misses += try edgeMiss(T, "parseMultiPass", c, path, if (multi == .invalid) &multi.invalid else null);
    if (misses != 0) return misses;
    // `parseIntoLeaky` keeps a 128-bit type off both: std's token decoder
    // panics on a float-spelled 2^127.
    if (comptime !wideInt(B, 113)) {
        _ = try expectOnePassAgrees(B, body, .{});
        _ = try expectCompiledAgrees(B, body, .{});
    }
    if (tree == .ok) try testing.expectEqualDeep(tree.ok.value, leaky.ok);
    return 0;
}

fn edgeJson(comptime T: type, what: []const u8, c: EdgeCase, body: []const u8, schema: []const Rule, path: []const u8) !usize {
    var tree = try validateJson(testing.allocator, body, schema);
    defer tree.deinit();
    var stream = try validateJsonStreaming(testing.allocator, body, schema, .{});
    defer stream.deinit();
    return try edgeMiss(T, what, c, path, &tree) + try edgeMiss(T, what, c, path, &stream);
}

test "integer bounds: a member of a body, tree and streaming, typed and by schema" {
    var misses: usize = 0;
    inline for (edge_types) |T| {
        const B = struct { n: T };
        inline for (comptime edgeCases(T, true)) |c| {
            const body = "{\"n\":" ++ c.text ++ "}";
            misses += try edgeTyped(T, B, c, body, "n");
            misses += try edgeJson(T, "validateJson", c, body, comptime rulesFor(B), "n");
        }
    }
    try testing.expectEqual(@as(usize, 0), misses);
}

test "integer bounds: an array's items, in a member and as the root" {
    var misses: usize = 0;
    inline for (edge_types) |T| {
        const B = struct { a: []const T };
        inline for (comptime edgeCases(T, true)) |c| {
            const body = "{\"a\":[0," ++ c.text ++ "]}";
            misses += try edgeTyped(T, B, c, body, "a[1]");
            misses += try edgeJson(T, "validateJson items", c, body, comptime rulesFor(B), "a[1]");
            misses += try edgeTyped(T, []const T, c, "[0," ++ c.text ++ "]", "[1]");
        }
    }
    try testing.expectEqual(@as(usize, 0), misses);
}

test "integer bounds: a query value and a path value" {
    var misses: usize = 0;
    inline for (edge_types) |T| {
        const Q = struct { n: T };
        const schema = comptime rulesFor(Q);
        inline for (comptime edgeCases(T, false)) |c| {
            var q = try validateQuery(testing.allocator, "n=" ++ c.text, schema);
            defer q.deinit();
            misses += try edgeMiss(T, "validateQuery", c, "n", &q);

            var params: router.Params = .{};
            params.entries[0] = .{ .name = "n", .value = c.text };
            params.len = 1;
            var p = try validateParams(testing.allocator, &params, schema);
            defer p.deinit();
            misses += try edgeMiss(T, "validateParams", c, "n", &p);

            var arena: std.heap.ArenaAllocator = .init(testing.allocator);
            defer arena.deinit();
            const typed = try parseQueryLeaky(Q, arena.allocator(), "n=" ++ c.text, .{});
            misses += try edgeMiss(T, "parseQueryLeaky", c, "n", if (typed == .invalid) &typed.invalid else null);
            if (typed == .ok) try testing.expectEqual(try std.fmt.parseInt(T, c.text, 10), typed.ok.n);
        }
    }
    try testing.expectEqual(@as(usize, 0), misses);
}

test "integer bounds: inside an any_of alternative" {
    var misses: usize = 0;
    inline for (edge_types) |T| {
        const schema = [_]Rule{.{ .field = "n", .kind = .int, .any_of = &.{comptime ruleForType(T)} }};
        inline for (comptime edgeCases(T, true), 0..) |c, i| {
            const body = "{\"n\":" ++ c.text ++ "}";
            const want: []const [2][]const u8 = if (c.code.len == 0) &.{} else &.{.{ "n", "any_of" }};
            expectBoth(body, &schema, want) catch |err| {
                if (err != error.TestExpectedEqual) return err;
                std.debug.print("  {s} any_of {s}\n", .{ @typeName(T), c.text });
                misses += 1;
            };
            if (i >= comptime edgeCases(T, false).len) continue;
            var q = try validateQuery(testing.allocator, "n=" ++ c.text, &schema);
            defer q.deinit();
            if (q.ok() != (c.code.len == 0)) {
                std.debug.print("\n{s} any_of query {s}\n", .{ @typeName(T), c.text });
                misses += 1;
            }
        }
    }
    try testing.expectEqual(@as(usize, 0), misses);
}

test "integer bounds: the exported minimum and maximum are the type's own, as integers" {
    @setEvalBranchQuota(1_000_000);
    var misses: usize = 0;
    inline for (edge_types) |T| {
        const want = comptime "\"minimum\":" ++ digitsOf(std.math.minInt(T)) ++ ",\"maximum\":" ++ digitsOf(std.math.maxInt(T)) ++ "}";
        const B = struct { n: T, a: []const T };
        var out: std.Io.Writer.Allocating = .init(testing.allocator);
        defer out.deinit();
        try writeJsonSchemaFor(B, &out.writer);
        try writeJsonSchema(comptime rulesFor(B), &out.writer);
        try writeJsonSchemaRoot(&comptime rootRuleFor([]const T), &out.writer);
        const n = std.mem.count(u8, out.written(), want);
        if (n != 5) {
            std.debug.print("\n{s}: {d} of 5 times {s} in {s}\n", .{ @typeName(T), n, want, out.written() });
            misses += 1;
        }
    }
    try testing.expectEqual(@as(usize, 0), misses);
}

test "rulesFor: min_int/max_int only where the f64 does not say the bound digit for digit" {
    const B = struct { a: i54, b: u53, c: u54, d: i64, e: u128, f: u200, g: u8 };
    const s = comptime rulesFor(B);
    const want = [_][2]?i128{
        .{ -9007199254740992, null },
        .{ null, null },
        .{ null, 18014398509481983 },
        .{ std.math.minInt(i64), std.math.maxInt(i64) },
        .{ null, null },
        .{ null, null },
        .{ null, null },
    };
    for (s, want) |r, w| {
        try testing.expectEqual(w[0], r.min_int);
        try testing.expectEqual(w[1], r.max_int);
        // The f64 pair is what it was, whatever stands beside it.
        try testing.expect(r.min != null and r.max != null);
    }
    try testing.expectEqual(@as(?f64, 0x1p63), s[3].max);
}

test "min_int/max_int beside min/max: both hold, one error names the tighter" {
    const gte = "greater_than_equal";
    const lte = "less_than_equal";
    const Case = struct { rule: Rule, value: []const u8, code: []const u8 = "", param: []const u8 = "" };
    const cases = [_]Case{
        // The f64 is the tighter one, then the integer, then they are equal.
        .{ .rule = .{ .field = "n", .kind = .int, .max = 100, .max_int = 1000 }, .value = "101", .code = lte, .param = "100" },
        .{ .rule = .{ .field = "n", .kind = .int, .max = 100, .max_int = 1000 }, .value = "1001", .code = lte, .param = "100" },
        .{ .rule = .{ .field = "n", .kind = .int, .max = 1000, .max_int = 100 }, .value = "101", .code = lte, .param = "100" },
        .{ .rule = .{ .field = "n", .kind = .int, .max = 1000, .max_int = 100 }, .value = "1001", .code = lte, .param = "100" },
        .{ .rule = .{ .field = "n", .kind = .int, .max = 0x1p60, .max_int = 1 << 60 }, .value = "1152921504606846977", .code = lte, .param = "1152921504606846976" },
        .{ .rule = .{ .field = "n", .kind = .int, .min = 5, .min_int = -5 }, .value = "4", .code = gte, .param = "5" },
        .{ .rule = .{ .field = "n", .kind = .int, .min = 5, .min_int = -5 }, .value = "-6", .code = gte, .param = "5" },
        .{ .rule = .{ .field = "n", .kind = .int, .min = -5, .min_int = 5 }, .value = "4", .code = gte, .param = "5" },
        .{ .rule = .{ .field = "n", .kind = .int, .min = -0x1p60, .min_int = -(1 << 60) }, .value = "-1152921504606846977", .code = gte, .param = "-1152921504606846976" },
        .{ .rule = .{ .field = "n", .kind = .int, .min = -5, .min_int = 5, .max = 9, .max_int = 7 }, .value = "7" },
        .{ .rule = .{ .field = "n", .kind = .int, .min = -5, .min_int = 5, .max = 9, .max_int = 7 }, .value = "5" },
        // A float value is held to an integer bound, on a float and an `.any` rule too.
        .{ .rule = .{ .field = "n", .kind = .float, .max_int = 7 }, .value = "7.5", .code = lte, .param = "7" },
        .{ .rule = .{ .field = "n", .kind = .float, .max_int = 7 }, .value = "7.0" },
        .{ .rule = .{ .field = "n", .kind = .float, .min_int = 7 }, .value = "6.5", .code = gte, .param = "7" },
        .{ .rule = .{ .field = "n", .min_int = 7 }, .value = "6", .code = gte, .param = "7" },
        .{ .rule = .{ .field = "n", .min_int = 7 }, .value = "\"6\"" },
        // Past i128 on both sides, as digits and as a number no f64 holds.
        .{ .rule = .{ .field = "n", .kind = .int, .max_int = std.math.maxInt(i128) }, .value = "170141183460469231731687303715884105728", .code = lte, .param = "170141183460469231731687303715884105727" },
        .{ .rule = .{ .field = "n", .kind = .int, .min_int = std.math.minInt(i128) }, .value = "-170141183460469231731687303715884105729", .code = gte, .param = "-170141183460469231731687303715884105728" },
        .{ .rule = .{ .field = "n", .kind = .int, .min_int = std.math.minInt(i128) }, .value = "170141183460469231731687303715884105728" },
        .{ .rule = .{ .field = "n", .kind = .float, .max_int = 7 }, .value = "1e400", .code = lte, .param = "7" },
        // A NaN bound refuses everything and is the one named.
        .{ .rule = .{ .field = "n", .kind = .int, .max = std.math.nan(f64), .max_int = 7 }, .value = "1", .code = lte, .param = "nan" },
        .{ .rule = .{ .field = "n", .kind = .int, .min = std.math.nan(f64), .min_int = 7 }, .value = "9", .code = gte, .param = "nan" },
        .{ .rule = .{ .field = "n", .kind = .float, .max = std.math.nan(f64) }, .value = "1.5", .code = lte, .param = "nan" },
        .{ .rule = .{ .field = "n", .kind = .float, .min = std.math.nan(f64) }, .value = "1.5", .code = gte, .param = "nan" },
    };
    for (cases) |c| {
        var buf: [96]u8 = undefined;
        const body = try std.mem.print(&buf, "{{\"n\":{s}}}", .{c.value});
        const edge: EdgeCase = .{ .text = c.value, .code = c.code, .param = c.param };
        try testing.expectEqual(@as(usize, 0), try edgeJson(i128, "both", edge, body, &.{c.rule}, "n"));
    }
    // A query's NaN is outside an integer bound, as it is outside an f64 one.
    const q = [_]Rule{.{ .field = "x", .kind = .float, .min_int = 0, .max_int = 9 }};
    var r = try validateQuery(testing.allocator, "x=nan", &q);
    defer r.deinit();
    try testing.expectEqual(@as(usize, 2), r.errors.len);
    try testing.expectEqualStrings(gte, r.errors[0].code);
    try testing.expectEqualStrings(lte, r.errors[1].code);

    // The export states the tighter one, once.
    var out: std.Io.Writer.Allocating = .init(testing.allocator);
    defer out.deinit();
    try writeJsonSchema(&.{
        .{ .field = "a", .kind = .int, .min = 5, .min_int = -5, .max = 1000, .max_int = 100 },
        .{ .field = "b", .kind = .int, .min = -5, .min_int = 5, .max = 100.5, .max_int = 101 },
    }, &out.writer);
    try testing.expect(std.mem.find(u8, out.written(), "\"a\":{\"type\":\"integer\",\"minimum\":5,\"maximum\":100}") != null);
    try testing.expect(std.mem.find(u8, out.written(), "\"b\":{\"type\":\"integer\",\"minimum\":5,\"maximum\":100.5}") != null);
}

test "min_int/max_int beside min/max past 2^53: the tighter f64 refuses a value that rounds to it" {
    const lte = "less_than_equal";
    const gte = "greater_than_equal";
    const two60 = 1 << 60;
    // The f64 is the tighter one; the value is one past it and the same double.
    const f64_max = [_]Rule{.{ .field = "n", .kind = .int, .max = 0x1p60, .max_int = two60 + 1 }};
    const f64_min = [_]Rule{.{ .field = "n", .kind = .int, .min = -0x1p60, .min_int = -two60 - 1 }};
    // The integer is the tighter one, by one, under the same double.
    const int_max = [_]Rule{.{ .field = "n", .kind = .int, .max = 0x1p60, .max_int = two60 - 1 }};
    const int_min = [_]Rule{.{ .field = "n", .kind = .int, .min = -0x1p60, .min_int = -two60 + 1 }};
    const Case = struct { schema: []const Rule, edge: EdgeCase };
    for ([_]Case{
        .{ .schema = &f64_max, .edge = .{ .text = "1152921504606846977", .code = lte, .param = "1152921504606847000" } },
        .{ .schema = &f64_max, .edge = .{ .text = "1152921504606846976" } },
        .{ .schema = &f64_min, .edge = .{ .text = "-1152921504606846977", .code = gte, .param = "-1152921504606847000" } },
        .{ .schema = &f64_min, .edge = .{ .text = "-1152921504606846976" } },
        .{ .schema = &int_max, .edge = .{ .text = "1152921504606846976", .code = lte, .param = "1152921504606846975" } },
        .{ .schema = &int_max, .edge = .{ .text = "1152921504606846975" } },
        .{ .schema = &int_min, .edge = .{ .text = "-1152921504606846976", .code = gte, .param = "-1152921504606846975" } },
        .{ .schema = &int_min, .edge = .{ .text = "-1152921504606846975" } },
    }) |c| {
        var buf: [64]u8 = undefined;
        const body = try std.mem.print(&buf, "{{\"n\":{s}}}", .{c.edge.text});
        try testing.expectEqual(@as(usize, 0), try edgeJson(i64, "tighter", c.edge, body, c.schema, "n"));
    }
}

test "boundOrder: the nearest double decides as the integer itself would" {
    // `intFloatOrder` never rounds the integer: it is the reference. Every
    // power of two and its neighbours, either side of every double near it.
    for (0..127) |e| {
        const p = @as(i128, 1) << @intCast(e);
        for ([_]i128{ p - 1, p, p + 1, p + @divFloor(p, 3) }) |mag| for ([_]i128{ mag, -mag }) |a| {
            var buf: [48]u8 = undefined;
            const text = try std.mem.print(&buf, "{d}", .{a});
            const v: Value = if (std.math.cast(i64, a)) |i| .{ .integer = i } else .{ .number_string = text };
            const n = numValue(v).?;
            const inf = std.math.inf(f64);
            for ([_]f64{ n, std.math.nextAfter(f64, n, inf), std.math.nextAfter(f64, n, -inf), -n, 0, inf, -inf, std.math.nan(f64) }) |m| {
                try testing.expectEqual(intFloatOrder(a, m), boundOrder(v, n, m));
            }
        };
    }
}

test "integer bounds: what stays with an f64, the upper end of a u128 and a limit spelled as a float" {
    const U = struct { n: u128 };
    inline for (.{
        .{ "340282366920938463463374607431768211455", "" },
        .{ "340282366920938463463374607431768211456", "invalid" }, // 2^128: the f64 bound itself
        .{ "-1", "greater_than_equal" },
        .{ "1e40", "less_than_equal" },
    }) |c| {
        const body = "{\"n\":" ++ c[0] ++ "}";
        try expectTypedAgrees(U, body);
        var r = try parseInto(U, testing.allocator, body);
        defer r.deinit();
        try testing.expectEqualStrings(c[1], if (r == .invalid) r.invalid.errors[0].code else "");
    }
    // Inside the type as text, 2^63 as the f64 it is read as: both entry points refuse it.
    const I = struct { n: i64 };
    const body = "{\"n\":9223372036854775807.0}";
    try expectTypedAgrees(I, body);
    var r = try parseInto(I, testing.allocator, body);
    defer r.deinit();
    try expectError(&r.invalid, "n", "less_than_equal");
    // And so does the derived schema by itself, for each type whose limit an f64 rounds up.
    var misses: usize = 0;
    inline for (.{ i64, u64, u54 }) |T| {
        const limit = comptime digitsOf(std.math.maxInt(T));
        const c: EdgeCase = .{ .text = limit ++ ".0", .code = "less_than_equal", .param = limit };
        misses += try edgeJson(T, "validateJson", c, "{\"n\":" ++ limit ++ ".0}", comptime rulesFor(struct { n: T }), "n");
    }
    try testing.expectEqual(@as(usize, 0), misses);
    // A u128 inside its type, spelled as a float from 2^127 up.
    var wide = try parseInto(U, testing.allocator, "{\"n\":2e38}");
    defer wide.deinit();
    try testing.expectEqualStrings("invalid", wide.invalid.errors[0].code);
}
