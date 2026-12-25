// SPDX-License-Identifier: MIT

//! Verification (RFC 6376 §6 with RFC 8301 and RFC 8463).

const std = @import("std");
const rsa = @import("rsa");
const ct25519 = @import("ct25519");
const tags = @import("tags.zig");
const canon = @import("canon.zig");
const header = @import("header.zig");
const ToAscii = @import("idna.zig").ToAscii;
const record = @import("record.zig");

const Sha256 = std.crypto.hash.sha2.Sha256;
const Ed25519 = std.crypto.sign.Ed25519;
const Allocator = std.mem.Allocator;
const Canonicalization = canon.Canonicalization;

pub const Algorithm = enum {
    rsa_sha256,
    ed25519_sha256,

    /// The value of `a=`.
    pub fn name(a: Algorithm) []const u8 {
        return switch (a) {
            .rsa_sha256 => "rsa-sha256",
            .ed25519_sha256 => "ed25519-sha256",
        };
    }
};

/// The header field a `Verifier` checks and a `Signer` writes. What is not DKIM is for modules of
/// this repository.
pub const Format = enum {
    dkim,
    /// `ARC-Message-Signature` (RFC 8617 §4.1.2): `i=` is the instance, `v=` means nothing.
    arc_message,

    pub fn fieldName(f: Format) []const u8 {
        return switch (f) {
            .dkim => "DKIM-Signature",
            .arc_message => "ARC-Message-Signature",
        };
    }
};

/// What the lookup of a key record found.
pub const Answer = union(enum) {
    /// The text of the TXT record, its strings joined with nothing between them. It may point
    /// into the buffer the lookup was given or anywhere else that outlives the call.
    record: []const u8,
    /// No such name or no TXT record. Also the answer for several TXT records, whose meaning
    /// RFC 6376 §3.6.2.2 leaves undefined.
    none,
    /// A failure that may pass: SERVFAIL, a timeout.
    temporary_failure,
};

/// The caller's way to the DNS. `name` is `<selector>._domainkey.<domain>`; `buf` has
/// `VerifyOptions.max_key_record` bytes.
pub const Lookup = struct {
    context: ?*anyopaque = null,
    lookupFn: *const fn (context: ?*anyopaque, name: []const u8, buf: []u8) Answer,
};

pub const VerifyOptions = struct {
    /// The header section: every field with its CRLF.
    max_header_bytes: usize = 256 * 1024,
    max_header_fields: usize = 1000,
    /// Signatures evaluated, from the top of the message; the rest are counted in
    /// `Verification.signatures_ignored`.
    max_signatures: usize = 8,
    /// Names in one `h=`.
    max_signed_headers: usize = 512,
    /// Longest key record taken.
    max_key_record: usize = 4096,
    /// A signature whose `l=` leaves part of the body unsigned is `permfail`
    /// (`body_partly_unsigned`): anybody can append to such a message and the signature still
    /// verifies (RFC 6376 §8.2). True reports it as `pass` with `unsigned_body_bytes`.
    allow_unsigned_body: bool = false,
    /// Internationalized mail (RFC 8616): `d=`, `s=` and `i=` may then hold U-labels, and the
    /// key is asked for under their A-labels. `idnaToAscii` is the converter of this repository.
    /// Null refuses such a signature (`syntax_error`).
    idna: ?ToAscii = null,
};

pub const Status = enum { pass, permfail, tempfail };

pub const Reason = enum {
    /// Passed.
    none,
    /// `DKIM-Signature` is not a tag list, or a value in it has no meaning.
    syntax_error,
    duplicate_tag,
    missing_tag,
    /// `v=` is not `1`.
    unsupported_version,
    unsupported_algorithm,
    /// `rsa-sha1` (RFC 8301 §3.1).
    weak_algorithm,
    unsupported_canonicalization,
    unsupported_query_method,
    /// `i=` is not in `d=` or below it.
    domain_mismatch,
    /// `h=` does not name `From`.
    from_not_signed,
    /// `x=` is in the past.
    expired,
    /// `l=` is larger than the canonical body.
    body_length_exceeds_body,
    no_key,
    /// The lookup failed for now: `tempfail`.
    key_unavailable,
    /// The record is not a usable key record.
    key_syntax_error,
    key_revoked,
    /// The record's `h=` does not allow sha256.
    unacceptable_hash,
    /// The record's `s=` does not include `email`.
    unacceptable_service,
    /// The record's `k=` is not the key type of `a=`.
    wrong_key_type,
    /// An RSA key under 1024 bits (RFC 8301 §3.2).
    key_too_small,
    /// The record has `t=s` and `i=` names a subdomain.
    subdomain_not_allowed,
    body_hash_mismatch,
    signature_mismatch,
    /// The signature verifies, but the message has more `From` fields than it covers: the
    /// added one is unsigned and may be the one a reader sees (RFC 6376 §8.15).
    from_unsigned_instance,
    /// The signature verifies, but `l=` leaves part of the body unsigned
    /// (`VerifyOptions.allow_unsigned_body`).
    body_partly_unsigned,
};

/// One signature's verdict. Strings belong to the `Verification`. A signature refused before
/// a tag was read leaves that member at its default.
///
/// A pass says that `domain` signed the message. It says nothing about the `From` address:
/// comparing the two (DMARC alignment) is the caller's.
pub const Result = struct {
    status: Status,
    reason: Reason,
    /// The index of this `DKIM-Signature` among the header fields, from the top.
    header_index: usize,
    algorithm: ?Algorithm = null,
    /// `d=`, as the field has it: with U-labels in internationalized mail.
    domain: []const u8 = "",
    /// `d=` in A-labels, the form to compare with another domain; equal to `domain` when that is
    /// ASCII.
    domain_ascii: []const u8 = "",
    /// `b=` without its white space, to tell signatures of one domain apart (`header.b`,
    /// RFC 6008); empty when it is not base64.
    signature: []const u8 = "",
    /// `s=`
    selector: []const u8 = "",
    /// `i=`, decoded; `@<domain>` when absent. The part before the `@` is the signer's own text and
    /// may hold any byte, line breaks included: quote it before writing it into a header or a log.
    identity: []const u8 = "",
    /// The names of `h=`, in its order.
    signed_headers: []const []const u8 = &.{},
    header_canonicalization: Canonicalization = .simple,
    body_canonicalization: Canonicalization = .simple,
    /// `t=`
    timestamp: ?u64 = null,
    /// `x=`
    expiration: ?u64 = null,
    /// `l=`
    body_length_limit: ?u64 = null,
    /// Bytes of the canonical body past `l=`, which the signature does not cover.
    unsigned_body_bytes: u64 = 0,
    /// The key record has `t=y`: the domain is testing, and RFC 6376 §3.6.1 asks that its
    /// messages be treated as unsigned whatever `status` says.
    testing: bool = false,
};

pub const Verification = struct {
    /// Top signature first.
    results: []const Result,
    /// Signatures past `max_signatures`, not evaluated.
    signatures_ignored: usize,
    /// `From` fields in the message.
    from_fields: usize,
    /// The value of the `From` field as it is in the message (folds included), for the
    /// caller's alignment check; null unless there is exactly one.
    from: ?[]const u8,
    arena: std.heap.ArenaAllocator,

    pub fn deinit(v: *Verification) void {
        v.arena.deinit();
    }
};

const Signature = struct {
    result: Result,
    field: header.Field = undefined,
    /// Range of the value of `b=` in `field.raw`.
    b_start: usize = 0,
    b_end: usize = 0,
    body_hash: []const u8 = "",
    value: []const u8 = "",
    /// `s=` and the domain of `i=`, in A-labels.
    selector_ascii: []const u8 = "",
    identity_domain_ascii: ?[]const u8 = null,
    /// Body bytes still to be hashed.
    remaining: u64 = std.math.maxInt(u64),
    hash: Sha256 = .init(.{}),

    fn live(s: *const Signature) bool {
        return s.result.reason == .none;
    }
};

const BodySink = struct {
    signatures: []Signature,
    how: Canonicalization,
    total: *u64,

    pub fn write(s: BodySink, bytes: []const u8) void {
        s.total.* += bytes.len;
        for (s.signatures) |*sig| {
            if (!sig.live() or sig.result.body_canonicalization != s.how) continue;
            const n: usize = @intCast(@min(bytes.len, sig.remaining));
            sig.hash.update(bytes[0..n]);
            sig.remaining -= n;
        }
    }
};

/// Verifies a message given in pieces of any size, the header section first. The body is not
/// stored: every signature is checked in one pass.
pub const Verifier = struct {
    gpa: Allocator,
    options: VerifyOptions,
    /// Set before the first `update`. For `.arc_message` only the field with the highest instance is
    /// checked.
    format: Format = .dkim,
    arena: std.heap.ArenaAllocator,
    head: header.Head = .{},
    signatures: std.ArrayList(Signature) = .empty,
    bodies: [2]canon.Body = .{ .{ .how = .simple }, .{ .how = .relaxed } },
    totals: [2]u64 = .{ 0, 0 },
    used_bodies: [2]bool = .{ false, false },
    ignored: usize = 0,
    from_fields: usize = 0,
    from: ?[]const u8 = null,

    pub const Error = header.Error || Allocator.Error;

    pub fn init(gpa: Allocator, options: VerifyOptions) Verifier {
        return .{ .gpa = gpa, .options = options, .arena = .init(gpa) };
    }

    pub fn deinit(v: *Verifier) void {
        v.head.deinit(v.gpa);
        v.signatures.deinit(v.gpa);
        v.arena.deinit();
        v.* = undefined;
    }

    fn limits(v: *const Verifier) header.Limits {
        return .{ .max_bytes = v.options.max_header_bytes, .max_fields = v.options.max_header_fields };
    }

    /// The next piece of the message. After an error only `deinit` is allowed.
    pub fn update(v: *Verifier, bytes: []const u8) Error!void {
        var rest = bytes;
        if (!v.head.done) {
            const used = try v.head.feed(v.gpa, v.limits(), rest) orelse return;
            rest = rest[used..];
            try v.setup();
        }
        for (&v.bodies, 0..) |*body, i| {
            if (!v.used_bodies[i]) continue;
            body.update(rest, v.sink(i));
        }
    }

    fn sink(v: *Verifier, i: usize) BodySink {
        return .{ .signatures = v.signatures.items, .how = v.bodies[i].how, .total = &v.totals[i] };
    }

    fn setup(v: *Verifier) Error!void {
        var from_value: []const u8 = "";
        for (v.head.fields.items) |f| if (f.is("from")) {
            v.from_fields += 1;
            from_value = f.value();
        };
        if (v.from_fields == 1) v.from = try v.arena.allocator().dupe(u8, from_value);

        const only = if (v.format == .arc_message) v.latestInstance() orelse return else null;
        for (v.head.fields.items, 0..) |f, i| {
            if (!f.is(v.format.fieldName()) or (only != null and only.? != i)) continue;
            if (v.signatures.items.len >= v.options.max_signatures) {
                v.ignored += 1;
                continue;
            }
            var s: Signature = .{ .result = .{ .status = .permfail, .reason = .none, .header_index = i }, .field = f };
            s.result.reason = try v.parseSignature(&s);
            if (s.live()) v.used_bodies[@backingInt(s.result.body_canonicalization)] = true;
            try v.signatures.append(v.gpa, s);
        }
    }

    /// The first field with the highest `i=`; fields without a usable one are passed over.
    fn latestInstance(v: *const Verifier) ?usize {
        var best: ?usize = null;
        var highest: u8 = 0;
        for (v.head.fields.items, 0..) |f, i| {
            if (!f.is(v.format.fieldName())) continue;
            var list: tags.List = .{};
            tags.parse(&list, f.value()) catch continue;
            const value = (list.get("i") orelse continue).value;
            const at = tags.instanceAt(value) orelse continue;
            const n = at.n;
            if (at.end != value.len or n <= highest) continue;
            highest = n;
            best = i;
        }
        return best;
    }

    /// Fills `s` from its tags (§6.1.1); the return is why it is refused, `.none` if it is not.
    fn parseSignature(v: *Verifier, s: *Signature) Allocator.Error!Reason {
        const a = v.arena.allocator();
        const r = &s.result;
        const value = s.field.value();
        var list: tags.List = .{};
        tags.parseWith(&list, value, v.options.idna != null) catch |err| return switch (err) {
            error.DuplicateTag => .duplicate_tag,
            error.Syntax, error.TooManyTags => .syntax_error,
        };

        // What identifies the signature in a report is read first.
        if (list.get("b")) |t| r.signature = try signatureText(a, t.value);
        if (list.get("d")) |t| {
            r.domain_ascii = try v.aLabels(t.value) orelse return .syntax_error;
            r.domain = try a.dupe(u8, t.value);
        }
        if (list.get("s")) |t| {
            s.selector_ascii = try v.aLabels(t.value) orelse return .syntax_error;
            r.selector = try a.dupe(u8, t.value);
        }
        if (v.format == .dkim) {
            const version = list.get("v") orelse return .missing_tag;
            if (!std.mem.eql(u8, version.value, "1")) return .unsupported_version;
        }
        const alg = list.get("a") orelse return .missing_tag;
        const b = list.get("b") orelse return .missing_tag;
        const bh = list.get("bh") orelse return .missing_tag;
        const h = list.get("h") orelse return .missing_tag;
        if (r.domain.len == 0 or r.selector.len == 0) return .missing_tag;

        if (std.ascii.eqlIgnoreCase(alg.value, "rsa-sha256")) {
            r.algorithm = .rsa_sha256;
        } else if (std.ascii.eqlIgnoreCase(alg.value, "ed25519-sha256")) {
            r.algorithm = .ed25519_sha256;
        } else if (std.ascii.eqlIgnoreCase(alg.value, "rsa-sha1")) {
            return .weak_algorithm;
        } else return .unsupported_algorithm;

        if (list.get("c")) |c| {
            var it = std.mem.splitScalar(u8, c.value, '/');
            r.header_canonicalization = canonicalizationName(it.first()) orelse return .unsupported_canonicalization;
            if (it.next()) |second|
                r.body_canonicalization = canonicalizationName(second) orelse return .unsupported_canonicalization;
            if (it.next() != null) return .unsupported_canonicalization;
        }

        var names: std.ArrayList([]const u8) = .empty;
        var from_listed: usize = 0;
        var it: tags.ColonList = .init(h.value);
        while (it.next()) |name| {
            if (v.format == .arc_message) {
                // empty names are in the ARC test suite; a seal may not be covered (§4.1.2)
                if (name.len == 0) continue;
                if (std.ascii.eqlIgnoreCase(name, "arc-seal")) return .syntax_error;
            }
            if (!header.isFieldName(name)) return .syntax_error;
            if (names.items.len >= v.options.max_signed_headers) return .syntax_error;
            if (std.ascii.eqlIgnoreCase(name, "from")) from_listed += 1;
            try names.append(a, try a.dupe(u8, name));
        }
        r.signed_headers = names.items;
        if (from_listed == 0 and v.format == .dkim) return .from_not_signed;

        if (v.format == .arc_message) {
            // `i=` was read by `latestInstance`; there is no identity
        } else if (list.get("i")) |t| {
            const buf = try a.alloc(u8, t.value.len);
            const identity = tags.qpDecode(t.value, buf) catch return .syntax_error;
            r.identity = identity;
            const at = std.mem.findScalarLast(u8, identity, '@') orelse return .syntax_error;
            const domain = try v.aLabels(identity[at + 1 ..]) orelse return .syntax_error;
            if (!tags.isSameOrSubdomain(domain, r.domain_ascii)) return .domain_mismatch;
            s.identity_domain_ascii = domain;
        } else {
            r.identity = try a.print("@{s}", .{r.domain});
            s.identity_domain_ascii = r.domain_ascii;
        }

        if (list.get("l")) |t| {
            r.body_length_limit = number(t.value, 76) orelse return .syntax_error;
            s.remaining = r.body_length_limit.?;
        }
        if (list.get("t")) |t| r.timestamp = number(t.value, 12) orelse return .syntax_error;
        if (list.get("x")) |t| {
            r.expiration = number(t.value, 12) orelse return .syntax_error;
            if (r.timestamp) |made| if (r.expiration.? <= made) return .syntax_error;
        }
        if (list.get("q")) |t| {
            var methods: tags.ColonList = .init(t.value);
            while (methods.next()) |m| {
                if (std.ascii.eqlIgnoreCase(m, "dns/txt")) break;
            } else return .unsupported_query_method;
        }

        const hash_buf = try a.alloc(u8, Sha256.digest_length);
        const body_hash = tags.base64Decode(bh.value, hash_buf) catch return .syntax_error;
        if (body_hash.len != Sha256.digest_length) return .syntax_error;
        s.body_hash = body_hash;
        const sig_buf = try a.alloc(u8, rsa.max_modulus_len);
        s.value = tags.base64Decode(b.value, sig_buf) catch return .syntax_error;
        if (s.value.len == 0) return .syntax_error;

        s.b_start = s.field.colon + 1 + b.raw_start;
        s.b_end = s.field.colon + 1 + b.raw_end;
        return .none;
    }

    /// `name` in the ASCII form a DNS query takes, in the arena; null when it is no name.
    fn aLabels(v: *Verifier, name: []const u8) Allocator.Error!?[]const u8 {
        const a = v.arena.allocator();
        for (name) |c| {
            if (c >= 0x80) break;
        } else return if (tags.isDomainName(name)) try a.dupe(u8, name) else null;
        const convert = v.options.idna orelse return null;
        if (!std.unicode.utf8ValidateSlice(name)) return null;
        const ascii = convert(a, name) catch |err| switch (err) {
            error.OutOfMemory => return error.OutOfMemory,
            error.InvalidDomain => return null,
        };
        return if (tags.isDomainName(ascii)) ascii else null;
    }

    /// The end of the message: asks `lookup` for the keys and returns the verdicts. `now` is
    /// seconds since 1970. Call once; `deinit` is still due.
    pub fn finish(v: *Verifier, lookup: Lookup, now: u64) Error!Verification {
        if (!v.head.done) {
            try v.head.end(v.gpa, v.limits());
            try v.setup();
        }
        for (&v.bodies, 0..) |*body, i| {
            if (v.used_bodies[i]) body.finish(v.sink(i));
        }
        const a = v.arena.allocator();
        const results = try a.alloc(Result, v.signatures.items.len);
        const key_buf = try a.alloc(u8, v.options.max_key_record);
        const used = try a.alloc(bool, v.head.fields.items.len);
        for (v.signatures.items, results) |*s, *out| {
            if (s.live()) s.result.reason = try v.check(s, lookup, now, key_buf, used);
            s.result.status = switch (s.result.reason) {
                .none => .pass,
                .key_unavailable => .tempfail,
                else => .permfail,
            };
            out.* = s.result;
        }
        const verification: Verification = .{
            .results = results,
            .signatures_ignored = v.ignored,
            .from_fields = v.from_fields,
            .from = v.from,
            .arena = v.arena,
        };
        v.arena = .init(v.gpa); // the results own the old one now
        v.signatures.clearRetainingCapacity();
        return verification;
    }

    /// §6.1.2 and §6.1.3.
    fn check(v: *Verifier, s: *Signature, lookup: Lookup, now: u64, key_buf: []u8, used: []bool) Allocator.Error!Reason {
        const a = v.arena.allocator();
        const r = &s.result;
        const total = v.totals[@backingInt(r.body_canonicalization)];
        if (r.body_length_limit) |l| {
            if (l <= total) r.unsigned_body_bytes = total - l;
        }
        if (r.expiration) |x| if (now > x) return .expired;
        if (r.body_length_limit) |l| if (l > total) return .body_length_exceeds_body;

        var body_hash: [Sha256.digest_length]u8 = undefined;
        s.hash.final(&body_hash);

        var data: std.ArrayList(u8) = .empty;
        defer data.deinit(v.gpa);
        @memset(used, false);
        const how = r.header_canonicalization;
        try header.appendSigned(&data, v.gpa, how, v.head.fields.items, r.signed_headers, used, r.header_index);
        // the signature field itself, the value of b= removed, without its CRLF
        const unsigned = try std.mem.concat(a, u8, &.{ s.field.raw[0..s.b_start], s.field.raw[s.b_end..] });
        try canon.appendHeader(&data, v.gpa, how, unsigned);
        var digest: [Sha256.digest_length]u8 = undefined;
        Sha256.hash(data.items[0 .. data.items.len - 2], &digest, .{});

        const checked = try checkDigest(a, lookup, .{
            .algorithm = r.algorithm.?,
            .domain = r.domain_ascii,
            .selector = s.selector_ascii,
            .identity_domain = if (v.format == .dkim) s.identity_domain_ascii.? else null,
            .body_hash_matches = std.mem.eql(u8, &body_hash, s.body_hash),
        }, &digest, s.value, key_buf);
        r.testing = checked.testing;
        if (checked.reason != .none) return checked.reason;

        var from_listed: usize = 0;
        for (r.signed_headers) |n| {
            if (std.ascii.eqlIgnoreCase(n, "from")) from_listed += 1;
        }
        if (v.from_fields > from_listed and (v.format == .dkim or from_listed > 0)) return .from_unsigned_instance;
        if (r.unsigned_body_bytes > 0 and !v.options.allow_unsigned_body) return .body_partly_unsigned;
        return .none;
    }
};

/// Which key a signature names, for `checkDigest`.
pub const KeyQuery = struct {
    algorithm: Algorithm,
    /// `d=` and `s=`; both have passed the name check.
    domain: []const u8,
    selector: []const u8,
    /// The domain of `i=` where the format has one.
    identity_domain: ?[]const u8 = null,
    /// False is `body_hash_mismatch`, told after what is wrong with the key.
    body_hash_matches: bool = true,
};

pub const Checked = struct {
    reason: Reason,
    /// The key record has `t=y`.
    testing: bool = false,
};

/// §6.1.2 and the last step of §6.1.3: fetches the key and checks `signature` over `digest`, the
/// SHA-256 of the header data. `key_buf` bounds the key record. For modules of this repository
/// (it trusts the names in `q`); may change between releases.
pub fn checkDigest(a: Allocator, lookup: Lookup, q: KeyQuery, digest: *const [Sha256.digest_length]u8, signature: []const u8, key_buf: []u8) Allocator.Error!Checked {
    const name = try a.print("{s}._domainkey.{s}", .{ q.selector, q.domain });
    const text = switch (lookup.lookupFn(lookup.context, name, key_buf)) {
        .record => |t| t,
        .none => return .{ .reason = .no_key },
        .temporary_failure => return .{ .reason = .key_unavailable },
    };
    if (text.len > key_buf.len) return .{ .reason = .key_syntax_error };
    var key: record.KeyRecord = undefined;
    record.KeyRecord.parse(&key, text) catch return .{ .reason = .key_syntax_error };
    return .{ .reason = checkWithKey(&key, q, digest, signature), .testing = key.testing };
}

fn checkWithKey(key: *const record.KeyRecord, q: KeyQuery, digest: *const [Sha256.digest_length]u8, signature: []const u8) Reason {
    if (!key.sha256_allowed) return .unacceptable_hash;
    if (key.key().len == 0) return .key_revoked;
    if (!key.email_allowed) return .unacceptable_service;
    const wanted: record.KeyType = switch (q.algorithm) {
        .rsa_sha256 => .rsa,
        .ed25519_sha256 => .ed25519,
    };
    if (key.key_type != wanted) return .wrong_key_type;
    if (key.no_subdomains) if (q.identity_domain) |domain| {
        if (!std.ascii.eqlIgnoreCase(domain, q.domain)) return .subdomain_not_allowed;
    };
    if (!q.body_hash_matches) return .body_hash_mismatch;
    switch (q.algorithm) {
        .rsa_sha256 => {
            const bits = rsa.PublicKey.modulusBitsFromDer(key.key()) catch return .key_syntax_error;
            if (bits < rsa.min_modulus_bits) return .key_too_small;
            const vk = rsa.VerifyKey.fromDer(key.key()) catch return .key_syntax_error;
            vk.verifyPkcs1v15Prehashed(Sha256, digest, signature) catch return .signature_mismatch;
        },
        .ed25519_sha256 => {
            // RFC 8463 §3: PureEdDSA over the SHA-256 of the header data.
            if (key.key().len != Ed25519.PublicKey.encoded_length) return .key_syntax_error;
            if (signature.len != Ed25519.Signature.encoded_length) return .signature_mismatch;
            ct25519.verifyEd25519Strict(signature[0..64].*, digest, key.key()[0..32].*) catch return .signature_mismatch;
        },
    }
    return .none;
}

/// The text of `b=` without its folds; empty when it is no base64 or longer than any signature
/// this module can check.
fn signatureText(a: Allocator, value: []const u8) Allocator.Error![]const u8 {
    const max = std.base64.standard.Encoder.calcSize(rsa.max_modulus_len);
    var out: std.ArrayList(u8) = .empty;
    for (value) |c| {
        if (c == ' ' or c == '\t' or c == '\r' or c == '\n') continue;
        if (out.items.len == max or (!std.ascii.isAlphanumeric(c) and c != '+' and c != '/' and c != '=')) return "";
        try out.append(a, c);
    }
    return out.items;
}

fn canonicalizationName(s: []const u8) ?Canonicalization {
    if (std.ascii.eqlIgnoreCase(s, "simple")) return .simple;
    if (std.ascii.eqlIgnoreCase(s, "relaxed")) return .relaxed;
    return null;
}

/// A decimal number of at most `max_digits` digits, saturating at the top of u64.
fn number(s: []const u8, max_digits: usize) ?u64 {
    if (s.len == 0 or s.len > max_digits) return null;
    var n: u64 = 0;
    for (s) |c| {
        if (!std.ascii.isDigit(c)) return null;
        n = n *| 10 +| (c - '0');
    }
    return n;
}

/// `Verifier` for a message held whole.
pub fn verify(gpa: Allocator, message: []const u8, lookup: Lookup, now: u64, options: VerifyOptions) Verifier.Error!Verification {
    var v: Verifier = .init(gpa, options);
    defer v.deinit();
    try v.update(message);
    return v.finish(lookup, now);
}
