// SPDX-License-Identifier: MIT

//! Signing (RFC 6376 §5 with RFC 8301 and RFC 8463).

const std = @import("std");
const rsa = @import("rsa");
const ct25519 = @import("ct25519");
const tags = @import("tags.zig");
const canon = @import("canon.zig");
const header = @import("header.zig");
const ToAscii = @import("idna.zig").ToAscii;
const Algorithm = @import("verify.zig").Algorithm;
const Format = @import("verify.zig").Format;

const Sha256 = std.crypto.hash.sha2.Sha256;
const Ed25519 = std.crypto.sign.Ed25519;
const Allocator = std.mem.Allocator;
const Canonicalization = canon.Canonicalization;

/// The smallest RSA key this module signs with (RFC 8301 §3.2 asks signers for 2048).
pub const min_signing_bits = 2048;

/// The names signed when the caller does not say (RFC 6376 §5.4.1), those present only.
pub const default_signed_headers = [_][]const u8{
    "From",           "Reply-To",     "Subject",                   "Date",                  "To",
    "Cc",             "Resent-Date",  "Resent-From",               "Resent-To",             "Resent-Cc",
    "In-Reply-To",    "References",   "List-Id",                   "List-Help",             "List-Unsubscribe",
    "List-Subscribe", "List-Post",    "List-Owner",                "List-Archive",          "Message-ID",
    "MIME-Version",   "Content-Type", "Content-Transfer-Encoding", "List-Unsubscribe-Post",
};

/// The private key. It stays with the caller; this module keeps only the pointer.
pub const Key = union(enum) {
    rsa: struct {
        secret: *const rsa.SecretKey,
        /// Base blinding of the private operation: `.csprng` or `.cached` for a key that
        /// signs what others wrote, `.none` to say it is not wanted.
        blinding: rsa.Blinding,
    },
    ed25519: *const Ed25519.KeyPair,
};

pub const SignOptions = struct {
    /// `d=`
    domain: []const u8,
    /// `s=`
    selector: []const u8,
    key: Key,
    /// `i=`: an address in `domain` or below it, `@sub.example.com` without a local part.
    identity: ?[]const u8 = null,
    header_canonicalization: Canonicalization = .relaxed,
    body_canonicalization: Canonicalization = .relaxed,
    /// Each field of these names that the message has is signed.
    headers: []const []const u8 = &default_signed_headers,
    /// Signed like `headers` and listed once more than the message has them, so a field of
    /// that name added later breaks the signature (§5.4).
    oversign: []const []const u8 = &.{"From"},
    /// `x=` is the time of signing plus this.
    expires_after: ?u64 = null,
    max_header_bytes: usize = 256 * 1024,
    max_header_fields: usize = 1000,
    /// Internationalized mail (RFC 8616): `domain`, `selector` and the domain of `identity` may
    /// then hold U-labels, written as given. `idnaToAscii` is the converter of this repository.
    idna: ?ToAscii = null,
    /// `z=`: a copy of each field of these names, for diagnosis. A verifier does not use it, and
    /// whatever is in these fields is then twice in the message (`Bcc` among them, if named).
    copied_headers: []const []const u8 = &.{},
    /// Longest `z=` value before folding; more is `error.CopiedHeadersTooLarge`.
    max_copied_bytes: usize = 4096,
};

pub const max_signed_headers = 512;

/// The finished `DKIM-Signature` field. It goes above the message as it is.
pub const Signature = struct {
    /// `DKIM-Signature: …` with its final CRLF, folded.
    field: []u8,
    gpa: Allocator,

    pub const name = "DKIM-Signature";

    /// What follows the colon, without the final CRLF: the value of a header that
    /// must be written unchanged (`smtp`'s `Header.verbatim`).
    pub fn value(s: Signature) []const u8 {
        return s.field[std.mem.findScalar(u8, s.field, ':').? + 1 .. s.field.len - 2];
    }

    pub fn deinit(s: *Signature) void {
        s.gpa.free(s.field);
        s.* = undefined;
    }
};

pub const InitError = Allocator.Error || error{
    InvalidDomain,
    InvalidSelector,
    /// `identity` has no `@`, or its domain is not `domain` or below it.
    InvalidIdentity,
    InvalidHeaderName,
    /// Neither `headers` nor `oversign` names `From` (§5.4).
    FromNotSigned,
    /// An RSA key under `min_signing_bits`.
    KeyTooSmall,
    InvalidExpiration,
};

pub const FinishError = header.Error || Allocator.Error || error{
    /// The message has no `From` field.
    MissingFrom,
    TooManySignedHeaders,
    /// The fields of `copied_headers` do not fit in `max_copied_bytes`.
    CopiedHeadersTooLarge,
    /// A time past the 12 digits of `t=` and `x=`.
    InvalidTime,
    /// The private key operation failed: a fault was detected, the blinding generator gave
    /// nothing usable, or an Ed25519 key pair whose halves do not match.
    SigningFailed,
};

const HashSink = struct {
    hash: *Sha256,
    pub fn write(s: HashSink, bytes: []const u8) void {
        s.hash.update(bytes);
    }
};

/// Signs a message given in pieces of any size, the header section first. The body is not
/// stored. The message must be in the form it will be sent in: CRLF line ends (a bare CR or
/// LF is `error.BareLineBreak`), before SMTP dot-stuffing.
pub const Signer = struct {
    gpa: Allocator,
    /// The slices in it must stay valid until `finish`.
    options: SignOptions,
    /// Set, with the instance (`i=`) of an `.arc_message`, before `finish`.
    format: Format = .dkim,
    instance: u32 = 1,
    head: header.Head = .{},
    body: canon.Body,
    hash: Sha256 = .init(.{}),
    /// The last byte of body seen was a CR.
    cr: bool = false,

    pub fn init(gpa: Allocator, options: SignOptions) InitError!Signer {
        var arena: std.heap.ArenaAllocator = .init(gpa);
        defer arena.deinit();
        const a = arena.allocator();
        const domain_ascii = try aLabels(a, options.idna, options.domain) orelse return error.InvalidDomain;
        if (try aLabels(a, options.idna, options.selector) == null) return error.InvalidSelector;
        if (options.identity) |identity| {
            const at = std.mem.findScalarLast(u8, identity, '@') orelse return error.InvalidIdentity;
            const domain = try aLabels(a, options.idna, identity[at + 1 ..]) orelse return error.InvalidIdentity;
            if (!tags.isSameOrSubdomain(domain, domain_ascii)) return error.InvalidIdentity;
        }
        for (options.copied_headers) |name| {
            if (!header.isFieldName(name)) return error.InvalidHeaderName;
        }
        var from = false;
        for ([_][]const []const u8{ options.headers, options.oversign }) |list| for (list) |name| {
            if (!header.isFieldName(name) or std.mem.findScalar(u8, name, ';') != null) return error.InvalidHeaderName;
            if (std.ascii.eqlIgnoreCase(name, "from")) from = true;
        };
        if (!from) return error.FromNotSigned;
        switch (options.key) {
            .rsa => |k| if (k.secret.n.bits() < min_signing_bits) return error.KeyTooSmall,
            .ed25519 => {},
        }
        if (options.expires_after) |e| if (e == 0) return error.InvalidExpiration;
        return .{ .gpa = gpa, .options = options, .body = .{ .how = options.body_canonicalization } };
    }

    pub fn deinit(s: *Signer) void {
        s.head.deinit(s.gpa);
        s.* = undefined;
    }

    fn limits(s: *const Signer) header.Limits {
        return .{ .max_bytes = s.options.max_header_bytes, .max_fields = s.options.max_header_fields };
    }

    /// The next piece of the message. After an error only `deinit` is allowed.
    pub fn update(s: *Signer, bytes: []const u8) (header.Error || Allocator.Error)!void {
        var rest = bytes;
        if (!s.head.done) {
            const used = try s.head.feed(s.gpa, s.limits(), rest) orelse return;
            rest = rest[used..];
        }
        if (rest.len == 0) return;
        // every LF after a CR, and every CR before an LF
        for (rest) |c| {
            if ((c == '\n') != s.cr) return error.BareLineBreak;
            s.cr = c == '\r';
        }
        s.body.update(rest, HashSink{ .hash = &s.hash });
    }

    /// The end of the message. `now` is seconds since 1970. Call once; `deinit` is still due.
    pub fn finish(s: *Signer, now: u64) FinishError!Signature {
        const gpa = s.gpa;
        const o = &s.options;
        if (!s.head.done) try s.head.end(gpa, s.limits());
        if (s.cr) return error.BareLineBreak;
        const max_time = 999_999_999_999;
        if (now > max_time) return error.InvalidTime;
        const expiration: ?u64 = if (o.expires_after) |e| now +| e else null;
        if (expiration) |x| if (x > max_time) return error.InvalidTime;

        s.body.finish(HashSink{ .hash = &s.hash });
        var body_hash: [Sha256.digest_length]u8 = undefined;
        s.hash.final(&body_hash);

        var names: std.ArrayList([]const u8) = .empty;
        defer names.deinit(gpa);
        try s.selectNames(&names);

        const algorithm: Algorithm = switch (o.key) {
            .rsa => .rsa_sha256,
            .ed25519 => .ed25519_sha256,
        };
        var out: Folder = .{ .gpa = gpa };
        defer out.text.deinit(gpa);
        try out.put(&.{ s.format.fieldName(), ":" });
        var digits: [20]u8 = undefined;
        switch (s.format) {
            .dkim => try out.word(&.{"v=1;"}),
            .arc_message => try out.word(&.{ "i=", std.mem.print(&digits, "{d}", .{s.instance}) catch unreachable, ";" }),
        }
        try out.word(&.{ "a=", algorithm.name(), ";" });
        try out.word(&.{ "c=", @tagName(o.header_canonicalization), "/", @tagName(o.body_canonicalization), ";" });
        try out.word(&.{ "d=", o.domain, ";" });
        try out.word(&.{ "s=", o.selector, ";" });
        if (o.identity) |identity| {
            var qp: std.ArrayList(u8) = .empty;
            defer qp.deinit(gpa);
            for (identity) |c| {
                if (tags.isQpSafe(c)) try qp.append(gpa, c) else try qp.print(gpa, "={X:0>2}", .{c});
            }
            try out.word(&.{ "i=", qp.items, ";" });
        }
        try out.word(&.{ "t=", std.mem.print(&digits, "{d}", .{now}) catch unreachable, ";" });
        if (expiration) |x| try out.word(&.{ "x=", std.mem.print(&digits, "{d}", .{x}) catch unreachable, ";" });
        for (names.items, 0..) |name, i| {
            const end: []const u8 = if (i + 1 == names.items.len) ";" else ":";
            if (i == 0) try out.word(&.{ "h=", name, end }) else try out.glue(&.{ name, end });
        }
        try s.writeCopies(&out);
        var b64: [std.base64.standard.Encoder.calcSize(Sha256.digest_length)]u8 = undefined;
        try out.word(&.{ "bh=", std.base64.standard.Encoder.encode(&b64, &body_hash), ";" });
        try out.word(&.{"b="});

        // The data signed: the chosen fields, then this one with an empty b=, without CRLF.
        var data: std.ArrayList(u8) = .empty;
        defer data.deinit(gpa);
        const used = try gpa.alloc(bool, s.head.fields.items.len);
        defer gpa.free(used);
        @memset(used, false);
        try header.appendSigned(&data, gpa, o.header_canonicalization, s.head.fields.items, names.items, used, null);
        try canon.appendHeader(&data, gpa, o.header_canonicalization, out.text.items);
        const signed = data.items[0 .. data.items.len - 2];

        var raw: [max_signature_len]u8 = undefined;
        const signature = try signData(o.key, signed, &raw);

        const encoded = try gpa.alloc(u8, std.base64.standard.Encoder.calcSize(signature.len));
        defer gpa.free(encoded);
        try out.fill(std.base64.standard.Encoder.encode(encoded, signature));
        try out.text.appendSlice(gpa, "\r\n");
        return .{ .field = try out.text.toOwnedSlice(gpa), .gpa = gpa };
    }

    /// `z=` (RFC 6376 §3.5): the fields, `|` between them, everything that is not printable
    /// ASCII (white space included) and `;`, `=`, `|` as `=XX`.
    fn writeCopies(s: *Signer, out: *Folder) FinishError!void {
        const o = &s.options;
        var z: std.ArrayList(u8) = .empty;
        defer z.deinit(s.gpa);
        for (s.head.fields.items) |f| {
            if (!contains(o.copied_headers, f.name)) continue;
            if (z.items.len > 0) try z.append(s.gpa, '|');
            for (f.raw) |c| {
                if (z.items.len > o.max_copied_bytes) return error.CopiedHeadersTooLarge;
                if (tags.isQpSafe(c) and c != '|') try z.append(s.gpa, c) else try z.print(s.gpa, "={X:0>2}", .{c});
            }
        }
        if (z.items.len > o.max_copied_bytes) return error.CopiedHeadersTooLarge;
        if (z.items.len == 0) return;
        try z.append(s.gpa, ';');
        try out.word(&.{"z="});
        try out.fill(z.items);
    }

    /// The names of `h=`: each of `headers` and `oversign` once per field of that name, one
    /// more for those of `oversign`.
    fn selectNames(s: *Signer, out: *std.ArrayList([]const u8)) FinishError!void {
        const o = &s.options;
        var from_present = false;
        for ([_][]const []const u8{ o.headers, o.oversign }, 0..) |list, which| {
            for (list, 0..) |name, i| {
                if (which == 1 and contains(o.headers, name)) continue;
                if (contains(list[0..i], name)) continue;
                var count: usize = 0;
                for (s.head.fields.items) |f| {
                    if (f.is(name)) count += 1;
                }
                if (std.ascii.eqlIgnoreCase(name, "from") and count > 0) from_present = true;
                if (contains(o.oversign, name)) count += 1;
                if (out.items.len + count > max_signed_headers) return error.TooManySignedHeaders;
                try out.appendNTimes(s.gpa, name, count);
            }
        }
        if (!from_present) return error.MissingFrom;
    }

    fn contains(list: []const []const u8, name: []const u8) bool {
        for (list) |other| if (std.ascii.eqlIgnoreCase(other, name)) return true;
        return false;
    }
};

/// The ASCII form of a name for `d=` and `s=`; null when it is none.
fn aLabels(gpa: Allocator, idna: ?ToAscii, name: []const u8) Allocator.Error!?[]const u8 {
    for (name) |c| {
        if (c >= 0x80) break;
    } else return if (tags.isDomainName(name)) name else null;
    const convert = idna orelse return null;
    if (!std.unicode.utf8ValidateSlice(name)) return null;
    const ascii = convert(gpa, name) catch |err| switch (err) {
        error.OutOfMemory => return error.OutOfMemory,
        error.InvalidDomain => return null,
    };
    return if (tags.isDomainName(ascii)) ascii else null;
}

/// Longest signature `signData` makes.
pub const max_signature_len = rsa.max_modulus_len;

/// The signature of `data`, the canonical header data, in `out`.
/// For modules of this repository; may change between releases.
pub fn signData(key: Key, data: []const u8, out: *[max_signature_len]u8) error{SigningFailed}![]const u8 {
    switch (key) {
        .rsa => |k| return rsa.signPkcs1v15Blinded(k.secret, Sha256, k.blinding, data, out) catch return error.SigningFailed,
        .ed25519 => |pair| {
            // RFC 8463 §3: PureEdDSA over the SHA-256 of the data.
            var digest: [Sha256.digest_length]u8 = undefined;
            Sha256.hash(data, &digest, .{});
            const sig = ct25519.signEd25519(pair, &digest, null) catch return error.SigningFailed;
            out[0..Ed25519.Signature.encoded_length].* = sig.toBytes();
            return out[0..Ed25519.Signature.encoded_length];
        },
    }
}

/// Writes a header field in lines of at most 78 bytes, as far as the words allow.
pub const Folder = struct {
    gpa: Allocator,
    text: std.ArrayList(u8) = .empty,
    column: usize = 0,

    const width = 78;

    fn length(parts: []const []const u8) usize {
        var n: usize = 0;
        for (parts) |p| n += p.len;
        return n;
    }

    pub fn fold(f: *Folder) Allocator.Error!void {
        try f.text.appendSlice(f.gpa, "\r\n ");
        f.column = 1;
    }

    pub fn put(f: *Folder, parts: []const []const u8) Allocator.Error!void {
        for (parts) |p| try f.text.appendSlice(f.gpa, p);
        f.column += length(parts);
    }

    /// Parts that stay together, after a space or on a new line.
    pub fn word(f: *Folder, parts: []const []const u8) Allocator.Error!void {
        if (f.column + 1 + length(parts) > width) {
            try f.fold();
        } else {
            try f.put(&.{" "});
        }
        try f.put(parts);
    }

    /// Parts that follow the last ones without a space, unless the line is full.
    pub fn glue(f: *Folder, parts: []const []const u8) Allocator.Error!void {
        if (f.column + length(parts) > width) try f.fold();
        try f.put(parts);
    }

    /// Text that may be cut anywhere (base64).
    pub fn fill(f: *Folder, text: []const u8) Allocator.Error!void {
        var rest = text;
        while (rest.len > 0) {
            if (f.column >= width) try f.fold();
            const n = @min(rest.len, width - f.column);
            try f.put(&.{rest[0..n]});
            rest = rest[n..];
        }
    }
};

/// `Signer` for a message held whole.
pub fn sign(gpa: Allocator, message: []const u8, options: SignOptions, now: u64) (InitError || FinishError)!Signature {
    var s: Signer = try .init(gpa, options);
    defer s.deinit();
    try s.update(message);
    return s.finish(now);
}
