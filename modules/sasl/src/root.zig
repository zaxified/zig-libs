// SPDX-License-Identifier: MIT

//! SASL mechanisms (RFC 4422) for any protocol that carries them — SMTP,
//! IMAP, LDAP, PostgreSQL, XMPP, MQTT 5, Kafka: the client's messages and the
//! server's reading of them, raw, with no I/O. A protocol frames them
//! (base64 for SMTP/IMAP, length-prefixed for PostgreSQL) and chooses among
//! the mechanisms the server offers.
//!
//! - `scram` — SCRAM-SHA-1/-256/-512 and their -PLUS forms (RFC 5802, 7677),
//!   client and server, channel binding (tls-server-end-point, tls-exporter,
//!   tls-unique), stored credentials (RFC 5803 text), unknown-user fakes;
//! - `saslprep` — RFC 4013 (stored and query strings) and PostgreSQL's
//!   lenient variant;
//! - `simple` — PLAIN (RFC 4616), LOGIN, EXTERNAL, ANONYMOUS (RFC 4505);
//! - `oauth` — OAUTHBEARER (RFC 7628, with its error result) and XOAUTH2.
//!
//! Not here (SPEC.md says why): GSSAPI (a protocol brings its own provider),
//! NTLM, DIGEST-MD5, CRAM-MD5, SCRAM-SHA3-512, SCRAM's security layer.

const std = @import("std");

pub const scram = @import("scram.zig");
pub const saslprep = @import("saslprep.zig");
pub const simple = @import("simple.zig");
pub const oauth = @import("oauth.zig");

pub const plain = simple.plain;
pub const login = simple.login;
pub const external = simple.external;
pub const anonymous = simple.anonymous;
pub const oauthbearer = oauth.oauthbearer;
pub const xoauth2 = oauth.xoauth2;

pub const meta = .{
    .doc = "SASL mechanisms, client and server, raw messages and no I/O: SCRAM-SHA-1/-256/-512 and -PLUS (RFC 5802/7677; tls-server-end-point, tls-exporter, tls-unique), RFC 5803 stored credentials, SASLprep (RFC 4013 and PostgreSQL's), PLAIN, LOGIN, EXTERNAL, ANONYMOUS, OAUTHBEARER (RFC 7628) and XOAUTH2.",
    .platform_note = "any",
    .targets = .{.linux64},
    .platform = .any,
    .role = .both,
    .concurrency = .reentrant,
    .model_after = "xdg-go/scram (Go), rsasl (Rust), scramp (Python); libpq for the PostgreSQL profile (C)",
    .deps = .{ "x509", "unitext", "b64ct", "wipealloc" },
};

/// Every mechanism this module implements, by its registered name.
pub const Mechanism = enum {
    plain,
    login,
    external,
    anonymous,
    oauthbearer,
    xoauth2,
    scram_sha_1,
    scram_sha_1_plus,
    scram_sha_256,
    scram_sha_256_plus,
    scram_sha_512,
    scram_sha_512_plus,

    pub fn name(m: Mechanism) []const u8 {
        return switch (m) {
            .plain => plain.name,
            .login => login.name,
            .external => external.name,
            .anonymous => anonymous.name,
            .oauthbearer => oauthbearer.name,
            .xoauth2 => xoauth2.name,
            .scram_sha_1 => scram.Hash.sha1.mechanism(false),
            .scram_sha_1_plus => scram.Hash.sha1.mechanism(true),
            .scram_sha_256 => scram.Hash.sha256.mechanism(false),
            .scram_sha_256_plus => scram.Hash.sha256.mechanism(true),
            .scram_sha_512 => scram.Hash.sha512.mechanism(false),
            .scram_sha_512_plus => scram.Hash.sha512.mechanism(true),
        };
    }

    /// The mechanism a name registers, case-insensitively (RFC 4422 §3.1
    /// names are upper case; servers are not always).
    pub fn fromName(s: []const u8) ?Mechanism {
        inline for (@typeInfo(Mechanism).@"enum".field_names) |f| {
            const m = @field(Mechanism, f);
            if (std.ascii.eqlIgnoreCase(s, m.name())) return m;
        }
        return null;
    }

    /// The SCRAM hash and whether it binds, for a SCRAM mechanism.
    pub fn scramParams(m: Mechanism) ?struct { hash: scram.Hash, plus: bool } {
        return switch (m) {
            .scram_sha_1 => .{ .hash = .sha1, .plus = false },
            .scram_sha_1_plus => .{ .hash = .sha1, .plus = true },
            .scram_sha_256 => .{ .hash = .sha256, .plus = false },
            .scram_sha_256_plus => .{ .hash = .sha256, .plus = true },
            .scram_sha_512 => .{ .hash = .sha512, .plus = false },
            .scram_sha_512_plus => .{ .hash = .sha512, .plus = true },
            else => null,
        };
    }

    /// Whether the password crosses the wire as it is (only over an
    /// encrypted channel).
    pub fn sendsPassword(m: Mechanism) bool {
        return m == .plain or m == .login;
    }
};

const testing = std.testing;

test "every mechanism name maps to its own implementation and back" {
    const want = [_]struct { Mechanism, []const u8 }{
        .{ .plain, "PLAIN" },
        .{ .login, "LOGIN" },
        .{ .external, "EXTERNAL" },
        .{ .anonymous, "ANONYMOUS" },
        .{ .oauthbearer, "OAUTHBEARER" },
        .{ .xoauth2, "XOAUTH2" },
        .{ .scram_sha_1, "SCRAM-SHA-1" },
        .{ .scram_sha_1_plus, "SCRAM-SHA-1-PLUS" },
        .{ .scram_sha_256, "SCRAM-SHA-256" },
        .{ .scram_sha_256_plus, "SCRAM-SHA-256-PLUS" },
        .{ .scram_sha_512, "SCRAM-SHA-512" },
        .{ .scram_sha_512_plus, "SCRAM-SHA-512-PLUS" },
    };
    try testing.expectEqual(@typeInfo(Mechanism).@"enum".field_names.len, want.len);
    for (want) |w| {
        try testing.expectEqualStrings(w[1], w[0].name());
        try testing.expectEqual(w[0], Mechanism.fromName(w[1]).?);
    }
    try testing.expectEqual(Mechanism.scram_sha_256_plus, Mechanism.fromName("scram-sha-256-plus").?);
    for ([_][]const u8{ "", "SCRAM-SHA-384", "SCRAM-SHA-256-", "PLAIN ", "GSSAPI", "CRAM-MD5" }) |n|
        try testing.expect(Mechanism.fromName(n) == null);
    // The SCRAM parameters agree with the name.
    for (want) |w| if (w[0].scramParams()) |p| {
        try testing.expectEqualStrings(w[1], p.hash.mechanism(p.plus));
    } else try testing.expect(!std.mem.startsWith(u8, w[1], "SCRAM"));
    try testing.expect(Mechanism.plain.sendsPassword() and Mechanism.login.sendsPassword());
    try testing.expect(!Mechanism.scram_sha_256.sendsPassword() and !Mechanism.oauthbearer.sendsPassword());
}

test {
    _ = scram;
    _ = saslprep;
    _ = simple;
    _ = oauth;
    _ = @import("fuzz_test.zig");
    _ = @import("stackprobe_test.zig");
}
