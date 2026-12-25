// SPDX-License-Identifier: MIT

//! acme — ACME v2 (RFC 8555) client: automated certificate issuance +
//! renewal with the HTTP-01 and TLS-ALPN-01 (RFC 8737) challenges (Let's
//! Encrypt et al.).
//!
//! The pieces: `Client` drives the protocol (directory → nonce → account →
//! order → challenge → CSR finalize → PEM chain download) over the sibling
//! `http.Client`; `Client.Responder` is the `router` middleware that serves
//! the HTTP-01 `/.well-known/acme-challenge/<token>`; `Client.TlsAlpnResponder`
//! is the TLS-ALPN-01 validation-cert store the caller's `acme-tls/1` TLS
//! listener consults (`Options.challenge_type` selects which); `jws` is the
//! ES256/ES384/ES512/RS256/ML-DSA JWS, JWK and thumbprint layer (+ the RFC 8737 `acmeIdentifier` and the
//! external-account-binding JWS); `Client` also does account update, key
//! rollover, deactivation, revocation and ARI (RFC 9773); `x509` covers
//! the PKCS#10 CSR and the TLS-ALPN-01 validation certificate (minimal DER),
//! PEM and key/cert (de)serialization; `needsRenewal` is the renewal-loop
//! predicate.
//!
//! **Defaults to the Let's Encrypt STAGING directory** — staging issues
//! untrusted test certificates but has friendly rate limits. Production is
//! a deliberate opt-in: `.directory_url = acme.letsencrypt_production`.
//!
//! ```zig
//! const acme = @import("acme");
//!
//! var transport = http.Client.init(io, gpa, .{});
//! var account_key: acme.jws.KeyPair = undefined;
//! acme.jws.generateKeyPair(&account_key, io); // persist via x509.ecPrivateKeyToPem
//! var client = acme.Client.init(io, gpa, &transport, &account_key, .{});
//!
//! // Serve the challenge (the CA dials port 80 of the ordered domains):
//! try app_router.use(client.challengeResponder().middleware());
//!
//! var cert = try client.obtain(&.{"example.org"});
//! defer cert.deinit(gpa);
//! // cert.chain_pem + cert.key_pem → feed the TLS server; later:
//! if (acme.needsRenewal(cert.chain_pem, now_unix, 30)) { ... }
//! ```

const std = @import("std");

pub const meta = .{
    // The module catalog's one-line entry. This IS the source of truth:
    // README.md's table is rendered from it by `zig build gen-catalog`.
    .doc = "Let's Encrypt / ACME v2 (RFC 8555) client + autocert-style Manager — HTTP-01, TLS-ALPN-01, DNS-01 (wildcard), ARI renewal scheduling, storage, on-demand issuance, fleet locks, issuer fallback; EC/RSA/ML-DSA keys, EAB, rollover, revocation",
    // The catalog's Platform cell. Prose, because it carries nuance the
    // `platform` enum below cannot -- "any (packer: linux)", "amd64 asm +
    // portable fallback". Rendered by `gen-catalog` alongside `doc`.
    .platform_note = "any",
    .targets = .{.linux64},
    .platform = .any,
    .role = .client,
    // The Responder is fully thread-safe (server threads read while the
    // order flow writes); client-internal caches are synchronized, but
    // drive register/obtain from one thread at a time.
    .concurrency = .threadsafe,
    .model_after = "golang.org/x/crypto/acme + certbot flow semantics; RFC 8555/7515/7638/8737 wire",
    // entropy: the seed behind `jws.generateKeyPair` — the account key and
    // every certificate key this client mints.
    .deps = .{ "jsontext", "http", "router", "entropy", "p256", "p384", "p521", "rsa", "netaddr", "x509", "datefmt", "keycodec" }, // keycodec: the account/certificate private-key PEM, SEC1/PKCS#8/PKCS#1 (constant-time base64, strict DER); datefmt: RFC 3339 times in ARI responses; x509: every read of a CA-supplied certificate (notAfter, ARI CertID, issuer CN); netaddr: IP identifiers (RFC 8738); p256/p384/p521: the burned ECDSA signers (ES256, ES384, ES512 keys); rsa: RS256 keys (PKCS#1 v1.5 signer/verifier, PEM/SPKI codecs, keygen); also uses std.json
};

/// The ACME protocol client — see `Client.init` / `Client.obtain`.
pub const Client = @import("Client.zig");

/// HTTP-01 challenge responder (`router` middleware) — usually reached via
/// `Client.challengeResponder`.
pub const Responder = Client.Responder;

/// TLS-ALPN-01 (RFC 8737) validation-cert store — reached via
/// `Client.tlsAlpnResponder`; the caller's TLS listener serves its entries
/// under ALPN `acme-tls/1`.
pub const TlsAlpnResponder = Client.TlsAlpnResponder;

/// The challenge type the order flow solves (`Options.challenge_type`).
pub const ChallengeType = Client.ChallengeType;
/// The structured problem document (`Client.lastProblemInfo`).
pub const ProblemInfo = Client.ProblemInfo;
pub const ProblemType = Client.ProblemType;
pub const Subproblem = Client.Subproblem;

/// An issued certificate (PEM chain + leaf key PEM + notAfter).
pub const Certificate = Client.Certificate;

/// Certificates that obtain and renew themselves (autocert / CertMagic):
/// managed set, renewal scheduling (ARI), storage, on-demand issuance,
/// fleet locks, issuer fallback — see `Manager.init`.
pub const Manager = @import("Manager.zig");

/// Persistent storage for a `Manager`: the `Storage` interface,
/// `DirStorage` (files) and `MemStorage` (memory).
pub const storage = @import("storage.zig");

/// File-system storage for a `Manager`.
pub const DirStorage = storage.DirStorage;

/// JOSE layer: base64url, JWS (ECDSA, RS256, ML-DSA), JWK thumbprint, key authorization.
pub const jws = @import("jws.zig");

/// X.509 layer: PKCS#10 CSR, PEM, EC key (de)serialization, cert notAfter.
pub const x509 = @import("x509.zig");

/// Let's Encrypt staging directory (untrusted test certs) — the default.
pub const letsencrypt_staging = Client.letsencrypt_staging;
/// Let's Encrypt production directory — explicit opt-in.
pub const letsencrypt_production = Client.letsencrypt_production;
/// ZeroSSL production directory (EAB required).
pub const zerossl = Client.zerossl;
/// Google Trust Services production directory (EAB required).
pub const google_trust_services = Client.google_trust_services;
/// Google Trust Services staging directory (EAB required).
pub const google_trust_services_staging = Client.google_trust_services_staging;

/// True when the first certificate of `cert_pem` expires within
/// `within_days` of `now_unix` (or already has, or cannot be parsed —
/// failing toward renewal is the safe direction). Boundary: exactly
/// `within_days` left ⇒ renew. Allocation-free (16 KiB stack scratch; a
/// PEM bigger than that also answers "renew").
pub fn needsRenewal(cert_pem: []const u8, now_unix: i64, within_days: u32) bool {
    var scratch: [16 * 1024]u8 = undefined;
    var fba = std.heap.FixedBufferAllocator.init(&scratch);
    const not_after = x509.certNotAfter(fba.allocator(), cert_pem) catch return true;
    const na: i128 = not_after;
    const remaining = na - now_unix;
    return remaining <= @as(i128, within_days) * std.time.s_per_day;
}

// ── tests ───────────────────────────────────────────────────────────────────

const testing = std.testing;

test {
    _ = jws;
    _ = x509;
    _ = Client;
    _ = Manager;
    _ = storage;
    _ = @import("manager_test.zig");
    _ = @import("signing_ca_test.zig");
    _ = @import("ocsp_test.zig");
    // External anchor: Pebble's answers, replayed (tools/pebble.sh).
    _ = @import("pebble_replay_test.zig");
    _ = @import("stackprobe_test.zig");
    _ = @import("stackprobe2_test.zig");
    _ = @import("stackprobe3_test.zig");
    _ = @import("stackprobe4_test.zig");
    _ = @import("mldsa.zig");
    _ = @import("ownstack.zig");
    _ = @import("mldsa_test.zig");
    _ = @import("wave2_test.zig");
    _ = @import("wipe_test.zig");
}

test "needsRenewal: boundary at exactly within_days, expiry, malformed input" {
    const pem = x509.test_cert_pem;
    const na: i64 = @intCast(x509.test_cert_not_after);
    const day = std.time.s_per_day;

    // 30-day window: exactly 30 days left ⇒ renew; one second more ⇒ not yet.
    try testing.expect(needsRenewal(pem, na - 30 * day, 30));
    try testing.expect(!needsRenewal(pem, na - 30 * day - 1, 30));
    // Zero window: renew only at/after expiry.
    try testing.expect(needsRenewal(pem, na, 0));
    try testing.expect(!needsRenewal(pem, na - 1, 0));
    // Expired certificates always renew.
    try testing.expect(needsRenewal(pem, na + 1, 0));
    try testing.expect(needsRenewal(pem, na + 100 * day, 30));
    // Fresh certificate, far from the window.
    try testing.expect(!needsRenewal(pem, na - 365 * day, 30));

    // Chain: the leaf (first block) decides, not the longer-lived root.
    const chain = x509.test_cert_pem ++ x509.test_root_cert_pem;
    try testing.expect(needsRenewal(chain, na - 30 * day, 30));
    try testing.expect(!needsRenewal(chain, na - 31 * day, 30));

    // Unparseable input fails toward renewal — never panics.
    try testing.expect(needsRenewal("", 0, 30));
    try testing.expect(needsRenewal("garbage", 0, 30));
    try testing.expect(needsRenewal(
        "-----BEGIN CERTIFICATE-----\nAAAA\n-----END CERTIFICATE-----\n",
        0,
        30,
    ));
}

test "meta block sanity" {
    try testing.expectEqual(.client, meta.role);
}
