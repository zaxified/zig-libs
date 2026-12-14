# ocsp

RFC 6960 Online Certificate Status Protocol — build an `OCSPRequest`, and (the
security-critical half) parse + **cryptographically verify** an `OCSPResponse`
and extract a certificate's revocation status. The intended consumer is the P2
production HTTPS server's **OCSP-stapling** path: the server fetches a signed
OCSP response for its own certificate and staples it into the TLS handshake,
and a client validates the stapled response before trusting the connection.

**Status: implemented.** `buildRequest` produces a DER `OCSPRequest`
(SHA-1/SHA-256 `CertID`, optional nonce). `parseResponse` does a bounds-checked,
allocation-free decode of an `OCSPResponse` into views over the caller's
buffer. `verify` is the security core: it authorizes the responder (issuing CA
itself, matched by name or key hash, **or** a delegated responder cert carried
in the response, directly signed by the issuer and bearing the
`id-kp-OCSPSigning` EKU — RFC 6960 §4.2.2.2), verifies the `tbsResponseData`
signature (RSA PKCS#1 v1.5 SHA-1/256/384/512; ECDSA P-256/P-384/P-521 with SHA-256/384/512; Ed25519), confirms the
`CertID` binds to the subject certificate (recomputed issuerNameHash /
issuerKeyHash / serial), checks freshness against a caller-supplied `now_unix`,
and matches a request nonce if one was sent. `zig build test-ocsp` (Debug +
ReleaseFast) covers good / revoked / unknown, tampered signature,
CertID mismatch, stale, not-yet-valid, missing-nextUpdate max-age, nonce
mismatch, unsuccessful status, both delegated-responder cases, the ECDSA path,
and a malformed-DER fuzz batch — plus (`goldens.zig`) two REAL OCSP responses
captured live from public CAs (DigiCert direct/byKey, GoDaddy delegated/byName
with a real 4096-bit responder cert), the first real-world exercise of the
response-side SHA-1 `CertID` branch, and an OpenSSL-generated **direct/byName**
response (the combination no live public CA emitted) that is also the only
golden with `nextUpdate` absent. See SPEC.md "Fixture provenance".

```zig
const ocsp = @import("ocsp");

// 1. Build a request for `subject_cert` under `issuer_cert`.
const req = try ocsp.buildRequest(gpa, subject_cert, issuer_cert, .{
    .hash = .sha1,          // classic profile; .sha256 also supported
    .nonce = my_nonce,      // optional
});
defer gpa.free(req);
// … POST `req` to the responder / receive a stapled response …

// 2. Parse + verify the response (zero-copy; keep `resp_der` alive).
const parsed = try ocsp.parseResponse(resp_der);
const verdict = try ocsp.verify(parsed, issuer_cert, subject_cert, .{
    .now_unix = current_unix_time,   // NEVER a system clock inside the module
    .expected_nonce = my_nonce,      // bind request ↔ response (optional)
});

switch (verdict.status) {
    .good => {},                                  // usable
    .revoked => |r| { _ = r.revocation_time_unix; _ = r.reason; },
    .unknown => {},                               // responder has no record
}
```

## Public API

- `buildRequest(gpa, subject_cert_der, issuer_cert_der, RequestOptions) ![]u8`
- `buildRequests(gpa, []const CertPair, RequestOptions) ![]u8` — one request, several `Request`s.
- `verifyMany(response, []const CertPair, []CertOutcome, VerifyOptions) VerifyManyError!void`
  — one verified response, one outcome per pair (`.verdict`, `.absent`, `.failed`).
- `parseResponse(der_bytes) ParseError!Response` — `Response.status`
  (`ResponseStatus`) and, for a successful basic response, `Response.basic`
  (`Basic`: `tbs_response_data`, `responder`, `produced_at_unix`, `responses`,
  `sig_alg_oid`, `signature`, `certs`, `nonce`).
- Responder side: `parseRequest(der) ParseError!Request` (`Request.iterator()` over `CertId`s,
  `Request.nonce`, `CertId.namesIssuer`), `createResponse(gpa, []const ResponseEntry, SigningKey,
  ResponseOptions) CreateResponseError![]u8` (RSA / ECDSA P-256 / P-384 / P-521 / Ed25519, by name or by key,
  nonce echo, embedded certificates) and `errorResponse(ResponseStatus)`.
  `SigningKey.ecdsa_p384` takes std's key pair: build it with `p384PairFromScalar(&pair, &scalar)` (big-endian
  scalar), not with std's `KeyPair.fromSecretKey` or `generate`. Those multiply the base point by the secret inside
  your program, and where no other point is multiplied there, std's code (Zig 0.17.1) branches on a bit of the
  intermediate point. For a new key draw 48 bytes from `io.randomSecure`, and again on `error.InvalidKey`.
- Signed requests (RFC 6960 §4.1.2): `RequestOptions.signer = .{ .key = SigningKey, .cert_der, .embed_signer, .extra_certs }`
  signs `buildRequest` / `buildRequests` output (requestorName = the certificate's subject, as OpenSSL's `OCSP_request_sign`);
  `Request.requestor_name` / `Request.signature` (`RequestSignature.certIterator()`) expose what `parseRequest` found, and
  `verifyRequestSignature(request, signer_cert_der) RequestVerifyError!void` checks it (RSA / ECDSA P-256, P-384, P-521 / Ed25519).
  It checks the signature and that the requestor name is the certificate's subject; whether the certificate is trusted
  (chain to a CA, allow-list) is yours to decide.
- `verify(response, issuer_cert_der, subject_cert_der, VerifyOptions) VerifyError!Verdict`
  — `Verdict{ status: CertStatus, responder: Responder, delegated: bool,
  this_update_unix, next_update_unix, produced_at_unix }`. That
  `issuer_cert_der` really issued `subject_cert_der` is **checked**, not
  assumed (`IssuerMismatch`): a `CertID` names a certificate only as
  (issuer, serial), so a mismatched pair would yield a confident verdict about
  a different certificate.
- Error sets `BuildRequestError`, `ParseError`, `VerifyError` — every failure
  mode is typed (subject/issuer not a chain, bad signature, CertID mismatch,
  stale/not-yet-valid, untrusted responder, missing OCSPSigning EKU, nonce
  mismatch, malformed, …).

- **Model after:** RFC 6960 (OCSP). Built on this repo's `x509` (DER reader +
  `id-kp-OCSPSigning` EKU check), `rsa` (RFC 8017 PKCS#1 v1.5 verify),
  `p256` (ECDSA P-256), `p384` (ECDSA P-384 signing), `p521` (ECDSA P-521), `datefmt` (time parsing), and `std.crypto.sign` for
  P-384 verification and Ed25519. Never calls `std.crypto.Certificate.parse` on
  attacker-influenced input.

## Not provided

OCSP stapling wire integration (the TLS server's job), CRL-based revocation, full
delegated-responder path building. Chain validation of a signed request's requestor certificate is the caller's.
See SPEC *What is deliberately not done* and *Backlog / deferred*.

Provenance: clean-room from RFC 6960 (a public IETF specification). See
`SPEC.md` and `NOTICE`.
