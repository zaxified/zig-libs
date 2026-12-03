# sasl

**SASL mechanisms** (RFC 4422) for any protocol that carries them — SMTP, IMAP, LDAP,
PostgreSQL, XMPP, MQTT 5, Kafka — client and server, in pure Zig. Messages go in and
out **raw**: the protocol frames them (base64 for SMTP and IMAP, length-prefixed for
PostgreSQL), chooses among the mechanisms the server offers, and does the I/O.

- **SCRAM** (RFC 5802; SHA-256 per RFC 7677, SHA-1, SHA-512) and the **-PLUS** forms,
  with the channel-binding data the caller takes from its TLS connection:
  `tls-server-end-point` (`scram.tlsServerEndPoint(cert)`, RSASSA-PSS included),
  `tls-exporter` (RFC 9266, the one for TLS 1.3) or `tls-unique`. A -PLUS exchange with
  no binding data is refused, never read as "unbound". The client checks everything the
  server sends before it spends a PBKDF2 (nonce, salt, an iteration count within
  `Limits`), compares the server signature in constant time and wipes every derived key;
  the derivation runs under a dead-stack burn. The server reads the GS2 flag against the
  mechanism and its own channel (a `y` after it offered -PLUS is a downgrade), checks
  the binding, the nonce and the proof, and answers an unknown user exactly like a
  wrong password (`StoredCredentials.fake`).
- **Stored credentials** — salt, count, StoredKey and ServerKey, never the password —
  derived from a password and written or read as RFC 5803's text
  (`SCRAM-SHA-256$4096:<salt>$<StoredKey>:<ServerKey>`, which is also how PostgreSQL
  stores them).
- **SASLprep** (`saslprep.prepare`) with the profile the protocol needs: RFC 4013 for a
  stored string (a SCRAM password) or a query (a user name), PostgreSQL's lenient
  variant (the input as given where SASLprep fails, as its server and libpq do), or
  none. An all-ASCII password is judged without a branch per byte.
- **PLAIN** (RFC 4616), **LOGIN**, **EXTERNAL**, **ANONYMOUS** (RFC 4505) — both sides.
- **OAUTHBEARER** (RFC 7628) — the initial response with authzid, host and port, the
  server's reading of it, and the JSON error result both ways (read as libpq reads it);
  **XOAUTH2** (Google, Microsoft). Tokens and names are checked so they cannot forge the
  `\x01` separators.

```zig
const sasl = @import("sasl");

// A SCRAM-SHA-256-PLUS client over TLS (PostgreSQL, IMAP, SMTP alike).
var nonce_raw: [sasl.scram.nonce_raw_len]u8 = undefined;
try io.randomSecure(&nonce_raw);
var nonce_buf: [sasl.scram.nonce_len]u8 = undefined;
var ep_buf: [sasl.scram.max_cb_data_len]u8 = undefined;
var c = try sasl.scram.Client.init(.{
    .user = user,
    .nonce = sasl.scram.nonceFromRandom(&nonce_raw, &nonce_buf),
    .binding = .{ .bound = .{ .type = .tls_server_end_point, .data = try sasl.scram.tlsServerEndPoint(server_cert_der, &ep_buf) } },
});
defer c.deinit();
const password = try sasl.saslprep.prepare(gpa, raw_password, .stored);
defer sasl.saslprep.free(gpa, password);
send(c.mechanism(), try c.clientFirst(&buf));
send(try c.clientFinal(receive(), password, .{}, &buf));
try c.verifyServerFinal(receive());
```

Not here: GSSAPI (a protocol brings its own Kerberos provider — `pg` has that seam),
NTLM, DIGEST-MD5 and CRAM-MD5 (obsolete), SCRAM-SHA3-512, and SASL security layers.
`SPEC.md` says why for each.

Provenance: clean-room from RFC 4422, 4505, 4616, 5056, 5802, 5803, 5929, 7628, 7677
and 9266; the SCRAM client and OAUTHBEARER error-result reader came from this
collection's `pg` module, PLAIN/XOAUTH2 and the credential checks from `smtp`. The
PostgreSQL profile follows PostgreSQL's documented and observed behaviour (its source,
under the PostgreSQL License, was read as a design reference; nothing is translated).
The certificate fixtures in `src/testdata/` were made by `pg`'s
`tools/gen_tls_fixtures.sh`. No third-party source is ported, so no `NOTICE` entry is
required (root [`NOTICE`](../../NOTICE) §0).
