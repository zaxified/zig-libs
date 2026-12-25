# `pg` — changelog

Newest first. See the root [`CHANGELOG.md`](../../CHANGELOG.md) for which
release tag each entry shipped in, and `CONVENTIONS.md` §8 for the policy.

## Unreleased

- **2026-12-25** — **Fix, BEHAVIOURAL:** a cancel that arrives while `connect` looks a host name up is `error.Canceled` at once. Before, it was recorded as a failed lookup and the next host was tried, with the request gone. Since release `2026-12-04`.
- **2026-12-21** — **NEW (additive):** `Diagnostic.cause(err) Diagnostic.Cause`: why a connect failed, for the last host tried (`wrong_password`, `password_required`, `not_allowed`, `no_such_database`, `too_many_connections`, `starting_up`, `host_unknown`, `no_answer`, `timed_out`, `certificate_not_trusted`, `no_encryption`, `other`), read from the error, the server's SQLSTATE and the last attempt's verdict; new field `Diagnostic.last_verdict` (kept also past `max_attempts`). Why: every interactive client words these for its user; which error and SQLSTATE mean what is the driver's knowledge.
- **2026-12-08** — **NO CONSUMER-VISIBLE CHANGE (hardening):** the password paths that compute here run under a dead-stack burn (`src/burn.zig`, as `x3dh`): `startup.md5Secret` (also behind `Conn.encryptPassword(.md5)`, whose local copy is now wiped) and `Startup.handle` (the MD5 response, the cleartext password write, the SCRAM password preparation). New `src/stackprobe_test.zig` (ReleaseFast/Small) finds no password, MD5 digest or digest hex below them; before, the password, `md5(password ++ user)` and its hex stayed on the dead stack. The static gate `check-secret-api` accepts the module: `secret-api-ok` reasons on the copy-only password/key functions.
- **2026-12-05** — **NO CONSUMER-VISIBLE CHANGE:** `zig build interop-pg` fails while an entry of the libpq sync ledger (`libpq_sync.entries`) is `open` (exempt under `--capture`, the bump's own step); SPEC: two test names the CVE/limits tables quoted for the SCRAM iteration cap did not exist and now name the real tests.
- **2026-12-05** — **NO CONSUMER-VISIBLE CHANGE:** the live requirepeer verdicts (`src/testdata/peer_libpq.txt`) record libpq's "local user with ID N does not exist" with the host user's ID masked as `N`, so the file is the same on every machine (it held 1000 and failed on a CI runner whose user is another ID).
- **2026-12-04** — **NO CONSUMER-VISIBLE CHANGE:** the test-only wipe-spy allocator in pg's tests is `testkit.WipeSpy` (duplicate-code pass #23).
- **2026-12-04** — **ADDITIVE:** `wire.Reader(Err, short)`, the bounds-checked big-endian payload cursor `wire.decode` uses, now generic over its error and public (`pgrepl`'s pgoutput and `pgtypes`' container binaries had two copies of it and use it). No behaviour change; each instantiation is its own type, so the decode path compiles as before.
- **2026-12-04** — The escape module's hex digit reader is `std.fmt.charToDigit`; same results.
- **2026-12-04** — **BEHAVIOURAL, not breaking (`pg.libpq`):** a protocol violation while a command's reply is read is now libpq's `PGRES_FATAL_ERROR` result with libpq's own text, and the connection is broken, where `libpq.getResult`/`exec` returned `error.ProtocolViolation` / `error.MessageTooLarge` / `error.ConnectionLost`: "lost synchronization with server: got message type "X", length N" (a length below 4, or a message over 30000 bytes of a type libpq does not allow that long), "cannot allocate memory for input buffer" (over `max_message_len`), "unexpected response from server; first received character was "X"" (an unknown type), and a connection the server closed under a command now reads "server closed the connection unexpectedly …" (libpq's text) instead of "connection to the server lost" (kept for a failed read). A violation with no libpq text (a known message whose body does not decode) still returns the error. The native `Conn` API is unchanged (errors).
- **2026-12-04** — **BEHAVIOURAL, not breaking:** libpq's desync guard — a message over 30000 bytes (length field included) of a type other than A, D, E, N, T, V, d, t is a protocol violation in every API, in the startup too (probed live against libpq 19.0); before, any type up to `max_message_len` was read.
- **2026-12-04** — **Tests / tools:** framing anchored live against libpq (`interop-pg --only=framing`, also in the full run): a stand-in server (`tools/framing_fake.zig`) gives libpq (`pgoracle framing`) and this module the same 13 broken or extreme streams; outcomes and query error texts compared word for word, 0 differences; recorded in `src/testdata/framing_libpq.txt`. `pgoracle longtypes` probes which types libpq believes over 30000 bytes. pg's anchor oracle is now EXTERNAL.
- **2026-12-04** — **FIX (behaviour change, `require_auth`):** inside an established GSS-encrypted connection the server's AuthenticationOk satisfies `require_auth=gss` (also `!none`, `password,gss`), as in libpq; it was refused with `AuthMethodNotAllowed`. `startup.Options.gss_enc` (set by `conn` from the stream). Found by the new live Kerberos step (below).
- **2026-12-04** — **Tests / tools:** live Kerberos / GSS and `requirepeer` anchors in `tools/interop.zig` (`--only=gss`, `--only=peer`): an MIT krb5 KDC in a container (`tools/krb5-kdc.Containerfile`, Debian snapshot pinned by digest), the image's PostgreSQL with a keytab, libpq with a ticket cache, and this module through `tools/gssprov.zig` (a tool-only `gss.Provider` over the host's real `libgssapi_krb5`); `requirepeer` with the server run `--userns=keep-id` on a shared Unix socket. Outcomes recorded in `src/testdata/gss_libpq.txt`, `peer_libpq.txt`. No module behaviour change except the fix above.
- **2026-12-04** — **NO CONSUMER-VISIBLE CHANGE:** `src/testdata/query_libpq.txt` recaptured from live libpq (`interop-pg -- --capture --only=query`): the 36 result lines of the multibyte error-cursor cases added on 2026-12-03 were missing from the frozen copy, which failed the full CI's interop lane. Existing lines unchanged; the live differential was already 0 of 944.
- **2026-12-04** — **Tests:** the five mutants the 2026-12-03 delta audit left open in `CopyBoth.poll` are killed (a message too large to wait for, buffered or arriving during the wait; GSS packets unwrapped before and after the wait; an unsealable packet ends the poll without a read). Card 4290/4636, 346 eq. No behaviour change.
- **2026-12-03** — **Tests:** delta mutation audit of the 2026-12-02/03 code (309/335 killed, 21 equivalent or unobservable, 5 open); tests pin query tracing, connect events, SCRAM pass-through keys, `CopyBoth.poll`, `sslAttribute`/`cipherName`, `parseServerVersion` and the connection accessors. No behaviour change.
- **2026-12-03** — the query machine counts rows, statements and the last tag for `trace` only while a tracer is set (`end_hook`), and keeps a query's send time as `i64` (queue entries back to 32 bytes): the bookkeeping added for query tracing had cost the pipeline workload client cycles with no tracer. `tools/bench.zig` gains "(tokio)" rows against tokio-postgres 0.7.18 (`tools/rust_bench`, pinned, built offline), the field's fastest, timed on one thread as libpq and `pg` are.
- **2026-12-03** — **ADDITIVE, BREAKING for an exhaustive `switch` over `trace.Event`:** query-level and connect tracing. `trace.Event` gains `query_start` (`trace.QueryStart`: `.simple` or `.extended`, the SQL, or a prepared statement's name) and `query_end` (`trace.QueryEnd`: outcome `ok` / `server_error` (SQLSTATE) / `pipeline_aborted` / `lost`, data rows, statements completed, the last tag, the duration from the send), one end per start in the order sent; `connect_start` per address tried and `connect_end` per `Diagnostic` attempt (with its duration). A tracer that switches over every event needs the four new arms; `trace.LibpqText` ignores them. `query.Machine` gains `end_hook` and `stampSent` for it.
- **2026-12-03** — **FIX + BREAKING (`message.Encoding`):** the error cursor counts characters and columns in the multibyte client encodings other than UTF-8 as libpq does (EUC_JP, EUC_JIS_2004, EUC_CN, EUC_KR, EUC_TW, SJIS, SHIFT_JIS_2004, BIG5, GBK, UHC, GB18030, JOHAB: PQmblenBounded's lengths, PQdsplen's two columns, one for half-width katakana); it counted bytes, so the caret stood too far right after any such character. `message.Encoding` is now the full client encoding (`encoding.Encoding`; `Display.encoding`, `ServerError.init`): its `single_byte`/`other_multibyte` kinds and `Encoding.of` are gone, `message.encodingOf(name)` reads a client_encoding report (an unknown name as SQL_ASCII, as libpq). New `Encoding.columns(lead)`. The cursor ends the query at a NUL, as libpq reads a C string.
- **2026-12-03** — **ADDITIVE:** `CopyBoth.poll(timeout)` waits at most `timeout` for the server's next message and leaves the stream as it was when the time runs out (false), as a replication client needs between its standby status updates (pglogrepl's ReceiveMessage under a deadline); the call's `timeout` bounds the whole COPY instead.
- **2026-12-03** — **ADDITIVE (Scope parity):** the coverage ledger has no `planned` entry left. New: `conn.ping` / `conn.pingConninfo` (PQping, PQpingParams: `.ok` when the server answered, even with a refusal or an authentication request; `.reject` for 57P03; `.no_response`; `.no_attempt` for options that cannot be used); the `Conn` accessors `database`, `userName`, `configuredPassword`, `host`, `hostaddr`, `port`, `options`, `status`, `serverVersion`, `sslAttributeNames`, `sslAttribute` (PQdb … PQsslAttribute); `query.Result.memorySize` (PQresultMemorySize) and `Result.clone` (PQcopyResult); `Config.scram_client_key` / `scram_server_key` (libpq's SCRAM pass-through: with both keys no password is needed, either alone replaces its derivation, base64 in the connection string, wiped by `deinit`); `Config.oauth_ca_file`, handed to the token hook as `oauth.TokenRequest.ca_file`; `Diagnostic.auth_requested`. `scram.core` is public. The event-proc family and the PGresult builders are `subsumed` (the caller's own types; `Result`'s public fields), `PQdsplen` is refused (no Unicode width tables), each with its reason in `coverage.zig`. New dependency: `netaddr` (`hostaddr`).
- **2026-12-03** — Internal: the deadline on a blocking call now comes from the new `deadline` module (`deadline.run`) instead of this module's own copy of the helper; same outcomes, plus: when the caller's own task is canceled and the call still succeeds in the cancelation window, the success is returned and the cancel is re-armed for the caller's next cancelation point (before, it was lost).
- **2026-12-03** — **BEHAVIOURAL:** SCRAM takes a server nonce with no server part added, as libpq does (it was `NonceMismatch`); from `sasl`.
- **2026-12-03** — **REFACTOR + BEHAVIOURAL:** SCRAM, SASLprep, the OAUTHBEARER messages and `tls-server-end-point` move into the new `sasl` module; `scram.zig` and `oauth.zig` keep their public names as PostgreSQL's policy over it (dependency `unitext` replaced by `sasl`). Changes a server can see: an iteration count of `0` or with a leading zero is now `MalformedServerMessage` (RFC 5802 `posit-number`; was refused as a count, or accepted with zeros), the SCRAM buffers grow (nonce 128, client-first-bare 1024, server messages 4096, salt 256 bytes), and an OAuth token with a byte outside VCHAR is `error.OAuthTokenInvalid` before anything is sent.
- **2026-12-02** — **FIX:** `config.Diagnostic`'s LDAP text (`ldapText()`, was the field `ldap_text`) is kept in the Diagnostic itself (512 bytes): it pointed into the resolver's arena, freed when a failed `resolve` returns. Found by the P2.8 mutation wave's test writer.
- **2026-12-02** — **ADDITIVE (P2.8):** libpq's remaining connection and result features. `libpq.setSingleRowMode` / `setChunkedRowsMode` (PQsetSingleRowMode, PQsetChunkedRowsMode: `.single_tuple` / `.tuples_chunk` results, then the command's empty `.tuples_ok`; the tag on a last short chunk, as libpq puts it). `Config.fromParams` and `conninfo.parseParams` (PQconnectdbParams' keyword and value arrays, `expand_dbname`: a connection string in the first `dbname`). LDAP service entries (`config.Environment.ldap`, `ldapservice.Searcher` over the new `ldap` module: libpq's URL checks, two-second bind, one entry, its values as a connection info string; an unreachable server falls back to the group's next lines). `client_encoding=auto` maps the locale's codeset to its encoding (LATIN1…10, KOI8, WIN125x, EUC_*, GBK, GB18030, BIG5, SJIS, UHC, JOHAB; `Environment.locale` for the C library's own answer); an unknown codeset gives no encoding, as libpq. SCRAM-SHA-256-PLUS binds to a certificate signed with RSASSA-PSS (the hash of its parameters). Client keys in OpenSSL's legacy encryption (`Proc-Type: 4,ENCRYPTED`, AES-CBC and DES-EDE3-CBC) are read (through `keycodec`). New dependency `ldap`. Live: the query, effective-option and TLS differentials cover each.
- **2026-12-02** — **BEHAVIOURAL, not breaking:** `client_encoding=auto` under a locale whose codeset is not UTF-8 now gives that codeset's encoding (before: SQL_ASCII); a codeset PostgreSQL has no encoding for gives none (not sent).
- **2026-12-02** — **FIX (P2.7e):** a GSS-encrypted connection (`gssencmode`) no longer panics in ReleaseSafe (nor corrupts memory in ReleaseFast): the wrapped stream was set up through an optional left wholly undefined, which only Debug happened to read as set. Found by the P2.7 mutation run's ReleaseSafe baseline; the GSS, requirepeer, SASLprep and krbsrvname code now has tests for every surviving mutant.

- **2026-12-02** — **ADDITIVE (P2.7c):** Kerberos / GSS-API through the caller's provider (`pg.gss`: `Provider`, `Context`, `Target`, `Step`; `Config.gss`, `krb_service_name` (`krbsrvname`), `gss_delegation` (`gssdelegation`)): GSS and SSPI authentication (GSSResponse / AuthenticationGSSContinue; AuthenticationOk only with the context established), and `gssencmode` (GSSENCRequest, the token exchange, then the wrapped stream; `pg.gssenc`), tried before TLS as libpq tries it. `Conn.gssEncInUse`, `used_gss`, `used_password` (PQgssEncInUse, PQconnectionUsedGSSAPI, PQconnectionUsedPassword). New errors `GssFailed`, `GssIncomplete`, `GssInvalidResponse`, `GssHandshakeRefused`, `UnencryptedDataAfterGssResponse`, `GssTargetTooLong`.

- **2026-12-02** — **FIX (P2.7b):** SCRAM passwords are SASLprep-prepared as PostgreSQL prepares them (`scram.preparePassword`, over the new `unitext.stringprep`; the password as given where it fails, as libpq falls back), in the SASL exchange and in `encryptPassword`. Before, a non-ASCII password that SASLprep changes did not authenticate and `encryptPassword` stored another secret than libpq. Live: 108 logins with nine such passwords, set by the server, by this module and by libpq, all as the server decides. `pg` now depends on `unitext`.
- **2026-12-02** — **FIX:** the module compiles for wasm32 again: the socket options (TCP_NODELAY, keepalives) are set only on systems with `setsockopt` and the TCP constants (Linux, macOS, the BSDs), not chosen by `@hasDecl`, which wasm32's empty `std.posix` satisfied.

- **2026-12-02** — **ADDITIVE (P2.7a):** TCP keepalives and `requirepeer`, as libpq applies them. `Config.keepalives` (`Keepalives`, `IntOption` with pqParseIntParam's rules) goes on a TCP socket as it is made: SO_KEEPALIVE unless `keepalives=0`, then TCP_KEEPIDLE / KEEPINTVL / KEEPCNT / USER_TIMEOUT; a value that is not an integer skips the address (`Diagnostic` verdict `invalid_option`). `requirepeer` checks a Unix socket's server user (SO_PEERCRED, `/etc/passwd` through `Config.env`; Linux), new errors `PeerCredentialsUnavailable`, `PeerUserLookupFailed`, `PeerUserUnknown`, `RequirePeerMismatch`. Live: eleven keepalive cases match libpq.

- **2026-12-02** — **FIX (P2.5):** TCP connections set TCP_NODELAY, as libpq does (its connectNoDelay); a failure fails the address. Without it a message written in more than one segment waited for the server's delayed ACK: a connection with SCRAM over TLS took 51 ms instead of 10 ms on loopback. Not on Windows (std has no `setsockopt` there).
- **2026-12-02** — **PERFORMANCE (P2.5):** a command without a result set reaches the query API as its tag (`query.Take.complete`, `query.Result.fromComplete` for libpq's shape) instead of a built result; replies are read without a flush when nothing was written since the last one; a Bind that fits the write buffer is written in one piece; Describe and Execute of the unnamed portal are one write; a result's bytes are allocated to size. A pipeline of 10,000 prepared INSERTs went from 1.3× libpq's client cycles to 0.93×. `tools/bench.zig` (`zig build bench-pg`): this module against libpq 19.0 in the pinned image, by user-mode cycles of the client.

- **2026-12-02** — **FIX (P2.4d):** the PQtrace formatter's CopyBothResponse printed two
  int16 past the message's end and a length-mismatch line; it now stops where libpq does.
  Tests: every message kind PQtrace names, both modes, malformed messages, timestamps, the
  tee; pipe tests of the password calls, the tracer's wiring and the OAuth session. Delta
  mutation run: 590 killed, 20 equivalent or unobservable, of 610.

- **2026-12-01** — Tests (P2.4d): fuzz harness `pg-oauth-trace` — the OAuth error result
  against std.json's reading, issuer identifiers, the startup machine over damaged
  OAUTHBEARER exchanges (in only with a token sent, or by a server asking for nothing), the
  PQtrace formatter over random messages; 16,000,000 runs, 8 jobs, 30 s, clean.

- **2026-12-01** — **ADDITIVE (P2.4c):** OAuth bearer authentication (SASL OAUTHBEARER):
  `Config.oauth_issuer`, `oauth_client_id`, `oauth_client_secret`, `oauth_scope` (from the
  connection string too) and `Config.oauth_token` (the token hook); discovery checked against
  the issuer (RFC 8414 well-known URIs), the token presented on a second connection to the
  same address, as libpq does. `pg.oauth` (issuerFromWellKnown, parseErrorResult). Live:
  against libpq with a bearer-token hook on a stand-in server, 7 cases, 0 differ.

- **2026-12-01** — **ADDITIVE (P2.4b):** passwords. `Conn.encryptPassword` (md5, or a
  SCRAM-SHA-256 secret with the server's `scram_iterations`; null algorithm: the server's
  `password_encryption`), `Conn.changePassword`, `Conn.PasswordAlgorithm`;
  `scram.buildSecret`, `startup.md5Secret`; libpq's shape `libpq.encryptPasswordConn`,
  `libpq.changePassword`. Live: against PQencryptPasswordConn / PQchangePassword, and logins
  across on a SCRAM server (698 results, 0 differ). ctgrind: both secrets with the password
  tainted, in-file 0.

- **2026-12-01** — **ADDITIVE (P2.4a):** tracing. `Config.tracer` / `Conn.setTracer` receive
  every protocol message both ways (`pg.trace.Event`), from the startup packet on;
  `pg.trace.LibpqText` writes libpq's PQtrace format; libpq's shape `libpq.trace`,
  `untrace`, `setTraceFlags`. Live: the traced text against PQtrace's over the query
  script's trace runs, 660 results, 0 differ.

- **2026-12-01** — Verification (P2.3): delta mutation run over encodings, escaping and large
  objects, 525 killed and 18 equivalent or unobservable of 543, 0 open; card cumulative
  2793/3066. No defect found; the tests it asked for read the large-object calls as sent and
  check libpq's validity maps hermetically. `pg-escape` positive control 5 of 5.

- **2026-12-01** — Tests (P2.3d): libpq's character lengths and validity maps recorded by
  `interop-pg -- --only=encodings --capture` (`src/testdata/encoding_rules_libpq.txt`: PQmblen
  per lead, which two-, three- and four-byte sequences PQescapeStringConn passes, 13 multibyte
  encodings) and checked hermetically against `Encoding` and `escape.string`.

- **2026-12-01** — Tests (P2.3d): fuzz harness `pg-escape` — literals and identifiers decode
  back to their text and lex as one token, PQescapeStringConn's output (invalid characters
  included) never ends its string early, bytea round-trips, `interpolate` over SQL generated
  from tokens of known kind gives exactly the expected text; 10 encodings. 16,000,000 runs,
  8 jobs, 14 s, clean.

- **2026-12-01** — **ADDITIVE (P2.3c):** large objects over the server's SQL functions.
  `pg.largeobject`: `create`, `unlink`, `open` → `LargeObject` (`read`, `write`, `seek`,
  `tell`, `truncate`, `close`, `reader()` / `writer()` as `std.Io` streams), `import` /
  `exportTo` over a reader / writer; a descriptor needs a transaction (`NotInTransaction`); a
  read answered with more than asked is `ProtocolViolation`. libpq's shape: `libpq.loOpen …
  loUnlink`, `loImport` / `loExport` over a reader / writer. Live: 45 `lo_*` operations
  against libpq's (630 results, 0 differ) and 7 query-API checks (93, 0 differences).

- **2026-12-01** — **BEHAVIOUR (P2.3b):** `ExecMode.simple` takes arguments: they go into the
  text as escaped literals (`escape.interpolate`, pgx's simple-protocol substitution with the
  server's lexical rules: strings, quoted identifiers, dollar quotes, nested comments,
  identifiers, multibyte characters; a space around each literal against CVE-2024-27289).
  Refused (`InvalidArgument`) as before: binary formats, types; new: `$0`, missing or unused
  arguments, `$1x`, invalid text. Live: the API check runs every case with values in `.simple`
  too (86 checks, 0 differences; new `interop-pg -- --only=api`).

- **2026-12-01** — **ADDITIVE (P2.3a):** escaping and client encodings. `Conn.escapeLiteral` /
  `Conn.escapeIdentifier` write PQescapeLiteral's / PQescapeIdentifier's output to a
  `std.Io.Writer`, after checking the text against the client encoding
  (`IncompleteMultibyteCharacter`, `InvalidMultibyteCharacter`, `ContainsNul`,
  `UnknownClientEncoding`); `Conn.clientEncoding`, `Conn.standardConformingStrings`.
  `pg.encoding.Encoding` (libpq's numbers, names and aliases, character lengths, validity) and
  `pg.escape` (literal, identifier, PQescapeStringConn's body, bytea both ways). libpq's shape:
  `libpq.escapeLiteral/escapeIdentifier/escapeStringConn/escapeByteaConn/unescapeBytea`,
  `mblen/mblenBounded`, `charToEncoding/encodingToChar/validServerEncoding(Id)`,
  `env2encoding`, `clientEncoding`, `setClientEncoding`. Live differential against libpq
  (`interop-pg -- --only=encodings`): 36,082 encoding facts and 64,981 escape digests over all
  41 encodings, 0 differ.

- **2026-12-01** — Verification (P2.2): delta mutation run over COPY, 174 killed and 37 equivalent or
  unobservable of 211, 0 open; card cumulative 2268/2523. FIXES found by it: `CopyOut.reader()`
  now has a buffer (buffered reads asserted before); a second `CopyBoth.finish` says
  `RowsClosed`.

- **2026-12-01** — Tests (P2.2e): the `pg-api` fuzz harness also runs `copyIn` and `copyOut` (read
  whole or left to `finish`); 800,000 runs clean after it found three faults in the new COPY
  path, fixed before release: a result set after a COPY's end reached a `.?` and an
  `unreachable` (now a protocol violation, read by a dedicated end reader), and a COPY start
  failing part way left the cursor open (the next call said `ConnectionLost`, not
  `ConnectionBroken`).

- **2026-12-01** — **ADDITIVE (P2.2c):** COPY BOTH. `Conn.copyBoth(sql, opts)` → `CopyBoth`
  (`next()`: the server's CopyData messages, `writer()`: this side's, sent at each flush,
  `finish()`: CopyDone, the rest of the server's data dropped, the command's end); libpq's COPY
  calls follow COPY BOTH's two ends (`putCopyEnd` leaves COPY OUT, the server's CopyDone leaves
  COPY IN). Replication connections (`replication=true|database`) are in the ledger as done.
  Live: physical START_REPLICATION from the current WAL segment's start: XLogData from exactly
  there, a standby status update back, ended, connection usable.

- **2026-12-01** — **ADDITIVE + BEHAVIOUR (P2.2b):** COPY in the query API. `Conn.copyIn(sql, opts)`
  → `CopyIn` (`writer()`: a `std.Io.Writer`, each buffer's worth one CopyData message;
  `finish()` → `Complete`; `abort(reason)` → CopyFail, the server's 57014 in `serverError()`),
  `Conn.copyOut(sql, opts)` → `CopyOut` (`reader()`: a `std.Io.Reader` over the CopyData
  messages, `next()` for one message whole, `finish()` → `Complete`). A statement that is not
  the COPY asked for runs to its end: `error.NotACopy`. `query` / `simpleQuery` meeting a COPY
  now leave it (CopyFail / data dropped) and keep the connection, instead of closing it; a new
  call ends an open COPY the same way (D3). Live: against libpq's calls, 71 API checks, 0
  differences.

- **2026-12-01** — **ADDITIVE + BEHAVIOUR (P2.2a):** libpq's COPY calls: `libpq.putCopyData`,
  `putCopyEnd` (CopyDone, or CopyFail with a message; a Sync after a COPY started through the
  extended protocol) and `getCopyData` (sync or async: `data` owned by the caller, `none`,
  `done`). New error `NoCopyInProgress`. `libpq.exec` and its kin now leave a COPY as
  PQexecStart does instead of refusing with `CopyInProgress`: a COPY IN is failed with "COPY
  terminated by new PQexec", a COPY OUT's remaining data dropped (COPY BOTH still refused).
  Live differential: COPY IN/OUT, text and binary, sync and async, CopyFail, a bad row, the
  extended protocol, the calls outside a COPY — 547 results, 0 differ from libpq 19.0.

- **2026-12-01** — Verification (P2.1): delta mutation run over prepared statements, exec modes and
  the statement cache, 202 killed and 31 equivalent or unobservable of 233, 0 open; card
  cumulative 2094/2312. FIX found by it: the cache no longer closes, after DISCARD ALL /
  DEALLOCATE ALL, a statement a changed plan had dropped.

- **2026-12-01** — Tests (P2.1e): the `pg-api` fuzz harness also prepares statements, runs them
  and uses `cache_statement` (miss and hit); 800,000 runs clean after it found two faults in the
  new prepare path (a DataRow answering a Describe hit an `unreachable`; a prepare failing part
  way left its cursor open, so the next call said `ConnectionLost` instead of
  `ConnectionBroken`), both fixed before release. Live interop: the query API's exec modes,
  `prepare` and a changed plan (0A000) against libpq's shape, 66 checks, 0 differences.

- **2026-12-01** — **ADDITIVE (P2.1b/c):** exec modes and a statement cache. `Config.exec_mode`
  (per call `Args.mode`) with pgx's modes: `.exec` (the default, PQexecParams' one round trip),
  `.describe_exec`, `.cache_describe`, `.cache_statement` (a named statement per SQL text, then
  Bind/Execute only) and `.simple` (one Query, no parameters — `InvalidArgument` with them).
  `Config.statement_cache_capacity` (512; 0 = the cache modes work as `.describe_exec`): least
  recently used out, its Close sent with the next prepare; a changed plan (0A000) drops the
  entry and the next call prepares again; DEALLOCATE ALL / DISCARD ALL empty the cache.

- **2026-12-01** — **ADDITIVE (P2.1a):** prepared statements in the query API. `Conn.prepare(sql,
  .{types})` parses and describes in one round trip and returns a `Statement` (generated name
  `pg_s<n>`, the parameters' types, the result columns); `Statement.query` / `exec` run it,
  `Statement.close` deallocates it, `Batch.queryStatement` queues it. DEALLOCATE ALL and
  DISCARD ALL make earlier statements `error.StatementClosed`.

- **2026-12-01** — Verification (P2.0h): delta mutation run over the P2.0 code, 566 killed and 104
  equivalent or unobservable of 670, 0 open (SPEC § Verification); card cumulative 1892/2079.

- **2026-12-01** — **FIX (P2.0h, found by the delta mutation wave):** `connect` freed the
  connection twice when memory ran out while copying the configuration after connecting (its
  error path closed the connection and then ran the setup's own cleanup). The copy is now
  taken before connecting.

- **2026-12-01** — **FIX (P2.0h, found by the delta mutation wave):** `Rows.collect` freed its
  collector twice when memory ran out while the result was being finished (`Collector.finish`
  consumes the collector also when it fails; a `deinit` after it now frees nothing). Tests for
  the query API's edges (stale cursors, refusals, write/read failures, timeouts of
  `simpleQuery`/`batch`, messages larger than the read buffer, failing allocations), the
  typed `Config`, `ServerError` and the connect hooks.

- **2026-12-01** — Tests (P2.0h): fuzz harness `pg-api` — the query API over an in-memory
  transport with damaged reply streams (800,000 runs clean; two planted mutants found).

- **2026-12-01** — **ADDITIVE (P2.0g):** `conn.Diagnostic` records every connect attempt (host,
  address, SQLSTATE, verdict, the ending error), the first 16 kept, the rest counted.

- **2026-12-01** — **ADDITIVE + BREAKING (unreleased API, P2.0g):** a canceled task or a call's
  timeout (`Args.timeout`, `CallOptions.timeout` of `simpleQuery` / `batch`, which now take
  options) cancels the statement at the server (CancelRequest, answer drained within
  `Config.cancel_drain_timeout`, `Io.recancel`); the connection stays usable. `ReplyError`
  gains `Canceled` and `Timeout`. A connection keeps an owned copy of its `Config`
  (`Config.clone`).

- **2026-12-01** — **ADDITIVE + BREAKING (unreleased API, P2.0f hooks):** `Config.credentials`
  (a password per attempt, wiped after it), `Config.after_connect` (runs on the ready
  connection; a rejection tries the next host, `AfterConnectRejected`),
  `Config.notification_handler` (NOTIFYs handed over instead of queued); the notice handler
  now receives a typed `ServerError` instead of a `query.Result`. New connect errors
  `CredentialsUnavailable`, `AfterConnectRejected`.

- **2026-12-01** — **BREAKING (unreleased API, P2.0f):** one typed `pg.Config` replaces
  `config.Resolved` + `conn.Options` as `connect`'s and `cancel`'s input
  (`conn.connect(gpa, io, &cfg, diag)`): hosts with typed ports, credentials, session and extra
  startup parameters, timeouts, policy, `Config.tls` (paths and in-memory material), limits,
  hooks. `Config.fromConninfo` / `fromResolved` fill it from libpq's configuration; a
  hand-built one has libpq's defaults. The example builds its connection from `fromConninfo`.

- **2026-12-01** — **ADDITIVE (P2.0f, the transport seam):** `conn.Options.dial` (`Dialer`,
  `DialTarget`, `DialError`) makes the byte stream per address instead of a socket; a
  `Transport` is a buffered reader and writer plus `close`, and TLS and cancel requests run
  over it. The default dialer is the old TCP/Unix socket. Tests over an in-memory transport
  (no thread, no socket) run in single-threaded builds too.

- **2026-12-01** — **BREAKING (unreleased API, P2.0e):** libpq's API shape left `Conn` for the
  `pg.libpq` namespace (owner's decision: in the module, so its hermetic tests stay): `exec`
  (was `Conn.pqExec`), `execParams`, `prepare`, `execPrepared`, `describe*`, `close*`, the
  `send*` calls, `getResult`, `isBusy`, `consumeInput`, the pipeline-mode calls,
  `errorMessage`, `setErrorVerbosity` / `setErrorContextVisibility`, and `Params` — each takes
  the connection first. `Conn` keeps the query API (`query`, `exec`, `simpleQuery`, `batch`),
  `nextNotification`, `waitNotification`, `transactionStatus`. The example uses the new API.
  The live interop checks the query API against `pg.libpq` (11 checks, 0 differences); every
  differential against libpq stays at 0 after the move.

- **2026-12-01** — **ADDITIVE (P2.0):** `Conn.batch` — the pipeline as an object (`Batch.query`,
  `sync`, `next` → `Item`: rows, complete, server_error, aborted, sync); results of queries
  after the last sync point come by a Flush request; `deinit` and the next call (D3) sync and
  drain what is left.

- **2026-12-01** — **ADDITIVE (P2.0, the reshaped API, first part):**
  - `Conn.query` / `exec` / `simpleQuery` with streamed `Rows` (borrowed rows, no allocation
    per row; `columns`, `complete`, `collect`), typed `Complete` (tag, `rowsAffected`, `oid`)
    and `ServerError` (`error.ServerError` + `Conn.serverError()`, libpq's text on demand),
    per-column result formats, open rows drained by the next call (D3).
  - `query.Machine.stream_rows` / `streamRow` / `currentQuery`, `query.Collector`.
  - The coverage ledger has a `subsumed` status; libpq's polling family is subsumed by
    std.Io (D2), PQreset* by a new connect, PQsetNoticeProcessor by the notice handler;
    PQbinaryTuples is refused (deprecated).
  - **BREAKING (unreleased API):** `Conn.exec` (PQexec) is now `Conn.pqExec`; the
    libpq-shaped calls move to a `tools/` adapter later in P2.0.

- **2026-11-30** — **BEHAVIOURAL, not breaking:** findings of the whole-module mutation run.
  - After a lost connection, messages already received are still taken (a NOTIFY or a result
    that arrived before the loss), as libpq parses its buffer whatever the status; after a
    protocol violation, or a loss mid-message, nothing more is parsed.
  - `getResult` hands out a result already received before the lost connection's error result;
    `exec` on a broken connection first takes that result, then fails, as libpq's PQexecStart.
  - Fixed: a host lookup's task leaked its future; a failed `target_session_attrs` check left
    the socket open and the query machine's memory behind.
  - The error cursor's encoding is SQL_ASCII until the server reports `client_encoding` (libpq's
    start; a real server always reports it).
  - An `N` answer to SSLRequest with bytes behind it is refused (stricter than libpq).
  - Tests for the run, batch B.

- **2026-11-30** — **BEHAVIOURAL, not breaking:** SCRAM refuses any attribute after the
  iteration count and after the server's verifier, as libpq does (it accepted RFC 5802
  extensions before; PostgreSQL sends none); `scram.tlsServerEndPoint` refuses a certificate
  without a signatureValue. Tests for the whole-module mutation run.

- **2026-11-30** — Review fixes.
  - verify-full's commonName fallback now takes the FIRST commonName, as libpq does (std's
    `commonName` gave the last); a two-CN certificate joins the live differential.
  - CRLs passed in `conn.Options.crls` are checked with `sslrootcert=system` too.
  - The connection's buffers are wiped before they are freed.

- **2026-11-30** — Hardening: fuzz driver, ctgrind, the no-panic sweep.
  - Fixed: a server's error position of 20+ digits overflowed the error cursor (UB in
    ReleaseFast); malformed root certificate blocks reached std's parser (now skipped, checked
    by `x509.safe`); a large message was allocated from its header (now as it arrives); a
    65–82 kB message over TLS stalled `consumeInput` / `isBusy`; a host lookup with over 256
    addresses deadlocked; a Bind over 2 GiB left half a request buffered; the password file
    was read once per host; the MD5 inner digest went through a table hex (ctgrind).
  - New limits: 256 distinct ParameterStatus names, 10,000 startup messages,
    `conn.Options.max_pending_notifications` (65,536; the oldest dropped and counted in
    `Conn.notifications_dropped`).
  - Caller mistakes are checked: `query.Result.value` / `isNull` out of range answer null /
    true; `startup.Startup.begin` twice is `InvalidArgument`; a hand-made cancel token is
    checked; `Machine.feed` / `sent` misuse and `CopyResponse.columnFormat` out of range are
    checked panics.
  - `fuzz_test.zig` (PG_FUZZ: startup, replies, conninfo, message) and `ctgrind_harness.zig`
    (scram, md5).

- **2026-11-30** — Error and notice texts, with libpq's layout.
  - `query.Result.error_message` (PQresultErrorMessage) on every error and notice result,
    `query.Result.verboseErrorMessage` (PQresultVerboseErrorMessage), `conn.Conn.errorMessage`
    (PQerrorMessage, for commands), `setErrorVerbosity` / `setErrorContextVisibility` and
    `conn.Options.verbosity` / `show_context`.
  - The error cursor (`LINE n:` and a caret) from the query sent, by the client_encoding;
    `conn.Options.wide_char` lets the caller count wide characters as two columns (no
    Unicode tables are shipped).
  - New module file `message.zig` (`pg.message`); a lost connection's result has a text.
  - Live: 119 more operations in the query differential (416), 0 differences; 39 mutants killed.

- **2026-11-30** — The asynchronous calls and pipeline mode, with libpq's result order.
  - `conn.Conn.sendQuery`, `sendQueryParams`, `sendPrepare`, `sendQueryPrepared`,
    `sendDescribePrepared` / `sendDescribePortal`, `sendClosePrepared` / `sendClosePortal`,
    `getResult` (PQgetResult: one result at a time, null at the end of each command).
  - `isBusy`, `consumeInput(timeout)` (the wait bounded here: std.Io has no readiness poll)
    and `waitNotification(timeout)` (the PQsocket + select + PQnotifies loop).
  - Pipeline mode: `enterPipelineMode`, `exitPipelineMode`, `pipelineStatus`, `pipelineSync`,
    `sendPipelineSync`, `sendFlushRequest`; results `.pipeline_sync`, `.pipeline_aborted`.
  - `query.Machine` (libpq's async state, sans I/O) replaces `query.Collector`; the
    synchronous calls run on it (PQexecStart drops results not taken).
  - **Breaking:** `nextNotification` returns `QueryError!?Notification` (it takes what is
    already received first, as PQnotifies does); `transactionStatus` returns
    `conn.TransactionStatus` with `.active` and `.unknown`; notices are `.nonfatal_error`
    results; `query.Kind` is gone (`query.Command`); a PortalSuspended is a protocol violation,
    as libpq has no case for it.
  - New errors `CommandInProgress`, `NotAllowedInPipelineMode`, `NotInPipelineMode`,
    `UncollectedResults`; `conn.WaitError` adds `ConcurrencyUnavailable` and `Canceled`.
  - `query.Status.name` (PQresStatus).
  - Live: the query differential grows to 297 operations (async and pipeline), 0 differences;
    NOTIFY waiting and polling checked over TCP and TLS.

- **2026-11-30** — `connect_timeout` and cancel.
  - `connect_timeout` is now enforced, per address, over the whole attempt as libpq's timer
    is (a concurrent task canceled at the deadline; single-threaded `Io`s connect unbounded);
    expiry moves to the next address.
  - `conn.Conn.cancelToken` (PQcancelCreate) and `conn.cancel` (PQcancelBlocking): a new
    connection to the same address with the same encryption negotiation and timeout, the
    CancelRequest, the close as the answer.
  - New errors `UnexpectedCancelResponse`, `InvalidCancelToken`.
  - Live: `pg_sleep(30)` canceled from another thread over plaintext 3.0 and 3.2 and over
    TLS (32-byte keys): 57014 after about 0.5 s.
  - 9 mutants killed after two new tests.

- **2026-11-30** — `target_session_attrs` (any, read-write, read-only, primary, standby,
  prefer-standby), as libpq's CONNECTION_CHECK_TARGET decides it.
  - The server's kind comes from ParameterStatus, else from `SHOW transaction_read_only` /
    `pg_is_in_recovery()`.
  - The wrong server is closed with Terminate and the next host tried; prefer-standby makes a
    second pass.
  - New error `TargetSessionAttrsNotMet` replaces `TargetSessionAttrsUnsupported`.
  - Live: a primary, its hot standby and a read-only primary, 66 outcomes against libpq's
    PQport, 0 differences (`src/testdata/target_libpq.txt`). 8 mutants killed.

- **2026-11-30** — Queries, with libpq's results.
  - Calls: `conn.Conn.exec` (PQexec), `execParams`, `prepare`, `execPrepared`,
    `describePrepared` / `describePortal`, `closePrepared` / `closePortal`.
  - `query.Result`, libpq's PGresult: status, columns, rows as the server's bytes, the command
    tag (63 bytes), `commandTuples`, `oidValue`, `fieldNumber`, every error field.
  - A server error is a result, not a Zig error.
  - Between results: notices go to `conn.Options.notice_handler` (dropped by default), NOTIFY is
    queued (`nextNotification`), ParameterStatus is kept, the transaction status is tracked.
  - A FATAL followed by the server going away gives libpq's field-less error result and a broken
    connection.
  - A COPY response pauses the connection until the COPY calls (phase 2).
  - Values larger than the read buffer are read into an allocation, up to
    `Options.max_message_len`.
  - Live: a 73-operation script through libpq and through `conn`, the same summary formatting
    on both sides, 0 differences after two fixes the run found (libpq's own connection-lost
    result, the COPY columns). libpq's results are recorded in `src/testdata/query_libpq.txt`.
  - 23 mutants: 22 killed after 5 new tests, 1 argued equivalent. 32 exports marked done.

- **2026-11-30** — NO CONSUMER-VISIBLE CHANGE: hermetic TLS tests (`src/conn_tls_test.zig`).
  - A scripted server on loopback runs `tlsserver` (a new test dependency). It covers roots in
    memory, verify-full against `host`, direct ALPN, `sslcertmode=require`, a revoking CRL and
    the key-log writer.
  - 12 mutants on the TLS-only guards, all killed.

- **2026-11-30** — A library first, on every zig-libs target:
  - `meta.targets` now claims linux32 (big-endian), windows and wasm32 besides linux64; the
    scripted-server tests are left out of single-threaded builds.
  - The module does no file I/O of its own:
    - `sslkeylogfile` appends through the new `config.Environment.appendFileFn`;
    - `sslrootcert=system` uses the caller's `conn.Options.system_roots`, and is refused
      without it (no system scan).
  - Credentials in memory: `conn.Options.roots`, `crls`, `client_certificate` and `key_log`
    win over the matching libpq file options.
  - `config.Environment.none`, and `conn.Options.env` now defaults to it.
  - The coverage ledger refuses libpq's obsolete cancel calls (`PQcancel`, `PQgetCancel`,
    `PQfreeCancel`) and the fast-path `PQfn`, as libpq's documentation deprecates them;
    `sslcompression` is accepted and ignored, as in libpq.

- **2026-11-30** — SCRAM-SHA-256-PLUS (channel binding) over TLS, chosen as libpq chooses it.
  - The GS2 flag is `p=tls-server-end-point` with -PLUS, `y` over TLS without it, `n` otherwise.
  - `channel_binding=require` accepts only a bound exchange.
  - -PLUS offered without TLS is refused.
  - `scram.Client.initBound`, `scram.Binding`, `scram.tlsServerEndPoint`; `startup.Options`
    gains `ssl_in_use` and `channel_binding_data`; new error `ChannelBindingUnavailable`.
  - A missing password is no longer sent as an empty one (libpq's behaviour).
  - Live: a SCRAM server × sslmode × channel_binding × password; `channel_binding=require`
    connects. 1062 outcomes, 0 differences. 14 mutants: 12 killed, 2 argued equivalent.

- **2026-11-30** — Client certificates, CRLs and the TLS key log in `conn.connect`.
  - `sslcert` / `sslkey` / `sslpassword` (or `~/.postgresql/postgresql.{crt,key}`) through the new
    `tlsclient.ClientKeyPair`, with libpq's checks on the key file: it must exist, be regular, and
    be 0600 (0640 when root-owned). `engine:key` is refused.
  - `sslcertmode=require` is checked on AuthenticationOk, as libpq does.
  - CRLs (`sslcrl`, `~/.postgresql/root.crl`, `sslcrldir` read as OpenSSL's hashed lookup) with
    OpenSSL's load rules and CRL_CHECK_ALL semantics, checked by `x509.crl` in `tlsclient`'s
    verification hook.
  - `sslkeylogfile` appends the secrets as libpq does.
  - New errors for each refusal. `config.FileInfo.root_owned` and
    `config.Environment.listDirFn` are new.
  - Live: two new server configurations (`cert` authentication, an optional client
    certificate), 27 CRL cases, a key-log comparison; 1026 outcomes, 0 differences.
  - New fixtures: CRLs, a hashed CRL directory, the encrypted client key
    (`tools/gen_tls_fixtures.sh --crl`). 17 mutants killed.
  - Coverage: 29 connection options marked done.

- **2026-11-30** — Connecting (`conn.connect`, `conn.Conn`), as PQconnectdb does it, over
  `std.Io`.
  - TCP and Unix sockets. Hosts and addresses go in libpq's order; `load_balance_hosts=random`
    shuffles them.
  - The encryption methods `sslmode` allows, with libpq's fallbacks: `prefer` retries in
    plaintext after a refused TLS attempt, `allow` retries with TLS after a refused plaintext
    one.
  - What moves to the next host (an unreachable address, 57P03) and what stops (everything
    else) is libpq's.
  - TLS over `tlsclient`:
    - the one-byte SSLRequest answer; bytes behind `S` are refused (CVE-2021-23222) and the
      text after `E` is never read (CVE-2024-10977);
    - `sslnegotiation=direct` with ALPN `postgresql`;
    - root certificates (`sslrootcert`, `~/.postgresql/root.crt`, `system`), verified in
      every mode when present;
    - the verify-full host check (`tlsname`);
    - SNI per libpq's rule; TLS 1.2/1.3 bounds.
  - The startup packet as libpq builds it, PGDATESTYLE/PGTZ/PGGEQO included.
  - Checked live against the pinned libpq: a TLS server in four configurations (hostssl only,
    hostnossl only, ssl off, both) × sslmode × root × host × negotiation, 728 outcomes, 0
    differences, libpq's recorded in `src/testdata/tls_libpq.txt`. Hermetic tests run scripted
    servers on loopback and a Unix socket. 11 mutants killed, one after a new test.
  - Not yet: client certificates, CRLs, SCRAM-PLUS, `target_session_attrs`, `requirepeer`, and
    `connect_timeout`, which is checked but not enforced.
  - New dependencies: `tlsclient` (with its new `server_name`) and `keycodec`. `testkit` is a
    test dependency. `startup.Startup.auth_ok` is new, and `config.Environment.homeDir` is now
    public. `pgoracle connect` reports PQsslInUse.

- **2026-11-30** — The verify-full server identity check with libpq's rules (`tlsname.verify`):
  every SAN entry, a dNSName as a string and an iPAddress against the host read with
  `inet_aton`/`inet_pton`; the CN only without a SAN of the host's kind; libpq's one-label
  wildcard; no trailing-dot folding.
  - Checked against the pinned libpq connecting with `sslmode=verify-full` to a TLS PostgreSQL
    19.0 that presents six fixture certificates in turn: 132 verdicts, 0 differences, replayed
    hermetically.
  - New: `tools/gen_tls_fixtures.sh`, the test CA and fixtures; `pgoracle connect`. The module
    now depends on `x509`.

- **2026-11-30** — The password file in `config.resolve`: `passfile` or `~/.pgpass`, looked up per
  host as libpq does.
  - Fields with `*` and `\` escapes; `localhost` stands for an empty host or the default socket
    directory; port 5432 when unset; skipped when the user or database is empty.
  - A non-regular or group/world-accessible file is ignored (`Environment.statFn`).
  - New: `Host.password`, `Resolved.password(i)` (PQpass), `config.FileInfo`.
  - A ninth recorded scenario compares PQpass on every result: 909 results, 0 differences. The
    recording now keeps file modes and directories.

- **2026-11-30** — Effective connection options (`config.resolve`), as libpq completes a string
  before connecting:
  - service files;
  - environment variables, `PGREQUIRESSL`, compiled-in defaults, the OS user,
    `sslrootcert=system`;
  - host/hostaddr/port list rules, the default socket directory, user/dbname/passfile defaults;
  - validation of every enumerated option and refused combination; require_auth; TLS and protocol
    version ranges; SCRAM keys.

  The environment and files come through `config.Environment`. Checked against the pinned libpq
  (`pgoracle effective`, PQconnectStart + PQconninfo) in 8 recorded scenarios: 672 results, 0
  differences, replayed hermetically. `startup.Method` gains `oauth` (require_auth names it).

- **2026-11-30** — Connection strings (`conninfo.parse`): the `keyword=value` and
  `postgresql://` URI forms, as `PQconninfoParse` reads them, with the keyword set taken from the
  pinned libpq's option table. It covers multi-host URIs, IPv6, percent-decoding rules,
  `ssl=true`, `requiressl`, and `isConnectionString`.
  - Checked differentially against the pinned libpq through a new `pgoracle conninfo` command:
    3,087 deterministic inputs (hand cases and seeded strings from both grammars), 0
    differences. libpq's verdicts are recorded in `testdata/conninfo_libpq.txt` and replayed by
    the hermetic suite.
  - `PQconninfoParse`/`PQconninfoFree` are marked done in the coverage ledger.

- **2026-11-30** — SCRAM-SHA-256 (`scram.Client`, RFC 5802/7677) in the startup machine:
  - the nonce comes from `std.Io.randomSecure`; the user name is empty as libpq sends it;
  - the server nonce must extend ours, the salt must decode, mandatory extensions are refused;
  - the iteration count is capped (`scram.Limits`, default 1,000,000; libpq has no cap);
  - the server signature is compared in constant time, and AuthenticationOk counts only after it
    verified;
  - secrets are wiped;
  - `channel_binding=require` is refused until TLS exists.

  Anchored on RFC 7677's example and on a recorded PostgreSQL 19.0 SCRAM session, replayed with
  the recorded nonce, plus negative cases on the same recording. SASLprep is not done yet (the
  identity for ASCII passwords).

- **2026-11-30** — The startup state machine (`startup.Startup`), sans I/O, from StartupMessage to
  the first ReadyForQuery:
  - message order enforced per state, so a server cannot skip authentication, negotiate after
    it, or send a second or oversized cancel key;
  - protocol negotiation like libpq (3.0 by default, downgrade within `min_protocol`);
  - cleartext and MD5 answers only by an allowed method and with a password given;
  - server errors and parameters kept, owned.

  Anchored on two more recorded PostgreSQL 19.0 sessions (cleartext password, md5). The interop
  program refuses a session in which the server did not really challenge with the method under
  test (initdb's own pg_hba lines trust loopback, which first made both sessions silently
  trust).

- **2026-11-29** — Protocol messages (`wire`) and the first recorded server session:
  - Encoders for every frontend message the client sends: startup, SSL/GSS requests, cancel
    (3.2 keys), the simple and extended query messages, the password/SASL responses, COPY. They
    refuse an embedded NUL, oversized counts and invalid arguments before writing.
  - A validating, zero-copy decoder for every backend message. Each message is checked whole
    (counts, terminators, enumerated bytes, no trailing bytes), so its iterators cannot fail; a
    malformed message is an error, never a panic.
  - `tools/interop.zig` now also drives PostgreSQL 19.0 from the pinned image with these encoders
    and records the server's bytes (`src/testdata/session_trust.bin`), which
    `session_replay.zig` checks value by value.
  - Found by the replay: NegotiateProtocolVersion carries the full version number (0x00030002),
    not the bare minor the documentation describes. The field is `newest_version`.

- **2026-11-29** — Version binding:
  - `coverage` is the parity ledger: all 211 libpq exports and 51 connection options, each `done`,
    `planned` (phase 1 or 2) or `refused` with a reason. Tests hold it to the reference tables
    exactly.
  - `libpq_sync` is the upstream-commit ledger. Its test is red while a commit is open.
  - `tools/libpq-bump.sh <tag>` moves the pin: fetch, review list, ledger entries, image digest,
    pin constants, table regeneration.
  - The pin test now derives the version a second way, from the tag, instead of a literal.

- **2026-11-29** — Live black-box oracle: `tools/interop.zig` runs the pinned libpq inside the
  digest-pinned `postgres:19.0` container (`tools/pgoracle.zig`, `dlopen` of the container's
  `libpq.so.5`). It generates and checks `libpq_reference.conndefaults` (51 connection options
  with environment variables and compiled-in defaults) and `libpq_reference.exports` (211 exported
  symbols), and refuses an image whose `PQlibVersion()` is not the pin. The tables are observed
  from the running library, not taken from PostgreSQL's source.

- **2026-11-29** — New module: a PostgreSQL client aiming at libpq parity in pure Zig, pinned to
  libpq 19.0 (`libpq_version`, `libpq_tag`, `libpq_commit`). First piece: the frontend/backend
  protocol message framing (`frame.next`, `parseHeader`, `encodeHeader`), which refuses a
  malformed or over-limit length from the header alone. Verified so far against our reading of
  the protocol documentation (anchor SELF); a live libpq oracle is next.
