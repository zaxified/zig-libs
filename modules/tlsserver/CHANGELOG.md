# `tlsserver` — changelog

Newest first. See the root [`CHANGELOG.md`](../../CHANGELOG.md) for which
release tag each entry shipped in, and `CONVENTIONS.md` §8 for the policy.

## Unreleased

- **2027-01-02** — **BEHAVIOURAL:** where the client's order leads to X25519 or P-256, an enabled P-384 group the client sent a share for is taken instead (`Config.prefer_p384`, true by default; `large_curve_groups`, which holds P-521 too, for a server that enables it). NIST deprecated curves below 384 bits on 2026-12-30. It never asks for a share, so no handshake gets an extra round trip, and a client with an X25519 share alone still gets X25519. Hybrids and ML-KEM keep their place, `server_order` goes before it. Such a handshake costs the server 2.3 times the CPU of one over X25519 (`SPEC.md`).
- **2026-12-31** — **ADDITIVE (tests only):** `test_interop_vectors`, the recorded OpenSSL and Go sessions that `src/interop_replay_test.zig` replays, are exported beside `test_fixtures`, for a consumer's test of a handshake it cannot produce in process (`http`: a resumption with early data over TCP). Nothing of the library changes.
- **2026-12-31** — **ADDITIVE:** `Config.sign_elsewhere` (`Config.SignElsewhere`: `rsa`, `ecdsa`, `ed25519`, `mldsa`, all false by default) and `SignatureRequest.key`. A `CertifiedKey` that holds a key of a named kind stops the flight with `signature_needed`, as an offloaded key does, and the request names that key, so that a caller who drives many connections on one thread can sign on another with `certverify.signContent` and answer with `provideSignature`. The key is not copied: the request carries the pointer of `CertifiedKey.key`, good for the life of the `Config`. Such a signature is not verified here, and `rsa_blinding` is not used for it. The blocking `Connection` signs where it stands when it has no `signer`. Without the option nothing changes: `SignatureRequest.key` is null for an offloaded key, and a key that is here signs inside `feed`.
- **2026-12-31** — **BEHAVIOURAL (security):** a protected record with no octets at all (`17 03 03 00 00`) is refused with bad_record_mac, as RFC 8446 section 5.2 wants for a record that does not open. It was skipped without a word in every protected state, after the handshake too, because the early-data budget compared `0 >= 0`: a peer could send such records for ever, each renewing a caller's read timeout and never yielding anything. Inside the early-data budget (a rejected 0-RTT flight) an empty record now costs one octet, as an unprotected one already did. An empty record that opens (a tag and a content type) is unchanged.
- **2026-12-30** — **BEHAVIOURAL (security):** a ticket for a client certificate ends with the earliest `notAfter` of the chain the client sent, not with the leaf's alone: once an intermediate certificate of that chain has ended, the client gets a full handshake, where the verifier judges the chain again. Before, such a resumption could outlive the intermediate by the ticket lifetime at most. Every certificate the client sent counts; a chain with one whose validity cannot be read gets tickets that resume nothing. Tickets issued before this change keep the leaf's limit, and so do the tickets re-issued when one of them is resumed, within the lifetime from that full handshake. Not covered: the trust anchor's own end (SPEC *Backlog*).
- **2026-12-28** — **Performance:** the transcript hash, the key schedule and the module's other digests run on `sha2` (new dependency) instead of std's SHA-2. The digest of the ClientHello without `cookie` and `key_share` is computed only when a HelloRetryRequest is sent and when its answer comes, not for every hello. With the smaller burn of `tls13` (same date) a handshake takes the server 105 µs instead of 121 (TCP, X25519MLKEM768, ECDSA P-256; CPU without SHA extensions), a resumed one 91 instead of 107.
- **2026-12-26** — **ADDITIVE:** `Config.key_log: ?KeyLog` (default null) hands every traffic and exporter secret of a connection to the caller, under the labels of RFC 9850 (SSLKEYLOGFILE), so that the server's operator can decrypt a capture of TLS 1.3 or QUIC (`quic` mode). `KeyLog.formatLine` writes the file's line into a caller's buffer; the module does no I/O and reads no environment variable. Whoever gets these can read the connection: see `SPEC.md`, "Key log".
- **2026-12-26** — **BEHAVIOURAL:** an enabled hybrid post-quantum group (`hybrid_groups`, X25519MLKEM768 in the defaults) that the client sent a share for is chosen even when the client lists a classical group first. It never asks for a share, so there is no extra HelloRetryRequest; `Config.prefer_hybrid = false` gives the client's order back, and `server_order` goes before it.
- **2026-12-25** — **ADDITIVE:** `Connection.append(data, splat)` buffers as `writer()` does, but with the `guard` held: with it, `flush` and `writeAll` the writers may run on other threads than the reader. `writer()` stays for one thread.
- **2026-12-25** — **BEHAVIOURAL (security):** a ticket is no longer resumed once the client certificate's `notAfter` has passed; such a client gets a full handshake, where the verifier judges the chain again. Before, only the ticket lifetime counted from the handshake that proved the certificate (at most 7 days). A ticket with a client certificate has a new format that carries `notAfter` and is 8 octets longer (`peerBufferLen` and `minOutputLen` count it); such tickets issued by an earlier version resume nothing (one full handshake, no error). Tickets without a client certificate, and raw-public-key ones, are unchanged.
- **2026-12-25** — Changed: in a build for a CPU with AVX-512 the AES-GCM record clearing is 3 KiB instead of 2.5 KiB. Its frames add up to 2.1 KiB there, which left 18 % of margin; no secret is known to have been left. The size is computed from the frames, not measured. The dead-stack probes pass in ReleaseSmall as well: they look for the key fields of the suite in use, not for the whole union.
- **2026-12-24** — Fix: on arm64 the AES-GCM record clearing (2.5 KiB) was shallower than the record body in ReleaseSmall (4.7 KiB measured) and held only a ninth of margin in ReleaseFast; it is now 7 KiB and 3 KiB there. x86_64 and ReleaseSafe are unchanged.
- **2026-12-23** — **Fix:** `zeroize` of an allocator's empty block (`alloc(u8, 0)`) overflowed on its address in a build with safety checks. No caller in the module is known to pass one; the same code in `http` was reachable by a peer.
- **2026-12-23** — **ADDITIVE:** `Server.setQuicFragmentRoom(octets)` and `inbound.Joiner.bufferLenFor(max_message, room)`: a QUIC server whose `quicFeed` takes its input apart into pieces of that size needs a joiner buffer of the longest message plus one piece, not plus a whole TLS record (2^14 octets). With messages up to 8 KiB and pieces of 1 KiB that is 9220 octets instead of 24580 for every half-open handshake. Without the call, and for TLS over TCP, nothing changes. `Joiner` has a new field, `fragment_room`.
- **2026-12-23** — **ADDITIVE:** `Server.setQuicTransportParameters(bytes)`: a QUIC connection's own transport parameters instead of the `Config`'s, set before the first `quicFeed`; `error.TransportParametersTooLate`, `error.TransportParametersTooLong` (over 65535 octets), `error.WrongTransport` on a TLS server. The bytes are borrowed until the ClientHello is answered. Nothing changes without the call. `SPEC.md` now says what a QUIC stack must take out of a `Server` and that it may be released at `handshake_done`; a test over the recorded Go sessions and two live Go cases hold it to that.
- **2026-12-23** — **Fix:** `minOutputLen` did not count `Quic.transport_parameters`, so an output buffer of exactly that size could fail the handshake with `OutputFull` when they were long (short ones fit in the estimate's margin). It is larger by their length plus 4 now.
- **2026-12-17** — NO CONSUMER-VISIBLE CHANGE: a test pins that, with `server_order` and no group in common, the server refuses with handshake_failure instead of asking for a group the client never listed.
- **2026-12-17** — Not visible from outside the module: the live interop's Go client is built with go1.26.12 (pinned), not the installed `go`. Go 1.26.12 sends X25519MLKEM768 + P-384 shares instead of + X25519. The two cases recorded with the old shares (`go-no-hybrid`, `go-hrr-p384-aes256`) run the Go client with `GODEBUG=tlsdemote256ecc=0`, and a new case `go-p384-share` covers the new default (P-384 with no HelloRetryRequest). No server change.
- **2026-12-13** — **SECURITY (timing): the key-to-certificate check of `keys` multiplies through the `p256` / `p384` modules, not std.** In a program whose only point multiplications are base-point ones, LLVM compiles std's (Zig 0.17.1) field addition to a branch on one borrow bit, in every addition of the still unblinded intermediate point; seen in ReleaseFast and ReleaseSafe, on skylake and baseline x86_64, 18 to 20 such jumps per module and curve. Here it ran once per ECDSA key load, not per handshake: signing already used the modules. It matters to whoever lets an attacker time many loads of one key closely (the same host, or a shared CPU). Affected: the tag 2026-12-11 and earlier. No key recovery was attempted. Same keys accepted, same errors, no API change. New dependencies `p256`, `p384`.
- **2026-12-13** — Not visible from outside the module: the key-loading test now covers all twelve SLH-DSA parameter sets (each is `UnsupportedKey`); no behaviour changed.
- **2026-12-12** — **Changed:** the dead-stack burn after every record `seal` / `open` is sized by the suite: 2.5 KiB for AES-GCM, 1 KiB for ChaCha20-Poly1305 (which burns the rest itself), instead of 4 KiB for both. `burn.record_burn` is now `burn.record_aes_burn` and `burn.record_chacha_burn` (internal). `stackprobe_test.zig` measures the reach of every record path and fails when a burn has less than a quarter to spare. No API or wire change; `Config.record_burn` works as before.
- **2026-12-12** — **Added:** `Config.prioritize_chacha` (default `false`): the server's suite order as with `server_suite_order`, except that a client whose own first suite (GREASE and the signalling values aside) is a ChaCha20-Poly1305 one gets TLS_CHACHA20_POLY1305_SHA256 when the server enables it (OpenSSL `SSL_OP_PRIORITIZE_CHACHA`). The group, the other options and every default are unchanged.
- **2026-12-05** — **NO CONSUMER-VISIBLE CHANGE:** test-only vector helpers replaced by `testkit.hex` (a test dependency); same bytes, no change outside tests.
- **2026-12-04** — **NO CONSUMER-VISIBLE CHANGE:** the test-only wipe-spy allocator in tlsserver's tests is `testkit.WipeSpy` (duplicate-code pass #23).
- **2026-11-27** — **NO CONSUMER-VISIBLE CHANGE:** killing tests from the 2026-11-25 delta mutation run.
- **2026-11-21** — **NO CONSUMER-VISIBLE CHANGE:** `clientauth.leafPublicKey` / `rawPublicKey` delegate to `tls13.certverify.publicKeyFromCert` / `publicKeyFromSpkiDer` (the SubjectPublicKeyInfo-to-key mapping moved there, shared with `dtls`); same keys accepted, same errors.
- **2026-11-21** — **Added:** `CertifiedKey.rsa_blinding` (default null): an RSA key's per-key `rsa.BlindingCache`, used by every RSA-PSS CertificateVerify signed with that `CertifiedKey` (~5 % of an RSA-2048 signature); not thread-safe, so one `CertifiedKey` per thread when set.
- **2026-11-21** — **NO CONSUMER-VISIBLE CHANGE:** test vectors `src/ja4_vectors.zig` (JA4 of the 69 recorded TCP client hellos by github.com/exaring/ja4plus, written by `tools/ja4_oracle`); `fingerprint.ja4` agrees with every one.
- **2026-11-21** — **Added:** `extra_groups` (secp521r1, SecP256r1MLKEM768, SecP384r1MLKEM1024, ML-KEM-768, ML-KEM-512 beside ML-KEM-1024), part of `supported_groups`, opt-in through `Config.groups` (none in `default_groups`); each negotiated against OpenSSL 3.5 `s_client` and the hybrids and secp521r1 against Go 1.26 (live interop cases, `tools/interop.zig`). `supported_groups` grew by five entries.
- **2026-11-21** — **Changed:** `burn.mldsa_key_burn` re-measured with the ML-DSA expansion and the key-to-leaf check probed apart (ReleaseFast: 256.6 / 370.6 / 609.6 KiB and 195.1 / 318.2 / 539.4 KiB for ML-DSA-44 / 65 / 87): the burns shrink from 448 / 704 / 1280 KiB to 336 / 480 / 784 KiB, so loading an ML-DSA key needs ~0.8 MiB of stack at most (was 1.3 MiB). A new probe pins each body under its burn.
- **2026-11-21** — **Added:** RFC 9149 ticket requests: a client's `ticket_request` sets the NewSessionTicket count (`new_session_count`, or `resumption_count` on a resumption) up to the new `Tickets.max_requested` (default 2), echoed in the EncryptedExtensions (rustls `Tls13Tickets`); `hello.ClientHello.ticket_request`, `hello.ExtensionType.ticket_request`. A malformed one is `decode_error`. Without the extension nothing changes. `minOutputLen` counts `max(count, max_requested)` tickets.
- **2026-11-21** — **Behaviour change:** a client leaf or raw public key (and a delegated credential's key) for Ed25519 or ML-DSA whose AlgorithmIdentifier carries parameters is `bad_certificate` (RFC 8410 §3, RFC 9881 §2: MUST be absent; Go refuses Ed25519 ones). Accepted before.
- **2026-11-21** — **Added:** `Server.setPeerChainBuffer` and `Server.peerCertificates()` (`Server.PeerCertificates` iterator): the whole client chain as sent, leaf first (rustls `peer_certificates`, Go `PeerCertificates`), when the caller gives a buffer for the certificates after the leaf; one too small for them is `bad_certificate`. Tickets and `serialize` still carry the leaf only.
- **2026-11-21** — **Behaviour change:** after a HelloRetryRequest the second ClientHello must be the first but for RFC 8446 §4.1.2's changes (another `key_share`, `early_data` removed, `cookie`, `pre_shared_key`, `padding`, the ECH outer offer): a SHA-256 of the first hello's version, random, session id, suites, compression methods and other extensions in order is compared, else `illegal_parameter` (Go `illegalClientHelloChange`; tlsfuzzer `test-tls13-shuffled-extentions` 2/19 → 19/19). Reordered suites, a changed ALPN list or `status_request` on the second hello were accepted before. `Server` grows by 32 octets.
- **2026-11-21** — **Added:** `Config.check()` / `Config.CheckError`: the configuration mistakes every handshake would refuse with `internal_error` (no suite or group, a group `kex` does not compute, an ALPN name outside 1..255 octets, `ClientAuth.schemes` without a TLS 1.3 CertificateVerify scheme, an empty authority or a CertificateRequest over its extensions' 2^16-1 octets, oversized QUIC transport parameters, a `fixed` certificate or ECH keys their own `check` refuses), reported once up front. `Server.init` is unchanged and does not call it.
- **2026-11-15** — **Tests:** delta mutation audit of `2810fced1` (`Config.record_burn`, `Config.server_suite_order`, vector-`zeroize` `Protection.wipe`): 22 mutants, 22 killed; new tests for `initKeyIv` resetting `burn_records`, the burn-off stack probe for `open` (it covered `seal` only) and `Inbound` / `Outbound` handing `record_burn` to their protections. No production change.
- **2026-11-15** — **Added:** `Config.record_burn` (default `true`): `false` skips the 4 KiB dead-stack burn around every record `seal` / `open` (~80 ns per record; handshake burns stay) for a caller that scrubs the whole stack itself, e.g. at connection close; the flag reaches the record layer as `Protection.burn_records`, set where the server installs its keys (handshake, KeyUpdate, resumption, early data) and reset to true by `Protection.init` / `initKeyIv`. `Config.server_suite_order` (default `false`): choose the cipher suite in `cipher_suites` order while the group still follows the client (no needless HelloRetryRequest); `server_order` keeps meaning both. `Protection.wipe` zeroes with the module's vector `zeroize` (volatile stores) instead of `std.crypto.secureZero`'s byte loop. Tests: round trip with the burn off, `Config` reaching both directions, the suite/group order cases, a ReleaseFast stack probe that shows residue with the burn off and none with it on.
- **2026-11-06** — **Fixed (internal, not reachable today):** `Outbound.write` on a QUIC outbound copied the data 5 octets past where `commit` counted it, so `pending()` would have held stale octets; no caller wrote through it in QUIC (no KeyUpdate there). Found by mutation wave 2.
- **2026-11-06** — **Changed (delta audit E, documented):** since the move to `keycodec` a PKCS#8 field after the optional attributes/publicKey and an attribute not shaped `SEQUENCE { OID, SET }` are `MalformedKey` (were ignored); explicit EC parameters are `UnsupportedKey` (were `MalformedKey`); an ML-DSA `expandedKey` of the wrong length is `MalformedKey`. SPEC key table updated.
- **2026-11-06** — **Changed:** `keys.CertKeyPair` reads the private key and the chain's PEM blocks through the new `keycodec` module (dependency `b64ct` → `keycodec`); the private PEM/PKCS#8/SEC1 reader and DER walk here are gone. Behaviour changes at the edges, all toward Go/OpenSSL: a PKCS#8 EC key without curve parameters takes the inner `[0]` curve (was `MalformedKey`); an `OPENSSH PRIVATE KEY` block before the key is `UnsupportedKey` (was skipped); a malformed `-----BEGIN ` line is skipped like Go's `pem.Decode` (was `InvalidPem`); a PKCS#8 v2 or SEC1 public key is shape-checked; an RSASSA-PSS key is `UnsupportedKey` as before.
- **2026-11-01** — **Tests:** FFDHE delta mutation audit (8/8 killed; card 58/67, A1 again → grade 1): `ffdhe_groups`/`supported_groups` pinned to the RFC 7919 code points and order without duplicates; every FFDHE group negotiated alone and refused by the default groups.
- **2026-11-01** — **Added:** `ffdhe_groups` — the five RFC 7919 FFDHE groups can be enabled through `Config.groups` (not in `default_groups`); the server's `ServerExchange` is ~0.9 KiB larger. Also a delta audit of the prepared Ed25519 signer in `keys.zig` (8 mutants, 5 killed, 3 equivalent; new test: every key kind gets its signer prepared).
- **2026-11-01** — **Performance:** `keys.CertKeyPair` prepares an Ed25519 key once at load (`tls13.certverify.Ed25519Signer`, public half checked against the seed, `.once_at_load`) and `certifiedKey()` hands the server that, so a CertificateVerify is one base multiplication (4.3× → 1.2× aws-lc-rs). **Additive:** `CertKeyPair.ed25519_signer` (null for other key kinds). A `CertifiedKey` built by hand with `.key = .{ .ed25519 = &sk }` keeps the per-signature public-key re-derivation, unchanged.

- **2026-10-31** — **NO CONSUMER-VISIBLE CHANGE:** first-flight size estimate widened to `usize` (tls13's `max_server_share_len` grew to 1665 with the NIST ML-KEM hybrids and overflowed a comptime `u11`).

- **2026-10-28** — **Fixed** (no consumer-reachable panic, CONVENTIONS.md §8; independent sweep): a server with ECH keys none of which is a retry key and no `setEchBuffer` hit an out-of-bounds write on any outer ECH offer (GREASE included) — `retryConfigs` refuses a buffer under 2 octets; `findShare` was O(key shares × supported groups) per ClientHello — one bitset pass now. Caller-contract checks that were asserts (UB in ReleaseFast) are total or errors: `Outbound.discard` clamps, `max_fragment` is clamped to [1, 2^14], `Joiner` with a too-small buffer refuses (and `push` checks room), `Protection.seal` saturates `content_len + 1 + pad` into `RecordOverflow`, `commitWrite` past the slot is `OutputFull` and seals nothing, `setQuicResumptionData` over 255 octets is `error.ResumptionDataTooLong`, `deserialize` refuses a record limit outside [64, 65535] (`BadBlob`), `certificateDigest` returns null for a length its field cannot hold, `delegated.issue` refuses an SPKI over 2^24 - 1 (`ValueTooLong`); `setPeerBuffer`/`setEchBuffer` after the first `feed` and `Connection.init` over a non-empty writer are checked panics. `fromPemDelegated` zeroes `out` on its early errors too, as documented. Ticket-age subtractions saturate on an extreme clock.

- **2026-10-28** — Card: `Downstream consumer: yes` (the web-server consumer, since 2026-10-19). `exportKeyingMaterial` follows `tls13`'s, which now returns its bound errors (the same `LabelTooLong`/`OutputTooLong` this one already checked).

- **2026-10-23** — **Tests:** the re-audit after the frame change (15/16 mutants, 1 equivalent):
  a read's frame from `handshake` down to the reader stays under 4 KiB (optimized builds), a
  full reader buffer under `max_record_len` is refused in every mode, and a failing or missing
  `Connection.signer` reaches the client as `internal_error`. **Card:** Audit A1 again (src
  `581c2c36`); ctgrind digests re-pinned, counts unchanged. No API change.
- **2026-10-23** — **Card:** the Audit axis is A2 (src changed since the audit's `643af7ae`
  by the frame change below; behaviour unchanged, `noinline` only), so the grade is 2 until a
  mutation run over the current src restores A1. Regenerated by `gen-catalog`.
- **2026-10-23** — **Performance:** `Connection.step` no longer inlines the handshake
  (`Server.onHandshake` via `feed`, and `sign` with its 4.6 KiB signature buffer): its frame
  was 22.7 KiB on the path of every read, and an idle connection parks below it. Now under
  0.5 KiB. The web-server consumer, 200 held TLS connections after 2 requests each: resident fiber stack
  10 → 7 pages per connection (−12 KiB), worker anon RSS 9.2 → 6.8 MB. No API change.
- **2026-10-22** — **Fixed:** `serialize` on a server without a peer buffer (no client
  authentication) sliced past it and panicked (`peerLeaf`); found by the mutation run's new
  tests. **Tests:** 75 tests for the surviving mutants of the day's features (149 schemata:
  68 → 143 killed, the 6 left equivalent). **Card:** Scope `ahead` (eight feature leads over
  rustls 0.23), Audit over src `643af7ae`, Hardening with the new fuzz and ctgrind runs.

- **2026-10-22** — **Tools:** tlsfuzzer baseline: `test-tls13-large-number-of-extensions`
  also excludes ids 28 (`record_size_limit`) and 34 (`delegated_credential`), which the
  script counts unassigned and sends empty; the server now parses both (`decode_error`).
  Full run: 51 scripts, none worse than the baseline.

- **2026-10-22** — **Tools:** ctgrind target `ech` (the recorded Go ECH sessions with the ECH
  private key tainted): 384 in-file contexts, all on the decrypted inner hello's rebuild,
  parse and handshake (public once decrypted), plus std's X25519 identity verdict below
  `hpke` — none on the key. hs/app/ticket unchanged (28/8/77); digests and outputs re-pinned.

- **2026-10-22** — **Fixed** (two independent reviews of the day's features, no HIGH):
  an inner ECH offer on the wire is `illegal_parameter` when ECH keys are set (RFC 9849 §7;
  the backend's confirmation only without keys), `retry_configs` only for an outer offer;
  an ECH key whose config skipped `Ech.check` (short public key, over 1024 octets) is
  declined, not a panic; the HPKE context is wiped once no second hello can come, the
  inner hello in `deinit`; `provideSignature` after `close()` is `Closed` (the flight no
  longer went out in the clear); an offloaded delegated credential's signature is verified
  under the credential's key; dynamic records count idleness from the last record
  written. **Breaking:** `serialize` / `deserialize` take a `context` bound into the seal
  (a blob is single-use: name the connection and the generation), and `serialize` needs
  `Config.enable_secret_extraction`; `deserialize` refuses an over-long blob;
  `Connection.serialize` added. **Tools:** the `tlsserver-keyupdate` harness's model reset
  its KeyUpdate count on an empty record, which the server stopped doing on 2026-10-21 —
  found by seeds the recaptured vectors moved.

- **2026-10-22** — **Added:** connection migration: `Server.serialize(out, key)` seals a
  connected server's state (traffic and exporter secrets, sequence numbers, every
  negotiated parameter, the client's certificate) under AES-256-GCM, and
  `Server.deserialize(out, config, buffers, blob, key)` resumes it on fresh buffers;
  `serializedLen` / `blobLen`, `SerializeError`, `DeserializeError`. s2n has a plaintext
  equivalent, rustls none. Test: a `tlsclient` connection moved mid-stream in every suite.

- **2026-10-22** — **Added:** delegated credentials (RFC 9345; rustls has none):
  `CertifiedKey.delegated_credential`, `checkDelegated` / `checkDelegatedKey`,
  `CheckError.DelegatedCredential`, the `delegated` file (`parse`, `check`, `issue`,
  `signedMessage`, `hasDelegationUsage`, SPKI helpers), `keys.CertKeyPair.fromPemDelegated`,
  `hello.ClientHello.delegatedCredentialSchemes`. The BoGo shim takes BoringSSL's
  credential list: BoGo 476 pass / 0 fail (+9 DelegatedCredentials, +21
  CertificateSelection-Server). Finding: BoGo's runner signs credentials in a
  non-RFC order (algorithm before cred).

- **2026-10-22** — **Added:** Encrypted Client Hello (RFC 9849; rustls serves none):
  `Config.ech` (`ech.Ech`: keys = `ECHConfig` + X25519 private key + retry flag),
  `Server.setEchBuffer`, `Server.echAccepted`, `ech.makeConfig` / `configList` /
  `retryConfigs` / `parseConfig` / `reconstruct`; the inner hello decrypted with `hpke`
  and rebuilt from `ech_outer_extensions`, accept confirmations in ServerHello and
  HelloRetryRequest, `retry_configs` on decline, the backend's confirmation for an inner
  offer. New errors `EchInvalidInner`, `EchInvalidOuterExtension`, `EchInvalidPadding`,
  `EchOfferChanged`, `EchDecryptionFailed`; `hello.ClientHello.ech_raw`; new dependency
  `hpke`. BoGo 446 pass / 0 fail (+45 ECH); Go 1.26 ECH client live and replayed (interop
  vectors recaptured, 76 cases); new fuzz harness `tlsserver-ech`.

- **2026-10-22** — **Added:** `fingerprint.ja4` — the JA4 TLS client fingerprint (BSD-3
  spec by FoxIO; JA4+ not) of a parsed ClientHello, allocation-free; `Config.ja4` /
  `Server.ja4()` keep the first hello's; `hello.ClientHello.extensions_raw`. Anchored on the
  specification's worked example (hashes recomputed independently), GREASE and order ignored.

- **2026-10-22** — **Added:** dynamic record sizing (`Config.dynamic_records`,
  `DynamicRecords`; Go's progression from one TCP segment, full records after 128 KiB, s2n's
  reset after idling) and `Server.recordLen`; `write`, `writeSlot` and `Connection`'s writer
  follow it. Off by default. Test: 200 KB through `tlsclient`, every record's length checked,
  and the idle reset.

- **2026-10-22** — **Added:** RFC 8449 `record_size_limit` (rustls and Go have none): the
  client's limit bounds every protected record from the EncryptedExtensions on, which answer
  with 2^14 + 1; below 64 is `illegal_parameter`, a second ClientHello must repeat it.
  `Server.peerRecordSizeLimit`, `hello.ClientHello.record_size_limit`,
  `server.min_record_size_limit`; `minOutputLen` sizes for 63-octet records (larger than
  before). tlsfuzzer `test-record-size-limit.py`: every TLS 1.3 case passes (19/21, the 21 are
  TLS ≤ 1.2).

- **2026-10-22** — **Added:** offloaded signing (BoringSSL `SSL_PRIVATE_KEY_METHOD`, s2n async
  pkey; rustls has none): `CertifiedKey.offload` (`key` is now optional — set exactly one),
  `Event.signature_needed`, `Server.signatureRequest` / `provideSignature` / `signatureFailed`,
  `Connection.signer`, `Error.NoSignatureRequested`, `connection.Error.SignatureNeeded`,
  `CheckError.SigningKey`; `certverify` re-exported. The BoGo shim runs `-async` with the key
  offloaded: 401 pass / 0 fail, the 49 `*-Async` tests through the new path. **Breaking:** an
  exhaustive switch over `Event` needs the new tag; code reading `CertifiedKey.key` gets an optional.

- **2026-10-22** — **Fixed:** what `writer()` left in an open record is sealed on every pass
  of a read, not only when the read starts: a writer could open a record while the reader
  waited for input, and a KeyUpdate reply or an alert queued then landed over it (the guard's
  review). **Added:** `CertifiedKey.CompressedCertificate.digest` and
  `CertifiedKey.certificateDigest(staples)` — `check` refuses a precompressed certificate
  whose message changed at the same length (a refreshed OCSP staple), not only one whose
  length changed. Tests: the guard per entry point (socketpair, blocked sender) and an
  every-send-under-the-guard invariant; mutation 9/9.

- **2026-10-22** — **Tools:** `bench-tlsserver` measures the fastest in the field too:
  rustls 0.23.43 over aws-lc-rs 1.18.0 (`tools/rust_bench`, built offline by cargo; a fresh
  rustls client and server per handshake op, only the server's calls timed — aws-lc cannot
  replay). Card: fastest 1.02× worst (sending a 16 KiB record), P2 → P1.

- **2026-10-22** — **Fixed:** a `Connection` read sends what the server queued before it
  waits, so a writer parked mid-send (an HTTP/2 stream on a fiber of the same thread, the web-server consumer's
  `Config.h2_concurrency`) and the reader sent the same records twice — a corrupt stream, or
  the `outbound.discard` assertion. **Added:** `Connection.guard` (`Connection.Guard`: a lock
  the caller's scheduler parks on), held wherever the connection changes or sends its output
  and released while a read waits for input. Test over a socketpair with a blocked writer
  thread; without the guard it fails in seconds.

- **2026-10-22** — **Added:** QUIC (RFC 9001; rustls `quic::ServerConnection`, Go
  `tls.QUICServer`): `Config.quic` (`Quic.transport_parameters`, `Quic.accept_early`),
  `Server.quicFeed(level, data)` → `QuicResult` (event, the client's transport parameters),
  `quicOutput()`, `quicSecret(direction, level)`, `quicAlert()`, `setQuicResumptionData` /
  `quicResumptionData`, `QuicLevel`; error `WrongTransport` for record-layer calls on a QUIC
  connection (and `quic…` calls on a TLS one). No CCS, EndOfEarlyData or KeyUpdate; ALPN and
  transport parameters mandatory; empty legacy_session_id; NewSessionTicket early_data
  0xffffffff; QUIC tickets (formats 5/6) resume over QUIC only. Interop: Go 1.26 `tls.QUICClient`
  (`tools/go_quic_client`, 7 recorded sessions, secrets compared per level). New fuzz harness
  `tlsserver-quic`. Card: Scope poc → parity (grade 2).

- **2026-10-22** — **Added:** RFC 7250 raw public keys (rustls `only_raw_public_keys` /
  `requires_raw_public_keys`): `CertifiedKey.raw_public_key` (the server sends its key's
  SubjectPublicKeyInfo; no staples), `ClientAuth.raw_public_keys` with
  `clientauth.RawKeyVerifier`/`RawKeyAllowlist` (the client's key judged instead of a chain),
  `Server.peerRawPublicKey`. Negotiated per rustls's table; `server_certificate_type` echoed only
  with a Certificate, `client_certificate_type` only with a CertificateRequest (RFC 7250 §4.2).
  Tickets carrying a raw key are format 4 (format-3 tickets still resume) and resume only as a
  raw key. OpenSSL 3.5 interop: 7 new recorded sessions (`rpk-*`). Review: no HIGH/MEDIUM;
  mutation 78/78.

- **2026-10-21** — **Added:** kTLS secret hand-over (rustls `enable_secret_extraction` /
  `dangerous_extract_secrets`): `Config.enable_secret_extraction` (default off),
  `Server.extractSecrets(*ExtractedSecrets)` — suite, and per direction the AEAD key, static IV
  and next sequence number — refused unless connected and quiescent (output sent, no KeyUpdate
  due, send key under its record limit, no open slot or half message); the server is wiped and
  closed afterwards. `record.Protection.trafficKeyIv`. Independent review: no HIGH/MEDIUM.

- **2026-10-21** — Audit (two whole-module reviews + 62 mutant schemata, 62/62).
  **Fixed:** a zero-length application_data record refilled the KeyUpdate budget, so a client
  interleaving empty records could send KeyUpdates without end (`max_key_updates` now counts
  between records that carry data, as BoringSSL); `Connection` refuses a reader buffer under
  `record.max_record_len` at run time (was a debug assert); a refused key install no longer
  leaves its direction marked protected; `KeyShareIter`/`PskIdentityIter` lengths widened.
  New tests for the three mutation survivors. Card: Audit 4 → 1.

- **2026-10-21** — **Added (instrument):** the constant-time harness (`src/ctgrind_harness.zig`,
  `scripts/checks/ctgrind.sh tlsserver`): `hs` (recorded ClientHellos to the first flight, every
  octet of `Config.random` and the certificate key tainted), `app` (`record.Protection` seal and
  open per suite, traffic secret tainted), `ticket` (recorded issue + resumption, STEK tainted).
  In-file 28 / 8 / 74, read context by context: none is a branch on key octets (rows and reading
  in `scripts/checks/ctgrind-expected.tsv`); the card's Hardening line gains its ct entry.
  **NO CONSUMER-VISIBLE CHANGE.**

- **2026-10-21** — **Performance:** The web-server consumer churn lane (X25519, ECDSA P-256) is at the ianic
  fork's rate: 3,379 / 3,343 vs 3,291 / 3,333 connections/s, 187–193 vs 189–190 µs of user CPU
  per connection (before: 2,971 / 2,989, 231 µs). From a profile by function against the fork:
  the P-256 public key recomputed per signature (14 µs, `tls13`/`p256`), the dead-stack burns
  (~13 µs, `tls13` and below) and ~25 SHA-384 compressions of the key schedule (`tls13`). Here:
  the handshake takes the no-PSK constant salt and `deriveApplicationSecrets`, computes the
  ClientHello hash only for early data, and the ClientHello parse and the key-share check (each
  with an 8 KiB duplicate bitset) run out of line. **Fixed:** with those bitsets inlined,
  `onClientHello`'s frame was 27.5 KiB and the handshake steps reached 3 KiB past
  `handshake_burn` (32 KiB) — found by the new stack probe of whole recorded handshakes
  (`interop_replay_test.zig`); the steps now reach 10.2 KiB, `handshake_burn` 16 KiB. Output
  octet-identical (every recorded session replays byte for byte).

- **2026-10-21** — **Added (instrument):** the comparative benchmark against OpenSSL 3's libssl
  (`zig build bench-tlsserver`, `tools/bench.zig` + `tools/c_bench/foreign_bench.c`): the
  server's work alone, both sides replaying a recorded session into a fresh server with
  seeded randomness (OpenSSL through a deterministic `RAND_METHOD`), replay checked octet for
  octet before timing. Full handshakes (ECDSA P-256 and RSA-2048 over X25519, P-256 over
  X25519MLKEM768), resumption, 16 KiB records sent and received: 0.48–0.90× OpenSSL 3.5.5
  (§ Performance; the card's P axis now 2). **NO CONSUMER-VISIBLE CHANGE.**

- **2026-10-21** — M4 step 6, stateful tickets (rustls's default `session_storage`):
  `CacheTicketer(Cache)` keeps each ticket's plaintext in a `tlsresume.SessionCache` under a
  random 32-octet id (`cache_id_len`) and takes it out on opening, so a ticket resumes once;
  `SessionCache(max_leaf_len)` / `ticketStateLen(max_leaf_len)` size its entries;
  `CacheTicketer.replayGuard()` admits early data (a replayed ClientHello finds no session).
  BoGo shim `TLSSERVER_BOGO_STATEFUL`: the whole run over the cache, 401/0 as with the STEK
  (negative control with `open` refusing: 116 fail).

- **2026-10-21** — M4 step 5, the exporter (RFC 8446 §7.5): `Server.exportKeyingMaterial(out,
  label, context)`, `Server.ExportError`, `max_exporter_label_len`, `maxExporterLen(suite)`;
  available once `canWrite()` (half-RTT included, as BoringSSL). The exporter master secret
  lives until `deinit` or a failure. BoGo shim `-export-keying-material`/`-export-label`/
  `-export-context`/`-use-export-context`; interop cases `exporter`, `exporter-chacha`
  (`s_client -keymatexport`) and `go-exporter` (Go `ExportKeyingMaterial`), the recorded value
  checked in the replay; every `tlsclient` handshake test compares both sides' exports.

- **2026-10-21** — M4 step 4, 0-RTT early data (rustls parity 278 → 304, BoGo 370 → 400/0; the one
  gap left is the exporter). New `Config.early_data: ?*const EarlyData` (`max_size`, a mandatory
  `ReplayGuard`, `max_age_skew_s`), `strikeRegisterGuard` over `tlsresume.replay.StrikeRegister`,
  `EarlyDataReason` (BoringSSL's names via `name`), `Server.earlyDataAccepted`,
  `earlyDataReason`, `inEarlyData`, `canWrite`, `Error.TooMuchEarlyData`. **BREAKING**
  `Event` gains `early_data_accepted` and `early_data` (exhaustive switches over it must add
  them); `write`/`writeSlot` work half-RTT once early data is taken; `Connection.handshake`
  returns in the early-data state and `read` returns the early data. Tickets carry
  `early_data` (`max_early_data_size`) and record it: **ticket format 3**, earlier tickets get a
  full handshake. `inbound.Inbound.early_data_ok`. A close_notify sent before the client's
  Finished now suppresses the tickets (they would have gone out unprotected). Interop: OpenSSL
  `s_client -early_data` (`early-new`, `early`, `early-refused`), every session recaptured; the
  BoGo shim's `-enable-early-data`, `-expect-accept/reject-early-data`,
  `-expect-early-data-reason`; `HalfRTTTickets: 0` (tickets after the client's Finished, as
  rustls). Fuzz harnesses replay the 0-RTT recordings; 19/19 mutants killed.

- **2026-10-21** — M4 step 3, RFC 8879 certificate compression (server side; rustls parity
  271 → 278, BoGo 363 → 370/0, the remaining 27 gaps are 0-RTT). `CertifiedKey.compressed_certificates`
  (`CompressedCertificate`: algorithm, `Staples`, uncompressed length, data) holds the
  Certificate message compressed by the caller ahead of time; `CertifiedKey.uncompressedCertificate(out,
  staples)` gives the octets to compress. The handshake sends the first entry whose algorithm the
  client's `compress_certificate` offers and whose staples match as a CompressedCertificate
  (`messages.compressedCertificate`, `HandshakeType.compressed_certificate`), else the Certificate.
  `CertifiedKey.check` gains `CompressedLength` (also algorithm 0) and `CompressedStale` (a
  changed length only: replacing the chain or a staple means compressing again). `hello`: a repeated
  algorithm in `compress_certificate` is `decode_error`. Interop case `cert-comp-zlib` (OpenSSL
  `s_client`, std zlib); the BoGo shim's `-install-cert-compression-algs` /
  `-install-one-cert-compression-alg`; the `tlsserver-hello` harness models the extension.
  Independent review (Sonnet): no HIGH; MEDIUM (stale detection by length only) documented,
  LOWs fixed (u24 bound of the whole message, algorithm 0, `InvalidChain`).

- **2026-10-21** — M4 step 2, the client leaf's cap per configuration. **BREAKING**
  `clientauth.max_leaf_len` → `ClientAuth.max_leaf_len` (default
  `clientauth.default_max_leaf_len`, 4096), and the leaf lives in a buffer the caller gives
  each `Server`: `Server.setPeerBuffer(buf)`, `server.peerBufferLen(max_leaf_len)` octets
  (`Connection`: `conn.server.setPeerBuffer`); under `client_auth` a missing or short one is
  `internal_error` at the ClientHello. `Server` loses its inline 4 KiB `peer_buf`; tickets are
  built and opened around the leaf in that buffer and sealed straight into the output (no
  ticket-sized stack arrays). `clientauth.checkLeafKeyUsage(der, scratch)` copies into
  `scratch` (the peer buffer). Asked for by the web-server consumer (`Tls.max_client_cert_bytes` up to 16384).
  BoGo `Server-Verify-ML-DSA-65/87` and `Server-InvalidSignature-ML-DSA-65/87` re-enabled.
- **2026-10-21** — **Fix (HIGH, in pushed code):** `hello.Opaque8Iter` computed `1 + n` in u8 —
  a 255-octet ALPN name or PSK binder panicked in safe builds and looped forever in ReleaseFast
  (remote DoS on a server with ALPN or tickets). The `tlsserver-hello` harness drew names of
  1-16 octets and 32-octet binders only; it now draws 254/255 too (negative control: it finds the
  old code). Found by a minOutputLen test with a 255-octet ALPN name.
- **2026-10-21** — M4 step 1: ML-KEM-1024, P-521 and ML-DSA (rustls parity 247 → 267, BoGo
  339 → 359/0). `server.supported_groups` (the defaults plus `tls13.kex.mlkem1024_group`, opt-in
  through `Config.groups`); P-521 and ML-DSA-44/65/87 server certificates — `keys.PrivateKey`
  gains `ecdsa_p521` (SEC1/PKCS#8) and `mldsa44/65/87` (RFC 9881 `seed` and `both` forms; the
  expanded-only form is refused) — and client certificates (`clientauth.leafPublicKey`; the
  schemes must be listed in `ClientAuth.schemes`). New dep `p521`. Interop: OpenSSL `s_client`
  on a P-521 and an ML-DSA-65 certificate, the latter over ML-KEM-1024 (51 recorded sessions).
  `test_key_vectors` / `testKeyVector` exported.
- **2026-10-21** — M3 step 3, the per-connection wipe. `Outbound.wipe` zeroed the whole output
  buffer with `std.crypto.secureZero` (a byte at a time: ~16 µs for the web-server consumer's 48 KiB, on every
  connection); it now zeroes up to the high-water mark of what was written (`Outbound.dirty`,
  `Outbound.touch`), with volatile 32-byte stores (`src/zeroize.zig`, copied from `http`). The
  joiner reset and the ticket/PSK scratch use the same store. New `Server.abandonWrite(n)`
  (`Connection.deinit` calls it for a half-written record). Tests: every path that writes the
  output is zero after `wipe`; a slot written and never committed is zero after `deinit`.
- **2026-10-21** — SPEC backlog only: the client leaf's cap (`clientauth.max_leaf_len`, 4096) as
  a caller-supplied buffer, asked for by the web-server consumer's tlsserver branch (`Tls.max_client_cert_bytes`
  goes up to 16384). No code change.
- **2026-10-21** — M3 step 2, the web-server consumer's zero-copy seams. **BREAKING** `Connection.init(config,
  input, output, joiner_buf)`: no output buffer of its own — records are sealed in the
  transport writer's buffer (size it with `minOutputLen`; it must be stream-shaped, `flush`
  emptying it in place), so a connection holds one send buffer instead of two and nothing is
  copied. New `Connection.reader()` / `writer()`: a `std.Io.Reader` over the record just opened
  where it lies in the input, a `std.Io.Writer` whose buffer is the next record's content in the
  output (sealed in place; a short write topped up, not sent alone); cross-record contiguity is
  `error.RecordBoundary` (the web-server consumer's `RecordReader`/`RecordWriter` contract, without their stepping
  aside for KeyUpdates — the server handles those). `Connection.flush`, `Connection.err`. New
  `Server.writeSlot()` / `commitWrite(n)`; `Server.write` is built on them. Evidence: the 49
  recorded sessions replay byte-exact through `reader()`/`writer()` too; record layout, ordering
  across a read, KeyUpdate precedence and drain's splat pinned by new tests; 10/10 mutants of
  the new code killed (4 survived the first test set); BoGo 339/0, tlsfuzzer 0 worse (both over
  sockets through the new `Connection`); fuzz server + keyupdate 60k each clean. Sonnet review: no
  HIGH; fixed: no reader/writer alias survives `deinit`, `writeAll` into an output that never
  takes a record is `OutputFull` (was a loop), an unsealed slot is wiped when sealing fails, a
  one-octet splat is a memset; documented: end of transport without close_notify is
  `error.EndOfStream` in `err` (a truncation, as the fork's `TlsConnectionTruncated`).
- **2026-10-21** — M3 step 1: `tls13`'s key exchange and ECDSA now run on `ct25519`/`p256`/
  `p384`; server-side handshakes per second (P-256 certificate, X25519,
  TLS_AES_256_GCM_SHA384) 2,012 → 6,705, P-384 506 → 1,832 (SPEC *Backlog*). New opt-in
  bench in `interop_replay_test.zig` (`TLSSERVER_BENCH=1|<case>`, an optimized test binary):
  replays recorded sessions, server work only; the recorded keys are parsed once (an RSA key's
  CRT set-up cost more than a handshake). Interop vectors recaptured (P-384 signatures are RFC
  6979's now): OpenSSL 3.5.5 and Go 1.26.8, 49/49; BoGo 339/0 and tlsfuzzer unchanged.
- **2026-10-21** — tlsfuzzer gate (M2 exit gate). `interop-tlsserver -- --tlsfuzzer DIR` runs
  50 TLS 1.3 tlsfuzzer scripts (new `tools/tlsfuzzer.zig`: three loopback listeners — plain,
  optional client certificates, echo — a key per client scheme list through the new
  `server.firstUsableKey`, tickets, the `GET /keyupdate` convention) and holds their counts
  in `tools/tlsfuzzer/baseline.tsv` (`--tlsfuzzer-update` rewrites them, notes kept). Against
  the web-server consumer's fork none of its 17 scripts is worse but two deliberate divergences, three are better.
  Found and fixed: a `legacy_version` below 0x0301 beside 0x0304 is now `protocol_version`
  (legacy-version 2/8 → 10/0); a key_share for a group not in `supported_groups`, or for an
  obsolete one, is `illegal_parameter`; `Server.write` no longer cuts a record short to fit
  behind pending output (`OutputFull` until it is sent; new `full_record_output_len`) — the
  echo script saw a 14,000-octet write leave as two records. Tried and reverted, with tests
  pinning the choice: refusing obsolete groups in `supported_groups` (BoGo `Server-JDK11-*`: JDK
  11 lists them beside TLS 1.3) and `decode_error` for a Finished of the wrong length (BoGo
  `TrailingMessageData-TLS13-ClientFinished-TLS`, owed to rustls). BoGo 339 / 0 unchanged,
  rustls parity unchanged; 10/10 planted mutants caught; fuzz `tlsserver-server`,
  `-keyupdate`, `-hello`, `-clientauth` 60k each, clean.
- **2026-10-20** — rustls parity gate (M2 step 6). New `tools/bogo/rustls_parity.py`: the BoGo
  server tests at TLS 1.3 that rustls 0.23.43 (aws-lc-rs) passes, reconstructed from its
  `bogo/config.json.in` and its shim's option table, each test's flags captured from the pinned
  runner → `tools/bogo/rustls-owed.txt` (436); `interop-tlsserver -- --bogo` reports the gate
  (`GAP` lines): 247 pass, 140 disabled with a reason (121 TLS 1.2, 19 divergences), 49 gaps
  (0-RTT, certificate compression, P-521 / ML-DSA keys, ML-KEM-1024). New API:
  `Config.server_order` (suite and group in the server's order), `Config.max_fragment_len`
  (records sent split at it, clamped to [512, 2^14]; `outbound.Outbound.max_fragment`,
  `outbound.min_fragment`; `minOutputLen` counts the extra records),
  `CertifiedKey.signature_schemes` (restrict and order the CertificateVerify schemes),
  `Server.usedHelloRetryRequest`, `Server.ticketAgeSkew`. BoGo 339 pass / 0 fail (was 286;
  shim `-expect-hrr`/`-expect-no-hrr`, `-signing-prefs`, `-server-preference`,
  `-max-send-fragment`, `-no-ticket`, `-resumption-delay`, `-expect-ticket-age-skew`, ALPN
  decline / reject / `-expect-advertised-alpn`, `-expect-peer-verify-pref`,
  `-expect-early-data-reason disabled`); `Basic-Server-*` (TLS 1.2 without a version in the name)
  and the TLS ≤ 1.2 tests the new flags unhid disabled precisely. 14/14 planted mutants caught (3
  survived the first tests: short messages and a roomy buffer hid the fragment size; a 64 KiB
  chain and a full-slot commit added). Fuzz `tlsserver-server`, `-keyupdate`, `-hello` 60k each,
  clean. Independent review (Sonnet): no HIGH or MEDIUM; LOW fixed (`server_order` could choose
  an unknown suite enabled in the configuration → `unreachable`).
- **2026-10-20** — OCSP and SCT stapling (M2 step 5). New `CertifiedKey.sct_list` (a
  `SignedCertificateTimestampList`, RFC 6962 §3.3) sent on the leaf when the ClientHello carries
  `signed_certificate_timestamp` (`hello.ClientHello.sct_requested`; a non-empty body is
  `decode_error`); `messages.CertificateEntry.sct_list`. New `CertifiedKey.check()`
  (`CheckError`: chain length 1..`max_chain_len` (16), certificate lengths, the whole
  Certificate message within 2^24-1, a well-formed SCT list, the leaf's extensions within
  2^16-1), also run on every selected key (failure: `internal_error`). **BEHAVIOURAL:** an empty `ocsp_response` (or `sct_list`) now counts as none,
  as in rustls (it used to fail the handshake with `internal_error`). BoGo 286 pass / 0 fail (was
  274; shim `-ocsp-response`, `-signed-cert-timestamps`; `OCSPStapling-Server-TLS13-*`,
  `SignedCertificateTimestampList-Server-TLS-TLS13`, `SignedCertificateTimestampListInvalid-Server`,
  `UnsolicitedCertificateExtensions-TLS-TLS13`, `SendNoExtensionsOnIntermediate-TLS13`); interop
  49/49 (OpenSSL `-status` with and without, Go checks the staple and both SCTs octet for octet;
  recaptured); fuzz `tlsserver-hello` 1.2M (SCT in the model), `tlsserver-server` and
  `tlsserver-keyupdate` 80k each, clean; 10/10 planted mutants caught (one after a new test).
  Independent review (Sonnet): no HIGH; MEDIUM fixed (`check` did not bound the whole chain);
  LOW fixed (the BoGo shim sized its output without the staple); two LOWs documented in SPEC.
- **2026-10-20** — Client certificates (M2 step 4). New `Config.client_auth` (`ClientAuth`: a
  `ClientCertVerifier`, `mandatory` (default), `schemes` (rustls's list), `authorities`, a
  `Clock`), `clientauth` (Certificate / CertificateVerify decoders, `leafPublicKey`,
  `checkLeafKeyUsage`, `X509Verifier` = `x509.verifyChain` with clientAuth),
  `Server.peerCertificate` / `peerSignatureScheme`. A full handshake sends a CertificateRequest;
  an empty Certificate is `certificate_required` when mandatory; the leaf must have a key the
  server verifies and, with a keyUsage, `digitalSignature`; the verifier's refusal names its
  alert; the CertificateVerify must use a requested TLS 1.3 scheme suiting the key
  (`illegal_parameter`) and verify (`decrypt_error`). **BREAKING:** `minOutputLen(config, key)`
  (was `minOutputLen(key)`): it now also sizes the CertificateRequest and the tickets.
  **BEHAVIOURAL:** the ticket format is 2 (it carries the client's leaf and signature scheme;
  format-1 tickets are not resumed); with a mandatory certificate a ticket without one is not
  resumed (stricter than rustls); `burn.handshake_burn` is 32 KiB. KAT: RFC 8448 §6 (the client's
  RSA Certificate, RSA-PSS CertificateVerify and Finished verified on the server's side; the
  CertificateRequest byte-exact). Interop 46/46 (11 new mTLS sessions with OpenSSL and Go,
  recaptured); BoGo 274 pass / 0 fail (was 166; the run found the missing keyUsage check);
  fuzz: new harness `tlsserver-clientauth` (6M runs clean), `tlsserver-server` (client-flight
  reseal, 240k clean) and `tlsserver-keyupdate` (80k clean) on the mTLS recordings; 17/17
  planted mutants caught (two after new tests), 18/18 with the review fix. New test fixtures
  `test_client_fixtures` (`tools/client_certs.py`). Independent review (Sonnet): no HIGH; MEDIUM
  fixed — re-issued tickets kept a client certificate alive indefinitely; a ticket now carries
  when the certificate was proved and is not resumed past the lifetime from then (stricter than
  rustls). LOWs fixed: unknown revocation status → `certificate_unknown`, the shim's drain
  bounded in time, a failed handshake clears `peerCertificate`.
- **2026-10-20** — Session tickets and PSK resumption (M2 step 3). New `Config.tickets`
  (`Tickets`: a `Ticketer` — `StekTicketer` over a `tlsresume.StekRing` — a `Clock`, `count` 2,
  `lifetime_s` 12 h, capped at 7 days); `Server.isResumed`. After the client's Finished the
  server sends the tickets packed into one record, each with a GREASE extension, none when the
  client does not offer `psk_dhe_ke`. **BEHAVIOURAL** (with `tickets` set): a `pre_shared_key`
  offer is resumed through `tlsresume.select.selectPsk` when a ticket opens and matches suite,
  SNI and lifetime (rustls `can_resume`); its binder not verifying is `decrypt_error`. Without
  `tickets` nothing changes (offer ignored). Interop: OpenSSL `-sess_out/-sess_in` and Go
  (file session cache) save and resume, also after a HelloRetryRequest (35/35, recaptured);
  BoGo 166/0; fuzz `tlsserver-server` gains ticket/binder flips, `tlsserver-keyupdate` opens the
  tickets; 14/14 planted mutants caught. Found on the way: `TicketFields.parse` overflowed `u8`
  on a 255-octet ALPN (fixed before commit). Independent review (Sonnet): no HIGH/MEDIUM; fixed:
  the master secret is wiped once the tickets are out, `lifetime_s = 0` issues no tickets; documented:
  `StekTicketer` lifetime, one ring = one trust domain, an overdue key seals unopenable tickets.
  New dep `tlsresume`.
- **2026-10-20** — KeyUpdate both ways (M2 step 2). **BEHAVIOURAL:** a client's KeyUpdate turns
  the receive key over (was `unexpected_message`); `update_requested` is answered with one
  KeyUpdate of the server's, before its next record (one, however many requests come before it
  goes out — rustls); more than `max_key_updates` (32) KeyUpdates between two application-data
  records is `unexpected_message` (`TooManyKeyUpdates`), an invalid request octet
  `illegal_parameter`, a KeyUpdate not ending its record `unexpected_message`. At
  `max_records_per_key` the server rekeys with `update_requested` instead of closing
  (`KeyLimitReached` is gone). New `Server.keyUpdate` / `Connection.keyUpdate`. The output
  buffer now always keeps room for one alert (`outbound.alert_reserve`, 24 octets): a fatal
  alert or close_notify used to be dropped silently when the application had filled the output
  (found by the new fuzz harness). Interop: three sessions where the server asks for a KeyUpdate
  (two OpenSSL, one Go; captured, replayed), `tlsclient` both ways under every suite; BoGo 142
  pass / 0 fail (`KeyUpdate-ToServer`, `KeyUpdate-FromServer` back); new fuzz harness
  `tlsserver-keyupdate` (a model client following every key; 48,000 runs clean, seven planted
  mutants caught). Independent review: no HIGH or MEDIUM; LOWs fixed — `Connection.keyUpdate`
  reports `OutputFull` instead of leaving a KeyUpdate due behind a too-small buffer,
  `keyUpdate(.update_requested)` upgrades a queued unrequested one, `minOutputLen` counts the
  alert reserve, `close` wipes the dead send secret.
- **2026-10-20** — HelloRetryRequest (M2 step 1). **BEHAVIOURAL:** a client without a share for
  the chosen group gets a HelloRetryRequest naming it (was `handshake_failure`); the second
  ClientHello must keep the HelloRetryRequest's suite and group (stricter than rustls, which
  re-chooses), the same SNI and no `early_data`, else `illegal_parameter`; the transcript restarts with `message_hash`, and early
  data announced by the first ClientHello is skipped in the clear (up to 2^14 octets of
  ciphertext). `minOutputLen` now also holds the HelloRetryRequest. Interop: two OpenSSL and two
  Go HelloRetryRequest sessions (captured, replayed), six `tlsclient` ones; BoGo 140 pass / 0
  fail (was 130; one rustls-parity divergence disabled with its reason); fuzz `tlsserver-server`
  60,000 and `tlsserver-inbound` 1.2M runs clean.
- **2026-10-20** — The BoGo shim (`tools/bogo_shim.zig`, `zig build interop-tlsserver -- --bogo`):
  BoringSSL's runner at 784fcafc, reviewed in full and pinned by `tools/bogo/MANIFEST`, 130 tests
  pass, none fail (`tools/bogo/passing.txt` ratchets them). **BEHAVIOURAL**, from its first run:
  the version is checked before anything else the ClientHello lacks (`protocol_version`, was
  `handshake_failure` for an old client without `signature_algorithms`); no `supported_groups`
  or no `key_share` is `missing_extension` (was `handshake_failure`; RFC 8446 §9.2); a
  signature scheme the key cannot produce is not chosen (`tls13.certverify.canSign`: a 1024-bit
  RSA key and `rsa_pss_rsae_sha512` now refuse with `handshake_failure`, were `internal_error`).
- **2026-10-20** — Fuzz harness `tlsserver-server`: the whole `Server` on the recorded OpenSSL and
  Go client streams — genuine in random chunks and octet by octet, truncated, bit-flipped in
  bodies and headers, spliced, and (white box) the client's Finished resealed damaged or padded;
  alert and failed-state invariants on every run. 160,000 runs clean, five planted mutants
  caught. The interop replay test is renamed for the Go sessions it now covers.
- **2026-10-20** — `Server.negotiatedGroup` and `Server.alpnProtocol`. Interop with Go 1.26's
  crypto/tls client (`tools/go_client/main.go`, ten sessions in `tools/interop.zig`, captured and
  replayed byte-exact with the OpenSSL ones: Go's defaults, every suite, secp256r1/secp384r1,
  P-384/Ed25519/RSA-PSS certificates, ALPN, no SNI, X25519 without the hybrid) and in-process
  handshakes against the collection's `tlsclient` (every certificate kind, every group × suite,
  ALPN; new test dependency).
- **2026-10-20** — `keys.CertKeyPair`: the certificate chain and private key from PEM (SEC1
  `EC PRIVATE KEY`, PKCS#8 `PRIVATE KEY` for EC P-256/P-384, Ed25519 and RSA, PKCS#1 `RSA PRIVATE
  KEY`), the key checked against the leaf (`KeyMismatch`), its PEM body decoded in constant time
  (`b64ct`) under a 64 KiB burn. Anchored on keys the OpenSSL 3.5.5 command line wrote
  (`tools/key_vectors.py`); fuzz harness `tlsserver-keys` (120,000 runs clean, five mutants
  caught; an independent review's MEDIUM — an EC scalar ≥ the order accepted — and LOWs
  fixed before the first commit). New dependencies: `x509`, `rsa` (was test-only), `b64ct`.
- **2026-10-20** — secp384r1 key exchange (through `tls13.kex`) and ECDSA P-384 certificates.
  **BEHAVIOURAL:** `default_groups` gains secp384r1 (last), as the web-server consumer's fork serves it. Interop with
  OpenSSL `s_client` grows to ten sessions (P-256 over secp384r1, a P-384 certificate over
  secp384r1), recaptured with freshly generated test certificates (`tools/test_certs.py` adds
  P-384).
- **2026-10-20** — `Connection`, the blocking wrapper over `std.Io.Reader`/`Writer` (in-place
  records in the reader's buffer). Interop with OpenSSL 3.5 `s_client` (`tools/interop.zig`:
  P-256, Ed25519 and RSA-PSS certificates, all suites, X25519MLKEM768/X25519/secp256r1, ALPN, no
  SNI), its sessions replayed byte-exact in the tests. **BEHAVIOURAL, not breaking:** a failure
  wipes every key and secret at once; `close` keeps the connection readable;
  `max_records_per_key` (2^23) ends a connection that has not rekeyed (no KeyUpdate yet); two
  compatibility CCS records are no longer accepted with one ClientHello; `test_fixtures`
  exports the test certificates.
- **2026-10-20** — The server: `Server` (sans-I/O full TLS 1.3 handshake with a certificate,
  then application data and close_notify), `Config` (fixed certificate or a `CertificateSelector`
  by SNI, enabled suites and groups, ALPN, the CSPRNG), `CertifiedKey`, `minOutputLen`. Negotiation
  and alerts follow rustls 0.23; no HelloRetryRequest, resumption, client certificates or
  KeyUpdate yet. `outbound` (records framed, fragmented at 2^14 and sealed in place);
  `inbound.Inbound.skip_early` skips rejected 0-RTT records (trial decryption);
  `messages.CertificateEntry.ocsp_response` replaces `ocspStatusData`. Verified by whole
  handshakes against Zig std's TLS client (three suites; X25519MLKEM768, X25519, secp256r1) and
  by every refusal's alert.
- **2026-10-20** — The server's handshake message encoders: `messages` (ServerHello,
  HelloRetryRequest, EncryptedExtensions, Certificate with per-entry extensions, CertificateVerify,
  Finished; ALPN and OCSP extension bodies), each rebuilt byte-exact from its fields against RFC
  8448 §3/§4/§5. The RFC extraction tool is now `tools/rfc8448_messages.py` (ClientHellos and the
  server's messages, `src/message_kat_vectors.zig`).
- **2026-10-20** — The ClientHello decoder: `hello.parseClientHello` (zero-copy, iterators over
  the wire lists; the extensions a TLS 1.3 server reads checked for form; duplicate extensions,
  `pre_shared_key` not last and mismatched PSK identity/binder counts refused; SNI classified
  as rustls does — DNS name, IP literal ignored, invalid). New dependency `netaddr` (IP literals
  in SNI). Anchored on RFC 8448 §3/§4/§5 ClientHellos (§4's binder hash reproduced); fuzz
  harness `tlsserver-hello` (4,000,000-run verdict clean, six planted mutants caught).
- **2026-10-20** — The receive side of the record layer: `inbound.Inbound` (records cut from a
  byte stream, plaintext or protected, into whole handshake messages, alerts and application
  data; joining across records and splitting within one, interleaving and key-change alignment,
  compatibility-mode CCS, plaintext alerts before the first protected record, application data
  only after the client's Finished) and `alert` (the message, what a received alert does,
  error → alert). Receive rules follow rustls 0.23. Fuzz harness `tlsserver-inbound`
  (1,200,000-run verdict clean, five planted mutants caught).
- **2026-10-20** — New module: a TLS 1.3 server, under construction; first piece the record
  layer (`record`: header, per-direction in-place `Protection.seal` / `open` for the AES-128-GCM,
  AES-256-GCM and ChaCha20-Poly1305 suites). Verified against the seven protected records of RFC
  8448 §3 and OpenSSL-sealed AES-256-GCM / ChaCha20-Poly1305 records; fuzz harness
  `tlsserver-record` (12,000,000-run verdict clean, five planted mutants caught) and a ReleaseFast
  stack probe.
