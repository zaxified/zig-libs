# `sasl` — changelog

Newest first. See the root [`CHANGELOG.md`](../../CHANGELOG.md) for which
release tag each entry shipped in, and `CONVENTIONS.md` §8 for the policy.

## Unreleased

- **2026-12-08** — **NO CONSUMER-VISIBLE CHANGE:** `StoredCredentials.fake` now runs its HMAC derivation under `derive_burn` like `derive` (the dead stack no longer keeps the server secret's pads); the stack probe expects the burn.
- **2026-12-04** — **NO CONSUMER-VISIBLE CHANGE:** the test-only wipe-spy allocator in sasl's tests is `testkit.WipeSpy` (duplicate-code pass #23).
- **2026-12-04** — **ADDITIVE:** `oauthbearer.initialResponseLen(Response)`, the length `initialResponse` writes (smtp had its own copy).
- **2026-12-04** — `tlsServerEndPoint` reads its DER headers through `x509.extensions.parseElement` instead of a private reader (same results, the indefinite form `0x80` still refused).
- **2026-12-04** — `tlsServerEndPoint` reads its DER headers through `x509.extensions.parseElement` instead of a private reader (same results, the indefinite form `0x80` still refused).
- **2026-12-03** — Anchor: the differential oracle gains emersion/go-sasl (pinned, MIT; PLAIN, LOGIN client, EXTERNAL, ANONYMOUS, OAUTHBEARER both ways) and SASLprep's `.query` profile against stringprep's `Profile` without Table A.1; Google's XOAUTH2 example is a frozen test. No `src` logic changed (the audit is re-recorded over the new source hash: a test was added); the anchor grade is now class A · oracle EXTERNAL. Differences it found are documented as `x_*` in SPEC § Anchoring (U+1806 in B.1 and post-3.2 code points are kept as PostgreSQL's `saslprep.c` has them).
- **2026-12-03** — **FIX (mutation audit):** SASLprep (`saslprep.prepare`, every profile) no longer leaves a copy of the password in a freed heap block in ReleaseFast: `unitext`'s mapping and normalization now allocate through a `wipealloc.WipingAllocator` over the caller's allocator, so each intermediate block is wiped before it is freed (results are still the caller's allocator's blocks). New dependency: `wipealloc`. The stack probe covers `StoredCredentials.fake` and a refused `parse`, and the client's ClientSignature.
- **2026-12-03** — **BEHAVIOURAL (mutation audit):** `Server.serverFinal` refuses a client-final with a second `p=` (`MalformedMessage`); it was read as an extension and taken when the proof covered it (RFC 5802 §7 has one proof, last; PostgreSQL refuses it). The audit's tests for the limits, the message shapes and the state after a failure are in.
- **2026-12-03** — **FIX + BEHAVIOURAL (review, stack probe):** `Server.serverFirst` no longer leaves StoredKey and ServerKey on the dead stack (a struct copy through a stack temporary; found by the new `stackprobe_test.zig`, SHA-512); the server's proof check runs under the stack burn and every HMAC context keyed by a SCRAM key is wiped; `StoredCredentials.parse` wipes on its error paths. `Server.init` refuses `offered_plus` or `plus` without `channel_binding` (`InvalidArgument`): before, `offered_plus` alone silently turned the downgrade check off. `oauthbearer.parse` refuses a repeated `host=` or `port=` (`MalformedMessage`, as a repeated `auth=`). `tlsServerEndPoint` takes DSA with SHA-224/SHA-256. `scram.max_message_len` is public.
- **2026-12-03** — **ADDITIVE:** `scram.Client.clientFinalWith` and `Client.Credential`: the ClientKey and/or ServerKey given in place of what the password would derive (SCRAM pass-through, as libpq's `scram_client_key` / `scram_server_key`). With both no password is needed; a ClientKey without a ServerKey or a password, or a key of the wrong length, is `InvalidArgument` and leaves the client usable. `clientFinal` is `clientFinalWith` with the password.
- **2026-12-03** — Fix: `oauthbearer.parse` panicked (out-of-bounds slice) on a client message too short to hold its `\x01` separators, such as `n,,\x01`; it is now `error.MalformedMessage`. Found by the new fuzz driver (`src/fuzz_test.zig`, `SASL_FUZZ`); ctgrind rows `client`, `server`, `saslprep`, `simple` recorded (`src/ctgrind_harness.zig`).
- **2026-12-03** — **BEHAVIOURAL:** the SCRAM client takes a server-first whose nonce is its own with nothing added (RFC 5802 §7: `s-nonce` is optional; xdg-go/scram and libpq take it), found by the new differential oracle against xdg-go/scram v1.4.0 (`tools/interop.zig`, `tools/go_oracle/`).
- **2026-12-03** — New module: SASL mechanisms for any protocol, client and server,
  raw messages and no I/O — SCRAM-SHA-1/-256/-512 and -PLUS (tls-server-end-point,
  tls-exporter, tls-unique), RFC 5803 stored credentials, SASLprep (RFC 4013 and
  PostgreSQL's), PLAIN, LOGIN, EXTERNAL, ANONYMOUS, OAUTHBEARER and XOAUTH2. The SCRAM
  client comes from `pg`, PLAIN/XOAUTH2 and the constant-time credential checks from
  `smtp`; anchored on RFC 5802 / 7677 / 4616 / 4013 vectors.
