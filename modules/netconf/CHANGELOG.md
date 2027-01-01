# netconf — changelog

Newest first. See the root [`CHANGELOG.md`](../../CHANGELOG.md) for which
release tag each entry shipped in, and `CONVENTIONS.md` §8 for the policy.

## Unreleased

- **2027-01-01** — BEHAVIOURAL (from `ssh`): an SSH client asks for P-384 host keys ahead of Ed25519 now. A Call Home device
  that holds both and is pinned in `HostKeyPin` by its Ed25519 key shows the P-384 one and is refused as unknown: a fingerprint does not say
  what type the key is, so the pin cannot ask for it. **To migrate:** list such a device with the fingerprint of each of its
  keys, or set `Transport.algorithms.host_keys` to the types you pinned. Devices with one host key are not concerned.
- **2027-01-01** — BEHAVIOURAL (security) and ADDITIVE: the notifications a client keeps while it waits for a reply
  are bounded in octets too. New `Options.max_queued_notification_bytes` (64 MiB); past it `receiveReply`,
  `receiveAnyReply` and `call` fail with `error.NotificationQueueFull`, as they do past
  `max_queued_notifications`. The count alone (1024, each up to `Limits.max_message`, 16 MiB) let a device make
  the client hold 16 GiB. The notification that either bound refuses is lost (it always was; documented now).
  **To migrate:** nothing, unless you let more than 64 MiB of notifications wait.
- **2027-01-01** — BEHAVIOURAL (security) and ADDITIVE: one address has a share of a Call Home listener's
  unfinished connections. Before, 16 connections that said nothing, from anywhere, took every place, and every
  device was turned away until they timed out. Now `ListenOptions.max_pending_per_address` (null = a quarter of
  `max_pending`, at least 1: 4 of 16; 0 = count no addresses) bounds one IPv4 address or one IPv6 /64, at any
  port; its next connection is closed and counted in the new `Listener.refusedForAddress()`, not in `refused()`.
  New: `Listener.perAddress()`, `Listener.pendingOf(address)`, `callhome.max_pending_addresses` (256: how many
  addresses can have an unfinished connection at once while addresses are counted; the listener has no
  allocator). **For callers:** devices that call from behind one address now share 4 places by default where
  they had 16: raise `max_pending_per_address` for such a site. Several addresses that say nothing can still
  fill the listener (SPEC, backlog).
- **2026-12-25** — Tests (no code change): interop with netopeer2 2.1.49 over TLS, SSH and Call Home
  (`src/peer_test.zig`, `tools/netopeer2_interop.py`).
- **2026-12-25** — Documentation (no code change): over TLS a wait is bounded by `deadline.run` or a socket shutdown,
  not by the read-timeout recipe; a `HostKeyPin` serves one connection; `connectTls` requires the client certificate
  option, it cannot make the server ask for it.
- **2026-12-25** — ADDED NETCONF over TLS (RFC 7589) and Call Home (RFC 8071): `TlsTransport(Tls)` (adapter over a TLS client session such as `tlsclient.Client`; `close` sends close_notify), `callhome.Listener` / `Incoming` (ports 4334, 4335; cap on unfinished connections, `refused` count, deadline per handshake), `callhome.connectTls` and `callhome.HostKeyPin` (a caller is a listed `Device` — pinned host key, pinned certificate, or a name under a CA — or is refused; no trust on first use; no client certificate and no `<hello>` to an unknown device). New module dependencies `x509`, `deadline`. Tests in `tls_test.zig` over loopback against `tlsserver` and `ssh`'s server.
- **2026-12-23** — Fix: `Client.receiveReply` no longer drops the reply that overflows `max_queued_replies`; it is kept (the queue holds at most one more than the cap), and while the queue is over the cap nothing more is read. `Client.send` reserves the correlation slot before writing, so an allocation failure cannot leave a sent request untracked. Tests in `client.zig`.
- **2026-11-21** — ADDED `Client.receiveAnyReply` (the next reply of any outstanding request in arrival order, with its `message-id`: `Client.Completed`) and `Client.outstandingCount`; buffered out-of-order replies are returned first. `receiveReply` is unchanged. Tests in `client.zig`.
- **2026-11-20** — Behaviour change: with `Options.check_capabilities` on, `Client.send` accepts a plain confirmed `commit` and `validate` from a peer that advertises only `:confirmed-commit:1.0` / `:validate:1.0` (RFC 4741), as `Capabilities.confirmed_commit` / `.validate` already resolved them; before, only the `:1.1` URIs passed and such a peer got `CapabilityNotAdvertised` for operations it supports. A `commit` carrying `persist` or `persist-id` now needs `:confirmed-commit:1.1` even when `confirmed` is false (before: no check on that path), and `cancel-commit` stays `:1.1`-only (RFC 6241 §8.4.1). Tests: a `:1.0`-only peer, a `:1.1` peer, a peer with neither.
- **2026-11-17** — Behaviour change: `parseReply` refuses two `<data>` elements in the `ietf-netconf-monitoring` namespace (or one there and one in the base namespace) with `error.AmbiguousReply`, as it already did for two in the base namespace; before, `parseSchemaText` took the first of two monitoring ones. RFC 6241 §4.2 allows one `<data>`; ncclient reads the first, libnetconf2/libyang refuses a repeated output leaf. Test flipped and extended for both namespaces and the mixed case.
- **2026-11-17** — RFC 6022 schema discovery: typed `get-schema` (`Rpc.get_schema`, `GetSchema{identifier, version, format}`, `Client.getSchema` returning the schema text from `<data>`, base or `ietf-netconf-monitoring` namespace, XML-unescaped, XML bodies verbatim) and `Client.listSchemas` / `rpc.schemas_filter` / `reply.parseSchemaList` parsing `/netconf-state/schemas` into `Schema{identifier, version, format, namespace, locations}`. New bounds `reply.max_schemas` (8192) and `max_locations` (64) -> `error.TooManyEntries`. Adding the `Rpc` variant makes an exhaustive `switch` over `Rpc` in caller code need a new arm. Tests: request bytes (with/without version/format, hostile values), RFC 6022 §4.1 list reply verbatim, §4.2 replies, hostile replies, caps, client round trip against the fake peer.
- **2026-11-16** — typed `cancel-commit` (`Rpc.cancel_commit`, `CancelCommit{persist_id}`, `Client.cancelCommit`; needs `:confirmed-commit:1.1`) and the RFC 6243 `with-defaults` parameter (`WithDefaults` enum, new `with_defaults` field on `Get`/`GetConfig`/`CopyConfig`, default null so existing callers are unchanged; needs `:with-defaults`, new `Capabilities.with_defaults`). Both refused locally with `CapabilityNotAdvertised` when `check_capabilities` is on. Tests pin the emitted XML and the refusals. Adding the `Rpc` variant makes an exhaustive `switch` over `Rpc` in caller code need a new arm.
- **2026-10-18** — Ported to Zig 0.17.0 (no source change needed).
- **2026-10-10** — tests: deterministic fuzz driver `NETCONF_FUZZ` (`src/fuzz_test.zig`, `client.zig`). `netconf-wire`: genuine `<hello>`, `<rpc-reply>` (ok / data / several rpc-errors) and `<notification>` documents and their RFC 6242 framing (end-of-message; chunked with a drawn chunk size) in random-sized pieces; undamaged they parse to what was written and the framer returns the payload, damaged (0-3 octets, truncation) never panic. `netconf-client`: a whole session (hello, get-config, a refused lock with its rpc-error, discard-changes, close-session) against the `FakePeer` whose bytes are damaged / truncated / garbled / doubled at one read; every call ends in a typed error or a reply for the message-id that was sent. Verdicts clean (client at `.scale` 2). No code change.
- **2026-10-10** — docs: ct axis recorded as n/a: NETCONF framing, RPC building and reply parsing hold no secret; the only credential is passed through to `ssh.userauth.authenticatePassword`, whose constant-time story is `ssh`'s (code review).
- **2026-09-15** — **BEHAVIOURAL, not breaking (default on, switch to opt out):**
  `Client.send` now checks, before writing anything to the wire, that the peer's `<hello>`
  actually advertised the capability an operation requires — `lock`/`unlock`/`getConfig`/
  `copyConfig`/`deleteConfig`/`editConfig` against `.candidate` need `:candidate` (RFC 6241
  §8.3), the same group against `.startup` need `:startup` (§8.7), a `Datastore.url`/
  `EditPayload.url` needs `:url` (§8.8), `commit(.{.confirmed = true})` needs
  `:confirmed-commit` (§8.4), `validate` needs `:validate` (§8.6), and `createSubscription`
  needs `:notification` (RFC 5277 §3.1). A missing capability now fails locally with the new
  `error.CapabilityNotAdvertised` instead of a round trip to find out from the peer's
  `<rpc-error>`. Ten of the twelve booleans `capabilities.Capabilities` parses out of a
  `<hello>` were read by nothing in the module before this (2026-09-10 audit,
  `A1/netconf.md` N8). New `Options.check_capabilities` (default `true`) is the escape
  hatch for a server that implements an operation without advertising the capability that
  is supposed to announce it — set it `false` to fall back to the previous "try it, let the
  peer decide" behaviour.
- **2026-09-10** — **BEHAVIOURAL, not breaking:** `parseHello`/`parseReply`/`parseNotification`
  now reject XML with more than 65536 elements (`error.TooManyElements`) instead of inheriting
  `xml`'s own 1<<20 default — closes a 132x wire-to-memory amplification. `Options.max_idle_reads`
  (default 300000) now bounds `Client.receive` against a `Transport.read` that returns 0 without
  ever waiting, failing with the new `error.IdleTimeout` instead of spinning at 100% CPU.
  `<session-id>` parsing (hello and `error-info`) is now strict decimal digits, rejecting
  `1_0`-style input `std.fmt.parseInt` used to accept as 10. `reply.classify` now skips a leading
  UTF-8 BOM, matching `xml.parse`. `parseReply` now enforces RFC 6241 §4.2's "exactly one of
  `<ok/>`/`<data>`/`<rpc-error>`" and rejects a combination with the new `error.AmbiguousReply`.
  An interleaved `<notification>` in a foreign namespace is now rejected at receive time instead
  of being queued and failing later at dequeue. `<capability>` elements are now checked by
  namespace as well as local name, matching the sibling `<session-id>` check. Audit
  `A1/netconf.md`, "Dispozice 2026-09-10": 10 of 18 findings fixed in code (all 3 HIGH), 6 closed
  with regression tests only (guard was already correct), 1 doc-only, 1 out-of-scope
  (inherited from `xml`); 2 left open (one policy question, one deferred pending fuzzer
  instrumentation).
- **2026-09-07** — All three fuzz targets had been running one fixed input for their whole
  existence. `fuzzHello`, `fuzzFramer` and `fuzzReply` each drew their document with
  `smith.bytes(&raw)` and then took a length from `smith.valueRangeAtMost(u16, 0, 512)`; a
  ranged `Smith` draw reads eight octets as a little-endian `u64` and returns the range
  MINIMUM when fewer remain, and `bytes` had already consumed them — so `len` was 0 every
  time and the parsers were handed the empty string, with the document sitting unread in
  `raw`. Now one `smith.slice(&raw)` call each, plus corpora lifted from the value tests (the
  RFC 6241/6242 documents, the frozen live server messages and every hostile case) and a
  corpus guard per target. Measured: **hello 0 of 12 seeds non-empty, 0 parsed, 0
  capabilities → 12/12, 2 parsed, 5 capabilities; framer 0 of 16 non-empty, 0 messages
  framed, 0 typed errors → 16/16, 4 framed, 14 typed errors; reply 0 of 16 non-empty, 0
  replies, 0 notifications, 0 classified → 16/16, 6 replies, 1 notification, 15 classified,
  2 rpc-errors.** Recorded at the reply corpus: the module's largest fixture
  (`rfc_7_1_reply`, 506 octets) sits just under the 512-octet harness buffer, and a seed over
  that buffer reads back EMPTY rather than truncated.
- **2026-08-22** — `TransportError` gained a `Canceled` variant, widening the vtable
  contract so a `Transport` implementation that owns a socket can report a `std.Io`
  cancellation (`Future.cancel`) instead of disguising it as `ReadFailed`/`WriteFailed`.
  No code in this module produces it: the one `Transport` this module ships,
  `SshTransport`, owns no file descriptor — it drives an `ssh.connection.Session`, whose
  own transport holds only a type-erased `*std.Io.Reader`/`*std.Io.Writer`, so the
  concrete reader whose out-of-band `err` field would carry `Canceled` belongs to
  whichever caller built it, several layers below anything this module can see. No test
  added (nothing here to prove); README updated to state the four-member error set.
- **2026-08-06** — Security audit: the RFC 6242 chunked framer was quadratic in the
  number of chunks — 159s of CPU for 655KB of attacker-chosen wire bytes; fixed (down to
  ~0.015s for the same input), along with 5 further findings.
- **2026-07-22** — New module: NETCONF client (RFC 6241) over SSH — RFC 6242
  end-of-message + chunked framing, hello/capability exchange,
  get/get-config/edit-config/commit RPCs with typed replies.
