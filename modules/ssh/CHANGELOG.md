# ssh — changelog

Newest first. See the root [`CHANGELOG.md`](../../CHANGELOG.md) for which
release tag each entry shipped in, and `CONVENTIONS.md` §8 for the policy.

## Unreleased

- **2027-01-01** — **BEHAVIOURAL (default order):** the curves of 256 bits are the last curves a client asks for (OpenSSH 10.7's order; NIST
  deprecated them on 2026-12-30). Key exchange: `mlkem768x25519-sha256` stays first, then `ecdh-sha2-nistp384`, `-nistp521`,
  `curve25519-sha256`, `-nistp256`. Host keys: `ssh-mldsa44-ed25519`, `ssh-mldsa87-p384`, `ecdsa-sha2-nistp384`, `-nistp521`, then `ssh-ed25519`
  (first until now) and `-nistp256`; `certs.algorithm_names` likewise. No name was removed. **What to do:** a client that pins one key of a
  server with several is shown another key type now, unless its verifier says what it has (next entry): `knownhosts.KnownHosts`,
  `knownhosts.FixedHostKey` and `certs.CertChecker` do; a verifier of your own sets `knownFn`, or the old order stays with
  `Transport.algorithms.host_keys`. A server with a hybrid key shows that one first: verifying it takes 130 or 370 KiB of stack.
- **2027-01-01** — **ADDITIVE:** `transport.HostKeyVerifier.knownFn` (default null): the host-key algorithms the policy has a key on file for.
  `clientHandshake` and `connect` offer them ahead of the others, in every re-exchange too, so a server with several
  keys shows the one that can be checked. **Behavioural** for `KnownHosts`, `FixedHostKey` and `CertChecker`, which set it: `HostKeyPolicy.host`
  and `port` are read before the first KEXINIT. `CertChecker` puts certificates first where a CA is trusted for the host: new
  `HostAuthorityCheck.hasFn` (default null: cannot tell, the order stays), which `knownhosts.HostAuthorities` sets. A key that a `@revoked` line
  carries no longer counts as on file in `preferKnown`. `knownhosts.preferKnown` is only needed for a verifier without it.
- **2027-01-01** — **NO CONSUMER-VISIBLE CHANGE:** the loopback tests listen on a port the kernel picks. They took a
  random one with `reuse_address`, which sets SO_REUSEPORT too: two test processes on one machine could share a port,
  and a client of one reached the listener of the other. Two tests more for the two bounds below. Test only.
- **2027-01-01** — **SECURITY:** two bounds on the channels of an authenticated client that did not hold (exposure
  audit of 2026-12-31). (1) `serveConnection` frees a channel when it is closed both ways, also while the output of
  another one waits for window. It did so only between two handlers: a client that kept one channel's window shut
  and opened, filled and closed others left all of them in memory, up to `ServeConfig.max_input` (8 MiB) each,
  without end, and `max_sessions` did not count them. (2) `serverconn.Options.max_channels` counts the client's opens
  that the application has not answered yet: while the application was blocked in a call, up to
  `max_pending_events` more were queued and could all be accepted (319 channels where the option says 64).
  **Behavioural:** with 64 channels and opens waiting, the next open is refused with `resource_shortage` at once,
  before the application sees it.
- **2026-12-30** — Fix, **BREAKING (error sets):** a key put together by hand that cannot sign (an ed25519 pair made of two pairs' halves, a private scalar out of range, an rsa CRT exponent that does not belong) no longer stops the program with a panic. `HostKey.sign` and `signWithHash` return `error.InvalidPrivateKey` (their set is `HostKey.SignError`, wider than `Allocator.Error` by that one), and so does `certs.sign` (`certs.SignError`). In the client a `publickey` key that cannot sign is skipped like a key the agent refuses and the next one is tried; as the key of `hostbased` it is `error.InvalidAuthConfig`. In the server a host key that fails only at its signature ends the exchange with `error.UnsupportedAlgorithm`, as a key with mismatched stored halves does before it. A key loaded by `fromOpenSSH` always signs; `HostKey.check` tells before the first signature. A caller that switches on every error of these functions adds a case; `try` needs nothing. A key exchange that fails from its signature on wipes the shared secret of its result. No panic is left on the signing path (the arm for an rsa signature without randomness was dead: that signature draws none).
- **2026-12-29** — Fix, **BEHAVIOURAL:** the per-method server key exchange functions (`curve25519KexServer`,
  `ecdhNistKexServer`, `dhGroupKexServer`, `dhGexKexServer`, `mlkem768x25519KexServer`, `mlkemNistKexServer`, and their
  `…As` forms) return `error.UnsupportedAlgorithm` for a host key whose stored halves do not match, before any byte, as
  `serverHandshake` does; a mismatched Ed25519 pair panicked at the signature. No signature changes.
- **2026-12-27** — **NO CONSUMER-VISIBLE CHANGE:** tests only, for what a delta mutation left standing in
  the re-exchange, the RFC 10042 key exchanges, the ML-DSA hybrids, `HostKey.check` and global requests.
- **2026-12-26** — **ADDITIVE:** `ssh-mldsa87-p384` (ML-DSA-87 + ECDSA P-384, draft-ietf-sshm-composite-sigs-04, OpenSSH's encoding)
  as host, user, CA, certificate and agent key: `HostKey.mldsa87_p384`, `HostKey.fromOpenSSH`, `keys.KeyType.mldsa87_p384`,
  `certs.mldsa87_cert_type`, module `mldsa_p384`. A `switch` over `HostKey` or `KeyType` without `else` needs the new arm.
  Signing or loading such a key takes 1 MiB of free stack (2 MiB in Debug). `keys.max_blob_len` grows to 2717 bytes, and the buffers sized by it.
- **2026-12-26** — **BEHAVIOURAL:** `ssh-mldsa87-p384` is in the default host-key and `server-sig-algs` lists, after `ssh-mldsa44-ed25519`.
  **Verifying one takes 370 KiB of stack:** a client or server on small stacks (fibers, threads under 512 KiB) takes the name out of `Algorithms`.
  `transport.writePacket` takes payloads up to `max_large_payload` (20 KiB frame; before, over 8 KiB was `error.PacketTooLarge`), so a
  hybrid host certificate from a hybrid CA now completes the handshake. `userauth.max_key_blob_len` 7 -> 12 KiB and
  `max_signature_len` -> 5 KiB.
- **2026-12-25** — **ADDITIVE:** `serverconn.ServerConn.refuse_global_requests` (off by default) answers global requests with
  REQUEST_FAILURE as they come, for an application that serves one channel and calls no `next` meanwhile: a client with
  `ServerAliveInterval` no longer hangs up. `next` is as before while it is off.
- **2026-12-25** — **ADDITIVE:** `connection.Session.pumpPacket` and `serverconn.ServerConn.pumpPacket` read one packet and come back, also when it was
  the transport's own (`pumpOnce` and `next` read on then), over the new `transport.Transport.recvSome` and `hasPending`. For a caller that shares a
  connection between tasks under a lock and must not hold it while nothing comes. The transport itself stays single-owner.
- **2026-12-25** — **BEHAVIOURAL:** after a key re-exchange fails with `error.KexFailed` the transport is dead: `sendPacket`,
  `sendPacketUnflushed`, `recvPacket` (queued packets too), `rekey` and `sendUnimplemented` return `error.KexFailed`, and only
  `sendDisconnect` still writes; before, a caller that went on was served under the old keys. New field `transport.Transport.dead`.
- **2026-12-25** — Fix: SSH_MSG_DISCONNECT arriving while `rekey` waits for the peer's KEXINIT is `error.PeerDisconnected`; it was
  queued as data and the call went on reading.
- **2026-12-25** — **ADDITIVE:** `server.HostKey.check()` tells whether both halves of a key belong together, for every key
  type (the public half derived again from the private one; rsa makes and verifies one signature), for a program to call
  once at its start. `serverHandshake` still only compares what is stored.
- **2026-12-25** — Fix: a `HostKey.ed25519` assembled by hand from the public and secret halves of two pairs panicked at the server's first signature. `serverHandshake` (and `accept`) now refuses the configuration with `error.UnsupportedAlgorithm` before any byte is sent, the same for an `rsa` key whose `public_key` is not the secret key's. Keys loaded with `fromOpenSSH` were never affected. No signature changes. Since tag 2026-08-14.
- **2026-12-25** — **ADDITIVE:** `knownhosts.preferKnown` puts the host-key algorithms `known_hosts` can vouch for at the head of a client's list
  (OpenSSH's ordering, Go's `KeyError.Want` use), so a server with several keys shows one the file knows.
- **2026-12-25** — **BEHAVIOURAL:** a peer that answers our key re-exchange with SSH_MSG_UNIMPLEMENTED is accepted only by a client before
  authentication is done (that is when a server refuses one). Elsewhere `rekey`, and the `sendPacket`/`recvPacket` that started the
  exchange, return `error.KexFailed`; before, the connection went on under the old keys and only `kex_count` showed it. New field
  `transport.Transport.userauth_done`.
- **2026-12-25** — **ADDITIVE:** the key exchanges `mlkem768nistp256-sha256` and `mlkem1024nistp384-sha384` (RFC 10042), client and server, not offered
  unless `Algorithms.kex` names them (`transport.optional_kex_algorithms`, part of `supported_kex_algorithms`). New `transport.MlkemNist`,
  `mlkemNistKex`, `mlkemNistSharedK`, `mlkemNistExchangeHash`, `server.mlkemNistKexServer`. Checked live against russh 0.67.1 in both roles
  (`zig build interop-ssh -- --only russh`).
- **2026-12-25** — **BEHAVIOURAL:** the server no longer counts the first six refused `publickey` queries of a connection against `max_attempts`
  (new `userauth.AuthConfig.max_free_pk_queries`, default 6, OpenSSH 10.6's `max-pk-ok`; 0 = as before). With the defaults an agent whose right key is
  the twelfth now gets in (before: the sixth), the thirteenth does not. A refused signed request or an unknown algorithm counts at once;
  `max_auth_requests` still bounds all requests; a free refusal still reaches `failure`, `on_rejected` and `on_auth`.
- **2026-12-25** — **SECURITY (denial of service), BEHAVIOURAL:** a server no longer runs a key re-exchange a client asks for before authentication is done: a
  peer nobody knows yet bought one exchange of CPU with every KEXINIT. `serverHandshake` (while it waits for the service request) and `userauth.serveUserauth`
  answer it SSH_MSG_UNIMPLEMENTED and go on, as OpenSSH's `sshd` does; after authentication nothing changes. New field `transport.Transport.refuse_peer_rekey`.
  A client here whose own `rekey()` (or `rekey_limit_*`) is refused this way goes on under the current keys (`kex_count` does not move) instead of waiting
  for a KEXINIT that never comes.
- **2026-12-25** — BEHAVIOURAL: while a server refuses a client's re-exchange (before authentication), a key exchange message is answered SSH_MSG_UNIMPLEMENTED as
  well, instead of ending the connection with `ProtocolError`. That is the guessed first packet a client may send behind its KEXINIT (`first_kex_packet_follows`),
  which OpenSSH's `sshd` answers the same way.
- **2026-12-25** — **NO CONSUMER-VISIBLE CHANGE:** the dead-stack probes of the handshake look for the keys of the cipher in use, not for the whole
  cipher state, whose unused part is undefined. A new test: the client's exponent in the
  fixed-group exchanges comes from the entropy source and is never zero. Tests only.
- **2026-12-25** — **SECURITY, BEHAVIOURAL:** `certs.CertChecker` refuses a user or host certificate with no principals, or with an empty one
  (`error.PrincipalNotAllowed`): it used to stand for every user or host name. OpenSSH 10.3 and later and x/crypto do the same (CVE-2024-7594 is
  the case of a CA that signed such certificates by mistake). `certs.sign` refuses to issue one (`error.InvalidCertificate`), and `certs.Fields.principals`
  has no default (**source-breaking** where it was left out).
- **2026-12-25** — **SECURITY (denial of service):** the secret exponent of the classic Diffie-Hellman exchanges (group14, group16, group exchange) has 512
  bits instead of the length of the prime, on both sides: an unauthenticated peer could buy a 4096-bit modular exponentiation with every
  connection. 512 bits are twice the strength of the largest group (as x/crypto `9f5c5f267` and russh GHSA-p6g7-g6hw-gpm6).
- **2026-12-13** — **SECURITY (timing): ECDSA P-256 / P-384 host and user keys no longer load and sign through std's base-point multiplication.** In a program whose only point multiplications are base-point ones, LLVM compiles std's (Zig 0.17.1) field addition to a branch on one borrow bit, in every addition of the still unblinded intermediate point; seen in ReleaseFast and ReleaseSafe, on skylake and baseline x86_64, 18 to 20 such jumps per module and curve. It matters to whoever lets an attacker time many signatures with one key closely (the same host, or a shared CPU). Affected: the tag 2026-12-11 and earlier. No key recovery was attempted. Loading, signing and ECDH on both curves now run in the `p256` / `p384` modules (new dependencies); std's ECDH was clean in ordinary builds and is replaced because that was the optimizer's choice only. P-256 signatures are byte-identical to before; **P-384 signatures are valid but their bytes change** (the `p384` module's nonce is RFC 6979's, std's was a variant). **Added:** `server.ecdsaPairFromScalar(E, &pair, &scalar)` builds the std key pair a `HostKey` holds; a caller that uses std's `KeyPair.fromSecretKey` / `generate` keeps the branch in its own program. **Fixed:** an OpenSSH ECDSA P-256 / P-384 key whose scalar is >= n is refused at load (`InvalidPrivateKey`); it used to load when its public point matched, and panicked at the first signature.
- **2026-12-11** — **Added: `agent.Client.add` takes `ssh-mldsa44-ed25519` keys** (plain and certified), in OpenSSH 10.6's encoding (`string pk(1344)`, `string sk(64)` = ML-DSA-44 seed ‖ Ed25519 seed; under a certificate only `sk`). **SOURCE-BREAKING (small):** `agent.AddError` no longer has `UnsupportedKeyType`; an exhaustive switch over it must drop that arm. Checked live against OpenSSH 10.6p2's `ssh-agent`: accepted, listed with the same public key, `ssh-add -T` signs.
- **2026-12-09** — **Added: ssh-agent key management, `session-bind@openssh.com` and client-side agent forwarding** (Go `x/crypto/ssh/agent` parity). `agent.Client`: `add` (ed25519, ecdsa P-256/384/521, rsa, optional OpenSSH certificate; `AddOptions` lifetime/confirm constraints; `ssh-mldsa44-ed25519` is `error.UnsupportedKeyType`), `remove`, `removeAll`, `lock`, `unlock`, `extension`, `sessionBind`, `roundTrip`; `agent.relay` serves one forwarded agent channel from an upstream agent. `connection.Session.requestAgentForwarding` (`auth-agent-req@openssh.com`); `Connection.acceptAgent` / `takeAgent` hand out the `auth-agent@openssh.com` channels the server opens, accepted only after that request (at most `max_unaccepted_forwards` queued). `transport.Transport.keep_session_bind` (off by default; when on, `deinit` frees the kept host key and signature) and `Transport.sessionBind()`; new `transport.SessionBind`, `HostKeyRecord`, and the internal `HostKeyPolicy.record` field (leave it `null`). Key material and passphrases are wiped from our buffers and from a drained writer buffer; `add` runs under a dead-stack burn. Checked live against OpenSSH 10.2 `ssh-agent` and `sshd`.
- **2026-12-08** — **Fixed: `mldsa_ed25519.KeyPair.setFromSeed` (and so `fromSeed`) leaked ML-DSA-44 / Ed25519 key-generation frames onto the dead stack.** It now runs under `burn.load_mldsa_burn` (needs about 512 KiB of free stack, like `parseMldsa44Ed25519OpenSSH`). The OpenSSH container parser calls it too (a nested burn at key load). A stack probe case covers `setFromSeed`; `check-secret-api` markers on `agent.Client.sign`, `dhGroupExchangeHash`, `gexFinish`.
- **2026-12-05** — **Added: `knownhosts.HostAuthorities`** (Go `knownhosts.New`'s `IsHostAuthority`): `isHostAuthority(ca, host, port)` and `hostAuthority()` (a `certs.CertChecker.HostAuthorityCheck`) answer from the `@cert-authority` lines of `known_hosts` text — the line's patterns name the host (wildcards, negation, `[host]:port`, hashed entries as for host keys) and its key is the CA's; a `@revoked` line carrying the CA key refuses it everywhere; plain host-key lines never count as CAs. `knownhosts` now imports `certs` (type only).
- **2026-12-05** — **Fixed: ReleaseSmall stack residue under the curve25519, DH group14/16 and ECDH client key exchanges.** ReleaseSmall inlined std's ML-DSA-44 verify (the `ssh-mldsa44-ed25519` arm) into `transport.verifySignature`, a 127 320 B frame that every host-key check paid for whatever the key type, deeper than those exchanges' burns (64–128 KiB): about 5.4 KB of frames stayed below the burn (`stackprobe_test.zig` residue rule). The hybrid arm now calls its verify in a frame of its own; `verifySignature` is 22 344 B. No API change.
- **2026-12-05** — **Fixed: two dead-stack regressions the full CI's ReleaseFast lane caught (`stackprobe_test.zig`).** (1) `HostKey.sign` / `signWithHash` with an `ssh-mldsa44-ed25519` key (host key, user key, certificate CA) reached 305 103 B of stack, past its 256 KiB burn (`burn.sign_mldsa_burn`): std's ML-DSA signing was inlined into the frame holding the expanded key. Key expansion and signing now run in sibling frames (`mldsa_ed25519.KeyPair.sign`), 223 551 B deep; the burn is unchanged. (2) `Transport.installCipher` copied a by-value cipher state whose union bytes past the active arm were undefined: under chacha20-poly1305 (72 of 448 bytes) the installed `read_cipher`/`write_cipher` carried whatever the install frame last held (return addresses and pointers in the probe, possibly an earlier install's keys). The state is now built in a zeroed local (`buildCipherInto`); a new test checks the installed bytes. No API change.
- **2026-12-04** — **Tests: scope re-assessed as `parity` (Go `x/crypto/ssh`), delta mutation of the S2 rows.** NO CONSUMER-VISIBLE CHANGE. Four tests close the delta's survivors (a request answered without `want_reply` sends nothing; `forwarded-streamlocal@openssh.com` only while a forward for that path is active; the maximum socket path length; gssapi-with-mic without the Kerberos V5 OID refused); the offered-KEX ceiling test now counts the legacy opt-ins; the module doc string lists the new methods and forwarding.
- **2026-12-04** — **Added: GSSAPI user authentication (RFC 4462 §3 `gssapi-with-mic`, Go `GSSAPIWithMICAuthMethod` / `ServerConfig.GSSAPIWithMICConfig` parity) through a caller-supplied GSS-API.** New `ssh.gssapi`: the seam (`Client` with `start` → `ClientContext` `step`/`getMic`, `ServerContext` `accept`/`verifyMic`, `Step`, `Error`), `krb5_oid`, the message numbers, `serviceHost` (`host@<target>`), `writeMicField`, `max_rounds`. Client: `userauth.ClientMethod.gssapi_with_mic` (Kerberos V5 offered, tokens exchanged, MIC over the §3.5 field). Server: `userauth.AuthConfig.gssapi` (`userauth.GssapiServer`: `start`, `allow_login` deciding the authenticated name, Go's `AllowLogin`); off by default, so a server without it never lists the method; a request without the Kerberos OID, a failed context, a bad MIC, an EXCHANGE_COMPLETE without MIC or a refused name is `AuthFailure.gssapi_refused`; `userauth.max_gss_token_len` = 32 KiB. **SOURCE-BREAKING (small):** `userauth.AuthMethod` gains `gssapi_with_mic`, `userauth.ClientMethod` gains `gssapi_with_mic`, `userauth.AuthFailure` gains `gssapi_refused`; exhaustive switches over any of them must add the variant. **Behaviour change (small):** `AuthMethod.fromWire` / `parseMethodList` now recognise `gssapi-with-mic`; a client without a `gssapi_with_mic` method still never tries it. The module links no Kerberos. Interop: Go `x/crypto/ssh` v0.57.0 with mock mechanisms, our client against its server and its client against our server; no live Kerberos run (SPEC, Anchoring).
- **2026-12-04** — **Added: legacy algorithms as explicit opt-ins (Go `x/crypto/ssh` `InsecureAlgorithms()` parity), never on by default.** New `transport.insecure_kex_algorithms` (`diffie-hellman-group14-sha1`, `diffie-hellman-group-exchange-sha1`, `diffie-hellman-group1-sha1`), `insecure_encryption_algorithms` (`aes128-cbc`, `aes192-cbc`, `aes256-cbc`, `3des-cbc`), `insecure_mac_algorithms` (`hmac-sha1`, `hmac-sha1-96`) and `insecure_host_key_algorithms` (`ssh-rsa`); the `supported_*` ceilings now include them, the default lists do not, so only a caller that names them in `Algorithms` (client) or `ServerConfig.algorithms` (server) uses them. KEX and ciphers/MACs work in both roles; `ssh-rsa` is verified by the client only (the server never signs SHA-1 and `publickey` never accepts it). New `transport.KexDigest`, `DhGroup.sha1` / `DhGroup.digest()`, `dhGroupExchangeHash`, `dh_gex_sha1_name`, `gexDigest`, `gexFinishDigest`, `dhGexKexDigest`, `MacAlgorithm.hmac_sha1` / `.hmac_sha1_96` / `keyLen()`, `AesCtrHmacState.cbc` / `blockLen()` and its `key_bits` variant `tdes`. **Source-breaking (small):** exhaustive switches over `MacAlgorithm` or `AesCtrHmacState.key_bits` must add the new variants; `isDhGexKex` is also true for the SHA-1 name. New dependency: `des` (3DES-EDE). DSA and RC4 are not implemented (SPEC gives the reasons). Live: OpenSSH 10.6p2 in podman, our client with SHA-1 KEX × CBC/3DES × HMAC-SHA1(-96) × `ssh-rsa` host key, `ssh` with the same against our server, and a default client refused by a legacy-only `sshd`; Go `x/crypto/ssh` v0.57.0 with `group14-sha1`/`group1-sha1`/`gex-sha1`, `aes128-cbc`/`3des-cbc`, `hmac-sha1(-96)` and an `ssh-rsa` host key.
- **2026-12-04** — **Added: Unix-socket forwarding (OpenSSH `streamlocal`, `PROTOCOL` §2.4; Go's `Client.DialUnix` / `ListenUnix`).** Client (`connection.Connection`): `openDirectStreamlocal(socket_path, opts)` opens `direct-streamlocal@openssh.com`; `requestStreamlocalForward(socket_path)` / `cancelStreamlocalForward` send `streamlocal-forward@openssh.com` / `cancel-…`, and `acceptForwarded` now also returns the `forwarded-streamlocal@openssh.com` channels the server opens for a granted forward (refused unless one is held); `ForwardedOrigin.socketPath()` names the socket (new fields `path_buf`/`path_len`, ports 0 for such a channel; a path over the new `max_socket_path_len` = 256 is refused with `connect_failed`). Server (`serverconn`): `DirectStreamlocal.parse`, `StreamlocalForward.parse`, `forwardedStreamlocalExtra` for the application that handles them. Live against OpenSSH 10.6p2 in podman, both roles: `ssh -W /w/echo.sock` and `ssh -R /w/srv.sock:…` against a `ServerConn` application, our client's `direct-streamlocal` to a socket sshd connects and `streamlocal-forward` with the forwarded channel accepted.
- **2026-12-04** — **Added: a server API in Go `x/crypto/ssh`'s shape (`ssh.serverconn`).** `newServerConn(t, gpa, auth_config, opts)` (Go's `NewServerConn` after the handshake: runs `userauth.serveUserauth`, so every `AuthConfig` callback — password, publickey, keyboard-interactive, banner, `Permissions` — applies) returns a `ServerConn` whose `next()` hands the application every client action in wire order as an `Event`: `new_channel` (`NewChannel.accept()` / `reject(reason, message)`, `kind`, `extra`), `channel_request` and `global_request` (`Request.reply(ok, payload)`: `pty-req`, `env`, `exec`, `signal`, `tcpip-forward`, `keepalive@openssh.com`, …), `data`, `eof`, `closed`, `disconnected`. A `Channel` is a byte stream: `read` (blocks reading the connection when nothing is buffered; the window is refilled as the application reads, so unread data stays within `Options.window_size`), `write`, `writeStderr`, `writeExtended`, `closeWrite`, `close`, `sendRequest`, `exit(status)`, `exitSignal`. `ServerConn.openChannel` opens channels to the client (`forwarded-tcpip` for a granted remote forward; the refusal reason in `last_open_failure`), `ServerConn.sendRequest` sends global requests; `user()`, `permissions()`. An open or request the application leaves unanswered is refused at the next `next()` (Go's `Reject` / `DiscardRequests`); answering an event `next` moved past is `error.StaleEvent`; opens and requests queued while the application is blocked are bounded (`max_pending_events`, `error.TooManyPendingEvents`), channels by `max_channels`. Decoders/encoders for the common payloads: `stringPayload`, `PtyRequest`, `EnvRequest`, `WindowChange`, `DirectTcpip`, `TcpipForward`, `tcpipForwardReply`, `forwardedTcpipExtra`. The one-shot `connection.serveSession` / `serveConnection` / `CommandHandler` API is unchanged. Live against OpenSSH 10.6p2's `ssh` (podman lane): `SetEnv` + `exec` with streamed stdin and exit status, `-W` stdio forwarding echoed and refused with a reason, `-R 0:…` granted with a port and the `forwarded-tcpip` channel connected by `ssh` to a local listener.
- **2026-12-04** — **Fixed: the `ssh-mldsa44-ed25519` certificate type name is `ssh-mldsa44-ed25519-cert`** (was `ssh-mldsa44-ed25519-cert-v01@openssh.com`, a guess that never matched OpenSSH). OpenSSH 10.6p2 lists, writes and accepts only the unsuffixed name; with the old name `certs.Certificate.parse` refused every hybrid certificate `ssh-keygen -s` made, and `sshd` refused the name as a `HostKeyAlgorithms` value. `certs.mldsa_cert_type` and the `certs.algorithms` entry changed; the blob layout was already right (one 1344-byte public-key string). The podman interop lane now checks it in both roles.
- **2026-12-04** — **NO CONSUMER-VISIBLE CHANGE (tests):** delta mutation of the P3 work (certificates, Signer, agent, server host certificates, the bulk-send flush): new tests for the parse refusals field by field, the grant limits, the revoked host-certificate verdict, `verifyCertHostSignature`'s failure reasons, `checkHostCertificate`, `KeySigner`, `signerAlgorithms`' rsa preference, and the agent's extension-failure, request-size and out-of-memory paths. Test only.
- **2026-12-04** — **Performance (bulk channel data), small behaviour change:** channel data goes out in packets of up to `connection.max_send_chunk` = `transport.max_write_payload` − 13 = 8094 bytes (was 4096), and a run of data packets is written without a flush per packet: new `transport.writePacketUnflushed`, `Transport.sendPacketUnflushed` and `Transport.flush`; `Session.writeData` and the server's output path flush once at the end of a burst and before waiting for a window adjust (a re-exchange started mid-burst flushes everything ahead of its KEXINIT). Profiled first: the 4 MiB exec bench spent about 3.5× more time in the kernel (a write syscall per 4 KiB packet) than in user code. `bench-ssh` on a loaded host: 4 MiB under AES-GCM 2.07× → 1.04× Go `x/crypto/ssh`, under ChaCha20-Poly1305 0.93× → 0.77×. The 16 KiB client re-key live test now re-keys every 8 KiB (twice the packet size, so the exchange count stays above ten).
- **2026-12-04** — **NO CONSUMER-VISIBLE CHANGE (tools):** `tools/bench.zig` + `tools/go_bench` (`zig build bench-ssh`): ours against golang.org/x/crypto/ssh v0.57.0, client and server in one process over TCP loopback (TCP_NODELAY on both ends, as Go sets it): handshake under curve25519 and mlkem768x25519 with ed25519 auth, 4 MiB exec output under AES-GCM and ChaCha20-Poly1305. Not yet recorded on the card (first runs on a loaded host).
- **2026-12-04** — **Added: ssh-agent client (`ssh.agent`, draft-miller-ssh-agent §4.4/§4.5, Go `x/crypto/ssh/agent` `List`/`SignWithFlags` parity).** `agent.Client` over a caller-supplied `std.Io.Reader`/`Writer` (the `SSH_AUTH_SOCK` socket is the caller's): `list` (identities with comments, the count checked against the reply before allocating), `sign` (signature blob; `flagsFor` asks for rsa-sha2-256/512); replies above `max_message_len` (256 KiB, OpenSSH's `AGENT_MAX_LEN`) are refused before allocation. `agent.AgentSigner` makes an identity a `userauth.Signer` for `ClientMethod.signers`; a signature under another algorithm name than requested (an agent that ignored the rsa flag and signed SHA-1 `ssh-rsa`) is refused as `SignFailed`. Adding/removing keys, locking, extensions and agent forwarding are not implemented (Backlog).
- **2026-12-04** — **Added: OpenSSH certificates (`PROTOCOL.certkeys`, Go `x/crypto/ssh` `Certificate`/`CertChecker` parity).** New `certs.zig` (`ssh.certs`): `Certificate.parse` (user and host certificates for ed25519, ecdsa P-256/384/521, rsa and `ssh-mldsa44-ed25519`; options must be in lexical order, as Go and OpenSSH require), `key`, `principals`, `criticalOptions`, `extensions`, `allowsPrincipal`, `verifySignature`; `certs.sign` (a CA `server.HostKey` signs a subject key, options sorted, duplicates refused); `CertChecker` with Go's check order (revoked, unsupported critical option, principal, validity window, CA signature), `hostKeyVerifier()` (a `transport.HostKeyVerifier`, plain keys go to `host_key_fallback`) and `publickeyCallback()` (a `userauth.PublickeyCallback` that grants the certificate's options as `Permissions`, plain keys go to `user_key_fallback`); `last_error` names the refusal. Client auth: `userauth.Signer` / `KeySigner` and `ClientMethod.signers` sign through a caller-supplied signer (a key with or without its certificate; the seam an agent plugs into). Server: `ServerConfig.host_certificates` offers `*-cert-v01@openssh.com` host-key algorithms first (each certificate is checked at handshake start: type host, issued for one of `host_keys`); `server.HostIdentity` and the `...As` variants of the server KEX functions carry a certificate (the old names are wrappers, unchanged). Client transport: certificate host-key algorithms are accepted when the caller lists them in `Algorithms.host_keys` (`certs.algorithm_names`); they are not in the default list. **Behaviour change (small):** `userauth.max_key_blob_len` is 7 KiB (was 4 KiB) so a certificate fits a publickey request; the PK_OK echo still fits one packet.
- **2026-12-04** — **Hardening (no-panic sweep, small behaviour changes for misuse only):** `transport.writePacket` refuses a payload larger than its frame with `PacketTooLarge` before any length cast (a payload of 4 GiB or more overflowed a `u32` `@intCast` first: UB in ReleaseFast); `Transport.installCipher` before the first key exchange returns `error.KexFailed` instead of unwrapping a null session id; `messages.writeString` / `writeMpint` / `writeNameList` with 4 GiB or more and `transport.SessionId.from` with more than 64 bytes are checked panics with a message in every build mode (were `@intCast`). Nothing a peer sends reaches any of them. SPEC records the sweep (Hardening `panic 2026-12-04`) and reclassifies the anchor to EXTERNAL with a per-path table; `tools/interop.zig` gains four `hostbased` cases against OpenSSH portable in podman (both roles).
- **2026-12-04** — **NO CONSUMER-VISIBLE CHANGE (documentation + tests):** delta audit of the hybrid key (84 mutants, 78 killed, 6 equivalent/unobservable). `HostKey.mldsa44_ed25519` and `parseMldsa44Ed25519OpenSSH` now state the stack a hybrid key needs (signing zeroes 256 KiB, loading 320 KiB; give fibers and small-stack threads at least 512 KiB), the burn constants carry their measured depths, and 8 tests were added (exact GEX request bytes, host-key order, `verifySignature` length guards, container deviations, every KEX method with a hybrid host key, std-derived ML-DSA/Ed25519 halves).
- **2026-12-04** — **Added: `ssh-mldsa44-ed25519` host and user keys** (the ML-DSA-44 + Ed25519 composite OpenSSH ships since portable 27eaaf0e0 and OpenBSD put at the head of its signature preference on 2026-12-03). New `mldsa_ed25519.zig` (`ssh.mldsa_ed25519`: `verify`, `KeyPair.fromSeed`/`sign`, `name`, sizes) on std's ML-DSA-44 and Ed25519, wire format per draft-miller-sshm-mldsa44-ed25519-composite-sigs-00 as OpenSSH portable `ssh-mldsa-eddsa.c` 1.7 implements it (draft-ietf-lamps-pq-composite-sigs-18's `M'`, the label as the ML-DSA context; both halves must verify; signing is FIPS 204's deterministic variant). Verified as a host key and in `publickey` (client order below); the server signs with it (`HostKey.mldsa44_ed25519`; its signing and loading run under their own burns, `burn.sign_mldsa_burn` 256 KiB and `burn.load_mldsa_burn` 320 KiB, so other key types do not pay for them); the client authenticates with it; `HostKey.fromOpenSSH` loads it, plain and passphrase-protected (new `server.parseMldsa44Ed25519OpenSSH`); `keys.PublicKey` parses and verifies it (`KeyType.mldsa44_ed25519`, `keys.mldsa_blob_len`; `keys.max_blob_len` is now the larger of the RSA cap and this 1371-byte blob). `public_key_algorithms` (what `server-sig-algs` advertises) lists it. Server KEX reply buffers grew for its 1371-byte key and 2511-byte signature. Certificates (`ssh-mldsa44-ed25519-cert`, also as a CA algorithm) wait for the general certificate item (SPEC Roadmap). **Source-breaking (small):** `server.HostKey` (= `userauth.AuthKey`) and `keys.KeyType` gain a variant; exhaustive switches over either must add it. KATs: the draft-ietf-lamps-pq-composite-sigs vector as OpenSSH ships it (key expansion byte-equal, both signatures verify), and keys and an `ssh-keygen -Y sign` signature made by OpenSSH 10.6p2 (`zig build interop-ssh -- --capture`). Live: `zig build interop-ssh -- --only openssh` against OpenSSH portable 7eb0ba1cb built in podman (`tools/openssh.Containerfile`), both directions, 0 of 4 cases disagreed.
- **2026-12-04** — **BEHAVIOUR CHANGE (default host-key preference):** `transport.server_host_key_algorithms` is now `ssh-ed25519`, `ssh-mldsa44-ed25519`, `ecdsa-sha2-nistp384`, `ecdsa-sha2-nistp256`, `ecdsa-sha2-nistp521`, `rsa-sha2-512`, `rsa-sha2-256`: OpenBSD `myproposal.h` 1.84 (openbsd/src 1bccee5e7a, 2026-12-03) for plain keys (portable 7eb0ba1cb still lists the hybrid last). A server holding a hybrid key and no Ed25519 key now presents the hybrid.
- **2026-12-04** — **BEHAVIOUR CHANGE (group exchange):** the client's `SSH_MSG_KEX_DH_GEX_REQUEST` asks for n = 3072 bits (`transport.gex_preferred_bits`, was 2048, Go's value): the size RFC 8270 / NIST SP 800-57 match to a 128-bit cipher and what OpenSSH's `dh_estimate` asks with AES-128. The floor stays 2048 (`gex_min_bits`): a server with only 2048-bit groups is still accepted. A server picking the group closest to n may now answer with a larger prime (slower exchange).

- **2026-12-04** — **BEHAVIOUR CHANGE (default host-key preference):** the client's `transport.server_host_key_algorithms` (the default `Algorithms.host_keys`) is now `ssh-ed25519`, `ecdsa-sha2-nistp384`, `ecdsa-sha2-nistp256`, `ecdsa-sha2-nistp521`, `rsa-sha2-512`, `rsa-sha2-256` (was ed25519, rsa-sha2-256, rsa-sha2-512, then the ECDSA curves), OpenSSH's order of 2026-12-03 without its ML-DSA-44/Ed25519 hybrid, which this module does not have yet. The same names are accepted; what changes is the key a server holding several host keys presents: a server without Ed25519 now shows its P-384 key rather than its RSA key, and an RSA-only server signs with SHA-512. A caller that pins a server's RSA (or P-256) host key passes its own `Algorithms.host_keys`.
- **2026-11-27** — **NO CONSUMER-VISIBLE CHANGE:** delta mutation run (130/134, 4 eq); 13 tests in `src/userauth.zig` and `src/connection.zig`, one a stack probe for the password-change buffer. Test only.
- **2026-11-24** — **NO CONSUMER-VISIBLE CHANGE:** the fuzz harnesses (test code only) now drive the hostbased request parser, the `source-address` option list (`ssh-sourceaddr`) and the client's password-change handling.
- **2026-11-24** — **Added: the rest of Go `x/crypto/ssh`'s server auth hooks, `hostbased`, and the client side of the §8 password change.** Server (`userauth.AuthConfig`): `remote_address`/`local_address` (Go `ConnMetadata.RemoteAddr`/`LocalAddr`, handed in by the caller and passed to every callback in `AuthRequest`); the **`source-address` critical option is now enforced** as Go's `checkSourceAddressCriticalOption` does (comma list of addresses and CIDR blocks; no address, an empty value or an unparseable entry refuses; on every grant, and on a `publickey` callback's grant before PK_OK) — new dependency `netaddr`, new `sourceAddressAllowed`; `banner_callback` (Go `BannerCallback`; with the static `banner` too: `InvalidAuthConfig`); `pre_auth` (Go `PreAuthConnCallback`, `PreAuthConn.sendBanner`); `on_auth` (Go `AuthLogCallback`: every verdict, `AuthOutcome`); `publickey_verified` (Go `VerifiedPublicKeyCallback`; a publickey callback answering `partial` beside it is `InvalidAuthConfig`). `hostbased` (RFC 4252 §9) both roles: server `AuthConfig.hostbased` / `AuthCallbacks.hostbased` over `HostbasedRequest`, client `ClientMethod.hostbased`, one encoder `signedBlobHostbased`, `max_host_len` = 255. Client: `PasswordOptions.password_change` / `ClientAuthOptions.password_change` (`PasswordChanger`, libssh2's shape) answer SSH_MSG_USERAUTH_PASSWD_CHANGEREQ, at most `max_password_changes` = 8 times; without one, unchanged (`UnsupportedAuthMethod`). **Source-breaking:** `AuthMethod` gains `hostbased` and `AuthFailure` gains `source_address_denied` and `unauthorized_host` (exhaustive switches over either must add them); `AuthMethod.fromWire("hostbased")` and `parseMethodList` now return/keep `hostbased`. **Behaviour change:** a grant whose `Permissions` carry `source-address` was handed on unchecked and is now refused unless `remote_address` matches. The private `sendBanner` is now `sendBannerPacket`. Live-tested against OpenSSH 10.2p1's `ssh` (both banners shown, a `source-address` met and one refused); `hostbased` only between our client and server (OpenSSH's needs root, see SPEC).
- **2026-11-24** — The `aes128/192/256-ctr` transport ciphers XOR a packet's keystream through `aes192.ctrXor` (the context's pipeline width, a two-`u64` counter that runs on across packets) instead of one block per call with a byte-wise counter carry. Same bytes on the wire. A/B (`tools/ctr_bench.zig`, ReleaseFast, Zig 0.17.1): 0.15–0.16× of the old per-block loop's time at a 1504-byte packet and 0.12–0.15× at 16 KiB (0.35–0.46× the time of std's `modes.ctr`); a 48-byte packet 0.57–0.61×.
- **2026-11-23** — **NO CONSUMER-VISIBLE CHANGE:** the hand-written dead-stack probe (`src/stackprobe_test.zig`) also applies the residue rule (`testkit.stackprobe.residueOf`) to its snapshots: a non-zero byte below a measured call's burn now fails it, whatever secret the needle model names or misses. Clean. Test only.
- **2026-11-21** — **Behaviour change:** a server `CommandHandler` that returns `error.CommandFailed` now ends only its own channel (CHANNEL_EOF, then CHANNEL_CLOSE, no `exit-status`) and `serveConnection` / `serveSession` keep serving; before, the error ended the whole connection.
- **2026-11-18** — **Behaviour change (small):** `messages.NameList.iterator` yields no name for an empty name-list (RFC 4251 §5 "zero or more names"; Go's `parseNameList` returns none), as its doc comment promised; it yielded one empty name. Nothing in this module iterates a `NameList`; a caller that did sees one iteration fewer. New tests: the empty list, one name, and empty names inside a list (yielded as they are; refusing them is the caller's). Audit card: delta mutation of this and the banner bound (5 mutants, all killed) and the three re-measured W sites, cumulative.
- **2026-11-18** — **Behaviour change (server, small):** `AuthConfig.banner` is bounded by the new `userauth.max_sent_banner_len` (8098 bytes: what one packet carries under every cipher and MAC), not `max_banner_len` (8 KiB). A banner of 8099..8192 bytes passed the old check and then failed in `writePacket` with `PacketTooLarge`; it is now refused before anything is sent with `NameTooLong`, as a longer one always was. Nothing that used to be sent is refused. A client still accepts banners up to `max_banner_len`. **Added:** `transport.write_frame_len` (the 8 KiB send frame, unchanged) and `transport.max_write_payload` (8107), with a test that the latter fits every cipher and MAC and one byte more overflows hmac-sha2-512-etm. ctgrind source digests of the `dh`/`gex`/`ecdh` rows re-pinned (counts unchanged).
- **2026-11-15** — **NO CONSUMER-VISIBLE CHANGE:** the keyboard-interactive burn size moves from `burn.zig` (`burn.kbd_burn`, added in the review fixes) to a private `kbd_burn` in `userauth.zig`: `burn.zig` is in the source digest of ctgrind's `ssh/pem` row, and the constant does not belong to that row. Same 64 KiB burn.
- **2026-11-15** — **Review fixes (auth orchestration).** Client: a `password_prompt` returning null or a keyboard-interactive responder giving up is a *declined* step — `retryable` no longer asks again (it re-prompted up to `max_tries`, 64 with 0, sending nothing). Server: a `KbdCallback` answering `.accept`/`.partial` without one completed `challenge` round is `error.InvalidAuthConfig`, never a login; keyboard-interactive hooks (`KbdCallback.decideFn`, `KbdInteractiveCheck.checkFn`) run under the new `burn.kbd_burn` (the answers are secrets); `AuthConfig` hook fields and `callbacks` may no longer be mixed at all (`InvalidAuthConfig` — a `password` hook beside a `callbacks.publickey` → partial → password chain let the password alone log in). **Added:** `connection.ServeConfig.fromAuth(&auth, base)`, which carries user AND permissions. New tests: declined prompt/responder under `retryable`, accept-without-dialogue refused, mixed config refused and the chain not skippable, the abandoning request dropped once `max_attempts` is reached; stack probe `PasswordCallback.decide` (ReleaseFast).
- **2026-11-15** — **Docs:** SPEC.md describes the auth state machine of both roles (Design & invariants), the request backstop in Known limits, the new tests and interop in Verification, and closes P2 of the Go parity goal (auth orchestration done); README shows `authenticateWith` and a two-step server with `Permissions`. No code change.
- **2026-11-15** — **Interop:** `zig build interop-ssh` gains two cases against Go `x/crypto/ssh` (`tools/go_kbdint partial <SHA256 fingerprint>`): Go's `PublicKeyCallback` answers `PartialSuccessError{Next: keyboard-interactive}`, and our `authenticateWith` offers an unknown key first, gets the partial success, answers both rounds and runs exec; with a wrong token it is refused after two rounds. 0 of 4 cases disagreed. No library change.
- **2026-11-15** — **Added: auth orchestration, both roles (Go `x/crypto/ssh` parity, P2).** Client: `userauth.authenticateWith(t, gpa, user, methods, opts)` — the `none` probe, then the first of the caller's `ClientMethod`s the server lists (`publickey` with several keys in order, signing only after a matching PK_OK; `password`; `password_prompt`; `keyboard_interactive`; `retryable`, Go's `RetryableAuthMethod`), on through RFC 4252 §5.1 partial successes; `AuthProgress` reports allowed/partial/tried/succeeded; `max_client_auth_steps` = 64. Server: `AuthConfig.callbacks` (Go `ServerAuthCallbacks`) return a `Decision` — `.reject`, `.accept` with `Permissions` (critical options, extensions, `extra`), or `.partial = &next` (Go `PartialSuccessError`); multi-round keyboard-interactive through `KbdCallback` + `KbdPrompter`; `no_client_auth` + `no_client_auth_callback`; a client abandoning keyboard-interactive for a new request is served that request (RFC 4252 §5); `max_auth_requests` = 128 over every request. `AuthResult` gains `completed` and `permissions`; `connection.ServeConfig.permissions` hands them to `RequestInfo.permissions`. New public: `AuthMethod.none`, `wireName`/`fromWire`, `MethodSet`, `parseMethodList`, `error.InvalidAuthConfig`. **Breaking (small):** `AuthConfig.max_attempts` default 20 → 6 (OpenSSH `MaxAuthTries`, Go's default) and the client's first `none` request no longer costs an attempt; `AuthMethod` has a fourth tag `none` and `UserauthError` a new `InvalidAuthConfig` (exhaustive switches over either must add it); `serveUserauth` refuses a config with no method enabled (`InvalidAuthConfig`, was: refuse every request); the client now rejects a malformed SSH_MSG_USERAUTH_FAILURE or BANNER (`ProtocolError`, was: FAILURE's body ignored, BANNER's language tag read only with a handler), and treats a PK_OK naming another key as a refusal. Live-tested against OpenSSH 10.2p1 (`AuthenticationMethods=publickey,publickey` / `publickey,password` for our client, a real `ssh` through our publickey→keyboard-interactive server); fuzz `ssh-userauth` drives both roles (4 × 60,000 runs clean).
- **2026-11-08** — **NO CONSUMER-VISIBLE CHANGE:** the private `stripLeadingZeros` helper in `server.zig` is gone (`transport.zig` keeps its own: it runs on the DH shared secret, see ctgrind_harness); its call sites use `std.mem.trimStart(u8, bytes, &.{0})` (same result, including the empty result for all-zero input).
- **2026-11-06** — **Fix (delta audit F F1):** `HostKey.fromOpenSSH` walks past a malformed block of another label before the key (a BEGIN line without its END), as it did before the move to `keycodec`; for a moment it returned `InvalidPem`. A broken `OPENSSH PRIVATE KEY` block is still `InvalidPem`.
- **2026-11-06** — **NO CONSUMER-VISIBLE CHANGE:** delta audit F of `pemDecodeOpensshBlock` through `keycodec.pem`. New test: a block of another label before the key is skipped, a broken block after it is never read, the first of two OPENSSH blocks wins, an empty body is `InvalidPem`.
- **2026-11-06** — **Changed:** the `OPENSSH PRIVATE KEY` PEM block walk goes through the new `keycodec` module (dependency `b64ct` → `keycodec`); same constant-time decode straight into the caller's buffer. An empty body is now `InvalidPem` (was decoded to nothing and refused by the container parse).

- **2026-10-19** — `transport.AesGcmState` holds a cached `aesgcm` context (`ctx`: AES key schedule + GHASH key powers, built once at NEWKEYS) instead of the raw `key`/`key_bits`: a packet no longer re-expands the key (the `aesgcm` README measures the context at 1.2–1.9x the stateless call below 1 KiB, equal at 16 KiB). Same bytes on the wire. Code that read `AesGcmState.key`/`.key_bits` switches on `.ctx` (`.aes128`/`.aes256`) instead.
- **2026-10-19** — **NO CONSUMER-VISIBLE CHANGE:** transport.zig per-packet AES-GCM now runs on the zig-libs `aesgcm` module instead of `std.crypto.aead.aes_gcm` (std AES-GCM is 2.6x slower on Zig 0.17, #36256). Same bytes on the wire; new dependency `aesgcm` in `meta.deps`. Bulk path not re-measured yet.
- **2026-10-19** — **NO CONSUMER-VISIBLE CHANGE:** Deprecated std names replaced by their Zig 0.17 spellings (`mem.indexOf*` -> `mem.find*`, `fmt.bufPrint` -> `mem.print`, `fmt.allocPrint(a, …)` -> `a.print(…)`, `bufPrintSentinel` -> `mem.printSentinel`, `@intFromEnum` -> `@backingInt`); the old names are aliases, so behaviour is identical.

- **2026-10-18** — Ported to Zig 0.17.0. std `X25519.KeyPair.generateDeterministic` / `recoverPublicKey` no longer return errors: dropped the `catch return error.KexFailed` / `try` at the call sites (transport.zig, server.zig, stackprobe_test.zig); enum/struct reflection moved to `field_names` / `field_values` (keys.zig `fromName`, transport.zig `isRecognized`, connection.zig test).
- **2026-10-18** — **Build option `ssh-gex-max-bits`** (4096..8192, default 8192; `-Dprofile=small` 4096): the largest DH group-exchange prime the client asks for and accepts; a larger server group fails the kex with `error.KexFailed`. `GexMod` follows the cap, so with rsa's cap no 8192-bit montint slot is left. Size probe (`tools/sizeprobe.zig`, ReleaseSmall, ADX/BMI2) 184 720 → 115 160 B with the cap alone, 29 440 B under `.small`. Default unchanged; ctgrind digests re-pinned (counts unchanged).
- **2026-10-18** — **Fixed:** an Ed25519 OpenSSH host key whose seed does not derive its public key is refused in every build mode. In ReleaseFast/ReleaseSmall the seed was never checked (std 0.16 `KeyPair.fromSecretKey` re-derives the public key only under runtime safety), so such a container loaded and signed with a key its advertised public key does not verify. Now derived with `generateDeterministic(seed)` and compared.
- **2026-10-18** — **Constant time:** the OpenSSH host-key PEM (`HostKey.fromOpenSSH`) is decoded constant time in the key's characters: the END line is found as the first `-` after the body instead of with `std.mem.indexOfPos` (Boyer-Moore-Horspool, a skip table indexed by the key's base64), and the body is decoded with `b64ct.standard.decodeIgnoring` instead of std's table decoder, straight into the wiped buffer (no unwiped stripped copy on the stack). `meta.deps` gains `b64ct`. Error set and first-block behaviour unchanged. New ctgrind targets `pem` (1 context, the public END-scan exit) and `pemstd` (positive control, the old decoder: 18). Backlog: the ed25519 seed is not checked against the container's public key in ReleaseFast (std re-derives only under runtime safety).
- **2026-10-18** — Backlog: the OpenSSH host-key PEM is decoded with std's table base64 and a forward Boyer-Moore-Horspool END search over the key (found from acme's ctgrind; fix plan in SPEC). No code change.
- **2026-10-10** — **Added:** `knownhosts` — OpenSSH `known_hosts` as a host-key policy (Go's `knownhosts`):
  `check(text, host, port, blob)` gives `accept` / `revoked` / `key_mismatch` / `unknown_host` in OpenSSH's
  order (a host known only under other key types is unknown, not mismatched); wildcards, `!` negation,
  `[host]:port`, hashed `|1|salt|hash` names (lowercased like `ssh-keygen -H`, checked byte-equal against it);
  `writeLine`/`writeHashedName`; `KnownHosts` and `FixedHostKey` `HostKeyVerifier`s. `@cert-authority`
  lines are parsed and skipped (certificates not supported yet).
- **2026-10-10** — **Added:** `keys` — public keys as values (Go's `ParsePublicKey`, `ParseAuthorizedKey`,
  `MarshalAuthorizedKey`, `FingerprintSHA256`, `FingerprintLegacyMD5`): `keys.PublicKey.parse` validates a
  wire blob (no trailing bytes, curve name = type, point on curve, RSA bounds), `verify` refuses a
  signature algorithm of another key type, fingerprints match `ssh-keygen -lf` for all five types;
  `parseAuthorizedKeyLine` (quoted options with `\"`, type field cross-checked against the blob),
  `AuthorizedKeysIterator` (skips what sshd skips, counts it), `findAuthorizedKey`, `writeAuthorizedKey`;
  `transport.HostKeyInfo.publicKey`. Fuzz harness `ssh-pubkey` (peer blobs and damaged lines), 200k clean.
- **2026-10-10** — **Added:** `ecdh-sha2-nistp521` key exchange and `ecdsa-sha2-nistp521` host and user keys,
  over the new `p521` module (std 0.16 has no P-521); `meta.deps` gains `p521`. Ephemeral P-521 scalars
  are drawn with the top byte masked to the order's bit length (521 bits). Live interop against OpenSSH
  10.2 in both roles (ECDH, P-521 host key, P-521 user key); ssh-keygen fixture test; STACKPROBE covers
  the P-521 exchange, signing and loading (`load_burn` raised to 128 KiB: loading a P-521 key dirtied
  90 KiB); ctgrind `ecdh` now also covers P-521 (22 in-file, the same verdict/mpint-length categories).
  This completes Go parity phase P1.
- **2026-10-10** — **Added:** `aes192-ctr` (RFC 4344), offered after `aes128-ctr`, over the new `aes192`
  module (std 0.16 has no AES-192); `meta.deps` gains `aes192`. Packet codec round-trips for every MAC,
  live interop against OpenSSH 10.2 in both roles.
- **2026-10-10** — **Added:** `diffie-hellman-group-exchange-sha256` (RFC 4419), offered by default after
  the NIST ECDH methods. Client: asks (2048, 2048, 8192) like Go, accepts a prime of 2048..8192 bits
  (odd, 1 < g < p-1; not primality-tested, as in Go and OpenSSH) and runs the exchange on montint's
  `DynModint(8192)` (constant-time `pow`; ctgrind target `gex`: 0 contexts in montint). Server:
  answers from the fixed group14/group16 primes, whichever fits the request closer. `KexResult.k_enc`
  widened to an 8192-bit `K`. Live interop against OpenSSH 10.2 in both roles; dead-stack burn sized
  from the probe (203 KiB dirtied on the client).
- **2026-10-10** — **Added:** `ecdsa-sha2-nistp384` host and user keys (RFC 5656): `HostKey.ecdsa_p384`
  (= `userauth.AuthKey`), OpenSSH key loading (`parseEcdsaP384OpenSSH`, plain and passphrase-protected via
  the shared container path), signing, and verification in `transport.verifySignature`; offered in
  `server_host_key_algorithms` and `public_key_algorithms`. The ECDSA verifier now also requires the
  curve name inside the key blob to match its type (Go's `parseECDSA` does). Live interop against
  OpenSSH 10.2: our client against an sshd with a P-384 host key and a P-384 user key, OpenSSH's client
  against our server with a P-384 host key and with a P-384 user key.
- **2026-10-10** — **Added:** `ecdh-sha2-nistp256` and `ecdh-sha2-nistp384` key exchange (RFC 5656 §4),
  client and server, offered by default after curve25519 (OpenSSH's and Go's order). std's P-256/P-384
  (constant-time `mul`); the peer's point must be uncompressed SEC1 on the curve (as Go). Exchange hash
  SHA-256 / SHA-384, so the KDF gained SHA-384. Live interop against OpenSSH 10.2 in both roles,
  ctgrind target `ecdh`. **Fixed:** `offeredKexAlgorithms` overflowed (`@min` against a comptime
  bound narrowed `n` to `u3`) once the method list reached seven entries.
- **2026-10-10** — **Fixed:** a peer's SSH_MSG_DISCONNECT in the middle of a key exchange (RFC 4253 §7.1
  allows it; OpenSSH sends "disconnected by user" when its session ends while a re-exchange it
  started is pending) was read as the next KEX message: the server failed with `KexFailed` (DISCONNECT
  where KEX init was due) or `ProtocolError` (where NEWKEYS was due). `readKexPacket` now ends the
  exchange with the new `error.PeerDisconnected` (**BREAKING**, error set grows), and
  `serveSession` treats it as the client hanging up after our CLOSE, like EndOfStream. This was the
  "load-flaky" live 32 KiB client-rekey test: 4–10 of 48 parallel runs failed, now 48/48; the cause
  was found by naming the error in that test (previous entry). Regression test red without the fix.
- **2026-10-10** — **Added:** `aes128-ctr` (RFC 4344) and the MACs `hmac-sha2-512` (RFC 6668),
  `hmac-sha2-256-etm@openssh.com` and `hmac-sha2-512-etm@openssh.com` (OpenSSH `PROTOCOL` §1.5:
  length in clear, MAC over seq || length || ciphertext, checked before decrypting) — Go x/crypto/ssh
  parity P1. Default MAC order is now Go's: `-256-etm`, `-512-etm`, `-256`, `-512` (so a CTR
  session with OpenSSH now negotiates EtM). **Changed (BREAKING):** `CipherState.aes256_ctr_hmac_sha256`
  → `CipherState.aes_ctr_hmac` (`AesCtrHmacState`: key size, MAC, EtM flag); `Transport.installCipher`
  takes the negotiated MAC name. `aes192-ctr` is not offered: std has no AES-192 (a repo-wide gap,
  SPEC backlog). Tests: all 8 AES × HMAC × EtM combinations round-trip and refuse a flipped
  MAC/ciphertext/length octet with the reader state untouched; live OpenSSH 10.2 interop both roles
  for aes128-ctr × each MAC and aes256-ctr + hmac-sha2-512-etm. The live `signal TERM` test now
  waits for the command to run before signalling (OpenSSH refuses a signal for a session with no
  child yet; it failed once under load).

- **2026-10-09** — **Added:** runtime-configurable algorithm lists, Go x/crypto/ssh `Config` parity:
  `transport.Algorithms` (`kex`, `host_keys`, `ciphers`, `macs`) on `Transport.algorithms` (client)
  and `ServerConfig.algorithms` (server), used by every exchange incl. re-exchanges; ceiling lists
  `supported_*_algorithms`; `Algorithms.validate` refuses an empty list, a duplicate or an unsupported
  name (`error.UnsupportedAlgorithm`) before anything is sent; negotiated names are the module's
  constants (`canonicalName`), never slices into the caller's lists. **Changed (BREAKING, minor):**
  `offeredKexAlgorithms` takes the method list as a new second argument. Defaults unchanged, so
  the wire is unchanged. Tests: client order decides / server list restricts / disjoint lists refused
  over loopback, validation cases, pointer identity of negotiated names. The live 32 KiB client-rekey
  test now prints the `serveSession` error name on failure (it failed 3 of ~60 runs under load ~6,
  passed 30/30 quiet; recorded as load-flaky).

- **2026-10-09** — **Added:** passphrase-protected ed25519 and ecdsa-p256 OpenSSH keys load through
  `HostKey.fromOpenSSH` / `AuthKey.fromOpenSSH` / `parseEd25519OpenSSH` / `parseEcdsaP256OpenSSH`
  (bcrypt + aes256-ctr/-cbc via rsa's `opensshDecryptSection`, as Go's x/crypto/ssh reads every key
  type); a wrong or missing passphrase is `error.IncorrectPassphrase` (was `error.UnsupportedCipher`
  for any encrypted ed25519/ecdsa container). Fixtures from ssh-keygen 10.2p1; stack probe clean.
  Go-parity plan P1, item 1.
- **2026-10-09** — **FIX (key integrity):** `HostKey.fromOpenSSH` / `AuthKey.fromOpenSSH` for an RSA key
  cross-checked only the container's public `n` against the secret key, so a damaged public `e`
  loaded as a key whose own signatures do not verify under the advertised public key. `e` is
  checked too now (`error.InvalidPrivateKey`). Found by the new `SSH_FUZZ` `ssh-keyload` harness;
  regression test.
- **2026-10-09** — tests: deterministic fuzz driver `SSH_FUZZ` over the existing harnesses (readString, readMpint, KexInit.decode, readPacket, serveSession, serveUserauth; harness bodies now generic over their source, reach labels, in-suite seed runs), plus a new `ssh-keyload` harness over `HostKey.fromOpenSSH` / `AuthKey.fromOpenSSH` on raw and damaged OpenSSH containers (`src/fuzz_test.zig`). No library change.
- **2026-10-09** — **BREAKING (error set):** `HostKey.fromOpenSSH` / `AuthKey.fromOpenSSH` inherit
  rsa's new `error.KdfRoundsTooLarge` (an encrypted RSA key whose bcrypt round count is above
  2048, Go's cap) through `rsa.FromOpenSSHError`.
- **2026-10-09** — New `transport.connectInto(out, reader, writer, gpa, policy)`: `connect` building the `Transport` in the caller's slot instead of returning it by value, so the session keys never pass through a result temporary (`out` is `deinit`-ed on error). `connect` stays as the by-value convenience; `Transport.init` and `connect` carry `secret-api-ok:` markers (no key exists at `init`; `connect` has the `Into` twin). Probed in `stackprobe2_test.zig` (client handshake against a peer-thread server over a socketpair). No signature change.
- **2026-10-09** — Dead-stack burn: `userauth.PasswordCheck.check` (the server's password hook, with the peer's plaintext password) runs under `burn.run` (16 KiB, per attempt), so the hook's own frames are zeroed too; new `stackprobe2_test.zig` on `testkit.stackprobe`. The other `check-secret-api` findings (channel layer, `accept`, `verifySignature`, `buildKexInit`, `signedBlob`, `authenticatePublickey`, `AuthorizedKeyCheck.check`) carry `secret-api-ok:` markers: none touches key material itself. No signature change.

- **2026-10-09** — **BREAKING, HIGH: the key exchange left its secrets on the dead stack.**
  Second ReleaseFast probe in `stackprobe_test.zig`: every KEX method in both roles against a
  peer thread over a socketpair, plus a full handshake per role; the measured side draws from a
  recording entropy source, so the needles are its own ephemeral secrets (X25519 seed, ML-KEM
  seed and secret key, ML-KEM `m`, DH exponent), every shared secret (`K_X25519`, `K_MLKEM`,
  combined `K`, DH `K`) and the installed cipher states. Before → after (16-byte windows, 5
  calls): curve25519 client/server 55/50, mlkem768x25519 1225/65 (the client's ML-KEM secret key:
  1160), DH group14 255/240, group16 500/500, full handshake client/server 875/105 (incl. the
  read cipher's key, 30) → **0** everywhere, NEG=0, POS=2.
  - **API (BREAKING):** `transport.curve25519Kex`, `dhGroupKex`, `mlkem768x25519Kex` and
    `server.curve25519KexServer`, `dhGroupKexServer`, `mlkem768x25519KexServer` take
    `out: *KexResult` first and return `!void` (the result holds `K`; returned by value it was
    copied through the caller's frame). `Transport.installCipher(…, kr: *const KexResult)`.
    `deriveKeys(out, &shared_secret, &exchange_hash, &session_id)`.
  - **Burns** (`src/burn.zig`, body one frame down + zeroing): per method, because ML-KEM is
    three times as deep as X25519 — curve25519 64 KiB (dirtied 30 / 38 KiB client / server),
    DH 128 KiB (43–56 KiB), mlkem768x25519 192 KiB (87 / 98 KiB; std's ML-KEM keeps its
    matrices on the stack); `clientKexRound`/`serverKexRound` 32 KiB (derivation + install);
    `installCipher`/`deriveKeys` 8 KiB; `writePacket`/`readPacket` 16 KiB — the write body's
    8 KiB buffer held the PLAINTEXT packet (a userauth password) and both left per-packet key
    material. The KEX `scratch` buffer is wiped before it is freed (a re-exchange may queue
    channel data through it).
  - Instrument note: a `std.Random.ChaCha` used as the recording source left its by-value init
    temporary (keystream = the very draws) in the probe's own frame and read as residue; the
    source is SHAKE256(seed ‖ counter) squeezed into the caller's buffer instead. The "before"
    numbers above were re-measured with the fixed source on the unfixed tree.
  - Not covered: AES-GCM / aes256-ctr record paths (the cipher menu is fixed and the handshake
    negotiates chacha20-poly1305 first; their key schedules run under the same record burn),
    a probe-driven rekey (same `clientKexRound`/`serverKexRound` as the initial exchange).
- **2026-10-09** — **BREAKING, HIGH: host and user keys left the dead stack full of key material.**
  New ReleaseFast stack probe (`stackprobe_test.zig`), 5 calls each, before → after:
  `HostKey.sign` ed25519 left the scalar `a`, the nonce prefix and the nonce `r` (≤ 40 hits),
  ecdsa-p256 `d` 35, `k` 20, `k⁻¹` 20, `r·d`/`e+r·d` 10 each, rsa-sha2-256/512 p, q, d, dP, dQ,
  qInv and the p/q Montgomery constants (≈ 750 hits — `HostKey` was passed BY VALUE, so the
  12 KiB rsa key was copied into every frame on the way, never wiped); `HostKey.fromOpenSSH` left
  the key and the whole decoded container (base64 and binary; 165 hits for ed25519, ≈ 1500 for rsa) — all now 0. The
  same by-value copies ran through every server handshake (host-key negotiation, the three KEX
  responders, the client's KEXINIT name list) and every `userauth` call.
  - `HostKey.algorithmName`/`publicBlob`/`sign` take `*const HostKey` (method-call syntax on a
    variable is unchanged); `HostKey.fromOpenSSH(out: *HostKey, text, passphrase)`,
    `server.parseEd25519OpenSSH(out, bin, passphrase)`, `server.parseEcdsaP256OpenSSH(out, bin,
    passphrase)` write through an out-param, zeroed on error.
  - New `HostKey.signWithHash`/`algorithmNameFor`: an rsa key signs/names under a given rsa-sha2
    hash without being copied (`userauth` used to re-tag a copy of the key for `server-sig-algs`).
  - `userauth.authenticate`, `authenticatePublickey`, `authenticatePublickeyBoundTo` take
    `key: *const AuthKey`.
  - Signing and loading run one frame down and zero what they dirtied (`burn.zig`: 16 KiB around a
    signature, 64 KiB around a load).
  - Migrated: simio's ssh pilot, `example-apps/ssh-demo` (which also drops its own ecdsa container
    parser — `fromOpenSSH` has loaded ecdsa-p256 since A1).
  - Not covered yet: the key exchange's own secrets in std's frames (SPEC "Backlog / deferred").
- **2026-10-08** — **NO CONSUMER-VISIBLE CHANGE:** the host-key signature passes the RSA key to
  `rsa.signPkcs1v15` by pointer, and the test key loads through rsa's out-param `fromPem`
  (rsa 2026-10-08).
- **2026-10-06** — **Review of the new code, fixes (no API change beyond two constants).** ⛔ Fixed:
  a failed OPEN_CONFIRMATION send in `serveConnection` freed the channel twice (H1); a client's
  message on a channel we had already closed ended the whole connection instead of being dropped
  (M1, RFC 4254 §5.3); a `Connection` channel freed before the peer's CLOSE made its late traffic
  fail every other channel — `Session.deinit` now sends CLOSE and the id is kept until the peer's
  (M2); the rekey queue is also bounded by count (`max_pending_packets`) and no longer shifts on
  every pop (M3); unaccepted `forwarded-tcpip` channels are capped (`max_unaccepted_forwards`, M4);
  `rekey_limit_* = 0` looped for ever (L6); `Transport.deinit` wipes the traffic keys (L7); smaller
  ones L1/L3/L5. Tests for M1 (crafted wire), M2 and L6 (live), teeth checked by mutation. The
  keyboard-interactive test against Go moved out of `src` into `tools/interop.zig` (module purity:
  `test-ssh` needs no Go); `src` has a loopback client↔server keyboard-interactive test instead.
- **2026-10-06** — **keyboard-interactive (RFC 4256), both roles. BREAKING for exhaustive switches:**
  `userauth.AuthFailure` gained `.wrong_answers` and `userauth.AuthMethod` gained
  `.keyboard_interactive` — a `switch` over either without `else` must add the arm (ssh-demo did). Client:
  `userauth.authenticateKeyboardInteractive` answers any number of SSH_MSG_USERAUTH_INFO_REQUEST
  rounds through a `KbdResponder` (answers copied, sent and scrubbed at once). Server:
  `AuthConfig.keyboard_interactive` (`KbdInteractiveCheck`: one round of prompts, the caller's
  verdict; `AuthMethod.keyboard_interactive`, `AuthFailure.wrong_answers`; listed in
  USERAUTH_FAILURE). Tested: our client ↔ our server over loopback; our client against Go
  `x/crypto/ssh` in the new interop program `tools/interop.zig` (`zig build interop-ssh`: two
  rounds, then exec; a wrong second answer refused — oracle server `tools/go_kbdint/`); a real OpenSSH `ssh`
  answering our prompts through `SSH_ASKPASS_REQUIRE=force` (accepted / wrong code refused).
  `Session.drain` no longer fails when the peer hangs up right after its CLOSE (Go's server does).
- **2026-10-06** — **Several channels per connection, session requests, TCP/IP forwarding (ADDITIVE; one field made optional).**
  - **Client: `connection.Connection`**, a channel multiplexer over one authenticated transport:
    `openSession` as often as wanted (each channel pumps the others' messages into their own
    buffers), `openDirectTcpip` (RFC 4254 §7.2, `ssh -L`), `requestRemoteForward` /
    `cancelRemoteForward` + `acceptForwarded` (§7.1 `tcpip-forward`, incoming `forwarded-tcpip`,
    `ssh -R`). Standalone `Session.open` is unchanged.
  - **Session requests (client):** `requestPty` (§6.2), `shell` (§6.5), `setEnv` (§6.4),
    `windowChange` (§6.7), `signal` (§6.9), generic `requestRaw`; `exit-signal` (§6.10) is recorded
    in `Session.exit_signal`.
  - **Server: `serveConnection`** serves up to `ServeConfig.max_sessions` concurrent session
    channels until the client disconnects; a handler becomes runnable while another channel's
    output waits for window space and runs next (handlers never nest). `serveSession` is its
    one-channel form (same wire behaviour; its tests and pinned corpus counts are unchanged).
    New `ServeConfig.shell`, `allow_pty` (default on), `accept_env` (exact or `PREFIX*`, refused
    otherwise). `CommandHandler.runInfoFn` receives a `RequestInfo` (request kind, command, pty,
    accepted environment, channel); `runFn` became optional (`.{ .runFn = f }` still compiles).
  - Live-tested against OpenSSH 10.2p1: three concurrent sessions to `sshd`, pty + window-change,
    shell, env with `AcceptEnv`, signal TERM → exit-signal, direct-tcpip through `sshd` to a local
    echo peer, tcpip-forward with a dialer connecting to the port `sshd` bound; a real `ssh`
    ControlMaster running three (two concurrent) sessions over one connection to our server,
    `ssh -tt` (pty-req), `SetEnv` filtered by `accept_env`, and a stdin-fed shell.
- **2026-10-06** — **Key re-exchange, strict KEX, SSH_MSG_UNIMPLEMENTED; BREAKING (low-level API only).**
  - **Rekeying (RFC 4253 §9), both roles.** `Transport.recvPacket` runs a re-exchange the peer
    starts (its KEXINIT mid-stream); `Transport.rekey()` starts one; `sendPacket`/`recvPacket`
    start one by themselves past `Transport.rekey_limit_bytes` (default 1 GiB, OpenSSH's for
    chacha20-poly1305) or `rekey_limit_packets` (2^28). Packets the peer sends before answering
    our KEXINIT are queued and delivered in order (bounded, `max_pending_bytes`); a client
    re-exchange requires the host key of the first one. The `max_packets_per_direction` stop now
    counts packets per key (`under_key`) instead of capping the sequence number, which wraps.
    Verified live against OpenSSH 10.2p1 in all four directions (`sshd`/`ssh` with
    `RekeyLimit=32K` starting exchanges, our client/server starting them).
  - **OpenSSH strict KEX** (`kex-strict-c/s-v00@openssh.com`, the Terrapin countermeasure,
    CVE-2023-48795): advertised in the initial KEXINIT (`Transport.offer_strict_kex`, default on);
    when the peer advertises it too (`Transport.strict_kex`), sequence numbers restart at 0 after
    every NEWKEYS. The initial exchange already refused any message outside it.
  - **SSH_MSG_UNIMPLEMENTED (RFC 4253 §11.4).** `recvPacket` answers a message number no layer
    here implements with UNIMPLEMENTED naming its sequence number and reads on (it used to end
    the connection), records a peer's UNIMPLEMENTED (`peer_unimplemented`), and absorbs
    SSH_MSG_IGNORE/DEBUG — layers above no longer see transport-generic messages.
    `Transport.sendUnimplemented(seq)` is there for a layer above.
  - ⛔ **Fixed: a client that discarded a server's wrongly-guessed first KEX packet (RFC 4253 §7)
    seeded its read cipher with sequence number 3 instead of 4** and failed the first encrypted
    packet's MAC. The plaintext phase now counts sequence numbers (`NoneState`); the existing
    guessing-server test stopped at NEWKEYS and now sends one encrypted packet.
  - `serveSession` treats the client hanging up after our CLOSE as the end of the session
    (OpenSSH does that when a re-exchange it started is still pending), not an error.
  - BREAKING, low-level only: `CipherState.none` carries a `NoneState` (use `.plaintext`);
    the KEX functions take a `CipherPair` (read + write state; `.single(&c)` for one) instead of
    one `*CipherState`; `offeredKexAlgorithms` takes a `KexRound` and an
    `[offered_kex_len]` buffer; `serverHandshake` requires `config.host_keys` to outlive the
    transport. `Transport.deinit()` frees the re-exchange queue (a no-op otherwise).
- **2026-10-02** — ⛔ **Fixed: the MODP DH secret exponent leaked through timing.** `dhPowModPrime`
  (group14/group16 kex, client and server) used `std.crypto.ff`'s `powWithEncodedExponent`, whose
  constant-time window select LLVM compiles to a conditional jump in ReleaseFast (measured by
  ctgrind + objdump in threshold_ecdsa). It is now montint's `powMont` with a branchless exponent
  loader; `ssh` depends on `montint`. New ctgrind harness: `dh` (montint 0 contexts) and `ffpow`,
  the old path as a positive control. Test: equal to ff's public pow on both groups.
- **2026-10-01** — **BREAKING (low-level API only).** Entropy can come from
  `std.Io`: `transport.Entropy` (`.os` = getrandom(2), the default; `.io` =
  `Io.randomSecure`) and `Transport.entropy`. Ephemeral keys, KEXINIT cookies and
  packet padding were drawn from getrandom(2) behind `std.Io`, so a deterministic
  `Io` (simio) could not reproduce a session from its seed. `writePacket`,
  `curve25519Kex`, `dhGroupKex`, `mlkem768x25519Kex` and the three `*KexServer`
  functions take an `entropy` argument after `cipher`; `connect`, `accept`,
  `Transport` and everything above them are unchanged.
- **2026-09-10** — **ADDITIVE, not breaking (two findings).**
  - `ServeConfig` gained `subsystem_names: []const []const u8 = &.{}` (`connection.zig`).
    Before this, once `subsystem` was set at all, ANY subsystem name got
    `SSH_MSG_CHANNEL_SUCCESS` and then ran the same handler — there was nowhere to check the
    name before replying, so a client waiting for its own subsystem's init packet against a
    single-purpose server implementing a different one would hang instead of getting
    `SSH_MSG_CHANNEL_FAILURE` and trying something else (`A1/examples/ssh.md` S3b). Empty
    (the default) is byte-for-byte today's behavior; a non-empty list rejects a name not on
    it on the wire, handler never invoked. Does not give different names different handlers
    — that needs `subsystem`'s type to change to a list of `{name, handler}` pairs, a
    breaking change to the existing field, recorded but not done (see `A1/examples/ssh.md`'s
    Dispozice for the cost).
  - `AuthConfig` gained an optional `on_rejected` hook (`RejectionHandler`, `userauth.zig`),
    called synchronously on every rejected credential during `serveUserauth` — the same
    moment `AuthConfig.failure` is written, not just the last one before the call returns.
    Closes `A1/examples/ssh.md` S2: `failure` already held the right answer after ANY error
    return, not only `error.AuthenticationFailed` (a peer that gives up after one rejected
    credential and just closes the connection makes the call return `error.EndOfStream`
    instead) — but a caller had no reliable way to tell "this field holds a real answer"
    apart from "never touched, because no credential was ever rejected first".
    `example-apps/ssh-demo` carried its own `self.keys.why == .not_called` bookkeeping only
    to work around exactly that ambiguity; this hook removes the need for it. `failure`'s own
    doc comment was corrected to state the true contract (it never actually needed
    `AuthenticationFailed` specifically) rather than changing behavior.

- **2026-09-10** — **ADDITIVE, not breaking.** `ServeConfig` gained an optional
  `on_channel_open_refused` hook (`ChannelOpenRejectedHandler`, `connection.zig`), called
  whenever `serveSession` answers a `SSH_MSG_CHANNEL_OPEN` with `SSH_MSG_CHANNEL_OPEN_FAILURE`
  (a concurrent second channel, a non-`"session"` type, or a zero max-packet-size peer value).
  Closes `A1/examples/ssh.md` S3a: the wire behavior was already correct (the client always
  got the failure message), but the server side had no way to know it happened at all — a
  multiplexing client's second session silently vanished from the server's point of view.
  Default `null` keeps every existing caller's behavior byte-for-byte identical. New test
  pins that the hook fires with the same kind/reason/description the wire-level OPEN_FAILURE
  test right above it already checks. scripts/modtest ssh: 134/134 (was 133/133), ReleaseSafe
  and ReleaseFast alike.

- **2026-09-10** — **ADDITIVE, not breaking.** `HostKey.fromOpenSSH` (and its `userauth.AuthKey`
  alias) can now load an `ecdsa-sha2-nistp256` openssh-key-v1 container — new
  `parseEcdsaP256OpenSSH`, dispatched the same way `parseEd25519OpenSSH` already was. Closes
  `A1/examples/ssh.md` S4+S5: `HostKey` already had the `.ecdsa_p256` variant and `publicBlob`/
  `sign` already implemented it, so an `ssh-keygen -t ecdsa` host or user key came back
  `error.UnsupportedKeyType` from the loader alone — `example-apps/ssh-demo` carried its own
  copy of this exact parser to work around the gap (`main.zig`'s `loadUnsupportedHostKey`,
  marked "MODULE GAP, worked around here rather than fought"). A curve other than nistp256
  inside an otherwise well-formed ecdsa container is still `error.UnsupportedKeyType` (no other
  `HostKey` variant exists for it). New fixture test (`ssh-keygen -t ecdsa -b 256`) parses,
  round-trips `K_S` against `ssh-keygen`'s own `.pub`, and signs/verifies; a synthetic-container
  test pins the wrong-curve rejection. One PRE-EXISTING test had to change: it used
  `ecdsa-sha2-nistp256` as its example of an unsupported key type, which is no longer true —
  switched to `ssh-dss`, a type this module has never implemented for any loader.
  scripts/modtest ssh: 133/133 (was 131/131), ReleaseSafe and ReleaseFast alike.

- **2026-09-10** — **BEHAVIOURAL, not breaking.** `negotiate` now actually negotiates the
  compression name-list (RFC 4253 §7.1) instead of decoding it and never looking again — a
  peer offering no overlap with `["none"]` is now refused with `error.UnsupportedAlgorithm`
  during KEXINIT, on both the client and the server, where it used to sail through
  undetected. `Transport.negotiated` (`NegotiatedAlgorithms`) gained two trailing fields,
  `compression_c2s`/`compression_s2c`, additive for any caller matching by field name.
  Separately, `clientHandshake` now discards a server's wrongly-guessed first KEX packet
  (`first_kex_packet_follows`, RFC 4253 §7) instead of reading it back as the real KEX reply
  and desyncing — `serverHandshake` already did this for a client's guess; this closes the
  missing client-side twin. Neither change is reachable against a conforming peer (every
  real server offers `"none"` compression and OpenSSH never guesses); both close A1 audit
  findings #4 and #7.

- **2026-09-07** — Test-only, neither BREAKING nor BEHAVIOURAL. All six fuzz
  targets SYNTHESIZED their wire input from ranged `Smith` draws — a declared
  length here, a message count there, a `boolWeighted` bias in between. A ranged
  draw reads eight octets as a little-endian `u64` and returns the range MINIMUM
  when the word does not land in range, and after the first short read `Smith`
  discards the rest of the input, so every one of those draws was its minimum;
  and no target had a corpus, so each replayed one input for ever. ⛔ Every
  "bias" the comments described had therefore never fired once, and the comments
  said so without anyone noticing: `readString` never reached the
  `max_wire_string_len` boundary or the truncated-body case (declared length and
  bytes present were both 0, so they always agreed); `readMpint` never took the
  sign-pad-stripping branch it exists for (`raw.len > 1` was false);
  `KexInit.decode` was handed eleven EMPTY name-lists, so `readListOwned`'s
  errdefer unwind never ran; `readPacket` was handed the four octets
  `00 00 00 00` and never reached the padding-length or payload-slicing
  arithmetic; and both server loops — `serveSession` and `serveUserauth` — were
  handed a single packet whose entire payload is the octet `0x00`, so the
  channel range 90..100 and `SSH_MSG_USERAUTH_REQUEST` were never produced, and
  `servePublickey`, which the harness's own comment calls "the highest-value
  fuzz entry in the file", had never been entered. Every target now draws its
  frame WHOLE with `smith.slice` — for the two server loops as a LIST of
  length-prefixed payloads terminated by a zero-length one, so the message count
  comes out of the seed's own octets too — and every corpus is built by this
  module's own writers (`KexInit.encode`, `transport.writePacket`,
  `channelOpenPayload`, `messages.writeString`), because a KEXINIT is eleven
  chained name-lists and a USERAUTH_REQUEST five chained strings, and arbitrary
  bytes are neither. Each target has a `corpus:` guard pinning the measured
  counts plus a second number the degenerate input cannot produce — octets
  returned, algorithm names recovered, payload octets framed, sign pads actually
  stripped, and for the two server loops the octets the server WROTE BACK.
  Measured 1 replayed input and 0 of every second number before; after:
  `readString` 8 non-empty seeds / 3 accepted / 705 octets / 2 `StringTooLarge`;
  `readMpint` 8 / 6 / 100 octets / **4 sign pads stripped**; `KexInit.decode`
  7 / 3 accepted / 14 algorithm names; `readPacket` 7 / 3 / 232 payload octets;
  `serveSession` 12 channel messages delivered / 280 octets of server replies;
  `serveUserauth` 7 requests delivered / 1 authenticated / 232 octets of
  replies. Verified: `zig build test-ssh --summary all` 128/128; `zig build
  test-netconf` (the consumer) 73 pass, 2 skip; `check-fuzz-reach` ssh 6
  collapsed → 0.
- **2026-08-22** — RFC 8308 extension negotiation, both roles. Fixes a real
  interoperability defect: a real OpenSSH client would not authenticate with an
  RSA user key against this server at all. BREAKING in one small place —
  `userauth.authenticatePassword` takes an options struct.

  The module implemented no `SSH_MSG_EXT_INFO`, so it never sent
  `server-sig-algs`. An `ssh-rsa` public-key blob names no hash — RFC 8332 §3
  pairs it with both `rsa-sha2-256` and `rsa-sha2-512` — so a client that is not
  told which the server accepts will not guess. Real `ssh` says
  `send_pubkey_test: no mutual signature algorithm` and never sends the request;
  `-o PubkeyAcceptedAlgorithms=rsa-sha2-256` does not help, because the refusal
  is on the *server's* silence, not the client's list. `ssh-ed25519` and
  `ecdsa-sha2-nistp256` were unaffected, each having exactly one signature
  algorithm name — which is why 107 tests and a nine-lane live-OpenSSH interop
  suite all passed: our own client names an RSA algorithm itself, and every live
  lane used ed25519. It took building the example's server half to meet a
  foreign client holding an RSA key.

  **Server.** `serverHandshake` appends `ext-info-s` to its KEXINIT
  `kex_algorithms` (RFC 8308 §2.1) and, if the client advertised `ext-info-c`,
  sends `SSH_MSG_EXT_INFO` with `server-sig-algs` as the first packet after its
  `SSH_MSG_NEWKEYS` — the RFC's first opportunity (§2.4), which is the one that
  matters because a client decides its signature algorithm before its first
  `SSH_MSG_USERAUTH_REQUEST`. A client that did *not* advertise the indicator is
  sent nothing at all, not an empty message: to such a peer message 7 is an
  unknown transport message (§2.2). What is advertised is
  `ServerConfig.server_sig_algs`, defaulting to `transport.public_key_algorithms`
  — the four names `userauth.serveUserauth` can actually verify, tied to
  `keyBlobTypeFor`/`verifySignature` by a test in both directions so the list
  cannot drift into promising something the verifier would refuse. A caller whose
  own `AuthorizedKeyCheck` is stricter narrows it (the example does, under
  `--strict-rsa`); an empty slice suppresses the extension.

  **Client.** `clientHandshake` appends `ext-info-c`, and
  `Transport.requestService` / `userauth.awaitAuthReply` accept
  `SSH_MSG_EXT_INFO` at both of the RFC's opportunities, recording the result on
  `Transport.server_sig_algs`. `userauth.authenticatePublickey` then picks the
  strongest algorithm the server said it accepts for this key's type instead of
  naming one blind — so an RSA key that `AuthKey.fromOpenSSH` pinned to
  `rsa-sha2-256` now signs `rsa-sha2-512` when the server takes it, which also
  closes the "no supported way to ask for `rsa-sha2-512`" gap for the common
  case. If the server sent no extension the key's own name is used, unchanged:
  §3.1 says a client "MUST NOT make any assumptions" then. The indicators are
  appended only while *encoding* a KEXINIT — `transport.kex_algorithms`, the list
  both sides negotiate against, stays clean, so §2.2's "if these names become
  negotiated ... the parties MUST disconnect" cannot arise.

  Accepting a *peer's* `SSH_MSG_EXT_INFO` is not optional once the indicator is
  sent (§2.2), and OpenSSH clients always send one back
  (`publickey-hostbound@openssh.com`, `ping@openssh.com`): the server's
  service-request loop ignores it per §2.5 rather than failing, which it would
  have done before.

  **`userauth.BannerHandler`** — `awaitAuthReply` validated
  `SSH_MSG_USERAUTH_BANNER` (RFC 4252 §5.4) and then discarded it, with no seam
  at all; real `ssh` shows a server's banner and this module could not.
  `PublickeyOptions.banner` and the new `PasswordOptions.banner` deliver it, with
  the caller's `ctx`, the same idiom as the other seams. ⚠ `authenticatePassword`
  therefore takes a fifth argument, `opts: PasswordOptions` — pass `.{}` for the
  previous behaviour. §5.4's warning that the text may carry control sequences is
  the caller's to act on; the example filters it the way OpenSSH's `strnvis`
  does.

  Proof, since the missing test is the point: a new live-interop lane runs a real
  `ssh` with an **RSA** user key against our server, and a second runs **our
  client** with an RSA key against a real `sshd` configured
  `PubkeyAcceptedAlgorithms=rsa-sha2-512` — an oracle for the client half,
  because `fromOpenSSH` hands us that key pinned to SHA-256. Removing the
  server's `EXT_INFO` send fails the first (`EndOfStream` — the client leaves
  without sending a credential) and leaves the second green; making the client
  ignore `server-sig-algs` fails the second (`AuthenticationFailed`) and leaves
  the first green.

- **2026-08-22** — **BREAKING.** The four caller-supplied policy seams
  (`transport.HostKeyVerifier`, `userauth.AuthorizedKeyCheck`,
  `userauth.PasswordCheck`, `connection.CommandHandler`) were bare `*const fn` pointers.
  Writing a real client on top of them (`modules/ssh/example`) proved they hand a caller too
  little, in three ways at once: **no context pointer**, so two concurrent connections could not
  have different policies without a file-scope or per-thread global — which is exactly what the
  example had to keep; **no way to say why** a key was refused, so unknown-host, changed-key,
  revoked and user-declined all arrived as one `error.HostKeyVerificationFailed`; and **the
  host-key verifier was not told which host it was verifying**, although host+port are the lookup
  key of every `known_hosts` database. Go's `HostKeyCallback` (a closure) and russh's
  `check_server_key` (a method on the caller's own handler) both carry caller state; neither
  collapses the reason.

  Each seam is now a `{ ctx: *anyopaque, …Fn }` struct with a call method — the same idiom this
  repo already uses for caller-supplied behaviour in `bacnet`'s `Transport` and `fleetsim`'s
  `Node`. `transport.no_context` is the filler for a stateless policy. `HostKeyVerifier` is shown a
  `HostKeyInfo { host, port, key_type, key_blob }` and answers a `HostKeyVerdict`
  (`.accept` / `.reject: HostKeyRejection`, where `HostKeyRejection` is `unknown_host`,
  `key_mismatch`, `revoked`, `declined`, `other`). ⚠ `key_blob` still does **not** outlive the
  call — it points into the handshake's packet scratch, `key_type` points into it, and a callback
  that keeps either must copy it; this is now documented on `HostKeyInfo` itself rather than only
  at the call site.

  The reason travels back out through an **optional out-pointer**, the idiom `sntp` gained for its
  Kiss-o'-Death code in `f1d4dd9` and `jinja`/`ebpf` already used: an error set cannot carry a
  payload, and a caller that does not care passes `null` and pays nothing. Client side:
  `HostKeyPolicy.failure: ?*HostKeyFailure`, a union that also distinguishes **this module's** own
  refusals (`.algorithm_mismatch`, `.bad_signature`, `.unsupported_algorithm`) from the caller's
  (`.policy`), which is what lets a caller drop its "did my verifier even run?" bookkeeping. Server
  side: `AuthConfig.failure: ?*AuthFailure` (`no_acceptable_method`, `unsupported_algorithm`,
  `algorithm_mismatch`, `unauthorized_key`, `bad_signature`, `wrong_password`,
  `peer_disconnected`), holding the last refusal — what a server logs. Nothing about either reaches
  the wire: RFC 4252 §5.1 gives SSH_MSG_USERAUTH_FAILURE no reason field, deliberately, and that is
  unchanged.

  **What a consumer must do.** `transport.connect` / `Transport.clientHandshake` take a
  `HostKeyPolicy` where they took a `HostKeyVerifier`, and so do the three `*Kex` functions:

  ```zig
  // before
  var t = try ssh.transport.connect(&r, &w, gpa, verifyHostKey);
  fn verifyHostKey(key_type: []const u8, key_blob: []const u8) bool { … }

  // after
  var t = try ssh.transport.connect(&r, &w, gpa, .{
      .verifier = .{ .ctx = &my_policy, .verifyFn = MyPolicy.verify },
      .host = host, .port = port,   // what the verifier looks up; optional
      .failure = &failure,          // optional
  });
  fn verify(ctx: *anyopaque, key: ssh.transport.HostKeyInfo) ssh.transport.HostKeyVerdict { … }
  ```

  `AuthConfig.authorized_key` / `.password` and `ServeConfig.exec` / `.subsystem` take the struct
  form: `.{ .checkFn = f }` / `.{ .runFn = f }` for a stateless hook (`ctx` defaults to
  `no_context`), `.{ .ctx = &state, .checkFn = f }` otherwise. Every hook function gains
  `ctx: *anyopaque` as its first parameter. A caller that returned `bool` returns `.accept` /
  `.{ .reject = … }` for the host key; the two userauth hooks and the command handler still return
  `bool`/`u32`.

  **Sweep.** All four `*const fn` seams in the module were converted; there are no others.
  Deficiency #3 (not being told what it needs) applied only to `HostKeyVerifier` — the two userauth
  hooks already receive the whole request and the command handler the whole command, so their
  parameter lists are unchanged apart from `ctx`. Deficiency #2 is discharged for `CommandHandler`
  by the protocol itself, not by a new channel: the exit status and stderr it already returns are
  RFC 4254 §6.10's way of saying why, and they reach the client.

  **In-repo consumers updated:** `modules/netconf`'s live-interop client (which now also passes the
  host and port it dialled), the module's own loopback/live-interop harnesses in `connection.zig`
  and `server.zig`, and `modules/ssh/example`. The example is the evidence: its `host_policy`
  file-scope singleton — six `var`s, a six-variant `Outcome` enum, seven `outcome = …` assignments
  threaded through the policy code, and a `reportHostKeyFailure` that had to *guess* from them
  whether the verifier had run — is gone, replaced by one `KnownHosts` value on `runClient`'s stack
  and a plain switch over `HostKeyFailure`. The file's code-line count is unchanged (653 → 652)
  only because the reporting got richer: it can now name the three module-side refusals it
  previously could not distinguish at all.

  Nine mutation proofs, each observed red then green, all against `zig build test-ssh`
  (107 tests, no skips): dropping host/port from the seam (8 red, six of them live-`sshd`
  lanes); a fixed rejection reason (9 red); `.algorithm_mismatch` reported as `.bad_signature`
  (1 red); and one per seam for the context pointer, mutated to the exact old defect — the seam
  caching the first `ctx` it ever sees, i.e. one global policy for every connection
  (`HostKeyVerifier` 10 red incl. a crash, `PasswordCheck` 1, `AuthorizedKeyCheck` 3,
  `CommandHandler` 1) — plus two wrong-`AuthFailure` mutations. ⚠ The `CommandHandler` mutation
  **survived** the first time: the per-case handler context was a single local whose stack address
  was reused identically on every run, so substituting "the previous connection's context" was
  invisible. The harness now keeps every case's context alive at once, which is both what a real
  multi-connection server does and what makes the substitution observable. The demo was rebuilt and
  re-run against a real `sshd` on all five of its host-key paths (TOFU accept, already-known,
  changed key, `@revoked`, user declines) with byte-identical output to before the change.
- **2026-08-22** — New public field `Transport.negotiated` (`transport.NegotiatedAlgorithms`):
  the KEX/host-key/cipher/MAC wire names KEXINIT actually negotiated (RFC 4253 §7.1),
  client and server side. Before this, `clientHandshake`/`serverHandshake` computed these
  as local variables and dropped them — a caller had no way to reproduce `ssh -v`'s
  negotiation banner, which both Go's `ssh.ConnMetadata` and russh's `check_server_key`
  callback expose. Sweep of the whole handshake path (client + server) found no other
  dropped negotiated parameter worth exposing the same way (the peer's raw version-
  identification string is also currently dropped, but exposing it needs `Transport` to
  own allocated memory, a materially bigger change, left open). Lifetimes: every field
  resolves to one of this module's own `pub const` name-list entries, or (server-side host
  key) a `HostKey.algorithmName()` literal — never a slice into a peer-parsed `KexInit`'s
  name-list, which is `gpa`-freed once the handshake that decoded it returns. Fixing this
  on the server side required also fixing `server.zig`'s private `pickFirst`, which
  previously returned the match from the *client's* (freed-on-return) name-list rather
  than from this module's own static one — harmless while its result was used only
  inside `serverHandshake`, but exactly the dangling-pointer shape `NegotiatedAlgorithms`
  cannot tolerate once held past the function returning. Proven with new assertions
  against a real `sshd`/`ssh` (the existing live OpenSSH interop tests, both files):
  observed to fail (16/100 tests, exactly the live-interop ones) with the two
  `t.negotiated = ...` assignments reverted, pass restored (100/100) — Debug, ReleaseSafe
  and ReleaseFast.
- **2026-08-22** — `server.zig` and `connection.zig`'s test-only `acceptBounded` (the
  `poll(2)`-bounded accept wait every self-interop/live-interop test goes through) now
  recovers a `std.Io` cancellation. `std.posix.poll` retries on `EINTR` and a thread
  parked in it is never signalled by `Threaded` at all, so a canceled accept wait used to
  run to its full timeout and come back as `error.AcceptPollFailed` or
  `error.PeerNeverConnected` — indistinguishable from a poll failure or a peer that
  genuinely never connected. Each file's `acceptBounded` now calls the new local
  `checkCanceled` once the wait ends, on both exit paths, and surfaces `error.Canceled`
  instead. `transport.zig` needed no change — it takes a caller-supplied `Io.Reader`/
  `Io.Writer` and owns no fd (documented at its `Transport.init` in the prior commit); the
  fd this module actually owns is the listening socket behind `acceptBounded`, which is
  test infrastructure only, not part of the module's public API. Two tests cover it (one
  per file); both were confirmed to fail (`error.PeerNeverConnected` instead of
  `error.Canceled`) with the recovery reverted.
- **2026-08-13** — `meta.platform` corrected `.any` → `.linux`. No code change: the
  transport's `getrandom(2)` entropy loop already `@compileError`ed on every non-Linux
  target (verified by cross-compiling the suite to macOS, Windows and FreeBSD), so the
  old tag advertised portability the module never had. README platform lines follow.
- **2026-08-11** — Security audit: six findings fixed (part of the collection-wide
  audit; the root changelog records no further detail than this). Verified against RFC
  4253 §7.2.
- **2026-07-10** — New module: SSH-2.0 (RFC 4253) client + server transport.
