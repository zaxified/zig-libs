# ssh

A complete pure-Zig **SSH-2.0 client and server**: transport (RFC 4253), user
authentication (RFC 4252) and the connection protocol (RFC 4254) — i.e.
everything needed to **run a remote command over SSH**, both as the client and
as the server. No `@panic` stubs remain in this module.

**Status: parts 1-3 IMPLEMENTED (client + server).**

- **Part 1 — transport** (`transport.zig` client, `server.zig` server): version
  exchange, KEXINIT negotiation, `mlkem768x25519-sha256` / `curve25519-sha256`
  (RFC 8731) / `ecdh-sha2-nistp256` / `-nistp384` / `-nistp521` (RFC 5656) /
  `diffie-hellman-group-exchange-sha256` (RFC 4419) /
  `diffie-hellman-group14-sha256` / `-group16-sha512` key
  exchange (and, only when named in `Algorithms`, the RFC 10042 hybrids
  `mlkem768nistp256-sha256` / `mlkem1024nistp384-sha384`,
  `transport.optional_kex_algorithms`), the RFC 4253 §6 Binary Packet Protocol,
  `chacha20-poly1305@openssh.com` / `aes{128,192,256}-ctr` with `hmac-sha2-256`/`-512` (plain and `-etm`) /
  `aes{128,256}-gcm@openssh.com` ciphers, and host-key *verification* (client)
  / *signing* (server) for ssh-ed25519, the post-quantum hybrids
  ssh-mldsa44-ed25519 (ML-DSA-44 + Ed25519) and ssh-mldsa87-p384 (ML-DSA-87 +
  ECDSA P-384), both OpenSSH's, on std's ML-DSA,
  rsa-sha2-256/512 (via the `rsa` module) and ecdsa-sha2-nistp256 / -nistp384 /
  -nistp521 — the same set as user keys (a hybrid host key needs about 512 KiB of free stack for signing and
  loading, an ssh-mldsa87-p384 one 1 MiB, and verifying the latter, as a client of a server that has one, 370 KiB, so fibers and small-stack threads serving one must be sized for it; loading an RSA key needs about
  630 KiB). Once a handshake completes, `Transport.negotiated`
  reports the negotiated KEX/host-key/cipher/MAC wire names (both roles) —
  diagnostics parity with `ssh -v`'s negotiation banner. **Key re-exchange**
  (RFC 4253 §9) runs inside `Transport.recvPacket`/`sendPacket` in either role
  — when the peer asks (a server: only after authentication), when `rekey()` is called, or every 1 GiB / 2^28 packets
  — with **OpenSSH strict KEX** (the Terrapin countermeasure) and
  `SSH_MSG_UNIMPLEMENTED` answered and honoured. **RFC 8308 extension
  negotiation** is here too, both roles: `ext-info-c`/`ext-info-s` and
  `SSH_MSG_EXT_INFO` carrying `server-sig-algs`.
- **Part 2 — userauth** (`userauth.zig`): the `publickey` method (RFC 4252 §7)
  including the two-phase query → `SSH_MSG_USERAUTH_PK_OK` → signed-request
  flow, the `password` method (§8) and `keyboard-interactive` (RFC 4256), plus
  `_FAILURE`/`_SUCCESS`/`_BANNER` — both roles. The signature is bound to the transport's session id (see
  SPEC.md §2: that binding is the security property). The signature *algorithm*
  comes from the server's `server-sig-algs` when it sent one, which is what
  makes a real `ssh` willing to offer an **RSA** user key at all: an `ssh-rsa`
  blob names no hash, and a client that is not told will not guess. A server's
  `_BANNER` reaches the caller through `userauth.BannerHandler`.
  **Auth orchestration in Go `x/crypto/ssh`'s shape**: the client's
  `authenticateWith` probes with `none`, then tries the caller's methods the
  server lists (several keys in order, retryable methods) through **partial
  success** (multi-factor); the server's `AuthConfig.callbacks` return a
  `Decision` — accept with `Permissions`, reject, or partial success naming
  the next step — with multi-round keyboard-interactive, `no_client_auth` and
  `max_attempts` (6). Live-tested against OpenSSH 10.2 (`AuthenticationMethods`
  both roles) and Go (`PartialSuccessError`). Go's other server hooks:
  `banner_callback`, `pre_auth`, `on_auth` (every verdict), `publickey_verified`,
  and the `source-address` critical option, checked against the peer address the
  caller hands in (`AuthConfig.remote_address`). **`hostbased`** (RFC 4252 §9)
  in both roles, and the client side of the §8 **password change**
  (`password_change`, libssh2's callback shape).
- **Part 3 — connection protocol** (`connection.zig`): channels with real
  RFC 4254 §5.2 window/flow control, `CHANNEL_DATA` / `_EXTENDED_DATA`
  (stderr) / `_EOF` / `_CLOSE`; `"exec"` / `"subsystem"` / `"shell"` /
  `"pty-req"` / `"env"` / `"window-change"` / `"signal"` requests and
  `exit-status` — both roles (the client also records a peer's `exit-signal`; the server never sends one); **several channels per
  connection** (`connection.Connection` client-side, `serveConnection`
  server-side); client **TCP/IP forwarding** both ways (`direct-tcpip`,
  `tcpip-forward` → `forwarded-tcpip`).

Validated with **live interop against real OpenSSH 10.2p1 in both
directions, including authentication and command execution**: our client
authenticates to a spawned real `sshd` with a public key and runs a command
(asserting stdout, stderr and exit status), and a real `ssh` client
authenticates to our server and runs one. Green in Debug and ReleaseFast,
no skips.

- **Model after:** RFC 4253 (Transport) / RFC 4251 (Architecture — wire types)
  / RFC 4252 (Authentication) / RFC 4254 (Connection) / RFC 8731
  (curve25519-sha256) / RFC 8332, 8709, 5656 (host+user key algorithms) /
  RFC 8308 (extension negotiation, `server-sig-algs`).
  Design reference: ringtailsoftware/misshod (MIT) for architecture *shape*
  only — no source copied.
- **Platform:** linux — the transport's default entropy source
  (`transport.Entropy.os`) is a raw `getrandom(2)` loop on the Binary-Packet-Protocol write path, so a non-Linux target fails to
  compile, it does not silently degrade. **Role:** both (client + server). **Concurrency:**
  single_owner — one `Transport` instance owns one connection's
  sequence-number/cipher state; no shared/global state.
- **Deps:** `rsa` (this repo's own module) — for `rsa-sha2-256`/`rsa-sha2-512`
  (RFC 8332) signature verify/sign, as host keys and as user keys; `montint`
  (DH group exchange / group14/16 modexp); `p521` (ecdsa-sha2-nistp521 and
  ecdh-sha2-nistp521); `aes192` (`aes192-ctr`); `keycodec` (the host-key PEM
  block walk and its constant-time base64); `aesgcm` (`aes{128,256}-gcm@openssh.com`
  packets); `p256` and `p384` (ecdsa-sha2-nistp256/384 signing and key load,
  ecdh-sha2-nistp256/384).
- **Crypto:** Zig `std.crypto` — X25519 (KEX; ML-KEM-768 from the `mlkem` module), Ed25519 (signatures),
  P-256/P-384 (signature verification), ChaCha20-Poly1305 / AES-CTR (ciphers; AES-GCM via the `aesgcm` module), SHA-2 /
  HMAC-SHA2-256/512.

## Provenance

Clean-room implementation from RFC 4253 (SSH Transport Layer Protocol),
RFC 4251 (SSH Protocol Architecture — the mpint/string/name-list wire types),
RFC 4252 (Authentication Protocol), RFC 4254 (Connection Protocol) and RFC 8731
(curve25519-sha256 key exchange). The `chacha20-poly1305@openssh.com` cipher
framing and `aes-gcm`-family framing follow the OpenSSH
`PROTOCOL`/`PROTOCOL.chacha20poly1305` notes and RFC 5647 — public
documentation of OpenSSH's own protocol extensions, not OpenSSH source.
Design reference: ringtailsoftware/misshod (MIT) — architecture SHAPE only,
no source copied. Crypto primitives come from Zig `std.crypto` (X25519,
Ed25519, ChaCha20-Poly1305, SHA-2, HMAC, ECDSA verification) plus this repo's own
modules: `rsa` for rsa-sha2 (RFC 8332), `p256` / `p384` / `p521` for ECDH and ECDSA signing. Rekeying follows
RFC 4253 §9, strict KEX the OpenSSH `PROTOCOL` note (§1.9), and
`keyboard-interactive` RFC 4256. No GPL/LGPL source consulted or copied
anywhere in this module.

Committed data: `tools/go_kbdint/go.mod` and `go.sum` are generated by our own
tooling (`go mod tidy`) for an oracle program we wrote (`tools/go_kbdint/main.go`);
Go `golang.org/x/crypto/ssh` (BSD-3-Clause) is fetched by `go run` and run as a
black-box oracle by `zig build interop-ssh` — it is never vendored, linked or
shipped.
## API

```zig
const ssh = @import("ssh");

// ── client: connect → authenticate → run a command ────────────────────────
// The host-key policy is yours. `knownhosts.KnownHosts` answers from
// known_hosts text you read (hashed entries, wildcards, `[host]:port`,
// `@revoked`); `knownhosts.FixedHostKey` pins one key; or write your own
// `{ ctx, verifyFn }` (`HostKeyInfo.key_blob` does NOT outlive the call).
var policy: ssh.knownhosts.KnownHosts = .{ .text = known_hosts_text };
// A server with several host keys: the handshake asks these two first for the
// key types they have on file (`HostKeyVerifier.knownFn`), so it shows one of
// those. A verifier of your own sets `knownFn` too, or it has to know the key
// the default order picks: the ML-DSA hybrids, P-384, P-521, then Ed25519.
var failure: ssh.transport.HostKeyFailure = undefined;
var t = ssh.transport.connect(&reader, &writer, gpa, .{
    .verifier = policy.verifier(),
    .host = "router.example.net", // what the verifier looks up
    .port = 22,
    .failure = &failure, // optional: WHY it was refused
}) catch |err| switch (err) {
    error.HostKeyVerificationFailed, error.UnsupportedAlgorithm => {
        // `failure` distinguishes our own refusal (`.policy = .key_mismatch`,
        // `.unknown_host`, `.revoked`, `.declined`) from the module's
        // (`.algorithm_mismatch`, `.bad_signature`, `.unsupported_algorithm`).
        return report(failure);
    },
    else => return err,
};

// RFC 4252 publickey (requests the ssh-userauth service, then authenticates;
// the signature is bound to t.session_id).
var key: ssh.userauth.AuthKey = undefined; // holds the private key: load it in place, pass a pointer
try ssh.userauth.AuthKey.fromOpenSSH(&key, id_ecdsa_text, null); // `ssh-keygen -t ecdsa -b 384`
try ssh.authenticate(&t, gpa, "alice", &key);
// ...or step-by-step / other methods — and this is the form that can show the
// server's RFC 4252 §5.4 banner, which `authenticate` above has nowhere to put:
// try t.requestService("ssh-userauth", &buf);
// try ssh.userauth.authenticatePublickey(&t, gpa, "alice", &key, .{ .banner = my_banner });
// try ssh.userauth.authenticatePassword(&t, gpa, "alice", secret, .{});

// RFC 4254 exec: one call, stdout + stderr + exit status.
var r = try ssh.exec(&t, gpa, "uname -a", .{});
defer r.deinit(gpa);
std.debug.print("{s} (exit {?d})\n", .{ r.stdout, r.exit_status });

// ...or drive the channel yourself (streaming; this is what a NETCONF /
// RFC 6242 caller wants):
var s = try ssh.openSession(&t, gpa, .{});
defer s.deinit();
try s.subsystem("netconf");
try s.writeData(hello_xml);
while (...) {
    _ = try s.pumpOnce(); // fills s.stdout / s.stderr, keeps the window open
}
try s.close();

// ── several channels on one connection, pty/shell, forwarding ─────────────
var conn = try ssh.connection.Connection.init(&t, gpa);
defer conn.deinit();
const sh = try conn.openSession(.{});
defer sh.deinit();
try sh.requestPty(.{ .term = "xterm-256color", .cols = 120, .rows = 40 });
try sh.setEnv("LANG", "C.UTF-8"); // error.ChannelRequestFailed unless AcceptEnv
try sh.shell();
try sh.writeData("uptime\n");
_ = try sh.pumpOnce(); // sh.stdout fills; other channels' traffic is applied to them
try sh.windowChange(160, 50, 0, 0);
try sh.signal("INT");

// ssh -L: the server connects to db:5432 and relays it over the channel.
const fwd = try conn.openDirectTcpip(.{ .host = "db.internal", .port = 5432 });
defer fwd.deinit();
// ssh -R: the server listens; each connection arrives as a channel.
const port = try conn.requestRemoteForward("127.0.0.1", 0);
const incoming = try conn.acceptForwarded(); // .session, .origin
_ = .{ port, incoming };

// keyboard-interactive (PAM / 2FA servers): answer each challenge round.
// try ssh.userauth.authenticateKeyboardInteractive(&t, gpa, "alice",
//     .{ .ctx = &my_prompter, .respondFn = MyPrompter.respond }, .{});

// ...or let the module pick, the way Go's `ClientConfig.Auth` and OpenSSH's
// PreferredAuthentications do: a `none` probe, then the first of YOUR methods
// the server lists, several keys in order, on through partial successes
// (`AuthenticationMethods publickey,keyboard-interactive`) to SUCCESS.
// Requests the ssh-userauth service itself (`.request_service = false` if
// you already did).
const otp: ssh.userauth.ClientMethod = .{ .keyboard_interactive = .{ .ctx = &my_prompter, .respondFn = MyPrompter.respond } };
var progress: ssh.userauth.AuthProgress = .{}; // optional: how far it got
try ssh.userauth.authenticateWith(&t, gpa, "alice", &.{
    .{ .publickey = &.{ &work_key, &personal_key } },
    .{ .retryable = .{ .method = &otp, .max_tries = 3 } }, // a mistyped code may be retried
    .{ .password_prompt = .{ .ctx = &tty, .promptFn = Tty.askPassword } },
}, .{ .banner = my_banner, .progress = &progress });

// ── server: accept → authenticate → serve session channels ────────────────
fn authorizedKey(ctx: *anyopaque, user: []const u8, algorithm: []const u8, key_blob: []const u8) bool {
    // caller's own authorized_keys policy, over caller's own state.
    const self: *Server = @ptrCast(@alignCast(ctx));
    _ = algorithm;
    return std.mem.eql(u8, user, "alice") and std.mem.eql(u8, key_blob, self.alice_blob);
}

fn runCommand(
    ctx: *anyopaque,
    a: std.mem.Allocator,
    user: []const u8,
    command: []const u8,
    stdin: []const u8,
    stdout: *std.ArrayList(u8),
    stderr: *std.ArrayList(u8),
) ssh.connection.CommandError!u32 {
    _ = ctx;
    _ = stdin;
    try stdout.print(a, "hello {s}, you asked for {s}\n", .{ user, command });
    _ = stderr;
    return 0; // exit status
}

var host_key: ssh.server.HostKey = undefined; // holds the private key: load it in place
try ssh.server.HostKey.fromOpenSSH(&host_key, openssh_key_v1_text, null);
// Once at start, for a key put together by other means: do both halves belong together? (A key or signature
// generation each; `accept` itself only compares what is stored.)
try host_key.check();
var st = try ssh.server.accept(&reader, &writer, gpa, .{
    .host_keys = &.{host_key},
    // RFC 8308 `server-sig-algs`, sent to any client that offered `ext-info-c`.
    // Defaults to every algorithm `serveUserauth` can verify; narrow it (never
    // widen it) if `authorized_key` below refuses some of them — advertising a
    // name that hook then rejects leaves a client with nothing to fall back to.
    .server_sig_algs = &.{ "ecdsa-sha2-nistp384", "ssh-ed25519", "rsa-sha2-512" },
});

var why: ssh.userauth.AuthFailure = undefined; // optional: what to log
const auth = try ssh.userauth.serveUserauth(&st, gpa, .{
    .authorized_key = .{ .ctx = &server_state, .checkFn = authorizedKey },
    .failure = &why,
});
// One session channel, then return:
try ssh.connection.serveSession(&st, gpa, .{
    .user = auth.user(),
    .exec = .{ .ctx = &server_state, .runFn = runCommand },
});
// ...or every channel the client opens (up to `.max_sessions` at once) until
// it disconnects; `runInfoFn` handlers also see the request kind, the pty the
// client asked for and the `accept_env`-filtered environment:
// try ssh.connection.serveConnection(&st, gpa, .{
//     .user = auth.user(),
//     .exec = handler, .shell = handler,
//     .accept_env = &.{ "LANG", "LC_*" },
// });
// Keyboard-interactive server side: `AuthConfig.keyboard_interactive` with
// prompts and a check callback.

// ── server: two-step login with permissions (Go `PartialSuccessError`) ────
// `AuthConfig.callbacks` return a `Decision`: `.reject`, `.{ .accept =
// permissions }`, or `.{ .partial = &next }` — "right, now also one of
// `next`'s methods" (the client is told partial success, RFC 4252 §5.1).
const Policy = struct {
    second: ssh.userauth.AuthCallbacks,
    opts: [1]ssh.userauth.Permissions.Option = .{.{ .name = "force-command", .value = "backup.sh" }},

    fn key(ctx: *anyopaque, req: *const ssh.userauth.AuthRequest, _: []const u8, blob: []const u8) ssh.userauth.Decision {
        const self: *@This() = @ptrCast(@alignCast(ctx));
        if (!isAuthorized(req.user, blob)) return .reject;
        return .{ .partial = &self.second };
    }
    fn otp(ctx: *anyopaque, _: *const ssh.userauth.AuthRequest, p: *ssh.userauth.KbdPrompter) ssh.userauth.Decision {
        const self: *@This() = @ptrCast(@alignCast(ctx));
        var a: [1][]const u8 = undefined; // as many rounds as you like
        if (!p.challenge("", "", &.{.{ .text = "Code: ", .echo = true }}, &a)) return .reject;
        if (!totpValid(a[0])) return .reject;
        return .{ .accept = .{ .critical_options = &self.opts } };
    }
};
var policy: Policy = .{ .second = .{ .keyboard_interactive = .{ .ctx = &policy, .decideFn = Policy.otp } } };
const auth2 = try ssh.userauth.serveUserauth(&st, gpa, .{
    .callbacks = .{ .publickey = .{ .ctx = &policy, .decideFn = Policy.key } },
    .max_attempts = 6, // the default (OpenSSH MaxAuthTries); the first `none` probe is free
    // .max_free_pk_queries = 6, the default: six refused publickey queries (an agent
    // trying its keys) cost no attempt (OpenSSH `max-pk-ok`).
});
// auth2.completed = {publickey}, auth2.method = .keyboard_interactive.
// `ServeConfig.fromAuth` fills in BOTH the user and the permissions (setting
// only `.user` would silently drop them); handlers see the permissions in
// `RequestInfo.permissions`:
try ssh.connection.serveConnection(&st, gpa, .fromAuth(&auth2, .{ .exec = handler }));
// Use `callbacks` OR the yes/no hook fields (`authorized_key`, `password`,
// `keyboard_interactive`), never both: a hook-enabled method is active in the
// first step and would let a client skip the chain — `error.InvalidAuthConfig`.
// A keyboard-interactive callback must complete at least one `challenge`
// round before `.accept`/`.partial` counts.
// `.no_client_auth = true` (+ optional `.no_client_auth_callback`) admits a
// `none` request: Go's NoClientAuth.

// ── server: Go's other hooks, and the peer address ─────────────────────────
// const auth3 = try ssh.userauth.serveUserauth(&st, gpa, .{
//     .callbacks = .{ .publickey = .{ .ctx = &policy, .decideFn = Policy.key } },
//     .remote_address = peer_address, // what `accept` gave you; Go's RemoteAddr
//     .banner_callback = .{ .ctx = &me, .bannerFn = bannerFor },  // once, user known
//     .on_auth = .{ .ctx = &me, .onFn = logVerdict },  // successes too
//     .publickey_verified = .{ .ctx = &me, .decideFn = afterSignature },
// });
// A grant with `.{ .name = "source-address", .value = "10.0.0.0/8,192.0.2.7" }`
// among its critical options logs in only from those addresses (Go, OpenSSH).
// Hostbased: `AuthConfig.hostbased` (server) and
// `ClientMethod{ .hostbased = .{ .key = &host_key, .client_host = "me.example.", .client_user = "alice" } }`.
```

Top-level shortcuts: `ssh.authenticate` (client publickey auth),
`ssh.openSession` (= `ssh.connection.Session.open`), `ssh.exec`
(= `ssh.connection.exec`). Namespaces: `ssh.transport`, `ssh.server`,
`ssh.userauth`, `ssh.connection`, `ssh.messages`.

Algorithm preferences are per connection, like Go's `ssh.Config`:

```zig
var t = ssh.transport.Transport.init(&sr.interface, &sw.interface);
t.algorithms = .{
    .kex = &.{ "curve25519-sha256", "diffie-hellman-group16-sha512" },
    .ciphers = &.{ "aes256-gcm@openssh.com", "chacha20-poly1305@openssh.com" },
};
try t.clientHandshake(gpa, policy);
// server: ssh.server.ServerConfig{ .host_keys = keys, .algorithms = .{ ... } }
```

Unset fields keep the defaults; a name outside `transport.supported_*_algorithms`,
an empty list or a duplicate is `error.UnsupportedAlgorithm` before anything is sent.

See `src/transport.zig` for the full client transport API (algorithm
name-list constants, `Algorithms`, `KexInit`, `exchangeVersions`, `Packet`/`CipherState`/
`readPacket`/`writePacket`, `HostKeyVerifier`/`HostKeyInfo`/`HostKeyVerdict`/
`HostKeyPolicy`/`HostKeyFailure`, `NegotiatedAlgorithms`, `Transport`/`connect`),
`src/server.zig` for the server transport API (`HostKey`, `ServerConfig`,
`serverHandshake`/`accept`), `src/userauth.zig` and `src/connection.zig` for
parts 2 and 3, and `SPEC.md` for the design/threat notes and what is
deferred.

## Not provided

SFTP (that is [`sftp`](../sftp/README.md), over `Session.subsystem`), compression, X11 forwarding, agent
forwarding and TCP/IP forwarding on the server side (the
server never opens or listens on sockets; the client forwards an agent, `agent.relay`), an ssh-agent
server of our own, serving a password change (the client answers one), legacy
algorithms (`ssh-rsa`/SHA-1, CBC, HMAC-SHA1), and a server that streams a handler's stdin/stdout (a served
`"shell"` is batch input to output). Requests for them are answered `SSH_MSG_CHANNEL_FAILURE` /
`SSH_MSG_CHANNEL_OPEN_FAILURE` / `SSH_MSG_REQUEST_FAILURE`, never mishandled. SPEC.md has the reasons
(*What is deliberately not done*) and the planned items (*Roadmap*).

## Tests

`zig build test-ssh` — **all passing, Debug and ReleaseFast, no skips** with
OpenSSH installed:

- wire-codec round-trips and `Cursor` bounds tests (oversize/off-by-one/
  truncated lengths are typed errors, never panics);
- transport KAT/self-consistency (KEXINIT, KDF, every cipher, tamper
  detection, RFC 3526 primes, degenerate DH values);
- `HostKey.fromOpenSSH` fixtures checked against `ssh-keygen`'s `.pub` blob;
- userauth unit tests (`signedBlob` field order, session-id sensitivity, the
  algorithm↔key-blob-type pairing, crafted-wire oversize rejection);
- **full-stack loopback self-interop** — our client ↔ our server over a real
  socket: KEX → publickey userauth → channel open → exec → stdout/stderr/
  exit-status → close, incl. 100 KB of output through a 16 KB window so the
  flow control really blocks;
- **reject-teeth with positive controls** — wrong session id, unauthorized
  key, channel-open before auth, request after close, window overrun, unknown
  channel type;
- **live interop against real OpenSSH 10.2p1 both directions, incl. publickey
  auth and `exec`** (skipped if `sshd`/`ssh`/`ssh-keygen` are absent).
