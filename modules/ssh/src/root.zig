// SPDX-License-Identifier: MIT

//! ssh — a complete SSH-2.0 client AND server: transport (RFC 4253), user
//! authentication (RFC 4252) and the connection protocol (RFC 4254), i.e.
//! everything needed to run a remote command over SSH.
//!
//! Part 1 — transport (`transport.zig` client, `server.zig` server): version
//! exchange, KEXINIT negotiation, mlkem768x25519 / curve25519-sha256 (RFC
//! 8731) / diffie-hellman-group14|16 key exchange, the Binary Packet
//! Protocol, `chacha20-poly1305@openssh.com` / `aes256-ctr`+`hmac-sha2-256` /
//! `aes{128,256}-gcm@openssh.com` ciphers, and host-key verify (client) /
//! signing (server) for ssh-ed25519, rsa-sha2-256/512 (via the `rsa` module)
//! and ecdsa-sha2-nistp256, plus RFC 8308 extension negotiation
//! (`ext-info-c`/`ext-info-s` and SSH_MSG_EXT_INFO carrying
//! `server-sig-algs`) in both roles. `Transport.negotiated`
//! (`transport.NegotiatedAlgorithms`) exposes the negotiated KEX/host-key/
//! cipher/MAC/compression wire names once a handshake completes, client and
//! server side — diagnostics parity with `ssh -v`'s negotiation banner, which
//! this module otherwise has no way to reproduce. Compression negotiation
//! (RFC 4253 §7.1) is enforced — a peer offering no overlap with `["none"]`
//! is refused — even though `compression_algorithms` never offers anything
//! but `"none"` itself.
//!
//! Part 2 — userauth (`userauth.zig`): the `publickey` method (RFC 4252 §7,
//! including the two-phase query → SSH_MSG_USERAUTH_PK_OK → signed-request
//! flow, with the signature bound to the transport's session id) and the
//! `password` method (§8), both roles.
//!
//! Part 3 — connection protocol (`connection.zig`): `"session"` channels with
//! RFC 4254 §5.2 window/flow control, CHANNEL_DATA/_EXTENDED_DATA(stderr)/
//! _EOF/_CLOSE, and the `"exec"` / `"subsystem"` requests plus §6.10
//! `exit-status` — surfaced as `exec(...)` below.
//!
//! The RFC 4251 §5 wire helpers and the bounded `Cursor` every message parser
//! decodes with are in `messages.zig`; the server reuses the client's packet
//! codec / `KexInit` / `deriveKeys` / `Transport` rather than duplicating the
//! protocol logic. Validated against live OpenSSH 10.2p1 both ways (our
//! client ↔ real `sshd`, incl. publickey auth + remote command execution;
//! real `ssh` client ↔ our server, same).
//!
//! Provenance: clean-room from RFC 4253/4251/4252/4254/8731; design reference
//! ringtailsoftware/misshod (MIT) for architecture SHAPE only — no source
//! copied. Crypto via Zig `std.crypto` (X25519, Ed25519, ChaCha20-Poly1305,
//! P-256, SHA-2, HMAC) plus this repo's `rsa` module for rsa-sha2. See
//! `NOTICE` / `README.md` / `SPEC.md`.

const std = @import("std");

pub const transport = @import("transport.zig");
pub const messages = @import("messages.zig");
pub const server = @import("server.zig");
pub const userauth = @import("userauth.zig");
pub const connection = @import("connection.zig");
/// Public keys as values: parse/verify/fingerprint a wire blob, read and
/// write `authorized_keys` lines (Go's `ParsePublicKey`, `ParseAuthorizedKey`,
/// `MarshalAuthorizedKey`, `FingerprintSHA256`).
pub const keys = @import("keys.zig");
/// OpenSSH `known_hosts` lookup, hashing and writing, plus ready-made
/// `HostKeyVerifier`s (`KnownHosts`, `FixedHostKey`) — Go's `knownhosts`.
pub const knownhosts = @import("knownhosts.zig");
/// `ssh-mldsa44-ed25519`, the ML-DSA-44 + Ed25519 composite signature
/// (raw sign/verify and the seed-held key pair `HostKey.mldsa44_ed25519`
/// carries).
pub const mldsa_ed25519 = @import("mldsa_ed25519.zig");
/// `ssh-mldsa87-p384`, the ML-DSA-87 + ECDSA P-384 composite signature
/// (`HostKey.mldsa87_p384`).
pub const mldsa_p384 = @import("mldsa_p384.zig");
pub const certs = @import("certs.zig");
pub const agent = @import("agent.zig");
/// The server's connection protocol in Go `x/crypto/ssh`'s shape: channels
/// and requests handed to the application as a stream of events
/// (`newServerConn`, `ServerConn.next`, `NewChannel.accept`/`reject`,
/// `Request.reply`, `Channel.read`/`write`).
pub const serverconn = @import("serverconn.zig");
/// RFC 4462 `gssapi-with-mic`: the caller-supplied GSS-API seam
/// (`userauth.ClientMethod.gssapi_with_mic`, `userauth.AuthConfig.gssapi`).
pub const gssapi = @import("gssapi.zig");

pub const meta = .{
    // The module catalog's one-line entry. This IS the source of truth:
    // README.md's table is rendered from it by `zig build gen-catalog`.
    .doc = "SSH-2.0 (RFC 4253) **client + server** — KEX incl. ML-KEM-768 hybrid, rekeying + strict KEX, userauth (publickey/password/keyboard-interactive/hostbased/gssapi-with-mic, certificates, ssh-agent), multiplexed channels (exec/subsystem/shell/pty/env/signal), TCP/IP and Unix-socket forwarding, a Go-shaped server API, legacy algorithms as opt-ins; vs OpenSSH- and Go-validated. **Linux-only**",
    // The catalog's Platform cell. Prose, because it carries nuance the
    // `platform` enum below cannot -- "any (packer: linux)", "amd64 asm +
    // portable fallback". Rendered by `gen-catalog` alongside `doc`.
    .platform_note = "linux",
    // `transport.Entropy.os` (the default entropy source) is a raw
    // `getrandom(2)` loop that `@compileError`s on any non-Linux target, and
    // it is on the core Binary-Packet-Protocol write path — so the whole module is Linux-only,
    // not just an optional corner. (One of CONVENTIONS §2's two deliberate
    // hand-rolled-entropy exceptions, alongside `bulletproofs`.)
    .targets = .{.linux64},
    .platform = .linux,
    .role = .both,
    // One Transport instance = one caller-owned connection with its own
    // sequence-number/cipher state; nothing shared/global.
    .concurrency = .single_owner,
    .model_after = "RFC 4253/4251/4252/4254 + RFC 8731 (curve25519-sha256) + RFC 8332/8709/5656 + draft-ietf-sshm-composite-sigs (host+user key algorithms) + RFC 8308 (ext-info / server-sig-algs); design ref ringtailsoftware/misshod (MIT) shape only, no source copied",
    .deps = .{ "rsa", "montint", "aes192", "p256", "p384", "p521", "keycodec", "aesgcm", "mlkem", "netaddr", "des" }, // p256, p384: ECDH and the secret work of ECDSA host keys (std's can branch on the scalar); des: the legacy 3des-cbc opt-in (insecure_encryption_algorithms); netaddr: the `source-address` critical option's address and CIDR matching; mlkem: ML-KEM-768 of mlkem768x25519-sha256; keycodec: the host-key PEM block walk and its constant-time base64; aesgcm: aes{128,256}-gcm@openssh.com packets (std AES-GCM is 2.6x slower on Zig 0.17, #36256)
};

// ── top-level entry points (the three names parts 2 and 3 grew into) ───────

/// RFC 4252 §7 `publickey` authentication, client side: request the
/// `ssh-userauth` service and authenticate as `user` with `key`, binding the
/// signature to this transport's session id. See `userauth.zig` for the
/// per-step API (`authenticatePublickey`, `authenticatePassword`) and the
/// server side (`serveUserauth`).
///
///     try ssh.authenticate(&t, gpa, user, key);
pub const authenticate = userauth.authenticate;

/// Open an RFC 4254 §6.1 `"session"` channel on an authenticated transport
/// (SSH_MSG_CHANNEL_OPEN + window/flow-control bookkeeping), returning a
/// `connection.Session`.
///
///     var s = try ssh.openSession(&t, gpa, .{});
///     defer s.deinit();
pub const openSession = connection.Session.open;

/// Run a remote command over a fresh session channel (RFC 4254 §6.5 `"exec"`)
/// and collect stdout/stderr plus the §6.10 exit status.
///
///     var r = try ssh.exec(&t, gpa, "uname -a", .{});
///     defer r.deinit(gpa);
pub const exec = connection.exec;

// ── dark-tests aggregator (CONVENTIONS.md SS6 step 3) ───────────────────────
//
// A bare `pub const x = @import("x.zig")` re-export does NOT pull `x`'s
// tests into the test binary on its own — every submodule must be named
// here too.
test {
    _ = transport;
    _ = messages;
    _ = server;
    _ = userauth;
    _ = connection;
    _ = keys;
    _ = knownhosts;
    _ = mldsa_ed25519;
    _ = mldsa_p384;
    _ = certs;
    _ = agent;
    _ = serverconn;
    _ = gssapi;
    _ = @import("interop_test.zig");
    _ = @import("stackprobe_test.zig");
    _ = @import("stackprobe2_test.zig");
    _ = @import("fuzz_test.zig");
}

test "meta.deps names the rsa module (rsa-sha2 host-key verification)" {
    try std.testing.expectEqualStrings("rsa", meta.deps[0]);
}
