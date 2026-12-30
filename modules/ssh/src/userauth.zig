// SPDX-License-Identifier: MIT

//! SSH-2.0 user authentication (RFC 4252) — part 2 of this module, layered
//! directly on the part-1 transport (`transport.Transport`): every message
//! here travels as an ordinary encrypted binary packet through
//! `Transport.sendPacket`/`recvPacket`, so this file contains no framing,
//! no cipher and no KEX code.
//!
//! Implemented, both roles:
//!   - the `ssh-userauth` service handshake (SSH_MSG_SERVICE_REQUEST →
//!     SSH_MSG_SERVICE_ACCEPT; the server half already lives at the end of
//!     `server.serverHandshake`, the client half is `Transport.requestService`),
//!   - the `publickey` method (§7) including the two-phase
//!     query→SSH_MSG_USERAUTH_PK_OK→signed-request flow,
//!   - the `password` method (§8); the password-change sub-protocol on the
//!     client side only (`PasswordChanger`, libssh2's shape — `sshd` and Go's
//!     server refuse a change request, and so does `serveUserauth`),
//!   - the `hostbased` method (§9), both roles,
//!   - the `keyboard-interactive` method (RFC 4256): any number of
//!     challenge rounds in both roles (server: `KbdCallback` +
//!     `KbdPrompter`; the fixed one-round `KbdInteractiveCheck` stays),
//!   - SSH_MSG_USERAUTH_FAILURE / _SUCCESS / _BANNER (the banner reaching the
//!     caller through `BannerHandler`, not dropped),
//!   - auth orchestration in Go `x/crypto/ssh`'s shape: client
//!     `authenticateWith` (the `none` probe, the server's method list, the
//!     caller's method order, several keys, partial success, retryable
//!     methods); server `AuthConfig.callbacks` returning a `Decision`
//!     (accept with `Permissions`, reject, or partial success naming the
//!     next step's callbacks), `no_client_auth`, `max_attempts` = 6 with the
//!     first `none` free, and the `max_auth_requests` backstop.
//!
//! RFC 8308 is what decides which signature algorithm a `publickey` request
//! names. The transport layer records the server's `server-sig-algs` on
//! `Transport.server_sig_algs`; `rsaHashFor` below turns that into the
//! algorithm this key signs with, which matters for exactly one key type —
//! an `ssh-rsa` blob names no hash, so `rsa-sha2-256` and `rsa-sha2-512` are
//! both valid for it and a peer has to say which it will take.
//!
//! **The load-bearing security property is the session-id binding.** The
//! `publickey` signature (§7) is computed over
//!
//!     string    session identifier      <- transport.Transport.session_id
//!     byte      SSH_MSG_USERAUTH_REQUEST (50)
//!     string    user name
//!     string    service name
//!     string    "publickey"
//!     boolean   TRUE
//!     string    public key algorithm name
//!     string    public key blob
//!
//! and nothing else (`signedBlob` below is the single encoder both roles use,
//! so client and server cannot drift). The session identifier is the exchange
//! hash `H` of the connection's first KEX — unique per connection and
//! unforgeable by a third party — so a signature captured on one connection
//! cannot be replayed onto another. A verifier that omitted it, or a signer
//! that used a value not tied to its own transport, would produce a
//! replayable credential; `serveUserauth` therefore always takes the session
//! id from *its own* `Transport`, never from anything on the wire.
//!
//! Key algorithms: whatever `server.HostKey` can sign/`transport.
//! verifySignature` can verify — `ssh-ed25519` (RFC 8709), `rsa-sha2-256` /
//! `rsa-sha2-512` (RFC 8332, key blob typed `ssh-rsa`) and
//! `ecdsa-sha2-nistp256` (RFC 5656).
//!
//! Server hooks in Go's shape besides the deciding callbacks: a
//! per-connection banner (`BannerCallback`), an authentication log of every
//! verdict (`AuthLogHandler`), a second look at a verified key
//! (`VerifiedPublickeyCallback`), a pre-authentication hook
//! (`PreAuthHandler`), and the `source-address` critical option, checked
//! against the peer address the caller hands in (`AuthConfig.remote_address`).
//!
//! Not here (SPEC.md): agent forwarding and certificate
//! (`*-cert-v01@openssh.com`) key types.

const std = @import("std");
const transport = @import("transport.zig");
const messages = @import("messages.zig");
const burn = @import("burn.zig");
const server_mod = @import("server.zig");
const certs = @import("certs.zig");
const gssapi = @import("gssapi.zig");
const keys_mod = @import("keys.zig");
const netaddr = @import("netaddr");
/// Test-only (`build.zig`'s `test_deps`, never `deps`): the fuzz corpus seed
/// helpers, in the format `std.testing.Smith` actually reads.
const testkit = @import("testkit");

const Cursor = messages.Cursor;

/// A client authentication key. Deliberately the same union as the server's
/// host key (`server.HostKey`): the wire formats an SSH implementation needs
/// for "a public key blob + a signature made by it" are identical whether the
/// key authenticates a host during KEX or a user during RFC 4252, so
/// `publicBlob`/`sign`/`algorithmName`/`fromOpenSSH` are reused verbatim
/// rather than mirrored. Load one with `AuthKey.fromOpenSSH(id_ed25519_text,
/// null)`.
pub const AuthKey = server_mod.HostKey;

/// The service userauth authenticates *for* (RFC 4252 §5) — always the
/// connection protocol in practice, and the only value this module accepts.
pub const connection_service = "ssh-connection";

/// Bounds on peer-supplied strings. RFC 4252 sets no limits; these are DoS
/// guards, all far above anything a real deployment uses.
pub const max_user_len = 255;
pub const max_service_len = 64;
pub const max_password_len = 1024;
/// A `hostbased` client host name (§9: an FQDN; DNS caps one at 253).
pub const max_host_len = 255;
/// 12 KiB holds any plain key blob this module can verify (an rsa-4096 blob is
/// ~535 bytes, `ssh-mldsa87-p384` 2717) and an OpenSSH certificate of one
/// (a `ssh-mldsa87-p384` key certified by such a CA is about 10.3 KiB), while
/// a request with that and the longest signature still fits one packet
/// (`transport.max_large_payload`).
pub const max_key_blob_len = 12 * 1024;
/// A `ssh-mldsa87-p384` signature blob is at most 4757 bytes, an rsa-8192 one 1044.
pub const max_signature_len = 5 * 1024;
/// The longest banner a client accepts (SSH_MSG_USERAUTH_BANNER, §5.4).
pub const max_banner_len = 8 * 1024;
/// The longest banner `serveUserauth` sends (`AuthConfig.banner`): what one
/// `transport.writePacket` packet carries under every cipher
/// (`transport.max_write_payload`) less the message's own 9 bytes (type and
/// two string lengths; the language tag is empty). Below `max_banner_len`, so
/// whatever this server sends, a client of this module accepts. OpenSSH and
/// Go send any banner one packet holds (sshd reads a banner file of up to
/// 1 MiB, Go checks no length); this module's packet frame is 8 KiB.
pub const max_sent_banner_len = transport.max_write_payload - 9;

pub const UserauthError = transport.TransportError || error{
    /// The peer rejected every credential we offered (client), or the peer
    /// exhausted `AuthConfig.max_attempts` (server).
    AuthenticationFailed,
    /// The peer asked for a method this module does not implement.
    UnsupportedAuthMethod,
    /// A peer-supplied user/service/key/signature string exceeded the
    /// corresponding `max_*_len` bound above.
    NameTooLong,
    /// The caller's own configuration cannot work: a server with no method
    /// enabled (and `no_client_auth` off), one method configured through both
    /// its `AuthConfig` field and `AuthConfig.callbacks`, a partial success
    /// that leaves no method to continue with, a `ClientMethod.retryable`
    /// wrapping another `retryable`, a `KbdPrompter.challenge` asked with
    /// more prompts than `max_kbd_prompts` or a mismatched `answers` length,
    /// or a `hostbased` key that cannot sign (put together by hand).
    InvalidAuthConfig,
};

/// The RFC 4252 methods this module speaks, by their wire names
/// (`wireName`). `none` (§5.2) is the probe a client opens with; a server
/// accepts it only under `AuthConfig.no_client_auth`.
pub const AuthMethod = enum {
    publickey,
    password,
    keyboard_interactive,
    none,
    /// RFC 4252 §9: the client HOST's key vouches for its user.
    hostbased,
    /// RFC 4462 §3 through a caller-supplied GSS-API (`gssapi.zig`). A
    /// client uses it only with `ClientMethod.gssapi_with_mic`, a server
    /// offers it only with `AuthConfig.gssapi`.
    gssapi_with_mic,

    pub fn wireName(m: AuthMethod) []const u8 {
        return switch (m) {
            .publickey => "publickey",
            .password => "password",
            .keyboard_interactive => "keyboard-interactive",
            .none => "none",
            .hostbased => "hostbased",
            .gssapi_with_mic => "gssapi-with-mic",
        };
    }

    /// `null` for a name this module does not implement.
    pub fn fromWire(name: []const u8) ?AuthMethod {
        inline for (comptime std.enums.values(AuthMethod)) |m| {
            if (std.mem.eql(u8, name, comptime m.wireName())) return m;
        }
        return null;
    }
};

/// A set of methods: the "authentications that can continue" of an
/// SSH_MSG_USERAUTH_FAILURE (§5.1), the methods a server has accepted as a
/// partial success, the methods a client has tried.
pub const MethodSet = std.EnumSet(AuthMethod);

/// Decode an RFC 4252 §5.1 name-list into the methods this module knows.
/// Names it does not implement are dropped — a client cannot use them, and a
/// set has no room for an unbounded peer string.
pub fn parseMethodList(list: []const u8) MethodSet {
    var set: MethodSet = .empty;
    var it = std.mem.splitScalar(u8, list, ',');
    while (it.next()) |name| {
        if (AuthMethod.fromWire(name)) |m| set.insert(m);
    }
    return set;
}

/// How many bytes of scratch a userauth exchange reads a packet into. Big
/// enough for an rsa-4096 key blob + signature several times over.
const scratch_len = 64 * 1024;

fn msgType(p: transport.Packet) u8 {
    return if (p.payload.len == 0) 0 else p.payload[0];
}

/// The connection's session id, borrowed from the transport itself.
///
/// Note the `|*s|` capture: `SessionId.slice()` returns a slice into the
/// `SessionId` value, so capturing the optional *by value* here would hand
/// back a pointer into a dead stack temporary. The whole security property
/// of this file rides on this slice being the transport's real exchange
/// hash, so it must borrow, never copy.
fn sessionId(t: *const transport.Transport) UserauthError![]const u8 {
    if (t.session_id) |*s| return s.slice();
    return error.ProtocolError;
}

// ── the signed blob (RFC 4252 §7) ──────────────────────────────────────────

/// Encode the exact byte string an RFC 4252 §7 `publickey` signature is made
/// over. **One encoder, used by both the signer (client) and the verifier
/// (server)** — the whole point being that the two cannot disagree about
/// what was signed. See the module doc comment for the field list and why
/// `session_id` leads it.
// secret-api-ok: encodes public protocol fields (session id, user, algorithm name, PUBLIC key blob).
pub fn signedBlob(
    w: *std.Io.Writer,
    session_id: []const u8,
    user: []const u8,
    service: []const u8,
    algorithm: []const u8,
    key_blob: []const u8,
) std.Io.Writer.Error!void {
    try messages.writeString(w, session_id);
    try w.writeByte(@backingInt(messages.MessageType.SSH_MSG_USERAUTH_REQUEST));
    try messages.writeString(w, user);
    try messages.writeString(w, service);
    try messages.writeString(w, "publickey");
    try w.writeByte(1); // boolean TRUE — "this request carries a signature"
    try messages.writeString(w, algorithm);
    try messages.writeString(w, key_blob);
}

/// The byte string an RFC 4252 §9 `hostbased` signature is made over — the
/// request itself up to the signature, behind the session id:
///
///     string    session identifier
///     byte      SSH_MSG_USERAUTH_REQUEST (50)
///     string    user name
///     string    service name
///     string    "hostbased"
///     string    public key algorithm for host key
///     string    public host key (blob)
///     string    client host name (as sent: OpenSSH's trailing '.' included)
///     string    user name on the client host
///
/// One encoder for the signer (client) and the verifier (server), as
/// `signedBlob` is for `publickey`.
// secret-api-ok: encodes public protocol fields (session id, names, the host's PUBLIC key blob).
pub fn signedBlobHostbased(
    w: *std.Io.Writer,
    session_id: []const u8,
    user: []const u8,
    service: []const u8,
    algorithm: []const u8,
    key_blob: []const u8,
    client_host: []const u8,
    client_user: []const u8,
) std.Io.Writer.Error!void {
    try messages.writeString(w, session_id);
    try w.writeByte(@backingInt(messages.MessageType.SSH_MSG_USERAUTH_REQUEST));
    try messages.writeString(w, user);
    try messages.writeString(w, service);
    try messages.writeString(w, "hostbased");
    try messages.writeString(w, algorithm);
    try messages.writeString(w, key_blob);
    try messages.writeString(w, client_host);
    try messages.writeString(w, client_user);
}

// ── client side ────────────────────────────────────────────────────────────

/// Caller seam for SSH_MSG_USERAUTH_BANNER (RFC 4252 §5.4): the server's
/// message to a human, sent before authentication concludes. Real `ssh`
/// prints it; this module used to validate it and drop it on the floor, with
/// no way for a caller to get at it at all.
///
/// ⚠ `message` and `language` are borrowed for the duration of the call —
/// they point into the packet scratch buffer the next packet reuses. §5.4
/// also warns that the text is attacker-controlled: it "may contain control
/// character sequences", so a handler that writes it to a terminal should
/// filter it (`ssh` does).
///
/// `ctx` is the caller's own state, handed back untouched — same idiom as
/// `AuthorizedKeyCheck` and `transport.HostKeyVerifier`; leave it at
/// `transport.no_context` for a stateless handler.
pub const BannerHandler = struct {
    ctx: *anyopaque = transport.no_context,
    showFn: *const fn (ctx: *anyopaque, message: []const u8, language: []const u8) void,

    pub fn show(self: BannerHandler, message: []const u8, language: []const u8) void {
        self.showFn(self.ctx, message, language);
    }
};

/// Client-side `password` options. The §8 method has no `probe_first`
/// equivalent and authenticates for `ssh-connection` unconditionally.
pub const PasswordOptions = struct {
    /// Where to deliver an SSH_MSG_USERAUTH_BANNER; `null` discards it.
    banner: ?BannerHandler = null,
    /// Answers SSH_MSG_USERAUTH_PASSWD_CHANGEREQ (§8); `null` keeps the
    /// method failing with `error.UnsupportedAuthMethod` on one.
    password_change: ?PasswordChanger = null,
};

/// Asks the caller for a NEW password when the server answers a `password`
/// request with SSH_MSG_USERAUTH_PASSWD_CHANGEREQ (RFC 4252 §8: the old one
/// has expired) — the shape of libssh2's `passwd_change_cb`; OpenSSH's `ssh`
/// prompts the user at the same point. `newFn` writes the new password into
/// `buf` (`max_password_len` bytes, owned and scrubbed by this module) and
/// returns its length, or `null` to give up (nothing is sent; the method
/// counts as declined). `prompt` and `language` are the server's, borrowed
/// for the call; `prompt` is attacker-controlled text like a banner.
///
/// The client then sends the change request (`boolean TRUE`, the old
/// password, the new one). The server answers SUCCESS, FAILURE (with or
/// without partial success: changed, more methods needed), or another
/// CHANGEREQ when it does not accept the new password — `newFn` is asked
/// again then, at most `max_password_changes` times.
pub const PasswordChanger = struct {
    ctx: *anyopaque = transport.no_context,
    newFn: *const fn (ctx: *anyopaque, user: []const u8, prompt: []const u8, language: []const u8, buf: []u8) ?usize,
};

/// How many SSH_MSG_USERAUTH_PASSWD_CHANGEREQs one `password` request
/// answers before the client gives up (`error.ProtocolError`): a server that
/// keeps refusing every new password is not converging.
pub const max_password_changes = 8;

/// Client-side `publickey` options.
pub const PublickeyOptions = struct {
    /// Service to authenticate for (RFC 4252 §5). Only `ssh-connection` is
    /// meaningful; exposed for completeness.
    service: []const u8 = connection_service,
    /// Where to deliver an SSH_MSG_USERAUTH_BANNER. `null` keeps the old
    /// behavior: the banner is still bounds-checked, then discarded.
    banner: ?BannerHandler = null,
    /// Do the RFC 4252 §7 two-phase flow: first a signature-less *query*
    /// request, and only after SSH_MSG_USERAUTH_PK_OK the real signed one.
    /// This is what OpenSSH does (it avoids computing a signature — and
    /// touching an agent/HSM — for a key the server will not accept), and it
    /// is what the server side here supports. Set false to send the signed
    /// request straight away (also legal per §7, one round trip cheaper).
    probe_first: bool = true,
};

/// Client: authenticate as `user` with `key` using RFC 4252 §7 `publickey`.
///
/// Preconditions: `t` has completed its transport handshake (so
/// `t.session_id` is set) and the `ssh-userauth` service has been accepted —
/// call `transport.Transport.requestService("ssh-userauth", buf)` first, or
/// use `authenticate` below, which does both.
///
/// Returns normally on SSH_MSG_USERAUTH_SUCCESS; `error.AuthenticationFailed`
/// on SSH_MSG_USERAUTH_FAILURE. SSH_MSG_USERAUTH_BANNER (§5.4) goes to
/// `opts.banner` if the caller set one; SSH_MSG_IGNORE/DEBUG are skipped and
/// an RFC 8308 SSH_MSG_EXT_INFO is absorbed.
///
/// The signature algorithm is NOT simply `key.algorithmName()`: if the server
/// sent `server-sig-algs` (RFC 8308 §3.1), the strongest name it accepts for
/// this key's type is used instead. See `rsaHashFor`.
// secret-api-ok: thin wrapper of authenticatePublickeyBoundTo; the signature is made by AuthKey.sign (sign_burn) and packets leave through writePacket (record_burn), nothing here holds key material.
pub fn authenticatePublickey(
    t: *transport.Transport,
    gpa: std.mem.Allocator,
    user: []const u8,
    key: *const AuthKey,
    opts: PublickeyOptions,
) UserauthError!void {
    return authenticatePublickeyBoundTo(t, gpa, user, key, opts, try sessionId(t));
}

/// Same as `authenticatePublickey`, but the caller supplies the session
/// identifier the signature is bound to.
///
/// Exists so the module's own negative test can prove the binding actually
/// bites (sign against a *wrong* session id and watch a conforming verifier
/// reject it). Production callers want `authenticatePublickey`, which always
/// passes the transport's own `session_id`; passing anything else here
/// produces a signature that is not bound to this connection.
// secret-api-ok: the publickey step itself (authenticatePublickey wraps it); the signature is made by AuthKey.sign (sign_burn), packets leave through sendPacket (record_burn), nothing here holds key material.
pub fn authenticatePublickeyBoundTo(
    t: *transport.Transport,
    gpa: std.mem.Allocator,
    user: []const u8,
    key: *const AuthKey,
    opts: PublickeyOptions,
    session_id: []const u8,
) UserauthError!void {
    if (user.len > max_user_len or opts.service.len > max_service_len)
        return error.NameTooLong;

    const scratch = try gpa.alloc(u8, scratch_len);
    defer gpa.free(scratch);

    const r = try publickeyOne(t, gpa, scratch, user, key, opts.service, opts.banner, opts.probe_first, session_id);
    if (r.outcome != .success) return error.AuthenticationFailed;
}

/// What one authentication request ended in, client side: SSH_MSG_USERAUTH_
/// SUCCESS, a FAILURE with `partial success` set, or a plain FAILURE.
/// `allowed` is the FAILURE's "authentications that can continue", `null`
/// when no FAILURE carried one (a success, or a step that never reached the
/// server).
/// `declined`: the caller's own prompt or responder gave up — a
/// `password_prompt` returning null (nothing was sent) or a keyboard-
/// interactive responder returning false (the dialogue is left for the next
/// request to abandon). Counts as a failure, but `retryable` does not ask
/// again: the human said no.
const Outcome = enum { success, partial, failure, declined };
const StepResult = struct {
    outcome: Outcome,
    allowed: ?MethodSet = null,

    fn fromFailure(f: FailureReply) StepResult {
        return .{ .outcome = if (f.partial) .partial else .failure, .allowed = f.allowed };
    }
};

/// One key through RFC 4252 §7: the optional signature-less query, then the
/// signed request. A query the server refuses — or answers with a PK_OK for
/// another key or a key type this key is not (Go's `confirmKeyAck` and
/// OpenSSH make the same check) — ends in `.failure` without signing.
fn publickeyOne(
    t: *transport.Transport,
    gpa: std.mem.Allocator,
    scratch: []u8,
    user: []const u8,
    key: *const AuthKey,
    service: []const u8,
    banner: ?BannerHandler,
    probe_first: bool,
    session_id: []const u8,
) UserauthError!StepResult {
    // RFC 8308 §3.1: prefer a signature algorithm the server SAID it accepts
    // over the one this key happens to be pinned to. Only `ssh-rsa` keys have
    // a choice at all (their blob type names no hash), and `fromOpenSSH` pins
    // those to `rsa-sha2-256` — so a server that accepts `rsa-sha2-512` now
    // gets SHA-512 without the caller having to reach into the key.
    const rsa_hash = rsaHashFor(key, t.server_sig_algs);
    const algorithm = key.algorithmNameFor(rsa_hash);
    const blob = try key.publicBlob(gpa);
    defer gpa.free(blob);
    var local: LocalKeySign = .{ .key = key, .rsa_hash = rsa_hash };
    return publickeyOffer(t, gpa, scratch, user, blob, algorithm, algorithm, local.signer(blob), service, banner, probe_first, session_id);
}

/// Signs for `publickeyOne` with an `AuthKey` under the hash it chose.
const LocalKeySign = struct {
    key: *const AuthKey,
    rsa_hash: ?AuthKey.RsaHash,

    fn signer(self: *LocalKeySign, blob: []const u8) Signer {
        return .{ .ctx = self, .public_blob = blob, .signFn = sign };
    }

    fn sign(ctx: *anyopaque, gpa: std.mem.Allocator, _: []const u8, data: []const u8) SignerError![]u8 {
        const self: *LocalKeySign = @ptrCast(@alignCast(ctx));
        return signOrSkip(self.key, gpa, data, self.rsa_hash);
    }
};

/// One `Signer` through RFC 4252 §7, the algorithm chosen from its blob's
/// type and the server's `server-sig-algs` (`signerAlgorithms`).
fn signerOne(
    t: *transport.Transport,
    gpa: std.mem.Allocator,
    scratch: []u8,
    user: []const u8,
    signer: Signer,
    service: []const u8,
    banner: ?BannerHandler,
    probe_first: bool,
    session_id: []const u8,
) UserauthError!StepResult {
    const algs = signerAlgorithms(signer.public_blob, t.server_sig_algs) orelse return .{ .outcome = .failure };
    return publickeyOffer(t, gpa, scratch, user, signer.public_blob, algs.request, algs.sign, signer, service, banner, probe_first, session_id);
}

const SignerAlgorithms = struct {
    /// Named in the request (a certificate algorithm for a certificate).
    request: []const u8,
    /// Handed to `Signer.signFn`: the plain signature algorithm.
    sign: []const u8,
};

/// The algorithms a `Signer` offering `blob` uses: its key type's one
/// signature algorithm, for `ssh-rsa` the strongest rsa-sha2 the server's
/// `server-sig-algs` lists (`rsa-sha2-512` when the server sent none — no
/// `Signer` is pinned to a hash, and SHA-1 `ssh-rsa` is never used); for a
/// certificate the same, under its certificate name. Null for a blob type
/// this module cannot name.
fn signerAlgorithms(blob: []const u8, server_sig_algs: ?transport.ServerSigAlgs) ?SignerAlgorithms {
    var c = Cursor{ .b = blob };
    const type_name = c.string() catch return null;
    const kind = certs.kindOfCertType(type_name) orelse keys_mod.KeyType.fromName(type_name) orelse return null;
    const plain: []const u8 = switch (kind) {
        .rsa => if (server_sig_algs) |a| a.pick(&.{ "rsa-sha2-512", "rsa-sha2-256" }) orelse "rsa-sha2-512" else "rsa-sha2-512",
        else => kind.name(),
    };
    if (certs.isCertType(type_name)) {
        const ca = certs.algorithmForPlain(plain) orelse return null;
        return .{ .request = ca.name, .sign = ca.plain };
    }
    return .{ .request = plain, .sign = plain };
}

/// The §7 dialogue for one offered blob: the optional signature-less query,
/// then the request signed by `signer` under `sign_algorithm`.
fn publickeyOffer(
    t: *transport.Transport,
    gpa: std.mem.Allocator,
    scratch: []u8,
    user: []const u8,
    blob: []const u8,
    algorithm: []const u8,
    sign_algorithm: []const u8,
    signer: Signer,
    service: []const u8,
    banner: ?BannerHandler,
    probe_first: bool,
    session_id: []const u8,
) UserauthError!StepResult {
    if (probe_first) {
        try sendPublickeyRequest(t, gpa, user, service, algorithm, blob, null);
        switch (try awaitAuthReply(t, scratch, banner)) {
            .pk_ok => |body| if (!pkOkNamesKey(body, blob)) return .{ .outcome = .failure },
            .failure => |f| return .{ .outcome = .failure, .allowed = f.allowed },
            // A server must not conclude authentication from a query that
            // carried no signature; treating it as success would let a
            // malicious server "authenticate" us without proof of key
            // possession, so this is a protocol error, not a shortcut.
            .success => return error.ProtocolError,
        }
    }

    // Real request: sign `session_id || 50 || user || service || "publickey"
    // || TRUE || alg || blob` (RFC 4252 §7).
    const to_sign = try gpa.alloc(u8, 1024 + blob.len + user.len + service.len + algorithm.len + session_id.len);
    defer gpa.free(to_sign);
    var bw: std.Io.Writer = .fixed(to_sign);
    try signedBlob(&bw, session_id, user, service, algorithm, blob);
    const signature = signer.signFn(signer.ctx, gpa, sign_algorithm, bw.buffered()) catch |e| switch (e) {
        error.OutOfMemory => return error.OutOfMemory,
        // An agent that refuses or fails: this key is out, the next is tried.
        error.SignFailed => return .{ .outcome = .failure },
    };
    defer gpa.free(signature);

    try sendPublickeyRequest(t, gpa, user, service, algorithm, blob, signature);
    switch (try awaitAuthReply(t, scratch, banner)) {
        .success => return .{ .outcome = .success },
        .failure => |f| return .fromFailure(f),
        .pk_ok => return error.ProtocolError,
    }
}

/// SSH_MSG_USERAUTH_PK_OK (§7) is `string algorithm || string key blob`.
/// The blob must be the one we asked about, and the algorithm one that
/// signs with that blob's type: RFC 4252 says the algorithm is echoed, but
/// some servers name the key type instead, which OpenSSH and Go both accept.
fn pkOkNamesKey(body: []const u8, blob: []const u8) bool {
    var c = Cursor{ .b = body };
    const algorithm = c.string() catch return false;
    const echoed = c.string() catch return false;
    if (!std.mem.eql(u8, echoed, blob)) return false;
    // A bare key type (`ssh-rsa`) names itself.
    const want = if (certs.algorithmFor(algorithm)) |ca| ca.cert_type else transport.keyBlobTypeFor(algorithm) orelse algorithm;
    var bc = Cursor{ .b = blob };
    const blob_type = bc.string() catch return false;
    return std.mem.eql(u8, want, blob_type);
}

/// The rsa-sha2 hash `key` signs with, chosen against the server's RFC 8308
/// §3.1 `server-sig-algs` instead of blindly (`null`: the key's own). A hash,
/// not a re-tagged copy of the key: a copy put the whole private key in this
/// frame.
///
/// Only the `ssh-rsa` variant can differ from `key` itself: `ssh-ed25519` and
/// `ecdsa-sha2-nistp256` each have exactly one signature algorithm name,
/// which is why a foreign server never had to tell our client anything for
/// those to work — and why the whole defect this function exists for was
/// invisible until an RSA user key met a real OpenSSH peer.
///
/// `server_sig_algs` is `null` when the server sent no SSH_MSG_EXT_INFO. RFC
/// 8308 §3.1: a client then "MUST NOT make any assumptions about the server's
/// public key algorithm support" — so the key's own name is used unchanged,
/// exactly as before this existed. The same fallback covers a server that
/// sent the extension but named nothing we can sign with: §3.1 explicitly
/// allows a client to "send a user authentication request using a public key
/// algorithm not included in server-sig-algs", and one refused attempt is a
/// better answer than refusing to try.
fn rsaHashFor(key: *const AuthKey, server_sig_algs: ?transport.ServerSigAlgs) ?AuthKey.RsaHash {
    const algs = server_sig_algs orelse return null;
    if (key.* != .rsa) return null;
    // Strongest first — `pick` walks in the caller's preference order.
    const chosen = algs.pick(&.{ "rsa-sha2-512", "rsa-sha2-256" }) orelse return null;
    return if (std.mem.eql(u8, chosen, "rsa-sha2-512")) .sha2_512 else .sha2_256;
}

/// Client: authenticate as `user` with `password` (RFC 4252 §8). Same
/// preconditions as `authenticatePublickey`.
///
/// Note the transport-level caveat: the password is sent inside an ordinary
/// encrypted packet, so its confidentiality rests entirely on the part-1
/// transport — which is exactly why RFC 4252 §8 requires the transport to
/// provide confidentiality. This function scrubs its own request buffer, but
/// cannot scrub the packet-encoding scratch inside `writePacket`.
///
/// `opts` exists only so a password client can be shown the server's
/// SSH_MSG_USERAUTH_BANNER too — the §5.4 banner is not tied to a method, and
/// "log in with a password" is precisely the case where a server has
/// something to say first.
// secret-api-ok: the password goes into a heap request buffer scrubbed on exit and out through sendPacket (record_burn); the same passwordStep is needle-probed ("authenticateWith password_prompt").
pub fn authenticatePassword(
    t: *transport.Transport,
    gpa: std.mem.Allocator,
    user: []const u8,
    password: []const u8,
    opts: PasswordOptions,
) UserauthError!void {
    if (user.len > max_user_len) return error.NameTooLong;
    if (password.len > max_password_len) return error.NameTooLong;

    const scratch = try gpa.alloc(u8, scratch_len);
    defer gpa.free(scratch);

    const r = try passwordStep(t, gpa, scratch, user, password, opts.banner, opts.password_change);
    if (r.outcome != .success) return error.AuthenticationFailed;
}

fn passwordStep(
    t: *transport.Transport,
    gpa: std.mem.Allocator,
    scratch: []u8,
    user: []const u8,
    password: []const u8,
    banner: ?BannerHandler,
    changer: ?PasswordChanger,
) UserauthError!StepResult {
    if (password.len > max_password_len) return error.NameTooLong;
    try sendPasswordRequest(t, gpa, user, password, null);

    var new_buf: [max_password_len]u8 = undefined;
    defer std.crypto.secureZero(u8, &new_buf);
    var changes: usize = 0;
    while (true) {
        switch (try awaitAuthReply(t, scratch, banner)) {
            .success => return .{ .outcome = .success },
            .failure => |f| return .fromFailure(f),
            // SSH_MSG_USERAUTH_PASSWD_CHANGEREQ shares message number 60
            // with PK_OK: `string prompt || string language tag`.
            .pk_ok => |body| {
                const h = changer orelse return error.UnsupportedAuthMethod;
                changes += 1;
                if (changes > max_password_changes) return error.ProtocolError;
                var c = Cursor{ .b = body };
                const prompt = try c.string();
                if (prompt.len > max_banner_len) return error.NameTooLong;
                const language = try c.string();
                const n = h.newFn(h.ctx, user, prompt, language, &new_buf) orelse return .{ .outcome = .declined };
                if (n > new_buf.len) return error.NameTooLong;
                try sendPasswordRequest(t, gpa, user, password, new_buf[0..n]);
            },
        }
    }
}

/// §8: `boolean FALSE || string password`, or for a change `boolean TRUE ||
/// string old || string new`, in a heap buffer scrubbed before it is freed.
fn sendPasswordRequest(
    t: *transport.Transport,
    gpa: std.mem.Allocator,
    user: []const u8,
    password: []const u8,
    new_password: ?[]const u8,
) UserauthError!void {
    const new_len = if (new_password) |np| np.len else 0;
    const buf = try gpa.alloc(u8, 512 + user.len + password.len + new_len);
    defer {
        std.crypto.secureZero(u8, buf);
        gpa.free(buf);
    }
    var w: std.Io.Writer = .fixed(buf);
    try w.writeByte(@backingInt(messages.MessageType.SSH_MSG_USERAUTH_REQUEST));
    try messages.writeString(&w, user);
    try messages.writeString(&w, connection_service);
    try messages.writeString(&w, "password");
    try w.writeByte(@intFromBool(new_password != null)); // TRUE: a change request
    try messages.writeString(&w, password);
    if (new_password) |np| try messages.writeString(&w, np);
    try t.sendPacket(w.buffered());
}

/// Client convenience: request the `ssh-userauth` service, then authenticate
/// with `key` — the whole of RFC 4252 for the common case, one call.
pub fn authenticate(
    t: *transport.Transport,
    gpa: std.mem.Allocator,
    user: []const u8,
    key: *const AuthKey,
) UserauthError!void {
    const scratch = try gpa.alloc(u8, scratch_len);
    defer gpa.free(scratch);
    try t.requestService("ssh-userauth", scratch);
    return authenticatePublickey(t, gpa, user, key, .{});
}

/// One RFC 4256 §3.2 prompt.
pub const KbdPrompt = struct {
    text: []const u8,
    /// Whether the answer may be shown as typed (false for a password).
    echo: bool,
};

/// One SSH_MSG_USERAUTH_INFO_REQUEST round (RFC 4256 §3.2). Borrowed for
/// the duration of the responder call.
pub const KbdChallenge = struct {
    name: []const u8,
    instruction: []const u8,
    prompts: []const KbdPrompt,
};

/// Answers keyboard-interactive challenges — the caller's terminal, a
/// stored secret, a TOTP generator. `respondFn` fills `answers` (one per
/// prompt, same order; borrowed only until it returns — they are copied
/// out, sent and the copy scrubbed at once) and returns true, or returns
/// false to give up (`error.AuthenticationFailed`). A round with no prompts
/// (servers send one to show `instruction`) is answered with no answers.
pub const KbdResponder = struct {
    ctx: *anyopaque = transport.no_context,
    respondFn: *const fn (ctx: *anyopaque, challenge: *const KbdChallenge, answers: [][]const u8) bool,
};

/// Bounds on a keyboard-interactive exchange (DoS guards).
pub const max_kbd_prompts = 32;
pub const max_kbd_rounds = 32;

/// Client: RFC 4256 `keyboard-interactive` — the method PAM and 2FA servers
/// offer instead of (or besides) `password`. Sends the request, then
/// answers each SSH_MSG_USERAUTH_INFO_REQUEST through `responder` until the
/// server decides. `ssh-userauth` must already be requested
/// (`Transport.requestService`).
// secret-api-ok: answers are copied into a heap buffer scrubbed at once and sent through sendPacket (record_burn); the stack holds only slices.
pub fn authenticateKeyboardInteractive(
    t: *transport.Transport,
    gpa: std.mem.Allocator,
    user: []const u8,
    responder: KbdResponder,
    opts: PasswordOptions,
) UserauthError!void {
    if (user.len > max_user_len) return error.NameTooLong;
    const scratch = try gpa.alloc(u8, scratch_len);
    defer {
        std.crypto.secureZero(u8, scratch);
        gpa.free(scratch);
    }
    const r = try kbdStep(t, gpa, scratch, user, responder, opts.banner);
    if (r.outcome != .success) return error.AuthenticationFailed;
}

/// RFC 4256 from the client's side: the request, then any number of
/// INFO_REQUEST rounds answered through `responder`. A responder that gives
/// up ends the step as a `.failure` with no FAILURE read — the server is
/// still mid-dialogue, and RFC 4252 §5 lets the next request abandon it.
fn kbdStep(
    t: *transport.Transport,
    gpa: std.mem.Allocator,
    scratch: []u8,
    user: []const u8,
    responder: KbdResponder,
    banner: ?BannerHandler,
) UserauthError!StepResult {
    {
        var buf: [max_user_len + 128]u8 = undefined;
        var w: std.Io.Writer = .fixed(&buf);
        try w.writeByte(@backingInt(messages.MessageType.SSH_MSG_USERAUTH_REQUEST));
        try messages.writeString(&w, user);
        try messages.writeString(&w, connection_service);
        try messages.writeString(&w, "keyboard-interactive");
        try messages.writeString(&w, ""); // language tag (deprecated, §3.1)
        try messages.writeString(&w, ""); // submethods: the server chooses
        try t.sendPacket(w.buffered());
    }

    var rounds: usize = 0;
    var seen: usize = 0;
    while (seen < 256) : (seen += 1) {
        const pkt = try t.recvPacket(scratch);
        const mt = msgType(pkt);
        switch (mt) {
            @backingInt(messages.MessageType.SSH_MSG_USERAUTH_SUCCESS) => return .{ .outcome = .success },
            @backingInt(messages.MessageType.SSH_MSG_USERAUTH_FAILURE) => return .fromFailure(try parseFailure(pkt.payload)),
            @backingInt(messages.MessageType.SSH_MSG_EXT_INFO) => try t.takeExtInfo(pkt.payload),
            @backingInt(messages.MessageType.SSH_MSG_USERAUTH_BANNER) => try showBanner(pkt.payload, banner),
            messages.msg_userauth_info_request => {
                rounds += 1;
                if (rounds > max_kbd_rounds) return error.ProtocolError;
                var c = Cursor{ .b = pkt.payload[1..] };
                const name = try c.string();
                const instruction = try c.string();
                _ = try c.string(); // language tag
                const n = try c.uint32();
                if (n > max_kbd_prompts) return error.ProtocolError;
                var prompts: [max_kbd_prompts]KbdPrompt = undefined;
                for (prompts[0..n]) |*p| p.* = .{ .text = try c.string(), .echo = try c.boolean() };
                var answers: [max_kbd_prompts][]const u8 = @splat("");
                const challenge: KbdChallenge = .{ .name = name, .instruction = instruction, .prompts = prompts[0..n] };
                if (!responder.respondFn(responder.ctx, &challenge, answers[0..n])) return .{ .outcome = .declined };

                var len: usize = 16;
                for (answers[0..n]) |a| {
                    if (a.len > max_password_len) return error.NameTooLong;
                    len += 4 + a.len;
                }
                const buf = try gpa.alloc(u8, len);
                defer {
                    std.crypto.secureZero(u8, buf);
                    gpa.free(buf);
                }
                var w: std.Io.Writer = .fixed(buf);
                try w.writeByte(messages.msg_userauth_info_response);
                var nb: [4]u8 = undefined;
                std.mem.writeInt(u32, &nb, n, .big);
                try w.writeAll(&nb);
                for (answers[0..n]) |a| try messages.writeString(&w, a);
                try t.sendPacket(w.buffered());
            },
            else => return error.ProtocolError,
        }
    }
    return error.ProtocolError;
}

// ── client: method orchestration (Go `ClientConfig.Auth`) ──────────────────

/// Asks the caller for a password, at the moment one is needed (Go
/// `PasswordCallback`): a terminal prompt, a secret store. `promptFn` writes
/// it into `buf` (`max_password_len` bytes, owned and scrubbed by this
/// module) and returns its length, or `null` to skip the method — no request
/// is sent then, and the method counts as tried. `user` is borrowed.
pub const PasswordPrompt = struct {
    ctx: *anyopaque = transport.no_context,
    promptFn: *const fn (ctx: *anyopaque, user: []const u8, buf: []u8) ?usize,
};

/// One way to authenticate, for `authenticateWith` (Go's `AuthMethod`).
pub const ClientMethod = union(enum) {
    /// RFC 4252 §7 with each key in turn (Go `PublicKeys`): query, and sign
    /// only for a key the server answers PK_OK. Stops at the first success
    /// or partial success, or once the server drops `publickey` from its
    /// list. The keys are borrowed for the call.
    publickey: []const *const AuthKey,
    /// §8 with a fixed secret (Go `Password`).
    password: []const u8,
    /// §8 with a secret fetched when needed (Go `PasswordCallback`).
    password_prompt: PasswordPrompt,
    /// §7 through `Signer`s, in order (Go `PublicKeys(signers...)`): local
    /// keys with their certificates (`KeySigner`), ssh-agent identities.
    /// The same method as `publickey` on the wire, so a list holding both
    /// variants tries only the first that runs; put every credential of a
    /// login into one of them.
    signers: []const Signer,
    /// RFC 4256 (Go `KeyboardInteractive`).
    keyboard_interactive: KbdResponder,
    /// RFC 4252 §9 (OpenSSH `HostbasedAuthentication`): `key` is the client
    /// HOST's key, signing for `client_user` on `client_host`. Borrowed.
    hostbased: Hostbased,
    /// RFC 4462 §3 `gssapi-with-mic` through the caller's GSS-API (Go
    /// `GSSAPIWithMICAuthMethod`). Kerberos V5 is the mechanism offered.
    gssapi_with_mic: gssapi.Client,
    /// Go `RetryableAuthMethod`: try `method` again after a plain failure,
    /// up to `max_tries` times in all (0: until `max_client_auth_steps`), as
    /// long as the server still lists it — a mistyped password or code
    /// otherwise takes the method out of the running. `method` must not be
    /// another `retryable`.
    retryable: Retryable,

    pub const Retryable = struct {
        method: *const ClientMethod,
        max_tries: u32 = 3,
    };

    pub const Hostbased = struct {
        /// The client host's private key (OpenSSH signs with
        /// `/etc/ssh/ssh_host_*_key` through `ssh-keysign`).
        key: *const AuthKey,
        /// The client host's fully qualified name, sent as given (OpenSSH
        /// appends a '.'; `sshd` and `serveUserauth` strip one).
        client_host: []const u8,
        /// The user's name on the client host.
        client_user: []const u8,
    };

    /// The RFC 4252 method this tries.
    // secret-api-ok: a switch over the method tag, no secret is read.
    pub fn method(self: ClientMethod) AuthMethod {
        return switch (self) {
            .publickey, .signers => .publickey,
            .password, .password_prompt => .password,
            .keyboard_interactive => .keyboard_interactive,
            .hostbased => .hostbased,
            .gssapi_with_mic => .gssapi_with_mic,
            .retryable => |r| switch (r.method.*) {
                .retryable => .none, // refused by `authenticateWith` before use
                else => r.method.method(),
            },
        };
    }
};

/// A caller's key as a `Signer` signs: one that cannot (a pair assembled by
/// hand from two halves, a scalar out of range) is a key to skip, as an
/// agent's refusal is, not a reason to stop the program.
fn signOrSkip(key: *const AuthKey, gpa: std.mem.Allocator, data: []const u8, rsa_hash: ?AuthKey.RsaHash) SignerError![]u8 {
    return key.signWithHash(gpa, data, rsa_hash) catch |e| switch (e) {
        error.OutOfMemory => error.OutOfMemory,
        error.InvalidPrivateKey => error.SignFailed,
    };
}

pub const SignerError = std.mem.Allocator.Error || error{
    /// The signer could not or would not sign (an agent's
    /// SSH_AGENT_FAILURE, a locked agent, an algorithm the key cannot sign
    /// with). The key is skipped; the next one is tried.
    SignFailed,
};

/// A `publickey` credential this module does not hold (Go `Signer`): a local
/// key with or without its OpenSSH certificate (`KeySigner`), an ssh-agent
/// identity (`agent.AgentSigner`), anything with a public blob and a way to
/// sign. `ClientMethod.signers` tries a list of them in order.
pub const Signer = struct {
    ctx: *anyopaque,
    /// What is offered: a plain key blob, or an OpenSSH certificate blob
    /// (`certs`). Borrowed for the call it is handed to.
    public_blob: []const u8,
    /// Sign `data` with the plain signature `algorithm` (`ssh-ed25519`,
    /// `rsa-sha2-512`, …; for a certificate its certified key's), returning
    /// the SSH signature blob `string algorithm || string signature`,
    /// allocated with `gpa`.
    signFn: *const fn (ctx: *anyopaque, gpa: std.mem.Allocator, algorithm: []const u8, data: []const u8) SignerError![]u8,
};

/// A local `AuthKey` offered as a `Signer`, with or without its OpenSSH
/// certificate (Go `NewCertSigner`). Holds the key's plain blob; the key and
/// the certificate are borrowed and must outlive it.
pub const KeySigner = struct {
    key: *const AuthKey,
    certificate: ?[]const u8,
    plain: [keys_mod.max_blob_len]u8 = undefined,
    plain_len: usize = 0,

    pub const InitError = std.mem.Allocator.Error || error{
        /// The certificate does not parse, or certifies another key.
        CertificateMismatch,
    };

    /// `certificate` null offers the plain key. A certificate must certify
    /// `key` (its key field equals `key`'s public blob).
    pub fn init(gpa: std.mem.Allocator, key: *const AuthKey, certificate: ?[]const u8) InitError!KeySigner {
        const blob = try key.publicBlob(gpa);
        defer gpa.free(blob);
        var ks: KeySigner = .{ .key = key, .certificate = certificate };
        if (blob.len > ks.plain.len) return error.CertificateMismatch;
        @memcpy(ks.plain[0..blob.len], blob);
        ks.plain_len = blob.len;
        if (certificate) |cb| {
            var cert: certs.Certificate = undefined;
            cert.parse(cb) catch return error.CertificateMismatch;
            if (!std.mem.eql(u8, cert.key().blob, blob)) return error.CertificateMismatch;
        }
        return ks;
    }

    pub fn signer(self: *KeySigner) Signer {
        return .{ .ctx = self, .public_blob = self.certificate orelse self.plain[0..self.plain_len], .signFn = sign };
    }

    fn sign(ctx: *anyopaque, gpa: std.mem.Allocator, algorithm: []const u8, data: []const u8) SignerError![]u8 {
        const self: *KeySigner = @ptrCast(@alignCast(ctx));
        // The algorithm must be one of this key's own (an rsa key picks its
        // hash from it).
        const blob_type = transport.keyBlobTypeFor(algorithm) orelse return error.SignFailed;
        var c = Cursor{ .b = self.plain[0..self.plain_len] };
        const own = c.string() catch return error.SignFailed;
        if (!std.mem.eql(u8, own, blob_type)) return error.SignFailed;
        const rsa_hash: ?AuthKey.RsaHash = if (std.mem.eql(u8, algorithm, "rsa-sha2-512"))
            .sha2_512
        else if (std.mem.eql(u8, algorithm, "rsa-sha2-256")) .sha2_256 else null;
        return signOrSkip(self.key, gpa, data, rsa_hash);
    }
};

/// Where `authenticateWith` got to — filled in however the call ends, for a
/// log line or a test (Go's `ClientAuthContext` fields).
pub const AuthProgress = struct {
    /// The server's latest "authentications that can continue".
    allowed: MethodSet = .empty,
    /// Methods the server accepted as a partial success (§5.1).
    partial: MethodSet = .empty,
    /// Methods that failed (`none` included) and will not be tried again.
    tried: MethodSet = .empty,
    /// The method whose request the server answered SUCCESS.
    succeeded: ?AuthMethod = null,
    /// Authentication steps taken, the `none` probe included.
    steps: u32 = 0,
};

pub const ClientAuthOptions = struct {
    /// Where to deliver an SSH_MSG_USERAUTH_BANNER; `null` discards it.
    banner: ?BannerHandler = null,
    /// `publickey`: query before signing (see `PublickeyOptions`).
    probe_first: bool = true,
    /// Request the `ssh-userauth` service first (RFC 4252 §5, once per
    /// connection). Off for a caller that already did.
    request_service: bool = true,
    /// Filled in on return, success or not.
    progress: ?*AuthProgress = null,
    /// `password` and `password_prompt`: answers a password-change request
    /// (see `PasswordChanger`).
    password_change: ?PasswordChanger = null,
};

/// Bound on the steps of one `authenticateWith` (Go `maxAuthClientTried`).
pub const max_client_auth_steps = 64;

/// Client: authenticate as `user` with whichever of `methods` the server
/// lets us, the way Go's `ClientConfig.Auth` and OpenSSH's
/// `PreferredAuthentications` do (RFC 4252 §5):
///
///   1. the `none` request (§5.2), which a server answers with the list of
///      methods that can continue (or with SUCCESS, if it needs nothing);
///   2. the first entry of `methods` that the server's latest list names and
///      that has not failed yet, in the caller's order;
///   3. on a FAILURE with `partial success` (§5.1 — the server needs more
///      than one method, e.g. OpenSSH `AuthenticationMethods
///      publickey,password`), on with the methods the server now lists; a
///      method that partially succeeded may be used again (OpenSSH
///      `publickey,publickey` wants a second key);
///   4. until SUCCESS (returns), or nothing left to try
///      (`error.AuthenticationFailed`, or `error.UnsupportedAuthMethod` when
///      the last step ended on a password-change request).
///
/// Transport and protocol errors end the call at once. `opts.progress`
/// says how far it got.
// secret-api-ok: an orchestrator over authenticatePublickey/Password/KeyboardInteractive's steps; keys are signed through AuthKey.sign (sign_burn), passwords pass through scrubbed buffers.
pub fn authenticateWith(
    t: *transport.Transport,
    gpa: std.mem.Allocator,
    user: []const u8,
    methods: []const ClientMethod,
    opts: ClientAuthOptions,
) UserauthError!void {
    if (user.len > max_user_len) return error.NameTooLong;
    for (methods) |m| switch (m) {
        .retryable => |r| if (r.method.* == .retryable) return error.InvalidAuthConfig,
        else => {},
    };
    const session_id = try sessionId(t);
    const scratch = try gpa.alloc(u8, scratch_len);
    defer {
        std.crypto.secureZero(u8, scratch);
        gpa.free(scratch);
    }
    var progress: AuthProgress = .{};
    defer if (opts.progress) |p| {
        p.* = progress;
    };

    if (opts.request_service) try t.requestService("ssh-userauth", scratch);

    // §5.2: "none" — what can continue, or no authentication at all.
    {
        var buf: [max_user_len + 64]u8 = undefined;
        var w: std.Io.Writer = .fixed(&buf);
        try w.writeByte(@backingInt(messages.MessageType.SSH_MSG_USERAUTH_REQUEST));
        try messages.writeString(&w, user);
        try messages.writeString(&w, connection_service);
        try messages.writeString(&w, "none");
        try t.sendPacket(w.buffered());
    }
    var current: AuthMethod = .none;
    var r: StepResult = switch (try awaitAuthReply(t, scratch, opts.banner)) {
        .success => .{ .outcome = .success },
        .failure => |f| .fromFailure(f),
        .pk_ok => return error.ProtocolError,
    };
    var soft: ?UserauthError = null;
    while (true) {
        progress.steps += 1;
        if (r.allowed) |a| progress.allowed = a;
        switch (r.outcome) {
            .success => {
                progress.succeeded = current;
                return;
            },
            .partial => progress.partial.insert(current),
            .failure, .declined => progress.tried.insert(current),
        }
        if (progress.steps >= max_client_auth_steps) return error.AuthenticationFailed;
        const next = for (methods) |*m| {
            const name = m.method();
            if (!progress.tried.contains(name) and progress.allowed.contains(name)) break m;
        } else return soft orelse error.AuthenticationFailed;
        current = next.method();
        r = runMethod(t, gpa, scratch, user, next.*, opts, session_id, &progress) catch |e| switch (e) {
            // The method ran and lost: try the next one, keep the reason.
            error.UnsupportedAuthMethod => blk: {
                soft = e;
                break :blk .{ .outcome = .failure };
            },
            else => return e,
        };
    }
}

fn runMethod(
    t: *transport.Transport,
    gpa: std.mem.Allocator,
    scratch: []u8,
    user: []const u8,
    m: ClientMethod,
    opts: ClientAuthOptions,
    session_id: []const u8,
    progress: *AuthProgress,
) UserauthError!StepResult {
    switch (m) {
        .publickey => |keys| {
            var allowed: ?MethodSet = null;
            for (keys) |key| {
                const r = try publickeyOne(t, gpa, scratch, user, key, connection_service, opts.banner, opts.probe_first, session_id);
                if (r.allowed) |a| allowed = a;
                if (r.outcome != .failure) return .{ .outcome = r.outcome, .allowed = allowed };
                // RFC 4252 §7 / Go: a server that no longer lists publickey
                // is not offered another key.
                if (allowed) |a| if (!a.contains(.publickey)) break;
            }
            return .{ .outcome = .failure, .allowed = allowed };
        },
        .signers => |list| {
            var allowed: ?MethodSet = null;
            for (list) |sg| {
                const r = try signerOne(t, gpa, scratch, user, sg, connection_service, opts.banner, opts.probe_first, session_id);
                if (r.allowed) |a| allowed = a;
                if (r.outcome != .failure) return .{ .outcome = r.outcome, .allowed = allowed };
                if (allowed) |a| if (!a.contains(.publickey)) break;
            }
            return .{ .outcome = .failure, .allowed = allowed };
        },
        .password => |pw| return passwordStep(t, gpa, scratch, user, pw, opts.banner, opts.password_change),
        .password_prompt => |p| {
            var buf: [max_password_len]u8 = undefined;
            defer std.crypto.secureZero(u8, &buf);
            const n = p.promptFn(p.ctx, user, &buf) orelse return .{ .outcome = .declined };
            if (n > buf.len) return error.NameTooLong;
            return passwordStep(t, gpa, scratch, user, buf[0..n], opts.banner, opts.password_change);
        },
        .keyboard_interactive => |resp| return kbdStep(t, gpa, scratch, user, resp, opts.banner),
        .hostbased => |hb| return hostbasedStep(t, gpa, scratch, user, hb, opts.banner, session_id),
        .gssapi_with_mic => |g| return gssapiStep(t, gpa, scratch, user, g, opts.banner, session_id),
        .retryable => |rt| {
            const limit: u32 = if (rt.max_tries == 0) max_client_auth_steps else rt.max_tries;
            var r: StepResult = .{ .outcome = .failure };
            var i: u32 = 0;
            while (i < limit) : (i += 1) {
                if (i > 0) progress.steps += 1;
                if (progress.steps >= max_client_auth_steps) break;
                r = try runMethod(t, gpa, scratch, user, rt.method.*, opts, session_id, progress);
                // Only a plain refusal is retried; a declined prompt is final.
                if (r.outcome != .failure) return r;
                if (r.allowed) |a| if (!a.contains(rt.method.method())) return r;
            }
            return r;
        },
    }
}

/// RFC 4462 §3 from the client's side: the request naming Kerberos V5, the
/// server's SSH_MSG_USERAUTH_GSSAPI_RESPONSE, the token exchange through
/// the caller's context, then the MIC over the §3.5 field and the server's
/// verdict. A server that answers the request with FAILURE (it does not
/// take the mechanism) is a plain `.failure`; a context the provider cannot
/// establish, or a GSSAPI_ERROR/ERRTOK from the server, ends the step as
/// `.failure` too (RFC 4462 §3.8/§3.9: the server follows with FAILURE,
/// which the next request abandons).
fn gssapiStep(
    t: *transport.Transport,
    gpa: std.mem.Allocator,
    scratch: []u8,
    user: []const u8,
    g: gssapi.Client,
    banner: ?BannerHandler,
    session_id: []const u8,
) UserauthError!StepResult {
    {
        var buf: [max_user_len + 96]u8 = undefined;
        var w: std.Io.Writer = .fixed(&buf);
        try w.writeByte(@backingInt(messages.MessageType.SSH_MSG_USERAUTH_REQUEST));
        try messages.writeString(&w, user);
        try messages.writeString(&w, connection_service);
        try messages.writeString(&w, "gssapi-with-mic");
        try w.writeAll(&.{ 0, 0, 0, 1 }); // one mechanism
        try messages.writeString(&w, &gssapi.krb5_oid);
        try t.sendPacket(w.buffered());
    }
    // SSH_MSG_USERAUTH_GSSAPI_RESPONSE names the mechanism the server took.
    while (true) {
        const pkt = try t.recvPacket(scratch);
        switch (msgType(pkt)) {
            @backingInt(messages.MessageType.SSH_MSG_USERAUTH_FAILURE) => return .fromFailure(try parseFailure(pkt.payload)),
            @backingInt(messages.MessageType.SSH_MSG_USERAUTH_BANNER) => try showBanner(pkt.payload, banner),
            @backingInt(messages.MessageType.SSH_MSG_EXT_INFO) => try t.takeExtInfo(pkt.payload),
            gssapi.msg_response => {
                var c = Cursor{ .b = pkt.payload[1..] };
                if (!std.mem.eql(u8, try c.string(), &gssapi.krb5_oid)) return error.ProtocolError;
                break;
            },
            else => return error.ProtocolError,
        }
    }

    var hb: [max_user_len + 8]u8 = undefined;
    const service_host = gssapi.serviceHost(&hb, g.target) catch return error.NameTooLong;
    const ctx = g.start(g.ctx, gpa, service_host, g.delegate) catch |e| switch (e) {
        error.OutOfMemory => return error.OutOfMemory,
        error.GssFailed => return .{ .outcome = .declined },
    };
    defer ctx.deinit();
    var step = ctx.step(gpa, null) catch |e| switch (e) {
        error.OutOfMemory => return error.OutOfMemory,
        error.GssFailed => return .{ .outcome = .declined },
    };
    var rounds: usize = 0;
    while (true) {
        if (step.token.len > 0) {
            defer gpa.free(step.token);
            try sendGssToken(t, gpa, gssapi.msg_token, step.token);
        }
        if (step.complete) break;
        rounds += 1;
        if (rounds > gssapi.max_rounds) return error.ProtocolError;
        const pkt = try t.recvPacket(scratch);
        switch (msgType(pkt)) {
            gssapi.msg_token => {
                var c = Cursor{ .b = pkt.payload[1..] };
                const tok = try c.string();
                step = ctx.step(gpa, tok) catch |e| switch (e) {
                    error.OutOfMemory => return error.OutOfMemory,
                    error.GssFailed => return .{ .outcome = .failure },
                };
            },
            // §3.8/§3.9: the server's mechanism failed; FAILURE follows.
            gssapi.msg_error, gssapi.msg_errtok => return .{ .outcome = .failure },
            @backingInt(messages.MessageType.SSH_MSG_USERAUTH_FAILURE) => return .fromFailure(try parseFailure(pkt.payload)),
            @backingInt(messages.MessageType.SSH_MSG_USERAUTH_BANNER) => try showBanner(pkt.payload, banner),
            else => return error.ProtocolError,
        }
    }

    var fb: [max_user_len + 160]u8 = undefined;
    var fw: std.Io.Writer = .fixed(&fb);
    gssapi.writeMicField(&fw, session_id, user, connection_service) catch return error.NameTooLong;
    const mic = ctx.getMic(gpa, fw.buffered()) catch |e| switch (e) {
        error.OutOfMemory => return error.OutOfMemory,
        error.GssFailed => return .{ .outcome = .failure },
    };
    defer gpa.free(mic);
    try sendGssToken(t, gpa, gssapi.msg_mic, mic);
    return switch (try awaitAuthReply(t, scratch, banner)) {
        .success => .{ .outcome = .success },
        .failure => |f| .fromFailure(f),
        .pk_ok => error.ProtocolError,
    };
}

/// `byte type || string body` (an RFC 4462 token or MIC message).
fn sendGssToken(t: *transport.Transport, gpa: std.mem.Allocator, msg: u8, body: []const u8) UserauthError!void {
    if (body.len > max_gss_token_len) return error.NameTooLong;
    const buf = try gpa.alloc(u8, 5 + body.len);
    defer gpa.free(buf);
    var w: std.Io.Writer = .fixed(buf);
    try w.writeByte(msg);
    try messages.writeString(&w, body);
    try t.sendPacket(w.buffered());
}

/// The largest GSS token or MIC either side sends or takes (a Kerberos
/// AP-REQ with a PAC is a few KiB; OpenSSH caps its packets at 256 KiB).
pub const max_gss_token_len = 32 * 1024;

/// RFC 4252 §9 from the client's side: one signed request, no query phase
/// (the method has none).
fn hostbasedStep(
    t: *transport.Transport,
    gpa: std.mem.Allocator,
    scratch: []u8,
    user: []const u8,
    hb: ClientMethod.Hostbased,
    banner: ?BannerHandler,
    session_id: []const u8,
) UserauthError!StepResult {
    if (hb.client_host.len > max_host_len or hb.client_user.len > max_user_len) return error.NameTooLong;
    const rsa_hash = rsaHashFor(hb.key, t.server_sig_algs);
    const algorithm = hb.key.algorithmNameFor(rsa_hash);
    const blob = try hb.key.publicBlob(gpa);
    defer gpa.free(blob);

    const fixed_len = 1024 + blob.len + user.len + algorithm.len + hb.client_host.len + hb.client_user.len;
    const to_sign = try gpa.alloc(u8, fixed_len + session_id.len);
    defer gpa.free(to_sign);
    var bw: std.Io.Writer = .fixed(to_sign);
    try signedBlobHostbased(&bw, session_id, user, connection_service, algorithm, blob, hb.client_host, hb.client_user);
    // The one credential of this method: a key that cannot sign is the
    // caller's configuration, there is nothing to go on to.
    const signature = hb.key.signWithHash(gpa, bw.buffered(), rsa_hash) catch |e| return switch (e) {
        error.OutOfMemory => error.OutOfMemory,
        error.InvalidPrivateKey => error.InvalidAuthConfig,
    };
    defer gpa.free(signature);

    const buf = try gpa.alloc(u8, fixed_len + signature.len);
    defer gpa.free(buf);
    var w: std.Io.Writer = .fixed(buf);
    try w.writeByte(@backingInt(messages.MessageType.SSH_MSG_USERAUTH_REQUEST));
    try messages.writeString(&w, user);
    try messages.writeString(&w, connection_service);
    try messages.writeString(&w, "hostbased");
    try messages.writeString(&w, algorithm);
    try messages.writeString(&w, blob);
    try messages.writeString(&w, hb.client_host);
    try messages.writeString(&w, hb.client_user);
    try messages.writeString(&w, signature);
    try t.sendPacket(w.buffered());

    switch (try awaitAuthReply(t, scratch, banner)) {
        .success => return .{ .outcome = .success },
        .failure => |f| return .fromFailure(f),
        .pk_ok => return error.ProtocolError,
    }
}

fn sendPublickeyRequest(
    t: *transport.Transport,
    gpa: std.mem.Allocator,
    user: []const u8,
    service: []const u8,
    algorithm: []const u8,
    blob: []const u8,
    signature: ?[]const u8,
) UserauthError!void {
    const buf = try gpa.alloc(u8, 512 + user.len + service.len + algorithm.len +
        blob.len + if (signature) |s| s.len else 0);
    defer gpa.free(buf);
    var w: std.Io.Writer = .fixed(buf);
    try w.writeByte(@backingInt(messages.MessageType.SSH_MSG_USERAUTH_REQUEST));
    try messages.writeString(&w, user);
    try messages.writeString(&w, service);
    try messages.writeString(&w, "publickey");
    try w.writeByte(if (signature != null) 1 else 0);
    try messages.writeString(&w, algorithm);
    try messages.writeString(&w, blob);
    if (signature) |s| try messages.writeString(&w, s);
    return t.sendPacket(w.buffered());
}

const FailureReply = struct { allowed: MethodSet, partial: bool };

const AuthReply = union(enum) {
    success,
    failure: FailureReply,
    /// The PK_OK body after the message number (borrowed from the scratch;
    /// for `password` the same number is PASSWD_CHANGEREQ).
    pk_ok: []const u8,
};

/// SSH_MSG_USERAUTH_FAILURE (§5.1): `name-list authentications that can
/// continue || boolean partial success`.
fn parseFailure(payload: []const u8) UserauthError!FailureReply {
    var c = Cursor{ .b = payload[1..] };
    const list = try c.string();
    const partial = try c.boolean();
    return .{ .allowed = parseMethodList(list), .partial = partial };
}

/// §5.4: string message || string language tag. Bounded, then handed to the
/// caller's seam if it has one — displaying it is still caller policy.
fn showBanner(payload: []const u8, banner: ?BannerHandler) UserauthError!void {
    var c = Cursor{ .b = payload[1..] };
    const msg = try c.string();
    if (msg.len > max_banner_len) return error.NameTooLong;
    const language = try c.string();
    if (banner) |h| h.show(msg, language);
}

/// Read packets until one is an authentication verdict, skipping the
/// informational messages RFC 4252/4253 allow at any point (BANNER, IGNORE,
/// DEBUG) and absorbing an RFC 8308 SSH_MSG_EXT_INFO. Anything else from the
/// peer is a protocol error rather than something to guess about.
fn awaitAuthReply(t: *transport.Transport, scratch: []u8, banner: ?BannerHandler) UserauthError!AuthReply {
    var seen: usize = 0;
    while (seen < 64) : (seen += 1) {
        const pkt = try t.recvPacket(scratch);
        switch (@as(messages.MessageType, @fromBackingInt(@intCast(msgType(pkt))))) {
            .SSH_MSG_IGNORE, .SSH_MSG_DEBUG => continue,
            // RFC 8308 §2.4's SECOND opportunity: a server may send EXT_INFO
            // "immediately preceding" SSH_MSG_USERAUTH_SUCCESS, and §2.4 says
            // a client that sent `ext-info-c` "MUST accept a server's
            // SSH_MSG_EXT_INFO at both opportunities but MUST NOT require
            // it". Our `clientHandshake` always sends the indicator, so this
            // arm is not optional.
            .SSH_MSG_EXT_INFO => {
                try t.takeExtInfo(pkt.payload);
                continue;
            },
            .SSH_MSG_USERAUTH_BANNER => {
                try showBanner(pkt.payload, banner);
                continue;
            },
            .SSH_MSG_USERAUTH_SUCCESS => return .success,
            .SSH_MSG_USERAUTH_FAILURE => return .{ .failure = try parseFailure(pkt.payload) },
            .SSH_MSG_USERAUTH_PK_OK => return .{ .pk_ok = pkt.payload[1..] },
            .SSH_MSG_DISCONNECT => return error.ProtocolError,
            else => return error.ProtocolError,
        }
    }
    return error.ProtocolError;
}

// ── server side ────────────────────────────────────────────────────────────

/// Server policy hook: is `key_blob` an authorized key for `user`? The
/// equivalent of one line of an `authorized_keys` file. Storage/parsing of
/// that file is deliberately the caller's concern — this module never touches
/// the filesystem.
///
/// `algorithm` is the *signature* algorithm name from the request, which is
/// NOT always the key blob's own type name: RFC 8332 §3 pairs both
/// `rsa-sha2-256` and `rsa-sha2-512` with an `ssh-rsa`-typed blob (that
/// pairing is enforced by `transport.keyBlobTypeFor` before this hook is
/// called). A
/// callback that compares an `authorized_keys` line should compare
/// `key_blob` — the full wire blob, type prefix included, exactly what
/// `AuthKey.publicBlob` produces and what the base64 field of an
/// `authorized_keys` line decodes to — and treat `algorithm` as policy input
/// only (e.g. to refuse a weaker hash).
///
/// Called for BOTH phases of the §7 flow: once for the signature-less query
/// (deciding whether to answer SSH_MSG_USERAUTH_PK_OK) and again before
/// verifying the real signature. Returning true does NOT by itself
/// authenticate anyone: `serveUserauth` still requires a valid, session-id-
/// bound signature.
/// ⚠ `user`, `algorithm` and `key_blob` are all borrowed for the duration of
/// the call: they point into the packet scratch buffer the next packet
/// reuses. A hook that keeps any of them must copy it.
///
/// `ctx` is the caller's own state, handed back untouched — a bare `*const
/// fn` forced a server with two concurrent connections to keep its
/// `authorized_keys` policy in a global. Same idiom as
/// `transport.HostKeyVerifier`; leave `ctx` at `transport.no_context` for a
/// stateless hook.
pub const AuthorizedKeyCheck = struct {
    ctx: *anyopaque = transport.no_context,
    checkFn: *const fn (ctx: *anyopaque, user: []const u8, algorithm: []const u8, key_blob: []const u8) bool,

    // secret-api-ok: the blob is the client's PUBLIC key; the hook compares it with authorized_keys.
    pub fn check(self: AuthorizedKeyCheck, user: []const u8, algorithm: []const u8, key_blob: []const u8) bool {
        return self.checkFn(self.ctx, user, algorithm, key_blob);
    }
};

/// Server policy hook for the §8 `password` method. Implementations should
/// compare in constant time (`std.crypto.timing_safe.eql`) and rate-limit;
/// neither is this module's business.
///
/// ⚠ `user` and `password` are borrowed for the duration of the call only —
/// `password` points at the peer's plaintext secret inside `serveUserauth`'s
/// scratch buffer, which is scrubbed and freed when it returns. Copy nothing
/// unless you scrub your copy too.
pub const PasswordCheck = struct {
    ctx: *anyopaque = transport.no_context,
    checkFn: *const fn (ctx: *anyopaque, user: []const u8, password: []const u8) bool,

    pub fn check(self: PasswordCheck, user: []const u8, password: []const u8) bool {
        // The burn also covers the caller's hook (`checkFn` runs one frame
        // down), whose frames hold the peer's plaintext password.
        return burn.run(burn.password_burn, bool, checkBody, .{ self, user, password });
    }

    fn checkBody(self: PasswordCheck, user: []const u8, password: []const u8) bool {
        return self.checkFn(self.ctx, user, password);
    }
};

/// Server policy for RFC 4256 `keyboard-interactive`: one round of
/// `prompts` (SSH_MSG_USERAUTH_INFO_REQUEST), whose answers `checkFn`
/// judges — a password plus a one-time code, say. Compare in constant time.
///
/// ⚠ `user` and `answers` are borrowed for the duration of the call; the
/// answers are the peer's secrets inside `serveUserauth`'s scratch, which
/// is scrubbed and freed when it returns.
pub const KbdInteractiveCheck = struct {
    ctx: *anyopaque = transport.no_context,
    name: []const u8 = "",
    instruction: []const u8 = "",
    prompts: []const KbdPrompt,
    checkFn: *const fn (ctx: *anyopaque, user: []const u8, answers: []const []const u8) bool,
};

/// Why `serveUserauth` returned `error.AuthenticationFailed`.
///
/// RFC 4252 §5.1 gives the *wire* no field for a reason — SSH_MSG_USERAUTH_
/// FAILURE carries a method name-list and a partial-success flag and nothing
/// else, and that is deliberate: telling an unauthenticated peer why it
/// failed is an oracle. This is for the SERVER's own operator instead — the
/// distinction `sshd` writes into its log and nothing reaches the client.
/// Set through `AuthConfig.failure`; the last refusal wins, which is the one
/// worth logging.
pub const AuthFailure = enum {
    /// The peer offered no method this server has enabled — including the
    /// conventional §5.2 `"none"` probe, and a request for a service other
    /// than `ssh-connection`.
    no_acceptable_method,
    /// The `publickey` request named a signature algorithm this module
    /// cannot verify at all.
    unsupported_algorithm,
    /// The `publickey` request's parts disagree with each other: the key
    /// blob's type is not the one the named algorithm implies (RFC 8332 §3's
    /// `rsa-sha2-*`/`ssh-rsa` pairing included), or the signature blob names
    /// a different algorithm than the request did. The "announce ed25519,
    /// present an RSA blob" confusion shape.
    algorithm_mismatch,
    /// `AuthConfig.authorized_key` said no. The hook's own richer reason
    /// (no such user, key not in the file, key revoked) belongs in its own
    /// `ctx` — it has one now.
    unauthorized_key,
    /// The key was authorized, but the signature over the session-id-bound
    /// request blob did not verify. A replay, or a client signing against
    /// another connection's session id.
    bad_signature,
    /// `AuthConfig.password` said no.
    wrong_password,
    /// `AuthConfig.keyboard_interactive` said no to the answers (or the
    /// client answered a different number of prompts than it was asked).
    wrong_answers,
    /// The peer sent SSH_MSG_DISCONNECT instead of another credential.
    peer_disconnected,
    /// The deciding callback accepted, but the permissions it granted carry
    /// a `source-address` critical option that `AuthConfig.remote_address`
    /// does not match — or no address was handed in, or the list does not
    /// parse (Go `checkSourceAddressCriticalOption`, OpenSSH alike).
    source_address_denied,
    /// `AuthConfig.hostbased` (or `callbacks.hostbased`) refused the client
    /// host, its key or its user.
    unauthorized_host,
    /// `gssapi-with-mic`: the request named no Kerberos V5 mechanism, the
    /// context could not be established, the MIC did not verify, or
    /// `GssapiServer.allow_login` refused the authenticated name.
    gssapi_refused,
};

/// The server half of RFC 4462 `gssapi-with-mic` (`AuthConfig.gssapi`; Go
/// `ServerConfig.GSSAPIWithMICConfig`): the caller's acceptor and the login
/// decision for the authenticated initiator name.
pub const GssapiServer = struct {
    ctx: ?*anyopaque = null,
    /// A new acceptor context for one attempt (gss_accept_sec_context with
    /// the server's own credentials).
    start: *const fn (ctx: ?*anyopaque, gpa: std.mem.Allocator) gssapi.Error!gssapi.ServerContext,
    /// Go `AllowLogin`: may `src_name` (e.g. `alice@EXAMPLE.COM`) log in as
    /// `req.user`? Called after the MIC verified.
    allow_login: *const fn (ctx: ?*anyopaque, req: *const AuthRequest, src_name: []const u8) Decision,
};

/// Called synchronously, once, every time `serveUserauth` rejects a
/// credential — i.e. every time `AuthConfig.failure` would be written, not
/// just the last one before the call ultimately returns (A1 audit
/// S2). Optional (`AuthConfig.on_rejected`, default `null`, no behavior
/// change without it).
///
/// `AuthConfig.failure` already DOES hold the right answer after any of
/// `serveUserauth`'s error returns, not only `error.AuthenticationFailed` —
/// it is written unconditionally on every rejection — but a caller who only
/// reads it once the call has returned has no reliable way to tell "this
/// field holds a real answer" apart from "this field was never touched,
/// because no credential was ever rejected before some OTHER error (a
/// malformed first packet, say)". The common case: a client that gives up
/// after one rejected key and simply closes the TCP connection, with no SSH
/// disconnect message, makes `serveUserauth` return `error.EndOfStream`,
/// not `AuthenticationFailed` — `example-apps/ssh-demo` carries its own
/// `self.keys.why == .not_called` bookkeeping today only to work around
/// exactly that ambiguity.
///
/// This hook sidesteps it: it fires at the moment of rejection, before
/// there is any question of how the connection later ends, so the caller
/// never has to guess whether `failure` means anything.
///
/// ⚠ `user` is borrowed for the duration of the call — same warning as
/// `CommandHandler`'s `command`/`stdin` in `connection.zig` — it points
/// into `serveUserauth`'s own packet scratch buffer; copy it if kept.
/// `user` is `null` for `.peer_disconnected`: an `SSH_MSG_DISCONNECT` can
/// arrive before any `SSH_MSG_USERAUTH_REQUEST` names an identity at all.
///
/// `ctx` is the caller's own state, same idiom as `CommandHandler` and
/// `connection.ChannelOpenRejectedHandler`.
pub const RejectionHandler = struct {
    ctx: *anyopaque = transport.no_context,
    onFn: *const fn (ctx: *anyopaque, user: ?[]const u8, reason: AuthFailure) void,

    pub fn call(self: RejectionHandler, user: ?[]const u8, reason: AuthFailure) void {
        self.onFn(self.ctx, user, reason);
    }
};

// ── server: Go-shaped decisions (multi-step, permissions) ───────────────────

/// What an authentication callback grants a user (Go `Permissions`): the
/// OpenSSH certificate vocabulary — critical options (`force-command`,
/// `source-address`) and extensions (`permit-pty`, `permit-port-forwarding`)
/// — plus `extra` for the application's own per-login state. This module
/// enforces none of them; it carries them from the deciding callback to
/// `AuthResult.permissions`, and from there (`connection.ServeConfig.
/// permissions`) to every handler's `RequestInfo`. A server should refuse a
/// critical option it does not understand.
///
/// ⚠ Borrowed, not copied: the slices and `extra` belong to the callback's
/// `ctx` and must outlive the connection that serves them.
pub const Permissions = struct {
    pub const Option = struct { name: []const u8, value: []const u8 = "" };

    critical_options: []const Option = &.{},
    extensions: []const Option = &.{},
    extra: ?*anyopaque = null,

    pub fn criticalOption(self: Permissions, name: []const u8) ?[]const u8 {
        return find(self.critical_options, name);
    }

    pub fn extension(self: Permissions, name: []const u8) ?[]const u8 {
        return find(self.extensions, name);
    }

    fn find(options: []const Option, name: []const u8) ?[]const u8 {
        for (options) |o| if (std.mem.eql(u8, o.name, name)) return o.value;
        return null;
    }
};

/// A deciding callback's verdict on one credential (Go: `(*Permissions,
/// error)` with `PartialSuccessError`).
pub const Decision = union(enum) {
    /// Refused. The client is told SSH_MSG_USERAUTH_FAILURE, the attempt
    /// counts against `AuthConfig.max_attempts`, and `AuthConfig.failure`
    /// names the method's usual reason (`wrong_password`, …).
    reject,
    /// Authenticated, with these permissions.
    accept: Permissions,
    /// Right, but not enough (Go `PartialSuccessError{Next}`): the client is
    /// told FAILURE with `partial success` set (RFC 4252 §5.1), and from now
    /// on only the methods `next` enables can continue — with `next`'s
    /// callbacks deciding. The user name may not change after this. `next`
    /// is borrowed and must stay valid for the rest of `serveUserauth`; one
    /// that enables no method ends the call with `error.InvalidAuthConfig`.
    /// A partial success does not count as a failed attempt. Permissions
    /// are not carried across steps: the step that finally accepts grants
    /// them.
    partial: *const AuthCallbacks,

    pub const accepted: Decision = .{ .accept = .{} };
};

/// What every deciding callback is told about the request (Go's
/// `ConnMetadata`). Borrowed for the call.
pub const AuthRequest = struct {
    user: []const u8,
    /// Methods that already partially succeeded on this connection.
    completed: MethodSet,
    session_id: []const u8,
    /// `AuthConfig.remote_address` / `local_address`, as handed in (Go
    /// `RemoteAddr`/`LocalAddr`; this module never sees the socket).
    remote_address: ?std.Io.net.IpAddress = null,
    local_address: ?std.Io.net.IpAddress = null,
};

/// Go `PublicKeyCallback`: decide on `key_blob` (the wire blob) offered with
/// signature algorithm `algorithm`. Called for the §7 query (anything but
/// `.reject` answers PK_OK) and again for the signed request, whose verdict
/// counts only once the signature verifies. Same borrowing as
/// `AuthorizedKeyCheck`; it should be a pure function of its inputs.
pub const PublickeyCallback = struct {
    ctx: *anyopaque = transport.no_context,
    decideFn: *const fn (ctx: *anyopaque, req: *const AuthRequest, algorithm: []const u8, key_blob: []const u8) Decision,
};

/// Go `PasswordCallback`. Same burn and borrowing as `PasswordCheck`.
pub const PasswordCallback = struct {
    ctx: *anyopaque = transport.no_context,
    decideFn: *const fn (ctx: *anyopaque, req: *const AuthRequest, password: []const u8) Decision,

    pub fn decide(self: PasswordCallback, req: *const AuthRequest, password: []const u8) Decision {
        return burn.run(burn.password_burn, Decision, decideBody, .{ self, req, password });
    }

    fn decideBody(self: PasswordCallback, req: *const AuthRequest, password: []const u8) Decision {
        return self.decideFn(self.ctx, req, password);
    }
};

/// Go `KeyboardInteractiveCallback`: a dialogue of any number of rounds
/// (a PAM conversation, a password then a one-time code), each one
/// `prompter.challenge(...)`. A round the client did not answer properly
/// makes `challenge` return false; the callback should then return
/// `.reject` — and whatever it returns, it does not authenticate. An
/// `.accept` or `.partial` without one completed round is never honoured:
/// `serveUserauth` returns `error.InvalidAuthConfig`. Runs under a burn
/// (`kbd_burn`): its frames hold the peer's answers.
pub const KbdCallback = struct {
    ctx: *anyopaque = transport.no_context,
    decideFn: *const fn (ctx: *anyopaque, req: *const AuthRequest, prompter: *KbdPrompter) Decision,
};

/// Go `NoClientAuthCallback`: decide on a `none` request (no credential at
/// all) under `AuthConfig.no_client_auth`.
pub const NoneCallback = struct {
    ctx: *anyopaque = transport.no_context,
    decideFn: *const fn (ctx: *anyopaque, req: *const AuthRequest) Decision,
};

/// The client's side of a `hostbased` request (RFC 4252 §9), borrowed for
/// the call like every other peer string. `client_host` has one trailing
/// '.' removed (OpenSSH's client sends `host.example.`, `sshd` strips it
/// the same way). Whether that name belongs to the peer's address
/// (`AuthRequest.remote_address`; `sshd` asks reverse DNS unless
/// `HostbasedUsesNameFromPacketOnly`) and whether `key_blob` is that host's
/// key (`ssh_known_hosts`) are the hook's decisions.
pub const HostbasedRequest = struct {
    client_host: []const u8,
    client_user: []const u8,
    /// The signature algorithm the request names (as `AuthorizedKeyCheck`).
    algorithm: []const u8,
    /// The host's public key blob, type prefix included.
    key_blob: []const u8,
};

/// Server yes/no hook for `hostbased` (OpenSSH `HostbasedAuthentication`
/// with `shosts.equiv` + `ssh_known_hosts`): may `hb.client_user` on
/// `hb.client_host`, whose host key is `hb.key_blob`, log in as `user`? A
/// true still needs the host key's signature over the session-id-bound
/// request.
pub const HostbasedCheck = struct {
    ctx: *anyopaque = transport.no_context,
    checkFn: *const fn (ctx: *anyopaque, user: []const u8, hb: *const HostbasedRequest) bool,
};

/// The deciding form of `HostbasedCheck` (for `AuthCallbacks`). Its verdict
/// counts only once the signature verifies.
pub const HostbasedCallback = struct {
    ctx: *anyopaque = transport.no_context,
    decideFn: *const fn (ctx: *anyopaque, req: *const AuthRequest, hb: *const HostbasedRequest) Decision,
};

/// The deciding callbacks for one step (Go `ServerAuthCallbacks`). A method
/// is enabled when its field is set.
pub const AuthCallbacks = struct {
    publickey: ?PublickeyCallback = null,
    password: ?PasswordCallback = null,
    keyboard_interactive: ?KbdCallback = null,
    hostbased: ?HostbasedCallback = null,
};

/// Go `VerifiedPublicKeyCallback`: called once a client has PROVED it holds
/// a key the `publickey` hook or callback accepted (the signature verified),
/// with the permissions that accepted it (`granted`; empty for the yes/no
/// hook). Its `Decision` is the step's verdict: `.accept` with these or other
/// permissions, `.reject`, or `.partial`. While it is set, the publickey
/// callback itself may not answer `.partial` (`error.InvalidAuthConfig`, Go:
/// "invalid library usage"). It changes nothing about which methods are
/// offered, and it is not called for the §7 query. Same borrowing as
/// `PublickeyCallback`.
pub const VerifiedPublickeyCallback = struct {
    ctx: *anyopaque = transport.no_context,
    decideFn: *const fn (ctx: *anyopaque, req: *const AuthRequest, algorithm: []const u8, key_blob: []const u8, granted: Permissions) Decision,
};

/// Go `BannerCallback`: the SSH_MSG_USERAUTH_BANNER for this connection,
/// asked once, when the first USERAUTH_REQUEST arrives (the user name is
/// known then). `null` or `""` sends none. The text must stay valid until
/// the callback returns and fit `max_sent_banner_len`.
pub const BannerCallback = struct {
    ctx: *anyopaque = transport.no_context,
    bannerFn: *const fn (ctx: *anyopaque, req: *const AuthRequest) ?[]const u8,
};

/// What one USERAUTH_REQUEST came to, for `AuthLogHandler`.
pub const AuthOutcome = union(enum) {
    /// SSH_MSG_USERAUTH_SUCCESS was sent.
    accepted,
    /// A partial success (`Decision.partial`).
    partial,
    /// Refused, with the reason `AuthConfig.failure` records.
    rejected: AuthFailure,
};

/// Go `AuthLogCallback`: called after the verdict on every
/// USERAUTH_REQUEST — successes and partial successes as well as refusals
/// (`on_rejected` sees refusals only) — with the method name as the client
/// sent it (an unknown one included). Not called for a §7 `publickey` query
/// answered PK_OK, which is no verdict (Go skips it too). `req` and
/// `method` are borrowed for the call.
pub const AuthLogHandler = struct {
    ctx: *anyopaque = transport.no_context,
    onFn: *const fn (ctx: *anyopaque, req: *const AuthRequest, method: []const u8, outcome: AuthOutcome) void,
};

/// The connection before authentication, handed to `PreAuthHandler` (Go
/// `ServerPreAuthConn`). Valid for the duration of the call only — Go lets
/// an application keep it until authentication ends, which needs a handle
/// this module does not have; a banner later in the dialogue is
/// `BannerCallback`'s.
pub const PreAuthConn = struct {
    t: *transport.Transport,
    session_id: []const u8,
    remote_address: ?std.Io.net.IpAddress,
    local_address: ?std.Io.net.IpAddress,

    /// Send an SSH_MSG_USERAUTH_BANNER (§5.4) now, before any request is
    /// read. At most `max_sent_banner_len` bytes (`error.NameTooLong`).
    // secret-api-ok: the banner is public; the packet is encrypted under `Transport.sendPacket` -> `writePacket`'s record burn.
    pub fn sendBanner(self: *const PreAuthConn, message: []const u8) UserauthError!void {
        return sendBannerPacket(self.t, message);
    }
};

/// Go `PreAuthConnCallback`: called once when `serveUserauth` starts, before
/// the first request is read (rate limiting by address, a banner chosen by
/// address, a log line).
pub const PreAuthHandler = struct {
    ctx: *anyopaque = transport.no_context,
    onFn: *const fn (ctx: *anyopaque, conn: *const PreAuthConn) void,
};

/// The server's half of an RFC 4256 dialogue, handed to a `KbdCallback`
/// (Go's `KeyboardInteractiveChallenge` argument).
pub const KbdPrompter = struct {
    t: *transport.Transport,
    scratch: []u8,
    rounds: u32 = 0,
    /// Rounds the client answered properly. `.accept`/`.partial` from a
    /// callback that never completed one is `error.InvalidAuthConfig`.
    answered: u32 = 0,
    state: State = .ok,
    err: UserauthError = error.ProtocolError,
    /// The message that arrived instead of an INFO_RESPONSE (`.abandoned`).
    pending: ?transport.Packet = null,

    const State = enum { ok, refused, abandoned, failed };

    /// Ask one round: SSH_MSG_USERAUTH_INFO_REQUEST with `prompts`, then the
    /// client's INFO_RESPONSE into `answers` (one per prompt, same length).
    /// True: `answers` holds the client's answers — the peer's secrets,
    /// borrowed until the next `challenge` or the callback's return, then
    /// scrubbed. False: no usable answer — more answers or fewer than
    /// prompts, a malformed response, more than `max_kbd_rounds` rounds, a
    /// transport error, or a client that moved on to another request (RFC
    /// 4252 §5 lets it abandon the dialogue; `serveUserauth` serves that
    /// request next). After a false every further call is false.
    pub fn challenge(
        self: *KbdPrompter,
        name: []const u8,
        instruction: []const u8,
        prompts: []const KbdPrompt,
        answers: [][]const u8,
    ) bool {
        if (self.state != .ok) return false;
        return self.challengeInner(name, instruction, prompts, answers) catch |e| {
            self.state = .failed;
            self.err = e;
            return false;
        };
    }

    fn challengeInner(
        self: *KbdPrompter,
        name: []const u8,
        instruction: []const u8,
        prompts: []const KbdPrompt,
        answers: [][]const u8,
    ) UserauthError!bool {
        if (prompts.len > max_kbd_prompts or answers.len != prompts.len) return error.InvalidAuthConfig;
        self.rounds += 1;
        if (self.rounds > max_kbd_rounds) {
            self.state = .refused;
            return false;
        }
        {
            var len: usize = 64 + name.len + instruction.len;
            for (prompts) |p| len += 8 + p.text.len;
            var buf: [8192]u8 = undefined;
            if (len > buf.len) return error.NameTooLong;
            var w: std.Io.Writer = .fixed(&buf);
            try w.writeByte(messages.msg_userauth_info_request);
            try messages.writeString(&w, name);
            try messages.writeString(&w, instruction);
            try messages.writeString(&w, ""); // language tag
            var nb: [4]u8 = undefined;
            std.mem.writeInt(u32, &nb, @intCast(prompts.len), .big);
            try w.writeAll(&nb);
            for (prompts) |p| {
                try messages.writeString(&w, p.text);
                try w.writeByte(@intFromBool(p.echo));
            }
            try self.t.sendPacket(w.buffered());
        }
        // Scrub the previous round's answers before the next lands.
        std.crypto.secureZero(u8, self.scratch);
        const pkt = try self.t.recvPacket(self.scratch);
        if (msgType(pkt) != messages.msg_userauth_info_response) {
            // A new USERAUTH_REQUEST (abandoning this dialogue), a
            // DISCONNECT, or junk: `serveUserauth`'s loop decides which.
            self.state = .abandoned;
            self.pending = pkt;
            return false;
        }
        var c = Cursor{ .b = pkt.payload[1..] };
        const n = c.uint32() catch return self.refuse();
        if (n != prompts.len) return self.refuse();
        for (answers) |*a| {
            a.* = c.string() catch return self.refuse();
            if (a.len > max_password_len) return self.refuse();
        }
        if (!c.atEnd()) return self.refuse();
        self.answered += 1;
        return true;
    }

    fn refuse(self: *KbdPrompter) bool {
        self.state = .refused;
        return false;
    }
};

pub const AuthConfig = struct {
    /// Enables the `publickey` method when set (a yes/no hook; for
    /// permissions or a multi-step login use `callbacks.publickey`).
    authorized_key: ?AuthorizedKeyCheck = null,
    /// Enables the `password` method when set (or `callbacks.password`).
    password: ?PasswordCheck = null,
    /// Enables RFC 4462 `gssapi-with-mic` when set (Kerberos V5 through the
    /// caller's GSS-API). Off by default: a server without it never lists
    /// the method. Active in the first step only (not after a partial
    /// success), next to hooks or callbacks alike.
    gssapi: ?GssapiServer = null,
    /// Enables the RFC 4256 `keyboard-interactive` method with one fixed
    /// round when set (or `callbacks.keyboard_interactive`, any number).
    keyboard_interactive: ?KbdInteractiveCheck = null,
    /// The deciding callbacks of the first step (Go's `ServerConfig`
    /// callbacks): they may grant `Permissions` and ask for another method
    /// (`Decision.partial`). Use either these callbacks or the hook fields
    /// above, never both — not even for different methods
    /// (`error.InvalidAuthConfig`): a hook-enabled method is active in the
    /// first step and would let a client skip a partial-success chain.
    callbacks: AuthCallbacks = .{},
    /// Accept the `none` method — no credential at all (Go `NoClientAuth`).
    /// Never after a partial success.
    no_client_auth: bool = false,
    /// With `no_client_auth`: decide each `none` request instead of
    /// accepting it (Go `NoClientAuthCallback`).
    no_client_auth_callback: ?NoneCallback = null,
    /// Optional SSH_MSG_USERAUTH_BANNER (§5.4) sent once, before the first
    /// verdict. At most `max_sent_banner_len` bytes: a longer one ends
    /// `serveUserauth` with `error.NameTooLong` before anything is sent.
    banner: ?[]const u8 = null,
    /// Rejected *credentials* tolerated before giving up with
    /// `error.AuthenticationFailed` (OpenSSH `MaxAuthTries` and Go's
    /// default: 6). The client's first `none` probe is free, as in Go and
    /// OpenSSH; a partial success is not a rejection.
    ///
    /// The first `max_free_pk_queries` refused `publickey` queries are not
    /// counted here either.
    ///
    /// This is a credential budget, not a time budget. Messages that
    /// produce no verdict — SSH_MSG_IGNORE, SSH_MSG_DEBUG, the RFC 4252 §7
    /// signature-less `publickey` query (answered PK_OK) — do not consume
    /// it; every USERAUTH_REQUEST, those queries included, counts against
    /// `max_auth_requests` (128, Go's backstop) instead. There is no
    /// OpenSSH-style `LoginGraceTime` here and there cannot be: this module
    /// never owns the socket (see SPEC.md → Threat model), so the read
    /// deadline belongs to the caller that does.
    max_attempts: u32 = 6,
    /// How many refused `publickey` queries (RFC 4252 §7, no signature; the
    /// key is not authorized) of one connection do not count against
    /// `max_attempts` (OpenSSH `PubkeyAuthOptions max-pk-ok`, default 6).
    /// An agent offers its keys one after another, so with both defaults the
    /// twelfth key it holds still gets in and the thirteenth does not (the
    /// client's `none` probe being free as usual). Everything else counts at
    /// once: a refused signed request, an algorithm this server does not
    /// verify. 0 counts every refused query. A query answered PK_OK is never
    /// counted. A free refusal is still reported to `failure`, `on_rejected`
    /// and `on_auth`, and `max_auth_requests` bounds all requests.
    max_free_pk_queries: u32 = 6,
    /// Optional out-pointer for why authentication failed — the same idiom
    /// `transport.HostKeyPolicy.failure` and `sntp`'s Kiss-o'-Death code use,
    /// because `error.AuthenticationFailed` cannot carry a payload. Written
    /// on every refusal (not just the one that ultimately ends the call), so
    /// after `serveUserauth` returns it holds the LAST one: what a server
    /// would log. Untouched on success, and untouched if the call returns
    /// without ever rejecting a credential (e.g. a malformed first packet).
    /// ⚠ It is NOT only meaningful when the call returns
    /// `error.AuthenticationFailed` specifically — a peer that simply closes
    /// the connection after one rejected credential makes this return
    /// `error.EndOfStream` instead, and `failure` already holds the right
    /// answer even then (A1 audit S2). If you need to tell "holds
    /// a real answer" apart from "never touched" without tracking that
    /// yourself, use `on_rejected` below instead of this field.
    failure: ?*AuthFailure = null,
    /// See `RejectionHandler` above. `null` (default) keeps today's
    /// behavior exactly: `failure` is still written on every rejection,
    /// this only adds an optional, unambiguous way to observe it.
    on_rejected: ?RejectionHandler = null,
    /// Enables the RFC 4252 §9 `hostbased` method when set (a yes/no hook;
    /// or `callbacks.hostbased`).
    hostbased: ?HostbasedCheck = null,
    /// A banner chosen per connection (Go `BannerCallback`), instead of the
    /// static `banner` — both set is `error.InvalidAuthConfig`.
    banner_callback: ?BannerCallback = null,
    /// Every verdict, successes included (Go `AuthLogCallback`).
    on_auth: ?AuthLogHandler = null,
    /// A second decision once a `publickey` signature verified (Go
    /// `VerifiedPublicKeyCallback`).
    publickey_verified: ?VerifiedPublickeyCallback = null,
    /// Called once before the first request is read (Go
    /// `PreAuthConnCallback`).
    pre_auth: ?PreAuthHandler = null,
    /// The peer's address (Go `ConnMetadata.RemoteAddr`): this module never
    /// sees the socket, so the caller that accepted it hands it in. Passed
    /// to every callback in `AuthRequest`, and what the `source-address`
    /// critical option is checked against — with `null`, a grant that
    /// carries `source-address` is refused (as Go does without an address).
    remote_address: ?std.Io.net.IpAddress = null,
    /// The local address the peer connected to (Go `LocalAddr`); passed on
    /// only.
    local_address: ?std.Io.net.IpAddress = null,
};

/// Every SSH_MSG_USERAUTH_REQUEST counts against this, whatever its outcome
/// (Go `maxAuthServerAttempts`): the backstop against a client that loops
/// without ever being refused (queries, partial successes).
pub const max_auth_requests = 128;

/// Outcome of a successful `serveUserauth`. The user name is copied into a
/// fixed buffer (bounded by `max_user_len`) so the caller has no allocation
/// to free and no pointer into the packet scratch.
pub const AuthResult = struct {
    user_buf: [max_user_len]u8 = undefined,
    user_len: usize = 0,
    /// The method of the final, successful step (`.none` under
    /// `AuthConfig.no_client_auth`).
    method: AuthMethod = .publickey,
    /// Methods that partially succeeded before it, in a multi-step login
    /// (`Decision.partial`); empty for a single-step one.
    completed: MethodSet = .empty,
    /// What the deciding callback granted (`Decision.accept`); empty for the
    /// bool-returning hooks. Borrowed from the callback — see `Permissions`.
    /// Hand it on with `connection.ServeConfig.permissions`.
    permissions: Permissions = .{},

    pub fn user(self: *const AuthResult) []const u8 {
        return self.user_buf[0..self.user_len];
    }
};

/// Server: drive RFC 4252 to a verdict on `t`.
///
/// Returns the authenticated identity on SSH_MSG_USERAUTH_SUCCESS. Every
/// rejected attempt costs one of `config.max_attempts`; exhausting them
/// yields `error.AuthenticationFailed`. A deciding callback
/// (`config.callbacks`) may answer `Decision.partial` to require another
/// method first (RFC 4252 §5.1 partial success, Go `PartialSuccessError`);
/// the result then lists the steps in `AuthResult.completed`.
/// Receiving something that is not an SSH_MSG_USERAUTH_REQUEST at all —
/// notably a client that tries to open a channel *before* authenticating —
/// is `error.ProtocolError`: the connection protocol is unreachable until
/// this function has returned successfully.
///
/// Call after `server.serverHandshake`/`accept` (which already answered the
/// client's SSH_MSG_SERVICE_REQUEST for `ssh-userauth`).
// burn-arms-ok: a message/method dispatcher: the password arm burns through PasswordCheck/PasswordCallback (password_burn), publickey verification and the other arms handle public data only.
pub fn serveUserauth(
    t: *transport.Transport,
    gpa: std.mem.Allocator,
    config: AuthConfig,
) UserauthError!AuthResult {
    const sid = try sessionId(t);
    var active = try Active.initial(config);
    if (active.methods().count() == 0 and !config.no_client_auth) return error.InvalidAuthConfig;
    if (config.banner != null and config.banner_callback != null) return error.InvalidAuthConfig;

    if (config.pre_auth) |h| h.onFn(h.ctx, &.{
        .t = t,
        .session_id = sid,
        .remote_address = config.remote_address,
        .local_address = config.local_address,
    });

    // No re-exchange a peer nobody knows yet asks for: one of CPU each.
    t.refuse_peer_rekey = true;
    defer t.refuse_peer_rekey = false;

    const scratch = try gpa.alloc(u8, scratch_len);
    // The §8 `password` method delivers the peer's plaintext secret straight
    // into this buffer, so the server half owes the same scrub the client
    // half (`authenticatePassword`) already does for its request buffer —
    // otherwise a successful login leaves the password sitting in freed heap
    // for whatever allocates next. Unconditional: the failure and error
    // paths carry the same plaintext.
    defer {
        std.crypto.secureZero(u8, scratch);
        gpa.free(scratch);
    }

    var banner_sent = false;
    var failures: u32 = 0;
    var requests: u32 = 0;
    var none_requests: u32 = 0;
    var refused_queries: u32 = 0;
    var completed: MethodSet = .empty;
    // After a partial success the user may not change (Go, OpenSSH).
    var locked_user: [max_user_len]u8 = undefined;
    var locked_len: ?usize = null;
    var pending: ?transport.Packet = null;
    while (true) {
        if (failures >= config.max_attempts or requests >= max_auth_requests) break;
        const pkt = if (pending) |p| p else try t.recvPacket(scratch);
        pending = null;
        switch (@as(messages.MessageType, @fromBackingInt(@intCast(msgType(pkt))))) {
            .SSH_MSG_IGNORE, .SSH_MSG_DEBUG => continue,
            .SSH_MSG_DISCONNECT => {
                if (config.failure) |out| out.* = .peer_disconnected;
                if (config.on_rejected) |h| h.call(null, .peer_disconnected);
                return error.AuthenticationFailed;
            },
            .SSH_MSG_USERAUTH_REQUEST => {},
            // RFC 4252: the connection protocol only becomes available after
            // SSH_MSG_USERAUTH_SUCCESS. A CHANNEL_OPEN here is a client
            // trying to skip authentication.
            else => {
                t.sendDisconnect(.protocol_error, "expected SSH_MSG_USERAUTH_REQUEST") catch {};
                return error.ProtocolError;
            },
        }
        requests += 1;

        if (!banner_sent) {
            if (config.banner) |b| try sendBannerPacket(t, b);
        }

        var c = Cursor{ .b = pkt.payload[1..] };
        const user = try c.string();
        const service = try c.string();
        const method_name = try c.string();
        if (user.len > max_user_len or service.len > max_service_len)
            return error.NameTooLong;
        if (locked_len) |n| if (!std.mem.eql(u8, user, locked_user[0..n])) {
            t.sendDisconnect(.protocol_error, "user changed after partial success") catch {};
            return error.ProtocolError;
        };

        // The user name, out of the scratch the next packet reuses
        // (keyboard-interactive reads its answers there).
        var res = AuthResult{ .completed = completed };
        @memcpy(res.user_buf[0..user.len], user);
        res.user_len = user.len;
        const req: AuthRequest = .{
            .user = res.user(),
            .completed = completed,
            .session_id = sid,
            .remote_address = config.remote_address,
            .local_address = config.local_address,
        };
        if (!banner_sent) {
            banner_sent = true;
            // Go calls its BannerCallback here: once, the user name known.
            if (config.banner_callback) |h| if (h.bannerFn(h.ctx, &req)) |b| if (b.len > 0) try sendBannerPacket(t, b);
        }
        const method = AuthMethod.fromWire(method_name);
        const is_none = method != null and method.? == .none;
        if (is_none) none_requests += 1;

        var step: Step = blk: {
            // §5: authenticating for any service other than the connection
            // protocol is not something this module supports.
            if (!std.mem.eql(u8, service, connection_service)) break :blk .{ .rejected = .no_acceptable_method };
            const m = method orelse break :blk .{ .rejected = .no_acceptable_method };
            break :blk switch (m) {
                .publickey => if (active.pk) |hook|
                    try servePublickey(t, &c, &req, service, hook, config.publickey_verified)
                else
                    .{ .rejected = .no_acceptable_method },
                .hostbased => if (active.hb) |hook|
                    try serveHostbased(&c, &req, service, hook)
                else
                    .{ .rejected = .no_acceptable_method },
                .password => if (active.pw) |hook| pw: {
                    const change = try c.boolean();
                    const password = try c.string();
                    if (password.len > max_password_len) return error.NameTooLong;
                    // The §8 password-change sub-protocol is not served.
                    if (change) break :pw .{ .rejected = .wrong_password };
                    break :pw decided(switch (hook) {
                        .check => |h| if (h.check(req.user, password)) Decision.accepted else .reject,
                        .callback => |h| h.decide(&req, password),
                    }, .wrong_password);
                } else .{ .rejected = .no_acceptable_method },
                .keyboard_interactive => if (active.kbd) |hook|
                    try serveKbdInteractive(t, scratch, &req, hook)
                else
                    .{ .rejected = .no_acceptable_method },
                .gssapi_with_mic => if (active.gss) |g|
                    try serveGssapi(t, gpa, scratch, &c, &req, service, g)
                else
                    .{ .rejected = .no_acceptable_method },
                // §5.2: the conventional way to ask what can continue; a
                // login only under `no_client_auth`, never after a partial
                // success.
                .none => if (config.no_client_auth and locked_len == null)
                    decided(if (config.no_client_auth_callback) |h| h.decideFn(h.ctx, &req) else Decision.accepted, .no_acceptable_method)
                else
                    .{ .rejected = .no_acceptable_method },
            };
        };

        // Go: `source-address` binds every grant, whichever method made it.
        if (step == .accepted and !sourceAddressAllowed(step.accepted, config.remote_address))
            step = .{ .rejected = .source_address_denied };
        // A known method's name from the enum: keyboard-interactive has read
        // its answers into the scratch `method_name` points into.
        if (config.on_auth) |h| {
            const name = if (method) |mm| mm.wireName() else method_name;
            switch (step) {
                .pk_ok_sent => {},
                .accepted => h.onFn(h.ctx, &req, name, .accepted),
                .partial => h.onFn(h.ctx, &req, name, .partial),
                .rejected, .query_refused => |w| h.onFn(h.ctx, &req, name, .{ .rejected = w }),
                .abandoned => h.onFn(h.ctx, &req, name, .{ .rejected = abandonedWhy(method) }),
            }
        }

        switch (step) {
            .pk_ok_sent => continue,
            .rejected, .query_refused, .abandoned => {
                const why: AuthFailure = switch (step) {
                    .rejected, .query_refused => |w| w,
                    else => abandonedWhy(method),
                };
                if (config.failure) |out| out.* = why;
                if (config.on_rejected) |h| h.call(res.user(), why);
                // Go and OpenSSH: the client's first `none` probe is free.
                // And the first few refused queries (`max_free_pk_queries`).
                var free = false;
                if (step == .query_refused) {
                    free = refused_queries < config.max_free_pk_queries;
                    refused_queries += 1;
                }
                if (!free and (failures > 0 or !is_none or none_requests != 1)) failures += 1;
                switch (step) {
                    // The client moved on (RFC 4252 §5): no FAILURE for
                    // the dialogue it dropped; serve what it sent instead.
                    .abandoned => |p| pending = p,
                    else => try sendFailure(t, active.methods(), false),
                }
            },
            .accepted => |perms| {
                try sendSuccess(t);
                res.method = method.?;
                res.permissions = perms;
                return res;
            },
            .partial => |next| {
                completed.insert(method.?);
                active = .from(next);
                if (active.methods().count() == 0) return error.InvalidAuthConfig;
                if (locked_len == null) {
                    @memcpy(locked_user[0..res.user_len], res.user());
                    locked_len = res.user_len;
                }
                try sendFailure(t, active.methods(), true);
            },
        }
    }
    t.sendDisconnect(.no_more_auth_methods_available, "too many authentication attempts") catch {};
    return error.AuthenticationFailed;
}

/// The methods one step enables, each either a yes/no hook (`AuthConfig`'s
/// own fields) or a deciding callback (`AuthCallbacks`).
const Active = struct {
    pk: ?PkHook = null,
    pw: ?PwHook = null,
    kbd: ?KbdHook = null,
    hb: ?HbHook = null,
    gss: ?GssapiServer = null,

    fn initial(config: AuthConfig) UserauthError!Active {
        const cb = config.callbacks;
        // Hooks and callbacks never mix, not even for different methods: a
        // hook-enabled method is always active in the first step, so beside
        // a callback that starts a chain (`publickey` → partial → `password`)
        // a `password` hook would log in alone, skipping the chain.
        const any_hook = config.authorized_key != null or config.password != null or
            config.keyboard_interactive != null or config.hostbased != null;
        const any_callback = cb.publickey != null or cb.password != null or
            cb.keyboard_interactive != null or cb.hostbased != null;
        if (any_hook and any_callback) return error.InvalidAuthConfig;
        var a: Active = .from(&cb);
        if (config.authorized_key) |h| a.pk = .{ .check = h };
        if (config.password) |h| a.pw = .{ .check = h };
        if (config.keyboard_interactive) |h| a.kbd = .{ .check = h };
        if (config.hostbased) |h| a.hb = .{ .check = h };
        a.gss = config.gssapi;
        return a;
    }

    fn from(cb: *const AuthCallbacks) Active {
        return .{
            .pk = if (cb.publickey) |h| .{ .callback = h } else null,
            .pw = if (cb.password) |h| .{ .callback = h } else null,
            .kbd = if (cb.keyboard_interactive) |h| .{ .callback = h } else null,
            .hb = if (cb.hostbased) |h| .{ .callback = h } else null,
        };
    }

    fn methods(self: Active) MethodSet {
        var s: MethodSet = .empty;
        if (self.pk != null) s.insert(.publickey);
        if (self.pw != null) s.insert(.password);
        if (self.kbd != null) s.insert(.keyboard_interactive);
        if (self.hb != null) s.insert(.hostbased);
        if (self.gss != null) s.insert(.gssapi_with_mic);
        return s;
    }
};

const PkHook = union(enum) { check: AuthorizedKeyCheck, callback: PublickeyCallback };
const PwHook = union(enum) { check: PasswordCheck, callback: PasswordCallback };
const KbdHook = union(enum) { check: KbdInteractiveCheck, callback: KbdCallback };
const HbHook = union(enum) { check: HostbasedCheck, callback: HostbasedCallback };

/// How one request ended, server side.
const Step = union(enum) {
    accepted: Permissions,
    partial: *const AuthCallbacks,
    /// Refused, with the reason `AuthConfig.failure` records.
    rejected: AuthFailure,
    /// A §7 query (no signature) for a key that may not log in: refused, and
    /// free up to `AuthConfig.max_free_pk_queries`.
    query_refused: AuthFailure,
    /// The §7 query was answered PK_OK; not an attempt.
    pk_ok_sent,
    /// A keyboard-interactive dialogue the client left for this packet.
    abandoned: transport.Packet,
};

/// `serveUserauth`'s keyboard-interactive hooks (`KbdCallback.decideFn`,
/// `KbdInteractiveCheck.checkFn`): the answers live in their frames, and a
/// round's `sendPacket`/`recvPacket` runs under the same burn. Not measured;
/// the record burn plus the password burn, doubled. Kept here,
/// not in `burn.zig`, whose digest pins ctgrind's `pem` row.
const kbd_burn = 64 * 1024;

fn kbdDecide(hook: KbdHook, req: *const AuthRequest, prompter: *KbdPrompter) Decision {
    switch (hook) {
        .check => |kbd| {
            var answers: [max_kbd_prompts][]const u8 = undefined;
            const n = kbd.prompts.len;
            if (!prompter.challenge(kbd.name, kbd.instruction, kbd.prompts, answers[0..n])) return .reject;
            return if (kbd.checkFn(kbd.ctx, req.user, answers[0..n])) Decision.accepted else .reject;
        },
        .callback => |h| return h.decideFn(h.ctx, req, prompter),
    }
}

fn decided(d: Decision, why: AuthFailure) Step {
    return switch (d) {
        .reject => .{ .rejected = why },
        .accept => |p| .{ .accepted = p },
        .partial => |n| .{ .partial = n },
    };
}

/// The `keyboard-interactive` half of `serveUserauth` (RFC 4256 §3.2-§3.4):
/// the hook's rounds through a `KbdPrompter`, then its verdict.
fn serveKbdInteractive(t: *transport.Transport, scratch: []u8, req: *const AuthRequest, hook: KbdHook) UserauthError!Step {
    if (hook == .check and hook.check.prompts.len > max_kbd_prompts) return error.NameTooLong;
    var prompter: KbdPrompter = .{ .t = t, .scratch = scratch };
    // The answers are the peer's secrets, held in the hook's frames: the
    // same burn as the password hooks, deeper because `challenge` runs a
    // packet round trip under it.
    const d = burn.run(kbd_burn, Decision, kbdDecide, .{ hook, req, &prompter });
    return switch (prompter.state) {
        // A dialogue that never completed a round authenticates nobody,
        // whatever the callback answered: an `.accept` without asking is a
        // policy bug, reported as such rather than honoured.
        .ok => if (d != .reject and prompter.answered == 0) error.InvalidAuthConfig else decided(d, .wrong_answers),
        .refused => .{ .rejected = .wrong_answers },
        .abandoned => .{ .abandoned = prompter.pending.? },
        .failed => prompter.err,
    };
}

/// The `publickey` half of `serveUserauth`. `c` is positioned just after the
/// method name.
/// What an exchange the client dropped mid-way counts as.
fn abandonedWhy(method: ?AuthMethod) AuthFailure {
    return if (method != null and method.? == .gssapi_with_mic) .gssapi_refused else .wrong_answers;
}

/// RFC 4462 §3 from the server's side, after the request's method name:
/// pick Kerberos V5 from the offered OIDs (none: FAILURE, §3.2), answer
/// GSSAPI_RESPONSE, run the token exchange through the caller's acceptor,
/// then require the MIC (§3.5; an EXCHANGE_COMPLETE without integrity is
/// refused, as Go refuses it) over the §3.5 field and ask `allow_login`.
/// A new USERAUTH_REQUEST mid-exchange abandons it (§3.4).
fn serveGssapi(
    t: *transport.Transport,
    gpa: std.mem.Allocator,
    scratch: []u8,
    c: *Cursor,
    req: *const AuthRequest,
    service: []const u8,
    g: GssapiServer,
) UserauthError!Step {
    const n = try c.uint32();
    if (n > 32) return error.ProtocolError;
    var found = false;
    for (0..n) |_| {
        if (std.mem.eql(u8, try c.string(), &gssapi.krb5_oid)) found = true;
    }
    if (!found) return .{ .rejected = .gssapi_refused };
    // `service` lives in the scratch the next packet overwrites.
    var svc_buf: [max_service_len]u8 = undefined;
    @memcpy(svc_buf[0..service.len], service);
    const svc = svc_buf[0..service.len];
    {
        var buf: [5 + gssapi.krb5_oid.len]u8 = undefined;
        var w: std.Io.Writer = .fixed(&buf);
        try w.writeByte(gssapi.msg_response);
        try messages.writeString(&w, &gssapi.krb5_oid);
        try t.sendPacket(w.buffered());
    }
    const ctx = g.start(g.ctx, gpa) catch |e| switch (e) {
        error.OutOfMemory => return error.OutOfMemory,
        error.GssFailed => return .{ .rejected = .gssapi_refused },
    };
    defer ctx.deinit();
    var rounds: usize = 0;
    var src_name: []const u8 = "";
    while (true) {
        rounds += 1;
        if (rounds > gssapi.max_rounds) return error.ProtocolError;
        const pkt = try t.recvPacket(scratch);
        switch (msgType(pkt)) {
            gssapi.msg_token => {},
            @backingInt(messages.MessageType.SSH_MSG_USERAUTH_REQUEST) => return .{ .abandoned = pkt },
            @backingInt(messages.MessageType.SSH_MSG_IGNORE), @backingInt(messages.MessageType.SSH_MSG_DEBUG) => continue,
            gssapi.msg_errtok => return .{ .rejected = .gssapi_refused },
            else => return error.ProtocolError,
        }
        var tc = Cursor{ .b = pkt.payload[1..] };
        const tok = try tc.string();
        if (tok.len > max_gss_token_len) return error.ProtocolError;
        const st = ctx.accept(gpa, tok) catch |e| switch (e) {
            error.OutOfMemory => return error.OutOfMemory,
            error.GssFailed => return .{ .rejected = .gssapi_refused },
        };
        if (st.token.len > 0) {
            defer gpa.free(st.token);
            try sendGssToken(t, gpa, gssapi.msg_token, st.token);
        }
        if (st.complete) {
            src_name = st.src_name;
            break;
        }
    }
    while (true) {
        const pkt = try t.recvPacket(scratch);
        switch (msgType(pkt)) {
            gssapi.msg_mic => {
                var mc = Cursor{ .b = pkt.payload[1..] };
                const mic = try mc.string();
                var fb: [max_user_len + max_service_len + 96]u8 = undefined;
                var fw: std.Io.Writer = .fixed(&fb);
                gssapi.writeMicField(&fw, req.session_id, req.user, svc) catch return error.NameTooLong;
                ctx.verifyMic(fw.buffered(), mic) catch |e| switch (e) {
                    error.OutOfMemory => return error.OutOfMemory,
                    error.GssFailed => return .{ .rejected = .gssapi_refused },
                };
                return decided(g.allow_login(g.ctx, req, src_name), .gssapi_refused);
            },
            @backingInt(messages.MessageType.SSH_MSG_IGNORE), @backingInt(messages.MessageType.SSH_MSG_DEBUG) => continue,
            @backingInt(messages.MessageType.SSH_MSG_USERAUTH_REQUEST) => return .{ .abandoned = pkt },
            // No integrity protection: refused (Go: "not supported").
            gssapi.msg_exchange_complete => return .{ .rejected = .gssapi_refused },
            else => return error.ProtocolError,
        }
    }
}

fn servePublickey(
    t: *transport.Transport,
    c: *Cursor,
    req: *const AuthRequest,
    service: []const u8,
    hook: PkHook,
    verified: ?VerifiedPublickeyCallback,
) UserauthError!Step {
    const has_signature = try c.boolean();
    const algorithm = try c.string();
    const key_blob = try c.string();
    if (key_blob.len > max_key_blob_len) return error.NameTooLong;

    // The algorithm name must be one we can verify, and the key blob must be
    // of the type that algorithm implies (RFC 8332 §3 for the rsa-sha2-*
    // name/`ssh-rsa` blob-type split). Rejecting a mismatch here stops an
    // "announce ed25519, present an RSA blob" style confusion at the door.
    // An OpenSSH certificate (`certs`): the blob is the certificate, its
    // type the certificate type; the signature is the certified key's, under
    // the plain algorithm. Whether the certificate is any good is the
    // callback's question (`certs.CertChecker.publickeyCallback`).
    const cert_alg = certs.algorithmFor(algorithm);
    const want_blob_type = if (cert_alg) |ca| ca.cert_type else transport.keyBlobTypeFor(algorithm) orelse
        return .{ .rejected = .unsupported_algorithm };
    var kc = Cursor{ .b = key_blob };
    const blob_type = kc.string() catch return .{ .rejected = .algorithm_mismatch };
    if (!std.mem.eql(u8, blob_type, want_blob_type)) return .{ .rejected = .algorithm_mismatch };

    // Decided before the signature is checked (a refused key is never
    // verified); the verdict counts only once the signature verifies.
    const d: Decision = switch (hook) {
        .check => |h| if (h.check(req.user, algorithm, key_blob)) Decision.accepted else .reject,
        .callback => |h| h.decideFn(h.ctx, req, algorithm, key_blob),
    };
    if (d == .reject) return refusedKey(has_signature, .unauthorized_key);
    if (d == .partial and verified != null) return error.InvalidAuthConfig;
    // Go: a `source-address` the key's grant cannot meet fails the query
    // too, before the client signs.
    if (d == .accept and !sourceAddressAllowed(d.accept, req.remote_address))
        return refusedKey(has_signature, .source_address_denied);

    if (!has_signature) {
        // §7 query phase: SSH_MSG_USERAUTH_PK_OK || string alg || string blob.
        var buf: [max_key_blob_len + 256]u8 = undefined;
        var w: std.Io.Writer = .fixed(&buf);
        try w.writeByte(@backingInt(messages.MessageType.SSH_MSG_USERAUTH_PK_OK));
        try messages.writeString(&w, algorithm);
        try messages.writeString(&w, key_blob);
        try t.sendPacket(w.buffered());
        return .pk_ok_sent;
    }

    const signature = try c.string();
    if (signature.len > max_signature_len) return error.NameTooLong;

    // Reconstruct exactly what the client must have signed — with OUR
    // session id, never anything taken from the request. This is the
    // replay-prevention step (see the module doc comment).
    var to_sign: [max_key_blob_len + 2048]u8 = undefined;
    var bw: std.Io.Writer = .fixed(&to_sign);
    signedBlob(&bw, req.session_id, req.user, service, algorithm, key_blob) catch
        return error.NameTooLong;

    // `transport.verifySignature` dispatches on the KEY BLOB's type and, for
    // RSA, on the algorithm name inside the signature blob — so a signature
    // blob announcing a different algorithm than the request did cannot slip
    // through: it either fails to verify or is an unsupported algorithm.
    var sc = Cursor{ .b = signature };
    const sig_algorithm = sc.string() catch return .{ .rejected = .bad_signature };
    const want_sig_algorithm = if (cert_alg) |ca| ca.plain else algorithm;
    if (!std.mem.eql(u8, sig_algorithm, want_sig_algorithm)) return .{ .rejected = .algorithm_mismatch };

    var cert: certs.Certificate = undefined;
    const verify_type, const verify_blob = if (cert_alg != null) blk: {
        cert.parse(key_blob) catch return .{ .rejected = .bad_signature };
        const k = cert.key();
        break :blk .{ k.kind.name(), k.blob };
    } else .{ blob_type, key_blob };
    transport.verifySignature(verify_type, verify_blob, signature, bw.buffered()) catch |e| switch (e) {
        error.HostKeyVerificationFailed, error.ProtocolError => return .{ .rejected = .bad_signature },
        error.UnsupportedAlgorithm => return .{ .rejected = .unsupported_algorithm },
        else => return e,
    };
    if (verified) |h| if (d == .accept) return decided(h.decideFn(h.ctx, req, algorithm, key_blob, d.accept), .unauthorized_key);
    return decided(d, .unauthorized_key);
}

fn refusedKey(has_signature: bool, why: AuthFailure) Step {
    return if (has_signature) .{ .rejected = why } else .{ .query_refused = why };
}

/// The `hostbased` half of `serveUserauth` (RFC 4252 §9). `c` is positioned
/// just after the method name. No query phase: the request is signed.
fn serveHostbased(
    c: *Cursor,
    req: *const AuthRequest,
    service: []const u8,
    hook: HbHook,
) UserauthError!Step {
    const algorithm = try c.string();
    const key_blob = try c.string();
    const client_host = try c.string();
    const client_user = try c.string();
    const signature = try c.string();
    if (key_blob.len > max_key_blob_len or signature.len > max_signature_len or
        client_host.len > max_host_len or client_user.len > max_user_len) return error.NameTooLong;

    const want_blob_type = transport.keyBlobTypeFor(algorithm) orelse
        return .{ .rejected = .unsupported_algorithm };
    var kc = Cursor{ .b = key_blob };
    const blob_type = kc.string() catch return .{ .rejected = .algorithm_mismatch };
    if (!std.mem.eql(u8, blob_type, want_blob_type)) return .{ .rejected = .algorithm_mismatch };

    // `sshd` (auth2-hostbased.c) drops one trailing '.' the OpenSSH client
    // appends; the signature still covers the name as sent.
    const host = if (std.mem.endsWith(u8, client_host, ".")) client_host[0 .. client_host.len - 1] else client_host;
    const hb: HostbasedRequest = .{ .client_host = host, .client_user = client_user, .algorithm = algorithm, .key_blob = key_blob };
    const d: Decision = switch (hook) {
        .check => |h| if (h.checkFn(h.ctx, req.user, &hb)) Decision.accepted else .reject,
        .callback => |h| h.decideFn(h.ctx, req, &hb),
    };
    if (d == .reject) return .{ .rejected = .unauthorized_host };

    var to_sign: [max_key_blob_len + 2048]u8 = undefined;
    var bw: std.Io.Writer = .fixed(&to_sign);
    signedBlobHostbased(&bw, req.session_id, req.user, service, algorithm, key_blob, client_host, client_user) catch
        return error.NameTooLong;
    var sc = Cursor{ .b = signature };
    const sig_algorithm = sc.string() catch return .{ .rejected = .bad_signature };
    if (!std.mem.eql(u8, sig_algorithm, algorithm)) return .{ .rejected = .algorithm_mismatch };
    transport.verifySignature(blob_type, key_blob, signature, bw.buffered()) catch |e| switch (e) {
        error.HostKeyVerificationFailed, error.ProtocolError => return .{ .rejected = .bad_signature },
        error.UnsupportedAlgorithm => return .{ .rejected = .unsupported_algorithm },
        else => return e,
    };
    return decided(d, .unauthorized_host);
}

/// The critical option Go and OpenSSH enforce themselves.
pub const source_address_option = "source-address";

/// Go `checkSourceAddressCriticalOption`: true unless `perms` carries a
/// `source-address` critical option — a comma-separated list of addresses
/// and CIDR blocks — that `remote` does not match. Like Go: no address
/// known, an empty value or an entry that parses as neither an address nor
/// a prefix all refuse; an IPv4-mapped IPv6 peer is matched as IPv4; host
/// bits in a prefix are ignored (`10.1.2.3/8` is `10.0.0.0/8`; OpenSSH
/// refuses such an entry).
pub fn sourceAddressAllowed(perms: Permissions, remote: ?std.Io.net.IpAddress) bool {
    const list = perms.criticalOption(source_address_option) orelse return true;
    const peer = (netaddr.Ip.fromStd(remote orelse return false)).unmap();
    var it = std.mem.splitScalar(u8, list, ',');
    while (it.next()) |entry| {
        if (netaddr.parseIp(entry)) |ip| {
            if (ip.unmap().eql(peer)) return true;
        } else if (netaddr.parsePrefix(entry)) |p| {
            if (unmapPrefix(p).contains(peer)) return true;
        } else return false;
    }
    return false;
}

/// `::ffff:a.b.c.d/n` with `n >= 96` as the IPv4 prefix it denotes (Go
/// compares such a network with an IPv4 peer through `To4`).
fn unmapPrefix(p: netaddr.Prefix) netaddr.Prefix {
    return switch (p.addr) {
        .v4 => p,
        .v6 => if (p.bits >= 96 and p.addr.unmap() == .v4) .{ .addr = p.addr.unmap(), .bits = p.bits - 96 } else p,
    };
}

fn sendSuccess(t: *transport.Transport) UserauthError!void {
    return t.sendPacket(&[_]u8{@backingInt(messages.MessageType.SSH_MSG_USERAUTH_SUCCESS)});
}

/// SSH_MSG_USERAUTH_FAILURE (§5.1): `name-list of methods that can continue
/// || boolean partial success`. `partial` is set only when a deciding
/// callback answered `Decision.partial`.
fn sendFailure(t: *transport.Transport, set: MethodSet, partial: bool) UserauthError!void {
    var buf: [128]u8 = undefined;
    var w: std.Io.Writer = .fixed(&buf);
    try w.writeByte(@backingInt(messages.MessageType.SSH_MSG_USERAUTH_FAILURE));
    var names: [5][]const u8 = undefined;
    var n: usize = 0;
    // OpenSSH sshd's order (`authmethods[]`), gssapi-with-mic after publickey.
    for ([_]AuthMethod{ .publickey, .gssapi_with_mic, .password, .keyboard_interactive, .hostbased }) |m| {
        if (!set.contains(m)) continue;
        names[n] = m.wireName();
        n += 1;
    }
    try messages.writeNameList(&w, names[0..n]);
    try w.writeByte(@intFromBool(partial));
    return t.sendPacket(w.buffered());
}

fn sendBannerPacket(t: *transport.Transport, banner: []const u8) UserauthError!void {
    if (banner.len > max_sent_banner_len) return error.NameTooLong;
    var buf: [max_sent_banner_len + 64]u8 = undefined;
    var w: std.Io.Writer = .fixed(&buf);
    try w.writeByte(@backingInt(messages.MessageType.SSH_MSG_USERAUTH_BANNER));
    try messages.writeString(&w, banner);
    try messages.writeString(&w, ""); // language tag
    return t.sendPacket(w.buffered());
}

// ── tests ──────────────────────────────────────────────────────────────────
//
// The end-to-end client↔server userauth exchanges (positive and negative)
// live in `connection.zig`'s loopback harness, which drives the whole stack
// (transport → userauth → channels → exec). The tests here cover the pieces
// that can be checked without a connection.

test "signedBlob: exact RFC 4252 §7 field order and framing" {
    const t = std.testing;
    var buf: [256]u8 = undefined;
    var w: std.Io.Writer = .fixed(&buf);
    try signedBlob(&w, "SID", "alice", connection_service, "ssh-ed25519", "KEYBLOB");

    var c = Cursor{ .b = w.buffered() };
    try t.expectEqualStrings("SID", try c.string());
    try t.expectEqual(@as(u8, 50), try c.byte());
    try t.expectEqualStrings("alice", try c.string());
    try t.expectEqualStrings("ssh-connection", try c.string());
    try t.expectEqualStrings("publickey", try c.string());
    try t.expectEqual(true, try c.boolean());
    try t.expectEqualStrings("ssh-ed25519", try c.string());
    try t.expectEqualStrings("KEYBLOB", try c.string());
    try t.expect(c.atEnd());
}

test "signedBlob: a different session id yields a different signed message" {
    const t = std.testing;
    var b1: [256]u8 = undefined;
    var w1: std.Io.Writer = .fixed(&b1);
    try signedBlob(&w1, "SID-A", "alice", connection_service, "ssh-ed25519", "K");
    var b2: [256]u8 = undefined;
    var w2: std.Io.Writer = .fixed(&b2);
    try signedBlob(&w2, "SID-B", "alice", connection_service, "ssh-ed25519", "K");
    try t.expect(!std.mem.eql(u8, w1.buffered(), w2.buffered()));
}

test "sessionId borrows from the transport (regression: not a dead stack copy)" {
    const t = std.testing;
    var in_buf: [1]u8 = .{0};
    var r: std.Io.Reader = .fixed(&in_buf);
    var out_buf: [1]u8 = undefined;
    var w: std.Io.Writer = .fixed(&out_buf);
    var tr = transport.Transport.init(&r, &w);

    // No KEX yet → no session id to bind to, and userauth must refuse
    // rather than sign against garbage.
    try t.expectError(error.ProtocolError, sessionId(&tr));

    tr.session_id = transport.SessionId.from("0123456789abcdef");
    const s = try sessionId(&tr);
    try t.expectEqualStrings("0123456789abcdef", s);
    // Must alias the transport's own storage. Returning a slice into a
    // by-value copy of the optional's payload compiles fine and yields
    // whatever the stack happened to hold — which is how the signature ends
    // up bound to nothing at all.
    try t.expectEqual(@intFromPtr(&tr.session_id.?.bytes[0]), @intFromPtr(s.ptr));
}

/// Frame `payloads` as plaintext binary packets (the `.none` cipher state) so
/// a test can feed a crafted message stream straight into a server loop
/// without a socket or a KEX.
fn framePackets(out: []u8, payloads: []const []const u8) ![]const u8 {
    var w: std.Io.Writer = .fixed(out);
    var cipher: transport.CipherState = .plaintext;
    for (payloads) |p| try transport.writePacket(&w, &cipher, .os, p);
    return w.buffered();
}

// ── fuzz: the USERAUTH decode entry (RFC 4252), not the transport ──────────
//
// `serveUserauth`/`servePublickey` parse a pre-authentication peer's user,
// service, method, algorithm, key blob and signature with `messages.Cursor`.
// The module's transport-layer fuzz targets never reach this code, and this
// is the one decoder in the module that runs for a peer who has proved
// nothing at all — so it is the highest-value fuzz entry in the file.
/// ⛔ What this harness used to do, and why none of it happened. First draw
/// `valueRangeAtMost(u8, 1, 4)` — the minimum, **1** — so one message. The type
/// came from `boolWeighted(4, 1)`, false at the minimum, so the `else` arm's
/// `valueRangeAtMost(u8, 0, 255)` gave **0**, not `SSH_MSG_USERAUTH_REQUEST`.
/// The `boolWeighted(1, 1)` that was to build "a structurally plausible
/// request — the shape that actually reaches `servePublickey`'s
/// blob/signature decoding" was false as well, and the body length was 0. With
/// no corpus, the target replayed one input for ever: a single packet whose
/// whole payload is the octet `0x00`. Neither of the two shapes the comment
/// promises had ever been built, and `servePublickey` — called "the highest-
/// value fuzz entry in the file" three lines above — had never been entered.
///
/// ⭐ The seed is now a LIST of userauth payloads, each a `testkit.fuzz` slice
/// seed, ended by a zero-length one; the first draw is bytes, so the reach gate
/// is satisfied honestly, and the positive entries are written with this
/// module's own `messages.writeString`, because a USERAUTH_REQUEST is five
/// chained length-prefixed fields and arbitrary bytes are not one.
const UserauthCorpus = struct {
    store: [16384]u8 = undefined,
    used: usize = 0,
    entries: [24][]const u8 = undefined,
    counts: [24]usize = undefined,
    n: usize = 0,

    fn push(self: *UserauthCorpus, payloads: []const []const u8) void {
        const start = self.used;
        var at = start;
        for (payloads) |p| at += testkit.fuzz.seedInto(self.store[at..], p).len;
        at += testkit.fuzz.seedInto(self.store[at..], "").len; // the terminator
        self.entries[self.n] = self.store[start..at];
        self.counts[self.n] = payloads.len;
        self.used = at;
        self.n += 1;
    }

    /// A USERAUTH_REQUEST header: type, user, service, method. `rest` is
    /// whatever the method-specific parser is then handed.
    fn request(buf: []u8, user: []const u8, method: []const u8, rest: []const u8) []const u8 {
        var w: std.Io.Writer = .fixed(buf);
        w.writeByte(@backingInt(messages.MessageType.SSH_MSG_USERAUTH_REQUEST)) catch unreachable;
        messages.writeString(&w, user) catch unreachable;
        messages.writeString(&w, connection_service) catch unreachable;
        messages.writeString(&w, method) catch unreachable;
        w.writeAll(rest) catch unreachable;
        return w.buffered();
    }

    /// The `publickey` tail: a boolean, an algorithm name and a key blob —
    /// and, when the boolean is set, a signature. Both shapes matter:
    /// `false` is the "query" probe every real client sends first.
    fn publickeyTail(buf: []u8, signed: bool, algo: []const u8, blob: []const u8, sig: []const u8) []const u8 {
        var w: std.Io.Writer = .fixed(buf);
        w.writeByte(if (signed) 1 else 0) catch unreachable;
        messages.writeString(&w, algo) catch unreachable;
        messages.writeString(&w, blob) catch unreachable;
        if (signed) messages.writeString(&w, sig) catch unreachable;
        return w.buffered();
    }

    /// An `ssh-ed25519` public-key blob: the algorithm name and 32 octets.
    fn ed25519Blob(buf: []u8) []const u8 {
        var w: std.Io.Writer = .fixed(buf);
        messages.writeString(&w, "ssh-ed25519") catch unreachable;
        var key: [32]u8 = undefined;
        for (&key, 0..) |*b, i| b.* = @truncate(i *% 7 +% 1);
        messages.writeString(&w, &key) catch unreachable;
        return w.buffered();
    }

    /// The fuzz host/user key (the client's key in the harness too).
    fn fuzzKeyPair() std.crypto.sign.Ed25519.KeyPair {
        return std.crypto.sign.Ed25519.KeyPair.generateDeterministic(@as([32]u8, @splat(5))) catch unreachable;
    }

    fn keyBlob(buf: []u8, kp: std.crypto.sign.Ed25519.KeyPair) []const u8 {
        var w: std.Io.Writer = .fixed(buf);
        messages.writeString(&w, "ssh-ed25519") catch unreachable;
        messages.writeString(&w, &kp.public_key.toBytes()) catch unreachable;
        return w.buffered();
    }

    /// The `ssh-ed25519` signature blob over `msg`.
    fn sigBlob(buf: []u8, kp: std.crypto.sign.Ed25519.KeyPair, msg: []const u8) []const u8 {
        var w: std.Io.Writer = .fixed(buf);
        messages.writeString(&w, "ssh-ed25519") catch unreachable;
        const sig = kp.sign(msg, null) catch unreachable;
        messages.writeString(&w, &sig.toBytes()) catch unreachable;
        return w.buffered();
    }

    /// A `hostbased` request tail (RFC 4252 §9): algorithm, host key blob,
    /// client host, client user, signature (valid over the harness's session
    /// id for user `user`; one octet short when `good` is false).
    fn hostbasedTail(buf: []u8, user: []const u8, host: []const u8, cuser: []const u8, good: bool) []const u8 {
        const kp = fuzzKeyPair();
        var blob_buf: [128]u8 = undefined;
        const blob = keyBlob(&blob_buf, kp);
        var signed: [512]u8 = undefined;
        var sw: std.Io.Writer = .fixed(&signed);
        signedBlobHostbased(&sw, "fuzz-session-id", user, connection_service, "ssh-ed25519", blob, host, cuser) catch unreachable;
        var sig_buf: [128]u8 = undefined;
        var sig = sigBlob(&sig_buf, kp, sw.buffered());
        if (!good) sig = sig[0 .. sig.len - 1];
        var w: std.Io.Writer = .fixed(buf);
        messages.writeString(&w, "ssh-ed25519") catch unreachable;
        messages.writeString(&w, blob) catch unreachable;
        messages.writeString(&w, host) catch unreachable;
        messages.writeString(&w, cuser) catch unreachable;
        messages.writeString(&w, sig) catch unreachable;
        return w.buffered();
    }

    /// A SIGNED publickey tail whose signature the verifier accepts.
    fn signedPublickeyTail(buf: []u8, user: []const u8) []const u8 {
        const kp = fuzzKeyPair();
        var blob_buf: [128]u8 = undefined;
        const blob = keyBlob(&blob_buf, kp);
        var signed: [512]u8 = undefined;
        var sw: std.Io.Writer = .fixed(&signed);
        signedBlob(&sw, "fuzz-session-id", user, connection_service, "ssh-ed25519", blob) catch unreachable;
        var sig_buf: [128]u8 = undefined;
        return publickeyTail(buf, true, "ssh-ed25519", blob, sigBlob(&sig_buf, kp, sw.buffered()));
    }

    fn build(self: *UserauthCorpus) []const []const u8 {
        var blob_buf: [128]u8 = undefined;
        const blob = ed25519Blob(&blob_buf);

        var tail1: [256]u8 = undefined;
        const query = publickeyTail(&tail1, false, "ssh-ed25519", blob, "");
        var tail2: [512]u8 = undefined;
        const signed = publickeyTail(&tail2, true, "ssh-ed25519", blob, &(@as([83]u8, @splat(0x5a))));

        var r1: [512]u8 = undefined;
        var r2: [768]u8 = undefined;
        var r3: [256]u8 = undefined;
        var r4: [256]u8 = undefined;
        // ⭐ The publickey probe, then the signed request: the exact two
        // messages a real client sends, and the path into `servePublickey`.
        self.push(&.{ request(&r1, "alice", "publickey", query), request(&r2, "alice", "publickey", signed) });
        // The password method.
        var pw: [64]u8 = undefined;
        var pww: std.Io.Writer = .fixed(&pw);
        pww.writeByte(0) catch unreachable;
        messages.writeString(&pww, "hunter2") catch unreachable;
        self.push(&.{request(&r3, "bob", "password", pww.buffered())});
        // `none`, which a client sends to learn the method list.
        self.push(&.{request(&r4, "carol", "none", "")});
        // A publickey request whose tail is cut off after the boolean.
        var r5: [256]u8 = undefined;
        self.push(&.{request(&r5, "alice", "publickey", &[_]u8{1})});
        // A user string announcing 4 GiB — the oversize-string refusal.
        var r6: [64]u8 = undefined;
        var w6: std.Io.Writer = .fixed(&r6);
        w6.writeByte(@backingInt(messages.MessageType.SSH_MSG_USERAUTH_REQUEST)) catch unreachable;
        w6.writeAll(&[_]u8{ 0xff, 0xff, 0xff, 0xff }) catch unreachable;
        w6.writeAll("junk") catch unreachable;
        self.push(&.{w6.buffered()});
        // The single `0x00` payload the target replayed on every round.
        self.push(&.{&[_]u8{0}});
        self.push(&.{});
        //, auth orchestration. Server side: a password the
        // policy calls a partial success, then two keyboard-interactive
        // rounds (`FuzzPolicy`); and `none` for the one user the
        // `no_client_auth` callback admits.
        var m: [6]Msg = undefined;
        self.push(&.{
            m[0].password("alice", "partial").bytes(),
            m[1].kbd("alice").bytes(),
            m[2].infoResponse("a").bytes(),
            m[3].infoResponse("b").bytes(),
        });
        self.push(&.{m[4].request("guest", "none").bytes()});
        // Client side (the same stream read as the server's replies): the
        // none probe's FAILURE, a password partial success, one
        // INFO_REQUEST round, SUCCESS; and a bare SUCCESS to the probe.
        var c: [4]Msg = undefined;
        self.push(&.{
            c[0].failure("password,keyboard-interactive", false).bytes(),
            c[1].failure("keyboard-interactive", true).bytes(),
            c[2].begin(messages.msg_userauth_info_request).str("").str("i").str("").int(1).str("Code: ").byte(1).bytes(),
            c[3].begin(@backingInt(messages.MessageType.SSH_MSG_USERAUTH_SUCCESS)).bytes(),
        });
        self.push(&.{m[5].begin(@backingInt(messages.MessageType.SSH_MSG_USERAUTH_SUCCESS)).bytes()});
        // §9 hostbased: a valid request (the hook accepts, the signature
        // verifies), a host the hook refuses, a short signature, a request cut
        // off in the middle.
        var h1: [256]u8 = undefined;
        var h2: [256]u8 = undefined;
        var h3: [256]u8 = undefined;
        var h4: [256]u8 = undefined;
        var t1: [256]u8 = undefined;
        var t2: [256]u8 = undefined;
        var t3: [256]u8 = undefined;
        self.push(&.{request(&h1, "alice", "hostbased", hostbasedTail(&t1, "alice", "client.example.", "alice", true))});
        self.push(&.{request(&h2, "alice", "hostbased", hostbasedTail(&t2, "alice", "bad.example", "root", true))});
        self.push(&.{request(&h3, "alice", "hostbased", hostbasedTail(&t3, "alice", "client.example", "alice", false))});
        const cut = hostbasedTail(&t1, "alice", "client.example.", "alice", true);
        self.push(&.{request(&h4, "alice", "hostbased", cut[0 .. cut.len / 2])});
        // §7 publickey with a `source-address` grant (the policy turns a user
        // `sa=<list>` into a critical option): the query (checked before
        // PK_OK) and the signed request, for a list that matches the
        // harness's peer, one that does not, and a broken one.
        var s1: [256]u8 = undefined;
        var s2: [256]u8 = undefined;
        var s3: [256]u8 = undefined;
        var s4: [256]u8 = undefined;
        var pk1: [256]u8 = undefined;
        var pk2: [256]u8 = undefined;
        var pk3: [256]u8 = undefined;
        var q: [256]u8 = undefined;
        var blob2: [128]u8 = undefined;
        const kblob = keyBlob(&blob2, fuzzKeyPair());
        self.push(&.{
            request(&s1, "sa=192.0.2.0/24", "publickey", publickeyTail(&q, false, "ssh-ed25519", kblob, "")),
            request(&s2, "sa=192.0.2.0/24", "publickey", signedPublickeyTail(&pk1, "sa=192.0.2.0/24")),
        });
        self.push(&.{request(&s3, "sa=10.0.0.0/8", "publickey", signedPublickeyTail(&pk2, "sa=10.0.0.0/8"))});
        self.push(&.{request(&s4, "sa=192.0.2.0/24,garbage/99", "publickey", signedPublickeyTail(&pk3, "sa=192.0.2.0/24,garbage/99"))});
        // Client side: password CHANGEREQs (PK_OK's number, `string prompt ||
        // string language`), a partial-success FAILURE, SUCCESS to the
        // hostbased step; and a CHANGEREQ with a cut-off tail.
        var c2: [11]Msg = undefined;
        const pk_ok = @backingInt(messages.MessageType.SSH_MSG_USERAUTH_PK_OK);
        const ok = @backingInt(messages.MessageType.SSH_MSG_USERAUTH_SUCCESS);
        self.push(&.{
            c2[0].failure("password,hostbased", false).bytes(),
            c2[1].begin(pk_ok).str("expired").str("en").bytes(),
            c2[2].failure("hostbased", true).bytes(),
            c2[3].begin(ok).bytes(),
        });
        self.push(&.{
            c2[4].failure("password", false).bytes(),
            c2[5].begin(pk_ok).str("x").bytes(),
            c2[6].begin(ok).bytes(),
        });
        self.push(&.{
            c2[7].failure("password,hostbased", false).bytes(),
            c2[8].begin(pk_ok).str("expired").str("en").bytes(),
            c2[9].begin(pk_ok).str("again").str("").bytes(),
            c2[10].failure("hostbased", false).bytes(),
        });
        return self.entries[0..self.n];
    }
};

test "fuzz: serveUserauth never panics on an arbitrary userauth message stream" {
    var corpus: UserauthCorpus = .{};
    try std.testing.fuzz({}, fuzzServeUserauth, .{ .corpus = corpus.build() });
}

fn fuzzServeUserauth(_: void, smith: *std.testing.Smith) !void {
    // The first draw is taken here, byte-first; the harness reads it back.
    var first: [256]u8 = undefined;
    const n = smith.slice(&first);
    var src: fuzz_test.Primed(std.testing.Smith) = .{ .inner = smith, .first = first[0..n] };
    return serveUserauthHarness(@TypeOf(src), &src, std.testing.allocator);
}

const fuzz_test = @import("fuzz_test.zig");
const UserauthLabel = enum {
    failed,
    authenticated,
    replied,
    client_failed,
    client_authenticated,
    hostbased_hook, // serveHostbased reached the host decision
    hostbased_authenticated, // ... and the signature verified
    source_address_granted, // a publickey grant carried a `source-address` list
    password_change_asked, // the client's PasswordChanger was called
    client_hostbased, // the client authenticated with `hostbased`
};
const userauth_reach = fuzz_test.Reach(UserauthLabel);

/// The harness body, generic over its source (`testing.fuzz` hands it a
/// `Smith`, testkit's driver a corpus-replaying PRNG).
fn serveUserauthHarness(comptime S: type, src: *S, gpa: std.mem.Allocator) anyerror!void {
    var payload_store: [4][256]u8 = undefined;
    var payloads: [4][]const u8 = undefined;
    // ⚠ Bytes first, and the message COUNT out of the bytes: a zero-length
    // payload ends the list. See `UserauthCorpus` for what the ranged draws
    // this replaced were actually producing.
    var n: usize = 0;
    while (n < payloads.len) : (n += 1) {
        const len: usize = src.slice(&payload_store[n]);
        if (len == 0) break;
        payloads[n] = payload_store[n][0..len];
    }

    var wire: [4096]u8 = undefined;
    const framed = framePackets(&wire, payloads[0..n]) catch return;

    var r: std.Io.Reader = .fixed(framed);
    var sink_buf: [8192]u8 = undefined;
    var sink: std.Io.Writer = .fixed(&sink_buf);
    var tr = transport.Transport.init(&r, &sink);
    tr.session_id = transport.SessionId.from("fuzz-session-id");

    var policy: FuzzPolicy = .{};
    server: {
        const res = serveUserauth(&tr, gpa, policy.config()) catch {
            userauth_reach.mark(.failed);
            if (sink.buffered().len > 0) userauth_reach.mark(.replied);
            break :server;
        };
        // A success must never carry a user name longer than the declared bound.
        std.debug.assert(res.user().len <= max_user_len);
        if (res.method == .hostbased) userauth_reach.mark(.hostbased_authenticated);
        userauth_reach.mark(.authenticated);
        if (sink.buffered().len > 0) userauth_reach.mark(.replied);
    }

    // The same stream as a SERVER's replies to our client: FAILURE
    // name-lists and partial-success flags, PK_OK, INFO_REQUEST rounds,
    // BANNER, through `authenticateWith`'s method choice.
    var cr: std.Io.Reader = .fixed(framed);
    var csink_buf: [8192]u8 = undefined;
    var csink: std.Io.Writer = .fixed(&csink_buf);
    var ct = transport.Transport.init(&cr, &csink);
    ct.session_id = transport.SessionId.from("fuzz-session-id");
    const key: AuthKey = .{ .ed25519 = std.crypto.sign.Ed25519.KeyPair.generateDeterministic(@as([32]u8, @splat(5))) catch unreachable };
    var answers: AnswerAll = .{ .answer = "a" };
    var changer: FuzzChanger = .{};
    var progress: AuthProgress = .{};
    if (authenticateWith(&ct, gpa, "alice", &.{
        .{ .publickey = &.{&key} },
        .{ .password = "pw" },
        .{ .keyboard_interactive = .{ .ctx = &answers, .respondFn = AnswerAll.respond } },
        .{ .hostbased = .{ .key = &key, .client_host = "client.example.", .client_user = "alice" } },
    }, .{
        .request_service = false,
        .progress = &progress,
        .password_change = .{ .ctx = &changer, .newFn = FuzzChanger.new },
    })) |_| {
        std.debug.assert(progress.succeeded != null);
        if (progress.succeeded == .hostbased) userauth_reach.mark(.client_hostbased);
        userauth_reach.mark(.client_authenticated);
    } else |_| {
        std.debug.assert(progress.succeeded == null);
        std.debug.assert(progress.steps <= max_client_auth_steps);
        userauth_reach.mark(.client_failed);
    }
}

/// The fuzz targets' server policy: every key and every password but one
/// accepted; the password "partial" is a partial success that continues
/// with two keyboard-interactive rounds ("a", "b"); `none` admits the user
/// "guest".
const FuzzPolicy = struct {
    next: AuthCallbacks = .{},
    sa: [1]Permissions.Option = undefined,

    fn config(self: *FuzzPolicy) AuthConfig {
        self.next = .{ .keyboard_interactive = .{ .decideFn = kbd } };
        return .{
            .callbacks = .{
                .publickey = .{ .ctx = self, .decideFn = publickey },
                .password = .{ .ctx = self, .decideFn = password },
                .hostbased = .{ .decideFn = hostbased },
            },
            .no_client_auth = true,
            .no_client_auth_callback = .{ .decideFn = none },
            .remote_address = std.Io.net.IpAddress.parse("192.0.2.5", 0) catch unreachable,
        };
    }
    /// Accepts every key; a user `sa=<list>` is granted the critical option
    /// `source-address` = `<list>` (an attacker-chosen string, as a
    /// certificate's option would be), enforced by `serveUserauth`.
    fn publickey(ctx: *anyopaque, req: *const AuthRequest, _: []const u8, _: []const u8) Decision {
        const self: *FuzzPolicy = @ptrCast(@alignCast(ctx));
        if (std.mem.startsWith(u8, req.user, "sa=")) {
            self.sa[0] = .{ .name = source_address_option, .value = req.user[3..] };
            userauth_reach.mark(.source_address_granted);
            return .{ .accept = .{ .critical_options = &self.sa } };
        }
        return Decision.accepted;
    }
    fn hostbased(_: *anyopaque, _: *const AuthRequest, hb: *const HostbasedRequest) Decision {
        userauth_reach.mark(.hostbased_hook);
        return if (std.mem.eql(u8, hb.client_user, "root")) .reject else Decision.accepted;
    }
    fn password(ctx: *anyopaque, _: *const AuthRequest, pw: []const u8) Decision {
        const self: *FuzzPolicy = @ptrCast(@alignCast(ctx));
        return if (std.mem.eql(u8, pw, "partial")) .{ .partial = &self.next } else Decision.accepted;
    }
    fn kbd(_: *anyopaque, _: *const AuthRequest, p: *KbdPrompter) Decision {
        for ([_][]const u8{ "a", "b" }) |want| {
            var a: [1][]const u8 = undefined;
            if (!p.challenge("", "", &.{.{ .text = "Code: ", .echo = true }}, &a)) return .reject;
            if (!std.mem.eql(u8, a[0], want)) return .reject;
        }
        return Decision.accepted;
    }
    fn none(_: *anyopaque, req: *const AuthRequest) Decision {
        return if (std.mem.eql(u8, req.user, "guest")) Decision.accepted else .reject;
    }
};

/// The client's password changer: a new password of the server's prompt
/// length, and give up on every third request.
const FuzzChanger = struct {
    calls: usize = 0,

    fn new(ctx: *anyopaque, _: []const u8, prompt: []const u8, _: []const u8, buf: []u8) ?usize {
        const self: *FuzzChanger = @ptrCast(@alignCast(ctx));
        userauth_reach.mark(.password_change_asked);
        self.calls += 1;
        if (self.calls % 3 == 0) return null;
        const n = @min(prompt.len, buf.len);
        @memset(buf[0..n], 'n');
        return n;
    }
};

fn driveUserauth(comptime S: type, src: *S, gpa: std.mem.Allocator) anyerror!void {
    var corpus: UserauthCorpus = .{};
    return fuzz_test.corpusDrive(S, src, gpa, corpus.build(), serveUserauthHarness);
}

test "fuzz driver: SSH_FUZZ (ssh-userauth)" {
    try fuzz_test.fuzz_driver.run(driveUserauth, .{ .prefix = "SSH_FUZZ", .name = "ssh-userauth", .scale = 10 });
}

test "fuzz harness: 300 serveUserauth seeds in every test run, and they get everywhere" {
    try fuzz_test.reachSeeds(userauth_reach, "ssh-userauth", driveUserauth, 300);
}

test "corpus: the serveUserauth seeds deliver real requests, and the counts are pinned" {
    // ⛔ Two numbers beyond the message count. `reply_octets` is what the
    // server WROTE back — a stream it can parse produces FAILURE/PK_OK/SUCCESS
    // packets and an unparseable one produces none, so it is the number that
    // says the RFC 4252 parser ran. `authenticated` pins how many streams got
    // all the way to a decision. Both were 0 before: the one input this target
    // ever ran was a single `0x00` payload, which is not a userauth message.
    var corpus: UserauthCorpus = .{};
    const entries = corpus.build();
    var delivered: usize = 0;
    var reply_octets: usize = 0;
    var authenticated: usize = 0;
    for (entries, corpus.counts[0..corpus.n]) |sd, want| {
        var smith: std.testing.Smith = .{ .in = sd };
        var payload_store: [4][256]u8 = undefined;
        var payloads: [4][]const u8 = undefined;
        var n: usize = 0;
        while (n < payloads.len) : (n += 1) {
            const len: usize = smith.slice(&payload_store[n]);
            if (len == 0) break;
            payloads[n] = payload_store[n][0..len];
        }
        try std.testing.expectEqual(want, n);
        delivered += n;
        var wire: [4096]u8 = undefined;
        const framed = framePackets(&wire, payloads[0..n]) catch continue;
        var r: std.Io.Reader = .fixed(framed);
        var sink_buf: [8192]u8 = undefined;
        var sink: std.Io.Writer = .fixed(&sink_buf);
        var tr = transport.Transport.init(&r, &sink);
        tr.session_id = transport.SessionId.from("fuzz-session-id");
        var policy: FuzzPolicy = .{};
        const res = serveUserauth(&tr, std.testing.allocator, policy.config()) catch {
            reply_octets += sink.buffered().len;
            continue;
        };
        std.debug.assert(res.user().len <= max_user_len);
        authenticated += 1;
        reply_octets += sink.buffered().len;
    }
    try std.testing.expectEqual(@as(usize, 36), delivered);
    // The password, the partial-success two-step, `guest`'s `none`, the valid
    // hostbased request, and the two signed publickey requests whose
    // `source-address` list matches (the second has a garbage entry AFTER the
    // match: first match wins).
    try std.testing.expectEqual(@as(usize, 6), authenticated);
    // 192 since the transport answers an unrecognized message number itself
    // (RFC 4253 §11.4): the `0x00` seed now earns one SSH_MSG_UNIMPLEMENTED
    // (16 octets framed) and the stream continues, where it used to end in
    // a 56-octet DISCONNECT.
    try std.testing.expectEqual(@as(usize, 912), reply_octets);
}

test "serveUserauth: an oversize peer string is a typed error, not a panic" {
    const t = std.testing;

    // SSH_MSG_USERAUTH_REQUEST whose `user` string announces 4 GiB.
    var pbuf: [64]u8 = undefined;
    var pw: std.Io.Writer = .fixed(&pbuf);
    try pw.writeByte(@backingInt(messages.MessageType.SSH_MSG_USERAUTH_REQUEST));
    try pw.writeAll(&[_]u8{ 0xff, 0xff, 0xff, 0xff });
    try pw.writeAll("junk");

    var wire: [512]u8 = undefined;
    const framed = try framePackets(&wire, &.{pw.buffered()});

    var r: std.Io.Reader = .fixed(framed);
    var sink_buf: [512]u8 = undefined;
    var sink: std.Io.Writer = .fixed(&sink_buf);
    var tr = transport.Transport.init(&r, &sink);
    tr.session_id = transport.SessionId.from("session");

    try t.expectError(error.ProtocolError, serveUserauth(&tr, t.allocator, .{
        .authorized_key = .{ .checkFn = struct {
            fn f(_: *anyopaque, _: []const u8, _: []const u8, _: []const u8) bool {
                return true;
            }
        }.f },
    }));
}

test "serveUserauth: an oversize packet length is rejected by the framing layer" {
    const t = std.testing;
    // A packet_length field of 0xffff_ffff — the Binary Packet Protocol must
    // refuse it before anything tries to allocate or index with it.
    const evil = [_]u8{ 0xff, 0xff, 0xff, 0xff } ++ @as([16]u8, @splat(0));
    var r: std.Io.Reader = .fixed(&evil);
    var sink_buf: [512]u8 = undefined;
    var sink: std.Io.Writer = .fixed(&sink_buf);
    var tr = transport.Transport.init(&r, &sink);
    tr.session_id = transport.SessionId.from("session");

    try t.expectError(error.ProtocolError, serveUserauth(&tr, t.allocator, .{
        .password = .{ .checkFn = struct {
            fn f(_: *anyopaque, _: []const u8, _: []const u8) bool {
                return true;
            }
        }.f },
    }));
}

test "serveUserauth: a received plaintext password does not survive in the freed packet scratch" {
    const t = std.testing;

    // A well-formed RFC 4252 §8 `password` request the callback accepts.
    const secret = "s3cr3t-correct-horse-battery";
    var pbuf: [256]u8 = undefined;
    var pw: std.Io.Writer = .fixed(&pbuf);
    try pw.writeByte(@backingInt(messages.MessageType.SSH_MSG_USERAUTH_REQUEST));
    try messages.writeString(&pw, "alice");
    try messages.writeString(&pw, connection_service);
    try messages.writeString(&pw, "password");
    try pw.writeByte(0); // FALSE: not a password *change* request
    try messages.writeString(&pw, secret);

    var wire: [512]u8 = undefined;
    const framed = try framePackets(&wire, &.{pw.buffered()});

    // Back `serveUserauth`'s allocations with a buffer this test still owns
    // after they are freed, so the freed bytes can be inspected directly.
    // `recvPacket` decodes the request INTO that scratch, so without the
    // scrub the plaintext password is still lying there, verbatim, for
    // whatever allocates the block next.
    //
    // WHERE THIS TEST HAS TEETH: `std.mem.Allocator.free` does
    // `@memset(bytes, undefined)` before calling the vtable, which in
    // Debug/ReleaseSafe writes 0xaa over the block and hides the leak from
    // any in-process observer. That memset is a no-op in ReleaseFast/
    // ReleaseSmall — exactly the modes a server actually ships in — and
    // there this test fails without the `secureZero` in `serveUserauth`
    // (verified: the password was found at offset 46 of the freed block).
    // The assertion is unconditional because the property must hold in every
    // mode; only its discriminating power is mode-dependent.
    const backing = try t.allocator.alloc(u8, 256 * 1024);
    defer t.allocator.free(backing);
    @memset(backing, 0);
    var fba = std.heap.FixedBufferAllocator.init(backing);

    var r: std.Io.Reader = .fixed(framed);
    var sink_buf: [512]u8 = undefined;
    var sink: std.Io.Writer = .fixed(&sink_buf);
    var tr = transport.Transport.init(&r, &sink);
    tr.session_id = transport.SessionId.from("session");

    const res = try serveUserauth(&tr, fba.allocator(), .{
        .password = .{ .checkFn = struct {
            fn f(_: *anyopaque, u: []const u8, p: []const u8) bool {
                return std.mem.eql(u8, u, "alice") and
                    std.mem.eql(u8, p, "s3cr3t-correct-horse-battery");
            }
        }.f },
    });
    // Positive control: the exchange really happened (an authentication that
    // never ran would trivially leave no password behind).
    try t.expectEqualStrings("alice", res.user());
    try t.expectEqual(AuthMethod.password, res.method);

    try t.expectEqual(@as(?usize, null), std.mem.find(u8, backing, secret));
}

test "an ed25519 userauth signature verifies only against its own session id" {
    const t = std.testing;
    const gpa = t.allocator;
    const seed: [32]u8 = @as([32]u8, @splat(7));
    const key: AuthKey = .{ .ed25519 = try std.crypto.sign.Ed25519.KeyPair.generateDeterministic(seed) };
    const blob = try key.publicBlob(gpa);
    defer gpa.free(blob);

    var mbuf: [512]u8 = undefined;
    var mw: std.Io.Writer = .fixed(&mbuf);
    try signedBlob(&mw, "session-A", "alice", connection_service, "ssh-ed25519", blob);
    const sig = try key.sign(gpa, mw.buffered());
    defer gpa.free(sig);

    try transport.verifySignature("ssh-ed25519", blob, sig, mw.buffered());

    // Same signature, verifier that believes the session id is different →
    // rejected. (This is the property the loopback reject-test exercises
    // end-to-end.)
    var obuf: [512]u8 = undefined;
    var ow: std.Io.Writer = .fixed(&obuf);
    try signedBlob(&ow, "session-B", "alice", connection_service, "ssh-ed25519", blob);
    try t.expectError(
        error.HostKeyVerificationFailed,
        transport.verifySignature("ssh-ed25519", blob, sig, ow.buffered()),
    );
}

test "servePublickey: an ed25519 key blob, its OWN valid signature, wrapped in a signature blob that LIES about the algorithm name, is refused (RFC 8332 §3 blob-type check)" {
    // The blob-type guard the module doc comment calls out by name
    // ("announce ed25519, present an RSA blob"). This is not a strawman:
    // `transport.verifySignature`'s `ssh-ed25519` branch never looks at the
    // signature blob's OWN algorithm-name field at all (see its source) —
    // only `key_type` (derived from the KEY BLOB) selects that branch. So a
    // forged outer signature blob can claim ANY algorithm name and still
    // carry a genuine raw ed25519 signature that verifies fine once that
    // branch is reached. The one thing standing between "genuine ed25519
    // signature, mislabelled rsa-sha2-256" and a successful login is the
    // blob-type cross-check at the top of `servePublickey` — `signedBlob`
    // folds the request's declared `algorithm` into what gets signed, so the
    // signature is cryptographically valid over exactly this forged request.
    const t = std.testing;
    const gpa = t.allocator;
    const seed: [32]u8 = @as([32]u8, @splat(9));
    const kp = try std.crypto.sign.Ed25519.KeyPair.generateDeterministic(seed);
    const key: AuthKey = .{ .ed25519 = kp };
    const blob = try key.publicBlob(gpa);
    defer gpa.free(blob);

    const session_id = "session-mismatch";
    const user = "alice";
    const lying_algorithm = "rsa-sha2-256"; // transport.keyBlobTypeFor => "ssh-rsa", but `blob` is "ssh-ed25519"

    var mbuf: [512]u8 = undefined;
    var mw: std.Io.Writer = .fixed(&mbuf);
    try signedBlob(&mw, session_id, user, connection_service, lying_algorithm, blob);
    const raw_sig = try kp.sign(mw.buffered(), null);

    // Hand-build the OUTER signature blob with a forged algorithm name,
    // wrapping the genuine raw ed25519 bytes — exactly what
    // `HostKey.sign` never does (it always names the real key type), and
    // exactly what an attacker who controls the wire is free to send.
    var sbuf: [512]u8 = undefined;
    var sw: std.Io.Writer = .fixed(&sbuf);
    try messages.writeString(&sw, lying_algorithm);
    try messages.writeString(&sw, &raw_sig.toBytes());
    const forged_sig_blob = sw.buffered();

    var rbuf: [4096]u8 = undefined;
    var rw: std.Io.Writer = .fixed(&rbuf);
    try rw.writeByte(1); // has_signature = TRUE
    try messages.writeString(&rw, lying_algorithm);
    try messages.writeString(&rw, blob);
    try messages.writeString(&rw, forged_sig_blob);

    var dummy_in: std.Io.Reader = .fixed(&.{});
    var dummy_out_buf: [64]u8 = undefined;
    var dummy_out: std.Io.Writer = .fixed(&dummy_out_buf);
    var tr = transport.Transport.init(&dummy_in, &dummy_out);

    var c = Cursor{ .b = rw.buffered() };
    const outcome = try servePublickey(&tr, &c, &.{ .user = user, .completed = .empty, .session_id = session_id }, connection_service, .{ .check = .{ .checkFn = struct {
        fn f(_: *anyopaque, _: []const u8, _: []const u8, _: []const u8) bool {
            return true;
        }
    }.f } }, null);
    // Not merely "refused": refused for the RIGHT reason — the blob-type
    // cross-check, which is the one thing standing between this forged
    // request and a successful login.
    try t.expectEqual(AuthFailure.algorithm_mismatch, outcome.rejected);
}

test "delivered DoS-limit defaults are pinned to their documented values" {
    // audit `ssh` F3: these guard peer-supplied lengths (see call sites at
    // :188,243,326,464,498,535,560,612,440) but nothing pinned the *values*
    // — every one could be loosened 16x-256x with the suite staying green.
    // Pin the literals directly, not in terms of themselves, so a future
    // change to any of these is a deliberate, visible edit.
    const t = std.testing;
    try t.expectEqual(@as(usize, 255), max_user_len);
    try t.expectEqual(@as(usize, 64), max_service_len);
    try t.expectEqual(@as(usize, 1024), max_password_len);
    try t.expectEqual(@as(usize, 12 * 1024), max_key_blob_len);
    // The PK_OK echo of the largest blob (longest algorithm name) fits one frame.
    try t.expect(1 + 4 + "ecdsa-sha2-nistp521-cert-v01@openssh.com".len + 4 + max_key_blob_len + 4 + max_signature_len + 512 <= transport.max_large_payload);
    try t.expectEqual(@as(usize, 5 * 1024), max_signature_len);
    try t.expectEqual(@as(usize, 8 * 1024), max_banner_len);
    try t.expectEqual(@as(usize, 8098), max_sent_banner_len);
    try t.expectEqual(@as(u32, 6), (AuthConfig{}).max_attempts);
    try t.expectEqual(@as(u32, 128), max_auth_requests);
    try t.expectEqual(@as(u32, 64), max_client_auth_steps);
}

// ── the policy seam: caller context, and the reason a refusal happened ─────

/// Frame one RFC 4252 §5 SSH_MSG_USERAUTH_REQUEST for `method`, with
/// `tail` appended verbatim (the method-specific fields).
fn frameAuthRequest(out: []u8, payload_buf: []u8, method: []const u8, tail: []const u8) ![]const u8 {
    var pw: std.Io.Writer = .fixed(payload_buf);
    try pw.writeByte(@backingInt(messages.MessageType.SSH_MSG_USERAUTH_REQUEST));
    try messages.writeString(&pw, "alice");
    try messages.writeString(&pw, connection_service);
    try messages.writeString(&pw, method);
    try pw.writeAll(tail);
    return framePackets(out, &.{pw.buffered()});
}

/// One `serveUserauth` run over a canned request stream.
fn runServeUserauth(framed: []const u8, config: AuthConfig) !AuthResult {
    var r: std.Io.Reader = .fixed(framed);
    var sink_buf: [4096]u8 = undefined;
    var sink: std.Io.Writer = .fixed(&sink_buf);
    var tr = transport.Transport.init(&r, &sink);
    tr.session_id = transport.SessionId.from("session");
    return serveUserauth(&tr, std.testing.allocator, config);
}

/// A `PasswordCheck` whose accepted secret lives in the caller's own struct.
const PasswordPolicy = struct {
    accepts: []const u8,
    calls: usize = 0,

    fn f(ctx: *anyopaque, user: []const u8, password: []const u8) bool {
        const self: *PasswordPolicy = @ptrCast(@alignCast(ctx));
        self.calls += 1;
        return std.mem.eql(u8, user, "alice") and std.mem.eql(u8, password, self.accepts);
    }

    fn hook(self: *PasswordPolicy) PasswordCheck {
        return .{ .ctx = self, .checkFn = f };
    }
};

test "the userauth policy hooks carry the caller's own context" {
    // Deficiency #1 on the server half: a bare `*const fn` gave a server no
    // way to hand two connections two different policies without a global.
    // Same wire request, two contexts, two opposite verdicts — a test that
    // could not be written at all against the old seam.
    const t = std.testing;
    var tail_buf: [64]u8 = undefined;
    var tw: std.Io.Writer = .fixed(&tail_buf);
    try tw.writeByte(0); // not a password-change request
    try messages.writeString(&tw, "hunter2");

    var wire: [512]u8 = undefined;
    var payload: [256]u8 = undefined;
    const framed = try frameAuthRequest(&wire, &payload, "password", tw.buffered());

    var accepting: PasswordPolicy = .{ .accepts = "hunter2" };
    const res = try runServeUserauth(framed, .{ .password = accepting.hook() });
    try t.expectEqualStrings("alice", res.user());
    try t.expectEqual(AuthMethod.password, res.method);
    try t.expectEqual(@as(usize, 1), accepting.calls);

    // The identical request, refused — only the context differs.
    var refusing: PasswordPolicy = .{ .accepts = "something-else" };
    var why: AuthFailure = .peer_disconnected; // a wrong value to overwrite
    try t.expectError(error.AuthenticationFailed, runServeUserauth(framed, .{
        .password = refusing.hook(),
        .max_attempts = 1,
        .failure = &why,
    }));
    try t.expectEqual(@as(usize, 1), refusing.calls);
    try t.expectEqual(AuthFailure.wrong_password, why);
}

/// Records what `on_rejected` was called with. `user` is borrowed for the
/// duration of the call (points into `serveUserauth`'s own packet scratch),
/// same contract as `RejectionHandler`'s own doc comment states — copied
/// into a fixed buffer here rather than stored as a slice, the same fix
/// `connection.zig`'s `RefusalRecorder` needed for `ChannelOpenRejectedHandler`
/// (A1 audit S3a) after the first version of that test segfaulted.
const RejectionRecorder = struct {
    calls: usize = 0,
    user_buf: [64]u8 = undefined,
    last_user: ?[]const u8 = null,
    last_reason: ?AuthFailure = null,

    fn onRejected(ctx: *anyopaque, user: ?[]const u8, reason: AuthFailure) void {
        const self: *RejectionRecorder = @ptrCast(@alignCast(ctx));
        self.calls += 1;
        if (user) |u| {
            const n = @min(u.len, self.user_buf.len);
            @memcpy(self.user_buf[0..n], u[0..n]);
            self.last_user = self.user_buf[0..n];
        } else {
            self.last_user = null;
        }
        self.last_reason = reason;
    }

    fn handler(self: *RejectionRecorder) RejectionHandler {
        return .{ .ctx = self, .onFn = onRejected };
    }
};

test "serveUserauth: on_rejected fires even when the call ends in error.EndOfStream, not AuthenticationFailed (A1/examples/ssh.md S2)" {
    // A client that offers one bad credential, then simply closes the
    // connection (no SSH_MSG_DISCONNECT) instead of retrying or waiting out
    // `max_attempts`, makes `serveUserauth` return `error.EndOfStream` on
    // its next `recvPacket` -- NOT `error.AuthenticationFailed`.
    // `AuthConfig.failure` already holds the right answer even then (see
    // its own doc comment) -- proving the data was never the problem -- but
    // a caller who only checks it once the call has returned
    // `AuthenticationFailed` misses it entirely, which is exactly what
    // `example-apps/ssh-demo`'s own `self.keys.why == .not_called`
    // workaround exists to paper over. `on_rejected` sidesteps the
    // ambiguity: it fires synchronously, before there is any question of
    // how the connection later ends.
    const t = std.testing;
    var refusing: PasswordPolicy = .{ .accepts = "never-matches" };

    var tail_buf: [64]u8 = undefined;
    var tw: std.Io.Writer = .fixed(&tail_buf);
    try tw.writeByte(0); // not a password-change request
    try messages.writeString(&tw, "wrong");

    var wire: [512]u8 = undefined;
    var payload: [256]u8 = undefined;
    const framed = try frameAuthRequest(&wire, &payload, "password", tw.buffered());

    var rec: RejectionRecorder = .{};
    var why: AuthFailure = .bad_signature;
    try t.expectError(error.EndOfStream, runServeUserauth(framed, .{
        .password = refusing.hook(),
        .max_attempts = 20, // deliberately not exhausted -- the stream just ends
        .failure = &why,
        .on_rejected = rec.handler(),
    }));

    try t.expectEqual(AuthFailure.wrong_password, why);
    try t.expectEqual(@as(usize, 1), rec.calls);
    try t.expectEqualStrings("alice", rec.last_user.?);
    try t.expectEqual(AuthFailure.wrong_password, rec.last_reason.?);
}

test "serveUserauth reports WHY it refused, which the wire deliberately cannot" {
    // Deficiency #2 on the server half. RFC 4252 §5.1 gives
    // SSH_MSG_USERAUTH_FAILURE no reason field — deliberately, since telling
    // an unauthenticated peer why is an oracle — so the reason has to reach
    // the server's OWN operator some other way. Before this it could not:
    // every refusal was one `error.AuthenticationFailed`.
    const t = std.testing;
    var refusing: PasswordPolicy = .{ .accepts = "never-matches" };

    // A method this server has not enabled (`publickey` with no
    // `authorized_key` hook installed), and the conventional §5.2 `"none"`
    // probe, are both "nothing you offered is on the menu".
    {
        // Twice: the first `none` probe is free (Go, OpenSSH).
        var m: [2]Msg = undefined;
        var wire: [512]u8 = undefined;
        const framed = try framePackets(&wire, &.{ m[0].request("alice", "none").bytes(), m[1].request("alice", "none").bytes() });
        var why: AuthFailure = .bad_signature;
        try t.expectError(error.AuthenticationFailed, runServeUserauth(framed, .{
            .password = refusing.hook(),
            .max_attempts = 1,
            .failure = &why,
        }));
        try t.expectEqual(AuthFailure.no_acceptable_method, why);
    }

    // Authenticating for a service other than `ssh-connection` (§5) is the
    // same verdict, reached down a different arm.
    {
        var payload: [256]u8 = undefined;
        var pw: std.Io.Writer = .fixed(&payload);
        try pw.writeByte(@backingInt(messages.MessageType.SSH_MSG_USERAUTH_REQUEST));
        try messages.writeString(&pw, "alice");
        try messages.writeString(&pw, "some-other-service");
        try messages.writeString(&pw, "password");
        var wire: [512]u8 = undefined;
        const framed = try framePackets(&wire, &.{pw.buffered()});
        var why: AuthFailure = .bad_signature;
        try t.expectError(error.AuthenticationFailed, runServeUserauth(framed, .{
            .password = refusing.hook(),
            .max_attempts = 1,
            .failure = &why,
        }));
        try t.expectEqual(AuthFailure.no_acceptable_method, why);
    }

    // A peer that gives up and disconnects is not a rejected credential, and
    // an operator's log must not read as though it were.
    {
        var payload: [64]u8 = undefined;
        var pw: std.Io.Writer = .fixed(&payload);
        try pw.writeByte(@backingInt(messages.MessageType.SSH_MSG_DISCONNECT));
        var wire: [256]u8 = undefined;
        const framed = try framePackets(&wire, &.{pw.buffered()});
        var why: AuthFailure = .bad_signature;
        try t.expectError(error.AuthenticationFailed, runServeUserauth(framed, .{
            .password = refusing.hook(),
            .failure = &why,
        }));
        try t.expectEqual(AuthFailure.peer_disconnected, why);
    }
}

test "AuthorizedKeyCheck: the caller's context decides, and its refusal is named" {
    // The `publickey` half of the same two deficiencies, driven through
    // `servePublickey` so the query phase is exercised without needing a
    // live peer to answer SSH_MSG_USERAUTH_PK_OK.
    const t = std.testing;
    const gpa = t.allocator;
    const key: AuthKey = .{ .ed25519 = try std.crypto.sign.Ed25519.KeyPair.generateDeterministic(@as([32]u8, @splat(3))) };
    const blob = try key.publicBlob(gpa);
    defer gpa.free(blob);

    const KeyPolicy = struct {
        authorized: []const u8,
        seen_user: []const u8 = "",
        seen_algorithm: []const u8 = "",
        calls: usize = 0,

        fn f(ctx: *anyopaque, user: []const u8, algorithm: []const u8, key_blob: []const u8) bool {
            const self: *@This() = @ptrCast(@alignCast(ctx));
            self.calls += 1;
            self.seen_user = user;
            self.seen_algorithm = algorithm;
            return std.mem.eql(u8, key_blob, self.authorized);
        }
    };

    // The signature-less §7 query for that key.
    var rbuf: [1024]u8 = undefined;
    var rw: std.Io.Writer = .fixed(&rbuf);
    try rw.writeByte(0); // has_signature = FALSE
    try messages.writeString(&rw, "ssh-ed25519");
    try messages.writeString(&rw, blob);

    var dummy_in: std.Io.Reader = .fixed(&.{});
    var dummy_out_buf: [1024]u8 = undefined;

    // Context A authorizes this exact blob → the query is answered PK_OK.
    {
        var policy: KeyPolicy = .{ .authorized = blob };
        var dummy_out: std.Io.Writer = .fixed(&dummy_out_buf);
        var tr = transport.Transport.init(&dummy_in, &dummy_out);
        var c = Cursor{ .b = rw.buffered() };
        const outcome = try servePublickey(&tr, &c, &.{ .user = "alice", .completed = .empty, .session_id = "session" }, connection_service, .{
            .check = .{ .ctx = &policy, .checkFn = KeyPolicy.f },
        }, null);
        try t.expectEqual(Step.pk_ok_sent, outcome);
        try t.expectEqual(@as(usize, 1), policy.calls);
        // …and the hook was told who and with what, not just shown a blob.
        try t.expectEqualStrings("alice", policy.seen_user);
        try t.expectEqualStrings("ssh-ed25519", policy.seen_algorithm);
    }

    // Context B authorizes a different key → refused, and named as the
    // POLICY's refusal rather than as a malformed or unsupported request.
    {
        var policy: KeyPolicy = .{ .authorized = "some other key" };
        var dummy_out: std.Io.Writer = .fixed(&dummy_out_buf);
        var tr = transport.Transport.init(&dummy_in, &dummy_out);
        var c = Cursor{ .b = rw.buffered() };
        const outcome = try servePublickey(&tr, &c, &.{ .user = "alice", .completed = .empty, .session_id = "session" }, connection_service, .{
            .check = .{ .ctx = &policy, .checkFn = KeyPolicy.f },
        }, null);
        try t.expectEqual(AuthFailure.unauthorized_key, outcome.query_refused);
    }
}

// ── auth orchestration: multi-step server, method-chaining client ──────────

/// One hand-built message for a canned stream. Must not move after `begin`.
const Msg = struct {
    buf: [1024]u8 = undefined,
    w: std.Io.Writer = undefined,

    fn begin(self: *Msg, t: u8) *Msg {
        self.w = .fixed(&self.buf);
        self.w.writeByte(t) catch unreachable;
        return self;
    }
    fn str(self: *Msg, s: []const u8) *Msg {
        messages.writeString(&self.w, s) catch unreachable;
        return self;
    }
    fn byte(self: *Msg, b: u8) *Msg {
        self.w.writeByte(b) catch unreachable;
        return self;
    }
    fn int(self: *Msg, v: u32) *Msg {
        var nb: [4]u8 = undefined;
        std.mem.writeInt(u32, &nb, v, .big);
        self.w.writeAll(&nb) catch unreachable;
        return self;
    }
    fn bytes(self: *Msg) []const u8 {
        return self.w.buffered();
    }
    /// SSH_MSG_USERAUTH_REQUEST header for `user`/`method`.
    fn request(self: *Msg, user: []const u8, method: []const u8) *Msg {
        return self.begin(@backingInt(messages.MessageType.SSH_MSG_USERAUTH_REQUEST))
            .str(user).str(connection_service).str(method);
    }
    fn password(self: *Msg, user: []const u8, pw: []const u8) *Msg {
        return self.request(user, "password").byte(0).str(pw);
    }
    fn kbd(self: *Msg, user: []const u8) *Msg {
        return self.request(user, "keyboard-interactive").str("").str("");
    }
    fn infoResponse(self: *Msg, answer: []const u8) *Msg {
        return self.begin(messages.msg_userauth_info_response).int(1).str(answer);
    }
    fn failure(self: *Msg, list: []const u8, partial: bool) *Msg {
        return self.begin(@backingInt(messages.MessageType.SSH_MSG_USERAUTH_FAILURE)).str(list).byte(@intFromBool(partial));
    }
};

/// The payloads of the plaintext packets in `wire`, each in its own 512-byte
/// slot of `store`.
fn replyPayloads(wire: []const u8, store: [][512]u8) ![]const []const u8 {
    const S = struct {
        var out: [64][]const u8 = undefined;
    };
    var r: std.Io.Reader = .fixed(wire);
    var cipher: transport.CipherState = .plaintext;
    var n: usize = 0;
    while (r.seek < r.end) : (n += 1) {
        const p = try transport.readPacket(&r, &cipher, &store[n]);
        S.out[n] = p.payload;
    }
    return S.out[0..n];
}

/// `serveUserauth` over `payloads`, the server's replies left in `sink`.
fn serveCanned(payloads: []const []const u8, sink: *std.Io.Writer, config: AuthConfig) !AuthResult {
    var wire: [32 * 1024]u8 = undefined;
    const framed = try framePackets(&wire, payloads);
    var r: std.Io.Reader = .fixed(framed);
    var tr = transport.Transport.init(&r, sink);
    tr.session_id = transport.SessionId.from("session");
    return serveUserauth(&tr, std.testing.allocator, config);
}

const TwoStep = struct {
    next: AuthCallbacks = .{},
    perms: [1]Permissions.Option = .{.{ .name = "force-command", .value = "/bin/true" }},
    kbd_saw_completed: bool = false,

    fn init(self: *TwoStep) void {
        self.next = .{ .keyboard_interactive = .{ .ctx = self, .decideFn = kbd } };
    }
    fn password(ctx: *anyopaque, _: *const AuthRequest, pw: []const u8) Decision {
        const self: *TwoStep = @ptrCast(@alignCast(ctx));
        if (!std.mem.eql(u8, pw, "hunter2")) return .reject;
        return .{ .partial = &self.next };
    }
    fn kbd(ctx: *anyopaque, req: *const AuthRequest, p: *KbdPrompter) Decision {
        const self: *TwoStep = @ptrCast(@alignCast(ctx));
        self.kbd_saw_completed = req.completed.contains(.password);
        var a1: [1][]const u8 = undefined;
        if (!p.challenge("", "round one", &.{.{ .text = "Code: ", .echo = true }}, &a1)) return .reject;
        if (!std.mem.eql(u8, a1[0], "111")) return .reject;
        var a2: [1][]const u8 = undefined;
        if (!p.challenge("", "round two", &.{.{ .text = "Again: ", .echo = false }}, &a2)) return .reject;
        if (!std.mem.eql(u8, a2[0], "222")) return .reject;
        return .{ .accept = .{ .critical_options = &self.perms } };
    }
    fn config(self: *TwoStep) AuthConfig {
        return .{ .callbacks = .{ .password = .{ .ctx = self, .decideFn = password } } };
    }
};

test "serveUserauth: partial success, then a two-round keyboard-interactive, grants the final step's permissions" {
    const t = std.testing;
    var two: TwoStep = .{};
    two.init();
    var m: [4]Msg = undefined;
    var sink_buf: [4096]u8 = undefined;
    var sink: std.Io.Writer = .fixed(&sink_buf);
    const res = try serveCanned(&.{
        m[0].password("alice", "hunter2").bytes(),
        m[1].kbd("alice").bytes(),
        m[2].infoResponse("111").bytes(),
        m[3].infoResponse("222").bytes(),
    }, &sink, two.config());
    try t.expectEqual(AuthMethod.keyboard_interactive, res.method);
    try t.expect(res.completed.contains(.password));
    try t.expectEqual(@as(usize, 1), res.completed.count());
    try t.expectEqualStrings("/bin/true", res.permissions.criticalOption("force-command").?);
    try t.expectEqual(@as(?[]const u8, null), res.permissions.extension("permit-pty"));
    try t.expect(two.kbd_saw_completed);

    // The wire: FAILURE(keyboard-interactive, partial=TRUE), two
    // INFO_REQUESTs, SUCCESS.
    var store: [8][512]u8 = undefined;
    const replies = try replyPayloads(sink.buffered(), &store);
    try t.expectEqual(@as(usize, 4), replies.len);
    const f = try parseFailure(replies[0]);
    try t.expect(f.partial);
    try t.expect(f.allowed.contains(.keyboard_interactive) and f.allowed.count() == 1);
    try t.expectEqual(messages.msg_userauth_info_request, replies[1][0]);
    try t.expectEqual(messages.msg_userauth_info_request, replies[2][0]);
    try t.expectEqual(@backingInt(messages.MessageType.SSH_MSG_USERAUTH_SUCCESS), replies[3][0]);
}

test "serveUserauth: a wrong second-round answer refuses, and the user may not change after a partial success" {
    const t = std.testing;
    var two: TwoStep = .{};
    two.init();
    var why: AuthFailure = .peer_disconnected;
    var cfg = two.config();
    cfg.failure = &why;
    cfg.max_attempts = 1;
    {
        var m: [4]Msg = undefined;
        var sink_buf: [4096]u8 = undefined;
        var sink: std.Io.Writer = .fixed(&sink_buf);
        try t.expectError(error.AuthenticationFailed, serveCanned(&.{
            m[0].password("alice", "hunter2").bytes(),
            m[1].kbd("alice").bytes(),
            m[2].infoResponse("111").bytes(),
            m[3].infoResponse("999").bytes(),
        }, &sink, cfg));
        try t.expectEqual(AuthFailure.wrong_answers, why);
    }
    {
        var m: [2]Msg = undefined;
        var sink_buf: [4096]u8 = undefined;
        var sink: std.Io.Writer = .fixed(&sink_buf);
        try t.expectError(error.ProtocolError, serveCanned(&.{
            m[0].password("alice", "hunter2").bytes(),
            m[1].kbd("mallory").bytes(),
        }, &sink, two.config()));
    }
}

test "serveUserauth: a client that abandons keyboard-interactive for another request is served that request" {
    // RFC 4252 §5: "the server MUST abandon the previous authentication
    // attempt and continue with the new one". No FAILURE for the dropped
    // dialogue; it counts as one failed attempt.
    const t = std.testing;
    var accepting: PasswordPolicy = .{ .accepts = "hunter2" };
    var rec: RejectionRecorder = .{};
    var m: [2]Msg = undefined;
    var sink_buf: [4096]u8 = undefined;
    var sink: std.Io.Writer = .fixed(&sink_buf);
    const res = try serveCanned(&.{
        m[0].kbd("alice").bytes(),
        m[1].password("alice", "hunter2").bytes(),
    }, &sink, .{
        .password = accepting.hook(),
        .keyboard_interactive = .{ .prompts = &.{.{ .text = "Code: ", .echo = true }}, .checkFn = struct {
            fn f(_: *anyopaque, _: []const u8, _: []const []const u8) bool {
                return true;
            }
        }.f },
        .on_rejected = rec.handler(),
    });
    try t.expectEqual(AuthMethod.password, res.method);
    try t.expectEqual(@as(usize, 1), rec.calls);
    try t.expectEqual(AuthFailure.wrong_answers, rec.last_reason.?);
    var store: [4][512]u8 = undefined;
    const replies = try replyPayloads(sink.buffered(), &store);
    try t.expectEqual(@as(usize, 2), replies.len);
    try t.expectEqual(messages.msg_userauth_info_request, replies[0][0]);
    try t.expectEqual(@backingInt(messages.MessageType.SSH_MSG_USERAUTH_SUCCESS), replies[1][0]);
}

test "serveUserauth: none — accepted only under no_client_auth, the first probe free, never after a partial success" {
    const t = std.testing;
    var accepting: PasswordPolicy = .{ .accepts = "hunter2" };
    // NoClientAuth.
    {
        var m: [1]Msg = undefined;
        var sink_buf: [1024]u8 = undefined;
        var sink: std.Io.Writer = .fixed(&sink_buf);
        const res = try serveCanned(&.{m[0].request("alice", "none").bytes()}, &sink, .{ .no_client_auth = true });
        try t.expectEqual(AuthMethod.none, res.method);
        try t.expectEqualStrings("alice", res.user());
    }
    // NoClientAuthCallback refusing: the probe is then an ordinary miss.
    {
        var m: [2]Msg = undefined;
        var sink_buf: [1024]u8 = undefined;
        var sink: std.Io.Writer = .fixed(&sink_buf);
        const res = try serveCanned(&.{ m[0].request("alice", "none").bytes(), m[1].password("alice", "hunter2").bytes() }, &sink, .{
            .password = accepting.hook(),
            .no_client_auth = true,
            .no_client_auth_callback = .{ .decideFn = struct {
                fn f(_: *anyopaque, req: *const AuthRequest) Decision {
                    return if (std.mem.eql(u8, req.user, "guest")) Decision.accepted else .reject;
                }
            }.f },
            .max_attempts = 1,
        });
        try t.expectEqual(AuthMethod.password, res.method);
    }
    // The first `none` costs nothing (max_attempts = 1 still lets the
    // password through); a second one does.
    {
        var m: [2]Msg = undefined;
        var sink_buf: [1024]u8 = undefined;
        var sink: std.Io.Writer = .fixed(&sink_buf);
        _ = try serveCanned(&.{ m[0].request("alice", "none").bytes(), m[1].password("alice", "hunter2").bytes() }, &sink, .{ .password = accepting.hook(), .max_attempts = 1 });
    }
    {
        var m: [3]Msg = undefined;
        var sink_buf: [1024]u8 = undefined;
        var sink: std.Io.Writer = .fixed(&sink_buf);
        try t.expectError(error.AuthenticationFailed, serveCanned(&.{
            m[0].request("alice", "none").bytes(),
            m[1].request("alice", "none").bytes(),
            m[2].password("alice", "hunter2").bytes(),
        }, &sink, .{ .password = accepting.hook(), .max_attempts = 1 }));
    }
    // After a partial success `none` is refused even under no_client_auth.
    {
        var two: TwoStep = .{};
        two.init();
        var cfg = two.config();
        cfg.no_client_auth = true;
        cfg.max_attempts = 1;
        var m: [2]Msg = undefined;
        var sink_buf: [1024]u8 = undefined;
        var sink: std.Io.Writer = .fixed(&sink_buf);
        // Refused (the stream then ends), where before the partial success
        // it would have logged in.
        try t.expectError(error.EndOfStream, serveCanned(&.{
            m[0].password("alice", "hunter2").bytes(),
            m[1].request("alice", "none").bytes(),
        }, &sink, cfg));
    }
}

test "serveUserauth: every request counts against max_auth_requests, publickey queries included" {
    const t = std.testing;
    const gpa = t.allocator;
    var blob_buf: [128]u8 = undefined;
    const blob = UserauthCorpus.ed25519Blob(&blob_buf);
    var m: Msg = undefined;
    const query = m.request("alice", "publickey").byte(0).str("ssh-ed25519").str(blob).bytes();
    const payloads = try gpa.alloc([]const u8, max_auth_requests + 2);
    defer gpa.free(payloads);
    for (payloads) |*p| p.* = query;
    const wire = try gpa.alloc(u8, 64 * 1024);
    defer gpa.free(wire);
    const framed = try framePackets(wire, payloads);
    const sink_buf = try gpa.alloc(u8, 64 * 1024);
    defer gpa.free(sink_buf);
    var sink: std.Io.Writer = .fixed(sink_buf);
    var r: std.Io.Reader = .fixed(framed);
    var tr = transport.Transport.init(&r, &sink);
    tr.session_id = transport.SessionId.from("session");
    try t.expectError(error.AuthenticationFailed, serveUserauth(&tr, gpa, .{ .authorized_key = .{ .checkFn = struct {
        fn f(_: *anyopaque, _: []const u8, _: []const u8, _: []const u8) bool {
            return true;
        }
    }.f } }));
    // Exactly max_auth_requests queries were answered; the rest unread.
    try t.expect(r.seek < r.end);
}

test "serveUserauth: a KEXINIT before authentication is answered UNIMPLEMENTED and no exchange runs" {
    const t = std.testing;
    var accepting: PasswordPolicy = .{ .accepts = "hunter2" };
    var m: Msg = undefined;
    const kexinit = [_]u8{@backingInt(messages.MessageType.SSH_MSG_KEXINIT)} ++ @as([16]u8, @splat(0));
    var sink_buf: [1024]u8 = undefined;
    var sink: std.Io.Writer = .fixed(&sink_buf);
    const res = try serveCanned(&.{ &kexinit, &kexinit, m.password("alice", "hunter2").bytes() }, &sink, .{ .password = accepting.hook() });
    try t.expectEqualStrings("alice", res.user());
    // UNIMPLEMENTED naming sequence 0, then 1, then SUCCESS.
    var replies: [4][]const u8 = undefined;
    var r: std.Io.Reader = .fixed(sink.buffered());
    var cipher: transport.CipherState = .plaintext;
    var buf: [3][64]u8 = undefined;
    for (replies[0..3], 0..) |*reply, i| reply.* = (try transport.readPacket(&r, &cipher, &buf[i])).payload;
    const unimplemented = @backingInt(messages.MessageType.SSH_MSG_UNIMPLEMENTED);
    try t.expectEqualSlices(u8, &[_]u8{ unimplemented, 0, 0, 0, 0 }, replies[0]);
    try t.expectEqualSlices(u8, &[_]u8{ unimplemented, 0, 0, 0, 1 }, replies[1]);
    try t.expectEqualSlices(u8, &[_]u8{@backingInt(messages.MessageType.SSH_MSG_USERAUTH_SUCCESS)}, replies[2]);
    try t.expectEqual(r.end, r.seek);
}

/// A login by an agent holding `wrong` keys that may not log in ahead of the
/// one that may: `none`, a query per key, then the signed request.
fn serveAgentKeys(wrong: usize, max_free: u32) !AuthResult {
    const gpa = std.testing.allocator;
    const key: AuthKey = .{ .ed25519 = try std.crypto.sign.Ed25519.KeyPair.generateDeterministic(@as([32]u8, @splat(3))) };
    const blob = try key.publicBlob(gpa);
    defer gpa.free(blob);
    var other_buf: [128]u8 = undefined;
    const other = UserauthCorpus.ed25519Blob(&other_buf);

    var to_sign: [512]u8 = undefined;
    var bw: std.Io.Writer = .fixed(&to_sign);
    try signedBlob(&bw, "session", "alice", connection_service, "ssh-ed25519", blob);
    const signature = try key.sign(gpa, bw.buffered());
    defer gpa.free(signature);

    var none: Msg = undefined;
    var refused: Msg = undefined;
    var query: Msg = undefined;
    var signed: Msg = undefined;
    var payloads: [32][]const u8 = undefined;
    payloads[0] = none.request("alice", "none").bytes();
    const no = refused.request("alice", "publickey").byte(0).str("ssh-ed25519").str(other).bytes();
    for (payloads[1..][0..wrong]) |*p| p.* = no;
    payloads[wrong + 1] = query.request("alice", "publickey").byte(0).str("ssh-ed25519").str(blob).bytes();
    payloads[wrong + 2] = signed.request("alice", "publickey").byte(1).str("ssh-ed25519").str(blob).str(signature).bytes();

    const Only = struct {
        fn f(ctx: *anyopaque, _: []const u8, _: []const u8, offered: []const u8) bool {
            const want: *const []const u8 = @ptrCast(@alignCast(ctx));
            return std.mem.eql(u8, offered, want.*);
        }
    };
    var want: []const u8 = blob;
    var sink_buf: [8192]u8 = undefined;
    var sink: std.Io.Writer = .fixed(&sink_buf);
    return serveCanned(payloads[0 .. wrong + 3], &sink, .{
        .authorized_key = .{ .ctx = @ptrCast(&want), .checkFn = Only.f },
        .max_free_pk_queries = max_free,
    });
}

test "serveUserauth: refused publickey queries are free up to max_free_pk_queries" {
    const t = std.testing;
    try t.expectEqual(@as(u32, 6), (AuthConfig{}).max_free_pk_queries);
    // Defaults: the twelfth key gets in, the thirteenth does not.
    _ = try serveAgentKeys(11, 6);
    try t.expectError(error.AuthenticationFailed, serveAgentKeys(12, 6));
    // 0 counts every refused query: the sixth key is the last.
    _ = try serveAgentKeys(5, 0);
    try t.expectError(error.AuthenticationFailed, serveAgentKeys(6, 0));
}

test "serveUserauth: a refused signed request and an unknown algorithm are never free" {
    const t = std.testing;
    var blob_buf: [128]u8 = undefined;
    const blob = UserauthCorpus.ed25519Blob(&blob_buf);
    var signed: Msg = undefined;
    var unknown: Msg = undefined;
    var accepting: PasswordPolicy = .{ .accepts = "hunter2" };
    var password: Msg = undefined;
    const right = password.password("alice", "hunter2").bytes();
    const Refuse = struct {
        fn f(_: *anyopaque, _: []const u8, _: []const u8, _: []const u8) bool {
            return false;
        }
    };
    for ([_][]const u8{
        signed.request("alice", "publickey").byte(1).str("ssh-ed25519").str(blob).str("sig").bytes(),
        unknown.request("alice", "publickey").byte(0).str("ssh-dss").str(blob).bytes(),
    }) |wrong| {
        var sink_buf: [1024]u8 = undefined;
        var sink: std.Io.Writer = .fixed(&sink_buf);
        try t.expectError(error.AuthenticationFailed, serveCanned(&.{ wrong, right }, &sink, .{
            .authorized_key = .{ .checkFn = Refuse.f },
            .password = accepting.hook(),
            .max_attempts = 1,
        }));
    }
}

test "serveUserauth: a guessed KEX packet behind a refused KEXINIT is answered UNIMPLEMENTED too" {
    const t = std.testing;
    var accepting: PasswordPolicy = .{ .accepts = "hunter2" };
    var m: Msg = undefined;
    const kexinit = [_]u8{@backingInt(messages.MessageType.SSH_MSG_KEXINIT)} ++ @as([16]u8, @splat(0));
    // SSH_MSG_KEX_ECDH_INIT, what a client with `first_kex_packet_follows` sends next.
    const guess = [_]u8{ 30, 0, 0, 0, 1, 9 };
    var sink_buf: [1024]u8 = undefined;
    var sink: std.Io.Writer = .fixed(&sink_buf);
    const res = try serveCanned(&.{ &kexinit, &guess, m.password("alice", "hunter2").bytes() }, &sink, .{ .password = accepting.hook() });
    try t.expectEqualStrings("alice", res.user());
    var replies: [3][]const u8 = undefined;
    var r: std.Io.Reader = .fixed(sink.buffered());
    var cipher: transport.CipherState = .plaintext;
    var buf: [3][64]u8 = undefined;
    for (&replies, 0..) |*reply, i| reply.* = (try transport.readPacket(&r, &cipher, &buf[i])).payload;
    const unimplemented = @backingInt(messages.MessageType.SSH_MSG_UNIMPLEMENTED);
    try t.expectEqualSlices(u8, &[_]u8{ unimplemented, 0, 0, 0, 0 }, replies[0]);
    try t.expectEqualSlices(u8, &[_]u8{ unimplemented, 0, 0, 0, 1 }, replies[1]);
    try t.expectEqualSlices(u8, &[_]u8{@backingInt(messages.MessageType.SSH_MSG_USERAUTH_SUCCESS)}, replies[2]);
    try t.expectEqual(r.end, r.seek);
}

test "serveUserauth: a configuration that cannot work is refused before reading" {
    const t = std.testing;
    var accepting: PasswordPolicy = .{ .accepts = "x" };
    var sink_buf: [1024]u8 = undefined;
    var sink: std.Io.Writer = .fixed(&sink_buf);
    try t.expectError(error.InvalidAuthConfig, serveCanned(&.{}, &sink, .{}));
    try t.expectError(error.InvalidAuthConfig, serveCanned(&.{}, &sink, .{
        .password = accepting.hook(),
        .callbacks = .{ .password = .{ .decideFn = struct {
            fn f(_: *anyopaque, _: *const AuthRequest, _: []const u8) Decision {
                return .reject;
            }
        }.f } },
    }));
    // A partial success that leaves nothing to continue with.
    const empty: AuthCallbacks = .{};
    const Ctx = struct {
        var next: *const AuthCallbacks = undefined;
        fn f(_: *anyopaque, _: *const AuthRequest, _: []const u8) Decision {
            return .{ .partial = next };
        }
    };
    Ctx.next = &empty;
    var m: [1]Msg = undefined;
    try t.expectError(error.InvalidAuthConfig, serveCanned(&.{m[0].password("alice", "x").bytes()}, &sink, .{
        .callbacks = .{ .password = .{ .decideFn = Ctx.f } },
    }));
}

/// `authenticateWith` over canned server replies; the client's requests
/// left in `sink`.
fn clientCanned(replies: []const []const u8, sink: *std.Io.Writer, methods: []const ClientMethod, progress: *AuthProgress) UserauthError!void {
    var wire: [16 * 1024]u8 = undefined;
    const framed = framePackets(&wire, replies) catch unreachable;
    var r: std.Io.Reader = .fixed(framed);
    var tr = transport.Transport.init(&r, sink);
    tr.session_id = transport.SessionId.from("session");
    return authenticateWith(&tr, std.testing.allocator, "alice", methods, .{ .request_service = false, .progress = progress });
}

/// The method names of the USERAUTH_REQUESTs in `wire`.
fn requestMethods(wire: []const u8, store: [][512]u8, out: [][]const u8) ![]const []const u8 {
    const payloads = try replyPayloads(wire, store);
    var n: usize = 0;
    for (payloads) |p| {
        if (p[0] != @backingInt(messages.MessageType.SSH_MSG_USERAUTH_REQUEST)) continue;
        var c = Cursor{ .b = p[1..] };
        _ = try c.string();
        _ = try c.string();
        out[n] = try c.string();
        n += 1;
    }
    return out[0..n];
}

const AnswerAll = struct {
    answer: []const u8,
    rounds: usize = 0,
    fn respond(ctx: *anyopaque, _: *const KbdChallenge, answers: [][]const u8) bool {
        const self: *AnswerAll = @ptrCast(@alignCast(ctx));
        self.rounds += 1;
        for (answers) |*a| a.* = self.answer;
        return true;
    }
};

test "authenticateWith: none probe, then the server's list, partial success, then the next method" {
    const t = std.testing;
    var answers: AnswerAll = .{ .answer = "111" };
    var m: [4]Msg = undefined;
    var sink_buf: [4096]u8 = undefined;
    var sink: std.Io.Writer = .fixed(&sink_buf);
    var progress: AuthProgress = .{};
    try clientCanned(&.{
        m[0].failure("password,keyboard-interactive,hostbased", false).bytes(),
        m[1].failure("keyboard-interactive", true).bytes(),
        m[2].begin(messages.msg_userauth_info_request).str("").str("").str("").int(1).str("Code: ").byte(1).bytes(),
        m[3].begin(@backingInt(messages.MessageType.SSH_MSG_USERAUTH_SUCCESS)).bytes(),
    }, &sink, &.{
        .{ .password = "hunter2" },
        .{ .keyboard_interactive = .{ .ctx = &answers, .respondFn = AnswerAll.respond } },
    }, &progress);
    try t.expectEqual(@as(?AuthMethod, .keyboard_interactive), progress.succeeded);
    try t.expect(progress.partial.contains(.password));
    try t.expect(progress.tried.contains(.none));
    try t.expectEqual(@as(usize, 1), answers.rounds);
    var store: [8][512]u8 = undefined;
    var names: [8][]const u8 = undefined;
    const sent = try requestMethods(sink.buffered(), &store, &names);
    try t.expectEqual(@as(usize, 3), sent.len);
    try t.expectEqualStrings("none", sent[0]);
    try t.expectEqualStrings("password", sent[1]);
    try t.expectEqualStrings("keyboard-interactive", sent[2]);
}

test "authenticateWith: the caller's order decides, among the methods the server lists" {
    // Go `ClientConfig.Auth`, OpenSSH `PreferredAuthentications`: the
    // server's list says what may be tried, the caller's list in what order.
    const t = std.testing;
    var answers: AnswerAll = .{ .answer = "111" };
    var m: [3]Msg = undefined;
    var sink_buf: [4096]u8 = undefined;
    var sink: std.Io.Writer = .fixed(&sink_buf);
    var progress: AuthProgress = .{};
    try clientCanned(&.{
        m[0].failure("password,keyboard-interactive", false).bytes(),
        m[1].begin(messages.msg_userauth_info_request).str("").str("").str("").int(0).bytes(),
        m[2].begin(@backingInt(messages.MessageType.SSH_MSG_USERAUTH_SUCCESS)).bytes(),
    }, &sink, &.{
        .{ .keyboard_interactive = .{ .ctx = &answers, .respondFn = AnswerAll.respond } },
        .{ .password = "hunter2" },
    }, &progress);
    try t.expectEqual(@as(?AuthMethod, .keyboard_interactive), progress.succeeded);
    // A no-prompt round is answered with no answers.
    try t.expectEqual(@as(usize, 1), answers.rounds);
}

const CountingPrompt = struct {
    calls: usize = 0,
    fn prompt(ctx: *anyopaque, _: []const u8, buf: []u8) ?usize {
        const self: *CountingPrompt = @ptrCast(@alignCast(ctx));
        self.calls += 1;
        const pw = "hunter2";
        @memcpy(buf[0..pw.len], pw);
        return pw.len;
    }
};

test "authenticateWith: a retryable method is asked again after a plain failure, up to max_tries" {
    const t = std.testing;
    {
        var p: CountingPrompt = .{};
        const inner: ClientMethod = .{ .password_prompt = .{ .ctx = &p, .promptFn = CountingPrompt.prompt } };
        var m: [3]Msg = undefined;
        var sink_buf: [4096]u8 = undefined;
        var sink: std.Io.Writer = .fixed(&sink_buf);
        var progress: AuthProgress = .{};
        try clientCanned(&.{
            m[0].failure("password", false).bytes(),
            m[1].failure("password", false).bytes(),
            m[2].begin(@backingInt(messages.MessageType.SSH_MSG_USERAUTH_SUCCESS)).bytes(),
        }, &sink, &.{.{ .retryable = .{ .method = &inner } }}, &progress);
        try t.expectEqual(@as(usize, 2), p.calls);
        try t.expectEqual(@as(?AuthMethod, .password), progress.succeeded);
    }
    {
        var p: CountingPrompt = .{};
        const inner: ClientMethod = .{ .password_prompt = .{ .ctx = &p, .promptFn = CountingPrompt.prompt } };
        var m: [4]Msg = undefined;
        var sink_buf: [4096]u8 = undefined;
        var sink: std.Io.Writer = .fixed(&sink_buf);
        var progress: AuthProgress = .{};
        try t.expectError(error.AuthenticationFailed, clientCanned(&.{
            m[0].failure("password", false).bytes(),
            m[1].failure("password", false).bytes(),
            m[2].failure("password", false).bytes(),
            m[3].failure("password", false).bytes(),
        }, &sink, &.{.{ .retryable = .{ .method = &inner, .max_tries = 2 } }}, &progress));
        try t.expectEqual(@as(usize, 2), p.calls);
        try t.expect(progress.tried.contains(.password));
    }
    // Without the decorator a failed password is not tried again.
    {
        var m: [3]Msg = undefined;
        var sink_buf: [4096]u8 = undefined;
        var sink: std.Io.Writer = .fixed(&sink_buf);
        var progress: AuthProgress = .{};
        try t.expectError(error.AuthenticationFailed, clientCanned(&.{
            m[0].failure("password", false).bytes(),
            m[1].failure("password", false).bytes(),
            m[2].begin(@backingInt(messages.MessageType.SSH_MSG_USERAUTH_SUCCESS)).bytes(),
        }, &sink, &.{.{ .password = "x" }}, &progress));
    }
    // A retryable wrapping a retryable is refused up front.
    {
        const inner: ClientMethod = .{ .password = "x" };
        const mid: ClientMethod = .{ .retryable = .{ .method = &inner } };
        var sink_buf: [64]u8 = undefined;
        var sink: std.Io.Writer = .fixed(&sink_buf);
        var progress: AuthProgress = .{};
        try t.expectError(error.InvalidAuthConfig, clientCanned(&.{}, &sink, &.{.{ .retryable = .{ .method = &mid } }}, &progress));
    }
}

test "authenticateWith: a key that cannot sign is skipped and the next one logs in; as the one hostbased key it is InvalidAuthConfig" {
    const t = std.testing;
    const gpa = t.allocator;
    const Ed = std.crypto.sign.Ed25519;
    const good: AuthKey = .{ .ed25519 = try Ed.KeyPair.generateDeterministic(@as([32]u8, @splat(1))) };
    // The secret key of one pair with the public half of another: std
    // refuses to sign with it (this stopped the program before).
    var mixed: AuthKey = .{ .ed25519 = try Ed.KeyPair.generateDeterministic(@as([32]u8, @splat(2))) };
    mixed.ed25519.public_key = (try Ed.KeyPair.generateDeterministic(@as([32]u8, @splat(3)))).public_key;
    const blob_mixed = try mixed.publicBlob(gpa);
    defer gpa.free(blob_mixed);
    const blob_good = try good.publicBlob(gpa);
    defer gpa.free(blob_good);
    const pk_ok = @backingInt(messages.MessageType.SSH_MSG_USERAUTH_PK_OK);
    const success = @backingInt(messages.MessageType.SSH_MSG_USERAUTH_SUCCESS);
    var store: [8][512]u8 = undefined;
    var names: [8][]const u8 = undefined;
    {
        var m: [4]Msg = undefined;
        var sink_buf: [4096]u8 = undefined;
        var sink: std.Io.Writer = .fixed(&sink_buf);
        var progress: AuthProgress = .{};
        try clientCanned(&.{
            m[0].failure("publickey", false).bytes(),
            m[1].begin(pk_ok).str("ssh-ed25519").str(blob_mixed).bytes(),
            m[2].begin(pk_ok).str("ssh-ed25519").str(blob_good).bytes(),
            m[3].begin(success).bytes(),
        }, &sink, &.{.{ .publickey = &.{ &mixed, &good } }}, &progress);
        try t.expectEqual(@as(?AuthMethod, .publickey), progress.succeeded);
        // The probe, the query for each key, one signed request: nothing
        // went out for the key that could not sign.
        try t.expectEqual(@as(usize, 4), (try requestMethods(sink.buffered(), &store, &names)).len);
    }
    {
        var ks = try KeySigner.init(gpa, &mixed, null);
        const s = ks.signer();
        try t.expectError(error.SignFailed, s.signFn(s.ctx, gpa, "ssh-ed25519", "data"));
    }
    {
        var m: [1]Msg = undefined;
        var sink_buf: [4096]u8 = undefined;
        var sink: std.Io.Writer = .fixed(&sink_buf);
        var progress: AuthProgress = .{};
        try t.expectError(error.InvalidAuthConfig, clientCanned(&.{
            m[0].failure("hostbased", false).bytes(),
        }, &sink, &.{.{ .hostbased = .{ .key = &mixed, .client_host = "host", .client_user = "user" } }}, &progress));
    }
}

test "mutation 2026-12-30: no memory at a signature is OutOfMemory, not a key that cannot sign (a Signer; the hostbased key)" {
    const t = std.testing;
    const good: AuthKey = .{ .ed25519 = try std.crypto.sign.Ed25519.KeyPair.generateDeterministic(@as([32]u8, @splat(1))) };
    {
        var ks = try KeySigner.init(t.allocator, &good, null);
        const s = ks.signer();
        try t.expectError(error.OutOfMemory, s.signFn(s.ctx, t.failing_allocator, "ssh-ed25519", "data"));
    }
    // The hostbased request with memory that ends at each allocation in
    // turn, the signature's among them: every failure is the allocator's.
    const success = @backingInt(messages.MessageType.SSH_MSG_USERAUTH_SUCCESS);
    var m: [2]Msg = undefined;
    const replies = [_][]const u8{ m[0].failure("hostbased", false).bytes(), m[1].begin(success).bytes() };
    var index: usize = 0;
    while (true) : (index += 1) {
        try t.expect(index < 64);
        var failing: t.FailingAllocator = .init(t.allocator, .{ .fail_index = index });
        var wire: [16 * 1024]u8 = undefined;
        var r: std.Io.Reader = .fixed(try framePackets(&wire, &replies));
        var sink_buf: [4096]u8 = undefined;
        var sink: std.Io.Writer = .fixed(&sink_buf);
        var tr = transport.Transport.init(&r, &sink);
        tr.session_id = transport.SessionId.from("session");
        var progress: AuthProgress = .{};
        if (authenticateWith(&tr, failing.allocator(), "alice", &.{.{ .hostbased = .{ .key = &good, .client_host = "host", .client_user = "user" } }}, .{ .request_service = false, .progress = &progress })) |_| {
            try t.expectEqual(@as(?AuthMethod, .hostbased), progress.succeeded);
            break;
        } else |err| try t.expectEqual(error.OutOfMemory, err);
    }
    // The key's blob, what is signed, the signature, the request.
    try t.expect(index >= 4);
}

test "authenticateWith: several keys in order — only one the server answers PK_OK for is signed" {
    const t = std.testing;
    const gpa = t.allocator;
    const k1: AuthKey = .{ .ed25519 = try std.crypto.sign.Ed25519.KeyPair.generateDeterministic(@as([32]u8, @splat(1))) };
    const k2: AuthKey = .{ .ed25519 = try std.crypto.sign.Ed25519.KeyPair.generateDeterministic(@as([32]u8, @splat(2))) };
    const blob1 = try k1.publicBlob(gpa);
    defer gpa.free(blob1);
    const blob2 = try k2.publicBlob(gpa);
    defer gpa.free(blob2);
    const pk_ok = @backingInt(messages.MessageType.SSH_MSG_USERAUTH_PK_OK);
    const success = @backingInt(messages.MessageType.SSH_MSG_USERAUTH_SUCCESS);
    var store: [8][512]u8 = undefined;
    var names: [8][]const u8 = undefined;
    // Key 1 refused, key 2 accepted.
    {
        var m: [4]Msg = undefined;
        var sink_buf: [4096]u8 = undefined;
        var sink: std.Io.Writer = .fixed(&sink_buf);
        var progress: AuthProgress = .{};
        try clientCanned(&.{
            m[0].failure("publickey", false).bytes(),
            m[1].failure("publickey", false).bytes(),
            m[2].begin(pk_ok).str("ssh-ed25519").str(blob2).bytes(),
            m[3].begin(success).bytes(),
        }, &sink, &.{.{ .publickey = &.{ &k1, &k2 } }}, &progress);
        try t.expectEqual(@as(?AuthMethod, .publickey), progress.succeeded);
        try t.expectEqual(@as(usize, 4), (try requestMethods(sink.buffered(), &store, &names)).len);
    }
    // A PK_OK for another key is not a yes for this one: nothing is signed.
    {
        var m: [2]Msg = undefined;
        var sink_buf: [4096]u8 = undefined;
        var sink: std.Io.Writer = .fixed(&sink_buf);
        var progress: AuthProgress = .{};
        try t.expectError(error.AuthenticationFailed, clientCanned(&.{
            m[0].failure("publickey", false).bytes(),
            m[1].begin(pk_ok).str("ssh-ed25519").str(blob2).bytes(),
        }, &sink, &.{.{ .publickey = &.{&k1} }}, &progress));
        try t.expectEqual(@as(usize, 2), (try requestMethods(sink.buffered(), &store, &names)).len);
    }
    // A server that drops publickey from its list is offered no further
    // key; the next method on the list runs instead.
    {
        var m: [3]Msg = undefined;
        var sink_buf: [4096]u8 = undefined;
        var sink: std.Io.Writer = .fixed(&sink_buf);
        var progress: AuthProgress = .{};
        try clientCanned(&.{
            m[0].failure("publickey,password", false).bytes(),
            m[1].failure("password", false).bytes(),
            m[2].begin(success).bytes(),
        }, &sink, &.{ .{ .publickey = &.{ &k1, &k2 } }, .{ .password = "x" } }, &progress);
        try t.expectEqual(@as(?AuthMethod, .password), progress.succeeded);
        const sent = try requestMethods(sink.buffered(), &store, &names);
        try t.expectEqual(@as(usize, 3), sent.len);
        try t.expectEqualStrings("password", sent[2]);
    }
}

test "parseMethodList: known names only, unknown and empty ignored" {
    const t = std.testing;
    const s = parseMethodList("gssapi-keyex,publickey,,keyboard-interactive,hostbased,password-change,gssapi-with-mic");
    try t.expectEqual(@as(usize, 4), s.count());
    try t.expect(s.contains(.publickey) and s.contains(.keyboard_interactive) and s.contains(.hostbased));
    try t.expect(s.contains(.gssapi_with_mic));
    try t.expectEqual(@as(usize, 0), parseMethodList("").count());
    for (std.enums.values(AuthMethod)) |m| try t.expectEqual(@as(?AuthMethod, m), AuthMethod.fromWire(m.wireName()));
}

// ── review fixes ────────────────────────────────────────────────

test "authenticateWith: a declined prompt or responder is not asked again by retryable, and nothing is sent" {
    const t = std.testing;
    const Decline = struct {
        calls: usize = 0,
        fn prompt(ctx: *anyopaque, _: []const u8, _: []u8) ?usize {
            const self: *@This() = @ptrCast(@alignCast(ctx));
            self.calls += 1;
            return null;
        }
        fn respond(ctx: *anyopaque, _: *const KbdChallenge, _: [][]const u8) bool {
            const self: *@This() = @ptrCast(@alignCast(ctx));
            self.calls += 1;
            return false;
        }
    };
    var store: [8][512]u8 = undefined;
    var names: [8][]const u8 = undefined;
    {
        var d: Decline = .{};
        const inner: ClientMethod = .{ .password_prompt = .{ .ctx = &d, .promptFn = Decline.prompt } };
        var m: [1]Msg = undefined;
        var sink_buf: [4096]u8 = undefined;
        var sink: std.Io.Writer = .fixed(&sink_buf);
        var progress: AuthProgress = .{};
        try t.expectError(error.AuthenticationFailed, clientCanned(&.{
            m[0].failure("password", false).bytes(),
        }, &sink, &.{.{ .retryable = .{ .method = &inner, .max_tries = 0 } }}, &progress));
        try t.expectEqual(@as(usize, 1), d.calls);
        try t.expect(progress.tried.contains(.password));
        const sent = try requestMethods(sink.buffered(), &store, &names);
        try t.expectEqual(@as(usize, 1), sent.len); // the none probe only
    }
    {
        var d: Decline = .{};
        const inner: ClientMethod = .{ .keyboard_interactive = .{ .ctx = &d, .respondFn = Decline.respond } };
        var m: [2]Msg = undefined;
        var sink_buf: [4096]u8 = undefined;
        var sink: std.Io.Writer = .fixed(&sink_buf);
        var progress: AuthProgress = .{};
        try t.expectError(error.AuthenticationFailed, clientCanned(&.{
            m[0].failure("keyboard-interactive", false).bytes(),
            m[1].begin(messages.msg_userauth_info_request).str("").str("").str("").int(1).str("Code: ").byte(1).bytes(),
        }, &sink, &.{.{ .retryable = .{ .method = &inner, .max_tries = 5 } }}, &progress));
        try t.expectEqual(@as(usize, 1), d.calls);
    }
}

test "serveUserauth: a keyboard-interactive callback that accepts without asking is never honoured" {
    const t = std.testing;
    const Lazy = struct {
        fn decide(_: *anyopaque, _: *const AuthRequest, _: *KbdPrompter) Decision {
            return Decision.accepted;
        }
    };
    var m: [1]Msg = undefined;
    var sink_buf: [1024]u8 = undefined;
    var sink: std.Io.Writer = .fixed(&sink_buf);
    try t.expectError(error.InvalidAuthConfig, serveCanned(&.{m[0].kbd("alice").bytes()}, &sink, .{
        .callbacks = .{ .keyboard_interactive = .{ .decideFn = Lazy.decide } },
    }));
    // And no SUCCESS reached the wire.
    var store: [4][512]u8 = undefined;
    const replies = try replyPayloads(sink.buffered(), &store);
    for (replies) |r| try t.expect(r[0] != @backingInt(messages.MessageType.SSH_MSG_USERAUTH_SUCCESS));
}

/// publickey (any key) is a partial success continuing with `password`.
const KeyThenPassword = struct {
    next: AuthCallbacks = .{},
    fn key(ctx: *anyopaque, _: *const AuthRequest, _: []const u8, _: []const u8) Decision {
        const self: *KeyThenPassword = @ptrCast(@alignCast(ctx));
        return .{ .partial = &self.next };
    }
    fn password(_: *anyopaque, _: *const AuthRequest, pw: []const u8) Decision {
        return if (std.mem.eql(u8, pw, "hunter2")) Decision.accepted else .reject;
    }
    fn callbacks(self: *KeyThenPassword) AuthCallbacks {
        self.next = .{ .password = .{ .decideFn = password } };
        return .{ .publickey = .{ .ctx = self, .decideFn = key } };
    }
};

test "serveUserauth: hooks and callbacks never mix, so a chain cannot be skipped" {
    // Review: `callbacks.publickey` → partial → password, plus a
    // `password` hook, made the hook active in step 1 — the password alone
    // logged in.
    const t = std.testing;
    var accepting: PasswordPolicy = .{ .accepts = "hunter2" };
    var chain: KeyThenPassword = .{};
    var m: [1]Msg = undefined;
    var sink_buf: [1024]u8 = undefined;
    var sink: std.Io.Writer = .fixed(&sink_buf);
    try t.expectError(error.InvalidAuthConfig, serveCanned(&.{m[0].password("alice", "hunter2").bytes()}, &sink, .{
        .callbacks = chain.callbacks(),
        .password = accepting.hook(),
    }));
    // The chain alone: the right password first is refused (only publickey
    // is enabled in step 1).
    var why: AuthFailure = .peer_disconnected;
    sink = .fixed(&sink_buf);
    try t.expectError(error.AuthenticationFailed, serveCanned(&.{m[0].password("alice", "hunter2").bytes()}, &sink, .{
        .callbacks = chain.callbacks(),
        .max_attempts = 1,
        .failure = &why,
    }));
    try t.expectEqual(AuthFailure.no_acceptable_method, why);
}

test "serveUserauth: the request that abandoned keyboard-interactive is dropped once max_attempts is reached" {
    const t = std.testing;
    var accepting: PasswordPolicy = .{ .accepts = "hunter2" };
    var m: [2]Msg = undefined;
    var sink_buf: [4096]u8 = undefined;
    var sink: std.Io.Writer = .fixed(&sink_buf);
    try t.expectError(error.AuthenticationFailed, serveCanned(&.{
        m[0].kbd("alice").bytes(),
        m[1].password("alice", "hunter2").bytes(),
    }, &sink, .{
        .password = accepting.hook(),
        .keyboard_interactive = .{ .prompts = &.{.{ .text = "Code: ", .echo = true }}, .checkFn = struct {
            fn f(_: *anyopaque, _: []const u8, _: []const []const u8) bool {
                return true;
            }
        }.f },
        .max_attempts = 1,
    }));
    try t.expectEqual(@as(usize, 0), accepting.calls);
}

// ── whole-module mutation audit: tests for what survived ─────────

test "userauth msgType: an empty payload is message 0" {
    try std.testing.expectEqual(@as(u8, 0), msgType(.{ .packet_length = 5, .padding_length = 4, .payload = "", .padding = "", .mac = "" }));
}

test "rsaHashFor: only an rsa key takes an rsa-sha2 variant from server-sig-algs" {
    const ed: AuthKey = .{ .ed25519 = try std.crypto.sign.Ed25519.KeyPair.generateDeterministic(@splat(6)) };
    var algs: transport.ServerSigAlgs = .{};
    algs.accepted = @splat(true);
    try std.testing.expect(rsaHashFor(&ed, algs) == null);
}

test "client userauth: a user name of 255 bytes and a service of 64 are sent, one more is NameTooLong" {
    const t = std.testing;
    const gpa = t.allocator;
    const key: AuthKey = .{ .ed25519 = try std.crypto.sign.Ed25519.KeyPair.generateDeterministic(@splat(6)) };
    const long: [256]u8 = @splat('u');
    const Case = struct { user: usize, service: usize, password: bool, too_long: bool };
    for ([_]Case{
        .{ .user = 255, .service = 14, .password = false, .too_long = false },
        .{ .user = 256, .service = 14, .password = false, .too_long = true },
        .{ .user = 4, .service = 64, .password = false, .too_long = false },
        .{ .user = 4, .service = 65, .password = false, .too_long = true },
        .{ .user = 255, .service = 0, .password = true, .too_long = false },
        .{ .user = 256, .service = 0, .password = true, .too_long = true },
    }) |c| {
        // No reply ever comes: an accepted name ends in EndOfStream after the
        // request went out, a refused one before anything is written.
        var r: std.Io.Reader = .fixed("");
        var out: [2048]u8 = undefined;
        var sink: std.Io.Writer = .fixed(&out);
        var tr = transport.Transport.init(&r, &sink);
        const res = if (c.password)
            authenticatePassword(&tr, gpa, long[0..c.user], "pw", .{})
        else
            authenticatePublickeyBoundTo(&tr, gpa, long[0..c.user], &key, .{ .service = long[0..c.service] }, "sid");
        if (c.too_long) {
            try t.expectError(error.NameTooLong, res);
            try t.expectEqual(@as(usize, 0), sink.buffered().len);
        } else {
            if (res) |_| return error.TestUnexpectedResult else |_| {}
            try t.expect(sink.buffered().len > 0);
        }
    }
}

const answer_nothing: KbdResponder = .{ .respondFn = struct {
    fn f(_: *anyopaque, _: *const KbdChallenge, _: [][]const u8) bool {
        return true;
    }
}.f };

test "client userauth: a FAILURE to a password is AuthenticationFailed, never success" {
    var wire: [512]u8 = undefined;
    const failure = [_]u8{ @backingInt(messages.MessageType.SSH_MSG_USERAUTH_FAILURE), 0, 0, 0, 8 } ++ "password".* ++ [_]u8{0};
    const framed = try framePackets(&wire, &.{&failure});
    var r: std.Io.Reader = .fixed(framed);
    var out: [2048]u8 = undefined;
    var sink: std.Io.Writer = .fixed(&out);
    var tr = transport.Transport.init(&r, &sink);
    try std.testing.expectError(error.AuthenticationFailed, authenticatePassword(&tr, std.testing.allocator, "alice", "pw", .{}));
}

test "client userauth: a password of 1024 bytes is sent through authenticateWith, 1025 is NameTooLong" {
    const t = std.testing;
    const failure = [_]u8{ @backingInt(messages.MessageType.SSH_MSG_USERAUTH_FAILURE), 0, 0, 0, 8 } ++ "password".* ++ [_]u8{0};
    const pw: [max_password_len + 1]u8 = @splat('p');
    for ([_]usize{ max_password_len, max_password_len + 1 }) |n| {
        var out: [8192]u8 = undefined;
        var sink: std.Io.Writer = .fixed(&out);
        var progress: AuthProgress = .{};
        const res = clientCanned(&.{&failure}, &sink, &.{.{ .password = pw[0..n] }}, &progress);
        if (n > max_password_len) {
            try t.expectError(error.NameTooLong, res);
        } else {
            try t.expectError(error.EndOfStream, res);
        }
    }
}

test "keyboard-interactive client: user name bound, and at most max_kbd_rounds INFO_REQUESTs" {
    const t = std.testing;
    const gpa = t.allocator;
    const long: [256]u8 = @splat('u');
    for ([_]usize{ 255, 256 }) |n| {
        var r: std.Io.Reader = .fixed("");
        var out: [2048]u8 = undefined;
        var sink: std.Io.Writer = .fixed(&out);
        var tr = transport.Transport.init(&r, &sink);
        const res = authenticateKeyboardInteractive(&tr, gpa, long[0..n], answer_nothing, .{});
        if (n == 256) {
            try t.expectError(error.NameTooLong, res);
            try t.expectEqual(@as(usize, 0), sink.buffered().len);
        } else {
            try t.expectError(error.EndOfStream, res);
        }
    }
    // max_kbd_rounds + 1 empty INFO_REQUESTs: the last is a protocol error.
    const info = [_]u8{ messages.msg_userauth_info_request, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0 };
    var payloads: [max_kbd_rounds + 1][]const u8 = undefined;
    for (&payloads) |*p| p.* = &info;
    var wire: [16 * 1024]u8 = undefined;
    const framed = try framePackets(&wire, &payloads);
    var r: std.Io.Reader = .fixed(framed);
    var out: [16 * 1024]u8 = undefined;
    var sink: std.Io.Writer = .fixed(&out);
    var tr = transport.Transport.init(&r, &sink);
    try t.expectError(error.ProtocolError, authenticateKeyboardInteractive(&tr, gpa, "alice", answer_nothing, .{}));
}

test "authenticatePassword: a password of exactly max_password_len is sent" {
    const pw: [max_password_len]u8 = @splat('p');
    var r: std.Io.Reader = .fixed("");
    var out: [4096]u8 = undefined;
    var sink: std.Io.Writer = .fixed(&out);
    var tr = transport.Transport.init(&r, &sink);
    try std.testing.expectError(error.EndOfStream, authenticatePassword(&tr, std.testing.allocator, "alice", &pw, .{}));
    try std.testing.expect(sink.buffered().len > max_password_len);
}

fn kbdRun(payloads: []const []const u8, responder: KbdResponder) UserauthError!void {
    const S = struct {
        var wire: [64 * 1024]u8 = undefined;
        var out: [64 * 1024]u8 = undefined;
    };
    const framed = framePackets(&S.wire, payloads) catch unreachable;
    var r: std.Io.Reader = .fixed(framed);
    var sink: std.Io.Writer = .fixed(&S.out);
    var tr = transport.Transport.init(&r, &sink);
    return authenticateKeyboardInteractive(&tr, std.testing.allocator, "alice", responder, .{});
}

const AnswerWith = struct {
    answer: []const u8,
    fn f(ctx: *anyopaque, _: *const KbdChallenge, answers: [][]const u8) bool {
        const self: *const AnswerWith = @ptrCast(@alignCast(ctx));
        for (answers) |*a| a.* = self.answer;
        return true;
    }
};

test "keyboard-interactive client: the round, prompt, answer and packet bounds are inclusive" {
    const t = std.testing;
    const success = [_]u8{@backingInt(messages.MessageType.SSH_MSG_USERAUTH_SUCCESS)};
    const empty_info = [_]u8{ messages.msg_userauth_info_request, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0 };
    var payloads: [300][]const u8 = undefined;
    // Exactly max_kbd_rounds rounds, then success.
    for (payloads[0..max_kbd_rounds]) |*p| p.* = &empty_info;
    payloads[max_kbd_rounds] = &success;
    try kbdRun(payloads[0 .. max_kbd_rounds + 1], answer_nothing);
    // One round with exactly max_kbd_prompts prompts, then success.
    var big: [512]u8 = undefined;
    var bw: std.Io.Writer = .fixed(&big);
    try bw.writeAll(&empty_info);
    std.mem.writeInt(u32, big[13..17], max_kbd_prompts, .big);
    for (0..max_kbd_prompts) |_| {
        try messages.writeString(&bw, "p");
        try bw.writeByte(0);
    }
    try kbdRun(&.{ bw.buffered(), &success }, answer_nothing);
    // An answer of max_password_len bytes is sent; one byte more is refused.
    var one_prompt: [32]u8 = undefined;
    var ow: std.Io.Writer = .fixed(&one_prompt);
    try ow.writeAll(&empty_info);
    std.mem.writeInt(u32, one_prompt[13..17], 1, .big);
    try messages.writeString(&ow, "p");
    try ow.writeByte(0);
    const long: [max_password_len + 1]u8 = @splat('a');
    var ok_ans: AnswerWith = .{ .answer = long[0..max_password_len] };
    try kbdRun(&.{ ow.buffered(), &success }, .{ .ctx = &ok_ans, .respondFn = AnswerWith.f });
    var bad_ans: AnswerWith = .{ .answer = &long };
    try t.expectError(error.NameTooLong, kbdRun(&.{ ow.buffered(), &success }, .{ .ctx = &bad_ans, .respondFn = AnswerWith.f }));
    // 256 packets that decide nothing end the exchange, even if a 257th would.
    const banner = [_]u8{ @backingInt(messages.MessageType.SSH_MSG_USERAUTH_BANNER), 0, 0, 0, 1, 'b', 0, 0, 0, 0 };
    for (payloads[0..256]) |*p| p.* = &banner;
    payloads[256] = &success;
    try t.expectError(error.ProtocolError, kbdRun(payloads[0..257], answer_nothing));
}

test "authenticateWith: a user name of 255 bytes is sent, 256 is NameTooLong" {
    const t = std.testing;
    const long: [256]u8 = @splat('u');
    for ([_]usize{ 255, 256 }) |n| {
        var r: std.Io.Reader = .fixed("");
        var out: [2048]u8 = undefined;
        var sink: std.Io.Writer = .fixed(&out);
        var tr = transport.Transport.init(&r, &sink);
        tr.session_id = transport.SessionId.from("session");
        const res = authenticateWith(&tr, t.allocator, long[0..n], &.{.{ .password = "pw" }}, .{ .request_service = false });
        if (n == 256) try t.expectError(error.NameTooLong, res) else try t.expectError(error.EndOfStream, res);
    }
}

fn failureWith(comptime names: []const u8) [1 + 4 + names.len + 1]u8 {
    var b: [1 + 4 + names.len + 1]u8 = undefined;
    b[0] = @backingInt(messages.MessageType.SSH_MSG_USERAUTH_FAILURE);
    std.mem.writeInt(u32, b[1..5], names.len, .big);
    @memcpy(b[5 .. 5 + names.len], names);
    b[b.len - 1] = 0;
    return b;
}

test "authenticateWith: steps are counted, and the step budget ends the run at exactly max_client_auth_steps" {
    const t = std.testing;
    const success = [_]u8{@backingInt(messages.MessageType.SSH_MSG_USERAUTH_SUCCESS)};
    const fail_pw = failureWith("password");
    {
        var out: [8192]u8 = undefined;
        var sink: std.Io.Writer = .fixed(&out);
        var progress: AuthProgress = .{};
        try clientCanned(&.{ &fail_pw, &success }, &sink, &.{.{ .password = "pw" }}, &progress);
        try t.expectEqual(@as(u32, 2), progress.steps);
    }
    {
        // none (1) + 62 password tries (62) + keyboard-interactive (64): the
        // budget is spent, publickey is never queried.
        const fail_all = failureWith("publickey,password,keyboard-interactive");
        var replies: [80][]const u8 = undefined;
        for (&replies) |*r| r.* = &fail_all;
        const pw: ClientMethod = .{ .password = "pw" };
        const key: AuthKey = .{ .ed25519 = try std.crypto.sign.Ed25519.KeyPair.generateDeterministic(@splat(6)) };
        const keys = [_]*const AuthKey{&key};
        var out: [64 * 1024]u8 = undefined;
        var sink: std.Io.Writer = .fixed(&out);
        var progress: AuthProgress = .{};
        try t.expectError(error.AuthenticationFailed, clientCanned(&replies, &sink, &.{
            .{ .retryable = .{ .method = &pw, .max_tries = 62 } },
            .{ .keyboard_interactive = answer_nothing },
            .{ .publickey = &keys },
        }, &progress));
        try t.expectEqual(@as(u32, max_client_auth_steps), progress.steps);
        var store: [80][512]u8 = undefined;
        var names: [80][]const u8 = undefined;
        const sent = try requestMethods(sink.buffered(), &store, &names);
        try t.expectEqual(@as(usize, 64), sent.len);
        try t.expectEqualStrings("keyboard-interactive", sent[63]);
    }
}

test "authenticateWith: a method that ran into an unsupported reply is reported as such at the end" {
    const fail_pw = failureWith("password");
    const change_req = [_]u8{ 60, 0, 0, 0, 1, 'x', 0, 0, 0, 0 }; // PASSWD_CHANGEREQ
    var out: [8192]u8 = undefined;
    var sink: std.Io.Writer = .fixed(&out);
    var progress: AuthProgress = .{};
    try std.testing.expectError(error.UnsupportedAuthMethod, clientCanned(&.{ &fail_pw, &change_req }, &sink, &.{.{ .password = "pw" }}, &progress));
}

const PromptLen = struct {
    n: usize,
    fn f(ctx: *anyopaque, _: []const u8, buf: []u8) ?usize {
        const self: *const PromptLen = @ptrCast(@alignCast(ctx));
        @memset(buf, 'p');
        return self.n;
    }
};

test "authenticateWith: a password prompt may fill its whole buffer, not claim more" {
    const t = std.testing;
    const fail_pw = failureWith("password");
    for ([_]usize{ max_password_len, max_password_len + 1 }) |n| {
        var pl: PromptLen = .{ .n = n };
        var out: [8192]u8 = undefined;
        var sink: std.Io.Writer = .fixed(&out);
        var progress: AuthProgress = .{};
        const res = clientCanned(&.{&fail_pw}, &sink, &.{.{ .password_prompt = .{ .ctx = &pl, .promptFn = PromptLen.f } }}, &progress);
        if (n > max_password_len) try t.expectError(error.NameTooLong, res) else try t.expectError(error.EndOfStream, res);
    }
}

test "retryable: the step budget stops it at max_client_auth_steps; a server that drops the method stops it at once" {
    const t = std.testing;
    const pw: ClientMethod = .{ .password = "pw" };
    var store: [80][512]u8 = undefined;
    var names: [80][]const u8 = undefined;
    {
        const fail_pw = failureWith("password");
        var replies: [80][]const u8 = undefined;
        for (&replies) |*r| r.* = &fail_pw;
        var out: [64 * 1024]u8 = undefined;
        var sink: std.Io.Writer = .fixed(&out);
        var progress: AuthProgress = .{};
        try t.expectError(error.AuthenticationFailed, clientCanned(&replies, &sink, &.{.{ .retryable = .{ .method = &pw, .max_tries = 0 } }}, &progress));
        // none + 63 password tries = 64 steps.
        try t.expectEqual(@as(usize, max_client_auth_steps), (try requestMethods(sink.buffered(), &store, &names)).len);
    }
    {
        const fail_pw = failureWith("password");
        const fail_pk = failureWith("publickey");
        var out: [8192]u8 = undefined;
        var sink: std.Io.Writer = .fixed(&out);
        var progress: AuthProgress = .{};
        try t.expectError(error.AuthenticationFailed, clientCanned(&.{ &fail_pw, &fail_pk, &fail_pk, &fail_pk }, &sink, &.{.{ .retryable = .{ .method = &pw, .max_tries = 3 } }}, &progress));
        try t.expectEqual(@as(usize, 2), (try requestMethods(sink.buffered(), &store, &names)).len);
    }
}

/// Test-only: a plaintext packet of any size (writePacket stops at 8 KiB).
fn frameRaw(w: *std.Io.Writer, payload: []const u8) !void {
    const padlen: usize = 8 - (5 + payload.len) % 8 + 8;
    var lb: [4]u8 = undefined;
    std.mem.writeInt(u32, &lb, @intCast(1 + payload.len + padlen), .big);
    try w.writeAll(&lb);
    try w.writeByte(@intCast(padlen));
    try w.writeAll(payload);
    for (0..padlen) |_| try w.writeByte(0);
}

test "client userauth: banner size bound, and at most 64 informational packets per reply" {
    const t = std.testing;
    const S = struct {
        var wire: [64 * 1024]u8 = undefined;
        var out: [8192]u8 = undefined;
        var banner: [max_banner_len + 1 + 16]u8 = undefined;
    };
    const success = [_]u8{@backingInt(messages.MessageType.SSH_MSG_USERAUTH_SUCCESS)};
    for ([_]usize{ max_banner_len, max_banner_len + 1 }) |n| {
        var bw: std.Io.Writer = .fixed(&S.banner);
        try bw.writeByte(@backingInt(messages.MessageType.SSH_MSG_USERAUTH_BANNER));
        var lb: [4]u8 = undefined;
        std.mem.writeInt(u32, &lb, @intCast(n), .big);
        try bw.writeAll(&lb);
        for (0..n) |_| try bw.writeByte('b');
        try bw.writeAll(&[_]u8{ 0, 0, 0, 0 });
        var ww: std.Io.Writer = .fixed(&S.wire);
        try frameRaw(&ww, bw.buffered());
        try frameRaw(&ww, &success);
        var r: std.Io.Reader = .fixed(ww.buffered());
        var sink: std.Io.Writer = .fixed(&S.out);
        var tr = transport.Transport.init(&r, &sink);
        const res = authenticatePassword(&tr, t.allocator, "alice", "pw", .{});
        if (n > max_banner_len) try t.expectError(error.NameTooLong, res) else try res;
    }
    {
        const banner = [_]u8{ @backingInt(messages.MessageType.SSH_MSG_USERAUTH_BANNER), 0, 0, 0, 1, 'b', 0, 0, 0, 0 };
        var ww: std.Io.Writer = .fixed(&S.wire);
        for (0..64) |_| try frameRaw(&ww, &banner);
        try frameRaw(&ww, &success);
        var r: std.Io.Reader = .fixed(ww.buffered());
        var sink: std.Io.Writer = .fixed(&S.out);
        var tr = transport.Transport.init(&r, &sink);
        try t.expectError(error.ProtocolError, authenticatePassword(&tr, t.allocator, "alice", "pw", .{}));
    }
}

test "KbdPrompter: after a failed round every further challenge is false, and nothing more is sent" {
    const t = std.testing;
    var r: std.Io.Reader = .fixed("");
    var out: [4096]u8 = undefined;
    var sink: std.Io.Writer = .fixed(&out);
    var tr = transport.Transport.init(&r, &sink);
    var scratch: [4096]u8 = undefined;
    var p: KbdPrompter = .{ .t = &tr, .scratch = &scratch };
    var answers: [1][]const u8 = undefined;
    const prompts = [_]KbdPrompt{.{ .text = "code: ", .echo = false }};
    try t.expect(!p.challenge("", "", &prompts, &answers));
    const sent = sink.buffered().len;
    try t.expect(sent > 0);
    try t.expect(!p.challenge("", "", &prompts, &answers));
    try t.expectEqual(sent, sink.buffered().len);
    try t.expectEqual(error.EndOfStream, p.err);
}

test "KbdPrompter: prompt-count and answer-slot checks, max_kbd_rounds rounds, and the request size bound" {
    const t = std.testing;
    const S = struct {
        var wire: [16 * 1024]u8 = undefined;
        var out: [64 * 1024]u8 = undefined;
        var scratch: [4096]u8 = undefined;
    };
    const resp = [_]u8{ messages.msg_userauth_info_response, 0, 0, 0, 1, 0, 0, 0, 1, 'x' };
    var payloads: [max_kbd_rounds + 1][]const u8 = undefined;
    for (&payloads) |*q| q.* = &resp;
    const framed = try framePackets(&S.wire, &payloads);
    const one = [_]KbdPrompt{.{ .text = "p", .echo = false }};
    var answers: [max_kbd_prompts + 1][]const u8 = undefined;
    {
        // Too many prompts, or answer slots that do not match: a config
        // error, nothing sent.
        var r: std.Io.Reader = .fixed(framed);
        var sink: std.Io.Writer = .fixed(&S.out);
        var tr = transport.Transport.init(&r, &sink);
        var p: KbdPrompter = .{ .t = &tr, .scratch = &S.scratch };
        var many: [max_kbd_prompts + 1]KbdPrompt = @splat(.{ .text = "p", .echo = false });
        try t.expect(!p.challenge("", "", &many, answers[0 .. max_kbd_prompts + 1]));
        try t.expectEqual(error.InvalidAuthConfig, p.err);
        var q: KbdPrompter = .{ .t = &tr, .scratch = &S.scratch };
        try t.expect(!q.challenge("", "", &one, answers[0..2]));
        try t.expectEqual(error.InvalidAuthConfig, q.err);
        try t.expectEqual(@as(usize, 0), sink.buffered().len);
        // Exactly max_kbd_prompts prompts are asked.
        var z: KbdPrompter = .{ .t = &tr, .scratch = &S.scratch };
        _ = z.challenge("", "", many[0..max_kbd_prompts], answers[0..max_kbd_prompts]);
        try t.expect(sink.buffered().len > 0);
    }
    {
        var r: std.Io.Reader = .fixed(framed);
        var sink: std.Io.Writer = .fixed(&S.out);
        var tr = transport.Transport.init(&r, &sink);
        var p: KbdPrompter = .{ .t = &tr, .scratch = &S.scratch };
        for (0..max_kbd_rounds) |_| {
            try t.expect(p.challenge("", "", &one, answers[0..1]));
            try t.expectEqualStrings("x", answers[0]);
        }
        const sent = sink.buffered().len;
        try t.expect(!p.challenge("", "", &one, answers[0..1]));
        try t.expectEqual(KbdPrompter.State.refused, p.state);
        try t.expectEqual(sent, sink.buffered().len);
    }
    {
        // The INFO_REQUEST estimate may reach the 8 KiB buffer exactly.
        var r: std.Io.Reader = .fixed(framed);
        var sink: std.Io.Writer = .fixed(&S.out);
        var tr = transport.Transport.init(&r, &sink);
        var p: KbdPrompter = .{ .t = &tr, .scratch = &S.scratch };
        const name: [8192 - 64 - 9 + 1]u8 = @splat('n');
        try t.expect(p.challenge(name[0 .. name.len - 1], "", &one, answers[0..1]));
        var q: KbdPrompter = .{ .t = &tr, .scratch = &S.scratch };
        try t.expect(!q.challenge(&name, "", &one, answers[0..1]));
        try t.expectEqual(error.NameTooLong, q.err);
    }
}

test "KbdPrompter: a response is refused for a wrong count, an oversized answer or trailing bytes; another request abandons" {
    const t = std.testing;
    const S = struct {
        var wire: [8192]u8 = undefined;
        var out: [8192]u8 = undefined;
        var scratch: [4096]u8 = undefined;
        var resp: [2048]u8 = undefined;
    };
    const one = [_]KbdPrompt{.{ .text = "p", .echo = false }};
    const Case = struct { n: u32, answer_len: usize, trailing: bool, ok: bool };
    for ([_]Case{
        .{ .n = 0, .answer_len = 1, .trailing = false, .ok = false }, // count says 0, one answer follows
        .{ .n = 1, .answer_len = max_password_len, .trailing = false, .ok = true },
        .{ .n = 1, .answer_len = max_password_len + 1, .trailing = false, .ok = false },
        .{ .n = 1, .answer_len = 1, .trailing = true, .ok = false },
    }) |c| {
        var rw: std.Io.Writer = .fixed(&S.resp);
        try rw.writeByte(messages.msg_userauth_info_response);
        var nb: [4]u8 = undefined;
        std.mem.writeInt(u32, &nb, c.n, .big);
        try rw.writeAll(&nb);
        std.mem.writeInt(u32, &nb, @intCast(c.answer_len), .big);
        try rw.writeAll(&nb);
        for (0..c.answer_len) |_| try rw.writeByte('a');
        if (c.trailing) try rw.writeByte(0);
        const framed = try framePackets(&S.wire, &.{rw.buffered()});
        var r: std.Io.Reader = .fixed(framed);
        var sink: std.Io.Writer = .fixed(&S.out);
        var tr = transport.Transport.init(&r, &sink);
        var p: KbdPrompter = .{ .t = &tr, .scratch = &S.scratch };
        var answers: [1][]const u8 = undefined;
        try t.expectEqual(c.ok, p.challenge("", "", &one, &answers));
        try t.expectEqual(if (c.ok) KbdPrompter.State.ok else KbdPrompter.State.refused, p.state);
    }
    {
        const req = [_]u8{ @backingInt(messages.MessageType.SSH_MSG_USERAUTH_REQUEST), 0, 0, 0, 0 };
        const framed = try framePackets(&S.wire, &.{&req});
        var r: std.Io.Reader = .fixed(framed);
        var sink: std.Io.Writer = .fixed(&S.out);
        var tr = transport.Transport.init(&r, &sink);
        var p: KbdPrompter = .{ .t = &tr, .scratch = &S.scratch };
        var answers: [1][]const u8 = undefined;
        try t.expect(!p.challenge("", "", &one, &answers));
        try t.expectEqual(KbdPrompter.State.abandoned, p.state);
        try t.expect(p.pending != null);
    }
}

test "serveUserauth: exactly max_auth_requests requests are served, the next is not" {
    const t = std.testing;
    const S = struct {
        var m: [max_auth_requests + 1]Msg = undefined;
        var p: [max_auth_requests + 1][]const u8 = undefined;
        var sink_buf: [64 * 1024]u8 = undefined;
    };
    for (0..2) |extra| {
        const n = max_auth_requests - 1 + extra; // unknown-method requests first
        for (S.m[0..n], S.p[0..n]) |*m, *p| p.* = m.request("alice", "x-unknown").bytes();
        S.p[n] = S.m[n].password("alice", "hunter2").bytes();
        var accepting: PasswordPolicy = .{ .accepts = "hunter2" };
        var sink: std.Io.Writer = .fixed(&S.sink_buf);
        const res = serveCanned(S.p[0 .. n + 1], &sink, .{ .password = accepting.hook(), .max_attempts = 1000 });
        if (extra == 0) {
            try t.expectEqual(AuthMethod.password, (try res).method);
        } else {
            try t.expectError(error.AuthenticationFailed, res);
        }
    }
}

test "serveUserauth: a request that abandoned keyboard-interactive is served once, then the next is read" {
    const t = std.testing;
    var accepting: PasswordPolicy = .{ .accepts = "hunter2" };
    var m: [3]Msg = undefined;
    var sink_buf: [4096]u8 = undefined;
    var sink: std.Io.Writer = .fixed(&sink_buf);
    const res = try serveCanned(&.{
        m[0].kbd("alice").bytes(),
        m[1].password("alice", "wrong").bytes(),
        m[2].password("alice", "hunter2").bytes(),
    }, &sink, .{
        .password = accepting.hook(),
        .keyboard_interactive = .{ .prompts = &.{.{ .text = "Code: ", .echo = true }}, .checkFn = struct {
            fn f(_: *anyopaque, _: []const u8, _: []const []const u8) bool {
                return true;
            }
        }.f },
    });
    try t.expectEqual(AuthMethod.password, res.method);
    try t.expectEqual(@as(usize, 2), accepting.calls);
}

test "serveUserauth: user, service and password length bounds" {
    const t = std.testing;
    const S = struct {
        var buf: [2048]u8 = undefined;
        var sink_buf: [4096]u8 = undefined;
    };
    const long: [max_password_len + 1]u8 = @splat('z');
    const Case = struct { user: usize, service: usize, pw: ?usize, too_long: bool };
    for ([_]Case{
        .{ .user = max_user_len, .service = 14, .pw = null, .too_long = false },
        .{ .user = max_user_len + 1, .service = 14, .pw = null, .too_long = true },
        .{ .user = 5, .service = max_service_len, .pw = null, .too_long = false },
        .{ .user = 5, .service = max_service_len + 1, .pw = null, .too_long = true },
        .{ .user = 5, .service = 0, .pw = max_password_len, .too_long = false },
        .{ .user = 5, .service = 0, .pw = max_password_len + 1, .too_long = true },
    }) |c| {
        var w: std.Io.Writer = .fixed(&S.buf);
        try w.writeByte(@backingInt(messages.MessageType.SSH_MSG_USERAUTH_REQUEST));
        try messages.writeString(&w, long[0..c.user]);
        try messages.writeString(&w, if (c.pw != null) connection_service else long[0..c.service]);
        if (c.pw) |n| {
            try messages.writeString(&w, "password");
            try w.writeByte(0);
            try messages.writeString(&w, long[0..n]);
        } else try messages.writeString(&w, "none");
        var accepting: PasswordPolicy = .{ .accepts = "hunter2" };
        var sink: std.Io.Writer = .fixed(&S.sink_buf);
        const res = serveCanned(&.{w.buffered()}, &sink, .{ .password = accepting.hook() });
        if (c.too_long) try t.expectError(error.NameTooLong, res) else try t.expectError(error.EndOfStream, res);
    }
}

test "serveUserauth: a password-change request is refused even with the right old password" {
    const t = std.testing;
    var accepting: PasswordPolicy = .{ .accepts = "hunter2" };
    var m: [1]Msg = undefined;
    var sink_buf: [4096]u8 = undefined;
    var sink: std.Io.Writer = .fixed(&sink_buf);
    try t.expectError(error.EndOfStream, serveCanned(&.{
        m[0].request("alice", "password").byte(1).str("hunter2").str("new-secret").bytes(),
    }, &sink, .{ .password = accepting.hook() }));
}

test "serveUserauth: the free none probe is free only as the first failure" {
    const t = std.testing;
    var accepting: PasswordPolicy = .{ .accepts = "hunter2" };
    var m: [3]Msg = undefined;
    var sink_buf: [4096]u8 = undefined;
    var sink: std.Io.Writer = .fixed(&sink_buf);
    // wrong password (1), none (2 = max_attempts): the right password is never read.
    try t.expectError(error.AuthenticationFailed, serveCanned(&.{
        m[0].password("alice", "wrong").bytes(),
        m[1].request("alice", "none").bytes(),
        m[2].password("alice", "hunter2").bytes(),
    }, &sink, .{ .password = accepting.hook(), .max_attempts = 2 }));
}

test "serveUserauth: keyboard-interactive with max_kbd_prompts prompts is served; a callback refusing without asking is a plain refusal" {
    const t = std.testing;
    var m: [1]Msg = undefined;
    {
        var prompts: [max_kbd_prompts]KbdPrompt = @splat(.{ .text = "p", .echo = false });
        var sink_buf: [8192]u8 = undefined;
        var sink: std.Io.Writer = .fixed(&sink_buf);
        try t.expectError(error.EndOfStream, serveCanned(&.{m[0].kbd("alice").bytes()}, &sink, .{
            .keyboard_interactive = .{ .prompts = &prompts, .checkFn = struct {
                fn f(_: *anyopaque, _: []const u8, _: []const []const u8) bool {
                    return true;
                }
            }.f },
        }));
    }
    {
        var sink_buf: [8192]u8 = undefined;
        var sink: std.Io.Writer = .fixed(&sink_buf);
        try t.expectError(error.EndOfStream, serveCanned(&.{m[0].kbd("alice").bytes()}, &sink, .{
            .callbacks = .{ .keyboard_interactive = .{ .decideFn = struct {
                fn f(_: *anyopaque, _: *const AuthRequest, _: *KbdPrompter) Decision {
                    return .reject;
                }
            }.f } },
        }));
    }
}

const any_key: AuthorizedKeyCheck = .{ .checkFn = struct {
    fn f(_: *anyopaque, _: []const u8, _: []const u8, _: []const u8) bool {
        return true;
    }
}.f };

test "serveUserauth publickey: a signature made with another rsa-sha2 variant than the request names is refused (RFC 8332 §3)" {
    const t = std.testing;
    const gpa = t.allocator;
    var key: AuthKey = undefined;
    try AuthKey.fromOpenSSH(&key, @import("hostkey_vectors.zig").rsa_key, null);
    key.rsa.hash = .sha2_256; // signs rsa-sha2-256 …
    const blob = try key.publicBlob(gpa);
    defer gpa.free(blob);
    var sb: [8192]u8 = undefined;
    var sw: std.Io.Writer = .fixed(&sb);
    try signedBlob(&sw, "session", "alice", connection_service, "rsa-sha2-512", blob); // … over a request for -512
    const sig = try key.sign(gpa, sw.buffered());
    defer gpa.free(sig);
    var m: [1]Msg = undefined;
    var big: [4096]u8 = undefined;
    var bw: std.Io.Writer = .fixed(&big);
    try bw.writeAll(m[0].request("alice", "publickey").byte(1).str("rsa-sha2-512").bytes());
    try messages.writeString(&bw, blob);
    try messages.writeString(&bw, sig);
    var rec: RejectionRecorder = .{};
    var sink_buf: [4096]u8 = undefined;
    var sink: std.Io.Writer = .fixed(&sink_buf);
    try t.expectError(error.EndOfStream, serveCanned(&.{bw.buffered()}, &sink, .{ .authorized_key = any_key, .on_rejected = rec.handler() }));
    try t.expectEqual(AuthFailure.algorithm_mismatch, rec.last_reason.?);
}

test "serveUserauth publickey: key blob and signature length bounds" {
    const t = std.testing;
    const S = struct {
        var buf: [max_key_blob_len + max_signature_len + 256]u8 = undefined;
        var sink_buf: [16384]u8 = undefined;
        var blob: [max_key_blob_len + 1]u8 = undefined;
        var sig: [max_signature_len + 1]u8 = undefined;
    };
    const Case = struct { blob: usize, sig: ?usize, too_long: bool };
    for ([_]Case{
        .{ .blob = max_key_blob_len, .sig = null, .too_long = false },
        .{ .blob = max_key_blob_len + 1, .sig = null, .too_long = true },
        .{ .blob = 51, .sig = max_signature_len, .too_long = false },
        .{ .blob = 51, .sig = max_signature_len + 1, .too_long = true },
    }) |c| {
        // An ssh-ed25519 blob, padded out with zeros to the case's length.
        @memset(&S.blob, 0);
        var kw: std.Io.Writer = .fixed(&S.blob);
        try messages.writeString(&kw, "ssh-ed25519");
        try messages.writeString(&kw, &@as([32]u8, @splat(9)));
        @memset(&S.sig, 0);
        var w: std.Io.Writer = .fixed(&S.buf);
        try w.writeByte(@backingInt(messages.MessageType.SSH_MSG_USERAUTH_REQUEST));
        try messages.writeString(&w, "alice");
        try messages.writeString(&w, connection_service);
        try messages.writeString(&w, "publickey");
        try w.writeByte(@intFromBool(c.sig != null));
        try messages.writeString(&w, "ssh-ed25519");
        try messages.writeString(&w, S.blob[0..c.blob]);
        if (c.sig) |n| try messages.writeString(&w, S.sig[0..n]);
        var sink: std.Io.Writer = .fixed(&S.sink_buf);
        const res = serveCanned(&.{w.buffered()}, &sink, .{ .authorized_key = any_key });
        if (c.too_long) try t.expectError(error.NameTooLong, res) else try t.expectError(error.EndOfStream, res);
    }
}

test "serveUserauth: a banner over max_sent_banner_len is refused before anything is sent" {
    const t = std.testing;
    const long: [max_banner_len + 1]u8 = @splat('b');
    var m: [1]Msg = undefined;
    for ([_]usize{ max_sent_banner_len, max_sent_banner_len + 1, max_banner_len }) |n| {
        var sink_buf: [16384]u8 = undefined;
        var sink: std.Io.Writer = .fixed(&sink_buf);
        var accepting: PasswordPolicy = .{ .accepts = "hunter2" };
        const res = serveCanned(&.{m[0].request("alice", "none").bytes()}, &sink, .{ .banner = long[0..n], .password = accepting.hook() });
        if (n == max_sent_banner_len) {
            // Sent (then the canned client has nothing more to say).
            try t.expectError(error.EndOfStream, res);
            try t.expect(sink.buffered().len > n);
        } else {
            try t.expectError(error.NameTooLong, res);
            try t.expectEqual(@as(usize, 0), sink.buffered().len);
        }
    }
}

test "userauth banner: the longest one a server sends is a banner its client accepts" {
    // Server to client over plaintext packets: max_sent_banner_len arrives
    // intact through the client's banner seam.
    const t = std.testing;
    const S = struct {
        var wire: [16384]u8 = undefined;
        var out: [8192]u8 = undefined;
        var seen: usize = 0;
        fn show(_: *anyopaque, msg: []const u8, _: []const u8) void {
            seen = msg.len;
        }
    };
    const long: [max_sent_banner_len]u8 = @splat('b');
    var ww: std.Io.Writer = .fixed(&S.wire);
    var none: std.Io.Reader = .fixed("");
    var srv = transport.Transport.init(&none, &ww);
    try sendBannerPacket(&srv, &long);
    try frameRaw(&ww, &[_]u8{@backingInt(messages.MessageType.SSH_MSG_USERAUTH_SUCCESS)});
    var r: std.Io.Reader = .fixed(ww.buffered());
    var sink: std.Io.Writer = .fixed(&S.out);
    var tr = transport.Transport.init(&r, &sink);
    var ctx: u8 = 0;
    S.seen = 0;
    try authenticatePassword(&tr, t.allocator, "alice", "pw", .{ .banner = .{ .ctx = &ctx, .showFn = S.show } });
    try t.expectEqual(max_sent_banner_len, S.seen);
}

test "client userauth: the password and a keyboard-interactive answer do not survive in the freed request buffers" {
    // The client side of the server test above: `passwordStep` and `kbdStep`
    // encode the secret into a heap buffer and scrub it before freeing.
    // Discriminating only in ReleaseFast/ReleaseSmall (`Allocator.free`
    // paints the block 0xaa in Debug/ReleaseSafe); unconditional, as there.
    const t = std.testing;
    const secret = "client-s3cr3t-staple-horse";
    const success = [_]u8{@backingInt(messages.MessageType.SSH_MSG_USERAUTH_SUCCESS)};
    var one_prompt: [32]u8 = undefined;
    var ow: std.Io.Writer = .fixed(&one_prompt);
    try ow.writeAll(&[_]u8{ messages.msg_userauth_info_request, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1 });
    try messages.writeString(&ow, "p");
    try ow.writeByte(0);

    const backing = try t.allocator.alloc(u8, 256 * 1024);
    defer t.allocator.free(backing);
    var wire: [512]u8 = undefined;
    var sink_buf: [4096]u8 = undefined;
    for (0..2) |case| {
        @memset(backing, 0);
        var fba = std.heap.FixedBufferAllocator.init(backing);
        const framed = if (case == 0)
            try framePackets(&wire, &.{&success})
        else
            try framePackets(&wire, &.{ ow.buffered(), &success });
        var r: std.Io.Reader = .fixed(framed);
        var sink: std.Io.Writer = .fixed(&sink_buf);
        var tr = transport.Transport.init(&r, &sink);
        tr.session_id = transport.SessionId.from("session");
        if (case == 0) {
            try authenticatePassword(&tr, fba.allocator(), "alice", secret, .{});
        } else {
            var ans: AnswerWith = .{ .answer = secret };
            try authenticateKeyboardInteractive(&tr, fba.allocator(), "alice", .{ .ctx = &ans, .respondFn = AnswerWith.f }, .{});
        }
        // Positive control: the secret really went out.
        try t.expect(std.mem.find(u8, sink.buffered(), secret) != null);
        try t.expectEqual(@as(?usize, null), std.mem.find(u8, backing, secret));
    }
}

// ── dead-stack probes for the two userauth secrets without a key-path probe
// (whole-module mutation audit): the server's keyboard-interactive
// answers (`kbd_burn`) and the client's prompted password (`runMethod`'s
// stack buffer). Needles only: neither entry point burns as a whole.

const ua_probe = struct {
    const sp = @import("testkit").stackprobe;
    const P = sp.Probe(.{ .window = 128 * 1024 });
    var secret: [32]u8 = undefined;
    var wire: [4096]u8 = undefined;
    var framed: []const u8 = &.{};
    var sink_buf: [8192]u8 = undefined;
    var heap: [256 * 1024]u8 = undefined;
    var prompts = [_]KbdPrompt{.{ .text = "Code: ", .echo = false }};

    var digest: [32]u8 = undefined;
    // A hook that hashes the answer, as a real one would before comparing:
    // the hash's block buffer holds the answer in the hook's own frames,
    // which only the `kbd_burn` zeroes (a by-value compare stayed in
    // registers and left the probe nothing to see).
    fn check(_: *anyopaque, _: []const u8, answers: []const []const u8) bool {
        if (answers.len != 1) return false;
        var h: [32]u8 = undefined;
        std.crypto.hash.sha2.Sha256.hash(answers[0], &h, .{});
        return std.mem.eql(u8, &h, &digest); // a test hook: nothing secret is compared here
    }
    fn serveKbd() UserauthError!AuthResult {
        var r: std.Io.Reader = .fixed(framed);
        var sink: std.Io.Writer = .fixed(&sink_buf);
        var tr = transport.Transport.init(&r, &sink);
        tr.session_id = transport.SessionId.from("session");
        var fba = std.heap.FixedBufferAllocator.init(&heap);
        return serveUserauth(&tr, fba.allocator(), .{ .keyboard_interactive = .{ .prompts = &prompts, .checkFn = check } });
    }
    fn prompt(_: *anyopaque, _: []const u8, buf: []u8) ?usize {
        @memcpy(buf[0..secret.len], &secret);
        return secret.len;
    }
    /// The §8 change: the new password is the secret, written by the caller's
    /// `PasswordChanger` into `passwordStep`'s own buffer.
    fn newPassword(_: *anyopaque, _: []const u8, _: []const u8, _: []const u8, buf: []u8) ?usize {
        @memcpy(buf[0..secret.len], &secret);
        return secret.len;
    }
    fn clientChange() UserauthError!void {
        var r: std.Io.Reader = .fixed(framed);
        var sink: std.Io.Writer = .fixed(&sink_buf);
        var tr = transport.Transport.init(&r, &sink);
        tr.session_id = transport.SessionId.from("session");
        var fba = std.heap.FixedBufferAllocator.init(&heap);
        const methods = [_]ClientMethod{.{ .password = "old-password" }};
        return authenticateWith(&tr, fba.allocator(), "alice", &methods, .{
            .request_service = false,
            .password_change = .{ .newFn = newPassword },
        });
    }
    fn clientPrompt() UserauthError!void {
        var r: std.Io.Reader = .fixed(framed);
        var sink: std.Io.Writer = .fixed(&sink_buf);
        var tr = transport.Transport.init(&r, &sink);
        tr.session_id = transport.SessionId.from("session");
        var fba = std.heap.FixedBufferAllocator.init(&heap);
        const methods = [_]ClientMethod{.{ .password_prompt = .{ .promptFn = prompt } }};
        return authenticateWith(&tr, fba.allocator(), "alice", &methods, .{ .request_service = false });
    }
};

test "STACKPROBE: no keyboard-interactive answer residue after serveUserauth" {
    try ua_probe.sp.skipUnlessOptimized();
    std.crypto.hash.sha2.Sha256.hash("ssh probe kbd answer", &ua_probe.secret, .{});
    std.crypto.hash.sha2.Sha256.hash(&ua_probe.secret, &ua_probe.digest, .{});
    var m: [2]Msg = undefined;
    ua_probe.framed = try framePackets(&ua_probe.wire, &.{ m[0].kbd("alice").bytes(), m[1].infoResponse(&ua_probe.secret).bytes() });
    // Positive control: the dialogue authenticates.
    try std.testing.expectEqual(AuthMethod.keyboard_interactive, (try ua_probe.serveKbd()).method);
    _ = try ua_probe.P.run("serveUserauth keyboard-interactive", ua_probe.serveKbd, .{}, &.{&ua_probe.secret}, .{ .burn = false, .residue = false });
}

test "STACKPROBE: no prompted-password residue after authenticateWith" {
    try ua_probe.sp.skipUnlessOptimized();
    std.crypto.hash.sha2.Sha256.hash("ssh probe client password", &ua_probe.secret, .{});
    const success = [_]u8{@backingInt(messages.MessageType.SSH_MSG_USERAUTH_SUCCESS)};
    const fail_pw = failureWith("password");
    ua_probe.framed = try framePackets(&ua_probe.wire, &.{ &fail_pw, &success });
    try ua_probe.clientPrompt(); // positive control: it authenticates
    _ = try ua_probe.P.run("authenticateWith password_prompt", ua_probe.clientPrompt, .{}, &.{&ua_probe.secret}, .{ .burn = false, .residue = false });
}

test "STACKPROBE: no new-password residue after authenticateWith (the §8 password change)" {
    try ua_probe.sp.skipUnlessOptimized();
    std.crypto.hash.sha2.Sha256.hash("ssh probe new password", &ua_probe.secret, .{});
    var m: [3]Msg = undefined;
    ua_probe.framed = try framePackets(&ua_probe.wire, &.{
        m[0].failure("password", false).bytes(),
        changeReq(&m[1], "expired"),
        m[2].begin(@backingInt(messages.MessageType.SSH_MSG_USERAUTH_SUCCESS)).bytes(),
    });
    try ua_probe.clientChange(); // positive control: it authenticates
    _ = try ua_probe.P.run("authenticateWith password change", ua_probe.clientChange, .{}, &.{&ua_probe.secret}, .{ .burn = false, .residue = false });
}

test "serveUserauth: a keyboard-interactive answer is scrubbed from the scratch before the next round is read" {
    // Round one's answer is long, round two's short: without the scrub the
    // tail of the first answer would still be in the packet scratch while
    // the second round is decided.
    const t = std.testing;
    const S = struct {
        var backing: [256 * 1024]u8 = undefined;
        const first = "round-one-answer-0123456789abcdefghij";
        var leaked: bool = true;
        fn kbd(_: *anyopaque, _: *const AuthRequest, p: *KbdPrompter) Decision {
            var a: [1][]const u8 = undefined;
            if (!p.challenge("", "one", &.{.{ .text = "1: ", .echo = false }}, &a)) return .reject;
            if (!std.mem.eql(u8, a[0], first)) return .reject;
            if (!p.challenge("", "two", &.{.{ .text = "2: ", .echo = false }}, &a)) return .reject;
            leaked = std.mem.find(u8, &backing, first[first.len - 16 ..]) != null;
            return if (std.mem.eql(u8, a[0], "x")) Decision.accepted else .reject;
        }
    };
    @memset(&S.backing, 0);
    var fba = std.heap.FixedBufferAllocator.init(&S.backing);
    var m: [3]Msg = undefined;
    var wire: [4096]u8 = undefined;
    const framed = try framePackets(&wire, &.{ m[0].kbd("alice").bytes(), m[1].infoResponse(S.first).bytes(), m[2].infoResponse("x").bytes() });
    var r: std.Io.Reader = .fixed(framed);
    var sink_buf: [4096]u8 = undefined;
    var sink: std.Io.Writer = .fixed(&sink_buf);
    var tr = transport.Transport.init(&r, &sink);
    tr.session_id = transport.SessionId.from("session");
    const res = try serveUserauth(&tr, fba.allocator(), .{ .callbacks = .{ .keyboard_interactive = .{ .decideFn = S.kbd } } });
    try t.expectEqual(AuthMethod.keyboard_interactive, res.method);
    try t.expect(!S.leaked);
}

// ── Go-shaped server hooks, hostbased, password change ─────────────────────

fn testAddr(text: []const u8) std.Io.net.IpAddress {
    return std.Io.net.IpAddress.parse(text, 22) catch unreachable;
}

fn sourceAddressPerms(list: []const u8, store: *[1]Permissions.Option) Permissions {
    store.* = .{.{ .name = source_address_option, .value = list }};
    return .{ .critical_options = store };
}

test "sourceAddressAllowed: Go's matching — addresses, CIDR blocks, mapped IPv4, and every refusal" {
    const t = std.testing;
    var o: [1]Permissions.Option = undefined;
    // No option: nothing to check, with or without an address.
    try t.expect(sourceAddressAllowed(.{}, null));
    try t.expect(sourceAddressAllowed(.{}, testAddr("192.0.2.1")));
    // An address, a block, a list.
    try t.expect(sourceAddressAllowed(sourceAddressPerms("192.0.2.1", &o), testAddr("192.0.2.1")));
    try t.expect(!sourceAddressAllowed(sourceAddressPerms("192.0.2.1", &o), testAddr("192.0.2.2")));
    try t.expect(sourceAddressAllowed(sourceAddressPerms("10.0.0.0/8,192.0.2.0/24", &o), testAddr("192.0.2.77")));
    try t.expect(!sourceAddressAllowed(sourceAddressPerms("10.0.0.0/8,192.0.2.0/24", &o), testAddr("198.51.100.1")));
    // Host bits in a block are ignored, as Go's ParseCIDR does.
    try t.expect(sourceAddressAllowed(sourceAddressPerms("10.1.2.3/8", &o), testAddr("10.200.0.1")));
    // IPv6, and an IPv4-mapped peer against an IPv4 entry (Go's To4).
    try t.expect(sourceAddressAllowed(sourceAddressPerms("2001:db8::/32", &o), testAddr("2001:db8::5")));
    try t.expect(!sourceAddressAllowed(sourceAddressPerms("2001:db8::/32", &o), testAddr("2001:db9::5")));
    try t.expect(sourceAddressAllowed(sourceAddressPerms("192.0.2.1", &o), testAddr("::ffff:192.0.2.1")));
    try t.expect(sourceAddressAllowed(sourceAddressPerms("192.0.2.0/24", &o), testAddr("::ffff:192.0.2.9")));
    try t.expect(sourceAddressAllowed(sourceAddressPerms("::ffff:192.0.2.0/120", &o), testAddr("192.0.2.9")));
    // Refusals: no address known, an empty value, an entry that is neither
    // (even after one that would have matched nothing yet), a space.
    try t.expect(!sourceAddressAllowed(sourceAddressPerms("192.0.2.1", &o), null));
    try t.expect(!sourceAddressAllowed(sourceAddressPerms("", &o), testAddr("192.0.2.1")));
    try t.expect(!sourceAddressAllowed(sourceAddressPerms("garbage,192.0.2.1", &o), testAddr("192.0.2.1")));
    try t.expect(!sourceAddressAllowed(sourceAddressPerms("192.0.2.1, 192.0.2.2", &o), testAddr("192.0.2.2")));
    // An earlier match wins before a later bad entry is read (Go returns
    // at the first match).
    try t.expect(sourceAddressAllowed(sourceAddressPerms("192.0.2.1,garbage", &o), testAddr("192.0.2.1")));
}

/// A deciding password callback that grants `perms` for "hunter2".
const GrantingPassword = struct {
    perms: Permissions = .{},
    fn decide(ctx: *anyopaque, _: *const AuthRequest, pw: []const u8) Decision {
        const self: *GrantingPassword = @ptrCast(@alignCast(ctx));
        return if (std.mem.eql(u8, pw, "hunter2")) .{ .accept = self.perms } else .reject;
    }
    fn config(self: *GrantingPassword) AuthConfig {
        return .{ .callbacks = .{ .password = .{ .ctx = self, .decideFn = decide } } };
    }
};

test "serveUserauth: a grant whose source-address the peer does not match is refused, whatever the method" {
    const t = std.testing;
    var o: [1]Permissions.Option = undefined;
    var g: GrantingPassword = .{ .perms = sourceAddressPerms("192.0.2.0/24", &o) };
    // Inside the block: accepted, and the option is handed on.
    {
        var cfg = g.config();
        cfg.remote_address = testAddr("192.0.2.10");
        var m: [1]Msg = undefined;
        var sink_buf: [1024]u8 = undefined;
        var sink: std.Io.Writer = .fixed(&sink_buf);
        const res = try serveCanned(&.{m[0].password("alice", "hunter2").bytes()}, &sink, cfg);
        try t.expectEqualStrings("192.0.2.0/24", res.permissions.criticalOption("source-address").?);
    }
    // Outside it, and with no address at all: a refusal named for it, and a
    // FAILURE on the wire (the right password notwithstanding).
    for ([_]?std.Io.net.IpAddress{ testAddr("198.51.100.1"), null }) |addr| {
        var why: AuthFailure = .peer_disconnected;
        var rec: RejectionRecorder = .{};
        var cfg = g.config();
        cfg.remote_address = addr;
        cfg.failure = &why;
        cfg.on_rejected = rec.handler();
        cfg.max_attempts = 1;
        var m: [1]Msg = undefined;
        var sink_buf: [1024]u8 = undefined;
        var sink: std.Io.Writer = .fixed(&sink_buf);
        try t.expectError(error.AuthenticationFailed, serveCanned(&.{m[0].password("alice", "hunter2").bytes()}, &sink, cfg));
        try t.expectEqual(AuthFailure.source_address_denied, why);
        try t.expectEqual(@as(usize, 1), rec.calls);
        var store: [4][512]u8 = undefined;
        const replies = try replyPayloads(sink.buffered(), &store);
        try t.expectEqual(@backingInt(messages.MessageType.SSH_MSG_USERAUTH_FAILURE), replies[0][0]);
    }
}

/// A publickey callback granting `perms` to the ed25519 key of seed 9.
const PkGrant = struct {
    blob: []const u8,
    perms: Permissions = .{},
    partial_next: ?*const AuthCallbacks = null,
    fn decide(ctx: *anyopaque, _: *const AuthRequest, _: []const u8, key_blob: []const u8) Decision {
        const self: *PkGrant = @ptrCast(@alignCast(ctx));
        if (!std.mem.eql(u8, key_blob, self.blob)) return .reject;
        if (self.partial_next) |n| return .{ .partial = n };
        return .{ .accept = self.perms };
    }
};

fn pkKey() AuthKey {
    return .{ .ed25519 = std.crypto.sign.Ed25519.KeyPair.generateDeterministic(@as([32]u8, @splat(9))) catch unreachable };
}

/// A signed `publickey` request for `key` over the canned session id
/// "session"; `sig_store` holds the signature.
fn signedPkRequest(m: *Msg, key: *const AuthKey, blob: []const u8, sig_store: []u8) ![]const u8 {
    var to_sign: [512]u8 = undefined;
    var w: std.Io.Writer = .fixed(&to_sign);
    try signedBlob(&w, "session", "alice", connection_service, "ssh-ed25519", blob);
    const sig = try key.sign(std.testing.allocator, w.buffered());
    defer std.testing.allocator.free(sig);
    @memcpy(sig_store[0..sig.len], sig);
    return m.request("alice", "publickey").byte(1).str("ssh-ed25519").str(blob).str(sig_store[0..sig.len]).bytes();
}

test "serveUserauth publickey: a grant the peer address cannot meet fails the query too, before the client signs" {
    const t = std.testing;
    const gpa = t.allocator;
    const key = pkKey();
    const blob = try key.publicBlob(gpa);
    defer gpa.free(blob);
    var o: [1]Permissions.Option = undefined;
    var grant: PkGrant = .{ .blob = blob, .perms = sourceAddressPerms("10.0.0.1", &o) };
    var why: AuthFailure = .peer_disconnected;
    var m: [1]Msg = undefined;
    var sink_buf: [1024]u8 = undefined;
    var sink: std.Io.Writer = .fixed(&sink_buf);
    try t.expectError(error.AuthenticationFailed, serveCanned(&.{
        m[0].request("alice", "publickey").byte(0).str("ssh-ed25519").str(blob).bytes(),
    }, &sink, .{
        .callbacks = .{ .publickey = .{ .ctx = &grant, .decideFn = PkGrant.decide } },
        .remote_address = testAddr("10.0.0.2"),
        .failure = &why,
        .max_attempts = 1,
        // A refused query is free by default; here it has to end the login.
        .max_free_pk_queries = 0,
    }));
    try t.expectEqual(AuthFailure.source_address_denied, why);
    var store: [4][512]u8 = undefined;
    const replies = try replyPayloads(sink.buffered(), &store);
    // FAILURE, not PK_OK.
    try t.expectEqual(@backingInt(messages.MessageType.SSH_MSG_USERAUTH_FAILURE), replies[0][0]);
}

const Verified = struct {
    calls: usize = 0,
    saw_granted: ?[]const u8 = null,
    verdict: enum { keep, replace, reject } = .keep,
    replacement: [1]Permissions.Option = .{.{ .name = "force-command", .value = "/bin/verified" }},

    fn decide(ctx: *anyopaque, req: *const AuthRequest, algorithm: []const u8, _: []const u8, granted: Permissions) Decision {
        const self: *Verified = @ptrCast(@alignCast(ctx));
        self.calls += 1;
        std.debug.assert(std.mem.eql(u8, req.user, "alice") and std.mem.eql(u8, algorithm, "ssh-ed25519"));
        self.saw_granted = granted.criticalOption("force-command");
        return switch (self.verdict) {
            .keep => .{ .accept = granted },
            .replace => .{ .accept = .{ .critical_options = &self.replacement } },
            .reject => .reject,
        };
    }
};

test "serveUserauth: publickey_verified decides after the signature verified, never for the query" {
    const t = std.testing;
    const gpa = t.allocator;
    const key = pkKey();
    const blob = try key.publicBlob(gpa);
    defer gpa.free(blob);
    var granted: [1]Permissions.Option = .{.{ .name = "force-command", .value = "/bin/first" }};
    var grant: PkGrant = .{ .blob = blob, .perms = .{ .critical_options = &granted } };
    var sig_store: [128]u8 = undefined;

    for ([_]@FieldType(Verified, "verdict"){ .keep, .replace, .reject }) |verdict| {
        var v: Verified = .{ .verdict = verdict };
        var why: AuthFailure = .peer_disconnected;
        var m: [2]Msg = undefined;
        const payloads = [_][]const u8{
            m[0].request("alice", "publickey").byte(0).str("ssh-ed25519").str(blob).bytes(),
            try signedPkRequest(&m[1], &key, blob, &sig_store),
        };
        var sink_buf: [2048]u8 = undefined;
        var sink: std.Io.Writer = .fixed(&sink_buf);
        const cfg: AuthConfig = .{
            .callbacks = .{ .publickey = .{ .ctx = &grant, .decideFn = PkGrant.decide } },
            .publickey_verified = .{ .ctx = &v, .decideFn = Verified.decide },
            .failure = &why,
            .max_attempts = 1,
        };
        const r = serveCanned(&payloads, &sink, cfg);
        // Called once: for the signed request, not for the query.
        try t.expectEqual(@as(usize, 1), v.calls);
        try t.expectEqualStrings("/bin/first", v.saw_granted.?);
        switch (verdict) {
            .keep => try t.expectEqualStrings("/bin/first", (try r).permissions.criticalOption("force-command").?),
            .replace => try t.expectEqualStrings("/bin/verified", (try r).permissions.criticalOption("force-command").?),
            .reject => {
                try t.expectError(error.AuthenticationFailed, r);
                try t.expectEqual(AuthFailure.unauthorized_key, why);
            },
        }
    }

    // A signature that does not verify never reaches it.
    {
        var v: Verified = .{};
        var m: [1]Msg = undefined;
        var bad_sig = sig_store;
        const req = try signedPkRequest(&m[0], &key, blob, &bad_sig);
        var tampered: [1024]u8 = undefined;
        @memcpy(tampered[0..req.len], req);
        tampered[req.len - 1] ^= 1;
        var sink_buf: [1024]u8 = undefined;
        var sink: std.Io.Writer = .fixed(&sink_buf);
        try t.expectError(error.AuthenticationFailed, serveCanned(&.{tampered[0..req.len]}, &sink, .{
            .callbacks = .{ .publickey = .{ .ctx = &grant, .decideFn = PkGrant.decide } },
            .publickey_verified = .{ .ctx = &v, .decideFn = Verified.decide },
            .max_attempts = 1,
        }));
        try t.expectEqual(@as(usize, 0), v.calls);
    }

    // With it set, the publickey callback may not answer partial (Go).
    {
        var v: Verified = .{};
        const next: AuthCallbacks = .{ .password = .{ .decideFn = struct {
            fn f(_: *anyopaque, _: *const AuthRequest, _: []const u8) Decision {
                return .reject;
            }
        }.f } };
        var partial: PkGrant = .{ .blob = blob, .partial_next = &next };
        var m: [1]Msg = undefined;
        var sink_buf: [1024]u8 = undefined;
        var sink: std.Io.Writer = .fixed(&sink_buf);
        try t.expectError(error.InvalidAuthConfig, serveCanned(&.{
            m[0].request("alice", "publickey").byte(0).str("ssh-ed25519").str(blob).bytes(),
        }, &sink, .{
            .callbacks = .{ .publickey = .{ .ctx = &partial, .decideFn = PkGrant.decide } },
            .publickey_verified = .{ .ctx = &v, .decideFn = Verified.decide },
        }));
    }
}

const BannerAndLog = struct {
    banner_calls: usize = 0,
    banner_user: [16]u8 = undefined,
    banner_user_len: usize = 0,
    pre_calls: usize = 0,
    pre_saw_port: u16 = 0,
    log: [8]struct { method: [24]u8, method_len: usize, outcome: AuthOutcome } = undefined,
    logged: usize = 0,

    fn banner(ctx: *anyopaque, req: *const AuthRequest) ?[]const u8 {
        const self: *BannerAndLog = @ptrCast(@alignCast(ctx));
        self.banner_calls += 1;
        @memcpy(self.banner_user[0..req.user.len], req.user);
        self.banner_user_len = req.user.len;
        return "per-connection banner";
    }
    fn onAuth(ctx: *anyopaque, _: *const AuthRequest, method: []const u8, outcome: AuthOutcome) void {
        const self: *BannerAndLog = @ptrCast(@alignCast(ctx));
        const e = &self.log[self.logged];
        @memcpy(e.method[0..method.len], method);
        e.method_len = method.len;
        e.outcome = outcome;
        self.logged += 1;
    }
    fn preAuth(ctx: *anyopaque, conn: *const PreAuthConn) void {
        const self: *BannerAndLog = @ptrCast(@alignCast(ctx));
        self.pre_calls += 1;
        self.pre_saw_port = conn.remote_address.?.getPort();
        conn.sendBanner("pre-auth banner") catch unreachable;
    }
    fn methodAt(self: *const BannerAndLog, i: usize) []const u8 {
        return self.log[i].method[0..self.log[i].method_len];
    }
};

test "serveUserauth: pre_auth, banner_callback and on_auth — Go's PreAuthConn, BannerCallback and AuthLogCallback" {
    const t = std.testing;
    const gpa = t.allocator;
    var hooks: BannerAndLog = .{};
    var two: TwoStep = .{};
    two.init();
    var cfg = two.config();
    cfg.pre_auth = .{ .ctx = &hooks, .onFn = BannerAndLog.preAuth };
    cfg.banner_callback = .{ .ctx = &hooks, .bannerFn = BannerAndLog.banner };
    cfg.on_auth = .{ .ctx = &hooks, .onFn = BannerAndLog.onAuth };
    cfg.remote_address = std.Io.net.IpAddress.parse("192.0.2.1", 40022) catch unreachable;
    // `none` (refused), an unknown method (refused), the password (partial),
    // a publickey query (no verdict: not logged), then two kbd rounds.
    const key = pkKey();
    const blob = try key.publicBlob(gpa);
    defer gpa.free(blob);
    var m: [7]Msg = undefined;
    var sink_buf: [4096]u8 = undefined;
    var sink: std.Io.Writer = .fixed(&sink_buf);
    // The publickey query is refused after the partial (the next step has
    // keyboard-interactive only), so it is a verdict and is logged.
    const res = try serveCanned(&.{
        m[0].request("alice", "none").bytes(),
        m[1].request("alice", "gssapi-with-mic").bytes(),
        m[2].password("alice", "hunter2").bytes(),
        m[3].request("alice", "publickey").byte(0).str("ssh-ed25519").str(blob).bytes(),
        m[4].kbd("alice").bytes(),
        m[5].infoResponse("111").bytes(),
        m[6].infoResponse("222").bytes(),
    }, &sink, cfg);
    try t.expectEqual(AuthMethod.keyboard_interactive, res.method);

    try t.expectEqual(@as(usize, 1), hooks.pre_calls);
    try t.expectEqual(@as(u16, 40022), hooks.pre_saw_port);
    try t.expectEqual(@as(usize, 1), hooks.banner_calls);
    try t.expectEqualStrings("alice", hooks.banner_user[0..hooks.banner_user_len]);
    try t.expectEqual(@as(usize, 5), hooks.logged);
    try t.expectEqualStrings("none", hooks.methodAt(0));
    try t.expectEqual(AuthOutcome{ .rejected = .no_acceptable_method }, hooks.log[0].outcome);
    try t.expectEqualStrings("gssapi-with-mic", hooks.methodAt(1));
    try t.expectEqualStrings("password", hooks.methodAt(2));
    try t.expectEqual(AuthOutcome.partial, hooks.log[2].outcome);
    try t.expectEqualStrings("publickey", hooks.methodAt(3));
    try t.expectEqual(AuthOutcome{ .rejected = .no_acceptable_method }, hooks.log[3].outcome);
    try t.expectEqualStrings("keyboard-interactive", hooks.methodAt(4));
    try t.expectEqual(AuthOutcome.accepted, hooks.log[4].outcome);

    // The wire: the pre-auth banner first, the callback's banner before the
    // first verdict.
    var store: [12][512]u8 = undefined;
    const replies = try replyPayloads(sink.buffered(), &store);
    try t.expectEqual(@backingInt(messages.MessageType.SSH_MSG_USERAUTH_BANNER), replies[0][0]);
    try t.expect(std.mem.indexOf(u8, replies[0], "pre-auth banner") != null);
    try t.expectEqual(@backingInt(messages.MessageType.SSH_MSG_USERAUTH_BANNER), replies[1][0]);
    try t.expect(std.mem.indexOf(u8, replies[1], "per-connection banner") != null);
    try t.expectEqual(@backingInt(messages.MessageType.SSH_MSG_USERAUTH_FAILURE), replies[2][0]);
}

test "serveUserauth: a successful publickey query is not logged; a static banner and a banner callback together are refused" {
    const t = std.testing;
    const gpa = t.allocator;
    const key = pkKey();
    const blob = try key.publicBlob(gpa);
    defer gpa.free(blob);
    var grant: PkGrant = .{ .blob = blob };
    var hooks: BannerAndLog = .{};
    var sig_store: [128]u8 = undefined;
    var m: [2]Msg = undefined;
    const payloads = [_][]const u8{
        m[0].request("alice", "publickey").byte(0).str("ssh-ed25519").str(blob).bytes(),
        try signedPkRequest(&m[1], &key, blob, &sig_store),
    };
    var sink_buf: [2048]u8 = undefined;
    var sink: std.Io.Writer = .fixed(&sink_buf);
    _ = try serveCanned(&payloads, &sink, .{
        .callbacks = .{ .publickey = .{ .ctx = &grant, .decideFn = PkGrant.decide } },
        .on_auth = .{ .ctx = &hooks, .onFn = BannerAndLog.onAuth },
    });
    try t.expectEqual(@as(usize, 1), hooks.logged);
    try t.expectEqual(AuthOutcome.accepted, hooks.log[0].outcome);

    try t.expectError(error.InvalidAuthConfig, serveCanned(&.{}, &sink, .{
        .callbacks = .{ .publickey = .{ .ctx = &grant, .decideFn = PkGrant.decide } },
        .banner = "static",
        .banner_callback = .{ .ctx = &hooks, .bannerFn = BannerAndLog.banner },
    }));
}

// ── hostbased (RFC 4252 §9) ────────────────────────────────────────────────

const HostPolicy = struct {
    host_blob: []const u8,
    calls: usize = 0,
    saw_host: [64]u8 = undefined,
    saw_host_len: usize = 0,

    fn check(ctx: *anyopaque, user: []const u8, hb: *const HostbasedRequest) bool {
        const self: *HostPolicy = @ptrCast(@alignCast(ctx));
        self.calls += 1;
        @memcpy(self.saw_host[0..hb.client_host.len], hb.client_host);
        self.saw_host_len = hb.client_host.len;
        return std.mem.eql(u8, user, "alice") and std.mem.eql(u8, hb.client_user, "alice") and
            std.mem.eql(u8, hb.client_host, "client.example") and std.mem.eql(u8, hb.key_blob, self.host_blob);
    }
};

/// A hostbased request from `client.example.` signed by `key` over
/// `session`; `store` holds the signature.
fn hostbasedRequest(m: *Msg, key: *const AuthKey, blob: []const u8, session: []const u8, store: []u8) ![]const u8 {
    var to_sign: [512]u8 = undefined;
    var w: std.Io.Writer = .fixed(&to_sign);
    try signedBlobHostbased(&w, session, "alice", connection_service, "ssh-ed25519", blob, "client.example.", "alice");
    const sig = try key.sign(std.testing.allocator, w.buffered());
    defer std.testing.allocator.free(sig);
    @memcpy(store[0..sig.len], sig);
    return m.request("alice", "hostbased").str("ssh-ed25519").str(blob).str("client.example.").str("alice").str(store[0..sig.len]).bytes();
}

test "serveUserauth hostbased: a host key's signature over the session logs the user in; the trailing dot is stripped for the hook" {
    const t = std.testing;
    const gpa = t.allocator;
    const host_key: AuthKey = .{ .ed25519 = try std.crypto.sign.Ed25519.KeyPair.generateDeterministic(@as([32]u8, @splat(0x48))) };
    const blob = try host_key.publicBlob(gpa);
    defer gpa.free(blob);
    var policy: HostPolicy = .{ .host_blob = blob };
    var sig_store: [128]u8 = undefined;
    var m: [2]Msg = undefined;
    var sink_buf: [1024]u8 = undefined;
    var sink: std.Io.Writer = .fixed(&sink_buf);
    const res = try serveCanned(&.{
        m[0].request("alice", "none").bytes(),
        try hostbasedRequest(&m[1], &host_key, blob, "session", &sig_store),
    }, &sink, .{ .hostbased = .{ .ctx = &policy, .checkFn = HostPolicy.check } });
    try t.expectEqual(AuthMethod.hostbased, res.method);
    try t.expectEqualStrings("client.example", policy.saw_host[0..policy.saw_host_len]);
    // The none probe's FAILURE lists hostbased.
    var store: [4][512]u8 = undefined;
    const replies = try replyPayloads(sink.buffered(), &store);
    const f = try parseFailure(replies[0]);
    try t.expect(f.allowed.contains(.hostbased) and f.allowed.count() == 1);
}

test "serveUserauth hostbased: another session's signature, an unknown host key, a mismatched algorithm are refused and named" {
    const t = std.testing;
    const gpa = t.allocator;
    const host_key: AuthKey = .{ .ed25519 = try std.crypto.sign.Ed25519.KeyPair.generateDeterministic(@as([32]u8, @splat(0x48))) };
    const blob = try host_key.publicBlob(gpa);
    defer gpa.free(blob);
    const Case = struct { session: []const u8, authorized: bool, algorithm: []const u8, want: AuthFailure };
    for ([_]Case{
        .{ .session = "other-session", .authorized = true, .algorithm = "ssh-ed25519", .want = .bad_signature },
        .{ .session = "session", .authorized = false, .algorithm = "ssh-ed25519", .want = .unauthorized_host },
        .{ .session = "session", .authorized = true, .algorithm = "rsa-sha2-256", .want = .algorithm_mismatch },
        .{ .session = "session", .authorized = true, .algorithm = "ssh-dss", .want = .unsupported_algorithm },
    }) |case| {
        var policy: HostPolicy = .{ .host_blob = if (case.authorized) blob else "another host's key" };
        var sig_store: [128]u8 = undefined;
        var m: [1]Msg = undefined;
        var req = try hostbasedRequest(&m[0], &host_key, blob, case.session, &sig_store);
        var alt: Msg = undefined;
        if (!std.mem.eql(u8, case.algorithm, "ssh-ed25519")) {
            var to_sign: [512]u8 = undefined;
            var w: std.Io.Writer = .fixed(&to_sign);
            try signedBlobHostbased(&w, "session", "alice", connection_service, "ssh-ed25519", blob, "client.example.", "alice");
            const sig = try host_key.sign(gpa, w.buffered());
            defer gpa.free(sig);
            @memcpy(sig_store[0..sig.len], sig);
            req = alt.request("alice", "hostbased").str(case.algorithm).str(blob).str("client.example.").str("alice").str(sig_store[0..sig.len]).bytes();
        }
        var why: AuthFailure = .peer_disconnected;
        var sink_buf: [1024]u8 = undefined;
        var sink: std.Io.Writer = .fixed(&sink_buf);
        try t.expectError(error.AuthenticationFailed, serveCanned(&.{req}, &sink, .{
            .hostbased = .{ .ctx = &policy, .checkFn = HostPolicy.check },
            .failure = &why,
            .max_attempts = 1,
        }));
        try t.expectEqual(case.want, why);
    }
    // Bounds: a client host name of max_host_len + 1 is NameTooLong.
    {
        var policy: HostPolicy = .{ .host_blob = blob };
        const long: [max_host_len + 1]u8 = @splat('h');
        var m: [1]Msg = undefined;
        var sink_buf: [1024]u8 = undefined;
        var sink: std.Io.Writer = .fixed(&sink_buf);
        try t.expectError(error.NameTooLong, serveCanned(&.{
            m[0].request("alice", "hostbased").str("ssh-ed25519").str(blob).str(&long).str("alice").str("sig").bytes(),
        }, &sink, .{ .hostbased = .{ .ctx = &policy, .checkFn = HostPolicy.check } }));
    }
    // A hostbased hook beside a callback is a configuration that cannot work.
    {
        var policy: HostPolicy = .{ .host_blob = blob };
        var sink_buf: [64]u8 = undefined;
        var sink: std.Io.Writer = .fixed(&sink_buf);
        try t.expectError(error.InvalidAuthConfig, serveCanned(&.{}, &sink, .{
            .hostbased = .{ .ctx = &policy, .checkFn = HostPolicy.check },
            .callbacks = .{ .password = .{ .decideFn = struct {
                fn f(_: *anyopaque, _: *const AuthRequest, _: []const u8) Decision {
                    return .reject;
                }
            }.f } },
        }));
    }
}

test "authenticateWith hostbased: the request carries the host key, names and a signature the server's encoder verifies" {
    const t = std.testing;
    const gpa = t.allocator;
    const host_key: AuthKey = .{ .ed25519 = try std.crypto.sign.Ed25519.KeyPair.generateDeterministic(@as([32]u8, @splat(0x48))) };
    const blob = try host_key.publicBlob(gpa);
    defer gpa.free(blob);
    var m: [2]Msg = undefined;
    var sink_buf: [4096]u8 = undefined;
    var sink: std.Io.Writer = .fixed(&sink_buf);
    var progress: AuthProgress = .{};
    try clientCanned(&.{
        m[0].failure("hostbased", false).bytes(),
        m[1].begin(@backingInt(messages.MessageType.SSH_MSG_USERAUTH_SUCCESS)).bytes(),
    }, &sink, &.{.{ .hostbased = .{ .key = &host_key, .client_host = "client.example.", .client_user = "bob" } }}, &progress);
    try t.expectEqual(@as(?AuthMethod, .hostbased), progress.succeeded);

    var store: [4][512]u8 = undefined;
    const reqs = try replyPayloads(sink.buffered(), &store);
    try t.expectEqual(@as(usize, 2), reqs.len);
    var c = Cursor{ .b = reqs[1][1..] };
    try t.expectEqualStrings("alice", try c.string());
    try t.expectEqualStrings(connection_service, try c.string());
    try t.expectEqualStrings("hostbased", try c.string());
    try t.expectEqualStrings("ssh-ed25519", try c.string());
    try t.expectEqualSlices(u8, blob, try c.string());
    try t.expectEqualStrings("client.example.", try c.string());
    try t.expectEqualStrings("bob", try c.string());
    const sig = try c.string();
    try t.expect(c.atEnd());
    var w_buf: [512]u8 = undefined;
    var w: std.Io.Writer = .fixed(&w_buf);
    try signedBlobHostbased(&w, "session", "alice", connection_service, "ssh-ed25519", blob, "client.example.", "bob");
    try transport.verifySignature("ssh-ed25519", blob, sig, w.buffered());
    // A server answering PK_OK to a hostbased request is a protocol error.
    var m2: [2]Msg = undefined;
    var sink2_buf: [4096]u8 = undefined;
    var sink2: std.Io.Writer = .fixed(&sink2_buf);
    try t.expectError(error.ProtocolError, clientCanned(&.{
        m2[0].failure("hostbased", false).bytes(),
        m2[1].begin(@backingInt(messages.MessageType.SSH_MSG_USERAUTH_PK_OK)).str("").str("").bytes(),
    }, &sink2, &.{.{ .hostbased = .{ .key = &host_key, .client_host = "h", .client_user = "bob" } }}, &progress));
}

test "signedBlobHostbased: exact RFC 4252 §9 field order" {
    const t = std.testing;
    var buf: [256]u8 = undefined;
    var w: std.Io.Writer = .fixed(&buf);
    try signedBlobHostbased(&w, "SID", "alice", connection_service, "ssh-ed25519", "KEY", "host.", "bob");
    var c = Cursor{ .b = w.buffered() };
    try t.expectEqualStrings("SID", try c.string());
    try t.expectEqual(@as(u8, 50), try c.byte());
    try t.expectEqualStrings("alice", try c.string());
    try t.expectEqualStrings("ssh-connection", try c.string());
    try t.expectEqualStrings("hostbased", try c.string());
    try t.expectEqualStrings("ssh-ed25519", try c.string());
    try t.expectEqualStrings("KEY", try c.string());
    try t.expectEqualStrings("host.", try c.string());
    try t.expectEqualStrings("bob", try c.string());
    try t.expect(c.atEnd());
}

// ── the §8 password change, client side ─────────────────────────────────────

const NewPassword = struct {
    answers: []const []const u8,
    calls: usize = 0,
    prompt: [64]u8 = undefined,
    prompt_len: usize = 0,

    fn new(ctx: *anyopaque, user: []const u8, prompt: []const u8, _: []const u8, buf: []u8) ?usize {
        const self: *NewPassword = @ptrCast(@alignCast(ctx));
        std.debug.assert(std.mem.eql(u8, user, "alice"));
        @memcpy(self.prompt[0..prompt.len], prompt);
        self.prompt_len = prompt.len;
        if (self.calls == self.answers.len) return null;
        const a = self.answers[self.calls];
        self.calls += 1;
        @memcpy(buf[0..a.len], a);
        return a.len;
    }
};

fn changeReq(m: *Msg, prompt: []const u8) []const u8 {
    return m.begin(@backingInt(messages.MessageType.SSH_MSG_USERAUTH_PK_OK)).str(prompt).str("").bytes();
}

const PwReq = struct { change: bool, old: []const u8, new: []const u8 };

/// The `password` requests in `wire`: (change flag, old, new).
fn passwordRequests(wire: []const u8, store: [][512]u8, out: []PwReq) !usize {
    const payloads = try replyPayloads(wire, store);
    var n: usize = 0;
    for (payloads) |p| {
        var c = Cursor{ .b = p[1..] };
        _ = try c.string();
        _ = try c.string();
        if (!std.mem.eql(u8, try c.string(), "password")) continue;
        const change = try c.boolean();
        const old = try c.string();
        out[n] = .{ .change = change, .old = old, .new = if (change) try c.string() else "" };
        try std.testing.expect(c.atEnd());
        n += 1;
    }
    return n;
}

test "authenticateWith password: a change request is answered with the old and the new password; a refused new one is asked again" {
    const t = std.testing;
    var np: NewPassword = .{ .answers = &.{ "weak", "Str0ng-enough" } };
    var m: [4]Msg = undefined;
    var sink_buf: [4096]u8 = undefined;
    var sink: std.Io.Writer = .fixed(&sink_buf);
    var progress: AuthProgress = .{};
    var wire: [16 * 1024]u8 = undefined;
    const framed = try framePackets(&wire, &.{
        m[0].failure("password", false).bytes(),
        changeReq(&m[1], "Password expired, choose a new one"),
        changeReq(&m[2], "Too weak"),
        m[3].begin(@backingInt(messages.MessageType.SSH_MSG_USERAUTH_SUCCESS)).bytes(),
    });
    var r: std.Io.Reader = .fixed(framed);
    var tr = transport.Transport.init(&r, &sink);
    tr.session_id = transport.SessionId.from("session");
    try authenticateWith(&tr, t.allocator, "alice", &.{.{ .password = "old-pw" }}, .{
        .request_service = false,
        .progress = &progress,
        .password_change = .{ .ctx = &np, .newFn = NewPassword.new },
    });
    try t.expectEqual(@as(?AuthMethod, .password), progress.succeeded);
    try t.expectEqual(@as(usize, 2), np.calls);
    try t.expectEqualStrings("Too weak", np.prompt[0..np.prompt_len]);

    var store: [8][512]u8 = undefined;
    var reqs: [4]PwReq = undefined;
    const n = try passwordRequests(sink.buffered(), &store, &reqs);
    try t.expectEqual(@as(usize, 3), n);
    try t.expect(!reqs[0].change);
    try t.expectEqualStrings("old-pw", reqs[0].old);
    try t.expect(reqs[1].change);
    try t.expectEqualStrings("old-pw", reqs[1].old);
    try t.expectEqualStrings("weak", reqs[1].new);
    try t.expect(reqs[2].change);
    try t.expectEqualStrings("Str0ng-enough", reqs[2].new);
}

test "authenticatePassword: without a changer a change request stays UnsupportedAuthMethod; a changer that gives up sends nothing; the change loop is bounded" {
    const t = std.testing;
    // No changer: today's behaviour.
    {
        var m: [1]Msg = undefined;
        var wire: [4096]u8 = undefined;
        const framed = try framePackets(&wire, &.{changeReq(&m[0], "expired")});
        var r: std.Io.Reader = .fixed(framed);
        var sink_buf: [2048]u8 = undefined;
        var sink: std.Io.Writer = .fixed(&sink_buf);
        var tr = transport.Transport.init(&r, &sink);
        tr.session_id = transport.SessionId.from("session");
        try t.expectError(error.UnsupportedAuthMethod, authenticatePassword(&tr, t.allocator, "alice", "pw", .{}));
    }
    // A changer that gives up: declined, so AuthenticationFailed, and only
    // the first request on the wire.
    {
        var np: NewPassword = .{ .answers = &.{} };
        var m: [1]Msg = undefined;
        var wire: [4096]u8 = undefined;
        const framed = try framePackets(&wire, &.{changeReq(&m[0], "expired")});
        var r: std.Io.Reader = .fixed(framed);
        var sink_buf: [2048]u8 = undefined;
        var sink: std.Io.Writer = .fixed(&sink_buf);
        var tr = transport.Transport.init(&r, &sink);
        tr.session_id = transport.SessionId.from("session");
        try t.expectError(error.AuthenticationFailed, authenticatePassword(&tr, t.allocator, "alice", "pw", .{
            .password_change = .{ .ctx = &np, .newFn = NewPassword.new },
        }));
        var store: [4][512]u8 = undefined;
        try t.expectEqual(@as(usize, 1), (try replyPayloads(sink.buffered(), &store)).len);
    }
    // max_password_changes CHANGEREQs are answered, the next one ends it.
    {
        const many: [max_password_changes + 1][]const u8 = @splat("again");
        var np: NewPassword = .{ .answers = &many };
        var m: [max_password_changes + 1]Msg = undefined;
        var payloads: [max_password_changes + 1][]const u8 = undefined;
        for (&payloads, &m) |*p, *mm| p.* = changeReq(mm, "no");
        var wire: [16 * 1024]u8 = undefined;
        const framed = try framePackets(&wire, &payloads);
        var r: std.Io.Reader = .fixed(framed);
        var sink_buf: [8192]u8 = undefined;
        var sink: std.Io.Writer = .fixed(&sink_buf);
        var tr = transport.Transport.init(&r, &sink);
        tr.session_id = transport.SessionId.from("session");
        try t.expectError(error.ProtocolError, authenticatePassword(&tr, t.allocator, "alice", "pw", .{
            .password_change = .{ .ctx = &np, .newFn = NewPassword.new },
        }));
        try t.expectEqual(@as(usize, max_password_changes), np.calls);
    }
}

// ── delta mutation audit 2026-11-27 (since 2026-11-18): tests for what survived ──

/// A plaintext binary packet (RFC 4253 §6) carrying `payload` of any size.
/// `transport.writePacket` refuses more than `max_write_payload`; a peer
/// need not be so polite.
fn rawPlainPacket(gpa: std.mem.Allocator, payload: []const u8) ![]u8 {
    var pad: usize = 4;
    while ((4 + 1 + payload.len + pad) % 8 != 0) pad += 1;
    const out = try gpa.alloc(u8, 4 + 1 + payload.len + pad);
    std.mem.writeInt(u32, out[0..4], @intCast(1 + payload.len + pad), .big);
    out[4] = @intCast(pad);
    @memcpy(out[5..][0..payload.len], payload);
    @memset(out[5 + payload.len ..], 0);
    return out;
}

/// A `PasswordChanger` that answers `answer`, claims another length, or gives up.
const ChangeTo = struct {
    answer: []const u8 = "",
    claim: ?usize = null, // returned instead of `answer.len`, nothing written
    give_up: bool = false,
    calls: usize = 0,

    fn new(ctx: *anyopaque, _: []const u8, _: []const u8, _: []const u8, buf: []u8) ?usize {
        const self: *ChangeTo = @ptrCast(@alignCast(ctx));
        self.calls += 1;
        if (self.give_up) return null;
        if (self.claim) |c| return c;
        @memcpy(buf[0..self.answer.len], self.answer);
        return self.answer.len;
    }
};

const PromptOld = struct {
    calls: usize = 0,
    fn prompt(ctx: *anyopaque, _: []const u8, buf: []u8) ?usize {
        const self: *PromptOld = @ptrCast(@alignCast(ctx));
        self.calls += 1;
        @memcpy(buf[0..3], "old");
        return 3;
    }
};

test "mutation 2026-11-27: password change — a prompt of max_banner_len is taken, one byte more is refused" {
    const t = std.testing;
    const gpa = t.allocator;
    const Case = struct { prompt: usize, ok: bool };
    for ([_]Case{ .{ .prompt = max_banner_len, .ok = true }, .{ .prompt = max_banner_len + 1, .ok = false } }) |c| {
        const prompt = try gpa.alloc(u8, c.prompt);
        defer gpa.free(prompt);
        @memset(prompt, 'p');
        const payload = try gpa.alloc(u8, c.prompt + 16);
        defer gpa.free(payload);
        var pw: std.Io.Writer = .fixed(payload);
        try pw.writeByte(@backingInt(messages.MessageType.SSH_MSG_USERAUTH_PK_OK));
        try messages.writeString(&pw, prompt);
        try messages.writeString(&pw, "");
        const req_pkt = try rawPlainPacket(gpa, pw.buffered());
        defer gpa.free(req_pkt);
        var ok_buf: [64]u8 = undefined;
        var m: [1]Msg = undefined;
        const ok_pkt = try framePackets(&ok_buf, &.{m[0].begin(@backingInt(messages.MessageType.SSH_MSG_USERAUTH_SUCCESS)).bytes()});
        const wire = try std.mem.concat(gpa, u8, &.{ req_pkt, ok_pkt });
        defer gpa.free(wire);
        var r: std.Io.Reader = .fixed(wire);
        var sink_buf: [2048]u8 = undefined;
        var sink: std.Io.Writer = .fixed(&sink_buf);
        var tr = transport.Transport.init(&r, &sink);
        tr.session_id = transport.SessionId.from("session");
        var ch: ChangeTo = .{ .answer = "new" };
        const res = authenticatePassword(&tr, gpa, "alice", "pw", .{ .password_change = .{ .ctx = &ch, .newFn = ChangeTo.new } });
        if (c.ok) {
            try res;
            try t.expectEqual(@as(usize, 1), ch.calls);
        } else {
            try t.expectError(error.NameTooLong, res);
            try t.expectEqual(@as(usize, 0), ch.calls);
        }
    }
}

test "mutation 2026-11-27: password change — an answer longer than the buffer is refused; a 1000-byte new password goes out whole" {
    const t = std.testing;
    const gpa = t.allocator;
    // The changer claims more bytes than `max_password_len`.
    {
        var m: [1]Msg = undefined;
        var wire: [1024]u8 = undefined;
        const framed = try framePackets(&wire, &.{changeReq(&m[0], "expired")});
        var r: std.Io.Reader = .fixed(framed);
        var sink_buf: [2048]u8 = undefined;
        var sink: std.Io.Writer = .fixed(&sink_buf);
        var tr = transport.Transport.init(&r, &sink);
        tr.session_id = transport.SessionId.from("session");
        var ch: ChangeTo = .{ .claim = max_password_len + 1 };
        try t.expectError(error.NameTooLong, authenticatePassword(&tr, gpa, "alice", "pw", .{
            .password_change = .{ .ctx = &ch, .newFn = ChangeTo.new },
        }));
    }
    // The request buffer holds the new password too, however long.
    {
        const long: [1000]u8 = @splat('N');
        var m: [2]Msg = undefined;
        var wire: [1024]u8 = undefined;
        const framed = try framePackets(&wire, &.{
            changeReq(&m[0], "expired"),
            m[1].begin(@backingInt(messages.MessageType.SSH_MSG_USERAUTH_SUCCESS)).bytes(),
        });
        var r: std.Io.Reader = .fixed(framed);
        var sink_buf: [4096]u8 = undefined;
        var sink: std.Io.Writer = .fixed(&sink_buf);
        var tr = transport.Transport.init(&r, &sink);
        tr.session_id = transport.SessionId.from("session");
        var ch: ChangeTo = .{ .answer = &long };
        try authenticatePassword(&tr, gpa, "alice", "pw", .{ .password_change = .{ .ctx = &ch, .newFn = ChangeTo.new } });
        var rr: std.Io.Reader = .fixed(sink.buffered());
        var cipher: transport.CipherState = .plaintext;
        var big: [4096]u8 = undefined;
        _ = try transport.readPacket(&rr, &cipher, &big);
        const second = try transport.readPacket(&rr, &cipher, &big);
        var c = Cursor{ .b = second.payload[1..] };
        _ = try c.string();
        _ = try c.string();
        _ = try c.string();
        try t.expect(try c.boolean());
        try t.expectEqualStrings("pw", try c.string());
        try t.expectEqualSlices(u8, &long, try c.string());
        try t.expect(c.atEnd());
    }
}

test "mutation 2026-11-27: password change — a password_prompt method answers a change request; a changer that gives up is final under retryable" {
    const t = std.testing;
    const gpa = t.allocator;
    var po: PromptOld = .{};
    const prompt_method: ClientMethod = .{ .password_prompt = .{ .ctx = &po, .promptFn = PromptOld.prompt } };
    {
        var ch: ChangeTo = .{ .answer = "fresh" };
        var m: [3]Msg = undefined;
        var sink_buf: [4096]u8 = undefined;
        var sink: std.Io.Writer = .fixed(&sink_buf);
        var progress: AuthProgress = .{};
        var wire: [4096]u8 = undefined;
        const framed = try framePackets(&wire, &.{
            m[0].failure("password", false).bytes(),
            changeReq(&m[1], "expired"),
            m[2].begin(@backingInt(messages.MessageType.SSH_MSG_USERAUTH_SUCCESS)).bytes(),
        });
        var r: std.Io.Reader = .fixed(framed);
        var tr = transport.Transport.init(&r, &sink);
        tr.session_id = transport.SessionId.from("session");
        try authenticateWith(&tr, gpa, "alice", &.{prompt_method}, .{
            .request_service = false,
            .progress = &progress,
            .password_change = .{ .ctx = &ch, .newFn = ChangeTo.new },
        });
        try t.expectEqual(@as(?AuthMethod, .password), progress.succeeded);
        try t.expectEqual(@as(usize, 1), ch.calls);
        var store: [8][512]u8 = undefined;
        var reqs: [4]PwReq = undefined;
        try t.expectEqual(@as(usize, 2), try passwordRequests(sink.buffered(), &store, &reqs));
        try t.expect(reqs[1].change);
        try t.expectEqualStrings("old", reqs[1].old);
        try t.expectEqualStrings("fresh", reqs[1].new);
    }
    // The changer says no: the method is declined, which `retryable` does not retry.
    {
        po.calls = 0;
        var ch: ChangeTo = .{ .give_up = true };
        var m: [2]Msg = undefined;
        var sink_buf: [4096]u8 = undefined;
        var sink: std.Io.Writer = .fixed(&sink_buf);
        var wire: [4096]u8 = undefined;
        const framed = try framePackets(&wire, &.{ m[0].failure("password", false).bytes(), changeReq(&m[1], "expired") });
        var r: std.Io.Reader = .fixed(framed);
        var tr = transport.Transport.init(&r, &sink);
        tr.session_id = transport.SessionId.from("session");
        try t.expectError(error.AuthenticationFailed, authenticateWith(&tr, gpa, "alice", &.{.{ .retryable = .{ .method = &prompt_method, .max_tries = 3 } }}, .{
            .request_service = false,
            .password_change = .{ .ctx = &ch, .newFn = ChangeTo.new },
        }));
        try t.expectEqual(@as(usize, 1), po.calls);
        try t.expectEqual(@as(usize, 1), ch.calls);
    }
}

test "mutation 2026-11-27: authenticateWith hostbased — names of max length go out, one byte more is NameTooLong" {
    const t = std.testing;
    const host_key: AuthKey = .{ .ed25519 = try std.crypto.sign.Ed25519.KeyPair.generateDeterministic(@as([32]u8, @splat(0x48))) };
    const long: [max_host_len + 1]u8 = @splat('h');
    const longu: [max_user_len + 1]u8 = @splat('u');
    const Case = struct { host: usize, user: usize, too_long: bool };
    for ([_]Case{
        .{ .host = max_host_len, .user = 4, .too_long = false },
        .{ .host = max_host_len + 1, .user = 4, .too_long = true },
        .{ .host = 4, .user = max_user_len, .too_long = false },
        .{ .host = 4, .user = max_user_len + 1, .too_long = true },
    }) |c| {
        var m: [2]Msg = undefined;
        var sink_buf: [4096]u8 = undefined;
        var sink: std.Io.Writer = .fixed(&sink_buf);
        var progress: AuthProgress = .{};
        const res = clientCanned(&.{
            m[0].failure("hostbased", false).bytes(),
            m[1].begin(@backingInt(messages.MessageType.SSH_MSG_USERAUTH_SUCCESS)).bytes(),
        }, &sink, &.{.{ .hostbased = .{ .key = &host_key, .client_host = long[0..c.host], .client_user = longu[0..c.user] } }}, &progress);
        if (c.too_long) {
            try t.expectError(error.NameTooLong, res);
        } else {
            try res;
            try t.expectEqual(@as(?AuthMethod, .hostbased), progress.succeeded);
        }
    }
}

test "mutation 2026-11-27: authenticateWith hostbased — an rsa host key signs with the variant server-sig-algs names; the banner handler hears a banner" {
    const t = std.testing;
    const gpa = t.allocator;
    var key: AuthKey = undefined;
    try AuthKey.fromOpenSSH(&key, @import("hostkey_vectors.zig").rsa_key, null); // pinned to rsa-sha2-256
    var algs: transport.ServerSigAlgs = .{};
    for (transport.public_key_algorithms, &algs.accepted) |name, *ok| ok.* = std.mem.eql(u8, name, "rsa-sha2-512");
    const Hear = struct {
        calls: usize = 0,
        fn show(ctx: *anyopaque, message: []const u8, _: []const u8) void {
            const self: *@This() = @ptrCast(@alignCast(ctx));
            self.calls += 1;
            std.testing.expectEqualStrings("welcome", message) catch @panic("banner text");
        }
    };
    var hear: Hear = .{};
    var m: [3]Msg = undefined;
    var wire: [2048]u8 = undefined;
    const framed = try framePackets(&wire, &.{
        m[0].failure("hostbased", false).bytes(),
        m[1].begin(@backingInt(messages.MessageType.SSH_MSG_USERAUTH_BANNER)).str("welcome").str("").bytes(),
        m[2].begin(@backingInt(messages.MessageType.SSH_MSG_USERAUTH_SUCCESS)).bytes(),
    });
    var r: std.Io.Reader = .fixed(framed);
    var sink_buf: [8192]u8 = undefined;
    var sink: std.Io.Writer = .fixed(&sink_buf);
    var tr = transport.Transport.init(&r, &sink);
    tr.session_id = transport.SessionId.from("session");
    tr.server_sig_algs = algs;
    try authenticateWith(&tr, gpa, "alice", &.{.{ .hostbased = .{ .key = &key, .client_host = "client.example", .client_user = "alice" } }}, .{
        .request_service = false,
        .banner = .{ .ctx = &hear, .showFn = Hear.show },
    });
    try t.expectEqual(@as(usize, 1), hear.calls);
    var rr: std.Io.Reader = .fixed(sink.buffered());
    var cipher: transport.CipherState = .plaintext;
    var big: [4096]u8 = undefined;
    _ = try transport.readPacket(&rr, &cipher, &big);
    const second = try transport.readPacket(&rr, &cipher, &big);
    var c = Cursor{ .b = second.payload[1..] };
    _ = try c.string();
    _ = try c.string();
    try t.expectEqualStrings("hostbased", try c.string());
    try t.expectEqualStrings("rsa-sha2-512", try c.string());
}

const AddrSeer = struct {
    pre_sid: [16]u8 = undefined,
    pre_sid_len: usize = 0,
    pre_local: ?u16 = null,
    pre_remote: ?u16 = null,
    req_local: ?u16 = null,
    req_remote: ?u16 = null,
    banner_text: ?[]const u8 = null,

    fn pre(ctx: *anyopaque, conn: *const PreAuthConn) void {
        const self: *AddrSeer = @ptrCast(@alignCast(ctx));
        @memcpy(self.pre_sid[0..conn.session_id.len], conn.session_id);
        self.pre_sid_len = conn.session_id.len;
        self.pre_local = if (conn.local_address) |a| a.getPort() else null;
        self.pre_remote = if (conn.remote_address) |a| a.getPort() else null;
    }
    fn banner(ctx: *anyopaque, req: *const AuthRequest) ?[]const u8 {
        const self: *AddrSeer = @ptrCast(@alignCast(ctx));
        self.req_local = if (req.local_address) |a| a.getPort() else null;
        self.req_remote = if (req.remote_address) |a| a.getPort() else null;
        return self.banner_text;
    }
};

test "mutation 2026-11-27: serveUserauth — pre_auth sees the session id and both addresses, the banner callback the request's; an empty banner sends nothing" {
    const t = std.testing;
    var seer: AddrSeer = .{ .banner_text = "" };
    var accepting: PasswordPolicy = .{ .accepts = "hunter2" };
    var m: [1]Msg = undefined;
    var sink_buf: [1024]u8 = undefined;
    var sink: std.Io.Writer = .fixed(&sink_buf);
    const res = try serveCanned(&.{m[0].password("alice", "hunter2").bytes()}, &sink, .{
        .password = accepting.hook(),
        .pre_auth = .{ .ctx = &seer, .onFn = AddrSeer.pre },
        .banner_callback = .{ .ctx = &seer, .bannerFn = AddrSeer.banner },
        .remote_address = std.Io.net.IpAddress.parse("192.0.2.1", 40022) catch unreachable,
        .local_address = std.Io.net.IpAddress.parse("198.51.100.2", 22) catch unreachable,
    });
    try t.expectEqual(AuthMethod.password, res.method);
    try t.expectEqualStrings("session", seer.pre_sid[0..seer.pre_sid_len]);
    try t.expectEqual(@as(?u16, 22), seer.pre_local);
    try t.expectEqual(@as(?u16, 40022), seer.pre_remote);
    try t.expectEqual(@as(?u16, 22), seer.req_local);
    try t.expectEqual(@as(?u16, 40022), seer.req_remote);
    // The callback's "" sent no banner: the one packet out is the SUCCESS.
    var store: [4][512]u8 = undefined;
    const replies = try replyPayloads(sink.buffered(), &store);
    try t.expectEqual(@as(usize, 1), replies.len);
    try t.expectEqual(@backingInt(messages.MessageType.SSH_MSG_USERAUTH_SUCCESS), replies[0][0]);
}

test "mutation 2026-11-27: serveUserauth — an abandoned keyboard-interactive dialogue is logged as wrong_answers; a hostbased callback beside a password hook is refused" {
    const t = std.testing;
    var accepting: PasswordPolicy = .{ .accepts = "hunter2" };
    var hooks: BannerAndLog = .{};
    var m: [2]Msg = undefined;
    var sink_buf: [4096]u8 = undefined;
    var sink: std.Io.Writer = .fixed(&sink_buf);
    const res = try serveCanned(&.{
        m[0].kbd("alice").bytes(),
        m[1].password("alice", "hunter2").bytes(),
    }, &sink, .{
        .password = accepting.hook(),
        .keyboard_interactive = .{ .prompts = &.{.{ .text = "Code: ", .echo = true }}, .checkFn = struct {
            fn f(_: *anyopaque, _: []const u8, _: []const []const u8) bool {
                return true;
            }
        }.f },
        .on_auth = .{ .ctx = &hooks, .onFn = BannerAndLog.onAuth },
    });
    try t.expectEqual(AuthMethod.password, res.method);
    try t.expectEqual(@as(usize, 2), hooks.logged);
    try t.expectEqualStrings("keyboard-interactive", hooks.methodAt(0));
    try t.expectEqual(AuthOutcome{ .rejected = .wrong_answers }, hooks.log[0].outcome);
    try t.expectEqual(AuthOutcome.accepted, hooks.log[1].outcome);

    var sink2_buf: [64]u8 = undefined;
    var sink2: std.Io.Writer = .fixed(&sink2_buf);
    try t.expectError(error.InvalidAuthConfig, serveCanned(&.{}, &sink2, .{
        .password = accepting.hook(),
        .callbacks = .{ .hostbased = .{ .decideFn = struct {
            fn f(_: *anyopaque, _: *const AuthRequest, _: *const HostbasedRequest) Decision {
                return .reject;
            }
        }.f } },
    }));
}

/// A hostbased request for alice, every field as given (a peer need not be well formed).
fn hbRequestInto(buf: []u8, algorithm: []const u8, blob: []const u8, host: []const u8, client_user: []const u8, sig: []const u8) ![]const u8 {
    var w: std.Io.Writer = .fixed(buf);
    try w.writeByte(@backingInt(messages.MessageType.SSH_MSG_USERAUTH_REQUEST));
    try messages.writeString(&w, "alice");
    try messages.writeString(&w, connection_service);
    try messages.writeString(&w, "hostbased");
    try messages.writeString(&w, algorithm);
    try messages.writeString(&w, blob);
    try messages.writeString(&w, host);
    try messages.writeString(&w, client_user);
    try messages.writeString(&w, sig);
    return w.buffered();
}

/// A hostbased hook that records what it was asked and answers `accept`.
const HostSeer = struct {
    accept: bool,
    calls: usize = 0,
    user: [32]u8 = undefined,
    user_len: usize = 0,
    client_user: [32]u8 = undefined,
    client_user_len: usize = 0,
    algorithm: [32]u8 = undefined,
    algorithm_len: usize = 0,
    host: [64]u8 = undefined,
    host_len: usize = 0,

    fn check(ctx: *anyopaque, user: []const u8, hb: *const HostbasedRequest) bool {
        const self: *HostSeer = @ptrCast(@alignCast(ctx));
        self.calls += 1;
        self.user_len = @min(user.len, self.user.len);
        @memcpy(self.user[0..self.user_len], user[0..self.user_len]);
        self.client_user_len = @min(hb.client_user.len, self.client_user.len);
        @memcpy(self.client_user[0..self.client_user_len], hb.client_user[0..self.client_user_len]);
        self.algorithm_len = @min(hb.algorithm.len, self.algorithm.len);
        @memcpy(self.algorithm[0..self.algorithm_len], hb.algorithm[0..self.algorithm_len]);
        self.host_len = @min(hb.client_host.len, self.host.len);
        @memcpy(self.host[0..self.host_len], hb.client_host[0..self.host_len]);
        return self.accept;
    }
};

test "mutation 2026-11-27: serveUserauth hostbased — key blob, signature and name length bounds" {
    const t = std.testing;
    const S = struct {
        var buf: [16384]u8 = undefined;
        var sink_buf: [16384]u8 = undefined;
        var blob: [max_key_blob_len + 1]u8 = undefined;
        var sig: [max_signature_len + 1]u8 = undefined;
        var name: [max_host_len + 1]u8 = undefined;
    };
    @memset(&S.name, 'n');
    const Case = struct { blob: usize = 51, sig: usize = 4, host: usize = 4, user: usize = 4, too_long: bool };
    for ([_]Case{
        .{ .blob = max_key_blob_len, .too_long = false },
        .{ .blob = max_key_blob_len + 1, .too_long = true },
        .{ .sig = max_signature_len, .too_long = false },
        .{ .sig = max_signature_len + 1, .too_long = true },
        .{ .host = max_host_len, .too_long = false },
        .{ .host = max_host_len + 1, .too_long = true },
        .{ .user = max_user_len, .too_long = false },
        .{ .user = max_user_len + 1, .too_long = true },
    }) |c| {
        @memset(&S.blob, 0);
        var kw: std.Io.Writer = .fixed(&S.blob);
        try messages.writeString(&kw, "ssh-ed25519");
        try messages.writeString(&kw, &@as([32]u8, @splat(9)));
        @memset(&S.sig, 0);
        const req = try hbRequestInto(&S.buf, "ssh-ed25519", S.blob[0..c.blob], S.name[0..c.host], S.name[0..c.user], S.sig[0..c.sig]);
        var seer: HostSeer = .{ .accept = false };
        var sink: std.Io.Writer = .fixed(&S.sink_buf);
        const res = serveCanned(&.{req}, &sink, .{ .hostbased = .{ .ctx = &seer, .checkFn = HostSeer.check } });
        // In bounds: the hook refuses, a FAILURE goes out and the canned client has nothing more.
        if (c.too_long) try t.expectError(error.NameTooLong, res) else try t.expectError(error.EndOfStream, res);
    }
}

test "mutation 2026-11-27: serveUserauth hostbased — each malformed request is refused for its own reason; a refused host is not verified" {
    const t = std.testing;
    const gpa = t.allocator;
    const host_key: AuthKey = .{ .ed25519 = try std.crypto.sign.Ed25519.KeyPair.generateDeterministic(@as([32]u8, @splat(0x48))) };
    const blob = try host_key.publicBlob(gpa);
    defer gpa.free(blob);
    var other_sig: [64]u8 = undefined;
    var ow: std.Io.Writer = .fixed(&other_sig);
    try messages.writeString(&ow, "rsa-sha2-256");
    try messages.writeString(&ow, "x");
    var fake_rsa: [16]u8 = undefined;
    var fw: std.Io.Writer = .fixed(&fake_rsa);
    try messages.writeString(&fw, "ssh-rsa");
    const Case = struct { blob: []const u8, sig: []const u8, accept: bool, want: AuthFailure };
    for ([_]Case{
        // a blob too short to name its type
        .{ .blob = "", .sig = "", .accept = true, .want = .algorithm_mismatch },
        // a blob of another type than the algorithm names
        .{ .blob = fw.buffered(), .sig = "", .accept = true, .want = .algorithm_mismatch },
        // a signature too short to name its algorithm
        .{ .blob = blob, .sig = "", .accept = true, .want = .bad_signature },
        // a signature naming another algorithm than the request
        .{ .blob = blob, .sig = ow.buffered(), .accept = true, .want = .algorithm_mismatch },
        // a refused host is refused as such, whatever its signature
        .{ .blob = blob, .sig = "", .accept = false, .want = .unauthorized_host },
    }) |c| {
        var seer: HostSeer = .{ .accept = c.accept };
        var buf: [1024]u8 = undefined;
        const req = try hbRequestInto(&buf, "ssh-ed25519", c.blob, "client.example", "alice", c.sig);
        var why: AuthFailure = .peer_disconnected;
        var sink_buf: [1024]u8 = undefined;
        var sink: std.Io.Writer = .fixed(&sink_buf);
        try t.expectError(error.AuthenticationFailed, serveCanned(&.{req}, &sink, .{
            .hostbased = .{ .ctx = &seer, .checkFn = HostSeer.check },
            .failure = &why,
            .max_attempts = 1,
        }));
        try t.expectEqual(c.want, why);
    }
}

test "mutation 2026-11-27: serveUserauth hostbased — the hook is told the login user, the client user, the signature algorithm and the host without its dot (rsa host key)" {
    const t = std.testing;
    const gpa = t.allocator;
    var key: AuthKey = undefined;
    try AuthKey.fromOpenSSH(&key, @import("hostkey_vectors.zig").rsa_key, null); // signs rsa-sha2-256
    const blob = try key.publicBlob(gpa);
    defer gpa.free(blob);
    var to_sign: [4096]u8 = undefined;
    var w: std.Io.Writer = .fixed(&to_sign);
    try signedBlobHostbased(&w, "session", "alice", connection_service, "rsa-sha2-256", blob, "client.example.", "bob");
    const sig = try key.sign(gpa, w.buffered());
    defer gpa.free(sig);
    var buf: [4096]u8 = undefined;
    const req = try hbRequestInto(&buf, "rsa-sha2-256", blob, "client.example.", "bob", sig);
    var seer: HostSeer = .{ .accept = true };
    var sink_buf: [1024]u8 = undefined;
    var sink: std.Io.Writer = .fixed(&sink_buf);
    const res = try serveCanned(&.{req}, &sink, .{ .hostbased = .{ .ctx = &seer, .checkFn = HostSeer.check } });
    try t.expectEqual(AuthMethod.hostbased, res.method);
    try t.expectEqual(@as(usize, 1), seer.calls);
    try t.expectEqualStrings("alice", seer.user[0..seer.user_len]);
    try t.expectEqualStrings("bob", seer.client_user[0..seer.client_user_len]);
    try t.expectEqualStrings("rsa-sha2-256", seer.algorithm[0..seer.algorithm_len]);
    try t.expectEqualStrings("client.example", seer.host[0..seer.host_len]);
}

test "mutation 2026-11-27: sourceAddressAllowed — a mapped entry matches an IPv4 peer; ::ffff:0.0.0.0/96 is every IPv4 address" {
    const t = std.testing;
    var o: [1]Permissions.Option = undefined;
    // Go: `net.ParseIP("::ffff:192.0.2.1").Equal(<the IPv4 peer>)` is true.
    try t.expect(sourceAddressAllowed(sourceAddressPerms("::ffff:192.0.2.1", &o), testAddr("192.0.2.1")));
    try t.expect(!sourceAddressAllowed(sourceAddressPerms("::ffff:192.0.2.1", &o), testAddr("192.0.2.2")));
    // Go compares the 96-bit network with an IPv4 peer through To4: a /0 over IPv4.
    try t.expect(sourceAddressAllowed(sourceAddressPerms("::ffff:0.0.0.0/96", &o), testAddr("203.0.113.9")));
    try t.expect(!sourceAddressAllowed(sourceAddressPerms("::ffff:0.0.0.0/96", &o), testAddr("2001:db8::1")));
}

test "KeySigner: a certificate for another key is refused, a foreign algorithm is SignFailed, rsa signs the hash asked for" {
    const t = std.testing;
    const gpa = t.allocator;
    const ca: AuthKey = .{ .ed25519 = try std.crypto.sign.Ed25519.KeyPair.generateDeterministic(@splat(0x41)) };
    const key: AuthKey = .{ .ed25519 = try std.crypto.sign.Ed25519.KeyPair.generateDeterministic(@splat(0x42)) };
    const other: AuthKey = .{ .ed25519 = try std.crypto.sign.Ed25519.KeyPair.generateDeterministic(@splat(0x43)) };
    const ob = try other.publicBlob(gpa);
    defer gpa.free(ob);
    const other_cert = try certs.sign(gpa, try keys_mod.PublicKey.parse(ob), .{ .nonce = "n", .cert_type = .user, .principals = &.{"p"} }, &ca, null);
    defer gpa.free(other_cert);
    try t.expectError(error.CertificateMismatch, KeySigner.init(gpa, &key, other_cert));
    try t.expectError(error.CertificateMismatch, KeySigner.init(gpa, &key, "not a certificate"));

    var ks = try KeySigner.init(gpa, &key, null);
    const s = ks.signer();
    try t.expectError(error.SignFailed, s.signFn(s.ctx, gpa, "ecdsa-sha2-nistp256", "data"));
    try t.expectError(error.SignFailed, s.signFn(s.ctx, gpa, "no-such-algorithm", "data"));
    const ok = try s.signFn(s.ctx, gpa, "ssh-ed25519", "data");
    defer gpa.free(ok);
    try (try keys_mod.PublicKey.parse(s.public_blob)).verify(ok, "data");

    // An rsa key pinned to rsa-sha2-256 still signs rsa-sha2-512 when asked.
    var rk: AuthKey = undefined;
    try AuthKey.fromOpenSSH(&rk, @import("hostkey_vectors.zig").rsa_key, null);
    var rks = try KeySigner.init(gpa, &rk, null);
    const rs = rks.signer();
    for ([_][]const u8{ "rsa-sha2-512", "rsa-sha2-256" }) |alg| {
        const sig = try rs.signFn(rs.ctx, gpa, alg, "data");
        defer gpa.free(sig);
        var c = Cursor{ .b = sig };
        try t.expectEqualStrings(alg, try c.string());
        try (try keys_mod.PublicKey.parse(rs.public_blob)).verify(sig, "data");
    }
}

test "signerAlgorithms: rsa takes rsa-sha2-512 over -256 when server-sig-algs lists both, -256 when only it, a certificate its cert name" {
    const t = std.testing;
    const gpa = t.allocator;
    var rk: AuthKey = undefined;
    try AuthKey.fromOpenSSH(&rk, @import("hostkey_vectors.zig").rsa_key, null);
    const blob = try rk.publicBlob(gpa);
    defer gpa.free(blob);
    var both: transport.ServerSigAlgs = .{};
    var only256: transport.ServerSigAlgs = .{};
    for (transport.public_key_algorithms, 0..) |name, i| {
        both.accepted[i] = std.mem.eql(u8, name, "rsa-sha2-256") or std.mem.eql(u8, name, "rsa-sha2-512");
        only256.accepted[i] = std.mem.eql(u8, name, "rsa-sha2-256");
    }
    try t.expectEqualStrings("rsa-sha2-512", signerAlgorithms(blob, both).?.request);
    try t.expectEqualStrings("rsa-sha2-256", signerAlgorithms(blob, only256).?.request);
    try t.expectEqualStrings("rsa-sha2-512", signerAlgorithms(blob, null).?.request);
    const ca: AuthKey = .{ .ed25519 = try std.crypto.sign.Ed25519.KeyPair.generateDeterministic(@splat(0x44)) };
    const cert = try certs.sign(gpa, try keys_mod.PublicKey.parse(blob), .{ .nonce = "n", .cert_type = .user, .principals = &.{"p"} }, &ca, null);
    defer gpa.free(cert);
    const a = signerAlgorithms(cert, both).?;
    try t.expectEqualStrings("rsa-sha2-512-cert-v01@openssh.com", a.request);
    try t.expectEqualStrings("rsa-sha2-512", a.sign);
}

test "serveUserauth REJECT: gssapi-with-mic without the Kerberos V5 OID is refused before any GSS exchange" {
    var started: bool = false;
    const G = struct {
        fn start(ctx: ?*anyopaque, _: std.mem.Allocator) gssapi.Error!gssapi.ServerContext {
            const flag: *bool = @ptrCast(@alignCast(ctx.?));
            flag.* = true;
            return error.GssFailed;
        }
        fn allow(_: ?*anyopaque, _: *const AuthRequest, _: []const u8) Decision {
            return .accepted;
        }
    };
    var tail_buf: [64]u8 = undefined;
    var tw: std.Io.Writer = .fixed(&tail_buf);
    try tw.writeAll(&.{ 0, 0, 0, 1 });
    try messages.writeString(&tw, &.{ 0x06, 0x03, 0x2b, 0x06, 0x01 }); // not Kerberos
    var wire: [512]u8 = undefined;
    var payload: [256]u8 = undefined;
    const framed = try frameAuthRequest(&wire, &payload, "gssapi-with-mic", tw.buffered());
    var why: AuthFailure = .no_acceptable_method;
    _ = runServeUserauth(framed, .{ .gssapi = .{ .ctx = &started, .start = G.start, .allow_login = G.allow }, .failure = &why }) catch {};
    try std.testing.expectEqual(AuthFailure.gssapi_refused, why);
    try std.testing.expect(!started);
}
