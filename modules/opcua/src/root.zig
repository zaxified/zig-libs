// SPDX-License-Identifier: MIT

//! opcua — an OPC-UA (IEC 62541 / OPC 10000) binary client **and** server:
//! the opc.tcp wire protocol (OPC 10000-6) over `SecurityPolicy#None` (the
//! default) or `SecurityPolicy#Basic256Sha256` at SecurityMode
//! Sign/SignAndEncrypt (`security.zig`, layered on the `rsa` module) — the
//! same crypto on both halves; `server.zig` drives it from the other side.
//!
//! This is F1 "core": the built-in type codec (`encoding`, OPC 10000-6 §5.2)
//! and the opc.tcp transport framing (`transport`, OPC 10000-6 §7), with the
//! service layer riding on top — OpenSecureChannel/CloseSecureChannel (F1-b),
//! CreateSession/ActivateSession/CloseSession (F1-c), and
//! Read/Write/Browse/Call (F1-d).
//!
//! Model: OPC 10000-6 (OPC UA Binary encoding + opc.tcp transport). Structure
//! references open62541 (MPL-2.0) and node-opcua (MIT) — behavioral/API-shape
//! only, no source copied. See `NOTICE` for the full provenance note.

const std = @import("std");
const burn = @import("burn.zig");
const server_interop = @import("server_interop.zig");

// Skip diagnostics are opt-in: `zig build test` must be silent on
// success (any stderr triggers the build runner's `failed command:`
// line even when the step succeeded), while the skip *count* still
// shows up in the summary regardless. Set ZIG_LIBS_VERBOSE_SKIP to any
// non-empty value to see the reasons. (std.posix.getenv doesn't exist
// in 0.16 — std.testing.environ + Environ.getPosix is the repo's
// existing env-read pattern for tests, see netconf's `envVar`.)
const testkit = @import("testkit");
const verboseSkip = testkit.verboseSkip;

pub const meta = .{
    // The module catalog's one-line entry. This IS the source of truth:
    // README.md's table is rendered from it by `zig build gen-catalog`.
    .doc = "OPC-UA (IEC 62541) **client and server** — opc.tcp transport, secure channel (`#None` or Basic256Sha256 at Sign/SignAndEncrypt, both client and server), sessions, Read/Write/Browse/Call + subscriptions",
    // The catalog's Platform cell. Prose, because it carries nuance the
    // `platform` enum below cannot -- "any (packer: linux)", "amd64 asm +
    // portable fallback". Rendered by `gen-catalog` alongside `doc`.
    .platform_note = "any",
    .targets = .{.linux64},
    .platform = .any, // pure codec + a caller-supplied stream; no socket of its own
    .role = .both, // client (this file) + server/device (`server.zig` over `nodestore.zig`)
    .concurrency = .single_owner, // caller-owned state, no locks: one loop owns a Server + its Connections
    .model_after = "OPC 10000-6 (OPC UA Binary + opc.tcp) + OPC 10000-4 (Services); structure ref open62541 (MPL-2.0) / node-opcua (MIT) — behavioral only, no source copied",
    .deps = .{ "rsa", "x509" }, // rsa: Basic256Sha256 secure-channel crypto (security.zig, both halves); x509: defensive DER cert parse + SPKI extraction
};

/// The built-in type codec (OPC 10000-6 §5.2): `Encoder`/`Decoder` over a
/// `std.Io.Writer`/`std.Io.Reader`, plus the `NodeId`/`Variant`/`DataValue`/…
/// types every OPC UA message body is built from.
pub const encoding = @import("encoding.zig");
const DecodeTracker = @import("decode_tracker.zig").DecodeTracker;

/// The opc.tcp transport (OPC 10000-6 §7): the Hello/Acknowledge handshake,
/// the 8-byte message-chunk header, and the `Connection` wired over a
/// caller-supplied reader/writer pair (this module never opens a socket).
pub const transport = @import("transport.zig");

/// The service-message framing (OPC 10000-4): `RequestHeader`/
/// `ResponseHeader`, the concrete OpenSecureChannel/CreateSession/
/// ActivateSession/CloseSession/CloseSecureChannel/ServiceFault structures,
/// and `Channel` — the chunked send/recv helper `SecureChannel`/`Session`
/// below are built on.
pub const services = @import("services.zig");

/// The SecureChannel security layer (OPC 10000-6 §6.7, OPC 10000-7 security
/// profiles) — SecurityMode Sign/SignAndEncrypt over
/// SecurityPolicy#Basic256Sha256: RSA-OAEP/SHA-1 + RSA-PKCS1v1.5/SHA-256 for
/// the OPN handshake (via the `rsa` module), P-SHA256 key derivation, and
/// HMAC-SHA256 + AES-256-CBC for MSG/CLO chunks. `SecureChannel.open`'s
/// SecurityMode=None behavior is unaffected: `OpenOptions.security` defaults
/// to `null`.
pub const security = @import("security.zig");

/// The server-side address space (OPC 10000-3): a caller-owned node store with
/// the standard node classes, their attributes and references, plus a seeded
/// namespace-0 skeleton (`addStandardNodes`) a real client can browse from
/// `RootFolder` down to a user variable.
pub const nodestore = @import("nodestore.zig");

/// NumericRange (OPC 10000-4 §7.27): parse/format the `IndexRange` string of a
/// Read/Write operand and apply it to array, String and ByteString values.
/// The client sends one through `services.ReadValueId.index_range` /
/// `WriteValue.index_range` (or `Session.readAttributeRange` /
/// `Session.writeValueRange`); the server applies it in its Read/Write handlers.
pub const numeric_range = @import("numeric_range.zig");

/// The server (device) side of the protocol: the opc.tcp connection state
/// machine (HEL/ACK negotiation, OPN/CLO, chunking with explicit limits),
/// sessions, the service handlers over `nodestore`, and the time-injected
/// subscription/Publish state machine. Transport-agnostic and thread-free —
/// the caller drives it with bytes and a clock.
pub const server = @import("server.zig");

// Pull the submodules' tests into this module's test binary — a bare
// re-export does NOT drag in the imported file's `test` blocks (the
// dark-tests rule; see CONVENTIONS.md §6.3).
test {
    _ = encoding;
    _ = transport;
    _ = services;
    _ = security;
    _ = nodestore;
    _ = numeric_range;
    _ = server;
    _ = @import("server_interop.zig");
    _ = @import("asyncua_replay.zig");
    _ = @import("fuzz_test.zig");
    _ = @import("stackprobe_test.zig");
}

// ── F2: Secure Channel (SecurityPolicy#None) ────────────────────────────────

/// OpenSecureChannel / CloseSecureChannel (OPC 10000-4 §5.5.2/§5.5.3) over
/// `SecurityPolicy#None`: no signing/encryption (that's SecurityMode=None's
/// entire point) — the OPN request/response still carry the
/// `AsymmetricAlgorithmSecurityHeader` (SecurityPolicyUri + null sender-cert/
/// receiver-thumbprint), and the returned channel/token ids still gate every
/// later MSG/CLO chunk's `SymmetricAlgorithmSecurityHeader` (OPC 10000-6
/// §7.2/§7.3; behavior ground-truthed against open62541's
/// `sendAsymmetricOPNMessage`/`sendSymmetricMessage` split).
pub const SecureChannel = struct {
    io: services.Channel,
    /// The server's clock reading when it issued the current token
    /// (`ChannelSecurityToken.CreatedAt`).
    token_created_at: encoding.DateTime = 0,
    /// The server's revised token lifetime, milliseconds.
    token_lifetime_ms: u32 = 0,
    /// The caller's own clock reading (`OpenOptions.now_ms` / the `now_ms` of
    /// the last `renew`) when the current token arrived; `renewalDue` counts
    /// from it. Not a wire field.
    token_installed_ms: i64 = 0,
    /// The renewal is never due sooner than this many milliseconds after the
    /// token arrived, so a server that revises the lifetime down to a few
    /// milliseconds cannot make `renewIfDue` cost an RSA operation per request.
    /// node-opcua's client does the same (its renewal timer is
    /// `max(75 % of the lifetime, 50 ms)`, `client_secure_channel_layer.ts`);
    /// open62541 has no floor. Adjustable per channel, 50 ms by default.
    min_renewal_delay_ms: u32 = 50,

    /// Renew at this share of the revised lifetime (OPC 10000-4 §5.5.2.1).
    pub const renewal_fraction_percent: i64 = 75;

    pub const OpenOptions = struct {
        /// `OpenSecureChannelRequest.RequestedLifetime`, milliseconds. The
        /// server may revise this (`OpenSecureChannelResponse.SecurityToken.
        /// RevisedLifetime`, stored on `SecureChannel.token_lifetime_ms`);
        /// 1 hour is open62541/node-opcua's default client ballpark.
        requested_lifetime_ms: u32 = 3_600_000,
        /// `RequestHeader.TimeoutHint`, milliseconds (0 = no timeout).
        timeout_hint_ms: u32 = 10_000,
        /// `null` (the default) opens the channel at SecurityMode=None,
        /// byte-for-byte identical to F2's original behavior. Pass a
        /// `security.SecurityContext` (`.policy = .basic256sha256`, `.mode
        /// = .sign`/`.sign_and_encrypt`, `.credentials = &creds` (a pointer: it must outlive the channel), a pinned
        /// `.server_certificate`, and a CSPRNG `.random`) to open a signed/
        /// encrypted channel: the OPN request is RSA-signed + RSA-OAEP-
        /// encrypted to the server certificate, the response verified +
        /// decrypted, and the exchanged nonces run through P-SHA256
        /// (`security.deriveKeys`) to key every subsequent MSG/CLO chunk.
        security: ?security.SecurityContext = null,
        /// The caller's clock reading (any monotonic milliseconds) at the
        /// moment of the call; the renewal timeline (`renewalDue`) counts from
        /// it. The default 0 suits a caller that never renews.
        now_ms: i64 = 0,
    };

    /// Perform the OpenSecureChannel request/response (Issue; `renew` is the
    /// Renew counterpart) and return the opened channel.
    /// `conn` must already have completed the Hello/Acknowledge handshake
    /// (`transport.connect`/`Connection.hello`).
    ///
    /// The channel is written through `out`, never returned: it holds the
    /// derived symmetric keys, and a returned `SecureChannel` sits in the
    /// caller's result slot, out of reach of the burn. `out` is untouched on
    /// error.
    pub fn open(conn: *transport.Connection, allocator: std.mem.Allocator, options: OpenOptions, out: *SecureChannel) services.ServiceError!void {
        return burn.run(burn.open_burn, services.ServiceError!void, openBody, .{ conn, allocator, options, out });
    }

    fn openBody(conn: *transport.Connection, allocator: std.mem.Allocator, options: OpenOptions, out: *SecureChannel) services.ServiceError!void {
        var ch: SecureChannel = .{ .io = .{ .conn = conn, .allocator = allocator, .security = options.security } };

        // OPC 10000-7 key-length band of the policy, own key and server
        // certificate, before any nonce or RSA work.
        if (options.security) |*sec| try security.checkContextKeyLengths(sec);

        try ch.exchange(.issue, options.requested_lifetime_ms, options.timeout_hint_ms, options.now_ms);
        out.* = ch;
        // The local copy holds the derived keys: wipe it (the frame is burned
        // too, but this is the copy we know about).
        if (ch.io.security) |*sec| if (sec.keys) |*keys| keys.wipe();
    }

    /// True once `renewal_fraction_percent` (75 %, OPC 10000-4 §5.5.2.1 /
    /// OPC 10000-6 §6.7.4; open62541's client and node-opcua's
    /// `lifetime_75` use the same fraction) of the current token's revised
    /// lifetime has elapsed on the caller's clock: `now_ms` and the
    /// `now_ms` given to `open`/`renew` must come from the same clock
    /// (any monotonic millisecond count; this module never reads one). The
    /// *local* clock is used rather than `token_created_at`, which is the
    /// server's clock and may be skewed. A channel with no lifetime
    /// (`token_lifetime_ms == 0`) is never due.
    pub fn renewalDue(ch: *const SecureChannel, now_ms: i64) bool {
        if (ch.token_lifetime_ms == 0) return false;
        const due_after = @max(@divFloor(@as(i64, ch.token_lifetime_ms) * renewal_fraction_percent, 100), @as(i64, ch.min_renewal_delay_ms));
        return now_ms -| ch.token_installed_ms >= due_after;
    }

    pub const RenewOptions = struct {
        /// `null` asks for the lifetime the channel currently has
        /// (`token_lifetime_ms`, the server's last revision).
        requested_lifetime_ms: ?u32 = null,
        timeout_hint_ms: u32 = 10_000,
    };

    /// OpenSecureChannel with `RequestType = Renew` (OPC 10000-4 §5.5.2):
    /// asks for a fresh `SecurityToken` on the open channel, before the
    /// current one runs out. The channel id, the policy and the mode do not
    /// change; at Sign/SignAndEncrypt fresh nonces are exchanged and the
    /// symmetric keys are re-derived (old keys wiped). The new token and keys
    /// take over the moment the answer is read, which is how every reference
    /// client behaves; the server keeps accepting the old token for its
    /// overlap window (`server.SecurityConfig.token_renewal_overlap_ms`), so
    /// a message already on the wire under it is not lost. This client has one
    /// request in flight at a time, so call `renew` between requests (it
    /// reads the next chunk as its own answer).
    ///
    /// `now_ms` is the caller's clock reading (see `renewalDue`). On error
    /// the channel keeps its old token and keys, but that does not make a
    /// retry free of risk. When the server answered `Bad` (it refused the
    /// renewal) the old token is untouched and the caller may retry. When the
    /// client refused a well-formed answer (another channel id, a bad nonce
    /// length, a zero lifetime, a transport or signature failure after the
    /// server had processed the request) the server has already rotated to the
    /// new token: the old one is accepted only for the server's overlap window
    /// (`token_renewal_overlap_ms`, capped at its own expiry) and symmetric
    /// messages sent after that fail. Only the retried OPN itself, which is
    /// asymmetric and token-independent, is certain to work; treat a refused
    /// renewal as "renew again at once, or give up the channel". `renewIfDue`
    /// is the usual entry point.
    pub fn renew(ch: *SecureChannel, now_ms: i64, options: RenewOptions) services.ServiceError!void {
        return burn.run(burn.open_burn, services.ServiceError!void, renewBody, .{ ch, now_ms, options });
    }

    fn renewBody(ch: *SecureChannel, now_ms: i64, options: RenewOptions) services.ServiceError!void {
        // Not opened yet, or closed (the keys are gone): nothing to renew.
        if (ch.io.channel_id == 0) return error.InvalidSecureMessage;
        if (ch.io.security) |*sec| if (sec.mode != .none and sec.keys == null) return error.InvalidSecureMessage;
        try ch.exchange(.renew, options.requested_lifetime_ms orelse ch.token_lifetime_ms, options.timeout_hint_ms, now_ms);
    }

    /// `renew` when `renewalDue(now_ms)`; returns whether it renewed.
    pub fn renewIfDue(ch: *SecureChannel, now_ms: i64, options: RenewOptions) services.ServiceError!bool {
        if (!ch.renewalDue(now_ms)) return false;
        try ch.renew(now_ms, options);
        return true;
    }

    /// The OPN round trip shared by `open` (`.issue`, `ch` a local the caller
    /// publishes on success) and `renew` (`.renew`, `ch` the live channel:
    /// nothing but the wire counters changes until the answer has been
    /// checked and, when secured, the new keys derived).
    fn exchange(ch: *SecureChannel, request_type: services.SecurityTokenRequestType, requested_lifetime_ms: u32, timeout_hint_ms: u32, now_ms: i64) services.ServiceError!void {
        const allocator = ch.io.allocator;
        const security_mode: services.MessageSecurityMode = if (ch.io.security) |*sec| sec.mode else .none;
        const secure = security_mode != .none;

        // OPC 10000-6 §6.7.5: the nonce length matches the symmetric key
        // length (32 for the Sha256-keyed profiles). It is key material —
        // wiped once the channel keys are derived.
        var client_nonce: [32]u8 = undefined;
        defer std.crypto.secureZero(u8, &client_nonce);
        if (secure) {
            const random = ch.io.security.?.random orelse @panic("opcua security: SecurityMode != none requires SecurityContext.random");
            random.bytes(&client_nonce);
        }

        const request: services.OpenSecureChannelRequest = .{
            .request_header = ch.io.nextRequestHeader(services.null_node_id, timeout_hint_ms),
            .client_protocol_version = 0,
            .request_type = request_type,
            .security_mode = security_mode,
            .client_nonce = if (secure) &client_nonce else &.{}, // present-but-empty at SecurityMode=None
            .requested_lifetime = requested_lifetime_ms,
        };
        const response = try services.Channel.call(
            &ch.io,
            .open_secure_channel,
            services.type_id.open_secure_channel_request,
            services.OpenSecureChannelRequest,
            request,
            services.encodeOpenSecureChannelRequest,
            services.OpenSecureChannelResponse,
            services.type_id.open_secure_channel_response,
            services.decodeOpenSecureChannelResponse,
            services.result_fns.open_secure_channel,
        );
        defer services.freeOpenSecureChannelResponse(allocator, response);
        // The server nonce is key material: wiped on every way out, before the
        // free above releases it (defers run last-in first-out).
        defer if (response.server_nonce) |n| std.crypto.secureZero(u8, @constCast(n));

        // A token that is born expired is unusable and would make the channel
        // unrenewable (`renewalDue` is never true without a lifetime).
        if (response.security_token.revised_lifetime == 0) return error.InvalidTokenLifetime;
        // A renewal keeps the channel: an answer naming another one is not ours.
        if (request_type == .renew and response.security_token.channel_id != ch.io.channel_id) return error.InvalidSecureMessage;
        var derived: ?security.ChannelKeys = null;
        defer if (derived) |*k| k.wipe();
        if (secure) {
            const server_nonce = response.server_nonce orelse return error.InvalidSecureMessage;
            // OPC 10000-6 §6.7.5: the nonce is as long as the symmetric key (32
            // bytes for Basic256Sha256), both ways; a shorter one would key the
            // client-to-server direction from a few bytes of secret.
            if (server_nonce.len != client_nonce.len) return error.InvalidSecureMessage;
            derived = @as(security.ChannelKeys, undefined);
            security.deriveKeysInto(&derived.?, &client_nonce, server_nonce, ch.io.security.?.policy);
        }

        ch.io.channel_id = response.security_token.channel_id;
        ch.io.token_id = response.security_token.token_id;
        ch.token_created_at = response.security_token.created_at;
        ch.token_lifetime_ms = response.security_token.revised_lifetime;
        ch.token_installed_ms = now_ms;
        if (derived) |k| ch.io.security.?.keys = k;
    }

    /// Send the CloseSecureChannel request in a CLO chunk. Per OPC 10000-6
    /// §6.7.2 (ground-truthed against open62541's `Service_
    /// CloseSecureChannel`: "the server does not send a CloseSecureChannel
    /// response") the server closes its end of the channel without replying
    /// — this does not wait for or expect one; the caller is expected to
    /// close the underlying socket next.
    pub fn close(ch: *SecureChannel) services.ServiceError!void {
        return burn.run(burn.req_burn, services.ServiceError!void, closeBody, .{ch});
    }

    fn closeBody(ch: *SecureChannel) services.ServiceError!void {
        // The derived channel keys die with the channel — wiped whether or
        // not the CLO send itself succeeds.
        defer if (ch.io.security) |*sec| {
            if (sec.keys) |*keys| {
                keys.wipe();
                sec.keys = null;
            }
        };
        const request: services.CloseSecureChannelRequest = .{
            .request_header = ch.io.nextRequestHeader(services.null_node_id, 0),
        };
        try ch.io.sendService(
            .close_secure_channel,
            services.type_id.close_secure_channel_request,
            services.CloseSecureChannelRequest,
            request,
            services.encodeCloseSecureChannelRequest,
        );
    }
};

// ── F2: Session ──────────────────────────────────────────────────────────────

/// CreateSession / ActivateSession / CloseSession (OPC 10000-4 §5.6),
/// anonymous identity only (no user-name/certificate/issued-token — those
/// need signing machinery this module doesn't have; see the module doc
/// comment's "No crypto" non-goal).
pub const Session = struct {
    channel: *SecureChannel,
    session_id: encoding.NodeId = services.null_node_id,
    authentication_token: encoding.NodeId = services.null_node_id,
    revised_timeout_ms: f64 = 0,
    /// Owned by this `Session` (allocated with `create`'s `allocator`);
    /// `activate` scans it for an Anonymous `UserTokenPolicy` when the
    /// caller doesn't pin one down. Freed by `deinit`.
    server_endpoints: ?[]const services.EndpointDescription = null,
    /// `CreateSessionResponse.ServerNonce`, kept (owned, freed by `deinit`)
    /// because `activate`'s `clientSignature` over a secure channel signs
    /// serverCertificate ‖ serverNonce (OPC 10000-4 §5.6.3.2).
    server_nonce: ?[]const u8 = null,
    allocator: std.mem.Allocator = undefined,

    pub const CreateOptions = struct {
        client_description: services.ApplicationDescription,
        server_uri: ?[]const u8 = null,
        endpoint_url: []const u8,
        session_name: ?[]const u8 = null,
        /// Milliseconds; the server may revise this down (see
        /// `Session.revised_timeout_ms`).
        requested_session_timeout_ms: f64 = 1_200_000,
        timeout_hint_ms: u32 = 10_000,
    };

    /// Perform the CreateSession request/response.
    pub fn create(channel: *SecureChannel, allocator: std.mem.Allocator, options: CreateOptions) services.ServiceError!Session {
        // `rsa_burn`: the secured path verifies the server's signature (RSA), measured to reach ~200 KB.
        return burn.run(burn.rsa_burn, services.ServiceError!Session, createBody, .{ channel, allocator, options });
    }

    fn createBody(channel: *SecureChannel, allocator: std.mem.Allocator, options: CreateOptions) services.ServiceError!Session {
        var session: Session = .{ .channel = channel, .allocator = allocator };

        // Over a Sign/SignAndEncrypt channel the server validates that
        // ClientCertificate matches the channel's client certificate and
        // signs ClientNonce back (OPC 10000-4 §5.6.2.2) — both must be real.
        // By pointer: a by-value copy of the context would park the client's RSA key in this frame.
        const chan_sec: ?*const security.SecurityContext = if (channel.io.security) |*s| s else null;
        const secure = chan_sec != null and chan_sec.?.mode != .none;
        var session_nonce: [32]u8 = undefined;
        if (secure) chan_sec.?.random.?.bytes(&session_nonce);

        const request: services.CreateSessionRequest = .{
            .request_header = channel.io.nextRequestHeader(services.null_node_id, options.timeout_hint_ms),
            .client_description = options.client_description,
            .server_uri = options.server_uri,
            .endpoint_url = options.endpoint_url,
            .session_name = options.session_name,
            .client_nonce = if (secure) &session_nonce else &.{},
            .client_certificate = if (secure) chan_sec.?.credentials.?.certificate_der else null,
            .requested_session_timeout = options.requested_session_timeout_ms,
            .max_response_message_size = 0, // 0 = no limit
        };
        const response = try services.Channel.call(
            &channel.io,
            .message,
            services.type_id.create_session_request,
            services.CreateSessionRequest,
            request,
            services.encodeCreateSessionRequest,
            services.CreateSessionResponse,
            services.type_id.create_session_response,
            services.decodeCreateSessionResponse,
            services.result_fns.create_session,
        );
        errdefer freeCreatedSession(allocator, response);

        // §5.6.2.2 `ServerSignature`: RSA-PKCS1v1.5/SHA-256 over
        // clientCertificate ‖ clientNonce, verified against the *pinned*
        // server certificate (never the one the response carries — that is
        // the peer's own claim). Proves this session belongs to the same
        // application the channel was opened to, and it is the mirror of the
        // ClientSignature `activate` sends back.
        if (secure) {
            const sec = chan_sec.?;
            const server_cert = sec.server_certificate.?;
            const client_cert = sec.credentials.?.certificate_der;
            const signature = response.server_signature.signature orelse return error.InvalidSecureMessage;
            const server_pk = security.certificatePublicKey(server_cert) catch return error.InvalidSecureMessage;
            const signed = try allocator.alloc(u8, client_cert.len + session_nonce.len);
            defer allocator.free(signed);
            @memcpy(signed[0..client_cert.len], client_cert);
            @memcpy(signed[client_cert.len..], &session_nonce);
            security.asymmetricVerify(sec.policy, signed, signature, server_pk) catch return error.InvalidSecureMessage;
        }

        session.session_id = response.session_id;
        session.authentication_token = response.authentication_token;
        session.revised_timeout_ms = response.revised_session_timeout;
        session.server_endpoints = response.server_endpoints;
        session.server_nonce = response.server_nonce; // kept for `activate`'s clientSignature
        // response_header/session_id/authentication_token/
        // server_certificate/server_software_certificates/server_signature
        // carry no owned memory we need past this point except
        // server_endpoints + server_nonce (kept above) — free the rest now.
        services.freeResponseHeader(allocator, response.response_header);
        if (response.server_certificate) |c| allocator.free(c);
        services.freeSignedSoftwareCertificateArray(allocator, response.server_software_certificates);
        services.freeSignatureData(allocator, response.server_signature);
        return session;
    }

    /// Find the first Anonymous `UserTokenPolicy.PolicyId` advertised across
    /// `server_endpoints` (OPC 10000-4 §5.6.3.2: the client is expected to
    /// echo back a policy id the server actually advertised). Returns `null`
    /// if no endpoint advertised one (some servers accept an empty PolicyId
    /// as an Anonymous-token fallback — `activate`'s caller decides).
    pub fn findAnonymousPolicyId(session: *const Session) ?[]const u8 {
        const endpoints = session.server_endpoints orelse return null;
        for (endpoints) |ep| {
            const tokens = ep.user_identity_tokens orelse continue;
            for (tokens) |t| {
                if (t.token_type == .anonymous) return t.policy_id;
            }
        }
        return null;
    }

    /// Perform the ActivateSession request/response with an Anonymous
    /// identity token. `policy_id` overrides `findAnonymousPolicyId`'s
    /// lookup (pass `null` to use it, falling back to `""` if no endpoint
    /// advertised an Anonymous policy — several servers, e.g. open62541,
    /// accept an empty PolicyId for compatibility).
    pub fn activate(session: *Session, policy_id: ?[]const u8) services.ServiceError!void {
        // `rsa_burn`: the secured path signs with the client's RSA private key.
        return burn.run(burn.rsa_burn, services.ServiceError!void, activateBody, .{ session, policy_id });
    }

    fn activateBody(session: *Session, policy_id: ?[]const u8) services.ServiceError!void {
        const resolved_policy_id = policy_id orelse (session.findAnonymousPolicyId() orelse "");

        var token_buf = std.Io.Writer.Allocating.init(session.allocator);
        defer token_buf.deinit();
        var token_e = encoding.Encoder.init(&token_buf.writer);
        try services.encodeAnonymousIdentityToken(&token_e, .{ .policy_id = resolved_policy_id });

        // Over a Sign/SignAndEncrypt channel the server requires a
        // ClientSignature proving possession of the channel certificate's
        // private key: the SecurityPolicy's asymmetric signature
        // (RSA-PKCS1v1.5/SHA-256 for Basic256Sha256) over
        // serverCertificate ‖ serverNonce (OPC 10000-4 §5.6.3.2, "SignedData"
        // — open62541 `checkSignature` verifies exactly this
        // concatenation). Null at SecurityMode=None, as before.
        const chan_sec: ?*const security.SecurityContext = if (session.channel.io.security) |*s| s else null;
        const secure = chan_sec != null and chan_sec.?.mode != .none;
        var signature_bytes: ?[]u8 = null;
        defer if (signature_bytes) |s| session.allocator.free(s);
        var client_signature: services.SignatureData = .{ .algorithm = null, .signature = null };
        if (secure) {
            const sec = chan_sec.?;
            const server_cert = sec.server_certificate orelse @panic("opcua security: SecurityMode != none requires a pinned server certificate");
            const server_nonce = session.server_nonce orelse &.{};
            const to_sign = try session.allocator.alloc(u8, server_cert.len + server_nonce.len);
            defer session.allocator.free(to_sign);
            @memcpy(to_sign[0..server_cert.len], server_cert);
            @memcpy(to_sign[server_cert.len..], server_nonce);
            const random = sec.random orelse @panic("opcua security: SecurityMode != none requires SecurityContext.random");
            signature_bytes = try security.asymmetricSign(session.allocator, sec.policy, to_sign, &sec.credentials.?.private_key, random);
            client_signature = .{
                .algorithm = sec.policy.asymmetricSignatureAlgorithm(),
                .signature = signature_bytes,
            };
        }

        const request: services.ActivateSessionRequest = .{
            .request_header = session.channel.io.nextRequestHeader(session.authentication_token, 10_000),
            .client_signature = client_signature,
            .client_software_certificates = null,
            .locale_ids = null,
            .user_identity_token = .{
                .type_id = services.type_id.anonymous_identity_token,
                .encoding = .byte_string,
                .body = token_buf.writer.buffered(),
            },
            .user_token_signature = .{ .algorithm = null, .signature = null },
        };
        const response = try services.Channel.call(
            &session.channel.io,
            .message,
            services.type_id.activate_session_request,
            services.ActivateSessionRequest,
            request,
            services.encodeActivateSessionRequest,
            services.ActivateSessionResponse,
            services.type_id.activate_session_response,
            services.decodeActivateSessionResponse,
            services.result_fns.activate_session,
        );
        services.freeActivateSessionResponse(session.allocator, response);
    }

    /// Perform the CloseSession request/response.
    pub fn close(session: *Session, delete_subscriptions: bool) services.ServiceError!void {
        return burn.run(burn.req_burn, services.ServiceError!void, closeBody, .{ session, delete_subscriptions });
    }

    fn closeBody(session: *Session, delete_subscriptions: bool) services.ServiceError!void {
        const request: services.CloseSessionRequest = .{
            .request_header = session.channel.io.nextRequestHeader(session.authentication_token, 10_000),
            .delete_subscriptions = delete_subscriptions,
        };
        const response = try services.Channel.call(
            &session.channel.io,
            .message,
            services.type_id.close_session_request,
            services.CloseSessionRequest,
            request,
            services.encodeCloseSessionRequest,
            services.CloseSessionResponse,
            services.type_id.close_session_response,
            services.decodeCloseSessionResponse,
            services.result_fns.close_session,
        );
        services.freeCloseSessionResponse(session.allocator, response);
    }

    /// Free everything `create` kept out of the `CreateSessionResponse`:
    /// `server_endpoints`, `server_nonce`, and the two NodeIds
    /// (`session_id`/`authentication_token`) — the latter own memory whenever
    /// the server issues a String/Opaque identifier rather than a numeric one
    /// (this module's own `server.zig` issues a 32-byte opaque
    /// AuthenticationToken, which is what caught the omission). Safe to call
    /// even if `create` failed partway (never populated) or was never called:
    /// the default `null_node_id` is numeric and owns nothing.
    pub fn deinit(session: *Session) void {
        encoding.freeNodeId(session.allocator, session.session_id);
        session.session_id = services.null_node_id;
        encoding.freeNodeId(session.allocator, session.authentication_token);
        session.authentication_token = services.null_node_id;
        if (session.server_endpoints) |endpoints| {
            for (endpoints) |ep| services.freeEndpointDescription(session.allocator, ep);
            session.allocator.free(endpoints);
            session.server_endpoints = null;
        }
        if (session.server_nonce) |nonce| {
            session.allocator.free(nonce);
            session.server_nonce = null;
        }
    }

    // ── F1-d: core services ─────────────────────────────────────────────────
    // Read/Write/Browse/BrowseNext/Call, mirroring `create`/`activate`/
    // `close`'s shape: build the request off `session.channel.io.
    // nextRequestHeader`, `services.Channel.call` it, caller frees the
    // response with the matching `services.free*Response`.

    pub const ReadOptions = struct {
        /// OPC 10000-4 §5.10.2.2: 0 = always read a fresh value from the
        /// server (no cached value older than this many milliseconds is
        /// acceptable).
        max_age: f64 = 0,
        timestamps_to_return: services.TimestampsToReturn = .both,
        timeout_hint_ms: u32 = 10_000,
    };

    /// The Read service (OPC 10000-4 §5.10.2): fetch one or more attribute
    /// values by NodeId. See `readAttribute` for the common one-node/one-
    /// attribute case.
    pub fn read(session: *Session, nodes_to_read: []const services.ReadValueId, options: ReadOptions) services.ServiceError!services.ReadResponse {
        return burn.run(burn.req_burn, services.ServiceError!services.ReadResponse, readBody, .{ session, nodes_to_read, options });
    }

    fn readBody(session: *Session, nodes_to_read: []const services.ReadValueId, options: ReadOptions) services.ServiceError!services.ReadResponse {
        const request: services.ReadRequest = .{
            .request_header = session.channel.io.nextRequestHeader(session.authentication_token, options.timeout_hint_ms),
            .max_age = options.max_age,
            .timestamps_to_return = options.timestamps_to_return,
            .nodes_to_read = nodes_to_read,
        };
        return services.Channel.call(
            &session.channel.io,
            .message,
            services.type_id.read_request,
            services.ReadRequest,
            request,
            services.encodeReadRequest,
            services.ReadResponse,
            services.type_id.read_response,
            services.decodeReadResponse,
            services.result_fns.read,
        );
    }

    /// Read a single attribute of a single node and return just its
    /// `DataValue` — the ergonomic common case (`read` proper always takes/
    /// returns arrays, mirroring the wire 1:1). `attribute_id` is typically
    /// `services.attribute_id.value` (13, a Variable node's current value).
    /// Frees everything in the underlying `ReadResponse` except the one
    /// `DataValue` returned (which becomes the caller's to free with
    /// `encoding.freeDataValue`) — the same partial-free technique `create`
    /// uses to keep `server_endpoints` while discarding the rest of
    /// `CreateSessionResponse`.
    pub fn readAttribute(session: *Session, node_id: encoding.NodeId, attribute_id: u32) services.ServiceError!encoding.DataValue {
        return session.readAttributeText(node_id, attribute_id, null);
    }

    /// `readAttribute` for part of a Variable's value: `range` (NumericRange,
    /// OPC 10000-4 §7.27) is sent as the operand's `IndexRange`. A server that
    /// finds no data in the range answers `BadIndexRangeNoData` in the
    /// `DataValue.status`; an invalid one `BadIndexRangeInvalid`.
    pub fn readAttributeRange(session: *Session, node_id: encoding.NodeId, attribute_id: u32, range: numeric_range.Range) services.ServiceError!encoding.DataValue {
        var buf: [numeric_range.max_format_len]u8 = undefined;
        const text = range.format(&buf) catch unreachable; // max_format_len is the worst case
        return session.readAttributeText(node_id, attribute_id, text);
    }

    /// Write `value` over the part of a Variable's Value that `range` selects
    /// (Write with an `IndexRange`); returns the operation's `StatusCode`
    /// (`BadIndexRangeNoData` outside the stored array, `BadIndexRangeInvalid`
    /// when the element count differs from the range, ...).
    pub fn writeValueRange(session: *Session, node_id: encoding.NodeId, range: numeric_range.Range, value: encoding.Variant) services.ServiceError!encoding.StatusCode {
        var buf: [numeric_range.max_format_len]u8 = undefined;
        const text = range.format(&buf) catch unreachable; // max_format_len is the worst case
        const nodes = [_]services.WriteValue{.{
            .node_id = node_id,
            .attribute_id = services.attribute_id.value,
            .index_range = text,
            .value = .{ .value = value },
        }};
        const resp = try session.write(&nodes);
        defer services.freeWriteResponse(session.allocator, resp);
        const results = resp.results orelse &.{};
        if (results.len != 1) return error.UnexpectedResponseType;
        return results[0];
    }

    fn readAttributeText(session: *Session, node_id: encoding.NodeId, attribute_id: u32, index_range: ?[]const u8) services.ServiceError!encoding.DataValue {
        const nodes = [_]services.ReadValueId{.{
            .node_id = node_id,
            .attribute_id = attribute_id,
            .index_range = index_range,
            .data_encoding = .{ .namespace_index = 0, .name = null },
        }};
        const resp = try session.read(&nodes, .{});
        const results = resp.results orelse &.{};
        if (results.len == 0) {
            services.freeReadResponse(session.allocator, resp);
            return error.UnexpectedResponseType;
        }
        const value = results[0];
        services.freeResponseHeader(session.allocator, resp.response_header);
        for (results[1..]) |extra| encoding.freeDataValue(session.allocator, extra);
        session.allocator.free(results);
        if (resp.diagnostic_infos) |infos| {
            for (infos) |di| services.freeDiagnosticInfo(session.allocator, di);
            session.allocator.free(infos);
        }
        return value;
    }

    /// The Write service (OPC 10000-4 §5.10.4): set one or more attribute
    /// values by NodeId.
    pub fn write(session: *Session, nodes_to_write: []const services.WriteValue) services.ServiceError!services.WriteResponse {
        return burn.run(burn.req_burn, services.ServiceError!services.WriteResponse, writeBody, .{ session, nodes_to_write });
    }

    fn writeBody(session: *Session, nodes_to_write: []const services.WriteValue) services.ServiceError!services.WriteResponse {
        const request: services.WriteRequest = .{
            .request_header = session.channel.io.nextRequestHeader(session.authentication_token, 10_000),
            .nodes_to_write = nodes_to_write,
        };
        return services.Channel.call(
            &session.channel.io,
            .message,
            services.type_id.write_request,
            services.WriteRequest,
            request,
            services.encodeWriteRequest,
            services.WriteResponse,
            services.type_id.write_response,
            services.decodeWriteResponse,
            services.result_fns.write,
        );
    }

    pub const BrowseOptions = struct {
        view: services.ViewDescription = services.no_view,
        /// 0 = let the server pick a limit (it may still return a
        /// `ContinuationPoint` even so — always check `BrowseResult.
        /// continuation_point` and page with `browseNext` if non-null).
        requested_max_references_per_node: u32 = 0,
        timeout_hint_ms: u32 = 10_000,
    };

    /// The Browse service (OPC 10000-4 §5.8.2): enumerate a node's
    /// references (children/parents/type hierarchy).
    pub fn browse(session: *Session, nodes_to_browse: []const services.BrowseDescription, options: BrowseOptions) services.ServiceError!services.BrowseResponse {
        return burn.run(burn.req_burn, services.ServiceError!services.BrowseResponse, browseBody, .{ session, nodes_to_browse, options });
    }

    fn browseBody(session: *Session, nodes_to_browse: []const services.BrowseDescription, options: BrowseOptions) services.ServiceError!services.BrowseResponse {
        const request: services.BrowseRequest = .{
            .request_header = session.channel.io.nextRequestHeader(session.authentication_token, options.timeout_hint_ms),
            .view = options.view,
            .requested_max_references_per_node = options.requested_max_references_per_node,
            .nodes_to_browse = nodes_to_browse,
        };
        return services.Channel.call(
            &session.channel.io,
            .message,
            services.type_id.browse_request,
            services.BrowseRequest,
            request,
            services.encodeBrowseRequest,
            services.BrowseResponse,
            services.type_id.browse_response,
            services.decodeBrowseResponse,
            services.result_fns.browse,
        );
    }

    /// Page through a `BrowseResult.continuation_point` the initial `browse`
    /// call returned (OPC 10000-4 §5.8.3). `release = true` tells the server
    /// to discard the continuation points instead of returning more
    /// references (the client-side equivalent of "I'm done paging, free
    /// your cursor").
    pub fn browseNext(session: *Session, continuation_points: []const ?[]const u8, release: bool) services.ServiceError!services.BrowseNextResponse {
        return burn.run(burn.req_burn, services.ServiceError!services.BrowseNextResponse, browseNextBody, .{ session, continuation_points, release });
    }

    fn browseNextBody(session: *Session, continuation_points: []const ?[]const u8, release: bool) services.ServiceError!services.BrowseNextResponse {
        const request: services.BrowseNextRequest = .{
            .request_header = session.channel.io.nextRequestHeader(session.authentication_token, 10_000),
            .release_continuation_points = release,
            .continuation_points = continuation_points,
        };
        return services.Channel.call(
            &session.channel.io,
            .message,
            services.type_id.browse_next_request,
            services.BrowseNextRequest,
            request,
            services.encodeBrowseNextRequest,
            services.BrowseNextResponse,
            services.type_id.browse_next_response,
            services.decodeBrowseNextResponse,
            services.result_fns.browse_next,
        );
    }

    /// The TranslateBrowsePathsToNodeIds service (OPC 10000-4 §5.8.4): resolve
    /// each `BrowsePath` (a starting node plus a chain of `RelativePathElement`s)
    /// to the node(s) it names. One `BrowsePathResult` per path, in order; a
    /// path that matched nothing comes back as a Bad per-path `status_code`
    /// (the call itself succeeds), and `BrowsePathTarget.remaining_path_index`
    /// is `0xFFFF_FFFF` for a fully resolved target (§7.7). Same shape as
    /// open62541's generated `UA_Client_Service_translateBrowsePathsToNodeIds`.
    /// Caller frees the response with
    /// `services.freeTranslateBrowsePathsToNodeIdsResponse`.
    pub fn translateBrowsePaths(session: *Session, browse_paths: []const services.BrowsePath) services.ServiceError!services.TranslateBrowsePathsToNodeIdsResponse {
        return burn.run(burn.req_burn, services.ServiceError!services.TranslateBrowsePathsToNodeIdsResponse, translateBrowsePathsBody, .{ session, browse_paths });
    }

    fn translateBrowsePathsBody(session: *Session, browse_paths: []const services.BrowsePath) services.ServiceError!services.TranslateBrowsePathsToNodeIdsResponse {
        const request: services.TranslateBrowsePathsToNodeIdsRequest = .{
            .request_header = session.channel.io.nextRequestHeader(session.authentication_token, 10_000),
            .browse_paths = browse_paths,
        };
        return services.Channel.call(
            &session.channel.io,
            .message,
            services.type_id.translate_browse_paths_to_node_ids_request,
            services.TranslateBrowsePathsToNodeIdsRequest,
            request,
            services.encodeTranslateBrowsePathsToNodeIdsRequest,
            services.TranslateBrowsePathsToNodeIdsResponse,
            services.type_id.translate_browse_paths_to_node_ids_response,
            services.decodeTranslateBrowsePathsToNodeIdsResponse,
            services.result_fns.translate_browse_paths_to_node_ids,
        );
    }

    /// The Call service (OPC 10000-4 §5.11.2): invoke a method node.
    pub fn call(session: *Session, methods_to_call: []const services.CallMethodRequest) services.ServiceError!services.CallResponse {
        return burn.run(burn.req_burn, services.ServiceError!services.CallResponse, callBody, .{ session, methods_to_call });
    }

    fn callBody(session: *Session, methods_to_call: []const services.CallMethodRequest) services.ServiceError!services.CallResponse {
        const request: services.CallRequest = .{
            .request_header = session.channel.io.nextRequestHeader(session.authentication_token, 10_000),
            .methods_to_call = methods_to_call,
        };
        return services.Channel.call(
            &session.channel.io,
            .message,
            services.type_id.call_request,
            services.CallRequest,
            request,
            services.encodeCallRequest,
            services.CallResponse,
            services.type_id.call_response,
            services.decodeCallResponse,
            services.result_fns.call,
        );
    }

    // ── F3: subscription-list services ──────────────────────────────────────
    // SetPublishingMode/DeleteSubscriptions operate on a list of subscription
    // ids (possibly spanning more than one `Subscription` this client is
    // tracking) — the multi-subscription form; `Subscription.
    // setPublishingMode`/`.delete` are single-id convenience wrappers over
    // these two.

    /// SetPublishingMode (OPC 10000-4 §5.13.4) for one or more subscriptions.
    pub fn setPublishingMode(session: *Session, subscription_ids: []const u32, enabled: bool) services.ServiceError!services.SetPublishingModeResponse {
        return burn.run(burn.req_burn, services.ServiceError!services.SetPublishingModeResponse, setPublishingModeBody, .{ session, subscription_ids, enabled });
    }

    fn setPublishingModeBody(session: *Session, subscription_ids: []const u32, enabled: bool) services.ServiceError!services.SetPublishingModeResponse {
        const request: services.SetPublishingModeRequest = .{
            .request_header = session.channel.io.nextRequestHeader(session.authentication_token, 10_000),
            .publishing_enabled = enabled,
            .subscription_ids = subscription_ids,
        };
        return services.Channel.call(
            &session.channel.io,
            .message,
            services.type_id.set_publishing_mode_request,
            services.SetPublishingModeRequest,
            request,
            services.encodeSetPublishingModeRequest,
            services.SetPublishingModeResponse,
            services.type_id.set_publishing_mode_response,
            services.decodeSetPublishingModeResponse,
            services.result_fns.set_publishing_mode,
        );
    }

    /// DeleteSubscriptions (OPC 10000-4 §5.13.8) for one or more
    /// subscriptions.
    pub fn deleteSubscriptions(session: *Session, subscription_ids: []const u32) services.ServiceError!services.DeleteSubscriptionsResponse {
        return burn.run(burn.req_burn, services.ServiceError!services.DeleteSubscriptionsResponse, deleteSubscriptionsBody, .{ session, subscription_ids });
    }

    fn deleteSubscriptionsBody(session: *Session, subscription_ids: []const u32) services.ServiceError!services.DeleteSubscriptionsResponse {
        const request: services.DeleteSubscriptionsRequest = .{
            .request_header = session.channel.io.nextRequestHeader(session.authentication_token, 10_000),
            .subscription_ids = subscription_ids,
        };
        return services.Channel.call(
            &session.channel.io,
            .message,
            services.type_id.delete_subscriptions_request,
            services.DeleteSubscriptionsRequest,
            request,
            services.encodeDeleteSubscriptionsRequest,
            services.DeleteSubscriptionsResponse,
            services.type_id.delete_subscriptions_response,
            services.decodeDeleteSubscriptionsResponse,
            services.result_fns.delete_subscriptions,
        );
    }
};

// ── F1-d: top-level convenience wrappers ────────────────────────────────────
// Thin pass-throughs to the `Session` methods above with the most common
// defaults baked in — for callers that don't need `ReadOptions`/
// `BrowseOptions` control.

/// The Read service (OPC 10000-4 §5.10.2): fetch one or more attribute
/// values by NodeId. Equivalent to `session.read(nodes_to_read, .{})`.
pub fn read(session: *Session, nodes_to_read: []const services.ReadValueId) services.ServiceError!services.ReadResponse {
    return session.read(nodes_to_read, .{});
}

/// The Write service (OPC 10000-4 §5.10.4): set one or more attribute values
/// by NodeId. Equivalent to `session.write(nodes_to_write)`.
pub fn write(session: *Session, nodes_to_write: []const services.WriteValue) services.ServiceError!services.WriteResponse {
    return session.write(nodes_to_write);
}

/// The Browse service (OPC 10000-4 §5.8.2): enumerate a node's references
/// (children/parents/type hierarchy). Equivalent to `session.browse(nodes_to_browse, .{})`.
pub fn browse(session: *Session, nodes_to_browse: []const services.BrowseDescription) services.ServiceError!services.BrowseResponse {
    return session.browse(nodes_to_browse, .{});
}

/// The Call service (OPC 10000-4 §5.11.2): invoke a method node. Equivalent
/// to `session.call(methods_to_call)`.
pub fn call(session: *Session, methods_to_call: []const services.CallMethodRequest) services.ServiceError!services.CallResponse {
    return session.call(methods_to_call);
}

// ── F3: Subscriptions / MonitoredItems / Publish (OPC 10000-4 §5.12/§5.13) ──
// The last reserved part: CreateSubscription/ModifySubscription/
// SetPublishingMode/DeleteSubscriptions (§5.13.2-4/§5.13.8), CreateMonitoredItems/
// DeleteMonitoredItems (§5.12.2/§5.12.6), and the Publish/Republish long-poll
// loop (§5.13.5/§5.13.6) that delivers `NotificationMessage`s — this module's
// pub-style data-change notification path, the OPC UA feature `read`/`write`
// polling can't replace. Nothing security-specific here: these ride MSG chunks,
// so whatever the channel's SecurityMode is applies to them automatically
// (`services.Channel`'s send/recv hooks) — the wire shapes themselves carry
// no security-relevant content of their own.

/// One decoded `NotificationMessage.NotificationData[i]` — the entry's
/// `ExtensionObject.TypeId` classifies which concrete `NotificationData`
/// member it is (OPC 10000-4 §5.13.1.2); `.unrecognized` surfaces a type this
/// client doesn't decode (e.g. a vendor-specific notification, or one of this
/// module's own gaps) rather than silently dropping it.
pub const Notification = union(enum) {
    /// The common case: one or more monitored items' new values (OPC 10000-4
    /// §5.12.1.4). Correlate `MonitoredItemNotification.client_handle` back to
    /// what was actually monitored via `Subscription.findMonitoredItem`.
    data_change: services.DataChangeNotification,
    /// A subscription-level status change, e.g. the server is about to
    /// delete this subscription (OPC 10000-4 §5.13.1.2 note; the notification
    /// structure itself is §5.13.6's `StatusChangeNotification`).
    status_change: services.StatusChangeNotification,
    /// Event-monitored-item occurrences (OPC 10000-4 §5.12.1.5) — this
    /// module never builds an `EventFilter` (`no_filter` is the only filter
    /// shape F1 constructs), so a real server would only ever send this if
    /// somehow configured out-of-band; modeled for decode-completeness.
    event: services.EventNotificationList,
    /// An `ExtensionObject` whose `TypeId` didn't match any of the three
    /// known `NotificationData` members above — owned dup of the type id
    /// (the original `ExtensionObject` this was read out of is freed once
    /// every entry has been classified).
    unrecognized: encoding.NodeId,
};

/// Frees whichever `Notification` variant is active.
pub fn freeNotification(a: std.mem.Allocator, n: Notification) void {
    switch (n) {
        .data_change => |v| services.freeDataChangeNotification(a, v),
        .status_change => |v| services.freeStatusChangeNotification(a, v),
        .event => |v| services.freeEventNotificationList(a, v),
        .unrecognized => |v| encoding.freeNodeId(a, v),
    }
}

fn freeNotificationSlice(a: std.mem.Allocator, notifications: []const Notification) void {
    for (notifications) |n| freeNotification(a, n);
    a.free(notifications);
}

/// An owned copy of a `NodeId` — used only for `Notification.unrecognized`'s
/// `type_id` (the source `ExtensionObject` it was read from is freed by the
/// time the caller sees this). Not part of the wire codec (that's
/// `encoding.zig`'s job, and it has no dup helper of its own since neither
/// `Encoder`/`Decoder` ever needs one internally) — a small bookkeeping-only
/// utility local to this module's Publish-decode path.
fn dupNodeId(a: std.mem.Allocator, v: encoding.NodeId) std.mem.Allocator.Error!encoding.NodeId {
    return switch (v) {
        .numeric => |n| .{ .numeric = n },
        .guid => |n| .{ .guid = n },
        .string => |n| .{ .string = .{ .namespace = n.namespace, .id = if (n.id) |s| try a.dupe(u8, s) else null } },
        .byte_string => |n| .{ .byte_string = .{ .namespace = n.namespace, .id = if (n.id) |s| try a.dupe(u8, s) else null } },
    };
}

/// Classify and decode each `NotificationMessage.NotificationData[i]`
/// (`ExtensionObject`) by its `TypeId` — shared by `Subscription.publish`/
/// `.republish` (OPC 10000-4 §5.13.5/§5.13.6 both deliver the same
/// `NotificationMessage` shape). Does not touch `notification_data` itself
/// (the caller frees that raw form afterwards via `services.
/// freeNotificationMessage`, once every entry's body has been decoded out of
/// it here).
fn decodeNotifications(allocator: std.mem.Allocator, notification_data: ?[]const encoding.ExtensionObject) services.ServiceError![]const Notification {
    const data = notification_data orelse &.{};
    // The composite decoders do not free a half-built value, so the whole
    // decode goes through a tracker and a failure frees every block.
    var tracker: DecodeTracker = .{ .backing = allocator };
    defer tracker.deinit();
    errdefer tracker.freeAll();
    const ta = tracker.allocator();
    var list = try std.ArrayList(Notification).initCapacity(ta, data.len);
    for (data) |eo| {
        if (services.nodeIdEql(eo.type_id, services.type_id.data_change_notification)) {
            var r: std.Io.Reader = .fixed(eo.body);
            var d = encoding.Decoder.init(&r, ta);
            list.appendAssumeCapacity(.{ .data_change = try services.decodeDataChangeNotification(&d) });
        } else if (services.nodeIdEql(eo.type_id, services.type_id.status_change_notification)) {
            var r: std.Io.Reader = .fixed(eo.body);
            var d = encoding.Decoder.init(&r, ta);
            list.appendAssumeCapacity(.{ .status_change = try services.decodeStatusChangeNotification(&d) });
        } else if (services.nodeIdEql(eo.type_id, services.type_id.event_notification_list)) {
            var r: std.Io.Reader = .fixed(eo.body);
            var d = encoding.Decoder.init(&r, ta);
            list.appendAssumeCapacity(.{ .event = try services.decodeEventNotificationList(&d) });
        } else {
            list.appendAssumeCapacity(.{ .unrecognized = try dupNodeId(ta, eo.type_id) });
        }
    }
    return try list.toOwnedSlice(ta);
}

/// One `Publish`/`Republish` round trip's decoded payload (OPC 10000-4
/// §5.13.5/§5.13.6) — owned; free with `freePublishResult`.
pub const PublishResult = struct {
    subscription_id: u32,
    sequence_number: u32,
    publish_time: encoding.DateTime,
    /// `true` if the server has more notifications already queued for this
    /// subscription right now — the caller may want to `publish()` again
    /// immediately rather than however it'd normally pace the loop.
    more_notifications: bool,
    /// The decoded `NotificationMessage.NotificationData` — see
    /// `Notification`.
    notifications: []const Notification,
    /// `PublishResponse.AvailableSequenceNumbers` (informational: sequence
    /// numbers this subscription still has queued server-side). `publish`
    /// already handles acknowledging the sequence number *this* result
    /// carries on the *next* `publish()` call — nothing to do with this
    /// field unless the caller wants to reason about backlog itself.
    available_sequence_numbers: ?[]const u32,
    /// `PublishResponse.Results` — the status of each acknowledgement this
    /// call's request piggy-backed (`null` on the first `publish()` call, or
    /// any `republish()`, when there was nothing pending to acknowledge yet).
    ack_results: ?[]const encoding.StatusCode,
};

/// Frees a `PublishResult` returned by `Subscription.publish`/`.republish`.
pub fn freePublishResult(a: std.mem.Allocator, r: PublishResult) void {
    freeNotificationSlice(a, r.notifications);
    if (r.available_sequence_numbers) |s| a.free(s);
    if (r.ack_results) |s| a.free(s);
}

/// CreateSubscription/ModifySubscription/SetPublishingMode/
/// DeleteSubscriptions (OPC 10000-4 §5.13.2-4/§5.13.8), CreateMonitoredItems/
/// DeleteMonitoredItems (§5.12.2/§5.12.6), and the Publish/Republish loop
/// (§5.13.5/§5.13.6) for one subscription on `session`.
pub const Subscription = struct {
    session: *Session,
    allocator: std.mem.Allocator = undefined,
    subscription_id: u32 = 0,
    revised_publishing_interval: f64 = 0,
    revised_lifetime_count: u32 = 0,
    revised_max_keep_alive_count: u32 = 0,
    /// Sequence numbers this client has received (via `publish`/`republish`)
    /// but not yet acknowledged to the server. OPC 10000-4 §5.13.5:
    /// acknowledgement piggy-backs the *next* `PublishRequest` rather than a
    /// separate round trip, so `publish()` drains this into that request's
    /// `SubscriptionAcknowledgements` and clears it at the start of every
    /// call — the one exception being the very first call, which has nothing
    /// to drain yet.
    pending_acks: std.ArrayList(u32) = .empty,
    /// `ClientHandle` -> `MonitoredItemId` correlation, populated by
    /// `createMonitoredItems` for whichever items the server actually
    /// created (a Bad `MonitoredItemCreateResult.StatusCode` is skipped —
    /// nothing to correlate for an item that doesn't exist server-side).
    /// `findMonitoredItem` looks a `MonitoredItemNotification.client_handle`
    /// pulled out of a `publish()` result back up in this table.
    monitored_items: std.ArrayList(MonitoredItemHandle) = .empty,

    pub const MonitoredItemHandle = struct {
        client_handle: u32,
        monitored_item_id: u32,
    };

    pub const CreateOptions = struct {
        /// Milliseconds; the server may revise this (`revised_publishing_
        /// interval`) — 1s is open62541/node-opcua's client-default ballpark.
        requested_publishing_interval_ms: f64 = 1000,
        requested_lifetime_count: u32 = 10_000,
        requested_max_keep_alive_count: u32 = 10,
        /// 0 = no limit.
        max_notifications_per_publish: u32 = 0,
        publishing_enabled: bool = true,
        priority: u8 = 0,
        timeout_hint_ms: u32 = 10_000,
    };

    /// CreateSubscription (OPC 10000-4 §5.13.2).
    pub fn create(session: *Session, allocator: std.mem.Allocator, options: CreateOptions) services.ServiceError!Subscription {
        return burn.run(burn.req_burn, services.ServiceError!Subscription, createBody, .{ session, allocator, options });
    }

    fn createBody(session: *Session, allocator: std.mem.Allocator, options: CreateOptions) services.ServiceError!Subscription {
        var sub: Subscription = .{ .session = session, .allocator = allocator };
        const request: services.CreateSubscriptionRequest = .{
            .request_header = session.channel.io.nextRequestHeader(session.authentication_token, options.timeout_hint_ms),
            .requested_publishing_interval = options.requested_publishing_interval_ms,
            .requested_lifetime_count = options.requested_lifetime_count,
            .requested_max_keep_alive_count = options.requested_max_keep_alive_count,
            .max_notifications_per_publish = options.max_notifications_per_publish,
            .publishing_enabled = options.publishing_enabled,
            .priority = options.priority,
        };
        const response = try services.Channel.call(
            &session.channel.io,
            .message,
            services.type_id.create_subscription_request,
            services.CreateSubscriptionRequest,
            request,
            services.encodeCreateSubscriptionRequest,
            services.CreateSubscriptionResponse,
            services.type_id.create_subscription_response,
            services.decodeCreateSubscriptionResponse,
            services.result_fns.create_subscription,
        );
        defer services.freeCreateSubscriptionResponse(allocator, response);
        sub.subscription_id = response.subscription_id;
        sub.revised_publishing_interval = response.revised_publishing_interval;
        sub.revised_lifetime_count = response.revised_lifetime_count;
        sub.revised_max_keep_alive_count = response.revised_max_keep_alive_count;
        return sub;
    }

    pub const ModifyOptions = struct {
        requested_publishing_interval_ms: f64,
        requested_lifetime_count: u32,
        requested_max_keep_alive_count: u32,
        max_notifications_per_publish: u32 = 0,
        priority: u8 = 0,
        timeout_hint_ms: u32 = 10_000,
    };

    /// ModifySubscription (OPC 10000-4 §5.13.3).
    pub fn modify(sub: *Subscription, options: ModifyOptions) services.ServiceError!void {
        return burn.run(burn.req_burn, services.ServiceError!void, modifyBody, .{ sub, options });
    }

    fn modifyBody(sub: *Subscription, options: ModifyOptions) services.ServiceError!void {
        const request: services.ModifySubscriptionRequest = .{
            .request_header = sub.session.channel.io.nextRequestHeader(sub.session.authentication_token, options.timeout_hint_ms),
            .subscription_id = sub.subscription_id,
            .requested_publishing_interval = options.requested_publishing_interval_ms,
            .requested_lifetime_count = options.requested_lifetime_count,
            .requested_max_keep_alive_count = options.requested_max_keep_alive_count,
            .max_notifications_per_publish = options.max_notifications_per_publish,
            .priority = options.priority,
        };
        const response = try services.Channel.call(
            &sub.session.channel.io,
            .message,
            services.type_id.modify_subscription_request,
            services.ModifySubscriptionRequest,
            request,
            services.encodeModifySubscriptionRequest,
            services.ModifySubscriptionResponse,
            services.type_id.modify_subscription_response,
            services.decodeModifySubscriptionResponse,
            services.result_fns.modify_subscription,
        );
        defer services.freeModifySubscriptionResponse(sub.allocator, response);
        sub.revised_publishing_interval = response.revised_publishing_interval;
        sub.revised_lifetime_count = response.revised_lifetime_count;
        sub.revised_max_keep_alive_count = response.revised_max_keep_alive_count;
    }

    /// SetPublishingMode (OPC 10000-4 §5.13.4) for just this subscription —
    /// the service itself operates on a list (see `Session.setPublishingMode`
    /// for the multi-subscription form).
    pub fn setPublishingMode(sub: *Subscription, enabled: bool) services.ServiceError!void {
        return burn.run(burn.req_burn, services.ServiceError!void, setPublishingModeBody, .{ sub, enabled });
    }

    fn setPublishingModeBody(sub: *Subscription, enabled: bool) services.ServiceError!void {
        const response = try sub.session.setPublishingMode(&.{sub.subscription_id}, enabled);
        services.freeSetPublishingModeResponse(sub.allocator, response);
    }

    /// DeleteSubscriptions (OPC 10000-4 §5.13.8) for just this subscription.
    /// After this call `sub` no longer names anything server-side; only
    /// `deinit` (freeing local bookkeeping) is safe to call on it.
    pub fn delete(sub: *Subscription) services.ServiceError!void {
        return burn.run(burn.req_burn, services.ServiceError!void, deleteBody, .{sub});
    }

    fn deleteBody(sub: *Subscription) services.ServiceError!void {
        const response = try sub.session.deleteSubscriptions(&.{sub.subscription_id});
        services.freeDeleteSubscriptionsResponse(sub.allocator, response);
    }

    pub const MonitoredItemSpec = struct {
        node_id: encoding.NodeId,
        attribute_id: u32 = services.attribute_id.value,
        /// Caller-chosen; echoed back on every `MonitoredItemNotification`
        /// for this item (OPC 10000-4 §5.12.1.3) — `findMonitoredItem`
        /// correlates it back to `MonitoredItemCreateResult.
        /// monitored_item_id`. Must be unique within this `Subscription`.
        client_handle: u32,
        /// Milliseconds; `-1` (the OPC UA convention this defaults to) asks
        /// the server for its fastest practical rate — the common "just tell
        /// me when it changes" case. The server may revise this down to the
        /// Subscription's own publishing interval or up to a minimum it
        /// enforces (`MonitoredItemCreateResult.revised_sampling_interval`).
        sampling_interval_ms: f64 = -1,
        queue_size: u32 = 1,
        discard_oldest: bool = true,
        monitoring_mode: services.MonitoringMode = .reporting,
    };

    /// CreateMonitoredItems (OPC 10000-4 §5.12.2), no filter (`services.
    /// no_filter` — deadband/event filters are out of this module's scope,
    /// same as F1's crypto non-goal doc comment). Records a `ClientHandle` ->
    /// `MonitoredItemId` entry in `monitored_items` for every `spec` the
    /// server actually created (skips ones whose `MonitoredItemCreateResult.
    /// status_code` came back Bad). Caller frees the returned response with
    /// `services.freeCreateMonitoredItemsResponse`.
    pub fn createMonitoredItems(sub: *Subscription, specs: []const MonitoredItemSpec, timestamps_to_return: services.TimestampsToReturn) services.ServiceError!services.CreateMonitoredItemsResponse {
        return burn.run(burn.req_burn, services.ServiceError!services.CreateMonitoredItemsResponse, createMonitoredItemsBody, .{ sub, specs, timestamps_to_return });
    }

    fn createMonitoredItemsBody(sub: *Subscription, specs: []const MonitoredItemSpec, timestamps_to_return: services.TimestampsToReturn) services.ServiceError!services.CreateMonitoredItemsResponse {
        var items = try std.ArrayList(services.MonitoredItemCreateRequest).initCapacity(sub.allocator, specs.len);
        defer items.deinit(sub.allocator);
        for (specs) |spec| {
            items.appendAssumeCapacity(.{
                .item_to_monitor = .{
                    .node_id = spec.node_id,
                    .attribute_id = spec.attribute_id,
                    .index_range = null,
                    .data_encoding = .{ .namespace_index = 0, .name = null },
                },
                .monitoring_mode = spec.monitoring_mode,
                .requested_parameters = .{
                    .client_handle = spec.client_handle,
                    .sampling_interval = spec.sampling_interval_ms,
                    .filter = services.no_filter,
                    .queue_size = spec.queue_size,
                    .discard_oldest = spec.discard_oldest,
                },
            });
        }
        const request: services.CreateMonitoredItemsRequest = .{
            .request_header = sub.session.channel.io.nextRequestHeader(sub.session.authentication_token, 10_000),
            .subscription_id = sub.subscription_id,
            .timestamps_to_return = timestamps_to_return,
            .items_to_create = items.items,
        };
        const response = try services.Channel.call(
            &sub.session.channel.io,
            .message,
            services.type_id.create_monitored_items_request,
            services.CreateMonitoredItemsRequest,
            request,
            services.encodeCreateMonitoredItemsRequest,
            services.CreateMonitoredItemsResponse,
            services.type_id.create_monitored_items_response,
            services.decodeCreateMonitoredItemsResponse,
            services.result_fns.create_monitored_items,
        );
        errdefer services.freeCreateMonitoredItemsResponse(sub.allocator, response);
        // One result per item, in order (§5.12.2.2); anything else cannot be
        // correlated, so the bookkeeping stays as it was.
        if ((if (response.results) |r| r.len else 0) != specs.len) {
            return error.ResultCountMismatch;
        }
        if (response.results) |results| {
            for (results, 0..) |r, i| {
                if (services.isBad(r.status_code)) continue;
                try sub.monitored_items.append(sub.allocator, .{ .client_handle = specs[i].client_handle, .monitored_item_id = r.monitored_item_id });
            }
        }
        return response;
    }

    /// DeleteMonitoredItems (OPC 10000-4 §5.12.6). Drops every matching
    /// `monitored_items` bookkeeping entry regardless of the per-item result
    /// status — a caller asking to delete something this `Subscription` no
    /// longer has a record of is harmless, but keeping a stale entry around
    /// after asking the server to delete it would be worse (a later
    /// notification could never legitimately arrive for it again). Caller
    /// frees the returned response with `services.
    /// freeDeleteMonitoredItemsResponse`.
    pub fn deleteMonitoredItems(sub: *Subscription, monitored_item_ids: []const u32) services.ServiceError!services.DeleteMonitoredItemsResponse {
        return burn.run(burn.req_burn, services.ServiceError!services.DeleteMonitoredItemsResponse, deleteMonitoredItemsBody, .{ sub, monitored_item_ids });
    }

    fn deleteMonitoredItemsBody(sub: *Subscription, monitored_item_ids: []const u32) services.ServiceError!services.DeleteMonitoredItemsResponse {
        const request: services.DeleteMonitoredItemsRequest = .{
            .request_header = sub.session.channel.io.nextRequestHeader(sub.session.authentication_token, 10_000),
            .subscription_id = sub.subscription_id,
            .monitored_item_ids = monitored_item_ids,
        };
        const response = try services.Channel.call(
            &sub.session.channel.io,
            .message,
            services.type_id.delete_monitored_items_request,
            services.DeleteMonitoredItemsRequest,
            request,
            services.encodeDeleteMonitoredItemsRequest,
            services.DeleteMonitoredItemsResponse,
            services.type_id.delete_monitored_items_response,
            services.decodeDeleteMonitoredItemsResponse,
            services.result_fns.delete_monitored_items,
        );
        var i: usize = 0;
        while (i < sub.monitored_items.items.len) {
            var found = false;
            for (monitored_item_ids) |id| {
                if (sub.monitored_items.items[i].monitored_item_id == id) {
                    found = true;
                    break;
                }
            }
            if (found) {
                _ = sub.monitored_items.swapRemove(i);
            } else {
                i += 1;
            }
        }
        return response;
    }

    pub const MonitoredItemModifySpec = struct {
        monitored_item_id: u32,
        /// The (possibly new) `ClientHandle`: OPC 10000-4 §5.12.3 carries it in
        /// the modified parameters, so a modify may re-label an item. Pass the
        /// current handle to keep it. Must stay unique within this `Subscription`:
        /// this is NOT checked (a duplicate makes `findMonitoredItem` return the
        /// first entry). open62541's client does not enforce it either: it
        /// assigns the client handles itself (`ua_client_subscriptions.c`, "Set a
        /// unique ClientHandle") and a caller-chosen one is simply stored.
        client_handle: u32,
        sampling_interval_ms: f64 = -1,
        queue_size: u32 = 1,
        discard_oldest: bool = true,
    };

    /// ModifyMonitoredItems (OPC 10000-4 §5.12.3), no filter. For every item
    /// whose `MonitoredItemModifyResult.status_code` is not Bad the
    /// `monitored_items` entry takes over the spec's `client_handle` (the server
    /// stores it, so later notifications carry it); a Bad result leaves the
    /// entry as it was. Caller frees the response with
    /// `services.freeModifyMonitoredItemsResponse`.
    pub fn modifyMonitoredItems(sub: *Subscription, specs: []const MonitoredItemModifySpec, timestamps_to_return: services.TimestampsToReturn) services.ServiceError!services.ModifyMonitoredItemsResponse {
        return burn.run(burn.req_burn, services.ServiceError!services.ModifyMonitoredItemsResponse, modifyMonitoredItemsBody, .{ sub, specs, timestamps_to_return });
    }

    fn modifyMonitoredItemsBody(sub: *Subscription, specs: []const MonitoredItemModifySpec, timestamps_to_return: services.TimestampsToReturn) services.ServiceError!services.ModifyMonitoredItemsResponse {
        var items = try std.ArrayList(services.MonitoredItemModifyRequest).initCapacity(sub.allocator, specs.len);
        defer items.deinit(sub.allocator);
        for (specs) |spec| {
            items.appendAssumeCapacity(.{
                .monitored_item_id = spec.monitored_item_id,
                .requested_parameters = .{
                    .client_handle = spec.client_handle,
                    .sampling_interval = spec.sampling_interval_ms,
                    .filter = services.no_filter,
                    .queue_size = spec.queue_size,
                    .discard_oldest = spec.discard_oldest,
                },
            });
        }
        const request: services.ModifyMonitoredItemsRequest = .{
            .request_header = sub.session.channel.io.nextRequestHeader(sub.session.authentication_token, 10_000),
            .subscription_id = sub.subscription_id,
            .timestamps_to_return = timestamps_to_return,
            .items_to_modify = items.items,
        };
        const response = try services.Channel.call(
            &sub.session.channel.io,
            .message,
            services.type_id.modify_monitored_items_request,
            services.ModifyMonitoredItemsRequest,
            request,
            services.encodeModifyMonitoredItemsRequest,
            services.ModifyMonitoredItemsResponse,
            services.type_id.modify_monitored_items_response,
            services.decodeModifyMonitoredItemsResponse,
            services.result_fns.modify_monitored_items,
        );
        // One result per item, in order (§5.12.3.2); anything else cannot be
        // correlated, so the handle table stays as it was.
        if ((if (response.results) |r| r.len else 0) != specs.len) {
            services.freeModifyMonitoredItemsResponse(sub.allocator, response);
            return error.ResultCountMismatch;
        }
        if (response.results) |results| {
            for (results, 0..) |r, i| {
                if (services.isBad(r.status_code)) continue;
                for (sub.monitored_items.items) |*h| {
                    if (h.monitored_item_id == specs[i].monitored_item_id) h.client_handle = specs[i].client_handle;
                }
            }
        }
        return response;
    }

    /// SetMonitoringMode (OPC 10000-4 §5.12.4): switch the named items between
    /// `disabled`, `sampling` and `reporting`. One `StatusCode` per id in the
    /// response (a stale id is a Bad entry, not a failed call). Caller frees
    /// the response with `services.freeSetMonitoringModeResponse`.
    pub fn setMonitoringMode(sub: *Subscription, monitoring_mode: services.MonitoringMode, monitored_item_ids: []const u32) services.ServiceError!services.SetMonitoringModeResponse {
        return burn.run(burn.req_burn, services.ServiceError!services.SetMonitoringModeResponse, setMonitoringModeBody, .{ sub, monitoring_mode, monitored_item_ids });
    }

    fn setMonitoringModeBody(sub: *Subscription, monitoring_mode: services.MonitoringMode, monitored_item_ids: []const u32) services.ServiceError!services.SetMonitoringModeResponse {
        const request: services.SetMonitoringModeRequest = .{
            .request_header = sub.session.channel.io.nextRequestHeader(sub.session.authentication_token, 10_000),
            .subscription_id = sub.subscription_id,
            .monitoring_mode = monitoring_mode,
            .monitored_item_ids = monitored_item_ids,
        };
        return services.Channel.call(
            &sub.session.channel.io,
            .message,
            services.type_id.set_monitoring_mode_request,
            services.SetMonitoringModeRequest,
            request,
            services.encodeSetMonitoringModeRequest,
            services.SetMonitoringModeResponse,
            services.type_id.set_monitoring_mode_response,
            services.decodeSetMonitoringModeResponse,
            services.result_fns.set_monitoring_mode,
        );
    }

    /// Look up the `MonitoredItemId` a `MonitoredItemNotification.
    /// client_handle` (from a decoded `.data_change` `Notification`)
    /// correlates to — the "which monitored item was this?" ergonomic helper
    /// `createMonitoredItems` populates the bookkeeping for.
    pub fn findMonitoredItem(sub: *const Subscription, client_handle: u32) ?u32 {
        for (sub.monitored_items.items) |mih| {
            if (mih.client_handle == client_handle) return mih.monitored_item_id;
        }
        return null;
    }

    pub const PublishOptions = struct {
        /// `RequestHeader.TimeoutHint`, milliseconds. `0` (the default) means
        /// "no timeout": Publish is meant to long-poll (OPC 10000-4 §5.13.5) —
        /// the server itself bounds how long it holds the request open,
        /// around `revised_max_keep_alive_count * revised_publishing_interval`.
        timeout_hint_ms: u32 = 0,
    };

    /// Publish (OPC 10000-4 §5.13.5): send one `PublishRequest` —
    /// acknowledging whatever sequence number the previous `publish`/
    /// `republish` call on this `Subscription` returned (see `pending_acks`)
    /// — and decode the response's `NotificationMessage`. The caller is
    /// expected to call this in a loop: each call blocks (a normal
    /// request/response over the same `Channel` every other service uses)
    /// until the server has something to report or its keep-alive interval
    /// elapses. Nothing further to do beyond freeing the returned
    /// `PublishResult` with `freePublishResult` — acknowledgement bookkeeping
    /// is handled automatically on the *next* call.
    pub fn publish(sub: *Subscription, options: PublishOptions) services.ServiceError!PublishResult {
        return burn.run(burn.req_burn, services.ServiceError!PublishResult, publishBody, .{ sub, options });
    }

    fn publishBody(sub: *Subscription, options: PublishOptions) services.ServiceError!PublishResult {
        var acks = try std.ArrayList(services.SubscriptionAcknowledgement).initCapacity(sub.allocator, sub.pending_acks.items.len);
        defer acks.deinit(sub.allocator);
        for (sub.pending_acks.items) |seq| acks.appendAssumeCapacity(.{ .subscription_id = sub.subscription_id, .sequence_number = seq });
        sub.pending_acks.clearRetainingCapacity();

        const request: services.PublishRequest = .{
            .request_header = sub.session.channel.io.nextRequestHeader(sub.session.authentication_token, options.timeout_hint_ms),
            .subscription_acknowledgements = if (acks.items.len == 0) null else acks.items,
        };
        const response = try services.Channel.call(
            &sub.session.channel.io,
            .message,
            services.type_id.publish_request,
            services.PublishRequest,
            request,
            services.encodePublishRequest,
            services.PublishResponse,
            services.type_id.publish_response,
            services.decodePublishResponse,
            services.result_fns.publish,
        );
        services.freeResponseHeader(sub.allocator, response.response_header);
        errdefer {
            if (response.available_sequence_numbers) |s| sub.allocator.free(s);
            services.freeNotificationMessage(sub.allocator, response.notification_message);
            if (response.results) |r| sub.allocator.free(r);
            if (response.diagnostic_infos) |infos| {
                for (infos) |di| services.freeDiagnosticInfo(sub.allocator, di);
                sub.allocator.free(infos);
            }
        }

        const notifications = try decodeNotifications(sub.allocator, response.notification_message.notification_data);
        errdefer freeNotificationSlice(sub.allocator, notifications);

        try sub.pending_acks.append(sub.allocator, response.notification_message.sequence_number);

        const sequence_number = response.notification_message.sequence_number;
        const publish_time = response.notification_message.publish_time;
        services.freeNotificationMessage(sub.allocator, response.notification_message);
        if (response.diagnostic_infos) |infos| {
            for (infos) |di| services.freeDiagnosticInfo(sub.allocator, di);
            sub.allocator.free(infos);
        }

        return .{
            .subscription_id = response.subscription_id,
            .sequence_number = sequence_number,
            .publish_time = publish_time,
            .more_notifications = response.more_notifications,
            .notifications = notifications,
            .available_sequence_numbers = response.available_sequence_numbers,
            .ack_results = response.results,
        };
    }

    pub const RepublishOptions = struct {
        timeout_hint_ms: u32 = 10_000,
    };

    /// Republish (OPC 10000-4 §5.13.6): re-request a `NotificationMessage`
    /// the server already sent once but this client never acknowledged (its
    /// sequence number is still in `PublishResponse.AvailableSequenceNumbers`
    /// server-side — e.g. after a dropped/reconnected `Channel`). The
    /// returned message still needs acknowledging like any other `publish()`
    /// result — this queues its sequence number onto `pending_acks` the same
    /// way.
    pub fn republish(sub: *Subscription, retransmit_sequence_number: u32, options: RepublishOptions) services.ServiceError!PublishResult {
        return burn.run(burn.req_burn, services.ServiceError!PublishResult, republishBody, .{ sub, retransmit_sequence_number, options });
    }

    fn republishBody(sub: *Subscription, retransmit_sequence_number: u32, options: RepublishOptions) services.ServiceError!PublishResult {
        const request: services.RepublishRequest = .{
            .request_header = sub.session.channel.io.nextRequestHeader(sub.session.authentication_token, options.timeout_hint_ms),
            .subscription_id = sub.subscription_id,
            .retransmit_sequence_number = retransmit_sequence_number,
        };
        const response = try services.Channel.call(
            &sub.session.channel.io,
            .message,
            services.type_id.republish_request,
            services.RepublishRequest,
            request,
            services.encodeRepublishRequest,
            services.RepublishResponse,
            services.type_id.republish_response,
            services.decodeRepublishResponse,
            services.result_fns.republish,
        );
        services.freeResponseHeader(sub.allocator, response.response_header);
        errdefer services.freeNotificationMessage(sub.allocator, response.notification_message);

        const notifications = try decodeNotifications(sub.allocator, response.notification_message.notification_data);
        errdefer freeNotificationSlice(sub.allocator, notifications);

        const sequence_number = response.notification_message.sequence_number;
        const publish_time = response.notification_message.publish_time;
        // Appended while the message is still owned here: freeing it first
        // would let the `errdefer` above free it a second time.
        try sub.pending_acks.append(sub.allocator, sequence_number);
        services.freeNotificationMessage(sub.allocator, response.notification_message);

        return .{
            .subscription_id = sub.subscription_id,
            .sequence_number = sequence_number,
            .publish_time = publish_time,
            .more_notifications = false,
            .notifications = notifications,
            .available_sequence_numbers = null,
            .ack_results = null,
        };
    }

    /// Frees local bookkeeping (`pending_acks`/`monitored_items`) — does
    /// *not* call `delete` (this module never does I/O implicitly); safe to
    /// call whether or not `delete`/`Session.deleteSubscriptions` was called
    /// first, or if `create` never succeeded.
    pub fn deinit(sub: *Subscription) void {
        sub.pending_acks.deinit(sub.allocator);
        sub.monitored_items.deinit(sub.allocator);
    }
};

// ── tests ──
//
// There was a `test "smoke" { try std.testing.expect(true); }` here. It was
// deleted rather than given an assertion: a test named for no subject, in the
// file that IS this module's test root, cannot fail and anchors nothing (the
// aggregation `test` at the top of this file is what drags the submodules'
// tests in, and the offline flow below is the real smoke test). Its only
// effect was to make the module's test count one larger than its coverage.

test "full offline flow: OPN -> CreateSession -> ActivateSession -> CloseSession -> CLO" {
    // No real socket / Docker available in this sandbox for a LIVE
    // open62541 interop run (see SPEC/README verification notes) — this
    // drives the exact same client call sequence a live run would, against
    // a hand-rendered "server" byte stream instead of a real one. Response
    // request-ids (1..4) match the order `SecureChannel.open`/`Session.
    // create`/`.activate`/`.close` issue requests in.
    const testing = std.testing;

    const render = struct {
        fn frame(w: *std.Io.Writer, message_type: transport.MessageType, request_id: u32, comptime Body: type, body: Body, comptime encodeFn: fn (*encoding.Encoder, Body) encoding.EncodeError!void, type_id: encoding.NodeId) !void {
            var body_alloc = std.Io.Writer.Allocating.init(testing.allocator);
            defer body_alloc.deinit();
            var e = encoding.Encoder.init(&body_alloc.writer);
            try e.writer.writeInt(u32, 7, .little); // SecureChannelId (0 on the very first OPN response is also acceptable; using the real id throughout is simplest here)
            switch (message_type) {
                .open_secure_channel => {
                    try e.encodeString(services.security_policy_none_uri);
                    try e.encodeByteString(null);
                    try e.encodeByteString(null);
                },
                else => try e.writer.writeInt(u32, 3, .little), // TokenId
            }
            try e.writer.writeInt(u32, request_id, .little); // SequenceNumber
            try e.writer.writeInt(u32, request_id, .little); // RequestId
            try e.encodeNodeId(type_id);
            try encodeFn(&e, body);
            const frame_body = body_alloc.writer.buffered();
            var conn = transport.Connection.init(undefined, w);
            try conn.sendChunk(.{ .message_type = message_type, .chunk_type = .final, .message_size = 8 + @as(u32, @intCast(frame_body.len)) }, frame_body);
        }
    }.frame;

    var server_buf: [4096]u8 = undefined;
    var server_w: std.Io.Writer = .fixed(&server_buf);

    try render(&server_w, .open_secure_channel, 1, services.OpenSecureChannelResponse, .{
        .response_header = .{ .timestamp = 0, .request_handle = 1, .service_result = 0, .service_diagnostics = .{}, .string_table = null, .additional_header = services.no_additional_header },
        .server_protocol_version = 0,
        .security_token = .{ .channel_id = 7, .token_id = 3, .created_at = 0, .revised_lifetime = 3_600_000 },
        .server_nonce = &.{},
    }, services.encodeOpenSecureChannelResponse, services.type_id.open_secure_channel_response);

    const endpoints = [_]services.EndpointDescription{.{
        .endpoint_url = "opc.tcp://localhost:4840",
        .server = .{
            .application_uri = "urn:test:server",
            .product_uri = null,
            .application_name = .{},
            .application_type = .server,
            .gateway_server_uri = null,
            .discovery_profile_uri = null,
            .discovery_urls = null,
        },
        .server_certificate = null,
        .security_mode = .none,
        .security_policy_uri = services.security_policy_none_uri,
        .user_identity_tokens = &.{.{
            .policy_id = "open62541-anonymous-policy",
            .token_type = .anonymous,
            .issued_token_type = null,
            .issuer_endpoint_url = null,
            .security_policy_uri = null,
        }},
        .transport_profile_uri = null,
        .security_level = 0,
    }};
    try render(&server_w, .message, 2, services.CreateSessionResponse, .{
        .response_header = .{ .timestamp = 0, .request_handle = 2, .service_result = 0, .service_diagnostics = .{}, .string_table = null, .additional_header = services.no_additional_header },
        .session_id = .{ .numeric = .{ .namespace = 1, .id = 100 } },
        .authentication_token = .{ .numeric = .{ .namespace = 1, .id = 200 } },
        .revised_session_timeout = 1_200_000.0,
        .server_nonce = &.{1},
        .server_certificate = null,
        .server_endpoints = &endpoints,
    }, services.encodeCreateSessionResponse, services.type_id.create_session_response);

    try render(&server_w, .message, 3, services.ActivateSessionResponse, .{
        .response_header = .{ .timestamp = 0, .request_handle = 3, .service_result = 0, .service_diagnostics = .{}, .string_table = null, .additional_header = services.no_additional_header },
        .server_nonce = &.{2},
        .results = null,
        .diagnostic_infos = null,
    }, services.encodeActivateSessionResponse, services.type_id.activate_session_response);

    const ns_array = [_]?[]const u8{"http://opcfoundation.org/UA/"};
    const read_results = [_]encoding.DataValue{
        .{ .value = .{ .scalar = .{ .date_time = 132223104000000000 } }, .status = 0 },
        .{ .value = .{ .array = .{ .items = .{ .string = &ns_array } } }, .status = 0 },
    };
    try render(&server_w, .message, 4, services.ReadResponse, .{
        .response_header = .{ .timestamp = 0, .request_handle = 4, .service_result = 0, .service_diagnostics = .{}, .string_table = null, .additional_header = services.no_additional_header },
        .results = &read_results,
        .diagnostic_infos = null,
    }, services.encodeReadResponse, services.type_id.read_response);

    const write_results = [_]encoding.StatusCode{0};
    try render(&server_w, .message, 5, services.WriteResponse, .{
        .response_header = .{ .timestamp = 0, .request_handle = 5, .service_result = 0, .service_diagnostics = .{}, .string_table = null, .additional_header = services.no_additional_header },
        .results = &write_results,
        .diagnostic_infos = null,
    }, services.encodeWriteResponse, services.type_id.write_response);

    const browse_refs = [_]services.ReferenceDescription{.{
        .reference_type_id = .{ .numeric = .{ .namespace = 0, .id = 35 } },
        .is_forward = true,
        .node_id = .{ .node_id = .{ .numeric = .{ .namespace = 0, .id = 2253 } } },
        .browse_name = .{ .namespace_index = 0, .name = "Server" },
        .display_name = .{ .locale = "en", .text = "Server" },
        .node_class = .object,
        .type_definition = .{ .node_id = .{ .numeric = .{ .namespace = 0, .id = 2004 } } },
    }};
    const browse_results = [_]services.BrowseResult{.{ .status_code = 0, .continuation_point = "\x01", .references = &browse_refs }};
    try render(&server_w, .message, 6, services.BrowseResponse, .{
        .response_header = .{ .timestamp = 0, .request_handle = 6, .service_result = 0, .service_diagnostics = .{}, .string_table = null, .additional_header = services.no_additional_header },
        .results = &browse_results,
        .diagnostic_infos = null,
    }, services.encodeBrowseResponse, services.type_id.browse_response);

    const browse_next_refs = [_]services.ReferenceDescription{.{
        .reference_type_id = .{ .numeric = .{ .namespace = 0, .id = 35 } },
        .is_forward = true,
        .node_id = .{ .node_id = .{ .numeric = .{ .namespace = 0, .id = 2254 } } },
        .browse_name = .{ .namespace_index = 0, .name = "Types" },
        .display_name = .{ .locale = "en", .text = "Types" },
        .node_class = .object,
        .type_definition = .{ .node_id = .{ .numeric = .{ .namespace = 0, .id = 61 } } },
    }};
    const browse_next_results = [_]services.BrowseResult{.{ .status_code = 0, .continuation_point = null, .references = &browse_next_refs }};
    try render(&server_w, .message, 7, services.BrowseNextResponse, .{
        .response_header = .{ .timestamp = 0, .request_handle = 7, .service_result = 0, .service_diagnostics = .{}, .string_table = null, .additional_header = services.no_additional_header },
        .results = &browse_next_results,
        .diagnostic_infos = null,
    }, services.encodeBrowseNextResponse, services.type_id.browse_next_response);

    const call_output_args = [_]encoding.Variant{.{ .scalar = .{ .int32 = 7 } }};
    const call_input_results = [_]encoding.StatusCode{0};
    const call_results = [_]services.CallMethodResult{.{
        .status_code = 0,
        .input_argument_results = &call_input_results,
        .input_argument_diagnostic_infos = null,
        .output_arguments = &call_output_args,
    }};
    try render(&server_w, .message, 8, services.CallResponse, .{
        .response_header = .{ .timestamp = 0, .request_handle = 8, .service_result = 0, .service_diagnostics = .{}, .string_table = null, .additional_header = services.no_additional_header },
        .results = &call_results,
        .diagnostic_infos = null,
    }, services.encodeCallResponse, services.type_id.call_response);

    try render(&server_w, .message, 9, services.CloseSessionResponse, .{
        .response_header = .{ .timestamp = 0, .request_handle = 9, .service_result = 0, .service_diagnostics = .{}, .string_table = null, .additional_header = services.no_additional_header },
    }, services.encodeCloseSessionResponse, services.type_id.close_session_response);

    var client_out_buf: [4096]u8 = undefined;
    var client_out_w: std.Io.Writer = .fixed(&client_out_buf);
    var client_in_r: std.Io.Reader = .fixed(server_w.buffered());
    var conn = transport.Connection.init(&client_in_r, &client_out_w);

    var ch: SecureChannel = undefined;
    try SecureChannel.open(&conn, testing.allocator, .{}, &ch);
    try testing.expectEqual(@as(u32, 7), ch.io.channel_id);
    try testing.expectEqual(@as(u32, 3), ch.io.token_id);

    var session = try Session.create(&ch, testing.allocator, .{
        .client_description = .{
            .application_uri = "urn:zig-libs:opcua:client",
            .product_uri = "urn:zig-libs:opcua",
            .application_name = .{ .locale = "en", .text = "zig-libs opcua client" },
            .application_type = .client,
            .gateway_server_uri = null,
            .discovery_profile_uri = null,
            .discovery_urls = null,
        },
        .endpoint_url = "opc.tcp://localhost:4840",
    });
    defer session.deinit();

    try testing.expectEqualDeep(encoding.NodeId{ .numeric = .{ .namespace = 1, .id = 100 } }, session.session_id);
    try testing.expectEqualDeep(encoding.NodeId{ .numeric = .{ .namespace = 1, .id = 200 } }, session.authentication_token);
    try testing.expectEqualStrings("open62541-anonymous-policy", session.findAnonymousPolicyId().?);

    try session.activate(null);

    // Read: one general `session.read` call covering both a scalar
    // DateTime (i=2258, Value) and a Variant-array String read (i=2255,
    // NamespaceArray) in the same request — exercises `readAttribute`
    // separately isn't needed here since it's just `session.read` with a
    // single-element `nodes_to_read` (see the dedicated unit test in
    // `services.zig` for `ReadResponse`'s Variant-array decode path).
    const read_nodes = [_]services.ReadValueId{
        .{ .node_id = .{ .numeric = .{ .namespace = 0, .id = 2258 } }, .attribute_id = services.attribute_id.value, .index_range = null, .data_encoding = .{ .namespace_index = 0, .name = null } },
        .{ .node_id = .{ .numeric = .{ .namespace = 0, .id = 2255 } }, .attribute_id = services.attribute_id.value, .index_range = null, .data_encoding = .{ .namespace_index = 0, .name = null } },
    };
    const read_resp = try session.read(&read_nodes, .{});
    defer services.freeReadResponse(testing.allocator, read_resp);
    try testing.expectEqual(@as(encoding.DateTime, 132223104000000000), read_resp.results.?[0].value.?.scalar.date_time);
    try testing.expectEqualStrings("http://opcfoundation.org/UA/", read_resp.results.?[1].value.?.array.items.string.?[0].?);

    // Write: one WriteValue, expect a Good status back.
    const write_nodes = [_]services.WriteValue{.{
        .node_id = .{ .numeric = .{ .namespace = 2, .id = 42 } },
        .attribute_id = services.attribute_id.value,
        .index_range = null,
        .value = .{ .value = .{ .scalar = .{ .double = 3.5 } } },
    }};
    const write_resp = try session.write(&write_nodes);
    defer services.freeWriteResponse(testing.allocator, write_resp);
    try testing.expectEqual(@as(usize, 1), write_resp.results.?.len);
    try testing.expect(!services.isBad(write_resp.results.?[0]));

    // Browse: the Objects folder (i=85) — expect "Server" among the
    // references, and a non-empty continuation_point to page with BrowseNext.
    const browse_nodes = [_]services.BrowseDescription{.{
        .node_id = .{ .numeric = .{ .namespace = 0, .id = 85 } },
        .browse_direction = .forward,
        .reference_type_id = services.null_node_id,
        .include_subtypes = true,
        .node_class_mask = 0,
        .result_mask = 0x3f,
    }};
    const browse_resp = try session.browse(&browse_nodes, .{});
    defer services.freeBrowseResponse(testing.allocator, browse_resp);
    try testing.expectEqualStrings("Server", browse_resp.results.?[0].references.?[0].browse_name.name.?);
    const cp = browse_resp.results.?[0].continuation_point.?;

    // BrowseNext: page using the continuation point above.
    const cps = [_]?[]const u8{cp};
    const browse_next_resp = try session.browseNext(&cps, false);
    defer services.freeBrowseNextResponse(testing.allocator, browse_next_resp);
    try testing.expectEqualStrings("Types", browse_next_resp.results.?[0].references.?[0].browse_name.name.?);

    // Call: one method, one output argument.
    const call_args = [_]encoding.Variant{.{ .scalar = .{ .int32 = 3 } }};
    const call_methods = [_]services.CallMethodRequest{.{
        .object_id = .{ .numeric = .{ .namespace = 1, .id = 100 } },
        .method_id = .{ .numeric = .{ .namespace = 1, .id = 101 } },
        .input_arguments = &call_args,
    }};
    const call_resp = try session.call(&call_methods);
    defer services.freeCallResponse(testing.allocator, call_resp);
    try testing.expectEqual(@as(i32, 7), call_resp.results.?[0].output_arguments.?[0].scalar.int32);

    try session.close(false);
    try ch.close(); // CLO: fire-and-forget, no response read
}

test "Session.readAttribute: single-node/single-attribute ergonomic helper" {
    // Isolated from the full OPN/CreateSession/ActivateSession handshake —
    // builds a `SecureChannel`/`Session` directly over a synthetic MSG
    // response, the same way `services.zig`'s own `Channel.call` test
    // constructs a bare `Channel` without going through `SecureChannel.open`.
    const testing = std.testing;

    var srv_body_buf: [256]u8 = undefined;
    var srv_body_w: std.Io.Writer = .fixed(&srv_body_buf);
    var srv_e = encoding.Encoder.init(&srv_body_w);
    try srv_e.writer.writeInt(u32, 7, .little); // SecureChannelId
    try srv_e.writer.writeInt(u32, 3, .little); // TokenId
    try srv_e.writer.writeInt(u32, 1, .little); // SequenceNumber
    try srv_e.writer.writeInt(u32, 1, .little); // RequestId
    try srv_e.encodeNodeId(services.type_id.read_response);
    try services.encodeReadResponse(&srv_e, .{
        .response_header = .{ .timestamp = 0, .request_handle = 1, .service_result = 0, .service_diagnostics = .{}, .string_table = null, .additional_header = services.no_additional_header },
        .results = &[_]encoding.DataValue{.{ .value = .{ .scalar = .{ .double = 21.5 } }, .status = 0 }},
        .diagnostic_infos = null,
    });
    const srv_body = srv_body_w.buffered();

    var srv_chunk_buf: [256]u8 = undefined;
    var srv_chunk_w: std.Io.Writer = .fixed(&srv_chunk_buf);
    var srv_conn = transport.Connection.init(undefined, &srv_chunk_w);
    try srv_conn.sendChunk(.{ .message_type = .message, .chunk_type = .final, .message_size = 8 + @as(u32, @intCast(srv_body.len)) }, srv_body);

    var out_buf: [256]u8 = undefined;
    var out_w: std.Io.Writer = .fixed(&out_buf);
    var in_r: std.Io.Reader = .fixed(srv_chunk_w.buffered());
    var conn = transport.Connection.init(&in_r, &out_w);
    var ch: SecureChannel = .{ .io = .{ .conn = &conn, .allocator = testing.allocator, .channel_id = 7, .token_id = 3 } };
    var session: Session = .{ .channel = &ch, .allocator = testing.allocator, .authentication_token = services.null_node_id };

    const dv = try session.readAttribute(.{ .numeric = .{ .namespace = 2, .id = 42 } }, services.attribute_id.value);
    defer encoding.freeDataValue(testing.allocator, dv);
    try testing.expectEqual(@as(f64, 21.5), dv.value.?.scalar.double);
}

test "SecureChannel.open refuses a server certificate or an own key outside the policy band, before any I/O" {
    const testing = std.testing;
    const test_cert = @import("test_cert.zig");
    var conn: transport.Connection = undefined; // never touched: the gate runs first
    var ch: SecureChannel = undefined;
    var buf: [2048]u8 = undefined;
    var prng = std.Random.DefaultCsprng.init(@as([32]u8, @splat(0x21)));
    for ([_]usize{ 1024, 2047, 4097 }) |bits| {
        const der = test_cert.withModulusBits(&buf, bits);
        try testing.expectError(error.KeyLengthOutOfPolicy, SecureChannel.open(&conn, testing.allocator, .{ .security = .{
            .policy = .basic256sha256,
            .mode = .sign_and_encrypt,
            .server_certificate = der,
            .random = prng.random(),
        } }, &ch));
    }
    // An own key out of band is refused the same way (a 1024-bit client).
    var creds: security.ClientCredentials = undefined;
    try security.ClientCredentials.generateSelfSigned(testing.allocator, prng.random(), .{
        .modulus_bits = 1024,
        .insecure_allow_key_length_outside_policy = true,
        .common_name = "short-client",
        .not_before = "260101000000Z",
        .not_after = "270101000000Z",
    }, &creds);
    defer creds.deinit(testing.allocator);
    try testing.expectError(error.KeyLengthOutOfPolicy, SecureChannel.open(&conn, testing.allocator, .{ .security = .{
        .policy = .basic256sha256,
        .mode = .sign,
        .credentials = &creds,
        .server_certificate = test_cert.withModulusBits(&buf, 2048),
        .random = prng.random(),
    } }, &ch));
}

test "secure offline self-consistency: sealed OPN handshake (Basic256Sha256/SignAndEncrypt) -> derived keys agree -> symmetric MSG round-trip" {
    // Drives the REAL client code path (`SecureChannel.open` +
    // `Channel.call`) with SecurityMode=SignAndEncrypt against a
    // hand-played "server" that uses this module's own seal/open functions
    // with the roles swapped — proving the two directions of the asymmetric
    // OPN exchange and the P-SHA256-derived symmetric keys are mutually
    // consistent end-to-end. (The LIVE open62541 secure interop test below
    // is the independent oracle; this one runs offline everywhere.)
    const testing = std.testing;
    var prng = std.Random.DefaultCsprng.init(@as([32]u8, @splat(42)));
    const random = prng.random();

    // Small keys keep this fast in Debug; nothing below hardcodes 2048-bit
    // lengths (they're all derived from the certificates' moduli).
    var client_creds: security.ClientCredentials = undefined;
    try security.ClientCredentials.generateSelfSigned(
        testing.allocator,
        random,
        .{
            .modulus_bits = 1024,
            .insecure_allow_key_length_outside_policy = true,
            .common_name = "secure-selftest-client",
            .not_before = "260101000000Z",
            .not_after = "270101000000Z",
            .application_uri = "urn:zig-libs:opcua:client",
        },
        &client_creds,
    );
    defer client_creds.deinit(testing.allocator);
    var server_creds: security.ClientCredentials = undefined;
    try security.ClientCredentials.generateSelfSigned(
        testing.allocator,
        random,
        .{
            .modulus_bits = 1280,
            .insecure_allow_key_length_outside_policy = true,
            .common_name = "secure-selftest-server",
            .not_before = "260101000000Z",
            .not_after = "270101000000Z",
        },
        &server_creds,
    );
    defer server_creds.deinit(testing.allocator);

    const server_nonce = "server-nonce-abcdefghijklmnopqrs"; // 32 bytes

    // ── Pre-render the sealed OPN response (the server's first reply;
    // request id 1). The seal is deterministic in structure, so it can be
    // rendered before the client's request exists.
    var opn_resp_alloc = std.Io.Writer.Allocating.init(testing.allocator);
    defer opn_resp_alloc.deinit();
    var opn_e = encoding.Encoder.init(&opn_resp_alloc.writer);
    try opn_e.writer.writeInt(u32, 7, .little); // SecureChannelId
    try security.encodeAsymmetricAlgorithmSecurityHeader(&opn_e, .{
        .security_policy_uri = security.SecurityPolicy.basic256sha256.uri(),
        .sender_certificate = server_creds.certificate_der,
        .receiver_certificate_thumbprint = &security.certificateThumbprint(client_creds.certificate_der),
    });
    const opn_resp_enc_offset = opn_resp_alloc.writer.buffered().len;
    try opn_e.writer.writeInt(u32, 1, .little); // SequenceNumber
    try opn_e.writer.writeInt(u32, 1, .little); // RequestId
    try opn_e.encodeNodeId(services.type_id.open_secure_channel_response);
    try services.encodeOpenSecureChannelResponse(&opn_e, .{
        .response_header = .{ .timestamp = 0, .request_handle = 1, .service_result = 0, .service_diagnostics = .{}, .string_table = null, .additional_header = services.no_additional_header },
        .server_protocol_version = 0,
        .security_token = .{ .channel_id = 7, .token_id = 3, .created_at = 0, .revised_lifetime = 3_600_000 },
        .server_nonce = server_nonce,
    });
    const sealed_opn_resp = try security.sealAsymmetricMessage(
        testing.allocator,
        .basic256sha256,
        random,
        transport.MessageType.open_secure_channel.code(),
        opn_resp_alloc.writer.buffered(),
        opn_resp_enc_offset,
        &server_creds, // the server signs with ITS key…
        client_creds.certificate_der, // …and encrypts to the CLIENT's certificate
    );
    defer testing.allocator.free(sealed_opn_resp);

    // ── Client: real SecureChannel.open over the sealed response.
    var client_out_buf: [8192]u8 = undefined;
    var client_out_w: std.Io.Writer = .fixed(&client_out_buf);
    var client_in_r: std.Io.Reader = .fixed(sealed_opn_resp);
    var conn = transport.Connection.init(&client_in_r, &client_out_w);

    // The client's nonce is the first draw from `random` once `open` starts.
    var nonce_prng = prng;
    var expected_nonce: [32]u8 = undefined;
    nonce_prng.random().bytes(&expected_nonce);
    var ch: SecureChannel = undefined;
    try SecureChannel.open(
        &conn,
        testing.allocator,
        .{
            .security = .{
                .policy = .basic256sha256,
                .insecure_allow_key_length_outside_policy = true,
                .mode = .sign_and_encrypt,
                .credentials = &client_creds,
                .server_certificate = server_creds.certificate_der,
                .random = random,
            },
        },
        &ch,
    );
    try testing.expectEqual(@as(u32, 7), ch.io.channel_id);
    try testing.expectEqual(@as(u32, 3), ch.io.token_id);
    try testing.expect(ch.io.security.?.keys != null);

    // ── Server side: open the client's sealed OPN request with the server
    // key + the client certificate, and check every security field.
    const opn_req_wire = client_out_w.buffered();
    try testing.expectEqualSlices(u8, "OPN", opn_req_wire[0..3]);
    try testing.expectEqual(opn_req_wire.len, std.mem.readInt(u32, opn_req_wire[4..8], .little));
    const opn_req_plain = try security.openAsymmetricMessage(
        testing.allocator,
        .basic256sha256,
        opn_req_wire[0..8],
        opn_req_wire[8..],
        &server_creds.private_key,
        client_creds.certificate_der,
    );
    defer testing.allocator.free(opn_req_plain);

    var req_r: std.Io.Reader = .fixed(opn_req_plain);
    try testing.expectEqual(@as(u32, 0), try req_r.takeInt(u32, .little)); // SecureChannelId (0 on the first OPN)
    var req_d = encoding.Decoder.init(&req_r, testing.allocator);
    const req_hdr = try security.decodeAsymmetricAlgorithmSecurityHeader(&req_d);
    defer security.freeAsymmetricAlgorithmSecurityHeader(testing.allocator, req_hdr);
    try testing.expectEqualStrings(security.SecurityPolicy.basic256sha256.uri(), req_hdr.security_policy_uri.?);
    try testing.expectEqualSlices(u8, client_creds.certificate_der, req_hdr.sender_certificate.?);
    try testing.expectEqualSlices(u8, &security.certificateThumbprint(server_creds.certificate_der), req_hdr.receiver_certificate_thumbprint.?);
    try testing.expectEqual(@as(u32, 1), try req_r.takeInt(u32, .little)); // SequenceNumber
    try testing.expectEqual(@as(u32, 1), try req_r.takeInt(u32, .little)); // RequestId
    const req_type = try req_d.decodeNodeId();
    try testing.expectEqualDeep(services.type_id.open_secure_channel_request, req_type);
    const opn_req = try services.decodeOpenSecureChannelRequest(&req_d);
    defer services.freeOpenSecureChannelRequest(testing.allocator, opn_req);
    try testing.expectEqual(services.MessageSecurityMode.sign_and_encrypt, opn_req.security_mode);
    try testing.expectEqual(@as(usize, 32), opn_req.client_nonce.?.len);
    try testing.expectEqualSlices(u8, &expected_nonce, opn_req.client_nonce.?);

    // The server's independent P-SHA256 derivation from the exchanged
    // nonces must agree byte-for-byte with the client's channel keys.
    const server_keys = security.deriveKeys(opn_req.client_nonce.?, server_nonce, .basic256sha256);
    try testing.expectEqualSlices(u8, std.mem.asBytes(&ch.io.security.?.keys.?), std.mem.asBytes(&server_keys));

    // ── Symmetric MSG round-trip through the real Channel.call path:
    // pre-render a sealed CloseSessionResponse (request id 2) with the
    // server-direction keys.
    var msg_resp_alloc = std.Io.Writer.Allocating.init(testing.allocator);
    defer msg_resp_alloc.deinit();
    var msg_e = encoding.Encoder.init(&msg_resp_alloc.writer);
    try msg_e.writer.writeInt(u32, 7, .little); // SecureChannelId
    try msg_e.writer.writeInt(u32, 3, .little); // TokenId
    try msg_e.writer.writeInt(u32, 2, .little); // SequenceNumber
    try msg_e.writer.writeInt(u32, 2, .little); // RequestId
    try msg_e.encodeNodeId(services.type_id.close_session_response);
    try services.encodeCloseSessionResponse(&msg_e, .{
        .response_header = .{ .timestamp = 0, .request_handle = 2, .service_result = 0, .service_diagnostics = .{}, .string_table = null, .additional_header = services.no_additional_header },
    });
    const sealed_msg_resp = try security.symmetricSignAndEncrypt(
        testing.allocator,
        transport.MessageType.message.code(),
        msg_resp_alloc.writer.buffered(),
        .sign_and_encrypt,
        &server_keys,
        .server_to_client,
    );
    defer testing.allocator.free(sealed_msg_resp);

    const msg_req_start = client_out_w.buffered().len;
    client_in_r = .fixed(sealed_msg_resp); // conn holds the pointer — swap the stream in place

    const close_resp = try services.Channel.call(
        &ch.io,
        .message,
        services.type_id.close_session_request,
        services.CloseSessionRequest,
        .{ .request_header = ch.io.nextRequestHeader(services.null_node_id, 0), .delete_subscriptions = false },
        services.encodeCloseSessionRequest,
        services.CloseSessionResponse,
        services.type_id.close_session_response,
        services.decodeCloseSessionResponse,
        services.result_fns.close_session,
    );
    services.freeCloseSessionResponse(testing.allocator, close_resp);
    try testing.expectEqual(@as(encoding.StatusCode, 0), close_resp.response_header.service_result);

    // And the client's outgoing MSG chunk opens cleanly with the
    // server-side keys (sender direction = client).
    const msg_req_wire = client_out_w.buffered()[msg_req_start..];
    try testing.expectEqualSlices(u8, "MSG", msg_req_wire[0..3]);
    const msg_req_plain = try security.symmetricDecryptAndVerify(
        testing.allocator,
        msg_req_wire[0..8],
        msg_req_wire[8..],
        .sign_and_encrypt,
        &server_keys,
        .client_to_server,
    );
    defer testing.allocator.free(msg_req_plain);
    try testing.expectEqual(@as(u32, 7), std.mem.readInt(u32, msg_req_plain[0..4], .little)); // SecureChannelId
    try testing.expectEqual(@as(u32, 3), std.mem.readInt(u32, msg_req_plain[4..8], .little)); // TokenId
    try testing.expectEqual(@as(u32, 2), std.mem.readInt(u32, msg_req_plain[8..12], .little)); // SequenceNumber
    try testing.expectEqual(@as(u32, 2), std.mem.readInt(u32, msg_req_plain[12..16], .little)); // RequestId
}

test "Subscription offline flow: CreateSubscription -> CreateMonitoredItems -> Publish(DataChangeNotification) -> ack next Publish -> DeleteSubscriptions" {
    // Same technique as the "full offline flow" test above: hand-render a
    // sequence of MSG responses (all ride plain `.message` chunks — none of
    // Part 5's services are OPN/CLO-framed) and drive `Subscription` against
    // them over a bare `SecureChannel`/`Session`, the same way the
    // `Session.readAttribute` test above drives a bare `Channel` without
    // `SecureChannel.open`'s full handshake.
    const testing = std.testing;

    const render = struct {
        fn frame(w: *std.Io.Writer, request_id: u32, comptime Body: type, body: Body, comptime encodeFn: fn (*encoding.Encoder, Body) encoding.EncodeError!void, type_id: encoding.NodeId) !void {
            var body_alloc = std.Io.Writer.Allocating.init(testing.allocator);
            defer body_alloc.deinit();
            var e = encoding.Encoder.init(&body_alloc.writer);
            try e.writer.writeInt(u32, 7, .little); // SecureChannelId
            try e.writer.writeInt(u32, 3, .little); // TokenId
            try e.writer.writeInt(u32, request_id, .little); // SequenceNumber
            try e.writer.writeInt(u32, request_id, .little); // RequestId
            try e.encodeNodeId(type_id);
            try encodeFn(&e, body);
            const frame_body = body_alloc.writer.buffered();
            var conn = transport.Connection.init(undefined, w);
            try conn.sendChunk(.{ .message_type = .message, .chunk_type = .final, .message_size = 8 + @as(u32, @intCast(frame_body.len)) }, frame_body);
        }
    }.frame;

    var server_buf: [8192]u8 = undefined;
    var server_w: std.Io.Writer = .fixed(&server_buf);

    try render(&server_w, 1, services.CreateSubscriptionResponse, .{
        .response_header = .{ .timestamp = 0, .request_handle = 1, .service_result = 0, .service_diagnostics = .{}, .string_table = null, .additional_header = services.no_additional_header },
        .subscription_id = 1,
        .revised_publishing_interval = 250.0,
        .revised_lifetime_count = 10000,
        .revised_max_keep_alive_count = 10,
    }, services.encodeCreateSubscriptionResponse, services.type_id.create_subscription_response);

    const cmi_results = [_]services.MonitoredItemCreateResult{.{
        .status_code = 0,
        .monitored_item_id = 1,
        .revised_sampling_interval = 250.0,
        .revised_queue_size = 1,
        .filter_result = services.no_filter,
    }};
    try render(&server_w, 2, services.CreateMonitoredItemsResponse, .{
        .response_header = .{ .timestamp = 0, .request_handle = 2, .service_result = 0, .service_diagnostics = .{}, .string_table = null, .additional_header = services.no_additional_header },
        .results = &cmi_results,
        .diagnostic_infos = null,
    }, services.encodeCreateMonitoredItemsResponse, services.type_id.create_monitored_items_response);

    var dcn_buf: [256]u8 = undefined;
    var dcn_w: std.Io.Writer = .fixed(&dcn_buf);
    var dcn_e = encoding.Encoder.init(&dcn_w);
    const mi_notifications = [_]services.MonitoredItemNotification{.{
        .client_handle = 1,
        .value = .{ .value = .{ .scalar = .{ .date_time = 132223104000000000 } }, .status = 0 },
    }};
    try services.encodeDataChangeNotification(&dcn_e, .{ .monitored_items = &mi_notifications, .diagnostic_infos = null });
    const notif_data_1 = [_]encoding.ExtensionObject{.{ .type_id = services.type_id.data_change_notification, .encoding = .byte_string, .body = dcn_w.buffered() }};
    try render(&server_w, 3, services.PublishResponse, .{
        .response_header = .{ .timestamp = 0, .request_handle = 3, .service_result = 0, .service_diagnostics = .{}, .string_table = null, .additional_header = services.no_additional_header },
        .subscription_id = 1,
        .available_sequence_numbers = null,
        .more_notifications = false,
        .notification_message = .{ .sequence_number = 1, .publish_time = 0, .notification_data = &notif_data_1 },
        .results = null,
        .diagnostic_infos = null,
    }, services.encodePublishResponse, services.type_id.publish_response);

    const ack_results = [_]encoding.StatusCode{0};
    try render(&server_w, 4, services.PublishResponse, .{
        .response_header = .{ .timestamp = 0, .request_handle = 4, .service_result = 0, .service_diagnostics = .{}, .string_table = null, .additional_header = services.no_additional_header },
        .subscription_id = 1,
        .available_sequence_numbers = null,
        .more_notifications = false,
        .notification_message = .{ .sequence_number = 2, .publish_time = 0, .notification_data = null }, // keep-alive
        .results = &ack_results, // ack of sequence 1 succeeded
        .diagnostic_infos = null,
    }, services.encodePublishResponse, services.type_id.publish_response);

    const del_results = [_]encoding.StatusCode{0};
    try render(&server_w, 5, services.DeleteSubscriptionsResponse, .{
        .response_header = .{ .timestamp = 0, .request_handle = 5, .service_result = 0, .service_diagnostics = .{}, .string_table = null, .additional_header = services.no_additional_header },
        .results = &del_results,
        .diagnostic_infos = null,
    }, services.encodeDeleteSubscriptionsResponse, services.type_id.delete_subscriptions_response);

    var client_out_buf: [8192]u8 = undefined;
    var client_out_w: std.Io.Writer = .fixed(&client_out_buf);
    var client_in_r: std.Io.Reader = .fixed(server_w.buffered());
    var conn = transport.Connection.init(&client_in_r, &client_out_w);
    var ch: SecureChannel = .{ .io = .{ .conn = &conn, .allocator = testing.allocator, .channel_id = 7, .token_id = 3 } };
    var session: Session = .{ .channel = &ch, .allocator = testing.allocator, .authentication_token = services.null_node_id };

    var sub = try Subscription.create(&session, testing.allocator, .{ .requested_publishing_interval_ms = 250.0 });
    defer sub.deinit();
    try testing.expectEqual(@as(u32, 1), sub.subscription_id);
    try testing.expectEqual(@as(f64, 250.0), sub.revised_publishing_interval);

    const cmi_specs = [_]Subscription.MonitoredItemSpec{.{
        .node_id = .{ .numeric = .{ .namespace = 0, .id = 2258 } },
        .client_handle = 1,
        .sampling_interval_ms = 250.0,
    }};
    const cmi_resp = try sub.createMonitoredItems(&cmi_specs, .both);
    defer services.freeCreateMonitoredItemsResponse(testing.allocator, cmi_resp);
    try testing.expectEqual(@as(usize, 1), sub.monitored_items.items.len);
    try testing.expectEqual(@as(u32, 1), sub.findMonitoredItem(1).?);

    // First publish: nothing pending to acknowledge yet, returns a
    // DataChangeNotification whose client_handle correlates back to
    // monitored_item_id 1 via `findMonitoredItem`.
    try testing.expectEqual(@as(usize, 0), sub.pending_acks.items.len);
    const pub1 = try sub.publish(.{});
    defer freePublishResult(testing.allocator, pub1);
    try testing.expectEqual(@as(usize, 1), pub1.notifications.len);
    try testing.expect(pub1.notifications[0] == .data_change);
    const dc = pub1.notifications[0].data_change;
    try testing.expectEqual(@as(usize, 1), dc.monitored_items.?.len);
    try testing.expectEqual(@as(u32, 1), dc.monitored_items.?[0].client_handle);
    try testing.expectEqual(@as(u32, 1), sub.findMonitoredItem(dc.monitored_items.?[0].client_handle).?);
    try testing.expectEqual(@as(encoding.DateTime, 132223104000000000), dc.monitored_items.?[0].value.value.?.scalar.date_time);
    // Sequence number 1 is now queued to be acknowledged on the *next* Publish.
    try testing.expectEqual(@as(usize, 1), sub.pending_acks.items.len);
    try testing.expectEqual(@as(u32, 1), sub.pending_acks.items[0]);

    // Second publish: drains+acks seq 1, gets back a keep-alive (empty
    // notification_data) plus that ack's result.
    const pub2 = try sub.publish(.{});
    defer freePublishResult(testing.allocator, pub2);
    try testing.expectEqual(@as(usize, 0), pub2.notifications.len);
    try testing.expectEqual(@as(usize, 1), pub2.ack_results.?.len);
    try testing.expect(!services.isBad(pub2.ack_results.?[0]));
    // This response's own new sequence number (2) is now queued for next time.
    try testing.expectEqual(@as(usize, 1), sub.pending_acks.items.len);
    try testing.expectEqual(@as(u32, 2), sub.pending_acks.items[0]);

    try sub.delete();
}

// ── LIVE open62541 interop (the real oracle) ────────────────────────────────
// Not gated behind offline-only: this exercises the exact same client code
// path against a real `open62541` server (`docker.io/open62541/open62541`,
// its default `server_ctt` demo binary — `--enableUnencrypted
// --enableAnonymous` already baked into the image's CMD, so SecurityMode#None
// + Anonymous both just work). Skips loudly (`std.debug.print` + `error.
// SkipZigTest`, never silently) when `podman` or the image isn't available —
// see the module's part-3 implementation report for whether this actually
// ran in a given environment.

const live_container_base = "opcua-zig-libs-live-test";
const live_subs_container_base = "opcua-zig-libs-live-test-subs";
const live_secure_container_base = "opcua-zig-libs-live-test-secure";

/// One live run's identity: a container name unique to the process and port,
/// and an ephemeral host port the container's 4840 is published on, so two test
/// runs at once (two worktrees, a test run next to a mutation run) never share a
/// name or a port. The fixed name and `--network host` used to make them
/// collide.
const LiveRun = struct {
    name_buf: [112]u8 = undefined,
    name_len: usize = 0,
    port: u16 = 0,
    publish_buf: [32]u8 = undefined,
    publish_len: usize = 0,
    url_buf: [48]u8 = undefined,
    url_len: usize = 0,

    /// Picks a free loopback port (bind to port 0, read it back, release it).
    fn init(io: std.Io, base: []const u8) !LiveRun {
        var r: LiveRun = .{};
        const any = std.Io.net.IpAddress.parse("127.0.0.1", 0) catch unreachable;
        var listener = try any.listen(io, .{ .reuse_address = true });
        r.port = listener.socket.address.getPort();
        listener.socket.close(io);
        r.name_len = (try std.fmt.bufPrint(&r.name_buf, "{s}-{d}-{d}", .{ base, std.os.linux.getpid(), r.port })).len;
        r.publish_len = (try std.fmt.bufPrint(&r.publish_buf, "127.0.0.1:{d}:4840", .{r.port})).len;
        r.url_len = (try std.fmt.bufPrint(&r.url_buf, "opc.tcp://127.0.0.1:{d}/", .{r.port})).len;
        return r;
    }

    fn name(r: *const LiveRun) []const u8 {
        return r.name_buf[0..r.name_len];
    }

    fn publish(r: *const LiveRun) []const u8 {
        return r.publish_buf[0..r.publish_len];
    }

    fn url(r: *const LiveRun) []const u8 {
        return r.url_buf[0..r.url_len];
    }
};

/// True once the container's log says the TCP layer listens. A published port
/// accepts connections before the server inside is up, so a connect is no
/// readiness signal any more; the log is.
fn waitListening(gpa: std.mem.Allocator, io: std.Io, name: []const u8) bool {
    var attempt: usize = 0;
    while (attempt < 60) : (attempt += 1) {
        if (runPodman(gpa, io, &.{ "logs", name })) |res| {
            defer res.deinit(gpa);
            if (std.mem.indexOf(u8, res.stdout, "listening") != null or
                std.mem.indexOf(u8, res.stderr, "listening") != null) return true;
        } else |_| {}
        sleepMs(250);
    }
    return false;
}

const PodmanResult = struct {
    exit_code: ?u8,
    stdout: []u8,
    stderr: []u8,

    fn deinit(self: PodmanResult, gpa: std.mem.Allocator) void {
        gpa.free(self.stdout);
        gpa.free(self.stderr);
    }
};

/// Run `podman <args...>`, capturing stdout/stderr. `error.SkipZigTest` if
/// `podman` itself can't be spawned (not installed / not on PATH) — the
/// caller decides whether a non-zero exit code is also skip-worthy.
fn runPodman(gpa: std.mem.Allocator, io: std.Io, args: []const []const u8) !PodmanResult {
    var argv = try gpa.alloc([]const u8, args.len + 1);
    defer gpa.free(argv);
    argv[0] = "podman";
    @memcpy(argv[1..], args);

    var child = std.process.spawn(io, .{
        .argv = argv,
        .stdin = .ignore,
        .stdout = .pipe,
        .stderr = .pipe,
    }) catch return error.SkipZigTest;

    var out_buf: [4096]u8 = undefined;
    var stdout_reader = child.stdout.?.reader(io, &out_buf);
    const stdout = try stdout_reader.interface.allocRemaining(gpa, .unlimited);
    errdefer gpa.free(stdout);

    var err_buf: [4096]u8 = undefined;
    var stderr_reader = child.stderr.?.reader(io, &err_buf);
    const stderr = try stderr_reader.interface.allocRemaining(gpa, .unlimited);
    errdefer gpa.free(stderr);

    const term = try child.wait(io);
    return .{
        .exit_code = switch (term) {
            .exited => |code| code,
            else => null,
        },
        .stdout = stdout,
        .stderr = stderr,
    };
}

/// Linux raw syscall (no libc dependency — matches this repo's
/// `std.os.linux.nanosleep` convention, e.g. `ssh/src/transport.zig`,
/// `mqtt/src/broker.zig`) — this test's only Linux-specific bit; podman
/// itself is Linux/macOS(+Podman Desktop) but the container network mode
/// (`--network host`) this test relies on is Linux-only anyway.
fn sleepMs(ms: u64) void {
    var ts: std.os.linux.timespec = .{ .sec = @intCast(ms / 1000), .nsec = @intCast((ms % 1000) * 1_000_000) };
    _ = std.os.linux.nanosleep(&ts, null);
}

/// Best-effort stop+remove of a live-test container by name — used both as
/// leftover-cleanup before starting and as the `defer`'d teardown after
/// (including on test failure: registered right after the container starts).
fn stopContainer(gpa: std.mem.Allocator, io: std.Io, name: []const u8) void {
    var result = runPodman(gpa, io, &.{ "stop", "-t", "1", name }) catch return;
    result.deinit(gpa);
}

test "LIVE open62541 interop: connect -> OPN(None) -> CreateSession -> ActivateSession -> Read/Browse/Write/Call -> close" {
    const testing = std.testing;
    const gpa = testing.allocator;

    var threaded = std.Io.Threaded.init(gpa, .{});
    defer threaded.deinit();
    const io = threaded.io();

    const run = try LiveRun.init(io, live_container_base);
    // A container of the same name (the same process and port) cannot exist
    // unless this process left it; best-effort.
    stopContainer(gpa, io, run.name());

    var run_result = runPodman(gpa, io, &.{
        "run",    "--rm",     "-d", "-p", run.publish(),
        "--name", run.name(),
        "--pull=never", // fail fast (not "hang pulling") if the image is missing
        server_interop.image,
    }) catch |err| switch (err) {
        error.SkipZigTest => {
            if (verboseSkip()) std.debug.print("\nLIVE opcua interop test SKIPPED: `podman` is not available in this environment.\n", .{});
            return error.SkipZigTest;
        },
        else => return err,
    };
    defer run_result.deinit(gpa);
    if (run_result.exit_code != 0) {
        if (verboseSkip()) std.debug.print(
            "\nLIVE opcua interop test SKIPPED: `podman run` failed (image not pulled / podman unusable here).\nstderr: {s}\n",
            .{run_result.stderr},
        );
        return error.SkipZigTest;
    }
    defer stopContainer(gpa, io, run.name());

    // Wait for the server's opc.tcp listener to come up (container start is
    // asynchronous; the demo server takes a moment to initialize its address
    // space before `TCP network layer listening` — observed ~0.2-1s locally).
    if (!waitListening(gpa, io, run.name())) {
        if (verboseSkip()) std.debug.print("\nLIVE opcua interop test SKIPPED: the server did not report listening within 15s.\n", .{});
        return error.SkipZigTest;
    }
    var stream: std.Io.net.Stream = blk: {
        var attempt: usize = 0;
        while (attempt < 60) : (attempt += 1) {
            const addr = std.Io.net.IpAddress.parse("127.0.0.1", run.port) catch unreachable;
            if (addr.connect(io, .{ .mode = .stream })) |s| break :blk s else |_| {}
            sleepMs(250);
        }
        if (verboseSkip()) std.debug.print("\nLIVE opcua interop test SKIPPED: could not connect to the published port within 15s.\n", .{});
        return error.SkipZigTest;
    };
    defer stream.close(io);

    var read_buf: [8192]u8 = undefined;
    var write_buf: [8192]u8 = undefined;
    var stream_reader = stream.reader(io, &read_buf);
    var stream_writer = stream.writer(io, &write_buf);
    var conn = transport.Connection.init(&stream_reader.interface, &stream_writer.interface);
    _ = try conn.hello(.{
        .protocol_version = 0,
        .receive_buffer_size = 65536,
        .send_buffer_size = 65536,
        .max_message_size = 0,
        .max_chunk_count = 0,
        .endpoint_url = run.url(),
    });

    var ch: SecureChannel = undefined;
    try SecureChannel.open(&conn, gpa, .{}, &ch);
    defer ch.close() catch {}; // CLO: fire-and-forget, no response read

    var session = try Session.create(&ch, gpa, .{
        .client_description = .{
            .application_uri = "urn:zig-libs:opcua:client",
            .product_uri = "urn:zig-libs:opcua",
            .application_name = .{ .locale = "en", .text = "zig-libs opcua client" },
            .application_type = .client,
            .gateway_server_uri = null,
            .discovery_profile_uri = null,
            .discovery_urls = null,
        },
        .endpoint_url = run.url(),
    });
    defer session.deinit();
    try session.activate(null);
    defer session.close(false) catch {};

    // ── Read: i=2258 (Server_ServerStatus_CurrentTime) + i=2255
    // (NamespaceArray, a String[] — exercises the new Variant-array decode
    // path against a real server).
    const current_time = try session.readAttribute(.{ .numeric = .{ .namespace = 0, .id = 2258 } }, services.attribute_id.value);
    defer encoding.freeDataValue(gpa, current_time);
    try testing.expect(current_time.value != null);
    try testing.expect(current_time.value.? == .scalar);
    try testing.expect(current_time.value.?.scalar == .date_time);
    try testing.expect(current_time.value.?.scalar.date_time > 0);

    const ns_read_nodes = [_]services.ReadValueId{.{
        .node_id = .{ .numeric = .{ .namespace = 0, .id = 2255 } },
        .attribute_id = services.attribute_id.value,
        .index_range = null,
        .data_encoding = .{ .namespace_index = 0, .name = null },
    }};
    const ns_resp = try session.read(&ns_read_nodes, .{});
    defer services.freeReadResponse(gpa, ns_resp);
    const ns_array = ns_resp.results.?[0].value.?.array.items.string.?;
    var found_ua_ns = false;
    for (ns_array) |ns| {
        if (ns) |s| {
            if (std.mem.eql(u8, s, "http://opcfoundation.org/UA/")) found_ua_ns = true;
        }
    }
    try testing.expect(found_ua_ns);

    // ── NumericRange against open62541 (OPC 10000-4 §7.27), server_ctt's Demo
    // nodes (ns=1, ids 51016/51017/51018 are the Int32 scalar, Int32[10] and
    // Int32[3][3]; see its examples/server_ctt.c). One table of everything
    // open62541 answers, compared as a whole; lines marked KNOWN DIFFERENCE
    // are where this module's server answers otherwise (SPEC "NumericRange").
    {
        var obs = std.Io.Writer.Allocating.init(gpa);
        defer obs.deinit();
        const w = &obs.writer;
        const val = services.attribute_id.value;
        const arr10: encoding.NodeId = .{ .numeric = .{ .namespace = 1, .id = 51017 } };
        const mat: encoding.NodeId = .{ .numeric = .{ .namespace = 1, .id = 51018 } };
        const scalar: encoding.NodeId = .{ .numeric = .{ .namespace = 1, .id = 51016 } };
        const Op = struct {
            fn read(sess: *Session, ww: *std.Io.Writer, label: []const u8, node: encoding.NodeId, range: []const u8) !void {
                const nodes = [_]services.ReadValueId{.{ .node_id = node, .attribute_id = services.attribute_id.value, .index_range = range, .data_encoding = .{ .namespace_index = 0, .name = null } }};
                const resp = try sess.read(&nodes, .{});
                defer services.freeReadResponse(sess.allocator, resp);
                const dv = resp.results.?[0];
                try ww.print("{s}: status={x}", .{ label, dv.status orelse 0 });
                if (dv.value) |v| switch (v) {
                    .scalar => |sc| switch (sc) {
                        .int32 => |x| try ww.print(" scalar {d}", .{x}),
                        else => try ww.writeAll(" scalar ?"),
                    },
                    .array => |a| switch (a.items) {
                        .int32 => |x| {
                            try ww.writeAll(" [");
                            for (x.?, 0..) |e, i| {
                                if (i != 0) try ww.writeByte(',');
                                try ww.print("{d}", .{e});
                            }
                            try ww.writeByte(']');
                        },
                        else => try ww.writeAll(" array ?"),
                    },
                    .empty => try ww.writeAll(" empty"),
                };
                try ww.writeByte('\n');
            }
            fn write(sess: *Session, ww: *std.Io.Writer, label: []const u8, node: encoding.NodeId, range: []const u8, v: encoding.Variant) !void {
                const nodes = [_]services.WriteValue{.{ .node_id = node, .attribute_id = services.attribute_id.value, .index_range = range, .value = .{ .value = v } }};
                const resp = try sess.write(&nodes);
                defer services.freeWriteResponse(sess.allocator, resp);
                try ww.print("{s}: status={x}\n", .{ label, resp.results.?[0] });
            }
        };
        _ = val;
        try Op.read(&session, w, "read 2:4 (zeros)", arr10, "2:4");
        try Op.write(&session, w, "write 2:4 {7,8,9}", arr10, "2:4", .{ .array = .{ .items = .{ .int32 = &.{ 7, 8, 9 } } } });
        try Op.read(&session, w, "read whole", arr10, "");
        try Op.read(&session, w, "read 3:4", arr10, "3:4");
        try Op.read(&session, w, "read 8:50 (clipped)", arr10, "8:50");
        try Op.read(&session, w, "read 10 (past the end)", arr10, "10");
        try Op.read(&session, w, "read 3:3 (syntax)", arr10, "3:3");
        try Op.read(&session, w, "read 0,0 (dimension count)", arr10, "0,0");
        try Op.write(&session, w, "KNOWN DIFFERENCE write 0:1 {1} (count)", arr10, "0:1", .{ .array = .{ .items = .{ .int32 = &.{1} } } });
        try Op.write(&session, w, "KNOWN DIFFERENCE write 9:10 {1,2} (past the end)", arr10, "9:10", .{ .array = .{ .items = .{ .int32 = &.{ 1, 2 } } } });
        try Op.write(&session, w, "write 0 scalar 5", arr10, "0", .{ .scalar = .{ .int32 = 5 } });
        try Op.read(&session, w, "read whole", arr10, "");
        try Op.write(&session, w, "write 1:2,1:2 {1,2,3,4}", mat, "1:2,1:2", .{ .array = .{ .items = .{ .int32 = &.{ 1, 2, 3, 4 } } } });
        try Op.read(&session, w, "read matrix whole", mat, "");
        try Op.read(&session, w, "read 1:2,1:2", mat, "1:2,1:2");
        try Op.read(&session, w, "KNOWN DIFFERENCE read 0:1 on a 2-D array (dimension count)", mat, "0:1");
        try Op.read(&session, w, "KNOWN DIFFERENCE scalar read 0", scalar, "0");
        try Op.read(&session, w, "KNOWN DIFFERENCE scalar read 1", scalar, "1");
        try Op.write(&session, w, "KNOWN DIFFERENCE scalar write 0 {5}", scalar, "0", .{ .scalar = .{ .int32 = 5 } });
        try Op.write(&session, w, "KNOWN DIFFERENCE scalar write 1 {6}", scalar, "1", .{ .scalar = .{ .int32 = 6 } });
        try Op.read(&session, w, "scalar whole", scalar, "");
        // open62541 1.0.5 (the image's version). Differences, all on the spec's
        // side here: element-count mismatch is BadIndexRangeInvalid there
        // (this module: BadIndexRangeDataMismatch), a write past the end and a
        // range with too few dimensions are BadIndexRangeInvalid there (here
        // BadIndexRangeNoData, §7.27: "All other invalid requests with a valid
        // syntax shall result in Bad_IndexRangeNoData"), and a range on a
        // scalar is BadIndexRangeNoData there on Read and Write (here not
        // used, §7.28/§5.11.4 and node-opcua).
        const expected_table =
            \\read 2:4 (zeros): status=0 [0,0,0]
            \\write 2:4 {7,8,9}: status=0
            \\read whole: status=0 [0,0,7,8,9,0,0,0,0,0]
            \\read 3:4: status=0 [8,9]
            \\read 8:50 (clipped): status=0 [0,0]
            \\read 10 (past the end): status=80370000
            \\read 3:3 (syntax): status=80360000
            \\read 0,0 (dimension count): status=80370000
            \\KNOWN DIFFERENCE write 0:1 {1} (count): status=80360000
            \\KNOWN DIFFERENCE write 9:10 {1,2} (past the end): status=80360000
            \\write 0 scalar 5: status=0
            \\read whole: status=0 [5,0,7,8,9,0,0,0,0,0]
            \\write 1:2,1:2 {1,2,3,4}: status=0
            \\read matrix whole: status=0 [0,0,0,0,1,2,0,3,4]
            \\read 1:2,1:2: status=0 [1,2,3,4]
            \\KNOWN DIFFERENCE read 0:1 on a 2-D array (dimension count): status=80360000
            \\KNOWN DIFFERENCE scalar read 0: status=80370000
            \\KNOWN DIFFERENCE scalar read 1: status=80370000
            \\KNOWN DIFFERENCE scalar write 0 {5}: status=80370000
            \\KNOWN DIFFERENCE scalar write 1 {6}: status=80370000
            \\scalar whole: status=0 scalar 0
        ;
        if (!std.mem.eql(u8, expected_table, std.mem.trimEnd(u8, obs.written(), "\n"))) {
            std.debug.print("LIVE range table:\n{s}", .{obs.written()});
            return error.TestUnexpectedResult;
        }
    }

    // ── Browse: the Objects folder (i=85) — expect "Server" among the refs.
    const browse_nodes = [_]services.BrowseDescription{.{
        .node_id = .{ .numeric = .{ .namespace = 0, .id = 85 } },
        .browse_direction = .forward,
        .reference_type_id = services.null_node_id,
        .include_subtypes = true,
        .node_class_mask = 0,
        .result_mask = 0x3f,
    }};
    const browse_resp = try session.browse(&browse_nodes, .{});
    defer services.freeBrowseResponse(gpa, browse_resp);
    try testing.expect(!services.isBad(browse_resp.results.?[0].status_code));
    var found_server_ref = false;
    for (browse_resp.results.?[0].references orelse &.{}) |ref| {
        if (ref.browse_name.name) |name| {
            if (std.mem.eql(u8, name, "Server")) found_server_ref = true;
        }
    }
    try testing.expect(found_server_ref);

    // Page through with BrowseNext if the server handed back a continuation
    // point (harmless either way — just exercises the codepath when present).
    if (browse_resp.results.?[0].continuation_point) |cp| {
        const cps = [_]?[]const u8{cp};
        var next_resp = try session.browseNext(&cps, true); // true: release, we're done
        services.freeBrowseNextResponse(gpa, next_resp);
        _ = &next_resp;
    }

    // ── Write: i=2256 (Server_ServerStatus_State) is read-only — expect a
    // Bad status to decode cleanly, not a crash (server_ctt exposes no
    // reliably-named writable demo node across builds, so this is the
    // documented fallback rather than a genuine write+read-back).
    const write_nodes = [_]services.WriteValue{.{
        .node_id = .{ .numeric = .{ .namespace = 0, .id = 2256 } },
        .attribute_id = services.attribute_id.value,
        .index_range = null,
        .value = .{ .value = .{ .scalar = .{ .int32 = 0 } } },
    }};
    const write_resp = try session.write(&write_nodes);
    defer services.freeWriteResponse(gpa, write_resp);
    try testing.expectEqual(@as(usize, 1), write_resp.results.?.len);
    try testing.expect(services.isBad(write_resp.results.?[0]));

    // ── Call: no reliably-named demo method across server_ctt builds either
    // — call a bogus object/method NodeId and just assert the response
    // decodes cleanly (either a ServiceFault, mapped to `error.ServiceFault`,
    // or a `CallResponse` whose `CallMethodResult.status_code` is Bad).
    const call_methods = [_]services.CallMethodRequest{.{
        .object_id = .{ .numeric = .{ .namespace = 0, .id = 85 } }, // Objects (not a method)
        .method_id = .{ .numeric = .{ .namespace = 0, .id = 85 } },
        .input_arguments = null,
    }};
    if (session.call(&call_methods)) |call_resp| {
        defer services.freeCallResponse(gpa, call_resp);
        try testing.expectEqual(@as(usize, 1), call_resp.results.?.len);
        try testing.expect(services.isBad(call_resp.results.?[0].status_code));
    } else |err| {
        // Either a ServiceFault message or a Bad top-level service_result on
        // the response are both "decoded cleanly, didn't crash" outcomes.
        try testing.expect(err == error.ServiceFault or err == error.BadServiceResult);
    }

    // ── TranslateBrowsePathsToNodeIds: Root -> Objects -> Server ->
    // ServerStatus -> CurrentTime resolves to i=2258, the node read above
    // (a null ReferenceTypeId matches any reference type, §5.8.4).
    const path_names = [_][]const u8{ "Objects", "Server", "ServerStatus", "CurrentTime" };
    var path_elements: [path_names.len]services.RelativePathElement = undefined;
    for (path_names, 0..) |name, i| {
        path_elements[i] = .{ .reference_type_id = services.null_node_id, .is_inverse = false, .include_subtypes = true, .target_name = .{ .namespace_index = 0, .name = name } };
    }
    const translate_paths = [_]services.BrowsePath{.{
        .starting_node = .{ .numeric = .{ .namespace = 0, .id = 84 } }, // Root folder
        .relative_path = .{ .elements = &path_elements },
    }};
    const translate_resp = try session.translateBrowsePaths(&translate_paths);
    defer services.freeTranslateBrowsePathsToNodeIdsResponse(gpa, translate_resp);
    try testing.expect(!services.isBad(translate_resp.results.?[0].status_code));
    try testing.expect(services.nodeIdEql(.{ .numeric = .{ .namespace = 0, .id = 2258 } }, translate_resp.results.?[0].targets.?[0].target_id.node_id));

    // ── SecureChannel renewal (OpenSecureChannel, Renew): a fresh token on
    // the same channel, and the session keeps working under it.
    const token_before = ch.io.token_id;
    const channel_before = ch.io.channel_id;
    try ch.renew(1_000, .{});
    try testing.expect(ch.io.token_id != token_before);
    try testing.expectEqual(channel_before, ch.io.channel_id);
    const after_renew = try session.readAttribute(.{ .numeric = .{ .namespace = 0, .id = 2258 } }, services.attribute_id.value);
    defer encoding.freeDataValue(gpa, after_renew);
    try testing.expect(after_renew.value != null);
}

test "LIVE open62541 interop: subscriptions -> CreateSubscription -> CreateMonitoredItems -> Publish -> DataChangeNotification -> ack -> DeleteSubscriptions" {
    // A separate container (own name and published port,
    // started/torn down within this test) rather than folding this into the
    // Read/Browse/Write/Call LIVE test above — keeps the two independently
    // rerunnable and keeps this test's failure blast radius from taking the
    // other down with it.
    const testing = std.testing;
    const gpa = testing.allocator;

    var threaded = std.Io.Threaded.init(gpa, .{});
    defer threaded.deinit();
    const io = threaded.io();

    const run = try LiveRun.init(io, live_subs_container_base);
    stopContainer(gpa, io, run.name()); // leftover cleanup, best-effort

    var run_result = runPodman(gpa, io, &.{
        "run",    "--rm",     "-d",           "-p",                 run.publish(),
        "--name", run.name(), "--pull=never", server_interop.image,
    }) catch |err| switch (err) {
        error.SkipZigTest => {
            if (verboseSkip()) std.debug.print("\nLIVE opcua subscriptions test SKIPPED: `podman` is not available in this environment.\n", .{});
            return error.SkipZigTest;
        },
        else => return err,
    };
    defer run_result.deinit(gpa);
    if (run_result.exit_code != 0) {
        if (verboseSkip()) std.debug.print(
            "\nLIVE opcua subscriptions test SKIPPED: `podman run` failed (image not pulled / podman unusable here).\nstderr: {s}\n",
            .{run_result.stderr},
        );
        return error.SkipZigTest;
    }
    defer stopContainer(gpa, io, run.name());

    if (!waitListening(gpa, io, run.name())) {
        if (verboseSkip()) std.debug.print("\nLIVE opcua subscriptions test SKIPPED: the server did not report listening within 15s.\n", .{});
        return error.SkipZigTest;
    }
    var stream: std.Io.net.Stream = blk: {
        var attempt: usize = 0;
        while (attempt < 60) : (attempt += 1) {
            const addr = std.Io.net.IpAddress.parse("127.0.0.1", run.port) catch unreachable;
            if (addr.connect(io, .{ .mode = .stream })) |s| break :blk s else |_| {}
            sleepMs(250);
        }
        if (verboseSkip()) std.debug.print("\nLIVE opcua subscriptions test SKIPPED: could not connect to the published port within 15s.\n", .{});
        return error.SkipZigTest;
    };
    defer stream.close(io);

    var read_buf: [8192]u8 = undefined;
    var write_buf: [8192]u8 = undefined;
    var stream_reader = stream.reader(io, &read_buf);
    var stream_writer = stream.writer(io, &write_buf);
    var conn = transport.Connection.init(&stream_reader.interface, &stream_writer.interface);
    _ = try conn.hello(.{
        .protocol_version = 0,
        .receive_buffer_size = 65536,
        .send_buffer_size = 65536,
        .max_message_size = 0,
        .max_chunk_count = 0,
        .endpoint_url = run.url(),
    });

    var ch: SecureChannel = undefined;
    try SecureChannel.open(&conn, gpa, .{}, &ch);
    defer ch.close() catch {};

    var session = try Session.create(&ch, gpa, .{
        .client_description = .{
            .application_uri = "urn:zig-libs:opcua:client",
            .product_uri = "urn:zig-libs:opcua",
            .application_name = .{ .locale = "en", .text = "zig-libs opcua client" },
            .application_type = .client,
            .gateway_server_uri = null,
            .discovery_profile_uri = null,
            .discovery_urls = null,
        },
        .endpoint_url = run.url(),
    });
    defer session.deinit();
    try session.activate(null);
    defer session.close(false) catch {};

    // ── CreateSubscription: fast publishing interval so i=2258 (Server
    // CurrentTime, changes every tick) produces a notification quickly.
    var sub = try Subscription.create(&session, gpa, .{
        .requested_publishing_interval_ms = 250.0,
        .requested_max_keep_alive_count = 20,
        .requested_lifetime_count = 200,
    });
    defer sub.deinit();
    try testing.expect(sub.subscription_id != 0);

    // ── CreateMonitoredItems: i=2258 Server_ServerStatus_CurrentTime.
    const monitor_client_handle: u32 = 1;
    const cmi_specs = [_]Subscription.MonitoredItemSpec{.{
        .node_id = .{ .numeric = .{ .namespace = 0, .id = 2258 } },
        .client_handle = monitor_client_handle,
        .sampling_interval_ms = 250.0,
        .queue_size = 10,
    }};
    const cmi_resp = try sub.createMonitoredItems(&cmi_specs, .both);
    defer services.freeCreateMonitoredItemsResponse(gpa, cmi_resp);
    try testing.expectEqual(@as(usize, 1), cmi_resp.results.?.len);
    try testing.expect(!services.isBad(cmi_resp.results.?[0].status_code));
    try testing.expectEqual(@as(usize, 1), sub.monitored_items.items.len);
    const created_monitored_item_id = sub.findMonitoredItem(monitor_client_handle).?;

    // ── Publish loop: keep calling until a DataChangeNotification carrying
    // our monitored item's value shows up (open62541 sends the item's
    // current value on the very first Publish after CreateMonitoredItems in
    // Reporting mode, so this should resolve in one or two iterations —
    // bounded generously to tolerate scheduling jitter under CI/containers).
    var found_data_change = false;
    var found_client_handle_match = false;
    var acked_sequence_number: ?u32 = null;
    var attempt: usize = 0;
    while (attempt < 40 and !found_data_change) : (attempt += 1) {
        const pub_result = try sub.publish(.{ .timeout_hint_ms = 5_000 });
        defer freePublishResult(gpa, pub_result);
        for (pub_result.notifications) |n| {
            switch (n) {
                .data_change => |dcn| {
                    for (dcn.monitored_items orelse &.{}) |mi| {
                        if (mi.client_handle == monitor_client_handle) {
                            found_data_change = true;
                            found_client_handle_match = sub.findMonitoredItem(mi.client_handle) == created_monitored_item_id;
                            try testing.expect(mi.value.value != null);
                            try testing.expect(mi.value.value.? == .scalar);
                            try testing.expect(mi.value.value.?.scalar == .date_time);
                            try testing.expect(mi.value.value.?.scalar.date_time > 0);
                            acked_sequence_number = pub_result.sequence_number;
                        }
                    }
                },
                else => {},
            }
        }
    }
    if (!found_data_change) {
        std.debug.print("\nLIVE opcua subscriptions test: no DataChangeNotification observed after {d} Publish attempts.\n", .{attempt});
    }
    try testing.expect(found_data_change);
    try testing.expect(found_client_handle_match);
    try testing.expect(acked_sequence_number != null);

    // One more Publish call actually sends the acknowledgement (queued in
    // `sub.pending_acks` by the call above) to the server and gets back its
    // result — verifying the ack round-trip, not just the local bookkeeping.
    const ack_pub_result = try sub.publish(.{ .timeout_hint_ms = 5_000 });
    defer freePublishResult(gpa, ack_pub_result);
    if (ack_pub_result.ack_results) |results| {
        for (results) |r| try testing.expect(!services.isBad(r));
    }

    // ── ModifyMonitoredItems (new ClientHandle, slower sampling), answered Good.
    const modify_specs = [_]Subscription.MonitoredItemModifySpec{.{
        .monitored_item_id = created_monitored_item_id,
        .client_handle = 2,
        .sampling_interval_ms = 500.0,
        .queue_size = 5,
    }};
    const modify_resp = try sub.modifyMonitoredItems(&modify_specs, .both);
    defer services.freeModifyMonitoredItemsResponse(gpa, modify_resp);
    try testing.expect(!services.isBad(modify_resp.results.?[0].status_code));
    try testing.expectEqual(created_monitored_item_id, sub.findMonitoredItem(2).?);
    try testing.expect(sub.findMonitoredItem(monitor_client_handle) == null);
    // ── SetMonitoringMode (sampling, then reporting again), answered Good.
    for ([_]services.MonitoringMode{ .sampling, .reporting }) |mode| {
        const mode_resp = try sub.setMonitoringMode(mode, &.{created_monitored_item_id});
        defer services.freeSetMonitoringModeResponse(gpa, mode_resp);
        try testing.expect(!services.isBad(mode_resp.results.?[0]));
    }

    // ── DeleteMonitoredItems + DeleteSubscriptions + session/channel teardown.
    const del_mi_resp = try sub.deleteMonitoredItems(&.{created_monitored_item_id});
    defer services.freeDeleteMonitoredItemsResponse(gpa, del_mi_resp);
    try testing.expectEqual(@as(usize, 0), sub.monitored_items.items.len);

    try sub.delete();
}

/// A `Hasher`-shaped byte sink for `Reader.hashed`/`Writer.hashed`: instead of
/// hashing, it appends every byte that streams through to an owned
/// `ArrayList` — a zero-behavioral-effect tee (the bytes still flow to the
/// real socket unchanged) used to cut the Sign/SignAndEncrypt goldens below
/// from a genuine `open62541 server_ctt` exchange. `bytes` is a pointer so
/// copying this value (which `Reader.hashed`/`Writer.hashed` does internally)
/// still targets the caller's own list.
const ByteCapture = struct {
    gpa: std.mem.Allocator,
    bytes: *std.ArrayList(u8),

    pub fn update(self: ByteCapture, data: []const u8) void {
        self.bytes.appendSlice(self.gpa, data) catch @panic("OOM capturing live OPC UA interop bytes (test-only path)");
    }
};

/// `Writer.hashed`'s default `flush` only drains ITS OWN buffer into the
/// inner writer's buffer — with `Hashed`'s vtable unmodified, bytes can sit
/// in the *real* socket writer's buffer indefinitely, since nothing ever
/// calls the inner writer's own `flush`. This is swapped in as the outer
/// writer's `flush` (its `drain` is left as `Writer.hashed`'s own, correct,
/// already-tested one): reach through `Hashed(ByteCapture).out` — the real
/// writer — and flush it too, so bytes actually reach the socket exactly
/// when the caller (`transport.zig`) asks them to.
fn flushThrough(w: *std.Io.Writer) std.Io.Writer.Error!void {
    try std.Io.Writer.defaultFlush(w);
    const hashed: *std.Io.Writer.Hashed(ByteCapture) = @alignCast(@fieldParentPtr("writer", w));
    try hashed.out.flush();
}

/// Dump one secure sequence's raw exchange when `OPCUA_CAPTURE_DIR` is set —
/// the client-side counterpart of `server_interop.zig`'s `Driver.dumpCapture`.
fn dumpSecureCapture(io: std.Io, tag: []const u8, c2s: []const u8, s2c: []const u8) void {
    const dir_path = testkit.getEnv("OPCUA_CAPTURE_DIR") orelse return;
    var path_buf: [256]u8 = undefined;
    if (std.mem.print(&path_buf, "{s}/{s}-c2s.bin", .{ dir_path, tag })) |path| {
        std.Io.Dir.cwd().writeFile(io, .{ .sub_path = path, .data = c2s }) catch {};
    } else |_| {}
    if (std.mem.print(&path_buf, "{s}/{s}-s2c.bin", .{ dir_path, tag })) |path| {
        std.Io.Dir.cwd().writeFile(io, .{ .sub_path = path, .data = s2c }) catch {};
    } else |_| {}
}

/// Dump the actual derived session keys (P-SHA256 output, `deriveKeys` — see
/// `security.zig`) from THIS live exchange when `OPCUA_CAPTURE_DIR` is set.
/// Test-only, one-off material: the channel these keys belong to is closed
/// before the test function returns, so freezing them alongside the captured
/// MSG bytes lets an offline golden fully decrypt/verify/re-encode real
/// third-party ciphertext without needing the (ephemeral, OS-entropy-seeded,
/// never persisted) RSA keypair that produced them via the OPN handshake.
fn dumpSecureKeys(io: std.Io, tag: []const u8, keys: security.ChannelKeys) void {
    const dir_path = testkit.getEnv("OPCUA_CAPTURE_DIR") orelse return;
    var path_buf: [256]u8 = undefined;
    const path = std.mem.print(&path_buf, "{s}/{s}-keys.bin", .{ dir_path, tag }) catch return;
    var blob: [32 + 32 + 16 + 32 + 32 + 16]u8 = undefined;
    var w: std.Io.Writer = .fixed(&blob);
    w.writeAll(&keys.client_signing_key) catch return;
    w.writeAll(&keys.client_encrypting_key) catch return;
    w.writeAll(&keys.client_iv) catch return;
    w.writeAll(&keys.server_signing_key) catch return;
    w.writeAll(&keys.server_encrypting_key) catch return;
    w.writeAll(&keys.server_iv) catch return;
    std.Io.Dir.cwd().writeFile(io, .{ .sub_path = path, .data = &blob }) catch {};
}

/// One full secure client sequence against the live server: connect ->
/// Hello -> OpenSecureChannel (Basic256Sha256, `mode`) -> CreateSession ->
/// ActivateSession (clientSignature over serverCertificate ‖ serverNonce)
/// -> Read i=2258 over the signed(-and-encrypted) channel -> teardown.
///
/// `capture_tag` names the pair of raw byte dumps `OPCUA_CAPTURE_DIR` writes
/// (`<tag>-c2s.bin` / `<tag>-s2c.bin`) — how the Sign/SignAndEncrypt goldens
/// below were cut from a real `open62541 server_ctt`.
fn liveSecureSequence(
    gpa: std.mem.Allocator,
    io: std.Io,
    mode: security.SecurityMode,
    credentials: *const security.ClientCredentials,
    server_certificate: []const u8,
    random: std.Random,
    capture_tag: []const u8,
    run: *const LiveRun,
) !void {
    const testing = std.testing;

    const addr = std.Io.net.IpAddress.parse("127.0.0.1", run.port) catch unreachable;
    var stream = try addr.connect(io, .{ .mode = .stream });
    defer stream.close(io);

    var read_buf: [8192]u8 = undefined;
    var write_buf: [8192]u8 = undefined;
    var stream_reader = stream.reader(io, &read_buf);
    var stream_writer = stream.writer(io, &write_buf);

    // Tee every byte crossing the wire into `c2s_bytes`/`s2c_bytes` — the
    // hashed wrapper is a pass-through (the real reader/writer underneath is
    // untouched), so this has no effect on the exchange itself.
    var c2s_bytes: std.ArrayList(u8) = .empty;
    defer c2s_bytes.deinit(gpa);
    var s2c_bytes: std.ArrayList(u8) = .empty;
    defer s2c_bytes.deinit(gpa);
    // Zero-length outer buffer: `drain` fires synchronously on every write
    // instead of deferring to a `flush` this layer would otherwise never see
    // (see `flushThrough`).
    var hashed_writer = stream_writer.interface.hashed(ByteCapture{ .gpa = gpa, .bytes = &c2s_bytes }, &.{});
    const capture_write_vtable: std.Io.Writer.VTable = .{
        .drain = hashed_writer.writer.vtable.drain,
        .flush = flushThrough,
    };
    hashed_writer.writer.vtable = &capture_write_vtable;
    var hashed_read_buf: [8192]u8 = undefined;
    var hashed_reader = stream_reader.interface.hashed(ByteCapture{ .gpa = gpa, .bytes = &s2c_bytes }, &hashed_read_buf);
    defer dumpSecureCapture(io, capture_tag, c2s_bytes.items, s2c_bytes.items);

    var conn = transport.Connection.init(&hashed_reader.reader, &hashed_writer.writer);
    _ = try conn.hello(.{
        .protocol_version = 0,
        .receive_buffer_size = 65536,
        .send_buffer_size = 65536,
        .max_message_size = 0,
        .max_chunk_count = 0,
        .endpoint_url = run.url(),
    });

    var ch: SecureChannel = undefined;
    try SecureChannel.open(
        &conn,
        gpa,
        .{
            .security = .{
                .policy = .basic256sha256,
                .insecure_allow_key_length_outside_policy = true,
                .mode = mode,
                .credentials = credentials,
                .server_certificate = server_certificate,
                .random = random,
            },
        },
        &ch,
    );
    defer ch.close() catch {};
    try testing.expect(ch.io.security.?.keys != null);
    dumpSecureKeys(io, capture_tag, ch.io.security.?.keys.?);

    var session = try Session.create(&ch, gpa, .{
        .client_description = .{
            .application_uri = "urn:zig-libs:opcua:client",
            .product_uri = "urn:zig-libs:opcua",
            .application_name = .{ .locale = "en", .text = "zig-libs opcua client" },
            .application_type = .client,
            .gateway_server_uri = null,
            .discovery_profile_uri = null,
            .discovery_urls = null,
        },
        .endpoint_url = run.url(),
    });
    defer session.deinit();
    try session.activate(null);
    defer session.close(false) catch {};

    // The proof: a DataValue read over the secured channel decrypts +
    // verifies into a plausible server CurrentTime.
    const current_time = try session.readAttribute(.{ .numeric = .{ .namespace = 0, .id = 2258 } }, services.attribute_id.value);
    defer encoding.freeDataValue(gpa, current_time);
    try testing.expect(current_time.value != null);
    try testing.expect(current_time.value.? == .scalar);
    try testing.expect(current_time.value.?.scalar == .date_time);
    try testing.expect(current_time.value.?.scalar.date_time > 0);
}

test "LIVE open62541 secure interop: Basic256Sha256 SignAndEncrypt + Sign -> OPN -> session -> encrypted Read i=2258" {
    // The real oracle for the whole security layer: a genuine open62541
    // server (`server_ctt` with its baked-in certificate). The image's
    // default CMD carries no trust list and its mbedtls verifier then
    // rejects every client certificate as BadCertificateUntrusted (the
    // startup "Any remote certificate will be accepted" warning
    // notwithstanding — verified empirically), so the container is started
    // with an explicit `--trustlistFolder /trust` and our freshly generated
    // client certificate is copied in (`server_ctt` reloads the folder on
    // every OPN). The server's certificate is pulled out of the container
    // (`podman exec cat`) and pinned — exactly what a deployment would do
    // out-of-band.
    const testing = std.testing;
    const gpa = testing.allocator;

    var threaded = std.Io.Threaded.init(gpa, .{});
    defer threaded.deinit();
    const io = threaded.io();

    const run = try LiveRun.init(io, live_secure_container_base);
    stopContainer(gpa, io, run.name()); // leftover cleanup, best-effort

    var run_result = runPodman(gpa, io, &.{
        "run",                "--rm",                                         "-d",                                         "-p",
        run.publish(),        "--name",                                       run.name(),                                   "--pull=never",
        server_interop.image,
            // The image's CMD, minus its implicit empty trust list:
        "/opt/open62541/build/bin/examples/server_ctt", "/opt/open62541/pki/created/server_cert.der", "/opt/open62541/pki/created/server_key.der",
        "--trustlistFolder",  "/trust",                                       "--enableUnencrypted",                        "--enableAnonymous",
    }) catch |err| switch (err) {
        error.SkipZigTest => {
            if (verboseSkip()) std.debug.print("\nLIVE opcua secure interop test SKIPPED: `podman` is not available in this environment.\n", .{});
            return error.SkipZigTest;
        },
        else => return err,
    };
    defer run_result.deinit(gpa);
    if (run_result.exit_code != 0) {
        if (verboseSkip()) std.debug.print(
            "\nLIVE opcua secure interop test SKIPPED: `podman run` failed (image not pulled / podman unusable here).\nstderr: {s}\n",
            .{run_result.stderr},
        );
        return error.SkipZigTest;
    }
    defer stopContainer(gpa, io, run.name());

    if (!waitListening(gpa, io, run.name())) {
        if (verboseSkip()) std.debug.print("\nLIVE opcua secure interop test SKIPPED: the server did not report listening within 15s.\n", .{});
        return error.SkipZigTest;
    }
    // Wait for the listener, then close the probe connection — the secure
    // sequences below open their own.
    {
        var probe: std.Io.net.Stream = blk: {
            var attempt: usize = 0;
            while (attempt < 60) : (attempt += 1) {
                const addr = std.Io.net.IpAddress.parse("127.0.0.1", run.port) catch unreachable;
                if (addr.connect(io, .{ .mode = .stream })) |s| break :blk s else |_| {}
                sleepMs(250);
            }
            if (verboseSkip()) std.debug.print("\nLIVE opcua secure interop test SKIPPED: could not connect to the published port within 15s.\n", .{});
            return error.SkipZigTest;
        };
        probe.close(io);
    }

    // Pin the server's certificate straight out of the running container.
    var cert_result = try runPodman(gpa, io, &.{
        "exec", run.name(), "cat", "/opt/open62541/pki/created/server_cert.der",
    });
    defer cert_result.deinit(gpa);
    if (cert_result.exit_code != 0 or cert_result.stdout.len == 0) {
        if (verboseSkip()) std.debug.print("\nLIVE opcua secure interop test SKIPPED: could not read the server certificate from the container.\nstderr: {s}\n", .{cert_result.stderr});
        return error.SkipZigTest;
    }
    const server_certificate = cert_result.stdout;
    // Sanity: it must parse as an RSA certificate (same helper the OPN
    // seal/open path uses).
    _ = try security.certificatePublicKey(server_certificate);

    // A real (OS-entropy-seeded) CSPRNG — this handshake leaves the machine.
    var seed: [32]u8 = undefined;
    if (std.os.linux.getrandom(&seed, seed.len, 0) != seed.len) return error.SkipZigTest;
    var csprng = std.Random.DefaultCsprng.init(seed);
    const random = csprng.random();

    // 2048-bit: the conventional Basic256Sha256 application-certificate
    // size (`SecurityLengths.basic256sha256`'s documented shape).
    var credentials: security.ClientCredentials = undefined;
    try security.ClientCredentials.generateSelfSigned(
        gpa,
        random,
        .{
            .modulus_bits = 2048,
            .common_name = "zig-libs opcua secure interop test",
            .not_before = "260101000000Z",
            .not_after = "270101000000Z",
            .application_uri = "urn:zig-libs:opcua:client",
        },
        &credentials,
    );
    defer credentials.deinit(gpa);

    // Get the client certificate into the server's trust-list folder:
    // stage it on the host, `podman cp` it in.
    const host_cert_path = "/tmp/opcua-zig-libs-live-secure-client-cert.der";
    try std.Io.Dir.cwd().writeFile(io, .{ .sub_path = host_cert_path, .data = credentials.certificate_der });
    defer std.Io.Dir.cwd().deleteFile(io, host_cert_path) catch {};
    {
        var mkdir_result = try runPodman(gpa, io, &.{ "exec", run.name(), "mkdir", "-p", "/trust" });
        defer mkdir_result.deinit(gpa);
        if (mkdir_result.exit_code != 0) return error.SkipZigTest;
        var cp_buf: [160]u8 = undefined;
        const cp_target = try std.fmt.bufPrint(&cp_buf, "{s}:/trust/client_cert.der", .{run.name()});
        var cp_result = try runPodman(gpa, io, &.{ "cp", host_cert_path, cp_target });
        defer cp_result.deinit(gpa);
        if (cp_result.exit_code != 0) {
            if (verboseSkip()) std.debug.print("\nLIVE opcua secure interop test SKIPPED: `podman cp` into the container failed.\nstderr: {s}\n", .{cp_result.stderr});
            return error.SkipZigTest;
        }
    }

    // SignAndEncrypt is the headline mode; Sign proves the
    // signature-only symmetric framing (no padding, no encryption) against
    // the same server.
    try liveSecureSequence(gpa, io, .sign_and_encrypt, &credentials, server_certificate, random, "opcua-live-client-open62541-server_ctt-sign_and_encrypt", &run);
    try liveSecureSequence(gpa, io, .sign, &credentials, server_certificate, random, "opcua-live-client-open62541-server_ctt-sign", &run);
}

// ── scripted peers for the client bookkeeping that a real server never exercises ──

fn renderFrame(w: *std.Io.Writer, request_id: u32, comptime Body: type, body: Body, comptime encodeFn: fn (*encoding.Encoder, Body) encoding.EncodeError!void, type_id: encoding.NodeId) !void {
    var body_alloc = std.Io.Writer.Allocating.init(std.testing.allocator);
    defer body_alloc.deinit();
    var e = encoding.Encoder.init(&body_alloc.writer);
    try e.writer.writeInt(u32, 7, .little); // SecureChannelId
    try e.writer.writeInt(u32, 3, .little); // TokenId
    try e.writer.writeInt(u32, request_id, .little); // SequenceNumber
    try e.writer.writeInt(u32, request_id, .little); // RequestId
    try e.encodeNodeId(type_id);
    try encodeFn(&e, body);
    const frame_body = body_alloc.writer.buffered();
    var conn = transport.Connection.init(undefined, w);
    try conn.sendChunk(.{ .message_type = .message, .chunk_type = .final, .message_size = 8 + @as(u32, @intCast(frame_body.len)) }, frame_body);
}

const scripted_header: services.ResponseHeader = .{ .timestamp = 0, .request_handle = 0, .service_result = 0, .service_diagnostics = .{}, .string_table = null, .additional_header = services.no_additional_header };

test "Subscription offline scripted: surplus and failed CreateMonitoredItems results, every notification kind, an empty Read, and a null acknowledgement list" {
    const testing = std.testing;
    var server_buf: [8192]u8 = undefined;
    var server_w: std.Io.Writer = .fixed(&server_buf);

    // 1: three results for two specs (the server's mistake): refused, table untouched; 2: the right two, the second one failed
    const results = [_]services.MonitoredItemCreateResult{
        .{ .status_code = 0, .monitored_item_id = 100, .revised_sampling_interval = 1, .revised_queue_size = 1, .filter_result = services.no_filter },
        .{ .status_code = services.status.bad_node_id_unknown, .monitored_item_id = 0, .revised_sampling_interval = 0, .revised_queue_size = 0, .filter_result = services.no_filter },
        .{ .status_code = 0, .monitored_item_id = 102, .revised_sampling_interval = 1, .revised_queue_size = 1, .filter_result = services.no_filter },
    };
    try renderFrame(&server_w, 1, services.CreateMonitoredItemsResponse, .{ .response_header = scripted_header, .results = &results, .diagnostic_infos = null }, services.encodeCreateMonitoredItemsResponse, services.type_id.create_monitored_items_response);
    try renderFrame(&server_w, 2, services.CreateMonitoredItemsResponse, .{ .response_header = scripted_header, .results = results[0..2], .diagnostic_infos = null }, services.encodeCreateMonitoredItemsResponse, services.type_id.create_monitored_items_response);

    // 3: a Publish answer carrying a status change, an event list, a data change and something unknown
    var sc_buf: [64]u8 = undefined;
    var sc_w: std.Io.Writer = .fixed(&sc_buf);
    var sc_e = encoding.Encoder.init(&sc_w);
    try services.encodeStatusChangeNotification(&sc_e, .{ .status = services.status.bad_timeout, .diagnostic_info = .{} });
    var ev_buf: [64]u8 = undefined;
    var ev_w: std.Io.Writer = .fixed(&ev_buf);
    var ev_e = encoding.Encoder.init(&ev_w);
    try services.encodeEventNotificationList(&ev_e, .{ .events = null });
    var dc_buf: [64]u8 = undefined;
    var dc_w: std.Io.Writer = .fixed(&dc_buf);
    var dc_e = encoding.Encoder.init(&dc_w);
    try services.encodeDataChangeNotification(&dc_e, .{ .monitored_items = null, .diagnostic_infos = null });
    const data = [_]encoding.ExtensionObject{
        .{ .type_id = services.type_id.status_change_notification, .encoding = .byte_string, .body = sc_w.buffered() },
        .{ .type_id = services.type_id.event_notification_list, .encoding = .byte_string, .body = ev_w.buffered() },
        .{ .type_id = services.type_id.data_change_notification, .encoding = .byte_string, .body = dc_w.buffered() },
        .{ .type_id = services.type_id.read_request, .encoding = .byte_string, .body = "" },
    };
    try renderFrame(&server_w, 3, services.PublishResponse, .{
        .response_header = scripted_header,
        .subscription_id = 1,
        .available_sequence_numbers = null,
        .more_notifications = false,
        .notification_message = .{ .sequence_number = 9, .publish_time = 0, .notification_data = &data },
        .results = null,
        .diagnostic_infos = null,
    }, services.encodePublishResponse, services.type_id.publish_response);

    // 4: a Read answer without a single result
    try renderFrame(&server_w, 4, services.ReadResponse, .{ .response_header = scripted_header, .results = &.{}, .diagnostic_infos = null }, services.encodeReadResponse, services.type_id.read_response);

    var client_out_buf: [8192]u8 = undefined;
    var client_out_w: std.Io.Writer = .fixed(&client_out_buf);
    var client_in_r: std.Io.Reader = .fixed(server_w.buffered());
    var conn = transport.Connection.init(&client_in_r, &client_out_w);
    var ch: SecureChannel = .{ .io = .{ .conn = &conn, .allocator = testing.allocator, .channel_id = 7, .token_id = 3 } };
    var session: Session = .{ .channel = &ch, .allocator = testing.allocator, .authentication_token = services.null_node_id };
    var sub: Subscription = .{ .session = &session, .allocator = testing.allocator, .subscription_id = 1 };
    defer sub.deinit();

    const specs = [_]Subscription.MonitoredItemSpec{
        .{ .node_id = .{ .numeric = .{ .namespace = 0, .id = 2258 } }, .client_handle = 10 },
        .{ .node_id = .{ .numeric = .{ .namespace = 0, .id = 2259 } }, .client_handle = 11 },
    };
    try testing.expectError(error.ResultCountMismatch, sub.createMonitoredItems(&specs, .both));
    try testing.expectEqual(@as(usize, 0), sub.monitored_items.items.len);
    const created = try sub.createMonitoredItems(&specs, .both);
    defer services.freeCreateMonitoredItemsResponse(testing.allocator, created);
    try testing.expectEqual(@as(usize, 1), sub.monitored_items.items.len);
    try testing.expectEqual(@as(u32, 100), sub.findMonitoredItem(10).?);
    try testing.expect(sub.findMonitoredItem(11) == null);

    const written_before = client_out_w.buffered().len;
    const published = try sub.publish(.{});
    defer freePublishResult(testing.allocator, published);
    try testing.expectEqual(@as(usize, 4), published.notifications.len);
    try testing.expect(published.notifications[0] == .status_change);
    try testing.expectEqual(services.status.bad_timeout, published.notifications[0].status_change.status);
    try testing.expect(published.notifications[1] == .event);
    try testing.expect(published.notifications[2] == .data_change);
    try testing.expect(published.notifications[3] == .unrecognized);
    // nothing to acknowledge yet: the list is absent (-1), not empty (0)
    const publish_request = client_out_w.buffered()[written_before..];
    try testing.expectEqual(@as(u32, 0xFFFF_FFFF), std.mem.readInt(u32, publish_request[publish_request.len - 4 ..][0..4], .little));

    try testing.expectError(error.UnexpectedResponseType, session.readAttribute(.{ .numeric = .{ .namespace = 0, .id = 2258 } }, services.attribute_id.value));
}

test "Subscription offline scripted: a ModifyMonitoredItems answer whose result count differs from the request (short, long, null) is refused and the handle table stays; a matching one updates it" {
    const testing = std.testing;
    var server_buf: [8192]u8 = undefined;
    var server_w: std.Io.Writer = .fixed(&server_buf);
    const good: services.MonitoredItemModifyResult = .{ .status_code = 0, .revised_sampling_interval = 1, .revised_queue_size = 1, .filter_result = services.no_filter };
    const two = [_]services.MonitoredItemModifyResult{ good, good };
    const Resp = services.ModifyMonitoredItemsResponse;
    const enc = services.encodeModifyMonitoredItemsResponse;
    const tid = services.type_id.modify_monitored_items_response;
    // 1: long (2 for 2 specs asked 1) 2: short (1 for 2) 3: null 4: matching
    try renderFrame(&server_w, 1, Resp, .{ .response_header = scripted_header, .results = &two, .diagnostic_infos = null }, enc, tid);
    try renderFrame(&server_w, 2, Resp, .{ .response_header = scripted_header, .results = two[0..1], .diagnostic_infos = null }, enc, tid);
    try renderFrame(&server_w, 3, Resp, .{ .response_header = scripted_header, .results = null, .diagnostic_infos = null }, enc, tid);
    try renderFrame(&server_w, 4, Resp, .{ .response_header = scripted_header, .results = two[0..1], .diagnostic_infos = null }, enc, tid);

    var client_out_buf: [4096]u8 = undefined;
    var client_out_w: std.Io.Writer = .fixed(&client_out_buf);
    var client_in_r: std.Io.Reader = .fixed(server_w.buffered());
    var conn = transport.Connection.init(&client_in_r, &client_out_w);
    var ch: SecureChannel = .{ .io = .{ .conn = &conn, .allocator = testing.allocator, .channel_id = 7, .token_id = 3 } };
    var session: Session = .{ .channel = &ch, .allocator = testing.allocator, .authentication_token = services.null_node_id };
    var sub: Subscription = .{ .session = &session, .allocator = testing.allocator, .subscription_id = 1 };
    defer sub.deinit();
    try sub.monitored_items.append(testing.allocator, .{ .client_handle = 10, .monitored_item_id = 100 });
    try sub.monitored_items.append(testing.allocator, .{ .client_handle = 11, .monitored_item_id = 101 });

    const one = [_]Subscription.MonitoredItemModifySpec{.{ .monitored_item_id = 100, .client_handle = 20 }};
    const both = [_]Subscription.MonitoredItemModifySpec{ .{ .monitored_item_id = 100, .client_handle = 20 }, .{ .monitored_item_id = 101, .client_handle = 21 } };
    try testing.expectError(error.ResultCountMismatch, sub.modifyMonitoredItems(&one, .both));
    try testing.expectError(error.ResultCountMismatch, sub.modifyMonitoredItems(&both, .both));
    try testing.expectError(error.ResultCountMismatch, sub.modifyMonitoredItems(&one, .both));
    try testing.expectEqual(@as(u32, 100), sub.findMonitoredItem(10).?);
    try testing.expectEqual(@as(u32, 101), sub.findMonitoredItem(11).?);
    try testing.expect(sub.findMonitoredItem(20) == null);
    const response = try sub.modifyMonitoredItems(&one, .both);
    defer services.freeModifyMonitoredItemsResponse(testing.allocator, response);
    try testing.expectEqual(@as(u32, 100), sub.findMonitoredItem(20).?);
    try testing.expect(sub.findMonitoredItem(10) == null);
}

test "Subscription offline scripted: a CreateMonitoredItems answer with fewer results than items, or none, is refused and creates no bookkeeping" {
    const testing = std.testing;
    var server_buf: [8192]u8 = undefined;
    var server_w: std.Io.Writer = .fixed(&server_buf);
    const item: services.MonitoredItemCreateResult = .{ .status_code = 0, .monitored_item_id = 100, .revised_sampling_interval = 1, .revised_queue_size = 1, .filter_result = services.no_filter };
    const Resp = services.CreateMonitoredItemsResponse;
    const enc = services.encodeCreateMonitoredItemsResponse;
    const tid = services.type_id.create_monitored_items_response;
    const one = [_]services.MonitoredItemCreateResult{item};
    try renderFrame(&server_w, 1, Resp, .{ .response_header = scripted_header, .results = &one, .diagnostic_infos = null }, enc, tid);
    try renderFrame(&server_w, 2, Resp, .{ .response_header = scripted_header, .results = null, .diagnostic_infos = null }, enc, tid);

    var client_out_buf: [4096]u8 = undefined;
    var client_out_w: std.Io.Writer = .fixed(&client_out_buf);
    var client_in_r: std.Io.Reader = .fixed(server_w.buffered());
    var conn = transport.Connection.init(&client_in_r, &client_out_w);
    var ch: SecureChannel = .{ .io = .{ .conn = &conn, .allocator = testing.allocator, .channel_id = 7, .token_id = 3 } };
    var session: Session = .{ .channel = &ch, .allocator = testing.allocator, .authentication_token = services.null_node_id };
    var sub: Subscription = .{ .session = &session, .allocator = testing.allocator, .subscription_id = 1 };
    defer sub.deinit();
    const specs = [_]Subscription.MonitoredItemSpec{
        .{ .node_id = .{ .numeric = .{ .namespace = 0, .id = 2258 } }, .client_handle = 10 },
        .{ .node_id = .{ .numeric = .{ .namespace = 0, .id = 2259 } }, .client_handle = 11 },
    };
    try testing.expectError(error.ResultCountMismatch, sub.createMonitoredItems(&specs, .both));
    try testing.expectError(error.ResultCountMismatch, sub.createMonitoredItems(&specs, .both));
    try testing.expectEqual(@as(usize, 0), sub.monitored_items.items.len);
}

test "secure offline scripted: open and renew refuse a zero lifetime and any server nonce that is not 32 bytes, state untouched; a 1 ms lifetime is taken but renews no sooner than the floor" {
    const testing = std.testing;
    var prng = std.Random.DefaultCsprng.init(@as([32]u8, @splat(45)));
    const random = prng.random();
    var client_creds: security.ClientCredentials = undefined;
    try security.ClientCredentials.generateSelfSigned(testing.allocator, random, .{
        .modulus_bits = 1024,
        .insecure_allow_key_length_outside_policy = true,
        .common_name = "validate-client",
        .not_before = "260101000000Z",
        .not_after = "270101000000Z",
        .application_uri = "urn:zig-libs:opcua:client",
    }, &client_creds);
    defer client_creds.deinit(testing.allocator);
    var server_creds: security.ClientCredentials = undefined;
    try security.ClientCredentials.generateSelfSigned(testing.allocator, random, .{
        .modulus_bits = 1280,
        .insecure_allow_key_length_outside_policy = true,
        .common_name = "validate-server",
        .not_before = "260101000000Z",
        .not_after = "270101000000Z",
    }, &server_creds);
    defer server_creds.deinit(testing.allocator);

    const old_keys = security.deriveKeys(&@as([32]u8, @splat(0xA1)), &@as([32]u8, @splat(0xB2)), .basic256sha256);
    const nonce_buf: [33]u8 = @splat(0xC3);
    const Case = struct { nonce_len: usize, lifetime: u32, err: ?anyerror };
    const cases = [_]Case{
        .{ .nonce_len = 32, .lifetime = 0, .err = error.InvalidTokenLifetime },
        .{ .nonce_len = 0, .lifetime = 5_000, .err = error.InvalidSecureMessage },
        .{ .nonce_len = 1, .lifetime = 5_000, .err = error.InvalidSecureMessage },
        .{ .nonce_len = 31, .lifetime = 5_000, .err = error.InvalidSecureMessage },
        .{ .nonce_len = 33, .lifetime = 5_000, .err = error.InvalidSecureMessage },
        .{ .nonce_len = 32, .lifetime = 1, .err = null },
    };
    for (cases) |c| {
        const answer = try sealedOpnAnswer(testing.allocator, random, &server_creds, client_creds.certificate_der, 7, 4, nonce_buf[0..c.nonce_len], c.lifetime);
        defer testing.allocator.free(answer);
        const context: security.SecurityContext = .{
            .policy = .basic256sha256,
            .insecure_allow_key_length_outside_policy = true,
            .mode = .sign_and_encrypt,
            .credentials = &client_creds,
            .server_certificate = server_creds.certificate_der,
            .random = random,
        };
        // renew
        {
            var out_buf: [8192]u8 = undefined;
            var out_w: std.Io.Writer = .fixed(&out_buf);
            var in_r: std.Io.Reader = .fixed(answer);
            var conn = transport.Connection.init(&in_r, &out_w);
            var ch: SecureChannel = .{ .io = .{ .conn = &conn, .allocator = testing.allocator, .channel_id = 7, .token_id = 3, .security = context }, .token_lifetime_ms = 9_000, .token_installed_ms = 100 };
            ch.io.security.?.keys = old_keys;
            if (c.err) |e| {
                try testing.expectError(e, ch.renew(500, .{}));
                try testing.expectEqual(@as(u32, 3), ch.io.token_id);
                try testing.expectEqualSlices(u8, std.mem.asBytes(&old_keys), std.mem.asBytes(&ch.io.security.?.keys.?));
                try testing.expectEqual(@as(u32, 9_000), ch.token_lifetime_ms);
                try testing.expectEqual(@as(i64, 100), ch.token_installed_ms);
            } else {
                try ch.renew(500, .{});
                try testing.expectEqual(@as(u32, 1), ch.token_lifetime_ms);
                try testing.expect(!ch.renewalDue(549)); // 75 % of 1 ms is 0, the floor holds it back
                try testing.expect(ch.renewalDue(550));
                try testing.expect(!try ch.renewIfDue(549, .{}));
            }
        }
        // open
        {
            var out_buf: [8192]u8 = undefined;
            var out_w: std.Io.Writer = .fixed(&out_buf);
            var in_r: std.Io.Reader = .fixed(answer);
            var conn = transport.Connection.init(&in_r, &out_w);
            var ch: SecureChannel = undefined;
            if (c.err) |e| {
                try testing.expectError(e, SecureChannel.open(&conn, testing.allocator, .{ .security = context }, &ch));
            } else {
                try SecureChannel.open(&conn, testing.allocator, .{ .security = context, .now_ms = 7 }, &ch);
                try testing.expectEqual(@as(u32, 1), ch.token_lifetime_ms);
                try testing.expect(!ch.renewalDue(56));
                try testing.expect(ch.renewalDue(57));
            }
        }
    }
}

test "secure offline scripted: a secured OpenSecureChannel answer with an empty server nonce is refused" {
    const testing = std.testing;
    var prng = std.Random.DefaultCsprng.init(@as([32]u8, @splat(43)));
    const random = prng.random();
    var client_creds: security.ClientCredentials = undefined;
    try security.ClientCredentials.generateSelfSigned(testing.allocator, random, .{
        .modulus_bits = 1024,
        .insecure_allow_key_length_outside_policy = true,
        .common_name = "empty-nonce-client",
        .not_before = "260101000000Z",
        .not_after = "270101000000Z",
        .application_uri = "urn:zig-libs:opcua:client",
    }, &client_creds);
    defer client_creds.deinit(testing.allocator);
    var server_creds: security.ClientCredentials = undefined;
    try security.ClientCredentials.generateSelfSigned(testing.allocator, random, .{
        .modulus_bits = 1280,
        .insecure_allow_key_length_outside_policy = true,
        .common_name = "empty-nonce-server",
        .not_before = "260101000000Z",
        .not_after = "270101000000Z",
    }, &server_creds);
    defer server_creds.deinit(testing.allocator);

    var resp = std.Io.Writer.Allocating.init(testing.allocator);
    defer resp.deinit();
    var e = encoding.Encoder.init(&resp.writer);
    try e.writer.writeInt(u32, 7, .little);
    try security.encodeAsymmetricAlgorithmSecurityHeader(&e, .{
        .security_policy_uri = security.SecurityPolicy.basic256sha256.uri(),
        .sender_certificate = server_creds.certificate_der,
        .receiver_certificate_thumbprint = &security.certificateThumbprint(client_creds.certificate_der),
    });
    const enc_offset = resp.writer.buffered().len;
    try e.writer.writeInt(u32, 1, .little);
    try e.writer.writeInt(u32, 1, .little);
    try e.encodeNodeId(services.type_id.open_secure_channel_response);
    try services.encodeOpenSecureChannelResponse(&e, .{
        .response_header = scripted_header,
        .server_protocol_version = 0,
        .security_token = .{ .channel_id = 7, .token_id = 3, .created_at = 0, .revised_lifetime = 3_600_000 },
        .server_nonce = "",
    });
    const sealed = try security.sealAsymmetricMessage(
        testing.allocator,
        .basic256sha256,
        random,
        transport.MessageType.open_secure_channel.code(),
        resp.writer.buffered(),
        enc_offset,
        &server_creds,
        client_creds.certificate_der,
    );
    defer testing.allocator.free(sealed);

    var out_buf: [8192]u8 = undefined;
    var out_w: std.Io.Writer = .fixed(&out_buf);
    var in_r: std.Io.Reader = .fixed(sealed);
    var conn = transport.Connection.init(&in_r, &out_w);
    var ch: SecureChannel = undefined;
    try testing.expectError(error.InvalidSecureMessage, SecureChannel.open(&conn, testing.allocator, .{
        .security = .{
            .policy = .basic256sha256,
            .insecure_allow_key_length_outside_policy = true,
            .mode = .sign_and_encrypt,
            .credentials = &client_creds,
            .server_certificate = server_creds.certificate_der,
            .random = random,
        },
    }, &ch));
}

test "SecureChannel.renewalDue: 75 % of the revised lifetime on the caller's clock, never without a lifetime, no overflow" {
    const testing = std.testing;
    var in_r: std.Io.Reader = .fixed("");
    var out_buf: [8]u8 = undefined;
    var out_w: std.Io.Writer = .fixed(&out_buf);
    var conn = transport.Connection.init(&in_r, &out_w);
    var ch: SecureChannel = .{ .io = .{ .conn = &conn, .allocator = testing.allocator }, .token_lifetime_ms = 10_000, .token_installed_ms = 1_000 };
    try testing.expect(!ch.renewalDue(8_499));
    try testing.expect(ch.renewalDue(8_500));
    try testing.expect(ch.renewalDue(1_000_000));
    try testing.expect(!ch.renewalDue(1_000)); // the instant it arrived
    try testing.expect(!ch.renewalDue(-5_000)); // a clock before the install time
    ch.token_lifetime_ms = 3; // 75 % of 3 ms is 2.25 ms, rounded down; the 50 ms floor wins
    ch.token_installed_ms = 0;
    try testing.expect(!ch.renewalDue(2));
    try testing.expect(!ch.renewalDue(49));
    try testing.expect(ch.renewalDue(50));
    // a 1 ms lifetime does not make every call a renewal
    ch.token_lifetime_ms = 1;
    try testing.expect(!ch.renewalDue(0));
    try testing.expect(!ch.renewalDue(49));
    try testing.expect(ch.renewalDue(50));
    ch.min_renewal_delay_ms = 200; // the floor is adjustable
    try testing.expect(!ch.renewalDue(199));
    try testing.expect(ch.renewalDue(200));
    ch.min_renewal_delay_ms = 0;
    try testing.expect(ch.renewalDue(0)); // no floor: the 75 % point of 1 ms is 0
    ch.min_renewal_delay_ms = 50;
    ch.token_lifetime_ms = 0;
    try testing.expect(!ch.renewalDue(std.math.maxInt(i64)));
    ch.token_lifetime_ms = std.math.maxInt(u32);
    ch.token_installed_ms = std.math.minInt(i64);
    try testing.expect(ch.renewalDue(std.math.maxInt(i64)));
    try testing.expect(!ch.renewalDue(std.math.minInt(i64)));
    try testing.expectEqual(@as(i64, 75), SecureChannel.renewal_fraction_percent);
}

test "SecureChannel.renew: a channel that was never opened, or None-mode state without a channel id, is refused before any I/O" {
    const testing = std.testing;
    var in_r: std.Io.Reader = .fixed("");
    var out_buf: [8]u8 = undefined;
    var out_w: std.Io.Writer = .fixed(&out_buf);
    var conn = transport.Connection.init(&in_r, &out_w);
    var ch: SecureChannel = .{ .io = .{ .conn = &conn, .allocator = testing.allocator } };
    try testing.expectError(error.InvalidSecureMessage, ch.renew(0, .{}));
    try testing.expectEqual(@as(usize, 0), out_w.buffered().len);
    try testing.expect(!try ch.renewIfDue(1_000_000, .{})); // no lifetime: never due, nothing sent
    try testing.expectEqual(@as(usize, 0), out_w.buffered().len);
}

/// A sealed OpenSecureChannel answer for the renewal tests below: channel
/// `channel_id`, token `token_id`, `server_nonce`, lifetime `lifetime_ms`.
fn sealedOpnAnswer(
    allocator: std.mem.Allocator,
    random: std.Random,
    server_creds: *const security.ClientCredentials,
    client_cert: []const u8,
    channel_id: u32,
    token_id: u32,
    server_nonce: []const u8,
    lifetime_ms: u32,
) ![]u8 {
    var resp = std.Io.Writer.Allocating.init(allocator);
    defer resp.deinit();
    var e = encoding.Encoder.init(&resp.writer);
    try e.writer.writeInt(u32, channel_id, .little);
    try security.encodeAsymmetricAlgorithmSecurityHeader(&e, .{
        .security_policy_uri = security.SecurityPolicy.basic256sha256.uri(),
        .sender_certificate = server_creds.certificate_der,
        .receiver_certificate_thumbprint = &security.certificateThumbprint(client_cert),
    });
    const enc_offset = resp.writer.buffered().len;
    try e.writer.writeInt(u32, 1, .little); // SequenceNumber
    try e.writer.writeInt(u32, 1, .little); // RequestId
    try e.encodeNodeId(services.type_id.open_secure_channel_response);
    try services.encodeOpenSecureChannelResponse(&e, .{
        .response_header = scripted_header,
        .server_protocol_version = 0,
        .security_token = .{ .channel_id = channel_id, .token_id = token_id, .created_at = 0, .revised_lifetime = lifetime_ms },
        .server_nonce = server_nonce,
    });
    return security.sealAsymmetricMessage(
        allocator,
        .basic256sha256,
        random,
        transport.MessageType.open_secure_channel.code(),
        resp.writer.buffered(),
        enc_offset,
        server_creds,
        client_cert,
    );
}

test "secure offline scripted: a renewal answer for another channel, or without a server nonce, leaves the old token and keys; a good one swaps them" {
    const testing = std.testing;
    var prng = std.Random.DefaultCsprng.init(@as([32]u8, @splat(44)));
    const random = prng.random();
    var client_creds: security.ClientCredentials = undefined;
    try security.ClientCredentials.generateSelfSigned(testing.allocator, random, .{
        .modulus_bits = 1024,
        .insecure_allow_key_length_outside_policy = true,
        .common_name = "renew-client",
        .not_before = "260101000000Z",
        .not_after = "270101000000Z",
        .application_uri = "urn:zig-libs:opcua:client",
    }, &client_creds);
    defer client_creds.deinit(testing.allocator);
    var server_creds: security.ClientCredentials = undefined;
    try security.ClientCredentials.generateSelfSigned(testing.allocator, random, .{
        .modulus_bits = 1280,
        .insecure_allow_key_length_outside_policy = true,
        .common_name = "renew-server",
        .not_before = "260101000000Z",
        .not_after = "270101000000Z",
    }, &server_creds);
    defer server_creds.deinit(testing.allocator);

    const nonce_a: [32]u8 = @splat(0xA1);
    const nonce_b: [32]u8 = @splat(0xB2);
    const old_keys = security.deriveKeys(&nonce_a, &nonce_b, .basic256sha256);
    const server_nonce: [32]u8 = @splat(0xC3);

    const wrong_channel = try sealedOpnAnswer(testing.allocator, random, &server_creds, client_creds.certificate_der, 8, 4, &server_nonce, 5_000);
    defer testing.allocator.free(wrong_channel);
    const no_nonce = try sealedOpnAnswer(testing.allocator, random, &server_creds, client_creds.certificate_der, 7, 4, "", 5_000);
    defer testing.allocator.free(no_nonce);
    const good = try sealedOpnAnswer(testing.allocator, random, &server_creds, client_creds.certificate_der, 7, 4, &server_nonce, 5_000);
    defer testing.allocator.free(good);

    inline for (.{ wrong_channel, no_nonce, good }, 0..) |answer, i| {
        var out_buf: [8192]u8 = undefined;
        var out_w: std.Io.Writer = .fixed(&out_buf);
        var in_r: std.Io.Reader = .fixed(answer);
        var conn = transport.Connection.init(&in_r, &out_w);
        var ch: SecureChannel = .{
            .io = .{
                .conn = &conn,
                .allocator = testing.allocator,
                .channel_id = 7,
                .token_id = 3,
                .security = .{
                    .policy = .basic256sha256,
                    .insecure_allow_key_length_outside_policy = true,
                    .mode = .sign_and_encrypt,
                    .credentials = &client_creds,
                    .server_certificate = server_creds.certificate_der,
                    .random = random,
                    .keys = old_keys,
                },
            },
            .token_lifetime_ms = 9_000,
            .token_installed_ms = 100,
        };
        if (i < 2) {
            try testing.expectError(error.InvalidSecureMessage, ch.renew(500, .{}));
            // refused: the old token, keys, lifetime and clock stay
            try testing.expectEqual(@as(u32, 3), ch.io.token_id);
            try testing.expectEqual(@as(u32, 7), ch.io.channel_id);
            try testing.expectEqualSlices(u8, std.mem.asBytes(&old_keys), std.mem.asBytes(&ch.io.security.?.keys.?));
            try testing.expectEqual(@as(u32, 9_000), ch.token_lifetime_ms);
            try testing.expectEqual(@as(i64, 100), ch.token_installed_ms);
        } else {
            try ch.renew(500, .{});
            try testing.expectEqual(@as(u32, 4), ch.io.token_id);
            try testing.expectEqual(@as(u32, 7), ch.io.channel_id);
            try testing.expect(!std.mem.eql(u8, std.mem.asBytes(&old_keys), std.mem.asBytes(&ch.io.security.?.keys.?)));
            try testing.expectEqual(@as(u32, 5_000), ch.token_lifetime_ms);
            try testing.expectEqual(@as(i64, 500), ch.token_installed_ms);
            // the request that went out was a Renew carrying a fresh 32-byte nonce under the channel's id
            var req_r: std.Io.Reader = .fixed(out_w.buffered());
            _ = try req_r.takeArray(8); // MessageHeader
            try testing.expectEqual(@as(u32, 7), try req_r.takeInt(u32, .little));
        }
    }
}

/// `Session.create`'s error path: the whole response, including the two
/// NodeIds `freeCreateSessionResponse` leaves to the caller (the session id
/// and the AuthenticationToken, an opaque 32-byte string on this module's own
/// server) — the success path hands them to the `Session`, a refusal after the
/// response arrived must not leak them.
fn freeCreatedSession(allocator: std.mem.Allocator, response: services.CreateSessionResponse) void {
    encoding.freeNodeId(allocator, response.session_id);
    encoding.freeNodeId(allocator, response.authentication_token);
    services.freeCreateSessionResponse(allocator, response);
}

// ── no-panic sweep ──────────────────────────────────────────────────────────

fn sweepRepublish(allocator: std.mem.Allocator, wire: []const u8) !void {
    var out_buf: [4096]u8 = undefined;
    var out: std.Io.Writer = .fixed(&out_buf);
    var in: std.Io.Reader = .fixed(wire);
    var conn = transport.Connection.init(&in, &out);
    var ch: SecureChannel = .{ .io = .{ .conn = &conn, .allocator = allocator, .channel_id = 7, .token_id = 3 } };
    var session: Session = .{ .channel = &ch, .allocator = allocator, .authentication_token = services.null_node_id };
    var sub: Subscription = .{ .session = &session, .allocator = allocator, .subscription_id = 1 };
    defer sub.deinit();
    // the request is built in an allocating writer, which reports a failed
    // allocation as WriteFailed
    const result = sub.republish(9, .{}) catch |err| return if (err == error.WriteFailed) error.OutOfMemory else err;
    freePublishResult(allocator, result);
}

test "sweep: republish frees nothing twice whichever allocation fails" {
    var server_buf: [1024]u8 = undefined;
    var server_w: std.Io.Writer = .fixed(&server_buf);
    // one notification, so that the message owns memory a second free would hit
    var sc_buf: [64]u8 = undefined;
    var sc_w: std.Io.Writer = .fixed(&sc_buf);
    var sc_e = encoding.Encoder.init(&sc_w);
    try services.encodeStatusChangeNotification(&sc_e, .{ .status = services.status.bad_timeout, .diagnostic_info = .{} });
    const data = [_]encoding.ExtensionObject{.{ .type_id = services.type_id.status_change_notification, .encoding = .byte_string, .body = sc_w.buffered() }};
    try renderFrame(&server_w, 1, services.RepublishResponse, .{
        .response_header = scripted_header,
        .notification_message = .{ .sequence_number = 9, .publish_time = 0, .notification_data = &data },
    }, services.encodeRepublishResponse, services.type_id.republish_response);
    try std.testing.checkAllAllocationFailures(std.testing.allocator, sweepRepublish, .{server_w.buffered()});
}

test "decodeNotifications frees what it had decoded when a later notification is truncated" {
    var buf: [256]u8 = undefined;
    var w: std.Io.Writer = .fixed(&buf);
    var e = encoding.Encoder.init(&w);
    try services.encodeEventNotificationList(&e, .{ .events = &.{.{
        .client_handle = 1,
        .event_fields = &.{.{ .scalar = .{ .string = "kept until the failure" } }},
    }} });
    const good = w.buffered();
    const whole: encoding.ExtensionObject = .{ .type_id = services.type_id.event_notification_list, .encoding = .byte_string, .body = good };
    var cut = whole;
    cut.body = good[0 .. good.len - 3];

    // A whole one then a truncated one, and a truncated one alone: the testing
    // allocator reports anything left behind.
    try std.testing.expectError(error.EndOfStream, decodeNotifications(std.testing.allocator, &.{ whole, cut }));
    try std.testing.expectError(error.EndOfStream, decodeNotifications(std.testing.allocator, &.{cut}));
    const ok = try decodeNotifications(std.testing.allocator, &.{whole});
    freeNotificationSlice(std.testing.allocator, ok);
}
