// SPDX-License-Identifier: MIT

//! The server (device) side of OPC UA binary: the opc.tcp connection state
//! machine (OPC 10000-6 §7 — HEL/ACK negotiation, OPN/CLO, chunking with
//! explicit limits), sessions (OPC 10000-4 §5.6), the attribute/browse/method
//! services over `nodestore`, and the subscription + Publish-queue state
//! machine (§5.12/§5.13).
//!
//! **Shape: a byte-in / byte-out state machine the caller drives.** There are
//! exactly two entry points —
//!
//! * `Connection.feed(bytes, out, now_ms)` — hand it whatever arrived on the
//!   socket (any framing: a whole chunk, half a chunk, ten chunks); responses
//!   are written to `out`.
//! * `Connection.tick(out, now_ms)` — hand it the current time; anything the
//!   clock made due (a Publish answer, a keep-alive, a session timeout) is
//!   written to `out`.
//!
//! No threads, no owned timers, no sockets: time is a parameter, not a
//! dependency. The same code therefore runs against a real TCP socket, a
//! `.fixed` buffer pair in a test, or a simulated fleet of devices sharing one
//! event loop — which is the point (a simulated OPC UA server is this
//! module's most valuable server-side use).
//!
//! **Security: `SecurityPolicy#None` *and* `#Basic256Sha256` at Sign and
//! SignAndEncrypt.** `Config.security` is `null` by default, which keeps the
//! None-only behaviour byte-for-byte; give it a `SecurityConfig` (a key pair +
//! application certificate, plus a trust-policy callback) and this server
//! performs the full asymmetric OpenSecureChannel handshake, P-SHA256 key
//! derivation, per-chunk symmetric sign/encrypt, SecurityToken renewal with an
//! overlap window, the CreateSession/ActivateSession signature exchange and
//! RSA-OAEP-encrypted `UserNameIdentityToken`s. All of the crypto is the
//! *same* `security.zig` the client half has always used — only the state
//! machine around it is new. Any other policy is still
//! `BadSecurityPolicyRejected`; see SPEC.md for what is deliberately missing
//! (Aes128Sha256RsaOaep, Aes256Sha256RsaPss, X509/Issued identity tokens).
//!
//! **The trust decision is the caller's.** This module validates a peer
//! certificate's *structure* (parses, RSA key, thumbprint addressed to us)
//! and its *validity period*, then hands the DER to
//! `SecurityConfig.certificate_policy` — it does not ship a trust store,
//! does not read files and does not walk a chain, because an OPC UA trust
//! list is a deployment artifact, not a library constant.
//!
//! Model: OPC 10000-4 (Services) + OPC 10000-6 (mappings), with open62541
//! (MPL-2.0) used as a live black-box interop oracle — its `client`,
//! `tutorial_client_firststeps` and `client_subscription_loop` example
//! binaries drive this server in `server_interop.zig`. See `NOTICE`.

const std = @import("std");
const burn = @import("burn.zig");
const encoding = @import("encoding.zig");
const transport = @import("transport.zig");
const services = @import("services.zig");
const nodestore = @import("nodestore.zig");
const numeric_range = @import("numeric_range.zig");
const security = @import("security.zig");

/// The StatusCode table (see `services.status`).
pub const status = services.status;

pub const ServerError = encoding.EncodeError || std.mem.Allocator.Error || error{
    /// The response would need more chunks than the connection negotiated
    /// (`Limits.max_chunk_count`). Surfaced only from the low-level
    /// `sendMessage`; the service layer turns it into a
    /// `BadEncodingLimitsExceeded` ServiceFault.
    ResponseTooLarge,
};

/// The 8-byte `MessageHeader` (§7.1).
const header_size: u32 = 8;
/// MSG/CLO chunk overhead: header + SecureChannelId + TokenId + SequenceHeader.
const symmetric_overhead: u32 = header_size + 4 + 4 + 8;
/// OPC 10000-6 §7.1.2: both buffer sizes a Hello proposes must be >= 8192.
const min_buffer_size: u32 = 8192;
/// §7.1.2: the endpoint URL "shall not exceed 4096 bytes".
const max_endpoint_url_len: usize = 4096;
/// Cap on publishing cycles run per subscription per `tick` — the bound that
/// keeps a long driver stall (or a hostile clock jump) from turning into an
/// unbounded loop.
const max_cycles_per_tick: usize = 64;

// ── configuration ───────────────────────────────────────────────────────────

/// The opc.tcp limits this server proposes; the effective values are these
/// negotiated against the client's Hello (`Connection.limits`). Every one of
/// them is a denial-of-service bound, not a tuning knob: a chunk bigger than
/// `receive_buffer_size`, more than `max_chunk_count` chunks in one message,
/// or a reassembled message over `max_message_size` all abort the connection
/// with an `ERR` rather than allocating.
pub const Limits = struct {
    /// Largest single chunk this server will accept.
    receive_buffer_size: u32 = 65_536,
    /// Largest single chunk this server will emit.
    send_buffer_size: u32 = 65_536,
    /// Largest reassembled request. `0` = no limit (not recommended).
    max_message_size: u32 = 4 * 1024 * 1024,
    /// Most chunks one reassembled message may consist of. `0` = no limit.
    max_chunk_count: u32 = 256,
};

/// One username/password pair accepted for `UserTokenType.user_name`
/// activation. Compared in constant time so a wrong password cannot be found
/// byte-by-byte from response timing.
pub const UserCredential = struct {
    user_name: []const u8,
    password: []const u8,
};

/// The caller's trust decision about a peer's application certificate — the
/// one thing this module refuses to guess. `check` gets the *structurally
/// valid, in-date* DER certificate the peer presented and answers with
/// `status.good` to accept or any `Bad…` code to reject (the code is
/// returned to the peer verbatim, so pick a truthful one:
/// `bad_certificate_untrusted`, `bad_certificate_revoked`,
/// `bad_certificate_use_not_allowed`, …).
///
/// A real deployment wires this to a trust list — e.g. the sibling `x509`
/// module's `verifyChain` against the DER files in the server's PKI
/// directory. This module deliberately ships neither the store nor the
/// walk: an OPC UA trust list is a deployment artifact.
pub const CertificatePolicy = struct {
    context: ?*anyopaque = null,
    check: *const fn (context: ?*anyopaque, certificate_der: []const u8) encoding.StatusCode,
};

/// Everything the server needs to serve `SecurityPolicy#Basic256Sha256`.
/// `Config.security = null` (the default) leaves the server None-only, with
/// every byte on the wire identical to before this existed.
pub const SecurityConfig = struct {
    /// This server's own RSA key pair + application certificate. The
    /// certificate is what `GetEndpoints`/`CreateSession` publish as
    /// `ServerCertificate` and what clients encrypt the OPN request to;
    /// OPC 10000-6 §6.2.3 wants its `subjectAltName` to carry the server's
    /// `ApplicationUri` (`ClientCredentials.generateSelfSigned` can do that,
    /// and any real PKI certificate will).
    credentials: security.Credentials,
    /// The trust decision (see `CertificatePolicy`). `null` accepts every
    /// structurally valid, in-date certificate — including self-signed ones.
    /// That is a *lab* setting: it authenticates the channel (the peer
    /// proved possession of the key it presented) but authenticates no
    /// identity. Production must set this.
    certificate_policy: ?CertificatePolicy = null,
    /// How long the *previous* SecurityToken keeps working after an
    /// `OpenSecureChannel(renew)` issued a new one (OPC 10000-6 §6.7.6: both
    /// tokens are valid during the changeover, because the client may still
    /// have messages in flight under the old one). Never extends a token
    /// past its own expiry. Zero would break every long-lived client, which
    /// is why it is not the default.
    token_renewal_overlap_ms: u32 = 30_000,
    /// Shortest / longest `RevisedLifetime` this server grants a
    /// SecurityToken; a client's `RequestedLifetime` is clamped into the
    /// band (§5.5.2.2).
    min_token_lifetime_ms: u32 = 60_000,
    max_token_lifetime_ms: u32 = 3_600_000,
    /// Largest peer certificate this server will hold, bytes. A 2048-bit
    /// application certificate is ~900 bytes and a 4096-bit one ~1.6 kB;
    /// anything past this is `BadCertificateInvalid` rather than an
    /// unbounded allocation driven by a stranger.
    max_certificate_len: usize = 8192,
    /// Largest encrypted region (SequenceHeader..signature, i.e. everything
    /// after the clear `AsymmetricAlgorithmSecurityHeader`) of an
    /// `OpenSecureChannel` this server will RSA-decrypt, bytes. That region is
    /// decrypted one RSA-OAEP block — one private-key operation — at a time
    /// *before* its signature can be checked, so every byte of it is work a
    /// stranger buys for free; without a cap a 64 KiB OPN chunk cost ≈250
    /// private-key operations under a 2048-bit key (review 2026-10-06). A real
    /// OPN request is a 32-byte nonce, a few fixed fields and one signature:
    /// asyncua's is 512 bytes under a 2048-bit key, and even a 4096-bit server
    /// key with an 8192-bit client signature needs three 512-byte blocks.
    /// The default is twice that worst case, which bounds an unauthenticated
    /// OPN to 16 private-key operations at 2048 bits and 8 at 4096. Larger is
    /// `ERR BadTcpMessageTooLarge`, decided on the clear header alone. (The
    /// `SenderCertificate` in that header is bounded separately, by
    /// `max_certificate_len`, and costs no private-key work.)
    max_opn_encrypted_len: usize = 4096,
    /// Testing only: skip the OPC 10000-7 key-length band of the served
    /// policy (`SecurityPolicy.allowsKeyBits`: 2048..4096 bits for
    /// Basic256Sha256) for this server's own key and for peer
    /// certificates. By default a secured OPN is refused when the server's
    /// own key is out of band (`BadSecurityPolicyRejected`) or the
    /// client certificate's is (`BadCertificateUseNotAllowed`, the status
    /// open62541 answers).
    insecure_allow_key_length_outside_policy: bool = false,
};

/// What a historian answers a raw read with (`HistoryProvider.read_raw`).
pub const HistoryPage = struct {
    /// In the order the request asks for (start before end: oldest first;
    /// end before start: newest first), at most `HistoryRawQuery.max_values`.
    values: []const encoding.DataValue = &.{},
    /// Opaque, provider-defined: more values wait. The server hands it to the
    /// client as the ContinuationPoint, and passes it back in
    /// `HistoryRawQuery.continuation` on the client's next call (or to
    /// `HistoryProvider.release_continuation`). Allocated from the `arena`
    /// the call was given.
    continuation: ?[]const u8 = null,
    /// `Good`, or the Bad status of this node (e.g. `BadNodeIdUnknown`,
    /// `BadContinuationPointInvalid`). Empty `values` with `Good` is
    /// answered `BadNoData`.
    status: encoding.StatusCode = 0,
};

/// A raw read of one node (OPC 10000-11 §6.4.3, `isReadModified` false).
pub const HistoryRawQuery = struct {
    /// 0 = unspecified. The server has refused the cases the specification
    /// forbids (both unspecified; one unspecified with no value count).
    start_time: encoding.DateTime,
    end_time: encoding.DateTime,
    /// The client's `NumValuesPerNode`, held to `Config.max_history_values_per_node`
    /// (0 from the client = that cap): never 0 here.
    max_values: u32,
    return_bounds: bool,
    /// The ContinuationPoint of the previous answer, or null for a new read.
    continuation: ?[]const u8,
};

/// The seam to a historian (`Config.history`): the store keeps no history
/// (OPC UA servers keep it in a database of their own: open62541's
/// `UA_HistoryDatabase` and node-opcua's history hooks are the same shape).
/// Callbacks run on the server's thread, must be quick, and allocate their
/// answers from `arena` (freed with the request).
pub const HistoryProvider = struct {
    ctx: ?*anyopaque = null,
    read_raw: *const fn (ctx: ?*anyopaque, arena: std.mem.Allocator, node_id: encoding.NodeId, query: HistoryRawQuery) std.mem.Allocator.Error!HistoryPage,
    /// `ReadAtTimeDetails` (OPC 10000-11 §6.4.5): one value per requested
    /// time, in the order given; a time with no value takes the provider's
    /// interpolation (or the previous sample with `use_simple_bounds`, or a
    /// `BadNoData` value). Null: the server answers `BadHistoryOperationUnsupported`.
    read_at_time: ?*const fn (ctx: ?*anyopaque, arena: std.mem.Allocator, node_id: encoding.NodeId, req_times: []const encoding.DateTime, use_simple_bounds: bool) std.mem.Allocator.Error![]const encoding.DataValue = null,
    /// A client released (or the server drops) a ContinuationPoint.
    release_continuation: ?*const fn (ctx: ?*anyopaque, continuation: []const u8) void = null,
};

pub const Config = struct {
    /// The historian behind `HistoryRead`; null = `HistoryRead` answers every
    /// node `BadHistoryOperationUnsupported`.
    history: ?HistoryProvider = null,
    /// Most values one node's `HistoryRead` answer carries (a client asking
    /// for more, or for "all" with 0, gets this many and a ContinuationPoint).
    max_history_values_per_node: u32 = 1000,
    application_uri: []const u8 = "urn:zig-libs:opcua:server",
    product_uri: []const u8 = "urn:zig-libs:opcua",
    application_name: encoding.LocalizedText = .{ .locale = "en", .text = "zig-libs opcua server" },
    /// The endpoints `GetEndpoints`/`CreateSession` answer with — borrowed,
    /// caller-owned, expected to have static lifetime. **This list is the
    /// authority**: an `OpenSecureChannel` naming a (SecurityPolicy,
    /// SecurityMode) pair no endpoint here offers is rejected
    /// (`BadSecurityPolicyRejected` / `BadSecurityModeRejected`), so a
    /// client can trust what it picked out of `GetEndpoints`. Build entries
    /// with `noneEndpoint` / `noneEndpointWithEncryptedUserTokens` /
    /// `secureEndpoint`.
    endpoints: []const services.EndpointDescription,
    /// `null` (the default) = `SecurityPolicy#None` only, byte-for-byte the
    /// behaviour this server had before the security layer landed. Set it to
    /// serve `Basic256Sha256` at Sign / SignAndEncrypt — and note that the
    /// `endpoints` list must advertise those modes too, or nothing will use
    /// them.
    security: ?SecurityConfig = null,
    /// Accept `AnonymousIdentityToken` on ActivateSession.
    allow_anonymous: bool = true,
    /// Accept `UserNameIdentityToken` for any of these credentials.
    users: []const UserCredential = &.{},
    limits: Limits = .{},
    /// Longest session timeout this server grants, milliseconds; a client
    /// asking for more is revised down.
    max_session_timeout_ms: f64 = 600_000,
    min_session_timeout_ms: f64 = 10_000,
    max_sessions: usize = 16,
    /// Sessions **one SecureChannel** may hold at once. `max_sessions` alone
    /// is a global pool, so without this a single socket can take all of it
    /// and keep it for a whole `RevisedSessionTimeout` — pre-authentication,
    /// since `CreateSession` needs no credential. A conforming client uses one
    /// session per channel; four leaves room for the session-rollover shapes
    /// (create the next one before closing the current) without letting one
    /// peer own the server. Exceeding it is `BadTooManySessions`.
    max_sessions_per_channel: usize = 4,
    /// Longest `SessionName` (§5.6.2) this server will store, bytes. The name
    /// is a human-readable diagnostic string that no service ever reads back,
    /// but it is copied into *server*-lifetime memory by an unauthenticated
    /// peer, so without a cap it is bounded only by `max_message_size`
    /// (4 MiB × `max_sessions`). Longer is `BadEncodingLimitsExceeded` —
    /// refused, never silently truncated.
    max_session_name_len: usize = 512,
    max_subscriptions_per_session: usize = 16,
    max_monitored_items_per_subscription: usize = 256,
    /// Queued `PublishRequest`s per session; one more gets
    /// `BadTooManyPublishRequests`.
    max_publish_requests: usize = 32,
    /// Retained `NotificationMessage`s per subscription, for `Republish`.
    max_retransmission_queue: usize = 8,
    max_continuation_points: usize = 8,
    /// Operations (nodes to read, values to write, paths to translate, …) one
    /// request may carry.
    max_operations_per_request: usize = 1000,
    /// Cap on `Browse`'s references per node when the client asks for "as
    /// many as you like" (`requested_max_references_per_node == 0`).
    max_references_per_browse: u32 = 1000,
    /// Fastest sampling interval a monitored item may be granted, and the
    /// publishing-interval band a subscription may be granted (milliseconds)
    /// — the rate limiter that keeps a client from asking this server to spin.
    min_sampling_interval_ms: f64 = 50,
    /// Slowest sampling interval a monitored item may be granted. This is not
    /// politeness: `SamplingInterval` is a client-supplied `Double` and the
    /// revised value is added to a millisecond clock as an `i64`. Without a
    /// ceiling, a request of 1e300 reached `@intFromFloat` — a remote panic in
    /// Debug and ReleaseSafe, and in ReleaseFast an `i64` poison value that
    /// made `now_ms < next_sample_ms` never true, so the item sampled on EVERY
    /// tick while the server reported `RevisedSamplingInterval = 1e300`.
    /// Asking for the slowest possible interval got you the fastest, which is
    /// the exact inverse of what `min_sampling_interval_ms` exists to enforce.
    max_sampling_interval_ms: f64 = 3_600_000,
    min_publishing_interval_ms: f64 = 50,
    max_publishing_interval_ms: f64 = 3_600_000,
    max_notifications_per_publish: u32 = 1024,
    /// Longest `LifetimeCount` (§5.13.2) a client may be granted, in publish
    /// cycles. `reviseLifetime` had a floor (`3 * keep_alive`) but no
    /// ceiling, so a client requesting `0xFFFF_FFFF` got exactly that: a
    /// subscription that never expires — `lifetime_counter` counts missed
    /// publish cycles up toward this field, and its 1000-item-deep
    /// `monitored_items` queues (capped per item, not per `Config`) simply
    /// accumulate on the server heap for as long as the channel stays open.
    max_lifetime_count: u32 = 10_000,
};

/// The two `UserTokenPolicy`s this server implements, advertised by every
/// endpoint built with `noneEndpoint`. The PolicyIds are this
/// implementation's own names; a client echoes back whichever it picked.
pub const anonymous_policy_id = "anonymous";
pub const user_name_policy_id = "username";

pub const default_user_token_policies = [_]services.UserTokenPolicy{
    .{
        .policy_id = anonymous_policy_id,
        .token_type = .anonymous,
        .issued_token_type = null,
        .issuer_endpoint_url = null,
        .security_policy_uri = services.security_policy_none_uri,
    },
    .{
        .policy_id = user_name_policy_id,
        .token_type = .user_name,
        .issued_token_type = null,
        .issuer_endpoint_url = null,
        .security_policy_uri = services.security_policy_none_uri,
    },
};

/// The `UserTokenPolicy` id for a username token whose password must be
/// RSA-OAEP-encrypted to the server certificate (OPC 10000-4 §7.36.4) rather
/// than sent in the clear. A distinct PolicyId from `user_name_policy_id` so
/// one endpoint list can offer both and the client's echoed PolicyId says
/// unambiguously which rules it followed.
pub const encrypted_user_name_policy_id = "username-basic256sha256";

/// Identity tokens for an endpoint where the *channel* does not already
/// encrypt (`#None`, or Basic256Sha256 at `Sign`): anonymous, plus a
/// username token whose password is encrypted under Basic256Sha256 to the
/// server certificate. Offering a `#None` username policy there would put
/// the password on the wire in the clear.
pub const encrypted_user_token_policies = [_]services.UserTokenPolicy{
    .{
        .policy_id = anonymous_policy_id,
        .token_type = .anonymous,
        .issued_token_type = null,
        .issuer_endpoint_url = null,
        .security_policy_uri = services.security_policy_none_uri,
    },
    .{
        .policy_id = encrypted_user_name_policy_id,
        .token_type = .user_name,
        .issued_token_type = null,
        .issuer_endpoint_url = null,
        .security_policy_uri = services.security_policy_basic256sha256_uri,
    },
};

/// `encrypted_user_token_policies` with the username password encrypted under
/// `Aes128_Sha256_RsaOaep` (RSA-OAEP / SHA-1) or `Aes256_Sha256_RsaPss`
/// (RSA-OAEP / SHA-256): what `secureEndpointFor` offers at `Sign` for those
/// policies, the token's policy being the channel's.
pub const encrypted_user_token_policies_aes128 = [_]services.UserTokenPolicy{
    encrypted_user_token_policies[0],
    .{
        .policy_id = "username-aes128sha256rsaoaep",
        .token_type = .user_name,
        .issued_token_type = null,
        .issuer_endpoint_url = null,
        .security_policy_uri = "http://opcfoundation.org/UA/SecurityPolicy#Aes128_Sha256_RsaOaep",
    },
};
pub const encrypted_user_token_policies_rsapss = [_]services.UserTokenPolicy{
    encrypted_user_token_policies[0],
    .{
        .policy_id = "username-aes256sha256rsapss",
        .token_type = .user_name,
        .issued_token_type = null,
        .issuer_endpoint_url = null,
        .security_policy_uri = "http://opcfoundation.org/UA/SecurityPolicy#Aes256_Sha256_RsaPss",
    },
};

/// The opc.tcp binary transport profile URI every endpoint advertises
/// (OPC 10000-7 §7.1).
pub const transport_profile_uri = "http://opcfoundation.org/UA-Profile/Transport/uatcp-uasc-uabinary";

/// `SecurityPolicy#None` at `MessageSecurityMode.none`, offering the anonymous
/// + username identity tokens — both in the clear. Unchanged since before the
/// security layer existed; `noneEndpointWithEncryptedUserTokens` is the
/// variant that at least protects the password.
pub fn noneEndpoint(endpoint_url: []const u8, app: services.ApplicationDescription) services.EndpointDescription {
    return .{
        .endpoint_url = endpoint_url,
        .server = app,
        .server_certificate = null,
        .security_mode = .none,
        .security_policy_uri = services.security_policy_none_uri,
        .user_identity_tokens = &default_user_token_policies,
        .transport_profile_uri = transport_profile_uri,
        .security_level = 0,
    };
}

/// `SecurityPolicy#None` at `MessageSecurityMode.none`, but publishing the
/// server certificate and demanding a Basic256Sha256-encrypted password. The
/// channel is still unauthenticated and unencrypted — only the
/// `UserNameIdentityToken` is protected, which is exactly the trade OPC UA
/// makes for a discovery-grade endpoint that still wants a login.
pub fn noneEndpointWithEncryptedUserTokens(
    endpoint_url: []const u8,
    app: services.ApplicationDescription,
    server_certificate: []const u8,
) services.EndpointDescription {
    return .{
        .endpoint_url = endpoint_url,
        .server = app,
        .server_certificate = server_certificate,
        .security_mode = .none,
        .security_policy_uri = services.security_policy_none_uri,
        .user_identity_tokens = &encrypted_user_token_policies,
        .transport_profile_uri = transport_profile_uri,
        .security_level = 0,
    };
}

/// `SecurityPolicy#Basic256Sha256` at `mode` (`.sign` or `.sign_and_encrypt`).
///
/// * `server_certificate` is the DER of `SecurityConfig.credentials` — a
///   client needs it to encrypt the OPN request and to check the
///   `CreateSessionResponse` signature, so an endpoint without it is unusable.
/// * `security_level` is the *relative* ranking a client uses to pick the
///   "most secure" endpoint (OPC 10000-4 §7.14: higher is better; `0` means
///   "no security"). The defaults below leave room between the rungs.
/// * The identity tokens follow the channel: at SignAndEncrypt the channel
///   already encrypts, so a `#None` username policy is correct and is what
///   both open62541 and asyncua expect; at Sign the password would otherwise
///   be readable, so the encrypted policy is offered instead.
pub fn secureEndpoint(
    endpoint_url: []const u8,
    app: services.ApplicationDescription,
    mode: services.MessageSecurityMode,
    server_certificate: []const u8,
    security_level: u8,
) services.EndpointDescription {
    return secureEndpointFor(.basic256sha256, endpoint_url, app, mode, server_certificate, security_level);
}

/// `secureEndpoint` for any secured `policy` (`.basic256sha256`,
/// `.aes128_sha256_rsaoaep`, `.aes256_sha256_rsapss`).
pub fn secureEndpointFor(
    policy: security.SecurityPolicy,
    endpoint_url: []const u8,
    app: services.ApplicationDescription,
    mode: services.MessageSecurityMode,
    server_certificate: []const u8,
    security_level: u8,
) services.EndpointDescription {
    // A mode or policy that secures nothing yields an endpoint that offers
    // nothing: `.invalid` matches no OpenSecureChannel.
    const secures = policy != .none and (mode == .sign or mode == .sign_and_encrypt);
    return .{
        .endpoint_url = endpoint_url,
        .server = app,
        .server_certificate = server_certificate,
        .security_mode = if (secures) mode else .invalid,
        .security_policy_uri = policy.uri(),
        .user_identity_tokens = if (mode == .sign_and_encrypt)
            &default_user_token_policies
        else switch (policy) {
            .aes128_sha256_rsaoaep => &encrypted_user_token_policies_aes128,
            .aes256_sha256_rsapss => &encrypted_user_token_policies_rsapss,
            else => &encrypted_user_token_policies,
        },
        .transport_profile_uri = transport_profile_uri,
        .security_level = security_level,
    };
}

/// Does `config.endpoints` advertise this (SecurityPolicy, SecurityMode)
/// pair? The gate every `OpenSecureChannel` passes through, so that what a
/// client read out of `GetEndpoints` is exactly what it can use — no more
/// (an unadvertised mode is refused) and no less.
///
/// `config` comes by value, with the server's private key inside: the server
/// itself asks `listOffers`.
pub fn endpointOffers(config: Config, policy_uri: []const u8, mode: services.MessageSecurityMode) bool {
    return listOffers(config.endpoints, policy_uri, mode);
}

/// `endpointOffers` on the endpoints alone. A build for size does copy a
/// `Config` passed by value: 31 944 octets into the frame of `dispatch`, the
/// RSA private key (`security`) with them, and nothing cleared them there
/// (x86_64 ReleaseSmall, stack probe, 2026-12-25).
fn listOffers(endpoints: []const services.EndpointDescription, policy_uri: []const u8, mode: services.MessageSecurityMode) bool {
    for (endpoints) |ep| {
        const uri = ep.security_policy_uri orelse continue;
        if (ep.security_mode == mode and std.mem.eql(u8, uri, policy_uri)) return true;
    }
    return false;
}

/// The `UserTokenPolicy` an endpoint list advertises under `policy_id`, or
/// `null` if no endpoint offers it. Used to decide whether an inbound
/// identity token was allowed to be plaintext.
fn userTokenPolicy(config: *const Config, policy_id: []const u8) ?services.UserTokenPolicy {
    for (config.endpoints) |ep| {
        for (ep.user_identity_tokens orelse continue) |p| {
            const id = p.policy_id orelse continue;
            if (std.mem.eql(u8, id, policy_id)) return p;
        }
    }
    return null;
}

/// The `ApplicationDescription` matching a `Config` — handy when building the
/// endpoint list before the `Server` exists.
// secret-api-ok: reads the names alone; the private key in `config.security` is not touched.
pub fn applicationDescription(config: Config, discovery_urls: ?[]const ?[]const u8) services.ApplicationDescription {
    return describe(&config, discovery_urls);
}

/// `applicationDescription` by pointer: `Config` holds the server's private
/// key (see `listOffers`).
fn describe(config: *const Config, discovery_urls: ?[]const ?[]const u8) services.ApplicationDescription {
    return .{
        .application_uri = config.application_uri,
        .product_uri = config.product_uri,
        .application_name = config.application_name,
        .application_type = .server,
        .gateway_server_uri = null,
        .discovery_profile_uri = null,
        .discovery_urls = discovery_urls,
    };
}

// ── sessions, subscriptions, monitored items ────────────────────────────────

/// One queued `PublishRequest` (§5.13.5): the client parked a request with the
/// server, which answers it when a subscription has something to say (or its
/// keep-alive expires).
const PendingPublish = struct {
    request_id: u32,
    request_handle: u32,
    queued_ms: i64,
};

/// A `NotificationMessage` kept for `Republish` (§5.13.6), stored already
/// encoded: republishing must reproduce the exact bytes the client missed, and
/// keeping the encoding avoids deep-copying the whole notification tree.
const RetransmittedMessage = struct {
    sequence_number: u32,
    bytes: []u8,
};

const ContinuationPoint = struct {
    handle: u32,
    node_id: encoding.NodeId,
    reference_type_id: encoding.NodeId,
    browse_direction: services.BrowseDirection,
    include_subtypes: bool,
    node_class_mask: u32,
    result_mask: u32,
    /// Index into the source node's reference list to resume from.
    next_index: usize,
    max_references: u32,

    fn deinit(cp: *ContinuationPoint, a: std.mem.Allocator) void {
        encoding.freeNodeId(a, cp.node_id);
        encoding.freeNodeId(a, cp.reference_type_id);
    }
};

/// `DataChangeFilter.Trigger`: Status = only a status change is reported,
/// StatusValue (the default without a filter) = status or value, StatusValueTimestamp
/// = also a change of the source timestamp.
pub const DataChangeTrigger = enum(u32) { status = 0, status_value = 1, status_value_timestamp = 2 };

/// A parsed DataChangeFilter, or the Bad status the monitored item is refused with.
const FilterParse = union(enum) { ok: struct { trigger: DataChangeTrigger, deadband: ?f64 }, bad: encoding.StatusCode };

fn scalarF64(sc: encoding.VariantScalar) ?f64 {
    return switch (sc) {
        inline .sbyte, .byte, .int16, .uint16, .int32, .uint32, .int64, .uint64, .float, .double => |x| switch (@typeInfo(@TypeOf(x))) {
            .int => @floatFromInt(x),
            else => @floatCast(x),
        },
        else => null,
    };
}

fn isNumericVariant(v: encoding.Variant) bool {
    return switch (v) {
        .empty => false,
        .scalar => |sc| scalarF64(sc) != null,
        .array => |a| switch (a.items) {
            .sbyte, .byte, .int16, .uint16, .int32, .uint32, .int64, .uint64, .float, .double => true,
            else => false,
        },
    };
}

/// Whether `new` differs from `last` by more than the absolute `deadband`
/// (§7.22.2: strictly more; a NaN or infinite difference counts). Null when the
/// two are not comparable numeric values of the same shape — the caller then
/// falls back to plain equality.
fn deadbandExceeded(last: encoding.Variant, new: encoding.Variant, deadband: f64) ?bool {
    if (std.meta.activeTag(last) != std.meta.activeTag(new)) return null;
    switch (new) {
        .empty => return null,
        .scalar => |ns| {
            const a = scalarF64(last.scalar) orelse return null;
            const b = scalarF64(ns) orelse return null;
            if (std.meta.activeTag(last.scalar) != std.meta.activeTag(ns)) return null;
            return !(@abs(b - a) <= deadband);
        },
        .array => |na| {
            const la = last.array;
            if (std.meta.activeTag(la.items) != std.meta.activeTag(na.items)) return null;
            switch (na.items) {
                inline .sbyte, .byte, .int16, .uint16, .int32, .uint32, .int64, .uint64, .float, .double => |maybe, tag| {
                    const Slice = @typeInfo(@TypeOf(maybe)).optional.child;
                    const ys: Slice = maybe orelse &.{};
                    const xs = @field(la.items, @tagName(tag)) orelse &.{};
                    if (xs.len != ys.len) return true;
                    for (xs, ys) |x, y| {
                        const a = scalarF64(@unionInit(encoding.VariantScalar, @tagName(tag), x)).?;
                        const b = scalarF64(@unionInit(encoding.VariantScalar, @tagName(tag), y)).?;
                        if (!(@abs(b - a) <= deadband)) return true;
                    }
                    return false;
                },
                else => return null,
            }
        },
    }
}

/// Whether the new sample is a change for `item` (§5.12.1.4 and the item's DataChangeFilter).
fn itemChanged(item: *const MonitoredItem, last: encoding.DataValue, dv: encoding.DataValue) bool {
    if ((last.status orelse 0) != (dv.status orelse 0)) return true;
    if (item.trigger == .status) return false;
    var changed = nodestore.dataValueChanged(last, dv);
    if (item.deadband) |db| {
        if (last.value != null and dv.value != null) {
            if (deadbandExceeded(last.value.?, dv.value.?, db)) |d| changed = d;
        }
    }
    if (!changed and item.trigger == .status_value_timestamp) {
        changed = !std.meta.eql(last.source_timestamp, dv.source_timestamp);
    }
    return changed;
}

/// Parses the filter of a monitored item. `no_body` or empty: the default
/// (StatusValue, no deadband). Anything that is not a DataChangeFilter (an
/// EventFilter, an AggregateFilter) is unsupported. A percent deadband
/// (OPC 10000-8 §6.4.2) is `percent / 100 * (high - low)` of the variable's
/// `EURange` and applies only to an analog variable: one without a range is
/// refused with `BadFilterNotAllowed`, a percent outside 0..100 with
/// `BadDeadbandFilterInvalid`.
fn parseDataChangeFilter(f: encoding.ExtensionObject, attribute_id: u32, current: encoding.DataValue, eu: ?nodestore.EuRange) FilterParse {
    if (f.encoding == .no_body or f.body.len == 0) return .{ .ok = .{ .trigger = .status_value, .deadband = null } };
    if (!services.nodeIdEql(f.type_id, services.type_id.data_change_filter) or f.encoding != .byte_string) {
        return .{ .bad = status.bad_monitored_item_filter_unsupported };
    }
    if (f.body.len != 16) return .{ .bad = status.bad_monitored_item_filter_invalid };
    const trigger_raw = std.mem.readInt(u32, f.body[0..4], .little);
    const db_type = std.mem.readInt(u32, f.body[4..8], .little);
    const db_value: f64 = @bitCast(std.mem.readInt(u64, f.body[8..16], .little));
    if (trigger_raw > 2) return .{ .bad = status.bad_monitored_item_filter_invalid };
    const trigger: DataChangeTrigger = @fromBackingInt(@intCast(trigger_raw));
    switch (db_type) {
        0 => return .{ .ok = .{ .trigger = trigger, .deadband = null } },
        1 => {
            if (!std.math.isFinite(db_value) or db_value < 0) return .{ .bad = status.bad_deadband_filter_invalid };
            // §7.22.2: a deadband applies to numeric Values only.
            const numeric = attribute_id == services.attribute_id.value and
                if (current.value) |v| isNumericVariant(v) else false;
            if (!numeric) return .{ .bad = status.bad_filter_not_allowed };
            return .{ .ok = .{ .trigger = trigger, .deadband = db_value } };
        },
        2 => {
            if (!std.math.isFinite(db_value) or db_value < 0 or db_value > 100) return .{ .bad = status.bad_deadband_filter_invalid };
            const numeric = attribute_id == services.attribute_id.value and
                if (current.value) |v| isNumericVariant(v) else false;
            const r = eu orelse return .{ .bad = status.bad_filter_not_allowed };
            const span = r.high - r.low;
            if (!numeric or !std.math.isFinite(span) or !(span > 0)) return .{ .bad = status.bad_filter_not_allowed };
            return .{ .ok = .{ .trigger = trigger, .deadband = db_value / 100.0 * span } };
        },
        else => return .{ .bad = status.bad_deadband_filter_invalid },
    }
}

pub const MonitoredItem = struct {
    id: u32,
    client_handle: u32,
    node_id: encoding.NodeId,
    attribute_id: u32,
    monitoring_mode: services.MonitoringMode,
    sampling_interval_ms: f64,
    queue_size: u32,
    discard_oldest: bool,
    timestamps_to_return: services.TimestampsToReturn,
    next_sample_ms: i64,
    /// The `IndexRange` of the monitored item's target (§7.27): only the
    /// selected part of an array/string Value is sampled, compared and
    /// reported. Null: the whole value.
    range: ?numeric_range.Range = null,
    /// DataChangeFilter (OPC 10000-4 §7.22.2): what counts as a change, and the
    /// absolute deadband of a numeric value (null: none).
    trigger: DataChangeTrigger = .status_value,
    deadband: ?f64 = null,
    /// The last sampled value — the data-change comparison baseline. Owned.
    last_value: ?encoding.DataValue = null,
    /// Values sampled since the last publish, oldest first. Owned.
    queue: std.ArrayList(encoding.DataValue) = .empty,

    fn deinit(item: *MonitoredItem, a: std.mem.Allocator) void {
        encoding.freeNodeId(a, item.node_id);
        if (item.last_value) |v| encoding.freeDataValue(a, v);
        for (item.queue.items) |v| encoding.freeDataValue(a, v);
        item.queue.deinit(a);
    }
};

/// What a due publishing cycle decided this subscription owes the client.
const PendingMessage = enum { none, data, keep_alive };

pub const Subscription = struct {
    id: u32,
    publishing_interval_ms: f64,
    max_keep_alive_count: u32,
    lifetime_count: u32,
    max_notifications_per_publish: u32,
    publishing_enabled: bool,
    priority: u8,
    next_publish_ms: i64,
    keep_alive_counter: u32 = 0,
    lifetime_counter: u32 = 0,
    /// The sequence number the *next* NotificationMessage carrying data will
    /// use. A keep-alive announces this number without consuming it
    /// (§5.13.1.1).
    next_sequence_number: u32 = 1,
    pending: PendingMessage = .none,
    /// A cycle came due with something to say and no `PublishRequest` to say
    /// it in (§5.13.5's "late" subscription).
    late: bool = false,
    monitored_items: std.ArrayList(MonitoredItem) = .empty,
    retransmission: std.ArrayList(RetransmittedMessage) = .empty,

    fn deinit(sub: *Subscription, a: std.mem.Allocator) void {
        for (sub.monitored_items.items) |*item| item.deinit(a);
        sub.monitored_items.deinit(a);
        for (sub.retransmission.items) |m| a.free(m.bytes);
        sub.retransmission.deinit(a);
    }

    fn findItem(sub: *Subscription, monitored_item_id: u32) ?*MonitoredItem {
        for (sub.monitored_items.items) |*item| {
            if (item.id == monitored_item_id) return item;
        }
        return null;
    }

    fn hasReportable(sub: *const Subscription) bool {
        for (sub.monitored_items.items) |item| {
            if (item.monitoring_mode == .reporting and item.queue.items.len > 0) return true;
        }
        return false;
    }

    fn takeSequenceNumber(sub: *Subscription) u32 {
        const seq = sub.next_sequence_number;
        // §5.13.1.1: sequence numbers wrap to 1, never to 0.
        sub.next_sequence_number = if (seq == std.math.maxInt(u32)) 1 else seq + 1;
        return seq;
    }
};

pub const Session = struct {
    allocator: std.mem.Allocator,
    numeric_id: u32,
    /// The opaque 32-byte `AuthenticationToken` (§5.6.2.2) every subsequent
    /// request must carry. Random — never a guessable counter.
    auth_token: [32]u8,
    server_nonce: [32]u8,
    session_name: []u8,
    /// The SecureChannel this session was created on. A request arriving on a
    /// different channel is rejected (`BadSecureChannelIdInvalid`): session
    /// transfer between channels is not implemented.
    channel_id: u32,
    activated: bool = false,
    timeout_ms: f64,
    last_activity_ms: i64,
    subscriptions: std.ArrayList(*Subscription) = .empty,
    publish_queue: std.ArrayList(PendingPublish) = .empty,
    continuation_points: std.ArrayList(ContinuationPoint) = .empty,
    /// `SubscriptionAcknowledgement` results owed to the client; they ride the
    /// next PublishResponse this session gets (§5.13.5). Owned.
    pending_ack_results: ?[]encoding.StatusCode = null,
    /// The `ClientCertificate` from `CreateSessionRequest`, owned — the key
    /// `ActivateSession`'s `ClientSignature` over (serverCertificate ‖
    /// serverNonce) is verified against (§5.6.3.1). `null` on a
    /// SecurityMode=None session, where no signature is exchanged.
    client_certificate: ?[]u8 = null,

    fn deinit(session: *Session) void {
        const a = session.allocator;
        if (session.client_certificate) |cert| a.free(cert);
        for (session.subscriptions.items) |sub| {
            sub.deinit(a);
            a.destroy(sub);
        }
        session.subscriptions.deinit(a);
        session.publish_queue.deinit(a);
        for (session.continuation_points.items) |*cp| cp.deinit(a);
        session.continuation_points.deinit(a);
        if (session.pending_ack_results) |r| a.free(r);
        a.free(session.session_name);
    }

    pub fn sessionId(session: *const Session) encoding.NodeId {
        return .{ .numeric = .{ .namespace = 1, .id = session.numeric_id } };
    }

    pub fn authenticationToken(session: *const Session) encoding.NodeId {
        return .{ .byte_string = .{ .namespace = 1, .id = &session.auth_token } };
    }

    fn findSubscription(session: *Session, subscription_id: u32) ?*Subscription {
        for (session.subscriptions.items) |sub| {
            if (sub.id == subscription_id) return sub;
        }
        return null;
    }
};

// ── the server ──────────────────────────────────────────────────────────────

pub const Server = struct {
    allocator: std.mem.Allocator,
    config: Config,
    /// Caller-owned address space — the server never frees it.
    store: *nodestore.NodeStore,
    /// Session identifiers, authentication tokens and nonces come from here.
    /// Pass a real CSPRNG in production: an `AuthenticationToken` is a bearer
    /// credential.
    random: std.Random,
    /// The OPC UA `DateTime` (100ns ticks since 1601-01-01) corresponding to
    /// `now_ms == 0` — the whole server's wall clock, injected once. Every
    /// timestamp this server writes is `wall_clock_epoch + now_ms * 10_000`.
    wall_clock_epoch: encoding.DateTime = 0,
    sessions: std.ArrayList(*Session) = .empty,
    next_session_id: u32 = 1,
    next_channel_id: u32 = 1,
    next_token_id: u32 = 1,
    next_subscription_id: u32 = 1,
    next_monitored_item_id: u32 = 1,
    next_continuation_handle: u32 = 1,

    /// With `config.security` the result holds the server's RSA private key.
    /// It and `config` lie in the caller's frame, where this module cannot
    /// clear them: keep the `Server` where the key may stay (static memory,
    /// the heap), and wipe what else held the key.
    pub fn init(allocator: std.mem.Allocator, store: *nodestore.NodeStore, config: Config, random: std.Random) Server {
        return .{ .allocator = allocator, .config = config, .store = store, .random = random };
    }

    pub fn deinit(srv: *Server) void {
        for (srv.sessions.items) |session| {
            session.deinit();
            srv.allocator.destroy(session);
        }
        srv.sessions.deinit(srv.allocator);
        srv.* = undefined;
    }

    /// The OPC UA `DateTime` for a driver-supplied millisecond timestamp.
    pub fn dateTime(srv: *const Server, now_ms: i64) encoding.DateTime {
        return srv.wall_clock_epoch +% (now_ms *% 10_000);
    }

    /// The same instant as **Unix seconds** — what X.509 `notBefore`/
    /// `notAfter` are measured in. 11644473600 is the 1601→1970 epoch offset
    /// in seconds; a `wall_clock_epoch` of 0 therefore lands in 1601, which
    /// is exactly why certificate-time checks are skipped when the caller
    /// never injected a wall clock.
    pub fn unixSeconds(srv: *const Server, now_ms: i64) i64 {
        return @divFloor(srv.dateTime(now_ms), 10_000_000) - 11_644_473_600;
    }

    /// Refresh `Server_ServerStatus` (i=2256) + `CurrentTime` (i=2258) from
    /// the driver's clock — the "this server is alive" heartbeat a simulation
    /// calls from its own loop (this module owns no timer).
    // secret-api-ok: writes the server-status nodes from the clock; no key or credential is read (the lint flags `Server` only because `config.security` holds the server key pair by pointer-reachable value).
    pub fn refreshTime(srv: *Server, now_ms: i64, start_time: encoding.DateTime) !void {
        try srv.store.refreshServerStatus(.{
            .start_time = start_time,
            .current_time = srv.dateTime(now_ms),
            .product_name = srv.config.application_name.text orelse "zig-libs opcua server",
            .product_uri = srv.config.product_uri,
        });
    }

    pub fn sessionCount(srv: *const Server) usize {
        return srv.sessions.items.len;
    }

    fn findSession(srv: *Server, auth_token: encoding.NodeId) ?*Session {
        const bytes = switch (auth_token) {
            .byte_string => |b| b.id orelse return null,
            else => return null,
        };
        if (bytes.len != 32) return null;
        for (srv.sessions.items) |session| {
            // Constant-time compare: the token is a bearer credential.
            if (std.crypto.timing_safe.eql([32]u8, session.auth_token, bytes[0..32].*)) return session;
        }
        return null;
    }

    fn removeSession(srv: *Server, session: *Session) void {
        for (srv.sessions.items, 0..) |s, i| {
            if (s == session) {
                _ = srv.sessions.orderedRemove(i);
                session.deinit();
                srv.allocator.destroy(session);
                return;
            }
        }
    }

    /// How many live sessions are bound to `channel_id`.
    pub fn sessionsOnChannel(srv: *const Server, channel_id: u32) usize {
        var n: usize = 0;
        for (srv.sessions.items) |session| {
            if (session.channel_id == channel_id) n += 1;
        }
        return n;
    }

    /// Delete every session bound to `channel_id` and return how many went.
    ///
    /// This is the *exact* reclamation trigger for this module: a session is
    /// pinned to the SecureChannel it was created on (`sessionOrFault`), and
    /// session transfer to another channel is deliberately not implemented, so
    /// the moment a channel goes away its sessions are unreachable **by
    /// anyone** — keeping them until `RevisedSessionTimeout` would only hold
    /// slots that nothing can ever use again. Called when a channel is closed
    /// or superseded, never on a channel that is still serving.
    ///
    /// `channel_id == 0` (a connection that never opened a channel) matches
    /// nothing: `CreateSession` refuses to run without a channel, so no
    /// session can carry that id.
    // secret-api-ok: walks the session table and frees sessions in place (`Session.deinit`); nothing secret is copied or read.
    pub fn closeChannelSessions(srv: *Server, channel_id: u32) usize {
        if (channel_id == 0) return 0;
        var removed: usize = 0;
        var i: usize = 0;
        while (i < srv.sessions.items.len) {
            const session = srv.sessions.items[i];
            if (session.channel_id == channel_id) {
                _ = srv.sessions.orderedRemove(i);
                session.deinit();
                srv.allocator.destroy(session);
                removed += 1;
                continue;
            }
            i += 1;
        }
        return removed;
    }

    /// Close every session whose `RevisedSessionTimeout` elapsed without a
    /// request (§5.6.2: the server "shall" delete it, along with its
    /// subscriptions).
    // secret-api-ok: walks the session table and frees timed-out sessions in place (`Session.deinit`); nothing secret is copied or read.
    pub fn expireSessions(srv: *Server, now_ms: i64) void {
        var i: usize = 0;
        while (i < srv.sessions.items.len) {
            const session = srv.sessions.items[i];
            const elapsed: f64 = @floatFromInt(now_ms -| session.last_activity_ms);
            if (elapsed > session.timeout_ms) {
                _ = srv.sessions.orderedRemove(i);
                session.deinit();
                srv.allocator.destroy(session);
                continue;
            }
            i += 1;
        }
    }
};

// ── the connection state machine ────────────────────────────────────────────

pub const ConnectionState = enum {
    /// Nothing but a `HEL` may arrive (§7.1.2).
    awaiting_hello,
    /// Handshake done; OPN/MSG/CLO are accepted.
    open,
    /// A fatal transport error was reported (`ERR` already written) or the
    /// client closed the channel — the driver should close the socket.
    closed,
};

/// OPC 10000-6 §6.7.2.4's successor rule, shared with the client side.
const sequenceFollows = security.sequenceFollows;

/// The negotiated limits (§7.1.3): the minimum of what each side proposed.
pub const Negotiated = struct {
    receive_buffer_size: u32 = 65_536,
    send_buffer_size: u32 = 65_536,
    max_message_size: u32 = 0,
    max_chunk_count: u32 = 0,
};

pub const Connection = struct {
    server: *Server,
    /// Caller-owned staging buffer for partial chunks. Must be at least
    /// `Limits.receive_buffer_size` bytes so one maximal chunk always fits.
    recv: []u8,
    recv_len: usize = 0,
    /// Caller-owned reassembly buffer for multi-chunk messages; bounds the
    /// largest request this connection accepts together with
    /// `Limits.max_message_size`.
    msg: []u8,
    msg_len: usize = 0,
    msg_type: ?transport.MessageType = null,
    msg_request_id: u32 = 0,
    chunk_count: u32 = 0,
    state: ConnectionState = .awaiting_hello,
    limits: Negotiated = .{},
    channel_id: u32 = 0,
    token_id: u32 = 0,
    token_created_ms: i64 = 0,
    token_lifetime_ms: u32 = 0,
    send_sequence_number: u32 = 0,
    /// The SequenceNumber of the last chunk that arrived *authenticated*
    /// (signed, and decrypted at SignAndEncrypt). Every later secured chunk
    /// must carry `sequenceFollows` of it — the replay defence of
    /// OPC 10000-6 §6.7.2.4. Rebased by an `issue` OPN; unused at `#None`,
    /// where nothing about a chunk is authenticated anyway.
    recv_sequence_number: u32 = 0,
    endpoint_url_buf: [256]u8 = undefined,
    endpoint_url_len: usize = 0,

    // ── SecurityPolicy#Basic256Sha256 state ─────────────────────────────────
    // All of it is inert at `SecurityPolicy#None`: `sec_mode == .none` is the
    // single branch every secured path is behind, so a None channel runs the
    // exact code (and produces the exact bytes) it did before.

    /// The policy this channel was opened with.
    sec_policy: security.SecurityPolicy = .none,
    /// The policy of the OPN currently being processed, set by
    /// `openAsymmetricChunk` once it has decided (and, for a signed policy,
    /// cryptographically proved) what arrived. One message is in flight at a
    /// time per connection, so a single slot is enough — and it keeps
    /// `handleOpenSecureChannel` from having to re-parse a header the
    /// security stage already validated.
    opn_policy: security.SecurityPolicy = .none,
    /// The mode this channel was opened with — `.none` until a
    /// Basic256Sha256 `OpenSecureChannel` succeeds.
    sec_mode: services.MessageSecurityMode = .none,
    /// The peer's application certificate from the OPN
    /// `AsymmetricAlgorithmSecurityHeader`, validated and then copied with
    /// the *server* allocator (it must outlive the per-message arena — the
    /// OPN response is encrypted to it, and `CreateSession` compares against
    /// it). Freed by `deinit`.
    client_certificate: ?[]u8 = null,
    /// Symmetric keys for the current token (`token_id`).
    keys: ?security.ChannelKeys = null,
    /// The token a renewal superseded, still accepted until
    /// `prev_token_valid_until_ms` (OPC 10000-6 §6.7.6's overlap). `0` = none.
    prev_token_id: u32 = 0,
    prev_token_valid_until_ms: i64 = 0,
    prev_keys: ?security.ChannelKeys = null,

    pub const InitError = error{BufferTooSmall};

    /// `recv_buf` must be >= the configured `receive_buffer_size` (a chunk is
    /// processed only once complete, so a smaller buffer could deadlock on a
    /// legal maximum-size chunk); `msg_buf` bounds reassembly.
    pub fn init(server: *Server, recv_buf: []u8, msg_buf: []u8) InitError!Connection {
        if (recv_buf.len < server.config.limits.receive_buffer_size) return error.BufferTooSmall;
        if (msg_buf.len < min_buffer_size) return error.BufferTooSmall;
        return .{ .server = server, .recv = recv_buf, .msg = msg_buf };
    }

    /// Give up this connection's SecureChannel: reclaim every session bound to
    /// it, then forget the channel and its tokens.
    ///
    /// Sessions are pinned to their channel and this module implements no
    /// session transfer, so a session whose channel is gone is unreachable by
    /// anyone; leaving it to idle out would let one peer strand
    /// `max_sessions` slots for a whole `RevisedSessionTimeout`. Idempotent —
    /// `channel_id` is cleared, so a second call reclaims nothing.
    fn closeChannel(c: *Connection) void {
        _ = c.server.closeChannelSessions(c.channel_id);
        c.channel_id = 0;
        c.token_id = 0;
        c.prev_token_id = 0;
        c.prev_token_valid_until_ms = 0;
    }

    /// Release everything this connection holds: the sessions on its
    /// SecureChannel (they die with the channel — see `closeChannel`), the
    /// peer certificate, and both key sets, `secureZero`ed.
    ///
    /// **Every driver must call this when the socket goes away**, including at
    /// `SecurityPolicy#None`: a peer that vanishes without a `CLO` reaches no
    /// other reclamation path, and its session slots would be held until they
    /// time out. (Before session reclamation existed, a None connection owned
    /// nothing and skipping `deinit` was merely wasteful; now it leaks slots.)
    pub fn deinit(c: *Connection) void {
        c.closeChannel();
        if (c.client_certificate) |cert| c.server.allocator.free(cert);
        c.client_certificate = null;
        if (c.keys) |*k| k.wipe();
        if (c.prev_keys) |*k| k.wipe();
        c.keys = null;
        c.prev_keys = null;
    }

    pub fn endpointUrl(c: *const Connection) []const u8 {
        return c.endpoint_url_buf[0..c.endpoint_url_len];
    }

    /// `true` once the driver should stop reading and close the socket.
    pub fn isClosed(c: *const Connection) bool {
        return c.state == .closed;
    }

    // ── entry point 1: bytes in ─────────────────────────────────────────────

    /// Feed `input` (any amount, any framing) and write whatever the server
    /// answers into `out`. Never blocks, never allocates unboundedly: input is
    /// bounded by the negotiated receive buffer, reassembly by
    /// `max_message_size`/`max_chunk_count`, and any violation writes an `ERR`
    /// (§7.1.4) and closes the connection instead of growing.
    pub fn feed(c: *Connection, input: []const u8, out: *std.Io.Writer, now_ms: i64) ServerError!void {
        var rest = input;
        while (rest.len > 0) {
            if (c.state == .closed) return;
            const space = c.recv.len - c.recv_len;
            if (space == 0) {
                try c.fail(out, status.bad_tcp_message_too_large, "chunk exceeds the receive buffer");
                return;
            }
            const n = @min(space, rest.len);
            @memcpy(c.recv[c.recv_len..][0..n], rest[0..n]);
            c.recv_len += n;
            rest = rest[n..];
            try c.drain(out, now_ms);
        }
    }

    /// Pull complete chunks out of `recv` and process them.
    fn drain(c: *Connection, out: *std.Io.Writer, now_ms: i64) ServerError!void {
        while (c.state != .closed) {
            if (c.recv_len < header_size) return;
            const type_bytes: *const [3]u8 = c.recv[0..3];
            const chunk_byte = c.recv[3];
            const size = std.mem.readInt(u32, c.recv[4..8], .little);

            const message_type = transport.MessageType.fromCode(type_bytes) orelse {
                try c.fail(out, status.bad_tcp_message_type_invalid, "unknown message type");
                return;
            };
            const chunk_type = std.enums.fromInt(transport.ChunkType, chunk_byte) orelse {
                try c.fail(out, status.bad_tcp_message_type_invalid, "unknown chunk type");
                return;
            };
            if (size < header_size) {
                try c.fail(out, status.bad_tcp_message_type_invalid, "chunk size below the header size");
                return;
            }
            const accept_limit = if (c.state == .awaiting_hello)
                c.server.config.limits.receive_buffer_size
            else
                c.limits.receive_buffer_size;
            if (size > accept_limit) {
                try c.fail(out, status.bad_tcp_message_too_large, "chunk exceeds the negotiated receive buffer size");
                return;
            }
            if (c.recv_len < size) return; // wait for the rest of this chunk

            // The 8-byte MessageHeader is part of the *signed* range of a
            // secured chunk (OPC 10000-6 §6.7.2), so it is carried alongside
            // the body rather than dropped once parsed.
            const header: [header_size]u8 = c.recv[0..header_size].*;
            const body = c.recv[header_size..size];
            try c.processChunk(&header, message_type, chunk_type, body, out, now_ms);

            const leftover = c.recv_len - size;
            if (leftover > 0) std.mem.copyForwards(u8, c.recv[0..leftover], c.recv[size..c.recv_len]);
            c.recv_len = leftover;
        }
    }

    fn processChunk(
        c: *Connection,
        header: *const [header_size]u8,
        message_type: transport.MessageType,
        chunk_type: transport.ChunkType,
        body: []const u8,
        out: *std.Io.Writer,
        now_ms: i64,
    ) ServerError!void {
        switch (c.state) {
            .closed => return,
            .awaiting_hello => {
                if (message_type != .hello) {
                    try c.fail(out, status.bad_tcp_message_type_invalid, "expected a Hello message");
                    return;
                }
                try c.handleHello(body, out);
            },
            .open => switch (message_type) {
                .hello => try c.fail(out, status.bad_tcp_message_type_invalid, "Hello after the handshake"),
                // A client never sends these.
                .acknowledge, .error_msg => try c.fail(out, status.bad_tcp_message_type_invalid, "server-only message type from a client"),
                .open_secure_channel, .message, .close_secure_channel => try c.handleSecureChunk(header, message_type, chunk_type, body, out, now_ms),
            },
        }
    }

    // ── §7.1.2/§7.1.3: Hello / Acknowledge ──────────────────────────────────

    fn handleHello(c: *Connection, body: []const u8, out: *std.Io.Writer) ServerError!void {
        if (body.len < 24) {
            try c.fail(out, status.bad_tcp_internal_error, "truncated Hello");
            return;
        }
        var r: std.Io.Reader = .fixed(body);
        const protocol_version = r.takeInt(u32, .little) catch unreachable;
        const client_receive_buffer = r.takeInt(u32, .little) catch unreachable;
        const client_send_buffer = r.takeInt(u32, .little) catch unreachable;
        const client_max_message = r.takeInt(u32, .little) catch unreachable;
        const client_max_chunks = r.takeInt(u32, .little) catch unreachable;
        const url_len = r.takeInt(i32, .little) catch unreachable;

        if (protocol_version != 0) {
            try c.fail(out, status.bad_protocol_version_unsupported, "only protocol version 0 exists");
            return;
        }
        if (url_len > 0) {
            const n: usize = @intCast(url_len);
            if (n > max_endpoint_url_len or n > body.len - 24) {
                try c.fail(out, status.bad_tcp_endpoint_url_invalid, "endpoint URL too long");
                return;
            }
            const url = r.take(n) catch {
                try c.fail(out, status.bad_tcp_endpoint_url_invalid, "truncated endpoint URL");
                return;
            };
            const keep = @min(url.len, c.endpoint_url_buf.len);
            @memcpy(c.endpoint_url_buf[0..keep], url[0..keep]);
            c.endpoint_url_len = keep;
        } else if (url_len < -1) {
            try c.fail(out, status.bad_tcp_endpoint_url_invalid, "negative endpoint URL length");
            return;
        }
        // §7.1.2: both of the client's buffer sizes must be at least 8192.
        if (client_receive_buffer < min_buffer_size or client_send_buffer < min_buffer_size) {
            try c.fail(out, status.bad_tcp_not_enough_resources, "buffer sizes below the 8192-byte minimum");
            return;
        }

        const own = c.server.config.limits;
        c.limits = .{
            // What we may put on the wire is bounded by what the client can
            // receive, and vice versa.
            .send_buffer_size = @min(own.send_buffer_size, client_receive_buffer),
            .receive_buffer_size = @min(own.receive_buffer_size, client_send_buffer),
            .max_message_size = minLimit(own.max_message_size, client_max_message),
            .max_chunk_count = minLimit(own.max_chunk_count, client_max_chunks),
        };
        c.state = .open;

        var ack: [20]u8 = undefined;
        std.mem.writeInt(u32, ack[0..4], 0, .little);
        std.mem.writeInt(u32, ack[4..8], c.limits.receive_buffer_size, .little);
        std.mem.writeInt(u32, ack[8..12], c.limits.send_buffer_size, .little);
        std.mem.writeInt(u32, ack[12..16], c.limits.max_message_size, .little);
        std.mem.writeInt(u32, ack[16..20], c.limits.max_chunk_count, .little);
        try writeChunkHeader(out, .acknowledge, .final, header_size + ack.len);
        try out.writeAll(&ack);
    }

    /// `0` means "no limit" on the wire, so it loses to any concrete value.
    fn minLimit(a: u32, b: u32) u32 {
        if (a == 0) return b;
        if (b == 0) return a;
        return @min(a, b);
    }

    // ── §6.7.2: secure-conversation chunks ──────────────────────────────────

    fn handleSecureChunk(
        c: *Connection,
        header: *const [header_size]u8,
        message_type: transport.MessageType,
        chunk_type: transport.ChunkType,
        wire_body: []const u8,
        out: *std.Io.Writer,
        now_ms: i64,
    ) ServerError!void {
        // Stage 1 — security. At SecurityMode=None this whole block resolves
        // to `body = wire_body` and nothing is allocated. Otherwise the chunk
        // is decrypted + signature-verified here, *before* a single field of
        // it is believed, and `body` becomes the recovered plaintext (same
        // layout: SecureChannelId, security header, SequenceHeader, payload).
        var opened: ?[]u8 = null;
        defer if (opened) |o| {
            std.crypto.secureZero(u8, o);
            c.server.allocator.free(o);
        };
        var body = wire_body;

        if (body.len < 4) {
            try c.fail(out, status.bad_tcp_internal_error, "truncated secure-conversation header");
            return;
        }
        // An OpenSecureChannel is one final chunk (OPC 10000-6 §6.7.2; asyncua
        // sends it so, open62541 refuses anything else with this same code).
        // Decided on the MessageHeader alone, before the security stage: a
        // multi-chunk OPN was otherwise RSA-decrypted chunk by chunk, up to
        // `max_chunk_count` of them, before a single signature had been
        // checked (review 2026-10-06).
        if (message_type == .open_secure_channel and chunk_type != .final) {
            try c.fail(out, status.bad_tcp_message_type_invalid, "OpenSecureChannel must be a single final chunk");
            return;
        }
        const unsealed: ChunkOpen = switch (message_type) {
            .open_secure_channel => try c.openAsymmetricChunk(header, wire_body, out, now_ms),
            .message, .close_secure_channel => try c.openSymmetricChunk(header, wire_body, out, now_ms),
            else => unreachable,
        };
        switch (unsealed) {
            .failed => return, // the ERR is already written, the socket is done
            .plaintext => {},
            .opened => |plain| {
                opened = plain;
                body = plain;
            },
        }

        // Stage 2 — the plaintext chunk headers, identical at every mode.
        var r: std.Io.Reader = .fixed(body);
        const channel_id = r.takeInt(u32, .little) catch unreachable;

        switch (message_type) {
            .open_secure_channel => {
                // AsymmetricAlgorithmSecurityHeader: SecurityPolicyUri,
                // SenderCertificate, ReceiverCertificateThumbprint (§6.7.2)
                // — already inspected (and, when secured, cryptographically
                // bound to the message) by `openAsymmetricChunk`; skipped
                // here without allocating.
                for (0..3) |_| {
                    _ = takeStringSlice(&r) catch {
                        try c.fail(out, status.bad_tcp_internal_error, "truncated asymmetric security header");
                        return;
                    };
                }
                if (channel_id != 0 and channel_id != c.channel_id) {
                    try c.fail(out, status.bad_tcp_secure_channel_unknown, "unknown secure channel");
                    return;
                }
            },
            .message, .close_secure_channel => {
                if (c.channel_id == 0 or channel_id != c.channel_id) {
                    try c.fail(out, status.bad_tcp_secure_channel_unknown, "no such secure channel on this connection");
                    return;
                }
                const token_id = r.takeInt(u32, .little) catch {
                    try c.fail(out, status.bad_tcp_internal_error, "truncated symmetric security header");
                    return;
                };
                // At SecurityMode != None `openSymmetricChunk` already picked
                // (and time-checked) the token this chunk was signed under —
                // reaching here means it was the current one or the one still
                // inside the renewal overlap.
                if (c.sec_mode == .none and token_id != c.token_id) {
                    try c.fail(out, status.bad_tcp_secure_channel_unknown, "unknown security token");
                    return;
                }
            },
            else => unreachable,
        }

        // SequenceHeader (§6.7.3). SecurityMode=None gives no integrity
        // protection, so there a sequence number is not validated — it is only
        // carried back on the response.
        const sequence_number = r.takeInt(u32, .little) catch {
            try c.fail(out, status.bad_tcp_internal_error, "truncated sequence header");
            return;
        };
        // On an authenticated chunk it is the replay defence (§6.7.2.4): the
        // HMAC/signature proves the bytes came from the peer, not that they
        // came from it only once. Without this a captured Write or Call
        // re-executed every time it was played back for as long as the token
        // lived (review 2026-10-06, M1). An `issue` OPN (SecureChannelId 0)
        // starts a new channel and with it a new count; a renewal of a secured
        // channel continues the count like any other chunk, so an old renewal
        // cannot be replayed to rebase it.
        if (opened != null) {
            const rebase = message_type == .open_secure_channel and (channel_id == 0 or c.sec_mode == .none);
            if (!rebase and !sequenceFollows(c.recv_sequence_number, sequence_number)) {
                try c.fail(out, status.bad_security_checks_failed, "SequenceNumber does not follow the previous chunk");
                return;
            }
            c.recv_sequence_number = sequence_number;
        }
        const request_id = r.takeInt(u32, .little) catch {
            try c.fail(out, status.bad_tcp_internal_error, "truncated sequence header");
            return;
        };
        const payload = r.buffered();

        if (chunk_type == .abort) {
            // §6.7.2: discard everything gathered for this message and carry
            // on — an abort cancels one request, it is not a connection-level
            // failure.
            c.resetAssembly();
            return;
        }

        // Reassembly, with every limit enforced explicitly.
        if (c.msg_len == 0) {
            c.msg_type = message_type;
            c.msg_request_id = request_id;
        } else if (c.msg_type != message_type or c.msg_request_id != request_id) {
            try c.fail(out, status.bad_tcp_message_type_invalid, "interleaved chunk runs are not supported");
            return;
        }
        c.chunk_count += 1;
        if (c.limits.max_chunk_count != 0 and c.chunk_count > c.limits.max_chunk_count) {
            try c.fail(out, status.bad_tcp_message_too_large, "chunk count exceeds the negotiated maximum");
            return;
        }
        if (c.msg_len + payload.len > c.msg.len) {
            try c.fail(out, status.bad_tcp_message_too_large, "reassembled message exceeds the reassembly buffer");
            return;
        }
        if (c.limits.max_message_size != 0 and c.msg_len + payload.len > c.limits.max_message_size) {
            try c.fail(out, status.bad_tcp_message_too_large, "reassembled message exceeds the negotiated maximum");
            return;
        }
        @memcpy(c.msg[c.msg_len..][0..payload.len], payload);
        c.msg_len += payload.len;
        if (chunk_type == .intermediate) return;

        const message = c.msg[0..c.msg_len];
        c.resetAssembly();
        try c.processMessage(message_type, request_id, message, out, now_ms);
    }

    /// What the security stage did with an inbound chunk.
    const ChunkOpen = union(enum) {
        /// `SecurityPolicy#None`: the wire body *is* the plaintext body.
        plaintext,
        /// Recovered plaintext, server-allocator-owned (caller frees).
        opened: []u8,
        /// Rejected — an `ERR` is already on the wire and the connection is
        /// closed. Every failure in this stage is fatal to the channel by
        /// design: a chunk that does not decrypt, does not verify, names an
        /// unknown token or carries an untrusted certificate is not a service
        /// error to be answered politely, it is a broken or hostile peer
        /// (OPC 10000-6 §6.7.2, §7.1.4).
        failed,
    };

    /// Security stage for an OPN chunk. The
    /// `AsymmetricAlgorithmSecurityHeader` rides in the clear precisely so
    /// this can happen: read the policy, decide whether we serve it, check
    /// that the sender addressed *our* certificate, run the sender's
    /// certificate past the caller's trust policy, then RSA-OAEP-decrypt the
    /// body with our private key and RSA-PKCS1v1.5/SHA-256-verify the
    /// signature against the certificate the header carried.
    fn openAsymmetricChunk(
        c: *Connection,
        header: *const [header_size]u8,
        wire_body: []const u8,
        out: *std.Io.Writer,
        now_ms: i64,
    ) ServerError!ChunkOpen {
        const view = security.viewAsymmetricHeader(wire_body) orelse {
            try c.fail(out, status.bad_tcp_internal_error, "truncated asymmetric security header");
            return .failed;
        };
        if (std.mem.eql(u8, view.security_policy_uri, services.security_policy_none_uri)) {
            if (c.sec_mode != .none) {
                // A secured channel cannot be renewed in the clear.
                try c.fail(out, status.bad_security_policy_rejected, "SecurityPolicy#None OPN on a secured channel");
                return .failed;
            }
            c.opn_policy = .none;
            return .plaintext;
        }
        // Basic256Sha256, Aes128_Sha256_RsaOaep or Aes256_Sha256_RsaPss.
        const policy = security.SecurityPolicy.fromUri(view.security_policy_uri) orelse {
            try c.fail(out, status.bad_security_policy_rejected, "unsupported SecurityPolicy");
            return .failed;
        };

        // By pointer: a by-value copy would put the server's RSA private key
        // (`SecurityConfig.credentials`) in this frame, above any burn.
        const sec: *const SecurityConfig = if (c.server.config.security) |*s| s else {
            // No key pair configured: say so plainly rather than pretend.
            try c.fail(out, status.bad_security_policy_rejected, "this server is configured for SecurityPolicy#None only");
            return .failed;
        };
        // Our own key must satisfy the policy's band, or this server cannot
        // honestly offer the policy (OPC 10000-7).
        if (!sec.insecure_allow_key_length_outside_policy and
            !policy.allowsKeyBits(sec.credentials.public_key.bits()))
        {
            try c.fail(out, status.bad_security_policy_rejected, "own RSA key length is outside the SecurityPolicy's band");
            return .failed;
        }
        // Bound the private-key work before doing any: each RSA-OAEP block of
        // the encrypted region is one private-key operation, all of them spent
        // before the signature can say who sent it (review 2026-10-06).
        if (wire_body.len - view.encrypted_region_offset > sec.max_opn_encrypted_len) {
            try c.fail(out, status.bad_tcp_message_too_large, "OpenSecureChannel encrypted region exceeds max_opn_encrypted_len");
            return .failed;
        }

        // The sender must have encrypted to *our* certificate; a mismatched
        // thumbprint means the OPN was meant for a different server (or was
        // replayed at us), and our private key would produce garbage.
        const thumbprint = security.certificateThumbprint(sec.credentials.certificate_der);
        const claimed = view.receiver_certificate_thumbprint orelse &.{};
        if (!security.constantTimeEql(claimed, &thumbprint)) {
            try c.fail(out, status.bad_certificate_invalid, "ReceiverCertificateThumbprint is not this server's certificate");
            return .failed;
        }

        const client_cert = view.sender_certificate orelse {
            try c.fail(out, status.bad_certificate_invalid, "no SenderCertificate on a secured OpenSecureChannel");
            return .failed;
        };
        if (client_cert.len > sec.max_certificate_len) {
            try c.fail(out, status.bad_certificate_invalid, "SenderCertificate exceeds max_certificate_len");
            return .failed;
        }
        const verdict = c.checkPeerCertificate(sec, client_cert, now_ms);
        if (verdict != status.good) {
            try c.fail(out, verdict, "SenderCertificate rejected");
            return .failed;
        }
        // On a *renewal* the certificate must be the one that opened the
        // channel — otherwise anyone who can reach the socket could re-key it.
        if (c.client_certificate) |pinned| {
            if (!security.constantTimeEql(pinned, client_cert)) {
                try c.fail(out, status.bad_certificate_invalid, "OpenSecureChannel certificate differs from the one that opened this channel");
                return .failed;
            }
        }

        const plain = security.openAsymmetricMessage(
            c.server.allocator,
            policy,
            header,
            wire_body,
            &sec.credentials.private_key,
            client_cert,
        ) catch |err| switch (err) {
            error.OutOfMemory => return error.OutOfMemory,
            error.InvalidCertificate => {
                try c.fail(out, status.bad_certificate_invalid, "SenderCertificate carries no usable RSA key");
                return .failed;
            },
            error.SignatureVerificationFailed => {
                try c.fail(out, status.bad_security_checks_failed, "OpenSecureChannel signature did not verify");
                return .failed;
            },
            error.DecryptionError, error.InvalidSecureMessage, error.BufferTooSmall => {
                try c.fail(out, status.bad_security_checks_failed, "OpenSecureChannel did not decrypt");
                return .failed;
            },
        };
        errdefer c.server.allocator.free(plain);

        // Only now — after the signature proved the sender holds the key —
        // is the certificate worth keeping.
        if (c.client_certificate == null) {
            c.client_certificate = try c.server.allocator.dupe(u8, client_cert);
        }
        c.opn_policy = policy;
        return .{ .opened = plain };
    }

    /// Security stage for a MSG/CLO chunk on a secured channel: pick the
    /// SecurityToken the chunk names (current, or the previous one still
    /// inside its renewal overlap), reject an expired one, then decrypt +
    /// HMAC-verify with that token's keys.
    fn openSymmetricChunk(
        c: *Connection,
        header: *const [header_size]u8,
        wire_body: []const u8,
        out: *std.Io.Writer,
        now_ms: i64,
    ) ServerError!ChunkOpen {
        if (c.sec_mode == .none) return .plaintext;
        if (wire_body.len < 8) {
            try c.fail(out, status.bad_tcp_internal_error, "truncated symmetric security header");
            return .failed;
        }
        const token_id = std.mem.readInt(u32, wire_body[4..8], .little);
        // By pointer: a by-value copy would put the channel keys in this frame.
        const keys: *const security.ChannelKeys = blk: {
            if (token_id == c.token_id) {
                if (c.tokenExpired(now_ms)) {
                    try c.fail(out, status.bad_secure_channel_token_unknown, "SecurityToken lifetime elapsed without a renewal");
                    return .failed;
                }
                break :blk if (c.keys) |*k| k else {
                    try c.fail(out, status.bad_secure_channel_token_unknown, "no keys for this SecurityToken");
                    return .failed;
                };
            }
            if (token_id != 0 and token_id == c.prev_token_id and now_ms <= c.prev_token_valid_until_ms) {
                // Never `.?`: a previous token without keys must be a refusal,
                // not a panic reachable from the wire (review 2026-10-06, H1).
                break :blk if (c.prev_keys) |*k| k else {
                    try c.fail(out, status.bad_secure_channel_token_unknown, "no keys for the previous SecurityToken");
                    return .failed;
                };
            }
            try c.fail(out, status.bad_secure_channel_token_unknown, "unknown or expired security token");
            return .failed;
        };

        const plain = security.symmetricDecryptAndVerify(
            c.server.allocator,
            header,
            wire_body,
            c.sec_mode,
            keys,
            .client_to_server,
        ) catch |err| switch (err) {
            error.OutOfMemory => return error.OutOfMemory,
            error.SignatureVerificationFailed => {
                try c.fail(out, status.bad_security_checks_failed, "chunk signature did not verify");
                return .failed;
            },
            error.InvalidSecureMessage => {
                try c.fail(out, status.bad_security_checks_failed, "malformed secure chunk (padding/alignment)");
                return .failed;
            },
        };
        return .{ .opened = plain };
    }

    /// Has the current SecurityToken outlived its `RevisedLifetime`? Only
    /// enforced on a secured channel: at `SecurityPolicy#None` the token is
    /// a bookkeeping number with nothing behind it, and enforcing it there
    /// would change long-standing None behaviour for no security gain.
    fn tokenExpired(c: *const Connection, now_ms: i64) bool {
        if (c.sec_mode == .none) return false;
        if (c.token_lifetime_ms == 0) return false;
        return now_ms -| c.token_created_ms > @as(i64, c.token_lifetime_ms);
    }

    /// Structure + validity period + the caller's trust policy, in that
    /// order. Returns `status.good` or the `Bad…` code to answer with.
    fn checkPeerCertificate(c: *Connection, sec: *const SecurityConfig, certificate_der: []const u8, now_ms: i64) encoding.StatusCode {
        // OPC 10000-7 key-length band (2048..4096 bits for every secured
        // policy here: Basic256Sha256, Aes128_Sha256_RsaOaep, Aes256_Sha256_RsaPss);
        // open62541's `rsaNewChannelContext` answers the same status. Checked
        // on the modulus length before the key is parsed, so a key past this
        // build's RSA capacity (profile=small: 4096) gets the same answer.
        const peer_bits = security.certificateKeyBits(certificate_der) catch return status.bad_certificate_invalid;
        if (!sec.insecure_allow_key_length_outside_policy and !security.SecurityPolicy.basic256sha256.allowsKeyBits(peer_bits))
            return status.bad_certificate_use_not_allowed;
        // Must parse and carry an RSA key — everything downstream assumes it.
        _ = security.certificatePublicKey(certificate_der) catch return status.bad_certificate_invalid;

        // notBefore/notAfter, against the wall clock the caller injected.
        // `wall_clock_epoch == 0` means no wall clock was injected at all
        // (the server's time base is then 1601-01-01), so there is nothing
        // honest to compare against and the window check is skipped — see
        // `Server.wall_clock_epoch`.
        if (c.server.wall_clock_epoch != 0) {
            const validity = security.certificateValidity(certificate_der) catch return status.bad_certificate_invalid;
            if (!validity.covers(c.server.unixSeconds(now_ms))) return status.bad_certificate_time_invalid;
        }

        if (sec.certificate_policy) |policy| return policy.check(policy.context, certificate_der);
        return status.good;
    }

    fn resetAssembly(c: *Connection) void {
        c.msg_len = 0;
        c.msg_type = null;
        c.msg_request_id = 0;
        c.chunk_count = 0;
    }

    /// Read an OPC UA String/ByteString without allocating: the length prefix
    /// plus a borrowed slice of the reader's buffer.
    fn takeStringSlice(r: *std.Io.Reader) !?[]const u8 {
        const len = try r.takeInt(i32, .little);
        if (len == -1) return null;
        if (len < -1) return error.BadLength;
        return try r.take(@intCast(len));
    }

    // ── §7.1.4: the transport-level Error message ───────────────────────────

    /// Write an `ERR` message and close: every one of these is a protocol
    /// violation or a resource bound the peer blew through, and §7.1.4 takes
    /// the socket with it.
    fn fail(c: *Connection, out: *std.Io.Writer, code: encoding.StatusCode, reason: []const u8) ServerError!void {
        c.state = .closed;
        // The socket goes with the `ERR`, and so does the SecureChannel: its
        // sessions can never be reached again, so their slots come back now.
        c.closeChannel();
        c.resetAssembly();
        const size: usize = header_size + 4 + 4 + reason.len;
        try writeChunkHeader(out, .error_msg, .final, size);
        try out.writeInt(u32, code, .little);
        try out.writeInt(i32, @intCast(reason.len), .little);
        try out.writeAll(reason);
    }

    fn writeChunkHeader(out: *std.Io.Writer, message_type: transport.MessageType, chunk_type: transport.ChunkType, size: usize) ServerError!void {
        try out.writeAll(message_type.code());
        try out.writeByte(@backingInt(chunk_type));
        try out.writeInt(u32, @intCast(size), .little);
    }

    // ── outgoing messages ───────────────────────────────────────────────────

    fn nextSequenceNumber(c: *Connection) u32 {
        // §6.7.2: sequence numbers are per-channel and wrap back to 1.
        c.send_sequence_number = if (c.send_sequence_number > std.math.maxInt(u32) - 1024) 1 else c.send_sequence_number + 1;
        return c.send_sequence_number;
    }

    /// Send one service response, split across as many chunks as the
    /// negotiated `send_buffer_size` requires (`C`… then `F`).
    fn sendMessage(
        c: *Connection,
        out: *std.Io.Writer,
        message_type: transport.MessageType,
        request_id: u32,
        payload: []const u8,
    ) ServerError!void {
        // The signature + padding footer eat into what a chunk can carry, so
        // a secured chunk's payload budget is smaller than a plain one's.
        const max_body: usize = @max(@as(usize, 1), if (c.sec_mode == .none)
            c.limits.send_buffer_size -| symmetric_overhead
        else
            security.maxSymmetricPayload(c.limits.send_buffer_size, c.sec_mode));
        const chunks = (payload.len + max_body - 1) / max_body;
        if (c.limits.max_chunk_count != 0 and chunks > c.limits.max_chunk_count) return error.ResponseTooLarge;

        var offset: usize = 0;
        while (true) {
            const take = @min(payload.len - offset, max_body);
            const is_final = offset + take == payload.len;
            const chunk_type: transport.ChunkType = if (is_final) .final else .intermediate;
            if (c.sec_mode == .none) {
                try writeChunkHeader(out, message_type, chunk_type, symmetric_overhead + take);
                try out.writeInt(u32, c.channel_id, .little);
                try out.writeInt(u32, c.token_id, .little);
                try out.writeInt(u32, c.nextSequenceNumber(), .little);
                try out.writeInt(u32, request_id, .little);
                try out.writeAll(payload[offset..][0..take]);
            } else {
                try c.sendSecuredChunk(out, message_type, chunk_type, request_id, payload[offset..][0..take]);
            }
            offset += take;
            if (is_final) break;
        }
    }

    /// One MSG/CLO chunk, signed (and at SignAndEncrypt encrypted) under the
    /// *current* SecurityToken's keys. Built into a scratch buffer because
    /// the signature covers the finished MessageHeader — the size field can
    /// only be filled in once the padding is known, so nothing can be
    /// streamed straight to `out`.
    fn sendSecuredChunk(
        c: *Connection,
        out: *std.Io.Writer,
        message_type: transport.MessageType,
        chunk_type: transport.ChunkType,
        request_id: u32,
        payload: []const u8,
    ) ServerError!void {
        const keys: *const security.ChannelKeys = if (c.keys) |*k| k else return error.ResponseTooLarge; // unreachable in practice: sec_mode != none implies keys
        var body = std.Io.Writer.Allocating.init(c.server.allocator);
        defer body.deinit();
        try body.writer.writeInt(u32, c.channel_id, .little);
        try body.writer.writeInt(u32, c.token_id, .little);
        try body.writer.writeInt(u32, c.nextSequenceNumber(), .little);
        try body.writer.writeInt(u32, request_id, .little);
        try body.writer.writeAll(payload);

        const sealed = security.symmetricSealChunk(
            c.server.allocator,
            message_type.code(),
            @backingInt(chunk_type),
            body.writer.buffered(),
            c.sec_mode,
            keys,
            .server_to_client,
        ) catch |err| switch (err) {
            error.OutOfMemory => return error.OutOfMemory,
            // As above: the mode is a secured one here and the body has its
            // headers, so this arm has no path to it.
            error.InvalidSecureMessage => return error.ResponseTooLarge,
        };
        defer c.server.allocator.free(sealed);
        std.crypto.secureZero(u8, body.writer.buffered());
        try out.writeAll(sealed);
    }

    /// The OPN response carries the `AsymmetricAlgorithmSecurityHeader`
    /// instead of a TokenId (§6.7.2). Always a single chunk: at
    /// SecurityMode=None the response is a couple of hundred bytes, and at
    /// Basic256Sha256 it is the response plus one certificate.
    fn sendOpenResponse(c: *Connection, out: *std.Io.Writer, request_id: u32, payload: []const u8) ServerError!void {
        if (c.sec_mode == .none) {
            const uri = services.security_policy_none_uri;
            const size = header_size + 4 + (4 + uri.len) + 4 + 4 + 8 + payload.len;
            try writeChunkHeader(out, .open_secure_channel, .final, size);
            try out.writeInt(u32, c.channel_id, .little);
            try out.writeInt(i32, @intCast(uri.len), .little);
            try out.writeAll(uri);
            try out.writeInt(i32, -1, .little); // SenderCertificate: none
            try out.writeInt(i32, -1, .little); // ReceiverCertificateThumbprint: none
            try out.writeInt(u32, c.nextSequenceNumber(), .little);
            try out.writeInt(u32, request_id, .little);
            try out.writeAll(payload);
            return;
        }

        // Basic256Sha256: our certificate goes out in the clear, the client's
        // thumbprint says whose key we encrypted to, and everything from the
        // SequenceHeader on is signed with our private key and encrypted to
        // the client's certificate — the mirror of `openAsymmetricChunk`.
        const sec = &c.server.config.security.?; // by pointer: holds the RSA private key
        const client_cert = c.client_certificate.?;
        const thumbprint = security.certificateThumbprint(client_cert);

        var body = std.Io.Writer.Allocating.init(c.server.allocator);
        defer body.deinit();
        var e = encoding.Encoder.init(&body.writer);
        try body.writer.writeInt(u32, c.channel_id, .little);
        try security.encodeAsymmetricAlgorithmSecurityHeader(&e, .{
            .security_policy_uri = c.sec_policy.uri(),
            .sender_certificate = sec.credentials.certificate_der,
            .receiver_certificate_thumbprint = &thumbprint,
        });
        const encrypted_region_offset = body.writer.buffered().len;
        try body.writer.writeInt(u32, c.nextSequenceNumber(), .little);
        try body.writer.writeInt(u32, request_id, .little);
        try body.writer.writeAll(payload);

        const sealed = security.sealAsymmetricMessage(
            c.server.allocator,
            c.sec_policy,
            c.server.random,
            transport.MessageType.open_secure_channel.code(),
            body.writer.buffered(),
            encrypted_region_offset,
            &sec.credentials,
            client_cert,
        ) catch |err| switch (err) {
            error.OutOfMemory => return error.OutOfMemory,
            // The client certificate was parsed and accepted on the way in,
            // and our own key is our own — neither can fail here in practice.
            else => return error.ResponseTooLarge,
        };
        defer c.server.allocator.free(sealed);
        try out.writeAll(sealed);
    }

    // ── entry point 2: the clock ────────────────────────────────────────────

    /// Advance the server's time: expire sessions, run every due publishing
    /// cycle, and answer queued `PublishRequest`s. Call it whenever the
    /// driver's poll times out (`feed` already does it for the requests it
    /// processes).
    pub fn tick(c: *Connection, out: *std.Io.Writer, now_ms: i64) ServerError!void {
        return burn.run(burn.tick_burn, ServerError!void, tickBody, .{ c, out, now_ms });
    }

    fn tickBody(c: *Connection, out: *std.Io.Writer, now_ms: i64) ServerError!void {
        if (c.state == .closed) return;
        c.server.expireSessions(now_ms);
        for (c.server.sessions.items) |session| {
            if (session.channel_id != c.channel_id) continue;
            try c.serviceSubscriptions(session, out, now_ms);
        }
    }

    // ── message dispatch ────────────────────────────────────────────────────

    const Ctx = struct {
        conn: *Connection,
        srv: *Server,
        arena: std.mem.Allocator,
        out: *std.Io.Writer,
        now_ms: i64,
        request_id: u32,
        request_handle: u32 = 0,
        message_type: transport.MessageType,

        fn responseHeader(ctx: *const Ctx, service_result: encoding.StatusCode) services.ResponseHeader {
            return .{
                .timestamp = ctx.srv.dateTime(ctx.now_ms),
                .request_handle = ctx.request_handle,
                .service_result = service_result,
                .service_diagnostics = .{},
                .string_table = null,
                .additional_header = services.no_additional_header,
            };
        }
    };

    const HandlerError = ServerError || encoding.DecodeError;

    fn processMessage(
        c: *Connection,
        message_type: transport.MessageType,
        request_id: u32,
        message: []const u8,
        out: *std.Io.Writer,
        now_ms: i64,
    ) ServerError!void {
        var arena_state = std.heap.ArenaAllocator.init(c.server.allocator);
        defer arena_state.deinit();
        var ctx: Connection.Ctx = .{
            .conn = c,
            .srv = c.server,
            .arena = arena_state.allocator(),
            .out = out,
            .now_ms = now_ms,
            .request_id = request_id,
            .message_type = message_type,
        };

        c.dispatch(&ctx, message) catch |err| switch (err) {
            error.OutOfMemory => try sendFault(&ctx, status.bad_out_of_memory),
            error.ResponseTooLarge => try sendFault(&ctx, status.bad_encoding_limits_exceeded),
            error.WriteFailed => return error.WriteFailed,
            // Everything remaining is a `DecodeError` (or the encoder's
            // ValueTooLarge): a malformed request is a fault, never a crash
            // and never a dropped connection.
            else => try sendFault(&ctx, status.bad_decoding_error),
        };
    }

    fn dispatch(c: *Connection, ctx: *Ctx, message: []const u8) HandlerError!void {
        var r: std.Io.Reader = .fixed(message);
        var d = encoding.Decoder.init(&r, ctx.arena);
        const type_id = try d.decodeNodeId();

        if (ctx.message_type == .open_secure_channel) {
            if (!services.nodeIdEql(type_id, services.type_id.open_secure_channel_request)) {
                try c.fail(ctx.out, status.bad_tcp_message_type_invalid, "OPN chunk carrying a non-OpenSecureChannel body");
                return;
            }
            return c.handleOpenSecureChannel(ctx, &d);
        }
        if (ctx.message_type == .close_secure_channel) {
            // §5.5.3: no response — the channel (and the socket) just close.
            // Every session on the channel dies with it (`closeChannel`).
            c.state = .closed;
            c.closeChannel();
            return;
        }

        // MSG: every Part-4 service.
        const numeric = switch (type_id) {
            .numeric => |n| if (n.namespace == 0) n.id else 0,
            else => 0,
        };
        const t = services.type_id;
        return switch (numeric) {
            t.get_endpoints_request.numeric.id => c.handleGetEndpoints(ctx, &d),
            t.find_servers_request.numeric.id => c.handleFindServers(ctx, &d),
            t.create_session_request.numeric.id => c.handleCreateSession(ctx, &d),
            t.activate_session_request.numeric.id => c.handleActivateSession(ctx, &d),
            t.close_session_request.numeric.id => c.handleCloseSession(ctx, &d),
            t.read_request.numeric.id => c.handleRead(ctx, &d),
            t.write_request.numeric.id => c.handleWrite(ctx, &d),
            t.browse_request.numeric.id => c.handleBrowse(ctx, &d),
            t.browse_next_request.numeric.id => c.handleBrowseNext(ctx, &d),
            t.translate_browse_paths_to_node_ids_request.numeric.id => c.handleTranslateBrowsePaths(ctx, &d),
            t.call_request.numeric.id => c.handleCall(ctx, &d),
            t.history_read_request.numeric.id => c.handleHistoryRead(ctx, &d),
            t.create_subscription_request.numeric.id => c.handleCreateSubscription(ctx, &d),
            t.modify_subscription_request.numeric.id => c.handleModifySubscription(ctx, &d),
            t.set_publishing_mode_request.numeric.id => c.handleSetPublishingMode(ctx, &d),
            t.delete_subscriptions_request.numeric.id => c.handleDeleteSubscriptions(ctx, &d),
            t.create_monitored_items_request.numeric.id => c.handleCreateMonitoredItems(ctx, &d),
            t.modify_monitored_items_request.numeric.id => c.handleModifyMonitoredItems(ctx, &d),
            t.set_monitoring_mode_request.numeric.id => c.handleSetMonitoringMode(ctx, &d),
            t.delete_monitored_items_request.numeric.id => c.handleDeleteMonitoredItems(ctx, &d),
            t.publish_request.numeric.id => c.handlePublish(ctx, &d),
            t.republish_request.numeric.id => c.handleRepublish(ctx, &d),
            else => {
                // A service this server does not implement still gets a
                // well-formed answer (§7.38). The RequestHeader is decoded
                // first, best effort, so the fault can echo the RequestHandle.
                if (services.decodeRequestHeader(&d)) |header| {
                    ctx.request_handle = header.request_handle;
                } else |_| {}
                return sendFault(ctx, status.bad_service_unsupported);
            },
        };
    }

    fn sendResponse(
        ctx: *Ctx,
        type_id: encoding.NodeId,
        comptime T: type,
        value: T,
        comptime encodeFn: fn (*encoding.Encoder, T) encoding.EncodeError!void,
    ) ServerError!void {
        var body = std.Io.Writer.Allocating.init(ctx.arena);
        var e = encoding.Encoder.init(&body.writer);
        try e.encodeNodeId(type_id);
        try encodeFn(&e, value);
        try ctx.conn.sendMessage(ctx.out, .message, ctx.request_id, body.writer.buffered());
    }

    fn sendFault(ctx: *Ctx, service_result: encoding.StatusCode) ServerError!void {
        var body = std.Io.Writer.Allocating.init(ctx.arena);
        var e = encoding.Encoder.init(&body.writer);
        try e.encodeNodeId(services.type_id.service_fault);
        try services.encodeServiceFault(&e, .{ .response_header = ctx.responseHeader(service_result) });
        if (ctx.message_type == .open_secure_channel) {
            try ctx.conn.sendOpenResponse(ctx.out, ctx.request_id, body.writer.buffered());
        } else {
            try ctx.conn.sendMessage(ctx.out, .message, ctx.request_id, body.writer.buffered());
        }
    }

    /// Resolve the session a request claims, enforcing the three checks
    /// §5.6 requires on every service call: the token names a live session,
    /// it arrived on the channel that session was created on, and (for
    /// everything but ActivateSession) the session is activated. Writes the
    /// matching ServiceFault and returns `null` when any check fails.
    fn sessionOrFault(ctx: *Ctx, header: services.RequestHeader, require_activated: bool) ServerError!?*Session {
        const session = ctx.srv.findSession(header.authentication_token) orelse {
            try sendFault(ctx, status.bad_session_id_invalid);
            return null;
        };
        if (session.channel_id != ctx.conn.channel_id) {
            try sendFault(ctx, status.bad_secure_channel_id_invalid);
            return null;
        }
        if (require_activated and !session.activated) {
            try sendFault(ctx, status.bad_session_not_activated);
            return null;
        }
        session.last_activity_ms = ctx.now_ms;
        return session;
    }

    // ── §5.5.2: OpenSecureChannel ───────────────────────────────────────────

    fn handleOpenSecureChannel(c: *Connection, ctx: *Ctx, d: *encoding.Decoder) HandlerError!void {
        const request = try services.decodeOpenSecureChannelRequest(d);
        ctx.request_handle = request.request_header.request_handle;

        // `openAsymmetricChunk` already decided (and, for Basic256Sha256,
        // cryptographically proved) which policy this OPN arrived under.
        const policy = c.opn_policy;
        if (policy == .none) {
            if (request.security_mode != .none) {
                try sendFault(ctx, status.bad_security_mode_rejected);
                return;
            }
            // The same gate the secured branch applies below, and for the same
            // reason. It was missing here, which meant a server configured with
            // only Basic256Sha256 Sign/SignAndEncrypt endpoints — a deployment
            // that deliberately advertises no `#None` — still accepted a
            // `#None` channel, and from there an anonymous session and
            // cleartext Read/Write/Call: `CreateSession` and `ActivateSession`
            // both gate their certificate and signature checks on
            // `sec_mode != .none`, so both were skipped.
            //
            // Three documents promised otherwise — `Config.endpoints` ("**This
            // list is the authority**"), `endpointOffers` ("The gate every
            // `OpenSecureChannel` passes through") and SPEC's "only advertised
            // modes are usable" row — and the gate simply was not on this path.
            if (!listOffers(ctx.srv.config.endpoints, services.security_policy_none_uri, .none)) {
                try sendFault(ctx, status.bad_security_policy_rejected);
                return;
            }
        } else {
            // A secured OPN whose *request* is unacceptable gets a
            // transport-level `ERR`, not a ServiceFault: the client is
            // expecting an encrypted OPN response and could not read a
            // plaintext one, whereas `ERR` is defined to ride in the clear.
            if (request.security_mode != .sign and request.security_mode != .sign_and_encrypt) {
                try c.fail(ctx.out, status.bad_security_mode_rejected, "SecurityMode must be Sign or SignAndEncrypt under a signed SecurityPolicy");
                return;
            }
            // GetEndpoints is the contract: a mode no endpoint advertises is
            // not on offer, however well the crypto would have worked.
            if (!listOffers(ctx.srv.config.endpoints, policy.uri(), request.security_mode)) {
                try c.fail(ctx.out, status.bad_security_mode_rejected, "no endpoint offers this SecurityPolicy/SecurityMode pair");
                return;
            }
            const client_nonce = request.client_nonce orelse &.{};
            // §6.7.5: the nonce length must equal the policy's symmetric key
            // length, or the derived keys carry less entropy than they claim.
            if (client_nonce.len != security.lengths(policy).?.nonce_len) {
                try c.fail(ctx.out, status.bad_nonce_invalid, "ClientNonce length does not match the SecurityPolicy");
                return;
            }
        }

        switch (request.request_type) {
            .issue => {
                // A second `issue` on the same connection *supersedes* the
                // channel this connection had. The sessions bound to it are
                // instantly unreachable (no session transfer), so reclaim
                // their slots here rather than letting a peer mint channel
                // after channel and strand the whole session pool.
                c.closeChannel();
                c.channel_id = c.server.next_channel_id;
                c.server.next_channel_id +%= 1;
                if (c.server.next_channel_id == 0) c.server.next_channel_id = 1;
                c.send_sequence_number = 0;
                // A fresh channel starts with no superseded token.
                if (c.prev_keys) |*k| k.wipe();
                c.prev_keys = null;
                c.prev_token_id = 0;
                c.prev_token_valid_until_ms = 0;
            },
            .renew => {
                if (c.channel_id == 0) {
                    try sendFault(ctx, status.bad_secure_channel_id_invalid);
                    return;
                }
                // A renewal re-keys the channel it names under the policy that
                // channel was opened with (OPC 10000-6 §6.7.4); it is not a way
                // to change policy. Without this, a `#None` channel "renewed"
                // under Basic256Sha256 kept its None token as the overlap
                // token with `prev_keys == null`, and a MSG naming that token
                // crashed `openSymmetricChunk` (review 2026-10-06, H1). The
                // reverse direction is already refused in `openAsymmetricChunk`.
                if (policy != c.sec_policy) {
                    try c.fail(ctx.out, status.bad_security_policy_rejected, "a renewal cannot change the channel's SecurityPolicy");
                    return;
                }
                // §6.7.6: the token being replaced stays valid for the
                // overlap window — a client with messages already in flight
                // under the old token must not be cut off. Never past the
                // old token's own expiry, which is a hard deadline.
                if (policy != .none and c.token_id != 0) {
                    if (c.prev_keys) |*k| k.wipe();
                    c.prev_token_id = c.token_id;
                    c.prev_keys = c.keys;
                    const sec = &ctx.srv.config.security.?; // by pointer: holds the RSA private key
                    const own_expiry = c.token_created_ms +| @as(i64, c.token_lifetime_ms);
                    const overlap_end = ctx.now_ms +| @as(i64, sec.token_renewal_overlap_ms);
                    c.prev_token_valid_until_ms = @min(own_expiry, overlap_end);
                }
            },
        }

        c.token_id = c.server.next_token_id;
        c.server.next_token_id +%= 1;
        if (c.server.next_token_id == 0) c.server.next_token_id = 1;
        c.token_created_ms = ctx.now_ms;
        c.token_lifetime_ms = if (ctx.srv.config.security) |*sec|
            clampLifetimeBand(request.requested_lifetime, sec.min_token_lifetime_ms, sec.max_token_lifetime_ms)
        else
            clampLifetime(request.requested_lifetime);

        // The server nonce: 32 bytes of the caller's CSPRNG at
        // Basic256Sha256, "present but empty" at SecurityMode=None (which is
        // exactly what this module's own client sends in that position).
        var server_nonce: [32]u8 = undefined;
        var response_nonce: []const u8 = &.{};
        if (policy != .none) {
            ctx.srv.random.bytes(&server_nonce);
            response_nonce = &server_nonce;
            // P-SHA256 over the nonce pair — both directions' signing keys,
            // encrypting keys and IVs (§6.7.5).
            if (c.keys) |*k| k.wipe();
            c.keys = @as(security.ChannelKeys, undefined);
            security.deriveKeysInto(&c.keys.?, request.client_nonce.?, &server_nonce, policy);
            c.sec_policy = policy;
            c.sec_mode = request.security_mode;
        }
        defer std.crypto.secureZero(u8, &server_nonce);

        var body = std.Io.Writer.Allocating.init(ctx.arena);
        var e = encoding.Encoder.init(&body.writer);
        try e.encodeNodeId(services.type_id.open_secure_channel_response);
        try services.encodeOpenSecureChannelResponse(&e, .{
            .response_header = ctx.responseHeader(status.good),
            .server_protocol_version = 0,
            .security_token = .{
                .channel_id = c.channel_id,
                .token_id = c.token_id,
                .created_at = ctx.srv.dateTime(ctx.now_ms),
                .revised_lifetime = c.token_lifetime_ms,
            },
            .server_nonce = response_nonce,
        });
        try c.sendOpenResponse(ctx.out, ctx.request_id, body.writer.buffered());
    }

    /// `std.math.clamp` without its assert: the bounds are configuration, and
    /// with `lo` above `hi` (or a NaN bound) the result is defined, `hi` winning.
    fn clampToBand(x: f64, lo: f64, hi: f64) f64 {
        return @min(@max(x, lo), hi);
    }

    /// A configured or negotiated interval as a step of the caller's clock:
    /// NaN and negative values give 0, huge and infinite ones a bound that
    /// still fits, so no interval can trap the conversion.
    fn msToStep(ms: f64) i64 {
        const bound = 1_000_000_000_000_000;
        if (!(ms >= 0)) return 0;
        if (ms >= bound) return bound;
        return @intFromFloat(ms);
    }

    fn clampLifetime(requested: u32) u32 {
        if (requested == 0) return 600_000;
        return std.math.clamp(requested, 60_000, 3_600_000);
    }

    fn clampLifetimeBand(requested: u32, min_ms: u32, max_ms: u32) u32 {
        if (requested == 0) return @min(600_000, max_ms);
        return std.math.clamp(requested, @min(min_ms, max_ms), max_ms);
    }

    // ── §5.4: discovery ─────────────────────────────────────────────────────

    fn handleGetEndpoints(c: *Connection, ctx: *Ctx, d: *encoding.Decoder) HandlerError!void {
        _ = c;
        const request = try services.decodeGetEndpointsRequest(d);
        ctx.request_handle = request.request_header.request_handle;
        try sendResponse(ctx, services.type_id.get_endpoints_response, services.GetEndpointsResponse, .{
            .response_header = ctx.responseHeader(status.good),
            .endpoints = ctx.srv.config.endpoints,
        }, services.encodeGetEndpointsResponse);
    }

    fn handleFindServers(c: *Connection, ctx: *Ctx, d: *encoding.Decoder) HandlerError!void {
        _ = c;
        const request = try services.decodeFindServersRequest(d);
        ctx.request_handle = request.request_header.request_handle;
        const urls = try ctx.arena.alloc(?[]const u8, ctx.srv.config.endpoints.len);
        for (ctx.srv.config.endpoints, 0..) |ep, i| urls[i] = ep.endpoint_url;
        const app = describe(&ctx.srv.config, urls);
        const servers = try ctx.arena.alloc(services.ApplicationDescription, 1);
        servers[0] = app;
        try sendResponse(ctx, services.type_id.find_servers_response, services.FindServersResponse, .{
            .response_header = ctx.responseHeader(status.good),
            .servers = servers,
        }, services.encodeFindServersResponse);
    }

    // ── §5.6: sessions ──────────────────────────────────────────────────────

    fn handleCreateSession(c: *Connection, ctx: *Ctx, d: *encoding.Decoder) HandlerError!void {
        const request = try services.decodeCreateSessionRequest(d);
        ctx.request_handle = request.request_header.request_handle;

        if (c.channel_id == 0) {
            try sendFault(ctx, status.bad_secure_channel_id_invalid);
            return;
        }
        if (ctx.srv.sessions.items.len >= ctx.srv.config.max_sessions) {
            try sendFault(ctx, status.bad_too_many_sessions);
            return;
        }
        // One channel may not take the whole pool: `max_sessions` is global,
        // and `CreateSession` needs no credential.
        if (ctx.srv.sessionsOnChannel(c.channel_id) >= ctx.srv.config.max_sessions_per_channel) {
            try sendFault(ctx, status.bad_too_many_sessions);
            return;
        }
        // §5.6.2's SessionName is a diagnostic string, and an uncapped copy of
        // it into server-lifetime memory is an unauthenticated peer's lever on
        // this server's heap. Refused, not truncated: the client must be able
        // to tell that its name was not kept.
        if (request.session_name) |peer_name| {
            if (peer_name.len > ctx.srv.config.max_session_name_len) {
                try sendFault(ctx, status.bad_encoding_limits_exceeded);
                return;
            }
        }

        const requested = request.requested_session_timeout;
        const timeout = if (!(requested > 0))
            ctx.srv.config.max_session_timeout_ms
        else
            clampToBand(requested, ctx.srv.config.min_session_timeout_ms, ctx.srv.config.max_session_timeout_ms);

        // §5.6.2 on a secured channel: the ClientCertificate the session is
        // created with must be the certificate that opened the channel.
        // Anything else would let a session be bound to a key the channel
        // never proved possession of.
        var session_certificate: ?[]u8 = null;
        if (c.sec_mode != .none) {
            const presented = request.client_certificate orelse {
                try sendFault(ctx, status.bad_certificate_invalid);
                return;
            };
            if (!security.constantTimeEql(presented, c.client_certificate.?)) {
                try sendFault(ctx, status.bad_certificate_invalid);
                return;
            }
            const nonce = request.client_nonce orelse &.{};
            if (nonce.len != security.lengths(c.sec_policy).?.nonce_len) {
                try sendFault(ctx, status.bad_nonce_invalid);
                return;
            }
            session_certificate = try ctx.srv.allocator.dupe(u8, presented);
        }
        // The session table owns everything once `append` succeeded; the
        // `errdefer`s end with the block, so a failure further down (an answer
        // that does not fit, an output write) frees nothing the table holds.
        const session = session: {
            errdefer if (session_certificate) |cert| ctx.srv.allocator.free(cert);
            const session = try ctx.srv.allocator.create(Session);
            errdefer ctx.srv.allocator.destroy(session);
            const name = try ctx.srv.allocator.dupe(u8, request.session_name orelse "");
            errdefer ctx.srv.allocator.free(name);
            session.* = .{
                .allocator = ctx.srv.allocator,
                .numeric_id = ctx.srv.next_session_id,
                .auth_token = undefined,
                .server_nonce = undefined,
                .session_name = name,
                .channel_id = c.channel_id,
                .timeout_ms = timeout,
                .last_activity_ms = ctx.now_ms,
                .client_certificate = session_certificate,
            };
            ctx.srv.random.bytes(&session.auth_token);
            ctx.srv.random.bytes(&session.server_nonce);
            ctx.srv.next_session_id +%= 1;
            if (ctx.srv.next_session_id == 0) ctx.srv.next_session_id = 1;
            try ctx.srv.sessions.append(ctx.srv.allocator, session);
            break :session session;
        };

        // §5.6.2.2 `ServerSignature`: the policy's asymmetric signature
        // (RSA-PKCS1v1.5/SHA-256, RSA-PSS/SHA-256 for Aes256_Sha256_RsaPss) over
        // clientCertificate ‖ clientNonce, proving to the client that the
        // application holding the endpoint's certificate is the one on the
        // other end of *this* session — the mirror of the ClientSignature
        // `ActivateSession` will bring back. Null at SecurityMode=None,
        // where there is no certificate to sign with.
        var server_signature: services.SignatureData = .{ .algorithm = null, .signature = null };
        var server_certificate: ?[]const u8 = null;
        if (c.sec_mode != .none) {
            const sec = &ctx.srv.config.security.?; // by pointer: holds the RSA private key
            server_certificate = sec.credentials.certificate_der;
            const client_cert = session_certificate.?;
            const client_nonce = request.client_nonce.?;
            const to_sign = try ctx.arena.alloc(u8, client_cert.len + client_nonce.len);
            @memcpy(to_sign[0..client_cert.len], client_cert);
            @memcpy(to_sign[client_cert.len..], client_nonce);
            server_signature = .{
                .algorithm = c.sec_policy.asymmetricSignatureAlgorithm(),
                .signature = security.asymmetricSign(ctx.arena, c.sec_policy, to_sign, &sec.credentials.private_key, ctx.srv.random) catch |err| switch (err) {
                    error.OutOfMemory => return error.OutOfMemory,
                    else => {
                        try sendFault(ctx, status.bad_internal_error);
                        return;
                    },
                },
            };
        }

        try sendResponse(ctx, services.type_id.create_session_response, services.CreateSessionResponse, .{
            .response_header = ctx.responseHeader(status.good),
            .session_id = session.sessionId(),
            .authentication_token = session.authenticationToken(),
            .revised_session_timeout = timeout,
            .server_nonce = &session.server_nonce,
            .server_certificate = server_certificate,
            .server_endpoints = ctx.srv.config.endpoints,
            .server_software_certificates = null,
            .server_signature = server_signature,
            .max_request_message_size = ctx.conn.limits.max_message_size,
        }, services.encodeCreateSessionResponse);
    }

    fn handleActivateSession(c: *Connection, ctx: *Ctx, d: *encoding.Decoder) HandlerError!void {
        const request = try services.decodeActivateSessionRequest(d);
        ctx.request_handle = request.request_header.request_handle;

        // `sessionOrFault` is where the session↔channel binding is enforced:
        // a valid AuthenticationToken replayed on a *different* SecureChannel
        // is `BadSecureChannelIdInvalid`. Session transfer between channels
        // is not implemented, so there is no "with the correct proof" branch
        // to get wrong — the door is shut, not ajar.
        const session = try sessionOrFault(ctx, request.request_header, false) orelse return;

        // §5.6.3.1 `ClientSignature`: RSA-PKCS1v1.5/SHA-256 over
        // serverCertificate ‖ serverNonce, verified against the certificate
        // this session was created with. This is what makes the session
        // credential unusable by anyone who merely *saw* it: they would also
        // have to hold the client's private key.
        if (c.sec_mode != .none) {
            const sec = &ctx.srv.config.security.?; // by pointer: holds the RSA private key
            const client_cert = session.client_certificate orelse {
                try sendFault(ctx, status.bad_certificate_invalid);
                return;
            };
            const sig = request.client_signature.signature orelse {
                try sendFault(ctx, status.bad_application_signature_invalid);
                return;
            };
            const algo = request.client_signature.algorithm orelse "";
            // The channel policy's signature algorithm (OPC 10000-4
            // §5.6.3: the SecurityPolicy's AsymmetricSignatureAlgorithm).
            const algo_ok = if (c.sec_policy == .aes256_sha256_rsapss)
                std.mem.eql(u8, algo, security.signature_algorithm_rsa_pss_sha256)
            else
                std.mem.eql(u8, algo, security.signature_algorithm_rsa_sha256) or
                    std.mem.eql(u8, algo, security.signature_algorithm_rsa_sha256_legacy);
            if (!algo_ok) {
                try sendFault(ctx, status.bad_application_signature_invalid);
                return;
            }
            const server_cert = sec.credentials.certificate_der;
            const to_verify = try ctx.arena.alloc(u8, server_cert.len + session.server_nonce.len);
            @memcpy(to_verify[0..server_cert.len], server_cert);
            @memcpy(to_verify[server_cert.len..], &session.server_nonce);
            const client_pk = security.certificatePublicKey(client_cert) catch {
                try sendFault(ctx, status.bad_certificate_invalid);
                return;
            };
            security.asymmetricVerify(c.sec_policy, to_verify, sig, client_pk) catch {
                try sendFault(ctx, status.bad_application_signature_invalid);
                return;
            };
        }

        const identity_result = c.checkIdentity(ctx, session, request.user_identity_token);
        if (identity_result != status.good) {
            try sendFault(ctx, identity_result);
            return;
        }
        session.activated = true;
        // §5.6.3.2: a fresh nonce on every activation.
        ctx.srv.random.bytes(&session.server_nonce);

        try sendResponse(ctx, services.type_id.activate_session_response, services.ActivateSessionResponse, .{
            .response_header = ctx.responseHeader(status.good),
            .server_nonce = &session.server_nonce,
            .results = null,
            .diagnostic_infos = null,
        }, services.encodeActivateSessionResponse);
    }

    /// Anonymous and username identity tokens (§7.36).
    ///
    /// A username token's password may arrive two ways, and which one is
    /// *allowed* comes from the `UserTokenPolicy` the client echoed back:
    ///
    /// * `EncryptionAlgorithm` empty — plaintext. Only accepted if the
    ///   PolicyId the client named advertises `SecurityPolicy#None`
    ///   (`bad_identity_token_invalid` otherwise): a client must not be able
    ///   to downgrade an encrypted policy by simply not encrypting.
    /// * `EncryptionAlgorithm = …xmlenc#rsa-oaep` — RSA-OAEP/SHA-1 to this
    ///   server's certificate over `UInt32 len ‖ password ‖ serverNonce`
    ///   (§7.36.4). The trailing nonce must be this session's, which is what
    ///   stops a captured token being replayed into another session.
    ///
    /// Either way the recovered password is compared in constant time.
    fn checkIdentity(c: *Connection, ctx: *Ctx, session: *Session, token: encoding.ExtensionObject) encoding.StatusCode {
        _ = c;
        const cfg = &ctx.srv.config; // by pointer: `security` holds the RSA private key
        if (token.encoding == .no_body or token.body.len == 0) {
            // An absent token means Anonymous (several clients send one).
            return if (cfg.allow_anonymous) status.good else status.bad_identity_token_rejected;
        }
        if (services.nodeIdEql(token.type_id, services.type_id.anonymous_identity_token)) {
            return if (cfg.allow_anonymous) status.good else status.bad_identity_token_rejected;
        }
        if (services.nodeIdEql(token.type_id, services.type_id.user_name_identity_token)) {
            var r: std.Io.Reader = .fixed(token.body);
            var td = encoding.Decoder.init(&r, ctx.arena);
            const parsed = services.decodeUserNameIdentityToken(&td) catch return status.bad_identity_token_invalid;
            const algo = parsed.encryption_algorithm orelse "";
            const user = parsed.user_name orelse return status.bad_identity_token_invalid;
            var password = parsed.password orelse &.{};
            if (algo.len == 0) {
                // Plaintext, and acceptable only when the client named a
                // UserTokenPolicy this server actually advertises AND that
                // policy is `#None`.
                //
                // Written fail-CLOSED. The previous form nested the refusal
                // inside `if (parsed.policy_id) |pid|` and
                // `if (userTokenPolicy(cfg, pid)) |policy|`, and both fall
                // through when absent — so a token carrying no PolicyId at
                // all, or naming one this server does not advertise, skipped
                // the check and had its cleartext password accepted. That is
                // exactly backwards for an endpoint whose only username policy
                // demands encryption, the configuration whose entire purpose
                // is that the password never travels in the clear.
                //
                // The module's own test for this pinned only the reachable
                // case: it passes `encrypted_user_name_policy_id`, the one
                // value that gets past both `if`s. It proved the branch
                // works, not that the branch is reached.
                const pid = parsed.policy_id orelse return status.bad_identity_token_invalid;
                const policy = userTokenPolicy(cfg, pid) orelse return status.bad_identity_token_invalid;
                const policy_uri = policy.security_policy_uri orelse services.security_policy_none_uri;
                if (!std.mem.eql(u8, policy_uri, services.security_policy_none_uri)) {
                    return status.bad_identity_token_invalid;
                }
            } else if (std.mem.eql(u8, algo, security.encryption_algorithm_rsa_oaep) or
                std.mem.eql(u8, algo, security.encryption_algorithm_rsa_oaep_sha256))
            {
                const sec: *const SecurityConfig = if (cfg.security) |*s| s else return status.bad_identity_token_invalid;
                // RSA-OAEP over SHA-1 or SHA-256, as the token says.
                const token_policy: security.SecurityPolicy = if (std.mem.eql(u8, algo, security.encryption_algorithm_rsa_oaep_sha256)) .aes256_sha256_rsapss else .basic256sha256;
                password = security.decryptUserTokenSecret(
                    ctx.arena,
                    token_policy,
                    password,
                    &sec.credentials.private_key,
                    &session.server_nonce,
                ) catch |err| return switch (err) {
                    error.OutOfMemory => status.bad_out_of_memory,
                    // A nonce mismatch is a replay; everything else is a
                    // token this server cannot read. Both are
                    // `BadIdentityTokenInvalid` on the wire (§7.36) — the
                    // distinction stays here rather than leaking a probing
                    // oracle to the client.
                    else => status.bad_identity_token_invalid,
                };
            } else {
                return status.bad_identity_token_invalid;
            }
            var matched = false;
            for (cfg.users) |cred| {
                // Both comparisons run unconditionally (no early exit) so the
                // response time does not leak which prefix was right.
                const user_ok = security.constantTimeEql(cred.user_name, user);
                const pass_ok = security.constantTimeEql(cred.password, password);
                matched = matched or (user_ok and pass_ok);
            }
            return if (matched) status.good else status.bad_user_access_denied;
        }
        return status.bad_identity_token_invalid;
    }

    fn handleCloseSession(c: *Connection, ctx: *Ctx, d: *encoding.Decoder) HandlerError!void {
        _ = c;
        const request = try services.decodeCloseSessionRequest(d);
        ctx.request_handle = request.request_header.request_handle;
        const session = try sessionOrFault(ctx, request.request_header, false) orelse return;
        // §5.6.4: `deleteSubscriptions = false` would keep subscriptions alive
        // for a later transfer, which this server does not implement — they
        // die with the session either way.
        ctx.srv.removeSession(session);
        try sendResponse(ctx, services.type_id.close_session_response, services.CloseSessionResponse, .{
            .response_header = ctx.responseHeader(status.good),
        }, services.encodeCloseSessionResponse);
    }

    // ── §5.10: Read / Write ─────────────────────────────────────────────────

    fn handleRead(c: *Connection, ctx: *Ctx, d: *encoding.Decoder) HandlerError!void {
        _ = c;
        const request = try services.decodeReadRequest(d);
        ctx.request_handle = request.request_header.request_handle;
        _ = try sessionOrFault(ctx, request.request_header, true) orelse return;
        if (request.timestamps_to_return == .invalid) {
            try sendFault(ctx, status.bad_timestamps_to_return_invalid);
            return;
        }
        const nodes = request.nodes_to_read orelse &.{};
        if (nodes.len == 0) {
            try sendFault(ctx, status.bad_nothing_to_do);
            return;
        }
        if (nodes.len > ctx.srv.config.max_operations_per_request) {
            try sendFault(ctx, status.bad_too_many_operations);
            return;
        }

        const results = try ctx.arena.alloc(encoding.DataValue, nodes.len);
        for (nodes, 0..) |rv, i| results[i] = readOne(ctx, rv, request.timestamps_to_return);
        try sendResponse(ctx, services.type_id.read_response, services.ReadResponse, .{
            .response_header = ctx.responseHeader(status.good),
            .results = results,
            .diagnostic_infos = null,
        }, services.encodeReadResponse);
    }

    fn readOne(ctx: *Ctx, rv: services.ReadValueId, ttr: services.TimestampsToReturn) encoding.DataValue {
        if (rv.attribute_id == 0 or rv.attribute_id > 27) return .{ .status = status.bad_attribute_id_invalid };
        // NumericRange (OPC 10000-4 §7.27): syntax is checked before anything
        // else about the node, like the attribute id above.
        var range: ?numeric_range.Range = null;
        if (rv.index_range) |text| {
            if (text.len != 0) range = numeric_range.parse(text) catch return .{ .status = status.bad_index_range_invalid };
        }
        if (rv.data_encoding.name) |name| {
            if (name.len != 0 and !std.mem.eql(u8, name, "Default Binary")) return .{ .status = status.bad_data_encoding_invalid };
        }
        var dv = ctx.srv.store.readAttribute(rv.node_id, rv.attribute_id);
        if (range) |*r| {
            // A Bad read (unknown node, not readable, ...) is the answer as it
            // is; a range on any attribute but Value has no data to select.
            if (dv.status) |sc| if (sc & 0x8000_0000 != 0) return dv;
            switch (selectRange(ctx.arena, dv, rv.attribute_id, r)) {
                .ok => |sel| dv = sel,
                .bad => |sc| return .{ .status = sc },
            }
        }
        return applyTimestamps(dv, ttr, ctx.srv.dateTime(ctx.now_ms));
    }

    /// The part of a read `dv` a NumericRange selects: the value narrowed
    /// (allocated from `arena`), or the Bad status a Read answers with.
    fn selectRange(
        arena: std.mem.Allocator,
        dv: encoding.DataValue,
        attribute_id: u32,
        r: *const numeric_range.Range,
    ) union(enum) { ok: encoding.DataValue, bad: encoding.StatusCode } {
        if (attribute_id != services.attribute_id.value) return .{ .bad = status.bad_index_range_no_data };
        const whole = dv.value orelse return .{ .bad = status.bad_index_range_no_data };
        var out = dv;
        out.value = numeric_range.readRange(arena, whole, r) catch |err| return .{ .bad = switch (err) {
            error.IndexRangeInvalid => status.bad_index_range_invalid,
            error.IndexRangeNoData => status.bad_index_range_no_data,
            error.OutOfMemory => status.bad_out_of_memory,
        } };
        return .{ .ok = out };
    }

    /// Trim/fill the timestamps a `DataValue` leaves the server with
    /// (§5.10.2.2's `TimestampsToReturn`).
    fn applyTimestamps(dv: encoding.DataValue, ttr: services.TimestampsToReturn, now: encoding.DateTime) encoding.DataValue {
        var out = dv;
        switch (ttr) {
            .source => {
                out.server_timestamp = null;
                out.server_pico_seconds = null;
            },
            .server => {
                out.source_timestamp = null;
                out.source_pico_seconds = null;
                out.server_timestamp = now;
            },
            .both => out.server_timestamp = now,
            .neither, .invalid => {
                out.source_timestamp = null;
                out.source_pico_seconds = null;
                out.server_timestamp = null;
                out.server_pico_seconds = null;
            },
        }
        return out;
    }

    fn handleWrite(c: *Connection, ctx: *Ctx, d: *encoding.Decoder) HandlerError!void {
        _ = c;
        const request = try services.decodeWriteRequest(d);
        ctx.request_handle = request.request_header.request_handle;
        _ = try sessionOrFault(ctx, request.request_header, true) orelse return;
        const nodes = request.nodes_to_write orelse &.{};
        if (nodes.len == 0) {
            try sendFault(ctx, status.bad_nothing_to_do);
            return;
        }
        if (nodes.len > ctx.srv.config.max_operations_per_request) {
            try sendFault(ctx, status.bad_too_many_operations);
            return;
        }
        const now = ctx.srv.dateTime(ctx.now_ms);
        const results = try ctx.arena.alloc(encoding.StatusCode, nodes.len);
        for (nodes, 0..) |wv, i| {
            if (wv.attribute_id == 0 or wv.attribute_id > 27) {
                results[i] = status.bad_attribute_id_invalid;
                continue;
            }
            results[i] = try ctx.srv.store.writeAttributeRange(wv.node_id, wv.attribute_id, wv.value, now, wv.index_range orelse "");
        }
        try sendResponse(ctx, services.type_id.write_response, services.WriteResponse, .{
            .response_header = ctx.responseHeader(status.good),
            .results = results,
            .diagnostic_infos = null,
        }, services.encodeWriteResponse);
    }

    // ── §5.8: Browse / BrowseNext / TranslateBrowsePathsToNodeIds ───────────

    fn handleBrowse(c: *Connection, ctx: *Ctx, d: *encoding.Decoder) HandlerError!void {
        const request = try services.decodeBrowseRequest(d);
        ctx.request_handle = request.request_header.request_handle;
        const session = try sessionOrFault(ctx, request.request_header, true) orelse return;
        const nodes = request.nodes_to_browse orelse &.{};
        if (nodes.len == 0) {
            try sendFault(ctx, status.bad_nothing_to_do);
            return;
        }
        if (nodes.len > ctx.srv.config.max_operations_per_request) {
            try sendFault(ctx, status.bad_too_many_operations);
            return;
        }
        // A View other than the null view: this server has no View nodes.
        if (!isNullNodeId(request.view.view_id)) {
            try sendFault(ctx, status.bad_view_id_unknown);
            return;
        }

        const max_refs = if (request.requested_max_references_per_node == 0)
            ctx.srv.config.max_references_per_browse
        else
            @min(request.requested_max_references_per_node, ctx.srv.config.max_references_per_browse);

        const results = try ctx.arena.alloc(services.BrowseResult, nodes.len);
        for (nodes, 0..) |desc, i| {
            results[i] = try c.browseOne(ctx, session, .{
                .node_id = desc.node_id,
                .reference_type_id = desc.reference_type_id,
                .browse_direction = desc.browse_direction,
                .include_subtypes = desc.include_subtypes,
                .node_class_mask = desc.node_class_mask,
                .result_mask = desc.result_mask,
            }, 0, max_refs);
        }
        try sendResponse(ctx, services.type_id.browse_response, services.BrowseResponse, .{
            .response_header = ctx.responseHeader(status.good),
            .results = results,
            .diagnostic_infos = null,
        }, services.encodeBrowseResponse);
    }

    fn isNullNodeId(node_id: encoding.NodeId) bool {
        return switch (node_id) {
            .numeric => |n| n.namespace == 0 and n.id == 0,
            else => false,
        };
    }

    const BrowseFilter = struct {
        node_id: encoding.NodeId,
        reference_type_id: encoding.NodeId,
        browse_direction: services.BrowseDirection,
        include_subtypes: bool,
        node_class_mask: u32,
        result_mask: u32,
    };

    fn browseOne(
        c: *Connection,
        ctx: *Ctx,
        session: *Session,
        filter: BrowseFilter,
        start_index: usize,
        max_refs: u32,
    ) ServerError!services.BrowseResult {
        _ = c;
        const empty: services.BrowseResult = .{ .status_code = status.good, .continuation_point = null, .references = null };
        if (filter.browse_direction == .invalid) {
            var r = empty;
            r.status_code = status.bad_browse_direction_invalid;
            return r;
        }
        const node = ctx.srv.store.getNode(filter.node_id) orelse {
            var r = empty;
            r.status_code = status.bad_node_id_unknown;
            return r;
        };
        const filter_by_type = !isNullNodeId(filter.reference_type_id);
        if (filter_by_type and !ctx.srv.store.contains(filter.reference_type_id)) {
            var r = empty;
            r.status_code = status.bad_reference_type_id_invalid;
            return r;
        }

        var refs: std.ArrayList(services.ReferenceDescription) = .empty;
        var index = start_index;
        var truncated = false;
        while (index < node.references.items.len) : (index += 1) {
            const ref = node.references.items[index];
            switch (filter.browse_direction) {
                .forward => if (!ref.is_forward) continue,
                .inverse => if (ref.is_forward) continue,
                .both, .invalid => {},
            }
            if (filter_by_type) {
                const matches = if (filter.include_subtypes)
                    ctx.srv.store.isSubtypeOf(ref.reference_type_id, filter.reference_type_id)
                else
                    services.nodeIdEql(ref.reference_type_id, filter.reference_type_id);
                if (!matches) continue;
            }
            const target = ctx.srv.store.getNode(ref.target_id.node_id);
            const node_class: services.NodeClass = if (target) |t| t.nodeClass() else .unspecified;
            if (filter.node_class_mask != 0 and (filter.node_class_mask & @backingInt(node_class)) == 0) continue;

            if (refs.items.len >= max_refs) {
                truncated = true;
                break;
            }
            const m = filter.result_mask;
            try refs.append(ctx.arena, .{
                .reference_type_id = if (m & nodestore.result_mask.reference_type_id != 0) ref.reference_type_id else services.null_node_id,
                .is_forward = if (m & nodestore.result_mask.is_forward != 0) ref.is_forward else false,
                .node_id = ref.target_id,
                .browse_name = if (m & nodestore.result_mask.browse_name != 0 and target != null)
                    target.?.browse_name
                else
                    .{ .namespace_index = 0, .name = null },
                .display_name = if (m & nodestore.result_mask.display_name != 0 and target != null)
                    target.?.display_name
                else
                    .{},
                .node_class = if (m & nodestore.result_mask.node_class != 0) node_class else .unspecified,
                .type_definition = if (m & nodestore.result_mask.type_definition != 0)
                    .{ .node_id = ctx.srv.store.typeDefinition(ref.target_id.node_id) orelse services.null_node_id }
                else
                    .{ .node_id = services.null_node_id },
            });
        }

        var continuation: ?[]const u8 = null;
        if (truncated) {
            if (session.continuation_points.items.len >= ctx.srv.config.max_continuation_points) {
                var r = empty;
                r.status_code = status.bad_no_continuation_points;
                return r;
            }
            const handle = ctx.srv.next_continuation_handle;
            ctx.srv.next_continuation_handle +%= 1;
            if (ctx.srv.next_continuation_handle == 0) ctx.srv.next_continuation_handle = 1;
            var cp: ContinuationPoint = .{
                .handle = handle,
                .node_id = try nodestore.dupNodeId(ctx.srv.allocator, filter.node_id),
                .reference_type_id = services.null_node_id,
                .browse_direction = filter.browse_direction,
                .include_subtypes = filter.include_subtypes,
                .node_class_mask = filter.node_class_mask,
                .result_mask = filter.result_mask,
                .next_index = index,
                .max_references = max_refs,
            };
            errdefer cp.deinit(ctx.srv.allocator);
            cp.reference_type_id = try nodestore.dupNodeId(ctx.srv.allocator, filter.reference_type_id);
            // Everything that can fail comes before the append, which takes
            // ownership of the two NodeId copies.
            const bytes = try ctx.arena.alloc(u8, 4);
            std.mem.writeInt(u32, bytes[0..4], handle, .little);
            try session.continuation_points.append(ctx.srv.allocator, cp);
            continuation = bytes;
        }

        return .{
            .status_code = status.good,
            .continuation_point = continuation,
            .references = try refs.toOwnedSlice(ctx.arena),
        };
    }

    fn handleBrowseNext(c: *Connection, ctx: *Ctx, d: *encoding.Decoder) HandlerError!void {
        const request = try services.decodeBrowseNextRequest(d);
        ctx.request_handle = request.request_header.request_handle;
        const session = try sessionOrFault(ctx, request.request_header, true) orelse return;
        const points = request.continuation_points orelse &.{};
        if (points.len == 0) {
            try sendFault(ctx, status.bad_nothing_to_do);
            return;
        }
        if (points.len > ctx.srv.config.max_operations_per_request) {
            try sendFault(ctx, status.bad_too_many_operations);
            return;
        }
        const invalid: services.BrowseResult = .{
            .status_code = status.bad_continuation_point_invalid,
            .continuation_point = null,
            .references = null,
        };
        const results = try ctx.arena.alloc(services.BrowseResult, points.len);
        for (points, 0..) |maybe_point, i| {
            const bytes = maybe_point orelse {
                results[i] = invalid;
                continue;
            };
            if (bytes.len != 4) {
                results[i] = invalid;
                continue;
            }
            const handle = std.mem.readInt(u32, bytes[0..4], .little);
            // A continuation point is scoped to the session that created it:
            // one handed over from another session (or guessed) is invalid,
            // never someone else's cursor.
            var found: ?usize = null;
            for (session.continuation_points.items, 0..) |cp, idx| {
                if (cp.handle == handle) found = idx;
            }
            const idx = found orelse {
                results[i] = invalid;
                continue;
            };
            var cp = session.continuation_points.orderedRemove(idx);
            defer cp.deinit(ctx.srv.allocator);
            if (request.release_continuation_points) {
                results[i] = .{ .status_code = status.good, .continuation_point = null, .references = null };
                continue;
            }
            results[i] = try c.browseOne(ctx, session, .{
                .node_id = cp.node_id,
                .reference_type_id = cp.reference_type_id,
                .browse_direction = cp.browse_direction,
                .include_subtypes = cp.include_subtypes,
                .node_class_mask = cp.node_class_mask,
                .result_mask = cp.result_mask,
            }, cp.next_index, cp.max_references);
        }
        try sendResponse(ctx, services.type_id.browse_next_response, services.BrowseNextResponse, .{
            .response_header = ctx.responseHeader(status.good),
            .results = results,
            .diagnostic_infos = null,
        }, services.encodeBrowseNextResponse);
    }

    fn handleTranslateBrowsePaths(c: *Connection, ctx: *Ctx, d: *encoding.Decoder) HandlerError!void {
        _ = c;
        const request = try services.decodeTranslateBrowsePathsToNodeIdsRequest(d);
        ctx.request_handle = request.request_header.request_handle;
        _ = try sessionOrFault(ctx, request.request_header, true) orelse return;
        const paths = request.browse_paths orelse &.{};
        if (paths.len == 0) {
            try sendFault(ctx, status.bad_nothing_to_do);
            return;
        }
        if (paths.len > ctx.srv.config.max_operations_per_request) {
            try sendFault(ctx, status.bad_too_many_operations);
            return;
        }
        const results = try ctx.arena.alloc(services.BrowsePathResult, paths.len);
        for (paths, 0..) |path, i| results[i] = try translateOne(ctx, path);
        try sendResponse(ctx, services.type_id.translate_browse_paths_to_node_ids_response, services.TranslateBrowsePathsToNodeIdsResponse, .{
            .response_header = ctx.responseHeader(status.good),
            .results = results,
            .diagnostic_infos = null,
        }, services.encodeTranslateBrowsePathsToNodeIdsResponse);
    }

    fn translateOne(ctx: *Ctx, path: services.BrowsePath) ServerError!services.BrowsePathResult {
        if (!ctx.srv.store.contains(path.starting_node)) {
            return .{ .status_code = status.bad_node_id_unknown, .targets = null };
        }
        const elements = path.relative_path.elements orelse &.{};
        if (elements.len == 0) return .{ .status_code = status.bad_nothing_to_do, .targets = null };

        var current = path.starting_node;
        for (elements) |element| {
            const node = ctx.srv.store.getNode(current) orelse
                return .{ .status_code = status.bad_no_match, .targets = null };
            const filter_by_type = !isNullNodeId(element.reference_type_id);
            var next: ?encoding.NodeId = null;
            for (node.references.items) |ref| {
                if (ref.is_forward == element.is_inverse) continue;
                if (filter_by_type) {
                    const matches = if (element.include_subtypes)
                        ctx.srv.store.isSubtypeOf(ref.reference_type_id, element.reference_type_id)
                    else
                        services.nodeIdEql(ref.reference_type_id, element.reference_type_id);
                    if (!matches) continue;
                }
                const target = ctx.srv.store.getNode(ref.target_id.node_id) orelse continue;
                if (element.target_name.name) |wanted| {
                    const have = target.browse_name.name orelse "";
                    if (element.target_name.namespace_index != target.browse_name.namespace_index) continue;
                    if (!std.mem.eql(u8, wanted, have)) continue;
                }
                next = ref.target_id.node_id;
                break;
            }
            current = next orelse return .{ .status_code = status.bad_no_match, .targets = null };
        }
        const targets = try ctx.arena.alloc(services.BrowsePathTarget, 1);
        targets[0] = .{
            .target_id = .{ .node_id = current },
            // §7.7: `maxUInt32` = "the whole path was resolved".
            .remaining_path_index = std.math.maxInt(u32),
        };
        return .{ .status_code = status.good, .targets = targets };
    }

    // ── §5.11: Call ─────────────────────────────────────────────────────────

    fn handleHistoryRead(c: *Connection, ctx: *Ctx, d: *encoding.Decoder) HandlerError!void {
        _ = c;
        const request = try services.decodeHistoryReadRequest(d);
        ctx.request_handle = request.request_header.request_handle;
        _ = try sessionOrFault(ctx, request.request_header, true) orelse return;
        if (request.timestamps_to_return == .invalid) {
            try sendFault(ctx, status.bad_timestamps_to_return_invalid);
            return;
        }
        const nodes = request.nodes_to_read orelse &.{};
        if (nodes.len == 0) {
            try sendFault(ctx, status.bad_nothing_to_do);
            return;
        }
        if (nodes.len > ctx.srv.config.max_operations_per_request) {
            try sendFault(ctx, status.bad_too_many_operations);
            return;
        }
        const results = try ctx.arena.alloc(services.HistoryReadResult, nodes.len);
        for (nodes, results) |n, *res| res.* = try historyReadOne(ctx, request, n);
        try sendResponse(ctx, services.type_id.history_read_response, services.HistoryReadResponse, .{
            .response_header = ctx.responseHeader(status.good),
            .results = results,
            .diagnostic_infos = null,
        }, services.encodeHistoryReadResponse);
    }

    /// One node of a HistoryRead (OPC 10000-4 §5.10.3): the node and its
    /// `AccessLevel` are checked here, the data come from `Config.history`.
    fn historyReadOne(ctx: *Ctx, request: services.HistoryReadRequest, n: services.HistoryReadValueId) ServerError!services.HistoryReadResult {
        const no_data: encoding.ExtensionObject = .{ .type_id = nodestore.n0(0), .encoding = .no_body };
        const failed = struct {
            fn of(sc: encoding.StatusCode) services.HistoryReadResult {
                return .{ .status_code = sc, .continuation_point = null, .history_data = .{ .type_id = nodestore.n0(0), .encoding = .no_body } };
            }
        }.of;
        const provider = ctx.srv.config.history orelse return failed(status.bad_history_operation_unsupported);
        if (request.release_continuation_points) {
            if (n.continuation_point) |cp| if (provider.release_continuation) |f| f(provider.ctx, cp);
            return .{ .status_code = status.good, .continuation_point = null, .history_data = no_data };
        }
        const node = ctx.srv.store.getNode(n.node_id) orelse return failed(status.bad_node_id_unknown);
        const v = switch (node.attributes) {
            .variable => |v| v,
            else => return failed(status.bad_history_operation_invalid),
        };
        if (v.user_access_level & nodestore.access_level.history_read == 0) return failed(status.bad_user_access_denied);
        if (n.data_encoding.name) |name| {
            if (name.len != 0 and !std.mem.eql(u8, name, "Default Binary")) return failed(status.bad_data_encoding_invalid);
        }
        const details = request.history_read_details;
        if (details.encoding != .byte_string) return failed(status.bad_history_operation_invalid);
        const cap = @max(ctx.srv.config.max_history_values_per_node, 1);
        var values: []const encoding.DataValue = &.{};
        var continuation: ?[]const u8 = null;
        var sc: encoding.StatusCode = status.good;
        if (services.nodeIdEql(details.type_id, services.type_id.read_raw_modified_details)) {
            const raw = services.ReadRawModifiedDetails.decode(details.body) orelse return failed(status.bad_history_operation_invalid);
            // No store of modifications: only the plain history exists.
            if (raw.is_read_modified) return failed(status.bad_history_operation_unsupported);
            if ((raw.start_time == 0 or raw.end_time == 0) and raw.num_values_per_node == 0) return failed(status.bad_history_operation_invalid);
            const max_values = if (raw.num_values_per_node == 0) cap else @min(raw.num_values_per_node, cap);
            const page = try provider.read_raw(provider.ctx, ctx.arena, n.node_id, .{
                .start_time = raw.start_time,
                .end_time = raw.end_time,
                .max_values = max_values,
                .return_bounds = raw.return_bounds,
                .continuation = n.continuation_point,
            });
            sc = page.status;
            values = page.values[0..@min(page.values.len, max_values)];
            continuation = page.continuation;
            if (sc == status.good and values.len == 0) sc = status.bad_no_data;
        } else if (services.nodeIdEql(details.type_id, services.type_id.read_at_time_details)) {
            const f = provider.read_at_time orelse return failed(status.bad_history_operation_unsupported);
            const at = services.ReadAtTimeDetails.decode(details.body) orelse return failed(status.bad_history_operation_invalid);
            if (at.count == 0 or at.count > cap) return failed(status.bad_history_operation_invalid);
            const times = try ctx.arena.alloc(encoding.DateTime, at.count);
            for (times, 0..) |*t, i| t.* = at.reqTime(i);
            const got = try f(provider.ctx, ctx.arena, n.node_id, times, at.use_simple_bounds);
            values = got[0..@min(got.len, at.count)];
        } else return failed(status.bad_history_operation_unsupported);
        if (sc & 0x8000_0000 != 0) return failed(sc);

        // Historical samples keep the timestamps they were stored with; the
        // request's TimestampsToReturn selects which of them go out.
        const shaped = try ctx.arena.alloc(encoding.DataValue, values.len);
        for (values, shaped) |src, *dst| {
            dst.* = src;
            switch (request.timestamps_to_return) {
                .source => {
                    dst.server_timestamp = null;
                    dst.server_pico_seconds = null;
                },
                .server => {
                    dst.source_timestamp = null;
                    dst.source_pico_seconds = null;
                },
                .both => {},
                .neither, .invalid => {
                    dst.source_timestamp = null;
                    dst.source_pico_seconds = null;
                    dst.server_timestamp = null;
                    dst.server_pico_seconds = null;
                },
            }
        }
        var body = std.Io.Writer.Allocating.init(ctx.arena);
        var e = encoding.Encoder.init(&body.writer);
        try services.encodeHistoryData(&e, shaped);
        return .{
            .status_code = sc,
            .continuation_point = continuation,
            .history_data = .{ .type_id = services.type_id.history_data, .encoding = .byte_string, .body = body.writer.buffered() },
        };
    }

    fn handleCall(c: *Connection, ctx: *Ctx, d: *encoding.Decoder) HandlerError!void {
        _ = c;
        const request = try services.decodeCallRequest(d);
        ctx.request_handle = request.request_header.request_handle;
        _ = try sessionOrFault(ctx, request.request_header, true) orelse return;
        const calls = request.methods_to_call orelse &.{};
        if (calls.len == 0) {
            try sendFault(ctx, status.bad_nothing_to_do);
            return;
        }
        if (calls.len > ctx.srv.config.max_operations_per_request) {
            try sendFault(ctx, status.bad_too_many_operations);
            return;
        }
        const results = try ctx.arena.alloc(services.CallMethodResult, calls.len);
        for (calls, 0..) |call, i| results[i] = try callOne(ctx, call);
        try sendResponse(ctx, services.type_id.call_response, services.CallResponse, .{
            .response_header = ctx.responseHeader(status.good),
            .results = results,
            .diagnostic_infos = null,
        }, services.encodeCallResponse);
    }

    fn callOne(ctx: *Ctx, call: services.CallMethodRequest) ServerError!services.CallMethodResult {
        var result: services.CallMethodResult = .{
            .status_code = status.good,
            .input_argument_results = null,
            .input_argument_diagnostic_infos = null,
            .output_arguments = null,
        };
        const object = ctx.srv.store.getNode(call.object_id) orelse {
            result.status_code = status.bad_node_id_unknown;
            return result;
        };
        const method = ctx.srv.store.getNode(call.method_id) orelse {
            result.status_code = status.bad_method_invalid;
            return result;
        };
        if (method.attributes != .method) {
            result.status_code = status.bad_method_invalid;
            return result;
        }
        // §5.11.2: the method must be a component of the object it is called
        // on — otherwise any method could be invoked through any object.
        var owned = false;
        for (object.references.items) |ref| {
            if (ref.is_forward and services.nodeIdEql(ref.target_id.node_id, call.method_id)) owned = true;
        }
        if (!owned) {
            result.status_code = status.bad_method_invalid;
            return result;
        }
        const attrs = method.attributes.method;
        if (!attrs.executable or !attrs.user_executable) {
            result.status_code = status.bad_not_executable;
            return result;
        }
        const implementation = attrs.implementation orelse {
            result.status_code = status.bad_not_implemented;
            return result;
        };

        var outputs: std.ArrayList(encoding.Variant) = .empty;
        const inputs = call.input_arguments orelse &.{};
        result.status_code = try implementation(attrs.user_context, ctx.arena, inputs, &outputs);
        if (result.status_code == status.good) {
            result.output_arguments = try outputs.toOwnedSlice(ctx.arena);
            if (inputs.len > 0) {
                const arg_results = try ctx.arena.alloc(encoding.StatusCode, inputs.len);
                @memset(arg_results, status.good);
                result.input_argument_results = arg_results;
            }
        }
        return result;
    }

    // ── §5.13: subscriptions ────────────────────────────────────────────────

    fn handleCreateSubscription(c: *Connection, ctx: *Ctx, d: *encoding.Decoder) HandlerError!void {
        _ = c;
        const request = try services.decodeCreateSubscriptionRequest(d);
        ctx.request_handle = request.request_header.request_handle;
        const session = try sessionOrFault(ctx, request.request_header, true) orelse return;
        if (session.subscriptions.items.len >= ctx.srv.config.max_subscriptions_per_session) {
            try sendFault(ctx, status.bad_too_many_subscriptions);
            return;
        }

        const interval = reviseInterval(&ctx.srv.config, request.requested_publishing_interval);
        const keep_alive = reviseKeepAlive(request.requested_max_keep_alive_count);
        const lifetime = reviseLifetime(&ctx.srv.config, request.requested_lifetime_count, keep_alive);

        // As in CreateSession: the `errdefer` ends where the session takes over.
        const sub = sub: {
            const sub = try ctx.srv.allocator.create(Subscription);
            errdefer ctx.srv.allocator.destroy(sub);
            sub.* = .{
                .id = ctx.srv.next_subscription_id,
                .publishing_interval_ms = interval,
                .max_keep_alive_count = keep_alive,
                .lifetime_count = lifetime,
                .max_notifications_per_publish = if (request.max_notifications_per_publish == 0)
                    ctx.srv.config.max_notifications_per_publish
                else
                    @min(request.max_notifications_per_publish, ctx.srv.config.max_notifications_per_publish),
                .publishing_enabled = request.publishing_enabled,
                .priority = request.priority,
                .next_publish_ms = ctx.now_ms +| msToStep(interval),
            };
            ctx.srv.next_subscription_id +%= 1;
            if (ctx.srv.next_subscription_id == 0) ctx.srv.next_subscription_id = 1;
            try session.subscriptions.append(ctx.srv.allocator, sub);
            break :sub sub;
        };

        try sendResponse(ctx, services.type_id.create_subscription_response, services.CreateSubscriptionResponse, .{
            .response_header = ctx.responseHeader(status.good),
            .subscription_id = sub.id,
            .revised_publishing_interval = interval,
            .revised_lifetime_count = lifetime,
            .revised_max_keep_alive_count = keep_alive,
        }, services.encodeCreateSubscriptionResponse);
    }

    fn reviseInterval(cfg: *const Config, requested: f64) f64 {
        if (!(requested > 0)) return cfg.min_publishing_interval_ms; // covers NaN
        return clampToBand(requested, cfg.min_publishing_interval_ms, cfg.max_publishing_interval_ms);
    }

    fn reviseKeepAlive(requested: u32) u32 {
        if (requested == 0) return 10;
        return @min(requested, 1000);
    }

    /// §5.13.2: the lifetime count must be at least three keep-alive counts.
    /// Ceiling added alongside the floor — see `Config.max_lifetime_count`'s
    /// doc comment for why an unbounded top half defeated the whole cap.
    fn reviseLifetime(cfg: *const Config, requested: u32, keep_alive: u32) u32 {
        const floor = keep_alive *| 3;
        const raw = @max(if (requested == 0) floor else requested, floor);
        return @min(raw, cfg.max_lifetime_count);
    }

    fn handleModifySubscription(c: *Connection, ctx: *Ctx, d: *encoding.Decoder) HandlerError!void {
        _ = c;
        const request = try services.decodeModifySubscriptionRequest(d);
        ctx.request_handle = request.request_header.request_handle;
        const session = try sessionOrFault(ctx, request.request_header, true) orelse return;
        const sub = session.findSubscription(request.subscription_id) orelse {
            try sendFault(ctx, status.bad_subscription_id_invalid);
            return;
        };
        const interval = reviseInterval(&ctx.srv.config, request.requested_publishing_interval);
        const keep_alive = reviseKeepAlive(request.requested_max_keep_alive_count);
        const lifetime = reviseLifetime(&ctx.srv.config, request.requested_lifetime_count, keep_alive);
        sub.publishing_interval_ms = interval;
        sub.max_keep_alive_count = keep_alive;
        sub.lifetime_count = lifetime;
        sub.max_notifications_per_publish = if (request.max_notifications_per_publish == 0)
            ctx.srv.config.max_notifications_per_publish
        else
            @min(request.max_notifications_per_publish, ctx.srv.config.max_notifications_per_publish);
        sub.priority = request.priority;
        sub.next_publish_ms = ctx.now_ms +| msToStep(interval);

        try sendResponse(ctx, services.type_id.modify_subscription_response, services.ModifySubscriptionResponse, .{
            .response_header = ctx.responseHeader(status.good),
            .revised_publishing_interval = interval,
            .revised_lifetime_count = lifetime,
            .revised_max_keep_alive_count = keep_alive,
        }, services.encodeModifySubscriptionResponse);
    }

    fn handleSetPublishingMode(c: *Connection, ctx: *Ctx, d: *encoding.Decoder) HandlerError!void {
        _ = c;
        const request = try services.decodeSetPublishingModeRequest(d);
        ctx.request_handle = request.request_header.request_handle;
        const session = try sessionOrFault(ctx, request.request_header, true) orelse return;
        const ids = request.subscription_ids orelse &.{};
        if (ids.len == 0) {
            try sendFault(ctx, status.bad_nothing_to_do);
            return;
        }
        if (ids.len > ctx.srv.config.max_operations_per_request) {
            try sendFault(ctx, status.bad_too_many_operations);
            return;
        }
        const results = try ctx.arena.alloc(encoding.StatusCode, ids.len);
        for (ids, 0..) |sub_id, i| {
            if (session.findSubscription(sub_id)) |sub| {
                sub.publishing_enabled = request.publishing_enabled;
                results[i] = status.good;
            } else {
                results[i] = status.bad_subscription_id_invalid;
            }
        }
        try sendResponse(ctx, services.type_id.set_publishing_mode_response, services.SetPublishingModeResponse, .{
            .response_header = ctx.responseHeader(status.good),
            .results = results,
            .diagnostic_infos = null,
        }, services.encodeSetPublishingModeResponse);
    }

    fn handleDeleteSubscriptions(c: *Connection, ctx: *Ctx, d: *encoding.Decoder) HandlerError!void {
        _ = c;
        const request = try services.decodeDeleteSubscriptionsRequest(d);
        ctx.request_handle = request.request_header.request_handle;
        const session = try sessionOrFault(ctx, request.request_header, true) orelse return;
        const ids = request.subscription_ids orelse &.{};
        if (ids.len == 0) {
            try sendFault(ctx, status.bad_nothing_to_do);
            return;
        }
        if (ids.len > ctx.srv.config.max_operations_per_request) {
            try sendFault(ctx, status.bad_too_many_operations);
            return;
        }
        const results = try ctx.arena.alloc(encoding.StatusCode, ids.len);
        for (ids, 0..) |sub_id, i| {
            results[i] = status.bad_subscription_id_invalid;
            for (session.subscriptions.items, 0..) |sub, idx| {
                if (sub.id != sub_id) continue;
                _ = session.subscriptions.orderedRemove(idx);
                sub.deinit(ctx.srv.allocator);
                ctx.srv.allocator.destroy(sub);
                results[i] = status.good;
                break;
            }
        }
        try sendResponse(ctx, services.type_id.delete_subscriptions_response, services.DeleteSubscriptionsResponse, .{
            .response_header = ctx.responseHeader(status.good),
            .results = results,
            .diagnostic_infos = null,
        }, services.encodeDeleteSubscriptionsResponse);
    }

    // ── §5.12: monitored items ──────────────────────────────────────────────

    fn handleCreateMonitoredItems(c: *Connection, ctx: *Ctx, d: *encoding.Decoder) HandlerError!void {
        _ = c;
        const request = try services.decodeCreateMonitoredItemsRequest(d);
        ctx.request_handle = request.request_header.request_handle;
        const session = try sessionOrFault(ctx, request.request_header, true) orelse return;
        if (request.timestamps_to_return == .invalid) {
            try sendFault(ctx, status.bad_timestamps_to_return_invalid);
            return;
        }
        const sub = session.findSubscription(request.subscription_id) orelse {
            try sendFault(ctx, status.bad_subscription_id_invalid);
            return;
        };
        const items = request.items_to_create orelse &.{};
        if (items.len == 0) {
            try sendFault(ctx, status.bad_nothing_to_do);
            return;
        }
        if (items.len > ctx.srv.config.max_operations_per_request) {
            try sendFault(ctx, status.bad_too_many_operations);
            return;
        }
        const results = try ctx.arena.alloc(services.MonitoredItemCreateResult, items.len);
        for (items, 0..) |spec, i| results[i] = try createMonitoredItem(ctx, sub, spec, request.timestamps_to_return);
        try sendResponse(ctx, services.type_id.create_monitored_items_response, services.CreateMonitoredItemsResponse, .{
            .response_header = ctx.responseHeader(status.good),
            .results = results,
            .diagnostic_infos = null,
        }, services.encodeCreateMonitoredItemsResponse);
    }

    fn createMonitoredItem(
        ctx: *Ctx,
        sub: *Subscription,
        spec: services.MonitoredItemCreateRequest,
        ttr: services.TimestampsToReturn,
    ) ServerError!services.MonitoredItemCreateResult {
        var result: services.MonitoredItemCreateResult = .{
            .status_code = status.good,
            .monitored_item_id = 0,
            .revised_sampling_interval = 0,
            .revised_queue_size = 0,
            .filter_result = services.no_filter,
        };
        if (sub.monitored_items.items.len >= ctx.srv.config.max_monitored_items_per_subscription) {
            result.status_code = status.bad_too_many_monitored_items;
            return result;
        }
        const target = spec.item_to_monitor;
        if (target.attribute_id == 0 or target.attribute_id > 27) {
            result.status_code = status.bad_attribute_id_invalid;
            return result;
        }
        const probe = ctx.srv.store.readAttribute(target.node_id, target.attribute_id);
        if (probe.status) |sc| {
            if (sc == status.bad_node_id_unknown or sc == status.bad_attribute_id_invalid) {
                result.status_code = sc;
                return result;
            }
        }
        // NumericRange (§7.27) of the target: syntax first, like Read.
        var range: ?numeric_range.Range = null;
        if (target.index_range) |text| {
            if (text.len != 0) range = numeric_range.parse(text) catch {
                result.status_code = status.bad_index_range_invalid;
                return result;
            };
        }
        // A DataChangeFilter (trigger, absolute deadband) is applied; any other
        // filter is rejected rather than silently ignored (which would hand the
        // client values it did not ask for).
        const parsed = switch (parseDataChangeFilter(spec.requested_parameters.filter, target.attribute_id, probe, ctx.srv.store.euRange(target.node_id))) {
            .ok => |ok| ok,
            .bad => |sc| {
                result.status_code = sc;
                return result;
            },
        };

        const sampling = reviseSampling(&ctx.srv.config, sub, spec.requested_parameters.sampling_interval);
        const queue_size = @max(@as(u32, 1), @min(spec.requested_parameters.queue_size, 1000));
        var item: MonitoredItem = .{
            .id = ctx.srv.next_monitored_item_id,
            .client_handle = spec.requested_parameters.client_handle,
            .node_id = try nodestore.dupNodeId(ctx.srv.allocator, target.node_id),
            .attribute_id = target.attribute_id,
            .monitoring_mode = spec.monitoring_mode,
            .sampling_interval_ms = sampling,
            .queue_size = queue_size,
            .discard_oldest = spec.requested_parameters.discard_oldest,
            .timestamps_to_return = ttr,
            .next_sample_ms = ctx.now_ms +| msToStep(sampling),
            .range = range,
            .trigger = parsed.trigger,
            .deadband = parsed.deadband,
        };
        errdefer item.deinit(ctx.srv.allocator);
        ctx.srv.next_monitored_item_id +%= 1;
        if (ctx.srv.next_monitored_item_id == 0) ctx.srv.next_monitored_item_id = 1;

        // §5.12.1.2: the initial value is reported as soon as the item is
        // created — every real client (open62541 included) expects it.
        if (item.monitoring_mode != .disabled) {
            const narrowed = if (item.range) |*r| sampleNarrowed(ctx.arena, probe, item.attribute_id, r) else probe;
            const initial = applyTimestamps(narrowed, item.timestamps_to_return, ctx.srv.dateTime(ctx.now_ms));
            try item.queue.append(ctx.srv.allocator, try nodestore.dupDataValue(ctx.srv.allocator, initial));
            item.last_value = try nodestore.dupDataValue(ctx.srv.allocator, initial);
        }
        try sub.monitored_items.append(ctx.srv.allocator, item);

        result.monitored_item_id = item.id;
        result.revised_sampling_interval = sampling;
        result.revised_queue_size = queue_size;
        return result;
    }

    /// A sample narrowed to the item's range. A Bad read stays as it is; a
    /// range that selects nothing (the array shrank, the attribute is not
    /// Value, ...) becomes a status-only value, so the client is told once the
    /// state changes in either direction.
    fn sampleNarrowed(
        arena: std.mem.Allocator,
        raw: encoding.DataValue,
        attribute_id: u32,
        r: *const numeric_range.Range,
    ) encoding.DataValue {
        if (raw.status) |sc| if (sc & 0x8000_0000 != 0) return raw;
        return switch (selectRange(arena, raw, attribute_id, r)) {
            .ok => |v| v,
            .bad => |sc| .{ .status = sc },
        };
    }

    fn reviseSampling(cfg: *const Config, sub: *const Subscription, requested: f64) f64 {
        // -1 = "the publishing interval", 0 = "as fast as you can".
        // Clamped at BOTH ends, like `reviseInterval` and `reviseKeepAlive`
        // beside it. This was the one reviser with a floor and no ceiling, and
        // both callers — `CreateMonitoredItems` and `ModifyMonitoredItems` —
        // come through here, so the bound is a rule rather than two guards.
        if (!(requested >= 0)) return sub.publishing_interval_ms; // covers -1 and NaN
        if (requested == 0) return @max(cfg.min_sampling_interval_ms, sub.publishing_interval_ms);
        return clampToBand(requested, cfg.min_sampling_interval_ms, cfg.max_sampling_interval_ms);
    }

    fn handleModifyMonitoredItems(c: *Connection, ctx: *Ctx, d: *encoding.Decoder) HandlerError!void {
        _ = c;
        const request = try services.decodeModifyMonitoredItemsRequest(d);
        ctx.request_handle = request.request_header.request_handle;
        const session = try sessionOrFault(ctx, request.request_header, true) orelse return;
        const sub = session.findSubscription(request.subscription_id) orelse {
            try sendFault(ctx, status.bad_subscription_id_invalid);
            return;
        };
        const items = request.items_to_modify orelse &.{};
        if (items.len == 0) {
            try sendFault(ctx, status.bad_nothing_to_do);
            return;
        }
        if (items.len > ctx.srv.config.max_operations_per_request) {
            try sendFault(ctx, status.bad_too_many_operations);
            return;
        }
        const results = try ctx.arena.alloc(services.MonitoredItemModifyResult, items.len);
        for (items, 0..) |mod, i| {
            const item = sub.findItem(mod.monitored_item_id) orelse {
                results[i] = .{
                    .status_code = status.bad_monitored_item_id_invalid,
                    .revised_sampling_interval = 0,
                    .revised_queue_size = 0,
                    .filter_result = services.no_filter,
                };
                continue;
            };
            // A new filter replaces the old one (an absent one resets to the default).
            const probe = ctx.srv.store.readAttribute(item.node_id, item.attribute_id);
            const parsed = switch (parseDataChangeFilter(mod.requested_parameters.filter, item.attribute_id, probe, ctx.srv.store.euRange(item.node_id))) {
                .ok => |ok| ok,
                .bad => |sc| {
                    results[i] = .{
                        .status_code = sc,
                        .revised_sampling_interval = item.sampling_interval_ms,
                        .revised_queue_size = item.queue_size,
                        .filter_result = services.no_filter,
                    };
                    continue;
                },
            };
            item.trigger = parsed.trigger;
            item.deadband = parsed.deadband;
            const sampling = reviseSampling(&ctx.srv.config, sub, mod.requested_parameters.sampling_interval);
            item.sampling_interval_ms = sampling;
            item.queue_size = @max(@as(u32, 1), @min(mod.requested_parameters.queue_size, 1000));
            item.discard_oldest = mod.requested_parameters.discard_oldest;
            item.client_handle = mod.requested_parameters.client_handle;
            item.next_sample_ms = ctx.now_ms +| msToStep(sampling);
            results[i] = .{
                .status_code = status.good,
                .revised_sampling_interval = sampling,
                .revised_queue_size = item.queue_size,
                .filter_result = services.no_filter,
            };
        }
        try sendResponse(ctx, services.type_id.modify_monitored_items_response, services.ModifyMonitoredItemsResponse, .{
            .response_header = ctx.responseHeader(status.good),
            .results = results,
            .diagnostic_infos = null,
        }, services.encodeModifyMonitoredItemsResponse);
    }

    fn handleSetMonitoringMode(c: *Connection, ctx: *Ctx, d: *encoding.Decoder) HandlerError!void {
        _ = c;
        const request = try services.decodeSetMonitoringModeRequest(d);
        ctx.request_handle = request.request_header.request_handle;
        const session = try sessionOrFault(ctx, request.request_header, true) orelse return;
        const sub = session.findSubscription(request.subscription_id) orelse {
            try sendFault(ctx, status.bad_subscription_id_invalid);
            return;
        };
        const ids = request.monitored_item_ids orelse &.{};
        if (ids.len == 0) {
            try sendFault(ctx, status.bad_nothing_to_do);
            return;
        }
        if (ids.len > ctx.srv.config.max_operations_per_request) {
            try sendFault(ctx, status.bad_too_many_operations);
            return;
        }
        const results = try ctx.arena.alloc(encoding.StatusCode, ids.len);
        for (ids, 0..) |item_id, i| {
            if (sub.findItem(item_id)) |item| {
                item.monitoring_mode = request.monitoring_mode;
                results[i] = status.good;
            } else {
                results[i] = status.bad_monitored_item_id_invalid;
            }
        }
        try sendResponse(ctx, services.type_id.set_monitoring_mode_response, services.SetMonitoringModeResponse, .{
            .response_header = ctx.responseHeader(status.good),
            .results = results,
            .diagnostic_infos = null,
        }, services.encodeSetMonitoringModeResponse);
    }

    fn handleDeleteMonitoredItems(c: *Connection, ctx: *Ctx, d: *encoding.Decoder) HandlerError!void {
        _ = c;
        const request = try services.decodeDeleteMonitoredItemsRequest(d);
        ctx.request_handle = request.request_header.request_handle;
        const session = try sessionOrFault(ctx, request.request_header, true) orelse return;
        const sub = session.findSubscription(request.subscription_id) orelse {
            try sendFault(ctx, status.bad_subscription_id_invalid);
            return;
        };
        const ids = request.monitored_item_ids orelse &.{};
        if (ids.len == 0) {
            try sendFault(ctx, status.bad_nothing_to_do);
            return;
        }
        if (ids.len > ctx.srv.config.max_operations_per_request) {
            try sendFault(ctx, status.bad_too_many_operations);
            return;
        }
        const results = try ctx.arena.alloc(encoding.StatusCode, ids.len);
        for (ids, 0..) |item_id, i| {
            results[i] = status.bad_monitored_item_id_invalid;
            for (sub.monitored_items.items, 0..) |*item, idx| {
                if (item.id != item_id) continue;
                var removed = sub.monitored_items.orderedRemove(idx);
                removed.deinit(ctx.srv.allocator);
                results[i] = status.good;
                break;
            }
        }
        try sendResponse(ctx, services.type_id.delete_monitored_items_response, services.DeleteMonitoredItemsResponse, .{
            .response_header = ctx.responseHeader(status.good),
            .results = results,
            .diagnostic_infos = null,
        }, services.encodeDeleteMonitoredItemsResponse);
    }

    // ── §5.13.5/§5.13.6: Publish / Republish ────────────────────────────────

    fn handlePublish(c: *Connection, ctx: *Ctx, d: *encoding.Decoder) HandlerError!void {
        const request = try services.decodePublishRequest(d);
        ctx.request_handle = request.request_header.request_handle;
        const session = try sessionOrFault(ctx, request.request_header, true) orelse return;
        if (session.subscriptions.items.len == 0) {
            try sendFault(ctx, status.bad_no_subscription);
            return;
        }

        // Acknowledgements are processed on arrival; their results ride the
        // *next* response this session gets (§5.13.5), so they are stashed on
        // the session (owned — the per-request arena dies with this call).
        const acks = request.subscription_acknowledgements orelse &.{};
        // An over-cap batch is a fault, not a silent discard: dropping it
        // would leave the client unable to tell "your acknowledgements were
        // processed and had nothing to say" from "we threw them away", and it
        // would keep retransmitting messages the server never released.
        if (acks.len > ctx.srv.config.max_operations_per_request) {
            try sendFault(ctx, status.bad_too_many_operations);
            return;
        }
        if (acks.len > 0) {
            const results = try ctx.srv.allocator.alloc(encoding.StatusCode, acks.len);
            for (acks, 0..) |ack, i| results[i] = acknowledge(session, ack);
            if (session.pending_ack_results) |old| ctx.srv.allocator.free(old);
            session.pending_ack_results = results;
        }

        if (session.publish_queue.items.len >= ctx.srv.config.max_publish_requests) {
            try sendFault(ctx, status.bad_too_many_publish_requests);
            return;
        }
        try session.publish_queue.append(ctx.srv.allocator, .{
            .request_id = ctx.request_id,
            .request_handle = ctx.request_handle,
            .queued_ms = ctx.now_ms,
        });

        // Anything already due goes out immediately — including this very
        // request's answer, if a subscription was waiting for one.
        try c.serviceSubscriptions(session, ctx.out, ctx.now_ms);
    }

    fn acknowledge(session: *Session, ack: services.SubscriptionAcknowledgement) encoding.StatusCode {
        const sub = session.findSubscription(ack.subscription_id) orelse return status.bad_subscription_id_invalid;
        for (sub.retransmission.items, 0..) |m, i| {
            if (m.sequence_number != ack.sequence_number) continue;
            session.allocator.free(m.bytes);
            _ = sub.retransmission.orderedRemove(i);
            return status.good;
        }
        return status.bad_sequence_number_unknown;
    }

    fn handleRepublish(c: *Connection, ctx: *Ctx, d: *encoding.Decoder) HandlerError!void {
        const request = try services.decodeRepublishRequest(d);
        ctx.request_handle = request.request_header.request_handle;
        const session = try sessionOrFault(ctx, request.request_header, true) orelse return;
        const sub = session.findSubscription(request.subscription_id) orelse {
            try sendFault(ctx, status.bad_subscription_id_invalid);
            return;
        };
        for (sub.retransmission.items) |m| {
            if (m.sequence_number != request.retransmit_sequence_number) continue;
            var body = std.Io.Writer.Allocating.init(ctx.arena);
            var e = encoding.Encoder.init(&body.writer);
            try e.encodeNodeId(services.type_id.republish_response);
            try services.encodeResponseHeader(&e, ctx.responseHeader(status.good));
            try body.writer.writeAll(m.bytes); // the NotificationMessage, byte-identical
            try c.sendMessage(ctx.out, .message, ctx.request_id, body.writer.buffered());
            return;
        }
        try sendFault(ctx, status.bad_message_not_available);
    }

    // ── the subscription engine ─────────────────────────────────────────────

    /// Run every due publishing cycle for `session`'s subscriptions and answer
    /// as many queued `PublishRequest`s as there is something to say.
    fn serviceSubscriptions(c: *Connection, session: *Session, out: *std.Io.Writer, now_ms: i64) ServerError!void {
        var i: usize = 0;
        while (i < session.subscriptions.items.len) {
            const sub = session.subscriptions.items[i];
            try sampleDue(c.server, sub, now_ms);

            var cycles: usize = 0;
            while (now_ms >= sub.next_publish_ms and cycles < max_cycles_per_tick) : (cycles += 1) {
                sub.next_publish_ms +|= msToStep(@max(1.0, sub.publishing_interval_ms));
                try sampleDue(c.server, sub, now_ms);
                if (sub.publishing_enabled and sub.hasReportable()) {
                    sub.pending = .data;
                } else {
                    sub.keep_alive_counter += 1;
                    if (sub.keep_alive_counter >= sub.max_keep_alive_count) sub.pending = .keep_alive;
                }
                if (sub.pending != .none) {
                    if (session.publish_queue.items.len > 0) {
                        try c.publishNotification(session, sub, out, now_ms);
                    } else {
                        sub.late = true;
                        sub.lifetime_counter += 1;
                    }
                }
            }
            if (cycles == max_cycles_per_tick) {
                // A very long stall (a suspended driver, a debugger): resync
                // rather than grinding through thousands of empty cycles.
                sub.next_publish_ms = now_ms +| msToStep(@max(1.0, sub.publishing_interval_ms));
            }
            // A message that could not go out earlier leaves as soon as a
            // Publish request arrives.
            if (sub.pending != .none and session.publish_queue.items.len > 0) {
                try c.publishNotification(session, sub, out, now_ms);
            }
            if (sub.lifetime_counter >= sub.lifetime_count) {
                // §5.13.2: the subscription expired because the client stopped
                // sending Publish requests. Tell it (best effort — that needs
                // a Publish request too), then delete it.
                try c.publishStatusChange(session, sub, out, now_ms, status.bad_timeout);
                _ = session.subscriptions.orderedRemove(i);
                sub.deinit(c.server.allocator);
                c.server.allocator.destroy(sub);
                continue;
            }
            i += 1;
        }
    }

    /// Sample every monitored item whose sampling deadline passed, queueing
    /// values that changed (§5.12.1.4's StatusValue trigger).
    fn sampleDue(srv: *Server, sub: *Subscription, now_ms: i64) ServerError!void {
        for (sub.monitored_items.items) |*item| {
            if (item.monitoring_mode == .disabled) continue;
            if (now_ms < item.next_sample_ms) continue;
            const step = msToStep(@max(1.0, item.sampling_interval_ms));
            item.next_sample_ms +|= step;
            if (item.next_sample_ms <= now_ms) item.next_sample_ms = now_ms +| step;

            const raw = srv.store.readAttribute(item.node_id, item.attribute_id);
            // The narrowed value lives in a scratch arena until it is duplicated below.
            var scratch = std.heap.ArenaAllocator.init(srv.allocator);
            defer scratch.deinit();
            const narrowed = if (item.range) |*r| sampleNarrowed(scratch.allocator(), raw, item.attribute_id, r) else raw;
            const dv = applyTimestamps(narrowed, item.timestamps_to_return, srv.dateTime(now_ms));
            const changed = if (item.last_value) |last| itemChanged(item, last, dv) else true;
            if (!changed) continue;

            // Every allocation happens before anything owned is released or
            // handed over, so an OutOfMemory here leaves the item exactly as it
            // was. The old order freed `last_value` and only then duplicated
            // its replacement: a failure there left `last_value` pointing at
            // freed memory, which the next sample compared against and
            // `MonitoredItem.deinit` freed a second time (review 2026-10-06, L1).
            const new_last = try nodestore.dupDataValue(srv.allocator, dv);
            errdefer encoding.freeDataValue(srv.allocator, new_last);
            const owned = try nodestore.dupDataValue(srv.allocator, dv);
            errdefer encoding.freeDataValue(srv.allocator, owned);
            if (item.queue.items.len >= item.queue_size and !item.discard_oldest) {
                // Keep the oldest; drop this newest sample instead.
                encoding.freeDataValue(srv.allocator, owned);
                encoding.freeDataValue(srv.allocator, new_last);
                continue;
            }
            try item.queue.ensureUnusedCapacity(srv.allocator, 1);
            if (item.queue.items.len >= item.queue_size) {
                const dropped = item.queue.orderedRemove(0);
                encoding.freeDataValue(srv.allocator, dropped);
            }
            item.queue.appendAssumeCapacity(owned);
            if (item.last_value) |last| encoding.freeDataValue(srv.allocator, last);
            item.last_value = new_last;
        }
    }

    /// Answer one queued `PublishRequest` with whatever `sub` owes: a
    /// DataChangeNotification or a keep-alive.
    fn publishNotification(c: *Connection, session: *Session, sub: *Subscription, out: *std.Io.Writer, now_ms: i64) ServerError!void {
        if (session.publish_queue.items.len == 0) return;
        const pending = session.publish_queue.orderedRemove(0);
        const srv = c.server;

        var arena_state = std.heap.ArenaAllocator.init(srv.allocator);
        defer arena_state.deinit();
        const arena = arena_state.allocator();

        const keep_alive = sub.pending == .keep_alive or !sub.hasReportable();
        var more = false;
        var notification_bytes: []const u8 = &.{};

        if (keep_alive) {
            // §5.13.1.1: a keep-alive announces the sequence number the next
            // *real* message will use, without consuming it.
            notification_bytes = try encodeNotificationMessage(arena, sub.next_sequence_number, srv.dateTime(now_ms), null);
        } else {
            const sequence_number = sub.takeSequenceNumber();
            const notifications = try collectNotifications(arena, srv.allocator, sub, &more);
            notification_bytes = try encodeNotificationMessage(arena, sequence_number, srv.dateTime(now_ms), notifications);
            // Retain for Republish (bounded; oldest dropped first).
            const retained = try srv.allocator.dupe(u8, notification_bytes);
            errdefer srv.allocator.free(retained);
            if (sub.retransmission.items.len >= srv.config.max_retransmission_queue) {
                const dropped = sub.retransmission.orderedRemove(0);
                srv.allocator.free(dropped.bytes);
            }
            try sub.retransmission.append(srv.allocator, .{ .sequence_number = sequence_number, .bytes = retained });
        }

        const available = try arena.alloc(u32, sub.retransmission.items.len);
        for (sub.retransmission.items, 0..) |m, i| available[i] = m.sequence_number;

        var body = std.Io.Writer.Allocating.init(arena);
        var e = encoding.Encoder.init(&body.writer);
        try e.encodeNodeId(services.type_id.publish_response);
        try services.encodeResponseHeader(&e, .{
            .timestamp = srv.dateTime(now_ms),
            .request_handle = pending.request_handle,
            .service_result = status.good,
            .service_diagnostics = .{},
            .string_table = null,
            .additional_header = services.no_additional_header,
        });
        try e.encodeUInt32(sub.id);
        try encodeU32Array(&e, available);
        try e.encodeBoolean(more);
        try body.writer.writeAll(notification_bytes);
        try encodeStatusCodeArray(&e, session.pending_ack_results);
        if (session.pending_ack_results) |r| {
            srv.allocator.free(r);
            session.pending_ack_results = null;
        }
        try e.writer.writeInt(i32, -1, .little); // DiagnosticInfos: null array

        try c.sendMessage(out, .message, pending.request_id, body.writer.buffered());

        sub.pending = .none;
        sub.late = false;
        sub.keep_alive_counter = 0;
        sub.lifetime_counter = 0;
    }

    /// Best-effort `StatusChangeNotification` (§5.13.1.2) — sent when a
    /// subscription is about to be deleted for exceeding its lifetime.
    fn publishStatusChange(
        c: *Connection,
        session: *Session,
        sub: *Subscription,
        out: *std.Io.Writer,
        now_ms: i64,
        code: encoding.StatusCode,
    ) ServerError!void {
        if (session.publish_queue.items.len == 0) return;
        const pending = session.publish_queue.orderedRemove(0);
        const srv = c.server;
        var arena_state = std.heap.ArenaAllocator.init(srv.allocator);
        defer arena_state.deinit();
        const arena = arena_state.allocator();

        var status_body = std.Io.Writer.Allocating.init(arena);
        var se = encoding.Encoder.init(&status_body.writer);
        try services.encodeStatusChangeNotification(&se, .{ .status = code, .diagnostic_info = .{} });
        const eo = try arena.alloc(encoding.ExtensionObject, 1);
        eo[0] = .{
            .type_id = services.type_id.status_change_notification,
            .encoding = .byte_string,
            .body = status_body.writer.buffered(),
        };
        const notification_bytes = try encodeNotificationMessage(arena, sub.takeSequenceNumber(), srv.dateTime(now_ms), eo);

        var body = std.Io.Writer.Allocating.init(arena);
        var e = encoding.Encoder.init(&body.writer);
        try e.encodeNodeId(services.type_id.publish_response);
        try services.encodeResponseHeader(&e, .{
            .timestamp = srv.dateTime(now_ms),
            .request_handle = pending.request_handle,
            .service_result = status.good,
            .service_diagnostics = .{},
            .string_table = null,
            .additional_header = services.no_additional_header,
        });
        try e.encodeUInt32(sub.id);
        try e.writer.writeInt(i32, -1, .little); // AvailableSequenceNumbers
        try e.encodeBoolean(false);
        try body.writer.writeAll(notification_bytes);
        try e.writer.writeInt(i32, -1, .little); // Results
        try e.writer.writeInt(i32, -1, .little); // DiagnosticInfos
        try c.sendMessage(out, .message, pending.request_id, body.writer.buffered());
    }

    /// Drain every reporting monitored item's queue into one
    /// `DataChangeNotification` ExtensionObject, capped by the subscription's
    /// `MaxNotificationsPerPublish` (`more` says whether anything was left).
    fn collectNotifications(
        arena: std.mem.Allocator,
        owner: std.mem.Allocator,
        sub: *Subscription,
        more: *bool,
    ) ServerError![]const encoding.ExtensionObject {
        var items: std.ArrayList(services.MonitoredItemNotification) = .empty;
        var budget = sub.max_notifications_per_publish;
        for (sub.monitored_items.items) |*item| {
            if (item.monitoring_mode != .reporting) continue;
            while (item.queue.items.len > 0) {
                if (budget == 0) {
                    more.* = true;
                    break;
                }
                // Copy the value into the arena so the response outlives the
                // server-allocated queue entry, and only then take the entry
                // off the queue: a failed allocation leaves it there.
                const copy = try nodestore.dupDataValue(arena, item.queue.items[0]);
                try items.append(arena, .{ .client_handle = item.client_handle, .value = copy });
                encoding.freeDataValue(owner, item.queue.orderedRemove(0));
                budget -= 1;
            }
        }
        var notification_body = std.Io.Writer.Allocating.init(arena);
        var e = encoding.Encoder.init(&notification_body.writer);
        try services.encodeDataChangeNotification(&e, .{
            .monitored_items = items.items,
            .diagnostic_infos = null,
        });
        const eo = try arena.alloc(encoding.ExtensionObject, 1);
        eo[0] = .{
            .type_id = services.type_id.data_change_notification,
            .encoding = .byte_string,
            .body = notification_body.writer.buffered(),
        };
        return eo;
    }

    fn encodeNotificationMessage(
        arena: std.mem.Allocator,
        sequence_number: u32,
        publish_time: encoding.DateTime,
        notifications: ?[]const encoding.ExtensionObject,
    ) ServerError![]const u8 {
        var buf = std.Io.Writer.Allocating.init(arena);
        var e = encoding.Encoder.init(&buf.writer);
        try services.encodeNotificationMessage(&e, .{
            .sequence_number = sequence_number,
            .publish_time = publish_time,
            .notification_data = notifications,
        });
        return buf.writer.buffered();
    }
};

fn encodeU32Array(e: *encoding.Encoder, items: ?[]const u32) encoding.EncodeError!void {
    const arr = items orelse {
        try e.writer.writeInt(i32, -1, .little);
        return;
    };
    if (arr.len > std.math.maxInt(i32)) return error.ValueTooLarge;
    try e.writer.writeInt(i32, @intCast(arr.len), .little);
    for (arr) |v| try e.encodeUInt32(v);
}

fn encodeStatusCodeArray(e: *encoding.Encoder, items: ?[]const encoding.StatusCode) encoding.EncodeError!void {
    const arr = items orelse {
        try e.writer.writeInt(i32, -1, .little);
        return;
    };
    if (arr.len > std.math.maxInt(i32)) return error.ValueTooLarge;
    try e.writer.writeInt(i32, @intCast(arr.len), .little);
    for (arr) |v| try e.encodeStatusCode(v);
}

// ── tests ──
//
// The offline suite drives this server with the *module's own client half*
// (`services.Channel`, the same send/recv path `root.zig`'s `SecureChannel`/
// `Session` use) over an in-memory byte pipe: the client encodes a real
// request, `TestRig.pump` hands those bytes to `Connection.feed`, and the
// client decodes whatever came back. Both halves therefore have to agree on
// the wire, not just on a struct. `server_interop.zig` adds the other, harder
// half of the verification: a real open62541 client driving this server.

const testing = std.testing;

test "collectNotifications leaves the queue entry in place on OutOfMemory" {
    const gpa = testing.allocator;
    var fail_index: usize = 0;
    while (true) : (fail_index += 1) {
        var sub: Subscription = .{
            .id = 1,
            .publishing_interval_ms = 100,
            .max_keep_alive_count = 1,
            .lifetime_count = 3,
            .max_notifications_per_publish = 8,
            .publishing_enabled = true,
            .priority = 0,
            .next_publish_ms = 0,
        };
        defer sub.deinit(gpa);
        try sub.monitored_items.append(gpa, .{
            .id = 1,
            .client_handle = 7,
            .node_id = .{ .numeric = .{ .namespace = 0, .id = 1 } },
            .attribute_id = 13,
            .monitoring_mode = .reporting,
            .sampling_interval_ms = 100,
            .queue_size = 4,
            .discard_oldest = true,
            .timestamps_to_return = .both,
            .next_sample_ms = 0,
        });
        const item = &sub.monitored_items.items[0];
        try item.queue.ensureUnusedCapacity(gpa, 1);
        item.queue.appendAssumeCapacity(try nodestore.dupDataValue(gpa, .{ .value = .{ .scalar = .{ .string = "sampled" } } }));

        var failing = std.testing.FailingAllocator.init(gpa, .{ .fail_index = fail_index });
        var arena = std.heap.ArenaAllocator.init(failing.allocator());
        defer arena.deinit();
        var more = false;
        if (Connection.collectNotifications(arena.allocator(), gpa, &sub, &more)) |_| {
            try testing.expectEqual(@as(usize, 0), item.queue.items.len);
            break;
        } else |err| {
            try testing.expect(err == error.OutOfMemory or err == error.WriteFailed);
            // Either the value is still queued, or it had already been copied
            // out and released; it is never dropped without being freed, which
            // the testing allocator checks.
            try testing.expect(item.queue.items.len <= 1);
        }
    }
    try testing.expect(fail_index > 0);
}

fn modifyMonitoredItemsResult(r: services.ModifyMonitoredItemsResponse) encoding.StatusCode {
    return r.response_header.service_result;
}

fn setMonitoringModeResult(r: services.SetMonitoringModeResponse) encoding.StatusCode {
    return r.response_header.service_result;
}

const test_app: services.ApplicationDescription = .{
    .application_uri = "urn:zig-libs:opcua:test-server",
    .product_uri = "urn:zig-libs:opcua",
    .application_name = .{ .locale = "en", .text = "zig-libs opcua test server" },
    .application_type = .server,
    .gateway_server_uri = null,
    .discovery_profile_uri = null,
    .discovery_urls = null,
};

/// Anonymised: a loopback URL, never a real deployment endpoint.
const test_endpoint_url = "opc.tcp://127.0.0.1:4840/";
const test_endpoints = [_]services.EndpointDescription{noneEndpoint(test_endpoint_url, test_app)};

const test_users = [_]UserCredential{.{ .user_name = "operator", .password = "correct horse" }};

/// The user namespace/nodes every rig gets on top of `addStandardNodes`.
const test_ns_uri = "urn:zig-libs:opcua:test";

fn testAnswerMethod(
    user_context: ?*anyopaque,
    allocator: std.mem.Allocator,
    inputs: []const encoding.Variant,
    outputs: *std.ArrayList(encoding.Variant),
) std.mem.Allocator.Error!encoding.StatusCode {
    _ = user_context;
    if (inputs.len != 1) return status.bad_arguments_missing;
    const in = switch (inputs[0]) {
        .scalar => |s| switch (s) {
            .int32 => |v| v,
            else => return status.bad_invalid_argument,
        },
        else => return status.bad_invalid_argument,
    };
    try outputs.append(allocator, .{ .scalar = .{ .int32 = in * 2 } });
    return status.good;
}

/// A throwaway client/server key pair + self-signed application certificate
/// pair for the Basic256Sha256 tests. **Test material only** — generated
/// fresh in-process from a seeded deterministic PRNG, never read from disk,
/// never a real key. 1024-bit moduli keep the suite fast; the live interop
/// tests exercise real 2048-bit certificates against real third-party clients.
const TestPki = struct {
    client: security.Credentials,
    server: security.Credentials,
    prng: *std.Random.DefaultCsprng,

    /// The default validity window brackets `TestRig.start_time`
    /// (2020-01-01, the wall clock every rig injects) so the server's
    /// certificate-time check passes; the negative test narrows it to a
    /// window that does not.
    fn init(gpa: std.mem.Allocator, prng: *std.Random.DefaultCsprng, opts: struct {
        server_not_before: []const u8 = "190101000000Z",
        server_not_after: []const u8 = "300101000000Z",
        client_not_before: []const u8 = "190101000000Z",
        client_not_after: []const u8 = "300101000000Z",
    }) !TestPki {
        const random = prng.random();
        var client: security.Credentials = undefined;
        try security.Credentials.generateSelfSigned(
            gpa,
            random,
            .{
                .modulus_bits = 1024,
                .insecure_allow_key_length_outside_policy = true,
                .common_name = "zig-libs opcua test client",
                .not_before = opts.client_not_before,
                .not_after = opts.client_not_after,
                .application_uri = "urn:zig-libs:opcua:test-client",
            },
            &client,
        );
        errdefer client.deinit(gpa);
        var server_creds: security.Credentials = undefined;
        try security.Credentials.generateSelfSigned(
            gpa,
            random,
            .{
                .modulus_bits = 1024,
                .insecure_allow_key_length_outside_policy = true,
                .common_name = "zig-libs opcua test server",
                .not_before = opts.server_not_before,
                .not_after = opts.server_not_after,
                .application_uri = "urn:zig-libs:opcua:test-server",
            },
            &server_creds,
        );
        return .{ .client = client, .server = server_creds, .prng = prng };
    }

    fn deinit(pki: TestPki, gpa: std.mem.Allocator) void {
        pki.client.deinit(gpa);
        pki.server.deinit(gpa);
    }
};

/// The three-endpoint list a secured test server advertises: the None
/// endpoint plus Basic256Sha256 at Sign and at SignAndEncrypt, each with the
/// server certificate and an increasing `SecurityLevel`.
fn secureTestEndpoints(buf: *[3]services.EndpointDescription, server_certificate: []const u8) []const services.EndpointDescription {
    buf[0] = noneEndpointWithEncryptedUserTokens(test_endpoint_url, test_app, server_certificate);
    buf[1] = secureEndpoint(test_endpoint_url, test_app, .sign, server_certificate, 10);
    buf[2] = secureEndpoint(test_endpoint_url, test_app, .sign_and_encrypt, server_certificate, 20);
    return buf;
}

fn secureTestConfig(endpoints: []const services.EndpointDescription, pki: TestPki) Config {
    return .{
        .endpoints = endpoints,
        .users = &test_users,
        .security = .{ .credentials = pki.server, .insecure_allow_key_length_outside_policy = true },
    };
}

const TestRig = struct {
    gpa: std.mem.Allocator,
    store: nodestore.NodeStore,
    srv: Server,
    conn: Connection = undefined,
    prng: std.Random.DefaultPrng,
    recv_buf: []u8,
    msg_buf: []u8,
    server_out: std.Io.Writer.Allocating,
    client_out: std.Io.Writer.Allocating,
    client_reader: std.Io.Reader = undefined,
    client_conn: transport.Connection = undefined,
    channel: services.Channel = undefined,
    now_ms: i64 = 0,
    /// The fuzz driver records everything the client sends (`pump`).
    tape: ?*Tape = null,
    auth_token: [32]u8 = @splat(0),
    /// The most recent `ServerNonce` (CreateSession, then every
    /// ActivateSession) — what the next `ClientSignature` has to cover.
    server_nonce: [32]u8 = @splat(0),
    session_id: encoding.NodeId = services.null_node_id,
    /// The `RevisedSessionTimeout` of the last `createSessionTimeout`.
    revised_timeout: f64 = 0,
    /// The user variable every rig exposes (writable Int32, ns=1).
    answer_id: encoding.NodeId = undefined,
    method_id: encoding.NodeId = undefined,
    device_id: encoding.NodeId = undefined,
    /// The SecurityPolicy `armSecurity` sets up (set after `init`).
    policy: security.SecurityPolicy = .basic256sha256,

    const start_time: encoding.DateTime = 132_223_104_000_000_000;

    fn init(rig: *TestRig, gpa: std.mem.Allocator, config: Config) !void {
        rig.* = .{
            .gpa = gpa,
            .store = nodestore.NodeStore.init(gpa),
            .srv = undefined,
            .prng = std.Random.DefaultPrng.init(0x0000_5E_1234),
            .recv_buf = try gpa.alloc(u8, @max(config.limits.receive_buffer_size, 8192)),
            .msg_buf = try gpa.alloc(u8, 1 << 20),
            .server_out = std.Io.Writer.Allocating.init(gpa),
            .client_out = std.Io.Writer.Allocating.init(gpa),
        };
        try rig.store.addStandardNodes(.{ .start_time = start_time });
        const ns = try rig.store.addNamespace(test_ns_uri);
        try rig.store.refreshNamespaceArray();

        rig.device_id = .{ .numeric = .{ .namespace = ns, .id = 1000 } };
        rig.answer_id = .{ .string = .{ .namespace = ns, .id = "the.answer" } };
        rig.method_id = .{ .numeric = .{ .namespace = ns, .id = 62_541 } };
        try rig.store.addObject(.{
            .node_id = rig.device_id,
            .parent_id = nodestore.n0(nodestore.id.objects_folder),
            .browse_name = .{ .namespace_index = ns, .name = "Device" },
        });
        try rig.store.addVariable(.{
            .node_id = rig.answer_id,
            .parent_id = rig.device_id,
            .browse_name = .{ .namespace_index = ns, .name = "the.answer" },
            .value = .{ .scalar = .{ .int32 = 42 } },
            .data_type = nodestore.n0(nodestore.id.int32),
            .access_level = nodestore.access_level.read_write,
            .timestamp = start_time,
        });
        try rig.store.addMethod(.{
            .node_id = rig.method_id,
            .parent_id = rig.device_id,
            .browse_name = .{ .namespace_index = ns, .name = "Double" },
            .implementation = testAnswerMethod,
        });

        rig.srv = Server.init(gpa, &rig.store, config, rig.prng.random());
        rig.srv.wall_clock_epoch = start_time;
        rig.conn = try Connection.init(&rig.srv, rig.recv_buf, rig.msg_buf);
        rig.client_reader = .fixed(&.{});
        rig.client_conn = transport.Connection.init(&rig.client_reader, &rig.client_out.writer);
        rig.channel = .{ .conn = &rig.client_conn, .allocator = gpa };
    }

    fn deinit(rig: *TestRig) void {
        rig.conn.deinit();
        rig.srv.deinit();
        rig.store.deinit();
        rig.gpa.free(rig.recv_buf);
        rig.gpa.free(rig.msg_buf);
        rig.server_out.deinit();
        rig.client_out.deinit();
    }

    fn defaultConfig() Config {
        return .{ .endpoints = &test_endpoints, .users = &test_users };
    }

    /// Hand everything the client wrote to the server.
    fn pump(rig: *TestRig) !void {
        const bytes = rig.client_out.written();
        if (rig.tape) |t| t.record(bytes);
        try rig.conn.feed(bytes, &rig.server_out.writer, rig.now_ms);
        rig.client_out.clearRetainingCapacity();
    }

    fn tick(rig: *TestRig, now_ms: i64) !void {
        rig.now_ms = now_ms;
        try rig.conn.tick(&rig.server_out.writer, now_ms);
    }

    /// Point the client's reader at whatever the server has written so far.
    fn aimReader(rig: *TestRig) void {
        rig.client_reader = .fixed(rig.server_out.written());
        rig.client_conn.reader = &rig.client_reader;
    }

    fn clearServerOut(rig: *TestRig) void {
        rig.server_out.clearRetainingCapacity();
    }

    fn handshake(rig: *TestRig) !void {
        var body: [128]u8 = undefined;
        var bw: std.Io.Writer = .fixed(&body);
        try bw.writeInt(u32, 0, .little);
        try bw.writeInt(u32, 65536, .little);
        try bw.writeInt(u32, 65536, .little);
        try bw.writeInt(u32, 0, .little);
        try bw.writeInt(u32, 0, .little);
        try bw.writeInt(i32, @intCast(test_endpoint_url.len), .little);
        try bw.writeAll(test_endpoint_url);
        try rig.client_conn.sendChunk(.{
            .message_type = .hello,
            .chunk_type = .final,
            .message_size = 8 + @as(u32, @intCast(bw.buffered().len)),
        }, bw.buffered());
        try rig.pump();

        rig.aimReader();
        var ack_buf: [64]u8 = undefined;
        const chunk = try rig.client_conn.recvChunk(&ack_buf);
        try testing.expectEqual(transport.MessageType.acknowledge, chunk.header.message_type);
        rig.clearServerOut();
    }

    fn openChannel(rig: *TestRig) !void {
        return rig.openChannelWith(.issue, .none);
    }

    /// A SecurityPolicy#None `OpenSecureChannel` of any type/mode (the
    /// negative cases ask for what the server must refuse).
    fn openChannelWith(rig: *TestRig, request_type: services.SecurityTokenRequestType, mode: services.MessageSecurityMode) !void {
        const response = try rig.call(
            .open_secure_channel,
            services.type_id.open_secure_channel_request,
            services.OpenSecureChannelRequest,
            .{
                .request_header = rig.channel.nextRequestHeader(services.null_node_id, 10_000),
                .client_protocol_version = 0,
                .request_type = request_type,
                .security_mode = mode,
                .client_nonce = &.{},
                .requested_lifetime = 600_000,
            },
            services.encodeOpenSecureChannelRequest,
            services.OpenSecureChannelResponse,
            services.type_id.open_secure_channel_response,
            services.decodeOpenSecureChannelResponse,
            services.result_fns.open_secure_channel,
        );
        defer services.freeOpenSecureChannelResponse(rig.gpa, response);
        rig.channel.channel_id = response.security_token.channel_id;
        rig.channel.token_id = response.security_token.token_id;
    }

    fn authToken(rig: *const TestRig) encoding.NodeId {
        return .{ .byte_string = .{ .namespace = 1, .id = &rig.auth_token } };
    }

    fn header(rig: *TestRig, token: encoding.NodeId) services.RequestHeader {
        return rig.channel.nextRequestHeader(token, 10_000);
    }

    fn createSession(rig: *TestRig) !void {
        return rig.createSessionNamed("test");
    }

    fn createSessionNamed(rig: *TestRig, session_name: []const u8) !void {
        return rig.createSessionTimeout(session_name, 120_000);
    }

    /// `CreateSession` asking for `requested_timeout` ms; the revised value
    /// lands in `revised_timeout`, and the response must echo the request handle.
    fn createSessionTimeout(rig: *TestRig, session_name: []const u8, requested_timeout: f64) !void {
        const request_header = rig.header(services.null_node_id);
        const response = try rig.call(
            .message,
            services.type_id.create_session_request,
            services.CreateSessionRequest,
            .{
                .request_header = request_header,
                .client_description = .{
                    .application_uri = "urn:zig-libs:opcua:test-client",
                    .product_uri = "urn:zig-libs:opcua",
                    .application_name = .{ .locale = "en", .text = "zig-libs opcua test client" },
                    .application_type = .client,
                    .gateway_server_uri = null,
                    .discovery_profile_uri = null,
                    .discovery_urls = null,
                },
                .server_uri = null,
                .endpoint_url = test_endpoint_url,
                .session_name = session_name,
                .client_nonce = &.{},
                .client_certificate = null,
                .requested_session_timeout = requested_timeout,
                .max_response_message_size = 0,
            },
            services.encodeCreateSessionRequest,
            services.CreateSessionResponse,
            services.type_id.create_session_response,
            services.decodeCreateSessionResponse,
            services.result_fns.create_session,
        );
        defer services.freeCreateSessionResponse(rig.gpa, response);
        try testing.expectEqual(request_header.request_handle, response.response_header.request_handle);
        rig.revised_timeout = response.revised_session_timeout;
        // `freeCreateSessionResponse` leaves SessionId/AuthenticationToken to
        // the caller (the client keeps them past the response — see
        // `root.Session`), so this rig frees them itself.
        defer encoding.freeNodeId(rig.gpa, response.authentication_token);
        defer encoding.freeNodeId(rig.gpa, response.session_id);
        const token = response.authentication_token.byte_string.id.?;
        try testing.expectEqual(@as(usize, 32), token.len);
        @memcpy(&rig.auth_token, token);
        rig.session_id = response.session_id;
    }

    fn activateSession(rig: *TestRig, identity: encoding.ExtensionObject) !void {
        const response = try rig.call(
            .message,
            services.type_id.activate_session_request,
            services.ActivateSessionRequest,
            .{
                .request_header = rig.header(rig.authToken()),
                .client_signature = .{ .algorithm = null, .signature = null },
                .client_software_certificates = null,
                .locale_ids = null,
                .user_identity_token = identity,
                .user_token_signature = .{ .algorithm = null, .signature = null },
            },
            services.encodeActivateSessionRequest,
            services.ActivateSessionResponse,
            services.type_id.activate_session_response,
            services.decodeActivateSessionResponse,
            services.result_fns.activate_session,
        );
        services.freeActivateSessionResponse(rig.gpa, response);
    }

    fn anonymousToken(rig: *TestRig, buf: []u8) !encoding.ExtensionObject {
        _ = rig;
        var w: std.Io.Writer = .fixed(buf);
        var e = encoding.Encoder.init(&w);
        try services.encodeAnonymousIdentityToken(&e, .{ .policy_id = anonymous_policy_id });
        return .{
            .type_id = services.type_id.anonymous_identity_token,
            .encoding = .byte_string,
            .body = w.buffered(),
        };
    }

    /// Bring the connection all the way to an activated anonymous session.
    fn connect(rig: *TestRig) !void {
        try rig.handshake();
        try rig.openChannel();
        try rig.createSession();
        var token_buf: [128]u8 = undefined;
        try rig.activateSession(try rig.anonymousToken(&token_buf));
    }

    /// One request/response round trip through the real wire path.
    fn call(
        rig: *TestRig,
        message_type: transport.MessageType,
        request_type_id: encoding.NodeId,
        comptime Request: type,
        request: Request,
        comptime encodeFn: fn (*encoding.Encoder, Request) encoding.EncodeError!void,
        comptime Response: type,
        response_type_id: encoding.NodeId,
        comptime decodeFn: fn (*encoding.Decoder) encoding.DecodeError!Response,
        comptime resultFn: fn (Response) encoding.StatusCode,
    ) !Response {
        try rig.channel.sendService(message_type, request_type_id, Request, request, encodeFn);
        try rig.pump();
        rig.aimReader();
        // Clear on the error path too: a ServiceFault is a *response*, and
        // leaving its bytes in the pipe would desynchronise the next call.
        errdefer rig.clearServerOut();
        const response = try rig.channel.recvService(message_type, Response, response_type_id, decodeFn, resultFn);
        rig.clearServerOut();
        return response;
    }

    // ── Basic256Sha256 helpers ──────────────────────────────────────────────
    // The client side of every secure exchange below is the module's *own*
    // client (`services.Channel` with a `security.SecurityContext` — the same
    // path `root.SecureChannel`/`root.Session` drive), so a passing test means
    // the two halves agree on bytes, not just on structs.

    /// Point the rig's client half at a Basic256Sha256 channel. Must be called
    /// before `openChannelSecure`.
    fn armSecurity(rig: *TestRig, mode: services.MessageSecurityMode, client: *const security.Credentials, server_certificate: []const u8) void {
        rig.channel.security = .{
            .policy = rig.policy,
            .insecure_allow_key_length_outside_policy = true,
            .mode = mode,
            .credentials = client,
            .server_certificate = server_certificate,
            .random = rig.prng.random(),
        };
    }

    /// The client half of `OpenSecureChannel` under Basic256Sha256: a real
    /// 32-byte nonce out, the server's nonce back, P-SHA256 over the pair.
    fn openChannelSecure(
        rig: *TestRig,
        mode: services.MessageSecurityMode,
        request_type: services.SecurityTokenRequestType,
        requested_lifetime_ms: u32,
    ) !services.ChannelSecurityToken {
        var client_nonce: [32]u8 = undefined;
        rig.channel.security.?.random.?.bytes(&client_nonce);
        rig.channel.security.?.mode = mode;
        const response = try rig.call(
            .open_secure_channel,
            services.type_id.open_secure_channel_request,
            services.OpenSecureChannelRequest,
            .{
                .request_header = rig.channel.nextRequestHeader(services.null_node_id, 10_000),
                .client_protocol_version = 0,
                .request_type = request_type,
                .security_mode = mode,
                .client_nonce = &client_nonce,
                .requested_lifetime = requested_lifetime_ms,
            },
            services.encodeOpenSecureChannelRequest,
            services.OpenSecureChannelResponse,
            services.type_id.open_secure_channel_response,
            services.decodeOpenSecureChannelResponse,
            services.result_fns.open_secure_channel,
        );
        defer services.freeOpenSecureChannelResponse(rig.gpa, response);
        const server_nonce = response.server_nonce orelse return error.TestExpectedServerNonce;
        try testing.expectEqual(@as(usize, 32), server_nonce.len);
        rig.channel.channel_id = response.security_token.channel_id;
        rig.channel.token_id = response.security_token.token_id;
        rig.channel.security.?.keys = security.deriveKeys(&client_nonce, server_nonce, rig.channel.security.?.policy);
        return response.security_token;
    }

    /// Send a Basic256Sha256 `OpenSecureChannel` and pump it into the server
    /// *without* trying to read a response — for the negative cases whose
    /// answer is a transport `ERR` rather than an OPN response (`rig.call`
    /// drains the output buffer on the way out, which would eat the `ERR`).
    fn sendOpenSecure(
        rig: *TestRig,
        mode: services.MessageSecurityMode,
        request_type: services.SecurityTokenRequestType,
        client_nonce: []const u8,
    ) !void {
        rig.channel.security.?.mode = mode;
        rig.channel.sendService(
            .open_secure_channel,
            services.type_id.open_secure_channel_request,
            services.OpenSecureChannelRequest,
            .{
                .request_header = rig.channel.nextRequestHeader(services.null_node_id, 10_000),
                .client_protocol_version = 0,
                .request_type = request_type,
                .security_mode = mode,
                .client_nonce = client_nonce,
                .requested_lifetime = 600_000,
            },
            services.encodeOpenSecureChannelRequest,
        ) catch unreachable;
        try rig.pump();
    }

    /// `CreateSession` carrying the client certificate + nonce, checking the
    /// `ServerSignature` over clientCertificate ‖ clientNonce on the way back.
    fn createSessionSecure(rig: *TestRig, client: security.Credentials, server_certificate: []const u8) !void {
        var client_nonce: [32]u8 = undefined;
        rig.channel.security.?.random.?.bytes(&client_nonce);
        const response = try rig.call(
            .message,
            services.type_id.create_session_request,
            services.CreateSessionRequest,
            .{
                .request_header = rig.header(services.null_node_id),
                .client_description = .{
                    .application_uri = "urn:zig-libs:opcua:test-client",
                    .product_uri = "urn:zig-libs:opcua",
                    .application_name = .{ .locale = "en", .text = "zig-libs opcua test client" },
                    .application_type = .client,
                    .gateway_server_uri = null,
                    .discovery_profile_uri = null,
                    .discovery_urls = null,
                },
                .server_uri = null,
                .endpoint_url = test_endpoint_url,
                .session_name = "secure-test",
                .client_nonce = &client_nonce,
                .client_certificate = client.certificate_der,
                .requested_session_timeout = 120_000,
                .max_response_message_size = 0,
            },
            services.encodeCreateSessionRequest,
            services.CreateSessionResponse,
            services.type_id.create_session_response,
            services.decodeCreateSessionResponse,
            services.result_fns.create_session,
        );
        defer services.freeCreateSessionResponse(rig.gpa, response);
        defer encoding.freeNodeId(rig.gpa, response.authentication_token);
        defer encoding.freeNodeId(rig.gpa, response.session_id);

        // The server must publish its certificate and prove it holds the key.
        try testing.expectEqualSlices(u8, server_certificate, response.server_certificate.?);
        try testing.expectEqualStrings(rig.policy.asymmetricSignatureAlgorithm(), response.server_signature.algorithm.?);
        const signed = try rig.gpa.alloc(u8, client.certificate_der.len + client_nonce.len);
        defer rig.gpa.free(signed);
        @memcpy(signed[0..client.certificate_der.len], client.certificate_der);
        @memcpy(signed[client.certificate_der.len..], &client_nonce);
        try security.asymmetricVerify(rig.policy, signed, response.server_signature.signature.?, try security.certificatePublicKey(server_certificate));

        const token = response.authentication_token.byte_string.id.?;
        @memcpy(&rig.auth_token, token);
        rig.session_id = response.session_id;
        @memcpy(&rig.server_nonce, response.server_nonce.?);
    }

    /// The `ClientSignature` over serverCertificate ‖ serverNonce that
    /// `ActivateSession` needs. `nonce` is normally `rig.server_nonce`;
    /// passing a different one is how the negative tests forge it.
    fn clientSignature(rig: *TestRig, client: security.Credentials, server_certificate: []const u8, nonce: []const u8, buf: *[]u8) !services.SignatureData {
        const signed = try rig.gpa.alloc(u8, server_certificate.len + nonce.len);
        defer rig.gpa.free(signed);
        @memcpy(signed[0..server_certificate.len], server_certificate);
        @memcpy(signed[server_certificate.len..], nonce);
        buf.* = try security.asymmetricSign(rig.gpa, rig.policy, signed, &client.private_key, rig.prng.random());
        return .{ .algorithm = rig.policy.asymmetricSignatureAlgorithm(), .signature = buf.* };
    }

    fn activateSessionSecure(rig: *TestRig, signature: services.SignatureData, identity: encoding.ExtensionObject) !void {
        const response = try rig.call(
            .message,
            services.type_id.activate_session_request,
            services.ActivateSessionRequest,
            .{
                .request_header = rig.header(rig.authToken()),
                .client_signature = signature,
                .client_software_certificates = null,
                .locale_ids = null,
                .user_identity_token = identity,
                .user_token_signature = .{ .algorithm = null, .signature = null },
            },
            services.encodeActivateSessionRequest,
            services.ActivateSessionResponse,
            services.type_id.activate_session_response,
            services.decodeActivateSessionResponse,
            services.result_fns.activate_session,
        );
        defer services.freeActivateSessionResponse(rig.gpa, response);
        if (response.server_nonce) |n| {
            if (n.len == 32) @memcpy(&rig.server_nonce, n);
        }
    }

    /// HEL → secure OPN → CreateSession → ActivateSession(anonymous).
    fn connectSecure(rig: *TestRig, mode: services.MessageSecurityMode, pki: *const TestPki) !void {
        try rig.handshake();
        rig.armSecurity(mode, &pki.client, pki.server.certificate_der);
        _ = try rig.openChannelSecure(mode, .issue, 600_000);
        try rig.createSessionSecure(pki.client, pki.server.certificate_der);
        var sig_buf: []u8 = &.{};
        const sig = try rig.clientSignature(pki.client, pki.server.certificate_der, &rig.server_nonce, &sig_buf);
        defer rig.gpa.free(sig_buf);
        var token_buf: [128]u8 = undefined;
        try rig.activateSessionSecure(sig, try rig.anonymousToken(&token_buf));
    }

    /// The `ERR` message (§7.1.4) the server wrote, if any.
    fn expectTransportError(rig: *TestRig, expected: encoding.StatusCode) !void {
        rig.aimReader();
        var buf: [512]u8 = undefined;
        const chunk = try rig.client_conn.recvChunk(&buf);
        try testing.expectEqual(transport.MessageType.error_msg, chunk.header.message_type);
        var r: std.Io.Reader = .fixed(chunk.body);
        try testing.expectEqual(expected, try r.takeInt(u32, .little));
        try testing.expect(rig.conn.isClosed());
        rig.clearServerOut();
    }
};

test "handshake: HEL/ACK negotiates the minimum of both sides' limits" {
    var rig: TestRig = undefined;
    var config = TestRig.defaultConfig();
    config.limits = .{ .receive_buffer_size = 65536, .send_buffer_size = 65536, .max_message_size = 1 << 20, .max_chunk_count = 16 };
    try rig.init(testing.allocator, config);
    defer rig.deinit();

    var body: [128]u8 = undefined;
    var bw: std.Io.Writer = .fixed(&body);
    try bw.writeInt(u32, 0, .little);
    try bw.writeInt(u32, 16384, .little); // client receive buffer
    try bw.writeInt(u32, 32768, .little); // client send buffer
    try bw.writeInt(u32, 2 << 20, .little); // client max message size
    try bw.writeInt(u32, 0, .little); // client max chunk count: no limit
    try bw.writeInt(i32, @intCast(test_endpoint_url.len), .little);
    try bw.writeAll(test_endpoint_url);
    try rig.client_conn.sendChunk(.{
        .message_type = .hello,
        .chunk_type = .final,
        .message_size = 8 + @as(u32, @intCast(bw.buffered().len)),
    }, bw.buffered());
    try rig.pump();

    rig.aimReader();
    var ack_buf: [64]u8 = undefined;
    const chunk = try rig.client_conn.recvChunk(&ack_buf);
    try testing.expectEqual(transport.MessageType.acknowledge, chunk.header.message_type);
    var r: std.Io.Reader = .fixed(chunk.body);
    try testing.expectEqual(@as(u32, 0), try r.takeInt(u32, .little)); // protocol version
    try testing.expectEqual(@as(u32, 32768), try r.takeInt(u32, .little)); // we receive <= their send
    try testing.expectEqual(@as(u32, 16384), try r.takeInt(u32, .little)); // we send <= their receive
    try testing.expectEqual(@as(u32, 1 << 20), try r.takeInt(u32, .little)); // min of both
    try testing.expectEqual(@as(u32, 16), try r.takeInt(u32, .little)); // theirs is "no limit"
    try testing.expectEqualStrings(test_endpoint_url, rig.conn.endpointUrl());
}

test "handshake: a Hello below the 8192-byte minimum is refused with ERR" {
    var rig: TestRig = undefined;
    try rig.init(testing.allocator, TestRig.defaultConfig());
    defer rig.deinit();

    var body: [64]u8 = undefined;
    var bw: std.Io.Writer = .fixed(&body);
    try bw.writeInt(u32, 0, .little);
    try bw.writeInt(u32, 1024, .little);
    try bw.writeInt(u32, 1024, .little);
    try bw.writeInt(u32, 0, .little);
    try bw.writeInt(u32, 0, .little);
    try bw.writeInt(i32, -1, .little);
    try rig.client_conn.sendChunk(.{
        .message_type = .hello,
        .chunk_type = .final,
        .message_size = 8 + @as(u32, @intCast(bw.buffered().len)),
    }, bw.buffered());
    try rig.pump();
    try rig.expectTransportError(status.bad_tcp_not_enough_resources);
}

test "handshake: an unsupported protocol version and a non-Hello first message are both refused" {
    {
        var rig: TestRig = undefined;
        try rig.init(testing.allocator, TestRig.defaultConfig());
        defer rig.deinit();
        var body: [64]u8 = undefined;
        var bw: std.Io.Writer = .fixed(&body);
        try bw.writeInt(u32, 7, .little); // no such protocol version
        try bw.writeInt(u32, 65536, .little);
        try bw.writeInt(u32, 65536, .little);
        try bw.writeInt(u32, 0, .little);
        try bw.writeInt(u32, 0, .little);
        try bw.writeInt(i32, -1, .little);
        try rig.client_conn.sendChunk(.{ .message_type = .hello, .chunk_type = .final, .message_size = 8 + @as(u32, @intCast(bw.buffered().len)) }, bw.buffered());
        try rig.pump();
        try rig.expectTransportError(status.bad_protocol_version_unsupported);
    }
    {
        var rig: TestRig = undefined;
        try rig.init(testing.allocator, TestRig.defaultConfig());
        defer rig.deinit();
        try rig.client_conn.sendChunk(.{ .message_type = .message, .chunk_type = .final, .message_size = 8 }, "");
        try rig.pump();
        try rig.expectTransportError(status.bad_tcp_message_type_invalid);
    }
}

test "session: OPN -> GetEndpoints -> CreateSession -> ActivateSession (anonymous)" {
    var rig: TestRig = undefined;
    try rig.init(testing.allocator, TestRig.defaultConfig());
    defer rig.deinit();
    try rig.handshake();
    try rig.openChannel();
    try testing.expect(rig.channel.channel_id != 0);

    // GetEndpoints is session-less: it works before CreateSession.
    const endpoints = try rig.call(
        .message,
        services.type_id.get_endpoints_request,
        services.GetEndpointsRequest,
        .{
            .request_header = rig.header(services.null_node_id),
            .endpoint_url = test_endpoint_url,
            .locale_ids = null,
            .profile_uris = null,
        },
        services.encodeGetEndpointsRequest,
        services.GetEndpointsResponse,
        services.type_id.get_endpoints_response,
        services.decodeGetEndpointsResponse,
        services.result_fns.get_endpoints,
    );
    defer services.freeGetEndpointsResponse(rig.gpa, endpoints);
    try testing.expectEqual(@as(usize, 1), endpoints.endpoints.?.len);
    const ep = endpoints.endpoints.?[0];
    try testing.expectEqualStrings(test_endpoint_url, ep.endpoint_url.?);
    try testing.expectEqual(services.MessageSecurityMode.none, ep.security_mode);
    try testing.expectEqualStrings(services.security_policy_none_uri, ep.security_policy_uri.?);
    try testing.expectEqual(@as(usize, 2), ep.user_identity_tokens.?.len);
    try testing.expectEqual(services.UserTokenType.anonymous, ep.user_identity_tokens.?[0].token_type);
    try testing.expectEqual(services.UserTokenType.user_name, ep.user_identity_tokens.?[1].token_type);

    const servers = try rig.call(
        .message,
        services.type_id.find_servers_request,
        services.FindServersRequest,
        .{ .request_header = rig.header(services.null_node_id), .endpoint_url = test_endpoint_url, .locale_ids = null, .server_uris = null },
        services.encodeFindServersRequest,
        services.FindServersResponse,
        services.type_id.find_servers_response,
        services.decodeFindServersResponse,
        services.result_fns.find_servers,
    );
    defer services.freeFindServersResponse(rig.gpa, servers);
    try testing.expectEqual(@as(usize, 1), servers.servers.?.len);
    try testing.expectEqualStrings("urn:zig-libs:opcua:server", servers.servers.?[0].application_uri.?);

    try rig.createSession();
    try testing.expectEqual(@as(usize, 1), rig.srv.sessionCount());

    // A service call before ActivateSession is BadSessionNotActivated.
    const nodes = [_]services.ReadValueId{.{
        .node_id = nodestore.n0(nodestore.id.server_status_current_time),
        .attribute_id = services.attribute_id.value,
        .index_range = null,
        .data_encoding = .{ .namespace_index = 0, .name = null },
    }};
    try testing.expectError(error.ServiceFault, rig.call(
        .message,
        services.type_id.read_request,
        services.ReadRequest,
        .{ .request_header = rig.header(rig.authToken()), .max_age = 0, .timestamps_to_return = .both, .nodes_to_read = &nodes },
        services.encodeReadRequest,
        services.ReadResponse,
        services.type_id.read_response,
        services.decodeReadResponse,
        services.result_fns.read,
    ));
    try testing.expectEqual(status.bad_session_not_activated, rig.channel.last_service_result);

    var token_buf: [128]u8 = undefined;
    try rig.activateSession(try rig.anonymousToken(&token_buf));

    // ...and it works afterwards.
    const read = try rig.call(
        .message,
        services.type_id.read_request,
        services.ReadRequest,
        .{ .request_header = rig.header(rig.authToken()), .max_age = 0, .timestamps_to_return = .both, .nodes_to_read = &nodes },
        services.encodeReadRequest,
        services.ReadResponse,
        services.type_id.read_response,
        services.decodeReadResponse,
        services.result_fns.read,
    );
    defer services.freeReadResponse(rig.gpa, read);
    try testing.expectEqual(TestRig.start_time, read.results.?[0].value.?.scalar.date_time);
}

test "session: an unknown authentication token is BadSessionIdInvalid, and a username token is checked" {
    var rig: TestRig = undefined;
    try rig.init(testing.allocator, TestRig.defaultConfig());
    defer rig.deinit();
    try rig.handshake();
    try rig.openChannel();
    try rig.createSession();

    // A guessed token names no session.
    const bogus: encoding.NodeId = .{ .byte_string = .{ .namespace = 1, .id = &@as([32]u8, @splat(0xAB)) } };
    try testing.expectError(error.ServiceFault, rig.call(
        .message,
        services.type_id.close_session_request,
        services.CloseSessionRequest,
        .{ .request_header = rig.header(bogus), .delete_subscriptions = true },
        services.encodeCloseSessionRequest,
        services.CloseSessionResponse,
        services.type_id.close_session_response,
        services.decodeCloseSessionResponse,
        services.result_fns.close_session,
    ));
    try testing.expectEqual(status.bad_session_id_invalid, rig.channel.last_service_result);

    // A wrong password is rejected...
    var buf: [256]u8 = undefined;
    var w: std.Io.Writer = .fixed(&buf);
    var e = encoding.Encoder.init(&w);
    try services.encodeUserNameIdentityToken(&e, .{
        .policy_id = user_name_policy_id,
        .user_name = "operator",
        .password = "wrong",
        .encryption_algorithm = null,
    });
    const bad_token: encoding.ExtensionObject = .{
        .type_id = services.type_id.user_name_identity_token,
        .encoding = .byte_string,
        .body = w.buffered(),
    };
    try testing.expectError(error.ServiceFault, rig.activateSession(bad_token));
    try testing.expectEqual(status.bad_user_access_denied, rig.channel.last_service_result);

    // ...and the right one is accepted.
    var buf2: [256]u8 = undefined;
    var w2: std.Io.Writer = .fixed(&buf2);
    var e2 = encoding.Encoder.init(&w2);
    try services.encodeUserNameIdentityToken(&e2, .{
        .policy_id = user_name_policy_id,
        .user_name = "operator",
        .password = "correct horse",
        .encryption_algorithm = null,
    });
    try rig.activateSession(.{
        .type_id = services.type_id.user_name_identity_token,
        .encoding = .byte_string,
        .body = w2.buffered(),
    });
}

test "read/write: Good, BadNodeIdUnknown, BadAttributeIdInvalid, BadNotWritable" {
    var rig: TestRig = undefined;
    try rig.init(testing.allocator, TestRig.defaultConfig());
    defer rig.deinit();
    try rig.connect();

    const writes = [_]services.WriteValue{
        .{ .node_id = rig.answer_id, .attribute_id = services.attribute_id.value, .index_range = null, .value = .{ .value = .{ .scalar = .{ .int32 = 43 } } } },
        .{ .node_id = nodestore.n0(999_999), .attribute_id = services.attribute_id.value, .index_range = null, .value = .{ .value = .{ .scalar = .{ .int32 = 1 } } } },
        .{ .node_id = rig.answer_id, .attribute_id = 99, .index_range = null, .value = .{ .value = .{ .scalar = .{ .int32 = 1 } } } },
        .{ .node_id = nodestore.n0(nodestore.id.server_status_current_time), .attribute_id = services.attribute_id.value, .index_range = null, .value = .{ .value = .{ .scalar = .{ .date_time = 1 } } } },
        .{ .node_id = rig.answer_id, .attribute_id = services.attribute_id.value, .index_range = null, .value = .{ .value = .{ .scalar = .{ .string = "not an int32" } } } },
    };
    const write_response = try rig.call(
        .message,
        services.type_id.write_request,
        services.WriteRequest,
        .{ .request_header = rig.header(rig.authToken()), .nodes_to_write = &writes },
        services.encodeWriteRequest,
        services.WriteResponse,
        services.type_id.write_response,
        services.decodeWriteResponse,
        services.result_fns.write,
    );
    defer services.freeWriteResponse(rig.gpa, write_response);
    const results = write_response.results.?;
    try testing.expectEqual(@as(usize, 5), results.len);
    try testing.expectEqual(status.good, results[0]);
    try testing.expectEqual(status.bad_node_id_unknown, results[1]);
    try testing.expectEqual(status.bad_attribute_id_invalid, results[2]);
    try testing.expectEqual(status.bad_not_writable, results[3]);
    try testing.expectEqual(status.bad_type_mismatch, results[4]);

    // The Good write is visible on read-back, with both timestamps.
    const reads = [_]services.ReadValueId{
        .{ .node_id = rig.answer_id, .attribute_id = services.attribute_id.value, .index_range = null, .data_encoding = .{ .namespace_index = 0, .name = null } },
        .{ .node_id = rig.answer_id, .attribute_id = services.attribute_id.browse_name, .index_range = null, .data_encoding = .{ .namespace_index = 0, .name = null } },
        .{ .node_id = nodestore.n0(999_999), .attribute_id = services.attribute_id.value, .index_range = null, .data_encoding = .{ .namespace_index = 0, .name = null } },
    };
    const read_response = try rig.call(
        .message,
        services.type_id.read_request,
        services.ReadRequest,
        .{ .request_header = rig.header(rig.authToken()), .max_age = 0, .timestamps_to_return = .both, .nodes_to_read = &reads },
        services.encodeReadRequest,
        services.ReadResponse,
        services.type_id.read_response,
        services.decodeReadResponse,
        services.result_fns.read,
    );
    defer services.freeReadResponse(rig.gpa, read_response);
    try testing.expectEqual(@as(i32, 43), read_response.results.?[0].value.?.scalar.int32);
    try testing.expect(read_response.results.?[0].source_timestamp != null);
    try testing.expect(read_response.results.?[0].server_timestamp != null);
    try testing.expectEqualStrings("the.answer", read_response.results.?[1].value.?.scalar.qualified_name.name.?);
    try testing.expectEqual(status.bad_node_id_unknown, read_response.results.?[2].status.?);
}

test "browse: RootFolder -> Objects -> Device -> the.answer, with type definitions" {
    var rig: TestRig = undefined;
    try rig.init(testing.allocator, TestRig.defaultConfig());
    defer rig.deinit();
    try rig.connect();

    // This is the acceptance criterion: a client can walk the standard
    // namespace from i=84 all the way down to a user variable.
    var current = nodestore.n0(nodestore.id.root_folder);
    const path = [_][]const u8{ "Objects", "Device", "the.answer" };
    for (path) |want| {
        const descriptions = [_]services.BrowseDescription{.{
            .node_id = current,
            .browse_direction = .forward,
            .reference_type_id = nodestore.n0(nodestore.id.hierarchical_references),
            .include_subtypes = true,
            .node_class_mask = 0,
            .result_mask = nodestore.result_mask.all,
        }};
        const response = try rig.call(
            .message,
            services.type_id.browse_request,
            services.BrowseRequest,
            .{
                .request_header = rig.header(rig.authToken()),
                .view = services.no_view,
                .requested_max_references_per_node = 0,
                .nodes_to_browse = &descriptions,
            },
            services.encodeBrowseRequest,
            services.BrowseResponse,
            services.type_id.browse_response,
            services.decodeBrowseResponse,
            services.result_fns.browse,
        );
        defer services.freeBrowseResponse(rig.gpa, response);
        try testing.expectEqual(status.good, response.results.?[0].status_code);
        var found: ?encoding.NodeId = null;
        for (response.results.?[0].references orelse &.{}) |ref| {
            if (ref.browse_name.name) |name| {
                if (std.mem.eql(u8, name, want)) {
                    found = ref.node_id.node_id;
                    // Every reference carries its type definition + class.
                    try testing.expect(ref.is_forward);
                    try testing.expect(ref.display_name.text != null);
                }
            }
        }
        if (found == null) {
            std.debug.print("\nbrowse: '{s}' not found\n", .{want});
            return error.TestUnexpectedResult;
        }
        current = try nodestore.dupNodeId(rig.gpa, found.?);
        defer encoding.freeNodeId(rig.gpa, current);
    }

    // Inverse browse from the Device object finds its parent folder.
    const inverse = [_]services.BrowseDescription{.{
        .node_id = rig.device_id,
        .browse_direction = .inverse,
        .reference_type_id = nodestore.n0(nodestore.id.organizes),
        .include_subtypes = false,
        .node_class_mask = 0,
        .result_mask = nodestore.result_mask.all,
    }};
    const response = try rig.call(
        .message,
        services.type_id.browse_request,
        services.BrowseRequest,
        .{ .request_header = rig.header(rig.authToken()), .view = services.no_view, .requested_max_references_per_node = 0, .nodes_to_browse = &inverse },
        services.encodeBrowseRequest,
        services.BrowseResponse,
        services.type_id.browse_response,
        services.decodeBrowseResponse,
        services.result_fns.browse,
    );
    defer services.freeBrowseResponse(rig.gpa, response);
    const refs = response.results.?[0].references.?;
    try testing.expectEqual(@as(usize, 1), refs.len);
    try testing.expect(!refs[0].is_forward);
    try testing.expectEqualStrings("Objects", refs[0].browse_name.name.?);
}

test "browse: a View id, an unknown node and a bogus reference type are per-operation failures" {
    var rig: TestRig = undefined;
    try rig.init(testing.allocator, TestRig.defaultConfig());
    defer rig.deinit();
    try rig.connect();

    const descriptions = [_]services.BrowseDescription{
        .{ .node_id = nodestore.n0(999_999), .browse_direction = .forward, .reference_type_id = services.null_node_id, .include_subtypes = true, .node_class_mask = 0, .result_mask = 0x3f },
        .{ .node_id = nodestore.n0(nodestore.id.root_folder), .browse_direction = .forward, .reference_type_id = nodestore.n0(999_999), .include_subtypes = true, .node_class_mask = 0, .result_mask = 0x3f },
        .{ .node_id = nodestore.n0(nodestore.id.root_folder), .browse_direction = .invalid, .reference_type_id = services.null_node_id, .include_subtypes = true, .node_class_mask = 0, .result_mask = 0x3f },
    };
    const response = try rig.call(
        .message,
        services.type_id.browse_request,
        services.BrowseRequest,
        .{ .request_header = rig.header(rig.authToken()), .view = services.no_view, .requested_max_references_per_node = 0, .nodes_to_browse = &descriptions },
        services.encodeBrowseRequest,
        services.BrowseResponse,
        services.type_id.browse_response,
        services.decodeBrowseResponse,
        services.result_fns.browse,
    );
    defer services.freeBrowseResponse(rig.gpa, response);
    try testing.expectEqual(status.bad_node_id_unknown, response.results.?[0].status_code);
    try testing.expectEqual(status.bad_reference_type_id_invalid, response.results.?[1].status_code);
    try testing.expectEqual(status.bad_browse_direction_invalid, response.results.?[2].status_code);

    // A non-null View id faults the whole service (there are no View nodes).
    try testing.expectError(error.ServiceFault, rig.call(
        .message,
        services.type_id.browse_request,
        services.BrowseRequest,
        .{
            .request_header = rig.header(rig.authToken()),
            .view = .{ .view_id = nodestore.n0(nodestore.id.views_folder), .timestamp = 0, .view_version = 0 },
            .requested_max_references_per_node = 0,
            .nodes_to_browse = &descriptions,
        },
        services.encodeBrowseRequest,
        services.BrowseResponse,
        services.type_id.browse_response,
        services.decodeBrowseResponse,
        services.result_fns.browse,
    ));
    try testing.expectEqual(status.bad_view_id_unknown, rig.channel.last_service_result);
}

test "browse: continuation points page, release, and never cross sessions" {
    var rig: TestRig = undefined;
    try rig.init(testing.allocator, TestRig.defaultConfig());
    defer rig.deinit();
    try rig.connect();

    const descriptions = [_]services.BrowseDescription{.{
        .node_id = nodestore.n0(nodestore.id.root_folder),
        .browse_direction = .both,
        .reference_type_id = services.null_node_id,
        .include_subtypes = true,
        .node_class_mask = 0,
        .result_mask = nodestore.result_mask.all,
    }};
    const first = try rig.call(
        .message,
        services.type_id.browse_request,
        services.BrowseRequest,
        .{ .request_header = rig.header(rig.authToken()), .view = services.no_view, .requested_max_references_per_node = 1, .nodes_to_browse = &descriptions },
        services.encodeBrowseRequest,
        services.BrowseResponse,
        services.type_id.browse_response,
        services.decodeBrowseResponse,
        services.result_fns.browse,
    );
    defer services.freeBrowseResponse(rig.gpa, first);
    try testing.expectEqual(@as(usize, 1), first.results.?[0].references.?.len);
    const point = first.results.?[0].continuation_point.?;
    try testing.expectEqual(@as(usize, 4), point.len);

    // A continuation point that was never issued is rejected — as is one
    // handed to a *different* session (modeled here by a made-up handle,
    // since handles are unique server-wide and looked up per session).
    const bogus_points = [_]?[]const u8{&[_]u8{ 0xDE, 0xAD, 0xBE, 0xEF }};
    const bogus = try rig.call(
        .message,
        services.type_id.browse_next_request,
        services.BrowseNextRequest,
        .{ .request_header = rig.header(rig.authToken()), .release_continuation_points = false, .continuation_points = &bogus_points },
        services.encodeBrowseNextRequest,
        services.BrowseNextResponse,
        services.type_id.browse_next_response,
        services.decodeBrowseNextResponse,
        services.result_fns.browse_next,
    );
    defer services.freeBrowseNextResponse(rig.gpa, bogus);
    try testing.expectEqual(status.bad_continuation_point_invalid, bogus.results.?[0].status_code);

    // Paging with the real one continues where the first page stopped.
    const points = [_]?[]const u8{point};
    const second = try rig.call(
        .message,
        services.type_id.browse_next_request,
        services.BrowseNextRequest,
        .{ .request_header = rig.header(rig.authToken()), .release_continuation_points = false, .continuation_points = &points },
        services.encodeBrowseNextRequest,
        services.BrowseNextResponse,
        services.type_id.browse_next_response,
        services.decodeBrowseNextResponse,
        services.result_fns.browse_next,
    );
    defer services.freeBrowseNextResponse(rig.gpa, second);
    try testing.expectEqual(status.good, second.results.?[0].status_code);
    try testing.expectEqual(@as(usize, 1), second.results.?[0].references.?.len);
    try testing.expect(!services.nodeIdEql(
        first.results.?[0].references.?[0].node_id.node_id,
        second.results.?[0].references.?[0].node_id.node_id,
    ));

    // Releasing the (new) point frees the cursor without returning more.
    const release_points = [_]?[]const u8{second.results.?[0].continuation_point.?};
    const released = try rig.call(
        .message,
        services.type_id.browse_next_request,
        services.BrowseNextRequest,
        .{ .request_header = rig.header(rig.authToken()), .release_continuation_points = true, .continuation_points = &release_points },
        services.encodeBrowseNextRequest,
        services.BrowseNextResponse,
        services.type_id.browse_next_response,
        services.decodeBrowseNextResponse,
        services.result_fns.browse_next,
    );
    defer services.freeBrowseNextResponse(rig.gpa, released);
    try testing.expectEqual(status.good, released.results.?[0].status_code);
    try testing.expectEqual(@as(?[]const services.ReferenceDescription, null), released.results.?[0].references);
}

test "translateBrowsePathsToNodeIds resolves Objects/Device/the.answer" {
    var rig: TestRig = undefined;
    try rig.init(testing.allocator, TestRig.defaultConfig());
    defer rig.deinit();
    try rig.connect();

    const elements = [_]services.RelativePathElement{
        .{ .reference_type_id = nodestore.n0(nodestore.id.organizes), .is_inverse = false, .include_subtypes = true, .target_name = .{ .namespace_index = 0, .name = "Objects" } },
        .{ .reference_type_id = nodestore.n0(nodestore.id.organizes), .is_inverse = false, .include_subtypes = true, .target_name = .{ .namespace_index = 1, .name = "Device" } },
        .{ .reference_type_id = nodestore.n0(nodestore.id.has_component), .is_inverse = false, .include_subtypes = true, .target_name = .{ .namespace_index = 1, .name = "the.answer" } },
    };
    const missing = [_]services.RelativePathElement{
        .{ .reference_type_id = nodestore.n0(nodestore.id.organizes), .is_inverse = false, .include_subtypes = true, .target_name = .{ .namespace_index = 0, .name = "NoSuchChild" } },
    };
    const paths = [_]services.BrowsePath{
        .{ .starting_node = nodestore.n0(nodestore.id.root_folder), .relative_path = .{ .elements = &elements } },
        .{ .starting_node = nodestore.n0(nodestore.id.root_folder), .relative_path = .{ .elements = &missing } },
    };
    const response = try rig.call(
        .message,
        services.type_id.translate_browse_paths_to_node_ids_request,
        services.TranslateBrowsePathsToNodeIdsRequest,
        .{ .request_header = rig.header(rig.authToken()), .browse_paths = &paths },
        services.encodeTranslateBrowsePathsToNodeIdsRequest,
        services.TranslateBrowsePathsToNodeIdsResponse,
        services.type_id.translate_browse_paths_to_node_ids_response,
        services.decodeTranslateBrowsePathsToNodeIdsResponse,
        services.result_fns.translate_browse_paths_to_node_ids,
    );
    defer services.freeTranslateBrowsePathsToNodeIdsResponse(rig.gpa, response);
    try testing.expectEqual(status.good, response.results.?[0].status_code);
    try testing.expect(services.nodeIdEql(rig.answer_id, response.results.?[0].targets.?[0].target_id.node_id));
    try testing.expectEqual(@as(u32, std.math.maxInt(u32)), response.results.?[0].targets.?[0].remaining_path_index);
    try testing.expectEqual(status.bad_no_match, response.results.?[1].status_code);
}

test "call: a method doubles its input; wrong object, wrong node and a non-method all fail" {
    var rig: TestRig = undefined;
    try rig.init(testing.allocator, TestRig.defaultConfig());
    defer rig.deinit();
    try rig.connect();

    const inputs = [_]encoding.Variant{.{ .scalar = .{ .int32 = 21 } }};
    const calls = [_]services.CallMethodRequest{
        .{ .object_id = rig.device_id, .method_id = rig.method_id, .input_arguments = &inputs },
        // Right method, wrong object: the method is not its component.
        .{ .object_id = nodestore.n0(nodestore.id.objects_folder), .method_id = rig.method_id, .input_arguments = &inputs },
        .{ .object_id = rig.device_id, .method_id = nodestore.n0(999_999), .input_arguments = &inputs },
        // A Variable is not a Method.
        .{ .object_id = rig.device_id, .method_id = rig.answer_id, .input_arguments = &inputs },
        // Wrong argument type.
        .{ .object_id = rig.device_id, .method_id = rig.method_id, .input_arguments = null },
    };
    const response = try rig.call(
        .message,
        services.type_id.call_request,
        services.CallRequest,
        .{ .request_header = rig.header(rig.authToken()), .methods_to_call = &calls },
        services.encodeCallRequest,
        services.CallResponse,
        services.type_id.call_response,
        services.decodeCallResponse,
        services.result_fns.call,
    );
    defer services.freeCallResponse(rig.gpa, response);
    try testing.expectEqual(status.good, response.results.?[0].status_code);
    try testing.expectEqual(@as(i32, 42), response.results.?[0].output_arguments.?[0].scalar.int32);
    try testing.expectEqual(status.bad_method_invalid, response.results.?[1].status_code);
    try testing.expectEqual(status.bad_method_invalid, response.results.?[2].status_code);
    try testing.expectEqual(status.bad_method_invalid, response.results.?[3].status_code);
    try testing.expectEqual(status.bad_arguments_missing, response.results.?[4].status_code);
}

// ── subscriptions ───────────────────────────────────────────────────────────

fn createSubscription(rig: *TestRig, interval_ms: f64, keep_alive: u32) !services.CreateSubscriptionResponse {
    return rig.call(
        .message,
        services.type_id.create_subscription_request,
        services.CreateSubscriptionRequest,
        .{
            .request_header = rig.header(rig.authToken()),
            .requested_publishing_interval = interval_ms,
            .requested_lifetime_count = 100,
            .requested_max_keep_alive_count = keep_alive,
            .max_notifications_per_publish = 0,
            .publishing_enabled = true,
            .priority = 0,
        },
        services.encodeCreateSubscriptionRequest,
        services.CreateSubscriptionResponse,
        services.type_id.create_subscription_response,
        services.decodeCreateSubscriptionResponse,
        services.result_fns.create_subscription,
    );
}

/// Like `rigCreateMonitoredItem`, but with a caller-chosen `SamplingInterval`
/// so a hostile value can be driven down the real wire path.
fn rigCreateMonitoredItemSampling(rig: *TestRig, subscription_id: u32, node_id: encoding.NodeId, client_handle: u32, sampling: f64) !services.CreateMonitoredItemsResponse {
    const items = [_]services.MonitoredItemCreateRequest{.{
        .item_to_monitor = .{
            .node_id = node_id,
            .attribute_id = services.attribute_id.value,
            .index_range = null,
            .data_encoding = .{ .namespace_index = 0, .name = null },
        },
        .monitoring_mode = .reporting,
        .requested_parameters = .{
            .client_handle = client_handle,
            .sampling_interval = sampling,
            .filter = services.no_filter,
            .queue_size = 10,
            .discard_oldest = true,
        },
    }};
    return rig.call(
        .message,
        services.type_id.create_monitored_items_request,
        services.CreateMonitoredItemsRequest,
        .{
            .request_header = rig.header(rig.authToken()),
            .subscription_id = subscription_id,
            .timestamps_to_return = .both,
            .items_to_create = &items,
        },
        services.encodeCreateMonitoredItemsRequest,
        services.CreateMonitoredItemsResponse,
        services.type_id.create_monitored_items_response,
        services.decodeCreateMonitoredItemsResponse,
        services.result_fns.create_monitored_items,
    );
}

fn rigCreateMonitoredItem(rig: *TestRig, subscription_id: u32, node_id: encoding.NodeId, client_handle: u32) !services.CreateMonitoredItemsResponse {
    const items = [_]services.MonitoredItemCreateRequest{.{
        .item_to_monitor = .{
            .node_id = node_id,
            .attribute_id = services.attribute_id.value,
            .index_range = null,
            .data_encoding = .{ .namespace_index = 0, .name = null },
        },
        .monitoring_mode = .reporting,
        .requested_parameters = .{
            .client_handle = client_handle,
            .sampling_interval = -1,
            .filter = services.no_filter,
            .queue_size = 10,
            .discard_oldest = true,
        },
    }};
    return rig.call(
        .message,
        services.type_id.create_monitored_items_request,
        services.CreateMonitoredItemsRequest,
        .{
            .request_header = rig.header(rig.authToken()),
            .subscription_id = subscription_id,
            .timestamps_to_return = .both,
            .items_to_create = &items,
        },
        services.encodeCreateMonitoredItemsRequest,
        services.CreateMonitoredItemsResponse,
        services.type_id.create_monitored_items_response,
        services.decodeCreateMonitoredItemsResponse,
        services.result_fns.create_monitored_items,
    );
}

/// Send a PublishRequest and read the PublishResponse the server queued or
/// answered immediately. `acks` piggy-backs acknowledgements.
fn publish(rig: *TestRig, acks: []const services.SubscriptionAcknowledgement) !services.PublishResponse {
    return rig.call(
        .message,
        services.type_id.publish_request,
        services.PublishRequest,
        .{
            .request_header = rig.header(rig.authToken()),
            .subscription_acknowledgements = if (acks.len == 0) null else acks,
        },
        services.encodePublishRequest,
        services.PublishResponse,
        services.type_id.publish_response,
        services.decodePublishResponse,
        services.result_fns.publish,
    );
}

/// Park a PublishRequest without reading a response (the long-poll shape: the
/// server answers it later, from `tick`).
fn parkPublish(rig: *TestRig, acks: []const services.SubscriptionAcknowledgement) !u32 {
    try rig.channel.sendService(.message, services.type_id.publish_request, services.PublishRequest, .{
        .request_header = rig.header(rig.authToken()),
        .subscription_acknowledgements = if (acks.len == 0) null else acks,
    }, services.encodePublishRequest);
    try rig.pump();
    return rig.channel.request_id;
}

fn readParkedPublish(rig: *TestRig) !services.PublishResponse {
    rig.aimReader();
    const response = try rig.channel.recvService(
        .message,
        services.PublishResponse,
        services.type_id.publish_response,
        services.decodePublishResponse,
        services.result_fns.publish,
    );
    rig.clearServerOut();
    return response;
}

test "subscription: initial value, data change on tick, keep-alive, acknowledgement, republish" {
    var rig: TestRig = undefined;
    try rig.init(testing.allocator, TestRig.defaultConfig());
    defer rig.deinit();
    try rig.connect();

    const sub = try createSubscription(&rig, 100, 3);
    defer services.freeCreateSubscriptionResponse(rig.gpa, sub);
    // 100ms is below the configured floor of 50ms? No: the floor revises up.
    try testing.expectEqual(@as(f64, 100), sub.revised_publishing_interval);
    try testing.expectEqual(@as(u32, 3), sub.revised_max_keep_alive_count);
    try testing.expect(sub.revised_lifetime_count >= 3 * sub.revised_max_keep_alive_count);

    const created = try rigCreateMonitoredItem(&rig, sub.subscription_id, rig.answer_id, 7);
    defer services.freeCreateMonitoredItemsResponse(rig.gpa, created);
    try testing.expectEqual(status.good, created.results.?[0].status_code);
    const monitored_item_id = created.results.?[0].monitored_item_id;
    try testing.expect(monitored_item_id != 0);

    // The first Publish request is parked; the item's initial value
    // (§5.12.1.2) goes out on the first publishing cycle, as sequence 1.
    _ = try parkPublish(&rig, &.{});
    try rig.tick(100);
    const first = try readParkedPublish(&rig);
    defer services.freePublishResponse(rig.gpa, first);
    try testing.expectEqual(sub.subscription_id, first.subscription_id);
    try testing.expectEqual(@as(u32, 1), first.notification_message.sequence_number);
    const data = first.notification_message.notification_data.?;
    try testing.expectEqual(@as(usize, 1), data.len);
    try testing.expect(services.nodeIdEql(data[0].type_id, services.type_id.data_change_notification));
    {
        var r: std.Io.Reader = .fixed(data[0].body);
        var d = encoding.Decoder.init(&r, rig.gpa);
        const dcn = try services.decodeDataChangeNotification(&d);
        defer services.freeDataChangeNotification(rig.gpa, dcn);
        try testing.expectEqual(@as(usize, 1), dcn.monitored_items.?.len);
        try testing.expectEqual(@as(u32, 7), dcn.monitored_items.?[0].client_handle);
        try testing.expectEqual(@as(i32, 42), dcn.monitored_items.?[0].value.value.?.scalar.int32);
    }

    // Park a Publish request, change the value, let the clock run: the parked
    // request comes back with the new value.
    _ = try rig.store.setValue(rig.answer_id, .{ .scalar = .{ .int32 = 99 } }, rig.srv.dateTime(150));
    _ = try parkPublish(&rig, &.{});
    try rig.tick(250);
    const second = try readParkedPublish(&rig);
    defer services.freePublishResponse(rig.gpa, second);
    try testing.expectEqual(@as(u32, 2), second.notification_message.sequence_number);
    {
        var r: std.Io.Reader = .fixed(second.notification_message.notification_data.?[0].body);
        var d = encoding.Decoder.init(&r, rig.gpa);
        const dcn = try services.decodeDataChangeNotification(&d);
        defer services.freeDataChangeNotification(rig.gpa, dcn);
        try testing.expectEqual(@as(i32, 99), dcn.monitored_items.?[0].value.value.?.scalar.int32);
    }
    // Both sequence numbers are still retained for Republish.
    try testing.expectEqual(@as(usize, 2), second.available_sequence_numbers.?.len);

    // Republish reproduces message 2 byte-for-byte.
    const republished = try rig.call(
        .message,
        services.type_id.republish_request,
        services.RepublishRequest,
        .{ .request_header = rig.header(rig.authToken()), .subscription_id = sub.subscription_id, .retransmit_sequence_number = 2 },
        services.encodeRepublishRequest,
        services.RepublishResponse,
        services.type_id.republish_response,
        services.decodeRepublishResponse,
        services.result_fns.republish,
    );
    defer services.freeRepublishResponse(rig.gpa, republished);
    try testing.expectEqual(@as(u32, 2), republished.notification_message.sequence_number);
    {
        var r: std.Io.Reader = .fixed(republished.notification_message.notification_data.?[0].body);
        var d = encoding.Decoder.init(&r, rig.gpa);
        const dcn = try services.decodeDataChangeNotification(&d);
        defer services.freeDataChangeNotification(rig.gpa, dcn);
        try testing.expectEqual(@as(i32, 99), dcn.monitored_items.?[0].value.value.?.scalar.int32);
    }

    // A keep-alive: nothing changed, so after `max_keep_alive_count` cycles
    // the parked request comes back with an empty NotificationMessage that
    // announces (without consuming) the next sequence number.
    _ = try parkPublish(&rig, &.{});
    try rig.tick(700);
    const keep_alive = try readParkedPublish(&rig);
    defer services.freePublishResponse(rig.gpa, keep_alive);
    try testing.expectEqual(@as(u32, 3), keep_alive.notification_message.sequence_number);
    try testing.expectEqual(@as(?[]const encoding.ExtensionObject, null), keep_alive.notification_message.notification_data);

    // Acknowledging sequence 1 removes it from the retransmission queue;
    // acknowledging an unknown sequence number is BadSequenceNumberUnknown.
    const acks = [_]services.SubscriptionAcknowledgement{
        .{ .subscription_id = sub.subscription_id, .sequence_number = 1 },
        .{ .subscription_id = sub.subscription_id, .sequence_number = 4242 },
        .{ .subscription_id = 9999, .sequence_number = 1 },
    };
    _ = try parkPublish(&rig, &acks);
    try rig.tick(1500);
    const acked = try readParkedPublish(&rig);
    defer services.freePublishResponse(rig.gpa, acked);
    try testing.expectEqual(@as(usize, 3), acked.results.?.len);
    try testing.expectEqual(status.good, acked.results.?[0]);
    try testing.expectEqual(status.bad_sequence_number_unknown, acked.results.?[1]);
    try testing.expectEqual(status.bad_subscription_id_invalid, acked.results.?[2]);

    // Republishing the acknowledged message is no longer possible.
    try testing.expectError(error.ServiceFault, rig.call(
        .message,
        services.type_id.republish_request,
        services.RepublishRequest,
        .{ .request_header = rig.header(rig.authToken()), .subscription_id = sub.subscription_id, .retransmit_sequence_number = 1 },
        services.encodeRepublishRequest,
        services.RepublishResponse,
        services.type_id.republish_response,
        services.decodeRepublishResponse,
        services.result_fns.republish,
    ));
    try testing.expectEqual(status.bad_message_not_available, rig.channel.last_service_result);

    // DeleteSubscriptions tears it down; a second delete is unknown.
    const ids = [_]u32{ sub.subscription_id, sub.subscription_id + 1000 };
    const deleted = try rig.call(
        .message,
        services.type_id.delete_subscriptions_request,
        services.DeleteSubscriptionsRequest,
        .{ .request_header = rig.header(rig.authToken()), .subscription_ids = &ids },
        services.encodeDeleteSubscriptionsRequest,
        services.DeleteSubscriptionsResponse,
        services.type_id.delete_subscriptions_response,
        services.decodeDeleteSubscriptionsResponse,
        services.result_fns.delete_subscriptions,
    );
    defer services.freeDeleteSubscriptionsResponse(rig.gpa, deleted);
    try testing.expectEqual(status.good, deleted.results.?[0]);
    try testing.expectEqual(status.bad_subscription_id_invalid, deleted.results.?[1]);
}

test "subscription: Publish without a subscription is BadNoSubscription; the queue is bounded" {
    var rig: TestRig = undefined;
    var config = TestRig.defaultConfig();
    config.max_publish_requests = 2;
    try rig.init(testing.allocator, config);
    defer rig.deinit();
    try rig.connect();

    try testing.expectError(error.ServiceFault, publish(&rig, &.{}));
    try testing.expectEqual(status.bad_no_subscription, rig.channel.last_service_result);

    const sub = try createSubscription(&rig, 1000, 100);
    defer services.freeCreateSubscriptionResponse(rig.gpa, sub);
    // No monitored items: nothing is ever ready, so the requests just queue.
    _ = try parkPublish(&rig, &.{});
    _ = try parkPublish(&rig, &.{});
    try testing.expectError(error.ServiceFault, publish(&rig, &.{}));
    try testing.expectEqual(status.bad_too_many_publish_requests, rig.channel.last_service_result);
}

test "subscription: an absurd SamplingInterval is clamped, not turned into the fastest one" {
    // Regression for a HIGH. `SamplingInterval` is a client-supplied `Double`
    // and `reviseSampling` had a floor and no ceiling, so 1e300 came back
    // verbatim and was then added to a millisecond clock as an `i64`:
    // `@intFromFloat` panicked in Debug and ReleaseSafe, and in ReleaseFast
    // produced an i64 poison value that made `now_ms < next_sample_ms` never
    // true — so the item sampled on EVERY tick while the server reported
    // `RevisedSamplingInterval = 1e300`. Asking for the slowest possible
    // interval got you the fastest, which is the exact inverse of what
    // `min_sampling_interval_ms` exists to enforce.
    var rig: TestRig = undefined;
    try rig.init(testing.allocator, TestRig.defaultConfig());
    defer rig.deinit();
    try rig.connect();

    const sub = try createSubscription(&rig, 100, 3);
    defer services.freeCreateSubscriptionResponse(rig.gpa, sub);

    for ([_]f64{ 1.0e300, std.math.floatMax(f64) }) |hostile| {
        const created = try rigCreateMonitoredItemSampling(&rig, sub.subscription_id, rig.answer_id, 7, hostile);
        defer services.freeCreateMonitoredItemsResponse(rig.gpa, created);
        const revised = created.results.?[0].revised_sampling_interval;
        // Bounded, and bounded by the configured ceiling rather than by luck.
        try testing.expect(revised <= TestRig.defaultConfig().max_sampling_interval_ms);
        try testing.expect(revised >= TestRig.defaultConfig().min_sampling_interval_ms);
    }
}

test "subscription: an absurd LifetimeCount is capped, not granted verbatim (C5)" {
    // Regression for a MEDIUM. `reviseLifetime` had a floor (three
    // keep-alive counts) but no ceiling, so a client requesting
    // `0xFFFF_FFFF` got exactly that back: a subscription that never
    // expires, whose `monitored_items` queues (capped per item, not per
    // subscription) simply accumulate on the server heap for as long as the
    // channel is held open.
    var rig: TestRig = undefined;
    try rig.init(testing.allocator, TestRig.defaultConfig());
    defer rig.deinit();
    try rig.connect();

    for ([_]u32{ std.math.maxInt(u32), std.math.maxInt(u32) - 1 }) |hostile| {
        const response = try rig.call(
            .message,
            services.type_id.create_subscription_request,
            services.CreateSubscriptionRequest,
            .{
                .request_header = rig.header(rig.authToken()),
                .requested_publishing_interval = 1000,
                .requested_lifetime_count = hostile,
                .requested_max_keep_alive_count = 3,
                .max_notifications_per_publish = 0,
                .publishing_enabled = true,
                .priority = 0,
            },
            services.encodeCreateSubscriptionRequest,
            services.CreateSubscriptionResponse,
            services.type_id.create_subscription_response,
            services.decodeCreateSubscriptionResponse,
            services.result_fns.create_subscription,
        );
        defer services.freeCreateSubscriptionResponse(rig.gpa, response);
        // Bounded, and bounded by the configured ceiling rather than by luck
        // — and still at least three keep-alive counts, the floor `§5.13.2`
        // requires.
        try testing.expect(response.revised_lifetime_count <= TestRig.defaultConfig().max_lifetime_count);
        try testing.expect(response.revised_lifetime_count >= 3 * response.revised_max_keep_alive_count);
    }
}

test "subscription: SetPublishingMode/SetMonitoringMode/ModifyMonitoredItems/DeleteMonitoredItems" {
    var rig: TestRig = undefined;
    try rig.init(testing.allocator, TestRig.defaultConfig());
    defer rig.deinit();
    try rig.connect();

    const sub = try createSubscription(&rig, 100, 3);
    defer services.freeCreateSubscriptionResponse(rig.gpa, sub);
    const created = try rigCreateMonitoredItem(&rig, sub.subscription_id, rig.answer_id, 7);
    defer services.freeCreateMonitoredItemsResponse(rig.gpa, created);
    const item_id = created.results.?[0].monitored_item_id;

    const modified = try rig.call(
        .message,
        services.type_id.modify_monitored_items_request,
        services.ModifyMonitoredItemsRequest,
        .{
            .request_header = rig.header(rig.authToken()),
            .subscription_id = sub.subscription_id,
            .timestamps_to_return = .both,
            .items_to_modify = &[_]services.MonitoredItemModifyRequest{
                .{ .monitored_item_id = item_id, .requested_parameters = .{ .client_handle = 8, .sampling_interval = 250, .filter = services.no_filter, .queue_size = 5, .discard_oldest = true } },
                .{ .monitored_item_id = 4242, .requested_parameters = .{ .client_handle = 9, .sampling_interval = 250, .filter = services.no_filter, .queue_size = 5, .discard_oldest = true } },
            },
        },
        services.encodeModifyMonitoredItemsRequest,
        services.ModifyMonitoredItemsResponse,
        services.type_id.modify_monitored_items_response,
        services.decodeModifyMonitoredItemsResponse,
        modifyMonitoredItemsResult,
    );
    defer services.freeModifyMonitoredItemsResponse(rig.gpa, modified);
    try testing.expectEqual(status.good, modified.results.?[0].status_code);
    try testing.expectEqual(@as(f64, 250), modified.results.?[0].revised_sampling_interval);
    try testing.expectEqual(status.bad_monitored_item_id_invalid, modified.results.?[1].status_code);

    const monitoring = try rig.call(
        .message,
        services.type_id.set_monitoring_mode_request,
        services.SetMonitoringModeRequest,
        .{
            .request_header = rig.header(rig.authToken()),
            .subscription_id = sub.subscription_id,
            .monitoring_mode = .disabled,
            .monitored_item_ids = &[_]u32{ item_id, 4242 },
        },
        services.encodeSetMonitoringModeRequest,
        services.SetMonitoringModeResponse,
        services.type_id.set_monitoring_mode_response,
        services.decodeSetMonitoringModeResponse,
        setMonitoringModeResult,
    );
    defer services.freeSetMonitoringModeResponse(rig.gpa, monitoring);
    try testing.expectEqual(status.good, monitoring.results.?[0]);
    try testing.expectEqual(status.bad_monitored_item_id_invalid, monitoring.results.?[1]);

    const publishing = try rig.call(
        .message,
        services.type_id.set_publishing_mode_request,
        services.SetPublishingModeRequest,
        .{ .request_header = rig.header(rig.authToken()), .publishing_enabled = false, .subscription_ids = &[_]u32{sub.subscription_id} },
        services.encodeSetPublishingModeRequest,
        services.SetPublishingModeResponse,
        services.type_id.set_publishing_mode_response,
        services.decodeSetPublishingModeResponse,
        services.result_fns.set_publishing_mode,
    );
    defer services.freeSetPublishingModeResponse(rig.gpa, publishing);
    try testing.expectEqual(status.good, publishing.results.?[0]);

    const deleted = try rig.call(
        .message,
        services.type_id.delete_monitored_items_request,
        services.DeleteMonitoredItemsRequest,
        .{ .request_header = rig.header(rig.authToken()), .subscription_id = sub.subscription_id, .monitored_item_ids = &[_]u32{ item_id, 4242 } },
        services.encodeDeleteMonitoredItemsRequest,
        services.DeleteMonitoredItemsResponse,
        services.type_id.delete_monitored_items_response,
        services.decodeDeleteMonitoredItemsResponse,
        services.result_fns.delete_monitored_items,
    );
    defer services.freeDeleteMonitoredItemsResponse(rig.gpa, deleted);
    try testing.expectEqual(status.good, deleted.results.?[0]);
    try testing.expectEqual(status.bad_monitored_item_id_invalid, deleted.results.?[1]);
}

test "sessions expire once RevisedSessionTimeout elapses without a request" {
    var rig: TestRig = undefined;
    var config = TestRig.defaultConfig();
    config.min_session_timeout_ms = 1_000;
    config.max_session_timeout_ms = 5_000;
    try rig.init(testing.allocator, config);
    defer rig.deinit();
    try rig.connect();
    try testing.expectEqual(@as(usize, 1), rig.srv.sessionCount());

    try rig.tick(4_000);
    try testing.expectEqual(@as(usize, 1), rig.srv.sessionCount());
    try rig.tick(20_000);
    try testing.expectEqual(@as(usize, 0), rig.srv.sessionCount());

    // The token now names nothing.
    const nodes = [_]services.ReadValueId{.{
        .node_id = rig.answer_id,
        .attribute_id = services.attribute_id.value,
        .index_range = null,
        .data_encoding = .{ .namespace_index = 0, .name = null },
    }};
    try testing.expectError(error.ServiceFault, rig.call(
        .message,
        services.type_id.read_request,
        services.ReadRequest,
        .{ .request_header = rig.header(rig.authToken()), .max_age = 0, .timestamps_to_return = .both, .nodes_to_read = &nodes },
        services.encodeReadRequest,
        services.ReadResponse,
        services.type_id.read_response,
        services.decodeReadResponse,
        services.result_fns.read,
    ));
    try testing.expectEqual(status.bad_session_id_invalid, rig.channel.last_service_result);
}

// ── session-slot reclamation (F4) ───────────────────────────────────────────

test "hostile: re-issuing the SecureChannel cannot strand the session pool from one socket" {
    // The attack: one socket, no credentials. Every `OpenSecureChannel(issue)`
    // mints a new channel id, and a session created on the superseded channel
    // is unreachable by anyone (no session transfer) — so without reclamation
    // each round leaks one of the 16 slots and the 17th CreateSession is
    // answered `BadTooManySessions` while nothing is actually being served.
    var rig: TestRig = undefined;
    try rig.init(testing.allocator, TestRig.defaultConfig());
    defer rig.deinit();
    try rig.handshake();

    var round: usize = 0;
    while (round < 40) : (round += 1) {
        try rig.openChannel();
        try rig.createSession();
        // The superseded channel's session went with it: exactly the one just
        // created is live, however many rounds the peer runs.
        try testing.expectEqual(@as(usize, 1), rig.srv.sessionCount());
        try testing.expectEqual(@as(usize, 1), rig.srv.sessionsOnChannel(rig.channel.channel_id));
    }
}

test "hostile: CloseSecureChannel releases the session slots bound to that channel" {
    var rig: TestRig = undefined;
    try rig.init(testing.allocator, TestRig.defaultConfig());
    defer rig.deinit();
    try rig.connect();
    try testing.expectEqual(@as(usize, 1), rig.srv.sessionCount());

    try rig.channel.sendService(
        .close_secure_channel,
        services.type_id.close_secure_channel_request,
        services.CloseSecureChannelRequest,
        .{ .request_header = rig.header(rig.authToken()) },
        services.encodeCloseSecureChannelRequest,
    );
    try rig.pump();
    rig.clearServerOut();

    // §5.5.3 answers nothing, so the only observable is the slot coming back.
    try testing.expect(rig.conn.isClosed());
    try testing.expectEqual(@as(usize, 0), rig.srv.sessionCount());
}

test "hostile: a socket that vanishes without CLO releases its session slots on deinit" {
    var rig: TestRig = undefined;
    try rig.init(testing.allocator, TestRig.defaultConfig());
    defer rig.deinit();
    try rig.connect();
    try testing.expectEqual(@as(usize, 1), rig.srv.sessionCount());

    // What a driver does when the peer's TCP connection disappears: no CLO,
    // no ERR, just `deinit`. Idempotent, so `rig.deinit`'s own call is fine.
    rig.conn.deinit();
    try testing.expectEqual(@as(usize, 0), rig.srv.sessionCount());
}

test "hostile: a transport ERR releases the session slots on the aborted channel" {
    var rig: TestRig = undefined;
    try rig.init(testing.allocator, TestRig.defaultConfig());
    defer rig.deinit();
    try rig.connect();
    try testing.expectEqual(@as(usize, 1), rig.srv.sessionCount());

    // A chunk header claiming more than the negotiated receive buffer: §7.1.4
    // takes the socket with the `ERR`, so the channel — and its sessions — are
    // gone the moment the abort is written, not when the driver gets round to
    // `deinit`.
    var header_bytes: [8]u8 = undefined;
    header_bytes[0..3].* = "MSG".*;
    header_bytes[3] = @backingInt(transport.ChunkType.final);
    std.mem.writeInt(u32, header_bytes[4..8], 10_000_000, .little);
    try rig.conn.feed(&header_bytes, &rig.server_out.writer, 0);
    try rig.expectTransportError(status.bad_tcp_message_too_large);
    try testing.expectEqual(@as(usize, 0), rig.srv.sessionCount());
}

test "hostile: one SecureChannel holds at most 4 sessions" {
    var rig: TestRig = undefined;
    try rig.init(testing.allocator, TestRig.defaultConfig());
    defer rig.deinit();
    // `max_sessions` is 16 here: the cap that bites below is the per-channel
    // one, and 4 is the delivered value — not `config.max_sessions_per_channel`
    // read back, which would only re-assert whatever the field happens to say.
    try rig.handshake();
    try rig.openChannel();

    try rig.createSession();
    try rig.createSession();
    try rig.createSession();
    try rig.createSession();
    try testing.expectEqual(@as(usize, 4), rig.srv.sessionCount());

    try testing.expectError(error.ServiceFault, rig.createSession());
    try testing.expectEqual(status.bad_too_many_sessions, rig.channel.last_service_result);
    try testing.expectEqual(@as(usize, 4), rig.srv.sessionCount());
    // The global pool is untouched — 12 slots are still there for other peers.
    try testing.expect(rig.srv.sessionCount() < rig.srv.config.max_sessions);
}

// ── SessionName bound (F6) ──────────────────────────────────────────────────

test "hostile: a SessionName over 512 bytes is refused, 512 is kept" {
    var rig: TestRig = undefined;
    try rig.init(testing.allocator, TestRig.defaultConfig());
    defer rig.deinit();
    try rig.handshake();
    try rig.openChannel();

    // 513 bytes: one past the delivered cap.
    const too_long = @as([513]u8, @splat('n'));
    try testing.expectError(error.ServiceFault, rig.createSessionNamed(&too_long));
    try testing.expectEqual(status.bad_encoding_limits_exceeded, rig.channel.last_service_result);
    try testing.expectEqual(@as(usize, 0), rig.srv.sessionCount());

    // Exactly 512 is accepted and stored verbatim — the cap is a bound, not a
    // truncation, and this pins its value from below.
    const at_cap = @as([512]u8, @splat('n'));
    try rig.createSessionNamed(&at_cap);
    try testing.expectEqual(@as(usize, 1), rig.srv.sessionCount());
    try testing.expectEqualSlices(u8, &at_cap, rig.srv.sessions.items[0].session_name);
}

// ── operation-count cap, uniformly (F5) ─────────────────────────────────────

test "over-cap: SetPublishingMode refuses 1001 subscription ids and accepts 1000" {
    var rig: TestRig = undefined;
    try rig.init(testing.allocator, TestRig.defaultConfig());
    defer rig.deinit();
    try rig.connect();

    const ids = try testing.allocator.alloc(u32, 1001);
    defer testing.allocator.free(ids);
    for (ids, 0..) |*id, i| id.* = @intCast(i + 1);

    // 1001 > the delivered `max_operations_per_request` of 1000.
    try testing.expectError(error.ServiceFault, rig.call(
        .message,
        services.type_id.set_publishing_mode_request,
        services.SetPublishingModeRequest,
        .{ .request_header = rig.header(rig.authToken()), .publishing_enabled = false, .subscription_ids = ids },
        services.encodeSetPublishingModeRequest,
        services.SetPublishingModeResponse,
        services.type_id.set_publishing_mode_response,
        services.decodeSetPublishingModeResponse,
        services.result_fns.set_publishing_mode,
    ));
    try testing.expectEqual(status.bad_too_many_operations, rig.channel.last_service_result);

    // 1000 is served (every id is bogus, but the *service* succeeds) — so the
    // boundary is pinned on both sides.
    const at_cap = try rig.call(
        .message,
        services.type_id.set_publishing_mode_request,
        services.SetPublishingModeRequest,
        .{ .request_header = rig.header(rig.authToken()), .publishing_enabled = false, .subscription_ids = ids[0..1000] },
        services.encodeSetPublishingModeRequest,
        services.SetPublishingModeResponse,
        services.type_id.set_publishing_mode_response,
        services.decodeSetPublishingModeResponse,
        services.result_fns.set_publishing_mode,
    );
    defer services.freeSetPublishingModeResponse(rig.gpa, at_cap);
    try testing.expectEqual(@as(usize, 1000), at_cap.results.?.len);
}

test "over-cap: the four remaining array services answer BadTooManyOperations" {
    var rig: TestRig = undefined;
    var config = TestRig.defaultConfig();
    config.max_operations_per_request = 4;
    try rig.init(testing.allocator, config);
    defer rig.deinit();
    try rig.connect();

    const sub = try createSubscription(&rig, 100, 3);
    defer services.freeCreateSubscriptionResponse(rig.gpa, sub);

    const five_ids = [_]u32{ 1, 2, 3, 4, 5 };

    try testing.expectError(error.ServiceFault, rig.call(
        .message,
        services.type_id.delete_subscriptions_request,
        services.DeleteSubscriptionsRequest,
        .{ .request_header = rig.header(rig.authToken()), .subscription_ids = &five_ids },
        services.encodeDeleteSubscriptionsRequest,
        services.DeleteSubscriptionsResponse,
        services.type_id.delete_subscriptions_response,
        services.decodeDeleteSubscriptionsResponse,
        services.result_fns.delete_subscriptions,
    ));
    try testing.expectEqual(status.bad_too_many_operations, rig.channel.last_service_result);

    var mods: [5]services.MonitoredItemModifyRequest = undefined;
    for (&mods, 0..) |*m, i| m.* = .{
        .monitored_item_id = @intCast(i + 1),
        .requested_parameters = .{ .client_handle = 1, .sampling_interval = 250, .filter = services.no_filter, .queue_size = 5, .discard_oldest = true },
    };
    try testing.expectError(error.ServiceFault, rig.call(
        .message,
        services.type_id.modify_monitored_items_request,
        services.ModifyMonitoredItemsRequest,
        .{ .request_header = rig.header(rig.authToken()), .subscription_id = sub.subscription_id, .timestamps_to_return = .both, .items_to_modify = &mods },
        services.encodeModifyMonitoredItemsRequest,
        services.ModifyMonitoredItemsResponse,
        services.type_id.modify_monitored_items_response,
        services.decodeModifyMonitoredItemsResponse,
        modifyMonitoredItemsResult,
    ));
    try testing.expectEqual(status.bad_too_many_operations, rig.channel.last_service_result);

    try testing.expectError(error.ServiceFault, rig.call(
        .message,
        services.type_id.set_monitoring_mode_request,
        services.SetMonitoringModeRequest,
        .{ .request_header = rig.header(rig.authToken()), .subscription_id = sub.subscription_id, .monitoring_mode = .disabled, .monitored_item_ids = &five_ids },
        services.encodeSetMonitoringModeRequest,
        services.SetMonitoringModeResponse,
        services.type_id.set_monitoring_mode_response,
        services.decodeSetMonitoringModeResponse,
        setMonitoringModeResult,
    ));
    try testing.expectEqual(status.bad_too_many_operations, rig.channel.last_service_result);

    try testing.expectError(error.ServiceFault, rig.call(
        .message,
        services.type_id.delete_monitored_items_request,
        services.DeleteMonitoredItemsRequest,
        .{ .request_header = rig.header(rig.authToken()), .subscription_id = sub.subscription_id, .monitored_item_ids = &five_ids },
        services.encodeDeleteMonitoredItemsRequest,
        services.DeleteMonitoredItemsResponse,
        services.type_id.delete_monitored_items_response,
        services.decodeDeleteMonitoredItemsResponse,
        services.result_fns.delete_monitored_items,
    ));
    try testing.expectEqual(status.bad_too_many_operations, rig.channel.last_service_result);
}

test "over-cap: Publish faults on an oversize acknowledgement batch instead of dropping it" {
    var rig: TestRig = undefined;
    var config = TestRig.defaultConfig();
    config.max_operations_per_request = 4;
    try rig.init(testing.allocator, config);
    defer rig.deinit();
    try rig.connect();

    const sub = try createSubscription(&rig, 100, 3);
    defer services.freeCreateSubscriptionResponse(rig.gpa, sub);

    var acks: [5]services.SubscriptionAcknowledgement = undefined;
    for (&acks, 0..) |*a, i| a.* = .{ .subscription_id = sub.subscription_id, .sequence_number = @intCast(i + 1) };

    // The old behaviour answered a perfectly normal PublishResponse with the
    // acknowledgements silently thrown away, so the client could not tell that
    // its batch had been discarded.
    try testing.expectError(error.ServiceFault, publish(&rig, &acks));
    try testing.expectEqual(status.bad_too_many_operations, rig.channel.last_service_result);
}

// ── chunking + hostile input ────────────────────────────────────────────────

test "chunking: a multi-chunk response is emitted as C…F and a multi-chunk request is reassembled" {
    var rig: TestRig = undefined;
    var config = TestRig.defaultConfig();
    // A deliberately small send buffer so a real response needs several chunks.
    config.limits.send_buffer_size = 8192;
    try rig.init(testing.allocator, config);
    defer rig.deinit();

    // 200 children under the Device object: browsing it cannot fit in one
    // 8 KiB chunk.
    var i: u32 = 0;
    while (i < 200) : (i += 1) {
        var name_buf: [32]u8 = undefined;
        const name = try std.mem.print(&name_buf, "sensor{d}", .{i});
        try rig.store.addVariable(.{
            .node_id = .{ .numeric = .{ .namespace = 1, .id = 2000 + i } },
            .parent_id = rig.device_id,
            .browse_name = .{ .namespace_index = 1, .name = name },
            .value = .{ .scalar = .{ .double = @floatFromInt(i) } },
            .data_type = nodestore.n0(nodestore.id.double),
        });
    }
    try rig.connect();

    const descriptions = [_]services.BrowseDescription{.{
        .node_id = rig.device_id,
        .browse_direction = .both,
        .reference_type_id = services.null_node_id,
        .include_subtypes = true,
        .node_class_mask = 0,
        .result_mask = nodestore.result_mask.all,
    }};
    try rig.channel.sendService(.message, services.type_id.browse_request, services.BrowseRequest, .{
        .request_header = rig.header(rig.authToken()),
        .view = services.no_view,
        .requested_max_references_per_node = 0,
        .nodes_to_browse = &descriptions,
    }, services.encodeBrowseRequest);
    try rig.pump();

    // Count the chunk headers the server wrote: C… then a final F.
    var chunks: usize = 0;
    var offset: usize = 0;
    const written = rig.server_out.written();
    while (offset + 8 <= written.len) {
        const size = std.mem.readInt(u32, written[offset..][4..8], .little);
        try testing.expect(size <= config.limits.send_buffer_size);
        const chunk_type = written[offset + 3];
        chunks += 1;
        offset += size;
        const is_last = offset >= written.len;
        try testing.expectEqual(
            @as(u8, if (is_last) @backingInt(transport.ChunkType.final) else @backingInt(transport.ChunkType.intermediate)),
            chunk_type,
        );
    }
    try testing.expect(chunks > 1);
    // …and the client reassembles them into one decodable response.
    rig.aimReader();
    const response = try rig.channel.recvService(.message, services.BrowseResponse, services.type_id.browse_response, services.decodeBrowseResponse, services.result_fns.browse);
    defer services.freeBrowseResponse(rig.gpa, response);
    rig.clearServerOut();
    try testing.expect(response.results.?[0].references.?.len > 200);

    // The other direction: one logical request split across three chunks by
    // hand (this module's own client never splits a request, so the server's
    // reassembly path needs driving directly).
    const nodes = [_]services.ReadValueId{.{
        .node_id = rig.answer_id,
        .attribute_id = services.attribute_id.value,
        .index_range = null,
        .data_encoding = .{ .namespace_index = 0, .name = null },
    }};
    var payload = std.Io.Writer.Allocating.init(rig.gpa);
    defer payload.deinit();
    var e = encoding.Encoder.init(&payload.writer);
    try e.encodeNodeId(services.type_id.read_request);
    rig.channel.request_id += 1;
    try services.encodeReadRequest(&e, .{
        .request_header = rig.header(rig.authToken()),
        .max_age = 0,
        .timestamps_to_return = .both,
        .nodes_to_read = &nodes,
    });
    const bytes = payload.written();
    const request_id = rig.channel.request_id;
    var sent: usize = 0;
    var part: usize = 0;
    while (sent < bytes.len) : (part += 1) {
        const take = @min(bytes.len - sent, (bytes.len + 2) / 3);
        const is_final = sent + take >= bytes.len;
        var frame = std.Io.Writer.Allocating.init(rig.gpa);
        defer frame.deinit();
        try frame.writer.writeInt(u32, rig.channel.channel_id, .little);
        try frame.writer.writeInt(u32, rig.channel.token_id, .little);
        try frame.writer.writeInt(u32, @intCast(700 + part), .little);
        try frame.writer.writeInt(u32, request_id, .little);
        try frame.writer.writeAll(bytes[sent..][0..take]);
        try rig.client_conn.sendChunk(.{
            .message_type = .message,
            .chunk_type = if (is_final) .final else .intermediate,
            .message_size = 8 + @as(u32, @intCast(frame.written().len)),
        }, frame.written());
        sent += take;
    }
    try testing.expect(part >= 2);
    try rig.pump();
    rig.aimReader();
    const read = try rig.channel.recvService(.message, services.ReadResponse, services.type_id.read_response, services.decodeReadResponse, services.result_fns.read);
    defer services.freeReadResponse(rig.gpa, read);
    rig.clearServerOut();
    try testing.expectEqual(@as(i32, 42), read.results.?[0].value.?.scalar.int32);
}

test "hostile: a chunk larger than the negotiated receive buffer is refused" {
    var rig: TestRig = undefined;
    var config = TestRig.defaultConfig();
    config.limits.receive_buffer_size = 8192;
    try rig.init(testing.allocator, config);
    defer rig.deinit();
    try rig.handshake();

    // A header claiming 100_000 bytes — never allocated, just refused.
    var header_bytes: [8]u8 = undefined;
    header_bytes[0..3].* = "MSG".*;
    header_bytes[3] = @backingInt(transport.ChunkType.final);
    std.mem.writeInt(u32, header_bytes[4..8], 100_000, .little);
    try rig.conn.feed(&header_bytes, &rig.server_out.writer, 0);
    try rig.expectTransportError(status.bad_tcp_message_too_large);
}

test "hostile: more chunks than the negotiated maximum, and an oversize reassembly" {
    var rig: TestRig = undefined;
    var config = TestRig.defaultConfig();
    config.limits.max_chunk_count = 3;
    try rig.init(testing.allocator, config);
    defer rig.deinit();
    try rig.handshake();
    try rig.openChannel();

    // Four intermediate chunks with a 3-chunk budget.
    var i: usize = 0;
    while (i < 4) : (i += 1) {
        var body: [64]u8 = undefined;
        var bw: std.Io.Writer = .fixed(&body);
        try bw.writeInt(u32, rig.channel.channel_id, .little);
        try bw.writeInt(u32, rig.channel.token_id, .little);
        try bw.writeInt(u32, @intCast(100 + i), .little);
        try bw.writeInt(u32, 4242, .little);
        try bw.writeAll("payload!");
        try rig.client_conn.sendChunk(.{
            .message_type = .message,
            .chunk_type = .intermediate,
            .message_size = 8 + @as(u32, @intCast(bw.buffered().len)),
        }, bw.buffered());
    }
    try rig.pump();
    try rig.expectTransportError(status.bad_tcp_message_too_large);
}

test "hostile: an abort chunk discards the partial message and the connection survives" {
    var rig: TestRig = undefined;
    try rig.init(testing.allocator, TestRig.defaultConfig());
    defer rig.deinit();
    try rig.connect();

    // One intermediate chunk of a Read request, then an abort.
    {
        var body: [64]u8 = undefined;
        var bw: std.Io.Writer = .fixed(&body);
        try bw.writeInt(u32, rig.channel.channel_id, .little);
        try bw.writeInt(u32, rig.channel.token_id, .little);
        try bw.writeInt(u32, 500, .little);
        try bw.writeInt(u32, 999, .little);
        try bw.writeAll("half a request");
        try rig.client_conn.sendChunk(.{ .message_type = .message, .chunk_type = .intermediate, .message_size = 8 + @as(u32, @intCast(bw.buffered().len)) }, bw.buffered());
    }
    {
        var body: [64]u8 = undefined;
        var bw: std.Io.Writer = .fixed(&body);
        try bw.writeInt(u32, rig.channel.channel_id, .little);
        try bw.writeInt(u32, rig.channel.token_id, .little);
        try bw.writeInt(u32, 501, .little);
        try bw.writeInt(u32, 999, .little);
        try bw.writeInt(u32, status.bad_timeout, .little); // abort body: code + reason
        try bw.writeInt(i32, -1, .little);
        try rig.client_conn.sendChunk(.{ .message_type = .message, .chunk_type = .abort, .message_size = 8 + @as(u32, @intCast(bw.buffered().len)) }, bw.buffered());
    }
    try rig.pump();
    try testing.expect(!rig.conn.isClosed());
    try testing.expectEqual(@as(usize, 0), rig.server_out.written().len);
    try testing.expectEqual(@as(usize, 0), rig.conn.msg_len);

    // The connection still works afterwards.
    const nodes = [_]services.ReadValueId{.{
        .node_id = rig.answer_id,
        .attribute_id = services.attribute_id.value,
        .index_range = null,
        .data_encoding = .{ .namespace_index = 0, .name = null },
    }};
    const response = try rig.call(
        .message,
        services.type_id.read_request,
        services.ReadRequest,
        .{ .request_header = rig.header(rig.authToken()), .max_age = 0, .timestamps_to_return = .both, .nodes_to_read = &nodes },
        services.encodeReadRequest,
        services.ReadResponse,
        services.type_id.read_response,
        services.decodeReadResponse,
        services.result_fns.read,
    );
    defer services.freeReadResponse(rig.gpa, response);
    try testing.expectEqual(@as(i32, 42), response.results.?[0].value.?.scalar.int32);
}

test "hostile: MSG before OPN, a wrong token id, and a rejected security policy" {
    {
        var rig: TestRig = undefined;
        try rig.init(testing.allocator, TestRig.defaultConfig());
        defer rig.deinit();
        try rig.handshake();
        var body: [32]u8 = undefined;
        var bw: std.Io.Writer = .fixed(&body);
        try bw.writeInt(u32, 1, .little); // some channel id
        try bw.writeInt(u32, 1, .little);
        try bw.writeInt(u32, 1, .little);
        try bw.writeInt(u32, 1, .little);
        try rig.client_conn.sendChunk(.{ .message_type = .message, .chunk_type = .final, .message_size = 8 + @as(u32, @intCast(bw.buffered().len)) }, bw.buffered());
        try rig.pump();
        try rig.expectTransportError(status.bad_tcp_secure_channel_unknown);
    }
    {
        var rig: TestRig = undefined;
        try rig.init(testing.allocator, TestRig.defaultConfig());
        defer rig.deinit();
        try rig.handshake();
        try rig.openChannel();
        var body: [32]u8 = undefined;
        var bw: std.Io.Writer = .fixed(&body);
        try bw.writeInt(u32, rig.channel.channel_id, .little);
        try bw.writeInt(u32, rig.channel.token_id + 77, .little); // wrong token
        try bw.writeInt(u32, 1, .little);
        try bw.writeInt(u32, 1, .little);
        try rig.client_conn.sendChunk(.{ .message_type = .message, .chunk_type = .final, .message_size = 8 + @as(u32, @intCast(bw.buffered().len)) }, bw.buffered());
        try rig.pump();
        try rig.expectTransportError(status.bad_tcp_secure_channel_unknown);
    }
    {
        var rig: TestRig = undefined;
        try rig.init(testing.allocator, TestRig.defaultConfig());
        defer rig.deinit();
        try rig.handshake();
        const policy = "http://opcfoundation.org/UA/SecurityPolicy#Basic256Sha256";
        var body: [256]u8 = undefined;
        var bw: std.Io.Writer = .fixed(&body);
        try bw.writeInt(u32, 0, .little);
        try bw.writeInt(i32, @intCast(policy.len), .little);
        try bw.writeAll(policy);
        try bw.writeInt(i32, -1, .little);
        try bw.writeInt(i32, -1, .little);
        try bw.writeInt(u32, 1, .little);
        try bw.writeInt(u32, 1, .little);
        try rig.client_conn.sendChunk(.{ .message_type = .open_secure_channel, .chunk_type = .final, .message_size = 8 + @as(u32, @intCast(bw.buffered().len)) }, bw.buffered());
        try rig.pump();
        try rig.expectTransportError(status.bad_security_policy_rejected);
    }
}

test "hostile: malformed bodies become ServiceFaults, never crashes" {
    var rig: TestRig = undefined;
    try rig.init(testing.allocator, TestRig.defaultConfig());
    defer rig.deinit();
    try rig.connect();

    const Case = struct { name: []const u8, body: []const u8, expect: encoding.StatusCode };
    // Each body is a MSG payload: a type-id NodeId followed by (broken) fields.
    const cases = [_]Case{
        // A NodeId whose encoding byte is a reserved value (0x7F).
        .{ .name = "reserved NodeId encoding byte", .body = &[_]u8{0x7F} ++ &@as([8]u8, @splat(0)), .expect = status.bad_decoding_error },
        // A well-formed type id for a service this server does not implement
        // (RegisterServer, i=437).
        .{ .name = "unimplemented service", .body = &[_]u8{ 0x01, 0x00 } ++ &[_]u8{ 0xB5, 0x01 } ++ &@as([32]u8, @splat(0)), .expect = status.bad_service_unsupported },
        // A ReadRequest truncated in the middle of its RequestHeader.
        .{ .name = "truncated ReadRequest", .body = &[_]u8{ 0x01, 0x00, 0x77, 0x02, 0x00 }, .expect = status.bad_decoding_error },
    };
    for (cases) |case| {
        var framed: [128]u8 = undefined;
        var bw: std.Io.Writer = .fixed(&framed);
        try bw.writeInt(u32, rig.channel.channel_id, .little);
        try bw.writeInt(u32, rig.channel.token_id, .little);
        try bw.writeInt(u32, 900, .little);
        rig.channel.request_id += 1;
        try bw.writeInt(u32, rig.channel.request_id, .little);
        try bw.writeAll(case.body);
        try rig.client_conn.sendChunk(.{
            .message_type = .message,
            .chunk_type = .final,
            .message_size = 8 + @as(u32, @intCast(bw.buffered().len)),
        }, bw.buffered());
        try rig.pump();
        try testing.expect(!rig.conn.isClosed());

        rig.aimReader();
        const err = rig.channel.recvService(.message, services.ReadResponse, services.type_id.read_response, services.decodeReadResponse, services.result_fns.read);
        try testing.expectError(error.ServiceFault, err);
        try testing.expectEqual(case.expect, rig.channel.last_service_result);
        rig.clearServerOut();
    }
}

test "hostile: an ExtensionObject body length that overruns the message is a decode fault" {
    var rig: TestRig = undefined;
    try rig.init(testing.allocator, TestRig.defaultConfig());
    defer rig.deinit();
    try rig.handshake();
    try rig.openChannel();
    try rig.createSession();

    // An ActivateSessionRequest whose UserIdentityToken ExtensionObject
    // claims a 1 GiB body.
    var framed: [256]u8 = undefined;
    var bw: std.Io.Writer = .fixed(&framed);
    try bw.writeInt(u32, rig.channel.channel_id, .little);
    try bw.writeInt(u32, rig.channel.token_id, .little);
    try bw.writeInt(u32, 901, .little);
    rig.channel.request_id += 1;
    try bw.writeInt(u32, rig.channel.request_id, .little);

    var e = encoding.Encoder.init(&bw);
    try e.encodeNodeId(services.type_id.activate_session_request);
    try services.encodeRequestHeader(&e, rig.header(rig.authToken()));
    try services.encodeSignatureData(&e, .{ .algorithm = null, .signature = null });
    try bw.writeInt(i32, -1, .little); // ClientSoftwareCertificates
    try bw.writeInt(i32, -1, .little); // LocaleIds
    // UserIdentityToken: a byte-string ExtensionObject with an absurd length.
    try e.encodeNodeId(services.type_id.anonymous_identity_token);
    try bw.writeByte(0x01); // encoding: byte string
    try bw.writeInt(i32, 1 << 30, .little);
    try bw.writeAll("short");
    try rig.client_conn.sendChunk(.{
        .message_type = .message,
        .chunk_type = .final,
        .message_size = 8 + @as(u32, @intCast(bw.buffered().len)),
    }, bw.buffered());
    try rig.pump();
    try testing.expect(!rig.conn.isClosed());

    rig.aimReader();
    try testing.expectError(error.ServiceFault, rig.channel.recvService(
        .message,
        services.ActivateSessionResponse,
        services.type_id.activate_session_response,
        services.decodeActivateSessionResponse,
        services.result_fns.activate_session,
    ));
    try testing.expectEqual(status.bad_decoding_error, rig.channel.last_service_result);
}

/// `testkit.fuzz.seed`: a corpus entry is NOT the byte script. `Smith.slice`
/// reads a little-endian `u32` length first, so a raw frame handed to the
/// corpus would arrive at `feed` minus its own transport header.
const seed = @import("testkit").fuzz.seed;

/// A HELLO chunk byte-for-byte as `TestRig.handshake` sends one — the 8-octet
/// transport header, then ProtocolVersion / ReceiveBufferSize /
/// SendBufferSize / MaxMessageSize / MaxChunkCount and the EndpointUrl.
///
/// It is spelled out here rather than reused from `handshake` because the
/// corpus has to be a byte string: this is the ONLY input that gets the cold
/// connection past `bad_tcp_message_type_invalid`, and random octets produce
/// the three ASCII letters `HEL` with probability 2^-24 per draw.
const hello_frame = blk: {
    const body_len = 5 * 4 + 4 + test_endpoint_url.len;
    var f: [8 + body_len]u8 = undefined;
    f[0..3].* = "HEL".*;
    f[3] = @backingInt(transport.ChunkType.final);
    std.mem.writeInt(u32, f[4..8], f.len, .little);
    std.mem.writeInt(u32, f[8..12], 0, .little); // ProtocolVersion
    std.mem.writeInt(u32, f[12..16], 65536, .little); // ReceiveBufferSize
    std.mem.writeInt(u32, f[16..20], 65536, .little); // SendBufferSize
    std.mem.writeInt(u32, f[20..24], 0, .little); // MaxMessageSize
    std.mem.writeInt(u32, f[24..28], 0, .little); // MaxChunkCount
    std.mem.writeInt(i32, f[28..32], @intCast(test_endpoint_url.len), .little);
    f[32..].* = test_endpoint_url.*;
    break :blk f;
};

/// `MSG` whose declared size (3) is smaller than the 8-octet header itself —
/// `bad_tcp_message_type_invalid`, lifted from the hostile-framing test.
const msg_size_below_header = blk: {
    var f: [8]u8 = undefined;
    f[0..3].* = "MSG".*;
    f[3] = @backingInt(transport.ChunkType.final);
    std.mem.writeInt(u32, f[4..8], 3, .little);
    break :blk f;
};

/// `MSG` claiming 20 octets while 40 arrive: the framing the server reads is
/// garbage and the SecureChannelId it finds belongs to no channel.
const msg_under_claiming = blk: {
    var f: [40]u8 = @splat(0xAA);
    f[0..3].* = "MSG".*;
    f[3] = @backingInt(transport.ChunkType.final);
    std.mem.writeInt(u32, f[4..8], 20, .little);
    break :blk f;
};

/// Byte scripts for `fuzzConnection`, in the format `Smith.slice` reads.
///
/// ⚠ The FIRST octet of each script is the connect/no-connect knob, not
/// payload. It is inside the byte draw on purpose: a knob drawn after the byte
/// draw is dead on a corpus replay, because `Smith` discards the rest of the
/// input on the first short read and every later draw returns its minimum.
/// That is exactly how `smith.value(bool)` here was always `false`, so
/// `rig.connect()` had **never run once** outside `--fuzz` and the service
/// layer this target names was unreachable.
const connection_seeds = [_][]const u8{
    seed(&[_]u8{0x00} ++ hello_frame), // cold connection, HELLO → ACKNOWLEDGE
    seed(&[_]u8{0x01} ++ hello_frame), // a second HELLO on a live session
    seed(&[_]u8{0x01} ++ msg_size_below_header), // live session, bad_tcp_message_type_invalid
    seed(&[_]u8{0x00} ++ msg_size_below_header), // the same before the handshake
    seed(&[_]u8{0x01} ++ msg_under_claiming), // live session, unknown SecureChannelId
    seed(&[_]u8{0x00} ++ "GET / HTTP/1.1\r\n\r\n".*), // a wrong protocol entirely
    seed(&[_]u8{0x01}), // live session, nothing fed: the pure `tick` path
    seed(&[_]u8{0x00}), // the collapsed harness's one and only input, kept deliberately
};

test "fuzz: arbitrary bytes never crash or hang the connection state machine" {
    try std.testing.fuzz({}, fuzzConnection, .{ .corpus = &connection_seeds });
}

fn fuzzConnection(_: void, smith: *std.testing.Smith) anyerror!void {
    const gpa = testing.allocator;
    var script: [1024]u8 = undefined;
    // ⚠ The byte draw comes FIRST and in ONE `smith.slice` call. It used to be
    // `smith.value(bool)`, then four rounds of `smith.bytes(&buf)` followed by
    // `smith.valueRangeAtMost(u16, 0, 512)`. A ranged `Smith` draw reads eight
    // octets as a little-endian u64 and returns the range MINIMUM when fewer
    // remain, and `bool` is a 1-bit range — so outside `--fuzz` the bool was
    // `false`, `connect()` never ran, and all four `len`s were 0. This target
    // fed the connection state machine NOTHING, four times, from a cold rig,
    // for its entire existence. Measured 2026-09-07 over the corpus above:
    // **0 of 8 scripts fed a byte and 0 produced a reply before; 8 of 8 feed
    // and 6 produce a reply after, 4 of them from a live session.**
    const n: usize = smith.slice(&script);
    const live_session = n != 0 and (script[0] & 1) == 1;
    const feed_bytes = if (n == 0) script[0..0] else script[1..n];

    var rig: TestRig = undefined;
    try rig.init(gpa, TestRig.defaultConfig());
    defer rig.deinit();
    if (live_session) rig.connect() catch {};

    var out = std.Io.Writer.Allocating.init(gpa);
    defer out.deinit();

    var round: usize = 0;
    var off: usize = 0;
    while (round < 4) : (round += 1) {
        const chunk = @min(feed_bytes.len - off, @as(usize, 512));
        rig.conn.feed(feed_bytes[off..][0..chunk], &out.writer, @intCast(round * 100)) catch |err| switch (err) {
            error.OutOfMemory, error.WriteFailed, error.ValueTooLarge, error.ResponseTooLarge => {},
        };
        off += chunk;
        rig.conn.tick(&out.writer, @intCast(round * 100)) catch |err| switch (err) {
            error.OutOfMemory, error.WriteFailed, error.ValueTooLarge, error.ResponseTooLarge => {},
        };
        out.clearRetainingCapacity();
    }
}

test "corpus: every connection script is fed, and the reply count is pinned" {
    // ⭐ The measurement, executable rather than written in a comment. Two
    // things nothing else in this module holds: a script longer than the
    // harness's buffer reads back EMPTY (`Smith.slice` falls back to the range
    // minimum), silently; and the number of scripts that make the server WRITE
    // something — which the empty input cannot do, so it is a statement about
    // reach and not about what the transport happens to tolerate.
    var fed: usize = 0;
    var replied: usize = 0;
    var live: usize = 0;
    for (connection_seeds) |sd| {
        var smith: std.testing.Smith = .{ .in = sd };
        var script: [1024]u8 = undefined;
        const n: usize = smith.slice(&script);
        const live_session = n != 0 and (script[0] & 1) == 1;
        const feed_bytes = if (n == 0) script[0..0] else script[1..n];
        if (n != 0) fed += 1;
        if (live_session) live += 1;

        var rig: TestRig = undefined;
        try rig.init(testing.allocator, TestRig.defaultConfig());
        defer rig.deinit();
        if (live_session) rig.connect() catch {};

        var out = std.Io.Writer.Allocating.init(testing.allocator);
        defer out.deinit();
        rig.conn.feed(feed_bytes, &out.writer, 0) catch |err| switch (err) {
            error.OutOfMemory, error.WriteFailed, error.ValueTooLarge, error.ResponseTooLarge => {},
        };
        rig.conn.tick(&out.writer, 0) catch |err| switch (err) {
            error.OutOfMemory, error.WriteFailed, error.ValueTooLarge, error.ResponseTooLarge => {},
        };
        if (out.writer.buffered().len != 0) replied += 1;
    }
    try testing.expectEqual(connection_seeds.len, fed);
    // Measured 2026-09-07: with the collapsed draws, 0 scripts carried a byte,
    // 0 sessions were live and 0 replies came back — the same empty feed on a
    // cold rig, every time. After:
    try testing.expectEqual(@as(usize, 6), replied);
    try testing.expectEqual(@as(usize, 4), live);
}

test "hostile: a continuation point from another session on the same channel is rejected" {
    var rig: TestRig = undefined;
    try rig.init(testing.allocator, TestRig.defaultConfig());
    defer rig.deinit();
    try rig.connect();

    // Session A takes a continuation point.
    const descriptions = [_]services.BrowseDescription{.{
        .node_id = nodestore.n0(nodestore.id.root_folder),
        .browse_direction = .both,
        .reference_type_id = services.null_node_id,
        .include_subtypes = true,
        .node_class_mask = 0,
        .result_mask = nodestore.result_mask.all,
    }};
    const first = try rig.call(
        .message,
        services.type_id.browse_request,
        services.BrowseRequest,
        .{ .request_header = rig.header(rig.authToken()), .view = services.no_view, .requested_max_references_per_node = 1, .nodes_to_browse = &descriptions },
        services.encodeBrowseRequest,
        services.BrowseResponse,
        services.type_id.browse_response,
        services.decodeBrowseResponse,
        services.result_fns.browse,
    );
    defer services.freeBrowseResponse(rig.gpa, first);
    var point_buf: [8]u8 = undefined;
    const point = first.results.?[0].continuation_point.?;
    @memcpy(point_buf[0..point.len], point);
    const session_a_point = point_buf[0..point.len];

    // Session B is created on the same SecureChannel and activated.
    try rig.createSession();
    var token_buf: [128]u8 = undefined;
    try rig.activateSession(try rig.anonymousToken(&token_buf));
    try testing.expectEqual(@as(usize, 2), rig.srv.sessionCount());

    // Session B may not continue session A's browse.
    const points = [_]?[]const u8{session_a_point};
    const response = try rig.call(
        .message,
        services.type_id.browse_next_request,
        services.BrowseNextRequest,
        .{ .request_header = rig.header(rig.authToken()), .release_continuation_points = false, .continuation_points = &points },
        services.encodeBrowseNextRequest,
        services.BrowseNextResponse,
        services.type_id.browse_next_response,
        services.decodeBrowseNextResponse,
        services.result_fns.browse_next,
    );
    defer services.freeBrowseNextResponse(rig.gpa, response);
    try testing.expectEqual(status.bad_continuation_point_invalid, response.results.?[0].status_code);
}

test "hostile: a chunk header whose size disagrees with the bytes that follow" {
    // (a) Under-claiming: the header says 20 bytes but 40 arrive, so the
    // framing the server reads is garbage — the SecureChannelId it finds
    // belongs to no channel, and the connection is dropped rather than the
    // trailing bytes being re-interpreted as a request.
    {
        var rig: TestRig = undefined;
        try rig.init(testing.allocator, TestRig.defaultConfig());
        defer rig.deinit();
        try rig.handshake();
        try rig.openChannel();

        var frame: [40]u8 = undefined;
        @memset(&frame, 0xAA);
        frame[0..3].* = "MSG".*;
        frame[3] = @backingInt(transport.ChunkType.final);
        std.mem.writeInt(u32, frame[4..8], 20, .little); // claims 20, sends 40
        try rig.conn.feed(&frame, &rig.server_out.writer, 0);
        try rig.expectTransportError(status.bad_tcp_secure_channel_unknown);
    }
    // (b) A size smaller than the 8-byte header itself.
    {
        var rig: TestRig = undefined;
        try rig.init(testing.allocator, TestRig.defaultConfig());
        defer rig.deinit();
        try rig.handshake();

        var frame: [8]u8 = undefined;
        frame[0..3].* = "MSG".*;
        frame[3] = @backingInt(transport.ChunkType.final);
        std.mem.writeInt(u32, frame[4..8], 3, .little); // smaller than the header
        try rig.conn.feed(&frame, &rig.server_out.writer, 0);
        try rig.expectTransportError(status.bad_tcp_message_type_invalid);
    }
    // (c) A size just large enough for the SecureChannelId and nothing else:
    // the declared length disagrees with the framing the message type
    // requires.
    {
        var rig: TestRig = undefined;
        try rig.init(testing.allocator, TestRig.defaultConfig());
        defer rig.deinit();
        try rig.handshake();
        try rig.openChannel();

        var frame: [12]u8 = undefined;
        frame[0..3].* = "MSG".*;
        frame[3] = @backingInt(transport.ChunkType.final);
        std.mem.writeInt(u32, frame[4..8], 12, .little);
        std.mem.writeInt(u32, frame[8..12], rig.channel.channel_id, .little);
        try rig.conn.feed(&frame, &rig.server_out.writer, 0);
        try rig.expectTransportError(status.bad_tcp_internal_error);
    }
}

// ── SecurityPolicy#Basic256Sha256, server side ──────────────────────────────

test "secure: a #None channel is refused when no endpoint advertises #None" {
    // Regression for a CRITICAL security-policy downgrade. `endpointOffers` is
    // documented as "The gate every `OpenSecureChannel` passes through", and
    // `Config.endpoints` as "**This list is the authority**" — but the gate sat
    // only on the SECURED branch of `handleOpenSecureChannel`. A server built
    // the documented way for a secured deployment, advertising Basic256Sha256
    // at Sign and SignAndEncrypt and no `#None` endpoint at all, still accepted
    // a `#None` SecureChannel; and because `CreateSession` and
    // `ActivateSession` gate their certificate and `ClientSignature` checks on
    // `sec_mode != .none`, both were then skipped. The result was an anonymous
    // peer reading and writing in the clear against a server configured to
    // permit neither.
    //
    // `secureTestEndpoints` puts the None endpoint in slot 0, so slicing it off
    // is exactly the deployment in question.
    const gpa = testing.allocator;
    var prng = std.Random.DefaultCsprng.init(@as([32]u8, @splat(0x11)));
    const pki = try TestPki.init(gpa, &prng, .{});
    defer pki.deinit(gpa);
    var endpoint_buf: [3]services.EndpointDescription = undefined;
    const all = secureTestEndpoints(&endpoint_buf, pki.server.certificate_der);
    const secure_only = all[1..];
    // The premise, asserted rather than assumed: nothing left offers #None.
    for (secure_only) |ep| {
        try testing.expect(!std.mem.eql(u8, ep.security_policy_uri.?, services.security_policy_none_uri));
    }

    var rig: TestRig = undefined;
    try rig.init(gpa, secureTestConfig(secure_only, pki));
    defer rig.deinit();
    // `connect()` is the plain #None path a discovering client uses. It must
    // not get past the channel now.
    try testing.expectError(error.ServiceFault, rig.connect());
}

test "secure: GetEndpoints advertises None + Sign + SignAndEncrypt with certificates and levels" {
    const gpa = testing.allocator;
    var prng = std.Random.DefaultCsprng.init(@as([32]u8, @splat(0x11)));
    const pki = try TestPki.init(gpa, &prng, .{});
    defer pki.deinit(gpa);
    var endpoint_buf: [3]services.EndpointDescription = undefined;
    const endpoints = secureTestEndpoints(&endpoint_buf, pki.server.certificate_der);

    var rig: TestRig = undefined;
    try rig.init(gpa, secureTestConfig(endpoints, pki));
    defer rig.deinit();
    try rig.connect(); // over the plain None endpoint, as a client discovering

    const response = try rig.call(
        .message,
        services.type_id.get_endpoints_request,
        services.GetEndpointsRequest,
        .{
            .request_header = rig.header(services.null_node_id),
            .endpoint_url = test_endpoint_url,
            .locale_ids = null,
            .profile_uris = null,
        },
        services.encodeGetEndpointsRequest,
        services.GetEndpointsResponse,
        services.type_id.get_endpoints_response,
        services.decodeGetEndpointsResponse,
        services.result_fns.get_endpoints,
    );
    defer services.freeGetEndpointsResponse(gpa, response);

    const eps = response.endpoints.?;
    try testing.expectEqual(@as(usize, 3), eps.len);

    // 1. None — server certificate published (so the username token can be
    //    encrypted to it), SecurityLevel 0, encrypted username policy.
    try testing.expectEqual(services.MessageSecurityMode.none, eps[0].security_mode);
    try testing.expectEqualStrings(services.security_policy_none_uri, eps[0].security_policy_uri.?);
    try testing.expectEqual(@as(u8, 0), eps[0].security_level);
    try testing.expectEqualSlices(u8, pki.server.certificate_der, eps[0].server_certificate.?);
    try testing.expectEqualStrings(encrypted_user_name_policy_id, eps[0].user_identity_tokens.?[1].policy_id.?);
    try testing.expectEqualStrings(services.security_policy_basic256sha256_uri, eps[0].user_identity_tokens.?[1].security_policy_uri.?);

    // 2. Basic256Sha256 / Sign — the channel signs but does not encrypt, so
    //    the username policy must still encrypt the password itself.
    try testing.expectEqual(services.MessageSecurityMode.sign, eps[1].security_mode);
    try testing.expectEqualStrings(services.security_policy_basic256sha256_uri, eps[1].security_policy_uri.?);
    try testing.expectEqual(@as(u8, 10), eps[1].security_level);
    try testing.expectEqualStrings(encrypted_user_name_policy_id, eps[1].user_identity_tokens.?[1].policy_id.?);

    // 3. Basic256Sha256 / SignAndEncrypt — highest SecurityLevel; the channel
    //    already encrypts, so a #None user-token policy is correct here.
    try testing.expectEqual(services.MessageSecurityMode.sign_and_encrypt, eps[2].security_mode);
    try testing.expectEqual(@as(u8, 20), eps[2].security_level);
    try testing.expectEqualStrings(user_name_policy_id, eps[2].user_identity_tokens.?[1].policy_id.?);
    try testing.expectEqualStrings(services.security_policy_none_uri, eps[2].user_identity_tokens.?[1].security_policy_uri.?);

    // Every endpoint names the opc.tcp binary transport profile.
    for (eps) |ep| try testing.expectEqualStrings(transport_profile_uri, ep.transport_profile_uri.?);

    // And the list really is the authority the OPN gate consults.
    const cfg = secureTestConfig(endpoints, pki);
    try testing.expect(endpointOffers(cfg, services.security_policy_basic256sha256_uri, .sign));
    try testing.expect(endpointOffers(cfg, services.security_policy_basic256sha256_uri, .sign_and_encrypt));
    try testing.expect(endpointOffers(cfg, services.security_policy_none_uri, .none));
    try testing.expect(!endpointOffers(cfg, "http://opcfoundation.org/UA/SecurityPolicy#Aes256_Sha256_RsaPss", .sign));
}

test "secure: Basic256Sha256 end-to-end at Sign and at SignAndEncrypt" {
    const gpa = testing.allocator;
    for ([_]services.MessageSecurityMode{ .sign, .sign_and_encrypt }) |mode| {
        var prng = std.Random.DefaultCsprng.init(@as([32]u8, @splat(0x22)));
        const pki = try TestPki.init(gpa, &prng, .{});
        defer pki.deinit(gpa);
        var endpoint_buf: [3]services.EndpointDescription = undefined;
        const endpoints = secureTestEndpoints(&endpoint_buf, pki.server.certificate_der);

        var rig: TestRig = undefined;
        try rig.init(gpa, secureTestConfig(endpoints, pki));
        defer rig.deinit();
        try rig.connectSecure(mode, &pki);

        // The channel really is secured on the server side.
        try testing.expectEqual(mode, rig.conn.sec_mode);
        try testing.expectEqual(security.SecurityPolicy.basic256sha256, rig.conn.sec_policy);
        try testing.expect(rig.conn.keys != null);
        try testing.expectEqualSlices(u8, pki.client.certificate_der, rig.conn.client_certificate.?);

        // Read a value over the secured channel.
        {
            const ids = [_]services.ReadValueId{.{
                .node_id = rig.answer_id,
                .attribute_id = services.attribute_id.value,
                .index_range = null,
                .data_encoding = .{ .namespace_index = 0, .name = null },
            }};
            const response = try rig.call(
                .message,
                services.type_id.read_request,
                services.ReadRequest,
                .{
                    .request_header = rig.header(rig.authToken()),
                    .max_age = 0,
                    .timestamps_to_return = .both,
                    .nodes_to_read = &ids,
                },
                services.encodeReadRequest,
                services.ReadResponse,
                services.type_id.read_response,
                services.decodeReadResponse,
                services.result_fns.read,
            );
            defer services.freeReadResponse(gpa, response);
            try testing.expectEqual(@as(i32, 42), response.results.?[0].value.?.scalar.int32);
        }

        // Write, then read it back — proves both directions of the symmetric
        // path, not just responses.
        {
            const writes = [_]services.WriteValue{.{
                .node_id = rig.answer_id,
                .attribute_id = services.attribute_id.value,
                .index_range = null,
                .value = .{ .value = .{ .scalar = .{ .int32 = 4242 } }, .status = null, .source_timestamp = null, .server_timestamp = null },
            }};
            const response = try rig.call(
                .message,
                services.type_id.write_request,
                services.WriteRequest,
                .{ .request_header = rig.header(rig.authToken()), .nodes_to_write = &writes },
                services.encodeWriteRequest,
                services.WriteResponse,
                services.type_id.write_response,
                services.decodeWriteResponse,
                services.result_fns.write,
            );
            defer services.freeWriteResponse(gpa, response);
            try testing.expectEqual(status.good, response.results.?[0]);
        }
        {
            const ids = [_]services.ReadValueId{.{
                .node_id = rig.answer_id,
                .attribute_id = services.attribute_id.value,
                .index_range = null,
                .data_encoding = .{ .namespace_index = 0, .name = null },
            }};
            const response = try rig.call(
                .message,
                services.type_id.read_request,
                services.ReadRequest,
                .{
                    .request_header = rig.header(rig.authToken()),
                    .max_age = 0,
                    .timestamps_to_return = .both,
                    .nodes_to_read = &ids,
                },
                services.encodeReadRequest,
                services.ReadResponse,
                services.type_id.read_response,
                services.decodeReadResponse,
                services.result_fns.read,
            );
            defer services.freeReadResponse(gpa, response);
            try testing.expectEqual(@as(i32, 4242), response.results.?[0].value.?.scalar.int32);
        }

        // Browse — a bigger response, which is where multi-chunk secured
        // framing would break if `maxSymmetricPayload` were wrong.
        {
            const descs = [_]services.BrowseDescription{.{
                .node_id = nodestore.n0(nodestore.id.objects_folder),
                .browse_direction = .forward,
                .reference_type_id = services.null_node_id,
                .include_subtypes = true,
                .node_class_mask = 0,
                .result_mask = 63,
            }};
            const response = try rig.call(
                .message,
                services.type_id.browse_request,
                services.BrowseRequest,
                .{
                    .request_header = rig.header(rig.authToken()),
                    .view = .{ .view_id = services.null_node_id, .timestamp = 0, .view_version = 0 },
                    .requested_max_references_per_node = 0,
                    .nodes_to_browse = &descs,
                },
                services.encodeBrowseRequest,
                services.BrowseResponse,
                services.type_id.browse_response,
                services.decodeBrowseResponse,
                services.result_fns.browse,
            );
            defer services.freeBrowseResponse(gpa, response);
            try testing.expect(response.results.?[0].references.?.len > 0);
        }

        // A subscription + Publish over the secured channel: the server also
        // *originates* secured chunks from `tick`, not only replies.
        {
            const sub = try createSubscription(&rig, 100, 3);
            try testing.expectEqual(status.good, sub.response_header.service_result);
            const item = try rigCreateMonitoredItem(&rig, sub.subscription_id, rig.answer_id, 7);
            defer services.freeCreateMonitoredItemsResponse(gpa, item);
            try testing.expectEqual(status.good, item.results.?[0].status_code);
            _ = try parkPublish(&rig, &.{});
            try rig.tick(200);
            const pub_response = try readParkedPublish(&rig);
            defer services.freePublishResponse(gpa, pub_response);
            try testing.expectEqual(sub.subscription_id, pub_response.subscription_id);
            try testing.expect(pub_response.notification_message.notification_data.?.len > 0);
        }
    }
}

test "secure: Aes128_Sha256_RsaOaep and Aes256_Sha256_RsaPss end-to-end at Sign and at SignAndEncrypt" {
    const gpa = testing.allocator;
    for ([_]security.SecurityPolicy{ .aes128_sha256_rsaoaep, .aes256_sha256_rsapss }) |policy| {
        for ([_]services.MessageSecurityMode{ .sign, .sign_and_encrypt }) |mode| {
            var prng = std.Random.DefaultCsprng.init(@as([32]u8, @splat(0x23)));
            const pki = try TestPki.init(gpa, &prng, .{});
            defer pki.deinit(gpa);
            const endpoints = [_]services.EndpointDescription{
                secureEndpointFor(policy, test_endpoint_url, test_app, .sign, pki.server.certificate_der, 10),
                secureEndpointFor(policy, test_endpoint_url, test_app, .sign_and_encrypt, pki.server.certificate_der, 20),
            };
            try testing.expectEqualStrings(policy.uri(), endpoints[0].security_policy_uri.?);

            var rig: TestRig = undefined;
            try rig.init(gpa, secureTestConfig(&endpoints, pki));
            defer rig.deinit();
            rig.policy = policy;
            // The server signature (CreateSession) is checked against the
            // policy's algorithm in `createSessionSecure`, the client's
            // (ActivateSession) by the server.
            try rig.connectSecure(mode, &pki);
            try testing.expectEqual(mode, rig.conn.sec_mode);
            try testing.expectEqual(policy, rig.conn.sec_policy);
            try testing.expectEqual(@as(u8, @intCast(policy.encryptingKeyLen())), rig.conn.keys.?.encrypting_key_len);

            // Write, then read back: both directions of the symmetric path.
            const writes = [_]services.WriteValue{.{
                .node_id = rig.answer_id,
                .attribute_id = services.attribute_id.value,
                .index_range = null,
                .value = .{ .value = .{ .scalar = .{ .int32 = 4343 } }, .status = null, .source_timestamp = null, .server_timestamp = null },
            }};
            const wr = try rig.call(
                .message,
                services.type_id.write_request,
                services.WriteRequest,
                .{ .request_header = rig.header(rig.authToken()), .nodes_to_write = &writes },
                services.encodeWriteRequest,
                services.WriteResponse,
                services.type_id.write_response,
                services.decodeWriteResponse,
                services.result_fns.write,
            );
            defer services.freeWriteResponse(gpa, wr);
            try testing.expectEqual(status.good, wr.results.?[0]);
            const ids = [_]services.ReadValueId{.{
                .node_id = rig.answer_id,
                .attribute_id = services.attribute_id.value,
                .index_range = null,
                .data_encoding = .{ .namespace_index = 0, .name = null },
            }};
            const rd = try rig.call(
                .message,
                services.type_id.read_request,
                services.ReadRequest,
                .{
                    .request_header = rig.header(rig.authToken()),
                    .max_age = 0,
                    .timestamps_to_return = .both,
                    .nodes_to_read = &ids,
                },
                services.encodeReadRequest,
                services.ReadResponse,
                services.type_id.read_response,
                services.decodeReadResponse,
                services.result_fns.read,
            );
            defer services.freeReadResponse(gpa, rd);
            try testing.expectEqual(@as(i32, 4343), rd.results.?[0].value.?.scalar.int32);
        }
    }
}

test "secure negatives: a policy no endpoint offers, and a client signature of another policy's algorithm" {
    const gpa = testing.allocator;
    var prng = std.Random.DefaultCsprng.init(@as([32]u8, @splat(0x24)));
    const pki = try TestPki.init(gpa, &prng, .{});
    defer pki.deinit(gpa);
    // Only Aes256_Sha256_RsaPss offered: a Basic256Sha256 or an
    // Aes128_Sha256_RsaOaep OpenSecureChannel is refused.
    const endpoints = [_]services.EndpointDescription{
        secureEndpointFor(.aes256_sha256_rsapss, test_endpoint_url, test_app, .sign_and_encrypt, pki.server.certificate_der, 20),
    };
    for ([_]security.SecurityPolicy{ .basic256sha256, .aes128_sha256_rsaoaep }) |policy| {
        var rig: TestRig = undefined;
        try rig.init(gpa, secureTestConfig(&endpoints, pki));
        defer rig.deinit();
        rig.policy = policy;
        try rig.handshake();
        rig.armSecurity(.sign_and_encrypt, &pki.client, pki.server.certificate_der);
        var nonce: [32]u8 = @splat(0x5D);
        try rig.sendOpenSecure(.sign_and_encrypt, .issue, &nonce);
        try rig.expectTransportError(status.bad_security_mode_rejected);
    }
    // On an Aes256_Sha256_RsaPss channel, an ActivateSession signed with
    // RSA-PKCS1v1.5 (Basic256Sha256's algorithm) is refused.
    var rig: TestRig = undefined;
    try rig.init(gpa, secureTestConfig(&endpoints, pki));
    defer rig.deinit();
    rig.policy = .aes256_sha256_rsapss;
    try rig.handshake();
    rig.armSecurity(.sign_and_encrypt, &pki.client, pki.server.certificate_der);
    _ = try rig.openChannelSecure(.sign_and_encrypt, .issue, 600_000);
    try rig.createSessionSecure(pki.client, pki.server.certificate_der);
    rig.policy = .basic256sha256;
    var sig_buf: []u8 = &.{};
    const sig = try rig.clientSignature(pki.client, pki.server.certificate_der, &rig.server_nonce, &sig_buf);
    defer rig.gpa.free(sig_buf);
    var token_buf: [128]u8 = undefined;
    try testing.expectError(error.ServiceFault, rig.activateSessionSecure(sig, try rig.anonymousToken(&token_buf)));
    try testing.expectEqual(status.bad_application_signature_invalid, rig.channel.last_service_result);
}

test "secure: token renewal keeps the old token alive for the overlap, then stops" {
    const gpa = testing.allocator;
    var prng = std.Random.DefaultCsprng.init(@as([32]u8, @splat(0x33)));
    const pki = try TestPki.init(gpa, &prng, .{});
    defer pki.deinit(gpa);
    var endpoint_buf: [3]services.EndpointDescription = undefined;
    const endpoints = secureTestEndpoints(&endpoint_buf, pki.server.certificate_der);
    var config = secureTestConfig(endpoints, pki);
    config.security.?.token_renewal_overlap_ms = 5_000;

    var rig: TestRig = undefined;
    try rig.init(gpa, config);
    defer rig.deinit();
    try rig.connectSecure(.sign_and_encrypt, &pki);

    const first_token = rig.conn.token_id;
    const first_keys = rig.conn.keys.?;

    // Renew. New TokenId, new keys, same channel.
    rig.now_ms = 1_000;
    const renewed = try rig.openChannelSecure(.sign_and_encrypt, .renew, 600_000);
    try testing.expect(renewed.token_id != first_token);
    try testing.expectEqual(rig.conn.channel_id, renewed.channel_id);
    try testing.expect(!std.mem.eql(u8, std.mem.asBytes(&first_keys), std.mem.asBytes(&rig.conn.keys.?)));
    try testing.expectEqual(first_token, rig.conn.prev_token_id);
    try testing.expectEqual(@as(i64, 6_000), rig.conn.prev_token_valid_until_ms); // 1000 + 5000 overlap

    // A request still riding the OLD token, inside the overlap, must work —
    // this is the case a server that drops the old token instantly breaks.
    // Sent with the old token and the old keys, then read back with the new
    // ones: exactly what a real client does with a request that was already
    // in flight when the renewal response landed (§6.7.6 — the server moves
    // to the new token for its own messages the moment it issues it, while
    // still *accepting* the old one).
    {
        var forge = rig.channel;
        forge.token_id = first_token;
        forge.security.?.keys = first_keys;
        rig.now_ms = 4_000;
        forge.sendService(
            .message,
            services.type_id.read_request,
            services.ReadRequest,
            .{
                .request_header = forge.nextRequestHeader(rig.authToken(), 10_000),
                .max_age = 0,
                .timestamps_to_return = .both,
                .nodes_to_read = &[_]services.ReadValueId{.{
                    .node_id = rig.answer_id,
                    .attribute_id = services.attribute_id.value,
                    .index_range = null,
                    .data_encoding = .{ .namespace_index = 0, .name = null },
                }},
            },
            services.encodeReadRequest,
        ) catch unreachable;
        try rig.pump();
        // The client half has already switched to the new token's keys.
        rig.channel.request_id = forge.request_id;
        rig.channel.sequence_number = forge.sequence_number;
        rig.aimReader();
        const response = try rig.channel.recvService(
            .message,
            services.ReadResponse,
            services.type_id.read_response,
            services.decodeReadResponse,
            services.result_fns.read,
        );
        defer services.freeReadResponse(gpa, response);
        rig.clearServerOut();
        try testing.expectEqual(@as(i32, 42), response.results.?[0].value.?.scalar.int32);
    }

    // Past the overlap the old token is gone.
    {
        rig.channel.token_id = first_token;
        rig.channel.security.?.keys = first_keys;
        rig.now_ms = 6_001;
        rig.channel.sendService(
            .message,
            services.type_id.read_request,
            services.ReadRequest,
            .{
                .request_header = rig.header(rig.authToken()),
                .max_age = 0,
                .timestamps_to_return = .both,
                .nodes_to_read = &[_]services.ReadValueId{.{
                    .node_id = rig.answer_id,
                    .attribute_id = services.attribute_id.value,
                    .index_range = null,
                    .data_encoding = .{ .namespace_index = 0, .name = null },
                }},
            },
            services.encodeReadRequest,
        ) catch unreachable;
        try rig.pump();
        try rig.expectTransportError(status.bad_secure_channel_token_unknown);
    }
}

// Review 2026-10-06, H1. A `SecurityPolicy#None` channel "renewed" by a
// Basic256Sha256 OPN used to be accepted: the renew branch moved the None
// token into `prev_token_id` with `prev_keys = c.keys`, which is `null` on a
// None channel. A MSG naming that previous token inside the overlap window then
// reached `c.prev_keys.?` in `openSymmetricChunk` — a remote panic in Debug and
// ReleaseSafe (and a garbage key read in ReleaseFast) from any peer that holds
// any self-signed certificate, on any server whose endpoint list advertises
// `#None` beside a secured endpoint. A renewal must keep the channel's policy.
test "secure: a None channel cannot be renewed into Basic256Sha256 (H1)" {
    const gpa = testing.allocator;
    var prng = std.Random.DefaultCsprng.init(@as([32]u8, @splat(0x3A)));
    const pki = try TestPki.init(gpa, &prng, .{});
    defer pki.deinit(gpa);
    var endpoint_buf: [3]services.EndpointDescription = undefined;
    const endpoints = secureTestEndpoints(&endpoint_buf, pki.server.certificate_der);
    var rig: TestRig = undefined;
    try rig.init(gpa, secureTestConfig(endpoints, pki));
    defer rig.deinit();

    try rig.handshake();
    try rig.openChannel(); // SecurityPolicy#None, issue
    const none_token = rig.conn.token_id;
    try testing.expect(none_token != 0);
    try testing.expect(rig.conn.keys == null);

    // The same channel id, now under Basic256Sha256 as a `renew`.
    rig.armSecurity(.sign, &pki.client, pki.server.certificate_der);
    var client_nonce: [32]u8 = undefined;
    prng.random().bytes(&client_nonce);
    try rig.sendOpenSecure(.sign, .renew, &client_nonce);
    if (!rig.conn.isClosed()) {
        // Pre-fix path: the renewal was granted. A MSG on the superseded None
        // token is what then reached `prev_keys.?`.
        rig.clearServerOut();
        rig.channel.token_id = none_token;
        rig.channel.security.?.keys = security.deriveKeys(&client_nonce, &client_nonce, .basic256sha256);
        try rig.channel.sendService(.message, services.type_id.read_request, services.ReadRequest, .{
            .request_header = rig.header(services.null_node_id),
            .max_age = 0,
            .timestamps_to_return = .both,
            .nodes_to_read = null,
        }, services.encodeReadRequest);
        try rig.pump();
        return error.TestUnexpectedRenewalAccepted;
    }
    try rig.expectTransportError(status.bad_security_policy_rejected);
}

// Review 2026-10-06, M1. The SequenceHeader of a secured chunk was read and
// discarded, so a MSG chunk captured off the wire verified again when played
// back: same channel, same token, same keys, valid HMAC. An on-path attacker
// could re-execute a client's Write or Call as often as the token lived.
// OPC 10000-6 §6.7.2.4 makes the SequenceNumber the replay defence; open62541
// and asyncua both demand exactly `previous + 1` (with the wrap below 1024).
test "secure: a replayed MSG chunk is refused by its SequenceNumber (M1)" {
    const gpa = testing.allocator;
    var prng = std.Random.DefaultCsprng.init(@as([32]u8, @splat(0x3B)));
    const pki = try TestPki.init(gpa, &prng, .{});
    defer pki.deinit(gpa);
    var endpoint_buf: [3]services.EndpointDescription = undefined;
    const endpoints = secureTestEndpoints(&endpoint_buf, pki.server.certificate_der);
    var rig: TestRig = undefined;
    try rig.init(gpa, secureTestConfig(endpoints, pki));
    defer rig.deinit();
    try rig.connectSecure(.sign_and_encrypt, &pki);

    try rig.channel.sendService(.message, services.type_id.write_request, services.WriteRequest, .{
        .request_header = rig.header(rig.authToken()),
        .nodes_to_write = &[_]services.WriteValue{.{
            .node_id = rig.answer_id,
            .attribute_id = services.attribute_id.value,
            .index_range = null,
            .value = .{ .value = .{ .scalar = .{ .int32 = 7 } } },
        }},
    }, services.encodeWriteRequest);
    const captured = try gpa.dupe(u8, rig.client_out.written());
    defer gpa.free(captured);
    try rig.pump();
    try testing.expect(!rig.conn.isClosed());
    rig.clearServerOut();

    // The very same bytes again.
    try rig.conn.feed(captured, &rig.server_out.writer, rig.now_ms);
    try rig.expectTransportError(status.bad_security_checks_failed);
}

test "secure: SequenceNumber wrap acceptance (M1)" {
    try testing.expect(sequenceFollows(41, 42));
    try testing.expect(!sequenceFollows(42, 42)); // replay
    try testing.expect(!sequenceFollows(42, 41)); // older
    try testing.expect(!sequenceFollows(42, 44)); // gap (a dropped chunk)
    try testing.expect(sequenceFollows(std.math.maxInt(u32), 0));
    try testing.expect(sequenceFollows(std.math.maxInt(u32) - 1000, 1)); // §6.7.2.4 wrap
    try testing.expect(!sequenceFollows(std.math.maxInt(u32) - 2000, 1)); // too early to wrap
    try testing.expect(!sequenceFollows(std.math.maxInt(u32), 1024));
}

// Review 2026-10-06, open item (a). Every OPN chunk was RSA-OAEP-decrypted
// block by block — one private-key operation per block — before its signature
// could say who sent it, and nothing bounded how many blocks or how many
// chunks: ≈250 private-key operations per 64 KiB chunk under a 2048-bit key,
// up to `max_chunk_count` chunks, all pre-authentication. The forged OPNs
// below carry a correct clear header (policy, our thumbprint, a valid
// certificate) and a block-aligned region of garbage. Before the fix each was
// handed to `openAsymmetricMessage` and refused only once RSA-OAEP had failed
// on it (`BadSecurityChecksFailed`, "did not decrypt"); now each is refused on
// the MessageHeader / clear header alone, with a code no decrypt can produce.
fn forgedOpn(gpa: std.mem.Allocator, pki: TestPki, chunk_type: u8, encrypted_len: usize) ![]u8 {
    var w = std.Io.Writer.Allocating.init(gpa);
    errdefer w.deinit();
    const thumbprint = security.certificateThumbprint(pki.server.certificate_der);
    try w.writer.writeAll("OPN");
    try w.writer.writeByte(chunk_type);
    try w.writer.writeInt(u32, 0, .little); // MessageSize, patched below
    try w.writer.writeInt(u32, 0, .little); // SecureChannelId: issue
    for ([_][]const u8{ services.security_policy_basic256sha256_uri, pki.client.certificate_der, &thumbprint }) |field| {
        try w.writer.writeInt(i32, @intCast(field.len), .little);
        try w.writer.writeAll(field);
    }
    try w.writer.splatByteAll(0xA5, encrypted_len);
    const bytes = try w.toOwnedSlice();
    std.mem.writeInt(u32, bytes[4..8], @intCast(bytes.len), .little);
    return bytes;
}

test "secure: a multi-chunk or oversize OPN is refused before any RSA operation (review 2026-10-06 a)" {
    const gpa = testing.allocator;
    var prng = std.Random.DefaultCsprng.init(@as([32]u8, @splat(0x3C)));
    const pki = try TestPki.init(gpa, &prng, .{});
    defer pki.deinit(gpa);
    var endpoint_buf: [3]services.EndpointDescription = undefined;
    const endpoints = secureTestEndpoints(&endpoint_buf, pki.server.certificate_der);
    const k = 128; // the 1024-bit test server key: one RSA-OAEP block

    const Case = struct { chunk_type: u8, encrypted_len: usize, expected: encoding.StatusCode };
    const cases = [_]Case{
        // Multi-chunk: an intermediate chunk, and an abort, of a small OPN.
        .{ .chunk_type = 'C', .encrypted_len = 4 * k, .expected = status.bad_tcp_message_type_invalid },
        .{ .chunk_type = 'A', .encrypted_len = 4 * k, .expected = status.bad_tcp_message_type_invalid },
        // A single final chunk one block past the default cap (4096).
        .{ .chunk_type = 'F', .encrypted_len = 4096 + k, .expected = status.bad_tcp_message_too_large },
    };
    for (cases) |case| {
        var rig: TestRig = undefined;
        try rig.init(gpa, secureTestConfig(endpoints, pki));
        defer rig.deinit();
        try rig.handshake();
        const bytes = try forgedOpn(gpa, pki, case.chunk_type, case.encrypted_len);
        defer gpa.free(bytes);
        try rig.conn.feed(bytes, &rig.server_out.writer, rig.now_ms);
        try rig.expectTransportError(case.expected);
    }
}

test "secure: max_opn_encrypted_len admits a real OPN at its size and refuses it one byte under" {
    const gpa = testing.allocator;
    var prng = std.Random.DefaultCsprng.init(@as([32]u8, @splat(0x3D)));
    const pki = try TestPki.init(gpa, &prng, .{});
    defer pki.deinit(gpa);
    var endpoint_buf: [3]services.EndpointDescription = undefined;
    const endpoints = secureTestEndpoints(&endpoint_buf, pki.server.certificate_der);
    try testing.expectEqual(@as(usize, 4096), (SecurityConfig{ .credentials = pki.server }).max_opn_encrypted_len);

    // The encrypted region a real client OPN carries under these keys.
    const real_len = blk: {
        var rig: TestRig = undefined;
        try rig.init(gpa, secureTestConfig(endpoints, pki));
        defer rig.deinit();
        try rig.handshake();
        rig.armSecurity(.sign_and_encrypt, &pki.client, pki.server.certificate_der);
        var client_nonce: [32]u8 = undefined;
        prng.random().bytes(&client_nonce);
        try rig.channel.sendService(.open_secure_channel, services.type_id.open_secure_channel_request, services.OpenSecureChannelRequest, .{
            .request_header = rig.channel.nextRequestHeader(services.null_node_id, 10_000),
            .client_protocol_version = 0,
            .request_type = .issue,
            .security_mode = .sign_and_encrypt,
            .client_nonce = &client_nonce,
            .requested_lifetime = 600_000,
        }, services.encodeOpenSecureChannelRequest);
        const wire = rig.client_out.written();
        const view = security.viewAsymmetricHeader(wire[8..]).?;
        break :blk wire.len - 8 - view.encrypted_region_offset;
    };
    try testing.expect(real_len > 0);

    for ([_]usize{ real_len, real_len - 1 }) |cap| {
        var config = secureTestConfig(endpoints, pki);
        config.security.?.max_opn_encrypted_len = cap;
        var rig: TestRig = undefined;
        try rig.init(gpa, config);
        defer rig.deinit();
        try rig.handshake();
        rig.armSecurity(.sign_and_encrypt, &pki.client, pki.server.certificate_der);
        if (cap == real_len) {
            _ = try rig.openChannelSecure(.sign_and_encrypt, .issue, 600_000);
            try testing.expect(!rig.conn.isClosed());
        } else {
            var client_nonce: [32]u8 = undefined;
            prng.random().bytes(&client_nonce);
            try rig.sendOpenSecure(.sign_and_encrypt, .issue, &client_nonce);
            try rig.expectTransportError(status.bad_tcp_message_too_large);
        }
    }
}

// Review 2026-10-06, L1. Every allocation `sampleDue` makes is failed in turn,
// on both queue policies and with the queue both short of and at its size, and
// `testing.allocator` judges the aftermath: a leak, or `last_value` left
// pointing at freed memory and freed again by `Subscription.deinit`, fails it.
test "sampleDue: an OutOfMemory leaves the monitored item intact (L1)" {
    var store = nodestore.NodeStore.init(testing.allocator);
    defer store.deinit();
    try store.addStandardNodes(.{ .start_time = TestRig.start_time });
    const ns = try store.addNamespace(test_ns_uri);
    const var_id: encoding.NodeId = .{ .string = .{ .namespace = ns, .id = "sampled" } };
    try store.addVariable(.{
        .node_id = var_id,
        .parent_id = nodestore.n0(nodestore.id.objects_folder),
        .browse_name = .{ .namespace_index = ns, .name = "sampled" },
        .value = .{ .scalar = .{ .string = "current value" } },
    });

    for ([_]bool{ true, false }) |discard_oldest| {
        for ([_]u32{ 1, 4 }) |queue_size| {
            var fail_index: usize = 0;
            var saw_success = false;
            while (!saw_success) : (fail_index += 1) {
                var failing = std.testing.FailingAllocator.init(testing.allocator, .{});
                const a = failing.allocator();
                var prng = std.Random.DefaultPrng.init(1);
                var srv = Server.init(a, &store, TestRig.defaultConfig(), prng.random());
                defer srv.deinit();
                var sub: Subscription = .{
                    .id = 1,
                    .publishing_interval_ms = 100,
                    .max_keep_alive_count = 10,
                    .lifetime_count = 30,
                    .max_notifications_per_publish = 0,
                    .publishing_enabled = true,
                    .priority = 0,
                    .next_publish_ms = 0,
                };
                defer sub.deinit(a);
                // The item is built with allocations that must not fail; the
                // failure point is armed only once it is in place.
                try sub.monitored_items.append(a, .{
                    .id = 1,
                    .client_handle = 1,
                    .node_id = try nodestore.dupNodeId(a, var_id),
                    .attribute_id = services.attribute_id.value,
                    .monitoring_mode = .reporting,
                    .sampling_interval_ms = 100,
                    .queue_size = queue_size,
                    .discard_oldest = discard_oldest,
                    .timestamps_to_return = .neither,
                    .next_sample_ms = 0,
                    .last_value = try nodestore.dupDataValue(a, .{ .value = .{ .scalar = .{ .string = "previous value" } } }),
                });
                const item = &sub.monitored_items.items[0];
                // Size 1: the queue is full. Size 4: two slots taken, room left
                // in the queue, though its backing array has to grow for it.
                const fill: usize = if (queue_size == 1) 1 else 2;
                try item.queue.ensureTotalCapacityPrecise(a, fill);
                for (0..fill) |_| {
                    item.queue.appendAssumeCapacity(try nodestore.dupDataValue(a, .{ .value = .{ .scalar = .{ .string = "queued" } } }));
                }
                failing.fail_index = failing.alloc_index + fail_index;

                Connection.sampleDue(&srv, &sub, 0) catch |err| {
                    try testing.expectEqual(error.OutOfMemory, err);
                    // Untouched: the old baseline is still readable and owned.
                    try testing.expectEqualStrings("previous value", item.last_value.?.value.?.scalar.string.?);
                    try testing.expectEqual(fill, item.queue.items.len);
                    continue;
                };
                saw_success = true;
                if (discard_oldest or fill < queue_size) {
                    try testing.expectEqualStrings("current value", item.last_value.?.value.?.scalar.string.?);
                }
            }
        }
    }
}

test "secure: an expired SecurityToken is refused" {
    const gpa = testing.allocator;
    var prng = std.Random.DefaultCsprng.init(@as([32]u8, @splat(0x44)));
    const pki = try TestPki.init(gpa, &prng, .{});
    defer pki.deinit(gpa);
    var endpoint_buf: [3]services.EndpointDescription = undefined;
    const endpoints = secureTestEndpoints(&endpoint_buf, pki.server.certificate_der);
    var config = secureTestConfig(endpoints, pki);
    config.security.?.min_token_lifetime_ms = 1_000;
    config.security.?.max_token_lifetime_ms = 10_000;

    var rig: TestRig = undefined;
    try rig.init(gpa, config);
    defer rig.deinit();
    try rig.handshake();
    rig.armSecurity(.sign_and_encrypt, &pki.client, pki.server.certificate_der);
    const token = try rig.openChannelSecure(.sign_and_encrypt, .issue, 2_000);
    try testing.expectEqual(@as(u32, 2_000), token.revised_lifetime); // clamped into the band

    // One millisecond past the lifetime, with no renewal, the channel is done.
    rig.now_ms = 2_001;
    rig.channel.sendService(
        .message,
        services.type_id.get_endpoints_request,
        services.GetEndpointsRequest,
        .{ .request_header = rig.header(services.null_node_id), .endpoint_url = test_endpoint_url, .locale_ids = null, .profile_uris = null },
        services.encodeGetEndpointsRequest,
    ) catch unreachable;
    try rig.pump();
    try rig.expectTransportError(status.bad_secure_channel_token_unknown);
}

test "secure negatives: tampered signature, wrong keys, malformed padding" {
    const gpa = testing.allocator;
    var prng = std.Random.DefaultCsprng.init(@as([32]u8, @splat(0x55)));
    const pki = try TestPki.init(gpa, &prng, .{});
    defer pki.deinit(gpa);
    var endpoint_buf: [3]services.EndpointDescription = undefined;
    const endpoints = secureTestEndpoints(&endpoint_buf, pki.server.certificate_der);

    // (a) One flipped bit anywhere in the ciphertext or the header.
    // Byte 3 = the chunk-type byte (inside the signed range), 9 = the
    // plaintext SecureChannelId, 20 and 40 = ciphertext. The MessageSize
    // bytes are deliberately not in the list: corrupting a length stalls
    // reassembly waiting for bytes that never come, which is a different
    // (already-tested) behaviour, not a security rejection.
    for ([_]usize{ 3, 9, 20, 40 }) |flip| {
        var rig: TestRig = undefined;
        try rig.init(gpa, secureTestConfig(endpoints, pki));
        defer rig.deinit();
        try rig.connectSecure(.sign_and_encrypt, &pki);

        rig.channel.sendService(
            .message,
            services.type_id.get_endpoints_request,
            services.GetEndpointsRequest,
            .{ .request_header = rig.header(services.null_node_id), .endpoint_url = test_endpoint_url, .locale_ids = null, .profile_uris = null },
            services.encodeGetEndpointsRequest,
        ) catch unreachable;
        const bytes = rig.client_out.written();
        if (flip >= bytes.len) continue;
        // Byte 3 is the chunk-type byte: flipping it changes the framing but
        // is still inside the signed range.
        if (flip == 3) bytes[flip] = 'C' else bytes[flip] ^= 0x01;
        try rig.conn.feed(bytes, &rig.server_out.writer, rig.now_ms);
        rig.client_out.clearRetainingCapacity();
        rig.aimReader();
        var buf: [512]u8 = undefined;
        const chunk = try rig.client_conn.recvChunk(&buf);
        try testing.expectEqual(transport.MessageType.error_msg, chunk.header.message_type);
        try testing.expect(rig.conn.isClosed());
        rig.clearServerOut();
    }

    // (b) A chunk signed and encrypted with the *right* structure but the
    //     wrong keys (a peer who guessed the TokenId but has no key material).
    {
        var rig: TestRig = undefined;
        try rig.init(gpa, secureTestConfig(endpoints, pki));
        defer rig.deinit();
        try rig.connectSecure(.sign_and_encrypt, &pki);

        const wrong_keys = security.deriveKeys("wrong-client-nonce-0123456789abc", "wrong-server-nonce-0123456789abc", .basic256sha256);
        var body: [64]u8 = undefined;
        std.mem.writeInt(u32, body[0..4], rig.conn.channel_id, .little);
        std.mem.writeInt(u32, body[4..8], rig.conn.token_id, .little);
        std.mem.writeInt(u32, body[8..12], 99, .little);
        std.mem.writeInt(u32, body[12..16], 99, .little);
        @memset(body[16..], 0);
        const forged = try security.symmetricSignAndEncrypt(gpa, "MSG", &body, .sign_and_encrypt, &wrong_keys, .client_to_server);
        defer gpa.free(forged);
        try rig.conn.feed(forged, &rig.server_out.writer, rig.now_ms);
        try rig.expectTransportError(status.bad_security_checks_failed);
    }

    // (c) Correct HMAC, deliberately broken padding: `PaddingSize` points
    //     past the start of the message. Must be a clean rejection, never an
    //     out-of-bounds walk.
    {
        var rig: TestRig = undefined;
        try rig.init(gpa, secureTestConfig(endpoints, pki));
        defer rig.deinit();
        try rig.connectSecure(.sign_and_encrypt, &pki);
        const keys = rig.conn.keys.?;

        var raw: [8 + 16 + 24 + 32]u8 = undefined;
        raw[0..3].* = "MSG".*;
        raw[3] = 'F';
        std.mem.writeInt(u32, raw[4..8], raw.len, .little);
        std.mem.writeInt(u32, raw[8..12], rig.conn.channel_id, .little);
        std.mem.writeInt(u32, raw[12..16], rig.conn.token_id, .little);
        std.mem.writeInt(u32, raw[16..20], 5, .little);
        std.mem.writeInt(u32, raw[20..24], 5, .little);
        @memset(raw[24..][0..24], 0xEE); // PaddingSize = 238, far past the body
        std.crypto.auth.hmac.sha2.HmacSha256.create(raw[raw.len - 32 ..][0..32], raw[0 .. raw.len - 32], &keys.client_signing_key);
        try security.aes256CbcEncrypt(&keys.client_encrypting_key, &keys.client_iv, raw[16..]);
        try rig.conn.feed(&raw, &rig.server_out.writer, rig.now_ms);
        try rig.expectTransportError(status.bad_security_checks_failed);
    }
}

test "secure negatives: the OpenSecureChannel gate" {
    const gpa = testing.allocator;
    var prng = std.Random.DefaultCsprng.init(@as([32]u8, @splat(0x66)));
    const pki = try TestPki.init(gpa, &prng, .{});
    defer pki.deinit(gpa);

    // (a) A mode no endpoint advertises. The server offers only None here.
    {
        var rig: TestRig = undefined;
        try rig.init(gpa, .{ .endpoints = &test_endpoints, .security = .{ .credentials = pki.server, .insecure_allow_key_length_outside_policy = true } });
        defer rig.deinit();
        try rig.handshake();
        rig.armSecurity(.sign_and_encrypt, &pki.client, pki.server.certificate_der);
        var nonce: [32]u8 = @splat(0x5C);
        try rig.sendOpenSecure(.sign_and_encrypt, .issue, &nonce);
        try rig.expectTransportError(status.bad_security_mode_rejected);
    }

    // (b) Basic256Sha256 asked of a server with no key pair at all.
    {
        var rig: TestRig = undefined;
        try rig.init(gpa, TestRig.defaultConfig());
        defer rig.deinit();
        try rig.handshake();
        rig.armSecurity(.sign_and_encrypt, &pki.client, pki.server.certificate_der);
        var nonce: [32]u8 = @splat(0x5C);
        try rig.sendOpenSecure(.sign_and_encrypt, .issue, &nonce);
        try rig.expectTransportError(status.bad_security_policy_rejected);
    }

    // (c) The OPN encrypted to somebody else's certificate: the
    //     ReceiverCertificateThumbprint does not name this server.
    {
        var endpoint_buf: [3]services.EndpointDescription = undefined;
        const endpoints = secureTestEndpoints(&endpoint_buf, pki.server.certificate_der);
        var stranger: security.Credentials = undefined;
        try security.Credentials.generateSelfSigned(
            gpa,
            prng.random(),
            .{
                .modulus_bits = 1024,
                .insecure_allow_key_length_outside_policy = true,
                .common_name = "a different server",
                .not_before = "190101000000Z",
                .not_after = "300101000000Z",
            },
            &stranger,
        );
        defer stranger.deinit(gpa);

        var rig: TestRig = undefined;
        try rig.init(gpa, secureTestConfig(endpoints, pki));
        defer rig.deinit();
        try rig.handshake();
        rig.armSecurity(.sign_and_encrypt, &pki.client, stranger.certificate_der);
        var nonce: [32]u8 = @splat(0x5C);
        try rig.sendOpenSecure(.sign_and_encrypt, .issue, &nonce);
        try rig.expectTransportError(status.bad_certificate_invalid);
    }

    // (d) A ClientNonce of the wrong length — the derived keys would carry
    //     less entropy than the policy claims.
    {
        var endpoint_buf: [3]services.EndpointDescription = undefined;
        const endpoints = secureTestEndpoints(&endpoint_buf, pki.server.certificate_der);
        var rig: TestRig = undefined;
        try rig.init(gpa, secureTestConfig(endpoints, pki));
        defer rig.deinit();
        try rig.handshake();
        rig.armSecurity(.sign_and_encrypt, &pki.client, pki.server.certificate_der);
        rig.channel.sendService(
            .open_secure_channel,
            services.type_id.open_secure_channel_request,
            services.OpenSecureChannelRequest,
            .{
                .request_header = rig.channel.nextRequestHeader(services.null_node_id, 10_000),
                .client_protocol_version = 0,
                .request_type = .issue,
                .security_mode = .sign_and_encrypt,
                .client_nonce = "too-short",
                .requested_lifetime = 600_000,
            },
            services.encodeOpenSecureChannelRequest,
        ) catch unreachable;
        try rig.pump();
        try rig.expectTransportError(status.bad_nonce_invalid);
    }

    // (e) An untrusted certificate: the caller's policy says no.
    {
        var endpoint_buf: [3]services.EndpointDescription = undefined;
        const endpoints = secureTestEndpoints(&endpoint_buf, pki.server.certificate_der);
        var config = secureTestConfig(endpoints, pki);
        config.security.?.certificate_policy = .{ .check = struct {
            fn reject(_: ?*anyopaque, _: []const u8) encoding.StatusCode {
                return status.bad_certificate_untrusted;
            }
        }.reject };

        var rig: TestRig = undefined;
        try rig.init(gpa, config);
        defer rig.deinit();
        try rig.handshake();
        rig.armSecurity(.sign_and_encrypt, &pki.client, pki.server.certificate_der);
        var nonce: [32]u8 = @splat(0x5C);
        try rig.sendOpenSecure(.sign_and_encrypt, .issue, &nonce);
        try rig.expectTransportError(status.bad_certificate_untrusted);
    }

    // (f) A certificate whose validity window does not cover the server's
    //     injected wall clock.
    {
        const expired = try TestPki.init(gpa, &prng, .{
            .client_not_before = "210101000000Z",
            .client_not_after = "220101000000Z", // starts a year after TestRig.start_time
        });
        defer expired.deinit(gpa);
        var endpoint_buf: [3]services.EndpointDescription = undefined;
        const endpoints = secureTestEndpoints(&endpoint_buf, expired.server.certificate_der);

        var rig: TestRig = undefined;
        try rig.init(gpa, secureTestConfig(endpoints, expired));
        defer rig.deinit();
        try rig.handshake();
        rig.armSecurity(.sign_and_encrypt, &expired.client, expired.server.certificate_der);
        var nonce: [32]u8 = @splat(0x5C);
        try rig.sendOpenSecure(.sign_and_encrypt, .issue, &nonce);
        try rig.expectTransportError(status.bad_certificate_time_invalid);
    }
}

test "secure: peer certificate key length must fit the policy band (BadCertificateUseNotAllowed)" {
    const gpa = testing.allocator;
    const test_cert = @import("test_cert.zig");
    var prng = std.Random.DefaultCsprng.init(@as([32]u8, @splat(0x78)));
    const pki = try TestPki.init(gpa, &prng, .{});
    defer pki.deinit(gpa);
    var endpoint_buf: [3]services.EndpointDescription = undefined;
    const endpoints = secureTestEndpoints(&endpoint_buf, pki.server.certificate_der);
    var rig: TestRig = undefined;
    try rig.init(gpa, secureTestConfig(endpoints, pki));
    defer rig.deinit();
    rig.srv.wall_clock_epoch = 0; // no wall clock: skip the validity window, this test is about key length

    var strict = secureTestConfig(endpoints, pki).security.?;
    strict.insecure_allow_key_length_outside_policy = false;
    const lax = secureTestConfig(endpoints, pki).security.?;
    const cases = [_]struct { bits: usize, ok: bool }{
        .{ .bits = 1024, .ok = false },
        .{ .bits = 2047, .ok = false },
        .{ .bits = 2048, .ok = true },
        .{ .bits = 4096, .ok = true },
        .{ .bits = 4097, .ok = false },
    };
    var buf: [2048]u8 = undefined;
    for (cases) |cs| {
        const der = test_cert.withModulusBits(&buf, cs.bits);
        const want = if (cs.ok) status.good else status.bad_certificate_use_not_allowed;
        try testing.expectEqual(want, rig.conn.checkPeerCertificate(&strict, der, 0));
        // The testing escape lets every size through that this build's RSA
        // can hold (profile=small: 4096); a longer key cannot be used at all.
        const lax_want = if (cs.bits <= @import("rsa").max_modulus_bits) status.good else status.bad_certificate_invalid;
        try testing.expectEqual(lax_want, rig.conn.checkPeerCertificate(&lax, der, 0));
    }
    // Garbage is still BadCertificateInvalid, not a key-length verdict.
    try testing.expectEqual(status.bad_certificate_invalid, rig.conn.checkPeerCertificate(&strict, "junk", 0));
}

test "secure: a server whose own key is outside the policy band refuses the OPN (BadSecurityPolicyRejected)" {
    const gpa = testing.allocator;
    var prng = std.Random.DefaultCsprng.init(@as([32]u8, @splat(0x79)));
    const pki = try TestPki.init(gpa, &prng, .{}); // 1024 / 1280-bit keys
    defer pki.deinit(gpa);
    var endpoint_buf: [3]services.EndpointDescription = undefined;
    const endpoints = secureTestEndpoints(&endpoint_buf, pki.server.certificate_der);
    var config = secureTestConfig(endpoints, pki);
    config.security.?.insecure_allow_key_length_outside_policy = false;

    var rig: TestRig = undefined;
    try rig.init(gpa, config);
    defer rig.deinit();
    try rig.handshake();
    rig.armSecurity(.sign_and_encrypt, &pki.client, pki.server.certificate_der);
    var nonce: [32]u8 = @splat(0x5C);
    try rig.sendOpenSecure(.sign_and_encrypt, .issue, &nonce);
    try rig.expectTransportError(status.bad_security_policy_rejected);
}

test "secure: the session's ClientSignature must cover serverCertificate + serverNonce" {
    const gpa = testing.allocator;
    var prng = std.Random.DefaultCsprng.init(@as([32]u8, @splat(0x77)));
    const pki = try TestPki.init(gpa, &prng, .{});
    defer pki.deinit(gpa);
    var endpoint_buf: [3]services.EndpointDescription = undefined;
    const endpoints = secureTestEndpoints(&endpoint_buf, pki.server.certificate_der);

    // (a) No signature at all.
    {
        var rig: TestRig = undefined;
        try rig.init(gpa, secureTestConfig(endpoints, pki));
        defer rig.deinit();
        try rig.handshake();
        rig.armSecurity(.sign_and_encrypt, &pki.client, pki.server.certificate_der);
        _ = try rig.openChannelSecure(.sign_and_encrypt, .issue, 600_000);
        try rig.createSessionSecure(pki.client, pki.server.certificate_der);
        var token_buf: [128]u8 = undefined;
        try testing.expectError(
            error.ServiceFault,
            rig.activateSessionSecure(.{ .algorithm = null, .signature = null }, try rig.anonymousToken(&token_buf)),
        );
        try testing.expectEqual(status.bad_application_signature_invalid, rig.channel.last_service_result);
    }

    // (b) A signature over the WRONG nonce — a replay of a signature captured
    //     from an earlier activation of the same session.
    {
        var rig: TestRig = undefined;
        try rig.init(gpa, secureTestConfig(endpoints, pki));
        defer rig.deinit();
        try rig.handshake();
        rig.armSecurity(.sign_and_encrypt, &pki.client, pki.server.certificate_der);
        _ = try rig.openChannelSecure(.sign_and_encrypt, .issue, 600_000);
        try rig.createSessionSecure(pki.client, pki.server.certificate_der);
        var stale_nonce: [32]u8 = rig.server_nonce;
        stale_nonce[0] ^= 0xFF;
        var sig_buf: []u8 = &.{};
        const sig = try rig.clientSignature(pki.client, pki.server.certificate_der, &stale_nonce, &sig_buf);
        defer gpa.free(sig_buf);
        var token_buf: [128]u8 = undefined;
        try testing.expectError(error.ServiceFault, rig.activateSessionSecure(sig, try rig.anonymousToken(&token_buf)));
        try testing.expectEqual(status.bad_application_signature_invalid, rig.channel.last_service_result);
    }

    // (c) A well-formed signature made with somebody else's private key.
    {
        var impostor: security.Credentials = undefined;
        try security.Credentials.generateSelfSigned(
            gpa,
            prng.random(),
            .{
                .modulus_bits = 1024,
                .insecure_allow_key_length_outside_policy = true,
                .common_name = "impostor",
                .not_before = "190101000000Z",
                .not_after = "300101000000Z",
            },
            &impostor,
        );
        defer impostor.deinit(gpa);

        var rig: TestRig = undefined;
        try rig.init(gpa, secureTestConfig(endpoints, pki));
        defer rig.deinit();
        try rig.handshake();
        rig.armSecurity(.sign_and_encrypt, &pki.client, pki.server.certificate_der);
        _ = try rig.openChannelSecure(.sign_and_encrypt, .issue, 600_000);
        try rig.createSessionSecure(pki.client, pki.server.certificate_der);
        var sig_buf: []u8 = &.{};
        const sig = try rig.clientSignature(impostor, pki.server.certificate_der, &rig.server_nonce, &sig_buf);
        defer gpa.free(sig_buf);
        var token_buf: [128]u8 = undefined;
        try testing.expectError(error.ServiceFault, rig.activateSessionSecure(sig, try rig.anonymousToken(&token_buf)));
        try testing.expectEqual(status.bad_application_signature_invalid, rig.channel.last_service_result);
    }

    // (d) CreateSession presenting a certificate other than the channel's.
    {
        var other: security.Credentials = undefined;
        try security.Credentials.generateSelfSigned(
            gpa,
            prng.random(),
            .{
                .modulus_bits = 1024,
                .insecure_allow_key_length_outside_policy = true,
                .common_name = "other client",
                .not_before = "190101000000Z",
                .not_after = "300101000000Z",
            },
            &other,
        );
        defer other.deinit(gpa);

        var rig: TestRig = undefined;
        try rig.init(gpa, secureTestConfig(endpoints, pki));
        defer rig.deinit();
        try rig.handshake();
        rig.armSecurity(.sign_and_encrypt, &pki.client, pki.server.certificate_der);
        _ = try rig.openChannelSecure(.sign_and_encrypt, .issue, 600_000);
        try testing.expectError(error.ServiceFault, rig.createSessionSecure(other, pki.server.certificate_der));
        try testing.expectEqual(status.bad_certificate_invalid, rig.channel.last_service_result);
    }
}

test "secure: a session presented on a different SecureChannel is refused" {
    const gpa = testing.allocator;
    var prng = std.Random.DefaultCsprng.init(@as([32]u8, @splat(0x88)));
    const pki = try TestPki.init(gpa, &prng, .{});
    defer pki.deinit(gpa);
    var endpoint_buf: [3]services.EndpointDescription = undefined;
    const endpoints = secureTestEndpoints(&endpoint_buf, pki.server.certificate_der);

    var rig: TestRig = undefined;
    try rig.init(gpa, secureTestConfig(endpoints, pki));
    defer rig.deinit();
    try rig.connectSecure(.sign_and_encrypt, &pki);
    const stolen_token = rig.auth_token;

    // Second connection, second channel, same server — the AuthenticationToken
    // is a bearer credential, so this is exactly the theft that must not pay.
    const recv2 = try gpa.alloc(u8, 65536);
    defer gpa.free(recv2);
    const msg2 = try gpa.alloc(u8, 1 << 20);
    defer gpa.free(msg2);
    var conn2 = try Connection.init(&rig.srv, recv2, msg2);
    defer conn2.deinit();

    const saved_conn = rig.conn;
    rig.conn = conn2;
    rig.channel = .{ .conn = &rig.client_conn, .allocator = gpa };
    try rig.handshake();
    rig.armSecurity(.sign_and_encrypt, &pki.client, pki.server.certificate_der);
    _ = try rig.openChannelSecure(.sign_and_encrypt, .issue, 600_000);
    rig.auth_token = stolen_token;

    try testing.expectError(error.ServiceFault, rig.call(
        .message,
        services.type_id.read_request,
        services.ReadRequest,
        .{
            .request_header = rig.header(rig.authToken()),
            .max_age = 0,
            .timestamps_to_return = .both,
            .nodes_to_read = &[_]services.ReadValueId{.{
                .node_id = rig.answer_id,
                .attribute_id = services.attribute_id.value,
                .index_range = null,
                .data_encoding = .{ .namespace_index = 0, .name = null },
            }},
        },
        services.encodeReadRequest,
        services.ReadResponse,
        services.type_id.read_response,
        services.decodeReadResponse,
        services.result_fns.read,
    ));
    try testing.expectEqual(status.bad_secure_channel_id_invalid, rig.channel.last_service_result);

    rig.conn.deinit();
    rig.conn = saved_conn;
}

test "secure: encrypted UserNameIdentityToken over a SecurityPolicy#None channel" {
    const gpa = testing.allocator;
    var prng = std.Random.DefaultCsprng.init(@as([32]u8, @splat(0x99)));
    const pki = try TestPki.init(gpa, &prng, .{});
    defer pki.deinit(gpa);
    var endpoint_buf: [3]services.EndpointDescription = undefined;
    const endpoints = secureTestEndpoints(&endpoint_buf, pki.server.certificate_der);

    const Token = struct {
        /// Build a `UserNameIdentityToken` whose password is RSA-OAEP
        /// encrypted to `server_certificate` over `len ‖ password ‖ nonce`.
        fn encrypted(
            alloc: std.mem.Allocator,
            policy_id: []const u8,
            user: []const u8,
            password: []const u8,
            nonce: []const u8,
            server_certificate: []const u8,
            random: std.Random,
            out: *std.Io.Writer.Allocating,
        ) !encoding.ExtensionObject {
            const pk = try security.certificatePublicKey(server_certificate);
            const blob = try security.encryptUserTokenSecret(alloc, .basic256sha256, password, nonce, pk, random);
            defer alloc.free(blob);
            var e = encoding.Encoder.init(&out.writer);
            try services.encodeUserNameIdentityToken(&e, .{
                .policy_id = policy_id,
                .user_name = user,
                .password = blob,
                .encryption_algorithm = security.encryption_algorithm_rsa_oaep,
            });
            return .{
                .type_id = services.type_id.user_name_identity_token,
                .encoding = .byte_string,
                .body = out.writer.buffered(),
            };
        }
    };

    // (a) The happy path: the password never appears on the wire.
    {
        var rig: TestRig = undefined;
        try rig.init(gpa, secureTestConfig(endpoints, pki));
        defer rig.deinit();
        try rig.handshake();
        try rig.openChannel(); // plain None channel
        try rig.createSession();

        var out = std.Io.Writer.Allocating.init(gpa);
        defer out.deinit();
        const token = try Token.encrypted(
            gpa,
            encrypted_user_name_policy_id,
            test_users[0].user_name,
            test_users[0].password,
            &rig.srv.sessions.items[0].server_nonce,
            pki.server.certificate_der,
            prng.random(),
            &out,
        );
        try testing.expect(std.mem.find(u8, token.body, test_users[0].password) == null);
        try rig.activateSession(token);
        try testing.expect(rig.srv.sessions.items[0].activated);
    }

    // (b) The same blob replayed into a *different* session: the trailing
    //     nonce no longer matches, so the token is refused.
    {
        var rig: TestRig = undefined;
        try rig.init(gpa, secureTestConfig(endpoints, pki));
        defer rig.deinit();
        try rig.handshake();
        try rig.openChannel();
        try rig.createSession();

        var stale_nonce: [32]u8 = rig.srv.sessions.items[0].server_nonce;
        stale_nonce[31] ^= 0x01;
        var out = std.Io.Writer.Allocating.init(gpa);
        defer out.deinit();
        const token = try Token.encrypted(
            gpa,
            encrypted_user_name_policy_id,
            test_users[0].user_name,
            test_users[0].password,
            &stale_nonce,
            pki.server.certificate_der,
            prng.random(),
            &out,
        );
        try testing.expectError(error.ServiceFault, rig.activateSession(token));
        try testing.expectEqual(status.bad_identity_token_invalid, rig.channel.last_service_result);
    }

    // (c) The right password, correctly encrypted, but for a user this server
    //     does not know.
    {
        var rig: TestRig = undefined;
        try rig.init(gpa, secureTestConfig(endpoints, pki));
        defer rig.deinit();
        try rig.handshake();
        try rig.openChannel();
        try rig.createSession();

        var out = std.Io.Writer.Allocating.init(gpa);
        defer out.deinit();
        const token = try Token.encrypted(
            gpa,
            encrypted_user_name_policy_id,
            "intruder",
            test_users[0].password,
            &rig.srv.sessions.items[0].server_nonce,
            pki.server.certificate_der,
            prng.random(),
            &out,
        );
        try testing.expectError(error.ServiceFault, rig.activateSession(token));
        try testing.expectEqual(status.bad_user_access_denied, rig.channel.last_service_result);
    }

    // (d) A plaintext password offered against a policy that demands
    //     encryption — the downgrade that must not be allowed.
    {
        var rig: TestRig = undefined;
        try rig.init(gpa, secureTestConfig(endpoints, pki));
        defer rig.deinit();
        try rig.handshake();
        try rig.openChannel();
        try rig.createSession();

        var out = std.Io.Writer.Allocating.init(gpa);
        defer out.deinit();
        var e = encoding.Encoder.init(&out.writer);
        try services.encodeUserNameIdentityToken(&e, .{
            .policy_id = encrypted_user_name_policy_id,
            .user_name = test_users[0].user_name,
            .password = test_users[0].password,
            .encryption_algorithm = null,
        });
        try testing.expectError(error.ServiceFault, rig.activateSession(.{
            .type_id = services.type_id.user_name_identity_token,
            .encoding = .byte_string,
            .body = out.writer.buffered(),
        }));
        try testing.expectEqual(status.bad_identity_token_invalid, rig.channel.last_service_result);
    }

    // (e) The same downgrade, but with the PolicyId ABSENT and then UNKNOWN.
    //     Case (d) above passes `encrypted_user_name_policy_id` — the one
    //     value that reaches the guard — so it proved the branch works
    //     without proving the branch is reached. It was not: the refusal used
    //     to be nested inside `if (parsed.policy_id) |pid|` and
    //     `if (userTokenPolicy(cfg, pid)) |policy|`, both of which fall
    //     through when absent, so either of these two tokens had its
    //     cleartext password accepted against a server whose only username
    //     policy demands encryption.
    for ([_]?[]const u8{ null, "urn:zig-libs:no-such-policy" }) |pid| {
        var rig: TestRig = undefined;
        try rig.init(gpa, secureTestConfig(endpoints, pki));
        defer rig.deinit();
        try rig.handshake();
        try rig.openChannel();
        try rig.createSession();

        var out = std.Io.Writer.Allocating.init(gpa);
        defer out.deinit();
        var e = encoding.Encoder.init(&out.writer);
        try services.encodeUserNameIdentityToken(&e, .{
            .policy_id = pid,
            .user_name = test_users[0].user_name,
            .password = test_users[0].password,
            .encryption_algorithm = null,
        });
        try testing.expectError(error.ServiceFault, rig.activateSession(.{
            .type_id = services.type_id.user_name_identity_token,
            .encoding = .byte_string,
            .body = out.writer.buffered(),
        }));
        try testing.expectEqual(status.bad_identity_token_invalid, rig.channel.last_service_result);
    }
}

// ── deterministic fuzz driver (OPCUA_FUZZ, added 2026-10-10) ────────────────
//
// A genuine client conversation is RECORDED once (every `pump` appends what the
// client sent) and replayed against a fresh rig: the rig's PRNG is seeded, so
// the server answers a replay with the same auth token, nonces and channel id
// the recording saw, and the recorded requests stay valid. A replay with one
// chunk damaged, dropped, duplicated, swapped with its neighbour or replaced by
// random bytes must never crash, hang or leak -- and, over SignAndEncrypt, must
// never get a tampered Write into the address space.

const fz = @import("fuzz_test.zig");
const testkit = @import("testkit");

const Tape = struct {
    bytes: [96 * 1024]u8 = undefined,
    len: usize = 0,
    cuts: [64]usize = undefined,
    n: usize = 0,
    ready: bool = false,
    /// Server octets of the undamaged replay.
    baseline_out: usize = 0,
    /// The chunk that carries the Write (the secure tape only).
    write_chunk: usize = 0,

    fn record(t: *Tape, b: []const u8) void {
        if (b.len == 0 or t.n == t.cuts.len or t.len + b.len > t.bytes.len) return;
        @memcpy(t.bytes[t.len..][0..b.len], b);
        t.len += b.len;
        t.cuts[t.n] = t.len;
        t.n += 1;
    }

    fn chunk(t: *const Tape, i: usize) []const u8 {
        const from = if (i == 0) 0 else t.cuts[i - 1];
        return t.bytes[from..t.cuts[i]];
    }
};

var tape_none: Tape = .{};
var tape_secure: Tape = .{};
var pki_global: ?TestPki = null;
var pki_prng: std.Random.DefaultCsprng = undefined;
var sec_endpoints: [3]services.EndpointDescription = undefined;

fn writeAnswer(rig: *TestRig, value: i32) !void {
    const writes = [_]services.WriteValue{
        .{ .node_id = rig.answer_id, .attribute_id = services.attribute_id.value, .index_range = null, .value = .{ .value = .{ .scalar = .{ .int32 = value } } } },
    };
    const r = try rig.call(
        .message,
        services.type_id.write_request,
        services.WriteRequest,
        .{ .request_header = rig.header(rig.authToken()), .nodes_to_write = &writes },
        services.encodeWriteRequest,
        services.WriteResponse,
        services.type_id.write_response,
        services.decodeWriteResponse,
        services.result_fns.write,
    );
    services.freeWriteResponse(rig.gpa, r);
}

fn readAnswer(rig: *TestRig) !void {
    const reads = [_]services.ReadValueId{
        .{ .node_id = rig.answer_id, .attribute_id = services.attribute_id.value, .index_range = null, .data_encoding = .{ .namespace_index = 0, .name = null } },
    };
    const r = try rig.call(
        .message,
        services.type_id.read_request,
        services.ReadRequest,
        .{ .request_header = rig.header(rig.authToken()), .max_age = 0, .timestamps_to_return = .both, .nodes_to_read = &reads },
        services.encodeReadRequest,
        services.ReadResponse,
        services.type_id.read_response,
        services.decodeReadResponse,
        services.result_fns.read,
    );
    services.freeReadResponse(rig.gpa, r);
}

fn closeSession(rig: *TestRig) !void {
    const r = try rig.call(
        .message,
        services.type_id.close_session_request,
        services.CloseSessionRequest,
        .{ .request_header = rig.header(rig.authToken()), .delete_subscriptions = true },
        services.encodeCloseSessionRequest,
        services.CloseSessionResponse,
        services.type_id.close_session_response,
        services.decodeCloseSessionResponse,
        services.result_fns.close_session,
    );
    services.freeCloseSessionResponse(rig.gpa, r);
}

fn scenarioNone(rig: *TestRig) !void {
    try rig.connect();
    try readAnswer(rig);
    try writeAnswer(rig, 43);
    const sub = try createSubscription(rig, 100, 10);
    const sub_id = sub.subscription_id;
    services.freeCreateSubscriptionResponse(rig.gpa, sub);
    const items = try rigCreateMonitoredItemSampling(rig, sub_id, rig.answer_id, 1, 100);
    services.freeCreateMonitoredItemsResponse(rig.gpa, items);
    _ = try parkPublish(rig, &.{});
    try readAnswer(rig);
    try closeSession(rig);
}

fn scenarioSecure(rig: *TestRig, pki: *const TestPki) !void {
    // `connectSecure`, except that the client draws from its OWN generator:
    // the rig's one is the server's too, and a replay (no client) would then
    // hand the server a different random sequence than the recording saw.
    var client_prng = std.Random.DefaultPrng.init(0xC11E);
    try rig.handshake();
    rig.armSecurity(.sign_and_encrypt, &pki.client, pki.server.certificate_der);
    rig.channel.security.?.random = client_prng.random();
    _ = try rig.openChannelSecure(.sign_and_encrypt, .issue, 600_000);
    try rig.createSessionSecure(pki.client, pki.server.certificate_der);
    var sig_buf: []u8 = &.{};
    const sig = try rig.clientSignature(pki.client, pki.server.certificate_der, &rig.server_nonce, &sig_buf);
    defer rig.gpa.free(sig_buf);
    var token_buf: [128]u8 = undefined;
    try rig.activateSessionSecure(sig, try rig.anonymousToken(&token_buf));
    try readAnswer(rig);
    rig.tape.?.write_chunk = rig.tape.?.n;
    try writeAnswer(rig, 43);
    try readAnswer(rig);
    try closeSession(rig);
}

fn secureConfigGlobal() !struct { cfg: Config, pki: TestPki } {
    if (pki_global == null) {
        pki_prng = std.Random.DefaultCsprng.init(@as([32]u8, @splat(0x3D)));
        pki_global = try TestPki.init(std.heap.page_allocator, &pki_prng, .{}); // global-alloc-ok: process-lifetime fuzz/test fixture cached across driver runs, outlives testing.allocator's per-test teardown
    }
    const pki = pki_global.?;
    const endpoints = secureTestEndpoints(&sec_endpoints, pki.server.certificate_der);
    return .{ .cfg = secureTestConfig(endpoints, pki), .pki = pki };
}

const Mutation = enum { none, damage, drop, duplicate, swap, random };

const ReplayResult = struct { out_octets: usize, answer: ?i32, closed: bool, changed: bool };

fn answerOf(rig: *TestRig) ?i32 {
    const nd = rig.store.getNode(rig.answer_id) orelse return null;
    switch (nd.attributes) {
        .variable => |v| {
            const val = v.value.value orelse return null;
            return switch (val) {
                .scalar => |sc| switch (sc) {
                    .int32 => |x| x,
                    else => null,
                },
                else => null,
            };
        },
        else => return null,
    }
}

fn feedTick(rig: *TestRig, bytes: []const u8, out_octets: *usize) void {
    rig.conn.feed(bytes, &rig.server_out.writer, 0) catch |err| switch (err) {
        error.OutOfMemory, error.WriteFailed, error.ValueTooLarge, error.ResponseTooLarge => {},
    };
    rig.conn.tick(&rig.server_out.writer, 0) catch |err| switch (err) {
        error.OutOfMemory, error.WriteFailed, error.ValueTooLarge, error.ResponseTooLarge => {},
    };
    out_octets.* += rig.server_out.written().len;
    rig.server_out.clearRetainingCapacity();
}

fn replay(rig: *TestRig, tape: *const Tape, comptime S: type, src: *S, mutation: Mutation, at: usize, scratch: []u8) ReplayResult {
    var out: usize = 0;
    var changed = false;
    var i: usize = 0;
    while (i < tape.n) : (i += 1) {
        const piece = tape.chunk(i);
        if (i != at or mutation == .none) {
            feedTick(rig, piece, &out);
            continue;
        }
        switch (mutation) {
            .none => unreachable,
            .damage => {
                const n = if (S == fz.fuzz_driver.Rng) fz.damage(src, scratch, piece) else src.slice(scratch);
                changed = n != piece.len or !std.mem.eql(u8, scratch[0..n], piece);
                feedTick(rig, scratch[0..n], &out);
            },
            .drop => changed = true,
            .duplicate => {
                feedTick(rig, piece, &out);
                feedTick(rig, piece, &out);
            },
            .swap => if (i + 1 < tape.n) {
                feedTick(rig, tape.chunk(i + 1), &out);
                feedTick(rig, piece, &out);
                i += 1;
            } else feedTick(rig, piece, &out),
            .random => {
                const n = src.slice(scratch);
                changed = n != piece.len or !std.mem.eql(u8, scratch[0..n], piece);
                feedTick(rig, scratch[0..n], &out);
            },
        }
    }
    return .{ .out_octets = out, .answer = answerOf(rig), .closed = rig.conn.isClosed(), .changed = changed };
}

fn ensureTape(comptime secure: bool) !*Tape {
    const tape = if (secure) &tape_secure else &tape_none;
    if (tape.ready) return tape;
    const gpa = testing.allocator;
    const sc = try secureConfigGlobal();
    {
        var rig: TestRig = undefined;
        try rig.init(gpa, if (secure) sc.cfg else TestRig.defaultConfig());
        defer rig.deinit();
        rig.tape = tape;
        if (secure) try scenarioSecure(&rig, &sc.pki) else try scenarioNone(&rig);
        rig.tape = null;
    }
    // Baseline: the undamaged replay on a fresh rig.
    var rig: TestRig = undefined;
    try rig.init(gpa, if (secure) sc.cfg else TestRig.defaultConfig());
    defer rig.deinit();
    var scratch: [4096]u8 = undefined;
    var unused: fz.fuzz_driver.Rng = undefined;
    const r = replay(&rig, tape, fz.fuzz_driver.Rng, &unused, .none, 0, &scratch);
    tape.baseline_out = r.out_octets;
    if (r.answer != 43) return error.GenuineReplayDidNotWrite;
    tape.ready = true;
    return tape;
}

const SessMark = fz.Marker(enum {
    genuine_replay,
    damaged,
    dropped,
    duplicated,
    swapped,
    random_chunk,
    survived,
    closed,
    write_landed,
    write_refused,
});

fn sessionHarness(comptime secure: bool, comptime S: type, src: *S, gpa: std.mem.Allocator) anyerror!void {
    const tape = try ensureTape(secure);
    const sc = try secureConfigGlobal();
    var mutation: Mutation = .damage;
    var at: usize = 0;
    if (S == fz.fuzz_driver.Rng) {
        mutation = switch (src.valueRangeAtMost(u8, 0, 19)) {
            0...3 => .none,
            4...12 => .damage,
            13, 14 => .drop,
            15, 16 => .duplicate,
            17, 18 => .swap,
            else => .random,
        };
        at = src.index(tape.n);
    } else at = src.index(tape.n);

    var rig: TestRig = undefined;
    try rig.init(gpa, if (secure) sc.cfg else TestRig.defaultConfig());
    defer rig.deinit();
    var scratch: [8192]u8 = undefined;
    const r = replay(&rig, tape, S, src, mutation, at, &scratch);

    switch (mutation) {
        .none => {
            if (r.out_octets != tape.baseline_out or r.answer != 43) {
                std.debug.print("opcua: the undamaged replay changed: {d} octets (baseline {d}), answer {?d}\n", .{ r.out_octets, tape.baseline_out, r.answer });
                return error.GenuineReplayChanged;
            }
            SessMark.mark(.genuine_replay);
        },
        .damage => SessMark.mark(.damaged),
        .drop => SessMark.mark(.dropped),
        .duplicate => SessMark.mark(.duplicated),
        .swap => SessMark.mark(.swapped),
        .random => SessMark.mark(.random_chunk),
    }
    if (mutation != .none) {
        if (r.closed) SessMark.mark(.closed) else SessMark.mark(.survived);
        if (r.answer == 43) SessMark.mark(.write_landed) else SessMark.mark(.write_refused);
    }
    if (secure and mutation != .none) {
        // Over SignAndEncrypt the only value the address space may ever hold
        // is what the client wrote (43) or what was there (42): a tampered
        // Write that landed would hold anything else.
        const write_tampered = at == tape.write_chunk and r.changed and (mutation == .damage or mutation == .random or mutation == .drop);
        if (write_tampered and r.answer != 42) {
            std.debug.print("opcua-secure: the Write chunk was tampered with ({t}) and the answer is {?d}\n", .{ mutation, r.answer });
            return error.TamperedWriteLanded;
        }
        if (r.answer != 42 and r.answer != 43) {
            std.debug.print("opcua-secure: a tampered chunk (mutation {t}, chunk {d}) left the answer at {?d}\n", .{ mutation, at, r.answer });
            return error.TamperedWriteLanded;
        }
    }
}

pub fn fuzzSessionNone(comptime S: type, src: *S, gpa: std.mem.Allocator) anyerror!void {
    return sessionHarness(false, S, src, gpa);
}

pub fn fuzzSessionSecure(comptime S: type, src: *S, gpa: std.mem.Allocator) anyerror!void {
    return sessionHarness(true, S, src, gpa);
}

fn fuzzSessionNoneSmith(_: void, smith: *std.testing.Smith) !void {
    var script: [1024]u8 = undefined;
    var src: testkit.fuzz.ScriptSource = .init(script[0..smith.slice(&script)]);
    try fuzzSessionNone(testkit.fuzz.ScriptSource, &src, testing.allocator);
}

fn fuzzSessionSecureSmith(_: void, smith: *std.testing.Smith) !void {
    var script: [1024]u8 = undefined;
    var src: testkit.fuzz.ScriptSource = .init(script[0..smith.slice(&script)]);
    try fuzzSessionSecure(testkit.fuzz.ScriptSource, &src, testing.allocator);
}

test "fuzz: a recorded session with one damaged chunk (SecurityPolicy None)" {
    try testing.fuzz({}, fuzzSessionNoneSmith, .{});
}

test "fuzz: a recorded SignAndEncrypt session with one damaged chunk" {
    try testing.fuzz({}, fuzzSessionSecureSmith, .{});
}

test "fuzz driver: OPCUA_FUZZ (session)" {
    try fz.fuzz_driver.run(fuzzSessionNone, .{ .prefix = "OPCUA_FUZZ", .name = "opcua-session", .scale = 16 });
}

test "fuzz driver: OPCUA_FUZZ (secure)" {
    try fz.fuzz_driver.run(fuzzSessionSecure, .{ .prefix = "OPCUA_FUZZ", .name = "opcua-secure", .scale = 16 });
}

test "fuzz harness: session, 300 seeds, reaches every outcome" {
    try SessMark.reach(fuzzSessionNone, "opcua-session", 300);
}

test "fuzz harness: secure session, 150 seeds, runs clean" {
    var prng_seed: usize = 0;
    while (prng_seed < 150) : (prng_seed += 1) {
        var prng = std.Random.DefaultPrng.init(prng_seed);
        var rng: fz.fuzz_driver.Rng = .{ .r = prng.random() };
        fuzzSessionSecure(fz.fuzz_driver.Rng, &rng, testing.allocator) catch |err| {
            std.debug.print("opcua-secure seed {d}: {t}\n", .{ prng_seed, err });
            return err;
        };
    }
}

// ── NumericRange fuzz harness (opcua-range, added 2026-11-19) ───────────────
//
// A live session over the rig reads and writes ranged values of four variables
// (Int32[5], Int32[3][4], a String, a String[3]) with IndexRange strings drawn
// from the grammar's corners (indices at 0, len-1, len, len+1, u32 max, one
// past u32 max; a lone index, `a:b` with a >= b; one dimension too many or too
// few) and then damaged by 0-2 byte edits. Oracles: the Int32[5] is mirrored
// in a model that is re-derived from the grammar (not from `numeric_range`),
// so every status and every element of a structured 1-D range is checked
// against it; a text `numeric_range.parse` refuses must be BadIndexRangeInvalid
// on both services; nothing ever changes the length of any stored value.

const RangeMark = fz.Marker(enum {
    read_slice,
    read_clipped,
    read_no_data,
    read_syntax,
    write_ok,
    write_no_data,
    write_count,
    write_syntax,
    grid_read,
    grid_write,
    text_read,
    text_write,
    names_nested,
    edited_valid,
    edited_invalid,
    refused_type,
});

const range_alphabet = "0123456789:,-+ x\x00";

fn rangeCorner(src: anytype, len: u64) u64 {
    return switch (src.valueRangeAtMost(u8, 0, 9)) {
        0 => 0,
        1 => 1,
        2 => len -| 1,
        3 => len,
        4 => len + 1,
        5 => 4294967295,
        6 => 4294967296, // one past u32: a syntax error
        else => src.index(@intCast(len + 2)),
    };
}

/// A range text with `dims` dimensions drawn from the corners. For the 1-D
/// case the parsed pieces are returned so the caller can model the outcome.
const RangeText = struct {
    buf: [160]u8 = undefined,
    len: usize = 0,
    lo: u64 = 0,
    hi: u64 = 0,
    colon: bool = false,

    fn text(t: *const RangeText) []const u8 {
        return t.buf[0..t.len];
    }
};

fn drawRange(src: anytype, dims: usize, lens: []const u64) RangeText {
    var t: RangeText = .{};
    var w: std.Io.Writer = .fixed(&t.buf);
    for (0..dims) |d| {
        if (d != 0) w.writeByte(',') catch unreachable;
        const len = if (d < lens.len) lens[d] else 8;
        const lo = rangeCorner(src, len);
        const colon = src.value(bool);
        const hi = if (colon) rangeCorner(src, len) else lo;
        if (d == 0) {
            t.lo = lo;
            t.hi = hi;
            t.colon = colon;
        }
        if (colon) w.print("{d}:{d}", .{ lo, hi }) catch unreachable else w.print("{d}", .{lo}) catch unreachable;
    }
    t.len = w.buffered().len;
    return t;
}

fn editRange(src: anytype, t: *RangeText) void {
    for (0..src.valueRangeAtMost(u8, 0, 2)) |_| {
        const c = range_alphabet[src.index(range_alphabet.len)];
        switch (src.valueRangeAtMost(u8, 0, 2)) {
            0 => if (t.len > 0) {
                t.buf[src.index(t.len)] = c;
            },
            1 => if (t.len < t.buf.len) {
                const at = src.index(t.len + 1);
                @memmove(t.buf[at + 1 .. t.len + 1], t.buf[at..t.len]);
                t.buf[at] = c;
                t.len += 1;
            },
            else => if (t.len > 0) {
                const at = src.index(t.len);
                @memmove(t.buf[at .. t.len - 1], t.buf[at + 1 .. t.len]);
                t.len -= 1;
            },
        }
    }
    // an empty IndexRange means "no range" (the whole value), not a syntax error
    if (t.len == 0) {
        t.buf[0] = '0';
        t.len = 1;
    }
}

fn isInvalidSyntax(text: []const u8) bool {
    _ = numeric_range.parse(text) catch return true;
    return false;
}

fn rangeRead(rig: *TestRig, node: encoding.NodeId, text: ?[]const u8) !services.ReadResponse {
    const reads = [_]services.ReadValueId{readValueId(node, services.attribute_id.value, text, null)};
    return readNodes(rig, &reads);
}

fn rangeWrite(rig: *TestRig, node: encoding.NodeId, text: []const u8, v: encoding.Variant) !encoding.StatusCode {
    const writes = [_]services.WriteValue{.{ .node_id = node, .attribute_id = services.attribute_id.value, .index_range = text, .value = .{ .value = v } }};
    const w = try writeNodes(rig, &writes);
    defer services.freeWriteResponse(rig.gpa, w);
    return w.results.?[0];
}

fn rangeStatusAllowed(sc: encoding.StatusCode) bool {
    return sc == status.good or sc == status.bad_index_range_invalid or sc == status.bad_index_range_no_data or
        sc == status.bad_type_mismatch or sc == status.bad_index_range_data_mismatch;
}

pub fn fuzzRange(comptime S: type, src: *S, gpa: std.mem.Allocator) anyerror!void {
    var rig: TestRig = undefined;
    try rig.init(gpa, TestRig.defaultConfig());
    defer rig.deinit();
    try rig.connect();
    const ids = try addRangeVars(&rig);
    var model: [5]i32 = .{ 10, 11, 12, 13, 14 };

    const ops = src.valueRangeAtMost(u8, 1, 6);
    for (0..ops) |_| {
        const which = src.valueRangeAtMost(u8, 0, 9);
        const doing_write = src.value(bool);
        switch (which) {
            // structured 1-D ranges on Int32[5]: the model decides everything
            0...5 => {
                var t = drawRange(src, 1, &.{5});
                const edited = which == 5;
                if (edited) {
                    editRange(src, &t);
                    if (isInvalidSyntax(t.text())) RangeMark.mark(.edited_invalid) else RangeMark.mark(.edited_valid);
                }
                const bad_syntax = isInvalidSyntax(t.text());
                if (!doing_write) {
                    const r = try rangeRead(&rig, ids.arr, t.text());
                    defer services.freeReadResponse(gpa, r);
                    const dv = r.results.?[0];
                    if (bad_syntax) {
                        try testing.expectEqual(status.bad_index_range_invalid, dv.status.?);
                        RangeMark.mark(.read_syntax);
                    } else if (!edited) {
                        if (t.colon and t.lo >= t.hi) {
                            try testing.expectEqual(status.bad_index_range_invalid, dv.status.?);
                            RangeMark.mark(.read_syntax);
                        } else if (t.lo >= 5) {
                            try testing.expectEqual(status.bad_index_range_no_data, dv.status.?);
                            RangeMark.mark(.read_no_data);
                        } else {
                            const last: usize = @intCast(@min(t.hi, 4));
                            const got = dv.value.?.array.items.int32.?;
                            try testing.expectEqualSlices(i32, model[@intCast(t.lo) .. last + 1], got);
                            if (t.hi > 4) RangeMark.mark(.read_clipped) else RangeMark.mark(.read_slice);
                        }
                    } else try testing.expect(rangeStatusAllowed(dv.status orelse status.good));
                } else {
                    const count: usize = src.valueRangeAtMost(u8, 1, 5);
                    var vals: [5]i32 = undefined;
                    for (vals[0..count], 0..) |*v, k| v.* = @intCast(100 + k);
                    const sc = try rangeWrite(&rig, ids.arr, t.text(), .{ .array = .{ .items = .{ .int32 = vals[0..count] } } });
                    if (bad_syntax) {
                        try testing.expectEqual(status.bad_index_range_invalid, sc);
                        RangeMark.mark(.write_syntax);
                    } else if (!edited) {
                        if (t.colon and t.lo >= t.hi) {
                            try testing.expectEqual(status.bad_index_range_invalid, sc);
                            RangeMark.mark(.write_syntax);
                        } else if (t.hi >= 5) {
                            try testing.expectEqual(status.bad_index_range_no_data, sc);
                            RangeMark.mark(.write_no_data);
                        } else if (count != t.hi - t.lo + 1) {
                            try testing.expectEqual(status.bad_index_range_data_mismatch, sc);
                            RangeMark.mark(.write_count);
                        } else {
                            try testing.expectEqual(status.good, sc);
                            @memcpy(model[@intCast(t.lo)..][0..count], vals[0..count]);
                            RangeMark.mark(.write_ok);
                        }
                    } else {
                        try testing.expect(rangeStatusAllowed(sc));
                        // an edited text may have been a valid write: re-derive the model
                        const back = try rangeRead(&rig, ids.arr, null);
                        defer services.freeReadResponse(gpa, back);
                        model = back.results.?[0].value.?.array.items.int32.?[0..5].*;
                    }
                }
                // whatever happened, the stored array is exactly the model
                const whole = try rangeRead(&rig, ids.arr, null);
                defer services.freeReadResponse(gpa, whole);
                try testing.expectEqualSlices(i32, &model, whole.results.?[0].value.?.array.items.int32.?);
            },
            // a well-formed cell write on the 3x4 grid, read back through the range
            9 => {
                var cb: [16]u8 = undefined;
                const txt = std.fmt.bufPrint(&cb, "{d},{d}", .{ src.index(3), src.index(4) }) catch unreachable;
                const sc = try rangeWrite(&rig, ids.grid, txt, .{ .scalar = .{ .int32 = 555 } });
                try testing.expectEqual(status.good, sc);
                RangeMark.mark(.grid_write);
                const back = try rangeRead(&rig, ids.grid, txt);
                defer services.freeReadResponse(gpa, back);
                try testing.expectEqual(@as(i32, 555), back.results.?[0].value.?.array.items.int32.?[0]);
            },
            // the first two bytes of the first two Strings of the String[3]
            // (earlier writes may have replaced elements: the model is the
            // stored array itself)
            8 => {
                const whole = try rangeRead(&rig, ids.names, null);
                defer services.freeReadResponse(gpa, whole);
                const stored = whole.results.?[0].value.?.array.items.string.?;
                const r = try rangeRead(&rig, ids.names, "0:1,0:1");
                defer services.freeReadResponse(gpa, r);
                // each element is clipped to its own length
                const items = r.results.?[0].value.?.array.items.string.?;
                try testing.expectEqualStrings(stored[0].?[0..@min(2, stored[0].?.len)], items[0].?);
                try testing.expectEqualStrings(stored[1].?[0..@min(2, stored[1].?.len)], items[1].?);
                RangeMark.mark(.names_nested);
            },
            // the other variables: wrong dimension counts included
            else => {
                const target: usize = src.valueRangeAtMost(u8, 0, 2);
                const node: encoding.NodeId = switch (target) {
                    0 => ids.grid,
                    1 => ids.text,
                    else => ids.names,
                };
                const lens: []const u64 = switch (target) {
                    0 => &.{ 3, 4 },
                    1 => &.{6},
                    else => &.{3},
                };
                const dims: usize = switch (src.valueRangeAtMost(u8, 0, 4)) {
                    0 => lens.len + 1,
                    1 => if (lens.len > 1) lens.len - 1 else lens.len,
                    else => lens.len,
                };
                var t = drawRange(src, dims, lens);
                if (src.valueRangeAtMost(u8, 0, 3) == 0) editRange(src, &t);
                const bad_syntax = isInvalidSyntax(t.text());
                if (!doing_write) {
                    const r = try rangeRead(&rig, node, t.text());
                    defer services.freeReadResponse(gpa, r);
                    const dv = r.results.?[0];
                    if (bad_syntax) {
                        try testing.expectEqual(status.bad_index_range_invalid, dv.status.?);
                    } else if (dv.value) |v| {
                        switch (target) {
                            0 => RangeMark.mark(.grid_read),
                            1 => RangeMark.mark(.text_read),
                            else => if (dims == 2) RangeMark.mark(.names_nested),
                        }
                        // a good ranged read is never longer than the stored value
                        switch (v) {
                            .array => |a| switch (a.items) {
                                .int32 => |x| try testing.expect(x.?.len <= 12 and x.?.len >= 1),
                                .string => |x| try testing.expect(x.?.len <= 3 and x.?.len >= 1),
                                else => return error.UnexpectedType,
                            },
                            .scalar => |sc| try testing.expect(sc.string.?.len <= 6 and sc.string.?.len >= 1),
                            .empty => return error.UnexpectedEmpty,
                        }
                    } else try testing.expect(rangeStatusAllowed(dv.status.?));
                } else {
                    const incoming: encoding.Variant = switch (src.valueRangeAtMost(u8, 0, 3)) {
                        0 => .{ .array = .{ .items = .{ .int32 = &.{ 1, 2, 3, 4 } } } },
                        1 => .{ .scalar = .{ .int32 = 7 } },
                        2 => .{ .scalar = .{ .string = "ZZ" } },
                        else => .{ .scalar = .{ .string = "Q" } },
                    };
                    const sc = try rangeWrite(&rig, node, t.text(), incoming);
                    try testing.expect(rangeStatusAllowed(sc));
                    if (bad_syntax) try testing.expectEqual(status.bad_index_range_invalid, sc);
                    switch (target) {
                        0 => if (sc == status.good) RangeMark.mark(.grid_write),
                        1 => if (sc == status.good) RangeMark.mark(.text_write),
                        else => {},
                    }
                    if (sc == status.bad_type_mismatch) RangeMark.mark(.refused_type);
                }
                // no write ever changes the shape of a stored value
                const all = [_]services.ReadValueId{
                    readValueId(ids.arr, services.attribute_id.value, null, null),
                    readValueId(ids.grid, services.attribute_id.value, null, null),
                    readValueId(ids.text, services.attribute_id.value, null, null),
                    readValueId(ids.names, services.attribute_id.value, null, null),
                };
                const back = try readNodes(&rig, &all);
                defer services.freeReadResponse(gpa, back);
                const got = back.results.?;
                try testing.expectEqual(@as(usize, 5), got[0].value.?.array.items.int32.?.len);
                try testing.expectEqual(@as(usize, 12), got[1].value.?.array.items.int32.?.len);
                try testing.expectEqualSlices(i32, &.{ 3, 4 }, got[1].value.?.array.dimensions.?);
                try testing.expect(got[2].value.?.scalar.string.?.len == 6);
                try testing.expectEqual(@as(usize, 3), got[3].value.?.array.items.string.?.len);
                model = got[0].value.?.array.items.int32.?[0..5].*;
            },
        }
    }
}

fn fuzzRangeSmith(_: void, smith: *std.testing.Smith) !void {
    var script: [1024]u8 = undefined;
    var src: testkit.fuzz.ScriptSource = .init(script[0..smith.slice(&script)]);
    try fuzzRange(testkit.fuzz.ScriptSource, &src, testing.allocator);
}

test "fuzz: NumericRange on Read and Write" {
    try testing.fuzz({}, fuzzRangeSmith, .{});
}

test "fuzz driver: OPCUA_FUZZ (range)" {
    try fz.fuzz_driver.run(fuzzRange, .{ .prefix = "OPCUA_FUZZ", .name = "opcua-range", .scale = 16 });
}

test "fuzz harness: range, 300 seeds, reaches every outcome" {
    try RangeMark.reach(fuzzRange, "opcua-range", 300);
}

// ── whole-module mutation audit (2026-11-18): Hello parsing, limits, framing ──

const HelloReply = struct {
    ack: bool,
    /// ACK: receive, send, max message, max chunks. ERR: code in [0].
    limits: [4]u32 = @splat(0),
    reason: [48]u8 = undefined,
    reason_len: usize = 0,

    fn reasonText(r: *const HelloReply) []const u8 {
        return r.reason[0..r.reason_len];
    }
};

const HelloSpec = struct {
    version: u32 = 0,
    receive: u32 = 65536,
    send: u32 = 65536,
    max_message: u32 = 0,
    max_chunks: u32 = 0,
    url_len_field: i32 = 0,
    url: []const u8 = "",
    /// Pad the body with zero bytes up to this length (0 = no padding).
    pad_to: usize = 0,
    /// Cut the body to this many bytes (null = whole).
    cut: ?usize = null,
    /// Override the header's size field (null = honest).
    size_field: ?u32 = null,
};

fn helloReply(cfg: Config, spec: HelloSpec) !HelloReply {
    var rig: TestRig = undefined;
    try rig.init(testing.allocator, cfg);
    defer rig.deinit();
    var frame: [9000]u8 = @splat(0);
    var w: std.Io.Writer = .fixed(frame[8..]);
    try w.writeInt(u32, spec.version, .little);
    try w.writeInt(u32, spec.receive, .little);
    try w.writeInt(u32, spec.send, .little);
    try w.writeInt(u32, spec.max_message, .little);
    try w.writeInt(u32, spec.max_chunks, .little);
    try w.writeInt(i32, spec.url_len_field, .little);
    try w.writeAll(spec.url);
    var body_len = w.end;
    if (spec.pad_to > body_len) body_len = spec.pad_to;
    if (spec.cut) |c| body_len = c;
    frame[0..3].* = "HEL".*;
    frame[3] = 'F';
    std.mem.writeInt(u32, frame[4..8], spec.size_field orelse @as(u32, @intCast(8 + body_len)), .little);
    try rig.conn.feed(frame[0 .. 8 + body_len], &rig.server_out.writer, 0);
    const out = rig.server_out.written();
    var reply: HelloReply = .{ .ack = false };
    if (out.len == 0) return error.NoReply;
    if (std.mem.eql(u8, out[0..3], "ACK")) {
        reply.ack = true;
        for (0..4) |i| reply.limits[i] = std.mem.readInt(u32, out[12 + i * 4 ..][0..4], .little);
    } else {
        try testing.expectEqualSlices(u8, "ERR", out[0..3]);
        reply.limits[0] = std.mem.readInt(u32, out[8..12], .little);
        const n: usize = @intCast(std.mem.readInt(i32, out[12..16], .little));
        reply.reason_len = n;
        @memcpy(reply.reason[0..n], out[16..][0..n]);
    }
    return reply;
}

test "Hello: every malformed field is refused with its own status, the limits are the minimum of both sides" {
    const cfg = TestRig.defaultConfig();
    const t = testing;
    // the smallest legal Hello: exactly 24 body bytes, buffers exactly 8192
    const ok = try helloReply(cfg, .{ .receive = 8192, .send = 8192 });
    try t.expect(ok.ack);
    try t.expectEqual(@as(u32, 8192), ok.limits[0]);
    try t.expectEqual(@as(u32, 8192), ok.limits[1]);
    // one byte below the minimum, on either side
    for ([_]HelloSpec{ .{ .receive = 8191 }, .{ .send = 8191 } }) |spec| {
        const r = try helloReply(cfg, spec);
        try t.expect(!r.ack);
        try t.expectEqual(status.bad_tcp_not_enough_resources, r.limits[0]);
    }
    // a body shorter than the fixed part
    const trunc = try helloReply(cfg, .{ .cut = 23 });
    try t.expectEqual(status.bad_tcp_internal_error, trunc.limits[0]);
    try t.expectEqualStrings("truncated Hello", trunc.reasonText());
    // a protocol version other than 0
    try t.expectEqual(status.bad_protocol_version_unsupported, (try helloReply(cfg, .{ .version = 1 })).limits[0]);
    // URL length field: null (-1) and empty are fine, below -1 is not
    try t.expect((try helloReply(cfg, .{ .url_len_field = -1 })).ack);
    try t.expectEqual(status.bad_tcp_endpoint_url_invalid, (try helloReply(cfg, .{ .url_len_field = -2 })).limits[0]);
    // URL of exactly 4096 bytes is fine, 4097 is refused; a claim beyond the body is refused as "too long"
    const url4096: [4096]u8 = @splat('u');
    const url4097: [4097]u8 = @splat('u');
    try t.expect((try helloReply(cfg, .{ .url_len_field = 4096, .url = &url4096 })).ack);
    const too_long = try helloReply(cfg, .{ .url_len_field = 4097, .url = &url4097 });
    try t.expectEqual(status.bad_tcp_endpoint_url_invalid, too_long.limits[0]);
    const beyond = try helloReply(cfg, .{ .url_len_field = 10, .url = "short" });
    try t.expectEqualStrings("endpoint URL too long", beyond.reasonText());
    // a limit of 0 on either side means "the other side's"; otherwise the smaller wins
    var small = cfg;
    small.limits = .{ .receive_buffer_size = 16384, .send_buffer_size = 16384, .max_message_size = 0, .max_chunk_count = 7 };
    const m1 = try helloReply(small, .{ .max_message = 1000, .max_chunks = 0 });
    try t.expectEqual(@as(u32, 1000), m1.limits[2]);
    try t.expectEqual(@as(u32, 7), m1.limits[3]);
    const m2 = try helloReply(small, .{ .max_message = 0, .max_chunks = 3 });
    try t.expectEqual(@as(u32, 0), m2.limits[2]);
    try t.expectEqual(@as(u32, 3), m2.limits[3]);
    const m3 = try helloReply(small, .{ .max_chunks = 9 });
    try t.expectEqual(@as(u32, 7), m3.limits[3]);
}

test "framing: a header of size 7 and a size-8 Hello are refused differently; a chunk of exactly the buffer size is accepted" {
    var cfg = TestRig.defaultConfig();
    cfg.limits.receive_buffer_size = 8192;
    const t = testing;
    const small = try helloReply(cfg, .{ .cut = 0, .size_field = 7 });
    try t.expectEqual(status.bad_tcp_message_type_invalid, small.limits[0]);
    const empty = try helloReply(cfg, .{ .cut = 0 });
    try t.expectEqual(status.bad_tcp_internal_error, empty.limits[0]);
    // a Hello whose whole chunk is exactly receive_buffer_size bytes
    const exact = try helloReply(cfg, .{ .receive = 8192, .send = 8192, .pad_to = 8192 - 8 });
    try t.expect(exact.ack);
    const over = try helloReply(cfg, .{ .receive = 8192, .send = 8192, .size_field = 8193, .pad_to = 8192 - 8 });
    try t.expectEqual(status.bad_tcp_message_too_large, over.limits[0]);
    // fewer than 8 bytes yet: nothing to say
    var rig: TestRig = undefined;
    try rig.init(testing.allocator, cfg);
    defer rig.deinit();
    try rig.conn.feed("HEL", &rig.server_out.writer, 0);
    try rig.conn.feed("FAAA", &rig.server_out.writer, 0);
    try t.expectEqual(@as(usize, 0), rig.server_out.written().len);
}

test "Connection.init: both buffers are checked against their minimum" {
    var rig: TestRig = undefined;
    try rig.init(testing.allocator, TestRig.defaultConfig());
    defer rig.deinit();
    var big: [65536]u8 = undefined;
    var msg: [8192]u8 = undefined;
    var c = try Connection.init(&rig.srv, &big, &msg);
    c.deinit();
    try testing.expectError(error.BufferTooSmall, Connection.init(&rig.srv, big[0 .. 65536 - 1], &msg));
    try testing.expectError(error.BufferTooSmall, Connection.init(&rig.srv, &big, msg[0..8191]));
}

/// The ERR the server wrote: its status code and reason text (empty if none).
fn readErr(rig: *TestRig, reason_buf: []u8) !struct { code: u32, reason: []const u8 } {
    rig.aimReader();
    var buf: [512]u8 = undefined;
    const chunk = try rig.client_conn.recvChunk(&buf);
    try testing.expectEqual(transport.MessageType.error_msg, chunk.header.message_type);
    var r: std.Io.Reader = .fixed(chunk.body);
    const code = try r.takeInt(u32, .little);
    const n: usize = @intCast(try r.takeInt(i32, .little));
    @memcpy(reason_buf[0..n], try r.take(n));
    rig.clearServerOut();
    return .{ .code = code, .reason = reason_buf[0..n] };
}

/// One raw SecurityPolicy#None MSG chunk on the rig's open channel.
fn feedMsgChunk(rig: *TestRig, chunk_type: u8, request_id: u32, payload_len: usize) !void {
    var frame: [20000]u8 = @splat(0xab);
    const size = 8 + 16 + payload_len;
    frame[0..3].* = "MSG".*;
    frame[3] = chunk_type;
    std.mem.writeInt(u32, frame[4..8], @intCast(size), .little);
    std.mem.writeInt(u32, frame[8..12], rig.conn.channel_id, .little);
    std.mem.writeInt(u32, frame[12..16], rig.conn.token_id, .little);
    std.mem.writeInt(u32, frame[16..20], 1, .little);
    std.mem.writeInt(u32, frame[20..24], request_id, .little);
    try rig.conn.feed(frame[0..size], &rig.server_out.writer, rig.now_ms);
}

test "reassembly limits: chunk count, buffer and negotiated message size are exact, and 0 means unlimited" {
    const gpa = testing.allocator;
    const t = testing;
    var reason: [96]u8 = undefined;
    // max_chunk_count 3: three intermediates are fine, the fourth is not
    {
        var cfg = TestRig.defaultConfig();
        cfg.limits.max_chunk_count = 3;
        var rig: TestRig = undefined;
        try rig.init(gpa, cfg);
        defer rig.deinit();
        try rig.connect();
        for (0..3) |_| try feedMsgChunk(&rig, 'C', 7, 100);
        try t.expectEqual(@as(usize, 0), rig.server_out.written().len);
        try feedMsgChunk(&rig, 'C', 7, 100);
        const e = try readErr(&rig, &reason);
        try t.expectEqual(status.bad_tcp_message_too_large, e.code);
        try t.expectEqualStrings("chunk count exceeds the negotiated maximum", e.reason);
    }
    // 0 = no limit on either count or message size
    {
        var cfg = TestRig.defaultConfig();
        cfg.limits.max_chunk_count = 0;
        cfg.limits.max_message_size = 0;
        var rig: TestRig = undefined;
        try rig.init(gpa, cfg);
        defer rig.deinit();
        try rig.connect();
        for (0..5) |_| try feedMsgChunk(&rig, 'C', 7, 100);
        try t.expectEqual(@as(usize, 0), rig.server_out.written().len);
    }
    // negotiated max_message_size 10000: exactly 10000 bytes assemble, one more does not
    {
        var cfg = TestRig.defaultConfig();
        cfg.limits.max_message_size = 10_000;
        var rig: TestRig = undefined;
        try rig.init(gpa, cfg);
        defer rig.deinit();
        try rig.connect();
        try feedMsgChunk(&rig, 'C', 7, 5000);
        try feedMsgChunk(&rig, 'C', 7, 5000);
        try t.expectEqual(@as(usize, 0), rig.server_out.written().len);
        try feedMsgChunk(&rig, 'C', 7, 1);
        const e = try readErr(&rig, &reason);
        try t.expectEqualStrings("reassembled message exceeds the negotiated maximum", e.reason);
    }
    // the reassembly buffer itself: exactly its size fits, one more does not
    {
        var cfg = TestRig.defaultConfig();
        cfg.limits.max_message_size = 0;
        var rig: TestRig = undefined;
        try rig.init(gpa, cfg);
        defer rig.deinit();
        rig.conn.deinit();
        var small_msg: [8192]u8 = undefined;
        rig.conn = try Connection.init(&rig.srv, rig.recv_buf, &small_msg);
        try rig.connect();
        try feedMsgChunk(&rig, 'C', 7, 4096);
        try feedMsgChunk(&rig, 'C', 7, 4096);
        try t.expectEqual(@as(usize, 0), rig.server_out.written().len);
        try feedMsgChunk(&rig, 'C', 7, 1);
        const e = try readErr(&rig, &reason);
        try t.expectEqualStrings("reassembled message exceeds the reassembly buffer", e.reason);
    }
    // chunks of one message must agree on the request id (the same runs of type are not interleaved)
    {
        var rig: TestRig = undefined;
        try rig.init(gpa, TestRig.defaultConfig());
        defer rig.deinit();
        try rig.connect();
        try feedMsgChunk(&rig, 'C', 7, 10);
        try feedMsgChunk(&rig, 'C', 8, 10);
        const e = try readErr(&rig, &reason);
        try t.expectEqualStrings("interleaved chunk runs are not supported", e.reason);
    }
}

test "secure: the previous token ends exactly at its deadline, an unknown token never rides on it" {
    const gpa = testing.allocator;
    var prng = std.Random.DefaultCsprng.init(@as([32]u8, @splat(0x35)));
    const pki = try TestPki.init(gpa, &prng, .{});
    defer pki.deinit(gpa);
    var endpoint_buf: [3]services.EndpointDescription = undefined;
    const endpoints = secureTestEndpoints(&endpoint_buf, pki.server.certificate_der);
    var config = secureTestConfig(endpoints, pki);
    config.security.?.token_renewal_overlap_ms = 5_000;
    var rig: TestRig = undefined;
    try rig.init(gpa, config);
    defer rig.deinit();
    try rig.connectSecure(.sign, &pki);
    const first_token = rig.conn.token_id;
    const first_keys = rig.conn.keys.?;
    rig.now_ms = 1_000;
    _ = try rig.openChannelSecure(.sign, .renew, 600_000);
    var reason: [96]u8 = undefined;

    const Probe = struct {
        fn send(r: *TestRig, token: u32, keys: security.ChannelKeys, now: i64) !void {
            const saved_token = r.channel.token_id;
            const saved_keys = r.channel.security.?.keys;
            defer {
                r.channel.token_id = saved_token;
                r.channel.security.?.keys = saved_keys;
            }
            r.channel.token_id = token;
            r.channel.security.?.keys = keys;
            r.now_ms = now;
            r.channel.sendService(.message, services.type_id.read_request, services.ReadRequest, .{
                .request_header = r.header(r.authToken()),
                .max_age = 0,
                .timestamps_to_return = .both,
                .nodes_to_read = &[_]services.ReadValueId{.{
                    .node_id = r.answer_id,
                    .attribute_id = services.attribute_id.value,
                    .index_range = null,
                    .data_encoding = .{ .namespace_index = 0, .name = null },
                }},
            }, services.encodeReadRequest) catch unreachable;
            try r.pump();
        }
    };
    // exactly at the deadline (1000 + 5000) the old token still works
    try Probe.send(&rig, first_token, first_keys, 6_000);
    try testing.expect(!rig.conn.isClosed());
    rig.clearServerOut();
    // a token that is neither the current nor the previous one is refused inside the window,
    // as an unknown token (not as "no keys")
    try Probe.send(&rig, first_token +% 1000, first_keys, 4_000);
    const e = try readErr(&rig, &reason);
    try testing.expectEqual(status.bad_secure_channel_token_unknown, e.code);
    try testing.expectEqualStrings("unknown or expired security token", e.reason);
}

test "secure: a renewal with another certificate, a #None renewal and an unknown policy are refused with their own reason" {
    const gpa = testing.allocator;
    var prng = std.Random.DefaultCsprng.init(@as([32]u8, @splat(0x36)));
    const pki = try TestPki.init(gpa, &prng, .{});
    defer pki.deinit(gpa);
    var other: security.Credentials = undefined;
    try security.Credentials.generateSelfSigned(gpa, prng.random(), .{
        .modulus_bits = 1024,
        .insecure_allow_key_length_outside_policy = true,
        .common_name = "another client",
        .not_before = "190101000000Z",
        .not_after = "300101000000Z",
    }, &other);
    defer other.deinit(gpa);
    var endpoint_buf: [3]services.EndpointDescription = undefined;
    const endpoints = secureTestEndpoints(&endpoint_buf, pki.server.certificate_der);
    const config = secureTestConfig(endpoints, pki);
    var reason: [96]u8 = undefined;
    var nonce: [32]u8 = @splat(9);

    // renewal presenting a different certificate than the one that opened the channel
    {
        var rig: TestRig = undefined;
        try rig.init(gpa, config);
        defer rig.deinit();
        try rig.connectSecure(.sign, &pki);
        rig.channel.security.?.credentials = &other;
        try rig.sendOpenSecure(.sign, .renew, &nonce);
        const e = try readErr(&rig, &reason);
        try testing.expectEqual(status.bad_certificate_invalid, e.code);
        try testing.expect(std.mem.startsWith(u8, e.reason, "OpenSecureChannel certificate differs"));
    }
    // a SecurityPolicy#None renewal on a secured channel
    {
        var rig: TestRig = undefined;
        try rig.init(gpa, config);
        defer rig.deinit();
        try rig.connectSecure(.sign, &pki);
        rig.channel.security = null;
        rig.channel.sendService(.open_secure_channel, services.type_id.open_secure_channel_request, services.OpenSecureChannelRequest, .{
            .request_header = rig.channel.nextRequestHeader(services.null_node_id, 10_000),
            .client_protocol_version = 0,
            .request_type = .renew,
            .security_mode = .none,
            .client_nonce = &.{},
            .requested_lifetime = 600_000,
        }, services.encodeOpenSecureChannelRequest) catch unreachable;
        try rig.pump();
        const e = try readErr(&rig, &reason);
        try testing.expectEqual(status.bad_security_policy_rejected, e.code);
        try testing.expect(std.mem.startsWith(u8, e.reason, "SecurityPolicy#None OPN on a secured channel"));
    }
    // an unknown policy URI is refused as such, before anything else about the message
    {
        var rig: TestRig = undefined;
        try rig.init(gpa, config);
        defer rig.deinit();
        try rig.handshake();
        var frame: [64]u8 = @splat(0);
        var w: std.Io.Writer = .fixed(frame[8..]);
        try w.writeInt(u32, 0, .little);
        const uri = "http://example.invalid/UnknownPolicy";
        try w.writeInt(i32, uri.len, .little);
        try w.writeAll(uri);
        try w.writeInt(i32, -1, .little);
        try w.writeInt(i32, -1, .little);
        frame[0..3].* = "OPN".*;
        frame[3] = 'F';
        std.mem.writeInt(u32, frame[4..8], @intCast(8 + w.end), .little);
        try rig.conn.feed(frame[0 .. 8 + w.end], &rig.server_out.writer, 0);
        const e = try readErr(&rig, &reason);
        try testing.expectEqual(status.bad_security_policy_rejected, e.code);
        try testing.expectEqualStrings("unsupported SecurityPolicy", e.reason);
    }
    // max_certificate_len: exactly the certificate's size is accepted, one byte less is not
    {
        var cfg = config;
        cfg.security.?.max_certificate_len = pki.client.certificate_der.len;
        var rig: TestRig = undefined;
        try rig.init(gpa, cfg);
        defer rig.deinit();
        try rig.connectSecure(.sign, &pki);
    }
    {
        var cfg = config;
        cfg.security.?.max_certificate_len = pki.client.certificate_der.len - 1;
        var rig: TestRig = undefined;
        try rig.init(gpa, cfg);
        defer rig.deinit();
        try rig.handshake();
        rig.armSecurity(.sign, &pki.client, pki.server.certificate_der);
        try rig.sendOpenSecure(.sign, .issue, &nonce);
        const e = try readErr(&rig, &reason);
        try testing.expectEqual(status.bad_certificate_invalid, e.code);
        try testing.expect(std.mem.startsWith(u8, e.reason, "SenderCertificate exceeds"));
    }
}

fn expectFault(rig: *TestRig, expected: encoding.StatusCode, result: anytype) !void {
    if (result) |_| {
        return error.TestExpectedServiceFault;
    } else |err| {
        try testing.expectEqual(error.ServiceFault, err);
        try testing.expectEqual(expected, rig.channel.last_service_result);
    }
}

test "services: empty and over-limit operation lists are refused, the limit itself is served, the handle is echoed" {
    var cfg = TestRig.defaultConfig();
    cfg.max_operations_per_request = 2;
    var rig: TestRig = undefined;
    try rig.init(testing.allocator, cfg);
    defer rig.deinit();
    try rig.connect();
    const t = testing;
    const gpa = testing.allocator;
    const val = services.attribute_id.value;
    const no_enc: encoding.QualifiedName = .{ .namespace_index = 0, .name = null };

    // Read
    const read_ids = [_]services.ReadValueId{
        .{ .node_id = rig.answer_id, .attribute_id = val, .index_range = null, .data_encoding = no_enc },
        .{ .node_id = rig.answer_id, .attribute_id = 0, .index_range = null, .data_encoding = no_enc },
        .{ .node_id = rig.answer_id, .attribute_id = 28, .index_range = null, .data_encoding = no_enc },
    };
    for ([_]usize{ 0, 1, 2, 3 }) |n| {
        var h = rig.header(rig.authToken());
        h.request_handle = 0xBEEF;
        const res = rig.call(.message, services.type_id.read_request, services.ReadRequest, .{
            .request_header = h,
            .max_age = 0,
            .timestamps_to_return = .both,
            .nodes_to_read = read_ids[0..n],
        }, services.encodeReadRequest, services.ReadResponse, services.type_id.read_response, services.decodeReadResponse, services.result_fns.read);
        if (n == 0) {
            try expectFault(&rig, status.bad_nothing_to_do, res);
        } else if (n == 3) {
            try expectFault(&rig, status.bad_too_many_operations, res);
        } else {
            const resp = try res;
            defer services.freeReadResponse(gpa, resp);
            try t.expectEqual(@as(u32, 0xBEEF), resp.response_header.request_handle);
            try t.expectEqual(n, resp.results.?.len);
            if (n == 2) try t.expectEqual(status.bad_attribute_id_invalid, resp.results.?[1].status.?);
        }
    }
    // a ReadRequest with an invalid timestamps-to-return
    {
        const res = rig.call(.message, services.type_id.read_request, services.ReadRequest, .{
            .request_header = rig.header(rig.authToken()),
            .max_age = 0,
            .timestamps_to_return = .invalid,
            .nodes_to_read = read_ids[0..1],
        }, services.encodeReadRequest, services.ReadResponse, services.type_id.read_response, services.decodeReadResponse, services.result_fns.read);
        try expectFault(&rig, status.bad_timestamps_to_return_invalid, res);
    }

    // Write
    const writes = [_]services.WriteValue{
        .{ .node_id = rig.answer_id, .attribute_id = val, .index_range = null, .value = .{ .value = .{ .scalar = .{ .int32 = 5 } } } },
        .{ .node_id = rig.answer_id, .attribute_id = 0, .index_range = null, .value = .{ .value = .{ .scalar = .{ .int32 = 5 } } } },
        .{ .node_id = rig.answer_id, .attribute_id = val, .index_range = null, .value = .{ .value = .{ .scalar = .{ .int32 = 6 } } } },
    };
    for ([_]usize{ 0, 2, 3 }) |n| {
        var h = rig.header(rig.authToken());
        h.request_handle = 0xCAFE;
        const res = rig.call(.message, services.type_id.write_request, services.WriteRequest, .{
            .request_header = h,
            .nodes_to_write = writes[0..n],
        }, services.encodeWriteRequest, services.WriteResponse, services.type_id.write_response, services.decodeWriteResponse, services.result_fns.write);
        if (n == 0) {
            try expectFault(&rig, status.bad_nothing_to_do, res);
        } else if (n == 3) {
            try expectFault(&rig, status.bad_too_many_operations, res);
        } else {
            const resp = try res;
            defer services.freeWriteResponse(gpa, resp);
            try t.expectEqual(@as(u32, 0xCAFE), resp.response_header.request_handle);
            try t.expectEqual(status.good, resp.results.?[0]);
            try t.expectEqual(status.bad_attribute_id_invalid, resp.results.?[1]);
        }
    }

    // Browse
    const browse_one: services.BrowseDescription = .{
        .node_id = nodestore.n0(nodestore.id.objects_folder),
        .browse_direction = .forward,
        .reference_type_id = services.null_node_id,
        .include_subtypes = true,
        .node_class_mask = 0,
        .result_mask = 0x3f,
    };
    const browses = [_]services.BrowseDescription{ browse_one, browse_one, browse_one };
    for ([_]usize{ 0, 2, 3 }) |n| {
        var h = rig.header(rig.authToken());
        h.request_handle = 0xF00D;
        const res = rig.call(.message, services.type_id.browse_request, services.BrowseRequest, .{
            .request_header = h,
            .view = services.no_view,
            .requested_max_references_per_node = 0,
            .nodes_to_browse = browses[0..n],
        }, services.encodeBrowseRequest, services.BrowseResponse, services.type_id.browse_response, services.decodeBrowseResponse, services.result_fns.browse);
        if (n == 0) {
            try expectFault(&rig, status.bad_nothing_to_do, res);
        } else if (n == 3) {
            try expectFault(&rig, status.bad_too_many_operations, res);
        } else {
            const resp = try res;
            defer services.freeBrowseResponse(gpa, resp);
            try t.expectEqual(@as(u32, 0xF00D), resp.response_header.request_handle);
        }
    }

    // Call
    const method_call: services.CallMethodRequest = .{ .object_id = rig.device_id, .method_id = rig.method_id, .input_arguments = &[_]encoding.Variant{.{ .scalar = .{ .int32 = 4 } }} };
    const calls = [_]services.CallMethodRequest{ method_call, method_call, method_call };
    for ([_]usize{ 0, 2, 3 }) |n| {
        var h = rig.header(rig.authToken());
        h.request_handle = 0xABBA;
        const res = rig.call(.message, services.type_id.call_request, services.CallRequest, .{
            .request_header = h,
            .methods_to_call = calls[0..n],
        }, services.encodeCallRequest, services.CallResponse, services.type_id.call_response, services.decodeCallResponse, services.result_fns.call);
        if (n == 0) {
            try expectFault(&rig, status.bad_nothing_to_do, res);
        } else if (n == 3) {
            try expectFault(&rig, status.bad_too_many_operations, res);
        } else {
            const resp = try res;
            defer services.freeCallResponse(gpa, resp);
            try t.expectEqual(@as(u32, 0xABBA), resp.response_header.request_handle);
            try t.expectEqual(status.good, resp.results.?[0].status_code);
        }
    }
}

test "revision helpers: zero means the default, NaN and out-of-range requests are clamped" {
    const t = testing;
    const cfg = TestRig.defaultConfig();
    // SecureChannel token lifetime
    try t.expectEqual(@as(u32, 600_000), Connection.clampLifetime(0));
    try t.expectEqual(@as(u32, 60_000), Connection.clampLifetime(1));
    try t.expectEqual(@as(u32, 100_000), Connection.clampLifetime(100_000));
    try t.expectEqual(@as(u32, 3_600_000), Connection.clampLifetime(std.math.maxInt(u32)));
    try t.expectEqual(@as(u32, 5_000), Connection.clampLifetimeBand(0, 1_000, 5_000));
    try t.expectEqual(@as(u32, 600_000), Connection.clampLifetimeBand(0, 1_000, 1_000_000));
    try t.expectEqual(@as(u32, 10), Connection.clampLifetimeBand(3, 10, 20));
    try t.expectEqual(@as(u32, 20), Connection.clampLifetimeBand(30, 10, 20));
    try t.expectEqual(@as(u32, 20), Connection.clampLifetimeBand(7, 50, 20));
    // subscription revisions
    try t.expectEqual(cfg.min_publishing_interval_ms, Connection.reviseInterval(&cfg, std.math.nan(f64)));
    try t.expectEqual(cfg.min_publishing_interval_ms, Connection.reviseInterval(&cfg, 0));
    try t.expectEqual(cfg.min_publishing_interval_ms, Connection.reviseInterval(&cfg, -5));
    try t.expectEqual(@as(f64, 1000), Connection.reviseInterval(&cfg, 1000));
    try t.expectEqual(cfg.max_publishing_interval_ms, Connection.reviseInterval(&cfg, 1e12));
    try t.expectEqual(@as(u32, 10), Connection.reviseKeepAlive(0));
    try t.expectEqual(@as(u32, 5), Connection.reviseKeepAlive(5));
    try t.expectEqual(@as(u32, 1000), Connection.reviseKeepAlive(5000));
    try t.expectEqual(@as(u32, 30), Connection.reviseLifetime(&cfg, 0, 10));
    try t.expectEqual(@as(u32, 30), Connection.reviseLifetime(&cfg, 5, 10));
    try t.expectEqual(@as(u32, 100), Connection.reviseLifetime(&cfg, 100, 10));
    try t.expectEqual(cfg.max_lifetime_count, Connection.reviseLifetime(&cfg, std.math.maxInt(u32), 10));
}

test "limits: sessions, subscriptions, monitored items and continuation points stop exactly at their configured number" {
    const gpa = testing.allocator;
    const t = testing;
    var cfg = TestRig.defaultConfig();
    cfg.max_sessions = 1;
    cfg.max_subscriptions_per_session = 1;
    cfg.max_monitored_items_per_subscription = 1;
    cfg.max_continuation_points = 1;
    var rig: TestRig = undefined;
    try rig.init(gpa, cfg);
    defer rig.deinit();
    try rig.connect();

    // a second session is refused
    try t.expectError(error.ServiceFault, rig.createSessionNamed("second"));
    try t.expectEqual(status.bad_too_many_sessions, rig.channel.last_service_result);

    // one subscription, then BadTooManySubscriptions
    const sub = try createSubscription(&rig, 1000, 10);
    defer services.freeCreateSubscriptionResponse(gpa, sub);
    try t.expectError(error.ServiceFault, createSubscription(&rig, 1000, 10));
    try t.expectEqual(status.bad_too_many_subscriptions, rig.channel.last_service_result);

    // one monitored item, then a per-item BadTooManyMonitoredItems
    const first = try rigCreateMonitoredItem(&rig, sub.subscription_id, rig.answer_id, 1);
    defer services.freeCreateMonitoredItemsResponse(gpa, first);
    try t.expectEqual(status.good, first.results.?[0].status_code);
    const second = try rigCreateMonitoredItem(&rig, sub.subscription_id, rig.answer_id, 2);
    defer services.freeCreateMonitoredItemsResponse(gpa, second);
    try t.expectEqual(status.bad_too_many_monitored_items, second.results.?[0].status_code);

    // one continuation point, then a per-node BadNoContinuationPoints
    const browse_objects = [_]services.BrowseDescription{.{
        .node_id = nodestore.n0(nodestore.id.objects_folder),
        .browse_direction = .forward,
        .reference_type_id = services.null_node_id,
        .include_subtypes = true,
        .node_class_mask = 0,
        .result_mask = 0x3f,
    }};
    var statuses: [2]encoding.StatusCode = undefined;
    for (&statuses) |*s| {
        const resp = try rig.call(.message, services.type_id.browse_request, services.BrowseRequest, .{
            .request_header = rig.header(rig.authToken()),
            .view = services.no_view,
            .requested_max_references_per_node = 1,
            .nodes_to_browse = &browse_objects,
        }, services.encodeBrowseRequest, services.BrowseResponse, services.type_id.browse_response, services.decodeBrowseResponse, services.result_fns.browse);
        defer services.freeBrowseResponse(gpa, resp);
        s.* = resp.results.?[0].status_code;
    }
    try t.expectEqual(status.good, statuses[0]);
    try t.expectEqual(status.bad_no_continuation_points, statuses[1]);
}

test "Server session table: lookup length, removal identity, channel release count and the exact expiry instant" {
    const gpa = testing.allocator;
    const t = testing;
    var rig: TestRig = undefined;
    try rig.init(gpa, TestRig.defaultConfig());
    defer rig.deinit();
    try rig.connect();
    try rig.createSessionNamed("second");
    try t.expectEqual(@as(usize, 2), rig.srv.sessions.items.len);
    const first = rig.srv.sessions.items[0];
    const second = rig.srv.sessions.items[1];

    // the authentication token is exactly 32 bytes
    var token: [33]u8 = undefined;
    @memcpy(token[0..32], &first.auth_token);
    token[32] = 0;
    const exact: encoding.NodeId = .{ .byte_string = .{ .namespace = 0, .id = token[0..32] } };
    const longer: encoding.NodeId = .{ .byte_string = .{ .namespace = 0, .id = token[0..33] } };
    const shorter: encoding.NodeId = .{ .byte_string = .{ .namespace = 0, .id = token[0..31] } };
    try t.expectEqual(@as(?*Session, first), rig.srv.findSession(exact));
    try t.expectEqual(@as(?*Session, null), rig.srv.findSession(longer));
    try t.expectEqual(@as(?*Session, null), rig.srv.findSession(shorter));

    // channel 0 never matches anything (not even a session that carries id 0);
    // the rig's channel owns both sessions
    second.channel_id = 0;
    try t.expectEqual(@as(usize, 0), rig.srv.closeChannelSessions(0));
    try t.expectEqual(@as(usize, 2), rig.srv.sessions.items.len);
    second.channel_id = rig.conn.channel_id;
    try t.expectEqual(@as(usize, 2), rig.srv.sessionsOnChannel(rig.conn.channel_id));

    // expiry: alive at exactly the timeout, gone one millisecond later
    first.last_activity_ms = 0;
    first.timeout_ms = 1000;
    second.last_activity_ms = 10_000_000;
    rig.srv.expireSessions(1000);
    try t.expectEqual(@as(usize, 2), rig.srv.sessions.items.len);
    rig.srv.expireSessions(1001);
    try t.expectEqual(@as(usize, 1), rig.srv.sessions.items.len);
    try t.expectEqual(second, rig.srv.sessions.items[0]);

    // removing a session removes that one, not the first in the table
    try rig.createSessionNamed("third");
    const third = rig.srv.sessions.items[1];
    rig.srv.removeSession(third);
    try t.expectEqual(@as(usize, 1), rig.srv.sessions.items.len);
    try t.expectEqual(second, rig.srv.sessions.items[0]);

    // closing the channel frees what is left and says how many
    try t.expectEqual(@as(usize, 1), rig.srv.closeChannelSessions(rig.conn.channel_id));
    try t.expectEqual(@as(usize, 0), rig.srv.sessions.items.len);
}

test "Subscription sequence numbers wrap past 4294967295 to 1, never to 0" {
    var sub: Subscription = undefined;
    sub.next_sequence_number = std.math.maxInt(u32) - 1;
    try testing.expectEqual(@as(u32, std.math.maxInt(u32) - 1), sub.takeSequenceNumber());
    try testing.expectEqual(@as(u32, std.math.maxInt(u32)), sub.next_sequence_number);
    try testing.expectEqual(@as(u32, std.math.maxInt(u32)), sub.takeSequenceNumber());
    try testing.expectEqual(@as(u32, 1), sub.next_sequence_number);
}

test "identity: an absent or empty token is Anonymous, and only where anonymous access is allowed" {
    const gpa = testing.allocator;
    for ([_]bool{ true, false }) |allow| {
        var cfg = TestRig.defaultConfig();
        cfg.allow_anonymous = allow;
        var rig: TestRig = undefined;
        try rig.init(gpa, cfg);
        defer rig.deinit();
        try rig.handshake();
        try rig.openChannel();
        try rig.createSession();
        var buf: [128]u8 = undefined;
        const tokens = [_]encoding.ExtensionObject{
            .{ .type_id = services.null_node_id, .encoding = .no_body },
            .{ .type_id = services.null_node_id, .encoding = .byte_string, .body = "" },
            try rig.anonymousToken(&buf),
        };
        for (tokens) |token| {
            if (rig.activateSession(token)) |_| {
                try testing.expect(allow);
            } else |_| {
                try testing.expect(!allow);
                try testing.expectEqual(status.bad_identity_token_rejected, rig.channel.last_service_result);
            }
        }
    }
}

test "secure CreateSession: the certificate must be the channel's and the nonce exactly 32 bytes" {
    const gpa = testing.allocator;
    var prng = std.Random.DefaultCsprng.init(@as([32]u8, @splat(0x37)));
    const pki = try TestPki.init(gpa, &prng, .{});
    defer pki.deinit(gpa);
    var other: security.Credentials = undefined;
    try security.Credentials.generateSelfSigned(gpa, prng.random(), .{
        .modulus_bits = 1024,
        .insecure_allow_key_length_outside_policy = true,
        .common_name = "session cert impostor",
        .not_before = "190101000000Z",
        .not_after = "300101000000Z",
    }, &other);
    defer other.deinit(gpa);
    var endpoint_buf: [3]services.EndpointDescription = undefined;
    const endpoints = secureTestEndpoints(&endpoint_buf, pki.server.certificate_der);
    var rig: TestRig = undefined;
    try rig.init(gpa, secureTestConfig(endpoints, pki));
    defer rig.deinit();
    try rig.handshake();
    rig.armSecurity(.sign, &pki.client, pki.server.certificate_der);
    _ = try rig.openChannelSecure(.sign, .issue, 600_000);

    const Try = struct {
        fn create(r: *TestRig, cert: ?[]const u8, nonce: []const u8) !void {
            const response = try r.call(
                .message,
                services.type_id.create_session_request,
                services.CreateSessionRequest,
                .{
                    .request_header = r.header(services.null_node_id),
                    .client_description = .{
                        .application_uri = "urn:zig-libs:opcua:test-client",
                        .product_uri = "urn:zig-libs:opcua",
                        .application_name = .{ .locale = "en", .text = "t" },
                        .application_type = .client,
                        .gateway_server_uri = null,
                        .discovery_profile_uri = null,
                        .discovery_urls = null,
                    },
                    .server_uri = null,
                    .endpoint_url = test_endpoint_url,
                    .session_name = "s",
                    .client_nonce = nonce,
                    .client_certificate = cert,
                    .requested_session_timeout = 120_000,
                    .max_response_message_size = 0,
                },
                services.encodeCreateSessionRequest,
                services.CreateSessionResponse,
                services.type_id.create_session_response,
                services.decodeCreateSessionResponse,
                services.result_fns.create_session,
            );
            defer services.freeCreateSessionResponse(r.gpa, response);
            encoding.freeNodeId(r.gpa, response.authentication_token);
            encoding.freeNodeId(r.gpa, response.session_id);
        }
    };
    const nonce33: [33]u8 = @splat(7);
    try testing.expectError(error.ServiceFault, Try.create(&rig, null, nonce33[0..32]));
    try testing.expectEqual(status.bad_certificate_invalid, rig.channel.last_service_result);
    try testing.expectError(error.ServiceFault, Try.create(&rig, other.certificate_der, nonce33[0..32]));
    try testing.expectEqual(status.bad_certificate_invalid, rig.channel.last_service_result);
    try testing.expectError(error.ServiceFault, Try.create(&rig, pki.client.certificate_der, nonce33[0..31]));
    try testing.expectEqual(status.bad_nonce_invalid, rig.channel.last_service_result);
    try testing.expectError(error.ServiceFault, Try.create(&rig, pki.client.certificate_der, nonce33[0..33]));
    try testing.expectEqual(status.bad_nonce_invalid, rig.channel.last_service_result);
    try Try.create(&rig, pki.client.certificate_der, nonce33[0..32]);
}

fn browseDevice(rig: *TestRig, direction: services.BrowseDirection, ref_type: encoding.NodeId, subtypes: bool, class_mask: u32, result_mask: u32) !services.BrowseResponse {
    const nodes = [_]services.BrowseDescription{.{
        .node_id = rig.device_id,
        .browse_direction = direction,
        .reference_type_id = ref_type,
        .include_subtypes = subtypes,
        .node_class_mask = class_mask,
        .result_mask = result_mask,
    }};
    return rig.call(.message, services.type_id.browse_request, services.BrowseRequest, .{
        .request_header = rig.header(rig.authToken()),
        .view = services.no_view,
        .requested_max_references_per_node = 0,
        .nodes_to_browse = &nodes,
    }, services.encodeBrowseRequest, services.BrowseResponse, services.type_id.browse_response, services.decodeBrowseResponse, services.result_fns.browse);
}

test "browse: direction, reference type (with and without subtypes), node class mask and result mask each take effect" {
    const gpa = testing.allocator;
    const t = testing;
    var rig: TestRig = undefined;
    try rig.init(gpa, TestRig.defaultConfig());
    defer rig.deinit();
    try rig.connect();
    const n0 = nodestore.n0;
    const ids = nodestore.id;
    const Case = struct { dir: services.BrowseDirection, ref: encoding.NodeId, sub: bool, classes: u32, count: usize };
    const cases = [_]Case{
        .{ .dir = .forward, .ref = services.null_node_id, .sub = true, .classes = 0, .count = 3 },
        .{ .dir = .inverse, .ref = services.null_node_id, .sub = true, .classes = 0, .count = 1 },
        .{ .dir = .both, .ref = services.null_node_id, .sub = true, .classes = 0, .count = 4 },
        .{ .dir = .forward, .ref = n0(ids.has_component), .sub = false, .classes = 0, .count = 2 },
        .{ .dir = .forward, .ref = n0(ids.hierarchical_references), .sub = false, .classes = 0, .count = 0 },
        .{ .dir = .forward, .ref = n0(ids.hierarchical_references), .sub = true, .classes = 0, .count = 2 },
        .{ .dir = .forward, .ref = services.null_node_id, .sub = true, .classes = 2, .count = 1 }, // Variable
        .{ .dir = .forward, .ref = services.null_node_id, .sub = true, .classes = 4, .count = 1 }, // Method
        .{ .dir = .forward, .ref = services.null_node_id, .sub = true, .classes = 6, .count = 2 },
    };
    for (cases) |c| {
        const resp = try browseDevice(&rig, c.dir, c.ref, c.sub, c.classes, nodestore.result_mask.all);
        defer services.freeBrowseResponse(gpa, resp);
        try t.expectEqual(status.good, resp.results.?[0].status_code);
        try t.expectEqual(c.count, if (resp.results.?[0].references) |r| r.len else 0);
    }

    // result mask: each bit controls exactly its own field
    const rm = nodestore.result_mask;
    const bits = [_]u32{ rm.reference_type_id, rm.is_forward, rm.node_class, rm.browse_name, rm.display_name, rm.type_definition };
    for (bits, 0..) |bit, which| {
        const resp = try browseDevice(&rig, .forward, n0(ids.has_component), false, 0, bit);
        defer services.freeBrowseResponse(gpa, resp);
        const ref = resp.results.?[0].references.?[0];
        try t.expectEqual(which == 0, !services.nodeIdEql(ref.reference_type_id, services.null_node_id));
        try t.expectEqual(which == 1, ref.is_forward);
        try t.expectEqual(which == 2, ref.node_class != .unspecified);
        try t.expectEqual(which == 3, ref.browse_name.name != null);
        try t.expectEqual(which == 4, ref.display_name.text != null);
        try t.expectEqual(which == 5, !services.nodeIdEql(ref.type_definition.node_id, services.null_node_id));
    }
    // an unknown reference type is refused per node
    const bad = try browseDevice(&rig, .forward, n0(999_999), true, 0, rm.all);
    defer services.freeBrowseResponse(gpa, bad);
    try t.expectEqual(status.bad_reference_type_id_invalid, bad.results.?[0].status_code);
}

test "subscriptions: Modify and SetPublishingMode change exactly the stored fields, echo the handle, and refuse unknown ids" {
    const gpa = testing.allocator;
    const t = testing;
    var rig: TestRig = undefined;
    try rig.init(gpa, TestRig.defaultConfig());
    defer rig.deinit();
    try rig.connect();
    const created = try createSubscription(&rig, 1000, 10);
    defer services.freeCreateSubscriptionResponse(gpa, created);
    const sub = rig.srv.sessions.items[0].subscriptions.items[0];

    var h = rig.header(rig.authToken());
    h.request_handle = 0x1234;
    const mod = try rig.call(.message, services.type_id.modify_subscription_request, services.ModifySubscriptionRequest, .{
        .request_header = h,
        .subscription_id = created.subscription_id,
        .requested_publishing_interval = 500,
        .requested_lifetime_count = 100,
        .requested_max_keep_alive_count = 7,
        .max_notifications_per_publish = 5,
        .priority = 9,
    }, services.encodeModifySubscriptionRequest, services.ModifySubscriptionResponse, services.type_id.modify_subscription_response, services.decodeModifySubscriptionResponse, services.result_fns.modify_subscription);
    defer services.freeModifySubscriptionResponse(gpa, mod);
    try t.expectEqual(@as(u32, 0x1234), mod.response_header.request_handle);
    try t.expectEqual(@as(f64, 500), mod.revised_publishing_interval);
    try t.expectEqual(@as(f64, 500), sub.publishing_interval_ms);
    try t.expectEqual(@as(u32, 7), sub.max_keep_alive_count);
    try t.expectEqual(@as(u32, 100), sub.lifetime_count);
    try t.expectEqual(@as(u32, 5), sub.max_notifications_per_publish);
    try t.expectEqual(@as(u8, 9), sub.priority);
    try t.expectEqual(rig.now_ms + 500, sub.next_publish_ms);

    // 0 = the server's own cap
    const mod0 = try rig.call(.message, services.type_id.modify_subscription_request, services.ModifySubscriptionRequest, .{
        .request_header = rig.header(rig.authToken()),
        .subscription_id = created.subscription_id,
        .requested_publishing_interval = 500,
        .requested_lifetime_count = 100,
        .requested_max_keep_alive_count = 7,
        .max_notifications_per_publish = 0,
        .priority = 0,
    }, services.encodeModifySubscriptionRequest, services.ModifySubscriptionResponse, services.type_id.modify_subscription_response, services.decodeModifySubscriptionResponse, services.result_fns.modify_subscription);
    defer services.freeModifySubscriptionResponse(gpa, mod0);
    try t.expectEqual(rig.srv.config.max_notifications_per_publish, sub.max_notifications_per_publish);

    // SetPublishingMode: a known and an unknown id, then the same on an empty list
    var h2 = rig.header(rig.authToken());
    h2.request_handle = 0x4321;
    const ids = [_]u32{ created.subscription_id, created.subscription_id + 1000 };
    const set = try rig.call(.message, services.type_id.set_publishing_mode_request, services.SetPublishingModeRequest, .{
        .request_header = h2,
        .publishing_enabled = false,
        .subscription_ids = &ids,
    }, services.encodeSetPublishingModeRequest, services.SetPublishingModeResponse, services.type_id.set_publishing_mode_response, services.decodeSetPublishingModeResponse, services.result_fns.set_publishing_mode);
    defer services.freeSetPublishingModeResponse(gpa, set);
    try t.expectEqual(@as(u32, 0x4321), set.response_header.request_handle);
    try t.expectEqual(status.good, set.results.?[0]);
    try t.expectEqual(status.bad_subscription_id_invalid, set.results.?[1]);
    try t.expect(!sub.publishing_enabled);
    try t.expectError(error.ServiceFault, rig.call(.message, services.type_id.set_publishing_mode_request, services.SetPublishingModeRequest, .{
        .request_header = rig.header(rig.authToken()),
        .publishing_enabled = true,
        .subscription_ids = &.{},
    }, services.encodeSetPublishingModeRequest, services.SetPublishingModeResponse, services.type_id.set_publishing_mode_response, services.decodeSetPublishingModeResponse, services.result_fns.set_publishing_mode));
    try t.expectEqual(status.bad_nothing_to_do, rig.channel.last_service_result);
    try t.expect(!sub.publishing_enabled);
}

// ── wave 6: whole-module mutation, second pass (opcua2) ─────────────────────

/// One raw chunk with an exact body, bypassing the client `Channel`.
fn feedRaw(rig: *TestRig, msg_type: *const [3]u8, chunk_type: u8, body: []const u8) !void {
    var frame: [512]u8 = undefined;
    frame[0..3].* = msg_type.*;
    frame[3] = chunk_type;
    std.mem.writeInt(u32, frame[4..8], @intCast(8 + body.len), .little);
    @memcpy(frame[8..][0..body.len], body);
    try rig.conn.feed(frame[0 .. 8 + body.len], &rig.server_out.writer, rig.now_ms);
}

fn words(comptime n: usize, vals: [n]u32) [4 * n]u8 {
    var out: [4 * n]u8 = undefined;
    for (vals, 0..) |v, i| std.mem.writeInt(u32, out[4 * i ..][0..4], v, .little);
    return out;
}

/// Does a value of `T` hold an RSA private key itself (not behind a pointer)?
fn holdsPrivateKey(comptime T: type) bool {
    if (T == @FieldType(security.Credentials, "private_key")) return true;
    return switch (@typeInfo(T)) {
        .@"struct" => |s| for (s.field_types) |F| {
            if (holdsPrivateKey(F)) break true;
        } else false,
        .optional => |o| holdsPrivateKey(o.child),
        .error_union => |e| holdsPrivateKey(e.payload),
        else => false,
    };
}

test "no public function takes or returns the private key by value, but for the three that say so" {
    @setEvalBranchQuota(100_000);
    comptime std.debug.assert(holdsPrivateKey(Config) and holdsPrivateKey(?Server) and !holdsPrivateKey(Connection));
    const known = [_][]const u8{ "init", "endpointOffers", "applicationDescription" };
    var seen: usize = 0;
    inline for (.{ @This(), Server, Connection, Session, security, security.Credentials }) |Container| {
        inline for (@typeInfo(Container).@"struct".decl_names) |name| {
            const D = @TypeOf(@field(Container, name));
            if (@typeInfo(D) != .@"fn") continue;
            const f = @typeInfo(D).@"fn";
            const by_value = comptime for (f.param_types) |P| {
                if (P != null and holdsPrivateKey(P.?)) break true;
            } else f.return_type != null and holdsPrivateKey(f.return_type.?);
            if (!by_value) continue;
            seen += 1;
            for (known) |k| {
                if (std.mem.eql(u8, k, name)) break;
            } else {
                std.debug.print("{s} passes the private key by value\n", .{name});
                return error.PrivateKeyByValue;
            }
        }
    }
    try testing.expectEqual(known.len, seen);
}

test "endpointOffers: policy and mode must both match an advertised endpoint" {
    const only_sign = [_]services.EndpointDescription{secureEndpoint(test_endpoint_url, test_app, .sign, "cert", 10)};
    const cfg: Config = .{ .endpoints = &only_sign, .users = &test_users };
    try testing.expect(endpointOffers(cfg, services.security_policy_basic256sha256_uri, .sign));
    try testing.expect(!endpointOffers(cfg, services.security_policy_basic256sha256_uri, .sign_and_encrypt));
    try testing.expect(!endpointOffers(cfg, services.security_policy_basic256sha256_uri, .none));
    try testing.expect(!endpointOffers(cfg, services.security_policy_none_uri, .sign));
}

test "secure-conversation gate (None): short bodies, channel 0, a foreign channel, a channel-0 OPN, interleaved types, reset assembly" {
    var reason: [96]u8 = undefined;
    // a body below the 4-byte SecureChannelId
    {
        var rig: TestRig = undefined;
        try rig.init(testing.allocator, TestRig.defaultConfig());
        defer rig.deinit();
        try rig.handshake();
        try rig.openChannel();
        try feedRaw(&rig, "MSG", 'F', &.{ 1, 2, 3 });
        const e = try readErr(&rig, &reason);
        try testing.expectEqual(status.bad_tcp_internal_error, e.code);
        try testing.expectEqualStrings("truncated secure-conversation header", e.reason);
    }
    // exactly the channel id: it is the TokenId that is missing
    {
        var rig: TestRig = undefined;
        try rig.init(testing.allocator, TestRig.defaultConfig());
        defer rig.deinit();
        try rig.handshake();
        try rig.openChannel();
        try feedRaw(&rig, "MSG", 'F', &words(1, .{rig.conn.channel_id}));
        const e = try readErr(&rig, &reason);
        try testing.expectEqual(status.bad_tcp_internal_error, e.code);
        try testing.expectEqualStrings("truncated symmetric security header", e.reason);
    }
    // channel 0 before any OPN, although 0 == the connection's (unset) id
    {
        var rig: TestRig = undefined;
        try rig.init(testing.allocator, TestRig.defaultConfig());
        defer rig.deinit();
        try rig.handshake();
        try feedRaw(&rig, "MSG", 'F', &words(4, .{ 0, 0, 1, 1 }));
        const e = try readErr(&rig, &reason);
        try testing.expectEqual(status.bad_tcp_secure_channel_unknown, e.code);
        try testing.expectEqualStrings("no such secure channel on this connection", e.reason);
    }
    // another channel's id on an open channel
    {
        var rig: TestRig = undefined;
        try rig.init(testing.allocator, TestRig.defaultConfig());
        defer rig.deinit();
        try rig.handshake();
        try rig.openChannel();
        try feedRaw(&rig, "MSG", 'F', &words(4, .{ rig.conn.channel_id +% 1, rig.conn.token_id, 1, 1 }));
        const e = try readErr(&rig, &reason);
        try testing.expectEqual(status.bad_tcp_secure_channel_unknown, e.code);
        try testing.expectEqualStrings("no such secure channel on this connection", e.reason);
    }
    // an OPN (issue) carries SecureChannelId 0 even on an open channel
    {
        var rig: TestRig = undefined;
        try rig.init(testing.allocator, TestRig.defaultConfig());
        defer rig.deinit();
        try rig.handshake();
        try rig.openChannel();
        const first = rig.conn.channel_id;
        rig.channel.channel_id = 0;
        try rig.openChannel();
        try testing.expect(!rig.conn.isClosed());
        try testing.expect(rig.conn.channel_id != 0);
        try testing.expect(rig.conn.channel_id != first);
        try testing.expectEqual(rig.conn.channel_id, rig.channel.channel_id);
    }
    // a CLO chunk cannot continue a MSG run with the same request id
    {
        var rig: TestRig = undefined;
        try rig.init(testing.allocator, TestRig.defaultConfig());
        defer rig.deinit();
        try rig.handshake();
        try rig.openChannel();
        try feedMsgChunk(&rig, 'C', 5, 10);
        try testing.expect(!rig.conn.isClosed());
        try feedRaw(&rig, "CLO", 'F', &words(4, .{ rig.conn.channel_id, rig.conn.token_id, 1, 5 }));
        const e = try readErr(&rig, &reason);
        try testing.expectEqual(status.bad_tcp_message_type_invalid, e.code);
        try testing.expectEqualStrings("interleaved chunk runs are not supported", e.reason);
    }
    // the assembly state is back to its idle values after a message and after an abort
    {
        var rig: TestRig = undefined;
        try rig.init(testing.allocator, TestRig.defaultConfig());
        defer rig.deinit();
        try rig.handshake();
        try rig.openChannel();
        try feedMsgChunk(&rig, 'C', 7, 10);
        try testing.expectEqual(@as(?transport.MessageType, .message), rig.conn.msg_type);
        try testing.expectEqual(@as(u32, 7), rig.conn.msg_request_id);
        try testing.expectEqual(@as(usize, 1), rig.conn.chunk_count);
        try feedMsgChunk(&rig, 'A', 7, 0);
        try testing.expectEqual(@as(?transport.MessageType, null), rig.conn.msg_type);
        try testing.expectEqual(@as(u32, 0), rig.conn.msg_request_id);
        try testing.expectEqual(@as(usize, 0), rig.conn.chunk_count);
        try testing.expectEqual(@as(usize, 0), rig.conn.msg_len);
        try feedMsgChunk(&rig, 'C', 9, 10);
        try feedMsgChunk(&rig, 'F', 9, 10);
        try testing.expectEqual(@as(?transport.MessageType, null), rig.conn.msg_type);
        try testing.expectEqual(@as(u32, 0), rig.conn.msg_request_id);
        try testing.expectEqual(@as(usize, 0), rig.conn.chunk_count);
    }
}

test "send side: the sequence number wraps only past 1024 below the maximum, and a response may use exactly max_chunk_count chunks" {
    var rig: TestRig = undefined;
    try rig.init(testing.allocator, TestRig.defaultConfig());
    defer rig.deinit();
    try rig.handshake();
    const top = std.math.maxInt(u32);
    // the receiver's rule: only a number past `top - 1024` may be followed by a
    // wrap, so `top - 1023` is the last one sent before it
    rig.conn.send_sequence_number = top - 1024;
    try testing.expectEqual(@as(u32, top - 1023), rig.conn.nextSequenceNumber());
    rig.conn.send_sequence_number = top - 1023;
    try testing.expectEqual(@as(u32, 1), rig.conn.nextSequenceNumber());
    try testing.expectEqual(@as(u32, 2), rig.conn.nextSequenceNumber());

    rig.conn.limits.send_buffer_size = 8192;
    rig.conn.limits.max_chunk_count = 2;
    const per_chunk = 8192 - symmetric_overhead;
    const payload = try testing.allocator.alloc(u8, 2 * per_chunk + 1);
    defer testing.allocator.free(payload);
    @memset(payload, 0x55);
    try rig.conn.sendMessage(&rig.server_out.writer, .message, 3, payload[0 .. 2 * per_chunk]);
    // two chunks of exactly the send buffer each
    try testing.expectEqual(@as(usize, 2 * 8192), rig.server_out.written().len);
    try testing.expectError(error.ResponseTooLarge, rig.conn.sendMessage(&rig.server_out.writer, .message, 3, payload));
}

test "secure: closing the channel (deinit) clears the ids, the token deadline, the certificate and both key sets" {
    const gpa = testing.allocator;
    var prng = std.Random.DefaultCsprng.init(@as([32]u8, @splat(0x61)));
    const pki = try TestPki.init(gpa, &prng, .{});
    defer pki.deinit(gpa);
    var endpoint_buf: [3]services.EndpointDescription = undefined;
    const endpoints = secureTestEndpoints(&endpoint_buf, pki.server.certificate_der);
    var rig: TestRig = undefined;
    try rig.init(gpa, secureTestConfig(endpoints, pki));
    defer rig.deinit();
    try rig.connectSecure(.sign_and_encrypt, &pki);
    rig.now_ms = 1_000;
    _ = try rig.openChannelSecure(.sign_and_encrypt, .renew, 600_000);
    try testing.expect(rig.conn.channel_id != 0 and rig.conn.token_id != 0 and rig.conn.prev_token_id != 0);
    try testing.expect(rig.conn.prev_token_valid_until_ms != 0);
    try testing.expect(rig.conn.client_certificate != null and rig.conn.keys != null and rig.conn.prev_keys != null);
    const channel = rig.conn.channel_id;
    try testing.expectEqual(@as(usize, 1), rig.srv.sessionsOnChannel(channel));

    rig.conn.deinit();
    try testing.expectEqual(@as(u32, 0), rig.conn.channel_id);
    try testing.expectEqual(@as(u32, 0), rig.conn.token_id);
    try testing.expectEqual(@as(u32, 0), rig.conn.prev_token_id);
    try testing.expectEqual(@as(i64, 0), rig.conn.prev_token_valid_until_ms);
    try testing.expect(rig.conn.client_certificate == null);
    try testing.expect(rig.conn.keys == null);
    try testing.expect(rig.conn.prev_keys == null);
    try testing.expectEqual(@as(usize, 0), rig.srv.sessionsOnChannel(channel));
}

test "secure: token lifetime boundary, token 0 never rides on an unset previous token, short secure bodies, a replayed renewal" {
    const gpa = testing.allocator;
    var prng = std.Random.DefaultCsprng.init(@as([32]u8, @splat(0x62)));
    const pki = try TestPki.init(gpa, &prng, .{});
    defer pki.deinit(gpa);
    var endpoint_buf: [3]services.EndpointDescription = undefined;
    const endpoints = secureTestEndpoints(&endpoint_buf, pki.server.certificate_der);
    var rig: TestRig = undefined;
    try rig.init(gpa, secureTestConfig(endpoints, pki));
    defer rig.deinit();
    try rig.connectSecure(.sign, &pki);
    var reason: [96]u8 = undefined;

    // tokenExpired: strictly after the lifetime, only when secured, only when a lifetime is set
    rig.conn.token_created_ms = 100;
    rig.conn.token_lifetime_ms = 50;
    try testing.expect(!rig.conn.tokenExpired(150));
    try testing.expect(rig.conn.tokenExpired(151));
    rig.conn.token_lifetime_ms = 0;
    try testing.expect(!rig.conn.tokenExpired(1_000_000));
    rig.conn.token_lifetime_ms = 50;
    rig.conn.sec_mode = .none;
    try testing.expect(!rig.conn.tokenExpired(1_000_000));
    rig.conn.sec_mode = .sign;
    rig.conn.token_created_ms = 0;
    rig.conn.token_lifetime_ms = 600_000;

    // token 0 with prev_token_id 0 and now <= prev_token_valid_until_ms (0)
    try testing.expectEqual(@as(u32, 0), rig.conn.prev_token_id);
    try feedRaw(&rig, "MSG", 'F', &(words(2, .{ rig.conn.channel_id, 0 }) ++ words(4, .{ 1, 2, 3, 4 })));
    const e = try readErr(&rig, &reason);
    try testing.expectEqual(status.bad_secure_channel_token_unknown, e.code);
    try testing.expectEqualStrings("unknown or expired security token", e.reason);
}

test "secure: a secured chunk body of 6 bytes is truncated, one of exactly 8 gets as far as the signature" {
    const gpa = testing.allocator;
    var prng = std.Random.DefaultCsprng.init(@as([32]u8, @splat(0x63)));
    const pki = try TestPki.init(gpa, &prng, .{});
    defer pki.deinit(gpa);
    var endpoint_buf: [3]services.EndpointDescription = undefined;
    const endpoints = secureTestEndpoints(&endpoint_buf, pki.server.certificate_der);
    var reason: [96]u8 = undefined;
    {
        var rig: TestRig = undefined;
        try rig.init(gpa, secureTestConfig(endpoints, pki));
        defer rig.deinit();
        try rig.connectSecure(.sign, &pki);
        try feedRaw(&rig, "MSG", 'F', &.{ 1, 0, 0, 0, 9, 9 });
        const e = try readErr(&rig, &reason);
        try testing.expectEqual(status.bad_tcp_internal_error, e.code);
        try testing.expectEqualStrings("truncated symmetric security header", e.reason);
    }
    {
        var rig: TestRig = undefined;
        try rig.init(gpa, secureTestConfig(endpoints, pki));
        defer rig.deinit();
        try rig.connectSecure(.sign, &pki);
        try feedRaw(&rig, "MSG", 'F', &words(2, .{ rig.conn.channel_id, rig.conn.token_id }));
        const e = try readErr(&rig, &reason);
        try testing.expectEqual(status.bad_security_checks_failed, e.code);
    }
}

test "secure: a replayed OpenSecureChannel renewal is refused by its SequenceNumber (the renewal continues the count)" {
    const gpa = testing.allocator;
    var prng = std.Random.DefaultCsprng.init(@as([32]u8, @splat(0x64)));
    const pki = try TestPki.init(gpa, &prng, .{});
    defer pki.deinit(gpa);
    var endpoint_buf: [3]services.EndpointDescription = undefined;
    const endpoints = secureTestEndpoints(&endpoint_buf, pki.server.certificate_der);
    var rig: TestRig = undefined;
    try rig.init(gpa, secureTestConfig(endpoints, pki));
    defer rig.deinit();
    try rig.connectSecure(.sign, &pki);
    var nonce: [32]u8 = @splat(0x42);
    rig.channel.security.?.mode = .sign;
    rig.channel.sendService(.open_secure_channel, services.type_id.open_secure_channel_request, services.OpenSecureChannelRequest, .{
        .request_header = rig.channel.nextRequestHeader(services.null_node_id, 10_000),
        .client_protocol_version = 0,
        .request_type = .renew,
        .security_mode = .sign,
        .client_nonce = &nonce,
        .requested_lifetime = 600_000,
    }, services.encodeOpenSecureChannelRequest) catch unreachable;
    const captured = try gpa.dupe(u8, rig.client_out.written());
    defer gpa.free(captured);
    try rig.pump();
    try testing.expect(!rig.conn.isClosed());
    rig.clearServerOut();
    try rig.conn.feed(captured, &rig.server_out.writer, rig.now_ms);
    try rig.expectTransportError(status.bad_security_checks_failed);
}

test "OpenSecureChannel (None): a foreign body type, a mode mismatch, a renewal without a channel, id wraps and state resets" {
    var reason: [96]u8 = undefined;
    // an OPN chunk whose body is some other service
    {
        var rig: TestRig = undefined;
        try rig.init(testing.allocator, TestRig.defaultConfig());
        defer rig.deinit();
        try rig.handshake();
        var nb: [16]u8 = undefined;
        var nw: std.Io.Writer = .fixed(&nb);
        var e = encoding.Encoder.init(&nw);
        try e.encodeNodeId(services.type_id.read_request);
        var body: [128]u8 = undefined;
        var bw: std.Io.Writer = .fixed(&body);
        try bw.writeInt(u32, 0, .little);
        try bw.writeInt(i32, @intCast(services.security_policy_none_uri.len), .little);
        try bw.writeAll(services.security_policy_none_uri);
        try bw.writeInt(i32, -1, .little);
        try bw.writeInt(i32, -1, .little);
        try bw.writeInt(u32, 1, .little);
        try bw.writeInt(u32, 1, .little);
        try bw.writeAll(nw.buffered());
        try feedRaw(&rig, "OPN", 'F', bw.buffered());
        const err = try readErr(&rig, &reason);
        try testing.expectEqual(status.bad_tcp_message_type_invalid, err.code);
        try testing.expectEqualStrings("OPN chunk carrying a non-OpenSecureChannel body", err.reason);
    }
    // SecurityPolicy#None cannot carry a secured mode
    {
        var rig: TestRig = undefined;
        try rig.init(testing.allocator, TestRig.defaultConfig());
        defer rig.deinit();
        try rig.handshake();
        try expectFault(&rig, status.bad_security_mode_rejected, rig.openChannelWith(.issue, .sign));
    }
    // a renewal needs a channel to renew
    {
        var rig: TestRig = undefined;
        try rig.init(testing.allocator, TestRig.defaultConfig());
        defer rig.deinit();
        try rig.handshake();
        try expectFault(&rig, status.bad_secure_channel_id_invalid, rig.openChannelWith(.renew, .none));
        try testing.expectEqual(@as(u32, 0), rig.conn.channel_id);
        try testing.expectEqual(@as(u32, 0), rig.conn.token_id);
    }
    // channel and token ids wrap to 1, never to 0; an issue restarts the send count
    {
        var rig: TestRig = undefined;
        try rig.init(testing.allocator, TestRig.defaultConfig());
        defer rig.deinit();
        rig.srv.next_channel_id = std.math.maxInt(u32);
        rig.srv.next_token_id = std.math.maxInt(u32);
        try rig.handshake();
        try rig.openChannel();
        try testing.expectEqual(@as(u32, std.math.maxInt(u32)), rig.conn.channel_id);
        try testing.expectEqual(@as(u32, std.math.maxInt(u32)), rig.conn.token_id);
        try testing.expectEqual(@as(u32, 1), rig.srv.next_channel_id);
        try testing.expectEqual(@as(u32, 1), rig.srv.next_token_id);
        const first_sequence = rig.conn.send_sequence_number;
        rig.conn.send_sequence_number = 77;
        try rig.openChannel();
        try testing.expectEqual(first_sequence, rig.conn.send_sequence_number);
    }
    // a #None renewal re-keys nothing: it records no previous token
    {
        var rig: TestRig = undefined;
        try rig.init(testing.allocator, TestRig.defaultConfig());
        defer rig.deinit();
        try rig.handshake();
        try rig.openChannel();
        const old_token = rig.conn.token_id;
        try rig.openChannelWith(.renew, .none);
        try testing.expect(rig.conn.token_id != old_token);
        try testing.expectEqual(@as(u32, 0), rig.conn.prev_token_id);
        try testing.expectEqual(@as(i64, 0), rig.conn.prev_token_valid_until_ms);
    }
}

test "OpenSecureChannel (secured): an issue drops the previous token, a renewal of a channel without a token records none, the client rebases on an issue only" {
    const gpa = testing.allocator;
    var prng = std.Random.DefaultCsprng.init(@as([32]u8, @splat(0x65)));
    const pki = try TestPki.init(gpa, &prng, .{});
    defer pki.deinit(gpa);
    var endpoint_buf: [3]services.EndpointDescription = undefined;
    const endpoints = secureTestEndpoints(&endpoint_buf, pki.server.certificate_der);
    // a re-issue clears the overlap token
    {
        var rig: TestRig = undefined;
        try rig.init(gpa, secureTestConfig(endpoints, pki));
        defer rig.deinit();
        try rig.connectSecure(.sign, &pki);
        rig.now_ms = 1_000;
        _ = try rig.openChannelSecure(.sign, .renew, 600_000);
        try testing.expect(rig.conn.prev_keys != null and rig.conn.prev_token_id != 0);
        rig.channel.channel_id = 0;
        _ = try rig.openChannelSecure(.sign, .issue, 600_000);
        try testing.expect(rig.conn.prev_keys == null);
        try testing.expectEqual(@as(u32, 0), rig.conn.prev_token_id);
        try testing.expectEqual(@as(i64, 0), rig.conn.prev_token_valid_until_ms);
    }
    // token 0 is no token to keep for an overlap
    {
        var rig: TestRig = undefined;
        try rig.init(gpa, secureTestConfig(endpoints, pki));
        defer rig.deinit();
        try rig.connectSecure(.sign, &pki);
        rig.conn.token_id = 0;
        rig.now_ms = 1_000;
        _ = try rig.openChannelSecure(.sign, .renew, 600_000);
        try testing.expectEqual(@as(u32, 0), rig.conn.prev_token_id);
        try testing.expect(rig.conn.prev_keys == null);
        try testing.expectEqual(@as(i64, 0), rig.conn.prev_token_valid_until_ms);
    }
    // client side (services.Channel.recvService): the response to an issue restarts the count, a renewal's continues it
    {
        var rig: TestRig = undefined;
        try rig.init(gpa, secureTestConfig(endpoints, pki));
        defer rig.deinit();
        try rig.handshake();
        rig.armSecurity(.sign, &pki.client, pki.server.certificate_der);
        rig.channel.recv_sequence_number = 5000;
        _ = try rig.openChannelSecure(.sign, .issue, 600_000);
        try testing.expect(rig.channel.recv_sequence_number.? != 5000);
        rig.channel.recv_sequence_number = 5000;
        try testing.expectError(error.SequenceNumberInvalid, rig.openChannelSecure(.sign, .renew, 600_000));
    }
}

test "CreateSession/ActivateSession: handle echo, timeout revision, session id wrap, a no-body identity is anonymous, activity refresh, unsupported-service fault handle" {
    const gpa = testing.allocator;
    // timeout 0 and NaN mean the server maximum, not the minimum
    {
        var rig: TestRig = undefined;
        try rig.init(gpa, TestRig.defaultConfig());
        defer rig.deinit();
        try rig.handshake();
        try rig.openChannel();
        try rig.createSessionTimeout("zero", 0);
        try testing.expectEqual(rig.srv.config.max_session_timeout_ms, rig.revised_timeout);
        try rig.createSessionTimeout("nan", std.math.nan(f64));
        try testing.expectEqual(rig.srv.config.max_session_timeout_ms, rig.revised_timeout);
        try rig.createSessionTimeout("one", 1);
        try testing.expectEqual(rig.srv.config.min_session_timeout_ms, rig.revised_timeout);
    }
    // the session id counter wraps to 1, never to 0
    {
        var rig: TestRig = undefined;
        try rig.init(gpa, TestRig.defaultConfig());
        defer rig.deinit();
        rig.srv.next_session_id = std.math.maxInt(u32);
        try rig.handshake();
        try rig.openChannel();
        try rig.createSession();
        try testing.expectEqual(@as(u32, std.math.maxInt(u32)), rig.srv.sessions.items[0].numeric_id);
        try testing.expectEqual(@as(u32, 1), rig.srv.next_session_id);
    }
    // a no-body ExtensionObject is Anonymous whatever type id it names
    {
        var rig: TestRig = undefined;
        try rig.init(gpa, TestRig.defaultConfig());
        defer rig.deinit();
        try rig.connect();
        var ctx: Connection.Ctx = .{
            .conn = &rig.conn,
            .srv = &rig.srv,
            .arena = gpa,
            .out = &rig.server_out.writer,
            .now_ms = 0,
            .request_id = 0,
            .message_type = .message,
        };
        const token: encoding.ExtensionObject = .{
            .type_id = services.type_id.user_name_identity_token,
            .encoding = .no_body,
            .body = "junk",
        };
        try testing.expectEqual(status.good, rig.conn.checkIdentity(&ctx, rig.srv.sessions.items[0], token));
    }
    // a service request refreshes the session's activity time
    {
        var rig: TestRig = undefined;
        try rig.init(gpa, TestRig.defaultConfig());
        defer rig.deinit();
        try rig.connect();
        try testing.expectEqual(@as(i64, 0), rig.srv.sessions.items[0].last_activity_ms);
        rig.now_ms = 5_000;
        try readAnswer(&rig);
        try testing.expectEqual(@as(i64, 5_000), rig.srv.sessions.items[0].last_activity_ms);
    }
    // an unimplemented service is answered with a fault that echoes the RequestHandle
    {
        var rig: TestRig = undefined;
        try rig.init(gpa, TestRig.defaultConfig());
        defer rig.deinit();
        try rig.connect();
        const request_header = rig.header(rig.authToken());
        try rig.channel.sendService(.message, .{ .numeric = .{ .namespace = 0, .id = 9999 } }, services.ReadRequest, .{
            .request_header = request_header,
            .max_age = 0,
            .timestamps_to_return = .both,
            .nodes_to_read = &.{},
        }, services.encodeReadRequest);
        try rig.pump();
        rig.aimReader();
        var buf: [512]u8 = undefined;
        const chunk = try rig.client_conn.recvChunk(&buf);
        var arena = std.heap.ArenaAllocator.init(gpa);
        defer arena.deinit();
        var r: std.Io.Reader = .fixed(chunk.body[16..]);
        var d = encoding.Decoder.init(&r, arena.allocator());
        const type_id = try d.decodeNodeId();
        try testing.expect(services.nodeIdEql(type_id, services.type_id.service_fault));
        const fault = try services.decodeServiceFault(&d);
        try testing.expectEqual(status.bad_service_unsupported, fault.response_header.service_result);
        try testing.expectEqual(request_header.request_handle, fault.response_header.request_handle);
    }
}

// ── opcua2: Read / Write / Browse / BrowseNext / Translate / Call ───────────

fn readNodes(rig: *TestRig, nodes: []const services.ReadValueId) !services.ReadResponse {
    return rig.call(.message, services.type_id.read_request, services.ReadRequest, .{
        .request_header = rig.header(rig.authToken()),
        .max_age = 0,
        .timestamps_to_return = .both,
        .nodes_to_read = nodes,
    }, services.encodeReadRequest, services.ReadResponse, services.type_id.read_response, services.decodeReadResponse, services.result_fns.read);
}

fn readValueId(node: encoding.NodeId, attribute: u32, range: ?[]const u8, enc_name: ?[]const u8) services.ReadValueId {
    return .{ .node_id = node, .attribute_id = attribute, .index_range = range, .data_encoding = .{ .namespace_index = 0, .name = enc_name } };
}

fn writeNodes(rig: *TestRig, nodes: []const services.WriteValue) !services.WriteResponse {
    return rig.call(.message, services.type_id.write_request, services.WriteRequest, .{
        .request_header = rig.header(rig.authToken()),
        .nodes_to_write = nodes,
    }, services.encodeWriteRequest, services.WriteResponse, services.type_id.write_response, services.decodeWriteResponse, services.result_fns.write);
}

fn browseNode(rig: *TestRig, node: encoding.NodeId, direction: services.BrowseDirection, max_refs: u32) !services.BrowseResponse {
    const descriptions = [_]services.BrowseDescription{.{
        .node_id = node,
        .browse_direction = direction,
        .reference_type_id = services.null_node_id,
        .include_subtypes = true,
        .node_class_mask = 0,
        .result_mask = nodestore.result_mask.all,
    }};
    return rig.call(
        .message,
        services.type_id.browse_request,
        services.BrowseRequest,
        .{ .request_header = rig.header(rig.authToken()), .view = services.no_view, .requested_max_references_per_node = max_refs, .nodes_to_browse = &descriptions },
        services.encodeBrowseRequest,
        services.BrowseResponse,
        services.type_id.browse_response,
        services.decodeBrowseResponse,
        services.result_fns.browse,
    );
}

fn browseNextPoints(rig: *TestRig, handle: u32, points: []const ?[]const u8) !services.BrowseNextResponse {
    var h = rig.header(rig.authToken());
    h.request_handle = handle;
    return rig.call(
        .message,
        services.type_id.browse_next_request,
        services.BrowseNextRequest,
        .{ .request_header = h, .release_continuation_points = false, .continuation_points = points },
        services.encodeBrowseNextRequest,
        services.BrowseNextResponse,
        services.type_id.browse_next_response,
        services.decodeBrowseNextResponse,
        services.result_fns.browse_next,
    );
}

fn translatePaths(rig: *TestRig, handle: u32, paths: []const services.BrowsePath) !services.TranslateBrowsePathsToNodeIdsResponse {
    var h = rig.header(rig.authToken());
    h.request_handle = handle;
    return rig.call(
        .message,
        services.type_id.translate_browse_paths_to_node_ids_request,
        services.TranslateBrowsePathsToNodeIdsRequest,
        .{ .request_header = h, .browse_paths = paths },
        services.encodeTranslateBrowsePathsToNodeIdsRequest,
        services.TranslateBrowsePathsToNodeIdsResponse,
        services.type_id.translate_browse_paths_to_node_ids_response,
        services.decodeTranslateBrowsePathsToNodeIdsResponse,
        services.result_fns.translate_browse_paths_to_node_ids,
    );
}

fn callMethods(rig: *TestRig, calls: []const services.CallMethodRequest) !services.CallResponse {
    return rig.call(.message, services.type_id.call_request, services.CallRequest, .{
        .request_header = rig.header(rig.authToken()),
        .methods_to_call = calls,
    }, services.encodeCallRequest, services.CallResponse, services.type_id.call_response, services.decodeCallResponse, services.result_fns.call);
}

fn noopMethod(
    user_context: ?*anyopaque,
    allocator: std.mem.Allocator,
    inputs: []const encoding.Variant,
    outputs: *std.ArrayList(encoding.Variant),
) std.mem.Allocator.Error!encoding.StatusCode {
    _ = .{ user_context, allocator, inputs, outputs };
    return status.good;
}

test "checkIdentity: an RSA-OAEP password on a server with no key pair is BadIdentityTokenInvalid, never accepted" {
    // The server cannot decrypt without a private key: the only honest answer is
    // `BadIdentityTokenInvalid` (OPC 10000-4 §7.36), for either OAEP algorithm.
    const gpa = testing.allocator;
    var rig: TestRig = undefined;
    try rig.init(gpa, TestRig.defaultConfig());
    defer rig.deinit();
    try rig.connect();
    try testing.expect(rig.srv.config.security == null);
    var arena = std.heap.ArenaAllocator.init(gpa);
    defer arena.deinit();
    var ctx: Connection.Ctx = .{
        .conn = &rig.conn,
        .srv = &rig.srv,
        .arena = arena.allocator(),
        .out = &rig.server_out.writer,
        .now_ms = 0,
        .request_id = 0,
        .message_type = .message,
    };
    for ([_][]const u8{ security.encryption_algorithm_rsa_oaep, security.encryption_algorithm_rsa_oaep_sha256 }) |algo| {
        var buf: [256]u8 = undefined;
        var w: std.Io.Writer = .fixed(&buf);
        var e = encoding.Encoder.init(&w);
        try services.encodeUserNameIdentityToken(&e, .{
            .policy_id = "any",
            .user_name = "operator",
            .password = "not really encrypted",
            .encryption_algorithm = algo,
        });
        const token: encoding.ExtensionObject = .{
            .type_id = services.type_id.user_name_identity_token,
            .encoding = .byte_string,
            .body = w.buffered(),
        };
        try testing.expectEqual(status.bad_identity_token_invalid, rig.conn.checkIdentity(&ctx, rig.srv.sessions.items[0], token));
    }
}

test "read/write: the attribute id is checked before the node, malformed index ranges and data encodings are refused by name" {
    const gpa = testing.allocator;
    var rig: TestRig = undefined;
    try rig.init(gpa, TestRig.defaultConfig());
    defer rig.deinit();
    try rig.connect();
    const val = services.attribute_id.value;
    const ghost: encoding.NodeId = .{ .numeric = .{ .namespace = 1, .id = 99_999 } };

    const reads = [_]services.ReadValueId{
        readValueId(ghost, 0, null, null),
        readValueId(ghost, 28, null, null),
        readValueId(rig.answer_id, val, "1", null),
        readValueId(rig.answer_id, val, "", null),
        readValueId(rig.answer_id, val, null, ""),
        readValueId(rig.answer_id, val, null, "Default Binary"),
        readValueId(rig.answer_id, val, null, "Default XML"),
        readValueId(ghost, val, null, null),
    };
    const r = try readNodes(&rig, &reads);
    defer services.freeReadResponse(gpa, r);
    const res = r.results.?;
    try testing.expectEqual(status.bad_attribute_id_invalid, res[0].status.?);
    try testing.expectEqual(status.bad_attribute_id_invalid, res[1].status.?);
    // a range on a scalar Int32 is not used: the whole value comes back
    try testing.expectEqual(@as(i32, 42), res[2].value.?.scalar.int32);
    try testing.expect(res[3].value != null);
    try testing.expect(res[4].value != null);
    try testing.expect(res[5].value != null);
    try testing.expectEqual(status.bad_data_encoding_invalid, res[6].status.?);
    try testing.expectEqual(status.bad_node_id_unknown, res[7].status.?);

    const int5: encoding.DataValue = .{ .value = .{ .scalar = .{ .int32 = 5 } } };
    const writes = [_]services.WriteValue{
        .{ .node_id = ghost, .attribute_id = 0, .index_range = null, .value = int5 },
        .{ .node_id = ghost, .attribute_id = 28, .index_range = null, .value = int5 },
        .{ .node_id = rig.answer_id, .attribute_id = val, .index_range = "1", .value = int5 },
        .{ .node_id = ghost, .attribute_id = val, .index_range = null, .value = int5 },
    };
    const w = try writeNodes(&rig, &writes);
    defer services.freeWriteResponse(gpa, w);
    try testing.expectEqual(status.bad_attribute_id_invalid, w.results.?[0]);
    try testing.expectEqual(status.bad_attribute_id_invalid, w.results.?[1]);
    // a ranged write to a scalar Int32 is a plain write: the range is not used
    try testing.expectEqual(status.good, w.results.?[2]);
    try testing.expectEqual(status.bad_node_id_unknown, w.results.?[3]);
    const back = try readNodes(&rig, reads[3..4]);
    defer services.freeReadResponse(gpa, back);
    try testing.expectEqual(@as(i32, 5), back.results.?[0].value.?.scalar.int32);
}

test "applyTimestamps: each TimestampsToReturn keeps and clears exactly its fields" {
    const dv: encoding.DataValue = .{
        .value = .{ .scalar = .{ .int32 = 1 } },
        .status = 0,
        .source_timestamp = 11,
        .source_pico_seconds = 12,
        .server_timestamp = 13,
        .server_pico_seconds = 14,
    };
    const now: encoding.DateTime = 99;
    const s = Connection.applyTimestamps(dv, .source, now);
    try testing.expectEqual(@as(?encoding.DateTime, 11), s.source_timestamp);
    try testing.expectEqual(@as(?u16, 12), s.source_pico_seconds);
    try testing.expectEqual(@as(?encoding.DateTime, null), s.server_timestamp);
    try testing.expectEqual(@as(?u16, null), s.server_pico_seconds);
    const v = Connection.applyTimestamps(dv, .server, now);
    try testing.expectEqual(@as(?encoding.DateTime, null), v.source_timestamp);
    try testing.expectEqual(@as(?u16, null), v.source_pico_seconds);
    try testing.expectEqual(@as(?encoding.DateTime, 99), v.server_timestamp);
    try testing.expectEqual(@as(?u16, 14), v.server_pico_seconds);
    const b = Connection.applyTimestamps(dv, .both, now);
    try testing.expectEqual(@as(?encoding.DateTime, 11), b.source_timestamp);
    try testing.expectEqual(@as(?u16, 12), b.source_pico_seconds);
    try testing.expectEqual(@as(?encoding.DateTime, 99), b.server_timestamp);
    try testing.expectEqual(@as(?u16, 14), b.server_pico_seconds);
    const n = Connection.applyTimestamps(dv, .neither, now);
    try testing.expectEqual(@as(?encoding.DateTime, null), n.source_timestamp);
    try testing.expectEqual(@as(?u16, null), n.source_pico_seconds);
    try testing.expectEqual(@as(?encoding.DateTime, null), n.server_timestamp);
    try testing.expectEqual(@as(?u16, null), n.server_pico_seconds);
}

test "browse: a dangling reference target is listed without a name, continuation handles are distinct and wrap to 1" {
    const gpa = testing.allocator;
    var rig: TestRig = undefined;
    try rig.init(gpa, TestRig.defaultConfig());
    defer rig.deinit();
    try rig.connect();
    const dangling: encoding.NodeId = .{ .numeric = .{ .namespace = 1, .id = 424_242 } };
    try rig.store.addReference(rig.device_id, nodestore.n0(nodestore.id.organizes), dangling);
    {
        const r = try browseNode(&rig, rig.device_id, .forward, 0);
        defer services.freeBrowseResponse(gpa, r);
        var seen = false;
        for (r.results.?[0].references.?) |ref| {
            if (!services.nodeIdEql(ref.node_id.node_id, dangling)) continue;
            seen = true;
            try testing.expectEqual(@as(?[]const u8, null), ref.browse_name.name);
            try testing.expectEqual(@as(?[]const u8, null), ref.display_name.text);
        }
        try testing.expect(seen);
    }
    // two truncated browses get two different continuation points
    const objects = nodestore.n0(nodestore.id.objects_folder);
    const a = try browseNode(&rig, objects, .both, 1);
    defer services.freeBrowseResponse(gpa, a);
    const b = try browseNode(&rig, objects, .both, 1);
    defer services.freeBrowseResponse(gpa, b);
    const pa = a.results.?[0].continuation_point.?;
    const pb = b.results.?[0].continuation_point.?;
    try testing.expect(!std.mem.eql(u8, pa, pb));
    // the handle counter wraps to 1, never to 0
    rig.srv.next_continuation_handle = std.math.maxInt(u32);
    const c = try browseNode(&rig, objects, .both, 1);
    defer services.freeBrowseResponse(gpa, c);
    try testing.expectEqual(@as(u32, std.math.maxInt(u32)), std.mem.readInt(u32, c.results.?[0].continuation_point.?[0..4], .little));
    try testing.expectEqual(@as(u32, 1), rig.srv.next_continuation_handle);
}

test "browseNext: list limits are exact, the handle is echoed, a point must be exactly 4 bytes" {
    const gpa = testing.allocator;
    var cfg = TestRig.defaultConfig();
    cfg.max_operations_per_request = 2;
    var rig: TestRig = undefined;
    try rig.init(gpa, cfg);
    defer rig.deinit();
    try rig.connect();
    const first = try browseNode(&rig, nodestore.n0(nodestore.id.objects_folder), .both, 1);
    defer services.freeBrowseResponse(gpa, first);
    const point = first.results.?[0].continuation_point.?;
    try testing.expectEqual(@as(usize, 4), point.len);

    try expectFault(&rig, status.bad_nothing_to_do, browseNextPoints(&rig, 1, &.{}));
    const three = [_]?[]const u8{ point, point, point };
    try expectFault(&rig, status.bad_too_many_operations, browseNextPoints(&rig, 1, &three));

    var five: [5]u8 = undefined;
    @memcpy(five[0..4], point);
    five[4] = 0;
    const odd = [_]?[]const u8{ five[0..5], null };
    const r = try browseNextPoints(&rig, 0x1234, &odd);
    defer services.freeBrowseNextResponse(gpa, r);
    try testing.expectEqual(@as(u32, 0x1234), r.response_header.request_handle);
    try testing.expectEqual(@as(usize, 2), r.results.?.len);
    try testing.expectEqual(status.bad_continuation_point_invalid, r.results.?[0].status_code);
    try testing.expectEqual(status.bad_continuation_point_invalid, r.results.?[1].status_code);
    const short = [_]?[]const u8{point[0..3]};
    const r3 = try browseNextPoints(&rig, 1, &short);
    defer services.freeBrowseNextResponse(gpa, r3);
    try testing.expectEqual(status.bad_continuation_point_invalid, r3.results.?[0].status_code);
    // the genuine point still pages
    const good = [_]?[]const u8{point};
    const r4 = try browseNextPoints(&rig, 1, &good);
    defer services.freeBrowseNextResponse(gpa, r4);
    try testing.expectEqual(status.good, r4.results.?[0].status_code);
}

test "translate: list limits are exact and echo the handle; direction, type filter, subtypes, target name and namespace each decide" {
    const gpa = testing.allocator;
    const t = testing;
    {
        var cfg = TestRig.defaultConfig();
        cfg.max_operations_per_request = 2;
        var rig: TestRig = undefined;
        try rig.init(gpa, cfg);
        defer rig.deinit();
        try rig.connect();
        const element: services.RelativePathElement = .{ .reference_type_id = services.null_node_id, .is_inverse = false, .include_subtypes = true, .target_name = .{ .namespace_index = 0, .name = "Objects" } };
        const path: services.BrowsePath = .{ .starting_node = nodestore.n0(nodestore.id.root_folder), .relative_path = .{ .elements = &.{element} } };
        const three = [_]services.BrowsePath{ path, path, path };
        try expectFault(&rig, status.bad_nothing_to_do, translatePaths(&rig, 1, &.{}));
        try expectFault(&rig, status.bad_too_many_operations, translatePaths(&rig, 1, &three));
        const r = try translatePaths(&rig, 0x7777, three[0..2]);
        defer services.freeTranslateBrowsePathsToNodeIdsResponse(gpa, r);
        try t.expectEqual(@as(u32, 0x7777), r.response_header.request_handle);
        try t.expectEqual(status.good, r.results.?[1].status_code);
    }
    var rig: TestRig = undefined;
    try rig.init(gpa, TestRig.defaultConfig());
    defer rig.deinit();
    try rig.connect();
    const ghost: encoding.NodeId = .{ .numeric = .{ .namespace = 1, .id = 99_999 } };
    const hc = nodestore.n0(nodestore.id.has_component);
    const org = nodestore.n0(nodestore.id.organizes);
    const hier = nodestore.n0(nodestore.id.hierarchical_references);
    const E = services.RelativePathElement;
    const answer_name: encoding.QualifiedName = .{ .namespace_index = 1, .name = "the.answer" };
    const cases = [_]struct { start: encoding.NodeId, elements: []const E, expect: encoding.StatusCode }{
        // an unknown start node, and an empty path
        .{ .start = ghost, .elements = &.{E{ .reference_type_id = hc, .is_inverse = false, .include_subtypes = true, .target_name = answer_name }}, .expect = status.bad_node_id_unknown },
        .{ .start = rig.device_id, .elements = &.{}, .expect = status.bad_nothing_to_do },
        // forward, resolved; the same hop asked for as an inverse one is no match
        .{ .start = rig.device_id, .elements = &.{E{ .reference_type_id = hc, .is_inverse = false, .include_subtypes = true, .target_name = answer_name }}, .expect = status.good },
        .{ .start = rig.device_id, .elements = &.{E{ .reference_type_id = services.null_node_id, .is_inverse = true, .include_subtypes = true, .target_name = answer_name }}, .expect = status.bad_no_match },
        // inverse, resolved; without a type filter, and then with the wrong type
        .{ .start = rig.answer_id, .elements = &.{E{ .reference_type_id = hc, .is_inverse = true, .include_subtypes = true, .target_name = .{ .namespace_index = 1, .name = "Device" } }}, .expect = status.good },
        .{ .start = rig.device_id, .elements = &.{E{ .reference_type_id = hc, .is_inverse = true, .include_subtypes = true, .target_name = .{ .namespace_index = 0, .name = "Objects" } }}, .expect = status.bad_no_match },
        .{ .start = rig.device_id, .elements = &.{E{ .reference_type_id = services.null_node_id, .is_inverse = true, .include_subtypes = true, .target_name = .{ .namespace_index = 0, .name = "Objects" } }}, .expect = status.good },
        // subtypes: HasComponent is a HierarchicalReferences, only when asked for
        .{ .start = rig.device_id, .elements = &.{E{ .reference_type_id = hier, .is_inverse = false, .include_subtypes = true, .target_name = answer_name }}, .expect = status.good },
        .{ .start = rig.device_id, .elements = &.{E{ .reference_type_id = hier, .is_inverse = false, .include_subtypes = false, .target_name = answer_name }}, .expect = status.bad_no_match },
        // an exact type that is not the reference's type
        .{ .start = rig.device_id, .elements = &.{E{ .reference_type_id = org, .is_inverse = false, .include_subtypes = true, .target_name = answer_name }}, .expect = status.bad_no_match },
        // the namespace index of the target name matters
        .{ .start = rig.device_id, .elements = &.{E{ .reference_type_id = hc, .is_inverse = false, .include_subtypes = true, .target_name = .{ .namespace_index = 0, .name = "the.answer" } }}, .expect = status.bad_no_match },
    };
    for (cases, 0..) |case, i| {
        const path = [_]services.BrowsePath{.{ .starting_node = case.start, .relative_path = .{ .elements = case.elements } }};
        const r = try translatePaths(&rig, 1, &path);
        defer services.freeTranslateBrowsePathsToNodeIdsResponse(gpa, r);
        t.expectEqual(case.expect, r.results.?[0].status_code) catch |err| {
            std.debug.print("translate case {d}\n", .{i});
            return err;
        };
    }
}

test "call: an unknown object, an inverse link, executable flags, a missing implementation and an empty argument list" {
    const gpa = testing.allocator;
    var rig: TestRig = undefined;
    try rig.init(gpa, TestRig.defaultConfig());
    defer rig.deinit();
    const ns = rig.method_id.numeric.namespace;
    const other: encoding.NodeId = .{ .numeric = .{ .namespace = ns, .id = 2000 } };
    const m_ok: encoding.NodeId = .{ .numeric = .{ .namespace = ns, .id = 2001 } };
    const m_noexec: encoding.NodeId = .{ .numeric = .{ .namespace = ns, .id = 2002 } };
    const m_nouser: encoding.NodeId = .{ .numeric = .{ .namespace = ns, .id = 2003 } };
    const m_noimpl: encoding.NodeId = .{ .numeric = .{ .namespace = ns, .id = 2004 } };
    try rig.store.addObject(.{ .node_id = other, .parent_id = nodestore.n0(nodestore.id.objects_folder), .browse_name = .{ .namespace_index = ns, .name = "Other" } });
    try rig.store.addMethod(.{ .node_id = m_ok, .parent_id = rig.device_id, .browse_name = .{ .namespace_index = ns, .name = "Ok" }, .implementation = noopMethod });
    try rig.store.addMethod(.{ .node_id = m_noexec, .parent_id = rig.device_id, .browse_name = .{ .namespace_index = ns, .name = "NoExec" }, .implementation = noopMethod, .executable = false, .user_executable = true });
    try rig.store.addMethod(.{ .node_id = m_nouser, .parent_id = rig.device_id, .browse_name = .{ .namespace_index = ns, .name = "NoUser" }, .implementation = noopMethod, .user_executable = false });
    try rig.store.addMethod(.{ .node_id = m_noimpl, .parent_id = rig.device_id, .browse_name = .{ .namespace_index = ns, .name = "NoImpl" } });
    // `other` ends up with an inverse reference whose target is the method
    try rig.store.addReference(rig.method_id, nodestore.n0(nodestore.id.organizes), other);
    try rig.connect();
    const ghost: encoding.NodeId = .{ .numeric = .{ .namespace = ns, .id = 99_999 } };
    const inputs = [_]encoding.Variant{.{ .scalar = .{ .int32 = 21 } }};
    const calls = [_]services.CallMethodRequest{
        .{ .object_id = ghost, .method_id = rig.method_id, .input_arguments = &inputs },
        .{ .object_id = other, .method_id = rig.method_id, .input_arguments = &inputs },
        .{ .object_id = rig.device_id, .method_id = m_noexec, .input_arguments = null },
        .{ .object_id = rig.device_id, .method_id = m_nouser, .input_arguments = null },
        .{ .object_id = rig.device_id, .method_id = m_noimpl, .input_arguments = null },
        .{ .object_id = rig.device_id, .method_id = m_ok, .input_arguments = null },
        .{ .object_id = rig.device_id, .method_id = m_ok, .input_arguments = &inputs },
    };
    const r = try callMethods(&rig, &calls);
    defer services.freeCallResponse(gpa, r);
    const res = r.results.?;
    try testing.expectEqual(status.bad_node_id_unknown, res[0].status_code);
    try testing.expectEqual(status.bad_method_invalid, res[1].status_code);
    try testing.expectEqual(status.bad_not_executable, res[2].status_code);
    try testing.expectEqual(status.bad_not_executable, res[3].status_code);
    try testing.expectEqual(status.bad_not_implemented, res[4].status_code);
    try testing.expectEqual(status.good, res[5].status_code);
    try testing.expectEqual(@as(?[]const encoding.StatusCode, null), res[5].input_argument_results);
    try testing.expectEqual(status.good, res[6].status_code);
    try testing.expectEqual(@as(usize, 1), res[6].input_argument_results.?.len);
}

// ── opcua2: subscriptions, monitored items and the publish engine ───────────

fn newSub(rig: *TestRig, interval: f64, keep: u32, lifetime: u32, max_notifications: u32, enabled: bool) !services.CreateSubscriptionResponse {
    return rig.call(.message, services.type_id.create_subscription_request, services.CreateSubscriptionRequest, .{
        .request_header = rig.header(rig.authToken()),
        .requested_publishing_interval = interval,
        .requested_lifetime_count = lifetime,
        .requested_max_keep_alive_count = keep,
        .max_notifications_per_publish = max_notifications,
        .publishing_enabled = enabled,
        .priority = 0,
    }, services.encodeCreateSubscriptionRequest, services.CreateSubscriptionResponse, services.type_id.create_subscription_response, services.decodeCreateSubscriptionResponse, services.result_fns.create_subscription);
}

fn mkItem(node: encoding.NodeId, attribute: u32, handle: u32, mode: services.MonitoringMode, sampling: f64, queue: u32, discard_oldest: bool) services.MonitoredItemCreateRequest {
    return .{
        .item_to_monitor = .{ .node_id = node, .attribute_id = attribute, .index_range = null, .data_encoding = .{ .namespace_index = 0, .name = null } },
        .monitoring_mode = mode,
        .requested_parameters = .{ .client_handle = handle, .sampling_interval = sampling, .filter = services.no_filter, .queue_size = queue, .discard_oldest = discard_oldest },
    };
}

fn callCreateItems(rig: *TestRig, handle: u32, sub_id: u32, ttr: services.TimestampsToReturn, items: []const services.MonitoredItemCreateRequest) !services.CreateMonitoredItemsResponse {
    var h = rig.header(rig.authToken());
    h.request_handle = handle;
    return rig.call(.message, services.type_id.create_monitored_items_request, services.CreateMonitoredItemsRequest, .{
        .request_header = h,
        .subscription_id = sub_id,
        .timestamps_to_return = ttr,
        .items_to_create = items,
    }, services.encodeCreateMonitoredItemsRequest, services.CreateMonitoredItemsResponse, services.type_id.create_monitored_items_response, services.decodeCreateMonitoredItemsResponse, services.result_fns.create_monitored_items);
}

fn mutSub(rig: *TestRig, index: usize) *Subscription {
    return rig.srv.sessions.items[0].subscriptions.items[index];
}

fn writeAnswerValue(rig: *TestRig, value: i32) !void {
    _ = try rig.store.writeAttribute(rig.answer_id, services.attribute_id.value, .{ .value = .{ .scalar = .{ .int32 = value } } }, 0);
}

fn expectQueue(item: *const MonitoredItem, expected: []const i32) !void {
    try testing.expectEqual(expected.len, item.queue.items.len);
    for (expected, item.queue.items) |want, have| try testing.expectEqual(want, have.value.?.scalar.int32);
}

test "engine: keep-alive, late and lifetime counters move exactly on their boundaries" {
    var rig: TestRig = undefined;
    try rig.init(testing.allocator, TestRig.defaultConfig());
    defer rig.deinit();
    try rig.connect();
    const created = try newSub(&rig, 100, 3, 9, 0, true);
    defer services.freeCreateSubscriptionResponse(rig.gpa, created);
    try testing.expectEqual(@as(u32, 9), created.revised_lifetime_count);
    const sub = mutSub(&rig, 0);
    try testing.expectEqual(@as(i64, 100), sub.next_publish_ms);

    try rig.tick(99);
    try testing.expectEqual(@as(u32, 0), sub.keep_alive_counter);
    try rig.tick(100);
    try rig.tick(200);
    try testing.expectEqual(@as(u32, 2), sub.keep_alive_counter);
    try testing.expect(sub.pending == .none and !sub.late);
    // the third cycle reaches MaxKeepAliveCount; nobody is waiting, so the subscription is late
    try rig.tick(300);
    try testing.expect(sub.pending == .keep_alive);
    try testing.expect(sub.late);
    try testing.expectEqual(@as(u32, 1), sub.lifetime_counter);
    try rig.tick(400);
    try testing.expectEqual(@as(u32, 4), sub.keep_alive_counter);
    try testing.expectEqual(@as(u32, 2), sub.lifetime_counter);

    // a Publish request gets the keep-alive, which resets every counter and announces (does not consume) sequence 1
    _ = try parkPublish(&rig, &.{});
    const ka = try readParkedPublish(&rig);
    defer services.freePublishResponse(rig.gpa, ka);
    try testing.expectEqual(@as(usize, 0), (ka.notification_message.notification_data orelse @as([]const encoding.ExtensionObject, &.{})).len);
    try testing.expectEqual(@as(u32, 1), ka.notification_message.sequence_number);
    try testing.expect(sub.pending == .none and !sub.late);
    try testing.expectEqual(@as(u32, 0), sub.keep_alive_counter);
    try testing.expectEqual(@as(u32, 0), sub.lifetime_counter);
    try testing.expectEqual(@as(u32, 1), sub.next_sequence_number);

    // lifetime 9: late from the third cycle on, deleted exactly when the counter reaches 9
    try rig.tick(500);
    try rig.tick(600);
    try rig.tick(700);
    try testing.expectEqual(@as(u32, 1), sub.lifetime_counter);
    var now: i64 = 800;
    while (now <= 1400) : (now += 100) try rig.tick(now);
    try testing.expectEqual(@as(usize, 1), rig.srv.sessions.items[0].subscriptions.items.len);
    try testing.expectEqual(@as(u32, 8), sub.lifetime_counter);
    try rig.tick(1500);
    try testing.expectEqual(@as(usize, 0), rig.srv.sessions.items[0].subscriptions.items.len);
}

test "engine: a long stall runs exactly max_cycles_per_tick cycles and resyncs the clock" {
    var rig: TestRig = undefined;
    try rig.init(testing.allocator, TestRig.defaultConfig());
    defer rig.deinit();
    try rig.connect();
    const created = try newSub(&rig, 100, 1000, 10_000, 0, true);
    defer services.freeCreateSubscriptionResponse(rig.gpa, created);
    const sub = mutSub(&rig, 0);
    try rig.tick(7000);
    try testing.expectEqual(@as(u32, max_cycles_per_tick), sub.keep_alive_counter);
    try testing.expectEqual(@as(i64, 7100), sub.next_publish_ms);
}

test "engine: sampling deadlines, the disabled mode and the two queue overflow policies" {
    var rig: TestRig = undefined;
    try rig.init(testing.allocator, TestRig.defaultConfig());
    defer rig.deinit();
    try rig.connect();
    const created = try newSub(&rig, 1000, 1000, 10_000, 0, true);
    defer services.freeCreateSubscriptionResponse(rig.gpa, created);
    const sub = mutSub(&rig, 0);
    const items = [_]services.MonitoredItemCreateRequest{
        mkItem(rig.answer_id, services.attribute_id.value, 1, .reporting, 100, 10, true),
        mkItem(rig.answer_id, services.attribute_id.value, 2, .disabled, 100, 10, true),
        mkItem(rig.answer_id, services.attribute_id.value, 3, .reporting, 100, 2, false),
        mkItem(rig.answer_id, services.attribute_id.value, 4, .reporting, 100, 2, true),
    };
    const r = try callCreateItems(&rig, 1, created.subscription_id, .both, &items);
    defer services.freeCreateMonitoredItemsResponse(rig.gpa, r);
    const plain = &sub.monitored_items.items[0];
    const disabled = &sub.monitored_items.items[1];
    const keep_oldest = &sub.monitored_items.items[2];
    const drop_oldest = &sub.monitored_items.items[3];
    try testing.expectEqual(@as(i64, 100), plain.next_sample_ms);
    try testing.expectEqual(@as(usize, 0), disabled.queue.items.len);

    try writeAnswerValue(&rig, 7);
    try rig.tick(50); // not due yet
    try expectQueue(plain, &.{42});
    try testing.expectEqual(@as(i64, 100), plain.next_sample_ms);
    try rig.tick(150); // due: the next deadline stays on the 100 ms grid
    try expectQueue(plain, &.{ 42, 7 });
    try testing.expectEqual(@as(i64, 200), plain.next_sample_ms);
    try expectQueue(disabled, &.{});
    // the queue policies, one value per sampling instant
    try writeAnswerValue(&rig, 8);
    try rig.tick(300); // 200 + 100 lands exactly on `now`: the grid moves on to 400
    try testing.expectEqual(@as(i64, 400), plain.next_sample_ms);
    try expectQueue(plain, &.{ 42, 7, 8 });
    try expectQueue(keep_oldest, &.{ 42, 7 }); // full: the newest sample is dropped
    try expectQueue(drop_oldest, &.{ 7, 8 }); // full: the oldest sample is dropped
    try writeAnswerValue(&rig, 9);
    try rig.tick(400);
    try expectQueue(keep_oldest, &.{ 42, 7 });
    try expectQueue(drop_oldest, &.{ 8, 9 });
    try expectQueue(disabled, &.{});
}

test "engine: the retransmission queue keeps at most max_retransmission_queue messages, the newest" {
    var cfg = TestRig.defaultConfig();
    cfg.max_retransmission_queue = 2;
    var rig: TestRig = undefined;
    try rig.init(testing.allocator, cfg);
    defer rig.deinit();
    try rig.connect();
    const created = try newSub(&rig, 100, 3, 100, 0, true);
    defer services.freeCreateSubscriptionResponse(rig.gpa, created);
    const items = [_]services.MonitoredItemCreateRequest{mkItem(rig.answer_id, services.attribute_id.value, 1, .reporting, -1, 10, true)};
    const r = try callCreateItems(&rig, 1, created.subscription_id, .both, &items);
    defer services.freeCreateMonitoredItemsResponse(rig.gpa, r);
    const sub = mutSub(&rig, 0);
    var k: i64 = 1;
    while (k <= 3) : (k += 1) {
        try writeAnswerValue(&rig, @intCast(k));
        _ = try parkPublish(&rig, &.{});
        try rig.tick(100 * k);
        const resp = try readParkedPublish(&rig);
        defer services.freePublishResponse(rig.gpa, resp);
        try testing.expectEqual(@as(u32, @intCast(k)), resp.notification_message.sequence_number);
    }
    try testing.expectEqual(@as(usize, 2), sub.retransmission.items.len);
    try testing.expectEqual(@as(u32, 2), sub.retransmission.items[0].sequence_number);
    try testing.expectEqual(@as(u32, 3), sub.retransmission.items[1].sequence_number);
}

test "engine: MaxNotificationsPerPublish splits a backlog, sampling-mode items are never reported" {
    const gpa = testing.allocator;
    var rig: TestRig = undefined;
    try rig.init(gpa, TestRig.defaultConfig());
    defer rig.deinit();
    try rig.connect();
    const created = try newSub(&rig, 100, 3, 100, 2, true);
    defer services.freeCreateSubscriptionResponse(gpa, created);
    const val = services.attribute_id.value;
    const items = [_]services.MonitoredItemCreateRequest{
        mkItem(rig.answer_id, val, 1, .reporting, -1, 10, true),
        mkItem(rig.answer_id, val, 2, .reporting, -1, 10, true),
        mkItem(rig.answer_id, val, 3, .reporting, -1, 10, true),
        mkItem(rig.answer_id, val, 9, .sampling, -1, 10, true),
    };
    const r = try callCreateItems(&rig, 1, created.subscription_id, .both, &items);
    defer services.freeCreateMonitoredItemsResponse(gpa, r);
    const sub = mutSub(&rig, 0);

    const Probe = struct {
        fn handles(rg: *TestRig, resp: services.PublishResponse, out: *[4]u32) !usize {
            const data = resp.notification_message.notification_data.?;
            var reader: std.Io.Reader = .fixed(data[0].body);
            var arena = std.heap.ArenaAllocator.init(rg.gpa);
            defer arena.deinit();
            var d = encoding.Decoder.init(&reader, arena.allocator());
            const dcn = try services.decodeDataChangeNotification(&d);
            const mi = dcn.monitored_items orelse return 0;
            for (mi, 0..) |m, i| out[i] = m.client_handle;
            return mi.len;
        }
    };
    var hs: [4]u32 = undefined;
    _ = try parkPublish(&rig, &.{});
    try rig.tick(100);
    const first = try readParkedPublish(&rig);
    defer services.freePublishResponse(gpa, first);
    try testing.expect(first.more_notifications);
    try testing.expectEqual(@as(usize, 2), try Probe.handles(&rig, first, &hs));
    try testing.expectEqual(@as(u32, 1), hs[0]);
    try testing.expectEqual(@as(u32, 2), hs[1]);
    _ = try parkPublish(&rig, &.{});
    try rig.tick(200);
    const second = try readParkedPublish(&rig);
    defer services.freePublishResponse(gpa, second);
    try testing.expect(!second.more_notifications);
    try testing.expectEqual(@as(usize, 1), try Probe.handles(&rig, second, &hs));
    try testing.expectEqual(@as(u32, 3), hs[0]);
    // the sampling item kept its value
    try testing.expectEqual(@as(usize, 1), sub.monitored_items.items[3].queue.items.len);
}

test "engine: a sampling-only or publishing-disabled subscription counts keep-alives; a pending keep-alive stays one even when data arrives" {
    const gpa = testing.allocator;
    const val = services.attribute_id.value;
    {
        var rig: TestRig = undefined;
        try rig.init(gpa, TestRig.defaultConfig());
        defer rig.deinit();
        try rig.connect();
        const created = try newSub(&rig, 100, 3, 100, 0, true);
        defer services.freeCreateSubscriptionResponse(gpa, created);
        const items = [_]services.MonitoredItemCreateRequest{mkItem(rig.answer_id, val, 1, .sampling, -1, 10, true)};
        const r = try callCreateItems(&rig, 1, created.subscription_id, .both, &items);
        defer services.freeCreateMonitoredItemsResponse(gpa, r);
        const sub = mutSub(&rig, 0);
        try testing.expectEqual(@as(usize, 1), sub.monitored_items.items[0].queue.items.len);
        try testing.expect(!sub.hasReportable());
        try rig.tick(100);
        try testing.expect(sub.pending == .none);
        try testing.expectEqual(@as(u32, 1), sub.keep_alive_counter);
    }
    {
        var rig: TestRig = undefined;
        try rig.init(gpa, TestRig.defaultConfig());
        defer rig.deinit();
        try rig.connect();
        const created = try newSub(&rig, 100, 3, 100, 0, false);
        defer services.freeCreateSubscriptionResponse(gpa, created);
        const items = [_]services.MonitoredItemCreateRequest{mkItem(rig.answer_id, val, 1, .reporting, -1, 10, true)};
        const r = try callCreateItems(&rig, 1, created.subscription_id, .both, &items);
        defer services.freeCreateMonitoredItemsResponse(gpa, r);
        const sub = mutSub(&rig, 0);
        try testing.expect(sub.hasReportable());
        try rig.tick(100);
        try testing.expect(sub.pending == .none); // data is waiting but publishing is disabled
        try testing.expectEqual(@as(u32, 1), sub.keep_alive_counter);
        try rig.tick(200);
        try rig.tick(300);
        try testing.expect(sub.pending == .keep_alive);
        _ = try parkPublish(&rig, &.{});
        const ka = try readParkedPublish(&rig);
        defer services.freePublishResponse(gpa, ka);
        try testing.expectEqual(@as(usize, 0), (ka.notification_message.notification_data orelse @as([]const encoding.ExtensionObject, &.{})).len);
        try testing.expectEqual(@as(u32, 1), ka.notification_message.sequence_number);
        try testing.expectEqual(@as(u32, 1), sub.next_sequence_number);
        try testing.expectEqual(@as(usize, 1), sub.monitored_items.items[0].queue.items.len);
    }
}

fn expectFaultOf(rig: *TestRig, expected: encoding.StatusCode, handle: u32) !void {
    rig.aimReader();
    var buf: [512]u8 = undefined;
    const chunk = try rig.client_conn.recvChunk(&buf);
    var arena = std.heap.ArenaAllocator.init(rig.gpa);
    defer arena.deinit();
    var r: std.Io.Reader = .fixed(chunk.body[16..]);
    var d = encoding.Decoder.init(&r, arena.allocator());
    const type_id = try d.decodeNodeId();
    try testing.expect(services.nodeIdEql(type_id, services.type_id.service_fault));
    const fault = try services.decodeServiceFault(&d);
    try testing.expectEqual(expected, fault.response_header.service_result);
    try testing.expectEqual(handle, fault.response_header.request_handle);
    rig.clearServerOut();
}

test "Publish: a fault echoes the request handle; a connection ticks only its own channel's sessions and does nothing once closed" {
    const gpa = testing.allocator;
    var rig: TestRig = undefined;
    try rig.init(gpa, TestRig.defaultConfig());
    defer rig.deinit();
    try rig.connect();
    {
        var h = rig.header(rig.authToken());
        h.request_handle = 0x55;
        try rig.channel.sendService(.message, services.type_id.publish_request, services.PublishRequest, .{
            .request_header = h,
            .subscription_acknowledgements = null,
        }, services.encodePublishRequest);
        try rig.pump();
        try expectFaultOf(&rig, status.bad_no_subscription, 0x55);
    }
    const created = try newSub(&rig, 100, 3, 100, 0, true);
    defer services.freeCreateSubscriptionResponse(gpa, created);
    const sub = mutSub(&rig, 0);
    _ = try parkPublish(&rig, &.{});
    const recv2 = try gpa.alloc(u8, rig.srv.config.limits.receive_buffer_size);
    defer gpa.free(recv2);
    const msg2 = try gpa.alloc(u8, 1 << 16);
    defer gpa.free(msg2);
    var other = try Connection.init(&rig.srv, recv2, msg2);
    defer other.deinit();
    var out2 = std.Io.Writer.Allocating.init(gpa);
    defer out2.deinit();
    // another channel's connection must not run this session's cycles or answer its Publish
    try other.tick(&out2.writer, 400);
    try testing.expectEqual(@as(usize, 0), out2.written().len);
    try testing.expectEqual(@as(u32, 0), sub.keep_alive_counter);
    try testing.expectEqual(@as(usize, 1), rig.srv.sessions.items[0].publish_queue.items.len);
    // a closed connection does not even expire other connections' sessions
    other.state = .closed;
    try other.tick(&out2.writer, 100_000_000);
    try testing.expectEqual(@as(usize, 1), rig.srv.sessions.items.len);
}

test "subscription services: list limits are exact, handles are echoed, ids count up and wrap, delete removes the named one" {
    const gpa = testing.allocator;
    const t = testing;
    var cfg = TestRig.defaultConfig();
    cfg.max_operations_per_request = 2;
    var rig: TestRig = undefined;
    try rig.init(gpa, cfg);
    defer rig.deinit();
    try rig.connect();
    const val = services.attribute_id.value;

    // subscription ids: distinct, and the counter wraps to 1
    const s1 = try newSub(&rig, 100, 3, 100, 0, true);
    defer services.freeCreateSubscriptionResponse(gpa, s1);
    const s2 = try newSub(&rig, 100, 3, 100, 0, true);
    defer services.freeCreateSubscriptionResponse(gpa, s2);
    try t.expect(s1.subscription_id != s2.subscription_id);
    rig.srv.next_subscription_id = std.math.maxInt(u32);
    const s3 = try newSub(&rig, 100, 3, 100, 0, true);
    defer services.freeCreateSubscriptionResponse(gpa, s3);
    try t.expectEqual(@as(u32, std.math.maxInt(u32)), s3.subscription_id);
    try t.expectEqual(@as(u32, 1), rig.srv.next_subscription_id);

    // CreateMonitoredItems
    const sub_id = s1.subscription_id;
    const good = mkItem(rig.answer_id, val, 5, .reporting, 100, 4, true);
    {
        const three = [_]services.MonitoredItemCreateRequest{ good, good, good };
        try expectFault(&rig, status.bad_nothing_to_do, callCreateItems(&rig, 1, sub_id, .both, &.{}));
        try expectFault(&rig, status.bad_too_many_operations, callCreateItems(&rig, 1, sub_id, .both, &three));
        try expectFault(&rig, status.bad_timestamps_to_return_invalid, callCreateItems(&rig, 1, sub_id, .invalid, three[0..1]));
        const r = try callCreateItems(&rig, 0x4242, sub_id, .both, three[0..2]);
        defer services.freeCreateMonitoredItemsResponse(gpa, r);
        try t.expectEqual(@as(u32, 0x4242), r.response_header.request_handle);
        try t.expectEqual(status.good, r.results.?[0].status_code);
        try t.expect(r.results.?[0].monitored_item_id != r.results.?[1].monitored_item_id);
    }
    const sub = mutSub(&rig, 0);
    try t.expectEqual(@as(usize, 2), sub.monitored_items.items.len);
    const item_a = sub.monitored_items.items[0].id;
    const item_b = sub.monitored_items.items[1].id;

    // per-item refusals of CreateMonitoredItems
    {
        const ghost: encoding.NodeId = .{ .numeric = .{ .namespace = 1, .id = 99_999 } };
        var filtered = mkItem(rig.answer_id, val, 5, .reporting, 100, 4, true);
        filtered.requested_parameters.filter = .{ .type_id = services.type_id.anonymous_identity_token, .encoding = .byte_string, .body = "x" };
        var empty_filter = filtered;
        empty_filter.requested_parameters.filter.body = "";
        const cases = [_]struct { item: services.MonitoredItemCreateRequest, expect: encoding.StatusCode }{
            .{ .item = mkItem(ghost, 0, 5, .reporting, 100, 4, true), .expect = status.bad_attribute_id_invalid },
            .{ .item = mkItem(ghost, 28, 5, .reporting, 100, 4, true), .expect = status.bad_attribute_id_invalid },
            .{ .item = mkItem(ghost, val, 5, .reporting, 100, 4, true), .expect = status.bad_node_id_unknown },
            .{ .item = mkItem(rig.device_id, val, 5, .reporting, 100, 4, true), .expect = status.bad_attribute_id_invalid },
            .{ .item = filtered, .expect = status.bad_monitored_item_filter_unsupported },
            .{ .item = empty_filter, .expect = status.good },
        };
        for (cases, 0..) |case, i| {
            const one = [_]services.MonitoredItemCreateRequest{case.item};
            const r = try callCreateItems(&rig, 1, sub_id, .both, &one);
            defer services.freeCreateMonitoredItemsResponse(gpa, r);
            t.expectEqual(case.expect, r.results.?[0].status_code) catch |err| {
                std.debug.print("create item case {d}\n", .{i});
                return err;
            };
        }
    }
    // the filter check also runs when called directly, with a no-body filter that nevertheless carries bytes
    {
        var ctx: Connection.Ctx = .{ .conn = &rig.conn, .srv = &rig.srv, .arena = gpa, .out = &rig.server_out.writer, .now_ms = 0, .request_id = 0, .message_type = .message };
        var spec = mkItem(rig.answer_id, val, 5, .reporting, 100, 4, true);
        spec.requested_parameters.filter = .{ .type_id = services.null_node_id, .encoding = .no_body, .body = "x" };
        const direct = try Connection.createMonitoredItem(&ctx, sub, spec, .both);
        try t.expectEqual(status.good, direct.status_code);
    }

    // monitored item ids: distinct, and the counter wraps to 1
    rig.srv.next_monitored_item_id = std.math.maxInt(u32);
    {
        const two = [_]services.MonitoredItemCreateRequest{ good, good };
        const r = try callCreateItems(&rig, 1, s2.subscription_id, .both, &two);
        defer services.freeCreateMonitoredItemsResponse(gpa, r);
        try t.expectEqual(@as(u32, std.math.maxInt(u32)), r.results.?[0].monitored_item_id);
        try t.expectEqual(@as(u32, 1), r.results.?[1].monitored_item_id);
        try t.expectEqual(@as(u32, 2), rig.srv.next_monitored_item_id);
    }

    // ModifySubscription stores the revised lifetime (it differs from the one at creation)
    {
        const r = try rig.call(.message, services.type_id.modify_subscription_request, services.ModifySubscriptionRequest, .{
            .request_header = rig.header(rig.authToken()),
            .subscription_id = sub_id,
            .requested_publishing_interval = 300,
            .requested_lifetime_count = 600,
            .requested_max_keep_alive_count = 5,
            .max_notifications_per_publish = 0,
            .priority = 0,
        }, services.encodeModifySubscriptionRequest, services.ModifySubscriptionResponse, services.type_id.modify_subscription_response, services.decodeModifySubscriptionResponse, services.result_fns.modify_subscription);
        defer services.freeModifySubscriptionResponse(gpa, r);
        try t.expectEqual(@as(u32, 600), r.revised_lifetime_count);
        try t.expectEqual(@as(u32, 600), mutSub(&rig, 0).lifetime_count);
    }

    // ModifyMonitoredItems: limits, handle, and every stored field
    const params: services.MonitoringParameters = .{ .client_handle = 77, .sampling_interval = 250, .filter = services.no_filter, .queue_size = 5, .discard_oldest = false };
    const mods = [_]services.MonitoredItemModifyRequest{
        .{ .monitored_item_id = item_a, .requested_parameters = params },
        .{ .monitored_item_id = 123_456, .requested_parameters = params },
        .{ .monitored_item_id = item_b, .requested_parameters = params },
    };
    const Mod = struct {
        fn call(rg: *TestRig, handle: u32, sid: u32, list: []const services.MonitoredItemModifyRequest) !services.ModifyMonitoredItemsResponse {
            var h = rg.header(rg.authToken());
            h.request_handle = handle;
            return rg.call(.message, services.type_id.modify_monitored_items_request, services.ModifyMonitoredItemsRequest, .{
                .request_header = h,
                .subscription_id = sid,
                .timestamps_to_return = .both,
                .items_to_modify = list,
            }, services.encodeModifyMonitoredItemsRequest, services.ModifyMonitoredItemsResponse, services.type_id.modify_monitored_items_response, services.decodeModifyMonitoredItemsResponse, modifyMonitoredItemsResult);
        }
    };
    try expectFault(&rig, status.bad_nothing_to_do, Mod.call(&rig, 1, sub_id, &.{}));
    try expectFault(&rig, status.bad_too_many_operations, Mod.call(&rig, 1, sub_id, &mods));
    rig.now_ms = 1_000;
    {
        const r = try Mod.call(&rig, 0x1111, sub_id, mods[0..2]);
        defer services.freeModifyMonitoredItemsResponse(gpa, r);
        try t.expectEqual(@as(u32, 0x1111), r.response_header.request_handle);
        try t.expectEqual(status.good, r.results.?[0].status_code);
        try t.expectEqual(status.bad_monitored_item_id_invalid, r.results.?[1].status_code);
    }
    {
        const it = sub.findItem(item_a).?;
        try t.expectEqual(@as(f64, 250), it.sampling_interval_ms);
        try t.expectEqual(@as(u32, 5), it.queue_size);
        try t.expect(!it.discard_oldest);
        try t.expectEqual(@as(u32, 77), it.client_handle);
        try t.expectEqual(@as(i64, 1_250), it.next_sample_ms);
    }

    // SetMonitoringMode: limits, handle, stored mode
    const Mode = struct {
        fn call(rg: *TestRig, handle: u32, sid: u32, ids: []const u32) !services.SetMonitoringModeResponse {
            var h = rg.header(rg.authToken());
            h.request_handle = handle;
            return rg.call(.message, services.type_id.set_monitoring_mode_request, services.SetMonitoringModeRequest, .{
                .request_header = h,
                .subscription_id = sid,
                .monitoring_mode = .sampling,
                .monitored_item_ids = ids,
            }, services.encodeSetMonitoringModeRequest, services.SetMonitoringModeResponse, services.type_id.set_monitoring_mode_response, services.decodeSetMonitoringModeResponse, setMonitoringModeResult);
        }
    };
    const three_ids = [_]u32{ item_a, item_b, item_a };
    try expectFault(&rig, status.bad_nothing_to_do, Mode.call(&rig, 1, sub_id, &.{}));
    try expectFault(&rig, status.bad_too_many_operations, Mode.call(&rig, 1, sub_id, &three_ids));
    {
        const r = try Mode.call(&rig, 0x2222, sub_id, three_ids[0..2]);
        defer services.freeSetMonitoringModeResponse(gpa, r);
        try t.expectEqual(@as(u32, 0x2222), r.response_header.request_handle);
        try t.expect(sub.findItem(item_a).?.monitoring_mode == .sampling);
        try t.expect(sub.findItem(item_b).?.monitoring_mode == .sampling);
    }

    // DeleteMonitoredItems: limits, handle, and the named item (not the first) goes
    const Del = struct {
        fn call(rg: *TestRig, handle: u32, sid: u32, ids: []const u32) !services.DeleteMonitoredItemsResponse {
            var h = rg.header(rg.authToken());
            h.request_handle = handle;
            return rg.call(.message, services.type_id.delete_monitored_items_request, services.DeleteMonitoredItemsRequest, .{
                .request_header = h,
                .subscription_id = sid,
                .monitored_item_ids = ids,
            }, services.encodeDeleteMonitoredItemsRequest, services.DeleteMonitoredItemsResponse, services.type_id.delete_monitored_items_response, services.decodeDeleteMonitoredItemsResponse, services.result_fns.delete_monitored_items);
        }
    };
    try expectFault(&rig, status.bad_nothing_to_do, Del.call(&rig, 1, sub_id, &.{}));
    try expectFault(&rig, status.bad_too_many_operations, Del.call(&rig, 1, sub_id, &three_ids));
    {
        const two_ids = [_]u32{ item_b, 987_654 };
        const r = try Del.call(&rig, 0x3333, sub_id, &two_ids);
        defer services.freeDeleteMonitoredItemsResponse(gpa, r);
        try t.expectEqual(@as(u32, 0x3333), r.response_header.request_handle);
        try t.expectEqual(status.good, r.results.?[0]);
        try t.expectEqual(status.bad_monitored_item_id_invalid, r.results.?[1]);
        try t.expect(sub.findItem(item_a) != null);
        try t.expect(sub.findItem(item_b) == null);
    }

    // DeleteSubscriptions: limits, handle, the named subscription goes (not the first)
    const DelSub = struct {
        fn call(rg: *TestRig, handle: u32, ids: []const u32) !services.DeleteSubscriptionsResponse {
            var h = rg.header(rg.authToken());
            h.request_handle = handle;
            return rg.call(.message, services.type_id.delete_subscriptions_request, services.DeleteSubscriptionsRequest, .{
                .request_header = h,
                .subscription_ids = ids,
            }, services.encodeDeleteSubscriptionsRequest, services.DeleteSubscriptionsResponse, services.type_id.delete_subscriptions_response, services.decodeDeleteSubscriptionsResponse, services.result_fns.delete_subscriptions);
        }
    };
    try expectFault(&rig, status.bad_nothing_to_do, DelSub.call(&rig, 1, &.{}));
    const sub_ids3 = [_]u32{ 1000, 1001, 1002 };
    try expectFault(&rig, status.bad_too_many_operations, DelSub.call(&rig, 1, &sub_ids3));
    {
        const named = [_]u32{ s2.subscription_id, 999_999 };
        const r = try DelSub.call(&rig, 0x4444, &named);
        defer services.freeDeleteSubscriptionsResponse(gpa, r);
        try t.expectEqual(@as(u32, 0x4444), r.response_header.request_handle);
        try t.expectEqual(status.good, r.results.?[0]);
        try t.expectEqual(status.bad_subscription_id_invalid, r.results.?[1]);
        const subs = rig.srv.sessions.items[0].subscriptions.items;
        try t.expectEqual(@as(usize, 2), subs.len);
        try t.expectEqual(s1.subscription_id, subs[0].id);
        try t.expectEqual(s3.subscription_id, subs[1].id);
    }
}

test "Publish: exactly max_operations_per_request acknowledgements are accepted and parked" {
    var cfg = TestRig.defaultConfig();
    cfg.max_operations_per_request = 2;
    var rig: TestRig = undefined;
    try rig.init(testing.allocator, cfg);
    defer rig.deinit();
    try rig.connect();
    const created = try newSub(&rig, 100, 3, 100, 0, true);
    defer services.freeCreateSubscriptionResponse(testing.allocator, created);
    var acks: [2]services.SubscriptionAcknowledgement = undefined;
    for (&acks, 0..) |*a, i| a.* = .{ .subscription_id = created.subscription_id, .sequence_number = @intCast(i + 1) };
    _ = try parkPublish(&rig, &acks);
    try testing.expectEqual(@as(usize, 0), rig.server_out.written().len);
    try testing.expectEqual(@as(usize, 1), rig.srv.sessions.items[0].publish_queue.items.len);
}

test "reviseSampling: negative and NaN follow the publishing interval, zero is as fast as allowed" {
    const cfg = TestRig.defaultConfig();
    var sub: Subscription = undefined;
    sub.publishing_interval_ms = 400;
    try testing.expectEqual(@as(f64, 400), Connection.reviseSampling(&cfg, &sub, -1));
    try testing.expectEqual(@as(f64, 400), Connection.reviseSampling(&cfg, &sub, std.math.nan(f64)));
    try testing.expectEqual(@as(f64, 400), Connection.reviseSampling(&cfg, &sub, 0));
    try testing.expectEqual(cfg.min_sampling_interval_ms, Connection.reviseSampling(&cfg, &sub, 1));
    try testing.expectEqual(@as(f64, 1000), Connection.reviseSampling(&cfg, &sub, 1000));
    sub.publishing_interval_ms = 10;
    try testing.expectEqual(cfg.min_sampling_interval_ms, Connection.reviseSampling(&cfg, &sub, 0));
}

// ── opcua2: the root.zig client over an in-memory pipe to this server ───────

/// A `std.Io.Reader` whose `stream` feeds the client's pending bytes to the
/// rig's server connection and hands back whatever the server answered, so a
/// blocking client (`root.SecureChannel`/`Session`/`Subscription`) can run
/// against `Connection` without a socket or a thread.
const PipeReader = struct {
    rig: *TestRig,
    pos: usize = 0,
    /// The client bytes of the most recent pump (the request just answered).
    last: std.ArrayList(u8) = .empty,
    reader: std.Io.Reader,

    fn setup(p: *PipeReader, rig: *TestRig, buf: []u8) void {
        p.* = .{ .rig = rig, .reader = .{ .vtable = &.{ .stream = stream }, .buffer = buf, .seek = 0, .end = 0 } };
    }

    fn stream(r: *std.Io.Reader, w: *std.Io.Writer, limit: std.Io.Limit) std.Io.Reader.StreamError!usize {
        const p: *PipeReader = @fieldParentPtr("reader", r);
        if (p.pos >= p.rig.server_out.written().len) {
            p.rig.server_out.clearRetainingCapacity();
            p.pos = 0;
            p.last.clearRetainingCapacity();
            p.last.appendSlice(p.rig.gpa, p.rig.client_out.written()) catch return error.ReadFailed;
            p.rig.pump() catch return error.ReadFailed;
            if (p.rig.server_out.written().len == 0) return error.EndOfStream;
        }
        const avail = p.rig.server_out.written()[p.pos..];
        const n = @min(avail.len, @backingInt(limit));
        w.writeAll(avail[0..n]) catch return error.WriteFailed;
        p.pos += n;
        return n;
    }
};

const client_description: services.ApplicationDescription = .{
    .application_uri = "urn:zig-libs:opcua:test-client",
    .product_uri = "urn:zig-libs:opcua",
    .application_name = .{ .locale = "en", .text = "zig-libs opcua test client" },
    .application_type = .client,
    .gateway_server_uri = null,
    .discovery_profile_uri = null,
    .discovery_urls = null,
};

test "root client over a pipe (None): token, session and subscription bookkeeping come from the server's answers" {
    const gpa = testing.allocator;
    const root = @import("root.zig");
    var rig: TestRig = undefined;
    try rig.init(gpa, TestRig.defaultConfig());
    defer rig.deinit();
    var rbuf: [4096]u8 = undefined;
    var pipe: PipeReader = undefined;
    pipe.setup(&rig, &rbuf);
    defer pipe.last.deinit(gpa);
    var conn = transport.Connection.init(&pipe.reader, &rig.client_out.writer);
    _ = try conn.hello(.{ .protocol_version = 0, .receive_buffer_size = 65536, .send_buffer_size = 65536, .max_message_size = 0, .max_chunk_count = 0, .endpoint_url = test_endpoint_url });

    var channel: root.SecureChannel = undefined;
    try root.SecureChannel.open(&conn, gpa, .{ .requested_lifetime_ms = 120_000 }, &channel);
    try testing.expectEqual(@as(u32, 120_000), channel.token_lifetime_ms);
    try testing.expectEqual(rig.srv.dateTime(0), channel.token_created_at);

    var session = try root.Session.create(&channel, gpa, .{ .client_description = client_description, .endpoint_url = test_endpoint_url });
    try testing.expectEqual(rig.srv.config.max_session_timeout_ms, session.revised_timeout_ms);
    try testing.expect(session.server_endpoints != null and session.server_nonce != null);
    try session.activate(null);

    // subscription: every revised value is taken over from the answer
    var sub = try root.Subscription.create(&session, gpa, .{ .requested_publishing_interval_ms = 200, .requested_lifetime_count = 300, .requested_max_keep_alive_count = 7 });
    defer sub.deinit();
    try testing.expectEqual(@as(f64, 200), sub.revised_publishing_interval);
    try testing.expectEqual(@as(u32, 300), sub.revised_lifetime_count);
    try testing.expectEqual(@as(u32, 7), sub.revised_max_keep_alive_count);
    try sub.modify(.{ .requested_publishing_interval_ms = 400, .requested_lifetime_count = 600, .requested_max_keep_alive_count = 9 });
    try testing.expectEqual(@as(f64, 400), sub.revised_publishing_interval);
    try testing.expectEqual(@as(u32, 600), sub.revised_lifetime_count);
    try testing.expectEqual(@as(u32, 9), sub.revised_max_keep_alive_count);

    // monitored items: only the created ones are correlated; delete drops exactly the named one
    const ghost: encoding.NodeId = .{ .numeric = .{ .namespace = 1, .id = 99_999 } };
    const specs = [_]root.Subscription.MonitoredItemSpec{
        .{ .node_id = rig.answer_id, .client_handle = 10 },
        .{ .node_id = ghost, .client_handle = 11 },
        .{ .node_id = rig.answer_id, .client_handle = 12 },
    };
    const created = try sub.createMonitoredItems(&specs, .both);
    defer services.freeCreateMonitoredItemsResponse(gpa, created);
    try testing.expectEqual(@as(usize, 2), sub.monitored_items.items.len);
    const id10 = sub.findMonitoredItem(10).?;
    const id12 = sub.findMonitoredItem(12).?;
    try testing.expect(sub.findMonitoredItem(11) == null);
    const ids = [_]u32{id12};
    const deleted = try sub.deleteMonitoredItems(&ids);
    defer services.freeDeleteMonitoredItemsResponse(gpa, deleted);
    try testing.expectEqual(@as(usize, 1), sub.monitored_items.items.len);
    try testing.expectEqual(id10, sub.findMonitoredItem(10).?);
    try testing.expect(sub.findMonitoredItem(12) == null);
    try sub.delete();

    // closing hands every owned piece back and resets the fields
    try session.close(true);
    session.deinit();
    try testing.expect(services.nodeIdEql(session.session_id, services.null_node_id));
    try testing.expect(services.nodeIdEql(session.authentication_token, services.null_node_id));
    try testing.expect(session.server_endpoints == null);
    try testing.expect(session.server_nonce == null);
    try channel.close();
}

test "root client over a pipe (SignAndEncrypt): the secure branches of open/create/activate and the key wipe on close" {
    const gpa = testing.allocator;
    const root = @import("root.zig");
    var prng = std.Random.DefaultCsprng.init(@as([32]u8, @splat(0x71)));
    const pki = try TestPki.init(gpa, &prng, .{});
    defer pki.deinit(gpa);
    var endpoint_buf: [3]services.EndpointDescription = undefined;
    const endpoints = secureTestEndpoints(&endpoint_buf, pki.server.certificate_der);
    var rig: TestRig = undefined;
    try rig.init(gpa, secureTestConfig(endpoints, pki));
    defer rig.deinit();
    var rbuf: [4096]u8 = undefined;
    var pipe: PipeReader = undefined;
    pipe.setup(&rig, &rbuf);
    defer pipe.last.deinit(gpa);
    var conn = transport.Connection.init(&pipe.reader, &rig.client_out.writer);
    _ = try conn.hello(.{ .protocol_version = 0, .receive_buffer_size = 65536, .send_buffer_size = 65536, .max_message_size = 0, .max_chunk_count = 0, .endpoint_url = test_endpoint_url });

    var channel: root.SecureChannel = undefined;
    try root.SecureChannel.open(&conn, gpa, .{
        .requested_lifetime_ms = 120_000,
        .security = .{
            .policy = .basic256sha256,
            .insecure_allow_key_length_outside_policy = true,
            .mode = .sign_and_encrypt,
            .credentials = &pki.client,
            .server_certificate = pki.server.certificate_der,
            .random = rig.prng.random(),
        },
    }, &channel);
    try testing.expect(channel.io.security.?.keys != null);
    try testing.expectEqual(@as(u32, 120_000), channel.token_lifetime_ms);
    try testing.expectEqual(rig.srv.dateTime(0), channel.token_created_at);

    // the session nonce is the next draw from the client's random source
    var nonce_prng = rig.prng;
    var expected_nonce: [32]u8 = undefined;
    nonce_prng.random().bytes(&expected_nonce);
    var session = try root.Session.create(&channel, gpa, .{ .client_description = client_description, .endpoint_url = test_endpoint_url, .requested_session_timeout_ms = 30_000 });
    defer session.deinit();
    {
        const keys = channel.io.security.?.keys.?;
        const plain = try security.symmetricDecryptAndVerify(gpa, pipe.last.items[0..8], pipe.last.items[8..], .sign_and_encrypt, &keys, .client_to_server);
        defer gpa.free(plain);
        try testing.expect(std.mem.indexOf(u8, plain, &expected_nonce) != null);
    }
    try testing.expectEqual(@as(f64, 30_000), session.revised_timeout_ms);
    try testing.expectEqual(@as(usize, 32), session.server_nonce.?.len);
    try session.activate(null);
    const value = try session.readAttribute(rig.answer_id, services.attribute_id.value);
    defer encoding.freeDataValue(gpa, value);
    try testing.expectEqual(@as(i32, 42), value.value.?.scalar.int32);

    const before = channel.io.security.?.keys.?;
    try channel.close();
    try testing.expect(channel.io.security.?.keys == null);
    // the wiped key material is not left behind in the optional's payload
    try testing.expect(std.mem.indexOf(u8, std.mem.asBytes(&channel.io.security.?.keys), std.mem.asBytes(&before)) == null);
}

test "a closed connection ignores further input" {
    var rig: TestRig = undefined;
    try rig.init(testing.allocator, TestRig.defaultConfig());
    defer rig.deinit();
    try rig.handshake();
    try feedRaw(&rig, "MSG", 'F', &.{ 1, 2, 3 });
    try testing.expect(rig.conn.isClosed());
    rig.clearServerOut();
    const held = rig.conn.recv_len;
    try rig.conn.feed(&.{ 1, 2, 3, 4, 5, 6, 7, 8, 9, 10 }, &rig.server_out.writer, 0);
    try testing.expectEqual(held, rig.conn.recv_len);
    try testing.expectEqual(@as(usize, 0), rig.server_out.written().len);
}

test "OpenSecureChannel: a #None OPN after a refused secured renewal is served under #None (the policy is reset per OPN)" {
    const gpa = testing.allocator;
    var prng = std.Random.DefaultCsprng.init(@as([32]u8, @splat(0x66)));
    const pki = try TestPki.init(gpa, &prng, .{});
    defer pki.deinit(gpa);
    var endpoint_buf: [3]services.EndpointDescription = undefined;
    const endpoints = secureTestEndpoints(&endpoint_buf, pki.server.certificate_der);
    var rig: TestRig = undefined;
    try rig.init(gpa, secureTestConfig(endpoints, pki));
    defer rig.deinit();
    try rig.handshake();
    rig.armSecurity(.sign, &pki.client, pki.server.certificate_der);
    var nonce: [32]u8 = @splat(0x24);
    // a renewal with no channel to renew: a ServiceFault, the connection stays open
    try rig.sendOpenSecure(.sign, .renew, &nonce);
    try testing.expect(!rig.conn.isClosed());
    try testing.expect(rig.conn.opn_policy == .basic256sha256);
    rig.clearServerOut();
    rig.channel.security = null;
    try rig.openChannel();
    try testing.expect(rig.conn.opn_policy == .none);
    try testing.expect(rig.conn.channel_id != 0);
}

test "FindServers and Republish answer with the request's handle; two due cycles answer two parked Publish requests" {
    const gpa = testing.allocator;
    var rig: TestRig = undefined;
    try rig.init(gpa, TestRig.defaultConfig());
    defer rig.deinit();
    try rig.connect();
    {
        var h = rig.header(rig.authToken());
        h.request_handle = 0x5151;
        const r = try rig.call(.message, services.type_id.find_servers_request, services.FindServersRequest, .{
            .request_header = h,
            .endpoint_url = null,
            .locale_ids = null,
            .server_uris = null,
        }, services.encodeFindServersRequest, services.FindServersResponse, services.type_id.find_servers_response, services.decodeFindServersResponse, services.result_fns.find_servers);
        defer services.freeFindServersResponse(gpa, r);
        try testing.expectEqual(@as(u32, 0x5151), r.response_header.request_handle);
    }
    const created = try newSub(&rig, 100, 1, 100, 0, true);
    defer services.freeCreateSubscriptionResponse(gpa, created);
    const items = [_]services.MonitoredItemCreateRequest{mkItem(rig.answer_id, services.attribute_id.value, 1, .reporting, -1, 10, true)};
    const ci = try callCreateItems(&rig, 1, created.subscription_id, .both, &items);
    defer services.freeCreateMonitoredItemsResponse(gpa, ci);
    _ = try parkPublish(&rig, &.{});
    try rig.tick(100);
    const first = try readParkedPublish(&rig);
    defer services.freePublishResponse(gpa, first);
    try testing.expectEqual(@as(u32, 1), first.notification_message.sequence_number);
    {
        var h = rig.header(rig.authToken());
        h.request_handle = 0x6161;
        const r = try rig.call(.message, services.type_id.republish_request, services.RepublishRequest, .{
            .request_header = h,
            .subscription_id = created.subscription_id,
            .retransmit_sequence_number = 1,
        }, services.encodeRepublishRequest, services.RepublishResponse, services.type_id.republish_response, services.decodeRepublishResponse, services.result_fns.republish);
        defer services.freeRepublishResponse(gpa, r);
        try testing.expectEqual(@as(u32, 0x6161), r.response_header.request_handle);
        try testing.expectEqual(@as(u32, 1), r.notification_message.sequence_number);
    }
    // MaxKeepAliveCount 1: every cycle owes a keep-alive; two Publish requests wait, two cycles are due
    _ = try parkPublish(&rig, &.{});
    _ = try parkPublish(&rig, &.{});
    try testing.expectEqual(@as(usize, 2), rig.srv.sessions.items[0].publish_queue.items.len);
    try rig.tick(300);
    try testing.expectEqual(@as(usize, 0), rig.srv.sessions.items[0].publish_queue.items.len);
}

test "root client over a pipe (Sign): a CreateSession answer signed with another key is refused" {
    const gpa = testing.allocator;
    const root = @import("root.zig");
    var prng = std.Random.DefaultCsprng.init(@as([32]u8, @splat(0x72)));
    const pki = try TestPki.init(gpa, &prng, .{});
    defer pki.deinit(gpa);
    var other: security.Credentials = undefined;
    try security.Credentials.generateSelfSigned(gpa, prng.random(), .{
        .modulus_bits = 1024,
        .insecure_allow_key_length_outside_policy = true,
        .common_name = "impostor",
        .not_before = "190101000000Z",
        .not_after = "300101000000Z",
    }, &other);
    defer other.deinit(gpa);
    var endpoint_buf: [3]services.EndpointDescription = undefined;
    const endpoints = secureTestEndpoints(&endpoint_buf, pki.server.certificate_der);
    var rig: TestRig = undefined;
    try rig.init(gpa, secureTestConfig(endpoints, pki));
    defer rig.deinit();
    var rbuf: [4096]u8 = undefined;
    var pipe: PipeReader = undefined;
    pipe.setup(&rig, &rbuf);
    defer pipe.last.deinit(gpa);
    var conn = transport.Connection.init(&pipe.reader, &rig.client_out.writer);
    _ = try conn.hello(.{ .protocol_version = 0, .receive_buffer_size = 65536, .send_buffer_size = 65536, .max_message_size = 0, .max_chunk_count = 0, .endpoint_url = test_endpoint_url });
    var channel: root.SecureChannel = undefined;
    try root.SecureChannel.open(&conn, gpa, .{ .security = .{
        .policy = .basic256sha256,
        .insecure_allow_key_length_outside_policy = true,
        .mode = .sign,
        .credentials = &pki.client,
        .server_certificate = pki.server.certificate_der,
        .random = rig.prng.random(),
    } }, &channel);
    // from here on the server signs with a key the pinned certificate does not hold
    rig.srv.config.security.?.credentials.private_key = other.private_key;
    try testing.expectError(error.InvalidSecureMessage, root.Session.create(&channel, gpa, .{ .client_description = client_description, .endpoint_url = test_endpoint_url }));
}

// ── opcua3: client-side TranslateBrowsePaths / ModifyMonitoredItems / SetMonitoringMode ──

/// The request the client just sent (`PipeReader.last`, a `#None` chunk:
/// 8-byte message header, 16 bytes of channel/token/sequence/request ids,
/// the type id, the body), decoded with `decodeFn` into `arena`.
fn lastRequest(pipe: *const PipeReader, arena: std.mem.Allocator, comptime Req: type, comptime decodeFn: fn (*encoding.Decoder) encoding.DecodeError!Req) !Req {
    var r: std.Io.Reader = .fixed(pipe.last.items[8 + 16 ..]);
    var d = encoding.Decoder.init(&r, arena);
    _ = try d.decodeNodeId();
    return decodeFn(&d);
}

/// The root client wired to a rig over `PipeReader` at SecurityPolicy#None,
/// session activated: what the three client-service tests below share.
const PipeClient = struct {
    rig: TestRig,
    rbuf: [4096]u8,
    pipe: PipeReader,
    conn: transport.Connection,
    channel: @import("root.zig").SecureChannel,
    session: @import("root.zig").Session,

    fn start(pc: *PipeClient, gpa: std.mem.Allocator) !void {
        const root = @import("root.zig");
        try pc.rig.init(gpa, TestRig.defaultConfig());
        errdefer pc.rig.deinit();
        pc.pipe.setup(&pc.rig, &pc.rbuf);
        pc.conn = transport.Connection.init(&pc.pipe.reader, &pc.rig.client_out.writer);
        _ = try pc.conn.hello(.{ .protocol_version = 0, .receive_buffer_size = 65536, .send_buffer_size = 65536, .max_message_size = 0, .max_chunk_count = 0, .endpoint_url = test_endpoint_url });
        try root.SecureChannel.open(&pc.conn, gpa, .{}, &pc.channel);
        pc.session = try root.Session.create(&pc.channel, gpa, .{ .client_description = client_description, .endpoint_url = test_endpoint_url });
        try pc.session.activate(null);
    }

    fn deinit(pc: *PipeClient) void {
        pc.session.deinit();
        pc.pipe.last.deinit(pc.rig.gpa);
        pc.rig.deinit();
    }
};

test "root client over a pipe: translateBrowsePaths resolves forward, inverse and failing paths per entry" {
    const gpa = testing.allocator;
    var pc: PipeClient = undefined;
    try pc.start(gpa);
    defer pc.deinit();

    const forward = [_]services.RelativePathElement{
        .{ .reference_type_id = nodestore.n0(nodestore.id.organizes), .is_inverse = false, .include_subtypes = true, .target_name = .{ .namespace_index = 0, .name = "Objects" } },
        .{ .reference_type_id = nodestore.n0(nodestore.id.organizes), .is_inverse = false, .include_subtypes = true, .target_name = .{ .namespace_index = 1, .name = "Device" } },
        .{ .reference_type_id = nodestore.n0(nodestore.id.has_component), .is_inverse = false, .include_subtypes = true, .target_name = .{ .namespace_index = 1, .name = "the.answer" } },
    };
    const inverse = [_]services.RelativePathElement{
        .{ .reference_type_id = nodestore.n0(nodestore.id.has_component), .is_inverse = true, .include_subtypes = false, .target_name = .{ .namespace_index = 1, .name = "Device" } },
    };
    const missing = [_]services.RelativePathElement{
        .{ .reference_type_id = nodestore.n0(nodestore.id.organizes), .is_inverse = false, .include_subtypes = true, .target_name = .{ .namespace_index = 0, .name = "NoSuchChild" } },
    };
    const root_folder = nodestore.n0(nodestore.id.root_folder);
    const paths = [_]services.BrowsePath{
        .{ .starting_node = root_folder, .relative_path = .{ .elements = &forward } },
        .{ .starting_node = pc.rig.answer_id, .relative_path = .{ .elements = &inverse } },
        .{ .starting_node = root_folder, .relative_path = .{ .elements = &missing } },
        .{ .starting_node = nodestore.n0(999_999), .relative_path = .{ .elements = &forward } },
        .{ .starting_node = root_folder, .relative_path = .{ .elements = &.{} } },
    };
    const response = try pc.session.translateBrowsePaths(&paths);
    defer services.freeTranslateBrowsePathsToNodeIdsResponse(gpa, response);
    {
        var arena = std.heap.ArenaAllocator.init(gpa);
        defer arena.deinit();
        const req = try lastRequest(&pc.pipe, arena.allocator(), services.TranslateBrowsePathsToNodeIdsRequest, services.decodeTranslateBrowsePathsToNodeIdsRequest);
        try testing.expect(services.nodeIdEql(req.request_header.authentication_token, pc.session.authentication_token));
        try testing.expectEqual(@as(usize, 5), req.browse_paths.?.len);
        try testing.expectEqual(@as(usize, 3), req.browse_paths.?[0].relative_path.elements.?.len);
    }
    const results = response.results.?;
    try testing.expectEqual(@as(usize, 5), results.len);
    try testing.expectEqual(status.good, results[0].status_code);
    try testing.expect(services.nodeIdEql(pc.rig.answer_id, results[0].targets.?[0].target_id.node_id));
    try testing.expectEqual(@as(u32, std.math.maxInt(u32)), results[0].targets.?[0].remaining_path_index);
    try testing.expectEqual(status.good, results[1].status_code);
    try testing.expect(services.nodeIdEql(pc.rig.device_id, results[1].targets.?[0].target_id.node_id));
    try testing.expectEqual(status.bad_no_match, results[2].status_code);
    try testing.expect(results[2].targets == null);
    try testing.expectEqual(status.bad_node_id_unknown, results[3].status_code);
    try testing.expectEqual(status.bad_nothing_to_do, results[4].status_code);

    // the resolved id is usable: read it back through the same session
    const value = try pc.session.readAttribute(results[0].targets.?[0].target_id.node_id, services.attribute_id.value);
    defer encoding.freeDataValue(gpa, value);
    try testing.expectEqual(@as(i32, 42), value.value.?.scalar.int32);

    // an empty request is a ServiceFault, with the server's status kept on the channel
    try testing.expectError(error.ServiceFault, pc.session.translateBrowsePaths(&.{}));
    try testing.expectEqual(status.bad_nothing_to_do, pc.channel.io.last_service_result);
}

test "root client over a pipe: modifyMonitoredItems re-labels and re-tunes items; a Bad result leaves the bookkeeping alone" {
    const gpa = testing.allocator;
    const root = @import("root.zig");
    var pc: PipeClient = undefined;
    try pc.start(gpa);
    defer pc.deinit();

    var sub = try root.Subscription.create(&pc.session, gpa, .{ .requested_publishing_interval_ms = 100 });
    defer sub.deinit();
    const specs = [_]root.Subscription.MonitoredItemSpec{
        .{ .node_id = pc.rig.answer_id, .client_handle = 10, .sampling_interval_ms = 1000, .queue_size = 1 },
        .{ .node_id = pc.rig.answer_id, .client_handle = 11, .sampling_interval_ms = 1000, .queue_size = 1 },
    };
    const created = try sub.createMonitoredItems(&specs, .both);
    defer services.freeCreateMonitoredItemsResponse(gpa, created);
    const id10 = sub.findMonitoredItem(10).?;
    const id11 = sub.findMonitoredItem(11).?;

    // a good modify: parameters land on the server, the handle table follows the new ClientHandle
    pc.rig.now_ms = 2_000;
    const mods = [_]root.Subscription.MonitoredItemModifySpec{
        .{ .monitored_item_id = id10, .client_handle = 77, .sampling_interval_ms = 250, .queue_size = 5, .discard_oldest = false },
        .{ .monitored_item_id = 123_456, .client_handle = 55 },
    };
    {
        const r = try sub.modifyMonitoredItems(&mods, .server);
        defer services.freeModifyMonitoredItemsResponse(gpa, r);
        // what went on the wire
        var arena = std.heap.ArenaAllocator.init(gpa);
        defer arena.deinit();
        const req = try lastRequest(&pc.pipe, arena.allocator(), services.ModifyMonitoredItemsRequest, services.decodeModifyMonitoredItemsRequest);
        try testing.expectEqual(sub.subscription_id, req.subscription_id);
        try testing.expectEqual(services.TimestampsToReturn.server, req.timestamps_to_return);
        try testing.expect(services.nodeIdEql(req.request_header.authentication_token, pc.session.authentication_token));
        try testing.expectEqual(@as(usize, 2), req.items_to_modify.?.len);
        try testing.expectEqual(id10, req.items_to_modify.?[0].monitored_item_id);
        try testing.expectEqual(@as(u32, 123_456), req.items_to_modify.?[1].monitored_item_id);
        const results = r.results.?;
        try testing.expectEqual(@as(usize, 2), results.len);
        try testing.expectEqual(status.good, results[0].status_code);
        try testing.expectEqual(@as(f64, 250), results[0].revised_sampling_interval);
        try testing.expectEqual(@as(u32, 5), results[0].revised_queue_size);
        try testing.expectEqual(status.bad_monitored_item_id_invalid, results[1].status_code);
    }
    {
        const it = mutSub(&pc.rig, 0).findItem(id10).?;
        try testing.expectEqual(@as(u32, 77), it.client_handle);
        try testing.expectEqual(@as(f64, 250), it.sampling_interval_ms);
        try testing.expectEqual(@as(u32, 5), it.queue_size);
        try testing.expect(!it.discard_oldest);
    }
    try testing.expectEqual(id10, sub.findMonitoredItem(77).?);
    try testing.expect(sub.findMonitoredItem(10) == null);
    try testing.expect(sub.findMonitoredItem(55) == null);
    try testing.expectEqual(id11, sub.findMonitoredItem(11).?);
    try testing.expectEqual(@as(usize, 2), sub.monitored_items.items.len);

    // an item the server no longer has answers Bad: the client entry keeps its handle
    {
        var gone = mutSub(&pc.rig, 0).monitored_items.orderedRemove(1);
        gone.deinit(gpa);
    }
    const stale = [_]root.Subscription.MonitoredItemModifySpec{.{ .monitored_item_id = id11, .client_handle = 99 }};
    {
        const r = try sub.modifyMonitoredItems(&stale, .both);
        defer services.freeModifyMonitoredItemsResponse(gpa, r);
        try testing.expectEqual(status.bad_monitored_item_id_invalid, r.results.?[0].status_code);
    }
    try testing.expectEqual(id11, sub.findMonitoredItem(11).?);
    try testing.expect(sub.findMonitoredItem(99) == null);

    // an empty list is a ServiceFault
    try testing.expectError(error.ServiceFault, sub.modifyMonitoredItems(&.{}, .both));
    try testing.expectEqual(status.bad_nothing_to_do, pc.channel.io.last_service_result);
}

test "root client over a pipe: setMonitoringMode switches items between disabled, sampling and reporting" {
    const gpa = testing.allocator;
    const root = @import("root.zig");
    var pc: PipeClient = undefined;
    try pc.start(gpa);
    defer pc.deinit();

    var sub = try root.Subscription.create(&pc.session, gpa, .{ .requested_publishing_interval_ms = 100 });
    defer sub.deinit();
    const specs = [_]root.Subscription.MonitoredItemSpec{
        .{ .node_id = pc.rig.answer_id, .client_handle = 10 },
        .{ .node_id = pc.rig.answer_id, .client_handle = 11 },
    };
    const created = try sub.createMonitoredItems(&specs, .both);
    defer services.freeCreateMonitoredItemsResponse(gpa, created);
    const id10 = sub.findMonitoredItem(10).?;
    const id11 = sub.findMonitoredItem(11).?;
    const server_sub = mutSub(&pc.rig, 0);
    try testing.expect(server_sub.findItem(id10).?.monitoring_mode == .reporting);

    const modes = [_]services.MonitoringMode{ .sampling, .disabled, .reporting };
    for (modes) |mode| {
        const ids = [_]u32{ id10, 123_456, id11 };
        const r = try sub.setMonitoringMode(mode, &ids);
        defer services.freeSetMonitoringModeResponse(gpa, r);
        var arena = std.heap.ArenaAllocator.init(gpa);
        defer arena.deinit();
        const req = try lastRequest(&pc.pipe, arena.allocator(), services.SetMonitoringModeRequest, services.decodeSetMonitoringModeRequest);
        try testing.expectEqual(sub.subscription_id, req.subscription_id);
        try testing.expectEqual(mode, req.monitoring_mode);
        try testing.expect(services.nodeIdEql(req.request_header.authentication_token, pc.session.authentication_token));
        try testing.expectEqualSlices(u32, &ids, req.monitored_item_ids.?);
        const results = r.results.?;
        try testing.expectEqual(@as(usize, 3), results.len);
        try testing.expectEqual(status.good, results[0]);
        try testing.expectEqual(status.bad_monitored_item_id_invalid, results[1]);
        try testing.expectEqual(status.good, results[2]);
        try testing.expect(server_sub.findItem(id10).?.monitoring_mode == mode);
        try testing.expect(server_sub.findItem(id11).?.monitoring_mode == mode);
    }
    // only the named item moves
    {
        const r = try sub.setMonitoringMode(.disabled, &.{id11});
        defer services.freeSetMonitoringModeResponse(gpa, r);
        try testing.expect(server_sub.findItem(id10).?.monitoring_mode == .reporting);
        try testing.expect(server_sub.findItem(id11).?.monitoring_mode == .disabled);
    }
    try testing.expectError(error.ServiceFault, sub.setMonitoringMode(.reporting, &.{}));
    try testing.expectEqual(status.bad_nothing_to_do, pc.channel.io.last_service_result);
}

/// Send a Read of the answer variable through `ch`, which the caller has
/// dressed in whatever token and keys it wants to test.
fn sendReadAnswer(rig: *const TestRig, ch: *services.Channel, auth_token: encoding.NodeId) !void {
    const nodes = [_]services.ReadValueId{.{
        .node_id = rig.answer_id,
        .attribute_id = services.attribute_id.value,
        .index_range = null,
        .data_encoding = .{ .namespace_index = 0, .name = null },
    }};
    try ch.sendService(.message, services.type_id.read_request, services.ReadRequest, .{
        .request_header = ch.nextRequestHeader(auth_token, 10_000),
        .max_age = 0,
        .timestamps_to_return = .both,
        .nodes_to_read = &nodes,
    }, services.encodeReadRequest);
}

test "root client over a pipe (SignAndEncrypt): renewal timeline at 75 % of the lifetime, old token accepted through the overlap and not past it" {
    const gpa = testing.allocator;
    const root = @import("root.zig");
    var prng = std.Random.DefaultCsprng.init(@as([32]u8, @splat(0x73)));
    const pki = try TestPki.init(gpa, &prng, .{});
    defer pki.deinit(gpa);
    var endpoint_buf: [3]services.EndpointDescription = undefined;
    const endpoints = secureTestEndpoints(&endpoint_buf, pki.server.certificate_der);
    var config = secureTestConfig(endpoints, pki);
    config.security.?.min_token_lifetime_ms = 1_000;
    config.security.?.token_renewal_overlap_ms = 5_000;
    var rig: TestRig = undefined;
    try rig.init(gpa, config);
    defer rig.deinit();
    var rbuf: [4096]u8 = undefined;
    var pipe: PipeReader = undefined;
    pipe.setup(&rig, &rbuf);
    defer pipe.last.deinit(gpa);
    var conn = transport.Connection.init(&pipe.reader, &rig.client_out.writer);
    _ = try conn.hello(.{ .protocol_version = 0, .receive_buffer_size = 65536, .send_buffer_size = 65536, .max_message_size = 0, .max_chunk_count = 0, .endpoint_url = test_endpoint_url });

    // The injected clock is the rig's: the server reads `rig.now_ms`, the client is told it.
    rig.now_ms = 0;
    var channel: root.SecureChannel = undefined;
    try root.SecureChannel.open(&conn, gpa, .{
        .requested_lifetime_ms = 10_000,
        .now_ms = 0,
        .security = .{
            .policy = .basic256sha256,
            .insecure_allow_key_length_outside_policy = true,
            .mode = .sign_and_encrypt,
            .credentials = &pki.client,
            .server_certificate = pki.server.certificate_der,
            .random = rig.prng.random(),
        },
    }, &channel);
    var session = try root.Session.create(&channel, gpa, .{ .client_description = client_description, .endpoint_url = test_endpoint_url });
    defer session.deinit();
    try session.activate(null);
    const token1 = channel.io.token_id;
    const keys1 = channel.io.security.?.keys.?;
    try testing.expectEqual(@as(u32, 10_000), channel.token_lifetime_ms);

    // not due before 7 500 ms, due from it; a call before that renews nothing
    try testing.expect(!channel.renewalDue(7_499));
    try testing.expect(channel.renewalDue(7_500));
    rig.now_ms = 7_499;
    try testing.expect(!try channel.renewIfDue(7_499, .{}));
    try testing.expectEqual(token1, channel.io.token_id);

    // renew at 7 500: new token and keys, same channel, same lifetime, the clock restarts
    rig.now_ms = 7_500;
    const channel_id = channel.io.channel_id;
    try testing.expect(try channel.renewIfDue(7_500, .{}));
    const token2 = channel.io.token_id;
    try testing.expect(token2 != token1);
    try testing.expectEqual(channel_id, channel.io.channel_id);
    try testing.expectEqual(token1, rig.conn.prev_token_id);
    try testing.expectEqual(token2, rig.conn.token_id);
    try testing.expectEqual(@as(i64, 10_000), rig.conn.prev_token_valid_until_ms); // min(old expiry 10 000, 7 500 + 5 000)
    try testing.expectEqual(@as(u32, 10_000), channel.token_lifetime_ms);
    try testing.expectEqual(@as(i64, 7_500), channel.token_installed_ms);
    try testing.expect(!std.mem.eql(u8, std.mem.asBytes(&keys1), std.mem.asBytes(&channel.io.security.?.keys.?)));
    try testing.expect(!channel.renewalDue(7_501));
    try testing.expect(!channel.renewalDue(14_999));
    try testing.expect(channel.renewalDue(15_000));

    // the session carries on under the new token
    rig.now_ms = 7_600;
    {
        const value = try session.readAttribute(rig.answer_id, services.attribute_id.value);
        defer encoding.freeDataValue(gpa, value);
        try testing.expectEqual(@as(i32, 42), value.value.?.scalar.int32);
    }

    // A message sealed under the OLD token and keys, sent at the last instant of the
    // overlap, is served (the answer comes back under the new keys).
    {
        var forge = channel.io;
        forge.token_id = token1;
        forge.security.?.keys = keys1;
        rig.now_ms = 10_000;
        try sendReadAnswer(&rig, &forge, session.authentication_token);
        channel.io.request_id = forge.request_id;
        channel.io.sequence_number = forge.sequence_number;
        const response = try channel.io.recvService(.message, services.ReadResponse, services.type_id.read_response, services.decodeReadResponse, services.result_fns.read);
        defer services.freeReadResponse(gpa, response);
        try testing.expectEqual(@as(i32, 42), response.results.?[0].value.?.scalar.int32);
    }
    // ... and one millisecond later the old token is gone (the connection is torn down)
    {
        var forge = channel.io;
        forge.token_id = token1;
        forge.security.?.keys = keys1;
        rig.now_ms = 10_001;
        try sendReadAnswer(&rig, &forge, session.authentication_token);
        channel.io.request_id = forge.request_id;
        channel.io.sequence_number = forge.sequence_number;
        try testing.expectError(error.ServerError, channel.io.recvService(.message, services.ReadResponse, services.type_id.read_response, services.decodeReadResponse, services.result_fns.read));
        try testing.expect(rig.conn.isClosed());
    }
}

test "root client over a pipe (SignAndEncrypt): a second renewal chains, a requested lifetime is revised, a closed channel cannot renew" {
    const gpa = testing.allocator;
    const root = @import("root.zig");
    var prng = std.Random.DefaultCsprng.init(@as([32]u8, @splat(0x74)));
    const pki = try TestPki.init(gpa, &prng, .{});
    defer pki.deinit(gpa);
    var endpoint_buf: [3]services.EndpointDescription = undefined;
    const endpoints = secureTestEndpoints(&endpoint_buf, pki.server.certificate_der);
    var config = secureTestConfig(endpoints, pki);
    config.security.?.min_token_lifetime_ms = 1_000;
    config.security.?.max_token_lifetime_ms = 20_000;
    var rig: TestRig = undefined;
    try rig.init(gpa, config);
    defer rig.deinit();
    var rbuf: [4096]u8 = undefined;
    var pipe: PipeReader = undefined;
    pipe.setup(&rig, &rbuf);
    defer pipe.last.deinit(gpa);
    var conn = transport.Connection.init(&pipe.reader, &rig.client_out.writer);
    _ = try conn.hello(.{ .protocol_version = 0, .receive_buffer_size = 65536, .send_buffer_size = 65536, .max_message_size = 0, .max_chunk_count = 0, .endpoint_url = test_endpoint_url });

    var channel: root.SecureChannel = undefined;
    try root.SecureChannel.open(&conn, gpa, .{
        .requested_lifetime_ms = 8_000,
        .now_ms = 1_000,
        .security = .{
            .policy = .basic256sha256,
            .insecure_allow_key_length_outside_policy = true,
            .mode = .sign,
            .credentials = &pki.client,
            .server_certificate = pki.server.certificate_der,
            .random = rig.prng.random(),
        },
    }, &channel);
    try testing.expectEqual(@as(i64, 1_000), channel.token_installed_ms);
    // due at 1 000 + 6 000
    try testing.expect(!channel.renewalDue(6_999));
    try testing.expect(channel.renewalDue(7_000));

    // two renewals in a row; the second asks for more than the server allows and is clamped
    const t1 = channel.io.token_id;
    rig.now_ms = 7_000;
    try channel.renew(7_000, .{});
    const t2 = channel.io.token_id;
    try testing.expect(t2 != t1);
    try testing.expectEqual(@as(u32, 8_000), channel.token_lifetime_ms); // null = the lifetime it has
    rig.now_ms = 12_999;
    try channel.renew(12_999, .{ .requested_lifetime_ms = 99_000 });
    try testing.expect(channel.io.token_id != t2);
    try testing.expectEqual(@as(u32, 20_000), channel.token_lifetime_ms);
    try testing.expectEqual(@as(i64, 12_999), channel.token_installed_ms);

    // the channel still works, and once closed (keys gone) a renewal is refused before any I/O
    var session = try root.Session.create(&channel, gpa, .{ .client_description = client_description, .endpoint_url = test_endpoint_url });
    defer session.deinit();
    try channel.close();
    try testing.expectError(error.InvalidSecureMessage, channel.renew(13_000, .{}));
}

const RangeIds = struct { arr: encoding.NodeId, grid: encoding.NodeId, text: encoding.NodeId, names: encoding.NodeId, ro: encoding.NodeId };

fn addRangeVars(rig: *TestRig) !RangeIds {
    const ns = rig.answer_id.string.namespace;
    const ids: RangeIds = .{
        .arr = encoding.NodeId{ .string = .{ .namespace = ns, .id = "r.arr" } },
        .grid = encoding.NodeId{ .string = .{ .namespace = ns, .id = "r.grid" } },
        .text = encoding.NodeId{ .string = .{ .namespace = ns, .id = "r.text" } },
        .names = encoding.NodeId{ .string = .{ .namespace = ns, .id = "r.names" } },
        .ro = encoding.NodeId{ .string = .{ .namespace = ns, .id = "r.ro" } },
    };
    const grid_dims = [_]i32{ 3, 4 };
    const grid_data = [_]i32{ 0, 1, 2, 3, 10, 11, 12, 13, 20, 21, 22, 23 };
    const name_data = [_]?[]const u8{ "alpha", "beta", "gamma" };
    const Spec = struct { id: encoding.NodeId, name: []const u8, v: encoding.Variant, dt: u32, rank: i32, level: u8 };
    const specs = [_]Spec{
        .{ .id = ids.arr, .name = "r.arr", .v = .{ .array = .{ .items = .{ .int32 = &.{ 10, 11, 12, 13, 14 } } } }, .dt = nodestore.id.int32, .rank = nodestore.value_rank.one_dimension, .level = nodestore.access_level.read_write },
        .{ .id = ids.grid, .name = "r.grid", .v = .{ .array = .{ .items = .{ .int32 = &grid_data }, .dimensions = &grid_dims } }, .dt = nodestore.id.int32, .rank = 2, .level = nodestore.access_level.read_write },
        .{ .id = ids.text, .name = "r.text", .v = .{ .scalar = .{ .string = "abcdef" } }, .dt = nodestore.id.string, .rank = nodestore.value_rank.scalar, .level = nodestore.access_level.read_write },
        .{ .id = ids.names, .name = "r.names", .v = .{ .array = .{ .items = .{ .string = &name_data } } }, .dt = nodestore.id.string, .rank = nodestore.value_rank.one_dimension, .level = nodestore.access_level.read_write },
        .{ .id = ids.ro, .name = "r.ro", .v = .{ .array = .{ .items = .{ .int32 = &.{ 1, 2, 3 } } } }, .dt = nodestore.id.int32, .rank = nodestore.value_rank.one_dimension, .level = nodestore.access_level.current_read },
    };
    for (specs) |sp| try rig.store.addVariable(.{
        .node_id = sp.id,
        .parent_id = rig.device_id,
        .browse_name = .{ .namespace_index = ns, .name = sp.name },
        .value = sp.v,
        .data_type = nodestore.n0(sp.dt),
        .value_rank = sp.rank,
        .access_level = sp.level,
        .timestamp = TestRig.start_time,
    });
    return ids;
}

test "NumericRange: Read applies the range to arrays, 2-D arrays and strings, with the spec's status codes" {
    const gpa = testing.allocator;
    var rig: TestRig = undefined;
    try rig.init(gpa, TestRig.defaultConfig());
    defer rig.deinit();
    try rig.connect();
    const ids = try addRangeVars(&rig);
    const val = services.attribute_id.value;

    const reads = [_]services.ReadValueId{
        readValueId(ids.arr, val, "1:3", null), // 0 slice
        readValueId(ids.arr, val, "4", null), // 1 single element
        readValueId(ids.arr, val, "3:99", null), // 2 clipped to the array
        readValueId(ids.arr, val, "5", null), // 3 starts past the end
        readValueId(ids.arr, val, "0,0", null), // 4 wrong dimension count
        readValueId(ids.arr, val, "3:3", null), // 5 syntax: min >= max
        readValueId(ids.arr, val, "-1", null), // 6 syntax
        readValueId(ids.arr, val, "1:", null), // 7 syntax
        readValueId(ids.arr, val, "4294967296", null), // 8 syntax: > u32
        readValueId(ids.grid, val, "1:2,1:3", null), // 9 2-D block
        readValueId(ids.grid, val, "0,4", null), // 10 column past the end
        readValueId(ids.text, val, "1:3", null), // 11 substring
        readValueId(ids.text, val, "6", null), // 12 past the end
        readValueId(ids.names, val, "1:2,0:1", null), // 13 one more dimension: bytes in each string
        readValueId(ids.arr, services.attribute_id.browse_name, "0", null), // 14 range on a non-Value attribute
        readValueId(ghostNode(), val, "0", null), // 15 unknown node wins over a range
        readValueId(ghostNode(), val, "x", null), // 16 syntax is checked first
        readValueId(ids.arr, val, "", null), // 17 empty = whole value
        readValueId(ids.ro, val, "0", null), // 18 readable
        readValueId(ids.names, val, "0:2,4", null), // 19 element 1 ("beta") has no byte 4: a null element
        readValueId(ids.names, val, "0:2,5", null), // 20 no element has a byte 5
        readValueId(ids.text, services.attribute_id.node_id, "5", null), // 21 not the Value: NoData (open62541), whatever the attribute holds
    };
    const r = try readNodes(&rig, &reads);
    defer services.freeReadResponse(gpa, r);
    const res = r.results.?;
    try testing.expectEqualSlices(i32, &.{ 11, 12, 13 }, res[0].value.?.array.items.int32.?);
    try testing.expectEqual(status.good, res[0].status.?);
    try testing.expect(res[0].server_timestamp != null); // the DataValue keeps its timestamps
    try testing.expect(res[0].source_timestamp != null);
    try testing.expectEqualSlices(i32, &.{14}, res[1].value.?.array.items.int32.?);
    try testing.expectEqualSlices(i32, &.{ 13, 14 }, res[2].value.?.array.items.int32.?);
    try testing.expectEqual(status.bad_index_range_no_data, res[3].status.?);
    try testing.expectEqual(status.bad_index_range_no_data, res[4].status.?);
    for ([_]usize{ 5, 6, 7, 8 }) |i| try testing.expectEqual(status.bad_index_range_invalid, res[i].status.?);
    try testing.expectEqualSlices(i32, &.{ 11, 12, 13, 21, 22, 23 }, res[9].value.?.array.items.int32.?);
    try testing.expectEqualSlices(i32, &.{ 2, 3 }, res[9].value.?.array.dimensions.?);
    try testing.expectEqual(status.bad_index_range_no_data, res[10].status.?);
    try testing.expectEqualStrings("bcd", res[11].value.?.scalar.string.?);
    try testing.expectEqual(status.bad_index_range_no_data, res[12].status.?);
    try testing.expectEqualStrings("be", res[13].value.?.array.items.string.?[0].?);
    try testing.expectEqualStrings("ga", res[13].value.?.array.items.string.?[1].?);
    try testing.expectEqual(status.bad_index_range_no_data, res[14].status.?);
    try testing.expectEqual(status.bad_node_id_unknown, res[15].status.?);
    try testing.expectEqual(status.bad_index_range_invalid, res[16].status.?);
    try testing.expectEqual(@as(usize, 5), res[17].value.?.array.items.int32.?.len);
    try testing.expectEqual(@as(i32, 1), res[18].value.?.array.items.int32.?[0]);
    try testing.expectEqualStrings("a", res[19].value.?.array.items.string.?[0].?);
    try testing.expectEqual(@as(?[]const u8, null), res[19].value.?.array.items.string.?[1]);
    try testing.expectEqualStrings("a", res[19].value.?.array.items.string.?[2].?);
    try testing.expectEqual(status.bad_index_range_no_data, res[20].status.?);
    try testing.expectEqual(status.bad_index_range_no_data, res[21].status.?);
}

fn ghostNode() encoding.NodeId {
    return .{ .numeric = .{ .namespace = 1, .id = 99_999 } };
}

test "NumericRange: Write replaces exactly the selected elements; every refusal leaves the value alone" {
    const gpa = testing.allocator;
    var rig: TestRig = undefined;
    try rig.init(gpa, TestRig.defaultConfig());
    defer rig.deinit();
    try rig.connect();
    const ids = try addRangeVars(&rig);
    const val = services.attribute_id.value;
    const two: encoding.DataValue = .{ .value = .{ .array = .{ .items = .{ .int32 = &.{ -1, -2 } } } } };
    const one: encoding.DataValue = .{ .value = .{ .scalar = .{ .int32 = -9 } } };
    const WV = services.WriteValue;
    const writes = [_]WV{
        .{ .node_id = ids.arr, .attribute_id = val, .index_range = "1:2", .value = two }, // 0 ok
        .{ .node_id = ids.arr, .attribute_id = val, .index_range = "4", .value = one }, // 1 ok, scalar = one element
        .{ .node_id = ids.arr, .attribute_id = val, .index_range = "4:5", .value = two }, // 2 past the end
        .{ .node_id = ids.arr, .attribute_id = val, .index_range = "0:2", .value = two }, // 3 count differs
        .{ .node_id = ids.arr, .attribute_id = val, .index_range = "0", .value = .{ .value = .{ .scalar = .{ .uint32 = 1 } } } }, // 4 type
        .{ .node_id = ids.arr, .attribute_id = val, .index_range = "1:", .value = two }, // 5 syntax
        .{ .node_id = ids.arr, .attribute_id = val, .index_range = "0,0", .value = one }, // 6 dimensions
        .{ .node_id = ids.arr, .attribute_id = val, .index_range = "0", .value = .{} }, // 7 no value
        .{ .node_id = ids.ro, .attribute_id = val, .index_range = "0", .value = one }, // 8 not writable
        .{ .node_id = ids.arr, .attribute_id = services.attribute_id.display_name, .index_range = "0", .value = one }, // 9 non-Value attribute
        .{ .node_id = ghostNode(), .attribute_id = val, .index_range = "0", .value = one }, // 10
        .{ .node_id = ids.grid, .attribute_id = val, .index_range = "1:2,1:2", .value = .{ .value = .{ .array = .{ .items = .{ .int32 = &.{ 1, 2, 3, 4 } } } } } }, // 11
        .{ .node_id = ids.text, .attribute_id = val, .index_range = "1:2", .value = .{ .value = .{ .scalar = .{ .string = "XY" } } } }, // 12
        .{ .node_id = ids.text, .attribute_id = val, .index_range = "1:2", .value = .{ .value = .{ .scalar = .{ .string = "X" } } } }, // 13
        .{ .node_id = ids.names, .attribute_id = val, .index_range = "2", .value = .{ .value = .{ .scalar = .{ .string = "delta" } } } }, // 14
        .{ .node_id = ids.names, .attribute_id = val, .index_range = "2,0", .value = .{ .value = .{ .scalar = .{ .string = "D" } } } }, // 15 partial write of an element
    };
    const w = try writeNodes(&rig, &writes);
    defer services.freeWriteResponse(gpa, w);
    const res = w.results.?;
    try testing.expectEqual(status.good, res[0]);
    try testing.expectEqual(status.good, res[1]);
    try testing.expectEqual(status.bad_index_range_no_data, res[2]);
    try testing.expectEqual(status.bad_index_range_data_mismatch, res[3]);
    try testing.expectEqual(status.bad_type_mismatch, res[4]);
    try testing.expectEqual(status.bad_index_range_invalid, res[5]);
    try testing.expectEqual(status.bad_index_range_no_data, res[6]);
    try testing.expectEqual(status.bad_type_mismatch, res[7]);
    try testing.expectEqual(status.bad_not_writable, res[8]);
    try testing.expectEqual(status.bad_not_writable, res[9]); // not the Value: the range is not used, DisplayName is read-only here
    try testing.expectEqual(status.bad_node_id_unknown, res[10]);
    try testing.expectEqual(status.good, res[11]);
    try testing.expectEqual(status.good, res[12]);
    try testing.expectEqual(status.bad_index_range_data_mismatch, res[13]);
    try testing.expectEqual(status.good, res[14]);
    try testing.expectEqual(status.good, res[15]); // the first byte of one String element

    const reads = [_]services.ReadValueId{
        readValueId(ids.arr, val, null, null),
        readValueId(ids.grid, val, null, null),
        readValueId(ids.text, val, null, null),
        readValueId(ids.names, val, null, null),
    };
    const back = try readNodes(&rig, &reads);
    defer services.freeReadResponse(gpa, back);
    const got = back.results.?;
    try testing.expectEqualSlices(i32, &.{ 10, -1, -2, 13, -9 }, got[0].value.?.array.items.int32.?);
    try testing.expectEqualSlices(i32, &.{ 0, 1, 2, 3, 10, 1, 2, 13, 20, 3, 4, 23 }, got[1].value.?.array.items.int32.?);
    try testing.expectEqualSlices(i32, &.{ 3, 4 }, got[1].value.?.array.dimensions.?);
    try testing.expectEqualStrings("aXYdef", got[2].value.?.scalar.string.?);
    try testing.expectEqualStrings("alpha", got[3].value.?.array.items.string.?[0].?);
    try testing.expectEqualStrings("Delta", got[3].value.?.array.items.string.?[2].?);
}

test "NumericRange: a Range built by the client formats to what the server parses" {
    const gpa = testing.allocator;
    var rig: TestRig = undefined;
    try rig.init(gpa, TestRig.defaultConfig());
    defer rig.deinit();
    try rig.connect();
    const ids = try addRangeVars(&rig);
    var buf: [numeric_range.max_format_len]u8 = undefined;
    const range = try numeric_range.Range.init(&.{ .{ .min = 1, .max = 2 }, .{ .min = 3, .max = 3 } });
    const text = try range.format(&buf);
    const reads = [_]services.ReadValueId{readValueId(ids.grid, services.attribute_id.value, text, null)};
    const r = try readNodes(&rig, &reads);
    defer services.freeReadResponse(gpa, r);
    try testing.expectEqualSlices(i32, &.{ 13, 23 }, r.results.?[0].value.?.array.items.int32.?);
}

test "NumericRange: write precedence (object value, user access, empty value) and what a ranged write stores" {
    const gpa = testing.allocator;
    var rig: TestRig = undefined;
    try rig.init(gpa, TestRig.defaultConfig());
    defer rig.deinit();
    try rig.connect();
    const ids = try addRangeVars(&rig);
    const ns = rig.answer_id.string.namespace;
    const val = services.attribute_id.value;
    const user_ro: encoding.NodeId = .{ .string = .{ .namespace = ns, .id = "r.user_ro" } };
    const bare: encoding.NodeId = .{ .string = .{ .namespace = ns, .id = "r.bare" } };
    try rig.store.addVariable(.{
        .node_id = user_ro,
        .parent_id = rig.device_id,
        .browse_name = .{ .namespace_index = ns, .name = "r.user_ro" },
        .value = .{ .array = .{ .items = .{ .int32 = &.{ 1, 2, 3 } } } },
        .data_type = nodestore.n0(nodestore.id.int32),
        .value_rank = nodestore.value_rank.one_dimension,
        .access_level = nodestore.access_level.read_write,
        .user_access_level = nodestore.access_level.current_read,
    });
    try rig.store.addVariable(.{
        .node_id = bare,
        .parent_id = rig.device_id,
        .browse_name = .{ .namespace_index = ns, .name = "r.bare" },
        .data_type = nodestore.n0(nodestore.id.int32),
        .value_rank = nodestore.value_rank.one_dimension,
        .access_level = nodestore.access_level.read_write,
    });
    // a Variable whose DataValue carries no value at all, with ArrayDimensions
    const raw: encoding.NodeId = .{ .string = .{ .namespace = ns, .id = "r.raw" } };
    try rig.store.addNode(.{
        .node_id = raw,
        .browse_name = .{ .namespace_index = ns, .name = "r.raw" },
        .attributes = .{ .variable = .{
            .data_type = nodestore.n0(nodestore.id.int32),
            .value_rank = nodestore.value_rank.one_dimension,
            .array_dimensions = &.{3},
            .access_level = nodestore.access_level.read_write,
            .user_access_level = nodestore.access_level.read_write,
        } },
    });
    const one: encoding.DataValue = .{ .value = .{ .scalar = .{ .int32 = 9 } } };
    const stamped: encoding.DataValue = .{ .value = .{ .scalar = .{ .int32 = 77 } }, .status = 0x4000_0000 };
    rig.now_ms = 7000;
    const writes = [_]services.WriteValue{
        .{ .node_id = rig.device_id, .attribute_id = val, .index_range = "0", .value = one }, // an Object has no Value
        .{ .node_id = user_ro, .attribute_id = val, .index_range = "0", .value = one },
        .{ .node_id = bare, .attribute_id = val, .index_range = "0", .value = one }, // nothing stored yet
        .{ .node_id = ids.arr, .attribute_id = val, .index_range = "0", .value = stamped },
        .{ .node_id = raw, .attribute_id = val, .index_range = "0", .value = one }, // no value stored at all
    };
    const w = try writeNodes(&rig, &writes);
    defer services.freeWriteResponse(gpa, w);
    try testing.expectEqual(status.bad_attribute_id_invalid, w.results.?[0]);
    try testing.expectEqual(status.bad_user_access_denied, w.results.?[1]);
    try testing.expectEqual(status.bad_index_range_invalid, w.results.?[2]);
    try testing.expectEqual(status.good, w.results.?[3]);
    try testing.expectEqual(status.bad_index_range_invalid, w.results.?[4]);

    // the status the client sent and a server-stamped time ride along
    const reads = [_]services.ReadValueId{
        readValueId(ids.arr, val, null, null),
        readValueId(nodestore.n0(nodestore.id.base_data_variable_type), val, "0", null),
        readValueId(rig.device_id, services.attribute_id.display_name, "0", null),
        readValueId(raw, services.attribute_id.array_dimensions, "0", null), // an array, but not the Value
        readValueId(raw, services.attribute_id.array_dimensions, null, null),
    };
    const r = try readNodes(&rig, &reads);
    defer services.freeReadResponse(gpa, r);
    const dv = r.results.?[0];
    try testing.expectEqual(@as(i32, 77), dv.value.?.array.items.int32.?[0]);
    try testing.expectEqual(@as(encoding.StatusCode, 0x4000_0000), dv.status.?);
    try testing.expect(dv.source_timestamp.? != TestRig.start_time);
    try testing.expectEqual(dv.server_timestamp.?, dv.source_timestamp.?);
    // a VariableType's (absent) value and a non-Value attribute carry no data
    try testing.expectEqual(status.bad_index_range_no_data, r.results.?[1].status.?);
    try testing.expectEqual(status.bad_index_range_no_data, r.results.?[2].status.?);
    try testing.expectEqual(status.bad_index_range_no_data, r.results.?[3].status.?);
    try testing.expectEqual(@as(u32, 3), r.results.?[4].value.?.array.items.uint32.?[0]);
}

test "monitored item: IndexRange selects what is sampled, compared and reported (§7.27)" {
    const gpa = testing.allocator;
    var rig: TestRig = undefined;
    try rig.init(gpa, TestRig.defaultConfig());
    defer rig.deinit();
    try rig.connect();
    const arr_id: encoding.NodeId = .{ .string = .{ .namespace = rig.answer_id.string.namespace, .id = "the.array" } };
    var first_values = [_]i32{ 10, 20, 30, 40, 50 };
    try rig.store.addVariable(.{
        .node_id = arr_id,
        .parent_id = rig.device_id,
        .browse_name = .{ .namespace_index = arr_id.string.namespace, .name = "the.array" },
        .value = .{ .array = .{ .items = .{ .int32 = &first_values } } },
        .data_type = nodestore.n0(nodestore.id.int32),
        .access_level = nodestore.access_level.read_write,
    });
    const created = try newSub(&rig, 100, 3, 30, 0, true);
    defer services.freeCreateSubscriptionResponse(gpa, created);
    const val = services.attribute_id.value;
    var items = [_]services.MonitoredItemCreateRequest{
        mkItem(arr_id, val, 1, .reporting, -1, 10, true),
        mkItem(arr_id, val, 2, .reporting, -1, 10, true),
        mkItem(arr_id, val, 3, .reporting, -1, 10, true),
        mkItem(arr_id, val, 4, .reporting, -1, 10, true),
        mkItem(arr_id, services.attribute_id.browse_name, 5, .reporting, -1, 10, true),
    };
    items[0].item_to_monitor.index_range = "1:2";
    items[1].item_to_monitor.index_range = "";
    items[2].item_to_monitor.index_range = "7";
    items[3].item_to_monitor.index_range = "2:1";
    items[4].item_to_monitor.index_range = "0";
    const r = try callCreateItems(&rig, 1, created.subscription_id, .neither, &items);
    defer services.freeCreateMonitoredItemsResponse(gpa, r);
    // Bad syntax is refused at creation; a range past the array is accepted
    // and reports its Bad status; a range on another attribute likewise.
    try testing.expectEqual(status.good, r.results.?[0].status_code);
    try testing.expectEqual(status.good, r.results.?[1].status_code);
    try testing.expectEqual(status.good, r.results.?[2].status_code);
    try testing.expectEqual(status.bad_index_range_invalid, r.results.?[3].status_code);
    try testing.expectEqual(status.good, r.results.?[4].status_code);
    const sub = mutSub(&rig, 0);
    try testing.expectEqual(@as(usize, 4), sub.monitored_items.items.len);

    const Probe = struct {
        fn ints(item: *const MonitoredItem, at: usize) []const i32 {
            return item.queue.items[at].value.?.array.items.int32.?;
        }
    };
    const narrowed = &sub.monitored_items.items[0];
    const whole = &sub.monitored_items.items[1];
    const past = &sub.monitored_items.items[2];
    const other = &sub.monitored_items.items[3];
    try testing.expectEqualSlices(i32, &[_]i32{ 20, 30 }, Probe.ints(narrowed, 0));
    try testing.expectEqualSlices(i32, &first_values, Probe.ints(whole, 0));
    try testing.expectEqual(status.bad_index_range_no_data, past.queue.items[0].status.?);
    try testing.expectEqual(status.bad_index_range_no_data, other.queue.items[0].status.?);

    // A change outside the range queues nothing for the narrowed item; a
    // change inside queues the narrowed value only.
    var changed_outside = [_]i32{ 11, 20, 30, 40, 51 };
    _ = try rig.store.setValue(arr_id, .{ .array = .{ .items = .{ .int32 = &changed_outside } } }, null);
    try rig.tick(100);
    try testing.expectEqual(@as(usize, 1), narrowed.queue.items.len);
    try testing.expectEqual(@as(usize, 2), whole.queue.items.len);
    var changed_inside = [_]i32{ 11, 21, 30, 40, 51 };
    _ = try rig.store.setValue(arr_id, .{ .array = .{ .items = .{ .int32 = &changed_inside } } }, null);
    try rig.tick(200);
    try testing.expectEqual(@as(usize, 2), narrowed.queue.items.len);
    try testing.expectEqualSlices(i32, &[_]i32{ 21, 30 }, Probe.ints(narrowed, 1));
    // The array shrinks below the range: the item reports the Bad status once
    // (a repeat of the same status is no change), and a value again afterwards.
    var short = [_]i32{1};
    _ = try rig.store.setValue(arr_id, .{ .array = .{ .items = .{ .int32 = &short } } }, null);
    try rig.tick(300);
    try testing.expectEqual(@as(usize, 3), narrowed.queue.items.len);
    try testing.expectEqual(status.bad_index_range_no_data, narrowed.queue.items[2].status.?);
    try rig.tick(400);
    try testing.expectEqual(@as(usize, 3), narrowed.queue.items.len);
    _ = try rig.store.setValue(arr_id, .{ .array = .{ .items = .{ .int32 = &changed_inside } } }, null);
    try rig.tick(500);
    try testing.expectEqual(@as(usize, 4), narrowed.queue.items.len);
    try testing.expectEqualSlices(i32, &[_]i32{ 21, 30 }, Probe.ints(narrowed, 3));
}

fn dcFilter(trigger: u32, db_type: u32, db: f64, body: *[16]u8) encoding.ExtensionObject {
    std.mem.writeInt(u32, body[0..4], trigger, .little);
    std.mem.writeInt(u32, body[4..8], db_type, .little);
    std.mem.writeInt(u64, body[8..16], @bitCast(db), .little);
    return .{ .type_id = services.type_id.data_change_filter, .encoding = .byte_string, .body = body };
}

/// A historian over fixed samples 10, 20, ... 100 at t = 10 .. 100 (ticks).
const test_history = struct {
    var released: u32 = 0;

    fn sample(i: usize) encoding.DataValue {
        return .{
            .value = .{ .scalar = .{ .int32 = @intCast(i * 10) } },
            .status = 0,
            .source_timestamp = @intCast(i * 10),
            .server_timestamp = @intCast(i * 10 + 1),
        };
    }

    fn readRaw(_: ?*anyopaque, arena: std.mem.Allocator, _: encoding.NodeId, q: HistoryRawQuery) std.mem.Allocator.Error!HistoryPage {
        // Oldest first from the continuation (an index in text), within [start, end].
        var from: usize = 1;
        if (q.continuation) |c| from = std.fmt.parseInt(usize, c, 10) catch return .{ .status = services.status.bad_continuation_point_invalid };
        var out: std.ArrayList(encoding.DataValue) = .empty;
        var i = from;
        while (i <= 10) : (i += 1) {
            const t: encoding.DateTime = @intCast(i * 10);
            if (q.start_time != 0 and t < q.start_time) continue;
            if (q.end_time != 0 and t > q.end_time) break;
            if (out.items.len == q.max_values) {
                return .{ .values = out.items, .continuation = try std.fmt.allocPrint(arena, "{d}", .{i}) };
            }
            try out.append(arena, sample(i));
        }
        return .{ .values = out.items };
    }

    fn readAtTime(_: ?*anyopaque, arena: std.mem.Allocator, _: encoding.NodeId, times: []const encoding.DateTime, _: bool) std.mem.Allocator.Error![]const encoding.DataValue {
        const out = try arena.alloc(encoding.DataValue, times.len);
        for (times, out) |t, *o| o.* = if (t >= 10 and t <= 100 and @mod(t, 10) == 0) sample(@intCast(@divExact(t, 10))) else .{ .status = services.status.bad_no_data };
        return out;
    }

    fn release(_: ?*anyopaque, _: []const u8) void {
        released += 1;
    }
};

fn historyCall(rig: *TestRig, details: encoding.ExtensionObject, ttr: services.TimestampsToReturn, release: bool, nodes: []const services.HistoryReadValueId) !services.HistoryReadResponse {
    var h = rig.header(rig.authToken());
    h.request_handle = 1;
    return rig.call(.message, services.type_id.history_read_request, services.HistoryReadRequest, .{
        .request_header = h,
        .history_read_details = details,
        .timestamps_to_return = ttr,
        .release_continuation_points = release,
        .nodes_to_read = nodes,
    }, services.encodeHistoryReadRequest, services.HistoryReadResponse, services.type_id.history_read_response, services.decodeHistoryReadResponse, services.result_fns.history_read);
}

fn historyValues(gpa: std.mem.Allocator, r: services.HistoryReadResult) ![]const encoding.DataValue {
    try testing.expect(services.nodeIdEql(r.history_data.type_id, services.type_id.history_data));
    var rd: std.Io.Reader = .fixed(r.history_data.body);
    var d = encoding.Decoder.init(&rd, gpa);
    return (try services.decodeHistoryData(&d)) orelse &.{};
}

fn freeHistoryValues(gpa: std.mem.Allocator, v: []const encoding.DataValue) void {
    for (v) |dv| encoding.freeDataValue(gpa, dv);
    gpa.free(v);
}

test "HistoryRead: raw and at-time reads through a provider, continuation points, refusals (OPC 10000-4 §5.10.3)" {
    const gpa = testing.allocator;
    var rig: TestRig = undefined;
    var cfg = TestRig.defaultConfig();
    cfg.history = .{ .read_raw = test_history.readRaw, .read_at_time = test_history.readAtTime, .release_continuation = test_history.release };
    cfg.max_history_values_per_node = 4;
    try rig.init(gpa, cfg);
    defer rig.deinit();
    try rig.connect();
    const ns = rig.answer_id.string.namespace;
    const hist_id: encoding.NodeId = .{ .string = .{ .namespace = ns, .id = "hist.var" } };
    try rig.store.addVariable(.{
        .node_id = hist_id,
        .parent_id = rig.device_id,
        .browse_name = .{ .namespace_index = ns, .name = "hist.var" },
        .value = .{ .scalar = .{ .int32 = 0 } },
        .data_type = nodestore.n0(nodestore.id.int32),
        .access_level = nodestore.access_level.current_read | nodestore.access_level.history_read,
    });
    const hv = struct {
        fn id(n: encoding.NodeId, cp: ?[]const u8) services.HistoryReadValueId {
            return .{ .node_id = n, .index_range = null, .data_encoding = .{ .namespace_index = 0, .name = null }, .continuation_point = cp };
        }
    }.id;
    var raw_body: [services.ReadRawModifiedDetails.wire_len]u8 = undefined;
    const rawDetails = struct {
        fn of(buf: *[services.ReadRawModifiedDetails.wire_len]u8, d: services.ReadRawModifiedDetails) encoding.ExtensionObject {
            d.encode(buf);
            return .{ .type_id = services.type_id.read_raw_modified_details, .encoding = .byte_string, .body = buf };
        }
    }.of;

    // 1: [20, 80], no count: 7 samples, cut at the server's 4 with a continuation point.
    {
        const r = try historyCall(&rig, rawDetails(&raw_body, .{ .is_read_modified = false, .start_time = 20, .end_time = 80, .num_values_per_node = 0, .return_bounds = false }), .both, false, &.{ hv(hist_id, null), hv(rig.answer_id, null), hv(rig.device_id, null) });
        defer services.freeHistoryReadResponse(gpa, r);
        const res = r.results.?;
        try testing.expectEqual(status.good, res[0].status_code);
        const first = try historyValues(gpa, res[0]);
        defer freeHistoryValues(gpa, first);
        try testing.expectEqual(@as(usize, 4), first.len);
        try testing.expectEqual(@as(i32, 20), first[0].value.?.scalar.int32);
        try testing.expectEqual(@as(?encoding.DateTime, 20), first[0].source_timestamp);
        try testing.expectEqual(@as(?encoding.DateTime, 21), first[0].server_timestamp);
        try testing.expectEqualStrings("6", res[0].continuation_point.?);
        // The answer variable has no HistoryRead access; a folder is no variable.
        try testing.expectEqual(status.bad_user_access_denied, res[1].status_code);
        try testing.expectEqual(status.bad_history_operation_invalid, res[2].status_code);

        // 2: the continuation point carries on: 60, 70, 80 and no more.
        const r2 = try historyCall(&rig, rawDetails(&raw_body, .{ .is_read_modified = false, .start_time = 20, .end_time = 80, .num_values_per_node = 0, .return_bounds = false }), .source, false, &.{hv(hist_id, res[0].continuation_point)});
        defer services.freeHistoryReadResponse(gpa, r2);
        const rest = try historyValues(gpa, r2.results.?[0]);
        defer freeHistoryValues(gpa, rest);
        try testing.expectEqual(@as(usize, 3), rest.len);
        try testing.expectEqual(@as(i32, 80), rest[2].value.?.scalar.int32);
        try testing.expectEqual(@as(?encoding.DateTime, null), rest[0].server_timestamp); // .source
        try testing.expect(r2.results.?[0].continuation_point == null);
    }
    // 3: a client count below the cap is honoured; a bad continuation point is the node's status.
    {
        const r = try historyCall(&rig, rawDetails(&raw_body, .{ .is_read_modified = false, .start_time = 10, .end_time = 100, .num_values_per_node = 2, .return_bounds = false }), .neither, false, &.{ hv(hist_id, null), hv(hist_id, "zz") });
        defer services.freeHistoryReadResponse(gpa, r);
        const v = try historyValues(gpa, r.results.?[0]);
        defer freeHistoryValues(gpa, v);
        try testing.expectEqual(@as(usize, 2), v.len);
        try testing.expectEqual(@as(?encoding.DateTime, null), v[0].source_timestamp);
        try testing.expectEqual(status.bad_continuation_point_invalid, r.results.?[1].status_code);
    }
    // 4: nothing in the range; the unspecified-bounds rules; modified data.
    {
        const r = try historyCall(&rig, rawDetails(&raw_body, .{ .is_read_modified = false, .start_time = 200, .end_time = 300, .num_values_per_node = 0, .return_bounds = false }), .both, false, &.{hv(hist_id, null)});
        defer services.freeHistoryReadResponse(gpa, r);
        try testing.expectEqual(status.bad_no_data, r.results.?[0].status_code);
        const r2 = try historyCall(&rig, rawDetails(&raw_body, .{ .is_read_modified = false, .start_time = 0, .end_time = 300, .num_values_per_node = 0, .return_bounds = false }), .both, false, &.{hv(hist_id, null)});
        defer services.freeHistoryReadResponse(gpa, r2);
        try testing.expectEqual(status.bad_history_operation_invalid, r2.results.?[0].status_code);
        const r3 = try historyCall(&rig, rawDetails(&raw_body, .{ .is_read_modified = true, .start_time = 10, .end_time = 100, .num_values_per_node = 0, .return_bounds = false }), .both, false, &.{hv(hist_id, null)});
        defer services.freeHistoryReadResponse(gpa, r3);
        try testing.expectEqual(status.bad_history_operation_unsupported, r3.results.?[0].status_code);
    }
    // 5: at time: 30 exists, 35 does not.
    {
        var body: [4 + 16 + 1]u8 = undefined;
        std.mem.writeInt(i32, body[0..4], 2, .little);
        std.mem.writeInt(i64, body[4..12], 30, .little);
        std.mem.writeInt(i64, body[12..20], 35, .little);
        body[20] = 1;
        const r = try historyCall(&rig, .{ .type_id = services.type_id.read_at_time_details, .encoding = .byte_string, .body = &body }, .both, false, &.{hv(hist_id, null)});
        defer services.freeHistoryReadResponse(gpa, r);
        const v = try historyValues(gpa, r.results.?[0]);
        defer freeHistoryValues(gpa, v);
        try testing.expectEqual(@as(usize, 2), v.len);
        try testing.expectEqual(@as(i32, 30), v[0].value.?.scalar.int32);
        try testing.expectEqual(status.bad_no_data, v[1].status.?);
    }
    // 6: releasing a continuation point reaches the provider.
    {
        const before = test_history.released;
        const r = try historyCall(&rig, rawDetails(&raw_body, .{ .is_read_modified = false, .start_time = 10, .end_time = 100, .num_values_per_node = 0, .return_bounds = false }), .both, true, &.{hv(hist_id, "6")});
        defer services.freeHistoryReadResponse(gpa, r);
        try testing.expectEqual(status.good, r.results.?[0].status_code);
        try testing.expectEqual(before + 1, test_history.released);
    }
}

test "HistoryRead without a provider: every node is BadHistoryOperationUnsupported" {
    const gpa = testing.allocator;
    var rig: TestRig = undefined;
    try rig.init(gpa, TestRig.defaultConfig());
    defer rig.deinit();
    try rig.connect();
    var body: [services.ReadRawModifiedDetails.wire_len]u8 = undefined;
    (services.ReadRawModifiedDetails{ .is_read_modified = false, .start_time = 1, .end_time = 2, .num_values_per_node = 0, .return_bounds = false }).encode(&body);
    const r = try historyCall(&rig, .{ .type_id = services.type_id.read_raw_modified_details, .encoding = .byte_string, .body = &body }, .both, false, &.{.{ .node_id = rig.answer_id, .index_range = null, .data_encoding = .{ .namespace_index = 0, .name = null }, .continuation_point = null }});
    defer services.freeHistoryReadResponse(gpa, r);
    try testing.expectEqual(status.bad_history_operation_unsupported, r.results.?[0].status_code);
}

test "DataChangeFilter: percent deadband of the EURange (OPC 10000-8 §6.4.2)" {
    const gpa = testing.allocator;
    var rig: TestRig = undefined;
    try rig.init(gpa, TestRig.defaultConfig());
    defer rig.deinit();
    try rig.connect();
    const ns = rig.answer_id.string.namespace;
    const an_id: encoding.NodeId = .{ .string = .{ .namespace = ns, .id = "db.analog" } };
    const pr_id: encoding.NodeId = .{ .string = .{ .namespace = ns, .id = "db.analog.EURange" } };
    try rig.store.addVariable(.{
        .node_id = an_id,
        .parent_id = rig.device_id,
        .browse_name = .{ .namespace_index = ns, .name = "db.analog" },
        .value = .{ .scalar = .{ .double = 100 } },
        .data_type = nodestore.n0(nodestore.id.double),
        .access_level = nodestore.access_level.read_write,
        .eu_range = .{ .low = 0, .high = 200 },
        .eu_range_node_id = pr_id,
    });
    // The property node is there: HasProperty, a Range extension object.
    const prop = rig.store.readAttribute(pr_id, services.attribute_id.value);
    try testing.expect(prop.value.? == .scalar and prop.value.?.scalar == .extension_object);
    try testing.expectEqual(@as(usize, 16), prop.value.?.scalar.extension_object.body.len);
    try testing.expectEqual(@as(?nodestore.EuRange, .{ .low = 0, .high = 200 }), rig.store.euRange(an_id));
    try testing.expectEqual(@as(?nodestore.EuRange, null), rig.store.euRange(rig.answer_id));

    const created = try newSub(&rig, 100, 3, 30, 0, true);
    defer services.freeCreateSubscriptionResponse(gpa, created);
    const val = services.attribute_id.value;
    var bodies: [4][16]u8 = undefined;
    var items = [_]services.MonitoredItemCreateRequest{
        mkItem(an_id, val, 1, .reporting, -1, 20, true), // [0] 5 % of 200 = 10
        mkItem(an_id, val, 2, .reporting, -1, 20, true), // [1] 100.5 %
        mkItem(an_id, val, 3, .reporting, -1, 20, true), // [2] NaN
        mkItem(an_id, val, 4, .reporting, -1, 20, true), // [3] 0 %: any change
    };
    items[0].requested_parameters.filter = dcFilter(1, 2, 5.0, &bodies[0]);
    items[1].requested_parameters.filter = dcFilter(1, 2, 100.5, &bodies[1]);
    items[2].requested_parameters.filter = dcFilter(1, 2, std.math.nan(f64), &bodies[2]);
    items[3].requested_parameters.filter = dcFilter(1, 2, 0.0, &bodies[3]);
    const r = try callCreateItems(&rig, 1, created.subscription_id, .neither, &items);
    defer services.freeCreateMonitoredItemsResponse(gpa, r);
    const res = r.results.?;
    try testing.expectEqual(status.good, res[0].status_code);
    try testing.expectEqual(status.bad_deadband_filter_invalid, res[1].status_code);
    try testing.expectEqual(status.bad_deadband_filter_invalid, res[2].status_code);
    try testing.expectEqual(status.good, res[3].status_code);
    const sub = mutSub(&rig, 0);
    const pct = &sub.monitored_items.items[0];
    try testing.expectEqual(@as(?f64, 10.0), pct.deadband);
}

test "DataChangeFilter: absolute deadband, trigger, refusals (OPC 10000-4 §7.22.2)" {
    const gpa = testing.allocator;
    var rig: TestRig = undefined;
    try rig.init(gpa, TestRig.defaultConfig());
    defer rig.deinit();
    try rig.connect();
    const arr_id: encoding.NodeId = .{ .string = .{ .namespace = rig.answer_id.string.namespace, .id = "db.array" } };
    var arr0 = [_]f64{ 1.0, 2.0, 3.0 };
    try rig.store.addVariable(.{
        .node_id = arr_id,
        .parent_id = rig.device_id,
        .browse_name = .{ .namespace_index = arr_id.string.namespace, .name = "db.array" },
        .value = .{ .array = .{ .items = .{ .double = &arr0 } } },
        .data_type = nodestore.n0(nodestore.id.double),
        .access_level = nodestore.access_level.read_write,
    });
    const created = try newSub(&rig, 100, 3, 30, 0, true);
    defer services.freeCreateSubscriptionResponse(gpa, created);
    const val = services.attribute_id.value;
    var bodies: [8][16]u8 = undefined;
    var items = [_]services.MonitoredItemCreateRequest{
        mkItem(rig.answer_id, val, 1, .reporting, -1, 20, true), // [0] absolute 5, StatusValue
        mkItem(arr_id, val, 2, .reporting, -1, 20, true), // [1] array, absolute 0.5
        mkItem(rig.answer_id, val, 3, .reporting, -1, 20, true), // [2] percent, no EURange
        mkItem(rig.answer_id, val, 4, .reporting, -1, 20, true), // [3] negative deadband
        mkItem(rig.answer_id, services.attribute_id.browse_name, 5, .reporting, -1, 20, true), // [4] not numeric
        mkItem(rig.answer_id, val, 6, .reporting, -1, 20, true), // [5] trigger 7
        mkItem(rig.answer_id, val, 7, .reporting, -1, 20, true), // [6] wrong body length
        mkItem(rig.answer_id, val, 8, .reporting, -1, 20, true), // [7] Status trigger
    };
    items[0].requested_parameters.filter = dcFilter(1, 1, 5.0, &bodies[0]);
    items[1].requested_parameters.filter = dcFilter(1, 1, 0.5, &bodies[1]);
    items[2].requested_parameters.filter = dcFilter(1, 2, 10.0, &bodies[2]);
    items[3].requested_parameters.filter = dcFilter(1, 1, -1.0, &bodies[3]);
    items[4].requested_parameters.filter = dcFilter(1, 1, 1.0, &bodies[4]);
    items[5].requested_parameters.filter = dcFilter(7, 0, 0, &bodies[5]);
    items[6].requested_parameters.filter = .{ .type_id = services.type_id.data_change_filter, .encoding = .byte_string, .body = "short" };
    items[7].requested_parameters.filter = dcFilter(0, 0, 0, &bodies[7]);
    const r = try callCreateItems(&rig, 1, created.subscription_id, .neither, &items);
    defer services.freeCreateMonitoredItemsResponse(gpa, r);
    const res = r.results.?;
    try testing.expectEqual(status.good, res[0].status_code);
    try testing.expectEqual(status.good, res[1].status_code);
    try testing.expectEqual(status.bad_filter_not_allowed, res[2].status_code);
    try testing.expectEqual(status.bad_deadband_filter_invalid, res[3].status_code);
    try testing.expectEqual(status.bad_filter_not_allowed, res[4].status_code);
    try testing.expectEqual(status.bad_monitored_item_filter_invalid, res[5].status_code);
    try testing.expectEqual(status.bad_monitored_item_filter_invalid, res[6].status_code);
    try testing.expectEqual(status.good, res[7].status_code);
    const sub = mutSub(&rig, 0);
    try testing.expectEqual(@as(usize, 3), sub.monitored_items.items.len);
    const scalar = &sub.monitored_items.items[0];
    const array = &sub.monitored_items.items[1];
    const status_only = &sub.monitored_items.items[2];
    try testing.expectEqual(@as(?f64, 5.0), scalar.deadband);
    try testing.expectEqual(DataChangeTrigger.status, status_only.trigger);

    // The initial value is always reported; then only moves beyond the deadband
    // against the LAST REPORTED value (42): 44 and 47 (diff 5, not more) are not,
    // 48 is, and the next comparison is against 48.
    try expectQueue(scalar, &.{42});
    try writeAnswerValue(&rig, 44);
    try rig.tick(100);
    try writeAnswerValue(&rig, 47);
    try rig.tick(200);
    try expectQueue(scalar, &.{42});
    try writeAnswerValue(&rig, 48);
    try rig.tick(300);
    try expectQueue(scalar, &.{ 42, 48 });
    try writeAnswerValue(&rig, 43);
    try rig.tick(400);
    try expectQueue(scalar, &.{ 42, 48 }); // |43 - 48| = 5
    try writeAnswerValue(&rig, 42);
    try rig.tick(500);
    try expectQueue(scalar, &.{ 42, 48, 42 }); // 6 away from 48
    // The Status trigger reports no value change at all.
    try expectQueue(status_only, &.{42});

    // An array moves when any element does, or its length changes.
    try testing.expectEqual(@as(usize, 1), array.queue.items.len);
    var arr1 = [_]f64{ 1.2, 2.0, 3.0 };
    _ = try rig.store.setValue(arr_id, .{ .array = .{ .items = .{ .double = &arr1 } } }, null);
    try rig.tick(600);
    try testing.expectEqual(@as(usize, 1), array.queue.items.len); // 0.2 <= 0.5
    var arr2 = [_]f64{ 1.2, 2.0, 3.6 };
    _ = try rig.store.setValue(arr_id, .{ .array = .{ .items = .{ .double = &arr2 } } }, null);
    try rig.tick(700);
    try testing.expectEqual(@as(usize, 2), array.queue.items.len); // 3.6 vs the reported 3.0
    var arr3 = [_]f64{ 1.2, 2.0 };
    _ = try rig.store.setValue(arr_id, .{ .array = .{ .items = .{ .double = &arr3 } } }, null);
    try rig.tick(800);
    try testing.expectEqual(@as(usize, 3), array.queue.items.len);

    // deadbandExceeded: mismatched shapes are not comparable; NaN counts as a change.
    try testing.expect(deadbandExceeded(.{ .scalar = .{ .int32 = 1 } }, .{ .scalar = .{ .double = 1 } }, 1) == null);
    try testing.expect(deadbandExceeded(.{ .scalar = .{ .string = "a" } }, .{ .scalar = .{ .string = "b" } }, 1) == null);
    try testing.expectEqual(@as(?bool, true), deadbandExceeded(.{ .scalar = .{ .double = 1 } }, .{ .scalar = .{ .double = std.math.nan(f64) } }, 1));
    try testing.expectEqual(@as(?bool, false), deadbandExceeded(.{ .scalar = .{ .uint64 = 10 } }, .{ .scalar = .{ .uint64 = 15 } }, 5));
    try testing.expectEqual(@as(?bool, true), deadbandExceeded(.{ .scalar = .{ .uint64 = 10 } }, .{ .scalar = .{ .uint64 = 16 } }, 5));
}

// ── no-panic sweep ──────────────────────────────────────────────────────────

const sweep_endpoints: [40]services.EndpointDescription = @splat(noneEndpoint(test_endpoint_url, test_app));

test "sweep: a CreateSession whose answer does not fit the chunk limit leaves no freed session behind" {
    var rig: TestRig = undefined;
    var config = TestRig.defaultConfig();
    config.endpoints = &sweep_endpoints;
    config.limits.send_buffer_size = 8192;
    config.limits.max_chunk_count = 1;
    try rig.init(testing.allocator, config);
    defer rig.deinit();
    try rig.handshake();
    try rig.openChannel();
    try testing.expectError(error.ServiceFault, rig.createSession());
    try testing.expectEqual(status.bad_encoding_limits_exceeded, rig.channel.last_service_result);
    for (rig.srv.sessions.items) |s| try testing.expectEqualStrings("test", s.session_name);
}

test "sweep: an output writer that fails during CreateSubscription leaves no freed subscription behind" {
    var rig: TestRig = undefined;
    try rig.init(testing.allocator, TestRig.defaultConfig());
    defer rig.deinit();
    try rig.connect();
    try rig.channel.sendService(.message, services.type_id.create_subscription_request, services.CreateSubscriptionRequest, .{
        .request_header = rig.header(rig.authToken()),
        .requested_publishing_interval = 100,
        .requested_lifetime_count = 100,
        .requested_max_keep_alive_count = 10,
        .max_notifications_per_publish = 0,
        .publishing_enabled = true,
        .priority = 0,
    }, services.encodeCreateSubscriptionRequest);
    var tiny_buf: [4]u8 = undefined;
    var tiny: std.Io.Writer = .fixed(&tiny_buf);
    try testing.expectError(error.WriteFailed, rig.conn.feed(rig.client_out.written(), &tiny, rig.now_ms));
    for (rig.srv.sessions.items[0].subscriptions.items) |sub| try testing.expectEqual(@as(f64, 100), sub.publishing_interval_ms);
}

test "sweep: a caller clock at the end of its range does not overflow a deadline" {
    var rig: TestRig = undefined;
    try rig.init(testing.allocator, TestRig.defaultConfig());
    defer rig.deinit();
    try rig.connect();
    rig.now_ms = std.math.maxInt(i64) - 1;
    const sub = try createSubscription(&rig, 100, 10);
    const items = try rigCreateMonitoredItemSampling(&rig, sub.subscription_id, rig.answer_id, 1, 100);
    const item_id = items.results.?[0].monitored_item_id;
    services.freeCreateMonitoredItemsResponse(testing.allocator, items);
    const modified = try rig.call(.message, services.type_id.modify_subscription_request, services.ModifySubscriptionRequest, .{
        .request_header = rig.header(rig.authToken()),
        .subscription_id = sub.subscription_id,
        .requested_publishing_interval = 500,
        .requested_lifetime_count = 100,
        .requested_max_keep_alive_count = 10,
        .max_notifications_per_publish = 0,
        .priority = 0,
    }, services.encodeModifySubscriptionRequest, services.ModifySubscriptionResponse, services.type_id.modify_subscription_response, services.decodeModifySubscriptionResponse, services.result_fns.modify_subscription);
    services.freeModifySubscriptionResponse(testing.allocator, modified);
    const changes = [_]services.MonitoredItemModifyRequest{.{
        .monitored_item_id = item_id,
        .requested_parameters = .{ .client_handle = 1, .sampling_interval = 200, .filter = services.no_filter, .queue_size = 1, .discard_oldest = true },
    }};
    const item_answer = try rig.call(.message, services.type_id.modify_monitored_items_request, services.ModifyMonitoredItemsRequest, .{
        .request_header = rig.header(rig.authToken()),
        .subscription_id = sub.subscription_id,
        .timestamps_to_return = .both,
        .items_to_modify = &changes,
    }, services.encodeModifyMonitoredItemsRequest, services.ModifyMonitoredItemsResponse, services.type_id.modify_monitored_items_response, services.decodeModifyMonitoredItemsResponse, modifyMonitoredItemsResult);
    services.freeModifyMonitoredItemsResponse(testing.allocator, item_answer);
    rig.srv.sessions.items[0].subscriptions.items[0].next_publish_ms = std.math.maxInt(i64);
    rig.srv.sessions.items[0].subscriptions.items[0].monitored_items.items[0].next_sample_ms = std.math.maxInt(i64);
    try rig.tick(std.math.maxInt(i64));
    // a clock that jumped from before the epoch to the end of its range
    rig.srv.sessions.items[0].last_activity_ms = -2;
    try rig.tick(std.math.maxInt(i64));
    try testing.expectEqual(@as(usize, 0), rig.srv.sessionCount());
}

test "sweep: publishing, sampling and session bounds a caller configures badly do not trap" {
    var rig: TestRig = undefined;
    var config = TestRig.defaultConfig();
    config.min_publishing_interval_ms = std.math.inf(f64);
    config.max_publishing_interval_ms = 1;
    config.min_sampling_interval_ms = std.math.inf(f64);
    config.max_sampling_interval_ms = 1;
    config.min_session_timeout_ms = 1e9;
    config.max_session_timeout_ms = 1e6;
    try rig.init(testing.allocator, config);
    defer rig.deinit();
    try rig.connect();
    const sub = try createSubscription(&rig, 100, 10);
    // with the lower bound above the upper one, the upper one wins
    try testing.expectEqual(@as(f64, 1), sub.revised_publishing_interval);
    try testing.expectEqual(@as(f64, 1e6), rig.srv.sessions.items[0].timeout_ms);
    const items = try rigCreateMonitoredItemSampling(&rig, sub.subscription_id, rig.answer_id, 1, 100);
    services.freeCreateMonitoredItemsResponse(testing.allocator, items);
    const items2 = try rigCreateMonitoredItemSampling(&rig, sub.subscription_id, rig.answer_id, 2, 0);
    services.freeCreateMonitoredItemsResponse(testing.allocator, items2);
    try rig.tick(10);
}

test "sweep: a NaN or infinite configured interval gives a deadline, not a trap" {
    for ([_]f64{ std.math.nan(f64), std.math.inf(f64), -std.math.inf(f64) }) |bound| {
        var rig: TestRig = undefined;
        var config = TestRig.defaultConfig();
        config.min_publishing_interval_ms = bound;
        config.max_publishing_interval_ms = std.math.inf(f64);
        try rig.init(testing.allocator, config);
        defer rig.deinit();
        try rig.connect();
        // 0 asks for the configured minimum
        const sub = try createSubscription(&rig, 0, 10);
        try testing.expect(sub.subscription_id != 0);
        const next = rig.srv.sessions.items[0].subscriptions.items[0].next_publish_ms;
        try testing.expect(next >= rig.now_ms);
    }
}

test "sweep: allocation failures while browsing into a continuation point free nothing twice" {
    var fail_index: usize = 0;
    while (fail_index < 40) : (fail_index += 1) {
        var rig: TestRig = undefined;
        try rig.init(testing.allocator, TestRig.defaultConfig());
        defer rig.deinit();
        try rig.connect();
        // A string NodeId, used both as the node and as the reference type, so
        // the continuation point owns two heap copies.
        const folder: encoding.NodeId = .{ .string = .{ .namespace = 1, .id = "sweep" } };
        try rig.store.addFolder(.{ .node_id = folder, .parent_id = nodestore.n0(nodestore.id.objects_folder), .browse_name = .{ .namespace_index = 1, .name = "sweep" } });
        for (0..2) |_| try rig.store.addReference(folder, folder, nodestore.n0(nodestore.id.objects_folder));
        const nodes = [_]services.BrowseDescription{.{
            .node_id = folder,
            .browse_direction = .forward,
            .reference_type_id = folder,
            .include_subtypes = false,
            .node_class_mask = 0,
            .result_mask = nodestore.result_mask.all,
        }};
        try rig.channel.sendService(.message, services.type_id.browse_request, services.BrowseRequest, .{
            .request_header = rig.header(rig.authToken()),
            .view = .{ .view_id = services.null_node_id, .timestamp = 0, .view_version = 0 },
            .requested_max_references_per_node = 1,
            .nodes_to_browse = &nodes,
        }, services.encodeBrowseRequest);
        var failing = std.testing.FailingAllocator.init(testing.allocator, .{ .fail_index = fail_index });
        rig.srv.allocator = failing.allocator();
        defer rig.srv.allocator = testing.allocator;
        rig.conn.feed(rig.client_out.written(), &rig.server_out.writer, rig.now_ms) catch {};
    }
}

test "sweep: the server's sequence number wraps where a receiver accepts it" {
    var rig: TestRig = undefined;
    try rig.init(testing.allocator, TestRig.defaultConfig());
    defer rig.deinit();
    var prev: u32 = std.math.maxInt(u32) - 1027;
    rig.conn.send_sequence_number = prev;
    for (0..8) |_| {
        const next = rig.conn.nextSequenceNumber();
        try testing.expect(sequenceFollows(prev, next));
        prev = next;
    }
    try testing.expect(prev < 8);
}

test "sweep: secureEndpointFor with a policy or mode that secures nothing offers nothing" {
    const a = secureEndpointFor(.none, test_endpoint_url, test_app, .sign, "cert", 1);
    const b = secureEndpointFor(.basic256sha256, test_endpoint_url, test_app, .none, "cert", 1);
    try testing.expectEqual(services.MessageSecurityMode.invalid, a.security_mode);
    try testing.expectEqual(services.MessageSecurityMode.invalid, b.security_mode);
}
