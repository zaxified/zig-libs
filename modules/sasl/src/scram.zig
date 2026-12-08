// SPDX-License-Identifier: MIT

//! SCRAM (RFC 5802) with SHA-1, SHA-256 (RFC 7677) and SHA-512, with and
//! without channel binding (the -PLUS mechanisms): the client, the server, and
//! the stored credentials (RFC 5803's text form). No allocation and no I/O:
//! the caller supplies the nonces and moves the messages, raw (a protocol that
//! base64-encodes SASL messages does that itself).
//!
//!     var c = try Client.init(.{ .hash = .sha256, .user = "user", .nonce = nonce });
//!     send(try c.clientFirst(&buf));
//!     send(try c.clientFinal(server_first, prepared_password, .{}, &buf));
//!     try c.verifyServerFinal(server_final);   // BEFORE trusting the outcome
//!
//!     var s = try Server.init(.{ .hash = .sha256, .nonce = server_nonce });
//!     const who = try s.readClientFirst(client_first);
//!     send(try s.serverFirst(&credentials_of(who.user), &buf));
//!     const out = try s.serverFinal(client_final, &buf);
//!     send(out.message); // v=… when out.authenticated, e=… otherwise
//!
//! A peer is not trusted. The client: the server's nonce must start with ours
//! (RFC 5802 lets it add nothing), the salt must decode, the iteration count must lie within
//! `Limits` (a hostile server could otherwise ask for any amount of PBKDF2
//! work), a mandatory extension (`m=`) is refused, the server signature is
//! compared in constant time. The server: the channel-binding flag must agree
//! with the mechanism and with what this server offers (a `y` from a client
//! when the server offered -PLUS is a downgrade), the binding data and the
//! nonce must be the ones of this exchange, the proof is checked in constant
//! time, and an unknown user is answered exactly like a wrong password when
//! the caller looks it up with `StoredCredentials.fake`.
//!
//! Secrets (the salted password, the keys, the proof) are wiped when they are
//! no longer needed, and the key derivation runs one frame down under a
//! dead-stack burn (`burn.zig`). The password must already be prepared
//! (`saslprep.prepare`): RFC 5802's Normalize() is the caller's choice of
//! profile, because the field differs there (PostgreSQL's is lenient).

const std = @import("std");
const x509 = @import("x509");
const b64ct = @import("b64ct").standard;
const burn = @import("burn.zig");

const b64 = std.base64.standard;
const sha2 = std.crypto.hash.sha2;
const Sha1 = std.crypto.hash.Sha1;

/// Bytes zeroed below a key derivation: PBKDF2-HMAC and the key HMACs (the
/// SHA-512 frames are the largest). Checked by `stackprobe_test.zig`.
const derive_burn = 16 * 1024;

pub const Hash = enum {
    sha1,
    sha256,
    sha512,

    pub fn digestLength(h: Hash) usize {
        return switch (h) {
            .sha1 => Sha1.digest_length,
            .sha256 => sha2.Sha256.digest_length,
            .sha512 => sha2.Sha512.digest_length,
        };
    }

    /// The mechanism name: `SCRAM-SHA-256`, or `SCRAM-SHA-256-PLUS` with `plus`.
    pub fn mechanism(h: Hash, plus: bool) []const u8 {
        return switch (h) {
            .sha1 => if (plus) "SCRAM-SHA-1-PLUS" else "SCRAM-SHA-1",
            .sha256 => if (plus) "SCRAM-SHA-256-PLUS" else "SCRAM-SHA-256",
            .sha512 => if (plus) "SCRAM-SHA-512-PLUS" else "SCRAM-SHA-512",
        };
    }

    fn Types(comptime h: Hash) type {
        return switch (h) {
            .sha1 => struct {
                pub const H = Sha1;
                pub const Mac = std.crypto.auth.hmac.HmacSha1;
            },
            .sha256 => struct {
                pub const H = sha2.Sha256;
                pub const Mac = std.crypto.auth.hmac.sha2.HmacSha256;
            },
            .sha512 => struct {
                pub const H = sha2.Sha512;
                pub const Mac = std.crypto.auth.hmac.sha2.HmacSha512;
            },
        };
    }
};

/// The longest digest (SHA-512).
pub const max_key_len = 64;
/// A key of the exchange's hash: the first `Hash.digestLength` bytes are used.
const Key = [max_key_len]u8;

/// A channel-binding type (RFC 5056 names; the caller computes the data).
pub const CbType = enum {
    /// RFC 5929 §4: a hash of the server's certificate (`tlsServerEndPoint`).
    /// What PostgreSQL binds to.
    tls_server_end_point,
    /// RFC 9266: the TLS exporter with `tls_exporter_label`, no context,
    /// `tls_exporter_len` bytes. The one to use over TLS 1.3.
    tls_exporter,
    /// RFC 5929 §3: the first Finished message of the latest handshake
    /// (TLS 1.2 and earlier only; RFC 9266 retires it for TLS 1.3).
    tls_unique,

    pub fn name(t: CbType) []const u8 {
        return switch (t) {
            .tls_server_end_point => "tls-server-end-point",
            .tls_exporter => "tls-exporter",
            .tls_unique => "tls-unique",
        };
    }

    pub fn fromName(s: []const u8) ?CbType {
        inline for (@typeInfo(CbType).@"enum".field_names) |f| {
            const t = @field(CbType, f);
            if (std.mem.eql(u8, s, t.name())) return t;
        }
        return null;
    }
};

pub const tls_exporter_label = "EXPORTER-Channel-Binding";
pub const tls_exporter_len = 32;

/// The longest channel-binding data accepted (a SHA-512 certificate hash).
pub const max_cb_data_len = 64;

/// The binding data of a TLS channel: its type and bytes.
pub const ChannelBinding = struct {
    type: CbType,
    data: []const u8,
};

/// What the client's GS2 header says about channel binding (RFC 5802 §7,
/// `gs2-cbind-flag`).
pub const Binding = union(enum) {
    /// `n`: the client does not bind (no TLS, or binding switched off).
    none,
    /// `y`: the client could bind, but the server offered no -PLUS mechanism
    /// (a downgrade a -PLUS-offering server then detects).
    client_supports,
    /// `p=<type>`: bound to this channel; the mechanism is the -PLUS one.
    /// Empty data is refused: "no data" never reads as "no binding".
    bound: ChannelBinding,
};

pub const Error = error{
    /// The peer's message does not have the shape RFC 5802 requires.
    MalformedMessage,
    /// A mandatory extension (`m=`) this implementation does not know.
    ExtensionsNotSupported,
    /// Client: the server's nonce does not start with the client's (RFC 5802
    /// §7 `nonce = "r=" c-nonce [s-nonce]`: the server's part may be empty,
    /// as xdg-go/scram and libpq accept). Server: the client-final's nonce
    /// is not this exchange's.
    NonceMismatch,
    /// The server's iteration count lies outside `Limits`.
    IterationCountRefused,
    /// The server answered with an error attribute (`e=`); `Client.serverError`
    /// has its value.
    ServerRejected,
    /// The server's signature is not the one the password implies: the server
    /// does not know the password (or a man in the middle answered).
    ServerSignatureMismatch,
    /// Server: the channel-binding flag does not agree with the mechanism.
    ChannelBindingMismatch,
    /// Server: the client asked for a binding type this channel cannot give.
    UnsupportedChannelBindingType,
    /// Server: the client sent `y` although this server offered -PLUS.
    ChannelBindingDowngrade,
    /// A call out of order, or after a failed step.
    InvalidState,
    /// An argument the caller gave is out of range: a nonce with a character
    /// RFC 5802 does not allow, a user name or authzid over the fixed
    /// buffers, empty or oversized binding data.
    InvalidArgument,
    /// `out` too small for the message. From `clientFinal`, `serverFirst`
    /// and `serverFinal` the exchange is then over (a retry is
    /// `InvalidState`); `clientFirst` can be retried. An `out` of
    /// `max_message_len` bytes always fits.
    NoSpaceLeft,
};

pub const Limits = struct {
    /// The smallest PBKDF2 iteration count accepted (RFC 7677 §4 asks for at
    /// least 4096). PostgreSQL's libpq accepts any positive count.
    min_iterations: u32 = 4096,
    /// The largest count accepted. Capped because the server chooses it and
    /// the client pays for it.
    max_iterations: u32 = 1_000_000,
    /// Optional extension attributes after the defined ones: RFC 5802 lets a
    /// client ignore them; libpq refuses them ("garbage at end of
    /// server-first-message").
    extensions: enum { ignore, refuse } = .ignore,
};

const max_nonce_len = 128;
const max_bare_len = 1024;
const max_gs2_len = 512;
/// The longest message either side writes or takes (chosen by us).
pub const max_message_len = 4096;
/// The longest salt accepted (decoded).
pub const max_salt_len = 256;

/// The values RFC 5802 §7 defines for `e=`.
pub const ServerError = enum {
    invalid_encoding,
    extensions_not_supported,
    invalid_proof,
    channel_bindings_dont_match,
    server_does_support_channel_binding,
    channel_binding_not_supported,
    unsupported_channel_binding_type,
    unknown_user,
    invalid_username_encoding,
    no_resources,
    other_error,

    pub fn text(e: ServerError) []const u8 {
        return switch (e) {
            .invalid_encoding => "invalid-encoding",
            .extensions_not_supported => "extensions-not-supported",
            .invalid_proof => "invalid-proof",
            .channel_bindings_dont_match => "channel-bindings-dont-match",
            .server_does_support_channel_binding => "server-does-support-channel-binding",
            .channel_binding_not_supported => "channel-binding-not-supported",
            .unsupported_channel_binding_type => "unsupported-channel-binding-type",
            .unknown_user => "unknown-user",
            .invalid_username_encoding => "invalid-username-encoding",
            .no_resources => "no-resources",
            .other_error => "other-error",
        };
    }

    /// The value for one of this module's server-side errors, for a protocol
    /// that answers a failed client message with `e=` (RFC 5802 lets a server
    /// say `other-error` instead, to disclose less).
    pub fn of(err: Error) ServerError {
        return switch (err) {
            error.ExtensionsNotSupported => .extensions_not_supported,
            error.ChannelBindingMismatch => .channel_bindings_dont_match,
            error.UnsupportedChannelBindingType => .unsupported_channel_binding_type,
            error.ChannelBindingDowngrade => .server_does_support_channel_binding,
            error.MalformedMessage => .invalid_encoding,
            else => .other_error,
        };
    }
};

// ── client ──────────────────────────────────────────────────────────────────

pub const ClientOptions = struct {
    hash: Hash = .sha256,
    /// The user name, prepared (`saslprep.prepare(.query)`) if the protocol
    /// wants it; escaped here as RFC 5802 requires (`=` → `=3D`, `,` → `=2C`).
    /// PostgreSQL sends an empty one.
    user: []const u8 = "",
    /// The authorization identity, empty for none (escaped like `user`).
    authzid: []const u8 = "",
    /// The client nonce: printable ASCII without `,` (RFC 5802 §5.1), at most
    /// 128 characters. `nonceFromRandom` makes one.
    nonce: []const u8,
    binding: Binding = .none,
};

pub const Client = struct {
    hash: Hash,
    bare_buf: [max_bare_len]u8 = undefined,
    bare_len: usize = 0,
    nonce_len: usize = 0,
    /// The GS2 header, then the channel-binding data: `c=` is their base64.
    cbind_buf: [max_gs2_len + max_cb_data_len]u8 = undefined,
    gs2_len: usize = 0,
    cbind_len: usize = 0,
    server_signature: Key = undefined,
    extensions: @FieldType(Limits, "extensions") = .ignore,
    server_error_buf: [64]u8 = undefined,
    server_error_len: usize = 0,
    state: enum { first_sent, final_sent, verified, failed } = .first_sent,

    pub fn init(opts: ClientOptions) Error!Client {
        if (opts.nonce.len == 0 or opts.nonce.len > max_nonce_len) return error.InvalidArgument;
        for (opts.nonce) |ch| if (!printable(ch)) return error.InvalidArgument;
        var c: Client = .{ .hash = opts.hash };
        var w: std.Io.Writer = .fixed(&c.bare_buf);
        w.writeAll("n=") catch return error.InvalidArgument;
        writeSaslname(&w, opts.user) catch return error.InvalidArgument;
        w.writeAll(",r=") catch return error.InvalidArgument;
        w.writeAll(opts.nonce) catch return error.InvalidArgument;
        c.bare_len = w.buffered().len;
        c.nonce_len = opts.nonce.len;

        var g: std.Io.Writer = .fixed(&c.cbind_buf);
        const data: []const u8 = switch (opts.binding) {
            .none => blk: {
                g.writeAll("n,") catch unreachable;
                break :blk "";
            },
            .client_supports => blk: {
                g.writeAll("y,") catch unreachable;
                break :blk "";
            },
            .bound => |b| blk: {
                if (b.data.len == 0 or b.data.len > max_cb_data_len) return error.InvalidArgument;
                g.print("p={s},", .{b.type.name()}) catch unreachable;
                break :blk b.data;
            },
        };
        if (opts.authzid.len != 0) {
            g.writeAll("a=") catch return error.InvalidArgument;
            writeSaslname(&g, opts.authzid) catch return error.InvalidArgument;
        }
        g.writeAll(",") catch return error.InvalidArgument;
        c.gs2_len = g.buffered().len;
        if (c.gs2_len > max_gs2_len) return error.InvalidArgument;
        @memcpy(c.cbind_buf[c.gs2_len..][0..data.len], data);
        c.cbind_len = c.gs2_len + data.len;
        return c;
    }

    /// The mechanism name this exchange uses.
    pub fn mechanism(c: *const Client) []const u8 {
        return c.hash.mechanism(c.channelBound());
    }

    /// Whether this exchange binds to the channel (a -PLUS mechanism).
    pub fn channelBound(c: *const Client) bool {
        return c.cbind_buf[0] == 'p';
    }

    /// The client-first-message without its GS2 header (`n=…,r=…`).
    pub fn clientFirstBare(c: *const Client) []const u8 {
        return c.bare_buf[0..c.bare_len];
    }

    /// The whole client-first-message, written into `out`.
    pub fn clientFirst(c: *const Client, out: []u8) Error![]const u8 {
        const total = c.gs2_len + c.bare_len;
        if (out.len < total) return error.NoSpaceLeft;
        @memcpy(out[0..c.gs2_len], c.cbind_buf[0..c.gs2_len]);
        @memcpy(out[c.gs2_len..total], c.clientFirstBare());
        return out[0..total];
    }

    fn clientNonce(c: *const Client) []const u8 {
        return c.bare_buf[c.bare_len - c.nonce_len .. c.bare_len];
    }

    /// Takes the server-first-message, derives the keys from the prepared
    /// `password` and writes the client-final-message (with its proof) into
    /// `out`. Everything the server sent is checked before any key work.
    pub fn clientFinal(c: *Client, server_first: []const u8, password: []const u8, limits: Limits, out: []u8) Error![]const u8 {
        return c.clientFinalWith(server_first, .{ .password = password }, limits, out);
    }

    /// What `clientFinalWith` proves knowledge of the password with.
    pub const Credential = struct {
        /// The prepared password: needed for every key not given below.
        password: ?[]const u8 = null,
        /// SCRAM pass-through (PostgreSQL 18's `scram_client_key` /
        /// `scram_server_key`, what `postgres_fdw` forwards): the ClientKey
        /// and ServerKey of the stored password, one digest long each. A
        /// given key replaces its derivation; with both, no PBKDF2 runs and
        /// no password is needed (the server's salt and count are still
        /// checked, then unused).
        client_key: ?[]const u8 = null,
        server_key: ?[]const u8 = null,
    };

    /// `clientFinal` with the keys, or some of them, given instead of
    /// derived. `error.InvalidArgument`: a key not one digest long, or no
    /// password for a key that is not given (a ClientKey alone cannot check
    /// the server, so it is refused here rather than at the signature).
    pub fn clientFinalWith(c: *Client, server_first: []const u8, cred: Credential, limits: Limits, out: []u8) Error![]const u8 {
        if (c.state != .first_sent) return error.InvalidState;
        const dlen = c.hash.digestLength();
        if (cred.client_key) |k| if (k.len != dlen) return error.InvalidArgument;
        if (cred.server_key) |k| if (k.len != dlen) return error.InvalidArgument;
        if ((cred.client_key == null or cred.server_key == null) and cred.password == null) return error.InvalidArgument;
        c.state = .failed; // until this succeeds
        if (server_first.len > max_message_len) return error.MalformedMessage;

        // [m=…,] r=<nonce>,s=<salt>,i=<count>[,extensions] (RFC 5802 §7).
        var it = std.mem.splitScalar(u8, server_first, ',');
        const first = it.next() orelse return error.MalformedMessage;
        if (std.mem.startsWith(u8, first, "m=")) return error.ExtensionsNotSupported;
        const nonce = try attr(first, 'r');
        const salt_b64 = try attr(it.next() orelse return error.MalformedMessage, 's');
        const iter_str = try attr(it.next() orelse return error.MalformedMessage, 'i');
        try checkExtensions(&it, limits.extensions);

        const ours = c.clientNonce();
        if (!std.mem.startsWith(u8, nonce, ours)) return error.NonceMismatch;
        for (nonce) |ch| if (!printable(ch)) return error.MalformedMessage;

        var salt_buf: [max_salt_len]u8 = undefined;
        const salt = decodeB64(&salt_buf, salt_b64) orelse return error.MalformedMessage;
        if (salt.len == 0) return error.MalformedMessage;

        const iterations = try parseIterations(iter_str);
        if (iterations < @max(limits.min_iterations, 1) or iterations > limits.max_iterations) return error.IterationCountRefused;

        // The client-final-message without its proof.
        var w: std.Io.Writer = .fixed(out);
        var cbind_b64: [b64.Encoder.calcSize(max_gs2_len + max_cb_data_len)]u8 = undefined;
        w.writeAll("c=") catch return error.NoSpaceLeft;
        w.writeAll(b64.Encoder.encode(&cbind_b64, c.cbind_buf[0..c.cbind_len])) catch return error.NoSpaceLeft;
        w.writeAll(",r=") catch return error.NoSpaceLeft;
        w.writeAll(nonce) catch return error.NoSpaceLeft;
        const without_proof = w.buffered();

        var proof: Key = undefined;
        defer std.crypto.secureZero(u8, &proof);
        burn.run(derive_burn, void, clientKeys, .{ c, cred, salt, iterations, server_first, without_proof, &proof });

        const n = c.hash.digestLength();
        var proof_b64: [b64.Encoder.calcSize(max_key_len)]u8 = undefined;
        w.writeAll(",p=") catch return error.NoSpaceLeft;
        // The proof goes on the wire; b64ct still encodes it without a
        // secret-indexed table.
        w.writeAll(b64ct.encode(&proof_b64, proof[0..n])) catch return error.NoSpaceLeft;

        c.extensions = limits.extensions;
        c.state = .final_sent;
        return w.buffered();
    }

    fn clientKeys(c: *Client, cred: Credential, salt: []const u8, iterations: u32, server_first: []const u8, without_proof: []const u8, proof: *Key) void {
        switch (c.hash) {
            inline else => |h| {
                const T = Hash.Types(h);
                const n = T.H.digest_length;
                var keys: Keys = undefined;
                defer keys.wipe();
                // The password only for a key not given (checked by the caller).
                if (cred.client_key == null or cred.server_key == null) deriveKeys(h, cred.password.?, salt, iterations, &keys);
                if (cred.client_key) |k| {
                    @memcpy(keys.client[0..n], k);
                    T.H.hash(keys.client[0..n], keys.stored[0..n], .{});
                }
                if (cred.server_key) |k| @memcpy(keys.server[0..n], k);
                // AuthMessage = client-first-bare "," server-first "," client-final-without-proof
                var client_signature: [n]u8 = undefined;
                defer std.crypto.secureZero(u8, &client_signature);
                authMac(T.Mac, &client_signature, keys.stored[0..n], c.clientFirstBare(), server_first, without_proof);
                authMac(T.Mac, c.server_signature[0..n], keys.server[0..n], c.clientFirstBare(), server_first, without_proof);
                for (proof[0..n], keys.client[0..n], client_signature) |*p, k, s| p.* = k ^ s;
            },
        }
    }

    /// Checks the server-final-message. Until this returns, a protocol's
    /// "authentication succeeded" proves nothing about the server.
    pub fn verifyServerFinal(c: *Client, server_final: []const u8) Error!void {
        if (c.state != .final_sent) return error.InvalidState;
        c.state = .failed;
        if (server_final.len > max_message_len) return error.MalformedMessage;
        var it = std.mem.splitScalar(u8, server_final, ',');
        const head = it.next() orelse return error.MalformedMessage;
        if (std.mem.startsWith(u8, head, "e=")) {
            const v = head[2..];
            c.server_error_len = @min(v.len, c.server_error_buf.len);
            @memcpy(c.server_error_buf[0..c.server_error_len], v[0..c.server_error_len]);
            return error.ServerRejected;
        }
        const v = try attr(head, 'v');
        try checkExtensions(&it, c.extensions);
        const n = c.hash.digestLength();
        var got_buf: [max_key_len + 3]u8 = undefined;
        const got = decodeB64(&got_buf, v) orelse return error.MalformedMessage;
        if (got.len != n) return error.MalformedMessage;
        var same = std.crypto.timing_safe.eql([max_key_len]u8, padKey(got), padKey(c.server_signature[0..n]));
        // The verdict is this call's public answer: declassified for ctgrind
        // before the branch on it (a no-op without `-fvalgrind`).
        std.valgrind.memcheck.makeMemDefined(std.mem.asBytes(&same));
        if (!same) return error.ServerSignatureMismatch;
        c.state = .verified;
    }

    /// The `e=` value of a `ServerRejected` answer (at most 64 bytes of it).
    pub fn serverError(c: *const Client) []const u8 {
        return c.server_error_buf[0..c.server_error_len];
    }

    pub fn verified(c: *const Client) bool {
        return c.state == .verified;
    }

    pub fn deinit(c: *Client) void {
        std.crypto.secureZero(u8, &c.server_signature);
        c.* = undefined;
    }
};

// ── stored credentials ──────────────────────────────────────────────────────

/// What a server keeps for a user (RFC 5802 §3): never the password.
pub const StoredCredentials = struct {
    hash: Hash,
    iterations: u32,
    salt_buf: [max_salt_len]u8 = undefined,
    salt_len: usize,
    stored_key: Key = undefined,
    server_key: Key = undefined,

    pub fn salt(s: *const StoredCredentials) []const u8 {
        return s.salt_buf[0..s.salt_len];
    }

    pub fn storedKey(s: *const StoredCredentials) []const u8 {
        return s.stored_key[0..s.hash.digestLength()];
    }

    pub fn serverKey(s: *const StoredCredentials) []const u8 {
        return s.server_key[0..s.hash.digestLength()];
    }

    /// The credentials for a prepared `password` (`saslprep.prepare(.stored)`).
    /// A salt of 16 random bytes and a count of at least 4096 are usual.
    pub fn derive(hash: Hash, password: []const u8, salt_bytes: []const u8, iterations: u32) Error!StoredCredentials {
        if (iterations == 0 or salt_bytes.len == 0 or salt_bytes.len > max_salt_len) return error.InvalidArgument;
        var s: StoredCredentials = .{ .hash = hash, .iterations = iterations, .salt_len = salt_bytes.len };
        @memcpy(s.salt_buf[0..salt_bytes.len], salt_bytes);
        burn.run(derive_burn, void, deriveStored, .{ &s, password });
        return s;
    }

    fn deriveStored(s: *StoredCredentials, password: []const u8) void {
        switch (s.hash) {
            inline else => |h| {
                var keys: Keys = undefined;
                defer keys.wipe();
                deriveKeys(h, password, s.salt(), s.iterations, &keys);
                s.stored_key = keys.stored;
                s.server_key = keys.server;
            },
        }
    }

    /// Credentials for a user that does not exist, the same every time for
    /// the same name: a server answers such a user's exchange exactly as it
    /// answers a wrong password (`invalid-proof`), so the user list cannot be
    /// probed. `server_secret` is the server's own, constant, secret value.
    pub fn fake(hash: Hash, server_secret: []const u8, user: []const u8, iterations: u32) StoredCredentials {
        var s: StoredCredentials = .{ .hash = hash, .iterations = iterations, .salt_len = 16 };
        burn.run(derive_burn, void, fakeStored, .{ &s, server_secret, user });
        return s;
    }

    fn fakeStored(s: *StoredCredentials, server_secret: []const u8, user: []const u8) void {
        const Mac = std.crypto.auth.hmac.sha2.HmacSha512;
        var out: [Mac.mac_length]u8 = undefined;
        defer std.crypto.secureZero(u8, &out);
        inline for (.{ "salt", "stored", "server" }) |label| {
            var m = Mac.init(server_secret);
            m.update("sasl.scram.fake\x00" ++ label ++ "\x00");
            m.update(user);
            m.final(&out);
            std.crypto.secureZero(u8, std.mem.asBytes(&m));
            if (comptime std.mem.eql(u8, label, "salt")) {
                @memcpy(s.salt_buf[0..16], out[0..16]);
            } else if (comptime std.mem.eql(u8, label, "stored")) {
                s.stored_key = out;
            } else s.server_key = out;
        }
    }

    /// The longest text `format` writes.
    pub const max_text_len = "SCRAM-SHA-512$".len + 10 + 1 + b64.Encoder.calcSize(max_salt_len) + 1 + 2 * b64.Encoder.calcSize(max_key_len) + 1;

    /// RFC 5803's text, as PostgreSQL stores it too:
    /// `SCRAM-SHA-256$<iterations>:<salt>$<StoredKey>:<ServerKey>`, base64.
    pub fn format(s: *const StoredCredentials, out: []u8) Error![]const u8 {
        // The keys leave as text: declassified before base64 indexes by them.
        std.valgrind.memcheck.makeMemDefined(&s.stored_key);
        std.valgrind.memcheck.makeMemDefined(&s.server_key);
        var w: std.Io.Writer = .fixed(out);
        var salt_b64: [b64.Encoder.calcSize(max_salt_len)]u8 = undefined;
        var stored_b64: [b64.Encoder.calcSize(max_key_len)]u8 = undefined;
        var server_b64: [b64.Encoder.calcSize(max_key_len)]u8 = undefined;
        w.print("{s}${d}:{s}${s}:{s}", .{
            s.hash.mechanism(false),
            s.iterations,
            b64.Encoder.encode(&salt_b64, s.salt()),
            b64.Encoder.encode(&stored_b64, s.storedKey()),
            b64.Encoder.encode(&server_b64, s.serverKey()),
        }) catch return error.NoSpaceLeft;
        return w.buffered();
    }

    /// Reads RFC 5803's text (the scheme names the hash; a -PLUS scheme or
    /// any other is refused, as are a count with a leading zero and keys of
    /// another length).
    pub fn parse(text: []const u8) Error!StoredCredentials {
        var parts = std.mem.splitScalar(u8, text, '$');
        const scheme = parts.next() orelse return error.MalformedMessage;
        const info = parts.next() orelse return error.MalformedMessage;
        const value = parts.next() orelse return error.MalformedMessage;
        if (parts.next() != null) return error.MalformedMessage;
        const hash: Hash = for ([_]Hash{ .sha1, .sha256, .sha512 }) |h| {
            if (std.mem.eql(u8, scheme, h.mechanism(false))) break h;
        } else return error.MalformedMessage;
        const colon = std.mem.indexOfScalar(u8, info, ':') orelse return error.MalformedMessage;
        const iterations = parseIterations(info[0..colon]) catch return error.MalformedMessage;
        var s: StoredCredentials = .{ .hash = hash, .iterations = iterations, .salt_len = 0 };
        // A text that fails half-way has had a key decoded already.
        errdefer s.wipe();
        var key: [max_key_len + 3]u8 = undefined;
        defer std.crypto.secureZero(u8, &key);
        const salt_bytes = decodeB64(&s.salt_buf, info[colon + 1 ..]) orelse return error.MalformedMessage;
        if (salt_bytes.len == 0) return error.MalformedMessage;
        s.salt_len = salt_bytes.len;
        const vcolon = std.mem.indexOfScalar(u8, value, ':') orelse return error.MalformedMessage;
        const n = hash.digestLength();
        const stored = decodeB64(&key, value[0..vcolon]) orelse return error.MalformedMessage;
        if (stored.len != n) return error.MalformedMessage;
        @memcpy(s.stored_key[0..n], stored);
        const server = decodeB64(&key, value[vcolon + 1 ..]) orelse return error.MalformedMessage;
        if (server.len != n) return error.MalformedMessage;
        @memcpy(s.server_key[0..n], server);
        return s;
    }

    pub fn wipe(s: *StoredCredentials) void {
        std.crypto.secureZero(u8, &s.stored_key);
        std.crypto.secureZero(u8, &s.server_key);
    }
};

// ── server ──────────────────────────────────────────────────────────────────

pub const ServerOptions = struct {
    hash: Hash = .sha256,
    /// The mechanism the client chose is the -PLUS one.
    plus: bool = false,
    /// The server's part of the nonce (printable ASCII without `,`).
    nonce: []const u8,
    /// This channel's binding data, null without TLS. A -PLUS exchange needs
    /// it, and the client must name its type.
    channel_binding: ?ChannelBinding = null,
    /// Whether this server offered any -PLUS mechanism: then a client saying
    /// `y` ("I could bind, the server cannot") has been downgraded. Needs
    /// `channel_binding` (`Server.init` refuses it without).
    offered_plus: bool = false,
};

/// What the client-first-message says (slices into the `Server`).
pub const ClientIdentity = struct {
    /// The user name, `=2C`/`=3D` decoded. Look the credentials up by it
    /// (prepared as the server stores names); an unknown user gets
    /// `StoredCredentials.fake`.
    user: []const u8,
    /// The authorization identity, empty for none.
    authzid: []const u8,
};

pub const ServerOutcome = struct {
    /// The server-final-message to send: `v=…`, or `e=…` when the client
    /// failed.
    message: []const u8,
    authenticated: bool,
    /// Why not, when not.
    failure: ?ServerError = null,
};

pub const Server = struct {
    opts: ServerOptions,
    /// client-first-bare, then server-first; the user and authzid decoded.
    first_bare_buf: [max_bare_len]u8 = undefined,
    first_bare_len: usize = 0,
    gs2_buf: [max_gs2_len]u8 = undefined,
    gs2_len: usize = 0,
    user_buf: [max_bare_len]u8 = undefined,
    user_len: usize = 0,
    authzid_buf: [max_gs2_len]u8 = undefined,
    authzid_len: usize = 0,
    server_first_buf: [max_bare_len + 512]u8 = undefined,
    server_first_len: usize = 0,
    /// client nonce ++ server nonce.
    nonce_buf: [2 * max_nonce_len]u8 = undefined,
    nonce_len: usize = 0,
    creds: StoredCredentials = undefined,
    state: enum { start, first_read, first_sent, done, failed } = .start,

    pub fn init(opts: ServerOptions) Error!Server {
        if (opts.nonce.len == 0 or opts.nonce.len > max_nonce_len) return error.InvalidArgument;
        for (opts.nonce) |ch| if (!printable(ch)) return error.InvalidArgument;
        if (opts.channel_binding) |cb| if (cb.data.len == 0 or cb.data.len > max_cb_data_len) return error.InvalidArgument;
        // Offering or running -PLUS without this channel's data is a set-up
        // error: the downgrade check below would have nothing to stand on.
        if ((opts.plus or opts.offered_plus) and opts.channel_binding == null) return error.InvalidArgument;
        return .{ .opts = opts };
    }

    /// Reads the client-first-message: its channel-binding flag against the
    /// mechanism and this channel, its user, authzid and nonce.
    pub fn readClientFirst(s: *Server, client_first: []const u8) Error!ClientIdentity {
        if (s.state != .start) return error.InvalidState;
        s.state = .failed;
        if (client_first.len > max_message_len) return error.MalformedMessage;
        // gs2-header = gs2-cbind-flag "," [authzid] ","
        const c1 = std.mem.indexOfScalar(u8, client_first, ',') orelse return error.MalformedMessage;
        const flag = client_first[0..c1];
        const c2 = std.mem.indexOfScalarPos(u8, client_first, c1 + 1, ',') orelse return error.MalformedMessage;
        const authz = client_first[c1 + 1 .. c2];
        const gs2 = client_first[0 .. c2 + 1];
        const bare = client_first[c2 + 1 ..];

        if (std.mem.eql(u8, flag, "n")) {
            if (s.opts.plus) return error.ChannelBindingMismatch;
        } else if (std.mem.eql(u8, flag, "y")) {
            if (s.opts.plus) return error.ChannelBindingMismatch;
            if (s.opts.offered_plus) return error.ChannelBindingDowngrade;
        } else if (std.mem.startsWith(u8, flag, "p=")) {
            if (!s.opts.plus) return error.ChannelBindingMismatch;
            const t = CbType.fromName(flag[2..]) orelse return error.UnsupportedChannelBindingType;
            const cb = s.opts.channel_binding orelse return error.UnsupportedChannelBindingType;
            if (cb.type != t) return error.UnsupportedChannelBindingType;
        } else return error.MalformedMessage;

        if (authz.len != 0) {
            const v = attr(authz, 'a') catch return error.MalformedMessage;
            s.authzid_len = (try decodeSaslname(&s.authzid_buf, v)).len;
        }
        if (gs2.len > s.gs2_buf.len or bare.len > s.first_bare_buf.len) return error.MalformedMessage;

        // client-first-message-bare = [m=…,] n=<user>,r=<nonce>[,extensions]
        var it = std.mem.splitScalar(u8, bare, ',');
        const first = it.next() orelse return error.MalformedMessage;
        if (std.mem.startsWith(u8, first, "m=")) return error.ExtensionsNotSupported;
        const user = try attr(first, 'n');
        const nonce = try attr(it.next() orelse return error.MalformedMessage, 'r');
        try checkExtensions(&it, .ignore);
        if (nonce.len == 0 or nonce.len > max_nonce_len) return error.MalformedMessage;
        for (nonce) |ch| if (!printable(ch)) return error.MalformedMessage;
        s.user_len = (try decodeSaslname(&s.user_buf, user)).len;

        @memcpy(s.gs2_buf[0..gs2.len], gs2);
        s.gs2_len = gs2.len;
        @memcpy(s.first_bare_buf[0..bare.len], bare);
        s.first_bare_len = bare.len;
        @memcpy(s.nonce_buf[0..nonce.len], nonce);
        @memcpy(s.nonce_buf[nonce.len..][0..s.opts.nonce.len], s.opts.nonce);
        s.nonce_len = nonce.len + s.opts.nonce.len;
        s.state = .first_read;
        return .{ .user = s.user_buf[0..s.user_len], .authzid = s.authzid_buf[0..s.authzid_len] };
    }

    /// The server-first-message for the user's credentials (copied; real or
    /// `StoredCredentials.fake`).
    pub fn serverFirst(s: *Server, creds: *const StoredCredentials, out: []u8) Error![]const u8 {
        if (s.state != .first_read) return error.InvalidState;
        if (creds.hash != s.opts.hash) return error.InvalidArgument;
        s.state = .failed;
        // Copied in place: a struct assignment from a pointer that may alias
        // the destination goes through a stack temporary, which left both
        // keys on the dead stack (found by `stackprobe_test.zig`, SHA-512).
        @memcpy(std.mem.asBytes(&s.creds), std.mem.asBytes(creds));
        var w: std.Io.Writer = .fixed(&s.server_first_buf);
        var salt_b64: [b64.Encoder.calcSize(max_salt_len)]u8 = undefined;
        w.print("r={s},s={s},i={d}", .{
            s.nonce_buf[0..s.nonce_len],
            b64.Encoder.encode(&salt_b64, creds.salt()),
            creds.iterations,
        }) catch return error.InvalidArgument;
        s.server_first_len = w.buffered().len;
        if (out.len < s.server_first_len) return error.NoSpaceLeft;
        @memcpy(out[0..s.server_first_len], s.server_first_buf[0..s.server_first_len]);
        s.state = .first_sent;
        return out[0..s.server_first_len];
    }

    /// Checks the client-final-message and writes the server-final-message.
    /// A malformed message is an error; a wrong proof, binding or nonce is an
    /// outcome with `authenticated = false` and its `e=` message.
    pub fn serverFinal(s: *Server, client_final: []const u8, out: []u8) Error!ServerOutcome {
        if (s.state != .first_sent) return error.InvalidState;
        s.state = .failed;
        defer s.creds.wipe();
        if (client_final.len > max_message_len) return error.MalformedMessage;
        // c=<cbind>,r=<nonce>[,extensions],p=<proof>
        const p_at = std.mem.lastIndexOf(u8, client_final, ",p=") orelse return error.MalformedMessage;
        const without_proof = client_final[0..p_at];
        // A value holds no ',', so an earlier ",p=" is a second proof.
        if (std.mem.indexOf(u8, without_proof, ",p=") != null) return error.MalformedMessage;
        const proof_b64 = client_final[p_at + 3 ..];
        var it = std.mem.splitScalar(u8, without_proof, ',');
        const cbind_b64 = try attr(it.next() orelse return error.MalformedMessage, 'c');
        const nonce = try attr(it.next() orelse return error.MalformedMessage, 'r');
        try checkExtensions(&it, .ignore);

        const n = s.opts.hash.digestLength();
        var proof_buf: [max_key_len + 3]u8 = undefined;
        defer std.crypto.secureZero(u8, &proof_buf);
        const proof = decodeB64(&proof_buf, proof_b64) orelse return error.MalformedMessage;
        if (proof.len != n) return error.MalformedMessage;

        // c= must be the GS2 header of client-first and this channel's data.
        var cbind_buf: [max_gs2_len + max_cb_data_len + 3]u8 = undefined;
        const cbind = decodeB64(&cbind_buf, cbind_b64) orelse return error.MalformedMessage;
        const want_data: []const u8 = if (s.gs2_buf[0] == 'p') s.opts.channel_binding.?.data else "";
        const gs2 = s.gs2_buf[0..s.gs2_len];
        const cb_ok = cbind.len == gs2.len + want_data.len and std.mem.eql(u8, cbind[0..gs2.len], gs2) and
            std.mem.eql(u8, cbind[gs2.len..], want_data);
        if (!cb_ok) return s.fail(.channel_bindings_dont_match, out);
        if (!std.mem.eql(u8, nonce, s.nonce_buf[0..s.nonce_len])) return s.fail(.other_error, out);

        var server_signature: Key = undefined;
        defer std.crypto.secureZero(u8, &server_signature);
        var ok = false;
        // StoredKey and ServerKey are password-equivalent to a server: their
        // HMACs run one frame down under the same burn as a derivation.
        burn.run(derive_burn, void, checkProof, .{ s, proof, without_proof, &server_signature, &ok });
        // The verdict is the exchange's public outcome.
        std.valgrind.memcheck.makeMemDefined(std.mem.asBytes(&ok));
        if (!ok) return s.fail(.invalid_proof, out);
        std.valgrind.memcheck.makeMemDefined(&server_signature);
        var w: std.Io.Writer = .fixed(out);
        var sig_b64: [b64.Encoder.calcSize(max_key_len)]u8 = undefined;
        w.print("v={s}", .{b64.Encoder.encode(&sig_b64, server_signature[0..n])}) catch return error.NoSpaceLeft;
        s.state = .done;
        return .{ .message = w.buffered(), .authenticated = true };
    }

    /// The proof against StoredKey, and the server signature.
    fn checkProof(s: *const Server, proof: []const u8, without_proof: []const u8, server_signature: *Key, ok: *bool) void {
        switch (s.opts.hash) {
            inline else => |h| {
                const T = Hash.Types(h);
                const dn = T.H.digest_length;
                var client_signature: [dn]u8 = undefined;
                defer std.crypto.secureZero(u8, &client_signature);
                var client_key: [dn]u8 = undefined;
                defer std.crypto.secureZero(u8, &client_key);
                var stored: [dn]u8 = undefined;
                defer std.crypto.secureZero(u8, &stored);
                const bare = s.first_bare_buf[0..s.first_bare_len];
                const first = s.server_first_buf[0..s.server_first_len];
                authMac(T.Mac, &client_signature, s.creds.stored_key[0..dn], bare, first, without_proof);
                for (&client_key, proof, client_signature) |*k, p, sig| k.* = p ^ sig;
                T.H.hash(&client_key, &stored, .{});
                ok.* = std.crypto.timing_safe.eql([dn]u8, stored, s.creds.stored_key[0..dn].*);
                authMac(T.Mac, server_signature[0..dn], s.creds.server_key[0..dn], bare, first, without_proof);
            },
        }
    }

    fn fail(s: *Server, why: ServerError, out: []u8) Error!ServerOutcome {
        var w: std.Io.Writer = .fixed(out);
        w.print("e={s}", .{why.text()}) catch return error.NoSpaceLeft;
        s.state = .done;
        return .{ .message = w.buffered(), .authenticated = false, .failure = why };
    }

    pub fn deinit(s: *Server) void {
        s.creds.wipe();
        s.* = undefined;
    }
};

// ── channel binding: tls-server-end-point ───────────────────────────────────

pub const EndPointError = error{
    /// Not a certificate's outer structure.
    MalformedCertificate,
    /// A signature algorithm with no hash of its own (Ed25519, Ed448), an
    /// unknown one, or RSASSA-PSS parameters that cannot be read. Nothing can
    /// be bound to such a certificate with this type (use tls-exporter).
    UnsupportedSignatureAlgorithm,
};

/// RFC 5929 §4.1's `tls-server-end-point`: the certificate hashed with the
/// hash of its own signature algorithm, SHA-256 for MD5 and SHA-1 (OpenSSL's
/// X509_get_signature_info, which libpq uses, reads it the same way). For
/// RSASSA-PSS that hash is the parameters' `hashAlgorithm` (RFC 4055 §3.1;
/// SHA-1, so SHA-256, when absent).
pub fn tlsServerEndPoint(cert_der: []const u8, out: *[max_cb_data_len]u8) EndPointError![]const u8 {
    // Certificate ::= SEQUENCE { tbsCertificate, signatureAlgorithm SEQUENCE { OID, ... }, ... }
    const cert = try tlv(cert_der, 0);
    if (cert.tag != 0x30 or cert.end != cert_der.len) return error.MalformedCertificate;
    const tbs = try tlv(cert_der, cert.start);
    const alg = try tlv(cert_der, tbs.end);
    // A signatureValue must follow (a mutation-run finding: a certificate
    // ending after its algorithm was hashed).
    if (alg.tag != 0x30 or alg.end >= cert.end) return error.MalformedCertificate;
    const oid = try tlv(cert_der, alg.start);
    if (oid.tag != 0x06 or oid.end > alg.end) return error.MalformedCertificate;
    const id = cert_der[oid.start..oid.end];
    const rsa = "\x2a\x86\x48\x86\xf7\x0d\x01\x01";
    const ecdsa = "\x2a\x86\x48\xce\x3d\x04";
    // dsa-with-sha224 / -sha256 (2.16.840.1.101.3.4.3.1 / .2, RFC 5758 §3.1).
    const dsa_sha2 = "\x60\x86\x48\x01\x65\x03\x04\x03";
    const EpHash = enum { sha224, sha256, sha384, sha512 };
    const hash: EpHash = if (std.mem.eql(u8, id, rsa ++ "\x04") or std.mem.eql(u8, id, rsa ++ "\x05") or
        std.mem.eql(u8, id, ecdsa ++ "\x01") or std.mem.eql(u8, id, "\x2a\x86\x48\xce\x38\x04\x03"))
        .sha256 // md5/sha1 with RSA, ecdsa-with-SHA1, dsa-with-SHA1
    else if (std.mem.eql(u8, id, rsa ++ "\x0e") or std.mem.eql(u8, id, ecdsa ++ "\x03\x01") or std.mem.eql(u8, id, dsa_sha2 ++ "\x01"))
        .sha224
    else if (std.mem.eql(u8, id, rsa ++ "\x0b") or std.mem.eql(u8, id, ecdsa ++ "\x03\x02") or std.mem.eql(u8, id, dsa_sha2 ++ "\x02"))
        .sha256
    else if (std.mem.eql(u8, id, rsa ++ "\x0c") or std.mem.eql(u8, id, ecdsa ++ "\x03\x03"))
        .sha384
    else if (std.mem.eql(u8, id, rsa ++ "\x0d") or std.mem.eql(u8, id, ecdsa ++ "\x03\x04"))
        .sha512
    else if (std.mem.eql(u8, id, rsa ++ "\x0a")) pss: {
        // RSASSA-PSS: the parameters follow the OID inside the AlgorithmIdentifier.
        const params: ?[]const u8 = if (oid.end < alg.end) cert_der[oid.end..alg.end] else null;
        const p = x509.chain.parsePssParams(params) catch return error.UnsupportedSignatureAlgorithm;
        break :pss switch (p.hash) {
            .sha1, .sha256 => .sha256,
            .sha224 => .sha224,
            .sha384 => .sha384,
            .sha512 => .sha512,
        };
    } else return error.UnsupportedSignatureAlgorithm;
    switch (hash) {
        inline else => |h| {
            const H = switch (h) {
                .sha224 => sha2.Sha224,
                .sha256 => sha2.Sha256,
                .sha384 => sha2.Sha384,
                .sha512 => sha2.Sha512,
            };
            H.hash(cert_der, out[0..H.digest_length], .{});
            return out[0..H.digest_length];
        },
    }
}

/// One DER TLV at `at`: its tag, and where its content starts and ends,
/// every bound checked. `x509.extensions.parseElement` does the header; this
/// keeps the tag as a byte and refuses the indefinite form (`0x80`).
fn tlv(bytes: []const u8, at: usize) EndPointError!struct { tag: u8, start: usize, end: usize } {
    if (at + 2 > bytes.len or at > std.math.maxInt(u32)) return error.MalformedCertificate;
    if (bytes[at + 1] == 0x80) return error.MalformedCertificate;
    const e = x509.extensions.parseElement(bytes, @intCast(at)) catch return error.MalformedCertificate;
    return .{ .tag = @bitCast(e.identifier), .start = e.slice.start, .end = e.slice.end };
}

// ── nonces ──────────────────────────────────────────────────────────────────

/// 18 random bytes, as base64 (24 printable characters without `,`).
pub const nonce_raw_len = 18;
pub const nonce_len = b64.Encoder.calcSize(nonce_raw_len);

/// A nonce from `nonce_raw_len` random bytes the caller drew (from a
/// fail-closed source: `io.randomSecure`).
pub fn nonceFromRandom(raw: *const [nonce_raw_len]u8, out: *[nonce_len]u8) []const u8 {
    return b64.Encoder.encode(out, raw);
}

// ── internals ───────────────────────────────────────────────────────────────

const Keys = struct {
    client: Key,
    stored: Key,
    server: Key,

    fn wipe(k: *Keys) void {
        std.crypto.secureZero(u8, std.mem.asBytes(k));
    }
};

/// SaltedPassword := Hi(password, salt, i); ClientKey, StoredKey, ServerKey.
fn deriveKeys(comptime h: Hash, password: []const u8, salt: []const u8, iterations: u32, keys: *Keys) void {
    const T = Hash.Types(h);
    const n = T.H.digest_length;
    var salted: [n]u8 = undefined;
    defer std.crypto.secureZero(u8, &salted);
    // Only reachable errors: WeakParameters (iterations == 0, refused
    // before) and OutputTooLong (one digest, no).
    std.crypto.pwhash.pbkdf2(&salted, password, salt, iterations, T.Mac) catch unreachable;
    T.Mac.create(keys.client[0..n], "Client Key", &salted);
    T.H.hash(keys.client[0..n], keys.stored[0..n], .{});
    T.Mac.create(keys.server[0..n], "Server Key", &salted);
}

fn authMac(comptime Mac: type, out: *[Mac.mac_length]u8, key: []const u8, bare: []const u8, server_first: []const u8, final_without_proof: []const u8) void {
    var m = Mac.init(key);
    m.update(bare);
    m.update(",");
    m.update(server_first);
    m.update(",");
    m.update(final_without_proof);
    m.final(out);
    // The context holds the key's inner and outer pads.
    std.crypto.secureZero(u8, std.mem.asBytes(&m));
}

fn padKey(k: []const u8) [max_key_len]u8 {
    var out: [max_key_len]u8 = @splat(0);
    @memcpy(out[0..k.len], k);
    return out;
}

/// printable = %x21-2B / %x2D-7E (RFC 5802 §7).
fn printable(ch: u8) bool {
    return ch >= 0x21 and ch <= 0x7e and ch != ',';
}

fn attr(field: []const u8, name: u8) Error![]const u8 {
    if (field.len < 2 or field[0] != name or field[1] != '=') return error.MalformedMessage;
    return field[2..];
}

/// The attributes after the defined ones: each `<letter>=<value>`, ignored or
/// refused.
fn checkExtensions(it: *std.mem.SplitIterator(u8, .scalar), policy: @FieldType(Limits, "extensions")) Error!void {
    while (it.next()) |ext| {
        if (policy == .refuse) return error.MalformedMessage;
        if (ext.len < 3 or !std.ascii.isAlphabetic(ext[0]) or ext[1] != '=') return error.MalformedMessage;
    }
}

/// posit-number = %x31-39 *DIGIT; a count over u32 is refused as too large.
fn parseIterations(s: []const u8) Error!u32 {
    if (s.len == 0 or s[0] < '1' or s[0] > '9') return error.MalformedMessage;
    for (s) |ch| if (ch < '0' or ch > '9') return error.MalformedMessage;
    return std.fmt.parseInt(u32, s, 10) catch error.IterationCountRefused;
}

/// Canonical base64 into `buf`, or null when it is not, or does not fit.
fn decodeB64(buf: []u8, s: []const u8) ?[]u8 {
    const n = b64.Decoder.calcSizeForSlice(s) catch return null;
    if (n > buf.len) return null;
    b64.Decoder.decode(buf[0..n], s) catch return null;
    return buf[0..n];
}

fn writeSaslname(w: *std.Io.Writer, s: []const u8) std.Io.Writer.Error!void {
    for (s) |ch| switch (ch) {
        '=' => try w.writeAll("=3D"),
        ',' => try w.writeAll("=2C"),
        else => try w.writeByte(ch),
    };
}

/// saslname = 1*(value-safe-char / "=2C" / "=3D"): any other `=` is malformed.
fn decodeSaslname(buf: []u8, s: []const u8) Error![]const u8 {
    var n: usize = 0;
    var i: usize = 0;
    while (i < s.len) : (n += 1) {
        if (n == buf.len) return error.MalformedMessage;
        if (s[i] == 0) return error.MalformedMessage;
        if (s[i] == '=') {
            if (i + 3 > s.len) return error.MalformedMessage;
            buf[n] = if (std.mem.eql(u8, s[i..][0..3], "=2C")) ',' else if (std.mem.eql(u8, s[i..][0..3], "=3D")) '=' else return error.MalformedMessage;
            i += 3;
        } else {
            buf[n] = s[i];
            i += 1;
        }
    }
    return buf[0..n];
}

test {
    _ = @import("scram_test.zig");
}
