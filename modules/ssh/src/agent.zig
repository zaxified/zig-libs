// SPDX-License-Identifier: MIT
//! ssh-agent client (draft-miller-ssh-agent §4; Go `x/crypto/ssh/agent`
//! `Client`: `List`, `Sign`/`SignWithFlags`, `Add`, `Remove`, `RemoveAll`,
//! `Lock`, `Unlock`, `Extension`) and the client half of agent forwarding
//! (`relay`, Go `ForwardToAgent`), plus OpenSSH's
//! `session-bind@openssh.com` extension (`PROTOCOL.agent` § 1).
//!
//! The agent's socket is the caller's: `Client` talks over any
//! `std.Io.Reader` / `std.Io.Writer` pair, so a Unix socket from
//! `SSH_AUTH_SOCK`, a forwarded channel or a test buffer all fit. Listing
//! and signing never see a private key; `add` sends one, encoded as
//! OpenSSH's agent does (§4.2.3–§4.2.6).
//!
//! Wire: every message is `uint32 length || byte type || contents`, one
//! request answered by one reply, in order.
//!
//! **Secrets in the caller's writer.** `add`, `lock` and `unlock` write key
//! material or a passphrase through `writer`. Our own buffers are wiped; the
//! writer's buffer is wiped too when the flush drained it (a socket writer),
//! and left as it is otherwise (a fixed in-memory writer keeps what it holds).

const std = @import("std");
const messages = @import("messages.zig");
const userauth = @import("userauth.zig");
const keys = @import("keys.zig");
const transport = @import("transport.zig");
const connection = @import("connection.zig");
const certs = @import("certs.zig");
const mldsa_ed25519 = @import("mldsa_ed25519.zig");
const mldsa_p384 = @import("mldsa_p384.zig");
const burn = @import("burn.zig");
const rsa = @import("rsa");

const Cursor = messages.Cursor;

/// OpenSSH's `AGENT_MAX_LEN` (`authfd.c`): a reply above this is refused
/// before anything is allocated.
pub const max_message_len: u32 = 256 * 1024;

/// draft-miller-ssh-agent §5.1 message numbers used here.
pub const msg = struct {
    pub const failure: u8 = 5;
    pub const success: u8 = 6;
    pub const request_identities: u8 = 11;
    pub const identities_answer: u8 = 12;
    pub const sign_request: u8 = 13;
    pub const sign_response: u8 = 14;
    pub const add_identity: u8 = 17;
    pub const remove_identity: u8 = 18;
    pub const remove_all_identities: u8 = 19;
    pub const lock: u8 = 22;
    pub const unlock: u8 = 23;
    pub const add_id_constrained: u8 = 25;
    pub const extension: u8 = 27;
    pub const extension_failure: u8 = 28;
    pub const extension_response: u8 = 29;
};

/// §5.2 key constraints (`add`).
pub const constrain_lifetime: u8 = 1;
pub const constrain_confirm: u8 = 2;

/// OpenSSH's extension binding an agent connection to an SSH session
/// (`PROTOCOL.agent` § 1).
pub const session_bind_extension = "session-bind@openssh.com";

/// §5.3 signature flags.
pub const flag_rsa_sha2_256: u32 = 2;
pub const flag_rsa_sha2_512: u32 = 4;

pub const Error = std.mem.Allocator.Error || error{
    /// The agent answered SSH_AGENT_FAILURE (no such key, a locked agent,
    /// a refused confirmation).
    AgentFailure,
    /// A reply of the wrong type, malformed, or with bytes left over.
    ProtocolError,
    /// A reply (or a request we were asked to send) longer than
    /// `max_message_len`.
    MessageTooLarge,
    ReadFailed,
    WriteFailed,
    EndOfStream,
};

/// One identity of `Client.list`: the public key (or certificate) blob and
/// the agent's comment for it, both borrowed from the `Identities` buffer.
pub const Identity = struct {
    blob: []const u8,
    comment: []const u8,
};

/// `Client.add`'s options (Go `agent.AddedKey`).
pub const AddOptions = struct {
    /// The comment the agent lists the key under.
    comment: []const u8 = "",
    /// §5.2 `SSH_AGENT_CONSTRAIN_LIFETIME`: the agent forgets the key after
    /// this many seconds. `null` keeps it until removed.
    lifetime_secs: ?u32 = null,
    /// §5.2 `SSH_AGENT_CONSTRAIN_CONFIRM`: the agent asks the user before
    /// each use of the key.
    confirm: bool = false,
    /// An OpenSSH certificate of the key: the agent then holds the
    /// certified identity (`ssh-ed25519-cert-v01@openssh.com` and the like).
    /// It must certify `key` (`error.CertificateMismatch` otherwise).
    certificate: ?[]const u8 = null,
};

pub const AddError = Error || error{
    /// `AddOptions.certificate` does not parse or certifies another key.
    CertificateMismatch,
};

/// Errors of `relay`: the channel's and the upstream agent's.
pub const RelayError = connection.ChannelError || Error;

pub const Identities = struct {
    items: []Identity,
    /// The reply the slices point into.
    raw: []u8,

    pub fn deinit(self: *Identities, gpa: std.mem.Allocator) void {
        gpa.free(self.items);
        gpa.free(self.raw);
        self.* = undefined;
    }
};

pub const Client = struct {
    reader: *std.Io.Reader,
    writer: *std.Io.Writer,

    pub fn init(reader: *std.Io.Reader, writer: *std.Io.Writer) Client {
        return .{ .reader = reader, .writer = writer };
    }

    /// §4.4 SSH_AGENTC_REQUEST_IDENTITIES.
    pub fn list(self: *Client, gpa: std.mem.Allocator) Error!Identities {
        try self.writer.writeInt(u32, 1, .big);
        try self.writer.writeByte(msg.request_identities);
        try self.writer.flush();
        const raw = try self.readReply(gpa);
        errdefer gpa.free(raw);
        try expectType(raw, msg.identities_answer);
        var c = Cursor{ .b = raw[1..] };
        const n = c.uint32() catch return error.ProtocolError;
        // Each identity takes at least 8 bytes (two empty strings), so a
        // count the reply cannot hold is refused before the allocation.
        if (n > (raw.len - 5) / 8) return error.ProtocolError;
        const items = try gpa.alloc(Identity, n);
        errdefer gpa.free(items);
        for (items) |*it| {
            it.blob = c.string() catch return error.ProtocolError;
            it.comment = c.string() catch return error.ProtocolError;
        }
        if (c.i != c.b.len) return error.ProtocolError;
        return .{ .items = items, .raw = raw };
    }

    /// §4.5 SSH_AGENTC_SIGN_REQUEST: the agent signs `data` with the key
    /// whose public blob is `key_blob`. Returns the signature blob
    /// (`string algorithm || string signature`), allocated with `gpa`.
    // secret-api-ok: key_blob is the agent identity's PUBLIC key blob.
    pub fn sign(self: *Client, gpa: std.mem.Allocator, key_blob: []const u8, data: []const u8, flags: u32) Error![]u8 {
        const body_len = 1 + 4 + key_blob.len + 4 + data.len + 4;
        if (body_len > max_message_len) return error.MessageTooLarge;
        try self.writer.writeInt(u32, @intCast(body_len), .big);
        try self.writer.writeByte(msg.sign_request);
        try messages.writeString(self.writer, key_blob);
        try messages.writeString(self.writer, data);
        try self.writer.writeInt(u32, flags, .big);
        try self.writer.flush();
        const raw = try self.readReply(gpa);
        defer gpa.free(raw);
        try expectType(raw, msg.sign_response);
        var c = Cursor{ .b = raw[1..] };
        const sig = c.string() catch return error.ProtocolError;
        if (c.i != c.b.len) return error.ProtocolError;
        return gpa.dupe(u8, sig);
    }

    /// §4.2 SSH_AGENTC_ADD_IDENTITY (or §4.2.6 _ADD_ID_CONSTRAINED when a
    /// constraint is set): hand the agent `key` (Go `Client.Add`). The
    /// request is encoded in a buffer of its own, wiped after the write, and
    /// the encoding runs under a dead-stack burn.
    pub fn add(self: *Client, gpa: std.mem.Allocator, key: *const userauth.AuthKey, opts: AddOptions) AddError!void {
        if (opts.certificate) |cb| try checkCertificate(gpa, key, cb);
        return burn.run(burn.sign_burn, AddError!void, addBody, .{ self, gpa, key, &opts });
    }

    fn addBody(self: *Client, gpa: std.mem.Allocator, key: *const userauth.AuthKey, opts: *const AddOptions) AddError!void {
        // Size first (nothing secret is kept by the counting writer), then
        // one exact allocation: a growing buffer would leave copies of the
        // key in the blocks it frees.
        var count: std.Io.Writer.Discarding = .init(&.{});
        encodeAdd(&count.writer, key, opts) catch unreachable; // a discarding writer cannot fail
        const n: usize = @intCast(count.fullCount());
        if (n > max_message_len) return error.MessageTooLarge;
        const buf = try gpa.alloc(u8, 4 + n);
        defer {
            std.crypto.secureZero(u8, buf);
            gpa.free(buf);
        }
        var w: std.Io.Writer = .fixed(buf);
        w.writeInt(u32, @intCast(n), .big) catch unreachable;
        encodeAdd(&w, key, opts) catch unreachable; // sized above
        try self.sendFrame(buf);
        try self.expectSuccess(gpa);
    }

    /// §4.3 SSH_AGENTC_REMOVE_IDENTITY: forget the key whose public blob is
    /// `key_blob` (Go `Client.Remove`). `AgentFailure` if it holds none.
    // secret-api-ok: key_blob is the PUBLIC key blob.
    pub fn remove(self: *Client, gpa: std.mem.Allocator, key_blob: []const u8) Error!void {
        return self.simple(gpa, msg.remove_identity, &.{key_blob}, false);
    }

    /// §4.3 SSH_AGENTC_REMOVE_ALL_IDENTITIES (Go `Client.RemoveAll`).
    pub fn removeAll(self: *Client, gpa: std.mem.Allocator) Error!void {
        return self.simple(gpa, msg.remove_all_identities, &.{}, false);
    }

    /// §4.6 SSH_AGENTC_LOCK (Go `Client.Lock`): the agent refuses every
    /// operation but `unlock` until unlocked with the same passphrase.
    // secret-api-ok: the passphrase goes into a request buffer wiped after the write; nothing is computed from it here.
    pub fn lock(self: *Client, gpa: std.mem.Allocator, passphrase: []const u8) Error!void {
        return self.simple(gpa, msg.lock, &.{passphrase}, true);
    }

    /// §4.6 SSH_AGENTC_UNLOCK (Go `Client.Unlock`). A wrong passphrase is
    /// `AgentFailure`.
    // secret-api-ok: the passphrase goes into a request buffer wiped after the write; nothing is computed from it here.
    pub fn unlock(self: *Client, gpa: std.mem.Allocator, passphrase: []const u8) Error!void {
        return self.simple(gpa, msg.unlock, &.{passphrase}, true);
    }

    /// §4.7 SSH_AGENTC_EXTENSION (Go `ExtendedAgent.Extension`): `contents`
    /// follow the name as they are. Returns what follows the reply's type
    /// byte (SSH_AGENT_SUCCESS or an extension response), allocated with
    /// `gpa`; an agent without the extension is `AgentFailure`.
    pub fn extension(self: *Client, gpa: std.mem.Allocator, name: []const u8, contents: []const u8) Error![]u8 {
        const raw = try self.request(gpa, msg.extension, &.{ .{ .string = name }, .{ .raw = contents } }, false);
        defer gpa.free(raw);
        if (raw[0] != msg.success and raw[0] != msg.extension_response) {
            try expectType(raw, msg.success);
        }
        return gpa.dupe(u8, raw[1..]);
    }

    /// OpenSSH `session-bind@openssh.com` (`PROTOCOL.agent` § 1): tell the
    /// agent which server this connection to it serves, so it can enforce
    /// per-destination key restrictions (`ssh-add -h`). `bind` comes from
    /// `Transport.sessionBind` (set `Transport.keep_session_bind` before the
    /// handshake); `is_forwarding` is true on an agent connection made for a
    /// forwarded channel (`relay`), false for our own authentication. An
    /// agent that does not know the extension answers `AgentFailure`.
    pub fn sessionBind(self: *Client, gpa: std.mem.Allocator, bind: transport.SessionBind, is_forwarding: bool) Error!void {
        const fwd = [1]u8{@intFromBool(is_forwarding)};
        const raw = try self.request(gpa, msg.extension, &.{
            .{ .string = session_bind_extension },
            .{ .string = bind.host_key },
            .{ .string = bind.session_id },
            .{ .string = bind.signature },
            .{ .raw = &fwd },
        }, false);
        defer gpa.free(raw);
        try expectType(raw, msg.success);
    }

    /// One request passed through as it is: `body` is `byte type ||
    /// contents` (no length), the reply likewise, allocated with `gpa`.
    /// What `relay` uses; also a way to send a message this client has no
    /// method for.
    // secret-api-ok: a pass-through; the request buffer (which may carry a forwarded ADD_IDENTITY) is the caller's and our writer is wiped once drained.
    pub fn roundTrip(self: *Client, gpa: std.mem.Allocator, body: []const u8) Error![]u8 {
        if (body.len == 0) return error.ProtocolError;
        if (body.len > max_message_len) return error.MessageTooLarge;
        var hdr: [4]u8 = undefined;
        std.mem.writeInt(u32, &hdr, @intCast(body.len), .big);
        errdefer wipeAll(self.writer);
        try self.writer.writeAll(&hdr);
        try self.writer.writeAll(body);
        try self.writer.flush();
        wipeDrained(self.writer);
        return self.readReply(gpa);
    }

    const Field = union(enum) { string: []const u8, raw: []const u8 };

    /// `typ` with `fields`, sent as one frame from a buffer of our own
    /// (`secret`: wiped after), and the raw reply.
    fn request(self: *Client, gpa: std.mem.Allocator, typ: u8, fields: []const Field, secret: bool) Error![]u8 {
        var n: usize = 1;
        for (fields) |f| n += switch (f) {
            .string => |b| 4 + b.len,
            .raw => |b| b.len,
        };
        if (n > max_message_len) return error.MessageTooLarge;
        const buf = try gpa.alloc(u8, 4 + n);
        defer {
            if (secret) std.crypto.secureZero(u8, buf);
            gpa.free(buf);
        }
        var w: std.Io.Writer = .fixed(buf);
        w.writeInt(u32, @intCast(n), .big) catch unreachable;
        w.writeByte(typ) catch unreachable;
        for (fields) |f| switch (f) {
            .string => |b| messages.writeString(&w, b) catch unreachable,
            .raw => |b| w.writeAll(b) catch unreachable,
        };
        try self.sendFrame(buf);
        return self.readReply(gpa);
    }

    /// A request answered by SSH_AGENT_SUCCESS: each of `strings` as an SSH
    /// string after the type byte.
    fn simple(self: *Client, gpa: std.mem.Allocator, typ: u8, strings: []const []const u8, secret: bool) Error!void {
        var fields: [1]Field = undefined;
        for (strings, 0..) |b, i| fields[i] = .{ .string = b };
        const raw = try self.request(gpa, typ, fields[0..strings.len], secret);
        defer gpa.free(raw);
        try expectType(raw, msg.success);
    }

    fn sendFrame(self: *Client, frame_bytes: []const u8) Error!void {
        errdefer wipeAll(self.writer);
        try self.writer.writeAll(frame_bytes);
        try self.writer.flush();
        wipeDrained(self.writer);
    }

    fn expectSuccess(self: *Client, gpa: std.mem.Allocator) Error!void {
        const raw = try self.readReply(gpa);
        defer gpa.free(raw);
        try expectType(raw, msg.success);
    }

    /// One reply, its length checked before the allocation.
    fn readReply(self: *Client, gpa: std.mem.Allocator) Error![]u8 {
        const len = try self.reader.takeInt(u32, .big);
        if (len == 0) return error.ProtocolError;
        if (len > max_message_len) return error.MessageTooLarge;
        const raw = try gpa.alloc(u8, len);
        errdefer gpa.free(raw);
        try self.reader.readSliceAll(raw);
        return raw;
    }
};

/// Zero the writer's buffer once a flush has drained it: what it held went
/// out, and may have been a key or a passphrase. A writer that kept its
/// bytes (a fixed in-memory one) is left alone.
fn wipeDrained(w: *std.Io.Writer) void {
    if (w.end == 0) std.crypto.secureZero(u8, w.buffer);
}

/// A write or flush that failed half way leaves the request in the
/// writer's buffer; the connection is dead then, so all of it is wiped.
fn wipeAll(w: *std.Io.Writer) void {
    std.crypto.secureZero(u8, w.buffer);
    w.end = 0;
}

/// `certificate` must parse and certify `key` (as `userauth.KeySigner`).
fn checkCertificate(gpa: std.mem.Allocator, key: *const userauth.AuthKey, certificate: []const u8) AddError!void {
    const blob = try key.publicBlob(gpa);
    defer gpa.free(blob);
    var cert: certs.Certificate = undefined;
    cert.parse(certificate) catch return error.CertificateMismatch;
    if (!std.mem.eql(u8, cert.key().blob, blob)) return error.CertificateMismatch;
}

/// The ADD_IDENTITY / ADD_ID_CONSTRAINED body: type byte, the key in
/// OpenSSH's agent encoding, comment, constraints.
fn encodeAdd(w: *std.Io.Writer, key: *const userauth.AuthKey, opts: *const AddOptions) std.Io.Writer.Error!void {
    const constrained = opts.lifetime_secs != null or opts.confirm;
    try w.writeByte(if (constrained) msg.add_id_constrained else msg.add_identity);
    try encodePrivateKey(w, key, opts.certificate);
    try messages.writeString(w, opts.comment);
    if (opts.lifetime_secs) |secs| {
        try w.writeByte(constrain_lifetime);
        try w.writeInt(u32, secs, .big);
    }
    if (opts.confirm) try w.writeByte(constrain_confirm);
}

/// §4.2.3–§4.2.5 as OpenSSH writes them (`sshkey_private_serialize`): the
/// key type name, then for a certificate the certificate blob in place of
/// the public fields (ed25519 keeps its public key after it), then the
/// private fields.
fn encodePrivateKey(w: *std.Io.Writer, key: *const userauth.AuthKey, certificate: ?[]const u8) std.Io.Writer.Error!void {
    if (certificate) |cb| {
        // The certificate's own type name leads its blob (checked by
        // `checkCertificate` to certify this key).
        var c = Cursor{ .b = cb };
        try messages.writeString(w, c.string() catch unreachable);
        try messages.writeString(w, cb);
    }
    const cert = certificate != null;
    switch (key.*) {
        .ed25519 => |*kp| {
            if (!cert) try messages.writeString(w, "ssh-ed25519");
            try messages.writeString(w, &kp.public_key.toBytes());
            var sk = kp.secret_key.toBytes();
            defer std.crypto.secureZero(u8, &sk);
            try messages.writeString(w, &sk);
        },
        .ecdsa_p256 => |*kp| try encodeEcdsa(w, "ecdsa-sha2-nistp256", "nistp256", kp, cert),
        .ecdsa_p384 => |*kp| try encodeEcdsa(w, "ecdsa-sha2-nistp384", "nistp384", kp, cert),
        .ecdsa_p521 => |*kp| try encodeEcdsa(w, "ecdsa-sha2-nistp521", "nistp521", kp, cert),
        .rsa => |*r| {
            const sk = &r.secret_key;
            var b: [rsa.max_modulus_len]u8 = undefined;
            defer std.crypto.secureZero(u8, &b);
            if (!cert) {
                try messages.writeString(w, "ssh-rsa");
                sk.n.toBytes(&b, .big) catch unreachable;
                try messages.writeMpint(w, &b);
                sk.e.toBytes(&b, .big) catch unreachable;
                try messages.writeMpint(w, &b);
            }
            sk.d.toBytes(&b, .big) catch unreachable;
            try messages.writeMpint(w, &b);
            sk.qinv.toBytes(&b, .big) catch unreachable;
            try messages.writeMpint(w, &b);
            sk.p.toBytes(&b, .big) catch unreachable;
            try messages.writeMpint(w, &b);
            sk.q.toBytes(&b, .big) catch unreachable;
            try messages.writeMpint(w, &b);
        },
        // OpenSSH 10.6 `ssh_mldsa44_ed25519_serialize_private`: `string pk(1344)` (left out
        // under a certificate) then `string sk(64)`, sk = mldsa_seed || ed25519_seed.
        .mldsa44_ed25519 => |*kp| try encodeHybrid(mldsa_ed25519, w, kp, cert),
        // `ssh_mldsa87_p384_serialize_private`: the same shape, sk = mldsa_seed || mpint d.
        .mldsa87_p384 => |*kp| try encodeHybrid(mldsa_p384, w, kp, cert),
    }
}

fn encodeHybrid(comptime M: type, w: *std.Io.Writer, kp: *const M.KeyPair, cert: bool) std.Io.Writer.Error!void {
    if (!cert) {
        try messages.writeString(w, M.name);
        try messages.writeString(w, &kp.public_key);
    }
    try M.writePrivate(w, &kp.seed);
}

fn encodeEcdsa(w: *std.Io.Writer, name: []const u8, curve: []const u8, kp: anytype, cert: bool) std.Io.Writer.Error!void {
    if (!cert) {
        try messages.writeString(w, name);
        try messages.writeString(w, curve);
        try messages.writeString(w, &kp.public_key.toUncompressedSec1());
    }
    var d = kp.secret_key.toBytes();
    defer std.crypto.secureZero(u8, &d);
    try messages.writeMpint(w, &d);
}

/// Serve one forwarded agent channel (`Connection.acceptAgent`) from
/// `upstream`, the user's own agent (Go `ForwardToAgent`'s per-channel
/// loop): every whole request frame the far end sends goes to `upstream`
/// as it is and its reply comes back, one at a time (the protocol is strict
/// request/reply), until the far end closes the channel.
///
/// - Every message type passes, as in OpenSSH and Go: the remote host can
///   sign with, add, remove and lock the user's keys for as long as it is
///   forwarded. Forward only to hosts you trust with that.
/// - A frame over `max_message_len`, or of length 0, closes the channel with
///   an error before anything goes upstream; an upstream that fails closes
///   it too and returns the error. A request still buffered when the peer's
///   CLOSE arrives is dropped (its reply could not be delivered).
/// - The channel's buffer is wiped on every exit, and each relayed request
///   as soon as it is sent (a forwarded `ssh-add` sends private keys this
///   way). Copies this cannot reach: blocks the buffer left when it grew,
///   and the decrypted packet in the connection's scratch until overwritten.
/// - It blocks in `upstream` while the user's agent answers; other channels
///   of the `Connection` are serviced only between requests.
///
/// For OpenSSH's destination restrictions call `upstream.sessionBind(…,
/// true)` first, on a fresh agent connection per channel, as OpenSSH's `ssh`
/// does.
// secret-api-ok: a pass-through of frames between two caller-owned connections; request bytes are wiped from the channel buffer once sent and on exit.
pub fn relay(gpa: std.mem.Allocator, channel: *connection.Session, upstream: *Client) RelayError!void {
    defer std.crypto.secureZero(u8, channel.stdout.allocatedSlice());
    errdefer channel.close() catch {};
    while (true) {
        if (channel.ch.got_close) break;
        const buf = channel.stdout.items;
        if (buf.len >= 4) {
            const len = std.mem.readInt(u32, buf[0..4], .big);
            if (len == 0) return error.ProtocolError;
            if (len > max_message_len) return error.MessageTooLarge;
            if (buf.len - 4 >= len) {
                const reply = try upstream.roundTrip(gpa, buf[4..][0..len]);
                defer gpa.free(reply);
                consumeFront(&channel.stdout, 4 + @as(usize, len));
                var hdr: [4]u8 = undefined;
                std.mem.writeInt(u32, &hdr, @intCast(reply.len), .big);
                try channel.writeData(&hdr);
                try channel.writeData(reply);
                continue;
            }
        }
        if (channel.ch.got_eof) break;
        switch (try channel.pumpOnce()) {
            .closed => break,
            else => {},
        }
    }
    // The far end is done: answer its EOF/CLOSE with ours.
    if (!channel.ch.got_close) {
        channel.sendEof() catch {};
        channel.drain() catch {};
    } else {
        channel.close() catch {};
    }
}

/// Drop the first `n` bytes of `list`. The move writes the remaining bytes
/// over the front and the vacated tail is wiped, so no consumed byte is left
/// anywhere in `[0, old_len)`.
fn consumeFront(list: *std.ArrayList(u8), n: usize) void {
    const old_len = list.items.len;
    list.replaceRangeAssumeCapacity(0, n, &.{});
    std.crypto.secureZero(u8, list.allocatedSlice()[list.items.len..old_len]);
}

fn expectType(raw: []const u8, want: u8) Error!void {
    if (raw[0] == want) return;
    if (raw[0] == msg.failure or raw[0] == msg.extension_failure) return error.AgentFailure;
    return error.ProtocolError;
}

/// The `flags` that ask the agent for `algorithm`'s hash: rsa-sha2-256/512
/// (§5.3); zero for every other algorithm.
pub fn flagsFor(algorithm: []const u8) u32 {
    if (std.mem.eql(u8, algorithm, "rsa-sha2-256")) return flag_rsa_sha2_256;
    if (std.mem.eql(u8, algorithm, "rsa-sha2-512")) return flag_rsa_sha2_512;
    return 0;
}

/// An agent identity as a `userauth.Signer` (Go `agent.NewClient(...).Signers()`):
/// `ClientMethod.signers` offers it, and the agent signs. The client and
/// the blob are borrowed.
pub const AgentSigner = struct {
    client: *Client,
    blob: []const u8,

    pub fn signer(self: *AgentSigner) userauth.Signer {
        return .{ .ctx = self, .public_blob = self.blob, .signFn = signFn };
    }

    fn signFn(ctx: *anyopaque, gpa: std.mem.Allocator, algorithm: []const u8, data: []const u8) userauth.SignerError![]u8 {
        const self: *AgentSigner = @ptrCast(@alignCast(ctx));
        const sig = self.client.sign(gpa, self.blob, data, flagsFor(algorithm)) catch |e| switch (e) {
            error.OutOfMemory => return error.OutOfMemory,
            // A refusal, a broken agent or a dead socket: this key is
            // skipped, as Go's client skips a signer whose Sign fails.
            else => return error.SignFailed,
        };
        // An agent that ignored the flags (an old one signs rsa with
        // SHA-1 `ssh-rsa`) must not get a signature under another name onto
        // the wire: the server would refuse it, or worse accept SHA-1.
        var c = Cursor{ .b = sig };
        const name = c.string() catch "";
        if (!std.mem.eql(u8, name, algorithm)) {
            gpa.free(sig);
            return error.SignFailed;
        }
        return sig;
    }
};

// ── tests ──────────────────────────────────────────────────────────────────

const tt = std.testing;

fn frame(out: *std.Io.Writer, typ: u8, body: []const u8) !void {
    try out.writeInt(u32, @intCast(1 + body.len), .big);
    try out.writeByte(typ);
    try out.writeAll(body);
}

test "list: identities parsed, the request is the 5-byte REQUEST_IDENTITIES" {
    var body: [256]u8 = undefined;
    var bw: std.Io.Writer = .fixed(&body);
    try bw.writeInt(u32, 2, .big);
    try messages.writeString(&bw, "blob-one");
    try messages.writeString(&bw, "first");
    try messages.writeString(&bw, "blob-two");
    try messages.writeString(&bw, "");
    var reply: [300]u8 = undefined;
    var rw: std.Io.Writer = .fixed(&reply);
    try frame(&rw, msg.identities_answer, bw.buffered());
    var r: std.Io.Reader = .fixed(rw.buffered());
    var sent: [64]u8 = undefined;
    var w: std.Io.Writer = .fixed(&sent);
    var c = Client.init(&r, &w);
    var ids = try c.list(tt.allocator);
    defer ids.deinit(tt.allocator);
    try tt.expectEqualSlices(u8, &.{ 0, 0, 0, 1, 11 }, w.buffered());
    try tt.expectEqual(@as(usize, 2), ids.items.len);
    try tt.expectEqualStrings("blob-one", ids.items[0].blob);
    try tt.expectEqualStrings("first", ids.items[0].comment);
    try tt.expectEqualStrings("blob-two", ids.items[1].blob);
    try tt.expectEqualStrings("", ids.items[1].comment);
}

test "list: FAILURE, a wrong type, a short or padded answer, an absurd count, an oversized or empty frame" {
    const Case = struct { typ: u8, body: []const u8, want: anyerror };
    const cases = [_]Case{
        .{ .typ = msg.failure, .body = "", .want = error.AgentFailure },
        .{ .typ = msg.extension_failure, .body = "", .want = error.AgentFailure },
        .{ .typ = msg.sign_response, .body = "", .want = error.ProtocolError },
        .{ .typ = msg.identities_answer, .body = &.{ 0, 0, 0 }, .want = error.ProtocolError },
        .{ .typ = msg.identities_answer, .body = &.{ 0, 0, 0, 0, 9 }, .want = error.ProtocolError },
        .{ .typ = msg.identities_answer, .body = &.{ 0xff, 0xff, 0xff, 0xff, 0, 0, 0, 0, 0, 0, 0, 0 }, .want = error.ProtocolError },
        .{ .typ = msg.identities_answer, .body = &.{ 0, 0, 0, 1, 0, 0, 0, 9, 1 }, .want = error.ProtocolError },
    };
    for (cases) |cs| {
        var reply: [64]u8 = undefined;
        var rw: std.Io.Writer = .fixed(&reply);
        try frame(&rw, cs.typ, cs.body);
        var r: std.Io.Reader = .fixed(rw.buffered());
        var sent: [64]u8 = undefined;
        var w: std.Io.Writer = .fixed(&sent);
        var c = Client.init(&r, &w);
        try tt.expectError(cs.want, c.list(tt.allocator));
    }
    // Length above the cap: refused before any allocation (the failing
    // allocator would turn an allocation into OutOfMemory).
    {
        var r: std.Io.Reader = .fixed(&.{ 0, 4, 0, 1, 12 });
        var sent: [64]u8 = undefined;
        var w: std.Io.Writer = .fixed(&sent);
        var c = Client.init(&r, &w);
        try tt.expectError(error.MessageTooLarge, c.list(tt.failing_allocator));
    }
    {
        var r: std.Io.Reader = .fixed(&.{ 0, 0, 0, 0 });
        var sent: [64]u8 = undefined;
        var w: std.Io.Writer = .fixed(&sent);
        var c = Client.init(&r, &w);
        try tt.expectError(error.ProtocolError, c.list(tt.allocator));
    }
    {
        // Truncated: the frame promises more than the stream holds.
        var r: std.Io.Reader = .fixed(&.{ 0, 0, 0, 9, 12, 0 });
        var sent: [64]u8 = undefined;
        var w: std.Io.Writer = .fixed(&sent);
        var c = Client.init(&r, &w);
        try tt.expectError(error.EndOfStream, c.list(tt.allocator));
    }
}

test "sign: request bytes, flags per algorithm, the signature returned; FAILURE and trailing bytes refused" {
    var body: [64]u8 = undefined;
    var bw: std.Io.Writer = .fixed(&body);
    try messages.writeString(&bw, "SIG");
    var reply: [64]u8 = undefined;
    var rw: std.Io.Writer = .fixed(&reply);
    try frame(&rw, msg.sign_response, bw.buffered());
    var r: std.Io.Reader = .fixed(rw.buffered());
    var sent: [128]u8 = undefined;
    var w: std.Io.Writer = .fixed(&sent);
    var c = Client.init(&r, &w);
    const sig = try c.sign(tt.allocator, "KEY", "data!", flagsFor("rsa-sha2-512"));
    defer tt.allocator.free(sig);
    try tt.expectEqualStrings("SIG", sig);
    try tt.expectEqualSlices(u8, &.{ 0, 0, 0, 21, 13, 0, 0, 0, 3, 'K', 'E', 'Y', 0, 0, 0, 5, 'd', 'a', 't', 'a', '!', 0, 0, 0, 4 }, w.buffered());
    try tt.expectEqual(@as(u32, 2), flagsFor("rsa-sha2-256"));
    try tt.expectEqual(@as(u32, 0), flagsFor("ssh-ed25519"));
    try tt.expectEqual(@as(u32, 0), flagsFor("ssh-rsa"));
    {
        // A request the agent could not take is refused before a byte is
        // written (the fixed writer would fail with WriteFailed otherwise).
        const big = try tt.allocator.alloc(u8, max_message_len);
        defer tt.allocator.free(big);
        var r0: std.Io.Reader = .fixed("");
        var w0: std.Io.Writer = .fixed(&sent);
        var c0 = Client.init(&r0, &w0);
        try tt.expectError(error.MessageTooLarge, c0.sign(tt.allocator, "KEY", big, 0));
        try tt.expectEqual(@as(usize, 0), w0.buffered().len);
    }

    {
        var r2: std.Io.Reader = .fixed(&.{ 0, 0, 0, 1, msg.failure });
        var w2: std.Io.Writer = .fixed(&sent);
        var c2 = Client.init(&r2, &w2);
        try tt.expectError(error.AgentFailure, c2.sign(tt.allocator, "KEY", "d", 0));
    }
    {
        var r3: std.Io.Reader = .fixed(&.{ 0, 0, 0, 7, msg.sign_response, 0, 0, 0, 1, 'S', 'x' });
        var w3: std.Io.Writer = .fixed(&sent);
        var c3 = Client.init(&r3, &w3);
        try tt.expectError(error.ProtocolError, c3.sign(tt.allocator, "KEY", "d", 0));
    }
}

test "AgentSigner: a signature under another algorithm name is SignFailed, FAILURE is SignFailed" {
    // The agent answers `ssh-rsa` to a request for rsa-sha2-512.
    var sig_blob: [64]u8 = undefined;
    var sw: std.Io.Writer = .fixed(&sig_blob);
    try messages.writeString(&sw, "ssh-rsa");
    try messages.writeString(&sw, "x");
    var body: [96]u8 = undefined;
    var bw: std.Io.Writer = .fixed(&body);
    try messages.writeString(&bw, sw.buffered());
    var reply: [128]u8 = undefined;
    var rw: std.Io.Writer = .fixed(&reply);
    try frame(&rw, msg.sign_response, bw.buffered());
    try frame(&rw, msg.failure, "");
    try frame(&rw, msg.sign_response, bw.buffered());
    var r: std.Io.Reader = .fixed(rw.buffered());
    var sent: [512]u8 = undefined;
    var w: std.Io.Writer = .fixed(&sent);
    var c = Client.init(&r, &w);
    var as: AgentSigner = .{ .client = &c, .blob = "KEY" };
    const s = as.signer();
    try tt.expectError(error.SignFailed, s.signFn(s.ctx, tt.allocator, "rsa-sha2-512", "d"));
    try tt.expectError(error.SignFailed, s.signFn(s.ctx, tt.allocator, "rsa-sha2-512", "d"));
    // Out of memory stays OutOfMemory (the caller's to handle), not a
    // skipped key.
    {
        var r2: std.Io.Reader = .fixed(&.{ 0, 0, 0, 1, msg.failure });
        var w2: std.Io.Writer = .fixed(&sent);
        var c2 = Client.init(&r2, &w2);
        var as2: AgentSigner = .{ .client = &c2, .blob = "KEY" };
        const s2 = as2.signer();
        try tt.expectError(error.OutOfMemory, s2.signFn(s2.ctx, tt.failing_allocator, "ssh-ed25519", "d"));
    }
    // The matching name passes through untouched.
    const ok = try s.signFn(s.ctx, tt.allocator, "ssh-rsa", "d");
    defer tt.allocator.free(ok);
    try tt.expectEqualSlices(u8, sw.buffered(), ok);
}

test "AgentSigner over a stub agent answering with a real ed25519 signature: it verifies under the identity" {
    // The agent's reply is made by a real ed25519 key; the signature blob
    // verifies against the identity's public blob.
    const server = @import("server.zig");
    const key: server.HostKey = .{ .ed25519 = try std.crypto.sign.Ed25519.KeyPair.generateDeterministic(@splat(0x33)) };
    const blob = try key.publicBlob(tt.allocator);
    defer tt.allocator.free(blob);
    const data = "session-bound data";
    const want = try key.signWithHash(tt.allocator, data, null);
    defer tt.allocator.free(want);
    var reply = std.Io.Writer.Allocating.init(tt.allocator);
    defer reply.deinit();
    var body = std.Io.Writer.Allocating.init(tt.allocator);
    defer body.deinit();
    try messages.writeString(&body.writer, want);
    try frame(&reply.writer, msg.sign_response, body.written());
    var r: std.Io.Reader = .fixed(reply.written());
    var sent: [512]u8 = undefined;
    var w: std.Io.Writer = .fixed(&sent);
    var c = Client.init(&r, &w);
    var as: AgentSigner = .{ .client = &c, .blob = blob };
    const s = as.signer();
    const got = try s.signFn(s.ctx, tt.allocator, "ssh-ed25519", data);
    defer tt.allocator.free(got);
    const pk = try keys.PublicKey.parse(blob);
    try pk.verify(got, data);
}

fn testKey(seed: u8) userauth.AuthKey {
    return .{ .ed25519 = std.crypto.sign.Ed25519.KeyPair.generateDeterministic(@splat(seed)) catch unreachable };
}

test "add: ed25519 request bytes (OpenSSH agent encoding), SUCCESS; constraints switch to ADD_ID_CONSTRAINED" {
    const key = testKey(0x21);
    const kp = key.ed25519;
    var sent: [512]u8 = undefined;
    {
        var r: std.Io.Reader = .fixed(&.{ 0, 0, 0, 1, msg.success });
        var w: std.Io.Writer = .fixed(&sent);
        var c = Client.init(&r, &w);
        try c.add(tt.allocator, &key, .{ .comment = "me" });
        var want: [512]u8 = undefined;
        var ww: std.Io.Writer = .fixed(&want);
        try ww.writeByte(msg.add_identity);
        try messages.writeString(&ww, "ssh-ed25519");
        try messages.writeString(&ww, &kp.public_key.toBytes());
        try messages.writeString(&ww, &kp.secret_key.toBytes());
        try messages.writeString(&ww, "me");
        const body = ww.buffered();
        try tt.expectEqual(@as(u32, @intCast(body.len)), std.mem.readInt(u32, w.buffered()[0..4], .big));
        try tt.expectEqualSlices(u8, body, w.buffered()[4..]);
    }
    {
        var r: std.Io.Reader = .fixed(&.{ 0, 0, 0, 1, msg.success });
        var w: std.Io.Writer = .fixed(&sent);
        var c = Client.init(&r, &w);
        try c.add(tt.allocator, &key, .{ .lifetime_secs = 0x01020304, .confirm = true });
        const out = w.buffered();
        try tt.expectEqual(msg.add_id_constrained, out[4]);
        // comment "" then lifetime 1 || u32, confirm 2: the frame's last 10 bytes.
        try tt.expectEqualSlices(u8, &.{ 0, 0, 0, 0, constrain_lifetime, 1, 2, 3, 4, constrain_confirm }, out[out.len - 10 ..]);
    }
    {
        var r: std.Io.Reader = .fixed(&.{ 0, 0, 0, 1, msg.success });
        var w: std.Io.Writer = .fixed(&sent);
        var c = Client.init(&r, &w);
        try c.add(tt.allocator, &key, .{ .lifetime_secs = 9 });
        const out = w.buffered();
        try tt.expectEqual(msg.add_id_constrained, out[4]);
        try tt.expectEqualSlices(u8, &.{ 0, 0, 0, 0, constrain_lifetime, 0, 0, 0, 9 }, out[out.len - 9 ..]);
    }
}

test "add: FAILURE is AgentFailure; a foreign certificate is refused before a byte is written" {
    const key = testKey(0x22);
    var sent: [512]u8 = undefined;
    {
        var r: std.Io.Reader = .fixed(&.{ 0, 0, 0, 1, msg.failure });
        var w: std.Io.Writer = .fixed(&sent);
        var c = Client.init(&r, &w);
        try tt.expectError(error.AgentFailure, c.add(tt.allocator, &key, .{}));
    }
    {
        // A certificate of another key.
        const ca = testKey(0x23);
        const other = testKey(0x24);
        const ob = try other.publicBlob(tt.allocator);
        defer tt.allocator.free(ob);
        const cert = try certs.sign(tt.allocator, try keys.PublicKey.parse(ob), .{ .nonce = "n", .cert_type = .user, .principals = &.{"p"} }, &ca, null);
        defer tt.allocator.free(cert);
        var r: std.Io.Reader = .fixed("");
        var w: std.Io.Writer = .fixed(&sent);
        var c = Client.init(&r, &w);
        try tt.expectError(error.CertificateMismatch, c.add(tt.allocator, &key, .{ .certificate = cert }));
        try tt.expectError(error.CertificateMismatch, c.add(tt.allocator, &key, .{ .certificate = "garbage" }));
        try tt.expectEqual(@as(usize, 0), w.buffered().len);
    }
}

test "add: ssh-mldsa44-ed25519 as OpenSSH 10.6 encodes it (string pk(1344), string sk(64)); under a certificate only sk" {
    const seed: [mldsa_ed25519.seed_length]u8 = @splat(0x31);
    const mk: userauth.AuthKey = .{ .mldsa44_ed25519 = try mldsa_ed25519.KeyPair.fromSeed(&seed) };
    const sent = try tt.allocator.alloc(u8, 8192);
    defer tt.allocator.free(sent);
    {
        var r: std.Io.Reader = .fixed(&.{ 0, 0, 0, 1, msg.success });
        var w: std.Io.Writer = .fixed(sent);
        var c = Client.init(&r, &w);
        try c.add(tt.allocator, &mk, .{ .comment = "pq" });
        const out = w.buffered();
        try tt.expectEqual(@as(u32, @intCast(out.len - 4)), std.mem.readInt(u32, out[0..4], .big));
        try tt.expectEqual(msg.add_identity, out[4]);
        var cur = Cursor{ .b = out[5..] };
        try tt.expectEqualStrings("ssh-mldsa44-ed25519", try cur.string());
        const pk = try cur.string();
        try tt.expectEqual(@as(usize, 1344), pk.len);
        try tt.expectEqualSlices(u8, &mk.mldsa44_ed25519.public_key, pk);
        const sk = try cur.string();
        try tt.expectEqual(@as(usize, 64), sk.len);
        try tt.expectEqualSlices(u8, &seed, sk);
        try tt.expectEqualStrings("pq", try cur.string());
        try tt.expectEqual(cur.b.len, cur.i);
        // The same public key the key's own blob carries (`string name || string pk`).
        const blob = try mk.publicBlob(tt.allocator);
        defer tt.allocator.free(blob);
        var bc = Cursor{ .b = blob };
        _ = try bc.string();
        try tt.expectEqualSlices(u8, pk, try bc.string());
    }
    {
        // Certified by an ed25519 CA: certificate type and blob, then sk alone.
        const ca = testKey(0x27);
        const blob = try mk.publicBlob(tt.allocator);
        defer tt.allocator.free(blob);
        const cert = try certs.sign(tt.allocator, try keys.PublicKey.parse(blob), .{ .nonce = "n", .cert_type = .user, .principals = &.{"p"} }, &ca, null);
        defer tt.allocator.free(cert);
        var r: std.Io.Reader = .fixed(&.{ 0, 0, 0, 1, msg.success });
        var w: std.Io.Writer = .fixed(sent);
        var c = Client.init(&r, &w);
        try c.add(tt.allocator, &mk, .{ .certificate = cert, .comment = "c" });
        var cur = Cursor{ .b = w.buffered()[5..] };
        try tt.expectEqualStrings("ssh-mldsa44-ed25519-cert", try cur.string());
        try tt.expectEqualSlices(u8, cert, try cur.string());
        try tt.expectEqualSlices(u8, &seed, try cur.string());
        try tt.expectEqualStrings("c", try cur.string());
        try tt.expectEqual(cur.b.len, cur.i);
    }
}

test "add: ssh-mldsa87-p384 in the draft's private encoding; under a certificate only the private field" {
    const seed: [mldsa_p384.seed_length]u8 = @splat(0x31);
    const mk: userauth.AuthKey = .{ .mldsa87_p384 = try mldsa_p384.KeyPair.fromSeed(&seed) };
    const sent = try tt.allocator.alloc(u8, 16 * 1024);
    defer tt.allocator.free(sent);
    const want_sk = @as([32]u8, @splat(0x31)) ++ [_]u8{ 0, 0, 0, 48 } ++ @as([48]u8, @splat(0x31));
    const ca = testKey(0x27);
    const blob = try mk.publicBlob(tt.allocator);
    defer tt.allocator.free(blob);
    const cert = try certs.sign(tt.allocator, try keys.PublicKey.parse(blob), .{ .nonce = "n", .cert_type = .user, .principals = &.{"p"} }, &ca, null);
    defer tt.allocator.free(cert);
    for ([_]?[]const u8{ null, cert }) |certificate| {
        var r: std.Io.Reader = .fixed(&.{ 0, 0, 0, 1, msg.success });
        var w: std.Io.Writer = .fixed(sent);
        var c = Client.init(&r, &w);
        try c.add(tt.allocator, &mk, .{ .certificate = certificate, .comment = "pq" });
        var cur = Cursor{ .b = w.buffered()[5..] };
        try tt.expectEqualStrings(if (certificate != null) "ssh-mldsa87-p384-cert" else "ssh-mldsa87-p384", try cur.string());
        try tt.expectEqualSlices(u8, certificate orelse &mk.mldsa87_p384.public_key, try cur.string());
        try tt.expectEqualSlices(u8, &want_sk, try cur.string());
        try tt.expectEqualStrings("pq", try cur.string());
        try tt.expect(cur.atEnd());
    }
}

test "add: a certificate replaces the public fields (ed25519 keeps its public key), the type is the certificate's" {
    const key = testKey(0x25);
    const ca = testKey(0x26);
    const blob = try key.publicBlob(tt.allocator);
    defer tt.allocator.free(blob);
    const cert = try certs.sign(tt.allocator, try keys.PublicKey.parse(blob), .{ .nonce = "n", .cert_type = .user, .principals = &.{"p"} }, &ca, null);
    defer tt.allocator.free(cert);
    var r: std.Io.Reader = .fixed(&.{ 0, 0, 0, 1, msg.success });
    var sent: [2048]u8 = undefined;
    var w: std.Io.Writer = .fixed(&sent);
    var c = Client.init(&r, &w);
    try c.add(tt.allocator, &key, .{ .certificate = cert, .comment = "c" });
    var cur = Cursor{ .b = w.buffered()[5..] };
    try tt.expectEqualStrings("ssh-ed25519-cert-v01@openssh.com", try cur.string());
    try tt.expectEqualSlices(u8, cert, try cur.string());
    try tt.expectEqualSlices(u8, &key.ed25519.public_key.toBytes(), try cur.string());
    try tt.expectEqualSlices(u8, &key.ed25519.secret_key.toBytes(), try cur.string());
    try tt.expectEqualStrings("c", try cur.string());
    try tt.expectEqual(cur.b.len, cur.i);

    // ecdsa under a certificate: the curve name and Q go, only mpint d follows the blob.
    const kp = try std.crypto.sign.ecdsa.EcdsaP256Sha256.KeyPair.generateDeterministic(@splat(9));
    const ek: userauth.AuthKey = .{ .ecdsa_p256 = kp };
    const eblob = try ek.publicBlob(tt.allocator);
    defer tt.allocator.free(eblob);
    const ecert = try certs.sign(tt.allocator, try keys.PublicKey.parse(eblob), .{ .nonce = "n", .cert_type = .user, .principals = &.{"p"} }, &ca, null);
    defer tt.allocator.free(ecert);
    var er: std.Io.Reader = .fixed(&.{ 0, 0, 0, 1, msg.success });
    var ew: std.Io.Writer = .fixed(&sent);
    var ec = Client.init(&er, &ew);
    try ec.add(tt.allocator, &ek, .{ .certificate = ecert, .comment = "e" });
    cur = .{ .b = ew.buffered()[5..] };
    try tt.expectEqualStrings("ecdsa-sha2-nistp256-cert-v01@openssh.com", try cur.string());
    try tt.expectEqualSlices(u8, ecert, try cur.string());
    const d = try cur.string();
    try tt.expectEqualSlices(u8, std.mem.trimStart(u8, &kp.secret_key.toBytes(), &.{0}), std.mem.trimStart(u8, d, &.{0}));
    try tt.expectEqualStrings("e", try cur.string());
    try tt.expectEqual(cur.b.len, cur.i);
}

test "add: ecdsa (curve, Q, mpint d) and rsa (n, e, d, iqmp, p, q) field order" {
    const hk = @import("hostkey_vectors.zig");
    var rk: userauth.AuthKey = undefined;
    try userauth.AuthKey.fromOpenSSH(&rk, hk.rsa_key, null);
    defer std.crypto.secureZero(u8, std.mem.asBytes(&rk));
    var sent: [8192]u8 = undefined;
    {
        var r: std.Io.Reader = .fixed(&.{ 0, 0, 0, 1, msg.success });
        var w: std.Io.Writer = .fixed(&sent);
        var c = Client.init(&r, &w);
        try c.add(tt.allocator, &rk, .{});
        var cur = Cursor{ .b = w.buffered()[5..] };
        try tt.expectEqualStrings("ssh-rsa", try cur.string());
        var fields: [6][]const u8 = undefined;
        for (&fields) |*f| f.* = try cur.string();
        try tt.expectEqualStrings("", try cur.string());
        try tt.expectEqual(cur.b.len, cur.i);
        // n and e as in the public blob (string "ssh-rsa" || mpint e || mpint n).
        const pb = try rk.publicBlob(tt.allocator);
        defer tt.allocator.free(pb);
        var pc = Cursor{ .b = pb };
        _ = try pc.string();
        const e = try pc.string();
        const n = try pc.string();
        try tt.expectEqualSlices(u8, n, fields[0]);
        try tt.expectEqualSlices(u8, e, fields[1]);
        // p * q = n and iqmp * q = 1 (mod p), checked with std's big integers.
        const M = std.math.big.int.Managed;
        var bn = try M.init(tt.allocator);
        defer bn.deinit();
        var bp = try M.init(tt.allocator);
        defer bp.deinit();
        var bq = try M.init(tt.allocator);
        defer bq.deinit();
        var bi = try M.init(tt.allocator);
        defer bi.deinit();
        try setBe(&bn, fields[0]);
        try setBe(&bi, fields[3]);
        try setBe(&bp, fields[4]);
        try setBe(&bq, fields[5]);
        var prod = try M.init(tt.allocator);
        defer prod.deinit();
        try prod.mul(&bp, &bq);
        try tt.expect(prod.eql(bn));
        try prod.mul(&bi, &bq);
        var quo = try M.init(tt.allocator);
        defer quo.deinit();
        var rem = try M.init(tt.allocator);
        defer rem.deinit();
        try M.divTrunc(&quo, &rem, &prod, &bp);
        try tt.expect(rem.eqlZero() == false and (try rem.toInt(u8)) == 1);
    }
    {
        const kp = try std.crypto.sign.ecdsa.EcdsaP256Sha256.KeyPair.generateDeterministic(@splat(7));
        const key: userauth.AuthKey = .{ .ecdsa_p256 = kp };
        var r: std.Io.Reader = .fixed(&.{ 0, 0, 0, 1, msg.success });
        var w: std.Io.Writer = .fixed(&sent);
        var c = Client.init(&r, &w);
        try c.add(tt.allocator, &key, .{});
        var cur = Cursor{ .b = w.buffered()[5..] };
        try tt.expectEqualStrings("ecdsa-sha2-nistp256", try cur.string());
        try tt.expectEqualStrings("nistp256", try cur.string());
        try tt.expectEqualSlices(u8, &kp.public_key.toUncompressedSec1(), try cur.string());
        const d = try cur.string();
        try tt.expectEqualSlices(u8, std.mem.trimStart(u8, &kp.secret_key.toBytes(), &.{0}), std.mem.trimStart(u8, d, &.{0}));
    }
}

fn setBe(m: *std.math.big.int.Managed, be: []const u8) !void {
    try m.set(0);
    for (be) |b| {
        try m.shiftLeft(m, 8);
        var t = try std.math.big.int.Managed.initSet(tt.allocator, b);
        defer t.deinit();
        try m.add(m, &t);
    }
}

test "remove, removeAll, lock, unlock: request bytes; SUCCESS ok, FAILURE AgentFailure" {
    const Case = struct { typ: u8, payload: []const u8 };
    const cases = [_]Case{
        .{ .typ = msg.remove_identity, .payload = &.{ 0, 0, 0, 3, 'K', 'E', 'Y' } },
        .{ .typ = msg.remove_all_identities, .payload = "" },
        .{ .typ = msg.lock, .payload = &.{ 0, 0, 0, 2, 'p', 'w' } },
        .{ .typ = msg.unlock, .payload = &.{ 0, 0, 0, 2, 'p', 'w' } },
    };
    for (cases) |cs| {
        for ([_]u8{ msg.success, msg.failure }) |answer| {
            var reply = [_]u8{ 0, 0, 0, 1, answer };
            var r: std.Io.Reader = .fixed(&reply);
            var sent: [64]u8 = undefined;
            var w: std.Io.Writer = .fixed(&sent);
            var c = Client.init(&r, &w);
            const res = switch (cs.typ) {
                msg.remove_identity => c.remove(tt.allocator, "KEY"),
                msg.remove_all_identities => c.removeAll(tt.allocator),
                msg.lock => c.lock(tt.allocator, "pw"),
                else => c.unlock(tt.allocator, "pw"),
            };
            if (answer == msg.success) try res else try tt.expectError(error.AgentFailure, res);
            const out = w.buffered();
            try tt.expectEqual(@as(u32, @intCast(1 + cs.payload.len)), std.mem.readInt(u32, out[0..4], .big));
            try tt.expectEqual(cs.typ, out[4]);
            try tt.expectEqualSlices(u8, cs.payload, out[5..]);
        }
    }
    // A reply of the wrong type is a ProtocolError, not success.
    var r: std.Io.Reader = .fixed(&.{ 0, 0, 0, 1, msg.identities_answer });
    var sent: [64]u8 = undefined;
    var w: std.Io.Writer = .fixed(&sent);
    var c = Client.init(&r, &w);
    try tt.expectError(error.ProtocolError, c.removeAll(tt.allocator));
}

test "extension and session-bind: request bytes, SUCCESS / EXTENSION_RESPONSE / EXTENSION_FAILURE" {
    var sent: [256]u8 = undefined;
    {
        var r: std.Io.Reader = .fixed(&.{ 0, 0, 0, 3, msg.extension_response, 'o', 'k' });
        var w: std.Io.Writer = .fixed(&sent);
        var c = Client.init(&r, &w);
        const got = try c.extension(tt.allocator, "x@y", "AB");
        defer tt.allocator.free(got);
        try tt.expectEqualStrings("ok", got);
        try tt.expectEqualSlices(u8, &.{ 0, 0, 0, 10, msg.extension, 0, 0, 0, 3, 'x', '@', 'y', 'A', 'B' }, w.buffered());
    }
    {
        var r: std.Io.Reader = .fixed(&.{ 0, 0, 0, 1, msg.success });
        var w: std.Io.Writer = .fixed(&sent);
        var c = Client.init(&r, &w);
        const got = try c.extension(tt.allocator, "x@y", "");
        defer tt.allocator.free(got);
        try tt.expectEqual(@as(usize, 0), got.len);
    }
    {
        var r: std.Io.Reader = .fixed(&.{ 0, 0, 0, 1, msg.extension_failure });
        var w: std.Io.Writer = .fixed(&sent);
        var c = Client.init(&r, &w);
        try tt.expectError(error.AgentFailure, c.extension(tt.allocator, "x@y", ""));
    }
    for ([_]bool{ false, true }) |fwd| {
        var r: std.Io.Reader = .fixed(&.{ 0, 0, 0, 1, msg.success });
        var w: std.Io.Writer = .fixed(&sent);
        var c = Client.init(&r, &w);
        try c.sessionBind(tt.allocator, .{ .host_key = "HK", .session_id = "SID", .signature = "SG" }, fwd);
        var want: [128]u8 = undefined;
        var ww: std.Io.Writer = .fixed(&want);
        try ww.writeByte(msg.extension);
        try messages.writeString(&ww, session_bind_extension);
        try messages.writeString(&ww, "HK");
        try messages.writeString(&ww, "SID");
        try messages.writeString(&ww, "SG");
        try ww.writeByte(@intFromBool(fwd));
        try tt.expectEqualSlices(u8, ww.buffered(), w.buffered()[4..]);
        // An agent without the extension: AgentFailure.
        var r2: std.Io.Reader = .fixed(&.{ 0, 0, 0, 1, msg.failure });
        var w2: std.Io.Writer = .fixed(&sent);
        var c2 = Client.init(&r2, &w2);
        try tt.expectError(error.AgentFailure, c2.sessionBind(tt.allocator, .{ .host_key = "HK", .session_id = "SID", .signature = "SG" }, fwd));
    }
}

test "roundTrip: frames the body, returns the raw reply; empty and oversized bodies refused unsent" {
    var r: std.Io.Reader = .fixed(&.{ 0, 0, 0, 2, 99, 7 });
    var sent: [64]u8 = undefined;
    var w: std.Io.Writer = .fixed(&sent);
    var c = Client.init(&r, &w);
    const reply = try c.roundTrip(tt.allocator, &.{ 11, 1, 2 });
    defer tt.allocator.free(reply);
    try tt.expectEqualSlices(u8, &.{ 99, 7 }, reply);
    try tt.expectEqualSlices(u8, &.{ 0, 0, 0, 3, 11, 1, 2 }, w.buffered());
    var w2: std.Io.Writer = .fixed(&sent);
    var c2 = Client.init(&r, &w2);
    try tt.expectError(error.ProtocolError, c2.roundTrip(tt.allocator, ""));
    const big = try tt.allocator.alloc(u8, max_message_len + 1);
    defer tt.allocator.free(big);
    try tt.expectError(error.MessageTooLarge, c2.roundTrip(tt.allocator, big));
    try tt.expectEqual(@as(usize, 0), w2.buffered().len);
}

test "wipeDrained: a drained writer's buffer is zeroed, a writer still holding bytes is not" {
    var buf: [8]u8 = @splat(0xaa);
    var w: std.Io.Writer = .fixed(&buf);
    try w.writeAll("abc");
    wipeDrained(&w);
    try tt.expectEqualStrings("abc", w.buffered());
    w.end = 0;
    wipeDrained(&w);
    try tt.expectEqualSlices(u8, &@as([8]u8, @splat(0)), &buf);
}

test "consumeFront: the consumed bytes and the tail the move vacated are zero" {
    var list: std.ArrayList(u8) = .empty;
    defer list.deinit(tt.allocator);
    try list.appendSlice(tt.allocator, "AAAABBBBCC");
    consumeFront(&list, 4);
    try tt.expectEqualStrings("BBBBCC", list.items);
    try tt.expectEqualSlices(u8, &.{ 0, 0, 0, 0 }, list.allocatedSlice()[6..10]);
    // More consumed than kept: the move covers only the first bytes, the tail wipe the rest.
    list.clearRetainingCapacity();
    try list.appendSlice(tt.allocator, "AAAAAAAABB");
    consumeFront(&list, 8);
    try tt.expectEqualStrings("BB", list.items);
    try tt.expectEqualSlices(u8, &@as([8]u8, @splat(0)), list.allocatedSlice()[2..10]);
}

test "a write that fails half way wipes the whole writer buffer (add, roundTrip)" {
    const key = testKey(0x27);
    var small: [16]u8 = undefined;
    var r: std.Io.Reader = .fixed(&.{ 0, 0, 0, 1, msg.success });
    var w: std.Io.Writer = .fixed(&small);
    var c = Client.init(&r, &w);
    try tt.expectError(error.WriteFailed, c.add(tt.allocator, &key, .{}));
    try tt.expectEqualSlices(u8, &@as([16]u8, @splat(0)), &small);
    try tt.expectEqual(@as(usize, 0), w.end);
    var w2: std.Io.Writer = .fixed(&small);
    var c2 = Client.init(&r, &w2);
    try tt.expectError(error.WriteFailed, c2.roundTrip(tt.allocator, &@as([20]u8, @splat(0x5a))));
    try tt.expectEqualSlices(u8, &@as([16]u8, @splat(0)), &small);
}

test "add: confirm alone is a constrained add; a request over max_message_len is refused unsent" {
    const key = testKey(0x28);
    var sent: [512]u8 = undefined;
    {
        var r: std.Io.Reader = .fixed(&.{ 0, 0, 0, 1, msg.success });
        var w: std.Io.Writer = .fixed(&sent);
        var c = Client.init(&r, &w);
        try c.add(tt.allocator, &key, .{ .confirm = true });
        const out = w.buffered();
        try tt.expectEqual(msg.add_id_constrained, out[4]);
        try tt.expectEqualSlices(u8, &.{ 0, 0, 0, 0, constrain_confirm }, out[out.len - 5 ..]);
    }
    {
        const comment = try tt.allocator.alloc(u8, max_message_len);
        defer tt.allocator.free(comment);
        @memset(comment, 'c');
        var r: std.Io.Reader = .fixed("");
        var w: std.Io.Writer = .fixed(&sent);
        var c = Client.init(&r, &w);
        try tt.expectError(error.MessageTooLarge, c.add(tt.allocator, &key, .{ .comment = comment }));
        try tt.expectEqual(@as(usize, 0), w.buffered().len);
    }
}
