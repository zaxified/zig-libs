// SPDX-License-Identifier: MIT
//! ssh-agent client (draft-miller-ssh-agent §4.4 and §4.5; Go
//! `x/crypto/ssh/agent` `Client.List` / `Client.Sign` / `SignWithFlags`).
//!
//! The agent's socket is the caller's: `Client` talks over any
//! `std.Io.Reader` / `std.Io.Writer` pair, so a Unix socket from
//! `SSH_AUTH_SOCK`, a forwarded channel or a test buffer all fit. The client
//! lists identities and asks for signatures; it never sees a private key.
//! Adding, removing, locking keys and agent forwarding are not implemented
//! (SPEC § Backlog).
//!
//! Wire: every message is `uint32 length || byte type || contents`, one
//! request answered by one reply, in order.

const std = @import("std");
const messages = @import("messages.zig");
const userauth = @import("userauth.zig");
const keys = @import("keys.zig");

const Cursor = messages.Cursor;

/// OpenSSH's `AGENT_MAX_LEN` (`authfd.c`): a reply above this is refused
/// before anything is allocated.
pub const max_message_len: u32 = 256 * 1024;

/// draft-miller-ssh-agent §5.1 message numbers used here.
pub const msg = struct {
    pub const failure: u8 = 5;
    pub const request_identities: u8 = 11;
    pub const identities_answer: u8 = 12;
    pub const sign_request: u8 = 13;
    pub const sign_response: u8 = 14;
    pub const extension_failure: u8 = 28;
};

/// §5.3 signature flags.
pub const flag_rsa_sha2_256: u32 = 2;
pub const flag_rsa_sha2_512: u32 = 4;

pub const Error = std.mem.Allocator.Error || error{
    /// The agent answered SSH_AGENT_FAILURE (no such key, a locked agent,
    /// a refused confirmation).
    AgentFailure,
    /// A reply of the wrong type, malformed, or with bytes left over.
    ProtocolError,
    /// A reply longer than `max_message_len`.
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
