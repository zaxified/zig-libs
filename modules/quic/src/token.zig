// SPDX-License-Identifier: MIT

//! What a server gives out that only it can check later, without remembering anything: the token of a
//! Retry, the token of a NEW_TOKEN frame, and the stateless reset token of a connection ID.
//!
//! An address token is sealed with XChaCha20-Poly1305 under a static key and a random nonce of 192
//! bits, so that any number of hosts may share the key. In clear is only which kind it is; the kind,
//! the client's address and, for a Retry, its port and the connection ID the Retry gave out are
//! authenticated and not sent: a token from another address or of the other kind does not open.
//!
//! The keys are the caller's: read through pointers, never copied, never wiped here.

const std = @import("std");
const chachapoly = @import("chachapoly");
const types = @import("types.zig");
const burn = @import("burn.zig");
const Aead = chachapoly.XChaCha20Poly1305;
const Address = types.Address;
const Cid = types.Cid;

pub const Key = [32]u8;
/// Random octets a seal needs. Never the same ones twice under one key.
pub const Nonce = [Aead.nonce_length]u8;

/// How long a client may take to come back after a Retry, and with the token of an earlier
/// connection.
pub const retry_seconds = 10;
pub const new_token_seconds = 24 * 60 * 60;
/// How far the clocks of hosts that share a key may differ, either way.
pub const skew_seconds = 5;

/// The first octet of a token of ours.
pub const Kind = enum(u8) { retry = 1, new_token = 2 };

const head_len = 1 + Aead.nonce_length;
const retry_body = 8 + 1 + types.max_cid_len;
const new_body = 8;
pub const retry_len = head_len + retry_body + Aead.tag_length;
pub const new_token_len = head_len + new_body + Aead.tag_length;

const retry_context = 1 + 17 + 2 + 1 + types.max_cid_len;
const new_context = 1 + 17;

/// The keys tokens may be sealed with: the one in use, and the one before it. Both are always tried.
pub const Keys = struct { now: *const Key, before: ?*const Key = null };

pub const Verdict = union(enum) {
    /// No token, one of somebody else, or one of ours that says nothing any more.
    none,
    /// The client has received our Retry at its address. This is what its first Initial was
    /// addressed to.
    retry: Cid,
    /// The client was at this address when it got the token.
    new_token: NewToken,
    /// It looks like the token of a Retry of ours and is not good: the client will not follow a
    /// second Retry (RFC 9000 §8.1.2).
    bad_retry,
};

/// What a token of NEW_TOKEN says besides the address.
pub const NewToken = struct {
    /// Which memory of used tokens its server had (`UsedTokens.id`), 0: none.
    issuer: u24,
    /// Until when it is good, in seconds.
    expiry: i64,
};

/// The address as it is authenticated. A whole IPv4 address, also when a socket for both families
/// writes it as ::ffff:a.b.c.d; of an IPv6 address, with `prefix`, the first 64 bits, which is what a
/// client keeps when it changes the rest for privacy (RFC 8981).
fn addressOctets(out: *[17]u8, a: *const Address, prefix: bool) void {
    out.* = @splat(0);
    switch (a.*) {
        .ip4 => |x| {
            out[0] = 4;
            out[1..5].* = x.bytes;
        },
        .ip6 => |x| if (std.mem.eql(u8, x.bytes[0..12], "\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\xff\xff")) {
            out[0] = 4;
            out[1..5].* = x.bytes[12..16].*;
        } else {
            out[0] = 6;
            const n: usize = if (prefix) 8 else 16;
            @memcpy(out[1..][0..n], x.bytes[0..n]);
        },
    }
}

/// The host of `a`, as a token of NEW_TOKEN names it: its IPv4 address, or the first 64 bits of its IPv6 address;
/// no port.
pub fn hostOctets(out: *[17]u8, a: *const Address) void {
    addressOctets(out, a, true);
}

fn retryContext(out: *[retry_context]u8, client: *const Address, scid: *const Cid) void {
    out.* = @splat(0);
    out[0] = @backingInt(Kind.retry);
    addressOctets(out[1..18], client, false);
    std.mem.writeInt(u16, out[18..20], client.getPort(), .big);
    out[20] = scid.len;
    out[21..].* = scid.buf;
}

fn newContext(out: *[new_context]u8, client: *const Address) void {
    out[0] = @backingInt(Kind.new_token);
    addressOctets(out[1..18], client, true);
}

/// The token of a Retry to `client`. `original` is what its Initial was addressed to, `scid` the
/// connection ID the Retry gives it for the next one. `unix` in seconds.
pub fn sealRetry(out: *[retry_len]u8, key: *const Key, nonce: *const Nonce, client: *const Address, scid: *const Cid, original: *const Cid, unix: i64) void {
    var body: [retry_body]u8 = undefined;
    std.mem.writeInt(i64, body[0..8], unix +| retry_seconds, .big);
    body[8] = original.len;
    body[9..].* = original.buf;
    var context: [retry_context]u8 = undefined;
    retryContext(&context, client, scid);
    seal(out, .retry, &body, &context, nonce, key);
}

/// A token for the next connections of `client`. `issuer`: `UsedTokens.id` of a server that remembers
/// which tokens were used, else 0. The body is three octets of it and five of the time the token ends
/// at, so with 0 it is what it was when the eight were the time (enough until the year 36812).
pub fn sealNewToken(out: *[new_token_len]u8, key: *const Key, nonce: *const Nonce, client: *const Address, unix: i64, issuer: u24) void {
    var body: [new_body]u8 = undefined;
    const end: u40 = @intCast(std.math.clamp(unix +| new_token_seconds, 0, std.math.maxInt(u40)));
    std.mem.writeInt(u24, body[0..3], issuer, .big);
    std.mem.writeInt(u40, body[3..8], end, .big);
    var context: [new_context]u8 = undefined;
    newContext(&context, client);
    seal(out, .new_token, &body, &context, nonce, key);
}

fn seal(out: []u8, kind: Kind, body: []const u8, context: []const u8, nonce: *const Nonce, key: *const Key) void {
    out[0] = @backingInt(kind);
    out[1..head_len].* = nonce.*;
    Aead.encryptInto(out[head_len..][0..body.len], out[head_len + body.len ..][0..Aead.tag_length], body, context, nonce.*, key);
}

/// Opens `token` with either key. Both are tried whatever the first one says.
fn open(out: []u8, token: []const u8, context: []const u8, keys: Keys) bool {
    var other: [retry_body]u8 = undefined;
    const n = out.len;
    const sealed = token[head_len..][0..n];
    const tag = token[head_len + n ..][0..Aead.tag_length].*;
    const nonce = token[1..head_len].*;
    const good = if (Aead.decryptInto(out, sealed, tag, context, nonce, keys.now)) true else |_| false;
    const older = if (keys.before) |key| if (Aead.decryptInto(other[0..n], sealed, tag, context, nonce, key)) true else |_| false else false;
    if (older) @memcpy(out, other[0..n]);
    // For memcheck (`ctgrind_harness.zig`): when it was, and which connection ID the client had made up.
    if (good or older) std.valgrind.memcheck.makeMemDefined(out);
    return good or older;
}

/// Is a token that ends at `expiry` and lives `life` seconds good now? One from the future is, as far
/// as clocks may differ; further on, the clock that made it is wrong.
fn inTime(expiry: i64, life: i64, unix: i64) bool {
    return unix <= expiry +| skew_seconds and expiry <= unix +| life +| skew_seconds;
}

/// What the token of an Initial from `client` to `dcid` proves.
pub fn verify(token: []const u8, keys: Keys, client: *const Address, dcid: *const Cid, unix: i64) Verdict {
    if (token.len == retry_len and token[0] == @backingInt(Kind.retry)) {
        var context: [retry_context]u8 = undefined;
        retryContext(&context, client, dcid);
        var body: [retry_body]u8 = undefined;
        if (!open(&body, token, &context, keys)) return .bad_retry;
        if (!inTime(std.mem.readInt(i64, body[0..8], .big), retry_seconds, unix)) return .bad_retry;
        return .{ .retry = .{ .len = @min(body[8], types.max_cid_len), .buf = body[9..].* } };
    }
    if (token.len == new_token_len and token[0] == @backingInt(Kind.new_token)) {
        var context: [new_context]u8 = undefined;
        newContext(&context, client);
        var body: [new_body]u8 = undefined;
        if (!open(&body, token, &context, keys)) return .none;
        const expiry: i64 = std.mem.readInt(u40, body[3..8], .big);
        if (!inTime(expiry, new_token_seconds, unix)) return .none;
        return .{ .new_token = .{ .issuer = std.mem.readInt(u24, body[0..3], .big), .expiry = expiry } };
    }
    return .none;
}

/// The stateless reset token of one of our connection IDs (RFC 9000 §10.3.2): a process that knows
/// `key` can reset a connection that another one had.
pub fn reset(out: *[16]u8, key: *const Key, cid: []const u8) void {
    burn.run(burn.reset_burn, void, resetBody, .{ out, key, cid });
}

fn resetBody(out: *[16]u8, key: *const Key, cid: []const u8) void {
    const Hmac = std.crypto.auth.hmac.sha2.HmacSha256;
    var h: Hmac = .init(key);
    defer std.crypto.secureZero(u8, std.mem.asBytes(&h));
    h.update(cid);
    var mac: [Hmac.mac_length]u8 = undefined;
    defer std.crypto.secureZero(u8, &mac);
    h.final(&mac);
    out.* = mac[0..16].*;
}
