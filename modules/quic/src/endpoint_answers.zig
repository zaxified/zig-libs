// SPDX-License-Identifier: MIT

//! The four datagrams an endpoint sends without a connection: Version Negotiation, Retry, a
//! CONNECTION_CLOSE in an Initial packet, and a stateless reset. Octets only: when to send one, and
//! how often, is for `endpoint.zig`. Each is shorter than a third of 1200 octets or, for a reset,
//! shorter than what it answers.

const std = @import("std");
const quic_crypto = @import("quic-crypto");
const types = @import("types.zig");
const packet = @import("packet.zig");
const frame = @import("frame.zig");
const TransportError = @import("error_code.zig").TransportError;
const Version = quic_crypto.Version;
const Cid = types.Cid;

/// Room for any of them: a Version Negotiation packet with two connection IDs of 255 octets.
pub const max_len = 7 + 2 * 255 + 4 * (max_versions + 1);
const max_versions = @import("connection.zig").max_versions;

/// A reset looks like a packet with one or two octets of payload under a connection ID of ours
/// (RFC 9000 §10.3), and is always shorter than what it answers: two endpoints that send these to
/// each other come to an end after `reset_most` of them. For a cause under 43 octets that makes it
/// shorter than any real packet, and somebody who watches can tell; but a peer that only sends a few
/// octets now and then would never hear that its connection is gone.
pub const reset_cause = 22;
const reset_least = 39;
pub const reset_most = reset_least + 3;

comptime {
    std.debug.assert(reset_cause - 1 == 5 + 16 and max_len * 3 < 2 * 1200 and max_len < 1200);
}

/// Swaps the connection IDs of a packet of a version that is not ours. `random` for the bits that say
/// nothing, and for one more version that nobody speaks, never the client's (RFC 9000 §6.3).
pub fn versionNegotiation(out: *[max_len]u8, dcid: []const u8, scid: []const u8, theirs: u32, versions: []const Version, random: u64) []u8 {
    var list: [max_versions + 1]u32 = undefined;
    var reserved: u32 = @as(u32, @truncate(random)) & 0xf0f0f0f0 | 0x0a0a0a0a;
    if (reserved == theirs) reserved ^= 0x10000000;
    // First, where a client that takes the first one it knows is sure to meet it.
    list[0] = reserved;
    for (versions, list[1..][0..versions.len]) |v, *wire| wire.* = v.wire();
    const n = packet.writeVersionNegotiation(out, scid, dcid, list[0 .. versions.len + 1], @truncate(random >> 32)) catch unreachable; // unreachable: `max_len` holds the longest
    return out[0..n];
}

/// To a client whose Initial of `version` had these connection IDs; `new` is what it is to address its
/// next one to.
pub fn retry(out: *[max_len]u8, version: Version, dcid: *const Cid, scid: *const Cid, new: *const Cid, token: []const u8, random: u4) []u8 {
    const n = packet.writeRetry(out, version, scid.slice(), new.slice(), token, random) catch unreachable; // unreachable: it fits
    const tag = quic_crypto.computeRetryTag(version, dcid.slice(), out[0..n]) catch unreachable; // unreachable: far under its limit
    out[n..][0..tag.len].* = tag;
    return out[0 .. n + tag.len];
}

/// CONNECTION_CLOSE to a client that has no connection yet. Its keys follow from `dcid`, so they are
/// no secret.
pub fn close(out: *[max_len]u8, version: Version, dcid: *const Cid, scid: *const Cid, own: *const Cid, code: TransportError) []u8 {
    var secrets: quic_crypto.InitialSecrets = undefined;
    quic_crypto.deriveInitialSecretsFor(version, &secrets, dcid.slice());
    var keys: quic_crypto.Keys = undefined;
    keys.initInto(.aes_128_gcm_sha256, version, &secrets.server_initial_secret) catch unreachable; // unreachable: the right length
    const head = packet.writeLong(out, .{ .version = version, .type = .initial, .dcid = scid.slice(), .scid = own.slice(), .pn = 0, .pn_len = 4 }) catch unreachable; // unreachable: it fits
    var payload: [16]u8 = undefined;
    const f: frame.Frame = .{ .connection_close = .{ .code = code } };
    const n = f.write(&payload) catch unreachable; // unreachable: at most 11 octets
    packet.setLength(out, head, n + quic_crypto.Suite.tag_length) catch unreachable; // unreachable: a small number
    const sealed = keys.packet.seal(0, out[0..head.len], payload[0..n], out[head.len..]) catch unreachable; // unreachable: it fits
    const total = head.len + sealed;
    // Header protection samples behind four octets of number, which these are (RFC 9001 §5.4.2).
    const mask = keys.header.mask(out[head.pn_offset + 4 ..][0..16]);
    quic_crypto.headerprot.apply(out[0..total], .long, head.pn_offset, 4, mask) catch unreachable; // unreachable: written above
    return out[0..total];
}

/// For a datagram of `cause` octets, `reset_cause` or more. `noise` is random; its last octet picks the
/// length where there is a choice.
pub fn reset(out: *[max_len]u8, cause: usize, token: *const [16]u8, noise: *const [reset_most]u8) []u8 {
    const len: usize = @min(cause - 1, reset_least + @as(usize, noise[reset_most - 1] & 3));
    @memcpy(out[0..len], noise[0..len]);
    // A short header; everything else in it is protected or random.
    out[0] = out[0] & 0x3f | 0x40;
    out[len - 16 ..][0..16].* = token.*;
    return out[0..len];
}
