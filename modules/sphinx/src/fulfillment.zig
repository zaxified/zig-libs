// SPDX-License-Identifier: MIT
//! BOLT#4 "Successful Payments" (`option_attribution_data`): the `fulfillment_payload` the final node returns to the
//! origin in `update_fulfill_htlc`, and the attribution data of a success. The final node encrypts a
//! `fulfillment_payload_tlvs` stream (`padding`, type 1, plus the caller's records) with ChaCha20-Poly1305 under the
//! `fulfillment` key of its shared secret (zero nonce, empty associated data); every intermediate node obfuscates
//! the result with its `ammag` stream like a failure packet; the origin peels the layers and decrypts. The attribution
//! HMACs of intermediate nodes cover the payload as they received it; the final node's do not (`attribution.zig`).
//! A payload is at most 32768 bytes, tag included.

const std = @import("std");
const ChaChaPoly = std.crypto.aead.chacha_poly.ChaCha20Poly1305;
const keyderive = @import("keyderive.zig");
const burn = @import("burn.zig");
const bigsize = @import("bigsize.zig");
const attribution = @import("attribution.zig");
const failure = @import("failure.zig");

pub const tag_len = ChaChaPoly.tag_length;
/// BOLT#4: the `fulfillment_payload` limit.
pub const max_payload_len = 32768;
/// The padded plaintext is a multiple of this, and at least this long.
pub const block_len = 256;
/// `fulfillment_payload_tlvs` type of `padding`.
pub const padding_type = 1;

const burn_len = 8 * 1024;

pub const CreateError = error{
    /// The padded payload would exceed `max_payload_len`.
    PayloadTooLong,
    /// `out` is shorter than the payload.
    OutputTooSmall,
    /// `tlvs` starts with a type of at most 1 (`padding` is added by `create`) or is not parseable at its first record.
    InvalidTlvs,
};

/// The padded plaintext length for `extra` bytes of the caller's records: the smallest multiple of 256 that fits
/// `extra` plus a `padding` record (2 to 254 bytes, or from 257 on, nothing when the records already fill a multiple
/// of 256 exactly). Without 255 and 256 because the length of a `padding` record of 253 or more bytes grows by two.
fn plainLen(extra: usize) ?usize {
    var t: usize = block_len;
    while (t + tag_len <= max_payload_len) : (t += block_len) {
        if (t < extra) continue;
        const p = t - extra;
        if (p == 0 or (p >= 2 and p <= 254) or p >= 257) return t;
    }
    return null;
}

/// Total length of the `fulfillment_payload` `create` builds for `tlvs_len` bytes of records, null when too long.
pub fn payloadLen(tlvs_len: usize) ?usize {
    return (plainLen(tlvs_len) orelse return null) + tag_len;
}

/// The final node's payload: `padding` record, then `tlvs` (a serialized TLV stream of the caller's records, types above 1
/// in ascending order; only the first record is looked at), padded to a multiple of 256 bytes (exactly 256 when possible),
/// encrypted. Not obfuscated with `ammag` (the final node does not). Writes into `out`, returns the used prefix.
pub fn create(out: []u8, shared_secret: *const [32]u8, tlvs: []const u8) CreateError![]u8 {
    if (tlvs.len > 0) {
        const t = bigsize.read(tlvs) catch return error.InvalidTlvs;
        if (t.value <= padding_type) return error.InvalidTlvs;
    }
    const plain = plainLen(tlvs.len) orelse return error.PayloadTooLong;
    if (out.len < plain + tag_len) return error.OutputTooSmall;
    burn.run(burn_len, void, createBody, .{ out[0 .. plain + tag_len], shared_secret, tlvs });
    return out[0 .. plain + tag_len];
}

fn createBody(buf: []u8, shared_secret: *const [32]u8, tlvs: []const u8) void {
    const plain = buf.len - tag_len;
    const p = plain - tlvs.len;
    var off: usize = 0;
    if (p > 0) {
        buf[0] = padding_type;
        const v = if (p <= 254) p - 2 else p - 4;
        off = 1 + bigsize.write(v, buf[1..]).len;
        @memset(buf[off..][0..v], 0);
        off += v;
    }
    @memcpy(buf[off..plain], tlvs);
    var key: [32]u8 = undefined;
    keyderive.generateKey(&key, .fulfillment, shared_secret);
    const nonce: [ChaChaPoly.nonce_length]u8 = @splat(0);
    ChaChaPoly.encrypt(buf[0..plain], buf[plain..][0..tag_len], buf[0..plain], "", nonce, key);
    std.crypto.secureZero(u8, &key);
}

pub const RelayError = error{PayloadTooLong};

/// An intermediate node: transforms and updates the attribution data (when `attr` is given: `attr_present` as in
/// `failure.forwardAttributed`; its HMACs cover `payload` as received, when there is one) and obfuscates `payload`,
/// if any, in place with this node's `ammag` stream. A payload over 32768 bytes is a protocol violation (BOLT#2) and refused.
pub fn relay(payload: ?[]u8, attr: ?*attribution.Data, attr_present: bool, shared_secret: *const [32]u8, hold_time: u32) RelayError!void {
    if (payload) |p| if (p.len > max_payload_len) return error.PayloadTooLong;
    if (attr) |a| attribution.update(a, attr_present, if (payload) |p| p else &.{}, shared_secret, hold_time);
    if (payload) |p| _ = failure.forward(p, shared_secret);
}

/// The final node's attribution data of a success (its HMACs do not cover the payload).
pub fn finalAttribution(attr: *attribution.Data, shared_secret: *const [32]u8, hold_time: u32) void {
    attribution.initialize(attr, &.{}, shared_secret, hold_time);
}

pub const Ignored = enum {
    /// Shorter than the Poly1305 tag.
    too_short,
    /// Over 32768 bytes.
    too_long,
    /// The Poly1305 tag is invalid.
    bad_tag,
    /// The decrypted stream has malformed lengths, duplicate or unordered types, or an unknown even type.
    malformed_tlvs,
};

pub const Payload = union(enum) {
    /// There was no payload.
    absent,
    /// The decrypted `fulfillment_payload_tlvs` (including `padding`), a view into the buffer given to `open`; iterate with `records`.
    tlvs: []const u8,
    /// BOLT#4: "MUST ignore" the payload.
    ignored: Ignored,
};

pub const Opened = struct {
    payload: Payload,
    report: attribution.Report,
};

pub const OpenError = error{EmptyRoute};

/// The origin: peels every intermediate hop's `ammag` layer off `payload` (in place; `secrets[i]` belongs to hop `i`,
/// the last one is the final node), verifies the attribution data (when given) hop by hop, the intermediate hops
/// over the payload as that hop received it, the final hop without it, and decrypts the payload with the final node's
/// `fulfillment` key. The plaintext replaces the ciphertext in `payload`.
pub fn open(payload: ?[]u8, attr: ?*const attribution.Data, secrets: []const [32]u8) OpenError!Opened {
    if (secrets.len == 0) return error.EmptyRoute;
    return burn.run(burn_len, Opened, openBody, .{ payload, attr, secrets });
}

fn openBody(payload: ?[]u8, attr: ?*const attribution.Data, secrets: []const [32]u8) Opened {
    const last = secrets.len - 1;
    var ignored: ?Ignored = null;
    if (payload) |p| if (p.len > max_payload_len) {
        ignored = .too_long;
    };
    const zero: attribution.Data = @splat(0);
    var v = attribution.Verifier.init(attr orelse &zero, secrets.len);
    for (secrets, 0..) |*ss, i| {
        var covered: []const u8 = &.{};
        if (payload) |p| if (ignored == null and i < last) {
            _ = failure.forward(p, ss);
            covered = p;
        };
        if (attr != null) v.step(covered, ss);
    }
    const report = v.report();
    const p = payload orelse return .{ .payload = .absent, .report = report };
    if (ignored) |ig| return .{ .payload = .{ .ignored = ig }, .report = report };
    if (p.len < tag_len) return .{ .payload = .{ .ignored = .too_short }, .report = report };
    var key: [32]u8 = undefined;
    keyderive.generateKey(&key, .fulfillment, &secrets[last]);
    const n = p.len - tag_len;
    const nonce: [ChaChaPoly.nonce_length]u8 = @splat(0);
    const res = ChaChaPoly.decrypt(p[0..n], p[0..n], p[n..][0..tag_len].*, "", nonce, key);
    std.crypto.secureZero(u8, &key);
    res catch return .{ .payload = .{ .ignored = .bad_tag }, .report = report };
    if (!validTlvs(p[0..n])) return .{ .payload = .{ .ignored = .malformed_tlvs }, .report = report };
    return .{ .payload = .{ .tlvs = p[0..n] }, .report = report };
}

pub const Record = struct { type: u64, value: []const u8 };

/// Iterates the records of a validated stream, skipping `padding`.
pub const Records = struct {
    rest: []const u8,

    pub fn next(self: *Records) ?Record {
        while (self.rest.len > 0) {
            const t = bigsize.read(self.rest) catch return null;
            const l = bigsize.read(self.rest[t.len..]) catch return null;
            const head = t.len + l.len;
            if (l.value > self.rest.len - head) return null;
            const value = self.rest[head..][0..@intCast(l.value)];
            self.rest = self.rest[head + value.len ..];
            if (t.value != padding_type) return .{ .type = t.value, .value = value };
        }
        return null;
    }
};

pub fn records(tlvs: []const u8) Records {
    return .{ .rest = tlvs };
}

/// BOLT#1 TLV stream rules for `fulfillment_payload_tlvs`: canonical lengths inside the stream, strictly ascending
/// types, no unknown even type (only `padding` is known).
pub fn validTlvs(stream: []const u8) bool {
    var rest = stream;
    var prev: ?u64 = null;
    while (rest.len > 0) {
        const t = bigsize.read(rest) catch return false;
        const l = bigsize.read(rest[t.len..]) catch return false;
        const head = t.len + l.len;
        if (l.value > rest.len - head) return false;
        if (prev) |pv| if (t.value <= pv) return false;
        if (t.value % 2 == 0) return false;
        prev = t.value;
        rest = rest[head + @as(usize, @intCast(l.value)) ..];
    }
    return true;
}
