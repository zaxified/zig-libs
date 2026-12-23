// SPDX-License-Identifier: MIT

//! quic-crypto.headerprot — RFC 9001 §5.4 header protection: the QUIC-specific
//! masking of the first-byte low bits and the Packet Number field, applied on
//! top of packet protection (§5.3) using a 16-byte ciphertext SAMPLE and a
//! `hp` key that never changes across key updates (§6.1). Engine-agnostic:
//! the caller supplies the packet bytes, the `hp` key, the sample, and the
//! packet-number offset — no packet parsing here beyond the first byte's low
//! bits.
//!
//! **Implemented and KAT-validated** against RFC 9001 Appendix A.2/A.3/A.5:
//! the `sanity` tests drive the mask + XOR through `std.crypto` directly
//! (independent oracle), and the API tests drive the same vectors through
//! `computeMask*`/`apply`/`remove` byte-exact — including the receive-side
//! pn_len recovery and the apply/remove round-trip.
//!
//! **Mirrors `dtls/src/aead.zig`'s `encryptSequenceNumberAes`
//! (`AES-ECB(key, sample)`) and `encryptSequenceNumberChaCha20`
//! (`ChaCha20(key, counter=sample[0..4] LE, nonce=sample[4..16])` of zero
//! bytes)** — the SAME two mask primitives. The QUIC variant differs in the
//! XOR STEP: DTLS §4.2.3 masks only the on-wire sequence-number bytes; QUIC
//! §5.4 ALSO masks the low bits of the packet's FIRST byte (4 bits for a long
//! header, 5 for a short header — `mask[0] & 0x0f` / `& 0x1f`) and the
//! packet-number bytes are a VARIABLE 1..4 length. No dtls code is imported
//! or copied (deps `.{}`, std-only); re-expressed QUIC-shaped — see
//! SPEC.md/NOTICE.
//!
//! **The receive-side ordering hazard (§5.4.1).** On `apply` (send) the PN
//! length is known. On `remove` (receive) it is NOT — the low 2 bits of the
//! first byte that encode `pn_length = (first_byte & 0x03) + 1` are
//! THEMSELVES masked. So `remove` MUST: (1) unmask the first byte, (2) read
//! `pn_length` from its now-cleartext low 2 bits, (3) unmask exactly that
//! many PN bytes. `apply` and `remove` are otherwise the same XOR
//! (self-inverse), differing only in this ordering; getting it wrong yields
//! a wrong PN and a downstream AEAD-open failure.

const std = @import("std");
const burn = @import("burn.zig");
const aesct = @import("aesct");

/// The sample is a `[16]u8` parameter of `computeMaskAes`/`computeMaskChaCha20`,
/// taken by the caller, so a too-short sample cannot reach `apply`/`remove`.
pub const HeaderProtectionError = error{
    /// The masked packet-number length (1..4) would run past the packet end.
    PacketTooShort,
    /// `hp_key` is not as long as the suite's header-protection key.
    InvalidKeyLength,
    /// `apply` was given a packet-number length outside 1..4.
    InvalidPacketNumberLength,
};

/// RFC 9001 §5.4: whether the packet uses a long or short header — selects
/// how many low bits of the first byte are masked (long = 4, short = 5) and
/// is derivable from the first byte's high bit (`0x80` set = long header,
/// per RFC 9000). Carried explicitly so this module never needs to parse a
/// full header.
pub const HeaderForm = enum { long, short };

/// The 5-byte header-protection mask RFC 9001 §5.4.1 XORs into the header.
/// `mask[0]`'s low bits go into the first byte; `mask[1..1+pn_len]` into the
/// packet-number bytes (unused mask bytes for a <4-byte PN are discarded).
pub const Mask = [5]u8;

/// RFC 9001 §5.4.3, AES suites (AEAD_AES_128_GCM / AEAD_AES_256_GCM):
/// `mask = AES-ECB(hp_key, sample)`, first 5 bytes. `hp_key` is 16 (AES-128)
/// or 32 (AES-256) bytes, any other length is `error.InvalidKeyLength`; `sample`
/// is the 16-byte ciphertext window.
///
/// Mirrors `dtls.aead.encryptSequenceNumberAes`'s single-block
/// `std.crypto.core.aes.Aes128/Aes256.initEnc(key).encrypt(...)` — same
/// AES-ECB primitive; QUIC keeps 5 mask bytes (vs DTLS's 2).
pub fn computeMaskAes(hp_key: []const u8, sample: [16]u8) HeaderProtectionError!Mask {
    return switch (hp_key.len) {
        16 => burn.run(burn.packet_burn, Mask, maskAes128Body, .{ hp_key[0..16], &sample }),
        32 => burn.run(burn.packet_burn, Mask, maskAes256Body, .{ hp_key[0..32], &sample }),
        else => error.InvalidKeyLength,
    };
}

fn maskAes128Body(key: *const [16]u8, sample: *const [16]u8) Mask {
    var block: [16]u8 = undefined;
    // `aesct`, not std's `initEnc`: std's software key expansion indexes its
    // S-box by key bytes; aesct builds the same context table-free.
    var ctx: aesct.Aes128.EncryptCtx = undefined;
    aesct.Aes128.initEncInto(&ctx, key);
    defer std.crypto.secureZero(u8, std.mem.asBytes(&ctx));
    ctx.encrypt(&block, sample);
    return block[0..5].*;
}

fn maskAes256Body(key: *const [32]u8, sample: *const [16]u8) Mask {
    var block: [16]u8 = undefined;
    var ctx: aesct.Aes256.EncryptCtx = undefined;
    aesct.Aes256.initEncInto(&ctx, key);
    defer std.crypto.secureZero(u8, std.mem.asBytes(&ctx));
    ctx.encrypt(&block, sample);
    return block[0..5].*;
}

/// RFC 9001 §5.4.4, ChaCha20 suite (AEAD_CHACHA20_POLY1305):
/// `mask = ChaCha20(hp_key, counter = sample[0..4] little-endian,
/// nonce = sample[4..16], plaintext = 5 zero bytes)`. `hp_key` is 32 bytes, any
/// other length is `error.InvalidKeyLength`.
///
/// Mirrors `dtls.aead.encryptSequenceNumberChaCha20`'s
/// `std.crypto.stream.chacha.ChaCha20IETF.stream(...)` with the counter from
/// `sample[0..4]` LE and nonce from `sample[4..16]` — same primitive; QUIC
/// keeps 5 keystream bytes.
pub fn computeMaskChaCha20(hp_key: []const u8, sample: [16]u8) HeaderProtectionError!Mask {
    if (hp_key.len != 32) return error.InvalidKeyLength;
    return burn.run(burn.packet_burn, Mask, computeMaskChaCha20Body, .{ hp_key[0..32], sample });
}

fn computeMaskChaCha20Body(hp_key: *const [32]u8, sample: [16]u8) Mask {
    const counter = std.mem.readInt(u32, sample[0..4], .little);
    const chacha_nonce: [12]u8 = sample[4..16].*;
    var keystream: [5]u8 = @as([5]u8, @splat(0));
    std.crypto.stream.chacha.ChaCha20IETF.stream(&keystream, counter, hp_key.*, chacha_nonce);
    return keystream;
}

/// A header-protection key with its AES key schedule kept between packets.
/// `computeMaskAes` expands (and wipes) the schedule for every packet; here
/// `init*` does it once and `mask` costs one AES block (or one ChaCha20
/// block, which has no schedule). Same masks as the two functions above.
///
/// One per direction and per encryption level that has traffic secrets. A key
/// update does NOT change it (RFC 9001 §6.1), so it lives apart from the
/// packet-protection key (`suite.PacketKey`), which does change.
///
/// It holds the expanded key, a secret: init it in place, never copy it, and
/// `wipe` it where the keys of its level are discarded. After `init*` it is
/// read only, so threads may share it.
pub const HeaderKey = union(enum) {
    aes128: aesct.Aes128.EncryptCtx,
    aes256: aesct.Aes256.EncryptCtx,
    chacha20: [32]u8,

    /// `out` ← the AES mask key (RFC 9001 §5.4.3): 16 octets are AES-128, 32
    /// are AES-256, any other length is `error.InvalidKeyLength` and leaves
    /// `out` as it was.
    pub fn initAes(out: *HeaderKey, hp_key: []const u8) HeaderProtectionError!void {
        switch (hp_key.len) {
            16 => burn.run(burn.packet_burn, void, initAes128Body, .{ out, hp_key[0..16] }),
            32 => burn.run(burn.packet_burn, void, initAes256Body, .{ out, hp_key[0..32] }),
            else => return error.InvalidKeyLength,
        }
    }

    fn initAes128Body(out: *HeaderKey, key: *const [16]u8) void {
        out.* = .{ .aes128 = undefined };
        aesct.Aes128.initEncInto(&out.aes128, key);
    }

    fn initAes256Body(out: *HeaderKey, key: *const [32]u8) void {
        out.* = .{ .aes256 = undefined };
        aesct.Aes256.initEncInto(&out.aes256, key);
    }

    /// `out` ← the ChaCha20 mask key (RFC 9001 §5.4.4): 32 octets, any other
    /// length is `error.InvalidKeyLength` and leaves `out` as it was.
    pub fn initChaCha20(out: *HeaderKey, hp_key: []const u8) HeaderProtectionError!void {
        if (hp_key.len != 32) return error.InvalidKeyLength;
        burn.run(burn.mask_burn, void, initChaCha20Body, .{ out, hp_key[0..32] });
    }

    fn initChaCha20Body(out: *HeaderKey, key: *const [32]u8) void {
        out.* = .{ .chacha20 = undefined };
        @memcpy(&out.chacha20, key);
    }

    /// The mask for the 16 octets of ciphertext at `pn_offset + 4` (§5.4.2),
    /// to hand to `apply` or `remove`.
    pub fn mask(self: *const HeaderKey, sample: *const [16]u8) Mask {
        return switch (self.*) {
            .aes128 => |*c| burn.run(burn.mask_burn, Mask, blockBody, .{ aesct.Aes128.EncryptCtx, c, sample }),
            .aes256 => |*c| burn.run(burn.mask_burn, Mask, blockBody, .{ aesct.Aes256.EncryptCtx, c, sample }),
            .chacha20 => |*k| burn.run(burn.mask_chacha_burn, Mask, computeMaskChaCha20Body, .{ k, sample.* }),
        };
    }

    fn blockBody(comptime Ctx: type, ctx: *const Ctx, sample: *const [16]u8) Mask {
        var block: [16]u8 = undefined;
        ctx.encrypt(&block, sample);
        return block[0..5].*;
    }

    /// Zero every octet, unused ones of the union included. Not usable
    /// afterwards.
    pub fn wipe(self: *HeaderKey) void {
        std.crypto.secureZero(u8, std.mem.asBytes(self));
    }
};

/// RFC 9001 §5.4.1, SEND side (PN length known): apply `mask` to `packet` in
/// place. `pn_offset` is the byte index where the Packet Number field starts;
/// `pn_len` is its on-wire length (1..4, else `error.InvalidPacketNumberLength`
/// with `packet` untouched). For `form == .long`,
/// `packet[0] ^= mask[0] & 0x0f`; for `.short`, `& 0x1f`. Then
/// `packet[pn_offset + i] ^= mask[1 + i]` for `i in 0..pn_len`.
///
/// The mask is `computeMaskAes`/`computeMaskChaCha20` of the sample taken at
/// `pn_offset + 4` (§5.4.2 — the PN is treated as its maximum 4-byte length
/// for sampling regardless of its real length).
pub fn apply(
    packet: []u8,
    form: HeaderForm,
    pn_offset: usize,
    pn_len: usize,
    mask: Mask,
) HeaderProtectionError!void {
    if (pn_len < 1 or pn_len > 4) return error.InvalidPacketNumberLength;
    if (packet.len == 0 or pn_offset > packet.len or pn_len > packet.len - pn_offset)
        return error.PacketTooShort;
    packet[0] ^= mask[0] & firstByteMask(form);
    for (0..pn_len) |i| packet[pn_offset + i] ^= mask[1 + i];
}

/// The number of packet-number bytes `remove` unmasked (1..4), returned so
/// the caller knows the field length for packet-number reconstruction.
pub const Removed = struct { pn_len: usize };

/// RFC 9001 §5.4.1, RECEIVE side (PN length UNKNOWN until the first byte is
/// unmasked). Models the §5.4.1 ordering hazard:
///   1. unmask the first byte (`packet[0] ^= mask[0] & 0x0f`/`0x1f`),
///   2. read `pn_len = (packet[0] & 0x03) + 1` from the now-cleartext low bits,
///   3. unmask exactly `pn_len` packet-number bytes.
/// `mask` is computed from the sample at `pn_offset + 4` (the sample is
/// taken BEFORE any unmasking — it is ciphertext). Returns the recovered
/// `pn_len`. XOR is self-inverse, so the only difference from `apply` is that
/// `pn_len` is discovered here rather than supplied.
pub fn remove(
    packet: []u8,
    form: HeaderForm,
    pn_offset: usize,
    mask: Mask,
) HeaderProtectionError!Removed {
    if (packet.len == 0) return error.PacketTooShort;
    // 1. Unmask the first byte — the PN-length bits are still masked before
    //    this step, so it MUST come first (the §5.4.1 ordering hazard).
    packet[0] ^= mask[0] & firstByteMask(form);
    // 2. Only NOW are the low 2 bits cleartext; read the PN length.
    const pn_len: usize = @as(usize, packet[0] & 0x03) + 1;
    // 3. Unmask exactly that many PN bytes.
    if (pn_offset > packet.len or pn_len > packet.len - pn_offset) {
        packet[0] ^= mask[0] & firstByteMask(form); // restore — fail atomically
        return error.PacketTooShort;
    }
    for (0..pn_len) |i| packet[pn_offset + i] ^= mask[1 + i];
    return .{ .pn_len = pn_len };
}

/// RFC 9001 §5.4.1: how many low bits of the first byte are protected —
/// 4 for a long header (`0x0f`), 5 for a short header (`0x1f`, which also
/// covers the Key Phase bit).
fn firstByteMask(form: HeaderForm) u8 {
    return switch (form) {
        .long => 0x0f,
        .short => 0x1f,
    };
}

// ── tests ────────────────────────────────────────────────────────────────
//
// RFC 9001 Appendix A.2 (client Initial, long header, AES-ECB mask, 4-byte
// PN), A.3 (server Initial, long header, 2-byte PN), A.5 (short header,
// ChaCha20 mask, 3-byte PN). Every hex constant was extracted verbatim from
// https://www.rfc-editor.org/rfc/rfc9001.txt and cross-checked against the
// `cryptography` package (AES-ECB / raw ChaCha20) before commit.

const testing = std.testing;

// ── fuzz: `remove` (receive-side header unprotection), never panic ────────
//
// `remove` is the very first thing this repo's QUIC stack would do to a
// packet off the wire — BEFORE the AEAD tag is checked (packet protection
// removal, §5.3, comes after header protection removal, §5.4). Every byte
// `remove` touches (`packet`, `pn_offset`) is attacker-controlled at that
// point: `pn_offset` is derived from the long/short header's own
// (also-unauthenticated) connection-ID length field. The self-discovered
// `pn_len` (read from the packet's own first byte AFTER this function
// unmasks it) is exactly the kind of "attacker picks the field width" input
// this harness is built to reach — a fixed `pn_offset` alone would only ever
// exercise 4 of the 4 possible `pn_len` values by luck; here `pn_offset` is
// fuzzed too so short/zero-length PN windows and windows that hang off the
// end of `packet` are both hit deliberately.

const fuzzseed = @import("testkit").fuzz;

/// 64 packet octets after a 7-octet script prefix — three times the longest
/// header this module quotes (the 22-octet RFC A.2 client Initial), and
/// enough for `pn_offset` to sit inside, at, and past the end.
const hp_packet_len = 64;
/// `form`, `pn_offset`, then the five `Mask` octets.
const hp_script_len = 7;

/// The four arguments `remove` takes, read out of ONE drawn slice.
///
/// ⛔ They used to be four separate draws made AFTER `smith.bytes(&packet)`,
/// which is fatal on a corpus replay: `bytes` consumes `@min(buf.len, in.len)`
/// octets, and every draw after that finds an exhausted input and returns its
/// minimum. So `len` was 0, `smith.value(bool)` was false, `pn_offset` was 0
/// and the mask memset to zero — `remove` was called as
/// `remove(&.{}, .short, 0, .{0,0,0,0,0})` on every input this lane can
/// carry, and returned `error.PacketTooShort` from its first line. Measured
/// 2026-09-07: `firstByteMask` had never been evaluated, the §5.4.1 pn_len
/// recovery this whole module is about had never run once, and the harness's
/// own comment about `pn_offset` being "fuzzed too so short/zero-length PN
/// windows and windows that hang off the end of `packet` are both hit
/// deliberately" was false when it was written.
const RemoveInput = struct {
    form: HeaderForm,
    pn_offset: usize,
    mask: Mask,
    packet: []u8,
};

fn removeInput(raw: []u8) RemoveInput {
    var out: RemoveInput = .{
        .form = .short,
        .pn_offset = 0,
        .mask = .{ 0, 0, 0, 0, 0 },
        .packet = raw[0..0],
    };
    if (raw.len >= 1) out.form = if (raw[0] & 1 == 1) .long else .short;
    // Deliberately a whole octet: `pn_offset` reaches 255 against a packet of
    // at most 64, because a peer's connection-ID length field can claim
    // anything and the offset is derived from it before anything is
    // authenticated.
    if (raw.len >= 2) out.pn_offset = raw[1];
    if (raw.len >= hp_script_len) out.mask = raw[2..hp_script_len].*;
    if (raw.len > hp_script_len) out.packet = raw[hp_script_len..];
    return out;
}

/// Seeds are `form, pn_offset, mask[5]` then the packet octets. The RFC 9001
/// Appendix A vectors appear with their real masks and offsets, so the target
/// walks the receive path over headers that actually unprotect.
const remove_seeds = [_][]const u8{
    fuzzseed.seedHex(""), // the empty script: `remove(&.{}, .short, 0, zeroes)`, which is all this target ever ran
    fuzzseed.seedHex("01" ++ "12" ++ "437b9aec36" ++ "c000000001088394c8f03e5157080000449e7b9aec34"), // ⭐ RFC A.2 client Initial, long, pn_offset 18, real mask → pn_len 4
    fuzzseed.seedHex("01" ++ "12" ++ "2ec0d8356a" ++ "cf000000010008f067a5502a4262b5004075c0d9"), // ⭐ RFC A.3 server Initial, long, pn_offset 18 → pn_len 2
    fuzzseed.seedHex("00" ++ "01" ++ "aefefe7d03" ++ "4cfe4189"), // ⭐ RFC A.5 short header, pn_offset 1 → pn_len 3
    fuzzseed.seedHex("01" ++ "01" ++ "aefefe7d03" ++ "4cfe4189"), // the same bytes read as a LONG header: 4 mask bits, not 5, so a different pn_len
    fuzzseed.seedHex("00" ++ "00" ++ "0000000000" ++ "00"), // a one-octet packet: pn_len 1 exactly fills it
    fuzzseed.seedHex("00" ++ "01" ++ "0000000000" ++ "00"), // ⭐ pn_offset 1 against a one-octet packet: the atomic-restore path
    fuzzseed.seedHex("00" ++ "00" ++ "1f00000000" ++ "03"), // ⭐ the mask itself sets the low bits: unmasked first byte 0x1c → pn_len 1
    fuzzseed.seedHex("01" ++ "00" ++ "0f00000000" ++ "03"), // the same mask octet through the LONG 0x0f: 0x0c → pn_len 1
    fuzzseed.seedHex("00" ++ "00" ++ "0300000000" ++ "00" ++ "ffffffff"), // unmasked first byte 0x03 → the maximum pn_len 4
    fuzzseed.seedHex("00" ++ "ff" ++ "0000000000" ++ "0102030405"), // pn_offset 255, far past the packet: PacketTooShort after the restore
    fuzzseed.seedHex("00" ++ "04" ++ "0000000000" ++ "03000000"), // pn_offset at exactly packet.len: the boundary of `pn_offset > packet.len`
    fuzzseed.seedHex("01" ++ "12" ++ "437b9aec36"), // the script with NO packet: length 0, the first-line refusal, kept on purpose
    fuzzseed.seedHex("01" ++ "10" ++ "ffffffffff" ++ strRepeat("ff", hp_packet_len)), // ⭐ a full-buffer packet of 0xff with an all-ones mask
};

test "fuzz: remove never panics on arbitrary packet bytes / offsets / masks" {
    try testing.fuzz({}, fuzzRemove, .{ .corpus = &remove_seeds });
}

fn fuzzRemove(_: void, smith: *std.testing.Smith) !void {
    var raw: [hp_script_len + hp_packet_len]u8 = undefined;
    // ⚠ ONE draw. See `RemoveInput` for what the four separate draws did.
    const n: usize = smith.slice(&raw);
    const in = removeInput(raw[0..n]);
    _ = remove(in.packet, in.form, in.pn_offset, in.mask) catch {};
}

test "corpus: every seed reaches remove, and the pn_len values recovered are pinned" {
    // ⭐ "Did it succeed" is not the number to pin: `remove` succeeds on a
    // single zero octet, which is close to the degenerate input. The numbers
    // the collapsed harness could not produce are the PN lengths RECOVERED —
    // step 2 of the §5.4.1 ordering hazard — and the count of long-header
    // seeds, since `firstByteMask(.long)` had never been evaluated at all.
    var nonempty: usize = 0;
    var accepted: usize = 0;
    var long_form: usize = 0;
    var pn_len_seen = @as([4]bool, @splat(false));
    var pn_octets: usize = 0;
    for (remove_seeds) |sd| {
        var smith: std.testing.Smith = .{ .in = sd };
        var raw: [hp_script_len + hp_packet_len]u8 = undefined;
        const n: usize = smith.slice(&raw);
        if (n != 0) nonempty += 1;
        const in = removeInput(raw[0..n]);
        if (in.form == .long) long_form += 1;
        const r = remove(in.packet, in.form, in.pn_offset, in.mask) catch continue;
        accepted += 1;
        pn_octets += r.pn_len;
        pn_len_seen[r.pn_len - 1] = true;
    }
    // One seed is deliberately the empty script.
    try testing.expectEqual(remove_seeds.len - 1, nonempty);
    // Measured 2026-09-07. Before the draws were restructured: 0 non-empty,
    // 0 accepted, 0 long-header rounds, no pn_len ever recovered.
    try testing.expectEqual(@as(usize, 9), accepted);
    try testing.expectEqual(@as(usize, 6), long_form);
    try testing.expectEqual(@as(usize, 20), pn_octets);
    // All four on-wire PN lengths, which is what "the attacker picks the
    // field width" means here.
    for (pn_len_seen) |seen| try testing.expect(seen);
}

fn hexTo(comptime n: usize, s: []const u8) [n]u8 {
    var out: [n]u8 = undefined;
    _ = std.fmt.hexToBytes(&out, s) catch unreachable;
    return out;
}

// App. A.2 client Initial (long header): hp key, 16-byte sample, first 5
// mask bytes, unprotected header, protected (post-apply) header. PN length 4,
// pn_offset 18 (the header is 22 bytes: 18 header bytes + 4 PN bytes).
const rfc_client_hp = hexTo(16, "9f50449e04a0e810283a1e9933adedd2");
const rfc_client_sample = hexTo(16, "d1b1c98dd7689fb8ec11d242b123dc9b");
const rfc_client_mask = hexTo(5, "437b9aec36");
const rfc_client_header_plain = hexTo(22, "c300000001088394c8f03e5157080000449e00000002");
const rfc_client_header_prot = hexTo(22, "c000000001088394c8f03e5157080000449e7b9aec34");

// App. A.3 server Initial (long header): 2-byte PN, pn_offset 18 (header 20
// bytes = 18 + 2 PN).
const rfc_server_hp = hexTo(16, "c206b8d9b9f0f37644430b490eeaa314");
const rfc_server_sample = hexTo(16, "2cd0991cd25b0aac406a5816b6394100");
const rfc_server_mask = hexTo(5, "2ec0d8356a");
const rfc_server_header_plain = hexTo(20, "c1000000010008f067a5502a4262b50040750001");
const rfc_server_header_prot = hexTo(20, "cf000000010008f067a5502a4262b5004075c0d9");

// App. A.5 short header: ChaCha20 mask, 3-byte PN, pn_offset 1 (empty DCID,
// header 4 bytes = 1 + 3 PN).
const rfc_a5_hp = hexTo(32, "25a282b9e82f06f21f488917a4fc8f1b73573685608597d0efcb076b0ab7a7a4");
const rfc_a5_sample = hexTo(16, "5e5cd55c41f69080575d7999c25a5bfb");
const rfc_a5_mask = hexTo(5, "aefefe7d03");
const rfc_a5_header_plain = hexTo(4, "4200bff4");
const rfc_a5_header_prot = hexTo(4, "4cfe4189");

fn aesEcbMask5(hp: [16]u8, sample: [16]u8) [5]u8 {
    var block: [16]u8 = undefined;
    std.crypto.core.aes.Aes128.initEnc(hp).encrypt(&block, &sample);
    return block[0..5].*;
}

test "sanity: App. A.2/A.3 AES-ECB mask matches RFC (std.crypto directly)" {
    try testing.expectEqualSlices(u8, &rfc_client_mask, &aesEcbMask5(rfc_client_hp, rfc_client_sample));
    try testing.expectEqualSlices(u8, &rfc_server_mask, &aesEcbMask5(rfc_server_hp, rfc_server_sample));
}

test "sanity: App. A.5 ChaCha20 mask matches RFC (std.crypto directly)" {
    const counter = std.mem.readInt(u32, rfc_a5_sample[0..4], .little);
    const chacha_nonce: [12]u8 = rfc_a5_sample[4..16].*;
    var keystream: [5]u8 = @as([5]u8, @splat(0));
    std.crypto.stream.chacha.ChaCha20IETF.stream(&keystream, counter, rfc_a5_hp, chacha_nonce);
    try testing.expectEqualSlices(u8, &rfc_a5_mask, &keystream);
}

test "sanity: App. A.2 long-header apply (4 first-byte bits, 4 PN bytes) matches RFC" {
    var pkt = rfc_client_header_plain;
    pkt[0] ^= rfc_client_mask[0] & 0x0f; // long header: 4 bits
    inline for (0..4) |i| pkt[18 + i] ^= rfc_client_mask[1 + i];
    try testing.expectEqualSlices(u8, &rfc_client_header_prot, &pkt);
}

test "sanity: App. A.3 long-header apply (2 PN bytes) matches RFC" {
    var pkt = rfc_server_header_plain;
    pkt[0] ^= rfc_server_mask[0] & 0x0f;
    inline for (0..2) |i| pkt[18 + i] ^= rfc_server_mask[1 + i];
    try testing.expectEqualSlices(u8, &rfc_server_header_prot, &pkt);
}

test "sanity: App. A.5 short-header apply (5 first-byte bits, 3 PN bytes) matches RFC" {
    var pkt = rfc_a5_header_plain;
    pkt[0] ^= rfc_a5_mask[0] & 0x1f; // short header: 5 bits
    inline for (0..3) |i| pkt[1 + i] ^= rfc_a5_mask[1 + i];
    try testing.expectEqualSlices(u8, &rfc_a5_header_prot, &pkt);
}

test "sanity: receive-side ordering — pn_len read from unmasked first byte (App. A.5)" {
    // Prove the §5.4.1 hazard: unmask the first byte, THEN the low 2 bits
    // give pn_len. For A.5 the protected first byte is 0x4c; unmasking with
    // (mask[0] & 0x1f) restores 0x42, whose low 2 bits => pn_len 3.
    var first = rfc_a5_header_prot[0];
    first ^= rfc_a5_mask[0] & 0x1f;
    try testing.expectEqual(@as(u8, 0x42), first);
    try testing.expectEqual(@as(usize, 3), (first & 0x03) + 1);
}

test "computeMaskAes: a 32-byte key is AES-256-ECB (value from OpenSSL)" {
    // The A.5 hp key and sample under AES-256-ECB, first five bytes: computed
    // with OpenSSL (python `cryptography`), not by this module's code path.
    try testing.expectEqualSlices(u8, &hexTo(5, "e58ceeaf9d"), &try computeMaskAes(&rfc_a5_hp, rfc_a5_sample));
}

test "computeMaskAes: App. A.2 client + A.3 server" {
    try testing.expectEqualSlices(u8, &rfc_client_mask, &try computeMaskAes(&rfc_client_hp, rfc_client_sample));
    try testing.expectEqualSlices(u8, &rfc_server_mask, &try computeMaskAes(&rfc_server_hp, rfc_server_sample));
    // AES-256 dispatch: no published RFC vector, so prove structurally that a
    // 32-byte hp key routes to Aes256 (differs from Aes128 of the same low half).
    var hp32: [32]u8 = undefined;
    for (&hp32, 0..) |*b, i| b.* = @intCast(i);
    const m256 = try computeMaskAes(&hp32, rfc_client_sample);
    const m128 = try computeMaskAes(hp32[0..16], rfc_client_sample);
    try testing.expect(!std.mem.eql(u8, &m256, &m128));
}

test "computeMaskChaCha20: App. A.5" {
    try testing.expectEqualSlices(u8, &rfc_a5_mask, &try computeMaskChaCha20(&rfc_a5_hp, rfc_a5_sample));
}

test "apply: App. A.2 long + A.3 long + A.5 short header byte-exact" {
    var client = rfc_client_header_plain;
    try apply(&client, .long, 18, 4, rfc_client_mask);
    try testing.expectEqualSlices(u8, &rfc_client_header_prot, &client);

    var server = rfc_server_header_plain;
    try apply(&server, .long, 18, 2, rfc_server_mask);
    try testing.expectEqualSlices(u8, &rfc_server_header_prot, &server);

    var short = rfc_a5_header_plain;
    try apply(&short, .short, 1, 3, rfc_a5_mask);
    try testing.expectEqualSlices(u8, &rfc_a5_header_prot, &short);

    // PN field running past the packet end is a typed error, not a panic.
    var tiny = [_]u8{ 0xc3, 0x00 };
    try testing.expectError(error.PacketTooShort, apply(&tiny, .long, 1, 4, rfc_client_mask));
}

test "remove: App. A.5 recovers pn_len 3 + plaintext header; round-trips with apply" {
    // The ordering hazard, end to end: the protected first byte is 0x4c, whose
    // low 2 bits (0b00 => pn_len 1) are WRONG until unmasked; remove must
    // unmask byte 0 first, discover pn_len 3 from the cleartext 0x42, then
    // unmask exactly 3 PN bytes.
    var pkt = rfc_a5_header_prot;
    const r = try remove(&pkt, .short, 1, rfc_a5_mask);
    try testing.expectEqual(@as(usize, 3), r.pn_len);
    try testing.expectEqualSlices(u8, &rfc_a5_header_plain, &pkt);

    // Self-inverse round-trip: apply puts the protection back.
    try apply(&pkt, .short, 1, r.pn_len, rfc_a5_mask);
    try testing.expectEqualSlices(u8, &rfc_a5_header_prot, &pkt);

    // A.2 long header too: pn_len 4 recovered from the unmasked first byte.
    var long = rfc_client_header_prot;
    const rl = try remove(&long, .long, 18, rfc_client_mask);
    try testing.expectEqual(@as(usize, 4), rl.pn_len);
    try testing.expectEqualSlices(u8, &rfc_client_header_plain, &long);

    // Discovered PN running past the packet end fails atomically (typed
    // error, first byte restored to its protected value).
    var tiny = [_]u8{rfc_a5_header_prot[0]};
    try testing.expectError(error.PacketTooShort, remove(&tiny, .short, 1, rfc_a5_mask));
    try testing.expectEqual(rfc_a5_header_prot[0], tiny[0]);
}

// Mutation run 2026-10-05: `apply`'s two bounds had no test — every apply
// test uses an RFC packet that fits. Without the `pn_offset` bound the length
// subtraction underflows; with the `pn_len` bound one octet loose, apply
// writes one octet past the packet. Both must be PacketTooShort, and leave
// the packet untouched.
test "apply: pn_offset past the end and a PN running one octet past the end are PacketTooShort" {
    var pkt = [_]u8{ 0x40, 1, 2, 3, 4 };
    const mask: Mask = .{ 0xff, 0xff, 0xff, 0xff, 0xff };
    try testing.expectError(error.PacketTooShort, apply(&pkt, .short, pkt.len + 1, 1, mask));
    try testing.expectError(error.PacketTooShort, apply(&pkt, .short, 2, 4, mask)); // needs 6 octets
    try testing.expectEqualSlices(u8, &.{ 0x40, 1, 2, 3, 4 }, &pkt);
    try apply(&pkt, .short, 1, 4, mask); // exactly fits
}

/// Comptime string repetition; replaces the `**` operator removed in Zig 0.17.
inline fn strRepeat(comptime s: []const u8, comptime n: usize) *const [s.len * n:0]u8 {
    // One @splat + @bitCast, not a loop: a comptime loop writing into an
    // array var costs O(n^2) in Sema (40 000 bytes: 8.7 s; http's test
    // binary spent ~5 min in Sema on these, 2026-10-24).
    const rep_result = comptime blk: {
        const unit: [s.len]u8 = s[0..s.len].*;
        const grid: [n][s.len]u8 = @splat(unit);
        const flat: [s.len * n]u8 = @bitCast(grid);
        break :blk (flat ++ [_:0]u8{})[0 .. s.len * n :0].*;
    };
    return &rep_result;
}

test "sweep: a header-protection key of the wrong length is an error" {
    const key: [33]u8 = @splat(7);
    const sample: [16]u8 = @splat(1);
    for ([_]usize{ 0, 15, 17, 31, 33 }) |n|
        try testing.expectError(error.InvalidKeyLength, computeMaskAes(key[0..n], sample));
    for ([_]usize{ 0, 16, 31, 33 }) |n|
        try testing.expectError(error.InvalidKeyLength, computeMaskChaCha20(key[0..n], sample));
    _ = try computeMaskAes(key[0..16], sample);
    _ = try computeMaskChaCha20(key[0..32], sample);
}

test "sweep: a packet-number length outside 1..4 leaves the packet unchanged" {
    var pkt: [16]u8 = @splat(0xa5);
    const mask: Mask = @splat(0xff);
    for ([_]usize{ 0, 5, 6, std.math.maxInt(usize) }) |pn_len| {
        try testing.expectError(error.InvalidPacketNumberLength, apply(&pkt, .short, 1, pn_len, mask));
        try testing.expectEqualSlices(u8, &@as([16]u8, @splat(0xa5)), &pkt);
    }
    try apply(&pkt, .short, 1, 1, mask);
    try apply(&pkt, .short, 1, 4, mask);
}

test "HeaderKey: the RFC masks, AES-256 from OpenSSL, equal to the one-shot functions" {
    var k: HeaderKey = undefined;
    try k.initAes(&rfc_client_hp);
    try testing.expectEqualSlices(u8, &rfc_client_mask, &k.mask(&rfc_client_sample));
    // The key is not used up, and a second key replaces it in place.
    try testing.expectEqualSlices(u8, &rfc_client_mask, &k.mask(&rfc_client_sample));
    try k.initAes(&rfc_server_hp);
    try testing.expectEqualSlices(u8, &rfc_server_mask, &k.mask(&rfc_server_sample));
    try k.initAes(&rfc_a5_hp);
    try testing.expectEqualSlices(u8, &hexTo(5, "e58ceeaf9d"), &k.mask(&rfc_a5_sample));
    try k.initChaCha20(&rfc_a5_hp);
    try testing.expectEqualSlices(u8, &rfc_a5_mask, &k.mask(&rfc_a5_sample));
}

test "HeaderKey: a key of the wrong length is an error and leaves the old key" {
    const key: [33]u8 = @splat(7);
    var k: HeaderKey = undefined;
    try k.initAes(&rfc_client_hp);
    for ([_]usize{ 0, 15, 17, 24, 31, 33 }) |n|
        try testing.expectError(error.InvalidKeyLength, k.initAes(key[0..n]));
    for ([_]usize{ 0, 16, 31, 33 }) |n|
        try testing.expectError(error.InvalidKeyLength, k.initChaCha20(key[0..n]));
    try testing.expectEqualSlices(u8, &rfc_client_mask, &k.mask(&rfc_client_sample));
    k.wipe();
    try testing.expect(std.mem.allEqual(u8, std.mem.asBytes(&k), 0));
}
