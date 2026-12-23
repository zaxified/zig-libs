// SPDX-License-Identifier: MIT

//! IEC 62351-6 clause 8 — layer-2 security for the IEC 61850-8-1 GOOSE and
//! IEC 61850-9-2 Sampled Value profiles.
//!
//! ## The seam: caller-supplied PDU bytes
//!
//! This file never encodes or decodes a `goosePdu`/`savPdu`. It takes the
//! **already-encoded APDU** and the few link-layer header values that go in
//! front of it, and produces (or checks) the authenticated frame around them.
//! Security is a wrapper over a wire format, not a fork of it — so `iec61850`
//! (or any other producer of GOOSE/SV APDU bytes) is a *caller*, never a
//! dependency. See README.md for how the two wire together.
//!
//! ## The frame this module builds and checks
//!
//! Everything below is measured from the **EtherType** field — i.e. the
//! caller hands over the frame with the Ethernet MAC addresses (and any
//! 802.1Q tag) already stripped:
//!
//! ```text
//! offset  0 : EtherType   (2)   0x88b8 GOOSE / 0x88ba SV   <- MAC domain starts
//! offset  2 : APPID       (2)
//! offset  4 : Length      (2)   octets from APPID through the end of the frame
//! offset  6 : Reserved 1  (2)
//! offset  8 : Reserved 2  (2)
//! offset 10 : APDU        (n)                              <- MAC domain ends
//! offset 10+n: Extension  (e)   the security extension, when present
//! ```
//!
//! `Length` counts the eight header octets plus the APDU **plus the
//! Extension** (IEC 61850-8-1 §A.3: "8 + m"), so it changes when the
//! extension is added. The EtherType is *not* counted by `Length` but *is*
//! covered by the MAC.
//!
//! ## The covered range is the whole vulnerability
//!
//! IEC TS 62351-6:2007 states the authentication value is computed "starting
//! with the EtherType field through the end of the APDU". `Frame.macDomain`
//! is the single place that range is expressed, and every compute/verify path
//! goes through it. Two consequences that the tests assert explicitly:
//!
//! 1. **`Length`, `Reserved 1` and `Reserved 2` are inside the range.** They
//!    describe the extension itself (present-flag and extension length), so
//!    they must already hold their final values *before* the tag is computed
//!    — otherwise an attacker who can rewrite them can move the boundary
//!    between "APDU" and "Extension" without invalidating the tag. `build`
//!    fills the header first and MACs afterwards, and `verify` re-derives the
//!    boundary from the header it just authenticated.
//! 2. **The range is derived from `Length`, not from the buffer length.** A
//!    GOOSE frame is padded to the 64-octet Ethernet minimum; if the domain
//!    ran to the end of the caller's buffer, that attacker-visible padding
//!    would silently join the message.
//!
//! The classic implementation bug — starting the domain at APPID instead of
//! at the EtherType, a two-octet shift — is a dedicated negative test
//! (`shifted range`), not a comment.
//!
//! ## Which edition, and what changed
//!
//! Two documents exist and they do not agree:
//!
//! - **IEC TS 62351-6:2007** (Technical Specification). Authentication is a
//!   **digital signature**: SHA-256 hash, RSASSA-PSS (RFC 3447) signature.
//!   `Reserved 2` carries a CRC over the first octets of the PDU and the
//!   extension length lives in the low octet of `Reserved 1`.
//! - **IEC 62351-6:2020** (International Standard; the cover is labelled
//!   "Edition 1.0" even though it supersedes the 2007 TS). Clause 8.2
//!   ("Extended PDU" / "Format of extension octets") redefines `Reserved 1`
//!   and the extension octets, and clause 6.2 adds an explicit replay-
//!   protection state machine (see `replay.zig`). The signature profile is
//!   **replaced by symmetric MACs** — HMAC-SHA256 (80/128/256-bit tags) and
//!   AES-GMAC (64/128-bit tags) — because signature generation and
//!   verification cannot meet IEC 61850-5's 3 ms transfer-time class for a
//!   trip message on IED-class hardware.
//!
//! **This module implements the 2020 MAC profile as its default** (`HeaderProfile.ed2020`)
//! and keeps the 2007 signature profile reachable, because deployed equipment
//! still carries it and because a slow, non-real-time GOOSE (or an offline
//! forensic check of a captured frame) can afford a signature. Which one is in
//! force is an explicit parameter, never a guess.
//!
//! ## Honest limits of the modelling
//!
//! IEC 62351-6 is paywalled and publishes no test vectors. What is *grounded*
//! in publicly available material, and what is *this module's model*, is
//! separated field by field in `SPEC.md` §"Provenance of the wire model".
//! The short version: the algorithm numbering and tag lengths, the `0x85`
//! authentication-value tag, the extension's field order and the covered
//! range are taken from public descriptions of the standard; the exact BER
//! framing of the `Extension` SEQUENCE is this module's model. Every place
//! that matters is a parameter or has a `raw` escape hatch (`RawSealer` /
//! `RawVerifier`), so a caller holding the actual standard can substitute the
//! real bytes without forking this file.

const std = @import("std");
const rsa = @import("rsa");
const burn = @import("burn.zig");
const ber = @import("ber.zig");

const HmacSha256 = std.crypto.auth.hmac.sha2.HmacSha256;
const Aes128Gcm = @import("aesgcm").Aes128Gcm; // zig-libs aesgcm (std AES-GCM is 2.6x slower on Zig 0.17, #36256)
const Aes256Gcm = @import("aesgcm").Aes256Gcm;
/// p256's burned wrapper, not std's: std's signer leaves the private key and
/// the nonce on the dead stack after every signature (measured 2026-10-08,
/// `stackprobe_test.zig`).
const EcdsaP256 = @import("p256").EcdsaP256Sha256;

// ── frame geometry ──────────────────────────────────────────────────────────

/// IEC 61850-8-1 GOOSE EtherType.
pub const ether_type_goose: u16 = 0x88b8;
/// IEC 61850-9-2 Sampled Value EtherType.
pub const ether_type_sv: u16 = 0x88ba;

/// Octets of EtherType in front of the 61850 link-layer header.
pub const ether_type_size = 2;
/// APPID + Length + Reserved 1 + Reserved 2.
pub const header_size = 8;
/// Offset of the APDU from the start of the EtherType field.
pub const apdu_offset = ether_type_size + header_size;

/// Where the security extension's octet length is carried. The two editions
/// disagree; see the module doc comment.
pub const LengthField = enum {
    /// IEC 62351-6:2020 — `Reserved 2` holds the extension length.
    reserved2,
    /// IEC TS 62351-6:2007 — the low octet of `Reserved 1` holds it
    /// (`Reserved 2` carries a CRC instead, which this module neither
    /// computes nor checks; see `SPEC.md`).
    reserved1_low_byte,
};

/// How the two reserved octets signal the presence and size of the security
/// extension. Made explicit rather than hard-coded so a deployment can state
/// which reading its equipment implements.
pub const HeaderProfile = struct {
    /// Bit of `Reserved 1` (0 = LSB) that signals "a security Extension is
    /// appended". `null` means presence is inferred from a non-zero length
    /// field instead — the 2007 shape, which has no flag bit.
    ///
    /// Note the collision worth knowing about: IEC 61850-8-1 Ed. 2.1 assigns
    /// `Reserved 1` bit 15 to the *simulation* flag. A deployment using both
    /// must pick a different `flag_bit`, which is exactly why this is a field.
    flag_bit: ?u4 = 15,
    /// Which field carries the extension length.
    length_field: LengthField = .reserved2,

    /// IEC 62351-6:2020 — flag in `Reserved 1` bit 15, length in `Reserved 2`.
    pub const ed2020: HeaderProfile = .{ .flag_bit = 15, .length_field = .reserved2 };
    /// IEC TS 62351-6:2007 — no flag bit, length in the low octet of `Reserved 1`.
    pub const ts2007: HeaderProfile = .{ .flag_bit = null, .length_field = .reserved1_low_byte };

    fn extensionLen(p: HeaderProfile, reserved1: u16, reserved2: u16) usize {
        return switch (p.length_field) {
            .reserved2 => reserved2,
            .reserved1_low_byte => reserved1 & 0xff,
        };
    }

    fn flagSet(p: HeaderProfile, reserved1: u16) bool {
        const bit = p.flag_bit orelse return false;
        return reserved1 & (@as(u16, 1) << bit) != 0;
    }

    /// Encode `ext_len` (and the presence flag) into the two reserved fields,
    /// preserving any other `Reserved 1` bits the caller set.
    ///
    /// With the length in the low octet, a `flag_bit` below 8 lies inside it:
    /// no extension can be written under such a profile.
    fn encodeReserved(p: HeaderProfile, reserved1_extra: u16, ext_len: usize) EncodeError!struct { u16, u16 } {
        var r1 = reserved1_extra;
        var r2: u16 = 0;
        switch (p.length_field) {
            .reserved2 => {
                if (ext_len > std.math.maxInt(u16)) return error.ExtensionTooLong;
                r2 = @intCast(ext_len);
            },
            .reserved1_low_byte => {
                if (ext_len > 0xff) return error.ExtensionTooLong;
                if (r1 & 0xff != 0) return error.ReservedBitsConflict;
                // The flag would be OR-ed into the length, and `parse` would
                // read a different one.
                if (ext_len > 0 and p.flag_bit != null and p.flag_bit.? < 8) return error.ReservedBitsConflict;
                r1 |= @intCast(ext_len);
            },
        }
        if (p.flag_bit) |bit| {
            if (ext_len > 0) r1 |= @as(u16, 1) << bit;
        }
        return .{ r1, r2 };
    }
};

pub const ParseError = error{
    /// The buffer is shorter than the header, or shorter than `Length` claims.
    Truncated,
    /// `Length` is below the 8-octet header minimum.
    LengthTooSmall,
    /// The extension length does not fit inside the frame `Length` declares.
    ExtensionLengthMismatch,
    /// The presence flag and the length field disagree (flag set with a
    /// zero length, or a non-zero length with the flag clear).
    ExtensionFlagMismatch,
    /// The frame carries no security extension but one was required.
    NoExtension,
    /// The two leading octets are not `ether_type_goose` (0x88b8) or
    /// `ether_type_sv` (0x88ba). Audit finding N11: `parse` used to read
    /// and return this field without checking it, so a caller who mis-sized
    /// the link-layer offset it stripped before calling `parse` (14 octets
    /// for an untagged frame vs 18 for one still carrying its 802.1Q tag --
    /// common for GOOSE, and something `iec61850`'s own reader accounts for
    /// and this module did not) got a `Frame` built from the wrong start
    /// point with no signal that anything was wrong.
    UnknownEtherType,
};

/// A parsed, borrowed view of an (optionally authenticated) GOOSE/SV frame.
/// All slices point into the caller's buffer; nothing is copied.
pub const Frame = struct {
    /// EtherType through the end of the frame `Length` declares — trailing
    /// Ethernet padding is *not* included.
    bytes: []const u8,
    ether_type: u16,
    appid: u16,
    length: u16,
    reserved1: u16,
    reserved2: u16,
    apdu: []const u8,
    /// Empty when the frame carries no security extension.
    extension: []const u8,

    /// The exact octet range the MAC or signature covers: the EtherType field
    /// through the end of the APDU, inclusive of `Length`/`Reserved 1`/
    /// `Reserved 2` and exclusive of the Extension. This is the *only*
    /// definition of the covered range in the module.
    ///
    /// For a `Frame` that `parse` returned. One built by hand must keep
    /// `apdu_offset + apdu.len` within `bytes`: a longer `apdu` is a bounds
    /// panic in safe builds, undefined behaviour in ReleaseFast.
    pub fn macDomain(f: Frame) []const u8 {
        return f.bytes[0 .. apdu_offset + f.apdu.len];
    }

    pub fn hasExtension(f: Frame) bool {
        return f.extension.len != 0;
    }
};

/// Parse a frame starting at the EtherType field. `bytes` may be longer than
/// the frame (Ethernet padding); the excess is ignored and excluded from
/// `Frame.bytes`.
pub fn parse(bytes: []const u8, profile: HeaderProfile) ParseError!Frame {
    if (bytes.len < apdu_offset) return error.Truncated;
    const ether_type = std.mem.readInt(u16, bytes[0..2], .big);
    if (ether_type != ether_type_goose and ether_type != ether_type_sv) return error.UnknownEtherType;
    const length = std.mem.readInt(u16, bytes[4..6], .big);
    if (length < header_size) return error.LengthTooSmall;
    const frame_len = ether_type_size + @as(usize, length);
    if (bytes.len < frame_len) return error.Truncated;

    const frame = bytes[0..frame_len];
    const reserved1 = std.mem.readInt(u16, bytes[6..8], .big);
    const reserved2 = std.mem.readInt(u16, bytes[8..10], .big);

    const ext_len = profile.extensionLen(reserved1, reserved2);
    if (profile.flag_bit != null and profile.flagSet(reserved1) != (ext_len != 0)) {
        return error.ExtensionFlagMismatch;
    }
    const payload_len: usize = @as(usize, length) - header_size;
    if (ext_len > payload_len) return error.ExtensionLengthMismatch;
    const apdu_len = payload_len - ext_len;

    return .{
        .bytes = frame,
        .ether_type = ether_type,
        .appid = std.mem.readInt(u16, bytes[2..4], .big),
        .length = length,
        .reserved1 = reserved1,
        .reserved2 = reserved2,
        .apdu = frame[apdu_offset..][0..apdu_len],
        .extension = frame[apdu_offset + apdu_len ..],
    };
}

// ── the security extension ──────────────────────────────────────────────────

/// Outer tag of the appended `Extension` — a universal SEQUENCE.
pub const extension_tag: u8 = 0x30;
/// Tag of the authentication value inside it. `0x85` — context-specific [5],
/// primitive — is the tag IEC 61850-90-5 uses for the signature field of the
/// routed (R-GOOSE/R-SV) session PDU, and the same value is used here.
pub const auth_value_tag: u8 = 0x85;

/// Largest MAC tag any modelled algorithm produces (HMAC-SHA256-256).
pub const max_mac_len = 32;

/// The authentication value carried inside the `Extension`.
///
/// Field order and widths follow the published description of the 62351-6:2020
/// extension octets: a version octet, the key's current/next-change times,
/// an initialisation vector (present only for the AES-GMAC/GCM algorithms,
/// absent for HMAC), the key identifier, and finally the tag.
///
/// The frame carries **no algorithm identifier**: which algorithm `key_id`
/// selects comes from configuration (the SCL key policy of clause 9.2.3 / the
/// key-distribution centre of IEC 62351-9), so both `encode` and `parse` take
/// the IV-presence decision from the caller's algorithm choice rather than
/// guessing it from lengths.
pub const AuthenticationValue = struct {
    /// Version of the extension format. 1 in every description seen.
    version: u8 = 1,
    /// "TimeOfCurrentKey" — seconds since epoch at which the current key
    /// became active.
    time_of_current_key: u32 = 0,
    /// "TimeToNextKey" — minutes until the next key change.
    time_to_next_key: u16 = 0,
    /// GMAC/GCM initialisation vector; `null` for the HMAC and signature
    /// profiles.
    ///
    /// **A repeat of this value under one key destroys the module's entire
    /// guarantee**, so it is *not* a free parameter: on the sending side it is
    /// produced by `IvSource` (`build` refuses a frame whose caller filled this
    /// field in), and on the receiving side it is a parse output only. See
    /// `IvCounter` for the construction and why a 62351-9 *group* key makes
    /// this the module's sharpest edge.
    iv: ?[12]u8 = null,
    /// Key identifier assigned by the key-distribution centre.
    key_id: u32 = 0,
    /// The MAC or signature octets. Borrowed on parse, borrowed on encode.
    tag: []const u8,

    /// Octets of the authentication value itself (the `0x85` element's content).
    pub fn valueLen(v: AuthenticationValue) usize {
        return 1 + 4 + 2 + (if (v.iv != null) @as(usize, 12) else 0) + 4 + v.tag.len;
    }

    /// Octets of the whole `Extension` element, i.e. what goes in the
    /// header's extension-length field.
    pub fn encodedLen(v: AuthenticationValue) usize {
        return ber.encodedSize(ber.encodedSize(v.valueLen()));
    }

    /// Encode the complete `Extension` element into `out`.
    pub fn encode(v: AuthenticationValue, out: []u8) ber.Error![]u8 {
        const inner_len = ber.encodedSize(v.valueLen());
        const total = ber.encodedSize(inner_len);
        if (out.len < total) return error.BufferTooSmall;

        const seq_hdr = try ber.writeHeader(out, extension_tag, inner_len);
        const inner = out[seq_hdr..][0..inner_len];
        const av_hdr = try ber.writeHeader(inner, auth_value_tag, v.valueLen());
        var w = inner[av_hdr..];

        w[0] = v.version;
        std.mem.writeInt(u32, w[1..5], v.time_of_current_key, .big);
        std.mem.writeInt(u16, w[5..7], v.time_to_next_key, .big);
        var off: usize = 7;
        if (v.iv) |iv| {
            @memcpy(w[off..][0..12], &iv);
            off += 12;
        }
        std.mem.writeInt(u32, w[off..][0..4], v.key_id, .big);
        off += 4;
        @memcpy(w[off..][0..v.tag.len], v.tag);
        return out[0..total];
    }

    pub const ParseAvError = ber.Error || error{
        /// The value is shorter than the fixed fields it must carry.
        MalformedExtension,
        /// The tag is longer than any modelled algorithm produces and the
        /// caller did not opt into a signature-sized tag.
        TagTooLong,
    };

    /// Decode an `Extension` element. `expect_iv` comes from the algorithm
    /// bound to the key, not from the bytes. `max_tag` bounds the tag length
    /// accepted (`max_mac_len` for the MAC profiles, the modulus size for a
    /// signature).
    pub fn parse(extension: []const u8, expect_iv: bool, max_tag: usize) ParseAvError!AuthenticationValue {
        const seq = try ber.readTagged(extension, extension_tag);
        if (seq.encoded_len != extension.len) return error.MalformedExtension;
        const av = try ber.readTagged(seq.content, auth_value_tag);
        if (av.encoded_len != seq.content.len) return error.MalformedExtension;

        const fixed: usize = 1 + 4 + 2 + (if (expect_iv) @as(usize, 12) else 0) + 4;
        if (av.content.len < fixed) return error.MalformedExtension;
        const tag_len = av.content.len - fixed;
        if (tag_len == 0) return error.MalformedExtension;
        if (tag_len > max_tag) return error.TagTooLong;

        var v: AuthenticationValue = .{ .tag = av.content[fixed..] };
        v.version = av.content[0];
        v.time_of_current_key = std.mem.readInt(u32, av.content[1..5], .big);
        v.time_to_next_key = std.mem.readInt(u16, av.content[5..7], .big);
        var off: usize = 7;
        if (expect_iv) {
            var iv: [12]u8 = undefined;
            @memcpy(&iv, av.content[off..][0..12]);
            v.iv = iv;
            off += 12;
        }
        v.key_id = std.mem.readInt(u32, av.content[off..][0..4], .big);
        return v;
    }
};

// ── MAC algorithms ──────────────────────────────────────────────────────────

/// The MAC algorithm registry. The numbering and the tag lengths are those of
/// the IEC 61850-90-5 "Security Algorithms" octet, which IEC 62351-6:2020
/// adopts for the layer-2 profiles.
///
/// **HMAC-SHA-3 is deliberately absent.** SHA-3 HMACs appear in discussions
/// of the IEC 62351 series but not in the -6 algorithm table this module was
/// built from, so inventing numbers for them would be worse than not shipping
/// them: use `RawSealer`/`RawVerifier` if a deployment requires one.
pub const MacAlgorithm = enum(u8) {
    none = 0,
    /// HMAC-SHA-256 truncated to 80 bits (10 octets).
    hmac_sha256_80 = 1,
    /// HMAC-SHA-256 truncated to 128 bits (16 octets).
    hmac_sha256_128 = 2,
    /// HMAC-SHA-256, full 256-bit tag (32 octets).
    hmac_sha256_256 = 3,
    /// AES-GMAC with a 64-bit tag (8 octets), NIST SP 800-38D.
    aes_gmac_64 = 4,
    /// AES-GMAC with a 128-bit tag (16 octets).
    aes_gmac_128 = 5,
    _,

    /// Tag length in octets; 0 for `none` and for unknown values.
    pub fn tagLen(a: MacAlgorithm) usize {
        return switch (a) {
            .none => 0,
            .hmac_sha256_80 => 10,
            .hmac_sha256_128 => 16,
            .hmac_sha256_256 => 32,
            .aes_gmac_64 => 8,
            .aes_gmac_128 => 16,
            _ => 0,
        };
    }

    /// GMAC needs a 96-bit IV in the extension; HMAC does not.
    pub fn needsIv(a: MacAlgorithm) bool {
        return switch (a) {
            .aes_gmac_64, .aes_gmac_128 => true,
            else => false,
        };
    }
};

// ── the GMAC IV, and why it is not a free parameter ─────────────────────────

/// Errors from `IvCounter` / `IvSource`.
pub const IvError = error{
    /// This key's GMAC invocation budget is spent. NIST SP 800-38D §8.3 caps
    /// the number of invocations of the authenticated-encryption function
    /// under one key at 2^32; past that the construction's own security
    /// argument no longer holds, so the counter refuses rather than continuing
    /// (and *far* rather than wrapping, which would repeat an IV). Take a new
    /// group key from the 62351-9 key-distribution centre.
    IvSpaceExhausted,
};

/// SP 800-38D §8.3's per-key invocation cap.
pub const gmac_max_invocations: u64 = 1 << 32;

/// The 96-bit AES-GMAC IV, built the way GCM's own specification requires.
///
/// **Why this type exists.** GMAC is GCM with an empty plaintext, so it
/// inherits GCM's one absolute rule: an (key, IV) pair must never be used
/// twice. A repeat is not a degradation — two tags under the same pair give a
/// polynomial in the GHASH subkey `H`, an attacker solves it, and from then on
/// forges a valid tag for **any** frame. That is the whole of what this module
/// provides, gone. The exposure is structural in IEC 62351-6 rather than
/// theoretical: 62351-9 distributes a *group* key, so every IED on the segment
/// holds the same key and "two publishers happened to pick the same IV" is not
/// unlikely, it is the default outcome of any construction that is not
/// explicitly partitioned per device.
///
/// **The construction** is NIST SP 800-38D §8.2.1, the *deterministic*
/// construction, which is what a device with no reliable randomness (an IED)
/// must use:
///
/// ```
///   IV = fixed field (32 bits, big-endian)  ‖  invocation field (64 bits, BE)
/// ```
///
/// - `fixed` identifies the *publisher*, and **must be distinct for every
///   device that holds this key**. Under a group key nothing else keeps two
///   publishers apart. The APPID, or an index the SCL/KDC assigns, is the
///   natural source; the module cannot derive it, so it is an argument.
/// - `invocation` is a strictly increasing counter, never reset while the key
///   is unchanged. `next` refuses at the SP 800-38D cap instead of wrapping.
///
/// **The obligation this type cannot discharge** is persistence across a
/// restart: a publisher that reboots and restarts `invocation` at 0 under the
/// same group key repeats every IV it has already used. Either persist the
/// counter, or treat a restart as a rekey. This is stated here, in SPEC.md's
/// threat model, and in the README, because it is the one part of the rule an
/// integrator can get wrong while using the safe API.
///
/// **Provenance.** IEC 62351-6:2020 names the GMAC algorithms; the IV
/// construction here is SP 800-38D's, i.e. the one the cipher's own
/// specification mandates, not text quoted from the IEC standard (which this
/// module was not built from — see SPEC.md's provenance section). It is
/// interoperable by construction: the IV travels in the extension, so a
/// receiver never has to reproduce it.
pub const IvCounter = struct {
    /// SP 800-38D's fixed field — the per-publisher partition (see above).
    fixed: u32,
    /// SP 800-38D's invocation field. Public for persistence: a publisher that
    /// stores this across a restart keeps its guarantee; one that does not,
    /// must rekey on restart.
    invocation: u64 = 0,

    /// `publisher` must be unique among every device holding this key.
    pub fn init(publisher: u32) IvCounter {
        return .{ .fixed = publisher };
    }

    /// The next never-before-used IV under the current key.
    pub fn next(self: *IvCounter) IvError![12]u8 {
        if (self.invocation >= gmac_max_invocations) return error.IvSpaceExhausted;
        var iv: [12]u8 = undefined;
        std.mem.writeInt(u32, iv[0..4], self.fixed, .big);
        std.mem.writeInt(u64, iv[4..12], self.invocation, .big);
        self.invocation += 1;
        return iv;
    }

    /// Restart the invocation field. Legitimate **only** when the key itself
    /// has changed — the counter's uniqueness claim is per key, so calling
    /// this without a new key reissues every IV already spent.
    pub fn rekeyed(self: *IvCounter) void {
        self.invocation = 0;
    }
};

/// Where `build` gets the GMAC IV. Required for the `.aes_gmac_*` algorithms
/// (and any `RawSealer` declaring `needs_iv`), refused for every other
/// profile. There is deliberately no default: before this type existed the IV
/// was a plain `[12]u8` on `BuildParams.auth` with no contract attached, and
/// the obvious thing to write there — a constant — silently voids the module.
pub const IvSource = union(enum) {
    /// The safe path: SP 800-38D §8.2.1 deterministic construction, owned by
    /// this module.
    counter: *IvCounter,
    /// Escape hatch for a counter this module does not own — an HSM, a
    /// gateway that already allocates IVs, a frozen test vector. The name is
    /// the contract: the caller asserts, on its own authority, that this exact
    /// value has never been used under this key and never will be again.
    /// Nothing here checks it.
    asserted_unique: [12]u8,

    pub fn take(source: IvSource) IvError![12]u8 {
        return switch (source) {
            .counter => |c| try c.next(),
            .asserted_unique => |iv| iv,
        };
    }
};

pub const MacError = error{
    /// `none`, or a value outside the registry.
    UnsupportedAlgorithm,
    /// `out` is smaller than the algorithm's tag length.
    BufferTooSmall,
    /// A GMAC algorithm was selected without an IV.
    IvRequired,
    /// A GMAC key is neither 16 nor 32 octets.
    KeyLength,
};

/// Compute the MAC of `domain` (which must be `Frame.macDomain`) into `out`,
/// returning the truncated tag.
///
/// Zeroization posture (CONVENTIONS §2.1): nothing here is wiped, and that is
/// the decision rather than an omission. `key` is a borrowed caller slice (Z2 —
/// the caller owns the session key and wipes it). The untruncated `full`/`tag`
/// buffers hold a MAC *output* over a frame that is about to go on the wire in
/// cleartext: recovering the untruncated tag for a message an attacker already
/// has confers no forgery power over any other message, so these are not secret
/// storage at all, and the HMAC/GHASH state behind them is Z3 (`std` does not
/// wipe `Hmac`'s `o_key_pad` either). The `[768]u8` signing-input buffers in
/// `acse.zig` hold public protocol bytes on the same reasoning. This module
/// owns no long-lived secret, so it has no Z1 site.
pub fn computeMac(
    algorithm: MacAlgorithm,
    key: []const u8,
    domain: []const u8,
    iv: ?[12]u8,
    out: []u8,
) MacError![]u8 {
    return burn.run(burn.mac_burn, MacError![]u8, computeMacBody, .{ algorithm, key, domain, iv, out });
}

fn computeMacBody(
    algorithm: MacAlgorithm,
    key: []const u8,
    domain: []const u8,
    iv: ?[12]u8,
    out: []u8,
) MacError![]u8 {
    const n = algorithm.tagLen();
    if (n == 0) return error.UnsupportedAlgorithm;
    if (out.len < n) return error.BufferTooSmall;
    switch (algorithm) {
        .hmac_sha256_80, .hmac_sha256_128, .hmac_sha256_256 => {
            var full: [HmacSha256.mac_length]u8 = undefined;
            HmacSha256.create(&full, domain, key);
            @memcpy(out[0..n], full[0..n]);
        },
        .aes_gmac_64, .aes_gmac_128 => {
            const nonce = iv orelse return error.IvRequired;
            var tag: [16]u8 = undefined;
            switch (key.len) {
                16 => Aes128Gcm.encrypt(&.{}, &tag, &.{}, domain, nonce, key[0..16].*),
                32 => Aes256Gcm.encrypt(&.{}, &tag, &.{}, domain, nonce, key[0..32].*),
                else => return error.KeyLength,
            }
            @memcpy(out[0..n], tag[0..n]);
        },
        else => return error.UnsupportedAlgorithm,
    }
    return out[0..n];
}

/// Constant-time verification of `received` against a freshly computed MAC.
///
/// The length check is not secret (it is visible in the frame header) so an
/// early `false` there leaks nothing; the octet comparison itself is
/// `std.crypto.timing_safe.eql` over a fixed-size array, never `std.mem.eql`.
pub fn verifyMac(
    algorithm: MacAlgorithm,
    key: []const u8,
    domain: []const u8,
    iv: ?[12]u8,
    received: []const u8,
) bool {
    const n = algorithm.tagLen();
    if (n == 0 or received.len != n) return false;
    var buf: [max_mac_len]u8 = undefined;
    const computed = computeMac(algorithm, key, domain, iv, &buf) catch return false;
    return constantTimeEql(computed, received);
}

/// Constant-time equality for two equal-length octet strings: a length check
/// (the lengths are public), then `std.crypto.timing_safe.compare`, which is
/// branch-free over the content for any length (a MAC tag or a signature).
pub fn constantTimeEql(a: []const u8, b: []const u8) bool {
    if (a.len != b.len) return false;
    return std.crypto.timing_safe.compare(u8, a, b, .big) == .eq;
}

// ── the escape seam ─────────────────────────────────────────────────────────

/// Plug in an algorithm this module does not model — an HMAC-SHA-3 variant, a
/// national profile, or a hardware security module. `ctx` is opaque to this
/// module.
pub const RawSealer = struct {
    ctx: *anyopaque,
    /// Tag length this sealer will produce, needed before the tag exists so
    /// the header's length fields can be filled in first.
    tag_len: usize,
    /// Whether an IV field belongs in the extension.
    needs_iv: bool = false,
    /// Write exactly `tag_len` octets of tag for `domain` into `out`.
    sealFn: *const fn (ctx: *anyopaque, domain: []const u8, iv: ?[12]u8, out: []u8) anyerror!void,
};

/// The verifying counterpart of `RawSealer`. Implementations **must** compare
/// in constant time (`constantTimeEql` is exported for that).
pub const RawVerifier = struct {
    ctx: *anyopaque,
    tag_len: usize,
    needs_iv: bool = false,
    verifyFn: *const fn (ctx: *anyopaque, domain: []const u8, iv: ?[12]u8, tag: []const u8) bool,
};

// ── sealing and verifying a whole frame ─────────────────────────────────────

/// How the frame is authenticated on the sending side.
pub const Sealer = union(enum) {
    mac: struct { algorithm: MacAlgorithm, key: []const u8 },
    /// IEC TS 62351-6:2007 signature profile: SHA-256 + RSASSA-PSS (RFC 8017),
    /// salt length equal to the hash length.
    rsa_pss_sha256: struct { key: rsa.SecretKey, random: std.Random },
    /// ECDSA over P-256 with SHA-256, fixed-width (r‖s) 64-octet signature.
    /// Not in the 2007 profile — offered because 62351-4's end-to-end profile
    /// lists `ecdsa-with-SHA256` and the same domain is signed either way.
    /// The key pair is held by pointer so that no copy of the private key lands
    /// in `build`'s frames (a `Sealer` travels by value through three of them);
    /// it must outlive the `build` call.
    ecdsa_p256_sha256: struct { key_pair: *const EcdsaP256.KeyPair, noise: ?[EcdsaP256.noise_length]u8 = null },
    raw: RawSealer,

    /// Tag length this sealer produces. Needed *before* sealing, because the
    /// header length fields are covered by the tag.
    pub fn tagLen(s: Sealer) usize {
        return switch (s) {
            .mac => |m| m.algorithm.tagLen(),
            .rsa_pss_sha256 => |r| (r.key.n.bits() + 7) / 8,
            .ecdsa_p256_sha256 => EcdsaP256.Signature.encoded_length,
            .raw => |r| r.tag_len,
        };
    }

    pub fn needsIv(s: Sealer) bool {
        return switch (s) {
            .mac => |m| m.algorithm.needsIv(),
            .rsa_pss_sha256, .ecdsa_p256_sha256 => false,
            .raw => |r| r.needs_iv,
        };
    }
};

/// How the frame is checked on the receiving side.
pub const Verifier = union(enum) {
    mac: struct { algorithm: MacAlgorithm, key: []const u8 },
    rsa_pss_sha256: rsa.PublicKey,
    ecdsa_p256_sha256: EcdsaP256.PublicKey,
    raw: RawVerifier,

    /// Largest tag this verifier will accept — a parse bound, so a hostile
    /// extension length cannot make the parser hand back an oversized slice.
    pub fn maxTagLen(v: Verifier) usize {
        return switch (v) {
            .mac => |m| m.algorithm.tagLen(),
            .rsa_pss_sha256 => |pk| (pk.n.bits() + 7) / 8,
            .ecdsa_p256_sha256 => EcdsaP256.Signature.encoded_length,
            .raw => |r| r.tag_len,
        };
    }

    pub fn needsIv(v: Verifier) bool {
        return switch (v) {
            .mac => |m| m.algorithm.needsIv(),
            .rsa_pss_sha256, .ecdsa_p256_sha256 => false,
            .raw => |r| r.needs_iv,
        };
    }
};

pub const EncodeError = error{
    /// The extension does not fit in the profile's length field.
    ExtensionTooLong,
    /// The 2007 profile needs the low octet of `Reserved 1` for the length,
    /// but the caller set bits there, or the profile's own `flag_bit` does.
    ReservedBitsConflict,
    /// `Length` would exceed 65535 octets.
    FrameTooLong,
    /// The output buffer cannot hold the authenticated frame.
    BufferTooSmall,
    /// A GMAC algorithm was selected without an IV in the authentication value.
    IvRequired,
    /// The IV supplied to `build` does not match what the sealer needs: an
    /// `iv_source` for a profile that takes no IV, no `iv_source` for one that
    /// does, or an IV written straight into `auth.iv` (which is a *parse*
    /// output — on the build side the IV comes from `IvSource`, so that its
    /// uniqueness contract cannot be bypassed by filling in a struct field).
    IvMismatch,
};

pub const SealError = EncodeError || MacError || ber.Error || IvError ||
    error{ SignatureFailed, UnsupportedAlgorithm };

pub const BuildParams = struct {
    ether_type: u16 = ether_type_goose,
    appid: u16,
    /// The already-encoded goosePdu/savPdu. Never inspected.
    apdu: []const u8,
    /// Bits the caller wants set in `Reserved 1` besides the presence flag
    /// (e.g. IEC 61850-8-1's simulation bit under a profile that keeps it).
    reserved1_extra: u16 = 0,
    header: HeaderProfile = .ed2020,
    /// Everything but `tag` and `iv`, which this function fills in.
    auth: AuthenticationValue = .{ .tag = &.{} },
    /// Where the GMAC IV comes from. Mandatory for the `.aes_gmac_*`
    /// algorithms and for a `RawSealer` that declares `needs_iv`; must be
    /// `null` otherwise. See `IvCounter` — under a 62351-9 group key this is
    /// the single parameter that can void the whole guarantee.
    iv_source: ?IvSource = null,
};

/// Build an authenticated frame into `out` and return the written slice.
///
/// Ordering is the security-critical part and is fixed here: the header
/// (including `Length` counting the extension, and the reserved fields
/// carrying the presence flag and extension length) is written **first**, the
/// tag is computed over `Frame.macDomain` of that finished header, and only
/// then is the extension appended.
pub fn build(out: []u8, params: BuildParams, sealer: Sealer) SealError![]u8 {
    switch (sealer) {
        inline else => |_, tag| {
            var tag_buf: [tagBufLen(tag)]u8 = undefined;
            return buildWithTagBuf(out, params, sealer, &tag_buf);
        },
    }
}

/// Largest tag `Sealer` variant `tag` can produce, used only to size `build`'s
/// stack scratch buffer at comptime. This is deliberately *not* `Sealer.tagLen`
/// (a runtime value derived from the actual key/algorithm) — it exists so a
/// 10-octet HMAC tag does not reserve the same `rsa.max_modulus_len` (512)
/// bytes an RSA-4096 signature needs (wave-2 audit `iec62351` F6). `.raw`
/// keeps the RSA-sized ceiling because a `RawSealer`'s `tag_len` is a runtime
/// field the caller sets with no declared upper bound.
fn tagBufLen(comptime tag: std.meta.Tag(Sealer)) usize {
    return switch (tag) {
        .mac => max_mac_tag_len,
        .ecdsa_p256_sha256 => EcdsaP256.Signature.encoded_length,
        .rsa_pss_sha256, .raw => rsa.max_modulus_len,
    };
}

/// Largest tag any `MacAlgorithm` produces today (`hmac_sha256_256`, 32
/// octets) — the ceiling `tagBufLen(.mac)` reserves.
const max_mac_tag_len: usize = 32;

fn buildWithTagBuf(out: []u8, params: BuildParams, sealer: Sealer, tag_buf: []u8) SealError![]u8 {
    const tag_len = sealer.tagLen();
    if (tag_len == 0) return error.UnsupportedAlgorithm;
    // The IV is a sealer-side decision with a uniqueness contract (`IvSource`),
    // not a field a caller fills in: refuse both a hand-written `auth.iv` and a
    // presence disagreement between the profile and the source.
    if (params.auth.iv != null) return error.IvMismatch;
    if (sealer.needsIv() != (params.iv_source != null)) return error.IvMismatch;

    var auth = params.auth;
    auth.iv = if (params.iv_source) |source| try source.take() else null;
    if (tag_len > tag_buf.len) return error.BufferTooSmall;
    auth.tag = tag_buf[0..tag_len];
    const ext_len = auth.encodedLen();

    const payload = params.apdu.len + ext_len;
    if (payload + header_size > std.math.maxInt(u16)) return error.FrameTooLong;
    const length: u16 = @intCast(header_size + payload);
    const total = ether_type_size + @as(usize, length);
    if (out.len < total) return error.BufferTooSmall;

    const r1, const r2 = try params.header.encodeReserved(params.reserved1_extra, ext_len);
    std.mem.writeInt(u16, out[0..2], params.ether_type, .big);
    std.mem.writeInt(u16, out[2..4], params.appid, .big);
    std.mem.writeInt(u16, out[4..6], length, .big);
    std.mem.writeInt(u16, out[6..8], r1, .big);
    std.mem.writeInt(u16, out[8..10], r2, .big);
    @memcpy(out[apdu_offset..][0..params.apdu.len], params.apdu);

    // The domain is now final: header with the extension already accounted
    // for, plus the APDU. Nothing after this point may touch it.
    const domain = out[0 .. apdu_offset + params.apdu.len];
    try seal(sealer, domain, auth.iv, tag_buf[0..tag_len]);

    _ = try auth.encode(out[apdu_offset + params.apdu.len ..][0..ext_len]);
    return out[0..total];
}

fn seal(sealer: Sealer, domain: []const u8, iv: ?[12]u8, out: []u8) SealError!void {
    switch (sealer) {
        .mac => |m| _ = try computeMac(m.algorithm, m.key, domain, iv, out),
        .rsa_pss_sha256 => |r| {
            const Sha256 = std.crypto.hash.sha2.Sha256;
            _ = rsa.signPss(&r.key, Sha256, r.random, domain, Sha256.digest_length, out) catch
                return error.SignatureFailed;
        },
        .ecdsa_p256_sha256 => |e| {
            const sig = e.key_pair.sign(domain, e.noise) catch return error.SignatureFailed;
            @memcpy(out[0..EcdsaP256.Signature.encoded_length], &sig.toBytes());
        },
        .raw => |r| r.sealFn(r.ctx, domain, iv, out) catch return error.SignatureFailed,
    }
}

pub const VerifyError = ParseError || AuthenticationValue.ParseAvError ||
    error{
        /// The tag did not match. Deliberately the *only* failure the caller
        /// can distinguish for a well-formed frame with a wrong tag.
        AuthenticationFailed,
    };

/// The `Extension` fields `verify` returns that `Frame.macDomain` does **not**
/// cover — the version octet, the key's current/next-change times and the
/// key identifier. `verify` succeeding proves the tag/signature matches the
/// APDU; it proves nothing about these four fields, because they sit outside
/// the signed/MAC'd range (see `Frame.macDomain`'s doc comment). An attacker
/// who replays a captured, still-valid frame after rewriting any of them gets
/// a frame that still verifies — the tag was never computed over this data.
///
/// **Do not drive a security decision from this struct without an
/// out-of-band trust basis.** In particular, `time_to_next_key` is not a safe
/// input to a subscriber's key-rollover timer: a replayed or attacker-crafted
/// value verifies exactly as well as a genuine one. Treat every field here
/// the way you would treat any other attacker-supplied input — logging,
/// diagnostics and non-security bookkeeping are fine; access control is not.
pub const UnauthenticatedMetadata = struct {
    version: u8,
    time_of_current_key: u32,
    time_to_next_key: u16,
    key_id: u32,
};

/// Parse and authenticate a frame. `tag`/`iv` participate in the check itself
/// (a tampered `tag` fails verification, so its value is meaningful on
/// success); `unauthenticated` is the rest of the `Extension` — see
/// `UnauthenticatedMetadata`'s doc comment for what that means and does not
/// mean. Returns `error.AuthenticationFailed` when the tag does not match the
/// frame's own `macDomain`.
pub fn verify(
    bytes: []const u8,
    profile: HeaderProfile,
    verifier: Verifier,
) VerifyError!struct { frame: Frame, tag: []const u8, iv: ?[12]u8, unauthenticated: UnauthenticatedMetadata } {
    const frame = try parse(bytes, profile);
    if (!frame.hasExtension()) return error.NoExtension;
    const auth = try AuthenticationValue.parse(frame.extension, verifier.needsIv(), verifier.maxTagLen());
    if (verifier.needsIv() != (auth.iv != null)) return error.MalformedExtension;
    if (!checkTag(verifier, frame.macDomain(), auth.iv, auth.tag)) return error.AuthenticationFailed;
    return .{
        .frame = frame,
        .tag = auth.tag,
        .iv = auth.iv,
        .unauthenticated = .{
            .version = auth.version,
            .time_of_current_key = auth.time_of_current_key,
            .time_to_next_key = auth.time_to_next_key,
            .key_id = auth.key_id,
        },
    };
}

fn checkTag(verifier: Verifier, domain: []const u8, iv: ?[12]u8, tag: []const u8) bool {
    return switch (verifier) {
        .mac => |m| verifyMac(m.algorithm, m.key, domain, iv, tag),
        .rsa_pss_sha256 => |pk| blk: {
            const Sha256 = std.crypto.hash.sha2.Sha256;
            rsa.verifyPss(pk, Sha256, domain, tag, Sha256.digest_length) catch break :blk false;
            break :blk true;
        },
        .ecdsa_p256_sha256 => |pk| blk: {
            if (tag.len != EcdsaP256.Signature.encoded_length) break :blk false;
            const sig = EcdsaP256.Signature.fromBytes(tag[0..EcdsaP256.Signature.encoded_length].*);
            sig.verify(domain, pk) catch break :blk false;
            break :blk true;
        },
        .raw => |r| r.tag_len == tag.len and r.verifyFn(r.ctx, domain, iv, tag),
    };
}

// ── tests ───────────────────────────────────────────────────────────────────

const testing = std.testing;

/// A short, fixed GOOSE APDU stand-in. This module never parses an APDU, so
/// the bytes only have to be stable, not valid `goosePdu` BER.
const sample_apdu = [_]u8{
    0x61, 0x1a, 0x80, 0x04, 0x74, 0x65, 0x73, 0x74, 0x81, 0x02, 0x03, 0xe8,
    0x82, 0x02, 0x00, 0x01, 0x83, 0x01, 0x00, 0x84, 0x08, 0x66, 0x00, 0x00,
    0x00, 0x00, 0x00, 0x00, 0x00,
};

const sample_key = [_]u8{
    0x0b, 0x0b, 0x0b, 0x0b, 0x0b, 0x0b, 0x0b, 0x0b, 0x0b, 0x0b, 0x0b, 0x0b,
    0x0b, 0x0b, 0x0b, 0x0b, 0x0b, 0x0b, 0x0b, 0x0b,
};

fn buildSample(out: []u8, algorithm: MacAlgorithm, key: []const u8) ![]u8 {
    // The sample is the thing an integrator copies, so it takes the safe path:
    // a per-publisher counter, seeded with this publisher's APPID as SP
    // 800-38D's fixed field. (It used to hand `build` the constant IV
    // `0x11 ** 12`, which is exactly the mistake `IvCounter` exists to stop.)
    var iv_counter = IvCounter.init(0x3001);
    return build(out, .{
        .appid = 0x3001,
        .apdu = &sample_apdu,
        .auth = .{
            .time_of_current_key = 0x5f00_0000,
            .time_to_next_key = 60,
            .key_id = 0x0000_0007,
            .tag = &.{},
        },
        .iv_source = if (algorithm.needsIv()) .{ .counter = &iv_counter } else null,
    }, .{ .mac = .{ .algorithm = algorithm, .key = key } });
}

test "build/verify round-trip for every modelled MAC algorithm" {
    var out: [512]u8 = undefined;
    const gmac_key = @as([16]u8, @splat(0x2a));
    for ([_]MacAlgorithm{
        .hmac_sha256_80, .hmac_sha256_128, .hmac_sha256_256, .aes_gmac_64, .aes_gmac_128,
    }) |alg| {
        const key: []const u8 = if (alg.needsIv()) &gmac_key else &sample_key;
        const frame = try buildSample(&out, alg, key);
        const r = try verify(frame, .ed2020, .{ .mac = .{ .algorithm = alg, .key = key } });
        try testing.expectEqual(@as(u16, 0x3001), r.frame.appid);
        try testing.expectEqualSlices(u8, &sample_apdu, r.frame.apdu);
        try testing.expectEqual(@as(u32, 7), r.unauthenticated.key_id);
        try testing.expectEqual(alg.tagLen(), r.tag.len);
    }
}

test "header: Length counts the extension, Reserved 1 flags it, Reserved 2 sizes it" {
    var out: [512]u8 = undefined;
    const frame_bytes = try buildSample(&out, .hmac_sha256_128, &sample_key);
    const f = try parse(frame_bytes, .ed2020);

    const ext_len = f.extension.len;
    try testing.expectEqual(header_size + sample_apdu.len + ext_len, @as(usize, f.length));
    try testing.expectEqual(@as(u16, 0x8000), f.reserved1);
    try testing.expectEqual(@as(u16, @intCast(ext_len)), f.reserved2);
    // The domain stops at the extension, and starts at the EtherType.
    try testing.expectEqual(apdu_offset + sample_apdu.len, f.macDomain().len);
    try testing.expectEqual(@as(u16, ether_type_goose), std.mem.readInt(u16, f.macDomain()[0..2], .big));
}

test "negative: a tampered APDU octet fails" {
    var out: [512]u8 = undefined;
    const frame_bytes = try buildSample(&out, .hmac_sha256_128, &sample_key);
    out[apdu_offset + 5] ^= 0x01;
    try testing.expectError(error.AuthenticationFailed, verify(
        frame_bytes,
        .ed2020,
        .{ .mac = .{ .algorithm = .hmac_sha256_128, .key = &sample_key } },
    ));
}

test "negative: a tampered header octet inside the domain fails" {
    var out: [512]u8 = undefined;
    const frame_bytes = try buildSample(&out, .hmac_sha256_128, &sample_key);
    out[2] ^= 0x01; // APPID — inside the covered range
    try testing.expectError(error.AuthenticationFailed, verify(
        frame_bytes,
        .ed2020,
        .{ .mac = .{ .algorithm = .hmac_sha256_128, .key = &sample_key } },
    ));
}

test "negative: a tampered tag octet fails" {
    var out: [512]u8 = undefined;
    const frame_bytes = try buildSample(&out, .hmac_sha256_128, &sample_key);
    out[frame_bytes.len - 1] ^= 0x80;
    try testing.expectError(error.AuthenticationFailed, verify(
        frame_bytes,
        .ed2020,
        .{ .mac = .{ .algorithm = .hmac_sha256_128, .key = &sample_key } },
    ));
}

test "negative: a truncated tag fails rather than verifying a prefix" {
    var out: [512]u8 = undefined;
    const frame_bytes = try buildSample(&out, .hmac_sha256_128, &sample_key);
    const f = try parse(frame_bytes, .ed2020);
    const ext_len = f.extension.len;

    // Shorten the extension by four octets everywhere it is described: the
    // BER lengths, Reserved 2, and the frame Length.
    var shortened: [512]u8 = undefined;
    @memcpy(shortened[0..frame_bytes.len], frame_bytes);
    const new_ext_len = ext_len - 4;
    std.mem.writeInt(u16, shortened[4..6], f.length - 4, .big);
    std.mem.writeInt(u16, shortened[8..10], @intCast(new_ext_len), .big);
    const ext_start = apdu_offset + sample_apdu.len;
    shortened[ext_start + 1] -= 4; // SEQUENCE length
    shortened[ext_start + 3] -= 4; // authentication-value length

    try testing.expectError(error.AuthenticationFailed, verify(
        shortened[0 .. frame_bytes.len - 4],
        .ed2020,
        .{ .mac = .{ .algorithm = .hmac_sha256_128, .key = &sample_key } },
    ));
}

test "negative: a tag computed over a shifted range does not verify" {
    // The classic bug: start the domain at APPID instead of at the EtherType.
    var out: [512]u8 = undefined;
    const frame_bytes = try buildSample(&out, .hmac_sha256_256, &sample_key);
    const f = try parse(frame_bytes, .ed2020);

    var shifted: [max_mac_len]u8 = undefined;
    const wrong = try computeMac(.hmac_sha256_256, &sample_key, f.macDomain()[2..], null, &shifted);
    try testing.expect(!constantTimeEql(wrong, f.extension[f.extension.len - 32 ..]));

    // ...and the same domain extended by one octet past the APDU (i.e. into
    // the extension) is equally wrong.
    const over = try computeMac(.hmac_sha256_256, &sample_key, f.bytes[0 .. f.macDomain().len + 1], null, &shifted);
    try testing.expect(!constantTimeEql(over, f.extension[f.extension.len - 32 ..]));
}

test "negative: Ethernet padding is excluded from the covered range" {
    var out: [512]u8 = undefined;
    const frame_bytes = try buildSample(&out, .hmac_sha256_128, &sample_key);
    // Pad to the 60-octet Ethernet minimum with attacker-chosen octets.
    var padded: [128]u8 = undefined;
    @memcpy(padded[0..frame_bytes.len], frame_bytes);
    @memset(padded[frame_bytes.len..], 0xee);
    const r = try verify(padded[0..], .ed2020, .{ .mac = .{ .algorithm = .hmac_sha256_128, .key = &sample_key } });
    try testing.expectEqual(frame_bytes.len, r.frame.bytes.len);
}

test "negative: wrong key fails" {
    var out: [512]u8 = undefined;
    const frame_bytes = try buildSample(&out, .hmac_sha256_80, &sample_key);
    const other = @as([20]u8, @splat(0x0c));
    try testing.expectError(error.AuthenticationFailed, verify(
        frame_bytes,
        .ed2020,
        .{ .mac = .{ .algorithm = .hmac_sha256_80, .key = &other } },
    ));
}

test "negative: the same bytes read under the wrong algorithm fail" {
    var out: [512]u8 = undefined;
    const frame_bytes = try buildSample(&out, .hmac_sha256_128, &sample_key);
    // HMAC-SHA256-128 and AES-GMAC-128 produce the same 16-octet tag, so this
    // is genuine algorithm confusion rather than a length mismatch. Reading
    // the HMAC extension as a GMAC one re-slices twelve octets of it as an IV
    // and the remainder as a (short) tag, so the frame is still structurally
    // parseable — and fails on the tag, which is the outcome that matters.
    try testing.expectError(error.AuthenticationFailed, verify(
        frame_bytes,
        .ed2020,
        .{ .mac = .{ .algorithm = .aes_gmac_128, .key = &@as([16]u8, @splat(0x2a)) } },
    ));
}

test "parse: reserved-field disagreement is rejected" {
    var out: [512]u8 = undefined;
    const frame_bytes = try buildSample(&out, .hmac_sha256_128, &sample_key);

    // Flag set, length zero.
    var a: [512]u8 = undefined;
    @memcpy(a[0..frame_bytes.len], frame_bytes);
    std.mem.writeInt(u16, a[8..10], 0, .big);
    try testing.expectError(error.ExtensionFlagMismatch, parse(a[0..frame_bytes.len], .ed2020));

    // Length non-zero, flag clear.
    var b: [512]u8 = undefined;
    @memcpy(b[0..frame_bytes.len], frame_bytes);
    std.mem.writeInt(u16, b[6..8], 0, .big);
    try testing.expectError(error.ExtensionFlagMismatch, parse(b[0..frame_bytes.len], .ed2020));

    // Extension longer than the frame Length allows.
    var c: [512]u8 = undefined;
    @memcpy(c[0..frame_bytes.len], frame_bytes);
    std.mem.writeInt(u16, c[8..10], 0xfff0, .big);
    try testing.expectError(error.ExtensionLengthMismatch, parse(c[0..frame_bytes.len], .ed2020));
}

test "parse: rejects short buffers and a Length below the header" {
    try testing.expectError(error.Truncated, parse(&.{ 0x88, 0xb8, 0x30, 0x01 }, .ed2020));
    var short = [_]u8{ 0x88, 0xb8, 0x30, 0x01, 0x00, 0x04, 0, 0, 0, 0 };
    try testing.expectError(error.LengthTooSmall, parse(&short, .ed2020));
    var claims_more = [_]u8{ 0x88, 0xb8, 0x30, 0x01, 0x00, 0x40, 0, 0, 0, 0 };
    try testing.expectError(error.Truncated, parse(&claims_more, .ed2020));
}

test "parse: rejects a leading EtherType that is neither GOOSE nor SV" {
    // Audit finding N11: `parse` used to read and return `ether_type`
    // without checking it -- a caller who stripped the wrong number of
    // link-layer octets (14 for untagged Ethernet, 18 with an 802.1Q tag
    // still attached) got a `Frame` built from the wrong offset with no
    // signal anything was wrong. Both real values are still accepted.
    var goose_frame = [_]u8{ 0x88, 0xb8, 0x30, 0x01, 0x00, 0x08, 0, 0, 0, 0 };
    try testing.expect(!std.meta.isError(parse(&goose_frame, .ed2020)));
    var sv_frame = [_]u8{ 0x88, 0xba, 0x30, 0x01, 0x00, 0x08, 0, 0, 0, 0 };
    try testing.expect(!std.meta.isError(parse(&sv_frame, .ed2020)));

    var wrong_ethertype = [_]u8{ 0x08, 0x00, 0x30, 0x01, 0x00, 0x08, 0, 0, 0, 0 }; // 0x0800 = IPv4
    try testing.expectError(error.UnknownEtherType, parse(&wrong_ethertype, .ed2020));
    // The classic offset mistake this finding names: an 802.1Q-tagged frame
    // handed to `parse` unstripped starts with the tag, not the EtherType.
    var vlan_tagged = [_]u8{ 0x81, 0x00, 0x00, 0x64, 0x88, 0xb8, 0x30, 0x01, 0x00, 0x08, 0, 0, 0, 0 };
    try testing.expectError(error.UnknownEtherType, parse(&vlan_tagged, .ed2020));
}

test "unauthenticated frames round-trip and are rejected by verify" {
    // A plain 61850-8-1 frame: no extension, both reserved fields zero.
    var out: [64]u8 = undefined;
    std.mem.writeInt(u16, out[0..2], ether_type_goose, .big);
    std.mem.writeInt(u16, out[2..4], 0x3001, .big);
    std.mem.writeInt(u16, out[4..6], @intCast(header_size + sample_apdu.len), .big);
    std.mem.writeInt(u16, out[6..8], 0, .big);
    std.mem.writeInt(u16, out[8..10], 0, .big);
    @memcpy(out[apdu_offset..][0..sample_apdu.len], &sample_apdu);
    const bytes = out[0 .. apdu_offset + sample_apdu.len];

    const f = try parse(bytes, .ed2020);
    try testing.expect(!f.hasExtension());
    try testing.expectEqualSlices(u8, &sample_apdu, f.apdu);
    try testing.expectError(error.NoExtension, verify(
        bytes,
        .ed2020,
        .{ .mac = .{ .algorithm = .hmac_sha256_128, .key = &sample_key } },
    ));
}

test "ts2007 header profile: length in Reserved 1, no flag bit" {
    var out: [512]u8 = undefined;
    const frame_bytes = try build(&out, .{
        .appid = 0x4002,
        .apdu = &sample_apdu,
        .header = .ts2007,
        .auth = .{ .key_id = 1, .tag = &.{} },
    }, .{ .mac = .{ .algorithm = .hmac_sha256_128, .key = &sample_key } });

    const f = try parse(frame_bytes, .ts2007);
    try testing.expectEqual(@as(u16, 0), f.reserved2);
    try testing.expectEqual(f.extension.len, @as(usize, f.reserved1 & 0xff));
    const r = try verify(frame_bytes, .ts2007, .{ .mac = .{ .algorithm = .hmac_sha256_128, .key = &sample_key } });
    try testing.expectEqualSlices(u8, &sample_apdu, r.frame.apdu);

    // Reading the same bytes under the 2020 profile misreads the extension
    // length and must not authenticate.
    try testing.expect(std.meta.isError(verify(
        frame_bytes,
        .ed2020,
        .{ .mac = .{ .algorithm = .hmac_sha256_128, .key = &sample_key } },
    )));
}

test "ts2007: a 2048-bit signature extension does not fit the single length octet" {
    // Recorded as a test because it is a real tension in the 2007 shape, not
    // a limitation of this implementation: a single length octet caps the
    // extension at 255 octets, while the 2007 profile's own RSASSA-PSS
    // signature is 128 octets for a 1024-bit key and 256 for a 2048-bit one.
    // A deployment on 2048-bit keys therefore cannot be using a one-octet
    // length field, whatever the secondary literature says — which is exactly
    // why `HeaderProfile` is a parameter. See SPEC.md.
    const keys = @import("test_keys.zig");
    var sk = try keys.rsa2048SecretKey();
    defer sk.deinit();
    var prng = std.Random.DefaultPrng.init(3);

    var out: [1024]u8 = undefined;
    try testing.expectError(error.ExtensionTooLong, build(&out, .{
        .appid = 1,
        .apdu = &sample_apdu,
        .header = .ts2007,
        .auth = .{ .key_id = 1, .tag = &.{} },
    }, .{ .rsa_pss_sha256 = .{ .key = sk, .random = prng.random() } }));

    // A 1024-bit signature (128 octets of tag, 139 octets of extension) does fit.
    var sk1024 = try keys.rsa1024SecretKey();
    defer sk1024.deinit();
    const frame_bytes = try build(&out, .{
        .appid = 1,
        .apdu = &sample_apdu,
        .header = .ts2007,
        .auth = .{ .key_id = 1, .tag = &.{} },
    }, .{ .rsa_pss_sha256 = .{ .key = sk1024, .random = prng.random() } });
    const r = try verify(frame_bytes, .ts2007, .{ .rsa_pss_sha256 = try keys.rsa1024PublicKey() });
    try testing.expectEqual(@as(usize, 128), r.tag.len);
}

test "IV presence must match the algorithm in both directions" {
    var out: [512]u8 = undefined;
    // GMAC without an IV.
    try testing.expectError(error.IvMismatch, build(&out, .{
        .appid = 1,
        .apdu = &sample_apdu,
        .auth = .{ .key_id = 1, .tag = &.{} },
    }, .{ .mac = .{ .algorithm = .aes_gmac_128, .key = &@as([16]u8, @splat(0x2a)) } }));
    // HMAC with one.
    try testing.expectError(error.IvMismatch, build(&out, .{
        .appid = 1,
        .apdu = &sample_apdu,
        .auth = .{ .key_id = 1, .iv = @as([12]u8, @splat(0)), .tag = &.{} },
    }, .{ .mac = .{ .algorithm = .hmac_sha256_128, .key = &sample_key } }));
}

test "GMAC IV: no (key, IV) pair is ever emitted twice, across publishers of one group key" {
    // Regression for the wave-2 audit's F1. The IV used to be a plain
    // caller-supplied `[12]u8` with no contract, and the module's own sample
    // handed it the constant `0x11 ** 12`. Under a 62351-9 *group* key, two
    // publishers doing that repeat the pair immediately, which leaks GHASH's
    // subkey H and yields universal forgery.
    //
    // The oracle is deliberately the wire, not the counter: the IV is read back
    // out of each built frame via `verify`, because that is the value an
    // attacker sees.
    var out: [512]u8 = undefined;
    const group_key = @as([16]u8, @splat(0x2a)); // ONE key, shared by the segment
    var seen = std.AutoHashMap([12]u8, void).init(testing.allocator);
    defer seen.deinit();

    for ([_]u32{ 0x3001, 0x3002 }) |publisher| {
        var counter = IvCounter.init(publisher);
        for (0..256) |_| {
            const frame = try build(&out, .{
                .appid = @intCast(publisher & 0xffff),
                .apdu = &sample_apdu,
                .auth = .{ .key_id = 7, .tag = &.{} },
                .iv_source = .{ .counter = &counter },
            }, .{ .mac = .{ .algorithm = .aes_gmac_128, .key = &group_key } });
            const r = try verify(frame, .ed2020, .{
                .mac = .{ .algorithm = .aes_gmac_128, .key = &group_key },
            });
            const iv = r.iv.?;
            try testing.expect(!seen.contains(iv)); // the whole guarantee
            try seen.put(iv, {});
        }
        try testing.expectEqual(@as(u64, 256), counter.invocation);
    }
    // 512 frames, 512 distinct IVs: the fixed field kept the two publishers
    // apart and the invocation field kept each publisher's frames apart.
    try testing.expectEqual(@as(usize, 512), seen.count());
}

test "positive control: a fixed IV repeats, which is what the counter prevents" {
    // Sentinel proving the test above has teeth: the same loop with a constant
    // IV — the module's own pre-fix sample value — emits the same (key, IV)
    // pair twice. `asserted_unique` carries its promise in its name because
    // nothing here can check it.
    var out: [512]u8 = undefined;
    var ivs: [2][12]u8 = undefined;
    for (&ivs) |*slot| {
        const frame = try build(&out, .{
            .appid = 0x3001,
            .apdu = &sample_apdu,
            .auth = .{ .key_id = 7, .tag = &.{} },
            .iv_source = .{ .asserted_unique = @as([12]u8, @splat(0x11)) },
        }, .{ .mac = .{ .algorithm = .aes_gmac_128, .key = &@as([16]u8, @splat(0x2a)) } });
        const r = try verify(frame, .ed2020, .{
            .mac = .{ .algorithm = .aes_gmac_128, .key = &@as([16]u8, @splat(0x2a)) },
        });
        slot.* = r.iv.?;
    }
    try testing.expect(std.mem.eql(u8, &ivs[0], &ivs[1]));
}

test "GMAC IV: build refuses every way of not having a unique-IV source" {
    var out: [512]u8 = undefined;
    const gmac: Sealer = .{ .mac = .{ .algorithm = .aes_gmac_128, .key = &@as([16]u8, @splat(0x2a)) } };
    // (a) No source at all.
    try testing.expectError(error.IvMismatch, build(&out, .{
        .appid = 1,
        .apdu = &sample_apdu,
        .auth = .{ .key_id = 1, .tag = &.{} },
    }, gmac));
    // (b) The pre-fix path: an IV written straight into the value struct,
    // bypassing the contract. Refused even though the octets are well-formed.
    try testing.expectError(error.IvMismatch, build(&out, .{
        .appid = 1,
        .apdu = &sample_apdu,
        .auth = .{ .key_id = 1, .iv = @as([12]u8, @splat(0x11)), .tag = &.{} },
    }, gmac));
    // (c) A source for a profile that takes none — and the counter must not be
    // drawn down by a call that fails.
    var c = IvCounter.init(1);
    try testing.expectError(error.IvMismatch, build(&out, .{
        .appid = 1,
        .apdu = &sample_apdu,
        .auth = .{ .key_id = 1, .tag = &.{} },
        .iv_source = .{ .counter = &c },
    }, .{ .mac = .{ .algorithm = .hmac_sha256_128, .key = &sample_key } }));
    try testing.expectEqual(@as(u64, 0), c.invocation);
}

test "GMAC IV: the counter refuses at SP 800-38D's per-key invocation cap" {
    var c = IvCounter.init(0xdead_beef);
    c.invocation = gmac_max_invocations - 1;
    const last = try c.next();
    try testing.expectEqualSlices(u8, &[_]u8{
        0xde, 0xad, 0xbe, 0xef, 0x00, 0x00, 0x00, 0x00, 0xff, 0xff, 0xff, 0xff,
    }, &last);
    // Refused, not wrapped: a wrapped invocation field repeats every IV.
    try testing.expectError(error.IvSpaceExhausted, c.next());
    try testing.expectEqual(gmac_max_invocations, c.invocation);
}

test "AuthenticationValue: encode/parse round-trip with and without an IV" {
    var out: [128]u8 = undefined;
    const tag = @as([16]u8, @splat(0xa5));
    for ([_]?[12]u8{ null, @as([12]u8, @splat(0x33)) }) |iv| {
        const v: AuthenticationValue = .{
            .version = 1,
            .time_of_current_key = 0x1234_5678,
            .time_to_next_key = 0x4321,
            .iv = iv,
            .key_id = 0x0bad_c0de,
            .tag = &tag,
        };
        const enc = try v.encode(&out);
        try testing.expectEqual(v.encodedLen(), enc.len);
        const back = try AuthenticationValue.parse(enc, iv != null, max_mac_len);
        try testing.expectEqual(v.time_of_current_key, back.time_of_current_key);
        try testing.expectEqual(v.time_to_next_key, back.time_to_next_key);
        try testing.expectEqual(v.key_id, back.key_id);
        try testing.expectEqualSlices(u8, &tag, back.tag);
        if (iv) |want| try testing.expectEqualSlices(u8, &want, &back.iv.?) else try testing.expect(back.iv == null);
    }
}

test "AuthenticationValue: parse rejects trailing bytes and empty tags" {
    var out: [128]u8 = undefined;
    const tag = @as([16]u8, @splat(0xa5));
    const enc = try (AuthenticationValue{ .key_id = 1, .tag = &tag }).encode(&out);
    var longer: [128]u8 = undefined;
    @memcpy(longer[0..enc.len], enc);
    longer[enc.len] = 0x00;
    try testing.expectError(error.MalformedExtension, AuthenticationValue.parse(longer[0 .. enc.len + 1], false, max_mac_len));

    // A value that stops exactly at the fixed fields has a zero-length tag.
    const empty = try (AuthenticationValue{ .key_id = 1, .tag = &.{} }).encode(&out);
    try testing.expectError(error.MalformedExtension, AuthenticationValue.parse(empty, false, max_mac_len));
}

test "AuthenticationValue: an over-long tag is refused by the parse bound" {
    var out: [128]u8 = undefined;
    const tag = @as([40]u8, @splat(0xa5));
    const enc = try (AuthenticationValue{ .key_id = 1, .tag = &tag }).encode(&out);
    try testing.expectError(error.TagTooLong, AuthenticationValue.parse(enc, false, max_mac_len));
}

// ── signature profile ───────────────────────────────────────────────────────

test "RSASSA-PSS/SHA-256 signature profile round-trips and rejects tampering" {
    const keys = @import("test_keys.zig");
    const sk = try keys.rsa2048SecretKey();
    const pk = try keys.rsa2048PublicKey();
    var prng = std.Random.DefaultPrng.init(0x62351_06);

    var out: [1024]u8 = undefined;
    const frame_bytes = try build(&out, .{
        .appid = 0x3002,
        .apdu = &sample_apdu,
        .auth = .{ .key_id = 42, .tag = &.{} },
    }, .{ .rsa_pss_sha256 = .{ .key = sk, .random = prng.random() } });

    const r = try verify(frame_bytes, .ed2020, .{ .rsa_pss_sha256 = pk });
    try testing.expectEqual(@as(usize, 256), r.tag.len);
    try testing.expectEqual(@as(u32, 42), r.unauthenticated.key_id);

    out[apdu_offset + 3] ^= 0x08;
    try testing.expectError(error.AuthenticationFailed, verify(frame_bytes, .ed2020, .{ .rsa_pss_sha256 = pk }));
}

test "ECDSA P-256/SHA-256 signature profile round-trips and rejects tampering" {
    const seed = @as([EcdsaP256.KeyPair.seed_length]u8, @splat(0x17));
    var kp: EcdsaP256.KeyPair = undefined;
    EcdsaP256.KeyPair.generateDeterministicInto(&kp, &seed) catch unreachable;
    defer std.crypto.secureZero(u8, std.mem.asBytes(&kp));

    var out: [512]u8 = undefined;
    const frame_bytes = try build(&out, .{
        .appid = 0x3003,
        .apdu = &sample_apdu,
        .auth = .{ .key_id = 9, .tag = &.{} },
    }, .{ .ecdsa_p256_sha256 = .{ .key_pair = &kp, .noise = @as([EcdsaP256.noise_length]u8, @splat(0x5c)) } });

    const r = try verify(frame_bytes, .ed2020, .{ .ecdsa_p256_sha256 = kp.public_key });
    try testing.expectEqual(@as(usize, 64), r.tag.len);

    out[4] ^= 0x00; // no-op, keep Length intact
    out[apdu_offset] ^= 0x40;
    try testing.expectError(error.AuthenticationFailed, verify(frame_bytes, .ed2020, .{ .ecdsa_p256_sha256 = kp.public_key }));
}

// ── the raw escape seam ─────────────────────────────────────────────────────

/// Stand-in for an unmodelled algorithm: HMAC-SHA-512 truncated to 20 octets,
/// which appears in no IEC 62351-6 table. It exists to prove the seam works,
/// not to suggest anyone deploy it.
const DemoRaw = struct {
    key: []const u8,

    fn compute(ctx: *anyopaque, domain: []const u8, iv: ?[12]u8, out: []u8) anyerror!void {
        _ = iv;
        const self: *DemoRaw = @ptrCast(@alignCast(ctx));
        var full: [64]u8 = undefined;
        std.crypto.auth.hmac.sha2.HmacSha512.create(&full, domain, self.key);
        @memcpy(out[0..20], full[0..20]);
    }

    fn check(ctx: *anyopaque, domain: []const u8, iv: ?[12]u8, tag: []const u8) bool {
        var expected: [20]u8 = undefined;
        compute(ctx, domain, iv, &expected) catch return false;
        return constantTimeEql(&expected, tag);
    }
};

test "raw seam: an unmodelled algorithm round-trips and still rejects tampering" {
    var demo: DemoRaw = .{ .key = &sample_key };
    const sealer: Sealer = .{ .raw = .{ .ctx = &demo, .tag_len = 20, .sealFn = DemoRaw.compute } };
    const verifier: Verifier = .{ .raw = .{ .ctx = &demo, .tag_len = 20, .verifyFn = DemoRaw.check } };

    var out: [512]u8 = undefined;
    const frame_bytes = try build(&out, .{ .appid = 7, .apdu = &sample_apdu, .auth = .{ .tag = &.{} } }, sealer);
    const r = try verify(frame_bytes, .ed2020, verifier);
    try testing.expectEqual(@as(usize, 20), r.tag.len);

    out[apdu_offset + 1] ^= 0x02;
    try testing.expectError(error.AuthenticationFailed, verify(frame_bytes, .ed2020, verifier));
}

/// A deliberately careless `RawVerifier` callback: it ignores `tag` entirely
/// and always says yes. Stands in for an implementer who forgot to check the
/// tag length themselves and relies on the module's own defense-in-depth.
fn alwaysTrueRaw(_: *anyopaque, _: []const u8, _: ?[12]u8, _: []const u8) bool {
    return true;
}

test "checkTag: a RawVerifier's declared tag_len is enforced even if verifyFn itself is careless" {
    // `DemoRaw` above always checks length correctly (via `constantTimeEql`),
    // so it alone could never distinguish `checkTag`'s own `r.tag_len ==
    // tag.len` guard from redundancy: the guard is what actually matters when
    // a `RawVerifier` implementation, like this one, does not check length —
    // without it, a verifier configured for one tag length would accept a
    // frame carrying a tag of any other length as long as `verifyFn` (here,
    // unconditionally) says yes.
    var demo: DemoRaw = .{ .key = &sample_key };
    const sealer: Sealer = .{ .raw = .{ .ctx = &demo, .tag_len = 20, .sealFn = DemoRaw.compute } };

    var out: [512]u8 = undefined;
    const frame_bytes = try build(&out, .{ .appid = 7, .apdu = &sample_apdu, .auth = .{ .tag = &.{} } }, sealer);

    // The frame carries a 20-byte tag on the wire. A verifier misconfigured
    // with tag_len = 32 must be rejected outright — the naive `verifyFn`
    // would happily say yes to anything, so only the length guard saves this.
    const mismatched_verifier: Verifier = .{ .raw = .{ .ctx = &demo, .tag_len = 32, .verifyFn = alwaysTrueRaw } };
    try testing.expectError(error.AuthenticationFailed, verify(frame_bytes, .ed2020, mismatched_verifier));

    // Sanity: the matching tag_len (with the same careless verifyFn) does
    // "verify" — this test is about the length guard, not about `alwaysTrueRaw`
    // being a real check.
    const matched_verifier: Verifier = .{ .raw = .{ .ctx = &demo, .tag_len = 20, .verifyFn = alwaysTrueRaw } };
    _ = try verify(frame_bytes, .ed2020, matched_verifier);
}

test "constantTimeEql agrees with mem.eql on every length it special-cases" {
    var a: [64]u8 = undefined;
    for (&a, 0..) |*x, i| x.* = @truncate(i *% 31);
    for ([_]usize{ 0, 1, 7, 8, 10, 16, 20, 32, 64 }) |n| {
        var b: [64]u8 = a;
        try testing.expectEqual(std.mem.eql(u8, a[0..n], b[0..n]), constantTimeEql(a[0..n], b[0..n]));
        if (n > 0) {
            b[n - 1] ^= 0x80;
            try testing.expect(!constantTimeEql(a[0..n], b[0..n]));
        }
    }
    try testing.expect(!constantTimeEql(a[0..8], a[0..16]));
}

test "F6: build's tag scratch buffer is sized per sealer, not always rsa.max_modulus_len" {
    // The wave-2 audit's F6: goose.zig reserved rsa.max_modulus_len (512
    // bytes) even for a 10-octet HMAC tag. tagBufLen must track the sealer:
    // MAC and ECDSA get a buffer sized to their own worst case, and only the
    // RSA/raw variants — which can genuinely need up to a 4096-bit modulus —
    // pay for the full rsa.max_modulus_len ceiling.
    try testing.expectEqual(@as(usize, 32), tagBufLen(.mac));
    try testing.expectEqual(EcdsaP256.Signature.encoded_length, tagBufLen(.ecdsa_p256_sha256));
    try testing.expectEqual(rsa.max_modulus_len, tagBufLen(.rsa_pss_sha256));
    try testing.expectEqual(rsa.max_modulus_len, tagBufLen(.raw));
    try testing.expect(tagBufLen(.mac) < rsa.max_modulus_len);
    try testing.expect(tagBufLen(.ecdsa_p256_sha256) < rsa.max_modulus_len);

    // And build() still round-trips correctly through the now-per-variant-
    // sized buffer for the smallest (MAC) case.
    var out: [128]u8 = undefined;
    const key = @as([16]u8, @splat(0x2a));
    const sealer: Sealer = .{ .mac = .{ .algorithm = .hmac_sha256_80, .key = &key } };
    const frame = try build(&out, .{ .appid = 1, .apdu = "abc" }, sealer);
    const r = try verify(frame, .ed2020, .{ .mac = .{ .algorithm = .hmac_sha256_80, .key = &key } });
    try testing.expectEqual(@as(usize, 10), r.tag.len);
}

/// The corpus-entry format `Smith.slice` reads: a little-endian u32 length,
/// then the frame. Was a local copy in every file that needed it -- 33 across 12
/// modules in three shapes -- each with its own note about the same trap (the
/// array has to be container-level or the returned slice dangles with the RIGHT
/// length and garbage behind it). It lives in `testkit.fuzz` now, with tests
/// that drive the real `std.testing.Smith` over what it produces.
const fuzzSeedInto = @import("testkit").fuzz.seedInto;

/// A seed followed by the eight octets the `profile` draw reads, so the corpus
/// chooses the header profile — which the collapsed `value(bool)` could not.
fn gooseSeed(out: []u8, frame: []const u8, ed2020: bool) []const u8 {
    const s = fuzzSeedInto(out, frame);
    std.mem.writeInt(u64, out[s.len..][0..8], if (ed2020) 1 else 0, .little);
    return out[0 .. s.len + 8];
}

test "fuzz: frame parse never panics and stays inside the buffer" {
    var built: [256]u8 = undefined;
    const frame = try buildSample(&built, .hmac_sha256_128, &sample_key);
    var flipped: [256]u8 = undefined;
    @memcpy(flipped[0..frame.len], frame);
    flipped[frame.len - 1] ^= 0xFF; // a frame whose MAC will not verify
    var short: [256]u8 = undefined;
    @memcpy(short[0..frame.len], frame);
    short[3] = 0x00; // a length field that disagrees with the frame

    var bufs: [7][300]u8 = undefined;
    const seeds = [_][]const u8{
        gooseSeed(&bufs[0], frame, true),
        gooseSeed(&bufs[1], frame, false),
        gooseSeed(&bufs[2], flipped[0..frame.len], true),
        gooseSeed(&bufs[3], short[0..frame.len], true),
        gooseSeed(&bufs[4], frame[0 .. frame.len / 2], true), // truncated
        gooseSeed(&bufs[5], frame[0..4], false), // header only
        gooseSeed(&bufs[6], &.{ 0x01, 0x02 }, true),
    };
    try testing.fuzz({}, fuzzParse, .{ .corpus = &seeds });
}

fn fuzzParse(_: void, smith: *std.testing.Smith) !void {
    var buf: [160]u8 = undefined;
    // ⚠ One `smith.slice` call, never `bytes` followed by a ranged length.
    // `Smith.bytes` consumes the whole remaining seed, and the ranged draw then
    // finds fewer than eight octets left and returns the range MINIMUM — so the
    // length was 0 for every seed and this harness only ever saw the empty
    // input. Measured on 2026-09-06 over the corpus above: **0 of 7
    // non-empty, 0 that parsed, and `profile` `.ts2007` on every single run
    // before; 7 of 7 non-empty, 4 that parsed, and `.ed2020` on 5 of the 7
    // after.**
    const len: usize = smith.slice(&buf);
    const bytes = buf[0..len];
    // `profile` follows the frame and is drawn with a full-width `value`.
    const profile: HeaderProfile = if (smith.value(u64) & 1 == 1) .ed2020 else .ts2007;

    const f = parse(bytes, profile) catch return;
    try testing.expect(f.bytes.len <= bytes.len);
    try testing.expect(f.apdu.len + f.extension.len + header_size == f.length);
    try testing.expect(f.macDomain().len <= f.bytes.len);

    // Verification of arbitrary bytes must fail cleanly, never trap.
    _ = verify(bytes, profile, .{ .mac = .{ .algorithm = .hmac_sha256_128, .key = &sample_key } }) catch return;
}

test "fuzz: extension parse never panics for arbitrary extension octets" {
    var built: [256]u8 = undefined;
    const frame = try buildSample(&built, .hmac_sha256_128, &sample_key);
    const parsed = try parse(frame, .ed2020);
    const gmac_key = @as([16]u8, @splat(0x2a));
    var gmac_built: [256]u8 = undefined;
    const gmac_frame = try buildSample(&gmac_built, .aes_gmac_128, &gmac_key);
    const gmac_parsed = try parse(gmac_frame, .ed2020);

    var bufs: [6][300]u8 = undefined;
    const seeds = [_][]const u8{
        gooseSeed(&bufs[0], parsed.extension, false), // an HMAC extension, no IV
        gooseSeed(&bufs[1], parsed.extension, true), // ... read as if it had one
        gooseSeed(&bufs[2], gmac_parsed.extension, true), // a GMAC extension, with IV
        gooseSeed(&bufs[3], gmac_parsed.extension, false),
        gooseSeed(&bufs[4], parsed.extension[0 .. parsed.extension.len / 2], false),
        gooseSeed(&bufs[5], &.{0x80}, false),
    };
    try testing.fuzz({}, fuzzExtension, .{ .corpus = &seeds });
}

fn fuzzExtension(_: void, smith: *std.testing.Smith) !void {
    var buf: [96]u8 = undefined;
    // ⚠ One `smith.slice` call, never `bytes` followed by a ranged length.
    // `Smith.bytes` consumes the whole remaining seed, and the ranged draw then
    // finds fewer than eight octets left and returns the range MINIMUM — so the
    // length was 0 for every seed and this harness only ever saw the empty
    // input. Measured on 2026-09-06 over the corpus above: **0 of 6
    // non-empty, 0 that parsed, and `expect_iv` `false` on every single run
    // before; 6 of 6 non-empty, 4 that parsed, and `true` on 2 of the 6 after.**
    const len: usize = smith.slice(&buf);
    // `expect_iv` follows the octets and is drawn with a full-width `value`.
    const expect_iv = smith.value(u64) & 1 == 1;
    const v = AuthenticationValue.parse(buf[0..len], expect_iv, max_mac_len) catch return;
    try testing.expect(v.tag.len <= max_mac_len);
    try testing.expectEqual(expect_iv, v.iv != null);
}

fn zeroSeal(_: *anyopaque, _: []const u8, _: ?[12]u8, out: []u8) anyerror!void {
    @memset(out, 0);
}

test "mutation: header reserved-field encoding at its edges, hasExtension, IV counter rekey" {
    const ed = HeaderProfile.ed2020;
    const r_max = try ed.encodeReserved(0, 0xffff);
    try testing.expectEqual(@as(u16, 0x8000), r_max[0]);
    try testing.expectEqual(@as(u16, 0xffff), r_max[1]);
    try testing.expectError(error.ExtensionTooLong, ed.encodeReserved(0, 0x1_0000));
    const r_one = try ed.encodeReserved(0, 1);
    try testing.expectEqual(@as(u16, 0x8000), r_one[0]); // a 1-octet extension still sets the flag
    try testing.expectEqual(@as(u16, 1), r_one[1]);
    const r_none = try ed.encodeReserved(0x0001, 0);
    try testing.expectEqual(@as(u16, 0x0001), r_none[0]); // no extension: no flag

    const hdr07 = HeaderProfile.ts2007;
    const t_max = try hdr07.encodeReserved(0x0100, 0xff);
    try testing.expectEqual(@as(u16, 0x01ff), t_max[0]);
    try testing.expectEqual(@as(u16, 0), t_max[1]);
    try testing.expectError(error.ExtensionTooLong, hdr07.encodeReserved(0, 0x100));
    try testing.expectError(error.ReservedBitsConflict, hdr07.encodeReserved(0x0080, 5));
    try testing.expectError(error.ReservedBitsConflict, hdr07.encodeReserved(0x0001, 5));
    try testing.expectEqual(@as(u16, 0x0105), (try hdr07.encodeReserved(0x0100, 5))[0]);

    var f = Frame{ .bytes = &.{}, .ether_type = 0, .appid = 0, .length = 0, .reserved1 = 0, .reserved2 = 0, .apdu = &.{}, .extension = &.{} };
    try testing.expect(!f.hasExtension());
    f.extension = &.{0xaa};
    try testing.expect(f.hasExtension());

    var c = IvCounter.init(0xAABBCCDD);
    _ = try c.next();
    _ = try c.next();
    c.rekeyed();
    const iv = try c.next();
    try testing.expectEqualSlices(u8, &.{ 0xAA, 0xBB, 0xCC, 0xDD, 0, 0, 0, 0, 0, 0, 0, 0 }, &iv);
    try testing.expectEqual(@as(u64, 1), c.invocation);
}

test "mutation: the extension value rejects trailing bytes inside its sequence" {
    var buf: [128]u8 = undefined;
    const av: AuthenticationValue = .{ .tag = &.{ 1, 2, 3, 4, 5, 6, 7, 8 } };
    const ext = try av.encode(&buf);
    // SEQUENCE { auth-value, NULL } : a well-formed extra element after the value.
    var body: [64]u8 = undefined;
    const inner = ext[2..];
    @memcpy(body[0..inner.len], inner);
    body[inner.len] = 0x05;
    body[inner.len + 1] = 0x00;
    var out: [80]u8 = undefined;
    const e2 = try ber.writeElement(&out, extension_tag, body[0 .. inner.len + 2]);
    try testing.expectError(error.MalformedExtension, AuthenticationValue.parse(e2, false, 32));
    // The unmodified encoding parses.
    _ = try AuthenticationValue.parse(ext, false, 32);
}

test "mutation: build refuses an empty tag, frames past 65535, and an exact buffer works" {
    var out: [512]u8 = undefined;
    try testing.expectError(error.UnsupportedAlgorithm, build(&out, .{ .appid = 1, .apdu = &sample_apdu }, .{ .mac = .{ .algorithm = .none, .key = &sample_key } }));

    // Exact output buffer: len bytes suffice, len - 1 do not.
    const frame = try buildSample(&out, .hmac_sha256_128, &sample_key);
    const n = frame.len;
    var exact: [512]u8 = undefined;
    _ = try buildSample(exact[0..n], .hmac_sha256_128, &sample_key);
    try testing.expectError(error.BufferTooSmall, buildSample(exact[0 .. n - 1], .hmac_sha256_128, &sample_key));

    // Length counts the 8 header octets + APDU + the 31-octet HMAC-128 extension;
    // 65535 is the largest u16 Length.
    var apdu: [65497]u8 = @splat(0x42);
    var big: [65600]u8 = undefined;
    const sealer: Sealer = .{ .mac = .{ .algorithm = .hmac_sha256_128, .key = &sample_key } };
    const ok = try build(&big, .{ .appid = 1, .apdu = apdu[0..65496] }, sealer);
    try testing.expectEqual(@as(usize, 2 + 65535), ok.len);
    try testing.expectError(error.FrameTooLong, build(&big, .{ .appid = 1, .apdu = apdu[0..65497] }, sealer));
}

test "mutation: verify bounds the tag by the verifier, and refuses a short ECDSA tag" {
    var out: [512]u8 = undefined;
    var dummy: u8 = 0;
    // A raw sealer that writes an 11-octet tag: one more than HMAC-80 allows.
    const sealer11: Sealer = .{ .raw = .{ .ctx = &dummy, .tag_len = 11, .sealFn = zeroSeal } };
    const f11 = try build(&out, .{ .appid = 1, .apdu = &sample_apdu }, sealer11);
    try testing.expectError(error.TagTooLong, verify(f11, .ed2020, .{ .mac = .{ .algorithm = .hmac_sha256_80, .key = &sample_key } }));

    // A 63-octet tag handed to an ECDSA verifier is a failed check, not a
    // slice past the tag.
    const seed = @as([EcdsaP256.KeyPair.seed_length]u8, @splat(0x17));
    var kp: EcdsaP256.KeyPair = undefined;
    EcdsaP256.KeyPair.generateDeterministicInto(&kp, &seed) catch unreachable;
    defer std.crypto.secureZero(u8, std.mem.asBytes(&kp));
    const sealer63: Sealer = .{ .raw = .{ .ctx = &dummy, .tag_len = 63, .sealFn = zeroSeal } };
    const f63 = try build(&out, .{ .appid = 1, .apdu = &sample_apdu }, sealer63);
    try testing.expectError(error.AuthenticationFailed, verify(f63, .ed2020, .{ .ecdsa_p256_sha256 = kp.public_key }));
}

test "mutation: RSA tag length rounds the modulus up to whole octets" {
    const keys = @import("test_keys.zig");
    var sk = try keys.rsa2047SecretKey();
    defer sk.deinit();
    const pk = try keys.rsa2047PublicKey();
    try testing.expectEqual(@as(usize, 2047), pk.n.bits());
    var prng = std.Random.DefaultPrng.init(1);
    const s: Sealer = .{ .rsa_pss_sha256 = .{ .key = sk, .random = prng.random() } };
    try testing.expectEqual(@as(usize, 256), s.tagLen());
    const v: Verifier = .{ .rsa_pss_sha256 = pk };
    try testing.expectEqual(@as(usize, 256), v.maxTagLen());
}

test "a flag bit inside the length octet refuses an extension instead of writing a frame parse rejects" {
    const bad: HeaderProfile = .{ .flag_bit = 3, .length_field = .reserved1_low_byte };
    try testing.expectError(error.ReservedBitsConflict, bad.encodeReserved(0, 5));
    // Without an extension nothing is overlaid.
    try testing.expectEqual(@as(u16, 0), (try bad.encodeReserved(0, 0))[0]);
    const high: HeaderProfile = .{ .flag_bit = 8, .length_field = .reserved1_low_byte };
    try testing.expectEqual(@as(u16, 0x0105), (try high.encodeReserved(0, 5))[0]);
}
