// SPDX-License-Identifier: MIT

//! SNMPv3 message framing (RFC 3412): the message envelope + ScopedPDU, at the
//! plaintext level. Crypto lives one layer up (`usm`, `priv`).
//!
//! Wire form (RFC 3412 §6):
//! ```
//! SNMPv3Message ::= SEQUENCE {
//!     msgVersion            INTEGER (3),
//!     msgGlobalData         HeaderData,
//!     msgSecurityParameters OCTET STRING,   -- opaque; parsed by `usm`
//!     msgData               ScopedPduData
//! }
//! HeaderData ::= SEQUENCE {
//!     msgID INTEGER, msgMaxSize INTEGER, msgFlags OCTET STRING (SIZE(1)),
//!     msgSecurityModel INTEGER            -- USM = 3
//! }
//! ScopedPduData ::= CHOICE { plaintext ScopedPDU, encryptedPDU OCTET STRING }
//! ScopedPDU ::= SEQUENCE { contextEngineID OCTET STRING,
//!                          contextName OCTET STRING, data <PDU> }
//! ```
//!
//! This layer captures `msgSecurityParameters` as an opaque slice (`usm` parses
//! it, and authenticates) and decodes the ScopedPDU's inner PDU with the shared
//! `message.decodePdu`. When the privacy flag is set the msgData is an encrypted
//! OCTET STRING, surfaced verbatim as `.encrypted` for `priv` to decrypt (then
//! `decodeScopedPdu`). Encoding is the symmetric plaintext path.

const std = @import("std");
const ber = @import("ber.zig");
const message = @import("message.zig");

/// The USM security model number (RFC 3411) — the only model this stack targets.
pub const security_model_usm: u32 = 3;

/// SNMPv3 `msgFlags` (RFC 3412 §6.4): a one-octet bit set.
pub const MsgFlags = struct {
    /// authFlag (0x01): the message is authenticated (USM auth params present).
    auth: bool = false,
    /// privFlag (0x02): the scoped PDU is encrypted (msgData is encryptedPDU).
    priv: bool = false,
    /// reportableFlag (0x04): the sender wants a Report on error.
    reportable: bool = false,

    const auth_bit: u8 = 0x01;
    const priv_bit: u8 = 0x02;
    const reportable_bit: u8 = 0x04;

    pub fn fromByte(b: u8) MsgFlags {
        return .{
            .auth = b & auth_bit != 0,
            .priv = b & priv_bit != 0,
            .reportable = b & reportable_bit != 0,
        };
    }

    pub fn toByte(self: MsgFlags) u8 {
        var b: u8 = 0;
        if (self.auth) b |= auth_bit;
        if (self.priv) b |= priv_bit;
        if (self.reportable) b |= reportable_bit;
        return b;
    }
};

/// RFC 3412 §6: the smallest legal `msgMaxSize`.
pub const min_msg_max_size: i32 = 484;

/// The `msgGlobalData` header fields (RFC 3412 §6).
pub const HeaderData = struct {
    msg_id: i32,
    msg_max_size: i32,
    flags: MsgFlags,
    security_model: u32,
};

/// A decoded ScopedPDU (RFC 3412 §6.8): the context identity plus the inner PDU.
/// Slices borrow the source buffer.
pub const ScopedPdu = struct {
    context_engine_id: []const u8,
    context_name: []const u8,
    pdu: message.Pdu,
};

/// The msgData CHOICE: a plaintext ScopedPDU, or the still-encrypted ScopedPDU
/// bytes (privacy flag set) awaiting decryption by `priv`, then `decodeScopedPdu`.
pub const ScopedData = union(enum) {
    plaintext: ScopedPdu,
    encrypted: []const u8,
};

/// A decoded SNMPv3 message. `security_parameters` is the opaque USM blob
/// (parse it with the `usm` layer); all slices borrow the input datagram.
pub const V3Message = struct {
    header: HeaderData,
    security_parameters: []const u8,
    data: ScopedData,
};

pub const DecodeError = message.DecodeError || error{
    /// The message did not announce `version = 3`.
    NotV3,
    /// RFC 3412 §7.2 step 5 / RFC 3414 §3.1: `msgFlags` had privFlag set
    /// with authFlag clear — an unauthenticated message claiming to be
    /// encrypted. `snmpInvalidMsgs`; the message is discarded here rather
    /// than decrypted.
    InvalidSecurityFlags,
    /// `msgSecurityModel` named a security model this stack does not
    /// implement. Only USM (RFC 3411 model 3) is implemented, and a message
    /// naming another model must not be handed to USM anyway.
    UnsupportedSecurityModel,
    /// RFC 3412 §7.2 step 5: the ScopedPduData branch and `msgFlags.privFlag`
    /// disagree — a plaintext ScopedPDU under privFlag (a privacy downgrade
    /// that would otherwise be read as authPriv data), or an encryptedPDU
    /// without it (unauthenticated bytes on their way to the privacy key).
    /// The flag SELECTS the branch; neither half may be inferred from the
    /// other. See `decode`.
    SecurityLevelMismatch,
};

/// Decode an SNMPv3 message envelope. A non-v3 `msgVersion` is `error.NotV3`.
/// The ScopedPDU is fully parsed when plaintext (privacy clear); when the
/// privacy flag / an encryptedPDU OCTET STRING is present, its bytes are
/// returned as `.encrypted` (decrypt with `priv`). Malformed bytes stay typed BER
/// errors — never a panic.
pub fn decode(bytes: []const u8) DecodeError!V3Message {
    var top = ber.Decoder.init(bytes);
    const msg_content = try top.expect(ber.tag.sequence);
    if (!top.done()) return error.TrailingData;

    var m = ber.Decoder.init(msg_content);
    if (try ber.parseInteger(try m.expect(ber.tag.integer)) != 3) return error.NotV3;

    const header = try decodeHeader(try m.expect(ber.tag.sequence));

    // RFC 3412 §7.2 step 5: privFlag without authFlag is not a legal
    // combination, and the message is discarded (`snmpInvalidMsgs`) BEFORE
    // anything is done with it. Enforced at the envelope door rather than
    // in the client, because "before any crypto runs" is the whole point:
    // downstream, `msgData` being an encryptedPDU is what sends the bytes
    // into the privacy layer under the real localized key, and that must
    // not happen for a message nobody authenticated.
    if (header.flags.priv and !header.flags.auth) return error.InvalidSecurityFlags;
    // RFC 3411: `msgSecurityModel` selects the model that processes
    // `msgSecurityParameters`. This stack implements USM only, so a message
    // naming any other model is not one whose security parameters may be
    // parsed as USM.

    if (header.security_model != security_model_usm) return error.UnsupportedSecurityModel;

    const security_parameters = try m.expect(ber.tag.octet_string);

    const data_tlv = try m.any();
    if (!m.done()) return error.TrailingData;

    // ⛔ RFC 3412 §7.2 step 5: `msgFlags.privFlag` SELECTS the ScopedPduData
    // branch. It is not a hint to be reconciled later, and it is not enough to
    // check the flag pair (`priv and !auth`, above) -- the two halves must
    // agree in BOTH directions, or the branch is chosen by whichever the
    // attacker sends:
    //
    //   * privFlag set + a plaintext SEQUENCE was taken as authPriv DATA, so
    //     an adversary holding only the AUTH key could read and inject at
    //     authPriv -- a privacy downgrade that looked like a normal reply.
    //   * privFlag clear + an OCTET STRING was taken as `.encrypted`, so the
    //     client handed UNAUTHENTICATED bytes to `priv.decryptScopedPdu`
    //     under the real localized key, with boots/time/salt (the whole
    //     AES-CFB IV) also attacker-chosen. Measured as a live oracle: 20 000
    //     random ciphertexts produced 8 distinct typed-error classes,
    //     identical in Debug and ReleaseFast. SPEC.md said in as many words
    //     that this must not happen; nothing implemented it.
    //
    // Audit 2026-09-02.
    const data: ScopedData = switch (data_tlv.tag) {
        ber.tag.sequence => blk: {
            if (header.flags.priv) return error.SecurityLevelMismatch;
            break :blk .{ .plaintext = try decodeScopedPdu(data_tlv.content) };
        },
        ber.tag.octet_string => blk: {
            if (!header.flags.priv) return error.SecurityLevelMismatch;
            break :blk .{ .encrypted = data_tlv.content };
        },
        else => return error.UnexpectedTag,
    };
    return .{ .header = header, .security_parameters = security_parameters, .data = data };
}

fn decodeHeader(content: []const u8) DecodeError!HeaderData {
    var d = ber.Decoder.init(content);
    const msg_id = try ber.parseInteger(try d.expect(ber.tag.integer));
    const max_size = try ber.parseInteger(try d.expect(ber.tag.integer));
    const flags_os = try d.expect(ber.tag.octet_string);
    if (flags_os.len != 1) return error.InvalidValue;
    const security_model = try ber.parseInteger(try d.expect(ber.tag.integer));
    if (!d.done()) return error.TrailingData;
    // RFC 3412 §6 SYNTAX: msgID 0..2147483647, msgMaxSize 484..2147483647. A
    // value outside it makes the message no serialization of an SNMPv3Message
    // (§7.2.2: snmpInASNParseErrs, discard). Same as net-snmp's `snmpv3_parse`
    // (snmplib/snmp_api.c: "Received bad msgID" / "bad msgMaxSize").
    const id32 = std.math.cast(i32, msg_id) orelse return error.IntegerTooLarge;
    const max32 = std.math.cast(i32, max_size) orelse return error.IntegerTooLarge;
    if (id32 < 0) return error.InvalidValue;
    if (max32 < min_msg_max_size) return error.InvalidValue;
    return .{
        .msg_id = id32,
        .msg_max_size = max32,
        .flags = MsgFlags.fromByte(flags_os[0]),
        .security_model = ber.toUnsigned(u32, security_model) orelse return error.IntegerTooLarge,
    };
}

/// Decode a plaintext ScopedPDU (RFC 3412 §6.8): contextEngineID, contextName,
/// and the inner PDU. Public so the `priv` layer can call it on a decrypted
/// buffer.
pub fn decodeScopedPdu(content: []const u8) DecodeError!ScopedPdu {
    var d = ber.Decoder.init(content);
    const engine_id = try d.expect(ber.tag.octet_string);
    const context_name = try d.expect(ber.tag.octet_string);
    const pdu_tlv = try d.any();
    if (!d.done()) return error.TrailingData;
    return .{
        .context_engine_id = engine_id,
        .context_name = context_name,
        .pdu = try message.decodePdu(pdu_tlv),
    };
}

/// Parameters for `encode` — the plaintext (noAuthNoPriv / authNoPriv) path.
/// `security_parameters` is the caller-supplied opaque USM blob (build it with
/// the `usm` layer); it may be empty for framing tests. For the privacy
/// (authPriv) send path use `encodeScopedPdu` + the privacy layer's `encrypt` +
/// `encodeEncrypted` instead.
pub const EncodeParams = struct {
    msg_id: i32,
    msg_max_size: i32 = 65507,
    flags: MsgFlags = .{},
    security_model: u32 = security_model_usm,
    security_parameters: []const u8 = &.{},
    context_engine_id: []const u8,
    context_name: []const u8 = &.{},
    pdu: message.EncodePdu,
};

/// Encode a plaintext SNMPv3 message into `buf` (written backwards; the encoded
/// slice, aligned to the end of `buf`, is returned).
pub fn encode(buf: []u8, params: EncodeParams) message.EncodeError![]const u8 {
    var e = ber.Encoder.init(buf);

    // msgData = plaintext ScopedPDU { contextEngineID, contextName, <PDU> }.
    const scoped_mark = e.len();
    try message.encodePdu(&e, params.pdu);
    try e.prependTlv(ber.tag.octet_string, params.context_name);
    try e.prependTlv(ber.tag.octet_string, params.context_engine_id);
    try e.wrap(ber.tag.sequence, scoped_mark);

    try prependEnvelope(&e, params.msg_id, params.msg_max_size, params.flags, params.security_model, params.security_parameters);
    return e.encoded();
}

/// The ScopedPDU identity + payload — the plaintext the privacy layer encrypts.
pub const ScopedPduParams = struct {
    context_engine_id: []const u8,
    context_name: []const u8 = &.{},
    pdu: message.EncodePdu,
};

/// Encode a plaintext ScopedPDU — the full `SEQUENCE { contextEngineID,
/// contextName, <PDU> }` TLV — into `buf`, returning the encoded slice (aligned
/// to the END of `buf`). This is the outgoing privacy path's plaintext: feed the
/// result to the privacy layer's `encrypt`, then frame the ciphertext with
/// `encodeEncrypted`.
pub fn encodeScopedPdu(buf: []u8, params: ScopedPduParams) message.EncodeError![]const u8 {
    var e = ber.Encoder.init(buf);
    const mark = e.len();
    try message.encodePdu(&e, params.pdu);
    try e.prependTlv(ber.tag.octet_string, params.context_name);
    try e.prependTlv(ber.tag.octet_string, params.context_engine_id);
    try e.wrap(ber.tag.sequence, mark);
    return e.encoded();
}

/// Parameters for `encodeEncrypted` — the privacy (authPriv) send path. Same
/// envelope fields as `EncodeParams`, but msgData is the already-encrypted
/// ScopedPDU ciphertext (from the privacy layer's `encrypt` over an
/// `encodeScopedPdu` buffer). Privacy always requires auth (RFC 3414 §1.4.2),
/// so `flags` defaults to authPriv; the matching `msgPrivacyParameters` salt
/// travels inside `security_parameters` (the USM blob).
pub const EncodeEncryptedParams = struct {
    msg_id: i32,
    msg_max_size: i32 = 65507,
    flags: MsgFlags = .{ .auth = true, .priv = true },
    security_model: u32 = security_model_usm,
    security_parameters: []const u8 = &.{},
    /// The encrypted ScopedPDU bytes — written verbatim as the msgData
    /// `encryptedPDU` OCTET STRING.
    encrypted_pdu: []const u8,
};

/// Encode an SNMPv3 message whose msgData is an encryptedPDU OCTET STRING (the
/// RFC 3412 privacy branch of ScopedPduData) into `buf`, returning the encoded
/// slice. The caller then signs the datagram in place via the USM layer (the
/// auth digest covers the whole message, ciphertext included).
pub fn encodeEncrypted(buf: []u8, params: EncodeEncryptedParams) message.EncodeError![]const u8 {
    var e = ber.Encoder.init(buf);
    try e.prependTlv(ber.tag.octet_string, params.encrypted_pdu);
    try prependEnvelope(&e, params.msg_id, params.msg_max_size, params.flags, params.security_model, params.security_parameters);
    return e.encoded();
}

/// Prepend everything above msgData (which the caller has already prepended):
/// msgSecurityParameters, msgGlobalData, msgVersion, and the outer SEQUENCE.
/// For a caller that writes msgData itself (the receiver's Response).
pub fn prependEnvelope(
    e: *ber.Encoder,
    msg_id: i32,
    msg_max_size: i32,
    flags: MsgFlags,
    security_model: u32,
    security_parameters: []const u8,
) message.EncodeError!void {
    // msgSecurityParameters (opaque).
    try e.prependTlv(ber.tag.octet_string, security_parameters);

    // msgGlobalData / HeaderData (prepended in reverse wire order).
    const hdr_mark = e.len();
    try e.prependInteger(ber.tag.integer, security_model);
    try e.prependTlv(ber.tag.octet_string, &.{flags.toByte()});
    try e.prependInteger(ber.tag.integer, msg_max_size);
    try e.prependInteger(ber.tag.integer, msg_id);
    try e.wrap(ber.tag.sequence, hdr_mark);

    // msgVersion = 3, then the outer message SEQUENCE.
    try e.prependInteger(ber.tag.integer, 3);
    try e.wrap(ber.tag.sequence, 0);
}

// ── tests ───────────────────────────────────────────────────────────────────

const testing = std.testing;
const testkit = @import("testkit");
const Oid = @import("oid.zig").Oid;

test "MsgFlags round-trip across all 8 bit combinations" {
    var b: u8 = 0;
    while (b < 8) : (b += 1) {
        const f = MsgFlags.fromByte(b);
        try testing.expectEqual(b, f.toByte());
    }
    // Reserved high bits are ignored on decode.
    const f = MsgFlags.fromByte(0xff);
    try testing.expect(f.auth and f.priv and f.reportable);
}

fn sampleTrapVarbinds() ![2]message.VarBind {
    return .{
        .{ .name = try Oid.parse("1.3.6.1.2.1.1.3.0"), .value = .{ .time_ticks = 4242 } },
        .{ .name = try Oid.parse("1.3.6.1.6.3.1.1.4.1.0"), .value = .{ .oid = try Oid.parse("1.3.6.1.6.3.1.1.5.1") } },
    };
}

test "encode/decode round-trip: plaintext v3 with an inner SNMPv2-Trap" {
    const vbs = try sampleTrapVarbinds();
    var buf: [256]u8 = undefined;
    const dg = try encode(&buf, .{
        .msg_id = 123456,
        .flags = .{ .reportable = true },
        .security_parameters = "usm-blob",
        .context_engine_id = "\x80\x00\x1f\x88\x80",
        .context_name = "ctx",
        .pdu = .{ .type = .trap_v2, .request_id = 99, .varbinds = &vbs },
    });

    const m = try decode(dg);
    try testing.expectEqual(@as(i32, 123456), m.header.msg_id);
    try testing.expectEqual(@as(i32, 65507), m.header.msg_max_size);
    try testing.expect(!m.header.flags.auth and !m.header.flags.priv and m.header.flags.reportable);
    try testing.expectEqual(security_model_usm, m.header.security_model);
    try testing.expectEqualStrings("usm-blob", m.security_parameters);

    const scoped = m.data.plaintext;
    try testing.expectEqualStrings("\x80\x00\x1f\x88\x80", scoped.context_engine_id);
    try testing.expectEqualStrings("ctx", scoped.context_name);
    try testing.expectEqual(@as(i32, 99), scoped.pdu.trap_v2.request_id);
}

test "encode/decode round-trip: inner InformRequest, empty security params" {
    const vbs = try sampleTrapVarbinds();
    var buf: [256]u8 = undefined;
    const dg = try encode(&buf, .{
        .msg_id = 7,
        .context_engine_id = "eng",
        .pdu = .{ .type = .inform_request, .request_id = 4242, .varbinds = &vbs },
    });
    const m = try decode(dg);
    try testing.expectEqual(@as(usize, 0), m.security_parameters.len);
    try testing.expectEqualStrings("", m.data.plaintext.context_name);
    try testing.expectEqual(@as(i32, 4242), m.data.plaintext.pdu.inform_request.request_id);
}

test "decode: privacy flag / encryptedPDU is surfaced verbatim for the priv layer" {
    // Hand-assemble a v3 message whose msgData is an encryptedPDU OCTET STRING.
    var buf: [128]u8 = undefined;
    var e = ber.Encoder.init(&buf);
    const cipher = "\xde\xad\xbe\xef";
    try e.prependTlv(ber.tag.octet_string, cipher); // msgData = encryptedPDU
    try e.prependTlv(ber.tag.octet_string, "sp"); // msgSecurityParameters
    const hdr_mark = e.len();
    try e.prependInteger(ber.tag.integer, security_model_usm);
    try e.prependTlv(ber.tag.octet_string, &.{(MsgFlags{ .auth = true, .priv = true }).toByte()});
    try e.prependInteger(ber.tag.integer, 1500);
    try e.prependInteger(ber.tag.integer, 5);
    try e.wrap(ber.tag.sequence, hdr_mark);
    try e.prependInteger(ber.tag.integer, 3);
    try e.wrap(ber.tag.sequence, 0);

    const m = try decode(e.encoded());
    try testing.expect(m.header.flags.priv);
    try testing.expectEqualStrings(cipher, m.data.encrypted);
}

test "encodeEncrypted round-trip: msgData surfaces as .encrypted verbatim, authPriv flags" {
    var buf: [128]u8 = undefined;
    const cipher = "\x01\x02\x03\x04\x05\x06\x07\x08\x09\x0a\x0b\x0c\x0d\x0e\x0f\x10";
    const dg = try encodeEncrypted(&buf, .{
        .msg_id = 4242,
        .security_parameters = "usm-blob",
        .encrypted_pdu = cipher,
    });
    const m = try decode(dg);
    try testing.expectEqual(@as(i32, 4242), m.header.msg_id);
    try testing.expect(m.header.flags.auth and m.header.flags.priv and !m.header.flags.reportable);
    try testing.expectEqual(security_model_usm, m.header.security_model);
    try testing.expectEqualStrings("usm-blob", m.security_parameters);
    try testing.expectEqualStrings(cipher, m.data.encrypted);
}

test "encodeScopedPdu output decodes via decodeScopedPdu (after peeling the SEQUENCE)" {
    const vbs = try sampleTrapVarbinds();
    var buf: [256]u8 = undefined;
    const tlv = try encodeScopedPdu(&buf, .{
        .context_engine_id = "\x80\x00\x1f\x88\x80",
        .context_name = "ctx",
        .pdu = .{ .type = .trap_v2, .request_id = 31337, .varbinds = &vbs },
    });
    var d = ber.Decoder.init(tlv);
    const content = try d.expect(ber.tag.sequence);
    try testing.expect(d.done());
    const scoped = try decodeScopedPdu(content);
    try testing.expectEqualStrings("\x80\x00\x1f\x88\x80", scoped.context_engine_id);
    try testing.expectEqualStrings("ctx", scoped.context_name);
    try testing.expectEqual(@as(i32, 31337), scoped.pdu.trap_v2.request_id);
}

test "encodeScopedPdu matches the ScopedPDU bytes inside a plaintext encode()" {
    // The plaintext-path msgData and the standalone ScopedPDU TLV must be
    // byte-identical for the same inputs (the privacy plaintext IS that TLV).
    const vbs = try sampleTrapVarbinds();
    var tlv_buf: [256]u8 = undefined;
    const tlv = try encodeScopedPdu(&tlv_buf, .{
        .context_engine_id = "eng",
        .context_name = "n",
        .pdu = .{ .type = .trap_v2, .request_id = 5, .varbinds = &vbs },
    });
    var msg_buf: [256]u8 = undefined;
    const dg = try encode(&msg_buf, .{
        .msg_id = 1,
        .context_engine_id = "eng",
        .context_name = "n",
        .pdu = .{ .type = .trap_v2, .request_id = 5, .varbinds = &vbs },
    });
    // The plaintext ScopedPDU SEQUENCE is the message's trailing bytes.
    try testing.expect(dg.len >= tlv.len);
    try testing.expectEqualSlices(u8, tlv, dg[dg.len - tlv.len ..]);
}

test "decode: a non-v3 message is NotV3" {
    var buf: [64]u8 = undefined;
    const v2 = try message.encode(&buf, .v2c, "public", .{ .type = .trap_v2, .request_id = 1 });
    try testing.expectError(error.NotV3, decode(v2));
}

test "decode: malformed / truncated bytes are typed errors, no panic" {
    try testing.expectError(error.Truncated, decode(&.{}));
    try testing.expectError(error.Truncated, decode(&.{ 0x30, 0x7f, 0x02 }));
}

test "decodeScopedPdu on a hand-built ScopedPDU SEQUENCE content" {
    // Build just a ScopedPDU: contextEngineID "E", contextName "N", inner
    // SNMPv2-Trap, then feed its SEQUENCE *content* to decodeScopedPdu.
    const vbs = try sampleTrapVarbinds();
    var buf: [256]u8 = undefined;
    var e = ber.Encoder.init(&buf);
    try message.encodePdu(&e, .{ .type = .trap_v2, .request_id = 55, .varbinds = &vbs });
    try e.prependTlv(ber.tag.octet_string, "N");
    try e.prependTlv(ber.tag.octet_string, "E");
    // e.encoded() is now the ScopedPDU's SEQUENCE content (unwrapped).
    const scoped = try decodeScopedPdu(e.encoded());
    try testing.expectEqualStrings("E", scoped.context_engine_id);
    try testing.expectEqualStrings("N", scoped.context_name);
    try testing.expectEqual(@as(i32, 55), scoped.pdu.trap_v2.request_id);
}

// ── fuzz: v3 envelope decode off the wire, never panics ─────────────────────
//
// `decode` is the first thing run on a datagram claiming to be SNMPv3 — the
// header (msgID/msgMaxSize/flags/securityModel), the opaque
// securityParameters OCTET STRING (USM bytes, untouched here), and either a
// plaintext ScopedPDU or an `.encrypted` blob are all attacker-controlled
// BER before any authentication has been checked.

/// SNMPv3 datagrams, in the format `Smith.slice` reads (see `testkit.fuzz`).
///
/// ⭐ The accepted half is built at run time by this file's own `encode` and
/// `encodeEncrypted`: the envelope is four nested BER levels and the msgData
/// CHOICE is decided by a flag octet three levels up, so hand-written hex
/// would be a transcription of the encoder rather than an independent vector.
const V3Corpus = struct {
    scratch: [512]u8 = undefined,
    store: [8192]u8 = undefined,
    used: usize = 0,
    entries: [16][]const u8 = undefined,
    n: usize = 0,

    fn push(self: *V3Corpus, frame: []const u8) void {
        const head = testkit.fuzz.seedInto(self.store[self.used..], frame);
        self.entries[self.n] = head;
        self.used += head.len;
        self.n += 1;
    }

    fn build(self: *V3Corpus) ![]const []const u8 {
        const vbs = try sampleTrapVarbinds();
        // Plaintext, reportable, with a context name — the round-trip shape.
        self.push(try encode(&self.scratch, .{
            .msg_id = 123456,
            .flags = .{ .reportable = true },
            .security_parameters = "usm-blob",
            .context_engine_id = "\x80\x00\x1f\x88\x80",
            .context_name = "ctx",
            .pdu = .{ .type = .trap_v2, .request_id = 1, .varbinds = &vbs },
        }));
        // noAuthNoPriv discovery: every flag clear, no security parameters.
        self.push(try encode(&self.scratch, .{
            .msg_id = 1,
            .context_engine_id = "",
            .pdu = .{ .type = .get_request, .request_id = 1 },
        }));
        // authNoPriv with a plaintext ScopedPDU.
        self.push(try encode(&self.scratch, .{
            .msg_id = 2,
            .flags = .{ .auth = true, .reportable = true },
            .security_parameters = "usm-blob",
            .context_engine_id = "\x80\x00\x1f\x88\x80",
            .pdu = .{ .type = .response, .request_id = 2, .varbinds = &vbs },
        }));
        // authPriv: msgData is an encryptedPDU OCTET STRING, surfaced verbatim.
        self.push(try encodeEncrypted(&self.scratch, .{
            .msg_id = 3,
            .flags = .{ .auth = true, .priv = true },
            .security_parameters = "usm-blob",
            .encrypted_pdu = strRepeat("\xDE\xAD\xBE\xEF", 8),
        }));

        // ── refusals, each named by the error it raises ─────────────────────
        // privFlag without authFlag: RFC 3412 §7.2 step 5 discards this
        // BEFORE anything is decrypted.
        self.push(try encode(&self.scratch, .{
            .msg_id = 7,
            .flags = .{ .priv = true },
            .security_parameters = "usm-blob",
            .context_engine_id = "\x80\x00\x1f\x88\x80",
            .pdu = .{ .type = .trap_v2, .request_id = 1, .varbinds = &vbs },
        }));
        // privFlag set but a PLAINTEXT ScopedPDU behind it, and the mirror:
        // privFlag clear with an encryptedPDU. Both are SecurityLevelMismatch,
        // and both used to be accepted silently.
        self.push(try encodeEncrypted(&self.scratch, .{
            .msg_id = 8,
            .flags = .{ .auth = true },
            .security_parameters = "usm-blob",
            .encrypted_pdu = "\xDE\xAD\xBE\xEF",
        }));
        // A security model that is not USM (3).
        self.push(try encode(&self.scratch, .{
            .msg_id = 9,
            .security_model = 2,
            .context_engine_id = "",
            .pdu = .{ .type = .get_request, .request_id = 1 },
        }));
        // NotV3: an SNMPv2c datagram offered to the v3 decoder.
        self.push(&[_]u8{ 0x30, 0x06, 0x02, 0x01, 0x01, 0x04, 0x01, 'x' });
        self.push(&[_]u8{ 0x30, 0x02, 0x02, 0x01 }); // a truncated version INTEGER
        self.push(&[_]u8{0x30}); // a SEQUENCE tag with no length
        self.push(&.{}); // the empty datagram
        return self.entries[0..self.n];
    }
};

test "fuzz: decode never panics on arbitrary bytes" {
    var corpus: V3Corpus = .{};
    try testing.fuzz({}, fuzzDecode, .{ .corpus = try corpus.build() });
}

fn fuzzDecode(_: void, smith: *std.testing.Smith) !void {
    var buf: [512]u8 = undefined;
    // ⚠ One `smith.slice` call, never `smith.bytes` followed by a ranged
    // length. `bytes` takes `@min(buf.len, in.len)` octets and the ranged draw
    // then finds fewer than the eight it needs and returns the range MINIMUM —
    // so `len` was 0 for every seed and `decode` was handed `buf[0..0]`, which
    // fails on the first `expect(sequence)`. Every check the paragraph above
    // names — the flag octet, the security model, the msgData CHOICE — was
    // unreachable from this harness. Measured 2026-09-07 over the corpus
    // above: **0 of 11 seeds non-empty and 0 decoded before; 10 of 11
    // non-empty (the empty datagram is a deliberate seed) and 4 decoded
    // after.**
    const len: usize = smith.slice(&buf);
    _ = decode(buf[0..len]) catch return;
}

test "corpus: every v3 seed reaches decode, and the msgData shapes are pinned" {
    // ⭐ The measurement, executable rather than written in a comment, over the
    // SAME corpus the harness gets. `decoded` alone would be satisfied by a
    // corpus of plaintext envelopes, so the second number splits the msgData
    // CHOICE: `encrypted` counts the datagrams that came out as an
    // encryptedPDU, which is the branch that decides whether attacker bytes
    // reach the decryptor or the PDU parser.
    var corpus: V3Corpus = .{};
    const entries = try corpus.build();
    var nonempty: usize = 0;
    var decoded: usize = 0;
    var plaintext: usize = 0;
    var encrypted: usize = 0;
    for (entries) |sd| {
        var smith: std.testing.Smith = .{ .in = sd };
        var buf: [512]u8 = undefined;
        const len: usize = smith.slice(&buf);
        if (len != 0) nonempty += 1;
        const m = decode(buf[0..len]) catch continue;
        decoded += 1;
        switch (m.data) {
            .plaintext => plaintext += 1,
            .encrypted => encrypted += 1,
        }
    }
    // One short of the corpus length: the empty datagram is a seed on purpose.
    try testing.expectEqual(entries.len - 1, nonempty);
    try testing.expectEqual(@as(usize, 4), decoded);
    try testing.expectEqual(@as(usize, 3), plaintext);
    try testing.expectEqual(@as(usize, 1), encrypted);
}

test "RFC 3412 §7.2 step 5: privFlag without authFlag is discarded before anything is decrypted" {
    const vbs = try sampleTrapVarbinds();
    var buf: [256]u8 = undefined;
    const params: EncodeParams = .{
        .msg_id = 7,
        .flags = .{ .priv = true },
        .security_parameters = "usm-blob",
        .context_engine_id = "\x80\x00\x1f\x88\x80",
        .pdu = .{ .type = .trap_v2, .request_id = 1, .varbinds = &vbs },
    };
    const dg = try encode(&buf, params);
    try testing.expectError(error.InvalidSecurityFlags, decode(dg));

    // Non-vacuity, and the exact bit that matters: the same datagram with
    // authFlag ALSO set — and an encryptedPDU, which is what privFlag now
    // means — decodes. So the rejection is the illegal combination, not the
    // privFlag and not this message shape.
    //
    // ⚠ This arm used to send a PLAINTEXT ScopedPDU with both flags set and
    // assert that it decoded. That shape is the privacy downgrade the
    // 2026-09-02 audit found: the flag said authPriv, the data was in the
    // clear, and `decode` handed it up as authPriv DATA.
    var buf2: [256]u8 = undefined;
    const dg2 = try encodeEncrypted(&buf2, .{
        .msg_id = 7,
        .flags = .{ .priv = true, .auth = true },
        .security_parameters = "usm-blob",
        .encrypted_pdu = "\x01\x02\x03\x04",
    });
    const m = try decode(dg2);
    try testing.expect(m.header.flags.priv and m.header.flags.auth);
    try testing.expect(m.data == .encrypted);

    // And the two combinations that go with a PLAINTEXT ScopedPDU still
    // decode. authPriv is not among them any more -- with privFlag set the
    // msgData must be an encryptedPDU, which the arm above covers.
    for ([_]MsgFlags{
        .{},
        .{ .auth = true },
    }) |f| {
        errdefer std.debug.print("flags byte 0x{x:0>2}\n", .{f.toByte()});
        var b: [256]u8 = undefined;
        var p = params;
        p.flags = f;
        _ = try decode(try encode(&b, p));
    }
}

test "RFC 3412 §7.2 step 5: privFlag SELECTS the ScopedPduData branch, both ways" {
    // ⛔ HIGH regression (audit 2026-09-02). The branch used to be chosen by
    // the msgData TLV tag alone, so both mismatches were accepted:
    //
    //   * privFlag set + a plaintext SEQUENCE was taken as authPriv DATA --
    //     an adversary holding only the AUTH key could read and inject at
    //     authPriv (a privacy downgrade that looks like a normal reply).
    //   * privFlag clear + an OCTET STRING was taken as `.encrypted`, so
    //     UNAUTHENTICATED bytes reached `priv.decryptScopedPdu` under the
    //     real localized key with an attacker-chosen IV. Measured as a live
    //     oracle: 20 000 random ciphertexts, 8 distinct typed-error classes,
    //     identical in Debug and ReleaseFast.
    const vbs = try sampleTrapVarbinds();
    const base: EncodeParams = .{
        .msg_id = 11,
        .security_parameters = "usm-blob",
        .context_engine_id = "\x80\x00\x1f\x88\x80",
        .pdu = .{ .type = .trap_v2, .request_id = 1, .varbinds = &vbs },
    };

    // A plaintext ScopedPDU carrying authPriv flags: the downgrade.
    var buf: [256]u8 = undefined;
    var downgrade = base;
    downgrade.flags = .{ .auth = true, .priv = true };
    try testing.expectError(error.SecurityLevelMismatch, decode(try encode(&buf, downgrade)));

    // An encryptedPDU with privFlag clear: the decryption oracle. Both bits
    // clear, so the older `priv and !auth` check cannot see it.
    var buf2: [256]u8 = undefined;
    const oracle = try encodeEncrypted(&buf2, .{
        .msg_id = 11,
        .flags = .{},
        .security_parameters = "usm-blob",
        .encrypted_pdu = "\xde\xad\xbe\xef",
    });
    try testing.expectError(error.SecurityLevelMismatch, decode(oracle));

    // Same thing with authFlag set but privFlag still clear -- authenticated
    // is not the same as authorised to be decrypted.
    var buf3: [256]u8 = undefined;
    const auth_only = try encodeEncrypted(&buf3, .{
        .msg_id = 11,
        .flags = .{ .auth = true },
        .security_parameters = "usm-blob",
        .encrypted_pdu = "\xde\xad\xbe\xef",
    });
    try testing.expectError(error.SecurityLevelMismatch, decode(auth_only));
}

test "RFC 3411: a message naming a security model other than USM is refused" {
    const vbs = try sampleTrapVarbinds();
    const params: EncodeParams = .{
        .msg_id = 8,
        .security_parameters = "usm-blob",
        .context_engine_id = "\x80\x00\x1f\x88\x80",
        .pdu = .{ .type = .trap_v2, .request_id = 1, .varbinds = &vbs },
    };
    // USM is model 3 (RFC 3411's `SnmpSecurityModel`: 1 = SNMPv1,
    // 2 = SNMPv2c, 3 = USM). Written as a literal here so this pins the
    // value and not the symbol.
    try testing.expectEqual(@as(u32, 3), security_model_usm);
    // 0x80000003 / 0xFFFFFFFF: the upper u32 half, which zig 0.17.0's
    // signed-source `trunc nsw` made poison (see ber.toUnsigned).
    for ([_]u32{ 0, 1, 2, 4, 256, 0x8000_0003, 0xFFFF_FFFF }) |model| {
        errdefer std.debug.print("security model {d}\n", .{model});
        var b: [256]u8 = undefined;
        var p = params;
        p.security_model = model;
        try testing.expectError(error.UnsupportedSecurityModel, decode(try encode(&b, p)));
    }
    var b3: [256]u8 = undefined;
    _ = try decode(try encode(&b3, params)); // model 3: fine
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

test "decode: bytes after the message SEQUENCE are TrailingData" {
    var buf: [256]u8 = undefined;
    const dg = try encode(&buf, .{
        .msg_id = 1,
        .security_parameters = "",
        .context_engine_id = "",
        .pdu = .{ .type = .get_request, .request_id = 1 },
    });
    _ = try decode(dg);
    var padded: [257]u8 = undefined;
    @memcpy(padded[0..dg.len], dg);
    padded[dg.len] = 0;
    try testing.expectError(error.TrailingData, decode(padded[0 .. dg.len + 1]));
}

const HandOpts = struct {
    msg_id: i64 = 1,
    max_size: i64 = 1472,
    flags: []const u8 = "\x04",
    model: i64 = 3,
    extra_header: bool = false,
    extra_msg: bool = false,
    extra_scoped: bool = false,
};

/// A hand-assembled plaintext v3 datagram (GetRequest, empty names), with
/// individual fields out of range or a stray element left inside each of the
/// three SEQUENCEs.
fn handBuilt(buf: []u8, o: HandOpts) ![]const u8 {
    // `encodePdu` closes its element over everything already in the encoder,
    // so the PDU is built apart and appended as bytes.
    var pdu_buf: [32]u8 = undefined;
    var pe = ber.Encoder.init(&pdu_buf);
    try message.encodePdu(&pe, .{ .type = .get_request, .request_id = 1 });

    var e = ber.Encoder.init(buf);
    if (o.extra_msg) try e.prependNull(ber.tag.null);
    const sm = e.len();
    if (o.extra_scoped) try e.prependNull(ber.tag.null);
    try e.prependBytes(pe.encoded());
    try e.prependTlv(ber.tag.octet_string, "");
    try e.prependTlv(ber.tag.octet_string, "");
    try e.wrap(ber.tag.sequence, sm);
    try e.prependTlv(ber.tag.octet_string, ""); // msgSecurityParameters
    const hm = e.len();
    if (o.extra_header) try e.prependNull(ber.tag.null);
    try e.prependInteger(ber.tag.integer, o.model);
    try e.prependTlv(ber.tag.octet_string, o.flags);
    try e.prependInteger(ber.tag.integer, o.max_size);
    try e.prependInteger(ber.tag.integer, o.msg_id);
    try e.wrap(ber.tag.sequence, hm);
    try e.prependInteger(ber.tag.integer, 3);
    try e.wrap(ber.tag.sequence, 0);
    return e.encoded();
}

test "mutation audit: a stray element inside any of the three SEQUENCEs is TrailingData" {
    var buf: [128]u8 = undefined;
    const ok = try decode(try handBuilt(&buf, .{}));
    try testing.expectEqual(@as(i32, 1), ok.header.msg_id);
    try testing.expectError(error.TrailingData, decode(try handBuilt(&buf, .{ .extra_msg = true })));
    try testing.expectError(error.TrailingData, decode(try handBuilt(&buf, .{ .extra_header = true })));
    try testing.expectError(error.TrailingData, decode(try handBuilt(&buf, .{ .extra_scoped = true })));
}

test "mutation audit: msgFlags is exactly one octet" {
    var buf: [128]u8 = undefined;
    try testing.expectError(error.InvalidValue, decode(try handBuilt(&buf, .{ .flags = "" })));
    try testing.expectError(error.InvalidValue, decode(try handBuilt(&buf, .{ .flags = "\x04\x00" })));
}

test "mutation audit: msgID, msgMaxSize and msgSecurityModel outside their integer types are refused, not wrapped" {
    var buf: [128]u8 = undefined;
    // 2^32 + 1 would wrap to 1, 2^32 + 3 to the USM model number.
    try testing.expectError(error.IntegerTooLarge, decode(try handBuilt(&buf, .{ .msg_id = 4294967297 })));
    try testing.expectError(error.IntegerTooLarge, decode(try handBuilt(&buf, .{ .msg_id = 2147483648 })));
    try testing.expectError(error.IntegerTooLarge, decode(try handBuilt(&buf, .{ .max_size = 4294967297 })));
    try testing.expectError(error.IntegerTooLarge, decode(try handBuilt(&buf, .{ .max_size = 2147483648 })));
    try testing.expectError(error.IntegerTooLarge, decode(try handBuilt(&buf, .{ .model = 4294967299 })));
    // The largest legal values still decode.
    const edge = try decode(try handBuilt(&buf, .{ .msg_id = 2147483647, .max_size = 2147483647 }));
    try testing.expectEqual(@as(i32, 2147483647), edge.header.msg_max_size);
}

test "msgID and msgMaxSize outside their RFC 3412 ranges are InvalidValue" {
    var buf: [128]u8 = undefined;
    // msgID 0..2^31-1.
    try testing.expectError(error.InvalidValue, decode(try handBuilt(&buf, .{ .msg_id = -1 })));
    try testing.expectError(error.InvalidValue, decode(try handBuilt(&buf, .{ .msg_id = -2147483648 })));
    try testing.expectEqual(@as(i32, 0), (try decode(try handBuilt(&buf, .{ .msg_id = 0 }))).header.msg_id);
    try testing.expectEqual(@as(i32, 2147483647), (try decode(try handBuilt(&buf, .{ .msg_id = 2147483647 }))).header.msg_id);
    // msgMaxSize 484..2^31-1.
    try testing.expectError(error.InvalidValue, decode(try handBuilt(&buf, .{ .max_size = -1 })));
    try testing.expectError(error.InvalidValue, decode(try handBuilt(&buf, .{ .max_size = 0 })));
    try testing.expectError(error.InvalidValue, decode(try handBuilt(&buf, .{ .max_size = 483 })));
    try testing.expectEqual(@as(i32, 484), (try decode(try handBuilt(&buf, .{ .max_size = 484 }))).header.msg_max_size);
    try testing.expectEqual(@as(i32, 485), (try decode(try handBuilt(&buf, .{ .max_size = 485 }))).header.msg_max_size);
    try testing.expectEqual(@as(i32, 2147483647), (try decode(try handBuilt(&buf, .{ .max_size = 2147483647 }))).header.msg_max_size);
    // The encoder's default round-trips.
    try testing.expectEqual(@as(i32, 1472), (try decode(try handBuilt(&buf, .{}))).header.msg_max_size);
}
