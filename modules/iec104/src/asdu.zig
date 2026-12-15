// SPDX-License-Identifier: MIT

//! ASDU — the Application Service Data Unit of IEC 60870-5-101/-104
//! (IEC 60870-5-101 §7.2), i.e. everything an I-format APDU carries after the
//! six APCI octets:
//!
//! ```text
//!   +---------+-----+-----+-----+-----+ - - - - - - - - - - - - - - +
//!   | type id | VSQ | COT | OA  | CA  |   information objects       |
//!   +---------+-----+-----+-----+-----+ - - - - - - - - - - - - - - +
//!      1        1     1     0/1   1/2
//! ```
//!
//! The first five fields are the *data unit identifier*:
//!
//! * **type id** — what the objects are (`M_SP_NA_1`, `C_SC_NA_1`, …).
//! * **VSQ** — variable structure qualifier: a 7-bit object count plus the
//!   **SQ bit**, which changes the object layout completely. `SQ = 0` means
//!   *count* objects each preceded by its own information-object address;
//!   `SQ = 1` means *one* address followed by *count* bare elements whose
//!   addresses run consecutively from it.
//! * **COT** — cause of transmission: a 6-bit cause plus the **P/N** bit
//!   (negative confirmation) and the **T** bit (test), optionally followed by
//!   a one-octet originator address.
//! * **CA** — common address of the ASDU (the station address).
//!
//! **Address sizing is per system, not per standard.** The information-object
//! address is 1..3 octets, the common address 1..2, and the originator octet
//! is present or absent. They live in `Params`, which every codec entry point
//! takes; `default_params` is the 3/2/with-originator profile that IEC
//! 60870-5-104 §7.1 fixes for the TCP/IP profile and that every deployment we
//! have seen uses. Nothing here bakes those numbers in.
//!
//! Pure functions over byte slices: no allocation, no I/O, no clock.

const std = @import("std");
const info = @import("info.zig");

// ── system parameters ───────────────────────────────────────────────────────

/// A `Params` value with an impossible field width.
pub const ParamsError = error{InvalidParams};

/// Per-system field widths (IEC 60870-5-101 §7.1, IEC 60870-5-104 §7.1).
pub const Params = struct {
    /// Octets of the information-object address: 1, 2 or 3.
    ioa_size: u8 = 3,
    /// Octets of the common address of ASDU: 1 or 2.
    ca_size: u8 = 2,
    /// Octets of the cause of transmission: 1 (cause only) or 2 (cause plus a
    /// one-octet originator address).
    cot_size: u8 = 2,

    pub fn validate(self: Params) ParamsError!void {
        if (self.ioa_size < 1 or self.ioa_size > 3) return error.InvalidParams;
        if (self.ca_size < 1 or self.ca_size > 2) return error.InvalidParams;
        if (self.cot_size < 1 or self.cot_size > 2) return error.InvalidParams;
    }

    /// Octets of the data unit identifier for these parameters.
    pub fn headerLen(self: Params) usize {
        return 2 + @as(usize, self.cot_size) + @as(usize, self.ca_size);
    }

    /// True when the originator address octet is on the wire.
    pub fn hasOriginator(self: Params) bool {
        return self.cot_size == 2;
    }

    /// Largest information-object address these parameters can express.
    pub fn maxIoa(self: Params) u32 {
        return switch (self.ioa_size) {
            1 => 0xFF,
            2 => 0xFFFF,
            else => 0xFF_FFFF,
        };
    }

    /// Largest common address these parameters can express. Note that the
    /// all-ones value is reserved as the broadcast address.
    pub fn maxCa(self: Params) u16 {
        return if (self.ca_size == 1) 0xFF else 0xFFFF;
    }

    /// The broadcast common address for these parameters (all bits set) —
    /// §7.2.4: an ASDU addressed to it is for every station on the link.
    pub fn broadcastCa(self: Params) u16 {
        return self.maxCa();
    }
};

/// The IEC 60870-5-104 profile: 3-octet IOA, 2-octet CA, originator present.
pub const default_params = Params{};

// ── type identification ─────────────────────────────────────────────────────

/// Type identification (§7.2.1 and the type list in IEC 60870-5-101 §7.2.1.1 /
/// IEC 60870-5-104 Annex A). Non-exhaustive: an unknown wire byte still
/// decodes into a `TypeId`, it just has no name — the codec then refuses it
/// with `error.UnsupportedTypeId` rather than guessing an element size.
pub const TypeId = enum(u8) {
    // monitoring — process information in the monitor direction
    m_sp_na_1 = 1, // single-point information
    m_sp_ta_1 = 2, // single-point with CP24Time2a
    m_dp_na_1 = 3, // double-point information
    m_dp_ta_1 = 4, // double-point with CP24Time2a
    m_st_na_1 = 5, // step position
    m_st_ta_1 = 6, // step position with CP24Time2a
    m_bo_na_1 = 7, // 32-bit bitstring
    m_bo_ta_1 = 8, // 32-bit bitstring with CP24Time2a
    m_me_na_1 = 9, // measured value, normalised
    m_me_ta_1 = 10, // measured value, normalised, with CP24Time2a
    m_me_nb_1 = 11, // measured value, scaled
    m_me_tb_1 = 12, // measured value, scaled, with CP24Time2a
    m_me_nc_1 = 13, // measured value, short float
    m_me_tc_1 = 14, // measured value, short float, with CP24Time2a
    m_it_na_1 = 15, // integrated totals
    m_it_ta_1 = 16, // integrated totals with CP24Time2a
    m_ep_ta_1 = 17, // event of protection equipment with CP24Time2a
    m_ep_tb_1 = 18, // packed start events of protection equipment with CP24Time2a
    m_ep_tc_1 = 19, // packed output circuit information of protection equipment with CP24Time2a
    m_ps_na_1 = 20, // packed single-point with status change detection
    m_me_nd_1 = 21, // measured value, normalised, without quality
    m_sp_tb_1 = 30, // single-point with CP56Time2a
    m_dp_tb_1 = 31, // double-point with CP56Time2a
    m_st_tb_1 = 32, // step position with CP56Time2a
    m_bo_tb_1 = 33, // bitstring with CP56Time2a
    m_me_td_1 = 34, // measured value, normalised, with CP56Time2a
    m_me_te_1 = 35, // measured value, scaled, with CP56Time2a
    m_me_tf_1 = 36, // measured value, short float, with CP56Time2a
    m_it_tb_1 = 37, // integrated totals with CP56Time2a
    m_ep_td_1 = 38, // event of protection equipment with CP56Time2a
    m_ep_te_1 = 39, // packed start events of protection equipment with CP56Time2a
    m_ep_tf_1 = 40, // packed output circuit information of protection equipment with CP56Time2a

    // control — process information in the control direction
    c_sc_na_1 = 45, // single command
    c_dc_na_1 = 46, // double command
    c_rc_na_1 = 47, // regulating step command
    c_se_na_1 = 48, // set-point command, normalised
    c_se_nb_1 = 49, // set-point command, scaled
    c_se_nc_1 = 50, // set-point command, short float
    c_bo_na_1 = 51, // 32-bit bitstring command
    c_sc_ta_1 = 58, // single command with CP56Time2a
    c_dc_ta_1 = 59, // double command with CP56Time2a
    c_rc_ta_1 = 60, // regulating step command with CP56Time2a
    c_se_ta_1 = 61, // set-point, normalised, with CP56Time2a
    c_se_tb_1 = 62, // set-point, scaled, with CP56Time2a
    c_se_tc_1 = 63, // set-point, short float, with CP56Time2a
    c_bo_ta_1 = 64, // bitstring command with CP56Time2a

    // system information
    m_ei_na_1 = 70, // end of initialisation
    c_ic_na_1 = 100, // (general) interrogation command
    c_ci_na_1 = 101, // counter interrogation command
    c_rd_na_1 = 102, // read command
    c_cs_na_1 = 103, // clock synchronisation command
    c_ts_na_1 = 104, // test command
    c_rp_na_1 = 105, // reset process command
    c_cd_na_1 = 106, // delay acquisition command
    c_ts_ta_1 = 107, // test command with CP56Time2a

    // parameter loading (recognised, elements not modelled — see SPEC.md)
    p_me_na_1 = 110,
    p_me_nb_1 = 111,
    p_me_nc_1 = 112,
    p_ac_na_1 = 113,

    // file transfer (IEC 60870-5-101 §7.3.4; the elements live in `file.zig`'s state machines)
    f_fr_na_1 = 120, // file ready
    f_sr_na_1 = 121, // section ready
    f_sc_na_1 = 122, // call directory, select file, call file, call section
    f_ls_na_1 = 123, // last section, last segment
    f_af_na_1 = 124, // acknowledge file, acknowledge section
    f_sg_na_1 = 125, // segment (the one variable-length element)
    f_dr_ta_1 = 126, // directory, with CP56Time2a
    f_sc_nb_1 = 127, // query log: request archive file

    _,

    /// True for the monitor-direction process-information types (1..40).
    pub fn isMonitoring(self: TypeId) bool {
        const v = @backingInt(self);
        return v >= 1 and v <= 40;
    }

    /// True for the protection-equipment event types (17-19, 38-40): the
    /// type/cause table of IEC 60870-5-101 / -104 allows only cause 3
    /// (spontaneous) for them, never the interrogated causes 20..41.
    pub fn isSpontaneousOnly(self: TypeId) bool {
        return switch (self) {
            .m_ep_ta_1, .m_ep_tb_1, .m_ep_tc_1, .m_ep_td_1, .m_ep_te_1, .m_ep_tf_1 => true,
            else => false,
        };
    }

    /// True for the file-transfer types (120..127).
    pub fn isFileTransfer(self: TypeId) bool {
        const v = @backingInt(self);
        return v >= 120 and v <= 127;
    }

    /// True for the control-direction process-information types (45..69).
    pub fn isCommand(self: TypeId) bool {
        const v = @backingInt(self);
        return v >= 45 and v <= 69;
    }
};

// ── cause of transmission ───────────────────────────────────────────────────

/// The six-bit cause of transmission (§7.2.3). Non-exhaustive — the private
/// ranges 48..63 are deployment-specific.
pub const Cot = enum(u6) {
    unused = 0,
    periodic = 1,
    background_scan = 2,
    spontaneous = 3,
    initialized = 4,
    request = 5,
    activation = 6,
    activation_con = 7,
    deactivation = 8,
    deactivation_con = 9,
    activation_termination = 10,
    return_remote = 11,
    return_local = 12,
    file_transfer = 13,
    interrogated_by_station = 20,
    interrogated_by_group_1 = 21,
    interrogated_by_group_16 = 36,
    requested_by_general_counter = 37,
    requested_by_counter_group_1 = 38,
    requested_by_counter_group_4 = 41,
    unknown_type_id = 44,
    unknown_cause = 45,
    unknown_common_address = 46,
    unknown_ioa = 47,
    _,

    /// Interrogation cause for inventory group `n` (1..16), or null if `n` is
    /// not a group number. The bound is a returned `null`, not an `assert`:
    /// asserts vanish under ReleaseFast, and this is public API — `20 + n`
    /// overflows `u8` for `n > 235` and silently yields a *different, valid*
    /// non-exhaustive tag for every other out-of-range `n`.
    pub fn interrogatedByGroup(n: u8) ?Cot {
        if (n < 1 or n > 16) return null;
        return @fromBackingInt(@intCast(20 + @as(u8, n)));
    }
};

/// Cause of transmission plus its two flag bits and the originator address.
pub const Cause = struct {
    cot: Cot = .unused,
    /// P/N — set means "negative confirmation": the requested action was not
    /// carried out. Only meaningful for the confirmation causes.
    negative: bool = false,
    /// T — set marks the ASDU as a test that must not affect the process.
    is_test: bool = false,
    /// Originator address (§7.2.3), present only when `Params.cot_size == 2`.
    /// 0 means "not used".
    originator: u8 = 0,

    pub fn causeByte(self: Cause) u8 {
        return @as(u8, @backingInt(self.cot)) |
            (if (self.negative) @as(u8, 0x40) else 0) |
            (if (self.is_test) @as(u8, 0x80) else 0);
    }

    pub fn fromByte(b: u8, originator: u8) Cause {
        return .{
            .cot = @fromBackingInt(@intCast(@as(u6, @truncate(b)))),
            .negative = b & 0x40 != 0,
            .is_test = b & 0x80 != 0,
            .originator = originator,
        };
    }
};

/// Variable structure qualifier (§7.2.2).
pub const Vsq = struct {
    /// SQ — when set, the objects share one address that runs consecutively.
    sq: bool = false,
    /// Number of information objects (SQ = 0) or elements (SQ = 1).
    count: u7 = 0,

    pub fn toByte(self: Vsq) u8 {
        return @as(u8, self.count) | (if (self.sq) @as(u8, 0x80) else 0);
    }

    pub fn fromByte(b: u8) Vsq {
        return .{ .sq = b & 0x80 != 0, .count = @truncate(b) };
    }
};

/// The data unit identifier: the five header fields before the objects.
pub const Header = struct {
    type_id: TypeId,
    vsq: Vsq = .{},
    cause: Cause = .{},
    common_address: u16 = 0,
};

// ── information element shapes ──────────────────────────────────────────────

/// The kind of a type's *base* element, i.e. what it carries before any time
/// tag. Splitting "base element" from "time tag" is what keeps the type table
/// small: `M_SP_NA_1`, `M_SP_TA_1` and `M_SP_TB_1` all carry a `siq` base and
/// differ only in the tag appended to it.
pub const ElementKind = enum {
    /// No base element (the type carries only a time tag, or nothing at all).
    empty,
    siq,
    diq,
    /// VTI + QDS
    step,
    /// BSI(4) + QDS
    bitstring,
    /// NVA(2) + QDS
    normalized,
    /// SVA(2) + QDS
    scaled,
    /// R32(4) + QDS
    short_float,
    /// NVA(2), no quality octet (M_ME_ND_1)
    normalized_no_quality,
    /// BCR(5)
    counter,
    /// SIQ(1) + QDS(1) + CP24 elapsed — packed single point with change
    /// detection (M_PS_NA_1): 4 status/change octets + QDS
    packed_single,
    sco,
    dco,
    rco,
    /// NVA(2) + QOS
    setpoint_normalized,
    /// SVA(2) + QOS
    setpoint_scaled,
    /// R32(4) + QOS
    setpoint_float,
    /// BSI(4), no qualifier
    bitstring_command,
    qoi,
    qcc,
    qrp,
    coi,
    /// Fixed test bit pattern / test sequence counter, two octets.
    fbp,
    /// Parameter element of `P_ME_NA_1`/`P_ME_NB_1`: value(2) + QPM — the
    /// value is passed through as raw octets.
    parameter,
    /// Parameter element of `P_ME_NC_1`: R32 short float(4) + QPM(1).
    parameter_float,
    /// SEP(1) + CP16Time2a elapsed time(2): M_EP_TA_1 / M_EP_TD_1.
    protection_event,
    /// SPE(1) + QDP(1) + CP16Time2a relay duration time(2): M_EP_TB_1 / M_EP_TE_1.
    protection_start,
    /// OCI(1) + QDP(1) + CP16Time2a relay operating time(2): M_EP_TC_1 / M_EP_TF_1.
    protection_output,
    /// NOF(2) + LOF(3) + FRQ(1): F_FR_NA_1.
    file_ready,
    /// NOF(2) + NOS(1) + LOS(3) + SRQ(1): F_SR_NA_1.
    section_ready,
    /// NOF(2) + NOS(1) + SCQ(1): F_SC_NA_1.
    file_call,
    /// NOF(2) + NOS(1) + LSQ(1) + CHS(1): F_LS_NA_1.
    file_last,
    /// NOF(2) + NOS(1) + AFQ(1): F_AF_NA_1.
    file_ack,
    /// NOF(2) + NOS(1) + LOS(1) + LOS data octets: F_SG_NA_1. The only
    /// variable-length element: `Shape.size` is its minimum (4), the data
    /// length is in the fourth octet.
    file_segment,
    /// NOF(2) + LOF(3) + SOF(1), the CP56Time2a is the time tag: F_DR_TA_1.
    file_directory,
    /// NOF(2) + range start CP56Time2a(7) + range stop CP56Time2a(7): F_SC_NB_1.
    query_log,
};

/// Which time tag, if any, a type appends to its base element.
pub const TimeKind = enum {
    none,
    cp16,
    cp24,
    cp56,

    pub fn size(self: TimeKind) usize {
        return switch (self) {
            .none => 0,
            .cp16 => info.CP16Time2a.wire_len,
            .cp24 => info.CP24Time2a.wire_len,
            .cp56 => info.CP56Time2a.wire_len,
        };
    }
};

/// The wire shape of one type's information element.
pub const Shape = struct {
    base: ElementKind,
    time: TimeKind,

    /// Octets of one information element (excluding the object address).
    pub fn size(self: Shape) usize {
        const base: usize = switch (self.base) {
            .empty => 0,
            .siq, .diq, .sco, .dco, .rco, .qoi, .qcc, .qrp, .coi => 1,
            .step, .normalized_no_quality, .fbp => 2,
            .normalized, .scaled, .setpoint_normalized, .setpoint_scaled => 3,
            .bitstring_command => 4,
            .bitstring, .short_float, .counter, .setpoint_float, .packed_single, .parameter_float => 5,
            .parameter => 3,
            .protection_event => 3,
            .protection_start, .protection_output => 4,
            .file_ready => 6,
            .section_ready => 7,
            .file_call, .file_ack, .file_segment => 4,
            .file_last => 5,
            .file_directory => 6,
            .query_log => 2 + 2 * info.CP56Time2a.wire_len,
        };
        return base + self.time.size();
    }
};

/// The wire shape of `t`, or null when this module does not model it (unknown
/// and private type ids). Callers turn null into
/// `error.UnsupportedTypeId`.
pub fn shapeOf(t: TypeId) ?Shape {
    return switch (t) {
        .m_sp_na_1 => .{ .base = .siq, .time = .none },
        .m_sp_ta_1 => .{ .base = .siq, .time = .cp24 },
        .m_sp_tb_1 => .{ .base = .siq, .time = .cp56 },
        .m_dp_na_1 => .{ .base = .diq, .time = .none },
        .m_dp_ta_1 => .{ .base = .diq, .time = .cp24 },
        .m_dp_tb_1 => .{ .base = .diq, .time = .cp56 },
        .m_st_na_1 => .{ .base = .step, .time = .none },
        .m_st_ta_1 => .{ .base = .step, .time = .cp24 },
        .m_st_tb_1 => .{ .base = .step, .time = .cp56 },
        .m_bo_na_1 => .{ .base = .bitstring, .time = .none },
        .m_bo_ta_1 => .{ .base = .bitstring, .time = .cp24 },
        .m_bo_tb_1 => .{ .base = .bitstring, .time = .cp56 },
        .m_me_na_1 => .{ .base = .normalized, .time = .none },
        .m_me_ta_1 => .{ .base = .normalized, .time = .cp24 },
        .m_me_td_1 => .{ .base = .normalized, .time = .cp56 },
        .m_me_nb_1 => .{ .base = .scaled, .time = .none },
        .m_me_tb_1 => .{ .base = .scaled, .time = .cp24 },
        .m_me_te_1 => .{ .base = .scaled, .time = .cp56 },
        .m_me_nc_1 => .{ .base = .short_float, .time = .none },
        .m_me_tc_1 => .{ .base = .short_float, .time = .cp24 },
        .m_me_tf_1 => .{ .base = .short_float, .time = .cp56 },
        .m_me_nd_1 => .{ .base = .normalized_no_quality, .time = .none },
        .m_it_na_1 => .{ .base = .counter, .time = .none },
        .m_it_ta_1 => .{ .base = .counter, .time = .cp24 },
        .m_it_tb_1 => .{ .base = .counter, .time = .cp56 },
        .m_ps_na_1 => .{ .base = .packed_single, .time = .none },
        .m_ep_ta_1 => .{ .base = .protection_event, .time = .cp24 },
        .m_ep_tb_1 => .{ .base = .protection_start, .time = .cp24 },
        .m_ep_tc_1 => .{ .base = .protection_output, .time = .cp24 },
        .m_ep_td_1 => .{ .base = .protection_event, .time = .cp56 },
        .m_ep_te_1 => .{ .base = .protection_start, .time = .cp56 },
        .m_ep_tf_1 => .{ .base = .protection_output, .time = .cp56 },

        .c_sc_na_1 => .{ .base = .sco, .time = .none },
        .c_sc_ta_1 => .{ .base = .sco, .time = .cp56 },
        .c_dc_na_1 => .{ .base = .dco, .time = .none },
        .c_dc_ta_1 => .{ .base = .dco, .time = .cp56 },
        .c_rc_na_1 => .{ .base = .rco, .time = .none },
        .c_rc_ta_1 => .{ .base = .rco, .time = .cp56 },
        .c_se_na_1 => .{ .base = .setpoint_normalized, .time = .none },
        .c_se_ta_1 => .{ .base = .setpoint_normalized, .time = .cp56 },
        .c_se_nb_1 => .{ .base = .setpoint_scaled, .time = .none },
        .c_se_tb_1 => .{ .base = .setpoint_scaled, .time = .cp56 },
        .c_se_nc_1 => .{ .base = .setpoint_float, .time = .none },
        .c_se_tc_1 => .{ .base = .setpoint_float, .time = .cp56 },
        .c_bo_na_1 => .{ .base = .bitstring_command, .time = .none },
        .c_bo_ta_1 => .{ .base = .bitstring_command, .time = .cp56 },

        .m_ei_na_1 => .{ .base = .coi, .time = .none },
        .c_ic_na_1 => .{ .base = .qoi, .time = .none },
        .c_ci_na_1 => .{ .base = .qcc, .time = .none },
        .c_rd_na_1 => .{ .base = .empty, .time = .none },
        .c_cs_na_1 => .{ .base = .empty, .time = .cp56 },
        .c_ts_na_1 => .{ .base = .fbp, .time = .none },
        .c_ts_ta_1 => .{ .base = .fbp, .time = .cp56 },
        .c_rp_na_1 => .{ .base = .qrp, .time = .none },
        .c_cd_na_1 => .{ .base = .empty, .time = .cp16 },
        .p_me_na_1, .p_me_nb_1 => .{ .base = .parameter, .time = .none },
        .p_me_nc_1 => .{ .base = .parameter_float, .time = .none },
        .p_ac_na_1 => .{ .base = .qrp, .time = .none }, // QPA, same width
        .f_fr_na_1 => .{ .base = .file_ready, .time = .none },
        .f_sr_na_1 => .{ .base = .section_ready, .time = .none },
        .f_sc_na_1 => .{ .base = .file_call, .time = .none },
        .f_ls_na_1 => .{ .base = .file_last, .time = .none },
        .f_af_na_1 => .{ .base = .file_ack, .time = .none },
        .f_sg_na_1 => .{ .base = .file_segment, .time = .none },
        .f_dr_ta_1 => .{ .base = .file_directory, .time = .cp56 },
        .f_sc_nb_1 => .{ .base = .query_log, .time = .none },
        else => null,
    };
}

/// Octets of one information element of type `t`, excluding the object
/// address; null when the type is not modelled.
pub fn elementSize(t: TypeId) ?usize {
    const s = shapeOf(t) orelse return null;
    return s.size();
}

// ── decoded elements ────────────────────────────────────────────────────────

/// A decoded base information element.
pub const Element = union(ElementKind) {
    empty: void,
    siq: info.Siq,
    diq: info.Diq,
    step: struct { position: info.Vti, quality: info.Quality },
    bitstring: struct { bits: u32, quality: info.Quality },
    normalized: struct { value: info.Nva, quality: info.Quality },
    scaled: struct { value: i16, quality: info.Quality },
    short_float: struct { value: f32, quality: info.Quality },
    normalized_no_quality: info.Nva,
    counter: info.Bcr,
    packed_single: struct { status: u16, changed: u16, quality: info.Quality },
    sco: info.Sco,
    dco: info.Dco,
    rco: info.Rco,
    setpoint_normalized: struct { value: info.Nva, qos: info.Qos },
    setpoint_scaled: struct { value: i16, qos: info.Qos },
    setpoint_float: struct { value: f32, qos: info.Qos },
    bitstring_command: u32,
    qoi: info.Qoi,
    qcc: info.Qcc,
    qrp: info.Qrp,
    coi: info.Coi,
    fbp: u16,
    parameter: struct { raw: [2]u8, qpm: u8 },
    parameter_float: struct { value: f32, qpm: u8 },
    protection_event: struct { event: info.Sep, elapsed: info.CP16Time2a },
    protection_start: struct { start: info.Spe, qdp: info.Qdp, duration: info.CP16Time2a },
    protection_output: struct { output: info.Oci, qdp: info.Qdp, operating: info.CP16Time2a },
    file_ready: struct { nof: u16, length: u32, frq: info.Frq },
    section_ready: struct { nof: u16, nos: u8, length: u32, srq: info.Srq },
    file_call: struct { nof: u16, nos: u8, scq: info.Scq },
    file_last: struct { nof: u16, nos: u8, lsq: info.Lsq, checksum: u8 },
    file_ack: struct { nof: u16, nos: u8, afq: info.Afq },
    /// `data` aliases the decoded ASDU's octets.
    file_segment: struct { nof: u16, nos: u8, data: []const u8 },
    file_directory: struct { nof: u16, length: u32, sof: info.Sof },
    query_log: struct { nof: u16, range_start: info.CP56Time2a, range_stop: info.CP56Time2a },

    /// The select/execute bit, for the command elements that carry one.
    /// Null for anything that is not a command.
    pub fn selectExecute(self: Element) ?info.SelectExecute {
        return switch (self) {
            .sco => |v| v.select,
            .dco => |v| v.select,
            .rco => |v| v.select,
            .setpoint_normalized => |v| v.qos.select,
            .setpoint_scaled => |v| v.qos.select,
            .setpoint_float => |v| v.qos.select,
            else => null,
        };
    }
};

/// A decoded time tag.
pub const TimeTag = union(TimeKind) {
    none: void,
    cp16: info.CP16Time2a,
    cp24: info.CP24Time2a,
    cp56: info.CP56Time2a,

    /// The CP56Time2a, if this tag is one.
    pub fn cp56Time(self: TimeTag) ?info.CP56Time2a {
        return switch (self) {
            .cp56 => |t| t,
            else => null,
        };
    }
};

/// One decoded information object: its address, base element and time tag.
pub const Object = struct {
    ioa: u32,
    element: Element,
    time: TimeTag = .none,
};

pub const Error = error{
    /// Fewer octets than the data unit identifier needs.
    ShortAsdu,
    /// This module does not model the type id's element layout.
    UnsupportedTypeId,
    /// The object count is zero (§7.2.2 requires at least one).
    ZeroObjectCount,
    /// The body length does not match `count` objects of this type's size —
    /// the single most common sign of a corrupt or hostile ASDU.
    ObjectCountMismatch,
    /// An address does not fit in the octets `Params` allows for it.
    AddressOutOfRange,
    /// A non-zero originator address with a 1-octet cause of transmission.
    OriginatorNotAllowed,
    /// The output buffer is too small.
    BufferTooSmall,
    /// More objects added than a 7-bit count can express.
    TooManyObjects,
    /// With SQ = 1 the addresses must run consecutively from the first one.
    NonSequentialAddress,
    /// A file segment of more than 240 data octets (the standard's maximum).
    SegmentTooLong,
    /// A file or section length that does not fit the three octets of LOF/LOS.
    FileLengthOutOfRange,
} || ParamsError || info.TimeError;

// ── data unit identifier ────────────────────────────────────────────────────

/// Encodes the data unit identifier into `out`, returning the written slice.
pub fn encodeHeader(header: Header, params: Params, out: []u8) Error![]u8 {
    try params.validate();
    const n = params.headerLen();
    if (out.len < n) return error.BufferTooSmall;
    if (header.common_address > params.maxCa()) return error.AddressOutOfRange;
    if (!params.hasOriginator() and header.cause.originator != 0) return error.OriginatorNotAllowed;

    out[0] = @backingInt(header.type_id);
    out[1] = header.vsq.toByte();
    out[2] = header.cause.causeByte();
    var i: usize = 3;
    if (params.hasOriginator()) {
        out[i] = header.cause.originator;
        i += 1;
    }
    out[i] = @truncate(header.common_address);
    i += 1;
    if (params.ca_size == 2) {
        out[i] = @truncate(header.common_address >> 8);
        i += 1;
    }
    std.debug.assert(i == n);
    return out[0..n];
}

/// Decodes the data unit identifier from the front of `bytes`.
pub fn decodeHeader(bytes: []const u8, params: Params) Error!Header {
    try params.validate();
    const n = params.headerLen();
    if (bytes.len < n) return error.ShortAsdu;
    var i: usize = 3;
    var originator: u8 = 0;
    if (params.hasOriginator()) {
        originator = bytes[i];
        i += 1;
    }
    var ca: u16 = bytes[i];
    i += 1;
    if (params.ca_size == 2) {
        ca |= @as(u16, bytes[i]) << 8;
        i += 1;
    }
    return .{
        .type_id = @fromBackingInt(@intCast(bytes[0])),
        .vsq = Vsq.fromByte(bytes[1]),
        .cause = Cause.fromByte(bytes[2], originator),
        .common_address = ca,
    };
}

// ── whole-ASDU decoding ─────────────────────────────────────────────────────

/// A decoded ASDU: the header plus a validated object iterator. Decoding
/// checks up front that the body length matches exactly `count` objects of
/// this type's element size, so `ObjectIterator.next` can never run off the
/// end.
pub const Asdu = struct {
    header: Header,
    params: Params,
    shape: Shape,
    body: []const u8,

    pub fn objects(self: Asdu) ObjectIterator {
        return .{ .asdu = self, .index = 0 };
    }

    /// Number of information objects (or elements, when SQ = 1).
    pub fn count(self: Asdu) u7 {
        return self.header.vsq.count;
    }
};

/// Walks an ASDU's information objects, transparently handling both layouts:
/// with SQ = 0 each object carries its own address, with SQ = 1 one address is
/// read once and incremented per element.
pub const ObjectIterator = struct {
    asdu: Asdu,
    index: u7,

    pub fn next(self: *ObjectIterator) Error!?Object {
        if (self.index >= self.asdu.header.vsq.count) return null;
        const params = self.asdu.params;
        const esz = self.asdu.shape.size();
        const isz: usize = params.ioa_size;
        const i: usize = self.index;

        var ioa: u32 = undefined;
        var elem: []const u8 = undefined;
        if (self.asdu.shape.base == .file_segment) {
            // `decode` proved: one object, SQ = 0, the element runs to the end.
            ioa = readAddress(self.asdu.body[0..isz]);
            elem = self.asdu.body[isz..];
        } else if (self.asdu.header.vsq.sq) {
            const base = readAddress(self.asdu.body[0..isz]);
            ioa = base + @as(u32, @intCast(i));
            const off = isz + i * esz;
            elem = self.asdu.body[off..][0..esz];
        } else {
            const off = i * (isz + esz);
            ioa = readAddress(self.asdu.body[off..][0..isz]);
            elem = self.asdu.body[off + isz ..][0..esz];
        }
        self.index += 1;
        return .{
            .ioa = ioa,
            .element = try decodeElement(self.asdu.shape.base, elem),
            .time = try decodeTime(self.asdu.shape.time, elem[elem.len - self.asdu.shape.time.size() ..]),
        };
    }
};

/// Decodes a whole ASDU, validating that the body length agrees with the
/// object count and the type's element size.
pub fn decode(bytes: []const u8, params: Params) Error!Asdu {
    const header = try decodeHeader(bytes, params);
    const shape = shapeOf(header.type_id) orelse return error.UnsupportedTypeId;
    const body = bytes[params.headerLen()..];
    if (header.vsq.count == 0) return error.ZeroObjectCount;

    const esz = shape.size();
    const isz: usize = params.ioa_size;
    const n: usize = header.vsq.count;
    if (shape.base == .file_segment) {
        // The one variable-length element: one object, SQ = 0, the fourth
        // element octet counts the data octets that follow it.
        if (header.vsq.sq or n != 1) return error.ObjectCountMismatch;
        if (body.len < isz + esz or body.len != isz + esz + body[isz + 3]) return error.ObjectCountMismatch;
        return .{ .header = header, .params = params, .shape = shape, .body = body };
    }
    const expected = if (header.vsq.sq) isz + n * esz else n * (isz + esz);
    if (body.len != expected) return error.ObjectCountMismatch;

    // With SQ = 1 the addresses are SYNTHESISED (`base + i`), not read off the
    // wire, and nothing bounded them: a base at the ceiling produced addresses
    // the module's own encoder then refuses with `AddressOutOfRange`, so one
    // legal 17-octet APDU took the whole connection down through every
    // confirmation path. Refuse it here, before any handler acts on it — a
    // frame the decoder accepts must be one the encoder can echo
    // (W2 re-audit, `iec104` F3).
    if (header.vsq.sq and n > 0) {
        const base = readAddress(body[0..isz]);
        const last = @as(u64, base) + @as(u64, n) - 1;
        if (last > params.maxIoa()) return error.AddressOutOfRange;
    }

    return .{ .header = header, .params = params, .shape = shape, .body = body };
}

fn readAddress(bytes: []const u8) u32 {
    var v: u32 = 0;
    var i: usize = bytes.len;
    while (i > 0) {
        i -= 1;
        v = (v << 8) | bytes[i];
    }
    return v;
}

fn writeAddress(out: []u8, value: u32) void {
    var v = value;
    for (out) |*b| {
        b.* = @truncate(v);
        v >>= 8;
    }
}

// ── element codecs ──────────────────────────────────────────────────────────

/// Decodes one base element. `bytes` must be the whole element (base plus any
/// time tag); only the leading base octets are read.
pub fn decodeElement(kind: ElementKind, bytes: []const u8) Error!Element {
    const need = (Shape{ .base = kind, .time = .none }).size();
    if (bytes.len < need) return error.ObjectCountMismatch;
    if (kind == .file_segment and bytes.len != need + bytes[3]) return error.ObjectCountMismatch;
    return switch (kind) {
        .empty => .{ .empty = {} },
        .siq => .{ .siq = info.Siq.fromByte(bytes[0]) },
        .diq => .{ .diq = info.Diq.fromByte(bytes[0]) },
        .step => .{ .step = .{ .position = info.Vti.fromByte(bytes[0]), .quality = info.Quality.fromByte(bytes[1]) } },
        .bitstring => .{ .bitstring = .{ .bits = info.readU32(bytes[0..4]), .quality = info.Quality.fromByte(bytes[4]) } },
        .normalized => .{ .normalized = .{ .value = .{ .raw = info.readI16(bytes[0..2]) }, .quality = info.Quality.fromByte(bytes[2]) } },
        .scaled => .{ .scaled = .{ .value = info.readI16(bytes[0..2]), .quality = info.Quality.fromByte(bytes[2]) } },
        .short_float => .{ .short_float = .{ .value = info.readF32(bytes[0..4]), .quality = info.Quality.fromByte(bytes[4]) } },
        .normalized_no_quality => .{ .normalized_no_quality = .{ .raw = info.readI16(bytes[0..2]) } },
        .counter => .{ .counter = info.Bcr.decode(bytes[0..5]) },
        .packed_single => .{ .packed_single = .{
            .status = info.readU16(bytes[0..2]),
            .changed = info.readU16(bytes[2..4]),
            .quality = info.Quality.fromByte(bytes[4]),
        } },
        .sco => .{ .sco = info.Sco.fromByte(bytes[0]) },
        .dco => .{ .dco = info.Dco.fromByte(bytes[0]) },
        .rco => .{ .rco = info.Rco.fromByte(bytes[0]) },
        .setpoint_normalized => .{ .setpoint_normalized = .{ .value = .{ .raw = info.readI16(bytes[0..2]) }, .qos = info.Qos.fromByte(bytes[2]) } },
        .setpoint_scaled => .{ .setpoint_scaled = .{ .value = info.readI16(bytes[0..2]), .qos = info.Qos.fromByte(bytes[2]) } },
        .setpoint_float => .{ .setpoint_float = .{ .value = info.readF32(bytes[0..4]), .qos = info.Qos.fromByte(bytes[4]) } },
        .bitstring_command => .{ .bitstring_command = info.readU32(bytes[0..4]) },
        .qoi => .{ .qoi = @fromBackingInt(@intCast(bytes[0])) },
        .qcc => .{ .qcc = info.Qcc.fromByte(bytes[0]) },
        .qrp => .{ .qrp = @fromBackingInt(@intCast(bytes[0])) },
        .coi => .{ .coi = info.Coi.fromByte(bytes[0]) },
        .fbp => .{ .fbp = info.readU16(bytes[0..2]) },
        .parameter => .{ .parameter = .{ .raw = .{ bytes[0], bytes[1] }, .qpm = bytes[2] } },
        .parameter_float => .{ .parameter_float = .{ .value = info.readF32(bytes[0..4]), .qpm = bytes[4] } },
        .protection_event => .{ .protection_event = .{
            .event = info.Sep.fromByte(bytes[0]),
            .elapsed = try info.CP16Time2a.decode(bytes[1..3]),
        } },
        .protection_start => .{ .protection_start = .{
            .start = info.Spe.fromByte(bytes[0]),
            .qdp = info.Qdp.fromByte(bytes[1]),
            .duration = try info.CP16Time2a.decode(bytes[2..4]),
        } },
        .protection_output => .{ .protection_output = .{
            .output = info.Oci.fromByte(bytes[0]),
            .qdp = info.Qdp.fromByte(bytes[1]),
            .operating = try info.CP16Time2a.decode(bytes[2..4]),
        } },
        .file_ready => .{ .file_ready = .{
            .nof = info.readU16(bytes[0..2]),
            .length = info.readU24(bytes[2..5]),
            .frq = info.Frq.fromByte(bytes[5]),
        } },
        .section_ready => .{ .section_ready = .{
            .nof = info.readU16(bytes[0..2]),
            .nos = bytes[2],
            .length = info.readU24(bytes[3..6]),
            .srq = info.Srq.fromByte(bytes[6]),
        } },
        .file_call => .{ .file_call = .{
            .nof = info.readU16(bytes[0..2]),
            .nos = bytes[2],
            .scq = info.Scq.fromByte(bytes[3]),
        } },
        .file_last => .{ .file_last = .{
            .nof = info.readU16(bytes[0..2]),
            .nos = bytes[2],
            .lsq = @fromBackingInt(@intCast(bytes[3])),
            .checksum = bytes[4],
        } },
        .file_ack => .{ .file_ack = .{
            .nof = info.readU16(bytes[0..2]),
            .nos = bytes[2],
            .afq = info.Afq.fromByte(bytes[3]),
        } },
        .file_segment => .{ .file_segment = .{
            .nof = info.readU16(bytes[0..2]),
            .nos = bytes[2],
            .data = bytes[4..],
        } },
        .file_directory => .{ .file_directory = .{
            .nof = info.readU16(bytes[0..2]),
            .length = info.readU24(bytes[2..5]),
            .sof = info.Sof.fromByte(bytes[5]),
        } },
        .query_log => .{ .query_log = .{
            .nof = info.readU16(bytes[0..2]),
            .range_start = try info.CP56Time2a.decode(bytes[2..9]),
            .range_stop = try info.CP56Time2a.decode(bytes[9..16]),
        } },
    };
}

/// Encodes one base element into the front of `out`, returning its length.
pub fn encodeElement(element: Element, out: []u8) Error!usize {
    const need = baseSize(element);
    if (out.len < need) return error.BufferTooSmall;
    switch (element) {
        .empty => {},
        .siq => |v| out[0] = v.toByte(),
        .diq => |v| out[0] = v.toByte(),
        .step => |v| {
            out[0] = v.position.toByte();
            out[1] = v.quality.toByte();
        },
        .bitstring => |v| {
            info.writeU32(out[0..4], v.bits);
            out[4] = v.quality.toByte();
        },
        .normalized => |v| {
            info.writeI16(out[0..2], v.value.raw);
            out[2] = v.quality.toByte();
        },
        .scaled => |v| {
            info.writeI16(out[0..2], v.value);
            out[2] = v.quality.toByte();
        },
        .short_float => |v| {
            info.writeF32(out[0..4], v.value);
            out[4] = v.quality.toByte();
        },
        .normalized_no_quality => |v| info.writeI16(out[0..2], v.raw),
        .counter => |v| _ = v.encode(out[0..5]),
        .packed_single => |v| {
            info.writeU16(out[0..2], v.status);
            info.writeU16(out[2..4], v.changed);
            out[4] = v.quality.toByte();
        },
        .sco => |v| out[0] = v.toByte(),
        .dco => |v| out[0] = v.toByte(),
        .rco => |v| out[0] = v.toByte(),
        .setpoint_normalized => |v| {
            info.writeI16(out[0..2], v.value.raw);
            out[2] = v.qos.toByte();
        },
        .setpoint_scaled => |v| {
            info.writeI16(out[0..2], v.value);
            out[2] = v.qos.toByte();
        },
        .setpoint_float => |v| {
            info.writeF32(out[0..4], v.value);
            out[4] = v.qos.toByte();
        },
        .bitstring_command => |v| info.writeU32(out[0..4], v),
        .qoi => |v| out[0] = @backingInt(v),
        .qcc => |v| out[0] = v.toByte(),
        .qrp => |v| out[0] = @backingInt(v),
        .coi => |v| out[0] = v.toByte(),
        .fbp => |v| info.writeU16(out[0..2], v),
        .parameter => |v| {
            out[0] = v.raw[0];
            out[1] = v.raw[1];
            out[2] = v.qpm;
        },
        .parameter_float => |v| {
            info.writeF32(out[0..4], v.value);
            out[4] = v.qpm;
        },
        .protection_event => |v| {
            out[0] = v.event.toByte();
            _ = try v.elapsed.encode(out[1..3]);
        },
        .protection_start => |v| {
            out[0] = v.start.toByte();
            out[1] = v.qdp.toByte();
            _ = try v.duration.encode(out[2..4]);
        },
        .protection_output => |v| {
            out[0] = v.output.toByte();
            out[1] = v.qdp.toByte();
            _ = try v.operating.encode(out[2..4]);
        },
        .file_ready => |v| {
            if (v.length > 0xFF_FFFF) return error.FileLengthOutOfRange;
            info.writeU16(out[0..2], v.nof);
            info.writeU24(out[2..5], v.length);
            out[5] = v.frq.toByte();
        },
        .section_ready => |v| {
            if (v.length > 0xFF_FFFF) return error.FileLengthOutOfRange;
            info.writeU16(out[0..2], v.nof);
            out[2] = v.nos;
            info.writeU24(out[3..6], v.length);
            out[6] = v.srq.toByte();
        },
        .file_call => |v| {
            info.writeU16(out[0..2], v.nof);
            out[2] = v.nos;
            out[3] = v.scq.toByte();
        },
        .file_last => |v| {
            info.writeU16(out[0..2], v.nof);
            out[2] = v.nos;
            out[3] = @backingInt(v.lsq);
            out[4] = v.checksum;
        },
        .file_ack => |v| {
            info.writeU16(out[0..2], v.nof);
            out[2] = v.nos;
            out[3] = v.afq.toByte();
        },
        .file_segment => |v| {
            if (v.data.len > max_segment_len) return error.SegmentTooLong;
            info.writeU16(out[0..2], v.nof);
            out[2] = v.nos;
            out[3] = @intCast(v.data.len);
            @memcpy(out[4..][0..v.data.len], v.data);
        },
        .file_directory => |v| {
            if (v.length > 0xFF_FFFF) return error.FileLengthOutOfRange;
            info.writeU16(out[0..2], v.nof);
            info.writeU24(out[2..5], v.length);
            out[5] = v.sof.toByte();
        },
        .query_log => |v| {
            info.writeU16(out[0..2], v.nof);
            _ = try v.range_start.encode(out[2..9]);
            _ = try v.range_stop.encode(out[9..16]);
        },
    }
    return need;
}

/// The largest data field of one `F_SG_NA_1` segment, whatever the field
/// widths (IEC 60870-5-101 §7.3.4.4).
pub const max_segment_len: usize = 240;

/// The data octets of one segment that still fit the 249-octet ASDU of an
/// IEC 60870-5-104 APDU under `params`: 236 with the 104 field widths, 240
/// (the standard's ceiling) when the widths are small enough.
pub fn maxSegmentLen(params: Params) usize {
    const room = 249 - params.headerLen() - @as(usize, params.ioa_size) - 4;
    return @min(max_segment_len, room);
}

/// Octets of the base element `element` occupies on the wire; differs from
/// `Shape.size` only for a file segment, whose data octets follow its four fixed ones.
fn baseSize(element: Element) usize {
    const fixed = (Shape{ .base = @as(ElementKind, element), .time = .none }).size();
    return switch (element) {
        .file_segment => |v| fixed + v.data.len,
        else => fixed,
    };
}

fn decodeTime(kind: TimeKind, bytes: []const u8) Error!TimeTag {
    return switch (kind) {
        .none => .none,
        .cp16 => .{ .cp16 = try info.CP16Time2a.decode(bytes) },
        .cp24 => .{ .cp24 = try info.CP24Time2a.decode(bytes) },
        .cp56 => .{ .cp56 = try info.CP56Time2a.decode(bytes) },
    };
}

fn encodeTime(tag: TimeTag, out: []u8) Error!usize {
    return switch (tag) {
        .none => 0,
        .cp16 => |t| (try t.encode(out)).len,
        .cp24 => |t| (try t.encode(out)).len,
        .cp56 => |t| (try t.encode(out)).len,
    };
}

// ── building ────────────────────────────────────────────────────────────────

/// Builds an ASDU into a caller-supplied buffer, one object at a time.
///
/// The object count in the VSQ is patched on every `add`, so the header is
/// always consistent with what has actually been written and `finish` is just
/// a slice.
pub const Builder = struct {
    buf: []u8,
    len: usize,
    params: Params,
    shape: Shape,
    sq: bool,
    count: u7,
    base_ioa: u32,

    /// Starts an ASDU. `cause`, `common_address` and `sq` are fixed for the
    /// whole unit; the object count starts at zero and grows with `add`.
    pub fn init(
        buf: []u8,
        params: Params,
        type_id: TypeId,
        cause: Cause,
        common_address: u16,
        sq: bool,
    ) Error!Builder {
        const shape = shapeOf(type_id) orelse return error.UnsupportedTypeId;
        const hdr = try encodeHeader(.{
            .type_id = type_id,
            .vsq = .{ .sq = sq, .count = 0 },
            .cause = cause,
            .common_address = common_address,
        }, params, buf);
        return .{
            .buf = buf,
            .len = hdr.len,
            .params = params,
            .shape = shape,
            .sq = sq,
            .count = 0,
            .base_ioa = 0,
        };
    }

    /// Appends one information object.
    ///
    /// With SQ = 1 the address is written only for the first object and every
    /// later `ioa` must equal `base + index`; a caller that violates that gets
    /// `error.NonSequentialAddress` rather than a silently wrong frame.
    pub fn add(self: *Builder, ioa: u32, element: Element, time: TimeTag) Error!void {
        // A failed add leaves the builder as it was: the address is written
        // before the element, and an error after it must not keep it.
        const saved_len = self.len;
        const saved_count = self.count;
        const saved_base = self.base_ioa;
        errdefer {
            self.len = saved_len;
            self.count = saved_count;
            self.base_ioa = saved_base;
        }
        if (self.count == std.math.maxInt(u7)) return error.TooManyObjects;
        if (ioa > self.params.maxIoa()) return error.AddressOutOfRange;
        if (@as(ElementKind, element) != self.shape.base) return error.UnsupportedTypeId;
        if (element == .file_segment and element.file_segment.data.len > max_segment_len) return error.SegmentTooLong;
        // A file segment is alone in its ASDU, never in the sequence layout.
        if (self.shape.base == .file_segment and (self.count != 0 or self.sq)) return error.TooManyObjects;
        if (@as(TimeKind, time) != self.shape.time) return error.UnsupportedTypeId;

        const isz: usize = self.params.ioa_size;
        if (self.sq) {
            if (self.count == 0) {
                if (self.len + isz > self.buf.len) return error.BufferTooSmall;
                writeAddress(self.buf[self.len..][0..isz], ioa);
                self.len += isz;
                self.base_ioa = ioa;
            } else if (ioa != self.base_ioa + self.count) {
                return error.NonSequentialAddress;
            }
        } else {
            if (self.len + isz > self.buf.len) return error.BufferTooSmall;
            writeAddress(self.buf[self.len..][0..isz], ioa);
            self.len += isz;
        }

        const esz = baseSize(element) + self.shape.time.size();
        if (self.len + esz > self.buf.len) return error.BufferTooSmall;
        const base_len = try encodeElement(element, self.buf[self.len..]);
        _ = try encodeTime(time, self.buf[self.len + base_len ..]);
        self.len += esz;
        self.count += 1;
        // Keep the VSQ octet in step with what has been written.
        self.buf[1] = (Vsq{ .sq = self.sq, .count = self.count }).toByte();
    }

    /// The finished ASDU. Note that a zero-object ASDU is refused: §7.2.2
    /// requires at least one information object, and `decode` rejects it too.
    pub fn finish(self: *const Builder) Error![]u8 {
        if (self.count == 0) return error.ZeroObjectCount;
        return self.buf[0..self.len];
    }
};

/// Shorthand for the very common single-object ASDU.
pub fn buildSingle(
    buf: []u8,
    params: Params,
    type_id: TypeId,
    cause: Cause,
    common_address: u16,
    ioa: u32,
    element: Element,
    time: TimeTag,
) Error![]u8 {
    var b = try Builder.init(buf, params, type_id, cause, common_address, false);
    try b.add(ioa, element, time);
    return b.finish();
}

// ── tests ───────────────────────────────────────────────────────────────────

const testing = std.testing;
const testkit = @import("testkit");
const fz = @import("fuzz_test.zig");

test "params validate and derive header length" {
    try default_params.validate();
    try testing.expectEqual(@as(usize, 6), default_params.headerLen());
    const compact = Params{ .ioa_size = 1, .ca_size = 1, .cot_size = 1 };
    try compact.validate();
    // type id + VSQ + 1 COT octet + 1 CA octet.
    try testing.expectEqual(@as(usize, 4), compact.headerLen());
    try testing.expect(!compact.hasOriginator());
    try testing.expectEqual(@as(u32, 0xFF), compact.maxIoa());
    try testing.expectEqual(@as(u16, 0xFF), compact.maxCa());
    try testing.expectEqual(@as(u16, 0xFFFF), default_params.broadcastCa());
    try testing.expectError(error.InvalidParams, (Params{ .ioa_size = 0 }).validate());
    try testing.expectError(error.InvalidParams, (Params{ .ioa_size = 4 }).validate());
    try testing.expectError(error.InvalidParams, (Params{ .ca_size = 3 }).validate());
    try testing.expectError(error.InvalidParams, (Params{ .cot_size = 0 }).validate());
}

test "data unit identifier round-trip, default 3/2/originator profile" {
    var buf: [8]u8 = undefined;
    const h = Header{
        .type_id = .c_ic_na_1,
        .vsq = .{ .sq = false, .count = 1 },
        .cause = .{ .cot = .activation, .originator = 0 },
        .common_address = 47,
    };
    const enc = try encodeHeader(h, default_params, &buf);
    try testing.expectEqualSlices(u8, &[_]u8{ 0x64, 0x01, 0x06, 0x00, 0x2F, 0x00 }, enc);
    const back = try decodeHeader(enc, default_params);
    try testing.expectEqual(h, back);
}

test "cause of transmission carries P/N and T alongside the six-bit cause" {
    const neg = Cause{ .cot = .activation_con, .negative = true };
    try testing.expectEqual(@as(u8, 0x47), neg.causeByte());
    const t = Cause{ .cot = .activation, .is_test = true };
    try testing.expectEqual(@as(u8, 0x86), t.causeByte());
    const both = Cause.fromByte(0xC6, 3);
    try testing.expectEqual(Cot.activation, both.cot);
    try testing.expect(both.negative);
    try testing.expect(both.is_test);
    try testing.expectEqual(@as(u8, 3), both.originator);
    try testing.expectEqual(Cot.interrogated_by_group_1, Cot.interrogatedByGroup(1).?);
    try testing.expectEqual(Cot.interrogated_by_group_16, Cot.interrogatedByGroup(16).?);
}

test "interrogatedByGroup rejects a group number outside 1..16" {
    // Public API bounded only by `std.debug.assert` before this: the assert is
    // compiled out under ReleaseFast, and what is left is NOT a no-op. `Cot`
    // is a NON-EXHAUSTIVE enum, so `@enumFromInt` accepts any `u8` — every
    // n in 17..235 silently produced a real, wrong cause (n = 17 -> cause 37,
    // `requested_by_general_counter`), and `20 + n` overflowed `u8` above 235.
    try testing.expectEqual(@as(?Cot, null), Cot.interrogatedByGroup(0));
    try testing.expectEqual(@as(?Cot, null), Cot.interrogatedByGroup(17));
    try testing.expectEqual(@as(?Cot, null), Cot.interrogatedByGroup(255));
    // The two values the unguarded code would have aliased onto real causes.
    try testing.expect(Cot.interrogatedByGroup(17) == null);
    try testing.expect(Cot.interrogatedByGroup(25) == null);
}

test "alternative address sizings put the fields where the caller asked" {
    // 1-octet IOA, 1-octet CA, no originator.
    const p = Params{ .ioa_size = 1, .ca_size = 1, .cot_size = 1 };
    var buf: [32]u8 = undefined;
    const asdu = try buildSingle(&buf, p, .m_sp_na_1, .{ .cot = .spontaneous }, 7, 9, .{ .siq = .{ .on = true } }, .none);
    try testing.expectEqualSlices(u8, &[_]u8{ 0x01, 0x01, 0x03, 0x07, 0x09, 0x01 }, asdu);

    const dec = try decode(asdu, p);
    var it = dec.objects();
    const o = (try it.next()).?;
    try testing.expectEqual(@as(u32, 9), o.ioa);
    try testing.expect(o.element.siq.on);
    try testing.expectEqual(@as(u16, 7), dec.header.common_address);

    // 2-octet IOA, 2-octet CA, no originator.
    const p2 = Params{ .ioa_size = 2, .ca_size = 2, .cot_size = 1 };
    const asdu2 = try buildSingle(&buf, p2, .m_sp_na_1, .{ .cot = .spontaneous }, 0x1234, 0xBEEF, .{ .siq = .{} }, .none);
    try testing.expectEqualSlices(u8, &[_]u8{ 0x01, 0x01, 0x03, 0x34, 0x12, 0xEF, 0xBE, 0x00 }, asdu2);
    var it2 = (try decode(asdu2, p2)).objects();
    try testing.expectEqual(@as(u32, 0xBEEF), (try it2.next()).?.ioa);

    // An address that does not fit the configured width is refused.
    try testing.expectError(error.AddressOutOfRange, buildSingle(&buf, p, .m_sp_na_1, .{}, 7, 300, .{ .siq = .{} }, .none));
    try testing.expectError(error.AddressOutOfRange, encodeHeader(.{ .type_id = .m_sp_na_1, .common_address = 300 }, p, &buf));
    // So is an originator address with no octet to put it in.
    try testing.expectError(error.OriginatorNotAllowed, encodeHeader(.{ .type_id = .m_sp_na_1, .cause = .{ .originator = 1 } }, p, &buf));
}

test "SQ = 0 gives every object its own address" {
    var buf: [64]u8 = undefined;
    var b = try Builder.init(&buf, default_params, .m_sp_na_1, .{ .cot = .spontaneous }, 1, false);
    try b.add(100, .{ .siq = .{ .on = true } }, .none);
    try b.add(200, .{ .siq = .{ .on = false, .quality = .{ .iv = true } } }, .none);
    const out = try b.finish();
    try testing.expectEqualSlices(u8, &[_]u8{
        0x01, 0x02, 0x03, 0x00, 0x01, 0x00, // header, VSQ = count 2, SQ = 0
        0x64, 0x00, 0x00, 0x01, // IOA 100, SIQ on
        0xC8, 0x00, 0x00, 0x80, // IOA 200, SIQ off + IV
    }, out);

    const dec = try decode(out, default_params);
    try testing.expect(!dec.header.vsq.sq);
    var it = dec.objects();
    const a = (try it.next()).?;
    const c = (try it.next()).?;
    try testing.expectEqual(@as(u32, 100), a.ioa);
    try testing.expect(a.element.siq.on);
    try testing.expectEqual(@as(u32, 200), c.ioa);
    try testing.expect(c.element.siq.quality.iv);
    try testing.expect((try it.next()) == null);
}

test "SQ = 1 writes one address and runs the rest consecutively" {
    var buf: [64]u8 = undefined;
    var b = try Builder.init(&buf, default_params, .m_sp_na_1, .{ .cot = .interrogated_by_station }, 47, true);
    var i: u32 = 0;
    while (i < 4) : (i += 1) try b.add(1000 + i, .{ .siq = .{ .on = i % 2 == 1 } }, .none);
    const out = try b.finish();
    try testing.expectEqualSlices(u8, &[_]u8{
        0x01, 0x84, 0x14, 0x00, 0x2F, 0x00, // VSQ = SQ | count 4
        0xE8, 0x03, 0x00, // one IOA: 1000
        0x00, 0x01, 0x00, 0x01, // four bare SIQ elements
    }, out);

    const dec = try decode(out, default_params);
    try testing.expect(dec.header.vsq.sq);
    var it = dec.objects();
    i = 0;
    while (try it.next()) |o| : (i += 1) {
        try testing.expectEqual(@as(u32, 1000 + i), o.ioa);
        try testing.expectEqual(i % 2 == 1, o.element.siq.on);
    }
    try testing.expectEqual(@as(u32, 4), i);

    // A gap in the addresses cannot be expressed with SQ = 1.
    var b2 = try Builder.init(&buf, default_params, .m_sp_na_1, .{}, 1, true);
    try b2.add(10, .{ .siq = .{} }, .none);
    try testing.expectError(error.NonSequentialAddress, b2.add(12, .{ .siq = .{} }, .none));
}

test "the two layouts of the same data differ in length and bytes" {
    var a: [64]u8 = undefined;
    var c: [64]u8 = undefined;
    var seq = try Builder.init(&a, default_params, .m_me_nb_1, .{ .cot = .periodic }, 1, true);
    var list = try Builder.init(&c, default_params, .m_me_nb_1, .{ .cot = .periodic }, 1, false);
    var i: u32 = 0;
    while (i < 3) : (i += 1) {
        const e = Element{ .scaled = .{ .value = @intCast(i), .quality = .{} } };
        try seq.add(50 + i, e, .none);
        try list.add(50 + i, e, .none);
    }
    const seq_bytes = try seq.finish();
    const list_bytes = try list.finish();
    // SQ = 1 saves two addresses: 3*(3+3)+6 = 24 versus 3+3*3+6 = 18.
    try testing.expectEqual(@as(usize, 24), list_bytes.len);
    try testing.expectEqual(@as(usize, 18), seq_bytes.len);
    try testing.expect(!std.mem.eql(u8, seq_bytes, list_bytes));
}

test "decode rejects a body that disagrees with the object count" {
    var buf: [64]u8 = undefined;
    const good = try buildSingle(&buf, default_params, .m_sp_na_1, .{ .cot = .spontaneous }, 1, 5, .{ .siq = .{} }, .none);
    // Claim two objects but supply one object's worth of bytes.
    var bad: [16]u8 = undefined;
    @memcpy(bad[0..good.len], good);
    bad[1] = (Vsq{ .count = 2 }).toByte();
    try testing.expectError(error.ObjectCountMismatch, decode(bad[0..good.len], default_params));
    // One trailing octet too many.
    bad[1] = (Vsq{ .count = 1 }).toByte();
    bad[good.len] = 0xFF;
    try testing.expectError(error.ObjectCountMismatch, decode(bad[0 .. good.len + 1], default_params));
    // Zero objects.
    bad[1] = 0;
    try testing.expectError(error.ZeroObjectCount, decode(bad[0..default_params.headerLen()], default_params));
}

test "decode rejects a short ASDU and an unmodelled type id" {
    try testing.expectError(error.ShortAsdu, decode(&[_]u8{ 0x01, 0x01, 0x03 }, default_params));
    try testing.expectError(error.ShortAsdu, decode(&[_]u8{}, default_params));
    // Type 200 has no element layout here.
    try testing.expectError(error.UnsupportedTypeId, decode(&[_]u8{ 200, 0x01, 0x06, 0x00, 0x2F, 0x00, 0, 0, 0, 0 }, default_params));
    try testing.expect(shapeOf(@fromBackingInt(@intCast(200))) == null);
    try testing.expect(elementSize(@fromBackingInt(@intCast(128))) == null); // beyond the file-transfer ids
    try testing.expectEqual(@as(?usize, 13), elementSize(.f_dr_ta_1));
}

test "element sizes match the standard for every modelled type" {
    const cases = [_]struct { t: TypeId, n: usize }{
        .{ .t = .m_sp_na_1, .n = 1 },  .{ .t = .m_sp_ta_1, .n = 4 },  .{ .t = .m_sp_tb_1, .n = 8 },
        .{ .t = .m_dp_na_1, .n = 1 },  .{ .t = .m_dp_tb_1, .n = 8 },  .{ .t = .m_st_na_1, .n = 2 },
        .{ .t = .m_st_tb_1, .n = 9 },  .{ .t = .m_bo_na_1, .n = 5 },  .{ .t = .m_bo_tb_1, .n = 12 },
        .{ .t = .m_me_na_1, .n = 3 },  .{ .t = .m_me_td_1, .n = 10 }, .{ .t = .m_me_nb_1, .n = 3 },
        .{ .t = .m_me_te_1, .n = 10 }, .{ .t = .m_me_nc_1, .n = 5 },  .{ .t = .m_me_tf_1, .n = 12 },
        .{ .t = .m_me_nd_1, .n = 2 },  .{ .t = .m_it_na_1, .n = 5 },  .{ .t = .m_it_tb_1, .n = 12 },
        .{ .t = .c_sc_na_1, .n = 1 },  .{ .t = .c_sc_ta_1, .n = 8 },  .{ .t = .c_dc_na_1, .n = 1 },
        .{ .t = .c_rc_na_1, .n = 1 },  .{ .t = .c_se_na_1, .n = 3 },  .{ .t = .c_se_nb_1, .n = 3 },
        .{ .t = .c_se_nc_1, .n = 5 },  .{ .t = .c_se_tc_1, .n = 12 }, .{ .t = .c_bo_na_1, .n = 4 },
        .{ .t = .m_ei_na_1, .n = 1 },  .{ .t = .c_ic_na_1, .n = 1 },  .{ .t = .c_ci_na_1, .n = 1 },
        .{ .t = .c_rd_na_1, .n = 0 },  .{ .t = .c_cs_na_1, .n = 7 },  .{ .t = .c_ts_na_1, .n = 2 },
        .{ .t = .c_rp_na_1, .n = 1 },  .{ .t = .c_cd_na_1, .n = 2 },  .{ .t = .c_ts_ta_1, .n = 9 },
    };
    for (cases) |c| try testing.expectEqual(c.n, elementSize(c.t).?);
}

test "every modelled type round-trips element bytes" {
    var buf: [64]u8 = undefined;
    const samples = [_]struct { t: TypeId, e: Element, tm: TimeTag }{
        .{ .t = .m_sp_na_1, .e = .{ .siq = .{ .on = true, .quality = .{ .nt = true } } }, .tm = .none },
        .{ .t = .m_dp_na_1, .e = .{ .diq = .{ .state = .on } }, .tm = .none },
        .{ .t = .m_st_na_1, .e = .{ .step = .{ .position = .{ .value = -7, .transient = true }, .quality = .{} } }, .tm = .none },
        .{ .t = .m_bo_na_1, .e = .{ .bitstring = .{ .bits = 0xDEADBEEF, .quality = .{ .ov = true } } }, .tm = .none },
        .{ .t = .m_me_na_1, .e = .{ .normalized = .{ .value = .{ .raw = -12345 }, .quality = .{} } }, .tm = .none },
        .{ .t = .m_me_nb_1, .e = .{ .scaled = .{ .value = 4321, .quality = .{} } }, .tm = .none },
        .{ .t = .m_me_nc_1, .e = .{ .short_float = .{ .value = -2.5, .quality = .{} } }, .tm = .none },
        .{ .t = .m_me_nd_1, .e = .{ .normalized_no_quality = .{ .raw = 999 } }, .tm = .none },
        .{ .t = .m_it_na_1, .e = .{ .counter = .{ .counter = -9, .sequence = 5, .carry = true } }, .tm = .none },
        .{ .t = .m_ps_na_1, .e = .{ .packed_single = .{ .status = 0x1234, .changed = 0x5678, .quality = .{} } }, .tm = .none },
        .{ .t = .c_sc_na_1, .e = .{ .sco = .{ .on = true, .select = .select } }, .tm = .none },
        .{ .t = .c_dc_na_1, .e = .{ .dco = .{ .state = .on } }, .tm = .none },
        .{ .t = .c_rc_na_1, .e = .{ .rco = .{ .step = .higher } }, .tm = .none },
        .{ .t = .c_se_na_1, .e = .{ .setpoint_normalized = .{ .value = .{ .raw = 8192 }, .qos = .{ .select = .select } } }, .tm = .none },
        .{ .t = .c_se_nb_1, .e = .{ .setpoint_scaled = .{ .value = 777, .qos = .{} } }, .tm = .none },
        .{ .t = .c_se_nc_1, .e = .{ .setpoint_float = .{ .value = 1.5, .qos = .{} } }, .tm = .none },
        .{ .t = .c_bo_na_1, .e = .{ .bitstring_command = 0xCAFEBABE }, .tm = .none },
        .{ .t = .m_ei_na_1, .e = .{ .coi = .{ .cause = 2, .local_change = true } }, .tm = .none },
        .{ .t = .c_ic_na_1, .e = .{ .qoi = .station }, .tm = .none },
        .{ .t = .c_ci_na_1, .e = .{ .qcc = .{ .request = .general, .freeze = .freeze_reset } }, .tm = .none },
        .{ .t = .c_rd_na_1, .e = .{ .empty = {} }, .tm = .none },
        .{ .t = .c_rp_na_1, .e = .{ .qrp = .general_reset }, .tm = .none },
        .{ .t = .c_ts_na_1, .e = .{ .fbp = 0x55AA }, .tm = .none },
        .{ .t = .c_cd_na_1, .e = .{ .empty = {} }, .tm = .{ .cp16 = .{ .milliseconds = 1234 } } },
        .{ .t = .m_sp_ta_1, .e = .{ .siq = .{ .on = true } }, .tm = .{ .cp24 = .{ .millisecond = 1, .second = 2, .minute = 3 } } },
    };
    const t56 = info.CP56Time2a{ .millisecond = 135, .second = 38, .minute = 18, .hour = 3, .day = 23, .month = 7, .year = 26 };
    for (samples) |s| {
        const enc = try buildSingle(&buf, default_params, s.t, .{ .cot = .spontaneous }, 47, 4242, s.e, s.tm);
        const dec = try decode(enc, default_params);
        var it = dec.objects();
        const o = (try it.next()).?;
        try testing.expectEqual(@as(u32, 4242), o.ioa);
        try testing.expectEqual(s.e, o.element);
        try testing.expectEqual(s.tm, o.time);
    }
    // The CP56Time2a-tagged types, driven off the same base elements.
    const tagged = [_]struct { t: TypeId, e: Element }{
        .{ .t = .m_sp_tb_1, .e = .{ .siq = .{ .on = true } } },
        .{ .t = .m_dp_tb_1, .e = .{ .diq = .{ .state = .off } } },
        .{ .t = .m_st_tb_1, .e = .{ .step = .{ .position = .{ .value = 3 }, .quality = .{} } } },
        .{ .t = .m_bo_tb_1, .e = .{ .bitstring = .{ .bits = 1, .quality = .{} } } },
        .{ .t = .m_me_td_1, .e = .{ .normalized = .{ .value = .{ .raw = -8192 }, .quality = .{} } } },
        .{ .t = .m_me_te_1, .e = .{ .scaled = .{ .value = 4321, .quality = .{} } } },
        .{ .t = .m_me_tf_1, .e = .{ .short_float = .{ .value = -2.5, .quality = .{} } } },
        .{ .t = .m_it_tb_1, .e = .{ .counter = .{ .counter = 7 } } },
        .{ .t = .c_sc_ta_1, .e = .{ .sco = .{ .on = true } } },
        .{ .t = .c_dc_ta_1, .e = .{ .dco = .{ .state = .on } } },
        .{ .t = .c_rc_ta_1, .e = .{ .rco = .{ .step = .lower } } },
        .{ .t = .c_se_ta_1, .e = .{ .setpoint_normalized = .{ .value = .{ .raw = 1 }, .qos = .{} } } },
        .{ .t = .c_se_tb_1, .e = .{ .setpoint_scaled = .{ .value = 2, .qos = .{} } } },
        .{ .t = .c_se_tc_1, .e = .{ .setpoint_float = .{ .value = 9.75, .qos = .{} } } },
        .{ .t = .c_bo_ta_1, .e = .{ .bitstring_command = 3 } },
        .{ .t = .c_cs_na_1, .e = .{ .empty = {} } },
        .{ .t = .c_ts_ta_1, .e = .{ .fbp = 0 } },
    };
    for (tagged) |s| {
        const enc = try buildSingle(&buf, default_params, s.t, .{ .cot = .activation }, 47, 1, s.e, .{ .cp56 = t56 });
        const dec = try decode(enc, default_params);
        var it = dec.objects();
        const o = (try it.next()).?;
        try testing.expectEqual(s.e, o.element);
        try testing.expectEqual(t56, o.time.cp56Time().?);
    }
}

// W2-A2/iec104-F2: every case in "every modelled type round-trips element
// bytes" above only ever calls `decode(encode(x))` and compares against `x`
// — which cannot distinguish a *correct* implementation from one where
// `encodeElement` and `decodeElement` apply the same consistent, wrong
// transformation to a multi-byte field (the audit's demonstrated PoC: an
// endianness swap of `.packed_single.changed` applied identically on both
// sides survives the whole suite, exit 0, byte-identical). `status` and
// `changed` are asymmetric here specifically so a byte swap changes the
// literal wire bytes. Also covers `.fbp` (C_TS_NA_1/C_TS_TA_1), the other
// element that hand-rolled this exact 16-bit LE pack before this fix routed
// both through the independently-tested `info.readU16`/`writeU16`
// (see "scalar helpers are little-endian" in info.zig).
test "packed_single and fbp encode/decode against literal wire bytes, not just each other" {
    var buf: [8]u8 = undefined;
    const e: Element = .{ .packed_single = .{ .status = 0x1234, .changed = 0x5678, .quality = .{ .iv = true } } };
    const n = try encodeElement(e, &buf);
    try testing.expectEqual(@as(usize, 5), n);
    // status 0x1234 LE -> 34 12; changed 0x5678 LE -> 78 56; quality IV -> 0x80.
    try testing.expectEqualSlices(u8, &[_]u8{ 0x34, 0x12, 0x78, 0x56, 0x80 }, buf[0..n]);
    const dec = try decodeElement(.packed_single, buf[0..n]);
    try testing.expectEqual(e, dec);

    // Independently: decoding the literal bytes directly (not the ones just
    // produced by our own encoder) must give the same fields.
    const dec2 = try decodeElement(.packed_single, &[_]u8{ 0x34, 0x12, 0x78, 0x56, 0x80 });
    try testing.expectEqual(e, dec2);

    const f: Element = .{ .fbp = 0x1234 };
    const nf = try encodeElement(f, &buf);
    try testing.expectEqual(@as(usize, 2), nf);
    try testing.expectEqualSlices(u8, &[_]u8{ 0x34, 0x12 }, buf[0..nf]);
    try testing.expectEqual(f, try decodeElement(.fbp, &[_]u8{ 0x34, 0x12 }));
}

// iec104-F2 (remainder): the audit's disposition for the fix above left the
// rest of the "self-derived, no byte-level oracle" class open — the two
// multi-byte members of it are `.normalized_no_quality` (M_ME_ND_1, 2-byte
// I16) and `.bitstring_command` (C_BO_NA_1/C_BO_TA_1, 4-byte U32). Unlike
// `packed_single`/`fbp` before their fix, these two were never hand-rolled —
// `decodeElement`/`encodeElement` already route them through the same
// independently-tested `info.readI16`/`writeI16`/`readU32`/`writeU32`
// helpers ("scalar helpers are little-endian" in info.zig), so a consistent
// endianness swap has nowhere to hide today. This test pins that with a
// literal-byte oracle anyway, matching the pattern above, rather than
// leaving it as an inference from reading the source.
//
// The class's remaining three members — C_RP_NA_1 (`.qrp`), C_CD_NA_1
// (`.empty` value; its CP16Time2a time tag already has a literal-byte test,
// "CP24Time2a and CP16Time2a round-trip" in info.zig) and M_EI_NA_1
// (`.coi`) — are single-byte or zero-byte VALUE payloads. The defect class
// this finding describes (a byte-order swap that's consistent between
// encode/decode) has no purchase on a field with no internal byte order, so
// they are not applicable, not merely untested.
test "normalized_no_quality and bitstring_command encode/decode against literal wire bytes (iec104-F2 remainder)" {
    var buf: [8]u8 = undefined;

    // I16 -3200 (0xF380) LE -> 80 F3.
    const e: Element = .{ .normalized_no_quality = .{ .raw = -3200 } };
    const n = try encodeElement(e, &buf);
    try testing.expectEqual(@as(usize, 2), n);
    try testing.expectEqualSlices(u8, &[_]u8{ 0x80, 0xF3 }, buf[0..n]);
    try testing.expectEqual(e, try decodeElement(.normalized_no_quality, buf[0..n]));
    try testing.expectEqual(e, try decodeElement(.normalized_no_quality, &[_]u8{ 0x80, 0xF3 }));

    // U32 0xCAFEBABE LE -> BE BA FE CA.
    const f: Element = .{ .bitstring_command = 0xCAFEBABE };
    const nf = try encodeElement(f, &buf);
    try testing.expectEqual(@as(usize, 4), nf);
    try testing.expectEqualSlices(u8, &[_]u8{ 0xBE, 0xBA, 0xFE, 0xCA }, buf[0..nf]);
    try testing.expectEqual(f, try decodeElement(.bitstring_command, buf[0..nf]));
    try testing.expectEqual(f, try decodeElement(.bitstring_command, &[_]u8{ 0xBE, 0xBA, 0xFE, 0xCA }));
}

test "the parameter-loading types (P_ME/P_AC) round-trip too" {
    // p_me_na_1/nb_1 (-> .parameter, 3 octets), p_me_nc_1 (-> .parameter_float,
    // 5 octets: R32 + QPM) and p_ac_na_1 (-> .qrp,
    // "same width" per its comment) are the only four `shapeOf` rows neither
    // of the two tables above touches — "recognised, elements not modelled"
    // in the TypeId doc comment does not mean the codec path is untested,
    // but it was: nothing else in this module builds or decodes a
    // `.parameter` element or a P_AC_NA_1 ASDU.
    var buf: [64]u8 = undefined;

    for ([_]TypeId{ .p_me_na_1, .p_me_nb_1 }) |t| {
        try testing.expectEqual(@as(usize, 3), elementSize(t).?);
        const e: Element = .{ .parameter = .{ .raw = .{ 0xAB, 0xCD }, .qpm = 0x42 } };
        const enc = try buildSingle(&buf, default_params, t, .{ .cot = .activation }, 47, 9, e, .none);
        const dec = try decode(enc, default_params);
        var it = dec.objects();
        const o = (try it.next()).?;
        try testing.expectEqual(@as(u32, 9), o.ioa);
        try testing.expectEqual(e, o.element);
    }

    try testing.expectEqual(@as(usize, 5), elementSize(.p_me_nc_1).?);
    const ef: Element = .{ .parameter_float = .{ .value = -2.5, .qpm = 0x42 } };
    const encf = try buildSingle(&buf, default_params, .p_me_nc_1, .{ .cot = .activation }, 47, 9, ef, .none);
    const decf = try decode(encf, default_params);
    var itf = decf.objects();
    try testing.expectEqual(ef, (try itf.next()).?.element);

    try testing.expectEqual(@as(usize, 1), elementSize(.p_ac_na_1).?);
    const e = Element{ .qrp = .general_reset };
    const enc = try buildSingle(&buf, default_params, .p_ac_na_1, .{ .cot = .activation }, 47, 3, e, .none);
    const dec = try decode(enc, default_params);
    var it = dec.objects();
    const o = (try it.next()).?;
    try testing.expectEqual(@as(u32, 3), o.ioa);
    try testing.expectEqual(e, o.element);
}

test "builder refuses an element or time tag that does not match the type" {
    var buf: [64]u8 = undefined;
    var b = try Builder.init(&buf, default_params, .m_sp_na_1, .{}, 1, false);
    try testing.expectError(error.UnsupportedTypeId, b.add(1, .{ .diq = .{} }, .none));
    try testing.expectError(error.UnsupportedTypeId, b.add(1, .{ .siq = .{} }, .{ .cp56 = .{} }));
    try testing.expectError(error.ZeroObjectCount, b.finish());
    // A buffer with no room for the objects.
    var tiny: [7]u8 = undefined;
    var t = try Builder.init(&tiny, default_params, .m_sp_na_1, .{}, 1, false);
    try testing.expectError(error.BufferTooSmall, t.add(1, .{ .siq = .{} }, .none));
    // ... and one too small even for the header.
    var tinier: [4]u8 = undefined;
    try testing.expectError(error.BufferTooSmall, Builder.init(&tinier, default_params, .m_sp_na_1, .{}, 1, false));
    try testing.expectError(error.UnsupportedTypeId, Builder.init(&buf, default_params, @fromBackingInt(@intCast(200)), .{}, 1, false));
}

test "a CP56Time2a with impossible fields fails the ASDU decode, not just the tag" {
    var buf: [64]u8 = undefined;
    const t56 = info.CP56Time2a{ .millisecond = 0, .second = 0, .minute = 0, .hour = 0, .day = 1, .month = 1, .year = 0 };
    const enc = try buildSingle(&buf, default_params, .m_sp_tb_1, .{ .cot = .spontaneous }, 47, 1, .{ .siq = .{} }, .{ .cp56 = t56 });
    // Corrupt the month to 13.
    enc[enc.len - 2] = 13;
    const dec = try decode(enc, default_params);
    var it = dec.objects();
    try testing.expectError(error.ImpossibleTime, it.next());
}

test "the select/execute bit is readable off every command element" {
    try testing.expectEqual(info.SelectExecute.select, (Element{ .sco = .{ .select = .select } }).selectExecute().?);
    try testing.expectEqual(info.SelectExecute.execute, (Element{ .dco = .{} }).selectExecute().?);
    try testing.expectEqual(info.SelectExecute.select, (Element{ .rco = .{ .select = .select } }).selectExecute().?);
    try testing.expectEqual(info.SelectExecute.select, (Element{ .setpoint_float = .{ .value = 0, .qos = .{ .select = .select } } }).selectExecute().?);
    try testing.expect((Element{ .siq = .{} }).selectExecute() == null);
}

test "127 objects is the ceiling a 7-bit count can express" {
    var buf: [1024]u8 = undefined;
    var b = try Builder.init(&buf, default_params, .m_sp_na_1, .{}, 1, true);
    var i: u32 = 0;
    while (i < 127) : (i += 1) try b.add(i, .{ .siq = .{} }, .none);
    try testing.expectError(error.TooManyObjects, b.add(127, .{ .siq = .{} }, .none));
    const out = try b.finish();
    try testing.expectEqual(@as(u7, 127), (try decode(out, default_params)).count());
}

/// The three `Params` widths, packed one per octet of a little-endian word so
/// they can travel in a corpus seed's tail.
///
/// ⛔ They used to be three `valueRangeAtMost` draws taken AFTER the byte draw,
/// i.e. after the input was exhausted — so every replay ran `Params{1, 1, 2}`
/// with `ioa_size` and `ca_size` at their minima. This module's own profile is
/// 3/2/2 (`default_params`), which means no frame this file encodes could be
/// decoded by its own fuzz harness: the header length alone disagreed.
fn paramsFromWord(w: u64) Params {
    return .{
        .ioa_size = @as(u8, @truncate(w)) % 3 + 1,
        .ca_size = @as(u8, @truncate(w >> 8)) % 2 + 1,
        .cot_size = @as(u8, @truncate(w >> 16)) % 2 + 1,
    };
}

fn wordForParams(p: Params) u64 {
    return @as(u64, p.ioa_size - 1) |
        (@as(u64, p.ca_size - 1) << 8) |
        (@as(u64, p.cot_size - 1) << 16);
}

/// ASDUs paired with the `Params` they were encoded under, in the format
/// `Smith` reads: `slice` framing for the frame, then an eight-octet word for
/// the widths.
///
/// ⭐ Built at run time from this file's own `Builder`/`buildSingle` rather
/// than quoted: an ASDU is a header whose field WIDTHS are a system parameter,
/// so a frame and the `Params` that read it are one object and a hex corpus
/// would have to restate the encoder's layout by hand.
const AsduCorpus = struct {
    store: [4096]u8 = undefined,
    scratch: [1024]u8 = undefined,
    used: usize = 0,
    entries: [12][]const u8 = undefined,
    params: [12]Params = undefined,
    n: usize = 0,

    fn push(self: *AsduCorpus, frame: []const u8, p: Params) void {
        const head = testkit.fuzz.seedInto(self.store[self.used..], frame);
        std.mem.writeInt(u64, self.store[self.used + head.len ..][0..8], wordForParams(p), .little);
        self.entries[self.n] = self.store[self.used..][0 .. head.len + 8];
        self.params[self.n] = p;
        self.used += head.len + 8;
        self.n += 1;
    }

    fn pushHex(self: *AsduCorpus, comptime h: []const u8, p: Params) void {
        var frame: [h.len / 2]u8 = undefined;
        _ = std.fmt.hexToBytes(&frame, h) catch unreachable;
        self.push(&frame, p);
    }

    fn build(self: *AsduCorpus) ![]const []const u8 {
        const compact = Params{ .ioa_size = 1, .ca_size = 1, .cot_size = 1 };
        const wide_ioa = Params{ .ioa_size = 2, .ca_size = 2, .cot_size = 1 };

        // ── frames the decoder accepts ──────────────────────────────────────
        // A C_IC_NA_1 interrogation command, the 104 profile.
        self.pushHex("640106002f0000000014", default_params);
        // The two alternative sizings, from "alternative address sizings".
        self.pushHex("010103070901", compact);
        self.pushHex("0101033412efbe00", wide_ioa);
        // SQ = 0, two objects with their own addresses.
        self.pushHex("01020300010064000001c8000080", default_params);
        // SQ = 1 at the address ceiling: accepted, and its neighbour below is
        // the `AddressOutOfRange` refusal (F3).
        self.pushHex("648206002f00feffff1414", default_params);
        self.pushHex("648206002f00ffffff1414", default_params);
        // 127 objects, the ceiling a 7-bit count can express, built here
        // because no test quotes 136 octets as a literal.
        var b = try Builder.init(&self.scratch, default_params, .m_sp_na_1, .{}, 1, true);
        var i: u32 = 0;
        while (i < 127) : (i += 1) try b.add(i, .{ .siq = .{} }, .none);
        self.push(try b.finish(), default_params);

        // ── refusals, each named by the error it raises ─────────────────────
        self.pushHex("6401", default_params); // ShortAsdu
        self.pushHex("640206002f0000000014", default_params); // ObjectCountMismatch
        self.pushHex("640006002f00", default_params); // ZeroObjectCount
        self.pushHex("c80106002f0000000000", default_params); // UnsupportedTypeId: 200
        // Decodes, then fails inside the ITERATOR: month 13 in a CP56Time2a.
        self.pushHex("670106002f00000000cb9c120317001a", default_params);

        return self.entries[0..self.n];
    }
};

test "fuzz: ASDU decode and object iteration never panic" {
    var corpus: AsduCorpus = .{};
    try std.testing.fuzz({}, fuzzAsduSmith, .{ .corpus = try corpus.build() });
}

const fuzzAsduMark = fz.Marker(enum { ran, nonempty });

fn fuzzAsduSmith(_: void, smith: *std.testing.Smith) !void {
    try fuzzAsdu(std.testing.Smith, smith, std.testing.allocator);
}

fn fuzzAsdu(comptime S: type, src: *S, gpa: std.mem.Allocator) anyerror!void {
    var corpus: AsduCorpus = .{};
    _ = gpa;
    var buf: [253]u8 = undefined;
    // ⚠ One `smith.slice` call, never `smith.bytes` followed by a ranged
    // length. `bytes` takes `@min(buf.len, in.len)` octets and the ranged draw
    // then finds fewer than the eight it needs and returns the range MINIMUM —
    // so `len` was 0 for every seed and `decode` was handed `buf[0..0]`, with
    // the frame sitting unread in `buf`. Measured over the corpus
    // above: **0 of 12 seeds non-empty, 0 decoded and 0 objects walked before;
    // 12 of 12 non-empty, 7 decoded and 134 objects walked after.**
    const len: usize = fz.drawInput(S, src, &buf, (try corpus.build()));
    fuzzAsduMark.mark(.ran);
    if (len != 0) fuzzAsduMark.mark(.nonempty);
    // ⚠ `value(u64)` and a `%`, not three ranged draws: see `paramsFromWord`.
    const p = paramsFromWord(src.value(u64));
    const a = decode(buf[0..len], p) catch return;
    var it = a.objects();
    var seen: usize = 0;
    while (it.next() catch return) |_| {
        seen += 1;
        try testing.expect(seen <= std.math.maxInt(u7));
    }
}

test "fuzz driver: IEC104_FUZZ (fuzzAsdu)" {
    try fz.fuzz_driver.run(fuzzAsdu, .{ .prefix = "IEC104_FUZZ", .name = "iec104-asdu-asdu" });
}

test "fuzz harness: fuzzAsdu, 400 seeds, reaches every outcome" {
    try fuzzAsduMark.reach(fuzzAsdu, "iec104-asdu-asdu", 400);
}

test "corpus: every ASDU seed reaches the decoder with the widths it was encoded under" {
    // ⭐ The measurement, executable rather than written in a comment, over the
    // SAME corpus the harness gets. Three numbers, because `nonempty` alone
    // cannot see either of the two ways this harness was blind:
    //   `widths`  — the `Params` word arrived as written. Without it the frames
    //               are read under 1/1/2 again and every one of them is a
    //               header-length refusal, which looks like a working corpus.
    //   `objects` — what an empty input cannot produce. `decoded` alone would
    //               not do: the iterator is where the element sizing is
    //               actually exercised, and a decode that yields nothing walks
    //               no element at all.
    var corpus: AsduCorpus = .{};
    const entries = try corpus.build();
    var nonempty: usize = 0;
    var widths: usize = 0;
    var decoded: usize = 0;
    var objects: usize = 0;
    for (entries, corpus.params[0..corpus.n]) |sd, want| {
        var smith: std.testing.Smith = .{ .in = sd };
        var buf: [253]u8 = undefined;
        const len: usize = smith.slice(&buf);
        if (len != 0) nonempty += 1;
        const p = paramsFromWord(smith.value(u64));
        if (std.meta.eql(p, want)) widths += 1;
        const a = decode(buf[0..len], p) catch continue;
        decoded += 1;
        var it = a.objects();
        while (it.next() catch continue) |_| objects += 1;
    }
    try testing.expectEqual(entries.len, nonempty);
    try testing.expectEqual(entries.len, widths);
    try testing.expectEqual(@as(usize, 7), decoded);
    // 127 (the SQ = 1 builder frame) + 1 + 1 + 1 + 2 + 2. The clock-sync frame
    // decodes and then raises `ImpossibleTime` on its first object, so it
    // contributes none — which is the iterator error path this corpus buys.
    try testing.expectEqual(@as(usize, 134), objects);
}

test "SQ=1 cannot synthesise an address past the configured ceiling" {
    // With SQ = 1 the addresses are SYNTHESISED (`base + i`), not read off the
    // wire, and nothing bounded them: a base at the ceiling produced addresses
    // this module's own encoder then refuses with `AddressOutOfRange`, on the
    // reply path of essentially every request type — so one legal 11-octet
    // ASDU took the whole connection down. A frame the decoder accepts must
    // be one the encoder can echo (W2 re-audit, `iec104` F3).
    var frame: [11]u8 = undefined;
    _ = try std.fmt.hexToBytes(&frame, "648206002f00ffffff1414");
    try testing.expectError(error.AddressOutOfRange, decode(&frame, default_params));

    // The largest base that still fits its two elements is accepted, so the
    // bound is pinned at the value and not near it.
    var ok_frame: [11]u8 = undefined;
    _ = try std.fmt.hexToBytes(&ok_frame, "648206002f00feffff1414");
    const a = try decode(&ok_frame, default_params);
    var it = a.objects();
    var last: u32 = 0;
    while (try it.next()) |obj| last = obj.ioa;
    try testing.expectEqual(default_params.maxIoa(), last);
}
