// SPDX-License-Identifier: MIT

//! A controlled-station (outstation / RTU) responder — the field end of an
//! IEC 60870-5-104 link, and therefore also a **fleet-simulation target**: a
//! whole substation of these can be stood up in one process to exercise a
//! master, with no hardware and no C stack.
//!
//! It is a pure ASDU-level responder: `handle` takes one received ASDU and
//! emits zero or more reply ASDUs through a `Sink`. Nothing here reads a
//! clock, opens a socket or allocates; the APCI framing and the k/w/t0..t3
//! flow control belong to `apci` and `state`, and the caller wires the three
//! together (see `root.zig`'s loopback test for exactly how).
//!
//! Implemented: general and group interrogation, counter interrogation, read,
//! clock synchronisation, test command, reset process, and the six command
//! types in both direct and **select-before-operate** mode, plus the three
//! error causes of transmission (unknown type id / common address /
//! information-object address / cause) that a real RTU produces.

const std = @import("std");
const apci = @import("apci.zig");
const asdu_mod = @import("asdu.zig");
const info = @import("info.zig");
const state = @import("state.zig");
const file = @import("file.zig");
const transport_mod = @import("transport.zig");

pub const Transport = transport_mod.Transport;
pub const TransportError = transport_mod.TransportError;

pub const SinkError = error{
    /// The caller's output buffer or send window cannot take another ASDU.
    SinkFull,
};

/// Where reply ASDUs go. One `send` per ASDU; the caller frames each into an
/// I-frame and writes it.
pub const Sink = struct {
    ctx: *anyopaque,
    sendFn: *const fn (ctx: *anyopaque, asdu_bytes: []const u8) SinkError!void,

    pub fn send(self: Sink, bytes: []const u8) SinkError!void {
        return self.sendFn(self.ctx, bytes);
    }
};

/// How a command point must be operated.
pub const CommandMode = enum {
    /// A single activation fires the output.
    direct,
    /// A `select` activation must be positively confirmed before the matching
    /// `execute` activation is accepted (§7.2.6.26's S/E bit).
    select_and_execute,
};

/// One point in the outstation's database.
pub const Point = struct {
    ioa: u32,
    type_id: asdu_mod.TypeId,
    /// The point's current value (monitoring points) or the last accepted
    /// command (control points).
    element: asdu_mod.Element,
    /// Time tag reported with the value, for the `*_TB_1`/`*_TA_1` types.
    time: asdu_mod.TimeTag = .none,
    /// Inventory group 1..16 this point also answers, or 0 for "station
    /// interrogation only".
    group: u8 = 0,
    command_mode: CommandMode = .direct,
    /// Set while a select is outstanding (select-before-operate).
    selected: bool = false,
};

/// Optional application hook: decide whether a command is accepted and act on
/// it. Returning false produces a negative activation confirmation.
pub const CommandHook = struct {
    ctx: *anyopaque,
    acceptFn: *const fn (ctx: *anyopaque, point: *Point, element: asdu_mod.Element) bool,
};

pub const Options = struct {
    /// This station's common address.
    common_address: u16,
    /// Per-system address widths.
    params: asdu_mod.Params = asdu_mod.default_params,
    /// Encode interrogation replies with SQ = 1 (one address, consecutive
    /// elements). lib60870-derived stacks do this even for a single object;
    /// SQ = 0 is equally legal and slightly larger.
    interrogation_sq: bool = true,
    /// Emit an `ACTIVATION TERMINATION` after a successfully executed
    /// command, as §7.2.3 prescribes for commands that take time.
    command_termination: bool = true,
    /// The files this station serves (type ids 120-127, `file.zig`): a
    /// controlling station lists, selects and reads them. Null: no file
    /// service, every file ASDU is answered with cause 44 as before.
    files: ?file.Source = null,
    /// Where a file a controlling station sends to this station goes. Null:
    /// no file is accepted (the sender gets the negative acknowledgement).
    file_sink: ?file.Sink = null,
    /// Target length of one section of a served file.
    file_section_len: u32 = 1920,
    /// The information object address the file service answers with.
    file_ioa: u32 = 0,
};

pub const Error = SinkError || asdu_mod.Error;

/// §7.2.4: which type ids the global (broadcast) common address is valid for.
/// Only station/counter interrogation, clock synchronisation and reset process.
/// Everything else — every control-direction command in particular — must be
/// ignored when addressed to the broadcast address.
///
/// ⚠ A live `lib60870-C` outstation is *looser* than this: it also answers a
/// test command (`C_TS_TA_1`, type 107) sent to the global address, echoing
/// 0xFFFF as it does so. That frame is frozen in `goldens.zig`
/// (`global_ca_test_command_reply`) and deliberately not imitated — §7.2.4
/// lists four type ids and 107 is not one of them, and a station that answers
/// broadcasts the standard does not define for it turns one master frame into a
/// reply from every station on the link.
fn broadcastable(type_id: asdu_mod.TypeId) bool {
    return switch (type_id) {
        .c_ic_na_1, .c_ci_na_1, .c_cs_na_1, .c_rp_na_1 => true,
        else => false,
    };
}

pub const Outstation = struct {
    opts: Options,
    points: []Point,
    hook: ?CommandHook = null,
    /// Scratch for one reply ASDU.
    scratch: [apci.max_asdu_len]u8 = undefined,
    /// The file service engines, present when `Options.files` / `file_sink` are.
    sender: ?file.Sender = null,
    receiver: ?file.Receiver = null,

    pub fn init(opts: Options, points: []Point) Error!Outstation {
        try opts.params.validate();
        // §7.2.4 reserves the all-ones common address for broadcast. A station
        // configured AS it silently disabled the entire broadcast guard —
        // `isBroadcast` ends in `and self.opts.common_address != bc`, which is
        // false for every frame — re-opening "stop broadcasting actuation" in
        // full: the exact octets the §7.2.4 regression test proves are dropped
        // operated the point. The behaviour was even pinned as intended by a
        // test whose fixture uses `C_IC_NA_1` only, so it could not see that
        // the command case went with it
        // (W2 re-audit, `iec104` F4).
        if (opts.common_address == opts.params.broadcastCa()) return error.AddressOutOfRange;
        if (opts.common_address > opts.params.maxCa()) return error.AddressOutOfRange;
        const fcfg = file.Config{
            .params = opts.params,
            .common_address = opts.common_address,
            .ioa = opts.file_ioa,
        };
        var o: Outstation = .{ .opts = opts, .points = points };
        if (opts.files) |src| {
            o.sender = file.Sender.init(fcfg, src);
            o.sender.?.section_len = opts.file_section_len;
        }
        if (opts.file_sink) |sk| o.receiver = file.Receiver.init(fcfg, sk);
        return o;
    }

    /// Drops file transfers in progress (the link went away). A receiving
    /// sink hears `end(false)`.
    pub fn abortFiles(self: *Outstation) void {
        if (self.sender) |*s| s.abort();
        if (self.receiver) |*r| r.abort();
    }

    /// How the last file transfer ended, once; null while none has.
    pub fn takeFileResult(self: *Outstation) ?file.Result {
        if (self.sender) |*s| if (s.result) |r| {
            s.result = null;
            return r;
        };
        if (self.receiver) |*r| if (r.result) |x| {
            r.result = null;
            return x;
        };
        return null;
    }

    fn onFile(self: *Outstation, a: asdu_mod.Asdu, request: []const u8, sink: Sink) Error!void {
        const t = a.header.type_id;
        // An acknowledgement belongs to the engine that is mid-transfer.
        const to_receiver = switch (t) {
            .f_fr_na_1, .f_sr_na_1, .f_ls_na_1, .f_sg_na_1 => true,
            .f_af_na_1 => if (self.receiver) |r| r.busy() else false,
            else => false,
        };
        if (to_receiver) {
            if (self.receiver) |*r| {
                try r.onAsdu(a);
                while (try r.next(&self.scratch)) |b| try sink.send(b);
                return;
            }
        } else if (t == .f_sc_na_1 or t == .f_af_na_1 or t == .f_sc_nb_1) {
            if (self.sender) |*s| {
                try s.onAsdu(a);
                while (try s.next(&self.scratch)) |b| try sink.send(b);
                return;
            }
        }
        try self.echoRaw(request, a.header, .unknown_type_id, true, sink);
    }

    /// Looks up a point by address (and, when `type_id` is given, by type).
    pub fn find(self: *Outstation, ioa: u32, type_id: ?asdu_mod.TypeId) ?*Point {
        for (self.points) |*p| {
            if (p.ioa != ioa) continue;
            if (type_id) |t| if (p.type_id != t) continue;
            return p;
        }
        return null;
    }

    /// Handles one received ASDU, emitting every reply through `sink`.
    ///
    /// Malformed input never panics: a body that disagrees with the object
    /// count, an unmodelled type id or an impossible time tag all resolve to a
    /// typed error or to the standard's own "unknown …" reply.
    pub fn handle(self: *Outstation, request: []const u8, sink: Sink) Error!void {
        const header = try asdu_mod.decodeHeader(request, self.opts.params);

        // §7.2.4: the global (broadcast) common address is defined only for the
        // interrogation / clock-sync / reset-process system commands. Any other
        // type id addressed to it — above all a control-direction command — must
        // never be acted on: a broadcast C_SC_NA_1 that operated the point would
        // fire that output on *every* station on the link, unauthenticated. Such
        // a frame is dropped silently (no actuation, and no reply storm from the
        // whole link answering one broadcast).
        //
        // This test comes *before* the unknown-type-id branch below on purpose:
        // an unmodelled type id is by definition not one of the four the global
        // address is defined for, so answering it with cause 44 would have every
        // station on the link reply to one frame. `broadcastable` only ever
        // admits known type ids, so nothing modelled is lost by the order.
        const is_broadcast = self.isBroadcast(header.common_address);
        if (is_broadcast and !broadcastable(header.type_id)) return;

        // Unknown type identification (§7.2.3 cause 44).
        if (asdu_mod.shapeOf(header.type_id) == null) {
            try self.echoRaw(request, header, .unknown_type_id, true, sink);
            return;
        }

        // Wrong station. Broadcast is accepted by every station.
        if (header.common_address != self.opts.common_address and !is_broadcast) {
            // Matches what a real RTU does: a negative activation
            // confirmation first, then a separate ASDU carrying cause 46.
            try self.echoRaw(request, header, .activation_con, true, sink);
            try self.echoRaw(request, header, .unknown_common_address, false, sink);
            return;
        }

        const a = try asdu_mod.decode(request, self.opts.params);
        switch (header.type_id) {
            .c_ic_na_1 => try self.onInterrogation(a, sink),
            .c_ci_na_1 => try self.onCounterInterrogation(a, sink),
            .c_cs_na_1, .c_ts_na_1, .c_ts_ta_1, .c_rp_na_1 => {
                if (header.cause.cot != .activation) {
                    try self.echoDecoded(a, .unknown_cause, true, sink);
                    return;
                }
                // echoDecoded, not echoRaw: it walks the objects, so an
                // impossible CP56Time2a in a clock-sync command is caught
                // here rather than mirrored back to the master.
                try self.echoDecoded(a, .activation_con, false, sink);
            },
            .c_rd_na_1 => try self.onRead(a, request, sink),
            .f_fr_na_1, .f_sr_na_1, .f_sc_na_1, .f_ls_na_1, .f_af_na_1, .f_sg_na_1, .f_sc_nb_1 => try self.onFile(a, request, sink),
            else => {
                if (header.type_id.isCommand()) {
                    try self.onCommand(a, request, sink);
                } else {
                    // A monitor-direction type has no business arriving here.
                    try self.echoRaw(request, header, .unknown_type_id, true, sink);
                }
            },
        }
    }

    /// Builds a spontaneous report of one point (cause 3).
    pub fn reportSpontaneous(self: *Outstation, ioa: u32, sink: Sink) Error!void {
        const p = self.find(ioa, null) orelse return;
        try self.emitPoint(p, .spontaneous, sink);
    }

    // ── request handlers ────────────────────────────────────────────────────

    fn onInterrogation(self: *Outstation, a: asdu_mod.Asdu, sink: Sink) Error!void {
        if (a.header.cause.cot != .activation and a.header.cause.cot != .deactivation) {
            try self.echoDecoded(a, .unknown_cause, true, sink);
            return;
        }
        var it = a.objects();
        const o = (try it.next()) orelse return;
        const qoi = o.element.qoi;
        // §7.2.3 pairs each activation cause with its own confirmation cause:
        // a deactivation (cause 8, which this function never actually
        // performs — it only confirms and returns, below) must be answered
        // with deactivation_con (cause 9), not activation_con.
        const con_cause: asdu_mod.Cot = if (a.header.cause.cot == .deactivation)
            .deactivation_con
        else
            .activation_con;
        try self.echoDecoded(a, con_cause, false, sink);
        if (a.header.cause.cot == .deactivation) return;

        const qoi_value = @backingInt(qoi);
        const group: u8 = if (qoi_value >= 21 and qoi_value <= 36) qoi_value - 20 else 0;
        // `group` is already constrained to 1..16 by the range test above, so
        // the `orelse` never fires; it is spelled as a fallback rather than
        // `.?` so a future edit to that range degrades to the station cause
        // instead of trapping.
        const cause: asdu_mod.Cot = if (group == 0)
            .interrogated_by_station
        else
            asdu_mod.Cot.interrogatedByGroup(group) orelse .interrogated_by_station;

        for (self.points) |*p| {
            if (!p.type_id.isMonitoring()) continue;
            // Counters answer a counter interrogation, not this one.
            if (p.type_id == .m_it_na_1 or p.type_id == .m_it_ta_1 or p.type_id == .m_it_tb_1) continue;
            if (group != 0 and p.group != group) continue;
            try self.emitPoint(p, cause, sink);
        }
        try self.echoDecoded(a, .activation_termination, false, sink);
    }

    fn onCounterInterrogation(self: *Outstation, a: asdu_mod.Asdu, sink: Sink) Error!void {
        if (a.header.cause.cot != .activation) {
            try self.echoDecoded(a, .unknown_cause, true, sink);
            return;
        }
        try self.echoDecoded(a, .activation_con, false, sink);
        for (self.points) |*p| {
            switch (p.type_id) {
                .m_it_na_1, .m_it_ta_1, .m_it_tb_1 => try self.emitPoint(p, .requested_by_general_counter, sink),
                else => {},
            }
        }
        try self.echoDecoded(a, .activation_termination, false, sink);
    }

    fn onRead(self: *Outstation, a: asdu_mod.Asdu, request: []const u8, sink: Sink) Error!void {
        if (a.header.cause.cot != .request) {
            try self.echoRaw(request, a.header, .unknown_cause, true, sink);
            return;
        }
        var it = a.objects();
        const o = (try it.next()) orelse return;
        const p = self.find(o.ioa, null) orelse {
            try self.echoDecoded(a, .activation_con, true, sink);
            try self.echoDecoded(a, .unknown_ioa, false, sink);
            return;
        };
        try self.echoDecoded(a, .activation_con, false, sink);
        try self.emitPointWithLayout(p, .request, false, sink);
    }

    fn onCommand(self: *Outstation, a: asdu_mod.Asdu, request: []const u8, sink: Sink) Error!void {
        if (a.header.cause.cot != .activation and a.header.cause.cot != .deactivation) {
            try self.echoRaw(request, a.header, .unknown_cause, true, sink);
            return;
        }
        var it = a.objects();
        const o = (try it.next()) orelse return;

        const p = self.find(o.ioa, a.header.type_id) orelse {
            // Same cause-pairing rule as onInterrogation above: an unknown
            // IOA is still negatively confirmed, but a deactivation naming
            // it must get deactivation_con (cause 9), not activation_con.
            const con_cause: asdu_mod.Cot = if (a.header.cause.cot == .deactivation)
                .deactivation_con
            else
                .activation_con;
            try self.echoDecoded(a, con_cause, true, sink);
            try self.echoDecoded(a, .unknown_ioa, false, sink);
            return;
        };

        // A deactivation (cause 8) asks for a *pending* command to be
        // cancelled. It must never operate the output — a "cancel" that fires
        // the breaker is the worst direction a control system can fail in — so
        // it short-circuits ahead of the select/execute machine below.
        //
        // §7.2.3: the answer is a deactivation confirmation (cause 9), with
        // the P/N bit set when there was nothing to cancel. Here "pending"
        // means exactly one thing: an outstanding select. A direct-mode point
        // never holds one, so it always negative-confirms.
        if (a.header.cause.cot == .deactivation) {
            const had_pending = p.selected;
            p.selected = false;
            try self.echoDecoded(a, .deactivation_con, !had_pending, sink);
            return;
        }

        const se = o.element.selectExecute() orelse info.SelectExecute.execute;
        if (p.command_mode == .select_and_execute) {
            if (se == .select) {
                p.selected = true;
                try self.echoDecoded(a, .activation_con, false, sink);
                return;
            }
            if (!p.selected) {
                // An execute with no prior select is refused (§7.2.6.26).
                try self.echoDecoded(a, .activation_con, true, sink);
                return;
            }
            p.selected = false;
        } else if (se == .select) {
            // A direct-mode point cannot be selected.
            try self.echoDecoded(a, .activation_con, true, sink);
            return;
        }

        const accepted = if (self.hook) |h| h.acceptFn(h.ctx, p, o.element) else true;
        if (!accepted) {
            try self.echoDecoded(a, .activation_con, true, sink);
            return;
        }
        // ⚠ ORDER. The confirmation is built and reserved BEFORE the output
        // fires. It used to be the other way round: `p.element = o.element`
        // committed the actuation and `echoDecoded` could then fail on a full
        // reply sink — so the breaker had moved, the master was told nothing,
        // and the error tore the connection down, so it was never told later
        // either. The HMI keeps showing the pre-command state while the field
        // device has moved, which is the SCADA-specific hazard
        // (W2 re-audit, `iec104` F2).
        try self.echoDecoded(a, .activation_con, false, sink);
        p.element = o.element;
        p.time = o.time;
        if (self.opts.command_termination) {
            // A termination that will not fit is not worth undoing the
            // actuation for — the confirmation the master waits on is already
            // out — but it must not fail the connection either.
            self.echoDecoded(a, .activation_termination, false, sink) catch {};
        }
    }

    // ── reply builders ──────────────────────────────────────────────────────

    /// True when `received` is the global (broadcast) common address *and* this
    /// station has one of its own to answer with. A station configured with the
    /// all-ones address itself has nothing else to say, so it keeps echoing.
    fn isBroadcast(self: *const Outstation, received: u16) bool {
        const bc = self.opts.params.broadcastCa();
        return received == bc and self.opts.common_address != bc;
    }

    /// The common address every reply must carry, given the one that arrived.
    ///
    /// §7.2.4: "ASDUs with a broadcast address in control direction have to be
    /// answered in monitor direction by the address that is the specific
    /// defined common address (station address)." A station answering a global
    /// request identifies *itself*; echoing 0xFFFF back would put two station
    /// identities in one exchange, because the data ASDUs that follow the
    /// confirmation always carry this station's own address.
    ///
    /// Every other case — including the cause-46 "unknown common address"
    /// reply, which must name the address that was not recognised — echoes what
    /// arrived. Verified against a real `lib60870-C` outstation, whose answers
    /// to both cases are frozen in `goldens.zig` (`global_ca_table`).
    fn replyCa(self: *const Outstation, received: u16) u16 {
        return if (self.isBroadcast(received)) self.opts.common_address else received;
    }

    fn emitPoint(self: *Outstation, p: *const Point, cause: asdu_mod.Cot, sink: Sink) Error!void {
        // The type/cause table (IEC 60870-5-101 / -104) allows the protection
        // equipment events only with cause 3: an interrogation (causes
        // 20..41, station, group and counter) never reports them.
        const c = @backingInt(cause);
        if (p.type_id.isSpontaneousOnly() and c >= 20 and c <= 41) return;
        try self.emitPointWithLayout(p, cause, self.opts.interrogation_sq, sink);
    }

    fn emitPointWithLayout(self: *Outstation, p: *const Point, cause: asdu_mod.Cot, sq: bool, sink: Sink) Error!void {
        var b = try asdu_mod.Builder.init(
            &self.scratch,
            self.opts.params,
            p.type_id,
            .{ .cot = cause },
            self.opts.common_address,
            sq,
        );
        try b.add(p.ioa, p.element, p.time);
        try sink.send(try b.finish());
    }

    /// Re-emits a *decoded* ASDU with a different cause of transmission —
    /// the shape of every confirmation, termination and error reply.
    fn echoDecoded(
        self: *Outstation,
        a: asdu_mod.Asdu,
        cause: asdu_mod.Cot,
        negative: bool,
        sink: Sink,
    ) Error!void {
        var b = try asdu_mod.Builder.init(
            &self.scratch,
            self.opts.params,
            a.header.type_id,
            .{
                .cot = cause,
                .negative = negative,
                .is_test = a.header.cause.is_test,
                .originator = a.header.cause.originator,
            },
            self.replyCa(a.header.common_address),
            a.header.vsq.sq,
        );
        var it = a.objects();
        while (try it.next()) |o| try b.add(o.ioa, o.element, o.time);
        try sink.send(try b.finish());
    }

    /// Re-emits a *raw* ASDU with a different cause of transmission, without
    /// decoding its objects — needed when the type id has no known element
    /// layout, which is exactly the case cause 44 exists for.
    fn echoRaw(
        self: *Outstation,
        request: []const u8,
        header: asdu_mod.Header,
        cause: asdu_mod.Cot,
        negative: bool,
        sink: Sink,
    ) Error!void {
        const hdr_len = self.opts.params.headerLen();
        if (request.len < hdr_len) return error.ShortAsdu;
        const body = request[hdr_len..];
        if (hdr_len + body.len > self.scratch.len) return error.BufferTooSmall;
        const hdr = try asdu_mod.encodeHeader(.{
            .type_id = header.type_id,
            .vsq = header.vsq,
            .cause = .{
                .cot = cause,
                .negative = negative,
                .is_test = header.cause.is_test,
                .originator = header.cause.originator,
            },
            .common_address = self.replyCa(header.common_address),
        }, self.opts.params, &self.scratch);
        @memcpy(self.scratch[hdr.len..][0..body.len], body);
        try sink.send(self.scratch[0 .. hdr.len + body.len]);
    }
};

// ── a complete controlled-station peer ──────────────────────────────────────

/// A controlled station that owns everything below the point database: the
/// APCI framing, the k/w/t0..t3 state machine and the reply queue. Point it at
/// a `Transport` and drive it with `poll`; a fleet simulator stands up one of
/// these per simulated RTU.
///
/// Replies are queued rather than written straight out, because one
/// interrogation can produce far more ASDUs than the send window `k` allows —
/// the queue drains as the master acknowledges.
pub const Server = struct {
    outstation: Outstation,
    conn: state.Connection,
    transport: Transport,
    framer: apci.Framer,
    /// Queue of reply ASDUs waiting for a free send-window slot.
    queue: []u8,
    queue_used: usize = 0,
    queue_read: usize = 0,
    tx: [apci.max_apdu_len]u8 = undefined,
    rx_chunk: [apci.max_apdu_len]u8 = undefined,

    pub const Event = union(enum) {
        none,
        /// The master started data transfer.
        started,
        /// The master stopped data transfer.
        stopped,
        /// An ASDU was received and answered; its header is reported so an
        /// application can log or react.
        request: asdu_mod.Header,
        /// A protocol timeout fired; the caller must close the connection.
        closed: state.CloseReason,
    };

    pub const ServerError = Error || state.Error || TransportError ||
        apci.FramerError || apci.EncodeError;

    /// `frame_buf` holds at least one APDU; `queue_buf` holds the pending
    /// reply ASDUs (a general interrogation of N points needs roughly
    /// N * element size, plus two octets of length prefix per ASDU).
    pub fn init(
        opts: Options,
        points: []Point,
        transport: Transport,
        frame_buf: []u8,
        queue_buf: []u8,
        config: state.Config,
    ) ServerError!Server {
        return .{
            .outstation = try Outstation.init(opts, points),
            .conn = try state.Connection.init(config, .controlled),
            .transport = transport,
            .framer = apci.Framer.init(frame_buf),
            .queue = queue_buf,
        };
    }

    /// The TCP connection is up.
    pub fn onConnected(self: *Server, now: u64) void {
        self.conn.onTcpConnected(now);
    }

    pub fn onDisconnected(self: *Server) void {
        self.conn.onTcpClosed();
        self.framer.len = 0;
        self.framer.pos = 0;
        self.queue_used = 0;
        self.queue_read = 0;
        self.outstation.abortFiles();
    }

    pub fn isStarted(self: *const Server) bool {
        return self.conn.isStarted();
    }

    /// Stop data transfer on this connection without a frame: another connection
    /// of its redundancy group took the activation over (`redundancy.Arbiter`).
    /// What is queued stays queued and is sent if this connection starts again.
    pub fn deactivate(self: *Server) void {
        self.conn.deactivate();
    }

    pub fn nextDeadline(self: *const Server) ?u64 {
        return self.conn.nextDeadline();
    }

    /// Queues a spontaneous report of one point.
    pub fn reportSpontaneous(self: *Server, ioa: u32, now: u64) ServerError!void {
        _ = now;
        var q = QueueSink{ .server = self };
        try self.outstation.reportSpontaneous(ioa, q.sink());
    }

    /// One step: timer-driven output, then queued replies, then at most one
    /// received frame.
    pub fn poll(self: *Server, now: u64) ServerError!Event {
        while (true) {
            switch (self.conn.tick(now)) {
                .none => break,
                .close => |r| return .{ .closed = r },
                .send_s_frame => |nr| try self.transport.write(&apci.encodeS(nr)),
                .send_u => |f| try self.transport.write(&apci.encodeU(f)),
            }
        }
        try self.drain(now);

        if (try self.framer.next()) |apdu| return try self.dispatch(apdu, now);
        // Cap the read at what the framer can still take. `Transport` is a
        // generic byte stream, so a partial frame plus a full chunk exceeds a
        // `frame_buf` sized at the documented minimum (`max_apdu_len`) and
        // `feed` returns `BufferTooSmall` — whose own doc comment says that
        // "can only happen if the caller supplied a smaller one". `TcpTransport`
        // happens to deliver exactly one whole APDU per read and so hides it;
        // `LoopTransport` and any caller-supplied adapter do not
        // (W2 re-audit, `iec104` F5).
        const room = self.framer.capacity() - self.framer.pending();
        if (room < apci.min_length) return error.ReadFailed;
        const n = try self.transport.read(self.rx_chunk[0..@min(self.rx_chunk.len, room)]);
        if (n == 0) return .none;
        try self.framer.feed(self.rx_chunk[0..n]);
        if (try self.framer.next()) |apdu| return try self.dispatch(apdu, now);
        return .none;
    }

    /// Sends as many queued reply ASDUs as the send window allows.
    fn drain(self: *Server, now: u64) ServerError!void {
        while (self.queue_read < self.queue_used) {
            if (!self.conn.isStarted() or self.conn.sendWindowFull()) return;
            const len = @as(usize, self.queue[self.queue_read]) |
                (@as(usize, self.queue[self.queue_read + 1]) << 8);
            const body = self.queue[self.queue_read + 2 ..][0..len];
            const control = try self.conn.prepareI(now);
            const frame = try apci.encode(control, body, &self.tx);
            try self.transport.write(frame);
            self.queue_read += 2 + len;
        }
        self.queue_read = 0;
        self.queue_used = 0;
    }

    fn dispatch(self: *Server, apdu: apci.Apdu, now: u64) ServerError!Event {
        const event = try self.conn.onFrame(apdu, now);
        switch (event) {
            .none, .test_requested, .test_confirmed => return .none,
            .started => return .started,
            .stopped => return .stopped,
            .asdu => |body| {
                const header = try asdu_mod.decodeHeader(body, self.outstation.opts.params);
                var q = QueueSink{ .server = self };
                try self.outstation.handle(body, q.sink());
                try self.drain(now);
                return .{ .request = header };
            },
        }
    }

    const QueueSink = struct {
        server: *Server,

        fn sink(self: *QueueSink) Sink {
            return .{ .ctx = self, .sendFn = sendFn };
        }

        fn sendFn(ctx: *anyopaque, bytes: []const u8) SinkError!void {
            const self: *QueueSink = @ptrCast(@alignCast(ctx));
            const s = self.server;
            // Compact first: `drain` only resets the cursors when it runs to
            // the END, so a partial drain (the send window filled) left
            // `queue_read` mid-buffer and every already-sent octet was dead
            // space for the rest of the episode. The queue's effective
            // capacity was therefore "bytes queued since the last COMPLETE
            // drain", which no caller can size for — and `Server.init`'s
            // sizing guidance ("roughly N * element size") is wrong by an
            // unbounded factor for a master that pipelines interrogations,
            // which it is entitled to do. The outcome was `error.SinkFull`
            // out of `poll`, i.e. a dropped connection rather than
            // backpressure (W2 re-audit, `iec104` F6).
            if (s.queue_used + 2 + bytes.len > s.queue.len and s.queue_read > 0) {
                const live = s.queue_used - s.queue_read;
                std.mem.copyForwards(u8, s.queue[0..live], s.queue[s.queue_read..s.queue_used]);
                s.queue_used = live;
                s.queue_read = 0;
            }
            if (s.queue_used + 2 + bytes.len > s.queue.len) return error.SinkFull;
            s.queue[s.queue_used] = @truncate(bytes.len);
            s.queue[s.queue_used + 1] = @truncate(bytes.len >> 8);
            @memcpy(s.queue[s.queue_used + 2 ..][0..bytes.len], bytes);
            s.queue_used += 2 + bytes.len;
        }
    };
};

// ── tests ───────────────────────────────────────────────────────────────────

const testing = std.testing;

/// `testkit.fuzz.seedHex`, aliased so the corpus below reads as the ASDUs it
/// is. A corpus entry is not the frame: `Smith.slice` reads a little-endian
/// u32 length first (see `testkit/src/fuzz.zig`).
const seed = @import("testkit").fuzz.seedHex;
const fz = @import("fuzz_test.zig");

/// Collects reply ASDUs so a test can inspect them.
pub const CollectSink = struct {
    buf: [8192]u8 = undefined,
    used: usize = 0,
    starts: [64]usize = undefined,
    ends: [64]usize = undefined,
    count: usize = 0,

    pub fn sink(self: *CollectSink) Sink {
        return .{ .ctx = self, .sendFn = sendFn };
    }

    pub fn get(self: *const CollectSink, i: usize) []const u8 {
        return self.buf[self.starts[i]..self.ends[i]];
    }

    pub fn reset(self: *CollectSink) void {
        self.used = 0;
        self.count = 0;
    }

    fn sendFn(ctx: *anyopaque, bytes: []const u8) SinkError!void {
        const self: *CollectSink = @ptrCast(@alignCast(ctx));
        if (self.count == self.starts.len or self.used + bytes.len > self.buf.len) return error.SinkFull;
        @memcpy(self.buf[self.used..][0..bytes.len], bytes);
        self.starts[self.count] = self.used;
        self.ends[self.count] = self.used + bytes.len;
        self.used += bytes.len;
        self.count += 1;
    }
};

const testkit = @import("testkit");
const hex = testkit.hex.literal;

fn demoPoints() [4]Point {
    return .{
        .{ .ioa = 101, .type_id = .m_sp_na_1, .element = .{ .siq = .{ .on = true } } },
        .{ .ioa = 105, .type_id = .m_me_na_1, .element = .{ .normalized = .{ .value = .{ .raw = 16384 }, .quality = .{} } } },
        .{ .ioa = 108, .type_id = .m_it_na_1, .element = .{ .counter = .{ .counter = 0 } } },
        .{ .ioa = 301, .type_id = .c_sc_na_1, .element = .{ .sco = .{} }, .command_mode = .select_and_execute },
    };
}

test "outstation: general interrogation answers con, data, termination" {
    var points = demoPoints();
    var o = try Outstation.init(.{ .common_address = 47 }, &points);
    var s = CollectSink{};
    // The master's own C_IC_NA_1 activation, taken from the capture.
    try o.handle(&hex("640106002f0000000014"), s.sink());
    try testing.expectEqual(@as(usize, 4), s.count);
    // 1. activation confirmation — byte-identical to the recorded RTU reply.
    try testing.expectEqualSlices(u8, &hex("640107002f0000000014"), s.get(0));
    // 2/3. the two non-counter monitoring points.
    try testing.expectEqualSlices(u8, &hex("018114002f0065000001"), s.get(1));
    try testing.expectEqualSlices(u8, &hex("098114002f00690000004000"), s.get(2));
    // 4. activation termination.
    try testing.expectEqualSlices(u8, &hex("64010a002f0000000014"), s.get(3));
}

test "outstation: counter interrogation answers with the counters only" {
    var points = demoPoints();
    var o = try Outstation.init(.{ .common_address = 47 }, &points);
    var s = CollectSink{};
    try o.handle(&hex("650106002f0000000005"), s.sink());
    try testing.expectEqual(@as(usize, 3), s.count);
    try testing.expectEqualSlices(u8, &hex("650107002f0000000005"), s.get(0));
    try testing.expectEqualSlices(u8, &hex("0f8125002f006c00000000000000"), s.get(1));
    try testing.expectEqualSlices(u8, &hex("65010a002f0000000005"), s.get(2));
}

test "outstation: group interrogation answers only that group" {
    var points = [_]Point{
        .{ .ioa = 1, .type_id = .m_sp_na_1, .element = .{ .siq = .{ .on = true } }, .group = 1 },
        .{ .ioa = 2, .type_id = .m_sp_na_1, .element = .{ .siq = .{} }, .group = 2 },
    };
    var o = try Outstation.init(.{ .common_address = 47 }, &points);
    var s = CollectSink{};
    // QOI 21 = inventory group 1.
    try o.handle(&hex("640106002f0000000015"), s.sink());
    try testing.expectEqual(@as(usize, 3), s.count); // con + one point + term
    const a = try asdu_mod.decode(s.get(1), asdu_mod.default_params);
    try testing.expectEqual(asdu_mod.Cot.interrogated_by_group_1, a.header.cause.cot);
    var it = a.objects();
    try testing.expectEqual(@as(u32, 1), (try it.next()).?.ioa);
}

test "outstation: select-before-operate needs the select first" {
    var points = demoPoints();
    var o = try Outstation.init(.{ .common_address = 47 }, &points);
    var s = CollectSink{};

    // An execute with no prior select is refused.
    try o.handle(&hex("2d0106002f002d010001"), s.sink());
    try testing.expectEqual(@as(usize, 1), s.count);
    var a = try asdu_mod.decode(s.get(0), asdu_mod.default_params);
    try testing.expectEqual(asdu_mod.Cot.activation_con, a.header.cause.cot);
    try testing.expect(a.header.cause.negative);

    // Select: positively confirmed, echoing the S/E bit.
    s.reset();
    try o.handle(&hex("2d0106002f002d010081"), s.sink());
    try testing.expectEqual(@as(usize, 1), s.count);
    try testing.expectEqualSlices(u8, &hex("2d0107002f002d010081"), s.get(0));
    try testing.expect(o.find(301, .c_sc_na_1).?.selected);

    // Execute: confirmed and terminated, and the selection is consumed.
    s.reset();
    try o.handle(&hex("2d0106002f002d010001"), s.sink());
    try testing.expectEqual(@as(usize, 2), s.count);
    try testing.expectEqualSlices(u8, &hex("2d0107002f002d010001"), s.get(0));
    try testing.expectEqualSlices(u8, &hex("2d010a002f002d010001"), s.get(1));
    try testing.expect(!o.find(301, .c_sc_na_1).?.selected);
    try testing.expect(o.find(301, .c_sc_na_1).?.element.sco.on);

    // A second execute now needs a fresh select.
    s.reset();
    try o.handle(&hex("2d0106002f002d010001"), s.sink());
    a = try asdu_mod.decode(s.get(0), asdu_mod.default_params);
    try testing.expect(a.header.cause.negative);
}

test "outstation: a deactivation with nothing pending is negatively confirmed" {
    var points = demoPoints();
    var o = try Outstation.init(.{ .common_address = 47 }, &points);
    var s = CollectSink{};

    // C_SC_NA_1, cause 8 (deactivation), S/E = execute, SCO on. There is no
    // select outstanding, so there is nothing to cancel.
    // Effect first, status second: the value must be the assertion that trips.
    try o.handle(&hex("2d0108002f002d010001"), s.sink());
    try testing.expect(!points[3].element.sco.on);
    try testing.expect(!points[3].selected);
    // Cause 9 with the P/N bit.
    try testing.expectEqual(@as(usize, 1), s.count);
    try testing.expectEqualSlices(u8, &hex("2d0149002f002d010001"), s.get(0));

    // The same with the S/E bit set. A deactivation must not *arm* the point
    // either — cause 8 is never a select.
    s.reset();
    try o.handle(&hex("2d0108002f002d010081"), s.sink());
    try testing.expect(!points[3].selected);
    try testing.expect(!points[3].element.sco.on);
    try testing.expectEqual(@as(usize, 1), s.count);
    try testing.expectEqualSlices(u8, &hex("2d0149002f002d010081"), s.get(0));

    // A direct-mode point never holds a selection, so it answers the same way
    // and, again, does not operate.
    var direct = [_]Point{
        .{ .ioa = 302, .type_id = .c_dc_na_1, .element = .{ .dco = .{} }, .command_mode = .direct },
    };
    var od = try Outstation.init(.{ .common_address = 47 }, &direct);
    s.reset();
    try od.handle(&hex("2e0108002f002e010002"), s.sink());
    try testing.expectEqual(info.DoublePoint.off, direct[0].element.dco.state);
    try testing.expectEqual(@as(usize, 1), s.count);
    try testing.expectEqualSlices(u8, &hex("2e0149002f002e010002"), s.get(0));
}

test "outstation: a deactivation cancels the select instead of executing it" {
    var points = demoPoints();
    var o = try Outstation.init(.{ .common_address = 47 }, &points);
    var s = CollectSink{};

    // Select the point.
    try o.handle(&hex("2d0106002f002d010081"), s.sink());
    try testing.expectEqualSlices(u8, &hex("2d0107002f002d010081"), s.get(0));
    try testing.expect(points[3].selected);

    // Cancel it, with the S/E bit clear — the form that used to fall straight
    // through into the execute branch and operate the output. The value is
    // asserted before the reply bytes on purpose: the regression this test
    // exists for must show up as a *value* failure, not merely a wrong COT.
    s.reset();
    try o.handle(&hex("2d0108002f002d010001"), s.sink());
    try testing.expect(!points[3].element.sco.on);
    try testing.expect(!points[3].selected);
    // Cause 9, no P/N — there really was something to cancel — and no
    // activation termination, because nothing was activated.
    try testing.expectEqual(@as(usize, 1), s.count);
    try testing.expectEqualSlices(u8, &hex("2d0109002f002d010001"), s.get(0));

    // The execute that follows the cancelled select is now refused, and — the
    // assertion the whole bug turns on — the point value is still untouched.
    s.reset();
    try o.handle(&hex("2d0106002f002d010001"), s.sink());
    try testing.expect(!points[3].element.sco.on);
    try testing.expectEqual(@as(usize, 1), s.count);
    try testing.expectEqualSlices(u8, &hex("2d0147002f002d010001"), s.get(0));

    // The same cancel sent with the S/E bit still set (a master mirroring its
    // own select) must also clear the selection rather than re-arm the point.
    s.reset();
    try o.handle(&hex("2d0106002f002d010081"), s.sink());
    try testing.expect(points[3].selected);
    s.reset();
    try o.handle(&hex("2d0108002f002d010081"), s.sink());
    try testing.expect(!points[3].selected);
    try testing.expect(!points[3].element.sco.on);
    try testing.expectEqualSlices(u8, &hex("2d0109002f002d010081"), s.get(0));
    s.reset();
    try o.handle(&hex("2d0106002f002d010001"), s.sink());
    try testing.expect(!points[3].element.sco.on);
    try testing.expectEqualSlices(u8, &hex("2d0147002f002d010001"), s.get(0));

    // A fresh select/execute pair still works, so cancelling did not wedge the
    // point: the activation path survives end to end.
    s.reset();
    try o.handle(&hex("2d0106002f002d010081"), s.sink());
    try o.handle(&hex("2d0106002f002d010001"), s.sink());
    try testing.expectEqual(@as(usize, 3), s.count);
    try testing.expectEqualSlices(u8, &hex("2d0107002f002d010081"), s.get(0));
    try testing.expectEqualSlices(u8, &hex("2d0107002f002d010001"), s.get(1));
    try testing.expectEqualSlices(u8, &hex("2d010a002f002d010001"), s.get(2));
    try testing.expect(points[3].element.sco.on);
    try testing.expect(!points[3].selected);
}

test "outstation: an interrogation deactivation is confirmed with cause 9, not 7" {
    var points = demoPoints();
    var o = try Outstation.init(.{ .common_address = 47 }, &points);
    var s = CollectSink{};

    // The same C_IC_NA_1 station interrogation as the general-interrogation
    // test, but with cause 8 (deactivation) instead of 6. onInterrogation
    // already refuses to perform the scan for this cause — this only checks
    // that the confirmation names the cause it actually is.
    try o.handle(&hex("640108002f0000000014"), s.sink());
    try testing.expectEqual(@as(usize, 1), s.count);
    try testing.expectEqualSlices(u8, &hex("640109002f0000000014"), s.get(0));
}

test "outstation: a command deactivation naming an unknown IOA gets cause 9" {
    var points = demoPoints();
    var o = try Outstation.init(.{ .common_address = 47 }, &points);
    var s = CollectSink{};

    // C_SC_NA_1, cause 8 (deactivation), IOA 999 — the same unknown address
    // as the "three error causes" test, but as a deactivation. The negative
    // confirmation must still name cause 9 (deactivation_con), not 7
    // (activation_con); the trailing cause-47 (unknown_ioa) ASDU is
    // unaffected by which activation-class cause triggered it.
    try o.handle(&hex("2d0108002f00e7030001"), s.sink());
    try testing.expectEqual(@as(usize, 2), s.count);
    try testing.expectEqualSlices(u8, &hex("2d0149002f00e7030001"), s.get(0));
    try testing.expectEqualSlices(u8, &hex("2d012f002f00e7030001"), s.get(1));
}

test "outstation: a direct-mode point refuses a select" {
    var points = [_]Point{
        .{ .ioa = 302, .type_id = .c_dc_na_1, .element = .{ .dco = .{} }, .command_mode = .direct },
    };
    var o = try Outstation.init(.{ .common_address = 47 }, &points);
    var s = CollectSink{};
    try o.handle(&hex("2e0106002f002e010082"), s.sink()); // DCO with S/E set
    const a = try asdu_mod.decode(s.get(0), asdu_mod.default_params);
    try testing.expect(a.header.cause.negative);

    s.reset();
    try o.handle(&hex("2e0106002f002e010002"), s.sink()); // direct execute
    try testing.expectEqual(@as(usize, 2), s.count);
    try testing.expectEqual(info.DoublePoint.on, o.find(302, .c_dc_na_1).?.element.dco.state);
}

test "outstation: the command hook can veto a command" {
    const Veto = struct {
        fn accept(_: *anyopaque, _: *Point, _: asdu_mod.Element) bool {
            return false;
        }
    };
    var points = [_]Point{
        .{ .ioa = 302, .type_id = .c_dc_na_1, .element = .{ .dco = .{} } },
    };
    var o = try Outstation.init(.{ .common_address = 47 }, &points);
    var dummy: u8 = 0;
    o.hook = .{ .ctx = &dummy, .acceptFn = Veto.accept };
    var s = CollectSink{};
    try o.handle(&hex("2e0106002f002e010002"), s.sink());
    try testing.expectEqual(@as(usize, 1), s.count);
    const a = try asdu_mod.decode(s.get(0), asdu_mod.default_params);
    try testing.expect(a.header.cause.negative);
    // The point was not modified.
    try testing.expectEqual(info.DoublePoint.off, points[0].element.dco.state); // the default, untouched
}

test "outstation: the three error causes match the recorded RTU byte for byte" {
    var points = demoPoints();
    var o = try Outstation.init(.{ .common_address = 47 }, &points);
    var s = CollectSink{};

    // Unknown common address 99: negative act-con, then cause 46.
    try o.handle(&hex("64010600630000000014"), s.sink());
    try testing.expectEqual(@as(usize, 2), s.count);
    try testing.expectEqualSlices(u8, &hex("64014700630000000014"), s.get(0));
    try testing.expectEqualSlices(u8, &hex("64012e00630000000014"), s.get(1));

    // Unknown information-object address 999: negative act-con, then 47.
    s.reset();
    try o.handle(&hex("2d0106002f00e7030001"), s.sink());
    try testing.expectEqual(@as(usize, 2), s.count);
    try testing.expectEqualSlices(u8, &hex("2d0147002f00e7030001"), s.get(0));
    try testing.expectEqualSlices(u8, &hex("2d012f002f00e7030001"), s.get(1));

    // Unknown cause of transmission: cause 45 with P/N set.
    s.reset();
    try o.handle(&hex("640163002f0000000014"), s.sink());
    try testing.expectEqual(@as(usize, 1), s.count);
    try testing.expectEqualSlices(u8, &hex("64016d002f0000000014"), s.get(0));
}

test "outstation: an unmodelled type id is answered with cause 44" {
    var points = demoPoints();
    var o = try Outstation.init(.{ .common_address = 47 }, &points);
    var s = CollectSink{};
    // The type-200 probe from the capture. Cause 6 becomes cause 44 (0x2C)
    // with the P/N bit set: 0x6C.
    try o.handle(&hex("c80106002f0000000000"), s.sink());
    try testing.expectEqual(@as(usize, 1), s.count);
    try testing.expectEqualSlices(u8, &hex("c8016c002f0000000000"), s.get(0));
    // A monitor-direction type sent in the control direction gets the same.
    s.reset();
    try o.handle(&hex("010106002f0065000001"), s.sink());
    try testing.expectEqualSlices(u8, &hex("01016c002f0065000001"), s.get(0));
}

test "outstation: read command answers with the point value, cause 5" {
    var points = demoPoints();
    var o = try Outstation.init(.{ .common_address = 47 }, &points);
    var s = CollectSink{};
    try o.handle(&hex("660105002f00650000"), s.sink());
    try testing.expectEqual(@as(usize, 2), s.count);
    try testing.expectEqualSlices(u8, &hex("660107002f00650000"), s.get(0));
    // Exactly the reply the recorded RTU produced (SQ = 0 for a read).
    try testing.expectEqualSlices(u8, &hex("010105002f0065000001"), s.get(1));

    // An unknown address gets the negative con plus cause 47.
    s.reset();
    try o.handle(&hex("660105002f00e70300"), s.sink());
    try testing.expectEqual(@as(usize, 2), s.count);
    const a = try asdu_mod.decode(s.get(1), asdu_mod.default_params);
    try testing.expectEqual(asdu_mod.Cot.unknown_ioa, a.header.cause.cot);
}

test "outstation: clock sync, test and reset commands are confirmed" {
    var points = demoPoints();
    var o = try Outstation.init(.{ .common_address = 47 }, &points);
    var s = CollectSink{};
    // C_CS_NA_1 from the capture -> the recorded confirmation.
    try o.handle(&hex("670106002f00000000cb9c120317071a"), s.sink());
    try testing.expectEqualSlices(u8, &hex("670107002f00000000cb9c120317071a"), s.get(0));
    // C_TS_TA_1 from the capture -> the recorded confirmation.
    s.reset();
    try o.handle(&hex("6b0106002f00000000000091a6120317071a"), s.sink());
    try testing.expectEqualSlices(u8, &hex("6b0107002f00000000000091a6120317071a"), s.get(0));
    // C_RP_NA_1.
    s.reset();
    try o.handle(&hex("690106002f0000000001"), s.sink());
    const a = try asdu_mod.decode(s.get(0), asdu_mod.default_params);
    try testing.expectEqual(asdu_mod.Cot.activation_con, a.header.cause.cot);
}

test "outstation: the broadcast common address is accepted" {
    var points = demoPoints();
    var o = try Outstation.init(.{ .common_address = 47 }, &points);
    var s = CollectSink{};
    // CA 0xFFFF.
    // type 100, VSQ 1, COT 6, OA 0, CA 0xFFFF, IOA 0, QOI 20.
    try o.handle(&hex("64010600ffff00000014"), s.sink());
    try testing.expect(s.count > 1);
    const a = try asdu_mod.decode(s.get(0), asdu_mod.default_params);
    try testing.expectEqual(asdu_mod.Cot.activation_con, a.header.cause.cot);
    try testing.expect(!a.header.cause.negative);
}

/// Decodes each collected reply and returns nothing but its common address,
/// so a failure reads as "we answered with 65535" rather than a hex diff.
fn replyCommonAddresses(s: *const CollectSink, out: []u16) ![]u16 {
    var i: usize = 0;
    while (i < s.count) : (i += 1) {
        const a = try asdu_mod.decode(s.get(i), asdu_mod.default_params);
        out[i] = a.header.common_address;
    }
    return out[0..s.count];
}

test "outstation: a global-CA request is answered with this station's own address, not 0xFFFF" {
    // The oracle: a real `c104` 2.2.1 / `lib60870-C` outstation whose points are
    // the ones `demoPoints()` models, driven by a real `c104` controlling
    // station through a recording proxy. Its answers to a general
    // interrogation, a counter interrogation and a clock sync on CA 0xFFFF are
    // frozen in `goldens.zig`; every one of them carries CA 47.
    //
    // Before this was fixed, our confirmation and termination echoed 0xFFFF
    // while the data ASDUs between them carried 47 — one exchange, two station
    // identities, which is what §7.2.4 forbids.
    const goldens = @import("goldens.zig");
    var buf: [apci.max_asdu_len]u8 = undefined;

    const cases = [_]struct { request: []const u8, replies: []const []const u8 }{
        .{ .request = goldens.global_ca_gi_request, .replies = &goldens.global_ca_gi_replies },
        .{ .request = goldens.global_ca_ci_request, .replies = &goldens.global_ca_ci_replies },
        .{ .request = goldens.global_ca_cs_request, .replies = &goldens.global_ca_cs_replies },
    };

    for (cases) |c| {
        var points = demoPoints();
        var o = try Outstation.init(.{ .common_address = 47 }, &points);
        var s = CollectSink{};
        const req = std.fmt.hexToBytes(&buf, c.request) catch unreachable;
        try o.handle(req, s.sink());

        // Address first: the identity is the thing under test, and a bare hex
        // mismatch would not say which field went wrong.
        var addrs: [8]u16 = undefined;
        for (try replyCommonAddresses(&s, &addrs)) |ca| {
            try testing.expectEqual(@as(u16, 47), ca);
        }

        try testing.expectEqual(c.replies.len, s.count);
        var expected: [apci.max_asdu_len]u8 = undefined;
        for (c.replies, 0..) |want_hex, i| {
            const want = std.fmt.hexToBytes(&expected, want_hex) catch unreachable;
            try testing.expectEqualSlices(u8, want, s.get(i));
        }
    }
}

test "a station cannot be configured as the reserved broadcast address" {
    // ⚠ This test used to be "a station whose own CA is 0xFFFF still answers as
    // itself", and it PINNED THE HOLE. `isBroadcast` ends in
    // `and self.opts.common_address != bc`, so configuring the station as the
    // reserved all-ones address makes it false for every frame — the entire
    // §7.2.4 guard disappears, and the exact octets the regression test below
    // proves are dropped will operate the point. The old test's fixture used
    // `C_IC_NA_1` only, so it could not see that the command case went with
    // it (W2 re-audit, `iec104` F4).
    var points = demoPoints();
    try testing.expectError(
        error.AddressOutOfRange,
        Outstation.init(.{ .common_address = 0xFFFF }, &points),
    );
    // …and an address that does not fit the configured CA width is refused
    // too, rather than making the station permanently unaddressable.
    try testing.expectError(
        error.AddressOutOfRange,
        Outstation.init(.{
            .common_address = 300,
            .params = .{ .ca_size = 1, .ioa_size = 3, .cot_size = 2 },
        }, &points),
    );
    // A normal address still initialises.
    _ = try Outstation.init(.{ .common_address = 47 }, &points);
}

test "a broadcast control command never operates the point, even at the CA ceiling" {
    // The command half of §7.2.4, which the removed test's interrogation-only
    // fixture could not reach.
    var points = [_]Point{
        .{ .ioa = 301, .type_id = .c_sc_na_1, .element = .{ .sco = .{} }, .command_mode = .direct },
    };
    var o = try Outstation.init(.{ .common_address = 47 }, &points);
    var s = CollectSink{};
    try o.handle(&hex("2d010600ffff2d010001"), s.sink());
    try testing.expect(!points[0].element.sco.on);
}

test "outstation: an unknown common address is still echoed back, byte for byte" {
    // The counterweight to the fix above: cause 46 has to name the address that
    // was not recognised, so this path must keep echoing. The expected octets
    // are the same third-party RTU's, replying to CA 200 which it did not serve.
    const goldens = @import("goldens.zig");
    var buf: [apci.max_asdu_len]u8 = undefined;
    var expected: [apci.max_asdu_len]u8 = undefined;

    const cases = [_]struct { request: []const u8, replies: []const []const u8 }{
        .{ .request = goldens.unknown_ca_gi_request, .replies = &goldens.unknown_ca_gi_replies },
        .{ .request = goldens.unknown_ca_cs_request, .replies = &goldens.unknown_ca_cs_replies },
    };
    for (cases) |c| {
        var points = demoPoints();
        var o = try Outstation.init(.{ .common_address = 47 }, &points);
        var s = CollectSink{};
        try o.handle(std.fmt.hexToBytes(&buf, c.request) catch unreachable, s.sink());
        try testing.expectEqual(c.replies.len, s.count);
        for (c.replies, 0..) |want_hex, i| {
            const want = std.fmt.hexToBytes(&expected, want_hex) catch unreachable;
            try testing.expectEqualSlices(u8, want, s.get(i));
        }
    }
}

test "outstation: nothing at all is answered on the global CA outside the four §7.2.4 types" {
    var points = demoPoints();
    var o = try Outstation.init(.{ .common_address = 47 }, &points);
    var s = CollectSink{};

    // Test command with time tag (C_TS_TA_1). A real lib60870-C outstation DOES
    // answer this one, echoing 0xFFFF as it goes (`goldens.global_ca_test_
    // command_reply`); §7.2.4 does not list type 107 among the four valid with
    // the global address, so this module stays silent instead.
    const goldens = @import("goldens.zig");
    var buf: [apci.max_asdu_len]u8 = undefined;
    try o.handle(std.fmt.hexToBytes(&buf, goldens.global_ca_test_command_request) catch unreachable, s.sink());
    try testing.expectEqual(@as(usize, 0), s.count);

    // Test command without time tag, read command, a single command, and a type
    // id this module does not model at all — none of them may draw a reply out
    // of a station that shares the link with every other station. The unmodelled
    // one matters most: answering it with cause 44 would have the whole link
    // reply to one frame.
    s.reset();
    try o.handle(&hex("68010600ffff000000aa55"), s.sink()); // C_TS_NA_1 (104)
    try testing.expectEqual(@as(usize, 0), s.count);
    try o.handle(&hex("66010500ffff00650000"), s.sink()); // C_RD_NA_1 (102), IOA 101
    try testing.expectEqual(@as(usize, 0), s.count);
    try o.handle(&hex("2d010600ffff2d010001"), s.sink()); // C_SC_NA_1 (45)
    try testing.expectEqual(@as(usize, 0), s.count);
    try o.handle(&hex("f4010600ffff000000"), s.sink()); // unmodelled type 244
    try testing.expectEqual(@as(usize, 0), s.count);

    // Reset process (type 105) IS one of the four, and is confirmed as us.
    try o.handle(&hex("69010600ffff00000001"), s.sink());
    try testing.expectEqual(@as(usize, 1), s.count);
    const a = try asdu_mod.decode(s.get(0), asdu_mod.default_params);
    try testing.expectEqual(@as(u16, 47), a.header.common_address);
    try testing.expectEqual(asdu_mod.Cot.activation_con, a.header.cause.cot);
}

test "outstation: a broadcast control command never operates the point (§7.2.4)" {
    // A direct-mode single command so one execute would, unguarded, fire the
    // output immediately.
    var points = [_]Point{
        .{ .ioa = 301, .type_id = .c_sc_na_1, .element = .{ .sco = .{} }, .command_mode = .direct },
    };
    var o = try Outstation.init(.{ .common_address = 47 }, &points);
    var s = CollectSink{};

    // C_SC_NA_1 (0x2d), activation, CA 0xffff (global), IOA 301, SCO on/execute.
    // Effect first, status second: the actuation is the assertion that must trip.
    try o.handle(&hex("2d010600ffff2d010001"), s.sink());
    try testing.expect(!points[0].element.sco.on); // point must NOT have operated
    try testing.expectEqual(@as(usize, 0), s.count); // dropped: no reply storm

    // The same command to this station's own CA still operates it — proof the
    // guard rejects only the broadcast case, not the type outright.
    s.reset();
    try o.handle(&hex("2d0106002f002d010001"), s.sink());
    try testing.expect(points[0].element.sco.on);
}

test "outstation: the originator address and test bit are echoed back" {
    var points = demoPoints();
    var o = try Outstation.init(.{ .common_address = 47 }, &points);
    var s = CollectSink{};
    // Originator 7, test bit set (COT 0x86).
    try o.handle(&hex("640186072f0000000014"), s.sink());
    const a = try asdu_mod.decode(s.get(0), asdu_mod.default_params);
    try testing.expectEqual(@as(u8, 7), a.header.cause.originator);
    try testing.expect(a.header.cause.is_test);
    try testing.expectEqual(asdu_mod.Cot.activation_con, a.header.cause.cot);
}

test "outstation: spontaneous reporting of a point" {
    var points = demoPoints();
    var o = try Outstation.init(.{ .common_address = 47 }, &points);
    var s = CollectSink{};
    points[0].element = .{ .siq = .{ .on = false, .quality = .{ .nt = true } } };
    try o.reportSpontaneous(101, s.sink());
    try testing.expectEqual(@as(usize, 1), s.count);
    const a = try asdu_mod.decode(s.get(0), asdu_mod.default_params);
    try testing.expectEqual(asdu_mod.Cot.spontaneous, a.header.cause.cot);
    var it = a.objects();
    const p = (try it.next()).?;
    try testing.expect(!p.element.siq.on);
    try testing.expect(p.element.siq.quality.nt);
}

test "outstation: hostile ASDUs produce typed errors, never a crash" {
    var points = demoPoints();
    var o = try Outstation.init(.{ .common_address = 47 }, &points);
    var s = CollectSink{};
    try testing.expectError(error.ShortAsdu, o.handle(&hex("6401"), s.sink()));
    // Object count says two, body holds one.
    try testing.expectError(error.ObjectCountMismatch, o.handle(&hex("640206002f0000000014"), s.sink()));
    // Zero objects.
    try testing.expectError(error.ZeroObjectCount, o.handle(&hex("640006002f00"), s.sink()));
    // An impossible CP56Time2a (month 0) inside a clock-sync command.
    try testing.expectError(error.ImpossibleTime, o.handle(&hex("670106002f00000000cb9c120317001a"), s.sink()));
}

/// Requests for the outstation, in the format `Smith.slice` reads (see
/// `testkit.fuzz`). Every one is lifted from a value test above, so each names
/// a command the outstation actually answers rather than a shape.
///
/// Uniform random octets reach `handle`'s command paths essentially never: the
/// type id, the object count, the cause of transmission and the common address
/// (47 here) all have to agree before a request is even dispatched.
const handle_seeds = [_][]const u8{
    seed("640106002f0000000014"), // C_IC_NA_1 general interrogation
    seed("650106002f0000000005"), // C_CI_NA_1 counter interrogation
    seed("2d0106002f002d010001"), // C_SC_NA_1 single command, direct execute
    seed("2d0106002f002d010081"), // the same with the select bit set
    seed("2d0108002f002d010001"), // select, cause = deactivation
    seed("2e0108002f002e010002"), // C_DC_NA_1 double command
    seed("c80106002f0000000000"), // an unmodelled type id: 200
    seed("010106002f0065000001"), // M_SP_NA_1 arriving at an outstation
    seed("640163002f0000000014"), // interrogation with an unexpected cause
    seed("64010600630000000014"), // the right request at the WRONG common address (99)
    seed("2d0106002f00e7030001"), // a command for an address the outstation does not own
    seed("6401"), // ShortAsdu
    seed("640206002f0000000014"), // ObjectCountMismatch: count says two, body holds one
    seed("640006002f00"), // ZeroObjectCount
    seed("670106002f00000000cb9c120317001a"), // C_CS_NA_1 with an impossible CP56Time2a
};

test "fuzz: the outstation never panics on arbitrary ASDU bytes" {
    try std.testing.fuzz({}, fuzzHandleSmith, .{ .corpus = &handle_seeds });
}

const fuzzHandleMark = fz.Marker(enum { ran, nonempty });

fn fuzzHandleSmith(_: void, smith: *std.testing.Smith) !void {
    try fuzzHandle(std.testing.Smith, smith, std.testing.allocator);
}

fn fuzzHandle(comptime S: type, src: *S, gpa: std.mem.Allocator) anyerror!void {
    _ = gpa;
    var buf: [apci.max_asdu_len]u8 = undefined;
    // ⚠ One `smith.slice` call, never `smith.bytes` followed by a ranged
    // length. `bytes` takes `@min(buf.len, in.len)` octets and the ranged draw
    // then finds fewer than the eight it needs and returns the range MINIMUM —
    // so `len` was 0 for every seed and `handle` was called with an empty ASDU,
    // which it refuses on its first line. The whole request dispatcher, the
    // select/execute state machine and every reply path were unreachable from
    // this harness. Measured over the corpus above: **0 of 15 seeds
    // non-empty, 0 handled and 0 replies emitted before; 15 of 15 non-empty,
    // 11 handled and 19 replies after.**
    const len: usize = fz.drawInput(S, src, &buf, &handle_seeds);
    fuzzHandleMark.mark(.ran);
    if (len != 0) fuzzHandleMark.mark(.nonempty);
    var points = demoPoints();
    var o = try Outstation.init(.{ .common_address = 47 }, &points);
    var s = CollectSink{};
    const request = buf[0..len];

    // Second oracle (audit F9): a bare `catch return` can see only panics —
    // structurally blind to a legal request `handle` fails to answer (F3's
    // shape: a decodable ASDU whose SQ=1 addresses synthesised past the
    // encoder's own ceiling, so the decoder accepted what the encoder then
    // refused). Walk the SAME objects `handle` itself would walk, first,
    // with a throwaway iterator of our own: when that walk completes with
    // no decode-time complaint at all — including the ones deliberately
    // raised lazily per object, like `ImpossibleTime`, which is a legitimate
    // rejection `handle` is allowed to propagate even though the header
    // decoded fine — an error out of `handle` is now provably about
    // `handle`'s OWN construction, not about the request, and is propagated
    // so the fuzzer records it as a finding instead of discarding it.
    // `SinkFull` is excluded too: `CollectSink`'s fixed capacity is a
    // harness limit, not a defect in the module under test.
    const request_is_well_formed = wf: {
        const a = asdu_mod.decode(request, o.opts.params) catch break :wf false;
        var it = a.objects();
        while (true) {
            const obj = it.next() catch break :wf false;
            if (obj == null) break;
        }
        break :wf true;
    };
    o.handle(request, s.sink()) catch |err| {
        if (request_is_well_formed and err != error.SinkFull) return err;
        return;
    };
}

test "fuzz driver: IEC104_FUZZ (fuzzHandle)" {
    try fz.fuzz_driver.run(fuzzHandle, .{ .prefix = "IEC104_FUZZ", .name = "iec104-outstation-handle" });
}

test "fuzz harness: fuzzHandle, 400 seeds, reaches every outcome" {
    try fuzzHandleMark.reach(fuzzHandle, "iec104-outstation-handle", 400);
}

test "corpus: every outstation seed reaches handle, and the replies are pinned" {
    // ⭐ The measurement, executable rather than written in a comment, over the
    // SAME corpus the harness gets. `replies` is the second number and the one
    // that matters here: `handle("")` returning an error looks like a working
    // harness, and `handled` alone would still be satisfied by a corpus of
    // requests the outstation accepts and answers with nothing.
    var nonempty: usize = 0;
    var handled: usize = 0;
    var replies: usize = 0;
    for (handle_seeds) |sd| {
        var smith: std.testing.Smith = .{ .in = sd };
        var buf: [apci.max_asdu_len]u8 = undefined;
        const len: usize = smith.slice(&buf);
        if (len != 0) nonempty += 1;
        var points = demoPoints();
        var o = try Outstation.init(.{ .common_address = 47 }, &points);
        var s = CollectSink{};
        o.handle(buf[0..len], s.sink()) catch continue;
        handled += 1;
        replies += s.count;
    }
    try testing.expectEqual(handle_seeds.len, nonempty);
    try testing.expectEqual(@as(usize, 11), handled);
    try testing.expectEqual(@as(usize, 19), replies);
}

test "emitPoint: a protection event is never sent under an interrogation cause, 20 to 41 inclusive" {
    var pts = [_]Point{.{ .ioa = 2, .type_id = .m_ep_ta_1, .element = .{ .protection_event = .{ .event = .{ .state = .on }, .elapsed = .{ .milliseconds = 5 } } }, .time = .{ .cp24 = .{} } }};
    var o = try Outstation.init(.{ .common_address = 47 }, &pts);
    var s = CollectSink{};
    // 20 (station) and 41 (counter group 4) are the two ends of the range.
    try o.emitPoint(&pts[0], .interrogated_by_station, s.sink());
    try o.emitPoint(&pts[0], .requested_by_counter_group_4, s.sink());
    try testing.expectEqual(@as(usize, 0), s.count);
    try o.emitPoint(&pts[0], .spontaneous, s.sink());
    try testing.expectEqual(@as(usize, 1), s.count);
}

test "the reply queue is compacted when the next reply needs the room the sent ones held" {
    var pts = [_]Point{};
    var loop = transport_mod.LoopTransport{};
    var fb: [apci.max_apdu_len]u8 = undefined;
    var qb: [66]u8 = @splat(0);
    var srv = try Server.init(.{ .common_address = 47 }, &pts, loop.transport(), &fb, &qb, .{});
    // 60 octets used, 54 of them already sent: 6 live. A reply of 12 octets
    // (+ 2 of prefix) does not fit behind 60 in 66, but does behind the 6 live ones.
    srv.queue_used = 60;
    srv.queue_read = 54;
    var qs = Server.QueueSink{ .server = &srv };
    const body: [12]u8 = @splat(1);
    try qs.sink().send(&body);
    try testing.expectEqual(@as(usize, 0), srv.queue_read);
    try testing.expectEqual(@as(usize, 6 + 2 + 12), srv.queue_used);
    // Without anything sent there is nothing to reclaim: a reply that does not fit is refused.
    srv.queue_used = 60;
    srv.queue_read = 0;
    try testing.expectError(error.SinkFull, qs.sink().send(&body));
}
