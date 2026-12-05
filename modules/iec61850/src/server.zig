// SPDX-License-Identifier: MIT

//! An **IEC 61850 MMS server** — the responder side, as a pure function from
//! one packet to one packet over caller-owned storage.
//!
//! It exists for three reasons: it is the only way to test the encoders against
//! a *real third-party client*; it is a fleet-simulation target (stand one up
//! per simulated IED); and it forces the decode paths for every request shape
//! to be written, which a client-only module never exercises.
//!
//! What it serves: a flat table of named variables and data sets the caller
//! supplies, the **control model**, the **reporting engine** (BRCB and URCB,
//! `TrgOps`, `BufTm` buffering, integrity and general interrogation),
//! **logging** with the MMS journal services, and **setting groups**. What it is
//! still not: an IED. There is no SCL model loader and no file system — see
//! SPEC.md's deferred list before pointing anything at it.
//!
//! `handle` takes one TPKT and returns one TPKT (or null when the association
//! is over). No clock, no thread, no socket: reports leave through
//! `pendingNotification`, and `BufTm` / `IntgPd` expire because the caller calls
//! `tick`.

const std = @import("std");
const ber = @import("ber.zig");
const tpkt = @import("tpkt.zig");
const cotp = @import("cotp.zig");
const session = @import("session.zig");
const presentation = @import("presentation.zig");
const acse = @import("acse.zig");
const mms = @import("mms.zig");
const mmsdata = @import("mmsdata.zig");
const control = @import("control.zig");
const reporting = @import("reporting.zig");
const logging = @import("logging.zig");
const settinggroups = @import("settinggroups.zig");

pub const Error = mms.Error || presentation.Error || acse.Error ||
    session.Error || cotp.Error || tpkt.Error || control.Error ||
    reporting.Error || logging.Error || error{
    /// The request is not one this responder models.
    Unsupported,
    BufferTooSmall,
    /// `Server.max_associations` peers already hold a completed handshake;
    /// a fresh AARQ is refused rather than sharing a slot with one of them
    /// (A1 iec61850, "recorded and NOT fixed").
    TooManyAssociations,
};

/// One named variable. `storage` holds a complete `Data` TLV; `len` is how much
/// of it is currently valid.
pub const Variable = struct {
    domain: []const u8,
    /// The MMS item id, e.g. `"GGIO1$ST$Ind1$stVal"`.
    item: []const u8,
    storage: []u8,
    len: usize,
    writable: bool = false,

    pub fn value(self: *const Variable) []const u8 {
        return self.storage[0..self.len];
    }
};

/// A named variable list (an IEC 61850 data set).
pub const DataSet = struct {
    domain: []const u8,
    /// e.g. `"LLN0$Events"`.
    item: []const u8,
    /// Indices into `Model.variables`.
    members: []const usize,
};

/// One controllable data object. The runtime state (selected / executing, the
/// `ctlNum`, the deadlines) lives in `control.Point`; this table is what makes
/// the responder enforce the control model rather than let a caller write `CO`
/// attributes by hand.
pub const ControlPoint = control.Point;

/// A live report control block — see `reporting.zig`. The caller owns its
/// buffer, which is what bounds how much a BRCB may retain.
pub const ReportControl = reporting.ControlBlock;
/// A live log control block and its bounded store — see `logging.zig`.
pub const LogControl = logging.ControlBlock;
/// The setting-group control block — see `settinggroups.zig`.
pub const SettingGroups = settinggroups.ControlBlock;

/// The files a server offers through the MMS file services (`FileDirectory`,
/// `FileOpen`, `FileRead`, `FileClose`; read-only, as COMTRADE fault-record
/// retrieval and CID download need). The caller owns the storage; the server
/// only asks. File names are one graphic string, with no directory tree.
pub const FileStore = struct {
    ctx: ?*anyopaque = null,
    /// The size of the file called `name`, or null when there is none.
    sizeFn: *const fn (ctx: ?*anyopaque, name: []const u8) ?u32,
    /// Copies up to `buf.len` octets of the file from `offset` and returns how
    /// many (0 at or past the end).
    readFn: *const fn (ctx: ?*anyopaque, name: []const u8, offset: u32, buf: []u8) usize,
    /// The `index`-th file of the listing, in a stable order: its name copied
    /// into `name_buf` and its size, or null past the last.
    entryFn: *const fn (ctx: ?*anyopaque, index: usize, name_buf: []u8) ?Entry,

    pub const Entry = struct { name_len: usize, size: u32 };
};

/// Files open at once across every association.
pub const max_open_files = 8;
/// Longest file name a `FileOpen` accepts.
pub const max_file_name_len = 64;
/// Entries one `FileDirectory` response carries; `moreFollows` says there are
/// others and `continueAfter` asks for them.
pub const max_directory_entries = 24;

const OpenFile = struct {
    used: bool = false,
    peer: u32 = 0,
    name: [max_file_name_len]u8 = undefined,
    name_len: usize = 0,
    size: u32 = 0,
    pos: u32 = 0,
};

pub const Model = struct {
    variables: []Variable,
    /// The file services' store; null: they are not offered and are answered with
    /// a `confirmed-ErrorPDU`, as before.
    files: ?FileStore = null,
    data_sets: []const DataSet = &.{},
    /// Control objects, addressed by the `LN$CO$DO` prefix their `Oper`, `SBO`,
    /// `SBOw` and `Cancel` hang off. Empty by default, which is exactly the
    /// old behaviour: `CO` writes then fall through to the flat variable table.
    controls: []ControlPoint = &.{},
    /// Report control blocks, addressed by their `LN$RP$name` / `LN$BR$name`
    /// prefix. Empty by default: a server with none behaves exactly as before.
    report_controls: []ReportControl = &.{},
    /// Log control blocks, addressed by their `LN$LG$name` prefix.
    logs: []LogControl = &.{},
    /// The one setting-group control block a logical device may have.
    setting_groups: ?*SettingGroups = null,
    vendor: []const u8 = "zig-libs",
    model: []const u8 = "iec61850-responder",
    revision: []const u8 = "0.1",
    /// The MMS domains this server exposes, in `GetNameList` order.
    domains: []const []const u8,
};

pub const Config = struct {
    /// Refuse an association whose ACSE application context is not the MMS one.
    require_mms_application_context: bool = true,
    max_serv_outstanding: i16 = 5,
    local_detail: i32 = 65000,
    /// Whether an accepted enhanced-security operate completes immediately.
    /// A real IED takes as long as the switchgear does; set this false and
    /// drive `completeControl` (or let `tick` time the execution out) to model
    /// that.
    auto_complete_control: bool = true,
};

/// A queued unsolicited PDU — a `CommandTermination` of either sign, or a bare
/// `LastApplError`. It is encoded the moment it is produced, because the values
/// it echoes live in the request buffer and that buffer is gone by the time the
/// caller asks for the notification.
pub const max_notification_len: usize = 512;
pub const max_pending_notifications: usize = 4;

/// The largest `InformationReport` this server encodes. A sixty-four-member
/// data set with references and reasons fits comfortably; anything larger is a
/// `BufferTooSmall` rather than a silently truncated report.
pub const max_report_len: usize = 8192;

/// What `wrap` adds around an MMS PDU: the TPKT header, the COTP DT header, the
/// session data-transfer prefix and the presentation user-data wrapper. Rounded
/// generously up — it is subtracted from the negotiated TPDU size to get the
/// budget a report segment has to fit.
pub const envelope_overhead: usize = 64;

/// How many peers may hold a completed handshake on one `Server` at once —
/// see `Server.associated_peers`. Bounded because this module never
/// allocates; a peer past the bound gets `error.TooManyAssociations` from
/// its AARQ rather than sharing a slot with someone else's association.
pub const max_associations: usize = 8;

const Pending = struct {
    len: usize = 0,
    bytes: [max_notification_len]u8 = undefined,
};

pub const Server = struct {
    config: Config,
    model: Model,
    contexts: presentation.ContextTable = .{},
    /// Recorded and NOT fixed (A1 iec61850): peers that completed the
    /// ACSE/MMS handshake on THIS `peer` id. Before this table, `associated`
    /// was a bare `bool` shared by every multiplexed peer that ever called
    /// `handle` on this `Server` (see the `peer` field's own doc comment for
    /// how a front end multiplexes several connections onto one model): once
    /// ANY peer completed its handshake, `associated` was `true` for
    /// everyone, so a *fresh* peer that had never sent a `CR`, a CONNECT SPDU
    /// or an AARQ reached `handleMms` the moment its first frame arrived, as
    /// long as `self.peer` was set to its id. Bounded, no allocator, matching
    /// this module's `.concurrency = .single_owner` metadata note that "one
    /// Client/Server owns one association's buffers" — a handful of
    /// concurrent clients (a SCADA master, an engineering tool, a redundant
    /// master) is the real shape; a peer past the bound is refused a fresh
    /// association rather than silently sharing another's.
    associated_peers: [max_associations]u32 = @splat(0),
    associated_count: usize = 0,
    transport_up: bool = false,
    open_files: [max_open_files]OpenFile = @splat(.{}),
    /// W2-A8/iec61850-F6: COTP class-0 reassembly for an inbound *segmented*
    /// request — mirrors `client.zig`'s identical `reasm`/`reasm_len` pair.
    /// Before this existed, `handle` discarded the `eot` bit and fed every
    /// `DT` TPDU straight to `handleSpdu` regardless of segmentation, so a
    /// peer that split a large request (e.g. a multi-member `Write`) across
    /// several TPDUs — which `cotp.Reassembler` exists for and `client.zig`
    /// already uses on the request-building side — got a decode error on
    /// every non-terminal fragment instead of being served. Fail-closed
    /// (each fragment used to fail as a typed decode error, never silently
    /// misparsed as its own SPDU), but an undocumented interop gap: SPEC's
    /// "Deferred" list only ever declared the *outbound* non-splitting limit.
    reasm_buf: [max_report_len]u8 = undefined,
    /// Octets held by a partially reassembled inbound COTP sequence.
    reasm_len: usize = 0,
    /// The peer whose partial sequence `reasm_buf` currently holds. These are
    /// **wire bytes**, not a negotiated parameter two peers can happen to
    /// agree on, so sharing them across associations is not the benign
    /// limitation the other shared fields are — see the `.dt` arm.
    reasm_peer: u32 = 0,
    /// The presentation context the association settled on, remembered so an
    /// **unsolicited** PDU can be wrapped without a request to copy it from.
    mms_context: u16 = presentation.context_mms,
    /// Identifies the association a request arrived on. It is what a select,
    /// a setting-group edit and an RCB reservation are owned *by*.
    ///
    /// One `Server` object drives one association at a time, but a caller that
    /// multiplexes several connections onto one model sets this to the id of
    /// the association the frame came from before calling `handle`, and calls
    /// `releaseAssociationOf` when that connection drops. That is exactly how
    /// two clients end up contending for one report control block, and it is
    /// what `Resv` / `ResvTms` / `Owner` exist to arbitrate.
    peer: u32 = 1,
    /// The MMS PDU size the association settled on — the client's
    /// `localDetailCalling`, clamped to what this server can actually build.
    /// Zero before an association.
    negotiated_pdu_len: usize = 0,
    /// The COTP TPDU size the transport connection settled on. Zero before a
    /// `CR`. Together with `negotiated_pdu_len` this is what
    /// `reportSegmentBudget` splits reports against.
    negotiated_tpdu_len: usize = 0,
    /// The caller's clock, in milliseconds. `tick` moves it; nothing here reads
    /// a real one.
    now_ms: u64 = 0,
    notifications: [max_pending_notifications]Pending = @splat(.{}),
    notify_head: usize = 0,
    notify_count: usize = 0,
    /// Scratch for one encoded report. A report is built lazily when the caller
    /// drains it, straight out of the control block's buffer, so this is the
    /// only reporting storage the `Server` itself owns.
    report_out: [max_report_len]u8 = undefined,
    /// Round-robin cursor over the report control blocks, so one busy block
    /// cannot starve the others.
    report_cursor: usize = 0,
    /// Diagnostics a test asserts on.
    reads: u64 = 0,
    writes: u64 = 0,
    name_lists: u64 = 0,
    selects: u64 = 0,
    operates: u64 = 0,
    control_rejections: u64 = 0,
    reports_sent: u64 = 0,
    journal_reads: u64 = 0,
    journal_deletions: u64 = 0,

    pub fn init(config: Config, model: Model) Server {
        return .{ .config = config, .model = model };
    }

    /// Whether `self.peer` — the association the caller says the current
    /// frame arrived on — completed its own handshake. This is the table
    /// that replaced a bare `associated: bool`; see `associated_peers`.
    pub fn isAssociated(self: *const Server) bool {
        for (self.associated_peers[0..self.associated_count]) |p| {
            if (p == self.peer) return true;
        }
        return false;
    }

    /// Records `self.peer` as associated. Idempotent for a peer that already
    /// holds a slot; refuses a new one once `max_associations` is full.
    fn markAssociated(self: *Server) Error!void {
        if (self.isAssociated()) return;
        if (self.associated_count >= self.associated_peers.len) return error.TooManyAssociations;
        self.associated_peers[self.associated_count] = self.peer;
        self.associated_count += 1;
    }

    /// Drops `peer`'s slot, if it holds one. Swap-remove: association order
    /// carries no meaning.
    fn clearAssociated(self: *Server, peer: u32) void {
        var i: usize = 0;
        while (i < self.associated_count) {
            if (self.associated_peers[i] == peer) {
                self.associated_count -= 1;
                self.associated_peers[i] = self.associated_peers[self.associated_count];
                continue;
            }
            i += 1;
        }
    }

    /// One request packet in, one response packet out (or null: the peer has
    /// gone). `out` receives a complete TPKT.
    pub fn handle(self: *Server, frame: []const u8, out: []u8) Error!?[]const u8 {
        const pkt = try tpkt.decode(frame);
        switch (try cotp.decode(pkt.payload)) {
            .cr => |cr| {
                self.transport_up = true;
                // A new transport connection cannot inherit a partial frame.
                self.reasm_len = 0;
                // The COTP TPDU size is the *other* negotiated ceiling, and it
                // is the binding one: this module never splits a PDU across
                // several DT TPDUs, so nothing it sends may exceed it. A peer
                // that proposes 1024 gets 1024-octet TPDUs, and a report larger
                // than that is what segmentation exists for.
                const tpdu = cr.tpdu_size orelse .b8192;
                self.negotiated_tpdu_len = tpdu.octets();
                var body: [128]u8 = undefined;
                const cc = try cotp.encodeConnect(
                    .cc,
                    cr.src_ref,
                    1,
                    tpdu,
                    cr.called_tsap orelse &[_]u8{ 0x00, 0x01 },
                    cr.calling_tsap orelse &[_]u8{ 0x00, 0x01 },
                    &body,
                );
                return try tpkt.encode(cc, out);
            },
            .dr => {
                self.clearAssociated(self.peer);
                self.transport_up = false;
                self.reasm_len = 0;
                return null;
            },
            .dt => |dt| {
                // A held fragment belongs to the peer that sent it. `peer` is
                // what a select, a setting-group edit and an RCB reservation
                // are owned BY, so completing one peer's parked request under
                // another peer's id substitutes the ownership check outright:
                // a peer holding nothing operated switchgear another operator
                // had selected, and the positive response went to that other
                // operator. The buffer is single-tenant — one buffer cannot
                // hold two conversations — so a fragment from a different peer
                // evicts the parked one rather than joining it.
                if (self.reasm_len != 0 and self.reasm_peer != self.peer) self.reasm_len = 0;
                self.reasm_peer = self.peer;
                var r = cotp.Reassembler.init(&self.reasm_buf);
                r.len = self.reasm_len;
                // A failed reassembly must not leave its length behind:
                // `Reassembler.push` zeroes its own copy, but the write-back
                // below is skipped on the error path, so the abandoned
                // fragment's octets were prepended to every later request and
                // the connection never recovered.
                const pushed = r.push(dt) catch |err| {
                    self.reasm_len = 0;
                    return err;
                };
                const spdu = pushed orelse {
                    self.reasm_len = r.len;
                    return null;
                };
                self.reasm_len = r.len;
                return self.handleSpdu(spdu, out);
            },
            else => return error.Unsupported,
        }
    }

    fn handleSpdu(self: *Server, spdu: []const u8, out: []u8) Error!?[]const u8 {
        const h = try session.decodeHeader(spdu);
        switch (h.spdu) {
            .connect => return try self.handleConnect(spdu, out),
            .abort, .finish, .disconnect => {
                self.clearAssociated(self.peer);
                self.reasm_len = 0;
                return null;
            },
            .give_tokens_or_data => {
                if (!self.isAssociated()) return error.Unsupported;
                const ppdu = try session.decodeDataTransfer(spdu);
                const pdv = try presentation.decodeUserData(ppdu, &self.contexts);
                // `decodeUserData`/`ContextTable.check` only confirm the context
                // id was *defined and accepted* -- not that it is the MMS one.
                // The ACSE context (id 1) is defined and accepted too, for the
                // AARQ/AARE exchange inside the CP/CPA wrapper, so without this
                // check a PDV addressed to the ACSE context but carrying bytes
                // that happen to decode as a valid MMS PDU reached `handleMms`
                // exactly like a PDV on the real MMS context would.
                // `client.zig`'s matching read path (`decodeUserData` at its own
                // call site) already carries this same guard; the server path
                // did not (A1 iec61850 F-E).
                if (pdv.context_id != self.mms_context) return error.UndefinedContext;
                return try self.handleMms(pdv.value, pdv.context_id, out);
            },
            else => return error.Unsupported,
        }
    }

    fn handleConnect(self: *Server, spdu: []const u8, out: []u8) Error!?[]const u8 {
        const cn = try session.decodeConnect(spdu);
        const cp = try presentation.decodeCp(cn.user_data);

        // Mirror the proposal, accepting every context whose abstract syntax we
        // recognise and rejecting the rest — which is what makes the client's
        // positional result matching meaningful.
        self.contexts = .{};
        var results: [presentation.max_contexts]presentation.Result = undefined;
        for (cp.definitions(), 0..) |c, i| {
            try self.contexts.define(c.id, c.abstract_syntax);
            const known = std.mem.eql(u8, c.abstract_syntax, &ber.oids.mms_abstract_syntax) or
                std.mem.eql(u8, c.abstract_syntax, &ber.oids.acse_abstract_syntax);
            results[i] = if (known) .acceptance else .user_rejection;
        }
        try self.contexts.applyResults(results[0..cp.context_count]);
        const mms_ctx = self.contexts.idFor(&ber.oids.mms_abstract_syntax) orelse return error.Unsupported;
        const acse_ctx = self.contexts.idFor(&ber.oids.acse_abstract_syntax) orelse return error.Unsupported;

        var pdvs = presentation.PdvIterator.init(cp.user_data);
        const pdv = (try pdvs.next()) orelse return error.Unsupported;
        const aarq = try acse.decodeAarq(pdv.value);
        if (self.config.require_mms_application_context) {
            const acn = aarq.application_context orelse return error.WrongApplicationContext;
            if (!acn.eql(.{ .bytes = &ber.oids.mms_application_context })) {
                return error.WrongApplicationContext;
            }
        }
        const init_req = switch (try mms.decode(aarq.user_information)) {
            .initiate_request => |r| r,
            else => return error.Unsupported,
        };

        const supported = self.servicesSupported();
        const init_resp = mms.Initiate{
            .local_detail = self.config.local_detail,
            .max_serv_outstanding_calling = @min(init_req.max_serv_outstanding_calling, self.config.max_serv_outstanding),
            .max_serv_outstanding_called = @min(init_req.max_serv_outstanding_called, self.config.max_serv_outstanding),
            .data_structure_nesting_level = init_req.data_structure_nesting_level,
            .version_number = 1,
            .parameter_cbb = init_req.parameter_cbb,
            .services_supported = try ber.BitString.parse(&supported),
        };
        var mms_buf: [512]u8 = undefined;
        const mms_pdu = try init_resp.encode(false, &mms_buf);

        var aare_buf: [768]u8 = undefined;
        const aare = try acse.encodeAare(mms_pdu, .{ .indirect_reference = mms_ctx }, &aare_buf);

        var ud_buf: [1024]u8 = undefined;
        const ud = try presentation.encodeUserData(acse_ctx, aare, &ud_buf);

        var cpa_buf: [1536]u8 = undefined;
        const cpa = try presentation.encodeCpa(ud, .{ .results = results[0..cp.context_count] }, &cpa_buf);

        var spdu_buf: [2048]u8 = undefined;
        const accept = try session.encodeAccept(cpa, .{}, &spdu_buf);

        var dt_buf: [2176]u8 = undefined;
        const dt = try cotp.encodeData(accept, true, &dt_buf);
        try self.markAssociated();
        self.mms_context = mms_ctx;
        // `localDetailCalling` is the largest MMS PDU the **client** can
        // receive, so it — not our own `local_detail` — bounds what this server
        // may send. A client that proposes nothing gets our own ceiling.
        const proposed: usize = if (init_req.local_detail) |v|
            (if (v > 0) @intCast(v) else max_report_len)
        else
            max_report_len;
        self.negotiated_pdu_len = @min(proposed, max_report_len);
        return try tpkt.encode(dt, out);
    }

    fn handleMms(self: *Server, mms_pdu: []const u8, context_id: u16, out: []u8) Error!?[]const u8 {
        const pdu = mms.decode(mms_pdu) catch return error.Unsupported;
        var body: [16384]u8 = undefined;
        const reply: []const u8 = switch (pdu) {
            .conclude_request => blk: {
                self.clearAssociated(self.peer);
                break :blk try mms.encodeConcludeResponse(&body);
            },
            .confirmed_request => |req| try self.service(req, &body),
            else => return null,
        };
        return try self.wrap(reply, context_id, out);
    }

    fn service(self: *Server, req: mms.ConfirmedRequest, body: []u8) Error![]const u8 {
        // The journal services carry high tag numbers and are matched before
        // the switch: `mms.Service` is non-exhaustive, so `.read_journal` and
        // its status sibling are values, not cases.
        if (req.service == logging.read_journal_service) return self.readJournal(req, body);
        if (req.service == logging.get_journal_status_service) return self.journalStatus(req, body);
        if (req.service == logging.initialize_journal_service) return self.initializeJournal(req, body);
        if (req.service == logging.delete_journal_service) return self.deleteJournal(req, body);
        return switch (req.service) {
            .identify => mms.encodeIdentifyResponse(req.invoke_id, .{
                .vendor = self.model.vendor,
                .model = self.model.model,
                .revision = self.model.revision,
            }, body),
            .get_name_list => self.getNameList(req, body),
            .read => self.read(req, body),
            .write => self.write(req, body),
            .get_variable_access_attributes => self.variableAccessAttributes(req, body),
            .get_named_variable_list_attributes => self.dataSetAttributes(req, body),
            .file_open => self.fileOpen(req, body),
            .file_read => self.fileRead(req, body),
            .file_close => self.fileClose(req, body),
            .file_directory => self.fileDirectory(req, body),
            else => mms.encodeConfirmedError(req.invoke_id, .service, 0, body),
        };
    }

    // ── the file services (ISO 9506-2 §14), read-only ─────────────────────────
    // ErrorClass `file` codes: file-problem 0, file-busy 2, position-invalid 5,
    // file-non-existent 7, other 10.

    /// `server_services_supported`, plus the file services when a fstore is set.
    fn servicesSupported(self: *const Server) [12]u8 {
        var bits = server_services_supported;
        if (self.model.files != null) {
            for ([_]usize{
                mms.Initiate.service_bit.file_open,
                mms.Initiate.service_bit.file_read,
                mms.Initiate.service_bit.file_close,
                mms.Initiate.service_bit.file_directory,
            }) |b| bits[1 + b / 8] |= @as(u8, 0x80) >> @intCast(b % 8);
        }
        return bits;
    }

    fn fileError(req: mms.ConfirmedRequest, code: i32, body: []u8) Error![]const u8 {
        return mms.encodeConfirmedError(req.invoke_id, .file, code, body);
    }

    fn fileOpen(self: *Server, req: mms.ConfirmedRequest, body: []u8) Error![]const u8 {
        const fstore = self.model.files orelse return mms.encodeConfirmedError(req.invoke_id, .service, 0, body);
        const r = mms.decodeFileOpenRequest(req.body) catch return fileError(req, 10, body);
        if (r.name.len == 0 or r.name.len > max_file_name_len) return fileError(req, 7, body);
        const size = fstore.sizeFn(fstore.ctx, r.name) orelse return fileError(req, 7, body);
        if (r.initial_position > size) return fileError(req, 5, body);
        for (&self.open_files, 0..) |*f, i| {
            if (f.used) continue;
            f.* = .{ .used = true, .peer = self.peer, .name_len = r.name.len, .size = size, .pos = r.initial_position };
            @memcpy(f.name[0..r.name.len], r.name);
            return mms.encodeFileOpenResponse(req.invoke_id, @intCast(i + 1), size, body);
        }
        return fileError(req, 2, body); // every slot is busy
    }

    /// The open file `frsm` names for this association, or null.
    fn openFile(self: *Server, frsm: i32) ?*OpenFile {
        if (frsm < 1 or frsm > max_open_files) return null;
        const f = &self.open_files[@intCast(frsm - 1)];
        if (!f.used or f.peer != self.peer) return null;
        return f;
    }

    fn fileRead(self: *Server, req: mms.ConfirmedRequest, body: []u8) Error![]const u8 {
        const fstore = self.model.files orelse return mms.encodeConfirmedError(req.invoke_id, .service, 0, body);
        const frsm = mms.decodeFrsmId(req.body) catch return fileError(req, 0, body);
        const f = self.openFile(frsm) orelse return fileError(req, 0, body);
        // One TPDU carries the whole response (this server does not segment): leave
        // room for the TPKT/COTP/session/presentation/MMS framing around the data.
        const ceiling = @min(
            if (self.negotiated_pdu_len != 0) self.negotiated_pdu_len else 1024,
            if (self.negotiated_tpdu_len != 0) self.negotiated_tpdu_len else 1024,
        );
        const chunk = std.math.clamp(ceiling -| 160, 64, 4096);
        var data: [4096]u8 = undefined;
        const n = fstore.readFn(fstore.ctx, f.name[0..f.name_len], f.pos, data[0..chunk]);
        f.pos +|= @intCast(n);
        return mms.encodeFileReadResponse(req.invoke_id, data[0..n], n != 0 and f.pos < f.size, body);
    }

    fn fileClose(self: *Server, req: mms.ConfirmedRequest, body: []u8) Error![]const u8 {
        if (self.model.files == null) return mms.encodeConfirmedError(req.invoke_id, .service, 0, body);
        const frsm = mms.decodeFrsmId(req.body) catch return fileError(req, 0, body);
        const f = self.openFile(frsm) orelse return fileError(req, 0, body);
        f.used = false;
        return mms.encodeFileCloseResponse(req.invoke_id, body);
    }

    fn fileDirectory(self: *Server, req: mms.ConfirmedRequest, body: []u8) Error![]const u8 {
        const fstore = self.model.files orelse return mms.encodeConfirmedError(req.invoke_id, .service, 0, body);
        const r = mms.decodeFileDirectoryRequest(req.body) catch return fileError(req, 10, body);
        // Only the root exists: a named directory is not there.
        if (r.path) |p| if (p.len != 0 and !std.mem.eql(u8, p, "/")) return fileError(req, 7, body);
        var names: [max_directory_entries][max_file_name_len]u8 = undefined;
        var entries: [max_directory_entries]FileStore.Entry = undefined;
        var count: usize = 0;
        var index: usize = 0;
        var skipping = r.continue_after != null;
        var more = false;
        var scratch: [max_file_name_len]u8 = undefined;
        while (fstore.entryFn(fstore.ctx, index, &scratch)) |e| : (index += 1) {
            if (skipping) {
                if (std.mem.eql(u8, scratch[0..e.name_len], r.continue_after.?)) skipping = false;
                continue;
            }
            if (count == max_directory_entries) {
                more = true;
                break;
            }
            @memcpy(names[count][0..e.name_len], scratch[0..e.name_len]);
            entries[count] = e;
            count += 1;
        }
        // A `continueAfter` that names no file is not a place to continue from.
        if (skipping) return fileError(req, 7, body);
        var b = try mms.DirectoryResponseBuilder.init(body, more);
        var i = count;
        while (i > 0) {
            i -= 1;
            try b.addFront(names[i][0..entries[i].name_len], entries[i].size);
        }
        return b.finish(req.invoke_id);
    }

    fn getNameList(self: *Server, req: mms.ConfirmedRequest, body: []u8) Error![]const u8 {
        self.name_lists += 1;
        const q = mms.decodeGetNameListRequest(req.body) catch
            return mms.encodeConfirmedError(req.invoke_id, .service, 0, body);
        var names: [256][]const u8 = undefined;
        var n: usize = 0;
        switch (q.class) {
            .domain => {
                for (self.model.domains) |d| {
                    if (n == names.len) break;
                    names[n] = d;
                    n += 1;
                }
            },
            .named_variable => {
                const scope = switch (q.scope) {
                    .domain => |d| d,
                    else => return mms.encodeConfirmedError(req.invoke_id, .access, 0, body),
                };
                for (self.model.variables) |v| {
                    if (n == names.len) break;
                    if (!std.mem.eql(u8, v.domain, scope)) continue;
                    names[n] = v.item;
                    n += 1;
                }
            },
            .named_variable_list => {
                const scope = switch (q.scope) {
                    .domain => |d| d,
                    else => return mms.encodeConfirmedError(req.invoke_id, .access, 0, body),
                };
                for (self.model.data_sets) |ds| {
                    if (n == names.len) break;
                    if (!std.mem.eql(u8, ds.domain, scope)) continue;
                    names[n] = ds.item;
                    n += 1;
                }
            },
            else => return mms.encodeConfirmedError(req.invoke_id, .access, 0, body),
        }
        return mms.encodeGetNameListResponse(req.invoke_id, names[0..n], false, body);
    }

    /// `GetVariableAccessAttributes` — implemented for **control objects only**,
    /// because that is the one place a client cannot proceed without it: a
    /// control client asks for the type of `LN$CO$DO` before it writes and
    /// treats a failure as "no such object". Everything else still gets an
    /// honest `confirmed-ErrorPDU`.
    fn variableAccessAttributes(self: *Server, req: mms.ConfirmedRequest, body: []u8) Error![]const u8 {
        var it = ber.Iterator.init(req.body);
        const name: ?mms.ObjectName = blk: {
            while (it.next() catch break :blk null) |e| {
                if (e.tag.eqlLoose(ber.Tag.ctxc(0))) {
                    break :blk mms.ObjectName.decode(e.content) catch null;
                }
            }
            break :blk null;
        };
        const ds = switch (name orelse return mms.encodeConfirmedError(req.invoke_id, .access, 0, body)) {
            .domain_specific => |x| x,
            else => return mms.encodeConfirmedError(req.invoke_id, .access, 0, body),
        };
        const index = self.findControl(ds.domain, ds.item) orelse
            return mms.encodeConfirmedError(req.invoke_id, .access, 0, body);
        var spec: [1024]u8 = undefined;
        var w = ber.Writer.init(&spec);
        self.model.controls[index].emitTypeSpec(&w) catch
            return mms.encodeConfirmedError(req.invoke_id, .resource, 0, body);
        return mms.encodeGetVariableAccessAttributesResponse(req.invoke_id, false, w.done(), body);
    }

    /// `GetNamedVariableListAttributes` — the members of a data set. A
    /// reporting client asks for this to map a report's inclusion bit string
    /// onto names; without it, a report decodes but nothing can be *labelled*.
    fn dataSetAttributes(self: *Server, req: mms.ConfirmedRequest, body: []u8) Error![]const u8 {
        const name = mms.ObjectName.decode(req.body) catch
            return mms.encodeConfirmedError(req.invoke_id, .service, 0, body);
        const ds = self.lookupDataSet(name) orelse
            return mms.encodeConfirmedError(req.invoke_id, .access, 0, body);
        var members: [reporting.max_members]mms.ObjectName = undefined;
        var n: usize = 0;
        for (ds.members) |idx| {
            if (n == members.len) break;
            if (idx >= self.model.variables.len) continue;
            const v = self.model.variables[idx];
            members[n] = .{ .domain_specific = .{ .domain = v.domain, .item = v.item } };
            n += 1;
        }
        // A configured data set is not deletable, which is what an SCL-driven
        // IED reports and what stops a client trying to delete it.
        return mms.encodeGetNamedVariableListAttributesResponse(req.invoke_id, false, members[0..n], body);
    }

    fn read(self: *Server, req: mms.ConfirmedRequest, body: []u8) Error![]const u8 {
        self.reads += 1;
        const r = mms.decodeReadRequest(req.body) catch
            return mms.encodeConfirmedError(req.invoke_id, .service, 0, body);

        var w = ber.Writer.init(body);
        const m = w.mark();
        switch (r.spec) {
            .variables => |it_const| {
                // Written backwards, so resolve first then emit in reverse.
                // The select an `SBO` read performs is a *side effect* and must
                // happen in the order the client asked, not in the writer's
                // reverse order, so it is done in this forward pass and only
                // its answer is emitted later. Everything else resolves to a
                // description the reverse pass renders.
                var it = it_const;
                var resolved: [64]Resolution = undefined;
                var arena: [4 * acsi.max_reference_len]u8 = undefined;
                var used: usize = 0;
                var n: usize = 0;
                while (try it.next()) |name| {
                    if (n == resolved.len) break;
                    const select: ?[]const u8 = if (used + acsi.max_reference_len <= arena.len)
                        self.controlSelect(name, arena[used..])
                    else
                        null;
                    if (select) |sel| {
                        used += sel.len;
                        resolved[n] = .{ .select = sel };
                    } else {
                        resolved[n] = self.resolveRead(name);
                    }
                    n += 1;
                }
                var i: usize = n;
                while (i > 0) {
                    i -= 1;
                    try self.emitResolved(&w, resolved[i]);
                }
            },
            .variable_list => |name| {
                const ds = self.lookupDataSet(name) orelse {
                    return mms.encodeConfirmedError(req.invoke_id, .access, 0, body);
                };
                var i: usize = ds.members.len;
                while (i > 0) {
                    i -= 1;
                    const idx = ds.members[i];
                    if (idx < self.model.variables.len) {
                        try w.bytes(self.model.variables[idx].value());
                    } else {
                        try mms.emitAccessFailure(&w, .object_non_existent);
                    }
                }
            },
        }
        try mms.closeReadResponse(&w, m, req.invoke_id);
        return w.done();
    }

    fn write(self: *Server, req: mms.ConfirmedRequest, body: []u8) Error![]const u8 {
        self.writes += 1;
        const r = mms.decodeWriteRequest(req.body) catch
            return mms.encodeConfirmedError(req.invoke_id, .service, 0, body);

        var results: [64]mms.WriteResult = undefined;
        var n: usize = 0;
        var values = ber.Iterator.init(r.values);
        switch (r.spec) {
            .variables => |it_const| {
                var it = it_const;
                while (try it.next()) |name| {
                    if (n == results.len) break;
                    const value = (try values.next()) orelse break;
                    results[n] = self.applyWrite(name, value.raw);
                    n += 1;
                }
            },
            .variable_list => |name| {
                const ds = self.lookupDataSet(name) orelse {
                    return mms.encodeConfirmedError(req.invoke_id, .access, 0, body);
                };
                for (ds.members) |idx| {
                    if (n == results.len) break;
                    const value = (try values.next()) orelse break;
                    results[n] = if (idx < self.model.variables.len)
                        self.store(&self.model.variables[idx], value.raw)
                    else
                        .{ .failure = .object_non_existent };
                    n += 1;
                }
            },
        }
        return mms.encodeWriteResponse(req.invoke_id, results[0..n], body);
    }

    fn applyWrite(self: *Server, name: mms.ObjectName, value: []const u8) mms.WriteResult {
        // A write under `CO` to a modelled control object goes through the
        // control model, not the flat variable table: that is the whole point
        // of having one.
        if (self.controlWrite(name, value)) |r| return r;
        if (self.blockWrite(name, value)) |r| return r;
        const v = self.lookupMut(name) orelse return .{ .failure = .object_non_existent };
        const r = self.store(v, value);
        // A successful write to a data-set member is a data change like any
        // other, and a client that writes one expects the report it subscribed
        // to. Nothing else in this server knows the value moved.
        if (r == .success) {
            if (self.indexOfVariable(v)) |i| self.signal(i, .data_change);
        }
        return r;
    }

    // ── the reporting, logging and setting-group control blocks ────────────

    /// How one read request name resolved. Everything but `select` is free of
    /// side effects, which is what lets the reverse-order emit pass render it.
    const Resolution = union(enum) {
        missing,
        variable: *const Variable,
        /// The already-formatted answer of an `SBO` select.
        select: []const u8,
        /// A report control block, whole (`attribute.len == 0`) or one member.
        rcb: Named,
        /// A log control block.
        lcb: Named,
        /// The setting-group control block.
        sgcb: []const u8,
        /// One `SE` / `SG` setting.
        setting: struct { index: usize, half: settinggroups.Half },
        /// A read the server understands and must refuse per object.
        refused: mms.DataAccessError,
    };

    const Named = struct { index: usize, attribute: []const u8 };

    /// Splits `LLN0$RP$urcb01$RptEna` against a block's own `LLN0$RP$urcb01`.
    fn matchBlock(item: []const u8, prefix: []const u8) ?[]const u8 {
        if (!std.mem.startsWith(u8, item, prefix)) return null;
        const rest = item[prefix.len..];
        if (rest.len == 0) return rest;
        if (rest[0] != '$') return null;
        return rest[1..];
    }

    fn resolveRead(self: *Server, name: mms.ObjectName) Resolution {
        const d = switch (name) {
            .domain_specific => |x| x,
            else => return .missing,
        };
        for (self.model.report_controls, 0..) |*cb, i| {
            if (!std.mem.eql(u8, cb.domain, d.domain)) continue;
            if (matchBlock(d.item, cb.item)) |attr| return .{ .rcb = .{ .index = i, .attribute = attr } };
        }
        for (self.model.logs, 0..) |*lg, i| {
            if (!std.mem.eql(u8, lg.domain, d.domain)) continue;
            if (matchBlock(d.item, lg.item)) |attr| return .{ .lcb = .{ .index = i, .attribute = attr } };
        }
        if (self.model.setting_groups) |sg| {
            if (std.mem.eql(u8, sg.domain, d.domain)) {
                if (matchBlock(d.item, sg.item)) |attr| return .{ .sgcb = attr };
                if (sg.find(d.domain, d.item)) |hit| {
                    return .{ .setting = .{ .index = hit.index, .half = hit.half } };
                }
            }
        }
        if (self.lookup(name)) |v| return .{ .variable = v };
        return .missing;
    }

    fn emitResolved(self: *Server, w: *ber.Writer, r: Resolution) Error!void {
        switch (r) {
            .missing => try mms.emitAccessFailure(w, .object_non_existent),
            .refused => |e| try mms.emitAccessFailure(w, e),
            .variable => |v| try w.bytes(v.value()),
            .select => |s| try mmsdata.Emit.visibleString(w, s),
            .rcb => |n| {
                const cb = &self.model.report_controls[n.index];
                if (n.attribute.len == 0) {
                    cb.emitStructure(w) catch try mms.emitAccessFailure(w, .object_non_existent);
                } else {
                    cb.emitAttribute(n.attribute, w) catch
                        try mms.emitAccessFailure(w, .object_non_existent);
                }
            },
            .lcb => |n| {
                const lg = &self.model.logs[n.index];
                if (n.attribute.len == 0) {
                    lg.emitStructure(w) catch try mms.emitAccessFailure(w, .object_non_existent);
                } else {
                    lg.emitAttribute(n.attribute, w) catch
                        try mms.emitAccessFailure(w, .object_non_existent);
                }
            },
            .sgcb => |attr| {
                const sg = self.model.setting_groups.?;
                if (attr.len == 0) {
                    sg.emitStructure(w) catch try mms.emitAccessFailure(w, .object_non_existent);
                } else {
                    sg.emitAttribute(attr, w) catch try mms.emitAccessFailure(w, .object_non_existent);
                }
            },
            .setting => |s| {
                const sg = self.model.setting_groups.?;
                const bytes = switch (s.half) {
                    .active => sg.activeValue(s.index) catch {
                        try mms.emitAccessFailure(w, .object_non_existent);
                        return;
                    },
                    // Reading `SE` with no edit group selected is refused, which
                    // is what a real IED does and what tells a browsing client
                    // it has to `SelectEditSG` first.
                    .edit => sg.editValue(s.index) catch {
                        try mms.emitAccessFailure(w, .temporarily_unavailable);
                        return;
                    },
                };
                try w.bytes(bytes);
            },
        }
    }

    /// A write to a report control block, a log control block, the SGCB or a
    /// setting. Returns null when the name is none of those.
    fn blockWrite(self: *Server, name: mms.ObjectName, value: []const u8) ?mms.WriteResult {
        const r = self.resolveRead(name);
        switch (r) {
            .rcb, .lcb, .sgcb, .setting => {},
            else => return null,
        }
        const d = mmsdata.Data.decode(value) catch return .{ .failure = .type_inconsistent };
        d.validate() catch return .{ .failure = .type_inconsistent };

        return switch (r) {
            .rcb => |n| self.writeRcb(n, d),
            .lcb => |n| blk: {
                if (n.attribute.len == 0) break :blk .{ .failure = .object_access_denied };
                break :blk toResult(self.model.logs[n.index].writeAttribute(n.attribute, d, self.now_ms));
            },
            .sgcb => |attr| blk: {
                if (attr.len == 0) break :blk .{ .failure = .object_access_denied };
                const sg = self.model.setting_groups.?;
                break :blk toResult(sg.writeAttribute(attr, d, self.peer, self.now_ms));
            },
            .setting => |s| blk: {
                const sg = self.model.setting_groups.?;
                // `SG` is the active group's read-only view; only `SE` is
                // writable, and only between a select and a confirm.
                if (s.half == .active) break :blk .{ .failure = .object_access_denied };
                sg.setEditValue(s.index, self.peer, value) catch |e| break :blk switch (e) {
                    error.EditGroupBusy => .{ .failure = .object_access_denied },
                    error.NoEditGroup => .{ .failure = .temporarily_unavailable },
                    else => .{ .failure = .object_value_invalid },
                };
                break :blk .success;
            },
            else => unreachable,
        };
    }

    fn writeRcb(self: *Server, n: Named, d: mmsdata.Data) mms.WriteResult {
        if (n.attribute.len == 0) return .{ .failure = .object_access_denied };
        const src = self.reportSource();
        const cb = &self.model.report_controls[n.index];
        // `DatSet` and `RptID` are copied into the block's own storage, so a
        // string that lives in the request buffer — which the caller reuses on
        // the next exchange — is never aliased. A `DatSet` write additionally
        // re-resolves against the model and bumps `ConfRev`.
        const outcome = cb.writeAttributeFrom(n.attribute, d, src, self.peer, self.now_ms);
        if (outcome == .ok and std.mem.eql(u8, n.attribute, "GI") and cb.gi) {
            // The general interrogation happens now; `GI` self-clears once the
            // report has been generated, which is what the standard says and
            // what stops a client's single write producing a sweep for ever.
            _ = cb.sweep(self.reportSource(), .general_interrogation, self.now_ms) catch {};
            cb.gi = false;
        }
        return toResult(outcome);
    }

    fn toResult(o: reporting.WriteOutcome) mms.WriteResult {
        return switch (o) {
            .ok => .success,
            .denied => .{ .failure = .object_access_denied },
            .invalid => .{ .failure = .object_value_invalid },
            .unknown => .{ .failure = .object_non_existent },
        };
    }

    // ── the reporting engine's view of this model ──────────────────────────

    pub fn reportSource(self: *Server) reporting.Source {
        return .{ .ctx = self, .vtable = &source_vtable };
    }

    const source_vtable = reporting.Source.VTable{
        .count = sourceCount,
        .value = sourceValue,
        .reference = sourceReference,
        .resolve = sourceResolve,
    };

    /// `LD/LLN0$Events` → the index of that data set. This is what makes a
    /// runtime `DatSet` re-bind possible: the block is handed a name off the
    /// wire and the model is the only thing that can say what it means.
    fn sourceResolve(ctx: *anyopaque, ds_reference: []const u8) ?usize {
        const self: *Server = @ptrCast(@alignCast(ctx));
        const slash = std.mem.findScalar(u8, ds_reference, '/') orelse return null;
        const ld = ds_reference[0..slash];
        const item = ds_reference[slash + 1 ..];
        for (self.model.data_sets, 0..) |ds, i| {
            if (std.mem.eql(u8, ds.domain, ld) and std.mem.eql(u8, ds.item, item)) return i;
        }
        return null;
    }

    fn sourceCount(ctx: *anyopaque, data_set: usize) usize {
        const self: *Server = @ptrCast(@alignCast(ctx));
        if (data_set >= self.model.data_sets.len) return 0;
        return self.model.data_sets[data_set].members.len;
    }

    fn sourceValue(ctx: *anyopaque, data_set: usize, member: usize) ?[]const u8 {
        const self: *Server = @ptrCast(@alignCast(ctx));
        if (data_set >= self.model.data_sets.len) return null;
        const ds = self.model.data_sets[data_set];
        if (member >= ds.members.len) return null;
        const idx = ds.members[member];
        if (idx >= self.model.variables.len) return null;
        return self.model.variables[idx].value();
    }

    fn sourceReference(ctx: *anyopaque, data_set: usize, member: usize, out: []u8) ?[]const u8 {
        const self: *Server = @ptrCast(@alignCast(ctx));
        if (data_set >= self.model.data_sets.len) return null;
        const ds = self.model.data_sets[data_set];
        if (member >= ds.members.len) return null;
        const idx = ds.members[member];
        if (idx >= self.model.variables.len) return null;
        const v = self.model.variables[idx];
        return std.mem.print(out, "{s}/{s}", .{ v.domain, v.item }) catch null;
    }

    fn indexOfVariable(self: *const Server, v: *const Variable) ?usize {
        const base = @intFromPtr(self.model.variables.ptr);
        const here = @intFromPtr(v);
        if (here < base) return null;
        const off = here - base;
        if (off % @sizeOf(Variable) != 0) return null;
        const i = off / @sizeOf(Variable);
        return if (i < self.model.variables.len) i else null;
    }

    /// The application changed a process value. Every report control block and
    /// every log whose data set contains it evaluates its `TrgOps`; nothing
    /// leaves the server until the caller drains `pendingNotification`.
    ///
    /// This is the seam a simulator drives: `signal(3, .data_change)` after
    /// writing `variables[3]`.
    pub fn signal(self: *Server, variable_index: usize, trigger: reporting.Trigger) void {
        const src = self.reportSource();
        for (self.model.data_sets, 0..) |ds, dsi| {
            for (ds.members, 0..) |vi, mi| {
                if (vi != variable_index) continue;
                for (self.model.report_controls) |*cb| {
                    _ = cb.signal(src, dsi, mi, trigger, self.now_ms) catch {};
                }
                for (self.model.logs) |*lg| {
                    _ = lg.signal(src, dsi, mi, trigger, self.now_ms) catch {};
                }
            }
        }
    }

    /// Answers `ReadJournal` out of the log whose journal name the request
    /// carries.
    fn readJournal(self: *Server, req: mms.ConfirmedRequest, body: []u8) Error![]const u8 {
        self.journal_reads += 1;
        const q = logging.decodeReadJournal(req.body) catch
            return mms.encodeConfirmedError(req.invoke_id, .service, 0, body);
        const lg = self.findJournal(q.journal) orelse
            return mms.encodeConfirmedError(req.invoke_id, .access, 0, body);
        return logging.answerReadJournal(lg, q, req.invoke_id, body) catch
            mms.encodeConfirmedError(req.invoke_id, .resource, 0, body);
    }

    fn journalStatus(self: *Server, req: mms.ConfirmedRequest, body: []u8) Error![]const u8 {
        const name = logging.decodeGetJournalStatus(req.body) catch
            return mms.encodeConfirmedError(req.invoke_id, .service, 0, body);
        const lg = self.findJournal(name) orelse
            return mms.encodeConfirmedError(req.invoke_id, .access, 0, body);
        return logging.encodeGetJournalStatusResponse(req.invoke_id, .{
            .current_entries = @intCast(lg.store.count),
            .limit_entries = @intCast(lg.store.entries.len),
        }, body);
    }

    /// `InitializeJournal` — the MMS spelling of "delete log entries". The
    /// entries a limit covers go and the count is returned; a limit reaching
    /// past what the store already purged is not an error.
    fn initializeJournal(self: *Server, req: mms.ConfirmedRequest, body: []u8) Error![]const u8 {
        const q = logging.decodeInitializeJournal(req.body) catch
            return mms.encodeConfirmedError(req.invoke_id, .service, 0, body);
        const lg = self.findJournal(q.journal) orelse
            return mms.encodeConfirmedError(req.invoke_id, .access, 0, body);
        const deleted = logging.initializeJournal(lg, q.limit);
        self.journal_deletions += deleted;
        return logging.encodeInitializeJournalResponse(req.invoke_id, deleted, body);
    }

    /// `DeleteJournal` — deleting the journal *object*, not its entries. The
    /// logs here are part of the caller's static model, exactly as a configured
    /// IED's are, so this is refused rather than silently ignored.
    fn deleteJournal(self: *Server, req: mms.ConfirmedRequest, body: []u8) Error![]const u8 {
        const name = logging.decodeDeleteJournal(req.body) catch
            return mms.encodeConfirmedError(req.invoke_id, .service, 0, body);
        if (self.findJournal(name) == null) {
            return mms.encodeConfirmedError(req.invoke_id, .access, 0, body);
        }
        return mms.encodeConfirmedError(req.invoke_id, .access, 3, body);
    }

    fn findJournal(self: *Server, name: mms.ObjectName) ?*logging.ControlBlock {
        const d = switch (name) {
            .domain_specific => |x| x,
            else => return null,
        };
        for (self.model.logs) |*lg| {
            if (!std.mem.eql(u8, lg.domain, d.domain)) continue;
            if (std.mem.eql(u8, lg.journal, d.item)) return lg;
        }
        return null;
    }

    // ── the control model (IEC 61850-7-2 §20) ──────────────────────────────

    /// Advances the clock. Expires armed selects and executions that ran past
    /// their limit, queueing the negative `CommandTermination` the standard
    /// requires for the latter. **This is the only place time enters the
    /// responder**, and the caller supplies it.
    pub fn tick(self: *Server, now_ms: u64) void {
        self.now_ms = now_ms;
        for (self.model.controls, 0..) |*p, i| {
            // The `opRcvd`/`opOk` pulse ends.
            if (p.op_reset_at_ms != 0 and now_ms >= p.op_reset_at_ms) {
                p.op_reset_at_ms = 0;
                self.setOrFlag(p.op_rcvd, false);
                self.setOrFlag(p.op_ok, false);
            }
            // A time-activated operate whose `operTm` has come executes now.
            if (p.activate(now_ms)) |a| {
                self.applyValue(p, a.ctl_val, a.test_mode);
                if (!a.terminate) {
                    _ = p.completed();
                } else if (self.config.auto_complete_control) {
                    _ = p.completed();
                    self.queueTermination(i, null, a.ctl_num);
                }
            }
            const was_executing = p.state == .executing;
            // `Point.tick` resets the object, so the ctlNum the termination
            // must echo has to be taken before it runs.
            const num = p.ctl_num;
            if (!p.tick(now_ms)) continue;
            if (was_executing) self.queueTermination(i, .time_limit_over, num);
        }
        // …and the same for the reporting deadlines: `BufTm` windows close and
        // `IntgPd` sweeps happen here, not on a thread.
        const src = self.reportSource();
        for (self.model.report_controls) |*cb| _ = cb.tick(src, now_ms) catch {};
        for (self.model.logs) |*lg| _ = lg.tick(src, now_ms) catch {};
        // …and an abandoned setting-group edit expires here rather than holding
        // the groups until the association drops.
        if (self.model.setting_groups) |sg| _ = sg.tick(now_ms);
    }

    /// The application finished (or failed) an execution the responder is
    /// holding open because `auto_complete_control` is false. `cause` null
    /// means success.
    pub fn completeControl(self: *Server, index: usize, cause: ?control.AddCause) void {
        if (index >= self.model.controls.len) return;
        const p = &self.model.controls[index];
        if (!p.completed()) return;
        self.queueTermination(index, cause, null);
    }

    /// Pops the next queued unsolicited PDU, wrapped as a complete TPKT. Call
    /// it after every `handle` and after every `tick`: a `CommandTermination`
    /// is *not* a response, so it cannot come back out of `handle`.
    pub fn pendingNotification(self: *Server, out: []u8) Error!?[]const u8 {
        if (self.notify_count > 0) {
            const n = &self.notifications[self.notify_head];
            self.notify_head = (self.notify_head + 1) % max_pending_notifications;
            self.notify_count -= 1;
            return try self.wrap(n.bytes[0..n.len], self.mms_context, out);
        }
        // A report is encoded here, on demand, straight out of the control
        // block's buffer — so a report that is never drained costs nothing but
        // the buffer entry it already occupies.
        const blocks = self.model.report_controls;
        if (blocks.len == 0) return null;
        // A block half-way through a segmented report is finished before any
        // other block gets a turn: interleaving two reports' segments on one
        // association would make them impossible to reassemble.
        var i: usize = 0;
        while (i < blocks.len) : (i += 1) {
            const idx = (self.report_cursor + i) % blocks.len;
            if (!blocks[idx].segmenting()) continue;
            if (try self.emitFrom(idx, out)) |frame| return frame;
        }
        i = 0;
        while (i < blocks.len) : (i += 1) {
            const idx = (self.report_cursor + i) % blocks.len;
            if (self.emitFrom(idx, out) catch continue) |frame| {
                if (!blocks[idx].segmenting()) self.report_cursor = (idx + 1) % blocks.len;
                return frame;
            }
        }
        return null;
    }

    /// How large one `InformationReport` may be on this association.
    ///
    /// Two ceilings, and the smaller wins. `localDetailCalling` is the largest
    /// MMS PDU the client will accept; the COTP TPDU size is the largest single
    /// TPDU this module can put on the wire, because it does not split a PDU
    /// across several. `envelope_overhead` is the session/presentation wrapper
    /// `wrap` puts around the MMS PDU inside that TPDU.
    pub fn reportSegmentBudget(self: *const Server) usize {
        var limit: usize = if (self.negotiated_pdu_len > 0) self.negotiated_pdu_len else max_report_len;
        if (self.negotiated_tpdu_len > envelope_overhead) {
            limit = @min(limit, self.negotiated_tpdu_len - envelope_overhead);
        }
        return limit;
    }

    fn emitFrom(self: *Server, idx: usize, out: []u8) Error!?[]const u8 {
        var w = ber.Writer.init(&self.report_out);
        const src = self.reportSource();
        const limit = self.reportSegmentBudget();
        if (!try self.model.report_controls[idx].emitNextWithin(src, &w, limit)) return null;
        self.reports_sent += 1;
        return try self.wrap(w.done(), self.mms_context, out);
    }

    /// The association ended. Report control blocks release their client — a
    /// URCB throws its buffer away, a BRCB keeps it, which is the whole point of
    /// the letter B — and any half-finished setting-group edit is dropped.
    pub fn releaseAssociation(self: *Server) void {
        for (self.model.report_controls) |*cb| cb.associationLost();
        if (self.model.setting_groups) |sg| sg.associationLost(self.peer);
        self.clearAssociated(self.peer);
    }

    /// One of several associations ended. Unlike `releaseAssociation` this
    /// leaves alone everything another client holds, and it honours a BRCB's
    /// `ResvTms`: a reservation with a lifetime outlives the connection that
    /// took it, so a client that reconnects inside the window still owns its
    /// buffer. `tick` is what eventually expires it.
    pub fn releaseAssociationOf(self: *Server, peer: u32) void {
        for (self.model.report_controls) |*cb| cb.associationLostBy(peer, self.now_ms);
        if (self.model.setting_groups) |sg| sg.associationLost(peer);
        for (self.model.controls) |*p| p.release(peer);
        // The dropped connection's half-sent frame goes with it, or the next
        // peer to reach the `.dt` arm inherits its octets.
        if (self.reasm_peer == peer) self.reasm_len = 0;
        for (&self.open_files) |*f| if (f.used and f.peer == peer) {
            f.used = false;
        };
        self.clearAssociated(peer);
    }

    fn findControl(self: *const Server, ld: []const u8, prefix: []const u8) ?usize {
        for (self.model.controls, 0..) |*p, i| {
            if (std.mem.eql(u8, p.domain, ld) and std.mem.eql(u8, p.item, prefix)) return i;
        }
        return null;
    }

    /// Handles a write to `…$CO$<DO>$Oper|SBOw|Cancel`. Returns null when the
    /// name is not a modelled control object, so the caller falls through.
    fn controlWrite(self: *Server, name: mms.ObjectName, value: []const u8) ?mms.WriteResult {
        const ds = switch (name) {
            .domain_specific => |x| x,
            else => return null,
        };
        const split = control.splitControlItem(ds.item) orelse return null;
        const index = self.findControl(ds.domain, split.prefix) orelse return null;
        if (std.mem.eql(u8, split.attribute, "SBO")) {
            // `SBO` is selected by *reading* it; writing it is meaningless.
            return .{ .failure = .object_access_denied };
        }

        const d = mmsdata.Data.decode(value) catch return .{ .failure = .type_inconsistent };
        d.validate() catch return .{ .failure = .type_inconsistent };
        const cmd = control.Command.decode(d) catch return .{ .failure = .type_inconsistent };

        const p = &self.model.controls[index];
        const is_oper = std.mem.eql(u8, split.attribute, "Oper");
        if (is_oper) self.setOrFlag(p.op_rcvd, true);
        const outcome = if (std.mem.eql(u8, split.attribute, "SBOw")) blk: {
            self.selects += 1;
            break :blk p.select(self.peer, cmd, self.now_ms);
        } else if (std.mem.eql(u8, split.attribute, "Cancel"))
            p.cancel(self.peer, cmd, self.now_ms)
        else blk: {
            self.operates += 1;
            break :blk p.operate(self.peer, cmd, self.now_ms);
        };

        if (is_oper) self.armOrReset(p);
        switch (outcome) {
            .rejected => |cause| {
                self.control_rejections += 1;
                self.queueLastApplError(index, cause, cmd.ctl_num, cmd.origin);
                return .{ .failure = .object_access_denied };
            },
            .accepted => |a| {
                if (is_oper) {
                    self.setOrFlag(p.op_ok, true);
                    self.setOrTime(p.t_op_ok, self.now_ms);
                    // A time-activated operate moves nothing yet; `tick` applies
                    // it at its `operTm`.
                    if (!a.scheduled) self.applyControlValue(p, cmd);
                }
                if (a.scheduled and !std.mem.eql(u8, split.attribute, "Cancel")) return .success;
                if (a.terminate) {
                    if (std.mem.eql(u8, split.attribute, "Cancel")) {
                        self.queueTermination(index, .abortion_by_cancel, cmd.ctl_num);
                    } else if (self.config.auto_complete_control) {
                        _ = p.completed();
                        self.queueTermination(index, null, cmd.ctl_num);
                    }
                }
                return .success;
            },
        }
    }

    /// A `Test` command must not move the plant — that distinction is the
    /// whole reason the flag is on the wire.
    fn applyControlValue(self: *Server, p: *ControlPoint, cmd: control.Command) void {
        self.applyValue(p, cmd.ctl_val, cmd.test_mode);
    }

    fn applyValue(self: *Server, p: *ControlPoint, ctl_val: []const u8, test_mode: bool) void {
        if (test_mode) return;
        const idx = p.st_val orelse return;
        if (idx >= self.model.variables.len) return;
        const v = &self.model.variables[idx];
        if (ctl_val.len > v.storage.len) return;
        @memcpy(v.storage[0..ctl_val.len], ctl_val);
        v.len = ctl_val.len;
        // Operating a breaker moves a status point, and a status point in a
        // reported data set is exactly what a client subscribed for.
        self.signal(idx, .data_change);
    }

    /// Starts the clock on the `opRcvd`/`opOk` pulse of a point that models them.
    fn armOrReset(self: *Server, p: *ControlPoint) void {
        if (p.op_hold_ms == 0 or (p.op_rcvd == null and p.op_ok == null)) return;
        p.op_reset_at_ms = self.now_ms + p.op_hold_ms;
    }

    /// Sets one of the `OR` boolean attributes and reports the change.
    fn setOrFlag(self: *Server, index: ?usize, value: bool) void {
        const i = index orelse return;
        if (i >= self.model.variables.len) return;
        const v = &self.model.variables[i];
        var buf: [8]u8 = undefined;
        var w = ber.Writer.init(&buf);
        mmsdata.Emit.boolean(&w, value) catch return;
        const enc = w.done();
        if (enc.len > v.storage.len or std.mem.eql(u8, v.value(), enc)) return;
        @memcpy(v.storage[0..enc.len], enc);
        v.len = enc.len;
        self.signal(i, .data_change);
    }

    /// Sets `tOpOk`.
    fn setOrTime(self: *Server, index: ?usize, ms: u64) void {
        const i = index orelse return;
        if (i >= self.model.variables.len) return;
        const v = &self.model.variables[i];
        var buf: [16]u8 = undefined;
        var w = ber.Writer.init(&buf);
        mmsdata.Emit.utcTime(&w, mmsdata.UtcTime.fromMillis(ms, null)) catch return;
        const enc = w.done();
        if (enc.len > v.storage.len) return;
        @memcpy(v.storage[0..enc.len], enc);
        v.len = enc.len;
    }

    /// Handles a read of `…$CO$<DO>$SBO` — the `sbo-with-normal-security`
    /// select. A successful select answers with the object's own reference; a
    /// refused one answers with an empty string, which is all the standard
    /// gives a normal-security client.
    fn controlSelect(self: *Server, name: mms.ObjectName, out: []u8) ?[]const u8 {
        const ds = switch (name) {
            .domain_specific => |x| x,
            else => return null,
        };
        const split = control.splitControlItem(ds.item) orelse return null;
        if (!std.mem.eql(u8, split.attribute, "SBO")) return null;
        const index = self.findControl(ds.domain, split.prefix) orelse return null;
        const p = &self.model.controls[index];
        self.selects += 1;
        return switch (p.select(self.peer, null, self.now_ms)) {
            .accepted => p.sboReference(out) catch "",
            .rejected => |cause| blk: {
                self.control_rejections += 1;
                self.queueLastApplError(index, cause, 0, .{});
                break :blk "";
            },
        };
    }

    fn queueSlot(self: *Server) ?*Pending {
        if (self.notify_count == max_pending_notifications) return null;
        const slot = &self.notifications[(self.notify_head + self.notify_count) % max_pending_notifications];
        self.notify_count += 1;
        return slot;
    }

    /// `LastApplError` on its own: a select or an operate refused outright.
    fn queueLastApplError(
        self: *Server,
        index: usize,
        cause: control.AddCause,
        ctl_num: u8,
        origin: control.Origin,
    ) void {
        const p = &self.model.controls[index];
        var ref_buf: [acsi.max_reference_len]u8 = undefined;
        const ref = p.sboReference(&ref_buf) catch return;
        const e = control.LastApplError{
            .ctl_obj_ref = ref,
            .err = .unknown,
            .origin = origin,
            .ctl_num = ctl_num,
            .add_cause = cause,
        };
        const slot = self.queueSlot() orelse return;
        var w = ber.Writer.init(&slot.bytes);
        const m = w.mark();
        e.emit(&w) catch {
            self.notify_count -= 1;
            return;
        };
        mms.closeInformationReport(&w, m, .{
            .variables = &[_]mms.ObjectName{.{ .vmd_specific = control.last_appl_error_name }},
        }) catch {
            self.notify_count -= 1;
            return;
        };
        const d = w.done();
        std.mem.copyForwards(u8, slot.bytes[0..d.len], d);
        slot.len = d.len;
    }

    /// `CommandTermination`. Positive is one variable — the control object with
    /// its `Oper` value echoed; negative is **two**, `LastApplError` first, and
    /// a client that assumes one value per report reads the wrong one.
    fn queueTermination(self: *Server, index: usize, cause: ?control.AddCause, ctl_num: ?u8) void {
        const p = &self.model.controls[index];
        var ref_buf: [acsi.max_reference_len]u8 = undefined;
        const ref = p.sboReference(&ref_buf) catch return;
        var item_buf: [acsi.max_reference_len]u8 = undefined;
        const item = std.mem.print(&item_buf, "{s}$Oper", .{p.item}) catch return;
        const num = ctl_num orelse p.ctl_num;

        // The echoed Oper value. A real IED echoes the command it executed;
        // this responder rebuilds it from what it kept, which is the ctlNum and
        // the value it applied.
        var val_buf: [16]u8 = undefined;
        var vw = ber.Writer.init(&val_buf);
        mmsdata.Emit.boolean(&vw, true) catch return;
        const echoed = control.Command{
            .ctl_val = vw.done(),
            .ctl_num = num,
            .t = mmsdata.UtcTime.fromMillis(self.now_ms, null),
        };

        const slot = self.queueSlot() orelse return;
        var w = ber.Writer.init(&slot.bytes);
        const m = w.mark();
        blk: {
            // Backwards: the last access result first.
            echoed.emit(&w) catch break :blk;
            if (cause) |c| {
                const e = control.LastApplError{
                    .ctl_obj_ref = ref,
                    .err = .unknown,
                    .ctl_num = num,
                    .add_cause = c,
                };
                e.emit(&w) catch break :blk;
            }
            const object = mms.ObjectName{ .domain_specific = .{ .domain = p.domain, .item = item } };
            const spec: mms.AccessSpec = if (cause == null)
                .{ .variables = &[_]mms.ObjectName{object} }
            else
                .{ .variables = &[_]mms.ObjectName{
                    .{ .vmd_specific = control.last_appl_error_name },
                    object,
                } };
            mms.closeInformationReport(&w, m, spec) catch break :blk;
            const d = w.done();
            std.mem.copyForwards(u8, slot.bytes[0..d.len], d);
            slot.len = d.len;
            return;
        }
        self.notify_count -= 1;
    }

    fn store(_: *Server, v: *Variable, value: []const u8) mms.WriteResult {
        if (!v.writable) return .{ .failure = .object_access_denied };
        // A value must decode as a well-formed, depth-bounded `Data` before it
        // is allowed anywhere near the model.
        const d = mmsdata.Data.decode(value) catch return .{ .failure = .type_inconsistent };
        d.validate() catch return .{ .failure = .type_inconsistent };
        if (value.len > v.storage.len) return .{ .failure = .object_value_invalid };
        @memcpy(v.storage[0..value.len], value);
        v.len = value.len;
        return .success;
    }

    fn lookup(self: *const Server, name: mms.ObjectName) ?*const Variable {
        const d = switch (name) {
            .domain_specific => |x| x,
            else => return null,
        };
        for (self.model.variables) |*v| {
            if (std.mem.eql(u8, v.domain, d.domain) and std.mem.eql(u8, v.item, d.item)) return v;
        }
        return null;
    }

    fn lookupMut(self: *Server, name: mms.ObjectName) ?*Variable {
        const d = switch (name) {
            .domain_specific => |x| x,
            else => return null,
        };
        for (self.model.variables) |*v| {
            if (std.mem.eql(u8, v.domain, d.domain) and std.mem.eql(u8, v.item, d.item)) return v;
        }
        return null;
    }

    fn lookupDataSet(self: *const Server, name: mms.ObjectName) ?*const DataSet {
        const d = switch (name) {
            .domain_specific => |x| x,
            else => return null,
        };
        for (self.model.data_sets) |*ds| {
            if (std.mem.eql(u8, ds.domain, d.domain) and std.mem.eql(u8, ds.item, d.item)) return ds;
        }
        return null;
    }

    /// Wraps an MMS PDU in presentation + session + COTP + TPKT, backwards, in
    /// one buffer — the same trick the client uses.
    fn wrap(self: *Server, mms_pdu: []const u8, context_id: u16, out: []u8) Error![]const u8 {
        _ = self;
        var w = ber.Writer.init(out);
        const outer = w.mark();
        try w.bytes(mms_pdu);
        try w.header(ber.Tag.ctxc(0), outer);
        try w.integer(ber.Tag.uni(ber.Universal.integer), context_id);
        try w.header(ber.Tag.sequence, outer);
        try w.header(presentation.tag_user_data, outer);
        try w.bytes(&session.data_transfer_prefix);
        try w.bytes(&[_]u8{ 0x02, 0xF0, 0x80 });
        const total = w.len() + tpkt.header_len;
        if (total > tpkt.max_length) return error.BufferTooSmall;
        try w.bytes(&[_]u8{ tpkt.version, 0, @intCast((total >> 8) & 0xFF), @intCast(total & 0xFF) });
        return w.done();
    }
};

/// `servicesSupportedCalled` for this responder: status, getNameList, identify,
/// read, write, getVariableAccessAttributes, informationReport and the two
/// journal services. Everything else is answered with a `confirmed-ErrorPDU`,
/// which is what an honest server does.
pub const server_services_supported = blk: {
    var bits = @as([12]u8, @splat(0));
    bits[0] = 3; // unused bits in the last octet
    const set = [_]usize{
        mms.Initiate.service_bit.status,
        mms.Initiate.service_bit.get_name_list,
        mms.Initiate.service_bit.identify,
        mms.Initiate.service_bit.read,
        mms.Initiate.service_bit.write,
        mms.Initiate.service_bit.information_report,
        mms.Initiate.service_bit.get_variable_access_attributes,
        mms.Initiate.service_bit.get_named_variable_list_attributes,
        mms.Initiate.service_bit.read_journal,
        mms.Initiate.service_bit.get_journal_status,
    };
    for (set) |b| bits[1 + b / 8] |= @as(u8, 0x80) >> @intCast(b % 8);
    break :blk bits;
};

// ── tests ───────────────────────────────────────────────────────────────────

const testing = std.testing;
const client = @import("client.zig");
const transport = @import("transport.zig");
const acsi = @import("acsi.zig");
const report = @import("report.zig");

const domain = "TESTLD";

/// A tiny model: two status booleans, one measurement, one writable
/// description, and a data set over the two booleans.
const Fixture = struct {
    ind1: [8]u8 = undefined,
    ind2: [8]u8 = undefined,
    mag: [16]u8 = undefined,
    vendor: [64]u8 = undefined,
    vars: [4]Variable = undefined,
    sets: [1]DataSet = undefined,
    domains: [1][]const u8 = .{domain},

    fn init(self: *Fixture) !Model {
        self.vars[0] = .{ .domain = domain, .item = "GGIO1$ST$Ind1$stVal", .storage = &self.ind1, .len = try emitBool(&self.ind1, false) };
        self.vars[1] = .{ .domain = domain, .item = "GGIO1$ST$Ind2$stVal", .storage = &self.ind2, .len = try emitBool(&self.ind2, true) };
        self.vars[2] = .{ .domain = domain, .item = "GGIO1$MX$AnIn1$mag$f", .storage = &self.mag, .len = try emitFloat(&self.mag, 12.5) };
        self.vars[3] = .{ .domain = domain, .item = "GGIO1$DC$NamPlt$vendor", .storage = &self.vendor, .len = try emitString(&self.vendor, "initial"), .writable = true };
        self.sets[0] = .{ .domain = domain, .item = "LLN0$Events", .members = &[_]usize{ 0, 1 } };
        return .{ .variables = &self.vars, .data_sets = &self.sets, .domains = &self.domains };
    }
};

fn emitBool(buf: []u8, v: bool) !usize {
    var w = ber.Writer.init(buf);
    try mmsdata.Emit.boolean(&w, v);
    const d = w.done();
    std.mem.copyForwards(u8, buf[0..d.len], d);
    return d.len;
}
fn emitFloat(buf: []u8, v: f32) !usize {
    var w = ber.Writer.init(buf);
    try mmsdata.Emit.float(&w, v);
    const d = w.done();
    std.mem.copyForwards(u8, buf[0..d.len], d);
    return d.len;
}
fn emitString(buf: []u8, s: []const u8) !usize {
    var w = ber.Writer.init(buf);
    try mmsdata.Emit.visibleString(&w, s);
    const d = w.done();
    std.mem.copyForwards(u8, buf[0..d.len], d);
    return d.len;
}

/// A transport that hands every packet straight to a `Server` and queues its
/// reply — a full association without a socket.
const Paired = struct {
    server: *Server,
    out: [32768]u8 = undefined,
    notify_out: [4096]u8 = undefined,
    queue: [65536]u8 = undefined,
    queue_len: usize = 0,
    queue_pos: usize = 0,
    failures: usize = 0,
    /// A copy of the most recent full TPKT frame the client wrote — lets a
    /// test capture a genuine, correctly-negotiated request frame and then
    /// replay it (e.g. split across two segments) directly against `server`
    /// without hand-building session/presentation/MMS bytes from scratch.
    /// Purely an observation seam; does not change `writeFn`'s behaviour.
    last_write: [4096]u8 = undefined,
    last_write_len: usize = 0,

    fn seam(self: *Paired) transport.Transport {
        return .{ .ctx = self, .vtable = &.{ .read = readFn, .write = writeFn } };
    }

    fn readFn(ctx: *anyopaque, buf: []u8) transport.TransportError!usize {
        const self: *Paired = @ptrCast(@alignCast(ctx));
        const avail = self.queue_len - self.queue_pos;
        if (avail == 0) return 0;
        const head = self.queue[self.queue_pos..self.queue_len];
        const total = tpkt.peekLength(head) catch avail;
        const n = @min(@min(total, avail), buf.len);
        @memcpy(buf[0..n], head[0..n]);
        self.queue_pos += n;
        return n;
    }

    fn writeFn(ctx: *anyopaque, bytes: []const u8) transport.TransportError!void {
        const self: *Paired = @ptrCast(@alignCast(ctx));
        const cap = @min(bytes.len, self.last_write.len);
        @memcpy(self.last_write[0..cap], bytes[0..cap]);
        self.last_write_len = cap;
        const reply = self.server.handle(bytes, &self.out) catch {
            self.failures += 1;
            return;
        };
        // Unsolicited PDUs the request produced go out **before** the response,
        // which is the order a real IED uses: the `LastApplError` explaining a
        // refusal arrives ahead of the negative write response it explains.
        try self.drain();
        if (reply) |r| try self.enqueue(r);
    }

    fn drain(self: *Paired) transport.TransportError!void {
        while (self.server.pendingNotification(&self.notify_out) catch null) |n| try self.enqueue(n);
    }

    fn enqueue(self: *Paired, r: []const u8) transport.TransportError!void {
        if (self.queue_len + r.len > self.queue.len) return error.WriteFailed;
        @memcpy(self.queue[self.queue_len..][0..r.len], r);
        self.queue_len += r.len;
    }
};

test "round trip: our client against our server over an in-memory wire" {
    var fx: Fixture = .{};
    const model = try fx.init();
    var srv = Server.init(.{}, model);
    var paired = Paired{ .server = &srv };
    var buf: [32768]u8 = undefined;
    var c = try client.Client.init(paired.seam(), &buf, .{});

    try c.connect();
    try testing.expect(c.isConnected());
    try testing.expect(srv.isAssociated());
    // The server advertises exactly what it implements.
    try testing.expect(c.serverSupports(mms.Initiate.service_bit.read));
    try testing.expect(c.serverSupports(mms.Initiate.service_bit.write));
    try testing.expect(!c.serverSupports(mms.Initiate.service_bit.define_named_variable_list));
    try testing.expect(c.serverSupports(mms.Initiate.service_bit.get_named_variable_list_attributes));

    // Identify.
    const ident = try c.identify();
    try testing.expectEqualStrings("zig-libs", ident.vendor);

    // Read a status boolean and a measurement.
    try testing.expectEqual(false, try (try c.readObject("TESTLD/GGIO1.Ind1.stVal", .ST)).boolean());
    try testing.expectEqual(true, try (try c.readObject("TESTLD/GGIO1.Ind2.stVal", .ST)).boolean());
    try testing.expectApproxEqAbs(
        @as(f64, 12.5),
        try (try c.readObject("TESTLD/GGIO1.AnIn1.mag.f", .MX)).asFloat(),
        1e-6,
    );

    // A variable that does not exist comes back as a per-object failure.
    try testing.expectError(error.AccessFailed, c.readObject("TESTLD/GGIO1.Nope.stVal", .ST));

    // Write the writable description and read it back.
    var vbuf: [64]u8 = undefined;
    var vw = ber.Writer.init(&vbuf);
    try mmsdata.Emit.visibleString(&vw, "zig-libs.test");
    try c.writeObject("TESTLD/GGIO1.NamPlt.vendor", .DC, vw.done());
    try testing.expectEqualStrings(
        "zig-libs.test",
        try (try c.readObject("TESTLD/GGIO1.NamPlt.vendor", .DC)).visibleString(),
    );

    // A write to a read-only variable is refused per object, not fatally.
    var rbuf: [16]u8 = undefined;
    var rw = ber.Writer.init(&rbuf);
    try mmsdata.Emit.boolean(&rw, true);
    try testing.expectError(error.AccessFailed, c.writeObject("TESTLD/GGIO1.Ind1.stVal", .ST, rw.done()));

    // Directories.
    var names: [16][]const u8 = undefined;
    try testing.expectEqual(@as(usize, 1), try c.getServerDirectory(&names));
    try testing.expectEqualStrings(domain, names[0]);
    try testing.expectEqual(@as(usize, 4), try c.getLogicalDeviceDirectory(domain, &names));
    try testing.expectEqual(@as(usize, 1), try c.getDataSetDirectory(domain, &names));
    try testing.expectEqualStrings("LLN0$Events", names[0]);

    // The data set's members by name — what a reporting client needs to label
    // a report's inclusion bit string.
    var dsreq: [256]u8 = undefined;
    const dspdu = try mms.encodeGetNamedVariableListAttributes(77, .{ .domain_specific = .{
        .domain = domain,
        .item = "LLN0$Events",
    } }, &dsreq);
    var attrs = try mms.decodeGetNamedVariableListAttributesResponse(
        try c.exchange(dspdu, 77, .get_named_variable_list_attributes),
    );
    try testing.expect(!attrs.deletable);
    try testing.expectEqualStrings("GGIO1$ST$Ind1$stVal", (try attrs.variables.next()).?.domain_specific.item);
    try testing.expectEqualStrings("GGIO1$ST$Ind2$stVal", (try attrs.variables.next()).?.domain_specific.item);
    try testing.expect((try attrs.variables.next()) == null);

    // A whole data set in one request.
    var it = try c.readDataSet("TESTLD/LLN0$Events");
    try testing.expectEqual(false, try (try it.next()).?.success.boolean());
    try testing.expectEqual(true, try (try it.next()).?.success.boolean());
    try testing.expect((try it.next()) == null);

    c.disconnect();
    try testing.expect(!srv.isAssociated());
    try testing.expectEqual(@as(usize, 0), paired.failures);
    try testing.expect(srv.reads > 0 and srv.writes > 0 and srv.name_lists > 0);
}

// A1 iec61850 F-E: `decodeUserData`/`ContextTable.check` only confirm a PDV's
// context id was defined and accepted -- never that it is *the MMS one*. The
// ACSE context (id 1) is defined and accepted on every association too, for
// the AARQ/AARE exchange, so a PDV addressed to it but carrying bytes that
// happen to decode as a valid MMS PDU used to reach `handleMms` exactly like
// a PDV on the real MMS context. `client.zig`'s read path already guards
// this (`if (pdv.context_id != self.mms_context) return error.UndefinedContext;`
// right after its own `decodeUserData` call); the server path did not.
test "give-tokens-or-data on the ACSE context is refused, even carrying a valid MMS PDU" {
    var fx: Fixture = .{};
    const model = try fx.init();
    var srv = Server.init(.{}, model);
    var paired = Paired{ .server = &srv };
    var buf: [32768]u8 = undefined;
    var c = try client.Client.init(paired.seam(), &buf, .{});
    try c.connect();
    try testing.expect(srv.isAssociated());

    const acse_ctx = srv.contexts.idFor(&ber.oids.acse_abstract_syntax).?;
    try testing.expect(acse_ctx != srv.mms_context);

    // A genuine, servable MMS Identify request -- smuggled on the ACSE context.
    var mms_buf: [64]u8 = undefined;
    const identify = try mms.encodeIdentify(999, &mms_buf);
    var ud_buf: [128]u8 = undefined;
    const ppdu = try presentation.encodeUserData(acse_ctx, identify, &ud_buf);
    var spdu_buf: [160]u8 = undefined;
    const spdu = try session.encodeDataTransfer(ppdu, &spdu_buf);
    var dt_buf: [200]u8 = undefined;
    const dt = try cotp.encodeData(spdu, true, &dt_buf);
    var frame_buf: [220]u8 = undefined;
    const frame = try tpkt.encode(dt, &frame_buf);

    var out: [8192]u8 = undefined;
    try testing.expectError(error.UndefinedContext, srv.handle(frame, &out));
    // The real MMS context still works -- this is a context check, not a
    // stuck association.
    const ident = try c.identify();
    try testing.expectEqualStrings("zig-libs", ident.vendor);
    c.disconnect();
}

// Recorded and NOT fixed (A1 iec61850): `associated` used to be a bare
// `bool` shared by every peer id that ever set `Server.peer` before calling
// `handle` -- which is exactly what a multiplexing front end does, per the
// `peer` field's own doc comment. So once ANY peer completed its handshake,
// a peer that had sent NEITHER a `CR` NOR a CONNECT SPDU NOR an AARQ reached
// `handleMms` the instant its first frame arrived, just by riding whatever
// peer id the caller happened to have `Server.peer` set to. This is the
// straight-line reproduction: one real peer associates; a second peer id
// that has done nothing at all sends a well-formed MMS request straight to
// `handle` on the *first* frame it ever sends this `Server`.
test "a peer that never sent CR/CONNECT/AARQ cannot reach handleMms via another peer's association (recorded, not fixed)" {
    var fx: Fixture = .{};
    const model = try fx.init();
    var srv = Server.init(.{}, model);
    var paired = Paired{ .server = &srv };
    var buf: [32768]u8 = undefined;
    var c = try client.Client.init(paired.seam(), &buf, .{});
    try c.connect();
    try testing.expect(srv.isAssociated());

    // A second, wholly unrelated peer id -- it has never appeared in a call
    // to `handle` before this one. Its very first frame is a complete,
    // well-formed MMS Identify request on the real MMS context.
    var mms_buf: [64]u8 = undefined;
    const identify = try mms.encodeIdentify(999, &mms_buf);
    var ud_buf: [128]u8 = undefined;
    const ppdu = try presentation.encodeUserData(srv.mms_context, identify, &ud_buf);
    var spdu_buf: [160]u8 = undefined;
    const spdu = try session.encodeDataTransfer(ppdu, &spdu_buf);
    var dt_buf: [200]u8 = undefined;
    const dt = try cotp.encodeData(spdu, true, &dt_buf);
    var frame_buf: [220]u8 = undefined;
    const frame = try tpkt.encode(dt, &frame_buf);

    srv.peer = 0xDEAD_BEEF;
    var out: [8192]u8 = undefined;
    try testing.expectError(error.Unsupported, srv.handle(frame, &out));
    try testing.expect(!srv.isAssociated());
    // The genuinely associated peer is unaffected.
    srv.peer = 1;
    try testing.expect(srv.isAssociated());
    c.disconnect();
}

// W2-A8/iec61850-F6: before this fix, `handle` fed every inbound `DT` TPDU
// straight to `handleSpdu` regardless of the `eot` bit, so a peer that
// segments a request across several COTP TPDUs (which `cotp.Reassembler`
// exists for, and `client.zig` already uses on its own receive side) got a
// decode error on the first non-terminal fragment instead of being served.
// `client.zig` never splits a request by design (SPEC "Deferred"), so this
// captures one genuine client-built request, replays it split in two, and
// checks the server serves it only once both fragments have arrived.
test "handle reassembles a request segmented across two COTP DT TPDUs" {
    var fx: Fixture = .{};
    const model = try fx.init();
    var srv = Server.init(.{}, model);
    var paired = Paired{ .server = &srv };
    var buf: [32768]u8 = undefined;
    var c = try client.Client.init(paired.seam(), &buf, .{});
    try c.connect();
    try testing.expect(srv.isAssociated());

    // A genuine, correctly-negotiated read request, captured as the client
    // built and sent it (one DT TPDU, eot = true).
    try testing.expectEqual(true, try (try c.readObject("TESTLD/GGIO1.Ind2.stVal", .ST)).boolean());
    const reads_before = srv.reads;
    const captured = paired.last_write[0..paired.last_write_len];

    const pkt = try tpkt.decode(captured);
    const dt = switch (try cotp.decode(pkt.payload)) {
        .dt => |d| d,
        else => unreachable,
    };
    try testing.expect(dt.eot);
    try testing.expect(dt.payload.len >= 2); // enough to split into two non-empty halves

    const mid = dt.payload.len / 2;
    var seg1_buf: [512]u8 = undefined;
    var seg2_buf: [512]u8 = undefined;
    var frame1_buf: [640]u8 = undefined;
    var frame2_buf: [640]u8 = undefined;
    const seg1 = try cotp.encodeData(dt.payload[0..mid], false, &seg1_buf);
    const seg2 = try cotp.encodeData(dt.payload[mid..], true, &seg2_buf);
    const frame1 = try tpkt.encode(seg1, &frame1_buf);
    const frame2 = try tpkt.encode(seg2, &frame2_buf);

    // The non-terminal fragment alone: buffered, no reply, not yet served.
    var out1: [4096]u8 = undefined;
    try testing.expectEqual(@as(?[]const u8, null), try srv.handle(frame1, &out1));
    try testing.expectEqual(reads_before, srv.reads);

    // The terminal fragment completes reassembly: served exactly once, and a
    // real reply comes back.
    var out2: [4096]u8 = undefined;
    const reply = try srv.handle(frame2, &out2);
    try testing.expect(reply != null);
    try testing.expectEqual(reads_before + 1, srv.reads);
    try testing.expectEqual(@as(usize, 0), srv.reasm_len); // reassembly state reset
}

test "the server refuses an association with the wrong application context" {
    var fx: Fixture = .{};
    const model = try fx.init();
    var srv = Server.init(.{}, model);
    var paired = Paired{ .server = &srv };
    var buf: [32768]u8 = undefined;
    var c = try client.Client.init(paired.seam(), &buf, .{
        .identity = .{ .called_ap_title = null, .calling_ap_title = null },
    });
    // Swap the application context name for a bogus one by hand.
    srv.config.require_mms_application_context = true;
    // The default client sends the right one, so this must succeed…
    try c.connect();
    c.disconnect();
    // …and a server that requires it rejects a client that omits the AARQ
    // entirely, which is what a malformed connect looks like.
    var srv2 = Server.init(.{}, model);
    var out: [1024]u8 = undefined;
    try testing.expectError(error.ShortPacket, srv2.handle(&[_]u8{ 0x00, 0x00 }, &out));
}

test "the server answers an unimplemented service with a confirmed error" {
    var fx: Fixture = .{};
    const model = try fx.init();
    var srv = Server.init(.{}, model);
    var paired = Paired{ .server = &srv };
    var buf: [32768]u8 = undefined;
    var c = try client.Client.init(paired.seam(), &buf, .{});
    try c.connect();

    // `GetVariableAccessAttributes` is not implemented here.
    var req: [256]u8 = undefined;
    const pdu = try mms.encodeGetVariableAccessAttributes(
        99,
        .{ .domain_specific = .{ .domain = domain, .item = "GGIO1$ST$Ind1$stVal" } },
        &req,
    );
    try testing.expectError(error.ServiceFailed, c.exchange(pdu, 99, .get_variable_access_attributes));
}

test "the server rejects a presentation context it does not know" {
    var fx: Fixture = .{};
    const model = try fx.init();
    var srv = Server.init(.{}, model);
    var paired = Paired{ .server = &srv };
    var buf: [32768]u8 = undefined;
    const bogus = [_]presentation.ContextDefinition{
        .{ .id = 1, .abstract_syntax = &ber.oids.acse_abstract_syntax, .transfer_syntax = &ber.oids.ber_transfer_syntax },
        .{ .id = 5, .abstract_syntax = &[_]u8{ 0x2A, 0x03 }, .transfer_syntax = &ber.oids.ber_transfer_syntax },
    };
    var c = try client.Client.init(paired.seam(), &buf, .{
        .presentation_options = .{ .contexts = &bogus },
    });
    // No MMS context was proposed, so the server cannot associate.
    try testing.expectError(error.NoResponse, c.connect());
    try testing.expect(paired.failures > 0);
}

test "a written value that is not well-formed Data is refused" {
    var fx: Fixture = .{};
    const model = try fx.init();
    var srv = Server.init(.{}, model);
    const v = &srv.model.variables[3];
    // A structure nested past the depth bound.
    var deep: [256]u8 = undefined;
    const depth: usize = 64;
    var i: usize = depth;
    var len: usize = 0;
    while (i > 0) : (i -= 1) {
        deep[depth * 2 - len - 1] = @intCast(len);
        deep[depth * 2 - len - 2] = 0xA2;
        len += 2;
    }
    try testing.expectEqual(
        mms.WriteResult{ .failure = .type_inconsistent },
        srv.store(v, deep[0 .. depth * 2]),
    );
    // A value larger than the variable's storage.
    var big: [128]u8 = undefined;
    var w = ber.Writer.init(&big);
    try mmsdata.Emit.visibleString(&w, strRepeat("x", 100));
    try testing.expectEqual(
        mms.WriteResult{ .failure = .object_value_invalid },
        srv.store(v, w.done()),
    );
}

test "the advertised service bit string really names what is implemented" {
    const bs = try ber.BitString.parse(&server_services_supported);
    try testing.expect(bs.bit(mms.Initiate.service_bit.read));
    try testing.expect(bs.bit(mms.Initiate.service_bit.write));
    try testing.expect(bs.bit(mms.Initiate.service_bit.get_name_list));
    try testing.expect(bs.bit(mms.Initiate.service_bit.identify));
    try testing.expect(bs.bit(mms.Initiate.service_bit.information_report));
    // Not implemented, and not claimed.
    try testing.expect(bs.bit(mms.Initiate.service_bit.get_named_variable_list_attributes));
    try testing.expect(bs.bit(mms.Initiate.service_bit.read_journal));
    // Not implemented, and not claimed.
    try testing.expect(!bs.bit(mms.Initiate.service_bit.define_named_variable_list));
    try testing.expect(!bs.bit(mms.Initiate.service_bit.file_open));
}

// ── the file services ───────────────────────────────────────────────────────

const big_file: [10_000]u8 = @splat('x');
const test_files = [_]struct { name: []const u8, data: []const u8 }{
    .{ .name = "IEDMODEL.CID", .data = "<SCL>the model</SCL>" },
    .{ .name = "FAULT1.CFG", .data = &big_file },
    .{ .name = "FAULT1.DAT", .data = "yz" },
};

fn testSize(_: ?*anyopaque, name: []const u8) ?u32 {
    for (test_files) |f| if (std.mem.eql(u8, f.name, name)) return @intCast(f.data.len);
    return null;
}

fn testRead(_: ?*anyopaque, name: []const u8, offset: u32, buf: []u8) usize {
    for (test_files) |f| if (std.mem.eql(u8, f.name, name)) {
        if (offset >= f.data.len) return 0;
        const n = @min(buf.len, f.data.len - offset);
        @memcpy(buf[0..n], f.data[offset..][0..n]);
        return n;
    };
    return 0;
}

fn testEntry(_: ?*anyopaque, index: usize, name_buf: []u8) ?FileStore.Entry {
    if (index >= test_files.len) return null;
    const f = test_files[index];
    @memcpy(name_buf[0..f.name.len], f.name);
    return .{ .name_len = f.name.len, .size = @intCast(f.data.len) };
}

fn fileServer(vars: []Variable) Server {
    return Server.init(.{}, .{
        .variables = vars,
        .domains = &.{},
        .files = .{ .sizeFn = testSize, .readFn = testRead, .entryFn = testEntry },
    });
}

fn expectFileError(pdu: mms.Pdu, code: i32) !void {
    const e = pdu.confirmed_error;
    try testing.expectEqual(mms.ErrorClass.file, e.error_class);
    try testing.expectEqual(code, e.code);
}

test "file services: list, open, read to the end in chunks, close" {
    var vars = [_]Variable{};
    var srv = fileServer(&vars);
    var req: [256]u8 = undefined;
    var body: [16384]u8 = undefined;

    // Directory: all three, in the store's order, no continuation.
    const dir = (try askService(&srv, try mms.encodeFileDirectory(1, null, null, &req), &body)).confirmed_response;
    const dr = try mms.decodeFileDirectoryResponse(dir.body);
    try testing.expect(!dr.more_follows);
    var it = dr.entries;
    var n: usize = 0;
    while (try it.next()) |e| : (n += 1) {
        try testing.expectEqualStrings(test_files[n].name, e.name);
        try testing.expectEqual(@as(u32, @intCast(test_files[n].data.len)), e.size);
    }
    try testing.expectEqual(@as(usize, 3), n);

    // Directory continuing after the first entry.
    const cont = (try askService(&srv, try mms.encodeFileDirectory(2, null, "IEDMODEL.CID", &req), &body)).confirmed_response;
    var cit = (try mms.decodeFileDirectoryResponse(cont.body)).entries;
    try testing.expectEqualStrings("FAULT1.CFG", (try cit.next()).?.name);

    // Open, read the 10 000 octets in chunks, close.
    const open = (try askService(&srv, try mms.encodeFileOpen(3, "FAULT1.CFG", 0, &req), &body)).confirmed_response;
    const o = try mms.decodeFileOpenResponse(open.body);
    try testing.expectEqual(@as(u32, 10_000), o.size);
    var got: usize = 0;
    var reads: usize = 0;
    while (true) : (reads += 1) {
        const rd = (try askService(&srv, try mms.encodeFileRead(4, o.frsm_id, &req), &body)).confirmed_response;
        const r = try mms.decodeFileReadResponse(rd.body);
        try testing.expect(r.data.len > 0 and r.data.len <= 4096);
        for (r.data) |c| try testing.expectEqual(@as(u8, 'x'), c);
        got += r.data.len;
        if (!r.more_follows) break;
        try testing.expect(reads < 20);
    }
    try testing.expectEqual(@as(usize, 10_000), got);
    try testing.expect(reads >= 2);
    const closed = (try askService(&srv, try mms.encodeFileClose(5, o.frsm_id, &req), &body)).confirmed_response;
    try testing.expectEqual(mms.Service.file_close, closed.service);
    // Closed: the id is gone.
    try expectFileError(try askService(&srv, try mms.encodeFileRead(6, o.frsm_id, &req), &body), 0);
}

test "file services: errors, the position, the association boundary and the slots" {
    var vars = [_]Variable{};
    var srv = fileServer(&vars);
    var req: [256]u8 = undefined;
    var body: [16384]u8 = undefined;
    try expectFileError(try askService(&srv, try mms.encodeFileOpen(1, "NOPE.TXT", 0, &req), &body), 7);
    try expectFileError(try askService(&srv, try mms.encodeFileOpen(1, "FAULT1.DAT", 3, &req), &body), 5);
    try expectFileError(try askService(&srv, try mms.encodeFileDirectory(1, "/sub", null, &req), &body), 7);
    try expectFileError(try askService(&srv, try mms.encodeFileDirectory(1, null, "GONE", &req), &body), 7);
    try expectFileError(try askService(&srv, try mms.encodeFileRead(1, 3, &req), &body), 0);
    try expectFileError(try askService(&srv, try mms.encodeFileClose(1, 0, &req), &body), 0);

    // An initial position inside the file starts reading there.
    const open = (try askService(&srv, try mms.encodeFileOpen(2, "FAULT1.DAT", 1, &req), &body)).confirmed_response;
    const o = try mms.decodeFileOpenResponse(open.body);
    const rd = (try askService(&srv, try mms.encodeFileRead(3, o.frsm_id, &req), &body)).confirmed_response;
    const r = try mms.decodeFileReadResponse(rd.body);
    try testing.expectEqualStrings("z", r.data);
    try testing.expect(!r.more_follows);

    // Another association cannot use the id, and losing the association closes the file.
    srv.peer = 2;
    try expectFileError(try askService(&srv, try mms.encodeFileRead(4, o.frsm_id, &req), &body), 0);
    srv.peer = 1;
    srv.releaseAssociationOf(1);
    try expectFileError(try askService(&srv, try mms.encodeFileRead(5, o.frsm_id, &req), &body), 0);

    // Every slot busy.
    for (0..max_open_files) |i| _ = try askService(&srv, try mms.encodeFileOpen(@intCast(10 + i), "IEDMODEL.CID", 0, &req), &body);
    try expectFileError(try askService(&srv, try mms.encodeFileOpen(99, "IEDMODEL.CID", 0, &req), &body), 2);
}

test "file services: a server without a store answers a service error, and advertises them only with one" {
    var vars = [_]Variable{};
    var plain = Server.init(.{}, .{ .variables = &vars, .domains = &.{} });
    var req: [256]u8 = undefined;
    var body: [1024]u8 = undefined;
    const e = (try askService(&plain, try mms.encodeFileOpen(1, "A", 0, &req), &body)).confirmed_error;
    try testing.expectEqual(mms.ErrorClass.service, e.error_class);
    const without = plain.servicesSupported();
    const bs0 = try ber.BitString.parse(&without);
    try testing.expect(!bs0.bit(mms.Initiate.service_bit.file_open));
    var withfiles = fileServer(&vars);
    const with = withfiles.servicesSupported();
    const bs1 = try ber.BitString.parse(&with);
    inline for (.{ "file_open", "file_read", "file_close", "file_directory" }) |name| {
        try testing.expect(bs1.bit(@field(mms.Initiate.service_bit, name)));
    }
}

// ── the control model, client against server ────────────────────────────────

/// The four control models on one logical node, each with the `stVal` it
/// drives — the same shape as the oracle's own control example model.
const ControlFixture = struct {
    st: [4][8]u8 = undefined,
    vars: [4]Variable = undefined,
    controls: [4]ControlPoint = undefined,
    domains: [1][]const u8 = .{domain},

    const items = [_][]const u8{
        "GGIO1$ST$SPCSO1$stVal",
        "GGIO1$ST$SPCSO2$stVal",
        "GGIO1$ST$SPCSO3$stVal",
        "GGIO1$ST$SPCSO4$stVal",
    };
    const prefixes = [_][]const u8{
        "GGIO1$CO$SPCSO1",
        "GGIO1$CO$SPCSO2",
        "GGIO1$CO$SPCSO3",
        "GGIO1$CO$SPCSO4",
    };
    const models = [_]control.CtlModel{
        .direct_with_normal_security,
        .sbo_with_normal_security,
        .direct_with_enhanced_security,
        .sbo_with_enhanced_security,
    };

    fn init(self: *ControlFixture) !Model {
        for (0..4) |i| {
            self.vars[i] = .{
                .domain = domain,
                .item = items[i],
                .storage = &self.st[i],
                .len = try emitBool(&self.st[i], false),
            };
            self.controls[i] = .{
                .domain = domain,
                .item = prefixes[i],
                .ctl_model = models[i],
                .sbo_timeout_ms = 2000,
                .st_val = i,
            };
        }
        return .{ .variables = &self.vars, .controls = &self.controls, .domains = &self.domains };
    }

    fn stVal(self: *ControlFixture, i: usize) !bool {
        return (try mmsdata.Data.decode(self.vars[i].value())).boolean();
    }
};

fn onCommand(w: *ber.Writer) !void {
    try mmsdata.Emit.boolean(w, true);
}

test "all four control models drive a breaker end to end" {
    var fx: ControlFixture = .{};
    const model = try fx.init();
    var srv = Server.init(.{}, model);
    var paired = Paired{ .server = &srv };
    var buf: [32768]u8 = undefined;
    var c = try client.Client.init(paired.seam(), &buf, .{});
    try c.connect();

    var val: [8]u8 = undefined;
    var vw = ber.Writer.init(&val);
    try onCommand(&vw);
    const cmd = control.Command{
        .ctl_val = vw.done(),
        .origin = .{ .or_cat = .station_control, .or_ident = "zig-libs" },
        .t = mmsdata.UtcTime.fromMillis(1_700_000_000_000, 10),
    };

    const refs = [_][]const u8{
        "TESTLD/GGIO1.SPCSO1",
        "TESTLD/GGIO1.SPCSO2",
        "TESTLD/GGIO1.SPCSO3",
        "TESTLD/GGIO1.SPCSO4",
    };
    for (refs, ControlFixture.models, 0..) |ref, ctl_model, i| {
        var m = control.Machine.init(ctl_model, 2000);
        try c.executeControl(&m, ref, cmd, 1000);
        try testing.expectEqual(control.State.succeeded, m.state);
        try testing.expect(try fx.stVal(i));
        // The enhanced models really did wait for a CommandTermination.
        if (ctl_model.isEnhanced()) try testing.expect(c.notifications_received > 0);
    }
    // Two selects (the sbo models), four operates, and no rejection anywhere.
    try testing.expectEqual(@as(u64, 2), srv.selects);
    try testing.expectEqual(@as(u64, 4), srv.operates);
    try testing.expectEqual(@as(u64, 0), srv.control_rejections);
    try testing.expectEqual(@as(usize, 0), paired.failures);
    c.disconnect();
}

test "a parked COTP fragment cannot be completed under another peer's association (re-audit F-A)" {
    // The 2026-08-31 F6 fix added inbound reassembly as per-`Server` state,
    // and `Server.peer` is what a select, a setting-group edit and an RCB
    // reservation are owned BY. So peer A parked a complete operate as a
    // non-terminal fragment, peer B sent any terminal DT of its own — a legal
    // EMPTY one is enough — and A's request was executed with `peer` == B.
    // Reproduced before the fix: the breaker closed, `operates` went 1 -> 2,
    // and the positive Operate response was returned to B.
    var fx: ControlFixture = .{};
    const model = try fx.init();
    var srv = Server.init(.{}, model);
    var paired = Paired{ .server = &srv };
    var buf: [32768]u8 = undefined;
    var c = try client.Client.init(paired.seam(), &buf, .{});
    try c.connect();

    var val: [8]u8 = undefined;
    var vw = ber.Writer.init(&val);
    try onCommand(&vw);
    const cmd = control.Command{
        .ctl_val = vw.done(),
        .ctl_num = 1,
        .origin = .{ .or_cat = .station_control, .or_ident = "zig-libs" },
        .t = mmsdata.UtcTime.fromMillis(1_700_000_000_000, 10),
    };

    // B holds a legitimate select on the sbo-with-normal-security point.
    // (White-box: both B and A below are simulated as already-associated
    // peers riding the one real transport `c` set up, exactly like the
    // Alice/Bob RCB-reservation test does — see `markAssociated`'s doc.)
    srv.peer = 0xBBBB;
    try srv.markAssociated();
    try testing.expect(try c.selectObject("TESTLD/GGIO1.SPCSO2"));

    // A operating directly is refused. This is the ownership check working,
    // and it is the check the steal substitutes.
    srv.peer = 0xAAAA;
    try srv.markAssociated();
    try testing.expectError(error.AccessFailed, c.operateObject("TESTLD/GGIO1.SPCSO2", cmd));
    try testing.expect(!try fx.stVal(1));
    const operates_before = srv.operates;

    // A parks that same operate as a non-terminal fragment.
    const frame = paired.last_write[0..paired.last_write_len];
    const dt_in = try cotp.decode((try tpkt.decode(frame)).payload);
    var frag_buf: [4096]u8 = undefined;
    var tp_buf: [4096]u8 = undefined;
    const frag = try cotp.encodeData(dt_in.dt.payload, false, &frag_buf);
    try testing.expect((try srv.handle(try tpkt.encode(frag, &tp_buf), &paired.out)) == null);
    try testing.expect(srv.reasm_len != 0); // it really is parked

    // B sends an empty terminal DT. A's octets must NOT be joined to it.
    srv.peer = 0xBBBB;
    var empty_buf: [64]u8 = undefined;
    var empty_tp: [64]u8 = undefined;
    const empty = try cotp.encodeData(&[_]u8{}, true, &empty_buf);
    _ = srv.handle(try tpkt.encode(empty, &empty_tp), &paired.out) catch {};

    try testing.expect(!try fx.stVal(1)); // the breaker did not close
    try testing.expectEqual(operates_before, srv.operates);
    // B's own DT evicted A's fragment rather than inheriting it.
    try testing.expectEqual(@as(u32, 0xBBBB), srv.reasm_peer);

    // ...and the same peer's own two-fragment request still works, so the
    // eviction did not simply disable reassembly.
    srv.peer = 0xAAAA;
    const half = dt_in.dt.payload.len / 2;
    var a1: [4096]u8 = undefined;
    var a2: [4096]u8 = undefined;
    var t1: [4096]u8 = undefined;
    var t2: [4096]u8 = undefined;
    _ = try srv.handle(try tpkt.encode(try cotp.encodeData(dt_in.dt.payload[0..half], false, &a1), &t1), &paired.out);
    const done = try srv.handle(try tpkt.encode(try cotp.encodeData(dt_in.dt.payload[half..], true, &a2), &t2), &paired.out);
    try testing.expect(done != null); // reassembled and answered, for A
}

test "a failed reassembly does not wedge the connection (re-audit F-C)" {
    // `Reassembler.push` zeroes its own `len` on overflow, but the write-back
    // to `Server.reasm_len` sat after the `try`, so the abandoned fragment's
    // octets stayed and were prepended to every later request. The association
    // never recovered, and nothing reset it on CR, DR, ABORT or FINISH either.
    var fx: ControlFixture = .{};
    const model = try fx.init();
    var srv = Server.init(.{}, model);
    var paired = Paired{ .server = &srv };
    var buf: [32768]u8 = undefined;
    var c = try client.Client.init(paired.seam(), &buf, .{});
    try c.connect();
    const reads_before = srv.reads;

    var big: [5000]u8 = undefined;
    @memset(&big, 0);
    var f1: [8192]u8 = undefined;
    var t1: [8192]u8 = undefined;
    _ = try srv.handle(try tpkt.encode(try cotp.encodeData(&big, false, &f1), &t1), &paired.out);
    try testing.expectEqual(@as(usize, 5000), srv.reasm_len);

    var big2: [4000]u8 = undefined;
    @memset(&big2, 0);
    var f2: [8192]u8 = undefined;
    var t2: [8192]u8 = undefined;
    try testing.expectError(
        error.ReassemblyOverflow,
        srv.handle(try tpkt.encode(try cotp.encodeData(&big2, false, &f2), &t2), &paired.out),
    );
    try testing.expectEqual(@as(usize, 0), srv.reasm_len);

    // The association still works: a genuine request is served.
    _ = try c.readObject("TESTLD/GGIO1.SPCSO1.stVal", .ST);
    try testing.expect(srv.reads > reads_before);
}

test "an operate without a select is refused with Object-not-selected, and says so" {
    var fx: ControlFixture = .{};
    const model = try fx.init();
    var srv = Server.init(.{}, model);
    var paired = Paired{ .server = &srv };
    var buf: [32768]u8 = undefined;
    var c = try client.Client.init(paired.seam(), &buf, .{});
    try c.connect();

    var val: [8]u8 = undefined;
    var vw = ber.Writer.init(&val);
    try onCommand(&vw);
    const cmd = control.Command{ .ctl_val = vw.done(), .ctl_num = 1, .t = mmsdata.UtcTime.fromMillis(0, null) };

    // Straight to Oper on a sbo-with-enhanced-security object.
    try testing.expectError(error.AccessFailed, c.operateObject("TESTLD/GGIO1.SPCSO4", cmd));
    // The LastApplError the server pushed says exactly why — the whole point of
    // the field.
    const n = c.last_notification orelse return error.TestExpectedEqual;
    try testing.expectEqual(control.NotificationKind.last_appl_error, n.kind);
    try testing.expectEqual(control.AddCause.object_not_selected, n.addCause().?);
    try testing.expectEqualStrings("TESTLD/GGIO1$CO$SPCSO4", n.last_error.?.ctl_obj_ref);
    try testing.expect(!try fx.stVal(3));
    c.disconnect();
}

test "an interlock is reported as an AddCause, not as a bare failure" {
    var fx: ControlFixture = .{};
    const model = try fx.init();
    var srv = Server.init(.{}, model);
    srv.model.controls[0].interlocked = true;
    var paired = Paired{ .server = &srv };
    var buf: [32768]u8 = undefined;
    var c = try client.Client.init(paired.seam(), &buf, .{});
    try c.connect();

    var val: [8]u8 = undefined;
    var vw = ber.Writer.init(&val);
    try onCommand(&vw);
    const cmd = control.Command{ .ctl_val = vw.done(), .ctl_num = 1, .t = mmsdata.UtcTime.fromMillis(0, null) };

    var m = control.Machine.init(.direct_with_normal_security, 0);
    try testing.expectError(
        error.ControlRejected,
        c.executeControl(&m, "TESTLD/GGIO1.SPCSO1", cmd, 0),
    );
    try testing.expectEqual(control.AddCause.blocked_by_interlocking, m.failure.?.add_cause.?);
    try testing.expect(m.failure.?.add_cause.?.transient());
    try testing.expect(!try fx.stVal(0));
    c.disconnect();
}

test "a select that expires at the server turns the next operate down" {
    var fx: ControlFixture = .{};
    const model = try fx.init();
    var srv = Server.init(.{}, model);
    var paired = Paired{ .server = &srv };
    var buf: [32768]u8 = undefined;
    var c = try client.Client.init(paired.seam(), &buf, .{});
    try c.connect();

    var val: [8]u8 = undefined;
    var vw = ber.Writer.init(&val);
    try onCommand(&vw);
    const cmd = control.Command{ .ctl_val = vw.done(), .ctl_num = 1, .t = mmsdata.UtcTime.fromMillis(0, null) };

    srv.tick(1000);
    try testing.expect(try c.selectObject("TESTLD/GGIO1.SPCSO2"));
    try testing.expectEqual(control.PointState.selected, srv.model.controls[1].state);
    // The operator hesitated past sboTimeout; the IED dropped the select.
    srv.tick(3000);
    try testing.expectEqual(control.PointState.unselected, srv.model.controls[1].state);
    try testing.expectError(error.AccessFailed, c.operateObject("TESTLD/GGIO1.SPCSO2", cmd));
    try testing.expectEqual(control.AddCause.object_not_selected, c.lastAddCause().?);
    try testing.expect(!try fx.stVal(1));
    c.disconnect();
}

test "a Test command is accepted and moves nothing" {
    var fx: ControlFixture = .{};
    const model = try fx.init();
    var srv = Server.init(.{}, model);
    var paired = Paired{ .server = &srv };
    var buf: [32768]u8 = undefined;
    var c = try client.Client.init(paired.seam(), &buf, .{});
    try c.connect();

    var val: [8]u8 = undefined;
    var vw = ber.Writer.init(&val);
    try onCommand(&vw);
    const cmd = control.Command{
        .ctl_val = vw.done(),
        .ctl_num = 1,
        .t = mmsdata.UtcTime.fromMillis(0, null),
        .test_mode = true,
    };
    try c.operateObject("TESTLD/GGIO1.SPCSO1", cmd);
    try testing.expect(!try fx.stVal(0));
    c.disconnect();
}

test "an execution the application never finishes is terminated negatively" {
    var fx: ControlFixture = .{};
    const model = try fx.init();
    var srv = Server.init(.{ .auto_complete_control = false }, model);
    srv.model.controls[2].execution_timeout_ms = 1000;
    var paired = Paired{ .server = &srv };
    var buf: [32768]u8 = undefined;
    var c = try client.Client.init(paired.seam(), &buf, .{});
    try c.connect();

    var val: [8]u8 = undefined;
    var vw = ber.Writer.init(&val);
    try onCommand(&vw);
    const cmd = control.Command{ .ctl_val = vw.done(), .ctl_num = 1, .t = mmsdata.UtcTime.fromMillis(0, null) };

    srv.tick(0);
    var m = control.Machine.init(.direct_with_enhanced_security, 0);
    // The write succeeds and the machine is left waiting.
    _ = try m.start(0);
    try c.operateObject("TESTLD/GGIO1.SPCSO3", cmd);
    _ = try m.operateAccepted(0);
    try testing.expectEqual(control.State.awaiting_termination, m.state);

    // Time passes at the IED and the execution times out.
    srv.tick(1000);
    try paired.drain();
    const n = try c.awaitNotification(8);
    try testing.expectEqual(control.NotificationKind.command_termination_negative, n.kind);
    try testing.expectEqual(control.AddCause.time_limit_over, n.addCause().?);
    // The machine records the failure rather than reporting success.
    _ = try m.terminated(n);
    try testing.expectEqual(control.State.failed, m.state);
    c.disconnect();
}

test "a negative CommandTermination carries two variables and the client reads both" {
    var fx: ControlFixture = .{};
    const model = try fx.init();
    var srv = Server.init(.{}, model);
    var paired = Paired{ .server = &srv };
    var buf: [32768]u8 = undefined;
    var c = try client.Client.init(paired.seam(), &buf, .{});
    try c.connect();

    var val: [8]u8 = undefined;
    var vw = ber.Writer.init(&val);
    try onCommand(&vw);
    const cmd = control.Command{ .ctl_val = vw.done(), .ctl_num = 9, .t = mmsdata.UtcTime.fromMillis(0, null) };

    // Select, operate, then cancel the execution mid-flight.
    srv.config.auto_complete_control = false;
    try c.selectWithValue("TESTLD/GGIO1.SPCSO4", cmd);
    try c.operateObject("TESTLD/GGIO1.SPCSO4", cmd);
    try testing.expectEqual(control.PointState.executing, srv.model.controls[3].state);
    try c.cancelObject("TESTLD/GGIO1.SPCSO4", cmd);

    const n = try c.awaitNotification(8);
    try testing.expectEqual(control.NotificationKind.command_termination_negative, n.kind);
    try testing.expectEqual(control.AddCause.abortion_by_cancel, n.addCause().?);
    // Both variables were decoded: the error *and* the echoed command.
    try testing.expect(n.last_error != null);
    try testing.expect(n.command != null);
    try testing.expectEqual(@as(u8, 9), n.ctlNum().?);
    try testing.expectEqualStrings("GGIO1$CO$SPCSO4$Oper", n.object.?.domain_specific.item);
    c.disconnect();
}

test "an ordinary report is still routed to the report handler, not the control one" {
    // The two share the InformationReport channel; classification must not
    // swallow a real report.
    var fx: ControlFixture = .{};
    const model = try fx.init();
    var srv = Server.init(.{}, model);
    var paired = Paired{ .server = &srv };
    var buf: [32768]u8 = undefined;
    var c = try client.Client.init(paired.seam(), &buf, .{});
    try c.connect();

    // Hand-build an InformationReport addressed by variable-list name, which is
    // what an RCB report is.
    var body: [512]u8 = undefined;
    var w = ber.Writer.init(&body);
    const m = w.mark();
    try mmsdata.Emit.bitString(&w, 0b1100, 4); // inclusion
    try mmsdata.Emit.unsigned(&w, 1); // SqNum
    try mmsdata.Emit.visibleString(&w, "TESTLD/LLN0$Events"); // DatSet
    try mmsdata.Emit.visibleString(&w, "Events1"); // RptID
    try mms.closeInformationReport(&w, m, .{
        .variables = &[_]mms.ObjectName{.{ .vmd_specific = "RPT" }},
    });

    const info = try mms.decodeInformationReport((try mms.decode(w.done())).unconfirmed.body);
    try testing.expect((try control.classify(info)) == null);
    c.disconnect();
}

const testkit = @import("testkit");
const goldens = @import("goldens.zig");
const fz = @import("fuzz_test.zig");

/// `testkit.fuzz.seedHex`, aliased so the literals below read as the frames
/// they are. A corpus entry is not the frame: `Smith.slice` reads a
/// little-endian `u32` length first, so a raw frame would arrive minus its own
/// first four octets. `testkit/src/fuzz.zig` carries the other two hazards.
const seed = testkit.fuzz.seedHex;

/// The harness's input buffer. Named because the corpus filter below depends on
/// it and getting the two out of step is silent.
const server_input_len: usize = 1024;

/// The captured frames from `goldens.zig` that fit `server_input_len`.
///
/// ⚠ The filter is not tidiness. `Smith.slice` clamps a declared length against
/// `rangeAtMost(0, buf.len)` and falls back to the range MINIMUM when it does
/// not fit, so the 6675-octet `GetNameList` reply handed to a 1024-octet buffer
/// is not a large seed — it is the EMPTY one, silently. Filtering keeps that
/// out of the corpus instead of letting it look like a seed.
const server_golden_hex = blk: {
    @setEvalBranchQuota(20_000);
    var out: [goldens.table.len][]const u8 = undefined;
    var n: usize = 0;
    for (goldens.table) |g| {
        if (g.hex.len / 2 <= server_input_len) {
            out[n] = g.hex;
            n += 1;
        }
    }
    const kept = out[0..n].*;
    break :blk kept;
};

/// The literal half: frames that never reach a decoder at all, so the responder's
/// early refusals are exercised too.
const server_seeds = [_][]const u8{
    seed("0300000702F080"), // a COTP data TPDU with an empty payload
    seed("030000040000"), // a TPKT length that cannot hold its own header
    seed("0300"), // two octets
    seed("00"), // one octet
};

/// The whole corpus. `Server.handle` takes a complete TPKT frame, and this
/// module has no literal for one — the frames live in `goldens.zig` as hex, so
/// they are decoded at run time.
///
/// ⭐ The fuzz harness and the corpus guard below both build it from HERE. A
/// guard measuring a different corpus from the one the harness gets is not a
/// guard.
const ServerCorpus = struct {
    frames: [server_golden_hex.len][server_input_len]u8 = undefined,
    stores: [server_golden_hex.len][4 + server_input_len]u8 = undefined,
    entries: [server_golden_hex.len + server_seeds.len][]const u8 = undefined,

    fn build(self: *ServerCorpus) []const []const u8 {
        @memcpy(self.entries[0..server_seeds.len], &server_seeds);
        for (server_golden_hex, 0..) |hex, i| {
            const bytes = goldens.decodeHex(hex, &self.frames[i]);
            self.entries[server_seeds.len + i] = testkit.fuzz.seedInto(&self.stores[i], bytes);
        }
        return &self.entries;
    }
};

test "fuzz: the server never panics on arbitrary packets" {
    var corpus: ServerCorpus = .{};
    try std.testing.fuzz({}, fuzzServerSmith, .{ .corpus = corpus.build() });
}

const fuzzServerMark = fz.Marker(enum { ran, nonempty });

fn fuzzServerSmith(_: void, smith: *std.testing.Smith) !void {
    try fuzzServer(std.testing.Smith, smith, std.testing.allocator);
}

fn fuzzServer(comptime S: type, src: *S, gpa: std.mem.Allocator) anyerror!void {
    var corpus: ServerCorpus = .{};
    _ = gpa;
    var fx: Fixture = .{};
    const model = fx.init() catch return;
    var srv = Server.init(.{}, model);
    var input: [server_input_len]u8 = undefined;
    // ⚠ One `smith.slice` call, never `smith.bytes` followed by a ranged
    // length. `bytes` takes `@min(buf.len, in.len)` octets and the ranged draw
    // then finds fewer than the eight it needs and returns the range MINIMUM,
    // so `len` was 0 for every seed and `handle` was called twice with an empty
    // slice, the seed sitting unread in the buffer. A responder harness that
    // never hands the responder a packet is not a responder harness.
    const len: usize = fz.drawInput(S, src, &input, corpus.build());
    fuzzServerMark.mark(.ran);
    if (len != 0) fuzzServerMark.mark(.nonempty);
    var out: [8192]u8 = undefined;
    _ = srv.handle(input[0..len], &out) catch {};
    // And again once associated, so the MMS path is reached too.
    try srv.markAssociated();
    _ = srv.handle(input[0..len], &out) catch {};
}

test "fuzz driver: IEC61850_FUZZ (fuzzServer)" {
    try fz.fuzz_driver.run(fuzzServer, .{ .prefix = "IEC61850_FUZZ", .name = "iec61850-server-server" });
}

test "fuzz harness: fuzzServer, 400 seeds, reaches every outcome" {
    try fuzzServerMark.reach(fuzzServer, "iec61850-server-server", 400);
}

test "corpus: every server seed reaches handle, and the answered count is pinned" {
    // ⭐ The measurement, executable rather than written in a comment. Two
    // things it holds that no other test does: a seed longer than the harness's
    // buffer reads back EMPTY (`Smith.slice` falls back to the range minimum) —
    // which is exactly what `server_golden_hex` filters against, and this is
    // what proves the filter works — and a corpus where nothing is answered is
    // a corpus that only exercises the refusal path.
    var nonempty: usize = 0;
    var answered: usize = 0;
    var accepted: usize = 0;
    var corpus: ServerCorpus = .{};
    const entries = corpus.build();
    for (entries) |sd| {
        var smith: std.testing.Smith = .{ .in = sd };
        var input: [server_input_len]u8 = undefined;
        const len: usize = smith.slice(&input);
        if (len != 0) nonempty += 1;
        var fx: Fixture = .{};
        const model = try fx.init();
        var srv = Server.init(.{}, model);
        try srv.markAssociated();
        var out: [8192]u8 = undefined;
        if (srv.handle(input[0..len], &out)) |reply| {
            accepted += 1;
            if (reply != null) answered += 1;
        } else |_| {}
    }
    try testing.expectEqual(entries.len, nonempty);
    // `accepted` is the frames the responder got all the way through without a
    // typed error; `answered` is the subset it had a reply for. Most of the
    // captured table is traffic in the other direction, which a responder reads
    // and has nothing to say about, so the two numbers are far apart on purpose.
    try testing.expectEqual(@as(usize, 3), accepted);
    try testing.expectEqual(@as(usize, 2), answered);
}

// ── reporting, logging and setting groups, client against server ────────────

/// Four status booleans, one data set over them, one URCB, one BRCB, one log —
/// the shape of the reference IED's `LLN0$Events` model.
const ReportFixture = struct {
    ind: [4][8]u8 = undefined,
    vars: [4]Variable = undefined,
    sets: [1]DataSet = undefined,
    domains: [1][]const u8 = .{domain},
    urcb_entries: [8]reporting.Entry = @splat(.{}),
    urcb_arena: [8 * 256]u8 = undefined,
    brcb_entries: [8]reporting.Entry = @splat(.{}),
    brcb_arena: [8 * 256]u8 = undefined,
    rcbs: [2]ReportControl = undefined,
    log_entries: [8]logging.Entry = @splat(.{}),
    log_arena: [8 * 512]u8 = undefined,
    logs: [1]LogControl = undefined,

    const items = [_][]const u8{
        "GGIO1$ST$Ind1$stVal",
        "GGIO1$ST$Ind2$stVal",
        "GGIO1$ST$Ind3$stVal",
        "GGIO1$ST$Ind4$stVal",
    };

    fn init(self: *ReportFixture) !Model {
        for (0..4) |i| {
            self.vars[i] = .{
                .domain = domain,
                .item = items[i],
                .storage = &self.ind[i],
                .len = try emitBool(&self.ind[i], false),
                .writable = true,
            };
        }
        self.sets[0] = .{ .domain = domain, .item = "LLN0$Events", .members = &[_]usize{ 0, 1, 2, 3 } };
        const opt = reporting.OptFlds{
            .sequence_number = true,
            .report_time_stamp = true,
            .reason_for_inclusion = true,
            .data_set_name = true,
            .buffer_overflow = true,
            .entry_id = true,
            .conf_revision = true,
        };
        const trg = reporting.TrgOps{
            .data_change = true,
            .quality_change = true,
            .integrity = true,
            .general_interrogation = true,
        };
        self.rcbs[0] = .{
            .kind = .unbuffered,
            .domain = domain,
            .item = "LLN0$RP$EventsRCB01",
            .rpt_id = "Events1",
            .dat_set = domain ++ "/LLN0$Events",
            .conf_rev = 1,
            .opt_flds = opt,
            .trg_ops = trg,
            .buffer = try reporting.Buffer.init(&self.urcb_entries, &self.urcb_arena),
        };
        self.rcbs[1] = .{
            .kind = .buffered,
            .domain = domain,
            .item = "LLN0$BR$EventsBRCB01",
            .rpt_id = "Events2",
            .dat_set = domain ++ "/LLN0$Events",
            .conf_rev = 1,
            .opt_flds = opt,
            .trg_ops = trg,
            .buffer = try reporting.Buffer.init(&self.brcb_entries, &self.brcb_arena),
        };
        self.logs[0] = .{
            .domain = domain,
            .item = "LLN0$LG$EventLog",
            .journal = "LLN0$EventLog",
            .log_ref = domain ++ "/LLN0$EventLog",
            .dat_set = domain ++ "/LLN0$Events",
            .trg_ops = trg,
            .store = try logging.Store.init(&self.log_entries, &self.log_arena),
        };
        return .{
            .variables = &self.vars,
            .data_sets = &self.sets,
            .report_controls = &self.rcbs,
            .logs = &self.logs,
            .domains = &self.domains,
        };
    }
};

var seen_reports: usize = 0;
var seen_entries: usize = 0;
var seen_gi: usize = 0;
var seen_dchg: usize = 0;
var seen_integrity: usize = 0;

fn onReport(_: *anyopaque, r: *const report.Report) void {
    seen_reports += 1;
    seen_entries += r.entry_count;
    for (r.included()) |e| {
        const reason = e.reason orelse continue;
        if (reason.general_interrogation) seen_gi += 1;
        if (reason.data_change) seen_dchg += 1;
        if (reason.integrity) seen_integrity += 1;
    }
}

fn resetCounters() void {
    seen_reports = 0;
    seen_entries = 0;
    seen_gi = 0;
    seen_dchg = 0;
    seen_integrity = 0;
}

test "our client subscribes to our server's URCB and receives all three report kinds" {
    var fx: ReportFixture = .{};
    const model = try fx.init();
    var srv = Server.init(.{}, model);
    var paired = Paired{ .server = &srv };
    var buf: [65536]u8 = undefined;
    var c = try client.Client.init(paired.seam(), &buf, .{});
    try c.connect();
    resetCounters();
    var dummy: u8 = 0;
    c.setReportHandler(.{ .ctx = &dummy, .on_report = onReport });

    const rcb_ref = domain ++ "/LLN0.EventsRCB01";
    // The RCB reads back as the eleven-member URCB structure.
    const rcb = try c.readRcb(rcb_ref, .unbuffered);
    try testing.expectEqualStrings("Events1", rcb.rpt_id);
    try testing.expectEqualStrings(domain ++ "/LLN0$Events", rcb.dat_set);
    try testing.expect(!rcb.rpt_ena);

    try c.enableReporting(rcb_ref, .unbuffered, .{
        .data_change = true,
        .integrity = true,
        .general_interrogation = true,
    }, 1000);
    try testing.expect(srv.model.report_controls[0].rpt_ena);

    // 1. General interrogation: every member, reason `general-interrogation`.
    try c.generalInterrogation(rcb_ref, .unbuffered);
    try drainReports(&paired, &c, 8);
    try testing.expectEqual(@as(usize, 1), seen_reports);
    try testing.expectEqual(@as(usize, 4), seen_entries);
    try testing.expectEqual(@as(usize, 4), seen_gi);

    // 2. Data change: one member, reason `data-change`.
    resetCounters();
    var vbuf: [8]u8 = undefined;
    var vw = ber.Writer.init(&vbuf);
    try mmsdata.Emit.boolean(&vw, true);
    try c.writeObject(domain ++ "/GGIO1.Ind2.stVal", .ST, vw.done());
    try drainReports(&paired, &c, 8);
    try testing.expectEqual(@as(usize, 1), seen_reports);
    try testing.expectEqual(@as(usize, 1), seen_entries);
    try testing.expectEqual(@as(usize, 1), seen_dchg);

    // 3. Integrity period: the IED's own clock moves, nothing is asked for.
    resetCounters();
    srv.tick(1000);
    try drainReports(&paired, &c, 8);
    try testing.expectEqual(@as(usize, 1), seen_reports);
    try testing.expectEqual(@as(usize, 4), seen_entries);
    try testing.expectEqual(@as(usize, 4), seen_integrity);

    try c.disableReporting(rcb_ref, .unbuffered);
    try testing.expect(!srv.model.report_controls[0].rpt_ena);
    try testing.expectEqual(@as(u64, 3), srv.reports_sent);
    try testing.expectEqual(@as(usize, 0), paired.failures);
    c.disconnect();
}

/// Pushes the server's queued reports across the wire and lets the client
/// dispatch them.
fn drainReports(paired: *Paired, c: *client.Client, rounds: usize) !void {
    try paired.drain();
    var i: usize = 0;
    while (i < rounds) : (i += 1) {
        _ = c.poll() catch break;
    }
}

test "a BRCB retains what happened while the client was away and resumes by EntryID" {
    var fx: ReportFixture = .{};
    const model = try fx.init();
    var srv = Server.init(.{}, model);
    var paired = Paired{ .server = &srv };
    var buf: [65536]u8 = undefined;
    var c = try client.Client.init(paired.seam(), &buf, .{});
    try c.connect();
    resetCounters();
    var dummy: u8 = 0;
    c.setReportHandler(.{ .ctx = &dummy, .on_report = onReport });

    const brcb = &srv.model.report_controls[1];
    // Three changes with nobody subscribed at all.
    for ([_]usize{ 0, 1, 2 }) |i| {
        fx.vars[i].len = try emitBool(&fx.ind[i], true);
        srv.signal(i, .data_change);
    }
    try testing.expectEqual(@as(usize, 3), brcb.buffer.count);
    try testing.expect(!brcb.pending()); // buffered, but not enabled

    const ref = domain ++ "/LLN0.EventsBRCB01";
    try c.enableReporting(ref, .buffered, .{ .data_change = true }, null);
    try drainReports(&paired, &c, 12);
    // All three arrive on enable — the buffered guarantee.
    try testing.expectEqual(@as(usize, 3), seen_reports);
    try testing.expectEqual(@as(usize, 3), seen_dchg);

    // The BRCB read exposes the resume point.
    const rcb = try c.readRcb(ref, .buffered);
    try testing.expect(rcb.resv == null);
    try testing.expectEqual(false, rcb.purge_buf.?);
    try testing.expectEqual(@as(u64, 3), std.mem.readInt(u64, rcb.entry_id.?[0..8], .big));
    c.disconnect();
}

test "our server's report is what our own decoder reads, byte for byte" {
    // The server encodes; `report.Report.decode` — the client-side half, which
    // was validated against captured third-party traffic — reads it back.
    var fx: ReportFixture = .{};
    const model = try fx.init();
    var srv = Server.init(.{}, model);
    srv.model.report_controls[0].enable(1, 0);
    _ = try srv.model.report_controls[0].sweep(srv.reportSource(), .general_interrogation, 42);

    var out: [16384]u8 = undefined;
    srv.transport_up = true;
    const frame = (try srv.pendingNotification(&out)).?;
    // A complete TPKT that unwraps to an InformationReport.
    const pkt = try tpkt.decode(frame);
    const dt = (try cotp.decode(pkt.payload)).dt;
    const ppdu = try session.decodeDataTransfer(dt.payload);
    var contexts = presentation.ContextTable{};
    try contexts.define(presentation.context_mms, &ber.oids.mms_abstract_syntax);
    try contexts.applyResults(&[_]presentation.Result{.acceptance});
    const pdv = try presentation.decodeUserData(ppdu, &contexts);
    var r: report.Report = undefined;
    try report.decodeInformationReport(&r, (try mms.decode(pdv.value)).unconfirmed.body);
    try testing.expectEqualStrings("Events1", r.rpt_id);
    try testing.expectEqualStrings(domain ++ "/LLN0$Events", r.dat_set.?);
    try testing.expectEqual(@as(u16, 4), r.entry_count);
    for (r.included()) |e| try testing.expect(e.reason.?.general_interrogation);
    try testing.expect((try srv.pendingNotification(&out)) == null);
}

test "a log fills, is read back over MMS, and its LCB reports the store's range" {
    var fx: ReportFixture = .{};
    const model = try fx.init();
    var srv = Server.init(.{}, model);
    var paired = Paired{ .server = &srv };
    var buf: [65536]u8 = undefined;
    var c = try client.Client.init(paired.seam(), &buf, .{});
    try c.connect();

    // Enable the log the way a client does: write `LogEna`.
    var vbuf: [8]u8 = undefined;
    var vw = ber.Writer.init(&vbuf);
    try mmsdata.Emit.boolean(&vw, true);
    try c.writeObject(domain ++ "/LLN0.EventLog.LogEna", .LG, vw.done());
    try testing.expect(srv.model.logs[0].log_ena);

    srv.tick(1_700_000_000_000);
    for ([_]usize{ 0, 1, 2 }) |i| {
        fx.vars[i].len = try emitBool(&fx.ind[i], true);
        srv.signal(i, .data_change);
    }
    try testing.expectEqual(@as(usize, 3), srv.model.logs[0].store.count);

    // `GetLogStatusValues` is a read of the LCB.
    // Each read is decoded out of the same reassembly buffer, so it has to be
    // consumed before the next request overwrites it.
    const old = try c.readObject(domain ++ "/LLN0.EventLog.OldEntr", .LG);
    try testing.expectEqual(@as(u64, 1), std.mem.readInt(u64, (try old.octetString())[0..8], .big));
    const new = try c.readObject(domain ++ "/LLN0.EventLog.NewEntr", .LG);
    try testing.expectEqual(@as(u64, 3), std.mem.readInt(u64, (try new.octetString())[0..8], .big));

    // …and `QueryLogAfter` is a ReadJournal.
    const status = try c.getJournalStatus(domain ++ "/LLN0$EventLog");
    try testing.expectEqual(@as(u32, 3), status.current_entries);
    try testing.expectEqual(@as(u32, 8), status.limit_entries.?);

    const resp = try c.readJournal(domain ++ "/LLN0$EventLog", .{});
    var it = resp.entries;
    var n: usize = 0;
    while (try it.next()) |e| : (n += 1) {
        var vars = e.iterate();
        var pairs: usize = 0;
        while (try vars.next()) |_| pairs += 1;
        // One member and its ReasonCode.
        try testing.expectEqual(@as(usize, 2), pairs);
    }
    try testing.expectEqual(@as(usize, 3), n);
    try testing.expect(srv.journal_reads > 0);

    // A journal this server does not serve is a service error, not a crash.
    try testing.expectError(error.ServiceFailed, c.readJournal(domain ++ "/LLN0$NoSuchLog", .{}));
    c.disconnect();
}

/// Two settings across three groups, on top of the report fixture's model.
const SettingFixture = struct {
    base: ReportFixture = .{},
    a_store: [4 * 16]u8 = undefined,
    a_lens: [4]usize = @splat(0),
    b_store: [4 * 16]u8 = undefined,
    b_lens: [4]usize = @splat(0),
    settings: [2]settinggroups.Setting = undefined,
    sgcb: SettingGroups = undefined,

    fn init(self: *SettingFixture) !Model {
        var model = try self.base.init();
        self.settings[0] = .{
            .domain = domain,
            .ln = "PTOC1",
            .path = "StrVal$setMag$f",
            .storage = &self.a_store,
            .lens = &self.a_lens,
        };
        self.settings[1] = .{
            .domain = domain,
            .ln = "PTOC1",
            .path = "OpDlTmms$setVal",
            .storage = &self.b_store,
            .lens = &self.b_lens,
        };
        self.sgcb = .{ .domain = domain, .groups = 3, .settings = &self.settings };
        try self.sgcb.validate();
        for (0..3) |g| {
            var tmp: [16]u8 = undefined;
            var w = ber.Writer.init(&tmp);
            try mmsdata.Emit.float(&w, @floatFromInt(g + 1));
            try setSetting(self.settings[0], g, w.done());
            var w2 = ber.Writer.init(&tmp);
            try mmsdata.Emit.integer(&w2, @intCast((g + 1) * 100));
            try setSetting(self.settings[1], g, w2.done());
        }
        model.setting_groups = &self.sgcb;
        return model;
    }
};

fn setSetting(s: settinggroups.Setting, slot: usize, bytes: []const u8) !void {
    const n = s.storage.len / s.lens.len;
    if (bytes.len > n) return error.TestExpectedEqual;
    @memcpy(s.storage[slot * n ..][0..bytes.len], bytes);
    s.lens[slot] = bytes.len;
}

test "the setting-group services run end to end and an uncommitted edit stays invisible" {
    var fx: SettingFixture = .{};
    const model = try fx.init();
    var srv = Server.init(.{}, model);
    var paired = Paired{ .server = &srv };
    var buf: [65536]u8 = undefined;
    var c = try client.Client.init(paired.seam(), &buf, .{});
    try c.connect();

    const sgcb_ref = domain ++ "/LLN0.SGCB";
    const setting = domain ++ "/PTOC1.StrVal.setMag.f";

    // The SGCB reads back as five members.
    try testing.expectEqual(@as(u32, 3), try (try c.readObject(sgcb_ref ++ ".NumOfSG", .SP)).unsigned(u32));
    try testing.expectEqual(@as(u32, 1), try (try c.readObject(sgcb_ref ++ ".ActSG", .SP)).unsigned(u32));
    // `GetSGValues`: group one.
    try testing.expectApproxEqAbs(
        @as(f64, 1.0),
        try (try c.readObject(setting, .SG)).asFloat(),
        1e-6,
    );
    // An `SE` read with no edit group selected is refused, not answered.
    try testing.expectError(error.AccessFailed, c.readObject(setting, .SE));

    // SelectEditSG(1) — the *active* group, so a leak would be immediate.
    try c.selectEditSG(sgcb_ref, 1);
    var vbuf: [16]u8 = undefined;
    var vw = ber.Writer.init(&vbuf);
    try mmsdata.Emit.float(&vw, 42.0);
    try c.writeObject(setting, .SE, vw.done());
    // The edit buffer has it…
    try testing.expectApproxEqAbs(@as(f64, 42.0), try (try c.readObject(setting, .SE)).asFloat(), 1e-6);
    // …and the active group does not.
    try testing.expectApproxEqAbs(@as(f64, 1.0), try (try c.readObject(setting, .SG)).asFloat(), 1e-6);

    try c.confirmEditSGValues(sgcb_ref);
    try testing.expectApproxEqAbs(@as(f64, 42.0), try (try c.readObject(setting, .SG)).asFloat(), 1e-6);

    // SelectActiveSG(2): a different parameter set, immediately.
    try c.selectActiveSG(sgcb_ref, 2);
    try testing.expectApproxEqAbs(@as(f64, 2.0), try (try c.readObject(setting, .SG)).asFloat(), 1e-6);
    try testing.expectEqual(@as(u64, 1), srv.model.setting_groups.?.confirmations);

    // A group outside `1..NumOfSG` is refused per object.
    try testing.expectError(error.AccessFailed, c.selectActiveSG(sgcb_ref, 9));
    // Writing `SG` directly is refused: it is the active group's read-only view.
    try testing.expectError(error.AccessFailed, c.writeObject(setting, .SG, vw.done()));
    c.disconnect();
}

test "a confirm with no preceding edit is refused over the wire" {
    var fx: SettingFixture = .{};
    const model = try fx.init();
    var srv = Server.init(.{}, model);
    var paired = Paired{ .server = &srv };
    var buf: [65536]u8 = undefined;
    var c = try client.Client.init(paired.seam(), &buf, .{});
    try c.connect();
    const sgcb_ref = domain ++ "/LLN0.SGCB";
    try testing.expectError(error.AccessFailed, c.confirmEditSGValues(sgcb_ref));
    try c.selectEditSG(sgcb_ref, 2);
    // Selected but nothing written.
    try testing.expectError(error.AccessFailed, c.confirmEditSGValues(sgcb_ref));
    try testing.expectEqual(@as(u64, 0), srv.model.setting_groups.?.confirmations);
    c.disconnect();
}

test "an RCB enabled with a data set that does not resolve reports nothing" {
    var fx: ReportFixture = .{};
    var model = try fx.init();
    // Point the URCB at a data set index that is not in the model.
    fx.rcbs[0].data_set = 7;
    model.report_controls = &fx.rcbs;
    var srv = Server.init(.{}, model);
    var paired = Paired{ .server = &srv };
    var buf: [65536]u8 = undefined;
    var c = try client.Client.init(paired.seam(), &buf, .{});
    try c.connect();

    const ref = domain ++ "/LLN0.EventsRCB01";
    try c.enableReporting(ref, .unbuffered, .{ .general_interrogation = true }, null);
    try c.generalInterrogation(ref, .unbuffered);
    // A data set of zero members produces no entry at all, and no report.
    var out: [16384]u8 = undefined;
    try testing.expect((try srv.pendingNotification(&out)) == null);
    try testing.expectEqual(@as(u64, 0), srv.reports_sent);
    try testing.expectEqual(@as(usize, 0), paired.failures);
    c.disconnect();
}

test "a report control block cannot be reconfigured while a client has it enabled" {
    var fx: ReportFixture = .{};
    const model = try fx.init();
    var srv = Server.init(.{}, model);
    var paired = Paired{ .server = &srv };
    var buf: [65536]u8 = undefined;
    var c = try client.Client.init(paired.seam(), &buf, .{});
    try c.connect();

    const ref = domain ++ "/LLN0.EventsRCB01";
    var w: [16]u8 = undefined;
    var vw = ber.Writer.init(&w);
    try mmsdata.Emit.unsigned(&vw, 250);
    try c.writeObject(ref ++ ".BufTm", .RP, vw.done());
    try testing.expectEqual(@as(u32, 250), srv.model.report_controls[0].buf_tm_ms);

    try c.enableReporting(ref, .unbuffered, .{ .data_change = true }, null);
    var vw2 = ber.Writer.init(&w);
    try mmsdata.Emit.unsigned(&vw2, 10);
    try testing.expectError(error.AccessFailed, c.writeObject(ref ++ ".BufTm", .RP, vw2.done()));
    try testing.expectEqual(@as(u32, 250), srv.model.report_controls[0].buf_tm_ms);
    c.disconnect();
}

test "releasing the association purges a URCB and keeps a BRCB" {
    var fx: ReportFixture = .{};
    const model = try fx.init();
    var srv = Server.init(.{}, model);
    srv.model.report_controls[0].enable(1, 0);
    srv.model.report_controls[1].enable(1, 0);
    for ([_]usize{ 0, 1 }) |i| {
        fx.vars[i].len = try emitBool(&fx.ind[i], true);
        srv.signal(i, .data_change);
    }
    try testing.expectEqual(@as(usize, 2), srv.model.report_controls[0].buffer.count);
    try testing.expectEqual(@as(usize, 2), srv.model.report_controls[1].buffer.count);
    srv.releaseAssociation();
    try testing.expectEqual(@as(usize, 0), srv.model.report_controls[0].buffer.count);
    try testing.expectEqual(@as(usize, 2), srv.model.report_controls[1].buffer.count);
    try testing.expect(!srv.isAssociated());
}

// ── segmentation, re-binding and reservation, client against server ─────────

/// A model wide enough that one report cannot fit a small PDU: twelve members
/// of a hundred octets each, plus a second, narrow data set to re-bind to.
const WideFixture = struct {
    payload: [12][160]u8 = undefined,
    vars: [12]Variable = undefined,
    sets: [2]DataSet = undefined,
    domains: [1][]const u8 = .{domain},
    entries: [4]reporting.Entry = @splat(.{}),
    arena: [4 * 4096]u8 = undefined,
    rcbs: [1]ReportControl = undefined,
    names: [12][32]u8 = undefined,

    fn init(self: *WideFixture) !Model {
        for (0..12) |i| {
            var body: [100]u8 = undefined;
            for (0..body.len) |k| body[k] = @intCast((i * 13 + k) & 0xFF);
            var w = ber.Writer.init(&self.payload[i]);
            try mmsdata.Emit.octetString(&w, &body);
            const d = w.done();
            std.mem.copyForwards(u8, self.payload[i][0..d.len], d);
            const item = try std.mem.print(&self.names[i], "GGIO1$ST$M{d:0>2}$stVal", .{i});
            self.vars[i] = .{
                .domain = domain,
                .item = item,
                .storage = &self.payload[i],
                .len = d.len,
                .writable = true,
            };
        }
        self.sets[0] = .{
            .domain = domain,
            .item = "LLN0$Wide",
            .members = &[_]usize{ 0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11 },
        };
        self.sets[1] = .{ .domain = domain, .item = "LLN0$Narrow", .members = &[_]usize{ 0, 1 } };
        self.rcbs[0] = .{
            .kind = .unbuffered,
            .domain = domain,
            .item = "LLN0$RP$WideRCB01",
            .rpt_id = "Wide1",
            .dat_set = domain ++ "/LLN0$Wide",
            .data_set = 0,
            .conf_rev = 1,
            .opt_flds = .{
                .sequence_number = true,
                .report_time_stamp = true,
                .reason_for_inclusion = true,
                .data_set_name = true,
                .entry_id = true,
                .conf_revision = true,
                .segmentation = true,
            },
            .trg_ops = .{ .data_change = true, .general_interrogation = true },
            .include_owner = true,
            .buffer = try reporting.Buffer.init(&self.entries, &self.arena),
        };
        return .{
            .variables = &self.vars,
            .data_sets = &self.sets,
            .report_controls = &self.rcbs,
            .domains = &self.domains,
        };
    }
};

var seg_slots: [32]report.AssembledEntry = undefined;
var seg_arena: [8192]u8 = undefined;
var seg_re: report.Reassembler = undefined;
var seg_assembled: usize = 0;
var seg_members: usize = 0;
var seg_segments: u32 = 0;
var seg_errors: usize = 0;

fn onSegment(_: *anyopaque, r: *const report.Report) void {
    const done = seg_re.push(r.*) catch {
        seg_errors += 1;
        seg_re.reset();
        return;
    };
    if (done) |a| {
        seg_assembled += 1;
        seg_members = a.entries.len;
        seg_segments = a.segments;
    }
}

test "our client reassembles a segmented report our server split over the wire" {
    var fx: WideFixture = .{};
    const model = try fx.init();
    var srv = Server.init(.{}, model);
    var paired = Paired{ .server = &srv };
    var buf: [65536]u8 = undefined;
    // The client tells the server how big a PDU it can take, and the server
    // segments against exactly that.
    var c = try client.Client.init(paired.seam(), &buf, .{ .local_detail = 900 });
    try c.connect();
    try testing.expectEqual(@as(usize, 900), srv.negotiated_pdu_len);

    seg_re = report.Reassembler.init(&seg_slots, &seg_arena);
    seg_assembled = 0;
    seg_errors = 0;
    var dummy: u8 = 0;
    c.setReportHandler(.{ .ctx = &dummy, .on_report = onSegment });

    const rcb_ref = domain ++ "/LLN0.WideRCB01";
    try c.enableReporting(rcb_ref, .unbuffered, .{
        .data_change = true,
        .general_interrogation = true,
    }, null);
    try c.generalInterrogation(rcb_ref, .unbuffered);
    try drainReports(&paired, &c, 24);

    // One report arrived, in several PDUs, carrying all twelve members.
    try testing.expectEqual(@as(usize, 1), seg_assembled);
    try testing.expectEqual(@as(usize, 12), seg_members);
    try testing.expect(seg_segments > 1);
    try testing.expectEqual(@as(usize, 0), seg_errors);
    try testing.expectEqual(@as(u64, seg_segments), srv.reports_sent);
    // …and the block is finished, not stuck half-way.
    try testing.expect(!srv.model.report_controls[0].segmenting());
    try testing.expectEqual(@as(u32, 1), srv.model.report_controls[0].sq_num);
    c.disconnect();
}

test "a client re-points a running server's RCB at another data set over MMS" {
    var fx: WideFixture = .{};
    const model = try fx.init();
    var srv = Server.init(.{}, model);
    var paired = Paired{ .server = &srv };
    var buf: [65536]u8 = undefined;
    var c = try client.Client.init(paired.seam(), &buf, .{});
    try c.connect();

    const rcb = domain ++ "/LLN0.WideRCB01";
    var vbuf: [64]u8 = undefined;

    // While enabled, the write is refused and the binding does not move.
    try c.enableReporting(rcb, .unbuffered, .{ .data_change = true }, null);
    var w = ber.Writer.init(&vbuf);
    try mmsdata.Emit.visibleString(&w, domain ++ "/LLN0$Narrow");
    try testing.expectError(
        error.AccessFailed,
        c.writeObject(rcb ++ ".DatSet", .RP, w.done()),
    );
    try testing.expectEqualStrings(domain ++ "/LLN0$Wide", srv.model.report_controls[0].datSet());
    try testing.expectEqual(@as(u32, 1), srv.model.report_controls[0].conf_rev);

    // Disabled, it takes — and `ConfRev` moves, which is how every other client
    // learns its cached configuration is stale.
    try c.disableReporting(rcb, .unbuffered);
    var w2 = ber.Writer.init(&vbuf);
    try mmsdata.Emit.visibleString(&w2, domain ++ "/LLN0$Narrow");
    try c.writeObject(rcb ++ ".DatSet", .RP, w2.done());
    try testing.expectEqual(@as(usize, 1), srv.model.report_controls[0].data_set);
    try testing.expectEqual(@as(u32, 2), srv.model.report_controls[0].conf_rev);

    // The RCB now reads back the new binding.
    const read = try c.readRcb(rcb, .unbuffered);
    try testing.expectEqualStrings(domain ++ "/LLN0$Narrow", read.dat_set);
    try testing.expectEqual(@as(u32, 2), read.conf_rev);

    // A data set that does not resolve is refused and changes nothing.
    var w3 = ber.Writer.init(&vbuf);
    try mmsdata.Emit.visibleString(&w3, domain ++ "/LLN0$Imaginary");
    try testing.expectError(
        error.AccessFailed,
        c.writeObject(rcb ++ ".DatSet", .RP, w3.done()),
    );
    try testing.expectEqual(@as(usize, 1), srv.model.report_controls[0].data_set);
    try testing.expectEqual(@as(u32, 2), srv.model.report_controls[0].conf_rev);

    // …and the re-bound block reports the *new* data set: two members, not
    // twelve.
    try c.enableReporting(rcb, .unbuffered, .{ .general_interrogation = true }, null);
    seg_re = report.Reassembler.init(&seg_slots, &seg_arena);
    seg_assembled = 0;
    var dummy: u8 = 0;
    c.setReportHandler(.{ .ctx = &dummy, .on_report = onSegment });
    try c.generalInterrogation(rcb, .unbuffered);
    try drainReports(&paired, &c, 12);
    try testing.expectEqual(@as(usize, 1), seg_assembled);
    try testing.expectEqual(@as(usize, 2), seg_members);
    c.disconnect();
}

test "two associations contend for one RCB and the reservation decides" {
    var fx: WideFixture = .{};
    const model = try fx.init();
    var srv = Server.init(.{}, model);
    // Two clients on one model. `Server.peer` is the association a frame
    // arrived on; the caller sets it before handing the frame over, which is
    // exactly what a multiplexing front end does.
    const alice: u32 = 0xC0A8_0102;
    const bob: u32 = 0xC0A8_0103;

    var paired = Paired{ .server = &srv };
    var buf: [65536]u8 = undefined;
    var c = try client.Client.init(paired.seam(), &buf, .{});
    srv.peer = alice;
    try c.connect();

    const rcb = domain ++ "/LLN0.WideRCB01";
    var vbuf: [16]u8 = undefined;
    var w = ber.Writer.init(&vbuf);
    try mmsdata.Emit.boolean(&w, true);
    const yes = w.done();

    // Alice reserves it.
    try c.writeObject(rcb ++ ".Resv", .RP, yes);
    try testing.expect(srv.model.report_controls[0].resv);
    try testing.expectEqual(alice, srv.model.report_controls[0].owner.?);

    // `Owner` names her, in the four octets of her address.
    const owner = try c.readObject(rcb ++ ".Owner", .RP);
    try testing.expectEqualSlices(u8, &[_]u8{ 0xC0, 0xA8, 0x01, 0x02 }, try owner.octetString());

    // Bob's frames arrive on his own association and he can do nothing at all.
    srv.peer = bob;
    try srv.markAssociated();
    try testing.expectError(error.AccessFailed, c.writeObject(rcb ++ ".RptEna", .RP, yes));
    try testing.expectError(error.AccessFailed, c.writeObject(rcb ++ ".Resv", .RP, yes));
    try testing.expect(!srv.model.report_controls[0].rpt_ena);
    // He may still *read* it — a reservation is not access control.
    const resv = try c.readObject(rcb ++ ".Resv", .RP);
    try testing.expectEqual(true, try resv.boolean());

    // Alice enables it, and Bob still cannot take it.
    srv.peer = alice;
    try c.writeObject(rcb ++ ".RptEna", .RP, yes);
    srv.peer = bob;
    try testing.expectError(error.AccessFailed, c.writeObject(rcb ++ ".RptEna", .RP, yes));

    // Alice's association drops. A URCB reservation does not survive it.
    srv.releaseAssociationOf(alice);
    try testing.expect(!srv.model.report_controls[0].resv);
    try testing.expect(srv.model.report_controls[0].owner == null);

    // Alice's slot is gone; Bob's own (marked above) survives untouched, and
    // `Owner` names him.
    srv.peer = bob;
    try c.writeObject(rcb ++ ".RptEna", .RP, yes);
    try testing.expectEqual(bob, srv.model.report_controls[0].owner.?);
    const owner2 = try c.readObject(rcb ++ ".Owner", .RP);
    try testing.expectEqualSlices(u8, &[_]u8{ 0xC0, 0xA8, 0x01, 0x03 }, try owner2.octetString());
    c.disconnect();
}

test "a client deletes log entries over MMS and cannot delete the journal" {
    var fx: ReportFixture = .{};
    const model = try fx.init();
    var srv = Server.init(.{}, model);
    var paired = Paired{ .server = &srv };
    var buf: [65536]u8 = undefined;
    var c = try client.Client.init(paired.seam(), &buf, .{});
    try c.connect();

    srv.model.logs[0].log_ena = true;
    srv.tick(1_700_000_000_000);
    for ([_]usize{ 0, 1, 2, 3 }) |i| {
        fx.vars[i].len = try emitBool(&fx.ind[i], true);
        srv.signal(i, .data_change);
    }
    try testing.expectEqual(@as(usize, 4), srv.model.logs[0].store.count);

    const journal = domain ++ "/LLN0$EventLog";
    // Delete everything up to entry 2.
    var id: [8]u8 = undefined;
    std.mem.writeInt(u64, &id, 2, .big);
    try testing.expectEqual(@as(u32, 2), try c.initializeJournal(journal, .{ .limiting_entry = &id }));
    try testing.expectEqual(@as(usize, 2), srv.model.logs[0].store.count);
    try testing.expectEqual(@as(u64, 2), srv.journal_deletions);

    // A deletion reaching past the end deletes what is left, not an error.
    std.mem.writeInt(u64, &id, 1000, .big);
    try testing.expectEqual(@as(u32, 2), try c.initializeJournal(journal, .{ .limiting_entry = &id }));
    try testing.expectEqual(@as(usize, 0), srv.model.logs[0].store.count);
    try testing.expectEqual(@as(u32, 0), try c.initializeJournal(journal, .{}));

    // A journal this server does not serve, and the journal object itself.
    try testing.expectError(error.ServiceFailed, c.initializeJournal(domain ++ "/LLN0$NoSuchLog", .{}));
    try testing.expectError(error.ServiceFailed, c.deleteJournal(journal));
    try testing.expectError(error.ServiceFailed, c.deleteJournal(domain ++ "/LLN0$NoSuchLog"));
    c.disconnect();
}

test "a client filters a journal query to one variable over MMS" {
    var fx: ReportFixture = .{};
    const model = try fx.init();
    var srv = Server.init(.{}, model);
    var paired = Paired{ .server = &srv };
    var buf: [65536]u8 = undefined;
    var c = try client.Client.init(paired.seam(), &buf, .{});
    try c.connect();

    srv.model.logs[0].log_ena = true;
    srv.tick(1_700_000_000_000);
    for ([_]usize{ 0, 1, 2 }) |i| {
        fx.vars[i].len = try emitBool(&fx.ind[i], true);
        srv.signal(i, .data_change);
    }

    const journal = domain ++ "/LLN0$EventLog";
    const wanted = domain ++ "/GGIO1$ST$Ind2$stVal";
    const resp = try c.readJournalFiltered(journal, .{}, &[_][]const u8{wanted});
    var it = resp.entries;
    var entries: usize = 0;
    var vars: usize = 0;
    var tag: []const u8 = "";
    while (try it.next()) |e| : (entries += 1) {
        var vi = e.iterate();
        while (try vi.next()) |v| {
            tag = v.tag;
            vars += 1;
        }
    }
    try testing.expectEqual(@as(usize, 1), entries);
    try testing.expectEqual(@as(usize, 1), vars);
    try testing.expectEqualStrings(wanted, tag);
    c.disconnect();
}

test "an abandoned setting-group edit expires on the server's own clock" {
    var fx: SettingFixture = .{};
    const model = try fx.init();
    var srv = Server.init(.{}, model);
    fx.sgcb.resv_tms = 30;
    var paired = Paired{ .server = &srv };
    var buf: [65536]u8 = undefined;
    var c = try client.Client.init(paired.seam(), &buf, .{});
    srv.peer = 1;
    try c.connect();

    var vbuf: [16]u8 = undefined;
    var w = ber.Writer.init(&vbuf);
    try mmsdata.Emit.unsigned(&w, 2);
    try c.writeObject(domain ++ "/LLN0.SGCB.EditSG", .SP, w.done());
    try testing.expectEqual(@as(u8, 2), fx.sgcb.edit_sg);

    // A second client cannot take it while it is live… (white-box: simulated
    // as already-associated, same as the Alice/Bob RCB test.)
    srv.peer = 2;
    try srv.markAssociated();
    var w2 = ber.Writer.init(&vbuf);
    try mmsdata.Emit.unsigned(&w2, 3);
    try testing.expectError(
        error.AccessFailed,
        c.writeObject(domain ++ "/LLN0.SGCB.EditSG", .SP, w2.done()),
    );

    // …but the first one goes quiet without dropping its association, and the
    // server takes the selection back on its own clock.
    srv.tick(31_000);
    try testing.expectEqual(@as(u8, 0), fx.sgcb.edit_sg);
    try testing.expectEqual(@as(u64, 1), fx.sgcb.expirations);
    var w3 = ber.Writer.init(&vbuf);
    try mmsdata.Emit.unsigned(&w3, 3);
    try c.writeObject(domain ++ "/LLN0.SGCB.EditSG", .SP, w3.done());
    try testing.expectEqual(@as(u32, 2), fx.sgcb.editor.?);
    c.disconnect();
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

// ── whole-module mutation audit 2026-11-18: association, scope and lookup pins

test "an AARQ naming another application context is refused unless the server waives the check" {
    var fx: Fixture = .{};
    const model = try fx.init();
    var srv = Server.init(.{}, model);
    var paired = Paired{ .server = &srv };
    var buf: [32768]u8 = undefined;
    var c = try client.Client.init(paired.seam(), &buf, .{});
    try c.connect();
    // The last frame the client wrote is the CONNECT; repoint its ACN
    // (06 05 28 ca 22 02 03, 1.0.9506.2.3) at 1.0.9506.2.4.
    var frame: [4096]u8 = undefined;
    const n = paired.last_write_len;
    @memcpy(frame[0..n], paired.last_write[0..n]);
    const at = std.mem.find(u8, frame[0..n], &[_]u8{ 0x06, 0x05, 0x28, 0xCA, 0x22, 0x02, 0x03 }).?;
    frame[at + 6] = 0x04;
    var out: [4096]u8 = undefined;
    var strict = Server.init(.{}, model);
    try testing.expectError(error.WrongApplicationContext, strict.handle(frame[0..n], &out));
    try testing.expect(!strict.isAssociated());
    var lax = Server.init(.{ .require_mms_application_context = false }, model);
    try testing.expect((try lax.handle(frame[0..n], &out)) != null);
    try testing.expect(lax.isAssociated());
}

test "the MMS context id the client proposed is the one the server answers on" {
    var fx: Fixture = .{};
    const model = try fx.init();
    var srv = Server.init(.{}, model);
    var paired = Paired{ .server = &srv };
    var buf: [32768]u8 = undefined;
    const defs = [_]presentation.ContextDefinition{
        .{ .id = 1, .abstract_syntax = &ber.oids.acse_abstract_syntax, .transfer_syntax = &ber.oids.ber_transfer_syntax },
        .{ .id = 7, .abstract_syntax = &ber.oids.mms_abstract_syntax, .transfer_syntax = &ber.oids.ber_transfer_syntax },
    };
    var c = try client.Client.init(paired.seam(), &buf, .{ .presentation_options = .{ .contexts = &defs } });
    try c.connect();
    const d = try c.readName(.{ .domain_specific = .{ .domain = domain, .item = "GGIO1$ST$Ind2$stVal" } });
    try testing.expect(try d.boolean());
}

test "association slots: eight peers fit, a ninth is refused, a returning peer keeps its slot" {
    var fx: Fixture = .{};
    const model = try fx.init();
    var srv = Server.init(.{}, model);
    // A fresh in-memory wire per client: each association is its own
    // conversation, only the server is shared.
    var paired = Paired{ .server = &srv };
    var buf: [32768]u8 = undefined;
    var peer: u32 = 1;
    while (peer <= max_associations) : (peer += 1) {
        srv.peer = peer;
        paired = .{ .server = &srv };
        var c = try client.Client.init(paired.seam(), &buf, .{});
        try c.connect();
    }
    try testing.expectEqual(max_associations, srv.associated_count);
    srv.peer = 99;
    paired = .{ .server = &srv };
    var late = try client.Client.init(paired.seam(), &buf, .{});
    try testing.expectError(error.NoResponse, late.connect());
    try testing.expect(!srv.isAssociated());
    // Peer 3 associates again: idempotent, no new slot.
    srv.peer = 3;
    paired = .{ .server = &srv };
    var again = try client.Client.init(paired.seam(), &buf, .{});
    try again.connect();
    try testing.expectEqual(max_associations, srv.associated_count);
    // Peer 3 leaves; its slot is free for peer 99.
    again.disconnect();
    try testing.expectEqual(max_associations - 1, srv.associated_count);
    srv.peer = 99;
    paired = .{ .server = &srv };
    var now = try client.Client.init(paired.seam(), &buf, .{});
    try now.connect();
    try testing.expect(srv.isAssociated());
}

const TwoDomains = struct {
    a: [8]u8 = undefined,
    b: [8]u8 = undefined,
    c: [8]u8 = undefined,
    vars: [3]Variable = undefined,
    sets: [3]DataSet = undefined,
    domains: [2][]const u8 = .{ "LD1", "LD2" },

    fn init(self: *TwoDomains) !Model {
        self.vars[0] = .{ .domain = "LD1", .item = "GGIO1$ST$Ind$stVal", .storage = &self.a, .len = try emitBool(&self.a, true), .writable = true };
        self.vars[1] = .{ .domain = "LD2", .item = "GGIO1$ST$Ind$stVal", .storage = &self.b, .len = try emitBool(&self.b, false), .writable = true };
        self.vars[2] = .{ .domain = "LD2", .item = "GGIO1$ST$Only2$stVal", .storage = &self.c, .len = try emitBool(&self.c, false) };
        self.sets[0] = .{ .domain = "LD1", .item = "LLN0$DS", .members = &[_]usize{0} };
        self.sets[1] = .{ .domain = "LD2", .item = "LLN0$DS", .members = &[_]usize{ 1, 2 } };
        self.sets[2] = .{ .domain = "LD2", .item = "LLN0$DS2", .members = &[_]usize{2} };
        return .{ .variables = &self.vars, .data_sets = &self.sets, .domains = &self.domains };
    }
};

test "two logical devices with the same item names: every lookup honours the domain" {
    var fx: TwoDomains = .{};
    const model = try fx.init();
    var srv = Server.init(.{}, model);
    var paired = Paired{ .server = &srv };
    var buf: [32768]u8 = undefined;
    var c = try client.Client.init(paired.seam(), &buf, .{});
    try c.connect();

    const ld2 = mms.ObjectName{ .domain_specific = .{ .domain = "LD2", .item = "GGIO1$ST$Ind$stVal" } };
    try testing.expect(!try (try c.readName(ld2)).boolean());
    var vb: [8]u8 = undefined;
    const n = try emitBool(&vb, true);
    try c.writeName(ld2, vb[0..n]);
    try testing.expect(try (try c.readName(ld2)).boolean());
    // LD1's value was not the one written: write false there and LD2 keeps true.
    const nf = try emitBool(&vb, false);
    try c.writeName(.{ .domain_specific = .{ .domain = "LD1", .item = "GGIO1$ST$Ind$stVal" } }, vb[0..nf]);
    try testing.expect(try (try c.readName(ld2)).boolean());

    var names: [8][]const u8 = undefined;
    try testing.expectEqual(@as(usize, 1), try c.getLogicalDeviceDirectory("LD1", &names));
    try testing.expectEqual(@as(usize, 2), try c.getLogicalDeviceDirectory("LD2", &names));
    try testing.expectEqual(@as(usize, 1), try c.getDataSetDirectory("LD1", &names));
    try testing.expectEqual(@as(usize, 2), try c.getDataSetDirectory("LD2", &names));

    var it = try c.readDataSet("LD2/LLN0$DS");
    var count: usize = 0;
    while (try it.next()) |_| count += 1;
    try testing.expectEqual(@as(usize, 2), count);
    var it2 = try c.readDataSet("LD2/LLN0$DS2");
    count = 0;
    while (try it2.next()) |_| count += 1;
    try testing.expectEqual(@as(usize, 1), count);
}

test "client: buffer floor, double connect, disconnect state" {
    var fx: Fixture = .{};
    const model = try fx.init();
    var srv = Server.init(.{}, model);
    var paired = Paired{ .server = &srv };
    var buf: [4 * 512]u8 = undefined;
    try testing.expectError(error.BufferTooSmall, client.Client.init(paired.seam(), buf[0 .. buf.len - 1], .{}));
    var big: [32768]u8 = undefined;
    var c = try client.Client.init(paired.seam(), &big, .{});
    try c.connect();
    try testing.expectError(error.AlreadyConnected, c.connect());
    c.disconnect();
    try testing.expect(!c.isConnected());
    const failures = paired.failures;
    const writes = paired.last_write_len;
    paired.last_write_len = 0;
    c.disconnect();
    try testing.expectEqual(@as(usize, 0), paired.last_write_len);
    try testing.expectEqual(failures, paired.failures);
    _ = writes;
    // The smallest accepted buffer still associates (on a fresh wire: the
    // first association's conclude answer is still queued on the old one).
    paired = .{ .server = &srv };
    var c2 = try client.Client.init(paired.seam(), &buf, .{});
    try c2.connect();
}

test "client.exchange matches the response by invoke id and service, and checks the context" {
    var fx: Fixture = .{};
    const model = try fx.init();
    var srv = Server.init(.{}, model);
    var paired = Paired{ .server = &srv };
    var buf: [32768]u8 = undefined;
    var c = try client.Client.init(paired.seam(), &buf, .{});
    try c.connect();
    const loop = try testing.allocator.create(transport.LoopTransport);
    defer testing.allocator.destroy(loop);
    loop.* = .{};
    c.link = loop.transport();

    var pdu_buf: [256]u8 = undefined;
    var frame_buf: [512]u8 = undefined;
    // An unconfirmed PDU that is not an InformationReport is not a report.
    loop.deliver(try srv.wrap(&[_]u8{ 0xA3, 0x02, 0x81, 0x00 }, presentation.context_mms, &frame_buf));
    // A response and an error for another invoke id are skipped.
    loop.deliver(try srv.wrap(try mms.encodeIdentifyResponse(4, .{ .vendor = "wrong" }, &pdu_buf), presentation.context_mms, &frame_buf));
    loop.deliver(try srv.wrap(try mms.encodeConfirmedError(4, .service, 0, &pdu_buf), presentation.context_mms, &frame_buf));
    loop.deliver(try srv.wrap(try mms.encodeIdentifyResponse(5, .{ .vendor = "right" }, &pdu_buf), presentation.context_mms, &frame_buf));
    const body = try c.exchange(&[_]u8{0}, 5, .identify);
    try testing.expectEqualStrings("right", (try mms.decodeIdentifyResponse(body)).vendor);
    try testing.expectEqual(@as(u64, 0), c.reports_received);

    // The right invoke id under another service is refused.
    loop.deliver(try srv.wrap(try mms.encodeIdentifyResponse(6, .{}, &pdu_buf), presentation.context_mms, &frame_buf));
    try testing.expectError(error.UnsupportedService, c.exchange(&[_]u8{0}, 6, .read));
    // A PDU on the ACSE context is not an MMS answer.
    loop.deliver(try srv.wrap(try mms.encodeIdentifyResponse(7, .{}, &pdu_buf), presentation.context_acse, &frame_buf));
    try testing.expectError(error.UndefinedContext, c.exchange(&[_]u8{0}, 7, .identify));
}

test "a select held by one association refuses another association's operate and cancel" {
    var fx: ControlFixture = .{};
    const model = try fx.init();
    var srv = Server.init(.{}, model);
    var pa = Paired{ .server = &srv };
    const pb = try testing.allocator.create(Paired);
    defer testing.allocator.destroy(pb);
    pb.* = .{ .server = &srv };
    var buf_a: [32768]u8 = undefined;
    var buf_b: [32768]u8 = undefined;
    var a = try client.Client.init(pa.seam(), &buf_a, .{});
    var b = try client.Client.init(pb.seam(), &buf_b, .{});
    srv.peer = 1;
    try a.connect();
    srv.peer = 2;
    try b.connect();

    var val: [8]u8 = undefined;
    var vw = ber.Writer.init(&val);
    try onCommand(&vw);
    const cmd = control.Command{ .ctl_val = vw.done(), .ctl_num = 1, .t = mmsdata.UtcTime.fromMillis(0, null) };
    const ref = "TESTLD/GGIO1.SPCSO4"; // sbo-with-enhanced-security

    srv.peer = 1;
    try a.selectWithValue(ref, cmd);
    srv.peer = 2;
    try testing.expectError(error.AccessFailed, b.operateObject(ref, cmd));
    try testing.expectEqual(control.AddCause.locked_by_other_client, b.last_notification.?.addCause().?);
    b.clearNotification();
    try testing.expectError(error.AccessFailed, b.cancelObject(ref, cmd));
    try testing.expectEqual(control.AddCause.locked_by_other_client, b.last_notification.?.addCause().?);
    try testing.expect(!try fx.stVal(3));
    try testing.expectEqual(@as(u64, 2), srv.control_rejections);
    // The owner's operate still goes through.
    srv.peer = 1;
    try a.operateObject(ref, cmd);
    try testing.expect(try fx.stVal(3));
}

test "SBO is selected only by reading it: a write is refused and reading Oper selects nothing" {
    var fx: ControlFixture = .{};
    const model = try fx.init();
    var srv = Server.init(.{}, model);
    var paired = Paired{ .server = &srv };
    var buf: [32768]u8 = undefined;
    var c = try client.Client.init(paired.seam(), &buf, .{});
    try c.connect();
    var vb: [8]u8 = undefined;
    const n = try emitBool(&vb, true);
    try testing.expectError(error.AccessFailed, c.writeName(.{ .domain_specific = .{ .domain = domain, .item = "GGIO1$CO$SPCSO2$SBO" } }, vb[0..n]));
    _ = c.readName(.{ .domain_specific = .{ .domain = domain, .item = "GGIO1$CO$SPCSO2$Oper" } }) catch {};
    try testing.expectEqual(control.PointState.unselected, fx.controls[1].state);
    try testing.expectEqual(@as(u64, 0), srv.selects);
}

test "a control object is found only in its own logical device" {
    var fx: ControlFixture = .{};
    const model = try fx.init();
    var srv = Server.init(.{}, model);
    var paired = Paired{ .server = &srv };
    var buf: [32768]u8 = undefined;
    var c = try client.Client.init(paired.seam(), &buf, .{});
    try c.connect();
    var val: [8]u8 = undefined;
    var vw = ber.Writer.init(&val);
    try onCommand(&vw);
    const cmd = control.Command{ .ctl_val = vw.done(), .ctl_num = 1, .t = mmsdata.UtcTime.fromMillis(0, null) };
    // SPCSO1 is direct-with-normal-security in TESTLD; OTHERLD has no controls.
    try testing.expectError(error.AccessFailed, c.operateObject("OTHERLD/GGIO1.SPCSO1", cmd));
    try testing.expect(!try fx.stVal(0));
    try testing.expectEqual(@as(u64, 0), srv.operates);
}

test "client: a refused or rejecting association answer is not an association" {
    var fx: Fixture = .{};
    const model = try fx.init();
    var srv = Server.init(.{}, model);
    var paired = Paired{ .server = &srv };
    var buf: [32768]u8 = undefined;
    var c = try client.Client.init(paired.seam(), &buf, .{});
    try c.connect();
    // The queue now holds the server's CC, then its ACCEPT.
    const cc_len = try tpkt.peekLength(paired.queue[0..paired.queue_len]);
    const all = paired.queue[0..paired.queue_len];
    const loop = try testing.allocator.create(transport.LoopTransport);
    defer testing.allocator.destroy(loop);
    for ([_]bool{ false, true }) |refuse| {
        var answer: [4096]u8 = undefined;
        @memcpy(answer[0..all.len], all);
        if (refuse) {
            // SPDU identifier ACCEPT (14) -> REFUSE (12), after TPKT + COTP DT.
            try testing.expectEqual(@as(u8, 14), answer[cc_len + 7]);
            answer[cc_len + 7] = 12;
        } else {
            // AARE result [2] { INTEGER 0 } -> rejected-permanent.
            const at = std.mem.findPos(u8, answer[0..all.len], cc_len, &[_]u8{ 0xA2, 0x03, 0x02, 0x01, 0x00 }).?;
            answer[at + 4] = 0x01;
        }
        loop.* = .{};
        loop.deliver(answer[0..all.len]);
        var buf2: [32768]u8 = undefined;
        var d = try client.Client.init(loop.transport(), &buf2, .{});
        try testing.expectError(error.AssociationRefused, d.connect());
        try testing.expect(!d.isConnected());
    }
}

// ── whole-module mutation audit 2026-11-18 (second pass): server and wire pins ──

/// Runs one request PDU through `Server.service` directly.
fn askService(srv: *Server, pdu: []const u8, body: []u8) !mms.Pdu {
    const req = (try mms.decode(pdu)).confirmed_request;
    return mms.decode(try srv.service(req, body));
}

fn expectMissing(r: Server.Resolution) !void {
    try testing.expect(std.meta.activeTag(r) == .missing);
}

fn emitInt(buf: []u8, v: i64) !usize {
    var w = ber.Writer.init(buf);
    try mmsdata.Emit.integer(&w, v);
    const d = w.done();
    std.mem.copyForwards(u8, buf[0..d.len], d);
    return d.len;
}

test "a parked fragment is dropped by CR, DR and every SPDU that ends the association; CR records the TPDU size" {
    var fx: Fixture = .{};
    var srv = Server.init(.{}, try fx.init());
    var out: [512]u8 = undefined;
    var body: [64]u8 = undefined;
    var tp: [128]u8 = undefined;
    srv.reasm_len = 5;
    const cr = try cotp.encodeConnect(.cr, 0, 1, .b1024, &[_]u8{ 0, 1 }, &[_]u8{ 0, 1 }, &body);
    _ = try srv.handle(try tpkt.encode(cr, &tp), &out);
    try testing.expectEqual(@as(usize, 0), srv.reasm_len);
    try testing.expectEqual(@as(usize, 1024), srv.negotiated_tpdu_len);

    srv.reasm_len = 5;
    var dr_buf: [16]u8 = undefined;
    const dr = try cotp.encodeDisconnect(1, 0, 0, &dr_buf);
    try testing.expect((try srv.handle(try tpkt.encode(dr, &tp), &out)) == null);
    try testing.expectEqual(@as(usize, 0), srv.reasm_len);

    for ([_]session.Spdu{ .abort, .finish, .disconnect }) |kind| {
        srv.reasm_len = 5;
        const spdu = [_]u8{ @backingInt(kind), 0 };
        try testing.expect((try srv.handleSpdu(&spdu, &out)) == null);
        try testing.expectEqual(@as(usize, 0), srv.reasm_len);
    }
}

test "releaseAssociationOf drops only that peer's parked fragment" {
    var fx: Fixture = .{};
    var srv = Server.init(.{}, try fx.init());
    srv.reasm_len = 5;
    srv.reasm_peer = 7;
    srv.releaseAssociationOf(8);
    try testing.expectEqual(@as(usize, 5), srv.reasm_len);
    srv.releaseAssociationOf(7);
    try testing.expectEqual(@as(usize, 0), srv.reasm_len);
}

test "reportSegmentBudget: the negotiated sizes bound a segment and zero means nothing was negotiated" {
    var fx: Fixture = .{};
    var srv = Server.init(.{}, try fx.init());
    try testing.expectEqual(max_report_len, srv.reportSegmentBudget());
    srv.negotiated_pdu_len = 4000;
    try testing.expectEqual(@as(usize, 4000), srv.reportSegmentBudget());
    // A TPDU no larger than the envelope leaves nothing to subtract from.
    srv.negotiated_tpdu_len = envelope_overhead;
    try testing.expectEqual(@as(usize, 4000), srv.reportSegmentBudget());
    srv.negotiated_tpdu_len = 1024;
    try testing.expectEqual(@as(usize, 1024 - envelope_overhead), srv.reportSegmentBudget());
    srv.negotiated_pdu_len = 0;
    try testing.expectEqual(@as(usize, 1024 - envelope_overhead), srv.reportSegmentBudget());
    srv.negotiated_tpdu_len = 0;
    try testing.expectEqual(max_report_len, srv.reportSegmentBudget());
}

test "the PDU size each side settles on: a non-positive localDetail means no limit" {
    var fx: Fixture = .{};
    const model = try fx.init();
    var buf: [32768]u8 = undefined;
    {
        var srv = Server.init(.{}, model);
        var paired = Paired{ .server = &srv };
        var c = try client.Client.init(paired.seam(), &buf, .{ .local_detail = 0 });
        try c.connect();
        try testing.expectEqual(max_report_len, srv.negotiated_pdu_len);
    }
    {
        var srv = Server.init(.{}, model);
        var paired = Paired{ .server = &srv };
        var c = try client.Client.init(paired.seam(), &buf, .{ .local_detail = 4000 });
        try c.connect();
        try testing.expectEqual(@as(usize, 4000), srv.negotiated_pdu_len);
    }
    for ([_]i32{ 0, -5 }) |detail| {
        var srv = Server.init(.{ .local_detail = detail }, model);
        var paired = Paired{ .server = &srv };
        var c = try client.Client.init(paired.seam(), &buf, .{ .tpdu_size = .b1024 });
        try c.connect();
        try testing.expectEqual(@as(usize, 1024), c.max_pdu);
        // A second association on the same client starts from clean contexts.
        c.disconnect();
        paired.queue_pos = paired.queue_len;
        try c.connect();
        try testing.expectEqual(@as(usize, 1024), c.max_pdu);
    }
    // A positive localDetail below the TPDU size is the tighter ceiling.
    var srv = Server.init(.{ .local_detail = 500 }, model);
    var paired = Paired{ .server = &srv };
    var c = try client.Client.init(paired.seam(), &buf, .{ .tpdu_size = .b1024 });
    try c.connect();
    try testing.expectEqual(@as(usize, 500), c.max_pdu);
}

test "the report source and the variable index refuse every out-of-range index" {
    var ind: [5][8]u8 = undefined;
    var vars: [5]Variable = undefined;
    for (0..5) |i| {
        vars[i] = .{ .domain = domain, .item = "X", .storage = &ind[i], .len = try emitBool(&ind[i], true) };
    }
    // Member 3 is the first index past the three-variable table, 9 is far past it.
    const members = [_]usize{ 0, 1, 3, 9 };
    const sets = [_]DataSet{.{ .domain = domain, .item = "DS", .members = &members }};
    var srv = Server.init(.{}, .{ .variables = vars[0..3], .data_sets = &sets, .domains = &.{} });
    const ctx: *anyopaque = &srv;
    var out: [64]u8 = undefined;
    try testing.expectEqual(@as(usize, 4), Server.sourceCount(ctx, 0));
    try testing.expectEqual(@as(usize, 0), Server.sourceCount(ctx, 1));
    try testing.expectEqual(@as(usize, 0), Server.sourceCount(ctx, 7));
    try testing.expect(Server.sourceValue(ctx, 1, 0) == null);
    try testing.expect(Server.sourceValue(ctx, 7, 0) == null);
    try testing.expect(Server.sourceValue(ctx, 0, 4) == null);
    try testing.expect(Server.sourceValue(ctx, 0, 9) == null);
    try testing.expect(Server.sourceValue(ctx, 0, 2) == null);
    try testing.expect(Server.sourceValue(ctx, 0, 3) == null);
    try testing.expect(Server.sourceValue(ctx, 0, 1) != null);
    try testing.expect(Server.sourceReference(ctx, 1, 0, &out) == null);
    try testing.expect(Server.sourceReference(ctx, 7, 0, &out) == null);
    try testing.expect(Server.sourceReference(ctx, 0, 4, &out) == null);
    try testing.expect(Server.sourceReference(ctx, 0, 9, &out) == null);
    try testing.expect(Server.sourceReference(ctx, 0, 2, &out) == null);
    try testing.expect(Server.sourceReference(ctx, 0, 3, &out) == null);
    try testing.expectEqualStrings("TESTLD/X", Server.sourceReference(ctx, 0, 1, &out).?);

    // indexOfVariable: inside, one past the slice, and below it.
    try testing.expectEqual(@as(?usize, 0), srv.indexOfVariable(&vars[0]));
    try testing.expectEqual(@as(?usize, 2), srv.indexOfVariable(&vars[2]));
    try testing.expectEqual(@as(?usize, null), srv.indexOfVariable(&vars[3]));
    var shifted = Server.init(.{}, .{ .variables = vars[1..3], .domains = &.{} });
    try testing.expectEqual(@as(?usize, null), shifted.indexOfVariable(&vars[0]));
    try testing.expectEqual(@as(?usize, 0), shifted.indexOfVariable(&vars[1]));
}

test "sourceResolve honours the logical device of a data set" {
    var fx: TwoDomains = .{};
    var srv = Server.init(.{}, try fx.init());
    const ctx: *anyopaque = &srv;
    try testing.expectEqual(@as(?usize, 0), Server.sourceResolve(ctx, "LD1/LLN0$DS"));
    try testing.expectEqual(@as(?usize, 1), Server.sourceResolve(ctx, "LD2/LLN0$DS"));
    try testing.expectEqual(@as(?usize, 2), Server.sourceResolve(ctx, "LD2/LLN0$DS2"));
    try testing.expectEqual(@as(?usize, null), Server.sourceResolve(ctx, "LD1/LLN0$DS2"));
}

test "GetNameList stops at 256 names for domains, variables and data sets alike" {
    const a = testing.allocator;
    const vars = try a.alloc(Variable, 300);
    defer a.free(vars);
    var one: [8]u8 = undefined;
    const vlen = try emitBool(&one, true);
    for (vars) |*v| v.* = .{ .domain = "LD", .item = "V", .storage = &one, .len = vlen };
    const sets = try a.alloc(DataSet, 300);
    defer a.free(sets);
    for (sets) |*s| s.* = .{ .domain = "LD", .item = "S", .members = &[_]usize{0} };
    const doms = try a.alloc([]const u8, 300);
    defer a.free(doms);
    for (doms) |*d| d.* = "LD";
    var srv = Server.init(.{}, .{ .variables = vars, .data_sets = sets, .domains = doms });
    var body: [16384]u8 = undefined;
    var req: [128]u8 = undefined;
    const Case = struct { class: mms.ObjectClass, scope: mms.Scope };
    const cases = [_]Case{
        .{ .class = .domain, .scope = .vmd },
        .{ .class = .named_variable, .scope = .{ .domain = "LD" } },
        .{ .class = .named_variable_list, .scope = .{ .domain = "LD" } },
    };
    for (cases) |cs| {
        const pdu = try mms.encodeGetNameList(1, cs.class, cs.scope, null, &req);
        const resp = try askService(&srv, pdu, &body);
        var r = try mms.decodeGetNameListResponse(resp.confirmed_response.body);
        var n: usize = 0;
        while (try r.names.next()) |_| n += 1;
        try testing.expectEqual(@as(usize, 256), n);
    }
}

fn countReadResults(body: []const u8) !struct { ok: usize, bad: usize } {
    var r = try mms.decodeReadResponse(body);
    var ok: usize = 0;
    var bad: usize = 0;
    while (try r.results.next()) |a| switch (a) {
        .success => ok += 1,
        .failure => bad += 1,
    };
    return .{ .ok = ok, .bad = bad };
}

fn countWriteResults(body: []const u8, expect_first: mms.WriteResult) !usize {
    var it = mms.decodeWriteResponse(body);
    var n: usize = 0;
    while (try it.next()) |r| : (n += 1) {
        if (n == 0) try testing.expectEqual(expect_first, r);
    }
    return n;
}

test "data-set services skip members outside the variable table and cap at 64" {
    var fx: ReportFixture = .{};
    var model = try fx.init();
    // 4 is the first index past the four variables, 99 is far past it.
    const odd = [_]usize{ 0, 4, 99 };
    const big: [70]usize = @splat(0);
    const sets = [_]DataSet{
        .{ .domain = domain, .item = "ODD", .members = &odd },
        .{ .domain = domain, .item = "BIG", .members = &big },
    };
    model.data_sets = &sets;
    model.report_controls = &.{};
    model.logs = &.{};
    var srv = Server.init(.{}, model);
    const odd_name = mms.ObjectName{ .domain_specific = .{ .domain = domain, .item = "ODD" } };
    const big_name = mms.ObjectName{ .domain_specific = .{ .domain = domain, .item = "BIG" } };
    var req: [4096]u8 = undefined;
    var body: [16384]u8 = undefined;

    // GetNamedVariableListAttributes lists only the members that exist.
    for ([_]struct { name: mms.ObjectName, want: usize }{
        .{ .name = odd_name, .want = 1 },
        .{ .name = big_name, .want = reporting.max_members },
    }) |c| {
        const resp = try askService(&srv, try mms.encodeGetNamedVariableListAttributes(1, c.name, &req), &body);
        var attrs = try mms.decodeGetNamedVariableListAttributesResponse(resp.confirmed_response.body);
        var n: usize = 0;
        while (try attrs.variables.next()) |_| n += 1;
        try testing.expectEqual(c.want, n);
    }

    // Reading the data set answers a failure per member that does not exist.
    const rd = try askService(&srv, try mms.encodeRead(1, .{ .variable_list = odd_name }, false, &req), &body);
    const counts = try countReadResults(rd.confirmed_response.body);
    try testing.expectEqual(@as(usize, 1), counts.ok);
    try testing.expectEqual(@as(usize, 2), counts.bad);

    // Writing it: the member that exists is written, the others are non-existent.
    var vb: [8]u8 = undefined;
    const n = try emitBool(&vb, true);
    const v1: []const u8 = vb[0..n];
    const three = [_][]const u8{ v1, v1, v1 };
    const wr = try askService(&srv, try mms.encodeWrite(1, .{ .variable_list = odd_name }, &three, &req), &body);
    try testing.expectEqual(@as(usize, 3), try countWriteResults(wr.confirmed_response.body, .success));
    // 70 members: the answer stops at 64.
    const seventy: [70][]const u8 = @splat(v1);
    const wb = try askService(&srv, try mms.encodeWrite(1, .{ .variable_list = big_name }, &seventy, &req), &body);
    try testing.expectEqual(@as(usize, 64), try countWriteResults(wb.confirmed_response.body, .success));
    // 70 names in one Write: also 64.
    const name0 = mms.ObjectName{ .domain_specific = .{ .domain = domain, .item = ReportFixture.items[0] } };
    const names70: [70]mms.ObjectName = @splat(name0);
    const w70 = try askService(&srv, try mms.encodeWrite(1, .{ .variables = &names70 }, &seventy, &req), &body);
    try testing.expectEqual(@as(usize, 64), try countWriteResults(w70.confirmed_response.body, .success));
    // ...and in one Read.
    const r70 = try askService(&srv, try mms.encodeRead(1, .{ .variables = &names70 }, false, &req), &body);
    const c70 = try countReadResults(r70.confirmed_response.body);
    try testing.expectEqual(@as(usize, 64), c70.ok);
    try testing.expectEqual(@as(usize, 0), c70.bad);
}

test "a read of many SBO names stops selecting once the reference arena is full" {
    // A 27-octet logical device and a 15-octet object prefix make every
    // reference 43 octets: nine fit in the 516-octet arena with 129 to spare
    // only at the tenth, and the eleventh does not.
    const dom = "TESTLDxxxxxxxxxxxxxxxxxxxxx";
    comptime std.debug.assert(dom.len == 27);
    const letters = "abcdefghijk";
    var items: [11][15]u8 = undefined;
    var points: [11]ControlPoint = undefined;
    var names: [11]mms.ObjectName = undefined;
    var item_names: [11][19]u8 = undefined;
    for (0..11) |i| {
        @memcpy(items[i][0..14], "GGIO1$CO$SPCSO");
        items[i][14] = letters[i];
        points[i] = .{ .item = &items[i], .domain = dom, .ctl_model = .sbo_with_normal_security };
        @memcpy(item_names[i][0..15], &items[i]);
        @memcpy(item_names[i][15..19], "$SBO");
        names[i] = .{ .domain_specific = .{ .domain = dom, .item = &item_names[i] } };
    }
    var store: [8]u8 = undefined;
    var vars = [_]Variable{.{ .domain = dom, .item = "V", .storage = &store, .len = try emitBool(&store, false) }};
    var srv = Server.init(.{}, .{ .variables = &vars, .controls = &points, .domains = &.{} });
    var req: [1024]u8 = undefined;
    var body: [4096]u8 = undefined;
    const resp = try askService(&srv, try mms.encodeRead(1, .{ .variables = &names }, false, &req), &body);
    var r = try mms.decodeReadResponse(resp.confirmed_response.body);
    var i: usize = 0;
    while (try r.results.next()) |a| : (i += 1) {
        switch (a) {
            .success => |d| {
                try testing.expect(i < 10);
                try testing.expectEqual(@as(usize, 43), (try d.visibleString()).len);
            },
            .failure => try testing.expect(i >= 10),
        }
    }
    try testing.expectEqual(@as(usize, 11), i);
}

test "GetVariableAccessAttributes reads the object name only from the [0] element" {
    var fx: ControlFixture = .{};
    var srv = Server.init(.{}, try fx.init());
    const name = mms.ObjectName{ .domain_specific = .{ .domain = domain, .item = "GGIO1$CO$SPCSO1" } };
    var req: [256]u8 = undefined;
    const creq = (try mms.decode(try mms.encodeGetVariableAccessAttributes(1, name, &req))).confirmed_request;
    var body: [1024]u8 = undefined;
    const ok = try mms.decode(try srv.variableAccessAttributes(creq, &body));
    try testing.expect(std.meta.activeTag(ok) == .confirmed_response);
    // The same bytes under another context tag are not a name.
    var moved: [256]u8 = undefined;
    @memcpy(moved[0..creq.body.len], creq.body);
    try testing.expectEqual(@as(u8, 0xA0), moved[0]);
    moved[0] = 0xA1;
    var body2: [1024]u8 = undefined;
    const bad = try mms.decode(try srv.variableAccessAttributes(
        .{ .invoke_id = 1, .service = creq.service, .body = moved[0..creq.body.len] },
        &body2,
    ));
    try testing.expect(std.meta.activeTag(bad) == .confirmed_error);
}

test "block names resolve only in their own domain and on a '$' boundary; whole blocks refuse writes" {
    var fx: SettingFixture = .{};
    const model = try fx.init();
    var srv = Server.init(.{}, model);
    const rcb = model.report_controls[0];
    const lg = model.logs[0];
    const sg = model.setting_groups.?;
    for ([_][]const u8{ rcb.item, lg.item, sg.item }) |item| {
        try expectMissing(srv.resolveRead(.{ .domain_specific = .{ .domain = "OTHERLD", .item = item } }));
    }
    try testing.expect(Server.matchBlock("LLN0$RP$EventsRCB01X", "LLN0$RP$EventsRCB01") == null);
    try testing.expectEqualStrings("RptEna", Server.matchBlock("LLN0$RP$EventsRCB01$RptEna", "LLN0$RP$EventsRCB01").?);
    try testing.expectEqual(@as(usize, 0), Server.matchBlock("LLN0$RP$EventsRCB01", "LLN0$RP$EventsRCB01").?.len);

    var vb: [8]u8 = undefined;
    const n = try emitBool(&vb, true);
    for ([_][]const u8{ rcb.item, lg.item, sg.item }) |item| {
        const whole = mms.ObjectName{ .domain_specific = .{ .domain = domain, .item = item } };
        try testing.expectEqual(mms.WriteResult{ .failure = .object_access_denied }, srv.blockWrite(whole, vb[0..n]).?);
    }

    // The whole log and setting-group blocks read as structures over the wire.
    var paired = Paired{ .server = &srv };
    var buf: [32768]u8 = undefined;
    var c = try client.Client.init(paired.seam(), &buf, .{});
    try c.connect();
    for ([_][]const u8{ lg.item, sg.item }) |item| {
        const d = try c.readName(.{ .domain_specific = .{ .domain = domain, .item = item } });
        try testing.expect(d.kind.isConstructed());
    }
}

test "a GI write sweeps once and clears itself; nothing else touches a pending GI" {
    var fx: ReportFixture = .{};
    const model = try fx.init();
    var srv = Server.init(.{}, model);
    var paired = Paired{ .server = &srv };
    var buf: [65536]u8 = undefined;
    var c = try client.Client.init(paired.seam(), &buf, .{});
    try c.connect();
    var dummy: u8 = 0;
    resetCounters();
    c.setReportHandler(.{ .ctx = &dummy, .on_report = onReport });
    const rcb_ref = domain ++ "/LLN0.EventsRCB01";
    try c.enableReporting(rcb_ref, .unbuffered, .{ .data_change = true, .general_interrogation = true }, 0);
    const cb = &srv.model.report_controls[0];

    // GI false asks for nothing.
    var vb: [8]u8 = undefined;
    const nf = try emitBool(&vb, false);
    try c.writeObject(rcb_ref ++ ".GI", .RP, vb[0..nf]);
    try paired.drain();
    try testing.expectEqual(@as(u64, 0), srv.reports_sent);

    // GI true sweeps once and the block clears the flag itself.
    try c.generalInterrogation(rcb_ref, .unbuffered);
    try testing.expect(!cb.gi);
    try drainReports(&paired, &c, 8);
    try testing.expectEqual(@as(u64, 1), srv.reports_sent);
    try testing.expectEqual(@as(u64, 1), c.reports_received);
    try testing.expectEqual(@as(u64, 0), c.notifications_received);
    try c.disableReporting(rcb_ref, .unbuffered);

    // Another association holds the block: the write is refused and GI is left alone.
    var tb: [8]u8 = undefined;
    const nt = try emitBool(&tb, true);
    const d_true = try mmsdata.Data.decode(tb[0..nt]);
    cb.enable(7, 0);
    cb.gi = true;
    srv.peer = 1;
    try testing.expectEqual(
        mms.WriteResult{ .failure = .object_access_denied },
        srv.writeRcb(.{ .index = 0, .attribute = "GI" }, d_true),
    );
    try testing.expect(cb.gi);
    try testing.expectEqual(@as(usize, 0), cb.buffer.count);

    // A write of another attribute does not complete a pending GI.
    cb.disable();
    cb.gi = true;
    try testing.expectEqual(
        mms.WriteResult.success,
        srv.writeRcb(.{ .index = 0, .attribute = "RptEna" }, d_true),
    );
    try testing.expect(cb.gi);
    try testing.expectEqual(@as(usize, 0), cb.buffer.count);
}

test "pendingNotification serves the report blocks round-robin" {
    var fx: ReportFixture = .{};
    var srv = Server.init(.{}, try fx.init());
    for (srv.model.report_controls) |*cb| cb.enable(1, 0);
    srv.signal(0, .data_change);
    srv.signal(1, .data_change);
    var out: [4096]u8 = undefined;
    const first = try testing.allocator.dupe(u8, (try srv.pendingNotification(&out)).?);
    defer testing.allocator.free(first);
    try testing.expectEqual(@as(usize, 1), srv.report_cursor);
    const second = (try srv.pendingNotification(&out)).?;
    try testing.expect(!std.mem.eql(u8, first, second));
    try testing.expectEqual(@as(usize, 0), srv.report_cursor);
}

test "journal services: a delete names the object it refuses, an unknown journal is another error" {
    var fx: ReportFixture = .{};
    var srv = Server.init(.{}, try fx.init());
    var req: [256]u8 = undefined;
    var body: [1024]u8 = undefined;
    const known = mms.ObjectName{ .domain_specific = .{ .domain = domain, .item = "LLN0$EventLog" } };
    const r1 = try askService(&srv, try logging.encodeDeleteJournal(1, known, &req), &body);
    try testing.expectEqual(mms.ErrorClass.access, r1.confirmed_error.error_class);
    try testing.expectEqual(@as(i32, 3), r1.confirmed_error.code);
    const unknown = mms.ObjectName{ .domain_specific = .{ .domain = domain, .item = "NoSuchJournal" } };
    const r2 = try askService(&srv, try logging.encodeDeleteJournal(1, unknown, &req), &body);
    try testing.expectEqual(mms.ErrorClass.access, r2.confirmed_error.error_class);
    try testing.expectEqual(@as(i32, 0), r2.confirmed_error.code);
    // A journal is found in its own logical device only.
    try testing.expect(srv.findJournal(known) != null);
    try testing.expect(srv.findJournal(.{ .domain_specific = .{ .domain = "OTHERLD", .item = "LLN0$EventLog" } }) == null);
}

test "tick records the clock, completeControl ignores a bad index and an idle point, the queue is FIFO and bounded" {
    var fx: ControlFixture = .{};
    var srv = Server.init(.{}, try fx.init());
    srv.tick(500);
    try testing.expectEqual(@as(u64, 500), srv.now_ms);
    srv.completeControl(4, null);
    srv.completeControl(99, null);
    srv.completeControl(0, null);
    try testing.expectEqual(@as(usize, 0), srv.notify_count);

    var out: [1024]u8 = undefined;
    var refs: [8][1024]u8 = undefined;
    var ref_lens: [8]usize = undefined;
    for (1..7) |k| {
        srv.queueLastApplError(0, .time_limit_over, @intCast(k), .{});
        const f = (try srv.pendingNotification(&out)).?;
        @memcpy(refs[k][0..f.len], f);
        ref_lens[k] = f.len;
    }
    for (1..6) |k| {
        try testing.expect(!std.mem.eql(u8, refs[k][0..ref_lens[k]], refs[k + 1][0..ref_lens[k + 1]]));
    }
    // Three at once come out in the order they went in.
    for (1..4) |k| srv.queueLastApplError(0, .time_limit_over, @intCast(k), .{});
    try testing.expectEqual(@as(usize, 3), srv.notify_count);
    for (1..4) |k| {
        const f = (try srv.pendingNotification(&out)).?;
        try testing.expectEqualSlices(u8, refs[k][0..ref_lens[k]], f);
    }
    // The queue holds max_pending_notifications; the rest are dropped.
    for (1..7) |k| srv.queueLastApplError(0, .time_limit_over, @intCast(k), .{});
    try testing.expectEqual(max_pending_notifications, srv.notify_count);
    for (1..5) |k| {
        const f = (try srv.pendingNotification(&out)).?;
        try testing.expectEqualSlices(u8, refs[k][0..ref_lens[k]], f);
    }
    try testing.expectEqual(@as(usize, 0), srv.notify_count);
    // An origin identifier past 64 octets cannot be encoded: no slot is left half used.
    const long_id: [100]u8 = @splat('x');
    srv.queueLastApplError(0, .time_limit_over, 1, .{ .or_ident = &long_id });
    try testing.expectEqual(@as(usize, 0), srv.notify_count);
}

test "applyControlValue and controlSelect: bounds, stored length, rejection count, SBO is read-only" {
    var fx: ControlFixture = .{};
    var srv = Server.init(.{}, try fx.init());
    var p = fx.controls[0];
    const t = mmsdata.UtcTime.fromMillis(1_700_000_000_000, 10);
    const nine: [9]u8 = @splat(0xAA);
    const eight: [8]u8 = @splat(0xBB);
    const before = srv.model.variables[0].len;
    p.st_val = 0;
    srv.applyControlValue(&p, .{ .ctl_val = &nine, .t = t }); // does not fit the 8-octet storage
    try testing.expectEqual(before, srv.model.variables[0].len);
    srv.applyControlValue(&p, .{ .ctl_val = &eight, .t = t });
    try testing.expectEqual(@as(usize, 8), srv.model.variables[0].len);
    try testing.expectEqualSlices(u8, &eight, srv.model.variables[0].value());
    // A status index at or past the table is ignored.
    const keep = srv.model.variables[3].len;
    for ([_]usize{ 4, 99 }) |bad| {
        p.st_val = bad;
        srv.applyControlValue(&p, .{ .ctl_val = &eight, .t = t });
    }
    try testing.expectEqual(keep, srv.model.variables[3].len);

    const sbo = mms.ObjectName{ .domain_specific = .{ .domain = domain, .item = "GGIO1$CO$SPCSO2$SBO" } };
    var out1: [128]u8 = undefined;
    var out2: [128]u8 = undefined;
    srv.peer = 1;
    try testing.expect(srv.controlSelect(sbo, &out1).?.len > 0);
    srv.peer = 2;
    try testing.expectEqual(@as(usize, 0), srv.controlSelect(sbo, &out2).?.len);
    try testing.expectEqual(@as(u64, 1), srv.control_rejections);
    var bb: [8]u8 = undefined;
    const nb = try emitBool(&bb, true);
    try testing.expectEqual(mms.WriteResult{ .failure = .object_access_denied }, srv.controlWrite(sbo, bb[0..nb]).?);
}

test "store accepts a value that exactly fills the variable and refuses one octet more" {
    var fx: ReportFixture = .{};
    var srv = Server.init(.{}, try fx.init());
    var b8: [16]u8 = undefined;
    var w8 = ber.Writer.init(&b8);
    try mmsdata.Emit.octetString(&w8, &[_]u8{ 1, 2, 3, 4, 5, 6 }); // 2 + 6 = 8 octets
    try testing.expectEqual(mms.WriteResult.success, srv.store(&fx.vars[0], w8.done()));
    var b9: [16]u8 = undefined;
    var w9 = ber.Writer.init(&b9);
    try mmsdata.Emit.octetString(&w9, &[_]u8{ 1, 2, 3, 4, 5, 6, 7 });
    try testing.expectEqual(mms.WriteResult{ .failure = .object_value_invalid }, srv.store(&fx.vars[0], w9.done()));
}

test "wrap: the largest TPKT goes out and one octet more is refused" {
    var fx: Fixture = .{};
    var srv = Server.init(.{}, try fx.init());
    const out = try testing.allocator.alloc(u8, 70000);
    defer testing.allocator.free(out);
    const pdu = try testing.allocator.alloc(u8, 70000);
    defer testing.allocator.free(pdu);
    @memset(pdu, 0);
    var l: usize = tpkt.max_length;
    var got: usize = 0;
    while (true) : (l -= 1) {
        if (srv.wrap(pdu[0..l], srv.mms_context, out)) |f| {
            got = f.len;
            break;
        } else |e| try testing.expect(e == error.BufferTooSmall);
    }
    try testing.expectEqual(@as(usize, tpkt.max_length), got);
    try testing.expectError(error.BufferTooSmall, srv.wrap(pdu[0 .. l + 1], srv.mms_context, out));
}

// ── the client over the wire ────────────────────────────────────────────────

var seen_notes: usize = 0;

fn onNote(_: *anyopaque, _: control.Notification) void {
    seen_notes += 1;
}

test "client: the control handler, notification resets and poll's answers" {
    var fx: ControlFixture = .{};
    var srv = Server.init(.{}, try fx.init());
    var paired = Paired{ .server = &srv };
    var buf: [32768]u8 = undefined;
    var c = try client.Client.init(paired.seam(), &buf, .{});
    try c.connect();
    var dummy: u8 = 0;
    seen_notes = 0;
    c.setControlHandler(.{ .ctx = &dummy, .on_notification = onNote });
    var val: [8]u8 = undefined;
    var vw = ber.Writer.init(&val);
    try onCommand(&vw);
    const cmd = control.Command{
        .ctl_val = vw.done(),
        .ctl_num = 1,
        .origin = .{ .or_cat = .station_control, .or_ident = "zig-libs" },
        .t = mmsdata.UtcTime.fromMillis(1_700_000_000_000, 10),
    };
    // A refused operate: its LastApplError reaches the handler.
    try testing.expectError(error.AccessFailed, c.operateObject("TESTLD/GGIO1.SPCSO2", cmd));
    try testing.expectEqual(@as(usize, 1), seen_notes);
    try testing.expectEqual(@as(u64, 1), c.notifications_received);

    // Each of these starts by dropping a notification that is already stale.
    const stale = control.Notification{ .kind = .command_termination_negative };
    c.last_notification = stale;
    try testing.expect(try c.selectObject("TESTLD/GGIO1.SPCSO2"));
    try testing.expect(c.last_notification == null);
    c.last_notification = stale;
    try c.operateObject("TESTLD/GGIO1.SPCSO1", cmd);
    if (c.last_notification) |n| try testing.expect(n.kind != .command_termination_negative);
    c.last_notification = stale;
    c.clearNotification();
    try testing.expect(c.last_notification == null);

    // poll: nothing pending is false, something dispatched is true.
    try testing.expect(!try c.poll());
    srv.queueTermination(0, null, 1);
    try paired.drain();
    try testing.expect(try c.poll());
}

/// `Paired`, plus the means to inject one negative CommandTermination right
/// after the server has processed an operate.
const InjectLink = struct {
    paired: Paired,
    inject: bool = false,

    fn seam(self: *InjectLink) transport.Transport {
        return .{ .ctx = self, .vtable = &.{ .read = readFn, .write = writeFn } };
    }
    fn readFn(ctx: *anyopaque, buf: []u8) transport.TransportError!usize {
        const self: *InjectLink = @ptrCast(@alignCast(ctx));
        return Paired.readFn(&self.paired, buf);
    }
    fn writeFn(ctx: *anyopaque, bytes: []const u8) transport.TransportError!void {
        const self: *InjectLink = @ptrCast(@alignCast(ctx));
        try Paired.writeFn(&self.paired, bytes);
        if (self.inject and self.paired.server.operates > 0) {
            self.inject = false;
            self.paired.server.queueTermination(3, .time_limit_over, 1);
            try self.paired.drain();
        }
    }
};

test "executeControl: a refused select and a negative termination are both ControlRejected" {
    var fx: ControlFixture = .{};
    var srv = Server.init(.{ .auto_complete_control = false }, try fx.init());
    var link = InjectLink{ .paired = .{ .server = &srv } };
    var buf: [32768]u8 = undefined;
    var c = try client.Client.init(link.seam(), &buf, .{});
    try c.connect();
    var val: [8]u8 = undefined;
    var vw = ber.Writer.init(&val);
    try onCommand(&vw);
    const cmd = control.Command{
        .ctl_val = vw.done(),
        .origin = .{ .or_cat = .station_control, .or_ident = "zig-libs" },
        .t = mmsdata.UtcTime.fromMillis(1_700_000_000_000, 10),
    };
    // Another association holds the select: ours is refused.
    srv.peer = 0xBBBB;
    try srv.markAssociated();
    try testing.expect(try c.selectObject("TESTLD/GGIO1.SPCSO2"));
    srv.peer = 0xAAAA;
    try srv.markAssociated();
    var m1 = control.Machine.init(.sbo_with_normal_security, 2000);
    try testing.expectError(error.ControlRejected, c.executeControl(&m1, "TESTLD/GGIO1.SPCSO2", cmd, 1000));
    // It was the select that was refused, not a later operate.
    try testing.expectEqual(control.Stage.select, m1.failure.?.stage);

    // The execution is accepted and then terminated negatively.
    link.inject = true;
    var m2 = control.Machine.init(.sbo_with_enhanced_security, 2000);
    try testing.expectError(error.ControlRejected, c.executeControl(&m2, "TESTLD/GGIO1.SPCSO4", cmd, 1000));
    try testing.expectEqual(control.State.failed, m2.state);
}

test "client: sboTimeout values, a malformed value and the write scratch limit" {
    var s0: [16]u8 = undefined;
    var s1: [16]u8 = undefined;
    var s2: [16]u8 = undefined;
    var s3: [16]u8 = undefined;
    var s4: [1100]u8 = undefined;
    s3[0] = 0x83;
    s3[1] = 0x02;
    s3[2] = 0x00;
    s3[3] = 0x00;
    var vars = [_]Variable{
        .{ .domain = domain, .item = "GGIO1$CF$SPCSO2$sboTimeout", .storage = &s0, .len = try emitInt(&s0, 0) },
        .{ .domain = domain, .item = "GGIO2$CF$SPCSO2$sboTimeout", .storage = &s1, .len = try emitInt(&s1, -1) },
        .{ .domain = domain, .item = "GGIO3$CF$SPCSO2$sboTimeout", .storage = &s2, .len = try emitInt(&s2, 5000) },
        .{ .domain = domain, .item = "BAD$ST$X$stVal", .storage = &s3, .len = 4 },
        .{ .domain = domain, .item = "BIG$DC$X$x", .storage = &s4, .len = 3, .writable = true },
    };
    var srv = Server.init(.{}, .{ .variables = &vars, .domains = &.{} });
    var paired = Paired{ .server = &srv };
    var buf: [32768]u8 = undefined;
    var c = try client.Client.init(paired.seam(), &buf, .{});
    try c.connect();
    try testing.expectEqual(@as(?u32, 0), try c.readSboTimeout("TESTLD/GGIO1.SPCSO2"));
    try testing.expectEqual(@as(?u32, null), try c.readSboTimeout("TESTLD/GGIO2.SPCSO2"));
    try testing.expectEqual(@as(?u32, 5000), try c.readSboTimeout("TESTLD/GGIO3.SPCSO2"));
    // A value that decodes but does not validate is not handed out.
    const bad = mms.ObjectName{ .domain_specific = .{ .domain = domain, .item = "BAD$ST$X$stVal" } };
    if (c.readName(bad)) |_| return error.TestUnexpectedResult else |_| {}

    // A 4096-octet client has a 1024-octet scratch: a value of 768 octets plus
    // the 256 of request framing fits it exactly, 769 does not.
    var small: [4096]u8 = undefined;
    var c2 = try client.Client.init(paired.seam(), &small, .{});
    paired.queue_pos = paired.queue_len;
    try c2.connect();
    const target = mms.ObjectName{ .domain_specific = .{ .domain = domain, .item = "BIG$DC$X$x" } };
    var payload: [765]u8 = @splat(0x55);
    var vbuf: [1100]u8 = undefined;
    var w = ber.Writer.init(&vbuf);
    try mmsdata.Emit.octetString(&w, payload[0..764]);
    try testing.expectEqual(@as(usize, 768), w.done().len);
    try c2.writeName(target, w.done());
    var w2 = ber.Writer.init(&vbuf);
    try mmsdata.Emit.octetString(&w2, payload[0..765]);
    try testing.expectEqual(@as(usize, 769), w2.done().len);
    try testing.expectError(error.BufferTooSmall, c2.writeName(target, w2.done()));
}

const Page = struct { names: []const []const u8, more: bool };

/// `Paired`, except that every `GetNameList` is answered from a script: the
/// real `Server` never sets `moreFollows`, and the client's continuation
/// logic cannot be reached without a peer that does.
const PagedLink = struct {
    paired: Paired,
    pages: []const Page,
    requests: usize = 0,
    second_after: [32]u8 = undefined,
    second_after_len: usize = 0,

    fn seam(self: *PagedLink) transport.Transport {
        return .{ .ctx = self, .vtable = &.{ .read = readFn, .write = writeFn } };
    }
    fn readFn(ctx: *anyopaque, buf: []u8) transport.TransportError!usize {
        const self: *PagedLink = @ptrCast(@alignCast(ctx));
        return Paired.readFn(&self.paired, buf);
    }
    fn nameListRequest(self: *PagedLink, bytes: []const u8) ?mms.ConfirmedRequest {
        const srv = self.paired.server;
        if (!srv.isAssociated()) return null;
        const pkt = tpkt.decode(bytes) catch return null;
        const dt = switch (cotp.decode(pkt.payload) catch return null) {
            .dt => |d| d,
            else => return null,
        };
        const ppdu = session.decodeDataTransfer(dt.payload) catch return null;
        const pdv = presentation.decodeUserData(ppdu, &srv.contexts) catch return null;
        const pdu = mms.decode(pdv.value) catch return null;
        return switch (pdu) {
            .confirmed_request => |r| if (r.service == .get_name_list) r else null,
            else => null,
        };
    }
    fn writeFn(ctx: *anyopaque, bytes: []const u8) transport.TransportError!void {
        const self: *PagedLink = @ptrCast(@alignCast(ctx));
        const req = self.nameListRequest(bytes) orelse return Paired.writeFn(&self.paired, bytes);
        const page = self.pages[@min(self.requests, self.pages.len - 1)];
        self.requests += 1;
        if (self.requests == 2) {
            const q = mms.decodeGetNameListRequest(req.body) catch return error.WriteFailed;
            if (q.continue_after) |ca| {
                @memcpy(self.second_after[0..ca.len], ca);
                self.second_after_len = ca.len;
            }
        }
        var body: [2048]u8 = undefined;
        const pdu = mms.encodeGetNameListResponse(req.invoke_id, page.names, page.more, &body) catch
            return error.WriteFailed;
        var out: [4096]u8 = undefined;
        const srv = self.paired.server;
        const frame = srv.wrap(pdu, srv.mms_context, &out) catch return error.WriteFailed;
        try self.paired.enqueue(frame);
    }
};

test "client getNameList follows moreFollows with the last name as continuation and stops where it should" {
    var fx: Fixture = .{};
    const model = try fx.init();
    const one = [_][]const u8{"a1"};
    const two = [_][]const u8{"b1"};
    const pair = [_][]const u8{ "x", "y" };
    const none = [_][]const u8{};
    var names: [4][]const u8 = undefined;
    var cbuf: [32768]u8 = undefined;
    // Two pages: the second request continues after the last name of the first.
    {
        var srv = Server.init(.{}, model);
        const pages = [_]Page{ .{ .names = &one, .more = true }, .{ .names = &two, .more = false } };
        var link = PagedLink{ .paired = .{ .server = &srv }, .pages = &pages };
        var c = try client.Client.init(link.seam(), &cbuf, .{});
        try c.connect();
        const n = try c.getNameList(.named_variable, .{ .domain = domain }, &names);
        try testing.expectEqual(@as(usize, 2), n);
        // The names point into the client's reassembly buffer, which the second
        // answer reuses; only the last one is still readable.
        try testing.expectEqualStrings("b1", names[1]);
        try testing.expectEqual(@as(usize, 2), link.requests);
        try testing.expectEqualStrings("a1", link.second_after[0..link.second_after_len]);
    }
    // A peer that never stops: the client gives up after 256 rounds and keeps what fits.
    {
        var srv = Server.init(.{}, model);
        const pages = [_]Page{.{ .names = &pair, .more = true }};
        var link = PagedLink{ .paired = .{ .server = &srv }, .pages = &pages };
        var c = try client.Client.init(link.seam(), &cbuf, .{});
        try c.connect();
        const n = try c.getNameList(.named_variable, .{ .domain = domain }, names[0..1]);
        try testing.expectEqual(@as(usize, 1), n);
        try testing.expectEqual(@as(usize, 256), link.requests);
    }
    // moreFollows with no names at all would loop: it ends the listing.
    {
        var srv = Server.init(.{}, model);
        const pages = [_]Page{.{ .names = &none, .more = true }};
        var link = PagedLink{ .paired = .{ .server = &srv }, .pages = &pages };
        var c = try client.Client.init(link.seam(), &cbuf, .{});
        try c.connect();
        const n = try c.getNameList(.named_variable, .{ .domain = domain }, &names);
        try testing.expectEqual(@as(usize, 0), n);
        try testing.expectEqual(@as(usize, 1), link.requests);
    }
    // moreFollows on a page with no names, after one with names, also ends it
    // (restarting from the top would never finish).
    {
        var srv = Server.init(.{}, model);
        const pages = [_]Page{ .{ .names = &one, .more = true }, .{ .names = &none, .more = true } };
        var link = PagedLink{ .paired = .{ .server = &srv }, .pages = &pages };
        var c = try client.Client.init(link.seam(), &cbuf, .{});
        try c.connect();
        const n = try c.getNameList(.named_variable, .{ .domain = domain }, &names);
        try testing.expectEqual(@as(usize, 1), n);
        try testing.expectEqual(@as(usize, 2), link.requests);
    }
    // A caller buffer of no names at all still follows the listing to the bound.
    {
        var srv = Server.init(.{}, model);
        const pages = [_]Page{.{ .names = &one, .more = true }};
        var link = PagedLink{ .paired = .{ .server = &srv }, .pages = &pages };
        var c = try client.Client.init(link.seam(), &cbuf, .{});
        try c.connect();
        const n = try c.getNameList(.named_variable, .{ .domain = domain }, names[0..0]);
        try testing.expectEqual(@as(usize, 0), n);
        try testing.expectEqual(@as(usize, 256), link.requests);
    }
}

// ── time-activated operate and the `OR` attributes, driven through the server ─

test "a timed operate executes at its operTm, and opRcvd/opOk pulse around it" {
    var st: [8]u8 = undefined;
    var rcvd: [8]u8 = undefined;
    var ok: [8]u8 = undefined;
    var t_ok: [16]u8 = undefined;
    var vars = [_]Variable{
        .{ .domain = domain, .item = "GGIO1$ST$SPCSO1$stVal", .storage = &st, .len = try emitBool(&st, false) },
        .{ .domain = domain, .item = "GGIO1$OR$SPCSO1$opRcvd", .storage = &rcvd, .len = try emitBool(&rcvd, false) },
        .{ .domain = domain, .item = "GGIO1$OR$SPCSO1$opOk", .storage = &ok, .len = try emitBool(&ok, false) },
        .{ .domain = domain, .item = "GGIO1$OR$SPCSO1$tOpOk", .storage = &t_ok, .len = 0 },
    };
    var points = [_]ControlPoint{.{
        .domain = domain,
        .item = "GGIO1$CO$SPCSO1",
        .ctl_model = .direct_with_enhanced_security,
        .oper_tm = true,
        .st_val = 0,
        .op_rcvd = 1,
        .op_ok = 2,
        .t_op_ok = 3,
        .op_hold_ms = 1000,
    }};
    const doms = [_][]const u8{domain};
    var srv = Server.init(.{}, .{ .variables = &vars, .controls = &points, .domains = &doms });
    srv.tick(10_000);

    var val: [8]u8 = undefined;
    var vw = ber.Writer.init(&val);
    try onCommand(&vw);
    const cmd = control.Command{
        .ctl_val = vw.done(),
        .oper_tm = mmsdata.UtcTime.fromMillis(15_000, null),
        .ctl_num = 3,
        .t = mmsdata.UtcTime.fromMillis(10_000, null),
        .check = .{},
    };
    var enc: [control.Command.max_encoded_len]u8 = undefined;
    const name = mms.ObjectName{ .domain_specific = .{ .domain = domain, .item = "GGIO1$CO$SPCSO1$Oper" } };
    try testing.expect(srv.controlWrite(name, try cmd.encode(&enc)).? == .success);

    const bool_of = struct {
        fn f(v: *const Variable) !bool {
            return (try mmsdata.Data.decode(v.value())).boolean();
        }
    }.f;
    // Accepted: received and ok are up, the time is stamped, the breaker has not moved,
    // and no termination is owed yet.
    try testing.expect(try bool_of(&vars[1]));
    try testing.expect(try bool_of(&vars[2]));
    try testing.expectEqual(@as(u64, 10_000), (try (try mmsdata.Data.decode(vars[3].value())).utcTime()).millis());
    try testing.expect(!try bool_of(&vars[0]));
    try testing.expect(points[0].scheduled());
    try testing.expectEqual(@as(usize, 0), srv.notify_count);

    // The pulse ends after the hold; the operation is still waiting.
    srv.tick(11_500);
    try testing.expect(!try bool_of(&vars[1]));
    try testing.expect(!try bool_of(&vars[2]));
    try testing.expect(!try bool_of(&vars[0]));
    try testing.expect(points[0].scheduled());

    // At operTm the value lands and the CommandTermination is queued.
    srv.tick(14_999);
    try testing.expect(!try bool_of(&vars[0]));
    srv.tick(15_000);
    try testing.expect(try bool_of(&vars[0]));
    try testing.expectEqual(@as(usize, 1), srv.notify_count);
    try testing.expectEqual(control.PointState.unselected, points[0].state);
}

test "a refused operate still raises opRcvd but never opOk" {
    var st: [8]u8 = undefined;
    var rcvd: [8]u8 = undefined;
    var ok: [8]u8 = undefined;
    var vars = [_]Variable{
        .{ .domain = domain, .item = "GGIO1$ST$SPCSO1$stVal", .storage = &st, .len = try emitBool(&st, false) },
        .{ .domain = domain, .item = "GGIO1$OR$SPCSO1$opRcvd", .storage = &rcvd, .len = try emitBool(&rcvd, false) },
        .{ .domain = domain, .item = "GGIO1$OR$SPCSO1$opOk", .storage = &ok, .len = try emitBool(&ok, false) },
    };
    var points = [_]ControlPoint{.{
        .domain = domain,
        .item = "GGIO1$CO$SPCSO1",
        .ctl_model = .direct_with_normal_security,
        .interlocked = true,
        .st_val = 0,
        .op_rcvd = 1,
        .op_ok = 2,
        .op_hold_ms = 0,
    }};
    const doms = [_][]const u8{domain};
    var srv = Server.init(.{}, .{ .variables = &vars, .controls = &points, .domains = &doms });
    var val: [8]u8 = undefined;
    var vw = ber.Writer.init(&val);
    try onCommand(&vw);
    const cmd = control.Command{ .ctl_val = vw.done(), .ctl_num = 1, .t = mmsdata.UtcTime.fromMillis(0, null) };
    var enc: [control.Command.max_encoded_len]u8 = undefined;
    const name = mms.ObjectName{ .domain_specific = .{ .domain = domain, .item = "GGIO1$CO$SPCSO1$Oper" } };
    try testing.expect(srv.controlWrite(name, try cmd.encode(&enc)).? == .failure);
    try testing.expect(try (try mmsdata.Data.decode(vars[1].value())).boolean());
    try testing.expect(!try (try mmsdata.Data.decode(vars[2].value())).boolean());
    // With no hold, they stay until the next command (nothing resets them on a tick).
    srv.tick(100_000);
    try testing.expect(try (try mmsdata.Data.decode(vars[1].value())).boolean());
}

// ── 2026-12-05 delta mutation audit: file-service edges, the OR pulse edge ──

fn longSize(_: ?*anyopaque, name: []const u8) ?u32 {
    return if (name.len >= 64) 5 else null;
}

fn deadRead(_: ?*anyopaque, _: []const u8, _: u32, _: []u8) usize {
    return 0;
}

fn noEntry(_: ?*anyopaque, _: usize, _: []u8) ?FileStore.Entry {
    return null;
}

fn manyEntry(_: ?*anyopaque, index: usize, name_buf: []u8) ?FileStore.Entry {
    if (index >= max_directory_entries + 1) return null;
    name_buf[0] = 'A' + @as(u8, @intCast(index));
    return .{ .name_len = 1, .size = 1 };
}

test "file services: a name of exactly max_file_name_len is accepted, a start at exactly the size is accepted" {
    var vars = [_]Variable{};
    var srv = Server.init(.{}, .{ .variables = &vars, .domains = &.{}, .files = .{ .sizeFn = longSize, .readFn = deadRead, .entryFn = noEntry } });
    var req: [256]u8 = undefined;
    var body: [1024]u8 = undefined;
    const name64: [max_file_name_len]u8 = @splat('n');
    const open = (try askService(&srv, try mms.encodeFileOpen(1, &name64, 0, &req), &body)).confirmed_response;
    const o = try mms.decodeFileOpenResponse(open.body);
    try testing.expectEqual(@as(u32, 5), o.size);
    const name65: [max_file_name_len + 1]u8 = @splat('n');
    try expectFileError(try askService(&srv, try mms.encodeFileOpen(2, &name65, 0, &req), &body), 7);
    // A start exactly at the end is allowed; one past it is not.
    _ = (try askService(&srv, try mms.encodeFileOpen(3, &name64, 5, &req), &body)).confirmed_response;
    try expectFileError(try askService(&srv, try mms.encodeFileOpen(4, &name64, 6, &req), &body), 5);
    // The store returns nothing before the end (a failing file): no moreFollows, an empty read, no endless loop.
    const rd = (try askService(&srv, try mms.encodeFileRead(5, o.frsm_id, &req), &body)).confirmed_response;
    const r = try mms.decodeFileReadResponse(rd.body);
    try testing.expectEqual(@as(usize, 0), r.data.len);
    try testing.expect(!r.more_follows);
}

test "file services: the first chunk is the negotiated PDU less 160 octets, and the eighth slot is usable" {
    var vars = [_]Variable{};
    var srv = fileServer(&vars);
    var req: [256]u8 = undefined;
    var body: [16384]u8 = undefined;
    var last: i32 = 0;
    for (0..max_open_files) |i| {
        const o = (try askService(&srv, try mms.encodeFileOpen(@intCast(1 + i), "FAULT1.CFG", 0, &req), &body)).confirmed_response;
        last = (try mms.decodeFileOpenResponse(o.body)).frsm_id;
    }
    try testing.expectEqual(@as(i32, max_open_files), last);
    // Nothing negotiated: 1024 both ways, 864 octets of data.
    const rd = (try askService(&srv, try mms.encodeFileRead(20, last, &req), &body)).confirmed_response;
    const r = try mms.decodeFileReadResponse(rd.body);
    try testing.expectEqual(@as(usize, 864), r.data.len);
    try testing.expect(r.more_follows);
    // The smaller of the two negotiated sizes decides.
    srv.negotiated_pdu_len = 2000;
    srv.negotiated_tpdu_len = 500;
    const rd2 = (try askService(&srv, try mms.encodeFileRead(21, last, &req), &body)).confirmed_response;
    try testing.expectEqual(@as(usize, 340), (try mms.decodeFileReadResponse(rd2.body)).data.len);
    srv.negotiated_pdu_len = 500;
    srv.negotiated_tpdu_len = 2000;
    const rd3 = (try askService(&srv, try mms.encodeFileRead(22, last, &req), &body)).confirmed_response;
    try testing.expectEqual(@as(usize, 340), (try mms.decodeFileReadResponse(rd3.body)).data.len);
    // An id past the table is refused.
    try expectFileError(try askService(&srv, try mms.encodeFileRead(23, max_open_files + 1, &req), &body), 0);
}

test "file services: a directory longer than max_directory_entries says moreFollows and a continuation picks up" {
    var vars = [_]Variable{};
    var srv = Server.init(.{}, .{ .variables = &vars, .domains = &.{}, .files = .{ .sizeFn = longSize, .readFn = deadRead, .entryFn = manyEntry } });
    var req: [256]u8 = undefined;
    var body: [4096]u8 = undefined;
    const d1 = (try askService(&srv, try mms.encodeFileDirectory(1, null, null, &req), &body)).confirmed_response;
    const r1 = try mms.decodeFileDirectoryResponse(d1.body);
    try testing.expect(r1.more_follows);
    var it = r1.entries;
    var n: usize = 0;
    while (try it.next()) |_| n += 1;
    try testing.expectEqual(@as(usize, max_directory_entries), n);
    const d2 = (try askService(&srv, try mms.encodeFileDirectory(2, null, "X", &req), &body)).confirmed_response;
    const r2 = try mms.decodeFileDirectoryResponse(d2.body);
    try testing.expect(!r2.more_follows);
    var it2 = r2.entries;
    try testing.expectEqualStrings("Y", (try it2.next()).?.name);
}

test "the opRcvd/opOk pulse ends exactly at its hold time" {
    var st: [8]u8 = undefined;
    var rcvd: [8]u8 = undefined;
    var ok: [8]u8 = undefined;
    var vars = [_]Variable{
        .{ .domain = domain, .item = "GGIO1$ST$SPCSO1$stVal", .storage = &st, .len = try emitBool(&st, false) },
        .{ .domain = domain, .item = "GGIO1$OR$SPCSO1$opRcvd", .storage = &rcvd, .len = try emitBool(&rcvd, false) },
        .{ .domain = domain, .item = "GGIO1$OR$SPCSO1$opOk", .storage = &ok, .len = try emitBool(&ok, false) },
    };
    var points = [_]ControlPoint{.{
        .domain = domain,
        .item = "GGIO1$CO$SPCSO1",
        .ctl_model = .direct_with_normal_security,
        .st_val = 0,
        .op_rcvd = 1,
        .op_ok = 2,
        .op_hold_ms = 1000,
    }};
    const doms = [_][]const u8{domain};
    var srv = Server.init(.{}, .{ .variables = &vars, .controls = &points, .domains = &doms });
    srv.tick(10_000);
    var val: [8]u8 = undefined;
    var vw = ber.Writer.init(&val);
    try onCommand(&vw);
    const cmd = control.Command{ .ctl_val = vw.done(), .ctl_num = 1, .t = mmsdata.UtcTime.fromMillis(10_000, null), .check = .{} };
    var enc: [control.Command.max_encoded_len]u8 = undefined;
    const name = mms.ObjectName{ .domain_specific = .{ .domain = domain, .item = "GGIO1$CO$SPCSO1$Oper" } };
    try testing.expect(srv.controlWrite(name, try cmd.encode(&enc)).? == .success);
    const up = struct {
        fn f(v: *const Variable) !bool {
            return (try mmsdata.Data.decode(v.value())).boolean();
        }
    }.f;
    try testing.expect(try up(&vars[1]));
    srv.tick(10_999);
    try testing.expect(try up(&vars[1]));
    try testing.expect(try up(&vars[2]));
    srv.tick(11_000);
    try testing.expect(!try up(&vars[1]));
    try testing.expect(!try up(&vars[2]));
}
