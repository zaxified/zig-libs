// SPDX-License-Identifier: MIT

//! An S7 client over the `Transport` seam: COTP connect, `Setup
//! communication`, typed reads and writes, `Read SZL`, and — behind
//! deliberately explicit names — the PLC control services.
//!
//! Two properties shape the whole API:
//!
//! * **Nothing is allocated.** The caller supplies one buffer, split in two:
//!   a transmit half a request is built into, and a receive half packets are
//!   reassembled in. A reply's slices point into the receive half and are
//!   invalidated by the next call — copy what you need. The buffer must be at
//!   least `2 * (frame_overhead + requested_pdu_length)`.
//! * **The negotiated PDU length is enforced, not assumed.** After `connect`,
//!   `pduLength()` is what the PLC agreed to, which is often smaller than what
//!   was asked for. `readBytes`/`writeBytes` split transfers to fit it; the
//!   single-item entry points refuse a transfer that would not fit rather than
//!   emitting a PDU the peer will drop.

const std = @import("std");
const tpkt = @import("tpkt.zig");
const cotp = @import("cotp.zig");
const s7 = @import("s7.zig");
const items = @import("items.zig");
const vars = @import("vars.zig");
const userdata = @import("userdata.zig");
const bt = @import("blocktransfer.zig");
const address = @import("address.zig");
const transport = @import("transport.zig");

pub const Error = error{
    /// A call that needs a live connection was made before `connect`.
    NotConnected,
    /// The peer replied with a ROSCTR or function that does not answer the
    /// request that was sent.
    UnexpectedReply,
    /// The peer echoed a different PDU reference.
    PduReferenceMismatch,
    /// The peer's Ack-Data header reported an error class/code.
    PlcError,
    /// `setSessionPassword`: the CPU answered "incorrect password" (userdata
    /// error code `0xD602`).
    PasswordRejected,
    /// A per-item return code was not `success`.
    ItemError,
    /// The COTP connection request was refused (DR/ER instead of CC).
    ConnectionRefused,
    /// The transfer does not fit the negotiated PDU length.
    PduTooSmall,
    /// The caller's buffer is too small.
    BufferTooSmall,
    /// The peer replied with fewer octets than were asked for.
    ShortReply,
    /// The peer's reply carried a different item count than was requested.
    ItemCountMismatch,
    /// More items than a single request may carry.
    TooManyItems,
    /// The peer's reply carries more octets than `pduLength()` says it agreed
    /// to. `pduLength()` is documented as "enforced, not assumed" — this
    /// closes the receiving half of that promise (F4).
    ReplyExceedsNegotiatedPdu,
    /// The COTP `CC`'s `dst_ref` does not echo this connection's `src_ref`
    /// (F11).
    CotpReferenceMismatch,
    /// A multi-PDU answer kept announcing more PDUs past `max_fragments`.
    TooManyFragments,
    /// `downloadBlock` was called without `DownloadOptions.allow_program_replacement`.
    DownloadNotConfirmed,
} || bt.Error || transport.TransportError || tpkt.Error || cotp.Error || s7.Error ||
    items.Error || vars.Error || userdata.Error || address.Error;

/// Octets of framing in front of every S7 PDU: TPKT (4) + COTP DT (3).
pub const frame_overhead: usize = tpkt.header_len + 3;

/// Ceiling on a single multi-item request, so the parameter scratch is a fixed
/// size. Well above what any negotiated PDU allows (480 bytes fits 39).
pub const max_multi_items: usize = 64;

pub const Config = struct {
    /// Our own TSAP. Any value the PLC accepts; the rack/slot form with rack 0
    /// slot 0 is what programming devices use.
    local_tsap: cotp.Tsap = cotp.Tsap.rackSlot(.pg, 0, 0),
    /// The PLC's TSAP — **this is where rack and slot live**.
    /// S7-300/400: `rackSlot(.pg, rack, slot)`, slot 2 for a classic CPU.
    /// S7-1200/1500: rack 0, slot 0 or 1.
    remote_tsap: cotp.Tsap = cotp.Tsap.rackSlot(.pg, 0, 2),
    /// COTP TPDU size to request.
    tpdu_size: cotp.TpduSize = .size_1024,
    /// S7 PDU length to request. The PLC may return less.
    requested_pdu_length: u16 = 480,
    max_amq_calling: u16 = 1,
    max_amq_called: u16 = 1,
    /// Source reference for the COTP connection.
    src_ref: u16 = 1,
};

/// One item's outcome in a multi-item read.
pub const ItemResult = struct {
    return_code: items.ReturnCode,
    payload: []const u8,
};

pub const Client = struct {
    tr: transport.Transport,
    tx: []u8,
    rx: []u8,
    rx_len: usize = 0,
    rx_pos: usize = 0,
    config: Config,
    connected: bool = false,
    negotiated_pdu_length: u16 = 0,
    pdu_ref: u16 = 0,

    /// `buf` must hold two whole packets: `2 * (frame_overhead +
    /// requested_pdu_length)`. It is split into a transmit and a receive half.
    pub fn init(tr: transport.Transport, buf: []u8, config: Config) Error!Client {
        const half = frame_overhead + @as(usize, config.requested_pdu_length);
        if (buf.len < 2 * half) return error.BufferTooSmall;
        return .{ .tr = tr, .tx = buf[0..half], .rx = buf[half..], .config = config };
    }

    /// Buffer size `init` needs for a given requested PDU length.
    pub fn bufferSize(requested_pdu_length: u16) usize {
        return 2 * (frame_overhead + @as(usize, requested_pdu_length));
    }

    /// The PDU length the PLC agreed to. Zero before `connect`.
    pub fn pduLength(self: *const Client) u16 {
        return self.negotiated_pdu_length;
    }

    /// Largest payload a single read can return under the negotiated PDU.
    pub fn maxReadBytes(self: *const Client) usize {
        return vars.maxReadPayload(self.negotiated_pdu_length);
    }

    /// Largest payload a single write can carry under the negotiated PDU.
    pub fn maxWriteBytes(self: *const Client) usize {
        return vars.maxWritePayload(self.negotiated_pdu_length);
    }

    // ── connection ─────────────────────────────────────────────────────────

    /// COTP connect followed by `Setup communication`. On return
    /// `pduLength()` is authoritative.
    ///
    /// A peer that negotiates a PDU length of 0 is accepted: every call that splits
    /// by PDU length then fails with `PduTooSmall`, and the raw userdata calls run
    /// bounded by their buffers only.
    pub fn connect(self: *Client) Error!void {
        try self.cotpConnect();
        try self.setup();
        self.connected = true;
    }

    fn cotpConnect(self: *Client) Error!void {
        var body: [64]u8 = undefined;
        const cr = try cotp.encodeConnect(.{
            .code = .cr,
            .dst_ref = 0,
            .src_ref = self.config.src_ref,
            .src_tsap = self.config.local_tsap,
            .dst_tsap = self.config.remote_tsap,
            .tpdu_size = self.config.tpdu_size,
        }, &body);
        try self.tr.write(try tpkt.encode(cr, self.tx));

        const reply = try self.readPacket();
        switch (try cotp.decode(reply)) {
            // F11: the CC's `dst_ref` is the peer's echo of the `src_ref` we
            // put in the CR -- the COTP layer's own correlation field, which
            // used to be decoded and then never compared (the S7 layer above
            // it, by contrast, always checks `pdu_reference`). TCP already
            // correlates the *connection*, so this is a second, weaker
            // signal, not the only one; but a CC that answers a DIFFERENT CR
            // than the one just sent should still be refused rather than
            // silently accepted as this one's reply.
            .cc => |cc| if (cc.dst_ref != self.config.src_ref) return error.CotpReferenceMismatch,
            .dr, .dc, .er => return error.ConnectionRefused,
            else => return error.UnexpectedReply,
        }
    }

    fn setup(self: *Client) Error!void {
        var params: [s7.Setup.wire_len]u8 = undefined;
        _ = try (s7.Setup{
            .max_amq_calling = self.config.max_amq_calling,
            .max_amq_called = self.config.max_amq_called,
            .pdu_length = self.config.requested_pdu_length,
        }).encode(&params);

        const pdu = try self.exchange(.job, &params, &.{});
        if (pdu.header.rosctr != .ack_data) return error.UnexpectedReply;
        const agreed = try s7.Setup.decode(pdu.parameters);
        // A PLC must not raise the ceiling; clamp rather than trust it,
        // because every buffer downstream is sized from this number.
        self.negotiated_pdu_length = @min(agreed.pdu_length, self.config.requested_pdu_length);
    }

    /// Sends a COTP disconnect request. Best effort: most PLCs simply see the
    /// TCP close.
    // secret-api-ok: sends a COTP disconnect (public reference numbers); no secret is read
    pub fn disconnect(self: *Client) void {
        defer self.connected = false;
        var body: [16]u8 = undefined;
        const dr = cotp.encodeDisconnect(
            .{ .dst_ref = 0, .src_ref = self.config.src_ref, .reason = 0 },
            &body,
        ) catch return;
        const frame = tpkt.encode(dr, self.tx) catch return;
        self.tr.write(frame) catch {};
    }

    // ── framing ────────────────────────────────────────────────────────────

    /// Reassembles one whole TPKT in the receive half and returns its payload.
    /// Surplus octets from an over-eager transport are kept for the next call,
    /// which is what makes a transport that delivers several packets in one
    /// read safe.
    fn readPacket(self: *Client) Error![]const u8 {
        while (true) {
            const avail = self.rx[self.rx_pos..self.rx_len];
            if (avail.len >= tpkt.header_len) {
                const total = try tpkt.peekLength(avail);
                if (total > self.rx.len) return error.BufferTooSmall;
                if (avail.len >= total) {
                    const pkt = try tpkt.decode(avail);
                    self.rx_pos += total;
                    return pkt.payload;
                }
            }
            if (self.rx_pos > 0) {
                const keep = self.rx_len - self.rx_pos;
                std.mem.copyForwards(u8, self.rx[0..keep], self.rx[self.rx_pos..self.rx_len]);
                self.rx_len = keep;
                self.rx_pos = 0;
            }
            if (self.rx_len == self.rx.len) return error.BufferTooSmall;
            const n = try self.tr.read(self.rx[self.rx_len..]);
            if (n == 0) return error.EndOfStream;
            self.rx_len += n;
        }
    }

    /// Builds `TPKT | COTP DT | S7` and writes it, under the given PDU reference.
    fn sendPdu(self: *Client, rosctr: s7.Rosctr, pdu_ref: u16, params: []const u8, data_parts: []const []const u8) Error!void {
        var data_len: usize = 0;
        for (data_parts) |p| data_len += p.len;
        const hl = rosctr.headerLen();
        const pdu_len = hl + params.len + data_len;
        if (self.negotiated_pdu_length != 0 and pdu_len > self.negotiated_pdu_length) {
            return error.PduTooSmall;
        }
        const total = frame_overhead + pdu_len;
        if (total > self.tx.len) return error.BufferTooSmall;

        const th = try tpkt.header(total - tpkt.header_len);
        const dh = cotp.dataHeader(0, true);
        @memcpy(self.tx[0..tpkt.header_len], &th);
        @memcpy(self.tx[tpkt.header_len..][0..3], &dh);
        const body = self.tx[frame_overhead..];
        body[0] = s7.protocol_id;
        body[1] = @backingInt(rosctr);
        body[2] = 0;
        body[3] = 0;
        body[4] = @intCast(pdu_ref >> 8);
        body[5] = @intCast(pdu_ref & 0xFF);
        body[6] = @intCast(params.len >> 8);
        body[7] = @intCast(params.len & 0xFF);
        body[8] = @intCast(data_len >> 8);
        body[9] = @intCast(data_len & 0xFF);
        if (rosctr.hasErrorField()) {
            body[10] = 0;
            body[11] = 0;
        }
        @memcpy(body[hl..][0..params.len], params);
        var pos = hl + params.len;
        for (data_parts) |p| {
            @memcpy(body[pos..][0..p.len], p);
            pos += p.len;
        }
        try self.tr.write(self.tx[0..total]);
    }

    /// Builds `TPKT | COTP DT | S7`, writes it, reads the reply and decodes it.
    fn exchange(self: *Client, rosctr: s7.Rosctr, params: []const u8, data_parts: []const []const u8) Error!s7.Pdu {
        self.pdu_ref +%= 1;
        try self.sendPdu(rosctr, self.pdu_ref, params, data_parts);

        const payload = try self.readPacket();
        const dt = switch (try cotp.decode(payload)) {
            .dt => |d| d,
            .dr, .dc => return error.EndOfStream,
            else => return error.UnexpectedReply,
        };
        const pdu = try s7.decode(dt.payload);
        if (pdu.header.pdu_reference != self.pdu_ref) return error.PduReferenceMismatch;
        if (pdu.header.isError()) return error.PlcError;
        // `pduLength()` is documented as enforced on both directions, but
        // only the outgoing request was checked above (F4): a peer that
        // ignores the negotiated size (or a MITM inflating a reply) could
        // hand back a PDU bigger than what callers sized their read-side
        // budgets (`maxReadBytes`/`maxWriteBytes`) against.
        if (self.negotiated_pdu_length != 0) {
            const reply_len = pdu.header.len() + pdu.parameters.len + pdu.data.len;
            if (reply_len > self.negotiated_pdu_length) return error.ReplyExceedsNegotiatedPdu;
        }
        return pdu;
    }

    // ── Read Var ───────────────────────────────────────────────────────────

    /// Reads exactly one item into `out`, which must hold the item's transfer
    /// size.
    pub fn readItem(self: *Client, item: items.Item, out: []u8) Error![]u8 {
        if (!self.connected) return error.NotConnected;
        const want = item.payloadBytes() orelse return error.LengthTransportMismatch;
        if (out.len < want) return error.BufferTooSmall;
        if (want > self.maxReadBytes()) return error.PduTooSmall;

        var params: [2 + items.item_len]u8 = undefined;
        const p = try vars.encodeRequest(.read_var, &[_]items.Item{item}, &params);
        const pdu = try self.exchange(.job, p, &.{});
        if (pdu.header.rosctr != .ack_data) return error.UnexpectedReply;
        const reply = try vars.decodeReply(pdu.parameters);
        if (reply.function != .read_var) return error.UnexpectedReply;
        if (reply.count != 1) return error.ItemCountMismatch;

        var it = items.DataItemIterator.init(pdu.data, 1);
        const di = (try it.next()) orelse return error.ShortReply;
        if (!di.return_code.isSuccess()) return error.ItemError;
        if (di.payload.len < want) return error.ShortReply;
        @memcpy(out[0..want], di.payload[0..want]);
        return out[0..want];
    }

    /// Reads `out.len` octets from an area, splitting the transfer over as
    /// many PDUs as the negotiated size needs.
    pub fn readBytes(self: *Client, area: items.Area, db_number: u16, start: u32, out: []u8) Error![]u8 {
        if (!self.connected) return error.NotConnected;
        const chunk = self.maxReadBytes();
        if (chunk == 0) return error.PduTooSmall;
        var done: usize = 0;
        while (done < out.len) {
            const n = @min(chunk, out.len - done);
            const item = try items.Item.at(area, db_number, start + done, 0, .byte, @intCast(n));
            _ = try self.readItem(item, out[done..][0..n]);
            done += n;
        }
        return out;
    }

    /// Reads by STEP 7 notation: `readAddress("DB1.DBW20", 2, &buf)` reads two
    /// words starting at DB1.DBW20.
    pub fn readAddress(self: *Client, text: []const u8, count: u16, out: []u8) Error![]u8 {
        return self.readItem(try address.parseItem(text, count), out);
    }

    /// Reads several items in one PDU. `out` receives the concatenated
    /// payloads and `results` one entry per item, each pointing into `out`.
    ///
    /// A failed item is **not** an error here: partial success is exactly the
    /// answer a multi-item read exists to give, so the per-item return code is
    /// reported and the caller decides.
    pub fn readMulti(
        self: *Client,
        list: []const items.Item,
        out: []u8,
        results: []ItemResult,
    ) Error![]ItemResult {
        if (!self.connected) return error.NotConnected;
        if (list.len == 0 or list.len > results.len) return error.ItemCountMismatch;
        if (list.len > max_multi_items) return error.TooManyItems;
        if (list.len > vars.maxRequestItems(self.negotiated_pdu_length)) return error.PduTooSmall;

        var params: [2 + items.item_len * max_multi_items]u8 = undefined;
        const p = try vars.encodeRequest(.read_var, list, &params);
        const pdu = try self.exchange(.job, p, &.{});
        if (pdu.header.rosctr != .ack_data) return error.UnexpectedReply;
        const reply = try vars.decodeReply(pdu.parameters);
        if (reply.function != .read_var) return error.UnexpectedReply;
        if (reply.count != list.len) return error.ItemCountMismatch;

        var it = items.DataItemIterator.init(pdu.data, reply.count);
        var pos: usize = 0;
        var i: usize = 0;
        while (i < list.len) : (i += 1) {
            const di = (try it.next()) orelse return error.ShortReply;
            if (!di.return_code.isSuccess()) {
                results[i] = .{ .return_code = di.return_code, .payload = &.{} };
                continue;
            }
            if (pos + di.payload.len > out.len) return error.BufferTooSmall;
            @memcpy(out[pos..][0..di.payload.len], di.payload);
            results[i] = .{ .return_code = di.return_code, .payload = out[pos..][0..di.payload.len] };
            pos += di.payload.len;
        }
        return results[0..list.len];
    }

    // ── Write Var ──────────────────────────────────────────────────────────

    /// Writes exactly one item. `payload` is sent as-is; no endianness
    /// conversion happens anywhere in this module.
    pub fn writeItem(self: *Client, item: items.Item, payload: []const u8) Error!void {
        if (!self.connected) return error.NotConnected;
        if (payload.len > self.maxWriteBytes()) return error.PduTooSmall;

        var params: [2 + items.item_len]u8 = undefined;
        const p = try vars.encodeRequest(.write_var, &[_]items.Item{item}, &params);
        const ts = dataTransportFor(item.transport_size);
        // The data-item header is built here and the payload is passed through
        // untouched, so a large write never needs a second copy.
        var head: [4]u8 = undefined;
        // In a request this octet is reserved and zero; `0xFF` belongs only in
        // a reply.
        head[0] = @backingInt(items.ReturnCode.reserved);
        head[1] = @backingInt(ts);
        const raw: u16 = if (ts == .bit)
            // A bit transfer's length counts bits, and one bit is 1 — not 8.
            item.count
        else
            try items.encodeLength(ts, payload.len);
        head[2] = @intCast(raw >> 8);
        head[3] = @intCast(raw & 0xFF);

        const pdu = try self.exchange(.job, p, &.{ &head, payload });
        try expectWriteAck(pdu, 1);
    }

    /// Writes `payload` to an area, splitting over as many PDUs as needed.
    pub fn writeBytes(self: *Client, area: items.Area, db_number: u16, start: u32, payload: []const u8) Error!void {
        if (!self.connected) return error.NotConnected;
        const chunk = self.maxWriteBytes();
        if (chunk == 0) return error.PduTooSmall;
        var done: usize = 0;
        while (done < payload.len) {
            const n = @min(chunk, payload.len - done);
            const item = try items.Item.at(area, db_number, start + done, 0, .byte, @intCast(n));
            try self.writeItem(item, payload[done..][0..n]);
            done += n;
        }
    }

    /// Writes by STEP 7 notation.
    pub fn writeAddress(self: *Client, text: []const u8, count: u16, payload: []const u8) Error!void {
        return self.writeItem(try address.parseItem(text, count), payload);
    }

    /// Writes a single bit, e.g. `writeBit(.flags, 0, 10, 2, true)` for `M10.2`.
    pub fn writeBit(self: *Client, area: items.Area, db_number: u16, byte_offset: u32, bit: u3, value: bool) Error!void {
        const item = try items.Item.at(area, db_number, byte_offset, bit, .bit, 1);
        return self.writeItem(item, &[_]u8{@intFromBool(value)});
    }

    /// Writes several items in one PDU. `scratch` holds the assembled data
    /// block (payload octets plus four per item plus padding).
    pub fn writeMulti(
        self: *Client,
        list: []const items.Item,
        payloads: []const []const u8,
        scratch: []u8,
    ) Error!void {
        if (!self.connected) return error.NotConnected;
        if (list.len == 0 or list.len != payloads.len) return error.ItemCountMismatch;
        if (list.len > max_multi_items) return error.TooManyItems;
        if (list.len > vars.maxRequestItems(self.negotiated_pdu_length)) return error.PduTooSmall;

        var params: [2 + items.item_len * max_multi_items]u8 = undefined;
        const p = try vars.encodeRequest(.write_var, list, &params);
        var w = items.DataBlockWriter{ .out = scratch };
        for (list, payloads) |item, payload| {
            const ts = dataTransportFor(item.transport_size);
            try w.addRequest(ts, payload);
        }
        const pdu = try self.exchange(.job, p, &.{w.written()});
        try expectWriteAck(pdu, @intCast(list.len));
    }

    fn expectWriteAck(pdu: s7.Pdu, count: u8) Error!void {
        if (pdu.header.rosctr != .ack_data) return error.UnexpectedReply;
        const reply = try vars.decodeReply(pdu.parameters);
        if (reply.function != .write_var) return error.UnexpectedReply;
        if (reply.count != count) return error.ItemCountMismatch;
        // A Write Var reply's data block is one bare return code per item.
        if (pdu.data.len < count) return error.ShortReply;
        for (pdu.data[0..count]) |rc| {
            if (@as(items.ReturnCode, @fromBackingInt(@intCast(rc))) != .success) return error.ItemError;
        }
    }

    // ── Userdata ───────────────────────────────────────────────────────────

    /// Result of a `Read SZL`.
    pub const Szl = struct {
        response: userdata.SzlResponse,
        /// True when the CPU said more PDUs follow. Only the first is
        /// returned; `readSzlAll` follows the continuation.
        partial: bool,
    };

    /// Reads one system status list. The response is decoded out of the
    /// client's receive buffer, so it is invalidated by the next call.
    pub fn readSzl(self: *Client, id: u16, index: u16) Error!Szl {
        if (!self.connected) return error.NotConnected;
        var params: [userdata.Param.request_len]u8 = undefined;
        _ = try (userdata.Param{
            .message_type = .request,
            .function_group = .cpu_functions,
            .subfunction = @backingInt(userdata.CpuSubfunction.read_szl),
            .sequence = 0,
        }).encodeRequest(&params);
        var req: [8]u8 = undefined;
        const payload = try (userdata.SzlRequest{ .id = id, .index = index }).encode(&req);
        var data: [16]u8 = undefined;
        const block = try userdata.DataBlock.encode(.success, .octet_string, payload, &data);

        const pdu = try self.exchange(.userdata, &params, &[_][]const u8{block});
        if (pdu.header.rosctr != .userdata) return error.UnexpectedReply;
        const rp = try userdata.Param.decode(pdu.parameters);
        if (!rp.isResponse()) return error.UnexpectedReply;
        if (rp.error_code != 0) return error.PlcError;
        const db = try userdata.DataBlock.decode(pdu.data);
        if (!db.return_code.isSuccess()) return error.ItemError;
        if (rp.last_data_unit == .more_follows) {
            // The first PDU of a longer list: its header may promise more
            // records than this PDU holds, so keep the whole records that
            // arrived (`readSzlAll` collects the rest).
            const f = try userdata.SzlResponse.decodeFirstFragment(db.payload);
            const rl: usize = f.header.record_length;
            const whole = if (rl == 0) 0 else f.records.len / rl * rl;
            return .{ .response = .{ .header = f.header, .records = f.records[0..whole] }, .partial = true };
        }
        return .{ .response = try userdata.SzlResponse.decode(db.payload), .partial = false };
    }

    // ── Userdata with continuation ─────────────────────────────────────────

    /// Most follow-up PDUs one answer may take. A hostile peer that keeps
    /// saying "more follows" ends in `error.TooManyFragments` instead of a
    /// loop.
    pub const max_fragments: usize = 4096;

    const UserdataReply = struct { param: userdata.Param, block: userdata.DataBlock };

    /// One Userdata request and its checked answer: the reply must be a
    /// Userdata response of the same group and subfunction with error word 0.
    fn userdataCall(
        self: *Client,
        group: userdata.FunctionGroup,
        sub: u8,
        sequence: u8,
        block: []const u8,
    ) Error!UserdataReply {
        var params: [userdata.Param.request_len]u8 = undefined;
        _ = try (userdata.Param{
            .message_type = .request,
            .function_group = group,
            .subfunction = sub,
            .sequence = sequence,
        }).encodeRequest(&params);
        const pdu = try self.exchange(.userdata, &params, &[_][]const u8{block});
        if (pdu.header.rosctr != .userdata) return error.UnexpectedReply;
        if (pdu.parameters.len < userdata.Param.response_len) return error.UnexpectedReply;
        const rp = try userdata.Param.decode(pdu.parameters);
        if (!rp.isResponse() or rp.function_group != group or rp.subfunction != sub) {
            return error.UnexpectedReply;
        }
        if (rp.error_code != 0) return error.PlcError;
        const db = try userdata.DataBlock.decode(pdu.data);
        if (!db.return_code.isSuccess()) return error.ItemError;
        return .{ .param = rp, .block = db };
    }

    /// The follow-up request of a multi-PDU answer: the same group and
    /// subfunction, the previous answer's sequence octet echoed, and the
    /// empty request block `0a 00 00 00` (python-snap7 3.1.0's
    /// `build_userdata_followup_request`).
    fn userdataFollowUp(self: *Client, group: userdata.FunctionGroup, sub: u8, prev: userdata.Param) Error!UserdataReply {
        var data: [4]u8 = undefined;
        const block = try userdata.DataBlock.encode(.object_does_not_exist, .null_size, &.{}, &data);
        return self.userdataCall(group, sub, prev.sequence, block);
    }

    /// Reads one system status list whatever the number of PDUs it takes:
    /// the first PDU carries the eight-octet header and the first records,
    /// every follow-up PDU carries more record octets (no header). The
    /// assembled answer lives in `out` (header first), so `out` must hold the
    /// header and every record; a list that does not fit is
    /// `error.BufferTooSmall`. When the CPU's header counted only its first
    /// PDU's records, the count is corrected to the records received. The
    /// continuation exchange follows python-snap7 3.1.0 (MIT); the real Snap7
    /// library and a CPU that fragments were not available, see SPEC.
    pub fn readSzlAll(self: *Client, id: u16, index: u16, out: []u8) Error!userdata.SzlResponse {
        if (!self.connected) return error.NotConnected;
        var req: [4]u8 = undefined;
        const payload = try (userdata.SzlRequest{ .id = id, .index = index }).encode(&req);
        var data: [8]u8 = undefined;
        const block = try userdata.DataBlock.encode(.success, .octet_string, payload, &data);
        const sub = @backingInt(userdata.CpuSubfunction.read_szl);

        var r = try self.userdataCall(.cpu_functions, sub, 0, block);
        const first = try userdata.SzlResponse.decodeFirstFragment(r.block.payload);
        if (out.len < r.block.payload.len) return error.BufferTooSmall;
        @memcpy(out[0..r.block.payload.len], r.block.payload);
        var n: usize = r.block.payload.len;
        var fragments: usize = 0;
        while (r.param.last_data_unit == .more_follows) {
            fragments += 1;
            if (fragments > max_fragments) return error.TooManyFragments;
            r = try self.userdataFollowUp(.cpu_functions, sub, r.param);
            if (out.len - n < r.block.payload.len) return error.BufferTooSmall;
            @memcpy(out[n..][0..r.block.payload.len], r.block.payload);
            n += r.block.payload.len;
        }
        const rl: usize = first.header.record_length;
        const have = n - userdata.SzlHeader.wire_len;
        if (rl != 0 and have / rl > first.header.record_count) {
            // Header counted fewer records than arrived: the list is longer
            // than its first PDU. Correct the count to what was received.
            const total = have / rl;
            if (total > 0xFFFF) return error.BadSzl;
            std.mem.writeInt(u16, out[6..8], @intCast(total), .big);
        }
        return userdata.SzlResponse.decode(out[0..n]);
    }

    // ── Block services (group 3) ───────────────────────────────────────────

    /// `ListBlocks`: how many blocks of each type the CPU holds.
    pub fn listBlocks(self: *Client) Error!userdata.BlockCounts {
        if (!self.connected) return error.NotConnected;
        var data: [4]u8 = undefined;
        const block = try userdata.DataBlock.encode(.object_does_not_exist, .null_size, &.{}, &data);
        const r = try self.userdataCall(.block_functions, @backingInt(userdata.BlockSubfunction.list_all), 0, block);
        return userdata.BlockCounts.decode(r.block.payload);
    }

    /// `ListBlocksOfType`: the blocks of one type, across as many PDUs as the
    /// CPU needs. Fills `out` and returns the filled prefix; more blocks than
    /// `out` holds is `error.BufferTooSmall`.
    pub fn listBlocksOfType(self: *Client, t: userdata.BlockType, out: []userdata.BlockEntry) Error![]userdata.BlockEntry {
        if (!self.connected) return error.NotConnected;
        var req: [4]u8 = undefined;
        const payload = try userdata.encodeListOfTypeRequest(t, &req);
        var data: [8]u8 = undefined;
        const block = try userdata.DataBlock.encode(.object_does_not_exist, .null_size, payload, &data);
        const sub = @backingInt(userdata.BlockSubfunction.list_of_type);
        var r = try self.userdataCall(.block_functions, sub, 0, block);
        var n: usize = 0;
        var fragments: usize = 0;
        while (true) {
            const pl = r.block.payload;
            if (pl.len % userdata.BlockEntry.wire_len != 0) return error.BadBlockList;
            var i: usize = 0;
            while (userdata.BlockEntry.at(pl, i)) |e| : (i += 1) {
                if (n == out.len) return error.BufferTooSmall;
                out[n] = e;
                n += 1;
            }
            if (r.param.last_data_unit != .more_follows) break;
            fragments += 1;
            if (fragments > max_fragments) return error.TooManyFragments;
            r = try self.userdataFollowUp(.block_functions, sub, r.param);
        }
        return out[0..n];
    }

    /// `GetBlockInfo`: the header record of one block.
    pub fn getBlockInfo(self: *Client, t: userdata.BlockType, number: u16) Error!userdata.BlockInfo {
        if (!self.connected) return error.NotConnected;
        var req: [8]u8 = undefined;
        const payload = try userdata.encodeBlockInfoRequest(t, number, &req);
        var data: [12]u8 = undefined;
        const block = try userdata.DataBlock.encode(.object_does_not_exist, .null_size, payload, &data);
        const r = try self.userdataCall(.block_functions, @backingInt(userdata.BlockSubfunction.block_info), 0, block);
        return userdata.BlockInfo.decode(r.block.payload);
    }

    /// The CPU's run/stop state, from SZL `0x0424`.
    pub fn cpuStatus(self: *Client) Error!userdata.CpuStatus {
        const r = try self.readSzl(userdata.SzlId.cpu_status, 0);
        return userdata.cpuStatusFrom(r.response) orelse error.ShortReply;
    }

    /// Reads the CPU clock (time functions, group 7, subfunction 1). The
    /// request data block is `0a 00 00 00` (return code "object does not
    /// exist", no payload), the shape every S7 driver sends for a read
    /// request without arguments. Any malformed date-time in the reply is
    /// `error.BadDateTime`.
    pub fn readClock(self: *Client) Error!userdata.DateTime {
        if (!self.connected) return error.NotConnected;
        var params: [userdata.Param.request_len]u8 = undefined;
        _ = try (userdata.Param{
            .message_type = .request,
            .function_group = .time_functions,
            .subfunction = @backingInt(userdata.TimeSubfunction.read_clock),
        }).encodeRequest(&params);
        var data: [4]u8 = undefined;
        const block = try userdata.DataBlock.encode(.object_does_not_exist, .null_size, &.{}, &data);
        const pdu = try self.exchange(.userdata, &params, &[_][]const u8{block});
        const db = try self.expectTimeReply(pdu, .read_clock);
        if (!db.return_code.isSuccess()) return error.ItemError;
        return userdata.DateTime.decode(db.payload);
    }

    /// Sets the CPU clock (time functions, group 7, subfunction 2). The
    /// date-time is validated before anything is sent. Like the control calls
    /// below this changes the process: only on equipment you own.
    pub fn setClock(self: *Client, value: userdata.DateTime) Error!void {
        if (!self.connected) return error.NotConnected;
        var params: [userdata.Param.request_len]u8 = undefined;
        _ = try (userdata.Param{
            .message_type = .request,
            .function_group = .time_functions,
            .subfunction = @backingInt(userdata.TimeSubfunction.set_clock),
        }).encodeRequest(&params);
        var ts: [userdata.DateTime.wire_len]u8 = undefined;
        const payload = try value.encode(&ts);
        var data: [4 + userdata.DateTime.wire_len]u8 = undefined;
        const block = try userdata.DataBlock.encode(.success, .octet_string, payload, &data);
        const pdu = try self.exchange(.userdata, &params, &[_][]const u8{block});
        const db = try self.expectTimeReply(pdu, .set_clock);
        if (!db.return_code.isSuccess()) return error.ItemError;
    }

    fn expectTimeReply(_: *Client, pdu: s7.Pdu, sub: userdata.TimeSubfunction) Error!userdata.DataBlock {
        if (pdu.header.rosctr != .userdata) return error.UnexpectedReply;
        const rp = try userdata.Param.decode(pdu.parameters);
        if (!rp.isResponse() or rp.function_group != .time_functions or
            rp.subfunction != @backingInt(sub)) return error.UnexpectedReply;
        if (rp.error_code != 0) return error.PlcError;
        return userdata.DataBlock.decode(pdu.data);
    }

    // ── Security (group 5) ─────────────────────────────────────────────────

    /// Legitimates the session with the CPU password (security, group 5,
    /// subfunction 1): the password is space-padded to eight characters and
    /// obfuscated (`userdata.encodePassword`; characters past the eighth are
    /// ignored, as gos7 and Snap7 do). The obfuscation is reversible by
    /// anyone on the wire: S7comm has no confidentiality, see SPEC "Threat
    /// model". A CPU that refuses the password answers error code `0xD602`,
    /// returned as `error.PasswordRejected`; any other error code is
    /// `error.PlcError`. This is the S7-300/400 session password; S7-1200/
    /// 1500 access protection runs over S7CommPlus and is not this call. The
    /// encoded copies on the stack are wiped; the transmit buffer keeps the
    /// frame until the next request overwrites it.
    // secret-api-ok: the S7 password is only obfuscated, reversible by anyone on the wire (SPEC "Threat model"); the encoded copies on the stack are wiped
    pub fn setSessionPassword(self: *Client, password: []const u8) Error!void {
        if (!self.connected) return error.NotConnected;
        var enc = userdata.encodePassword(password);
        defer std.crypto.secureZero(u8, &enc);
        var data: [4 + userdata.password_len]u8 = undefined;
        defer std.crypto.secureZero(u8, &data);
        const block = try userdata.DataBlock.encode(.success, .octet_string, &enc, &data);
        try self.securityExchange(.set_password, block);
    }

    /// Withdraws the session's legitimation (security, group 5, subfunction
    /// 2; data block `0a 00 00 00`, as gos7 sends it).
    pub fn clearSessionPassword(self: *Client) Error!void {
        if (!self.connected) return error.NotConnected;
        var data: [4]u8 = undefined;
        const block = try userdata.DataBlock.encode(.object_does_not_exist, .null_size, &.{}, &data);
        try self.securityExchange(.clear_password, block);
    }

    fn securityExchange(self: *Client, sub: userdata.SecuritySubfunction, block: []const u8) Error!void {
        var params: [userdata.Param.request_len]u8 = undefined;
        _ = try (userdata.Param{
            .message_type = .request,
            .function_group = .security,
            .subfunction = @backingInt(sub),
        }).encodeRequest(&params);
        const pdu = try self.exchange(.userdata, &params, &[_][]const u8{block});
        if (pdu.header.rosctr != .userdata) return error.UnexpectedReply;
        // The short (request-shaped) sub-header carries no error word, so it
        // would read as success: a reply must have the full one.
        if (pdu.parameters.len < userdata.Param.response_len) return error.UnexpectedReply;
        const rp = try userdata.Param.decode(pdu.parameters);
        if (!rp.isResponse() or rp.function_group != .security or
            rp.subfunction != @backingInt(sub)) return error.UnexpectedReply;
        if (rp.error_code == userdata.ErrorCode.incorrect_password) return error.PasswordRejected;
        if (rp.error_code != 0) return error.PlcError;
    }

    /// The CPU's protection record, SZL `0x0232` index `0x0004`
    /// (`userdata.Protection`). A reply without a well-formed record is
    /// `error.ShortReply`.
    pub fn readProtection(self: *Client) Error!userdata.Protection {
        const r = try self.readSzl(userdata.SzlId.protection_status, userdata.Protection.szl_index);
        return userdata.protectionFrom(r.response) orelse error.ShortReply;
    }

    // ── Block upload and download (functions 0x1A-0x1F) ───────────────────

    /// Reads one block out of the CPU as the image the CPU keeps (block header,
    /// code, footer; this module does not interpret it). The image is
    /// collected over as many PDUs as the CPU needs into `out`; `error.BufferTooSmall`
    /// when it does not fit (the CPU announces the length first, so nothing
    /// is transferred in that case). Uploading only reads, but it hands out
    /// the machine's program: do it on equipment you own.
    pub fn uploadBlock(self: *Client, t: userdata.BlockType, number: u16, out: []u8) Error![]u8 {
        if (!self.connected) return error.NotConnected;
        var pb: [bt.start_upload_request_len]u8 = undefined;
        const name = bt.FileName{ .block_type = t, .number = number, .destination = 'A' };
        var pdu = try self.exchange(.job, try bt.encodeStartUpload(name, &pb), &.{});
        if (pdu.header.rosctr != .ack_data) return error.UnexpectedReply;
        const started = try bt.decodeStartUploadReply(pdu.parameters);
        if (started.length > out.len) return error.BufferTooSmall;
        errdefer self.endUpload(started.id);

        var n: usize = 0;
        var empty: usize = 0;
        while (true) {
            pdu = try self.exchange(.job, try bt.encodeIdJob(bt.fn_upload, started.id, &pb), &.{});
            if (pdu.header.rosctr != .ack_data) return error.UnexpectedReply;
            const more = try bt.decodeChunkParams(pdu.parameters, bt.fn_upload);
            const chunk = try bt.decodeChunk(pdu.data);
            if (chunk.len > out.len - n) return error.BufferTooSmall;
            @memcpy(out[n..][0..chunk.len], chunk);
            n += chunk.len;
            if (!more) break;
            if (chunk.len == 0) {
                empty += 1;
                if (empty > max_fragments) return error.TooManyFragments;
            }
        }
        try self.endUploadChecked(started.id);
        return out[0..n];
    }

    fn endUpload(self: *Client, id: u32) void {
        self.endUploadChecked(id) catch {};
    }

    fn endUploadChecked(self: *Client, id: u32) Error!void {
        var pb: [bt.id_job_len]u8 = undefined;
        const pdu = try self.exchange(.job, try bt.encodeIdJob(bt.fn_end_upload, id, &pb), &.{});
        try expectControlAck(pdu, bt.fn_end_upload);
    }

    pub const DownloadOptions = struct {
        /// Must be set explicitly: a download REPLACES a block of the program
        /// the machine is running. Without it `downloadBlock` sends nothing and
        /// returns `error.DownloadNotConfirmed`. Never the default.
        allow_program_replacement: bool = false,
        /// The block's MC7 code length (from its header, or the `mc7_size` of
        /// `getBlockInfo`); sent in the request, the CPU checks it.
        mc7_length: u32,
        /// Activate the block after the transfer (`_INSE`). Without it the
        /// block is transferred but not inserted into the program.
        insert: bool = true,
    };

    /// **Writes a block into the CPU's program** (`image` as `uploadBlock`
    /// returns it): request download, the CPU's pull of the chunks, download
    /// ended and, unless `opts.insert` is off, the `_INSE` activation. A
    /// wrong or hostile image can make the machine misbehave or stop; S7comm
    /// has no authentication in front of this (see SPEC "Threat model").
    /// Refused with `error.DownloadNotConfirmed` unless
    /// `opts.allow_program_replacement` is set. Never called implicitly.
    pub fn downloadBlock(self: *Client, t: userdata.BlockType, number: u16, image: []const u8, opts: DownloadOptions) Error!void {
        if (!opts.allow_program_replacement) return error.DownloadNotConfirmed;
        if (!self.connected) return error.NotConnected;
        if (image.len > bt.max_download_len) return error.BlockTooLong;
        const overhead = s7.Rosctr.ack_data.headerLen() + 2 + bt.chunk_header_len;
        if (self.negotiated_pdu_length <= overhead) return error.PduTooSmall;
        const chunk_max: usize = self.negotiated_pdu_length - overhead;
        const name = bt.FileName{ .block_type = t, .number = number, .destination = 'P' };

        var pb: [bt.request_download_len]u8 = undefined;
        var pdu = try self.exchange(.job, try bt.encodeRequestDownload(name, @intCast(image.len), opts.mc7_length, &pb), &.{});
        try expectControlAck(pdu, bt.fn_request_download);

        // The CPU asks for the data, one job per chunk; the client answers each.
        var sent: usize = 0;
        var id: u32 = 0;
        while (true) {
            const job = try self.readJob();
            if (job.header.rosctr != .job) return error.UnexpectedReply;
            const bj = try bt.decodeBlockJob(job.parameters, bt.fn_download_block);
            if (bj.name.block_type != t or bj.name.number != number) return error.UnexpectedReply;
            id = bj.id;
            const n = @min(chunk_max, image.len - sent);
            const more = sent + n < image.len;
            var cp: [2]u8 = undefined;
            const ch = bt.chunkHeader(@intCast(n));
            try self.sendPdu(
                .ack_data,
                job.header.pdu_reference,
                try bt.encodeChunkParams(bt.fn_download_block, more, &cp),
                &[_][]const u8{ &ch, image[sent..][0..n] },
            );
            sent += n;
            if (!more) break;
        }

        var jb: [bt.block_job_len]u8 = undefined;
        pdu = try self.exchange(.job, try bt.encodeBlockJob(bt.fn_download_ended, id, name, &jb), &.{});
        try expectControlAck(pdu, bt.fn_download_ended);
        if (opts.insert) {
            var ib: [bt.insert_request_len]u8 = undefined;
            pdu = try self.exchange(.job, try bt.encodeInsert(name, &ib), &.{});
            try expectControlAck(pdu, bt.fn_pi_service);
        }
    }

    /// Reads one PDU the peer initiated (the CPU's download-block job).
    fn readJob(self: *Client) Error!s7.Pdu {
        const payload = try self.readPacket();
        const dt = switch (try cotp.decode(payload)) {
            .dt => |d| d,
            .dr, .dc => return error.EndOfStream,
            else => return error.UnexpectedReply,
        };
        const pdu = try s7.decode(dt.payload);
        if (self.negotiated_pdu_length != 0 and
            pdu.header.len() + pdu.parameters.len + pdu.data.len > self.negotiated_pdu_length)
            return error.ReplyExceedsNegotiatedPdu;
        return pdu;
    }

    // ── PLC control — DANGEROUS ────────────────────────────────────────────
    //
    // These stop or restart a running machine. S7comm has no authentication:
    // anyone who can reach TCP/102 can call them and the PLC complies. They
    // are here because a fleet simulator and a diagnostic tool both need them,
    // and because pretending they do not exist does not make a plant safer.
    // Nothing in this module calls them implicitly. See SPEC.md, "Threat
    // model".

    const p_program = "P_PROGRAM";

    /// **Stops the CPU.** Outputs go to their configured safe state and the
    /// process stops. Never point this at equipment you do not own.
    pub fn plcStop(self: *Client) Error!void {
        if (!self.connected) return error.NotConnected;
        var params: [16]u8 = undefined;
        params[0] = @backingInt(s7.Function.plc_stop);
        @memset(params[1..6], 0);
        params[6] = p_program.len;
        @memcpy(params[7..][0..p_program.len], p_program);
        const pdu = try self.exchange(.job, params[0 .. 7 + p_program.len], &.{});
        try expectControlAck(pdu, @backingInt(s7.Function.plc_stop));
    }

    /// **Warm restart.** The CPU resumes; retentive data is preserved.
    pub fn plcHotStart(self: *Client) Error!void {
        return self.piService(&.{});
    }

    /// **Cold restart.** Retentive data is cleared — destructive to process
    /// state, not just to availability.
    pub fn plcColdStart(self: *Client) Error!void {
        return self.piService("C ");
    }

    fn piService(self: *Client, argument: []const u8) Error!void {
        if (!self.connected) return error.NotConnected;
        var params: [32]u8 = undefined;
        params[0] = @backingInt(s7.Function.pi_service);
        @memset(params[1..7], 0);
        params[7] = 0xFD;
        params[8] = @intCast(argument.len >> 8);
        params[9] = @intCast(argument.len & 0xFF);
        @memcpy(params[10..][0..argument.len], argument);
        var pos: usize = 10 + argument.len;
        params[pos] = p_program.len;
        pos += 1;
        @memcpy(params[pos..][0..p_program.len], p_program);
        pos += p_program.len;
        const pdu = try self.exchange(.job, params[0..pos], &.{});
        try expectControlAck(pdu, @backingInt(s7.Function.pi_service));
    }

    fn expectControlAck(pdu: s7.Pdu, function: u8) Error!void {
        if (pdu.header.rosctr != .ack_data) return error.UnexpectedReply;
        if (pdu.parameters.len < 1 or pdu.parameters[0] != function) return error.UnexpectedReply;
    }
};

/// Maps a request-item transport size onto the data-block transport size its
/// values travel under. Everything that is not a bit, a real or a
/// counter/timer goes as `byte_word_dword` — which is what the reference stack
/// emits for bytes, words *and* double words alike.
pub fn dataTransportFor(ts: items.TransportSize) items.DataTransportSize {
    return switch (ts) {
        .bit => .bit,
        .real => .real,
        .counter, .timer => .octet_string,
        else => .byte_word_dword,
    };
}

// ── tests ───────────────────────────────────────────────────────────────────

const testing = std.testing;

/// A scripted peer: hands the client canned replies and records what it sent.
const Scripted = struct {
    lt: transport.LoopTransport = .{},

    fn deliverHex(self: *Scripted, hex: []const u8) !void {
        var buf: [2048]u8 = undefined;
        self.lt.deliver(try std.fmt.hexToBytes(&buf, hex));
    }

    fn expectSentHex(self: *Scripted, hex: []const u8) !void {
        var buf: [2048]u8 = undefined;
        const want = try std.fmt.hexToBytes(&buf, hex);
        try testing.expectEqualSlices(u8, want, self.lt.sent());
        self.lt.clearSent();
    }
};

// The CC and Setup-Ack a real CPU sent, with the PDU reference adjusted to the
// one this client emits (1 for the Setup).
const cc_frame = "0300001611d00001000100c0010ac1020100c2020101";
const setup_ack_480 = "0300001b02f080320300000001000800000000f0000001000101e0";

fn connectedClient(sc: *Scripted, buf: []u8) !Client {
    try sc.deliverHex(cc_frame);
    try sc.deliverHex(setup_ack_480);
    var c = try Client.init(sc.lt.transport(), buf, .{
        .remote_tsap = cotp.Tsap.rackSlot(.pg, 0, 1),
    });
    try c.connect();
    sc.lt.clearSent();
    return c;
}

test "connect emits the captured CR and Setup and adopts the negotiated PDU" {
    var sc: Scripted = .{};
    var buf: [1024]u8 = undefined;
    try sc.deliverHex(cc_frame);
    try sc.deliverHex(setup_ack_480);
    var c = try Client.init(sc.lt.transport(), &buf, .{
        .remote_tsap = cotp.Tsap.rackSlot(.pg, 0, 1),
    });
    try c.connect();
    try testing.expectEqual(@as(u16, 480), c.pduLength());
    try testing.expectEqual(@as(usize, 462), c.maxReadBytes());
    try testing.expectEqual(@as(usize, 452), c.maxWriteBytes());
    // Byte for byte what the reference client sent, save the PDU reference.
    try sc.expectSentHex(
        "0300001611e00000000100c0010ac1020100c2020101" ++
            "0300001902f08032010000000100080000f0000001000101e0",
    );
}

test "a PLC that lowers the PDU length is believed; one that raises it is clamped" {
    var sc: Scripted = .{};
    var buf: [1024]u8 = undefined;
    try sc.deliverHex(cc_frame);
    try sc.deliverHex("0300001b02f080320300000001000800000000f0000001000100f0");
    var c = try Client.init(sc.lt.transport(), &buf, .{});
    try c.connect();
    try testing.expectEqual(@as(u16, 240), c.pduLength());
    try testing.expectEqual(@as(usize, 222), c.maxReadBytes());

    var sc2: Scripted = .{};
    var buf2: [1024]u8 = undefined;
    try sc2.deliverHex(cc_frame);
    try sc2.deliverHex("0300001b02f080320300000001000800000000f0000001000107e0");
    var c2 = try Client.init(sc2.lt.transport(), &buf2, .{});
    try c2.connect();
    try testing.expectEqual(@as(u16, 480), c2.pduLength());
}

test "reading DB1.DBW20 reproduces the captured request and decodes the reply" {
    var sc: Scripted = .{};
    var buf: [1024]u8 = undefined;
    var c = try connectedClient(&sc, &buf);
    try sc.deliverHex("0300001d02f080320300000002000200080000" ++ "0401" ++ "ff04002012345678");
    var out: [4]u8 = undefined;
    const got = try c.readAddress("DB1.DBW20", 2, &out);
    try testing.expectEqualSlices(u8, &[_]u8{ 0x12, 0x34, 0x56, 0x78 }, got);
    try sc.expectSentHex("0300001f" ++ "02f080" ++ "320100000002000e0000" ++
        "0401" ++ "120a100400020001840000a0");
}

test "a per-item error surfaces as ItemError, not as data" {
    var sc: Scripted = .{};
    var buf: [1024]u8 = undefined;
    var c = try connectedClient(&sc, &buf);
    // Captured shape: DB 77 does not exist -> return code 0x0a, no payload.
    try sc.deliverHex("03000019" ++ "02f080" ++ "320300000002000200040000" ++ "0401" ++ "0a000004");
    var out: [4]u8 = undefined;
    try testing.expectError(error.ItemError, c.readAddress("DB77.DBB0", 4, &out));
}

test "an error return code with data behind it is still an error" {
    var sc: Scripted = .{};
    var buf: [1024]u8 = undefined;
    var c = try connectedClient(&sc, &buf);
    // Hostile: return code 0x05 followed by four octets that look like a value.
    try sc.deliverHex("0300001d" ++ "02f080" ++ "320300000002000200080000" ++ "0401" ++
        "0504002012345678");
    var out: [4]u8 = undefined;
    try testing.expectError(error.ItemError, c.readAddress("DB1.DBW20", 2, &out));
}

test "a mismatched PDU reference is refused" {
    var sc: Scripted = .{};
    var buf: [1024]u8 = undefined;
    var c = try connectedClient(&sc, &buf);
    try sc.deliverHex("0300001d" ++ "02f080" ++ "320300009999000200080000" ++ "0401" ++
        "ff04002012345678");
    var out: [4]u8 = undefined;
    try testing.expectError(error.PduReferenceMismatch, c.readAddress("DB1.DBW20", 2, &out));
}

test "F7(c): a PDU reference that differs only in the LOW octet is still refused" {
    // The audit's mutation weakened the comparison to the upper octet only
    // (`>> 8`). The existing "mismatched PDU reference" test above uses
    // `0x9999` against the expected `0x0002` -- the octets differ in BOTH
    // positions, so that mutant still caught it. Expected is 2 (0x0002);
    // reply says 3 (0x0003) -- same upper octet (0x00), different lower one.
    var sc: Scripted = .{};
    var buf: [1024]u8 = undefined;
    var c = try connectedClient(&sc, &buf);
    try sc.deliverHex("0300001d" ++ "02f080" ++ "320300000003000200080000" ++ "0401" ++
        "ff04002012345678");
    var out: [4]u8 = undefined;
    try testing.expectError(error.PduReferenceMismatch, c.readAddress("DB1.DBW20", 2, &out));
}

test "a PLC-level error class is surfaced" {
    var sc: Scripted = .{};
    var buf: [1024]u8 = undefined;
    var c = try connectedClient(&sc, &buf);
    // Ack-Data, no parameters, error class 0x85 (error on supplies).
    try sc.deliverHex("03000013" ++ "02f080" ++ "320300000002000000008500");
    var out: [4]u8 = undefined;
    try testing.expectError(error.PlcError, c.readAddress("DB1.DBW20", 2, &out));
}

test "writing DB1.DBB20 reproduces the captured request" {
    var sc: Scripted = .{};
    var buf: [1024]u8 = undefined;
    var c = try connectedClient(&sc, &buf);
    try sc.deliverHex("03000016" ++ "02f080" ++ "320300000002000200010000" ++ "0501" ++ "ff");
    try c.writeAddress("DB1.DBB20", 4, &[_]u8{ 0x12, 0x34, 0x56, 0x78 });
    try sc.expectSentHex("03000027" ++ "02f080" ++ "320100000002000e0008" ++
        "0501" ++ "120a100200040001840000a0" ++ "0004002012345678");
}

test "writing a single bit uses a bit-counted length of 1" {
    var sc: Scripted = .{};
    var buf: [1024]u8 = undefined;
    var c = try connectedClient(&sc, &buf);
    try sc.deliverHex("03000016" ++ "02f080" ++ "320300000002000200010000" ++ "0501" ++ "ff");
    try c.writeBit(.flags, 0, 10, 2, true);
    // Captured: M10.2 -> address 0x52, data block 00 03 0001 01.
    try sc.expectSentHex("03000024" ++ "02f080" ++ "320100000002000e0005" ++
        "0501" ++ "120a10010001000083000052" ++ "0003000101");
}

test "a write whose reply reports a failed item is an error" {
    var sc: Scripted = .{};
    var buf: [1024]u8 = undefined;
    var c = try connectedClient(&sc, &buf);
    try sc.deliverHex("03000016" ++ "02f080" ++ "320300000002000200010000" ++ "0501" ++ "0a");
    try testing.expectError(error.ItemError, c.writeAddress("DB1.DBB20", 4, &[_]u8{ 1, 2, 3, 4 }));
}

test "a transfer larger than the negotiated PDU is split" {
    var sc: Scripted = .{};
    var buf: [1024]u8 = undefined;
    var c = try connectedClient(&sc, &buf);
    var first: [25 + 462]u8 = undefined;
    var second: [25 + 138]u8 = undefined;
    buildReadReply(&first, 2, 462);
    buildReadReply(&second, 3, 138);
    sc.lt.deliver(&first);
    sc.lt.deliver(&second);
    var out: [600]u8 = undefined;
    _ = try c.readBytes(.db, 9, 0, &out);
    // Two requests of 31 octets each; the second asks for 138 octets at bit
    // address 462 * 8 = 3696, exactly as the reference client split it.
    const sent = sc.lt.sent();
    try testing.expectEqual(@as(usize, 62), sent.len);
    try testing.expectEqual(@as(u16, 462), (@as(u16, sent[23]) << 8) | sent[24]);
    try testing.expectEqual(@as(u16, 138), (@as(u16, sent[31 + 23]) << 8) | sent[31 + 24]);
    const addr2 = (@as(u32, sent[31 + 28]) << 16) | (@as(u32, sent[31 + 29]) << 8) | sent[31 + 30];
    try testing.expectEqual(@as(u32, 462 * 8), addr2);
    try testing.expectEqual(@as(u8, 0xAB), out[599]);
}

fn buildReadReply(out: []u8, pdu_ref: u16, payload_len: usize) void {
    const total = 25 + payload_len;
    out[0] = 0x03;
    out[1] = 0x00;
    out[2] = @intCast(total >> 8);
    out[3] = @intCast(total & 0xFF);
    out[4] = 0x02;
    out[5] = 0xF0;
    out[6] = 0x80;
    out[7] = s7.protocol_id;
    out[8] = 0x03;
    out[9] = 0;
    out[10] = 0;
    out[11] = @intCast(pdu_ref >> 8);
    out[12] = @intCast(pdu_ref & 0xFF);
    out[13] = 0;
    out[14] = 2;
    out[15] = @intCast((4 + payload_len) >> 8);
    out[16] = @intCast((4 + payload_len) & 0xFF);
    out[17] = 0;
    out[18] = 0;
    out[19] = 0x04;
    out[20] = 0x01;
    out[21] = 0xFF;
    out[22] = 0x04;
    const bits = payload_len * 8;
    out[23] = @intCast(bits >> 8);
    out[24] = @intCast(bits & 0xFF);
    @memset(out[25..][0..payload_len], 0xAB);
}

test "F4: a reply bigger than the negotiated PDU is refused, not trusted (positive control at the boundary)" {
    var sc: Scripted = .{};
    var buf: [1024]u8 = undefined;
    var c = try connectedClient(&sc, &buf); // negotiates 480, maxReadBytes() == 462
    var frame: [25 + 462]u8 = undefined;
    buildReadReply(&frame, 2, 462); // header(12) + params(2) + data(4+462) == 480, exactly at the limit
    sc.lt.deliver(&frame);
    var out: [462]u8 = undefined;
    _ = try c.readAddress("DB1.DBB0", 462, &out);
}

test "F4: a reply bigger than the negotiated PDU is refused, not trusted" {
    var sc: Scripted = .{};
    var buf: [1024]u8 = undefined;
    var c = try connectedClient(&sc, &buf); // negotiates 480, maxReadBytes() == 462
    // A peer that answers a small request with an oversized reply -- one
    // octet of payload past what `pduLength()` allows -- used to be believed
    // outright (F4): only the outgoing request was checked against the
    // negotiated size, never the incoming reply.
    var frame: [25 + 463]u8 = undefined;
    buildReadReply(&frame, 2, 463); // header(12) + params(2) + data(4+463) == 481, one over
    sc.lt.deliver(&frame);
    var out: [4]u8 = undefined;
    try testing.expectError(error.ReplyExceedsNegotiatedPdu, c.readAddress("DB1.DBW20", 2, &out));
}

test "a multi-item read reports per-item outcomes without failing the call" {
    var sc: Scripted = .{};
    var buf: [1024]u8 = undefined;
    var c = try connectedClient(&sc, &buf);
    // Captured shape: item 1 fails (DB 77), item 2 succeeds with two octets.
    try sc.deliverHex("0300001f" ++ "02f080" ++ "3203000000020002000a0000" ++ "0402" ++
        "0a000004" ++ "ff040010" ++ "0001");
    const list = [_]items.Item{
        try items.Item.at(.db, 77, 0, 0, .byte, 2),
        try items.Item.at(.db, 1, 0, 0, .byte, 2),
    };
    var out: [16]u8 = undefined;
    var results: [2]ItemResult = undefined;
    const got = try c.readMulti(&list, &out, &results);
    try testing.expectEqual(items.ReturnCode.object_does_not_exist, got[0].return_code);
    try testing.expectEqual(@as(usize, 0), got[0].payload.len);
    try testing.expectEqualSlices(u8, &[_]u8{ 0x00, 0x01 }, got[1].payload);
    // And the request is the captured two-item form.
    try sc.expectSentHex("0300002b" ++ "02f080" ++ "320100000002001a0000" ++ "0402" ++
        "120a10020002004d84000000" ++ "120a10020002000184000000");
}

/// The 28-octet record a real S7-300 CPU returned for SZL 0x0011, index 0
/// (order number "6ES7 315-2EH14-0AB0 ", hardware/firmware version fields).
const szl_0011_record = "0001" ++ "36455337203331352d32454831342d3041423020" ++
    "00c0" ++ "0004" ++ "0001";

test "read SZL round trip against the captured module-identification record" {
    var sc: Scripted = .{};
    var buf: [1024]u8 = undefined;
    var c = try connectedClient(&sc, &buf);
    try sc.deliverHex("03000045" ++ "02f080" ++ "320700000002000c0028" ++
        "000112081284010000000000" ++
        "ff090024" ++ "0011" ++ "0000" ++ "001c" ++ "0001" ++ szl_0011_record);
    const r = try c.readSzl(0x0011, 0);
    try testing.expectEqual(@as(u16, 0x0011), r.response.header.id);
    try testing.expectEqual(@as(u16, 1), r.response.header.record_count);
    try testing.expect(!r.partial);
    try testing.expectEqual(@as(usize, 28), r.response.record(0).?.len);
    try testing.expectEqualSlices(u8, "6ES7 315-2EH14-0AB0 ", r.response.record(0).?[2..22]);
    try sc.expectSentHex("03000021" ++ "02f080" ++ "32070000000200080008" ++
        "0001120411440100" ++ "ff09000400110000");
}

test "a fragmented SZL response is reported as partial" {
    var sc: Scripted = .{};
    var buf: [1024]u8 = undefined;
    var c = try connectedClient(&sc, &buf);
    // Same reply, but `last data unit` = 0x01 (more follows).
    try sc.deliverHex("03000045" ++ "02f080" ++ "320700000002000c0028" ++
        "000112081284010000" ++ "01" ++ "0000" ++
        "ff090024" ++ "0011" ++ "0000" ++ "001c" ++ "0001" ++ szl_0011_record);
    const r = try c.readSzl(0x0011, 0);
    try testing.expect(r.partial);
}

test "calls before connect are refused" {
    var sc: Scripted = .{};
    var buf: [1024]u8 = undefined;
    var c = try Client.init(sc.lt.transport(), &buf, .{});
    var out: [4]u8 = undefined;
    try testing.expectError(error.NotConnected, c.readAddress("DB1.DBW0", 2, &out));
    try testing.expectError(error.NotConnected, c.writeAddress("DB1.DBW0", 2, &out));
    try testing.expectError(error.NotConnected, c.plcStop());
    try testing.expectError(error.NotConnected, c.readSzl(0x0011, 0));
}

test "init refuses a buffer that cannot hold two PDUs" {
    var sc: Scripted = .{};
    var small: [512]u8 = undefined;
    try testing.expectError(error.BufferTooSmall, Client.init(sc.lt.transport(), &small, .{}));
    try testing.expectEqual(@as(usize, 974), Client.bufferSize(480));
}

test "a COTP disconnect instead of a CC is a refused connection" {
    var sc: Scripted = .{};
    var buf: [1024]u8 = undefined;
    try sc.deliverHex("0300000b" ++ "06800000000100");
    var c = try Client.init(sc.lt.transport(), &buf, .{});
    try testing.expectError(error.ConnectionRefused, c.connect());
}

test "F11: a CC whose dst_ref does not echo this connection's src_ref is refused" {
    // `cc_frame` (`dst_ref = 0x0001`) is the positive control every other
    // test in this file already relies on: it round-trips through `connect`
    // successfully against `Config.src_ref`'s default of 1. Mutate only the
    // `dst_ref` field to 0x0002, otherwise byte-identical.
    const mismatched_cc = "0300001611d00002000100c0010ac1020100c2020101";
    var sc: Scripted = .{};
    var buf: [1024]u8 = undefined;
    try sc.deliverHex(mismatched_cc);
    var c = try Client.init(sc.lt.transport(), &buf, .{});
    try testing.expectError(error.CotpReferenceMismatch, c.connect());
}

test "the PLC control services emit the captured parameter blocks" {
    var sc: Scripted = .{};
    var buf: [1024]u8 = undefined;
    var c = try connectedClient(&sc, &buf);

    try sc.deliverHex("03000014" ++ "02f080" ++ "320300000002000100000000" ++ "29");
    try c.plcStop();
    try sc.expectSentHex("03000021" ++ "02f080" ++ "32010000000200100000" ++
        "29" ++ "0000000000" ++ "09" ++ "505f50524f4752414d");

    try sc.deliverHex("03000014" ++ "02f080" ++ "320300000003000100000000" ++ "28");
    try c.plcHotStart();
    try sc.expectSentHex("03000025" ++ "02f080" ++ "32010000000300140000" ++
        "28" ++ "000000000000" ++ "fd" ++ "0000" ++ "09" ++ "505f50524f4752414d");

    try sc.deliverHex("03000014" ++ "02f080" ++ "320300000004000100000000" ++ "28");
    try c.plcColdStart();
    try sc.expectSentHex("03000027" ++ "02f080" ++ "32010000000400160000" ++
        "28" ++ "000000000000" ++ "fd" ++ "0002" ++ "4320" ++ "09" ++ "505f50524f4752414d");
}

test "the CPU status comes out of SZL 0x0424" {
    var sc: Scripted = .{};
    var buf: [1024]u8 = undefined;
    var c = try connectedClient(&sc, &buf);
    // The exact 0x0424 reply a real CPU sent while running.
    const record = "5144ff0800000000000000002607230650400004";
    try sc.deliverHex("0300003d" ++ "02f080" ++ "320700000002000c0020" ++
        "000112081284010000000000" ++ "ff09001c" ++ "0424" ++ "0000" ++ "0014" ++ "0001" ++
        record);
    try testing.expectEqual(userdata.CpuStatus.run, try c.cpuStatus());
}

// ── reply-shape and limit checks (mutation audit) ───────────────────────────

/// Queues one reply PDU for the request the client will send next.
fn deliverPdu(sc: *Scripted, c: *const Client, ahead: u16, rosctr: s7.Rosctr, params: []const u8, data: []const u8) !void {
    var pdu: [1100]u8 = undefined;
    var fr: [1120]u8 = undefined;
    const enc = try s7.encode(.{ .rosctr = rosctr, .pdu_reference = c.pdu_ref +% 1 +% ahead }, params, data, &pdu);
    const h = try tpkt.header(3 + enc.len);
    @memcpy(fr[0..4], &h);
    @memcpy(fr[4..7], &cotp.dataHeader(0, true));
    @memcpy(fr[7..][0..enc.len], enc);
    sc.lt.deliver(fr[0 .. 7 + enc.len]);
}

/// A peer that answers every request with a PDU built from the request's index.
const Endless = struct {
    build: *const fn (index: usize, out: []u8) []const u8,
    writes: usize = 0,
    frame: [1200]u8 = undefined,
    flen: usize = 0,
    fpos: usize = 0,

    fn transportOf(self: *Endless) transport.Transport {
        return .{ .ctx = self, .vtable = &.{ .read = readFn, .write = writeFn } };
    }

    fn readFn(ctx: *anyopaque, buf: []u8) transport.TransportError!usize {
        const self: *Endless = @ptrCast(@alignCast(ctx));
        const n = @min(self.flen - self.fpos, buf.len);
        @memcpy(buf[0..n], self.frame[self.fpos..][0..n]);
        self.fpos += n;
        return n;
    }

    fn writeFn(ctx: *anyopaque, bytes: []const u8) transport.TransportError!void {
        const self: *Endless = @ptrCast(@alignCast(ctx));
        var body: [1000]u8 = undefined;
        const pdu = self.build(self.writes, &body);
        self.writes += 1;
        const h = tpkt.header(3 + pdu.len) catch unreachable;
        @memcpy(self.frame[0..4], &h);
        @memcpy(self.frame[4..7], &cotp.dataHeader(0, true));
        @memcpy(self.frame[7..][0..pdu.len], pdu);
        self.frame[7 + 4] = bytes[7 + 4]; // the request's PDU reference
        self.frame[7 + 5] = bytes[7 + 5];
        self.flen = 7 + pdu.len;
        self.fpos = 0;
    }
};

fn pduOf(rosctr: s7.Rosctr, params: []const u8, data: []const u8, out: []u8) []const u8 {
    return s7.encode(.{ .rosctr = rosctr, .pdu_reference = 0 }, params, data, out) catch unreachable;
}

fn endlessClient(e: *Endless, buf: []u8) !Client {
    var c = try Client.init(e.transportOf(), buf, .{});
    c.connected = true;
    c.negotiated_pdu_length = 480;
    return c;
}

test "Read Var replies are accepted only in their exact shape" {
    const item = try items.Item.at(.db, 1, 0, 0, .byte, 2);
    const Case = struct { rosctr: s7.Rosctr, params: []const u8, data: []const u8, err: ?anyerror };
    const cases = [_]Case{
        .{ .rosctr = .ack_data, .params = &.{ 0x04, 0x01 }, .data = &.{ 0xFF, 0x04, 0x00, 0x10, 0xAA, 0xBB }, .err = null },
        .{ .rosctr = .ack, .params = &.{ 0x04, 0x01 }, .data = &.{ 0xFF, 0x04, 0x00, 0x10, 0xAA, 0xBB }, .err = error.UnexpectedReply },
        .{ .rosctr = .ack_data, .params = &.{ 0x05, 0x01 }, .data = &.{ 0xFF, 0x04, 0x00, 0x10, 0xAA, 0xBB }, .err = error.UnexpectedReply },
        .{ .rosctr = .ack_data, .params = &.{ 0x04, 0x02 }, .data = &.{ 0xFF, 0x04, 0x00, 0x10, 0xAA, 0xBB }, .err = error.ItemCountMismatch },
        .{ .rosctr = .ack_data, .params = &.{ 0x04, 0x01 }, .data = &.{ 0x0A, 0x00, 0x00, 0x00 }, .err = error.ItemError },
        .{ .rosctr = .ack_data, .params = &.{ 0x04, 0x01 }, .data = &.{ 0xFF, 0x04, 0x00, 0x08, 0xAA }, .err = error.ShortReply },
    };
    for (cases) |cs| {
        var sc: Scripted = .{};
        var buf: [1024]u8 = undefined;
        var c = try connectedClient(&sc, &buf);
        try deliverPdu(&sc, &c, 0, cs.rosctr, cs.params, cs.data);
        var out: [2]u8 = undefined;
        if (cs.err) |e| {
            try testing.expectError(e, c.readItem(item, &out));
        } else {
            try testing.expectEqualSlices(u8, &[_]u8{ 0xAA, 0xBB }, try c.readItem(item, &out));
        }
    }
    // Preconditions: connected, room for the payload, a payload the PDU can carry.
    var sc: Scripted = .{};
    var buf: [1024]u8 = undefined;
    var c = try connectedClient(&sc, &buf);
    var out: [600]u8 = undefined;
    try testing.expectError(error.BufferTooSmall, c.readItem(item, out[0..1]));
    const big = try items.Item.at(.db, 1, 0, 0, .byte, 463);
    try testing.expectError(error.PduTooSmall, c.readItem(big, &out));
    c.negotiated_pdu_length = 18;
    try testing.expectError(error.PduTooSmall, c.readBytes(.db, 1, 0, out[0..4]));
    try testing.expectError(error.PduTooSmall, c.writeBytes(.db, 1, 0, out[0..4]));
    c.connected = false;
    try testing.expectError(error.NotConnected, c.readItem(item, &out));
    try testing.expectError(error.NotConnected, c.readBytes(.db, 1, 0, out[0..4]));
    try testing.expectError(error.NotConnected, c.writeBytes(.db, 1, 0, out[0..4]));
    try testing.expectError(error.NotConnected, c.writeItem(item, out[0..2]));
    var res: [2]ItemResult = undefined;
    try testing.expectError(error.NotConnected, c.readMulti(&[_]items.Item{item}, &out, &res));
    try testing.expectError(error.NotConnected, c.writeMulti(&[_]items.Item{item}, &[_][]const u8{out[0..2]}, &out));
}

test "multi-item calls: item-count limits and reply checks" {
    const item = try items.Item.at(.db, 1, 0, 0, .byte, 2);
    const list: [65]items.Item = @splat(item);
    const pay: [65][]const u8 = @splat("ab");
    var sc: Scripted = .{};
    var buf: [1024]u8 = undefined;
    var c = try connectedClient(&sc, &buf);
    var out: [256]u8 = undefined;
    var res: [65]ItemResult = undefined;
    // Zero items, or fewer result slots than items.
    try testing.expectError(error.ItemCountMismatch, c.readMulti(list[0..0], &out, &res));
    try testing.expectError(error.ItemCountMismatch, c.readMulti(list[0..2], &out, res[0..1]));
    try testing.expectError(error.ItemCountMismatch, c.writeMulti(list[0..0], pay[0..0], &out));
    try testing.expectError(error.ItemCountMismatch, c.writeMulti(list[0..2], pay[0..1], &out));
    // 65 items is over the library limit, 64 over what a 480-octet PDU can ask for (39).
    try testing.expectError(error.TooManyItems, c.readMulti(&list, &out, &res));
    try testing.expectError(error.PduTooSmall, c.readMulti(list[0..64], &out, &res));
    try testing.expectError(error.PduTooSmall, c.readMulti(list[0..40], &out, &res));
    try testing.expectError(error.TooManyItems, c.writeMulti(&list, &pay, &out));
    try testing.expectError(error.PduTooSmall, c.writeMulti(list[0..64], pay[0..64], &out));
    try testing.expectError(error.PduTooSmall, c.writeMulti(list[0..40], pay[0..40], &out));
    // 39 items (the largest request a 480-octet PDU holds) pass the read checks: the call goes on and fails only for lack of a reply.
    if (c.readMulti(list[0..39], &out, &res)) |_| unreachable else |e| try testing.expect(e != error.PduTooSmall and e != error.TooManyItems);
    // A payload of exactly maxWriteBytes() is sent, one more is refused.
    var big: [460]u8 = @splat(0);
    if (c.writeItem(item, big[0..452])) |_| unreachable else |e| try testing.expect(e != error.PduTooSmall);
    try testing.expectError(error.PduTooSmall, c.writeItem(item, big[0..453]));
    // Reply checks of readMulti: wrong ROSCTR, function, count; the out buffer is checked exactly.
    const two = [_]items.Item{ item, item };
    const rd_data = [_]u8{ 0xFF, 0x04, 0x00, 0x10, 0xAA, 0xBB, 0xFF, 0x04, 0x00, 0x10, 0xCC, 0xDD };
    const Case = struct { rosctr: s7.Rosctr, params: []const u8, out_len: usize, err: ?anyerror };
    const cases = [_]Case{
        .{ .rosctr = .ack_data, .params = &.{ 0x04, 0x02 }, .out_len = 4, .err = null },
        .{ .rosctr = .ack_data, .params = &.{ 0x04, 0x02 }, .out_len = 3, .err = error.BufferTooSmall },
        .{ .rosctr = .ack, .params = &.{ 0x04, 0x02 }, .out_len = 4, .err = error.UnexpectedReply },
        .{ .rosctr = .ack_data, .params = &.{ 0x05, 0x02 }, .out_len = 4, .err = error.UnexpectedReply },
        .{ .rosctr = .ack_data, .params = &.{ 0x04, 0x01 }, .out_len = 4, .err = error.ItemCountMismatch },
    };
    for (cases) |cs| {
        var sc2: Scripted = .{};
        var buf2: [1024]u8 = undefined;
        var c2 = try connectedClient(&sc2, &buf2);
        try deliverPdu(&sc2, &c2, 0, cs.rosctr, cs.params, &rd_data);
        if (cs.err) |e| {
            try testing.expectError(e, c2.readMulti(&two, out[0..cs.out_len], &res));
        } else {
            const got = try c2.readMulti(&two, out[0..cs.out_len], &res);
            try testing.expectEqualSlices(u8, &[_]u8{ 0xCC, 0xDD }, got[1].payload);
        }
    }
}

test "Write Var replies: one bare return code per item, nothing else is an acknowledgement" {
    const item = try items.Item.at(.db, 1, 0, 0, .byte, 2);
    const two = [_]items.Item{ item, item };
    const Case = struct { rosctr: s7.Rosctr, params: []const u8, data: []const u8, err: ?anyerror };
    const cases = [_]Case{
        .{ .rosctr = .ack_data, .params = &.{ 0x05, 0x02 }, .data = &.{ 0xFF, 0xFF }, .err = null },
        .{ .rosctr = .ack, .params = &.{ 0x05, 0x02 }, .data = &.{ 0xFF, 0xFF }, .err = error.UnexpectedReply },
        .{ .rosctr = .ack_data, .params = &.{ 0x04, 0x02 }, .data = &.{ 0xFF, 0xFF }, .err = error.UnexpectedReply },
        .{ .rosctr = .ack_data, .params = &.{ 0x05, 0x01 }, .data = &.{ 0xFF, 0xFF }, .err = error.ItemCountMismatch },
        .{ .rosctr = .ack_data, .params = &.{ 0x05, 0x02 }, .data = &.{0xFF}, .err = error.ShortReply },
        .{ .rosctr = .ack_data, .params = &.{ 0x05, 0x02 }, .data = &.{ 0xFF, 0x05 }, .err = error.ItemError },
    };
    for (cases) |cs| {
        var sc: Scripted = .{};
        var buf: [1024]u8 = undefined;
        var c = try connectedClient(&sc, &buf);
        try deliverPdu(&sc, &c, 0, cs.rosctr, cs.params, cs.data);
        var scratch: [64]u8 = undefined;
        const pay = [_][]const u8{ "ab", "cd" };
        if (cs.err) |e| {
            try testing.expectError(e, c.writeMulti(&two, &pay, &scratch));
        } else {
            try c.writeMulti(&two, &pay, &scratch);
        }
    }
}

fn udParam(group: userdata.FunctionGroup, sub: u8, mt: userdata.MessageType, err: u16, more: bool, out: []u8) []const u8 {
    const p: userdata.Param = .{
        .message_type = mt,
        .function_group = group,
        .subfunction = sub,
        .last_data_unit = if (more) .more_follows else .no_more,
        .error_code = err,
    };
    return p.encodeResponse(out) catch unreachable;
}

fn udData(rc: items.ReturnCode, payload: []const u8, out: []u8) []const u8 {
    return userdata.DataBlock.encode(rc, .octet_string, payload, out) catch unreachable;
}

test "Userdata replies: every field of the answer is checked against the question" {
    var counts_buf: [28]u8 = undefined;
    const counts = try (userdata.BlockCounts{ .ob = 1 }).encode(&counts_buf);
    const Case = struct {
        rosctr: s7.Rosctr = .userdata,
        group: userdata.FunctionGroup = .block_functions,
        sub: u8 = 1,
        mt: userdata.MessageType = .response,
        err: u16 = 0,
        short_params: bool = false,
        rc: items.ReturnCode = .success,
        want: ?anyerror,
    };
    const cases = [_]Case{
        .{ .want = null },
        .{ .rosctr = .ack_data, .want = error.UnexpectedReply },
        .{ .short_params = true, .want = error.UnexpectedReply },
        .{ .mt = .request, .want = error.UnexpectedReply },
        .{ .group = .cpu_functions, .want = error.UnexpectedReply },
        .{ .sub = 2, .want = error.UnexpectedReply },
        .{ .err = 0xD602, .want = error.PlcError },
        .{ .rc = .object_does_not_exist, .want = error.ItemError },
    };
    for (cases) |cs| {
        var sc: Scripted = .{};
        var buf: [1024]u8 = undefined;
        var c = try connectedClient(&sc, &buf);
        var pb: [16]u8 = undefined;
        var db: [64]u8 = undefined;
        const params = if (cs.short_params)
            (userdata.Param{ .message_type = cs.mt, .function_group = cs.group, .subfunction = cs.sub }).encodeRequest(&pb) catch unreachable
        else
            udParam(cs.group, cs.sub, cs.mt, cs.err, false, &pb);
        try deliverPdu(&sc, &c, 0, cs.rosctr, params, udData(cs.rc, counts, &db));
        if (cs.want) |e| {
            try testing.expectError(e, c.listBlocks());
        } else {
            try testing.expectEqual(@as(u16, 1), (try c.listBlocks()).ob);
        }
    }
}

test "readSzl: reply checks and the partial first fragment" {
    const sub = @backingInt(userdata.CpuSubfunction.read_szl);
    const rec = [_]u8{ 0x00, 0x11, 0x00, 0x00, 0x00, 0x02, 0x00, 0x03, 1, 2, 3, 4, 5 };
    const Case = struct { rosctr: s7.Rosctr = .userdata, mt: userdata.MessageType = .response, rc: items.ReturnCode = .success, more: bool = false, payload: []const u8 = &rec, want: ?anyerror, records: usize = 0 };
    const cases = [_]Case{
        .{ .rosctr = .ack_data, .want = error.UnexpectedReply },
        .{ .mt = .request, .want = error.UnexpectedReply },
        .{ .rc = .object_does_not_exist, .want = error.ItemError },
        // Declared three records of two octets, five octets arrived: a partial first fragment keeps whole records only.
        .{ .more = true, .want = null, .records = 4 },
        // Record length 0: no whole record can be counted.
        .{ .more = true, .payload = &[_]u8{ 0x00, 0x11, 0x00, 0x00, 0x00, 0x00, 0x00, 0x03, 1, 2 }, .want = null, .records = 0 },
    };
    for (cases) |cs| {
        var sc: Scripted = .{};
        var buf: [1024]u8 = undefined;
        var c = try connectedClient(&sc, &buf);
        var pb: [16]u8 = undefined;
        var db: [64]u8 = undefined;
        try deliverPdu(&sc, &c, 0, cs.rosctr, udParam(.cpu_functions, sub, cs.mt, 0, cs.more, &pb), udData(cs.rc, cs.payload, &db));
        if (cs.want) |e| {
            try testing.expectError(e, c.readSzl(0x0011, 0));
        } else {
            const got = try c.readSzl(0x0011, 0);
            try testing.expect(got.partial);
            try testing.expectEqual(cs.records, got.response.records.len);
        }
    }
}

test "readSzlAll: fixes the record count from what arrived, checks the buffer exactly" {
    const sub = @backingInt(userdata.CpuSubfunction.read_szl);
    // First fragment: header announces one record of two octets and carries it;
    // a second fragment brings two more records. Four octets in all = two records.
    const first = [_]u8{ 0x00, 0x11, 0x00, 0x00, 0x00, 0x02, 0x00, 0x01, 1, 2 };
    const second = [_]u8{ 3, 4, 5, 6 };
    var sc: Scripted = .{};
    var buf: [1024]u8 = undefined;
    var c = try connectedClient(&sc, &buf);
    var pb: [16]u8 = undefined;
    var db: [64]u8 = undefined;
    try deliverPdu(&sc, &c, 0, .userdata, udParam(.cpu_functions, sub, .response, 0, true, &pb), udData(.success, &first, &db));
    var pb2: [16]u8 = undefined;
    var db2: [64]u8 = undefined;
    try deliverPdu(&sc, &c, 1, .userdata, udParam(.cpu_functions, sub, .response, 0, false, &pb2), udData(.success, &second, &db2));
    var out: [14]u8 = undefined; // exactly 10 + 4
    const got = try c.readSzlAll(0x0011, 0, &out);
    try testing.expectEqual(@as(u16, 3), got.header.record_count);
    try testing.expectEqual(@as(usize, 6), got.records.len);
    // One octet too small for the second fragment.
    var sc2: Scripted = .{};
    var c2 = try connectedClient(&sc2, &buf);
    try deliverPdu(&sc2, &c2, 0, .userdata, udParam(.cpu_functions, sub, .response, 0, true, &pb), udData(.success, &first, &db));
    try deliverPdu(&sc2, &c2, 1, .userdata, udParam(.cpu_functions, sub, .response, 0, false, &pb2), udData(.success, &second, &db2));
    try testing.expectError(error.BufferTooSmall, c2.readSzlAll(0x0011, 0, out[0..13]));
    // A single fragment that exactly fills the buffer is fine, one octet less is not.
    var sc3: Scripted = .{};
    var c3 = try connectedClient(&sc3, &buf);
    try deliverPdu(&sc3, &c3, 0, .userdata, udParam(.cpu_functions, sub, .response, 0, false, &pb), udData(.success, &first, &db));
    try testing.expectEqual(@as(u16, 1), (try c3.readSzlAll(0x0011, 0, out[0..10])).header.record_count);
    var sc4: Scripted = .{};
    var c4 = try connectedClient(&sc4, &buf);
    try deliverPdu(&sc4, &c4, 0, .userdata, udParam(.cpu_functions, sub, .response, 0, false, &pb), udData(.success, &first, &db));
    try testing.expectError(error.BufferTooSmall, c4.readSzlAll(0x0011, 0, out[0..9]));
}

test "listBlocksOfType: a payload that is not whole entries is refused, the buffer is exact" {
    const sub = @backingInt(userdata.BlockSubfunction.list_of_type);
    var pl: [8]u8 = undefined;
    var e0: [4]u8 = undefined;
    _ = try (userdata.BlockEntry{ .number = 1 }).encode(&e0);
    @memcpy(pl[0..4], &e0);
    @memcpy(pl[4..8], &e0);
    var sc: Scripted = .{};
    var buf: [1024]u8 = undefined;
    var c = try connectedClient(&sc, &buf);
    var pb: [16]u8 = undefined;
    var db: [64]u8 = undefined;
    try deliverPdu(&sc, &c, 0, .userdata, udParam(.block_functions, sub, .response, 0, false, &pb), udData(.success, pl[0..6], &db));
    var out: [2]userdata.BlockEntry = undefined;
    try testing.expectError(error.BadBlockList, c.listBlocksOfType(.db, &out));
    var sc2: Scripted = .{};
    var c2 = try connectedClient(&sc2, &buf);
    try deliverPdu(&sc2, &c2, 0, .userdata, udParam(.block_functions, sub, .response, 0, false, &pb), udData(.success, &pl, &db));
    try testing.expectEqual(@as(usize, 2), (try c2.listBlocksOfType(.db, &out)).len);
}

fn endlessSzl(index: usize, out: []u8) []const u8 {
    _ = index;
    var pb: [16]u8 = undefined;
    var db: [16]u8 = undefined;
    const sub = @backingInt(userdata.CpuSubfunction.read_szl);
    const payload = [_]u8{ 0x00, 0x11, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00 };
    return pduOf(.userdata, udParam(.cpu_functions, sub, .response, 0, true, &pb), udData(.success, &payload, &db), out);
}

fn endlessList(index: usize, out: []u8) []const u8 {
    _ = index;
    var pb: [16]u8 = undefined;
    var db: [16]u8 = undefined;
    const sub = @backingInt(userdata.BlockSubfunction.list_of_type);
    return pduOf(.userdata, udParam(.block_functions, sub, .response, 0, true, &pb), udData(.success, &[_]u8{ 0, 1, 0, 0 }, &db), out);
}

fn endlessUpload(index: usize, out: []u8) []const u8 {
    if (index == 0) return pduOf(.ack_data, &[_]u8{ 0x1D, 0, 1, 0, 0, 0, 0, 1, 1, '5' }, &.{}, out);
    // Every chunk empty and "more follows": the PLC never ends the upload.
    if (index <= 4097) return pduOf(.ack_data, &[_]u8{ 0x1E, 1 }, &bt.chunkHeader(0), out);
    return pduOf(.ack_data, &[_]u8{0x1F}, &.{}, out);
}

test "a peer that never says 'last fragment' is cut off after exactly max_fragments follow-ups" {
    var buf: [2048]u8 = undefined;
    const big = try testing.allocator.alloc(u8, 40_000);
    defer testing.allocator.free(big);
    // readSzlAll: the first request plus max_fragments follow-ups.
    var e1: Endless = .{ .build = endlessSzl };
    var c1 = try endlessClient(&e1, &buf);
    try testing.expectError(error.TooManyFragments, c1.readSzlAll(0x0011, 0, big));
    try testing.expectEqual(1 + Client.max_fragments, e1.writes);
    // listBlocksOfType: the same bound.
    var e2: Endless = .{ .build = endlessList };
    var c2 = try endlessClient(&e2, &buf);
    const entries = try testing.allocator.alloc(userdata.BlockEntry, 5000);
    defer testing.allocator.free(entries);
    try testing.expectError(error.TooManyFragments, c2.listBlocksOfType(.db, entries));
    try testing.expectEqual(1 + Client.max_fragments, e2.writes);
    // uploadBlock: empty chunks that promise more are counted.
    var e3: Endless = .{ .build = endlessUpload };
    var c3 = try endlessClient(&e3, &buf);
    var out: [8]u8 = undefined;
    try testing.expectError(error.TooManyFragments, c3.uploadBlock(.db, 1, &out));
    try testing.expectEqual(@as(usize, 1 + 4097 + 1), e3.writes); // start, 4097 uploads, the clean-up end-upload
}

test "uploadBlock and downloadBlock check their arguments and the PLC's answers" {
    var sc: Scripted = .{};
    var buf: [1024]u8 = undefined;
    var c = try connectedClient(&sc, &buf);
    var out: [16]u8 = undefined;
    // Not connected, image longer than the six-digit field allows, PDU too small to carry a chunk.
    c.connected = false;
    try testing.expectError(error.NotConnected, c.uploadBlock(.db, 1, &out));
    try testing.expectError(error.NotConnected, c.downloadBlock(.db, 1, &out, .{ .allow_program_replacement = true, .mc7_length = 1 }));
    c.connected = true;
    const huge = try testing.allocator.alloc(u8, bt.max_download_len + 1);
    defer testing.allocator.free(huge);
    const opts: Client.DownloadOptions = .{ .allow_program_replacement = true, .mc7_length = 1 };
    try testing.expectError(error.BlockTooLong, c.downloadBlock(.db, 1, huge, opts));
    // The largest image is accepted by the length check (and fails later, for lack of a reply).
    if (c.downloadBlock(.db, 1, huge[0..bt.max_download_len], opts)) |_| unreachable else |e| try testing.expect(e != error.BlockTooLong);
    // A negotiated PDU smaller than a chunk's framing is refused before anything is sent.
    c.negotiated_pdu_length = 10;
    try testing.expectError(error.PduTooSmall, c.downloadBlock(.db, 1, &out, opts));
    // Upload: an answer that is not an Ack-Data, a block longer than the caller's buffer.
    var sc2: Scripted = .{};
    var c2 = try connectedClient(&sc2, &buf);
    try deliverPdu(&sc2, &c2, 0, .ack, &[_]u8{ 0x1D, 0, 1, 0, 0, 0, 0, 1, 1, '5' }, &.{});
    try testing.expectError(error.UnexpectedReply, c2.uploadBlock(.db, 1, &out));
    var sc3: Scripted = .{};
    var c3 = try connectedClient(&sc3, &buf);
    try deliverPdu(&sc3, &c3, 0, .ack_data, &[_]u8{ 0x1D, 0, 1, 0, 0, 0, 0, 1, 2, '1', '7' }, &.{});
    // 17 octets announced, 16 offered: refused before any chunk is pulled.
    try testing.expectError(error.BufferTooSmall, c3.uploadBlock(.db, 1, &out));
}

test "control services are acknowledged only by an Ack-Data that echoes the function" {
    const Case = struct { rosctr: s7.Rosctr, params: []const u8, err: ?anyerror };
    const cases = [_]Case{
        .{ .rosctr = .ack_data, .params = &.{0x29}, .err = null },
        .{ .rosctr = .ack, .params = &.{0x29}, .err = error.UnexpectedReply },
        .{ .rosctr = .ack_data, .params = &.{}, .err = error.UnexpectedReply },
        .{ .rosctr = .ack_data, .params = &.{0x28}, .err = error.UnexpectedReply },
    };
    for (cases) |cs| {
        var sc: Scripted = .{};
        var buf: [1024]u8 = undefined;
        var c = try connectedClient(&sc, &buf);
        try deliverPdu(&sc, &c, 0, cs.rosctr, cs.params, &.{});
        if (cs.err) |e| {
            try testing.expectError(e, c.plcStop());
        } else {
            try c.plcStop();
        }
    }
}

// ── second batch (mutation audit) ───────────────────────────────────────────

test "init needs exactly two frames of buffer; a setup answer must be an Ack-Data" {
    var sc: Scripted = .{};
    var buf: [1024]u8 = undefined;
    const need = Client.bufferSize(480);
    _ = try Client.init(sc.lt.transport(), buf[0..need], .{});
    try testing.expectError(error.BufferTooSmall, Client.init(sc.lt.transport(), buf[0 .. need - 1], .{}));
    var c = try Client.init(sc.lt.transport(), &buf, .{});
    try sc.deliverHex(cc_frame);
    var sp: [8]u8 = undefined;
    const setup_params = try (s7.Setup{ .pdu_length = 480 }).encode(&sp);
    try deliverPdu(&sc, &c, 0, .ack, setup_params, &.{});
    try testing.expectError(error.UnexpectedReply, c.connect());
}

test "sendPdu: the negotiated size and the transmit buffer are enforced, reserved octets are zero" {
    var sc: Scripted = .{};
    var buf: [1024]u8 = undefined;
    var c = try connectedClient(&sc, &buf);
    var big: [1000]u8 = @splat(7);
    c.negotiated_pdu_length = 0;
    try testing.expectError(error.BufferTooSmall, c.sendPdu(.job, 1, &.{}, &[_][]const u8{big[0..1000]}));
    c.negotiated_pdu_length = 100;
    try testing.expectError(error.PduTooSmall, c.sendPdu(.job, 1, &.{}, &[_][]const u8{big[0..91]}));
    try c.sendPdu(.job, 1, &.{}, &[_][]const u8{big[0..90]});
    // Whatever the buffer held before, the redundancy-id octets go out as zero.
    sc.lt.clearSent();
    @memset(c.tx, 0xAA);
    try c.sendPdu(.job, 5, &[_]u8{ 0x04, 0x00 }, &.{});
    const sent = sc.lt.sent();
    try testing.expectEqual(@as(u8, 0), sent[7 + 2]);
    try testing.expectEqual(@as(u8, 0), sent[7 + 3]);
}

test "a reply frame exactly as large as the receive buffer is accepted" {
    var sc: Scripted = .{};
    var buf: [494]u8 = undefined; // two halves of 7 + 240
    var c = try Client.init(sc.lt.transport(), &buf, .{ .requested_pdu_length = 240 });
    c.connected = true;
    c.negotiated_pdu_length = 240;
    var data: [226]u8 = undefined;
    @memcpy(data[0..4], &[_]u8{ 0xFF, 0x04, 0x06, 0xF0 }); // 222 octets = 1776 bits
    @memset(data[4..], 0x42);
    try deliverPdu(&sc, &c, 0, .ack_data, &[_]u8{ 0x04, 0x01 }, &data);
    const item = try items.Item.at(.db, 1, 0, 0, .byte, 222);
    var out: [222]u8 = undefined;
    try testing.expectEqual(@as(usize, 222), (try c.readItem(item, &out)).len);
}

test "calls that need a connection say so" {
    var sc: Scripted = .{};
    var buf: [1024]u8 = undefined;
    var c = try connectedClient(&sc, &buf);
    c.connected = false;
    var out: [64]u8 = undefined;
    var entries: [2]userdata.BlockEntry = undefined;
    try testing.expectError(error.NotConnected, c.readSzlAll(0x0011, 0, &out));
    try testing.expectError(error.NotConnected, c.listBlocks());
    try testing.expectError(error.NotConnected, c.listBlocksOfType(.db, &entries));
    try testing.expectError(error.NotConnected, c.getBlockInfo(.db, 1));
    try testing.expectError(error.NotConnected, c.plcHotStart());
}

test "readSzlAll with record length 0 does not divide by it" {
    const sub = @backingInt(userdata.CpuSubfunction.read_szl);
    var sc: Scripted = .{};
    var buf: [1024]u8 = undefined;
    var c = try connectedClient(&sc, &buf);
    var pb: [16]u8 = undefined;
    var db: [32]u8 = undefined;
    try deliverPdu(&sc, &c, 0, .userdata, udParam(.cpu_functions, sub, .response, 0, false, &pb), udData(.success, &[_]u8{ 0x00, 0x11, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00 }, &db));
    var out: [16]u8 = undefined;
    try testing.expectEqual(@as(u16, 0), (try c.readSzlAll(0x0011, 0, &out)).header.record_count);
}

test "uploadBlock: a chunk must be an Ack-Data and must fit the caller's buffer" {
    const start = [_]u8{ 0x1D, 0, 1, 0, 0, 0, 0, 1, 1, '1' };
    var cb: [16]u8 = undefined;
    var out: [3]u8 = undefined;
    {
        var sc: Scripted = .{};
        var buf: [1024]u8 = undefined;
        var c = try connectedClient(&sc, &buf);
        try deliverPdu(&sc, &c, 0, .ack_data, &start, &.{});
        try deliverPdu(&sc, &c, 1, .ack, &[_]u8{ 0x1E, 0 }, &bt.chunkHeader(0));
        try testing.expectError(error.UnexpectedReply, c.uploadBlock(.db, 1, &out));
    }
    {
        var sc: Scripted = .{};
        var buf: [1024]u8 = undefined;
        var c = try connectedClient(&sc, &buf);
        try deliverPdu(&sc, &c, 0, .ack_data, &start, &.{});
        try deliverPdu(&sc, &c, 1, .ack_data, &[_]u8{ 0x1E, 0 }, try bt.encodeChunk("abcd", &cb));
        try testing.expectError(error.BufferTooSmall, c.uploadBlock(.db, 1, &out));
    }
}

test "downloadBlock: the CPU's pull must be a Job naming the block being downloaded" {
    const opts: Client.DownloadOptions = .{ .allow_program_replacement = true, .mc7_length = 4 };
    const Case = struct { rosctr: s7.Rosctr, t: userdata.BlockType, number: u16 };
    const cases = [_]Case{
        .{ .rosctr = .ack_data, .t = .db, .number = 1 },
        .{ .rosctr = .job, .t = .fb, .number = 1 },
        .{ .rosctr = .job, .t = .db, .number = 2 },
    };
    for (cases) |cs| {
        var sc: Scripted = .{};
        var buf: [1024]u8 = undefined;
        var c = try connectedClient(&sc, &buf);
        try deliverPdu(&sc, &c, 0, .ack_data, &[_]u8{bt.fn_request_download}, &.{});
        var pb: [bt.block_job_len]u8 = undefined;
        const pull = try bt.encodeBlockJob(bt.fn_download_block, 7, .{ .block_type = cs.t, .number = cs.number }, &pb);
        try deliverPdu(&sc, &c, 1, cs.rosctr, pull, &.{});
        try testing.expectError(error.UnexpectedReply, c.downloadBlock(.db, 1, "abcd", opts));
    }
}
