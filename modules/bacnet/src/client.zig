// SPDX-License-Identifier: MIT

//! A BACnet/IP **client** over the datagram seam: discover devices, read and
//! write properties, subscribe to change-of-value.
//!
//! Shape, and why:
//!
//! * **No clock, no thread, no socket.** The caller supplies `now_ms` to every
//!   entry point and performs no I/O itself beyond handing this a `Transport`.
//!   That makes the APDU timeout and the retry ladder testable with a fake
//!   clock, which matters because BACnet's default APDU timeout is 3 seconds
//!   with 3 retries — nobody wants a unit test that takes 12.
//! * **Confirmed requests are tracked in a fixed table.** Each gets an invoke
//!   id, a deadline and a retry count; `poll` expires them. The table is
//!   fixed-size (no allocator anywhere in this module), so the number of
//!   concurrent transactions is a compile-time choice, not a runtime surprise.
//! * **Invoke ids are recycled, never reused while live.** `nextInvokeId`
//!   skips ids that are still outstanding; a client that reuses a live id
//!   cannot tell which response belongs to which request, and BACnet gives it
//!   no other correlator.
//! * **A transaction is keyed on (invoke id, peer address), not on the invoke
//!   id alone.** Clause 5.4's TSM state machine is indexed by the pair, and it
//!   has to be: base BACnet/IP has no authentication whatsoever, invoke ids are
//!   8-bit and handed out sequentially, so a host that can put a datagram on
//!   the segment could otherwise cancel someone else's outstanding transaction
//!   by guessing an id — or, worse, have a forged ComplexACK delivered to the
//!   application as that transaction's answer. A response whose origin does not
//!   match the address the request went to is reported as `.unhandled` and the
//!   transaction stays outstanding, so the genuine answer (or the timeout) still
//!   happens.
//! * **A segmented response is reassembled only with a buffer**
//!   (`Config.reassembly`). Without one this client advertises
//!   `max_segments = .unspecified` and does not set the
//!   segmented-response-accepted bit, so a conforming device will never send
//!   one; if one arrives anyway, the client answers `Abort` with
//!   `segmentation_not_supported` and reports `.segmented_response` rather
//!   than mis-parsing the fragment.

const std = @import("std");
const types = @import("types.zig");
const tag = @import("tag.zig");
const bvll = @import("bvll.zig");
const npdu = @import("npdu.zig");
const apdu = @import("apdu.zig");
const service = @import("service.zig");
const events = @import("events.zig");
const transport = @import("transport.zig");

const ObjectId = tag.ObjectId;
const BipAddress = bvll.BipAddress;
const Transport = transport.Transport;

pub const Error = tag.Error || apdu.Error || service.Error || bvll.Error ||
    npdu.Error || transport.TransportError || error{
    /// Every invoke id is outstanding; retire some transactions first.
    TooManyTransactions,
    /// The peer offered a segmented message this client will not reassemble.
    SegmentationNotSupported,
    /// The request is larger than the peer's max APDU (learned from its I-Am
    /// or `learnPeer`) and cannot be segmented: the peer does not receive
    /// segmented messages, `Config.request_buffer` is null or too small, or
    /// another segmented request is still in flight.
    RequestTooLarge,
};

pub const Config = struct {
    /// Milliseconds before an unanswered confirmed request is retried.
    /// ASHRAE 135's default `APDU_Timeout` is 3000.
    apdu_timeout_ms: u32 = 3000,
    /// Retries after the first attempt. The standard's default
    /// `Number_Of_APDU_Retries` is 3.
    retries: u8 = 3,
    /// What this client advertises it can receive in one APDU.
    max_apdu: apdu.MaxApdu = .up_to_1476,
    /// Concurrent confirmed transactions. Fixed at compile time via the
    /// client's table size; this is the *soft* cap used by `nextInvokeId`.
    max_pending: u8 = 16,
    /// Room to reassemble a **segmented response** (clause 5.4), owned by the
    /// caller. With a buffer the client sets the segmented-response-accepted
    /// bit, takes the segments of one response at a time (a `SegmentACK` per
    /// window), and reports the whole as one `.complex_ack` whose `data`
    /// borrows from this buffer until the next segmented response. With
    /// `null` (the default) the client says it cannot reassemble and aborts
    /// any segmented response with `segmentation_not_supported`.
    reassembly: ?[]u8 = null,
    /// The window of segments the client asks the device to send before it
    /// acknowledges (clause 5.4.5; 1..127).
    segment_window: u8 = 4,
    /// Milliseconds to wait for the next segment before giving the response
    /// up (clause 5.4.5.2's `Tseg`, doubled in the standard's default
    /// `APDU_Segment_Timeout` of 2000 ms for a retry; here one wait).
    segment_timeout_ms: u32 = 5000,
    /// Room to **segment a request** (clause 5.4.4), owned by the caller: a
    /// request larger than a known peer's max APDU is held here while its
    /// segments go out, `segment_window` at a time, each window acknowledged
    /// by a `SegmentACK`. The same buffer is where `writeProperty`,
    /// `readPropertyMultiple` and `writePropertyMultiple` encode a request
    /// longer than their own small scratch. A window is resent after
    /// `segment_timeout_ms` of silence, `retries` times, then the request is
    /// reported as `.timeout`. One segmented request is in flight at a time.
    /// A peer is "known" once its I-Am was seen (or `learnPeer` was called);
    /// a request to an unknown peer is never segmented. `null` (the default)
    /// segments nothing, and a request too large for a known peer fails with
    /// `error.RequestTooLarge`.
    request_buffer: ?[]u8 = null,
};

/// What this client knows about one device: its max APDU and whether it
/// receives segmented messages.
pub const PeerCaps = struct {
    addr: BipAddress,
    /// The largest APDU the peer accepts, octets (50..1476).
    max_apdu: u16,
    segmentation: types.Segmentation,
};

/// A segmented request being sent (clause 5.4.4, requester side).
const SegReq = struct {
    active: bool = false,
    peer: BipAddress = .{ .ip = @splat(0) },
    invoke_id: u8 = 0,
    svc: types.ConfirmedService = .read_property,
    len: usize = 0,
    seg_size: usize = 1,
    total: u16 = 0,
    /// The next segment to send, and the first one not yet acknowledged.
    next: u16 = 0,
    base: u16 = 0,
    window: u8 = 1,
    deadline_ms: u64 = 0,
    retries_left: u8 = 0,
    /// Every segment was acknowledged: waiting for the answer.
    awaiting: bool = false,
};

const max_peers = 16;

/// One outstanding confirmed request.
pub const Pending = struct {
    invoke_id: u8,
    peer: BipAddress,
    svc: types.ConfirmedService,
    deadline_ms: u64,
    attempts_left: u8,
    /// The encoded datagram, kept so a retry is a resend rather than a
    /// re-encode (which could differ if the caller's inputs moved). Sized to
    /// `transport.max_datagram` (W2 `bacnet` F5) — a fixed 256-octet cap here
    /// used to refuse (fail-closed, but undocumented) any confirmed request
    /// whose encoded datagram exceeded it, even though `Config.max_apdu`
    /// negotiates up to 1476 octets of APDU with the peer (e.g. a
    /// `ReadPropertyMultiple` over roughly a dozen properties routinely
    /// exceeded 256 bytes while staying well inside the negotiated max-APDU).
    /// Matching `transport.max_datagram` — what `sendConfirmed` already
    /// bounds the encoded datagram to via `self.tx`/`bvll.wrap` — means the
    /// retry buffer can hold anything this client is capable of sending in
    /// the first place; `error.NoSpace` now fires only for something that
    /// could not have been transmitted at all, never for an ordinary
    /// negotiated-size request.
    datagram: [transport.max_datagram]u8 = undefined,
    datagram_len: usize = 0,
    active: bool = false,
    /// A segmented request: `SegReq` drives it, `datagram` is unused.
    segmented: bool = false,
};

/// What `poll` reports. Slice-carrying variants borrow from the client's own
/// receive buffer and are **invalidated by the next `poll`** — copy anything
/// that must outlive the call.
pub const Event = union(enum) {
    /// Nothing happened this round.
    none,
    /// A device answered a Who-Is (or announced itself on restart).
    i_am: struct { from: BipAddress, info: service.IAm },
    /// A device answered a Who-Has.
    i_have: struct { from: BipAddress, info: service.IHave },
    /// A change-of-value notification. `confirmed` notifications have been
    /// acknowledged automatically before this is reported.
    cov: struct {
        from: BipAddress,
        confirmed: bool,
        notification: service.CovNotification,
    },
    /// An event notification (clause 13.8, 13.9). A confirmed one has been
    /// acknowledged automatically before this is reported.
    event_notification: struct {
        from: BipAddress,
        confirmed: bool,
        notification: events.EventNotification,
    },
    /// A confirmed request completed with no result data.
    simple_ack: struct { from: BipAddress, invoke_id: u8, svc: types.ConfirmedService },
    /// A confirmed request completed with result data.
    complex_ack: struct {
        from: BipAddress,
        invoke_id: u8,
        svc: types.ConfirmedService,
        data: []const u8,
    },
    /// The device understood the request and refused it.
    err: struct {
        from: BipAddress,
        invoke_id: u8,
        svc: types.ConfirmedService,
        class: types.ErrorClass,
        code: types.ErrorCode,
        /// Octets after the class and code: a `WritePropertyMultiple` error
        /// carries the first failed write attempt here
        /// (`service.FirstFailedWrite.decode`).
        extra: []const u8 = &.{},
    },
    /// The device could not interpret the request.
    reject: struct { from: BipAddress, invoke_id: u8, reason: types.RejectReason },
    /// The device tore the transaction down.
    abort: struct { from: BipAddress, invoke_id: u8, reason: types.AbortReason },
    /// A confirmed request ran out of retries.
    timeout: struct { peer: BipAddress, invoke_id: u8, svc: types.ConfirmedService },
    /// A device sent a segmented response this client will not reassemble. An
    /// `Abort(segmentation_not_supported)` has already been sent back.
    segmented_response: struct { from: BipAddress, invoke_id: u8 },
    /// A network-layer message (routing). Reported, not acted on.
    network_message: struct { from: BipAddress, kind: npdu.MessageType },
    /// Something arrived that this client does not model — **or** a response
    /// PDU that no outstanding transaction claims: an unknown invoke id, or a
    /// known invoke id from an address the matching request never went to.
    /// Reported rather than dropped, so a caller can log it; the transaction,
    /// if there was one, is left outstanding.
    unhandled: struct { from: BipAddress, pdu_type: apdu.PduType },
};

/// A read-access specification for `readPropertyMultiple`.
pub const RpmSpec = struct {
    object: ObjectId,
    properties: []const service.PropertyReference,
};

/// A write-access specification for `writePropertyMultiple`.
pub const WpmSpec = struct {
    object: ObjectId,
    writes: []const service.PropertyWrite,
};

/// What `max-segments-accepted` a client with this `reassembly` buffer can
/// honestly offer: how many segments of the negotiated size fit it.
fn maxSegmentsFor(config: Config) apdu.MaxSegments {
    const buf = config.reassembly orelse return .unspecified;
    const per = (config.max_apdu.octets() catch 50) - 5;
    const n = buf.len / per;
    if (n > 64) return .more_than_64;
    if (n >= 64) return .sixty_four;
    if (n >= 32) return .thirty_two;
    if (n >= 16) return .sixteen;
    if (n >= 8) return .eight;
    if (n >= 4) return .four;
    if (n >= 2) return .two;
    return .unspecified;
}

/// A segmented response in progress.
const Reassembly = struct {
    active: bool = false,
    invoke_id: u8 = 0,
    peer: BipAddress = .{ .ip = @splat(0) },
    svc: types.ConfirmedService = .read_property,
    /// The sequence number the next segment must carry.
    expected: u8 = 0,
    len: usize = 0,
    /// The window the sender announced (capped by ours), and how many
    /// segments came since the last acknowledgement.
    window: u8 = 1,
    since_ack: u8 = 0,
    last_ms: u64 = 0,
};

pub fn Client(comptime max_pending: usize) type {
    return struct {
        const Self = @This();

        tp: Transport,
        config: Config,
        pending: [max_pending]Pending = @splat(.{
            .invoke_id = 0,
            .peer = .{ .ip = @splat(0) },
            .svc = .read_property,
            .deadline_ms = 0,
            .attempts_left = 0,
        }),
        next_id: u8 = 0,
        rx: [transport.max_datagram]u8 = undefined,
        tx: [transport.max_datagram]u8 = undefined,
        /// The segmented response being reassembled, if any (one at a time).
        rs: Reassembly = .{},
        /// The segmented request being sent, if any (one at a time).
        sq: SegReq = .{},
        peers: [max_peers]?PeerCaps = @splat(null),
        next_peer: u8 = 0,

        pub fn init(tp: Transport, config: Config) Self {
            return .{ .tp = tp, .config = config };
        }

        /// Records a device's max APDU and segmentation support, as an I-Am
        /// would (which the client does by itself when it sees one). Sixteen
        /// peers are remembered; a new one replaces the oldest.
        pub fn learnPeer(self: *Self, addr: BipAddress, max_apdu_accepted: u32, segmentation: types.Segmentation) void {
            const caps: PeerCaps = .{
                .addr = addr,
                .max_apdu = @intCast(std.math.clamp(max_apdu_accepted, 50, 1476)),
                .segmentation = segmentation,
            };
            for (&self.peers) |*e| {
                if (e.*) |old| if (old.addr.eql(addr)) {
                    e.* = caps;
                    return;
                };
            }
            self.peers[self.next_peer] = caps;
            self.next_peer = (self.next_peer + 1) % max_peers;
        }

        fn peerCaps(self: *const Self, addr: BipAddress) ?PeerCaps {
            for (self.peers) |e| {
                if (e) |c| if (c.addr.eql(addr)) return c;
            }
            return null;
        }

        /// Where a request body is encoded: the caller's `request_buffer`
        /// when it is larger than the method's own scratch, else the scratch.
        fn bodyBuf(self: *Self, scratch: []u8) Error![]u8 {
            const rb = self.config.request_buffer orelse return scratch;
            if (rb.len <= scratch.len) return scratch;
            if (self.sq.active) return error.TooManyTransactions;
            return rb;
        }

        // ── unconfirmed requests (fire and forget) ─────────────────────────

        /// Broadcasts a `Who-Is`. With no limits this asks every device on the
        /// local network to answer; devices answer at a random delay, so
        /// expect the `.i_am` events to trickle in over a second or two.
        pub fn whoIs(self: *Self, low: ?u32, high: ?u32) Error!void {
            var body: [16]u8 = undefined;
            var w = tag.Writer.init(&body);
            try (service.WhoIs{ .low = low, .high = high }).encode(&w);
            const dgram = try self.buildUnconfirmed(.who_is, w.written());
            try self.tp.broadcast(dgram);
        }

        /// Sends a `Who-Is` to **one** address rather than broadcasting.
        /// Every conforming device answers a unicast Who-Is — clause 16.10
        /// puts no restriction on how the request arrives — which is what
        /// makes it the way to probe a device whose address is known but which
        /// is not on a subnet this host can broadcast onto (a device behind a
        /// BBMD, a peer bound to loopback, or a device on a foreign subnet).
        pub fn whoIsTo(self: *Self, to: BipAddress, low: ?u32, high: ?u32) Error!void {
            var body: [16]u8 = undefined;
            var w = tag.Writer.init(&body);
            try (service.WhoIs{ .low = low, .high = high }).encode(&w);
            var a_buf: [transport.max_datagram]u8 = undefined;
            const a = try apdu.encode(
                .{ .unconfirmed_request = .{ .service = .who_is, .data = w.written() } },
                &a_buf,
            );
            var n_buf: [transport.max_datagram]u8 = undefined;
            const n = try npdu.encode(.{}, a, &n_buf);
            const dgram = try bvll.wrap(.original_unicast_npdu, n, &self.tx);
            try self.tp.send(to, dgram);
        }

        /// Broadcasts a `Who-Has` for an object identifier.
        pub fn whoHasId(self: *Self, object: ObjectId, low: ?u32, high: ?u32) Error!void {
            var body: [32]u8 = undefined;
            var w = tag.Writer.init(&body);
            try (service.WhoHas{
                .low = low,
                .high = high,
                .target = .{ .object_id = object },
            }).encode(&w);
            const dgram = try self.buildUnconfirmed(.who_has, w.written());
            try self.tp.broadcast(dgram);
        }

        /// Broadcasts a `Who-Has` for an object name.
        pub fn whoHasName(self: *Self, name: []const u8, low: ?u32, high: ?u32) Error!void {
            var body: [128]u8 = undefined;
            var w = tag.Writer.init(&body);
            try (service.WhoHas{
                .low = low,
                .high = high,
                .target = .{ .object_name = name },
            }).encode(&w);
            const dgram = try self.buildUnconfirmed(.who_has, w.written());
            try self.tp.broadcast(dgram);
        }

        // ── confirmed requests ─────────────────────────────────────────────

        /// Reads one property. Returns the invoke id, which is what correlates
        /// the eventual `.complex_ack`/`.err`/`.timeout` event with this call.
        pub fn readProperty(
            self: *Self,
            to: BipAddress,
            object: ObjectId,
            property: types.PropertyIdentifier,
            array_index: ?u32,
            now_ms: u64,
        ) Error!u8 {
            var body: [32]u8 = undefined;
            var w = tag.Writer.init(&body);
            try (service.ReadProperty{
                .object = object,
                .property = property,
                .array_index = array_index,
            }).encode(&w);
            return self.sendConfirmed(to, .read_property, w.written(), now_ms);
        }

        /// Writes one property. `value` is raw tagged octets — build it with a
        /// `tag.Writer`, e.g. `try w.appReal(21.0)`.
        pub fn writeProperty(
            self: *Self,
            to: BipAddress,
            object: ObjectId,
            property: types.PropertyIdentifier,
            array_index: ?u32,
            value: []const u8,
            priority: ?u8,
            now_ms: u64,
        ) Error!u8 {
            var scratch: [200]u8 = undefined;
            var w = tag.Writer.init(try self.bodyBuf(&scratch));
            try (service.WriteProperty{
                .object = object,
                .property = property,
                .array_index = array_index,
                .value = value,
                .priority = priority,
            }).encode(&w);
            return self.sendConfirmed(to, .write_property, w.written(), now_ms);
        }

        /// Relinquishes control of a commandable property at `priority`,
        /// letting the next-lower priority drive the output.
        pub fn relinquish(
            self: *Self,
            to: BipAddress,
            object: ObjectId,
            property: types.PropertyIdentifier,
            priority: u8,
            now_ms: u64,
        ) Error!u8 {
            var body: [32]u8 = undefined;
            var w = tag.Writer.init(&body);
            try service.WriteProperty.relinquish(object, property, priority).encode(&w);
            return self.sendConfirmed(to, .write_property, w.written(), now_ms);
        }

        /// Reads several properties of several objects in one round trip.
        pub fn readPropertyMultiple(
            self: *Self,
            to: BipAddress,
            specs: []const RpmSpec,
            now_ms: u64,
        ) Error!u8 {
            var scratch: [400]u8 = undefined;
            var w = tag.Writer.init(try self.bodyBuf(&scratch));
            var b = service.RpmRequestBuilder.init(&w);
            for (specs) |s| {
                try b.object(s.object);
                for (s.properties) |p| try b.property(p);
            }
            try b.finish();
            return self.sendConfirmed(to, .read_property_multiple, w.written(), now_ms);
        }

        /// Writes several properties of several objects in one round trip
        /// (clause 15.10). The device applies them in order and stops at the
        /// first failure; its `Error` names that write in `extra`.
        pub fn writePropertyMultiple(
            self: *Self,
            to: BipAddress,
            specs: []const WpmSpec,
            now_ms: u64,
        ) Error!u8 {
            var scratch: [1000]u8 = undefined;
            var w = tag.Writer.init(try self.bodyBuf(&scratch));
            var b = service.WpmRequestBuilder.init(&w);
            for (specs) |s| {
                try b.object(s.object);
                for (s.writes) |pw| try b.property(pw);
            }
            try b.finish();
            return self.sendConfirmed(to, .write_property_multiple, w.written(), now_ms);
        }

        /// Enables or disables a device's communication (clause 16.1).
        pub fn deviceCommunicationControl(
            self: *Self,
            to: BipAddress,
            req: service.DeviceCommunicationControl,
            now_ms: u64,
        ) Error!u8 {
            var body: [48]u8 = undefined;
            var w = tag.Writer.init(&body);
            try req.encode(&w);
            return self.sendConfirmed(to, .device_communication_control, w.written(), now_ms);
        }

        /// Asks a device to restart (clause 16.4).
        pub fn reinitializeDevice(
            self: *Self,
            to: BipAddress,
            req: service.ReinitializeDevice,
            now_ms: u64,
        ) Error!u8 {
            var body: [48]u8 = undefined;
            var w = tag.Writer.init(&body);
            try req.encode(&w);
            return self.sendConfirmed(to, .reinitialize_device, w.written(), now_ms);
        }

        /// Sends the time (clause 16.7) or, with `utc`, the UTC time (16.8)
        /// to one device, or broadcasts it with `to == null`. Unconfirmed:
        /// nothing comes back.
        pub fn timeSynchronization(self: *Self, to: ?BipAddress, time: service.DateTime, utc: bool) Error!void {
            var body: [16]u8 = undefined;
            var w = tag.Writer.init(&body);
            try (service.TimeSynchronization{ .time = time }).encode(&w);
            const svc: types.UnconfirmedService = if (utc) .utc_time_synchronization else .time_synchronization;
            if (to) |dest| {
                var a_buf: [64]u8 = undefined;
                const a = try apdu.encode(.{ .unconfirmed_request = .{ .service = svc, .data = w.written() } }, &a_buf);
                var n_buf: [96]u8 = undefined;
                const n = try npdu.encode(.{}, a, &n_buf);
                const dgram = try bvll.wrap(.original_unicast_npdu, n, &self.tx);
                return self.tp.send(dest, dgram);
            }
            const dgram = try self.buildUnconfirmed(svc, w.written());
            try self.tp.broadcast(dgram);
        }

        /// Subscribes to change-of-value on `object`. `lifetime_seconds` of 0
        /// means indefinite; a real client normally picks a few minutes and
        /// resubscribes, so a crashed client's subscription eventually expires.
        pub fn subscribeCov(
            self: *Self,
            to: BipAddress,
            process_id: u32,
            object: ObjectId,
            confirmed: bool,
            lifetime_seconds: u32,
            now_ms: u64,
        ) Error!u8 {
            var body: [32]u8 = undefined;
            var w = tag.Writer.init(&body);
            try (service.SubscribeCov{
                .process_id = process_id,
                .object = object,
                .confirmed = confirmed,
                .lifetime = lifetime_seconds,
            }).encode(&w);
            return self.sendConfirmed(to, .subscribe_cov, w.written(), now_ms);
        }

        /// Cancels a subscription.
        pub fn cancelCov(
            self: *Self,
            to: BipAddress,
            process_id: u32,
            object: ObjectId,
            now_ms: u64,
        ) Error!u8 {
            var body: [32]u8 = undefined;
            var w = tag.Writer.init(&body);
            try service.SubscribeCov.cancel(process_id, object).encode(&w);
            return self.sendConfirmed(to, .subscribe_cov, w.written(), now_ms);
        }

        /// Reads a slice of a list property (a trend log's buffer, typically).
        pub fn readRange(
            self: *Self,
            to: BipAddress,
            object: ObjectId,
            property: types.PropertyIdentifier,
            range: ?service.ReadRange.Range,
            now_ms: u64,
        ) Error!u8 {
            var body: [64]u8 = undefined;
            var w = tag.Writer.init(&body);
            try (service.ReadRange{
                .object = object,
                .property = property,
                .range = range,
            }).encode(&w);
            return self.sendConfirmed(to, .read_range, w.written(), now_ms);
        }

        /// Acknowledges an alarm (clause 13.5): `ack` must carry the event
        /// state and time stamp of the transition as its notification did.
        pub fn acknowledgeAlarm(self: *Self, to: BipAddress, ack: events.AcknowledgeAlarm, now_ms: u64) Error!u8 {
            var body: [128]u8 = undefined;
            var w = tag.Writer.init(&body);
            try ack.encode(&w);
            return self.sendConfirmed(to, .acknowledge_alarm, w.written(), now_ms);
        }

        /// Asks for the objects in alarm or with an unacknowledged transition
        /// (clause 13.12); `last_received` continues a list the device cut
        /// short (`events.GetEventInformationAck.more_events`). The answer is
        /// a `.complex_ack` for `.get_event_information`.
        pub fn getEventInformation(self: *Self, to: BipAddress, last_received: ?ObjectId, now_ms: u64) Error!u8 {
            var body: [16]u8 = undefined;
            var w = tag.Writer.init(&body);
            try (events.GetEventInformation{ .last_received = last_received }).encode(&w);
            return self.sendConfirmed(to, .get_event_information, w.written(), now_ms);
        }

        /// Asks for the active alarms (clause 13.7); the answer is a
        /// `.complex_ack` for `.get_alarm_summary` (`events.AlarmSummaryIterator`).
        pub fn getAlarmSummary(self: *Self, to: BipAddress, now_ms: u64) Error!u8 {
            return self.sendConfirmed(to, .get_alarm_summary, &.{}, now_ms);
        }

        /// Asks the device to silence, reset or unsilence its life safety
        /// objects (clause 13.13); `request.object` names one, or leaves it
        /// to all. The answer is a `.simple_ack` for `.life_safety_operation`.
        pub fn lifeSafetyOperation(self: *Self, to: BipAddress, request: events.LifeSafetyOperationRequest, now_ms: u64) Error!u8 {
            var body: [96]u8 = undefined;
            var w = tag.Writer.init(&body);
            try request.encode(&w);
            return self.sendConfirmed(to, .life_safety_operation, w.written(), now_ms);
        }

        // ── the poll loop ──────────────────────────────────────────────────

        /// Receives at most one datagram, expires at most one transaction, and
        /// reports what happened. Call it until it returns `.none`.
        pub fn poll(self: *Self, now_ms: u64) Error!Event {
            if (try self.expire(now_ms)) |e| return e;
            const got = (try self.tp.recv(&self.rx)) orelse return .none;
            return self.handle(got.from, got.bytes, now_ms) catch |e| switch (e) {
                // A malformed datagram from a stranger must not kill the loop.
                error.NotBvlc,
                error.LengthMismatch,
                error.UnknownFunction,
                error.InvalidBody,
                error.UnsupportedVersion,
                error.InvalidControl,
                error.UnknownMessageType,
                error.InvalidPduType,
                error.Truncated,
                error.InvalidTag,
                error.UnexpectedTag,
                error.InvalidLength,
                error.InvalidValue,
                error.MissingParameter,
                error.InvalidParameter,
                => .none,
                else => e,
            };
        }

        /// Milliseconds until the earliest transaction deadline, or null when
        /// nothing is outstanding. An event loop sleeps on this.
        pub fn nextDeadline(self: *const Self, now_ms: u64) ?u64 {
            var soonest: ?u64 = null;
            for (self.pending) |p| {
                if (!p.active) continue;
                const remain = if (p.deadline_ms > now_ms) p.deadline_ms - now_ms else 0;
                if (soonest == null or remain < soonest.?) soonest = remain;
            }
            return soonest;
        }

        pub fn pendingCount(self: *const Self) usize {
            var n: usize = 0;
            for (self.pending) |p| {
                if (p.active) n += 1;
            }
            return n;
        }

        // ── internals ──────────────────────────────────────────────────────

        /// One segment of a segmented ComplexACK (clause 5.4.5): in order, it
        /// is appended and acknowledged when the window is full or the last
        /// one arrived; out of order, it is answered with a negative
        /// `SegmentACK` naming the last in-order segment, which makes the
        /// sender go back to the one after it.
        fn handleSegment(self: *Self, origin: BipAddress, c: apdu.ComplexAck, now_ms: u64) Error!Event {
            const buf = self.config.reassembly.?;
            const seg = c.segment.?;
            const claimed = blk: {
                for (self.pending) |p| {
                    if (p.active and p.invoke_id == c.invoke_id and p.peer.eql(origin)) break :blk true;
                }
                break :blk false;
            };
            if (!claimed) return unclaimed(origin, .complex_ack);
            const rs = &self.rs;
            if (seg.sequence_number == 0 and !(rs.active and rs.invoke_id == c.invoke_id and rs.peer.eql(origin))) {
                rs.* = .{
                    .active = true,
                    .invoke_id = c.invoke_id,
                    .peer = origin,
                    .svc = c.service,
                    .window = @max(1, @min(seg.window_size, self.config.segment_window)),
                    .last_ms = now_ms,
                };
            } else if (!(rs.active and rs.invoke_id == c.invoke_id and rs.peer.eql(origin))) {
                // A segment of something that was never started (or was
                // given up): refuse it, so the sender stops.
                try self.sendApdu(origin, .{ .abort = .{ .server = false, .invoke_id = c.invoke_id, .reason = .invalid_apdu_in_this_state } });
                return unclaimed(origin, .complex_ack);
            }
            if (seg.sequence_number != rs.expected) {
                try self.sendSegmentAck(origin, c.invoke_id, true, rs.expected -% 1, rs.window);
                return .none;
            }
            if (c.data.len > buf.len - rs.len) {
                try self.sendApdu(origin, .{ .abort = .{ .server = false, .invoke_id = c.invoke_id, .reason = .buffer_overflow } });
                _ = self.retire(c.invoke_id, origin);
                rs.active = false;
                return .{ .segmented_response = .{ .from = origin, .invoke_id = c.invoke_id } };
            }
            @memcpy(buf[rs.len..][0..c.data.len], c.data);
            rs.len += c.data.len;
            rs.expected +%= 1;
            rs.since_ack += 1;
            rs.last_ms = now_ms;
            // The transaction is alive while segments arrive.
            for (&self.pending) |*p| {
                if (p.active and p.invoke_id == c.invoke_id and p.peer.eql(origin)) p.deadline_ms = now_ms + self.config.segment_timeout_ms;
            }
            if (!seg.more_follows) {
                try self.sendSegmentAck(origin, c.invoke_id, false, seg.sequence_number, rs.window);
                _ = self.retire(c.invoke_id, origin);
                rs.active = false;
                return .{ .complex_ack = .{
                    .from = origin,
                    .invoke_id = c.invoke_id,
                    .svc = rs.svc,
                    .data = buf[0..rs.len],
                } };
            }
            if (rs.since_ack >= rs.window) {
                try self.sendSegmentAck(origin, c.invoke_id, false, seg.sequence_number, rs.window);
                rs.since_ack = 0;
            }
            return .none;
        }

        fn sendSegmentAck(self: *Self, to: BipAddress, invoke_id: u8, negative: bool, seq: u8, window: u8) Error!void {
            try self.sendApdu(to, .{ .segment_ack = .{
                .negative = negative,
                .server = false,
                .invoke_id = invoke_id,
                .sequence_number = seq,
                .actual_window_size = window,
            } });
        }

        fn expire(self: *Self, now_ms: u64) Error!?Event {
            // A segmented response that stopped coming is given up.
            if (self.rs.active and now_ms >= self.rs.last_ms + self.config.segment_timeout_ms) {
                const rs = &self.rs;
                rs.active = false;
                _ = self.retire(rs.invoke_id, rs.peer);
                return .{ .timeout = .{ .peer = rs.peer, .invoke_id = rs.invoke_id, .svc = rs.svc } };
            }
            for (&self.pending) |*p| {
                if (!p.active or now_ms < p.deadline_ms) continue;
                if (p.segmented) return self.segmentedExpire(p, now_ms);
                if (p.attempts_left == 0) {
                    p.active = false;
                    return .{ .timeout = .{
                        .peer = p.peer,
                        .invoke_id = p.invoke_id,
                        .svc = p.svc,
                    } };
                }
                p.attempts_left -= 1;
                p.deadline_ms = now_ms + self.config.apdu_timeout_ms;
                try self.tp.send(p.peer, p.datagram[0..p.datagram_len]);
                // A retry is not an event: the caller asked for a result, not
                // for a play-by-play of the transport.
                return null;
            }
            return null;
        }

        /// A window of a segmented request went unacknowledged: resend it, or
        /// give the request up when the retries are spent (or when every
        /// segment was acknowledged and the answer never came).
        fn segmentedExpire(self: *Self, p: *Pending, now_ms: u64) Error!?Event {
            const q = &self.sq;
            if (!q.active or q.invoke_id != p.invoke_id) {
                p.active = false;
                return null;
            }
            if (q.awaiting or q.retries_left == 0) {
                q.active = false;
                p.active = false;
                return .{ .timeout = .{ .peer = p.peer, .invoke_id = p.invoke_id, .svc = p.svc } };
            }
            q.retries_left -= 1;
            q.next = q.base;
            try self.sendRequestWindow(now_ms);
            return null;
        }

        /// Sends the segments of the request from `next` up to the end of the
        /// window and restarts the acknowledgement timer.
        fn sendRequestWindow(self: *Self, now_ms: u64) Error!void {
            const q = &self.sq;
            const buf = self.config.request_buffer.?;
            while (q.next < q.total and q.next < q.base + q.window) : (q.next += 1) {
                const off = @as(usize, q.next) * q.seg_size;
                const chunk = buf[off..@min(off + q.seg_size, q.len)];
                try self.sendRequestApdu(q.peer, .{ .confirmed_request = .{
                    .invoke_id = q.invoke_id,
                    .service = q.svc,
                    .max_apdu = self.config.max_apdu,
                    .max_segments = maxSegmentsFor(self.config),
                    .segmented_response_accepted = self.config.reassembly != null,
                    .segment = .{
                        .sequence_number = @truncate(q.next),
                        .window_size = @max(1, @min(self.config.segment_window, 127)),
                        .more_follows = q.next + 1 < q.total,
                    },
                    .data = chunk,
                } });
            }
            self.armSegmentTimer(now_ms + self.config.segment_timeout_ms);
        }

        fn armSegmentTimer(self: *Self, deadline_ms: u64) void {
            self.sq.deadline_ms = deadline_ms;
            for (&self.pending) |*p| {
                if (p.active and p.segmented and p.invoke_id == self.sq.invoke_id) p.deadline_ms = deadline_ms;
            }
        }

        /// A `SegmentACK` from the server for the request in flight (clause
        /// 5.4.4): a positive one opens the next window, a negative one makes
        /// the sender go back to the segment after the one it names. One that
        /// names a segment already acknowledged, or one never sent, is stale
        /// or forged and changes nothing.
        fn handleRequestAck(self: *Self, sa: apdu.SegmentAck, now_ms: u64) Error!Event {
            const q = &self.sq;
            const next_base = @as(u16, sa.sequence_number) + 1;
            if (q.awaiting or next_base < q.base or next_base > q.next) return .none;
            q.base = next_base;
            if (sa.negative) q.next = next_base;
            q.retries_left = self.config.retries;
            if (q.base >= q.total) {
                q.awaiting = true;
                self.armSegmentTimer(now_ms + self.config.apdu_timeout_ms);
                return .none;
            }
            q.window = @max(1, @min(sa.actual_window_size, self.config.segment_window));
            try self.sendRequestWindow(now_ms);
            return .none;
        }

        fn handle(self: *Self, from: BipAddress, dgram: []u8, now_ms: u64) Error!Event {
            const b = try bvll.decode(dgram);
            // A Forwarded-NPDU carries the *original* sender's address; a BBMD
            // relaying for a device is not itself the device, and replying to
            // the relay would go to the wrong place.
            const origin = switch (b) {
                .forwarded_npdu => |f| f.origin,
                else => from,
            };
            const npdu_bytes = b.npdu() orelse return .none;
            const n = try npdu.decode(npdu_bytes);
            const a_bytes = switch (n.payload) {
                .apdu => |x| x,
                .network => |m| return .{ .network_message = .{
                    .from = origin,
                    .kind = m.kind(),
                } },
            };
            const a = try apdu.decode(a_bytes);

            switch (a) {
                .unconfirmed_request => |u| return self.handleUnconfirmed(origin, u),
                .simple_ack => |s| {
                    if (!self.retire(s.invoke_id, origin)) return unclaimed(origin, .simple_ack);
                    return .{ .simple_ack = .{
                        .from = origin,
                        .invoke_id = s.invoke_id,
                        .svc = s.service,
                    } };
                },
                .complex_ack => |c| {
                    if (c.segment != null and self.config.reassembly != null)
                        return self.handleSegment(origin, c, now_ms);
                    if (!self.retire(c.invoke_id, origin)) return unclaimed(origin, .complex_ack);
                    if (c.segment != null) {
                        // Refuse explicitly. Answering nothing would leave the
                        // device retransmitting the whole transfer.
                        try self.sendApdu(origin, apdu.segmentationNotSupported(c.invoke_id, false));
                        return .{ .segmented_response = .{
                            .from = origin,
                            .invoke_id = c.invoke_id,
                        } };
                    }
                    return .{ .complex_ack = .{
                        .from = origin,
                        .invoke_id = c.invoke_id,
                        .svc = c.service,
                        .data = c.data,
                    } };
                },
                .err => |e| {
                    if (!self.retire(e.invoke_id, origin)) return unclaimed(origin, .err);
                    return .{ .err = .{
                        .from = origin,
                        .invoke_id = e.invoke_id,
                        .svc = e.service,
                        .class = e.class,
                        .code = e.code,
                        .extra = e.extra,
                    } };
                },
                .reject => |r| {
                    if (!self.retire(r.invoke_id, origin)) return unclaimed(origin, .reject);
                    return .{ .reject = .{
                        .from = origin,
                        .invoke_id = r.invoke_id,
                        .reason = r.reason,
                    } };
                },
                .abort => |ab| {
                    if (!self.retire(ab.invoke_id, origin)) return unclaimed(origin, .abort);
                    return .{ .abort = .{
                        .from = origin,
                        .invoke_id = ab.invoke_id,
                        .reason = ab.reason,
                    } };
                },
                .confirmed_request => |r| {
                    // A device may confirm a COV notification to us. Anything
                    // else a client is asked to do, it declines.
                    if (r.segment != null) {
                        try self.sendApdu(origin, apdu.segmentationNotSupported(r.invoke_id, true));
                        return .{ .segmented_response = .{
                            .from = origin,
                            .invoke_id = r.invoke_id,
                        } };
                    }
                    if (r.service == .confirmed_event_notification) {
                        const note = try events.EventNotification.decode(r.data);
                        try self.sendApdu(origin, .{ .simple_ack = .{
                            .invoke_id = r.invoke_id,
                            .service = .confirmed_event_notification,
                        } });
                        return .{ .event_notification = .{ .from = origin, .confirmed = true, .notification = note } };
                    }
                    if (r.service == .confirmed_cov_notification) {
                        const note = try service.CovNotification.decode(r.data);
                        try self.sendApdu(origin, .{ .simple_ack = .{
                            .invoke_id = r.invoke_id,
                            .service = .confirmed_cov_notification,
                        } });
                        return .{ .cov = .{
                            .from = origin,
                            .confirmed = true,
                            .notification = note,
                        } };
                    }
                    try self.sendApdu(origin, .{ .reject = .{
                        .invoke_id = r.invoke_id,
                        .reason = .unrecognized_service,
                    } });
                    return .{ .unhandled = .{ .from = origin, .pdu_type = .confirmed_request } };
                },
                .segment_ack => |sa| {
                    const q = &self.sq;
                    if (!(sa.server and q.active and q.invoke_id == sa.invoke_id and q.peer.eql(origin)))
                        return unclaimed(origin, .segment_ack);
                    return self.handleRequestAck(sa, now_ms);
                },
            }
        }

        fn handleUnconfirmed(
            self: *Self,
            origin: BipAddress,
            u: apdu.UnconfirmedRequest,
        ) Error!Event {
            switch (u.service) {
                .i_am => {
                    const info = try service.IAm.decode(u.data);
                    self.learnPeer(origin, info.max_apdu_accepted, info.segmentation);
                    return .{ .i_am = .{ .from = origin, .info = info } };
                },
                .i_have => return .{ .i_have = .{
                    .from = origin,
                    .info = try service.IHave.decode(u.data),
                } },
                .unconfirmed_event_notification => return .{ .event_notification = .{
                    .from = origin,
                    .confirmed = false,
                    .notification = try events.EventNotification.decode(u.data),
                } },
                .unconfirmed_cov_notification => return .{ .cov = .{
                    .from = origin,
                    .confirmed = false,
                    .notification = try service.CovNotification.decode(u.data),
                } },
                else => return .{ .unhandled = .{
                    .from = origin,
                    .pdu_type = .unconfirmed_request,
                } },
            }
        }

        /// A response PDU no outstanding transaction claims. Surfaced so a
        /// caller can log it — on a real segment this is what a spoofing
        /// attempt looks like from the client's side — and deliberately NOT
        /// turned into a completion event.
        fn unclaimed(origin: BipAddress, pdu_type: apdu.PduType) Event {
            return .{ .unhandled = .{ .from = origin, .pdu_type = pdu_type } };
        }

        /// Retires the transaction matching **both** `invoke_id` and the
        /// address the response came from. Clause 5.4 keys a TSM entry on the
        /// (invoke id, peer address) pair — `bacnet-stack`'s `tsm.c` does the
        /// same address match — because the invoke id alone is an 8-bit,
        /// sequentially-allocated, unauthenticated correlator: matching on it
        /// alone lets any host that can reach this socket cancel a transaction
        /// it knows nothing about.
        ///
        /// Returns whether a transaction was actually retired. `false` means
        /// the response is unclaimed: an id nobody asked about, a late answer
        /// to an already-timed-out request, or the right id from the wrong
        /// host.
        fn retire(self: *Self, invoke_id: u8, origin: BipAddress) bool {
            var retired = false;
            for (&self.pending) |*p| {
                if (p.active and p.invoke_id == invoke_id and p.peer.eql(origin)) {
                    p.active = false;
                    retired = true;
                    if (self.sq.active and self.sq.invoke_id == invoke_id) self.sq.active = false;
                }
            }
            return retired;
        }

        fn slot(self: *Self) ?*Pending {
            for (&self.pending) |*p| {
                if (!p.active) return p;
            }
            return null;
        }

        /// Picks an invoke id not currently outstanding.
        fn nextInvokeId(self: *Self) Error!u8 {
            var tries: usize = 0;
            while (tries < 256) : (tries += 1) {
                const id = self.next_id;
                self.next_id +%= 1;
                var live = false;
                for (self.pending) |p| {
                    if (p.active and p.invoke_id == id) live = true;
                }
                if (!live) return id;
            }
            return error.TooManyTransactions;
        }

        fn buildUnconfirmed(
            self: *Self,
            svc: types.UnconfirmedService,
            body: []const u8,
        ) Error![]u8 {
            var a_buf: [transport.max_datagram]u8 = undefined;
            const a = try apdu.encode(
                .{ .unconfirmed_request = .{ .service = svc, .data = body } },
                &a_buf,
            );
            var n_buf: [transport.max_datagram]u8 = undefined;
            // A Who-Is/Who-Has that must cross a BACnet router needs the
            // global-broadcast destination; a purely local one does not. The
            // global form is what a discovery sweep wants, and a device on the
            // local subnet accepts it either way.
            const n = try npdu.encode(
                .{ .destination = npdu.NetAddress.global, .hop_count = 255 },
                a,
                &n_buf,
            );
            return bvll.wrap(.original_broadcast_npdu, n, &self.tx);
        }

        fn sendApdu(self: *Self, to: BipAddress, a: apdu.Apdu) Error!void {
            var a_buf: [transport.max_datagram]u8 = undefined;
            const a_bytes = try apdu.encode(a, &a_buf);
            var n_buf: [transport.max_datagram]u8 = undefined;
            const n = try npdu.encode(.{}, a_bytes, &n_buf);
            var d_buf: [transport.max_datagram]u8 = undefined;
            const d = try bvll.wrap(.original_unicast_npdu, n, &d_buf);
            try self.tp.send(to, d);
        }

        /// An APDU of a confirmed request that expects an answer.
        fn sendRequestApdu(self: *Self, to: BipAddress, a: apdu.Apdu) Error!void {
            var a_buf: [transport.max_datagram]u8 = undefined;
            const a_bytes = try apdu.encode(a, &a_buf);
            var n_buf: [transport.max_datagram]u8 = undefined;
            const n = try npdu.encode(.{ .expecting_reply = true }, a_bytes, &n_buf);
            const d = try bvll.wrap(.original_unicast_npdu, n, &self.tx);
            try self.tp.send(to, d);
        }

        /// Starts a request larger than the peer's max APDU as segments
        /// (clause 5.4.4): the whole body is in `request_buffer`, the first
        /// window goes out now.
        fn startSegmentedRequest(
            self: *Self,
            p: *Pending,
            to: BipAddress,
            svc: types.ConfirmedService,
            body: []const u8,
            caps: PeerCaps,
            now_ms: u64,
        ) Error!u8 {
            const rb = self.config.request_buffer orelse return error.RequestTooLarge;
            if (self.sq.active or caps.segmentation == .none or caps.segmentation == .transmit) return error.RequestTooLarge;
            // Segment header: type, max, invoke id, sequence, window, service.
            const seg_size = @as(usize, caps.max_apdu) - 6;
            const total = (body.len + seg_size - 1) / seg_size;
            const in_buf = @intFromPtr(body.ptr) >= @intFromPtr(rb.ptr) and
                @intFromPtr(body.ptr) + body.len <= @intFromPtr(rb.ptr) + rb.len;
            if (total > 255 or (!in_buf and body.len > rb.len)) return error.RequestTooLarge;
            const id = try self.nextInvokeId();
            if (!in_buf) @memcpy(rb[0..body.len], body);
            self.sq = .{
                .active = true,
                .peer = to,
                .invoke_id = id,
                .svc = svc,
                .len = body.len,
                .seg_size = seg_size,
                .total = @intCast(total),
                .window = @max(1, @min(self.config.segment_window, 127)),
                .retries_left = self.config.retries,
            };
            p.* = .{
                .invoke_id = id,
                .peer = to,
                .svc = svc,
                .deadline_ms = now_ms + self.config.segment_timeout_ms,
                .attempts_left = 0,
                .active = true,
                .segmented = true,
            };
            self.sendRequestWindow(now_ms) catch |e| {
                p.active = false;
                self.sq.active = false;
                return e;
            };
            return id;
        }

        fn sendConfirmed(
            self: *Self,
            to: BipAddress,
            svc: types.ConfirmedService,
            body: []const u8,
            now_ms: u64,
        ) Error!u8 {
            const p = self.slot() orelse return error.TooManyTransactions;
            // Confirmed-Request header: type, max, invoke id, service.
            if (self.peerCaps(to)) |caps| {
                if (4 + body.len > caps.max_apdu) return self.startSegmentedRequest(p, to, svc, body, caps, now_ms);
            }
            const id = try self.nextInvokeId();

            var a_buf: [transport.max_datagram]u8 = undefined;
            const a = try apdu.encode(.{
                .confirmed_request = .{
                    .invoke_id = id,
                    .service = svc,
                    .max_apdu = self.config.max_apdu,
                    // `.unspecified` + SA clear without a reassembly buffer: this
                    // client does not reassemble, and saying so is what stops a
                    // device segmenting.
                    .max_segments = maxSegmentsFor(self.config),
                    .segmented_response_accepted = self.config.reassembly != null,
                    .data = body,
                },
            }, &a_buf);
            var n_buf: [transport.max_datagram]u8 = undefined;
            const n = try npdu.encode(.{ .expecting_reply = true }, a, &n_buf);
            const dgram = try bvll.wrap(.original_unicast_npdu, n, &self.tx);
            if (dgram.len > p.datagram.len) return error.NoSpace;

            p.* = .{
                .invoke_id = id,
                .peer = to,
                .svc = svc,
                .deadline_ms = now_ms + self.config.apdu_timeout_ms,
                .attempts_left = self.config.retries,
                .active = true,
            };
            @memcpy(p.datagram[0..dgram.len], dgram);
            p.datagram_len = dgram.len;

            try self.tp.send(to, dgram);
            return id;
        }
    };
}

/// The client size a normal caller wants.
pub const DefaultClient = Client(16);

// ── tests ───────────────────────────────────────────────────────────────────

const testing = std.testing;

/// A fake device that answers whatever the test needs it to.
const Peer = struct {
    tp: *transport.LoopTransport,
    rx: [transport.max_datagram]u8 = undefined,

    fn recvApdu(self: *Peer) !?struct { from: BipAddress, a: apdu.Apdu } {
        const got = (try self.tp.transport().recv(&self.rx)) orelse return null;
        const b = try bvll.decode(got.bytes);
        const n = try npdu.decode(b.npdu().?);
        return .{ .from = got.from, .a = try apdu.decode(n.payload.apdu) };
    }

    fn reply(self: *Peer, to: BipAddress, a: apdu.Apdu) !void {
        var a_buf: [transport.max_datagram]u8 = undefined;
        const ab = try apdu.encode(a, &a_buf);
        var n_buf: [transport.max_datagram]u8 = undefined;
        const nb = try npdu.encode(.{}, ab, &n_buf);
        var d_buf: [transport.max_datagram]u8 = undefined;
        const d = try bvll.wrap(.original_unicast_npdu, nb, &d_buf);
        try self.tp.transport().send(to, d);
    }

    fn announce(self: *Peer, a: apdu.Apdu) !void {
        var a_buf: [transport.max_datagram]u8 = undefined;
        const ab = try apdu.encode(a, &a_buf);
        var n_buf: [transport.max_datagram]u8 = undefined;
        const nb = try npdu.encode(.{}, ab, &n_buf);
        var d_buf: [transport.max_datagram]u8 = undefined;
        const d = try bvll.wrap(.original_broadcast_npdu, nb, &d_buf);
        try self.tp.transport().broadcast(d);
    }
};

const Rig = struct {
    net: transport.LoopNetwork = .{},
    client_ep: transport.LoopTransport = transport.LoopTransport.init(.{ .ip = .{ 192, 0, 2, 1 } }),
    device_ep: transport.LoopTransport = transport.LoopTransport.init(.{ .ip = .{ 192, 0, 2, 2 } }),

    fn wire(self: *Rig) void {
        self.net.attach(&self.client_ep);
        self.net.attach(&self.device_ep);
    }
};

test "Who-Is goes out as a global broadcast and I-Am comes back" {
    var rig: Rig = .{};
    rig.wire();
    var c = DefaultClient.init(rig.client_ep.transport(), .{});
    var peer: Peer = .{ .tp = &rig.device_ep };

    try c.whoIs(1, 100);

    const req = (try peer.recvApdu()).?;
    try testing.expectEqual(types.UnconfirmedService.who_is, req.a.unconfirmed_request.service);
    const wi = try service.WhoIs.decode(req.a.unconfirmed_request.data);
    try testing.expectEqual(@as(?u32, 1), wi.low);
    try testing.expect(wi.matches(599 % 100));

    // Answer.
    var body: [32]u8 = undefined;
    var w = tag.Writer.init(&body);
    try (service.IAm{
        .device = .{ .type = .device, .instance = 599 },
        .max_apdu_accepted = 1476,
        .segmentation = .none,
        .vendor_id = 999,
    }).encode(&w);
    try peer.announce(.{ .unconfirmed_request = .{ .service = .i_am, .data = w.written() } });

    const ev = try c.poll(0);
    try testing.expectEqual(@as(u22, 599), ev.i_am.info.device.instance);
    try testing.expectEqual(types.Segmentation.none, ev.i_am.info.segmentation);
    try testing.expect(ev.i_am.from.eql(rig.device_ep.address));
    try testing.expectEqual(Event.none, try c.poll(0));
}

test "ReadProperty round trip: request, ComplexACK, correlated by invoke id" {
    var rig: Rig = .{};
    rig.wire();
    var c = DefaultClient.init(rig.client_ep.transport(), .{});
    var peer: Peer = .{ .tp = &rig.device_ep };

    const id = try c.readProperty(
        rig.device_ep.address,
        .{ .type = .analog_input, .instance = 5 },
        .present_value,
        null,
        0,
    );
    try testing.expectEqual(@as(usize, 1), c.pendingCount());
    try testing.expectEqual(@as(?u64, 3000), c.nextDeadline(0));

    const req = (try peer.recvApdu()).?;
    const cr = req.a.confirmed_request;
    try testing.expectEqual(id, cr.invoke_id);
    try testing.expectEqual(types.ConfirmedService.read_property, cr.service);
    // The client must NOT offer to accept a segmented response.
    try testing.expectEqual(false, cr.segmented_response_accepted);
    try testing.expectEqual(apdu.MaxSegments.unspecified, cr.max_segments);
    const rp = try service.ReadProperty.decode(cr.data);
    try testing.expect(rp.object.eql(.{ .type = .analog_input, .instance = 5 }));

    var ack_body: [64]u8 = undefined;
    var w = tag.Writer.init(&ack_body);
    var val: [8]u8 = undefined;
    var vw = tag.Writer.init(&val);
    try vw.appReal(72.5);
    try (service.ReadPropertyAck{
        .object = rp.object,
        .property = rp.property,
        .value = vw.written(),
    }).encode(&w);
    try peer.reply(req.from, .{ .complex_ack = .{
        .invoke_id = id,
        .service = .read_property,
        .data = w.written(),
    } });

    const ev = try c.poll(1);
    try testing.expectEqual(id, ev.complex_ack.invoke_id);
    const ack = try service.ReadPropertyAck.decode(ev.complex_ack.data);
    try testing.expectEqual(@as(f32, 72.5), (try ack.scalar()).real);
    // The transaction is retired, so the deadline is gone.
    try testing.expectEqual(@as(usize, 0), c.pendingCount());
    try testing.expectEqual(@as(?u64, null), c.nextDeadline(1));
}

test "WriteProperty round trip with a priority, answered by SimpleACK" {
    var rig: Rig = .{};
    rig.wire();
    var c = DefaultClient.init(rig.client_ep.transport(), .{});
    var peer: Peer = .{ .tp = &rig.device_ep };

    var val: [8]u8 = undefined;
    var vw = tag.Writer.init(&val);
    try vw.appReal(21.0);
    const id = try c.writeProperty(
        rig.device_ep.address,
        .{ .type = .analog_output, .instance = 1 },
        .present_value,
        null,
        vw.written(),
        8,
        0,
    );

    const req = (try peer.recvApdu()).?;
    const wp = try service.WriteProperty.decode(req.a.confirmed_request.data);
    try testing.expectEqual(@as(?u8, 8), wp.priority);
    try testing.expect(!wp.isRelinquish());

    try peer.reply(req.from, .{ .simple_ack = .{
        .invoke_id = id,
        .service = .write_property,
    } });
    const ev = try c.poll(1);
    try testing.expectEqual(id, ev.simple_ack.invoke_id);

    // And the relinquish form.
    const rid = try c.relinquish(
        rig.device_ep.address,
        .{ .type = .analog_output, .instance = 1 },
        .present_value,
        8,
        1,
    );
    const req2 = (try peer.recvApdu()).?;
    const wp2 = try service.WriteProperty.decode(req2.a.confirmed_request.data);
    try testing.expect(wp2.isRelinquish());
    try testing.expectEqual(rid, req2.a.confirmed_request.invoke_id);
}

test "an Error PDU completes the transaction with the device's reason" {
    var rig: Rig = .{};
    rig.wire();
    var c = DefaultClient.init(rig.client_ep.transport(), .{});
    var peer: Peer = .{ .tp = &rig.device_ep };

    const id = try c.readProperty(
        rig.device_ep.address,
        .{ .type = .analog_input, .instance = 99 },
        .present_value,
        null,
        0,
    );
    const req = (try peer.recvApdu()).?;
    try peer.reply(req.from, .{ .err = .{
        .invoke_id = id,
        .service = .read_property,
        .class = .object,
        .code = .unknown_object,
    } });
    const ev = try c.poll(1);
    try testing.expectEqual(types.ErrorClass.object, ev.err.class);
    try testing.expectEqual(types.ErrorCode.unknown_object, ev.err.code);
    try testing.expectEqual(@as(usize, 0), c.pendingCount());

    // Reject and Abort retire it too.
    const id2 = try c.readProperty(rig.device_ep.address, .{ .type = .device, .instance = 1 }, .all, null, 1);
    const req2 = (try peer.recvApdu()).?;
    try peer.reply(req2.from, .{ .reject = .{ .invoke_id = id2, .reason = .undefined_enumeration } });
    const ev2 = try c.poll(2);
    try testing.expectEqual(types.RejectReason.undefined_enumeration, ev2.reject.reason);
    try testing.expectEqual(@as(usize, 0), c.pendingCount());
}

test "APDU timeout: the request is retried, then reported timed out" {
    var rig: Rig = .{};
    rig.wire();
    var c = DefaultClient.init(rig.client_ep.transport(), .{
        .apdu_timeout_ms = 1000,
        .retries = 2,
    });

    const id = try c.readProperty(
        rig.device_ep.address,
        .{ .type = .analog_input, .instance = 5 },
        .present_value,
        null,
        0,
    );
    try testing.expectEqual(@as(usize, 1), rig.client_ep.sent_count);

    // Nothing before the deadline.
    try testing.expectEqual(Event.none, try c.poll(999));
    try testing.expectEqual(@as(usize, 1), rig.client_ep.sent_count);

    // First retry at the deadline: a resend, not an event.
    try testing.expectEqual(Event.none, try c.poll(1000));
    try testing.expectEqual(@as(usize, 2), rig.client_ep.sent_count);
    // Second retry.
    try testing.expectEqual(Event.none, try c.poll(2000));
    try testing.expectEqual(@as(usize, 3), rig.client_ep.sent_count);
    // Out of retries.
    const ev = try c.poll(3000);
    try testing.expectEqual(id, ev.timeout.invoke_id);
    try testing.expectEqual(types.ConfirmedService.read_property, ev.timeout.svc);
    try testing.expectEqual(@as(usize, 0), c.pendingCount());
    // ... and it stays retired.
    try testing.expectEqual(Event.none, try c.poll(9999));
}

test "invoke ids are never reused while outstanding" {
    var rig: Rig = .{};
    rig.wire();
    var c = Client(4).init(rig.client_ep.transport(), .{});

    var ids: [4]u8 = undefined;
    for (&ids) |*id| {
        id.* = try c.readProperty(
            rig.device_ep.address,
            .{ .type = .analog_input, .instance = 1 },
            .present_value,
            null,
            0,
        );
    }
    for (ids, 0..) |a, i| {
        for (ids[i + 1 ..]) |b| try testing.expect(a != b);
    }
    try testing.expectEqual(@as(usize, 4), c.pendingCount());

    // The table is full.
    try testing.expectError(error.TooManyTransactions, c.readProperty(
        rig.device_ep.address,
        .{ .type = .analog_input, .instance = 1 },
        .present_value,
        null,
        0,
    ));

    // Retiring one frees a slot, and the freed id may then come round again.
    var peer: Peer = .{ .tp = &rig.device_ep };
    const req = (try peer.recvApdu()).?;
    try peer.reply(req.from, .{ .simple_ack = .{
        .invoke_id = req.a.confirmed_request.invoke_id,
        .service = .read_property,
    } });
    _ = try c.poll(1);
    try testing.expectEqual(@as(usize, 3), c.pendingCount());
    _ = try c.readProperty(
        rig.device_ep.address,
        .{ .type = .analog_input, .instance = 1 },
        .present_value,
        null,
        0,
    );
}

test "an invoke id that wraps round onto a live one is skipped" {
    var rig: Rig = .{};
    rig.wire();
    var c = Client(4).init(rig.client_ep.transport(), .{});
    const first = try c.readProperty(
        rig.device_ep.address,
        .{ .type = .analog_input, .instance = 1 },
        .present_value,
        null,
        0,
    );
    // 255 ids later the counter is back at `first`, which is still outstanding.
    c.next_id = first;
    const second = try c.readProperty(
        rig.device_ep.address,
        .{ .type = .analog_input, .instance = 1 },
        .present_value,
        null,
        0,
    );
    try testing.expect(second != first);
}

test "a segmented ComplexACK is refused with an Abort, not mis-parsed" {
    var rig: Rig = .{};
    rig.wire();
    var c = DefaultClient.init(rig.client_ep.transport(), .{});
    var peer: Peer = .{ .tp = &rig.device_ep };

    const id = try c.readProperty(
        rig.device_ep.address,
        .{ .type = .device, .instance = 599 },
        .object_list,
        null,
        0,
    );
    const req = (try peer.recvApdu()).?;

    // The device ignores the client's "no segmentation" and segments anyway.
    try peer.reply(req.from, .{ .complex_ack = .{
        .invoke_id = id,
        .service = .read_property,
        .segment = .{ .sequence_number = 0, .window_size = 4, .more_follows = true },
        .data = &.{ 0x0C, 0x02, 0x00, 0x02, 0x57 },
    } });

    const ev = try c.poll(1);
    try testing.expectEqual(id, ev.segmented_response.invoke_id);
    try testing.expectEqual(@as(usize, 0), c.pendingCount());

    // The client sent an Abort back.
    const back = (try peer.recvApdu()).?;
    try testing.expectEqual(types.AbortReason.segmentation_not_supported, back.a.abort.reason);
    try testing.expectEqual(id, back.a.abort.invoke_id);
}

test "COV: unconfirmed is reported, confirmed is acknowledged first" {
    var rig: Rig = .{};
    rig.wire();
    var c = DefaultClient.init(rig.client_ep.transport(), .{});
    var peer: Peer = .{ .tp = &rig.device_ep };

    const id = try c.subscribeCov(
        rig.device_ep.address,
        7,
        .{ .type = .analog_input, .instance = 5 },
        false,
        300,
        0,
    );
    const req = (try peer.recvApdu()).?;
    const sub = try service.SubscribeCov.decode(req.a.confirmed_request.data);
    try testing.expectEqual(@as(u32, 7), sub.process_id);
    try testing.expectEqual(@as(?u32, 300), sub.lifetime);
    try testing.expect(!sub.isCancellation());
    try peer.reply(req.from, .{ .simple_ack = .{ .invoke_id = id, .service = .subscribe_cov } });
    _ = try c.poll(1);

    // Build a notification.
    var vbuf: [64]u8 = undefined;
    var vw = tag.Writer.init(&vbuf);
    var inner: [8]u8 = undefined;
    var iw = tag.Writer.init(&inner);
    try iw.appReal(73.25);
    try service.writeCovValue(&vw, .{ .property = .present_value, .value = iw.written() });

    var nbuf: [128]u8 = undefined;
    var nw = tag.Writer.init(&nbuf);
    try (service.CovNotification{
        .process_id = 7,
        .initiating_device = .{ .type = .device, .instance = 599 },
        .monitored_object = .{ .type = .analog_input, .instance = 5 },
        .time_remaining = 280,
        .values_block = vw.written(),
    }).encode(&nw);

    // Unconfirmed: reported, nothing sent back.
    try peer.announce(.{ .unconfirmed_request = .{
        .service = .unconfirmed_cov_notification,
        .data = nw.written(),
    } });
    const ev = try c.poll(2);
    try testing.expectEqual(false, ev.cov.confirmed);
    try testing.expectEqual(@as(u32, 7), ev.cov.notification.process_id);
    var vals = ev.cov.notification.values();
    const v = (try vals.next()).?;
    var vr = tag.Reader.init(v.value);
    try testing.expectEqual(@as(f32, 73.25), (try vr.appValue()).real);
    try testing.expectEqual(@as(?transport.Received, null), try rig.device_ep.transport().recv(&peer.rx));

    // Confirmed: reported AND acknowledged.
    try peer.reply(rig.client_ep.address, .{ .confirmed_request = .{
        .invoke_id = 77,
        .service = .confirmed_cov_notification,
        .data = nw.written(),
    } });
    const ev2 = try c.poll(3);
    try testing.expectEqual(true, ev2.cov.confirmed);
    const ack = (try peer.recvApdu()).?;
    try testing.expectEqual(@as(u8, 77), ack.a.simple_ack.invoke_id);
    try testing.expectEqual(
        types.ConfirmedService.confirmed_cov_notification,
        ack.a.simple_ack.service,
    );
}

test "a confirmed request a client cannot serve is Rejected, not ignored" {
    var rig: Rig = .{};
    rig.wire();
    var c = DefaultClient.init(rig.client_ep.transport(), .{});
    var peer: Peer = .{ .tp = &rig.device_ep };

    try peer.reply(rig.client_ep.address, .{ .confirmed_request = .{
        .invoke_id = 5,
        .service = .read_property,
        .data = &.{},
    } });
    const ev = try c.poll(0);
    try testing.expectEqual(apdu.PduType.confirmed_request, ev.unhandled.pdu_type);
    const back = (try peer.recvApdu()).?;
    try testing.expectEqual(types.RejectReason.unrecognized_service, back.a.reject.reason);
}

test "a Forwarded-NPDU is attributed to the original sender, not the BBMD" {
    var rig: Rig = .{};
    rig.wire();
    var c = DefaultClient.init(rig.client_ep.transport(), .{});

    var body: [32]u8 = undefined;
    var w = tag.Writer.init(&body);
    try (service.IAm{
        .device = .{ .type = .device, .instance = 42 },
        .max_apdu_accepted = 480,
        .segmentation = .both,
        .vendor_id = 15,
    }).encode(&w);
    var a_buf: [64]u8 = undefined;
    const ab = try apdu.encode(
        .{ .unconfirmed_request = .{ .service = .i_am, .data = w.written() } },
        &a_buf,
    );
    var n_buf: [64]u8 = undefined;
    const nb = try npdu.encode(.{}, ab, &n_buf);
    var d_buf: [128]u8 = undefined;
    const origin: BipAddress = .{ .ip = .{ 198, 51, 100, 77 }, .port = 47808 };
    const d = try bvll.encode(.{ .forwarded_npdu = .{ .origin = origin, .npdu = nb } }, &d_buf);

    // The BBMD relays it.
    rig.client_ep.inject(rig.device_ep.address, d);
    const ev = try c.poll(0);
    try testing.expect(ev.i_am.from.eql(origin));
    try testing.expect(!ev.i_am.from.eql(rig.device_ep.address));
}

// Regression (audit W2 `bacnet` F5): a confirmed request whose encoded
// datagram exceeds the OLD 256-octet `Pending.datagram` cap, but stays well
// inside the negotiated 1476-octet max-APDU, must now succeed instead of
// `error.NoSpace` — the retry buffer is sized to `transport.max_datagram`
// (1500), matching what `sendConfirmed` already bounds the encoded datagram
// to via `bvll.wrap`.
test "F5: a ReadPropertyMultiple whose datagram exceeds the old 256-octet cap still sends" {
    var rig: Rig = .{};
    rig.wire();
    var c = DefaultClient.init(rig.client_ep.transport(), .{});
    var peer: Peer = .{ .tp = &rig.device_ep };

    const two_props = [_]service.PropertyReference{
        .{ .property = .present_value },
        .{ .property = .status_flags },
    };
    // 30 objects x 2 properties: comfortably past the old 256-byte ceiling
    // (each object costs roughly a dozen encoded bytes) while staying well
    // under both the 400-byte local RPM-body buffer and the new 1500-byte
    // datagram cap.
    var specs: [30]RpmSpec = undefined;
    for (&specs, 0..) |*s, i| {
        s.* = .{
            .object = .{ .type = .analog_input, .instance = @intCast(i) },
            .properties = &two_props,
        };
    }

    const id = try c.readPropertyMultiple(rig.device_ep.address, &specs, 0);

    const req = (try peer.recvApdu()).?;
    try testing.expectEqual(id, req.a.confirmed_request.invoke_id);
    // The whole point: the RPM body alone already exceeds what used to be
    // the entire datagram's ceiling.
    try testing.expect(req.a.confirmed_request.data.len > 256);

    // Every object round-trips — nothing was silently truncated to fit.
    var it = service.RpmRequestIterator.init(req.a.confirmed_request.data);
    var seen: usize = 0;
    while (try it.next()) |s| {
        try testing.expect(s.object.eql(.{ .type = .analog_input, .instance = @intCast(seen) }));
        seen += 1;
    }
    try testing.expectEqual(specs.len, seen);

    // And the pending transaction really did retain the full datagram for a
    // resend — not just accept the initial send.
    try testing.expectEqual(@as(usize, 1), c.pendingCount());
}

test "garbage from a stranger does not kill the poll loop" {
    var rig: Rig = .{};
    rig.wire();
    var c = DefaultClient.init(rig.client_ep.transport(), .{});

    const junk = [_][]const u8{
        &.{ 0x00, 0x00 }, // not BVLC
        &.{ 0x81, 0x0B, 0xFF, 0xFF, 0x01 }, // length lies
        &.{ 0x81, 0x0B, 0x00, 0x06, 0x01, 0x20 }, // NPDU promises a destination
        &.{ 0x81, 0x0A, 0x00, 0x08, 0x01, 0x00, 0x0C, 0x05 }, // segmented, truncated
        &.{ 0x81, 0xFF, 0x00, 0x04 }, // unknown BVLC function
        &.{ 0x81, 0x0B, 0x00, 0x07, 0x01, 0x00, 0xF0 }, // impossible PDU type
    };
    for (junk) |j| rig.client_ep.inject(.{ .ip = .{ 10, 0, 0, 1 } }, j);
    for (junk) |_| try testing.expectEqual(Event.none, try c.poll(0));
    try testing.expectEqual(Event.none, try c.poll(0));
}

test "ReadPropertyMultiple carries several objects in one request" {
    var rig: Rig = .{};
    rig.wire();
    var c = DefaultClient.init(rig.client_ep.transport(), .{});
    var peer: Peer = .{ .tp = &rig.device_ep };

    const id = try c.readPropertyMultiple(rig.device_ep.address, &.{
        .{
            .object = .{ .type = .analog_input, .instance = 5 },
            .properties = &.{
                .{ .property = .present_value },
                .{ .property = .status_flags },
            },
        },
        .{
            .object = .{ .type = .device, .instance = 599 },
            .properties = &.{.{ .property = .all }},
        },
    }, 0);

    const req = (try peer.recvApdu()).?;
    try testing.expectEqual(id, req.a.confirmed_request.invoke_id);
    var it = service.RpmRequestIterator.init(req.a.confirmed_request.data);
    const s1 = (try it.next()).?;
    try testing.expect(s1.object.eql(.{ .type = .analog_input, .instance = 5 }));
    var p1 = s1.properties();
    try testing.expectEqual(types.PropertyIdentifier.present_value, (try p1.next()).?.property);
    try testing.expectEqual(types.PropertyIdentifier.status_flags, (try p1.next()).?.property);
    const s2 = (try it.next()).?;
    try testing.expect(s2.object.eql(.{ .type = .device, .instance = 599 }));
    try testing.expectEqual(@as(?service.RpmRequestIterator.Spec, null), try it.next());

    // Answer with a value and a per-property error.
    var buf: [128]u8 = undefined;
    var w = tag.Writer.init(&buf);
    var b = service.RpmAckBuilder.init(&w);
    try b.object(.{ .type = .analog_input, .instance = 5 });
    var vbuf: [8]u8 = undefined;
    var vw = tag.Writer.init(&vbuf);
    try vw.appReal(72.5);
    try b.value(.present_value, null, vw.written());
    try b.accessError(.status_flags, null, .property, .unknown_property);
    try b.finish();
    try peer.reply(req.from, .{ .complex_ack = .{
        .invoke_id = id,
        .service = .read_property_multiple,
        .data = w.written(),
    } });

    const ev = try c.poll(1);
    var ait = service.RpmAckIterator.init(ev.complex_ack.data);
    var els = (try ait.next()).?.results();
    const e1 = (try els.next()).?;
    var er = tag.Reader.init(e1.outcome.value);
    try testing.expectEqual(@as(f32, 72.5), (try er.appValue()).real);
    const e2 = (try els.next()).?;
    try testing.expectEqual(types.ErrorCode.unknown_property, e2.outcome.access_error.code);
}

test "Who-Has by name and by id both go out as broadcasts" {
    var rig: Rig = .{};
    rig.wire();
    var c = DefaultClient.init(rig.client_ep.transport(), .{});
    var peer: Peer = .{ .tp = &rig.device_ep };

    try c.whoHasName("ZONE-TEMP", null, null);
    const r1 = (try peer.recvApdu()).?;
    const wh1 = try service.WhoHas.decode(r1.a.unconfirmed_request.data);
    try testing.expectEqualStrings("ZONE-TEMP", wh1.target.object_name);

    try c.whoHasId(.{ .type = .analog_input, .instance = 3 }, 1, 100);
    const r2 = (try peer.recvApdu()).?;
    const wh2 = try service.WhoHas.decode(r2.a.unconfirmed_request.data);
    try testing.expect(wh2.target.object_id.eql(.{ .type = .analog_input, .instance = 3 }));
    try testing.expectEqual(@as(?u32, 1), wh2.low);

    // And the answer comes back as an event.
    var body: [64]u8 = undefined;
    var w = tag.Writer.init(&body);
    try (service.IHave{
        .device = .{ .type = .device, .instance = 599 },
        .object = .{ .type = .analog_input, .instance = 3 },
        .object_name = "ZONE-TEMP",
    }).encode(&w);
    try peer.announce(.{ .unconfirmed_request = .{ .service = .i_have, .data = w.written() } });
    const ev = try c.poll(0);
    try testing.expectEqualStrings("ZONE-TEMP", ev.i_have.info.object_name);
}

test "ReadRange asks for a slice of a trend log" {
    var rig: Rig = .{};
    rig.wire();
    var c = DefaultClient.init(rig.client_ep.transport(), .{});
    var peer: Peer = .{ .tp = &rig.device_ep };

    _ = try c.readRange(
        rig.device_ep.address,
        .{ .type = .trend_log, .instance = 1 },
        .log_buffer,
        .{ .by_position = .{ .reference_index = 1, .count = 10 } },
        0,
    );
    const req = (try peer.recvApdu()).?;
    try testing.expectEqual(types.ConfirmedService.read_range, req.a.confirmed_request.service);
    const rr = try service.ReadRange.decode(req.a.confirmed_request.data);
    try testing.expectEqual(@as(i32, 10), rr.range.?.by_position.count);
}

// ── the TSM is keyed on (invoke id, peer address), not the id alone ─────────
//
// Base BACnet/IP is unauthenticated: any host that can put a UDP datagram on
// the client's port is a peer. Invoke ids are 8 bits wide and handed out
// sequentially, so a response that correlates on the id alone is a response an
// off-path guess can forge. Clause 5.4 keys a TSM entry on the pair, and
// `bacnet-stack`'s `tsm.c` compares the address before it touches the entry.
//
// Everything the impostor below sends is *well formed* — right BVLC framing,
// right PDU type, right service, right invoke id. The only thing wrong with it
// is who it came from.

/// A third host on the segment, and the fake device that speaks from it.
const Impostor = struct {
    ep: transport.LoopTransport = transport.LoopTransport.init(.{ .ip = .{ 192, 0, 2, 66 } }),

    fn join(self: *Impostor, rig: *Rig) Peer {
        rig.net.attach(&self.ep);
        return .{ .tp = &self.ep };
    }
};

/// A perfectly valid ReadPropertyAck body carrying `value`.
fn readPropertyAckBody(buf: []u8, value_buf: []u8, value: f32) ![]const u8 {
    var vw = tag.Writer.init(value_buf);
    try vw.appReal(value);
    var w = tag.Writer.init(buf);
    try (service.ReadPropertyAck{
        .object = .{ .type = .analog_input, .instance = 5 },
        .property = .present_value,
        .value = vw.written(),
    }).encode(&w);
    return w.written();
}

test "a forged ComplexACK from another host is not this transaction's answer" {
    var rig: Rig = .{};
    rig.wire();
    var imp: Impostor = .{};
    var impostor = imp.join(&rig);
    var c = DefaultClient.init(rig.client_ep.transport(), .{});
    var device: Peer = .{ .tp = &rig.device_ep };

    const id = try c.readProperty(
        rig.device_ep.address,
        .{ .type = .analog_input, .instance = 5 },
        .present_value,
        null,
        0,
    );
    const req = (try device.recvApdu()).?;
    try testing.expectEqual(id, req.a.confirmed_request.invoke_id);

    // The impostor answers first, with the id it guessed and a value of its
    // choosing.
    var ack_buf: [64]u8 = undefined;
    var val_buf: [8]u8 = undefined;
    try impostor.reply(rig.client_ep.address, .{ .complex_ack = .{
        .invoke_id = id,
        .service = .read_property,
        .data = try readPropertyAckBody(&ack_buf, &val_buf, -999.0),
    } });

    const ev = try c.poll(1);
    try testing.expectEqual(std.meta.Tag(Event).unhandled, std.meta.activeTag(ev));
    try testing.expectEqual(apdu.PduType.complex_ack, ev.unhandled.pdu_type);
    try testing.expect(ev.unhandled.from.eql(imp.ep.address));
    // The transaction the client actually opened is untouched.
    try testing.expectEqual(@as(usize, 1), c.pendingCount());
    try testing.expectEqual(@as(?u64, 2999), c.nextDeadline(1));

    // ... and the real device's answer still completes it, with the real value.
    var real_buf: [64]u8 = undefined;
    var real_val: [8]u8 = undefined;
    try device.reply(req.from, .{ .complex_ack = .{
        .invoke_id = id,
        .service = .read_property,
        .data = try readPropertyAckBody(&real_buf, &real_val, 72.5),
    } });
    const good = try c.poll(2);
    try testing.expectEqual(std.meta.Tag(Event).complex_ack, std.meta.activeTag(good));
    try testing.expectEqual(id, good.complex_ack.invoke_id);
    const ack = try service.ReadPropertyAck.decode(good.complex_ack.data);
    try testing.expectEqual(@as(f32, 72.5), (try ack.scalar()).real);
    try testing.expectEqual(@as(usize, 0), c.pendingCount());
}

test "no response PDU from a stranger can cancel an outstanding transaction" {
    // The other four completion PDUs: each one, sent from the wrong address
    // with the right invoke id, is a free transaction-cancel if the TSM
    // matches on the id alone.
    var rig: Rig = .{};
    rig.wire();
    var imp: Impostor = .{};
    var impostor = imp.join(&rig);
    // No retries, so the deadline below is the timeout rather than a resend.
    var c = DefaultClient.init(rig.client_ep.transport(), .{ .retries = 0 });
    var device: Peer = .{ .tp = &rig.device_ep };

    const id = try c.readProperty(
        rig.device_ep.address,
        .{ .type = .analog_input, .instance = 5 },
        .present_value,
        null,
        0,
    );
    _ = (try device.recvApdu()).?;

    const forgeries = [_]apdu.Apdu{
        .{ .simple_ack = .{ .invoke_id = id, .service = .read_property } },
        .{ .err = .{
            .invoke_id = id,
            .service = .read_property,
            .class = .object,
            .code = .unknown_object,
        } },
        .{ .reject = .{ .invoke_id = id, .reason = .undefined_enumeration } },
        .{ .abort = .{ .invoke_id = id, .reason = .other } },
    };
    const expected = [_]apdu.PduType{ .simple_ack, .err, .reject, .abort };
    for (forgeries, expected) |f, pdu_type| {
        try impostor.reply(rig.client_ep.address, f);
        const ev = try c.poll(1);
        try testing.expectEqual(std.meta.Tag(Event).unhandled, std.meta.activeTag(ev));
        try testing.expectEqual(pdu_type, ev.unhandled.pdu_type);
        try testing.expectEqual(@as(usize, 1), c.pendingCount());
    }

    // A forged *segmented* ComplexACK is likewise not this transaction's, so
    // the client does not tear the transaction down — nor send an Abort to a
    // host it has no transaction with.
    try impostor.reply(rig.client_ep.address, .{ .complex_ack = .{
        .invoke_id = id,
        .service = .read_property,
        .segment = .{ .sequence_number = 0, .window_size = 4, .more_follows = true },
        .data = &.{ 0x0C, 0x02, 0x00, 0x02, 0x57 },
    } });
    const ev = try c.poll(1);
    try testing.expectEqual(std.meta.Tag(Event).unhandled, std.meta.activeTag(ev));
    try testing.expectEqual(@as(usize, 1), c.pendingCount());
    try testing.expectEqual(@as(?transport.Received, null), try imp.ep.transport().recv(&impostor.rx));

    // The genuine device still owns the transaction, and still times it out.
    const ev_timeout = try c.poll(3000);
    try testing.expectEqual(std.meta.Tag(Event).timeout, std.meta.activeTag(ev_timeout));
    try testing.expectEqual(id, ev_timeout.timeout.invoke_id);
}

test "a stale response to an already-retired transaction is not a second answer" {
    // The same guard, arrived at from the other side: the peer address matches
    // but nothing is outstanding, because the answer already came.
    var rig: Rig = .{};
    rig.wire();
    var c = DefaultClient.init(rig.client_ep.transport(), .{});
    var device: Peer = .{ .tp = &rig.device_ep };

    const id = try c.readProperty(
        rig.device_ep.address,
        .{ .type = .analog_input, .instance = 5 },
        .present_value,
        null,
        0,
    );
    const req = (try device.recvApdu()).?;
    var buf: [64]u8 = undefined;
    var vbuf: [8]u8 = undefined;
    const body = try readPropertyAckBody(&buf, &vbuf, 72.5);
    try device.reply(req.from, .{ .complex_ack = .{
        .invoke_id = id,
        .service = .read_property,
        .data = body,
    } });
    try testing.expectEqual(std.meta.Tag(Event).complex_ack, std.meta.activeTag(try c.poll(1)));

    // A duplicate of the very same datagram — a retransmission, or a replay.
    try device.reply(req.from, .{ .complex_ack = .{
        .invoke_id = id,
        .service = .read_property,
        .data = body,
    } });
    const ev = try c.poll(2);
    try testing.expectEqual(std.meta.Tag(Event).unhandled, std.meta.activeTag(ev));
    try testing.expectEqual(apdu.PduType.complex_ack, ev.unhandled.pdu_type);
}

// ── fuzzing: a client with a segmented request in flight ────────────────────

const fuzzSeed = @import("testkit").fuzz.seedHex;
const fz = @import("fuzz_test.zig");

/// Whole datagrams from the device the client is talking to: SegmentACKs for
/// the request it is sending (in order, repeated, out of range), a segmented
/// ComplexACK, answers, aborts, event notifications.
const client_seeds = [_][]const u8{
    fuzzSeed("810a000a010041000004"), // positive server SegmentACK for segment 0
    fuzzSeed("810a000a010041000104"), // ... for segment 1
    fuzzSeed("810a000a010043000004"), // negative, naming segment 0
    fuzzSeed("810a000a01004300ff04"), // negative, naming a segment never sent
    fuzzSeed("810a000a010071000008"), // Abort(tsm_timeout) from the server
    fuzzSeed("810a000c01003c0000040c3e"), // first segment of a ComplexACK
    fuzzSeed("810a0009010020000f"), // SimpleACK
    fuzzSeed("810a002c010030001d0e0c0000000519032a05603e1905190019093f49005a05a06e2164216421c86f0f1901"), // GetEventInformation ACK
    fuzzSeed("810a00410100100309071c020002572c000000053e19053f4903596469057c00686f7489009901a900b903ce5e0c42b700001a04802c400000003c42b400005fcf"), // unconfirmed event notification
    fuzzSeed("810a004301040005010209071c020002572c000000053e19053f4903596469057c00686f7489009901a900b903ce5e0c42b700001a04802c400000003c42b400005fcf"), // confirmed one
};

test "fuzz: the client never crashes on arbitrary datagrams while it sends a segmented request" {
    try std.testing.fuzz({}, fuzzClientSmith, .{ .corpus = &client_seeds });
}

const fuzzClientMark = fz.Marker(enum { ran, nonempty, several });

fn fuzzClientSmith(_: void, smith: *std.testing.Smith) !void {
    try fuzzClient(std.testing.Smith, smith, std.testing.allocator);
}

fn fuzzClient(comptime S: type, src: *S, gpa: std.mem.Allocator) anyerror!void {
    _ = gpa;
    var rig: Rig = .{};
    rig.wire();
    var req: [512]u8 = undefined;
    var reasm: [96]u8 = undefined;
    var c = DefaultClient.init(rig.client_ep.transport(), .{
        .request_buffer = &req,
        .reassembly = &reasm,
        .segment_window = 2,
        .segment_timeout_ms = 50,
        .apdu_timeout_ms = 50,
        .retries = 1,
    });
    // A device that takes 128-octet APDUs and segments: the 400-octet request
    // goes out as four segments, two at a time.
    c.learnPeer(rig.device_ep.address, 128, .both);
    _ = c.sendConfirmed(rig.device_ep.address, .write_property_multiple, &@as([400]u8, @splat(0)), 0) catch return;

    var buf: [256]u8 = undefined;
    const len: usize = fz.drawInput(S, src, &buf, &client_seeds);
    fuzzClientMark.mark(.ran);
    if (len != 0) fuzzClientMark.mark(.nonempty);
    rig.client_ep.inject(rig.device_ep.address, buf[0..len]);
    _ = c.poll(1) catch {};
    const more = src.valueRangeAtMost(u8, 0, 3);
    if (more != 0) fuzzClientMark.mark(.several);
    for (0..more) |i| {
        const n = fz.drawInput(S, src, &buf, &client_seeds);
        rig.client_ep.inject(rig.device_ep.address, buf[0..n]);
        _ = c.poll(2 + @as(u64, i) * 40) catch {};
    }
}

test "fuzz driver: BACNET_FUZZ (fuzzClient)" {
    try fz.fuzz_driver.run(fuzzClient, .{ .prefix = "BACNET_FUZZ", .name = "bacnet-client-client" });
}

test "fuzz harness: fuzzClient, 400 seeds, reaches every outcome" {
    try fuzzClientMark.reach(fuzzClient, "bacnet-client-client", 400);
}

// ── tests: survivors of the second half of the whole-module mutation run ───
//
// Reassembly of a segmented response, segmentation of a request, the peer
// table. State is read from the client's own fields where the standard
// (clause 5.4) fixes what it must be; every expected value is written out by
// hand from the clause.

fn mbCSeg(peer: *Peer, to: BipAddress, inv: u8, seq: u8, window: u8, more: bool, data: []const u8) !void {
    try peer.reply(to, .{ .complex_ack = .{
        .invoke_id = inv,
        .service = .read_property,
        .segment = .{ .sequence_number = seq, .window_size = window, .more_follows = more },
        .data = data,
    } });
}

fn mbCAck(peer: *Peer, negative: bool, seq: u8, window: u8, inv: u8) !void {
    const r = (try peer.recvApdu()).?;
    const a = r.a.segment_ack;
    try testing.expectEqual(negative, a.negative);
    try testing.expect(!a.server);
    try testing.expectEqual(inv, a.invoke_id);
    try testing.expectEqual(seq, a.sequence_number);
    try testing.expectEqual(window, a.actual_window_size);
}

fn mbCDrain(peer: *Peer) void {
    while (peer.recvApdu() catch null) |_| {}
}

fn mbCNone(peer: *Peer) !void {
    try testing.expect((try peer.recvApdu()) == null);
}

test "mutBP client: the segments a reassembly buffer can honestly offer" {
    var big: [45 * 65]u8 = undefined;
    const Case = struct { len: usize, want: apdu.MaxSegments };
    const cases = [_]Case{
        .{ .len = 44, .want = .unspecified },
        .{ .len = 89, .want = .unspecified },
        .{ .len = 90, .want = .two },
        .{ .len = 179, .want = .two },
        .{ .len = 180, .want = .four },
        .{ .len = 359, .want = .four },
        .{ .len = 360, .want = .eight },
        .{ .len = 45 * 16 - 1, .want = .eight },
        .{ .len = 45 * 16, .want = .sixteen },
        .{ .len = 45 * 32 - 1, .want = .sixteen },
        .{ .len = 45 * 32, .want = .thirty_two },
        .{ .len = 45 * 64 - 1, .want = .thirty_two },
        .{ .len = 45 * 64, .want = .sixty_four },
        .{ .len = 45 * 65 - 1, .want = .sixty_four },
        .{ .len = 45 * 65, .want = .more_than_64 },
    };
    // 50 octets of APDU leave 45 per segment.
    for (cases) |cs| {
        try testing.expectEqual(cs.want, maxSegmentsFor(.{ .max_apdu = .up_to_50, .reassembly = big[0..cs.len] }));
    }
    try testing.expectEqual(apdu.MaxSegments.unspecified, maxSegmentsFor(.{ .max_apdu = .up_to_50 }));
    // A reserved code counts as 50.
    try testing.expectEqual(apdu.MaxSegments.two, maxSegmentsFor(.{ .max_apdu = @fromBackingInt(@intCast(9)), .reassembly = big[0..90] }));
}

test "mutBP client: the peer table, the request body buffer and the next deadline" {
    var rig: Rig = .{};
    rig.wire();
    var c = DefaultClient.init(rig.client_ep.transport(), .{ .apdu_timeout_ms = 5000 });
    const a1: BipAddress = .{ .ip = .{ 10, 0, 0, 1 } };
    c.learnPeer(a1, 10, .none);
    try testing.expectEqual(@as(u16, 50), c.peerCaps(a1).?.max_apdu);
    c.learnPeer(a1, 5000, .both);
    try testing.expectEqual(@as(u16, 1476), c.peerCaps(a1).?.max_apdu);
    // Sixteen peers are kept; the seventeenth replaces the oldest, nothing else.
    for (1..16) |i| c.learnPeer(.{ .ip = .{ 10, 0, 1, @intCast(i) } }, 480, .receive);
    try testing.expect(c.peerCaps(a1) != null);
    for (1..16) |i| try testing.expect(c.peerCaps(.{ .ip = .{ 10, 0, 1, @intCast(i) } }) != null);
    c.learnPeer(.{ .ip = .{ 10, 0, 1, 16 } }, 480, .receive);
    try testing.expect(c.peerCaps(a1) == null);
    for (1..17) |i| try testing.expect(c.peerCaps(.{ .ip = .{ 10, 0, 1, @intCast(i) } }) != null);

    // The scratch is used unless the caller's buffer is larger; a segmented request in flight owns it.
    var scratch: [64]u8 = undefined;
    var rb_eq: [64]u8 = undefined;
    var rb_big: [128]u8 = undefined;
    try testing.expectEqual(@intFromPtr(&scratch), @intFromPtr((try c.bodyBuf(&scratch)).ptr));
    c.config.request_buffer = &rb_eq;
    try testing.expectEqual(@intFromPtr(&scratch), @intFromPtr((try c.bodyBuf(&scratch)).ptr));
    c.config.request_buffer = &rb_big;
    try testing.expectEqual(@intFromPtr(&rb_big), @intFromPtr((try c.bodyBuf(&scratch)).ptr));
    c.sq.active = true;
    try testing.expectError(error.TooManyTransactions, c.bodyBuf(&scratch));
    c.sq.active = false;

    // The earliest of the outstanding deadlines, as a distance from now.
    const dev = rig.device_ep.address;
    const obj: ObjectId = .{ .type = .device, .instance = 599 };
    _ = try c.readProperty(dev, obj, .object_name, null, 1000);
    _ = try c.readProperty(dev, obj, .object_name, null, 0);
    try testing.expectEqual(@as(?u64, 3000), c.nextDeadline(2000));
    try testing.expectEqual(@as(?u64, 0), c.nextDeadline(5500));
}

test "mutBP client: reassembly: claimed segments, window, cadence, exact fit, overflow, timeout" {
    var rig: Rig = .{};
    rig.wire();
    var ep3 = transport.LoopTransport.init(.{ .ip = .{ 192, 0, 2, 3 } });
    rig.net.attach(&ep3);
    var peer: Peer = .{ .tp = &rig.device_ep };
    var other: Peer = .{ .tp = &ep3 };
    var reasm: [10]u8 = undefined;
    var c = DefaultClient.init(rig.client_ep.transport(), .{ .reassembly = &reasm, .segment_window = 2, .segment_timeout_ms = 100, .apdu_timeout_ms = 1000, .retries = 0 });
    const me = rig.client_ep.address;
    const dev = rig.device_ep.address;
    const obj: ObjectId = .{ .type = .device, .instance = 599 };

    // Transfer 1: segments of 3, 2, 2, 3 octets fill the buffer exactly; the sender offers 4, we agree on 2.
    const id0 = try c.readProperty(dev, obj, .object_list, null, 0);
    mbCDrain(&peer);
    // A segment under another invoke id, or from another host, belongs to nobody.
    try mbCSeg(&peer, me, id0 +% 1, 0, 4, true, "abc");
    try testing.expectEqual(apdu.PduType.complex_ack, (try c.poll(1)).unhandled.pdu_type);
    try mbCSeg(&other, me, id0, 0, 4, true, "abc");
    try testing.expectEqual(apdu.PduType.complex_ack, (try c.poll(1)).unhandled.pdu_type);
    try testing.expect(!c.rs.active);
    try mbCNone(&peer);
    try mbCSeg(&peer, me, id0, 0, 4, true, "abc");
    try testing.expect((try c.poll(2)) == .none);
    try testing.expectEqual(@as(u8, 2), c.rs.window);
    try mbCNone(&peer);
    // The first segment again while the transfer is open: out of order, a negative acknowledgement.
    try mbCSeg(&peer, me, id0, 0, 4, true, "abc");
    try testing.expect((try c.poll(3)) == .none);
    try mbCAck(&peer, true, 0, 2, id0);
    try testing.expectEqual(@as(usize, 3), c.rs.len);
    try mbCSeg(&peer, me, id0, 1, 4, true, "de");
    try testing.expect((try c.poll(4)) == .none);
    try mbCAck(&peer, false, 1, 2, id0);
    try mbCSeg(&peer, me, id0, 2, 4, true, "fg");
    try testing.expect((try c.poll(5)) == .none);
    try mbCNone(&peer);
    try mbCSeg(&peer, me, id0, 3, 4, false, "hij");
    const done = try c.poll(6);
    try testing.expectEqualStrings("abcdefghij", done.complex_ack.data);
    try mbCAck(&peer, false, 3, 2, id0);
    try testing.expect(!c.rs.active);
    try testing.expectEqual(@as(usize, 0), c.pendingCount());

    // A stale transfer record does not make a stray segment "ours": the next request reuses the
    // invoke id and the peer, and a segment in the middle is still refused.
    c.next_id = id0;
    const id1 = try c.readProperty(dev, obj, .object_list, null, 10);
    try testing.expectEqual(id0, id1);
    mbCDrain(&peer);
    try mbCSeg(&peer, me, id1, 2, 4, true, "x");
    try testing.expectEqual(apdu.PduType.complex_ack, (try c.poll(11)).unhandled.pdu_type);
    try testing.expectEqual(types.AbortReason.invalid_apdu_in_this_state, (try peer.recvApdu()).?.a.abort.reason);
    try testing.expect(!c.rs.active);

    // Windows: 1 offered gives 1, 0 offered gives 1.
    for ([_]u8{ 1, 0 }) |w| {
        c.rs.active = false;
        try mbCSeg(&peer, me, id1, 0, w, true, "abc");
        try testing.expect((try c.poll(12)) == .none);
        try testing.expectEqual(@as(u8, 1), c.rs.window);
        try mbCAck(&peer, false, 0, 1, id1);
    }
    // ... and the transfer goes on to its last segment.
    try mbCSeg(&peer, me, id1, 1, 1, false, "de");
    try testing.expectEqualStrings("abcde", (try c.poll(13)).complex_ack.data);
    mbCDrain(&peer);

    // A second request of the same peer is not this transfer: a segment of it in the middle is refused.
    const id2 = try c.readProperty(dev, obj, .object_list, null, 20);
    const id3 = try c.readProperty(dev, obj, .object_list, null, 20);
    mbCDrain(&peer);
    try mbCSeg(&peer, me, id2, 0, 4, true, "abc");
    _ = try c.poll(21);
    try mbCSeg(&peer, me, id3, 3, 4, true, "x");
    try testing.expectEqual(apdu.PduType.complex_ack, (try c.poll(22)).unhandled.pdu_type);
    try testing.expectEqual(types.AbortReason.invalid_apdu_in_this_state, (try peer.recvApdu()).?.a.abort.reason);
    // A request to another host that happens to carry the same invoke id is not it either.
    const id4 = try c.readProperty(ep3.address, obj, .object_list, null, 23);
    for (&c.pending) |*p| {
        if (p.active and p.invoke_id == id4) p.invoke_id = id2;
    }
    mbCDrain(&peer);
    mbCDrain(&other);
    try mbCSeg(&other, me, id2, 3, 4, true, "x");
    try testing.expectEqual(apdu.PduType.complex_ack, (try c.poll(24)).unhandled.pdu_type);
    try testing.expectEqual(types.AbortReason.invalid_apdu_in_this_state, (try other.recvApdu()).?.a.abort.reason);
    try testing.expect(c.rs.peer.eql(dev));

    // Silence: measured from the last segment, expires at exactly the timeout, and says which request.
    for (&c.pending) |*p| p.active = false;
    c.rs.active = false;
    c.next_id = 50;
    const id5 = try c.readProperty(dev, obj, .object_list, null, 1000);
    const id6 = try c.readProperty(dev, obj, .object_list, null, 1000);
    mbCDrain(&peer);
    try mbCSeg(&peer, me, id5, 0, 4, true, "abc");
    _ = try c.poll(1000);
    try mbCSeg(&peer, me, id5, 1, 4, true, "de");
    _ = try c.poll(1060);
    try mbCAck(&peer, false, 1, 2, id5);
    for (c.pending) |p| {
        if (p.active and p.invoke_id == id5) try testing.expectEqual(@as(u64, 1160), p.deadline_ms);
        if (p.active and p.invoke_id == id6) try testing.expectEqual(@as(u64, 2000), p.deadline_ms);
    }
    try testing.expect((try c.poll(1159)) == .none);
    try testing.expect(c.rs.active);
    const to = try c.poll(1160);
    try testing.expectEqual(id5, to.timeout.invoke_id);
    try testing.expectEqual(types.ConfirmedService.read_property, to.timeout.svc);
    try testing.expect(!c.rs.active);
    try testing.expectEqual(@as(usize, 1), c.pendingCount());

    // Overflow: the second segment does not fit what is left; Abort, and the transaction is over.
    const id7 = try c.readProperty(dev, obj, .object_list, null, 1200);
    mbCDrain(&peer);
    try mbCSeg(&peer, me, id7, 0, 4, true, "abcdef");
    _ = try c.poll(1201);
    try mbCSeg(&peer, me, id7, 1, 4, true, "ghijkl");
    const ov = try c.poll(1202);
    try testing.expectEqual(id7, ov.segmented_response.invoke_id);
    try testing.expectEqual(types.AbortReason.buffer_overflow, (try peer.recvApdu()).?.a.abort.reason);
    try testing.expect(!c.rs.active);
    for (c.pending) |p| try testing.expect(!(p.active and p.invoke_id == id7));
}

test "mutBP client: a segmented request: the size it takes to segment, segment size, window and acknowledgements" {
    var rig: Rig = .{};
    rig.wire();
    var ep3 = transport.LoopTransport.init(.{ .ip = .{ 192, 0, 2, 3 } });
    rig.net.attach(&ep3);
    var peer: Peer = .{ .tp = &rig.device_ep };
    var rb: [400]u8 = undefined;
    var c = DefaultClient.init(rig.client_ep.transport(), .{ .request_buffer = &rb, .segment_window = 2, .retries = 1, .segment_timeout_ms = 100, .apdu_timeout_ms = 1000 });
    const me = rig.client_ep.address;
    const dev = rig.device_ep.address;
    c.learnPeer(dev, 128, .receive);
    var body: [401]u8 = @splat(0x11);
    const svc: types.ConfirmedService = .write_property_multiple;

    // 4 octets of header and 124 of body just fit 128: one plain request; 125 do not: two segments of 122 and 3.
    const plain = try c.sendConfirmed(dev, svc, body[0..124], 0);
    var r = (try peer.recvApdu()).?;
    try testing.expect(r.a.confirmed_request.segment == null);
    try testing.expectEqual(@as(usize, 124), r.a.confirmed_request.data.len);
    try peer.reply(me, .{ .simple_ack = .{ .invoke_id = plain, .service = svc } });
    _ = try c.poll(0);
    _ = try c.sendConfirmed(dev, svc, body[0..125], 0);
    r = (try peer.recvApdu()).?;
    const first = r.a.confirmed_request;
    try testing.expectEqual(@as(u8, 0), first.segment.?.sequence_number);
    try testing.expect(first.segment.?.more_follows);
    try testing.expectEqual(@as(usize, 122), first.data.len);
    // No reassembly buffer: the peer is told it may not segment its answer.
    try testing.expect(!first.segmented_response_accepted);
    try testing.expectEqual(apdu.MaxSegments.unspecified, first.max_segments);
    r = (try peer.recvApdu()).?;
    try testing.expectEqual(@as(u8, 1), r.a.confirmed_request.segment.?.sequence_number);
    try testing.expect(!r.a.confirmed_request.segment.?.more_follows);
    try testing.expectEqual(@as(usize, 3), r.a.confirmed_request.data.len);
    try mbCNone(&peer);
    c.sq.active = false;
    for (&c.pending) |*p| p.active = false;

    // 400 octets: four segments, the window of 2 sends two; the timers and the retry budget are armed.
    const id = try c.sendConfirmed(dev, svc, body[0..400], 1000);
    var n: usize = 0;
    while (try peer.recvApdu()) |x| {
        try testing.expectEqual(@as(u8, 2), x.a.confirmed_request.segment.?.window_size);
        n += 1;
    }
    try testing.expectEqual(@as(usize, 2), n);
    try testing.expect(c.sq.active and !c.sq.awaiting);
    try testing.expectEqual(@as(u16, 4), c.sq.total);
    try testing.expectEqual(@as(u8, 1), c.sq.retries_left);
    try testing.expectEqual(@as(u64, 1100), c.sq.deadline_ms);
    for (c.pending) |p| {
        if (p.active) {
            try testing.expect(p.segmented);
            try testing.expectEqual(@as(u64, 1100), p.deadline_ms);
        }
    }
    // The window is resent whole at its deadline, once.
    _ = try c.poll(1100);
    n = 0;
    while (try peer.recvApdu()) |x| : (n += 1) try testing.expectEqual(@as(u8, @intCast(n)), x.a.confirmed_request.segment.?.sequence_number);
    try testing.expectEqual(@as(usize, 2), n);
    try testing.expectEqual(@as(u8, 0), c.sq.retries_left);

    // Acknowledgements that cannot be right change nothing: wrong sender flag, wrong invoke id, wrong host,
    // a segment never sent, one already acknowledged.
    try peer.reply(me, .{ .segment_ack = .{ .server = false, .invoke_id = id, .sequence_number = 1, .actual_window_size = 1 } });
    try testing.expectEqual(apdu.PduType.segment_ack, (try c.poll(1110)).unhandled.pdu_type);
    try peer.reply(me, .{ .segment_ack = .{ .server = true, .invoke_id = id +% 1, .sequence_number = 1, .actual_window_size = 1 } });
    try testing.expectEqual(apdu.PduType.segment_ack, (try c.poll(1110)).unhandled.pdu_type);
    var other: Peer = .{ .tp = &ep3 };
    try other.reply(me, .{ .segment_ack = .{ .server = true, .invoke_id = id, .sequence_number = 1, .actual_window_size = 1 } });
    try testing.expectEqual(apdu.PduType.segment_ack, (try c.poll(1110)).unhandled.pdu_type);
    try peer.reply(me, .{ .segment_ack = .{ .server = true, .invoke_id = id, .sequence_number = 3, .actual_window_size = 1 } });
    try testing.expect((try c.poll(1110)) == .none);
    try testing.expectEqual(@as(u16, 0), c.sq.base);
    try mbCNone(&peer);

    // Acknowledged up to segment 1 with a window of 1: only segment 2 goes out; the retry budget is whole again.
    try peer.reply(me, .{ .segment_ack = .{ .server = true, .invoke_id = id, .sequence_number = 1, .actual_window_size = 0 } });
    try testing.expect((try c.poll(1120)) == .none);
    try testing.expectEqual(@as(u16, 2), c.sq.base);
    try testing.expectEqual(@as(u8, 1), c.sq.window);
    try testing.expectEqual(@as(u8, 1), c.sq.retries_left);
    try testing.expectEqual(@as(u64, 1220), c.sq.deadline_ms);
    r = (try peer.recvApdu()).?;
    try testing.expectEqual(@as(u8, 2), r.a.confirmed_request.segment.?.sequence_number);
    try mbCNone(&peer);
    // The same acknowledgement again is stale.
    try peer.reply(me, .{ .segment_ack = .{ .server = true, .invoke_id = id, .sequence_number = 0, .actual_window_size = 1 } });
    try testing.expect((try c.poll(1121)) == .none);
    try testing.expectEqual(@as(u16, 2), c.sq.base);
    // A negative acknowledgement naming the segment just before the base: go back to it.
    try peer.reply(me, .{ .segment_ack = .{ .negative = true, .server = true, .invoke_id = id, .sequence_number = 1, .actual_window_size = 4 } });
    try testing.expect((try c.poll(1122)) == .none);
    try testing.expectEqual(@as(u8, 2), c.sq.window);
    n = 0;
    while (try peer.recvApdu()) |_| n += 1;
    try testing.expectEqual(@as(usize, 2), n);
    // An acknowledgement of everything sent opens the next window (the window offered is capped at ours).
    try peer.reply(me, .{ .segment_ack = .{ .server = true, .invoke_id = id, .sequence_number = 3, .actual_window_size = 0 } });
    try testing.expect((try c.poll(1130)) == .none);
    try testing.expect(c.sq.awaiting);
    try testing.expectEqual(@as(u16, 4), c.sq.base);
    // A repeated acknowledgement of the last segment does not postpone the wait for the answer.
    try peer.reply(me, .{ .segment_ack = .{ .server = true, .invoke_id = id, .sequence_number = 3, .actual_window_size = 1 } });
    _ = try c.poll(1140);
    try testing.expectEqual(@as(u64, 2130), c.sq.deadline_ms);
    // Everything acknowledged: now only the answer is awaited, for a whole APDU timeout, and silence is a timeout.
    try testing.expectEqual(@as(u64, 2130), c.sq.deadline_ms);
    for (c.pending) |p| {
        if (p.active and p.invoke_id == id) try testing.expectEqual(@as(u64, 2130), p.deadline_ms);
    }
    try testing.expectEqual(@as(?u64, 1000), c.nextDeadline(1130));
    const t = try c.poll(2130);
    try testing.expectEqual(id, t.timeout.invoke_id);
    try testing.expectEqual(@as(usize, 0), c.pendingCount());
    try testing.expect(!c.sq.active);
    // A late acknowledgement belongs to nobody.
    try peer.reply(me, .{ .segment_ack = .{ .server = true, .invoke_id = id, .sequence_number = 3, .actual_window_size = 1 } });
    try testing.expectEqual(apdu.PduType.segment_ack, (try c.poll(2131)).unhandled.pdu_type);
}

test "mutBP client: a segmented request: a window sent twice, windows and flags of the header" {
    var rig: Rig = .{};
    rig.wire();
    var peer: Peer = .{ .tp = &rig.device_ep };
    var rb: [400]u8 = undefined;
    var reasm: [4096]u8 = undefined;
    var body: [401]u8 = @splat(0x22);
    const dev = rig.device_ep.address;
    const svc: types.ConfirmedService = .write_property_multiple;

    // A configured window of 200 is announced as 127; with a reassembly buffer the peer may segment its answer.
    var c = DefaultClient.init(rig.client_ep.transport(), .{ .request_buffer = &rb, .segment_window = 200, .reassembly = &reasm, .retries = 0, .segment_timeout_ms = 100 });
    c.learnPeer(dev, 128, .both);
    _ = try c.sendConfirmed(dev, svc, body[0..400], 0);
    var r = (try peer.recvApdu()).?;
    try testing.expectEqual(@as(u8, 127), r.a.confirmed_request.segment.?.window_size);
    try testing.expect(r.a.confirmed_request.segmented_response_accepted);
    mbCDrain(&peer);
    // retries 0: the first unacknowledged window is the last.
    const t = try c.poll(100);
    try testing.expectEqual(svc, t.timeout.svc);
    try testing.expectEqual(@as(usize, 0), c.pendingCount());
    try testing.expect(!c.sq.active);

    // A configured window of 0 is announced as 1.
    var c0 = DefaultClient.init(rig.client_ep.transport(), .{ .request_buffer = &rb, .segment_window = 0 });
    c0.learnPeer(dev, 128, .both);
    _ = try c0.sendConfirmed(dev, svc, body[0..400], 0);
    r = (try peer.recvApdu()).?;
    try testing.expectEqual(@as(u8, 1), r.a.confirmed_request.segment.?.window_size);
    mbCDrain(&peer);

    // Who may segment: not a peer that cannot receive, nor one that only transmits, nor while another is in flight.
    var c2 = DefaultClient.init(rig.client_ep.transport(), .{ .request_buffer = &rb });
    c2.learnPeer(dev, 128, .none);
    try testing.expectError(error.RequestTooLarge, c2.sendConfirmed(dev, svc, body[0..400], 0));
    c2.learnPeer(dev, 128, .transmit);
    try testing.expectError(error.RequestTooLarge, c2.sendConfirmed(dev, svc, body[0..400], 0));
    c2.learnPeer(dev, 128, .receive);
    c2.sq.active = true;
    try testing.expectError(error.RequestTooLarge, c2.sendConfirmed(dev, svc, body[0..400], 0));
    c2.sq.active = false;
    // The body may be the request buffer itself (no copy), exactly as long as the buffer.
    @memset(&rb, 0x33);
    _ = try c2.sendConfirmed(dev, svc, rb[0..400], 0);
    r = (try peer.recvApdu()).?;
    try testing.expectEqual(@as(usize, 122), r.a.confirmed_request.data.len);
    try testing.expectEqual(@as(u8, 0x33), r.a.confirmed_request.data[0]);
    mbCDrain(&peer);
    c2.sq.active = false;
    for (&c2.pending) |*p| p.active = false;
    // A body outside the buffer as long as the buffer is accepted and copied; one octet more is refused.
    _ = try c2.sendConfirmed(dev, svc, body[0..400], 0);
    r = (try peer.recvApdu()).?;
    try testing.expectEqual(@as(u8, 0x11 + 0x11), r.a.confirmed_request.data[0]);
    mbCDrain(&peer);
    c2.sq.active = false;
    try testing.expectError(error.RequestTooLarge, c2.sendConfirmed(dev, svc, body[0..401], 0));

    // 255 segments are the most a request may have: 255 * 122 octets go, one octet more does not.
    var huge: [255 * 122 + 1]u8 = undefined;
    var c3 = DefaultClient.init(rig.client_ep.transport(), .{ .request_buffer = &huge });
    c3.learnPeer(dev, 128, .receive);
    _ = try c3.sendConfirmed(dev, svc, huge[0 .. 255 * 122], 0);
    try testing.expectEqual(@as(u16, 255), c3.sq.total);
    mbCDrain(&peer);
    c3.sq.active = false;
    try testing.expectError(error.RequestTooLarge, c3.sendConfirmed(dev, svc, huge[0 .. 255 * 122 + 1], 0));
}

test "mutBP client: the expiry of a segmented request whose state went missing, and of a plain one" {
    var rig: Rig = .{};
    rig.wire();
    var peer: Peer = .{ .tp = &rig.device_ep };
    var rb: [400]u8 = undefined;
    var body: [400]u8 = @splat(0x44);
    const dev = rig.device_ep.address;
    const svc: types.ConfirmedService = .write_property_multiple;

    // sq inactive though the request is pending (as after a restart of the sender): the request is dropped, silently.
    // sq active under another invoke id: the same.
    for ([_]u8{ 0, 1 }) |kind| {
        var c = DefaultClient.init(rig.client_ep.transport(), .{ .request_buffer = &rb, .segment_window = 2, .segment_timeout_ms = 100, .retries = 3 });
        c.learnPeer(dev, 128, .receive);
        _ = try c.sendConfirmed(dev, svc, &body, 0);
        mbCDrain(&peer);
        if (kind == 0) c.sq.active = false else c.sq.invoke_id +%= 1;
        try testing.expect((try c.poll(100)) == .none);
        try testing.expectEqual(@as(usize, 0), c.pendingCount());
        try testing.expectEqual(@as(usize, 0), try mbCCount(&peer));
    }

    // Unacknowledged with retries left: a resend that is not an event; at the end a timeout, and nothing outstanding.
    var c = DefaultClient.init(rig.client_ep.transport(), .{ .request_buffer = &rb, .segment_window = 2, .segment_timeout_ms = 100, .retries = 1 });
    c.learnPeer(dev, 128, .receive);
    const id = try c.sendConfirmed(dev, svc, &body, 0);
    mbCDrain(&peer);
    try testing.expect((try c.poll(100)) == .none);
    try testing.expectEqual(@as(usize, 2), try mbCCount(&peer));
    try testing.expectEqual(@as(u16, 0), c.sq.next - 2);
    const t = try c.poll(200);
    try testing.expectEqual(id, t.timeout.invoke_id);
    try testing.expectEqual(@as(usize, 0), c.pendingCount());
    try testing.expect(!c.sq.active);

    // A plain request is resent byte for byte, and its next deadline is a whole timeout away.
    var c1 = DefaultClient.init(rig.client_ep.transport(), .{ .apdu_timeout_ms = 1000, .retries = 1 });
    const obj: ObjectId = .{ .type = .device, .instance = 599 };
    const id1 = try c1.readProperty(dev, obj, .object_name, null, 0);
    const first = (try peer.recvApdu()).?.a.confirmed_request;
    var keep: [64]u8 = undefined;
    @memcpy(keep[0..first.data.len], first.data);
    const klen = first.data.len;
    try testing.expect((try c1.poll(1000)) == .none);
    const again = (try peer.recvApdu()).?.a.confirmed_request;
    try testing.expectEqual(id1, again.invoke_id);
    try testing.expectEqualSlices(u8, keep[0..klen], again.data);
    try testing.expectEqual(@as(?u64, 1000), c1.nextDeadline(1000));
    try testing.expectEqual(id1, (try c1.poll(2000)).timeout.invoke_id);
}

fn mbCCount(peer: *Peer) !usize {
    var n: usize = 0;
    while (try peer.recvApdu()) |_| n += 1;
    return n;
}

test "mutBP client: a segmented request from a device, invoke ids that are free again, a retired answer leaves the other transfer" {
    var rig: Rig = .{};
    rig.wire();
    var peer: Peer = .{ .tp = &rig.device_ep };
    const me = rig.client_ep.address;
    const dev = rig.device_ep.address;
    const obj: ObjectId = .{ .type = .device, .instance = 599 };
    var rb: [400]u8 = undefined;
    var c = DefaultClient.init(rig.client_ep.transport(), .{ .request_buffer = &rb });

    // A confirmed request that is itself segmented is refused with an Abort, whatever the service.
    try peer.reply(me, .{ .confirmed_request = .{
        .invoke_id = 9,
        .service = .confirmed_cov_notification,
        .segment = .{ .sequence_number = 0, .window_size = 1, .more_follows = true },
        .data = &.{0},
    } });
    try testing.expectEqual(@as(u8, 9), (try c.poll(0)).segmented_response.invoke_id);
    try testing.expectEqual(types.AbortReason.segmentation_not_supported, (try peer.recvApdu()).?.a.abort.reason);

    // A slot that was answered is free: its invoke id comes round again when the counter does.
    const a = try c.readProperty(dev, obj, .object_name, null, 0);
    mbCDrain(&peer);
    try peer.reply(me, .{ .complex_ack = .{ .invoke_id = a, .service = .read_property, .data = &.{0} } });
    _ = try c.poll(1);
    c.next_id = a;
    try testing.expectEqual(a, try c.readProperty(dev, obj, .object_name, null, 2));
    mbCDrain(&peer);
    for (&c.pending) |*p| p.active = false;

    // Answering a plain request does not end a segmented one in flight.
    c.learnPeer(dev, 128, .receive);
    var body: [400]u8 = @splat(0x55);
    const seg_id = try c.sendConfirmed(dev, .write_property_multiple, &body, 10);
    const plain = try c.readProperty(dev, obj, .object_name, null, 10);
    mbCDrain(&peer);
    try peer.reply(me, .{ .complex_ack = .{ .invoke_id = plain, .service = .read_property, .data = &.{0} } });
    try testing.expect((try c.poll(11)) == .complex_ack);
    try testing.expect(c.sq.active);
    try testing.expectEqual(seg_id, c.sq.invoke_id);
}

test "mutBU client: an inactive transaction claims no segments; a segment moves the deadline of its own peer's transaction only" {
    var rig: Rig = .{};
    rig.wire();
    var ep3 = transport.LoopTransport.init(.{ .ip = .{ 192, 0, 2, 3 } });
    rig.net.attach(&ep3);
    var peer: Peer = .{ .tp = &rig.device_ep };
    var other: Peer = .{ .tp = &ep3 };
    var reasm: [10]u8 = undefined;
    var c = DefaultClient.init(rig.client_ep.transport(), .{ .reassembly = &reasm, .segment_window = 2, .segment_timeout_ms = 100, .apdu_timeout_ms = 1000, .retries = 0 });
    const me = rig.client_ep.address;
    const dev = rig.device_ep.address;
    const obj: ObjectId = .{ .type = .device, .instance = 599 };

    // The request is no longer outstanding (its slot kept the id and the peer): its segments are strays.
    const id0 = try c.readProperty(dev, obj, .object_list, null, 0);
    mbCDrain(&peer);
    for (&c.pending) |*p| {
        if (p.active and p.invoke_id == id0) p.active = false;
    }
    try mbCSeg(&peer, me, id0, 0, 4, true, "abc");
    try testing.expectEqual(apdu.PduType.complex_ack, (try c.poll(1)).unhandled.pdu_type);
    try testing.expect(!c.rs.active);

    // Two transactions to different hosts that carry the same invoke id.
    for (&c.pending) |*p| p.active = false;
    const ida = try c.readProperty(dev, obj, .object_list, null, 100);
    const idb = try c.readProperty(ep3.address, obj, .object_list, null, 100);
    for (&c.pending) |*p| {
        if (p.active and p.invoke_id == idb) p.invoke_id = ida;
    }
    mbCDrain(&peer);
    mbCDrain(&other);
    try mbCSeg(&peer, me, ida, 0, 4, true, "abc");
    try testing.expect((try c.poll(150)) == .none);
    var seen: usize = 0;
    for (c.pending) |p| {
        if (!p.active) continue;
        seen += 1;
        // The peer that sent the segment: now + segment timeout; the other one keeps its own.
        try testing.expectEqual(@as(u64, if (p.peer.eql(dev)) 250 else 1100), p.deadline_ms);
    }
    try testing.expectEqual(@as(usize, 2), seen);
}
