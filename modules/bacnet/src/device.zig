// SPDX-License-Identifier: MIT

//! A BACnet/IP **device** (responder): a small object database that answers
//! discovery, property reads and writes, and change-of-value subscriptions.
//! Stand one up per simulated device for fleet simulation, or in front of real
//! data to expose it to a building-management system.
//!
//! Same shape as the client and for the same reasons: **no clock, no thread,
//! no socket**. `poll(now_ms)` reads at most one datagram, answers it, and
//! reports what it did; subscription lifetimes and COV re-notification are
//! driven by the `now_ms` the caller supplies.
//!
//! What it deliberately does not do:
//!
//! * **It segments only when told to** (`Config.segmented_responses`, off by
//!   default). Without it the Device object advertises
//!   `segmentation_supported = none` and a request whose answer would
//!   overflow the peer's `max-APDU-length-accepted` gets
//!   `Abort(buffer_overflow)`, which is what clause 5.4 prescribes: it fails
//!   cleanly rather than silently truncating. With it, such an answer goes out
//!   as a segmented ComplexACK to a requester that accepts them.
//! * **It reassembles a segmented request only with a buffer**
//!   (`Config.reassembly`); without one it answers
//!   `Abort(segmentation_not_supported)`.
//! * **It has no persistence and no allocator.** The object table is the
//!   caller's slice; property values live in it.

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
const PropertyIdentifier = types.PropertyIdentifier;
const Transport = transport.Transport;

pub const Error = tag.Error || apdu.Error || service.Error || bvll.Error ||
    npdu.Error || transport.TransportError;

/// A property value the device can store and serve. `raw` is the escape
/// hatch: pre-encoded tagged octets for anything richer than a primitive (an
/// array, a constructed type, a priority array).
/// How one element of a standard BACnetARRAY sits in its tagged octets: one
/// datum (an application value, or a CHOICE such as BACnetTimeStamp: one
/// tagged alternative), or a SEQUENCE of context-tagged fields whose tag
/// numbers rise within the element and start again with the next one.
const ArrayShape = enum { datum, sequence };

/// The BACnetARRAY properties (ASHRAE 135) a device may store as `.raw`, with
/// the shape of one element; null = not an array, so an array index on it is
/// PROPERTY_IS_NOT_AN_ARRAY. `alarm_values` / `fault_values` are BACnetLISTs.
fn arrayShape(id: types.PropertyIdentifier) ?ArrayShape {
    return switch (id) {
        .object_list,
        .structured_object_list,
        .configuration_files,
        .action,
        .action_text,
        .priority_array,
        .priority,
        .event_time_stamps,
        .event_message_texts,
        .event_message_texts_config,
        .subordinate_annotations,
        .state_text,
        .weekly_schedule,
        => .datum,
        // BACnetSpecialEvent, BACnetDeviceObjectReference.
        .exception_schedule, .subordinate_list => .sequence,
        else => null,
    };
}

const ArrayAt = union(enum) { count: u32, element: []const u8, out_of_range };

const Refusal = struct { class: types.ErrorClass, code: types.ErrorCode };

/// Writes the value of `p` into `vw`, or with `index` one element of it
/// (ReadProperty and ReadPropertyMultiple alike): 0 is the element count,
/// 1..n one element (ASHRAE 135 clause 15.5.1.1.3). An index is honoured on a
/// priority array and on a `.raw` value of a property the standard defines as
/// a BACnetARRAY; anywhere else it is refused, never ignored.
fn encodeIndexed(p: *const Property, index: ?u32, vw: *tag.Writer) !?Refusal {
    const ix = index orelse {
        try p.value.encode(vw);
        return null;
    };
    switch (p.value) {
        .priority_array => |slots| {
            if (ix == 0) {
                try vw.appUnsigned(16);
            } else if (ix <= 16) {
                if (slots[ix - 1]) |v| try v.encode(vw) else try vw.appNull();
            } else return .{ .class = .property, .code = .invalid_array_index };
        },
        .raw => |raw| {
            const shape = arrayShape(p.id) orelse
                return .{ .class = .property, .code = .property_is_not_an_array };
            // A raw array the device cannot walk is its own problem.
            const at = rawArrayElement(raw, shape, ix) catch
                return .{ .class = .device, .code = .operational_problem };
            switch (at) {
                .count => |n| try vw.appUnsigned(n),
                .element => |e| try vw.raw(e),
                .out_of_range => return .{ .class = .property, .code = .invalid_array_index },
            }
        },
        else => return .{ .class = .property, .code = .property_is_not_an_array },
    }
    return null;
}

/// With `index` 0 the number of elements of the raw array, else element
/// `index` (1-based) as its tagged octets. A malformed array is an error.
fn rawArrayElement(raw: []const u8, shape: ArrayShape, index: u32) tag.Error!ArrayAt {
    var r = tag.Reader.init(raw);
    var n: u32 = 0;
    while (!r.atEnd()) {
        const start = r.pos;
        var last = (try r.peek()).number;
        try r.skip();
        if (shape == .sequence) {
            while (!r.atEnd()) {
                const t = try r.peek();
                if (t.class != .context or t.number <= last) break;
                last = t.number;
                try r.skip();
            }
        }
        n += 1;
        if (n == index) return .{ .element = raw[start..r.pos] };
    }
    return if (index == 0) .{ .count = n } else .out_of_range;
}

pub const Value = union(enum) {
    null,
    boolean: bool,
    unsigned: u32,
    signed: i32,
    real: f32,
    double: f64,
    enumerated: u32,
    /// UTF-8; the encoding octet is added on the wire.
    string: []const u8,
    bit_string: struct { unused_bits: u3 = 0, bytes: []const u8 },
    object_id: ObjectId,
    /// Already-tagged octets, emitted verbatim.
    raw: []const u8,
    /// A commandable property's priority array: sixteen slots, `null` for
    /// "no command at this priority", encoded as an array of
    /// `BACnetPriorityValue` (a Null or the value's own application tag). The
    /// slots are those of the sibling property that carries
    /// `Property.priority_slots` (the same pointer).
    priority_array: *const [16]?Value,

    pub fn encode(self: Value, w: *tag.Writer) tag.Error!void {
        switch (self) {
            .null => try w.appNull(),
            .boolean => |b| try w.appBool(b),
            .unsigned => |u| try w.appUnsigned(u),
            .signed => |i| try w.appSigned(i),
            .real => |r| try w.appReal(r),
            .double => |d| try w.appDouble(d),
            .enumerated => |e| try w.appEnumerated(e),
            .string => |s| try w.appString(s),
            .bit_string => |b| try w.appBitString(.{
                .unused_bits = b.unused_bits,
                .bytes = b.bytes,
            }),
            .object_id => |o| try w.appObjectId(o),
            .raw => |r| try w.raw(r),
            .priority_array => |slots| for (slots) |slot| {
                if (slot) |v| try v.encode(w) else try w.appNull();
            },
        }
    }

    /// Parses an incoming WriteProperty value into the same shape, so a write
    /// can be type-checked against what is already stored. Returns null for
    /// anything this union does not model.
    pub fn parse(bytes: []const u8) ?Value {
        var r = tag.Reader.init(bytes);
        const v = r.appValue() catch return null;
        if (!r.atEnd()) return null;
        return switch (v) {
            .null => .null,
            .boolean => |b| .{ .boolean = b },
            .unsigned => |u| if (u <= std.math.maxInt(u32)) .{ .unsigned = @intCast(u) } else null,
            .signed => |i| if (i >= std.math.minInt(i32) and i <= std.math.maxInt(i32))
                .{ .signed = @intCast(i) }
            else
                null,
            .real => |x| .{ .real = x },
            .double => |x| .{ .double = x },
            .enumerated => |e| .{ .enumerated = e },
            .object_identifier => |o| .{ .object_id = o },
            else => null,
        };
    }

    /// True when two values are the same *kind*. A WriteProperty that changes
    /// a property's datatype is `invalid_data_type`, not a silent coercion.
    pub fn sameKind(a: Value, b: Value) bool {
        return std.meta.activeTag(a) == std.meta.activeTag(b);
    }
};

/// One property of one object.
pub const Property = struct {
    id: PropertyIdentifier,
    value: Value,
    /// Whether WriteProperty may change it.
    writable: bool = false,
    /// Whether it is one of the properties a COV subscription watches. In the
    /// standard, COV on an analog object reports `present_value` and
    /// `status_flags`; this flag is how a caller says so.
    cov_reported: bool = false,
    /// Whether it belongs to the object's *required* set, for the RPM
    /// `REQUIRED`/`OPTIONAL` wildcards.
    required: bool = true,
    /// Makes this property (a `present_value`) **commandable** (clause 19.2):
    /// the sixteen priority slots, in the caller's storage. A write at
    /// priority `p` (16 when none is given) fills slot `p`, a relinquish
    /// (a Null) empties it, and `value` is always the highest-priority
    /// non-empty slot, or else the object's `relinquish_default` property
    /// (which must exist and carry the property's kind). Priority 6 is
    /// reserved for the minimum on/off algorithm and refused to clients. Serve
    /// the array with a sibling property
    /// `.{ .id = .priority_array, .value = .{ .priority_array = slots } }`.
    priority_slots: ?*[16]?Value = null,
    /// The last value a COV notification was sent for, which
    /// `COV_Increment` is measured against (set by the device).
    cov_last: ?f32 = null,
    /// Turns an object's `event_state` property into **intrinsic reporting**
    /// for an analog object (clause 13.3, OUT_OF_RANGE): the caller's
    /// `EventData` holds the state machine, and the device keeps the
    /// object's `event_state`, `acked_transitions` and `event_time_stamps`
    /// properties in step with it (see `EventData`).
    event: ?*EventData = null,
};

/// The state of one object's intrinsic reporting, in the caller's storage
/// (attach it with `Property.event` on the object's `event_state` property).
///
/// The algorithm is OUT_OF_RANGE (clause 13.3) over the object's own
/// properties: Real `present_value`, `high_limit`, `low_limit`, `deadband`,
/// BitString `limit_enable` (low, high) and `event_enable` (to-offnormal,
/// to-fault, to-normal), Unsigned `notification_class`, `time_delay` and
/// optional `time_delay_normal` (seconds), Enumerated `notify_type`, and
/// optional `status_flags`. A transition happens once the condition has held
/// for the delay; it is stamped with a **sequence number** (the device has no
/// wall clock), and is announced to the recipients of the object's
/// Notification Class object when `event_enable` allows it.
pub const EventData = struct {
    state: types.EventState = .normal,
    /// `Acked_Transitions`: a transition that needs no acknowledgement (or is
    /// not enabled) is acknowledged from the start.
    acked: events.TransitionBits = .all,
    /// The time stamp of the last transition of each kind.
    stamps: [3]events.TimeStamp = @splat(events.TimeStamp.unspecified),
    /// The state each of those transitions went to.
    stamp_states: [3]types.EventState = .{ .offnormal, .fault, .normal },
    /// A transition the condition currently asks for, and since when.
    pending: ?types.EventState = null,
    pending_since_ms: u64 = 0,
    /// The event type of the notification each of those transitions sent
    /// (an acknowledgement notification repeats it).
    stamp_types: [3]events.EventType = @splat(.none),
    /// The reliability that put the object in `fault`.
    reliability: types.Reliability = .no_fault_detected,
    /// CHANGE_OF_VALUE: the value a notification was last sent for.
    cov_init: bool = false,
    cov_is_bits: bool = false,
    cov_real: f32 = 0,
    cov_unused: u3 = 0,
    cov_bits_len: u8 = 0,
    cov_bits: [16]u8 = @splat(0),
    acked_octet: [1]u8 = .{0xE0},
    stamps_wire: [24]u8 = undefined,
    stamps_wire_len: usize = 0,

    fn saveBits(self: *EventData, bs: tag.BitString) void {
        @memcpy(self.cov_bits[0..bs.bytes.len], bs.bytes);
        self.cov_bits_len = @intCast(bs.bytes.len);
        self.cov_unused = bs.unused_bits;
    }

    fn savedBits(self: *const EventData) tag.BitString {
        return .{ .unused_bits = self.cov_unused, .bytes = self.cov_bits[0..self.cov_bits_len] };
    }

    /// Writes the state into the object's `event_state`,
    /// `acked_transitions` and `event_time_stamps` properties (those that
    /// exist). The device does it after every change; call it once after
    /// wiring so that a read before the first transition is served from
    /// here. The properties then point into this struct, so it must stay put.
    pub fn sync(self: *EventData, props: []Property) void {
        var w = tag.Writer.init(&self.stamps_wire);
        for (self.stamps) |ts| ts.encode(&w) catch {};
        self.stamps_wire_len = w.written().len;
        self.acked_octet[0] = self.acked.toOctet();
        for (props) |*p| switch (p.id) {
            .event_state => p.value = .{ .enumerated = @backingInt(self.state) },
            .acked_transitions => p.value = .{ .bit_string = .{ .unused_bits = 5, .bytes = &self.acked_octet } },
            .event_time_stamps => p.value = .{ .raw = self.stamps_wire[0..self.stamps_wire_len] },
            else => {},
        };
    }
};

/// One object in the device's database.
pub const Object = struct {
    id: ObjectId,
    properties: []Property,

    pub fn find(self: *const Object, p: PropertyIdentifier) ?*Property {
        for (self.properties) |*prop| {
            if (prop.id == p) return prop;
        }
        return null;
    }
};

/// An active COV subscription.
pub const Subscription = struct {
    active: bool = false,
    subscriber: BipAddress = .{ .ip = @splat(0) },
    process_id: u32 = 0,
    object: ObjectId = .{ .type = .device, .instance = 0 },
    confirmed: bool = false,
    /// Absolute expiry. Null = indefinite (lifetime 0).
    expires_ms: ?u64 = null,
    /// Invoke id of an outstanding confirmed notification, if any.
    outstanding: ?u8 = null,
};

pub const Config = struct {
    /// This device's instance number. Must be unique on the internetwork;
    /// `4194303` means "unconfigured" and is what a factory-fresh device ships
    /// with.
    instance: u22,
    vendor_id: u16 = 0,
    /// The largest APDU this device will accept.
    max_apdu: apdu.MaxApdu = .up_to_1476,
    /// Answered COV subscriptions are clamped to this many seconds so a
    /// vanished subscriber's subscription eventually lapses. 0 disables the
    /// clamp (and allows indefinite subscriptions).
    max_cov_lifetime_s: u32 = 3600,
    /// The password `DeviceCommunicationControl` and `ReinitializeDevice`
    /// must carry (1..20 characters; clause 16.1.2, 16.4.2). `null` accepts
    /// any password, or none: a simulator rarely has one.
    password: ?[]const u8 = null,
    /// Send a reply larger than the requester's max APDU as a **segmented
    /// ComplexACK** (clause 5.4.4) when the request accepts segmented
    /// responses, instead of `Abort(buffer_overflow)`. The device then says
    /// `segmentation_supported = transmit` in its I-Am. One segmented reply
    /// is in flight at a time (up to `max_segmented_reply` octets); a second
    /// request that needs one meanwhile is aborted with `out_of_resources`.
    /// Off by default: the device then never segments, as before.
    segmented_responses: bool = false,
    /// The window of segments sent before an acknowledgement is awaited
    /// (1..127), further limited by the requester's own window.
    segment_window: u8 = 4,
    /// Milliseconds to wait for a `SegmentACK` before the window is resent.
    segment_timeout_ms: u32 = 2000,
    /// Resends of a window before the transfer is abandoned with
    /// `Abort(tsm_timeout)`.
    segment_retries: u8 = 3,
    /// Room to reassemble a **segmented request** (clause 5.4.5), owned by
    /// the caller. With a buffer the device takes the segments of one request
    /// at a time (a `SegmentACK` per `segment_window` segments and for the
    /// last), serves the whole request, and says `receive` (or `both`) in its
    /// I-Am. A request larger than the buffer is aborted with
    /// `buffer_overflow`; a second one while one is in progress with
    /// `out_of_resources`; silence for `segment_timeout_ms` drops the
    /// transfer. With `null` (the default) a segmented request is answered
    /// with `Abort(segmentation_not_supported)`.
    reassembly: ?[]u8 = null,
    /// Evaluate **intrinsic reporting** on every `poll`: the objects whose
    /// `event_state` property carries `Property.event` are tested against
    /// their limits (`EventData`). Off by default, so a device that has no
    /// such objects does not scan its object table for them on every poll.
    intrinsic_reporting: bool = false,
};

/// The largest reply a segmented transfer can carry.
pub const max_segmented_reply: usize = 8192;

/// What `poll` reports — a device is mostly silent, so these are for logging
/// and for tests rather than for control flow.
pub const Event = union(enum) {
    none,
    /// Answered a Who-Is with an I-Am.
    announced,
    /// Answered a Who-Has with an I-Have.
    answered_who_has,
    /// Served a read.
    read: struct { object: ObjectId, property: PropertyIdentifier },
    /// Served a write. The caller may want to act on the new value.
    wrote: struct { object: ObjectId, property: PropertyIdentifier },
    /// Accepted or cancelled a COV subscription.
    subscribed: struct { object: ObjectId, cancelled: bool },
    /// Finished a segmented reply: every segment was acknowledged.
    segmented_reply_sent: struct { invoke_id: u8, segments: u16 },
    /// Served a `WritePropertyMultiple`: every write up to the first failure
    /// was applied (clause 15.10.2 does not roll back); `count` of them.
    wrote_multiple: struct { count: usize },
    /// Accepted a `DeviceCommunicationControl`; the new state (the device
    /// applies it by itself, this is for logging).
    communication_control: struct { state: service.CommunicationState, duration_minutes: ?u16 },
    /// Accepted a `ReinitializeDevice` and acknowledged it. The device cannot
    /// restart itself: the application does what `state` asks.
    reinitialize: struct { state: service.ReinitializedState },
    /// Received a `TimeSynchronization` (`utc` false) or
    /// `UTCTimeSynchronization`. The device has no clock of its own to set:
    /// the application applies `time`.
    time_synchronized: struct { time: service.DateTime, utc: bool },
    /// Intrinsic reporting moved an object to a new event state (and sent
    /// the notifications its Notification Class asks for).
    event_transition: struct { object: ObjectId, from: types.EventState, to: types.EventState },
    /// Accepted a `LifeSafetyOperation`; the device models no life safety
    /// object, so the application does what `request` asks of `object` (every
    /// life safety object of the device when null).
    life_safety_operation: struct { process_id: u32, request: events.LifeSafetyOperation, object: ?ObjectId },
    /// Accepted an `AcknowledgeAlarm`.
    alarm_acknowledged: struct { object: ObjectId, state: types.EventState },
    /// Refused a request.
    refused: struct { class: types.ErrorClass, code: types.ErrorCode },
    /// Something arrived that this device does not serve.
    unhandled,
};

/// A segmented ComplexACK being sent.
const SegTx = struct {
    active: bool = false,
    peer: BipAddress = .{ .ip = @splat(0) },
    invoke_id: u8 = 0,
    svc: types.ConfirmedService = .read_property,
    data: [max_segmented_reply]u8 = undefined,
    len: usize = 0,
    seg_size: usize = 1,
    total: u16 = 0,
    /// The next segment to send, and the first one not yet acknowledged.
    next: u16 = 0,
    base: u16 = 0,
    window: u8 = 1,
    deadline_ms: u64 = 0,
    retries_left: u8 = 0,
};

/// A segmented request being received (clause 5.4.5).
const SegRx = struct {
    active: bool = false,
    peer: BipAddress = .{ .ip = @splat(0) },
    invoke_id: u8 = 0,
    svc: types.ConfirmedService = .read_property,
    /// The sequence number the next segment must carry.
    expected: u8 = 0,
    len: usize = 0,
    /// The window agreed (the sender's proposal capped by ours), and how many
    /// segments came since the last acknowledgement.
    window: u8 = 1,
    since_ack: u8 = 0,
    last_ms: u64 = 0,
};

fn realOf(p: ?*Property) ?f32 {
    const q = p orelse return null;
    return if (q.value == .real) q.value.real else null;
}

fn unsignedOf(p: ?*Property) ?u32 {
    const q = p orelse return null;
    return if (q.value == .unsigned) q.value.unsigned else null;
}

fn enumOf(p: ?*Property) ?u32 {
    const q = p orelse return null;
    return if (q.value == .enumerated) q.value.enumerated else null;
}

fn bitsOf(p: ?*Property) ?events.TransitionBits {
    const q = p orelse return null;
    if (q.value != .bit_string) return null;
    return events.TransitionBits.fromBitString(.{ .unused_bits = q.value.bit_string.unused_bits, .bytes = q.value.bit_string.bytes });
}

// ── event algorithms (clause 13.3) ──────────────────────────────────────────
//
// `planEvent` looks at one event-initiating object and says which state its
// algorithm asks for right now; the device then applies the time delay, makes
// the transition and sends the notifications. The algorithms are the state
// machines of clause 13.3 as the permissive reference stacks run them
// (bacpypes3's `local/event.py` is the written form): a condition has to hold
// for the time delay (`time_delay` for off-normal and fault, `time_delay_normal`
// or else `time_delay` for the return to normal), fault detection takes
// precedence over every algorithm, and a fault goes back to normal first and is
// judged again after that.

/// The inputs a notification's event values are built from.
const Ctx = union(enum) {
    none,
    out_of_range: struct { pv: f32, db: f32, hi: f32, lo: f32 },
    floating_limit: struct { pv: f32, sp: f32, lo_diff: f32, hi_diff: f32 },
    unsigned_range: struct { pv: u64, hi: u64, lo: u64 },
    change_of_state: events.PropertyState,
    command_failure: struct { cmd: Value, fb: Value },
    change_of_bitstring: tag.BitString,
    change_of_value_real: f32,
    change_of_value_bits: tag.BitString,
};

/// What one object's algorithm asks for.
const Plan = struct {
    event_type: events.EventType = .none,
    /// Seconds a condition must hold before a transition to an off-normal
    /// state or to fault, and, when set, before one to normal.
    delay: u32 = 0,
    delay_normal: ?u32 = null,
    /// The state the condition asks for; null keeps the current one.
    want: ?types.EventState = null,
    reliability: types.Reliability = .no_fault_detected,
    ctx: Ctx = .none,
    /// The object whose status flags and values a notification carries.
    monitored: *Object,
};

fn valueOf(obj: *const Object, id: PropertyIdentifier) ?Value {
    return (obj.find(id) orelse return null).value;
}

fn reliabilityOf(obj: *const Object) types.Reliability {
    const v = valueOf(obj, .reliability) orelse return .no_fault_detected;
    return if (v == .enumerated) @fromBackingInt(v.enumerated) else .no_fault_detected;
}

fn valueEql(a: Value, b: Value) bool {
    return switch (a) {
        .null => b == .null,
        .boolean => |x| b == .boolean and b.boolean == x,
        .unsigned => |x| b == .unsigned and b.unsigned == x,
        .signed => |x| b == .signed and b.signed == x,
        .real => |x| b == .real and b.real == x,
        .double => |x| b == .double and b.double == x,
        .enumerated => |x| b == .enumerated and b.enumerated == x,
        .string => |x| b == .string and std.mem.eql(u8, x, b.string),
        .bit_string => |x| b == .bit_string and x.unused_bits == b.bit_string.unused_bits and std.mem.eql(u8, x.bytes, b.bit_string.bytes),
        .object_id => |x| b == .object_id and x.eql(b.object_id),
        .raw => |x| b == .raw and std.mem.eql(u8, x, b.raw),
        .priority_array => false,
    };
}

/// The state an out-of-range type algorithm asks for. `.normal` is the
/// return once the value is `db` inside a limit (or the limit is disabled).
fn rangeWant(state: types.EventState, pv: f32, hi: f32, lo: f32, db: f32, hi_en: bool, lo_en: bool) ?types.EventState {
    return switch (state) {
        .normal => if (hi_en and pv > hi) .high_limit else if (lo_en and pv < lo) .low_limit else null,
        .high_limit => if (lo_en and pv < lo) .low_limit else if (!hi_en or pv < hi - db) .normal else null,
        .low_limit => if (hi_en and pv > hi) .high_limit else if (!lo_en or pv > lo + db) .normal else null,
        else => null,
    };
}

/// Unsigned range (clause 13.3): no deadband, normal again as soon as the
/// value is inside both limits.
fn unsignedRangeWant(state: types.EventState, pv: u64, hi: u64, lo: u64, hi_en: bool, lo_en: bool) ?types.EventState {
    const above = hi_en and pv > hi;
    const below = lo_en and pv < lo;
    return switch (state) {
        .normal => if (above) .high_limit else if (below) .low_limit else null,
        .high_limit => if (below) .low_limit else if (!above) .normal else null,
        .low_limit => if (above) .high_limit else if (!below) .normal else null,
        else => null,
    };
}

/// Normal <-> offnormal for an "is the value one of these" algorithm.
fn stateWant(state: types.EventState, hit: bool) ?types.EventState {
    return switch (state) {
        .normal => if (hit) .offnormal else null,
        .offnormal => if (!hit) .normal else null,
        else => null,
    };
}

/// Does `pv` equal the state `st`? A Boolean matches choice 0, an Unsigned
/// choice 11 (`unsigned-value`), an Enumerated any other choice.
fn stateMatches(pv: Value, st: events.PropertyState) bool {
    return switch (pv) {
        .boolean => |b| st.choice == events.PropertyState.boolean_value and st.value == @intFromBool(b),
        .unsigned => |u| st.choice == events.PropertyState.unsigned_value and st.value == u,
        .enumerated => |e| st.choice != events.PropertyState.boolean_value and st.choice != events.PropertyState.unsigned_value and st.value == e,
        else => false,
    };
}

/// `pv` as a `PropertyState` (the choice follows the value's datatype;
/// `hint` is the choice for an Enumerated).
fn stateOf(pv: Value, hint: u32) ?events.PropertyState {
    return switch (pv) {
        .boolean => |b| .{ .choice = events.PropertyState.boolean_value, .value = @intFromBool(b) },
        .unsigned => |u| .{ .choice = events.PropertyState.unsigned_value, .value = u },
        .enumerated => |e| .{ .choice = hint, .value = e },
        else => null,
    };
}

/// True when `pv` is one of the application-tagged Unsigned values of the
/// raw list `list` (`alarm_values`, `fault_values`).
fn inUnsignedList(list: Value, pv: Value) bool {
    if (list != .raw or pv != .unsigned) return false;
    var r = tag.Reader.init(list.raw);
    while (!r.atEnd()) {
        const v = (r.expectApp(.unsigned) catch return false).unsigned;
        if (v == pv.unsigned) return true;
    }
    return false;
}

/// True when `pv`, restricted to the bits of `mask`, equals `cand` restricted
/// the same way (two bit strings of different length never match).
fn maskedEql(pv: tag.BitString, cand: tag.BitString, mask: tag.BitString) bool {
    if (pv.bitCount() != cand.bitCount()) return false;
    var i: usize = 0;
    while (i < pv.bitCount()) : (i += 1) {
        if (mask.bit(i) and pv.bit(i) != cand.bit(i)) return false;
    }
    return true;
}

fn asBits(v: Value) ?tag.BitString {
    return if (v == .bit_string) .{ .unused_bits = v.bit_string.unused_bits, .bytes = v.bit_string.bytes } else null;
}

const Resolved = union(enum) {
    ok: struct { obj: *Object, prop: *Property },
    fault: types.Reliability,
};

/// Finds the property a reference names in this device: another device, an
/// array index, or a missing object or property cannot be read here.
fn resolveRef(objects: []Object, device: ObjectId, ref: events.PropertyReference) Resolved {
    if (ref.device) |d| {
        if (!d.eql(device)) return .{ .fault = .communication_failure };
    }
    if (ref.array_index != null) return .{ .fault = .configuration_error };
    for (objects) |*o| {
        if (!o.id.eql(ref.object)) continue;
        const p = o.find(ref.property) orelse return .{ .fault = .configuration_error };
        return .{ .ok = .{ .obj = o, .prop = p } };
    }
    return .{ .fault = .configuration_error };
}

/// The plan for `obj`, or null when it cannot be evaluated at all (the
/// properties its algorithm needs are missing).
fn planEvent(objects: []Object, device: ObjectId, obj: *Object, ed: *EventData) ?Plan {
    return switch (obj.id.type) {
        .event_enrollment => planEnrollment(objects, device, obj, ed),
        .binary_input, .binary_value => planBinary(obj, ed.state),
        .multi_state_input, .multi_state_value => planMultiState(obj, ed.state),
        .binary_output, .multi_state_output => planCommandFailure(obj, ed.state),
        else => planAnalog(obj, ed.state),
    };
}

fn intrinsicDelays(obj: *const Object, pl: *Plan) void {
    pl.delay = unsignedOf(obj.find(.time_delay)) orelse 0;
    pl.delay_normal = unsignedOf(obj.find(.time_delay_normal));
}

/// OUT_OF_RANGE (clause 13.3) on an analog object's own properties.
fn planAnalog(obj: *Object, state: types.EventState) ?Plan {
    const pv = realOf(obj.find(.present_value)) orelse return null;
    const hi = realOf(obj.find(.high_limit)) orelse return null;
    const lo = realOf(obj.find(.low_limit)) orelse return null;
    const db = realOf(obj.find(.deadband)) orelse 0;
    const lim = bitsOf(obj.find(.limit_enable)) orelse return null;
    var pl: Plan = .{ .event_type = .out_of_range, .monitored = obj, .reliability = reliabilityOf(obj) };
    intrinsicDelays(obj, &pl);
    pl.ctx = .{ .out_of_range = .{ .pv = pv, .db = db, .hi = hi, .lo = lo } };
    // limit_enable: bit 0 low, bit 1 high.
    pl.want = rangeWant(state, pv, hi, lo, db, lim.get(.to_fault), lim.get(.to_offnormal));
    return pl;
}

/// CHANGE_OF_STATE (clause 13.3) on a binary object: the value equals
/// `alarm_value`.
fn planBinary(obj: *Object, state: types.EventState) ?Plan {
    const pv = valueOf(obj, .present_value) orelse return null;
    const av = valueOf(obj, .alarm_value) orelse return null;
    if (pv != .enumerated or av != .enumerated) return null;
    var pl: Plan = .{ .event_type = .change_of_state, .monitored = obj, .reliability = reliabilityOf(obj) };
    intrinsicDelays(obj, &pl);
    pl.ctx = .{ .change_of_state = .{ .choice = events.PropertyState.binary_value, .value = pv.enumerated } };
    pl.want = stateWant(state, pv.enumerated == av.enumerated);
    return pl;
}

/// CHANGE_OF_STATE on a multi-state input or value: the value is one of
/// `alarm_values`; one of `fault_values` is a fault (`multi_state_fault`).
fn planMultiState(obj: *Object, state: types.EventState) ?Plan {
    const pv = valueOf(obj, .present_value) orelse return null;
    if (pv != .unsigned) return null;
    const av = valueOf(obj, .alarm_values) orelse return null;
    var pl: Plan = .{ .event_type = .change_of_state, .monitored = obj, .reliability = reliabilityOf(obj) };
    intrinsicDelays(obj, &pl);
    pl.ctx = .{ .change_of_state = .{ .choice = events.PropertyState.unsigned_value, .value = pv.unsigned } };
    pl.want = stateWant(state, inUnsignedList(av, pv));
    if (pl.reliability == .no_fault_detected) {
        if (valueOf(obj, .fault_values)) |fv| {
            if (inUnsignedList(fv, pv)) pl.reliability = .multi_state_fault;
        }
    }
    return pl;
}

/// COMMAND_FAILURE (clause 13.3) on an output object: `feedback_value`
/// differs from `present_value`.
fn planCommandFailure(obj: *Object, state: types.EventState) ?Plan {
    const pv = valueOf(obj, .present_value) orelse return null;
    const fb = valueOf(obj, .feedback_value) orelse return null;
    var pl: Plan = .{ .event_type = .command_failure, .monitored = obj, .reliability = reliabilityOf(obj) };
    intrinsicDelays(obj, &pl);
    pl.ctx = .{ .command_failure = .{ .cmd = pv, .fb = fb } };
    pl.want = stateWant(state, !valueEql(pv, fb));
    return pl;
}

/// An Event Enrollment object (clause 12.12): the algorithm named by
/// `event_parameters` over the property `object_property_reference` names,
/// which has to be in this device.
fn planEnrollment(objects: []Object, device: ObjectId, obj: *Object, ed: *EventData) ?Plan {
    const ref_raw = valueOf(obj, .object_property_reference) orelse return null;
    const par_raw = valueOf(obj, .event_parameters) orelse return null;
    if (ref_raw != .raw or par_raw != .raw) return null;
    var pl: Plan = .{ .monitored = obj, .reliability = reliabilityOf(obj) };
    pl.delay_normal = unsignedOf(obj.find(.time_delay_normal));

    var rr = tag.Reader.init(ref_raw.raw);
    const ref = events.PropertyReference.decode(&rr) catch {
        pl.reliability = if (pl.reliability == .no_fault_detected) .configuration_error else pl.reliability;
        return pl;
    };
    const params = events.EventParameters.decode(par_raw.raw) catch {
        pl.reliability = if (pl.reliability == .no_fault_detected) .configuration_error else pl.reliability;
        return pl;
    };
    pl.event_type = params.eventType();
    pl.delay = switch (params) {
        .none => 0,
        inline else => |p| p.time_delay,
    };
    if (unsignedOf(obj.find(.time_delay))) |d| pl.delay = d;

    const res = resolveRef(objects, device, ref);
    const mon: *Object, const prop: *Property = switch (res) {
        .ok => |ok| .{ ok.obj, ok.prop },
        .fault => |rel| {
            if (pl.reliability == .no_fault_detected) pl.reliability = rel;
            return pl;
        },
    };
    pl.monitored = mon;
    if (pl.reliability == .no_fault_detected and reliabilityOf(mon) != .no_fault_detected)
        pl.reliability = .monitored_object_fault;
    const pv = prop.value;
    const state = ed.state;

    switch (params) {
        .none => {},
        .out_of_range => |p| {
            if (pv != .real) return configError(&pl);
            pl.ctx = .{ .out_of_range = .{ .pv = pv.real, .db = p.deadband, .hi = p.high_limit, .lo = p.low_limit } };
            pl.want = rangeWant(state, pv.real, p.high_limit, p.low_limit, p.deadband, true, true);
        },
        .floating_limit => |p| {
            if (pv != .real) return configError(&pl);
            const sp = switch (resolveRef(objects, device, p.setpoint)) {
                .ok => |ok| ok.prop.value,
                .fault => return configError(&pl),
            };
            if (sp != .real) return configError(&pl);
            pl.ctx = .{ .floating_limit = .{ .pv = pv.real, .sp = sp.real, .lo_diff = p.low_diff_limit, .hi_diff = p.high_diff_limit } };
            pl.want = rangeWant(state, pv.real, sp.real + p.high_diff_limit, sp.real - p.low_diff_limit, p.deadband, true, true);
        },
        .unsigned_range => |p| {
            if (pv != .unsigned) return configError(&pl);
            pl.ctx = .{ .unsigned_range = .{ .pv = pv.unsigned, .hi = p.high_limit, .lo = p.low_limit } };
            pl.want = unsignedRangeWant(state, pv.unsigned, p.high_limit, p.low_limit, true, true);
        },
        .change_of_state => |p| {
            var hit = false;
            var hint: u32 = events.PropertyState.binary_value;
            var it = events.EventParameters.statesIterator(p.values);
            while (it.next() catch return configError(&pl)) |st| {
                if (stateMatches(pv, st)) hit = true;
                if (pv == .enumerated and st.choice != events.PropertyState.boolean_value and st.choice != events.PropertyState.unsigned_value) hint = st.choice;
            }
            const st = stateOf(pv, hint) orelse return configError(&pl);
            pl.ctx = .{ .change_of_state = st };
            pl.want = stateWant(state, hit);
        },
        .change_of_bitstring => |p| {
            const bits = asBits(pv) orelse return configError(&pl);
            var hit = false;
            var it = events.EventParameters.bitstringsIterator(p.values);
            while (it.next() catch return configError(&pl)) |cand| {
                if (maskedEql(bits, cand, p.bitmask)) hit = true;
            }
            pl.ctx = .{ .change_of_bitstring = bits };
            pl.want = stateWant(state, hit);
        },
        .change_of_value => |p| switch (p.criteria) {
            .increment => |incr| {
                if (pv != .real) return configError(&pl);
                if (!ed.cov_init or ed.cov_is_bits) {
                    ed.cov_init = true;
                    ed.cov_is_bits = false;
                    ed.cov_real = pv.real;
                } else if (state == .normal and @abs(pv.real - ed.cov_real) >= incr) {
                    pl.ctx = .{ .change_of_value_real = pv.real };
                    pl.want = .normal;
                }
            },
            .bitmask => |mask| {
                const bits = asBits(pv) orelse return configError(&pl);
                if (bits.bytes.len > ed.cov_bits.len) return configError(&pl);
                if (!ed.cov_init or !ed.cov_is_bits) {
                    ed.cov_init = true;
                    ed.cov_is_bits = true;
                    ed.saveBits(bits);
                } else if (state == .normal and !maskedEql(bits, ed.savedBits(), mask)) {
                    pl.ctx = .{ .change_of_value_bits = bits };
                    pl.want = .normal;
                }
            },
        },
        .command_failure => |p| {
            const fb = switch (resolveRef(objects, device, p.feedback)) {
                .ok => |ok| ok.prop.value,
                .fault => return configError(&pl),
            };
            pl.ctx = .{ .command_failure = .{ .cmd = pv, .fb = fb } };
            pl.want = stateWant(state, !valueEql(pv, fb));
        },
    }
    return pl;
}

fn configError(pl: *Plan) Plan {
    if (pl.reliability == .no_fault_detected) pl.reliability = .configuration_error;
    pl.want = null;
    return pl.*;
}

/// The `status_flags` of the monitored object with `in_alarm` and `fault`
/// following the new state and reliability.
fn statusFlagsFor(pl: Plan, to: types.EventState) types.StatusFlags {
    var sf: types.StatusFlags = .{};
    if (pl.monitored.find(.status_flags)) |p| {
        if (p.value == .bit_string and p.value.bit_string.bytes.len > 0)
            sf = types.StatusFlags.fromOctet(p.value.bit_string.bytes[0]);
    }
    sf.in_alarm = to != .normal;
    sf.fault = pl.reliability != .no_fault_detected;
    return sf;
}

/// Writes the `[12]` event values of the transition `from` -> `to` into `w`;
/// false (nothing written) when the algorithm has none to carry.
fn writeEventValues(w: *tag.Writer, pl: Plan, from: types.EventState, to: types.EventState) Error!bool {
    const sf = statusFlagsFor(pl, to);
    if (from == .fault or to == .fault) {
        // A transition into or out of fault is always CHANGE_OF_RELIABILITY
        // (clause 13.9.1.1.7); the object's current values ride along.
        var pbuf: [96]u8 = undefined;
        var pw = tag.Writer.init(&pbuf);
        const mon = pl.monitored;
        const ids: []const PropertyIdentifier = switch (mon.id.type) {
            .binary_output, .multi_state_output => &.{ .present_value, .feedback_value },
            .event_enrollment => &.{ .object_property_reference, .reliability, .status_flags },
            else => &.{.present_value},
        };
        for (ids) |id| {
            const v = valueOf(mon, id) orelse continue;
            pw.ctxEnumerated(0, @backingInt(id)) catch break;
            pw.open(2) catch break;
            v.encode(&pw) catch break;
            pw.close(2) catch break;
        }
        try (events.ChangeOfReliability{
            .reliability = if (to == .fault) pl.reliability else .no_fault_detected,
            .status_flags = sf,
            .property_values = pw.written(),
        }).encodeValues(w);
        return true;
    }
    switch (pl.ctx) {
        .none => return false,
        .out_of_range => |c| {
            const hi_side = to == .high_limit or (to == .normal and from == .high_limit);
            try (events.OutOfRange{ .exceeding_value = c.pv, .status_flags = sf, .deadband = c.db, .exceeded_limit = if (hi_side) c.hi else c.lo }).encodeValues(w);
        },
        .floating_limit => |c| {
            const hi_side = to == .high_limit or (to == .normal and from == .high_limit);
            try (events.FloatingLimit{ .reference_value = c.pv, .status_flags = sf, .setpoint_value = c.sp, .error_limit = if (hi_side) c.hi_diff else c.lo_diff }).encodeValues(w);
        },
        .unsigned_range => |c| {
            const hi_side = to == .high_limit or (to == .normal and from == .high_limit);
            try (events.UnsignedRange{ .exceeding_value = c.pv, .status_flags = sf, .exceeded_limit = if (hi_side) c.hi else c.lo }).encodeValues(w);
        },
        .change_of_state => |st| try (events.ChangeOfState{ .new_state = st, .status_flags = sf }).encodeValues(w),
        .command_failure => |c| {
            var cb: [24]u8 = undefined;
            var fb: [24]u8 = undefined;
            var cw = tag.Writer.init(&cb);
            var fw = tag.Writer.init(&fb);
            try c.cmd.encode(&cw);
            try c.fb.encode(&fw);
            try (events.CommandFailure{ .command_value = cw.written(), .status_flags = sf, .feedback_value = fw.written() }).encodeValues(w);
        },
        .change_of_bitstring => |b| try (events.ChangeOfBitstring{ .referenced_bitstring = b, .status_flags = sf }).encodeValues(w),
        .change_of_value_real => |v| try (events.ChangeOfValue{ .new_value = .{ .changed_value = v }, .status_flags = sf }).encodeValues(w),
        .change_of_value_bits => |b| try (events.ChangeOfValue{ .new_value = .{ .changed_bits = b }, .status_flags = sf }).encodeValues(w),
    }
    return true;
}

/// The notification priority of a transition from the class's `priority`
/// array (three Unsigned), 255 (the lowest) when there is none.
fn classPriority(cls: ?*Object, tr: events.Transition) u8 {
    const c = cls orelse return 255;
    const p = c.find(.priority) orelse return 255;
    if (p.value != .raw) return 255;
    var r = tag.Reader.init(p.value.raw);
    var i: usize = 0;
    while (i <= @backingInt(tr)) : (i += 1) {
        const v = r.expectApp(.unsigned) catch return 255;
        if (i == @backingInt(tr)) return if (v.unsigned > 255) 255 else @intCast(v.unsigned);
    }
    return 255;
}

/// One `BACnetDestination` of a Notification Class's `recipient_list`.
const Destination = struct {
    address: ?BipAddress,
    process_id: u32,
    confirmed: bool,
    transitions: events.TransitionBits,
};

fn parseDestination(r: *tag.Reader) events.Error!Destination {
    _ = try r.expectApp(.bit_string); // valid days
    _ = try r.expectApp(.time); // from
    _ = try r.expectApp(.time); // to
    var addr: ?BipAddress = null;
    const t = try r.peek();
    if (t.isContext(0)) {
        _ = try r.ctxObjectId(0); // a device identifier: no address binding here
    } else {
        try r.expectOpen(1);
        const net = (try r.expectApp(.unsigned)).unsigned;
        const mac = (try r.expectApp(.octet_string)).octet_string;
        try r.expectClose(1);
        if (net == 0 and mac.len == BipAddress.wire_len) addr = BipAddress.decode(mac[0..6]);
    }
    const pid = (try r.expectApp(.unsigned)).unsigned;
    const conf = (try r.expectApp(.boolean)).boolean;
    const tr = try events.TransitionBits.decodeApp(r);
    return .{
        .address = addr,
        .process_id = if (pid > std.math.maxInt(u32)) return error.InvalidValue else @intCast(pid),
        .confirmed = conf,
        .transitions = tr,
    };
}

pub fn Device(comptime max_subscriptions: usize) type {
    return struct {
        const Self = @This();

        tp: Transport,
        config: Config,
        objects: []Object,
        subs: [max_subscriptions]Subscription = @splat(.{}),
        rx: [transport.max_datagram]u8 = undefined,
        tx: [transport.max_datagram]u8 = undefined,
        /// Invoke ids for confirmed COV notifications this device originates.
        next_invoke: u8 = 0,
        /// What `DeviceCommunicationControl` last set (clause 16.1).
        comm: service.CommunicationState = .enable,
        /// When a timed `disable` or `disable_initiation` lapses (`null`:
        /// until `enable` or a restart).
        comm_until_ms: ?u64 = null,
        /// The segmented reply in flight (clause 5.4.4), if any.
        seg: SegTx = .{},
        /// The segmented request being received (clause 5.4.5), if any.
        rx_seg: SegRx = .{},
        /// The last sequence number handed out as an event time stamp.
        event_seq: u32 = 0,

        pub fn init(tp: Transport, config: Config, objects: []Object) Self {
            return .{ .tp = tp, .config = config, .objects = objects };
        }

        /// This device's own Device object identifier.
        pub fn deviceId(self: *const Self) ObjectId {
            return .{ .type = .device, .instance = self.config.instance };
        }

        pub fn find(self: *Self, id: ObjectId) ?*Object {
            for (self.objects) |*o| {
                if (o.id.eql(id)) return o;
            }
            return null;
        }

        /// Broadcasts an unsolicited `I-Am`, which is what a device does on
        /// restart so controllers do not have to wait for the next Who-Is.
        ///
        /// Sends nothing while `DeviceCommunicationControl` has disabled
        /// initiation (clause 16.1.3): an unsolicited I-Am is an initiated
        /// message, the answer to a Who-Is is not.
        pub fn announce(self: *Self) Error!void {
            if (self.comm != .enable) return;
            return self.sendIAm(null);
        }

        /// Sends an `I-Am` to one address. A device that received a **unicast**
        /// Who-Is answers this way: the requester is on a subnet this device
        /// may not be able to broadcast onto (behind a BBMD, on loopback, or
        /// reached through a router), and a broadcast reply would simply never
        /// arrive. Clause 16.10.3 leaves the addressing to the device, and
        /// answering the way the question came is what interoperable stacks do.
        pub fn announceTo(self: *Self, to: BipAddress) Error!void {
            return self.sendIAm(to);
        }

        fn sendIAm(self: *Self, to: ?BipAddress) Error!void {
            var body: [32]u8 = undefined;
            var w = tag.Writer.init(&body);
            try self.iAmBody(&w);
            var a_buf: [64]u8 = undefined;
            const a = try apdu.encode(.{ .unconfirmed_request = .{
                .service = .i_am,
                .data = w.written(),
            } }, &a_buf);
            var n_buf: [96]u8 = undefined;
            if (to) |dest| {
                const n = try npdu.encode(.{}, a, &n_buf);
                const d = try bvll.wrap(.original_unicast_npdu, n, &self.tx);
                try self.tp.send(dest, d);
                return;
            }
            const n = try npdu.encode(
                .{ .destination = npdu.NetAddress.global, .hop_count = 255 },
                a,
                &n_buf,
            );
            const d = try bvll.wrap(.original_broadcast_npdu, n, &self.tx);
            try self.tp.broadcast(d);
        }

        /// Changes a property's value and notifies every COV subscriber
        /// watching it. This is the entry point a simulation drives.
        pub fn update(self: *Self, id: ObjectId, prop: PropertyIdentifier, v: Value, now_ms: u64) Error!void {
            const obj = self.find(id) orelse return;
            const p = obj.find(prop) orelse return;
            p.value = v;
            if (p.cov_reported and self.covDue(obj, p)) try self.notifyCov(obj, now_ms);
        }

        /// Receives at most one datagram, answers it, and expires at most one
        /// lapsed subscription.
        pub fn poll(self: *Self, now_ms: u64) Error!Event {
            self.expireSubscriptions(now_ms);
            try self.segmentTimer(now_ms);
            if (self.rx_seg.active and now_ms >= self.rx_seg.last_ms +| self.config.segment_timeout_ms) self.rx_seg.active = false;
            if (self.comm_until_ms) |t| if (now_ms >= t) {
                self.comm = .enable;
                self.comm_until_ms = null;
            };
            if (try self.evaluateEvents(now_ms)) |ev| return ev;
            const got = (try self.tp.recv(&self.rx)) orelse return .none;
            return self.handle(got.from, got.bytes, now_ms) catch |e| switch (e) {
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

        pub fn subscriptionCount(self: *const Self) usize {
            var n: usize = 0;
            for (self.subs) |s| {
                if (s.active) n += 1;
            }
            return n;
        }

        // ── internals ──────────────────────────────────────────────────────

        fn iAmBody(self: *Self, w: *tag.Writer) Error!void {
            try (service.IAm{
                .device = self.deviceId(),
                .max_apdu_accepted = try self.config.max_apdu.octets(),
                // Saying what this device cannot do up front is what keeps a
                // peer from ever trying.
                .segmentation = if (self.config.segmented_responses)
                    (if (self.config.reassembly != null) types.Segmentation.both else .transmit)
                else if (self.config.reassembly != null) .receive else .none,
                .vendor_id = self.config.vendor_id,
            }).encode(w);
        }

        fn handle(self: *Self, from: BipAddress, dgram: []u8, now_ms: u64) Error!Event {
            const b = try bvll.decode(dgram);
            const origin = switch (b) {
                .forwarded_npdu => |f| f.origin,
                else => from,
            };
            const npdu_bytes = b.npdu() orelse return .none;
            const n = try npdu.decode(npdu_bytes);
            const a_bytes = switch (n.payload) {
                .apdu => |x| x,
                .network => return .none,
            };
            const a = try apdu.decode(a_bytes);

            // `disable`: nothing is answered but the two services that can end
            // it (clause 16.1.3).
            if (self.comm == .disable) {
                const allowed = switch (a) {
                    .confirmed_request => |r| r.service == .device_communication_control or r.service == .reinitialize_device,
                    else => false,
                };
                if (!allowed) return .none;
            }

            switch (a) {
                .unconfirmed_request => |u| switch (u.service) {
                    .who_is => {
                        const wi = try service.WhoIs.decode(u.data);
                        if (!wi.matches(self.config.instance)) return .none;
                        // Answer the way the question arrived (see
                        // `announceTo`).
                        if (b.function() == .original_unicast_npdu) {
                            try self.announceTo(origin);
                        } else {
                            try self.sendIAm(null);
                        }
                        return .announced;
                    },
                    .who_has => return self.handleWhoHas(u.data, origin, b.function()),
                    .time_synchronization, .utc_time_synchronization => {
                        const ts = service.TimeSynchronization.decode(u.data) catch return .none;
                        return .{ .time_synchronized = .{ .time = ts.time, .utc = u.service == .utc_time_synchronization } };
                    },
                    else => return .unhandled,
                },
                .confirmed_request => |r| {
                    if (r.segment != null) {
                        if (self.config.reassembly == null) {
                            // Refuse rather than buffer: this device was not
                            // given room to reassemble, and said so in its I-Am.
                            try self.sendApdu(origin, apdu.segmentationNotSupported(r.invoke_id, true));
                            return .unhandled;
                        }
                        return self.handleRequestSegment(origin, r, now_ms);
                    }
                    return self.serveConfirmed(origin, r, now_ms);
                },
                .segment_ack => |sa| return self.handleSegmentAck(origin, sa, now_ms),
                .simple_ack => |s| {
                    // The acknowledgement of one of our confirmed COV
                    // notifications.
                    for (&self.subs) |*sub| {
                        if (sub.active and sub.outstanding == s.invoke_id) sub.outstanding = null;
                    }
                    return .none;
                },
                .abort, .reject, .err => {
                    if (self.seg.active and self.seg.invoke_id == a.invokeId() and self.seg.peer.eql(origin)) self.seg.active = false;
                    if (self.rx_seg.active and self.rx_seg.invoke_id == a.invokeId() and self.rx_seg.peer.eql(origin)) self.rx_seg.active = false;
                    for (&self.subs) |*sub| {
                        if (sub.active and sub.outstanding == a.invokeId()) sub.outstanding = null;
                    }
                    return .none;
                },
                else => return .unhandled,
            }
        }

        fn serveConfirmed(self: *Self, origin: BipAddress, r: apdu.ConfirmedRequest, now_ms: u64) Error!Event {
            return switch (r.service) {
                .read_property => self.handleReadProperty(origin, r, now_ms),
                .read_property_multiple => self.handleRpm(origin, r, now_ms),
                .write_property => self.handleWriteProperty(origin, r),
                .write_property_multiple => self.handleWpm(origin, r),
                .device_communication_control => self.handleDcc(origin, r, now_ms),
                .reinitialize_device => self.handleReinitialize(origin, r),
                .subscribe_cov => self.handleSubscribeCov(origin, r, now_ms),
                .acknowledge_alarm => self.handleAcknowledgeAlarm(origin, r),
                .get_event_information => self.handleGetEventInformation(origin, r),
                .get_alarm_summary => self.handleGetAlarmSummary(origin, r),
                .life_safety_operation => self.handleLifeSafetyOperation(origin, r),
                else => blk: {
                    try self.sendApdu(origin, .{ .reject = .{
                        .invoke_id = r.invoke_id,
                        .reason = .unrecognized_service,
                    } });
                    break :blk .unhandled;
                },
            };
        }

        /// One segment of a segmented request (clause 5.4.5): in order, it is
        /// appended and acknowledged when the window is full or the last one
        /// arrived (and then the whole request is served); out of order or
        /// duplicate, it is answered with a negative `SegmentACK` naming the
        /// last in-order segment, which makes the sender go back to the one
        /// after it.
        fn handleRequestSegment(self: *Self, origin: BipAddress, r: apdu.ConfirmedRequest, now_ms: u64) Error!Event {
            const buf = self.config.reassembly.?;
            const seg = r.segment.?;
            const rs = &self.rx_seg;
            const mine = rs.active and rs.invoke_id == r.invoke_id and rs.peer.eql(origin);
            if (!mine) {
                if (seg.sequence_number != 0) {
                    // The middle of something never started (or given up).
                    try self.sendApdu(origin, .{ .abort = .{ .server = true, .invoke_id = r.invoke_id, .reason = .invalid_apdu_in_this_state } });
                    return .unhandled;
                }
                if (rs.active) {
                    try self.sendApdu(origin, .{ .abort = .{ .server = true, .invoke_id = r.invoke_id, .reason = .out_of_resources } });
                    return .{ .refused = .{ .class = .resources, .code = .abort_other } };
                }
                rs.* = .{
                    .active = true,
                    .invoke_id = r.invoke_id,
                    .peer = origin,
                    .svc = r.service,
                    .window = @max(1, @min(seg.window_size, self.config.segment_window)),
                    .last_ms = now_ms,
                };
            }
            if (seg.sequence_number != rs.expected or r.service != rs.svc) {
                try self.sendRequestSegmentAck(origin, r.invoke_id, true, rs.expected -% 1, rs.window);
                return .none;
            }
            if (r.data.len > buf.len - rs.len) {
                rs.active = false;
                try self.sendApdu(origin, .{ .abort = .{ .server = true, .invoke_id = r.invoke_id, .reason = .buffer_overflow } });
                return .{ .refused = .{ .class = .services, .code = .abort_buffer_overflow } };
            }
            @memcpy(buf[rs.len..][0..r.data.len], r.data);
            rs.len += r.data.len;
            rs.expected +%= 1;
            rs.since_ack += 1;
            rs.last_ms = now_ms;
            if (!seg.more_follows) {
                try self.sendRequestSegmentAck(origin, r.invoke_id, false, seg.sequence_number, rs.window);
                rs.active = false;
                var whole = r;
                whole.segment = null;
                whole.data = buf[0..rs.len];
                return self.serveConfirmed(origin, whole, now_ms);
            }
            if (rs.since_ack >= rs.window) {
                try self.sendRequestSegmentAck(origin, r.invoke_id, false, seg.sequence_number, rs.window);
                rs.since_ack = 0;
            }
            return .none;
        }

        fn sendRequestSegmentAck(self: *Self, to: BipAddress, invoke_id: u8, negative: bool, seq: u8, window: u8) Error!void {
            try self.sendApdu(to, .{ .segment_ack = .{
                .negative = negative,
                .server = true,
                .invoke_id = invoke_id,
                .sequence_number = seq,
                .actual_window_size = window,
            } });
        }

        // ── alarms and events (clause 13) ──────────────────────────────────

        /// One round of event detection: every object with `Property.event` is
        /// judged by its algorithm (`planEvent`); the first one whose
        /// condition has held for its delay makes the transition.
        fn evaluateEvents(self: *Self, now_ms: u64) Error!?Event {
            if (!self.config.intrinsic_reporting) return null;
            for (self.objects) |*obj| {
                const esp = obj.find(.event_state) orelse continue;
                const ed = esp.event orelse continue;
                const pl = planEvent(self.objects, self.deviceId(), obj, ed) orelse continue;
                // Fault detection takes precedence over every algorithm, and a
                // fault goes back to normal before the algorithm is judged.
                const faulty = pl.reliability != .no_fault_detected;
                const want: ?types.EventState = if (faulty)
                    (if (ed.state != .fault or ed.reliability != pl.reliability) .fault else null)
                else if (ed.state == .fault) .normal else pl.want;
                const to = want orelse {
                    ed.pending = null;
                    continue;
                };
                if (ed.pending != to) {
                    ed.pending = to;
                    ed.pending_since_ms = now_ms;
                }
                const delay_s: u32 = if (to == .normal) (pl.delay_normal orelse pl.delay) else pl.delay;
                if (now_ms -| ed.pending_since_ms < @as(u64, delay_s) * 1000) continue;

                const from = ed.state;
                ed.state = to;
                ed.pending = null;
                if (to == .fault) ed.reliability = pl.reliability;
                self.event_seq +%= 1;
                const tr = events.Transition.into(to);
                const stamp: events.TimeStamp = .{ .sequence_number = self.event_seq };
                const etype: events.EventType = if (from == .fault or to == .fault) .change_of_reliability else pl.event_type;
                ed.stamps[@backingInt(tr)] = stamp;
                ed.stamp_states[@backingInt(tr)] = to;
                ed.stamp_types[@backingInt(tr)] = etype;
                switch (pl.ctx) {
                    .change_of_value_real => |v| ed.cov_real = v,
                    .change_of_value_bits => |b| ed.saveBits(b),
                    else => {},
                }
                const enabled = (bitsOf(obj.find(.event_enable)) orelse events.TransitionBits.all).get(tr);
                const cls = self.classOf(obj);
                const needs_ack = if (cls) |c| (bitsOf(c.find(.ack_required)) orelse events.TransitionBits{}).get(tr) else false;
                ed.acked.set(tr, !(enabled and needs_ack));
                ed.sync(obj.properties);
                if (enabled and self.comm == .enable) {
                    var vbuf: [224]u8 = undefined;
                    var vw = tag.Writer.init(&vbuf);
                    const has_values = try writeEventValues(&vw, pl, from, to);
                    try self.distribute(obj, cls, tr, .{
                        .process_id = 0,
                        .initiating_device = self.deviceId(),
                        .event_object = obj.id,
                        .time_stamp = stamp,
                        .notification_class = unsignedOf(obj.find(.notification_class)) orelse 0,
                        .priority = classPriority(cls, tr),
                        .event_type = etype,
                        .notify_type = @fromBackingInt(enumOf(obj.find(.notify_type)) orelse 0),
                        .ack_required = needs_ack,
                        .from_state = from,
                        .to_state = to,
                        .values = if (has_values) vw.written()[1 .. vw.written().len - 1] else null,
                    });
                }
                return .{ .event_transition = .{ .object = obj.id, .from = from, .to = to } };
            }
            return null;
        }

        /// The Notification Class object an event-initiating object names.
        fn classOf(self: *Self, obj: *Object) ?*Object {
            const n = unsignedOf(obj.find(.notification_class)) orelse return null;
            for (self.objects) |*o| {
                if (o.id.type == .notification_class and o.id.instance == n) return o;
            }
            return null;
        }

        /// Sends `base` to every recipient of the class whose `transitions`
        /// include `tr`. Only recipients given by **address** (network 0, a
        /// six-octet BACnet/IP address) are served: this device has no
        /// address binding to turn a device identifier into one. Valid days
        /// and times are not evaluated (no wall clock). A confirmed
        /// notification is sent once, not retried.
        fn distribute(self: *Self, obj: *Object, cls: ?*Object, tr: events.Transition, base: events.EventNotification) Error!void {
            _ = obj;
            const c = cls orelse return;
            const rl = c.find(.recipient_list) orelse return;
            if (rl.value != .raw) return;
            var r = tag.Reader.init(rl.value.raw);
            while (!r.atEnd()) {
                const d = parseDestination(&r) catch return;
                if (!d.transitions.get(tr)) continue;
                const to = d.address orelse continue;
                var n = base;
                n.process_id = d.process_id;
                var body: [352]u8 = undefined;
                var w = tag.Writer.init(&body);
                try n.encode(&w);
                if (d.confirmed) {
                    const id = self.next_invoke;
                    self.next_invoke +%= 1;
                    try self.sendApdu(to, .{ .confirmed_request = .{
                        .invoke_id = id,
                        .service = .confirmed_event_notification,
                        .max_apdu = self.config.max_apdu,
                        .data = w.written(),
                    } });
                } else {
                    try self.sendApdu(to, .{ .unconfirmed_request = .{
                        .service = .unconfirmed_event_notification,
                        .data = w.written(),
                    } });
                }
            }
        }

        fn handleAcknowledgeAlarm(self: *Self, to: BipAddress, r: apdu.ConfirmedRequest) Error!Event {
            const ak = events.AcknowledgeAlarm.decode(r.data) catch {
                try self.sendApdu(to, .{ .reject = .{ .invoke_id = r.invoke_id, .reason = .invalid_tag } });
                return .{ .refused = .{ .class = .services, .code = .reject_invalid_tag } };
            };
            const obj = self.find(ak.event_object) orelse
                return self.refuse(to, r.invoke_id, .acknowledge_alarm, .object, .unknown_object);
            const ed = (obj.find(.event_state) orelse
                return self.refuse(to, r.invoke_id, .acknowledge_alarm, .object, .unknown_object)).event orelse
                return self.refuse(to, r.invoke_id, .acknowledge_alarm, .object, .unknown_object);
            const tr = events.Transition.into(ak.state);
            const ti = @backingInt(tr);
            if (ed.stamp_states[ti] != ak.state)
                return self.refuse(to, r.invoke_id, .acknowledge_alarm, .services, .invalid_event_state);
            if (!ak.time_stamp.eql(ed.stamps[ti]))
                return self.refuse(to, r.invoke_id, .acknowledge_alarm, .services, .invalid_time_stamp);
            try self.sendApdu(to, .{ .simple_ack = .{ .invoke_id = r.invoke_id, .service = .acknowledge_alarm } });
            // Acknowledging what is already acknowledged succeeds and says
            // nothing more.
            if (ed.acked.get(tr)) return .{ .alarm_acknowledged = .{ .object = obj.id, .state = ak.state } };
            ed.acked.set(tr, true);
            ed.sync(obj.properties);
            if (self.comm == .enable) {
                const cls = self.classOf(obj);
                try self.distribute(obj, cls, tr, .{
                    .process_id = 0,
                    .initiating_device = self.deviceId(),
                    .event_object = obj.id,
                    .time_stamp = ak.time_of_ack,
                    .notification_class = unsignedOf(obj.find(.notification_class)) orelse 0,
                    .priority = classPriority(cls, tr),
                    .event_type = ed.stamp_types[ti],
                    .notify_type = .ack_notification,
                    .to_state = ak.state,
                });
            }
            return .{ .alarm_acknowledged = .{ .object = obj.id, .state = ak.state } };
        }

        /// `LifeSafetyOperation` (clause 13.13): checked and acknowledged,
        /// then reported as `Event.life_safety_operation` for the application
        /// to act on. A named object has to be a life safety point or zone of
        /// this device.
        fn handleLifeSafetyOperation(self: *Self, to: BipAddress, r: apdu.ConfirmedRequest) Error!Event {
            const req = events.LifeSafetyOperationRequest.decode(r.data) catch |e| {
                const reason: types.RejectReason = switch (e) {
                    error.InvalidValue, error.InvalidParameter => .parameter_out_of_range,
                    error.MissingParameter => .missing_required_parameter,
                    else => .invalid_tag,
                };
                try self.sendApdu(to, .{ .reject = .{ .invoke_id = r.invoke_id, .reason = reason } });
                return .{ .refused = .{ .class = .services, .code = .reject_invalid_tag } };
            };
            if (req.object) |o| {
                const obj = self.find(o) orelse
                    return self.refuse(to, r.invoke_id, .life_safety_operation, .object, .unknown_object);
                if (obj.id.type != .life_safety_point and obj.id.type != .life_safety_zone)
                    return self.refuse(to, r.invoke_id, .life_safety_operation, .object, .unsupported_object_type);
            }
            try self.sendApdu(to, .{ .simple_ack = .{ .invoke_id = r.invoke_id, .service = .life_safety_operation } });
            return .{ .life_safety_operation = .{ .process_id = req.process_id, .request = req.request, .object = req.object } };
        }

        /// The room a GetEventInformation / GetAlarmSummary answer may use.
        fn answerRoom(self: *Self, r: apdu.ConfirmedRequest) usize {
            const mine = self.config.max_apdu.octets() catch 1476;
            const theirs = r.max_apdu.octets() catch 50;
            // 3 octets of ComplexACK header, 3 of trailer (`moreEvents`).
            return @min(mine, theirs) - 6;
        }

        fn handleGetEventInformation(self: *Self, to: BipAddress, r: apdu.ConfirmedRequest) Error!Event {
            const req = events.GetEventInformation.decode(r.data) catch {
                try self.sendApdu(to, .{ .reject = .{ .invoke_id = r.invoke_id, .reason = .invalid_tag } });
                return .{ .refused = .{ .class = .services, .code = .reject_invalid_tag } };
            };
            var skipping = req.last_received != null;
            if (req.last_received) |last| {
                if (self.find(last) == null)
                    return self.refuse(to, r.invoke_id, .get_event_information, .object, .unknown_object);
            }
            const room = self.answerRoom(r);
            var list: [transport.max_datagram]u8 = undefined;
            var lw = tag.Writer.init(list[0..@min(room, list.len)]);
            var more = false;
            for (self.objects) |*obj| {
                if (skipping) {
                    if (obj.id.eql(req.last_received.?)) skipping = false;
                    continue;
                }
                const ed = (obj.find(.event_state) orelse continue).event orelse continue;
                if (ed.state == .normal and ed.acked.bits == 0b111) continue;
                const cls = self.classOf(obj);
                var one: [96]u8 = undefined;
                var ow = tag.Writer.init(&one);
                try (events.EventSummary{
                    .object = obj.id,
                    .state = ed.state,
                    .acked_transitions = ed.acked,
                    .time_stamps = ed.stamps,
                    .notify_type = @fromBackingInt(enumOf(obj.find(.notify_type)) orelse 0),
                    .event_enable = bitsOf(obj.find(.event_enable)) orelse events.TransitionBits.all,
                    .priorities = .{ classPriority(cls, .to_offnormal), classPriority(cls, .to_fault), classPriority(cls, .to_normal) },
                }).encode(&ow);
                lw.raw(ow.written()) catch {
                    more = true;
                    break;
                };
            }
            var body: [transport.max_datagram]u8 = undefined;
            var w = tag.Writer.init(&body);
            try events.GetEventInformationAck.encode(lw.written(), more, &w);
            try self.sendApdu(to, .{ .complex_ack = .{
                .invoke_id = r.invoke_id,
                .service = .get_event_information,
                .data = w.written(),
            } });
            return .{ .read = .{ .object = self.deviceId(), .property = .event_state } };
        }

        fn handleGetAlarmSummary(self: *Self, to: BipAddress, r: apdu.ConfirmedRequest) Error!Event {
            if (r.data.len != 0) {
                try self.sendApdu(to, .{ .reject = .{ .invoke_id = r.invoke_id, .reason = .too_many_arguments } });
                return .{ .refused = .{ .class = .services, .code = .reject_too_many_arguments } };
            }
            var body: [transport.max_datagram]u8 = undefined;
            const room = @min(self.answerRoom(r), body.len);
            var w = tag.Writer.init(body[0..room]);
            for (self.objects) |*obj| {
                const ed = (obj.find(.event_state) orelse continue).event orelse continue;
                if (ed.state == .normal) continue;
                if (enumOf(obj.find(.notify_type)) orelse 0 != @backingInt(events.NotifyType.alarm)) continue;
                (events.AlarmSummary{ .object = obj.id, .state = ed.state, .acked_transitions = ed.acked }).encode(&w) catch
                    return self.abortOverflow(to, r.invoke_id);
            }
            try self.sendApdu(to, .{ .complex_ack = .{
                .invoke_id = r.invoke_id,
                .service = .get_alarm_summary,
                .data = w.written(),
            } });
            return .{ .read = .{ .object = self.deviceId(), .property = .event_state } };
        }

        fn handleWhoHas(
            self: *Self,
            data: []const u8,
            origin: BipAddress,
            arrived_as: bvll.Function,
        ) Error!Event {
            const wh = try service.WhoHas.decode(data);
            if (wh.low) |lo| {
                const hi = wh.high orelse service.max_instance;
                if (self.config.instance < lo or self.config.instance > hi) return .none;
            }
            const obj: *Object = switch (wh.target) {
                .object_id => |oid| self.find(oid) orelse return .none,
                .object_name => |name| blk: {
                    for (self.objects) |*o| {
                        const p = o.find(.object_name) orelse continue;
                        switch (p.value) {
                            .string => |s| if (std.mem.eql(u8, s, name)) break :blk o,
                            else => {},
                        }
                    }
                    return .none;
                },
            };
            const name_prop = obj.find(.object_name);
            const name: []const u8 = if (name_prop) |p| switch (p.value) {
                .string => |s| s,
                else => "",
            } else "";

            var body: [128]u8 = undefined;
            var w = tag.Writer.init(&body);
            try (service.IHave{
                .device = self.deviceId(),
                .object = obj.id,
                .object_name = name,
            }).encode(&w);
            var a_buf: [160]u8 = undefined;
            const a = try apdu.encode(.{ .unconfirmed_request = .{
                .service = .i_have,
                .data = w.written(),
            } }, &a_buf);
            var n_buf: [192]u8 = undefined;
            // Same rule as I-Am: answer the way the question arrived.
            if (arrived_as == .original_unicast_npdu) {
                const n = try npdu.encode(.{}, a, &n_buf);
                const d = try bvll.wrap(.original_unicast_npdu, n, &self.tx);
                try self.tp.send(origin, d);
                return .answered_who_has;
            }
            const n = try npdu.encode(
                .{ .destination = npdu.NetAddress.global, .hop_count = 255 },
                a,
                &n_buf,
            );
            const d = try bvll.wrap(.original_broadcast_npdu, n, &self.tx);
            try self.tp.broadcast(d);
            return .answered_who_has;
        }

        fn handleReadProperty(
            self: *Self,
            to: BipAddress,
            r: apdu.ConfirmedRequest,
            now_ms: u64,
        ) Error!Event {
            const rp = service.ReadProperty.decode(r.data) catch {
                try self.sendApdu(to, .{ .reject = .{
                    .invoke_id = r.invoke_id,
                    .reason = .invalid_tag,
                } });
                return .{ .refused = .{ .class = .services, .code = .reject_invalid_tag } };
            };
            const obj = self.find(rp.object) orelse
                return self.refuse(to, r.invoke_id, .read_property, .object, .unknown_object);
            const p = obj.find(rp.property) orelse
                return self.refuse(to, r.invoke_id, .read_property, .property, .unknown_property);
            var body: [max_segmented_reply]u8 = undefined;
            var w = tag.Writer.init(if (self.config.segmented_responses) &body else body[0..transport.max_datagram]);
            var vbuf: [4096]u8 = undefined;
            var vw = tag.Writer.init(if (self.config.segmented_responses) &vbuf else vbuf[0..512]);
            if (try encodeIndexed(p, rp.array_index, &vw)) |e|
                return self.refuse(to, r.invoke_id, .read_property, e.class, e.code);
            (service.ReadPropertyAck{
                .object = rp.object,
                .property = rp.property,
                .array_index = rp.array_index,
                .value = vw.written(),
            }).encode(&w) catch
                return self.abortOverflow(to, r.invoke_id);

            if (try self.replyComplex(to, r, .read_property, w.written(), now_ms)) |ev| return ev;
            return .{ .read = .{ .object = rp.object, .property = rp.property } };
        }

        fn handleRpm(self: *Self, to: BipAddress, r: apdu.ConfirmedRequest, now_ms: u64) Error!Event {
            var body: [max_segmented_reply]u8 = undefined;
            var w = tag.Writer.init(if (self.config.segmented_responses) &body else body[0..transport.max_datagram]);
            var b = service.RpmAckBuilder.init(&w);

            var it = service.RpmRequestIterator.init(r.data);
            var last: ObjectId = self.deviceId();
            var any = false;
            while (true) {
                const spec = (it.next() catch {
                    try self.sendApdu(to, .{ .reject = .{
                        .invoke_id = r.invoke_id,
                        .reason = .invalid_tag,
                    } });
                    return .{ .refused = .{ .class = .services, .code = .reject_invalid_tag } };
                }) orelse break;
                any = true;
                last = spec.object;
                b.object(spec.object) catch return self.abortOverflow(to, r.invoke_id);
                const obj = self.find(spec.object);

                var props = spec.properties();
                while (try props.next()) |ref| {
                    const o = obj orelse {
                        b.accessError(ref.property, ref.array_index, .object, .unknown_object) catch
                            return self.abortOverflow(to, r.invoke_id);
                        continue;
                    };
                    if (ref.property.isSpecial()) {
                        // ALL / REQUIRED / OPTIONAL expand to a group of the
                        // object's own properties. This is the whole reason
                        // the wildcards exist, and a device that answers them
                        // with `unknown_property` is a common interop bug.
                        for (o.properties) |*prop| {
                            const wanted = switch (ref.property) {
                                .all => true,
                                .required => prop.required,
                                .optional => !prop.required,
                                else => unreachable,
                            };
                            if (!wanted) continue;
                            self.emitValue(&b, prop, null) catch
                                return self.abortOverflow(to, r.invoke_id);
                        }
                        continue;
                    }
                    const prop = o.find(ref.property) orelse {
                        b.accessError(ref.property, ref.array_index, .property, .unknown_property) catch
                            return self.abortOverflow(to, r.invoke_id);
                        continue;
                    };
                    self.emitValue(&b, prop, ref.array_index) catch return self.abortOverflow(to, r.invoke_id);
                }
            }
            if (!any) {
                try self.sendApdu(to, .{ .reject = .{
                    .invoke_id = r.invoke_id,
                    .reason = .missing_required_parameter,
                } });
                return .{ .refused = .{
                    .class = .services,
                    .code = .reject_missing_required_parameter,
                } };
            }
            b.finish() catch return self.abortOverflow(to, r.invoke_id);

            if (self.replyComplex(to, r, .read_property_multiple, w.written(), now_ms) catch
                return self.abortOverflow(to, r.invoke_id)) |ev| return ev;
            return .{ .read = .{ .object = last, .property = .all } };
        }

        fn emitValue(self: *Self, b: *service.RpmAckBuilder, prop: *const Property, index: ?u32) Error!void {
            var vbuf: [4096]u8 = undefined;
            var vw = tag.Writer.init(if (self.config.segmented_responses) &vbuf else vbuf[0..512]);
            if (try encodeIndexed(prop, index, &vw)) |e| return b.accessError(prop.id, index, e.class, e.code);
            try b.value(prop.id, index, vw.written());
        }

        fn handleWriteProperty(
            self: *Self,
            to: BipAddress,
            r: apdu.ConfirmedRequest,
        ) Error!Event {
            const wp = service.WriteProperty.decode(r.data) catch {
                try self.sendApdu(to, .{ .reject = .{
                    .invoke_id = r.invoke_id,
                    .reason = .invalid_tag,
                } });
                return .{ .refused = .{ .class = .services, .code = .reject_invalid_tag } };
            };
            const target = switch (self.checkWrite(wp.object, wp.property, wp.value, wp.isRelinquish(), wp.priority)) {
                .ok => |t| t,
                .refused => |e| return self.refuse(to, r.invoke_id, .write_property, e.class, e.code),
            };
            applyWrite(target, wp.priority);
            try self.sendApdu(to, .{ .simple_ack = .{
                .invoke_id = r.invoke_id,
                .service = .write_property,
            } });
            return .{ .wrote = .{ .object = wp.object, .property = wp.property } };
        }

        const WriteCheck = union(enum) {
            ok: struct { obj: *Object, prop: *Property, value: Value },
            refused: struct { class: types.ErrorClass, code: types.ErrorCode },
        };

        /// What clause 15.9.2 / 15.10.2 require of one write before it is
        /// applied: the object and property exist, the property is writable,
        /// a relinquish has something to hand back to, the datum has the
        /// property's type.
        fn checkWrite(self: *Self, oid: ObjectId, property: PropertyIdentifier, value: []const u8, relinquish: bool, priority: ?u8) WriteCheck {
            const obj = self.find(oid) orelse
                return .{ .refused = .{ .class = .object, .code = .unknown_object } };
            const p = obj.find(property) orelse
                return .{ .refused = .{ .class = .property, .code = .unknown_property } };
            if (!p.writable)
                return .{ .refused = .{ .class = .property, .code = .write_access_denied } };
            if (p.priority_slots != null) {
                // Commandable: a relinquish is a Null, whatever the kind of the
                // property; priority 6 belongs to the minimum on/off algorithm.
                if (priority != null and priority.? == 6)
                    return .{ .refused = .{ .class = .property, .code = .write_access_denied } };
                if (relinquish) return .{ .ok = .{ .obj = obj, .prop = p, .value = .null } };
                const cv = Value.parse(value) orelse
                    return .{ .refused = .{ .class = .property, .code = .invalid_data_type } };
                if (!Value.sameKind(cv, p.value))
                    return .{ .refused = .{ .class = .property, .code = .invalid_data_type } };
                return .{ .ok = .{ .obj = obj, .prop = p, .value = cv } };
            }
            // Relinquishing is not "write null": it hands the slot back, and a
            // property with no priority array has nothing to hand back to.
            if (relinquish and p.value != .null)
                return .{ .refused = .{ .class = .property, .code = .optional_functionality_not_supported } };
            const parsed = Value.parse(value) orelse
                return .{ .refused = .{ .class = .property, .code = .invalid_data_type } };
            if (!Value.sameKind(parsed, p.value))
                return .{ .refused = .{ .class = .property, .code = .invalid_data_type } };
            return .{ .ok = .{ .obj = obj, .prop = p, .value = parsed } };
        }

        /// Stores a checked write: a plain property takes the value, a
        /// commandable one fills or empties the slot at `priority` (16 when
        /// none) and takes the highest-priority command, else the
        /// `relinquish_default`.
        fn applyWrite(t: anytype, priority: ?u8) void {
            const slots = t.prop.priority_slots orelse {
                t.prop.value = t.value;
                return;
            };
            const ix: usize = (priority orelse 16) - 1;
            slots[ix] = if (t.value == .null) null else t.value;
            for (slots) |slot| {
                if (slot) |v| {
                    t.prop.value = v;
                    return;
                }
            }
            if (t.obj.find(.relinquish_default)) |d| t.prop.value = d.value;
        }

        /// `WritePropertyMultiple` (clause 15.10): the writes are applied in
        /// order and the first that fails ends the request, earlier ones
        /// stay applied. A request that cannot be decoded at all is rejected;
        /// one that breaks after a write was applied is an Error whose first
        /// failed attempt names object instance 4194303 (addendum 135-2016bl).
        /// Sends a ComplexACK. When the device may segment and the reply is
        /// larger than the requester's max APDU, it is sent as segments
        /// instead (null is returned when it went out whole).
        fn replyComplex(self: *Self, to: BipAddress, r: apdu.ConfirmedRequest, svc: types.ConfirmedService, data: []const u8, now_ms: u64) Error!?Event {
            if (self.config.segmented_responses) {
                const mine = self.config.max_apdu.octets() catch 1476;
                const theirs = r.max_apdu.octets() catch 50;
                const limit = @min(mine, theirs);
                if (3 + data.len > limit) return try self.startSegments(to, r, svc, data, limit, now_ms);
            }
            try self.sendApdu(to, .{ .complex_ack = .{ .invoke_id = r.invoke_id, .service = svc, .data = data } });
            return null;
        }

        fn startSegments(self: *Self, to: BipAddress, r: apdu.ConfirmedRequest, svc: types.ConfirmedService, data: []const u8, limit: usize, now_ms: u64) Error!?Event {
            if (!r.segmented_response_accepted) {
                try self.sendApdu(to, apdu.segmentationNotSupported(r.invoke_id, true));
                return .{ .refused = .{ .class = .services, .code = .abort_segmentation_not_supported } };
            }
            const seg_size = limit - 5;
            const total = (data.len + seg_size - 1) / seg_size;
            const accepted: usize = switch (r.max_segments) {
                .unspecified => 255,
                .two => 2,
                .four => 4,
                .eight => 8,
                .sixteen => 16,
                .thirty_two => 32,
                .sixty_four => 64,
                .more_than_64 => 255,
            };
            if (data.len > max_segmented_reply or total > 255 or total > accepted) {
                try self.sendApdu(to, .{ .abort = .{ .server = true, .invoke_id = r.invoke_id, .reason = .apdu_too_long } });
                return .{ .refused = .{ .class = .services, .code = .abort_buffer_overflow } };
            }
            if (self.seg.active) {
                try self.sendApdu(to, .{ .abort = .{ .server = true, .invoke_id = r.invoke_id, .reason = .out_of_resources } });
                return .{ .refused = .{ .class = .resources, .code = .abort_other } };
            }
            const sg = &self.seg;
            @memcpy(sg.data[0..data.len], data);
            sg.active = true;
            sg.peer = to;
            sg.invoke_id = r.invoke_id;
            sg.svc = svc;
            sg.len = data.len;
            sg.seg_size = seg_size;
            sg.total = @intCast(total);
            sg.next = 0;
            sg.base = 0;
            sg.window = @max(1, self.config.segment_window);
            sg.retries_left = self.config.segment_retries;
            try self.sendWindow(now_ms);
            return .{ .read = .{ .object = self.deviceId(), .property = .all } };
        }

        /// Sends the segments from `next` up to the end of the window.
        fn sendWindow(self: *Self, now_ms: u64) Error!void {
            const sg = &self.seg;
            while (sg.next < sg.total and sg.next < sg.base + sg.window) : (sg.next += 1) {
                const off = @as(usize, sg.next) * sg.seg_size;
                const chunk = sg.data[off..@min(off + sg.seg_size, sg.len)];
                try self.sendApdu(sg.peer, .{ .complex_ack = .{
                    .invoke_id = sg.invoke_id,
                    .service = sg.svc,
                    .segment = .{
                        .sequence_number = @truncate(sg.next),
                        .window_size = sg.window,
                        .more_follows = sg.next + 1 < sg.total,
                    },
                    .data = chunk,
                } });
            }
            sg.deadline_ms = now_ms + self.config.segment_timeout_ms;
        }

        /// A `SegmentACK` from the requester (clause 5.4.4): a positive one
        /// opens the next window, a negative one makes the sender go back to
        /// the segment after the one it names.
        fn handleSegmentAck(self: *Self, from: BipAddress, sa: apdu.SegmentAck, now_ms: u64) Error!Event {
            const sg = &self.seg;
            if (!sg.active or sa.server or sa.invoke_id != sg.invoke_id or !from.eql(sg.peer)) return .none;
            sg.base = @as(u16, sa.sequence_number) + 1;
            if (sa.negative) sg.next = sg.base;
            if (sg.base >= sg.total) {
                sg.active = false;
                return .{ .segmented_reply_sent = .{ .invoke_id = sa.invoke_id, .segments = sg.total } };
            }
            sg.window = @max(1, @min(sa.actual_window_size, self.config.segment_window));
            sg.retries_left = self.config.segment_retries;
            try self.sendWindow(now_ms);
            return .none;
        }

        /// The window was not acknowledged in time: send it again, or give
        /// the transfer up after the configured retries.
        fn segmentTimer(self: *Self, now_ms: u64) Error!void {
            const sg = &self.seg;
            if (!sg.active or now_ms < sg.deadline_ms) return;
            if (sg.retries_left == 0) {
                sg.active = false;
                try self.sendApdu(sg.peer, .{ .abort = .{ .server = true, .invoke_id = sg.invoke_id, .reason = .tsm_timeout } });
                return;
            }
            sg.retries_left -= 1;
            sg.next = sg.base;
            try self.sendWindow(now_ms);
        }

        fn handleWpm(self: *Self, to: BipAddress, r: apdu.ConfirmedRequest) Error!Event {
            var it = service.WpmRequestIterator.init(r.data);
            var done: usize = 0;
            while (true) {
                const spec = (it.next() catch return self.wpmDecodeFailure(to, r.invoke_id, done)) orelse break;
                var wi = spec.writes();
                while (true) {
                    const pw = (wi.next() catch return self.wpmDecodeFailure(to, r.invoke_id, done)) orelse break;
                    switch (self.checkWrite(spec.object, pw.property, pw.value, pw.isRelinquish(), pw.priority)) {
                        .ok => |t| {
                            applyWrite(t, pw.priority);
                            done += 1;
                        },
                        .refused => |e| return self.wpmFailure(to, r.invoke_id, e.class, e.code, spec.object, pw.property, pw.array_index),
                    }
                }
            }
            if (done == 0) return self.wpmDecodeFailure(to, r.invoke_id, 0);
            try self.sendApdu(to, .{ .simple_ack = .{
                .invoke_id = r.invoke_id,
                .service = .write_property_multiple,
            } });
            return .{ .wrote_multiple = .{ .count = done } };
        }

        fn wpmDecodeFailure(self: *Self, to: BipAddress, invoke_id: u8, done: usize) Error!Event {
            if (done == 0) {
                try self.sendApdu(to, .{ .reject = .{ .invoke_id = invoke_id, .reason = .invalid_tag } });
                return .{ .refused = .{ .class = .services, .code = .reject_invalid_tag } };
            }
            return self.wpmFailure(
                to,
                invoke_id,
                .services,
                .invalid_tag,
                .{ .type = .device, .instance = service.max_instance },
                .object_identifier,
                null,
            );
        }

        fn wpmFailure(
            self: *Self,
            to: BipAddress,
            invoke_id: u8,
            class: types.ErrorClass,
            code: types.ErrorCode,
            object: ObjectId,
            property: PropertyIdentifier,
            array_index: ?u32,
        ) Error!Event {
            var xbuf: [32]u8 = undefined;
            var xw = tag.Writer.init(&xbuf);
            try service.encodeFirstFailedWrite(&xw, object, property, array_index);
            try self.sendApdu(to, .{ .err = .{
                .invoke_id = invoke_id,
                .service = .write_property_multiple,
                .class = class,
                .code = code,
                .extra = xw.written(),
            } });
            return .{ .refused = .{ .class = class, .code = code } };
        }

        fn passwordOk(self: *const Self, given: ?[]const u8) bool {
            const want = self.config.password orelse return true;
            const got = given orelse return false;
            return std.mem.eql(u8, want, got);
        }

        /// `DeviceCommunicationControl` (clause 16.1).
        fn handleDcc(self: *Self, to: BipAddress, r: apdu.ConfirmedRequest, now_ms: u64) Error!Event {
            const req = service.DeviceCommunicationControl.decode(r.data) catch |e| {
                const reason: types.RejectReason = switch (e) {
                    error.InvalidValue, error.InvalidParameter => .parameter_out_of_range,
                    error.MissingParameter => .missing_required_parameter,
                    else => .invalid_tag,
                };
                try self.sendApdu(to, .{ .reject = .{ .invoke_id = r.invoke_id, .reason = reason } });
                return .{ .refused = .{ .class = .services, .code = .reject_invalid_tag } };
            };
            if (!self.passwordOk(req.password))
                return self.refuse(to, r.invoke_id, .device_communication_control, .security, .password_failure);
            self.comm = req.state;
            self.comm_until_ms = if (req.state == .enable) null else if (req.duration_minutes) |m|
                now_ms + @as(u64, m) * 60_000
            else
                null;
            try self.sendApdu(to, .{ .simple_ack = .{
                .invoke_id = r.invoke_id,
                .service = .device_communication_control,
            } });
            return .{ .communication_control = .{ .state = req.state, .duration_minutes = req.duration_minutes } };
        }

        /// `ReinitializeDevice` (clause 16.4). The device only acknowledges:
        /// restarting is the application's business (`Event.reinitialize`).
        /// The backup and restore procedures are not implemented.
        fn handleReinitialize(self: *Self, to: BipAddress, r: apdu.ConfirmedRequest) Error!Event {
            const req = service.ReinitializeDevice.decode(r.data) catch |e| {
                const reason: types.RejectReason = switch (e) {
                    error.InvalidValue, error.InvalidParameter => .parameter_out_of_range,
                    error.MissingParameter => .missing_required_parameter,
                    else => .invalid_tag,
                };
                try self.sendApdu(to, .{ .reject = .{ .invoke_id = r.invoke_id, .reason = reason } });
                return .{ .refused = .{ .class = .services, .code = .reject_invalid_tag } };
            };
            if (!self.passwordOk(req.password))
                return self.refuse(to, r.invoke_id, .reinitialize_device, .security, .password_failure);
            switch (req.state) {
                .coldstart, .warmstart, .activate_changes => {},
                else => return self.refuse(to, r.invoke_id, .reinitialize_device, .services, .optional_functionality_not_supported),
            }
            try self.sendApdu(to, .{ .simple_ack = .{
                .invoke_id = r.invoke_id,
                .service = .reinitialize_device,
            } });
            return .{ .reinitialize = .{ .state = req.state } };
        }

        fn handleSubscribeCov(
            self: *Self,
            to: BipAddress,
            r: apdu.ConfirmedRequest,
            now_ms: u64,
        ) Error!Event {
            const sub = service.SubscribeCov.decode(r.data) catch {
                try self.sendApdu(to, .{ .reject = .{
                    .invoke_id = r.invoke_id,
                    .reason = .invalid_tag,
                } });
                return .{ .refused = .{ .class = .services, .code = .reject_invalid_tag } };
            };
            const obj = self.find(sub.object) orelse
                return self.refuse(to, r.invoke_id, .subscribe_cov, .object, .unknown_object);

            if (sub.isCancellation()) {
                for (&self.subs) |*s| {
                    if (s.active and s.process_id == sub.process_id and
                        s.object.eql(sub.object) and s.subscriber.eql(to))
                    {
                        s.active = false;
                    }
                }
                // Cancelling a subscription that does not exist succeeds:
                // clause 13.14.2 says so, and it makes a restarted client's
                // cleanup idempotent.
                try self.sendApdu(to, .{ .simple_ack = .{
                    .invoke_id = r.invoke_id,
                    .service = .subscribe_cov,
                } });
                return .{ .subscribed = .{ .object = sub.object, .cancelled = true } };
            }

            var slot: ?*Subscription = null;
            for (&self.subs) |*s| {
                if (s.active and s.process_id == sub.process_id and
                    s.object.eql(sub.object) and s.subscriber.eql(to))
                {
                    slot = s; // renewal of an existing subscription
                    break;
                }
            }
            if (slot == null) {
                for (&self.subs) |*s| {
                    if (!s.active) {
                        slot = s;
                        break;
                    }
                }
            }
            const s = slot orelse return self.refuse(
                to,
                r.invoke_id,
                .subscribe_cov,
                .resources,
                .no_space_to_add_list_element,
            );

            var lifetime = sub.lifetime.?;
            if (self.config.max_cov_lifetime_s != 0) {
                if (lifetime == 0 or lifetime > self.config.max_cov_lifetime_s) {
                    lifetime = self.config.max_cov_lifetime_s;
                }
            }
            s.* = .{
                .active = true,
                .subscriber = to,
                .process_id = sub.process_id,
                .object = sub.object,
                .confirmed = sub.confirmed.?,
                .expires_ms = if (lifetime == 0) null else now_ms + @as(u64, lifetime) * 1000,
            };

            try self.sendApdu(to, .{ .simple_ack = .{
                .invoke_id = r.invoke_id,
                .service = .subscribe_cov,
            } });
            // Clause 13.14.2: a successful subscription is immediately
            // followed by a notification carrying the current value, so the
            // subscriber never has to poll once for the initial state.
            try self.notifyOne(s, obj, now_ms);
            return .{ .subscribed = .{ .object = sub.object, .cancelled = false } };
        }

        fn expireSubscriptions(self: *Self, now_ms: u64) void {
            for (&self.subs) |*s| {
                if (!s.active) continue;
                const exp = s.expires_ms orelse continue;
                if (now_ms >= exp) s.active = false;
            }
        }

        /// `COV_Increment` (clause 13.1.2): a `present_value` that is a Real
        /// notifies only when it moved by at least the object's
        /// `cov_increment` property (a Real) since the last value notified;
        /// anything else, and an object without the property, always
        /// notifies.
        fn covDue(self: *Self, obj: *Object, p: *Property) bool {
            _ = self;
            if (p.id != .present_value or p.value != .real) return true;
            const inc_prop = obj.find(.cov_increment) orelse return true;
            if (inc_prop.value != .real) return true;
            const now = p.value.real;
            if (p.cov_last) |last| {
                if (@abs(now - last) < inc_prop.value.real) return false;
            }
            p.cov_last = now;
            return true;
        }

        fn notifyCov(self: *Self, obj: *Object, now_ms: u64) Error!void {
            // A notification is an initiated message (clause 16.1.3).
            if (self.comm != .enable) return;
            for (&self.subs) |*s| {
                if (!s.active or !s.object.eql(obj.id)) continue;
                try self.notifyOne(s, obj, now_ms);
            }
        }

        fn notifyOne(self: *Self, s: *Subscription, obj: *Object, now_ms: u64) Error!void {
            var vbuf: [512]u8 = undefined;
            var vw = tag.Writer.init(&vbuf);
            for (obj.properties) |*p| {
                if (!p.cov_reported) continue;
                var inner: [256]u8 = undefined;
                var iw = tag.Writer.init(&inner);
                try p.value.encode(&iw);
                try service.writeCovValue(&vw, .{ .property = p.id, .value = iw.written() });
            }

            const remaining: u32 = blk: {
                const exp = s.expires_ms orelse break :blk 0;
                if (exp <= now_ms) break :blk 0;
                break :blk @intCast((exp - now_ms) / 1000);
            };

            var body: [transport.max_datagram]u8 = undefined;
            var w = tag.Writer.init(&body);
            try (service.CovNotification{
                .process_id = s.process_id,
                .initiating_device = self.deviceId(),
                .monitored_object = obj.id,
                .time_remaining = remaining,
                .values_block = vw.written(),
            }).encode(&w);

            if (s.confirmed) {
                const id = self.next_invoke;
                self.next_invoke +%= 1;
                s.outstanding = id;
                try self.sendApdu(s.subscriber, .{ .confirmed_request = .{
                    .invoke_id = id,
                    .service = .confirmed_cov_notification,
                    .max_apdu = self.config.max_apdu,
                    .data = w.written(),
                } });
            } else {
                try self.sendApdu(s.subscriber, .{ .unconfirmed_request = .{
                    .service = .unconfirmed_cov_notification,
                    .data = w.written(),
                } });
            }
        }

        fn refuse(
            self: *Self,
            to: BipAddress,
            invoke_id: u8,
            svc: types.ConfirmedService,
            class: types.ErrorClass,
            code: types.ErrorCode,
        ) Error!Event {
            try self.sendApdu(to, .{ .err = .{
                .invoke_id = invoke_id,
                .service = svc,
                .class = class,
                .code = code,
            } });
            return .{ .refused = .{ .class = class, .code = code } };
        }

        /// The answer a non-segmenting device owes when its reply does not fit
        /// (clause 5.4): `Abort(buffer_overflow)`, not a truncated ACK.
        fn abortOverflow(self: *Self, to: BipAddress, invoke_id: u8) Error!Event {
            try self.sendApdu(to, .{ .abort = .{
                .server = true,
                .invoke_id = invoke_id,
                .reason = .buffer_overflow,
            } });
            return .{ .refused = .{ .class = .services, .code = .abort_buffer_overflow } };
        }

        fn sendApdu(self: *Self, to: BipAddress, a: apdu.Apdu) Error!void {
            var a_buf: [transport.max_datagram]u8 = undefined;
            const ab = try apdu.encode(a, &a_buf);
            var n_buf: [transport.max_datagram]u8 = undefined;
            const nb = try npdu.encode(.{}, ab, &n_buf);
            const d = try bvll.wrap(.original_unicast_npdu, nb, &self.tx);
            try self.tp.send(to, d);
        }
    };
}

/// The device size a normal caller wants.
pub const DefaultDevice = Device(16);

// ── tests ───────────────────────────────────────────────────────────────────

const testing = std.testing;
const client = @import("client.zig");
const testkit = @import("testkit");
const hex = testkit.hex.literal;

const Rig = struct {
    net: transport.LoopNetwork = .{},
    client_ep: transport.LoopTransport = transport.LoopTransport.init(.{ .ip = .{ 192, 0, 2, 1 } }),
    device_ep: transport.LoopTransport = transport.LoopTransport.init(.{ .ip = .{ 192, 0, 2, 2 } }),

    fn wire(self: *Rig) void {
        self.net.attach(&self.client_ep);
        self.net.attach(&self.device_ep);
    }
};

/// A small but realistic object database: a device object, an analog input
/// (read-only sensor) and an analog value (writable setpoint).
fn makeObjects() struct { objects: [3]Object, props: struct {
    dev: [5]Property,
    ai: [5]Property,
    av: [4]Property,
} } {
    return .{
        .objects = undefined,
        .props = .{
            .dev = .{
                .{ .id = .object_identifier, .value = .{ .object_id = .{ .type = .device, .instance = 599 } } },
                .{ .id = .object_name, .value = .{ .string = "SIM-DEVICE" } },
                .{ .id = .object_type, .value = .{ .enumerated = 8 } },
                .{ .id = .vendor_identifier, .value = .{ .unsigned = 999 } },
                .{ .id = .description, .value = .{ .string = "simulated" }, .required = false },
            },
            .ai = .{
                .{ .id = .object_identifier, .value = .{ .object_id = .{ .type = .analog_input, .instance = 5 } } },
                .{ .id = .object_name, .value = .{ .string = "ZONE-TEMP" } },
                .{ .id = .present_value, .value = .{ .real = 72.5 }, .cov_reported = true },
                .{ .id = .status_flags, .value = .{ .bit_string = .{ .unused_bits = 4, .bytes = &.{0x00} } }, .cov_reported = true },
                .{ .id = .units, .value = .{ .enumerated = 64 }, .required = false },
            },
            .av = .{
                .{ .id = .object_identifier, .value = .{ .object_id = .{ .type = .analog_value, .instance = 1 } } },
                .{ .id = .object_name, .value = .{ .string = "SETPOINT" } },
                .{ .id = .present_value, .value = .{ .real = 21.0 }, .writable = true, .cov_reported = true },
                .{ .id = .out_of_service, .value = .{ .boolean = false }, .writable = true },
            },
        },
    };
}

const Db = struct {
    dev: [5]Property,
    ai: [5]Property,
    av: [4]Property,
    objects: [3]Object = undefined,

    fn init() Db {
        const m = makeObjects();
        return .{ .dev = m.props.dev, .ai = m.props.ai, .av = m.props.av };
    }

    fn wire(self: *Db) []Object {
        self.objects = .{
            .{ .id = .{ .type = .device, .instance = 599 }, .properties = &self.dev },
            .{ .id = .{ .type = .analog_input, .instance = 5 }, .properties = &self.ai },
            .{ .id = .{ .type = .analog_value, .instance = 1 }, .properties = &self.av },
        };
        return &self.objects;
    }
};

/// Runs both peers until neither makes progress.
fn settle(c: anytype, d: anytype, now: u64) !void {
    var idle: usize = 0;
    while (idle < 3) {
        var progress = false;
        if (try d.poll(now) != .none) progress = true;
        if (try c.poll(now) != .none) progress = true;
        idle = if (progress) 0 else idle + 1;
    }
}

test "discovery: our client finds our device" {
    var rig: Rig = .{};
    rig.wire();
    var db = Db.init();
    var dev = DefaultDevice.init(rig.device_ep.transport(), .{
        .instance = 599,
        .vendor_id = 999,
    }, db.wire());
    var c = client.DefaultClient.init(rig.client_ep.transport(), .{});

    try c.whoIs(null, null);
    try testing.expectEqual(device_event_announced, try dev.poll(0));

    const ev = try c.poll(0);
    try testing.expectEqual(@as(u22, 599), ev.i_am.info.device.instance);
    try testing.expectEqual(@as(u32, 1476), ev.i_am.info.max_apdu_accepted);
    try testing.expectEqual(types.Segmentation.none, ev.i_am.info.segmentation);
    try testing.expectEqual(@as(u16, 999), ev.i_am.info.vendor_id);

    // A Who-Is outside our range gets no answer at all.
    try c.whoIs(1, 100);
    try testing.expectEqual(device_event_none, try dev.poll(0));
    try testing.expectEqual(client.Event.none, try c.poll(0));
}

const device_event_announced: Event = .announced;
const device_event_none: Event = .none;

test "a unicast Who-Is is answered with a unicast I-Am" {
    // The interop rule that matters when the requester is not on a subnet this
    // device can broadcast onto: a broadcast reply would never arrive.
    var rig: Rig = .{};
    rig.wire();
    var db = Db.init();
    var dev = DefaultDevice.init(rig.device_ep.transport(), .{ .instance = 599 }, db.wire());
    var c = client.DefaultClient.init(rig.client_ep.transport(), .{});

    try c.whoIsTo(rig.device_ep.address, null, null);
    try testing.expectEqual(device_event_announced, try dev.poll(0));

    // It came back as a unicast Original-Unicast-NPDU, not a broadcast.
    var rx: [transport.max_datagram]u8 = undefined;
    const got = (try rig.client_ep.transport().recv(&rx)).?;
    const b = try bvll.decode(got.bytes);
    try testing.expectEqual(bvll.Function.original_unicast_npdu, b.function());
    // ... and a unicast NPDU carries no global-broadcast destination.
    const n = try npdu.decode(b.npdu().?);
    try testing.expectEqual(@as(?npdu.NetAddress, null), n.npci.destination);
    const iam = try service.IAm.decode((try apdu.decode(n.payload.apdu)).unconfirmed_request.data);
    try testing.expectEqual(@as(u22, 599), iam.device.instance);

    // A *broadcast* Who-Is still gets a broadcast I-Am with the global
    // destination, which is what lets it cross a BACnet router.
    try c.whoIs(null, null);
    _ = try dev.poll(1);
    const got2 = (try rig.client_ep.transport().recv(&rx)).?;
    const b2 = try bvll.decode(got2.bytes);
    try testing.expectEqual(bvll.Function.original_broadcast_npdu, b2.function());
    const n2 = try npdu.decode(b2.npdu().?);
    try testing.expectEqual(npdu.global_broadcast_net, n2.npci.destination.?.net);
    try testing.expectEqual(@as(u8, 255), n2.npci.hop_count);
}

test "ReadProperty against our own device, end to end" {
    var rig: Rig = .{};
    rig.wire();
    var db = Db.init();
    var dev = DefaultDevice.init(rig.device_ep.transport(), .{ .instance = 599 }, db.wire());
    var c = client.DefaultClient.init(rig.client_ep.transport(), .{});

    const id = try c.readProperty(
        rig.device_ep.address,
        .{ .type = .analog_input, .instance = 5 },
        .present_value,
        null,
        0,
    );
    _ = try dev.poll(0);
    const ev = try c.poll(1);
    try testing.expectEqual(id, ev.complex_ack.invoke_id);
    const ack = try service.ReadPropertyAck.decode(ev.complex_ack.data);
    try testing.expectEqual(@as(f32, 72.5), (try ack.scalar()).real);

    // A string property.
    _ = try c.readProperty(rig.device_ep.address, .{ .type = .analog_input, .instance = 5 }, .object_name, null, 2);
    _ = try dev.poll(2);
    const ev2 = try c.poll(3);
    const ack2 = try service.ReadPropertyAck.decode(ev2.complex_ack.data);
    try testing.expectEqualStrings("ZONE-TEMP", (try ack2.scalar()).character_string.asUtf8().?);

    // Unknown object and unknown property become the standard errors.
    _ = try c.readProperty(rig.device_ep.address, .{ .type = .analog_input, .instance = 99 }, .present_value, null, 4);
    _ = try dev.poll(4);
    const ev3 = try c.poll(5);
    try testing.expectEqual(types.ErrorCode.unknown_object, ev3.err.code);

    _ = try c.readProperty(rig.device_ep.address, .{ .type = .analog_input, .instance = 5 }, .low_limit, null, 6);
    _ = try dev.poll(6);
    const ev4 = try c.poll(7);
    try testing.expectEqual(types.ErrorCode.unknown_property, ev4.err.code);
    try testing.expectEqual(types.ErrorClass.property, ev4.err.class);
}

test "WriteProperty: writable, read-only and wrong-type all get the right answer" {
    var rig: Rig = .{};
    rig.wire();
    var db = Db.init();
    var dev = DefaultDevice.init(rig.device_ep.transport(), .{ .instance = 599 }, db.wire());
    var c = client.DefaultClient.init(rig.client_ep.transport(), .{});

    var vbuf: [8]u8 = undefined;
    var vw = tag.Writer.init(&vbuf);
    try vw.appReal(23.5);
    const setpoint: ObjectId = .{ .type = .analog_value, .instance = 1 };

    _ = try c.writeProperty(rig.device_ep.address, setpoint, .present_value, null, vw.written(), null, 0);
    _ = try dev.poll(0);
    const ev = try c.poll(1);
    try testing.expectEqual(types.ConfirmedService.write_property, ev.simple_ack.svc);
    try testing.expectEqual(@as(f32, 23.5), db.av[2].value.real);

    // A read-only property.
    var vw2 = tag.Writer.init(&vbuf);
    try vw2.appReal(0.0);
    _ = try c.writeProperty(
        rig.device_ep.address,
        .{ .type = .analog_input, .instance = 5 },
        .present_value,
        null,
        vw2.written(),
        null,
        2,
    );
    _ = try dev.poll(2);
    const ev2 = try c.poll(3);
    try testing.expectEqual(types.ErrorCode.write_access_denied, ev2.err.code);
    try testing.expectEqual(@as(f32, 72.5), db.ai[2].value.real);

    // The right property, the wrong datatype.
    var vw3 = tag.Writer.init(&vbuf);
    try vw3.appUnsigned(30);
    _ = try c.writeProperty(rig.device_ep.address, setpoint, .present_value, null, vw3.written(), null, 4);
    _ = try dev.poll(4);
    const ev3 = try c.poll(5);
    try testing.expectEqual(types.ErrorCode.invalid_data_type, ev3.err.code);
    try testing.expectEqual(@as(f32, 23.5), db.av[2].value.real);

    // A boolean property, written correctly.
    var vw4 = tag.Writer.init(&vbuf);
    try vw4.appBool(true);
    _ = try c.writeProperty(rig.device_ep.address, setpoint, .out_of_service, null, vw4.written(), null, 6);
    _ = try dev.poll(6);
    _ = try c.poll(7);
    try testing.expectEqual(true, db.av[3].value.boolean);
}

test "ReadPropertyMultiple: several objects, the ALL wildcard, and a missing one" {
    var rig: Rig = .{};
    rig.wire();
    var db = Db.init();
    var dev = DefaultDevice.init(rig.device_ep.transport(), .{ .instance = 599 }, db.wire());
    var c = client.DefaultClient.init(rig.client_ep.transport(), .{});

    _ = try c.readPropertyMultiple(rig.device_ep.address, &.{
        .{
            .object = .{ .type = .analog_input, .instance = 5 },
            .properties = &.{
                .{ .property = .present_value },
                .{ .property = .status_flags },
                .{ .property = .low_limit }, // not there
            },
        },
        .{
            .object = .{ .type = .analog_value, .instance = 1 },
            .properties = &.{.{ .property = .all }},
        },
        .{
            .object = .{ .type = .analog_input, .instance = 77 }, // no such object
            .properties = &.{.{ .property = .present_value }},
        },
    }, 0);
    _ = try dev.poll(0);
    const ev = try c.poll(1);

    var it = service.RpmAckIterator.init(ev.complex_ack.data);

    // First object: two values and one per-property error.
    const r1 = (try it.next()).?;
    try testing.expect(r1.object.eql(.{ .type = .analog_input, .instance = 5 }));
    var e1 = r1.results();
    const pv = (try e1.next()).?;
    var pr = tag.Reader.init(pv.outcome.value);
    try testing.expectEqual(@as(f32, 72.5), (try pr.appValue()).real);
    _ = (try e1.next()).?; // status flags
    const missing = (try e1.next()).?;
    try testing.expectEqual(types.ErrorCode.unknown_property, missing.outcome.access_error.code);
    try testing.expectEqual(@as(?service.ResultElement, null), try e1.next());

    // Second object: ALL expands to every property it has.
    const r2 = (try it.next()).?;
    var e2 = r2.results();
    var n: usize = 0;
    while (try e2.next()) |_| n += 1;
    try testing.expectEqual(@as(usize, 4), n);

    // Third object: unknown, so the error is per-property inside its result.
    const r3 = (try it.next()).?;
    var e3 = r3.results();
    const unknown = (try e3.next()).?;
    try testing.expectEqual(types.ErrorCode.unknown_object, unknown.outcome.access_error.code);
    try testing.expectEqual(@as(?service.RpmAckIterator.Result, null), try it.next());
}

test "RPM REQUIRED and OPTIONAL select different groups" {
    var rig: Rig = .{};
    rig.wire();
    var db = Db.init();
    var dev = DefaultDevice.init(rig.device_ep.transport(), .{ .instance = 599 }, db.wire());
    var c = client.DefaultClient.init(rig.client_ep.transport(), .{});

    _ = try c.readPropertyMultiple(rig.device_ep.address, &.{.{
        .object = .{ .type = .analog_input, .instance = 5 },
        .properties = &.{.{ .property = .required }},
    }}, 0);
    _ = try dev.poll(0);
    const ev = try c.poll(1);
    var it = service.RpmAckIterator.init(ev.complex_ack.data);
    var els = (try it.next()).?.results();
    var req_count: usize = 0;
    while (try els.next()) |_| req_count += 1;
    try testing.expectEqual(@as(usize, 4), req_count); // `units` is optional

    _ = try c.readPropertyMultiple(rig.device_ep.address, &.{.{
        .object = .{ .type = .analog_input, .instance = 5 },
        .properties = &.{.{ .property = .optional }},
    }}, 2);
    _ = try dev.poll(2);
    const ev2 = try c.poll(3);
    var it2 = service.RpmAckIterator.init(ev2.complex_ack.data);
    var els2 = (try it2.next()).?.results();
    var opt_count: usize = 0;
    while (try els2.next()) |_| opt_count += 1;
    try testing.expectEqual(@as(usize, 1), opt_count);
}

test "COV: subscribe, get the initial value, then get changes" {
    var rig: Rig = .{};
    rig.wire();
    var db = Db.init();
    var dev = DefaultDevice.init(rig.device_ep.transport(), .{ .instance = 599 }, db.wire());
    var c = client.DefaultClient.init(rig.client_ep.transport(), .{});

    const ai: ObjectId = .{ .type = .analog_input, .instance = 5 };
    _ = try c.subscribeCov(rig.device_ep.address, 7, ai, false, 300, 0);
    const dev_ev = try dev.poll(0);
    try testing.expectEqual(false, dev_ev.subscribed.cancelled);
    try testing.expectEqual(@as(usize, 1), dev.subscriptionCount());

    // The SimpleACK, then the immediate initial notification.
    const a1 = try c.poll(1);
    try testing.expectEqual(types.ConfirmedService.subscribe_cov, a1.simple_ack.svc);
    const n1 = try c.poll(1);
    try testing.expectEqual(false, n1.cov.confirmed);
    try testing.expectEqual(@as(u32, 7), n1.cov.notification.process_id);
    var vals = n1.cov.notification.values();
    const first = (try vals.next()).?;
    try testing.expectEqual(types.PropertyIdentifier.present_value, first.property);
    var vr = tag.Reader.init(first.value);
    try testing.expectEqual(@as(f32, 72.5), (try vr.appValue()).real);
    // status_flags is the other cov_reported property.
    try testing.expectEqual(types.PropertyIdentifier.status_flags, (try vals.next()).?.property);

    // A change produces another notification.
    try dev.update(ai, .present_value, .{ .real = 73.75 }, 1000);
    const n2 = try c.poll(1000);
    var vals2 = n2.cov.notification.values();
    var vr2 = tag.Reader.init((try vals2.next()).?.value);
    try testing.expectEqual(@as(f32, 73.75), (try vr2.appValue()).real);
    // The time remaining has come down from the 300 s lifetime.
    try testing.expect(n2.cov.notification.time_remaining <= 300);

    // Writing a property nobody watches produces nothing.
    try dev.update(ai, .units, .{ .enumerated = 62 }, 2000);
    try testing.expectEqual(client.Event.none, try c.poll(2000));
}

/// A commandable analog value (instance 9) with a COV increment of 1.0.
const Cmd = struct {
    slots: [16]?Value = @splat(null),
    props: [6]Property = undefined,
    objects: [1]Object = undefined,

    fn wire(self: *Cmd) []Object {
        self.props = .{
            .{ .id = .object_identifier, .value = .{ .object_id = .{ .type = .analog_value, .instance = 9 } } },
            .{ .id = .object_name, .value = .{ .string = "CMD" } },
            .{ .id = .present_value, .value = .{ .real = 5.0 }, .writable = true, .cov_reported = true, .priority_slots = &self.slots },
            .{ .id = .priority_array, .value = .{ .priority_array = &self.slots } },
            .{ .id = .relinquish_default, .value = .{ .real = 5.0 }, .writable = true },
            .{ .id = .cov_increment, .value = .{ .real = 1.0 }, .writable = true, .required = false },
        };
        self.objects = .{.{ .id = .{ .type = .analog_value, .instance = 9 }, .properties = &self.props }};
        return &self.objects;
    }
};

fn writeReal(c: anytype, to: BipAddress, prio: ?u8, v: f32, now: u64) !void {
    var vb: [8]u8 = undefined;
    var vw = tag.Writer.init(&vb);
    try vw.appReal(v);
    _ = try c.writeProperty(to, .{ .type = .analog_value, .instance = 9 }, .present_value, null, vw.written(), prio, now);
}

test "commandable priority array: the highest priority wins, a relinquish falls through to the default" {
    var rig: Rig = .{};
    rig.wire();
    var cmd: Cmd = .{};
    var dev = DefaultDevice.init(rig.device_ep.transport(), .{ .instance = 599 }, cmd.wire());
    var c = client.DefaultClient.init(rig.client_ep.transport(), .{});
    const to = rig.device_ep.address;
    const av9: ObjectId = .{ .type = .analog_value, .instance = 9 };

    try writeReal(&c, to, 8, 20.0, 0);
    _ = try dev.poll(0);
    _ = try c.poll(1);
    try testing.expectEqual(@as(f32, 20.0), cmd.props[2].value.real);
    // A lower priority (a larger number) does not take over ...
    try writeReal(&c, to, 10, 30.0, 2);
    _ = try dev.poll(2);
    _ = try c.poll(3);
    try testing.expectEqual(@as(f32, 20.0), cmd.props[2].value.real);
    try testing.expectEqual(@as(f32, 30.0), cmd.slots[9].?.real);
    // ... until the higher one is relinquished.
    _ = try c.relinquish(to, av9, .present_value, 8, 4);
    _ = try dev.poll(4);
    try testing.expectEqual(types.ConfirmedService.write_property, (try c.poll(5)).simple_ack.svc);
    try testing.expectEqual(@as(f32, 30.0), cmd.props[2].value.real);
    try testing.expect(cmd.slots[7] == null);
    // Without a priority a write goes to slot 16.
    try writeReal(&c, to, null, 7.0, 6);
    _ = try dev.poll(6);
    _ = try c.poll(7);
    try testing.expectEqual(@as(f32, 7.0), cmd.slots[15].?.real);
    // Everything relinquished: the relinquish default.
    _ = try c.relinquish(to, av9, .present_value, 10, 8);
    _ = try dev.poll(8);
    _ = try c.poll(9);
    _ = try c.relinquish(to, av9, .present_value, 16, 10);
    _ = try dev.poll(10);
    _ = try c.poll(11);
    try testing.expectEqual(@as(f32, 5.0), cmd.props[2].value.real);

    // Priority 6 is the minimum on/off algorithm's, a wrong datatype is refused.
    try writeReal(&c, to, 6, 1.0, 12);
    _ = try dev.poll(12);
    try testing.expectEqual(types.ErrorCode.write_access_denied, (try c.poll(13)).err.code);
    var ub: [8]u8 = undefined;
    var uw = tag.Writer.init(&ub);
    try uw.appUnsigned(3);
    _ = try c.writeProperty(to, av9, .present_value, null, uw.written(), 8, 14);
    _ = try dev.poll(14);
    try testing.expectEqual(types.ErrorCode.invalid_data_type, (try c.poll(15)).err.code);

    // WritePropertyMultiple commands and relinquishes through the same path.
    var rb: [8]u8 = undefined;
    var rw = tag.Writer.init(&rb);
    try rw.appReal(12.5);
    _ = try c.writePropertyMultiple(to, &.{.{ .object = av9, .writes = &.{.{ .property = .present_value, .value = rw.written(), .priority = 3 }} }}, 16);
    _ = try dev.poll(16);
    _ = try c.poll(17);
    try testing.expectEqual(@as(f32, 12.5), cmd.props[2].value.real);
}

test "commandable priority array: priority_array and relinquish_default read back, by index too" {
    var rig: Rig = .{};
    rig.wire();
    var cmd: Cmd = .{};
    var dev = DefaultDevice.init(rig.device_ep.transport(), .{ .instance = 599 }, cmd.wire());
    var c = client.DefaultClient.init(rig.client_ep.transport(), .{});
    const to = rig.device_ep.address;
    const av9: ObjectId = .{ .type = .analog_value, .instance = 9 };
    try writeReal(&c, to, 2, 21.0, 0);
    _ = try dev.poll(0);
    _ = try c.poll(1);

    _ = try c.readProperty(to, av9, .priority_array, null, 2);
    _ = try dev.poll(2);
    const whole = (try c.poll(3)).complex_ack;
    var ack = try service.ReadPropertyAck.decode(whole.data);
    // 16 elements: Null, a Real at the second slot, then Nulls.
    var r = tag.Reader.init(ack.value);
    var n: usize = 0;
    while (!r.atEnd()) : (n += 1) {
        const v = try r.appValue();
        if (n == 1) try testing.expectEqual(@as(f32, 21.0), v.real) else try testing.expect(v == .null);
    }
    try testing.expectEqual(@as(usize, 16), n);
    ack = undefined;

    _ = try c.readProperty(to, av9, .priority_array, 0, 4);
    _ = try dev.poll(4);
    const size_ack = try service.ReadPropertyAck.decode((try c.poll(5)).complex_ack.data);
    var sr = tag.Reader.init(size_ack.value);
    try testing.expectEqual(@as(u64, 16), (try sr.appValue()).unsigned);
    _ = try c.readProperty(to, av9, .priority_array, 2, 6);
    _ = try dev.poll(6);
    const one = try service.ReadPropertyAck.decode((try c.poll(7)).complex_ack.data);
    var or_ = tag.Reader.init(one.value);
    try testing.expectEqual(@as(f32, 21.0), (try or_.appValue()).real);
    _ = try c.readProperty(to, av9, .priority_array, 17, 8);
    _ = try dev.poll(8);
    try testing.expectEqual(types.ErrorCode.invalid_array_index, (try c.poll(9)).err.code);
    // An array index on a plain property is still refused.
    _ = try c.readProperty(to, av9, .present_value, 1, 10);
    _ = try dev.poll(10);
    try testing.expectEqual(types.ErrorCode.property_is_not_an_array, (try c.poll(11)).err.code);
}

test "COV_Increment: a Real present_value notifies only after moving by the increment" {
    var rig: Rig = .{};
    rig.wire();
    var cmd: Cmd = .{};
    var dev = DefaultDevice.init(rig.device_ep.transport(), .{ .instance = 599 }, cmd.wire());
    var c = client.DefaultClient.init(rig.client_ep.transport(), .{});
    const av9: ObjectId = .{ .type = .analog_value, .instance = 9 };
    _ = try c.subscribeCov(rig.device_ep.address, 1, av9, false, 0, 0);
    _ = try dev.poll(0);
    _ = try c.poll(1); // the SimpleACK
    _ = try c.poll(1); // the initial notification

    // The first change notifies (nothing has been notified by `update` yet) ...
    try dev.update(av9, .present_value, .{ .real = 5.4 }, 10);
    try testing.expect((try c.poll(10)) == .cov);
    // ... a move of 0.5 from the last notified value does not ...
    try dev.update(av9, .present_value, .{ .real = 5.9 }, 20);
    try testing.expectEqual(client.Event.none, try c.poll(20));
    try dev.update(av9, .present_value, .{ .real = 4.9 }, 30);
    try testing.expectEqual(client.Event.none, try c.poll(30));
    // ... a move of 1.0 or more does, either way.
    try dev.update(av9, .present_value, .{ .real = 6.4 }, 40);
    try testing.expect((try c.poll(40)) == .cov);
    try dev.update(av9, .present_value, .{ .real = 5.3 }, 50);
    try testing.expect((try c.poll(50)) == .cov);
}

test "COV: confirmed notifications are acknowledged by the client" {
    var rig: Rig = .{};
    rig.wire();
    var db = Db.init();
    var dev = DefaultDevice.init(rig.device_ep.transport(), .{ .instance = 599 }, db.wire());
    var c = client.DefaultClient.init(rig.client_ep.transport(), .{});

    const ai: ObjectId = .{ .type = .analog_input, .instance = 5 };
    _ = try c.subscribeCov(rig.device_ep.address, 9, ai, true, 60, 0);
    _ = try dev.poll(0);
    _ = try c.poll(1); // SimpleACK
    const n1 = try c.poll(1); // initial notification
    try testing.expectEqual(true, n1.cov.confirmed);

    // The client acknowledged it; the device clears its outstanding marker.
    _ = try dev.poll(2);
    for (dev.subs) |s| {
        if (s.active) try testing.expectEqual(@as(?u8, null), s.outstanding);
    }
}

test "COV: cancellation, idempotent cancellation, and lifetime expiry" {
    var rig: Rig = .{};
    rig.wire();
    var db = Db.init();
    var dev = DefaultDevice.init(rig.device_ep.transport(), .{ .instance = 599 }, db.wire());
    var c = client.DefaultClient.init(rig.client_ep.transport(), .{});

    const ai: ObjectId = .{ .type = .analog_input, .instance = 5 };
    _ = try c.subscribeCov(rig.device_ep.address, 7, ai, false, 10, 0);
    try settle(&c, &dev, 0);
    try testing.expectEqual(@as(usize, 1), dev.subscriptionCount());

    _ = try c.cancelCov(rig.device_ep.address, 7, ai, 100);
    const ev = try dev.poll(100);
    try testing.expectEqual(true, ev.subscribed.cancelled);
    try testing.expectEqual(@as(usize, 0), dev.subscriptionCount());
    const ack = try c.poll(101);
    try testing.expectEqual(types.ConfirmedService.subscribe_cov, ack.simple_ack.svc);

    // Cancelling again still succeeds — a restarted client's cleanup must be
    // idempotent.
    _ = try c.cancelCov(rig.device_ep.address, 7, ai, 200);
    _ = try dev.poll(200);
    const ack2 = try c.poll(201);
    try testing.expectEqual(types.ConfirmedService.subscribe_cov, ack2.simple_ack.svc);

    // A lifetime that runs out drops the subscription without being asked.
    _ = try c.subscribeCov(rig.device_ep.address, 8, ai, false, 10, 300);
    try settle(&c, &dev, 300);
    try testing.expectEqual(@as(usize, 1), dev.subscriptionCount());
    _ = try dev.poll(300 + 10_000);
    try testing.expectEqual(@as(usize, 0), dev.subscriptionCount());
    // ... and a change after that notifies nobody.
    try dev.update(ai, .present_value, .{ .real = 80.0 }, 400_000);
    try testing.expectEqual(client.Event.none, try c.poll(400_000));
}

test "COV lifetime is clamped so a vanished subscriber cannot pin a slot forever" {
    var rig: Rig = .{};
    rig.wire();
    var db = Db.init();
    var dev = DefaultDevice.init(rig.device_ep.transport(), .{
        .instance = 599,
        .max_cov_lifetime_s = 60,
    }, db.wire());
    var c = client.DefaultClient.init(rig.client_ep.transport(), .{});

    // Ask for "indefinite"; the device grants 60 s.
    _ = try c.subscribeCov(rig.device_ep.address, 7, .{ .type = .analog_input, .instance = 5 }, false, 0, 0);
    try settle(&c, &dev, 0);
    for (dev.subs) |s| {
        if (s.active) try testing.expectEqual(@as(?u64, 60_000), s.expires_ms);
    }
}

test "COV lifetime: the delivered default (3600 s) is the value actually granted" {
    // The prior test above pins the MECHANISM against a config value it
    // supplies itself (60), which stays green for any clamp value at all.
    // This one names the literal a caller who never touches `Config` actually
    // gets — an unauthenticated peer's only bound on its only held resource —
    // so a change to the shipped default is a red test, not a silent shift.
    var rig: Rig = .{};
    rig.wire();
    var db = Db.init();
    var dev = DefaultDevice.init(rig.device_ep.transport(), .{ .instance = 599 }, db.wire());
    var c = client.DefaultClient.init(rig.client_ep.transport(), .{});

    // Ask for "indefinite" (lifetime 0); the default config clamps it.
    _ = try c.subscribeCov(rig.device_ep.address, 7, .{ .type = .analog_input, .instance = 5 }, false, 0, 0);
    try settle(&c, &dev, 0);
    for (dev.subs) |s| {
        if (s.active) try testing.expectEqual(@as(?u64, 3_600_000), s.expires_ms);
    }
}

test "COV lifetime: max_cov_lifetime_s = 0 is a deliberate opt-out, not an accident" {
    // SPEC documents 0 as "clamp disabled" — the one config the campaign's
    // own re-audit flagged as indistinguishable from a bug by exit code alone
    // (both 0 and 1 left the suite green). Cover it explicitly, two ways:
    var rig: Rig = .{};
    rig.wire();
    var db = Db.init();
    var dev = DefaultDevice.init(rig.device_ep.transport(), .{
        .instance = 599,
        .max_cov_lifetime_s = 0,
    }, db.wire());
    var c = client.DefaultClient.init(rig.client_ep.transport(), .{});

    // (a) An unauthenticated peer requesting an indefinite lifetime (0)
    // against a device configured with the clamp off gets exactly that — a
    // permanent slot — the vulnerability F7 names.
    _ = try c.subscribeCov(rig.device_ep.address, 7, .{ .type = .analog_input, .instance = 5 }, false, 0, 0);
    try settle(&c, &dev, 0);
    for (dev.subs) |s| {
        if (s.active) try testing.expectEqual(@as(?u64, null), s.expires_ms);
    }

    // (b) A degenerate all-zero request cannot distinguish "clamp disabled"
    // from "clamp to 0" — both give `expires_ms == null`. Request a large,
    // explicit, non-zero lifetime instead: the opt-out must leave it
    // UNTOUCHED (999_999 s), not silently cut it down to the config's own
    // (zero) value. This is what actually discriminates the guard from a
    // clamp-to-zero implementation of "0".
    _ = try c.subscribeCov(rig.device_ep.address, 9, .{ .type = .analog_input, .instance = 5 }, false, 999_999, 1);
    try settle(&c, &dev, 1);
    var found = false;
    for (dev.subs) |s| {
        if (s.active and s.process_id == 9) {
            found = true;
            try testing.expectEqual(@as(?u64, 1 + 999_999_000), s.expires_ms);
        }
    }
    try testing.expect(found);
}

test "Who-Has by name and by identifier, answered with I-Have" {
    var rig: Rig = .{};
    rig.wire();
    var db = Db.init();
    var dev = DefaultDevice.init(rig.device_ep.transport(), .{ .instance = 599 }, db.wire());
    var c = client.DefaultClient.init(rig.client_ep.transport(), .{});

    try c.whoHasName("ZONE-TEMP", null, null);
    _ = try dev.poll(0);
    const ev = try c.poll(1);
    try testing.expectEqualStrings("ZONE-TEMP", ev.i_have.info.object_name);
    try testing.expect(ev.i_have.info.object.eql(.{ .type = .analog_input, .instance = 5 }));
    try testing.expect(ev.i_have.info.device.eql(.{ .type = .device, .instance = 599 }));

    try c.whoHasId(.{ .type = .analog_value, .instance = 1 }, null, null);
    _ = try dev.poll(2);
    const ev2 = try c.poll(3);
    try testing.expectEqualStrings("SETPOINT", ev2.i_have.info.object_name);

    // A name nobody has produces silence, not an error.
    try c.whoHasName("NO-SUCH-POINT", null, null);
    try testing.expectEqual(device_event_none, try dev.poll(4));
    try testing.expectEqual(client.Event.none, try c.poll(5));
}

test "WritePropertyMultiple: applied in order, the first failure ends it, earlier writes stay" {
    var rig: Rig = .{};
    rig.wire();
    var db = Db.init();
    var dev = DefaultDevice.init(rig.device_ep.transport(), .{ .instance = 599 }, db.wire());
    var c = client.DefaultClient.init(rig.client_ep.transport(), .{});
    const setpoint: ObjectId = .{ .type = .analog_value, .instance = 1 };

    // Two good writes to one object.
    var r1: [8]u8 = undefined;
    var rw = tag.Writer.init(&r1);
    try rw.appReal(30.0);
    var b1: [4]u8 = undefined;
    var bw = tag.Writer.init(&b1);
    try bw.appBool(true);
    _ = try c.writePropertyMultiple(rig.device_ep.address, &.{.{ .object = setpoint, .writes = &.{
        .{ .property = .present_value, .value = rw.written(), .priority = 8 },
        .{ .property = .out_of_service, .value = bw.written() },
    } }}, 0);
    try testing.expectEqual(@as(usize, 2), (try dev.poll(0)).wrote_multiple.count);
    const ev = try c.poll(1);
    try testing.expectEqual(types.ConfirmedService.write_property_multiple, ev.simple_ack.svc);
    try testing.expectEqual(@as(f32, 30.0), db.av[2].value.real);
    try testing.expectEqual(true, db.av[3].value.boolean);

    // The second write is to a read-only property: the first stays applied,
    // the third is never tried, and the Error names the second.
    var r2: [8]u8 = undefined;
    var rw2 = tag.Writer.init(&r2);
    try rw2.appReal(40.0);
    var r3: [8]u8 = undefined;
    var rw3 = tag.Writer.init(&r3);
    try rw3.appReal(50.0);
    const input: ObjectId = .{ .type = .analog_input, .instance = 5 };
    _ = try c.writePropertyMultiple(rig.device_ep.address, &.{
        .{ .object = setpoint, .writes = &.{.{ .property = .present_value, .value = rw2.written() }} },
        .{ .object = input, .writes = &.{.{ .property = .present_value, .value = rw3.written() }} },
        .{ .object = setpoint, .writes = &.{.{ .property = .present_value, .value = rw3.written() }} },
    }, 2);
    _ = try dev.poll(2);
    const ev2 = try c.poll(3);
    try testing.expectEqual(types.ErrorCode.write_access_denied, ev2.err.code);
    try testing.expectEqual(types.ErrorClass.property, ev2.err.class);
    const first = try service.FirstFailedWrite.decode(ev2.err.extra);
    try testing.expectEqual(input, first.object);
    try testing.expectEqual(types.PropertyIdentifier.present_value, first.property);
    try testing.expectEqual(@as(f32, 40.0), db.av[2].value.real);
    try testing.expectEqual(@as(f32, 72.5), db.ai[2].value.real);
}

test "DeviceCommunicationControl: password, disable, disable_initiation, timed lapse" {
    var rig: Rig = .{};
    rig.wire();
    var db = Db.init();
    var dev = DefaultDevice.init(rig.device_ep.transport(), .{ .instance = 599, .password = "secret" }, db.wire());
    var c = client.DefaultClient.init(rig.client_ep.transport(), .{});
    const to = rig.device_ep.address;
    const dev_obj: ObjectId = .{ .type = .device, .instance = 599 };

    // No password, wrong password: Error(security, password_failure), still enabled.
    _ = try c.deviceCommunicationControl(to, .{ .state = .disable }, 0);
    _ = try dev.poll(0);
    try testing.expectEqual(types.ErrorCode.password_failure, (try c.poll(1)).err.code);
    _ = try c.deviceCommunicationControl(to, .{ .state = .disable, .password = "nope" }, 2);
    _ = try dev.poll(2);
    try testing.expectEqual(types.ErrorClass.security, (try c.poll(3)).err.class);
    try testing.expectEqual(service.CommunicationState.enable, dev.comm);

    // disable_initiation for one minute: still answers, initiates nothing.
    _ = try c.deviceCommunicationControl(to, .{ .state = .disable_initiation, .duration_minutes = 1, .password = "secret" }, 4);
    try testing.expectEqual(service.CommunicationState.disable_initiation, (try dev.poll(10)).communication_control.state);
    try testing.expectEqual(types.ConfirmedService.device_communication_control, (try c.poll(11)).simple_ack.svc);
    try dev.announce();
    var rx: [transport.max_datagram]u8 = undefined;
    try testing.expect((try rig.client_ep.transport().recv(&rx)) == null);
    _ = try c.readProperty(to, dev_obj, .object_name, null, 12);
    _ = try dev.poll(12);
    try testing.expectEqual(types.ConfirmedService.read_property, (try c.poll(13)).complex_ack.svc);
    try c.whoIs(null, null);
    try testing.expectEqual(device_event_announced, try dev.poll(14));
    _ = try c.poll(15);

    // The minute lapses on its own.
    _ = try dev.poll(60_011);
    try testing.expectEqual(service.CommunicationState.enable, dev.comm);

    // disable: nothing is answered but the two services that end it.
    _ = try c.deviceCommunicationControl(to, .{ .state = .disable, .password = "secret" }, 60_012);
    _ = try dev.poll(60_012);
    _ = try c.poll(60_013);
    _ = try c.readProperty(to, dev_obj, .object_name, null, 60_014);
    try testing.expectEqual(Event.none, try dev.poll(60_014));
    try c.whoIs(null, null);
    try testing.expectEqual(Event.none, try dev.poll(60_015));
    try testing.expect((try rig.client_ep.transport().recv(&rx)) == null);
    _ = try c.deviceCommunicationControl(to, .{ .state = .enable, .password = "secret" }, 60_016);
    try testing.expectEqual(service.CommunicationState.enable, (try dev.poll(60_016)).communication_control.state);
    _ = try c.poll(60_017);
    try testing.expectEqual(service.CommunicationState.enable, dev.comm);
}

test "ReinitializeDevice: password, acknowledged, handed to the application; backup is not served" {
    var rig: Rig = .{};
    rig.wire();
    var db = Db.init();
    var dev = DefaultDevice.init(rig.device_ep.transport(), .{ .instance = 599, .password = "pw" }, db.wire());
    var c = client.DefaultClient.init(rig.client_ep.transport(), .{});
    const to = rig.device_ep.address;

    _ = try c.reinitializeDevice(to, .{ .state = .coldstart, .password = "bad" }, 0);
    try testing.expectEqual(types.ErrorCode.password_failure, blk: {
        _ = try dev.poll(0);
        break :blk (try c.poll(1)).err.code;
    });
    _ = try c.reinitializeDevice(to, .{ .state = .warmstart, .password = "pw" }, 2);
    try testing.expectEqual(service.ReinitializedState.warmstart, (try dev.poll(2)).reinitialize.state);
    try testing.expectEqual(types.ConfirmedService.reinitialize_device, (try c.poll(3)).simple_ack.svc);
    _ = try c.reinitializeDevice(to, .{ .state = .start_backup, .password = "pw" }, 4);
    _ = try dev.poll(4);
    try testing.expectEqual(types.ErrorCode.optional_functionality_not_supported, (try c.poll(5)).err.code);
}

test "TimeSynchronization and UTCTimeSynchronization reach the application, unconfirmed" {
    var rig: Rig = .{};
    rig.wire();
    var db = Db.init();
    var dev = DefaultDevice.init(rig.device_ep.transport(), .{ .instance = 599 }, db.wire());
    var c = client.DefaultClient.init(rig.client_ep.transport(), .{});
    const t: service.DateTime = .{
        .date = .{ .year = 126, .month = 11, .day = 21, .weekday = 6 },
        .time = .{ .hour = 13, .minute = 5, .second = 9, .hundredths = 50 },
    };
    try c.timeSynchronization(rig.device_ep.address, t, false);
    const ev = try dev.poll(0);
    try testing.expectEqual(false, ev.time_synchronized.utc);
    try testing.expectEqual(@as(u8, 13), ev.time_synchronized.time.time.hour);
    try c.timeSynchronization(null, t, true);
    try testing.expectEqual(true, (try dev.poll(1)).time_synchronized.utc);
    var rx: [transport.max_datagram]u8 = undefined;
    try testing.expect((try rig.client_ep.transport().recv(&rx)) == null);
}

/// A device object whose `object_list` is `n` analog values: `5 * n` octets.
const BigList = struct {
    list: [3000]u8 = undefined,
    props: [3]Property = undefined,
    objects: [1]Object = undefined,
    list_len: usize = 0,

    fn wire(self: *BigList, n: usize) []Object {
        var w = tag.Writer.init(&self.list);
        for (0..n) |i| w.appObjectId(.{ .type = .analog_value, .instance = @intCast(i) }) catch unreachable;
        self.list_len = w.written().len;
        self.props = .{
            .{ .id = .object_identifier, .value = .{ .object_id = .{ .type = .device, .instance = 599 } } },
            .{ .id = .object_name, .value = .{ .string = "BIG" } },
            .{ .id = .object_list, .value = .{ .raw = self.list[0..self.list_len] } },
        };
        self.objects = .{.{ .id = .{ .type = .device, .instance = 599 }, .properties = &self.props }};
        return &self.objects;
    }
};

/// Runs device and client until the client reports `want` (a tag of its event) or 60 rounds pass.
fn pumpUntilComplex(dev: anytype, c: anytype, start_ms: u64) !client.Event {
    var now = start_ms;
    for (0..60) |_| {
        _ = try dev.poll(now);
        const ev = try c.poll(now);
        switch (ev) {
            .complex_ack, .abort, .err, .timeout, .segmented_response => return ev,
            else => {},
        }
        now += 10;
    }
    return error.NoAnswer;
}

test "segmented reply: a ReadProperty larger than the requester's max APDU is reassembled" {
    var rig: Rig = .{};
    rig.wire();
    var big: BigList = .{};
    var dev = DefaultDevice.init(rig.device_ep.transport(), .{ .instance = 599, .segmented_responses = true, .max_apdu = .up_to_1476 }, big.wire(300));
    var reasm: [4096]u8 = undefined;
    var c = client.DefaultClient.init(rig.client_ep.transport(), .{ .max_apdu = .up_to_480, .reassembly = &reasm });

    // The device advertises that it can transmit segmented messages.
    try dev.announce();
    var iam_rx: [transport.max_datagram]u8 = undefined;
    const got = (try rig.client_ep.transport().recv(&iam_rx)).?;
    const iam = try service.IAm.decode((try apdu.decode((try npdu.decode((try bvll.decode(got.bytes)).npdu().?)).payload.apdu)).unconfirmed_request.data);
    try testing.expectEqual(types.Segmentation.transmit, iam.segmentation);

    _ = try c.readProperty(rig.device_ep.address, .{ .type = .device, .instance = 599 }, .object_list, null, 0);
    const ev = try pumpUntilComplex(&dev, &c, 0);
    try testing.expectEqual(types.ConfirmedService.read_property, ev.complex_ack.svc);
    const ack = try service.ReadPropertyAck.decode(ev.complex_ack.data);
    try testing.expectEqualSlices(u8, big.list[0..big.list_len], ack.value);
    try testing.expectEqual(@as(usize, 0), c.pendingCount());
    // 1500 octets of values at 475 per segment: four segments, acknowledged as one window.
    try testing.expectEqual(@as(u16, 4), (try dev.poll(1_000)).segmented_reply_sent.segments);
}

test "segmented reply: a window of one is acknowledged segment by segment, a lost segment is resent" {
    var rig: Rig = .{};
    rig.wire();
    var big: BigList = .{};
    var dev = DefaultDevice.init(rig.device_ep.transport(), .{ .instance = 599, .segmented_responses = true, .segment_window = 4 }, big.wire(300));
    var reasm: [4096]u8 = undefined;
    var c = client.DefaultClient.init(rig.client_ep.transport(), .{ .max_apdu = .up_to_480, .reassembly = &reasm, .segment_window = 4 });

    _ = try c.readProperty(rig.device_ep.address, .{ .type = .device, .instance = 599 }, .object_list, null, 0);
    _ = try dev.poll(0); // the request: four segments go out
    // Take them off the wire and hand the client segments 0, 2 and 3: segment 1 is lost.
    var datagrams: [4][transport.max_datagram]u8 = undefined;
    var lens: [4]usize = undefined;
    for (0..4) |i| {
        const d = (try rig.client_ep.transport().recv(&datagrams[i])).?;
        lens[i] = d.bytes.len;
    }
    for ([_]usize{ 0, 2, 3 }) |i| rig.client_ep.inject(rig.device_ep.address, datagrams[i][0..lens[i]]);
    _ = try c.poll(1); // segment 0 in order
    _ = try c.poll(1); // segment 2: out of order, a negative SegmentACK for 0
    _ = try c.poll(1); // segment 3: the same
    // The device goes back to segment 1 and sends the rest of the window.
    _ = try dev.poll(2);
    _ = try dev.poll(2);
    var done: ?client.Event = null;
    for (0..20) |i| {
        const ev = try c.poll(3 + i);
        if (ev == .complex_ack) {
            done = ev;
            break;
        }
    }
    const ack = try service.ReadPropertyAck.decode(done.?.complex_ack.data);
    try testing.expectEqualSlices(u8, big.list[0..big.list_len], ack.value);
}

test "segmented reply: the requester that does not accept segments is aborted, a silent one times out" {
    var rig: Rig = .{};
    rig.wire();
    var big: BigList = .{};
    var dev = DefaultDevice.init(rig.device_ep.transport(), .{ .instance = 599, .segmented_responses = true, .segment_timeout_ms = 100, .segment_retries = 2 }, big.wire(300));
    var c = client.DefaultClient.init(rig.client_ep.transport(), .{ .max_apdu = .up_to_480 });
    _ = try c.readProperty(rig.device_ep.address, .{ .type = .device, .instance = 599 }, .object_list, null, 0);
    _ = try dev.poll(0);
    const ev = try c.poll(1);
    try testing.expectEqual(types.AbortReason.segmentation_not_supported, ev.abort.reason);

    // A requester that accepts segments and then says nothing: the window is
    // resent twice, then the transfer is abandoned.
    var reasm: [4096]u8 = undefined;
    var c2 = client.DefaultClient.init(rig.client_ep.transport(), .{ .max_apdu = .up_to_480, .reassembly = &reasm });
    _ = try c2.readProperty(rig.device_ep.address, .{ .type = .device, .instance = 599 }, .object_list, null, 10);
    _ = try dev.poll(10);
    var drop: [transport.max_datagram]u8 = undefined;
    while ((try rig.client_ep.transport().recv(&drop)) != null) {}
    const sent_before = rig.device_ep.sent_count;
    _ = try dev.poll(111); // first resend
    _ = try dev.poll(212); // second resend
    try testing.expect(rig.device_ep.sent_count > sent_before);
    _ = try dev.poll(313); // out of retries: Abort(tsm_timeout)
    try testing.expect(!dev.seg.active);
    var last: types.AbortReason = .other;
    while (try rig.client_ep.transport().recv(&drop)) |d| {
        const a = try apdu.decode((try npdu.decode((try bvll.decode(d.bytes)).npdu().?)).payload.apdu);
        if (a == .abort) last = a.abort.reason;
    }
    try testing.expectEqual(types.AbortReason.tsm_timeout, last);
}

test "the device refuses a segmented request rather than buffering it" {
    var rig: Rig = .{};
    rig.wire();
    var db = Db.init();
    var dev = DefaultDevice.init(rig.device_ep.transport(), .{ .instance = 599 }, db.wire());

    // Hand-build a segmented ReadProperty.
    var a_buf: [64]u8 = undefined;
    const a = try apdu.encode(.{ .confirmed_request = .{
        .invoke_id = 3,
        .service = .read_property,
        .segment = .{ .sequence_number = 0, .window_size = 4, .more_follows = true },
        .data = &.{ 0x0C, 0x00, 0x00, 0x00, 0x05 },
    } }, &a_buf);
    var n_buf: [96]u8 = undefined;
    const n = try npdu.encode(.{ .expecting_reply = true }, a, &n_buf);
    var d_buf: [128]u8 = undefined;
    const d = try bvll.wrap(.original_unicast_npdu, n, &d_buf);
    rig.device_ep.inject(rig.client_ep.address, d);

    _ = try dev.poll(0);

    var rx: [transport.max_datagram]u8 = undefined;
    const got = (try rig.client_ep.transport().recv(&rx)).?;
    const back = try apdu.decode((try npdu.decode((try bvll.decode(got.bytes)).npdu().?)).payload.apdu);
    try testing.expectEqual(types.AbortReason.segmentation_not_supported, back.abort.reason);
    try testing.expectEqual(@as(u8, 3), back.abort.invoke_id);
    try testing.expectEqual(true, back.abort.server);
}

/// A WritePropertyMultiple of `n` writes of 30.0 to the Db's analog value:
/// about 11 octets each, so far more than one 480-octet APDU for a large `n`.
fn bigWpm(c: anytype, to: BipAddress, n: usize, now: u64) !u8 {
    var rb: [8]u8 = undefined;
    var rw = tag.Writer.init(&rb);
    try rw.appReal(30.0);
    var writes: [200]service.PropertyWrite = undefined;
    for (writes[0..n]) |*pw| pw.* = .{ .property = .present_value, .value = rw.written(), .priority = 8 };
    return c.writePropertyMultiple(to, &.{.{ .object = .{ .type = .analog_value, .instance = 1 }, .writes = writes[0..n] }}, now);
}

/// Announces the device and lets the client learn it from the I-Am.
fn learnDevice(dev: anytype, c: anytype, rig: *Rig) !service.IAm {
    _ = rig;
    try dev.announce();
    const ev = try c.poll(0);
    return ev.i_am.info;
}

test "segmented request: a WritePropertyMultiple larger than the device's max APDU is segmented and reassembled" {
    var rig: Rig = .{};
    rig.wire();
    var db = Db.init();
    var dbuf: [2048]u8 = undefined;
    var dev = DefaultDevice.init(rig.device_ep.transport(), .{ .instance = 599, .max_apdu = .up_to_480, .reassembly = &dbuf }, db.wire());
    var cbuf: [2048]u8 = undefined;
    var c = client.DefaultClient.init(rig.client_ep.transport(), .{ .request_buffer = &cbuf });

    // The I-Am says the device receives segmented messages.
    const iam = try learnDevice(&dev, &c, &rig);
    try testing.expectEqual(types.Segmentation.receive, iam.segmentation);
    try testing.expectEqual(@as(u32, 480), iam.max_apdu_accepted);

    _ = try bigWpm(&c, rig.device_ep.address, 150, 1);
    var wrote: usize = 0;
    var acked = false;
    for (0..60) |i| {
        const ev = try dev.poll(2 + i);
        if (ev == .wrote_multiple) wrote = ev.wrote_multiple.count;
        const cev = try c.poll(2 + i);
        if (cev == .simple_ack) acked = true;
        if (acked) break;
    }
    try testing.expect(acked);
    try testing.expectEqual(@as(usize, 150), wrote);
    try testing.expectEqual(@as(f32, 30.0), db.av[2].value.real);
    try testing.expectEqual(@as(usize, 0), c.pendingCount());
    try testing.expect(!c.sq.active and !dev.rx_seg.active);
}

test "segmented request: a lost segment is answered with a negative SegmentACK and resent" {
    var rig: Rig = .{};
    rig.wire();
    var db = Db.init();
    var dbuf: [2048]u8 = undefined;
    var dev = DefaultDevice.init(rig.device_ep.transport(), .{ .instance = 599, .max_apdu = .up_to_480, .reassembly = &dbuf }, db.wire());
    var cbuf: [2048]u8 = undefined;
    var c = client.DefaultClient.init(rig.client_ep.transport(), .{ .request_buffer = &cbuf, .segment_window = 4 });
    _ = try learnDevice(&dev, &c, &rig);

    _ = try bigWpm(&c, rig.device_ep.address, 150, 1); // four segments of 474 octets go out
    var datagrams: [4][transport.max_datagram]u8 = undefined;
    var lens: [4]usize = undefined;
    for (0..4) |i| lens[i] = (try rig.device_ep.transport().recv(&datagrams[i])).?.bytes.len;
    // Segment 1 is lost.
    for ([_]usize{ 0, 2, 3 }) |i| rig.device_ep.inject(rig.client_ep.address, datagrams[i][0..lens[i]]);
    for (0..3) |_| _ = try dev.poll(2);
    try testing.expectEqual(@as(u8, 1), dev.rx_seg.expected);
    var wrote: usize = 0;
    var acked = false;
    for (0..60) |i| {
        const cev = try c.poll(3 + i);
        if (cev == .simple_ack) acked = true;
        const ev = try dev.poll(3 + i);
        if (ev == .wrote_multiple) wrote = ev.wrote_multiple.count;
        if (acked) break;
    }
    try testing.expect(acked);
    try testing.expectEqual(@as(usize, 150), wrote);
}

test "segmented request: refused locally for a peer that cannot receive segments, aborted by one with a small buffer" {
    var rig: Rig = .{};
    rig.wire();
    var db = Db.init();
    var cbuf: [2048]u8 = undefined;
    var c = client.DefaultClient.init(rig.client_ep.transport(), .{ .request_buffer = &cbuf });

    // A device without a reassembly buffer says `none`: nothing is sent.
    var plain = DefaultDevice.init(rig.device_ep.transport(), .{ .instance = 599, .max_apdu = .up_to_480 }, db.wire());
    const iam = try learnDevice(&plain, &c, &rig);
    try testing.expectEqual(types.Segmentation.none, iam.segmentation);
    try testing.expectError(error.RequestTooLarge, bigWpm(&c, rig.device_ep.address, 150, 1));
    try testing.expectEqual(@as(usize, 0), c.pendingCount());
    // A request that fits goes out whole.
    _ = try bigWpm(&c, rig.device_ep.address, 20, 1);
    try testing.expectEqual(@as(usize, 20), (try plain.poll(1)).wrote_multiple.count);
    try testing.expectEqual(types.ConfirmedService.write_property_multiple, (try c.poll(1)).simple_ack.svc);

    // A device that receives, but into a buffer too small for the request.
    var small: [600]u8 = undefined;
    var dev = DefaultDevice.init(rig.device_ep.transport(), .{ .instance = 599, .max_apdu = .up_to_480, .reassembly = &small }, db.wire());
    _ = try learnDevice(&dev, &c, &rig);
    _ = try bigWpm(&c, rig.device_ep.address, 150, 2);
    var got: ?client.Event = null;
    for (0..30) |i| {
        _ = try dev.poll(3 + i);
        const ev = try c.poll(3 + i);
        if (ev == .abort) {
            got = ev;
            break;
        }
    }
    try testing.expectEqual(types.AbortReason.buffer_overflow, got.?.abort.reason);
    try testing.expect(!dev.rx_seg.active and !c.sq.active);
}

test "segmented request: a silent sender's transfer is dropped, a stray middle segment is aborted" {
    var rig: Rig = .{};
    rig.wire();
    var db = Db.init();
    var dbuf: [2048]u8 = undefined;
    var dev = DefaultDevice.init(rig.device_ep.transport(), .{ .instance = 599, .max_apdu = .up_to_480, .reassembly = &dbuf, .segment_timeout_ms = 100 }, db.wire());
    var cbuf: [2048]u8 = undefined;
    var c = client.DefaultClient.init(rig.client_ep.transport(), .{ .request_buffer = &cbuf, .segment_window = 1 });
    _ = try learnDevice(&dev, &c, &rig);

    _ = try bigWpm(&c, rig.device_ep.address, 150, 1); // window of one: only segment 0 goes out
    _ = try dev.poll(1);
    try testing.expect(dev.rx_seg.active);
    _ = try dev.poll(200); // silence for longer than the timeout
    try testing.expect(!dev.rx_seg.active);

    // A segment 1 of a transfer the device no longer has.
    var a_buf: [64]u8 = undefined;
    const a = try apdu.encode(.{ .confirmed_request = .{
        .invoke_id = c.sq.invoke_id,
        .service = .write_property_multiple,
        .segment = .{ .sequence_number = 1, .window_size = 1, .more_follows = false },
        .data = &.{0x00},
    } }, &a_buf);
    var n_buf: [96]u8 = undefined;
    const n = try npdu.encode(.{ .expecting_reply = true }, a, &n_buf);
    var d_buf: [128]u8 = undefined;
    const d = try bvll.wrap(.original_unicast_npdu, n, &d_buf);
    var drain: [transport.max_datagram]u8 = undefined;
    while ((try rig.client_ep.transport().recv(&drain)) != null) {}
    rig.device_ep.inject(rig.client_ep.address, d);
    _ = try dev.poll(201);
    const got = (try rig.client_ep.transport().recv(&drain)).?;
    const back = try apdu.decode((try npdu.decode((try bvll.decode(got.bytes)).npdu().?)).payload.apdu);
    try testing.expectEqual(types.AbortReason.invalid_apdu_in_this_state, back.abort.reason);
}

// Two destinations, both addressed to 192.0.2.1:47808 (the rig's client): process 7,
// unconfirmed, to-offnormal and to-normal; process 8, confirmed, to-offnormal only.
// The bytes of the first were emitted by bacpypes3 (`tools/event_goldens.py` recipe).
const alarm_recipients = hex("8201feb400000000b4173b3b631e21006506c0000201bac01f21071082" ++ "05a0") ++
    hex("8201feb400000000b4173b3b631e21006506c0000201bac01f21081182" ++ "0580");
const alarm_priorities = hex("21642196" ++ "21c8");

const AlarmDb = struct {
    ai: [14]Property = undefined,
    cls: [6]Property = undefined,
    objects: [2]Object = undefined,
    ed: EventData = .{},

    fn wire(self: *AlarmDb) []Object {
        self.ai = .{
            .{ .id = .object_identifier, .value = .{ .object_id = .{ .type = .analog_input, .instance = 1 } } },
            .{ .id = .object_name, .value = .{ .string = "TEMP" } },
            .{ .id = .present_value, .value = .{ .real = 50 }, .writable = true },
            .{ .id = .high_limit, .value = .{ .real = 80 } },
            .{ .id = .low_limit, .value = .{ .real = 10 } },
            .{ .id = .deadband, .value = .{ .real = 5 } },
            .{ .id = .limit_enable, .value = .{ .bit_string = .{ .unused_bits = 6, .bytes = &.{0xC0} } } },
            .{ .id = .event_enable, .value = .{ .bit_string = .{ .unused_bits = 5, .bytes = &.{0xE0} } } },
            .{ .id = .notification_class, .value = .{ .unsigned = 3 } },
            .{ .id = .time_delay, .value = .{ .unsigned = 2 } },
            .{ .id = .notify_type, .value = .{ .enumerated = 0 } },
            .{ .id = .event_state, .value = .{ .enumerated = 0 }, .event = &self.ed },
            .{ .id = .acked_transitions, .value = .null },
            .{ .id = .event_time_stamps, .value = .null },
        };
        self.cls = .{
            .{ .id = .object_identifier, .value = .{ .object_id = .{ .type = .notification_class, .instance = 3 } } },
            .{ .id = .object_name, .value = .{ .string = "NC" } },
            .{ .id = .notification_class, .value = .{ .unsigned = 3 } },
            .{ .id = .priority, .value = .{ .raw = &alarm_priorities } },
            .{ .id = .ack_required, .value = .{ .bit_string = .{ .unused_bits = 5, .bytes = &.{0xA0} } } },
            .{ .id = .recipient_list, .value = .{ .raw = &alarm_recipients } },
        };
        self.objects = .{
            .{ .id = .{ .type = .analog_input, .instance = 1 }, .properties = &self.ai },
            .{ .id = .{ .type = .notification_class, .instance = 3 }, .properties = &self.cls },
        };
        self.ed.sync(&self.ai);
        return &self.objects;
    }
};

/// What the client heard of one event notification.
const Heard = struct { confirmed: bool, process: u32, to: types.EventState, notify: events.NotifyType, ack_required: ?bool, priority: u8, seq: u32 };

/// Polls the client until quiet, collecting event notifications.
fn hearEvents(c: anytype, now: u64, out: []Heard) !usize {
    var n: usize = 0;
    while (true) {
        const ev = try c.poll(now);
        switch (ev) {
            .none => return n,
            .event_notification => |e| {
                out[n] = .{
                    .confirmed = e.confirmed,
                    .process = e.notification.process_id,
                    .to = e.notification.to_state,
                    .notify = e.notification.notify_type,
                    .ack_required = e.notification.ack_required,
                    .priority = e.notification.priority,
                    .seq = e.notification.time_stamp.sequence_number,
                };
                n += 1;
            },
            else => {},
        }
    }
}

fn pumpUntil(dev: anytype, c: anytype, now: u64, comptime tagname: []const u8) !client.Event {
    for (0..10) |_| {
        _ = try dev.poll(now);
        const ev = try c.poll(now);
        if (ev != .none and std.mem.eql(u8, @tagName(ev), tagname)) return ev;
    }
    return error.NoAnswer;
}

test "intrinsic reporting: limit crossed for the delay, notified, listed, acknowledged, back to normal" {
    var rig: Rig = .{};
    rig.wire();
    var adb: AlarmDb = .{};
    var dev = DefaultDevice.init(rig.device_ep.transport(), .{ .instance = 599, .intrinsic_reporting = true }, adb.wire());
    var c = client.DefaultClient.init(rig.client_ep.transport(), .{});
    const dev_addr = rig.device_ep.address;
    const ai1: ObjectId = .{ .type = .analog_input, .instance = 1 };
    var heard: [8]Heard = undefined;

    // Quiet while the value is inside the limits.
    try testing.expectEqual(Event.none, try dev.poll(0));
    try dev.update(ai1, .present_value, .{ .real = 90 }, 0);
    // Above the high limit, but only for 1 s of the 2 s delay.
    try testing.expectEqual(Event.none, try dev.poll(0));
    try testing.expectEqual(Event.none, try dev.poll(1_000));
    // A dip back inside restarts the delay.
    try dev.update(ai1, .present_value, .{ .real = 70 }, 1_500);
    try testing.expectEqual(Event.none, try dev.poll(1_500));
    try dev.update(ai1, .present_value, .{ .real = 90 }, 2_000);
    try testing.expectEqual(Event.none, try dev.poll(2_000));
    try testing.expectEqual(Event.none, try dev.poll(3_999));
    const tr = (try dev.poll(4_000)).event_transition;
    try testing.expectEqual(types.EventState.normal, tr.from);
    try testing.expectEqual(types.EventState.high_limit, tr.to);
    try testing.expectEqual(@as(u32, 3), adb.ai[11].value.enumerated);

    // Both destinations got one: the unconfirmed one to-offnormal (process 7) and the confirmed one (8).
    try testing.expectEqual(@as(usize, 2), try hearEvents(&c, 4_000, &heard));
    try testing.expect(!heard[0].confirmed and heard[0].process == 7);
    try testing.expect(heard[1].confirmed and heard[1].process == 8);
    try testing.expectEqual(types.EventState.high_limit, heard[0].to);
    try testing.expectEqual(events.NotifyType.alarm, heard[0].notify);
    try testing.expectEqual(@as(?bool, true), heard[0].ack_required);
    try testing.expectEqual(@as(u8, 100), heard[0].priority);
    try testing.expectEqual(@as(u32, 1), heard[0].seq);
    // The confirmed one was acknowledged by the client; the device takes it.
    _ = try dev.poll(4_000);

    // The properties follow the state machine: to-offnormal is waiting for an acknowledgement.
    try testing.expectEqual(@as(u8, 0x60), adb.ai[12].value.bit_string.bytes[0]);

    // GetEventInformation lists it with the time stamp, enable bits and priorities.
    _ = try c.getEventInformation(dev_addr, null, 4_001);
    var ev = try pumpUntil(&dev, &c, 4_001, "complex_ack");
    const gi = try events.GetEventInformationAck.decode(ev.complex_ack.data);
    try testing.expect(!gi.more_events);
    var it = gi.summaries();
    const sum = (try it.next()).?;
    try testing.expectEqual(types.EventState.high_limit, sum.state);
    try testing.expectEqual(@as(u3, 0b110), sum.acked_transitions.bits);
    try testing.expect(sum.time_stamps[0].eql(.{ .sequence_number = 1 }));
    try testing.expectEqual([3]u8{ 100, 150, 200 }, sum.priorities);
    try testing.expectEqual(@as(?events.EventSummary, null), try it.next());
    // Asking for the page after that object: nothing more.
    _ = try c.getEventInformation(dev_addr, ai1, 4_002);
    ev = try pumpUntil(&dev, &c, 4_002, "complex_ack");
    const none_after = try events.GetEventInformationAck.decode(ev.complex_ack.data);
    var none_it = none_after.summaries();
    try testing.expectEqual(@as(?events.EventSummary, null), try none_it.next());
    // After an unknown object: refused.
    _ = try c.getEventInformation(dev_addr, .{ .type = .analog_input, .instance = 77 }, 4_003);
    ev = try pumpUntil(&dev, &c, 4_003, "err");
    try testing.expectEqual(types.ErrorCode.unknown_object, ev.err.code);

    // GetAlarmSummary lists the same object.
    _ = try c.getAlarmSummary(dev_addr, 4_004);
    ev = try pumpUntil(&dev, &c, 4_004, "complex_ack");
    var sit = events.AlarmSummaryIterator.init(ev.complex_ack.data);
    const al = (try sit.next()).?;
    try testing.expectEqual(ai1, al.object);
    try testing.expectEqual(types.EventState.high_limit, al.state);
    try testing.expectEqual(@as(?events.AlarmSummary, null), try sit.next());

    // Acknowledging with the wrong state or the wrong time stamp is refused ...
    var ack: events.AcknowledgeAlarm = .{
        .process_id = 7,
        .event_object = ai1,
        .state = .low_limit,
        .time_stamp = .{ .sequence_number = 1 },
        .source = "op",
        .time_of_ack = .{ .sequence_number = 500 },
    };
    _ = try c.acknowledgeAlarm(dev_addr, ack, 4_005);
    ev = try pumpUntil(&dev, &c, 4_005, "err");
    try testing.expectEqual(types.ErrorCode.invalid_event_state, ev.err.code);
    ack.state = .high_limit;
    ack.time_stamp = .{ .sequence_number = 9 };
    _ = try c.acknowledgeAlarm(dev_addr, ack, 4_006);
    ev = try pumpUntil(&dev, &c, 4_006, "err");
    try testing.expectEqual(types.ErrorCode.invalid_time_stamp, ev.err.code);
    try testing.expectEqual(@as(u8, 0x60), adb.ai[12].value.bit_string.bytes[0]);
    // ... the right one succeeds and is itself announced (to both destinations).
    ack.time_stamp = .{ .sequence_number = 1 };
    _ = try c.acknowledgeAlarm(dev_addr, ack, 4_007);
    try testing.expectEqual(types.EventState.high_limit, (try dev.poll(4_007)).alarm_acknowledged.state);
    try testing.expectEqual(@as(u8, 0xE0), adb.ai[12].value.bit_string.bytes[0]);
    const simple = try c.poll(4_007);
    try testing.expectEqual(types.ConfirmedService.acknowledge_alarm, simple.simple_ack.svc);
    try testing.expectEqual(@as(usize, 2), try hearEvents(&c, 4_007, &heard));
    try testing.expectEqual(events.NotifyType.ack_notification, heard[0].notify);
    try testing.expectEqual(@as(?bool, null), heard[0].ack_required);
    try testing.expectEqual(@as(u32, 500), heard[0].seq);
    _ = try dev.poll(4_007);
    // Acknowledging again is a success that announces nothing.
    _ = try c.acknowledgeAlarm(dev_addr, ack, 4_008);
    _ = try pumpUntil(&dev, &c, 4_008, "simple_ack");
    try testing.expectEqual(@as(usize, 0), try hearEvents(&c, 4_008, &heard));

    // Inside the deadband (75..80) nothing happens; below it, after the delay, back to normal.
    try dev.update(ai1, .present_value, .{ .real = 78 }, 5_000);
    try testing.expectEqual(Event.none, try dev.poll(9_000));
    try dev.update(ai1, .present_value, .{ .real = 70 }, 9_000);
    try testing.expectEqual(Event.none, try dev.poll(9_000));
    const back = (try dev.poll(11_000)).event_transition;
    try testing.expectEqual(types.EventState.normal, back.to);
    // Only the first destination wants to-normal, and it asks for an acknowledgement.
    try testing.expectEqual(@as(usize, 1), try hearEvents(&c, 11_000, &heard));
    try testing.expectEqual(types.EventState.normal, heard[0].to);
    try testing.expectEqual(@as(u8, 200), heard[0].priority);
    try testing.expectEqual(@as(?bool, true), heard[0].ack_required);
    // No alarm is active any more, but the unacknowledged to-normal keeps it in the event list.
    _ = try c.getAlarmSummary(dev_addr, 11_001);
    ev = try pumpUntil(&dev, &c, 11_001, "complex_ack");
    try testing.expectEqual(@as(usize, 0), ev.complex_ack.data.len);
    _ = try c.getEventInformation(dev_addr, null, 11_002);
    ev = try pumpUntil(&dev, &c, 11_002, "complex_ack");
    const lastg = try events.GetEventInformationAck.decode(ev.complex_ack.data);
    var lit = lastg.summaries();
    const last = (try lit.next()).?;
    try testing.expectEqual(types.EventState.normal, last.state);
    try testing.expectEqual(@as(u3, 0b011), last.acked_transitions.bits);
}

test "intrinsic reporting: a disabled transition is not announced and needs no acknowledgement; no class, no notification" {
    var rig: Rig = .{};
    rig.wire();
    var adb: AlarmDb = .{};
    var dev = DefaultDevice.init(rig.device_ep.transport(), .{ .instance = 599, .intrinsic_reporting = true }, adb.wire());
    var c = client.DefaultClient.init(rig.client_ep.transport(), .{});
    const ai1: ObjectId = .{ .type = .analog_input, .instance = 1 };
    var heard: [4]Heard = undefined;
    // to-offnormal disabled: Event_Enable = to-fault, to-normal only.
    adb.ai[7].value = .{ .bit_string = .{ .unused_bits = 5, .bytes = &.{0x60} } };
    try dev.update(ai1, .present_value, .{ .real = 5 }, 0); // below the low limit (10)
    _ = try dev.poll(0);
    try testing.expectEqual(types.EventState.low_limit, (try dev.poll(2_000)).event_transition.to);
    try testing.expectEqual(@as(usize, 0), try hearEvents(&c, 2_000, &heard));
    try testing.expectEqual(@as(u8, 0xE0), adb.ai[12].value.bit_string.bytes[0]);

    // An object that names a class that does not exist transitions silently.
    adb.ai[8].value = .{ .unsigned = 99 };
    adb.ai[7].value = .{ .bit_string = .{ .unused_bits = 5, .bytes = &.{0xE0} } };
    try dev.update(ai1, .present_value, .{ .real = 90 }, 3_000);
    _ = try dev.poll(3_000);
    try testing.expectEqual(types.EventState.high_limit, (try dev.poll(5_000)).event_transition.to);
    try testing.expectEqual(@as(usize, 0), try hearEvents(&c, 5_000, &heard));
}

// ── the other event algorithms, Event Enrollment, fault detection ───────────

// Destination of the unconfirmed process 7 at the rig's client, valid every
// day and time, all three transitions (the first of `alarm_recipients`, but
// with to-fault as well).
const all_recipients = hex("8201feb400000000b4173b3b631e21006506c0000201bac01f21071082" ++ "05e0");

/// What the client heard of one notification, decoded at once (the slices
/// borrow from the client's buffer until its next poll).
const Got = struct {
    etype: events.EventType,
    from: ?types.EventState,
    to: types.EventState,
    ack_required: ?bool,
    vals: ?events.EventValues,
};

fn hear1(c: anytype, now: u64) !?Got {
    while (true) {
        switch (try c.poll(now)) {
            .none => return null,
            .event_notification => |e| {
                const n = e.notification;
                return .{
                    .etype = n.event_type,
                    .from = n.from_state,
                    .to = n.to_state,
                    .ack_required = n.ack_required,
                    .vals = if (n.values) |v| try events.EventValues.decode(n.event_type, v) else null,
                };
            },
            else => {},
        }
    }
}

/// A device with one event-initiating object (`ini`) and a Notification Class
/// that sends everything to the rig's client; `mon` is the monitored object
/// of an Event Enrollment (or the object itself for intrinsic reporting).
const EvFx = struct {
    rig: Rig = .{},
    ini: [16]Property = undefined,
    n_ini: usize = 0,
    mon: [10]Property = undefined,
    n_mon: usize = 0,
    cls: [5]Property = undefined,
    objs: [3]Object = undefined,
    n_objs: usize = 0,
    ed: EventData = .{},
    par: [160]u8 = undefined,
    refb: [32]u8 = undefined,
    dev: DefaultDevice = undefined,
    c: client.DefaultClient = undefined,

    fn addIni(self: *EvFx, p: Property) void {
        self.ini[self.n_ini] = p;
        self.n_ini += 1;
    }

    fn addMon(self: *EvFx, p: Property) void {
        self.mon[self.n_mon] = p;
        self.n_mon += 1;
    }

    fn start(self: *EvFx, ini_id: ObjectId, mon_id: ?ObjectId) void {
        self.rig.wire();
        self.addIni(.{ .id = .object_identifier, .value = .{ .object_id = ini_id } });
        self.addIni(.{ .id = .notification_class, .value = .{ .unsigned = 3 } });
        self.addIni(.{ .id = .notify_type, .value = .{ .enumerated = 0 } });
        self.addIni(.{ .id = .event_enable, .value = .{ .bit_string = .{ .unused_bits = 5, .bytes = &.{0xE0} } } });
        self.addIni(.{ .id = .event_state, .value = .{ .enumerated = 0 }, .event = &self.ed });
        self.addIni(.{ .id = .acked_transitions, .value = .null });
        self.addIni(.{ .id = .event_time_stamps, .value = .null });
        self.cls = .{
            .{ .id = .object_identifier, .value = .{ .object_id = .{ .type = .notification_class, .instance = 3 } } },
            .{ .id = .notification_class, .value = .{ .unsigned = 3 } },
            .{ .id = .priority, .value = .{ .raw = &alarm_priorities } },
            .{ .id = .ack_required, .value = .{ .bit_string = .{ .unused_bits = 5, .bytes = &.{0x00} } } },
            .{ .id = .recipient_list, .value = .{ .raw = &all_recipients } },
        };
        self.objs[0] = .{ .id = ini_id, .properties = self.ini[0..self.n_ini] };
        self.objs[1] = .{ .id = .{ .type = .notification_class, .instance = 3 }, .properties = &self.cls };
        self.n_objs = 2;
        if (mon_id) |m| {
            self.addMon(.{ .id = .object_identifier, .value = .{ .object_id = m } });
            self.objs[2] = .{ .id = m, .properties = undefined };
            self.n_objs = 3;
        }
    }

    /// Call once every property is added.
    fn finish(self: *EvFx) void {
        self.objs[0].properties = self.ini[0..self.n_ini];
        if (self.n_objs == 3) self.objs[2].properties = self.mon[0..self.n_mon];
        self.ed.sync(self.ini[0..self.n_ini]);
        self.dev = DefaultDevice.init(self.rig.device_ep.transport(), .{ .instance = 599, .intrinsic_reporting = true }, self.objs[0..self.n_objs]);
        self.c = client.DefaultClient.init(self.rig.client_ep.transport(), .{});
    }

    /// Sets the enrollment's `event_parameters` and the reference to the
    /// monitored property.
    fn setEnrollment(self: *EvFx, params: events.EventParameters, ref: events.PropertyReference) !void {
        var w = tag.Writer.init(&self.par);
        try params.encode(&w);
        self.addIni(.{ .id = .event_parameters, .value = .{ .raw = w.written() } });
        var rw = tag.Writer.init(&self.refb);
        try ref.encode(&rw);
        self.addIni(.{ .id = .object_property_reference, .value = .{ .raw = rw.written() } });
        self.addIni(.{ .id = .reliability, .value = .{ .enumerated = 0 } });
    }

    fn monProp(self: *EvFx, id: PropertyIdentifier) *Property {
        for (self.mon[0..self.n_mon]) |*p| if (p.id == id) return p;
        unreachable;
    }

    fn iniProp(self: *EvFx, id: PropertyIdentifier) *Property {
        for (self.ini[0..self.n_ini]) |*p| if (p.id == id) return p;
        unreachable;
    }

    /// One device poll then the client's: the transition (or null).
    fn step(self: *EvFx, now: u64) !?Got {
        const ev = try self.dev.poll(now);
        if (ev != .event_transition) return null;
        return try hear1(&self.c, now);
    }
};

const av1: ObjectId = .{ .type = .analog_value, .instance = 1 };
const ee1: ObjectId = .{ .type = .event_enrollment, .instance = 1 };

fn monAnalog(f: *EvFx, pv: Value) void {
    f.addMon(.{ .id = .present_value, .value = pv });
    f.addMon(.{ .id = .status_flags, .value = .{ .bit_string = .{ .unused_bits = 4, .bytes = &.{0x00} } } });
    f.addMon(.{ .id = .reliability, .value = .{ .enumerated = 0 } });
}

const pv_ref: events.PropertyReference = .{ .object = av1, .property = .present_value };

test "event enrollment: OUT_OF_RANGE over a referenced property, with its deadband" {
    var f: EvFx = .{};
    f.start(ee1, av1);
    monAnalog(&f, .{ .real = 50 });
    try f.setEnrollment(.{ .out_of_range = .{ .time_delay = 0, .low_limit = 10, .high_limit = 90, .deadband = 5 } }, pv_ref);
    f.finish();
    try testing.expectEqual(@as(?Got, null), try f.step(0));
    f.monProp(.present_value).value = .{ .real = 95 };
    var g = (try f.step(1)).?;
    try testing.expectEqual(events.EventType.out_of_range, g.etype);
    try testing.expectEqual(types.EventState.high_limit, g.to);
    try testing.expectEqual(@as(f32, 90), g.vals.?.out_of_range.exceeded_limit);
    try testing.expectEqual(@as(f32, 95), g.vals.?.out_of_range.exceeding_value);
    // Inside the deadband it stays; below it, back to normal (still the high limit exceeded).
    f.monProp(.present_value).value = .{ .real = 87 };
    try testing.expectEqual(@as(?Got, null), try f.step(2));
    f.monProp(.present_value).value = .{ .real = 84 };
    g = (try f.step(3)).?;
    try testing.expectEqual(types.EventState.normal, g.to);
    try testing.expectEqual(@as(f32, 90), g.vals.?.out_of_range.exceeded_limit);
    // The enrollment's own properties follow.
    try testing.expectEqual(@as(u32, 0), f.iniProp(.event_state).value.enumerated);
}

test "event enrollment: the time delay holds a transition back, time_delay_normal the return" {
    var f: EvFx = .{};
    f.start(ee1, av1);
    monAnalog(&f, .{ .real = 95 });
    try f.setEnrollment(.{ .out_of_range = .{ .time_delay = 3, .low_limit = 10, .high_limit = 90, .deadband = 0 } }, pv_ref);
    f.addIni(.{ .id = .time_delay_normal, .value = .{ .unsigned = 1 } });
    f.finish();
    try testing.expectEqual(@as(?Got, null), try f.step(0));
    try testing.expectEqual(@as(?Got, null), try f.step(2_999));
    try testing.expectEqual(types.EventState.high_limit, (try f.step(3_000)).?.to);
    f.monProp(.present_value).value = .{ .real = 50 };
    try testing.expectEqual(@as(?Got, null), try f.step(4_000));
    try testing.expectEqual(types.EventState.normal, (try f.step(5_000)).?.to);
}

test "event enrollment: FLOATING_LIMIT follows the setpoint" {
    var f: EvFx = .{};
    f.start(ee1, av1);
    monAnalog(&f, .{ .real = 71 });
    f.addMon(.{ .id = .setpoint, .value = .{ .real = 70 } });
    try f.setEnrollment(.{ .floating_limit = .{
        .time_delay = 0,
        .setpoint = .{ .object = av1, .property = .setpoint },
        .low_diff_limit = 4,
        .high_diff_limit = 5,
        .deadband = 1,
    } }, pv_ref);
    f.finish();
    try testing.expectEqual(@as(?Got, null), try f.step(0));
    f.monProp(.present_value).value = .{ .real = 76 };
    var g = (try f.step(1)).?;
    try testing.expectEqual(events.EventType.floating_limit, g.etype);
    try testing.expectEqual(types.EventState.high_limit, g.to);
    try testing.expectEqual(@as(f32, 5), g.vals.?.floating_limit.error_limit);
    try testing.expectEqual(@as(f32, 70), g.vals.?.floating_limit.setpoint_value);
    // The setpoint moves, and the same value is now inside the band.
    f.monProp(.setpoint).value = .{ .real = 76 };
    g = (try f.step(2)).?;
    try testing.expectEqual(types.EventState.normal, g.to);
    f.monProp(.present_value).value = .{ .real = 70 };
    g = (try f.step(3)).?;
    try testing.expectEqual(types.EventState.low_limit, g.to);
    try testing.expectEqual(@as(f32, 4), g.vals.?.floating_limit.error_limit);
}

test "event enrollment: UNSIGNED_RANGE" {
    var f: EvFx = .{};
    f.start(ee1, av1);
    monAnalog(&f, .{ .unsigned = 500 });
    try f.setEnrollment(.{ .unsigned_range = .{ .time_delay = 0, .low_limit = 10, .high_limit = 1000 } }, pv_ref);
    f.finish();
    try testing.expectEqual(@as(?Got, null), try f.step(0));
    f.monProp(.present_value).value = .{ .unsigned = 1500 };
    var g = (try f.step(1)).?;
    try testing.expectEqual(events.EventType.unsigned_range, g.etype);
    try testing.expectEqual(types.EventState.high_limit, g.to);
    try testing.expectEqual(@as(u64, 1000), g.vals.?.unsigned_range.exceeded_limit);
    f.monProp(.present_value).value = .{ .unsigned = 5 };
    g = (try f.step(2)).?;
    try testing.expectEqual(types.EventState.low_limit, g.to);
    try testing.expectEqual(@as(u64, 10), g.vals.?.unsigned_range.exceeded_limit);
    f.monProp(.present_value).value = .{ .unsigned = 100 };
    try testing.expectEqual(types.EventState.normal, (try f.step(3)).?.to);
}

test "event enrollment: CHANGE_OF_STATE, CHANGE_OF_BITSTRING and COMMAND_FAILURE" {
    {
        var f: EvFx = .{};
        f.start(ee1, av1);
        monAnalog(&f, .{ .enumerated = 0 });
        try f.setEnrollment(.{ .change_of_state = .{ .time_delay = 0, .values = &hex("1901") } }, pv_ref);
        f.finish();
        try testing.expectEqual(@as(?Got, null), try f.step(0));
        f.monProp(.present_value).value = .{ .enumerated = 1 };
        var g = (try f.step(1)).?;
        try testing.expectEqual(events.EventType.change_of_state, g.etype);
        try testing.expectEqual(types.EventState.offnormal, g.to);
        try testing.expectEqual(events.PropertyState{ .choice = 1, .value = 1 }, g.vals.?.change_of_state.new_state);
        f.monProp(.present_value).value = .{ .enumerated = 0 };
        g = (try f.step(2)).?;
        try testing.expectEqual(types.EventState.normal, g.to);
        try testing.expectEqual(@as(u32, 0), g.vals.?.change_of_state.new_state.value);
    }
    {
        // Unsigned values (multi-state) match choice 11 only.
        var f: EvFx = .{};
        f.start(ee1, av1);
        monAnalog(&f, .{ .unsigned = 2 });
        try f.setEnrollment(.{ .change_of_state = .{ .time_delay = 0, .values = &hex("b903" ++ "b904") } }, pv_ref);
        f.finish();
        try testing.expectEqual(@as(?Got, null), try f.step(0));
        f.monProp(.present_value).value = .{ .unsigned = 4 };
        const g = (try f.step(1)).?;
        try testing.expectEqual(events.PropertyState{ .choice = 11, .value = 4 }, g.vals.?.change_of_state.new_state);
    }
    {
        var f: EvFx = .{};
        f.start(ee1, av1);
        monAnalog(&f, .{ .bit_string = .{ .unused_bits = 4, .bytes = &.{0xA0} } });
        // Mask the two high bits; alarm when they read 10.
        try f.setEnrollment(.{ .change_of_bitstring = .{
            .time_delay = 0,
            .bitmask = .{ .unused_bits = 4, .bytes = &.{0xC0} },
            .values = &hex("820480"),
        } }, pv_ref);
        f.finish();
        // 1010 & 1100 = 1000 matches at once.
        var g = (try f.step(0)).?;
        try testing.expectEqual(events.EventType.change_of_bitstring, g.etype);
        try testing.expectEqual(types.EventState.offnormal, g.to);
        try testing.expectEqual(@as(u8, 0xA0), g.vals.?.change_of_bitstring.referenced_bitstring.bytes[0]);
        f.monProp(.present_value).value = .{ .bit_string = .{ .unused_bits = 4, .bytes = &.{0x60} } };
        g = (try f.step(1)).?;
        try testing.expectEqual(types.EventState.normal, g.to);
    }
    {
        var f: EvFx = .{};
        f.start(ee1, av1);
        monAnalog(&f, .{ .enumerated = 1 });
        f.addMon(.{ .id = .feedback_value, .value = .{ .enumerated = 1 } });
        try f.setEnrollment(.{ .command_failure = .{ .time_delay = 0, .feedback = .{ .object = av1, .property = .feedback_value } } }, pv_ref);
        f.finish();
        try testing.expectEqual(@as(?Got, null), try f.step(0));
        f.monProp(.feedback_value).value = .{ .enumerated = 0 };
        var g = (try f.step(1)).?;
        try testing.expectEqual(events.EventType.command_failure, g.etype);
        try testing.expectEqual(types.EventState.offnormal, g.to);
        try testing.expectEqualSlices(u8, &hex("9101"), g.vals.?.command_failure.command_value);
        try testing.expectEqualSlices(u8, &hex("9100"), g.vals.?.command_failure.feedback_value);
        f.monProp(.feedback_value).value = .{ .enumerated = 1 };
        g = (try f.step(2)).?;
        try testing.expectEqual(types.EventState.normal, g.to);
    }
}

test "event enrollment: CHANGE_OF_VALUE reports each change of the increment, from normal to normal" {
    var f: EvFx = .{};
    f.start(ee1, av1);
    monAnalog(&f, .{ .real = 50 });
    try f.setEnrollment(.{ .change_of_value = .{ .time_delay = 0, .criteria = .{ .increment = 0.5 } } }, pv_ref);
    f.finish();
    try testing.expectEqual(@as(?Got, null), try f.step(0)); // the first value is only remembered
    f.monProp(.present_value).value = .{ .real = 50.25 };
    try testing.expectEqual(@as(?Got, null), try f.step(1));
    f.monProp(.present_value).value = .{ .real = 50.5 };
    var g = (try f.step(2)).?;
    try testing.expectEqual(events.EventType.change_of_value, g.etype);
    try testing.expectEqual(types.EventState.normal, g.to);
    try testing.expectEqual(@as(?types.EventState, .normal), g.from);
    try testing.expectEqual(@as(f32, 50.5), g.vals.?.change_of_value.new_value.changed_value);
    try testing.expectEqual(@as(?Got, null), try f.step(3)); // measured from the last report
    f.monProp(.present_value).value = .{ .real = 51.1 };
    g = (try f.step(4)).?;
    try testing.expectEqual(@as(f32, 51.1), g.vals.?.change_of_value.new_value.changed_value);

    var b: EvFx = .{};
    b.start(ee1, av1);
    monAnalog(&b, .{ .bit_string = .{ .unused_bits = 4, .bytes = &.{0xA0} } });
    try b.setEnrollment(.{ .change_of_value = .{ .time_delay = 0, .criteria = .{ .bitmask = .{ .unused_bits = 4, .bytes = &.{0xC0} } } } }, pv_ref);
    b.finish();
    try testing.expectEqual(@as(?Got, null), try b.step(0));
    // A change outside the mask is not reported, one inside is.
    b.monProp(.present_value).value = .{ .bit_string = .{ .unused_bits = 4, .bytes = &.{0xB0} } };
    try testing.expectEqual(@as(?Got, null), try b.step(1));
    b.monProp(.present_value).value = .{ .bit_string = .{ .unused_bits = 4, .bytes = &.{0x70} } };
    g = (try b.step(2)).?;
    try testing.expectEqual(@as(u8, 0x70), g.vals.?.change_of_value.new_value.changed_bits.bytes[0]);
}

test "fault detection: an unresolvable reference, a faulty monitored object, a remote device" {
    // A reference to an object that is not there: configuration error.
    var f: EvFx = .{};
    f.start(ee1, av1);
    monAnalog(&f, .{ .real = 50 });
    try f.setEnrollment(.{ .out_of_range = .{ .time_delay = 0, .low_limit = 10, .high_limit = 90, .deadband = 0 } }, .{ .object = .{ .type = .analog_value, .instance = 77 }, .property = .present_value });
    f.finish();
    var g = (try f.step(0)).?;
    try testing.expectEqual(events.EventType.change_of_reliability, g.etype);
    try testing.expectEqual(types.EventState.fault, g.to);
    try testing.expectEqual(types.Reliability.configuration_error, g.vals.?.change_of_reliability.reliability);
    try testing.expectEqual(@as(?bool, null), @as(?bool, null));

    // The monitored object reports a fault: monitored-object-fault; it clears, and normal is judged anew.
    var h: EvFx = .{};
    h.start(ee1, av1);
    monAnalog(&h, .{ .real = 95 });
    try h.setEnrollment(.{ .out_of_range = .{ .time_delay = 0, .low_limit = 10, .high_limit = 90, .deadband = 0 } }, pv_ref);
    h.monProp(.reliability).value = .{ .enumerated = @backingInt(types.Reliability.open_loop) };
    h.finish();
    g = (try h.step(0)).?;
    try testing.expectEqual(types.EventState.fault, g.to);
    try testing.expectEqual(types.Reliability.monitored_object_fault, g.vals.?.change_of_reliability.reliability);
    try testing.expect(g.vals.?.change_of_reliability.status_flags.fault and g.vals.?.change_of_reliability.status_flags.in_alarm);
    // The enrollment's own properties are listed with the fault.
    try testing.expect(g.vals.?.change_of_reliability.property_values.len > 0);
    h.monProp(.reliability).value = .{ .enumerated = 0 };
    g = (try h.step(1)).?;
    try testing.expectEqual(types.EventState.normal, g.to);
    try testing.expectEqual(@as(?types.EventState, .fault), g.from);
    try testing.expectEqual(events.EventType.change_of_reliability, g.etype);
    try testing.expectEqual(types.Reliability.no_fault_detected, g.vals.?.change_of_reliability.reliability);
    // The value is still out of range: the algorithm takes over.
    g = (try h.step(2)).?;
    try testing.expectEqual(types.EventState.high_limit, g.to);
    try testing.expectEqual(events.EventType.out_of_range, g.etype);

    // A property of another device cannot be read here.
    var r: EvFx = .{};
    r.start(ee1, av1);
    monAnalog(&r, .{ .real = 50 });
    try r.setEnrollment(.{ .out_of_range = .{ .time_delay = 0, .low_limit = 10, .high_limit = 90, .deadband = 0 } }, .{ .object = av1, .property = .present_value, .device = .{ .type = .device, .instance = 4000 } });
    r.finish();
    g = (try r.step(0)).?;
    try testing.expectEqual(types.Reliability.communication_failure, g.vals.?.change_of_reliability.reliability);
}

test "intrinsic reporting on binary and multi-state objects, and a fault of the object itself" {
    const bi1: ObjectId = .{ .type = .binary_input, .instance = 1 };
    var f: EvFx = .{};
    f.start(bi1, null);
    f.addIni(.{ .id = .present_value, .value = .{ .enumerated = 0 } });
    f.addIni(.{ .id = .alarm_value, .value = .{ .enumerated = 1 } });
    f.addIni(.{ .id = .time_delay, .value = .{ .unsigned = 1 } });
    f.addIni(.{ .id = .reliability, .value = .{ .enumerated = 0 } });
    f.addIni(.{ .id = .status_flags, .value = .{ .bit_string = .{ .unused_bits = 4, .bytes = &.{0x00} } } });
    f.finish();
    try testing.expectEqual(@as(?Got, null), try f.step(0));
    f.iniProp(.present_value).value = .{ .enumerated = 1 };
    try testing.expectEqual(@as(?Got, null), try f.step(0));
    var g = (try f.step(1_000)).?;
    try testing.expectEqual(events.EventType.change_of_state, g.etype);
    try testing.expectEqual(types.EventState.offnormal, g.to);
    try testing.expectEqual(@as(u32, 1), g.vals.?.change_of_state.new_state.value);
    try testing.expect(g.vals.?.change_of_state.status_flags.in_alarm);
    // A fault of the object itself takes precedence, and clears again.
    f.iniProp(.reliability).value = .{ .enumerated = @backingInt(types.Reliability.no_sensor) };
    _ = try f.step(2_000);
    g = (try f.step(3_000)).?;
    try testing.expectEqual(types.EventState.fault, g.to);
    try testing.expectEqual(types.Reliability.no_sensor, g.vals.?.change_of_reliability.reliability);
    f.iniProp(.reliability).value = .{ .enumerated = 0 };
    _ = try f.step(4_000);
    try testing.expectEqual(types.EventState.normal, (try f.step(5_000)).?.to);
    // Fault is a to-fault transition: Acked_Transitions, event time stamps.
    try testing.expectEqual(@as(u32, 0), f.iniProp(.event_state).value.enumerated);

    const msv1: ObjectId = .{ .type = .multi_state_value, .instance = 1 };
    var m: EvFx = .{};
    m.start(msv1, null);
    m.addIni(.{ .id = .present_value, .value = .{ .unsigned = 1 } });
    m.addIni(.{ .id = .alarm_values, .value = .{ .raw = &hex("2102" ++ "2103") } });
    m.addIni(.{ .id = .fault_values, .value = .{ .raw = &hex("2105") } });
    m.finish();
    try testing.expectEqual(@as(?Got, null), try m.step(0));
    m.iniProp(.present_value).value = .{ .unsigned = 3 };
    g = (try m.step(1)).?;
    try testing.expectEqual(types.EventState.offnormal, g.to);
    try testing.expectEqual(events.PropertyState{ .choice = 11, .value = 3 }, g.vals.?.change_of_state.new_state);
    // A fault value is a multi-state fault.
    m.iniProp(.present_value).value = .{ .unsigned = 5 };
    g = (try m.step(2)).?;
    try testing.expectEqual(types.EventState.fault, g.to);
    try testing.expectEqual(types.Reliability.multi_state_fault, g.vals.?.change_of_reliability.reliability);
    m.iniProp(.present_value).value = .{ .unsigned = 1 };
    try testing.expectEqual(types.EventState.normal, (try m.step(3)).?.to);

    const bo1: ObjectId = .{ .type = .binary_output, .instance = 1 };
    var o: EvFx = .{};
    o.start(bo1, null);
    o.addIni(.{ .id = .present_value, .value = .{ .enumerated = 1 } });
    o.addIni(.{ .id = .feedback_value, .value = .{ .enumerated = 1 } });
    o.finish();
    try testing.expectEqual(@as(?Got, null), try o.step(0));
    o.iniProp(.feedback_value).value = .{ .enumerated = 0 };
    g = (try o.step(1)).?;
    try testing.expectEqual(events.EventType.command_failure, g.etype);
    try testing.expectEqual(types.EventState.offnormal, g.to);
    // The acknowledgement notification repeats the event type.
    o.iniProp(.feedback_value).value = .{ .enumerated = 1 };
    g = (try o.step(2)).?;
    try testing.expectEqual(types.EventState.normal, g.to);
}

test "LifeSafetyOperation: acknowledged and reported; the object must be a life safety object of the device" {
    var rig: Rig = .{};
    rig.wire();
    const lsp: ObjectId = .{ .type = .life_safety_point, .instance = 3 };
    var pp = [_]Property{.{ .id = .object_identifier, .value = .{ .object_id = lsp } }};
    var ap = [_]Property{.{ .id = .object_identifier, .value = .{ .object_id = av1 } }};
    var objs = [_]Object{ .{ .id = lsp, .properties = &pp }, .{ .id = av1, .properties = &ap } };
    var dev = DefaultDevice.init(rig.device_ep.transport(), .{ .instance = 599 }, &objs);
    var c = client.DefaultClient.init(rig.client_ep.transport(), .{});
    const dev_addr = rig.device_ep.address;

    _ = try c.lifeSafetyOperation(dev_addr, .{ .process_id = 7, .source = "op", .request = .silence, .object = lsp }, 0);
    var ev = try dev.poll(0);
    try testing.expectEqual(events.LifeSafetyOperation.silence, ev.life_safety_operation.request);
    try testing.expectEqual(@as(u32, 7), ev.life_safety_operation.process_id);
    try testing.expectEqual(@as(?ObjectId, lsp), ev.life_safety_operation.object);
    const cev = try c.poll(1);
    try testing.expectEqual(types.ConfirmedService.life_safety_operation, cev.simple_ack.svc);

    // No object: the whole device.
    _ = try c.lifeSafetyOperation(dev_addr, .{ .process_id = 8, .source = "op", .request = .reset_alarm }, 2);
    ev = try dev.poll(2);
    try testing.expectEqual(@as(?ObjectId, null), ev.life_safety_operation.object);
    _ = try c.poll(3);

    // An object that is not there, and one that is not a life safety object.
    _ = try c.lifeSafetyOperation(dev_addr, .{ .process_id = 7, .source = "op", .request = .silence, .object = .{ .type = .life_safety_zone, .instance = 9 } }, 4);
    _ = try dev.poll(4);
    const e1 = try c.poll(5);
    try testing.expectEqual(types.ErrorCode.unknown_object, e1.err.code);
    _ = try c.lifeSafetyOperation(dev_addr, .{ .process_id = 7, .source = "op", .request = .silence, .object = av1 }, 6);
    _ = try dev.poll(6);
    const e2 = try c.poll(7);
    try testing.expectEqual(types.ErrorCode.unsupported_object_type, e2.err.code);
}

test "an unsupported confirmed service is Rejected" {
    var rig: Rig = .{};
    rig.wire();
    var db = Db.init();
    var dev = DefaultDevice.init(rig.device_ep.transport(), .{ .instance = 599 }, db.wire());
    var c = client.DefaultClient.init(rig.client_ep.transport(), .{});

    _ = try c.readRange(
        rig.device_ep.address,
        .{ .type = .trend_log, .instance = 1 },
        .log_buffer,
        null,
        0,
    );
    _ = try dev.poll(0);
    const ev = try c.poll(1);
    try testing.expectEqual(types.RejectReason.unrecognized_service, ev.reject.reason);
}

test "garbage does not kill the device's poll loop" {
    var rig: Rig = .{};
    rig.wire();
    var db = Db.init();
    var dev = DefaultDevice.init(rig.device_ep.transport(), .{ .instance = 599 }, db.wire());

    const junk = [_][]const u8{
        &.{0x00},
        &.{ 0x81, 0x0A, 0x00, 0x99, 0x01 },
        &.{ 0x81, 0x0A, 0x00, 0x06, 0x01, 0x80 }, // network message, no type
        &.{ 0x81, 0x0A, 0x00, 0x07, 0x01, 0x00, 0x00 }, // truncated confirmed request
        &.{ 0x81, 0x0A, 0x00, 0x08, 0x01, 0x00, 0x00, 0x05 },
    };
    for (junk) |j| rig.device_ep.inject(rig.client_ep.address, j);
    for (junk) |_| _ = try dev.poll(0);
    try testing.expectEqual(device_event_none, try dev.poll(0));

    // A ReadProperty whose body is nonsense gets a Reject, not silence.
    var a_buf: [32]u8 = undefined;
    const a = try apdu.encode(.{ .confirmed_request = .{
        .invoke_id = 8,
        .service = .read_property,
        .data = &.{ 0xFF, 0xFF },
    } }, &a_buf);
    var n_buf: [64]u8 = undefined;
    const n = try npdu.encode(.{}, a, &n_buf);
    var d_buf: [96]u8 = undefined;
    rig.device_ep.inject(
        rig.client_ep.address,
        try bvll.wrap(.original_unicast_npdu, n, &d_buf),
    );
    const ev = try dev.poll(0);
    try testing.expectEqual(types.ErrorCode.reject_invalid_tag, ev.refused.code);
}

test "a full subscription table is refused with a resources error" {
    var rig: Rig = .{};
    rig.wire();
    var db = Db.init();
    var dev = Device(1).init(rig.device_ep.transport(), .{ .instance = 599 }, db.wire());
    var c = client.DefaultClient.init(rig.client_ep.transport(), .{});

    _ = try c.subscribeCov(rig.device_ep.address, 1, .{ .type = .analog_input, .instance = 5 }, false, 60, 0);
    try settle(&c, &dev, 0);
    _ = try c.subscribeCov(rig.device_ep.address, 2, .{ .type = .analog_value, .instance = 1 }, false, 60, 10);
    _ = try dev.poll(10);
    const ev = try c.poll(11);
    try testing.expectEqual(types.ErrorClass.resources, ev.err.class);
    try testing.expectEqual(types.ErrorCode.no_space_to_add_list_element, ev.err.code);

    // Renewing the *existing* subscription reuses its slot rather than
    // needing a free one.
    _ = try c.subscribeCov(rig.device_ep.address, 1, .{ .type = .analog_input, .instance = 5 }, false, 120, 20);
    _ = try dev.poll(20);
    const ev2 = try c.poll(21);
    try testing.expectEqual(types.ConfirmedService.subscribe_cov, ev2.simple_ack.svc);
    try testing.expectEqual(@as(usize, 1), dev.subscriptionCount());
}

/// The corpus-entry format `Smith.slice` reads: a little-endian u32 length,
/// then the frame. Was a local copy in every file that needed it — 33 across 12
/// modules — each with its own note about the same trap (the array has to be
/// container-level or the returned slice dangles with the RIGHT length and
/// garbage behind it). It lives in `testkit.fuzz` now, with tests that drive the
/// real `std.testing.Smith` over what it produces.
const fuzzSeed = @import("testkit").fuzz.seedHex;
const fz = @import("fuzz_test.zig");

/// Whole BACnet/IP datagrams as they arrive on the wire — BVLC header, NPDU,
/// APDU — because that is what `inject` takes. Addressed at instance 599, which
/// is the device the rig below builds.
const device_seeds = [_][]const u8{
    fuzzSeed("810b000c0100100809011964"), // Who-Is, both limits
    fuzzSeed("810b000801001008"), // Who-Is, unrestricted
    fuzzSeed("810b001501001000c4020002572205c491032203e7"), // I-Am from a peer
    fuzzSeed("810a001101040005010c0c000000051955"), // confirmed ReadProperty, reply expected
    fuzzSeed("810a00090104000501"), // the same, truncated inside the APDU
    fuzzSeed("810a0009010020010f"), // a simple ACK nobody asked for
    fuzzSeed("81040012c0000205bac00100100809011964"), // Forwarded-NPDU
    fuzzSeed("81050006003c"), // Register-Foreign-Device at a device that is no BBMD
    fuzzSeed("810b000c0100100809011964ff"), // one octet past the declared length
    fuzzSeed("81ff0004"), // unknown BVLC function
    fuzzSeed("820b0004"), // not BACnet/IP at all
    fuzzSeed("810b0000"), // declared length zero
    fuzzSeed("810a001301040c050100040f0c004000011955"), // first segment of a segmented WriteProperty
    fuzzSeed("810a001301040c050101040f3e4441f000003f"), // its second segment
    fuzzSeed("810a000d010408050102040f3a"), // a last segment (MOR clear)
    fuzzSeed("810a001f01040005010009071c0000000529033e19053f4b006f705e19065f"), // AcknowledgeAlarm
    fuzzSeed("810a000f01040005011d0c00000005"), // GetEventInformation after an object
    fuzzSeed("810a000a010400050103"), // GetAlarmSummary
};

test "fuzz: the device never crashes on an arbitrary datagram" {
    try std.testing.fuzz({}, fuzzDeviceSmith, .{ .corpus = &device_seeds });
}

const fuzzDeviceMark = fz.Marker(enum { ran, nonempty, several });

fn fuzzDeviceSmith(_: void, smith: *std.testing.Smith) !void {
    try fuzzDevice(std.testing.Smith, smith, std.testing.allocator);
}

fn fuzzDevice(comptime S: type, src: *S, gpa: std.mem.Allocator) anyerror!void {
    _ = gpa;
    var rig: Rig = .{};
    rig.wire();
    var db = Db.init();
    // A small reassembly buffer, so a run of segments can fill it.
    var reasm: [96]u8 = undefined;
    var dev = DefaultDevice.init(rig.device_ep.transport(), .{ .instance = 599, .reassembly = &reasm, .segment_timeout_ms = 50 }, db.wire());

    var buf: [256]u8 = undefined;
    // ⚠ One `smith.slice` call, never `bytes` followed by a ranged length.
    // `Smith.bytes` consumes the whole remaining seed, and a ranged draw then
    // finds fewer than eight bytes left and returns the range MINIMUM — so the
    // length was 0 for every seed and the device was injected with a zero-byte
    // datagram, once. Measured over the corpus above: **0 of 12
    // non-empty and 0 that got past the BVLC header before, 12 of 12 non-empty
    // and 8 past it after.**
    const len: usize = fz.drawInput(S, src, &buf, &device_seeds);
    fuzzDeviceMark.mark(.ran);
    if (len != 0) fuzzDeviceMark.mark(.nonempty);
    rig.device_ep.inject(rig.client_ep.address, buf[0..len]);
    _ = dev.poll(0) catch {};
    // Up to three more datagrams: a segmented request is a conversation, and
    // the reassembly state must survive whatever follows its first segment.
    // (Drawn after the first slice, so corpus replay is unchanged.)
    const more = src.valueRangeAtMost(u8, 0, 3);
    if (more != 0) fuzzDeviceMark.mark(.several);
    for (0..more) |i| {
        const n = fz.drawInput(S, src, &buf, &device_seeds);
        rig.device_ep.inject(rig.client_ep.address, buf[0..n]);
        _ = dev.poll(@as(u64, i) * 40) catch {};
    }
}

test "fuzz driver: BACNET_FUZZ (fuzzDevice)" {
    try fz.fuzz_driver.run(fuzzDevice, .{ .prefix = "BACNET_FUZZ", .name = "bacnet-device-device" });
}

test "fuzz harness: fuzzDevice, 400 seeds, reaches every outcome" {
    try fuzzDeviceMark.reach(fuzzDevice, "bacnet-device-device", 400);
}

// ── boundary tests from the whole-module mutation run (second half) ───────────
//
// Expected values are worked out by hand from clause 13.3 (the event
// algorithms) and clause 15.9 (value types), not read back from the code.

test "OUT_OF_RANGE: each limit, its deadband and its enable bit decide the state" {
    const S = types.EventState;
    // hi 100, lo 0, deadband 5, both limits enabled.
    const w = struct {
        fn f(st: S, pv: f32, hi_en: bool, lo_en: bool) ?S {
            return rangeWant(st, pv, 100, 0, 5, hi_en, lo_en);
        }
    }.f;
    // normal: strictly above the high limit, strictly below the low one, and only if enabled.
    try testing.expectEqual(@as(?S, null), w(.normal, 100, true, true));
    try testing.expectEqual(@as(?S, .high_limit), w(.normal, 100.5, true, true));
    try testing.expectEqual(@as(?S, null), w(.normal, 200, false, true));
    try testing.expectEqual(@as(?S, null), w(.normal, 0, true, true));
    try testing.expectEqual(@as(?S, .low_limit), w(.normal, -1, true, true));
    try testing.expectEqual(@as(?S, null), w(.normal, -1, true, false));
    // high_limit: back to normal below hi - db (not at it), directly to low when below lo.
    try testing.expectEqual(@as(?S, null), w(.high_limit, 95, true, true));
    try testing.expectEqual(@as(?S, .normal), w(.high_limit, 94.5, true, true));
    try testing.expectEqual(@as(?S, .normal), w(.high_limit, 200, false, true)); // high limit disabled
    try testing.expectEqual(@as(?S, .normal), w(.high_limit, 0, true, true)); // 0 is not below lo
    try testing.expectEqual(@as(?S, .low_limit), w(.high_limit, -1, true, true));
    try testing.expectEqual(@as(?S, .normal), w(.high_limit, -1, true, false)); // low limit disabled
    // low_limit: back to normal above lo + db (not at it), directly to high above hi.
    try testing.expectEqual(@as(?S, null), w(.low_limit, 5, true, true));
    try testing.expectEqual(@as(?S, null), w(.low_limit, 3, true, true));
    try testing.expectEqual(@as(?S, null), w(.low_limit, -3, true, true));
    try testing.expectEqual(@as(?S, .normal), w(.low_limit, 5.5, true, true));
    try testing.expectEqual(@as(?S, .normal), w(.low_limit, -50, true, false)); // low limit disabled
    try testing.expectEqual(@as(?S, .normal), w(.low_limit, 100, true, true)); // 100 is not above hi
    try testing.expectEqual(@as(?S, .high_limit), w(.low_limit, 101, true, true));
    try testing.expectEqual(@as(?S, .normal), w(.low_limit, 101, false, true)); // high limit disabled
    // Other states ask for nothing.
    try testing.expectEqual(@as(?S, null), w(.offnormal, 1000, true, true));
}

test "UNSIGNED_RANGE: no deadband, back to normal as soon as inside both limits" {
    const S = types.EventState;
    const w = struct {
        fn f(st: S, pv: u64, hi: u64, lo: u64, hi_en: bool, lo_en: bool) ?S {
            return unsignedRangeWant(st, pv, hi, lo, hi_en, lo_en);
        }
    }.f;
    try testing.expectEqual(@as(?S, null), w(.normal, 100, 100, 10, true, true));
    try testing.expectEqual(@as(?S, .high_limit), w(.normal, 101, 100, 10, true, true));
    try testing.expectEqual(@as(?S, null), w(.normal, 200, 100, 10, false, true));
    try testing.expectEqual(@as(?S, null), w(.normal, 10, 100, 10, true, true));
    try testing.expectEqual(@as(?S, .low_limit), w(.normal, 9, 100, 10, true, true));
    try testing.expectEqual(@as(?S, null), w(.normal, 0, 100, 10, true, false));
    // Both conditions at once (a limit pair that crosses): the high limit is judged first.
    try testing.expectEqual(@as(?S, .high_limit), w(.normal, 15, 10, 20, true, true));
    // high_limit: below the low limit goes straight to low_limit, inside both is normal, above stays.
    try testing.expectEqual(@as(?S, .low_limit), w(.high_limit, 9, 100, 10, true, true));
    try testing.expectEqual(@as(?S, .normal), w(.high_limit, 50, 100, 10, true, true));
    try testing.expectEqual(@as(?S, null), w(.high_limit, 101, 100, 10, true, true));
    // low_limit: above the high limit goes straight to high_limit; inside is normal; below stays.
    try testing.expectEqual(@as(?S, .high_limit), w(.low_limit, 200, 100, 10, true, true));
    try testing.expectEqual(@as(?S, .normal), w(.low_limit, 50, 100, 10, true, true));
    try testing.expectEqual(@as(?S, null), w(.low_limit, 9, 100, 10, true, true));
}

test "CHANGE_OF_STATE helpers: normal and offnormal follow the hit, a Boolean, an Unsigned and an Enumerated match their own choice" {
    const S = types.EventState;
    try testing.expectEqual(@as(?S, .offnormal), stateWant(.normal, true));
    try testing.expectEqual(@as(?S, null), stateWant(.normal, false));
    try testing.expectEqual(@as(?S, null), stateWant(.offnormal, true));
    try testing.expectEqual(@as(?S, .normal), stateWant(.offnormal, false));
    try testing.expectEqual(@as(?S, null), stateWant(.high_limit, true));
    try testing.expectEqual(@as(?S, null), stateWant(.high_limit, false));

    const PS = events.PropertyState;
    // Boolean value true is choice 0 with value 1.
    try testing.expect(stateMatches(.{ .boolean = true }, .{ .choice = PS.boolean_value, .value = 1 }));
    try testing.expect(!stateMatches(.{ .boolean = true }, .{ .choice = PS.binary_value, .value = 1 }));
    try testing.expect(!stateMatches(.{ .boolean = true }, .{ .choice = PS.boolean_value, .value = 0 }));
    // Unsigned is choice 11 (unsigned-value).
    try testing.expect(stateMatches(.{ .unsigned = 7 }, .{ .choice = PS.unsigned_value, .value = 7 }));
    try testing.expect(!stateMatches(.{ .unsigned = 7 }, .{ .choice = PS.binary_value, .value = 7 }));
    try testing.expect(!stateMatches(.{ .unsigned = 7 }, .{ .choice = PS.unsigned_value, .value = 8 }));
    // An Enumerated matches any choice but the Boolean and the Unsigned ones.
    try testing.expect(stateMatches(.{ .enumerated = 3 }, .{ .choice = PS.binary_value, .value = 3 }));
    try testing.expect(!stateMatches(.{ .enumerated = 3 }, .{ .choice = PS.binary_value, .value = 4 }));
    try testing.expect(!stateMatches(.{ .enumerated = 3 }, .{ .choice = PS.boolean_value, .value = 3 }));
    try testing.expect(!stateMatches(.{ .enumerated = 3 }, .{ .choice = PS.unsigned_value, .value = 3 }));
    try testing.expect(!stateMatches(.{ .real = 3 }, .{ .choice = PS.binary_value, .value = 3 }));
}

test "value comparison and parsing: same kind and same value, 32-bit limits, no trailing octets" {
    try testing.expect(valueEql(.{ .boolean = true }, .{ .boolean = true }));
    try testing.expect(!valueEql(.{ .boolean = true }, .{ .boolean = false }));
    try testing.expect(!valueEql(.{ .boolean = true }, .{ .unsigned = 1 }));
    try testing.expect(valueEql(.{ .unsigned = 5 }, .{ .unsigned = 5 }));
    try testing.expect(!valueEql(.{ .unsigned = 5 }, .{ .unsigned = 6 }));
    try testing.expect(!valueEql(.{ .unsigned = 5 }, .{ .enumerated = 5 }));
    try testing.expect(valueEql(.{ .real = 1.5 }, .{ .real = 1.5 }));
    try testing.expect(!valueEql(.{ .real = 1.5 }, .{ .real = 2.5 }));
    try testing.expect(!valueEql(.{ .real = 1.5 }, .{ .double = 1.5 }));
    try testing.expect(valueEql(.{ .enumerated = 2 }, .{ .enumerated = 2 }));
    try testing.expect(!valueEql(.{ .enumerated = 2 }, .{ .enumerated = 3 }));

    var buf: [16]u8 = undefined;
    var w = tag.Writer.init(&buf);
    try w.appUnsigned(0xFFFF_FFFF);
    try testing.expectEqual(@as(u32, 0xFFFF_FFFF), Value.parse(w.written()).?.unsigned);
    w = tag.Writer.init(&buf);
    try w.appUnsigned(0x1_0000_0000);
    try testing.expect(Value.parse(w.written()) == null);
    w = tag.Writer.init(&buf);
    try w.appSigned(std.math.minInt(i32));
    try testing.expectEqual(@as(i32, std.math.minInt(i32)), Value.parse(w.written()).?.signed);
    w = tag.Writer.init(&buf);
    try w.appSigned(std.math.maxInt(i32));
    try testing.expectEqual(@as(i32, std.math.maxInt(i32)), Value.parse(w.written()).?.signed);
    w = tag.Writer.init(&buf);
    try w.appSigned(@as(i64, std.math.maxInt(i32)) + 1);
    try testing.expect(Value.parse(w.written()) == null);
    w = tag.Writer.init(&buf);
    try w.appSigned(@as(i64, std.math.minInt(i32)) - 1);
    try testing.expect(Value.parse(w.written()) == null);
    // Two values in a row are not one value.
    w = tag.Writer.init(&buf);
    try w.appUnsigned(1);
    try w.appUnsigned(2);
    try testing.expect(Value.parse(w.written()) == null);
}

test "inUnsignedList and maskedEql: wrong kinds never match, different lengths never match" {
    var buf: [16]u8 = undefined;
    var w = tag.Writer.init(&buf);
    try w.appUnsigned(3);
    try w.appUnsigned(9);
    const list: Value = .{ .raw = w.written() };
    try testing.expect(inUnsignedList(list, .{ .unsigned = 9 }));
    try testing.expect(!inUnsignedList(list, .{ .unsigned = 4 }));
    try testing.expect(!inUnsignedList(list, .{ .enumerated = 9 }));
    try testing.expect(!inUnsignedList(.{ .unsigned = 9 }, .{ .unsigned = 9 }));

    const mask: tag.BitString = .{ .unused_bits = 0, .bytes = &.{0x00} };
    const one: tag.BitString = .{ .unused_bits = 0, .bytes = &.{0xFF} };
    const two: tag.BitString = .{ .unused_bits = 0, .bytes = &.{ 0xFF, 0xFF } };
    try testing.expect(!maskedEql(one, two, mask));
    try testing.expect(maskedEql(one, one, mask));
    // Under a mask only the masked bits count.
    const m1: tag.BitString = .{ .unused_bits = 0, .bytes = &.{0x80} };
    try testing.expect(maskedEql(.{ .unused_bits = 0, .bytes = &.{0x80} }, .{ .unused_bits = 0, .bytes = &.{0xBF} }, m1));
    try testing.expect(!maskedEql(.{ .unused_bits = 0, .bytes = &.{0x80} }, .{ .unused_bits = 0, .bytes = &.{0x00} }, m1));
}

test "analog OUT_OF_RANGE plan: deadband defaults to 0, limit_enable bit 0 is the low limit and bit 1 the high one" {
    var props = [_]Property{
        .{ .id = .present_value, .value = .{ .real = 99.5 } },
        .{ .id = .high_limit, .value = .{ .real = 100 } },
        .{ .id = .low_limit, .value = .{ .real = 0 } },
        .{ .id = .limit_enable, .value = .{ .bit_string = .{ .unused_bits = 6, .bytes = &.{0xC0} } } },
    };
    var obj: Object = .{ .id = .{ .type = .analog_input, .instance = 1 }, .properties = &props };
    // No deadband property: 99.5 is below 100 - 0, so a high-limit alarm clears.
    try testing.expectEqual(@as(?types.EventState, .normal), planAnalog(&obj, .high_limit).?.want);
    // Only the low limit enabled (bit 0): a high value is not an alarm.
    props[3].value = .{ .bit_string = .{ .unused_bits = 6, .bytes = &.{0x80} } };
    props[0].value = .{ .real = 150 };
    try testing.expectEqual(@as(?types.EventState, null), planAnalog(&obj, .normal).?.want);
    props[0].value = .{ .real = -5 };
    try testing.expectEqual(@as(?types.EventState, .low_limit), planAnalog(&obj, .normal).?.want);
    // Only the high limit enabled (bit 1): a low value is not an alarm.
    props[3].value = .{ .bit_string = .{ .unused_bits = 6, .bytes = &.{0x40} } };
    try testing.expectEqual(@as(?types.EventState, null), planAnalog(&obj, .normal).?.want);
    props[0].value = .{ .real = 150 };
    try testing.expectEqual(@as(?types.EventState, .high_limit), planAnalog(&obj, .normal).?.want);
}

test "binary and multi-state plans need the value kinds the standard gives them" {
    var bprops = [_]Property{
        .{ .id = .present_value, .value = .{ .unsigned = 1 } },
        .{ .id = .alarm_value, .value = .{ .enumerated = 1 } },
    };
    var bo: Object = .{ .id = .{ .type = .binary_input, .instance = 1 }, .properties = &bprops };
    try testing.expect(planBinary(&bo, .normal) == null);
    bprops[0].value = .{ .enumerated = 1 };
    try testing.expectEqual(@as(?types.EventState, .offnormal), planBinary(&bo, .normal).?.want);
    bprops[1].value = .{ .unsigned = 1 };
    try testing.expect(planBinary(&bo, .normal) == null);

    var list: [4]u8 = undefined;
    var w = tag.Writer.init(&list);
    try w.appUnsigned(2);
    var mprops = [_]Property{
        .{ .id = .present_value, .value = .{ .enumerated = 2 } },
        .{ .id = .alarm_values, .value = .{ .raw = w.written() } },
    };
    var mo: Object = .{ .id = .{ .type = .multi_state_input, .instance = 1 }, .properties = &mprops };
    try testing.expect(planMultiState(&mo, .normal) == null);
    mprops[0].value = .{ .unsigned = 2 };
    try testing.expectEqual(@as(?types.EventState, .offnormal), planMultiState(&mo, .normal).?.want);
}

test "EventData.sync publishes the acknowledged transitions as a three-bit BitString" {
    var ed: EventData = .{};
    var props = [_]Property{
        .{ .id = .event_state, .value = .null },
        .{ .id = .acked_transitions, .value = .null },
        .{ .id = .event_time_stamps, .value = .null },
    };
    ed.acked = .{ .bits = 0b101 };
    ed.sync(&props);
    // bit 0 is the most significant of the octet: 1 0 1 -> 1010 0000, five unused bits.
    try testing.expectEqual(@as(u3, 5), props[1].value.bit_string.unused_bits);
    try testing.expectEqual(@as(u8, 0xA0), props[1].value.bit_string.bytes[0]);
    try testing.expectEqual(@as(u32, 0), props[0].value.enumerated);
}

// ── tests: survivors of the second half of the whole-module mutation run ───
//
// Segmentation, the communication-control timer, COV bookkeeping. Requests
// are injected as raw APDUs so that each test controls the peer, the invoke
// id and every segment number; the expected values are the clause 5.4 / 13.14
// / 16.1 rules written out by hand.

fn mbPut(rig: *Rig, from: BipAddress, a: apdu.Apdu) !void {
    var a_buf: [transport.max_datagram]u8 = undefined;
    const ab = try apdu.encode(a, &a_buf);
    var n_buf: [transport.max_datagram]u8 = undefined;
    const nb = try npdu.encode(.{ .expecting_reply = true }, ab, &n_buf);
    var d_buf: [transport.max_datagram]u8 = undefined;
    const d = try bvll.wrap(.original_unicast_npdu, nb, &d_buf);
    rig.device_ep.inject(from, d);
}

/// The next datagram the client endpoint received, as an APDU borrowed from `buf`.
fn mbGet(rig: *Rig, buf: *[transport.max_datagram]u8) !?apdu.Apdu {
    const d = (try rig.client_ep.transport().recv(buf)) orelse return null;
    return try apdu.decode((try npdu.decode((try bvll.decode(d.bytes)).npdu().?)).payload.apdu);
}

fn mbDrain(rig: *Rig) void {
    var b: [transport.max_datagram]u8 = undefined;
    while (rig.client_ep.transport().recv(&b) catch null) |_| {}
}

const MbSeg = struct { inv: u8, svc: types.ConfirmedService, seq: u8, window: u8, more: bool, len: usize };

/// Reads everything the client endpoint has: the segments of ComplexACKs go to
/// `out`, every other PDU is only counted in `others`. Returns the segment count.
fn mbSegs(rig: *Rig, out: []MbSeg, others: *usize) !usize {
    var n: usize = 0;
    others.* = 0;
    var b: [transport.max_datagram]u8 = undefined;
    while (try mbGet(rig, &b)) |a| {
        switch (a) {
            .complex_ack => |c| if (c.segment) |s| {
                out[n] = .{ .inv = c.invoke_id, .svc = c.service, .seq = s.sequence_number, .window = s.window_size, .more = s.more_follows, .len = c.data.len };
                n += 1;
            } else {
                others.* += 1;
            },
            else => others.* += 1,
        }
    }
    return n;
}

const mb_rp_name = [_]u8{ 0x0C, 0x02, 0x00, 0x02, 0x57, 0x19, 0x4D };
const mb_rp_list = [_]u8{ 0x0C, 0x02, 0x00, 0x02, 0x57, 0x19, 0x4C };

fn mbSeg(rig: *Rig, from: BipAddress, inv: u8, svc: types.ConfirmedService, seq: u8, window: u8, more: bool, data: []const u8) !void {
    try mbPut(rig, from, .{ .confirmed_request = .{
        .invoke_id = inv,
        .service = svc,
        .segment = .{ .sequence_number = seq, .window_size = window, .more_follows = more },
        .data = data,
    } });
}

fn mbExpectSegAck(rig: *Rig, negative: bool, seq: u8, window: u8, inv: u8) !void {
    var b: [transport.max_datagram]u8 = undefined;
    const a = (try mbGet(rig, &b)).?;
    try testing.expectEqual(negative, a.segment_ack.negative);
    try testing.expect(a.segment_ack.server);
    try testing.expectEqual(inv, a.segment_ack.invoke_id);
    try testing.expectEqual(seq, a.segment_ack.sequence_number);
    try testing.expectEqual(window, a.segment_ack.actual_window_size);
}

fn mbRpList(rig: *Rig, from: BipAddress, inv: u8, max: apdu.MaxApdu, segs: apdu.MaxSegments) !void {
    try mbPut(rig, from, .{ .confirmed_request = .{
        .segmented_response_accepted = true,
        .max_segments = segs,
        .max_apdu = max,
        .invoke_id = inv,
        .service = .read_property,
        .data = &mb_rp_list,
    } });
}

/// A Device object whose `object_list` is `n` arbitrary octets, stored raw.
const MbBig = struct {
    buf: [3000]u8 = @splat(0xA5),
    props: [3]Property = undefined,
    objects: [1]Object = undefined,

    fn wire(self: *MbBig, n: usize) []Object {
        self.props = .{
            .{ .id = .object_identifier, .value = .{ .object_id = .{ .type = .device, .instance = 599 } } },
            .{ .id = .object_name, .value = .{ .string = "BIG" } },
            .{ .id = .object_list, .value = .{ .raw = self.buf[0..n] } },
        };
        self.objects = .{.{ .id = .{ .type = .device, .instance = 599 }, .properties = &self.props }};
        return &self.objects;
    }
};

test "mutBP segmented request: agreed window, acknowledgement cadence, exact fit, timeout, stray requests" {
    var rig: Rig = .{};
    rig.wire();
    var db = Db.init();
    var buf: [7]u8 = undefined;
    var dev = DefaultDevice.init(rig.device_ep.transport(), .{ .instance = 599, .reassembly = &buf, .segment_window = 2, .segment_timeout_ms = 100 }, db.wire());
    const peer = rig.client_ep.address;
    const other: BipAddress = .{ .ip = .{ 192, 0, 2, 9 } };
    var rb: [transport.max_datagram]u8 = undefined;

    // Five segments of 2, 1, 1, 1 and 2 octets into a buffer of exactly 7. The sender
    // offers a window of 4, this device 2: acknowledged after the 2nd and the 4th
    // segment and after the last one, always saying 2.
    const parts = [_][]const u8{ mb_rp_name[0..2], mb_rp_name[2..3], mb_rp_name[3..4], mb_rp_name[4..5], mb_rp_name[5..7] };
    for (parts, 0..) |p, i| {
        try mbSeg(&rig, peer, 9, .read_property, @intCast(i), 4, i + 1 < parts.len, p);
        const ev = try dev.poll(@as(u64, i) * 10);
        switch (i) {
            0 => {
                try testing.expectEqual(@as(u8, 2), dev.rx_seg.window);
                try testing.expect((try mbGet(&rig, &rb)) == null);
            },
            1, 3 => try mbExpectSegAck(&rig, false, @intCast(i), 2, 9),
            2 => try testing.expect((try mbGet(&rig, &rb)) == null),
            else => {
                try mbExpectSegAck(&rig, false, 4, 2, 9);
                const ca = (try mbGet(&rig, &rb)).?;
                try testing.expectEqual(types.ConfirmedService.read_property, ca.complex_ack.service);
                try testing.expectEqual(@as(u8, 9), ca.complex_ack.invoke_id);
                try testing.expect(ev == .read);
                try testing.expect(!dev.rx_seg.active);
            },
        }
    }

    // A sender offering 1 gets 1 (acknowledged after every segment); one offering 0 gets 1 too.
    for ([_]u8{ 1, 0 }, 0..) |w, k| {
        const inv: u8 = 10 + @as(u8, @intCast(k));
        const t: u64 = 100 + @as(u64, k) * 10;
        try mbSeg(&rig, peer, inv, .read_property, 0, w, true, mb_rp_name[0..2]);
        _ = try dev.poll(t);
        try mbExpectSegAck(&rig, false, 0, 1, inv);
        try mbSeg(&rig, peer, inv, .read_property, 1, w, false, mb_rp_name[2..7]);
        _ = try dev.poll(t + 1);
        try mbExpectSegAck(&rig, false, 1, 1, inv);
        try testing.expect((try mbGet(&rig, &rb)).?.complex_ack.invoke_id == inv);
        try testing.expect(!dev.rx_seg.active);
    }

    // Silence is measured from the last segment that arrived, and expires at exactly the timeout.
    try mbSeg(&rig, peer, 12, .read_property, 0, 4, true, mb_rp_name[0..2]);
    _ = try dev.poll(1000);
    try mbSeg(&rig, peer, 12, .read_property, 1, 4, true, mb_rp_name[2..3]);
    _ = try dev.poll(1050);
    try mbExpectSegAck(&rig, false, 1, 2, 12);
    _ = try dev.poll(1149);
    try testing.expect(dev.rx_seg.active);
    _ = try dev.poll(1150);
    try testing.expect(!dev.rx_seg.active);

    // A second transfer while one is open, from the same peer or under the same invoke id from
    // another one, is a different transfer: out of resources, the first stays.
    try mbSeg(&rig, peer, 13, .read_property, 0, 4, true, mb_rp_name[0..2]);
    _ = try dev.poll(2000);
    try mbSeg(&rig, peer, 14, .read_property, 0, 4, true, mb_rp_name[0..2]);
    var ev = try dev.poll(2001);
    try testing.expectEqual(types.ErrorCode.abort_other, ev.refused.code);
    try testing.expectEqual(types.AbortReason.out_of_resources, (try mbGet(&rig, &rb)).?.abort.reason);
    try testing.expectEqual(@as(u8, 13), dev.rx_seg.invoke_id);
    try mbSeg(&rig, other, 13, .read_property, 0, 4, true, mb_rp_name[0..2]);
    ev = try dev.poll(2002);
    try testing.expectEqual(types.ErrorCode.abort_other, ev.refused.code);
    try testing.expect(dev.rx_seg.peer.eql(peer));

    // A segment of another service under the same invoke id is out of order: a negative
    // acknowledgement naming the last good segment, nothing appended.
    try mbSeg(&rig, peer, 13, .write_property, 1, 4, false, mb_rp_name[2..3]);
    _ = try dev.poll(2003);
    try mbExpectSegAck(&rig, true, 0, 2, 13);
    try testing.expectEqual(@as(usize, 2), dev.rx_seg.len);

    // An Abort ends the transfer only when invoke id and peer both match.
    try mbPut(&rig, peer, .{ .abort = .{ .invoke_id = 99, .reason = .other } });
    _ = try dev.poll(2004);
    try testing.expect(dev.rx_seg.active);
    try mbPut(&rig, other, .{ .abort = .{ .invoke_id = 13, .reason = .other } });
    _ = try dev.poll(2005);
    try testing.expect(dev.rx_seg.active);
    try mbPut(&rig, peer, .{ .abort = .{ .invoke_id = 13, .reason = .other } });
    _ = try dev.poll(2006);
    try testing.expect(!dev.rx_seg.active);
}

test "mutBP segmented reply: window, acknowledgements, a second transfer after the first" {
    var rig: Rig = .{};
    rig.wire();
    var big: MbBig = .{};
    var dev = DefaultDevice.init(rig.device_ep.transport(), .{ .instance = 599, .segmented_responses = true, .segment_window = 2, .segment_timeout_ms = 100, .segment_retries = 1 }, big.wire(2650));
    const peer = rig.client_ep.address;
    const other: BipAddress = .{ .ip = .{ 192, 0, 2, 9 } };
    var out: [8]MbSeg = undefined;
    var others: usize = 0;
    var rb: [transport.max_datagram]u8 = undefined;

    // 2650 octets of value are 2659 of data: six segments of 475 (the last 284), window 2.
    try mbRpList(&rig, peer, 5, .up_to_480, .unspecified);
    var ev = try dev.poll(0);
    try testing.expect(ev == .read);
    var n = try mbSegs(&rig, &out, &others);
    try testing.expectEqual(@as(usize, 2), n);
    for (out[0..2], 0..) |s, i| {
        try testing.expectEqual(@as(u8, 5), s.inv);
        try testing.expectEqual(@as(u8, @intCast(i)), s.seq);
        try testing.expectEqual(@as(u8, 2), s.window);
        try testing.expect(s.more);
        try testing.expectEqual(@as(usize, 475), s.len);
    }

    // The reply slot is busy: a second request that needs it is aborted.
    try mbRpList(&rig, peer, 6, .up_to_480, .unspecified);
    ev = try dev.poll(1);
    try testing.expectEqual(types.ErrorCode.abort_other, ev.refused.code);
    try testing.expectEqual(types.AbortReason.out_of_resources, (try mbGet(&rig, &rb)).?.abort.reason);

    // An acknowledgement for another invoke id, or from another peer, changes nothing.
    try mbPut(&rig, peer, .{ .segment_ack = .{ .invoke_id = 6, .sequence_number = 1, .actual_window_size = 4 } });
    _ = try dev.poll(2);
    try mbPut(&rig, other, .{ .segment_ack = .{ .invoke_id = 5, .sequence_number = 1, .actual_window_size = 4 } });
    _ = try dev.poll(3);
    try testing.expectEqual(@as(usize, 0), try mbSegs(&rig, &out, &others));
    try testing.expectEqual(@as(u16, 0), dev.seg.base);

    // Window 1 offered: only the next segment goes out.
    try mbPut(&rig, peer, .{ .segment_ack = .{ .invoke_id = 5, .sequence_number = 1, .actual_window_size = 1 } });
    _ = try dev.poll(4);
    n = try mbSegs(&rig, &out, &others);
    try testing.expectEqual(@as(usize, 1), n);
    try testing.expectEqual(@as(u8, 2), out[0].seq);
    try testing.expectEqual(@as(u8, 1), out[0].window);
    // Window 4 offered, ours is 2: two segments.
    try mbPut(&rig, peer, .{ .segment_ack = .{ .invoke_id = 5, .sequence_number = 2, .actual_window_size = 4 } });
    _ = try dev.poll(5);
    n = try mbSegs(&rig, &out, &others);
    try testing.expectEqual(@as(usize, 2), n);
    try testing.expectEqual(@as(u8, 3), out[0].seq);
    try testing.expectEqual(@as(u8, 4), out[1].seq);
    // Window 0 offered: still one segment, the last (more follows clear, 284 octets).
    try mbPut(&rig, peer, .{ .segment_ack = .{ .invoke_id = 5, .sequence_number = 4, .actual_window_size = 0 } });
    _ = try dev.poll(6);
    n = try mbSegs(&rig, &out, &others);
    try testing.expectEqual(@as(usize, 1), n);
    try testing.expectEqual(@as(u8, 5), out[0].seq);
    try testing.expect(!out[0].more);
    try testing.expectEqual(@as(usize, 284), out[0].len);
    // The acknowledgement of the last segment completes it.
    try mbPut(&rig, peer, .{ .segment_ack = .{ .invoke_id = 5, .sequence_number = 5, .actual_window_size = 2 } });
    ev = try dev.poll(7);
    try testing.expectEqual(@as(u16, 6), ev.segmented_reply_sent.segments);
    try testing.expect(!dev.seg.active);
    // ... and a late one is ignored.
    try mbPut(&rig, peer, .{ .segment_ack = .{ .invoke_id = 5, .sequence_number = 0, .actual_window_size = 2 } });
    ev = try dev.poll(8);
    try testing.expect(ev == .none);
    try testing.expectEqual(@as(usize, 0), try mbSegs(&rig, &out, &others));

    // A second transfer starts from the first segment with its own window: 1409 octets of data,
    // three segments, two of them at once.
    big.props[2].value = .{ .raw = big.buf[0..1400] };
    try mbRpList(&rig, peer, 7, .up_to_480, .unspecified);
    ev = try dev.poll(20);
    try testing.expect(ev == .read);
    n = try mbSegs(&rig, &out, &others);
    try testing.expectEqual(@as(usize, 2), n);
    try testing.expectEqual(@as(u8, 7), out[0].inv);
    try testing.expectEqual(@as(u8, 0), out[0].seq);
    // The window is resent exactly at the deadline, not before; then, retries spent, Abort.
    _ = try dev.poll(119);
    try testing.expectEqual(@as(usize, 0), try mbSegs(&rig, &out, &others));
    _ = try dev.poll(120);
    n = try mbSegs(&rig, &out, &others);
    try testing.expectEqual(@as(usize, 2), n);
    try testing.expectEqual(@as(usize, 0), others);
    _ = try dev.poll(220);
    try testing.expectEqual(@as(usize, 0), try mbSegs(&rig, &out, &others));
    try testing.expectEqual(@as(usize, 1), others);
    try testing.expect(!dev.seg.active);
}

test "mutBP segmented reply: the retries are granted per transfer and renewed by an acknowledgement" {
    var rig: Rig = .{};
    rig.wire();
    var big: MbBig = .{};
    var dev = DefaultDevice.init(rig.device_ep.transport(), .{ .instance = 599, .segmented_responses = true, .segment_window = 2, .segment_timeout_ms = 100, .segment_retries = 1 }, big.wire(1400));
    const peer = rig.client_ep.address;
    var out: [8]MbSeg = undefined;
    var others: usize = 0;

    try mbRpList(&rig, peer, 3, .up_to_480, .unspecified);
    _ = try dev.poll(0);
    try testing.expectEqual(@as(usize, 2), try mbSegs(&rig, &out, &others));
    // The one retry is spent on the first timeout.
    _ = try dev.poll(100);
    try testing.expectEqual(@as(usize, 2), try mbSegs(&rig, &out, &others));
    try testing.expectEqual(@as(usize, 0), others);
    // An acknowledgement gives it back.
    try mbPut(&rig, peer, .{ .segment_ack = .{ .invoke_id = 3, .sequence_number = 1, .actual_window_size = 4 } });
    _ = try dev.poll(150);
    try testing.expectEqual(@as(usize, 1), try mbSegs(&rig, &out, &others));
    _ = try dev.poll(250);
    try testing.expectEqual(@as(usize, 1), try mbSegs(&rig, &out, &others));
    try testing.expectEqual(@as(usize, 0), others);
    try testing.expect(dev.seg.active);
}

test "mutBP segmented reply: service, window floor and an Abort that matches invoke id and peer" {
    var rig: Rig = .{};
    rig.wire();
    var big: MbBig = .{};
    // A configured window of 0 still sends one segment at a time.
    var dev = DefaultDevice.init(rig.device_ep.transport(), .{ .instance = 599, .segmented_responses = true, .segment_window = 0 }, big.wire(1400));
    const peer = rig.client_ep.address;
    const other: BipAddress = .{ .ip = .{ 192, 0, 2, 9 } };
    var out: [8]MbSeg = undefined;
    var others: usize = 0;

    // ReadPropertyMultiple of the object list: the segments say what service they answer.
    try mbPut(&rig, peer, .{ .confirmed_request = .{
        .segmented_response_accepted = true,
        .max_apdu = .up_to_480,
        .invoke_id = 4,
        .service = .read_property_multiple,
        .data = &.{ 0x0C, 0x02, 0x00, 0x02, 0x57, 0x1E, 0x09, 0x4C, 0x1F },
    } });
    _ = try dev.poll(0);
    const n = try mbSegs(&rig, &out, &others);
    try testing.expectEqual(@as(usize, 1), n);
    try testing.expectEqual(types.ConfirmedService.read_property_multiple, out[0].svc);
    try testing.expectEqual(@as(u8, 4), out[0].inv);
    try testing.expectEqual(@as(u8, 1), out[0].window);

    try mbPut(&rig, peer, .{ .abort = .{ .invoke_id = 99, .reason = .other } });
    _ = try dev.poll(1);
    try testing.expect(dev.seg.active);
    try mbPut(&rig, other, .{ .abort = .{ .invoke_id = 4, .reason = .other } });
    _ = try dev.poll(2);
    try testing.expect(dev.seg.active);
    try mbPut(&rig, peer, .{ .abort = .{ .invoke_id = 4, .reason = .other } });
    _ = try dev.poll(3);
    try testing.expect(!dev.seg.active);
}

test "mutBP segmented reply: the size at which a reply is segmented, and how many segments a peer accepts" {
    var rig: Rig = .{};
    rig.wire();
    var big: MbBig = .{};
    var out: [8]MbSeg = undefined;
    var others: usize = 0;
    var rb: [transport.max_datagram]u8 = undefined;
    const peer = rig.client_ep.address;

    // Limit 480: the data (9 octets of framing and the value) fits whole up to 477 octets,
    // 3 of ComplexACK header included; 478 is segmented into 475 + 3.
    for ([_]usize{ 468, 469, 941 }) |value_len| {
        var dev = DefaultDevice.init(rig.device_ep.transport(), .{ .instance = 599, .segmented_responses = true }, big.wire(value_len));
        try mbRpList(&rig, peer, 1, .up_to_480, .unspecified);
        _ = try dev.poll(0);
        const n = try mbSegs(&rig, &out, &others);
        switch (value_len) {
            468 => {
                try testing.expectEqual(@as(usize, 0), n);
                try testing.expectEqual(@as(usize, 1), others);
            },
            469 => {
                try testing.expectEqual(@as(usize, 2), n);
                try testing.expectEqual(@as(usize, 475), out[0].len);
                try testing.expectEqual(@as(usize, 3), out[1].len);
                try testing.expect(!out[1].more);
            },
            else => {
                // 950 octets are exactly two segments, not three.
                try testing.expectEqual(@as(usize, 2), n);
                try testing.expectEqual(@as(usize, 475), out[1].len);
                try testing.expect(!out[1].more);
            },
        }
    }

    // A peer that accepts N segments gets a reply of exactly N, and is refused one more.
    const Case = struct { segs: apdu.MaxSegments, accepted: usize };
    const cases = [_]Case{
        .{ .segs = .two, .accepted = 2 },
        .{ .segs = .four, .accepted = 4 },
        .{ .segs = .eight, .accepted = 8 },
        .{ .segs = .sixteen, .accepted = 16 },
        .{ .segs = .thirty_two, .accepted = 32 },
        .{ .segs = .sixty_four, .accepted = 64 },
    };
    for (cases) |cs| {
        var dev = DefaultDevice.init(rig.device_ep.transport(), .{ .instance = 599, .segmented_responses = true }, big.wire(cs.accepted * 45 - 9));
        try mbRpList(&rig, peer, 2, .up_to_50, cs.segs);
        const ev = try dev.poll(0);
        try testing.expect(ev == .read);
        mbDrain(&rig);
        var dev2 = DefaultDevice.init(rig.device_ep.transport(), .{ .instance = 599, .segmented_responses = true }, big.wire(cs.accepted * 45 - 9 + 1));
        try mbRpList(&rig, peer, 3, .up_to_50, cs.segs);
        const ev2 = try dev2.poll(0);
        try testing.expectEqual(types.ErrorCode.abort_buffer_overflow, ev2.refused.code);
        try testing.expectEqual(types.AbortReason.apdu_too_long, (try mbGet(&rig, &rb)).?.abort.reason);
        mbDrain(&rig);
    }
}

test "mutBP DeviceCommunicationControl: the lapse is now plus the minutes, exact to the millisecond; Reinitialize is served while disabled" {
    var rig: Rig = .{};
    rig.wire();
    var db = Db.init();
    var dev = DefaultDevice.init(rig.device_ep.transport(), .{ .instance = 599 }, db.wire());
    var c = client.DefaultClient.init(rig.client_ep.transport(), .{});
    const to = rig.device_ep.address;

    _ = try c.deviceCommunicationControl(to, .{ .state = .disable_initiation, .duration_minutes = 2 }, 5000);
    _ = try dev.poll(5000);
    try testing.expectEqual(@as(?u64, 5000 + 120_000), dev.comm_until_ms);
    _ = try dev.poll(124_999);
    try testing.expectEqual(service.CommunicationState.disable_initiation, dev.comm);
    _ = try dev.poll(125_000);
    try testing.expectEqual(service.CommunicationState.enable, dev.comm);
    try testing.expectEqual(@as(?u64, null), dev.comm_until_ms);

    _ = try c.deviceCommunicationControl(to, .{ .state = .disable }, 130_000);
    _ = try dev.poll(130_000);
    _ = try c.reinitializeDevice(to, .{ .state = .warmstart }, 130_001);
    try testing.expectEqual(service.ReinitializedState.warmstart, (try dev.poll(130_001)).reinitialize.state);
}

test "mutBP a request in a Forwarded-NPDU is answered to the originating address, not to the BBMD" {
    var rig: Rig = .{};
    rig.wire();
    var db = Db.init();
    var dev = DefaultDevice.init(rig.device_ep.transport(), .{ .instance = 599 }, db.wire());
    const bbmd: BipAddress = .{ .ip = .{ 192, 0, 2, 9 } };
    var a_buf: [64]u8 = undefined;
    const ab = try apdu.encode(.{ .confirmed_request = .{ .invoke_id = 21, .service = .read_property, .data = &mb_rp_name } }, &a_buf);
    var n_buf: [96]u8 = undefined;
    const nb = try npdu.encode(.{ .expecting_reply = true }, ab, &n_buf);
    var d_buf: [128]u8 = undefined;
    const d = try bvll.encode(.{ .forwarded_npdu = .{ .origin = rig.client_ep.address, .npdu = nb } }, &d_buf);
    rig.device_ep.inject(bbmd, d);
    _ = try dev.poll(0);
    var rb: [transport.max_datagram]u8 = undefined;
    try testing.expectEqual(@as(u8, 21), (try mbGet(&rig, &rb)).?.complex_ack.invoke_id);
}

fn mbSub(rig: *Rig, dev: anytype, from: BipAddress, process: u32, obj: ObjectId, cancel: bool, confirmed: bool, lifetime: u32, now: u64) !void {
    var body: [32]u8 = undefined;
    var w = tag.Writer.init(&body);
    if (cancel) {
        try service.SubscribeCov.cancel(process, obj).encode(&w);
    } else {
        try (service.SubscribeCov{ .process_id = process, .object = obj, .confirmed = confirmed, .lifetime = lifetime }).encode(&w);
    }
    try mbPut(rig, from, .{ .confirmed_request = .{ .invoke_id = 1, .service = .subscribe_cov, .data = w.written() } });
    _ = try dev.poll(now);
    mbDrain(rig);
}

test "mutBP COV: a subscription is identified by process, object and subscriber, in renewal and in cancellation" {
    var rig: Rig = .{};
    rig.wire();
    var db = Db.init();
    var dev = DefaultDevice.init(rig.device_ep.transport(), .{ .instance = 599 }, db.wire());
    const ai: ObjectId = .{ .type = .analog_input, .instance = 5 };
    const av: ObjectId = .{ .type = .analog_value, .instance = 1 };
    const peer = rig.client_ep.address;
    const other: BipAddress = .{ .ip = .{ 192, 0, 2, 9 } };

    try mbSub(&rig, &dev, peer, 7, ai, false, false, 0, 0); // slot 0
    try mbSub(&rig, &dev, peer, 8, ai, false, false, 0, 0); // another process
    try mbSub(&rig, &dev, peer, 7, av, false, false, 0, 0); // another object
    try mbSub(&rig, &dev, other, 7, ai, false, false, 0, 0); // another subscriber
    try testing.expectEqual(@as(usize, 4), dev.subscriptionCount());

    // Cancelling one of them cancels exactly that one.
    try mbSub(&rig, &dev, peer, 7, ai, true, false, 0, 1);
    try testing.expect(!dev.subs[0].active);
    try testing.expect(dev.subs[1].active and dev.subs[2].active and dev.subs[3].active);

    // A cancelled subscription is not renewed: its slot is only reused as the first free one.
    try mbSub(&rig, &dev, peer, 8, ai, true, false, 0, 2);
    try testing.expect(!dev.subs[1].active);
    try mbSub(&rig, &dev, peer, 8, ai, false, false, 0, 3);
    try testing.expect(dev.subs[0].active);
    try testing.expectEqual(@as(u32, 8), dev.subs[0].process_id);
    try testing.expect(!dev.subs[1].active);
}

test "mutBP COV lifetime: a request above the limit is granted the limit" {
    var rig: Rig = .{};
    rig.wire();
    var db = Db.init();
    var dev = DefaultDevice.init(rig.device_ep.transport(), .{ .instance = 599, .max_cov_lifetime_s = 60 }, db.wire());
    const ai: ObjectId = .{ .type = .analog_input, .instance = 5 };
    try mbSub(&rig, &dev, rig.client_ep.address, 7, ai, false, false, 100, 1000);
    try testing.expectEqual(@as(?u64, 61_000), dev.subs[0].expires_ms);
    try mbSub(&rig, &dev, rig.client_ep.address, 7, ai, false, false, 30, 2000);
    try testing.expectEqual(@as(?u64, 32_000), dev.subs[0].expires_ms);
}

test "mutBP COV: an acknowledgement or an Abort clears the outstanding notification of its own subscription only" {
    var rig: Rig = .{};
    rig.wire();
    var db = Db.init();
    var dev = DefaultDevice.init(rig.device_ep.transport(), .{ .instance = 599 }, db.wire());
    const ai: ObjectId = .{ .type = .analog_input, .instance = 5 };
    const peer = rig.client_ep.address;

    try mbSub(&rig, &dev, peer, 7, ai, false, true, 0, 0);
    try mbSub(&rig, &dev, peer, 8, ai, false, true, 0, 0);
    // Each confirmed notification took the next invoke id, and remembers it.
    try testing.expectEqual(@as(?u8, 0), dev.subs[0].outstanding);
    try testing.expectEqual(@as(?u8, 1), dev.subs[1].outstanding);
    // Subscription 0 is cancelled: inactive, its record untouched.
    try mbSub(&rig, &dev, peer, 7, ai, true, false, 0, 1);
    try testing.expect(!dev.subs[0].active);

    try mbPut(&rig, peer, .{ .simple_ack = .{ .invoke_id = 77, .service = .confirmed_cov_notification } });
    _ = try dev.poll(2);
    try testing.expectEqual(@as(?u8, 0), dev.subs[0].outstanding);
    try testing.expectEqual(@as(?u8, 1), dev.subs[1].outstanding);
    try mbPut(&rig, peer, .{ .simple_ack = .{ .invoke_id = 0, .service = .confirmed_cov_notification } });
    _ = try dev.poll(3);
    try testing.expectEqual(@as(?u8, 0), dev.subs[0].outstanding);
    try testing.expectEqual(@as(?u8, 1), dev.subs[1].outstanding);

    try mbPut(&rig, peer, .{ .abort = .{ .invoke_id = 55, .reason = .other } });
    _ = try dev.poll(4);
    try testing.expectEqual(@as(?u8, 0), dev.subs[0].outstanding);
    try testing.expectEqual(@as(?u8, 1), dev.subs[1].outstanding);
    try mbPut(&rig, peer, .{ .abort = .{ .invoke_id = 0, .reason = .other } });
    _ = try dev.poll(5);
    try testing.expectEqual(@as(?u8, 0), dev.subs[0].outstanding);
    try testing.expectEqual(@as(?u8, 1), dev.subs[1].outstanding);

    try mbPut(&rig, peer, .{ .simple_ack = .{ .invoke_id = 1, .service = .confirmed_cov_notification } });
    _ = try dev.poll(6);
    try testing.expectEqual(@as(?u8, null), dev.subs[1].outstanding);
    // A renewal sends the next confirmed notification, and an Abort answers it.
    try mbSub(&rig, &dev, peer, 8, ai, false, true, 0, 7);
    try testing.expectEqual(@as(?u8, 2), dev.subs[1].outstanding);
    try mbPut(&rig, peer, .{ .abort = .{ .invoke_id = 2, .reason = .other } });
    _ = try dev.poll(8);
    try testing.expectEqual(@as(?u8, null), dev.subs[1].outstanding);
}

test "mutBP COV_Increment applies to a Real present_value only; a notification goes to the subscribers of that object" {
    var rig: Rig = .{};
    rig.wire();
    var dprops = [_]Property{
        .{ .id = .object_identifier, .value = .{ .object_id = .{ .type = .device, .instance = 599 } } },
        .{ .id = .object_name, .value = .{ .string = "D" } },
    };
    var xprops = [_]Property{
        .{ .id = .object_identifier, .value = .{ .object_id = .{ .type = .analog_value, .instance = 3 } } },
        .{ .id = .object_name, .value = .{ .string = "X" } },
        .{ .id = .present_value, .value = .{ .unsigned = 5 }, .cov_reported = true },
        .{ .id = .high_limit, .value = .{ .real = 1.0 }, .cov_reported = true },
        .{ .id = .cov_increment, .value = .{ .real = 10.0 } },
    };
    var yprops = [_]Property{
        .{ .id = .object_identifier, .value = .{ .object_id = .{ .type = .analog_value, .instance = 4 } } },
        .{ .id = .object_name, .value = .{ .string = "Y" } },
        .{ .id = .present_value, .value = .{ .real = 1.0 }, .cov_reported = true },
    };
    var objects = [_]Object{
        .{ .id = .{ .type = .device, .instance = 599 }, .properties = &dprops },
        .{ .id = .{ .type = .analog_value, .instance = 3 }, .properties = &xprops },
        .{ .id = .{ .type = .analog_value, .instance = 4 }, .properties = &yprops },
    };
    var dev = DefaultDevice.init(rig.device_ep.transport(), .{ .instance = 599 }, &objects);
    const x: ObjectId = .{ .type = .analog_value, .instance = 3 };
    try mbSub(&rig, &dev, rig.client_ep.address, 7, x, false, false, 0, 0);

    // A non-Real present_value always notifies, whatever the increment.
    try dev.update(x, .present_value, .{ .unsigned = 6 }, 1);
    try testing.expectEqual(@as(usize, 1), rig.device_ep.sent_count - 2);
    // So does any other property, the increment being about the present_value.
    try dev.update(x, .high_limit, .{ .real = 1.5 }, 2);
    try dev.update(x, .high_limit, .{ .real = 1.6 }, 3);
    try testing.expectEqual(@as(usize, 3), rig.device_ep.sent_count - 2);
    // A change of an object nobody subscribed to notifies nobody.
    try dev.update(.{ .type = .analog_value, .instance = 4 }, .present_value, .{ .real = 2.0 }, 4);
    try testing.expectEqual(@as(usize, 3), rig.device_ep.sent_count - 2);
}

test "mutBP a stray middle segment is aborted as a server, a late acknowledgement leaves the finished transfer alone" {
    var rig: Rig = .{};
    rig.wire();
    var db = Db.init();
    var buf: [16]u8 = undefined;
    var dev = DefaultDevice.init(rig.device_ep.transport(), .{ .instance = 599, .reassembly = &buf }, db.wire());
    const peer = rig.client_ep.address;
    var rb: [transport.max_datagram]u8 = undefined;

    // Segment 3 of something never started: Abort invalid-apdu-in-this-state, sent by the server.
    try mbSeg(&rig, peer, 21, .read_property, 3, 4, true, mb_rp_name[0..2]);
    const ev = try dev.poll(0);
    try testing.expect(ev == .unhandled);
    const ab = (try mbGet(&rig, &rb)).?.abort;
    try testing.expect(ab.server);
    try testing.expectEqual(@as(u8, 21), ab.invoke_id);
    try testing.expectEqual(types.AbortReason.invalid_apdu_in_this_state, ab.reason);

    // A reply of 6 segments (window 2), acknowledged to the end; a repeated acknowledgement
    // afterwards must not move the (finished) transfer.
    var big: MbBig = .{};
    var dev2 = DefaultDevice.init(rig.device_ep.transport(), .{ .instance = 599, .segmented_responses = true, .segment_window = 2, .segment_timeout_ms = 100 }, big.wire(2650));
    var out: [8]MbSeg = undefined;
    var others: usize = 0;
    try mbRpList(&rig, peer, 5, .up_to_480, .unspecified);
    _ = try dev2.poll(0);
    _ = try mbSegs(&rig, &out, &others);
    for ([_]u8{ 1, 3, 5 }, 1..) |seq, t| {
        try mbPut(&rig, peer, .{ .segment_ack = .{ .invoke_id = 5, .sequence_number = seq, .actual_window_size = 2 } });
        _ = try dev2.poll(@intCast(t));
        _ = try mbSegs(&rig, &out, &others);
    }
    try testing.expect(!dev2.seg.active);
    try testing.expectEqual(@as(u16, 6), dev2.seg.base);
    try mbPut(&rig, peer, .{ .segment_ack = .{ .invoke_id = 5, .sequence_number = 1, .actual_window_size = 2 } });
    _ = try dev2.poll(10);
    try testing.expectEqual(@as(u16, 6), dev2.seg.base);
    try testing.expectEqual(@as(usize, 0), try mbSegs(&rig, &out, &others));
}

test "mutBP WritePropertyMultiple that cannot be decoded: a Reject when nothing was written, an Error after a write" {
    var rig: Rig = .{};
    rig.wire();
    var db = Db.init();
    var dev = DefaultDevice.init(rig.device_ep.transport(), .{ .instance = 599 }, db.wire());
    const peer = rig.client_ep.address;
    var rb: [transport.max_datagram]u8 = undefined;

    const garbage = [_]u8{0xFF};
    try mbPut(&rig, peer, .{ .confirmed_request = .{ .invoke_id = 3, .service = .write_property_multiple, .data = &garbage } });
    _ = try dev.poll(0);
    const rj = (try mbGet(&rig, &rb)).?.reject;
    try testing.expectEqual(types.RejectReason.invalid_tag, rj.reason);
    try testing.expectEqual(@as(u8, 3), rj.invoke_id);

    // AV 1 present_value := 40.0 (a good write), then garbage.
    const good_then_bad = [_]u8{ 0x0C, 0x00, 0x80, 0x00, 0x01, 0x1E, 0x09, 0x55, 0x2E, 0x44, 0x42, 0x20, 0x00, 0x00, 0x2F, 0x1F, 0xFF };
    try mbPut(&rig, peer, .{ .confirmed_request = .{ .invoke_id = 4, .service = .write_property_multiple, .data = &good_then_bad } });
    _ = try dev.poll(1);
    const er = (try mbGet(&rig, &rb)).?.err;
    try testing.expectEqual(@as(u8, 4), er.invoke_id);
    try testing.expectEqual(types.ConfirmedService.write_property_multiple, er.service);
    // The first failed write names object instance 4194303 (22 bits set).
    try testing.expect(std.mem.indexOf(u8, er.extra, &[_]u8{ 0x3F, 0xFF, 0xFF }) != null);
}

test "mutBP Who-Has: the instance range is inclusive at both ends; GetAlarmSummary takes no arguments" {
    var rig: Rig = .{};
    rig.wire();
    var db = Db.init();
    var dev = DefaultDevice.init(rig.device_ep.transport(), .{ .instance = 599 }, db.wire());
    const peer = rig.client_ep.address;
    var rb: [transport.max_datagram]u8 = undefined;
    const obj = [_]u8{ 0x2C, 0x00, 0x80, 0x00, 0x01 };
    const cases = [_]struct { lo: u8, hi: u8, answer: bool }{
        .{ .lo = 0x57, .hi = 0x57, .answer = true }, // 599..599
        .{ .lo = 0x58, .hi = 0x58, .answer = false }, // 600..600
        .{ .lo = 0x56, .hi = 0x56, .answer = false }, // 598..598
        .{ .lo = 0x56, .hi = 0x58, .answer = true },
    };
    for (cases, 0..) |c, i| {
        const body = [_]u8{ 0x0A, 0x02, c.lo, 0x1A, 0x02, c.hi } ++ obj;
        try mbPut(&rig, peer, .{ .unconfirmed_request = .{ .service = .who_has, .data = &body } });
        const ev = try dev.poll(@intCast(i));
        try testing.expectEqual(c.answer, ev == .answered_who_has);
        mbDrain(&rig);
    }

    try mbPut(&rig, peer, .{ .confirmed_request = .{ .invoke_id = 8, .service = .get_alarm_summary, .data = &[_]u8{0x00} } });
    _ = try dev.poll(9);
    const rj = (try mbGet(&rig, &rb)).?.reject;
    try testing.expectEqual(types.RejectReason.too_many_arguments, rj.reason);
}

test "ReadProperty: an array index on a raw BACnetARRAY reads its size or one element" {
    var rig: Rig = .{};
    rig.wire();
    var big: BigList = .{};
    const objects = big.wire(3);
    // A structured view whose subordinate_list holds two BACnetDeviceObjectReference
    // elements: the first with its optional [0] device, the second without.
    const subs = [_]u8{
        0x0C, 0x02, 0x00, 0x02, 0x57, 0x1C, 0x00, 0x00, 0x00, 0x01, // [0] device 599, [1] AI 1
        0x1C, 0x00, 0x40, 0x00, 0x02, // [1] AO 2
    };
    const alarms = [_]u8{ 0x91, 0x02, 0x91, 0x03 }; // a BACnetLIST, not an array
    const broken = [_]u8{ 0x75, 0x05, 0x00 }; // a string cut short
    var view_props = [_]Property{
        .{ .id = .object_identifier, .value = .{ .object_id = .{ .type = .structured_view, .instance = 1 } } },
        .{ .id = .subordinate_list, .value = .{ .raw = &subs } },
        .{ .id = .alarm_values, .value = .{ .raw = &alarms } },
        .{ .id = .state_text, .value = .{ .raw = &broken } },
    };
    var all = [_]Object{ objects[0], .{ .id = .{ .type = .structured_view, .instance = 1 }, .properties = &view_props } };
    var dev = DefaultDevice.init(rig.device_ep.transport(), .{ .instance = 599 }, &all);
    var c = client.DefaultClient.init(rig.client_ep.transport(), .{});
    const to = rig.device_ep.address;
    const devid: ObjectId = .{ .type = .device, .instance = 599 };
    const view: ObjectId = .{ .type = .structured_view, .instance = 1 };

    const Read = struct {
        fn value(cc: anytype, d: anytype, dst: BipAddress, obj: ObjectId, prop: types.PropertyIdentifier, ix: ?u32, now: u64) !client.Event {
            _ = try cc.readProperty(dst, obj, prop, ix, now);
            _ = try d.poll(now);
            return cc.poll(now + 1);
        }
    };

    // object_list[0] is the element count, [2] the second object, [4] out of range.
    var ev = try Read.value(&c, &dev, to, devid, .object_list, 0, 0);
    var r = tag.Reader.init((try service.ReadPropertyAck.decode(ev.complex_ack.data)).value);
    try testing.expectEqual(@as(u64, 3), (try r.appValue()).unsigned);
    try testing.expect(r.atEnd());
    ev = try Read.value(&c, &dev, to, devid, .object_list, 2, 10);
    try testing.expectEqualSlices(u8, big.list[5..10], (try service.ReadPropertyAck.decode(ev.complex_ack.data)).value);
    ev = try Read.value(&c, &dev, to, devid, .object_list, 4, 20);
    try testing.expectEqual(types.ErrorCode.invalid_array_index, ev.err.code);

    // A SEQUENCE element runs while its context tags rise.
    ev = try Read.value(&c, &dev, to, view, .subordinate_list, 0, 30);
    r = tag.Reader.init((try service.ReadPropertyAck.decode(ev.complex_ack.data)).value);
    try testing.expectEqual(@as(u64, 2), (try r.appValue()).unsigned);
    ev = try Read.value(&c, &dev, to, view, .subordinate_list, 1, 40);
    try testing.expectEqualSlices(u8, subs[0..10], (try service.ReadPropertyAck.decode(ev.complex_ack.data)).value);
    ev = try Read.value(&c, &dev, to, view, .subordinate_list, 2, 50);
    try testing.expectEqualSlices(u8, subs[10..], (try service.ReadPropertyAck.decode(ev.complex_ack.data)).value);

    // A raw property that is no array refuses the index; without one it reads whole.
    ev = try Read.value(&c, &dev, to, view, .alarm_values, 1, 60);
    try testing.expectEqual(types.ErrorCode.property_is_not_an_array, ev.err.code);
    ev = try Read.value(&c, &dev, to, view, .alarm_values, null, 70);
    try testing.expectEqualSlices(u8, &alarms, (try service.ReadPropertyAck.decode(ev.complex_ack.data)).value);
    // A raw array the device cannot walk is its own problem, not the requester's.
    ev = try Read.value(&c, &dev, to, view, .state_text, 1, 80);
    try testing.expectEqual(types.ErrorClass.device, ev.err.class);
    try testing.expectEqual(types.ErrorCode.operational_problem, ev.err.code);
}

test "ReadPropertyMultiple: an array index reads one element, and is refused on a scalar" {
    var rig: Rig = .{};
    rig.wire();
    var big: BigList = .{};
    var dev = DefaultDevice.init(rig.device_ep.transport(), .{ .instance = 599 }, big.wire(3));
    var c = client.DefaultClient.init(rig.client_ep.transport(), .{});

    _ = try c.readPropertyMultiple(rig.device_ep.address, &.{.{
        .object = .{ .type = .device, .instance = 599 },
        .properties = &.{
            .{ .property = .object_list, .array_index = 0 },
            .{ .property = .object_list, .array_index = 3 },
            .{ .property = .object_list, .array_index = 4 },
            .{ .property = .object_name, .array_index = 1 },
            .{ .property = .object_list },
        },
    }}, 0);
    _ = try dev.poll(0);
    const ev = try c.poll(1);
    var it = service.RpmAckIterator.init(ev.complex_ack.data);
    var els = (try it.next()).?.results();

    var e = (try els.next()).?;
    try testing.expectEqual(@as(?u32, 0), e.array_index);
    var r = tag.Reader.init(e.outcome.value);
    try testing.expectEqual(@as(u64, 3), (try r.appValue()).unsigned);
    e = (try els.next()).?;
    try testing.expectEqual(@as(?u32, 3), e.array_index);
    try testing.expectEqualSlices(u8, big.list[10..15], e.outcome.value);
    e = (try els.next()).?;
    try testing.expectEqual(types.ErrorCode.invalid_array_index, e.outcome.access_error.code);
    e = (try els.next()).?;
    try testing.expectEqual(types.PropertyIdentifier.object_name, e.property);
    try testing.expectEqual(types.ErrorCode.property_is_not_an_array, e.outcome.access_error.code);
    e = (try els.next()).?;
    try testing.expectEqual(@as(?u32, null), e.array_index);
    try testing.expectEqualSlices(u8, big.list[0..big.list_len], e.outcome.value);
    try testing.expect((try els.next()) == null);
}

// ── tests: the survivors mutBP left open (enrollment planning, event evaluation) ──
//
// Expected values are clause 13.3 / 13.12 / 15.5 / 15.9 / 21 written out by hand;
// the plans are driven through the helpers directly, the evaluation through EvFx.

const mu_dev: ObjectId = .{ .type = .device, .instance = 599 };

const PlanFx = struct {
    parb: [160]u8 = undefined,
    refb: [32]u8 = undefined,
    ee: [6]Property = undefined,
    n: usize = 0,
    mon: [3]Property = undefined,
    objs: [2]Object = undefined,
    ed: EventData = .{},

    fn init(self: *PlanFx, params: events.EventParameters, ref: events.PropertyReference, pv: Value) !void {
        var pw = tag.Writer.init(&self.parb);
        try params.encode(&pw);
        var rw = tag.Writer.init(&self.refb);
        try ref.encode(&rw);
        self.ee[0] = .{ .id = .object_identifier, .value = .{ .object_id = ee1 } };
        self.ee[1] = .{ .id = .event_parameters, .value = .{ .raw = pw.written() } };
        self.ee[2] = .{ .id = .object_property_reference, .value = .{ .raw = rw.written() } };
        self.n = 3;
        self.mon = .{
            .{ .id = .object_identifier, .value = .{ .object_id = av1 } },
            .{ .id = .present_value, .value = pv },
            .{ .id = .units, .value = .{ .unsigned = 1 } },
        };
        self.objs = .{ .{ .id = ee1, .properties = &self.ee }, .{ .id = av1, .properties = &self.mon } };
    }

    fn add(self: *PlanFx, p: Property) void {
        self.ee[self.n] = p;
        self.n += 1;
    }

    fn plan(self: *PlanFx) ?Plan {
        self.objs[0].properties = self.ee[0..self.n];
        return planEnrollment(&self.objs, mu_dev, &self.objs[0], &self.ed);
    }
};

test "mutBU plan enrollment: a reference with an array index, the time_delay override, malformed inputs" {
    const oor: events.EventParameters = .{ .out_of_range = .{ .time_delay = 3, .low_limit = 10, .high_limit = 90, .deadband = 0 } };
    var f: PlanFx = .{};
    try f.init(oor, pv_ref, .{ .real = 50 });
    // Clause 21: an array index is not readable here.
    const r = resolveRef(&f.objs, mu_dev, .{ .object = av1, .property = .present_value, .array_index = 0 });
    try testing.expectEqual(types.Reliability.configuration_error, r.fault);
    try testing.expect(resolveRef(&f.objs, mu_dev, pv_ref) == .ok);

    // The delay comes from the parameters; a `time_delay` property of the enrollment replaces it.
    try testing.expectEqual(@as(u32, 3), f.plan().?.delay);
    f.add(.{ .id = .time_delay, .value = .{ .unsigned = 7 } });
    try testing.expectEqual(@as(u32, 7), f.plan().?.delay);
    f.n -= 1;

    // Either property not a raw encoding: no plan at all.
    const keep_ref = f.ee[2].value;
    f.ee[2].value = .null;
    try testing.expect(f.plan() == null);
    f.ee[2].value = keep_ref;
    const keep_par = f.ee[1].value;
    f.ee[1].value = .null;
    try testing.expect(f.plan() == null);
    f.ee[1].value = keep_par;

    // A malformed reference or malformed parameters: configuration error, unless the
    // enrollment already carries a reliability of its own, which stays.
    const junk = [_]u8{0xFF};
    f.ee[2].value = .{ .raw = &junk };
    try testing.expectEqual(types.Reliability.configuration_error, f.plan().?.reliability);
    f.add(.{ .id = .reliability, .value = .{ .enumerated = @backingInt(types.Reliability.open_loop) } });
    try testing.expectEqual(types.Reliability.open_loop, f.plan().?.reliability);
    f.n -= 1;
    f.ee[2].value = keep_ref;
    f.ee[1].value = .{ .raw = &junk };
    try testing.expectEqual(types.Reliability.configuration_error, f.plan().?.reliability);
    f.add(.{ .id = .reliability, .value = .{ .enumerated = @backingInt(types.Reliability.open_loop) } });
    try testing.expectEqual(types.Reliability.open_loop, f.plan().?.reliability);
}

test "mutBU plan enrollment: each algorithm needs its own kind of value" {
    const oor: events.EventParameters = .{ .out_of_range = .{ .time_delay = 0, .low_limit = 10, .high_limit = 90, .deadband = 0 } };
    var u: PlanFx = .{};
    try u.init(oor, pv_ref, .{ .unsigned = 5 });
    var pl = u.plan().?;
    try testing.expectEqual(types.Reliability.configuration_error, pl.reliability);
    try testing.expectEqual(@as(?types.EventState, null), pl.want);

    const fl: events.EventParameters = .{ .floating_limit = .{ .time_delay = 0, .setpoint = pv_ref, .low_diff_limit = 1, .high_diff_limit = 2, .deadband = 0 } };
    var g: PlanFx = .{};
    try g.init(fl, pv_ref, .{ .unsigned = 5 });
    try testing.expectEqual(types.Reliability.configuration_error, g.plan().?.reliability);
    // A Real value, but the setpoint is an Unsigned.
    const fl_bad: events.EventParameters = .{ .floating_limit = .{ .time_delay = 0, .setpoint = .{ .object = av1, .property = .units }, .low_diff_limit = 1, .high_diff_limit = 2, .deadband = 0 } };
    var g2: PlanFx = .{};
    try g2.init(fl_bad, pv_ref, .{ .real = 50 });
    try testing.expectEqual(types.Reliability.configuration_error, g2.plan().?.reliability);
    // An Unsigned value with a Real setpoint is still the value that is wrong.
    var g4: PlanFx = .{};
    try g4.init(fl_bad, pv_ref, .{ .unsigned = 5 });
    g4.mon[2].value = .{ .real = 40 };
    try testing.expectEqual(types.Reliability.configuration_error, g4.plan().?.reliability);
    var g3: PlanFx = .{};
    try g3.init(fl, pv_ref, .{ .real = 50 });
    try testing.expectEqual(types.Reliability.no_fault_detected, g3.plan().?.reliability);

    const ur: events.EventParameters = .{ .unsigned_range = .{ .time_delay = 0, .low_limit = 10, .high_limit = 90 } };
    var r: PlanFx = .{};
    try r.init(ur, pv_ref, .{ .real = 50 });
    try testing.expectEqual(types.Reliability.configuration_error, r.plan().?.reliability);

    // CHANGE_OF_STATE over an Enumerated value: the state's choice is the one the list names.
    var sb: [16]u8 = undefined;
    var sw = tag.Writer.init(&sb);
    try (events.PropertyState{ .choice = events.PropertyState.reliability, .value = 3 }).encode(&sw);
    const cs: events.EventParameters = .{ .change_of_state = .{ .time_delay = 0, .values = sw.written() } };
    var c: PlanFx = .{};
    try c.init(cs, pv_ref, .{ .enumerated = 3 });
    pl = c.plan().?;
    try testing.expectEqual(events.PropertyState.reliability, pl.ctx.change_of_state.choice);
    try testing.expectEqual(@as(?types.EventState, .offnormal), pl.want);
}

test "mutBU plan enrollment: CHANGE_OF_VALUE keeps its state, its width limit and its mode" {
    const inc: events.EventParameters = .{ .change_of_value = .{ .time_delay = 0, .criteria = .{ .increment = 1 } } };
    var a: PlanFx = .{};
    try a.init(inc, pv_ref, .{ .real = 100 });
    a.ed.cov_init = true;
    a.ed.cov_real = 0;
    // Only from normal does a change report: from an off-normal state it asks for nothing.
    a.ed.state = .offnormal;
    try testing.expectEqual(@as(?types.EventState, null), a.plan().?.want);
    a.ed.state = .normal;
    try testing.expectEqual(@as(?types.EventState, .normal), a.plan().?.want);

    // The saved copy of a bit string holds 16 octets; 17 are a configuration error.
    const mask16: [16]u8 = @splat(0xFF);
    const mask17: [17]u8 = @splat(0xFF);
    const val16: [16]u8 = @splat(0x55);
    const val17: [17]u8 = @splat(0x55);
    const p16: events.EventParameters = .{ .change_of_value = .{ .time_delay = 0, .criteria = .{ .bitmask = .{ .unused_bits = 0, .bytes = &mask16 } } } };
    var b16: PlanFx = .{};
    try b16.init(p16, pv_ref, .{ .bit_string = .{ .unused_bits = 0, .bytes = &val16 } });
    try testing.expectEqual(types.Reliability.no_fault_detected, b16.plan().?.reliability);
    const p17: events.EventParameters = .{ .change_of_value = .{ .time_delay = 0, .criteria = .{ .bitmask = .{ .unused_bits = 0, .bytes = &mask17 } } } };
    var b17: PlanFx = .{};
    try b17.init(p17, pv_ref, .{ .bit_string = .{ .unused_bits = 0, .bytes = &val17 } });
    try testing.expectEqual(types.Reliability.configuration_error, b17.plan().?.reliability);

    // A value first seen in Real mode and now a bit string: remembered, nothing reported.
    const mask2 = [_]u8{ 0xFF, 0xFF };
    const val2 = [_]u8{ 0xF0, 0x0F };
    const pb: events.EventParameters = .{ .change_of_value = .{ .time_delay = 0, .criteria = .{ .bitmask = .{ .unused_bits = 0, .bytes = &mask2 } } } };
    var m: PlanFx = .{};
    try m.init(pb, pv_ref, .{ .bit_string = .{ .unused_bits = 0, .bytes = &val2 } });
    m.ed.cov_init = true;
    m.ed.cov_is_bits = false;
    try testing.expectEqual(@as(?types.EventState, null), m.plan().?.want);
    try testing.expect(m.ed.cov_is_bits);

    // In bit mode a change reports only from normal.
    var o: PlanFx = .{};
    try o.init(pb, pv_ref, .{ .bit_string = .{ .unused_bits = 0, .bytes = &val2 } });
    o.ed.cov_init = true;
    o.ed.cov_is_bits = true;
    o.ed.saveBits(.{ .unused_bits = 0, .bytes = &[_]u8{ 0, 0 } });
    o.ed.state = .offnormal;
    try testing.expectEqual(@as(?types.EventState, null), o.plan().?.want);
    o.ed.state = .normal;
    try testing.expectEqual(@as(?types.EventState, .normal), o.plan().?.want);
}

test "mutBU event values: the status octet, the side of the limit that was crossed, class priorities, destinations" {
    var sp = [_]Property{.{ .id = .status_flags, .value = .{ .bit_string = .{ .unused_bits = 4, .bytes = &[_]u8{0x20} } } }};
    var mo: Object = .{ .id = av1, .properties = &sp };
    var pl: Plan = .{ .monitored = &mo, .ctx = .{ .out_of_range = .{ .pv = 120, .db = 5, .hi = 100, .lo = 10 } } };
    // One octet is enough: bit 2 is "overridden".
    const sf = statusFlagsFor(pl, .normal);
    try testing.expect(sf.overridden and !sf.in_alarm and !sf.fault);

    const Case = struct { from: types.EventState, to: types.EventState, hi: bool };
    const cases = [_]Case{
        .{ .from = .normal, .to = .high_limit, .hi = true },
        .{ .from = .high_limit, .to = .normal, .hi = true },
        .{ .from = .normal, .to = .low_limit, .hi = false },
        .{ .from = .low_limit, .to = .normal, .hi = false },
        .{ .from = .high_limit, .to = .low_limit, .hi = false },
        .{ .from = .low_limit, .to = .high_limit, .hi = true },
    };
    for (cases) |cs| {
        var buf: [96]u8 = undefined;
        var w = tag.Writer.init(&buf);
        try testing.expect(try writeEventValues(&w, pl, cs.from, cs.to));
        const v = (try events.EventValues.decode(.out_of_range, w.written()[1 .. w.written().len - 1])).?;
        try testing.expectEqual(@as(f32, if (cs.hi) 100 else 10), v.out_of_range.exceeded_limit);
    }
    pl.ctx = .{ .floating_limit = .{ .pv = 120, .sp = 50, .lo_diff = 3, .hi_diff = 4 } };
    for (cases) |cs| {
        var buf: [96]u8 = undefined;
        var w = tag.Writer.init(&buf);
        try testing.expect(try writeEventValues(&w, pl, cs.from, cs.to));
        const v = (try events.EventValues.decode(.floating_limit, w.written()[1 .. w.written().len - 1])).?;
        try testing.expectEqual(@as(f32, if (cs.hi) 4 else 3), v.floating_limit.error_limit);
    }

    pl.ctx = .{ .unsigned_range = .{ .pv = 120, .hi = 100, .lo = 10 } };
    for (cases) |cs| {
        var buf: [96]u8 = undefined;
        var w = tag.Writer.init(&buf);
        try testing.expect(try writeEventValues(&w, pl, cs.from, cs.to));
        const v = (try events.EventValues.decode(.unsigned_range, w.written()[1 .. w.written().len - 1])).?;
        try testing.expectEqual(@as(u64, if (cs.hi) 100 else 10), v.unsigned_range.exceeded_limit);
    }

    // classPriority: Unsigned values above 255 are 255; a property that is not a list is 255.
    var pb: [16]u8 = undefined;
    var pw = tag.Writer.init(&pb);
    try pw.appUnsigned(300);
    try pw.appUnsigned(255);
    try pw.appUnsigned(254);
    var cp = [_]Property{.{ .id = .priority, .value = .{ .raw = pw.written() } }};
    var cls: Object = .{ .id = .{ .type = .notification_class, .instance = 3 }, .properties = &cp };
    try testing.expectEqual(@as(u8, 255), classPriority(&cls, .to_offnormal));
    try testing.expectEqual(@as(u8, 255), classPriority(&cls, .to_fault));
    try testing.expectEqual(@as(u8, 254), classPriority(&cls, .to_normal));
    cp[0].value = .null;
    try testing.expectEqual(@as(u8, 255), classPriority(&cls, .to_normal));
    try testing.expectEqual(@as(u8, 255), classPriority(null, .to_normal));
}

test "mutBU parseDestination: only network 0 with a six-octet MAC is an address; a process id is 32 bits" {
    const head = "8201feb400000000b4173b3b63";
    const tail = "1f" ++ "2107" ++ "10" ++ "8205e0";
    const ok = hex(head ++ "1e" ++ "2100" ++ "6506c0000201bac0" ++ tail);
    var r = tag.Reader.init(&ok);
    const d = try parseDestination(&r);
    try testing.expect(d.address.?.eql(BipAddress{ .ip = .{ 192, 0, 2, 1 } }));
    try testing.expectEqual(@as(u32, 7), d.process_id);
    try testing.expect(!d.confirmed);

    // Network 5: a remote station, not served.
    const far = hex(head ++ "1e" ++ "2105" ++ "6506c0000201bac0" ++ tail);
    r = tag.Reader.init(&far);
    try testing.expectEqual(@as(?BipAddress, null), (try parseDestination(&r)).address);
    // Network 0 but a four-octet MAC (not a BACnet/IP address).
    const short = hex(head ++ "1e" ++ "2100" ++ "6504c0000201" ++ tail);
    r = tag.Reader.init(&short);
    try testing.expectEqual(@as(?BipAddress, null), (try parseDestination(&r)).address);
    // Network 5 with a four-octet MAC.
    const both = hex(head ++ "1e" ++ "2105" ++ "6504c0000201" ++ tail);
    r = tag.Reader.init(&both);
    try testing.expectEqual(@as(?BipAddress, null), (try parseDestination(&r)).address);

    // 2^32 - 1 is a process identifier; 2^32 is not.
    const top = hex(head ++ "1e" ++ "2100" ++ "6506c0000201bac0" ++ "1f" ++ "24ffffffff" ++ "10" ++ "8205e0");
    r = tag.Reader.init(&top);
    try testing.expectEqual(@as(u32, 0xFFFF_FFFF), (try parseDestination(&r)).process_id);
    const over = hex(head ++ "1e" ++ "2100" ++ "6506c0000201bac0" ++ "1f" ++ "25050100000000" ++ "10" ++ "8205e0");
    r = tag.Reader.init(&over);
    try testing.expectError(error.InvalidValue, parseDestination(&r));
}

fn muOor(f: *EvFx, delay: u32) !void {
    monAnalog(f, .{ .real = 50 });
    try f.setEnrollment(.{ .out_of_range = .{ .time_delay = delay, .low_limit = 10, .high_limit = 90, .deadband = 0 } }, pv_ref);
}

fn muRel(f: *EvFx, r: types.Reliability) void {
    // The enrollment's own reliability; one of the monitored object always reads as `monitored_object_fault`.
    f.iniProp(.reliability).value = .{ .enumerated = @backingInt(r) };
}

test "mutBU fault flow: a changed reliability is a new fault, the same one is not repeated, a returning fault is reported again" {
    var f: EvFx = .{};
    f.start(ee1, av1);
    try muOor(&f, 0);
    f.cls[3].value = .{ .bit_string = .{ .unused_bits = 5, .bytes = &.{0xE0} } }; // every transition wants an acknowledgement
    f.finish();
    f.monProp(.present_value).value = .{ .real = 95 };
    var g = (try f.step(0)).?; // seq 1
    try testing.expectEqual(types.EventState.high_limit, g.to);
    try testing.expectEqual(@as(u3, 0b110), f.ed.acked.bits);

    f.monProp(.present_value).value = .{ .real = 50 };
    muRel(&f, .open_loop);
    g = (try f.step(1)).?; // seq 2
    try testing.expectEqual(types.EventState.fault, g.to);
    try testing.expectEqual(@as(?types.EventState, .high_limit), g.from);
    // The same fault is not announced again.
    try testing.expectEqual(@as(?Got, null), try f.step(2));
    // Another reliability while in fault: fault to fault, with the new reason.
    muRel(&f, .shorted_loop);
    g = (try f.step(3)).?; // seq 3
    try testing.expectEqual(@as(?types.EventState, .fault), g.from);
    try testing.expectEqual(types.EventState.fault, g.to);
    try testing.expectEqual(types.Reliability.shorted_loop, g.vals.?.change_of_reliability.reliability);
    // Cleared: back to normal; the object itself is inside its limits.
    muRel(&f, .no_fault_detected);
    g = (try f.step(4)).?; // seq 4
    try testing.expectEqual(types.EventState.normal, g.to);
    try testing.expectEqual(@as(?Got, null), try f.step(5));
    // The same fault that was cleared before is a new fault.
    muRel(&f, .shorted_loop);
    g = (try f.step(6)).?; // seq 5
    try testing.expectEqual(types.EventState.fault, g.to);
    try testing.expectEqual(@as(?types.EventState, .normal), g.from);
    muRel(&f, .no_fault_detected);
    g = (try f.step(7)).?; // seq 6: to-normal out of a fault is a CHANGE_OF_RELIABILITY
    try testing.expectEqual(events.EventType.change_of_reliability, g.etype);

    // Acknowledging that to-normal repeats the event type it was sent with (clause 13.5.2).
    const dev_addr = f.rig.device_ep.address;
    _ = try f.c.acknowledgeAlarm(dev_addr, .{
        .process_id = 7,
        .event_object = ee1,
        .state = .normal,
        .time_stamp = .{ .sequence_number = 6 },
        .source = "op",
        .time_of_ack = .{ .sequence_number = 500 },
    }, 8);
    try testing.expectEqual(types.EventState.normal, (try f.dev.poll(8)).alarm_acknowledged.state);
    const a = (try hear1(&f.c, 8)).?;
    try testing.expectEqual(events.EventType.change_of_reliability, a.etype);
    try testing.expectEqual(@as(?bool, null), a.ack_required);
}

test "mutBU events: a repeated change waits its own delay; an enabled transition no class asks to acknowledge is acknowledged" {
    var f: EvFx = .{};
    f.start(ee1, av1);
    monAnalog(&f, .{ .real = 50 });
    try f.setEnrollment(.{ .change_of_value = .{ .time_delay = 2, .criteria = .{ .increment = 1 } } }, pv_ref);
    f.finish();
    try testing.expectEqual(@as(?Got, null), try f.step(0)); // remembered
    f.monProp(.present_value).value = .{ .real = 52 };
    try testing.expectEqual(@as(?Got, null), try f.step(0));
    try testing.expectEqual(@as(?Got, null), try f.step(1999));
    _ = (try f.step(2000)).?;
    try testing.expectEqual(@as(u3, 0b111), f.ed.acked.bits);
    // The next change starts a new delay of its own, measured from its own start.
    f.monProp(.present_value).value = .{ .real = 54 };
    try testing.expectEqual(@as(?Got, null), try f.step(2000));
    try testing.expectEqual(@as(?Got, null), try f.step(3999));
    _ = (try f.step(4000)).?;
}

test "mutBU events: a bit string change is remembered once it was reported" {
    var b: EvFx = .{};
    b.start(ee1, av1);
    monAnalog(&b, .{ .bit_string = .{ .unused_bits = 4, .bytes = &.{0xA0} } });
    try b.setEnrollment(.{ .change_of_value = .{ .time_delay = 0, .criteria = .{ .bitmask = .{ .unused_bits = 4, .bytes = &.{0xC0} } } } }, pv_ref);
    b.finish();
    try testing.expectEqual(@as(?Got, null), try b.step(0));
    b.monProp(.present_value).value = .{ .bit_string = .{ .unused_bits = 4, .bytes = &.{0x70} } };
    _ = (try b.step(1)).?;
    // The same value again is no change.
    try testing.expectEqual(@as(?Got, null), try b.step(2));
}

test "mutBU events: no notification while initiation is disabled, none for a recipient list that is not a list; the class is found by type and instance" {
    // Communication control: the transition happens, nothing is sent.
    var f: EvFx = .{};
    f.start(ee1, av1);
    try muOor(&f, 0);
    f.finish();
    f.dev.comm = .disable_initiation;
    f.monProp(.present_value).value = .{ .real = 95 };
    try testing.expect((try f.dev.poll(0)) == .event_transition);
    try testing.expectEqual(@as(?Got, null), try hear1(&f.c, 0));

    // A recipient_list that is not an encoded list: nobody to tell, and no crash.
    var g: EvFx = .{};
    g.start(ee1, av1);
    try muOor(&g, 0);
    g.cls[4].value = .null;
    g.finish();
    g.monProp(.present_value).value = .{ .real = 95 };
    try testing.expect((try g.dev.poll(0)) == .event_transition);
    try testing.expectEqual(@as(?Got, null), try hear1(&g.c, 0));

    // The event-initiating object has the instance number of the class (3) but is not a class.
    var h: EvFx = .{};
    h.start(.{ .type = .event_enrollment, .instance = 3 }, av1);
    try muOor(&h, 0);
    h.finish();
    h.monProp(.present_value).value = .{ .real = 95 };
    try testing.expectEqual(types.EventState.high_limit, (try h.step(0)).?.to);
}

test "mutBU events: an object without notify_type is announced as an alarm" {
    var f: EvFx = .{};
    f.start(ee1, av1);
    try muOor(&f, 0);
    // Spec silent (Notify_Type is required for intrinsic reporting): the device's default is ALARM.
    f.iniProp(.notify_type).* = .{ .id = .description, .value = .null };
    f.finish();
    f.monProp(.present_value).value = .{ .real = 95 };
    _ = try f.dev.poll(0);
    var heard: [2]Heard = undefined;
    try testing.expectEqual(@as(usize, 1), try hearEvents(&f.c, 0, &heard));
    try testing.expectEqual(events.NotifyType.alarm, heard[0].notify);
}

test "mutBU events: two confirmed notifications carry consecutive invoke ids" {
    var rig: Rig = .{};
    rig.wire();
    var adb: AlarmDb = .{};
    var dev = DefaultDevice.init(rig.device_ep.transport(), .{ .instance = 599, .intrinsic_reporting = true }, adb.wire());
    const ai1: ObjectId = .{ .type = .analog_input, .instance = 1 };
    var ids: [4]u8 = undefined;
    var n: usize = 0;
    var rb: [transport.max_datagram]u8 = undefined;

    try dev.update(ai1, .present_value, .{ .real = 90 }, 0);
    _ = try dev.poll(0);
    try testing.expectEqual(types.EventState.high_limit, (try dev.poll(2_000)).event_transition.to);
    while (try mbGet(&rig, &rb)) |a| {
        if (a == .confirmed_request and a.confirmed_request.service == .confirmed_event_notification) {
            ids[n] = a.confirmed_request.invoke_id;
            n += 1;
        }
    }
    // High limit straight to the low limit: another to-offnormal for both destinations.
    try dev.update(ai1, .present_value, .{ .real = 5 }, 2_000);
    _ = try dev.poll(2_000);
    try testing.expectEqual(types.EventState.low_limit, (try dev.poll(4_000)).event_transition.to);
    while (try mbGet(&rig, &rb)) |a| {
        if (a == .confirmed_request and a.confirmed_request.service == .confirmed_event_notification) {
            ids[n] = a.confirmed_request.invoke_id;
            n += 1;
        }
    }
    try testing.expectEqual(@as(usize, 2), n);
    try testing.expectEqual(ids[0] +% 1, ids[1]);
    // The counter has moved once per notification, and the id sent is the one it had.
    try testing.expectEqual(ids[0], dev.next_invoke -% 2);
}

test "mutBU LifeSafetyOperation: a life safety zone is as good as a point" {
    var rig: Rig = .{};
    rig.wire();
    const lsz: ObjectId = .{ .type = .life_safety_zone, .instance = 4 };
    var zp = [_]Property{.{ .id = .object_identifier, .value = .{ .object_id = lsz } }};
    var objs = [_]Object{.{ .id = lsz, .properties = &zp }};
    var dev = DefaultDevice.init(rig.device_ep.transport(), .{ .instance = 599 }, &objs);
    var c = client.DefaultClient.init(rig.client_ep.transport(), .{});
    _ = try c.lifeSafetyOperation(rig.device_ep.address, .{ .process_id = 7, .source = "op", .request = .silence, .object = lsz }, 0);
    try testing.expectEqual(@as(?ObjectId, lsz), (try dev.poll(0)).life_safety_operation.object);
    try testing.expectEqual(types.ConfirmedService.life_safety_operation, (try c.poll(1)).simple_ack.svc);
}

const GeiFx = struct {
    eds: [6]EventData = .{ .{}, .{}, .{}, .{}, .{}, .{} },
    props: [6][3]Property = undefined,
    pri: [3]Property = undefined,
    objects: [7]Object = undefined,
    count: usize = 0,

    fn wire(self: *GeiFx, count: usize) []Object {
        self.count = count;
        for (0..count) |i| {
            const id: ObjectId = .{ .type = .analog_input, .instance = @intCast(i + 1) };
            self.props[i] = .{
                .{ .id = .object_identifier, .value = .{ .object_id = id } },
                .{ .id = .notification_class, .value = .{ .unsigned = 3 } },
                .{ .id = .event_state, .value = .{ .enumerated = 0 }, .event = &self.eds[i] },
            };
            self.objects[i] = .{ .id = id, .properties = &self.props[i] };
        }
        self.pri = .{
            .{ .id = .object_identifier, .value = .{ .object_id = .{ .type = .notification_class, .instance = 3 } } },
            .{ .id = .notification_class, .value = .{ .unsigned = 3 } },
            .{ .id = .priority, .value = .{ .raw = &alarm_priorities } },
        };
        self.objects[count] = .{ .id = .{ .type = .notification_class, .instance = 3 }, .properties = &self.pri };
        return self.objects[0 .. count + 1];
    }
};

const GeiAnswer = struct { n: usize, more: bool, first: ?ObjectId };

fn geiAsk(rig: *Rig, dev: anytype, last: ?ObjectId, max: apdu.MaxApdu, now: u64) !GeiAnswer {
    var req: [8]u8 = undefined;
    var w = tag.Writer.init(&req);
    if (last) |l| try w.ctxObjectId(0, l);
    try mbPut(rig, rig.client_ep.address, .{ .confirmed_request = .{ .invoke_id = 1, .service = .get_event_information, .max_apdu = max, .data = w.written() } });
    _ = try dev.poll(now);
    var rb: [transport.max_datagram]u8 = undefined;
    const a = (try mbGet(rig, &rb)).?;
    const ack = try events.GetEventInformationAck.decode(a.complex_ack.data);
    var it = ack.summaries();
    var out: GeiAnswer = .{ .n = 0, .more = ack.more_events, .first = null };
    while (try it.next()) |s| {
        if (out.n == 0) out.first = s.object;
        out.n += 1;
    }
    return out;
}

test "mutBU GetEventInformation: what is listed, where a page resumes" {
    var rig: Rig = .{};
    rig.wire();
    var fx: GeiFx = .{};
    fx.eds[0].state = .high_limit; // in alarm, everything acknowledged: still listed
    fx.eds[1].acked = .{ .bits = 0b011 }; // normal, one transition waiting: listed
    // fx.eds[2]: normal, everything acknowledged: not listed
    var dev = DefaultDevice.init(rig.device_ep.transport(), .{ .instance = 599 }, fx.wire(3));
    const ai = struct {
        fn at(i: u22) ObjectId {
            return .{ .type = .analog_input, .instance = i };
        }
    }.at;
    var a = try geiAsk(&rig, &dev, null, .up_to_1476, 0);
    try testing.expectEqual(@as(usize, 2), a.n);
    try testing.expect(!a.more);
    try testing.expectEqual(@as(?ObjectId, ai(1)), a.first);
    // Resuming after the first object lists the second only.
    a = try geiAsk(&rig, &dev, ai(1), .up_to_1476, 1);
    try testing.expectEqual(@as(usize, 1), a.n);
    try testing.expectEqual(@as(?ObjectId, ai(2)), a.first);
    // After the second: nothing left (the third is not an event).
    a = try geiAsk(&rig, &dev, ai(2), .up_to_1476, 2);
    try testing.expectEqual(@as(usize, 0), a.n);
}

/// The encoded size of one summary with the time stamps `ts`, as the reply carries it.
fn geiSize(ts: [3]events.TimeStamp) !usize {
    var buf: [96]u8 = undefined;
    var w = tag.Writer.init(&buf);
    try (events.EventSummary{
        .object = .{ .type = .analog_input, .instance = 1 },
        .state = .high_limit,
        .acked_transitions = .all,
        .time_stamps = ts,
        .notify_type = .alarm,
        .event_enable = .all,
        .priorities = .{ 100, 150, 200 },
    }).encode(&w);
    return w.written().len;
}

test "mutBU GetEventInformation: the answer fills the requester's APDU less 6 octets, to the octet" {
    const Choice = [3]events.TimeStamp;
    const choices = [_]events.TimeStamp{ events.TimeStamp.unspecified, .{ .sequence_number = 1 }, .{ .sequence_number = 300 } };
    // One combination of time stamps for each summary size there is.
    var rep: [64]?Choice = @splat(null);
    for (0..27) |k| {
        const ts: Choice = .{ choices[k % 3], choices[k / 3 % 3], choices[k / 9] };
        rep[try geiSize(ts)] = ts;
    }
    // Six objects whose summaries add up to the room of a 206-octet requester (200), or one more.
    for ([_]usize{ 200, 201 }) |target| {
        var pick: [6]usize = undefined;
        var found = false;
        search: for (31..41) |a| for (31..41) |b| for (31..41) |c| for (31..41) |d| for (31..41) |e| {
            if (rep[a] == null or rep[b] == null or rep[c] == null or rep[d] == null or rep[e] == null) continue;
            const g = target -% (a + b + c + d + e);
            if (g >= 64 or rep[g] == null) continue;
            pick = .{ a, b, c, d, e, g };
            found = true;
            break :search;
        };
        try testing.expect(found);

        var rig: Rig = .{};
        rig.wire();
        var fx: GeiFx = .{};
        for (0..6) |i| {
            fx.eds[i].state = .high_limit;
            fx.eds[i].stamps = rep[pick[i]].?;
        }
        var dev = DefaultDevice.init(rig.device_ep.transport(), .{ .instance = 599 }, fx.wire(6));
        const a = try geiAsk(&rig, &dev, null, .up_to_206, 0);
        if (target == 200) {
            try testing.expectEqual(@as(usize, 6), a.n);
            try testing.expect(!a.more);
        } else {
            try testing.expectEqual(@as(usize, 5), a.n);
            try testing.expect(a.more);
        }
    }
    // A requester that takes 50 octets does not get what the device alone could carry.
    var rig: Rig = .{};
    rig.wire();
    var fx: GeiFx = .{};
    for (0..4) |i| fx.eds[i].state = .high_limit;
    var dev = DefaultDevice.init(rig.device_ep.transport(), .{ .instance = 599 }, fx.wire(4));
    const a = try geiAsk(&rig, &dev, null, .up_to_50, 0);
    try testing.expect(a.more);
    try testing.expect(a.n < 4);
}

test "mutBU ReadProperty: the last slot of a priority array is index 16, 17 is beyond it" {
    var rig: Rig = .{};
    rig.wire();
    var cmd: Cmd = .{};
    var dev = DefaultDevice.init(rig.device_ep.transport(), .{ .instance = 599 }, cmd.wire());
    var c = client.DefaultClient.init(rig.client_ep.transport(), .{});
    const to = rig.device_ep.address;
    const av9: ObjectId = .{ .type = .analog_value, .instance = 9 };
    try writeReal(&c, to, 16, 33.0, 0);
    _ = try dev.poll(0);
    _ = try c.poll(1);
    _ = try c.readProperty(to, av9, .priority_array, 16, 2);
    _ = try dev.poll(2);
    const last = try service.ReadPropertyAck.decode((try c.poll(3)).complex_ack.data);
    var r = tag.Reader.init(last.value);
    try testing.expectEqual(@as(f32, 33.0), (try r.appValue()).real);
    _ = try c.readProperty(to, av9, .priority_array, 15, 4);
    _ = try dev.poll(4);
    const empty = try service.ReadPropertyAck.decode((try c.poll(5)).complex_ack.data);
    var r2 = tag.Reader.init(empty.value);
    try testing.expect((try r2.appValue()) == .null);
    _ = try c.readProperty(to, av9, .priority_array, 17, 6);
    _ = try dev.poll(6);
    try testing.expectEqual(types.ErrorCode.invalid_array_index, (try c.poll(7)).err.code);
}

test "mutBU WriteProperty: a relinquish is refused where there is nothing to hand back, and only there" {
    var rig: Rig = .{};
    rig.wire();
    var np = [_]Property{
        .{ .id = .object_identifier, .value = .{ .object_id = av1 } },
        .{ .id = .description, .value = .null, .writable = true },
        .{ .id = .present_value, .value = .{ .real = 1 }, .writable = true },
    };
    var objs = [_]Object{.{ .id = av1, .properties = &np }};
    var dev = DefaultDevice.init(rig.device_ep.transport(), .{ .instance = 599 }, &objs);
    const peer = rig.client_ep.address;
    var rb: [transport.max_datagram]u8 = undefined;
    // A property whose value is Null accepts the Null.
    const null_prop = [_]u8{ 0x0C, 0x00, 0x80, 0x00, 0x01, 0x19, 0x1C, 0x3E, 0x00, 0x3F };
    try mbPut(&rig, peer, .{ .confirmed_request = .{ .invoke_id = 1, .service = .write_property, .data = &null_prop } });
    _ = try dev.poll(0);
    try testing.expectEqual(types.ConfirmedService.write_property, (try mbGet(&rig, &rb)).?.simple_ack.service);
    // A Real property without a priority array has nothing to hand back to.
    const real_prop = [_]u8{ 0x0C, 0x00, 0x80, 0x00, 0x01, 0x19, 0x55, 0x3E, 0x00, 0x3F };
    try mbPut(&rig, peer, .{ .confirmed_request = .{ .invoke_id = 2, .service = .write_property, .data = &real_prop } });
    _ = try dev.poll(1);
    try testing.expectEqual(types.ErrorCode.optional_functionality_not_supported, (try mbGet(&rig, &rb)).?.err.code);
}

test "mutBU Who-Has: the I-Have goes back the way the question came" {
    var rig: Rig = .{};
    rig.wire();
    var db = Db.init();
    var dev = DefaultDevice.init(rig.device_ep.transport(), .{ .instance = 599 }, db.wire());
    const peer = rig.client_ep.address;
    const body = [_]u8{ 0x2C, 0x00, 0x80, 0x00, 0x01 };
    var rx: [transport.max_datagram]u8 = undefined;
    for ([_]bvll.Function{ .original_unicast_npdu, .original_broadcast_npdu }) |f| {
        var a_buf: [64]u8 = undefined;
        const ab = try apdu.encode(.{ .unconfirmed_request = .{ .service = .who_has, .data = &body } }, &a_buf);
        var n_buf: [96]u8 = undefined;
        const nb = try npdu.encode(.{}, ab, &n_buf);
        var d_buf: [transport.max_datagram]u8 = undefined;
        rig.device_ep.inject(peer, try bvll.wrap(f, nb, &d_buf));
        try testing.expect((try dev.poll(0)) == .answered_who_has);
        const got = (try rig.client_ep.transport().recv(&rx)).?;
        try testing.expectEqual(f, (try bvll.decode(got.bytes)).function());
        mbDrain(&rig);
    }
}

test "mutBU RPM: the event names the last object asked for" {
    var rig: Rig = .{};
    rig.wire();
    var db = Db.init();
    var dev = DefaultDevice.init(rig.device_ep.transport(), .{ .instance = 599 }, db.wire());
    // av 1 present_value, then ai 5 present_value.
    const req = [_]u8{ 0x0C, 0x00, 0x80, 0x00, 0x01, 0x1E, 0x09, 0x55, 0x1F, 0x0C, 0x00, 0x00, 0x00, 0x05, 0x1E, 0x09, 0x55, 0x1F };
    try mbPut(&rig, rig.client_ep.address, .{ .confirmed_request = .{ .invoke_id = 1, .service = .read_property_multiple, .data = &req } });
    const ev = try dev.poll(0);
    try testing.expectEqual(@as(ObjectId, .{ .type = .analog_input, .instance = 5 }), ev.read.object);
}

test "mutBU RPM: a reply of exactly 8192 octets is segmented, one octet more is refused" {
    var rig: Rig = .{};
    rig.wire();
    const peer = rig.client_ep.address;
    var a: [4000]u8 = @splat(0xA5);
    var b: [4000]u8 = @splat(0xA5);
    var c3: [174]u8 = @splat(0xA5);
    var out: [8]MbSeg = undefined;
    var others: usize = 0;
    var rb: [transport.max_datagram]u8 = undefined;
    // Object id 5, `1E`, three properties of 4 octets of framing each, `1F`: 19 octets besides the values.
    for ([_]usize{ 173, 174 }) |third| {
        var props = [_]Property{
            .{ .id = .object_identifier, .value = .{ .object_id = mu_dev } },
            .{ .id = .object_list, .value = .{ .raw = &a } },
            .{ .id = .description, .value = .{ .raw = &b } },
            .{ .id = .protocol_object_types_supported, .value = .{ .raw = c3[0..third] } },
        };
        var objs = [_]Object{.{ .id = mu_dev, .properties = &props }};
        var dev = DefaultDevice.init(rig.device_ep.transport(), .{ .instance = 599, .segmented_responses = true }, &objs);
        const req = [_]u8{ 0x0C, 0x02, 0x00, 0x02, 0x57, 0x1E, 0x09, 0x4C, 0x09, 0x1C, 0x09, 0x60, 0x1F };
        try mbPut(&rig, peer, .{ .confirmed_request = .{
            .segmented_response_accepted = true,
            .max_segments = .unspecified,
            .max_apdu = .up_to_1476,
            .invoke_id = 1,
            .service = .read_property_multiple,
            .data = &req,
        } });
        const ev = try dev.poll(0);
        if (third == 173) {
            // 8192 = 5 * 1471 + 837: six segments, the first window of four sent.
            try testing.expect(ev == .read);
            try testing.expectEqual(@as(usize, 8192), dev.seg.len);
            try testing.expectEqual(@as(u16, 6), dev.seg.total);
            try testing.expectEqual(@as(usize, 4), try mbSegs(&rig, &out, &others));
        } else {
            // The reply does not even fit the device's own buffer.
            try testing.expect(ev != .read);
            try testing.expectEqual(types.AbortReason.buffer_overflow, (try mbGet(&rig, &rb)).?.abort.reason);
        }
        mbDrain(&rig);
    }
}

test "mutBV array index: each BACnetARRAY shape, the element boundaries and every refusal's class" {
    var rig: Rig = .{};
    rig.wire();
    var big: BigList = .{};
    const objects = big.wire(3);
    // BACnetTimeStamp CHOICE x3 (to-offnormal, to-fault, to-normal): time [0], sequence number [1], time [0].
    const stamps = [_]u8{ 0x0C, 1, 2, 3, 4, 0x19, 5, 0x0C, 5, 6, 7, 8 };
    // BACnetDailySchedule x2: [0] { time, boolean }.
    const week = [_]u8{ 0x0E, 0xB4, 8, 0, 0, 0, 0x10, 0x0F, 0x0E, 0xB4, 9, 0, 0, 0, 0x11, 0x0F };
    // BACnetSpecialEvent x2: calendarReference [1], listOfTimeValues [2] { time, boolean }, eventPriority [3].
    const special = [_]u8{
        0x1C, 0x01, 0x80, 0x00, 0x01, 0x2E, 0xB4, 8, 0, 0, 0, 0x10, 0x2F, 0x39, 5, // element 1
        0x1C, 0x01, 0x80, 0x00, 0x02, 0x2E, 0xB4, 9, 0, 0, 0, 0x11, 0x2F, 0x39, 6, // element 2
    };
    // A context-tagged element followed by an application-tagged octet string: the element ends there.
    const subs = [_]u8{ 0x1C, 0x00, 0x40, 0x00, 0x02, 0x91, 0x02 };
    // Three fields whose numbers are 0, 2, then 1: the third starts a new element.
    const fields = [_]u8{ 0x09, 1, 0x29, 2, 0x19, 3 };
    const alarms = [_]u8{ 0x91, 0x02 };
    const slots: [16]?Value = @splat(null);
    var view_props = [_]Property{
        .{ .id = .object_identifier, .value = .{ .object_id = .{ .type = .structured_view, .instance = 1 } } },
        .{ .id = .event_time_stamps, .value = .{ .raw = &stamps } },
        .{ .id = .weekly_schedule, .value = .{ .raw = &week } },
        .{ .id = .exception_schedule, .value = .{ .raw = &special } },
        .{ .id = .subordinate_list, .value = .{ .raw = &subs } },
        .{ .id = .alarm_values, .value = .{ .raw = &alarms } },
        .{ .id = .priority_array, .value = .{ .priority_array = &slots } },
    };
    var view2_props = [_]Property{
        .{ .id = .object_identifier, .value = .{ .object_id = .{ .type = .structured_view, .instance = 2 } } },
        .{ .id = .subordinate_list, .value = .{ .raw = &fields } },
    };
    var all = [_]Object{
        objects[0],
        .{ .id = .{ .type = .structured_view, .instance = 1 }, .properties = &view_props },
        .{ .id = .{ .type = .structured_view, .instance = 2 }, .properties = &view2_props },
    };
    var dev = DefaultDevice.init(rig.device_ep.transport(), .{ .instance = 599 }, &all);
    var c = client.DefaultClient.init(rig.client_ep.transport(), .{});
    const to = rig.device_ep.address;
    const devid: ObjectId = .{ .type = .device, .instance = 599 };
    const view: ObjectId = .{ .type = .structured_view, .instance = 1 };
    const view2: ObjectId = .{ .type = .structured_view, .instance = 2 };

    const Read = struct {
        var now: u64 = 0;
        fn ev(cc: anytype, d: anytype, dst: BipAddress, obj: ObjectId, prop: types.PropertyIdentifier, ix: ?u32) !client.Event {
            now += 10;
            _ = try cc.readProperty(dst, obj, prop, ix, now);
            _ = try d.poll(now);
            return cc.poll(now + 1);
        }
        fn data(cc: anytype, d: anytype, dst: BipAddress, obj: ObjectId, prop: types.PropertyIdentifier, ix: ?u32) ![]const u8 {
            const e = try ev(cc, d, dst, obj, prop, ix);
            return (try service.ReadPropertyAck.decode(e.complex_ack.data)).value;
        }
        fn count(cc: anytype, d: anytype, dst: BipAddress, obj: ObjectId, prop: types.PropertyIdentifier) !u64 {
            var r = tag.Reader.init(try data(cc, d, dst, obj, prop, 0));
            return (try r.appValue()).unsigned;
        }
    };

    // event_time_stamps: three one-datum elements although [0] then [1] rise.
    try testing.expectEqual(@as(u64, 3), try Read.count(&c, &dev, to, view, .event_time_stamps));
    try testing.expectEqualSlices(u8, stamps[5..7], try Read.data(&c, &dev, to, view, .event_time_stamps, 2));
    try testing.expectEqualSlices(u8, stamps[7..], try Read.data(&c, &dev, to, view, .event_time_stamps, 3));
    // weekly_schedule: two constructed elements.
    try testing.expectEqual(@as(u64, 2), try Read.count(&c, &dev, to, view, .weekly_schedule));
    try testing.expectEqualSlices(u8, week[8..], try Read.data(&c, &dev, to, view, .weekly_schedule, 2));
    // exception_schedule: two SEQUENCE elements, the second starts at the falling tag.
    try testing.expectEqual(@as(u64, 2), try Read.count(&c, &dev, to, view, .exception_schedule));
    try testing.expectEqualSlices(u8, special[0..15], try Read.data(&c, &dev, to, view, .exception_schedule, 1));
    try testing.expectEqualSlices(u8, special[15..], try Read.data(&c, &dev, to, view, .exception_schedule, 2));
    // An element ends at the first octet that is not context-tagged.
    try testing.expectEqual(@as(u64, 2), try Read.count(&c, &dev, to, view, .subordinate_list));
    try testing.expectEqualSlices(u8, subs[5..], try Read.data(&c, &dev, to, view, .subordinate_list, 2));
    // The rising number is compared with the LAST field of the element, not the first.
    try testing.expectEqual(@as(u64, 2), try Read.count(&c, &dev, to, view2, .subordinate_list));
    try testing.expectEqualSlices(u8, fields[4..], try Read.data(&c, &dev, to, view2, .subordinate_list, 2));

    // Every refusal: class and code.
    var e = try Read.ev(&c, &dev, to, view, .priority_array, 17);
    try testing.expectEqual(types.ErrorClass.property, e.err.class);
    try testing.expectEqual(types.ErrorCode.invalid_array_index, e.err.code);
    e = try Read.ev(&c, &dev, to, devid, .object_list, 4);
    try testing.expectEqual(types.ErrorClass.property, e.err.class);
    try testing.expectEqual(types.ErrorCode.invalid_array_index, e.err.code);
    e = try Read.ev(&c, &dev, to, view, .alarm_values, 1);
    try testing.expectEqual(types.ErrorClass.property, e.err.class);
    try testing.expectEqual(types.ErrorCode.property_is_not_an_array, e.err.code);
    e = try Read.ev(&c, &dev, to, devid, .object_name, 1);
    try testing.expectEqual(types.ErrorClass.property, e.err.class);
    try testing.expectEqual(types.ErrorCode.property_is_not_an_array, e.err.code);
}

test "mutBV ReadPropertyMultiple: a refused index is reported with the index and its class; a wildcard ignores an index" {
    var rig: Rig = .{};
    rig.wire();
    var big: BigList = .{};
    var dev = DefaultDevice.init(rig.device_ep.transport(), .{ .instance = 599 }, big.wire(3));
    var c = client.DefaultClient.init(rig.client_ep.transport(), .{});

    _ = try c.readPropertyMultiple(rig.device_ep.address, &.{.{
        .object = .{ .type = .device, .instance = 599 },
        .properties = &.{
            .{ .property = .object_list, .array_index = 4 },
            .{ .property = .object_name, .array_index = 1 },
            .{ .property = .all, .array_index = 1 },
        },
    }}, 0);
    _ = try dev.poll(0);
    const ev = try c.poll(1);
    var it = service.RpmAckIterator.init(ev.complex_ack.data);
    var els = (try it.next()).?.results();

    var e = (try els.next()).?;
    try testing.expectEqual(@as(?u32, 4), e.array_index);
    try testing.expectEqual(types.ErrorClass.property, e.outcome.access_error.class);
    try testing.expectEqual(types.ErrorCode.invalid_array_index, e.outcome.access_error.code);
    e = (try els.next()).?;
    try testing.expectEqual(@as(?u32, 1), e.array_index);
    try testing.expectEqual(types.ErrorClass.property, e.outcome.access_error.class);
    try testing.expectEqual(types.ErrorCode.property_is_not_an_array, e.outcome.access_error.code);
    // `all` lists every property whole: the index is not applied to any of them.
    var n: usize = 0;
    while (try els.next()) |w| : (n += 1) {
        try testing.expectEqual(@as(?u32, null), w.array_index);
        try testing.expect(w.outcome == .value);
        if (w.property == .object_list) try testing.expectEqualSlices(u8, big.list[0..big.list_len], w.outcome.value);
    }
    try testing.expectEqual(@as(usize, 3), n);
}

test "mutBV ReadPropertyMultiple: an array the device cannot walk is a device operational_problem" {
    var rig: Rig = .{};
    rig.wire();
    const broken = [_]u8{ 0x75, 0x05, 0x00 }; // a string cut short
    var props = [_]Property{
        .{ .id = .object_identifier, .value = .{ .object_id = .{ .type = .device, .instance = 599 } } },
        .{ .id = .state_text, .value = .{ .raw = &broken } },
    };
    var objs = [_]Object{.{ .id = .{ .type = .device, .instance = 599 }, .properties = &props }};
    var dev = DefaultDevice.init(rig.device_ep.transport(), .{ .instance = 599 }, &objs);
    var c = client.DefaultClient.init(rig.client_ep.transport(), .{});
    _ = try c.readPropertyMultiple(rig.device_ep.address, &.{.{
        .object = .{ .type = .device, .instance = 599 },
        .properties = &.{.{ .property = .state_text, .array_index = 1 }},
    }}, 0);
    _ = try dev.poll(0);
    const ev = try c.poll(1);
    var it = service.RpmAckIterator.init(ev.complex_ack.data);
    var els = (try it.next()).?.results();
    const e = (try els.next()).?;
    try testing.expectEqual(@as(?u32, 1), e.array_index);
    try testing.expectEqual(types.ErrorClass.device, e.outcome.access_error.class);
    try testing.expectEqual(types.ErrorCode.operational_problem, e.outcome.access_error.code);
}
