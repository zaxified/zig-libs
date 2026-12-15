// SPDX-License-Identifier: MIT

//! **Clause 15/16 — the services**, encoded and decoded on top of `tag`.
//!
//! Two conventions run through the whole file and are worth stating once:
//!
//! * **A "value" is never interpreted here.** `ReadProperty-ACK`'s
//!   `propertyValue`, `WriteProperty`'s value and a COV notification's values
//!   are `ABSTRACT-SYNTAX.&Type` in the standard: their datatype comes from the
//!   *property*, not from the wire, and only a device's own object model knows
//!   it. They are therefore handed back as the **raw tagged octets between the
//!   opening and closing brackets**, borrowed from the input, with
//!   `tag.Reader` available to walk them. Guessing a type from the tag alone
//!   is how a client ends up reading a two-element array as a scalar.
//! * **Optional parameters are `?T`, and their absence is meaningful.** A
//!   `SubscribeCOV` with neither `issueConfirmedNotifications` nor `lifetime`
//!   is a *cancellation*, not a subscription with defaults — so those two
//!   fields being optional is load-bearing, not tidiness.
//!
//! Nothing here allocates.

const std = @import("std");
const types = @import("types.zig");
const tag = @import("tag.zig");

pub const Error = tag.Error || error{
    /// A mandatory parameter is missing, or one appeared that the service does
    /// not define.
    MissingParameter,
    /// A parameter is present but impossible: a device instance above 2^22-1,
    /// a priority outside 1..16, or a wire integer too wide for the field it
    /// would land in (see `narrow`).
    InvalidParameter,
};

const ObjectId = tag.ObjectId;
const PropertyIdentifier = types.PropertyIdentifier;

/// The maximum BACnet device instance number (2^22 - 1). Instance
/// `4194303` is reserved for an unconfigured device and is also what a
/// `Who-Is` uses as its "no upper bound" sentinel.
pub const max_instance: u32 = 0x3FFFFF;

/// Narrows a **wire-supplied** integer to the width of the field it lands in,
/// refusing a value that does not fit instead of truncating it.
///
/// Every conversion in this file of a decoded 64-bit wire integer to a
/// narrower field goes through here. A bare `@intCast` is wrong twice over:
/// in Debug/ReleaseSafe it *panics*, so an unauthenticated 14-octet datagram
/// kills the device; in ReleaseFast it *silently wraps*, so a peer asking for
/// array index 2^32 is served index 0 — which in BACnet is not the first
/// element but the array's **length**, an entirely different read.
///
/// `error.InvalidParameter` is the same answer the hand-guarded sites already
/// give (`WhoIs.decode`, `IAm.decode`, `WriteProperty`'s priority), so the
/// reject path a peer sees does not depend on which parameter was oversized.
fn narrow(comptime T: type, v: anytype) Error!T {
    const V = @TypeOf(v);
    if (@typeInfo(V).int.signedness == .signed and v < std.math.minInt(T)) {
        return error.InvalidParameter;
    }
    if (v > std.math.maxInt(T)) return error.InvalidParameter;
    return @intCast(v);
}

// ── Who-Is / I-Am (clause 16.10, 16.11) ────────────────────────────────────

/// `Who-Is` — the discovery broadcast. With no limits it asks every device on
/// the internetwork to answer; with limits it asks only devices whose instance
/// falls in `[low, high]`. Both limits are present or both absent; one alone
/// is malformed.
pub const WhoIs = struct {
    low: ?u32 = null,
    high: ?u32 = null,

    pub fn encode(self: WhoIs, w: *tag.Writer) Error!void {
        if ((self.low == null) != (self.high == null)) return error.InvalidParameter;
        const lo = self.low orelse return;
        const hi = self.high.?;
        if (lo > max_instance or hi > max_instance) return error.InvalidParameter;
        try w.ctxUnsigned(0, lo);
        try w.ctxUnsigned(1, hi);
    }

    pub fn decode(data: []const u8) Error!WhoIs {
        var r = tag.Reader.init(data);
        if (r.atEnd()) return .{};
        const lo = try r.ctxUnsigned(0);
        const hi = try r.ctxUnsigned(1);
        if (lo > max_instance or hi > max_instance) return error.InvalidParameter;
        return .{ .low = @intCast(lo), .high = @intCast(hi) };
    }

    /// True when `instance` should answer this Who-Is.
    pub fn matches(self: WhoIs, instance: u32) bool {
        const lo = self.low orelse return true;
        return instance >= lo and instance <= (self.high orelse max_instance);
    }
};

/// `I-Am` — the answer to Who-Is, and also what a device broadcasts when it
/// restarts. All four parameters are **application**-tagged (no context tags),
/// which is unusual enough to be worth noticing when reading the wire.
pub const IAm = struct {
    device: ObjectId,
    max_apdu_accepted: u32,
    segmentation: types.Segmentation,
    vendor_id: u16,

    pub fn encode(self: IAm, w: *tag.Writer) Error!void {
        try w.appObjectId(self.device);
        try w.appUnsigned(self.max_apdu_accepted);
        try w.appEnumerated(@backingInt(self.segmentation));
        try w.appUnsigned(self.vendor_id);
    }

    pub fn decode(data: []const u8) Error!IAm {
        var r = tag.Reader.init(data);
        const oid = (try r.expectApp(.object_identifier)).object_identifier;
        const max_apdu = (try r.expectApp(.unsigned)).unsigned;
        const seg = (try r.expectApp(.enumerated)).enumerated;
        const vendor = (try r.expectApp(.unsigned)).unsigned;
        if (max_apdu > std.math.maxInt(u32)) return error.InvalidParameter;
        if (seg > std.math.maxInt(u8)) return error.InvalidParameter;
        if (vendor > std.math.maxInt(u16)) return error.InvalidParameter;
        return .{
            .device = oid,
            .max_apdu_accepted = @intCast(max_apdu),
            .segmentation = @fromBackingInt(@intCast(@as(u8, @intCast(seg)))),
            .vendor_id = @intCast(vendor),
        };
    }
};

// ── Who-Has / I-Have (clause 16.9, 16.8) ───────────────────────────────────

/// `Who-Has` — "which device holds this object?", by identifier or by name.
pub const WhoHas = struct {
    low: ?u32 = null,
    high: ?u32 = null,
    target: Target,

    pub const Target = union(enum) {
        /// Context tag 2.
        object_id: ObjectId,
        /// Context tag 3, with the character-string encoding octet.
        object_name: []const u8,
    };

    pub fn encode(self: WhoHas, w: *tag.Writer) Error!void {
        if ((self.low == null) != (self.high == null)) return error.InvalidParameter;
        if (self.low) |lo| {
            try w.ctxUnsigned(0, lo);
            try w.ctxUnsigned(1, self.high.?);
        }
        switch (self.target) {
            .object_id => |o| try w.ctxObjectId(2, o),
            .object_name => |n| try w.ctxString(3, n),
        }
    }

    pub fn decode(data: []const u8) Error!WhoHas {
        var r = tag.Reader.init(data);
        var out: WhoHas = .{ .target = .{ .object_id = .{ .type = .device, .instance = 0 } } };
        var t = try r.peek();
        if (t.isContext(0)) {
            out.low = try narrow(u32, try r.ctxUnsigned(0));
            out.high = try narrow(u32, try r.ctxUnsigned(1));
            t = try r.peek();
        }
        if (t.isContext(2)) {
            out.target = .{ .object_id = try r.ctxObjectId(2) };
        } else if (t.isContext(3)) {
            out.target = .{ .object_name = (try r.ctxString(3)).bytes };
        } else return error.MissingParameter;
        return out;
    }
};

/// `I-Have` — the answer to Who-Has. Application-tagged like `I-Am`.
pub const IHave = struct {
    device: ObjectId,
    object: ObjectId,
    object_name: []const u8,

    pub fn encode(self: IHave, w: *tag.Writer) Error!void {
        try w.appObjectId(self.device);
        try w.appObjectId(self.object);
        try w.appString(self.object_name);
    }

    pub fn decode(data: []const u8) Error!IHave {
        var r = tag.Reader.init(data);
        return .{
            .device = (try r.expectApp(.object_identifier)).object_identifier,
            .object = (try r.expectApp(.object_identifier)).object_identifier,
            .object_name = (try r.expectApp(.character_string)).character_string.bytes,
        };
    }
};

// ── ReadProperty (clause 15.5) ─────────────────────────────────────────────

/// `ReadProperty` request: object, property, and an optional array index.
/// **Array index 0 is not "the first element"** — it is the array's *length*,
/// which is why the index is `?u32` and not a `u32` defaulting to zero.
pub const ReadProperty = struct {
    object: ObjectId,
    property: PropertyIdentifier,
    array_index: ?u32 = null,

    pub fn encode(self: ReadProperty, w: *tag.Writer) Error!void {
        try w.ctxObjectId(0, self.object);
        try w.ctxEnumerated(1, @backingInt(self.property));
        if (self.array_index) |i| try w.ctxUnsigned(2, i);
    }

    pub fn decode(data: []const u8) Error!ReadProperty {
        var r = tag.Reader.init(data);
        const obj = try r.ctxObjectId(0);
        const prop: PropertyIdentifier = @fromBackingInt(@intCast(try r.ctxEnumerated(1)));
        var idx: ?u32 = null;
        if (!r.atEnd()) {
            const t = try r.peek();
            if (t.isContext(2)) idx = try narrow(u32, try r.ctxUnsigned(2));
        }
        return .{ .object = obj, .property = prop, .array_index = idx };
    }
};

/// `ReadProperty-ACK`. `value` is the raw tagged block between `[3]` and
/// `]3` — see the note at the top of this file about why it is not decoded.
pub const ReadPropertyAck = struct {
    object: ObjectId,
    property: PropertyIdentifier,
    array_index: ?u32 = null,
    value: []const u8,

    pub fn encode(self: ReadPropertyAck, w: *tag.Writer) Error!void {
        try w.ctxObjectId(0, self.object);
        try w.ctxEnumerated(1, @backingInt(self.property));
        if (self.array_index) |i| try w.ctxUnsigned(2, i);
        try w.open(3);
        try w.raw(self.value);
        try w.close(3);
    }

    pub fn decode(data: []const u8) Error!ReadPropertyAck {
        var r = tag.Reader.init(data);
        const obj = try r.ctxObjectId(0);
        const prop: PropertyIdentifier = @fromBackingInt(@intCast(try r.ctxEnumerated(1)));
        var idx: ?u32 = null;
        var t = try r.peek();
        if (t.isContext(2)) {
            idx = try narrow(u32, try r.ctxUnsigned(2));
            t = try r.peek();
        }
        return .{
            .object = obj,
            .property = prop,
            .array_index = idx,
            .value = try r.openedBlock(3),
        };
    }

    /// The value as a single application-tagged datum, for the common case of
    /// a scalar property. `error.UnexpectedTag` when the block holds something
    /// richer (a list, a constructed type) — which is the right answer, not a
    /// reason to reach into `value` blindly.
    pub fn scalar(self: ReadPropertyAck) Error!tag.Value {
        var r = tag.Reader.init(self.value);
        const v = try r.appValue();
        if (!r.atEnd()) return error.UnexpectedTag;
        return v;
    }
};

// ── WriteProperty (clause 15.9) ────────────────────────────────────────────

/// `WriteProperty`. Two things make this service more than a mirror of
/// ReadProperty:
///
/// * **`priority`** selects a slot in the object's 16-element *priority
///   array*. 1 is highest (manual life safety), 16 lowest; 8 is the
///   conventional "manual operator" level. Absent means "write the
///   relinquish-default level".
/// * **Writing `Null` at a priority does not write null** — it *relinquishes*
///   that slot, letting the next-lower priority take over. That is why
///   `relinquish()` exists as its own constructor: it is a different
///   operation with the same encoding.
pub const WriteProperty = struct {
    object: ObjectId,
    property: PropertyIdentifier,
    array_index: ?u32 = null,
    /// Raw tagged octets for the `[3] ... ]3` block.
    value: []const u8,
    priority: ?u8 = null,

    /// A write that gives up control of `priority`, letting the next-lower
    /// priority (ultimately `relinquish_default`) drive the output.
    pub fn relinquish(object: ObjectId, property: PropertyIdentifier, priority: u8) WriteProperty {
        return .{
            .object = object,
            .property = property,
            // The application-tagged Null primitive: one octet, 0x00.
            .value = &[_]u8{0x00},
            .priority = priority,
        };
    }

    pub fn encode(self: WriteProperty, w: *tag.Writer) Error!void {
        if (self.priority) |p| {
            if (p < 1 or p > 16) return error.InvalidParameter;
        }
        try w.ctxObjectId(0, self.object);
        try w.ctxEnumerated(1, @backingInt(self.property));
        if (self.array_index) |i| try w.ctxUnsigned(2, i);
        try w.open(3);
        try w.raw(self.value);
        try w.close(3);
        if (self.priority) |p| try w.ctxUnsigned(4, p);
    }

    pub fn decode(data: []const u8) Error!WriteProperty {
        var r = tag.Reader.init(data);
        const obj = try r.ctxObjectId(0);
        const prop: PropertyIdentifier = @fromBackingInt(@intCast(try r.ctxEnumerated(1)));
        var idx: ?u32 = null;
        var t = try r.peek();
        if (t.isContext(2)) {
            idx = try narrow(u32, try r.ctxUnsigned(2));
        }
        const value = try r.openedBlock(3);
        var prio: ?u8 = null;
        if (!r.atEnd()) {
            t = try r.peek();
            if (t.isContext(4)) {
                const p = try r.ctxUnsigned(4);
                if (p < 1 or p > 16) return error.InvalidParameter;
                prio = @intCast(p);
            }
        }
        return .{
            .object = obj,
            .property = prop,
            .array_index = idx,
            .value = value,
            .priority = prio,
        };
    }

    /// True when this write relinquishes rather than sets: the value block is
    /// a single application `Null`.
    pub fn isRelinquish(self: WriteProperty) bool {
        return self.value.len == 1 and self.value[0] == 0x00;
    }
};

// ── WritePropertyMultiple (clause 15.10) ────────────────────────────────────
//
// The request is a sequence of (object, [property values]); like RPM it is
// modelled as a builder and an iterator so nothing allocates. A property value
// is `BACnetPropertyValue`: property [0], array index [1] optional, value [2]
// (an opened block, opaque here), priority [3] optional.

/// One `BACnetPropertyValue` of a `WritePropertyMultiple` request.
pub const PropertyWrite = struct {
    property: PropertyIdentifier,
    array_index: ?u32 = null,
    /// Raw tagged octets of the `[2] ... ]2` block.
    value: []const u8,
    priority: ?u8 = null,

    /// A write that relinquishes `priority` (the value is an application Null).
    pub fn isRelinquish(self: PropertyWrite) bool {
        return self.value.len == 1 and self.value[0] == 0x00;
    }
};

/// Builds a `WritePropertyMultiple` request into a `tag.Writer`.
pub const WpmRequestBuilder = struct {
    w: *tag.Writer,
    open_spec: bool = false,

    pub fn init(w: *tag.Writer) WpmRequestBuilder {
        return .{ .w = w };
    }

    /// Starts a new write-access specification for `object`.
    pub fn object(self: *WpmRequestBuilder, oid: ObjectId) Error!void {
        if (self.open_spec) try self.endObject();
        try self.w.ctxObjectId(0, oid);
        try self.w.open(1);
        self.open_spec = true;
    }

    /// Adds a property value to the current specification.
    pub fn property(self: *WpmRequestBuilder, pw: PropertyWrite) Error!void {
        if (!self.open_spec) return error.MissingParameter;
        if (pw.priority) |p| {
            if (p < 1 or p > 16) return error.InvalidParameter;
        }
        try self.w.ctxEnumerated(0, @backingInt(pw.property));
        if (pw.array_index) |i| try self.w.ctxUnsigned(1, i);
        try self.w.open(2);
        try self.w.raw(pw.value);
        try self.w.close(2);
        if (pw.priority) |p| try self.w.ctxUnsigned(3, p);
    }

    fn endObject(self: *WpmRequestBuilder) Error!void {
        try self.w.close(1);
        self.open_spec = false;
    }

    /// Closes the last specification; call it before the request is sent.
    pub fn finish(self: *WpmRequestBuilder) Error!void {
        if (self.open_spec) try self.endObject();
    }
};

/// Walks the write-access specifications of a `WritePropertyMultiple` request.
pub const WpmRequestIterator = struct {
    r: tag.Reader,

    pub fn init(data: []const u8) WpmRequestIterator {
        return .{ .r = tag.Reader.init(data) };
    }

    pub const Spec = struct {
        object: ObjectId,
        /// Raw octets of the `[1] ... ]1` block; walk with `writes`.
        values: []const u8,

        pub fn writes(self: Spec) PropertyWriteIterator {
            return .{ .r = tag.Reader.init(self.values) };
        }
    };

    pub fn next(self: *WpmRequestIterator) Error!?Spec {
        if (self.r.atEnd()) return null;
        const oid = try self.r.ctxObjectId(0);
        const block = try self.r.openedBlock(1);
        // A specification with no property values is not valid (the list is
        // `SEQUENCE OF`, one or more).
        if (block.len == 0) return error.MissingParameter;
        return .{ .object = oid, .values = block };
    }
};

pub const PropertyWriteIterator = struct {
    r: tag.Reader,

    pub fn next(self: *PropertyWriteIterator) Error!?PropertyWrite {
        if (self.r.atEnd()) return null;
        const prop: PropertyIdentifier = @fromBackingInt(@intCast(try self.r.ctxEnumerated(0)));
        var idx: ?u32 = null;
        var t = try self.r.peek();
        if (t.isContext(1)) idx = try narrow(u32, try self.r.ctxUnsigned(1));
        const value = try self.r.openedBlock(2);
        var prio: ?u8 = null;
        if (!self.r.atEnd()) {
            t = try self.r.peek();
            if (t.isContext(3)) {
                const p = try self.r.ctxUnsigned(3);
                if (p < 1 or p > 16) return error.InvalidParameter;
                prio = @intCast(p);
            }
        }
        return .{ .property = prop, .array_index = idx, .value = value, .priority = prio };
    }
};

/// The `Error` PDU's extra octets for a failed `WritePropertyMultiple`
/// (`firstFailedWriteAttempt [1]`, a `BACnetObjectPropertyReference`).
pub fn encodeFirstFailedWrite(w: *tag.Writer, object: ObjectId, property: PropertyIdentifier, array_index: ?u32) Error!void {
    try w.open(1);
    try w.ctxObjectId(0, object);
    try w.ctxEnumerated(1, @backingInt(property));
    if (array_index) |i| try w.ctxUnsigned(2, i);
    try w.close(1);
}

/// What `encodeFirstFailedWrite` wrote.
pub const FirstFailedWrite = struct {
    object: ObjectId,
    property: PropertyIdentifier,
    array_index: ?u32 = null,

    pub fn decode(extra: []const u8) Error!FirstFailedWrite {
        var r = tag.Reader.init(extra);
        const block = try r.openedBlock(1);
        var b = tag.Reader.init(block);
        const obj = try b.ctxObjectId(0);
        const prop: PropertyIdentifier = @fromBackingInt(@intCast(try b.ctxEnumerated(1)));
        var idx: ?u32 = null;
        if (!b.atEnd()) idx = try narrow(u32, try b.ctxUnsigned(2));
        return .{ .object = obj, .property = prop, .array_index = idx };
    }
};

// ── DeviceCommunicationControl (15.4), ReinitializeDevice (16.4) ────────────

/// The `enable-disable` choice of `DeviceCommunicationControl`.
pub const CommunicationState = enum(u8) {
    /// Respond and initiate normally.
    enable = 0,
    /// Respond to nothing but `DeviceCommunicationControl` and
    /// `ReinitializeDevice`; initiate nothing.
    disable = 1,
    /// Respond normally, initiate nothing (no I-Am, no COV notification).
    disable_initiation = 2,
};

fn decodePassword(r: *tag.Reader, n: u32) Error!?[]const u8 {
    if (r.atEnd()) return null;
    const t = try r.peek();
    if (!t.isContext(n)) return null;
    const cs = try r.ctxString(n);
    // CharacterString (SIZE (1..20)); a password is compared as UTF-8.
    const pw = cs.asUtf8() orelse return error.InvalidValue;
    if (pw.len < 1 or pw.len > 20) return error.InvalidValue;
    return pw;
}

fn encodePassword(w: *tag.Writer, n: u32, password: ?[]const u8) Error!void {
    const pw = password orelse return;
    if (pw.len < 1 or pw.len > 20) return error.InvalidParameter;
    try w.ctxString(n, pw);
}

/// `DeviceCommunicationControl-Request`: `timeDuration [0]` minutes
/// (optional; absent means until further notice, and is not allowed together
/// with `enable`), `enable-disable [1]`, `password [2]` (1..20 characters).
pub const DeviceCommunicationControl = struct {
    duration_minutes: ?u16 = null,
    state: CommunicationState,
    password: ?[]const u8 = null,

    // secret-api-ok: self holds the password as a borrowed slice; ctxString copies it straight into the caller's writer (BACnet carries it in clear on the wire)
    pub fn encode(self: DeviceCommunicationControl, w: *tag.Writer) Error!void {
        if (self.duration_minutes) |d| try w.ctxUnsigned(0, d);
        try w.ctxEnumerated(1, @backingInt(self.state));
        try encodePassword(w, 2, self.password);
    }

    pub fn decode(data: []const u8) Error!DeviceCommunicationControl {
        var r = tag.Reader.init(data);
        var dur: ?u16 = null;
        const t = try r.peek();
        if (t.isContext(0)) dur = try narrow(u16, try r.ctxUnsigned(0));
        const st = try r.ctxEnumerated(1);
        if (st > 2) return error.InvalidValue;
        const pw = try decodePassword(&r, 2);
        if (!r.atEnd()) return error.InvalidParameter;
        return .{ .duration_minutes = dur, .state = @fromBackingInt(@intCast(st)), .password = pw };
    }
};

/// `BACnetReinitializedStateOfDevice` (clause 16.4).
pub const ReinitializedState = enum(u8) {
    coldstart = 0,
    warmstart = 1,
    start_backup = 2,
    end_backup = 3,
    start_restore = 4,
    end_restore = 5,
    abort_restore = 6,
    activate_changes = 7,
};

/// `ReinitializeDevice-Request`: `reinitialized-state-of-device [0]`,
/// `password [1]` (1..20 characters).
pub const ReinitializeDevice = struct {
    state: ReinitializedState,
    password: ?[]const u8 = null,

    // secret-api-ok: self holds the password as a borrowed slice; ctxString copies it straight into the caller's writer (BACnet carries it in clear on the wire)
    pub fn encode(self: ReinitializeDevice, w: *tag.Writer) Error!void {
        try w.ctxEnumerated(0, @backingInt(self.state));
        try encodePassword(w, 1, self.password);
    }

    pub fn decode(data: []const u8) Error!ReinitializeDevice {
        var r = tag.Reader.init(data);
        const st = try r.ctxEnumerated(0);
        if (st > 7) return error.InvalidValue;
        const pw = try decodePassword(&r, 1);
        if (!r.atEnd()) return error.InvalidParameter;
        return .{ .state = @fromBackingInt(@intCast(st)), .password = pw };
    }
};

// ── TimeSynchronization (16.7), UTCTimeSynchronization (16.8) ───────────────

/// The request of both `TimeSynchronization` and `UTCTimeSynchronization`
/// (unconfirmed): one `BACnetDateTime`, local or UTC by the service choice.
pub const TimeSynchronization = struct {
    time: DateTime,

    pub fn encode(self: TimeSynchronization, w: *tag.Writer) Error!void {
        try self.time.encode(w);
    }

    pub fn decode(data: []const u8) Error!TimeSynchronization {
        var r = tag.Reader.init(data);
        const dt = try DateTime.decodeFrom(&r);
        if (!r.atEnd()) return error.InvalidParameter;
        return .{ .time = dt };
    }
};

// ── ReadPropertyMultiple (clause 15.7) ─────────────────────────────────────
//
// The list-of-lists shape is what makes RPM awkward: a request is a sequence
// of (object, [property references]) and the ACK is a sequence of
// (object, [(property, value-or-error)]). Both are modelled as builders +
// iterators rather than as slices of structs, so the whole thing stays
// allocation-free and borrows from the caller's buffer.

/// One property reference inside an RPM request: a property, optionally an
/// array index. `property` may be one of the three **special** identifiers
/// (`all`, `required`, `optional`), which stand for whole groups.
pub const PropertyReference = struct {
    property: PropertyIdentifier,
    array_index: ?u32 = null,
};

/// Builds a `ReadPropertyMultiple` request into a `tag.Writer`.
pub const RpmRequestBuilder = struct {
    w: *tag.Writer,
    open_spec: bool = false,

    pub fn init(w: *tag.Writer) RpmRequestBuilder {
        return .{ .w = w };
    }

    /// Starts a new read-access specification for `object`.
    pub fn object(self: *RpmRequestBuilder, oid: ObjectId) Error!void {
        if (self.open_spec) try self.endObject();
        try self.w.ctxObjectId(0, oid);
        try self.w.open(1);
        self.open_spec = true;
    }

    /// Adds a property reference to the current specification.
    pub fn property(self: *RpmRequestBuilder, ref: PropertyReference) Error!void {
        if (!self.open_spec) return error.MissingParameter;
        try self.w.ctxEnumerated(0, @backingInt(ref.property));
        if (ref.array_index) |i| try self.w.ctxUnsigned(1, i);
    }

    fn endObject(self: *RpmRequestBuilder) Error!void {
        try self.w.close(1);
        self.open_spec = false;
    }

    /// Closes the last specification. Must be called before the request is
    /// sent; forgetting it produces an unterminated constructed block, which
    /// the peer will reject.
    pub fn finish(self: *RpmRequestBuilder) Error!void {
        if (self.open_spec) try self.endObject();
    }
};

/// Walks the read-access specifications of an RPM request.
pub const RpmRequestIterator = struct {
    r: tag.Reader,

    pub fn init(data: []const u8) RpmRequestIterator {
        return .{ .r = tag.Reader.init(data) };
    }

    pub const Spec = struct {
        object: ObjectId,
        /// Raw octets of the `[1] ... ]1` block; walk with `properties`.
        references: []const u8,

        pub fn properties(self: Spec) PropertyReferenceIterator {
            return .{ .r = tag.Reader.init(self.references) };
        }
    };

    pub fn next(self: *RpmRequestIterator) Error!?Spec {
        if (self.r.atEnd()) return null;
        const oid = try self.r.ctxObjectId(0);
        return .{ .object = oid, .references = try self.r.openedBlock(1) };
    }
};

pub const PropertyReferenceIterator = struct {
    r: tag.Reader,

    pub fn next(self: *PropertyReferenceIterator) Error!?PropertyReference {
        if (self.r.atEnd()) return null;
        const prop: PropertyIdentifier = @fromBackingInt(@intCast(try self.r.ctxEnumerated(0)));
        var idx: ?u32 = null;
        if (!self.r.atEnd()) {
            const t = try self.r.peek();
            if (t.isContext(1)) idx = try narrow(u32, try self.r.ctxUnsigned(1));
        }
        return .{ .property = prop, .array_index = idx };
    }
};

/// Builds a `ReadPropertyMultiple-ACK`.
pub const RpmAckBuilder = struct {
    w: *tag.Writer,
    open_result: bool = false,

    pub fn init(w: *tag.Writer) RpmAckBuilder {
        return .{ .w = w };
    }

    pub fn object(self: *RpmAckBuilder, oid: ObjectId) Error!void {
        if (self.open_result) try self.endObject();
        try self.w.ctxObjectId(0, oid);
        try self.w.open(1);
        self.open_result = true;
    }

    /// A property that read successfully: `value` is raw tagged octets.
    pub fn value(
        self: *RpmAckBuilder,
        prop: PropertyIdentifier,
        array_index: ?u32,
        bytes: []const u8,
    ) Error!void {
        if (!self.open_result) return error.MissingParameter;
        try self.w.ctxEnumerated(2, @backingInt(prop));
        if (array_index) |i| try self.w.ctxUnsigned(3, i);
        try self.w.open(4);
        try self.w.raw(bytes);
        try self.w.close(4);
    }

    /// A property that failed. Per-property errors are the whole reason RPM
    /// exists: one unreadable property must not fail the other twenty.
    pub fn accessError(
        self: *RpmAckBuilder,
        prop: PropertyIdentifier,
        array_index: ?u32,
        class: types.ErrorClass,
        code: types.ErrorCode,
    ) Error!void {
        if (!self.open_result) return error.MissingParameter;
        try self.w.ctxEnumerated(2, @backingInt(prop));
        if (array_index) |i| try self.w.ctxUnsigned(3, i);
        try self.w.open(5);
        try self.w.appEnumerated(@backingInt(class));
        try self.w.appEnumerated(@backingInt(code));
        try self.w.close(5);
    }

    fn endObject(self: *RpmAckBuilder) Error!void {
        try self.w.close(1);
        self.open_result = false;
    }

    pub fn finish(self: *RpmAckBuilder) Error!void {
        if (self.open_result) try self.endObject();
    }
};

/// Walks the read-access results of an RPM ACK.
pub const RpmAckIterator = struct {
    r: tag.Reader,

    pub fn init(data: []const u8) RpmAckIterator {
        return .{ .r = tag.Reader.init(data) };
    }

    pub const Result = struct {
        object: ObjectId,
        /// Raw octets of the `[1] ... ]1` block; walk with `results`.
        elements: []const u8,

        pub fn results(self: Result) ResultElementIterator {
            return .{ .r = tag.Reader.init(self.elements) };
        }
    };

    pub fn next(self: *RpmAckIterator) Error!?Result {
        if (self.r.atEnd()) return null;
        const oid = try self.r.ctxObjectId(0);
        return .{ .object = oid, .elements = try self.r.openedBlock(1) };
    }
};

/// One (property, value-or-error) pair from an RPM ACK.
pub const ResultElement = struct {
    property: PropertyIdentifier,
    array_index: ?u32 = null,
    outcome: Outcome,

    pub const Outcome = union(enum) {
        /// Raw tagged octets between `[4]` and `]4`.
        value: []const u8,
        access_error: struct { class: types.ErrorClass, code: types.ErrorCode },
    };
};

pub const ResultElementIterator = struct {
    r: tag.Reader,

    pub fn next(self: *ResultElementIterator) Error!?ResultElement {
        if (self.r.atEnd()) return null;
        const prop: PropertyIdentifier = @fromBackingInt(@intCast(try self.r.ctxEnumerated(2)));
        var idx: ?u32 = null;
        var t = try self.r.peek();
        if (t.isContext(3)) {
            idx = try narrow(u32, try self.r.ctxUnsigned(3));
            t = try self.r.peek();
        }
        if (t.isOpening(4)) {
            return .{
                .property = prop,
                .array_index = idx,
                .outcome = .{ .value = try self.r.openedBlock(4) },
            };
        }
        if (t.isOpening(5)) {
            const body = try self.r.openedBlock(5);
            var er = tag.Reader.init(body);
            const class = (try er.expectApp(.enumerated)).enumerated;
            const code = (try er.expectApp(.enumerated)).enumerated;
            if (class > std.math.maxInt(u16) or code > std.math.maxInt(u16)) {
                return error.InvalidParameter;
            }
            return .{
                .property = prop,
                .array_index = idx,
                .outcome = .{ .access_error = .{
                    .class = @fromBackingInt(@intCast(@as(u16, @intCast(class)))),
                    .code = @fromBackingInt(@intCast(@as(u16, @intCast(code)))),
                } },
            };
        }
        return error.UnexpectedTag;
    }
};

// ── SubscribeCOV + notifications (clause 13.14, 13.1, 13.2) ────────────────

/// `SubscribeCOV`. The **cancellation** form omits both
/// `issueConfirmedNotifications` and `lifetime`; sending either one turns it
/// back into a subscription, so they move together.
pub const SubscribeCov = struct {
    /// The subscriber's handle for this subscription. It comes back in every
    /// notification, which is how one client distinguishes its subscriptions.
    process_id: u32,
    object: ObjectId,
    /// Null = this is a cancellation.
    confirmed: ?bool = null,
    /// Seconds. 0 means "indefinite" (until cancelled or the device restarts);
    /// null means this is a cancellation.
    lifetime: ?u32 = null,

    pub fn cancel(process_id: u32, object: ObjectId) SubscribeCov {
        return .{ .process_id = process_id, .object = object };
    }

    pub fn isCancellation(self: SubscribeCov) bool {
        return self.confirmed == null and self.lifetime == null;
    }

    pub fn encode(self: SubscribeCov, w: *tag.Writer) Error!void {
        if ((self.confirmed == null) != (self.lifetime == null)) return error.InvalidParameter;
        try w.ctxUnsigned(0, self.process_id);
        try w.ctxObjectId(1, self.object);
        if (self.confirmed) |c| {
            try w.ctxBool(2, c);
            try w.ctxUnsigned(3, self.lifetime.?);
        }
    }

    pub fn decode(data: []const u8) Error!SubscribeCov {
        var r = tag.Reader.init(data);
        const pid = try r.ctxUnsigned(0);
        const obj = try r.ctxObjectId(1);
        if (r.atEnd()) {
            return .{ .process_id = try narrow(u32, pid), .object = obj };
        }
        const c = try r.ctxBool(2);
        const lt = try r.ctxUnsigned(3);
        return .{
            .process_id = try narrow(u32, pid),
            .object = obj,
            .confirmed = c,
            .lifetime = try narrow(u32, lt),
        };
    }
};

/// One `(property, value)` pair inside a COV notification's list.
pub const CovValue = struct {
    property: PropertyIdentifier,
    array_index: ?u32 = null,
    /// Raw tagged octets between `[2]` and `]2`.
    value: []const u8,
    priority: ?u8 = null,
};

/// A COV notification. Confirmed and unconfirmed forms have **identical**
/// parameters; only the APDU type and service choice differ, so one struct
/// covers both.
pub const CovNotification = struct {
    process_id: u32,
    initiating_device: ObjectId,
    monitored_object: ObjectId,
    /// Seconds left on the subscription. 0 for an indefinite one.
    time_remaining: u32,
    /// Raw octets of the `[4] ... ]4` list block; walk with `values`.
    values_block: []const u8,

    pub fn values(self: CovNotification) CovValueIterator {
        return .{ .r = tag.Reader.init(self.values_block) };
    }

    pub fn decode(data: []const u8) Error!CovNotification {
        var r = tag.Reader.init(data);
        return .{
            .process_id = try narrow(u32, try r.ctxUnsigned(0)),
            .initiating_device = try r.ctxObjectId(1),
            .monitored_object = try r.ctxObjectId(2),
            .time_remaining = try narrow(u32, try r.ctxUnsigned(3)),
            .values_block = try r.openedBlock(4),
        };
    }

    pub fn encode(self: CovNotification, w: *tag.Writer) Error!void {
        try w.ctxUnsigned(0, self.process_id);
        try w.ctxObjectId(1, self.initiating_device);
        try w.ctxObjectId(2, self.monitored_object);
        try w.ctxUnsigned(3, self.time_remaining);
        try w.open(4);
        try w.raw(self.values_block);
        try w.close(4);
    }
};

pub const CovValueIterator = struct {
    r: tag.Reader,

    pub fn next(self: *CovValueIterator) Error!?CovValue {
        if (self.r.atEnd()) return null;
        const prop: PropertyIdentifier = @fromBackingInt(@intCast(try self.r.ctxEnumerated(0)));
        var idx: ?u32 = null;
        var t = try self.r.peek();
        if (t.isContext(1)) {
            idx = try narrow(u32, try self.r.ctxUnsigned(1));
            t = try self.r.peek();
        }
        const value = try self.r.openedBlock(2);
        var prio: ?u8 = null;
        if (!self.r.atEnd()) {
            t = try self.r.peek();
            if (t.isContext(3)) prio = try narrow(u8, try self.r.ctxUnsigned(3));
        }
        return .{ .property = prop, .array_index = idx, .value = value, .priority = prio };
    }
};

/// Writes one `(property, value)` pair into a COV notification's list block.
pub fn writeCovValue(w: *tag.Writer, v: CovValue) Error!void {
    try w.ctxEnumerated(0, @backingInt(v.property));
    if (v.array_index) |i| try w.ctxUnsigned(1, i);
    try w.open(2);
    try w.raw(v.value);
    try w.close(2);
    if (v.priority) |p| try w.ctxUnsigned(3, p);
}

// ── ReadRange (clause 15.8) ────────────────────────────────────────────────

/// `ReadRange` — pulls a slice of a list property, which is how trend-log and
/// event-log buffers are read without asking for megabytes at once. The range
/// selector is a CHOICE of three constructed alternatives, distinguished by
/// their context tag number (3, 6 or 7); omitting it reads everything.
pub const ReadRange = struct {
    object: ObjectId,
    property: PropertyIdentifier,
    array_index: ?u32 = null,
    range: ?Range = null,

    pub const Range = union(enum) {
        /// `[3]` — start at a 1-based index; a negative count reads backwards.
        by_position: struct { reference_index: u32, count: i32 },
        /// `[6]` — start at a timestamp.
        by_time: struct { time: DateTime, count: i32 },
        /// `[7]` — start at a log record's sequence number.
        by_sequence: struct { sequence_number: u32, count: i32 },
    };

    pub fn encode(self: ReadRange, w: *tag.Writer) Error!void {
        try w.ctxObjectId(0, self.object);
        try w.ctxEnumerated(1, @backingInt(self.property));
        if (self.array_index) |i| try w.ctxUnsigned(2, i);
        const range = self.range orelse return;
        switch (range) {
            .by_position => |p| {
                try w.open(3);
                try w.appUnsigned(p.reference_index);
                try w.appSigned(p.count);
                try w.close(3);
            },
            .by_time => |t| {
                try w.open(6);
                try t.time.encode(w);
                try w.appSigned(t.count);
                try w.close(6);
            },
            .by_sequence => |s| {
                try w.open(7);
                try w.appUnsigned(s.sequence_number);
                try w.appSigned(s.count);
                try w.close(7);
            },
        }
    }

    pub fn decode(data: []const u8) Error!ReadRange {
        var r = tag.Reader.init(data);
        const obj = try r.ctxObjectId(0);
        const prop: PropertyIdentifier = @fromBackingInt(@intCast(try r.ctxEnumerated(1)));
        var idx: ?u32 = null;
        var out: ReadRange = .{ .object = obj, .property = prop };
        if (r.atEnd()) return out;
        var t = try r.peek();
        if (t.isContext(2)) {
            idx = try narrow(u32, try r.ctxUnsigned(2));
            out.array_index = idx;
            if (r.atEnd()) return out;
            t = try r.peek();
        }
        if (t.isOpening(3)) {
            const body = try r.openedBlock(3);
            var br = tag.Reader.init(body);
            const ref = (try br.expectApp(.unsigned)).unsigned;
            const count = (try br.expectApp(.signed)).signed;
            out.range = .{ .by_position = .{
                .reference_index = try narrow(u32, ref),
                .count = try narrow(i32, count),
            } };
        } else if (t.isOpening(7)) {
            const body = try r.openedBlock(7);
            var br = tag.Reader.init(body);
            const seq = (try br.expectApp(.unsigned)).unsigned;
            const count = (try br.expectApp(.signed)).signed;
            out.range = .{ .by_sequence = .{
                .sequence_number = try narrow(u32, seq),
                .count = try narrow(i32, count),
            } };
        } else if (t.isOpening(6)) {
            const body = try r.openedBlock(6);
            var br = tag.Reader.init(body);
            const dt = try DateTime.decodeFrom(&br);
            const count = (try br.expectApp(.signed)).signed;
            out.range = .{ .by_time = .{ .time = dt, .count = try narrow(i32, count) } };
        }
        return out;
    }
};

/// `BACnetDateTime` (clause 21) — a Date immediately followed by a Time, both
/// application-tagged. It is a *sequence*, not a constructed block, so there
/// are no brackets around it.
pub const DateTime = struct {
    date: tag.Date,
    time: tag.Time,

    pub fn encode(self: DateTime, w: *tag.Writer) Error!void {
        try w.appDate(self.date);
        try w.appTime(self.time);
    }

    pub fn decodeFrom(r: *tag.Reader) Error!DateTime {
        return .{
            .date = (try r.expectApp(.date)).date,
            .time = (try r.expectApp(.time)).time,
        };
    }
};

// ── tests ───────────────────────────────────────────────────────────────────

const testing = std.testing;

const testkit = @import("testkit");
const hex = testkit.hex.literal;

fn enc(svc: anytype, buf: []u8) ![]const u8 {
    var w = tag.Writer.init(buf);
    try svc.encode(&w);
    return w.written();
}

test "Who-Is: unbounded, ranged and single" {
    var buf: [32]u8 = undefined;

    try testing.expectEqualSlices(u8, &.{}, try enc(WhoIs{}, &buf));
    try testing.expectEqualSlices(u8, &hex("09011964"), try enc(WhoIs{ .low = 1, .high = 100 }, &buf));
    try testing.expectEqualSlices(u8, &hex("0a02571a0257"), try enc(WhoIs{ .low = 599, .high = 599 }, &buf));
    try testing.expectEqualSlices(u8, &hex("09001b3fffff"), try enc(WhoIs{ .low = 0, .high = 4194303 }, &buf));

    const w = try WhoIs.decode(&hex("09011964"));
    try testing.expectEqual(@as(?u32, 1), w.low);
    try testing.expectEqual(@as(?u32, 100), w.high);
    try testing.expect(w.matches(1) and w.matches(100) and w.matches(50));
    try testing.expect(!w.matches(0) and !w.matches(101));

    const all = try WhoIs.decode(&.{});
    try testing.expect(all.matches(0) and all.matches(4194303));

    // One limit without the other is malformed on encode ...
    try testing.expectError(error.InvalidParameter, enc(WhoIs{ .low = 1 }, &buf));
    // ... and truncated on decode.
    try testing.expectError(error.Truncated, WhoIs.decode(&hex("0901")));
    try testing.expectError(error.InvalidParameter, enc(WhoIs{ .low = 0, .high = 4194304 }, &buf));
}

test "I-Am is entirely application-tagged" {
    var buf: [32]u8 = undefined;
    const iam: IAm = .{
        .device = .{ .type = .device, .instance = 599 },
        .max_apdu_accepted = 1476,
        .segmentation = .none,
        .vendor_id = 999,
    };
    try testing.expectEqualSlices(u8, &hex("c4020002572205c491032203e7"), try enc(iam, &buf));

    const back = try IAm.decode(&hex("c4020002572205c491032203e7"));
    try testing.expect(back.device.eql(iam.device));
    try testing.expectEqual(@as(u32, 1476), back.max_apdu_accepted);
    try testing.expectEqual(types.Segmentation.none, back.segmentation);
    try testing.expectEqual(@as(u16, 999), back.vendor_id);

    // An unconfigured device advertising segmentation.
    const seg = try IAm.decode(&hex("c4023fffff2201e09100210f"));
    try testing.expectEqual(tag.ObjectId.unconfigured_instance, seg.device.instance);
    try testing.expectEqual(types.Segmentation.both, seg.segmentation);
    try testing.expectEqual(@as(u16, 15), seg.vendor_id);

    // Context tags where application tags belong.
    try testing.expectError(error.UnexpectedTag, IAm.decode(&hex("0c02000257")));
}

test "Who-Has by name and by identifier; I-Have" {
    var buf: [64]u8 = undefined;
    try testing.expectEqualSlices(
        u8,
        &hex("3d0a005a4f4e452d54454d50"),
        try enc(WhoHas{ .target = .{ .object_name = "ZONE-TEMP" } }, &buf),
    );
    try testing.expectEqualSlices(
        u8,
        &hex("090119642c00000003"),
        try enc(WhoHas{
            .low = 1,
            .high = 100,
            .target = .{ .object_id = .{ .type = .analog_input, .instance = 3 } },
        }, &buf),
    );

    const byname = try WhoHas.decode(&hex("3d0a005a4f4e452d54454d50"));
    try testing.expectEqualStrings("ZONE-TEMP", byname.target.object_name);
    try testing.expectEqual(@as(?u32, null), byname.low);

    const byid = try WhoHas.decode(&hex("090119642c00000003"));
    try testing.expectEqual(@as(?u32, 1), byid.low);
    try testing.expect(byid.target.object_id.eql(.{ .type = .analog_input, .instance = 3 }));

    // Limits present, but the target is neither a `[2]` object id nor a `[3]`
    // name — the one case that is genuinely "missing a parameter" rather than
    // simply truncated.
    try testing.expectError(error.MissingParameter, WhoHas.decode(&hex("090119642100")));
    try testing.expectError(error.Truncated, WhoHas.decode(&hex("0901")));

    const ih: IHave = .{
        .device = .{ .type = .device, .instance = 599 },
        .object = .{ .type = .analog_input, .instance = 3 },
        .object_name = "ZONE-TEMP",
    };
    try testing.expectEqualSlices(
        u8,
        &hex("c402000257c400000003750a005a4f4e452d54454d50"),
        try enc(ih, &buf),
    );
    const ihb = try IHave.decode(&hex("c402000257c400000003750a005a4f4e452d54454d50"));
    try testing.expectEqualStrings("ZONE-TEMP", ihb.object_name);
}

test "ReadProperty request and ACK, with and without an array index" {
    var buf: [64]u8 = undefined;
    const rp: ReadProperty = .{
        .object = .{ .type = .analog_input, .instance = 5 },
        .property = .present_value,
    };
    try testing.expectEqualSlices(u8, &hex("0c000000051955"), try enc(rp, &buf));

    const rp2: ReadProperty = .{
        .object = .{ .type = .device, .instance = 599 },
        .property = .object_list,
        .array_index = 2,
    };
    try testing.expectEqualSlices(u8, &hex("0c02000257194c2902"), try enc(rp2, &buf));

    const back = try ReadProperty.decode(&hex("0c02000257194c2902"));
    try testing.expectEqual(PropertyIdentifier.object_list, back.property);
    try testing.expectEqual(@as(?u32, 2), back.array_index);

    // A proprietary property identifier (>= 512) is carried, not rejected.
    const prop = try ReadProperty.decode(&hex("0c008000011a0200"));
    try testing.expectEqual(@as(u32, 512), @backingInt(prop.property));
    try testing.expect(prop.property.isProprietary());

    // ACK: value block is handed back raw.
    const ack = try ReadPropertyAck.decode(&hex("0c000000051955" ++ "3e" ++ "4442910000" ++ "3f"));
    try testing.expect(ack.object.eql(.{ .type = .analog_input, .instance = 5 }));
    try testing.expectEqual(PropertyIdentifier.present_value, ack.property);
    try testing.expectEqualSlices(u8, &hex("4442910000"), ack.value);
    try testing.expectEqual(@as(f32, 72.5), (try ack.scalar()).real);

    var out: [64]u8 = undefined;
    try testing.expectEqualSlices(
        u8,
        &hex("0c0000000519553e44429100003f"),
        try enc(ack, &out),
    );

    // Array index 0 = "how long is the array", which is a real answer, not an
    // absent index.
    const len_ack = try ReadPropertyAck.decode(&hex("0c02000257194c29003e21043f"));
    try testing.expectEqual(@as(?u32, 0), len_ack.array_index);
    try testing.expectEqual(@as(u64, 4), (try len_ack.scalar()).unsigned);

    // A value block holding two data items is not a scalar.
    const multi = try ReadPropertyAck.decode(&hex("0c000000051955" ++ "3e" ++ "21012102" ++ "3f"));
    try testing.expectError(error.UnexpectedTag, multi.scalar());
}

test "WriteProperty: priority array and NULL relinquish" {
    var buf: [64]u8 = undefined;
    const wp: WriteProperty = .{
        .object = .{ .type = .analog_value, .instance = 1 },
        .property = .present_value,
        .value = &hex("4441a80000"),
    };
    try testing.expectEqualSlices(u8, &hex("0c0080000119553e4441a800003f"), try enc(wp, &buf));

    const wp2: WriteProperty = .{
        .object = .{ .type = .analog_output, .instance = 1 },
        .property = .present_value,
        .value = &hex("4441a80000"),
        .priority = 8,
    };
    try testing.expectEqualSlices(u8, &hex("0c0040000119553e4441a800003f4908"), try enc(wp2, &buf));

    // Relinquish: an application Null in the value block, at a priority.
    const rel = WriteProperty.relinquish(
        .{ .type = .analog_output, .instance = 1 },
        .present_value,
        8,
    );
    try testing.expectEqualSlices(u8, &hex("0c0040000119553e003f4908"), try enc(rel, &buf));
    try testing.expect(rel.isRelinquish());
    try testing.expect(!wp2.isRelinquish());

    const back = try WriteProperty.decode(&hex("0c0040000119553e003f4908"));
    try testing.expectEqual(@as(?u8, 8), back.priority);
    try testing.expect(back.isRelinquish());

    // Priorities outside 1..16 are refused on both sides.
    var bad = wp2;
    bad.priority = 0;
    try testing.expectError(error.InvalidParameter, enc(bad, &buf));
    bad.priority = 17;
    try testing.expectError(error.InvalidParameter, enc(bad, &buf));
    try testing.expectError(error.InvalidParameter, WriteProperty.decode(&hex("0c0040000119553e003f4911")));

    // A trailing tag that is not [4] is ignored, not refused: bacpypes3's
    // `APCISequence.decode` (apdu.py, the `TooManyArguments` check is commented
    // out) and its optional-element loop in `Sequence.decode` (constructeddata.py)
    // skip a context tag whose number is not the optional element's.
    const trail = try WriteProperty.decode(&hex("0c0040000119553e003f5908"));
    try testing.expectEqual(@as(?u8, null), trail.priority);
    try testing.expect(trail.isRelinquish());

    // With an array index.
    const idx = try WriteProperty.decode(&hex("0c02000257194c29033ec4000000093f"));
    try testing.expectEqual(@as(?u32, 3), idx.array_index);
    try testing.expectEqualSlices(u8, &hex("c400000009"), idx.value);
}

test "ReadPropertyMultiple: request builder and iterator" {
    var buf: [128]u8 = undefined;
    var w = tag.Writer.init(&buf);
    var b = RpmRequestBuilder.init(&w);
    try b.object(.{ .type = .analog_input, .instance = 5 });
    try b.property(.{ .property = .present_value });
    try b.property(.{ .property = .status_flags });
    try b.finish();
    try testing.expectEqualSlices(u8, &hex("0c000000051e0955096f1f"), w.written());

    var it = RpmRequestIterator.init(w.written());
    const spec = (try it.next()).?;
    try testing.expect(spec.object.eql(.{ .type = .analog_input, .instance = 5 }));
    var props = spec.properties();
    try testing.expectEqual(PropertyIdentifier.present_value, (try props.next()).?.property);
    try testing.expectEqual(PropertyIdentifier.status_flags, (try props.next()).?.property);
    try testing.expectEqual(@as(?PropertyReference, null), try props.next());
    try testing.expectEqual(@as(?RpmRequestIterator.Spec, null), try it.next());
}

test "ReadPropertyMultiple: the ALL / REQUIRED / OPTIONAL wildcards" {
    var buf: [128]u8 = undefined;
    var w = tag.Writer.init(&buf);
    var b = RpmRequestBuilder.init(&w);
    try b.object(.{ .type = .analog_input, .instance = 5 });
    try b.property(.{ .property = .all });
    try b.object(.{ .type = .device, .instance = 599 });
    try b.property(.{ .property = .required });
    try b.property(.{ .property = .optional });
    try b.finish();
    try testing.expectEqualSlices(
        u8,
        &hex("0c000000051e09081f0c020002571e096909501f"),
        w.written(),
    );

    var it = RpmRequestIterator.init(w.written());
    const first = (try it.next()).?;
    var p1 = first.properties();
    const wildcard = (try p1.next()).?;
    try testing.expect(wildcard.property.isSpecial());
    try testing.expectEqual(PropertyIdentifier.all, wildcard.property);

    const second = (try it.next()).?;
    try testing.expect(second.object.eql(.{ .type = .device, .instance = 599 }));
    var p2 = second.properties();
    try testing.expectEqual(PropertyIdentifier.required, (try p2.next()).?.property);
    try testing.expectEqual(PropertyIdentifier.optional, (try p2.next()).?.property);
    try testing.expectEqual(@as(?RpmRequestIterator.Spec, null), try it.next());

    // With an array index on the reference.
    var w2 = tag.Writer.init(&buf);
    var b2 = RpmRequestBuilder.init(&w2);
    try b2.object(.{ .type = .device, .instance = 599 });
    try b2.property(.{ .property = .object_list, .array_index = 1 });
    try b2.finish();
    try testing.expectEqualSlices(u8, &hex("0c020002571e094c19011f"), w2.written());
    var it2 = RpmRequestIterator.init(w2.written());
    var p3 = (try it2.next()).?.properties();
    const ref = (try p3.next()).?;
    try testing.expectEqual(@as(?u32, 1), ref.array_index);

    // A property added before any object is a programming error, not a
    // silently-misplaced tag.
    var w3 = tag.Writer.init(&buf);
    var b3 = RpmRequestBuilder.init(&w3);
    try testing.expectError(error.MissingParameter, b3.property(.{ .property = .all }));
}

test "ReadPropertyMultiple ACK: values and per-property errors side by side" {
    var buf: [128]u8 = undefined;
    var w = tag.Writer.init(&buf);
    var b = RpmAckBuilder.init(&w);
    try b.object(.{ .type = .analog_input, .instance = 5 });
    try b.value(.present_value, null, &hex("4442910000"));
    try b.value(.status_flags, null, &hex("820400"));
    try b.finish();
    try testing.expectEqualSlices(
        u8,
        &hex("0c000000051e29554e44429100004f296f4e8204004f1f"),
        w.written(),
    );

    var it = RpmAckIterator.init(w.written());
    const res = (try it.next()).?;
    var els = res.results();
    const e1 = (try els.next()).?;
    try testing.expectEqual(PropertyIdentifier.present_value, e1.property);
    try testing.expectEqualSlices(u8, &hex("4442910000"), e1.outcome.value);
    const e2 = (try els.next()).?;
    try testing.expectEqual(PropertyIdentifier.status_flags, e2.property);
    try testing.expectEqual(@as(?ResultElement, null), try els.next());

    // One failing property must not fail the rest.
    var w2 = tag.Writer.init(&buf);
    var b2 = RpmAckBuilder.init(&w2);
    try b2.object(.{ .type = .analog_input, .instance = 9 });
    try b2.accessError(.present_value, null, .object, .unknown_object);
    try b2.finish();
    try testing.expectEqualSlices(u8, &hex("0c000000091e29555e9101911f5f1f"), w2.written());

    var it2 = RpmAckIterator.init(w2.written());
    var els2 = (try it2.next()).?.results();
    const err_el = (try els2.next()).?;
    try testing.expectEqual(types.ErrorClass.object, err_el.outcome.access_error.class);
    try testing.expectEqual(types.ErrorCode.unknown_object, err_el.outcome.access_error.code);

    var w3 = tag.Writer.init(&buf);
    var b3 = RpmAckBuilder.init(&w3);
    try testing.expectError(error.MissingParameter, b3.value(.all, null, &.{}));
}

test "SubscribeCOV: subscription versus cancellation" {
    var buf: [64]u8 = undefined;
    const sub: SubscribeCov = .{
        .process_id = 7,
        .object = .{ .type = .analog_input, .instance = 5 },
        .confirmed = true,
        .lifetime = 300,
    };
    try testing.expectEqualSlices(u8, &hex("09071c0000000529013a012c"), try enc(sub, &buf));
    try testing.expect(!sub.isCancellation());

    const cancel = SubscribeCov.cancel(7, .{ .type = .analog_input, .instance = 5 });
    try testing.expectEqualSlices(u8, &hex("09071c00000005"), try enc(cancel, &buf));
    try testing.expect(cancel.isCancellation());

    // Unconfirmed, indefinite lifetime.
    const indef: SubscribeCov = .{
        .process_id = 7,
        .object = .{ .type = .analog_input, .instance = 5 },
        .confirmed = false,
        .lifetime = 0,
    };
    try testing.expectEqualSlices(u8, &hex("09071c0000000529003900"), try enc(indef, &buf));

    const back = try SubscribeCov.decode(&hex("09071c0000000529013a012c"));
    try testing.expectEqual(@as(?bool, true), back.confirmed);
    try testing.expectEqual(@as(?u32, 300), back.lifetime);

    const cb = try SubscribeCov.decode(&hex("09071c00000005"));
    try testing.expect(cb.isCancellation());

    // Half a subscription is not a subscription.
    var half = sub;
    half.lifetime = null;
    try testing.expectError(error.InvalidParameter, enc(half, &buf));
}

test "COV notification: both forms share one encoding" {
    var vbuf: [64]u8 = undefined;
    var vw = tag.Writer.init(&vbuf);
    try writeCovValue(&vw, .{ .property = .present_value, .value = &hex("4442910000") });
    try writeCovValue(&vw, .{ .property = .status_flags, .value = &hex("820400") });
    try testing.expectEqualSlices(u8, &hex("09552e44429100002f096f2e8204002f"), vw.written());

    var buf: [128]u8 = undefined;
    const n: CovNotification = .{
        .process_id = 7,
        .initiating_device = .{ .type = .device, .instance = 599 },
        .monitored_object = .{ .type = .analog_input, .instance = 5 },
        .time_remaining = 280,
        .values_block = vw.written(),
    };
    try testing.expectEqualSlices(
        u8,
        &hex("09071c020002572c000000053a01184e09552e44429100002f096f2e8204002f4f"),
        try enc(n, &buf),
    );

    const back = try CovNotification.decode(&hex(
        "09071c020002572c000000053a01184e09552e44429100002f096f2e8204002f4f",
    ));
    try testing.expectEqual(@as(u32, 7), back.process_id);
    try testing.expectEqual(@as(u32, 280), back.time_remaining);
    try testing.expect(back.monitored_object.eql(.{ .type = .analog_input, .instance = 5 }));

    var vals = back.values();
    const v1 = (try vals.next()).?;
    try testing.expectEqual(PropertyIdentifier.present_value, v1.property);
    var vr = tag.Reader.init(v1.value);
    try testing.expectEqual(@as(f32, 72.5), (try vr.appValue()).real);
    const v2 = (try vals.next()).?;
    try testing.expectEqual(PropertyIdentifier.status_flags, v2.property);
    try testing.expectEqual(@as(?CovValue, null), try vals.next());
}

test "ReadRange: the three range selectors and the no-range form" {
    var buf: [64]u8 = undefined;
    const rr: ReadRange = .{
        .object = .{ .type = .trend_log, .instance = 1 },
        .property = .log_buffer,
        .range = .{ .by_position = .{ .reference_index = 1, .count = 10 } },
    };
    try testing.expectEqualSlices(u8, &hex("0c0500000119833e2101310a3f"), try enc(rr, &buf));

    const all: ReadRange = .{
        .object = .{ .type = .trend_log, .instance = 1 },
        .property = .log_buffer,
    };
    try testing.expectEqualSlices(u8, &hex("0c050000011983"), try enc(all, &buf));

    const back = try ReadRange.decode(&hex("0c0500000119833e2101310a3f"));
    try testing.expectEqual(@as(u32, 1), back.range.?.by_position.reference_index);
    try testing.expectEqual(@as(i32, 10), back.range.?.by_position.count);

    const none = try ReadRange.decode(&hex("0c050000011983"));
    try testing.expectEqual(@as(?ReadRange.Range, null), none.range);

    // A backwards read: negative count.
    const rev: ReadRange = .{
        .object = .{ .type = .trend_log, .instance = 1 },
        .property = .log_buffer,
        .range = .{ .by_sequence = .{ .sequence_number = 100, .count = -5 } },
    };
    const wire = try enc(rev, &buf);
    const rb = try ReadRange.decode(wire);
    try testing.expectEqual(@as(i32, -5), rb.range.?.by_sequence.count);
    try testing.expectEqual(@as(u32, 100), rb.range.?.by_sequence.sequence_number);

    // By time.
    const bt: ReadRange = .{
        .object = .{ .type = .trend_log, .instance = 1 },
        .property = .log_buffer,
        .range = .{ .by_time = .{
            .time = .{
                .date = .{ .year = 126, .month = 7, .day = 23, .weekday = 4 },
                .time = .{ .hour = 8, .minute = 0, .second = 0, .hundredths = 0 },
            },
            .count = 20,
        } },
    };
    const bw = try enc(bt, &buf);
    const bb = try ReadRange.decode(bw);
    try testing.expectEqual(@as(u8, 126), bb.range.?.by_time.time.date.year);
    try testing.expectEqual(@as(u8, 8), bb.range.?.by_time.time.time.hour);
    try testing.expectEqual(@as(i32, 20), bb.range.?.by_time.count);
}

test "hostile service bodies are typed errors" {
    // Truncated everywhere.
    try testing.expectError(error.Truncated, ReadProperty.decode(&.{}));
    try testing.expectError(error.Truncated, ReadProperty.decode(&hex("0c000000")));
    try testing.expectError(error.UnexpectedTag, ReadProperty.decode(&hex("2100")));
    try testing.expectError(error.Truncated, ReadPropertyAck.decode(&hex("0c0000000519553e")));
    // A value block that is not an opening bracket at all.
    try testing.expectError(error.UnexpectedTag, ReadPropertyAck.decode(&hex("0c0000000519552100")));
    try testing.expectError(error.Truncated, ReadPropertyAck.decode(&hex("0c000000051955")));
    try testing.expectError(error.Truncated, SubscribeCov.decode(&hex("0907")));
    try testing.expectError(error.Truncated, CovNotification.decode(&hex("09071c02000257")));
    try testing.expectError(error.Truncated, IAm.decode(&hex("c402")));

    // An RPM request whose bracket never closes.
    var it = RpmRequestIterator.init(&hex("0c000000051e0955"));
    try testing.expectError(error.Truncated, it.next());

    // An RPM ACK element that is neither a value nor an error.
    var it2 = RpmAckIterator.init(&hex("0c000000051e295521011f"));
    const res = (try it2.next()).?;
    var els = res.results();
    try testing.expectError(error.UnexpectedTag, els.next());
}

test "ReadProperty-ACK: a value block closed by the wrong bracket is refused" {
    // W2-05 on a real wire path, not just on `tag.Reader` directly. The peer
    // opens `[3`, writes an application Real, and closes with `]99`. The old
    // `openedBlock` measured the body from the *opening* number's width, so
    // `FF` — the first octet of the two-octet closing header — was handed back
    // as part of the property value: `ack.value` came out `4442910000ff`
    // instead of `4442910000`, i.e. the caller's Real gained a trailing octet.
    const bytes = hex("0c000000051955" ++ "3e" ++ "4442910000" ++ "ff63");
    try testing.expectError(error.UnexpectedTag, ReadPropertyAck.decode(&bytes));

    // The well-formed neighbour still decodes, so the guard rejects the framing
    // error and nothing else.
    const ok = hex("0c000000051955" ++ "3e" ++ "4442910000" ++ "3f");
    const ack = try ReadPropertyAck.decode(&ok);
    try testing.expectEqualSlices(u8, &hex("4442910000"), ack.value);
}

// Entry points that reach a narrowing site which is not at the top level of a
// service body, so the whole table below can be one shape.
fn firstCovValue(data: []const u8) Error!CovValue {
    var vals = (try CovNotification.decode(data)).values();
    return (try vals.next()) orelse error.MissingParameter;
}
fn firstRpmPropertyRef(data: []const u8) Error!PropertyReference {
    var it = RpmRequestIterator.init(data);
    var props = ((try it.next()) orelse return error.MissingParameter).properties();
    return (try props.next()) orelse error.MissingParameter;
}
fn firstRpmResultElement(data: []const u8) Error!ResultElement {
    var it = RpmAckIterator.init(data);
    var els = ((try it.next()) orelse return error.MissingParameter).results();
    return (try els.next()) orelse error.MissingParameter;
}

test "wire integers wider than the field they land in are refused, not truncated" {
    // W2-01. Every vector below carries a five-octet context or application
    // integer worth 2^32 where the field it lands in is a u32, u8 or i32.
    // Before the fix each of these was a bare `@intCast`: in Debug/ReleaseSafe
    // a *panic*, so a 14-octet datagram from unauthenticated UDP 47808 kills
    // the device; under ReleaseFast a silent wrap, so an array index of 2^32
    // becomes index 0 — which in BACnet is not the first element but the
    // array's **length**. The device then answers a different question than
    // the one it was asked and nothing on either side notices.
    //
    // The table is the *whole* narrowing surface of this file, not a sample.
    // Its last three rows were already guarded by hand before W2-01 and are
    // included so the set is closed by enumeration rather than by choice: the
    // invariant is "every conversion of a decoded wire integer to a narrower
    // field appears here", and `@intCast` may appear in this file only inside
    // `narrow` or on a value one of these rows has already range-checked.
    //
    // Asserting `error.InvalidParameter` specifically — rather than "some
    // error" — is what makes a row evidence: a mistake in the vector's framing
    // would surface as `Truncated`/`UnexpectedTag` and the row would go red.
    const oversized = .{
        // decoder, vector, the parameter that is out of range
        .{ WhoHas.decode, "0d05010000000019012c00000005", "Who-Has low" },
        .{ WhoHas.decode, "09011d0501000000002c00000005", "Who-Has high" },
        .{ ReadProperty.decode, "0c0000000519552d050100000000", "ReadProperty arrayIndex" },
        .{ ReadPropertyAck.decode, "0c0000000519552d0501000000003e21053f", "ReadProperty-ACK arrayIndex" },
        .{ WriteProperty.decode, "0c0000000519552d0501000000003e21053f", "WriteProperty arrayIndex" },
        .{ SubscribeCov.decode, "0d0501000000001c00000005", "SubscribeCOV processId (cancellation)" },
        .{ SubscribeCov.decode, "0d0501000000001c0000000529013901", "SubscribeCOV processId (subscription)" },
        .{ SubscribeCov.decode, "09011c0000000529013d050100000000", "SubscribeCOV lifetime" },
        .{ CovNotification.decode, "0d0501000000001c000000052c0000000539014e4f", "COV processId" },
        .{ CovNotification.decode, "09011c000000052c000000053d0501000000004e4f", "COV timeRemaining" },
        .{ firstCovValue, "09011c000000052c0000000539014e09551d0501000000002e21052f4f", "COV value arrayIndex" },
        .{ firstCovValue, "09011c000000052c0000000539014e09552e21052f3d0501000000004f", "COV value priority (u8)" },
        .{ firstRpmPropertyRef, "0c000000051e09551d0501000000001f", "RPM property-ref arrayIndex" },
        .{ firstRpmResultElement, "0c000000051e29553d0501000000004e21054f1f", "RPM result arrayIndex" },
        .{ ReadRange.decode, "0c0000000519552d050100000000", "ReadRange arrayIndex" },
        .{ ReadRange.decode, "0c0000000519553e2505010000000031053f", "ReadRange by-position referenceIndex" },
        .{ ReadRange.decode, "0c0000000519553e2105350501000000003f", "ReadRange by-position count (i32)" },
        .{ ReadRange.decode, "0c0000000519557e2505010000000031057f", "ReadRange by-sequence sequenceNumber" },
        .{ ReadRange.decode, "0c0000000519557e2105350501000000007f", "ReadRange by-sequence count (i32)" },
        .{ ReadRange.decode, "0c0000000519556ea4ffffffffb4ffffffff350501000000006f", "ReadRange by-time count (i32)" },
        .{ WriteProperty.decode, "0c0000000519553e21053f4d050100000000", "WriteProperty priority (guarded before W2-01)" },
        .{ WhoIs.decode, "0d0501000000001901", "Who-Is low (guarded before W2-01)" },
        .{ IAm.decode, "c4000000052505010000000091002103", "I-Am maxAPDU (guarded before W2-01)" },
    };

    // Counted rather than short-circuited, so one run reports how many of the
    // sites are open, not merely that the first one is.
    var accepted: usize = 0;
    inline for (oversized) |case| {
        const bytes = hex(case[1]);
        if (case[0](&bytes)) |_| {
            accepted += 1;
            std.debug.print("truncated instead of refused: {s}\n", .{case[2]});
        } else |e| if (e != error.InvalidParameter) {
            std.debug.print("{s}: got {s}, want InvalidParameter\n", .{ case[2], @errorName(e) });
            return e;
        }
    }
    try testing.expectEqual(@as(usize, 0), accepted);

    // The in-range neighbour of the first vector still decodes, so the guard
    // refuses the value and not the shape.
    const ok = try ReadProperty.decode(&hex("0c0000000519552905"));
    try testing.expectEqual(@as(?u32, 5), ok.array_index);
}

/// A `Smith` seed whose whole content is the hex given, byte for byte. Use it
/// when the seed has to spell out a draw SCHEDULE — a length header, then the
/// bytes, then the eight octets a `value(u64)` draw will read.
fn fuzzRawSeed(comptime h: []const u8) []const u8 {
    return &struct {
        const bytes = blk: {
            @setEvalBranchQuota(20_000);
            var out: [h.len / 2]u8 = undefined;
            for (&out, 0..) |*b, i| b.* = std.fmt.parseInt(u8, h[i * 2 ..][0..2], 16) catch unreachable;
            break :blk out;
        };
    }.bytes;
}

/// The corpus-entry format `Smith.slice` reads: a little-endian u32 length,
/// then the frame. Was a local copy in every file that needed it — 33 across 12
/// modules — each with its own note about the same trap (the array has to be
/// container-level or the returned slice dangles with the RIGHT length and
/// garbage behind it). It lives in `testkit.fuzz` now, with tests that drive the
/// real `std.testing.Smith` over what it produces.
const fuzzSeed = @import("testkit").fuzz.seedHex;
const fz = @import("fuzz_test.zig");

/// One real body per decoder this harness calls, in the same hex spelling the
/// tests above use, plus the two RPM iterator shapes and a truncation.
const service_seeds = [_][]const u8{
    fuzzSeed("09011964"), // Who-Is with both limits
    fuzzSeed("09001b3fffff"), // Who-Is over the whole instance range
    fuzzSeed("c4020002572205c491032203e7"), // I-Am
    fuzzSeed("c4023fffff2201e09100210f"), // I-Am from an unconfigured device
    fuzzSeed("3d0a005a4f4e452d54454d50"), // Who-Has by object name
    fuzzSeed("090119642c00000003"), // Who-Has by identifier, with limits
    fuzzSeed("c402000257c400000003750a005a4f4e452d54454d50"), // I-Have
    fuzzSeed("0c000000051955"), // ReadProperty
    fuzzSeed("0c0000000519552905"), // ReadProperty with an array index
    fuzzSeed("0c0000000519553e44429100003f"), // ReadProperty-ACK
    fuzzSeed("0c0040000119553e4441a800003f4908"), // WriteProperty with a priority
    fuzzSeed("09071c0000000529013a012c"), // SubscribeCOV
    fuzzSeed("09071c00000005"), // SubscribeCOV cancellation
    fuzzSeed("09071c020002572c000000053a01184e09552e44429100002f096f2e8204002f4f"), // COV notification
    fuzzSeed("0c050000011983"), // ReadRange, whole property
    fuzzSeed("0c0500000119833e2101310a3f"), // ReadRange by position
    fuzzSeed("0c000000051e0955096f1f"), // RPM request
    fuzzSeed("0c000000051e29554e44429100004f296f4e8204004f1f"), // RPM ACK
    fuzzSeed("0c000000"), // truncated inside the object identifier
};

test "fuzz: service decoders never crash on arbitrary bodies" {
    try std.testing.fuzz({}, fuzzServicesSmith, .{ .corpus = &service_seeds });
}

const fuzzServicesMark = fz.Marker(enum { ran, nonempty });

fn fuzzServicesSmith(_: void, smith: *std.testing.Smith) !void {
    try fuzzServices(std.testing.Smith, smith, std.testing.allocator);
}

fn fuzzServices(comptime S: type, src: *S, gpa: std.mem.Allocator) anyerror!void {
    _ = gpa;
    var buf: [192]u8 = undefined;
    // ⚠ One `smith.slice` call, never `bytes` followed by a ranged length.
    // `Smith.bytes` consumes the whole remaining seed, and a ranged draw then
    // finds fewer than eight bytes left and returns the range MINIMUM — so the
    // length was 0 for every seed and all ten decoders below were handed the
    // empty body. Measured over the corpus above: **0 of 19
    // non-empty before, 19 of 19 after; 16 of the 19 are now accepted by at
    // least one of the ten decoders.**
    //
    // ⚠ "Accepted" was NOT zero before, and that is the trap worth recording:
    // `WhoIs.decode("")` is legal — it is the unrestricted Who-Is — so the
    // collapsed harness scored 19 of 19 "accepted" while carrying exactly one
    // distinct input. An acceptance rate can be 100 % with no reach at all.
    const len: usize = fz.drawInput(S, src, &buf, &service_seeds);
    fuzzServicesMark.mark(.ran);
    if (len != 0) fuzzServicesMark.mark(.nonempty);
    const data = buf[0..len];

    _ = WhoIs.decode(data) catch {};
    _ = IAm.decode(data) catch {};
    _ = WhoHas.decode(data) catch {};
    _ = IHave.decode(data) catch {};
    _ = ReadProperty.decode(data) catch {};
    _ = ReadPropertyAck.decode(data) catch {};
    _ = WriteProperty.decode(data) catch {};
    _ = SubscribeCov.decode(data) catch {};
    _ = CovNotification.decode(data) catch {};
    _ = ReadRange.decode(data) catch {};

    var it = RpmRequestIterator.init(data);
    var guard: usize = 0;
    while (guard < 256) : (guard += 1) {
        const spec = (it.next() catch break) orelse break;
        var props = spec.properties();
        var g2: usize = 0;
        while (g2 < 256) : (g2 += 1) {
            _ = (props.next() catch break) orelse break;
        }
    }

    var ait = RpmAckIterator.init(data);
    guard = 0;
    while (guard < 256) : (guard += 1) {
        const res = (ait.next() catch break) orelse break;
        var els = res.results();
        var g2: usize = 0;
        while (g2 < 256) : (g2 += 1) {
            _ = (els.next() catch break) orelse break;
        }
    }
}

test "fuzz driver: BACNET_FUZZ (fuzzServices)" {
    try fz.fuzz_driver.run(fuzzServices, .{ .prefix = "BACNET_FUZZ", .name = "bacnet-service-services" });
}

test "fuzz harness: fuzzServices, 400 seeds, reaches every outcome" {
    try fuzzServicesMark.reach(fuzzServices, "bacnet-service-services", 400);
}

// ── a structure-aware harness for the wire-integer sites ───────────────────
//
// W2-01 survived 180 s of clean coverage-guided fuzzing even though
// `fuzzServices` above *calls* every decoder it lives in. The harness's reach
// was never the problem: before a decoder gets as far as an array index or a
// process id it must first accept a structured prefix (`0c <objid> 19 <prop>`),
// and a corpus of arbitrary bytes never invented one. So the oversized-integer
// paths were not merely under-explored — they were never entered at all.
//
// This harness supplies the structure and lets the fuzzer choose only what a
// peer chooses: which service, and how many octets each integer field is
// spelled in. One octet is ordinary traffic; five is `2^32` landing in a `u32`.

/// Emits a context tag `number` carrying `data`, in the short or the extended
/// length form, exactly as a peer would spell it.
fn wireCtx(out: []u8, number: u8, data: []const u8) usize {
    var i: usize = 0;
    if (data.len < 5) {
        out[0] = (number << 4) | 0x08 | @as(u8, @intCast(data.len));
        i = 1;
    } else {
        out[0] = (number << 4) | 0x0D;
        out[1] = @intCast(data.len);
        i = 2;
    }
    @memcpy(out[i..][0..data.len], data);
    return i + data.len;
}

/// The same for an application tag.
fn wireApp(out: []u8, number: u8, data: []const u8) usize {
    var i: usize = 0;
    if (data.len < 5) {
        out[0] = (number << 4) | @as(u8, @intCast(data.len));
        i = 1;
    } else {
        out[0] = (number << 4) | 0x05;
        out[1] = @intCast(data.len);
        i = 2;
    }
    @memcpy(out[i..][0..data.len], data);
    return i + data.len;
}

fn wireRaw(out: []u8, data: []const u8) usize {
    @memcpy(out[0..data.len], data);
    return data.len;
}

/// This harness's seed format is its own draw schedule, so it is spelled out
/// verbatim: a little-endian u32 width, that many octets of integer, then the
/// eight little-endian octets `smith.value(u64)` reads to choose the arm. One
/// seed per arm, with the integer width rotating across 1..8 — the two things
/// this harness varies, neither of which it could vary before.
const integer_seeds = [_][]const u8{
    fuzzRawSeed("01000000010000000000000000"), // arm 0, 1-octet integer
    fuzzRawSeed("02000000ffff0100000000000000"), // arm 1, 2-octet
    fuzzRawSeed("030000008000000200000000000000"), // arm 2, 3-octet
    fuzzRawSeed("040000007fffffff0300000000000000"), // arm 3, 4-octet
    fuzzRawSeed("04000000ffffffff0400000000000000"), // arm 4, 4-octet, all ones
    fuzzRawSeed("0500000001000000000500000000000000"), // arm 5, 5-octet
    fuzzRawSeed("06000000ffffffffffff0600000000000000"), // arm 6, 6-octet
    fuzzRawSeed("07000000800000000000000700000000000000"), // arm 7, 7-octet
    fuzzRawSeed("08000000ffffffffffffffff0800000000000000"), // arm 8, 8-octet
    fuzzRawSeed("01000000010900000000000000"), // arm 9
    fuzzRawSeed("02000000ffff0a00000000000000"), // arm 10
    fuzzRawSeed("030000008000000b00000000000000"), // arm 11
    fuzzRawSeed("040000007fffffff0c00000000000000"), // arm 12
    fuzzRawSeed("04000000ffffffff0d00000000000000"), // arm 13
    fuzzRawSeed("0500000001000000000e00000000000000"), // arm 14
    fuzzRawSeed("06000000ffffffffffff0f00000000000000"), // arm 15
    fuzzRawSeed("07000000800000000000001000000000000000"), // arm 16
    fuzzRawSeed("08000000ffffffffffffffff1100000000000000"), // arm 17
    fuzzRawSeed("01000000011200000000000000"), // arm 18
};

test "fuzz: a wire integer of any width never truncates into a service field" {
    try std.testing.fuzz({}, fuzzServiceIntegersSmith, .{ .corpus = &integer_seeds });
}

const fuzzServiceIntegersMark = fz.Marker(enum { ran, nonempty });

fn fuzzServiceIntegersSmith(_: void, smith: *std.testing.Smith) !void {
    try fuzzServiceIntegers(std.testing.Smith, smith, std.testing.allocator);
}

fn fuzzServiceIntegers(comptime S: type, src: *S, gpa: std.mem.Allocator) anyerror!void {
    _ = gpa;
    var digits: [8]u8 = undefined;
    // ⚠ `bytes` followed by `valueRangeAtMost(u8, 1, 8)` drew nothing: `bytes`
    // ate the seed and the ranged draw returned its MINIMUM, so `width` was 1
    // for every input and `which` — a range whose minimum is 0 — was 0. This
    // harness tested a single one-octet integer in a single arm. `slice` gives
    // the width from the seed, and `value(u64)` is full-range so every input
    // word survives the reduction. Measured over the corpus
    // above: **3 distinct (width, arm) pairs before, 19 after — 8 widths across
    // all 19 arms.** Three, not one, because the seeds here are longer than
    // `digits`: `bytes` stops at 8 octets and the ranged draw then finds a full
    // word left and occasionally lands inside its range. With no corpus at all
    // — which is what this harness had — it is exactly one pair.
    const width: usize = @max(1, fz.drawInput(S, src, &digits, &integer_seeds));
    fuzzServiceIntegersMark.mark(.ran);
    if (width != 0) fuzzServiceIntegersMark.mark(.nonempty);
    const int = digits[0..width];
    const which: u8 = @intCast(src.value(u64) % 19);

    const oid = [_]u8{ 0x00, 0x00, 0x00, 0x05 };
    const present_value = [_]u8{0x55};
    const one = [_]u8{0x01};

    var buf: [128]u8 = undefined;
    var n: usize = 0;
    switch (which) {
        // ReadProperty / -ACK / WriteProperty arrayIndex.
        0, 1, 2 => {
            n += wireCtx(buf[n..], 0, &oid);
            n += wireCtx(buf[n..], 1, &present_value);
            n += wireCtx(buf[n..], 2, int);
            if (which == 0) {
                _ = ReadProperty.decode(buf[0..n]) catch {};
                return;
            }
            n += wireRaw(buf[n..], &.{ 0x3E, 0x21, 0x05, 0x3F });
            if (which == 1) {
                _ = ReadPropertyAck.decode(buf[0..n]) catch {};
            } else {
                _ = WriteProperty.decode(buf[0..n]) catch {};
            }
        },
        // WriteProperty priority.
        3 => {
            n += wireCtx(buf[n..], 0, &oid);
            n += wireCtx(buf[n..], 1, &present_value);
            n += wireRaw(buf[n..], &.{ 0x3E, 0x21, 0x05, 0x3F });
            n += wireCtx(buf[n..], 4, int);
            _ = WriteProperty.decode(buf[0..n]) catch {};
        },
        // SubscribeCOV processId, cancellation form.
        4 => {
            n += wireCtx(buf[n..], 0, int);
            n += wireCtx(buf[n..], 1, &oid);
            _ = SubscribeCov.decode(buf[0..n]) catch {};
        },
        // SubscribeCOV processId and lifetime, subscription form.
        5, 6 => {
            n += wireCtx(buf[n..], 0, if (which == 5) int else &one);
            n += wireCtx(buf[n..], 1, &oid);
            n += wireCtx(buf[n..], 2, &one);
            n += wireCtx(buf[n..], 3, if (which == 6) int else &one);
            _ = SubscribeCov.decode(buf[0..n]) catch {};
        },
        // COV notification processId / timeRemaining, and its value list's
        // arrayIndex / priority.
        7, 8, 9, 10 => {
            n += wireCtx(buf[n..], 0, if (which == 7) int else &one);
            n += wireCtx(buf[n..], 1, &oid);
            n += wireCtx(buf[n..], 2, &oid);
            n += wireCtx(buf[n..], 3, if (which == 8) int else &one);
            n += wireRaw(buf[n..], &.{0x4E});
            if (which == 9 or which == 10) {
                n += wireCtx(buf[n..], 0, &present_value);
                if (which == 9) n += wireCtx(buf[n..], 1, int);
                n += wireRaw(buf[n..], &.{ 0x2E, 0x21, 0x05, 0x2F });
                if (which == 10) n += wireCtx(buf[n..], 3, int);
            }
            n += wireRaw(buf[n..], &.{0x4F});
            const notif = CovNotification.decode(buf[0..n]) catch return;
            var vals = notif.values();
            var guard: usize = 0;
            while (guard < 8) : (guard += 1) {
                _ = (vals.next() catch break) orelse break;
            }
        },
        // ReadRange arrayIndex, and the index/count of all three range forms.
        11, 12, 13, 14, 15, 16, 17 => {
            n += wireCtx(buf[n..], 0, &oid);
            n += wireCtx(buf[n..], 1, &present_value);
            if (which == 11) n += wireCtx(buf[n..], 2, int);
            switch (which) {
                12, 13 => { // by position: [3] Unsigned, Signed
                    n += wireRaw(buf[n..], &.{0x3E});
                    n += wireApp(buf[n..], 2, if (which == 12) int else &one);
                    n += wireApp(buf[n..], 3, if (which == 13) int else &one);
                    n += wireRaw(buf[n..], &.{0x3F});
                },
                14, 15 => { // by sequence: [7] Unsigned, Signed
                    n += wireRaw(buf[n..], &.{0x7E});
                    n += wireApp(buf[n..], 2, if (which == 14) int else &one);
                    n += wireApp(buf[n..], 3, if (which == 15) int else &one);
                    n += wireRaw(buf[n..], &.{0x7F});
                },
                16, 17 => { // by time: [6] Date, Time, Signed
                    n += wireRaw(buf[n..], &.{0x6E});
                    n += wireApp(buf[n..], 10, &.{ 0xFF, 0xFF, 0xFF, 0xFF });
                    n += wireApp(buf[n..], 11, &.{ 0xFF, 0xFF, 0xFF, 0xFF });
                    n += wireApp(buf[n..], 3, if (which == 17) int else &one);
                    n += wireRaw(buf[n..], &.{0x6F});
                },
                else => {},
            }
            _ = ReadRange.decode(buf[0..n]) catch {};
        },
        // Who-Has low/high, then the two RPM iterators' arrayIndex.
        else => {
            n += wireCtx(buf[n..], 0, int);
            n += wireCtx(buf[n..], 1, int);
            n += wireCtx(buf[n..], 2, &oid);
            _ = WhoHas.decode(buf[0..n]) catch {};

            n = 0;
            n += wireCtx(buf[n..], 0, &oid);
            n += wireRaw(buf[n..], &.{0x1E});
            n += wireCtx(buf[n..], 0, &present_value);
            n += wireCtx(buf[n..], 1, int);
            n += wireRaw(buf[n..], &.{0x1F});
            var req = RpmRequestIterator.init(buf[0..n]);
            if (req.next() catch null) |spec| {
                var props = spec.properties();
                var guard: usize = 0;
                while (guard < 8) : (guard += 1) {
                    _ = (props.next() catch break) orelse break;
                }
            }

            n = 0;
            n += wireCtx(buf[n..], 0, &oid);
            n += wireRaw(buf[n..], &.{0x1E});
            n += wireCtx(buf[n..], 2, &present_value);
            n += wireCtx(buf[n..], 3, int);
            n += wireRaw(buf[n..], &.{ 0x4E, 0x21, 0x05, 0x4F, 0x1F });
            var ack = RpmAckIterator.init(buf[0..n]);
            if (ack.next() catch null) |res| {
                var els = res.results();
                var guard: usize = 0;
                while (guard < 8) : (guard += 1) {
                    _ = (els.next() catch break) orelse break;
                }
            }
        },
    }
}

test "fuzz driver: BACNET_FUZZ (fuzzServiceIntegers)" {
    try fz.fuzz_driver.run(fuzzServiceIntegers, .{ .prefix = "BACNET_FUZZ", .name = "bacnet-service-serviceIntegers" });
}

test "fuzz harness: fuzzServiceIntegers, 400 seeds, reaches every outcome" {
    try fuzzServiceIntegersMark.reach(fuzzServiceIntegers, "bacnet-service-serviceIntegers", 400);
}

test "WritePropertyMultiple: encode, decode and the first failed attempt" {
    var buf: [128]u8 = undefined;
    var w = tag.Writer.init(&buf);
    var b = WpmRequestBuilder.init(&w);
    try b.object(.{ .type = .analog_value, .instance = 1 });
    try b.property(.{ .property = .present_value, .value = &hex("4441bc0000"), .priority = 8 });
    try b.property(.{ .property = .out_of_service, .value = &hex("11") });
    try b.object(.{ .type = .analog_value, .instance = 2 });
    try b.property(.{ .property = .present_value, .array_index = 3, .value = &hex("00"), .priority = 16 });
    try b.finish();
    // Byte-exact: object [0], opening [1], then per property id [0], index [1]
    // optional, value [2] ... ]2, priority [3] optional.
    try testing.expectEqualSlices(u8, &hex("0c00800001" ++ "1e" ++ "0955" ++ "2e4441bc00002f" ++ "3908" ++ "0951" ++ "2e112f" ++ "1f" ++ "0c00800002" ++ "1e" ++ "0955" ++ "1903" ++ "2e002f" ++ "3910" ++ "1f"), w.written());

    var it = WpmRequestIterator.init(w.written());
    const s1 = (try it.next()).?;
    try testing.expectEqual(ObjectId{ .type = .analog_value, .instance = 1 }, s1.object);
    var wi = s1.writes();
    const p1 = (try wi.next()).?;
    try testing.expectEqual(PropertyIdentifier.present_value, p1.property);
    try testing.expectEqual(@as(?u8, 8), p1.priority);
    try testing.expectEqualSlices(u8, &hex("4441bc0000"), p1.value);
    try testing.expect(!p1.isRelinquish());
    const p2 = (try wi.next()).?;
    try testing.expectEqual(PropertyIdentifier.out_of_service, p2.property);
    try testing.expectEqual(@as(?u8, null), p2.priority);
    try testing.expectEqual(@as(?PropertyWrite, null), try wi.next());
    const s2 = (try it.next()).?;
    var wi2 = s2.writes();
    const q = (try wi2.next()).?;
    try testing.expectEqual(@as(?u32, 3), q.array_index);
    try testing.expect(q.isRelinquish());
    try testing.expectEqual(@as(?WpmRequestIterator.Spec, null), try it.next());

    // A specification with no property values is refused, and so is a
    // priority outside 1..16.
    var it2 = WpmRequestIterator.init(&hex("0c008000011e1f"));
    try testing.expectError(error.MissingParameter, it2.next());
    var wbuf: [32]u8 = undefined;
    var w2 = tag.Writer.init(&wbuf);
    var b2 = WpmRequestBuilder.init(&w2);
    try b2.object(.{ .type = .analog_value, .instance = 1 });
    try testing.expectError(error.InvalidParameter, b2.property(.{ .property = .present_value, .value = &hex("00"), .priority = 17 }));

    // firstFailedWriteAttempt [1]
    var xb: [32]u8 = undefined;
    var xw = tag.Writer.init(&xb);
    try encodeFirstFailedWrite(&xw, .{ .type = .analog_value, .instance = 2 }, .present_value, 3);
    try testing.expectEqualSlices(u8, &hex("1e0c00800002195529031f"), xw.written());
    const f = try FirstFailedWrite.decode(xw.written());
    try testing.expectEqual(@as(u22, 2), f.object.instance);
    try testing.expectEqual(@as(?u32, 3), f.array_index);
}

test "DeviceCommunicationControl and ReinitializeDevice: encoding, passwords, limits" {
    var buf: [64]u8 = undefined;
    // timeDuration [0] 5, enable-disable [1] disable, password [2] "abc"
    const dcc: DeviceCommunicationControl = .{ .duration_minutes = 5, .state = .disable, .password = "abc" };
    try testing.expectEqualSlices(u8, &hex("0905" ++ "1901" ++ "2c00616263"), try enc(dcc, &buf));
    const d = try DeviceCommunicationControl.decode(&hex("0905" ++ "1901" ++ "2c00616263"));
    try testing.expectEqual(@as(?u16, 5), d.duration_minutes);
    try testing.expectEqual(CommunicationState.disable, d.state);
    try testing.expectEqualStrings("abc", d.password.?);
    // Only the state is mandatory.
    const e = try DeviceCommunicationControl.decode(&hex("1900"));
    try testing.expectEqual(CommunicationState.enable, e.state);
    try testing.expectEqual(@as(?u16, null), e.duration_minutes);
    // An undefined state, an empty or 21-character password, trailing data.
    try testing.expectError(error.InvalidValue, DeviceCommunicationControl.decode(&hex("1903")));
    try testing.expectError(error.InvalidValue, DeviceCommunicationControl.decode(&hex("19002900")));
    {
        var lb: [40]u8 = undefined;
        var lw = tag.Writer.init(&lb);
        try lw.ctxEnumerated(1, 0);
        try lw.ctxString(2, &@as([21]u8, @splat(0x61)));
        try testing.expectError(error.InvalidValue, DeviceCommunicationControl.decode(lw.written()));
        var lw2 = tag.Writer.init(&lb);
        try lw2.ctxEnumerated(1, 0);
        try lw2.ctxString(2, &@as([20]u8, @splat(0x61)));
        try testing.expectEqual(@as(usize, 20), (try DeviceCommunicationControl.decode(lw2.written())).password.?.len);
    }
    try testing.expectError(error.InvalidParameter, DeviceCommunicationControl.decode(&hex("190009ff")));
    var ew = tag.Writer.init(&buf);
    try testing.expectError(error.InvalidParameter, (DeviceCommunicationControl{ .state = .enable, .password = "" }).encode(&ew));

    // reinitialized-state-of-device [0], password [1]
    try testing.expectEqualSlices(u8, &hex("0900" ++ "1a0078"), try enc(ReinitializeDevice{ .state = .coldstart, .password = "x" }, &buf));
    try testing.expectEqualSlices(u8, &hex("0907"), try enc(ReinitializeDevice{ .state = .activate_changes }, &buf));
    const r = try ReinitializeDevice.decode(&hex("0901" ++ "1a0078"));
    try testing.expectEqual(ReinitializedState.warmstart, r.state);
    try testing.expectEqualStrings("x", r.password.?);
    try testing.expectError(error.InvalidValue, ReinitializeDevice.decode(&hex("0908")));
}

test "TimeSynchronization carries one date and one time, application-tagged" {
    var buf: [16]u8 = undefined;
    const ts: TimeSynchronization = .{ .time = .{
        .date = .{ .year = 126, .month = 11, .day = 21, .weekday = 6 },
        .time = .{ .hour = 13, .minute = 5, .second = 9, .hundredths = 50 },
    } };
    try testing.expectEqualSlices(u8, &hex("a47e0b1506" ++ "b40d050932"), try enc(ts, &buf));
    const back = try TimeSynchronization.decode(&hex("a47e0b1506" ++ "b40d050932"));
    try testing.expectEqual(@as(u8, 126), back.time.date.year);
    try testing.expectEqual(@as(u8, 50), back.time.time.hundredths);
    try testing.expectError(error.InvalidParameter, TimeSynchronization.decode(&hex("a47e0b1506" ++ "b40d050932" ++ "00")));
}

// ── boundary tests added by the 2026-12 mutation audit ──────────────────────
// Limits below are the widths the clause 21 productions give each field
// (Unsigned32, Unsigned16, Unsigned8, priority 1..16, device instance < 2^22).

test "ReadRange: the extreme 32-bit values survive a round trip; an index with no range reads all" {
    var buf: [96]u8 = undefined;
    const obj: ObjectId = .{ .type = .trend_log, .instance = 1 };
    const by_pos: ReadRange = .{ .object = obj, .property = .log_buffer, .range = .{
        .by_position = .{ .reference_index = std.math.maxInt(u32), .count = std.math.minInt(i32) },
    } };
    const p = (try ReadRange.decode(try enc(by_pos, &buf))).range.?.by_position;
    try testing.expectEqual(@as(u32, std.math.maxInt(u32)), p.reference_index);
    try testing.expectEqual(@as(i32, std.math.minInt(i32)), p.count);

    const by_seq: ReadRange = .{ .object = obj, .property = .log_buffer, .range = .{
        .by_sequence = .{ .sequence_number = std.math.maxInt(u32), .count = std.math.maxInt(i32) },
    } };
    const s = (try ReadRange.decode(try enc(by_seq, &buf))).range.?.by_sequence;
    try testing.expectEqual(@as(u32, std.math.maxInt(u32)), s.sequence_number);
    try testing.expectEqual(@as(i32, std.math.maxInt(i32)), s.count);

    const idx_only: ReadRange = .{ .object = obj, .property = .log_buffer, .array_index = 3 };
    const back = try ReadRange.decode(try enc(idx_only, &buf));
    try testing.expectEqual(@as(?u32, 3), back.array_index);
    try testing.expect(back.range == null);
}

test "ReadRange: a position count that does not fit an i32 is InvalidParameter" {
    var buf: [64]u8 = undefined;
    var w = tag.Writer.init(&buf);
    try w.ctxObjectId(0, .{ .type = .trend_log, .instance = 1 });
    try w.ctxEnumerated(1, 131);
    try w.open(3);
    try w.appUnsigned(1);
    try w.appSigned(-2147483649); // minInt(i32) - 1
    try w.close(3);
    try testing.expectError(error.InvalidParameter, ReadRange.decode(w.written()));
}

test "WhoHas and WhoIs: both limits or neither, and each at most 2^22 - 1" {
    var buf: [32]u8 = undefined;
    var w = tag.Writer.init(&buf);
    const target: WhoHas.Target = .{ .object_id = .{ .type = .device, .instance = 5 } };
    try testing.expectError(error.InvalidParameter, (WhoHas{ .low = 1, .target = target }).encode(&w));
    try testing.expectError(error.InvalidParameter, (WhoHas{ .high = 1, .target = target }).encode(&w));
    // encode: either limit above 2^22 - 1 is refused on its own
    try testing.expectError(error.InvalidParameter, (WhoIs{ .low = max_instance + 1, .high = 5 }).encode(&w));
    try testing.expectError(error.InvalidParameter, (WhoIs{ .low = 5, .high = max_instance + 1 }).encode(&w));
    try (WhoIs{ .low = max_instance, .high = max_instance }).encode(&w);
    // decode: likewise
    var hi_bad = tag.Writer.init(&buf);
    try hi_bad.ctxUnsigned(0, 1);
    try hi_bad.ctxUnsigned(1, max_instance + 1);
    try testing.expectError(error.InvalidParameter, WhoIs.decode(hi_bad.written()));
    var lo_bad = tag.Writer.init(&buf);
    try lo_bad.ctxUnsigned(0, max_instance + 1);
    try lo_bad.ctxUnsigned(1, 5);
    try testing.expectError(error.InvalidParameter, WhoIs.decode(lo_bad.written()));
}

test "I-Am: Unsigned32 apdu size, Unsigned8 segmentation, Unsigned16 vendor id, each at its limit" {
    var buf: [64]u8 = undefined;
    const dev: ObjectId = .{ .type = .device, .instance = 7 };
    {
        var w = tag.Writer.init(&buf);
        try w.appObjectId(dev);
        try w.appUnsigned(std.math.maxInt(u32));
        try w.appEnumerated(255);
        try w.appUnsigned(65535);
        const ok = try IAm.decode(w.written());
        try testing.expectEqual(@as(u32, std.math.maxInt(u32)), ok.max_apdu_accepted);
        try testing.expectEqual(@as(u8, 255), @backingInt(ok.segmentation));
        try testing.expectEqual(@as(u16, 65535), ok.vendor_id);
    }
    const bad = [_][3]u64{
        .{ @as(u64, std.math.maxInt(u32)) + 1, 0, 0 },
        .{ 1476, 256, 0 },
        .{ 1476, 0, 65536 },
    };
    for (bad) |b| {
        var w = tag.Writer.init(&buf);
        try w.appObjectId(dev);
        try w.appUnsigned(b[0]);
        try w.appEnumerated(@intCast(b[1]));
        try w.appUnsigned(b[2]);
        try testing.expectError(error.InvalidParameter, IAm.decode(w.written()));
    }
}

test "priority 1..16 only: encode and decode refuse 0 and 17" {
    var buf: [96]u8 = undefined;
    const obj: ObjectId = .{ .type = .analog_output, .instance = 1 };
    for ([_]u8{ 0, 17 }) |p| {
        var w = tag.Writer.init(&buf);
        const wp: WriteProperty = .{ .object = obj, .property = .present_value, .value = &.{0x00}, .priority = p };
        try testing.expectError(error.InvalidParameter, wp.encode(&w));
        var w2 = tag.Writer.init(&buf);
        var b = WpmRequestBuilder.init(&w2);
        try b.object(obj);
        try testing.expectError(error.InvalidParameter, b.property(.{ .property = .present_value, .value = &.{0x00}, .priority = p }));
        // the same value arriving on the wire, inside a WritePropertyMultiple value list
        var w3 = tag.Writer.init(&buf);
        try w3.ctxEnumerated(0, 85);
        try w3.open(2);
        try w3.raw(&.{0x00});
        try w3.close(2);
        try w3.ctxUnsigned(3, p);
        var it: PropertyWriteIterator = .{ .r = tag.Reader.init(w3.written()) };
        try testing.expectError(error.InvalidParameter, it.next());
    }
    var w4 = tag.Writer.init(&buf);
    try w4.ctxEnumerated(0, 85);
    try w4.open(2);
    try w4.raw(&.{0x00});
    try w4.close(2);
    try w4.ctxUnsigned(3, 16);
    var ok: PropertyWriteIterator = .{ .r = tag.Reader.init(w4.written()) };
    try testing.expectEqual(@as(?u8, 16), (try ok.next()).?.priority);
}

test "a value block is a relinquish only when it is exactly one Null octet" {
    const obj: ObjectId = .{ .type = .analog_output, .instance = 1 };
    const cases = [_]struct { value: []const u8, want: bool }{
        .{ .value = &.{0x00}, .want = true },
        .{ .value = &.{ 0x00, 0x01 }, .want = false },
        .{ .value = &.{0x01}, .want = false },
        .{ .value = &.{}, .want = false },
    };
    for (cases) |c| {
        const wp: WriteProperty = .{ .object = obj, .property = .present_value, .value = c.value };
        try testing.expectEqual(c.want, wp.isRelinquish());
        const pw: PropertyWrite = .{ .property = .present_value, .value = c.value };
        try testing.expectEqual(c.want, pw.isRelinquish());
    }
}

test "builders refuse a property outside an open specification, and close it only once" {
    var buf: [128]u8 = undefined;
    const obj: ObjectId = .{ .type = .analog_output, .instance = 1 };
    var w = tag.Writer.init(&buf);
    var b = WpmRequestBuilder.init(&w);
    const pw: PropertyWrite = .{ .property = .present_value, .value = &.{0x00}, .priority = 8 };
    try testing.expectError(error.MissingParameter, b.property(pw));
    try b.object(obj);
    try b.property(pw);
    try b.finish();
    const done = w.written().len;
    try b.finish(); // nothing is open: nothing more to close
    try testing.expectEqual(done, w.written().len);
    try testing.expectError(error.MissingParameter, b.property(pw));

    var w2 = tag.Writer.init(&buf);
    var r = RpmRequestBuilder.init(&w2);
    try testing.expectError(error.MissingParameter, r.property(.{ .property = .present_value }));
    try r.object(obj);
    try r.property(.{ .property = .present_value });
    try r.finish();
    const done2 = w2.written().len;
    try r.finish();
    try testing.expectEqual(done2, w2.written().len);
    try testing.expectError(error.MissingParameter, r.property(.{ .property = .present_value }));

    var w3 = tag.Writer.init(&buf);
    var a = RpmAckBuilder.init(&w3);
    try testing.expectError(error.MissingParameter, a.accessError(.present_value, null, @fromBackingInt(2), @fromBackingInt(32)));
    try testing.expectError(error.MissingParameter, a.value(.present_value, null, &.{0x00}));
}

test "array indexes are Unsigned32: 2^32 is refused, never truncated" {
    var buf: [64]u8 = undefined;
    var w = tag.Writer.init(&buf);
    try w.ctxEnumerated(0, 85);
    try w.ctxUnsigned(1, @as(u64, std.math.maxInt(u32)) + 1);
    var it: PropertyWriteIterator = .{ .r = tag.Reader.init(w.written()) };
    try testing.expectError(error.InvalidParameter, it.next());

    var w2 = tag.Writer.init(&buf);
    try w2.open(1);
    try w2.ctxObjectId(0, .{ .type = .analog_output, .instance = 1 });
    try w2.ctxEnumerated(1, 85);
    try w2.ctxUnsigned(2, @as(u64, std.math.maxInt(u32)) + 1);
    try w2.close(1);
    try testing.expectError(error.InvalidParameter, FirstFailedWrite.decode(w2.written()));
}

test "passwords: 1..20 UTF-8 characters, a legacy code page is refused" {
    var buf: [64]u8 = undefined;
    const twenty = "abcdefghijklmnopqrst";
    const twenty_one = "abcdefghijklmnopqrstu";
    var w = tag.Writer.init(&buf);
    try (DeviceCommunicationControl{ .state = .enable, .password = twenty }).encode(&w);
    var w2 = tag.Writer.init(&buf);
    try testing.expectError(error.InvalidParameter, (DeviceCommunicationControl{ .state = .enable, .password = twenty_one }).encode(&w2));
    var w3 = tag.Writer.init(&buf);
    try testing.expectError(error.InvalidParameter, (ReinitializeDevice{ .state = .coldstart, .password = "" }).encode(&w3));

    // ISO 8859-1 (encoding octet 5) is not UTF-8: the password cannot be compared.
    var w4 = tag.Writer.init(&buf);
    try w4.ctxEnumerated(1, 0);
    try w4.tagged(.context, 2, &.{ 0x05, 'a' });
    try testing.expectError(error.InvalidValue, DeviceCommunicationControl.decode(w4.written()));
    var w5 = tag.Writer.init(&buf);
    try w5.ctxEnumerated(0, 0);
    try w5.tagged(.context, 1, &.{ 0x05, 'a' });
    try testing.expectError(error.InvalidValue, ReinitializeDevice.decode(w5.written()));
}

test "DeviceCommunicationControl duration is Unsigned16; ReinitializeDevice knows states 0..7" {
    var buf: [32]u8 = undefined;
    var w = tag.Writer.init(&buf);
    try w.ctxUnsigned(0, 65535);
    try w.ctxEnumerated(1, 1);
    try testing.expectEqual(@as(?u16, 65535), (try DeviceCommunicationControl.decode(w.written())).duration_minutes);
    var w2 = tag.Writer.init(&buf);
    try w2.ctxUnsigned(0, 65536);
    try w2.ctxEnumerated(1, 1);
    try testing.expectError(error.InvalidParameter, DeviceCommunicationControl.decode(w2.written()));

    var w3 = tag.Writer.init(&buf);
    try w3.ctxEnumerated(0, 7);
    try testing.expectEqual(ReinitializedState.activate_changes, (try ReinitializeDevice.decode(w3.written())).state);
    var w4 = tag.Writer.init(&buf);
    try w4.ctxEnumerated(0, 8);
    try testing.expectError(error.InvalidValue, ReinitializeDevice.decode(w4.written()));
}

test "a per-property access error carries Unsigned16 class and code" {
    var buf: [48]u8 = undefined;
    const cases = [_]struct { class: u64, code: u64, ok: bool }{
        .{ .class = 65535, .code = 65535, .ok = true },
        .{ .class = 65536, .code = 0, .ok = false },
        .{ .class = 0, .code = 65536, .ok = false },
    };
    for (cases) |c| {
        var w = tag.Writer.init(&buf);
        try w.ctxEnumerated(2, 85);
        try w.open(5);
        try w.appEnumerated(@intCast(c.class));
        try w.appEnumerated(@intCast(c.code));
        try w.close(5);
        var it: ResultElementIterator = .{ .r = tag.Reader.init(w.written()) };
        if (c.ok) {
            const e = (try it.next()).?;
            try testing.expectEqual(@as(u16, 65535), @backingInt(e.outcome.access_error.class));
            try testing.expectEqual(@as(u16, 65535), @backingInt(e.outcome.access_error.code));
        } else {
            try testing.expectError(error.InvalidParameter, it.next());
        }
    }
}

test "SubscribeCov is a cancellation only when both optional fields are absent" {
    const obj: ObjectId = .{ .type = .analog_input, .instance = 1 };
    try testing.expect(SubscribeCov.cancel(1, obj).isCancellation());
    try testing.expect(!(SubscribeCov{ .process_id = 1, .object = obj, .confirmed = true }).isCancellation());
    try testing.expect(!(SubscribeCov{ .process_id = 1, .object = obj, .lifetime = 5 }).isCancellation());
}

test "a COV list entry's array index is Unsigned32, never truncated" {
    var buf: [32]u8 = undefined;
    var w = tag.Writer.init(&buf);
    try w.ctxEnumerated(0, 85);
    try w.ctxUnsigned(1, @as(u64, std.math.maxInt(u32)) + 1);
    var it: CovValueIterator = .{ .r = tag.Reader.init(w.written()) };
    try testing.expectError(error.InvalidParameter, it.next());
}

test "WriteProperty.decode: a priority on the wire is 1..16, 0 and 17 are refused" {
    var buf: [48]u8 = undefined;
    for ([_]u64{ 0, 17 }) |p| {
        var w = tag.Writer.init(&buf);
        try w.ctxObjectId(0, .{ .type = .analog_output, .instance = 1 });
        try w.ctxEnumerated(1, 85);
        try w.open(3);
        try w.raw(&.{0x00});
        try w.close(3);
        try w.ctxUnsigned(4, p);
        try testing.expectError(error.InvalidParameter, WriteProperty.decode(w.written()));
    }
}
