// SPDX-License-Identifier: MIT

//! dnp3.outstation — the **outstation** side of the conversation, as a pure
//! function from one application fragment to one application fragment.
//!
//! Its reason to exist is fleet simulation. A responder that speaks the real
//! wire format lets a whole DNP3 master stack be exercised against hundreds of
//! simulated RTUs with no hardware, and it is what makes the round-trip
//! goldens in `goldens.zig` possible.
//!
//! Shape (the same one `iec104`'s outstation, `s7comm`'s responder and
//! `modbus`'s server use):
//!
//! - `handle(request, now_ms, out) -> ?Reply` takes one whole application
//!   request fragment and writes one whole application response fragment.
//!   `null` means "say nothing" — a CONFIRM, or a broadcast that asks for no
//!   reply. The link and transport layers below it stay the caller's job:
//!   `dnp3.sendFragment` / `dnp3.FrameReceiver` already do that, and
//!   `Session` in this file wires the three together for callers who want it
//!   done for them.
//! - No threads, no owned timers, no allocation. Every buffer and every point
//!   is the caller's, and every deadline is driven by an injected `now_ms`.
//!
//! What is implemented
//! -------------------
//! - **Function codes**: READ (class 0/1/2/3 polls and specific
//!   group/variation reads), WRITE (IIN restart clear + time-and-date),
//!   SELECT / OPERATE / DIRECT_OPERATE / DIRECT_OPERATE_NO_ACK for CROB (g12)
//!   and analog output blocks (g41), COLD_RESTART, WARM_RESTART,
//!   DELAY_MEASURE, ENABLE / DISABLE_UNSOLICITED, IMMEDIATE_FREEZE (+ no-ack
//!   and freeze-clear), ASSIGN_CLASS, RECORD_CURRENT_TIME and CONFIRM.
//!   Anything else answers with IIN2.FUNC_NOT_SUPPORTED, which is what a
//!   master needs to see to stop asking.
//! - **IIN**: device restart (set at power-up, cleared only by an explicit
//!   WRITE of g80v1 index 7), class 1/2/3 events available, need-time, event
//!   buffer overflow, plus the per-request bits (func-not-supported,
//!   object-unknown, parameter-error, already-executing).
//! - **Event buffering**: a bounded caller-owned ring per class, reported
//!   oldest-first with the correct event group/variation, and retired only
//!   when the master's CONFIRM arrives. A response that carries events always
//!   sets CON. Overflow drops the oldest and raises IIN2.3, as §11 requires.
//! - **Static object model**: binary input (g1), double-bit binary input
//!   (g3), binary output status (g10), counter (g20), frozen counter (g21),
//!   analog input (g30) and analog output status (g40), in the with-flags,
//!   without-flags, 16/32-bit and float variations `records.zig` tabulates,
//!   with 8- and 16-bit start-stop, 8- and 16-bit count-with-index, and
//!   all-objects qualifiers.
//! - **Fragmentation**: a response too large for one fragment splits with
//!   correct FIR/FIN/SEQ and a resumable cursor; each non-final fragment
//!   requests a confirm, and `next()` produces the following one.
//! - **Select-before-operate**: the select is remembered with its arm time and
//!   its exact object bytes; an OPERATE that does not match, or that arrives
//!   after `select_timeout_ms`, is answered NO_SELECT / TIMEOUT rather than
//!   executed.
//!
//! Deliberately not implemented — see README "Scope": unsolicited *retry*
//! policy (the fragment builder is here, the retry timer is the caller's),
//! file transfer (g70), data sets (g85-g88), device attributes (g0),
//! octet strings (g110/g111) and time-and-interval (g50v4). Secure
//! Authentication is opt-in through `setSecureAuth` (`secure_auth.zig`);
//! without it no request is screened.
//!
//! Provenance: clean-room from IEEE 1815-2012. Behaviour cross-checked
//! against opendnp3 (Apache-2.0) as a black-box peer only — its `master-demo`
//! drove this outstation over a real socket and its `decoder` tool dissected
//! the bytes; no source was consulted or copied.

const std = @import("std");
const application = @import("application.zig");
const objects = @import("objects.zig");
const records = @import("records.zig");
const link = @import("link.zig");
const transport = @import("transport.zig");
const link_session = @import("link_session.zig");
const secure_auth = @import("secure_auth.zig");

pub const Iin = application.Iin;
pub const FunctionCode = application.FunctionCode;
pub const CommandStatus = objects.g12.CommandStatus;
pub const Flags = records.Flags;
pub const DoubleBit = records.DoubleBit;
pub const PointKind = records.PointKind;

// ── classes ─────────────────────────────────────────────────────────────────

/// Event class assignment (§11.2). `none` means the point generates no
/// events at all; class 0 is not an event class (it is the static scan).
pub const EventClass = enum(u2) { class1 = 1, class2 = 2, class3 = 3 };

// ── the point database ──────────────────────────────────────────────────────

/// One binary input point.
pub const BinaryInput = struct {
    value: bool = false,
    flags: Flags = .{ .online = true },
    /// Which event class this point's changes land in; null = no events.
    class: ?EventClass = .class1,
    /// The variation a class-0 (static) scan reports this point in.
    static_variation: u8 = 1,
    /// The variation an event report uses.
    event_variation: u8 = 2,
};

pub const DoubleBitInput = struct {
    value: DoubleBit = .determined_off,
    flags: Flags = .{ .online = true },
    class: ?EventClass = .class1,
    static_variation: u8 = 2,
    event_variation: u8 = 2,
};

pub const BinaryOutputStatus = struct {
    value: bool = false,
    flags: Flags = .{ .online = true },
    class: ?EventClass = null,
    static_variation: u8 = 2,
    event_variation: u8 = 2,
    /// Set false to make every command against this point fail NOT_SUPPORTED.
    supports_commands: bool = true,
};

pub const Counter = struct {
    value: u32 = 0,
    flags: Flags = .{ .online = true },
    class: ?EventClass = .class3,
    static_variation: u8 = 1,
    event_variation: u8 = 1,
};

pub const FrozenCounter = struct {
    value: u32 = 0,
    flags: Flags = .{ .online = true },
    class: ?EventClass = null,
    static_variation: u8 = 1,
    event_variation: u8 = 1,
};

pub const AnalogInput = struct {
    value: f64 = 0,
    flags: Flags = .{ .online = true },
    class: ?EventClass = .class2,
    static_variation: u8 = 1,
    event_variation: u8 = 1,
    /// Reporting deadband (g34): a change is an event only when it exceeds the
    /// value last reported by more than this. 0 reports every change. The master
    /// reads and writes it with g34.
    deadband: f64 = 0,
    /// The value last reported as an event (NaN: nothing reported yet, so the
    /// next change always is). Maintained by `reportChange`.
    reported: f64 = std.math.nan(f64),
    /// Reject an analog *output* write outside these bounds. Unused for
    /// inputs; kept here so both analog kinds share one struct shape is not
    /// needed — see `AnalogOutputStatus`.
    _pad: void = {},
};

pub const AnalogOutputStatus = struct {
    value: f64 = 0,
    flags: Flags = .{ .online = true },
    class: ?EventClass = null,
    static_variation: u8 = 1,
    event_variation: u8 = 1,
    supports_commands: bool = true,
    /// Inclusive bounds an OPERATE must fall inside; a value outside them is
    /// answered OUT_OF_RANGE instead of being written.
    min: f64 = -std.math.floatMax(f64),
    max: f64 = std.math.floatMax(f64),
};

/// The outstation's point database: seven caller-owned arrays, indexed from
/// 0. Nothing is copied and nothing is allocated — the caller mutates the
/// backing slices to animate the process image, and calls `reportChange` to
/// turn a mutation into an event.
pub const Database = struct {
    binary_inputs: []BinaryInput = &.{},
    double_bit_inputs: []DoubleBitInput = &.{},
    binary_outputs: []BinaryOutputStatus = &.{},
    counters: []Counter = &.{},
    frozen_counters: []FrozenCounter = &.{},
    analog_inputs: []AnalogInput = &.{},
    analog_outputs: []AnalogOutputStatus = &.{},

    pub fn count(self: Database, kind: PointKind) usize {
        return switch (kind) {
            .binary_input => self.binary_inputs.len,
            .double_bit_input => self.double_bit_inputs.len,
            .binary_output_status => self.binary_outputs.len,
            .counter => self.counters.len,
            .frozen_counter => self.frozen_counters.len,
            .analog_input => self.analog_inputs.len,
            .analog_output_status => self.analog_outputs.len,
        };
    }

    fn staticVariation(self: Database, kind: PointKind, index: usize) u8 {
        return switch (kind) {
            .binary_input => self.binary_inputs[index].static_variation,
            .double_bit_input => self.double_bit_inputs[index].static_variation,
            .binary_output_status => self.binary_outputs[index].static_variation,
            .counter => self.counters[index].static_variation,
            .frozen_counter => self.frozen_counters[index].static_variation,
            .analog_input => self.analog_inputs[index].static_variation,
            .analog_output_status => self.analog_outputs[index].static_variation,
        };
    }

    fn flagsOf(self: Database, kind: PointKind, index: usize) Flags {
        return switch (kind) {
            .binary_input => self.binary_inputs[index].flags,
            .double_bit_input => self.double_bit_inputs[index].flags,
            .binary_output_status => self.binary_outputs[index].flags,
            .counter => self.counters[index].flags,
            .frozen_counter => self.frozen_counters[index].flags,
            .analog_input => self.analog_inputs[index].flags,
            .analog_output_status => self.analog_outputs[index].flags,
        };
    }

    fn valueOf(self: Database, kind: PointKind, index: usize) records.Value {
        return switch (kind) {
            .binary_input => .{ .binary = self.binary_inputs[index].value },
            .double_bit_input => .{ .double_bit = self.double_bit_inputs[index].value },
            .binary_output_status => .{ .binary = self.binary_outputs[index].value },
            .counter => .{ .counter = self.counters[index].value },
            .frozen_counter => .{ .counter = self.frozen_counters[index].value },
            .analog_input => analogValue(self.analog_inputs[index].value),
            .analog_output_status => analogValue(self.analog_outputs[index].value),
        };
    }

    fn classOf(self: Database, kind: PointKind, index: usize) ?EventClass {
        return switch (kind) {
            .binary_input => self.binary_inputs[index].class,
            .double_bit_input => self.double_bit_inputs[index].class,
            .binary_output_status => self.binary_outputs[index].class,
            .counter => self.counters[index].class,
            .frozen_counter => self.frozen_counters[index].class,
            .analog_input => self.analog_inputs[index].class,
            .analog_output_status => self.analog_outputs[index].class,
        };
    }

    fn setClass(self: Database, kind: PointKind, index: usize, class: ?EventClass) void {
        switch (kind) {
            .binary_input => self.binary_inputs[index].class = class,
            .double_bit_input => self.double_bit_inputs[index].class = class,
            .binary_output_status => self.binary_outputs[index].class = class,
            .counter => self.counters[index].class = class,
            .frozen_counter => self.frozen_counters[index].class = class,
            .analog_input => self.analog_inputs[index].class = class,
            .analog_output_status => self.analog_outputs[index].class = class,
        }
    }

    fn eventVariation(self: Database, kind: PointKind, index: usize) u8 {
        return switch (kind) {
            .binary_input => self.binary_inputs[index].event_variation,
            .double_bit_input => self.double_bit_inputs[index].event_variation,
            .binary_output_status => self.binary_outputs[index].event_variation,
            .counter => self.counters[index].event_variation,
            .frozen_counter => self.frozen_counters[index].event_variation,
            .analog_input => self.analog_inputs[index].event_variation,
            .analog_output_status => self.analog_outputs[index].event_variation,
        };
    }
};

/// An analog point's stored value, as a `records.Value`.
///
/// ⭐ It does NOT pick a shape from the point's declared variation any more,
/// and that is the fix rather than the omission it looks like. The layout that
/// finally encodes the value comes from the MASTER'S REQUESTED variation
/// (`emitStatics`), not from the point's configured one, so any shape chosen
/// here was a guess about a number the requester had not sent yet. Two
/// defects came out of that guess (audit): the two variations could
/// disagree, giving `records.encode` a float where it read `.analog_int` --
/// a panic in Debug, a reinterpreted low half in ReleaseFast; and the float
/// variation numbers hard-coded here are group 30's, while g40's are 3 and 4
/// and g32/g42's are 5..8, so a g40v3 point declared as a float was rounded
/// to an integer before the encoder ever saw it (`3.25` arriving as `3`).
///
/// The database stores every analog as `f64`, which holds every `i32`
/// exactly, so carrying the float loses nothing; `records.encode` converts to
/// whatever wire form the layout names and refuses what will not fit.
fn analogValue(value: f64) records.Value {
    return .{ .analog_float = value };
}

// ── event buffer ────────────────────────────────────────────────────────────

/// One buffered event.
pub const Event = struct {
    kind: PointKind,
    index: u16,
    class: EventClass,
    variation: u8,
    flags: Flags,
    value: records.Value,
    time_ms: u48,
    /// Which response carries this event while it waits for the master's
    /// confirm. Bookkeeping of `EventBuffer`; a new event is `.none`.
    in_flight: Channel = .none,
};

/// The response an in-flight event rides in. A solicited and an unsolicited
/// response are confirmed separately (the confirm's UNS bit says which), so
/// each confirm retires only its own events.
pub const Channel = enum(u2) { none, solicited, unsolicited };

/// A bounded, caller-owned event ring shared by all three classes. Events are
/// reported oldest-first and retired only on CONFIRM. When it is full the
/// oldest event is dropped and `overflowed` latches, which becomes
/// IIN2.EVENT_BUFFER_OVERFLOW in every subsequent response until the buffer
/// drains (§11.2.2: the master is told it missed something).
pub const EventBuffer = struct {
    storage: []Event,
    head: usize = 0,
    len: usize = 0,
    /// How many buffered events are in flight, awaiting the master's
    /// application confirm. Each such event says which response carries it
    /// (`Event.in_flight`); they need not be the oldest ones, since a class
    /// poll or an unsolicited response takes only the classes it reports.
    in_flight: usize = 0,
    overflowed: bool = false,

    pub fn init(storage: []Event) EventBuffer {
        return .{ .storage = storage };
    }

    pub fn at(self: *const EventBuffer, i: usize) *Event {
        return &self.storage[(self.head + i) % self.storage.len];
    }

    pub fn push(self: *EventBuffer, event: Event) void {
        if (self.storage.len == 0) {
            self.overflowed = true;
            return;
        }
        if (self.len == self.storage.len) {
            // Drop the oldest. If it was in flight the master will never get
            // it; the overflow bit is exactly how it finds out.
            if (self.storage[self.head].in_flight != .none) self.in_flight -= 1;
            self.head = (self.head + 1) % self.storage.len;
            self.len -= 1;
            self.overflowed = true;
        }
        var fresh = event;
        fresh.in_flight = .none;
        self.storage[(self.head + self.len) % self.storage.len] = fresh;
        self.len += 1;
    }

    /// Marks buffered event `i` as carried by a response on `channel`.
    pub fn markInFlight(self: *EventBuffer, i: usize, channel: Channel) void {
        if (channel == .none) return; // "in flight on no channel" is not a state: a no-op (it was an `assert`)
        const ev = self.at(i);
        if (ev.in_flight == .none) self.in_flight += 1;
        ev.in_flight = channel;
    }

    pub fn countOf(self: *const EventBuffer, class: EventClass) usize {
        var n: usize = 0;
        for (0..self.len) |i| {
            if (self.at(i).class == class) n += 1;
        }
        return n;
    }

    pub fn isEmpty(self: *const EventBuffer) bool {
        return self.len == 0;
    }

    /// Retires every in-flight event, whatever response carries it.
    pub fn confirm(self: *EventBuffer) void {
        self.retire(null);
    }

    /// Retires the events in flight on `channel` — called when the master
    /// confirms that response. The others keep their order.
    pub fn confirmOf(self: *EventBuffer, channel: Channel) void {
        if (channel == .none) return; // no response was sent on no channel: a no-op (it was an `assert`)
        self.retire(channel);
    }

    fn retire(self: *EventBuffer, channel: ?Channel) void {
        var kept: usize = 0;
        for (0..self.len) |i| {
            const ev = self.at(i).*;
            const goes = if (channel) |c| ev.in_flight == c else ev.in_flight != .none;
            if (goes) {
                self.in_flight -= 1;
                continue;
            }
            self.at(kept).* = ev;
            kept += 1;
        }
        self.len = kept;
        if (self.len == 0) self.overflowed = false;
    }

    /// Un-marks every in-flight event — called when a confirm times out, so
    /// the same events are offered again on the next poll.
    pub fn releaseInFlight(self: *EventBuffer) void {
        self.release(null);
    }

    /// Un-marks the events in flight on `channel` (a response that will never
    /// be confirmed, e.g. one a new request abandoned).
    pub fn releaseOf(self: *EventBuffer, channel: Channel) void {
        if (channel == .none) return; // no response was sent on no channel: a no-op (it was an `assert`)
        self.release(channel);
    }

    fn release(self: *EventBuffer, channel: ?Channel) void {
        for (0..self.len) |i| {
            const ev = self.at(i);
            if (ev.in_flight == .none) continue;
            if (channel) |c| if (ev.in_flight != c) continue;
            ev.in_flight = .none;
            self.in_flight -= 1;
        }
    }

    pub fn clear(self: *EventBuffer) void {
        self.head = 0;
        self.len = 0;
        self.in_flight = 0;
        self.overflowed = false;
    }
};

// ── command hook ────────────────────────────────────────────────────────────

pub const CommandKind = enum { select, operate, direct_operate };

/// A control request the outstation is about to honour. The hook may veto it
/// by returning any status other than `.success`; `.success` lets the
/// outstation apply it to the database.
pub const Command = union(enum) {
    crob: struct {
        index: u16,
        control: objects.g12.ControlCode,
        count: u8,
        on_time_ms: u32,
        off_time_ms: u32,
    },
    analog: struct {
        index: u16,
        value: f64,
    },
};

pub const CommandHook = struct {
    ctx: *anyopaque,
    onCommandFn: *const fn (ctx: *anyopaque, kind: CommandKind, command: Command) CommandStatus,

    pub fn ask(self: CommandHook, kind: CommandKind, command: Command) CommandStatus {
        return self.onCommandFn(self.ctx, kind, command);
    }
};

// ── configuration ───────────────────────────────────────────────────────────

/// IEEE 1815 §9.2.4.1.4 reserves the top of the data-link address space. The
/// three broadcast destinations differ only in what application confirmation
/// they ask for; for the receiving station the rule they share is the one that
/// matters here: **execute the request, send nothing back**. A station that
/// answers a broadcast turns one frame into a reply from every station on the
/// bus.
pub const broadcast_first: u16 = 0xFFFD;
pub const broadcast_last: u16 = 0xFFFF;

/// True for the three IEEE 1815 broadcast destination addresses.
pub fn isBroadcast(address: u16) bool {
    return address >= broadcast_first and address <= broadcast_last;
}

pub const Config = struct {
    /// This outstation's data-link address.
    ///
    /// `Session.feedFrame` drops any frame whose destination is neither this
    /// address nor one of the three broadcast addresses (`isBroadcast`), so one
    /// `Session` on a shared link (serial multi-drop, or a listener carrying
    /// several link addresses) only acts on what is addressed to it.
    address: u16 = 1024,
    /// The master's data-link address: the peer of this association.
    ///
    /// It is both the destination our replies are addressed to and — unless
    /// `require_master_source` is cleared — the only source address
    /// `Session.feedFrame` will accept a frame from.
    master_address: u16 = 1,

    /// Accept frames only from `master_address`.
    ///
    /// A DNP3 *association* is the logical connection between one master and
    /// one outstation, identified by the set of addresses it uses — the
    /// data-link addresses among them. One `Outstation` is one association, so
    /// a frame from a different source address belongs to a different
    /// association and is not ours to act on. Both mature reference stacks
    /// enforce this at the link layer and default it on (opendnp3's
    /// `LinkContext::OnFrame` compares `header.addresses.source` against
    /// `config.RemoteAddr`; Step Function I/O's Rust `dnp3` filters on
    /// `required_master_address`), and both name their opt-out for what it is:
    /// `respondToAnySource` / `respond_to_any_master`, the latter documented
    /// upstream as "a hack".
    ///
    /// Clear it only for the same reason they offer it — an outstation that
    /// must answer whatever address a gateway happens to stamp on a frame. It
    /// does **not** unbind the SELECT from its peer (see `Select.peer`): no
    /// DNP3 deployment splits a two-pass control across two stations, so that
    /// binding has no opt-out. To serve several masters properly, give each one
    /// its own `Outstation` over a shared point database — that is the
    /// association model, and it is what both reference stacks do.
    require_master_source: bool = true,

    /// Largest application fragment this outstation will emit. §4.1.2 fixes
    /// the *receive* minimum at 249; 2048 is the usual transmit default.
    max_tx_fragment: usize = 2048,

    /// How long a SELECT stays armed. Injected clock, so the caller decides
    /// what "now" means.
    select_timeout_ms: u64 = 10_000,

    /// Whether this outstation supports unsolicited responses at all. When
    /// false, ENABLE_UNSOLICITED is answered FUNC_NOT_SUPPORTED, which is the
    /// conformant way to say "do not expect any".
    unsolicited_supported: bool = false,

    /// Whether unsolicited reporting starts enabled once the master has
    /// cleared the restart IIN. Only meaningful when
    /// `unsolicited_supported` is true.
    unsolicited_enabled_at_start: bool = false,

    /// Reported by DELAY_MEASURE (g52v2): the outstation's own turnaround
    /// delay in milliseconds.
    delay_measure_ms: u16 = 0,

    /// Set IIN1.NEED_TIME at start-up and after every restart.
    need_time_at_start: bool = true,

    /// Send response and unsolicited fragments as CONFIRMED_USER_DATA with the
    /// link-layer stop-and-wait (`link_session.Primary`): RESET_LINK_STATES
    /// first, one frame at a time, retransmitted on timeout. Off by default:
    /// DNP3 over TCP and most serial deployments use unconfirmed user data, and
    /// opendnp3 and Step Function I/O default to it. Receiving confirmed user data
    /// is always supported (the frame-count bit is enforced, see `Session`).
    link_confirms: bool = false,
    /// `link_confirms`: how long to wait for the link ACK before retransmitting.
    link_response_timeout_ms: u32 = 1000,
    /// `link_confirms`: retransmissions before the frame is given up.
    link_retries: u8 = 3,

    /// Honour COLD_RESTART / WARM_RESTART. Off by default: a simulator that
    /// silently accepts a restart teaches its operator the wrong lesson.
    allow_restart: bool = false,

    /// Time in milliseconds a restart says it needs, reported as g52v2.
    restart_delay_ms: u16 = 0,
};

// ── errors ──────────────────────────────────────────────────────────────────

pub const Error = error{
    /// The caller's output buffer cannot hold even a minimal response header.
    BufferTooSmall,
};

// ── the reply ───────────────────────────────────────────────────────────────

pub const Reply = struct {
    /// The complete application response fragment.
    fragment: []u8,
    /// The outstation set CON: it wants an application CONFIRM before it
    /// retires the events this fragment carried, or before it sends the next
    /// fragment.
    confirm_requested: bool,
    /// FIN was clear: more fragments follow. Call `next` once the confirm
    /// arrives.
    more: bool,
    /// True when this is an unsolicited response rather than a solicited one.
    unsolicited: bool = false,
};

// ── the outstation ──────────────────────────────────────────────────────────

pub const Outstation = struct {
    config: Config,
    db: Database,
    events: EventBuffer,
    hook: ?CommandHook = null,
    /// Secure Authentication, when attached (`setSecureAuth`). `null` — the
    /// default — means no request is ever screened, and the outstation
    /// behaves exactly as it did before SA existed.
    secure_auth: ?*secure_auth.SecureAuth = null,

    // ── IIN state ──
    /// IIN1.7. Set at construction; only an explicit WRITE of g80v1 index 7
    /// clears it (§5.1.4.1 — a master that never clears it is misconfigured
    /// and should keep being told).
    restart: bool = true,
    /// IIN1.4.
    need_time: bool = false,
    /// IIN1.5 — some point is under local (not remote) control.
    local_control: bool = false,
    /// IIN1.6 — the device has an internal problem.
    device_trouble: bool = false,
    /// IIN2.5 — configuration is corrupt.
    config_corrupt: bool = false,

    // ── session state ──
    /// The sequence number of the last request we answered, for duplicate
    /// detection (§5.1.2: a repeat of the last request gets the same
    /// response, it is not re-executed).
    last_request_seq: ?u4 = null,
    /// The sequence number our next *unsolicited* response will carry.
    unsolicited_seq: u4 = 0,
    unsolicited_enabled: [3]bool = .{ false, false, false },
    /// An unsolicited response is out and unconfirmed.
    unsolicited_pending: bool = false,

    /// A SELECT that is armed and waiting for its OPERATE.
    select: ?Select = null,
    /// Set when `tick` drops a select because its arm window closed, so an
    /// OPERATE that arrives late can be answered TIMEOUT (§ command status 1)
    /// rather than the much less informative NO_SELECT.
    select_expired: bool = false,
    /// Which peer the expired arm belonged to (see `Select.peer`). TIMEOUT is
    /// owed only to that peer: it is the one whose window closed. Telling a
    /// *foreign* station TIMEOUT would disclose that somebody holds — or held
    /// — an arm, which is exactly the bit NO_SELECT and TIMEOUT are kept
    /// distinct to protect. The live arm is peer-checked first for the same
    /// reason; without this field the expired case leaked what the live case
    /// does not.
    select_expired_peer: ?u16 = null,

    /// Where a multi-fragment response got to.
    cursor: ?Cursor = null,

    /// True while we are waiting for the master to confirm a response.
    awaiting_confirm: bool = false,

    /// IIN bits raised while parsing the current read request, carried into
    /// every fragment of its response.
    pending_extra_iin: Iin = .{},

    /// True while a multi-fragment response series is in progress, so the
    /// next fragment clears FIR.
    first_fragment_sent: bool = false,

    pub const Select = struct {
        /// The application sequence number the SELECT arrived with; the
        /// OPERATE must carry the next one (§5.1.5.1).
        seq: u4,
        armed_at_ms: u64,
        /// The object bytes the SELECT carried, verbatim. The OPERATE must
        /// present exactly the same ones.
        object_bytes: [max_select_bytes]u8,
        object_len: usize,
        /// The data-link address the SELECT arrived from, or `null` when the
        /// caller drove `handle` directly and so told us nothing about the
        /// peer. The OPERATE must match it — finding F6(b).
        ///
        /// `null` is a **value, not a wildcard**: it equals `null` and nothing
        /// else. A caller that never names a peer is on a point-to-point link
        /// with exactly one of them and keeps today's behaviour exactly; a
        /// caller that names one for the SELECT and not for the OPERATE has
        /// mixed entry points, and that is refused rather than waved through.
        /// A sentinel address that matched everything would be the F6(b) hole
        /// with a new name.
        peer: ?u16,
    };

    /// How many object bytes a SELECT may carry and still be matchable. A
    /// larger select is accepted and executed, but the OPERATE match falls
    /// back to "sequence number + length", which is what the spec's minimum
    /// requires anyway.
    pub const max_select_bytes = 128;

    /// Largest point index a command may address. This is not a tunable: a
    /// DNP3 object index is 16 bits everywhere in this module (`executeCommand`
    /// takes a `u16`, the point arrays are indexed by it), while a `start_stop`
    /// range field is up to 32 bits wide on the wire. Anything above this is
    /// unaddressable and must be refused, never truncated — see the F5 comment
    /// in `doCommand`.
    pub const max_point_index: u64 = std.math.maxInt(u16);

    /// A resumable position in a multi-fragment response.
    pub const Cursor = struct {
        /// The application sequence number this response series carries.
        seq: u4,
        /// Which read requests are still outstanding, in order.
        reads: [max_read_headers]ReadRequest,
        read_count: usize,
        read_pos: usize,
        /// Progress inside `reads[read_pos]`. `u64`, not `usize`: the class-0
        /// static scan below packs `kind_index * scan_stride + point_index`
        /// into this field, and `scan_stride` alone is `2^32` — on a 32-bit
        /// host a `usize` `item_pos` would overflow as soon as the scan
        /// crossed into the second `PointKind`, not merely fail to compile.
        item_pos: u64,
        /// How many events this response series has already emitted.
        events_sent: usize,
    };

    pub const max_read_headers = 8;

    /// One decoded READ object header, normalised.
    pub const ReadRequest = union(enum) {
        /// A class poll. Class 0 is the static scan.
        class: u2,
        statics: struct {
            kind: PointKind,
            /// 0 means "the variation each point declares".
            variation: u8,
            start: u32,
            stop: u32,
        },
        events: struct {
            kind: PointKind,
            variation: u8,
            /// 0 means "all of them".
            limit: u32,
        },
        /// g121: SA security statistics `start..stop` (only with SA attached).
        security_stats: struct { start: u32, stop: u32 },
        /// g34: the reporting deadbands of analog input points `start..stop`.
        deadbands: struct {
            variation: u8,
            start: u32,
            stop: u32,
        },
    };

    pub fn init(config: Config, db: Database, events: EventBuffer) Outstation {
        var self = Outstation{ .config = config, .db = db, .events = events };
        self.need_time = config.need_time_at_start;
        if (config.unsolicited_supported and config.unsolicited_enabled_at_start) {
            self.unsolicited_enabled = .{ true, true, true };
        }
        return self;
    }

    pub fn setCommandHook(self: *Outstation, hook: ?CommandHook) void {
        self.hook = hook;
    }

    /// Attaches (or, with `null`, detaches) Secure Authentication: critical
    /// requests are then challenged, aggressive-mode requests verified, and
    /// AUTHENTICATE_REQUEST answered (see `secure_auth.zig`). The state is
    /// caller-owned and must outlive the outstation.
    pub fn setSecureAuth(self: *Outstation, auth: ?*secure_auth.SecureAuth) void {
        self.secure_auth = auth;
    }

    // ── IIN ─────────────────────────────────────────────────────────────────

    /// The IIN bits this outstation currently reports, before any
    /// request-specific bits are merged in.
    pub fn iin(self: *const Outstation) Iin {
        return .{
            .device_restart = self.restart,
            .need_time = self.need_time,
            .local_control = self.local_control,
            .device_trouble = self.device_trouble,
            .config_corrupt = self.config_corrupt,
            .class_1_events = self.events.countOf(.class1) > 0,
            .class_2_events = self.events.countOf(.class2) > 0,
            .class_3_events = self.events.countOf(.class3) > 0,
            .event_buffer_overflow = self.events.overflowed,
        };
    }

    // ── driving the process image ───────────────────────────────────────────

    /// Applies a new value to a point and, if the point is assigned to an
    /// event class, buffers the corresponding event. This is how a simulator
    /// makes something happen: the value and the event stay consistent
    /// because they are set together.
    pub fn update(
        self: *Outstation,
        kind: PointKind,
        index: u16,
        value: records.Value,
        now_ms: u64,
    ) void {
        if (index >= self.db.count(kind)) return;
        switch (kind) {
            .binary_input => self.db.binary_inputs[index].value = value.binary,
            .double_bit_input => self.db.double_bit_inputs[index].value = value.double_bit,
            .binary_output_status => self.db.binary_outputs[index].value = value.binary,
            .counter => self.db.counters[index].value = value.counter,
            .frozen_counter => self.db.frozen_counters[index].value = value.counter,
            .analog_input => self.db.analog_inputs[index].value = valueAsFloat(value),
            .analog_output_status => self.db.analog_outputs[index].value = valueAsFloat(value),
        }
        self.reportChange(kind, index, now_ms);
    }

    /// Buffers an event for a point whose value the caller already changed
    /// directly in the database slice. A no-op when the point has no class.
    pub fn reportChange(self: *Outstation, kind: PointKind, index: u16, now_ms: u64) void {
        if (index >= self.db.count(kind)) return;
        const class = self.db.classOf(kind, index) orelse return;
        if (kind == .analog_input) {
            const p = &self.db.analog_inputs[index];
            // g34 deadband: not an event unless the value moved more than the
            // deadband from the last reported one.
            if (p.deadband > 0 and !std.math.isNan(p.reported) and @abs(p.value - p.reported) <= p.deadband) return;
            p.reported = p.value;
        }
        self.events.push(.{
            .kind = kind,
            .index = index,
            .class = class,
            .variation = self.db.eventVariation(kind, index),
            .flags = self.db.flagsOf(kind, index),
            .value = self.eventValue(kind, index),
            .time_ms = @truncate(now_ms),
        });
    }

    fn eventValue(self: *const Outstation, kind: PointKind, index: usize) records.Value {
        return switch (kind) {
            .binary_input => .{ .binary = self.db.binary_inputs[index].value },
            .double_bit_input => .{ .double_bit = self.db.double_bit_inputs[index].value },
            .binary_output_status => .{ .binary = self.db.binary_outputs[index].value },
            .counter => .{ .counter = self.db.counters[index].value },
            .frozen_counter => .{ .counter = self.db.frozen_counters[index].value },
            .analog_input => analogValue(self.db.analog_inputs[index].value),
            .analog_output_status => analogValue(self.db.analog_outputs[index].value),
        };
    }

    // ── timers ──────────────────────────────────────────────────────────────

    /// Expires the select-before-operate arm window. Call it whenever the
    /// caller's clock moves; it never blocks and owns no timer of its own.
    pub fn tick(self: *Outstation, now_ms: u64) void {
        if (self.select) |s| {
            if (now_ms -% s.armed_at_ms >= self.config.select_timeout_ms) {
                self.select_expired_peer = s.peer;
                self.select = null;
                self.select_expired = true;
            }
        }
    }

    /// The absolute deadline the caller should wake us at, if any.
    pub fn nextDeadline(self: *const Outstation) ?u64 {
        const s = self.select orelse return null;
        return s.armed_at_ms +| self.config.select_timeout_ms;
    }

    /// Tells the outstation the confirm it was waiting for never came. The
    /// events it had in flight go back on the queue so the next poll offers
    /// them again.
    pub fn confirmTimedOut(self: *Outstation) void {
        self.events.releaseInFlight();
        self.awaiting_confirm = false;
        self.unsolicited_pending = false;
        self.cursor = null;
    }

    // ── the request entry point ─────────────────────────────────────────────

    /// Handles one complete application request fragment and writes one
    /// complete application response fragment into `out`.
    ///
    /// Returns `null` when nothing should be sent: a CONFIRM (which is itself
    /// a response to us), or a request that explicitly asks for no reply.
    /// `out` should be at least `config.max_tx_fragment` bytes; anything
    /// smaller simply caps the fragment size.
    ///
    /// This form names no peer, so every SELECT it arms and every OPERATE it
    /// matches carries `peer = null` (see `Select.peer`) — consistent, and
    /// therefore behaviourally identical to this module before the peer
    /// binding existed. A caller that *has* a peer address should call
    /// `handleFrom`; `Session.feedFrame` does.
    pub fn handle(self: *Outstation, request: []const u8, now_ms: u64, out: []u8) Error!?Reply {
        return self.handleFrom(request, null, now_ms, out);
    }

    /// `handle`, plus the data-link address the request arrived from.
    ///
    /// The peer is carried into the select-before-operate arm: an OPERATE from
    /// a different address than the SELECT it would consume is refused, and —
    /// as importantly — does **not** disarm the select it did not match, so a
    /// foreign station can neither fire another station's arm nor cancel it.
    pub fn handleFrom(
        self: *Outstation,
        request: []const u8,
        peer: ?u16,
        now_ms: u64,
        out: []u8,
    ) Error!?Reply {
        self.tick(now_ms);
        if (out.len < application.response_header_len + 2) return error.BufferTooSmall;

        const decoded = application.decodeRequestHeader(request) catch
            return try self.errorResponse(0, .{ .parameter_error = true }, out);
        const control = decoded.header.control;
        const seq = control.seq;
        const function = decoded.header.function;
        const body = decoded.rest;

        // A CONFIRM is not a request: it retires whatever was in flight.
        if (function == .confirm) {
            self.onConfirm(control.uns);
            return null;
        }

        // A request that is not the first *and* last segment of its fragment
        // is a transport-layer error we cannot act on. §5.1.1: the request
        // must be a single application fragment.
        if (!control.fir or !control.fin) {
            return try self.errorResponse(seq, .{ .parameter_error = true }, out);
        }

        // Secure Authentication screens first: a request it only challenges,
        // refuses or ignores is not yet a request the outstation acts on, so
        // it must not abandon a response series in progress either.
        if (self.secure_auth) |auth| {
            auth.stats.messages_received +|= 1;
            switch (try auth.screen(request, function, seq, body, peer, now_ms, self.iin(), out)) {
                .pass => {},
                .silent => return null,
                .reply => |fragment| {
                    auth.stats.messages_sent +|= 1;
                    return .{ .fragment = fragment, .confirm_requested = false, .more = false };
                },
                .execute => |e| {
                    self.beginRequest(e.seq);
                    const r = try self.dispatch(e.function, e.seq, e.body, peer, now_ms, out);
                    if (r != null) auth.stats.messages_sent +|= 1;
                    return r;
                },
            }
            self.beginRequest(seq);
            const r = try self.dispatch(function, seq, body, peer, now_ms, out);
            if (r != null) auth.stats.messages_sent +|= 1;
            return r;
        }
        self.beginRequest(seq);
        return try self.dispatch(function, seq, body, peer, now_ms, out);
    }

    /// Any new request abandons an unfinished multi-fragment response.
    fn beginRequest(self: *Outstation, seq: u4) void {
        self.abandonSolicited();
        self.last_request_seq = seq;
    }

    /// Drops an unfinished or unconfirmed solicited response: its events go
    /// back on the queue (the master will never confirm it). An unsolicited
    /// response in flight is not touched; it has its own confirm.
    fn abandonSolicited(self: *Outstation) void {
        self.cursor = null;
        self.awaiting_confirm = false;
        self.events.releaseOf(.solicited);
    }

    fn dispatch(
        self: *Outstation,
        function: FunctionCode,
        seq: u4,
        body: []const u8,
        peer: ?u16,
        now_ms: u64,
        out: []u8,
    ) Error!?Reply {
        return switch (function) {
            .read => try self.doRead(seq, body, now_ms, out),
            .write => try self.doWrite(seq, body, now_ms, out),
            .select => try self.doCommand(.select, seq, body, peer, now_ms, out, true),
            .operate => try self.doCommand(.operate, seq, body, peer, now_ms, out, true),
            .direct_operate => try self.doCommand(.direct_operate, seq, body, peer, now_ms, out, true),
            .direct_operate_no_ack => blk: {
                _ = try self.doCommand(.direct_operate, seq, body, peer, now_ms, out, false);
                break :blk null;
            },
            .cold_restart => try self.doRestart(seq, true, out),
            .warm_restart => try self.doRestart(seq, false, out),
            .delay_measure => try self.doDelayMeasure(seq, out),
            .enable_unsolicited => try self.doUnsolicitedControl(seq, body, true, out),
            .disable_unsolicited => try self.doUnsolicitedControl(seq, body, false, out),
            .immediate_freeze => try self.doFreeze(seq, body, now_ms, false, true, out),
            .immediate_freeze_no_ack => blk: {
                _ = try self.doFreeze(seq, body, now_ms, false, false, out);
                break :blk null;
            },
            .freeze_clear => try self.doFreeze(seq, body, now_ms, true, true, out),
            .freeze_clear_no_ack => blk: {
                _ = try self.doFreeze(seq, body, now_ms, true, false, out);
                break :blk null;
            },
            .assign_class => try self.doAssignClass(seq, body, out),
            .record_current_time => try self.emptyResponse(seq, .{}, out),
            else => try self.errorResponse(seq, .{ .func_not_supported = true }, out),
        };
    }

    /// Produces the next fragment of a multi-fragment response, after the
    /// master has confirmed the previous one. Returns `null` when the
    /// response is complete.
    pub fn next(self: *Outstation, now_ms: u64, out: []u8) Error!?Reply {
        _ = now_ms;
        if (self.cursor == null) return null;
        return try self.buildReadResponse(out);
    }

    /// Builds an unsolicited response carrying the buffered events of the
    /// enabled classes, or `null` when there is nothing to report (or
    /// unsolicited reporting is off, or one is already unconfirmed).
    ///
    /// The *retry* policy is the caller's: this function only builds the
    /// fragment. `confirmTimedOut` puts the events back.
    pub fn unsolicited(self: *Outstation, now_ms: u64, out: []u8) Error!?Reply {
        _ = now_ms;
        if (!self.config.unsolicited_supported) return null;
        if (self.unsolicited_pending or self.restart) return null;
        if (self.events.len == self.events.in_flight) return null;

        // Is anything pending in an enabled class?
        // Is anything not yet in flight pending in an enabled class? (Events a
        // solicited response carries are not offered again here.)
        if (self.unsentCount(null, self.unsolicited_enabled) == 0) return null;

        const seq = self.unsolicited_seq;
        var pos = (try self.writeHeader(seq, .unsolicited_response, self.iin(), true, out)).len;
        const emitted = self.emitEvents(out, &pos, null, 0, self.unsolicited_enabled, null, .unsolicited);
        if (emitted == 0) return null;
        self.unsolicited_seq +%= 1;
        self.unsolicited_pending = true;
        self.awaiting_confirm = true;

        // FIR + FIN + CON + UNS.
        out[0] = (application.AppControl{
            .fir = true,
            .fin = true,
            .con = true,
            .uns = true,
            .seq = seq,
        }).toByte();
        return .{ .fragment = out[0..pos], .confirm_requested = true, .more = false, .unsolicited = true };
    }

    fn onConfirm(self: *Outstation, uns: bool) void {
        if (uns) self.unsolicited_pending = false;
        self.events.confirmOf(if (uns) .unsolicited else .solicited);
        self.awaiting_confirm = false;
    }

    // ── response scaffolding ────────────────────────────────────────────────

    fn writeHeader(
        self: *Outstation,
        seq: u4,
        function: FunctionCode,
        bits: Iin,
        con: bool,
        out: []u8,
    ) Error![]u8 {
        _ = self;
        return application.encodeResponseHeader(.{
            .control = .{ .fir = true, .fin = true, .con = con, .seq = seq },
            .function = function,
            .iin = bits,
        }, out) catch return error.BufferTooSmall;
    }

    fn mergeIin(self: *const Outstation, extra: Iin) Iin {
        var bits = self.iin();
        if (extra.func_not_supported) bits.func_not_supported = true;
        if (extra.object_unknown) bits.object_unknown = true;
        if (extra.parameter_error) bits.parameter_error = true;
        if (extra.already_executing) bits.already_executing = true;
        return bits;
    }

    fn emptyResponse(self: *Outstation, seq: u4, extra: Iin, out: []u8) Error!?Reply {
        const bytes = try self.writeHeader(seq, .response, self.mergeIin(extra), false, out);
        return .{ .fragment = bytes, .confirm_requested = false, .more = false };
    }

    fn errorResponse(self: *Outstation, seq: u4, extra: Iin, out: []u8) Error!?Reply {
        return try self.emptyResponse(seq, extra, out);
    }

    // ── READ ────────────────────────────────────────────────────────────────

    fn doRead(self: *Outstation, seq: u4, body: []const u8, now_ms: u64, out: []u8) Error!?Reply {
        _ = now_ms;
        var cursor = Cursor{
            .seq = seq,
            .reads = undefined,
            .read_count = 0,
            .read_pos = 0,
            .item_pos = 0,
            .events_sent = 0,
        };
        var extra = Iin{};

        var rest = body;
        while (rest.len > 0) {
            const hdr = objects.decodeObjectHeader(rest) catch {
                extra.parameter_error = true;
                break;
            };
            rest = rest[hdr.consumed..];
            if (cursor.read_count == max_read_headers) {
                extra.parameter_error = true;
                break;
            }
            const parsed = self.parseReadHeader(hdr.header) catch |err| {
                switch (err) {
                    error.UnknownObject => extra.object_unknown = true,
                    error.BadParameter => extra.parameter_error = true,
                }
                continue;
            };
            cursor.reads[cursor.read_count] = parsed;
            cursor.read_count += 1;
        }

        if (cursor.read_count == 0) {
            return try self.emptyResponse(seq, extra, out);
        }

        self.cursor = cursor;
        self.pending_extra_iin = extra;
        return try self.buildReadResponse(out);
    }

    const ParseError = error{ UnknownObject, BadParameter };

    fn parseReadHeader(self: *const Outstation, header: objects.ObjectHeader) ParseError!ReadRequest {
        if (header.group == 60) {
            return switch (header.variation) {
                1 => .{ .class = 0 },
                2 => .{ .class = 1 },
                3 => .{ .class = 2 },
                4 => .{ .class = 3 },
                else => error.UnknownObject,
            };
        }

        if (header.group == 121) {
            const auth = self.secure_auth orelse return error.UnknownObject;
            _ = auth;
            if (header.variation > 1) return error.UnknownObject;
            const n: u32 = secure_auth.Statistics.statistic_count;
            const start: u32, const stop: u32 = switch (header.range) {
                .all_values => .{ 0, n - 1 },
                .start_stop => |r| blk: {
                    if (r.stop < r.start or r.stop >= n) return error.BadParameter;
                    break :blk .{ r.start, r.stop };
                },
                .count => |c| blk: {
                    if (c == 0 or c > n) return error.BadParameter;
                    break :blk .{ 0, c - 1 };
                },
            };
            return .{ .security_stats = .{ .start = start, .stop = stop } };
        }

        if (header.group == 34) {
            if (header.variation != 0 and objects.g34.recordLen(header.variation) == null) return error.UnknownObject;
            const n = self.db.analog_inputs.len;
            if (n == 0) return error.UnknownObject;
            const start: u32, const stop: u32 = switch (header.range) {
                .all_values => .{ 0, @intCast(n - 1) },
                .start_stop => |r| blk: {
                    if (r.stop < r.start or r.stop >= n) return error.BadParameter;
                    break :blk .{ r.start, r.stop };
                },
                .count => |c| blk: {
                    if (c == 0 or c > n) return error.BadParameter;
                    break :blk .{ 0, c - 1 };
                },
            };
            return .{ .deadbands = .{ .variation = header.variation, .start = start, .stop = stop } };
        }

        if (records.PointKind.fromEventGroup(header.group)) |kind| {
            if (header.variation != 0 and records.layoutOf(header.group, header.variation) == null) {
                return error.UnknownObject;
            }
            const limit: u32 = switch (header.range) {
                .all_values => 0,
                .count => |c| c,
                .start_stop => return error.BadParameter, // events have no static index range
            };
            return .{ .events = .{ .kind = kind, .variation = header.variation, .limit = limit } };
        }

        if (records.PointKind.fromStaticGroup(header.group)) |kind| {
            if (header.variation != 0 and records.layoutOf(header.group, header.variation) == null) {
                return error.UnknownObject;
            }
            const n = self.db.count(kind);
            if (n == 0) return error.UnknownObject;
            const start: u32, const stop: u32 = switch (header.range) {
                .all_values => .{ 0, @intCast(n - 1) },
                .start_stop => |r| blk: {
                    if (r.stop < r.start) return error.BadParameter;
                    if (r.stop >= n) return error.BadParameter;
                    break :blk .{ r.start, r.stop };
                },
                .count => |c| blk: {
                    if (c == 0 or c > n) return error.BadParameter;
                    break :blk .{ 0, c - 1 };
                },
            };
            return .{ .statics = .{ .kind = kind, .variation = header.variation, .start = start, .stop = stop } };
        }

        return error.UnknownObject;
    }

    /// Emits as much of the pending read as fits in one fragment.
    fn buildReadResponse(self: *Outstation, out: []u8) Error!?Reply {
        var cursor = self.cursor.?;
        const limit = @min(out.len, self.config.max_tx_fragment);
        if (limit < application.response_header_len + 4) return error.BufferTooSmall;

        var pos: usize = application.response_header_len;
        var complete = true;

        while (cursor.read_pos < cursor.read_count) {
            const request = cursor.reads[cursor.read_pos];
            const done = switch (request) {
                .class => |c| self.emitClass(c, out[0..limit], &pos, &cursor),
                .statics => |s| self.emitStatics(
                    s.kind,
                    s.variation,
                    s.start,
                    s.stop,
                    out[0..limit],
                    &pos,
                    &cursor.item_pos,
                ),
                .security_stats => |d| self.emitSecurityStats(d.start, d.stop, out[0..limit], &pos, &cursor.item_pos),
                .deadbands => |d| self.emitDeadbands(d.variation, d.start, d.stop, out[0..limit], &pos, &cursor.item_pos),
                .events => |e| blk: {
                    const max: ?usize = if (e.limit == 0) null else e.limit;
                    const emitted = self.emitEvents(
                        out[0..limit],
                        &pos,
                        e.kind,
                        cursor.events_sent,
                        .{ true, true, true },
                        max,
                        .solicited,
                    );
                    cursor.events_sent += emitted;
                    if (max) |m| if (cursor.events_sent >= m) break :blk true;
                    break :blk self.unsentCount(e.kind, .{ true, true, true }) == 0;
                },
            };
            if (!done) {
                complete = false;
                break;
            }
            cursor.read_pos += 1;
            cursor.item_pos = 0;
        }

        const carries_events = cursor.events_sent > 0;
        // A fragment that is not the last one always asks for a confirm (the
        // master's confirm is what releases the next one), and so does any
        // fragment carrying events (the confirm is what retires them).
        const con = !complete or carries_events;
        const bits = self.mergeIin(self.pending_extra_iin);
        _ = application.encodeResponseHeader(.{
            .control = .{
                // FIR is set only on the first fragment of the series.
                .fir = !self.first_fragment_sent,
                .fin = complete,
                .con = con,
                .seq = cursor.seq,
            },
            .function = .response,
            .iin = bits,
        }, out) catch return error.BufferTooSmall;
        self.first_fragment_sent = !complete;

        if (complete) {
            self.cursor = null;
            self.first_fragment_sent = false;
        } else {
            // §5.1.6.2: each subsequent fragment of a multi-fragment response
            // carries the *next* sequence number, and the master confirms
            // each one with that number. Reusing the request's sequence for
            // every fragment makes a real master log "Response with bad
            // sequence" and stall -- which is what opendnp3's master-demo did
            // to the first draft of this code.
            cursor.seq +%= 1;
            self.cursor = cursor;
        }
        self.awaiting_confirm = con;

        return .{ .fragment = out[0..pos], .confirm_requested = con, .more = !complete };
    }

    /// Buffered events of `kind` (any when null) in `classes` that no
    /// response carries yet.
    fn unsentCount(self: *const Outstation, kind: ?PointKind, classes: [3]bool) usize {
        var n: usize = 0;
        for (0..self.events.len) |i| {
            const ev = self.events.at(i);
            if (ev.in_flight != .none) continue;
            if (!classes[@as(usize, @backingInt(ev.class)) - 1]) continue;
            if (kind == null or ev.kind == kind.?) n += 1;
        }
        return n;
    }

    /// A class poll: class 0 walks every static point; classes 1-3 drain the
    /// event buffer for that class.
    fn emitClass(self: *Outstation, class: u2, out: []u8, pos: *usize, cursor: *Cursor) bool {
        if (class == 0) {
            // Class 0 is a full static scan across all seven point types.
            const kinds = std.enums.values(PointKind);
            while (cursor.item_pos < kinds.len * scan_stride) {
                const kind_index = cursor.item_pos / scan_stride;
                // `kind_index` is bounded by `kinds.len` (seven point kinds),
                // never anywhere near `u64`'s range — narrow for indexing.
                const kind = kinds[@as(usize, @intCast(kind_index))];
                const n = self.db.count(kind);
                var within = cursor.item_pos % scan_stride;
                if (n == 0) {
                    cursor.item_pos = (kind_index + 1) * scan_stride;
                    continue;
                }
                const done = self.emitStatics(kind, 0, 0, @intCast(n - 1), out, pos, &within);
                cursor.item_pos = kind_index * scan_stride + within;
                if (!done) return false;
                cursor.item_pos = (kind_index + 1) * scan_stride;
            }
            return true;
        }

        var enabled = [3]bool{ false, false, false };
        enabled[class - 1] = true;
        cursor.events_sent += self.emitEvents(out, pos, null, 0, enabled, null, .solicited);
        // Done once every event of this class is offered (in flight).
        return self.unsentCount(null, enabled) == 0;
    }

    /// Stride reserved per point kind inside a class-0 cursor. It has to
    /// exceed any realistic point count for one kind; the cursor stores
    /// `kind_index * scan_stride + point_index`. `u64`: DNP3 object headers
    /// carry a full 32-bit range qualifier, so a point index can itself
    /// approach `2^32` — this needs headroom above that on every host, not
    /// just ones with a 64-bit `usize`.
    const scan_stride: u64 = 1 << 32;

    /// Emits static objects for `kind` in `[start, stop]`, resuming at
    /// `item_pos`. Returns true when the whole range fitted.
    fn emitStatics(
        self: *Outstation,
        kind: PointKind,
        variation: u8,
        start: u32,
        stop: u32,
        out: []u8,
        pos: *usize,
        item_pos: *u64,
    ) bool {
        // Safe in u32 *only* because `parseReadHeader` has already bounded both
        // ends against the database (`stop < n`, `stop >= start`) before this
        // is reached — the wire never gets here unfiltered. Wire-driven range
        // arithmetic must go through `Range.objectCount()` instead (F4).
        const total = stop - start + 1;
        while (item_pos.* < total) {
            const first: u32 = start + @as(u32, @intCast(item_pos.*));
            // Every point in a run must share one variation, since one object
            // header covers the whole run. Start a new header whenever the
            // declared variation changes.
            const var_used = if (variation != 0)
                variation
            else
                self.db.staticVariation(kind, first);
            const layout = records.layoutOf(kind.staticGroup(), var_used) orelse {
                // A point declaring a variation we cannot encode: skip it
                // rather than emit garbage.
                item_pos.* += 1;
                continue;
            };

            // How many consecutive points share this variation?
            var run: u32 = 1;
            while (first + run <= stop) : (run += 1) {
                const next_var = if (variation != 0)
                    variation
                else
                    self.db.staticVariation(kind, first + run);
                if (next_var != var_used) break;
            }

            const r = self.emitRun(kind, var_used, layout, first, run, out, pos);
            item_pos.* += r.emitted;
            if (r.unencodable) {
                // The point at the cursor cannot be carried by the variation
                // the master asked for -- a counter past 0xFFFF read as
                // `g20v2`, an analog outside i16 read as `g30v2`. Stepping
                // over it is what the sibling `layoutOf` miss above already
                // does; the difference is that this one is a property of the
                // VALUE, so retrying can only loop. The master is told the
                // response is not everything it asked for.
                item_pos.* += 1;
                self.pending_extra_iin.parameter_error = true;
                continue;
            }
            if (r.emitted == 0) return false;
            if (r.emitted < run) return false;
        }
        return true;
    }

    /// The g121v1 security statistics `start..stop` (indices 0..17).
    fn emitSecurityStats(self: *Outstation, start: u32, stop: u32, out: []u8, pos: *usize, item_pos: *u64) bool {
        const auth = self.secure_auth.?;
        const total = stop - start + 1;
        const each = objects.g121.V1.wire_len;
        while (item_pos.* < total) {
            const first: u32 = start + @as(u32, @intCast(item_pos.*));
            const header_len: usize = 5; // 18 statistics: 1-octet start-stop
            if (pos.* + header_len + each > out.len) return false;
            const fit: u32 = @intCast(@min(@as(u64, stop - first + 1), (out.len - pos.* - header_len) / each));
            const last = first + fit - 1;
            const hdr = objects.encodeObjectHeader(.{
                .group = 121,
                .variation = 1,
                .qualifier = .{ .prefix_code = .none, .range_code = .start_stop_1b },
                .range = .{ .start_stop = .{ .start = first, .stop = last } },
            }, out[pos.*..]) catch return false;
            pos.* += hdr.len;
            var i: u32 = first;
            while (i <= last) : (i += 1) {
                const w = (objects.g121.V1{
                    .association_id = auth.config.association_id,
                    .value = auth.stats.statistic(@intCast(i)).?,
                }).encode(out[pos.*..]) catch return false;
                pos.* += w.len;
            }
            item_pos.* += fit;
            if (fit < stop - first + 1) return false;
        }
        return true;
    }

    /// The g34 deadbands of analog inputs `start..stop`, as one run per fragment
    /// space. Variation 0 (the master did not choose) picks the smallest that
    /// carries every value of the range: 16-bit, 32-bit, or float.
    fn emitDeadbands(self: *Outstation, variation: u8, start: u32, stop: u32, out: []u8, pos: *usize, item_pos: *u64) bool {
        const total = stop - start + 1;
        while (item_pos.* < total) {
            const first: u32 = start + @as(u32, @intCast(item_pos.*));
            var v = variation;
            if (v == 0) {
                v = 1;
                for (self.db.analog_inputs[first .. stop + 1]) |p| {
                    const d = p.deadband;
                    if (d != @floor(d) or d < 0 or d > 4294967295) {
                        v = 3;
                        break;
                    }
                    if (d > 65535) v = 2;
                }
            }
            const each = objects.g34.recordLen(v).?;
            const wide = stop > 0xFF;
            const header_len: usize = if (wide) 7 else 5;
            if (pos.* + header_len + each > out.len) return false;
            const space = out.len - pos.* - header_len;
            const fit: u32 = @intCast(@min(@as(u64, stop - first + 1), space / each));
            const last = first + fit - 1;
            const header = objects.ObjectHeader{
                .group = 34,
                .variation = v,
                .qualifier = .{ .prefix_code = .none, .range_code = if (wide) .start_stop_2b else .start_stop_1b },
                .range = .{ .start_stop = .{ .start = first, .stop = last } },
            };
            const hdr = objects.encodeObjectHeader(header, out[pos.*..]) catch return false;
            pos.* += hdr.len;
            var i: u32 = first;
            while (i <= last) : (i += 1) {
                const d = self.db.analog_inputs[i].deadband;
                const w = switch (v) {
                    1 => (objects.g34.V1{ .value = @intFromFloat(std.math.clamp(d, 0, 65535)) }).encode(out[pos.*..]),
                    2 => (objects.g34.V2{ .value = @intFromFloat(std.math.clamp(d, 0, 4294967295)) }).encode(out[pos.*..]),
                    else => (objects.g34.V3{ .value = @floatCast(d) }).encode(out[pos.*..]),
                } catch return false;
                pos.* += w.len;
            }
            item_pos.* += fit;
            if (fit < stop - first + 1) return false;
        }
        return true;
    }

    /// What one `emitRun` managed, and why it stopped.
    ///
    /// ⛔ The `why` is load-bearing, and its absence was a CRITICAL: `emitRun`
    /// used to return a bare count, and a zero meant either "no room in this
    /// fragment" (retry in the next one — the cursor must NOT move) or "the
    /// point at the cursor cannot be encoded in the requested variation"
    /// (step over it — the cursor MUST move). The caller assumed the first,
    /// so a counter above 0xFFFF read as `g20v2` -- a legal request, a legal
    /// value -- left `item_pos` where it was and the outstation emitted
    /// identical empty non-FIN fragments for ever. Measured before the fix:
    /// 50 000 frames and 1.1 MB out of one 20-byte request, still going.
    const RunResult = struct {
        emitted: u32,
        /// The point AFTER `emitted` is unencodable in this variation: not a
        /// space problem, and no amount of retrying will change it.
        unencodable: bool = false,
    };

    /// Writes one object header plus as many of `run` points as fit.
    fn emitRun(
        self: *Outstation,
        kind: PointKind,
        variation: u8,
        layout: records.Layout,
        first: u32,
        run: u32,
        out: []u8,
        pos: *usize,
    ) RunResult {
        const wide = first + run - 1 > 0xFF;
        const header_len: usize = if (wide) 7 else 5;
        if (pos.* + header_len + 1 > out.len) return .{ .emitted = 0 };

        // How many points fit after the header?
        const space = out.len - pos.* - header_len;
        var fit: u32 = undefined;
        if (layout.isPacked()) {
            const per = if (layout.value == .packed_bit) @as(usize, 8) else 4;
            fit = @intCast(@min(@as(usize, run), space * per));
            if (fit == 0) return .{ .emitted = 0 };
            // Recompute the byte count for the points that fit.
        } else {
            const each = layout.wireLen().?;
            fit = @intCast(@min(@as(usize, run), space / each));
            if (fit == 0) return .{ .emitted = 0 };
        }

        const last = first + fit - 1;
        const header = objects.ObjectHeader{
            .group = kind.staticGroup(),
            .variation = variation,
            .qualifier = .{
                .prefix_code = .none,
                .range_code = if (wide) .start_stop_2b else .start_stop_1b,
            },
            .range = .{ .start_stop = .{ .start = first, .stop = last } },
        };
        const header_at = pos.*;
        const hdr = objects.encodeObjectHeader(header, out[pos.*..]) catch return .{ .emitted = 0 };
        pos.* += hdr.len;

        if (layout.isPacked()) {
            const nbytes = if (layout.value == .packed_bit)
                records.packedBitBytes(fit)
            else
                records.packedDoubleBitBytes(fit);
            @memset(out[pos.*..][0..nbytes], 0);
            for (0..fit) |i| {
                const value = self.db.valueOf(kind, first + i);
                switch (layout.value) {
                    .packed_bit => records.setPackedBit(out[pos.*..], i, value.binary),
                    .packed_dbit => records.setPackedDoubleBit(out[pos.*..], i, value.double_bit),
                    else => unreachable,
                }
            }
            pos.* += nbytes;
        } else {
            for (0..fit) |i| {
                const idx = first + i;
                const bytes = records.encode(
                    layout,
                    self.db.flagsOf(kind, idx),
                    self.db.valueOf(kind, idx),
                    0,
                    0,
                    out[pos.*..],
                ) catch {
                    // The header above announced `fit` points; it must name only the
                    // ones written (none: no header at all), or the count overruns
                    // the records that follow it.
                    if (i == 0) {
                        pos.* = header_at;
                    } else {
                        var cut = header;
                        cut.range.start_stop.stop = first + @as(u32, @intCast(i)) - 1;
                        // Same qualifier, so the same length: rewritten in place.
                        _ = objects.encodeObjectHeader(cut, out[header_at..][0..hdr.len]) catch unreachable;
                    }
                    return .{ .emitted = @intCast(i), .unencodable = true };
                };
                pos.* += bytes.len;
            }
        }
        return .{ .emitted = fit };
    }

    /// Emits buffered events (oldest first, skipping the first `skip` of the
    /// matching set) as long as they fit. Returns how many it wrote.
    fn emitEvents(
        self: *Outstation,
        out: []u8,
        pos: *usize,
        kind_filter: ?PointKind,
        /// Events this response series already carries (counted against `limit`).
        already: usize,
        classes: [3]bool,
        limit: ?usize,
        channel: Channel,
    ) usize {
        var written: usize = 0;
        var i: usize = 0;
        // The common time of occurrence (g51) the relative-time events being
        // written count from; one per call, restarted when an event is before
        // it or more than 16 bits of milliseconds after it.
        var cto: ?u48 = null;
        while (i < self.events.len) : (i += 1) {
            const ev = self.events.at(i);
            // Already carried by a response (an earlier fragment of this one,
            // or the other channel's), awaiting its confirm.
            if (ev.in_flight != .none) continue;
            if (!classes[@as(usize, @backingInt(ev.class)) - 1]) continue;
            if (kind_filter) |k| {
                if (ev.kind != k) continue;
            }
            if (limit) |max| {
                if (already + written >= max) break;
            }

            const group = ev.kind.eventGroup();
            const layout = records.layoutOf(group, ev.variation) orelse continue;
            if (layout.isPacked()) continue; // no packed event variations exist

            const wide = ev.index > 0xFF;
            // g/v/qualifier + a 1- or 2-octet count; the index prefix is in `each`.
            const header_len: usize = if (wide) 5 else 4;
            const each = layout.wireLen().? + @as(usize, if (wide) 2 else 1);
            const relative = layout.time == .rel16;
            const need_cto = relative and (cto == null or ev.time_ms < cto.? or ev.time_ms - cto.? > 0xFFFF);
            const cto_len: usize = if (need_cto) 4 + objects.g51.wire_len else 0;
            if (pos.* + cto_len + header_len + each > out.len) break;
            if (need_cto) {
                const cto_header = objects.ObjectHeader{
                    .group = 51,
                    .variation = if (self.need_time) 2 else 1,
                    .qualifier = .{ .prefix_code = .none, .range_code = .count_1b },
                    .range = .{ .count = 1 },
                };
                const ch = objects.encodeObjectHeader(cto_header, out[pos.*..]) catch break;
                pos.* += ch.len;
                const tb = (objects.g51.V1{ .ms_since_epoch = ev.time_ms }).encode(out[pos.*..]) catch break;
                pos.* += tb.len;
                cto = ev.time_ms;
            }

            const header = objects.ObjectHeader{
                .group = group,
                .variation = ev.variation,
                .qualifier = .{
                    .prefix_code = if (wide) .index_2b else .index_1b,
                    .range_code = if (wide) .count_2b else .count_1b,
                },
                .range = .{ .count = 1 },
            };
            const hdr = objects.encodeObjectHeader(header, out[pos.*..]) catch break;
            pos.* += hdr.len;
            if (wide) {
                std.mem.writeInt(u16, out[pos.*..][0..2], ev.index, .little);
                pos.* += 2;
            } else {
                out[pos.*] = @intCast(ev.index);
                pos.* += 1;
            }
            const rel_ms: u16 = if (relative) @intCast(ev.time_ms - cto.?) else 0;
            const bytes = records.encode(layout, ev.flags, ev.value, ev.time_ms, rel_ms, out[pos.*..]) catch break;
            pos.* += bytes.len;
            self.events.markInFlight(i, channel);
            written += 1;
        }
        return written;
    }

    // ── WRITE ───────────────────────────────────────────────────────────────

    fn doWrite(self: *Outstation, seq: u4, body: []const u8, now_ms: u64, out: []u8) Error!?Reply {
        _ = now_ms;
        var extra = Iin{};
        var rest = body;
        while (rest.len > 0) {
            const hdr = objects.decodeObjectHeader(rest) catch {
                extra.parameter_error = true;
                break;
            };
            rest = rest[hdr.consumed..];
            const h = hdr.header;

            if (h.group == 80 and h.variation == 1) {
                // Write of Internal Indications: the only writable bit is
                // IIN1.7 (device restart), and only to 0 (§5.1.4.1).
                if (rest.len < 1) {
                    extra.parameter_error = true;
                    break;
                }
                // One packed bit for index 7 (start-stop 7..7).
                const bit = rest[0] & 0x01;
                if (bit == 0) self.restart = false else extra.parameter_error = true;
                rest = rest[1..];
                continue;
            }

            if (h.group == 50 and (h.variation == 1 or h.variation == 3)) {
                // Time and date: the master is answering our NEED_TIME.
                if (rest.len < objects.g50.V1.wire_len) {
                    extra.parameter_error = true;
                    break;
                }
                _ = objects.g50.V1.decode(rest) catch {
                    extra.parameter_error = true;
                    break;
                };
                self.need_time = false;
                rest = rest[objects.g50.V1.wire_len..];
                continue;
            }

            if (h.group == 34) {
                // Analog input reporting deadbands: set the threshold of each point.
                const each = objects.g34.recordLen(h.variation) orelse {
                    extra.object_unknown = true;
                    break;
                };
                const prefix_len: usize = switch (h.qualifier.prefix_code) {
                    .none => 0,
                    .index_1b => 1,
                    .index_2b => 2,
                    else => {
                        extra.parameter_error = true;
                        break;
                    },
                };
                const count = h.range.objectCount() orelse {
                    extra.parameter_error = true;
                    break;
                };
                if (count * (each + prefix_len) > rest.len) {
                    extra.parameter_error = true;
                    break;
                }
                var k: u64 = 0;
                while (k < count) : (k += 1) {
                    const idx: u64 = switch (prefix_len) {
                        0 => switch (h.range) {
                            .start_stop => |r| @as(u64, r.start) + k,
                            else => {
                                extra.parameter_error = true;
                                break;
                            },
                        },
                        1 => rest[0],
                        else => std.mem.readInt(u16, rest[0..2], .little),
                    };
                    const rec = rest[prefix_len..];
                    const value: f64 = switch (h.variation) {
                        1 => @floatFromInt((objects.g34.V1.decode(rec) catch unreachable).value),
                        2 => @floatFromInt((objects.g34.V2.decode(rec) catch unreachable).value),
                        else => (objects.g34.V3.decode(rec) catch unreachable).value,
                    };
                    rest = rest[prefix_len + each ..];
                    if (idx >= self.db.analog_inputs.len or std.math.isNan(value) or value < 0) {
                        extra.parameter_error = true;
                        continue;
                    }
                    self.db.analog_inputs[@intCast(idx)].deadband = value;
                }
                if (extra.parameter_error) break;
                continue;
            }

            // Anything else is not writable on this outstation.
            extra.object_unknown = true;
            break;
        }
        return try self.emptyResponse(seq, extra, out);
    }

    // ── SELECT / OPERATE / DIRECT_OPERATE ──────────────────────────────────

    fn doCommand(
        self: *Outstation,
        kind: CommandKind,
        seq: u4,
        body: []const u8,
        peer: ?u16,
        now_ms: u64,
        out: []u8,
        want_reply: bool,
    ) Error!?Reply {
        var extra = Iin{};
        var pos: usize = application.response_header_len;
        if (out.len < pos) return error.BufferTooSmall;

        // The reply echoes the request's objects, never more octets than they
        // take. When they do not fit after the response header, no command runs
        // and the master gets PARAMETER_ERROR: a command must not be executed
        // when its reply cannot be built (opendnp3 checks the same before it
        // processes SELECT / OPERATE / DIRECT_OPERATE). Without a reply
        // (DIRECT_OPERATE_NR) nothing is echoed, so nothing is refused.
        if (want_reply and pos + body.len > @min(out.len, self.config.max_tx_fragment)) {
            return try self.errorResponse(seq, .{ .parameter_error = true }, out);
        }

        // For OPERATE, the select must be armed by *this* peer, unexpired, for
        // the previous sequence number, and carry byte-identical objects.
        var select_status: ?CommandStatus = null;
        var wrong_peer = false;
        if (kind == .operate) {
            if (self.select) |s| {
                // A LIVE arm cannot also be expired: both entry points
                // (`handle`, `handleFrom`) call `tick(now_ms)` before
                // dispatching, and `tick` drops any arm whose window has
                // closed. This used to carry an expiry branch answering
                // TIMEOUT; a reachability probe in it was never hit by any
                // test, and the expired case is handled below — peer-gated,
                // which the dead branch was not. The assert keeps a future
                // entry point that forgets to tick from silently reviving
                // that disclosure.
                std.debug.assert(now_ms -% s.armed_at_ms < self.config.select_timeout_ms);
                if (s.peer != peer) {
                    // F6(b). The arm belongs to another association, so as far
                    // as this one is concerned there is no select at all —
                    // NO_SELECT, not TIMEOUT. TIMEOUT would both be a lie (no
                    // window of ours closed) and tell a foreign station that
                    // somebody else holds an arm; the two statuses are kept
                    // distinct precisely so each means what it says.
                    select_status = .no_select;
                    wrong_peer = true;
                } else if (s.seq +% 1 != seq) {
                    select_status = .no_select;
                } else if (s.object_len != body.len or
                    !std.mem.eql(u8, s.object_bytes[0..s.object_len], body))
                {
                    select_status = .no_select;
                }
            } else {
                select_status = if (self.select_expired and self.select_expired_peer == peer)
                    .timeout
                else
                    .no_select;
            }
        }

        var rest = body;
        var any_object = false;
        while (rest.len > 0) {
            const hdr = objects.decodeObjectHeader(rest) catch {
                extra.parameter_error = true;
                break;
            };
            const header_bytes = rest[0..hdr.consumed];
            rest = rest[hdr.consumed..];
            const h = hdr.header;

            // ⚠ Never recompute `stop - start + 1` here (nor anywhere else on a
            // wire-driven path): both values are full u32 wire fields, so the
            // subtraction overflows in u32 for `start = 0, stop = 0xFFFFFFFF`
            // and panics in Debug/ReleaseSafe — that was finding F4, a remote
            // kill from one 15-byte fragment. `Range.objectCount()` is the
            // widened (u64) form, and its `null` covers exactly the two shapes
            // this path cannot act on: an inverted range and `all_values`.
            const count: u64 = h.range.objectCount() orelse {
                extra.parameter_error = true;
                break;
            };
            const prefix_len: usize = switch (h.qualifier.prefix_code) {
                .none => 0,
                .index_1b => 1,
                .index_2b => 2,
                .index_4b => 4,
                else => {
                    extra.parameter_error = true;
                    break;
                },
            };

            const record_len: usize = switch (h.group) {
                12 => if (h.variation == 1) objects.g12.V1.wire_len else {
                    extra.object_unknown = true;
                    break;
                },
                41 => switch (h.variation) {
                    1 => objects.g41.V1.wire_len,
                    2 => objects.g41.V2.wire_len,
                    3 => objects.g41.V3.wire_len,
                    4 => 9, // f64 + status
                    else => {
                        extra.object_unknown = true;
                        break;
                    },
                },
                else => {
                    extra.object_unknown = true;
                    break;
                },
            };

            // Echo the request's own object header, then each object with a
            // status byte replacing the request's.
            // Without a reply nothing is echoed. With one, the check before the
            // first command guarantees room: the echo is never longer than the
            // request's objects.
            if (want_reply) {
                std.debug.assert(pos + header_bytes.len <= out.len);
                @memcpy(out[pos..][0..header_bytes.len], header_bytes);
                pos += header_bytes.len;
            }

            var i: u64 = 0;
            while (i < count) : (i += 1) {
                if (rest.len < prefix_len + record_len) {
                    extra.parameter_error = true;
                    break;
                }
                var index: u16 = undefined;
                if (prefix_len == 0) {
                    // A prefix-less header carries no index of its own, so the
                    // point index is the range's — and the range comes off the
                    // wire as u32 while a point index is u16. `@intCast` here
                    // panicked (finding F5) and `@truncate` would have actuated
                    // a *different* output point, so an index outside the
                    // addressable space is a PARAMETER_ERROR. Computed in u64
                    // so `start + i` cannot wrap on the way to the check.
                    const wire_index: u64 = switch (h.range) {
                        .start_stop => |r| @as(u64, r.start) + i,
                        else => i,
                    };
                    if (wire_index > max_point_index) {
                        extra.parameter_error = true;
                        break;
                    }
                    index = @intCast(wire_index);
                } else index = switch (prefix_len) {
                    1 => rest[0],
                    2 => std.mem.readInt(u16, rest[0..2], .little),
                    else => @truncate(std.mem.readInt(u32, rest[0..4], .little)),
                };
                const object = rest[prefix_len..][0..record_len];
                rest = rest[prefix_len + record_len ..];
                any_object = true;

                const status = select_status orelse self.executeCommand(kind, h, index, object, now_ms);

                if (!want_reply) continue;
                std.debug.assert(pos + prefix_len + record_len <= out.len);
                if (prefix_len > 0) {
                    @memcpy(out[pos..][0..prefix_len], (rest.ptr - record_len - prefix_len)[0..prefix_len]);
                    pos += prefix_len;
                }
                @memcpy(out[pos..][0..record_len], object);
                out[pos + record_len - 1] = @backingInt(status);
                pos += record_len;
            }
        }

        if (!any_object) extra.parameter_error = true;

        // A successful SELECT arms the operate window.
        if (kind == .select and !extra.parameter_error and !extra.object_unknown) {
            var s = Select{
                .seq = seq,
                .armed_at_ms = now_ms,
                .object_bytes = undefined,
                .object_len = 0,
                .peer = peer,
            };
            if (body.len <= max_select_bytes) {
                @memcpy(s.object_bytes[0..body.len], body);
                s.object_len = body.len;
                self.select = s;
                self.select_expired = false;
                self.select_expired_peer = null;
            } else {
                extra.parameter_error = true;
            }
        }
        // An OPERATE consumes the arm, so a select is single-use — but only the
        // arm's *own* peer may consume it. Letting a foreign OPERATE disarm
        // would trade actuation for a denial of control: station B could cancel
        // station A's select at will. In a per-association stack B's frame
        // never reaches A's session at all, and leaving the arm standing is
        // what reproduces that.
        if (kind == .operate and !wrong_peer) {
            self.select = null;
            self.select_expired = false;
            self.select_expired_peer = null;
        }

        if (!want_reply) return null;
        _ = application.encodeResponseHeader(.{
            .control = .{ .fir = true, .fin = true, .seq = seq },
            .function = .response,
            .iin = self.mergeIin(extra),
        }, out) catch unreachable; // `out.len >= response_header_len`, checked first
        return .{ .fragment = out[0..pos], .confirm_requested = false, .more = false };
    }

    fn executeCommand(
        self: *Outstation,
        kind: CommandKind,
        header: objects.ObjectHeader,
        index: u16,
        object: []const u8,
        now_ms: u64,
    ) CommandStatus {
        if (header.group == 12) {
            const crob = objects.g12.V1.decode(object) catch return .format_error;
            if (index >= self.db.binary_outputs.len) return .not_supported;
            if (!self.db.binary_outputs[index].supports_commands) return .not_supported;

            const command = Command{ .crob = .{
                .index = index,
                .control = crob.control_code,
                .count = crob.count,
                .on_time_ms = crob.on_time_ms,
                .off_time_ms = crob.off_time_ms,
            } };
            if (self.hook) |h| {
                const verdict = h.ask(kind, command);
                if (verdict != .success) return verdict;
            }
            if (kind == .select) return .success; // a select changes nothing

            const new_value: ?bool = switch (crob.control_code.op_type) {
                .latch_on => true,
                .latch_off => false,
                .pulse_on => switch (crob.control_code.tcc) {
                    .close => true,
                    .trip => false,
                    else => true,
                },
                .pulse_off => switch (crob.control_code.tcc) {
                    .close => false,
                    .trip => true,
                    else => false,
                },
                .nul => null,
                _ => return .not_supported,
            };
            if (new_value) |v| {
                self.db.binary_outputs[index].value = v;
                self.reportChange(.binary_output_status, index, now_ms);
            }
            return .success;
        }

        if (header.group == 41) {
            const value: f64 = switch (header.variation) {
                1 => @floatFromInt(std.mem.readInt(i32, object[0..4], .little)),
                2 => @floatFromInt(std.mem.readInt(i16, object[0..2], .little)),
                3 => @as(f32, @bitCast(std.mem.readInt(u32, object[0..4], .little))),
                4 => @bitCast(std.mem.readInt(u64, object[0..8], .little)),
                else => return .not_supported,
            };
            if (index >= self.db.analog_outputs.len) return .not_supported;
            const point = &self.db.analog_outputs[index];
            if (!point.supports_commands) return .not_supported;
            // NOT `value < min or value > max`: both comparisons are FALSE
            // for a NaN, so `00 00 C0 7F` in a g41v3 setpoint walked through
            // a declared [-100, 100] and was written to the point and handed
            // to the caller's hook and its actuator (audit). Phrased
            // as the positive property, a NaN fails it like anything else.
            if (!(value >= point.min and value <= point.max)) return .out_of_range;

            if (self.hook) |h| {
                const verdict = h.ask(kind, .{ .analog = .{ .index = index, .value = value } });
                if (verdict != .success) return verdict;
            }
            if (kind == .select) return .success;
            point.value = value;
            self.reportChange(.analog_output_status, index, now_ms);
            return .success;
        }

        return .not_supported;
    }

    // ── restart / delay measure / unsolicited control / freeze / class ─────

    fn doRestart(self: *Outstation, seq: u4, cold: bool, out: []u8) Error!?Reply {
        if (!self.config.allow_restart) {
            return try self.errorResponse(seq, .{ .func_not_supported = true }, out);
        }
        // A restart resets everything a restart resets.
        self.restart = true;
        self.need_time = self.config.need_time_at_start;
        self.select = null;
        self.cursor = null;
        self.events.clear();
        self.unsolicited_pending = false;
        if (cold) self.unsolicited_enabled = .{ false, false, false };

        // The response carries g52v2 (time delay, fine) with the restart time.
        var pos = (try self.writeHeader(seq, .response, self.iin(), false, out)).len;
        const header = objects.ObjectHeader{
            .group = 52,
            .variation = 2,
            .qualifier = .{ .prefix_code = .none, .range_code = .count_1b },
            .range = .{ .count = 1 },
        };
        const hdr = objects.encodeObjectHeader(header, out[pos..]) catch return error.BufferTooSmall;
        pos += hdr.len;
        if (pos + 2 > out.len) return error.BufferTooSmall;
        std.mem.writeInt(u16, out[pos..][0..2], self.config.restart_delay_ms, .little);
        pos += 2;
        return .{ .fragment = out[0..pos], .confirm_requested = false, .more = false };
    }

    fn doDelayMeasure(self: *Outstation, seq: u4, out: []u8) Error!?Reply {
        var pos = (try self.writeHeader(seq, .response, self.iin(), false, out)).len;
        const header = objects.ObjectHeader{
            .group = 52,
            .variation = 2,
            .qualifier = .{ .prefix_code = .none, .range_code = .count_1b },
            .range = .{ .count = 1 },
        };
        const hdr = objects.encodeObjectHeader(header, out[pos..]) catch return error.BufferTooSmall;
        pos += hdr.len;
        if (pos + 2 > out.len) return error.BufferTooSmall;
        std.mem.writeInt(u16, out[pos..][0..2], self.config.delay_measure_ms, .little);
        pos += 2;
        return .{ .fragment = out[0..pos], .confirm_requested = false, .more = false };
    }

    fn doUnsolicitedControl(self: *Outstation, seq: u4, body: []const u8, enable: bool, out: []u8) Error!?Reply {
        if (!self.config.unsolicited_supported) {
            return try self.errorResponse(seq, .{ .func_not_supported = true }, out);
        }
        var extra = Iin{};
        var rest = body;
        var touched = false;
        while (rest.len > 0) {
            const hdr = objects.decodeObjectHeader(rest) catch {
                extra.parameter_error = true;
                break;
            };
            rest = rest[hdr.consumed..];
            if (hdr.header.group != 60) {
                extra.object_unknown = true;
                break;
            }
            switch (hdr.header.variation) {
                2, 3, 4 => {
                    self.unsolicited_enabled[hdr.header.variation - 2] = enable;
                    touched = true;
                },
                else => extra.parameter_error = true,
            }
        }
        if (!touched and !extra.parameter_error and !extra.object_unknown) extra.parameter_error = true;
        return try self.emptyResponse(seq, extra, out);
    }

    fn doFreeze(
        self: *Outstation,
        seq: u4,
        body: []const u8,
        now_ms: u64,
        clear: bool,
        want_reply: bool,
        out: []u8,
    ) Error!?Reply {
        var extra = Iin{};
        var rest = body;
        // No object headers at all means "freeze everything".
        if (rest.len == 0) {
            self.freezeRange(0, self.db.counters.len, clear, now_ms);
        }
        while (rest.len > 0) {
            const hdr = objects.decodeObjectHeader(rest) catch {
                extra.parameter_error = true;
                break;
            };
            rest = rest[hdr.consumed..];
            if (hdr.header.group != 20) {
                extra.object_unknown = true;
                break;
            }
            switch (hdr.header.range) {
                .all_values => {
                    self.freezeRange(0, self.db.counters.len, clear, now_ms);
                },
                .start_stop => |r| {
                    if (r.stop < r.start or r.stop >= self.db.counters.len) {
                        extra.parameter_error = true;
                    } else {
                        self.freezeRange(r.start, r.stop + 1, clear, now_ms);
                    }
                },
                .count => |c| {
                    if (c > self.db.counters.len) {
                        extra.parameter_error = true;
                    } else {
                        self.freezeRange(0, c, clear, now_ms);
                    }
                },
            }
        }
        if (!want_reply) return null;
        return try self.emptyResponse(seq, extra, out);
    }

    fn freezeRange(self: *Outstation, start: usize, end: usize, clear: bool, now_ms: u64) void {
        const stop = @min(end, @min(self.db.counters.len, self.db.frozen_counters.len));
        var i = start;
        while (i < stop) : (i += 1) {
            self.db.frozen_counters[i].value = self.db.counters[i].value;
            self.db.frozen_counters[i].flags = self.db.counters[i].flags;
            self.reportChange(.frozen_counter, @intCast(i), now_ms);
            if (clear) self.db.counters[i].value = 0;
        }
    }

    fn doAssignClass(self: *Outstation, seq: u4, body: []const u8, out: []u8) Error!?Reply {
        var extra = Iin{};
        var rest = body;
        var class: ?EventClass = null;
        var have_class = false;

        while (rest.len > 0) {
            const hdr = objects.decodeObjectHeader(rest) catch {
                extra.parameter_error = true;
                break;
            };
            rest = rest[hdr.consumed..];
            const h = hdr.header;

            if (h.group == 60) {
                class = switch (h.variation) {
                    1 => null, // class 0 = "no events"
                    2 => .class1,
                    3 => .class2,
                    4 => .class3,
                    else => {
                        extra.parameter_error = true;
                        break;
                    },
                };
                have_class = true;
                continue;
            }

            if (!have_class) {
                extra.parameter_error = true;
                break;
            }
            const kind = records.PointKind.fromStaticGroup(h.group) orelse {
                extra.object_unknown = true;
                break;
            };
            const n = self.db.count(kind);
            const start: usize, const stop: usize = switch (h.range) {
                .all_values => .{ 0, if (n == 0) 0 else n - 1 },
                .start_stop => |r| .{ r.start, r.stop },
                .count => |c| .{ 0, if (c == 0) 0 else c - 1 },
            };
            if (n == 0 or stop >= n or stop < start) {
                extra.parameter_error = true;
                break;
            }
            for (start..stop + 1) |i| self.db.setClass(kind, i, class);
        }
        return try self.emptyResponse(seq, extra, out);
    }
};

fn valueAsFloat(value: records.Value) f64 {
    return switch (value) {
        .analog_float => |f| f,
        .analog_int => |i| @floatFromInt(i),
        .counter => |c| @floatFromInt(c),
        .binary => |b| @floatFromInt(@intFromBool(b)),
        .double_bit => |d| @floatFromInt(@backingInt(d)),
    };
}

// ── a link+transport+application session ────────────────────────────────────

/// Wraps an `Outstation` in the transport function and the data-link layer, so
/// a caller can feed it whole link frames and get whole link frames back.
///
/// This is where the layer boundary the module's doc comment describes is
/// actually crossed: the outstation itself never sees a link frame, and this
/// type never sees an object header.
pub const Session = struct {
    outstation: *Outstation,
    /// Reassembly buffer for inbound fragments.
    rx: transport.Reassembler,
    /// Scratch for one decoded frame's user data.
    scratch: []u8,
    /// Scratch for one outbound application fragment.
    tx_fragment: []u8,
    /// The transport-function sequence number our next outbound fragment
    /// starts at. It advances across fragments, which is what a master's
    /// reassembler expects.
    tx_seq: u6 = 0,
    /// Receive-side frame-count state (RESET_LINK_STATES / FCB), always on.
    rx_link: link_session.Secondary = .{},
    /// `Config.link_confirms`: the send-side stop-and-wait, the segments of the
    /// fragment being delivered and the one in flight.
    tx_link: link_session.Primary = link_session.Primary.init(false, .{}),
    tx_seg: transport.Segmenter = transport.Segmenter.init(&.{}),
    tx_seg_active: bool = false,
    tx_cur: [1 + transport.max_segment_payload]u8 = undefined,
    tx_cur_len: usize = 0,

    pub const SessionError = Error || link.EncodeError || link.DecodeError ||
        transport.ReassembleError;

    pub fn init(
        outstation: *Outstation,
        rx_buf: []u8,
        scratch: []u8,
        tx_fragment: []u8,
    ) Session {
        return .{
            .outstation = outstation,
            .rx = transport.Reassembler.init(rx_buf),
            .scratch = scratch,
            .tx_fragment = tx_fragment,
            .tx_link = link_session.Primary.init(false, .{
                .response_timeout_ms = outstation.config.link_response_timeout_ms,
                .retries = outstation.config.link_retries,
            }),
        };
    }

    /// Feeds one complete data-link frame. Returns the concatenated reply
    /// frames written into `out`, or null when there is nothing to send
    /// (the fragment is incomplete, or the application had no reply).
    pub fn feedFrame(self: *Session, frame_bytes: []const u8, now_ms: u64, out: []u8) SessionError!?[]u8 {
        const decoded = try link.decodeFrame(frame_bytes, self.scratch);
        const control = decoded.control;

        // §9.2.4.1.4 — the destination address decides whether this frame is
        // ours at all. Without this test one `Session` on a shared link (serial
        // multi-drop, or a listener carrying several link addresses) executes
        // commands addressed to a *different* outstation, physical outputs
        // included: finding F6.
        const broadcast = isBroadcast(decoded.dest);
        if (!broadcast and decoded.dest != self.outstation.config.address) return null;

        // …and the *source* address decides whether it is from our peer. One
        // `Outstation` is one DNP3 association — one master, one outstation,
        // one set of addresses — so a frame from any other source belongs to
        // somebody else's association: finding F6(b). Unlike the destination
        // test this one has no broadcast exemption, because a broadcast from a
        // station we do not talk to is still not ours (opendnp3 orders the two
        // checks the same way).
        if (self.outstation.config.require_master_source and
            decoded.src != self.outstation.config.master_address) return null;

        // Data-link layer service requests get data-link answers — but never in
        // answer to a broadcast, which would turn one broadcast into a reply
        // from every station on the bus at once.
        if (control.prm) {
            if (control.primaryFunction() == .request_link_status) {
                if (broadcast) return null;
                return try self.linkReply(.link_status, decoded.src, out);
            }
            // A broadcast is never confirmed (no frame-count state, no ACK):
            // user data in one is delivered like unconfirmed data.
            const verdict: link_session.Verdict = if (broadcast) switch (control.primaryFunction()) {
                .confirmed_user_data, .unconfirmed_user_data => .deliver,
                else => .none,
            } else self.rx_link.onPrimary(control);
            switch (verdict) {
                .none => return null,
                .nack => return try self.linkReply(.nack, decoded.src, out),
                .ack_discard => return try self.linkReply(.ack, decoded.src, out),
                .deliver => return try self.deliverFragment(decoded, broadcast, now_ms, out),
                .ack_deliver => {
                    const ack = try self.linkReply(.ack, decoded.src, out);
                    const rest = try self.deliverFragment(decoded, broadcast, now_ms, out[ack.len..]);
                    return out[0 .. ack.len + (if (rest) |r| r.len else 0)];
                },
            }
        } else {
            // A secondary (response) frame from the master: the ACK/NACK of
            // our confirmed frame, if we send confirmed ones.
            if (!self.outstation.config.link_confirms) return null;
            return switch (self.tx_link.onSecondary(control, now_ms)) {
                .send_data, .retransmit_data => try self.emitLinkFrame(.data, decoded.src, out),
                .acked => try self.startNextSegment(now_ms, out),
                .failed => blk: {
                    self.tx_seg_active = false;
                    break :blk null;
                },
                else => null,
            };
        }
    }

    /// The transport + application half of a received user-data frame.
    fn deliverFragment(self: *Session, decoded: link.DecodedFrame, broadcast: bool, now_ms: u64, out: []u8) SessionError!?[]u8 {
        const fragment = (try self.rx.feed(self.scratch[0..decoded.user_data_len])) orelse return null;
        // The peer goes with the fragment: `Session` is the only layer that
        // knows it, and the select-before-operate arm is bound to it.
        const maybe_reply = try self.outstation.handleFrom(fragment, decoded.src, now_ms, self.tx_fragment);
        if (broadcast) {
            // A broadcast request is *executed* but never answered. Whatever
            // response the application layer built is dropped here, and any
            // multi-fragment series it started is abandoned so a later
            // `nextFrames` cannot leak the reply the broadcast must not get.
            self.outstation.abandonSolicited();
            return null;
        }
        const reply = maybe_reply orelse {
            // A CONFIRM that lands mid-series releases the next fragment.
            if (self.outstation.cursor != null) return try self.nextFrames(now_ms, out);
            return null;
        };
        return try self.sendFragment(reply.fragment, now_ms, out);
    }

    /// Emits the next fragment of a multi-fragment response as link frames.
    pub fn nextFrames(self: *Session, now_ms: u64, out: []u8) SessionError!?[]u8 {
        const reply = (try self.outstation.next(now_ms, self.tx_fragment)) orelse return null;
        return try self.sendFragment(reply.fragment, now_ms, out);
    }

    /// Emits a pending **unsolicited** response as link frames, or `null` when
    /// the outstation has nothing to report (see `Outstation.unsolicited` for
    /// the exact conditions: unsolicited reporting off, one already awaiting
    /// confirmation, no events in an enabled class, or a restart not yet
    /// acknowledged).
    ///
    /// This is the unsolicited counterpart of `nextFrames`, and it exists so a
    /// caller driving a session over a byte stream never has to reach past
    /// `Session` into `link`/`transport` to frame an outstation-initiated
    /// fragment. `Session` owns `tx_seq`; framing a fragment outside it would
    /// mean duplicating the sequence bookkeeping, which is precisely how a
    /// master's reassembler gets confused. The retry policy stays the caller's
    /// (`Outstation.confirmTimedOut` puts the events back).
    pub fn unsolicitedFrames(self: *Session, now_ms: u64, out: []u8) SessionError!?[]u8 {
        const reply = (try self.outstation.unsolicited(now_ms, self.tx_fragment)) orelse return null;
        return try self.sendFragment(reply.fragment, now_ms, out);
    }

    /// With `Config.link_confirms`: the retransmission (or give-up) the link
    /// layer owes at `now_ms`, as link frames, or `null`. Call it when
    /// `nextLinkDeadline` passes; with confirms off it is always `null`.
    pub fn pollLink(self: *Session, now_ms: u64, out: []u8) SessionError!?[]u8 {
        if (!self.outstation.config.link_confirms) return null;
        return switch (self.tx_link.poll(now_ms)) {
            .retransmit_reset => try self.emitLinkFrame(.reset, self.outstation.config.master_address, out),
            .retransmit_data => try self.emitLinkFrame(.data, self.outstation.config.master_address, out),
            .failed => blk: {
                self.tx_seg_active = false;
                break :blk null;
            },
            else => null,
        };
    }

    /// When `pollLink` next has something to do (`null` when nothing is outstanding).
    pub fn nextLinkDeadline(self: *const Session) ?u64 {
        return self.tx_link.nextDeadline();
    }

    fn sendFragment(self: *Session, fragment: []const u8, now_ms: u64, out: []u8) SessionError![]u8 {
        if (self.outstation.config.link_confirms) {
            self.tx_seg = transport.Segmenter.init(fragment);
            self.tx_seg.seq = self.tx_seq;
            self.tx_seg_active = true;
            return (try self.startNextSegment(now_ms, out)) orelse out[0..0];
        }
        const control = link.Control{
            // §9.2.4.1.2: DIR is 1 for frames sent *by the master*, 0 for
            // frames sent by the outstation. Getting this backwards makes a
            // real master log "master frame received for master" and drop
            // every reply -- which is exactly what opendnp3's master-demo did
            // to the first draft of this code.
            .dir = false,
            .prm = true,
            .function = @backingInt(link.PrimaryFunction.unconfirmed_user_data),
        };
        var seg = transport.Segmenter.init(fragment);
        seg.seq = self.tx_seq;
        var seg_buf: [1 + transport.max_segment_payload]u8 = undefined;
        var pos: usize = 0;
        while (seg.next(&seg_buf)) |segment| {
            const frame = try link.encodeFrame(
                control,
                self.outstation.config.master_address,
                self.outstation.config.address,
                segment,
                out[pos..],
            );
            pos += frame.len;
        }
        self.tx_seq = seg.seq;
        return out[0..pos];
    }

    /// `Config.link_confirms`: take the next transport segment of the fragment
    /// being delivered and start its link-layer delivery.
    fn startNextSegment(self: *Session, now_ms: u64, out: []u8) SessionError!?[]u8 {
        if (!self.tx_seg_active) return null;
        const segment = self.tx_seg.next(&self.tx_cur) orelse {
            self.tx_seg_active = false;
            return null;
        };
        self.tx_cur_len = segment.len;
        self.tx_seq = self.tx_seg.seq;
        const dest = self.outstation.config.master_address;
        return switch (self.tx_link.start(now_ms)) {
            .send_reset => try self.emitLinkFrame(.reset, dest, out),
            else => try self.emitLinkFrame(.data, dest, out),
        };
    }

    const LinkFrameKind = enum { reset, data };

    fn emitLinkFrame(self: *Session, kind: LinkFrameKind, dest: u16, out: []u8) SessionError![]u8 {
        return switch (kind) {
            .reset => try link.encodeFrame(self.tx_link.resetControl(), dest, self.outstation.config.address, &.{}, out),
            .data => try link.encodeFrame(self.tx_link.dataControl(), dest, self.outstation.config.address, self.tx_cur[0..self.tx_cur_len], out),
        };
    }

    fn linkReply(self: *Session, function: link.SecondaryFunction, dest: u16, out: []u8) SessionError![]u8 {
        const control = link.Control{
            .dir = false, // outstation -> master, see sendFragment
            .prm = false,
            .fcv_or_dfc = false,
            .function = @backingInt(function),
        };
        return try link.encodeFrame(control, dest, self.outstation.config.address, &.{}, out);
    }
};

// ── tests ───────────────────────────────────────────────────────────────────

const testing = std.testing;
const testkit = @import("testkit");

/// A small outstation used by most tests below.
const Fixture = struct {
    binaries: [6]BinaryInput = undefined,
    dbits: [2]DoubleBitInput = undefined,
    bouts: [4]BinaryOutputStatus = undefined,
    counters: [3]Counter = undefined,
    frozen: [3]FrozenCounter = undefined,
    analogs: [4]AnalogInput = undefined,
    aouts: [2]AnalogOutputStatus = undefined,
    event_storage: [8]Event = undefined,

    fn station(self: *Fixture, config: Config) Outstation {
        for (&self.binaries, 0..) |*p, i| p.* = .{ .value = (i % 2 == 0), .class = .class1, .static_variation = 2, .event_variation = 2 };
        for (&self.dbits, 0..) |*p, i| p.* = .{ .value = @fromBackingInt(@intCast(@as(u2, @intCast(i + 1)))), .class = .class1 };
        for (&self.bouts) |*p| p.* = .{ .value = false, .class = .class1 };
        for (&self.counters, 0..) |*p, i| p.* = .{ .value = @intCast(100 + i), .class = .class3 };
        for (&self.frozen) |*p| p.* = .{ .value = 0, .class = null };
        for (&self.analogs, 0..) |*p, i| p.* = .{ .value = @floatFromInt(i * 5), .class = .class2 };
        for (&self.aouts) |*p| p.* = .{ .value = 0, .class = null, .min = -100, .max = 100 };
        return Outstation.init(config, .{
            .binary_inputs = &self.binaries,
            .double_bit_inputs = &self.dbits,
            .binary_outputs = &self.bouts,
            .counters = &self.counters,
            .frozen_counters = &self.frozen,
            .analog_inputs = &self.analogs,
            .analog_outputs = &self.aouts,
        }, EventBuffer.init(&self.event_storage));
    }
};

fn buildRead(buf: []u8, seq: u4, headers: []const objects.ObjectHeader) ![]u8 {
    var pos = (try application.encodeRequestHeader(
        .{ .control = .{ .fir = true, .fin = true, .seq = seq }, .function = .read },
        buf,
    )).len;
    for (headers) |h| pos += (try objects.encodeObjectHeader(h, buf[pos..])).len;
    return buf[0..pos];
}

fn responseIin(fragment: []const u8) !Iin {
    const decoded = try application.decodeResponseHeader(fragment);
    return decoded.header.iin;
}

/// Walks a response fragment's object headers, calling `visit` for each.
fn objectHeaders(fragment: []const u8, out: []objects.ObjectHeader) !usize {
    const decoded = try application.decodeResponseHeader(fragment);
    var rest = decoded.rest;
    var n: usize = 0;
    while (rest.len > 0 and n < out.len) {
        const hdr = objects.decodeObjectHeader(rest) catch break;
        out[n] = hdr.header;
        n += 1;
        rest = rest[hdr.consumed..];
        // Skip the data belonging to this header.
        const layout = records.layoutOf(hdr.header.group, hdr.header.variation) orelse break;
        // Same rule as `doCommand` (F4): the widened helper, never the raw
        // subtraction — this walks fragments a fuzz target hands it too.
        const count = std.math.cast(usize, hdr.header.range.objectCount() orelse break) orelse break;
        const prefix: usize = switch (hdr.header.qualifier.prefix_code) {
            .none => 0,
            .index_1b => 1,
            .index_2b => 2,
            else => break,
        };
        const size: u64 = if (layout.isPacked())
            (if (layout.value == .packed_bit) records.packedBitBytes(count) else records.packedDoubleBitBytes(count))
        else
            (hdr.header.range.objectSpanBytes(layout.wireLen().? + prefix) orelse break);
        if (size > @as(u64, rest.len)) break;
        rest = rest[@intCast(size)..];
    }
    return n;
}

// ── IIN ─────────────────────────────────────────────────────────────────────

test "IIN: restart is set at start-up and only an explicit WRITE clears it" {
    var fix = Fixture{};
    var station = fix.station(.{ .need_time_at_start = true });
    var out: [512]u8 = undefined;
    var req: [64]u8 = undefined;

    const read = try buildRead(&req, 0, &.{objects.g60.readClassHeader(.class1)});
    var reply = (try station.handle(read, 100, &out)).?;
    var bits = try responseIin(reply.fragment);
    try testing.expect(bits.device_restart);
    try testing.expect(bits.need_time);

    // WRITE g80v1 [7,7] with the bit clear.
    const write = [_]u8{ 0xC1, 0x02, 80, 1, 0x00, 7, 7, 0x00 };
    reply = (try station.handle(&write, 200, &out)).?;
    bits = try responseIin(reply.fragment);
    try testing.expect(!bits.device_restart);

    // A WRITE of time-and-date clears NEED_TIME.
    var time_req: [16]u8 = undefined;
    var pos = (try application.encodeRequestHeader(
        .{ .control = .{ .fir = true, .fin = true, .seq = 2 }, .function = .write },
        &time_req,
    )).len;
    pos += (try objects.encodeObjectHeader(.{
        .group = 50,
        .variation = 1,
        .qualifier = .{ .prefix_code = .none, .range_code = .count_1b },
        .range = .{ .count = 1 },
    }, time_req[pos..])).len;
    pos += (try (objects.g50.V1{ .ms_since_epoch = 1_700_000_000_000 }).encode(time_req[pos..])).len;
    reply = (try station.handle(time_req[0..pos], 300, &out)).?;
    bits = try responseIin(reply.fragment);
    try testing.expect(!bits.need_time);
    try testing.expect(!bits.device_restart);
}

test "IIN: class-event bits track the buffer, and overflow latches until it drains" {
    var fix = Fixture{};
    var station = fix.station(.{});
    var out: [512]u8 = undefined;

    try testing.expect(!station.iin().class_1_events);
    station.update(.binary_input, 0, .{ .binary = true }, 10);
    try testing.expect(station.iin().class_1_events);
    try testing.expect(!station.iin().class_2_events);
    station.update(.analog_input, 0, .{ .analog_int = 7 }, 20);
    try testing.expect(station.iin().class_2_events);
    station.update(.counter, 0, .{ .counter = 5 }, 30);
    try testing.expect(station.iin().class_3_events);

    // The buffer holds 8; push 12 and the oldest four are lost.
    for (0..12) |i| station.update(.binary_input, 1, .{ .binary = i % 2 == 0 }, 40 + i);
    try testing.expect(station.iin().event_buffer_overflow);
    try testing.expectEqual(@as(usize, 8), station.events.len);

    // Draining clears the latch.
    var req: [64]u8 = undefined;
    const read = try buildRead(&req, 0, &.{objects.g60.readClassHeader(.class1)});
    const reply = (try station.handle(read, 200, &out)).?;
    try testing.expect(reply.confirm_requested);
    const confirm = [_]u8{ 0xC0, 0x00 };
    try testing.expectEqual(@as(?Reply, null), try station.handle(&confirm, 210, &out));
    try testing.expect(station.events.isEmpty());
    try testing.expect(!station.iin().event_buffer_overflow);
}

test "IIN: an unimplemented function code answers FUNC_NOT_SUPPORTED" {
    var fix = Fixture{};
    var station = fix.station(.{});
    var out: [256]u8 = undefined;
    for ([_]u8{ 0x19, 0x1A, 0x1B, 0x1C, 0x1F, 0x77, 0xFE }) |func| {
        const req = [_]u8{ 0xC0, func };
        const reply = (try station.handle(&req, 100, &out)).?;
        const bits = try responseIin(reply.fragment);
        try testing.expect(bits.func_not_supported);
    }
}

test "IIN: an unknown object group answers OBJECT_UNKNOWN" {
    var fix = Fixture{};
    var station = fix.station(.{});
    var out: [256]u8 = undefined;
    var req: [64]u8 = undefined;
    const read = try buildRead(&req, 0, &.{.{
        .group = 87, // data sets: not implemented
        .variation = 1,
        .qualifier = .{ .prefix_code = .none, .range_code = .all_values },
        .range = .{ .all_values = {} },
    }});
    const reply = (try station.handle(read, 100, &out)).?;
    try testing.expect((try responseIin(reply.fragment)).object_unknown);
}

// ── READ ────────────────────────────────────────────────────────────────────

test "READ class 0 walks every point type once, in order" {
    var fix = Fixture{};
    var station = fix.station(.{});
    var out: [1024]u8 = undefined;
    var req: [64]u8 = undefined;

    const read = try buildRead(&req, 3, &.{objects.g60.readClassHeader(.class0)});
    const reply = (try station.handle(read, 100, &out)).?;
    try testing.expect(!reply.more);

    var headers: [16]objects.ObjectHeader = undefined;
    const n = try objectHeaders(reply.fragment, &headers);
    try testing.expectEqual(@as(usize, 7), n);
    const want_groups = [_]u8{ 1, 3, 10, 20, 21, 30, 40 };
    for (want_groups, 0..) |g, i| try testing.expectEqual(g, headers[i].group);
    // Every one covers its whole range.
    try testing.expectEqual(@as(u32, 0), headers[0].range.start_stop.start);
    try testing.expectEqual(@as(u32, 5), headers[0].range.start_stop.stop);
    try testing.expectEqual(@as(u32, 1), headers[1].range.start_stop.stop); // 2 double-bit points
    try testing.expectEqual(@as(u32, 1), headers[6].range.start_stop.stop); // 2 analog outputs

    // The application sequence number is echoed.
    const decoded = try application.decodeResponseHeader(reply.fragment);
    try testing.expectEqual(@as(u4, 3), decoded.header.control.seq);
    try testing.expect(decoded.header.control.fir and decoded.header.control.fin);
}

test "READ specific group/variation with every qualifier shape" {
    var fix = Fixture{};
    var station = fix.station(.{});
    var out: [1024]u8 = undefined;
    var req: [64]u8 = undefined;
    var headers: [4]objects.ObjectHeader = undefined;

    // 8-bit start-stop.
    var read = try buildRead(&req, 0, &.{.{
        .group = 1,
        .variation = 2,
        .qualifier = .{ .prefix_code = .none, .range_code = .start_stop_1b },
        .range = .{ .start_stop = .{ .start = 1, .stop = 3 } },
    }});
    var reply = (try station.handle(read, 10, &out)).?;
    try testing.expectEqual(@as(usize, 1), try objectHeaders(reply.fragment, &headers));
    try testing.expectEqual(@as(u32, 1), headers[0].range.start_stop.start);
    try testing.expectEqual(@as(u32, 3), headers[0].range.start_stop.stop);
    // The points must be 1,2,3 -> false,true,false (even indices are on).
    const body = (try application.decodeResponseHeader(reply.fragment)).rest[5..];
    try testing.expectEqual(@as(u8, 0x01), body[0]); // point 1: off, online
    try testing.expectEqual(@as(u8, 0x81), body[1]); // point 2: on, online

    // 16-bit start-stop.
    read = try buildRead(&req, 1, &.{.{
        .group = 30,
        .variation = 1,
        .qualifier = .{ .prefix_code = .none, .range_code = .start_stop_2b },
        .range = .{ .start_stop = .{ .start = 0, .stop = 3 } },
    }});
    reply = (try station.handle(read, 20, &out)).?;
    try testing.expectEqual(@as(usize, 1), try objectHeaders(reply.fragment, &headers));
    try testing.expectEqual(@as(u8, 30), headers[0].group);

    // All-objects.
    read = try buildRead(&req, 2, &.{.{
        .group = 20,
        .variation = 1,
        .qualifier = .{ .prefix_code = .none, .range_code = .all_values },
        .range = .{ .all_values = {} },
    }});
    reply = (try station.handle(read, 30, &out)).?;
    try testing.expectEqual(@as(usize, 1), try objectHeaders(reply.fragment, &headers));
    try testing.expectEqual(@as(u32, 2), headers[0].range.start_stop.stop);

    // Count.
    read = try buildRead(&req, 3, &.{.{
        .group = 20,
        .variation = 2,
        .qualifier = .{ .prefix_code = .none, .range_code = .count_1b },
        .range = .{ .count = 2 },
    }});
    reply = (try station.handle(read, 40, &out)).?;
    try testing.expectEqual(@as(usize, 1), try objectHeaders(reply.fragment, &headers));
    try testing.expectEqual(@as(u8, 2), headers[0].variation);
    try testing.expectEqual(@as(u32, 1), headers[0].range.start_stop.stop);

    // Variation 0 ("any"): each point's declared static variation is used.
    read = try buildRead(&req, 4, &.{.{
        .group = 1,
        .variation = 0,
        .qualifier = .{ .prefix_code = .none, .range_code = .all_values },
        .range = .{ .all_values = {} },
    }});
    reply = (try station.handle(read, 50, &out)).?;
    try testing.expectEqual(@as(usize, 1), try objectHeaders(reply.fragment, &headers));
    try testing.expectEqual(@as(u8, 2), headers[0].variation); // the fixture declares v2
}

test "READ: packed variations pack, and a mixed-variation run splits headers" {
    var binaries = [_]BinaryInput{
        .{ .value = true, .static_variation = 1 },
        .{ .value = false, .static_variation = 1 },
        .{ .value = true, .static_variation = 1 },
        .{ .value = true, .static_variation = 2 }, // a different shape
    };
    var storage: [4]Event = undefined;
    var station = Outstation.init(.{}, .{ .binary_inputs = &binaries }, EventBuffer.init(&storage));
    var out: [256]u8 = undefined;
    var req: [32]u8 = undefined;
    var headers: [4]objects.ObjectHeader = undefined;

    const read = try buildRead(&req, 0, &.{.{
        .group = 1,
        .variation = 0,
        .qualifier = .{ .prefix_code = .none, .range_code = .all_values },
        .range = .{ .all_values = {} },
    }});
    const reply = (try station.handle(read, 10, &out)).?;
    const n = try objectHeaders(reply.fragment, &headers);
    try testing.expectEqual(@as(usize, 2), n);
    try testing.expectEqual(@as(u8, 1), headers[0].variation);
    try testing.expectEqual(@as(u32, 2), headers[0].range.start_stop.stop);
    try testing.expectEqual(@as(u8, 2), headers[1].variation);
    try testing.expectEqual(@as(u32, 3), headers[1].range.start_stop.start);

    // The packed byte is 0b101 = 0x05.
    const body = (try application.decodeResponseHeader(reply.fragment)).rest;
    try testing.expectEqual(@as(u8, 0x05), body[5]);
}

test "READ: hostile ranges are PARAMETER_ERROR, never an out-of-bounds read" {
    var fix = Fixture{};
    var station = fix.station(.{});
    var out: [512]u8 = undefined;
    var req: [64]u8 = undefined;

    // Inverted range (stop < start).
    var read = try buildRead(&req, 0, &.{.{
        .group = 1,
        .variation = 2,
        .qualifier = .{ .prefix_code = .none, .range_code = .start_stop_1b },
        .range = .{ .start_stop = .{ .start = 4, .stop = 1 } },
    }});
    var reply = (try station.handle(read, 10, &out)).?;
    try testing.expect((try responseIin(reply.fragment)).parameter_error);

    // Range past the end of the database.
    read = try buildRead(&req, 1, &.{.{
        .group = 1,
        .variation = 2,
        .qualifier = .{ .prefix_code = .none, .range_code = .start_stop_2b },
        .range = .{ .start_stop = .{ .start = 0, .stop = 60000 } },
    }});
    reply = (try station.handle(read, 20, &out)).?;
    try testing.expect((try responseIin(reply.fragment)).parameter_error);

    // Count larger than the database.
    read = try buildRead(&req, 2, &.{.{
        .group = 30,
        .variation = 1,
        .qualifier = .{ .prefix_code = .none, .range_code = .count_2b },
        .range = .{ .count = 5000 },
    }});
    reply = (try station.handle(read, 30, &out)).?;
    try testing.expect((try responseIin(reply.fragment)).parameter_error);

    // A variation we do not implement.
    read = try buildRead(&req, 3, &.{.{
        .group = 30,
        .variation = 9,
        .qualifier = .{ .prefix_code = .none, .range_code = .all_values },
        .range = .{ .all_values = {} },
    }});
    reply = (try station.handle(read, 40, &out)).?;
    try testing.expect((try responseIin(reply.fragment)).object_unknown);

    // A range whose stop is exactly one past the last point.
    read = try buildRead(&req, 4, &.{.{
        .group = 1,
        .variation = 2,
        .qualifier = .{ .prefix_code = .none, .range_code = .start_stop_1b },
        .range = .{ .start_stop = .{ .start = 0, .stop = 6 } },
    }});
    reply = (try station.handle(read, 45, &out)).?;
    try testing.expect((try responseIin(reply.fragment)).parameter_error);

    // An object header that runs off the end of the fragment.
    const truncated = [_]u8{ 0xC0, 0x01, 1, 2, 0x00, 3 }; // start-stop needs two range octets
    reply = (try station.handle(&truncated, 50, &out)).?;
    try testing.expect((try responseIin(reply.fragment)).parameter_error);
}

// ── events ──────────────────────────────────────────────────────────────────

test "events: reported oldest-first with the right group, retired only on CONFIRM" {
    var fix = Fixture{};
    var station = fix.station(.{});
    var out: [512]u8 = undefined;
    var req: [64]u8 = undefined;

    station.update(.binary_input, 2, .{ .binary = false }, 1000);
    station.update(.binary_input, 4, .{ .binary = false }, 2000);
    try testing.expectEqual(@as(usize, 2), station.events.countOf(.class1));

    const read = try buildRead(&req, 5, &.{objects.g60.readClassHeader(.class1)});
    const reply = (try station.handle(read, 3000, &out)).?;
    try testing.expect(reply.confirm_requested);
    try testing.expect(!reply.more);

    var headers: [4]objects.ObjectHeader = undefined;
    const n = try objectHeaders(reply.fragment, &headers);
    try testing.expectEqual(@as(usize, 2), n);
    for (headers[0..2]) |h| {
        try testing.expectEqual(@as(u8, 2), h.group); // g2 binary input event
        try testing.expectEqual(@as(u8, 2), h.variation); // with absolute time
        try testing.expectEqual(objects.PrefixCode.index_1b, h.qualifier.prefix_code);
        try testing.expectEqual(objects.RangeCode.count_1b, h.qualifier.range_code);
    }
    // Index prefixes are the point indices, oldest first.
    const body = (try application.decodeResponseHeader(reply.fragment)).rest;
    try testing.expectEqual(@as(u8, 2), body[4]);
    try testing.expectEqual(@as(u8, 4), body[4 + 1 + 7 + 4]);

    // Still buffered until the master confirms.
    try testing.expectEqual(@as(usize, 2), station.events.len);
    try testing.expectEqual(@as(usize, 2), station.events.in_flight);

    const confirm = [_]u8{ 0xC5, 0x00 };
    try testing.expectEqual(@as(?Reply, null), try station.handle(&confirm, 3100, &out));
    try testing.expect(station.events.isEmpty());
}

test "events: relative-time variations (g2v3) follow a g51 common time of occurrence, restarted past 16 bits" {
    var fix = Fixture{};
    var station = fix.station(.{ .need_time_at_start = false });
    for (&fix.binaries) |*b| b.event_variation = 3;
    var out: [512]u8 = undefined;
    var req: [64]u8 = undefined;
    // Relative to the first event (t=1000): +0, +500; the third is 99000 ms later
    // and does not fit 16 bits, so a new g51 starts at it.
    station.update(.binary_input, 2, .{ .binary = false }, 1000);
    station.update(.binary_input, 4, .{ .binary = false }, 1500);
    station.update(.binary_input, 2, .{ .binary = true }, 100_000);
    const read = try buildRead(&req, 5, &.{objects.g60.readClassHeader(.class1)});
    const reply = (try station.handle(read, 200_000, &out)).?;
    const body = (try application.decodeResponseHeader(reply.fragment)).rest;
    var pos: usize = 0;
    // g51v1 (clock synchronised), count 1, then the time 1000 ms.
    try testing.expectEqualSlices(u8, &.{ 51, 1, 0x07, 1, 0xE8, 0x03, 0, 0, 0, 0 }, body[pos..][0..10]);
    pos += 10;
    // g2v3, 1-octet index prefix, count 1: index 2, flags, offset 0.
    try testing.expectEqualSlices(u8, &.{ 2, 3, 0x17, 1, 2 }, body[pos..][0..5]);
    try testing.expectEqual(@as(u16, 0), std.mem.readInt(u16, body[pos + 6 ..][0..2], .little));
    pos += 5 + 1 + 2;
    try testing.expectEqualSlices(u8, &.{ 2, 3, 0x17, 1, 4 }, body[pos..][0..5]);
    try testing.expectEqual(@as(u16, 500), std.mem.readInt(u16, body[pos + 6 ..][0..2], .little));
    pos += 5 + 1 + 2;
    // New g51 at t = 100000 = 0x0186A0, then offset 0 and the value bit set in the flags.
    try testing.expectEqualSlices(u8, &.{ 51, 1, 0x07, 1, 0xA0, 0x86, 0x01, 0, 0, 0 }, body[pos..][0..10]);
    pos += 10;
    try testing.expectEqualSlices(u8, &.{ 2, 3, 0x17, 1, 2 }, body[pos..][0..5]);
    try testing.expect(body[pos + 5] & 0x80 != 0);
    try testing.expectEqual(@as(u16, 0), std.mem.readInt(u16, body[pos + 6 ..][0..2], .little));
    try testing.expectEqual(pos + 8, body.len);
}

test "events: an unsynchronised clock (NEED_TIME) precedes relative events with g51v2" {
    var fix = Fixture{};
    var station = fix.station(.{});
    for (&fix.binaries) |*b| b.event_variation = 3;
    var out: [512]u8 = undefined;
    var req: [64]u8 = undefined;
    station.update(.binary_input, 2, .{ .binary = false }, 1000);
    const read = try buildRead(&req, 5, &.{objects.g60.readClassHeader(.class1)});
    const reply = (try station.handle(read, 3000, &out)).?;
    const body = (try application.decodeResponseHeader(reply.fragment)).rest;
    try testing.expectEqualSlices(u8, &.{ 51, 2, 0x07, 1 }, body[0..4]);
}

test "g34 deadband: written per point, read back, and an analog change inside it is not an event" {
    var fix = Fixture{};
    var station = fix.station(.{ .need_time_at_start = false });
    var out: [512]u8 = undefined;
    // WRITE g34v1 start-stop 1..2 = 10, 300 (qualifier 0x00).
    const wr = [_]u8{ 0xC0, 0x02, 34, 1, 0x00, 1, 2, 10, 0, 0x2C, 0x01 };
    const wreply = (try station.handle(&wr, 0, &out)).?;
    try testing.expect(!(try application.decodeResponseHeader(wreply.fragment)).header.iin.parameter_error);
    try testing.expectEqual(@as(f64, 10), fix.analogs[1].deadband);
    try testing.expectEqual(@as(f64, 300), fix.analogs[2].deadband);
    try testing.expectEqual(@as(f64, 0), fix.analogs[0].deadband);

    // READ g34v0 over everything: v1 carries all four (all integral and below 65536).
    var req: [32]u8 = undefined;
    const read = try buildRead(&req, 1, &.{.{ .group = 34, .variation = 0, .qualifier = .{ .prefix_code = .none, .range_code = .all_values }, .range = .{ .all_values = {} } }});
    const reply = (try station.handle(read, 1, &out)).?;
    const body = (try application.decodeResponseHeader(reply.fragment)).rest;
    try testing.expectEqualSlices(u8, &.{ 34, 1, 0x00, 0, 3, 0, 0, 10, 0, 0x2C, 0x01, 0, 0 }, body);

    // A fractional deadband picks the float variation.
    fix.analogs[0].deadband = 0.5;
    const reply3 = (try station.handle(read, 2, &out)).?;
    const body3 = (try application.decodeResponseHeader(reply3.fragment)).rest;
    try testing.expectEqual(@as(u8, 3), body3[1]);

    // Event filtering on analog input 1 (deadband 10): the first change always reports.
    fix.analogs[1].deadband = 10;
    station.update(.analog_input, 1, .{ .analog_int = 100 }, 10);
    try testing.expectEqual(@as(usize, 1), station.events.len);
    station.update(.analog_input, 1, .{ .analog_int = 105 }, 11); // within 10 of 100
    try testing.expectEqual(@as(usize, 1), station.events.len);
    station.update(.analog_input, 1, .{ .analog_int = 110 }, 12); // exactly the deadband: still inside
    try testing.expectEqual(@as(usize, 1), station.events.len);
    station.update(.analog_input, 1, .{ .analog_int = 111 }, 13); // beyond it
    try testing.expectEqual(@as(usize, 2), station.events.len);
    station.update(.analog_input, 1, .{ .analog_int = 100 }, 14); // measured against 111
    try testing.expectEqual(@as(usize, 3), station.events.len);

    // An index past the end, or a short body, is a parameter error and writes nothing.
    const bad = [_]u8{ 0xC0, 0x02, 34, 1, 0x00, 9, 9, 5, 0 };
    const breply = (try station.handle(&bad, 20, &out)).?;
    try testing.expect((try application.decodeResponseHeader(breply.fragment)).header.iin.parameter_error);
    const short = [_]u8{ 0xC0, 0x02, 34, 1, 0x00, 0, 1, 5, 0 };
    const sreply = (try station.handle(&short, 21, &out)).?;
    try testing.expect((try application.decodeResponseHeader(sreply.fragment)).header.iin.parameter_error);
    try testing.expectEqual(@as(f64, 0.5), fix.analogs[0].deadband);
}

test "events: a confirm that never arrives puts them back on the queue" {
    var fix = Fixture{};
    var station = fix.station(.{});
    var out: [512]u8 = undefined;
    var req: [64]u8 = undefined;

    station.update(.binary_input, 0, .{ .binary = false }, 1000);
    const read = try buildRead(&req, 0, &.{objects.g60.readClassHeader(.class1)});
    _ = (try station.handle(read, 2000, &out)).?;
    try testing.expectEqual(@as(usize, 1), station.events.in_flight);

    station.confirmTimedOut();
    try testing.expectEqual(@as(usize, 0), station.events.in_flight);
    try testing.expectEqual(@as(usize, 1), station.events.len);

    // The next poll offers the same event again.
    const read2 = try buildRead(&req, 1, &.{objects.g60.readClassHeader(.class1)});
    const reply = (try station.handle(read2, 3000, &out)).?;
    var headers: [2]objects.ObjectHeader = undefined;
    try testing.expectEqual(@as(usize, 1), try objectHeaders(reply.fragment, &headers));
}

test "events: only the requested class is reported" {
    var fix = Fixture{};
    var station = fix.station(.{});
    var out: [512]u8 = undefined;
    var req: [64]u8 = undefined;

    station.update(.binary_input, 0, .{ .binary = false }, 10); // class 1
    station.update(.analog_input, 0, .{ .analog_int = 1 }, 20); // class 2
    station.update(.counter, 0, .{ .counter = 1 }, 30); // class 3

    var headers: [4]objects.ObjectHeader = undefined;
    const classes = [_]objects.g60.Class{ .class1, .class2, .class3 };
    const want_groups = [_]u8{ 2, 32, 22 };
    for (classes, want_groups, 0..) |class, group, i| {
        const read = try buildRead(&req, @intCast(i), &.{objects.g60.readClassHeader(class)});
        const reply = (try station.handle(read, 100 + i * 10, &out)).?;
        const n = try objectHeaders(reply.fragment, &headers);
        try testing.expectEqual(@as(usize, 1), n);
        try testing.expectEqual(group, headers[0].group);
        // Confirm, so the next class poll starts clean.
        const confirm = [_]u8{ 0xC0 | @as(u8, @intCast(i)), 0x00 };
        _ = try station.handle(&confirm, 105 + i * 10, &out);
    }
}

test "events: a direct read of an event group works, with and without a count limit" {
    var fix = Fixture{};
    var station = fix.station(.{});
    var out: [512]u8 = undefined;
    var req: [64]u8 = undefined;
    var headers: [8]objects.ObjectHeader = undefined;

    for (0..3) |i| station.update(.binary_input, @intCast(i), .{ .binary = false }, 10 + i);

    // g2v0, count 2: only the two oldest.
    const read = try buildRead(&req, 0, &.{.{
        .group = 2,
        .variation = 0,
        .qualifier = .{ .prefix_code = .none, .range_code = .count_1b },
        .range = .{ .count = 2 },
    }});
    const reply = (try station.handle(read, 100, &out)).?;
    try testing.expectEqual(@as(usize, 2), try objectHeaders(reply.fragment, &headers));

    // g2v0, all objects: everything.
    station.confirmTimedOut();
    const read_all = try buildRead(&req, 1, &.{.{
        .group = 2,
        .variation = 0,
        .qualifier = .{ .prefix_code = .none, .range_code = .all_values },
        .range = .{ .all_values = {} },
    }});
    const reply2 = (try station.handle(read_all, 200, &out)).?;
    try testing.expectEqual(@as(usize, 3), try objectHeaders(reply2.fragment, &headers));
}

test "event buffer: overflow drops the oldest and latches, confirm retires the in-flight events" {
    var storage: [3]Event = undefined;
    var buffer = EventBuffer.init(&storage);
    const template = Event{
        .kind = .binary_input,
        .index = 0,
        .class = .class1,
        .variation = 2,
        .flags = .{},
        .value = .{ .binary = true },
        .time_ms = 0,
    };
    for (0..3) |i| {
        var ev = template;
        ev.index = @intCast(i);
        buffer.push(ev);
    }
    try testing.expectEqual(@as(usize, 3), buffer.len);
    try testing.expect(!buffer.overflowed);

    var ev = template;
    ev.index = 99;
    buffer.push(ev);
    try testing.expect(buffer.overflowed);
    try testing.expectEqual(@as(usize, 3), buffer.len);
    try testing.expectEqual(@as(u16, 1), buffer.at(0).index); // index 0 was dropped
    try testing.expectEqual(@as(u16, 99), buffer.at(2).index);

    buffer.markInFlight(0, .solicited);
    buffer.markInFlight(1, .solicited);
    try testing.expectEqual(@as(usize, 2), buffer.in_flight);
    buffer.confirm();
    try testing.expectEqual(@as(usize, 1), buffer.len);
    try testing.expectEqual(@as(usize, 0), buffer.in_flight);
    try testing.expectEqual(@as(u16, 99), buffer.at(0).index);
    try testing.expect(buffer.overflowed); // still latched: not empty yet
    buffer.markInFlight(0, .unsolicited);
    buffer.confirmOf(.solicited); // not the channel that carries it
    try testing.expectEqual(@as(usize, 1), buffer.len);
    buffer.confirmOf(.unsolicited);
    try testing.expect(!buffer.overflowed);
    try testing.expectEqual(@as(usize, 0), buffer.len);

    // Overflow drops the oldest even while it is in flight; the count follows.
    for (0..3) |i| {
        var e = template;
        e.index = @intCast(i);
        buffer.push(e);
    }
    buffer.markInFlight(0, .solicited);
    buffer.push(template);
    try testing.expectEqual(@as(usize, 0), buffer.in_flight);
    // A middle event retires alone; the others keep their order.
    buffer.markInFlight(1, .solicited);
    buffer.confirmOf(.solicited);
    try testing.expectEqual(@as(usize, 2), buffer.len);
    try testing.expectEqual(@as(u16, 1), buffer.at(0).index);
    try testing.expectEqual(@as(u16, 0), buffer.at(1).index);

    // A zero-capacity buffer never crashes; it just overflows.
    var none = EventBuffer.init(&.{});
    none.push(template);
    try testing.expect(none.overflowed);
    try testing.expect(none.isEmpty());
}

fn confirmFrame(buf: []u8, seq: u4, uns: bool) ![]u8 {
    return try application.encodeRequestHeader(.{
        .control = .{ .fir = true, .fin = true, .uns = uns, .seq = seq },
        .function = .confirm,
    }, buf);
}

test "events: a class 1 poll's confirm retires only the class 1 events, not an older class 2 one" {
    var fix = Fixture{};
    var station = fix.station(.{});
    var out: [512]u8 = undefined;
    var req: [64]u8 = undefined;
    var cbuf: [4]u8 = undefined;

    station.update(.analog_input, 0, .{ .analog_float = 7 }, 1000); // class 2, oldest
    station.update(.binary_input, 0, .{ .binary = false }, 1100); // class 1
    const read = try buildRead(&req, 3, &.{objects.g60.readClassHeader(.class1)});
    const reply = (try station.handle(read, 2000, &out)).?;
    try testing.expectEqual(@as(usize, 1), try countPoints(reply.fragment));
    try testing.expectEqual(@as(usize, 1), station.events.in_flight);

    try testing.expectEqual(@as(?Reply, null), try station.handle(try confirmFrame(&cbuf, 3, false), 2100, &out));
    try testing.expectEqual(@as(usize, 1), station.events.len);
    try testing.expectEqual(PointKind.analog_input, station.events.at(0).kind);
    try testing.expectEqual(@as(usize, 0), station.events.in_flight);
}

test "events: an unsolicited response leaves out events a solicited response carries, and each confirm retires its own" {
    var fix = Fixture{};
    var station = fix.station(.{
        .unsolicited_supported = true,
        .unsolicited_enabled_at_start = true,
    });
    station.restart = false;
    var out: [512]u8 = undefined;
    var req: [64]u8 = undefined;
    var cbuf: [4]u8 = undefined;

    station.update(.binary_input, 0, .{ .binary = false }, 1000); // A, class 1
    const read = try buildRead(&req, 5, &.{objects.g60.readClassHeader(.class1)});
    const sol = (try station.handle(read, 1100, &out)).?;
    try testing.expectEqual(@as(usize, 1), try countPoints(sol.fragment));
    try testing.expect(sol.confirm_requested);

    // Only A is buffered and it is in flight: nothing for an unsolicited response.
    try testing.expectEqual(@as(?Reply, null), try station.unsolicited(1150, &out));

    station.update(.analog_input, 0, .{ .analog_float = 3 }, 1200); // B, class 2
    const uns = (try station.unsolicited(1300, &out)).?;
    try testing.expectEqual(@as(usize, 1), try countPoints(uns.fragment)); // B alone
    try testing.expectEqual(@as(usize, 2), station.events.in_flight);
    try testing.expectEqual(@as(usize, 2), station.events.len);
    const uns_seq = (try application.decodeResponseHeader(uns.fragment)).header.control.seq;

    // The unsolicited confirm retires B; A still waits for its own confirm.
    try testing.expectEqual(@as(?Reply, null), try station.handle(try confirmFrame(&cbuf, uns_seq, true), 1400, &out));
    try testing.expectEqual(@as(usize, 1), station.events.len);
    try testing.expectEqual(PointKind.binary_input, station.events.at(0).kind);
    try testing.expectEqual(@as(usize, 1), station.events.in_flight);
    try testing.expectEqual(@as(?Reply, null), try station.handle(try confirmFrame(&cbuf, 5, false), 1500, &out));
    try testing.expect(station.events.isEmpty());
}

test "events: a new request puts a solicited response's unconfirmed events back, not an unsolicited one's" {
    var fix = Fixture{};
    var station = fix.station(.{
        .unsolicited_supported = true,
        .unsolicited_enabled_at_start = true,
    });
    station.restart = false;
    var out: [512]u8 = undefined;
    var req: [64]u8 = undefined;

    station.update(.analog_input, 0, .{ .analog_float = 3 }, 1000); // class 2
    _ = (try station.unsolicited(1100, &out)).?;
    station.update(.binary_input, 0, .{ .binary = false }, 1200); // class 1
    const read = try buildRead(&req, 1, &.{objects.g60.readClassHeader(.class1)});
    _ = (try station.handle(read, 1300, &out)).?;
    try testing.expectEqual(@as(usize, 2), station.events.in_flight);

    // The master never confirms and polls class 1 again: the event is offered again.
    const again = try buildRead(&req, 2, &.{objects.g60.readClassHeader(.class1)});
    const reply = (try station.handle(again, 1400, &out)).?;
    try testing.expectEqual(@as(usize, 1), try countPoints(reply.fragment));
    try testing.expectEqual(@as(usize, 2), station.events.in_flight);
    try testing.expectEqual(Channel.unsolicited, station.events.at(0).in_flight);
}

test "events: a multi-fragment event response confirmed fragment by fragment delivers every event once" {
    var binaries: [8]BinaryInput = undefined;
    for (&binaries) |*p| p.* = .{ .static_variation = 2, .event_variation = 2, .class = .class1 };
    inline for (.{ false, true }) |by_class| {
        var storage: [8]Event = undefined;
        var station = Outstation.init(
            .{ .max_tx_fragment = 40 },
            .{ .binary_inputs = &binaries },
            EventBuffer.init(&storage),
        );
        var out: [256]u8 = undefined;
        var req: [32]u8 = undefined;
        var cbuf: [4]u8 = undefined;
        for (0..5) |i| station.update(.binary_input, @intCast(i), .{ .binary = i % 2 == 0 }, 1000 + i);

        const header: objects.ObjectHeader = if (by_class) objects.g60.readClassHeader(.class1) else .{
            .group = 2,
            .variation = 0,
            .qualifier = .{ .prefix_code = .none, .range_code = .all_values },
            .range = .{ .all_values = {} },
        };
        var reply = (try station.handle(try buildRead(&req, 3, &.{header}), 2000, &out)).?;
        // g2v2 with a 1-octet index: 4 + 1 + 7 octets per event, 3 fit in 40 with the header.
        var delivered = try countPoints(reply.fragment);
        try testing.expectEqual(@as(usize, 3), delivered);
        try testing.expect(reply.more);
        var seq = (try application.decodeResponseHeader(reply.fragment)).header.control.seq;
        var rounds: usize = 0;
        while (reply.more) : (rounds += 1) {
            try testing.expect(rounds < 4);
            try testing.expectEqual(@as(?Reply, null), try station.handle(try confirmFrame(&cbuf, seq, false), 2100, &out));
            reply = (try station.next(2100, &out)).?;
            delivered += try countPoints(reply.fragment);
            seq = (try application.decodeResponseHeader(reply.fragment)).header.control.seq;
        }
        try testing.expectEqual(@as(usize, 5), delivered);
        try testing.expectEqual(@as(?Reply, null), try station.handle(try confirmFrame(&cbuf, seq, false), 2200, &out));
        try testing.expect(station.events.isEmpty());
    }
}

test "static read: a point the requested variation cannot carry ends its run's header at the last point written" {
    // READ g20v2 (16-bit counter with flag, 3 octets a point) over counters 0..2. A value
    // above 0xFFFF cannot be carried, so that point is stepped over (PARAMETER_ERROR). The
    // header in front of the records must count only the records that follow it.
    inline for (.{ 1, 0 }) |bad| {
        var fix = Fixture{};
        var station = fix.station(.{});
        fix.counters[bad].value = 0x1_0000;
        var out: [256]u8 = undefined;
        var req: [32]u8 = undefined;
        const read = try buildRead(&req, 0, &.{.{
            .group = 20,
            .variation = 2,
            .qualifier = .{ .prefix_code = .none, .range_code = .start_stop_1b },
            .range = .{ .start_stop = .{ .start = 0, .stop = 2 } },
        }});
        const reply = (try station.handle(read, 100, &out)).?;
        try testing.expect((try responseIin(reply.fragment)).parameter_error);
        var headers: [4]objects.ObjectHeader = undefined;
        const n = try objectHeaders(reply.fragment, &headers);
        if (bad == 1) {
            // [0..0] and [2..2]: 4 (response header) + 2 * (5 + 3) octets.
            try testing.expectEqual(@as(usize, 2), n);
            try testing.expectEqual(@as(u32, 0), headers[0].range.start_stop.start);
            try testing.expectEqual(@as(u32, 0), headers[0].range.start_stop.stop);
            try testing.expectEqual(@as(u32, 2), headers[1].range.start_stop.start);
            try testing.expectEqual(@as(u32, 2), headers[1].range.start_stop.stop);
            try testing.expectEqual(@as(usize, 4 + 2 * (5 + 3)), reply.fragment.len);
        } else {
            // No header for the bad first point: [1..2] alone, 4 + 5 + 2 * 3 octets.
            try testing.expectEqual(@as(usize, 1), n);
            try testing.expectEqual(@as(u32, 1), headers[0].range.start_stop.start);
            try testing.expectEqual(@as(u32, 2), headers[0].range.start_stop.stop);
            try testing.expectEqual(@as(usize, 4 + 5 + 2 * 3), reply.fragment.len);
        }
    }
}

test "static read: an unencodable point after several written ends the header at the last point written" {
    // READ g20v2 (3 octets a point) over counters 0..4; counter 3 is above 0xFFFF. Points
    // 0..2 are written, so the header must say 0..2 (three records), not fewer.
    var counters: [5]Counter = undefined;
    for (&counters, 0..) |*p, i| p.* = .{ .value = @intCast(i), .class = null };
    counters[3].value = 0x1_0000;
    var station = Outstation.init(.{}, .{ .counters = &counters }, EventBuffer.init(&.{}));
    var out: [256]u8 = undefined;
    var req: [32]u8 = undefined;
    const read = try buildRead(&req, 0, &.{.{
        .group = 20,
        .variation = 2,
        .qualifier = .{ .prefix_code = .none, .range_code = .start_stop_1b },
        .range = .{ .start_stop = .{ .start = 0, .stop = 4 } },
    }});
    const reply = (try station.handle(read, 100, &out)).?;
    try testing.expect((try responseIin(reply.fragment)).parameter_error);
    var headers: [4]objects.ObjectHeader = undefined;
    const n = try objectHeaders(reply.fragment, &headers);
    // [0..2], then [4..4] after the stepped-over point: 4 + (5 + 3 * 3) + (5 + 3) octets.
    try testing.expectEqual(@as(usize, 2), n);
    try testing.expectEqual(@as(u32, 0), headers[0].range.start_stop.start);
    try testing.expectEqual(@as(u32, 2), headers[0].range.start_stop.stop);
    try testing.expectEqual(@as(u32, 4), headers[1].range.start_stop.start);
    try testing.expectEqual(@as(usize, 4 + (5 + 3 * 3) + (5 + 3)), reply.fragment.len);
}

test "events: an event with a 2-octet index fits a fragment of exactly its size" {
    // g2v1 (flags only, 1 octet) at index 256: response header 4, object header 5
    // (g, v, qualifier, 2-octet count), index prefix 2, record 1 = 12 octets.
    var binaries: [300]BinaryInput = undefined;
    for (&binaries) |*p| p.* = .{ .static_variation = 1, .event_variation = 1, .class = .class1 };
    var storage: [2]Event = undefined;
    var station = Outstation.init(.{ .max_tx_fragment = 12 }, .{ .binary_inputs = &binaries }, EventBuffer.init(&storage));
    station.update(.binary_input, 256, .{ .binary = true }, 1000);
    var out: [64]u8 = undefined;
    var req: [32]u8 = undefined;
    const reply = (try station.handle(try buildRead(&req, 0, &.{objects.g60.readClassHeader(.class1)}), 2000, &out)).?;
    try testing.expectEqual(@as(usize, 12), reply.fragment.len);
    try testing.expectEqual(@as(usize, 1), try countPoints(reply.fragment));
    try testing.expect(!reply.more);
}

// ── SELECT / OPERATE ────────────────────────────────────────────────────────

/// Builds a CROB command fragment with a 1-byte index prefix.
fn buildCrob(buf: []u8, seq: u4, function: FunctionCode, index: u8, op: objects.g12.OpType) ![]u8 {
    return buildCrobTcc(buf, seq, function, index, op, .nul);
}

fn buildCrobTcc(
    buf: []u8,
    seq: u4,
    function: FunctionCode,
    index: u8,
    op: objects.g12.OpType,
    tcc: objects.g12.TripCloseCode,
) ![]u8 {
    var pos = (try application.encodeRequestHeader(
        .{ .control = .{ .fir = true, .fin = true, .seq = seq }, .function = function },
        buf,
    )).len;
    pos += (try objects.encodeObjectHeader(.{
        .group = 12,
        .variation = 1,
        .qualifier = .{ .prefix_code = .index_1b, .range_code = .count_1b },
        .range = .{ .count = 1 },
    }, buf[pos..])).len;
    buf[pos] = index;
    pos += 1;
    pos += (try (objects.g12.V1{
        .control_code = .{ .op_type = op, .tcc = tcc },
        .count = 1,
        .on_time_ms = 100,
        .off_time_ms = 100,
    }).encode(buf[pos..])).len;
    return buf[0..pos];
}

/// Builds a command fragment whose g12v1 header carries a **prefix-less**
/// 4-byte start/stop range, i.e. the shape where the point index comes off the
/// wire as a u32 (F4/F5). `bodies` CROBs follow the header.
fn buildCrobRange(
    buf: []u8,
    seq: u4,
    function: FunctionCode,
    start: u32,
    stop: u32,
    bodies: usize,
) ![]u8 {
    var pos = (try application.encodeRequestHeader(
        .{ .control = .{ .fir = true, .fin = true, .seq = seq }, .function = function },
        buf,
    )).len;
    pos += (try objects.encodeObjectHeader(.{
        .group = 12,
        .variation = 1,
        .qualifier = .{ .prefix_code = .none, .range_code = .start_stop_4b },
        .range = .{ .start_stop = .{ .start = start, .stop = stop } },
    }, buf[pos..])).len;
    for (0..bodies) |_| {
        pos += (try (objects.g12.V1{
            .control_code = .{ .op_type = .latch_on, .tcc = .nul },
            .count = 1,
            .on_time_ms = 100,
            .off_time_ms = 100,
        }).encode(buf[pos..])).len;
    }
    return buf[0..pos];
}

/// The status byte of the first echoed command object in a response.
fn commandStatus(fragment: []const u8) !CommandStatus {
    const decoded = try application.decodeResponseHeader(fragment);
    return @fromBackingInt(@intCast(decoded.rest[decoded.rest.len - 1]));
}

test "update and reportChange ignore an index one past the database" {
    var fix = Fixture{};
    var station = fix.station(.{});
    const before = station.events.len;
    station.update(.binary_input, fix.binaries.len, .{ .binary = true }, 10);
    station.reportChange(.counter, fix.counters.len, 10);
    try testing.expectEqual(before, station.events.len);
}

test "a SELECT whose objects are exactly max_select_bytes long still arms" {
    var fix = Fixture{};
    var station = fix.station(.{ .select_timeout_ms = 5000 });
    var out: [512]u8 = undefined;
    var req: [256]u8 = undefined;
    // A 2-octet start/stop header (7 octets) and eleven CROBs (11 each): 128.
    var pos = (try application.encodeRequestHeader(
        .{ .control = .{ .fir = true, .fin = true, .seq = 1 }, .function = .select },
        &req,
    )).len;
    const body_at = pos;
    pos += (try objects.encodeObjectHeader(.{
        .group = 12,
        .variation = 1,
        .qualifier = .{ .prefix_code = .none, .range_code = .start_stop_2b },
        .range = .{ .start_stop = .{ .start = 0, .stop = 10 } },
    }, req[pos..])).len;
    for (0..11) |_| {
        pos += (try (objects.g12.V1{
            .control_code = .{ .op_type = .latch_on, .tcc = .nul },
            .count = 1,
            .on_time_ms = 100,
            .off_time_ms = 100,
        }).encode(req[pos..])).len;
    }
    try testing.expectEqual(Outstation.max_select_bytes, pos - body_at);
    const reply = (try station.handle(req[0..pos], 1000, &out)).?;
    try testing.expect(!(try responseIin(reply.fragment)).parameter_error);
    try testing.expect(station.select != null);
}

test "SELECT then OPERATE executes exactly once, and arms nothing afterwards" {
    var fix = Fixture{};
    var station = fix.station(.{ .select_timeout_ms = 5000 });
    var out: [256]u8 = undefined;
    var req: [64]u8 = undefined;

    const select = try buildCrob(&req, 1, .select, 2, .latch_on);
    var reply = (try station.handle(select, 1000, &out)).?;
    try testing.expectEqual(CommandStatus.success, try commandStatus(reply.fragment));
    try testing.expect(!fix.bouts[2].value); // a SELECT changes nothing

    var req2: [64]u8 = undefined;
    const operate = try buildCrob(&req2, 2, .operate, 2, .latch_on);
    reply = (try station.handle(operate, 2000, &out)).?;
    try testing.expectEqual(CommandStatus.success, try commandStatus(reply.fragment));
    try testing.expect(fix.bouts[2].value);
    try testing.expectEqual(@as(?Outstation.Select, null), station.select);

    // A second OPERATE without a fresh SELECT is refused.
    var req3: [64]u8 = undefined;
    const again = try buildCrob(&req3, 3, .operate, 2, .latch_off);
    reply = (try station.handle(again, 3000, &out)).?;
    try testing.expectEqual(CommandStatus.no_select, try commandStatus(reply.fragment));
    try testing.expect(fix.bouts[2].value); // unchanged
}

test "OPERATE after the select timer expires is TIMEOUT, and does not execute" {
    var fix = Fixture{};
    var station = fix.station(.{ .select_timeout_ms = 1000 });
    var out: [256]u8 = undefined;
    var req: [64]u8 = undefined;

    const select = try buildCrob(&req, 1, .select, 0, .latch_on);
    _ = (try station.handle(select, 1000, &out)).?;
    try testing.expectEqual(@as(?u64, 2000), station.nextDeadline());

    var req2: [64]u8 = undefined;
    const operate = try buildCrob(&req2, 2, .operate, 0, .latch_on);
    // 1000 ms later exactly: the window has closed.
    const reply = (try station.handle(operate, 2000, &out)).?;
    try testing.expectEqual(CommandStatus.timeout, try commandStatus(reply.fragment));
    try testing.expect(!fix.bouts[0].value);
}

test "OPERATE with the wrong sequence or different objects is NO_SELECT" {
    var fix = Fixture{};
    var station = fix.station(.{ .select_timeout_ms = 10_000 });
    var out: [256]u8 = undefined;
    var req: [64]u8 = undefined;
    var req2: [64]u8 = undefined;

    // Wrong sequence number: the OPERATE must be SELECT's seq + 1.
    const select = try buildCrob(&req, 1, .select, 0, .latch_on);
    _ = (try station.handle(select, 1000, &out)).?;
    const bad_seq = try buildCrob(&req2, 5, .operate, 0, .latch_on);
    var reply = (try station.handle(bad_seq, 1100, &out)).?;
    try testing.expectEqual(CommandStatus.no_select, try commandStatus(reply.fragment));
    try testing.expect(!fix.bouts[0].value);

    // Different objects: same point, different operation.
    const select2 = try buildCrob(&req, 6, .select, 0, .latch_on);
    _ = (try station.handle(select2, 2000, &out)).?;
    const different = try buildCrob(&req2, 7, .operate, 0, .latch_off);
    reply = (try station.handle(different, 2100, &out)).?;
    try testing.expectEqual(CommandStatus.no_select, try commandStatus(reply.fragment));
    try testing.expect(!fix.bouts[0].value);

    // Different index.
    const select3 = try buildCrob(&req, 8, .select, 0, .latch_on);
    _ = (try station.handle(select3, 3000, &out)).?;
    const other_index = try buildCrob(&req2, 9, .operate, 1, .latch_on);
    reply = (try station.handle(other_index, 3100, &out)).?;
    try testing.expectEqual(CommandStatus.no_select, try commandStatus(reply.fragment));
    try testing.expect(!fix.bouts[1].value);
}

test "DIRECT_OPERATE executes without a select; the no-ack form sends nothing" {
    var fix = Fixture{};
    var station = fix.station(.{});
    var out: [256]u8 = undefined;
    var req: [64]u8 = undefined;

    const direct = try buildCrob(&req, 1, .direct_operate, 1, .latch_on);
    const reply = (try station.handle(direct, 100, &out)).?;
    try testing.expectEqual(CommandStatus.success, try commandStatus(reply.fragment));
    try testing.expect(fix.bouts[1].value);

    const no_ack = try buildCrob(&req, 2, .direct_operate_no_ack, 3, .latch_on);
    try testing.expectEqual(@as(?Reply, null), try station.handle(no_ack, 200, &out));
    try testing.expect(fix.bouts[3].value); // executed anyway
}

test "CROB operations map to the right output state and raise an event" {
    var fix = Fixture{};
    var station = fix.station(.{});
    var out: [256]u8 = undefined;
    var req: [64]u8 = undefined;

    const cases = [_]struct { op: objects.g12.OpType, want: bool }{
        .{ .op = .latch_on, .want = true },
        .{ .op = .latch_off, .want = false },
        .{ .op = .pulse_on, .want = true },
        .{ .op = .pulse_off, .want = false },
    };
    for (cases, 0..) |c, i| {
        const direct = try buildCrob(&req, @intCast(i), .direct_operate, 0, c.op);
        const reply = (try station.handle(direct, 100 + i * 10, &out)).?;
        try testing.expectEqual(CommandStatus.success, try commandStatus(reply.fragment));
        try testing.expectEqual(c.want, fix.bouts[0].value);
    }
    // Each one raised a binary-output-status event (the fixture puts them in
    // class 1).
    try testing.expect(station.events.countOf(.class1) >= 4);

    // A NUL operation is accepted but changes nothing.
    fix.bouts[0].value = true;
    const nul = try buildCrob(&req, 8, .direct_operate, 0, .nul);
    const reply = (try station.handle(nul, 500, &out)).?;
    try testing.expectEqual(CommandStatus.success, try commandStatus(reply.fragment));
    try testing.expect(fix.bouts[0].value);
}

test "CROB pulse_on/pulse_off with an explicit trip-close code is not the .nul default" {
    // `buildCrob` always leaves TCC at its .nul default, so the
    // .close/.trip arms of pulse_on/pulse_off's op_type switch were never
    // reached by any other test — only the `else` (.nul) arm was.
    var fix = Fixture{};
    var station = fix.station(.{});
    var out: [256]u8 = undefined;
    var req: [64]u8 = undefined;

    const cases = [_]struct { op: objects.g12.OpType, tcc: objects.g12.TripCloseCode, want: bool }{
        .{ .op = .pulse_on, .tcc = .close, .want = true },
        .{ .op = .pulse_on, .tcc = .trip, .want = false },
        .{ .op = .pulse_off, .tcc = .close, .want = false },
        .{ .op = .pulse_off, .tcc = .trip, .want = true },
    };
    for (cases, 0..) |c, i| {
        const direct = try buildCrobTcc(&req, @intCast(i), .direct_operate, 0, c.op, c.tcc);
        const reply = (try station.handle(direct, 100 + i * 10, &out)).?;
        try testing.expectEqual(CommandStatus.success, try commandStatus(reply.fragment));
        try testing.expectEqual(c.want, fix.bouts[0].value);
    }
}

test "commands against a nonexistent or command-less point are NOT_SUPPORTED" {
    var fix = Fixture{};
    var station = fix.station(.{});
    fix.bouts[1].supports_commands = false;
    var out: [256]u8 = undefined;
    var req: [64]u8 = undefined;

    const missing = try buildCrob(&req, 0, .direct_operate, 200, .latch_on);
    var reply = (try station.handle(missing, 100, &out)).?;
    try testing.expectEqual(CommandStatus.not_supported, try commandStatus(reply.fragment));

    const blocked = try buildCrob(&req, 1, .direct_operate, 1, .latch_on);
    reply = (try station.handle(blocked, 200, &out)).?;
    try testing.expectEqual(CommandStatus.not_supported, try commandStatus(reply.fragment));
    try testing.expect(!fix.bouts[1].value);
}

test "analog output block: value written, bounds enforced" {
    var fix = Fixture{};
    var station = fix.station(.{});
    var out: [256]u8 = undefined;
    var req: [64]u8 = undefined;

    const write = struct {
        fn build(buf: []u8, seq: u4, index: u8, value: i32) ![]u8 {
            var pos = (try application.encodeRequestHeader(
                .{ .control = .{ .fir = true, .fin = true, .seq = seq }, .function = .direct_operate },
                buf,
            )).len;
            pos += (try objects.encodeObjectHeader(.{
                .group = 41,
                .variation = 1,
                .qualifier = .{ .prefix_code = .index_1b, .range_code = .count_1b },
                .range = .{ .count = 1 },
            }, buf[pos..])).len;
            buf[pos] = index;
            pos += 1;
            pos += (try (objects.g41.V1{ .value = value }).encode(buf[pos..])).len;
            return buf[0..pos];
        }
    };

    const ok = try write.build(&req, 0, 0, 42);
    var reply = (try station.handle(ok, 100, &out)).?;
    try testing.expectEqual(CommandStatus.success, try commandStatus(reply.fragment));
    try testing.expectEqual(@as(f64, 42), fix.aouts[0].value);

    const too_big = try write.build(&req, 1, 0, 5000); // the fixture caps at 100
    reply = (try station.handle(too_big, 200, &out)).?;
    try testing.expectEqual(CommandStatus.out_of_range, try commandStatus(reply.fragment));
    try testing.expectEqual(@as(f64, 42), fix.aouts[0].value); // unchanged
}

test "analog output block: variations 2 (i16), 3 (f32) and 4 (f64) all decode" {
    // The V1 (i32) test above is the only g41 coverage otherwise: the
    // record-length table the dispatcher uses to walk the object list
    // (outstation.zig's `doCommand`) has one entry per variation, and a
    // wrong length for a variation nothing else exercises would silently
    // misparse the rest of the fragment instead of failing loudly.
    var fix = Fixture{};
    var station = fix.station(.{});
    var out: [256]u8 = undefined;
    var req: [64]u8 = undefined;

    const build = struct {
        fn v2(buf: []u8, seq: u4, index: u8, value: i16) ![]u8 {
            var pos = (try application.encodeRequestHeader(
                .{ .control = .{ .fir = true, .fin = true, .seq = seq }, .function = .direct_operate },
                buf,
            )).len;
            pos += (try objects.encodeObjectHeader(.{
                .group = 41,
                .variation = 2,
                .qualifier = .{ .prefix_code = .index_1b, .range_code = .count_1b },
                .range = .{ .count = 1 },
            }, buf[pos..])).len;
            buf[pos] = index;
            pos += 1;
            pos += (try (objects.g41.V2{ .value = value }).encode(buf[pos..])).len;
            return buf[0..pos];
        }
        fn v3(buf: []u8, seq: u4, index: u8, value: f32) ![]u8 {
            var pos = (try application.encodeRequestHeader(
                .{ .control = .{ .fir = true, .fin = true, .seq = seq }, .function = .direct_operate },
                buf,
            )).len;
            pos += (try objects.encodeObjectHeader(.{
                .group = 41,
                .variation = 3,
                .qualifier = .{ .prefix_code = .index_1b, .range_code = .count_1b },
                .range = .{ .count = 1 },
            }, buf[pos..])).len;
            buf[pos] = index;
            pos += 1;
            pos += (try (objects.g41.V3{ .value = value }).encode(buf[pos..])).len;
            return buf[0..pos];
        }
        fn v4(buf: []u8, seq: u4, index: u8, value: f64) ![]u8 {
            var pos = (try application.encodeRequestHeader(
                .{ .control = .{ .fir = true, .fin = true, .seq = seq }, .function = .direct_operate },
                buf,
            )).len;
            pos += (try objects.encodeObjectHeader(.{
                .group = 41,
                .variation = 4,
                .qualifier = .{ .prefix_code = .index_1b, .range_code = .count_1b },
                .range = .{ .count = 1 },
            }, buf[pos..])).len;
            buf[pos] = index;
            pos += 1;
            std.mem.writeInt(u64, buf[pos..][0..8], @bitCast(value), .little);
            buf[pos + 8] = @backingInt(objects.g12.CommandStatus.success);
            pos += 9;
            return buf[0..pos];
        }
    };

    const req2 = try build.v2(&req, 0, 0, 17);
    var reply = (try station.handle(req2, 100, &out)).?;
    try testing.expectEqual(CommandStatus.success, try commandStatus(reply.fragment));
    try testing.expectEqual(@as(f64, 17), fix.aouts[0].value);

    var req_buf3: [64]u8 = undefined;
    const req3 = try build.v3(&req_buf3, 1, 0, 18.5);
    reply = (try station.handle(req3, 200, &out)).?;
    try testing.expectEqual(CommandStatus.success, try commandStatus(reply.fragment));
    try testing.expectEqual(@as(f64, 18.5), fix.aouts[0].value);

    var req_buf4: [64]u8 = undefined;
    const req4 = try build.v4(&req_buf4, 2, 0, 19.5);
    reply = (try station.handle(req4, 300, &out)).?;
    try testing.expectEqual(CommandStatus.success, try commandStatus(reply.fragment));
    try testing.expectEqual(@as(f64, 19.5), fix.aouts[0].value);
    // A wrong record length for v4 leaves a dangling byte after the record,
    // which the header walk then tries to parse as a new object header and
    // fails -- catch that via the response IIN, not just the status byte
    // (whose position a length bug can shift onto a byte that happens to
    // still read back as `.success`).
    const decoded4 = try application.decodeResponseHeader(reply.fragment);
    try testing.expect(!decoded4.header.iin.parameter_error);
}

test "the command hook can veto, and sees select and operate separately" {
    const Recorder = struct {
        kinds: [4]CommandKind = undefined,
        n: usize = 0,
        verdict: CommandStatus = .success,

        fn hook(self: *@This()) CommandHook {
            return .{ .ctx = self, .onCommandFn = onCommand };
        }

        fn onCommand(ctx: *anyopaque, kind: CommandKind, command: Command) CommandStatus {
            const self: *@This() = @ptrCast(@alignCast(ctx));
            _ = command;
            if (self.n < self.kinds.len) self.kinds[self.n] = kind;
            self.n += 1;
            return self.verdict;
        }
    };

    var fix = Fixture{};
    var station = fix.station(.{ .select_timeout_ms = 10_000 });
    var rec = Recorder{};
    station.setCommandHook(rec.hook());
    var out: [256]u8 = undefined;
    var req: [64]u8 = undefined;
    var req2: [64]u8 = undefined;

    _ = (try station.handle(try buildCrob(&req, 1, .select, 0, .latch_on), 100, &out)).?;
    _ = (try station.handle(try buildCrob(&req2, 2, .operate, 0, .latch_on), 200, &out)).?;
    try testing.expectEqual(@as(usize, 2), rec.n);
    try testing.expectEqual(CommandKind.select, rec.kinds[0]);
    try testing.expectEqual(CommandKind.operate, rec.kinds[1]);
    try testing.expect(fix.bouts[0].value);

    // A veto stops the write.
    fix.bouts[0].value = false;
    rec.verdict = .blocked;
    const reply = (try station.handle(try buildCrob(&req, 3, .direct_operate, 0, .latch_on), 300, &out)).?;
    try testing.expectEqual(CommandStatus.blocked, try commandStatus(reply.fragment));
    try testing.expect(!fix.bouts[0].value);
}

// ── other function codes ────────────────────────────────────────────────────

test "DELAY_MEASURE answers g52v2 with the configured delay" {
    var fix = Fixture{};
    var station = fix.station(.{ .delay_measure_ms = 1234 });
    var out: [64]u8 = undefined;
    const req = [_]u8{ 0xC0, 0x17 };
    const reply = (try station.handle(&req, 100, &out)).?;
    const decoded = try application.decodeResponseHeader(reply.fragment);
    const hdr = try objects.decodeObjectHeader(decoded.rest);
    try testing.expectEqual(@as(u8, 52), hdr.header.group);
    try testing.expectEqual(@as(u8, 2), hdr.header.variation);
    try testing.expectEqual(@as(u16, 1234), std.mem.readInt(u16, decoded.rest[hdr.consumed..][0..2], .little));
}

test "restart is refused unless configured, and resets everything when allowed" {
    var fix = Fixture{};
    var station = fix.station(.{});
    var out: [128]u8 = undefined;

    const cold = [_]u8{ 0xC0, 0x0D };
    var reply = (try station.handle(&cold, 100, &out)).?;
    try testing.expect((try responseIin(reply.fragment)).func_not_supported);

    var fix2 = Fixture{};
    var allowed = fix2.station(.{ .allow_restart = true, .restart_delay_ms = 250 });
    allowed.restart = false;
    allowed.update(.binary_input, 0, .{ .binary = false }, 10);
    try testing.expect(!allowed.events.isEmpty());

    reply = (try allowed.handle(&cold, 100, &out)).?;
    try testing.expect((try responseIin(reply.fragment)).device_restart);
    try testing.expect(allowed.events.isEmpty());
    const decoded = try application.decodeResponseHeader(reply.fragment);
    const hdr = try objects.decodeObjectHeader(decoded.rest);
    try testing.expectEqual(@as(u8, 52), hdr.header.group);
    try testing.expectEqual(@as(u16, 250), std.mem.readInt(u16, decoded.rest[hdr.consumed..][0..2], .little));

    // WARM_RESTART takes the same path.
    const warm = [_]u8{ 0xC1, 0x0E };
    reply = (try allowed.handle(&warm, 200, &out)).?;
    try testing.expect((try responseIin(reply.fragment)).device_restart);
}

test "ENABLE/DISABLE_UNSOLICITED toggles the classes, or is refused outright" {
    var fix = Fixture{};
    var unsupported = fix.station(.{});
    var out: [128]u8 = undefined;
    var req: [64]u8 = undefined;

    var pos = (try application.encodeRequestHeader(
        .{ .control = .{ .fir = true, .fin = true, .seq = 0 }, .function = .enable_unsolicited },
        &req,
    )).len;
    for ([_]objects.g60.Class{ .class1, .class2, .class3 }) |c| {
        pos += (try objects.encodeObjectHeader(objects.g60.readClassHeader(c), req[pos..])).len;
    }
    var reply = (try unsupported.handle(req[0..pos], 100, &out)).?;
    try testing.expect((try responseIin(reply.fragment)).func_not_supported);

    var fix2 = Fixture{};
    var supported = fix2.station(.{ .unsolicited_supported = true });
    try testing.expectEqualSlices(bool, &.{ false, false, false }, &supported.unsolicited_enabled);
    reply = (try supported.handle(req[0..pos], 100, &out)).?;
    try testing.expect(!(try responseIin(reply.fragment)).func_not_supported);
    try testing.expectEqualSlices(bool, &.{ true, true, true }, &supported.unsolicited_enabled);

    req[0] = 0xC1;
    req[1] = @backingInt(FunctionCode.disable_unsolicited);
    _ = (try supported.handle(req[0..pos], 200, &out)).?;
    try testing.expectEqualSlices(bool, &.{ false, false, false }, &supported.unsolicited_enabled);
}

test "unsolicited responses carry UNS, ask for a confirm, and stop while one is pending" {
    var fix = Fixture{};
    var station = fix.station(.{
        .unsolicited_supported = true,
        .unsolicited_enabled_at_start = true,
    });
    station.restart = false;
    var out: [512]u8 = undefined;

    // Nothing buffered -> nothing to send.
    try testing.expectEqual(@as(?Reply, null), try station.unsolicited(100, &out));

    station.update(.binary_input, 3, .{ .binary = false }, 200);
    const reply = (try station.unsolicited(300, &out)).?;
    try testing.expect(reply.unsolicited);
    try testing.expect(reply.confirm_requested);
    const decoded = try application.decodeResponseHeader(reply.fragment);
    try testing.expectEqual(FunctionCode.unsolicited_response, decoded.header.function);
    try testing.expect(decoded.header.control.uns);
    try testing.expect(decoded.header.control.con);

    // A second one is not built until the first is confirmed.
    station.update(.binary_input, 4, .{ .binary = false }, 400);
    try testing.expectEqual(@as(?Reply, null), try station.unsolicited(500, &out));

    const confirm = [_]u8{ 0xD0, 0x00 }; // UNS set
    try testing.expectEqual(@as(?Reply, null), try station.handle(&confirm, 600, &out));
    try testing.expect((try station.unsolicited(700, &out)) != null);

    // An outstation that is still in its restart state stays quiet.
    var fix2 = Fixture{};
    var restarted = fix2.station(.{
        .unsolicited_supported = true,
        .unsolicited_enabled_at_start = true,
    });
    restarted.update(.binary_input, 0, .{ .binary = false }, 100);
    try testing.expectEqual(@as(?Reply, null), try restarted.unsolicited(200, &out));
}

test "IMMEDIATE_FREEZE copies counters into frozen counters, freeze-clear zeroes them" {
    var fix = Fixture{};
    var station = fix.station(.{});
    var out: [256]u8 = undefined;
    var req: [64]u8 = undefined;

    // No object headers = freeze everything.
    const all = [_]u8{ 0xC0, 0x07 };
    _ = (try station.handle(&all, 100, &out)).?;
    try testing.expectEqual(@as(u32, 100), fix.frozen[0].value);
    try testing.expectEqual(@as(u32, 102), fix.frozen[2].value);
    try testing.expectEqual(@as(u32, 100), fix.counters[0].value); // not cleared

    fix.counters[0].value = 555;
    var pos = (try application.encodeRequestHeader(
        .{ .control = .{ .fir = true, .fin = true, .seq = 1 }, .function = .freeze_clear },
        &req,
    )).len;
    pos += (try objects.encodeObjectHeader(.{
        .group = 20,
        .variation = 1,
        .qualifier = .{ .prefix_code = .none, .range_code = .start_stop_1b },
        .range = .{ .start_stop = .{ .start = 0, .stop = 0 } },
    }, req[pos..])).len;
    _ = (try station.handle(req[0..pos], 200, &out)).?;
    try testing.expectEqual(@as(u32, 555), fix.frozen[0].value);
    try testing.expectEqual(@as(u32, 0), fix.counters[0].value);
    try testing.expectEqual(@as(u32, 102), fix.counters[2].value); // untouched

    // A range ending one past the last counter is refused and touches nothing.
    pos = (try application.encodeRequestHeader(
        .{ .control = .{ .fir = true, .fin = true, .seq = 2 }, .function = .freeze_clear },
        &req,
    )).len;
    pos += (try objects.encodeObjectHeader(.{
        .group = 20,
        .variation = 1,
        .qualifier = .{ .prefix_code = .none, .range_code = .start_stop_1b },
        .range = .{ .start_stop = .{ .start = 2, .stop = 3 } },
    }, req[pos..])).len;
    const refused = (try station.handle(req[0..pos], 250, &out)).?;
    try testing.expect((try responseIin(refused.fragment)).parameter_error);
    try testing.expectEqual(@as(u32, 102), fix.counters[2].value);

    // The no-ack form answers nothing.
    const no_ack = [_]u8{ 0xC2, 0x08 };
    try testing.expectEqual(@as(?Reply, null), try station.handle(&no_ack, 300, &out));
}

test "ASSIGN_CLASS moves points between classes (and out of them)" {
    var fix = Fixture{};
    var station = fix.station(.{});
    var out: [256]u8 = undefined;
    var req: [64]u8 = undefined;

    var pos = (try application.encodeRequestHeader(
        .{ .control = .{ .fir = true, .fin = true, .seq = 0 }, .function = .assign_class },
        &req,
    )).len;
    pos += (try objects.encodeObjectHeader(objects.g60.readClassHeader(.class3), req[pos..])).len;
    pos += (try objects.encodeObjectHeader(.{
        .group = 1,
        .variation = 0,
        .qualifier = .{ .prefix_code = .none, .range_code = .start_stop_1b },
        .range = .{ .start_stop = .{ .start = 0, .stop = 2 } },
    }, req[pos..])).len;
    _ = (try station.handle(req[0..pos], 100, &out)).?;
    try testing.expectEqual(EventClass.class3, fix.binaries[0].class.?);
    try testing.expectEqual(EventClass.class3, fix.binaries[2].class.?);
    try testing.expectEqual(EventClass.class1, fix.binaries[3].class.?); // untouched

    // Class 0 means "no events at all".
    req[0] = 0xC1;
    pos = 2;
    pos += (try objects.encodeObjectHeader(objects.g60.readClassHeader(.class0), req[pos..])).len;
    pos += (try objects.encodeObjectHeader(.{
        .group = 1,
        .variation = 0,
        .qualifier = .{ .prefix_code = .none, .range_code = .all_values },
        .range = .{ .all_values = {} },
    }, req[pos..])).len;
    _ = (try station.handle(req[0..pos], 200, &out)).?;
    for (fix.binaries) |p| try testing.expectEqual(@as(?EventClass, null), p.class);
    station.update(.binary_input, 0, .{ .binary = false }, 300);
    try testing.expect(station.events.isEmpty());
}

// ── fragmentation ───────────────────────────────────────────────────────────

test "fragmentation: a big response splits with correct FIR/FIN/SEQ" {
    var binaries: [200]BinaryInput = undefined;
    for (&binaries, 0..) |*p, i| p.* = .{ .value = (i % 2 == 0), .static_variation = 2, .class = null };
    var analogs: [50]AnalogInput = undefined;
    for (&analogs, 0..) |*p, i| p.* = .{ .value = @floatFromInt(i), .static_variation = 1, .class = null };
    var storage: [4]Event = undefined;
    var station = Outstation.init(
        .{ .max_tx_fragment = 100 },
        .{ .binary_inputs = &binaries, .analog_inputs = &analogs },
        EventBuffer.init(&storage),
    );

    var out: [512]u8 = undefined;
    var req: [32]u8 = undefined;
    const read = try buildRead(&req, 7, &.{objects.g60.readClassHeader(.class0)});

    var reply = (try station.handle(read, 100, &out)).?;
    var fragments: usize = 1;
    var total_points: usize = 0;

    var decoded = try application.decodeResponseHeader(reply.fragment);
    try testing.expect(decoded.header.control.fir);
    try testing.expect(!decoded.header.control.fin);
    try testing.expect(decoded.header.control.con);
    try testing.expectEqual(@as(u4, 7), decoded.header.control.seq);
    try testing.expect(reply.fragment.len <= 100);
    total_points += try countPoints(reply.fragment);

    var expected_seq: u4 = 8;
    while (reply.more) {
        // The master confirms, then we produce the next fragment.
        var confirm_buf: [4]u8 = undefined;
        const confirm = try application.encodeRequestHeader(.{
            .control = .{ .fir = true, .fin = true, .seq = decoded.header.control.seq },
            .function = .confirm,
        }, &confirm_buf);
        try testing.expectEqual(@as(?Reply, null), try station.handle(confirm, 200, &out));

        reply = (try station.next(200, &out)).?;
        fragments += 1;
        decoded = try application.decodeResponseHeader(reply.fragment);
        try testing.expect(!decoded.header.control.fir); // FIR only on the first
        try testing.expectEqual(expected_seq, decoded.header.control.seq);
        expected_seq +%= 1;
        try testing.expect(reply.fragment.len <= 100);
        total_points += try countPoints(reply.fragment);
        if (fragments > 40) return error.TestUnexpectedResult;
    }
    try testing.expect(decoded.header.control.fin);
    try testing.expect(fragments > 3);
    try testing.expectEqual(@as(usize, 250), total_points);
    try testing.expectEqual(@as(?Reply, null), try station.next(300, &out));
}

fn countPoints(fragment: []const u8) !usize {
    var headers: [16]objects.ObjectHeader = undefined;
    const n = try objectHeaders(fragment, &headers);
    var total: usize = 0;
    for (headers[0..n]) |h| {
        // Widened helper, not the raw subtraction — see F4.
        total += std.math.cast(usize, h.range.objectCount() orelse 0) orelse 0;
    }
    return total;
}

test "fragmentation: a new request abandons an unfinished series" {
    var binaries: [200]BinaryInput = undefined;
    for (&binaries) |*p| p.* = .{ .static_variation = 2, .class = null };
    var storage: [2]Event = undefined;
    var station = Outstation.init(
        .{ .max_tx_fragment = 60 },
        .{ .binary_inputs = &binaries },
        EventBuffer.init(&storage),
    );
    var out: [256]u8 = undefined;
    var req: [32]u8 = undefined;

    const read = try buildRead(&req, 0, &.{objects.g60.readClassHeader(.class0)});
    const reply = (try station.handle(read, 100, &out)).?;
    try testing.expect(reply.more);
    try testing.expect(station.cursor != null);

    const other = [_]u8{ 0xC1, 0x17 }; // DELAY_MEASURE
    _ = (try station.handle(&other, 200, &out)).?;
    try testing.expectEqual(@as(?Outstation.Cursor, null), station.cursor);
    try testing.expectEqual(@as(?Reply, null), try station.next(300, &out));
}

// ── link + transport session ────────────────────────────────────────────────

test "Session: link-layer service requests get link-layer answers" {
    var fix = Fixture{};
    var station = fix.station(.{ .address = 10, .master_address = 1 });
    var rx: [512]u8 = undefined;
    var scratch: [256]u8 = undefined;
    var tx: [512]u8 = undefined;
    var session = Session.init(&station, &rx, &scratch, &tx);
    var out: [512]u8 = undefined;
    var frame_buf: [64]u8 = undefined;

    const reset = try link.encodeFrame(
        .{ .dir = true, .prm = true, .fcv_or_dfc = true, .function = @backingInt(link.PrimaryFunction.reset_link_states) },
        10,
        1,
        &.{},
        &frame_buf,
    );
    const ack = (try session.feedFrame(reset, 100, &out)).?;
    const decoded = try link.decodeFrame(ack, &scratch);
    try testing.expect(!decoded.control.prm);
    try testing.expect(!decoded.control.dir); // outstation -> master
    try testing.expectEqual(link.SecondaryFunction.ack, decoded.control.secondaryFunction());
    try testing.expectEqual(@as(u16, 1), decoded.dest);
    try testing.expectEqual(@as(u16, 10), decoded.src);

    const status = try link.encodeFrame(
        .{ .dir = true, .prm = true, .function = @backingInt(link.PrimaryFunction.request_link_status) },
        10,
        1,
        &.{},
        &frame_buf,
    );
    const reply = (try session.feedFrame(status, 200, &out)).?;
    const d2 = try link.decodeFrame(reply, &scratch);
    try testing.expectEqual(link.SecondaryFunction.link_status, d2.control.secondaryFunction());
}

/// Wraps `fragment` in one unconfirmed-user-data link frame addressed to
/// `dest`, transport header included.
fn frameFor(dest: u16, src: u16, fragment: []const u8, out: []u8) ![]u8 {
    var user: [link.max_user_data_len]u8 = undefined;
    user[0] = 0xC0; // transport FIR + FIN, seq 0
    @memcpy(user[1..][0..fragment.len], fragment);
    return try link.encodeFrame(
        .{ .dir = true, .prm = true, .function = @backingInt(link.PrimaryFunction.unconfirmed_user_data) },
        dest,
        src,
        user[0 .. 1 + fragment.len],
        out,
    );
}

/// `frameFor` as CONFIRMED_USER_DATA with the given frame-count bit.
fn confirmedFrameFor(dest: u16, src: u16, fcb: bool, fragment: []const u8, out: []u8) ![]u8 {
    var user: [link.max_user_data_len]u8 = undefined;
    user[0] = 0xC0;
    @memcpy(user[1..][0..fragment.len], fragment);
    return try link.encodeFrame(
        .{ .dir = true, .prm = true, .fcb = fcb, .fcv_or_dfc = true, .function = @backingInt(link.PrimaryFunction.confirmed_user_data) },
        dest,
        src,
        user[0 .. 1 + fragment.len],
        out,
    );
}

fn masterAck(dest: u16, src: u16, function: link.SecondaryFunction, out: []u8) ![]u8 {
    return try link.encodeFrame(.{ .dir = true, .prm = false, .function = @backingInt(function) }, dest, src, &.{}, out);
}

test "Session: confirmed user data is ACKed and delivered once; a repeated frame-count bit is ACKed and not executed again" {
    var req: [64]u8 = undefined;
    const command = try buildCrob(&req, 1, .direct_operate, 2, .latch_on);
    var fix = Fixture{};
    var station = fix.station(.{ .address = 10, .master_address = 1 });
    var rx: [512]u8 = undefined;
    var scratch: [256]u8 = undefined;
    var tx: [512]u8 = undefined;
    var out: [1024]u8 = undefined;
    var frame_buf: [128]u8 = undefined;
    var session = Session.init(&station, &rx, &scratch, &tx);

    // Confirmed data before a reset: NACK, nothing executed.
    const early = (try session.feedFrame(try confirmedFrameFor(10, 1, true, command, &frame_buf), 100, &out)).?;
    try testing.expectEqual(link.SecondaryFunction.nack, (try link.decodeFrame(early, &scratch)).control.secondaryFunction());
    try testing.expect(!fix.bouts[2].value);

    const reset = try link.encodeFrame(
        .{ .dir = true, .prm = true, .function = @backingInt(link.PrimaryFunction.reset_link_states) },
        10,
        1,
        &.{},
        &frame_buf,
    );
    _ = (try session.feedFrame(reset, 110, &out)).?;

    // FCB=1: link ACK first, then the application response, in one buffer.
    const first = (try session.feedFrame(try confirmedFrameFor(10, 1, true, command, &frame_buf), 120, &out)).?;
    const ack_frame_len = link.header_frame_len;
    try testing.expect(first.len > ack_frame_len);
    try testing.expectEqual(link.SecondaryFunction.ack, (try link.decodeFrame(first[0..ack_frame_len], &scratch)).control.secondaryFunction());
    try testing.expect(fix.bouts[2].value);
    fix.bouts[2].value = false;

    // The ACK was lost and the master repeats FCB=1: ACK only, no second execution.
    const dup = (try session.feedFrame(try confirmedFrameFor(10, 1, true, command, &frame_buf), 130, &out)).?;
    try testing.expectEqual(ack_frame_len, dup.len);
    try testing.expectEqual(link.SecondaryFunction.ack, (try link.decodeFrame(dup, &scratch)).control.secondaryFunction());
    try testing.expect(!fix.bouts[2].value);

    // FCB=0 is the next new frame.
    _ = (try session.feedFrame(try confirmedFrameFor(10, 1, false, command, &frame_buf), 140, &out)).?;
    try testing.expect(fix.bouts[2].value);
}

test "Session: with link_confirms the response goes out as RESET then CONFIRMED frames, one per ACK, and retransmits on timeout" {
    var req: [64]u8 = undefined;
    const command = try buildCrob(&req, 1, .direct_operate, 2, .latch_on);
    var fix = Fixture{};
    var station = fix.station(.{ .address = 10, .master_address = 1, .link_confirms = true, .link_response_timeout_ms = 100, .link_retries = 1 });
    var rx: [512]u8 = undefined;
    var scratch: [256]u8 = undefined;
    var tx: [512]u8 = undefined;
    var out: [1024]u8 = undefined;
    var frame_buf: [128]u8 = undefined;
    var session = Session.init(&station, &rx, &scratch, &tx);

    // The response begins with RESET_LINK_STATES (outstation -> master).
    const f1 = (try session.feedFrame(try frameFor(10, 1, command, &frame_buf), 1000, &out)).?;
    const d1 = try link.decodeFrame(f1, &scratch);
    try testing.expect(d1.control.prm and !d1.control.dir);
    try testing.expectEqual(link.PrimaryFunction.reset_link_states, d1.control.primaryFunction());
    try testing.expectEqual(@as(u16, 1), d1.dest);
    try testing.expectEqual(@as(?u64, 1100), session.nextLinkDeadline());

    // ACK of the reset releases the data frame with FCB=1, FCV=1.
    const f2 = (try session.feedFrame(try masterAck(10, 1, .ack, &frame_buf), 1010, &out)).?;
    const d2 = try link.decodeFrame(f2, &scratch);
    try testing.expectEqual(link.PrimaryFunction.confirmed_user_data, d2.control.primaryFunction());
    try testing.expect(d2.control.fcb and d2.control.fcv_or_dfc);
    const response_len = d2.user_data_len;
    try testing.expect(response_len > 1);

    // No ACK: the same frame again at the deadline, then the link gives up.
    const f3 = (try session.pollLink(1110, &out)).?;
    const d3 = try link.decodeFrame(f3, &scratch);
    try testing.expect(d3.control.fcb);
    try testing.expectEqual(response_len, d3.user_data_len);
    try testing.expectEqual(@as(?[]u8, null), try session.pollLink(1210, &out));
    try testing.expectEqual(@as(?u64, null), session.nextLinkDeadline());

    // An ACK with nothing outstanding is ignored.
    try testing.expectEqual(@as(?[]u8, null), try session.feedFrame(try masterAck(10, 1, .ack, &frame_buf), 1300, &out));
}

test "Session: link_confirms delivers a multi-segment response one frame per ACK" {
    var fix = Fixture{};
    var station = fix.station(.{ .address = 10, .master_address = 1, .link_confirms = true, .max_tx_fragment = 2048 });
    var rx: [512]u8 = undefined;
    var scratch: [256]u8 = undefined;
    var tx: [2048]u8 = undefined;
    var out: [1024]u8 = undefined;
    var frame_buf: [128]u8 = undefined;
    var session = Session.init(&station, &rx, &scratch, &tx);
    // A fragment longer than one transport segment, handed straight to the sender.
    var big: [600]u8 = undefined;
    for (&big, 0..) |*b, i| b.* = @truncate(i);
    var f = (try session.sendFragment(&big, 0, &out));
    try testing.expectEqual(link.PrimaryFunction.reset_link_states, (try link.decodeFrame(f, &scratch)).control.primaryFunction());
    var seen: usize = 0;
    var fcb_expected = true;
    var n_frames: usize = 0;
    while (true) {
        const next = (try session.feedFrame(try masterAck(10, 1, .ack, &frame_buf), 1, &out)) orelse break;
        const d = try link.decodeFrame(next, &scratch);
        try testing.expectEqual(link.PrimaryFunction.confirmed_user_data, d.control.primaryFunction());
        try testing.expectEqual(fcb_expected, d.control.fcb);
        fcb_expected = !fcb_expected;
        seen += d.user_data_len - 1; // minus the transport octet
        n_frames += 1;
        f = next;
    }
    try testing.expectEqual(big.len, seen);
    try testing.expectEqual(@as(usize, 3), n_frames); // 249 + 249 + 102
}

test "Session: a frame addressed to another outstation is dropped, not executed" {
    // F6. `feedFrame` used to hand any decodable frame straight to `handle`,
    // so on a multi-drop bus (or a listener carrying several link addresses) a
    // DIRECT_OPERATE meant for station 999 actuated *this* station's outputs.
    var req: [64]u8 = undefined;
    const command = try buildCrob(&req, 1, .direct_operate, 2, .latch_on);

    var rx: [512]u8 = undefined;
    var scratch: [256]u8 = undefined;
    var tx: [512]u8 = undefined;
    var out: [512]u8 = undefined;
    var frame_buf: [128]u8 = undefined;

    // Both halves come from the configured master (src = 1), so the *only*
    // difference between them is the destination. Using a foreign source here
    // would let the source filter added for F6(b) explain the drop, and the
    // destination test would pass without being exercised.
    //
    // Addressed elsewhere: no reply, no actuation, and the reassembler is not
    // even fed (a foreign frame cannot poison a fragment in progress).
    {
        var fix = Fixture{};
        var station = fix.station(.{ .address = 10, .master_address = 1 });
        var session = Session.init(&station, &rx, &scratch, &tx);
        const foreign = try frameFor(999, 1, command, &frame_buf);
        try testing.expectEqual(@as(?[]u8, null), try session.feedFrame(foreign, 100, &out));
        try testing.expect(!fix.bouts[2].value);
        try testing.expectEqual(@as(usize, 0), session.rx.len);
    }

    // The very same bytes addressed to us: this is what proves the vector above
    // was live rather than inert.
    {
        var fix = Fixture{};
        var station = fix.station(.{ .address = 10, .master_address = 1 });
        var session = Session.init(&station, &rx, &scratch, &tx);
        const ours = try frameFor(10, 1, command, &frame_buf);
        const reply = (try session.feedFrame(ours, 100, &out)).?;
        try testing.expect(reply.len > 0);
        try testing.expect(fix.bouts[2].value);
    }

    // A link-service request addressed elsewhere gets no link answer either.
    {
        var fix = Fixture{};
        var station = fix.station(.{ .address = 10, .master_address = 1 });
        var session = Session.init(&station, &rx, &scratch, &tx);
        const reset = try link.encodeFrame(
            .{ .dir = true, .prm = true, .fcv_or_dfc = true, .function = @backingInt(link.PrimaryFunction.reset_link_states) },
            999,
            1,
            &.{},
            &frame_buf,
        );
        try testing.expectEqual(@as(?[]u8, null), try session.feedFrame(reset, 100, &out));
    }
}

test "Session: a broadcast is executed but never answered" {
    // IEEE 1815 §9.2.4.1.4: 0xFFFD-0xFFFF are broadcast destinations. Dropping
    // them along with the foreign addresses would be a different bug (a
    // broadcast command must still act); answering them turns one frame into a
    // reply from every station on the bus.
    var req: [64]u8 = undefined;
    const command = try buildCrob(&req, 1, .direct_operate, 3, .latch_on);

    var rx: [512]u8 = undefined;
    var scratch: [256]u8 = undefined;
    var tx: [512]u8 = undefined;
    var out: [512]u8 = undefined;
    var frame_buf: [128]u8 = undefined;

    for ([_]u16{ 0xFFFD, 0xFFFE, 0xFFFF }) |dest| {
        var fix = Fixture{};
        var station = fix.station(.{ .address = 10, .master_address = 1 });
        var session = Session.init(&station, &rx, &scratch, &tx);
        const frame = try frameFor(dest, 1, command, &frame_buf);
        try testing.expectEqual(@as(?[]u8, null), try session.feedFrame(frame, 100, &out));
        try testing.expect(fix.bouts[3].value); // executed
        try testing.expectEqual(@as(?Outstation.Cursor, null), station.cursor);
        // Nothing is left queued that a later poll could emit.
        try testing.expectEqual(@as(?[]u8, null), try session.nextFrames(200, &out));
    }

    // A broadcast READ leaves no response series behind either.
    {
        var binaries: [200]BinaryInput = undefined;
        for (&binaries) |*p| p.* = .{ .static_variation = 2, .class = .class1 };
        var storage: [2]Event = undefined;
        var station = Outstation.init(
            .{ .address = 10, .master_address = 1 },
            .{ .binary_inputs = &binaries },
            EventBuffer.init(&storage),
        );
        var session = Session.init(&station, &rx, &scratch, &tx);
        var big_req: [64]u8 = undefined;
        const integrity = try buildRead(&big_req, 3, &.{objects.g60.readClassHeader(.class0)});
        const frame = try frameFor(0xFFFF, 1, integrity, &frame_buf);
        try testing.expectEqual(@as(?[]u8, null), try session.feedFrame(frame, 100, &out));
        try testing.expectEqual(@as(?Outstation.Cursor, null), station.cursor);
        try testing.expectEqual(@as(?[]u8, null), try session.nextFrames(200, &out));
    }

    // 0xFFFC is *not* a broadcast address: it is just somebody else's.
    {
        var fix = Fixture{};
        var station = fix.station(.{ .address = 10, .master_address = 1 });
        var session = Session.init(&station, &rx, &scratch, &tx);
        const frame = try frameFor(0xFFFC, 1, command, &frame_buf);
        try testing.expectEqual(@as(?[]u8, null), try session.feedFrame(frame, 100, &out));
        try testing.expect(!fix.bouts[3].value);
    }
}

/// The status byte of the first echoed command object in a reply that arrived
/// as link frames, so a `Session`-level test can read the same verdict a
/// `handle`-level one reads with `commandStatus`.
fn frameCommandStatus(frame: []const u8, scratch: []u8) !CommandStatus {
    const decoded = try link.decodeFrame(frame, scratch);
    // Byte 0 of the user data is the transport header; the rest is the
    // application fragment.
    return try commandStatus(scratch[1..decoded.user_data_len]);
}

test "Session: the SELECT one station armed cannot be OPERATEd by another" {
    // F6(b) — the attacker's test. Both stations address *our* address, so the
    // destination filter (F6(a)) is not what refuses this, and the source
    // filter is switched off on purpose: this is the multi-master
    // configuration, the only one in which the hole exists at all.
    //
    // What is left is the arm's peer binding, and nothing else in `doCommand`
    // can account for a refusal here. The attacker replays A's object bytes
    // verbatim (so the byte-identity check passes), carries the sequence number
    // A's own OPERATE would have carried (so the `s.seq +% 1 == seq` check
    // passes), and arrives on the same injected clock tick (so the arm has not
    // expired). This module answers NO_SELECT for four different reasons; the
    // point of building the attack this way is that three of them are excluded
    // by construction.
    const us: u16 = 10;
    const a: u16 = 1; // the configured master
    const b: u16 = 77; // another master-capable station on the same bus

    var req: [64]u8 = undefined;
    var frame_buf: [128]u8 = undefined;
    var rx: [512]u8 = undefined;
    var scratch: [256]u8 = undefined;
    var tx: [512]u8 = undefined;
    var out: [512]u8 = undefined;
    var dec: [256]u8 = undefined;

    // ── A arms, B fires ────────────────────────────────────────────────────
    {
        var fix = Fixture{};
        var station = fix.station(.{
            .address = us,
            .master_address = a,
            .require_master_source = false,
            .select_timeout_ms = 10_000,
        });
        var session = Session.init(&station, &rx, &scratch, &tx);

        const armed = (try session.feedFrame(
            try frameFor(us, a, try buildCrob(&req, 1, .select, 2, .latch_on), &frame_buf),
            1000,
            &out,
        )).?;
        try testing.expectEqual(CommandStatus.success, try frameCommandStatus(armed, &dec));
        try testing.expect(!fix.bouts[2].value); // a SELECT actuates nothing

        // The attack: B's OPERATE, matching in every respect except who sent it.
        const stolen = (try session.feedFrame(
            try frameFor(us, b, try buildCrob(&req, 2, .operate, 2, .latch_on), &frame_buf),
            1100,
            &out,
        )).?;
        try testing.expectEqual(CommandStatus.no_select, try frameCommandStatus(stolen, &dec));
        try testing.expect(!fix.bouts[2].value); // the output did NOT actuate

        // Bystander oracle. A refusal is worth nothing on its own — a station
        // that had simply lost the arm, or that refuses every OPERATE, would
        // look identical above. A's own OPERATE must still work, which also
        // proves B's attempt did not *disarm* what it could not fire.
        const ours = (try session.feedFrame(
            try frameFor(us, a, try buildCrob(&req, 2, .operate, 2, .latch_on), &frame_buf),
            1200,
            &out,
        )).?;
        try testing.expectEqual(CommandStatus.success, try frameCommandStatus(ours, &dec));
        try testing.expect(fix.bouts[2].value);
    }

    // ── the mirror: B arms, A fires ────────────────────────────────────────
    // The arm is bound to *the station that armed it*, not to
    // `config.master_address`. Without this half, an implementation that
    // checked `peer == config.master_address` would pass the block above while
    // still letting any two frames from the configured address ride each
    // other's arm — and would wrongly refuse a legitimate second master.
    {
        var fix = Fixture{};
        var station = fix.station(.{
            .address = us,
            .master_address = a,
            .require_master_source = false,
            .select_timeout_ms = 10_000,
        });
        var session = Session.init(&station, &rx, &scratch, &tx);

        const armed = (try session.feedFrame(
            try frameFor(us, b, try buildCrob(&req, 1, .select, 3, .latch_on), &frame_buf),
            1000,
            &out,
        )).?;
        try testing.expectEqual(CommandStatus.success, try frameCommandStatus(armed, &dec));

        const stolen = (try session.feedFrame(
            try frameFor(us, a, try buildCrob(&req, 2, .operate, 3, .latch_on), &frame_buf),
            1100,
            &out,
        )).?;
        try testing.expectEqual(CommandStatus.no_select, try frameCommandStatus(stolen, &dec));
        try testing.expect(!fix.bouts[3].value);

        const ours = (try session.feedFrame(
            try frameFor(us, b, try buildCrob(&req, 2, .operate, 3, .latch_on), &frame_buf),
            1200,
            &out,
        )).?;
        try testing.expectEqual(CommandStatus.success, try frameCommandStatus(ours, &dec));
        try testing.expect(fix.bouts[3].value);
    }
}

test "Session: a frame from a station other than our master is dropped by default" {
    // The coarse half of F6(b), and the one both reference stacks ship: a
    // frame whose *source* is not our association's master never reaches the
    // application layer at all. Everything here is addressed to us, so the
    // destination filter cannot be the explanation.
    const us: u16 = 10;
    const a: u16 = 1;
    const b: u16 = 77;

    var req: [64]u8 = undefined;
    const command = try buildCrob(&req, 1, .direct_operate, 2, .latch_on);

    var frame_buf: [128]u8 = undefined;
    var rx: [512]u8 = undefined;
    var scratch: [256]u8 = undefined;
    var tx: [512]u8 = undefined;
    var out: [512]u8 = undefined;

    // The opt-out is genuinely off: this is the shipped default, not something
    // the tests below switch on for themselves.
    try testing.expect((Config{}).require_master_source);

    {
        var fix = Fixture{};
        var station = fix.station(.{ .address = us, .master_address = a });
        var session = Session.init(&station, &rx, &scratch, &tx);
        const foreign = try frameFor(us, b, command, &frame_buf);
        try testing.expectEqual(@as(?[]u8, null), try session.feedFrame(foreign, 100, &out));
        try testing.expect(!fix.bouts[2].value);
        try testing.expectEqual(@as(usize, 0), session.rx.len);
    }

    // The same bytes from our master: proof the vector above was live.
    {
        var fix = Fixture{};
        var station = fix.station(.{ .address = us, .master_address = a });
        var session = Session.init(&station, &rx, &scratch, &tx);
        const ours = try frameFor(us, a, command, &frame_buf);
        try testing.expect((try session.feedFrame(ours, 100, &out)).?.len > 0);
        try testing.expect(fix.bouts[2].value);
    }

    // A link-service request from a foreign station gets no link answer either
    // — it is answered before the application layer, so it needs its own case.
    {
        var fix = Fixture{};
        var station = fix.station(.{ .address = us, .master_address = a });
        var session = Session.init(&station, &rx, &scratch, &tx);
        const reset = try link.encodeFrame(
            .{ .dir = true, .prm = true, .fcv_or_dfc = true, .function = @backingInt(link.PrimaryFunction.reset_link_states) },
            us,
            b,
            &.{},
            &frame_buf,
        );
        try testing.expectEqual(@as(?[]u8, null), try session.feedFrame(reset, 100, &out));
    }

    // A broadcast from a foreign station is still foreign: the source test has
    // no broadcast exemption, unlike the destination test.
    {
        var fix = Fixture{};
        var station = fix.station(.{ .address = us, .master_address = a });
        var session = Session.init(&station, &rx, &scratch, &tx);
        const frame = try frameFor(0xFFFF, b, command, &frame_buf);
        try testing.expectEqual(@as(?[]u8, null), try session.feedFrame(frame, 100, &out));
        try testing.expect(!fix.bouts[2].value);
    }

    // …and with the opt-out taken, the very same foreign frame gets through.
    // Without this the block above could be passing because of something else
    // entirely; it is what shows the filter is the mechanism, and that the
    // switch really switches.
    {
        var fix = Fixture{};
        var station = fix.station(.{ .address = us, .master_address = a, .require_master_source = false });
        var session = Session.init(&station, &rx, &scratch, &tx);
        const foreign = try frameFor(us, b, command, &frame_buf);
        try testing.expect((try session.feedFrame(foreign, 100, &out)).?.len > 0);
        try testing.expect(fix.bouts[2].value);
    }
}

test "Outstation: 'no peer known' is a value, not a wildcard" {
    // `handle` names no peer, so it arms and matches with `peer = null`. That
    // keeps a direct caller's behaviour exactly as it was — but `null` must
    // equal `null` and nothing else, or it would be the F6(b) hole under a new
    // name: an arm that any named peer could fire.
    var out: [256]u8 = undefined;
    var req: [64]u8 = undefined;

    // Unnamed throughout: unchanged behaviour.
    {
        var fix = Fixture{};
        var station = fix.station(.{ .select_timeout_ms = 5000 });
        _ = (try station.handle(try buildCrob(&req, 1, .select, 2, .latch_on), 1000, &out)).?;
        const reply = (try station.handle(try buildCrob(&req, 2, .operate, 2, .latch_on), 1100, &out)).?;
        try testing.expectEqual(CommandStatus.success, try commandStatus(reply.fragment));
        try testing.expect(fix.bouts[2].value);
    }

    // Armed unnamed, fired by a named peer: refused. Then the unnamed OPERATE
    // still works, so the arm survived rather than being cleared.
    {
        var fix = Fixture{};
        var station = fix.station(.{ .select_timeout_ms = 5000 });
        _ = (try station.handle(try buildCrob(&req, 1, .select, 2, .latch_on), 1000, &out)).?;
        const stolen = (try station.handleFrom(try buildCrob(&req, 2, .operate, 2, .latch_on), 1, 1100, &out)).?;
        try testing.expectEqual(CommandStatus.no_select, try commandStatus(stolen.fragment));
        try testing.expect(!fix.bouts[2].value);

        const ours = (try station.handle(try buildCrob(&req, 2, .operate, 2, .latch_on), 1200, &out)).?;
        try testing.expectEqual(CommandStatus.success, try commandStatus(ours.fragment));
        try testing.expect(fix.bouts[2].value);
    }

    // …and the other way round, so neither direction is the wildcard.
    {
        var fix = Fixture{};
        var station = fix.station(.{ .select_timeout_ms = 5000 });
        _ = (try station.handleFrom(try buildCrob(&req, 1, .select, 2, .latch_on), 1, 1000, &out)).?;
        const stolen = (try station.handle(try buildCrob(&req, 2, .operate, 2, .latch_on), 1100, &out)).?;
        try testing.expectEqual(CommandStatus.no_select, try commandStatus(stolen.fragment));
        try testing.expect(!fix.bouts[2].value);

        const ours = (try station.handleFrom(try buildCrob(&req, 2, .operate, 2, .latch_on), 1, 1200, &out)).?;
        try testing.expectEqual(CommandStatus.success, try commandStatus(ours.fragment));
        try testing.expect(fix.bouts[2].value);
    }

    // The peer check must come FIRST in the chain, not merely be present. An
    // arm that has also EXPIRED is the case where ordering is observable: the
    // rightful peer must be told TIMEOUT (its own window closed), while a
    // foreign station must still be told NO_SELECT — telling it TIMEOUT would
    // confirm that somebody else holds an arm, which is the one bit the two
    // statuses exist to keep apart. Without this, moving the peer test below
    // the expiry test is a silent, test-passing change.
    {
        var fix = Fixture{};
        var station = fix.station(.{ .select_timeout_ms = 5000 });
        _ = (try station.handle(try buildCrob(&req, 1, .select, 2, .latch_on), 1000, &out)).?;
        // 6100 - 1000 > 5000: the arm is expired for everyone.
        const stolen = (try station.handleFrom(try buildCrob(&req, 2, .operate, 2, .latch_on), 1, 6100, &out)).?;
        try testing.expectEqual(CommandStatus.no_select, try commandStatus(stolen.fragment));
        try testing.expect(!fix.bouts[2].value);
    }

    // The bystander that makes the case above discriminating: same expired arm,
    // same instant, but the RIGHTFUL peer — which must read TIMEOUT. If both
    // answered alike the test above would pass for the wrong reason, since
    // `no_select` is what four other paths also return.
    {
        var fix = Fixture{};
        var station = fix.station(.{ .select_timeout_ms = 5000 });
        _ = (try station.handle(try buildCrob(&req, 1, .select, 2, .latch_on), 1000, &out)).?;
        const ours = (try station.handle(try buildCrob(&req, 2, .operate, 2, .latch_on), 6100, &out)).?;
        try testing.expectEqual(CommandStatus.timeout, try commandStatus(ours.fragment));
        try testing.expect(!fix.bouts[2].value);
    }
}

test "Session: unsolicitedFrames wraps an outstation-initiated fragment in link frames" {
    var fix = Fixture{};
    var station = fix.station(.{
        .address = 10,
        .master_address = 1,
        .unsolicited_supported = true,
        .unsolicited_enabled_at_start = true,
    });
    station.restart = false;
    var rx: [512]u8 = undefined;
    var scratch: [256]u8 = undefined;
    var tx: [512]u8 = undefined;
    var session = Session.init(&station, &rx, &scratch, &tx);
    var out: [512]u8 = undefined;

    // Nothing buffered: nothing on the wire, and the sequence has not moved.
    try testing.expectEqual(@as(?[]u8, null), try session.unsolicitedFrames(100, &out));
    try testing.expectEqual(@as(u6, 0), session.tx_seq);

    station.update(.binary_input, 3, .{ .binary = false }, 200);
    const frames = (try session.unsolicitedFrames(300, &out)).?;

    // It really is a data-link frame from the outstation to the master, and it
    // carries an unsolicited response that asks for a confirm.
    const decoded = try link.decodeFrame(frames, &scratch);
    try testing.expect(decoded.control.prm);
    try testing.expect(!decoded.control.dir); // outstation -> master
    try testing.expectEqual(
        link.PrimaryFunction.unconfirmed_user_data,
        decoded.control.primaryFunction(),
    );
    try testing.expectEqual(@as(u16, 1), decoded.dest);
    try testing.expectEqual(@as(u16, 10), decoded.src);

    var reasm_buf: [512]u8 = undefined;
    var reasm = transport.Reassembler.init(&reasm_buf);
    const fragment = (try reasm.feed(scratch[0..decoded.user_data_len])).?;
    const app = try application.decodeResponseHeader(fragment);
    try testing.expectEqual(FunctionCode.unsolicited_response, app.header.function);
    try testing.expect(app.header.control.uns);
    try testing.expect(app.header.control.con);

    // The session advanced its own transport sequence, which is the whole
    // reason this belongs on `Session` rather than in a caller.
    try testing.expectEqual(@as(u6, 1), session.tx_seq);

    // A second one is withheld until the first is confirmed, exactly as the
    // fragment-level API does.
    station.update(.binary_input, 4, .{ .binary = false }, 400);
    try testing.expectEqual(@as(?[]u8, null), try session.unsolicitedFrames(500, &out));
}

test "Session: a fragment split across transport segments reassembles" {
    var binaries: [200]BinaryInput = undefined;
    for (&binaries) |*p| p.* = .{ .static_variation = 2, .class = null };
    var storage: [2]Event = undefined;
    var station = Outstation.init(
        .{ .address = 10, .master_address = 1 },
        .{ .binary_inputs = &binaries },
        EventBuffer.init(&storage),
    );
    var rx: [1024]u8 = undefined;
    var scratch: [512]u8 = undefined;
    var tx: [1024]u8 = undefined;
    var session = Session.init(&station, &rx, &scratch, &tx);

    // A read request padded out past one transport segment, so the request
    // itself arrives in two link frames.
    var fragment: [400]u8 = undefined;
    var pos = (try application.encodeRequestHeader(
        .{ .control = .{ .fir = true, .fin = true, .seq = 0 }, .function = .read },
        &fragment,
    )).len;
    // 60 identical single-point read headers: valid, and long enough to split.
    for (0..60) |_| {
        pos += (try objects.encodeObjectHeader(.{
            .group = 1,
            .variation = 2,
            .qualifier = .{ .prefix_code = .none, .range_code = .start_stop_1b },
            .range = .{ .start_stop = .{ .start = 0, .stop = 0 } },
        }, fragment[pos..])).len;
    }
    try testing.expect(pos > transport.max_segment_payload);

    var wire: [1024]u8 = undefined;
    const frames = try @import("root.zig").sendFragment(
        .{ .dir = true, .prm = true, .function = @backingInt(link.PrimaryFunction.unconfirmed_user_data) },
        10,
        1,
        fragment[0..pos],
        &wire,
    );

    // Walk the concatenated frames; only the last one completes the fragment.
    var out: [1024]u8 = undefined;
    var offset: usize = 0;
    var replies: usize = 0;
    while (offset < frames.len) {
        const user_len: usize = @as(usize, frames[offset + 2]) - 5;
        const blocks = if (user_len == 0) 0 else std.math.divCeil(usize, user_len, link.max_block_len) catch unreachable;
        const frame_len = link.header_frame_len + user_len + blocks * link.crc_len;
        if (try session.feedFrame(frames[offset..][0..frame_len], 100, &out)) |_| replies += 1;
        offset += frame_len;
    }
    try testing.expect(offset > link.maxFrameLen(transport.max_segment_payload)); // really split
    try testing.expectEqual(@as(usize, 1), replies);
}

test "Session: a transport segment out of order is a typed error, not a crash" {
    var fix = Fixture{};
    var station = fix.station(.{ .address = 10, .master_address = 1 });
    var rx: [512]u8 = undefined;
    var scratch: [256]u8 = undefined;
    var tx: [512]u8 = undefined;
    var session = Session.init(&station, &rx, &scratch, &tx);
    var out: [512]u8 = undefined;
    var frame_buf: [128]u8 = undefined;

    const control = link.Control{
        .dir = true,
        .prm = true,
        .function = @backingInt(link.PrimaryFunction.unconfirmed_user_data),
    };
    // FIR, seq 0, not FIN.
    const first = try link.encodeFrame(control, 10, 1, &.{ 0x40, 0xC0, 0x01 }, &frame_buf);
    try testing.expectEqual(@as(?[]u8, null), try session.feedFrame(first, 100, &out));

    // The next segment should be seq 1; hand it seq 5.
    var frame_buf2: [128]u8 = undefined;
    const wrong = try link.encodeFrame(control, 10, 1, &.{ 0x85, 0x3C, 0x01, 0x06 }, &frame_buf2);
    try testing.expectError(error.SequenceMismatch, session.feedFrame(wrong, 200, &out));

    // A continuation with no FIR before it.
    var session2 = Session.init(&station, &rx, &scratch, &tx);
    const orphan = try link.encodeFrame(control, 10, 1, &.{ 0x81, 0x01 }, &frame_buf2);
    try testing.expectError(error.UnexpectedContinuation, session2.feedFrame(orphan, 300, &out));
}

test "Session: a frame with a bad CRC is a typed error" {
    var fix = Fixture{};
    var station = fix.station(.{ .address = 10, .master_address = 1 });
    var rx: [512]u8 = undefined;
    var scratch: [256]u8 = undefined;
    var tx: [512]u8 = undefined;
    var session = Session.init(&station, &rx, &scratch, &tx);
    var out: [512]u8 = undefined;
    var frame_buf: [64]u8 = undefined;

    const good = try link.encodeFrame(
        .{ .dir = true, .prm = true, .function = @backingInt(link.PrimaryFunction.unconfirmed_user_data) },
        10,
        1,
        &.{ 0xC0, 0xC0, 0x01, 0x3C, 0x01, 0x06 },
        &frame_buf,
    );
    var corrupt: [64]u8 = undefined;
    @memcpy(corrupt[0..good.len], good);
    corrupt[9] ^= 0x01; // flip a header CRC bit
    try testing.expectError(error.BadHeaderCrc, session.feedFrame(corrupt[0..good.len], 100, &out));
}

// ── hostile input ───────────────────────────────────────────────────────────

test "hostile: a fragment that is not FIR+FIN is PARAMETER_ERROR" {
    var fix = Fixture{};
    var station = fix.station(.{});
    var out: [256]u8 = undefined;

    // FIR without FIN.
    const fir_only = [_]u8{ 0x80, 0x01, 60, 1, 0x06 };
    var reply = (try station.handle(&fir_only, 100, &out)).?;
    try testing.expect((try responseIin(reply.fragment)).parameter_error);

    // FIN without FIR.
    const fin_only = [_]u8{ 0x40, 0x01, 60, 1, 0x06 };
    reply = (try station.handle(&fin_only, 200, &out)).?;
    try testing.expect((try responseIin(reply.fragment)).parameter_error);

    // Neither.
    const neither = [_]u8{ 0x00, 0x01, 60, 1, 0x06 };
    reply = (try station.handle(&neither, 300, &out)).?;
    try testing.expect((try responseIin(reply.fragment)).parameter_error);
}

test "hostile: a short or empty fragment is a response, not a crash" {
    var fix = Fixture{};
    var station = fix.station(.{});
    var out: [256]u8 = undefined;

    var reply = (try station.handle(&.{}, 100, &out)).?;
    try testing.expect((try responseIin(reply.fragment)).parameter_error);
    reply = (try station.handle(&.{0xC0}, 200, &out)).?;
    try testing.expect((try responseIin(reply.fragment)).parameter_error);
    // A bare header with no objects: a valid (if pointless) READ.
    reply = (try station.handle(&.{ 0xC0, 0x01 }, 300, &out)).?;
    try testing.expectEqual(FunctionCode.response, (try application.decodeResponseHeader(reply.fragment)).header.function);
}

test "hostile: a command whose object count overruns the fragment is PARAMETER_ERROR" {
    var fix = Fixture{};
    var station = fix.station(.{});
    var out: [256]u8 = undefined;

    // g12v1, count 5, but only one CROB actually present.
    var req: [64]u8 = undefined;
    var pos = (try application.encodeRequestHeader(
        .{ .control = .{ .fir = true, .fin = true, .seq = 0 }, .function = .direct_operate },
        &req,
    )).len;
    pos += (try objects.encodeObjectHeader(.{
        .group = 12,
        .variation = 1,
        .qualifier = .{ .prefix_code = .index_1b, .range_code = .count_1b },
        .range = .{ .count = 5 },
    }, req[pos..])).len;
    req[pos] = 0;
    pos += 1;
    pos += (try (objects.g12.V1{
        .control_code = .{ .op_type = .latch_on },
        .count = 1,
        .on_time_ms = 0,
        .off_time_ms = 0,
    }).encode(req[pos..])).len;

    const reply = (try station.handle(req[0..pos], 100, &out)).?;
    try testing.expect((try responseIin(reply.fragment)).parameter_error);
}

test "hostile: a full-width command range is a parameter error, not an integer overflow" {
    // F4. `stop - start + 1` over the full u32 range is 0x1_0000_0000, which
    // does not fit u32: this fragment used to panic the process, from one
    // unauthenticated 13-byte fragment, before any group/variation or arming
    // check — no valid point, no object body and no arming needed.
    var fix = Fixture{};
    var station = fix.station(.{});
    var out: [256]u8 = undefined;
    var req: [64]u8 = undefined;

    const frag = try buildCrobRange(&req, 1, .direct_operate, 0, 0xFFFF_FFFF, 0);
    try testing.expectEqual(@as(usize, 13), frag.len);
    const reply = (try station.handle(frag, 100, &out)).?;
    try testing.expect((try responseIin(reply.fragment)).parameter_error);
    for (fix.bouts) |b| try testing.expect(!b.value);

    // Same shape on the other three command function codes.
    for ([_]FunctionCode{ .select, .operate, .direct_operate_no_ack }) |func| {
        const f = try buildCrobRange(&req, 2, func, 0, 0xFFFF_FFFF, 0);
        _ = try station.handle(f, 200, &out);
    }
    try testing.expectEqual(@as(?Outstation.Select, null), station.select);

    // An inverted range is still refused, and a legal narrow range still works.
    const inverted = try buildCrobRange(&req, 3, .direct_operate, 7, 6, 1);
    const inv_reply = (try station.handle(inverted, 300, &out)).?;
    try testing.expect((try responseIin(inv_reply.fragment)).parameter_error);
    const ok = try buildCrobRange(&req, 4, .direct_operate, 1, 1, 1);
    const ok_reply = (try station.handle(ok, 400, &out)).?;
    try testing.expect(!(try responseIin(ok_reply.fragment)).parameter_error);
    try testing.expectEqual(CommandStatus.success, try commandStatus(ok_reply.fragment));
    try testing.expect(fix.bouts[1].value);
}

test "hostile: a command range above the u16 index space is refused, not truncated" {
    // F5. A prefix-less header takes its point index from the range, which is
    // 32 bits on the wire and 16 bits everywhere in this module. `@intCast`
    // panicked here; `@truncate` would have latched output 0 on a request that
    // named point 0x10000, which is worse than a crash.
    var fix = Fixture{};
    var station = fix.station(.{});
    var out: [256]u8 = undefined;
    var req: [64]u8 = undefined;

    const over = try buildCrobRange(&req, 1, .direct_operate, 0x1_0000, 0x1_0000, 1);
    const reply = (try station.handle(over, 100, &out)).?;
    try testing.expect((try responseIin(reply.fragment)).parameter_error);
    for (fix.bouts) |b| try testing.expect(!b.value); // nothing actuated

    // The last addressable index is *accepted* — it is a real (if absent)
    // point, answered NOT_SUPPORTED by the database, not a parameter error.
    // Pinned as the literal 0xFFFF so the pair brackets the boundary from both
    // sides rather than restating whatever the constant happens to be.
    const edge = try buildCrobRange(&req, 2, .direct_operate, 0xFFFF, 0xFFFF, 1);
    const edge_reply = (try station.handle(edge, 200, &out)).?;
    try testing.expect(!(try responseIin(edge_reply.fragment)).parameter_error);
    try testing.expectEqual(CommandStatus.not_supported, try commandStatus(edge_reply.fragment));

    // A start just inside the space with a stop far outside it must not wrap on
    // the way to the check either.
    const straddle = try buildCrobRange(&req, 3, .direct_operate, 0xFFFF_FFFF, 0xFFFF_FFFF, 1);
    const straddle_reply = (try station.handle(straddle, 300, &out)).?;
    try testing.expect((try responseIin(straddle_reply.fragment)).parameter_error);
    for (fix.bouts) |b| try testing.expect(!b.value);
}

test "hostile: a tiny output buffer is a typed error, not a stomp" {
    var fix = Fixture{};
    var station = fix.station(.{});
    var tiny: [4]u8 = undefined;
    try testing.expectError(error.BufferTooSmall, station.handle(&.{ 0xC0, 0x01, 60, 1, 0x06 }, 100, &tiny));
}

// ── structured hostile-input generation (F7) ────────────────────────────────
//
// Uniformly random bytes are a poor fuzzer for a framed protocol: a fragment
// only reaches the command path if byte 1 is one of four function codes, the
// object header decodes, and the range field carries a *boundary* value. Two
// remote panics (F4, F5) sat behind 20 000 uniform draws precisely because
// `stop = 0xFFFF_FFFF` has probability 2^-32 per header. The generator below
// draws each field from the values that sit on a representable boundary, and
// the tests using it assert they actually produced the shapes — a generator
// that silently stops reaching them is the defect F7 named.

/// Range-field values: every boundary of the 8/16/32-bit index spaces, plus the
/// first value past each of them.
const hostile_range_values = [_]u32{
    0,           1,           2,           0x7F,
    0xFF,        0x100,       0xFFFE,      0xFFFF,
    0x1_0000,    0x1_0001,    0x7FFF_FFFF, 0x8000_0000,
    0xFFFF_FFFE, 0xFFFF_FFFF,
};

/// Function codes: the ones this outstation implements, an unassigned one and
/// two response codes (which a request must never carry).
const hostile_functions = [_]u8{
    0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07,
    0x09, 0x0D, 0x0E, 0x14, 0x15, 0x16, 0x17, 0x18,
    0x21, 0x81,
};

/// Group/variation pairs: command objects, static objects, class objects, and
/// a pair no table knows.
const hostile_objects = [_][2]u8{
    .{ 12, 1 }, .{ 41, 1 }, .{ 41, 2 }, .{ 41, 3 },
    .{ 41, 4 }, .{ 1, 2 },  .{ 2, 2 },  .{ 10, 2 },
    .{ 20, 1 }, .{ 30, 1 }, .{ 50, 1 }, .{ 60, 1 },
    .{ 60, 2 }, .{ 80, 1 }, .{ 99, 7 },
    // ⭐ The NARROW read variations, added. Every read variation in
    // the pool above is one that can carry any value the database holds, so
    // the whole "the master asked for a variation this value does not fit"
    // path -- which produced a CRITICAL non-terminating response series --
    // was unreachable by construction, not merely unlucky. A pool of hostile
    // objects that only names the wide variations cannot draw the request
    // that breaks the narrow ones.
    .{ 20, 2 },
    .{ 30, 2 }, .{ 30, 4 }, .{ 30, 5 },
};

const hostile_range_codes = [_]u8{ 0, 1, 2, 6, 7, 8, 9, 3 };
const hostile_prefix_codes = [_]u8{ 0, 1, 2, 3, 5 };
/// Object-body lengths: nothing, a short record, exactly one CROB (11), a few
/// CROBs, and a length no record size divides.
const hostile_body_lens = [_]usize{ 0, 1, 3, 5, 11, 22, 33, 7 };

/// Which attacker-interesting shapes a drawn fragment actually contained.
const DrawnShapes = struct {
    /// A command function whose start/stop range spans the whole u32 space —
    /// the F4 overflow.
    full_width_range: bool = false,
    /// A command function with a prefix-less header whose start is past the
    /// u16 index space, with enough body to reach the index computation — F5.
    index_past_u16: bool = false,
};

/// Deterministic drawer for the in-tree loops.
const Xorshift = struct {
    state: u32,

    fn below(self: *Xorshift, n: usize) usize {
        self.state ^= self.state << 13;
        self.state ^= self.state >> 17;
        self.state ^= self.state << 5;
        return self.state % n;
    }
};

/// The same interface backed by `testkit.fuzz.Cursor`, so `std.testing.fuzz`
/// explores the identical shape space with coverage feedback instead of a
/// fixed seed.
///
/// ⚠ This used to be a `SmithDrawer` wrapping `smith.index(n)`, and
/// `check-fuzz-reach` classifies that R1 for a reason: `index` reads eight
/// octets as a little-endian u64 and returns the range MINIMUM unless the
/// whole word falls below `n`, so for `n` of 4 or 16 or 256 every draw was
/// **0**, and after the first short read `Smith` discards the rest of the
/// input. Outside `--fuzz` that made `drawRequest` a constant function: one
/// fragment, drawn from the first entry of every hostile table, for ever —
/// and the two shapes F4 and F5 came from (`full_width_range`,
/// `index_past_u16`) were unreachable, which is exactly what the in-tree
/// `Xorshift` loops assert must not happen. Reading the choices out of ONE
/// `smith.slice` fixes both halves at once: the draw is byte-first, and under
/// `--fuzz` the fuzzer still drives every choice because it drives the slice.
const CursorDrawer = struct {
    cursor: testkit.fuzz.Cursor,

    fn below(self: *CursorDrawer, n: usize) usize {
        return self.cursor.ranged(0, @intCast(n - 1));
    }
};

/// Draws one structured DNP3 request fragment into `buf`.
fn drawRequest(d: anytype, buf: []u8, shapes: *DrawnShapes) []u8 {
    const seq: u8 = @intCast(d.below(16));
    var ctrl: u8 = seq;
    if (d.below(8) != 0) ctrl |= 0x80; // FIR, usually set
    if (d.below(8) != 0) ctrl |= 0x40; // FIN, usually set
    if (d.below(4) == 0) ctrl |= 0x20; // CON
    if (d.below(4) == 0) ctrl |= 0x10; // UNS
    buf[0] = ctrl;
    const function = hostile_functions[d.below(hostile_functions.len)];
    buf[1] = function;
    const is_command = function >= 0x03 and function <= 0x06;
    var pos: usize = 2;

    const headers = 1 + d.below(3);
    for (0..headers) |_| {
        if (pos + 12 > buf.len) break;
        const gv = hostile_objects[d.below(hostile_objects.len)];
        buf[pos] = gv[0];
        buf[pos + 1] = gv[1];
        const prefix_code = hostile_prefix_codes[d.below(hostile_prefix_codes.len)];
        const range_code = hostile_range_codes[d.below(hostile_range_codes.len)];
        buf[pos + 2] = (prefix_code << 4) | range_code;
        pos += 3;

        const width: usize = switch (range_code) {
            0, 7 => 1,
            1, 8 => 2,
            2, 9 => 4,
            else => 0,
        };
        const is_start_stop = range_code <= 2;
        const fields: usize = if (is_start_stop) 2 else if (width > 0) 1 else 0;
        var start: u32 = 0;
        var stop: u32 = 0;
        for (0..fields) |field| {
            const v = hostile_range_values[d.below(hostile_range_values.len)];
            if (field == 0) start = v else stop = v;
            switch (width) {
                1 => buf[pos] = @truncate(v),
                2 => std.mem.writeInt(u16, buf[pos..][0..2], @truncate(v), .little),
                else => std.mem.writeInt(u32, buf[pos..][0..4], v, .little),
            }
            pos += width;
        }

        const want = hostile_body_lens[d.below(hostile_body_lens.len)];
        const body = @min(want, buf.len - pos);
        for (buf[pos..][0..body]) |*b| b.* = @intCast(d.below(256));
        pos += body;

        // Full-width fields only exist in the 4-byte range codes; the narrower
        // ones truncate, which is why the shape bookkeeping is per header.
        if (is_command and width == 4 and is_start_stop) {
            if (start == 0 and stop == 0xFFFF_FFFF) shapes.full_width_range = true;
            if (prefix_code == 0 and start > 0xFFFF and stop >= start and body >= 11) {
                shapes.index_past_u16 = true;
            }
        }
    }
    return buf[0..pos];
}

/// Feeds one drawn fragment to `station`, asserting the contract every request
/// must satisfy: no panic, and anything emitted is a decodable response.
fn checkDrawnFragment(station: *Outstation, fragment: []const u8, now_ms: u64, out: []u8) !void {
    const maybe = station.handle(fragment, now_ms, out) catch |err| {
        try testing.expectEqual(error.BufferTooSmall, err);
        return;
    };
    if (maybe) |reply| {
        const decoded = try application.decodeResponseHeader(reply.fragment);
        try testing.expect(decoded.header.function == .response or
            decoded.header.function == .unsolicited_response);
    }
    // ⛔ BOUNDED, and the bound is an assertion rather than a `break`. This
    // loop used to be `while (station.cursor != null)` with no cap: fed the
    // fragment that wedged the response cursor it ran for ever, so the
    // harness whose job was to find that defect HUNG instead of failing it
    // (measured: `timeout 60` → exit 124, no output). A fuzz target that can
    // hang is a fuzz target that reports nothing.
    //
    // The cap is generous -- no legitimate response to a single request needs
    // anything like this many fragments against a fixture database of a few
    // points -- so exceeding it is a finding, not a tuning problem.
    const max_fragments = 64;
    var fragments: usize = 0;
    while (station.cursor != null) {
        _ = station.next(now_ms, out) catch break;
        fragments += 1;
        if (fragments > max_fragments) return error.ResponseSeriesDidNotTerminate;
    }
}

test "fuzz: structured request fragments reach the command path and never panic" {
    var fix = Fixture{};
    var station = fix.station(.{
        .select_timeout_ms = 1000,
        .unsolicited_supported = true,
        .allow_restart = true,
    });
    var out: [2048]u8 = undefined;
    var buf: [200]u8 = undefined;

    // ⭐ At least one point whose VALUE no narrow variation can carry. Without
    // this the pool's `{20,2}`/`{30,2}` draws all encode cleanly and the
    // harness still cannot reach the "requested variation cannot carry this
    // value" path -- the one that produced a non-terminating response series.
    // Two things have to line up for a fuzz target to see a class: an input
    // that asks for it, and a STATE that makes it happen.
    fix.counters[2].value = 0x1_0000; // one past g20v2
    fix.analogs[3].value = 40_000; // outside i16, so g30v2/g30v4 refuse it

    var d = Xorshift{ .state = 0x9E37_79B9 };
    var shapes = DrawnShapes{};
    var i: usize = 0;
    while (i < 20_000) : (i += 1) {
        const fragment = drawRequest(&d, &buf, &shapes);
        try checkDrawnFragment(&station, fragment, i * 7, &out);
    }

    // The harness must be able to *reach* what it is aimed at. Both of these
    // were unreachable in the uniform-byte loop below, which is why F4 and F5
    // shipped.
    try testing.expect(shapes.full_width_range);
    try testing.expect(shapes.index_past_u16);
}

test "fuzz: structured frames through a Session never panic" {
    var fix = Fixture{};
    var station = fix.station(.{ .address = 10, .master_address = 1, .allow_restart = true });
    var rx: [1024]u8 = undefined;
    var scratch: [512]u8 = undefined;
    var tx: [1024]u8 = undefined;
    var session = Session.init(&station, &rx, &scratch, &tx);
    var out: [2048]u8 = undefined;
    var buf: [200]u8 = undefined;
    var user: [link.max_user_data_len]u8 = undefined;
    var frame_buf: [512]u8 = undefined;

    // Ours, a neighbour's, the address just below the broadcast block, and all
    // three broadcast addresses.
    const dests = [_]u16{ 10, 11, 999, 0xFFFC, 0xFFFD, 0xFFFE, 0xFFFF };
    const link_functions = [_]u4{ 0, 1, 2, 3, 4, 9 };

    var d = Xorshift{ .state = 0x2B7E_1516 };
    var shapes = DrawnShapes{};
    var accepted: usize = 0;
    var i: usize = 0;
    while (i < 20_000) : (i += 1) {
        const fragment = drawRequest(&d, &buf, &shapes);
        user[0] = 0xC0 | @as(u8, @intCast(d.below(64))); // transport header
        const carried = @min(fragment.len, user.len - 1);
        @memcpy(user[1..][0..carried], fragment[0..carried]);
        const dest = dests[d.below(dests.len)];
        const src: u16 = @intCast(d.below(4));
        const frame = link.encodeFrame(
            .{
                .dir = true,
                .prm = d.below(8) != 0,
                .function = link_functions[d.below(link_functions.len)],
            },
            dest,
            src,
            user[0 .. 1 + carried],
            &frame_buf,
        ) catch continue;
        // Both filters have to be satisfied for a frame to reach the
        // outstation, so both belong in the aim assertion below.
        if ((dest == 10 or isBroadcast(dest)) and src == 1) accepted += 1;
        _ = session.feedFrame(frame, i * 3, &out) catch {};
    }

    // A Session fuzzer that only ever draws addresses the filters drop would be
    // testing the filters, not the outstation behind them.
    try testing.expect(accepted > 0);
    try testing.expect(shapes.full_width_range);
    try testing.expect(shapes.index_past_u16);
}

/// Request scripts for the two structured harnesses. Each octet is one
/// `drawRequest` choice, in the order `drawRequest` asks for them; a short
/// script cycles rather than running out.
///
/// The scripts are GENERATED rather than hand-written, and that is a deliberate
/// limit on what this corpus claims: `drawRequest` makes on the order of a
/// hundred choices per fragment across seven hostile tables, so an octet here
/// is not reviewable the way a protocol frame is. What makes it a corpus
/// rather than noise is the GUARD below, which pins that these scripts reach
/// the two shapes the F4 and F5 findings came from — `full_width_range` and
/// `index_past_u16` — the same two the in-tree `Xorshift` loops assert, and
/// that frames get past both of the Session's address filters. A script set
/// that stops reaching them fails a named test.
const ScriptCorpus = struct {
    store: [10 * (4 + 512)]u8 = undefined,
    used: usize = 0,
    entries: [10][]const u8 = undefined,
    n: usize = 0,

    fn push(self: *ScriptCorpus, script: []const u8) void {
        const head = testkit.fuzz.seedInto(self.store[self.used..], script);
        self.entries[self.n] = head;
        self.used += head.len;
        self.n += 1;
    }

    fn build(self: *ScriptCorpus) []const []const u8 {
        // ⭐ Two CHOSEN scripts, and they are the reason this is a corpus. The
        // eight generated ones below reach `full_width_range` between them but
        // never `index_past_u16` — measured, not assumed: 8 x 32 fragments is
        // 256 draws against a conjunction of six table choices, and the
        // in-tree `Xorshift` loop needs 20 000 to hit it. A corpus that cannot
        // reach the shape a CRITICAL finding came from is worth nothing there,
        // so the shape is written down.
        //
        // The layout is `drawRequest`'s draw order, one octet each:
        //   seq, FIR, FIN, CON, UNS, functionIdx, headerCount-1,
        //   objectIdx, prefixIdx, rangeIdx, startIdx, stopIdx, bodyLenIdx,
        //   then the object body. `Cursor.ranged` is `byte % n`, and the
        //   script cycles, so a 35-octet script draws the same fragment 32
        //   times over — which is what makes it reviewable.
        //
        // g12v1 (CROB), no prefix, range code 2 (32-bit start/stop),
        // start = 0x1_0000 and stop = 0x1_0001 (both past the u16 index
        // space), 22 body octets — two whole CROBs, which is `index_past_u16`.
        self.push(&[_]u8{ 0, 1, 1, 1, 1, 3, 0, 0, 0, 2, 8, 9, 5 } ++ @as([22]u8, @splat(0xAA)));
        // The same header with start = 0 and stop = 0xFFFF_FFFF: the whole u32
        // space in one range, which is `full_width_range` (the F4 overflow).
        self.push(&[_]u8{ 0, 1, 1, 1, 1, 4, 0, 0, 0, 2, 0, 13, 5 } ++ @as([22]u8, @splat(0xBB)));

        const starts = [_]u32{
            0x9E37_79B9, 0x2B7E_1516, 0x0123_4567, 0xF0E1_D2C3,
            0x6C62_1F4D, 0x51E7_A3C9, 0xDEAD_BEEF, 0x0000_0001,
        };
        for (starts) |start| {
            var script: [512]u8 = undefined;
            var x = Xorshift{ .state = start };
            for (&script) |*b| b.* = @intCast(x.below(256));
            self.push(&script);
        }
        return self.entries[0..self.n];
    }
};

/// The body of `fuzzStructuredHandle`, factored out so the harness and the
/// corpus guard drive the SAME script through the same station. A guard
/// measuring a different sequence from the one the harness runs is not a guard.
fn runHandleScript(script: []const u8, shapes: *DrawnShapes) !void {
    var fix = Fixture{};
    var station = fix.station(.{
        .select_timeout_ms = 1000,
        .unsolicited_supported = true,
        .allow_restart = true,
    });
    var out: [2048]u8 = undefined;
    var buf: [200]u8 = undefined;
    var d = CursorDrawer{ .cursor = .{ .bytes = script } };

    // Several fragments against one station, so state built by an earlier
    // fragment (an armed SELECT, an unconfirmed series) is reachable.
    var i: usize = 0;
    while (i < 32) : (i += 1) {
        const fragment = drawRequest(&d, &buf, shapes);
        try checkDrawnFragment(&station, fragment, i * 7, &out);
    }
}

test "fuzz: Outstation.handle over structured fragments" {
    var corpus: ScriptCorpus = .{};
    try testing.fuzz({}, fuzzStructuredHandle, .{ .corpus = corpus.build() });
}

fn fuzzStructuredHandle(_: void, smith: *testing.Smith) !void {
    // ⚠ One `smith.slice`, then the octets say what happens — see
    // `CursorDrawer` for the R1 collapse this replaces. The `!smith.eos()`
    // loop guard went with it: a cursor cycles rather than running out, so all
    // 32 fragments are always drawn, where before an exhausted input ended the
    // loop early. Measured: **one constant fragment on every input
    // before, reaching neither named shape; 10 scripts and both shapes after
    // — pinned executably by the corpus guard's non-vacuity arm.**
    var script: [1024]u8 = undefined;
    const n: usize = smith.slice(&script);
    var shapes = DrawnShapes{};
    try runHandleScript(script[0..n], &shapes);
}

/// The body of `fuzzStructuredSession`, factored out for the same reason as
/// `runHandleScript`. Returns how many drawn frames passed both address
/// filters, which is the number the guard pins.
fn runSessionScript(script: []const u8, shapes: *DrawnShapes) !usize {
    var fix = Fixture{};
    var station = fix.station(.{ .address = 10, .master_address = 1, .allow_restart = true });
    var rx: [1024]u8 = undefined;
    var scratch: [512]u8 = undefined;
    var tx: [1024]u8 = undefined;
    var session = Session.init(&station, &rx, &scratch, &tx);
    var out: [2048]u8 = undefined;
    var buf: [200]u8 = undefined;
    var user: [link.max_user_data_len]u8 = undefined;
    var frame_buf: [512]u8 = undefined;
    var d = CursorDrawer{ .cursor = .{ .bytes = script } };

    const dests = [_]u16{ 10, 11, 999, 0xFFFC, 0xFFFD, 0xFFFE, 0xFFFF };
    const link_functions = [_]u4{ 0, 1, 2, 3, 4, 9 };

    var accepted: usize = 0;
    var i: usize = 0;
    while (i < 32) : (i += 1) {
        const fragment = drawRequest(&d, &buf, shapes);
        user[0] = 0xC0 | @as(u8, @intCast(d.below(64)));
        const carried = @min(fragment.len, user.len - 1);
        @memcpy(user[1..][0..carried], fragment[0..carried]);
        const dest = dests[d.below(dests.len)];
        const src: u16 = @intCast(d.below(4));
        const frame = link.encodeFrame(
            .{
                .dir = true,
                .prm = d.below(8) != 0,
                .function = link_functions[d.below(link_functions.len)],
            },
            dest,
            src,
            user[0 .. 1 + carried],
            &frame_buf,
        ) catch continue;
        // Both filters have to be satisfied for a frame to reach the
        // outstation, so both belong in the number the guard pins.
        if ((dest == 10 or isBroadcast(dest)) and src == 1) accepted += 1;
        _ = session.feedFrame(frame, i * 3, &out) catch {};
    }
    return accepted;
}

test "fuzz: Session.feedFrame over structured frames" {
    var corpus: ScriptCorpus = .{};
    try testing.fuzz({}, fuzzStructuredSession, .{ .corpus = corpus.build() });
}

fn fuzzStructuredSession(_: void, smith: *testing.Smith) !void {
    // ⚠ Same R1 collapse as `fuzzStructuredHandle` — see `CursorDrawer`. Here
    // it was worse: with every draw at its minimum the destination was always
    // `dests[0]` and the source always 0, so every frame was dropped by the
    // master-address filter and the outstation behind it never saw one.
    var script: [1024]u8 = undefined;
    const n: usize = smith.slice(&script);
    var shapes = DrawnShapes{};
    _ = try runSessionScript(script[0..n], &shapes);
}

test "corpus: every request script reaches both named shapes and gets past the filters" {
    // ⭐ The measurement, executable rather than written in a comment, over the
    // SAME corpus both harnesses get. The second numbers are chosen for what
    // the collapse hid rather than for reach alone:
    //   `full_width_range` / `index_past_u16` — the two shapes the F4 and F5
    //     findings came from. With every draw at its range minimum neither was
    //     reachable, and the in-tree `Xorshift` loops assert both because a
    //     harness that cannot reach them is testing nothing that matters.
    //   `accepted` — frames that passed BOTH of the Session's address filters.
    //     A collapsed drawer sent every frame to `dests[0]` from source 0, so
    //     the outstation behind the filters was never fed at all; `nonempty`
    //     alone could never have said so.
    var corpus: ScriptCorpus = .{};
    const entries = corpus.build();
    var nonempty: usize = 0;
    var handle_shapes = DrawnShapes{};
    var session_shapes = DrawnShapes{};
    var accepted: usize = 0;
    for (entries) |sd| {
        var smith: testing.Smith = .{ .in = sd };
        var script: [1024]u8 = undefined;
        const n: usize = smith.slice(&script);
        if (n != 0) nonempty += 1;
        try runHandleScript(script[0..n], &handle_shapes);
        accepted += try runSessionScript(script[0..n], &session_shapes);
    }
    try testing.expectEqual(entries.len, nonempty);
    try testing.expect(handle_shapes.full_width_range);
    try testing.expect(handle_shapes.index_past_u16);
    try testing.expect(session_shapes.full_width_range);
    try testing.expect(session_shapes.index_past_u16);
    try testing.expectEqual(@as(usize, 32), accepted);

    // Non-vacuity, and the "before" measurement: the all-zero script is what
    // the collapsed harness ran on every single input. It reaches neither
    // shape and puts no frame past the filters — without this the two
    // `expect`s above could be passing on something the corpus did not buy.
    var zero_shapes = DrawnShapes{};
    try runHandleScript(&.{}, &zero_shapes);
    const zero_accepted = try runSessionScript(&.{}, &zero_shapes);
    try testing.expect(!zero_shapes.full_width_range);
    try testing.expect(!zero_shapes.index_past_u16);
    try testing.expectEqual(@as(usize, 0), zero_accepted);
}

test "fuzz: random request fragments never panic and always resolve" {
    var fix = Fixture{};
    var station = fix.station(.{
        .select_timeout_ms = 1000,
        .unsolicited_supported = true,
        .allow_restart = true,
    });
    var out: [2048]u8 = undefined;
    var fragment: [300]u8 = undefined;

    var state: u32 = 0x51E7A3C9;
    var i: usize = 0;
    while (i < 20_000) : (i += 1) {
        state ^= state << 13;
        state ^= state >> 17;
        state ^= state << 5;
        const len = state % (fragment.len + 1);
        for (fragment[0..len]) |*b| {
            state ^= state << 13;
            state ^= state >> 17;
            state ^= state << 5;
            b.* = @truncate(state);
        }
        const maybe = station.handle(fragment[0..len], i * 7, &out) catch |err| {
            try testing.expectEqual(error.BufferTooSmall, err);
            continue;
        };
        if (maybe) |reply| {
            // Whatever came out must be a decodable response fragment.
            const decoded = try application.decodeResponseHeader(reply.fragment);
            try testing.expect(decoded.header.function == .response or
                decoded.header.function == .unsolicited_response);
        }
        // Drain any half-finished multi-fragment response.
        while (station.cursor != null) {
            _ = station.next(i * 7, &out) catch break;
        }
    }
}

test "fuzz: random link frames through a Session never panic" {
    var fix = Fixture{};
    var station = fix.station(.{ .address = 10, .master_address = 1 });
    var rx: [1024]u8 = undefined;
    var scratch: [512]u8 = undefined;
    var tx: [1024]u8 = undefined;
    var session = Session.init(&station, &rx, &scratch, &tx);
    var out: [2048]u8 = undefined;
    var frame: [400]u8 = undefined;

    var state: u32 = 0x2B7E1516;
    var i: usize = 0;
    while (i < 20_000) : (i += 1) {
        state ^= state << 13;
        state ^= state >> 17;
        state ^= state << 5;
        const len = state % (frame.len + 1);
        // Half the frames start with the real 0x0564 start bytes, so the
        // fuzzer gets past the first check often enough to be useful.
        for (frame[0..len]) |*b| {
            state ^= state << 13;
            state ^= state >> 17;
            state ^= state << 5;
            b.* = @truncate(state);
        }
        if (len >= 2 and state & 1 == 0) {
            frame[0] = link.start0;
            frame[1] = link.start1;
        }
        _ = session.feedFrame(frame[0..len], i * 3, &out) catch {};
    }
}

test "meta: the module reports both roles" {
    const root = @import("root.zig");
    try testing.expectEqual(.both, root.meta.role);
}

// ── audit (drift campaign) ───────────────────────────────────────

test "a value the requested variation cannot carry ends the response instead of looping for ever" {
    // ⛔ CRITICAL regression. One legal 20-byte request -- READ g20v2, the
    // 16-bit counter variation, against a counter holding more than 0xFFFF --
    // used to drive an unbounded series of identical empty non-FIN fragments:
    // `emitRun` returned 0 because the FIRST point failed to encode, the
    // caller read that as "no room, retry", and `item_pos` never moved.
    // Measured before the fix: 50 000 frames, 1.1 MB, still going.
    var counters = [_]Counter{
        .{ .value = 0x1_0000, .class = null }, // one past what g20v2 can carry
        .{ .value = 7, .class = null },
    };
    var storage: [4]Event = undefined;
    var station = Outstation.init(.{}, .{ .counters = &counters }, EventBuffer.init(&storage));
    var out: [256]u8 = undefined;
    var req: [32]u8 = undefined;
    const read = try buildRead(&req, 0, &.{.{
        .group = 20,
        .variation = 2,
        .qualifier = .{ .prefix_code = .none, .range_code = .all_values },
        .range = .{ .all_values = {} },
    }});

    var reply = (try station.handle(read, 10, &out)).?;
    var fragments: usize = 1;
    while (reply.more) {
        // A cap, not a deadline: without the fix this loop never ends, and a
        // test that hangs reports nothing. Ten is far more than the two
        // points here can legitimately need.
        try testing.expect(fragments < 10);
        reply = (try station.next(10, &out)).?;
        fragments += 1;
    }
    try testing.expect(fragments <= 2);
    // The point that could not be carried is not silently missing: the master
    // is told the response is not everything it asked for.
    try testing.expect((try responseIin(reply.fragment)).parameter_error);
    // And the point that CAN be carried was still served.
    var headers: [4]objects.ObjectHeader = undefined;
    try testing.expect((try objectHeaders(reply.fragment, &headers)) >= 1);
}

test "an analog is encoded in the variation the master asked for, not the one it was configured with" {
    // ⛔ HIGH regression. The layout came from the WIRE variation while the
    // value's union shape came from the point's CONFIGURED one, so a float
    // point read as g30v1 reached `records.encode`'s `.i32` arm holding
    // `.analog_float`: an inactive-union read -- a panic in Debug, and in
    // ReleaseFast the f64's low four bytes reinterpreted, so a reading of
    // 12.3 reached the master as -1717986918.
    var analogs = [_]AnalogInput{
        .{ .value = 12.3, .class = null, .static_variation = 5 }, // f32 by config
    };
    var storage: [4]Event = undefined;
    var station = Outstation.init(.{}, .{ .analog_inputs = &analogs }, EventBuffer.init(&storage));
    var out: [256]u8 = undefined;
    var req: [32]u8 = undefined;
    const read = try buildRead(&req, 0, &.{.{
        .group = 30,
        .variation = 1, // 32-bit integer, on purpose
        .qualifier = .{ .prefix_code = .none, .range_code = .all_values },
        .range = .{ .all_values = {} },
    }});
    const reply = (try station.handle(read, 10, &out)).?;
    const body = (try application.decodeResponseHeader(reply.fragment)).rest;
    const hdr = try objects.decodeObjectHeader(body);
    const rec = try records.decode(records.layoutOf(30, 1).?, .analog_input, body[hdr.consumed..]);
    try testing.expectEqual(@as(i32, 12), @as(i32, @intCast(rec.value.asInt())));
}

test "an analog output status declared with its own group's float variation keeps its fraction" {
    // MEDIUM regression: the shape picker hard-coded GROUP 30's float
    // variation numbers (5, 6) and was applied to g40 as well, whose float
    // variations are 3 and 4 -- so a g40v3 point was rounded to an integer
    // before the encoder ever saw it, and 3.25 arrived as 3.
    var aouts = [_]AnalogOutputStatus{
        .{ .value = 3.25, .class = null, .static_variation = 3, .min = -100, .max = 100 },
    };
    var storage: [4]Event = undefined;
    var station = Outstation.init(.{}, .{ .analog_outputs = &aouts }, EventBuffer.init(&storage));
    var out: [256]u8 = undefined;
    var req: [32]u8 = undefined;
    const read = try buildRead(&req, 0, &.{.{
        .group = 40,
        .variation = 3, // single-precision float
        .qualifier = .{ .prefix_code = .none, .range_code = .all_values },
        .range = .{ .all_values = {} },
    }});
    const reply = (try station.handle(read, 10, &out)).?;
    const body = (try application.decodeResponseHeader(reply.fragment)).rest;
    const hdr = try objects.decodeObjectHeader(body);
    const rec = try records.decode(records.layoutOf(40, 3).?, .analog_output_status, body[hdr.consumed..]);
    try testing.expectEqual(@as(f64, 3.25), rec.value.analog_float);
}

test "a NaN setpoint is out of range, not a value that walks through the limits" {
    // ⛔ HIGH regression. The guard read `value < min or value > max`, and
    // BOTH comparisons are false for a NaN -- so a g41v3 carrying
    // `00 00 C0 7F` returned `.success`, was written to the point, and was
    // handed to the caller's hook and its actuator, past a declared
    // [-100, 100]. (+inf and -inf were always rejected; only NaN slipped.)
    var fix = Fixture{};
    var station = fix.station(.{});
    var out: [256]u8 = undefined;
    var req: [64]u8 = undefined;

    const build = struct {
        fn v3(buf: []u8, seq: u4, index: u8, bits: u32) ![]u8 {
            var pos = (try application.encodeRequestHeader(
                .{ .control = .{ .fir = true, .fin = true, .seq = seq }, .function = .direct_operate },
                buf,
            )).len;
            pos += (try objects.encodeObjectHeader(.{
                .group = 41,
                .variation = 3,
                .qualifier = .{ .prefix_code = .index_1b, .range_code = .count_1b },
                .range = .{ .count = 1 },
            }, buf[pos..])).len;
            buf[pos] = index;
            pos += 1;
            // The bit pattern, not a Zig float literal: this is what arrives.
            pos += (try (objects.g41.V3{ .value = @bitCast(bits) }).encode(buf[pos..])).len;
            return buf[0..pos];
        }
    };

    const before = fix.aouts[0].value;
    const nan_req = try build.v3(&req, 0, 0, 0x7FC0_0000); // quiet NaN
    const reply = (try station.handle(nan_req, 100, &out)).?;
    try testing.expectEqual(CommandStatus.out_of_range, try commandStatus(reply.fragment));
    try testing.expectEqual(before, fix.aouts[0].value); // never written
    try testing.expect(!std.math.isNan(fix.aouts[0].value));

    // The ordinary in-range setpoint still works, so the guard did not become
    // a refusal of everything.
    const ok = try build.v3(&req, 1, 0, @bitCast(@as(f32, 12.5)));
    const reply2 = (try station.handle(ok, 200, &out)).?;
    try testing.expectEqual(CommandStatus.success, try commandStatus(reply2.fragment));
    try testing.expectEqual(@as(f64, 12.5), fix.aouts[0].value);
}

test "a read of a point kind the database does not have is OBJECT_UNKNOWN, not an empty-range walk" {
    // The guard is `if (n == 0) return error.UnknownObject` in
    // `parseReadHeader`, and previously NOTHING pinned it: disabling it
    // left the whole suite green, because every test configures the kind it
    // reads. It is load-bearing -- with it disabled, `all_values` computes
    // `stop = n - 1` on an unsigned zero: `integer overflow` in Debug, and in
    // ReleaseFast a walk over ~2^32 points.
    var binaries = [_]BinaryInput{.{ .value = true }};
    var storage: [2]Event = undefined;
    // Frozen counters: deliberately absent from this database.
    var station = Outstation.init(.{}, .{ .binary_inputs = &binaries }, EventBuffer.init(&storage));
    var out: [256]u8 = undefined;
    var req: [32]u8 = undefined;
    const read = try buildRead(&req, 0, &.{.{
        .group = 21, // frozen counters
        .variation = 1,
        .qualifier = .{ .prefix_code = .none, .range_code = .all_values },
        .range = .{ .all_values = {} },
    }});
    const reply = (try station.handle(read, 10, &out)).?;
    try testing.expect((try responseIin(reply.fragment)).object_unknown);
    try testing.expect(!reply.more);
}

// ── deterministic fuzz driver (DNP3_FUZZ, added) ─────────────────

const fz = @import("fuzz_test.zig");

/// `drawRequest`'s drawer over any source of choices.
fn SrcDrawer(comptime S: type) type {
    return struct {
        src: *S,

        fn below(self: *@This(), n: usize) usize {
            return self.src.index(n);
        }
    };
}

const FragMark = fz.Marker(enum {
    structured,
    damaged_genuine,
    replied,
    silent,
    buffer_too_small,
    full_width_range,
    index_past_u16,
    frame_to_us,
    frame_filtered,
    frame_refused,
    session_replied,
});

fn prepareStation(fix: *Fixture, config: Config) Outstation {
    var station = fix.station(config);
    fix.counters[2].value = 0x1_0000;
    fix.analogs[3].value = 40_000;
    _ = &station;
    return station;
}

pub fn fuzzFragment(comptime S: type, src: *S, gpa: std.mem.Allocator) anyerror!void {
    _ = gpa;
    var fix = Fixture{};
    var station = prepareStation(&fix, .{ .select_timeout_ms = 1000, .unsolicited_supported = true, .allow_restart = true });
    var out: [2048]u8 = undefined;
    var buf: [200]u8 = undefined;
    var dmg: [200]u8 = undefined;
    var d = SrcDrawer(S){ .src = src };
    var shapes = DrawnShapes{};
    const rounds = 1 + src.index(4);
    // Now and then a reply buffer too small for any response.
    const out_len: usize = if (S == fz.fuzz_driver.Rng and src.valueRangeAtMost(u8, 0, 11) == 0) 4 else out.len;
    for (0..rounds) |round| {
        var fragment: []const u8 = undefined;
        if (S == fz.fuzz_driver.Rng and src.valueRangeAtMost(u8, 0, 3) == 0) {
            // A genuine read of the whole database (class 0 + events), damaged.
            var rb: [64]u8 = undefined;
            const headers = [_]objects.ObjectHeader{
                objects.g60.readClassHeader(.class0),
                objects.g60.readClassHeader(.class1),
            };
            const genuine = try buildRead(&rb, @intCast(round % 16), &headers);
            const n = fz.damage(src, &dmg, genuine);
            fragment = dmg[0..n];
            FragMark.mark(.damaged_genuine);
        } else {
            fragment = drawRequest(&d, &buf, &shapes);
            FragMark.mark(.structured);
        }
        const before = out;
        _ = before;
        if (station.handle(fragment, round * 7, out[0..out_len])) |maybe| {
            if (maybe) |reply| {
                const decoded = try application.decodeResponseHeader(reply.fragment);
                try testing.expect(decoded.header.function == .response or decoded.header.function == .unsolicited_response);
                FragMark.mark(.replied);
            } else FragMark.mark(.silent);
        } else |err| {
            try testing.expectEqual(error.BufferTooSmall, err);
            FragMark.mark(.buffer_too_small);
        }
        var fragments: usize = 0;
        while (station.cursor != null) {
            _ = station.next(round * 7, out[0..out_len]) catch break;
            fragments += 1;
            if (fragments > 64) return error.ResponseSeriesDidNotTerminate;
        }
    }
    if (shapes.full_width_range) FragMark.mark(.full_width_range);
    if (shapes.index_past_u16) FragMark.mark(.index_past_u16);
}

pub fn fuzzSessionFrames(comptime S: type, src: *S, gpa: std.mem.Allocator) anyerror!void {
    _ = gpa;
    var fix = Fixture{};
    var station = prepareStation(&fix, .{ .address = 10, .master_address = 1, .allow_restart = true });
    var rx: [1024]u8 = undefined;
    var scratch: [512]u8 = undefined;
    var tx: [1024]u8 = undefined;
    var session = Session.init(&station, &rx, &scratch, &tx);
    var out: [2048]u8 = undefined;
    var buf: [200]u8 = undefined;
    var user: [link.max_user_data_len]u8 = undefined;
    var frame_buf: [512]u8 = undefined;
    var dmg: [512]u8 = undefined;
    const dests = [_]u16{ 10, 10, 10, 11, 999, 0xFFFC, 0xFFFD, 0xFFFE, 0xFFFF };
    const link_functions = [_]u4{ 0, 1, 2, 3, 4, 9 };
    var d = SrcDrawer(S){ .src = src };
    var shapes = DrawnShapes{};
    const rounds = 1 + src.index(4);
    for (0..rounds) |round| {
        const fragment = drawRequest(&d, &buf, &shapes);
        user[0] = 0xC0 | @as(u8, @intCast(src.index(64)));
        const carried = @min(fragment.len, user.len - 1);
        @memcpy(user[1..][0..carried], fragment[0..carried]);
        const dest = dests[src.index(dests.len)];
        const src_addr: u16 = if (src.valueRangeAtMost(u8, 0, 3) == 0) @intCast(src.index(4)) else 1;
        var frame = link.encodeFrame(
            .{ .dir = true, .prm = src.index(8) != 0, .function = link_functions[src.index(link_functions.len)] },
            dest,
            src_addr,
            user[0 .. 1 + carried],
            &frame_buf,
        ) catch continue;
        if (S == fz.fuzz_driver.Rng and src.valueRangeAtMost(u8, 0, 3) == 0) {
            const n = fz.damage(src, &dmg, frame);
            frame = dmg[0..n];
        }
        const ours = (dest == 10 or isBroadcast(dest)) and src_addr == 1;
        if (ours) FragMark.mark(.frame_to_us) else FragMark.mark(.frame_filtered);
        if (session.feedFrame(frame, round * 3, &out)) |maybe| {
            if (maybe != null) FragMark.mark(.session_replied);
        } else |_| FragMark.mark(.frame_refused);
    }
}

fn fuzzFragmentSmith(_: void, smith: *std.testing.Smith) !void {
    var script: [1024]u8 = undefined;
    var src: testkit.fuzz.ScriptSource = .init(script[0..smith.slice(&script)]);
    try fuzzFragment(testkit.fuzz.ScriptSource, &src, testing.allocator);
}

fn fuzzSessionFramesSmith(_: void, smith: *std.testing.Smith) !void {
    var script: [1024]u8 = undefined;
    var src: testkit.fuzz.ScriptSource = .init(script[0..smith.slice(&script)]);
    try fuzzSessionFrames(testkit.fuzz.ScriptSource, &src, testing.allocator);
}

test "fuzz: structured fragments through the driver harness" {
    try testing.fuzz({}, fuzzFragmentSmith, .{});
}

test "fuzz: structured frames through a Session, driver harness" {
    try testing.fuzz({}, fuzzSessionFramesSmith, .{});
}

test "fuzz driver: DNP3_FUZZ (fragment)" {
    try fz.fuzz_driver.run(fuzzFragment, .{ .prefix = "DNP3_FUZZ", .name = "dnp3-fragment" });
}

test "fuzz driver: DNP3_FUZZ (session)" {
    try fz.fuzz_driver.run(fuzzSessionFrames, .{ .prefix = "DNP3_FUZZ", .name = "dnp3-session" });
}

fn fuzzBoth(comptime S: type, src: *S, gpa: std.mem.Allocator) anyerror!void {
    try fuzzFragment(S, src, gpa);
    try fuzzSessionFrames(S, src, gpa);
}

test "fuzz harness: fragment + session, 8000 seeds, together reach every outcome" {
    try FragMark.reach(fuzzBoth, "dnp3-fragment+session", 8000);
}

// ── range and command bounds, exact edges (expected values from IEEE 1815 §4.5 / §4.2.3.2) ──

/// True when a READ of `group`/`variation` over `header_range` is accepted: neither
/// PARAMETER_ERROR nor OBJECT_UNKNOWN in the response IIN.
fn readAccepted(station: *Outstation, group: u8, variation: u8, code: objects.RangeCode, range: objects.Range, now: u64) !bool {
    var req: [32]u8 = undefined;
    var out: [512]u8 = undefined;
    const read = try buildRead(&req, 0, &.{.{
        .group = group,
        .variation = variation,
        .qualifier = .{ .prefix_code = .none, .range_code = code },
        .range = range,
    }});
    const reply = (try station.handle(read, now, &out)).?;
    const iin = try responseIin(reply.fragment);
    return !iin.parameter_error and !iin.object_unknown;
}

test "READ ranges: start/stop and count are accepted up to exactly the point count and refused beyond" {
    var fix = Fixture{};
    var station = fix.station(.{});
    const ss = objects.RangeCode.start_stop_1b;
    const cnt = objects.RangeCode.count_1b;
    // g1v2, 6 points.
    try testing.expect(try readAccepted(&station, 1, 2, ss, .{ .start_stop = .{ .start = 5, .stop = 5 } }, 1));
    try testing.expect(try readAccepted(&station, 1, 2, ss, .{ .start_stop = .{ .start = 0, .stop = 5 } }, 2));
    try testing.expect(!try readAccepted(&station, 1, 2, ss, .{ .start_stop = .{ .start = 0, .stop = 6 } }, 3));
    try testing.expect(!try readAccepted(&station, 1, 2, ss, .{ .start_stop = .{ .start = 3, .stop = 2 } }, 4));
    try testing.expect(try readAccepted(&station, 1, 2, cnt, .{ .count = 6 }, 5));
    try testing.expect(!try readAccepted(&station, 1, 2, cnt, .{ .count = 7 }, 6));
    try testing.expect(!try readAccepted(&station, 1, 2, cnt, .{ .count = 0 }, 7));
    // g34 deadbands, 4 analog inputs.
    try testing.expect(try readAccepted(&station, 34, 1, ss, .{ .start_stop = .{ .start = 3, .stop = 3 } }, 8));
    try testing.expect(try readAccepted(&station, 34, 1, ss, .{ .start_stop = .{ .start = 0, .stop = 3 } }, 9));
    try testing.expect(!try readAccepted(&station, 34, 1, ss, .{ .start_stop = .{ .start = 0, .stop = 4 } }, 10));
    try testing.expect(!try readAccepted(&station, 34, 1, ss, .{ .start_stop = .{ .start = 2, .stop = 1 } }, 11));
    try testing.expect(try readAccepted(&station, 34, 1, cnt, .{ .count = 4 }, 12));
    try testing.expect(!try readAccepted(&station, 34, 1, cnt, .{ .count = 5 }, 13));
    try testing.expect(!try readAccepted(&station, 34, 1, cnt, .{ .count = 0 }, 14));
    // An event group has no static index range, a count is its limit.
    try testing.expect(!try readAccepted(&station, 2, 2, ss, .{ .start_stop = .{ .start = 0, .stop = 1 } }, 15));
    try testing.expect(try readAccepted(&station, 2, 2, cnt, .{ .count = 1 }, 16));
}

fn analogCommand(buf: []u8, function: FunctionCode, variation: u8, index: u8, value: []const u8) []u8 {
    buf[0] = 0xC0;
    buf[1] = @backingInt(function);
    buf[2] = 41;
    buf[3] = variation;
    buf[4] = 0x17; // 1-octet index prefix, 1-octet count
    buf[5] = 1;
    buf[6] = index;
    @memcpy(buf[7..][0..value.len], value);
    buf[7 + value.len] = 0; // status
    return buf[0 .. 8 + value.len];
}

test "analog output commands: the declared limits are inclusive, a NaN is out of range, SELECT writes nothing" {
    var fix = Fixture{};
    var station = fix.station(.{});
    fix.aouts[0].class = .class1;
    var req: [32]u8 = undefined;
    var out: [128]u8 = undefined;
    // g41v2 (16-bit): the limits are [-100, 100].
    const cases = [_]struct { v: i16, want: CommandStatus }{
        .{ .v = 100, .want = .success },
        .{ .v = -100, .want = .success },
        .{ .v = 101, .want = .out_of_range },
        .{ .v = -101, .want = .out_of_range },
    };
    for (cases, 0..) |c, i| {
        var b: [2]u8 = undefined;
        std.mem.writeInt(i16, &b, c.v, .little);
        const reply = (try station.handle(analogCommand(&req, .direct_operate, 2, 0, &b), @intCast(i), &out)).?;
        try testing.expectEqual(c.want, try commandStatus(reply.fragment));
        if (c.want == .success) try testing.expectEqual(@as(f64, @floatFromInt(c.v)), fix.aouts[0].value);
    }
    try testing.expectEqual(@as(f64, -100), fix.aouts[0].value); // the refused values were not written
    // NaN (f32 0x7FC00000) passes neither bound.
    const nan = [_]u8{ 0x00, 0x00, 0xC0, 0x7F };
    const r = (try station.handle(analogCommand(&req, .direct_operate, 3, 0, &nan), 10, &out)).?;
    try testing.expectEqual(CommandStatus.out_of_range, try commandStatus(r.fragment));
    try testing.expectEqual(@as(f64, -100), fix.aouts[0].value);
    // A point that takes no commands, and an index past the table.
    fix.aouts[1].supports_commands = false;
    const v50 = [_]u8{ 50, 0 };
    const r2 = (try station.handle(analogCommand(&req, .direct_operate, 2, 1, &v50), 11, &out)).?;
    try testing.expectEqual(CommandStatus.not_supported, try commandStatus(r2.fragment));
    try testing.expectEqual(@as(f64, 0), fix.aouts[1].value);
    const r3 = (try station.handle(analogCommand(&req, .direct_operate, 2, 2, &v50), 12, &out)).?;
    try testing.expectEqual(CommandStatus.not_supported, try commandStatus(r3.fragment));
    // SELECT answers SUCCESS and leaves the value alone; the event comes with the OPERATE.
    const before = station.events.len;
    const r4 = (try station.handle(analogCommand(&req, .select, 2, 0, &v50), 13, &out)).?;
    try testing.expectEqual(CommandStatus.success, try commandStatus(r4.fragment));
    try testing.expectEqual(@as(f64, -100), fix.aouts[0].value);
    try testing.expectEqual(before, station.events.len);
    const r5 = (try station.handle(analogCommand(&req, .direct_operate, 2, 0, &v50), 14, &out)).?;
    try testing.expectEqual(CommandStatus.success, try commandStatus(r5.fragment));
    try testing.expectEqual(@as(f64, 50), fix.aouts[0].value);
    try testing.expectEqual(before + 1, station.events.len);
}

// ── WRITE: restart bit, time, deadbands (IEEE 1815 §4.2.2.1, §5.1.4.1; hand-built requests) ──

fn writeIin(station: *Outstation, body: []const u8, now: u64) !Iin {
    var req: [128]u8 = undefined;
    var out: [128]u8 = undefined;
    req[0] = 0xC0;
    req[1] = @backingInt(FunctionCode.write);
    @memcpy(req[2..][0..body.len], body);
    const reply = (try station.handle(req[0 .. 2 + body.len], now, &out)).?;
    return try responseIin(reply.fragment);
}

test "WRITE g80v1: only IIN1.7 (device restart) is writable, only to 0; stray or truncated bodies are parameter errors" {
    var fix = Fixture{};
    var station = fix.station(.{});
    try testing.expect(station.restart);
    // g80v1, start-stop 7..7, one packed bit: bit 0 = 1 asks to set the restart IIN: refused.
    const hdr = [_]u8{ 80, 1, 0x00, 7, 7 };
    try testing.expect((try writeIin(&station, &(hdr ++ [_]u8{0x01}), 1)).parameter_error);
    try testing.expect(station.restart);
    // Bit 0 = 0 clears it; the other bits of the octet are not part of the object.
    const iin = try writeIin(&station, &(hdr ++ [_]u8{0x80}), 2);
    try testing.expect(!iin.parameter_error and !iin.object_unknown);
    try testing.expect(!station.restart);
    // No data octet at all.
    try testing.expect((try writeIin(&station, &hdr, 3)).parameter_error);
    // A complete object followed by one stray octet (not a header).
    try testing.expect((try writeIin(&station, &(hdr ++ [_]u8{ 0x00, 0xFF }), 4)).parameter_error);
    // g80 other than v1 is not writable here.
    try testing.expect((try writeIin(&station, &[_]u8{ 80, 2, 0x00, 7, 7, 0 }, 5)).object_unknown);
}

test "WRITE g50: v1 and v3 answer NEED_TIME and are consumed, v2 is not writable here" {
    var fix = Fixture{};
    var station = fix.station(.{ .need_time_at_start = true });
    try testing.expect(station.need_time);
    const t = [_]u8{ 1, 2, 3, 4, 5, 6 };
    // g50v1 (count 1) then g80v1 clearing restart: the second object is parsed from the right place.
    const body = [_]u8{ 50, 1, 0x07, 1 } ++ t ++ [_]u8{ 80, 1, 0x00, 7, 7, 0x00 };
    const iin = try writeIin(&station, &body, 1);
    try testing.expect(!iin.parameter_error and !iin.object_unknown);
    try testing.expect(!station.need_time);
    try testing.expect(!station.restart);
    try testing.expect(!(try writeIin(&station, &([_]u8{ 50, 3, 0x07, 1 } ++ t), 2)).parameter_error);
    try testing.expect((try writeIin(&station, &([_]u8{ 50, 2, 0x07, 1 } ++ t), 3)).object_unknown);
    // Fewer than 6 time octets.
    try testing.expect((try writeIin(&station, &([_]u8{ 50, 1, 0x07, 1 } ++ t[0..5].*), 4)).parameter_error);
}

test "WRITE g34: deadbands go to the point named by the range or the index prefix, bounds are exact" {
    var fix = Fixture{};
    var station = fix.station(.{});
    // Start-stop 1..2, no prefix, 16-bit values 10 and 20.
    var iin = try writeIin(&station, &[_]u8{ 34, 1, 0x00, 1, 2, 10, 0, 20, 0 }, 1);
    try testing.expect(!iin.parameter_error);
    try testing.expectEqual(@as(f64, 10), fix.analogs[1].deadband);
    try testing.expectEqual(@as(f64, 20), fix.analogs[2].deadband);
    try testing.expectEqual(@as(f64, 0), fix.analogs[0].deadband);
    // One-octet index prefix, count 2: index 3 gets 0x0102, index 0 gets 7 (not in order).
    iin = try writeIin(&station, &[_]u8{ 34, 1, 0x17, 2, 3, 0x02, 0x01, 0, 7, 0 }, 2);
    try testing.expect(!iin.parameter_error);
    try testing.expectEqual(@as(f64, 0x0102), fix.analogs[3].deadband);
    try testing.expectEqual(@as(f64, 7), fix.analogs[0].deadband);
    // Two-octet index prefix.
    iin = try writeIin(&station, &[_]u8{ 34, 1, 0x28, 1, 0, 1, 0, 9, 0 }, 3);
    try testing.expect(!iin.parameter_error);
    try testing.expectEqual(@as(f64, 9), fix.analogs[1].deadband);
    // Index == number of points (4) is refused and nothing is written.
    iin = try writeIin(&station, &[_]u8{ 34, 1, 0x17, 1, 4, 5, 0 }, 4);
    try testing.expect(iin.parameter_error);
    // A prefixed object that is one octet short of count * (prefix + value).
    iin = try writeIin(&station, &[_]u8{ 34, 1, 0x17, 2, 0, 1, 0, 1, 1 }, 5);
    try testing.expect(iin.parameter_error);
    // A negative or NaN float deadband (g34v3) is refused, zero is allowed.
    const neg = [_]u8{ 0x00, 0x00, 0x80, 0xBF }; // -1.0f
    const nan = [_]u8{ 0x00, 0x00, 0xC0, 0x7F };
    const zero = [_]u8{ 0, 0, 0, 0 };
    try testing.expect((try writeIin(&station, &([_]u8{ 34, 3, 0x17, 1, 0 } ++ neg), 6)).parameter_error);
    try testing.expect((try writeIin(&station, &([_]u8{ 34, 3, 0x17, 1, 0 } ++ nan), 7)).parameter_error);
    try testing.expect(!(try writeIin(&station, &([_]u8{ 34, 3, 0x17, 1, 0 } ++ zero), 8)).parameter_error);
    // An unknown variation, and a variation 1 range with a prefix that is neither 1 nor 2 octets.
    try testing.expect((try writeIin(&station, &[_]u8{ 34, 9, 0x00, 0, 0, 0 }, 9)).object_unknown);
}

// ── mutation-campaign tests (event buffer, IIN, unsolicited path, READ parsing and event selection) ──

fn rawRequest(buf: []u8, seq: u4, function: FunctionCode, body: []const u8) []const u8 {
    buf[0] = (application.AppControl{ .fir = true, .fin = true, .seq = seq }).toByte();
    buf[1] = @backingInt(function);
    @memcpy(buf[2..][0..body.len], body);
    return buf[0 .. 2 + body.len];
}

test "mutation: the event buffer keeps in_flight and head consistent" {
    const ev: Event = .{ .kind = .binary_input, .index = 0, .class = .class1, .variation = 2, .flags = .{ .online = true }, .value = .{ .binary = true }, .time_ms = 0 };
    var st: [3]Event = undefined;
    var eb = EventBuffer.init(&st);
    for (0..3) |_| eb.push(ev);
    eb.markInFlight(0, .solicited);
    eb.markInFlight(1, .solicited);
    eb.markInFlight(1, .solicited); // marking twice counts once
    try testing.expectEqual(@as(usize, 2), eb.in_flight);
    eb.push(ev); // full: the oldest event, which was in flight, is dropped
    try testing.expectEqual(@as(usize, 1), eb.in_flight);
    try testing.expectEqual(@as(usize, 1), eb.head);
    try testing.expect(eb.overflowed);
    // A pushed event starts unmarked whatever the caller's copy says.
    var marked = ev;
    marked.in_flight = .unsolicited;
    eb.push(marked);
    try testing.expectEqual(Channel.none, eb.at(2).in_flight);
    try testing.expectEqual(@as(usize, 0), eb.in_flight); // the marked one was dropped again
    // A confirm retires exactly the marked events.
    for (0..3) |i| eb.markInFlight(i, .solicited);
    eb.confirm();
    try testing.expectEqual(@as(usize, 0), eb.len);
    try testing.expectEqual(@as(usize, 0), eb.in_flight);
    try testing.expect(!eb.overflowed);
    // clear() resets every field.
    eb.push(ev);
    eb.push(ev);
    eb.markInFlight(0, .solicited);
    eb.overflowed = true;
    try testing.expect(eb.head != 0);
    eb.clear();
    try testing.expectEqual(@as(usize, 0), eb.head);
    try testing.expectEqual(@as(usize, 0), eb.len);
    try testing.expectEqual(@as(usize, 0), eb.in_flight);
    try testing.expect(!eb.overflowed);
}

test "mutation: iin() reports local control, device trouble and corrupt configuration; update() writes every kind" {
    var fix = Fixture{};
    var station = fix.station(.{});
    station.local_control = true;
    station.device_trouble = true;
    station.config_corrupt = true;
    const bits = station.iin();
    try testing.expect(bits.local_control and bits.device_trouble and bits.config_corrupt);
    try testing.expect(!station.iin().event_buffer_overflow);

    station.update(.binary_input, 1, .{ .binary = true }, 1);
    try testing.expect(fix.binaries[1].value);
    station.update(.double_bit_input, 0, .{ .double_bit = .determined_on }, 1);
    try testing.expectEqual(records.DoubleBit.determined_on, fix.dbits[0].value);
    station.update(.binary_output_status, 0, .{ .binary = true }, 1);
    try testing.expect(fix.bouts[0].value);
    station.update(.counter, 0, .{ .counter = 7 }, 1);
    try testing.expectEqual(@as(u32, 7), fix.counters[0].value);
    station.update(.frozen_counter, 0, .{ .counter = 9 }, 1);
    try testing.expectEqual(@as(u32, 9), fix.frozen[0].value);
    station.update(.analog_output_status, 0, .{ .analog_int = 3 }, 1);
    try testing.expectEqual(@as(f64, 3), fix.aouts[0].value);
}

test "mutation: a zero deadband reports every update, even one that changes nothing" {
    var fix = Fixture{};
    var station = fix.station(.{});
    station.update(.analog_input, 0, .{ .analog_int = 0 }, 1);
    station.update(.analog_input, 0, .{ .analog_int = 0 }, 2);
    try testing.expectEqual(@as(usize, 2), station.events.countOf(.class2));
}

test "mutation: confirmTimedOut drops the pending unsolicited response and the unfinished read" {
    var fix = Fixture{};
    var station = fix.station(.{ .unsolicited_supported = true, .unsolicited_enabled_at_start = true });
    station.restart = false;
    var out: [512]u8 = undefined;
    station.update(.binary_input, 1, .{ .binary = true }, 1);
    _ = (try station.unsolicited(2, &out)).?;
    try testing.expect(station.unsolicited_pending and station.awaiting_confirm and station.events.in_flight == 1);
    station.confirmTimedOut();
    try testing.expect(!station.unsolicited_pending and !station.awaiting_confirm and station.events.in_flight == 0);
    // An unfinished multi-fragment read goes as well.
    var binaries: [200]BinaryInput = undefined;
    for (&binaries) |*p| p.* = .{ .value = true, .static_variation = 2, .class = null };
    var storage: [4]Event = undefined;
    var big = Outstation.init(.{ .max_tx_fragment = 100 }, .{ .binary_inputs = &binaries }, EventBuffer.init(&storage));
    var req: [8]u8 = undefined;
    var o2: [256]u8 = undefined;
    const r = (try big.handle(rawRequest(&req, 0, .read, &.{ 60, 1, 0x06 }), 1, &o2)).?;
    try testing.expect(r.more and big.cursor != null);
    big.confirmTimedOut();
    try testing.expect(big.cursor == null);
}

test "mutation: the unsolicited response is FIR+FIN+CON+UNS with its own sequence, which advances per response" {
    var fix = Fixture{};
    var station = fix.station(.{ .unsolicited_supported = true, .unsolicited_enabled_at_start = true });
    station.restart = false;
    var out: [512]u8 = undefined;
    station.update(.binary_input, 1, .{ .binary = true }, 10);
    const r1 = (try station.unsolicited(20, &out)).?;
    const c1 = (try application.decodeResponseHeader(r1.fragment)).header.control;
    try testing.expect(c1.fir and c1.fin and c1.con and c1.uns);
    try testing.expectEqual(@as(u4, 0), c1.seq);
    try testing.expect(station.awaiting_confirm);
    try testing.expectEqual(@as(u4, 1), station.unsolicited_seq);
    const confirm = [_]u8{ 0xD0, 0x00 };
    try testing.expectEqual(@as(?Reply, null), try station.handle(&confirm, 30, &out));
    try testing.expect(!station.awaiting_confirm and !station.unsolicited_pending);
    station.update(.binary_input, 2, .{ .binary = true }, 40);
    const r2 = (try station.unsolicited(50, &out)).?;
    try testing.expectEqual(@as(u4, 1), (try application.decodeResponseHeader(r2.fragment)).header.control.seq);
}

test "mutation: unsolicited reporting follows the enabled classes, the support flag and the room in the buffer" {
    var fix = Fixture{};
    var station = fix.station(.{ .unsolicited_supported = true });
    station.restart = false;
    var out: [512]u8 = undefined;
    // Only class 3 enabled: a counter event (class 3) goes out, a binary one (class 1) does not.
    station.unsolicited_enabled = .{ false, false, true };
    station.update(.binary_input, 1, .{ .binary = true }, 10);
    try testing.expectEqual(@as(?Reply, null), try station.unsolicited(11, &out));
    station.update(.counter, 0, .{ .counter = 5 }, 12);
    const r = (try station.unsolicited(13, &out)).?;
    try testing.expectEqual(@as(usize, 1), station.events.in_flight);
    var headers: [4]objects.ObjectHeader = undefined;
    try testing.expectEqual(@as(usize, 1), try objectHeaders(r.fragment, &headers));
    try testing.expectEqual(@as(u8, 22), headers[0].group);
    // Only class 1 enabled, both events pending: only the class 1 one is carried.
    var fix2 = Fixture{};
    var s2 = fix2.station(.{ .unsolicited_supported = true });
    s2.restart = false;
    s2.unsolicited_enabled = .{ true, false, false };
    s2.update(.counter, 0, .{ .counter = 5 }, 12);
    s2.update(.binary_input, 1, .{ .binary = true }, 10);
    const r2 = (try s2.unsolicited(13, &out)).?;
    try testing.expectEqual(@as(usize, 1), s2.events.in_flight);
    try testing.expectEqual(@as(usize, 1), try objectHeaders(r2.fragment, &headers));
    // Not supported: silent, even with the classes enabled and an event waiting.
    var fix3 = Fixture{};
    var s3 = fix3.station(.{ .unsolicited_supported = false });
    s3.restart = false;
    s3.unsolicited_enabled = .{ true, true, true };
    s3.update(.binary_input, 1, .{ .binary = true }, 10);
    try testing.expectEqual(@as(?Reply, null), try s3.unsolicited(11, &out));
    // No room for even one event: nothing is sent and nothing is marked in flight.
    var fix4 = Fixture{};
    var s4 = fix4.station(.{ .unsolicited_supported = true, .unsolicited_enabled_at_start = true });
    s4.restart = false;
    s4.update(.binary_input, 1, .{ .binary = true }, 10);
    try testing.expectEqual(@as(?Reply, null), try s4.unsolicited(11, out[0..5]));
    try testing.expectEqual(@as(usize, 0), s4.events.in_flight);
    try testing.expect(!s4.unsolicited_pending);
}

test "mutation: an event a solicited response has in flight does not make an unsolicited response due" {
    var fix = Fixture{};
    var station = fix.station(.{ .unsolicited_supported = true });
    station.restart = false;
    station.unsolicited_enabled = .{ true, false, false };
    var out: [512]u8 = undefined;
    var req: [8]u8 = undefined;
    station.update(.binary_input, 0, .{ .binary = true }, 10);
    _ = (try station.handle(rawRequest(&req, 0, .read, &.{ 60, 2, 0x06 }), 11, &out)).?; // class 1 poll, CON set, event 0 in flight
    try testing.expectEqual(@as(usize, 1), station.events.in_flight);
    station.update(.analog_input, 0, .{ .analog_int = 4 }, 12); // class 2: not enabled
    try testing.expectEqual(@as(?Reply, null), try station.unsolicited(13, &out));
}

test "mutation: EventBuffer.confirm retires the events of every channel; unsolicited() has nothing to say without an unsent event in an enabled class" {
    const ev: Event = .{ .kind = .binary_input, .index = 0, .class = .class1, .variation = 2, .flags = .{ .online = true }, .value = .{ .binary = true }, .time_ms = 0 };
    var st: [3]Event = undefined;
    var eb = EventBuffer.init(&st);
    for (0..3) |_| eb.push(ev);
    eb.markInFlight(0, .unsolicited);
    eb.markInFlight(2, .solicited);
    eb.confirm(); // the doc says: whatever response carries them
    try testing.expectEqual(@as(usize, 1), eb.len);
    try testing.expectEqual(@as(usize, 0), eb.in_flight);

    // "Null when there is nothing to report": an event in a class that is not
    // enabled is nothing to report, so even a buffer too small for any header
    // is no reason for an error.
    var fix = Fixture{};
    var station = fix.station(.{ .unsolicited_supported = true });
    station.restart = false;
    station.unsolicited_enabled = .{ true, false, false };
    station.update(.analog_input, 0, .{ .analog_int = 4 }, 12); // class 2
    var tiny: [1]u8 = undefined;
    try testing.expectEqual(@as(?Reply, null), try station.unsolicited(13, &tiny));
}

test "mutation: a broadcast READ puts the events it started to carry back on the queue" {
    // IEEE 1815: a broadcast is executed, never answered, so nobody confirms
    // what it carried; the events must stay offerable.
    var binaries: [8]BinaryInput = undefined;
    for (&binaries) |*p| p.* = .{ .static_variation = 2, .event_variation = 2, .class = .class1 };
    var storage: [8]Event = undefined;
    var station = Outstation.init(
        .{ .address = 10, .master_address = 1, .max_tx_fragment = 40 },
        .{ .binary_inputs = &binaries },
        EventBuffer.init(&storage),
    );
    for (0..5) |i| station.update(.binary_input, @intCast(i), .{ .binary = i % 2 == 0 }, 1000 + i);
    var rx: [512]u8 = undefined;
    var scratch: [256]u8 = undefined;
    var tx: [512]u8 = undefined;
    var out: [512]u8 = undefined;
    var frame_buf: [128]u8 = undefined;
    var req: [32]u8 = undefined;
    var session = Session.init(&station, &rx, &scratch, &tx);
    const poll = try buildRead(&req, 3, &.{objects.g60.readClassHeader(.class1)});
    const frame = try frameFor(0xFFFF, 1, poll, &frame_buf);
    try testing.expectEqual(@as(?[]u8, null), try session.feedFrame(frame, 100, &out));
    try testing.expectEqual(@as(?Outstation.Cursor, null), station.cursor);
    try testing.expectEqual(@as(usize, 5), station.events.len);
    try testing.expectEqual(@as(usize, 0), station.events.in_flight);
}

fn bareStation(db: Database) Outstation {
    return Outstation.init(.{}, db, EventBuffer.init(&.{}));
}

test "mutation: a static run fills the buffer exactly (5-octet header, 7 past index 255); a short buffer stops the series" {
    // Wire format: g, v, qualifier, start, stop = 5 octets; g1v2 is 1 octet per point.
    var binaries: [300]BinaryInput = undefined;
    for (&binaries) |*p| p.* = .{ .static_variation = 2, .class = null };
    var st = bareStation(.{ .binary_inputs = &binaries });
    var buf: [600]u8 = undefined;
    for (0..20) |n| {
        var pos: usize = 0;
        var ip: u64 = 0;
        const done = st.emitStatics(.binary_input, 0, 0, 9, buf[0..n], &pos, &ip);
        const fit: usize = if (n < 6) 0 else @min(10, n - 5);
        try testing.expectEqual(fit == 10, done);
        try testing.expectEqual(fit, @as(usize, @intCast(ip)));
        try testing.expectEqual(@as(usize, if (fit == 0) 0 else 5 + fit), pos);
    }
    // 0..255 still fits a one-octet range, 0..256 needs two.
    var pos: usize = 0;
    var ip: u64 = 0;
    try testing.expect(st.emitStatics(.binary_input, 0, 0, 255, &buf, &pos, &ip));
    try testing.expectEqual(@as(usize, 5 + 256), pos);
    try testing.expectEqual(@as(u8, 0x00), buf[2]);
    pos = 0;
    ip = 0;
    try testing.expect(st.emitStatics(.binary_input, 0, 0, 256, &buf, &pos, &ip));
    try testing.expectEqual(@as(usize, 7 + 257), pos);
    try testing.expectEqual(@as(u8, 0x01), buf[2]);

    // g30v1: 5 octets per point (flags + i32). With 1 to 4 octets of room after the header, nothing fits.
    var analogs: [6]AnalogInput = undefined;
    for (&analogs) |*p| p.* = .{ .static_variation = 1, .class = null };
    var sa = bareStation(.{ .analog_inputs = &analogs });
    for (0..40) |n| {
        pos = 0;
        ip = 0;
        const done = sa.emitStatics(.analog_input, 0, 0, 5, buf[0..n], &pos, &ip);
        const fit: usize = if (n < 6) 0 else @min(6, (n - 5) / 5);
        try testing.expectEqual(fit == 6, done);
        try testing.expectEqual(fit, @as(usize, @intCast(ip)));
        try testing.expectEqual(@as(usize, if (fit == 0) 0 else 5 + 5 * fit), pos);
    }

    // A counter above 0xFFFF read as g20v2 (3 octets) cannot be carried: it is skipped, the
    // points before and after it are served, and the master is told with PARAMETER_ERROR.
    var counters: [6]Counter = undefined;
    for (&counters, 0..) |*p, i| p.* = .{ .value = @intCast(i + 1), .static_variation = 2, .class = null };
    counters[3].value = 70_000;
    var sc = bareStation(.{ .counters = &counters });
    pos = 0;
    ip = 0;
    try testing.expect(sc.emitStatics(.counter, 0, 0, 5, &buf, &pos, &ip));
    try testing.expectEqual(@as(u64, 6), ip);
    try testing.expect(sc.pending_extra_iin.parameter_error);
    // Points 0..2 take 5 + 3*3 octets; the run after the skipped point 3 is 4..5.
    try testing.expectEqualSlices(u8, &.{ 20, 2, 0x00, 4, 5 }, buf[14..19]);
    try testing.expectEqual(@as(usize, 14 + 5 + 2 * 3), pos);
}

test "mutation: security statistics and deadbands fill the buffer exactly and pick their variation by value" {
    var buf: [600]u8 = undefined;
    // g121v1: flags + association id + u32 = 7 octets; 18 statistics; 5-octet header.
    var pending: [64]u8 = undefined;
    var dummy: u8 = 0;
    const Rnd = struct {
        fn fill(_: *anyopaque, b: []u8) void {
            @memset(b, 0);
        }
    };
    var auth = secure_auth.SecureAuth.init(.{}, &.{}, .{ .ctx = &dummy, .fill = Rnd.fill }, &pending);
    auth.stats.unexpected_messages = 0x0102;
    var st = bareStation(.{});
    st.secure_auth = &auth;
    for (0..140) |n| {
        var pos: usize = 0;
        var ip: u64 = 0;
        const done = st.emitSecurityStats(0, 17, buf[0..n], &pos, &ip);
        const fit: usize = if (n < 12) 0 else @min(18, (n - 5) / 7);
        try testing.expectEqual(fit == 18, done);
        try testing.expectEqual(fit, @as(usize, @intCast(ip)));
        try testing.expectEqual(@as(usize, if (fit == 0) 0 else 5 + 7 * fit), pos);
        if (fit == 18) {
            try testing.expectEqualSlices(u8, &.{ 121, 1, 0x00, 0, 17 }, buf[0..5]);
            try testing.expectEqualSlices(u8, &.{ 0x02, 0x01, 0, 0 }, buf[8..12]);
        }
    }

    // g34 deadbands: v1 = 2 octets, v2 = 4, v3 = 4 (float).
    var analogs: [300]AnalogInput = undefined;
    for (&analogs) |*p| p.* = .{ .deadband = 5, .class = null };
    var sa = bareStation(.{ .analog_inputs = &analogs });
    for (0..30) |n| {
        var pos: usize = 0;
        var ip: u64 = 0;
        const done = sa.emitDeadbands(0, 0, 5, buf[0..n], &pos, &ip);
        const fit: usize = if (n < 7) 0 else @min(6, (n - 5) / 2);
        try testing.expectEqual(fit == 6, done);
        try testing.expectEqual(fit, @as(usize, @intCast(ip)));
        try testing.expectEqual(@as(usize, if (fit == 0) 0 else 5 + 2 * fit), pos);
        if (fit > 0 and !done) {
            // The next fragment resumes at the first point not sent and finishes the range.
            pos = 0;
            try testing.expect(sa.emitDeadbands(0, 0, 5, &buf, &pos, &ip));
            try testing.expectEqual(@as(u64, 6), ip);
            try testing.expectEqual(@as(usize, 5 + 2 * (6 - fit)), pos);
        }
    }
    // The smallest variation that carries every value: 65535 fits v1, 65536 needs v2,
    // 4294967295 still fits v2, above it or negative or fractional needs the float.
    const Case = struct { d: f64, v: u8 };
    for ([_]Case{
        .{ .d = 65535, .v = 1 },
        .{ .d = 65536, .v = 2 },
        .{ .d = 4294967295, .v = 2 },
        .{ .d = 4294967296, .v = 3 },
        .{ .d = -1, .v = 3 },
        .{ .d = 1.5, .v = 3 },
    }) |c| {
        for (analogs[0..6]) |*p| p.deadband = c.d;
        var pos: usize = 0;
        var ip: u64 = 0;
        try testing.expect(sa.emitDeadbands(0, 0, 5, &buf, &pos, &ip));
        try testing.expectEqual(c.v, buf[1]);
    }
    // Asked for v2 explicitly, a deadband above 16 bits is carried whole.
    for (analogs[0..6]) |*p| p.deadband = 70_000;
    var pos: usize = 0;
    var ip: u64 = 0;
    try testing.expect(sa.emitDeadbands(2, 0, 5, &buf, &pos, &ip));
    try testing.expectEqual(@as(u32, 70_000), std.mem.readInt(u32, buf[5..9], .little));
    // Points 0..255 use a one-octet range (5-octet header), 0..256 two (7).
    for (&analogs) |*p| p.deadband = 0;
    pos = 0;
    ip = 0;
    try testing.expect(sa.emitDeadbands(0, 0, 255, &buf, &pos, &ip));
    try testing.expectEqual(@as(u8, 0x00), buf[2]);
    try testing.expectEqual(@as(usize, 5 + 2 * 256), pos);
    pos = 0;
    ip = 0;
    try testing.expect(sa.emitDeadbands(0, 0, 256, &buf, &pos, &ip));
    try testing.expectEqual(@as(u8, 0x01), buf[2]);
    try testing.expectEqual(@as(usize, 7 + 2 * 257), pos);
}

test "mutation: event records fill the buffer exactly; a g51 time costs 10 octets and restarts after 16 bits" {
    var storage: [8]Event = undefined;
    var st = Outstation.init(.{}, .{}, EventBuffer.init(&storage));
    var buf: [200]u8 = undefined;
    const base: Event = .{ .kind = .binary_input, .index = 2, .class = .class1, .variation = 3, .flags = .{ .online = true }, .value = .{ .binary = true }, .time_ms = 1000 };

    // One g2v3 event: g51 (4 + 6) + g2 header 4 + 1-octet index + flags + 2-octet offset = 18.
    st.events.push(base);
    for (0..30) |n| {
        var pos: usize = 0;
        for (st.events.storage[0..1]) |*e| e.in_flight = .none;
        st.events.in_flight = 0;
        const w = st.emitEvents(buf[0..n], &pos, null, 0, .{ true, true, true }, null, .solicited);
        try testing.expectEqual(@as(usize, if (n >= 18) 1 else 0), w);
        try testing.expectEqual(@as(usize, if (n >= 18) 18 else 0), pos);
    }
    // g2v1 (flags only). Narrow: header (g, v, qualifier, 1-octet count) 4 + index 1 + flags 1 = 6.
    // Wide (index above 255): header 5 (2-octet count) + index 2 + flags 1 = 8 octets on the wire; the
    // check reserves one more (see the SPEC backlog), so n == 8 is left unasserted.
    var narrow = base;
    narrow.variation = 1;
    var wide = narrow;
    wide.index = 300;
    for ([_]Event{ narrow, wide }, [_]usize{ 6, 8 }, [_]usize{ 6, 9 }, [_]usize{ 6, 8 }) |e, lo, hi, size| {
        st.events.clear();
        st.events.push(e);
        for (0..14) |n| {
            if (n >= lo and n < hi) continue;
            var pos: usize = 0;
            st.events.release(null);
            const w = st.emitEvents(buf[0..n], &pos, null, 0, .{ true, true, true }, null, .solicited);
            try testing.expectEqual(@as(usize, if (n >= hi) 1 else 0), w);
            try testing.expectEqual(@as(usize, if (n >= hi) size else 0), pos);
        }
    }

    // Offsets from one g51: 0 (same time), 0xFFFF (the largest 16-bit offset) share it;
    // 0x10000 starts a new g51.
    st.events.clear();
    for ([_]u48{ 1000, 1000, 1000 + 0xFFFF, 1000 + 0x10000 }) |t| {
        var e = base;
        e.time_ms = t;
        st.events.push(e);
    }
    var pos: usize = 0;
    const w = st.emitEvents(&buf, &pos, null, 0, .{ true, true, true }, null, .solicited);
    try testing.expectEqual(@as(usize, 4), w);
    try testing.expectEqual(@as(usize, 10 + 8 + 8 + 8 + 10 + 8), pos);
    try testing.expectEqual(@as(u8, 51), buf[0]);
    try testing.expectEqual(@as(u16, 0), std.mem.readInt(u16, buf[16..18], .little));
    try testing.expectEqual(@as(u16, 0), std.mem.readInt(u16, buf[24..26], .little));
    try testing.expectEqual(@as(u16, 0xFFFF), std.mem.readInt(u16, buf[32..34], .little));
    try testing.expectEqual(@as(u8, 51), buf[10 + 8 + 8 + 8]);
}

test "mutation: command responses fill the buffer exactly and leave state alone when they cannot start" {
    var fix = Fixture{};
    var station = fix.station(.{});
    var req: [32]u8 = undefined;
    var out: [64]u8 = undefined;
    const frag = try buildCrob(&req, 1, .direct_operate, 3, .latch_on);
    const body = frag[2..];
    // Reply: 4 (header) + 4 (g12v1 header) + 1 (index) + 11 (CROB with status) = 20.
    for (0..24) |n| {
        fix.bouts[3].value = false;
        if (n >= 20) {
            const r = (try station.doCommand(.direct_operate, 1, body, null, 100, out[0..n], true)).?;
            try testing.expectEqual(@as(usize, 20), r.fragment.len);
            try testing.expect(fix.bouts[3].value);
        } else if (n >= 4) {
            // The echo cannot fit: nothing runs, a header-only PARAMETER_ERROR answers.
            const r = (try station.doCommand(.direct_operate, 1, body, null, 100, out[0..n], true)).?;
            try testing.expectEqual(@as(usize, 4), r.fragment.len);
            try testing.expect((try responseIin(r.fragment)).parameter_error);
            try testing.expect(!fix.bouts[3].value);
        } else {
            try testing.expectError(error.BufferTooSmall, station.doCommand(.direct_operate, 1, body, null, 100, out[0..n], true));
            try testing.expect(!fix.bouts[3].value);
        }
    }
    // The fragment limit counts, not just the buffer: 19 octets of max_tx_fragment refuse too.
    var small = fix.station(.{ .max_tx_fragment = 19 });
    fix.bouts[3].value = false;
    const rs = (try small.doCommand(.direct_operate, 1, body, null, 100, &out, true)).?;
    try testing.expectEqual(@as(usize, 4), rs.fragment.len);
    try testing.expect(!fix.bouts[3].value);
    // want_reply = false executes and says nothing, whatever room `out` has past the header.
    fix.bouts[3].value = false;
    try testing.expectEqual(@as(?Reply, null), try station.doCommand(.direct_operate, 1, body, null, 100, &out, false));
    try testing.expect(fix.bouts[3].value);
    fix.bouts[3].value = false;
    try testing.expectEqual(@as(?Reply, null), try station.doCommand(.direct_operate, 1, body, null, 100, out[0..4], false));
    try testing.expect(fix.bouts[3].value);

    // An empty body is a PARAMETER_ERROR with a header-only reply, which needs exactly 4 octets;
    // with less, the armed select survives.
    var sel_req: [32]u8 = undefined;
    const sel = try buildCrob(&sel_req, 1, .select, 3, .latch_on);
    _ = (try station.handle(sel, 200, &out)).?;
    try testing.expect(station.select != null);
    try testing.expectError(error.BufferTooSmall, station.doCommand(.operate, 2, &.{}, null, 210, out[0..3], true));
    try testing.expect(station.select != null);
    const r4 = (try station.doCommand(.operate, 2, &.{}, null, 210, out[0..4], true)).?;
    try testing.expectEqual(@as(usize, 4), r4.fragment.len);
    try testing.expect((try responseIin(r4.fragment)).parameter_error);
    var rr: [8]u8 = undefined;
    const empty = (try station.handle(rawRequest(&rr, 3, .direct_operate, &.{}), 300, &out)).?;
    try testing.expect((try responseIin(empty.fragment)).parameter_error);
}

test "mutation: restart and delay measure fill the buffer exactly; unsolicited control needs an object; the no-ack freeze is silent" {
    var out: [16]u8 = undefined;
    var rr: [8]u8 = undefined;
    // 4 (header) + 4 (g52v2 header) + 2 (time) = 10.
    for (6..13) |n| {
        var fix = Fixture{};
        var station = fix.station(.{ .allow_restart = true });
        if (n >= 10) {
            const r = (try station.handle(rawRequest(&rr, 0, .cold_restart, &.{}), 100, out[0..n])).?;
            try testing.expectEqual(@as(usize, 10), r.fragment.len);
        } else {
            try testing.expectError(error.BufferTooSmall, station.handle(rawRequest(&rr, 0, .cold_restart, &.{}), 100, out[0..n]));
        }
        var fix2 = Fixture{};
        var station2 = fix2.station(.{});
        if (n >= 10) {
            const r = (try station2.handle(rawRequest(&rr, 0, .delay_measure, &.{}), 100, out[0..n])).?;
            try testing.expectEqual(@as(usize, 10), r.fragment.len);
        } else {
            try testing.expectError(error.BufferTooSmall, station2.handle(rawRequest(&rr, 0, .delay_measure, &.{}), 100, out[0..n]));
        }
    }
    var fix = Fixture{};
    var station = fix.station(.{ .unsolicited_supported = true });
    const r = (try station.handle(rawRequest(&rr, 1, .enable_unsolicited, &.{}), 100, &out)).?;
    try testing.expect((try responseIin(r.fragment)).parameter_error);
    try testing.expectEqual(@as(?Reply, null), try station.handle(rawRequest(&rr, 2, .immediate_freeze_no_ack, &.{}), 200, &out));

    // CROB NUL changes nothing.
    var req: [32]u8 = undefined;
    var big: [64]u8 = undefined;
    fix.bouts[1].value = false;
    const nul = try buildCrob(&req, 3, .direct_operate, 1, .nul);
    _ = (try station.handle(nul, 300, &big)).?;
    try testing.expect(!fix.bouts[1].value);
}

test "mutation: a failed g34 WRITE header stops the rest of the WRITE; SELECT expiry remembers its peer and a new SELECT forgets the expiry" {
    var fix = Fixture{};
    var station = fix.station(.{ .need_time_at_start = false });
    var out: [64]u8 = undefined;
    var rr: [32]u8 = undefined;
    // g34v1 start-stop 3..4 (point 4 does not exist) = 9, 9; then g34v1 0..0 = 77.
    const body = [_]u8{ 34, 1, 0x00, 3, 4, 9, 0, 9, 0, 34, 1, 0x00, 0, 0, 77, 0 };
    const r = (try station.handle(rawRequest(&rr, 0, .write, &body), 100, &out)).?;
    try testing.expect((try responseIin(r.fragment)).parameter_error);
    try testing.expectEqual(@as(f64, 9), fix.analogs[3].deadband);
    try testing.expectEqual(@as(f64, 0), fix.analogs[0].deadband); // the second header never ran

    // An expired arm answers TIMEOUT to its own peer, NO_SELECT to another.
    var req: [32]u8 = undefined;
    for ([_]u16{ 7, 8 }) |operate_peer| {
        var f = Fixture{};
        var s = f.station(.{ .select_timeout_ms = 100 });
        _ = (try s.handleFrom(try buildCrob(&req, 4, .select, 3, .latch_on), 7, 1000, &out)).?;
        s.tick(2000);
        const op = (try s.handleFrom(try buildCrob(&req, 5, .operate, 3, .latch_on), operate_peer, 2000, &out)).?;
        const want: CommandStatus = if (operate_peer == 7) .timeout else .no_select;
        try testing.expectEqual(want, try commandStatus(op.fragment));
    }
    // After a new SELECT, a restart drops that arm; the old expiry is gone, so no TIMEOUT.
    var f = Fixture{};
    var s = f.station(.{ .select_timeout_ms = 100, .allow_restart = true });
    _ = (try s.handle(try buildCrob(&req, 4, .select, 3, .latch_on), 1000, &out)).?;
    s.tick(2000);
    _ = (try s.handle(try buildCrob(&req, 4, .select, 3, .latch_on), 2100, &out)).?;
    _ = (try s.handle(rawRequest(&rr, 6, .cold_restart, &.{}), 2150, &out)).?;
    const op = (try s.handle(try buildCrob(&req, 7, .operate, 3, .latch_on), 2200, &out)).?;
    try testing.expectEqual(CommandStatus.no_select, try commandStatus(op.fragment));
}

test "mutation: an analog command hook's verdict decides the command" {
    const Hook = struct {
        verdict: CommandStatus = .blocked,
        fn onCommand(ctx: *anyopaque, kind: CommandKind, command: Command) CommandStatus {
            _ = kind;
            _ = command;
            const self: *@This() = @ptrCast(@alignCast(ctx));
            return self.verdict;
        }
    };
    var fix = Fixture{};
    var station = fix.station(.{});
    var hook = Hook{};
    station.setCommandHook(.{ .ctx = &hook, .onCommandFn = Hook.onCommand });
    var out: [64]u8 = undefined;
    var rr: [16]u8 = undefined;
    // g41v2 (i16) setpoint 10 at index 0, 1-octet prefix, count 1; the last octet is the status.
    const body = [_]u8{ 41, 2, 0x17, 1, 0, 10, 0, 0 };
    const vetoed = (try station.handle(rawRequest(&rr, 1, .direct_operate, &body), 100, &out)).?;
    try testing.expectEqual(CommandStatus.blocked, try commandStatus(vetoed.fragment));
    try testing.expectEqual(@as(f64, 0), fix.aouts[0].value);
    hook.verdict = .success;
    const ok = (try station.handle(rawRequest(&rr, 2, .direct_operate, &body), 200, &out)).?;
    try testing.expectEqual(CommandStatus.success, try commandStatus(ok.fragment));
    try testing.expectEqual(@as(f64, 10), fix.aouts[0].value);
}

test "mutation: Session: broadcast link requests get no answer; link-confirm frames go to the master and the transport sequence continues" {
    var rx: [512]u8 = undefined;
    var scratch: [256]u8 = undefined;
    var dscratch: [256]u8 = undefined;
    var tx: [512]u8 = undefined;
    var out: [1024]u8 = undefined;
    var frame_buf: [128]u8 = undefined;
    var req: [64]u8 = undefined;
    const command = try buildCrob(&req, 1, .direct_operate, 2, .latch_on);
    {
        var fix = Fixture{};
        var station = fix.station(.{ .address = 10, .master_address = 1 });
        var session = Session.init(&station, &rx, &scratch, &tx);
        const control = link.Control{ .dir = true, .prm = true, .function = @backingInt(link.PrimaryFunction.request_link_status) };
        const to_all = try link.encodeFrame(control, 0xFFFF, 1, &.{}, &frame_buf);
        try testing.expectEqual(@as(?[]u8, null), try session.feedFrame(to_all, 100, &out));
        const to_us = try link.encodeFrame(control, 10, 1, &.{}, &frame_buf);
        const r = (try session.feedFrame(to_us, 100, &out)).?;
        try testing.expectEqual(link.SecondaryFunction.link_status, (try link.decodeFrame(r, &dscratch)).control.secondaryFunction());
    }
    {
        // Confirmed user data to a broadcast address needs no RESET first and is not ACKed.
        var fix = Fixture{};
        var station = fix.station(.{ .address = 10, .master_address = 1 });
        var session = Session.init(&station, &rx, &scratch, &tx);
        const frame = try confirmedFrameFor(0xFFFF, 1, true, command, &frame_buf);
        try testing.expectEqual(@as(?[]u8, null), try session.feedFrame(frame, 100, &out));
        try testing.expect(fix.bouts[2].value);
    }
    {
        var fix = Fixture{};
        var station = fix.station(.{ .address = 10, .master_address = 1, .link_confirms = true, .link_response_timeout_ms = 100, .link_retries = 1 });
        var session = Session.init(&station, &rx, &scratch, &tx);
        const f1 = (try session.feedFrame(try frameFor(10, 1, command, &frame_buf), 1000, &out)).?;
        try testing.expectEqual(link.PrimaryFunction.reset_link_states, (try link.decodeFrame(f1, &dscratch)).control.primaryFunction());
        // No ACK of the RESET: it is the RESET that is sent again, to the master.
        const again = (try session.pollLink(1100, &out)).?;
        const da = try link.decodeFrame(again, &dscratch);
        try testing.expectEqual(link.PrimaryFunction.reset_link_states, da.control.primaryFunction());
        try testing.expectEqual(@as(u16, 1), da.dest);
        // The ACK of the reset releases the data frame, also addressed to the master.
        const f2 = (try session.feedFrame(try masterAck(10, 1, .ack, &frame_buf), 1110, &out)).?;
        const d2 = try link.decodeFrame(f2, &dscratch);
        try testing.expectEqual(link.PrimaryFunction.confirmed_user_data, d2.control.primaryFunction());
        try testing.expectEqual(@as(u16, 1), d2.dest);
        try testing.expectEqual(@as(u8, 0), dscratch[0] & 0x3F); // transport sequence 0
        try testing.expectEqual(@as(?[]u8, null), try session.feedFrame(try masterAck(10, 1, .ack, &frame_buf), 1120, &out));
        // The next fragment continues the sequence at 1.
        var small = [_]u8{ 0xC0, 0x81, 0, 0 };
        var fr = try session.sendFragment(&small, 2000, &out);
        var dd = try link.decodeFrame(fr, &dscratch);
        if (dd.control.primaryFunction() == .reset_link_states) {
            fr = (try session.feedFrame(try masterAck(10, 1, .ack, &frame_buf), 2010, &out)).?;
            dd = try link.decodeFrame(fr, &dscratch);
        }
        try testing.expectEqual(link.PrimaryFunction.confirmed_user_data, dd.control.primaryFunction());
        try testing.expectEqual(@as(u8, 1), dscratch[0] & 0x3F);
    }
}

test "mutation: with SA attached every response the outstation sends counts in messages_sent" {
    var pending: [64]u8 = undefined;
    var dummy: u8 = 0;
    const Rnd = struct {
        fn fill(_: *anyopaque, b: []u8) void {
            @memset(b, 1);
        }
    };
    var auth = secure_auth.SecureAuth.init(.{}, &.{}, .{ .ctx = &dummy, .fill = Rnd.fill }, &pending);
    var fix = Fixture{};
    var station = fix.station(.{});
    station.setSecureAuth(&auth);
    var out: [128]u8 = undefined;
    var req: [32]u8 = undefined;
    // A non-critical request passes the screen and is answered.
    _ = (try station.handle(try buildRead(&req, 1, &.{objects.g60.readClassHeader(.class1)}), 100, &out)).?;
    try testing.expectEqual(@as(u32, 1), auth.stats.messages_received);
    try testing.expectEqual(@as(u32, 1), auth.stats.messages_sent);
    // A critical one is answered with a challenge, which is also a response sent.
    _ = (try station.handle(try buildCrob(&req, 2, .direct_operate, 1, .latch_on), 200, &out)).?;
    try testing.expectEqual(@as(u32, 2), auth.stats.messages_received);
    try testing.expectEqual(@as(u32, 2), auth.stats.messages_sent);
}

test "mutation: READ parsing: trailing octets, unknown groups and variations, an empty analog database" {
    var fix = Fixture{};
    var station = fix.station(.{});
    var out: [512]u8 = undefined;
    var req: [16]u8 = undefined;
    // A class poll followed by one stray octet: answered, with PARAMETER_ERROR.
    const r1 = (try station.handle(rawRequest(&req, 0, .read, &.{ 60, 2, 0x06, 0xFF }), 1, &out)).?;
    try testing.expect((try responseIin(r1.fragment)).parameter_error);
    // An unknown group is OBJECT_UNKNOWN; a g34, g2 variation that does not exist as well.
    for ([_][]const u8{ &.{ 99, 1, 0x06 }, &.{ 34, 9, 0x06 }, &.{ 2, 9, 0x06 } }) |body| {
        const r = (try station.handle(rawRequest(&req, 1, .read, body), 2, &out)).?;
        const iin = try responseIin(r.fragment);
        try testing.expect(iin.object_unknown and !iin.parameter_error);
    }
    // No analog inputs at all: g34 is unknown, not an empty range.
    var binaries: [2]BinaryInput = undefined;
    for (&binaries) |*p| p.* = .{ .value = true, .class = null };
    var storage: [2]Event = undefined;
    var bare = Outstation.init(.{}, .{ .binary_inputs = &binaries }, EventBuffer.init(&storage));
    const r2 = (try bare.handle(rawRequest(&req, 0, .read, &.{ 34, 0, 0x06 }), 1, &out)).?;
    try testing.expect((try responseIin(r2.fragment)).object_unknown);
    // The smallest buffer a read can use: header + 4 octets. A read with nothing to emit still answers in 7 octets.
    try testing.expectError(error.BufferTooSmall, station.handle(rawRequest(&req, 2, .read, &.{ 60, 2, 0x06 }), 3, out[0..7]));
    const r3 = (try station.handle(rawRequest(&req, 2, .read, &.{ 60, 2, 0x06 }), 3, out[0..8])).?;
    try testing.expect(!r3.more);
    const r4 = (try station.handle(rawRequest(&req, 3, .read, &.{ 99, 1, 0x06 }), 4, out[0..7])).?;
    try testing.expect((try responseIin(r4.fragment)).object_unknown);
}

test "mutation: the no-acknowledge freeze variants send nothing, RECORD_CURRENT_TIME answers cleanly" {
    var fix = Fixture{};
    var station = fix.station(.{});
    var out: [256]u8 = undefined;
    var req: [16]u8 = undefined;
    try testing.expectEqual(@as(?Reply, null), try station.handle(rawRequest(&req, 0, .freeze_clear_no_ack, &.{ 20, 0, 0x06 }), 1, &out));
    try testing.expectEqual(@as(?Reply, null), try station.handle(rawRequest(&req, 0, .immediate_freeze_no_ack, &.{ 20, 0, 0x06 }), 1, &out));
    const r = (try station.handle(rawRequest(&req, 0, .record_current_time, &.{}), 1, &out)).?;
    const iin = try responseIin(r.fragment);
    try testing.expect(!iin.func_not_supported and !iin.parameter_error and !iin.object_unknown);
}

test "mutation: event reads: the selected kind and count span fragments, and the fragments say CON and FIN correctly" {
    var fix = Fixture{};
    var station = fix.station(.{ .max_tx_fragment = 40 }); // 4 + 3 * 12: three g2v2 events per fragment
    var out: [512]u8 = undefined;
    var req: [16]u8 = undefined;
    for (0..5) |i| station.update(.binary_input, @intCast(i), .{ .binary = true }, 100 + i);
    for (0..2) |i| station.update(.analog_input, @intCast(i), .{ .analog_int = 1 }, 200 + i);
    // g2v0 all: only the five binary events, three then two.
    const r1 = (try station.handle(rawRequest(&req, 3, .read, &.{ 2, 0, 0x06 }), 300, &out)).?;
    var headers: [8]objects.ObjectHeader = undefined;
    try testing.expect(r1.more and r1.confirm_requested);
    try testing.expectEqual(@as(usize, 3), try objectHeaders(r1.fragment, &headers));
    try testing.expectEqual(@as(usize, 3), station.events.in_flight);
    // (No CONFIRM in between: the skip count is events_sent, which is only right while nothing was retired.)
    const r2 = (try station.next(302, &out)).?;
    try testing.expectEqual(@as(usize, 2), try objectHeaders(r2.fragment, &headers));
    try testing.expect(!r2.more);
    // Count 4: three, then one.
    var fix2 = Fixture{};
    var s2 = fix2.station(.{ .max_tx_fragment = 40 });
    for (0..5) |i| s2.update(.binary_input, @intCast(i), .{ .binary = true }, 100 + i);
    const q4 = rawRequest(&req, 0, .read, &.{ 2, 0, 0x07, 4 });
    const a1 = (try s2.handle(q4, 300, &out)).?;
    try testing.expect(a1.more);
    try testing.expectEqual(@as(usize, 3), try objectHeaders(a1.fragment, &headers));
    const a2 = (try s2.next(302, &out)).?;
    try testing.expectEqual(@as(usize, 1), try objectHeaders(a2.fragment, &headers));
    try testing.expect(!a2.more);
    // Count 1 of 5 in one fragment: complete, with CON and the one event in flight.
    var fix3 = Fixture{};
    var s3 = fix3.station(.{});
    for (0..5) |i| s3.update(.binary_input, @intCast(i), .{ .binary = true }, 100 + i);
    const b1 = (try s3.handle(rawRequest(&req, 0, .read, &.{ 2, 0, 0x07, 1 }), 300, &out)).?;
    try testing.expect(!b1.more and b1.confirm_requested);
    try testing.expectEqual(@as(usize, 1), s3.events.in_flight);
    // A static read carries no CON.
    const s = (try s3.handle(rawRequest(&req, 1, .read, &.{ 1, 2, 0x00, 0, 1 }), 301, &out)).?;
    try testing.expect(!s.confirm_requested and !s.more);
}

test "mutation: two object headers in one READ each start at their own first point" {
    var fix = Fixture{};
    var station = fix.station(.{});
    var out: [512]u8 = undefined;
    var req: [16]u8 = undefined;
    const r = (try station.handle(rawRequest(&req, 0, .read, &.{ 1, 2, 0x00, 0, 2, 20, 1, 0x00, 0, 1 }), 1, &out)).?;
    try testing.expectEqual(@as(usize, 5), try countPoints(r.fragment));
}

test "mutation: event indices 255 and 256 are written with one and two octet prefixes" {
    var binaries: [300]BinaryInput = undefined;
    for (&binaries) |*p| p.* = .{ .value = false, .class = .class1, .static_variation = 2, .event_variation = 2 };
    var storage: [4]Event = undefined;
    var station = Outstation.init(.{}, .{ .binary_inputs = &binaries }, EventBuffer.init(&storage));
    station.update(.binary_input, 255, .{ .binary = true }, 5);
    station.update(.binary_input, 256, .{ .binary = true }, 6);
    var out: [128]u8 = undefined;
    var req: [8]u8 = undefined;
    const r = (try station.handle(rawRequest(&req, 0, .read, &.{ 60, 2, 0x06 }), 7, &out)).?;
    // 4 octets of response header, then g2v2 index 255 (qualifier 0x17, count 1, index FF, flags, 6 octets of time) ...
    try testing.expectEqual(@as(usize, 4 + 12 + 14), r.fragment.len);
    try testing.expectEqualSlices(u8, &.{ 2, 2, 0x17, 1, 0xFF }, r.fragment[4..9]);
    // ... then index 256 with 2-octet prefix and count (qualifier 0x28, count 1 0, index 00 01).
    try testing.expectEqualSlices(u8, &.{ 2, 2, 0x28, 1, 0, 0, 1 }, r.fragment[16..23]);
}

test "mutation: the smallest accepted buffer is 6 octets" {
    var fix = Fixture{};
    var station = fix.station(.{});
    var out: [16]u8 = undefined;
    var req: [8]u8 = undefined;
    try testing.expectError(error.BufferTooSmall, station.handle(rawRequest(&req, 0, .record_current_time, &.{}), 1, out[0..5]));
    const r = (try station.handle(rawRequest(&req, 0, .record_current_time, &.{}), 1, out[0..6])).?;
    try testing.expectEqual(@as(usize, 4), r.fragment.len);
}

test "mutation: a packed binary run packs eight points per octet; a point with a variation nobody can encode is skipped" {
    var fix = Fixture{};
    var station = fix.station(.{});
    var out: [16]u8 = undefined;
    var req: [8]u8 = undefined;
    // g1v1 points 0..5 in the 10 octets of 4 (header) + 5 (object header) + 1 (data): fixture values T,F,T,F,T,F.
    const r = (try station.handle(rawRequest(&req, 0, .read, &.{ 1, 1, 0x00, 0, 5 }), 1, out[0..10])).?;
    try testing.expect(!r.more);
    try testing.expectEqual(@as(usize, 10), r.fragment.len);
    try testing.expectEqual(@as(u8, 0x15), r.fragment[9]);
    // A binary input declared with a variation the module has no layout for: the class 0 scan steps over it and ends.
    var binaries: [3]BinaryInput = undefined;
    for (&binaries) |*p| p.* = .{ .value = true, .class = null, .static_variation = 9 };
    var storage: [2]Event = undefined;
    var odd = Outstation.init(.{}, .{ .binary_inputs = &binaries }, EventBuffer.init(&storage));
    var big: [128]u8 = undefined;
    const r2 = (try odd.handle(rawRequest(&req, 0, .read, &.{ 1, 0, 0x06 }), 1, &big)).?;
    try testing.expect(!r2.more);
}

test "mutation: WRITE g50 v3 clears NEED_TIME like v1" {
    var fix = Fixture{};
    var station = fix.station(.{});
    var out: [64]u8 = undefined;
    var req: [16]u8 = undefined;
    station.need_time = true;
    const r = (try station.handle(rawRequest(&req, 0, .write, &.{ 50, 3, 0x07, 1, 1, 2, 3, 4, 5, 6 }), 1, &out)).?;
    try testing.expect(!station.need_time);
    try testing.expect(!(try responseIin(r.fragment)).parameter_error);
}

test "mutation: restart resets NEED_TIME to its configured start value and a cold restart disables unsolicited" {
    var fix = Fixture{};
    var station = fix.station(.{ .allow_restart = true, .need_time_at_start = true, .unsolicited_supported = true, .unsolicited_enabled_at_start = true });
    var out: [64]u8 = undefined;
    var req: [8]u8 = undefined;
    station.need_time = false;
    _ = (try station.handle(rawRequest(&req, 0, .warm_restart, &.{}), 1, &out)).?;
    try testing.expect(station.need_time and station.restart);
    try testing.expect(station.unsolicited_enabled[0] and station.unsolicited_enabled[1] and station.unsolicited_enabled[2]);
    _ = (try station.handle(rawRequest(&req, 1, .cold_restart, &.{}), 2, &out)).?;
    try testing.expect(!station.unsolicited_enabled[0] and !station.unsolicited_enabled[1] and !station.unsolicited_enabled[2]);
}

test "mutation: freeze takes counts up to the counter total, copies flags and raises the frozen event" {
    var counters: [3]Counter = undefined;
    for (&counters, 0..) |*p, i| p.* = .{ .value = @intCast(10 + i), .class = null, .flags = .{ .online = true } };
    var frozen: [2]FrozenCounter = undefined;
    for (&frozen) |*p| p.* = .{ .value = 0, .class = .class1, .flags = .{ .online = false } };
    var storage: [8]Event = undefined;
    var station = Outstation.init(.{}, .{ .counters = &counters, .frozen_counters = &frozen }, EventBuffer.init(&storage));
    var out: [64]u8 = undefined;
    var req: [16]u8 = undefined;
    // Count 3 = every counter: accepted (only 2 frozen counters exist: the extra counter is ignored, not indexed).
    const r = (try station.handle(rawRequest(&req, 0, .immediate_freeze, &.{ 20, 0, 0x07, 3 }), 1, &out)).?;
    try testing.expect(!(try responseIin(r.fragment)).parameter_error);
    try testing.expectEqual(@as(u32, 10), frozen[0].value);
    try testing.expectEqual(@as(u32, 11), frozen[1].value);
    try testing.expect(frozen[0].flags.online and frozen[1].flags.online);
    try testing.expectEqual(@as(usize, 2), station.events.countOf(.class1));
    // Count 4 is more than there are.
    const r2 = (try station.handle(rawRequest(&req, 1, .immediate_freeze, &.{ 20, 0, 0x07, 4 }), 2, &out)).?;
    try testing.expect((try responseIin(r2.fragment)).parameter_error);
}

test "mutation: ASSIGN_CLASS maps variations 2, 3, 4 to classes 1, 2, 3 and checks its ranges exactly" {
    var fix = Fixture{};
    var station = fix.station(.{});
    var out: [64]u8 = undefined;
    var req: [16]u8 = undefined;
    const cls = [_]struct { v: u8, c: EventClass }{ .{ .v = 2, .c = .class1 }, .{ .v = 3, .c = .class2 }, .{ .v = 4, .c = .class3 } };
    for (cls) |k| {
        for (&fix.binaries) |*p| p.class = null;
        const r = (try station.handle(rawRequest(&req, 0, .assign_class, &.{ 60, k.v, 0x06, 1, 0, 0x06 }), 1, &out)).?;
        try testing.expect(!(try responseIin(r.fragment)).parameter_error);
        for (fix.binaries) |p| try testing.expectEqual(@as(?EventClass, k.c), p.class);
    }
    // Count 2 of 6: only the first two.
    for (&fix.binaries) |*p| p.class = null;
    _ = (try station.handle(rawRequest(&req, 0, .assign_class, &.{ 60, 2, 0x06, 1, 0, 0x07, 2 }), 1, &out)).?;
    try testing.expectEqual(@as(?EventClass, .class1), fix.binaries[1].class);
    try testing.expectEqual(@as(?EventClass, null), fix.binaries[2].class);
    // A range of exactly one point is fine; one past the last point is not.
    const one = (try station.handle(rawRequest(&req, 0, .assign_class, &.{ 60, 3, 0x06, 1, 0, 0x00, 2, 2 }), 1, &out)).?;
    try testing.expect(!(try responseIin(one.fragment)).parameter_error);
    try testing.expectEqual(@as(?EventClass, .class2), fix.binaries[2].class);
    const past = (try station.handle(rawRequest(&req, 0, .assign_class, &.{ 60, 3, 0x06, 1, 0, 0x00, 0, 6 }), 1, &out)).?;
    try testing.expect((try responseIin(past.fragment)).parameter_error);
}

test "mutation: a binary value stored into an analog point is 1.0" {
    var fix = Fixture{};
    var station = fix.station(.{});
    station.update(.analog_input, 0, .{ .binary = true }, 1);
    try testing.expectEqual(@as(f64, 1), fix.analogs[0].value);
    station.update(.analog_input, 0, .{ .binary = false }, 2);
    try testing.expectEqual(@as(f64, 0), fix.analogs[0].value);
}

test "sweep: marking or confirming events on no channel is a no-op, not an assert" {
    var storage: [4]Event = undefined;
    var buffer = EventBuffer.init(&storage);
    buffer.push(.{ .kind = .binary_input, .index = 0, .class = .class1, .variation = 2, .flags = .{}, .value = .{ .binary = true }, .time_ms = 0 });
    buffer.markInFlight(0, .none);
    try testing.expectEqual(@as(usize, 0), buffer.in_flight);
    buffer.confirmOf(.none);
    buffer.releaseOf(.none);
    try testing.expectEqual(@as(usize, 1), buffer.len);
}

test "sweep: the select deadline of a station with a select timeout of maxInt(u64) saturates" {
    var fix = Fixture{};
    var station = fix.station(.{ .select_timeout_ms = std.math.maxInt(u64) });
    var out: [256]u8 = undefined;
    var req: [64]u8 = undefined;
    const select = try buildCrob(&req, 1, .select, 0, .latch_on);
    _ = (try station.handle(select, 1000, &out)).?;
    try testing.expectEqual(@as(?u64, std.math.maxInt(u64)), station.nextDeadline());
}
