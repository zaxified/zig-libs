// SPDX-License-Identifier: MIT
//! MCP Events (the `io.modelcontextprotocol/events` extension, SEP-3415): a
//! server offers event types, a client subscribes to one with arguments and
//! gets its occurrences by poll (`events/poll`) or on a held stream
//! (`events/stream`).
//!
//! **Beta.** The specification's own stage is Beta, so its wire text may still
//! break; this API follows it and may break with it. Built against ext-events
//! `specification/beta/events/events.mdx` and `schema/beta/schema.ts` at
//! 537c03d (2026-12-11), base revision 2026-07-28: a session-era request for
//! `events/*` is -32601. Where the text leaves the behaviour open,
//! typescript-sdk 2.6.0 `ext/events` (experimental there) decides.
//!
//! Two kinds of event type:
//!   - **emit-fed** (`EventType.check` null): the application calls `emit` when
//!     something happened. The newest events are kept in a ring in memory; a
//!     cursor is a position in it and dies with the process (a client that
//!     comes back with an old one is told `truncated`).
//!   - **checked** (`EventType.check` set): the server asks the application what
//!     happened since a cursor, and the cursor is the upstream's own.
//!
//! The client owns the cursors; what is kept here is the ring, the open streams
//! and, for types with subscribe hooks, the poll leases, all of it bounded by
//! `Options`.
//!
//! A stream has no queue: it is a position. A line the transport has no room
//! for leaves the position where it was, and the next `emit` or `tick` goes on
//! from there; when the ring has moved past it the client gets a new
//! `notifications/events/active` with `truncated: true`.
//!
//! Threads: one owner at a time, together with the `Server` it is attached to.
//! Call everything here under the lock that serializes `Server.handleMessage`.
//! The hooks run under it too: they must not call back into this object or the
//! server, and a slow one holds up every client. There is no thread and no
//! timer here; whoever offers `push` calls `tick`.
//!
//! Not here: webhook delivery (`events/subscribe` answers `Unsupported`, as a
//! server without it does) and the client side. See SPEC.md.

const std = @import("std");
const jsontext = @import("jsontext");
const root = @import("root.zig");
const Value = std.json.Value;
const ProtocolError = root.ProtocolError;

/// The extension's identifier, reserved by the spec.
pub const extension_id = "io.modelcontextprotocol/events";

/// The error codes the extension allocates (events.mdx "Error Handling").
pub const code = struct {
    /// An unknown event name (`data.kind`).
    pub const not_found: i32 = -32023;
    /// The principal may not have this event with these arguments.
    pub const forbidden: i32 = -32024;
    /// A limit or quota (`data.limit`, `data.max`).
    pub const resource_exhausted: i32 = -32025;
    /// Something this server does not offer (`data.feature`, `data.value`).
    pub const unsupported: i32 = -32026;
};

/// Longest `Event.id`.
pub const max_event_id_len = 512;
/// Longest principal; a longer one is refused, not cut (two would become one).
pub const max_principal_len = 1024;
/// Longest cursor a check may return.
pub const max_cursor_len = 4096;
/// The shortest heartbeat interval granted (the TypeScript SDK's floor).
pub const min_heartbeat_ms = 5_000;
/// The longest `tick` tells its caller to wait: a stream opened meanwhile has
/// deadlines the last `tick` did not know.
pub const max_tick_wait_ms = 1_000;
/// About what one `emit` or `tick` writes to one stream that is behind.
const stream_page_bytes = 64 * 1024;
/// One `tick` stops after about this much work and goes on in the next: octets
/// read from a check or written, and a flat price for what costs without any.
const tick_work = 1024 * 1024;
const check_work = 64 * 1024;
const turn_work = 1024;
const event_work = 256;

pub const Mode = enum { poll, push };

/// One occurrence, as `emit` and a check hand it in.
pub const Event = struct {
    /// The upstream event's stable id (`eventId`), by which a client drops
    /// duplicates. "" lets `emit` make one; a checked event must have one,
    /// because a made-up id would differ on every read.
    id: []const u8 = "",
    /// When it happened, Unix milliseconds; null = now.
    time_ms: ?i64 = null,
    /// The payload: one JSON object as text. Keep it small: what the client
    /// needs to decide, not the whole record (events.mdx "Payload minimality").
    data: []const u8,
    /// `_meta` as JSON object text, "" = none.
    meta_json: []const u8 = "",
    /// Never sent: for `EventType.select`, to route without parsing `data`.
    key: []const u8 = "",
};

/// The subscription a hook runs for.
pub const Subscriber = struct {
    /// Names an open stream or a poll lease (`Events.terminate`); 0 for a poll
    /// of a type without subscribe hooks, which keeps no state.
    id: u64,
    /// The event type's name.
    name: []const u8,
    mode: Mode,
    /// Who asked (`Options.principal`), null when not authenticated.
    principal: ?[]const u8,
    /// The subscription's `arguments` (an object, checked against `input_schema`).
    arguments: Value,
    /// The request's `AuthInfo`; null in every call that no request caused
    /// (`on_unsubscribe`, `select` and the repeated `authorize` of an open stream).
    auth: ?*const root.AuthInfo,
};

/// What a check is asked, and its answer.
pub const Check = struct {
    /// Freed after the answer is written.
    arena: std.mem.Allocator,
    subscriber: *const Subscriber,
    /// Events after this position; null = the subscription starts now: return
    /// the current position in `next` (events added are dropped then).
    cursor: ?[]const u8,
    /// Add at most this many (more is answered -32603), and set `has_more`
    /// when there are others.
    max_events: usize,
    /// The client wants nothing older than this. Events with an older
    /// `time_ms` are left out here; a check that can seek should do so.
    max_age_ms: ?u64,

    /// In upstream order, oldest first.
    events: std.ArrayList(Event) = .empty,
    /// Where the next check goes on. Must be set.
    next: []const u8 = "",
    has_more: bool = false,
    /// The upstream no longer has everything since `cursor`.
    truncated: bool = false,
    /// Overrides `Options.next_poll_ms` for this answer.
    next_poll_ms: ?u32 = null,
    failure: ?ProtocolError = null,

    /// Add one event (its slices must live until the answer is written, as
    /// what is on `arena` does).
    // secret-api-ok: `Event.key` is a routing key for `EventType.select`, no cryptographic one.
    pub fn add(self: *Check, ev: Event) error{OutOfMemory}!void {
        try self.events.append(self.arena, ev);
    }

    /// Answer with an error. On an open stream `code.forbidden`, `not_found`
    /// and `unsupported` end the subscription; any other is reported to the
    /// client and the next check runs as usual.
    pub fn failWith(self: *Check, pe: ProtocolError) bool {
        self.failure = pe;
        return true;
    }
};

/// Fills in `check`; false = -32603. Runs on every poll of the type and every
/// `Options.check_interval_ms` for each of its open streams, under the server's
/// lock: a check that asks a remote service should answer from what another
/// thread fetched.
pub const CheckFn = *const fn (ctx: ?*anyopaque, check: *Check) bool;
/// Whether `ev` goes to `sub` (false = no). It may also change what this
/// subscriber gets: `ev.data` and `ev.meta_json`, allocated on `arena`. The
/// SEP's `match` and `transform` in one.
///
/// Runs under the server's lock for every event × every open stream of the type
/// (up to `Options.max_subscriptions`), and again for every event a poll or a
/// replay goes over: compare `ev.key` with an argument, do not parse `ev.data`,
/// and never wait for anything.
pub const SelectFn = *const fn (ctx: ?*anyopaque, arena: std.mem.Allocator, sub: *const Subscriber, ev: *Event) bool;
/// Whether `sub` may have this event with these arguments: null = yes,
/// otherwise the refusal (`forbidden`).
///
/// Runs under the server's lock on every poll and stream request, and every
/// `Options.reauthorize_ms` for each open stream, many of them in one `tick`:
/// answer from memory. It does not run per event; what may be seen of one event
/// is `SelectFn`'s.
///
/// The repeat for an open stream comes without a request: `sub.auth` is null
/// there, whoever opened it. Decide by `sub.principal`, and do not read a
/// missing `auth` as "not authenticated". The token's expiry needs no hook: the
/// stream ends with it (`forbidden`).
pub const AuthorizeFn = *const fn (ctx: ?*anyopaque, sub: *const Subscriber) ?ProtocolError;
/// A subscription begins: set up what feeds it. A refusal leaves nothing behind.
pub const SubscribeFn = *const fn (ctx: ?*anyopaque, sub: *const Subscriber) ?ProtocolError;
/// A subscription for which `on_subscribe` succeeded has ended.
pub const UnsubscribeFn = *const fn (ctx: ?*anyopaque, sub: *const Subscriber) void;

/// An event type. `Events.addType` copies the text; `ctx` is the caller's.
pub const EventType = struct {
    name: []const u8,
    title: ?[]const u8 = null,
    /// What the event is and when it fires.
    description: []const u8,
    /// JSON Schema (`"type":"object"`) of the subscription arguments; checked
    /// before any hook runs, unless it uses keywords `schema_check` does not know.
    input_schema: []const u8 = "{\"type\":\"object\"}",
    /// JSON Schema of `Event.data`; the same.
    payload_schema: []const u8 = "{\"type\":\"object\"}",
    /// `_meta` of the descriptor, "" = none.
    meta_json: []const u8 = "",
    /// Offered by `events/poll`.
    poll: bool = true,
    /// Offered by `events/stream` (needs `Server.push`, and calls of `Events.tick`).
    push: bool = true,
    /// Null = the type is fed by `Events.emit`.
    check: ?CheckFn = null,
    /// Emit-fed types only.
    select: ?SelectFn = null,
    /// Null = every caller the transport let in may subscribe.
    authorize: ?AuthorizeFn = null,
    /// With either hook a poll holds a lease: the first poll of one principal,
    /// name and arguments calls `on_subscribe`, and `on_unsubscribe` follows
    /// `Options.lease_ms` after the last (at the next poll, stream or `tick`).
    on_subscribe: ?SubscribeFn = null,
    on_unsubscribe: ?UnsubscribeFn = null,
    ctx: ?*anyopaque = null,

    fn hasHooks(self: *const EventType) bool {
        return self.on_subscribe != null or self.on_unsubscribe != null;
    }
};

/// A hook's refusal: the principal may not have this.
pub fn forbidden(message: []const u8) ProtocolError {
    return .{ .code = code.forbidden, .message = message };
}

fn unsupportedMode(message: []const u8, comptime mode: []const u8) ProtocolError {
    return .{ .code = code.unsupported, .message = message, .data_json = "{\"feature\":\"deliveryMode\",\"value\":\"" ++ mode ++ "\"}" };
}

fn invalidParams(message: []const u8) ProtocolError {
    return .{ .code = root.error_code.invalid_params, .message = message };
}

fn internalError(message: []const u8) ProtocolError {
    return .{ .code = root.error_code.internal_error, .message = message };
}

/// Why an event a hook handed in was not sent (`Options.report`).
pub const Problem = enum {
    /// See `EmitError.InvalidEvent`; also a checked event without an `id`.
    invalid,
    /// `data` breaks `payload_schema`.
    schema,
    /// Over `Options.max_event_bytes`.
    too_large,
};

/// A time source; without one `Events` reads its `io`.
pub const Clock = struct {
    ctx: ?*anyopaque = null,
    /// Milliseconds: `.wall` since the Unix epoch, `.steady` from any fixed
    /// point, never going back.
    now: *const fn (ctx: ?*anyopaque, which: Which) i64,

    pub const Which = enum { wall, steady };
};

pub const Options = struct {
    /// The ring of an emit-fed type: what is over any of the three is dropped,
    /// oldest first.
    ring_events: usize = 1000,
    ring_bytes: usize = 4 * 1024 * 1024,
    ring_age_ms: u32 = 10 * 60 * 1000,
    /// One event's `data`, `meta_json` and `key` together.
    max_event_bytes: usize = 32 * 1024,
    /// A request's `arguments` as compact JSON.
    max_arguments_bytes: usize = 16 * 1024,
    /// Events in one poll answer when the client names no number, and at most.
    default_poll_events: usize = 100,
    max_poll_events: usize = 1000,
    /// A poll of an emit-fed type stops adding events past this and says
    /// `hasMore`. A checked type's answer is bounded by `max_poll_events` and
    /// `max_event_bytes` only.
    max_poll_bytes: usize = 1024 * 1024,
    /// Open streams and poll leases together.
    max_subscriptions: usize = 1024,
    /// Of them for one principal; all callers without one count as one.
    max_per_principal: usize = 256,
    /// How long a poll lease outlives its last poll.
    lease_ms: u32 = 5 * 60 * 1000,
    /// The wait a poll answer suggests; for a type with subscribe hooks at most
    /// half of `lease_ms` is sent.
    next_poll_ms: u32 = 30_000,
    /// The heartbeat granted when the client suggests none, and the longest.
    heartbeat_ms: u32 = 30_000,
    /// Between two checks of one stream.
    check_interval_ms: u32 = 5_000,
    /// Between two `authorize` calls for one open stream.
    reauthorize_ms: u32 = 60_000,
    /// The canonical name of who is asking, for quotas, leases and the hooks;
    /// null = nobody in particular. Two callers with one name are one: name the
    /// issuer too when tokens of several are let in. `arena` lives as long as
    /// the request.
    principal: *const fn (arena: std.mem.Allocator, auth: ?*const root.AuthInfo) error{OutOfMemory}!?[]const u8 = defaultPrincipal,
    clock: ?Clock = null,
    /// Told of each event left out, with the type's name.
    report: ?*const fn (ctx: ?*anyopaque, name: []const u8, problem: Problem) void = null,
    report_ctx: ?*anyopaque = null,
};

/// `sub:` and the token's subject, else `client:` and its client id: a client
/// is not the user who has the same name.
pub fn defaultPrincipal(arena: std.mem.Allocator, auth: ?*const root.AuthInfo) error{OutOfMemory}!?[]const u8 {
    const a = auth orelse return null;
    if (a.subject.len != 0) return try std.mem.concat(arena, u8, &.{ "sub:", a.subject });
    if (a.client_id.len != 0) return try std.mem.concat(arena, u8, &.{ "client:", a.client_id });
    return null;
}

/// The methods the extension adds.
pub const Method = enum {
    @"events/list",
    @"events/poll",
    @"events/stream",
    @"events/subscribe",
    @"events/unsubscribe",

    pub fn parse(method: []const u8) ?Method {
        return std.meta.stringToEnum(Method, method);
    }

    /// Whether the request names an event type (`params.name`), so that over
    /// HTTP it carries `Mcp-Name` and the type's `Mcp-Param-*` headers.
    pub fn namesType(self: Method) bool {
        return self != .@"events/list";
    }
};

pub const AddError = error{
    DuplicateEventType,
    /// No name, no delivery mode, text that is not UTF-8, or `select` on a checked type.
    InvalidEventType,
    /// A schema or `meta_json` that is not a JSON object, or an `input_schema`
    /// whose `type` is not `object`.
    InvalidSchema,
} || root.header_annotations.Error || error{OutOfMemory};

pub const EmitError = error{
    OutOfMemory,
    UnknownEventType,
    /// The type has a check; its events come from there.
    NotEmitFed,
    /// `data` or `meta_json` is not a JSON object, `meta_json` names a
    /// subscription, the id is too long or not UTF-8, or `time_ms` is outside
    /// the years 1 to 9999.
    InvalidEvent,
    /// `data` breaks `payload_schema`.
    PayloadMismatch,
    /// Over `Options.max_event_bytes`.
    EventTooLarge,
};

pub const AttachError = error{
    OutOfMemory,
    /// This object or another one is attached already, or
    /// `Server.setCapabilityExtras` declared the extension.
    AlreadyAttached,
    /// `Server.addMethod` registered one of the methods.
    DuplicateMethod,
};

/// One kept event; the slices lie in `bytes`.
const Entry = struct {
    at_ms: i64,
    time_ms: i64,
    bytes: []u8,
    id: []const u8,
    data: []const u8,
    meta_json: []const u8,
    key: []const u8,
};

const Type = struct {
    arena: std.heap.ArenaAllocator,
    def: EventType,
    input: ?root.schema_check.Schema,
    payload: ?root.schema_check.Schema,
    /// Of this registration: a cursor of an earlier one is not a position here.
    epoch: u64,
    ring: std.Deque(Entry) = .empty,
    ring_bytes: usize = 0,
    /// Sequence number of the last event dropped; the ring holds
    /// `evicted + 1 ..= last()`.
    evicted: u64 = 0,

    fn last(t: *const Type) u64 {
        return t.evicted + t.ring.len;
    }

    /// The event after sequence number `seq`.
    fn after(t: *const Type, seq: u64) *const Entry {
        return t.ring.atPtr(@intCast(seq - t.evicted));
    }

    fn dropOldest(t: *Type, gpa: std.mem.Allocator) void {
        const e = t.ring.popFront() orelse return;
        t.ring_bytes -= e.bytes.len;
        t.evicted += 1;
        gpa.free(e.bytes);
    }

    fn destroy(t: *Type, gpa: std.mem.Allocator) void {
        while (t.ring.len != 0) t.dropOldest(gpa);
        t.ring.deinit(gpa);
        t.arena.deinit();
        gpa.destroy(t);
    }
};

const Lease = struct {
    expires_ms: i64,
    /// Set by `terminate`; the next poll answers it.
    terminated: ?ProtocolError = null,
};

const Stream = struct {
    peer: u64,
    /// The request's id as JSON text (the subscription id of the wire).
    id_json: []const u8,
    heartbeat_ms: u32,
    last_sent_ms: i64,
    next_auth_ms: i64,
    /// Wall-clock time the token it was opened with ends.
    expires_ms: ?i64 = null,
    /// Since when the transport has had no room.
    stalled_ms: ?i64 = null,
    /// What had no room was an event or a position: only one of them ends the
    /// stall, not a heartbeat that is short enough to fit.
    behind: bool = false,
    /// Emit-fed: sequence number of the last event sent or passed over.
    seq: u64 = 0,
    // Checked types. The cursor all events up to are sent, and the id of the
    // last one sent of the page after it (when the transport took only a part).
    cursor: []u8 = &.{},
    sent_id: []u8 = &.{},
    /// The line there was no room for: until it is written no check runs.
    kept: ?Kept = null,
    /// How many events a check is asked for: what one page took, when that was
    /// less than `Options.default_poll_events`.
    ask: usize = std.math.maxInt(usize),
    next_check_ms: i64 = 0,
    /// Wall-clock time before which nothing is replayed (`maxAgeMs`); null once
    /// the replay is over.
    floor_ms: ?i64 = null,
    /// The client was told of the truncation the checks still report.
    told_truncated: bool = false,

    /// `id` is the event's, "" for `active` (the truncation).
    const Kept = struct { line: []u8, id: []u8 };

    fn dropKept(st: *Stream, gpa: std.mem.Allocator) void {
        const k = st.kept orelse return;
        gpa.free(k.line);
        gpa.free(k.id);
        st.kept = null;
    }

    /// Write an event or a position. False = the transport has no room:
    /// nothing was written.
    fn write(st: *Stream, w: *std.Io.Writer, line: []const u8, at: i64) bool {
        st.behind = !st.put(w, line, at);
        if (!st.behind) st.stalled_ms = null;
        return !st.behind;
    }

    /// Write a line that says nothing of what the client still lacks.
    fn notice(st: *Stream, w: *std.Io.Writer, line: []const u8, at: i64) void {
        if (st.put(w, line, at) and !st.behind) st.stalled_ms = null;
    }

    /// The client has been sent everything there is.
    fn caughtUp(st: *Stream) void {
        if (st.behind) st.stalled_ms = null;
        st.behind = false;
    }

    fn put(st: *Stream, w: *std.Io.Writer, line: []const u8, at: i64) bool {
        const ok = if (w.writeAll(line)) |_| if (w.flush()) |_| true else |_| false else |_| false;
        if (ok) st.last_sent_ms = at else if (st.stalled_ms == null) st.stalled_ms = at;
        return ok;
    }

    fn expired(st: *const Stream, wall: i64) bool {
        return if (st.expires_ms) |e| wall >= e else false;
    }
};

const Sub = struct {
    arena: std.heap.ArenaAllocator,
    type: *Type,
    /// `on_subscribe` succeeded and `on_unsubscribe` has not run.
    live: bool = false,
    who: Subscriber,
    /// The arguments as canonical JSON: with principal and type, a lease's key.
    canonical: []const u8,
    kind: union(enum) { lease: Lease, stream: Stream },

    fn destroy(s: *Sub, gpa: std.mem.Allocator) void {
        switch (s.kind) {
            .lease => {},
            .stream => |*st| {
                st.dropKept(gpa);
                gpa.free(st.cursor);
                gpa.free(st.sent_id);
            },
        }
        s.arena.deinit();
        gpa.destroy(s);
    }
};

/// The event types of one server and their subscriptions.
pub const Events = struct {
    gpa: std.mem.Allocator,
    io: std.Io,
    options: Options,
    types: std.ArrayList(*Type) = .empty,
    subs: std.ArrayList(*Sub) = .empty,
    server: ?*root.Server = null,
    next_epoch: u64,
    next_id: u64 = 1,
    /// What this `tick` has done so far (`tick_work`).
    work: usize = 0,
    /// The round of turns `tick` is in, one for each stream: `subs[0..turn]`
    /// still wait for theirs, and the earliest time one of the others is due.
    turn: usize = 0,
    round_due_ms: i64 = 0,

    /// `io` gives the time and, once, the random start of the cursor epochs.
    pub fn init(gpa: std.mem.Allocator, io: std.Io, options: Options) std.Io.RandomSecureError!Events {
        var seed: [8]u8 = undefined;
        try io.randomSecure(&seed);
        return .{ .gpa = gpa, .io = io, .options = options, .next_epoch = std.mem.readInt(u64, &seed, .little) };
    }

    /// Frees everything. Runs no hook and writes nothing: end the streams
    /// first (`Server.endSubscriptions`, or the transport's shutdown), and let
    /// the server handle no message afterwards.
    pub fn deinit(self: *Events) void {
        for (self.subs.items) |s| s.destroy(self.gpa);
        self.subs.deinit(self.gpa);
        for (self.types.items) |t| t.destroy(self.gpa);
        self.types.deinit(self.gpa);
        self.* = undefined;
    }

    /// Serve the extension from `server`: its methods, its declaration in
    /// `server/discover`, and `eventsListChanged` on `subscriptions/listen`.
    /// From here on this object must stay at one address.
    ///
    /// Polling needs nothing more. `push` is offered when `Server.push` is set,
    /// and then `tick` must be called for as long as the server runs. Without
    /// it these do not happen:
    ///   - heartbeats, which the spec requires: a client may take the stream
    ///     for dead and reconnect;
    ///   - the checks of a checked type: its streams carry what the request
    ///     itself found and nothing after it;
    ///   - repeated `authorize` calls: a stream outlives a revoked right;
    ///   - the end of a stream whose client stopped reading;
    ///   - the rest of a replay longer than one page, until the next `emit`;
    ///   - `on_unsubscribe` of a poll lease that ran out, until the next poll
    ///     or stream request.
    /// Nothing grows meanwhile: a stream has no queue, and `Options` bounds
    /// the ring and the number of subscriptions.
    pub fn attach(self: *Events, server: *root.Server) AttachError!void {
        if (self.server != null or server.events != null) return error.AlreadyAttached;
        if (try declaredIn(self.gpa, server.extensions_json)) return error.AlreadyAttached;
        for (server.custom_methods.items) |m| {
            if (Method.parse(m.name) != null) return error.DuplicateMethod;
        }
        self.server = server;
        server.events = self;
    }

    // ── event types ─────────────────────────────────────────────────────────

    /// Offer an event type. On a running server follow it with
    /// `Server.notifyEventsListChanged`.
    // secret-api-ok: `Event.key` is a routing key for `EventType.select`, no cryptographic one.
    pub fn addType(self: *Events, def: EventType) AddError!void {
        if (def.name.len == 0 or !(def.poll or def.push)) return error.InvalidEventType;
        if (def.check != null and def.select != null) return error.InvalidEventType;
        for ([_][]const u8{ def.name, def.title orelse "", def.description }) |s| {
            if (!std.unicode.utf8ValidateSlice(s)) return error.InvalidEventType;
        }
        if (self.findType(def.name) != null) return error.DuplicateEventType;

        const t = try self.gpa.create(Type);
        errdefer self.gpa.destroy(t);
        t.* = .{ .arena = .init(self.gpa), .def = def, .input = null, .payload = null, .epoch = self.next_epoch };
        errdefer t.arena.deinit();
        const a = t.arena.allocator();
        t.def.name = try a.dupe(u8, def.name);
        t.def.title = if (def.title) |x| try a.dupe(u8, x) else null;
        t.def.description = try a.dupe(u8, def.description);
        const input = try schemaObject(a, def.input_schema);
        const kind = input.object.get("type") orelse return error.InvalidSchema;
        if (kind != .string or !std.mem.eql(u8, kind.string, "object")) return error.InvalidSchema;
        try root.header_annotations.validate(self.gpa, def.input_schema);
        const payload = try schemaObject(a, def.payload_schema);
        t.def.input_schema = try std.json.Stringify.valueAlloc(a, input, .{});
        t.def.payload_schema = try std.json.Stringify.valueAlloc(a, payload, .{});
        if (def.meta_json.len != 0)
            t.def.meta_json = try std.json.Stringify.valueAlloc(a, try schemaObject(a, def.meta_json), .{});
        t.input = try compileSchema(a, input);
        t.payload = try compileSchema(a, payload);
        try self.types.append(self.gpa, t);
        self.next_epoch +%= 1;
    }

    pub const RemoveReason = enum { removed, input_schema_changed, payload_schema_changed };

    /// Stop offering an event type; its open streams get
    /// `notifications/events/terminated`, whose error tells the client to read
    /// `events/list` again. To change a schema in a way old subscribers cannot
    /// follow, remove the type with the matching reason and add it anew.
    /// Whether there was one.
    // secret-api-ok: `Event.key` is a routing key for `EventType.select`, no cryptographic one.
    pub fn removeType(self: *Events, sink: root.PushSink, name: []const u8, why: RemoveReason) bool {
        const t = self.findType(name) orelse return false;
        const pe: ProtocolError = switch (why) {
            .removed => .{ .code = code.not_found, .message = "Event type removed", .data_json = "{\"kind\":\"event\"}" },
            .input_schema_changed => .{ .code = code.unsupported, .message = "The event type's inputSchema changed", .data_json = "{\"feature\":\"inputSchema\",\"reason\":\"schema_changed\"}" },
            .payload_schema_changed => .{ .code = code.unsupported, .message = "The event type's payloadSchema changed", .data_json = "{\"feature\":\"payloadSchema\",\"reason\":\"schema_changed\"}" },
        };
        var i: usize = self.subs.items.len;
        while (i > 0) {
            i -= 1;
            const s = self.subs.items[i];
            if (s.type != t) continue;
            // A lease just goes: the next poll finds no type, or the new one.
            if (s.kind == .lease) self.dropSub(i) else self.endStream(sink, i, pe);
        }
        for (self.types.items, 0..) |x, k| if (x == t) {
            _ = self.types.orderedRemove(k);
            break;
        };
        t.destroy(self.gpa);
        return true;
    }

    /// The type's `inputSchema` as listed, for a transport that checks
    /// `Mcp-Param-*` headers.
    pub fn inputSchema(self: *const Events, name: []const u8) ?[]const u8 {
        const t = self.findType(name) orelse return null;
        return t.def.input_schema;
    }

    /// Open streams and poll leases now.
    pub fn subscriptionCount(self: *const Events) usize {
        return self.subs.items.len;
    }

    /// The longest notification `emit` and `tick` write, for a transport that
    /// queues whole lines. A checked type's error (`Check.failWith`) may be
    /// longer, as long as its author makes it.
    pub fn maxLineBytes(self: *const Events) usize {
        var name: usize = 0;
        for (self.types.items) |t| name = @max(name, t.def.name.len);
        // JSON escapes a byte to at most six.
        return self.options.max_event_bytes + 6 * (max_event_id_len + max_cursor_len + name) + 1024;
    }

    fn findType(self: *const Events, name: []const u8) ?*Type {
        for (self.types.items) |t| if (std.mem.eql(u8, t.def.name, name)) return t;
        return null;
    }

    // ── what happened ───────────────────────────────────────────────────────

    /// An event of an emit-fed type happened: keep it for polls and write it to
    /// every open stream whose subscriber `select` accepts. Returns how many
    /// streams it was written to; one without room gets it later.
    // secret-api-ok: `Event.key` is a routing key for `EventType.select`, no cryptographic one.
    pub fn emit(self: *Events, sink: root.PushSink, name: []const u8, ev: Event) EmitError!usize {
        const t = self.findType(name) orelse return error.UnknownEventType;
        if (t.def.check != null) return error.NotEmitFed;
        const at = self.timeOf(.steady);
        const wall = self.timeOf(.wall);
        var scratch: std.heap.ArenaAllocator = .init(self.gpa);
        defer scratch.deinit();
        try self.keep(scratch.allocator(), t, ev, at);

        var sent: usize = 0;
        for (self.subs.items) |s| {
            if (s.type != t or s.kind != .stream or s.kind.stream.expired(wall)) continue;
            const w = sink.writerFor(sink.ctx, s.kind.stream.peer) orelse continue;
            _ = scratch.reset(.retain_capacity);
            // Out of memory: the position stands, the next `emit` or `tick` goes on.
            const done = self.pump(scratch.allocator(), s, w, at) catch continue;
            sent += @intFromBool(done.wrote_last);
        }
        return sent;
    }

    /// Put a new event into the ring.
    fn keep(self: *Events, arena: std.mem.Allocator, t: *Type, ev: Event, at: i64) EmitError!void {
        const c = try self.checkEvent(arena, t, ev);
        var id_buf: [64]u8 = undefined;
        const id = if (ev.id.len != 0) ev.id else std.mem.print(&id_buf, "{x:0>16}-{d}", .{ t.epoch, t.last() + 1 }) catch unreachable;
        const parts = [_][]const u8{ id, c.data, c.meta_json, ev.key };
        var total: usize = 0;
        for (parts) |p| total += p.len;
        const bytes = try self.gpa.alloc(u8, total);
        errdefer self.gpa.free(bytes);
        var kept: [parts.len][]const u8 = undefined;
        var pos: usize = 0;
        for (parts, &kept) |p, *k| {
            @memcpy(bytes[pos..][0..p.len], p);
            k.* = bytes[pos..][0..p.len];
            pos += p.len;
        }
        try t.ring.pushBack(self.gpa, .{ .at_ms = at, .time_ms = c.time_ms, .bytes = bytes, .id = kept[0], .data = kept[1], .meta_json = kept[2], .key = kept[3] });
        t.ring_bytes += total;
        self.evict(t, at);
    }

    fn evict(self: *Events, t: *Type, at: i64) void {
        const o = &self.options;
        while (t.ring.frontPtr()) |e| {
            const over = t.ring.len > 1 and (t.ring.len > o.ring_events or t.ring_bytes > o.ring_bytes);
            if (!over and at -| e.at_ms <= o.ring_age_ms) return;
            t.dropOldest(self.gpa);
        }
    }

    /// End the subscriptions of an event type with `pe`: all of them, or the
    /// one whose `Subscriber.id` is `which`. A stream gets
    /// `notifications/events/terminated`, a poll lease answers its next poll
    /// with it. A type without subscribe hooks has no lease: refuse its polls
    /// in `authorize`. Returns how many were ended.
    // secret-api-ok: `Event.key` is a routing key for `EventType.select`, no cryptographic one.
    pub fn terminate(self: *Events, sink: root.PushSink, name: []const u8, pe: ProtocolError, which: ?u64) error{OutOfMemory}!usize {
        const t = self.findType(name) orelse return 0;
        var n: usize = 0;
        var i: usize = self.subs.items.len;
        while (i > 0) {
            i -= 1;
            const s = self.subs.items[i];
            if (s.type != t) continue;
            if (which) |id| if (s.who.id != id) continue;
            switch (s.kind) {
                .stream => self.endStream(sink, i, pe),
                .lease => |*l| {
                    if (l.terminated != null) continue;
                    l.terminated = try copyError(s.arena.allocator(), pe);
                    unsubscribe(s);
                },
            }
            n += 1;
        }
        return n;
    }

    // ── time ────────────────────────────────────────────────────────────────

    /// Do what is due: heartbeats, the checks of checked types, repeated
    /// `authorize` calls, the rest of a replay, the end of streams whose client
    /// stopped reading or whose token expired, and of poll leases that ran out.
    /// Returns in how many milliseconds to call it again, at most
    /// `max_tick_wait_ms`; 0 = at once, but let go of the server's lock in
    /// between: with many streams or large events one call does a part (about
    /// 1 MiB of events or 16 checks, and never less than one stream) and the
    /// next goes on from there. See `attach` for what does not happen without it.
    // secret-api-ok: `Event.key` is a routing key for `EventType.select`, no cryptographic one.
    pub fn tick(self: *Events, sink: root.PushSink) u32 {
        const at = self.timeOf(.steady);
        self.expireLeases(at);
        self.work = 0;
        // A stream that goes away between two calls is replaced by the last
        // one: nobody loses a turn, at worst one gets two.
        self.turn = @min(self.turn, self.subs.items.len);
        if (self.turn == 0) {
            self.turn = self.subs.items.len;
            self.round_due_ms = at +| max_tick_wait_ms;
        }
        var scratch: std.heap.ArenaAllocator = .init(self.gpa);
        defer scratch.deinit();
        while (self.turn > 0) {
            if (self.work >= tick_work) return 0;
            self.turn -= 1;
            if (self.subs.items[self.turn].kind != .stream) continue;
            self.work += turn_work;
            _ = scratch.reset(.retain_capacity);
            // Out of memory: the stream stays as it is, for the next `tick`.
            const due = self.tickStream(scratch.allocator(), sink, self.turn, at) catch max_tick_wait_ms;
            self.round_due_ms = @min(self.round_due_ms, at +| due);
        }
        return @intCast(std.math.clamp(self.round_due_ms -| at, 0, max_tick_wait_ms));
    }

    /// One stream's turn; in how long it is due again. It may be gone afterwards.
    fn tickStream(self: *Events, arena: std.mem.Allocator, sink: root.PushSink, i: usize, at: i64) error{OutOfMemory}!i64 {
        const s = self.subs.items[i];
        const st = &s.kind.stream;
        const def = &s.type.def;
        const wall = self.timeOf(.wall);
        if (st.expired(wall)) {
            self.endStream(sink, i, forbidden("The access token has expired"));
            return max_tick_wait_ms;
        }
        if (def.authorize) |f| if (at >= st.next_auth_ms) {
            st.next_auth_ms = at +| self.options.reauthorize_ms;
            if (f(def.ctx, &s.who)) |pe| {
                self.endStream(sink, i, pe);
                return max_tick_wait_ms;
            }
        };
        const w = sink.writerFor(sink.ctx, st.peer) orelse return max_tick_wait_ms;
        var more = false;
        if (def.check == null) {
            more = (try self.pump(arena, s, w, at)).more;
        } else if (self.sendKept(st, w, at) and at >= st.next_check_ms) {
            // Not again at once when this one fails in some way.
            st.next_check_ms = at +| self.options.check_interval_ms;
            const age: ?u64 = if (st.floor_ms) |f| std.math.lossyCast(u64, wall -| f) else null;
            switch (try self.runCheck(arena, s.type, &s.who, st.cursor, @min(st.ask, self.options.default_poll_events), self.options.default_poll_events, age)) {
                .page => |page| try self.sendPage(arena, s, w, page, at),
                .refused => |pe| switch (pe.code) {
                    code.forbidden, code.not_found, code.unsupported => {
                        self.endStream(sink, i, pe);
                        return max_tick_wait_ms;
                    },
                    else => st.notice(w, try notifyError(arena, "error", st.id_json, pe), at),
                },
            }
        }
        if (at -| st.last_sent_ms >= st.heartbeat_ms)
            st.notice(w, try notify(arena, "heartbeat", .{ .cursor = try position(arena, s) }, st.id_json), at);
        if (st.stalled_ms) |since| {
            // A client that has made no room for a whole interval has gone, or
            // cannot keep up; it reconnects from its cursor.
            if (at -| since < st.heartbeat_ms) return 100;
            self.endStream(sink, i, null);
            return max_tick_wait_ms;
        }
        if (more) return 0;
        var due = st.last_sent_ms +| st.heartbeat_ms;
        if (def.check != null) due = @min(due, st.next_check_ms);
        if (def.authorize != null) due = @min(due, st.next_auth_ms);
        return @min(due -| at, if (st.expires_ms) |e| e -| wall else max_tick_wait_ms);
    }

    fn expireLeases(self: *Events, at: i64) void {
        var i: usize = self.subs.items.len;
        while (i > 0) {
            i -= 1;
            const s = self.subs.items[i];
            if (s.kind == .lease and at >= s.kind.lease.expires_ms) self.dropSub(i);
        }
    }

    // ── requests (called by `Server`) ───────────────────────────────────────

    /// A poll's answer; on the arena given to `answerPoll`.
    pub const Page = struct {
        /// `EventOccurrence` objects as JSON text.
        events: []const []const u8,
        cursor: []const u8,
        truncated: bool,
        has_more: bool,
        next_poll_ms: u32,

        /// The result's members.
        pub fn writeMembers(page: *const Page, jw: *std.json.Stringify) std.Io.Writer.Error!void {
            try jw.objectField("events");
            try jw.beginArray();
            for (page.events) |e| {
                try jw.beginWriteRaw();
                try jw.writer.writeAll(e);
                jw.endWriteRaw();
            }
            try jw.endArray();
            try jw.objectField("cursor");
            try jw.write(page.cursor);
            try jw.objectField("truncated");
            try jw.write(page.truncated);
            try jw.objectField("hasMore");
            try jw.write(page.has_more);
            try jw.objectField("nextPollMs");
            try jw.write(page.next_poll_ms);
        }
    };

    pub const PollAnswer = union(enum) { page: Page, refused: ProtocolError };

    /// Answer `events/poll`. For `Server`, not for applications.
    pub fn answerPoll(self: *Events, arena: std.mem.Allocator, params: ?Value, auth: ?*const root.AuthInfo) error{OutOfMemory}!PollAnswer {
        const at = self.timeOf(.steady);
        var req = switch (try self.admit(arena, params, .poll, auth)) {
            .refused => |pe| return .{ .refused = pe },
            .ok => |r| r,
        };
        const t = req.type;
        var max_events: usize = self.options.default_poll_events;
        if (present(req.params.get("maxEvents"))) |v|
            max_events = std.math.lossyCast(usize, wholeNumber(v, 1) orelse return .{ .refused = invalidParams("Invalid maxEvents") });
        max_events = @min(max_events, self.options.max_poll_events);
        self.expireLeases(at);
        var next_cap: u32 = std.math.maxInt(u32);
        if (t.def.hasHooks()) {
            if (try self.holdLease(arena, &req, at)) |pe| return .{ .refused = pe };
            next_cap = self.options.lease_ms / 2;
        }

        var out: std.ArrayList([]const u8) = .empty;
        if (t.def.check != null) {
            const got = switch (try self.runCheck(arena, t, &req.who, req.cursor, max_events, max_events, req.max_age_ms)) {
                .refused => |pe| return .{ .refused = pe },
                .page => |p| p,
            };
            for (got.events) |o| try out.append(arena, try occurrence(arena, t.def.name, o, null));
            return .{ .page = .{ .events = out.items, .cursor = got.cursor, .truncated = got.truncated, .has_more = got.has_more, .next_poll_ms = @min(next_cap, got.next_poll_ms orelse self.options.next_poll_ms) } };
        }
        const start = self.startAt(t, req.cursor, req.max_age_ms, at);
        var seq = start.seq;
        // A cursor this ring never gave tells nothing about what the client
        // has: it gets a position now and the events on its next poll.
        if (start.known) {
            var bytes: usize = 0;
            while (seq < t.last() and out.items.len < max_events and bytes < self.options.max_poll_bytes) {
                const o = try self.selected(arena, t, &req.who, t.after(seq));
                seq += 1;
                const text = try occurrence(arena, t.def.name, o orelse continue, null);
                bytes += text.len;
                try out.append(arena, text);
            }
        }
        return .{ .page = .{ .events = out.items, .cursor = try cursorText(arena, t, seq), .truncated = start.truncated, .has_more = seq < t.last(), .next_poll_ms = @min(next_cap, self.options.next_poll_ms) } };
    }

    /// Answer `events/stream`: null = the stream is open, its first
    /// notifications are on `out`, and the request stays unanswered until it
    /// ends; otherwise the refusal. For `Server`, not for applications.
    // secret-api-ok: `Event.key` is a routing key for `EventType.select`, no cryptographic one.
    pub fn openStream(self: *Events, arena: std.mem.Allocator, out: *std.Io.Writer, id_json: []const u8, params: ?Value, peer: u64, auth: ?*const root.AuthInfo) error{ OutOfMemory, WriteFailed }!?ProtocolError {
        const at = self.timeOf(.steady);
        const req = switch (try self.admit(arena, params, .push, auth)) {
            .refused => |pe| return pe,
            .ok => |r| r,
        };
        const longest = @max(self.options.heartbeat_ms, min_heartbeat_ms);
        var grant: u32 = longest;
        if (present(req.params.get("heartbeatMs"))) |v|
            grant = @intCast(std.math.clamp(wholeNumber(v, 1) orelse return invalidParams("Invalid heartbeatMs"), min_heartbeat_ms, longest));
        // The id is on every notification: bounded, as a listen's is, and it
        // tells two open streams of one peer apart.
        if (id_json.len > 128) return invalidParams("Request id too long for a subscription");
        if (self.streamIndex(peer, id_json) != null) return .{ .code = root.error_code.invalid_request, .message = "Request id is in use by an open stream" };
        self.expireLeases(at);

        const s = switch (try self.newSub(arena, &req, .{ .stream = .{
            .peer = peer,
            .id_json = "",
            .heartbeat_ms = grant,
            .last_sent_ms = at,
            .next_auth_ms = at +| self.options.reauthorize_ms,
            .next_check_ms = at +| self.options.check_interval_ms,
        } })) {
            .refused => |pe| return pe,
            .ok => |s| s,
        };
        // Whatever fails from here on, the client has no open stream.
        errdefer self.dropSub(self.subs.items.len - 1);
        const st = &s.kind.stream;
        st.id_json = try s.arena.allocator().dupe(u8, id_json);
        if (auth) |a| if (a.expires_at) |sec| {
            st.expires_ms = sec *| std.time.ms_per_s;
        };

        if (req.type.def.check == null) {
            const start = self.startAt(req.type, req.cursor, req.max_age_ms, at);
            st.seq = start.seq;
            const cursor = try cursorText(arena, req.type, start.seq);
            if (!st.write(out, try activeLine(arena, st, cursor, start.truncated), at)) return error.WriteFailed;
            _ = try self.pump(arena, s, out, at);
        } else {
            const got = switch (try self.runCheck(arena, req.type, &req.who, req.cursor, self.options.default_poll_events, self.options.default_poll_events, req.max_age_ms)) {
                .refused => |pe| {
                    self.dropSub(self.subs.items.len - 1);
                    return pe;
                },
                .page => |p| p,
            };
            st.cursor = try self.gpa.dupe(u8, req.cursor orelse got.cursor);
            if (req.max_age_ms) |age| st.floor_ms = self.timeOf(.wall) -| std.math.lossyCast(i64, age);
            st.told_truncated = got.truncated;
            if (!st.write(out, try activeLine(arena, st, pageStart(st, got), got.truncated), at)) return error.WriteFailed;
            try self.sendPage(arena, s, out, got, at);
        }
        // `out` is the request's own response, not the transport's queue.
        if (st.stalled_ms != null) return error.WriteFailed;
        return null;
    }

    /// `notifications/cancelled` for an open stream: it ends without an answer.
    /// For `Server`.
    pub fn cancelStream(self: *Events, peer: u64, id_json: []const u8) bool {
        self.dropSub(self.streamIndex(peer, id_json) orelse return false);
        return true;
    }

    /// Drop one stream of `peer` and copy its request id (JSON text) into
    /// `buf`, for the final answer; null when none is left. For
    /// `Server.endSubscriptions`.
    // secret-api-ok: `Event.key` is a routing key for `EventType.select`, no cryptographic one.
    pub fn takeStream(self: *Events, peer: u64, buf: *[128]u8) ?[]const u8 {
        for (self.subs.items, 0..) |s, i| {
            if (s.kind != .stream or s.kind.stream.peer != peer) continue;
            const id = s.kind.stream.id_json;
            const copy = buf[0..id.len];
            @memcpy(copy, id);
            self.dropSub(i);
            return copy;
        }
        return null;
    }

    /// The peer has gone, and its streams with it. For `Server.forgetPeer`.
    // secret-api-ok: `Event.key` is a routing key for `EventType.select`, no cryptographic one.
    pub fn forgetPeer(self: *Events, peer: u64) void {
        var i: usize = self.subs.items.len;
        while (i > 0) {
            i -= 1;
            const s = self.subs.items[i];
            if (s.kind == .stream and s.kind.stream.peer == peer) self.dropSub(i);
        }
    }

    /// The `events` member of `events/list` for the types `start..end`, without
    /// those that offer nothing here. For `Server`.
    // secret-api-ok: `Event.key` is a routing key for `EventType.select`, no cryptographic one.
    pub fn writeTypes(self: *const Events, jw: *std.json.Stringify, start: usize, end: usize) std.Io.Writer.Error!void {
        const push = self.offersPush();
        try jw.objectField("events");
        try jw.beginArray();
        for (self.types.items[start..end]) |t| {
            const d = &t.def;
            if (!d.poll and !(d.push and push)) continue;
            try jw.beginObject();
            try jw.objectField("name");
            try jw.write(d.name);
            if (d.title) |x| {
                try jw.objectField("title");
                try jw.write(x);
            }
            try jw.objectField("description");
            try jw.write(d.description);
            try jw.objectField("delivery");
            try jw.beginArray();
            if (d.poll) try jw.write("poll");
            if (d.push and push) try jw.write("push");
            try jw.endArray();
            try writeRawMember(jw, "inputSchema", d.input_schema);
            try writeRawMember(jw, "payloadSchema", d.payload_schema);
            if (d.meta_json.len != 0) try writeRawMember(jw, "_meta", d.meta_json);
            try jw.endObject();
        }
        try jw.endArray();
    }

    // ── inside ──────────────────────────────────────────────────────────────

    fn timeOf(self: *const Events, which: Clock.Which) i64 {
        if (self.options.clock) |c| return c.now(c.ctx, which);
        const clock: std.Io.Clock = switch (which) {
            .wall => .real,
            .steady => .boot, // the leases of a machine that slept have run out
        };
        return clock.now(self.io).toMilliseconds();
    }

    fn offersPush(self: *const Events) bool {
        const s = self.server orelse return false;
        return s.push;
    }

    const Request = struct {
        type: *Type,
        who: Subscriber,
        params: std.json.ObjectMap,
        /// `arguments` as canonical JSON.
        canonical: []const u8,
        cursor: ?[]const u8,
        max_age_ms: ?u64,
    };

    /// What poll and stream check alike, before any state exists.
    fn admit(self: *Events, arena: std.mem.Allocator, params_opt: ?Value, mode: Mode, auth: ?*const root.AuthInfo) error{OutOfMemory}!union(enum) { ok: Request, refused: ProtocolError } {
        const params = params_opt orelse return .{ .refused = invalidParams("Missing params") };
        if (params != .object) return .{ .refused = invalidParams("Invalid params") };
        const p = params.object;
        const name = p.get("name") orelse return .{ .refused = invalidParams("Missing name") };
        if (name != .string) return .{ .refused = invalidParams("Invalid name") };
        const t = self.findType(name.string) orelse
            return .{ .refused = .{ .code = code.not_found, .message = "Unknown event type", .data_json = "{\"kind\":\"event\"}" } };
        switch (mode) {
            .poll => if (!t.def.poll) return .{ .refused = unsupportedMode("This event type does not offer poll delivery", "poll") },
            .push => if (!t.def.push or !self.offersPush()) return .{ .refused = unsupportedMode("This event type does not offer push delivery", "push") },
        }
        const args = present(p.get("arguments")) orelse Value{ .object = .empty };
        if (args != .object) return .{ .refused = invalidParams("Invalid arguments") };
        var fw: std.Io.Writer = .fixed(try arena.alloc(u8, self.options.max_arguments_bytes));
        writeCanonical(arena, &fw, args) catch |e| switch (e) {
            error.OutOfMemory => return error.OutOfMemory,
            error.WriteFailed => return .{ .refused = invalidParams("The arguments are too long") },
        };
        if (t.input) |*schema| if (try schema.validate(arena, args)) |f| {
            return .{ .refused = invalidParams(try arena.print("Invalid arguments: {s}{s}{s}", .{ f.pointer, if (f.pointer.len != 0) ": " else "", f.message })) };
        };
        var cursor: ?[]const u8 = null;
        if (present(p.get("cursor"))) |c| switch (c) {
            .string => |x| cursor = x,
            else => return .{ .refused = invalidParams("Invalid cursor") },
        };
        // A checked type's streams keep it, and no check gave a longer one.
        if (cursor) |c| if (c.len > max_cursor_len) return .{ .refused = invalidParams("Invalid cursor") };
        var max_age: ?u64 = null;
        if (present(p.get("maxAgeMs"))) |v|
            max_age = wholeNumber(v, 0) orelse return .{ .refused = invalidParams("Invalid maxAgeMs") };
        const principal = try self.options.principal(arena, auth);
        if (principal) |x| if (x.len > max_principal_len) return .{ .refused = forbidden("Principal too long") };
        const who: Subscriber = .{ .id = 0, .name = t.def.name, .mode = mode, .principal = principal, .arguments = args, .auth = auth };
        if (t.def.authorize) |f| if (f(t.def.ctx, &who)) |pe| return .{ .refused = pe };
        return .{
            .ok = .{
                .type = t,
                .who = who,
                .params = p,
                .canonical = fw.buffered(),
                .cursor = cursor,
                // Without a cursor there is nothing to replay.
                .max_age_ms = if (cursor == null) null else max_age,
            },
        };
    }

    /// Keep or begin the lease of this poll; the refusal, or null.
    fn holdLease(self: *Events, arena: std.mem.Allocator, req: *Request, at: i64) error{OutOfMemory}!?ProtocolError {
        const expires = at +| self.options.lease_ms;
        for (self.subs.items, 0..) |s, i| {
            if (s.kind != .lease or s.type != req.type or !std.mem.eql(u8, s.canonical, req.canonical) or
                !samePrincipal(s.who.principal, req.who.principal)) continue;
            if (s.kind.lease.terminated) |pe| {
                // Told once; the poll after this one is a new subscription.
                const copy = try copyError(arena, pe);
                self.dropSub(i);
                return copy;
            }
            s.kind.lease.expires_ms = expires;
            req.who.id = s.who.id;
            return null;
        }
        switch (try self.newSub(arena, req, .{ .lease = .{ .expires_ms = expires } })) {
            .refused => |pe| return pe,
            .ok => |s| req.who.id = s.who.id,
        }
        return null;
    }

    /// A new subscription, as the last of `subs`, with its `on_subscribe` run.
    fn newSub(self: *Events, arena: std.mem.Allocator, req: *const Request, kind: @FieldType(Sub, "kind")) error{OutOfMemory}!union(enum) { ok: *Sub, refused: ProtocolError } {
        const o = &self.options;
        if (self.subs.items.len >= o.max_subscriptions) return .{ .refused = .{
            .code = code.resource_exhausted,
            .message = "Too many subscriptions",
            .data_json = try arena.print("{{\"limit\":\"subscriptions\",\"max\":{d}}}", .{o.max_subscriptions}),
        } };
        var same: usize = 0;
        for (self.subs.items) |x| same += @intFromBool(samePrincipal(x.who.principal, req.who.principal));
        if (same >= o.max_per_principal) return .{ .refused = .{
            .code = code.resource_exhausted,
            .message = "Too many subscriptions for this principal",
            .data_json = try arena.print("{{\"limit\":\"subscriptionsPerPrincipal\",\"max\":{d}}}", .{o.max_per_principal}),
        } };

        try self.subs.ensureUnusedCapacity(self.gpa, 1);
        const s = try self.gpa.create(Sub);
        s.* = .{ .arena = .init(self.gpa), .type = req.type, .who = req.who, .canonical = "", .kind = kind };
        errdefer s.destroy(self.gpa);
        const a = s.arena.allocator();
        s.canonical = try a.dupe(u8, req.canonical);
        s.who.id = self.next_id;
        if (req.who.principal) |x| s.who.principal = try a.dupe(u8, x);
        // The request's own value goes with the request.
        s.who.arguments = std.json.parseFromSliceLeaky(Value, a, s.canonical, .{}) catch |e| switch (e) {
            error.OutOfMemory => return error.OutOfMemory,
            else => unreachable, // written by `writeCanonical`
        };
        const def = &req.type.def;
        if (def.on_subscribe) |f| if (f(def.ctx, &s.who)) |pe| {
            s.destroy(self.gpa);
            return .{ .refused = pe };
        };
        s.live = true;
        s.who.auth = null;
        self.next_id += 1;
        self.subs.appendAssumeCapacity(s);
        return .{ .ok = s };
    }

    fn streamIndex(self: *const Events, peer: u64, id_json: []const u8) ?usize {
        for (self.subs.items, 0..) |s, i| {
            if (s.kind == .stream and s.kind.stream.peer == peer and std.mem.eql(u8, s.kind.stream.id_json, id_json)) return i;
        }
        return null;
    }

    fn unsubscribe(s: *Sub) void {
        if (!s.live) return;
        s.live = false;
        if (s.type.def.on_unsubscribe) |f| f(s.type.def.ctx, &s.who);
    }

    /// Forget `subs[i]`; the last one takes its place.
    fn dropSub(self: *Events, i: usize) void {
        const s = self.subs.swapRemove(i);
        unsubscribe(s);
        s.destroy(self.gpa);
    }

    /// End a stream from this side: `terminated` when there is a reason to
    /// give, then the answer its request was waiting for. The transport gets
    /// them together and keeps them until the client has them (`PushSink.end`).
    /// Out of memory they are lost: the stream ends without a word.
    fn endStream(self: *Events, sink: root.PushSink, i: usize, reason: ?ProtocolError) void {
        const st = &self.subs.items[i].kind.stream;
        const peer = st.peer;
        var scratch: std.heap.ArenaAllocator = .init(self.gpa);
        defer scratch.deinit();
        const last = self.lastLines(scratch.allocator(), st.id_json, reason) catch "";
        self.dropSub(i);
        if (sink.end) |f| return f(sink.ctx, peer, last);
        const w = sink.writerFor(sink.ctx, peer) orelse return;
        w.writeAll(last) catch return;
        w.flush() catch {};
    }

    fn lastLines(self: *const Events, arena: std.mem.Allocator, id_json: []const u8, reason: ?ProtocolError) error{OutOfMemory}![]const u8 {
        var aw: std.Io.Writer.Allocating = .init(arena);
        if (reason) |pe| aw.writer.writeAll(try notifyError(arena, "terminated", id_json, pe)) catch return error.OutOfMemory;
        if (self.server) |server| server.writeStreamClose(&aw.writer, id_json) catch return error.OutOfMemory;
        return aw.written();
    }

    /// Where a subscription begins in the ring.
    const Start = struct {
        seq: u64,
        truncated: bool,
        /// False: the client's cursor is not one of this ring.
        known: bool = true,
    };

    fn startAt(self: *Events, t: *Type, cursor: ?[]const u8, max_age_ms: ?u64, at: i64) Start {
        self.evict(t, at);
        const text = cursor orelse return .{ .seq = t.last(), .truncated = false };
        var start: Start = .{ .seq = t.evicted, .truncated = true };
        if (parseCursor(t, text)) |seq| {
            if (seq >= t.evicted) start = .{ .seq = seq, .truncated = false };
        } else start.known = false;
        if (max_age_ms) |age| {
            const floor = at -| std.math.lossyCast(i64, age);
            while (start.seq < t.last() and t.after(start.seq).at_ms < floor) {
                start.seq += 1;
                start.truncated = true;
            }
        }
        return start;
    }

    const Pumped = struct {
        /// The newest event was written (not passed over by `select`).
        wrote_last: bool = false,
        /// There is more to write, and room for it as far as is known.
        more: bool = false,
    };

    /// Write what an emit-fed stream has not had yet, about a page of it.
    fn pump(self: *Events, arena: std.mem.Allocator, s: *Sub, w: *std.Io.Writer, at: i64) error{OutOfMemory}!Pumped {
        const t = s.type;
        const st = &s.kind.stream;
        if (st.seq < t.evicted) {
            // It fell behind further than the ring reaches.
            if (!st.write(w, try activeLine(arena, st, try cursorText(arena, t, t.evicted), true), at)) return .{};
            st.seq = t.evicted;
        }
        var done: Pumped = .{};
        var bytes: usize = 0;
        while (st.seq < t.last()) {
            if (bytes >= stream_page_bytes) return .{ .more = true };
            self.work += event_work;
            if (try self.selected(arena, t, &s.who, t.after(st.seq))) |o| {
                const line = try eventLine(arena, t.def.name, o, try cursorText(arena, t, st.seq + 1), st.id_json);
                self.work += line.len;
                if (!st.write(w, line, at)) return .{};
                bytes += line.len;
                done.wrote_last = st.seq + 1 == t.last();
            }
            st.seq += 1;
        }
        st.caughtUp();
        return done;
    }

    /// Write a check's events to a stream, about `stream_page_bytes` of them.
    /// Each carries the cursor the page began at, the last one the cursor after
    /// it, so a client that reconnects in between gets the page again and drops
    /// what it has by `eventId`.
    ///
    /// When only a part went out, the next check is asked for that part, which
    /// moves the cursor past it, and the ones after it for as many events: what
    /// is read from the application stays in proportion to what is sent.
    fn sendPage(self: *Events, arena: std.mem.Allocator, s: *Sub, w: *std.Io.Writer, page: Checked, at: i64) error{OutOfMemory}!void {
        const st = &s.kind.stream;
        if (page.truncated and !st.told_truncated) {
            const line = try activeLine(arena, st, pageStart(st, page), true);
            if (!st.write(w, line, at)) return self.keepLine(st, line, "", at);
        }
        st.told_truncated = page.truncated;
        var from: usize = 0;
        if (st.sent_id.len != 0) for (page.events, 1..) |o, k| {
            if (std.mem.eql(u8, o.id, st.sent_id)) from = k;
        };
        if (st.sent_id.len != 0 and from == 0 and page.has_more and st.ask < self.options.default_poll_events) {
            // The page ends before what was sent of the one before it: an
            // upstream with coarse cursors cuts elsewhere when more has come.
            st.next_check_ms = at;
            st.ask *|= 2;
            return;
        }
        var bytes: usize = 0;
        for (page.events[from..], from + 1..) |o, k| {
            if (bytes >= stream_page_bytes) {
                st.ask = page.events[k - 2].nth;
                st.next_check_ms = at;
                return;
            }
            const cursor = if (k == page.events.len) page.cursor else st.cursor;
            const line = try eventLine(arena, s.type.def.name, o, cursor, st.id_json);
            // Before the write: once an event is sent, that must not get lost.
            const sent_id = try self.gpa.dupe(u8, o.id);
            self.work += line.len;
            if (!st.write(w, line, at)) {
                self.gpa.free(sent_id);
                st.ask = o.nth;
                return self.keepLine(st, line, o.id, at);
            }
            self.gpa.free(st.sent_id);
            st.sent_id = sent_id;
            bytes += line.len;
        }
        st.caughtUp();
        const moved = !std.mem.eql(u8, st.cursor, page.cursor);
        if (moved) {
            const next = try self.gpa.dupe(u8, page.cursor);
            self.gpa.free(st.cursor);
            st.cursor = next;
            self.gpa.free(st.sent_id);
            st.sent_id = &.{};
        }
        if (!page.has_more) {
            st.floor_ms = null;
        } else if (moved) {
            st.next_check_ms = at;
            if (from == 0 and bytes < stream_page_bytes / 2) st.ask = @min(st.ask, self.options.default_poll_events) *| 2;
        } else if (st.ask < self.options.default_poll_events) {
            // This upstream's cursor cannot stand between the events asked for.
            st.next_check_ms = at;
            st.ask *|= 2;
        }
    }

    /// Keep the line the transport had no room for: it is what goes out next,
    /// and needs no check. Out of memory the page is read again, soon.
    fn keepLine(self: *Events, st: *Stream, line: []const u8, id: []const u8, at: i64) void {
        st.next_check_ms = at +| @min(1000, self.options.check_interval_ms);
        const own = self.gpa.dupe(u8, line) catch return;
        const own_id = self.gpa.dupe(u8, id) catch return self.gpa.free(own);
        st.kept = .{ .line = own, .id = own_id };
    }

    /// Whether nothing waits for room any more.
    fn sendKept(self: *Events, st: *Stream, w: *std.Io.Writer, at: i64) bool {
        const k = st.kept orelse return true;
        self.work += k.line.len;
        if (!st.write(w, k.line, at)) return false;
        if (k.id.len == 0) {
            st.told_truncated = true;
        } else {
            std.mem.swap([]u8, &st.sent_id, &st.kept.?.id);
        }
        st.dropKept(self.gpa);
        st.next_check_ms = at;
        return true;
    }

    /// The position a client has before it reads the page's events.
    fn pageStart(st: *const Stream, page: Checked) []const u8 {
        return if (page.events.len == 0) page.cursor else st.cursor;
    }

    /// What a check found, checked in turn.
    const Checked = struct {
        events: []const Occurrence,
        cursor: []const u8,
        truncated: bool,
        has_more: bool,
        next_poll_ms: ?u32,
    };

    /// `max_events` is what the hook is told, more than `limit` is an error. They
    /// differ for a stream that asks for a part of a page (`Stream.ask`): a hook
    /// with pages of one size, no larger than `Options.default_poll_events`, must
    /// not fail only once a client is slow.
    fn runCheck(self: *Events, arena: std.mem.Allocator, t: *Type, who: *const Subscriber, cursor: ?[]const u8, max_events: usize, limit: usize, max_age_ms: ?u64) error{OutOfMemory}!union(enum) { page: Checked, refused: ProtocolError } {
        var c: Check = .{ .arena = arena, .subscriber = who, .cursor = cursor, .max_events = max_events, .max_age_ms = max_age_ms };
        const ok = t.def.check.?(t.def.ctx, &c);
        self.work += check_work;
        for (c.events.items) |ev| self.work += event_work + ev.data.len + ev.meta_json.len;
        if (c.failure) |pe| return .{ .refused = pe };
        if (!ok) return .{ .refused = internalError("Event check failed") };
        if (c.next.len == 0 or c.next.len > max_cursor_len or !std.unicode.utf8ValidateSlice(c.next))
            return .{ .refused = internalError("Event check returned no valid cursor") };
        // "Start from now": a position and no events.
        if (cursor == null) return .{ .page = .{ .events = &.{}, .cursor = c.next, .truncated = false, .has_more = false, .next_poll_ms = c.next_poll_ms } };
        if (c.events.items.len > limit) return .{ .refused = internalError("Event check returned too many events") };
        const floor: i64 = if (max_age_ms) |age| self.timeOf(.wall) -| std.math.lossyCast(i64, age) else std.math.minInt(i64);
        var kept: std.ArrayList(Occurrence) = .empty;
        var truncated = c.truncated;
        for (c.events.items, 1..) |ev, nth| {
            var o = self.checkEvent(arena, t, ev) catch |e| {
                self.complain(t, switch (e) {
                    error.OutOfMemory => return error.OutOfMemory,
                    error.InvalidEvent => .invalid,
                    error.PayloadMismatch => .schema,
                    error.EventTooLarge => .too_large,
                });
                continue;
            };
            if (o.id.len == 0) {
                self.complain(t, .invalid);
            } else if (o.time_ms < floor) {
                truncated = true;
            } else {
                o.nth = nth;
                try kept.append(arena, o);
            }
        }
        return .{ .page = .{ .events = kept.items, .cursor = c.next, .truncated = truncated, .has_more = c.has_more, .next_poll_ms = c.next_poll_ms } };
    }

    fn complain(self: *const Events, t: *const Type, problem: Problem) void {
        if (self.options.report) |f| f(self.options.report_ctx, t.def.name, problem);
    }

    /// An event as it goes to one subscriber, or null when it does not.
    fn selected(self: *Events, arena: std.mem.Allocator, t: *const Type, who: *const Subscriber, e: *const Entry) error{OutOfMemory}!?Occurrence {
        const whole: Occurrence = .{ .id = e.id, .time_ms = e.time_ms, .data = e.data, .meta_json = e.meta_json };
        const f = t.def.select orelse return whole;
        var ev: Event = .{ .id = e.id, .time_ms = e.time_ms, .data = e.data, .meta_json = e.meta_json, .key = e.key };
        if (!f(t.def.ctx, arena, who, &ev)) return null;
        if (ev.data.ptr == e.data.ptr and ev.data.len == e.data.len and ev.meta_json.ptr == e.meta_json.ptr and ev.meta_json.len == e.meta_json.len) return whole;
        return self.checkEvent(arena, t, .{ .id = e.id, .time_ms = e.time_ms, .data = ev.data, .meta_json = ev.meta_json }) catch |x| {
            self.complain(t, switch (x) {
                error.OutOfMemory => return error.OutOfMemory,
                error.InvalidEvent => .invalid,
                error.PayloadMismatch => .schema,
                error.EventTooLarge => .too_large,
            });
            return null;
        };
    }

    /// An event the application made, checked and in compact JSON.
    fn checkEvent(self: *const Events, arena: std.mem.Allocator, t: *const Type, ev: Event) error{ OutOfMemory, InvalidEvent, PayloadMismatch, EventTooLarge }!Occurrence {
        if (ev.id.len > max_event_id_len or !std.unicode.utf8ValidateSlice(ev.id)) return error.InvalidEvent;
        const time_ms = ev.time_ms orelse self.timeOf(.wall);
        if (time_ms < min_time_ms or time_ms > max_time_ms) return error.InvalidEvent;
        const limit = self.options.max_event_bytes;
        if (ev.data.len +| ev.meta_json.len +| ev.key.len > limit) return error.EventTooLarge;
        const data = (try jsonObject(arena, ev.data)) orelse return error.InvalidEvent;
        if (t.payload) |*schema| if (try schema.validate(arena, data)) |_| return error.PayloadMismatch;
        var o: Occurrence = .{ .id = ev.id, .time_ms = time_ms, .data = try std.json.Stringify.valueAlloc(arena, data, .{}), .meta_json = "" };
        if (ev.meta_json.len != 0) {
            const meta = (try jsonObject(arena, ev.meta_json)) orelse return error.InvalidEvent;
            if (meta.object.contains(root.meta_key.subscription_id)) return error.InvalidEvent;
            if (meta.object.count() != 0) o.meta_json = try std.json.Stringify.valueAlloc(arena, meta, .{});
        }
        // A number may be written longer than it came.
        if (o.data.len + o.meta_json.len + ev.key.len > limit) return error.EventTooLarge;
        return o;
    }
};

/// Whether the `extensions` object `text` ("" = none) declares this extension.
/// For `Server`.
pub fn declaredIn(gpa: std.mem.Allocator, text: []const u8) error{OutOfMemory}!bool {
    if (text.len == 0) return false;
    const parsed = std.json.parseFromSlice(Value, gpa, text, .{}) catch |e| switch (e) {
        error.OutOfMemory => return error.OutOfMemory,
        else => return false,
    };
    defer parsed.deinit();
    return parsed.value == .object and parsed.value.object.contains(extension_id);
}

fn samePrincipal(a: ?[]const u8, b: ?[]const u8) bool {
    return std.mem.eql(u8, a orelse return b == null, b orelse return false);
}

fn copyError(a: std.mem.Allocator, pe: ProtocolError) error{OutOfMemory}!ProtocolError {
    return .{ .code = pe.code, .message = try a.dupe(u8, pe.message), .data_json = try a.dupe(u8, pe.data_json), .wrap_data = try a.dupe(u8, pe.wrap_data) };
}

fn present(v: ?Value) ?Value {
    const x = v orelse return null;
    return if (x == .null) null else x;
}

/// A JSON number that is a whole one, however written (`5`, `5.0`), at least `min`.
fn wholeNumber(v: Value, min: u64) ?u64 {
    const n: u64 = switch (v) {
        .integer => |i| std.math.cast(u64, i) orelse return null,
        .float => |f| if (f >= 0 and f < 0x1p63 and @trunc(f) == f) @intFromFloat(f) else return null,
        else => return null,
    };
    return if (n < min) null else n;
}

// ── JSON ────────────────────────────────────────────────────────────────────

/// `text` parsed, or null when it is not one JSON object within the module's bounds.
fn jsonObject(arena: std.mem.Allocator, text: []const u8) error{OutOfMemory}!?Value {
    if (!root.jsonDepthOk(text) or !root.jsonMembersOk(text, jsontext.default_max_members)) return null;
    const v = std.json.parseFromSliceLeaky(Value, arena, text, .{}) catch |e| switch (e) {
        error.OutOfMemory => return error.OutOfMemory,
        else => return null,
    };
    return if (v == .object) v else null;
}

fn schemaObject(arena: std.mem.Allocator, text: []const u8) error{ OutOfMemory, InvalidSchema }!Value {
    return (try jsonObject(arena, text)) orelse error.InvalidSchema;
}

fn compileSchema(arena: std.mem.Allocator, v: Value) error{OutOfMemory}!?root.schema_check.Schema {
    return root.schema_check.Schema.compile(arena, v) catch |e| switch (e) {
        error.OutOfMemory => return error.OutOfMemory,
        else => null, // outside its subset: not checked, as a tool's
    };
}

fn writeRawMember(jw: *std.json.Stringify, name: []const u8, text: []const u8) std.Io.Writer.Error!void {
    try jw.objectField(name);
    try jw.beginWriteRaw();
    try jw.writer.writeAll(text);
    jw.endWriteRaw();
}

/// JSON with the members of every object in byte order. `v` came through
/// `Server.handleMessage`, which bounds its depth.
fn writeCanonical(arena: std.mem.Allocator, w: *std.Io.Writer, v: Value) error{ OutOfMemory, WriteFailed }!void {
    switch (v) {
        .object => |o| {
            const names = try arena.dupe([]const u8, o.keys());
            std.mem.sort([]const u8, names, {}, struct {
                fn less(_: void, a: []const u8, b: []const u8) bool {
                    return std.mem.lessThan(u8, a, b);
                }
            }.less);
            try w.writeByte('{');
            for (names, 0..) |n, i| {
                if (i != 0) try w.writeByte(',');
                try std.json.Stringify.encodeJsonString(n, .{}, w);
                try w.writeByte(':');
                try writeCanonical(arena, w, o.get(n).?);
            }
            try w.writeByte('}');
        },
        .array => |a| {
            try w.writeByte('[');
            for (a.items, 0..) |x, i| {
                if (i != 0) try w.writeByte(',');
                try writeCanonical(arena, w, x);
            }
            try w.writeByte(']');
        },
        else => try std.json.Stringify.value(v, .{}, w),
    }
}

// ── cursors ─────────────────────────────────────────────────────────────────

fn cursorText(arena: std.mem.Allocator, t: *const Type, seq: u64) error{OutOfMemory}![]const u8 {
    return arena.print("e{x:0>16}.{d}", .{ t.epoch, seq });
}

fn parseCursor(t: *const Type, text: []const u8) ?u64 {
    if (text.len < 19 or text.len > 38 or text[0] != 'e' or text[17] != '.') return null;
    for (text[1..17]) |c| if (!std.ascii.isHex(c)) return null;
    for (text[18..]) |c| if (!std.ascii.isDigit(c)) return null;
    if ((std.fmt.parseInt(u64, text[1..17], 16) catch return null) != t.epoch) return null;
    const seq = std.fmt.parseInt(u64, text[18..], 10) catch return null;
    return if (seq > t.last()) null else seq;
}

/// Where a stream is: every event before it was sent, or was not for it.
fn position(arena: std.mem.Allocator, s: *const Sub) error{OutOfMemory}![]const u8 {
    const st = &s.kind.stream;
    return if (s.type.def.check != null) st.cursor else cursorText(arena, s.type, st.seq);
}

// ── the lines ───────────────────────────────────────────────────────────────

const Occurrence = struct {
    id: []const u8,
    time_ms: i64,
    data: []const u8,
    meta_json: []const u8,
    /// From a check: which of its events this was, counted from 1.
    nth: usize = 0,
};

/// On a stream, an event also has its cursor and its subscription.
const OnStream = struct { cursor: []const u8, id_json: []const u8 };

/// An `EventOccurrence`.
fn writeOccurrence(w: *std.Io.Writer, name: []const u8, o: Occurrence, on: ?OnStream) std.Io.Writer.Error!void {
    try w.writeAll("{\"eventId\":");
    try std.json.Stringify.encodeJsonString(o.id, .{}, w);
    try w.writeAll(",\"name\":");
    try std.json.Stringify.encodeJsonString(name, .{}, w);
    try w.writeAll(",\"timestamp\":\"");
    try writeTimestamp(w, o.time_ms);
    try w.writeAll("\",\"data\":");
    try w.writeAll(o.data);
    if (on) |x| {
        try w.writeAll(",\"cursor\":");
        try std.json.Stringify.encodeJsonString(x.cursor, .{}, w);
        try writeSubscription(w, x.id_json);
        if (o.meta_json.len != 0) {
            try w.writeByte(',');
            try w.writeAll(o.meta_json[1 .. o.meta_json.len - 1]); // an object, not empty
        }
        try w.writeByte('}');
    } else if (o.meta_json.len != 0) {
        try w.writeAll(",\"_meta\":");
        try w.writeAll(o.meta_json);
    }
    try w.writeByte('}');
}

/// `,"_meta":{"…/subscriptionId":<id>`, without the closing brace.
fn writeSubscription(w: *std.Io.Writer, id_json: []const u8) std.Io.Writer.Error!void {
    try w.writeAll(",\"_meta\":{\"" ++ root.meta_key.subscription_id ++ "\":");
    try w.writeAll(id_json);
}

fn occurrence(arena: std.mem.Allocator, name: []const u8, o: Occurrence, on: ?OnStream) error{OutOfMemory}![]const u8 {
    var aw: std.Io.Writer.Allocating = .init(arena);
    writeOccurrence(&aw.writer, name, o, on) catch return error.OutOfMemory;
    return aw.written();
}

const line_head = "{\"jsonrpc\":\"2.0\",\"method\":\"notifications/events/";

fn eventLine(arena: std.mem.Allocator, name: []const u8, o: Occurrence, cursor: []const u8, id_json: []const u8) error{OutOfMemory}![]const u8 {
    var aw: std.Io.Writer.Allocating = .init(arena);
    const w = &aw.writer;
    w.writeAll(line_head ++ "event\",\"params\":") catch return error.OutOfMemory;
    writeOccurrence(w, name, o, .{ .cursor = cursor, .id_json = id_json }) catch return error.OutOfMemory;
    w.writeAll("}\n") catch return error.OutOfMemory;
    return aw.written();
}

/// `notifications/events/<what>` with the members of `params` and the subscription.
fn notify(arena: std.mem.Allocator, comptime what: []const u8, params: anytype, id_json: []const u8) error{OutOfMemory}![]const u8 {
    const text = try std.json.Stringify.valueAlloc(arena, params, .{});
    var aw: std.Io.Writer.Allocating = .init(arena);
    const w = &aw.writer;
    w.writeAll(line_head ++ what ++ "\",\"params\":") catch return error.OutOfMemory;
    w.writeAll(text[0 .. text.len - 1]) catch return error.OutOfMemory;
    writeSubscription(w, id_json) catch return error.OutOfMemory;
    w.writeAll("}}}\n") catch return error.OutOfMemory;
    return aw.written();
}

fn activeLine(arena: std.mem.Allocator, st: *const Stream, cursor: []const u8, truncated: bool) error{OutOfMemory}![]const u8 {
    return notify(arena, "active", .{ .cursor = cursor, .truncated = truncated, .heartbeatMs = st.heartbeat_ms }, st.id_json);
}

/// `notifications/events/error` or `terminated`. A `data` that is not JSON is left out.
fn notifyError(arena: std.mem.Allocator, comptime what: []const u8, id_json: []const u8, pe: ProtocolError) error{OutOfMemory}![]const u8 {
    var data: ?Value = null;
    if (pe.data_json.len != 0 and root.jsonDepthOk(pe.data_json))
        data = std.json.parseFromSliceLeaky(Value, arena, pe.data_json, .{}) catch |e| switch (e) {
            error.OutOfMemory => return error.OutOfMemory,
            else => null,
        };
    if (data != null and pe.wrap_data.len != 0) {
        var o: std.json.ObjectMap = .empty;
        try o.put(arena, pe.wrap_data, data.?);
        data = .{ .object = o };
    }
    if (data) |d| return notify(arena, what, .{ .@"error" = .{ .code = pe.code, .message = pe.message, .data = d } }, id_json);
    return notify(arena, what, .{ .@"error" = .{ .code = pe.code, .message = pe.message } }, id_json);
}

const min_time_ms: i64 = -62_135_596_800_000; // 0001-01-01T00:00:00Z
const max_time_ms: i64 = 253_402_300_799_999; // 9999-12-31T23:59:59.999Z

/// RFC 3339 in UTC, with milliseconds when there are any.
fn writeTimestamp(w: *std.Io.Writer, ms: i64) std.Io.Writer.Error!void {
    const in_day: u64 = @intCast(@mod(ms, 86_400_000));
    // Days since 0000-03-01, in years that end with February.
    const days: u64 = @intCast(@divFloor(ms, 86_400_000) + 719_468);
    const era = days / 146_097;
    const doe = days % 146_097;
    const yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    const doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    const mp = (5 * doy + 2) / 153;
    const day = doy - (153 * mp + 2) / 5 + 1;
    const month = if (mp < 10) mp + 3 else mp - 9;
    const year = yoe + era * 400 + @intFromBool(month <= 2);
    try w.print("{d:0>4}-{d:0>2}-{d:0>2}T{d:0>2}:{d:0>2}:{d:0>2}", .{ year, month, day, in_day / 3_600_000, in_day / 60_000 % 60, in_day / 1000 % 60 });
    if (in_day % 1000 != 0) try w.print(".{d:0>3}", .{in_day % 1000});
    try w.writeByte('Z');
}

test {
    _ = @import("events_test.zig");
}
