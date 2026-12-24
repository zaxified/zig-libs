// SPDX-License-Identifier: MIT

//! A peer with valid keys and no manners: a client built from the codecs that does what a script
//! says and nothing else. It never retransmits, never acknowledges unless told to, never raises a
//! limit, and keeps a record of what the other end answered.
//!
//! It has the shape of a subject, so the rig runs it in the client's place with `client_app = false`.

const std = @import("std");
const quic_crypto = @import("quic-crypto");
const packet = @import("../packet.zig");
const packet_number = @import("../packet_number.zig");
const frame = @import("../frame.zig");
const api = @import("api.zig");
const net = @import("net.zig");
const trace = @import("trace.zig");

const Instant = api.Instant;
const Allocator = std.mem.Allocator;

pub const Space = enum { one_rtt, initial, handshake, zero_rtt };

pub const Send = struct {
    frames: []const frame.Frame = &.{},
    space: Space = .one_rtt,
    /// PADDING up to a datagram of this many octets.
    pad_to: u16 = 0,
    /// The packet number; null takes the next one.
    pn: ?u62 = null,
    /// Numbers to skip before this packet.
    skip: u62 = 0,
    /// Spoil the AEAD tag.
    bad_tag: bool = false,
};

/// Writes the frames of the `i`th packet of a flood into `out`; `scratch` is for their slices.
pub const Make = *const fn (i: u32, out: *[64]frame.Frame, scratch: *[256]u8) []const frame.Frame;

pub const Action = union(enum) {
    wait_us: u64,
    send: Send,
    flood: struct { times: u32, make: Make, skip: u62 = 0, pad_to: u16 = 0, bad_tag: bool = false, alternate_paths: bool = false },
    /// Octets as they are.
    raw: []const u8,
    /// Again the `k`th datagram sent so far, octet for octet.
    replay: u32,
    /// Send from the client's address number `path` from now on.
    move: u1,
    /// Acknowledge whatever arrives from now on.
    acknowledge: bool,
};

/// What the other end was seen to do.
pub const Observed = struct {
    datagrams: u64 = 0,
    octets: u64 = 0,
    /// The code of the first CONNECTION_CLOSE, and whether it was a transport error (0x1c).
    close_code: ?u62 = null,
    close_transport: bool = false,
    path_responses: u32 = 0,
    path_challenges: u32 = 0,
    /// Ranges in the largest ACK frame received.
    max_ack_ranges: u32 = 0,
    /// Datagrams of this peer's that left it.
    sent: u32 = 0,
};

/// The keys of a connection the adversary takes part in. The long-header ones beyond Initial only
/// when whoever made the connection gives them.
pub const Session = struct {
    keys: api.TraceKeys,
    handshake: ?*const quic_crypto.Keys = null,
    zero_rtt: ?*const quic_crypto.Keys = null,
};

pub const Script = struct {
    actions: []const Action,
    /// Fills the session for a run.
    session: *const fn (setup: api.Setup, out: *Session) void,
    observed: *Observed,
};

const Queued = struct { bytes: []u8, path: u1 };

pub const Adversary = struct {
    pub const caps: api.Caps = .{};

    gpa: Allocator,
    script: *const Script,
    session: Session,
    initial: quic_crypto.Keys,
    dcid: [8]u8,
    next_action: usize = 0,
    due: ?Instant,
    next_pn: [4]u62 = @splat(0),
    largest: ?u62 = null,
    path: u1 = 0,
    ack: bool = false,
    /// Ascending packet numbers received, merged.
    got: [64]frame.Range = undefined,
    ngot: usize = 0,
    queue: std.ArrayList(Queued) = .empty,
    head: usize = 0,
    /// Every datagram sent, for `replay`.
    history: std.ArrayList([]u8) = .empty,
    remote: api.Address,

    pub fn init(gpa: Allocator, setup: api.Setup) !Adversary {
        const script: *const Script = @ptrCast(@alignCast(setup.ctx.?));
        var a: Adversary = .{
            .gpa = gpa,
            .script = script,
            .session = undefined,
            .initial = undefined,
            .dcid = undefined,
            .due = setup.now,
            .remote = setup.remote,
        };
        a.session = .{ .keys = undefined };
        script.session(setup, &a.session);
        std.mem.writeInt(u64, &a.dcid, setup.seed, .big);
        var secrets: quic_crypto.InitialSecrets = undefined;
        quic_crypto.deriveInitialSecrets(&secrets, &a.dcid);
        try a.initial.initInto(.aes_128_gcm_sha256, .v1, &secrets.client_initial_secret);
        script.observed.* = .{};
        return a;
    }

    pub fn deinit(a: *Adversary) void {
        for (a.history.items) |b| a.gpa.free(b);
        a.history.deinit(a.gpa);
        a.queue.deinit(a.gpa);
    }

    pub fn event(_: *Adversary) ?api.Event {
        return null;
    }

    pub fn nextTimeout(a: *const Adversary) ?Instant {
        return a.due;
    }

    pub fn handleTimeout(a: *Adversary, now: Instant) void {
        // Out of memory ends the script; the expectation then fails.
        a.act(now) catch {
            a.due = null;
        };
    }

    fn act(a: *Adversary, now: Instant) !void {
        const actions = a.script.actions;
        while (a.next_action < actions.len) {
            const action = actions[a.next_action];
            a.next_action += 1;
            switch (action) {
                .wait_us => |us| {
                    a.due = now + us * 1000;
                    return;
                },
                .send => |s| try a.packetOf(s),
                .flood => |f| {
                    var frames: [64]frame.Frame = undefined;
                    var scratch: [256]u8 = undefined;
                    var i: u32 = 0;
                    while (i < f.times) : (i += 1) {
                        if (f.alternate_paths) a.path = @intCast(i & 1);
                        try a.packetOf(.{ .frames = f.make(i, &frames, &scratch), .skip = f.skip, .pad_to = f.pad_to, .bad_tag = f.bad_tag });
                    }
                },
                .raw => |bytes| try a.enqueue(bytes),
                .replay => |k| if (k < a.history.items.len) try a.enqueue(a.history.items[k]),
                .move => |p| a.path = p,
                .acknowledge => |on| a.ack = on,
            }
        }
        a.due = null;
    }

    fn enqueue(a: *Adversary, bytes: []const u8) !void {
        const copy = try a.gpa.dupe(u8, bytes);
        errdefer a.gpa.free(copy);
        try a.history.append(a.gpa, copy);
        try a.queue.append(a.gpa, .{ .bytes = copy, .path = a.path });
    }

    fn packetOf(a: *Adversary, s: Send) !void {
        var payload: [1452]u8 = undefined;
        var n: usize = 0;
        for (s.frames) |*f| n += try f.write(payload[n..]);
        const pn_space = &a.next_pn[@backingInt(s.space)];
        const pn = s.pn orelse pn_space.* + s.skip;
        pn_space.* = @max(pn_space.*, pn + 1);

        var out: [1500]u8 = undefined;
        const keys: *const quic_crypto.Keys = switch (s.space) {
            .one_rtt => &a.session.keys.client,
            .initial => &a.initial,
            .handshake => a.session.handshake orelse return error.NoKeys,
            .zero_rtt => a.session.zero_rtt orelse return error.NoKeys,
        };
        const dcid = a.dcid[0..a.session.keys.cid_len];
        const long = s.space != .one_rtt;
        const head = if (long) try packet.writeLong(&out, .{
            .version = .v1,
            .type = switch (s.space) {
                .initial => .initial,
                .handshake => .handshake,
                else => .zero_rtt,
            },
            .dcid = dcid,
            .scid = dcid,
            .pn = pn,
            .pn_len = 4,
        }) else try packet.writeShort(&out, .{ .dcid = dcid, .pn = pn, .pn_len = 4 });
        const want = @max(n, if (s.pad_to > head.len + 16) s.pad_to - head.len - 16 else 0);
        if (want > payload.len) return error.TooLong;
        @memset(payload[n..want], 0);
        n = want;
        if (long) try packet.setLength(&out, head, n + 16);
        const sealed = try keys.packet.seal(pn, out[0..head.len], payload[0..n], out[head.len..]);
        const total = head.len + sealed;
        if (s.bad_tag) out[total - 1] ^= 1;
        const mask = keys.header.mask(out[head.pn_offset + 4 ..][0..16]);
        try quic_crypto.headerprot.apply(out[0..total], if (long) .long else .short, head.pn_offset, 4, mask);
        try a.enqueue(out[0..total]);
    }

    pub fn transmit(a: *Adversary, _: Instant, out: []u8, _: u16) ?api.Transmit {
        if (a.head == a.queue.items.len) {
            a.queue.clearRetainingCapacity();
            a.head = 0;
            return null;
        }
        const q = a.queue.items[a.head];
        a.head += 1;
        a.script.observed.sent += 1;
        @memcpy(out[0..q.bytes.len], q.bytes);
        return .{ .local = net.client_local[q.path], .remote = a.remote, .ecn = .not_ect, .len = q.bytes.len, .segment_size = @intCast(q.bytes.len) };
    }

    pub fn receive(a: *Adversary, _: Instant, dgram: anytype) void {
        const seen = a.script.observed;
        seen.datagrams += 1;
        seen.octets += dgram.bytes.len;
        const p = packet.parse(dgram.bytes, .{ .short_dcid_len = a.session.keys.cid_len, .grease_bit = true }) catch return;
        const short = switch (p) {
            .short => |s| s,
            else => return,
        };
        var plain: [2048]u8 = undefined;
        if (short.bytes.len > plain.len) return;
        const got = trace.open(&a.session.keys.server, short, a.largest, &plain) orelse return;
        a.largest = @max(a.largest orelse 0, got.pn);
        var eliciting = false;
        var it = frame.Iterator.init(got.payload);
        while (it.next() catch return) |f| switch (f) {
            .padding => {},
            .ack => |ack| {
                var ranges = ack.ranges();
                var n: u32 = 0;
                while (ranges.next()) |_| n += 1;
                seen.max_ack_ranges = @max(seen.max_ack_ranges, n);
            },
            .connection_close => |c| if (seen.close_code == null) {
                seen.close_code = @backingInt(c.code);
                seen.close_transport = true;
            },
            .application_close => |c| if (seen.close_code == null) {
                seen.close_code = c.code;
            },
            .path_response => {
                seen.path_responses += 1;
                eliciting = true;
            },
            .path_challenge => {
                seen.path_challenges += 1;
                eliciting = true;
            },
            else => eliciting = true,
        };
        if (a.ack and eliciting) a.acknowledge(got.pn) catch {};
    }

    fn acknowledge(a: *Adversary, pn: u62) !void {
        // Highest first. A number that neither joins a range nor fits a new one is left out.
        var i: usize = 0;
        while (i < a.ngot and a.got[i].smallest > pn +| 1) i += 1;
        if (i < a.ngot and a.got[i].largest +| 1 >= pn) {
            a.got[i].largest = @max(a.got[i].largest, pn);
            a.got[i].smallest = @min(a.got[i].smallest, pn);
        } else if (a.ngot < a.got.len) {
            std.mem.copyBackwards(frame.Range, a.got[i + 1 .. a.ngot + 1], a.got[i..a.ngot]);
            a.got[i] = .{ .smallest = pn, .largest = pn };
            a.ngot += 1;
        }
        var payload: [600]u8 = undefined;
        const len = try frame.writeAck(&payload, 0, a.got[0..@min(a.ngot, 32)], null);
        const parsed = try frame.parse(payload[0..len]);
        try a.packetOf(.{ .frames = &.{parsed.frame} });
    }
};
