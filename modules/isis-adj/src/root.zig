// SPDX-License-Identifier: MIT
//! isis-adj — the IS-IS point-to-point adjacency state machine (ISO/IEC 10589
//! §8.2 + RFC 5303 three-way handshake): a pure, time-injected FSM that drives
//! one P2P neighbour Down → Initializing → Up from received IIH PDUs (decoded
//! by the sibling `isis` codec) and hold-timer expiry. No threads, no owned
//! timers, no sockets — the caller supplies `now` and the received PDUs and
//! acts on the emitted transitions/effects. `lan.zig` is the broadcast-circuit
//! counterpart (neighbour table, two-way check via IS Neighbours); the DIS
//! election itself is `isis-dis`.
//!
//! ## Layers
//! - `three_way` — the RFC 5303 Point-to-Point Three-Way Adjacency TLV (type
//!   240) codec. `isis` does not model 240 typed; it reaches us as a raw TLV and
//!   this file parses/emits its value with the same bounds-checked discipline.
//! - `fsm` — the `Adjacency` state machine itself: `start`/`stop`, `rxHello` /
//!   `rxHelloBytes`, `tick`, the hold/hello timing, and the `Effect` the caller
//!   acts on.
//!
//! ## Time-injection contract
//! The FSM never reads a clock. Every entry point that cares about time takes a
//! caller-supplied monotonic `now: Time` (abstract ticks in the caller's own
//! unit); `holding_time` and `hello_interval` are in that same unit. Given the
//! same `(event, now)` stream the FSM is fully deterministic — the same
//! transitions and effects, every run (a permanent test pins this).
//!
//! Provenance: clean-room from ISO/IEC 10589 §8.2 and RFC 5303; no third-party
//! implementation consulted. See /NOTICE (no entry required — public specs).

const std = @import("std");
const isis = @import("isis");

pub const meta = .{
    // The module catalog's one-line entry. This IS the source of truth:
    // README.md's table is rendered from it by `zig build gen-catalog`.
    .doc = "IS-IS point-to-point adjacency state machine (ISO 10589 §8.2 + RFC 5303) — pure time-injected FSM driving one P2P neighbour Down→Init→Up from IIH PDUs",
    // The catalog's Platform cell. Prose, because it carries nuance the
    // `platform` enum below cannot -- "any (packer: linux)", "amd64 asm +
    // portable fallback". Rendered by `gen-catalog` alongside `doc`.
    .platform_note = "any",
    .targets = .{.linux64},
    .platform = .any,
    .role = .util,
    .concurrency = .single_owner,
    .model_after = "ISO/IEC 10589 §8.2 P2P adjacency + RFC 5303 three-way handshake",
    .deps = .{"isis"},
};

pub const three_way = @import("three_way.zig");
pub const fsm = @import("fsm.zig");
pub const restart = @import("restart.zig");
pub const lan = @import("lan.zig");
pub const adj_sid = @import("adj_sid.zig");

// ── the most-used surface, re-exported ───────────────────────────────────────
pub const Adjacency = fsm.Adjacency;
pub const Config = fsm.Config;
pub const State = fsm.State;
pub const Effect = fsm.Effect;
pub const Transition = fsm.Transition;
pub const DownReason = fsm.DownReason;
pub const RejectReason = fsm.RejectReason;
pub const HelloFields = fsm.HelloFields;
pub const LanCircuit = lan.LanCircuit;
pub const Usage = fsm.Usage;
pub const HelloPadding = fsm.HelloPadding;
pub const Counters = fsm.Counters;
pub const Restart = fsm.Restart;
pub const AdjSid = fsm.AdjSid;
pub const addPadding = fsm.addPadding;
pub const RxHello = fsm.RxHello;
pub const Time = fsm.Time;
pub const SystemId = fsm.SystemId;
pub const buildHello = fsm.buildHello;

pub const ThreeWayState = three_way.ThreeWayState;
pub const ThreeWayTlv = three_way.ThreeWayTlv;

// ── integration tests: the whole pipeline against itself ─────────────────────

const testing = std.testing;
const sys_a: SystemId = .{ 0, 0, 0, 0, 0, 0xA };
const sys_b: SystemId = .{ 0, 0, 0, 0, 0, 0xB };

fn cfg(sid: SystemId, ext: u32) Config {
    return .{ .system_id = sid, .extended_local_circuit_id = ext, .hello_interval = 10 };
}

fn wire(buf: []u8, hf: HelloFields) []const u8 {
    return buildHello(buf, hf) catch unreachable;
}

// The core proof: two independent FSMs, each fed ONLY the other's serialized
// IIH bytes (full `isis` encode → `rxHelloBytes` decode round-trip), converge
// to Up on both with the exact transition sequence Down → Initializing → Up,
// and the three-way state on the wire progresses in lockstep.
test "mutual drive: A and B handshake Down->Init->Up on both" {
    var a = Adjacency.init(cfg(sys_a, 0xA1));
    var b = Adjacency.init(cfg(sys_b, 0xB1));

    var a_seq: [8]State = undefined;
    var an: usize = 0;
    var b_seq: [8]State = undefined;
    var bn: usize = 0;

    var abuf: [128]u8 = undefined;
    var bbuf: [128]u8 = undefined;

    // t = 0: both circuits come up and emit their first IIH (state Down, no
    // neighbour block — neither has heard the other yet).
    var wa = wire(&abuf, a.start(0).send_hello.?);
    var wb = wire(&bbuf, b.start(0).send_hello.?);
    a_seq[an] = a.currentState();
    an += 1;
    b_seq[bn] = b.currentState();
    bn += 1;

    var t: Time = 1;
    var round: usize = 0;
    while (round < 6 and !(a.currentState() == .up and b.currentState() == .up)) : (round += 1) {
        const ea = try a.rxHelloBytes(wb, t);
        const eb = try b.rxHelloBytes(wa, t);
        if (ea.transition) |tr| {
            a_seq[an] = tr.to;
            an += 1;
        }
        if (eb.transition) |tr| {
            b_seq[bn] = tr.to;
            bn += 1;
        }
        // Each side re-emits an IIH reflecting its new state (now carrying the
        // neighbour echo once it has heard the far end).
        wa = wire(&abuf, a.helloFields());
        wb = wire(&bbuf, b.helloFields());
        t += 1;
    }

    try testing.expectEqual(State.up, a.currentState());
    try testing.expectEqual(State.up, b.currentState());
    try testing.expectEqualSlices(State, &.{ .down, .initializing, .up }, a_seq[0..an]);
    try testing.expectEqualSlices(State, &.{ .down, .initializing, .up }, b_seq[0..bn]);

    // The last IIH each emitted advertises the Up wire-state and a full neighbour
    // echo — the completed handshake on the wire.
    try testing.expectEqual(ThreeWayState.up, a.helloFields().three_way.state);
    try testing.expect(a.helloFields().three_way.neighbor != null);
    try testing.expectEqual(sys_a, b.helloFields().three_way.neighbor.?.system_id);
}

test "determinism: the same (event, now) stream yields identical transitions" {
    const Run = struct {
        fn drive() [3]State {
            var a = Adjacency.init(cfg(sys_a, 0xA1));
            var b = Adjacency.init(cfg(sys_b, 0xB1));
            var abuf: [128]u8 = undefined;
            var bbuf: [128]u8 = undefined;
            var seq: [3]State = .{ .down, .down, .down };
            var wa = wire(&abuf, a.start(0).send_hello.?);
            var wb = wire(&bbuf, b.start(0).send_hello.?);
            seq[0] = a.currentState();
            var i: usize = 1;
            var t: Time = 1;
            while (i < 3) : (i += 1) {
                _ = a.rxHelloBytes(wb, t) catch unreachable;
                _ = b.rxHelloBytes(wa, t) catch unreachable;
                seq[i] = a.currentState();
                wa = wire(&abuf, a.helloFields());
                wb = wire(&bbuf, b.helloFields());
                t += 1;
            }
            return seq;
        }
    };
    try testing.expectEqual(Run.drive(), Run.drive());
    try testing.expectEqual([3]State{ .down, .initializing, .up }, Run.drive());
}

// Permanent positive control (CONVENTIONS/brief): deliberately break the
// three-way check by dropping `three_way_required`, feed the SAME half-open
// hello that the guard test proves keeps a correct FSM at Initializing, and
// show it wrongly reaches Up. If the guard in `rxHello` were removed, the
// three-way-guard unit test (`fsm.zig`) would see this Up and go RED — this
// test is what proves that guard has teeth.
test "positive control: without the three-way guard a half-open hello reaches Up" {
    // half-open hello: neighbour advertises a state + its ext id but NO neighbour
    // block — it has not confirmed hearing us.
    const half_open: RxHello = .{
        .source_id = sys_b,
        .holding_time = 30,
        .circuit_type = .level1_2,
        .local_circuit_id = 1,
        .three_way = .{ .state = .initializing, .extended_local_circuit_id = 0xB1 },
    };

    // Correct FSM (guard on): stays Initializing.
    var guarded = Adjacency.init(.{ .system_id = sys_a, .extended_local_circuit_id = 0xA1 });
    _ = guarded.start(0);
    _ = guarded.rxHello(half_open, 1);
    try testing.expectEqual(State.initializing, guarded.currentState());

    // Broken FSM (guard off): same input wrongly reaches Up.
    var broken = Adjacency.init(.{ .system_id = sys_a, .extended_local_circuit_id = 0xA1, .three_way_required = false });
    _ = broken.start(0);
    const e = broken.rxHello(half_open, 1);
    try testing.expectEqual(State.up, broken.currentState());
    try testing.expect(e.adjacency_up);
}

// ── External anchor: Wireshark 4.6.4 (sharkd, via scripts/gen/dissect.py) ────────
//
// Every vector below was produced by THIS module's own `buildHello`/`helloFields`
// (or, for the 11-octet case, hand-built to the RFC-legal shape Wireshark
// decodes) and fed through Wireshark's real IS-IS dissector — not hand-derived
// expected values. See `three_way.zig`'s file docs for the full reasoning on
// the 11-octet shape (a real bug this task found: the codec used to reject it
// as `BadLength`).

// Command:
//   scripts/gen/dissect.py --frame llc --fields '83 14 01 06 11 01 00 03 03 00 00
//   00 00 00 0a 00 1b 00 1b 03 f0 05 02 00 00 00 a1'
//
// Wireshark printed (trimmed to the load-bearing lines):
//   isis.type == 17 = ...1 0001 = PDU Type: P2P HELLO (17)
//   isis.hello.circuit_type == 0x03 = Circuit type: Level 1 and 2 (0x3)
//   isis.hello.source_id == 0000.0000.000a
//   isis.hello.holding_timer == 27 = Holding timer: 27
//   isis.hello.pdu_length == 27 = PDU length: 27
//   isis.hello.local_circuit_id == 3 = Local circuit ID: 3
//   frame[37:7] == f0:05:02:00:00:00:a1 = Point-to-point Adjacency State (t=240, l=5)
//   isis.hello.adjacency_state == 2 = Adjacency State: Down (2)
//   isis.hello.extended_local_circuit_id == 0x000000a1
const golden_p2p_hello_down_5 = [_]u8{
    0x83, 0x14, 0x01, 0x06, 0x11, 0x01, 0x00, 0x03,
    0x03, 0x00, 0x00, 0x00, 0x00, 0x00, 0x0a, 0x00,
    0x1b, 0x00, 0x1b, 0x03, 0xf0, 0x05, 0x02, 0x00,
    0x00, 0x00, 0xa1,
};

test "golden P2P Hello (Wireshark-anchored): our own start() reproduces the exact bytes" {
    var buf: [128]u8 = undefined;
    var a = Adjacency.init(.{
        .system_id = sys_a,
        .extended_local_circuit_id = 0xA1,
        .circuit_type = .level1_2,
        .holding_time = 27,
        .local_circuit_id = 3,
    });
    const e = a.start(0);
    const w = try buildHello(&buf, e.send_hello.?);
    try testing.expectEqualSlices(u8, &golden_p2p_hello_down_5, w);
}

// Command:
//   scripts/gen/dissect.py --frame llc --fields '83 14 01 06 11 01 00 03 03 00 00
//   00 00 00 0a 00 1b 00 25 03 f0 0f 01 00 00 00 a1 00 00 00 00 00 0b 00 00
//   00 b1'
//
// Wireshark printed:
//   isis.hello.pdu_length == 37
//   frame[37:17] == f0:0f:... = Point-to-point Adjacency State (t=240, l=15)
//   isis.hello.adjacency_state == 1 = Adjacency State: Initializing (1)
//   isis.hello.extended_local_circuit_id == 0x000000a1
//   isis.hello.neighbor_systemid == 0000.0000.000b
//   isis.hello.neighbor_extended_local_circuit_id == 0x000000b1
const golden_p2p_hello_init_15 = [_]u8{
    0x83, 0x14, 0x01, 0x06, 0x11, 0x01, 0x00, 0x03,
    0x03, 0x00, 0x00, 0x00, 0x00, 0x00, 0x0a, 0x00,
    0x1b, 0x00, 0x25, 0x03, 0xf0, 0x0f, 0x01, 0x00,
    0x00, 0x00, 0xa1, 0x00, 0x00, 0x00, 0x00, 0x00,
    0x0b, 0x00, 0x00, 0x00, 0xb1,
};

test "golden P2P Hello (Wireshark-anchored): rxHelloBytes+helloFields reproduce the exact bytes after hearing B" {
    var abuf: [128]u8 = undefined;
    var bbuf: [128]u8 = undefined;
    var a = Adjacency.init(.{ .system_id = sys_a, .extended_local_circuit_id = 0xA1, .circuit_type = .level1_2, .holding_time = 27, .local_circuit_id = 3 });
    _ = a.start(0);
    // B heard A but has not echoed A yet (no neighbour block on B's side).
    const b_wire = try buildHello(&bbuf, .{
        .source_id = sys_b,
        .holding_time = 30,
        .local_circuit_id = 1,
        .circuit_type = .level1_2,
        .three_way = .{ .state = .initializing, .extended_local_circuit_id = 0xB1 },
    });
    const e = try a.rxHelloBytes(b_wire, 1);
    try testing.expectEqual(State.initializing, a.currentState());
    try testing.expect(e.adjacency_up == false);
    const w = try buildHello(&abuf, a.helloFields());
    try testing.expectEqualSlices(u8, &golden_p2p_hello_init_15, w);
}

// Command:
//   scripts/gen/dissect.py --frame llc --fields '83 14 01 06 11 01 00 03 03 00 00
//   00 00 00 0b 00 1b 00 21 01 f0 0b 01 00 00 00 b1 00 00 00 00 00 0a'
//
// Wireshark printed:
//   isis.hello.source_id == 0000.0000.000b = SystemID {Sender of PDU}
//   isis.hello.pdu_length == 33 = PDU length: 33
//   frame[37:13] == f0:0b:... = Point-to-point Adjacency State (t=240, l=11)
//   isis.hello.clv.length == 11 = Length: 11
//   isis.hello.adjacency_state == 1 = Adjacency State: Initializing (1)
//   isis.hello.extended_local_circuit_id == 0x000000b1
//   isis.hello.neighbor_systemid == 0000.0000.000a
//   (no neighbor_extended_local_circuit_id line — absent at length 11)
//
// This is the real bug this task found: B's TLV 240 names OUR (A's) system-id
// as its neighbour WITHOUT knowing our extended-local-circuit-id — a legal
// wire shape per RFC 5303 §3.1 and Wireshark's independent dissector — but our
// codec used to reject the *whole PDU* as `error.BadLength`. It now decodes
// cleanly, and (see fsm.zig) the FSM correctly still refuses to call this an
// echo — a bare system-id cannot disambiguate parallel circuits to the same
// neighbour — so A's adjacency stays at Initializing rather than either
// erroring out or wrongly reaching Up.
const golden_p2p_hello_240_11 = [_]u8{
    0x83, 0x14, 0x01, 0x06, 0x11, 0x01, 0x00, 0x03,
    0x03, 0x00, 0x00, 0x00, 0x00, 0x00, 0x0b, 0x00,
    0x1b, 0x00, 0x21, 0x01, 0xf0, 0x0b, 0x01, 0x00,
    0x00, 0x00, 0xb1, 0x00, 0x00, 0x00, 0x00, 0x00,
    0x0a,
};

test "golden P2P Hello with 11-octet TLV240 (Wireshark-anchored): rxHelloBytes decodes it and does NOT treat it as echoed" {
    var a = Adjacency.init(.{ .system_id = sys_a, .extended_local_circuit_id = 0xA1 });
    _ = a.start(0);
    const e = try a.rxHelloBytes(&golden_p2p_hello_240_11, 1);
    try testing.expectEqual(State.initializing, a.currentState());
    try testing.expect(e.adjacency_up == false);
}

// ── fuzz: hostile IIH bytes must never panic and never corrupt the FSM ───────

/// The corpus-entry format `Smith.slice` reads: a little-endian u32 length,
/// then the frame. Was a local copy in every file that needed it -- 33 across 12
/// modules in three shapes -- each with its own note about the same trap (the
/// array has to be container-level or the returned slice dangles with the RIGHT
/// length and garbage behind it). It lives in `testkit.fuzz` now, with tests
/// that drive the real `std.testing.Smith` over what it produces.
const fuzzSeed = @import("testkit").fuzz.seed;

/// The three Wireshark-anchored hellos (Down/5, Init/15 echoing B, Init/11
/// bare system-id) plus the two shapes the FSM must refuse: a neighbour block
/// naming a third system, and a stale Up. The A1 audit measured that 200 010
/// runs of the unseeded harness never produced a TLV 240 at all — the whole
/// `three_way.zig` path was unfuzzed; every seed here carries one.
const rx_seeds = [_][]const u8{
    fuzzSeed(&golden_p2p_hello_down_5),
    fuzzSeed(&golden_p2p_hello_init_15),
    fuzzSeed(&golden_p2p_hello_240_11),
    // B, Init, 15-octet 240 whose neighbour block names system ...0c on circuit 0xc1
    fuzzSeed(&.{ 0x83, 0x14, 0x01, 0x06, 0x11, 0x01, 0x00, 0x03, 0x03, 0x00, 0x00, 0x00, 0x00, 0x00, 0x0b, 0x00, 0x1e, 0x00, 0x25, 0x01, 0xf0, 0x0f, 0x01, 0x00, 0x00, 0x00, 0xb1, 0x00, 0x00, 0x00, 0x00, 0x00, 0x0c, 0x00, 0x00, 0x00, 0xc1 }),
    // B, Up (state byte 0), echoing A on 0xa1 — stale Up on a fresh circuit
    fuzzSeed(&.{ 0x83, 0x14, 0x01, 0x06, 0x11, 0x01, 0x00, 0x03, 0x03, 0x00, 0x00, 0x00, 0x00, 0x00, 0x0b, 0x00, 0x1e, 0x00, 0x25, 0x01, 0xf0, 0x0f, 0x00, 0x00, 0x00, 0x00, 0xb1, 0x00, 0x00, 0x00, 0x00, 0x00, 0x0a, 0x00, 0x00, 0x00, 0xa1 }),
};

const fz = @import("fuzz_test.zig");
const testkit = @import("testkit");
const RxMark = fz.Marker(enum { refused, accepted, rejected, to_initializing, to_up, to_down, inert_on_refusal, ticked_hold });
const HandshakeMark = fz.Marker(enum { genuine_up, damaged_refused, damaged_accepted, damaged_rejected, hold_expired, restarted });

test "fuzz: rxHelloBytes on hostile bytes never panics; a rejected PDU is inert" {
    try std.testing.fuzz({}, fuzzRxSmith, .{ .corpus = &rx_seeds });
}

test "fuzz driver: ISIS_ADJ_FUZZ (rx)" {
    try fz.fuzz_driver.run(fuzzRx, .{ .prefix = "ISIS_ADJ_FUZZ", .name = "isis-adj-rx" });
}

test "fuzz harness: rx, 500 seeds, reaches every outcome" {
    try RxMark.reach(fuzzRx, "isis-adj-rx", 500);
}

test "fuzz: two adjacencies handshake to Up; damaged frames never corrupt the FSM" {
    try std.testing.fuzz({}, fuzzHandshakeSmith, .{});
}

test "fuzz driver: ISIS_ADJ_FUZZ (handshake)" {
    try fz.fuzz_driver.run(fuzzHandshake, .{ .prefix = "ISIS_ADJ_FUZZ", .name = "isis-adj-handshake" });
}

test "fuzz harness: handshake, 300 seeds, reaches every outcome" {
    try HandshakeMark.reach(fuzzHandshake, "isis-adj-handshake", 300);
}

fn fuzzRxSmith(_: void, smith: *std.testing.Smith) !void {
    var script: [1024]u8 = undefined;
    var src: testkit.fuzz.ScriptSource = .init(script[0..smith.slice(&script)]);
    try fuzzRx(testkit.fuzz.ScriptSource, &src, std.testing.allocator);
}

fn fuzzHandshakeSmith(_: void, smith: *std.testing.Smith) !void {
    var script: [1024]u8 = undefined;
    var src: testkit.fuzz.ScriptSource = .init(script[0..smith.slice(&script)]);
    try fuzzHandshake(testkit.fuzz.ScriptSource, &src, std.testing.allocator);
}

fn markEffect(eff: Effect) void {
    if (eff.rejected != null) RxMark.mark(.rejected);
    if (eff.transition) |t| switch (t.to) {
        .initializing => RxMark.mark(.to_initializing),
        .up => RxMark.mark(.to_up),
        .down => RxMark.mark(.to_down),
    };
}

/// Several hostile hellos (and timer ticks) into one adjacency. Invariants: a
/// refused PDU mutates nothing, a soft-rejected one mutates nothing, a reported
/// transition is the state the FSM is in, `adjacency_up` means Up.
fn fuzzRx(comptime S: type, src: *S, _: std.mem.Allocator) anyerror!void {
    var adj = Adjacency.init(.{ .system_id = sys_a, .extended_local_circuit_id = 0xA1 });
    _ = adj.start(0);
    var now: Time = 0;
    const steps = src.valueRangeAtMost(u8, 1, 6);
    for (0..steps) |_| {
        var buf: [128]u8 = undefined;
        // One `slice` draw (never `bytes` then a ranged length, which handed
        // the harness the EMPTY input once per unseeded run); under the
        // driver's `Rng` a corpus entry with 0-3 octets damaged.
        const len: usize = fz.drawInput(S, src, &buf, &rx_seeds);
        const input = buf[0..len];
        now += src.valueRangeAtMost(u8, 0, 40);
        if (src.valueRangeAtMost(u8, 0, 3) == 0) {
            const prev = adj.currentState();
            const eff = adj.tick(now);
            if (eff.transition) |t| {
                try std.testing.expectEqual(prev, t.from);
                try std.testing.expectEqual(adj.currentState(), t.to);
                RxMark.mark(.ticked_hold);
            }
            continue;
        }
        const before = adj;
        if (adj.rxHelloBytes(input, now)) |eff| {
            RxMark.mark(.accepted);
            markEffect(eff);
            if (eff.rejected != null) {
                // Inert apart from the refusal counters.
                var same = adj;
                same.counters = before.counters;
                try std.testing.expect(std.meta.eql(before, same));
            }
            if (eff.transition) |t| {
                try std.testing.expectEqual(before.currentState(), t.from);
                try std.testing.expectEqual(adj.currentState(), t.to);
            }
            if (eff.adjacency_up) try std.testing.expectEqual(State.up, adj.currentState());
            if (adj.currentState() == .up) try std.testing.expect(adj.neighbor_system_id != null);
        } else |_| {
            RxMark.mark(.refused);
            // A decode error must be inert: it mutates nothing.
            try std.testing.expect(std.meta.eql(before, adj));
            RxMark.mark(.inert_on_refusal);
        }
    }
}

/// Two adjacencies exchanging the hellos the module itself builds. With the
/// wire left alone they reach Up on both sides; with one frame damaged (octets
/// flipped, maybe truncated, or the hello dropped) neither side panics or
/// reports a transition that is not the state it is in; and a refused frame
/// leaves the receiver unchanged.
fn fuzzHandshake(comptime S: type, src: *S, _: std.mem.Allocator) anyerror!void {
    var a = Adjacency.init(cfg(sys_a, 0xA1));
    var b = Adjacency.init(cfg(sys_b, 0xB1));
    _ = a.start(0);
    _ = b.start(0);
    const damage_round: ?u8 = if (src.value(bool)) src.valueRangeAtMost(u8, 0, 3) else null;
    var now: Time = 0;
    var round: u8 = 0;
    var damaged = false;
    while (round < 6) : (round += 1) {
        now += 10;
        for ([2]u1{ 0, 1 }) |dir| {
            const tx = if (dir == 0) &a else &b;
            const rx = if (dir == 0) &b else &a;
            const eff = tx.tick(now);
            const hf = eff.send_hello orelse continue;
            var buf: [96]u8 = undefined;
            var frame = try buildHello(&buf, hf);
            if (damage_round != null and damage_round.? == round) {
                var dbuf: [96]u8 = undefined;
                const n = fz.damage(src, &dbuf, frame);
                frame = dbuf[0..n];
                damaged = true;
            }
            const before = rx.*;
            if (rx.rxHelloBytes(frame, now)) |e| {
                if (damaged) {
                    if (e.rejected != null) HandshakeMark.mark(.damaged_rejected) else HandshakeMark.mark(.damaged_accepted);
                }
                if (e.transition) |t| try std.testing.expectEqual(rx.currentState(), t.to);
            } else |_| {
                try std.testing.expect(std.meta.eql(before, rx.*));
                if (damaged) HandshakeMark.mark(.damaged_refused);
            }
        }
    }
    if (damage_round == null) {
        try std.testing.expectEqual(State.up, a.currentState());
        try std.testing.expectEqual(State.up, b.currentState());
        HandshakeMark.mark(.genuine_up);
        // Silence: past the hold both fall back to Down with `hold_expired`.
        const ea = a.tick(now + 1000);
        const eb = b.tick(now + 1000);
        if (ea.adjacency_down == .hold_expired and eb.adjacency_down == .hold_expired) HandshakeMark.mark(.hold_expired);
        if (a.currentState() != .down or b.currentState() != .down) return error.HoldDidNotExpire;
        // A restart of one side while the other still thinks it is Up.
        _ = a.start(now + 1000);
        HandshakeMark.mark(.restarted);
    }
}

test {
    std.testing.refAllDecls(@This());
    _ = @import("three_way.zig");
    _ = @import("fsm.zig");
    _ = @import("fuzz_test.zig");
    _ = @import("auth_test.zig");
    _ = @import("extra_test.zig");
    _ = @import("lan.zig");
    _ = @import("lan_test.zig");
    _ = @import("kill_test.zig");
    _ = @import("restart.zig");
    _ = @import("adj_sid.zig");
}
