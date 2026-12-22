// SPDX-License-Identifier: MIT

//! A declarative fleet: a ZON description of Modbus devices, their link faults
//! and a fault schedule, turned into a running `Fleet` with no code. This is
//! what ModbusPal and the pymodbus simulator give people who do not write Zig:
//! describe the register map, start it, point a master at it. ZON is Zig's own
//! data syntax, so the parser is `std.zon` and the schema is the structs below.
//!
//! ```zon
//! .{
//!     .seed = 7,
//!     .nodes = .{
//!         .{
//!             .name = "tank",
//!             .unit_id = 1,
//!             .listen_port = 5020,
//!             .holding = .{ .base = 0, .values = .{ 4200, 0, 0, 0 } },
//!             .coils = .{ .values = .{ true, false } },
//!             .link = .{ .delay_ms = 5 },
//!         },
//!     },
//!     .faults = .{
//!         .{ .at_ms = 100, .node = "tank", .kind = .{ .trouble = .{ .on = true } } },
//!     },
//! }
//! ```
//!
//! Only Modbus nodes are described: the other six protocols' responders keep
//! their data in caller-owned object models (BACnet objects, an OPC UA
//! `NodeStore`, DNP3 point tables) that a flat register map cannot stand for.
//! Everything a `Fault` can do is available by name in `.faults`.

const std = @import("std");
const fleet_mod = @import("fleet.zig");
const adapters = @import("adapters.zig");
const modbus = @import("modbus");

pub const RegisterDesc = struct {
    base: u16 = 0,
    values: []const u16 = &.{},
};

pub const BitDesc = struct {
    base: u16 = 0,
    values: []const bool = &.{},
};

pub const NodeDesc = struct {
    /// The name faults and the TCP bindings refer to; unique.
    name: []const u8,
    unit_id: u8 = 1,
    framing: enum { tcp, rtu } = .tcp,
    /// Answer any unit id (a gateway).
    accept_any_unit: bool = false,
    holding: RegisterDesc = .{},
    input: RegisterDesc = .{},
    coils: BitDesc = .{},
    discrete: BitDesc = .{},
    link: fleet_mod.LinkFaults = .{},
    /// A TCP port for `serveTcpMulti` (see `Declared.bindings`); null = in-process only.
    listen_port: ?u16 = null,
};

pub const FaultDesc = struct {
    at_ms: fleet_mod.Time,
    /// A `NodeDesc.name`.
    node: []const u8,
    kind: fleet_mod.FaultKind,
};

pub const Description = struct {
    seed: u64 = 0,
    nodes: []const NodeDesc,
    faults: []const FaultDesc = &.{},
};

pub const Error = error{
    /// The ZON did not parse as a `Description` (see the diagnostics).
    ParseZon,
    DuplicateName,
    /// A fault names a node that is not declared.
    UnknownNode,
    /// An area holds more than 65 536 entries or runs past address 65 535.
    AreaTooLarge,
    OutOfMemory,
};

/// A parsed description and the fleet built from it. Heap-pinned (the Modbus
/// nodes' addresses are in the fleet's vtables): create with `parse`, free with `deinit`.
pub const Declared = struct {
    arena: std.heap.ArenaAllocator,
    fleet: fleet_mod.Fleet,
    description: Description,
    /// The Modbus responders, one per `description.nodes` entry, in order (node id = index).
    servers: []adapters.Modbus,
    gpa: std.mem.Allocator,

    /// Parse `source` and build the fleet. On `error.ParseZon`, `error_text` (when given) receives a
    /// human-readable description of the ZON errors, `gpa`-owned: the caller frees it.
    pub fn parse(gpa: std.mem.Allocator, source: [:0]const u8, error_text: ?*[]u8) Error!*Declared {
        const self = try gpa.create(Declared);
        errdefer gpa.destroy(self);
        self.gpa = gpa;
        self.arena = .init(gpa);
        errdefer self.arena.deinit();
        const a = self.arena.allocator();
        var diag: std.zon.parse.Diagnostics = undefined;
        self.description = std.zon.parse.fromSlice(Description, .{ .gpa = gpa, .arena = a, .source = source, .diagnostics = &diag }) catch |e| switch (e) {
            error.OutOfMemory => return error.OutOfMemory,
            error.ParseZon => {
                // The diagnostics live in the arena the errdefer frees: render them first.
                if (error_text) |out| out.* = std.fmt.allocPrint(gpa, "{f}", .{diag.fmt("description")}) catch return error.OutOfMemory;
                return error.ParseZon;
            },
        };
        const d = self.description;
        // By hash, not by scanning: a description may hold very many names.
        var names: std.StringHashMapUnmanaged(usize) = .empty;
        for (d.nodes, 0..) |n, i| {
            const slot = try names.getOrPut(a, n.name);
            if (slot.found_existing) return error.DuplicateName;
            slot.value_ptr.* = i;
        }
        for (d.faults) |f| if (!names.contains(f.node)) return error.UnknownNode;

        self.servers = try a.alloc(adapters.Modbus, d.nodes.len);
        for (d.nodes, self.servers) |n, *s| {
            const bank: modbus.server.DataBank = .{
                .holding_registers = .{ .base = n.holding.base, .values = try regs(a, n.holding) },
                .input_registers = .{ .base = n.input.base, .values = try regs(a, n.input) },
                .coils = .{ .base = n.coils.base, .values = try bits(a, n.coils) },
                .discrete_inputs = .{ .base = n.discrete.base, .values = try bits(a, n.discrete) },
            };
            s.* = adapters.Modbus.init(.{
                .unit_id = n.unit_id,
                .framing = switch (n.framing) {
                    .tcp => .tcp,
                    .rtu => .rtu,
                },
                .accept_any_unit = n.accept_any_unit,
            }, bank);
        }
        self.fleet = try fleet_mod.Fleet.init(gpa, .{ .seed = d.seed });
        errdefer self.fleet.deinit();
        for (d.nodes, self.servers, 0..) |n, *s, i| {
            _ = try self.fleet.addNode(.{ .node = s.node(), .link = n.link, .tag = i });
        }
        for (d.faults) |f| try self.fleet.addFault(.{ .at_ms = f.at_ms, .node = @intCast(names.get(f.node).?), .kind = f.kind });
        return self;
    }

    pub fn deinit(self: *Declared) void {
        self.fleet.deinit();
        self.arena.deinit();
        self.gpa.destroy(self);
    }

    /// The node id of a declared name.
    pub fn indexOf(self: *const Declared, name: []const u8) ?usize {
        for (self.description.nodes, 0..) |n, i| if (std.mem.eql(u8, n.name, name)) return i;
        return null;
    }

    /// One `serveTcpMulti` binding per node that declares a `listen_port`, on `host`.
    /// Allocated from the description's arena; valid until `deinit`.
    pub fn bindings(self: *Declared, host: [4]u8) Error![]const @import("tcp.zig").Binding {
        const a = self.arena.allocator();
        var out: std.ArrayList(@import("tcp.zig").Binding) = .empty;
        for (self.description.nodes, 0..) |n, i| if (n.listen_port) |p| {
            try out.append(a, .{ .node = @intCast(i), .address = .{ .ip4 = .{ .bytes = host, .port = p } } });
        };
        return out.items;
    }
};

fn regs(a: std.mem.Allocator, r: RegisterDesc) Error![]u16 {
    if (r.values.len > 65536 or @as(usize, r.base) + r.values.len > 65536) return error.AreaTooLarge;
    return a.dupe(u16, r.values);
}

fn bits(a: std.mem.Allocator, r: BitDesc) Error![]bool {
    if (r.values.len > 65536 or @as(usize, r.base) + r.values.len > 65536) return error.AreaTooLarge;
    return a.dupe(bool, r.values);
}

// ── tests ───────────────────────────────────────────────────────────────────

const testing = std.testing;

const sample =
    \\.{
    \\    .seed = 7,
    \\    .nodes = .{
    \\        .{ .name = "tank", .unit_id = 1, .listen_port = 5020, .holding = .{ .base = 0, .values = .{ 4200, 7 } }, .coils = .{ .values = .{ true, false } } },
    \\        .{ .name = "pump", .unit_id = 2, .input = .{ .base = 10, .values = .{ 1, 2, 3 } } },
    \\    },
    \\    .faults = .{
    \\        .{ .at_ms = 100, .node = "tank", .kind = .{ .trouble = .{ .on = true } } },
    \\        .{ .at_ms = 300, .node = "tank", .kind = .heal },
    \\    },
    \\}
;

fn readReq(buf: []u8, unit: u8, fc: modbus.FunctionCode, addr: u16, n: u16) ![]const u8 {
    var pdu: [8]u8 = undefined;
    const p = try modbus.pdu.encodeReadRequest(&pdu, fc, addr, n);
    return modbus.tcp.encodeAdu(buf, 1, unit, p);
}

test "a described fleet answers like the hand-built one, faults included" {
    const d = try Declared.parse(testing.allocator, sample, null);
    defer d.deinit();
    try testing.expectEqual(@as(usize, 2), d.fleet.nodeCount());
    var buf: [modbus.tcp.max_adu_len]u8 = undefined;
    var regs_out: [2]u16 = undefined;
    // tank, before the fault
    try d.fleet.submit(0, try readReq(&buf, 1, .read_holding_registers, 0, 2), 0);
    _ = try d.fleet.advance(50);
    var reply = try modbus.tcp.decodeAdu(d.fleet.frameBytes(d.fleet.outbound()[0]));
    try modbus.pdu.parseReadRegistersResponse(reply.pdu, .read_holding_registers, &regs_out);
    try testing.expectEqualSlices(u16, &.{ 4200, 7 }, &regs_out);
    // pump: the base of an area is honoured
    try d.fleet.submit(1, try readReq(&buf, 2, .read_input_registers, 11, 2), 60);
    _ = try d.fleet.advance(90);
    reply = try modbus.tcp.decodeAdu(d.fleet.frameBytes(d.fleet.outbound()[0]));
    try modbus.pdu.parseReadRegistersResponse(reply.pdu, .read_input_registers, &regs_out);
    try testing.expectEqualSlices(u16, &.{ 2, 3 }, &regs_out);
    // the scheduled fault: trouble at 100, healed at 300
    try d.fleet.submit(0, try readReq(&buf, 1, .read_holding_registers, 0, 2), 150);
    _ = try d.fleet.advance(200);
    reply = try modbus.tcp.decodeAdu(d.fleet.frameBytes(d.fleet.outbound()[0]));
    try testing.expectError(error.ServerDeviceFailure, modbus.pdu.parseReadRegistersResponse(reply.pdu, .read_holding_registers, &regs_out));
    try d.fleet.submit(0, try readReq(&buf, 1, .read_holding_registers, 0, 2), 350);
    _ = try d.fleet.advance(400);
    reply = try modbus.tcp.decodeAdu(d.fleet.frameBytes(d.fleet.outbound()[0]));
    try modbus.pdu.parseReadRegistersResponse(reply.pdu, .read_holding_registers, &regs_out);
    // the declared TCP bindings
    const bs = try d.bindings(.{ 127, 0, 0, 1 });
    try testing.expectEqual(@as(usize, 1), bs.len);
    try testing.expectEqual(@as(u16, 5020), bs[0].address.ip4.port);
}

test "a description with a duplicate name, an unknown fault node, a bad field or a too-large area is refused" {
    const cases = [_]struct { src: [:0]const u8, err: Error }{
        .{ .src = ".{ .nodes = .{ .{ .name = \"a\" }, .{ .name = \"a\" } } }", .err = error.DuplicateName },
        .{ .src = ".{ .nodes = .{ .{ .name = \"a\" } }, .faults = .{ .{ .at_ms = 1, .node = \"b\", .kind = .restart } } }", .err = error.UnknownNode },
        .{ .src = ".{ .nodes = .{ .{ .name = \"a\", .bogus = 1 } } }", .err = error.ParseZon },
        .{ .src = ".{ .nodes = .{ .{ .name = \"a\", .holding = .{ .base = 65535, .values = .{ 1, 2 } } } } }", .err = error.AreaTooLarge },
        .{ .src = ".{ .nodes = 3 }", .err = error.ParseZon },
    };
    for (cases) |c| {
        var text: []u8 = &.{};
        const r = Declared.parse(testing.allocator, c.src, &text);
        defer testing.allocator.free(text);
        try testing.expectError(c.err, r);
        if (c.err == error.ParseZon) try testing.expect(text.len > 0);
    }
}

fn rtuReq(buf: []u8, unit: u8, fc: modbus.FunctionCode, addr: u16, n: u16) ![]const u8 {
    var pdu: [8]u8 = undefined;
    const p = try modbus.pdu.encodeReadRequest(&pdu, fc, addr, n);
    return modbus.rtu.encodeAdu(buf, unit, p);
}

/// Submit one read to `node` at `at` and return the reply's PDU (the fleet's outbound list is cleared by `advance`).
fn ask(d: *Declared, node: usize, frame: []const u8, at: u64) ![]const u8 {
    try d.fleet.submit(@intCast(node), frame, at);
    _ = try d.fleet.advance(at + 50);
    try testing.expectEqual(@as(usize, 1), d.fleet.outbound().len);
    return d.fleet.frameBytes(d.fleet.outbound()[0]);
}

test "every area of a described node answers at its own base with its own values" {
    const d = try Declared.parse(testing.allocator,
        \\.{ .nodes = .{ .{ .name = "a", .unit_id = 4,
        \\    .holding = .{ .base = 100, .values = .{ 0x0102, 0x0304 } },
        \\    .input = .{ .base = 200, .values = .{ 0x0A0B, 0x0C0D } },
        \\    .coils = .{ .base = 8, .values = .{ true, false, true } },
        \\    .discrete = .{ .base = 16, .values = .{ false, true } } } } }
    , null);
    defer d.deinit();
    var buf: [modbus.tcp.max_adu_len]u8 = undefined;
    var regs_out: [2]u16 = undefined;
    var reply = try modbus.tcp.decodeAdu(try ask(d, 0, try readReq(&buf, 4, .read_holding_registers, 100, 2), 0));
    try modbus.pdu.parseReadRegistersResponse(reply.pdu, .read_holding_registers, &regs_out);
    try testing.expectEqualSlices(u16, &.{ 0x0102, 0x0304 }, &regs_out);
    reply = try modbus.tcp.decodeAdu(try ask(d, 0, try readReq(&buf, 4, .read_input_registers, 200, 2), 100));
    try modbus.pdu.parseReadRegistersResponse(reply.pdu, .read_input_registers, &regs_out);
    try testing.expectEqualSlices(u16, &.{ 0x0A0B, 0x0C0D }, &regs_out);
    var bits_out: [3]bool = undefined;
    reply = try modbus.tcp.decodeAdu(try ask(d, 0, try readReq(&buf, 4, .read_coils, 8, 3), 200));
    try modbus.pdu.parseReadBitsResponse(reply.pdu, .read_coils, &bits_out);
    try testing.expectEqualSlices(bool, &.{ true, false, true }, &bits_out);
    var dbits: [2]bool = undefined;
    reply = try modbus.tcp.decodeAdu(try ask(d, 0, try readReq(&buf, 4, .read_discrete_inputs, 16, 2), 300));
    try modbus.pdu.parseReadBitsResponse(reply.pdu, .read_discrete_inputs, &dbits);
    try testing.expectEqualSlices(bool, &.{ false, true }, &dbits);
}

test "an RTU node answers RTU frames; accept_any_unit answers a foreign unit id, its absence does not" {
    const d = try Declared.parse(testing.allocator,
        \\.{ .nodes = .{
        \\    .{ .name = "strict", .unit_id = 3, .framing = .rtu, .holding = .{ .values = .{ 0x1234 } } },
        \\    .{ .name = "gateway", .unit_id = 3, .framing = .rtu, .accept_any_unit = true, .holding = .{ .values = .{ 0x5678 } } },
        \\} }
    , null);
    defer d.deinit();
    var buf: [modbus.rtu.max_adu_len]u8 = undefined;
    var regs_out: [1]u16 = undefined;
    // The right unit id, RTU framing: answered with a CRC-framed reply.
    var reply = try modbus.rtu.decodeAdu(try ask(d, 0, try rtuReq(&buf, 3, .read_holding_registers, 0, 1), 0));
    try testing.expectEqual(@as(u8, 3), reply.unit);
    try modbus.pdu.parseReadRegistersResponse(reply.pdu, .read_holding_registers, &regs_out);
    try testing.expectEqual(@as(u16, 0x1234), regs_out[0]);
    // A foreign unit id (9): the strict node stays silent ...
    try d.fleet.submit(0, try rtuReq(&buf, 9, .read_holding_registers, 0, 1), 100);
    _ = try d.fleet.advance(150);
    try testing.expectEqual(@as(usize, 0), d.fleet.outbound().len);
    // ... the gateway answers it.
    reply = try modbus.rtu.decodeAdu(try ask(d, 1, try rtuReq(&buf, 9, .read_holding_registers, 0, 1), 200));
    try modbus.pdu.parseReadRegistersResponse(reply.pdu, .read_holding_registers, &regs_out);
    try testing.expectEqual(@as(u16, 0x5678), regs_out[0]);
}

test "a node's declared link delays its replies; a fault names its own node; a binding keeps its node, host and port" {
    const d = try Declared.parse(testing.allocator,
        \\.{ .nodes = .{
        \\    .{ .name = "a", .unit_id = 1, .holding = .{ .values = .{ 11 } } },
        \\    .{ .name = "b", .unit_id = 2, .holding = .{ .values = .{ 22 } }, .link = .{ .delay_ms = 5 }, .listen_port = 5021 },
        \\    .{ .name = "c", .unit_id = 3, .holding = .{ .values = .{ 33 } }, .listen_port = 5022 },
        \\},
        \\.faults = .{ .{ .at_ms = 20, .node = "b", .kind = .{ .trouble = .{ .on = true } } } } }
    , null);
    defer d.deinit();
    var buf: [modbus.tcp.max_adu_len]u8 = undefined;
    // b has delay_ms = 5 in each direction: the reply is emitted 10 ms after the submit, not before.
    try d.fleet.submit(1, try readReq(&buf, 2, .read_holding_registers, 0, 1), 0);
    _ = try d.fleet.advance(9);
    try testing.expectEqual(@as(usize, 0), d.fleet.outbound().len);
    _ = try d.fleet.advance(10);
    try testing.expectEqual(@as(usize, 1), d.fleet.outbound().len);
    try testing.expectEqual(@as(u64, 10), d.fleet.outbound()[0].time);
    // The trouble fault at 20 names node "b" (id 1): b fails, a (id 0) and c (id 2) do not.
    var regs_out: [1]u16 = undefined;
    var reply = try modbus.tcp.decodeAdu(try ask(d, 1, try readReq(&buf, 2, .read_holding_registers, 0, 1), 30));
    try testing.expectError(error.ServerDeviceFailure, modbus.pdu.parseReadRegistersResponse(reply.pdu, .read_holding_registers, &regs_out));
    reply = try modbus.tcp.decodeAdu(try ask(d, 0, try readReq(&buf, 1, .read_holding_registers, 0, 1), 100));
    try modbus.pdu.parseReadRegistersResponse(reply.pdu, .read_holding_registers, &regs_out);
    try testing.expectEqual(@as(u16, 11), regs_out[0]);
    reply = try modbus.tcp.decodeAdu(try ask(d, 2, try readReq(&buf, 3, .read_holding_registers, 0, 1), 200));
    try modbus.pdu.parseReadRegistersResponse(reply.pdu, .read_holding_registers, &regs_out);
    try testing.expectEqual(@as(u16, 33), regs_out[0]);
    // The nodes' tags are their index.
    try testing.expectEqual(@as(u64, 2), d.fleet.tagOf(2));
    const bs = try d.bindings(.{ 10, 1, 2, 3 });
    try testing.expectEqual(@as(usize, 2), bs.len);
    try testing.expectEqual(@as(u32, 1), bs[0].node);
    try testing.expectEqual(@as(u16, 5021), bs[0].address.ip4.port);
    try testing.expectEqualSlices(u8, &.{ 10, 1, 2, 3 }, &bs[0].address.ip4.bytes);
    try testing.expectEqual(@as(u32, 2), bs[1].node);
    try testing.expectEqual(@as(u16, 5022), bs[1].address.ip4.port);
}

test "the seed of the description is the fleet's seed: same as a hand-built fleet, different from another seed" {
    const Run = struct {
        /// Which replies survived the lossy link: a hash of their emission times.
        fn go(f: *fleet_mod.Fleet, node: u32) !u64 {
            var buf: [modbus.tcp.max_adu_len]u8 = undefined;
            for (0..64) |i| try f.submit(node, try readReq(&buf, 1, .read_holding_registers, 0, 1), @intCast(i));
            _ = try f.advance(1000);
            var h = std.hash.Wyhash.init(0);
            for (f.outbound()) |o| h.update(std.mem.asBytes(&o.time));
            return h.final();
        }
        fn hand(seed: u64) !u64 {
            var h = [_]u16{5};
            var s = adapters.Modbus.init(.{ .unit_id = 1, .framing = .tcp }, .{ .holding_registers = .{ .base = 0, .values = &h } });
            var f = try fleet_mod.Fleet.init(testing.allocator, .{ .seed = seed });
            defer f.deinit();
            _ = try f.addNode(.{ .node = s.node(), .link = .{ .loss_permille = 500 } });
            return go(&f, 0);
        }
    };
    const d = try Declared.parse(testing.allocator,
        \\.{ .seed = 7, .nodes = .{ .{ .name = "a", .holding = .{ .values = .{ 5 } }, .link = .{ .loss_permille = 500 } } } }
    , null);
    defer d.deinit();
    const got = try Run.go(&d.fleet, 0);
    try testing.expectEqual(try Run.hand(7), got);
    // The check is sensitive to the seed: seed 0 makes a different run.
    try testing.expect(try Run.hand(0) != got);
}

test "area limits: an area may end exactly at address 65535; one entry more is refused, for registers and bits alike" {
    const ok = [_][:0]const u8{
        ".{ .nodes = .{ .{ .name = \"a\", .holding = .{ .base = 65535, .values = .{ 1 } } } } }",
        ".{ .nodes = .{ .{ .name = \"a\", .input = .{ .base = 65534, .values = .{ 1, 2 } } } } }",
        ".{ .nodes = .{ .{ .name = \"a\", .coils = .{ .base = 65535, .values = .{ true } } } } }",
        ".{ .nodes = .{ .{ .name = \"a\", .discrete = .{ .base = 65534, .values = .{ true, false } } } } }",
    };
    for (ok) |src| {
        const d = try Declared.parse(testing.allocator, src, null);
        d.deinit();
    }
    const bad = [_][:0]const u8{
        ".{ .nodes = .{ .{ .name = \"a\", .input = .{ .base = 65535, .values = .{ 1, 2 } } } } }",
        ".{ .nodes = .{ .{ .name = \"a\", .coils = .{ .base = 65535, .values = .{ true, false } } } } }",
        ".{ .nodes = .{ .{ .name = \"a\", .discrete = .{ .base = 65535, .values = .{ true, false } } } } }",
    };
    for (bad) |src| try testing.expectError(error.AreaTooLarge, Declared.parse(testing.allocator, src, null));
    // A duplicate that is not between the first two nodes is found too.
    try testing.expectError(error.DuplicateName, Declared.parse(testing.allocator, ".{ .nodes = .{ .{ .name = \"a\" }, .{ .name = \"b\" }, .{ .name = \"b\" } } }", null));
    // A fault naming the second declared node is accepted.
    const d = try Declared.parse(testing.allocator, ".{ .nodes = .{ .{ .name = \"a\" }, .{ .name = \"b\" } }, .faults = .{ .{ .at_ms = 1, .node = \"b\", .kind = .restart } } }", null);
    d.deinit();
    const e = try Declared.parse(testing.allocator, ".{ .nodes = .{ .{ .name = \"a\" }, .{ .name = \"b\" } } }", null);
    defer e.deinit();
    try testing.expectEqual(@as(?usize, 1), e.indexOf("b"));
    try testing.expectEqual(@as(?usize, null), e.indexOf("zz"));
}
