// SPDX-License-Identifier: MIT
//! Driver parameters: `DEVLINK_CMD_PARAM_GET` (dump and by name) and
//! `DEVLINK_CMD_PARAM_SET`.
//!
//! ## The shape
//!
//! ```text
//! BUS_NAME / DEV_NAME               (+ PORT_INDEX for a port parameter)
//! PARAM                       nest
//!   PARAM_NAME                string
//!   PARAM_GENERIC             flag     present ⇒ a kernel-defined name
//!   PARAM_TYPE                u8       ← decides the width of every value below
//!   PARAM_VALUES_LIST         nest
//!     PARAM_VALUE             nest     once per configuration mode
//!       PARAM_VALUE_DATA      dynamic  ← width per PARAM_TYPE; absent ⇒ unset
//!       PARAM_VALUE_CMODE     u8       runtime / driverinit / permanent
//! ```
//!
//! ## The part that makes this different from every other devlink object
//!
//! **`PARAM_VALUE_DATA` has no fixed width.** The kernel declares it `dynamic`
//! and decides its size from `PARAM_TYPE`, which arrives *in the same nest* —
//! so a decoder cannot be a flat attribute-to-field table. It has to read
//! `PARAM_TYPE` first and then dispatch. This module reads the whole `PARAM`
//! nest in one pass to find the type, then walks `PARAM_VALUES_LIST` in a
//! second pass, because the kernel does not promise `PARAM_TYPE` comes first.
//!
//! A `PARAM_TYPE` this module does not know is not an error: the value is kept
//! as `.unknown` with its raw bytes, so a future kernel type is visible rather
//! than silently dropped.
//!
//! ## One parameter, three values
//!
//! A parameter has one value *per configuration mode*, and they routinely
//! differ: `enable_roce` can be on at runtime and off in the driverinit value
//! that will be applied after the next `devlink dev reload`. Asking "what is
//! this parameter set to" is therefore always "…in which cmode".
//!
//! A `PARAM_VALUE` nest with a `CMODE` but **no `DATA`** is normal and means
//! "this mode is supported but currently unset" — most often `permanent` on a
//! device whose NVM has never been written.

const std = @import("std");
const netlink = @import("netlink");
const codec = netlink.codec;
const uapi = @import("uapi.zig");
const handle = @import("handle.zig");
const request = @import("request.zig");
const genl = @import("genetlink");
// Test-only (`build.zig`'s `test_deps`, never `deps`): the fuzz corpus seed
// helpers, in the format `std.testing.Smith` actually reads.
const testkit = @import("testkit");

pub const ParseError = codec.Error || error{OutOfMemory};
pub const BuildError = error{ OutOfMemory, InvalidRequest };

/// The most `PARAM_VALUE` entries kept for one parameter. The kernel defines
/// exactly three configuration modes; the slack is for a future one, and the
/// cap is what stops a hostile nest from turning into unbounded allocation.
pub const max_values = 16;

/// A bounded byte string, used for the `string` and `binary` parameter types
/// and copied inline so a decoded parameter outlives the receive buffer.
pub const Bytes = struct {
    buf: [uapi.value_max]u8 = @splat(0),
    len: u8 = 0,

    pub fn get(b: *const Bytes) []const u8 {
        return b.buf[0..@min(b.len, b.buf.len)];
    }

    pub fn from(s: []const u8) error{InvalidRequest}!Bytes {
        if (s.len > uapi.value_max) return error.InvalidRequest;
        var b: Bytes = .{ .len = @intCast(s.len) };
        @memcpy(b.buf[0..s.len], s);
        return b;
    }
};

/// A parameter's value, in the shape its `PARAM_TYPE` declares.
pub const Value = union(enum) {
    uint8: u8,
    uint16: u16,
    uint32: u32,
    uint64: u64,
    /// `DEVLINK_VAR_ATTR_TYPE_STRING` / `NUL_STRING`, NUL stripped.
    string: Bytes,
    /// A flag's value **is** the presence of `PARAM_VALUE_DATA`; the attribute
    /// itself has an empty payload.
    flag: bool,
    binary: Bytes,
    /// A `PARAM_TYPE` this module does not model, with the payload kept as-is.
    unknown: Bytes,

    /// Any of the four integer widths, widened. Null for the others.
    pub fn asInt(v: Value) ?u64 {
        return switch (v) {
            .uint8 => |x| x,
            .uint16 => |x| x,
            .uint32 => |x| x,
            .uint64 => |x| x,
            else => null,
        };
    }

    /// The string/binary/unknown payload. Null for the others.
    pub fn asBytes(v: *const Value) ?[]const u8 {
        return switch (v.*) {
            .string, .binary, .unknown => |*b| b.get(),
            else => null,
        };
    }

    /// The `PARAM_TYPE` this value would be sent as.
    pub fn paramType(v: Value) uapi.ParamType {
        return switch (v) {
            .uint8 => .u8_,
            .uint16 => .u16_,
            .uint32 => .u32_,
            .uint64 => .u64_,
            .string => .string,
            .flag => .flag,
            .binary => .binary,
            .unknown => .binary,
        };
    }
};

/// One `PARAM_VALUE` nest: a configuration mode and the value in it.
pub const ParamValue = struct {
    cmode: ?uapi.ParamCmode = null,
    /// Null when the nest carried a `CMODE` but no `DATA` — "supported, but
    /// not currently set". Distinct from a value that happens to be zero.
    value: ?Value = null,
};

/// One driver parameter. `values` is heap-allocated; free with `deinit`.
pub const Param = struct {
    handle: handle.Owned = .{},
    /// Present on a **port** parameter (`DEVLINK_CMD_PORT_PARAM_GET`).
    port_index: ?u32 = null,
    name_buf: [uapi.name_max]u8 = @splat(0),
    name_len: u8 = 0,
    /// `PARAM_GENERIC` — the name is one of the kernel's own
    /// (`enable_roce`, `fw_load_policy`, …) rather than driver-specific.
    generic: bool = false,
    type: ?uapi.ParamType = null,
    values: []ParamValue = &.{},

    pub fn name(p: *const Param) []const u8 {
        return p.name_buf[0..@min(p.name_len, p.name_buf.len)];
    }

    /// The value in one configuration mode, or null when the parameter does
    /// not support that mode. Note the double optional this deliberately
    /// flattens is kept apart at the call site: a present entry with a null
    /// `.value` means "supported but unset".
    pub fn forCmode(p: *const Param, cmode: uapi.ParamCmode) ?*const ParamValue {
        for (p.values) |*v| {
            if (v.cmode == cmode) return v;
        }
        return null;
    }

    /// Does a reload change this parameter's effective value? True when the
    /// runtime and driverinit values are both present and differ.
    pub fn reloadWouldChange(p: *const Param) bool {
        const rt = (p.forCmode(.runtime) orelse return false).value orelse return false;
        const di = (p.forCmode(.driverinit) orelse return false).value orelse return false;
        return !valuesEqual(rt, di);
    }

    pub fn deinit(p: *Param, gpa: std.mem.Allocator) void {
        gpa.free(p.values);
        p.values = &.{};
    }
};

fn valuesEqual(a: Value, b: Value) bool {
    if (std.meta.activeTag(a) != std.meta.activeTag(b)) return false;
    return switch (a) {
        .uint8, .uint16, .uint32, .uint64 => a.asInt().? == b.asInt().?,
        .flag => |x| x == b.flag,
        .string, .binary, .unknown => std.mem.eql(u8, a.asBytes().?, b.asBytes().?),
    };
}

/// Free a slice of parameters and everything they own.
pub fn freeAll(gpa: std.mem.Allocator, list: []Param) void {
    for (list) |*p| p.deinit(gpa);
    gpa.free(list);
}

// ── decoding ───────────────────────────────────────────────────────────────

/// Decode `PARAM_VALUE_DATA` according to `t`. The width checks are the
/// kernel's own policy, applied on the way in: a `u32` parameter whose value
/// arrives 8 bytes wide is a malformed reply, not a number to guess at.
fn decodeData(t: uapi.ParamType, a: codec.Attr) codec.Error!Value {
    return switch (t) {
        .u8_ => .{ .uint8 = try a.asU8() },
        .u16_ => .{ .uint16 = try a.asU16() },
        .u32_ => .{ .uint32 = try a.asU32() },
        .u64_ => .{ .uint64 = try uapi.asU64(a) },
        .flag => .{ .flag = true }, // presence is the value
        .string, .nul_string => blk: {
            var b: Bytes = .{};
            try uapi.copyName(&b.buf, &b.len, a);
            break :blk .{ .string = b };
        },
        .binary => blk: {
            if (a.data.len > uapi.value_max) return error.BadLength;
            var b: Bytes = .{ .len = @intCast(a.data.len) };
            @memcpy(b.buf[0..a.data.len], a.data);
            break :blk .{ .binary = b };
        },
        _ => blk: {
            if (a.data.len > uapi.value_max) return error.BadLength;
            var b: Bytes = .{ .len = @intCast(a.data.len) };
            @memcpy(b.buf[0..a.data.len], a.data);
            break :blk .{ .unknown = b };
        },
    };
}

/// Decode the contents of one `DEVLINK_ATTR_PARAM` nest.
pub fn parseNest(gpa: std.mem.Allocator, nest_bytes: []const u8) ParseError!Param {
    var p: Param = .{};

    // Pass 1: everything but the values, because the values cannot be read
    // until `PARAM_TYPE` is known and the kernel does not promise it first.
    var it: codec.AttrIterator = .{ .buf = nest_bytes };
    while (try it.next()) |a| switch (a.type) {
        uapi.ATTR.PARAM_NAME => try uapi.copyName(&p.name_buf, &p.name_len, a),
        uapi.ATTR.PARAM_GENERIC => p.generic = true,
        uapi.ATTR.PARAM_TYPE => p.type = @fromBackingInt(@intCast(try a.asU8())),
        else => {},
    };

    var values: std.ArrayList(ParamValue) = .empty;
    errdefer values.deinit(gpa);

    // Pass 2: the values list, now that the type is known.
    var it2: codec.AttrIterator = .{ .buf = nest_bytes };
    while (try it2.next()) |a| {
        if (a.type != uapi.ATTR.PARAM_VALUES_LIST) continue;
        var vals: codec.AttrIterator = .{ .buf = a.data };
        while (try vals.next()) |ve| {
            if (ve.type != uapi.ATTR.PARAM_VALUE) continue;
            if (values.items.len >= max_values) return error.BadLength;
            var pv: ParamValue = .{};
            var inner: codec.AttrIterator = .{ .buf = ve.data };
            while (try inner.next()) |x| switch (x.type) {
                uapi.ATTR.PARAM_VALUE_CMODE => pv.cmode = @fromBackingInt(@intCast(try x.asU8())),
                uapi.ATTR.PARAM_VALUE_DATA => {
                    // Without a declared type there is no way to know how wide
                    // this is; keeping the bytes is the only honest answer.
                    const t = p.type orelse .binary;
                    pv.value = try decodeData(t, x);
                },
                else => {},
            };
            try values.append(gpa, pv);
        }
    }
    p.values = try values.toOwnedSlice(gpa);
    return p;
}

/// Decode one `DEVLINK_CMD_PARAM_GET`/`PARAM_NEW` message. A message with no
/// `PARAM` nest yields a parameter with an empty name — which `parseAll` in
/// `client.zig` treats as "not a parameter message" and skips.
pub fn parse(gpa: std.mem.Allocator, attr_bytes: []const u8) ParseError!Param {
    var out: Param = .{};
    var found = false;
    errdefer out.deinit(gpa);

    var it: codec.AttrIterator = .{ .buf = attr_bytes };
    while (try it.next()) |a| switch (a.type) {
        uapi.ATTR.BUS_NAME => try uapi.copyName(&out.handle.bus_buf, &out.handle.bus_len, a),
        uapi.ATTR.DEV_NAME => try uapi.copyName(&out.handle.dev_buf, &out.handle.dev_len, a),
        uapi.ATTR.PORT_INDEX => out.port_index = try a.asU32(),
        uapi.ATTR.PARAM => {
            if (found) continue; // one PARAM nest per message
            var inner = try parseNest(gpa, a.data);
            inner.handle = out.handle;
            inner.port_index = out.port_index;
            out = inner;
            found = true;
        },
        else => {},
    };
    return out;
}

// ── request builders ───────────────────────────────────────────────────────

/// Attributes of a `DEVLINK_CMD_PARAM_GET` for one named parameter.
pub fn appendGetByName(
    gpa: std.mem.Allocator,
    list: *std.ArrayList(u8),
    h: handle.Handle,
    param_name: []const u8,
) BuildError!void {
    try handle.append(gpa, list, h);
    try appendName(gpa, list, param_name);
}

/// Attributes of a `DEVLINK_CMD_PORT_PARAM_GET` for one named parameter of a port.
pub fn appendGetPortByName(
    gpa: std.mem.Allocator,
    list: *std.ArrayList(u8),
    p: handle.PortHandle,
    param_name: []const u8,
) BuildError!void {
    try handle.appendPort(gpa, list, p);
    try appendName(gpa, list, param_name);
}

fn appendName(gpa: std.mem.Allocator, list: *std.ArrayList(u8), param_name: []const u8) BuildError!void {
    if (param_name.len == 0 or param_name.len > uapi.name_max) return error.InvalidRequest;
    if (std.mem.findScalar(u8, param_name, 0) != null) return error.InvalidRequest;
    codec.appendAttrString(gpa, list, uapi.ATTR.PARAM_NAME, param_name) catch |e| switch (e) {
        error.AttrTooLong => return error.InvalidRequest,
        error.OutOfMemory => return error.OutOfMemory,
    };
}

/// Attributes of a `DEVLINK_CMD_PARAM_SET`: handle, name, type, cmode, value.
/// Needs **CAP_NET_ADMIN**.
///
/// The `PARAM_TYPE` sent is derived from `value`'s variant, so it can never
/// disagree with the width of the data that follows it — the one mistake this
/// message shape invites.
///
/// A `.flag` value of `false` is expressed by *omitting* `PARAM_VALUE_DATA`,
/// which is how the kernel's flag policy reads "off".
pub fn appendSet(
    gpa: std.mem.Allocator,
    list: *std.ArrayList(u8),
    h: handle.Handle,
    param_name: []const u8,
    cmode: uapi.ParamCmode,
    value: Value,
) BuildError!void {
    try handle.append(gpa, list, h);
    try appendSetBody(gpa, list, param_name, cmode, value);
}

/// Attributes of a `DEVLINK_CMD_PORT_PARAM_SET`: the port handle (device and port index), name, type, cmode and
/// value. Needs **CAP_NET_ADMIN**; the value rules are `appendSet`'s.
pub fn appendSetPort(
    gpa: std.mem.Allocator,
    list: *std.ArrayList(u8),
    p: handle.PortHandle,
    param_name: []const u8,
    cmode: uapi.ParamCmode,
    value: Value,
) BuildError!void {
    try handle.appendPort(gpa, list, p);
    try appendSetBody(gpa, list, param_name, cmode, value);
}

fn appendSetBody(
    gpa: std.mem.Allocator,
    list: *std.ArrayList(u8),
    param_name: []const u8,
    cmode: uapi.ParamCmode,
    value: Value,
) BuildError!void {
    try appendName(gpa, list, param_name);
    try codec.appendAttrU8(gpa, list, uapi.ATTR.PARAM_TYPE, @backingInt(value.paramType()));
    try codec.appendAttrU8(gpa, list, uapi.ATTR.PARAM_VALUE_CMODE, @backingInt(cmode));
    switch (value) {
        .uint8 => |x| try codec.appendAttrU8(gpa, list, uapi.ATTR.PARAM_VALUE_DATA, x),
        .uint16 => |x| try codec.appendAttrU16(gpa, list, uapi.ATTR.PARAM_VALUE_DATA, x),
        .uint32 => |x| try codec.appendAttrU32(gpa, list, uapi.ATTR.PARAM_VALUE_DATA, x),
        .uint64 => |x| try uapi.appendAttrU64(gpa, list, uapi.ATTR.PARAM_VALUE_DATA, x),
        .flag => |on| if (on) codec.appendAttr(gpa, list, uapi.ATTR.PARAM_VALUE_DATA, &.{}) catch |e| switch (e) {
            error.AttrTooLong => unreachable, // empty payload
            error.OutOfMemory => return error.OutOfMemory,
        },
        .string => |*b| codec.appendAttrString(gpa, list, uapi.ATTR.PARAM_VALUE_DATA, b.get()) catch |e| switch (e) {
            error.AttrTooLong => return error.InvalidRequest,
            error.OutOfMemory => return error.OutOfMemory,
        },
        .binary, .unknown => |*b| codec.appendAttr(gpa, list, uapi.ATTR.PARAM_VALUE_DATA, b.get()) catch |e| switch (e) {
            error.AttrTooLong => return error.InvalidRequest,
            error.OutOfMemory => return error.OutOfMemory,
        },
    }
}

// ── complete requests ──────────────────────────────────────────────────────

/// Build a `DEVLINK_CMD_PARAM_GET` **dump** — every parameter of every
/// instance, which is what `Devlink.params` sends. The `filter` that method
/// takes is applied to the replies, not to this message.
pub fn buildParams(
    gpa: std.mem.Allocator,
    family_id: u16,
    seq: u32,
) request.Error![]u8 {
    return request.buildSimple(gpa, family_id, seq, uapi.CMD.PARAM_GET, true, null);
}

/// Build a `DEVLINK_CMD_PARAM_GET` for one named parameter — what
/// `Devlink.param` sends.
pub fn buildParam(
    gpa: std.mem.Allocator,
    family_id: u16,
    seq: u32,
    h: handle.Handle,
    param_name: []const u8,
) request.Error![]u8 {
    var b = try request.begin(gpa, family_id, seq, uapi.CMD.PARAM_GET, false);
    errdefer b.deinit();
    try appendGetByName(gpa, &b.list, h, param_name);
    return b.finish();
}

/// Build a `DEVLINK_CMD_PARAM_SET` — what `Devlink.setParam` sends. Needs
/// **CAP_NET_ADMIN** on the socket that sends it.
pub fn buildSetParam(
    gpa: std.mem.Allocator,
    family_id: u16,
    seq: u32,
    h: handle.Handle,
    param_name: []const u8,
    cmode: uapi.ParamCmode,
    value: Value,
) request.Error![]u8 {
    var b = try request.begin(gpa, family_id, seq, uapi.CMD.PARAM_SET, false);
    errdefer b.deinit();
    try appendSet(gpa, &b.list, h, param_name, cmode, value);
    return b.finish();
}

/// Build a `DEVLINK_CMD_PORT_PARAM_GET` **dump** — every per-port parameter on the system (what
/// `Devlink.portParams` sends); the filter is applied to the replies.
pub fn buildPortParams(
    gpa: std.mem.Allocator,
    family_id: u16,
    seq: u32,
) request.Error![]u8 {
    return request.buildSimple(gpa, family_id, seq, uapi.CMD.PORT_PARAM_GET, true, null);
}

/// Build a `DEVLINK_CMD_PORT_PARAM_GET` for one named parameter of one port.
pub fn buildPortParam(
    gpa: std.mem.Allocator,
    family_id: u16,
    seq: u32,
    p: handle.PortHandle,
    param_name: []const u8,
) request.Error![]u8 {
    var b = try request.begin(gpa, family_id, seq, uapi.CMD.PORT_PARAM_GET, false);
    errdefer b.deinit();
    try appendGetPortByName(gpa, &b.list, p, param_name);
    return b.finish();
}

/// Build a `DEVLINK_CMD_PORT_PARAM_SET` — what `Devlink.setPortParam` sends. Needs **CAP_NET_ADMIN**.
pub fn buildSetPortParam(
    gpa: std.mem.Allocator,
    family_id: u16,
    seq: u32,
    p: handle.PortHandle,
    param_name: []const u8,
    cmode: uapi.ParamCmode,
    value: Value,
) request.Error![]u8 {
    var b = try request.begin(gpa, family_id, seq, uapi.CMD.PORT_PARAM_SET, false);
    errdefer b.deinit();
    try appendSetPort(gpa, &b.list, p, param_name, cmode, value);
    return b.finish();
}

// ── tests ──────────────────────────────────────────────────────────────────

const testing = std.testing;
const native_endian = @import("builtin").cpu.arch.endian();

const ValueSpec = struct { cmode: uapi.ParamCmode, data: ?[]const u8 };

/// Build a `DEVLINK_ATTR_PARAM` nest with raw `PARAM_VALUE_DATA` payloads, so
/// a test can feed a width the type does not declare.
fn buildParamNest(
    gpa: std.mem.Allocator,
    list: *std.ArrayList(u8),
    param_name: []const u8,
    t: ?u8,
    generic: bool,
    specs: []const ValueSpec,
) !void {
    const nest = try codec.nestBegin(gpa, list, uapi.ATTR.PARAM);
    try codec.appendAttrString(gpa, list, uapi.ATTR.PARAM_NAME, param_name);
    if (generic) try codec.appendAttr(gpa, list, uapi.ATTR.PARAM_GENERIC, &.{});
    const vl = try codec.nestBegin(gpa, list, uapi.ATTR.PARAM_VALUES_LIST);
    for (specs) |s| {
        const v = try codec.nestBegin(gpa, list, uapi.ATTR.PARAM_VALUE);
        if (s.data) |d| try codec.appendAttr(gpa, list, uapi.ATTR.PARAM_VALUE_DATA, d);
        try codec.appendAttrU8(gpa, list, uapi.ATTR.PARAM_VALUE_CMODE, @backingInt(s.cmode));
        try codec.nestEnd(list, v);
    }
    try codec.nestEnd(list, vl);
    // Deliberately last: the decoder must not depend on PARAM_TYPE coming
    // before the values it describes.
    if (t) |x| try codec.appendAttrU8(gpa, list, uapi.ATTR.PARAM_TYPE, x);
    try codec.nestEnd(list, nest);
}

test "parse dispatches the value width on PARAM_TYPE, even when it comes last" {
    const gpa = testing.allocator;
    var list: std.ArrayList(u8) = .empty;
    defer list.deinit(gpa);
    try handle.append(gpa, &list, .pci("0000:65:00.0"));
    try buildParamNest(gpa, &list, "max_macs", @backingInt(uapi.ParamType.u32_), true, &.{
        .{ .cmode = .driverinit, .data = &.{ 0x80, 0x00, 0x00, 0x00 } },
    });

    var p = try parse(gpa, list.items);
    defer p.deinit(gpa);
    try testing.expectEqualStrings("max_macs", p.name());
    try testing.expect(p.generic);
    try testing.expectEqual(@as(?uapi.ParamType, .u32_), p.type);
    try testing.expectEqualStrings("0000:65:00.0", p.handle.dev());
    try testing.expectEqual(@as(usize, 1), p.values.len);

    const di = p.forCmode(.driverinit).?;
    try testing.expectEqual(@as(?u64, 128), di.value.?.asInt());
    try testing.expectEqual(Value{ .uint32 = 128 }, di.value.?);
    try testing.expect(p.forCmode(.runtime) == null);
}

test "parse handles every declared type" {
    const gpa = testing.allocator;
    const cases = [_]struct { t: uapi.ParamType, data: []const u8, want: Value }{
        .{ .t = .u8_, .data = &.{7}, .want = .{ .uint8 = 7 } },
        .{ .t = .u16_, .data = &.{ 0x01, 0x02 }, .want = .{ .uint16 = 0x0201 } },
        .{ .t = .u32_, .data = &.{ 1, 0, 0, 0 }, .want = .{ .uint32 = 1 } },
        .{ .t = .u64_, .data = &.{ 0, 0, 0, 0, 0, 0, 0, 1 }, .want = .{ .uint64 = 1 << 56 } },
        .{ .t = .flag, .data = &.{}, .want = .{ .flag = true } },
    };
    for (cases) |c| {
        if (native_endian != .little and (c.t == .u16_ or c.t == .u32_ or c.t == .u64_)) continue;
        var list: std.ArrayList(u8) = .empty;
        defer list.deinit(gpa);
        try buildParamNest(gpa, &list, "p", @backingInt(c.t), false, &.{
            .{ .cmode = .runtime, .data = c.data },
        });
        var p = try parse(gpa, list.items);
        defer p.deinit(gpa);
        try testing.expectEqual(c.want, p.forCmode(.runtime).?.value.?);
    }

    // Strings are their own case: the payload keeps its NUL on the wire.
    var list: std.ArrayList(u8) = .empty;
    defer list.deinit(gpa);
    try buildParamNest(gpa, &list, "p", @backingInt(uapi.ParamType.string), false, &.{
        .{ .cmode = .permanent, .data = "flash\x00" },
    });
    var p = try parse(gpa, list.items);
    defer p.deinit(gpa);
    try testing.expectEqualStrings("flash", p.forCmode(.permanent).?.value.?.asBytes().?);
}

test "a declared width the data does not match is a malformed reply" {
    const gpa = testing.allocator;
    var list: std.ArrayList(u8) = .empty;
    defer list.deinit(gpa);
    // Declared u32, sent 8 bytes wide.
    try buildParamNest(gpa, &list, "p", @backingInt(uapi.ParamType.u32_), false, &.{
        .{ .cmode = .runtime, .data = &.{ 0, 0, 0, 0, 0, 0, 0, 0 } },
    });
    try testing.expectError(error.BadLength, parse(gpa, list.items));
}

test "an unknown PARAM_TYPE keeps the raw bytes instead of dropping the value" {
    const gpa = testing.allocator;
    var list: std.ArrayList(u8) = .empty;
    defer list.deinit(gpa);
    try buildParamNest(gpa, &list, "future", 200, false, &.{
        .{ .cmode = .runtime, .data = &.{ 0xde, 0xad } },
    });
    var p = try parse(gpa, list.items);
    defer p.deinit(gpa);
    try testing.expectEqual(@as(u8, 200), @backingInt(p.type.?));
    try testing.expectEqualSlices(u8, &.{ 0xde, 0xad }, p.forCmode(.runtime).?.value.?.asBytes().?);
}

test "a cmode with no data is 'supported but unset', not absent" {
    const gpa = testing.allocator;
    var list: std.ArrayList(u8) = .empty;
    defer list.deinit(gpa);
    try buildParamNest(gpa, &list, "enable_roce", @backingInt(uapi.ParamType.flag), true, &.{
        .{ .cmode = .runtime, .data = &.{} },
        .{ .cmode = .permanent, .data = null },
    });
    var p = try parse(gpa, list.items);
    defer p.deinit(gpa);
    try testing.expectEqual(@as(usize, 2), p.values.len);
    try testing.expectEqual(Value{ .flag = true }, p.forCmode(.runtime).?.value.?);
    // Present entry, absent value.
    try testing.expect(p.forCmode(.permanent) != null);
    try testing.expect(p.forCmode(.permanent).?.value == null);
}

test "reloadWouldChange compares runtime against driverinit" {
    const gpa = testing.allocator;
    var list: std.ArrayList(u8) = .empty;
    defer list.deinit(gpa);
    try buildParamNest(gpa, &list, "enable_roce", @backingInt(uapi.ParamType.u8_), true, &.{
        .{ .cmode = .runtime, .data = &.{1} },
        .{ .cmode = .driverinit, .data = &.{0} },
    });
    var p = try parse(gpa, list.items);
    defer p.deinit(gpa);
    try testing.expect(p.reloadWouldChange());

    list.clearRetainingCapacity();
    try buildParamNest(gpa, &list, "enable_roce", @backingInt(uapi.ParamType.u8_), true, &.{
        .{ .cmode = .runtime, .data = &.{1} },
        .{ .cmode = .driverinit, .data = &.{1} },
    });
    var q = try parse(gpa, list.items);
    defer q.deinit(gpa);
    try testing.expect(!q.reloadWouldChange());

    // A parameter with only one cmode cannot be changed by a reload.
    list.clearRetainingCapacity();
    try buildParamNest(gpa, &list, "x", @backingInt(uapi.ParamType.u8_), false, &.{
        .{ .cmode = .runtime, .data = &.{1} },
    });
    var r = try parse(gpa, list.items);
    defer r.deinit(gpa);
    try testing.expect(!r.reloadWouldChange());
}

test "a values list longer than max_values is refused, not allocated" {
    const gpa = testing.allocator;
    var list: std.ArrayList(u8) = .empty;
    defer list.deinit(gpa);
    var specs: [max_values + 1]ValueSpec = undefined;
    for (&specs) |*s| s.* = .{ .cmode = .runtime, .data = &.{1} };
    try buildParamNest(gpa, &list, "p", @backingInt(uapi.ParamType.u8_), false, &specs);
    try testing.expectError(error.BadLength, parse(gpa, list.items));
}

test "hostile nesting is a typed error" {
    const gpa = testing.allocator;
    // PARAM nest claiming more than the buffer holds.
    try testing.expectError(error.Truncated, parse(gpa, &.{ 0x40, 0x00, 0x50, 0x00, 0x01 }));
    // Inner values-list TLV truncated.
    try testing.expectError(error.Truncated, parse(gpa, &.{
        0x0c, 0x00, 0x50, 0x00, // PARAM nest, len 12
        0x40, 0x00, 0x54, 0x00, // PARAM_VALUES_LIST claiming 64 bytes
        0x00, 0x00, 0x00, 0x00,
    }));
}

test "appendSet derives PARAM_TYPE from the value, so they cannot disagree" {
    if (native_endian != .little) return error.SkipZigTest;
    const gpa = testing.allocator;
    var list: std.ArrayList(u8) = .empty;
    defer list.deinit(gpa);
    try appendSet(gpa, &list, .pci("0000:00:00.0"), "max_macs", .driverinit, .{ .uint32 = 128 });
    try testing.expectEqualSlices(u8, &.{
        0x0d, 0x00, 0x51, 0x00, // PARAM_NAME, len 13
        'm',  'a',  'x',  '_',
        'm',  'a',  'c',  's',
        0x00, 0x00, 0x00, 0x00,
        0x05, 0x00, 0x53, 0x00, // PARAM_TYPE
        0x03, 0x00, 0x00, 0x00, // u32_ = 3
        0x05, 0x00, 0x57, 0x00, // PARAM_VALUE_CMODE
        0x01, 0x00, 0x00, 0x00, // driverinit = 1
        0x08, 0x00, 0x56, 0x00, // PARAM_VALUE_DATA
        0x80, 0x00, 0x00, 0x00,
    }, list.items[28..]);
}

test "appendSet expresses a false flag by omitting the data attribute" {
    if (native_endian != .little) return error.SkipZigTest;
    const gpa = testing.allocator;
    var on: std.ArrayList(u8) = .empty;
    defer on.deinit(gpa);
    var off: std.ArrayList(u8) = .empty;
    defer off.deinit(gpa);
    try appendSet(gpa, &on, .pci("0000:00:00.0"), "enable_roce", .runtime, .{ .flag = true });
    try appendSet(gpa, &off, .pci("0000:00:00.0"), "enable_roce", .runtime, .{ .flag = false });
    // "on" carries exactly one extra 4-byte TLV: the empty DATA attribute.
    try testing.expectEqual(off.items.len + 4, on.items.len);
    try testing.expectEqualSlices(u8, off.items, on.items[0..off.items.len]);
    try testing.expectEqualSlices(u8, &.{ 0x04, 0x00, 0x56, 0x00 }, on.items[off.items.len..]);
}

test "appendSet round-trips through the decoder for every integer width" {
    const gpa = testing.allocator;
    const vals = [_]Value{
        .{ .uint8 = 0xff },
        .{ .uint16 = 0xbeef },
        .{ .uint32 = 0xdeadbeef },
        .{ .uint64 = 0x0123456789abcdef },
        .{ .string = try Bytes.from("driver") },
    };
    for (vals) |v| {
        var msg: std.ArrayList(u8) = .empty;
        defer msg.deinit(gpa);
        try appendSet(gpa, &msg, .pci("0000:00:00.0"), "p", .runtime, v);

        // Re-shape the flat SET attributes into the nested GET form and decode.
        var reply: std.ArrayList(u8) = .empty;
        defer reply.deinit(gpa);
        const nest = try codec.nestBegin(gpa, &reply, uapi.ATTR.PARAM);
        try codec.appendAttrString(gpa, &reply, uapi.ATTR.PARAM_NAME, "p");
        try codec.appendAttrU8(gpa, &reply, uapi.ATTR.PARAM_TYPE, @backingInt(v.paramType()));
        const vl = try codec.nestBegin(gpa, &reply, uapi.ATTR.PARAM_VALUES_LIST);
        const one = try codec.nestBegin(gpa, &reply, uapi.ATTR.PARAM_VALUE);
        // Copy the DATA attribute verbatim out of the request.
        var it: codec.AttrIterator = .{ .buf = msg.items };
        while (try it.next()) |a| {
            if (a.type == uapi.ATTR.PARAM_VALUE_DATA)
                try codec.appendAttr(gpa, &reply, uapi.ATTR.PARAM_VALUE_DATA, a.data);
        }
        try codec.appendAttrU8(gpa, &reply, uapi.ATTR.PARAM_VALUE_CMODE, @backingInt(uapi.ParamCmode.runtime));
        try codec.nestEnd(&reply, one);
        try codec.nestEnd(&reply, vl);
        try codec.nestEnd(&reply, nest);

        var p = try parse(gpa, reply.items);
        defer p.deinit(gpa);
        try testing.expectEqual(v, p.forCmode(.runtime).?.value.?);
    }
}

test "appendSet rejects a name the kernel would reject" {
    const gpa = testing.allocator;
    var list: std.ArrayList(u8) = .empty;
    defer list.deinit(gpa);
    const h: handle.Handle = .pci("0000:00:00.0");
    try testing.expectError(error.InvalidRequest, appendSet(gpa, &list, h, "", .runtime, .{ .flag = true }));
    try testing.expectError(error.InvalidRequest, appendSet(gpa, &list, h, "a\x00b", .runtime, .{ .flag = true }));
    try testing.expectError(error.InvalidRequest, appendSet(
        gpa,
        &list,
        h,
        strRepeat("n", uapi.name_max + 1),
        .runtime,
        .{ .flag = true },
    ));
}

test "Bytes.from bounds the value length" {
    try testing.expectError(error.InvalidRequest, Bytes.from(strRepeat("v", uapi.value_max + 1)));
    const b = try Bytes.from(strRepeat("v", uapi.value_max));
    try testing.expectEqual(@as(usize, uapi.value_max), b.get().len);
}

/// PARAM_GET reply attribute lists for `fuzzParam`, in the format `Smith.slice` reads (see
/// `testkit.fuzz`): a little-endian u32 length, then the frame.
///
/// ⭐ Built at run time by the value tests' own builders and this module's own
/// encoders rather than quoted as hex. A devlink attribute is a netlink TLV,
/// whose length and scalars are HOST byte order, so a hex corpus would be a
/// little-endian one and the counts pinned below would be false on a
/// big-endian target instead of failing there.
const Corpus = struct {
    scratch: [8192]u8 = undefined,
    store: [8192]u8 = undefined,
    used: usize = 0,
    entries: [8][]const u8 = undefined,
    n: usize = 0,

    fn push(self: *Corpus, frame: []const u8) void {
        const sd = testkit.fuzz.seedInto(self.store[self.used..], frame);
        self.entries[self.n] = sd;
        self.used += sd.len;
        self.n += 1;
    }

    fn build(self: *Corpus) ![]const []const u8 {
        var fba = std.heap.FixedBufferAllocator.init(&self.scratch);
        const gpa = fba.allocator();

        // A u32 parameter with both a runtime and a driverinit value: the
        // shape `reloadWouldChange` exists for.
        var u32_param: std.ArrayList(u8) = .empty;
        try handle.append(gpa, &u32_param, .pci("0000:65:00.0"));
        try buildParamNest(gpa, &u32_param, "max_macs", @backingInt(uapi.ParamType.u32_), true, &.{
            .{ .cmode = .runtime, .data = &[_]u8{ 128, 0, 0, 0 } },
            .{ .cmode = .driverinit, .data = &[_]u8{ 64, 0, 0, 0 } },
        });
        self.push(u32_param.items);

        // A flag parameter: PARAM_VALUE_DATA is present but empty.
        var flag_param: std.ArrayList(u8) = .empty;
        try handle.append(gpa, &flag_param, .pci("0000:65:00.0"));
        try buildParamNest(gpa, &flag_param, "enable_roce", @backingInt(uapi.ParamType.flag), true, &.{
            .{ .cmode = .driverinit, .data = &.{} },
        });
        self.push(flag_param.items);

        // A string parameter.
        var str_param: std.ArrayList(u8) = .empty;
        try handle.append(gpa, &str_param, .pci("0000:65:00.0"));
        try buildParamNest(gpa, &str_param, "fw_load_policy", @backingInt(uapi.ParamType.string), false, &.{
            .{ .cmode = .permanent, .data = "flash" },
        });
        self.push(str_param.items);

        // ── the refusals and the degenerate shapes ─────────────────────────
        // No PARAM_TYPE at all: the decoder cannot know the value's width.
        var untyped: std.ArrayList(u8) = .empty;
        try handle.append(gpa, &untyped, .pci("0000:65:00.0"));
        try buildParamNest(gpa, &untyped, "max_macs", null, false, &.{
            .{ .cmode = .runtime, .data = &[_]u8{ 128, 0, 0, 0 } },
        });
        self.push(untyped.items);
        // A u32 parameter whose value is two octets wide.
        var narrow: std.ArrayList(u8) = .empty;
        try handle.append(gpa, &narrow, .pci("0000:65:00.0"));
        try buildParamNest(gpa, &narrow, "max_macs", @backingInt(uapi.ParamType.u32_), false, &.{
            .{ .cmode = .runtime, .data = &[_]u8{ 128, 0 } },
        });
        self.push(narrow.items);
        // The handle with no PARAM nest, and an attribute header declaring
        // 0x40 octets over a 2-octet buffer.
        var no_nest: std.ArrayList(u8) = .empty;
        try handle.append(gpa, &no_nest, .pci("0000:65:00.0"));
        self.push(no_nest.items);
        self.push(&[_]u8{ 0x40, 0x00 });

        return self.entries[0..self.n];
    }
};

const fz = @import("fuzz_test.zig");
const ParamMark = fz.Marker(enum { decoded, refused, valued });

test "fuzz: parameter decoding never crashes" {
    var corpus: Corpus = .{};
    try testing.fuzz({}, fuzzParamSmith, .{ .corpus = try corpus.build() });
}

test "fuzz driver: DEVLINK_FUZZ (param)" {
    try fz.fuzz_driver.run(fuzzParam, .{ .prefix = "DEVLINK_FUZZ", .name = "devlink-param" });
}

test "fuzz harness: param, 500 seeds, reaches every outcome" {
    try ParamMark.reach(fuzzParam, "devlink-param", 500);
}

fn fuzzParamSmith(_: void, smith: *std.testing.Smith) !void {
    try fuzzParam(std.testing.Smith, smith, testing.allocator);
}

fn fuzzParam(comptime S: type, src: *S, gpa: std.mem.Allocator) anyerror!void {
    var corpus: Corpus = .{};
    const entries = corpus.build() catch return;
    var buf: [512]u8 = undefined;
    // ⚠ One `src.slice` call, never `src.bytes` followed by a ranged
    // length. `bytes` takes `@min(buf.len, in.len)` octets and the ranged draw
    // then finds fewer than the eight it needs and returns the range MINIMUM,
    // so `len` was 0 for every seed and `parse` was handed an empty attribute
    // list with the reply sitting unread in `buf`.
    //
    // ⛔ And it looked HEALTHIER that way. Measured 2026-09-07 over the corpus
    // above: **0 of 7 seeds non-empty, 7 of 7 "decoded" and 0 carrying a value
    // before; 7 of 7 non-empty, 5 decoded and 4 valued after.** An empty
    // attribute list is a legal devlink reply — every field is optional — so
    // `parse("")` succeeds, and the collapsed harness scored a perfect 7 of 7
    // while never entering the PARAM nest or its value list.
    const len: usize = fz.drawInput(S, src, &buf, entries);
    if (parse(gpa, buf[0..len])) |p| {
        var v = p;
        _ = v.reloadWouldChange();
        ParamMark.mark(.decoded);
        if (v.values.len != 0) ParamMark.mark(.valued);
        v.deinit(gpa);
    } else |_| ParamMark.mark(.refused);
}

test "corpus: every param seed reaches the parser, and the decoded count is pinned" {
    // ⭐ The measurement, executable rather than written in a comment, over
    // the SAME corpus the harness gets. `nonempty` is the reach claim and the
    // only check that catches a seed grown past the harness's buffer, which
    // `Smith.slice` reads back as the EMPTY one, silently. The parse counts
    // are pinned rather than asserted `> 0`: a corpus of nothing but refusals
    // would score full marks on reach while exercising only the error path.
    //
    // `valued` is the second number: `parse` answers with an all-absent
    // `Param` for a reply carrying no PARAM nest, so "decoded" alone would
    // count a corpus that never reached the value list as a full success.
    var corpus: Corpus = .{};
    const entries = try corpus.build();
    var nonempty: usize = 0;
    var decoded: usize = 0;
    var valued: usize = 0;
    for (entries) |sd| {
        var smith: std.testing.Smith = .{ .in = sd };
        var buf: [512]u8 = undefined;
        const len: usize = smith.slice(&buf);
        if (len != 0) nonempty += 1;
        if (parse(testing.allocator, buf[0..len])) |p| {
            decoded += 1;
            var v = p;
            if (v.values.len != 0) valued += 1;
            v.deinit(testing.allocator);
        } else |_| {}
    }
    try testing.expectEqual(entries.len, nonempty);
    try testing.expectEqual(@as(usize, 5), decoded);
    try testing.expectEqual(@as(usize, 4), valued);
}

test "buildSetParam frames a whole PARAM_SET, headers and all" {
    const gpa = testing.allocator;
    const msg = try buildSetParam(
        gpa,
        0x19,
        77,
        .pci("0000:65:00.0"),
        "max_macs",
        .driverinit,
        .{ .uint32 = 128 },
    );
    defer gpa.free(msg);

    var it: codec.MessageIterator = .{ .buf = msg };
    const m = (try it.next()).?;
    try testing.expect((try it.next()) == null);
    // Header: the family id the caller passed, REQUEST|ACK, its sequence
    // number, and a pid the kernel is to fill in.
    try testing.expectEqual(@as(u16, 0x19), m.type);
    try testing.expectEqual(@as(u16, codec.NLM_F_REQUEST | codec.NLM_F_ACK), m.flags);
    try testing.expectEqual(@as(u32, 77), m.seq);
    try testing.expectEqual(@as(u32, 0), m.pid);
    try testing.expectEqual(@as(u32, @intCast(msg.len)), std.mem.readInt(u32, msg[0..4], .little));
    // genlmsghdr: the command and the family version.
    const p = try genl.splitPayload(m.payload);
    try testing.expectEqual(uapi.CMD.PARAM_SET, p.cmd);
    try testing.expectEqual(uapi.family_version, m.payload[1]);

    // Every attribute this command must carry, by type and value.
    var attrs: codec.AttrIterator = .{ .buf = p.attrs };
    var seen_name = false;
    var seen_type = false;
    var seen_cmode = false;
    var seen_data = false;
    while (try attrs.next()) |a| switch (a.type) {
        uapi.ATTR.PARAM_NAME => {
            try testing.expectEqualStrings("max_macs", a.asString());
            seen_name = true;
        },
        uapi.ATTR.PARAM_TYPE => {
            try testing.expectEqual(@backingInt(uapi.ParamType.u32_), try a.asU8());
            seen_type = true;
        },
        uapi.ATTR.PARAM_VALUE_CMODE => {
            try testing.expectEqual(@backingInt(uapi.ParamCmode.driverinit), try a.asU8());
            seen_cmode = true;
        },
        uapi.ATTR.PARAM_VALUE_DATA => {
            try testing.expectEqual(@as(u32, 128), try a.asU32());
            seen_data = true;
        },
        else => {},
    };
    try testing.expect(seen_name and seen_type and seen_cmode and seen_data);
    const h = try handle.parse(p.attrs);
    try testing.expectEqualStrings("0000:65:00.0", h.dev());
}

test "buildSetParam omits PARAM_VALUE_DATA for a flag that is off" {
    const gpa = testing.allocator;
    const h: handle.Handle = .pci("0000:65:00.0");

    const on = try buildSetParam(gpa, 0x19, 1, h, "enable_roce", .runtime, .{ .flag = true });
    defer gpa.free(on);
    const off = try buildSetParam(gpa, 0x19, 1, h, "enable_roce", .runtime, .{ .flag = false });
    defer gpa.free(off);

    try testing.expect(hasAttr(on[20..], uapi.ATTR.PARAM_VALUE_DATA));
    // "off" IS the absence of the attribute — the kernel's flag policy.
    try testing.expect(!(try hasAttrChecked(off[20..], uapi.ATTR.PARAM_VALUE_DATA)));
    try testing.expectEqual(on.len - 4, off.len);
}

fn hasAttr(attr_bytes: []const u8, want: u16) bool {
    return hasAttrChecked(attr_bytes, want) catch false;
}

fn hasAttrChecked(attr_bytes: []const u8, want: u16) codec.Error!bool {
    var it: codec.AttrIterator = .{ .buf = attr_bytes };
    while (try it.next()) |a| {
        if (a.type == want) return true;
    }
    return false;
}

test "buildParam / buildParams / buildSetParam: commands, flags, rejections" {
    const gpa = testing.allocator;
    const h: handle.Handle = .pci("0000:65:00.0");

    const dump = try buildParams(gpa, 0x19, 2);
    defer gpa.free(dump);
    var it: codec.MessageIterator = .{ .buf = dump };
    var m = (try it.next()).?;
    try testing.expect(m.flags & codec.NLM_F_DUMP != 0);
    try testing.expectEqual(uapi.CMD.PARAM_GET, (try genl.splitPayload(m.payload)).cmd);

    const one = try buildParam(gpa, 0x19, 2, h, "max_macs");
    defer gpa.free(one);
    it = .{ .buf = one };
    m = (try it.next()).?;
    try testing.expect(m.flags & codec.NLM_F_DUMP == 0);
    const p = try genl.splitPayload(m.payload);
    try testing.expectEqual(uapi.CMD.PARAM_GET, p.cmd);
    try testing.expect(hasAttr(p.attrs, uapi.ATTR.PARAM_NAME));
    // A GET names the parameter; it never carries a value or a type.
    try testing.expect(!hasAttr(p.attrs, uapi.ATTR.PARAM_VALUE_DATA));
    try testing.expect(!hasAttr(p.attrs, uapi.ATTR.PARAM_TYPE));

    try testing.expectError(error.InvalidRequest, buildParam(gpa, 0x19, 1, h, ""));
    try testing.expectError(error.InvalidRequest, buildSetParam(
        gpa,
        0x19,
        1,
        h,
        "a\x00b",
        .runtime,
        .{ .uint8 = 1 },
    ));
}

test "an oversized PARAM_VALUE_DATA is refused, on the binary branch and on the unknown one" {
    // ⛔ These two `value_max` checks are the only thing between a wire
    // attribute and a 128-byte fixed buffer, and until 2026-09-02 NOTHING
    // tested them: widening either bound to `value_max + 8` (or + 1000) left
    // the whole suite green in both modes. With the guard removed, a
    // 200-byte `PARAM_VALUE_DATA` panics in Debug (`index out of bounds:
    // index 200, len 128`) and in **ReleaseFast is accepted silently** — the
    // `@memcpy` runs 72 bytes past `Bytes.buf` and clobbers the `len` field
    // with the payload's own bytes.
    const gpa = testing.allocator;
    // EXACTLY one past the bound, not "comfortably over" it: a test that
    // sends 200 bytes still passes when the bound is widened to
    // `value_max + 8`, so it pins the existence of a check and not its VALUE
    // -- `feedback_mutate_the_constant`.
    const big = @as([uapi.value_max + 1]u8, @splat(0xAB));

    inline for ([_]uapi.ParamType{ .binary, @fromBackingInt(@intCast(200)) }) |t| {
        var msg: std.ArrayList(u8) = .empty;
        defer msg.deinit(gpa);
        try codec.appendAttrU8(gpa, &msg, uapi.ATTR.PARAM_TYPE, @backingInt(t));
        try codec.appendAttr(gpa, &msg, uapi.ATTR.PARAM_VALUE_DATA, &big);
        const attrs = msg.items;

        var it: codec.AttrIterator = .{ .buf = attrs };
        var ty: ?uapi.ParamType = null;
        var got: ?codec.Error!Value = null;
        while (try it.next()) |a| {
            if (a.type == uapi.ATTR.PARAM_TYPE) ty = @fromBackingInt(@intCast(try a.asU8()));
            if (a.type == uapi.ATTR.PARAM_VALUE_DATA) got = decodeData(ty.?, a);
        }
        try testing.expectError(error.BadLength, got.?);
    }

    // And the largest value that DOES fit is still accepted, so the bound is
    // pinned from both sides.
    var ok_msg: std.ArrayList(u8) = .empty;
    defer ok_msg.deinit(gpa);
    const small = @as([uapi.value_max]u8, @splat(0xCD));
    try codec.appendAttr(gpa, &ok_msg, uapi.ATTR.PARAM_VALUE_DATA, &small);
    var ok_it: codec.AttrIterator = .{ .buf = ok_msg.items };
    const a = (try ok_it.next()).?;
    const v = try decodeData(.binary, a);
    try testing.expectEqual(@as(u8, uapi.value_max), v.binary.len);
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

test "port parameter requests carry the port index; the set body is the device parameter's" {
    if (@import("builtin").cpu.arch.endian() != .little) return error.SkipZigTest;
    const gpa = testing.allocator;
    const ph: handle.PortHandle = .{ .handle = .pci("0000:65:00.0"), .index = 3 };

    const dump = try buildPortParams(gpa, 0x19, 1);
    defer gpa.free(dump);
    try testing.expectEqual(uapi.CMD.PORT_PARAM_GET, (try genl.splitPayload(dump[16..])).cmd);
    try testing.expect(std.mem.readInt(u16, dump[6..8], .little) & codec.NLM_F_DUMP != 0);

    const get = try buildPortParam(gpa, 0x19, 2, ph, "enable_roce");
    defer gpa.free(get);
    const gp = try genl.splitPayload(get[16..]);
    try testing.expectEqual(uapi.CMD.PORT_PARAM_GET, gp.cmd);
    var it: codec.AttrIterator = .{ .buf = gp.attrs };
    var saw_index = false;
    var saw_name = false;
    while (try it.next()) |a| switch (a.type) {
        uapi.ATTR.PORT_INDEX => {
            saw_index = true;
            try testing.expectEqual(@as(u32, 3), try a.asU32());
        },
        uapi.ATTR.PARAM_NAME => {
            saw_name = true;
            try testing.expectEqualStrings("enable_roce", a.asString());
        },
        else => {},
    };
    try testing.expect(saw_index and saw_name);

    // The set message is the device one with the port index after the handle: the same attributes follow.
    const port_set = try buildSetPortParam(gpa, 0x19, 3, ph, "enable_roce", .driverinit, .{ .flag = true });
    defer gpa.free(port_set);
    const pp = try genl.splitPayload(port_set[16..]);
    try testing.expectEqual(uapi.CMD.PORT_PARAM_SET, pp.cmd);
    var jt: codec.AttrIterator = .{ .buf = pp.attrs };
    var types: [8]u16 = undefined;
    var n: usize = 0;
    while (try jt.next()) |a| : (n += 1) types[n] = a.type;
    try testing.expectEqualSlices(u16, &.{ uapi.ATTR.BUS_NAME, uapi.ATTR.DEV_NAME, uapi.ATTR.PORT_INDEX, uapi.ATTR.PARAM_NAME, uapi.ATTR.PARAM_TYPE, uapi.ATTR.PARAM_VALUE_CMODE, uapi.ATTR.PARAM_VALUE_DATA }, types[0..n]);

    try testing.expectError(error.InvalidRequest, buildPortParam(gpa, 0x19, 2, ph, ""));
}

test "mutation 2026-11-28: a single port parameter is read and set by a request that is not a dump" {
    if (@import("builtin").cpu.arch.endian() != .little) return error.SkipZigTest;
    const gpa = testing.allocator;
    const ph: handle.PortHandle = .{ .handle = .pci("0000:65:00.0"), .index = 3 };
    const get = try buildPortParam(gpa, 0x19, 2, ph, "enable_roce");
    defer gpa.free(get);
    try testing.expectEqual(@as(u16, 0), std.mem.readInt(u16, get[6..8], .little) & codec.NLM_F_DUMP);
    const set = try buildSetPortParam(gpa, 0x19, 3, ph, "enable_roce", .driverinit, .{ .flag = true });
    defer gpa.free(set);
    try testing.expectEqual(@as(u16, 0), std.mem.readInt(u16, set[6..8], .little) & codec.NLM_F_DUMP);
}
