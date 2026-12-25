// SPDX-License-Identifier: MIT

//! nftables — manage the Linux firewall from Zig, two ways.
//!
//! **1. The JSON builder (this file, portable).** Construct tables/chains/
//! rules/sets with a typed Zig API and serialize them to the documented JSON
//! representation accepted by `nft -j -f -` (check first with `nft -c -j -f -`).
//! No privileges, no Linux, no kernel: the output is portable data a test can
//! diff and a config generator can ship. *Applying* it needs the `nft` binary.
//!
//! **2. The native nfnetlink backend (`wire.zig`/`expr.zig`/`socket.zig`,
//! Linux + `CAP_NET_ADMIN`).** Talk `NETLINK_NETFILTER` /
//! `NFNL_SUBSYS_NFTABLES` straight to the kernel: transactional batches,
//! `NFT_MSG_*` object messages, the full rule-expression vocabulary, and dumps
//! decoded back into typed structs. No `nft` binary anywhere in the loop, and
//! failures name *which* command of a batch the kernel refused.
//!
//! Which one to use:
//!
//! | | JSON builder | native backend |
//! |---|---|---|
//! | needs `nft` installed | yes | no |
//! | needs Linux + CAP_NET_ADMIN | only to apply | yes |
//! | testable without privileges | fully | build + decode only |
//! | error reporting | `nft`'s stderr | per-command, with the kernel's ext-ACK |
//! | atomicity | `nft -f` is one batch | one `sendmsg`, all-or-nothing |
//!
//! Both speak the **same vocabulary enums** (`types.zig`, re-exported here), so
//! a ruleset can be described once and emitted either way — which is exactly
//! what the JSON↔native consistency test does.
//!
//! Scope of the JSON path: the ruleset-building subset of the schema —
//! `add`/`create`/`delete`/`flush` over table/chain/rule/set (+ `flush
//! ruleset`) and the common expression/statement vocabulary. Scope of the
//! native path: table/chain/rule/set/set-element objects, batch commit with
//! error attribution, dumps, and the `payload`/`cmp`/`meta`/`ct`/`bitwise`/
//! `lookup`/`counter`/`immediate`/`limit`/`log`/`nat`/`masq` expressions.
//!
//! Provenance: the JSON path is clean-room from the documented libnftables
//! JSON schema (libnftables-json(5) / the nftables wiki "JSON representation").
//! The native path is clean-room from the kernel UAPI headers
//! (`linux/netfilter/nfnetlink.h`, `linux/netfilter/nf_tables.h`,
//! `linux/netfilter.h`) plus byte-exact captures of a stock `nft` binary's
//! netlink traffic (`goldens.zig`). No libnftables, libnftnl, libmnl or
//! nftables source was consulted or copied. See `/NOTICE`.

const std = @import("std");
const builtin = @import("builtin");

pub const meta = .{
    // The module catalog's one-line entry. This IS the source of truth:
    // README.md's table is rendered from it by `zig build gen-catalog`.
    .doc = "Typed firewall-ruleset builder → libnftables JSON for `nft -j -f -` (families/chains/rules/sets, match + verdict statements)",
    // The catalog's Platform cell. Prose, because it carries nuance the
    // `platform` enum below cannot -- "any (packer: linux)", "amd64 asm +
    // portable fallback". Rendered by `gen-catalog` alongside `doc`.
    .platform_note = "any (apply: linux)",
    // The JSON builder and the whole wire layer are portable; only `Socket`
    // is Linux-gated (behind `builtin.os.tag`, so this module still builds
    // everywhere).
    .targets = .{.linux64},
    .platform = .any,
    .role = .codec,
    .concurrency = .reentrant, // Socket itself is single_owner
    .model_after = "libnftables JSON (nft -j) schema + kernel UAPI nf_tables.h",
    .deps = .{"netlink"}, // Socket's nlmsghdr/nlattr codec is shared with netlink
};

// ── shared vocabulary ───────────────────────────────────────────────────────
// The enums both backends speak live in `types.zig`; they are re-exported here
// unchanged so the JSON builder's public surface is exactly what it was.

pub const types = @import("types.zig");

const JsonError = types.JsonError;

// `std.json`'s serializer only admits `error.WriteFailed` from a
// `jsonStringify`, so a refusal made INSIDE one (an Expr/Stmt chain nested past
// `max_json_depth`, a `ct timeout` naming a state twice) is recorded in the
// `JsonCall` of the `writeJson` that is serializing, answered with
// `error.WriteFailed`, and turned into its own error by `Ruleset.writeJson` /
// `toJson`.
//
// The state belongs to the CALL and travels with the writer: `writeJson`
// serializes into the `w` of a `JsonCall` that lives in its own frame and
// passes every byte on to the caller's writer; a `jsonStringify` recognises it
// by the vtable of `jw.writer` and reaches the call with `@fieldParentPtr`.
// Nothing is thread-local, so a writer that suspends in `std.Io` (another task
// on this thread, or this one resumed on another thread) keeps its own depth
// and fault. A value given straight to `std.json` (no `writeJson`) has no call:
// the `Expr`/`Stmt` depth cannot be counted then, and `jw.indent_level`
// (JSON nesting, `direct_json_levels`) bounds the recursion instead; a refusal
// there is a plain `error.WriteFailed`.
const JsonFault = enum { none, too_deep, duplicate_key };
const JsonCall = struct {
    /// What `jsonStringify` writes into; unbuffered, it hands each piece to `out`.
    w: std.Io.Writer,
    out: *std.Io.Writer,
    depth: u32 = 0,
    fault: JsonFault = .none,

    const vtable: std.Io.Writer.VTable = .{ .drain = drain };

    fn init(out: *std.Io.Writer) JsonCall {
        return .{ .w = .{ .vtable = &vtable, .buffer = &.{} }, .out = out };
    }

    fn drain(w: *std.Io.Writer, data: []const []const u8, splat: usize) std.Io.Writer.Error!usize {
        const self: *JsonCall = @fieldParentPtr("w", w);
        return self.out.writeSplat(data, splat);
    }

    /// The call a `jsonStringify` writer belongs to, null for a writer that is not a `writeJson`'s.
    fn of(w: *const std.Io.Writer) ?*JsonCall {
        if (w.vtable != &vtable) return null;
        const mutable: *std.Io.Writer = @constCast(w);
        return @fieldParentPtr("w", mutable);
    }
};

/// JSON nesting levels allowed to a value stringified straight through `std.json`.
const direct_json_levels = 4 * max_json_depth;

/// Nesting limit of `Expr`/`Stmt` values (each pointer/slice hop is one level);
/// hand-built chains are the caller's, and an unbounded one overflows the stack.
pub const max_json_depth: u32 = 32;

fn enterJson(jw: anytype) JsonError!void {
    const c = JsonCall.of(jw.writer) orelse {
        if (jw.indent_level > direct_json_levels) return error.WriteFailed;
        return;
    };
    if (c.depth >= max_json_depth) {
        c.fault = .too_deep;
        return error.WriteFailed;
    }
    c.depth += 1;
}

fn leaveJson(jw: anytype) void {
    if (JsonCall.of(jw.writer)) |c| c.depth -= 1;
}

pub const Family = types.Family;
pub const ChainType = types.ChainType;
pub const Hook = types.Hook;
pub const Policy = types.Policy;
pub const Op = types.Op;
pub const MetaKey = types.MetaKey;
pub const PayloadProto = types.PayloadProto;
pub const PayloadBase = types.PayloadBase;
pub const CtDir = types.CtDir;
pub const NatFlag = types.NatFlag;
pub const RejectType = types.RejectType;
pub const LogLevel = types.LogLevel;
pub const LimitPer = types.LimitPer;
pub const LimitUnit = types.LimitUnit;
pub const SetFlag = types.SetFlag;
pub const SetDataType = types.SetDataType;

// ── kernel constant structs (for interpreting a decoded dump) ──────────────
// `TableInfo.family`/`ChainInfo.family`/`RuleInfo.family`/`SetInfo.family`
// are raw `u8`, and `ChainInfo.policy` is a raw `?i32` — the kernel's own
// numeric ABI, not the vocabulary enums above. A consumer that only imports
// `nftables` still needs these three structs to interpret those bytes
// (`nftables.NFPROTO.INET`, `nftables.NF.DROP`) without reaching past this
// module into `nftables.types`. `Family.fromNfproto`/`Policy.fromVerdict`
// (both in `types.zig`, re-exported above as `Family`/`Policy`) go one step
// further and recover the typed enum directly, when the family/policy is
// exactly what those enums already model.
pub const NFPROTO = types.NFPROTO;
pub const NF = types.NF;
pub const NFT = types.NFT;

// ── native nfnetlink backend ────────────────────────────────────────────────

/// Netlink message/attribute primitives (with the big-endian accessors
/// nftables needs).
pub const nl = @import("nl.zig");
/// nfnetlink framing, `NFT_MSG_*` objects, the transactional `Batch`, decoders.
pub const wire = @import("wire.zig");
/// Rule expressions and the register model.
pub const expr = @import("expr.zig");

pub const Batch = wire.Batch;
pub const BatchOptions = wire.BatchOptions;
pub const Stage = wire.Stage;
pub const TableSpec = wire.TableSpec;
pub const ChainSpec = wire.ChainSpec;
pub const RuleSpec = wire.RuleSpec;
pub const SetSpec = wire.SetSpec;
pub const SetElem = wire.SetElem;
pub const TableInfo = wire.TableInfo;
pub const ChainInfo = wire.ChainInfo;
pub const RuleInfo = wire.RuleInfo;
pub const SetInfo = wire.SetInfo;
pub const SetElemInfo = wire.SetElemInfo;
pub const FlowtableSpec = wire.FlowtableSpec;
pub const FlowtableInfo = wire.FlowtableInfo;
pub const ObjectSpec = wire.ObjectSpec;
pub const ObjectData = wire.ObjectData;
pub const ObjectInfo = wire.ObjectInfo;
pub const Program = expr.Program;
pub const Verdict = expr.Verdict;
pub const Reg = expr.Reg;

/// The privileged `NETLINK_NETFILTER` transport. Linux only — on other
/// platforms this namespace is empty and everything above still builds.
pub const native = if (builtin.os.tag == .linux) @import("socket.zig") else struct {};

/// `nftables.Socket` — commit batches and dump the ruleset. Linux only.
pub const Socket = native.Socket;

// ── expressions ─────────────────────────────────────────────────────────────

/// A scalar value — the leaves of `range` bounds.
pub const Val = union(enum) {
    str: []const u8,
    num: i64,

    pub fn jsonStringify(self: Val, jw: anytype) JsonError!void {
        switch (self) {
            .str => |s| try jw.write(s),
            .num => |n| try jw.write(n),
        }
    }
};

/// Named packet header field, e.g. `{"payload":{"protocol":"tcp","field":"dport"}}`.
pub const Payload = struct {
    protocol: PayloadProto,
    field: []const u8,
};

/// Raw payload reference: `len` bits at `offset` from `base`.
pub const PayloadRaw = struct {
    base: PayloadBase,
    offset: u32,
    len: u32,
};

/// Conntrack data reference, e.g. `{"ct":{"key":"state"}}`.
pub const Ct = struct {
    key: []const u8,
    family: ?Family = null,
    dir: ?CtDir = null,

    pub fn jsonStringify(self: Ct, jw: anytype) JsonError!void {
        try jw.beginObject();
        try jw.objectField("key");
        try jw.write(self.key);
        if (self.family) |f| {
            try jw.objectField("family");
            try jw.write(f);
        }
        if (self.dir) |d| {
            try jw.objectField("dir");
            try jw.write(d);
        }
        try jw.endObject();
    }
};

/// CIDR prefix, e.g. `{"prefix":{"addr":"10.0.0.0","len":8}}`.
pub const Prefix = struct {
    addr: []const u8,
    len: u8,
};

/// Inclusive range, e.g. `{"range":[1024,65535]}`.
pub const Range = struct {
    lo: Val,
    hi: Val,
};

/// An nftables expression — the building block of match statements, set
/// elements and NAT arguments.
pub const Expr = union(enum) {
    /// Immediate string ("eth0", "established", "192.0.2.1", ...).
    str: []const u8,
    /// Immediate number (port, mark, ICMP code, ...).
    num: i64,
    /// Immediate boolean (e.g. header-existence checks).
    boolean: bool,
    /// Reference to a named set: serialized as `"@name"`.
    set_ref: []const u8,
    /// Named header field.
    payload: Payload,
    /// Raw payload bits.
    payload_raw: PayloadRaw,
    /// Packet metadata.
    meta: MetaKey,
    /// Conntrack data.
    ct: Ct,
    /// CIDR prefix.
    prefix: Prefix,
    /// Inclusive range.
    range: Range,
    /// Anonymous set `{"set":[...]}`.
    set: []const Expr,
    /// Plain list `[...]` (e.g. the RHS of a `ct state` lookup).
    list: []const Expr,
    /// Concatenation `{"concat":[...]}`.
    concat: []const Expr,
    numgen: Numgen,
    jhash: Jhash,
    symhash: Symhash,
    fib: Fib,
    rt: Rt,
    socket: SocketExpr,
    exthdr: Exthdr,
    tcp_option: TcpOption,
    osf: Osf,
    /// `vmap` (verdict map lookup, a statement-like expression) and `map`.
    vmap: MapExpr,
    map: MapExpr,
    elem: ElemExpr,
    /// A verdict as a value (`{"accept":null}`, `{"jump":{…}}`): the value half
    /// of a verdict-map element `[key, verdict]` (write the pair as `.list`).
    stmt: *const Stmt,

    pub fn jsonStringify(self: Expr, jw: anytype) JsonError!void {
        try enterJson(jw);
        defer leaveJson(jw);
        switch (self) {
            .str => |s| try jw.write(s),
            .num => |n| try jw.write(n),
            .boolean => |b| try jw.write(b),
            .set_ref => |name| {
                // "@" ++ name as one properly escaped JSON string.
                try jw.beginWriteRaw();
                try jw.writer.writeAll("\"@");
                try std.json.Stringify.encodeJsonStringChars(name, jw.options, jw.writer);
                try jw.writer.writeByte('"');
                jw.endWriteRaw();
            },
            .payload => |p| try writeWrapped(jw, "payload", p),
            .payload_raw => |p| try writeWrapped(jw, "payload", p),
            .meta => |k| {
                try jw.beginObject();
                try jw.objectField("meta");
                try jw.beginObject();
                try jw.objectField("key");
                try jw.write(k);
                try jw.endObject();
                try jw.endObject();
            },
            .ct => |c| try writeWrapped(jw, "ct", c),
            .prefix => |p| try writeWrapped(jw, "prefix", p),
            .range => |r| {
                try jw.beginObject();
                try jw.objectField("range");
                try jw.beginArray();
                try jw.write(r.lo);
                try jw.write(r.hi);
                try jw.endArray();
                try jw.endObject();
            },
            .set => |elems| try writeWrapped(jw, "set", elems),
            .list => |elems| try jw.write(elems),
            .concat => |elems| try writeWrapped(jw, "concat", elems),
            .tcp_option => |v| try writeWrapped(jw, "tcp option", v),
            .stmt => |st| try jw.write(st.*),
            inline .numgen, .jhash, .symhash, .fib, .rt, .socket, .exthdr, .osf, .vmap, .map, .elem => |v| try writeWrapped(jw, @tagName(self), v),
        }
    }
};

/// Serialize `{"<key>": <value>}`.
fn writeWrapped(jw: anytype, key: []const u8, value: anytype) JsonError!void {
    try jw.beginObject();
    try jw.objectField(key);
    try jw.write(value);
    try jw.endObject();
}

// ── expression helpers ──────────────────────────────────────────────────────

/// Immediate number expression.
pub fn num(n: i64) Expr {
    return .{ .num = n };
}

/// Immediate string expression.
pub fn str(s: []const u8) Expr {
    return .{ .str = s };
}

/// Reference to the named set `name` (serialized as `"@name"`).
pub fn setRef(name: []const u8) Expr {
    return .{ .set_ref = name };
}

/// CIDR prefix expression, e.g. `cidr("10.0.0.0", 8)`.
pub fn cidr(addr: []const u8, len: u8) Expr {
    return .{ .prefix = .{ .addr = addr, .len = len } };
}

/// Inclusive port range expression, e.g. `portRange(8000, 8100)`.
pub fn portRange(lo: u16, hi: u16) Expr {
    return .{ .range = .{ .lo = .{ .num = lo }, .hi = .{ .num = hi } } };
}

/// Anonymous set expression `{ ... }` over the given elements.
pub fn anonSet(elems: []const Expr) Expr {
    return .{ .set = elems };
}

/// Named header field expression, e.g. `payloadField(.tcp, "dport")`.
pub fn payloadField(protocol: PayloadProto, field: []const u8) Expr {
    return .{ .payload = .{ .protocol = protocol, .field = field } };
}

// ── statements ──────────────────────────────────────────────────────────────

/// Relational match: `{"match":{"op":..,"left":..,"right":..}}`.
pub const Match = struct {
    op: Op = .eq,
    left: Expr,
    right: Expr,

    pub fn jsonStringify(self: Match, jw: anytype) JsonError!void {
        try jw.beginObject();
        try jw.objectField("op");
        try jw.write(self.op);
        try jw.objectField("left");
        try jw.write(self.left);
        try jw.objectField("right");
        try jw.write(self.right);
        try jw.endObject();
    }
};

/// Reject statement options. Default (both null) serializes as
/// `{"reject":null}`.
pub const Reject = struct {
    type: ?RejectType = null,
    /// ICMP code to reject with.
    expr: ?Expr = null,
};

/// Log statement options. Default (all null) serializes as `{"log":null}`.
pub const Log = struct {
    prefix: ?[]const u8 = null,
    group: ?u32 = null,
    snaplen: ?u32 = null,
    /// Serialized as `"queue-threshold"`.
    queue_threshold: ?u32 = null,
    level: ?LogLevel = null,
};

/// Anonymous limit statement.
pub const Limit = struct {
    rate: u64,
    per: LimitPer = .second,
    burst: ?u64 = null,
    rate_unit: ?LimitUnit = null,
    /// If true, match when the limit is exceeded.
    inv: bool = false,
};

/// snat/dnat statement arguments.
pub const Nat = struct {
    /// Address to translate to (immediate string).
    addr: ?[]const u8 = null,
    /// Family of `addr`; required in the inet table family.
    family: ?Family = null,
    /// Port to translate to.
    port: ?u16 = null,
    flags: []const NatFlag = &.{},
};

/// An nftables statement — one entry of a rule's `expr` array.
// ── statements and expressions added at parity (2026-11-07) ─────────────────
// Every shape below was accepted by `nft -c -j` (nft 1.1.6) before it was
// written down here; the tests replay the same strings.

/// `{"mangle":{"key":…,"value":…}}` — `meta mark set 1`, `ct mark set 2`,
/// `ip ttl set 64`: `key` is a `meta`, `ct` or `payload` expression.
pub const Mangle = struct {
    key: Expr,
    value: Expr,

    pub fn jsonStringify(self: Mangle, jw: anytype) JsonError!void {
        try writeFields(self, jw, .{});
    }
};

pub const QueueFlag = enum { bypass, fanout };

/// `queue num N [bypass] [fanout]`; `num` may be a `range`.
pub const QueueStmt = struct {
    num: ?Expr = null,
    flags: []const QueueFlag = &.{},

    pub fn jsonStringify(self: QueueStmt, jw: anytype) JsonError!void {
        try writeFields(self, jw, .{});
    }
};

/// An anonymous `quota [over] N unit`; `val_unit`/`used_unit` are `"bytes"`,
/// `"kbytes"`, `"mbytes"`, … .
pub const QuotaStmt = struct {
    val: u64,
    val_unit: ?[]const u8 = null,
    used: ?u64 = null,
    used_unit: ?[]const u8 = null,
    inv: ?bool = null,

    pub fn jsonStringify(self: QuotaStmt, jw: anytype) JsonError!void {
        try writeFields(self, jw, .{});
    }
};

/// `dup to ADDR [device DEV]` (ip/ip6/netdev tables; `nft` refuses it in `inet`).
pub const DupStmt = struct {
    addr: Expr,
    dev: ?Expr = null,

    pub fn jsonStringify(self: DupStmt, jw: anytype) JsonError!void {
        try writeFields(self, jw, .{});
    }
};

/// `fwd [ip] to [ADDR device] DEV` (netdev tables).
pub const FwdStmt = struct {
    dev: Expr,
    family: ?Family = null,
    addr: ?Expr = null,

    pub fn jsonStringify(self: FwdStmt, jw: anytype) JsonError!void {
        try writeFields(self, jw, .{});
    }
};

/// `tproxy [ip|ip6] to [ADDR]:PORT`.
pub const TproxyStmt = struct {
    family: ?Family = null,
    addr: ?Expr = null,
    port: ?Expr = null,

    pub fn jsonStringify(self: TproxyStmt, jw: anytype) JsonError!void {
        try writeFields(self, jw, .{});
    }
};

/// `synproxy mss N wscale N [timestamp] [sack-perm]` (`flags` are those tokens).
pub const SynproxyStmt = struct {
    mss: ?u16 = null,
    wscale: ?u8 = null,
    flags: []const []const u8 = &.{},

    pub fn jsonStringify(self: SynproxyStmt, jw: anytype) JsonError!void {
        try writeFields(self, jw, .{});
    }
};

/// `flow add @flowtable`; `flowtable` is the bare name.
pub const FlowStmt = struct {
    op: []const u8 = "add",
    flowtable: []const u8,

    pub fn jsonStringify(self: FlowStmt, jw: anytype) JsonError!void {
        try jw.beginObject();
        try jw.objectField("op");
        try jw.write(self.op);
        try jw.objectField("flowtable");
        try writeAtName(jw, self.flowtable);
        try jw.endObject();
    }
};

/// `ct count [over] N`.
pub const CtCountStmt = struct {
    val: u32,
    inv: ?bool = null,

    pub fn jsonStringify(self: CtCountStmt, jw: anytype) JsonError!void {
        try writeFields(self, jw, .{});
    }
};

pub const SetOp = enum { add, update, delete };

/// `add|update|delete @set { ELEM [stmt…] }` — the dynamic-set statement
/// (what `nft` also calls a meter when it carries a `limit`). `set` is the
/// bare set name; `stmt` are per-element statements (`limit`, `counter`).
pub const SetStmt = struct {
    op: SetOp,
    elem: Expr,
    set: []const u8,
    stmt: []const Stmt = &.{},

    pub fn jsonStringify(self: SetStmt, jw: anytype) JsonError!void {
        try jw.beginObject();
        try jw.objectField("op");
        try jw.write(self.op);
        try jw.objectField("elem");
        try jw.write(self.elem);
        try jw.objectField("set");
        try writeAtName(jw, self.set);
        if (self.stmt.len > 0) {
            try jw.objectField("stmt");
            try jw.write(self.stmt);
        }
        try jw.endObject();
    }
};

/// `last [used DURATION]`: `used` is seconds; null is the bare `last`.
pub const LastStmt = struct {
    used: ?u64 = null,

    pub fn jsonStringify(self: LastStmt, jw: anytype) JsonError!void {
        if (self.used == null) return jw.write(null);
        try writeFields(self, jw, .{});
    }
};

/// `"@name"` as one properly escaped JSON string.
fn writeAtName(jw: anytype, name: []const u8) JsonError!void {
    try jw.beginWriteRaw();
    try jw.writer.writeAll("\"@");
    try std.json.Stringify.encodeJsonStringChars(name, jw.options, jw.writer);
    try jw.writer.writeByte('"');
    jw.endWriteRaw();
}

/// `map`/`vmap` lookup: `key` looked up in `data` (a `set_ref` to a named map,
/// or an anonymous `set` of `[key, value]` pairs written as `list`s).
pub const MapExpr = struct {
    key: *const Expr,
    data: *const Expr,

    pub fn jsonStringify(self: MapExpr, jw: anytype) JsonError!void {
        try writeFields(self, jw, .{});
    }
};

/// A set element with attributes (`{"elem":{"val":…,"timeout":…}}`): seconds.
pub const ElemExpr = struct {
    val: *const Expr,
    timeout: ?u64 = null,
    expires: ?u64 = null,
    comment: ?[]const u8 = null,

    pub fn jsonStringify(self: ElemExpr, jw: anytype) JsonError!void {
        try writeFields(self, jw, .{});
    }
};

pub const NumgenMode = enum { inc, random };
/// `numgen inc|random mod N [offset N]`.
pub const Numgen = struct {
    mode: NumgenMode,
    mod: u32,
    offset: ?u32 = null,

    pub fn jsonStringify(self: Numgen, jw: anytype) JsonError!void {
        try writeFields(self, jw, .{});
    }
};

/// `jhash EXPR mod N [seed S] [offset N]`.
pub const Jhash = struct {
    mod: u32,
    expr: *const Expr,
    offset: ?u32 = null,
    seed: ?u32 = null,

    pub fn jsonStringify(self: Jhash, jw: anytype) JsonError!void {
        try writeFields(self, jw, .{});
    }
};

/// `symhash mod N [offset N]`.
pub const Symhash = struct {
    mod: u32,
    offset: ?u32 = null,

    pub fn jsonStringify(self: Symhash, jw: anytype) JsonError!void {
        try writeFields(self, jw, .{});
    }
};

pub const FibResult = enum { oif, oifname, type };
pub const FibFlag = enum { saddr, daddr, mark, iif, oif };
/// `fib saddr . iif oif`.
pub const Fib = struct {
    result: FibResult,
    flags: []const FibFlag = &.{},

    pub fn jsonStringify(self: Fib, jw: anytype) JsonError!void {
        try writeFields(self, jw, .{});
    }
};

pub const RtKey = enum { classid, nexthop, mtu, ipsec };
/// `rt classid|nexthop|mtu|ipsec`.
pub const Rt = struct {
    key: RtKey,
    family: ?Family = null,

    pub fn jsonStringify(self: Rt, jw: anytype) JsonError!void {
        try writeFields(self, jw, .{});
    }
};

pub const SocketKey = enum { transparent, mark, wildcard, cgroupv2 };
/// `socket transparent|mark|wildcard|cgroupv2`.
pub const SocketExpr = struct {
    key: SocketKey,

    pub fn jsonStringify(self: SocketExpr, jw: anytype) JsonError!void {
        try writeFields(self, jw, .{});
    }
};

/// An IPv6 extension header (`exthdr hbh nexthdr`); `field` null with
/// `.boolean` on the right-hand side is the `exists` test.
pub const Exthdr = struct {
    name: []const u8,
    field: ?[]const u8 = null,
    offset: ?u32 = null,

    pub fn jsonStringify(self: Exthdr, jw: anytype) JsonError!void {
        try writeFields(self, jw, .{});
    }
};

/// `tcp option maxseg size` (`{"tcp option":{…}}`).
pub const TcpOption = struct {
    name: []const u8,
    field: ?[]const u8 = null,

    pub fn jsonStringify(self: TcpOption, jw: anytype) JsonError!void {
        try writeFields(self, jw, .{});
    }
};

/// `osf [ttl loose|skip] name`.
pub const Osf = struct {
    key: []const u8 = "name",
    ttl: ?[]const u8 = null,

    pub fn jsonStringify(self: Osf, jw: anytype) JsonError!void {
        try writeFields(self, jw, .{});
    }
};

/// One state timeout of a `ct timeout` object (`established`, `close`, …).
pub const CtPolicy = struct { state: []const u8, seconds: u32 };

/// `add ct timeout` — `policy` is written as the object `{"state": seconds}`.
pub const CtTimeoutObj = struct {
    family: Family,
    table: []const u8,
    name: []const u8,
    protocol: []const u8,
    l3proto: ?[]const u8 = null,
    policy: []const CtPolicy,

    pub fn jsonStringify(self: CtTimeoutObj, jw: anytype) JsonError!void {
        // A state named twice would write a JSON object with a duplicate key,
        // which parsers resolve silently (last wins).
        for (self.policy, 0..) |p, i| for (self.policy[0..i]) |q| if (std.mem.eql(u8, p.state, q.state)) {
            if (JsonCall.of(jw.writer)) |c| c.fault = .duplicate_key;
            return error.WriteFailed;
        };
        try jw.beginObject();
        try jw.objectField("family");
        try jw.write(self.family);
        try jw.objectField("table");
        try jw.write(self.table);
        try jw.objectField("name");
        try jw.write(self.name);
        try jw.objectField("protocol");
        try jw.write(self.protocol);
        if (self.l3proto) |l| {
            try jw.objectField("l3proto");
            try jw.write(l);
        }
        try jw.objectField("policy");
        try jw.beginObject();
        for (self.policy) |p| {
            try jw.objectField(p.state);
            try jw.write(p.seconds);
        }
        try jw.endObject();
        try jw.endObject();
    }
};

/// `add ct expectation`; `timeout` is milliseconds.
pub const CtExpectObj = struct {
    family: Family,
    table: []const u8,
    name: []const u8,
    protocol: []const u8,
    dport: ?u16 = null,
    timeout: ?u32 = null,
    size: ?u32 = null,
    l3proto: ?[]const u8 = null,

    pub fn jsonStringify(self: CtExpectObj, jw: anytype) JsonError!void {
        try writeFields(self, jw, .{});
    }
};

/// `add secmark` (needs an SELinux/Smack-labelled kernel to apply).
pub const SecmarkObj = struct {
    family: Family,
    table: []const u8,
    name: []const u8,
    context: []const u8,

    pub fn jsonStringify(self: SecmarkObj, jw: anytype) JsonError!void {
        try writeFields(self, jw, .{});
    }
};

/// `add synproxy` object (`flags` are `"timestamp"`, `"sack-perm"`).
pub const SynproxyObj = struct {
    family: Family,
    table: []const u8,
    name: []const u8,
    mss: ?u16 = null,
    wscale: ?u8 = null,
    flags: []const []const u8 = &.{},

    pub fn jsonStringify(self: SynproxyObj, jw: anytype) JsonError!void {
        try writeFields(self, jw, .{});
    }
};

pub const Stmt = union(enum) {
    match: Match,
    accept,
    drop,
    @"return",
    @"continue",
    /// Jump to target chain.
    jump: []const u8,
    /// Goto target chain.
    goto: []const u8,
    reject: Reject,
    /// Anonymous counter: `{"counter":null}`.
    counter,
    /// Reference to a named counter object: `{"counter":"name"}`.
    counter_ref: []const u8,
    log: Log,
    limit: Limit,
    masquerade,
    /// Redirect, optionally to a port.
    redirect: ?u16,
    snat: Nat,
    dnat: Nat,
    mangle: Mangle,
    queue: QueueStmt,
    quota: QuotaStmt,
    /// Reference to a named quota object: `{"quota":"name"}`.
    quota_ref: []const u8,
    dup: DupStmt,
    fwd: FwdStmt,
    tproxy: TproxyStmt,
    synproxy: SynproxyStmt,
    flow: FlowStmt,
    notrack,
    ct_count: CtCountStmt,
    /// The dynamic-set statement, key `"set"`.
    set_stmt: SetStmt,
    last: LastStmt,
    /// `tcp dport vmap @m` — a verdict-map lookup as the rule's verdict.
    vmap: MapExpr,

    pub fn jsonStringify(self: Stmt, jw: anytype) JsonError!void {
        try enterJson(jw);
        defer leaveJson(jw);
        try jw.beginObject();
        switch (self) {
            .accept, .drop, .@"return", .@"continue", .counter, .masquerade => {
                try jw.objectField(@tagName(self));
                try jw.write(null);
            },
            .match => |m| {
                try jw.objectField("match");
                try jw.write(m);
            },
            .jump, .goto => |target| {
                try jw.objectField(@tagName(self));
                try jw.beginObject();
                try jw.objectField("target");
                try jw.write(target);
                try jw.endObject();
            },
            .reject => |r| {
                try jw.objectField("reject");
                if (r.type == null and r.expr == null) {
                    try jw.write(null);
                } else {
                    try jw.beginObject();
                    if (r.type) |t| {
                        try jw.objectField("type");
                        try jw.write(t);
                    }
                    if (r.expr) |e| {
                        try jw.objectField("expr");
                        try jw.write(e);
                    }
                    try jw.endObject();
                }
            },
            .notrack => {
                try jw.objectField("notrack");
                try jw.write(null);
            },
            .quota_ref => |name| {
                try jw.objectField("quota");
                try jw.write(name);
            },
            .ct_count => |v| {
                try jw.objectField("ct count");
                try jw.write(v);
            },
            .set_stmt => |v| {
                try jw.objectField("set");
                try jw.write(v);
            },
            inline .mangle, .queue, .quota, .dup, .fwd, .tproxy, .synproxy, .flow, .last, .vmap => |v| {
                try jw.objectField(@tagName(self));
                try jw.write(v);
            },
            .counter_ref => |name| {
                try jw.objectField("counter");
                try jw.write(name);
            },
            .log => |l| {
                try jw.objectField("log");
                if (l.prefix == null and l.group == null and l.snaplen == null and
                    l.queue_threshold == null and l.level == null)
                {
                    try jw.write(null);
                } else {
                    try jw.beginObject();
                    if (l.prefix) |p| {
                        try jw.objectField("prefix");
                        try jw.write(p);
                    }
                    if (l.group) |g| {
                        try jw.objectField("group");
                        try jw.write(g);
                    }
                    if (l.snaplen) |s| {
                        try jw.objectField("snaplen");
                        try jw.write(s);
                    }
                    if (l.queue_threshold) |q| {
                        try jw.objectField("queue-threshold");
                        try jw.write(q);
                    }
                    if (l.level) |lv| {
                        try jw.objectField("level");
                        try jw.write(lv);
                    }
                    try jw.endObject();
                }
            },
            .limit => |l| {
                try jw.objectField("limit");
                try jw.beginObject();
                try jw.objectField("rate");
                try jw.write(l.rate);
                try jw.objectField("per");
                try jw.write(l.per);
                if (l.burst) |b| {
                    try jw.objectField("burst");
                    try jw.write(b);
                }
                if (l.rate_unit) |u| {
                    try jw.objectField("rate_unit");
                    try jw.write(u);
                }
                if (l.inv) {
                    try jw.objectField("inv");
                    try jw.write(true);
                }
                try jw.endObject();
            },
            .redirect => |port| {
                try jw.objectField("redirect");
                if (port) |p| {
                    try jw.beginObject();
                    try jw.objectField("port");
                    try jw.write(p);
                    try jw.endObject();
                } else {
                    try jw.write(null);
                }
            },
            .snat, .dnat => |n| {
                try jw.objectField(@tagName(self));
                try jw.beginObject();
                if (n.addr) |a| {
                    try jw.objectField("addr");
                    try jw.write(a);
                }
                if (n.family) |f| {
                    try jw.objectField("family");
                    try jw.write(f);
                }
                if (n.port) |p| {
                    try jw.objectField("port");
                    try jw.write(p);
                }
                if (n.flags.len > 0) {
                    try jw.objectField("flags");
                    try jw.write(n.flags);
                }
                try jw.endObject();
            },
        }
        try jw.endObject();
    }
};

// ── ruleset objects ─────────────────────────────────────────────────────────

/// A table: the top-level container of chains and sets.
pub const Table = struct {
    family: Family,
    name: []const u8,
};

/// A chain. Base chains (attached to a netfilter hook) carry `chain_type`,
/// `hook`, `prio` and usually `policy`; regular chains leave them null.
/// Use the `base` / `regular` constructors.
pub const Chain = struct {
    family: Family,
    table: []const u8,
    name: []const u8,
    chain_type: ?ChainType = null,
    hook: ?Hook = null,
    prio: ?i32 = null,
    /// Bound interface (netdev family base chains).
    dev: ?[]const u8 = null,
    policy: ?Policy = null,

    /// A base chain attached to a netfilter hook.
    pub fn base(
        family: Family,
        table: []const u8,
        name: []const u8,
        chain_type: ChainType,
        hook: Hook,
        prio: i32,
        policy: Policy,
    ) Chain {
        return .{
            .family = family,
            .table = table,
            .name = name,
            .chain_type = chain_type,
            .hook = hook,
            .prio = prio,
            .policy = policy,
        };
    }

    /// A regular (non-base) chain, reached via jump/goto.
    pub fn regular(family: Family, table: []const u8, name: []const u8) Chain {
        return .{ .family = family, .table = table, .name = name };
    }

    pub fn jsonStringify(self: Chain, jw: anytype) JsonError!void {
        try jw.beginObject();
        try jw.objectField("family");
        try jw.write(self.family);
        try jw.objectField("table");
        try jw.write(self.table);
        try jw.objectField("name");
        try jw.write(self.name);
        if (self.chain_type) |t| {
            try jw.objectField("type");
            try jw.write(t);
        }
        if (self.hook) |h| {
            try jw.objectField("hook");
            try jw.write(h);
        }
        if (self.prio) |p| {
            try jw.objectField("prio");
            try jw.write(p);
        }
        if (self.dev) |d| {
            try jw.objectField("dev");
            try jw.write(d);
        }
        if (self.policy) |p| {
            try jw.objectField("policy");
            try jw.write(p);
        }
        try jw.endObject();
    }
};

/// A rule: an `expr` array of statements in a chain. `handle` identifies an
/// existing rule (delete); `comment` is a free-form annotation.
pub const Rule = struct {
    family: Family,
    table: []const u8,
    chain: []const u8,
    expr: []const Stmt = &.{},
    handle: ?u64 = null,
    comment: ?[]const u8 = null,

    pub fn jsonStringify(self: Rule, jw: anytype) JsonError!void {
        try jw.beginObject();
        try jw.objectField("family");
        try jw.write(self.family);
        try jw.objectField("table");
        try jw.write(self.table);
        try jw.objectField("chain");
        try jw.write(self.chain);
        if (self.expr.len > 0) {
            try jw.objectField("expr");
            try jw.write(self.expr);
        }
        if (self.handle) |h| {
            try jw.objectField("handle");
            try jw.write(h);
        }
        if (self.comment) |c| {
            try jw.objectField("comment");
            try jw.write(c);
        }
        try jw.endObject();
    }
};

/// A named set.
pub const Set = struct {
    family: Family,
    table: []const u8,
    name: []const u8,
    /// Element datatype; serialized as `"type"`.
    elem_type: SetDataType,
    flags: []const SetFlag = &.{},
    /// Initial elements.
    elem: []const Expr = &.{},
    /// Element timeout in seconds.
    timeout: ?u64 = null,
    /// Maximum number of elements.
    size: ?u64 = null,
    /// Merge adjacent/overlapping interval elements; serialized as
    /// `"auto-merge"`.
    auto_merge: ?bool = null,
    /// Statements every element of the set carries (`"stmt"`, e.g.
    /// `.{ .counter = … }` for a per-element counter).
    stmt: []const Stmt = &.{},

    pub fn jsonStringify(self: Set, jw: anytype) JsonError!void {
        try jw.beginObject();
        try jw.objectField("family");
        try jw.write(self.family);
        try jw.objectField("table");
        try jw.write(self.table);
        try jw.objectField("name");
        try jw.write(self.name);
        try jw.objectField("type");
        try jw.write(self.elem_type);
        if (self.flags.len > 0) {
            try jw.objectField("flags");
            try jw.write(self.flags);
        }
        if (self.elem.len > 0) {
            try jw.objectField("elem");
            try jw.write(self.elem);
        }
        if (self.timeout) |t| {
            try jw.objectField("timeout");
            try jw.write(t);
        }
        if (self.size) |s| {
            try jw.objectField("size");
            try jw.write(s);
        }
        if (self.auto_merge) |a| {
            try jw.objectField("auto-merge");
            try jw.write(a);
        }
        if (self.stmt.len > 0) {
            try jw.objectField("stmt");
            try jw.write(self.stmt);
        }
        try jw.endObject();
    }
};

/// Write every field of `self` as a JSON object member, skipping null
/// optionals; `names` renames a field (`.{ .key_type = "type" }`).
fn writeFields(self: anytype, jw: anytype, comptime names: anytype) JsonError!void {
    try jw.beginObject();
    inline for (@typeInfo(@TypeOf(self)).@"struct".field_names) |fname| {
        const v = @field(self, fname);
        const key = if (@hasField(@TypeOf(names), fname)) @field(names, fname) else fname;
        const T = @TypeOf(v);
        // An empty list (flags, elem) is the same as no list: skip it, as
        // `Set` does; an empty STRING is still written.
        const is_list = comptime @typeInfo(T) == .pointer and @typeInfo(T).pointer.size == .slice and
            @typeInfo(T).pointer.child != u8;
        const empty_list = if (comptime is_list) v.len == 0 else false;
        if (!empty_list) {
            if (@typeInfo(T) == .optional) {
                if (v) |x| {
                    try jw.objectField(key);
                    try jw.write(x);
                }
            } else {
                try jw.objectField(key);
                try jw.write(v);
            }
        }
    }
    try jw.endObject();
}

/// What a map element's value is: a verdict (`"map": "verdict"`) or an
/// element datatype.
pub const MapValue = union(enum) {
    verdict,
    value: SetDataType,

    pub fn jsonStringify(self: MapValue, jw: anytype) JsonError!void {
        switch (self) {
            .verdict => try jw.write("verdict"),
            .value => |t| try jw.write(t),
        }
    }
};

/// A named map (a set whose elements carry a value half). Add elements with
/// `Element` (`Expr` has no pair form yet: map elements are native-backend
/// only, see the SPEC Backlog).
pub const Map = struct {
    family: Family,
    table: []const u8,
    name: []const u8,
    /// Key datatype; serialized as `"type"`.
    key_type: SetDataType,
    /// Value half; serialized as `"map"`.
    value: MapValue,
    flags: []const SetFlag = &.{},
    elem: []const Expr = &.{},
    timeout: ?u64 = null,
    size: ?u64 = null,
    /// As `Set.stmt`.
    stmt: []const Stmt = &.{},

    pub fn jsonStringify(self: Map, jw: anytype) JsonError!void {
        try writeFields(self, jw, .{ .key_type = "type", .value = "map" });
    }
};

/// Elements to add to / delete from a named set or map
/// (`{"add":{"element":{…}}}`).
pub const Element = struct {
    family: Family,
    table: []const u8,
    /// The set's or map's name.
    name: []const u8,
    elem: []const Expr,

    pub fn jsonStringify(self: Element, jw: anytype) JsonError!void {
        try writeFields(self, jw, .{});
    }
};

/// A named counter (`add counter`).
pub const NamedCounter = struct {
    family: Family,
    table: []const u8,
    name: []const u8,
    packets: ?u64 = null,
    bytes: ?u64 = null,
    comment: ?[]const u8 = null,

    pub fn jsonStringify(self: NamedCounter, jw: anytype) JsonError!void {
        try writeFields(self, jw, .{});
    }
};

/// A named quota (`add quota`). `used` is how much is already consumed.
pub const NamedQuota = struct {
    family: Family,
    table: []const u8,
    name: []const u8,
    bytes: u64,
    used: ?u64 = null,
    inv: ?bool = null,
    comment: ?[]const u8 = null,

    pub fn jsonStringify(self: NamedQuota, jw: anytype) JsonError!void {
        try writeFields(self, jw, .{});
    }
};

/// A named limit (`add limit`).
pub const NamedLimit = struct {
    family: Family,
    table: []const u8,
    name: []const u8,
    rate: u64,
    per: ?LimitPer = null,
    burst: ?u32 = null,
    unit: ?LimitUnit = null,
    inv: ?bool = null,
    comment: ?[]const u8 = null,

    pub fn jsonStringify(self: NamedLimit, jw: anytype) JsonError!void {
        try writeFields(self, jw, .{});
    }
};

/// A conntrack helper object (`add ct helper`); `type` is the helper's
/// name (`"ftp"`), `protocol` `"tcp"`/`"udp"`.
pub const CtHelperObj = struct {
    family: Family,
    table: []const u8,
    name: []const u8,
    helper: []const u8,
    protocol: []const u8,
    l3proto: ?[]const u8 = null,

    pub fn jsonStringify(self: CtHelperObj, jw: anytype) JsonError!void {
        try writeFields(self, jw, .{ .helper = "type" });
    }
};

/// A flowtable (`add flowtable`); `dev` lists the member interfaces.
pub const FlowtableObj = struct {
    family: Family,
    table: []const u8,
    name: []const u8,
    hook: []const u8 = "ingress",
    prio: i32 = 0,
    dev: []const []const u8,

    pub fn jsonStringify(self: FlowtableObj, jw: anytype) JsonError!void {
        try writeFields(self, jw, .{});
    }
};

/// What `list`/`reset` select: a kind of object, optionally narrowed.
pub const SelectKind = enum {
    tables,
    chains,
    sets,
    maps,
    counters,
    quotas,
    limits,
    flowtables,
    rules,
    elements,

    fn token(self: SelectKind) []const u8 {
        return @tagName(self);
    }
};

/// A `list`/`reset` target (`{"list":{"counters":{"family":"inet"}}}`).
pub const Selector = struct {
    kind: SelectKind,
    family: ?Family = null,
    table: ?[]const u8 = null,
    chain: ?[]const u8 = null,
    name: ?[]const u8 = null,

    pub fn jsonStringify(self: Selector, jw: anytype) JsonError!void {
        try jw.beginObject();
        try jw.objectField(self.kind.token());
        try jw.beginObject();
        if (self.family) |f| {
            try jw.objectField("family");
            try jw.write(f);
        }
        if (self.table) |t| {
            try jw.objectField("table");
            try jw.write(t);
        }
        if (self.chain) |c| {
            try jw.objectField("chain");
            try jw.write(c);
        }
        if (self.name) |n| {
            try jw.objectField("name");
            try jw.write(n);
        }
        try jw.endObject();
        try jw.endObject();
    }
};

/// A ruleset element a command operates on.
pub const Object = union(enum) {
    table: Table,
    chain: Chain,
    rule: Rule,
    set: Set,
    map: Map,
    element: Element,
    counter: NamedCounter,
    quota: NamedQuota,
    limit: NamedLimit,
    ct_helper: CtHelperObj,
    flowtable: FlowtableObj,
    ct_timeout: CtTimeoutObj,
    ct_expectation: CtExpectObj,
    secmark: SecmarkObj,
    synproxy: SynproxyObj,
    /// `list`/`reset` of a kind of object.
    select: Selector,
    /// The whole ruleset (`flush ruleset`, `list ruleset`).
    ruleset,

    pub fn jsonStringify(self: Object, jw: anytype) JsonError!void {
        switch (self) {
            // A selector writes its own `{"<kind>":{…}}`.
            .select => |sel| return jw.write(sel),
            else => {},
        }
        try jw.beginObject();
        try jw.objectField(switch (self) {
            .ct_helper => "ct helper",
            .ct_timeout => "ct timeout",
            .ct_expectation => "ct expectation",
            else => @tagName(self),
        });
        switch (self) {
            .ruleset => try jw.write(null),
            .select => unreachable,
            inline else => |obj| try jw.write(obj),
        }
        try jw.endObject();
    }
};

/// `rename chain`: the chain `name` becomes `newname`.
pub const Rename = struct {
    family: Family,
    table: []const u8,
    name: []const u8,
    newname: []const u8,

    pub fn jsonStringify(self: Rename, jw: anytype) JsonError!void {
        try jw.beginObject();
        try jw.objectField("chain");
        try writeFields(self, jw, .{});
        try jw.endObject();
    }
};

/// A top-level command: one entry of the `"nftables"` array.
pub const Cmd = union(enum) {
    add: Object,
    create: Object,
    /// Like `add` for a rule, but at the front of the chain.
    insert: Object,
    /// Replace the rule named by its `handle`.
    replace: Object,
    delete: Object,
    /// Like `delete`, without an error when the object is absent
    /// (`nft` 1.0.6+).
    destroy: Object,
    flush: Object,
    /// Read the named objects' state; the reply comes from `nft -j list`.
    list: Object,
    /// Like `list`, zeroing counters/quotas as they are read.
    reset: Object,
    rename: Rename,

    pub fn jsonStringify(self: Cmd, jw: anytype) JsonError!void {
        try jw.beginObject();
        try jw.objectField(@tagName(self));
        switch (self) {
            inline else => |obj| try jw.write(obj),
        }
        try jw.endObject();
    }
};

// ── ruleset builder ─────────────────────────────────────────────────────────

/// Ordered list of commands, serializable to `{"nftables":[...]}`.
///
/// All strings and expression slices are *borrowed* — they must outlive the
/// Ruleset. Statement arrays passed to `addRule` (and those accumulated by
/// `RuleBuilder`) are copied into an internal arena, so rule statements may
/// be built in temporary storage. Feed the serialized bytes to
/// `nft -c -j -f -` (check) or `nft -j -f -` (apply).
pub const Ruleset = struct {
    arena: std.heap.ArenaAllocator,
    cmds: std.ArrayList(Cmd),

    pub fn init(gpa: std.mem.Allocator) Ruleset {
        return .{
            .arena = std.heap.ArenaAllocator.init(gpa),
            .cmds = .empty,
        };
    }

    pub fn deinit(rs: *Ruleset) void {
        rs.arena.deinit();
        rs.* = undefined;
    }

    /// Append an arbitrary command.
    pub fn push(rs: *Ruleset, cmd: Cmd) error{OutOfMemory}!void {
        try rs.cmds.append(rs.arena.allocator(), cmd);
    }

    /// `{"add": ...}`.
    pub fn add(rs: *Ruleset, obj: Object) error{OutOfMemory}!void {
        try rs.push(.{ .add = obj });
    }

    /// `{"create": ...}` — like add, but errors if the object exists.
    pub fn create(rs: *Ruleset, obj: Object) error{OutOfMemory}!void {
        try rs.push(.{ .create = obj });
    }

    /// `{"delete": ...}`.
    pub fn delete(rs: *Ruleset, obj: Object) error{OutOfMemory}!void {
        try rs.push(.{ .delete = obj });
    }

    /// `{"flush": ...}` — empty the given object's contents.
    pub fn flush(rs: *Ruleset, obj: Object) error{OutOfMemory}!void {
        try rs.push(.{ .flush = obj });
    }

    /// `{"insert": …}` — a rule at the front of its chain.
    pub fn insert(rs: *Ruleset, obj: Object) error{OutOfMemory}!void {
        try rs.push(.{ .insert = obj });
    }

    /// `{"replace": …}` — swap a rule (named by `handle`).
    pub fn replace(rs: *Ruleset, obj: Object) error{OutOfMemory}!void {
        try rs.push(.{ .replace = obj });
    }

    /// `{"destroy": …}` — delete, no error when absent.
    pub fn destroy(rs: *Ruleset, obj: Object) error{OutOfMemory}!void {
        try rs.push(.{ .destroy = obj });
    }

    /// `{"rename": {"chain": …}}`.
    pub fn renameChain(rs: *Ruleset, r: Rename) error{OutOfMemory}!void {
        try rs.push(.{ .rename = r });
    }

    /// `{"list": …}`.
    pub fn list(rs: *Ruleset, obj: Object) error{OutOfMemory}!void {
        try rs.push(.{ .list = obj });
    }

    /// `{"reset": …}`.
    pub fn reset(rs: *Ruleset, obj: Object) error{OutOfMemory}!void {
        try rs.push(.{ .reset = obj });
    }

    /// `flush ruleset` — wipe everything.
    pub fn flushRuleset(rs: *Ruleset) error{OutOfMemory}!void {
        try rs.flush(.ruleset);
    }

    pub fn addTable(rs: *Ruleset, family: Family, name: []const u8) error{OutOfMemory}!void {
        try rs.add(.{ .table = .{ .family = family, .name = name } });
    }

    pub fn addChain(rs: *Ruleset, chain: Chain) error{OutOfMemory}!void {
        try rs.add(.{ .chain = chain });
    }

    pub fn addSet(rs: *Ruleset, set: Set) error{OutOfMemory}!void {
        try rs.add(.{ .set = set });
    }

    /// Append `add rule` with a copy of `stmts` (the copy lives in the
    /// arena; nested expression slices are still borrowed).
    pub fn addRule(
        rs: *Ruleset,
        family: Family,
        table: []const u8,
        chain: []const u8,
        stmts: []const Stmt,
    ) error{OutOfMemory}!void {
        const owned = try rs.arena.allocator().dupe(Stmt, stmts);
        try rs.add(.{ .rule = .{
            .family = family,
            .table = table,
            .chain = chain,
            .expr = owned,
        } });
    }

    /// Start a fluent rule builder; finish with `apply()`.
    pub fn rule(rs: *Ruleset, family: Family, table: []const u8, chain: []const u8) RuleBuilder {
        return .{ .rs = rs, .family = family, .table = table, .chain = chain };
    }

    /// Serialize as minified JSON to a writer.
    pub fn writeJson(rs: *const Ruleset, w: *std.Io.Writer) error{ WriteFailed, TooDeep, DuplicateKey }!void {
        var call = JsonCall.init(w);
        rs.writeJsonInner(&call.w) catch |e| return switch (call.fault) {
            .too_deep => error.TooDeep,
            .duplicate_key => error.DuplicateKey,
            .none => e,
        };
    }

    fn writeJsonInner(rs: *const Ruleset, w: *std.Io.Writer) JsonError!void {
        var jw: std.json.Stringify = .{ .writer = w, .options = .{} };
        try jw.beginObject();
        try jw.objectField("nftables");
        try jw.write(rs.cmds.items);
        try jw.endObject();
    }

    /// Serialize as minified JSON; caller owns the returned bytes.
    pub fn toJson(rs: *const Ruleset, gpa: std.mem.Allocator) error{ OutOfMemory, TooDeep, DuplicateKey }![]u8 {
        var aw: std.Io.Writer.Allocating = .init(gpa);
        defer aw.deinit();
        rs.writeJson(&aw.writer) catch |e| switch (e) {
            error.WriteFailed => return error.OutOfMemory,
            error.TooDeep => return error.TooDeep,
            error.DuplicateKey => return error.DuplicateKey,
        };
        return aw.toOwnedSlice();
    }
};

/// Fluent builder for one rule's statement list. Obtained from
/// `Ruleset.rule()`; every method returns the builder so calls chain.
/// Allocation failures are latched and reported by `apply()`.
pub const RuleBuilder = struct {
    rs: *Ruleset,
    family: Family,
    table: []const u8,
    chain: []const u8,
    stmts: std.ArrayList(Stmt) = .empty,
    comment: ?[]const u8 = null,
    oom: bool = false,

    /// Append the finished rule to the ruleset as `add rule`.
    pub fn apply(b: *RuleBuilder) error{OutOfMemory}!void {
        if (b.oom) return error.OutOfMemory;
        try b.rs.add(.{ .rule = .{
            .family = b.family,
            .table = b.table,
            .chain = b.chain,
            .expr = b.stmts.items,
            .comment = b.comment,
        } });
    }

    pub fn push(b: *RuleBuilder, s: Stmt) *RuleBuilder {
        b.stmts.append(b.rs.arena.allocator(), s) catch {
            b.oom = true;
        };
        return b;
    }

    /// Generic relational match.
    pub fn match(b: *RuleBuilder, left: Expr, op: Op, right: Expr) *RuleBuilder {
        return b.push(.{ .match = .{ .op = op, .left = left, .right = right } });
    }

    /// `<proto> <field> == right`, e.g. `payloadEq(.tcp, "flags", ...)`.
    pub fn payloadEq(b: *RuleBuilder, protocol: PayloadProto, field: []const u8, right: Expr) *RuleBuilder {
        return b.match(payloadField(protocol, field), .eq, right);
    }

    /// `tcp dport <right>` — right may be a number, range, anonymous set or
    /// `setRef`.
    pub fn tcpDport(b: *RuleBuilder, right: Expr) *RuleBuilder {
        return b.payloadEq(.tcp, "dport", right);
    }

    /// `udp dport <right>`.
    pub fn udpDport(b: *RuleBuilder, right: Expr) *RuleBuilder {
        return b.payloadEq(.udp, "dport", right);
    }

    /// `ip saddr <right>` — right may be a string address, `cidr`, range or set.
    pub fn ipSaddr(b: *RuleBuilder, right: Expr) *RuleBuilder {
        return b.payloadEq(.ip, "saddr", right);
    }

    /// `ip daddr <right>`.
    pub fn ipDaddr(b: *RuleBuilder, right: Expr) *RuleBuilder {
        return b.payloadEq(.ip, "daddr", right);
    }

    /// `ct state <states>`, e.g. `ctState(&.{ "established", "related" })`.
    pub fn ctState(b: *RuleBuilder, states: []const []const u8) *RuleBuilder {
        const list = b.rs.arena.allocator().alloc(Expr, states.len) catch {
            b.oom = true;
            return b;
        };
        for (states, list) |s, *e| e.* = .{ .str = s };
        return b.match(.{ .ct = .{ .key = "state" } }, .in, .{ .list = list });
    }

    /// `meta <key> == right`, e.g. `metaEq(.mark, num(1))`.
    pub fn metaEq(b: *RuleBuilder, key: MetaKey, right: Expr) *RuleBuilder {
        return b.match(.{ .meta = key }, .eq, right);
    }

    /// `iifname "<name>"`.
    pub fn iifname(b: *RuleBuilder, name: []const u8) *RuleBuilder {
        return b.metaEq(.iifname, str(name));
    }

    /// `oifname "<name>"`.
    pub fn oifname(b: *RuleBuilder, name: []const u8) *RuleBuilder {
        return b.metaEq(.oifname, str(name));
    }

    /// `meta l4proto <proto>`, e.g. `l4proto("icmp")`.
    pub fn l4proto(b: *RuleBuilder, protocol: []const u8) *RuleBuilder {
        return b.metaEq(.l4proto, str(protocol));
    }

    pub fn accept(b: *RuleBuilder) *RuleBuilder {
        return b.push(.accept);
    }

    pub fn drop(b: *RuleBuilder) *RuleBuilder {
        return b.push(.drop);
    }

    pub fn reject(b: *RuleBuilder) *RuleBuilder {
        return b.push(.{ .reject = .{} });
    }

    pub fn rejectWith(b: *RuleBuilder, r: Reject) *RuleBuilder {
        return b.push(.{ .reject = r });
    }

    pub fn ret(b: *RuleBuilder) *RuleBuilder {
        return b.push(.@"return");
    }

    pub fn jump(b: *RuleBuilder, target: []const u8) *RuleBuilder {
        return b.push(.{ .jump = target });
    }

    pub fn goto(b: *RuleBuilder, target: []const u8) *RuleBuilder {
        return b.push(.{ .goto = target });
    }

    pub fn counter(b: *RuleBuilder) *RuleBuilder {
        return b.push(.counter);
    }

    pub fn log(b: *RuleBuilder, prefix: []const u8) *RuleBuilder {
        return b.push(.{ .log = .{ .prefix = prefix } });
    }

    pub fn logWith(b: *RuleBuilder, l: Log) *RuleBuilder {
        return b.push(.{ .log = l });
    }

    pub fn limit(b: *RuleBuilder, l: Limit) *RuleBuilder {
        return b.push(.{ .limit = l });
    }

    pub fn masquerade(b: *RuleBuilder) *RuleBuilder {
        return b.push(.masquerade);
    }

    pub fn snat(b: *RuleBuilder, n: Nat) *RuleBuilder {
        return b.push(.{ .snat = n });
    }

    pub fn dnat(b: *RuleBuilder, n: Nat) *RuleBuilder {
        return b.push(.{ .dnat = n });
    }

    pub fn withComment(b: *RuleBuilder, c: []const u8) *RuleBuilder {
        b.comment = c;
        return b;
    }
};

// ── tests ───────────────────────────────────────────────────────────────────

const testing = std.testing;

test {
    // Pull every file of the module into the test binary.
    _ = types;
    _ = nl;
    _ = wire;
    _ = expr;
    _ = @import("fuzz_test.zig");
    _ = @import("sweep_test.zig");
    _ = @import("goldens.zig");
    _ = @import("expr_decode_test.zig");
    _ = @import("kernel_dumps.zig");
    _ = @import("goldens2.zig");
    _ = @import("strict_test.zig");
    if (builtin.os.tag == .linux) {
        _ = native;
        _ = @import("consistency.zig");
        _ = @import("live_parity_test.zig");
    }
    // External anchor: the JSON builder's output as a real `nft` applied and
    // listed it (tools/interop.zig), replayed without nft or privileges.
    _ = @import("json_oracle_test.zig");
}

/// Assert `v` serializes to exactly `expected` (minified std.json).
fn expectJson(expected: []const u8, v: anytype) !void {
    const got = try std.json.Stringify.valueAlloc(testing.allocator, v, .{});
    defer testing.allocator.free(got);
    try testing.expectEqualStrings(expected, got);
}

test "a set and a map declaration carry per-element statements, as nft 1.1.6 lists them" {
    // `nft -j -f` accepted this shape and `nft -j list ruleset` answered with
    // the same `"stmt"` array (in a network namespace, 2026-12-25).
    const stmt: []const Stmt = &.{ .counter, .{ .limit = .{ .rate = 5, .burst = 5 } } };
    try expectJson(
        "{\"family\":\"ip\",\"table\":\"t\",\"name\":\"s\",\"type\":\"ipv4_addr\",\"stmt\":[{\"counter\":null},{\"limit\":{\"rate\":5,\"per\":\"second\",\"burst\":5}}]}",
        Set{ .family = .ip, .table = "t", .name = "s", .elem_type = .ipv4_addr, .stmt = stmt },
    );
    try expectJson(
        "{\"family\":\"ip\",\"table\":\"t\",\"name\":\"m\",\"type\":\"ipv4_addr\",\"map\":\"mark\",\"stmt\":[{\"counter\":null}]}",
        Map{ .family = .ip, .table = "t", .name = "m", .key_type = .ipv4_addr, .value = .{ .value = .mark }, .stmt = &.{.counter} },
    );
    // No statements, no key.
    try expectJson(
        "{\"family\":\"ip\",\"table\":\"t\",\"name\":\"s\",\"type\":\"ipv4_addr\"}",
        Set{ .family = .ip, .table = "t", .name = "s", .elem_type = .ipv4_addr },
    );
}

/// Parse `json` back with std.json to prove it is well-formed.
fn expectWellFormed(json: []const u8) !void {
    const parsed = try std.json.parseFromSlice(std.json.Value, testing.allocator, json, .{});
    defer parsed.deinit();
    try testing.expect(parsed.value == .object);
    try testing.expect(parsed.value.object.get("nftables").? == .array);
}

test "golden: inet filter table with default-drop input chain" {
    var rs = Ruleset.init(testing.allocator);
    defer rs.deinit();

    try rs.flushRuleset();
    try rs.addTable(.inet, "filter");
    try rs.addChain(Chain.base(.inet, "filter", "input", .filter, .input, 0, .drop));

    var r1 = rs.rule(.inet, "filter", "input");
    try r1.ctState(&.{ "established", "related" }).accept().apply();

    var r2 = rs.rule(.inet, "filter", "input");
    try r2.tcpDport(num(22)).accept().apply();

    var r3 = rs.rule(.inet, "filter", "input");
    try r3.l4proto("icmp").accept().apply();

    const json = try rs.toJson(testing.allocator);
    defer testing.allocator.free(json);

    const expected =
        "{\"nftables\":[" ++
        "{\"flush\":{\"ruleset\":null}}," ++
        "{\"add\":{\"table\":{\"family\":\"inet\",\"name\":\"filter\"}}}," ++
        "{\"add\":{\"chain\":{\"family\":\"inet\",\"table\":\"filter\",\"name\":\"input\"," ++
        "\"type\":\"filter\",\"hook\":\"input\",\"prio\":0,\"policy\":\"drop\"}}}," ++
        "{\"add\":{\"rule\":{\"family\":\"inet\",\"table\":\"filter\",\"chain\":\"input\"," ++
        "\"expr\":[{\"match\":{\"op\":\"in\",\"left\":{\"ct\":{\"key\":\"state\"}}," ++
        "\"right\":[\"established\",\"related\"]}},{\"accept\":null}]}}}," ++
        "{\"add\":{\"rule\":{\"family\":\"inet\",\"table\":\"filter\",\"chain\":\"input\"," ++
        "\"expr\":[{\"match\":{\"op\":\"==\",\"left\":{\"payload\":{\"protocol\":\"tcp\"," ++
        "\"field\":\"dport\"}},\"right\":22}},{\"accept\":null}]}}}," ++
        "{\"add\":{\"rule\":{\"family\":\"inet\",\"table\":\"filter\",\"chain\":\"input\"," ++
        "\"expr\":[{\"match\":{\"op\":\"==\",\"left\":{\"meta\":{\"key\":\"l4proto\"}}," ++
        "\"right\":\"icmp\"}},{\"accept\":null}]}}}" ++
        "]}";
    try testing.expectEqualStrings(expected, json);
    try expectWellFormed(json);
}

test "golden: ip nat table with masquerade postrouting" {
    var rs = Ruleset.init(testing.allocator);
    defer rs.deinit();

    try rs.addTable(.ip, "nat");
    try rs.addChain(Chain.base(.ip, "nat", "postrouting", .nat, .postrouting, 100, .accept));

    var r = rs.rule(.ip, "nat", "postrouting");
    try r.oifname("eth0").masquerade().apply();

    const json = try rs.toJson(testing.allocator);
    defer testing.allocator.free(json);

    const expected =
        "{\"nftables\":[" ++
        "{\"add\":{\"table\":{\"family\":\"ip\",\"name\":\"nat\"}}}," ++
        "{\"add\":{\"chain\":{\"family\":\"ip\",\"table\":\"nat\",\"name\":\"postrouting\"," ++
        "\"type\":\"nat\",\"hook\":\"postrouting\",\"prio\":100,\"policy\":\"accept\"}}}," ++
        "{\"add\":{\"rule\":{\"family\":\"ip\",\"table\":\"nat\",\"chain\":\"postrouting\"," ++
        "\"expr\":[{\"match\":{\"op\":\"==\",\"left\":{\"meta\":{\"key\":\"oifname\"}}," ++
        "\"right\":\"eth0\"}},{\"masquerade\":null}]}}}" ++
        "]}";
    try testing.expectEqualStrings(expected, json);
    try expectWellFormed(json);
}

test "golden: named port set used in a rule" {
    var rs = Ruleset.init(testing.allocator);
    defer rs.deinit();

    try rs.addTable(.inet, "filter");
    try rs.addChain(Chain.regular(.inet, "filter", "input"));
    try rs.addSet(.{
        .family = .inet,
        .table = "filter",
        .name = "allowed_ports",
        .elem_type = .inet_service,
        .flags = &.{.interval},
        .elem = &.{ num(22), num(80), portRange(8000, 8100) },
    });

    var r = rs.rule(.inet, "filter", "input");
    try r.tcpDport(setRef("allowed_ports")).accept().apply();

    const json = try rs.toJson(testing.allocator);
    defer testing.allocator.free(json);

    const expected =
        "{\"nftables\":[" ++
        "{\"add\":{\"table\":{\"family\":\"inet\",\"name\":\"filter\"}}}," ++
        "{\"add\":{\"chain\":{\"family\":\"inet\",\"table\":\"filter\",\"name\":\"input\"}}}," ++
        "{\"add\":{\"set\":{\"family\":\"inet\",\"table\":\"filter\",\"name\":\"allowed_ports\"," ++
        "\"type\":\"inet_service\",\"flags\":[\"interval\"]," ++
        "\"elem\":[22,80,{\"range\":[8000,8100]}]}}}," ++
        "{\"add\":{\"rule\":{\"family\":\"inet\",\"table\":\"filter\",\"chain\":\"input\"," ++
        "\"expr\":[{\"match\":{\"op\":\"==\",\"left\":{\"payload\":{\"protocol\":\"tcp\"," ++
        "\"field\":\"dport\"}},\"right\":\"@allowed_ports\"}},{\"accept\":null}]}}}" ++
        "]}";
    try testing.expectEqualStrings(expected, json);
    try expectWellFormed(json);
}

test "enum tokens: match operators" {
    try expectJson("\"==\"", Op.eq);
    try expectJson("\"!=\"", Op.ne);
    try expectJson("\"<\"", Op.lt);
    try expectJson("\">\"", Op.gt);
    try expectJson("\"<=\"", Op.le);
    try expectJson("\">=\"", Op.ge);
    try expectJson("\"in\"", Op.in);
}

test "enum tokens: families, hooks, chain types, policies, special flags" {
    try expectJson("\"ip\"", Family.ip);
    try expectJson("\"ip6\"", Family.ip6);
    try expectJson("\"inet\"", Family.inet);
    try expectJson("\"arp\"", Family.arp);
    try expectJson("\"bridge\"", Family.bridge);
    try expectJson("\"netdev\"", Family.netdev);
    try expectJson("\"prerouting\"", Hook.prerouting);
    try expectJson("\"postrouting\"", Hook.postrouting);
    try expectJson("\"filter\"", ChainType.filter);
    try expectJson("\"nat\"", ChainType.nat);
    try expectJson("\"route\"", ChainType.route);
    try expectJson("\"accept\"", Policy.accept);
    try expectJson("\"drop\"", Policy.drop);
    try expectJson("\"iifname\"", MetaKey.iifname);
    try expectJson("\"l4proto\"", MetaKey.l4proto);
    // nft knows the bridge-name keys as `ibrname`/`obrname`; `nft -c -j`
    // rejects "ibridgename" with "unexpected ibridgename" (v1.1.6).
    try expectJson("\"ibrname\"", MetaKey.ibridgename);
    try expectJson("\"obrname\"", MetaKey.obridgename);
    // Tokens that are not Zig identifiers:
    try expectJson("\"fully-random\"", NatFlag.fully_random);
    try expectJson("\"tcp reset\"", RejectType.tcp_reset);
}

test "NFPROTO/NF/NFT are re-exported and interpret a decoded dump using only root-level names" {
    // Same shape as procnet's `netaddr` re-export test: a consumer that
    // imports only `nftables` (never `nftables.types`) must still be able to
    // interpret what `Socket.listChains`/`listRules`/etc. hand back —
    // `RuleInfo.family` is a raw `u8` and `ChainInfo.policy` is a raw `?i32`,
    // the kernel's own numeric ABI, not the vocabulary enums. `@This().NFPROTO`
    // / `@This().NF` / `@This().NFT` fail to compile if the re-export lines
    // above are ever removed or renamed, which is the load-bearing part of
    // this test; the checks below then confirm they are the SAME constants
    // `Family.nfproto()`/`Policy.verdict()` produce, not look-alike copies,
    // by round-tripping a decoded-shaped `ChainInfo` through them.
    const decoded: @This().ChainInfo = .{
        .family = @This().NFPROTO.INET,
        .policy = @This().NF.DROP,
    };
    try testing.expect(decoded.family == @This().Family.inet.nfproto());
    try testing.expect(decoded.policy.? == @This().Policy.drop.verdict());
    // `Family.fromNfproto`/`Policy.fromVerdict` (types.zig, re-exported here
    // as `Family`/`Policy`) go one step further: straight from the raw byte
    // back to the typed enum, still without naming `nftables.types`.
    try testing.expectEqual(@This().Family.inet, @This().Family.fromNfproto(decoded.family).?);
    try testing.expectEqual(@This().Policy.drop, @This().Policy.fromVerdict(decoded.policy.?).?);
    // NFT (the nftables-only verdict codes: jump/goto/continue/return) is
    // re-exported the same way, though no root-level struct field currently
    // carries one of its values to round-trip against.
    try testing.expectEqual(@as(i32, -3), @This().NFT.JUMP);
}

test "expression shapes" {
    try expectJson("\"eth0\"", str("eth0"));
    try expectJson("443", num(443));
    try expectJson("true", Expr{ .boolean = true });
    try expectJson("\"@myset\"", setRef("myset"));
    try expectJson(
        "{\"prefix\":{\"addr\":\"10.0.0.0\",\"len\":8}}",
        cidr("10.0.0.0", 8),
    );
    try expectJson("{\"range\":[1024,65535]}", portRange(1024, 65535));
    try expectJson(
        "{\"range\":[\"10.0.0.1\",\"10.0.0.9\"]}",
        Expr{ .range = .{ .lo = .{ .str = "10.0.0.1" }, .hi = .{ .str = "10.0.0.9" } } },
    );
    try expectJson("{\"set\":[22,80]}", anonSet(&.{ num(22), num(80) }));
    try expectJson("[\"established\",\"related\"]", Expr{ .list = &.{ str("established"), str("related") } });
    try expectJson(
        "{\"concat\":[{\"payload\":{\"protocol\":\"ip\",\"field\":\"saddr\"}},{\"payload\":{\"protocol\":\"tcp\",\"field\":\"dport\"}}]}",
        Expr{ .concat = &.{ payloadField(.ip, "saddr"), payloadField(.tcp, "dport") } },
    );
    try expectJson(
        "{\"payload\":{\"base\":\"nh\",\"offset\":64,\"len\":32}}",
        Expr{ .payload_raw = .{ .base = .nh, .offset = 64, .len = 32 } },
    );
    try expectJson(
        "{\"ct\":{\"key\":\"saddr\",\"family\":\"ip\",\"dir\":\"original\"}}",
        Expr{ .ct = .{ .key = "saddr", .family = .ip, .dir = .original } },
    );
}

test "statement shapes: verdicts, counter, jump/goto" {
    try expectJson("{\"accept\":null}", @as(Stmt, .accept));
    try expectJson("{\"drop\":null}", @as(Stmt, .drop));
    try expectJson("{\"return\":null}", @as(Stmt, .@"return"));
    try expectJson("{\"continue\":null}", @as(Stmt, .@"continue"));
    try expectJson("{\"counter\":null}", @as(Stmt, .counter));
    try expectJson("{\"counter\":\"http_hits\"}", Stmt{ .counter_ref = "http_hits" });
    try expectJson("{\"jump\":{\"target\":\"my_chain\"}}", Stmt{ .jump = "my_chain" });
    try expectJson("{\"goto\":{\"target\":\"my_chain\"}}", Stmt{ .goto = "my_chain" });
    try expectJson("{\"masquerade\":null}", @as(Stmt, .masquerade));
    try expectJson("{\"redirect\":null}", Stmt{ .redirect = null });
    try expectJson("{\"redirect\":{\"port\":8080}}", Stmt{ .redirect = 8080 });
}

test "statement shapes: reject, log, limit, nat" {
    try expectJson("{\"reject\":null}", Stmt{ .reject = .{} });
    try expectJson(
        "{\"reject\":{\"type\":\"tcp reset\"}}",
        Stmt{ .reject = .{ .type = .tcp_reset } },
    );
    try expectJson(
        "{\"reject\":{\"type\":\"icmpx\",\"expr\":\"admin-prohibited\"}}",
        Stmt{ .reject = .{ .type = .icmpx, .expr = str("admin-prohibited") } },
    );
    try expectJson("{\"log\":null}", Stmt{ .log = .{} });
    try expectJson(
        "{\"log\":{\"prefix\":\"ssh: \",\"queue-threshold\":10,\"level\":\"info\"}}",
        Stmt{ .log = .{ .prefix = "ssh: ", .queue_threshold = 10, .level = .info } },
    );
    try expectJson(
        "{\"limit\":{\"rate\":10,\"per\":\"second\"}}",
        Stmt{ .limit = .{ .rate = 10 } },
    );
    try expectJson(
        "{\"limit\":{\"rate\":1,\"per\":\"minute\",\"burst\":5,\"rate_unit\":\"kbytes\",\"inv\":true}}",
        Stmt{ .limit = .{ .rate = 1, .per = .minute, .burst = 5, .rate_unit = .kbytes, .inv = true } },
    );
    try expectJson(
        "{\"snat\":{\"addr\":\"192.0.2.1\",\"flags\":[\"random\",\"persistent\"]}}",
        Stmt{ .snat = .{ .addr = "192.0.2.1", .flags = &.{ .random, .persistent } } },
    );
    try expectJson(
        "{\"dnat\":{\"addr\":\"10.0.0.5\",\"family\":\"ip\",\"port\":8080}}",
        Stmt{ .dnat = .{ .addr = "10.0.0.5", .family = .ip, .port = 8080 } },
    );
}

test "command shapes: delete and flush" {
    var rs = Ruleset.init(testing.allocator);
    defer rs.deinit();

    try rs.delete(.{ .table = .{ .family = .inet, .name = "filter" } });
    try rs.delete(.{ .chain = Chain.regular(.inet, "filter", "input") });
    try rs.delete(.{ .set = .{
        .family = .inet,
        .table = "filter",
        .name = "allowed_ports",
        .elem_type = .inet_service,
    } });
    try rs.delete(.{ .rule = .{ .family = .inet, .table = "filter", .chain = "input", .handle = 42 } });
    try rs.flush(.{ .chain = Chain.regular(.inet, "filter", "input") });
    try rs.flush(.{ .table = .{ .family = .inet, .name = "filter" } });
    try rs.create(.{ .table = .{ .family = .ip, .name = "t" } });

    const json = try rs.toJson(testing.allocator);
    defer testing.allocator.free(json);

    const expected =
        "{\"nftables\":[" ++
        "{\"delete\":{\"table\":{\"family\":\"inet\",\"name\":\"filter\"}}}," ++
        "{\"delete\":{\"chain\":{\"family\":\"inet\",\"table\":\"filter\",\"name\":\"input\"}}}," ++
        "{\"delete\":{\"set\":{\"family\":\"inet\",\"table\":\"filter\",\"name\":\"allowed_ports\",\"type\":\"inet_service\"}}}," ++
        "{\"delete\":{\"rule\":{\"family\":\"inet\",\"table\":\"filter\",\"chain\":\"input\",\"handle\":42}}}," ++
        "{\"flush\":{\"chain\":{\"family\":\"inet\",\"table\":\"filter\",\"name\":\"input\"}}}," ++
        "{\"flush\":{\"table\":{\"family\":\"inet\",\"name\":\"filter\"}}}," ++
        "{\"create\":{\"table\":{\"family\":\"ip\",\"name\":\"t\"}}}" ++
        "]}";
    try testing.expectEqualStrings(expected, json);
    try expectWellFormed(json);
}

test "command and object shapes added at parity: map, element, objects, flowtable, insert, replace, destroy, rename, list, reset" {
    var rs = Ruleset.init(testing.allocator);
    defer rs.deinit();
    const f: Family = .inet;
    try rs.add(.{ .map = .{ .family = f, .table = "t", .name = "m", .key_type = .inet_service, .value = .verdict } });
    try rs.add(.{ .map = .{ .family = f, .table = "t", .name = "dm", .key_type = .ipv4_addr, .value = .{ .value = .ipv4_addr } } });
    try rs.add(.{ .element = .{ .family = f, .table = "t", .name = "s", .elem = &.{ str("1.2.3.4"), num(80) } } });
    try rs.add(.{ .counter = .{ .family = f, .table = "t", .name = "cn", .packets = 0, .bytes = 0 } });
    try rs.add(.{ .quota = .{ .family = f, .table = "t", .name = "q", .bytes = 100, .used = 0, .inv = false } });
    try rs.add(.{ .limit = .{ .family = f, .table = "t", .name = "l", .rate = 10, .per = .second, .burst = 5 } });
    try rs.add(.{ .ct_helper = .{ .family = f, .table = "t", .name = "h", .helper = "ftp", .protocol = "tcp", .l3proto = "ip" } });
    try rs.add(.{ .flowtable = .{ .family = f, .table = "t", .name = "ft", .dev = &.{"lo"} } });
    try rs.insert(.{ .rule = .{ .family = f, .table = "t", .chain = "c", .expr = &.{.counter} } });
    try rs.replace(.{ .rule = .{ .family = f, .table = "t", .chain = "c", .handle = 2, .expr = &.{.accept} } });
    try rs.destroy(.{ .table = .{ .family = f, .name = "zzz" } });
    try rs.renameChain(.{ .family = f, .table = "t", .name = "c", .newname = "d" });
    try rs.list(.{ .select = .{ .kind = .counters, .family = f } });
    try rs.reset(.{ .select = .{ .kind = .quotas, .family = f, .table = "t" } });
    try rs.list(.ruleset);

    const json = try rs.toJson(testing.allocator);
    defer testing.allocator.free(json);
    const expected =
        "{\"nftables\":[" ++
        "{\"add\":{\"map\":{\"family\":\"inet\",\"table\":\"t\",\"name\":\"m\",\"type\":\"inet_service\",\"map\":\"verdict\"}}}," ++
        "{\"add\":{\"map\":{\"family\":\"inet\",\"table\":\"t\",\"name\":\"dm\",\"type\":\"ipv4_addr\",\"map\":\"ipv4_addr\"}}}," ++
        "{\"add\":{\"element\":{\"family\":\"inet\",\"table\":\"t\",\"name\":\"s\",\"elem\":[\"1.2.3.4\",80]}}}," ++
        "{\"add\":{\"counter\":{\"family\":\"inet\",\"table\":\"t\",\"name\":\"cn\",\"packets\":0,\"bytes\":0}}}," ++
        "{\"add\":{\"quota\":{\"family\":\"inet\",\"table\":\"t\",\"name\":\"q\",\"bytes\":100,\"used\":0,\"inv\":false}}}," ++
        "{\"add\":{\"limit\":{\"family\":\"inet\",\"table\":\"t\",\"name\":\"l\",\"rate\":10,\"per\":\"second\",\"burst\":5}}}," ++
        "{\"add\":{\"ct helper\":{\"family\":\"inet\",\"table\":\"t\",\"name\":\"h\",\"type\":\"ftp\",\"protocol\":\"tcp\",\"l3proto\":\"ip\"}}}," ++
        "{\"add\":{\"flowtable\":{\"family\":\"inet\",\"table\":\"t\",\"name\":\"ft\",\"hook\":\"ingress\",\"prio\":0,\"dev\":[\"lo\"]}}}," ++
        "{\"insert\":{\"rule\":{\"family\":\"inet\",\"table\":\"t\",\"chain\":\"c\",\"expr\":[{\"counter\":null}]}}}," ++
        "{\"replace\":{\"rule\":{\"family\":\"inet\",\"table\":\"t\",\"chain\":\"c\",\"expr\":[{\"accept\":null}],\"handle\":2}}}," ++
        "{\"destroy\":{\"table\":{\"family\":\"inet\",\"name\":\"zzz\"}}}," ++
        "{\"rename\":{\"chain\":{\"family\":\"inet\",\"table\":\"t\",\"name\":\"c\",\"newname\":\"d\"}}}," ++
        "{\"list\":{\"counters\":{\"family\":\"inet\"}}}," ++
        "{\"reset\":{\"quotas\":{\"family\":\"inet\",\"table\":\"t\"}}}," ++
        "{\"list\":{\"ruleset\":null}}" ++
        "]}";
    try testing.expectEqualStrings(expected, json);
    try expectWellFormed(json);
}

test "nft -c accepts the parity-added object shapes (skipped when nft is unavailable)" {
    if (builtin.os.tag != .linux) return error.SkipZigTest;
    const gpa = testing.allocator;
    // Each shape on its own after a table + set: `nft -c` validates the JSON
    // schema of every one before it touches netlink, and an unprivileged
    // run stops only at the cache EPERM.
    var rs = Ruleset.init(gpa);
    defer rs.deinit();
    try rs.addTable(.inet, "zig_nftables_check2");
    try rs.addSet(.{ .family = .inet, .table = "zig_nftables_check2", .name = "s", .elem_type = .ipv4_addr });
    try rs.add(.{ .map = .{ .family = .inet, .table = "zig_nftables_check2", .name = "m", .key_type = .inet_service, .value = .verdict } });
    try rs.add(.{ .element = .{ .family = .inet, .table = "zig_nftables_check2", .name = "s", .elem = &.{str("1.2.3.4")} } });
    try rs.add(.{ .counter = .{ .family = .inet, .table = "zig_nftables_check2", .name = "cn", .packets = 0, .bytes = 0 } });
    try rs.add(.{ .quota = .{ .family = .inet, .table = "zig_nftables_check2", .name = "q", .bytes = 100, .used = 0, .inv = false } });
    try rs.add(.{ .limit = .{ .family = .inet, .table = "zig_nftables_check2", .name = "l", .rate = 10, .per = .second, .burst = 5 } });
    try rs.add(.{ .ct_helper = .{ .family = .inet, .table = "zig_nftables_check2", .name = "h", .helper = "ftp", .protocol = "tcp", .l3proto = "ip" } });
    try rs.add(.{ .flowtable = .{ .family = .inet, .table = "zig_nftables_check2", .name = "ft", .dev = &.{"lo"} } });
    try rs.destroy(.{ .table = .{ .family = .inet, .name = "zzz" } });
    try rs.list(.{ .select = .{ .kind = .counters, .family = .inet } });
    try rs.reset(.{ .select = .{ .kind = .quotas, .family = .inet } });
    const json = try rs.toJson(gpa);
    defer gpa.free(json);
    const res = try runNftCheck(gpa, json);
    defer res.deinit(gpa);
    if (res.exit_code == null) return error.SkipZigTest;
    if (res.exit_code.? == 0) return;
    if (netlinkPermissionDenied(res.stderr)) return;
    std.debug.print("nft -c rejected the new object shapes:\n{s}\n", .{res.stderr});
    return error.TestUnexpectedResult;
}

const ip_saddr: Expr = .{ .payload = .{ .protocol = .ip, .field = "saddr" } };

test "statement shapes added at parity: mangle, queue, quota, dup, fwd, tproxy, synproxy, flow, notrack, ct count, set, last" {
    const mark_key: Expr = .{ .meta = .mark };
    try expectJson("{\"mangle\":{\"key\":{\"meta\":{\"key\":\"mark\"}},\"value\":1}}", Stmt{ .mangle = .{ .key = mark_key, .value = num(1) } });
    try expectJson("{\"mangle\":{\"key\":{\"ct\":{\"key\":\"mark\"}},\"value\":2}}", Stmt{ .mangle = .{ .key = .{ .ct = .{ .key = "mark" } }, .value = num(2) } });
    try expectJson("{\"queue\":{\"num\":3,\"flags\":[\"bypass\"]}}", Stmt{ .queue = .{ .num = num(3), .flags = &.{.bypass} } });
    try expectJson("{\"quota\":{\"val\":100,\"val_unit\":\"mbytes\",\"inv\":true}}", Stmt{ .quota = .{ .val = 100, .val_unit = "mbytes", .inv = true } });
    try expectJson("{\"quota\":\"q\"}", Stmt{ .quota_ref = "q" });
    try expectJson("{\"dup\":{\"addr\":\"10.0.0.1\",\"dev\":\"lo\"}}", Stmt{ .dup = .{ .addr = str("10.0.0.1"), .dev = str("lo") } });
    try expectJson("{\"fwd\":{\"dev\":\"lo\",\"family\":\"ip\",\"addr\":\"10.0.0.1\"}}", Stmt{ .fwd = .{ .dev = str("lo"), .family = .ip, .addr = str("10.0.0.1") } });
    try expectJson("{\"tproxy\":{\"family\":\"ip\",\"port\":8080}}", Stmt{ .tproxy = .{ .family = .ip, .port = num(8080) } });
    try expectJson("{\"synproxy\":{\"mss\":1460,\"wscale\":7,\"flags\":[\"timestamp\",\"sack-perm\"]}}", Stmt{ .synproxy = .{ .mss = 1460, .wscale = 7, .flags = &.{ "timestamp", "sack-perm" } } });
    try expectJson("{\"flow\":{\"op\":\"add\",\"flowtable\":\"@ft\"}}", Stmt{ .flow = .{ .flowtable = "ft" } });
    try expectJson("{\"notrack\":null}", @as(Stmt, .notrack));
    try expectJson("{\"ct count\":{\"val\":10,\"inv\":true}}", Stmt{ .ct_count = .{ .val = 10, .inv = true } });
    try expectJson("{\"set\":{\"op\":\"add\",\"elem\":{\"payload\":{\"protocol\":\"ip\",\"field\":\"saddr\"}},\"set\":\"@s\",\"stmt\":[{\"limit\":{\"rate\":5,\"per\":\"second\",\"burst\":5}}]}}", Stmt{ .set_stmt = .{ .op = .add, .elem = ip_saddr, .set = "s", .stmt = &.{.{ .limit = .{ .rate = 5, .burst = 5 } }} } });
    try expectJson("{\"last\":{\"used\":3600}}", Stmt{ .last = .{ .used = 3600 } });
    try expectJson("{\"last\":null}", Stmt{ .last = .{} });
}

test "expression and object shapes added at parity" {
    const sip = ip_saddr;
    try expectJson("{\"numgen\":{\"mode\":\"inc\",\"mod\":2,\"offset\":0}}", Expr{ .numgen = .{ .mode = .inc, .mod = 2, .offset = 0 } });
    try expectJson("{\"jhash\":{\"mod\":4,\"expr\":{\"payload\":{\"protocol\":\"ip\",\"field\":\"saddr\"}},\"offset\":0}}", Expr{ .jhash = .{ .mod = 4, .expr = &sip, .offset = 0 } });
    try expectJson("{\"symhash\":{\"mod\":2}}", Expr{ .symhash = .{ .mod = 2 } });
    try expectJson("{\"fib\":{\"result\":\"oif\",\"flags\":[\"saddr\",\"iif\"]}}", Expr{ .fib = .{ .result = .oif, .flags = &.{ .saddr, .iif } } });
    try expectJson("{\"rt\":{\"key\":\"classid\"}}", Expr{ .rt = .{ .key = .classid } });
    try expectJson("{\"socket\":{\"key\":\"transparent\"}}", Expr{ .socket = .{ .key = .transparent } });
    try expectJson("{\"exthdr\":{\"name\":\"hbh\",\"field\":\"nexthdr\"}}", Expr{ .exthdr = .{ .name = "hbh", .field = "nexthdr" } });
    try expectJson("{\"tcp option\":{\"name\":\"maxseg\",\"field\":\"size\"}}", Expr{ .tcp_option = .{ .name = "maxseg", .field = "size" } });
    try expectJson("{\"osf\":{\"key\":\"name\"}}", Expr{ .osf = .{} });
    const acc: Stmt = .accept;
    const jmp: Stmt = .{ .jump = "c" };
    const dport: Expr = .{ .payload = .{ .protocol = .tcp, .field = "dport" } };
    const mref: Expr = .{ .set_ref = "m" };
    try expectJson("{\"vmap\":{\"key\":{\"payload\":{\"protocol\":\"tcp\",\"field\":\"dport\"}},\"data\":\"@m\"}}", Expr{ .vmap = .{ .key = &dport, .data = &mref } });
    const one: Expr = .{ .str = "1.2.3.4" };
    try expectJson("{\"elem\":{\"val\":\"1.2.3.4\",\"timeout\":3600,\"expires\":1800,\"comment\":\"x\"}}", Expr{ .elem = .{ .val = &one, .timeout = 3600, .expires = 1800, .comment = "x" } });
    try expectJson("[[22,{\"accept\":null}],[80,{\"jump\":{\"target\":\"c\"}}]]", &[_]Expr{ .{ .list = &.{ num(22), .{ .stmt = &acc } } }, .{ .list = &.{ num(80), .{ .stmt = &jmp } } } });
    try expectJson("{\"ct timeout\":{\"family\":\"inet\",\"table\":\"t\",\"name\":\"ctt\",\"protocol\":\"tcp\",\"l3proto\":\"ip\",\"policy\":{\"established\":100,\"close\":10}}}", Object{ .ct_timeout = .{ .family = .inet, .table = "t", .name = "ctt", .protocol = "tcp", .l3proto = "ip", .policy = &.{ .{ .state = "established", .seconds = 100 }, .{ .state = "close", .seconds = 10 } } } });
    try expectJson("{\"ct expectation\":{\"family\":\"inet\",\"table\":\"t\",\"name\":\"ce\",\"protocol\":\"tcp\",\"dport\":5000,\"timeout\":60000,\"size\":12,\"l3proto\":\"ip\"}}", Object{ .ct_expectation = .{ .family = .inet, .table = "t", .name = "ce", .protocol = "tcp", .dport = 5000, .timeout = 60000, .size = 12, .l3proto = "ip" } });
    try expectJson("{\"secmark\":{\"family\":\"inet\",\"table\":\"t\",\"name\":\"sm\",\"context\":\"system_u:object_r:ssh_server_packet_t:s0\"}}", Object{ .secmark = .{ .family = .inet, .table = "t", .name = "sm", .context = "system_u:object_r:ssh_server_packet_t:s0" } });
    try expectJson("{\"synproxy\":{\"family\":\"inet\",\"table\":\"t\",\"name\":\"sp\",\"mss\":1460,\"wscale\":7,\"flags\":[\"timestamp\"]}}", Object{ .synproxy = .{ .family = .inet, .table = "t", .name = "sp", .mss = 1460, .wscale = 7, .flags = &.{"timestamp"} } });
}

test "nft -c accepts every parity-added statement, expression and object (skipped when nft is unavailable)" {
    if (builtin.os.tag != .linux) return error.SkipZigTest;
    const gpa = testing.allocator;
    var rs = Ruleset.init(gpa);
    defer rs.deinit();
    const t = "zig_nftables_check3";
    try rs.addTable(.inet, t);
    try rs.addChain(Chain.regular(.inet, t, "c"));
    try rs.addSet(.{ .family = .inet, .table = t, .name = "s", .elem_type = .ipv4_addr, .flags = &.{ .dynamic, .timeout } });
    try rs.add(.{ .map = .{ .family = .inet, .table = t, .name = "m", .key_type = .inet_service, .value = .verdict } });
    try rs.add(.{ .flowtable = .{ .family = .inet, .table = t, .name = "ft", .dev = &.{"lo"} } });
    const acc: Stmt = .accept;
    const jmp: Stmt = .{ .jump = "c" };
    try rs.add(.{ .element = .{ .family = .inet, .table = t, .name = "m", .elem = &.{ .{ .list = &.{ num(22), .{ .stmt = &acc } } }, .{ .list = &.{ num(80), .{ .stmt = &jmp } } } } } });
    try rs.add(.{ .ct_timeout = .{ .family = .inet, .table = t, .name = "ctt", .protocol = "tcp", .l3proto = "ip", .policy = &.{.{ .state = "established", .seconds = 100 }} } });
    try rs.add(.{ .ct_expectation = .{ .family = .inet, .table = t, .name = "ce", .protocol = "tcp", .dport = 5000, .timeout = 60000, .size = 12, .l3proto = "ip" } });
    try rs.add(.{ .synproxy = .{ .family = .inet, .table = t, .name = "sp", .mss = 1460, .wscale = 7, .flags = &.{"timestamp"} } });
    const mark: Expr = .{ .meta = .mark };
    const sip = ip_saddr;
    const vm_key: Expr = .{ .payload = .{ .protocol = .tcp, .field = "dport" } };
    const vm_data: Expr = .{ .set_ref = "m" };
    const stmts = [_][]const Stmt{
        &.{.{ .mangle = .{ .key = mark, .value = num(1) } }},
        &.{.{ .mangle = .{ .key = .{ .ct = .{ .key = "mark" } }, .value = num(2) } }},
        &.{.{ .queue = .{ .num = num(3), .flags = &.{.bypass} } }},
        &.{.{ .quota = .{ .val = 100, .val_unit = "mbytes", .inv = true } }},
        &.{.{ .synproxy = .{ .mss = 1460, .wscale = 7, .flags = &.{ "timestamp", "sack-perm" } } }},
        &.{.{ .flow = .{ .flowtable = "ft" } }},
        &.{.notrack},
        &.{.{ .ct_count = .{ .val = 10, .inv = true } }},
        &.{.{ .set_stmt = .{ .op = .add, .elem = sip, .set = "s", .stmt = &.{.{ .limit = .{ .rate = 5, .burst = 5 } }} } }},
        &.{.{ .last = .{ .used = 3600 } }},
        &.{.{ .vmap = .{ .key = &vm_key, .data = &vm_data } }},
        &.{.{ .mangle = .{ .key = mark, .value = .{ .numgen = .{ .mode = .inc, .mod = 2, .offset = 0 } } } }},
        &.{.{ .mangle = .{ .key = mark, .value = .{ .jhash = .{ .mod = 4, .expr = &sip, .offset = 0 } } } }},
        &.{.{ .mangle = .{ .key = mark, .value = .{ .symhash = .{ .mod = 2 } } } }},
        &.{.{ .match = .{ .op = .eq, .left = .{ .fib = .{ .result = .oif, .flags = &.{ .saddr, .iif } } }, .right = .{ .boolean = false } } }},
        &.{.{ .match = .{ .op = .eq, .left = .{ .rt = .{ .key = .classid } }, .right = num(1) } }},
        &.{.{ .match = .{ .op = .eq, .left = .{ .socket = .{ .key = .transparent } }, .right = num(1) } }},
        &.{.{ .match = .{ .op = .eq, .left = .{ .exthdr = .{ .name = "hbh", .field = "nexthdr" } }, .right = num(1) } }},
        &.{.{ .match = .{ .op = .gt, .left = .{ .tcp_option = .{ .name = "maxseg", .field = "size" } }, .right = num(1000) } }},
        &.{.{ .match = .{ .op = .eq, .left = .{ .osf = .{} }, .right = str("Linux") } }},
    };
    for (stmts) |st| try rs.addRule(.inet, t, "c", st);
    const json = try rs.toJson(gpa);
    defer gpa.free(json);
    const res = try runNftCheck(gpa, json);
    defer res.deinit(gpa);
    if (res.exit_code == null) return error.SkipZigTest;
    if (res.exit_code.? == 0) return;
    if (netlinkPermissionDenied(res.stderr)) return;
    std.debug.print("nft -c rejected the parity-added shapes:\n{s}\n", .{res.stderr});
    return error.TestUnexpectedResult;
}

test "JSON serialization refuses an Expr chain nested past the bound and a ct timeout naming a state twice" {
    const gpa = testing.allocator;
    var chain: [100]Expr = undefined;
    chain[0] = num(1);
    for (1..chain.len) |i| chain[i] = .{ .jhash = .{ .mod = 1, .expr = &chain[i - 1] } };
    const mark: Expr = .{ .meta = .mark };
    var deep = Ruleset.init(gpa);
    defer deep.deinit();
    try deep.addRule(.inet, "t", "c", &.{.{ .mangle = .{ .key = mark, .value = chain[99] } }});
    try testing.expectError(error.TooDeep, deep.toJson(gpa));
    // ten levels are fine, and the thread-local depth is back at zero.
    var ok = Ruleset.init(gpa);
    defer ok.deinit();
    try ok.addRule(.inet, "t", "c", &.{.{ .mangle = .{ .key = mark, .value = chain[10] } }});
    const json = try ok.toJson(gpa);
    gpa.free(json);

    var dup = Ruleset.init(gpa);
    defer dup.deinit();
    try dup.add(.{ .ct_timeout = .{ .family = .inet, .table = "t", .name = "x", .protocol = "tcp", .policy = &.{ .{ .state = "close", .seconds = 1 }, .{ .state = "close", .seconds = 2 } } } });
    try testing.expectError(error.DuplicateKey, dup.toJson(gpa));
}

test "rule comment and handle emission" {
    try expectJson(
        "{\"rule\":{\"family\":\"inet\",\"table\":\"t\",\"chain\":\"c\"," ++
            "\"expr\":[{\"accept\":null}],\"handle\":7,\"comment\":\"allow all\"}}",
        Object{ .rule = .{
            .family = .inet,
            .table = "t",
            .chain = "c",
            .expr = &.{.accept},
            .handle = 7,
            .comment = "allow all",
        } },
    );
}

test "set optional properties emission" {
    try expectJson(
        "{\"set\":{\"family\":\"ip\",\"table\":\"t\",\"name\":\"s\",\"type\":\"ipv4_addr\"," ++
            "\"flags\":[\"interval\",\"timeout\"],\"elem\":[{\"prefix\":{\"addr\":\"10.0.0.0\",\"len\":8}}]," ++
            "\"timeout\":600,\"size\":1024,\"auto-merge\":true}}",
        Object{ .set = .{
            .family = .ip,
            .table = "t",
            .name = "s",
            .elem_type = .ipv4_addr,
            .flags = &.{ .interval, .timeout },
            .elem = &.{cidr("10.0.0.0", 8)},
            .timeout = 600,
            .size = 1024,
            .auto_merge = true,
        } },
    );
}

test "set reference name is JSON-escaped" {
    try expectJson("\"@we\\\"ird\"", setRef("we\"ird"));
}

test "builder and manual statement slice produce identical JSON" {
    var rs1 = Ruleset.init(testing.allocator);
    defer rs1.deinit();
    var b = rs1.rule(.inet, "filter", "input");
    try b.ipSaddr(cidr("192.168.0.0", 16)).tcpDport(anonSet(&.{ num(80), num(443) }))
        .counter().log("web: ").accept().apply();

    var rs2 = Ruleset.init(testing.allocator);
    defer rs2.deinit();
    try rs2.addRule(.inet, "filter", "input", &.{
        .{ .match = .{
            .op = .eq,
            .left = payloadField(.ip, "saddr"),
            .right = cidr("192.168.0.0", 16),
        } },
        .{ .match = .{
            .op = .eq,
            .left = payloadField(.tcp, "dport"),
            .right = anonSet(&.{ num(80), num(443) }),
        } },
        .counter,
        .{ .log = .{ .prefix = "web: " } },
        .accept,
    });

    const j1 = try rs1.toJson(testing.allocator);
    defer testing.allocator.free(j1);
    const j2 = try rs2.toJson(testing.allocator);
    defer testing.allocator.free(j2);
    try testing.expectEqualStrings(j1, j2);
    try expectWellFormed(j1);
}

test "logWith and withComment: builder output matches an equivalent manual rule" {
    // logWith/withComment had no call site anywhere in the module before this
    // test. Mirrors "builder and manual statement slice produce identical
    // JSON" above, but exercises the two untested siblings of `log()` and the
    // plain `comment` field: `logWith` (the full-options form of `log`) and
    // `withComment` (sets `RuleBuilder.comment`, consumed by `apply()`).
    var rs1 = Ruleset.init(testing.allocator);
    defer rs1.deinit();
    var b = rs1.rule(.inet, "filter", "input");
    try b.tcpDport(num(22))
        .logWith(.{ .prefix = "ssh: ", .group = 1, .snaplen = 128, .queue_threshold = 10, .level = .info })
        .accept()
        .withComment("allow ssh")
        .apply();

    var rs2 = Ruleset.init(testing.allocator);
    defer rs2.deinit();
    try rs2.add(.{ .rule = .{
        .family = .inet,
        .table = "filter",
        .chain = "input",
        .expr = &.{
            .{ .match = .{
                .op = .eq,
                .left = payloadField(.tcp, "dport"),
                .right = num(22),
            } },
            .{ .log = .{ .prefix = "ssh: ", .group = 1, .snaplen = 128, .queue_threshold = 10, .level = .info } },
            .accept,
        },
        .comment = "allow ssh",
    } });

    const j1 = try rs1.toJson(testing.allocator);
    defer testing.allocator.free(j1);
    const j2 = try rs2.toJson(testing.allocator);
    defer testing.allocator.free(j2);
    try testing.expectEqualStrings(j1, j2);
    try expectWellFormed(j1);
    // Pin the full-options log shape and the comment placement in one string,
    // rather than trusting the cross-check alone.
    try testing.expectEqualStrings(
        "{\"nftables\":[{\"add\":{\"rule\":{\"family\":\"inet\",\"table\":\"filter\",\"chain\":\"input\"," ++
            "\"expr\":[{\"match\":{\"op\":\"==\",\"left\":{\"payload\":{\"protocol\":\"tcp\",\"field\":\"dport\"}}," ++
            "\"right\":22}},{\"log\":{\"prefix\":\"ssh: \",\"group\":1,\"snaplen\":128,\"queue-threshold\":10," ++
            "\"level\":\"info\"}},{\"accept\":null}],\"comment\":\"allow ssh\"}}}]}",
        j1,
    );
}

// ── optional live check against the nft binary ──────────────────────────────
// `nft -c -j -f -` parses and validates without applying anything. JSON
// parse/schema errors are reported before the netlink stage, so even without
// CAP_NET_ADMIN (where cache initialization fails with EPERM) we can verify
// that nft's parser accepts our output. Never applies rules.

const NftCheck = struct {
    exit_code: ?u8, // null = terminated by signal etc.
    stderr: []u8,

    fn deinit(self: NftCheck, gpa: std.mem.Allocator) void {
        gpa.free(self.stderr);
    }
};

/// Pipe `json` to `nft -c -j -f -`; error.SkipZigTest if nft is unavailable.
fn runNftCheck(gpa: std.mem.Allocator, json: []const u8) !NftCheck {
    var threaded = std.Io.Threaded.init(gpa, .{});
    defer threaded.deinit();
    const io = threaded.io();

    // nft usually lives in sbin, which spawn's PATH lookup may not cover.
    const candidates = [_][]const u8{ "nft", "/usr/sbin/nft", "/sbin/nft" };
    var child: std.process.Child = for (candidates) |argv0| {
        break std.process.spawn(io, .{
            .argv = &.{ argv0, "-c", "-j", "-f", "-" },
            .stdin = .pipe,
            .stdout = .ignore,
            .stderr = .pipe,
        }) catch continue;
    } else return error.SkipZigTest;

    var wbuf: [512]u8 = undefined;
    var stdin_writer = child.stdin.?.writer(io, &wbuf);
    stdin_writer.interface.writeAll(json) catch return error.SkipZigTest;
    stdin_writer.interface.flush() catch return error.SkipZigTest;
    child.stdin.?.close(io);
    child.stdin = null;

    var rbuf: [4096]u8 = undefined;
    var stderr_reader = child.stderr.?.reader(io, &rbuf);
    const stderr = try stderr_reader.interface.allocRemaining(gpa, .unlimited);
    errdefer gpa.free(stderr);

    const term = child.wait(io) catch return error.SkipZigTest;
    return .{
        .exit_code = switch (term) {
            .exited => |code| code,
            else => null,
        },
        .stderr = stderr,
    };
}

fn netlinkPermissionDenied(stderr: []const u8) bool {
    return std.mem.find(u8, stderr, "Operation not permitted") != null;
}

test "nft -c accepts a generated ruleset (skipped when nft is unavailable)" {
    if (builtin.os.tag != .linux) return error.SkipZigTest;
    const gpa = testing.allocator;

    var rs = Ruleset.init(gpa);
    defer rs.deinit();
    try rs.addTable(.inet, "zig_nftables_check");
    try rs.addChain(Chain.base(.inet, "zig_nftables_check", "input", .filter, .input, 0, .drop));
    try rs.addSet(.{
        .family = .inet,
        .table = "zig_nftables_check",
        .name = "ok_ports",
        .elem_type = .inet_service,
        .flags = &.{.interval},
        .elem = &.{ num(22), portRange(8000, 8100) },
    });
    var r1 = rs.rule(.inet, "zig_nftables_check", "input");
    try r1.ctState(&.{ "established", "related" }).accept().apply();
    var r2 = rs.rule(.inet, "zig_nftables_check", "input");
    try r2.ipSaddr(cidr("10.0.0.0", 8)).tcpDport(setRef("ok_ports")).counter()
        .log("ok: ").accept().apply();
    var r3 = rs.rule(.inet, "zig_nftables_check", "input");
    try r3.limit(.{ .rate = 10, .burst = 5 }).rejectWith(.{ .type = .tcp_reset }).apply();

    const json = try rs.toJson(gpa);
    defer gpa.free(json);

    const res = try runNftCheck(gpa, json);
    defer res.deinit(gpa);

    if (res.exit_code == null) return error.SkipZigTest;
    if (res.exit_code.? == 0) return; // fully validated (CAP_NET_ADMIN available)
    // Unprivileged: the parser accepted the JSON iff the only failure is the
    // netlink cache EPERM. A parse/schema rejection prints its own error and
    // never reaches netlink.
    if (netlinkPermissionDenied(res.stderr)) return;
    std.debug.print("nft -c rejected generated JSON:\n{s}\n", .{res.stderr});
    return error.TestUnexpectedResult;
}

test "nft -c rejects a deliberately bad ruleset (skipped when nft is unavailable)" {
    if (builtin.os.tag != .linux) return error.SkipZigTest;
    const gpa = testing.allocator;

    // Schema-invalid: unknown family. Must fail in the parser, i.e. before
    // any netlink access, whatever the privileges.
    const bad = "{\"nftables\":[{\"add\":{\"table\":{\"family\":\"bogus\",\"name\":\"t\"}}}]}";
    const res = try runNftCheck(gpa, bad);
    defer res.deinit(gpa);

    if (res.exit_code == null) return error.SkipZigTest;
    try testing.expect(res.exit_code.? != 0);
    try testing.expect(!netlinkPermissionDenied(res.stderr));
}

// Two `writeJson` calls in flight on one thread: the first writer's drain runs a second
// `writeJson`, the way a socket writer that suspends in `std.Io` lets another task run.
// With the depth and fault in thread-locals the second call reset them and the first
// panicked on `integer overflow` when it left its first nested value.
const InterleaveWriter = struct {
    w: std.Io.Writer,
    rs: *const Ruleset,
    seen: usize = 0,
    fired: bool = false,
    nested_buf: [4096]u8 = undefined,
    nested_len: usize = 0,

    fn drain(w: *std.Io.Writer, data: []const []const u8, splat: usize) std.Io.Writer.Error!usize {
        const self: *InterleaveWriter = @fieldParentPtr("w", w);
        self.seen += w.end;
        w.end = 0;
        // far enough into the document to be inside a nested value
        if (!self.fired and self.seen >= 160) {
            self.fired = true;
            var nested: std.Io.Writer = .fixed(&self.nested_buf);
            self.rs.writeJson(&nested) catch return error.WriteFailed;
            self.nested_len = nested.end;
        }
        var n: usize = 0;
        for (data[0 .. data.len - 1]) |d| n += d.len;
        n += data[data.len - 1].len * splat;
        self.seen += n;
        return n;
    }
};

test "writeJson keeps its own depth and fault while a second writeJson runs on the same thread" {
    var rs = Ruleset.init(testing.allocator);
    defer rs.deinit();
    try rs.addTable(.inet, "filter");
    var r1 = rs.rule(.inet, "filter", "input");
    try r1.tcpDport(num(22)).accept().apply();

    var buf: [16]u8 = undefined;
    var iw: InterleaveWriter = .{
        .w = .{ .vtable = &.{ .drain = InterleaveWriter.drain }, .buffer = &buf },
        .rs = &rs,
    };
    try rs.writeJson(&iw.w);
    try iw.w.flush();
    try testing.expect(iw.fired);
    const want = try rs.toJson(testing.allocator);
    defer testing.allocator.free(want);
    try testing.expectEqualStrings(want, iw.nested_buf[0..iw.nested_len]); // the second call is whole too
    try testing.expectEqual(want.len, iw.seen); // and the first one delivered every byte
}

test "a refusal is reported by the call that met it, not lost to a second call that ran meanwhile" {
    // The first call serializes a chain deeper than `max_json_depth`; the second (a plain ruleset) runs in its
    // drain and must neither take over nor clear the first one's fault.
    var chain: [40]Expr = undefined;
    chain[0] = num(1);
    for (1..chain.len) |i| chain[i] = .{ .jhash = .{ .mod = 1, .expr = &chain[i - 1] } };
    var deep = Ruleset.init(testing.allocator);
    defer deep.deinit();
    try deep.addRule(.inet, "t", "c", &.{.{ .mangle = .{ .key = .{ .meta = .mark }, .value = chain[39] } }});
    var plain = Ruleset.init(testing.allocator);
    defer plain.deinit();
    try plain.addTable(.inet, "filter");

    var buf: [16]u8 = undefined;
    var iw: InterleaveWriter = .{
        .w = .{ .vtable = &.{ .drain = InterleaveWriter.drain }, .buffer = &buf },
        .rs = &plain,
    };
    try testing.expectError(error.TooDeep, deep.writeJson(&iw.w));
}

test "the serialization state travels with the writer: another thread continues a call and the state follows" {
    // A task resumed on another OS thread continues a `writeJson` there. Emulated: the call's writer is made on
    // this thread, the serialization of a too-deep chain runs on another one; the refusal must land in the call.
    var chain: [40]Expr = undefined;
    chain[0] = num(1);
    for (1..chain.len) |i| chain[i] = .{ .jhash = .{ .mod = 1, .expr = &chain[i - 1] } };
    var sink: [4096]u8 = undefined;
    var out: std.Io.Writer = .fixed(&sink);
    var call = JsonCall.init(&out);

    const Other = struct {
        fn run(c: *JsonCall, e: *const Expr, result: *?JsonError) void {
            var jw: std.json.Stringify = .{ .writer = &c.w, .options = .{} };
            jw.write(e.*) catch |err| {
                result.* = err;
                return;
            };
            result.* = null;
        }
    };
    var result: ?JsonError = undefined;
    const t = try std.Thread.spawn(.{}, Other.run, .{ &call, &chain[39], &result });
    t.join();
    try testing.expectEqual(@as(?JsonError, error.WriteFailed), result);
    try testing.expectEqual(JsonFault.too_deep, call.fault);
    try testing.expectEqual(@as(u32, 0), call.depth); // every level left again, on that thread
}

test "JsonCall: of() knows only its own writer; the drain passes bytes and splats on" {
    var sink: [64]u8 = undefined;
    var out: std.Io.Writer = .fixed(&sink);
    var call = JsonCall.init(&out);
    try testing.expect(JsonCall.of(&call.w) == &call);
    try testing.expect(JsonCall.of(&out) == null);
    try call.w.writeAll("ab");
    try call.w.splatByteAll('x', 5);
    try testing.expectEqualStrings("abxxxxx", out.buffered());
}

test "enterJson counts per call: max_json_depth levels fit, the next is refused and recorded, leaveJson undoes one" {
    const Jw = struct { writer: *std.Io.Writer, indent_level: usize = 0 };
    var sink: [8]u8 = undefined;
    var out: std.Io.Writer = .fixed(&sink);
    var call = JsonCall.init(&out);
    // The JSON nesting of the writer is not what a call counts.
    var jw: Jw = .{ .writer = &call.w, .indent_level = 100_000 };
    for (0..max_json_depth) |_| try enterJson(&jw);
    try testing.expectEqual(max_json_depth, call.depth);
    try testing.expectEqual(JsonFault.none, call.fault);
    try testing.expectError(error.WriteFailed, enterJson(&jw));
    try testing.expectEqual(JsonFault.too_deep, call.fault);
    try testing.expectEqual(max_json_depth, call.depth); // a refused entry is not counted
    leaveJson(&jw);
    try testing.expectEqual(max_json_depth - 1, call.depth);
    try enterJson(&jw); // one level is free again
    try testing.expectEqual(max_json_depth, call.depth);
}

test "a writer that is no call's: indent_level up to direct_json_levels (4 x 32 = 128) is fine, 129 is refused, nothing is recorded" {
    const Jw = struct { writer: *std.Io.Writer, indent_level: usize = 0 };
    var sink: [8]u8 = undefined;
    var out: std.Io.Writer = .fixed(&sink);
    var jw: Jw = .{ .writer = &out, .indent_level = 128 };
    try enterJson(&jw);
    leaveJson(&jw); // nothing to undo, and nothing to trip over
    jw.indent_level = 129;
    try testing.expectError(error.WriteFailed, enterJson(&jw));
    jw.indent_level = 0;
    try enterJson(&jw);
}

test "a chain given straight to std.json: two JSON levels per hop, the 65th hop (level 130) is the first refused" {
    // Each Expr hop (`{"jhash":{"mod":1,"expr":…}}`) opens two objects, so the Expr at hop h is entered at
    // indent_level 2h. `chain[k]` has its innermost Expr at hop k: k = 64 is level 128 (allowed), k = 65 is 130.
    var chain: [70]Expr = undefined;
    chain[0] = num(1);
    for (1..chain.len) |i| chain[i] = .{ .jhash = .{ .mod = 1, .expr = &chain[i - 1] } };
    var buf: [16384]u8 = undefined;
    var w: std.Io.Writer = .fixed(&buf);
    try std.json.Stringify.value(chain[64], .{}, &w);
    try testing.expect(std.mem.startsWith(u8, w.buffered(), "{\"jhash\":{\"mod\":1,\"expr\":{\"jhash\""));
    const text = w.buffered();
    const body = std.mem.trimEnd(u8, text, "}");
    try testing.expectEqual(@as(usize, 128), text.len - body.len); // 64 hops close two objects each
    try testing.expect(std.mem.endsWith(u8, body, "\"expr\":1"));
    var w2: std.Io.Writer = .fixed(&buf);
    try testing.expectError(error.WriteFailed, std.json.Stringify.value(chain[65], .{}, &w2));
}

test "depth is nesting, not a count of statements: 40 statements side by side serialize" {
    // A `Stmt` that is entered and never left would count against `max_json_depth` for the rest of the call.
    var stmts: [40]Stmt = @splat(.accept);
    var rs = Ruleset.init(testing.allocator);
    defer rs.deinit();
    try rs.addRule(.inet, "t", "c", &stmts);
    const json = try rs.toJson(testing.allocator);
    defer testing.allocator.free(json);
    // libnftables-json(5): the accept statement is `{"accept": null}`.
    try testing.expectEqual(@as(usize, 40), std.mem.count(u8, json, "{\"accept\":null}"));
}
