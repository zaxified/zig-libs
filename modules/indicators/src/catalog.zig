// SPDX-License-Identifier: MIT
//! The function table: every indicator of the module, discovered at compile time from the public
//! surface (`<name>Lookback` + `<Name>Stream`) and described the way TA-Lib's abstract API
//! (`TA_GetFuncInfo`) and tulipindicators' `ti_indicators[]` describe theirs.
//!
//!   - `functions`: one `Info` per function: its Zig name (`sma`), TA-Lib style name (`SMA`), group,
//!     input and output names (read from the streaming type's `update`), parameters with their kind and
//!     default (read from the params struct), whether the batch call takes an allocator first and
//!     whether the stream needs a caller buffer;
//!   - `find(name)`: by Zig name (`htDcperiod`) or TA-Lib style name (`HT_DCPERIOD`);
//!   - `lookbackDefault(name)` and `lookbackWith(name, values)`: the lookback of a function picked
//!     by NAME at run time, with default parameters or with `name = number` overrides
//!     (an integer, a float, a boolean, an enum by its number, `unstable` by its bar count).
//!
//! Nothing here is hand-listed except the GROUP of each function (lists below, a function in none or in two
//! is a compile error) and the two TA-Lib names that do not follow from the Zig name. A function added to
//! `root.zig` with a `Lookback` and a `Stream` appears in the table by itself.

const std = @import("std");
const root = @import("root.zig");
const core = @import("core.zig");
const cc = @import("candles_core.zig");
const Error = core.Error;

pub const Group = enum {
    /// Moving averages, bands, channels, stops and trend followers.
    overlap,
    /// Oscillators and momentum measures.
    momentum,
    volume,
    volatility,
    /// Bar-wise price transforms.
    price,
    /// Rolling statistics and returns.
    statistic,
    /// Element-wise arithmetic and rolling extremes.
    math_operator,
    /// Element-wise mathematical functions (`sin`, `ln`, `abs`, ...).
    math_transform,
    /// Hilbert-transform and Ehlers cycle indicators.
    cycle,
    /// Series utilities: shifts, decays, crossings.
    utility,
    /// The 61 candlestick patterns.
    pattern,
};

pub const IoKind = enum { float, int };

pub const Port = struct {
    /// `real` for a single series, else the field name (`high`, `signal`, ...).
    name: []const u8,
    kind: IoKind,
};

pub const ValueKind = enum { int, float, bool, enumeration, unstable, other };

pub const Param = struct {
    name: []const u8,
    kind: ValueKind,
    /// The Zig type, e.g. `usize`, `f64`, `core.MaType`.
    type_name: []const u8,
    /// The default as text; `""` when the field has none.
    default: []const u8,
};

pub const Info = struct {
    /// The name of the function in `root.zig` (`ind.<name>`).
    name: []const u8,
    /// TA-Lib style upper-case name.
    ta_name: []const u8,
    group: Group,
    inputs: []const Port,
    outputs: []const Port,
    params: []const Param,
    /// The batch function takes an allocator after `T`.
    allocator: bool,
    /// The streaming type keeps history in a caller buffer (`bufLen` / `init(p, buf)`).
    stream_buffer: bool,
};

// ── groups ──────────────────────────────────────────────────────────────────

const overlap_names = [_][]const u8{
    "sma",      "ema",    "wma",  "ma",     "dema",       "tema",       "t3",        "trima",    "kama",     "zlema",
    "rma",      "vidya",  "hma",  "alma",   "mcgd",       "swakButter", "swakGauss", "midpoint", "midprice", "frama",
    "vwma",     "mavp",   "sar",  "sarext", "supertrend", "cksp",       "zigzag",    "accbands", "donchian", "kc",
    "ichimoku", "bbands", "fwma", "pwma",   "sinwma",     "hwma",       "ssf",       "ssf3",     "hilo",     "chandelier",
};
const momentum_names = [_][]const u8{
    "rsi",     "macd",   "macdext", "macdfix", "stoch",  "stochf",   "cg",   "trix",      "apo",     "ppo",
    "coppock", "eri",    "dosc",    "fisher",  "pso",    "smi",      "tsi",  "wavetrend", "mom",     "roc",
    "rocp",    "rocr",   "rocr100", "bop",     "ibs",    "wad",      "asi",  "si",        "qstick",  "imi",
    "ao",      "ac",     "dpo",     "er",      "fosc",   "cti",      "vhf",  "willr",     "fractal", "cci",
    "chop",    "choptr", "vortex",  "mfi",     "ultosc", "cmo",      "cmou", "adx",       "dx",      "adxr",
    "minusDm", "plusDm", "minusDi", "plusDi",  "aroon",  "aroonosc", "kst",  "kstext",    "kdj",     "stochrsi",
    "crsi",    "stc",    "sqzmom",  "bias",    "brar",   "pgo",      "psl",  "rvgi",
};
const volume_names = [_][]const u8{
    "ad", "adosc", "cmf", "efi", "emv", "kvo", "marketfi", "nvi", "pvi", "obv", "pvt", "vwap", "rvol", "pvo", "vosc", "pvol", "pvr",
};
const volatility_names = [_][]const u8{
    "trange", "atr", "natr", "adr", "bbw", "percentb", "cvi", "massi", "rogerssatchell", "rvi", "rvir", "volatility", "ui", "pdist", "hwc",
};
const price_names = [_][]const u8{ "avgdev", "avgprice", "medprice", "typprice", "wclprice", "ha" };
const statistic_names = [_][]const u8{
    "variance", "stddev", "linearreg", "linearregSlope", "linearregAngle", "linearregIntercept", "tsf",  "percentrank",
    "kurtosis", "correl", "beta",      "median",         "percentile",     "zscore",             "skew", "entropy",
    "mad",      "stderr", "logReturn", "percentReturn",
};
const math_operator_names = [_][]const u8{ "sum", "max", "min", "add", "sub", "mult", "div", "cumsum", "minmax", "maxindex", "minindex", "minmaxindex" };
const math_transform_names = [_][]const u8{
    "acos", "asin",  "atan",  "ceil",  "cos",   "cosh", "exp", "floor", "ln", "log10", "sin", "sinh", "sqrt", "tan", "tanh",
    "abs",  "round", "trunc", "todeg", "torad",
};
const cycle_names = [_][]const u8{
    "htDcperiod", "htDcphase", "htPhasor", "htSine", "htTrendline", "htTrendmode", "mama", "swakBp", "swakHp", "swak2php",
};
const utility_names = [_][]const u8{ "lag", "decay", "edecay", "crossover", "crossany" };

const group_lists = .{
    .{ Group.overlap, &overlap_names },
    .{ Group.momentum, &momentum_names },
    .{ Group.volume, &volume_names },
    .{ Group.volatility, &volatility_names },
    .{ Group.price, &price_names },
    .{ Group.statistic, &statistic_names },
    .{ Group.math_operator, &math_operator_names },
    .{ Group.math_transform, &math_transform_names },
    .{ Group.cycle, &cycle_names },
    .{ Group.utility, &utility_names },
};

fn groupOf(comptime name: []const u8) Group {
    var found: ?Group = null;
    for (group_lists) |gl| {
        for (gl[1].*) |n| {
            if (std.mem.eql(u8, n, name)) {
                if (found != null) @compileError("catalog: " ++ name ++ " is in two groups");
                found = gl[0];
            }
        }
    }
    return found orelse @compileError("catalog: " ++ name ++ " is in no group (add it to a list in catalog.zig)");
}

// ── reflection helpers ──────────────────────────────────────────────────────

fn taName(comptime name: []const u8) []const u8 {
    if (std.mem.eql(u8, name, "variance")) return "VAR";
    if (std.mem.eql(u8, name, "swak2php")) return "SWAK_2PHP";
    var buf: [name.len * 2]u8 = undefined;
    var n: usize = 0;
    for (name) |c| {
        if (std.ascii.isUpper(c)) {
            buf[n] = '_';
            n += 1;
        }
        buf[n] = std.ascii.toUpper(c);
        n += 1;
    }
    const out = buf[0..n].*;
    return &out;
}

/// The streaming type of `name`: the declaration of root.zig that spells `<name>Stream` in some case
/// (`rogerssatchell` -> `RogersSatchellStream`).
fn streamDecl(comptime name: []const u8) []const u8 {
    for (@typeInfo(root).@"struct".decl_names) |d| {
        if (d.len == name.len + "Stream".len and std.ascii.isUpper(d[0]) and std.ascii.eqlIgnoreCase(d, name ++ "Stream")) return d;
    }
    @compileError("catalog: no streaming type for " ++ name);
}

fn kindOfIo(comptime T: type) IoKind {
    return switch (@typeInfo(T)) {
        .float => .float,
        .int => .int,
        else => @compileError("catalog: a port of type " ++ @typeName(T)),
    };
}

fn portName(comptime field: []const u8) []const u8 {
    return if (std.mem.eql(u8, field, "x")) "real" else field;
}

fn portsOf(comptime T: type) []const Port {
    switch (@typeInfo(T)) {
        .@"struct" => |s| {
            var arr: [s.field_names.len]Port = undefined;
            for (s.field_names, s.field_types, 0..) |nm, ft, i| arr[i] = .{ .name = portName(nm), .kind = kindOfIo(ft) };
            const out = arr;
            return &out;
        },
        else => {
            const out = [1]Port{.{ .name = "real", .kind = kindOfIo(T) }};
            return &out;
        },
    }
}

fn fmtDefault(comptime v: anytype) []const u8 {
    const V = @TypeOf(v);
    switch (@typeInfo(V)) {
        .int, .float => return std.fmt.comptimePrint("{d}", .{v}),
        .bool => return if (v) "true" else "false",
        .@"enum" => return @tagName(v),
        .@"union" => {
            switch (v) {
                inline else => |payload, tag| {
                    if (@TypeOf(payload) == void) return @tagName(tag);
                    return @tagName(tag) ++ "=" ++ std.fmt.comptimePrint("{d}", .{payload});
                },
            }
        },
        else => return "<" ++ @typeName(V) ++ ">",
    }
}

fn kindOfParam(comptime T: type) ValueKind {
    if (T == core.Unstable) return .unstable;
    return switch (@typeInfo(T)) {
        .int => .int,
        .float => .float,
        .bool => .bool,
        .@"enum" => .enumeration,
        else => .other,
    };
}

fn paramsOf(comptime P: type) []const Param {
    const s = @typeInfo(P).@"struct";
    var arr: [s.field_names.len]Param = undefined;
    for (s.field_names, s.field_types, s.field_attrs, 0..) |nm, ft, attr, i| {
        arr[i] = .{
            .name = nm,
            .kind = kindOfParam(ft),
            .type_name = @typeName(ft),
            .default = if (attr.defaultValue(ft)) |d| fmtDefault(d) else "",
        };
    }
    const out = arr;
    return &out;
}

const no_params = [0]Param{};

fn infoOf(comptime name: []const u8) Info {
    const lb = @field(root, name ++ "Lookback");
    const f = @field(root, name);
    const S = @field(root, streamDecl(name))(f64);
    const upd = @typeInfo(@TypeOf(S.update)).@"fn";
    const in_t = upd.param_types[1].?;
    const out_t = @typeInfo(upd.return_type.?).optional.child;
    const lbi = @typeInfo(@TypeOf(lb)).@"fn";
    const fi = @typeInfo(@TypeOf(f)).@"fn";
    return .{
        .name = name,
        .ta_name = taName(name),
        .group = groupOf(name),
        .inputs = portsOf(in_t),
        .outputs = portsOf(out_t),
        .params = if (lbi.param_types.len == 0) &no_params else paramsOf(lbi.param_types[0].?),
        .allocator = fi.param_types.len > 1 and fi.param_types[1] != null and fi.param_types[1].? == std.mem.Allocator,
        .stream_buffer = @hasDecl(S, "bufLen"),
    };
}

fn countLookbacks() usize {
    @setEvalBranchQuota(100_000);
    var n: usize = 0;
    for (@typeInfo(root).@"struct".decl_names) |d| {
        if (std.mem.endsWith(u8, d, "Lookback")) n += 1;
    }
    return n;
}

const n_indicators = countLookbacks();
const n_patterns = root.candles.all.len;

const ohlc_ports = [_]Port{
    .{ .name = "open", .kind = .float },
    .{ .name = "high", .kind = .float },
    .{ .name = "low", .kind = .float },
    .{ .name = "close", .kind = .float },
};
const pattern_out = [_]Port{.{ .name = "integer", .kind = .int }};

fn patternInfo(comptime i: usize) Info {
    const nm = root.candles.names[i];
    const Op = cc.Op(root.candles.all[i]);
    var up: [nm.len]u8 = undefined;
    for (nm, 0..) |c, k| up[k] = std.ascii.toUpper(c);
    const upper = up;
    return .{
        .name = "cdl" ++ nm,
        .ta_name = "CDL" ++ upper,
        .group = .pattern,
        .inputs = &ohlc_ports,
        .outputs = &pattern_out,
        .params = paramsOf(Op.Params),
        .allocator = false,
        .stream_buffer = true,
    };
}

const table: [n_indicators + n_patterns]Info = blk: {
    @setEvalBranchQuota(20_000_000);
    var t: [n_indicators + n_patterns]Info = undefined;
    var k: usize = 0;
    for (@typeInfo(root).@"struct".decl_names) |d| {
        if (std.mem.endsWith(u8, d, "Lookback")) {
            t[k] = infoOf(d[0 .. d.len - "Lookback".len]);
            k += 1;
        }
    }
    for (0..n_patterns) |i| {
        t[k] = patternInfo(i);
        k += 1;
    }
    break :blk t;
};

/// Every function of the module: the indicators in the order of `root.zig`, then the 61 candlestick patterns.
pub const functions: []const Info = &table;

/// The function called `name` (`sma`, `htDcperiod`, `cdldoji`) or `SMA`, `HT_DCPERIOD`, `CDLDOJI`.
pub fn find(name: []const u8) ?*const Info {
    for (functions) |*f| {
        if (std.mem.eql(u8, f.name, name) or std.mem.eql(u8, f.ta_name, name)) return f;
    }
    return null;
}

/// How many functions are in `g`.
pub fn count(g: Group) usize {
    var n: usize = 0;
    for (functions) |f| {
        if (f.group == g) n += 1;
    }
    return n;
}

// ── lookback by name ────────────────────────────────────────────────────────

/// One `name = number` override of a parameter, for `lookbackWith`.
pub const Value = struct { name: []const u8, value: f64 };

fn fromValue(comptime FT: type, v: f64) Error!FT {
    switch (@typeInfo(FT)) {
        .int => {
            if (!std.math.isFinite(v) or v != @floor(v)) return error.BadParam;
            // The exclusive upper bound 2^(bits - signed) is exact in f64 for every width; `maxInt(FT)` is not: for a
            // 64-bit type it rounds up to 2^64 / 2^63, which `v > maxInt` would let through into an out-of-range @intFromFloat.
            const hi: f64 = comptime std.math.ldexp(@as(f64, 1.0), @typeInfo(FT).int.bits - @intFromBool(@typeInfo(FT).int.signedness == .signed));
            if (v < @as(f64, @floatFromInt(std.math.minInt(FT))) or v >= hi) return error.BadParam;
            return @intFromFloat(v);
        },
        .float => return @floatCast(v),
        .bool => return v != 0.0,
        .@"enum" => {
            if (!std.math.isFinite(v) or v != @floor(v) or v < 0.0 or v > 255.0) return error.BadParam;
            return std.enums.fromInt(FT, @as(u8, @intFromFloat(v))) orelse error.BadParam;
        },
        .@"union" => {
            if (FT != core.Unstable) return error.BadParam;
            if (!std.math.isFinite(v) or v != @floor(v) or v < 0.0 or v > 1e15) return error.BadParam;
            return .{ .bars = @intFromFloat(v) };
        },
        else => return error.BadParam,
    }
}

fn defaultsOf(comptime P: type) P {
    var p: P = undefined;
    const s = @typeInfo(P).@"struct";
    inline for (s.field_names, s.field_types, s.field_attrs) |nm, ft, attr| {
        @field(p, nm) = attr.defaultValue(ft) orelse std.mem.zeroes(ft);
    }
    return p;
}

fn build(comptime P: type, values: []const Value) Error!P {
    var p = defaultsOf(P);
    const s = @typeInfo(P).@"struct";
    for (values) |v| {
        var matched = false;
        inline for (s.field_names, s.field_types) |nm, ft| {
            if (std.mem.eql(u8, v.name, nm)) {
                matched = true;
                @field(p, nm) = try fromValue(ft, v.value);
            }
        }
        if (!matched) return error.BadParam;
    }
    return p;
}

fn lookbackOfIndicator(comptime name: []const u8, values: []const Value) Error!usize {
    const lb = @field(root, name ++ "Lookback");
    const lbi = @typeInfo(@TypeOf(lb)).@"fn";
    if (lbi.param_types.len == 0) {
        if (values.len != 0) return error.BadParam;
        return lb();
    }
    return lb(try build(lbi.param_types[0].?, values));
}

fn lookbackOfPattern(comptime i: usize, values: []const Value) Error!usize {
    const Op = cc.Op(root.candles.all[i]);
    return Op.lookback(try build(Op.Params, values));
}

/// The lookback of the function `name` (either spelling) with the parameters at their defaults.
/// `error.BadParam` for an unknown name.
pub fn lookbackDefault(name: []const u8) Error!usize {
    return lookbackWith(name, &.{});
}

/// The lookback of the function `name` with the given parameters overridden. `error.BadParam` for an
/// unknown function, an unknown parameter, a value the parameter cannot hold, or parameters TA-Lib's
/// range rules refuse (the function's own `Lookback` decides). Parameters that are not numbers
/// (candle settings) keep their defaults.
pub fn lookbackWith(name: []const u8, values: []const Value) Error!usize {
    const info = find(name) orelse return error.BadParam;
    @setEvalBranchQuota(1_000_000);
    inline for (@typeInfo(root).@"struct".decl_names) |d| {
        if (comptime std.mem.endsWith(u8, d, "Lookback")) {
            if (std.mem.eql(u8, info.name, d[0 .. d.len - "Lookback".len])) return lookbackOfIndicator(d[0 .. d.len - "Lookback".len], values);
        }
    }
    inline for (0..n_patterns) |i| {
        if (std.mem.eql(u8, info.name, "cdl" ++ root.candles.names[i])) return lookbackOfPattern(i, values);
    }
    unreachable; // `find` only answers names of the table
}

// ── call by name ────────────────────────────────────────────────────────────

/// Why `call` refused. `BadParam` is the function's own verdict on a value (TA-Lib's range rules) or a
/// value the parameter cannot hold; `UnknownParam` is a name the function does not have.
pub const CallError = core.AllocError || error{
    UnknownFunction,
    UnknownParam,
    /// `inputs.len` differs from the function's input ports (`Info.inputs`).
    WrongInputCount,
    /// `outputs.len` differs from the function's output ports (`Info.outputs`).
    WrongOutputCount,
    /// An output buffer's kind differs from its port's (`Port.kind`).
    OutputKindMismatch,
};

/// One output buffer of `call`: a float port takes `[]f64`, an integer port (`Port.kind == .int`: a
/// candlestick pattern, a trend direction, an index) takes `[]i64`; an index port reads -1 where the typed
/// call writes `no_index`.
pub const Output = union(IoKind) { float: []f64, int: []i64 };

/// Call the function `name` (either spelling, see `find`) on `f64` data, picked at run time: the
/// type-erased twin of the typed `ind.<name>(f64, ...)`, in TA-Lib's abstract-API shape. `inputs` and
/// `outputs` follow `Info.inputs` / `Info.outputs` in order; `values` override parameters by name
/// (`Value`), every other parameter keeps the default the table shows (`Info.params`); the ranges are the
/// function's own, so a value it refuses is `error.BadParam`. Returns the lookback, as the typed call
/// does. Parameters that are not numbers (candle settings) keep their defaults.
///
/// It costs nothing unless it is called: every instantiation lives behind this function.
pub fn call(gpa: std.mem.Allocator, name: []const u8, inputs: []const []const f64, values: []const Value, outputs: []const Output) CallError!usize {
    const info = find(name) orelse return error.UnknownFunction;
    if (inputs.len != info.inputs.len) return error.WrongInputCount;
    if (outputs.len != info.outputs.len) return error.WrongOutputCount;
    for (outputs, info.outputs) |o, port| {
        if (std.meta.activeTag(o) != port.kind) return error.OutputKindMismatch;
    }
    for (values) |v| {
        for (info.params) |prm| {
            if (std.mem.eql(u8, prm.name, v.name)) break;
        } else return error.UnknownParam;
    }
    @setEvalBranchQuota(10_000_000);
    inline for (@typeInfo(root).@"struct".decl_names) |d| {
        if (comptime std.mem.endsWith(u8, d, "Lookback")) {
            const nm = d[0 .. d.len - "Lookback".len];
            if (std.mem.eql(u8, info.name, nm)) return callIndicator(nm, gpa, inputs, values, outputs);
        }
    }
    inline for (0..n_patterns) |i| {
        if (std.mem.eql(u8, info.name, "cdl" ++ root.candles.names[i])) {
            const Op = cc.Op(root.candles.all[i]);
            return callTyped(Op.run, 4, &.{i32}, Op.Params, false, gpa, inputs, values, outputs);
        }
    }
    unreachable; // `find` only answers names of the table
}

fn callIndicator(comptime name: []const u8, gpa: std.mem.Allocator, inputs: []const []const f64, values: []const Value, outputs: []const Output) CallError!usize {
    const meta = comptime infoOf(name);
    const lbi = @typeInfo(@TypeOf(@field(root, name ++ "Lookback"))).@"fn";
    const P = if (lbi.param_types.len == 0) void else lbi.param_types[0].?;
    const S = @field(root, streamDecl(name))(f64);
    const out_t = @typeInfo(@typeInfo(@TypeOf(S.update)).@"fn".return_type.?).optional.child;
    const out_types: []const type = switch (@typeInfo(out_t)) {
        .@"struct" => |st| st.field_types,
        else => &.{out_t},
    };
    return callTyped(@field(root, name), meta.inputs.len, out_types, P, meta.allocator, gpa, inputs, values, outputs);
}

/// The one generic body: builds the argument tuple `(f64, [gpa], inputs..., outputs..., [params])` the
/// batch functions share, runs the function and widens its integer outputs into the caller's `i64`s.
fn callTyped(
    comptime f: anytype,
    comptime n_in: usize,
    comptime out_types: []const type,
    comptime P: type,
    comptime has_alloc: bool,
    gpa: std.mem.Allocator,
    inputs: []const []const f64,
    values: []const Value,
    outputs: []const Output,
) CallError!usize {
    const n_out = out_types.len;
    const n_args = (if (has_alloc) 1 else 0) + n_in + n_out + (if (P == void) 0 else 1);
    const arg_types = comptime blk: {
        var t: [n_args]type = undefined;
        var k: usize = 0;
        if (has_alloc) {
            t[k] = std.mem.Allocator;
            k += 1;
        }
        for (0..n_in) |_| {
            t[k] = []const f64;
            k += 1;
        }
        for (out_types) |ot| {
            t[k] = []ot;
            k += 1;
        }
        if (P != void) t[k] = P;
        break :blk t;
    };
    var arena: std.heap.ArenaAllocator = .init(gpa);
    defer arena.deinit();
    const tmp = arena.allocator();

    var args: @Tuple(&arg_types) = undefined;
    comptime var k: usize = 0;
    if (has_alloc) {
        args[k] = gpa;
        k += 1;
    }
    inline for (0..n_in) |i| {
        args[k] = inputs[i];
        k += 1;
    }
    inline for (out_types, 0..) |ot, i| {
        if (ot == f64) {
            args[k] = outputs[i].float;
        } else {
            args[k] = try tmp.alloc(ot, outputs[i].int.len);
        }
        k += 1;
    }
    if (P != void) args[k] = try build(P, values);

    const lookback = try @call(.auto, f, .{f64} ++ args);

    comptime var j: usize = if (has_alloc) 1 + n_in else n_in;
    inline for (out_types, 0..) |ot, i| {
        if (ot != f64) {
            for (outputs[i].int, args[j]) |*d, sv| {
                // an unsigned index port holds `no_index` (the maximum) where nothing is known yet: -1 here
                d.* = if (@typeInfo(ot).int.signedness == .unsigned and sv > std.math.maxInt(i64)) -1 else @intCast(sv);
            }
        }
        j += 1;
    }
    return lookback;
}

// ── tests ───────────────────────────────────────────────────────────────────

const testing = std.testing;

test "the table covers every function: indicators + 61 patterns, unique names, every group used" {
    try testing.expectEqual(@as(usize, 237 + 37), functions.len);
    for (functions, 0..) |f, i| {
        for (functions[0..i]) |g| {
            try testing.expect(!std.mem.eql(u8, f.name, g.name));
            try testing.expect(!std.mem.eql(u8, f.ta_name, g.ta_name));
        }
    }
    try testing.expectEqual(@as(usize, 61), count(.pattern));
    inline for (@typeInfo(Group).@"enum".field_names) |nm| {
        try testing.expect(count(@field(Group, nm)) > 0);
    }
    var total: usize = 0;
    inline for (@typeInfo(Group).@"enum".field_names) |nm| total += count(@field(Group, nm));
    try testing.expectEqual(functions.len, total);
}

test "find: inputs, outputs, parameters and defaults" {
    const sma = find("sma").?;
    try testing.expectEqualStrings("SMA", sma.ta_name);
    try testing.expectEqual(Group.overlap, sma.group);
    try testing.expectEqual(@as(usize, 1), sma.inputs.len);
    try testing.expectEqualStrings("real", sma.inputs[0].name);
    try testing.expectEqualStrings("real", sma.outputs[0].name);
    try testing.expectEqual(@as(usize, 1), sma.params.len);
    try testing.expectEqualStrings("period", sma.params[0].name);
    try testing.expectEqual(ValueKind.int, sma.params[0].kind);
    try testing.expectEqualStrings("30", sma.params[0].default);
    try testing.expect(sma.stream_buffer and !sma.allocator);

    const macd = find("MACD").?;
    try testing.expectEqual(@as(usize, 3), macd.outputs.len);
    try testing.expectEqualStrings("macd", macd.outputs[0].name);
    try testing.expectEqualStrings("signal", macd.outputs[1].name);
    try testing.expectEqualStrings("hist", macd.outputs[2].name);

    const ht = find("HT_DCPERIOD").?;
    try testing.expectEqualStrings("htDcperiod", ht.name);
    const atr = find("atr").?;
    try testing.expectEqual(@as(usize, 3), atr.inputs.len);
    try testing.expectEqualStrings("high", atr.inputs[0].name);
    try testing.expectEqual(ValueKind.unstable, atr.params[1].kind);
    try testing.expectEqualStrings("bars=0", atr.params[1].default);
    try testing.expectEqualStrings("propagate", atr.params[2].default);

    const med = find("median").?;
    try testing.expect(med.allocator);
    const st = find("supertrend").?;
    try testing.expectEqual(IoKind.int, st.outputs[1].kind);
    try testing.expectEqualStrings("VAR", find("variance").?.ta_name);
    // the internal field name `x` never surfaces as a port name: a single series is `real`, also inside a two-series struct (correl)
    for (functions) |f| {
        for (f.inputs) |port| try testing.expect(!std.mem.eql(u8, port.name, "x"));
        for (f.outputs) |port| try testing.expect(!std.mem.eql(u8, port.name, "x"));
    }
    try testing.expectEqual(IoKind.float, sma.inputs[0].kind);
    const lr = find("logReturn").?;
    try testing.expectEqualStrings("cumulative", lr.params[1].name);
    try testing.expectEqual(ValueKind.bool, lr.params[1].kind);
    try testing.expectEqualStrings("false", lr.params[1].default);
    try testing.expectEqualStrings("SWAK_2PHP", find("swak2php").?.ta_name);
    const correl = find("correl").?;
    try testing.expectEqual(@as(usize, 2), correl.inputs.len);
    try testing.expectEqualStrings("real", correl.inputs[0].name);
    try testing.expect(find("nosuch") == null);
    const ad = find("ad").?;
    try testing.expectEqual(@as(usize, 0), ad.params.len);
    try testing.expectEqual(@as(usize, 4), ad.inputs.len);
    const doji = find("CDLDOJI").?;
    try testing.expectEqual(Group.pattern, doji.group);
    try testing.expectEqual(@as(usize, 4), doji.inputs.len);
    try testing.expectEqual(IoKind.int, doji.outputs[0].kind);
}

test "lookbackDefault: every function answers with its default parameters" {
    for (functions) |f| {
        _ = lookbackDefault(f.name) catch |e| {
            std.debug.print("lookbackDefault({s}): {t}\n", .{ f.name, e });
            return e;
        };
        _ = try lookbackDefault(f.ta_name);
    }
    try testing.expectEqual(@as(usize, 29), try lookbackDefault("sma"));
    try testing.expectEqual(try root.htDcperiodLookback(.{}), try lookbackDefault("HT_DCPERIOD"));
    try testing.expectEqual(@as(usize, 1), try lookbackDefault("trange"));
}

test "lookbackWith: overrides, enums, unstable, refusals" {
    try testing.expectEqual(@as(usize, 9), try lookbackWith("sma", &.{.{ .name = "period", .value = 10 }}));
    try testing.expectEqual(@as(usize, 14), try lookbackWith("atr", &.{.{ .name = "period", .value = 14 }}));
    try testing.expectEqual(@as(usize, 24), try lookbackWith("atr", &.{ .{ .name = "period", .value = 14 }, .{ .name = "unstable", .value = 10 } }));
    // MaType by its TA-Lib number: bbands with period 5 and a 5-bar average
    try testing.expectEqual(try root.bbandsLookback(.{ .period = 5, .ma = .ema }), try lookbackWith("bbands", &.{ .{ .name = "period", .value = 5 }, .{ .name = "ma", .value = 1 } }));
    try testing.expectError(error.BadParam, lookbackWith("sum", &.{.{ .name = "period", .value = 1 }})); // TA-Lib range: SUM needs 2
    try testing.expectError(error.BadParam, lookbackWith("sma", &.{.{ .name = "period", .value = 2.5 }}));
    try testing.expectError(error.BadParam, lookbackWith("sma", &.{.{ .name = "periods", .value = 5 }}));
    try testing.expectError(error.BadParam, lookbackWith("sma", &.{.{ .name = "period", .value = -3 }}));
    try testing.expectError(error.BadParam, lookbackWith("bbands", &.{.{ .name = "ma", .value = 99 }}));
    try testing.expectError(error.BadParam, lookbackWith("nosuch", &.{}));
    try testing.expectError(error.BadParam, lookbackWith("ad", &.{.{ .name = "period", .value = 1 }}));
    try testing.expectEqual(@as(usize, 22), try lookbackWith("chandelier", &.{}));
    try testing.expectEqual(try root.candles.cdldojiLookback(.{}), try lookbackDefault("cdldoji"));
}

test "fromValue: bool, enum and unstable edges (0 and 1 and the first refused number)" {
    try testing.expectEqual(false, try fromValue(bool, 0.0));
    try testing.expectEqual(true, try fromValue(bool, 1.0));
    try testing.expectEqual(true, try fromValue(bool, 2.0)); // any non-zero number is true
    // enum by its tag number: 0 is the first tag, the u8 range ends at 255 (a tag that does not exist), 256 is no u8
    try testing.expectEqual(core.MaType.sma, try fromValue(core.MaType, 0.0));
    try testing.expectError(error.BadParam, fromValue(core.MaType, 255.0));
    try testing.expectError(error.BadParam, fromValue(core.MaType, 256.0));
    try testing.expectError(error.BadParam, fromValue(core.MaType, -1.0));
    try testing.expectError(error.BadParam, fromValue(core.MaType, 0.5));
    // unstable bars: a non-negative whole number up to 1e15
    try testing.expectEqual(@as(usize, 0), (try fromValue(core.Unstable, 0.0)).bars);
    try testing.expectEqual(@as(usize, 1_000_000_000_000_000), (try fromValue(core.Unstable, 1e15)).bars);
    try testing.expectError(error.BadParam, fromValue(core.Unstable, 2e15));
    try testing.expectError(error.BadParam, fromValue(core.Unstable, -1.0));
    try testing.expectError(error.BadParam, fromValue(core.Unstable, 1.5));
}

test "fromValue: integer range is exact at the top and bottom of every width (2^64 and 2^63 are refused, not converted)" {
    // maxInt of a 64-bit type rounds up to 2^64 / 2^63 in f64: those values are one past the type
    try testing.expectError(error.BadParam, fromValue(usize, 18446744073709551616.0));
    try testing.expectError(error.BadParam, fromValue(u64, 18446744073709551616.0));
    try testing.expectError(error.BadParam, fromValue(i64, 9223372036854775808.0));
    try testing.expectEqual(@as(i64, std.math.minInt(i64)), try fromValue(i64, -9223372036854775808.0));
    try testing.expectError(error.BadParam, fromValue(i64, -18446744073709551616.0));
    try testing.expectEqual(@as(i64, 9223372036854774784), try fromValue(i64, 9223372036854774784.0)); // the largest f64 below 2^63
    try testing.expectEqual(@as(usize, 18446744073709549568), try fromValue(usize, 18446744073709549568.0)); // the largest f64 below 2^64
    // narrow types: exact maxInt accepted, maxInt + 1 refused; minInt accepted, minInt - 1 refused
    try testing.expectEqual(@as(u8, 255), try fromValue(u8, 255.0));
    try testing.expectError(error.BadParam, fromValue(u8, 256.0));
    try testing.expectEqual(@as(u8, 0), try fromValue(u8, 0.0));
    try testing.expectError(error.BadParam, fromValue(u8, -1.0));
    try testing.expectEqual(@as(i8, 127), try fromValue(i8, 127.0));
    try testing.expectError(error.BadParam, fromValue(i8, 128.0));
    try testing.expectEqual(@as(i8, -128), try fromValue(i8, -128.0));
    try testing.expectError(error.BadParam, fromValue(i8, -129.0));
    try testing.expectEqual(@as(i32, 2147483647), try fromValue(i32, 2147483647.0));
    try testing.expectError(error.BadParam, fromValue(i32, 2147483648.0));
    try testing.expectEqual(@as(u32, 4294967295), try fromValue(u32, 4294967295.0));
    try testing.expectError(error.BadParam, fromValue(u32, 4294967296.0));
    // not finite, not whole
    try testing.expectError(error.BadParam, fromValue(usize, std.math.inf(f64)));
    try testing.expectError(error.BadParam, fromValue(usize, std.math.nan(f64)));
    try testing.expectError(error.BadParam, fromValue(i64, -std.math.inf(f64)));
}

test "call and lookbackWith: a period of 2^64 or 2^63 is BadParam, not a crash" {
    const in = [_]f64{ 1, 2, 3, 4, 5 };
    var out: [5]f64 = undefined;
    const one: []const Output = &.{.{ .float = &out }};
    try testing.expectError(error.BadParam, call(testing.allocator, "sma", &.{&in}, &.{.{ .name = "period", .value = 18446744073709551616.0 }}, one));
    try testing.expectError(error.BadParam, call(testing.allocator, "sma", &.{&in}, &.{.{ .name = "period", .value = 9223372036854775808.0 }}, one));
    try testing.expectError(error.BadParam, lookbackWith("sma", &.{.{ .name = "period", .value = 18446744073709551616.0 }}));
    try testing.expectError(error.BadParam, call(testing.allocator, "sma", &.{&in}, &.{.{ .name = "period", .value = std.math.inf(f64) }}, one));
    try testing.expectError(error.BadParam, call(testing.allocator, "sma", &.{&in}, &.{.{ .name = "period", .value = std.math.nan(f64) }}, one));
}

test "call: an allocation failure of the temporary integer buffer is OutOfMemory" {
    var in: [60]f64 = undefined;
    for (&in, 0..) |*x, i| x.* = 100.0 + @as(f64, @floatFromInt((i * 7) % 13));
    var f: [60]f64 = undefined;
    var d: [60]i64 = undefined;
    var fa = testing.FailingAllocator.init(testing.allocator, .{ .fail_index = 0 });
    const ins: []const []const f64 = &.{ &in, &in, &in };
    try testing.expectError(error.OutOfMemory, call(fa.allocator(), "supertrend", ins, &.{}, &.{ .{ .float = &f }, .{ .int = &d } }));
    // the same call with a working allocator succeeds
    _ = try call(testing.allocator, "supertrend", ins, &.{}, &.{ .{ .float = &f }, .{ .int = &d } });
}

test "call: fewer outputs than the function has ports is WrongOutputCount" {
    const gpa = testing.allocator;
    const in = [_]f64{ 1, 2, 3, 4, 5, 6, 7, 8, 9, 10 };
    var a: [10]f64 = undefined;
    var b: [10]f64 = undefined;
    var xi: [10]i64 = undefined;
    try testing.expectError(error.WrongOutputCount, call(gpa, "macd", &.{&in}, &.{}, &.{.{ .float = &a }}));
    try testing.expectError(error.WrongOutputCount, call(gpa, "macd", &.{&in}, &.{}, &.{ .{ .float = &a }, .{ .float = &b } }));
    try testing.expectError(error.WrongOutputCount, call(gpa, "macd", &.{&in}, &.{}, &.{}));
    try testing.expectError(error.WrongOutputCount, call(gpa, "supertrend", &.{ &in, &in, &in }, &.{}, &.{.{ .float = &a }}));
    try testing.expectError(error.WrongOutputCount, call(gpa, "cdldoji", &.{ &in, &in, &in, &in }, &.{}, &.{ .{ .int = &xi }, .{ .int = &xi } }));
}

test "call: sma equals the typed call" {
    const in = [_]f64{ 1, 2, 3, 4, 5, 6, 7, 8 };
    var typed: [8]f64 = undefined;
    var dyn: [8]f64 = undefined;
    const lb = try root.sma(f64, &in, &typed, .{ .period = 3 });
    const lb2 = try call(testing.allocator, "SMA", &.{&in}, &.{.{ .name = "period", .value = 3 }}, &.{.{ .float = &dyn }});
    try testing.expectEqual(lb, lb2);
    for (typed, dyn) |a, b| try testing.expect(a == b or (std.math.isNan(a) and std.math.isNan(b)));
}

fn expectSameFloats(want: []const f64, got: []const f64) !void {
    try testing.expectEqual(want.len, got.len);
    for (want, got) |a, b| try testing.expectEqual(@as(u64, @bitCast(a)), @as(u64, @bitCast(b)));
}

test "call: multi-output, allocator, integer and pattern functions equal their typed calls" {
    const gpa = testing.allocator;
    var c: [60]f64 = undefined;
    var h: [60]f64 = undefined;
    var l: [60]f64 = undefined;
    var o: [60]f64 = undefined;
    var x: f64 = 100;
    for (0..60) |i| {
        const step: f64 = @as(f64, @floatFromInt((i * 7 + 3) % 11)) - 5.0;
        o[i] = x;
        x += step * 0.7;
        c[i] = x;
        h[i] = @max(o[i], c[i]) + 0.5 + @as(f64, @floatFromInt(i % 3));
        l[i] = @min(o[i], c[i]) - 0.5 - @as(f64, @floatFromInt(i % 4));
    }
    // macd: three outputs, an enum-free parameter set, `unstable` left at its default
    {
        var t: [3][60]f64 = undefined;
        var d: [3][60]f64 = undefined;
        const lb = try root.macd(f64, &c, &t[0], &t[1], &t[2], .{ .fast = 5, .slow = 9, .signal = 4 });
        const lb2 = try call(gpa, "macd", &.{&c}, &.{ .{ .name = "fast", .value = 5 }, .{ .name = "slow", .value = 9 }, .{ .name = "signal", .value = 4 } }, &.{ .{ .float = &d[0] }, .{ .float = &d[1] }, .{ .float = &d[2] } });
        try testing.expectEqual(lb, lb2);
        for (0..3) |q| try expectSameFloats(&t[q], &d[q]);
    }
    // median: the batch call takes an allocator
    {
        var t: [60]f64 = undefined;
        var d: [60]f64 = undefined;
        const lb = try root.median(f64, gpa, &c, &t, .{ .period = 7 });
        try testing.expectEqual(lb, try call(gpa, "MEDIAN", &.{&c}, &.{.{ .name = "period", .value = 7 }}, &.{.{ .float = &d }}));
        try expectSameFloats(&t, &d);
    }
    // supertrend: a float and an `i8` output; maxindex: a `usize` output whose `no_index` reads -1
    {
        var t: [60]f64 = undefined;
        var tr: [60]i8 = undefined;
        var d: [60]f64 = undefined;
        var dr: [60]i64 = undefined;
        const lb = try root.supertrend(f64, &h, &l, &c, &t, &tr, .{ .period = 7, .multiplier = 2.0 });
        try testing.expectEqual(lb, try call(gpa, "supertrend", &.{ &h, &l, &c }, &.{ .{ .name = "period", .value = 7 }, .{ .name = "multiplier", .value = 2 } }, &.{ .{ .float = &d }, .{ .int = &dr } }));
        try expectSameFloats(&t, &d);
        for (tr, dr) |a, b| try testing.expectEqual(@as(i64, a), b);

        var mi: [60]usize = undefined;
        var di: [60]i64 = undefined;
        const lbi = try root.maxindex(f64, &c, &mi, .{ .period = 5 });
        try testing.expectEqual(lbi, try call(gpa, "maxindex", &.{&c}, &.{.{ .name = "period", .value = 5 }}, &.{.{ .int = &di }}));
        try testing.expect(lbi > 0);
        for (mi, di) |a, b| try testing.expectEqual(if (a == root.no_index) @as(i64, -1) else @as(i64, @intCast(a)), b);
    }
    // two inputs, four outputs, a pattern
    {
        var t: [60]f64 = undefined;
        var d: [60]f64 = undefined;
        const lb = try root.correl(f64, &c, &o, &t, .{ .period = 10 });
        try testing.expectEqual(lb, try call(gpa, "correl", &.{ &c, &o }, &.{.{ .name = "period", .value = 10 }}, &.{.{ .float = &d }}));
        try expectSameFloats(&t, &d);

        var ha_t: [4][60]f64 = undefined;
        var ha_d: [4][60]f64 = undefined;
        _ = try root.ha(f64, &o, &h, &l, &c, &ha_t[0], &ha_t[1], &ha_t[2], &ha_t[3], .{});
        _ = try call(gpa, "ha", &.{ &o, &h, &l, &c }, &.{}, &.{ .{ .float = &ha_d[0] }, .{ .float = &ha_d[1] }, .{ .float = &ha_d[2] }, .{ .float = &ha_d[3] } });
        for (0..4) |q| try expectSameFloats(&ha_t[q], &ha_d[q]);

        var pt: [60]i32 = undefined;
        var pd: [60]i64 = undefined;
        const lbp = try root.candles.cdlengulfing(f64, &o, &h, &l, &c, &pt, .{});
        try testing.expectEqual(lbp, try call(gpa, "CDLENGULFING", &.{ &o, &h, &l, &c }, &.{}, &.{.{ .int = &pd }}));
        for (pt, pd) |a, b| try testing.expectEqual(@as(i64, a), b);
        var any: usize = 0;
        for (pd) |b| any += @intFromBool(b != 0);
        try testing.expect(any > 0); // the series does engulf somewhere, so the comparison is not of zeros only
    }
}

test "call: every function runs with its default parameters and reports its default lookback" {
    const gpa = testing.allocator;
    const n = 220;
    var series: [6][n]f64 = undefined; // open, high, low, close, volume, aux
    var x: f64 = 100;
    for (0..n) |i| {
        const step: f64 = @as(f64, @floatFromInt((i * 7 + 3) % 11)) - 5.0;
        series[0][i] = x;
        x += step * 0.7 + 0.01 * @as(f64, @floatFromInt(i));
        series[3][i] = x;
        series[1][i] = @max(series[0][i], x) + 0.5 + @as(f64, @floatFromInt(i % 3));
        series[2][i] = @min(series[0][i], x) - 0.5 - @as(f64, @floatFromInt(i % 4));
        series[4][i] = 1000 + @as(f64, @floatFromInt((i * 13) % 50));
        series[5][i] = 12 + @as(f64, @floatFromInt(i % 5)); // a period series for `mavp`
    }
    var fb: [6][n]f64 = undefined;
    var xb: [6][n]i64 = undefined;
    var refused: usize = 0;
    for (functions) |f| {
        var ins: [6][]const f64 = undefined;
        for (f.inputs, 0..) |port, q| {
            const k: usize = if (std.mem.eql(u8, port.name, "open")) 0 else if (std.mem.eql(u8, port.name, "high")) 1 else if (std.mem.eql(u8, port.name, "low")) 2 else if (std.mem.eql(u8, port.name, "volume")) 4 else if (std.mem.eql(u8, f.name, "mavp") and q == 1) 5 else 3;
            ins[q] = &series[k];
        }
        var outs: [6]Output = undefined;
        for (f.outputs, 0..) |port, q| outs[q] = switch (port.kind) {
            .float => .{ .float = &fb[q] },
            .int => .{ .int = &xb[q] },
        };
        const lb = call(gpa, f.name, ins[0..f.inputs.len], &.{}, outs[0..f.outputs.len]) catch |e| switch (e) {
            error.BadParam => {
                refused += 1; // the function's own range rules refuse data of this shape
                continue;
            },
            else => {
                std.debug.print("call({s}): {t}\n", .{ f.name, e });
                return e;
            },
        };
        try testing.expectEqual(try lookbackDefault(f.name), lb);
    }
    try testing.expectEqual(@as(usize, 0), refused);
}

test "call: refusals" {
    const gpa = testing.allocator;
    const in = [_]f64{ 1, 2, 3, 4, 5 };
    var out: [5]f64 = undefined;
    var iout: [5]i64 = undefined;
    const one: []const Output = &.{.{ .float = &out }};
    try testing.expectError(error.UnknownFunction, call(gpa, "nosuch", &.{&in}, &.{}, one));
    try testing.expectError(error.UnknownParam, call(gpa, "sma", &.{&in}, &.{.{ .name = "periods", .value = 3 }}, one));
    try testing.expectError(error.UnknownParam, call(gpa, "ad", &.{ &in, &in, &in, &in }, &.{.{ .name = "period", .value = 3 }}, one));
    try testing.expectError(error.WrongInputCount, call(gpa, "sma", &.{ &in, &in }, &.{}, one));
    try testing.expectError(error.WrongInputCount, call(gpa, "sma", &.{}, &.{}, one));
    try testing.expectError(error.WrongOutputCount, call(gpa, "sma", &.{&in}, &.{}, &.{ .{ .float = &out }, .{ .float = &out } }));
    try testing.expectError(error.OutputKindMismatch, call(gpa, "sma", &.{&in}, &.{}, &.{.{ .int = &iout }}));
    try testing.expectError(error.OutputKindMismatch, call(gpa, "maxindex", &.{&in}, &.{}, one));
    try testing.expectError(error.BadParam, call(gpa, "sma", &.{&in}, &.{.{ .name = "period", .value = 2.5 }}, one)); // not a whole number
    try testing.expectError(error.BadParam, call(gpa, "sum", &.{&in}, &.{.{ .name = "period", .value = 1 }}, one)); // TA-Lib range
    try testing.expectError(error.BadParam, call(gpa, "sma", &.{&in}, &.{}, &.{.{ .float = out[0..4] }})); // lengths disagree
    // the default period (30) is longer than the data: all NaN, no error, lookback as the typed call says
    try testing.expectEqual(@as(usize, 29), try call(gpa, "sma", &.{&in}, &.{}, one));
}
