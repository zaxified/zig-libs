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
            if (v < @as(f64, @floatFromInt(std.math.minInt(FT))) or v > @as(f64, @floatFromInt(std.math.maxInt(FT)))) return error.BadParam;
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
