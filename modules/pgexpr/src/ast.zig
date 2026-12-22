// SPDX-License-Identifier: MIT

//! The typed tree `parse.zig` builds and `eval.zig` walks.

const std = @import("std");
const BigDecimal = @import("decimal").BigDecimal;
const datetime = @import("datetime.zig");
const are = @import("are.zig");
const jsonb = @import("jsonb.zig");
const array = @import("array.zig");

/// A PostgreSQL type this module computes with. `int2`…`int8` keep their own
/// ranges: `int4 * int4` overflows where the server's does.
pub const Type = enum {
    bool,
    int2,
    int4,
    int8,
    numeric,
    /// `text` and `character varying`.
    text,
    date,
    /// `timestamp without time zone`.
    timestamp,
    /// `timestamp with time zone`.
    timestamptz,
    /// `time without time zone`.
    time,
    interval,
    /// `jsonb`: the parsed value, its keys sorted and unique.
    jsonb,
    /// `json`: the text as it was given, only checked.
    json,
    /// An array of one of the types above, of any dimensions. `text[]` and
    /// `character varying[]` are two types to the operators of arrays, which take
    /// two of one type only.
    bool_array,
    int2_array,
    int4_array,
    int8_array,
    numeric_array,
    text_array,
    varchar_array,
    date_array,
    timestamp_array,
    timestamptz_array,
    time_array,
    interval_array,
    jsonb_array,
    /// Any other type (uuid, `char(n)`, floats, `timetz`, their arrays, `json[]` …):
    /// such a column can only be asked whether it is null.
    other,

    /// The type of a `pg_type.typname` or of a name as SQL writes it
    /// (`int4`, `integer`, `character varying(20)`, `timestamp(3) with time
    /// zone`); `other` for the rest.
    /// An array is `integer[]`, or `_int4` as `pg_type` names it.
    pub fn of(name: []const u8) Type {
        var buf: [64]u8 = undefined;
        if (name.len > 0 and name[0] == '_') {
            const base = plain(&buf, name[1..]);
            return (names.get(base) orelse return .other).arrayOf(isVarchar(base)) orelse .other;
        }
        const end = std.mem.findScalar(u8, name, '[') orelse return names.get(plain(&buf, name)) orelse .other;
        for (name[end..]) |c| if (std.mem.findScalar(u8, "[]0123456789", c) == null) return .other;
        const base = plain(&buf, name[0..end]);
        return (names.get(base) orelse return .other).arrayOf(isVarchar(base)) orelse .other;
    }

    /// `name` without its sizes, "" for one longer than any the module has.
    fn plain(buf: *[64]u8, name: []const u8) []const u8 {
        // the size in parentheses may stand inside the name
        var n: usize = 0;
        var depth: usize = 0;
        for (name) |c| {
            if (c == '(') depth += 1 else if (c == ')') depth -|= 1 else if (depth == 0) {
                if (c == ' ' and (n == 0 or buf[n - 1] == ' ')) continue;
                if (n == buf.len) return "";
                buf[n] = c;
                n += 1;
            }
        }
        return std.mem.trimEnd(u8, buf[0..n], " ");
    }

    /// Whether the name of a `text` is that of a `character varying`.
    pub fn isVarchar(name: []const u8) bool {
        return std.mem.eql(u8, name, "varchar") or std.mem.eql(u8, name, "character varying");
    }

    /// The array whose elements are `t` (with `varchar`, a `character varying`);
    /// null when the module has no such array.
    pub fn arrayOf(t: Type, varchar: bool) ?Type {
        return switch (t) {
            .bool => .bool_array,
            .int2 => .int2_array,
            .int4 => .int4_array,
            .int8 => .int8_array,
            .numeric => .numeric_array,
            .text => if (varchar) .varchar_array else .text_array,
            .date => .date_array,
            .timestamp => .timestamp_array,
            .timestamptz => .timestamptz_array,
            .time => .time_array,
            .interval => .interval_array,
            .jsonb => .jsonb_array,
            // json has no equality, so its arrays have hardly an operator
            else => null,
        };
    }

    /// The type of the elements of an array; null for a type that is none.
    pub fn elem(t: Type) ?Type {
        return switch (t) {
            .bool_array => .bool,
            .int2_array => .int2,
            .int4_array => .int4,
            .int8_array => .int8,
            .numeric_array => .numeric,
            .text_array, .varchar_array => .text,
            .date_array => .date,
            .timestamp_array => .timestamp,
            .timestamptz_array => .timestamptz,
            .time_array => .time,
            .interval_array => .interval,
            .jsonb_array => .jsonb,
            else => null,
        };
    }

    pub fn isArray(t: Type) bool {
        return t.elem() != null;
    }

    /// `date`, `timestamp` and `timestamptz`, which widen into one another
    /// in this order.
    pub fn isPoint(t: Type) bool {
        return t == .date or t == .timestamp or t == .timestamptz;
    }

    pub fn isTemporal(t: Type) bool {
        return t.isPoint() or t == .time or t == .interval;
    }

    pub fn isInt(t: Type) bool {
        return t == .int2 or t == .int4 or t == .int8;
    }

    pub fn isNumber(t: Type) bool {
        return t.isInt() or t == .numeric;
    }
};

pub const names: std.StaticStringMap(Type) = .initComptime(.{
    .{ "bool", .bool },
    .{ "boolean", .bool },
    .{ "int2", .int2 },
    .{ "smallint", .int2 },
    .{ "int4", .int4 },
    .{ "int", .int4 },
    .{ "integer", .int4 },
    .{ "int8", .int8 },
    .{ "bigint", .int8 },
    .{ "numeric", .numeric },
    .{ "decimal", .numeric },
    .{ "text", .text },
    .{ "varchar", .text },
    .{ "character varying", .text },
    .{ "date", .date },
    .{ "timestamp", .timestamp },
    .{ "timestamp without time zone", .timestamp },
    .{ "timestamptz", .timestamptz },
    .{ "timestamp with time zone", .timestamptz },
    .{ "time", .time },
    .{ "time without time zone", .time },
    .{ "interval", .interval },
    .{ "jsonb", .jsonb },
    .{ "json", .json },
});

/// How `lower`, `upper` and `ILIKE` change the case of a letter: that is the
/// provider of the database's collation.
pub const CaseMapping = enum {
    /// A libc locale (`en_US.UTF-8`), or PostgreSQL 17's builtin `C.UTF-8`:
    /// one character to one (UnicodeData's simple mappings, `ß` stays `ß`).
    simple,
    /// An ICU collation: SpecialCasing's full mappings (`ß` to `SS`, `İ` to
    /// `i̇`) and a final sigma (`ΑΣ` to `ας`).
    full,
    /// The `C` and `POSIX` collations: the ASCII letters only.
    ascii,
};

pub const Column = struct {
    name: []const u8,
    type: Type,
};

/// A value as the evaluator carries it; which one a node gives follows from
/// its static type (the three integer types share `int`).
pub const Value = union(enum) {
    null,
    bool: bool,
    int: i64,
    /// `exponent` is never positive: its negative is PostgreSQL's display
    /// scale (`1.50` is 150 × 10^-2).
    numeric: BigDecimal,
    text: []const u8,
    /// Days since 1970-01-01.
    date: i64,
    /// Microseconds since 2000-01-01 00:00 (the server's epoch), of the
    /// wall clock.
    timestamp: i64,
    /// Microseconds since 2000-01-01 00:00 UTC.
    timestamptz: i64,
    /// Microseconds since midnight; 24:00:00 is a time too.
    time: i64,
    interval: datetime.Interval,
    jsonb: *const jsonb.Json,
    /// The text of a `json`, as it was given.
    json: []const u8,
    array: *const array.Array,
};

/// `numeric(p, s)` and `varchar(n)` of a cast.
pub const Mod = union(enum) {
    none,
    numeric: struct { precision: u16, scale: i16 },
    length: u32,
    /// Places of a second of a `timestamp(p)`, `time(p)`, `interval(p)`.
    precision: u8,
    /// A date or timestamp widened for a comparison: one past the range
    /// lies beyond every other value instead of failing, as the server's
    /// cross-type comparisons have it.
    compared,
    /// A number as `double precision`, which the module has only as the factor
    /// of an interval (`k * (0.5)::double precision`, the form `pg_get_expr`
    /// prints): the node's type is `other`, so every other use is refused.
    float8,
};

pub const Cmp = enum {
    eq,
    ne,
    lt,
    le,
    gt,
    ge,

    pub fn holds(c: Cmp, o: std.math.Order) bool {
        return switch (c) {
            .eq => o == .eq,
            .ne => o != .eq,
            .lt => o == .lt,
            .le => o != .gt,
            .gt => o == .gt,
            .ge => o != .lt,
        };
    }
};

pub const Arith = enum { add, sub, mul, div, mod };

pub const Func = enum {
    coalesce,
    nullif,
    greatest,
    least,
    abs,
    round,
    trunc,
    ceil,
    floor,
    length,
    btrim,
    ltrim,
    rtrim,
    left,
    right,
    extract,
    lower,
    upper,
    /// `like_escape(pattern, escape)`: what `LIKE p ESCAPE e` compares with.
    like_escape,
    /// `strpos(text, sub)`, `position(sub IN text)`: the character place, 0 when absent.
    strpos,
    /// `substr(text, from [, count])`, `substring(text FROM from FOR count)`.
    substr,
    replace,
    starts_with,
    /// `date_trunc(unit, timestamp)`; the unit is `unit`.
    date_trunc,
    /// `age(a, b)` of two timestamps: the symbolic difference.
    age,
    justify_days,
    justify_hours,
    justify_interval,
    /// `timezone(zone, v)` and `v AT TIME ZONE zone`: a `timestamp` becomes a
    /// `timestamptz` and the other way round. `zone` is a text or an interval.
    timezone,
    /// `similar_to_escape(pattern [, escape])`: the ARE of a SQL pattern.
    similar_to_escape,
    /// `substring(text FROM pattern)`, `substring(text, pattern)`: what the
    /// whole match covers.
    regexp_substring,
    /// `substring(text SIMILAR pattern ESCAPE escape)`: the part between the
    /// escape-double-quotes.
    similar_substring,
    /// `regexp_count(text, pattern, start, flags)`.
    regexp_count,
    /// `regexp_instr(text, pattern, start, n, endoption, flags)`.
    regexp_instr,
    /// `regexp_substr(text, pattern, start, n, flags)`.
    regexp_substr,
    /// `regexp_replace(text, pattern, replacement [, flags])`.
    regexp_replace,
    /// `regexp_replace(text, pattern, replacement, start [, n [, flags]])`.
    regexp_replace_at,
    /// `concat(v, …)`: the text output of each value that is not null.
    concat,
    /// `concat_ws(separator, v, …)`: null for a null separator.
    concat_ws,
    /// `lpad(text, length [, fill])`, `rpad(…)`: in characters.
    lpad,
    rpad,
    /// `repeat(text, count)`.
    repeat,
    reverse,
    /// `split_part(text, separator, field)`; a negative field counts from the end.
    split_part,
    /// `translate(text, from, to)`.
    translate,
    octet_length,
    bit_length,
    /// `ascii(text)`: the code point of the first character.
    ascii,
    /// `chr(code)`: the character of a code point.
    chr,
    /// `overlay(text PLACING new FROM start [FOR count])`, also with commas.
    overlay,
    /// `to_hex(int4 | int8)`: a negative value in two's complement of its width.
    to_hex,
    /// `initcap(text)`: each word's first letter upper case, the rest lower.
    initcap,
    /// `num_nulls(v, …)`, `num_nonnulls(v, …)`: of any types.
    num_nulls,
    num_nonnulls,
    /// `sign(numeric)`.
    sign,
    /// `div(numeric, numeric)`: the quotient truncated to an integer.
    div,
    /// `gcd(a, b)`, `lcm(a, b)` of integers or `numeric`.
    gcd,
    lcm,
    /// `scale(numeric)`, `min_scale(numeric)`, `trim_scale(numeric)`.
    scale,
    min_scale,
    trim_scale,
    /// `factorial(int8)`: a `numeric`.
    factorial,
    /// `width_bucket(operand, low, high, count)`: of `numeric` when an operand is
    /// one, else the server's `double precision` form.
    width_bucket,
    /// `make_date(year, month, day)`: a negative year is BC, 0 is no year.
    make_date,
    /// `make_time(hour, min, sec)`: `sec` is a double precision, here a number.
    make_time,
    /// `make_timestamp(year, month, mday, hour, min, sec)`.
    make_timestamp,
    /// `make_timestamptz(year, month, mday, hour, min, sec [, zone])`.
    make_timestamptz,
    /// `make_interval(years, months, weeks, days, hours, mins, secs)`: the parser
    /// always lays out all seven, the defaults (0) filled in.
    make_interval,
    /// `date_bin(stride, source, origin)` of timestamps or timestamptz.
    date_bin,
    /// `isfinite(date | timestamp | timestamptz | interval)`: the module has no
    /// infinite value, so it is true for every value that is not null.
    isfinite,
    /// `date_add(timestamptz, interval [, zone])`, `date_subtract(…)`: the
    /// calendar part of the interval counted in `zone` (the session's without one).
    date_add,
    date_subtract,
    /// `to_char(value, template)` of an integer, a number or a temporal value
    /// (a date is read as a `timestamptz`, a time as an interval, as the server does).
    to_char,
    /// `to_date(text, template)`.
    to_date,
    /// `to_timestamp(text, template)`.
    to_timestamp,
    /// `to_number(text, template)`.
    to_number,
    /// `j -> key` and `j -> index` of a `jsonb` or `json`; the second argument's type
    /// says which.
    json_get,
    /// `j ->> key`, `j ->> index`: the value as text.
    json_get_text,
    /// `j #> path`: the path is a `text[]`.
    json_path,
    /// `j #>> path`.
    json_path_text,
    /// `j ? key`.
    jsonb_exists,
    /// `j ?| keys`, `j ?& keys`: the keys are a `text[]`.
    jsonb_exists_any,
    jsonb_exists_all,
    /// `a @> b`, `a <@ b`.
    jsonb_contains,
    jsonb_contained,
    jsonb_typeof,
    json_typeof,
    /// `v IS JSON [kind] [WITH UNIQUE KEYS]` of a text, `json` or `jsonb` (the call's
    /// `json` field); `IS NOT JSON` is its negation.
    is_json,
    /// `a[i]`, `a[i][j]`: the array, then its subscripts.
    array_get,
    /// `a @> b`, `a <@ b`, `a && b` of two arrays of one type.
    array_contains,
    array_contained,
    array_overlaps,
    cardinality,
    /// `array_length(a, dimension)` and its kin.
    array_length,
    array_lower,
    array_upper,
    array_ndims,
    array_dims,
    /// `array_position(a, element [, start])`.
    array_position,
    /// `array_to_string(a, delimiter [, null_string])`.
    array_to_string,
};

/// What `IS JSON` asks.
pub const JsonTest = struct { kind: jsonb.Kind = .value, unique: bool = false };

pub const Field = enum {
    year,
    quarter,
    month,
    day,
    dow,
    isodow,
    doy,
    week,
    isoyear,
    epoch,
    hour,
    minute,
    second,
    milliseconds,
    microseconds,
    century,
    decade,
    millennium,
    julian,
    timezone,
    timezone_hour,
    timezone_minute,

    /// Whether `extract` takes this field of a value of `t` (the server
    /// refuses the others with 0A000).
    pub fn of(f: Field, t: Type) bool {
        const clock = switch (f) {
            .hour, .minute, .second, .milliseconds, .microseconds, .epoch => true,
            else => false,
        };
        const zoned = switch (f) {
            .timezone, .timezone_hour, .timezone_minute => true,
            else => false,
        };
        return switch (t) {
            // the calendar fields; the clock ones are a timestamp's
            .date => !zoned and (!clock or f == .epoch),
            .timestamp => !zoned,
            .timestamptz => true,
            .time => clock,
            .interval => switch (f) {
                .dow, .isodow, .doy, .week, .isoyear, .julian, .timezone, .timezone_hour, .timezone_minute => false,
                else => true,
            },
            else => false,
        };
    }
};

/// The units of `date_trunc`.
pub const Unit = enum { microseconds, milliseconds, second, minute, hour, day, week, month, quarter, year, decade, century, millennium };

pub const When = struct { cond: *const Node, then: *const Node };

pub const Node = struct {
    type: Type,
    op: Op,
    /// A string literal or NULL whose type the context decides (PostgreSQL's
    /// `unknown`); `type` is text then.
    unknown: bool = false,
    depth: u16 = 1,
    /// It reads a column.
    vars: bool = false,
    /// A text the server may type `character varying` (what `Type.text` does not
    /// tell), or an `ARRAY[…]` of such: the operators of arrays want one type.
    varchar: bool = false,

    pub const Op = union(enum) {
        constant: Value,
        column: u32,
        today,
        /// `now()`, `LOCALTIMESTAMP`, `LOCALTIME`: the caller's clock.
        clock: enum { now, localtimestamp, localtime },
        cast: struct { arg: *const Node, mod: Mod },
        neg: *const Node,
        not: *const Node,
        @"and": [2]*const Node,
        @"or": [2]*const Node,
        cmp: struct { op: Cmp, a: *const Node, b: *const Node },
        arith: struct { op: Arith, a: *const Node, b: *const Node },
        concat: [2]*const Node,
        /// `IS [NOT] NULL / TRUE / FALSE` (`IS UNKNOWN` is null of a boolean).
        is: struct { arg: *const Node, what: enum { null, true, false }, negate: bool },
        /// `IS [NOT] DISTINCT FROM`.
        distinct: struct { a: *const Node, b: *const Node, negate: bool },
        /// `x op ANY (list)`, or `ALL`.
        any: struct { arg: *const Node, op: Cmp, list: []const *const Node, all: bool },
        /// `x op ANY (array)`, or `ALL`: any array but an `ARRAY[…]`.
        any_array: struct { arg: *const Node, op: Cmp, array: *const Node, all: bool },
        /// `ARRAY[…]`: the elements, all of one type.
        array: []const *const Node,
        /// `LIKE`, `ILIKE` (`fold`: both sides through `lower` first).
        like: struct { arg: *const Node, pattern: *const Node, negate: bool, fold: bool = false },
        case: struct { whens: []const When, default: ?*const Node },
        call: struct {
            func: Func,
            args: []const *const Node,
            field: Field = .year,
            unit: Unit = .day,
            /// The pattern of a `regexp_*` function or `substring`, compiled
            /// when it and its flags are literals.
            prog: ?*const are.Program = null,
            /// The same for `similar_substring`.
            similar: ?*const are.SimilarSubstring = null,
            /// The test of `is_json`.
            json: JsonTest = .{},
        },
        /// `~`, `~*`, `!~`, `!~*`, `SIMILAR TO` (its pattern a call of
        /// `similar_to_escape`) and `regexp_like`.
        regex: struct {
            arg: *const Node,
            pattern: *const Node,
            /// The flags of `regexp_like`.
            flags: ?*const Node = null,
            negate: bool = false,
            icase: bool = false,
            /// The pattern compiled, when it and the flags are literals.
            prog: ?*const are.Program = null,
        },
        /// An operand that stands at several places of the tree: computed at
        /// the first one reached, its value then kept in `slot`.
        shared: struct { arg: *const Node, slot: u32 },
    };
};
