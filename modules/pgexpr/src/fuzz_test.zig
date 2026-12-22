// SPDX-License-Identifier: MIT

//! Deterministic fuzz harness (`PGEXPR_FUZZ=<runs>[,<seed>]`, testkit's
//! driver; harness name `pgexpr-expression`).
//!
//! The expression is raw bytes, a row of tokens, or built by the grammar so
//! that most of it compiles; the record's values are in the form a server
//! sends or raw bytes. Properties, from the SPEC:
//!   - a refusal says where, inside the text;
//!   - an expression reads exactly the columns it names: ascending, each
//!     once, and the others' values change nothing;
//!   - its value is null or of its static type, the same each time;
//!   - the text of a value reads back as that value;
//!   - parentheses change nothing; `IS NULL`, `isTrue` and `holds` agree
//!     with the value.
//! Regular expressions: a pattern made of ARE and SQL tokens, as a literal
//! or from the record; the driver's watchdog bounds the time each takes
//! (the `regex` module's program limit and the case range cap bound it).

const std = @import("std");
const testing = std.testing;
const testkit = @import("testkit");
const pgexpr = @import("root.zig");
const eval = @import("eval.zig");
const tz = @import("tz");
const fuzz_driver = testkit.fuzz.driver;

const Label = enum { raw, tokens, built, refused, accepted, failed, null_value, value, boolean, number, text, date, division_by_zero, out_of_range, invalid_text, raw_row, reads_columns, temporal, no_zone, regex, regex_unsupported, regex_value, funcs, constructors, formatting, json, array };

var counts: [@typeInfo(Label).@"enum".field_names.len]usize = @splat(0);

fn mark(comptime l: Label) void {
    counts[@backingInt(l)] += 1;
    fuzz_driver.hit(@tagName(l));
}

const cols = [_]pgexpr.Column{
    .{ .name = "b", .type = .bool },
    .{ .name = "s", .type = .int2 },
    .{ .name = "i", .type = .int4 },
    .{ .name = "l", .type = .int8 },
    .{ .name = "n", .type = .numeric },
    .{ .name = "t", .type = .text },
    .{ .name = "d", .type = .date },
    .{ .name = "o", .type = .other },
    .{ .name = "ts", .type = .timestamp },
    .{ .name = "tz", .type = .timestamptz },
    .{ .name = "tm", .type = .time },
    .{ .name = "iv", .type = .interval },
    .{ .name = "j", .type = .jsonb },
    .{ .name = "js", .type = .json },
    .{ .name = "ia", .type = .int4_array },
    .{ .name = "ta", .type = .text_array },
    .{ .name = "va", .type = .varchar_array },
    .{ .name = "za", .type = .timestamptz_array },
};

const samples = [cols.len][]const []const u8{
    &.{ "t", "f" },
    &.{ "0", "7", "-32768", "32767" },
    &.{ "0", "12", "-2147483648", "2147483647" },
    &.{ "1", "-9223372036854775808", "9223372036854775807" },
    &.{ "0.00", "19.90", "-0.005", "1234567890123456789012.5", "0.00000000000000000001" },
    &.{ "", "abc", " a%b_\\ ", "k\u{16F}\u{148}", "12", "\xff\xc3" },
    &.{ "2026-01-31", "0001-01-01", "0044-03-15 BC", "5874897-12-31", "4714-11-24 BC" },
    &.{ "2026-01-01 10:00:00+00", "{1,2}" },
    &.{ "2026-03-29 02:30:00", "0044-03-15 10:00:00.5 BC", "294276-12-31 23:59:59.999999", "4714-11-24 00:00:00 BC", "2000-01-01 00:00:00" },
    &.{ "2026-10-25 02:30:00+01", "2026-03-29 01:59:59.999999+00", "1900-01-01 00:00:00+00:57:44", "294276-12-31 23:59:59+00" },
    &.{ "00:00:00", "24:00:00", "12:34:56.789" },
    &.{ "1 day", "-1 days +02:00:00", "1 year 2 mons -3 days 04:05:06.5", "00:00:00", "-178000000 years" },
    &.{ "{\"a\": 1, \"b\": [1, 2, \"x\"]}", "[]", "\"abc\"", "5", "{", "{\"aa\": {\"b\": null}, \"b\": 1.50}" },
    &.{ "{\"a\":1, \"a\":2}", " [1, \"\\u00e9\"] ", "null", "\"\\ud800\"", "[1,", "{\"a\":{\"b\":1},\"a\":{}}" },
    &.{ "{1,2,NULL}", "{}", "{{1,2},{3,4}}", "[-1:1]={5,6,7}", "{1,2", "{12,-2147483648,2147483647}" },
    &.{ "{a,\"b c\",NULL,\"NULL\",\"\"}", "{abc}", "{\"x\\\"y\",\"\\\\\"}", "{}", "{{a},{b,c}}", "[2:3][0:0]={{a},{b}}" },
    &.{ "{abc,\"k\u{16F}\"}", "{NULL}", "{a,b,a}", "{12}" },
    &.{ "{\"2026-10-25 02:30:00+01\",NULL}", "{\"1900-01-01 00:00:00+00:57:44\"}", "{2026-03-29}", "{infinity}" },
};

const tokens = [_][]const u8{
    "b",        "s",             "i",         "l",        "n",                  "t",            "d",           "o",       "x",            "1",                       "0",                   "2.50",           "1e3",                "'abc'",   "'2026-01-31'",         "E'\\\\'",       "\"b\"",          "(",            ")",          "[",            "]",                  ",",                 "+",              "-",                "*",             "/",                       "%",
    "||",       "=",             "<>",        "<",        ">=",                 "~~",           "::",          "int",     "numeric(5,2)", "text",                    "date",                "and",            "or",                 "not",     "is",                   "null",          "true",           "false",        "distinct",   "from",         "in",                 "between",           "like",           "case",             "when",          "then",                    "else",
    "end",      "any",           "array",     "coalesce", "round",              "left",         "extract",     "year",    "current_date", "cast",                    "as",                  "trim",           "--",                 "/*",      "*/",                   ";",             "$1",             "ilike",        "escape",     "lower",        "upper",              "~~*",               "'A!%'",          "'!'",              "ts",            "tz",                      "tm",
    "iv",       "now()",         "interval",  "'1 hour'", "'2026-03-29 02:30'", "timestamp",    "with",        "time",    "zone",         "localtimestamp",          "timestamptz",         "~",              "!~*",                "similar", "to",                   "'a.*'",         "regexp_replace", "substring",    "'#\"'",      "regexp_count",
    // E'' escapes: valid, a lone surrogate, too few digits, bytes that are no UTF-8, a string cut after a backslash
    "E'\\xc5\\xbe\\101'", "E'\\uD83D\\uDE00'", "E'\\uD83D'",     "E'\\u12'",         "E'\\377\\0'",   "E'\\U0010FFFF\\b\\v\\q'", "E'\\x4g",
    "E'\\",
    // the string, count and numeric functions
        "concat",        "concat_ws", "lpad",     "split_part",         "overlay",      "placing",     "for",     "repeat",       "chr",                     "initcap",             "to_hex",         "num_nulls",          "gcd",     "lcm",                  "div",           "factorial",      "width_bucket", "trim_scale", "variadic",
    // the constructors and parts
        "make_date",          "make_time",         "make_timestamp", "make_timestamptz", "make_interval", "date_bin",                "isfinite",
    "date_add", "date_subtract", "=>",        "secs",     "year",
    // formatting: the functions and the pieces of their templates
                  "to_char",      "to_number",   "to_date", "to_timestamp", "'YYYY-MM-DD HH24:MI:SS'", "'FMDay, DDth Month'", "'999G999D99PR'", "'FM9.99EEEE'",       "'RN'",    "'IYYY-IW-ID'",         "'HH12 AM TZH'", "'9V99'",         "'L9'",         "'TMMonth'",
    // JSON: the columns, the operators, the functions, IS JSON's words, a few values
     "j",            "js",                 "->",                "->>",            "#>",               "#>>",           "?",                       "?|",
    "?&",       "@>",            "<@",        "jsonb",    "json",               "jsonb_typeof", "json_typeof", "object",  "scalar",       "unique",                  "keys",                "without",        "'{\"a\": [1, {}]}'", "'{a,1}'", "'[1e3, \"\\u00e9\"]'",
    // arrays: the columns, the functions, literals, a slice's colon
    "ia",            "ta",             "va",           "za",         "&&",           "cardinality",        "array_length",      "array_position", "array_to_string",  "array_dims",    "all",                     "int[]",
    "'{1,2}'",  "'[0:1]={a,b}'", ":",
};

/// Pieces of a pattern: the ARE's syntax, its errors, what the module
/// refuses, and SIMILAR's.
const pattern_tokens = [_][]const u8{
    "a",        "b",
    "ž",
    ".",        "*",
    "+",        "?",
    "*?",       "+?",
    "{2}",      "{1,3}",
    "{,",       "{256}",
    "{2,1}",    "(",
    ")",        "(?:",
    "|",        "[",
    "]",        "[^a-c]",
    "[ů-ž]",
    "[ž-ů]",
    "-",        "^",
    "$",        "\\d",
    "\\w",      "\\S",
    "\\y",      "\\m",
    "\\M",      "\\A",
    "\\Z",      "[[:alpha:]]",
    "[[:<:]]",  "\\x41",
    "\\u00e9",  "\\U0010FFFF",
    "\\0",      "\\cA",
    "\\b",      "\\B",
    "\\",       "(?i)",
    "(?c)",     "***=",
    "***:",     "(?#c)",
    "(?=",      "(?<!",
    "\\1",      "[[.a.]]",
    "%",        "_",
    "#\"",      "\\.",
    "a{0,255}", "(a|b|c)*",
    "((a*)*)*", "[\\d-]",
    "\\x{",
};

/// A pattern as a literal: up to eight tokens.
fn pattern(src: anytype, w: *std.Io.Writer) std.Io.Writer.Error!void {
    try w.writeAll("'");
    for (0..src.index(9)) |_| try w.writeAll(pattern_tokens[src.index(pattern_tokens.len)]);
    try w.writeAll("'");
}

/// The pattern of a regular expression: mostly a literal, else a text.
fn patternOperand(src: anytype, w: *std.Io.Writer, d: u8) std.Io.Writer.Error!void {
    if (src.index(4) == 0) return operand(src, w, .text, d);
    return pattern(src, w);
}

const Kind = enum { bool, int, num, text, date, ts, json, array };

/// JSON texts as literals: nested, a duplicate key, escapes, big and exponent
/// numbers, empty containers, a raw scalar, and texts the server refuses.
const json_texts = [_][]const u8{
    "'{\"a\": 1, \"b\": [1, 2, \"x\"], \"c\": {\"d\": null}}'", "'[]'",                               "'{}'",
    "'[1, [2, [3, [4, {}]]]]'",                                 "'{\"a\":1,\"a\":2, \"\\u0061\":3}'", "'\"\\u00e9\\ud83d\\ude00\\n\"'",
    "'1e3'",                                                    "'-0.0'",                             "'12345678901234567890.5e-3'",
    "'null'",                                                   "'true'",                             "'[null, false, \"a\", 1.0]'",
    "'{\"aa\": {}, \"b\": [], \"\": 0}'",                       "'{'",                                "'\"\\u0000\"'",
    "'1e1000000'",                                              "'5'",                                "' \"\\ud800\" '",
};
/// What `->` takes: a key, an index, one from the row, NULL.
const json_keys = [_][]const u8{ "'a'", "'b'", "'c'", "'zz'", "''", "0", "1", "-1", "i", "s", "t", "NULL" };
/// What `#>`, `?|` and `?&` take.
const json_paths = [_][]const u8{ "'{b,1}'", "'{}'", "'{c,d}'", "'{-1}'", "ARRAY['a', t]", "'{a,NULL}'", "'{{a}}'", "'{a,b,c}'", "'{\"b\", \" 0\"}'::text[]", "'{a'", "ta", "va", "'{{a,b},{c,d}}'", "ia" };
/// Subscripts of an array.
const subscripts = [_][]const u8{ "[1]", "[i]", "[-1]", "[2][1]", "[1.5]", "[NULL]", "[s][l]", "[1:2]" };

/// An expression the grammar allows; most of them compile.
fn build(src: anytype, w: *std.Io.Writer, kind: Kind, depth: u8) std.Io.Writer.Error!void {
    if (depth == 0) return leaf(src, w, kind);
    const d = depth - 1;
    const any: Kind = @fromBackingInt(@intCast(src.index(8)));
    switch (src.index(8)) {
        0 => return leaf(src, w, kind),
        1 => {
            try w.writeAll("case when ");
            try build(src, w, .bool, d);
            try w.writeAll(" then ");
            try build(src, w, kind, d);
            if (src.value(bool)) {
                try w.writeAll(" else ");
                try build(src, w, kind, d);
            }
            return w.writeAll(" end");
        },
        2 => {
            const f = [_][]const u8{ "coalesce(", "nullif(" };
            return call(src, w, f[src.index(f.len)], kind, kind, d);
        },
        else => {},
    }
    switch (kind) {
        .bool => switch (src.index(14)) {
            12 => {
                mark(.array);
                const lists = [_][]const u8{ "ia", "'{1,2,NULL}'", "array[i, s, 3]", "ia::int8[]", "null", "'{}'", "array[]::int[]", "'{1.5,2}'::numeric[]" };
                const words = [_][]const u8{ "t = any (ta)", "t <> all (va)", "tz >= any (za)", "ts < all (za)", "d = any (za)", "t like any (ta)", "'a' = any (array[t, 'a']::varchar[])" };
                if (src.index(3) == 0) return w.writeAll(words[src.index(words.len)]);
                try operand(src, w, if (src.value(bool)) .int else .num, d);
                const ops = [_][]const u8{ " = any (", " <> all (", " < any (", " >= all (", " <> any (" };
                try w.writeAll(ops[src.index(ops.len)]);
                try w.writeAll(lists[src.index(lists.len)]);
                try w.writeAll(")");
            },
            13 => {
                mark(.array);
                const texts = [_][]const u8{ "ta", "va", "'{abc,NULL}'", "array['a', 'b c']", "array[t]", "va::text[]", "'{}'", "za" };
                const ops = [_][]const u8{ " @> ", " <@ ", " && ", " = ", " <> ", " < ", " is distinct from " };
                if (src.value(bool)) return infix(src, w, &ops, .array, .array, d);
                try w.writeAll(texts[src.index(texts.len)]);
                try w.writeAll(ops[src.index(ops.len)]);
                try w.writeAll(texts[src.index(texts.len)]);
            },
            11 => {
                mark(.json);
                switch (src.index(5)) {
                    0 => {
                        try operand(src, w, .json, d);
                        if (src.value(bool)) {
                            try w.writeAll(" ? ");
                            try w.writeAll(json_keys[src.index(json_keys.len)]);
                        } else {
                            try w.writeAll(if (src.value(bool)) " ?| " else " ?& ");
                            try w.writeAll(json_paths[src.index(json_paths.len)]);
                        }
                    },
                    1 => try infix(src, w, &.{ " @> ", " <@ " }, .json, .json, d),
                    2 => {
                        const of = [_][]const u8{ "t", "js", "j", "'{\"a\":1,\"a\":2}'", "'[1,'", "(js -> 'a')" };
                        try w.writeAll(of[src.index(of.len)]);
                        try w.writeAll(if (src.value(bool)) " is json" else " is not json");
                        const kinds = [_][]const u8{ "", " value", " object", " array", " scalar" };
                        try w.writeAll(kinds[src.index(kinds.len)]);
                        const keys = [_][]const u8{ "", " with unique keys", " without unique", " with unique" };
                        try w.writeAll(keys[src.index(keys.len)]);
                    },
                    3 => {
                        const of = [_][]const u8{ "(j -> ", "(js -> ", "(j ->> " };
                        try w.writeAll(of[src.index(of.len)]);
                        try w.writeAll(json_keys[src.index(json_keys.len)]);
                        try w.writeAll(") is null");
                    },
                    else => try infix(src, w, &.{ " < ", " >= ", " = ", " <> " }, .json, .json, d),
                }
            },
            10 => {
                mark(.constructors);
                try w.writeAll("isfinite(");
                switch (src.index(4)) {
                    0 => try build(src, w, .date, d),
                    1 => try build(src, w, .ts, d),
                    2 => try w.writeAll("iv"),
                    else => try w.writeAll("interval '1 day'"),
                }
                try w.writeAll(")");
            },
            8 => {
                mark(.regex);
                try operand(src, w, .text, d);
                const ops = [_][]const u8{ " ~ ", " ~* ", " !~ ", " !~* ", " similar to ", " not similar to " };
                const op = src.index(ops.len);
                try w.writeAll(ops[op]);
                try patternOperand(src, w, d);
                if (op >= 4 and src.value(bool)) try w.writeAll(if (src.value(bool)) " escape '#'" else " escape ''");
            },
            9 => {
                mark(.regex);
                try w.writeAll("regexp_like(");
                try build(src, w, .text, d);
                try w.writeAll(", ");
                try patternOperand(src, w, d);
                const flags = [_][]const u8{ ")", ", 'i')", ", 'c')", ", 'q')", ", 'g')", ", 'x')" };
                try w.writeAll(flags[src.index(flags.len)]);
            },
            0 => try infix(src, w, &.{ " = ", " <> ", " is distinct from ", " is not distinct from " }, any, any, d),
            1 => try infix(src, w, &.{ " < ", " <= ", " > ", " >= " }, .num, .int, d),
            2 => try infix(src, w, &.{ " and ", " or " }, .bool, .bool, d),
            3 => {
                try w.writeAll("not ");
                try operand(src, w, .bool, d);
            },
            4 => {
                try operand(src, w, any, d);
                try w.writeAll(if (src.value(bool)) " is null" else " is not null");
            },
            5 => try infix(src, w, &.{ " like ", " not like ", " ~~ ", " ilike ", " not ilike ", " ~~* " }, .text, .text, d),
            6 => try infix(src, w, &.{ " < ", " = ", " >= ", " is distinct from " }, .ts, if (src.value(bool)) .ts else .date, d),
            else => {
                try operand(src, w, any, d);
                try w.writeAll(if (src.value(bool)) " in (" else " not in (");
                for (0..1 + src.index(3)) |i| {
                    if (i > 0) try w.writeAll(", ");
                    try build(src, w, any, d);
                }
                try w.writeAll(")");
            },
        },
        .int => switch (src.index(7)) {
            6 => {
                mark(.array);
                switch (src.index(4)) {
                    0 => {
                        try operand(src, w, .array, d);
                        try w.writeAll(subscripts[src.index(subscripts.len)]);
                    },
                    1 => {
                        const f = [_][]const u8{ "cardinality(", "array_ndims(" };
                        try w.writeAll(f[src.index(f.len)]);
                        try build(src, w, .array, d);
                        try w.writeAll(")");
                    },
                    2 => {
                        const f = [_][]const u8{ "array_length(", "array_lower(", "array_upper(" };
                        try call(src, w, f[src.index(f.len)], .array, .int, d);
                    },
                    else => {
                        try call(src, w, "array_position(", .array, if (src.value(bool)) .num else .int, d);
                        if (src.value(bool)) {
                            w.undo(1);
                            try w.writeAll(if (src.value(bool)) ", 2)" else ", i)");
                        }
                    },
                }
            },
            5 => {
                mark(.funcs);
                switch (src.index(5)) {
                    0 => try call(src, w, if (src.value(bool)) "num_nulls(" else "num_nonnulls(", any, any, d),
                    1 => try call(src, w, if (src.value(bool)) "gcd(" else "lcm(", .int, .int, d),
                    2 => {
                        try w.writeAll("width_bucket(");
                        try build(src, w, if (src.value(bool)) .num else .int, d);
                        const bounds = [_][]const u8{ ", 0, 10, ", ", 10, 0, ", ", -1.5, 1e20, ", ", 1, 1, " };
                        try w.writeAll(bounds[src.index(bounds.len)]);
                        try build(src, w, .int, d);
                        try w.writeAll(")");
                    },
                    3 => {
                        const f = [_][]const u8{ "octet_length(", "bit_length(", "ascii(" };
                        try w.writeAll(f[src.index(f.len)]);
                        try build(src, w, .text, d);
                        try w.writeAll(")");
                    },
                    else => {
                        const f = [_][]const u8{ "scale(", "min_scale(" };
                        try w.writeAll(f[src.index(f.len)]);
                        try build(src, w, .num, d);
                        try w.writeAll(")");
                    },
                }
            },
            4 => {
                mark(.regex);
                try w.writeAll(if (src.value(bool)) "regexp_count(" else "regexp_instr(");
                try build(src, w, .text, d);
                try w.writeAll(", ");
                try patternOperand(src, w, d);
                const more = [_][]const u8{ ")", ", 2)", ", i)", ", 1, 'i')" };
                try w.writeAll(more[src.index(more.len)]);
            },
            0 => try infix(src, w, &.{ " + ", " - ", " * ", " / ", " % " }, .int, .int, d),
            1 => try infix(src, w, &.{" - "}, .date, .date, d),
            2 => {
                try w.writeAll("- ");
                try operand(src, w, .int, d);
            },
            else => {
                try operand(src, w, any, d);
                try w.writeAll("::int");
            },
        },
        .num => switch (src.index(5)) {
            4 => {
                mark(.funcs);
                switch (src.index(4)) {
                    0 => try call(src, w, if (src.value(bool)) "div(" else "gcd(", .num, if (src.value(bool)) .num else .int, d),
                    1 => {
                        try w.writeAll(if (src.value(bool)) "trim_scale(" else "sign(");
                        try build(src, w, .num, d);
                        try w.writeAll(")");
                    },
                    2 => {
                        try w.writeAll("factorial(");
                        try build(src, w, .int, d);
                        try w.writeAll(")");
                    },
                    else => try call(src, w, "lcm(", .num, .num, d),
                }
            },
            0, 1 => try infix(src, w, &.{ " + ", " - ", " * ", " / ", " % " }, .num, if (src.value(bool)) .num else .int, d),
            2 => {
                const f = [_][]const u8{ "round(", "trunc(" };
                try call(src, w, f[src.index(f.len)], .num, .int, d);
            },
            else => {
                try operand(src, w, any, d);
                try w.writeAll("::numeric(8,3)");
            },
        },
        .text => switch (src.index(10)) {
            9 => {
                mark(.array);
                switch (src.index(5)) {
                    0 => {
                        try w.writeAll("array_dims(");
                        try build(src, w, .array, d);
                        try w.writeAll(")");
                    },
                    1 => {
                        try call(src, w, "array_to_string(", .array, .text, d);
                        if (src.value(bool)) {
                            w.undo(1);
                            try w.writeAll(if (src.value(bool)) ", '*')" else ", t)");
                        }
                    },
                    2 => {
                        try w.writeAll(if (src.value(bool)) "ta" else "va");
                        try w.writeAll(subscripts[src.index(subscripts.len)]);
                    },
                    3 => {
                        const of = [_][]const u8{ "za::text", "array_to_string(ta, ',', '')", "va::varchar(4)", "array_to_string(za, t)", "('{x,\"y z\"}'::text[])[2]", "za[1]::text" };
                        try w.writeAll(of[src.index(of.len)]);
                    },
                    else => {
                        try operand(src, w, .array, d);
                        try w.writeAll("::text");
                    },
                }
            },
            8 => {
                mark(.json);
                switch (src.index(5)) {
                    0 => {
                        try operand(src, w, .json, d);
                        try w.writeAll(" ->> ");
                        try w.writeAll(json_keys[src.index(json_keys.len)]);
                    },
                    1 => {
                        try operand(src, w, .json, d);
                        try w.writeAll(" #>> ");
                        try w.writeAll(json_paths[src.index(json_paths.len)]);
                    },
                    2 => {
                        try w.writeAll("jsonb_typeof(");
                        try build(src, w, .json, d);
                        try w.writeAll(")");
                    },
                    3 => {
                        const of = [_][]const u8{ "json_typeof(js)", "json_typeof(js -> 'a')", "(js ->> 0)", "(js #>> '{a,b}')", "js::text", "json_typeof(' [] ')" };
                        try w.writeAll(of[src.index(of.len)]);
                    },
                    else => {
                        try operand(src, w, .json, d);
                        try w.writeAll("::text");
                    },
                }
            },
            7 => {
                mark(.funcs);
                switch (src.index(12)) {
                    11 => try formatCall(src, w, d),
                    9 => {
                        mark(.constructors);
                        if (src.value(bool)) {
                            try w.writeAll("make_time(");
                            try build(src, w, .int, d);
                            try w.writeAll(", ");
                            try build(src, w, .int, d);
                            try w.writeAll(", ");
                        } else {
                            try w.writeAll("make_time(sec => ");
                            try operand(src, w, .num, d);
                            try w.writeAll(", hour => ");
                            try operand(src, w, .int, d);
                            try w.writeAll(", min => ");
                        }
                        try build(src, w, if (src.value(bool)) .num else .int, d);
                        try w.writeAll(")::text");
                    },
                    10 => {
                        mark(.constructors);
                        const names = [_][]const u8{ "years", "months", "weeks", "days", "hours", "mins" };
                        try w.writeAll("make_interval(");
                        if (src.value(bool)) {
                            for (0..1 + src.index(6)) |i| {
                                if (i > 0) try w.writeAll(", ");
                                try build(src, w, .int, d);
                            }
                        } else {
                            for (0..src.index(4)) |_| {
                                try w.writeAll(names[src.index(names.len)]);
                                try w.writeAll(" => ");
                                try operand(src, w, .int, d);
                                try w.writeAll(", ");
                            }
                            try w.writeAll("secs => ");
                            try operand(src, w, if (src.value(bool)) .num else .int, d);
                        }
                        try w.writeAll(")::text");
                    },
                    0 => {
                        try w.writeAll(if (src.value(bool)) "concat(" else "concat_ws(");
                        for (0..1 + src.index(3)) |i| {
                            if (i > 0) try w.writeAll(", ");
                            try build(src, w, any, d);
                        }
                        try w.writeAll(")");
                    },
                    1 => {
                        try call(src, w, if (src.value(bool)) "lpad(" else "rpad(", .text, .int, d);
                        if (src.value(bool)) {
                            w.undo(1);
                            try w.writeAll(", ");
                            try build(src, w, .text, d);
                            try w.writeAll(")");
                        }
                    },
                    2 => try call(src, w, "repeat(", .text, .int, d),
                    3 => {
                        try call(src, w, "split_part(", .text, .text, d);
                        w.undo(1);
                        try w.writeAll(", ");
                        try build(src, w, .int, d);
                        try w.writeAll(")");
                    },
                    4 => {
                        try call(src, w, "translate(", .text, .text, d);
                        w.undo(1);
                        try w.writeAll(", ");
                        try build(src, w, .text, d);
                        try w.writeAll(")");
                    },
                    5 => {
                        try w.writeAll("overlay(");
                        try build(src, w, .text, d);
                        try w.writeAll(" placing ");
                        try build(src, w, .text, d);
                        try w.writeAll(" from ");
                        try build(src, w, .int, d);
                        if (src.value(bool)) {
                            try w.writeAll(" for ");
                            try build(src, w, .int, d);
                        }
                        try w.writeAll(")");
                    },
                    6 => {
                        const f = [_][]const u8{ "reverse(", "initcap(", "to_hex(", "chr(" };
                        const which = src.index(f.len);
                        try w.writeAll(f[which]);
                        try build(src, w, if (which < 2) .text else .int, d);
                        try w.writeAll(")");
                    },
                    else => {
                        try w.writeAll("concat_ws(");
                        try build(src, w, .text, d);
                        try w.writeAll(", variadic array['a', 'b'])");
                    },
                }
            },
            5 => {
                mark(.regex);
                const f = [_][]const u8{ "substring(", "regexp_substr(", "substring(" };
                const which = src.index(f.len);
                try w.writeAll(f[which]);
                try build(src, w, .text, d);
                try w.writeAll(switch (which) {
                    0 => " from ",
                    1 => ", ",
                    else => " similar ",
                });
                try patternOperand(src, w, d);
                try w.writeAll(if (which == 2) " escape '#')" else ")");
            },
            6 => {
                mark(.regex);
                try w.writeAll("regexp_replace(");
                try build(src, w, .text, d);
                try w.writeAll(", ");
                try patternOperand(src, w, d);
                const repl = [_][]const u8{ ", '-')", ", '<\\&>', 'g')", ", '\\1', 'gi')", ", 'x', 1, 0)", ", '', i, 2, 'g')" };
                try w.writeAll(repl[src.index(repl.len)]);
            },
            0 => try infix(src, w, &.{" || "}, .text, any, d),
            1 => {
                const f = [_][]const u8{ "left(", "right(" };
                try call(src, w, f[src.index(f.len)], .text, .int, d);
            },
            2 => {
                const f = [_][]const u8{ "btrim(", "ltrim(", "rtrim(" };
                try call(src, w, f[src.index(f.len)], .text, .text, d);
            },
            3 => {
                try w.writeAll(if (src.value(bool)) "lower" else "upper");
                try operand(src, w, .text, d);
            },
            else => {
                try operand(src, w, any, d);
                try w.writeAll(if (src.value(bool)) "::text" else "::varchar(3)");
            },
        },
        .ts => switch (src.index(6)) {
            5 => {
                mark(.formatting);
                try w.writeAll("to_timestamp(");
                try dateInput(src, w);
                try w.writeAll(", ");
                try template(src, w, .parse);
                try w.writeAll(")::timestamp");
            },
            3 => {
                mark(.constructors);
                const zoned = src.value(bool);
                try w.writeAll(if (zoned) "make_timestamptz(" else "make_timestamp(");
                for (0..5) |_| {
                    try build(src, w, .int, d);
                    try w.writeAll(", ");
                }
                try build(src, w, if (src.value(bool)) .num else .int, d);
                if (zoned) {
                    const zones = [_][]const u8{ "", "", ", 'UTC'", ", 'America/New_York'", ", 'Australia/Lord_Howe'", ", 'Nowhere/City'", ", t" };
                    try w.writeAll(zones[src.index(zones.len)]);
                }
                try w.writeAll(")");
            },
            4 => {
                mark(.constructors);
                const strides = [_][]const u8{ "'1 day'", "'15 minutes'", "iv", "'0 seconds'", "'1 mon'", "interval '2 days 3 hours'", "'-1 hour'" };
                const moves = [_][]const u8{ "iv", "interval '1 mon'", "'1 day'", "interval '-2 hours'", "'1 mon 1 day 1 hour'" };
                switch (src.index(3)) {
                    0 => {
                        try w.writeAll("date_bin(");
                        try w.writeAll(strides[src.index(strides.len)]);
                        try w.writeAll(", ");
                        try build(src, w, .ts, d);
                        try w.writeAll(", ");
                        try build(src, w, if (src.value(bool)) .ts else .date, d);
                        try w.writeAll(")");
                    },
                    1 => {
                        try w.writeAll("date_bin(");
                        try w.writeAll(strides[src.index(strides.len)]);
                        try w.writeAll(", ");
                        try build(src, w, .date, d);
                        try w.writeAll(", timestamp '2024-01-01')");
                    },
                    else => {
                        try w.writeAll(if (src.value(bool)) "date_add(" else "date_subtract(");
                        try build(src, w, .ts, d);
                        try w.writeAll(", ");
                        try w.writeAll(moves[src.index(moves.len)]);
                        const zones = [_][]const u8{ "", "", ", 'UTC'", ", 'Europe/Prague'", ", 'Pacific/Auckland'", ", 'Nowhere/City'" };
                        try w.writeAll(zones[src.index(zones.len)]);
                        try w.writeAll(")");
                    },
                }
            },
            0 => {
                try operand(src, w, .ts, d);
                const ivs = [_][]const u8{ " + interval '1 day'", " - interval '1 mon -2 hours'", " + iv", " - iv", " + '90 minutes'", " - interval '1 year 0.5 seconds'" };
                try w.writeAll(ivs[src.index(ivs.len)]);
            },
            1 => {
                try operand(src, w, .date, d);
                try w.writeAll(if (src.value(bool)) "::timestamp" else "::timestamptz(0)");
            },
            else => {
                try operand(src, w, .text, d);
                try w.writeAll(if (src.value(bool)) "::timestamptz" else "::timestamp(3)");
            },
        },
        .json => switch (src.index(5)) {
            0 => {
                mark(.json);
                try operand(src, w, .json, d);
                try w.writeAll(" -> ");
                try w.writeAll(json_keys[src.index(json_keys.len)]);
            },
            1 => {
                mark(.json);
                try operand(src, w, .json, d);
                try w.writeAll(" #> ");
                try w.writeAll(json_paths[src.index(json_paths.len)]);
            },
            2 => {
                try w.writeAll(json_texts[src.index(json_texts.len)]);
                try w.writeAll("::jsonb");
            },
            3 => {
                const of = [_][]const u8{ "(js -> 'a')::jsonb", "(js #> '{a}')::jsonb", "(js -> 1)::jsonb", "js::jsonb", "j::json::jsonb" };
                try w.writeAll(of[src.index(of.len)]);
            },
            else => {
                try operand(src, w, .text, d);
                try w.writeAll("::jsonb");
            },
        },
        .array => switch (src.index(5)) {
            0 => {
                mark(.array);
                try w.writeAll("array[");
                for (0..1 + src.index(4)) |i| {
                    if (i > 0) try w.writeAll(", ");
                    try build(src, w, if (src.index(8) == 0) any else .int, d);
                }
                try w.writeAll(if (src.value(bool)) "]" else "]::int[]");
            },
            1 => {
                try operand(src, w, .array, d);
                const to = [_][]const u8{ "::int[]", "::int8[]", "::numeric(5,1)[]", "::text[]::int[]", "::bool[]", "::int2[]", "::varchar(2)[]" };
                try w.writeAll(to[src.index(to.len)]);
            },
            2 => {
                try operand(src, w, .text, d);
                try w.writeAll(if (src.value(bool)) "::int[]" else "::text[]");
            },
            else => return leaf(src, w, kind),
        },
        .date => switch (src.index(4)) {
            0 => try infix(src, w, &.{ " + ", " - " }, .date, .int, d),
            3 => {
                mark(.formatting);
                try w.writeAll("to_date(");
                try dateInput(src, w);
                try w.writeAll(", ");
                try template(src, w, .parse);
                try w.writeAll(")");
            },
            2 => {
                mark(.constructors);
                if (src.value(bool)) {
                    try w.writeAll("make_date(day => ");
                    try operand(src, w, .int, d);
                    try w.writeAll(", year => ");
                    try operand(src, w, .int, d);
                    try w.writeAll(", month => ");
                    try operand(src, w, .int, d);
                } else {
                    try w.writeAll("make_date(");
                    try build(src, w, .int, d);
                    try w.writeAll(", ");
                    try build(src, w, .int, d);
                    try w.writeAll(", ");
                    try build(src, w, .int, d);
                }
                try w.writeAll(")");
            },
            else => {
                try operand(src, w, .text, d);
                try w.writeAll("::date");
            },
        },
    }
}

/// A template of the formatting functions: a ready one, or pieces of it in a random order.
fn template(src: anytype, w: *std.Io.Writer, which: enum { date_time, number, parse }) std.Io.Writer.Error!void {
    if (src.index(10) == 0) return w.writeAll("t");
    const dch = [_][]const u8{
        "YYYY", "YY",   "Y,YYY", "IYYY", "MM",  "MON", "Month", "DD",   "DDD",  "D",      "ID", "IW",  "WW",  "W",  "Q",  "CC", "J",     "RM",   "HH24", "HH12", "MI", "SS", "SSSS", "MS", "US", "FF3",
        "AM",   "a.m.", "BC",    "A.D.", "DAY", "Dy",  "FMDD",  "FMMM", "DDth", "HH12TH", "TZ", "TZH", "TZM", "OF", "FX", "TM", "\"x\"", "\\\"", "L",
    };
    const num = [_][]const u8{ "9", "99", "999", "0", "09", ".", "D", ",", "G", "S", "MI", "PL", "SG", "PR", "FM", "TH", "th", "V", "V9", "EEEE", "RN", "B", "L", "\"x\"", "x" };
    const seps = [_][]const u8{ "", "", " ", "-", "/", ":", ".", ", ", "x" };
    try w.writeAll("'");
    for (0..1 + src.index(5)) |_| {
        switch (which) {
            .number => try w.writeAll(num[src.index(num.len)]),
            // to_date and to_timestamp read what they print: an input is built the same way
            .date_time, .parse => try w.writeAll(dch[src.index(dch.len)]),
        }
        try w.writeAll(seps[src.index(seps.len)]);
    }
    try w.writeAll("'");
}

/// An input of `to_date`/`to_timestamp` that mostly fits a template.
fn dateInput(src: anytype, w: *std.Io.Writer) std.Io.Writer.Error!void {
    const of = [_][]const u8{
        "'2024-03-05 10:11:12'", "'20240305'", "'5 March 2024'", "'2024 12 31 11 PM'", "'0001-01-01 BC'", "'2024-10-3'", "'1 +01:30'", "'12345-06-07'", "'x'", "''", "t", "'  2024-3-5'", "'2024-III-05'", "'86399'", "'2459000'", "'+0530'",
    };
    try w.writeAll(of[src.index(of.len)]);
}

/// A call of one of the formatting functions, typed `kind`'s value as text.
fn formatCall(src: anytype, w: *std.Io.Writer, d: u8) std.Io.Writer.Error!void {
    mark(.formatting);
    switch (src.index(5)) {
        0 => {
            try w.writeAll("to_char(");
            switch (src.index(5)) {
                0 => try build(src, w, .date, d),
                1 => try build(src, w, .ts, d),
                2 => try w.writeAll(if (src.value(bool)) "iv" else "o"),
                3 => try w.writeAll("m"),
                else => try w.writeAll("interval '1 day 2 hours'"),
            }
            try w.writeAll(", ");
            try template(src, w, .date_time);
            try w.writeAll(")");
        },
        1 => {
            try w.writeAll("to_char(");
            switch (src.index(4)) {
                0 => try build(src, w, .int, d),
                1 => try build(src, w, .num, d),
                2 => try w.writeAll("l"),
                else => try w.writeAll("p"),
            }
            try w.writeAll(", ");
            try template(src, w, .number);
            try w.writeAll(")");
        },
        2 => {
            try w.writeAll("to_number(");
            const of = [_][]const u8{ "'12,345.67'", "'-1'", "'<5>'", "'1-'", "'.5'", "''", "'12345'", "t", "'1,234.5'", "'x'" };
            try w.writeAll(of[src.index(of.len)]);
            try w.writeAll(", ");
            try template(src, w, .number);
            try w.writeAll(")::text");
        },
        3 => {
            try w.writeAll("to_date(");
            try dateInput(src, w);
            try w.writeAll(", ");
            try template(src, w, .parse);
            try w.writeAll(")::text");
        },
        else => {
            try w.writeAll("to_timestamp(");
            try dateInput(src, w);
            try w.writeAll(", ");
            try template(src, w, .parse);
            try w.writeAll(")::text");
        },
    }
}

fn leaf(src: anytype, w: *std.Io.Writer, kind: Kind) std.Io.Writer.Error!void {
    const of: []const []const u8 = switch (kind) {
        .bool => &.{ "b", "true", "false", "null::bool", "o is null" },
        .int => &.{ "s", "i", "l", "0", "1", "-1", "2147483647", "9223372036854775807" },
        .num => &.{ "n", "0.5", "1e30", "0.000001", "99999999999999999999" },
        .text => &.{ "t", "''::text", "'a%'::text", "'2026-02-28'::text", "'17'::text" },
        .date => &.{ "d", "current_date", "date '2024-02-29'" },
        .ts => &.{ "ts", "tz", "now()", "localtimestamp", "timestamptz '2026-03-29 02:30'", "timestamp '2026-10-25 02:30:00.5'", "tm + d" },
        .array => &.{ "ia", "ia", "'{1,2,NULL}'::int[]", "array[i, s]::int[]", "'[0:1]={3,4}'::int4[]", "'{{1,2},{3,4}}'::int[]", "'{}'::int[]", "ta", "'{1,2'::int[]", "'{\"2026-10-25 02:30\"}'::timestamptz[]" },
        .json => &.{ "j", "'{}'::jsonb", "'[1, \"a\", [true]]'::jsonb", "js::jsonb", "'5'::jsonb", "'{\"a\": {\"b\": [1, 2]}}'::jsonb" },
    };
    try w.writeAll(of[src.index(of.len)]);
}

fn operand(src: anytype, w: *std.Io.Writer, kind: Kind, depth: u8) std.Io.Writer.Error!void {
    try w.writeAll("(");
    try build(src, w, kind, depth);
    try w.writeAll(")");
}

fn infix(src: anytype, w: *std.Io.Writer, ops: []const []const u8, a: Kind, b: Kind, depth: u8) std.Io.Writer.Error!void {
    try operand(src, w, a, depth);
    try w.writeAll(ops[src.index(ops.len)]);
    try operand(src, w, b, depth);
}

fn call(src: anytype, w: *std.Io.Writer, name: []const u8, a: Kind, b: Kind, depth: u8) std.Io.Writer.Error!void {
    try w.writeAll(name);
    try build(src, w, a, depth);
    try w.writeAll(", ");
    try build(src, w, b, depth);
    try w.writeAll(")");
}

/// `text` of the same expression again, or the error it ends with.
fn again(gpa: std.mem.Allocator, arena: std.mem.Allocator, text: []const u8, row: pgexpr.Row) !?[]const u8 {
    var e = try pgexpr.compile(gpa, text, &cols, null);
    defer e.deinit(gpa);
    const t = try e.text(arena, row) orelse return null;
    return try arena.dupe(u8, t);
}

/// Whether the text has a regular expression in it (a pattern or a function of them).
fn hasRegex(text: []const u8) bool {
    for ([_][]const u8{ " ~ ", " ~* ", " !~ ", " !~* " }) |op| if (std.mem.find(u8, text, op) != null) return true;
    return std.mem.find(u8, text, "regexp_") != null or std.mem.find(u8, text, "similar") != null or std.mem.find(u8, text, "substring") != null;
}

/// The dimensions tell how many elements there are; an empty array has none.
fn wellFormed(x: anytype) bool {
    if (x.dims.len != x.lower.len or x.dims.len > 6 or (x.dims.len == 0) != (x.items.len == 0)) return false;
    var n: usize = 1;
    for (x.dims) |d| n *= d;
    return x.dims.len == 0 or n == x.items.len;
}

fn same(a: ?[]const u8, b: ?[]const u8) bool {
    return if (a) |x| b != null and std.mem.eql(u8, x, b.?) else b == null;
}

pub fn fuzzExpression(comptime S: type, src: *S, gpa: std.mem.Allocator) anyerror!void {
    var buf: [16 << 10]u8 = undefined;
    // First draw: raw bytes, so a corpus entry is the expression.
    var raw: [200]u8 = undefined;
    const n = src.slice(&raw);
    var text: []const u8 = raw[0..n];
    switch (src.index(6)) {
        0 => mark(.raw),
        1 => {
            var w: std.Io.Writer = .fixed(&buf);
            for (raw[0..@min(n, 40)]) |c| try w.print("{s} ", .{tokens[c % tokens.len]});
            text = w.buffered();
            mark(.tokens);
        },
        else => {
            var w: std.Io.Writer = .fixed(&buf);
            // what does not fit ends in the middle: one more text to refuse
            build(src, &w, @fromBackingInt(@intCast(src.index(8))), @intCast(src.index(5))) catch {};
            text = w.buffered();
            mark(.built);
        },
    }

    var row_buf: [cols.len][12]u8 = undefined;
    var values: [cols.len]?[]const u8 = undefined;
    const raw_row = src.index(8) == 0;
    if (raw_row) mark(.raw_row);
    for (&values, samples, &row_buf) |*v, of, *b| {
        v.* = if (src.index(4) == 0) null else if (raw_row) b[0..src.slice(b)] else of[src.index(of.len)];
    }
    const zone = if (src.index(4) == 0) null else tz.full.find("Europe/Prague").?;
    if (zone == null) mark(.no_zone);
    const row: pgexpr.Row = .{
        .values = &values,
        .today = if (src.value(bool)) src.valueRangeAtMost(i64, -800_000, 3_000_000) else null,
        .now = src.valueRangeAtMost(i64, -2_000_000_000_000_000, 4_000_000_000_000_000),
        .time_zone = zone,
    };

    var diag: pgexpr.Diagnostic = .{};
    var e = pgexpr.compile(gpa, text, &cols, &diag) catch |err| {
        mark(.refused);
        if (err == error.OutOfMemory) return err;
        if (diag.offset > text.len) return error.RefusedOutsideTheText;
        return;
    };
    defer e.deinit(gpa);
    mark(.accepted);
    if (e.columns.len > 0) mark(.reads_columns);
    for (e.columns, 0..) |c, i| if (c >= cols.len or (i > 0 and c <= e.columns[i - 1])) return error.BadColumnList;

    var arena_state: std.heap.ArenaAllocator = .init(gpa);
    defer arena_state.deinit();
    const arena = arena_state.allocator();
    const got = e.value(arena, row);

    // the values of other columns change nothing
    var others = values;
    for (&others, 0..) |*v, i| if (std.mem.findScalar(u32, e.columns, @intCast(i)) == null) {
        v.* = "?";
    };
    const row2: pgexpr.Row = .{ .values = &others, .today = row.today, .now = row.now, .time_zone = row.time_zone };
    const wrapped = try arena.print("( {s}\n)", .{text});

    const v = got catch |err| {
        mark(.failed);
        switch (err) {
            error.OutOfMemory => return err,
            error.DivisionByZero => mark(.division_by_zero),
            error.OutOfRange => mark(.out_of_range),
            error.InvalidText => mark(.invalid_text),
            error.Unsupported => if (hasRegex(text)) mark(.regex_unsupported),
            error.InvalidPattern, error.NegativeLength => {},
        }
        if (again(gpa, arena, wrapped, row2)) |_| return error.FailedOnlyOnce else |err2| {
            if (err2 != err) return error.OtherErrorInParentheses;
        }
        return;
    };
    if (hasRegex(text) and v != .null) mark(.regex_value);
    switch (v) {
        .null => mark(.null_value),
        .bool => mark(.boolean),
        .int, .numeric => mark(.number),
        .text => mark(.text),
        .date => mark(.date),
        .timestamp, .timestamptz, .time, .interval => mark(.temporal),
        .jsonb, .json => mark(.json),
        .array => mark(.array),
    }
    const fits = switch (v) {
        .null => true,
        .bool => e.type == .bool,
        .int => |x| switch (e.type) {
            .int2 => std.math.cast(i16, x) != null,
            .int4 => std.math.cast(i32, x) != null,
            .int8 => true,
            else => false,
        },
        .numeric => |x| e.type == .numeric and x.exponent <= 0,
        .text => e.type == .text or e.type == .other,
        .date => e.type == .date,
        .timestamp => e.type == .timestamp,
        .timestamptz => e.type == .timestamptz,
        .time => |x| e.type == .time and x >= 0 and x <= 86_400_000_000,
        .interval => e.type == .interval,
        .jsonb => e.type == .jsonb,
        .json => e.type == .json,
        .array => |x| e.type.elem() == x.elem and wellFormed(x),
    };
    if (!fits) return error.ValueIsNotOfItsType;

    // without the session's zone a timestamptz has no text
    const shown = eval.print(arena, v, row.time_zone) catch |err| return if (err == error.Unsupported and (v == .timestamptz or v == .array and v.array.elem == .timestamptz) and row.time_zone == null) {} else err;
    if (!same(shown, try again(gpa, arena, wrapped, row2))) return error.DiffersInParentheses;
    if (shown) |s| if (v != .null and e.type != .other) {
        mark(.value);
        const back = try eval.print(arena, try eval.input(arena, s, e.type, row.time_zone), row.time_zone);
        if (!same(shown, back)) return error.ValueDoesNotReadBack;
    };
    const is_null = try arena.print("({s}\n) is null", .{text});
    if (again(gpa, arena, is_null, row)) |t| {
        if ((v == .null) != std.mem.eql(u8, t.?, "t")) return error.IsNullDisagrees;
    } else |err| if (err != error.TooDeep) return err;
    const no = v == .bool and !v.bool;
    if (try e.holds(arena, row) == no) return error.HoldsDisagrees;
    if (try e.isTrue(arena, row) != (v == .bool and v.bool)) return error.IsTrueDisagrees;
}

fn fuzzExpressionSmith(_: void, smith: *testing.Smith) !void {
    try fuzzExpression(testing.Smith, smith, testing.allocator);
}

test "fuzz: any text, any record" {
    try testing.fuzz({}, fuzzExpressionSmith, .{});
}

test "fuzz driver: PGEXPR_FUZZ" {
    try fuzz_driver.runAll(.{.{ fuzzExpression, .{ .prefix = "PGEXPR_FUZZ", .name = "pgexpr-expression" } }});
}

test "fuzz harness: 2000 seeds reach every label" {
    counts = @splat(0);
    for (0..2000) |seed| {
        var prng = std.Random.DefaultPrng.init(seed);
        var rng: fuzz_driver.Rng = .{ .r = prng.random() };
        fuzzExpression(fuzz_driver.Rng, &rng, testing.allocator) catch |e| {
            std.debug.print("seed {d}: {t}\n", .{ seed, e });
            return e;
        };
    }
    for (counts, 0..) |c, i| if (c == 0) {
        std.debug.print("reach: label {t} never hit in 2000 seeds\n", .{@as(Label, @fromBackingInt(@intCast(i)))});
        return error.HarnessDoesNotReach;
    };
}
