#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""Writes src/testdata/vectors.tsv: random expressions of the subset with the
answers of a live PostgreSQL server (the module's oracle).

    PSQL="podman exec -i <container> psql -U <user> -d <db>" \
        python3 -I modules/pgexpr/tools/gen_vectors.py [--seed N] [--count N] [--out FILE]

Only a temporary schema of its own is used and everything is rolled back. A
line is `row <TAB> type <TAB> result <TAB> expression`; a result is `=text`,
`null` or `!SQLSTATE`; rows and columns stand at the head of the file. The
text pg_get_expr prints for a CHECK of the same condition follows its
expression as a line of its own.
"""
import argparse
import os
import random
import re
import shlex
import subprocess

COLUMNS = [
    ("b", "boolean"), ("c", "boolean"), ("s", "smallint"), ("i", "integer"), ("j", "integer"), ("l", "bigint"),
    ("p", "numeric(12,2)"), ("q", "numeric(12,3)"), ("n", "numeric"), ("t", "text"), ("v", "character varying(20)"),
    ("d", "date"), ("e", "date"), ("o", "timestamp with time zone"),
    ("w", "timestamp without time zone"), ("m", "time without time zone"), ("k", "interval"), ("jb", "jsonb"), ("js", "json"),
    ("ia", "integer[]"), ("la", "bigint[]"), ("na", "numeric(8,2)[]"), ("ta", "text[]"), ("va", "character varying(9)[]"), ("da", "date[]"),
    ("za", "timestamp with time zone[]"), ("ja", "jsonb[]"),
]
# The session's time zone: summer time and history before 1970 both matter.
ZONE = os.environ.get("PGEXPR_ZONE", "Europe/Prague")
ROWS = [
    ["t", "f", "3", "7", "-2", "9000000000", "19.90", "2.500", "0.335", "abc", "a_b%", "2026-01-31", "2026-02-28", "2026-01-01 10:00:00+00",
     "2026-03-29 02:30:00", "10:30:00", "1 day 02:00:00", '{"a": 1, "b": [1, 2, "x"], "c": {"d": null}}', '{"a":1, "a":2, "b" : [1,  2]}',
     "{1,2,3}", "{9000000000,1}", "{19.90,2.5}", "{a,b,abc}", "{a_b%,x}", "{2026-01-31}", '{"2026-01-01 10:00:00+00",NULL}', r'{"{\"a\": 1}",5}'],
    [None] * 27,
    ["f", None, "-32768", "-2147483648", "-1", "-9223372036854775808", "-0.01", "0.000", "123456789012345678901234567890.5", "", None, "2024-02-29", None,
     "1900-01-01 00:00:00", "0044-03-15 12:00:00 BC", "24:00:00", "-1 mons +3 days -04:00:00", '[1, "a", null, true, {"a": 2}]', r'[1, "x\u00e9"]',
     "{}", "{NULL}", "{}", '{"",NULL,"NULL"}', "{NULL,ABC}", "{2024-02-29,NULL}", "{}", "{null,NULL}"],
    [None, "t", "0", "0", "5", "1", "9999999999.99", "0.001", "-7.25", " příliš žluťoučký ", "kůň", "0001-01-01", "9999-12-31", "2026-10-25 02:30:00",
     "2024-02-29 23:59:59.999999", "00:00:00", "1 year 2 mons", '"abc"', r'"\u0041"',
     "{{1,2},{3,4}}", "[0:1]={0,1}", "{NULL,0}", r'{" příliš žluťoučký ","a\"b","c\\d"}', "{{kůň},{x}}", "[2:3]={0001-01-01,9999-12-31}",
     '{"2026-10-25 02:30:00+01","2026-10-25 02:30:00+02"}', r'{"\"abc\"","[1, 2]"}'],
    ["t", "t", "32767", "2147483647", "1", "9223372036854775807", "100.00", "33.333", "0.00000000000000000001", "a\\b", "ABC", "2025-12-29", "2025-12-29",
     "2026-03-29 02:30:00", "1970-01-01 00:00:00", "23:59:59.5", "00:00:00.000001", "1.50", " 12.0 ",
     "[-1:1]={2147483647,NULL,1}", "{{{1},{2}},{{3},{4}}}", "{100,33.33,100}", '{"a b","{x}","a,b"}', '{ABC,"null"}', "{2025-12-29}", "{1970-01-01}", '{"1.50"}'],
    ["f", "f", None, "12", "0", None, "0.50", "-1.005", "10000", "aXbXc", "x", "1970-01-01", "2000-12-31", "2026-06-15 12:00:00-04",
     "294276-12-31 23:59:59", "12:00:00", "36:00:00", "{}", "null",
     "{12,12,0}", "{NULL,NULL}", None, "{aXbXc}", '{x,""}', "{}", '{"294276-12-31 23:59:59+00","4714-11-24 00:00:00+00 BC"}', "{}"],
]
INTS = ["0", "1", "2", "3", "7", "10", "100", "32768", "2147483647", "2147483648", "9223372036854775807"]
NUMS = ["0.5", "1.0", "2.50", "0.335", ".1", "3.", "1e3", "1.5e-3", "12345678901234567890", "0.00", "99.995"]
TEXTS = ["''", "'abc'", "'a'", "'x'", "'1'", "'kůň'", "' a '", "'it''s'", "E'a\\\\b'", "'ABC'", "'12.50'", "'true'", "'ŽLUŤ'", "'ΑΣ'"]
ESCAPES = ["'!'", "''", "'\\'", "'ř'", "'%'", "'_'", "'ab'"]
PATTERNS = ["'a%'", "'%b%'", "'_bc'", "'%'", "''", "'a\\_b%'", "'%X%X_'", "'a__'", "'k_ň'", "'%\\\\b'", "'abc'", "'a%c'", "'b\\'"]
DATES = ["'2026-01-31'::date", "DATE '2024-02-29'", "CAST('2000-01-01' AS date)"]
TSS = ["'2026-03-29 02:30'::timestamp", "TIMESTAMP '2024-02-29 12:00:00.5'", "'0001-01-01 00:00:00 BC'::timestamp", "timestamp without time zone '2026-01-31 23:00'"]
TZS = ["'2026-07-15 12:00 Europe/Prague'::timestamptz", "timestamptz '2026-03-29 02:30 America/New_York'", "'1890-01-01 12:00 Asia/Tokyo'::timestamptz",
       "'2026-10-25 02:30:00'::timestamptz", "'2026-01-01 00:00:00+05:30'::timestamptz", "timestamptz '1950-06-01 12:00'", "TIMESTAMP WITH TIME ZONE '2026-03-29 01:59:59.999999+00'",
       "'2026-03-29 02:30'::timestamp with time zone"]
TIMES = ["time '10:00'", "'23:59:59.999999'::time", "'24:00:00'::time", "TIME WITHOUT TIME ZONE '00:00:01'"]
IVS = ["interval '1 day ago'", "'@ 1 day 2 hours ago'::interval", "interval 'P1Y2M3DT4H5M6S'", "'P0001-02-03T04:05:06'::interval", "interval 'PT1.5H'", "interval '1 day'", "'1 mon'::interval", "interval '-1 day +02:00'", "interval '90 minutes'", "interval '1 year 2 mons 3 days 04:05:06.789'", "'25:00:00'::interval",
       "interval '0.5 seconds'", "interval '7 days'", "interval '1 hour'", "'-1 week'::interval"]


# Formatting templates (to_char, to_date, to_timestamp, to_number). Left out: TM, L
# and a zone in the input, which are refused (locale and settings).
DCH_KEYS = ["HH24", "HH12", "HH", "MI", "SS", "MS", "US", "SSSS", "SSSSS", "FF1", "FF2", "FF3", "FF4", "FF5", "FF6", "AM", "PM", "am", "pm", "A.M.", "P.M.",
            "Y,YYY", "YYYY", "YYY", "YY", "Y", "IYYY", "IYY", "IY", "I", "BC", "AD", "B.C.", "A.D.", "bc", "ad", "MONTH", "Month", "month", "MON", "Mon", "mon",
            "MM", "DAY", "Day", "day", "DY", "Dy", "dy", "DDD", "IDDD", "DD", "D", "ID", "WW", "IW", "W", "Q", "CC", "J", "RM", "rm"]
DCH_OUT_ONLY = ["TZ", "tz", "TZH", "TZM", "OF"]
DCH_SEPS = [" ", "-", "/", ":", ", ", ".", "", "", ";", "  ", "T", "x"]
NUM_DIGITS = ["9", "0"]
NUM_NUMBERS = ["0", "1", "-1", "7", "12", "-12", "123", "-123", "1234", "-1234", "12345", "0.5", "-0.5", "1.5", "12.5", "-12.5", "123.456", "-123.456", "1234.5678",
               "0.004", "-0.004", "99.95", "999.99", "9999999999", "123456789012345678901234567890.123456789", "0.000000000000000000001234", "100", "3999", "4", "49"]


def late(text, kind):
    """A literal converted while computing, not while the text is read."""
    return f"('{text}' || left(t, 0))::{kind}"


# Where a rule changes: asked over every row. No error may hide in a part the
# server computes ahead of time but never reaches.
EDGES = [
    # the lexer and the precedences
    "i >-1", "i >+1", "i !=-1", "E'it''s' || t", "t || E'a'", "t || i + 1", "t || i - 1", "t || i * 2", "12ab", "* 5", "1.2.3", "i 5",
    "-2147483648", "-9223372036854775808", "- 9223372036854775808", "-(2147483648)", "-i::numeric", "-t", "i & ", "not b and c", "not b = c",
    "b ISNULL", "t NOTNULL", "i < 1 IS NULL = false", "t LIKE 'a%' = ANY (ARRAY[true, false]) IN (true)", "b IS DISTINCT FROM c",
    "b IS DISTINCT FROM c IS NULL", "b IS DISTINCT FROM c ISNULL", "b IS DISTINCT FROM c NOTNULL", "b IS DISTINCT FROM c AND b",
    "i BETWEEN 1 AND 2 LIKE 'a'", "t LIKE 'a' LIKE 'b'", "i BETWEEN 1 AND 2 IN (true)", "i < 1 < 2", "i IS 5",
    # types
    "t = 'abc'", "t <> 'abc'", "coalesce(t, 'x')", "i + '1'", "'1' + i", "d - '2026-01-01'", "'2026-02-01' - d", "b::boolean", "d::date", "i::integer",
    "nullif(i, p)", "nullif('12', i)", "nullif(s, l)", "nullif(l, s)", "p::numeric(1)", "0.5::numeric(1)", "n::numeric(1000)", "p::numeric(0)",
    # PostgreSQL 15: a negative scale rounds to tens, hundreds…; a scale above the precision leaves no digit before the point
    "p::numeric(4,-1)", "p::numeric(3,-2)", "p::numeric(1,-1)", "p::numeric(3,-3)", "n::numeric(40,-5)", "n::numeric(5,-30)", "l::numeric(12,-2)",
    "i::numeric(3,-1)", "i::numeric(2,-5)", "s::numeric(1,-4)", "q::numeric(2,3)", "q::numeric(1,4)", "n::numeric(3,6)", "p::numeric(3,5)",
    "0.5::numeric(1,-1)", "5::numeric(1,-1)", "15::numeric(1,-1)", "95::numeric(1,-1)", "-15::numeric(1,-1)", "1234.5678::numeric(3,-1)",
    "99999::numeric(2,-3)", "99500::numeric(2,-3)", "0::numeric(2,-3)", "0.0004::numeric(2,5)", "0.00012::numeric(2,5)", "0.000124::numeric(2,5)",
    "0.0001::numeric(1,5)", "-0.00012::numeric(2,5)", "0.000995::numeric(2,5)", "1::numeric(1,1)", "0.5::numeric(1,1)", "0.95::numeric(1,1)",
    "n::numeric(1000,1000)", "p::numeric(1,1000)", "p::numeric(1,-1000)", "p::numeric(1,1001)", "p::numeric(1,-1001)", "p::numeric(5,-0)",
    "p::numeric(5, - 2)", "p::numeric(5,+2)", "p::numeric(-1)", "p::numeric(-1,-1)", "p::numeric(3,--2)", "cast(p as numeric(3,-1))", "p::decimal(3,-1)",
    "p::numeric(4,-1) * 2.5", "p::numeric(3,-2) * 1.5", "p::numeric(4,-1) / 3", "p::numeric(4,-1) - 0.25", "q::numeric(2,3) * 2.5", "q::numeric(2,3) + 1", "n::numeric(40,-5) * 1.25",
    "p::numeric(4,-1) + 1", "round(p::numeric(4,-1), 1)", "p::numeric(4,-1) = 20", "-p::numeric(3,-2)", "coalesce(n::numeric(40,-5), 1)",
    "p::numeric(1001)", "i::int4(3)", "t::text(3)", "t::varchar(3, 2)", "t::varchar(0)", "i = t", "d = t", "b = i", "case when i then 1 end",
    # functions
    "length(i)", "length(b)", "length()", "length(t, t)", "left(i, 1)", "left(t, 9000000000)", "left(t)", "left(t, '2')", "round(p, '1')", "round(t)",
    "round(p, 1.0)", "round(p, l)", "round()", "round(p, 1, 1)", "floor(p, 1)", "abs()", "abs(i, i)", "abs(t)", "mod(i)", "mod(i, 2, 3)", "btrim(i)",
    "btrim(t, t, t)", "trim(from ' a ')", "trim(from t)", "extract(year from t)", "extract(year from '0001-12-31 BC'::date)",
    "extract(year from '0044-03-15 BC'::date)", "length('1e1000'::numeric::text)", "greatest(b, c)", "coalesce()",
    # text functions (2026-12-21)
    "strpos(t, 'b')", "strpos(t, '')", "strpos('', '')", "strpos(v, '%')", "strpos('žluťoučký', 'ou')", "strpos(i, '1')", "strpos(t)",
    "position('b' in t)", "position('' in t)", "position(t in 'xxabc')", "position('a' in 'b' || 'a')", "position('a', t)", "position(1 in t)",
    "substr(t, 2)", "substr(t, 0)", "substr(t, -1, 3)", "substr(t, 2, 0)", "substr(t, 2, -1)", "substr(t, '2')", "substr(t, 2147483647, 10)",
    "substr(t, -2147483648, 2147483647)", "substr(t, 1, 2147483647)", "substr('žluťoučký', 3, 4)", "substr(t, l)", "substr(t, 1, 2, 3)", "substr(i, 1)",
    "substring(t from 2)", "substring(t from 2 for 1)", "substring(t for 2)", "substring(t from -1 for 3)", "substring(t, 2)", "substring(t, 2, 1)",
    "substring(t from 2 for -1)", "substring(t, 1, 2, 3)",
    "substring(t)", "substring(t from j for j)",
    "replace(t, 'b', 'XY')", "replace(t, '', 'x')", "replace(t, 'abc', '')", "replace('aaaa', 'aa', 'b')", "replace('žluť', 'ť', 't')", "replace(t, 'b')",
    "replace(i, '1', '2')", "replace(v, '_', NULL)",
    "starts_with(t, 'ab')", "starts_with(t, '')", "starts_with(t, 'abcd')", "starts_with(v, 'A')", "starts_with(t)", "starts_with(i, '1')",
    # extract and date_trunc of the temporal types (2026-12-21)
    "extract(second from w)", "extract(epoch from w)", "extract(epoch from o)", "extract(hour from o)", "extract(day from o)", "extract(minute from m)",
    "extract(milliseconds from m)", "extract(microseconds from w)", "extract(epoch from m)", "extract(hour from m)", "extract(year from '10:00'::time)",
    "extract(hour from '2026-01-01'::date)", "extract(epoch from d)", "extract(week from d)", "extract(isoyear from d)", "extract(week from '2021-01-03'::date)",
    "extract(isoyear from '2021-01-03'::date)", "extract(isoyear from '0001-01-01'::date)", "extract(week from '0001-01-01 BC'::date)",
    "extract(epoch from k)", "extract(day from k)", "extract(hour from k)", "extract(second from k)", "extract(dow from interval '1 day')", "extract(week from interval '1 day')",
    "extract(epoch from interval '1 year')", "extract(epoch from interval '-1 year -1 mon')", "extract(quarter from interval '-5 mons')",
    "extract(quarter from interval '11 mons')", "extract(month from interval '-14 mons')", "extract(year from interval '-14 mons')",
    "extract(hour from interval '-1 day -25:30:00.5')", "extract(second from interval '-00:00:01.25')", "extract(minute from interval '100:59:00')",
    "extract(hour from '24:00'::time)", "extract(second from '23:59:59.999999'::time)", "extract(year from '0044-03-15 10:00 BC'::timestamp)",
    "extract(hour from '2026-03-29 02:30'::timestamptz)", "extract(hour from '2026-10-25 02:30:00+01'::timestamptz)", "extract(EPOCH from w)",
    "extract('hour' from w)", "extract(dow from w)", "extract(doy from o)", 
    "date_trunc('day', o)", "date_trunc('hour', o)", "date_trunc('minute', o)", "date_trunc('week', w)", "date_trunc('quarter', w)", "date_trunc('Month', w)",
    "date_trunc('year', d)", "date_trunc('day', d)", "date_trunc('second', w)", "date_trunc('milliseconds', '2026-01-01 10:00:00.123456'::timestamp)",
    "date_trunc('microseconds', w)", "date_trunc('day', '2026-03-29 12:00'::timestamptz)", "date_trunc('hour', '2026-10-25 02:30:00+01'::timestamptz)",
    "date_trunc('hour', '2026-10-25 02:30:00+02'::timestamptz)", "date_trunc('day', '2026-10-25 02:30:00+01'::timestamptz)",
    "date_trunc('week', '0001-01-03 BC'::timestamp)", "date_trunc('foo', timestamp '2026-01-01')", "date_trunc('day', i)", "date_trunc('day')",
    "date_trunc('year', '4714-11-24 BC'::timestamp)", "date_trunc('week', '4714-11-24 00:00 BC'::timestamp)",
    # interval times a number, age, justify (2026-12-21)
    "k * 2", "2 * k", "k * 1.5", "k / 2", "k / 3", "k / 0", "k / 0.0", "k * 0.5", "k * -1", "k * i", "k * p", "k / q", "s * k", "k * l",
    "interval '1 mon' * 0.5", "interval '1 mon' / 3", "interval '1 mon' * 1.1", "interval '1 day' * 1.5", "interval '1 day' / 7",
    "interval '1 mon 1 day 1 hour' * 0.333", "interval '-1 mon -1 day' / 7", "interval '1 year' / 12", "interval '29 days 23:59:59' * 1.03",
    "interval '1 mon' * 2147483647", "interval '1 day' * 2147483648", "interval '1 hour' * 1e15", "interval '1 hour' * 1e400",
    "interval '1 hour' * 1e-400", "interval '0.000001 sec' * 0.5", "interval '0.000003 sec' * 0.5", "interval '0.000001 sec' / 3", "k / k", "2 / k",
    "m * 2", "d * 2", "age(w, '2000-01-01'::timestamp)", "age(o, '2000-01-01 00:00+00'::timestamptz)", "age(d, e)", "age(e, d)", "age(w, d)",
    "age(o, w)", "age('2026-03-31'::timestamp, '2026-02-28 12:00'::timestamp)", "age('2026-02-28 12:00'::timestamp, '2026-03-31'::timestamp)",
    "age('2024-03-01'::date, '2024-01-31'::date)", "age('2024-01-31'::date, '2024-03-01'::date)", "age('2026-03-29 03:00'::timestamptz, '2026-03-28 03:00'::timestamptz)",
    "age('0001-01-01 BC'::timestamp, '0002-03-01 BC'::timestamp)", "age(w, w)", "age(i, i)", "age('2026-01-01', w)",
    "justify_days(k)", "justify_hours(k)", "justify_interval(k)", "justify_days(interval '65 days -1 hour')", "justify_days(interval '1 mon -40 days')",
    "justify_days(interval '-1 mon 40 days')", "justify_hours(interval '1 day -50 hours')", "justify_hours(interval '-1 day 50:00')",
    "justify_interval(interval '1 mon -1 hour')", "justify_interval(interval '-1 mon 1 hour')", "justify_interval(interval '1 mon -31 days 25:00')",
    "justify_days(interval '2147483647 mons 30 days')", "justify_hours(m)", "justify_days(i)", "justify_interval('25 hours')",
    # the rest of the temporal types (2026-12-22): the other fields of extract
    "extract(century from d)", "extract(century from e)", "extract(century from o)", "extract(century from w)", "extract(millennium from w)", "extract(decade from w)",
    "extract(julian from d)", "extract(julian from w)", "extract(julian from o)", "extract(century from k)", "extract(decade from k)", "extract(millennium from k)",
    "extract(century from '0001-12-31 BC'::date)", "extract(century from '0100-01-01 BC'::date)", "extract(century from '0101-01-01 BC'::date)",
    "extract(century from '0100-12-31'::date)", "extract(century from '0101-01-01'::date)", "extract(century from '2000-12-31'::date)", "extract(century from '2001-01-01'::date)",
    "extract(millennium from '2000-12-31'::date)", "extract(millennium from '2001-01-01'::date)", "extract(millennium from '0001-01-01 BC'::date)",
    "extract(millennium from '1000-01-01 BC'::date)", "extract(millennium from '1001-01-01 BC'::date)", "extract(decade from '0001-01-01 BC'::date)",
    "extract(decade from '0010-12-31 BC'::date)", "extract(decade from '0011-01-01 BC'::date)", "extract(decade from '2029-12-31'::date)",
    "extract(decade from '2030-01-01'::date)", "extract(decade from '0009-12-31'::date)", "extract(decade from '0010-01-01'::date)",
    "extract(julian from '4714-11-24 BC'::date)", "extract(julian from '5874897-12-31'::date)", "extract(julian from '1970-01-01'::date)", "extract(julian from '0001-01-01'::date)",
    "extract(julian from '2026-07-15 00:00:00'::timestamp)", "extract(julian from '2026-07-15 00:00:00.000001'::timestamp)",
    "extract(julian from '2026-07-15 23:59:59.999999'::timestamp)", "extract(julian from '2026-07-15 12:00'::timestamp)",
    "extract(julian from '2026-07-15 07:13:11.123456'::timestamp)", "extract(julian from '0044-03-15 12:00 BC'::timestamp)",
    "extract(julian from '4714-11-24 00:00 BC'::timestamp)", "extract(julian from '294276-12-31 23:59:59.999999'::timestamp)",
    "extract(julian from '2026-03-29 02:30'::timestamptz)", "extract(julian from '2026-10-25 02:30:00+01'::timestamptz)", "extract(century from '4714-11-24 BC'::timestamp)",
    "extract(century from interval '250 years')", "extract(century from interval '-250 years')", "extract(century from interval '99 years')",
    "extract(century from interval '-100 years')", "extract(decade from interval '-25 years')", "extract(decade from interval '9 years')",
    "extract(millennium from interval '2500 years')", "extract(millennium from interval '-1999 years')", "extract(millennium from interval '178956970 years')",
    "extract(century from '10:00'::time)",
    
    "extract(timezone from o)", "extract(timezone_hour from o)", "extract(timezone_minute from o)",
    "extract(timezone from '2026-07-15 12:00'::timestamptz)", "extract(timezone from '2026-01-15 12:00'::timestamptz)",
    "extract(timezone from '1890-01-01 12:00'::timestamptz)", "extract(timezone_minute from '1890-01-01 12:00'::timestamptz)",
    "extract(timezone_hour from '2026-07-15 12:00'::timestamptz)", "extract(timezone from '2026-07-15 12:00:00+05:30'::timestamptz)",
    "extract(timezone from '2026-07-15 12:00 Asia/Kolkata'::timestamptz)", "extract(timezone_minute from '2026-07-15 12:00 America/St_Johns'::timestamptz)",
    "extract(timezone from '1900-01-01 12:00 America/St_Johns'::timestamptz)", "extract(timezone from '2026-03-29 02:30'::timestamptz)",
    "extract(timezone from '2026-10-25 02:30'::timestamptz)", "extract(timezone from date_trunc('day', o))", 
    # date_trunc of the long units, of an interval, and with a zone
    "date_trunc('millennium', w)", "date_trunc('century', w)", "date_trunc('decade', w)", "date_trunc('millennium', o)", "date_trunc('century', o)", "date_trunc('decade', o)",
    "date_trunc('millennium', '2026-07-15 12:34:56'::timestamp)", "date_trunc('millennium', '2001-07-15 12:34:56'::timestamp)",
    "date_trunc('millennium', '2000-07-15 12:34:56'::timestamp)", "date_trunc('century', '2000-07-15 12:34:56'::timestamp)",
    "date_trunc('century', '2001-01-01 00:00:00'::timestamp)", "date_trunc('century', '0001-07-15 12:34:56 BC'::timestamp)",
    "date_trunc('century', '0100-07-15 12:34:56 BC'::timestamp)", "date_trunc('century', '0101-07-15 12:34:56 BC'::timestamp)",
    "date_trunc('millennium', '0001-07-15 12:34:56 BC'::timestamp)", "date_trunc('millennium', '1001-07-15 12:34:56 BC'::timestamp)",
    "date_trunc('millennium', '4714-11-24 00:00 BC'::timestamp)", "date_trunc('century', '4714-11-24 00:00 BC'::timestamp)",
    "date_trunc('decade', '2026-07-15 12:34:56'::timestamp)", "date_trunc('decade', '0001-07-15 BC'::timestamp)", "date_trunc('decade', '0011-07-15 BC'::timestamp)",
    "date_trunc('decade', '0009-07-15'::timestamp)", "date_trunc('decade', '2030-01-01'::timestamp)", "date_trunc('decade', '2029-12-31 23:59:59'::timestamp)",
    "date_trunc('century', '2026-07-15 12:34:56'::timestamptz)", "date_trunc('millennium', '2026-07-15 12:34:56'::timestamptz)",
    "date_trunc('century', '1890-07-15 12:34:56'::timestamptz)", "date_trunc('decade', '2026-03-29 12:00'::timestamptz)", "date_trunc('century', d)", "date_trunc('decade', e)",
    "date_trunc('hour', '1 year 2 mons 3 days 04:05:06.789'::interval)", "date_trunc('day', '1 year 2 mons 3 days 04:05:06.789'::interval)",
    "date_trunc('month', '1 year 2 mons 3 days 04:05:06.789'::interval)", "date_trunc('quarter', '1 year 5 mons 3 days 04:05:06.789'::interval)",
    "date_trunc('quarter', '-1 year -5 mons 3 days 04:05:06.789'::interval)", "date_trunc('year', '-1 year -5 mons 3 days 04:05:06.789'::interval)",
    "date_trunc('week', '1 year 5 mons 10 days'::interval)", "date_trunc('decade', '25 years 5 mons 10 days'::interval)",
    "date_trunc('century', '125 years 5 mons 10 days'::interval)", "date_trunc('millennium', '2125 years 5 mons 10 days'::interval)",
    "date_trunc('microseconds', '1 day 00:00:00.123456'::interval)", "date_trunc('milliseconds', '1 day -00:00:00.123456'::interval)",
    "date_trunc('second', '-1 day -00:00:01.123456'::interval)", "date_trunc('minute', '-1 day -00:01:01.123456'::interval)",
    "date_trunc('hour', '-100:01:01.123456'::interval)", "date_trunc('day', '-100:01:01.123456'::interval)", "date_trunc('hour', '1 mon 5 days'::interval)",
    "date_trunc('day', '2147483647 mons'::interval)", "date_trunc('hour', '-2147483648 mons'::interval)", "date_trunc('FOO', '1 mon'::interval)",
    "date_trunc('hour', k)", "date_trunc('day', k)", "date_trunc('month', k)", "date_trunc('year', k)", "date_trunc('minute', k)",
    "date_trunc('milliseconds', k)", "date_trunc('second', k)", "date_trunc('quarter', k)", "date_trunc('decade', k)", "date_trunc('millennium', k)",
    "date_trunc('day', m)", "date_trunc('hour', m::interval)",
    "date_trunc('hour', '2026-07-15 12:34:56'::timestamptz, 'Europe/Prague')", "date_trunc('day', '2026-07-15 12:34:56'::timestamptz, 'America/New_York')",
    "date_trunc('day', '2026-07-15 02:34:56'::timestamptz, 'America/New_York')", "date_trunc('day', '2026-03-29 12:34:56'::timestamptz, 'Pacific/Auckland')",
    "date_trunc('hour', '2026-10-25 02:30:00+01'::timestamptz, 'Europe/Prague')", "date_trunc('hour', '2026-10-25 02:30:00+02'::timestamptz, 'Europe/Prague')",
    "date_trunc('hour', '2026-10-25 02:30:00+02'::timestamptz, 'America/St_Johns')", "date_trunc('minute', '2026-10-25 02:30:00+02'::timestamptz, 'Asia/Kolkata')",
    "date_trunc('day', '2026-10-25 02:30:00+02'::timestamptz, 'UTC')", "date_trunc('day', '2026-10-25 02:30:00+02'::timestamptz, 'utc')",
    "date_trunc('day', '2026-10-25 02:30:00'::timestamp, 'UTC')", "date_trunc('day', '2026-10-25 02:30:00+02'::timestamptz, 'Nowhere/City')",
    "date_trunc('day', '2026-10-25 02:30:00+02'::timestamptz, NULL)", "date_trunc('day', '2026-10-25 02:30:00+02'::timestamptz, 'Etc/GMT+5')",
    "date_trunc('week', '2026-03-29 12:34:56'::timestamptz, 'Europe/Prague')", "date_trunc('month', '2026-03-31 23:34:56+00'::timestamptz, 'Europe/Prague')",
    "date_trunc('day', '2026-03-29 12:00'::timestamptz, 'America/Sao_Paulo')", "date_trunc('day', '1890-03-29 12:00'::timestamptz, 'Europe/Prague')",
    "date_trunc('day', '2026-03-29'::date, 'UTC')", "date_trunc('day', '2026-03-29', 'UTC')", "date_trunc('day', '2026-03-29 12:00+00', 'UTC')",
    "date_trunc('day', '2026-03-29 12:00'::timestamptz, 'Asia/Tehran')", "date_trunc('day', o, 'Europe/Prague')", "date_trunc('day', o, 'Asia/Tokyo')",
    "date_trunc('day', w, 'Asia/Tokyo')", "date_trunc('hour', d, 'America/New_York')", "date_trunc('century', o, 'Asia/Tokyo')", "date_trunc('day', o, t)", "date_trunc('day', o, '')",
    "date_trunc('day', k, 'UTC')", "date_trunc('day', o, 'UTC', 'UTC')", "date_trunc('day', o, 1)", "date_trunc('week', o, 'Pacific/Auckland')",
    "date_trunc('microseconds', '4714-11-24 00:00 BC'::timestamptz, 'Asia/Tokyo')", "date_trunc('day', '294276-12-31 23:59:59'::timestamptz, 'Asia/Tokyo')",
    "date_trunc('day', '294276-12-31 23:59:59'::timestamptz, 'Pacific/Kiritimati')",
    # AT TIME ZONE and timezone()
    "w at time zone 'UTC'", "w at time zone 'Europe/Prague'", "'2026-03-29 02:30'::timestamp at time zone 'Europe/Prague'",
    "'2026-10-25 02:30'::timestamp at time zone 'Europe/Prague'", "'2026-03-29 02:30'::timestamp at time zone 'America/New_York'",
    "'2026-03-08 02:30'::timestamp at time zone 'America/New_York'", "'2026-11-01 01:30'::timestamp at time zone 'America/New_York'",
    "o at time zone 'America/New_York'", "o at time zone 'Asia/Kolkata'", "o at time zone 'utc'", "o at time zone 'UTC'", "o at time zone 'Z'", "o at time zone 'GMT'",
    "o at time zone 'Etc/GMT-3'", "o at time zone 'Nowhere/City'", "o at time zone ''", "o at time zone NULL", "NULL::timestamp at time zone 'UTC'",
    "o at time zone t", "w at time zone t", "o at time zone interval '3 hours'", "o at time zone interval '-3 hours 30 min'", "o at time zone interval '1 day'",
    "o at time zone interval '1 mon'", "o at time zone interval '24:00:00'", "o at time zone interval '15:59:59'", "o at time zone interval '00:00:00.5'",
    "o at time zone interval '-00:00:00.5'", "o at time zone k", "w at time zone k", "w at time zone interval '3 hours'", "w at time zone interval '-3 hours'",
    "w at time zone interval '00:00:00.5'", "d at time zone 'UTC'", "'2026-03-29'::date at time zone 'America/New_York'", "'2026-07-15 12:00' at time zone 'UTC'",
    "'2026-07-15 12:00+00' at time zone 'UTC'", "w at time zone 'UTC' at time zone 'Asia/Tokyo'", "(w at time zone 'UTC') at time zone 'Asia/Tokyo'",
    "timezone('UTC', w)", "timezone('UTC', o)", "timezone(interval '2 hours', o)", "timezone('Asia/Tokyo', '2026-07-15 12:00')", "timezone(t, o)", "timezone(1, o)", 
    "timezone('UTC', i)", "w at time zone 1", "i at time zone 'UTC'", "t at time zone 'UTC'", "k at time zone 'UTC'",
    "'294276-12-31 23:59:59'::timestamp at time zone 'Asia/Tokyo'", "'4713-11-24 00:00 BC'::timestamp at time zone 'Asia/Tokyo'",
    "'4713-11-24 00:00 BC'::timestamp at time zone 'America/New_York'", "'294276-12-31 23:59:59+00'::timestamptz at time zone 'Asia/Tokyo'",
    "'4713-11-24 00:00:00+00 BC'::timestamptz at time zone 'America/New_York'", "'1890-01-01 12:00'::timestamp at time zone 'Europe/Prague'",
    "'1890-01-01 12:00+00'::timestamptz at time zone 'Europe/Prague'", "'2026-07-15 12:00:00.123456'::timestamp at time zone 'Europe/Prague'",
    "'2026-07-15 12:00:00+00'::timestamptz at time zone 'America/Argentina/Buenos_Aires'", "'2026-07-15 12:00:00+00'::timestamptz at time zone 'Australia/Lord_Howe'",
    "'2026-04-05 01:45:00'::timestamp at time zone 'Australia/Lord_Howe'", "'2026-10-04 02:15:00'::timestamp at time zone 'Australia/Lord_Howe'",
    "w at time zone 'UTC' + interval '1 hour'", "w at time zone 'UTC' - w at time zone 'Asia/Tokyo'", "-k at time zone 'UTC'", "w at time zone 'UTC' = o",
    "w at time zone 'UTC' > w at time zone 'Asia/Tokyo' AND b", "w at time zone 'U' || 'TC'", "i + 1 at time zone 'UTC'", "w + interval '1 day' at time zone 'UTC'",
    "w at time zone 'UTC' at time zone", "w at time zone", "w at time", "w at 'UTC'", "extract(hour from o at time zone 'Asia/Tokyo')",
    "date_trunc('day', o at time zone 'Asia/Tokyo')", "coalesce(w at time zone 'UTC', o)", "(w at time zone 'UTC')::date", "case when b then w at time zone 'UTC' else o end",
    "o BETWEEN w at time zone 'UTC' AND o", "o BETWEEN o AND w at time zone 'UTC'", "o BETWEEN (w at time zone 'UTC') AND o", "o NOT BETWEEN SYMMETRIC (w at time zone 'UTC') AND w at time zone 'UTC'", "o BETWEEN w at time zone 'UTC' AND w at time zone 'UTC'",
    "o BETWEEN CASE WHEN b THEN w at time zone 'UTC' END AND o", "(o BETWEEN o AND o) AND w at time zone 'UTC' = o", "o BETWEEN - interval '1 day' + o AND o",
    # a zone inside a literal
    "'2026-07-15 12:00 Europe/Prague'::timestamptz", "'2026-07-15 12:00 America/New_York'::timestamptz", "'2026-03-29 02:30 Europe/Prague'::timestamptz",
    "'2026-10-25 02:30 Europe/Prague'::timestamptz", "'2026-07-15 12:00:00.5 Asia/Kolkata'::timestamptz", "'2026-07-15 12:00 Europe/Prague BC'::timestamptz",
    "'0044-03-15 12:00 Europe/Prague BC'::timestamptz", "'2026-07-15 12:00 Nowhere/City'::timestamptz", "'2026-07-15 12:00 UTC'::timestamptz", "'2026-07-15 12:00 utc'::timestamptz",
    "'2026-07-15 12:00 Z'::timestamptz", "'2026-07-15 12:00Z'::timestamptz", "'2026-07-15 12:00 GMT'::timestamptz", "'2026-07-15 12:00 Etc/GMT+5'::timestamptz",
    "'2026-07-15 Europe/Prague'::timestamptz", "'2026-07-15T12:00 Europe/Prague'::timestamptz",
    "'1890-01-01 12:00 Asia/Tokyo'::timestamptz", "'294276-12-31 23:59:59 Asia/Tokyo'::timestamptz",
    "'294276-12-31 23:59:59 America/New_York'::timestamptz", "'4713-11-24 00:00 BC Asia/Tokyo'::timestamptz", "'2026-07-15 12:00 Europe/Prague'::timestamp",
    "'2026-07-15 12:00 Nowhere/City'::timestamp", "'2026-07-15 12:00 America/New_York'::timestamp", "'2026-07-15 12:00 Asia/Kolkata'::timestamptz",
    "'2026-07-15 12:00:00 Australia/Lord_Howe'::timestamptz", "'2026-04-05 01:45:00 Australia/Lord_Howe'::timestamptz", "'2026-04-05 01:15:00 Australia/Lord_Howe'::timestamptz",
    "'2026-10-04 02:15:00 Australia/Lord_Howe'::timestamptz", "'2026-07-15 12:00 Europe/Prague'::timestamptz = o", "'2026-07-15 12:00 Europe/Prague'::timestamptz - o",
    "o < '2026-07-15 12:00 America/New_York'", "o = '2026-01-01 10:00:00 Europe/London'", "'1900-01-01 00:00 America/St_Johns'::timestamptz",
    *[late(x, "timestamptz") for x in ("2026-07-15 12:00 Europe/Prague", "2026-07-15 12:00 Nowhere/City", "2026-03-29 02:30 America/New_York", "2026-07-15 Asia/Tokyo")],
    *[late(x, "timestamp") for x in ("2026-07-15 12:00 Europe/Prague", "2026-07-15 12:00 Nowhere/City")],
    # intervals written with @, ago, ISO 8601
    "interval '1 day ago'", "interval '1 day 2 hours ago'", "interval '1 day ago ago'", "interval 'ago'", "interval '1 day -2 hours ago'", "interval '@ 1 day'",
    "interval '@ 1 day 2 hours ago'", "interval '@1 day'", "interval '@ 1 day @ 2 hours'", "interval '@'", "interval '@ ago'", "interval '1 day 02:00:00 ago'",
    "interval '-02:00:00 ago'", "interval '1.5 days ago'", "interval '1 year 2 mons ago'", "interval '1 hour ago 2 minutes'", "interval '1 year 2 mons 3 days 04:05:06.7 ago'",
    "interval '1 day AGO'", "interval '-1 day ago'", "interval '2147483647 days ago'", "interval '-2147483648 days ago'", "interval '1 week ago'",
    "interval '@ 1 mon ago'", "interval '1 sec ago'", "interval '100:00:00 ago'",
    "interval 'P1Y2M3DT4H5M6S'", "interval 'P1Y'", "interval 'P1M'", "interval 'P1W'", "interval 'P1W2D'", "interval 'P2D1W'", "interval 'PT1M'", "interval 'PT1H30M'",
    "interval 'PT0.5S'", "interval 'PT1.234567S'", "interval 'P-1Y-2M'", "interval 'P1Y-2M'", "interval 'PT-1H'", "interval 'P1.5M'", "interval 'P1.5D'",
    "interval 'PT1.5H'", "interval 'PT1.5M'", "interval 'P1Y2M3D'", "interval 'P1D1D'", "interval 'P'", "interval 'PT'", 
    "interval 'P0001-02-03T04:05:06'", "interval 'P0001-02-03'", "interval 'P0001-02-03T04:05:06.5'", "interval 'P0001-02-03T04:05'", 
    "interval 'P1-2-3T4:5:6'", "interval 'P0001-14-03T04:05:06'", "interval 'P0001-02-31T04:05:06'", "interval 'P0001-02-03T25:05:06'",
    "interval 'P0001-02-03T04:60:06'", "interval 'P-0001-02-03T04:05:06'", "interval 'P1Y2M3DT4H5M6S ago'", "interval 'P2147483647Y'",
    "interval 'P1Y2M3DT4H5M6.789S'", "interval 'P1YT1H'", "interval 'PT1H1H'", "interval 'P1DT'", "interval 'P 1Y'", "interval 'P1Y2W3D'", "interval 'PT36H'",
    "interval 'P400D'", "interval 'P1.5W'", "interval 'P1Y1Y'", "interval 'P0.3M'", "interval 'P2147483647M'", "interval 'P-2147483648M'", "interval 'P1X'", "interval 'PT1D'",
    "interval 'P1H'", "interval 'P1MT1M'", "interval 'PT1M1S'", "interval 'PTT1M'", "interval 'P1Y2M3DT4H5M6S' + w", "w + interval 'P1M'", "k = interval 'P1DT02:00:00'",
    "interval 'P1D' * 2", "interval 'PT1H' / 3", "date_trunc('hour', interval 'P1DT5H30M')", "extract(hour from interval 'P1DT5H30M')", "interval 'P1D' < interval '1 day ago'",
    # age of one timestamp: from CURRENT_DATE
    "age(w)", "age(o)", "age(d)", "age(e)", "age('2026-01-01'::timestamp)", "age('2026-01-01 12:30:15.5'::timestamp)", "age('2026-01-01 12:30:15.5'::timestamptz)",
    "age('2026-12-22'::timestamp)", "age('2026-12-21 23:59:59'::timestamp)", "age('2026-12-23'::timestamp)", "age('2027-03-31 10:00'::timestamp)", "age('1900-01-01'::timestamp)",
    "age('0044-03-15 BC'::timestamp)", "age('2000-02-29'::date)", "age('2026-01-31'::date)", "age('2026-03-31'::timestamp)", "age(m)", "age(k)", "age(i)", "age('2026-01-01')", "age()",
    "age(w, w)", "age(w) = age(current_date::timestamp, w)", "age(o) = age(current_date::timestamptz, o)", "age(d) = age(d::timestamptz)", "age(w) + interval '1 day'",
    "extract(year from age(w))", "age('2026-07-15 12:00 America/New_York'::timestamptz)",
    # BETWEEN SYMMETRIC (2026-12-21): bounds in either order, NULL bounds, NOT, the other bound read twice
    "i BETWEEN SYMMETRIC 1 AND 10", "i BETWEEN SYMMETRIC 10 AND 1", "i NOT BETWEEN SYMMETRIC 10 AND 1", "i NOT BETWEEN SYMMETRIC 1 AND 10",
    "i BETWEEN SYMMETRIC 5 AND 5", "i NOT BETWEEN SYMMETRIC 5 AND 5", "i BETWEEN SYMMETRIC NULL AND 5", "i BETWEEN SYMMETRIC 5 AND NULL",
    "i NOT BETWEEN SYMMETRIC NULL AND 5", "i NOT BETWEEN SYMMETRIC 5 AND NULL", "i BETWEEN SYMMETRIC NULL AND NULL",
    "i BETWEEN SYMMETRIC j AND s", "i NOT BETWEEN SYMMETRIC j AND s", "i BETWEEN SYMMETRIC j AND 100", "i BETWEEN SYMMETRIC 100 AND j",
    "i BETWEEN SYMMETRIC l AND i", "s BETWEEN SYMMETRIC 0 AND -5", "s NOT BETWEEN SYMMETRIC 0 AND -5", "p BETWEEN SYMMETRIC 20 AND 0.5",
    "q BETWEEN SYMMETRIC n AND p", "n NOT BETWEEN SYMMETRIC p AND q", "d BETWEEN SYMMETRIC e AND d", "d BETWEEN SYMMETRIC '2026-03-01' AND '2025-01-01'",
    "d NOT BETWEEN SYMMETRIC '2026-03-01' AND '2025-01-01'", "o BETWEEN SYMMETRIC w AND o", "w NOT BETWEEN SYMMETRIC '2026-06-01' AND '2000-01-01'",
    "m BETWEEN SYMMETRIC time '12:00' AND time '01:00'", "k BETWEEN SYMMETRIC interval '1 hour' AND interval '-1 day'",
    "t BETWEEN SYMMETRIC 'b' AND 'a'", "i BETWEEN ASYMMETRIC 10 AND 1", "i NOT BETWEEN ASYMMETRIC 10 AND 1", "i BETWEEN ASYMMETRIC 1 AND 10",
    "i BETWEEN SYMMETRIC 2 AND 1 AND b", "b AND i BETWEEN SYMMETRIC 2 AND 1", "i BETWEEN SYMMETRIC 1 + i AND 3 * j", "i BETWEEN SYMMETRIC i - 1 AND i + 1",
    "i BETWEEN SYMMETRIC 1 AND 10 LIKE 'a'", "i BETWEEN SYMMETRIC 1", "i BETWEEN SYMMETRIC", "i BETWEEN SYMMETRIC ASYMMETRIC 1 AND 2", "i BETWEEN SYMMETRIC 1 AND t",
    "i BETWEEN SYMMETRIC (1 / (i - i)) AND 3", "i BETWEEN SYMMETRIC 3 AND (1 / (i - i))", "i BETWEEN SYMMETRIC 100 AND (1 / (i - i))",
    "(i BETWEEN SYMMETRIC 10 AND 1) IS NULL", "(i BETWEEN SYMMETRIC j AND s) IS NOT TRUE", "NOT i BETWEEN SYMMETRIC 10 AND 1",
    # the bounds themselves (a value equal to either one, in both orders)
    "i BETWEEN SYMMETRIC 7 AND 10", "i BETWEEN SYMMETRIC 10 AND 7", "i BETWEEN SYMMETRIC 1 AND 7", "i BETWEEN SYMMETRIC 7 AND 1",
    "i NOT BETWEEN SYMMETRIC 7 AND 10", "i NOT BETWEEN SYMMETRIC 10 AND 7", "i NOT BETWEEN SYMMETRIC 1 AND 7", "i NOT BETWEEN SYMMETRIC 7 AND 1",
    "i BETWEEN SYMMETRIC 7 AND 7", "i NOT BETWEEN SYMMETRIC 7 AND 7", "j BETWEEN SYMMETRIC 1 AND 5", "j NOT BETWEEN SYMMETRIC 5 AND 1",
    "j NOT BETWEEN SYMMETRIC 1 AND 5", "j BETWEEN SYMMETRIC 5 AND 1",
    # where a list stops
    "i IN (1 / (i - i), abs(7), 3)", "i IN (1 / (i - i), CASE WHEN true THEN 7 END, 3)", "i IN (i, CASE WHEN 1 / (i - i) > 0 THEN 1 END, 3, 4)",
    "i IN (i, CASE WHEN false THEN 1 ELSE 1 / (i - i) END, 3, 4)", "i IN (i, CASE WHEN true THEN 1 / (i - i) END, 3, 4)",
    # LIKE
    "t ILIKE 'A%'", "t NOT ILIKE '%XB%'", "v ~~* 'abc'", "v !~~* 'ABC'", "t ILIKE 'Í%'", "upper(t) || lower(v)", "lower(i)", "upper(b)",
    "lower()", "lower(t, t)", "t LIKE 'a!%' ESCAPE '!'", "v LIKE 'a!_b!%' ESCAPE '!'", "t LIKE 'a' ESCAPE 'ab'", "t LIKE 'a!' ESCAPE '!'",
    "t LIKE t ESCAPE ''", "t ILIKE 'A\\%' ESCAPE ''", "v LIKE 'a_b%' ESCAPE NULL", "like_escape(v, '!')", "like_escape(t, 'ř')", "t LIKE 'a' ESCAPE i",
    "'abc' LIKE 'ab%bc'", "t LIKE '%Xc'", "t LIKE '%bX%c'", "'a_b' LIKE 'a\\_b'", "'abc' LIKE 'a\\_c'", "t LIKE 'abc\\'", "t || 'd' LIKE 'abc\\'",
    # text to value
    *[late(x, "boolean") for x in ("true", "t", "yes", "ye", "on", "o", "1", "false", "fals", "no", "n", "of", "off", "0", " on ", "", "falsee", "2")],
    *[late(x, "integer") for x in ("1.5", "x1", "1-2", "-", " 12 ", "+5", "", "2147483648", "-2147483648")],
    *[late(x, "numeric") for x in ("1.5e2", "1e", ".", "x", "1-2", " 1.50 ")],
    *[late(x, "date") for x in ("1000000-01-01", "0000-01-01", "2026-00-10", "2026-13-10", "2026-01-00", "2026-02-29", "2024-02-29", "4714-11-24 BC",
                                "4714-11-23 BC", "5874897-12-31", "5874898-01-01", "0001-01-01 BC")],
    late("5874897-12-31", "date") + " + 1", late("4714-11-24 BC", "date") + " - 1",
    # timestamps, times, intervals
    "w + interval '1 mon'", "w - interval '1 mon'", "o + interval '1 day'", "o - interval '1 day'", "o + interval '24 hours'", "o + interval '1 mon'",
    "w - '2026-01-01'", "w - '2026-03-29 01:00'", "m - '01:00'", "m - '10:00'", "m + m", "w + '1 hour'", "'1 hour' + w", "o - '2026-01-01 00:00+00'", "o + '1 day'", "m + '1 hour'", "k + '1 hour'", "k - '1 day'",
    "w + 1", "o * 2", "-k", "+k", "-w", "d + m", "m + d", "d - m", "d + k", "d - k", "k + d", "m - m", "m + k", "m - k", "k + m", "w - d", "d - w", "o - w",
    "k - m", "w + m", "m + w", "o - m", "m < k", "k::time", "m - d",
    "w < o", "d < o", "d = w", "w::date", "o::date", "o::time", "w::time", "o::timestamp", "w::timestamptz", "d::timestamptz", "m::interval", "k::time", "w::interval",
    "w::timestamp(0)", "o::timestamptz(0)", "m::time(0)", "k::interval(0)", "w::timestamp(1)", "m::time(7)", "o::text", "w::text", "m::text", "k::text",
    "k = interval '24:00'", "k = interval '1 day'", "k < interval '30 days'",
    "k > '1 mon'", "k = '-1 mons +3 days -04:00:00'", "interval '1 day 1 day'", "interval '1.5 days'", "interval '1.5 hours'", "interval '1 week 1 day'",
    "interval '1 hour 10:00'", "interval '1 second 1 millisecond'", "interval '1.5 seconds 1 millisecond'", "interval '0.33 mon'", "interval '-1.5 weeks'",
    "interval '1.25 minutes'", "interval '2 days -1.5 hours'",
    *[late(x, "timestamp") for x in ("2026-01-01 10:00", "2026-01-01T10:00:00", "2026-01-01", "2026-01-01 24:00:00", "2026-01-01 24:00:01", "2026-01-01 23:59:60",
                                     "2026-01-01 10:00:00+05", "2026-02-30 10:00", "294277-01-01 00:00", "4714-11-23 23:59:59 BC")],
    *[late(x, "timestamptz") for x in ("2026-01-01 10:00", "2026-01-01 10:00Z", "2026-01-01 10:00:00-0230", "2026-01-01 10:00:00+01:30:15",
                                       "2026-01-01 10:00 UTC", "1890-01-01 00:00", "2026-01-01 10:00:00+16")],
    *[late(x, "time") for x in ("10:00", "10:00:00.5", "24:00", "24:00:00.000001", "25:00", "10:60", "10:00:61")],
    *[late(x, "interval") for x in ("1 day", "2 hours 30 minutes", "1 year 2 months", "-1 days +02:00:00", "1 week", "1 mon 1 mon", "10:00", "-00:00:01",
                                    "100:00:00", "1 millisecond", "1.5 milliseconds", "2147483648 days", "178956971 years", "1 days -1 hours", "")],
    # regular expressions (2026-12-22): ~ and its kin, SIMILAR TO, substring with a pattern, regexp_*
    r"t ~ 'b'", r"t ~ '^a'", r"t ~ 'c$'", r"t !~ 'X'", r"t ~* 'x'", r"t !~* 'ABC'", r"v ~* 'KŮŇ'", r"v ~ 'ů'", r"t ~ 'a.c'", r"t ~ '\\'",
    r"t ~ 'a\b'", r"t ~ '\Bb'", r"t ~ 'a\\b'", r"t ~ '^$'", r"t ~ ''", r"t ~ '(?i)ABC'", r"t ~ '(?c)ABC'", r"t ~* '(?c)ABC'", r"t ~ '***=a\b'",
    r"t ~ '***:^a'", r"t ~ '***?'", r"t ~ 'X.X'", r"t ~ 'b|q'", r"t ~ '^(a|b)+$'", r"t ~ '^[abc]{3}$'", r"t ~ '^[a-c]{2,}$'", r"t ~ 'a{,2}'", r"t ~ 'a{'",
    r"t ~ '[^a]'", r"t ~ '[]a]'", r"t ~ '[a-]'", r"t ~ '[\\]'", r"t ~ '\x61'", r"t ~ '\u0062'", r"t ~ '\U00000063'", r"t ~ '\x{62}'", r"'a' ~ '\0141'",
    r"t ~ '\e'", r"t ~ '\cA'", r"t ~ '(?#note)b'", r"t ~ 'b(?#note'", r"t ~ '^a?b'", r"t ~ 'b*'", r"t ~ '^(?:a|ab)(?:c|bcd)$'", r"t ~ 'a{1,1}b'",
    r"t ~ 'a{2}?'", r"t ~ 'a+?b*?'", r"t ~ '(a)'", r"t ~ '(?:)'", r"t ~ 'a|'", r"t ~ '\.'", r"t ~ '\-'", r"t ~ '[.]'", r"t ~ '[\-a]'",
    r"t ~ 'a{256}'", r"t ~ 'a{2,1}'", r"t ~ 'a**'", r"t ~ '*a'", r"t ~ 'a{1}{2}'", r"t ~ '^*'", r"t ~ '('", r"t ~ ')'", r"t ~ '['", r"t ~ 'a\'",
    r"t ~ '\q'", r"t ~ '[z-a]'", r"t ~ '(?z)'", r"t ~ '[[:foo:]]'", r"t ~ '[a-\d]'", r"t ~ '[\y]'", r"t ~ 'a{1'", r"t ~ '\u12'", r"t ~ '[[:alpha:]-z]'",
    r"'ab cd' ~ '\mcd'", r"'ab cd' ~ 'b\M'", r"'ab cd' ~ '\yc'", r"'abcd' ~ 'b\Yc'", r"'ab cd' ~ '[[:<:]]c'", r"'ab cd' ~ 'b[[:>:]]'", r"'' ~ '\y'",
    r"'' ~ '\Y'", r"'a' ~ '^\Y'", r"'a_1' ~ '\ya_1\y'", r"'a-1' ~ '\ya\y'",
    r"'abc123' ~ '^\w+$'", r"'a_1' ~ '^\w+$'", r"'a b' ~ '\s'", r"'abc' ~ '\d'", r"'12' ~ '^\d+$'", r"'12' ~ '^\D'", r"'a-b' ~ '[[:punct:]]'",
    r"'A' ~ '[[:lower:]]'", r"'A' ~* '[[:lower:]]'", r"'5' ~ '[[:alnum:]]'", r"'5' ~ '[[:xdigit:]]'", r"'g' ~ '[[:xdigit:]]'", r"' ' ~ '[[:blank:]]'",
    r"'a' ~ '[[:ascii:]]'", r"'~' ~ '[[:graph:]]'", r"' ' ~ '[[:print:]]'", r"'5' ~ '[^\D]'", r"'a-5' ~ '[\d-]$'", r"'x' ~ '[\W]'", r"'a b' ~ '\S\s\S'",
    r"i::text ~ '^-?\d+$'", r"p::text ~ '^-?\d+\.\d\d$'", r"d::text ~ '^\d{4}-\d\d-\d\d$'", r"i::text ~* '[[:upper:]]'",
    r"'B' ~* '[a-c]'", r"'b' ~* '[A-C]'", r"'Ž' ~* '[ž]'", r"'Ž' ~* 'ž'", r"'ǅ' ~* 'ǅ'", r"'ǅ' ~* '[ǅ]'", r"'ǆ' ~* 'ǅ'", r"'x' ~* '[ǅ-ǅ]'", r"'x' ~* '[a-zǅ]'", r"'Ǆ' ~* '[ǅ-ǆ]'", r"'ß' ~* 'SS'", r"'K' ~* 'k'", r"'k' ~* 'K'",
    r"'abc' ~ NULL", r"NULL ~ 'a'", r"t ~ t", r"t ~ v", r"v ~* t", r"i ~ 'a'", r"t ~ 1", r"t ~ 'a' = true", r"t || 'x' ~ 'cx'", r"not t ~ 'a'",
    r"t ~ 'a' and t !~ 'b'", r"t ~ 'a' is null", r"t ~ 'a' ~ 'b'",
    r"t SIMILAR TO 'a%'", r"t NOT SIMILAR TO '%b%'", r"t SIMILAR TO 'a_c'", r"t SIMILAR TO '(a|x)%'", r"t SIMILAR TO 'a.c'", r"t SIMILAR TO '[a-c]*'",
    r"t SIMILAR TO '%X_X%'", r"v SIMILAR TO 'a!_b!%' ESCAPE '!'", r"v SIMILAR TO 'a\_b\%'", r"t SIMILAR TO 'a\\b'", r"t SIMILAR TO 'a%' ESCAPE ''",
    r"t SIMILAR TO 'a%' ESCAPE NULL", r"t SIMILAR TO 'a' ESCAPE 'ab'", "t SIMILAR TO 'a#\"b#\"c#\"d' ESCAPE '#'", r"t SIMILAR TO 'ab{1,2}c'",
    r"t SIMILAR TO '^abc$'", r"'abc' SIMILAR TO '%[[:digit:]]%'", "t SIMILAR TO 'a#\"b#\"c' ESCAPE '#'", r"t SIMILAR TO t", r"t SIMILAR TO 'a*?b%'",
    r"t SIMILAR TO '[%]%'", r"t SIMILAR TO 'a[\]b'", r"t SIMILAR TO 'ab' ESCAPE 'ř'", r"t SIMILAR 'a%'", r"t SIMILAR TO 'a%' AND true",
    r"similar_to_escape('a%')", "similar_to_escape('a#\"b#\"c', '#')", r"similar_to_escape(t)", r"similar_to_escape(v, '!')", r"similar_to_escape('[a%]_')",
    r"similar_to_escape('a', '')", r"similar_to_escape('x\y.z^$')", r"similar_to_escape('[^]a\]%')", r"similar_to_escape('(a|b)')", r"similar_to_escape(i)",
    r"regexp_like(t, 'B', 'i')", r"regexp_like(t, 'B')", r"regexp_like(t, 'b', 'g')", r"regexp_like(t, 'b', 'z')", r"regexp_like(t, 'b', 'c')",
    r"regexp_like(t, 'a.c', 'q')", r"regexp_like(t, 'B', 'ic')", r"regexp_like(t, 'b', NULL)", r"regexp_like(t)",
    r"substring(t from 'b.')", r"substring(t from 'x')", r"substring(t from '^$')", r"substring(t, 'X.*X')", r"substring('aaxbxb' from 'a+.*?b')",
    r"substring('xyz' from 'y*')", r"substring(t from NULL)",
    "substring(t similar 'a#\"b#\"c' escape '#')", "substring(t similar '%#\"X_#\"%' escape '#')", "substring(t from '%#\"b%#\"%' for '#')",
    r"substring(t similar 'a%' escape '#')", "substring(t similar '%#\"%' escape '#')", "substring(t, '%#\"b#\"%', '#')",
    "substring('abc' similar 'a#\"b#\"c#\"' escape '#')", "substring(t similar '%#\"[a-c]+#\"%' escape '#')", "substring(t similar 'a#\"%#\"' escape '#')",
    "substring(t similar '#\"%#\"c' escape '#')", "substring(t similar '%#\"b' escape '#')", "substring(t similar 'a#\"x#\"%' escape '#')",
    r"substring(t similar 'a%' escape 'ab')", r"substring(t similar 'a%' escape NULL)", r"substring(t similar 'a%')", r"substring(t from 'a' for 2)",
    r"regexp_count(t, 'X')", r"regexp_count(t, '')", r"regexp_count(t, 'a*')", r"regexp_count('aaa', '^a')", r"regexp_count(t, 'x', 2, 'i')",
    r"regexp_count(t, 'b', 0)", r"regexp_count(t, 'b', 1, 'g')", r"regexp_count('abc', '', 4)", r"regexp_count('abc', '', 5)", r"regexp_count(t, '.', 3)",
    r"regexp_count(v, '.')", r"regexp_count(t, 'X', NULL)", r"regexp_count(t, 'X|bX')", r"regexp_count('aaaa', 'aa')", r"regexp_count(t, 'X', 2147483647)",
    r"regexp_instr(t, 'X')", r"regexp_instr(t, 'X', 1, 2)", r"regexp_instr(t, 'X', 1, 2, 1)", r"regexp_instr(t, 'X', 3)", r"regexp_instr(t, 'X', 1, 3)",
    r"regexp_instr(t, 'x', 1, 1, 0, 'i')", r"regexp_instr(t, 'X', 1, 0)", r"regexp_instr(t, 'X', 1, 1, 2)", r"regexp_instr(t, 'X', 1, 1, 0, '', 0)",
    r"regexp_instr(v, 'ň')", r"regexp_instr(t, 'ž')", r"regexp_instr(t, '', 2)", r"regexp_instr(t, 'ť.', 1, 1, 1)", r"regexp_instr(t, 'b', 1, 1, 0, '', -1)",
    r"regexp_substr(t, 'X.')", r"regexp_substr(t, '[a-c]', 1, 3)", r"regexp_substr(t, 'b', 3)", r"regexp_substr(t, 'Z')", r"regexp_substr(t, 'x.', 1, 2, 'i')",
    r"regexp_substr(t, 'ť.')", r"regexp_substr(t, '', 1, 2)", r"regexp_substr(t, 'b', 1, 0)", r"regexp_substr(t, 'b', 1, 1, 'g')", r"regexp_substr(t, 'b', 1, 1, '', 0)",
    r"regexp_replace(t, 'X', '-')", r"regexp_replace(t, 'X', '-', 'g')", r"regexp_replace('baaac', 'a*', '-', 'g')", r"regexp_replace(t, 'b', '[\&]')",
    r"regexp_replace(t, 'b', '\\')", r"regexp_replace(t, 'b', 'a\qb')", r"regexp_replace(t, 'b', 'x\')", r"regexp_replace(t, 'b', '\1')",
    r"regexp_replace(t, 'X', '-', 2)", r"regexp_replace(t, 'X', '-', 1, 2)", r"regexp_replace(t, 'X', '-', 1, 0)", r"regexp_replace(t, 'x', '-', 1, 0, 'i')",
    r"regexp_replace(t, 'X', '-', 0)", r"regexp_replace(t, 'X', '-', 1, -1)", r"regexp_replace(t, '', '-', 'g')", r"regexp_replace(t, 'X', '-', 'gz')",
    r"regexp_replace(t, 'X', NULL)", r"regexp_replace(t, 'X', '-', 'gi')", r"regexp_replace(t, 'ř|ž', '_', 'g')", r"regexp_replace(t, '(b)', '<\&>')",
    r"regexp_replace(t, 'X', '-', '1')", r"regexp_replace(t, 'X', '-', 3, 1)", r"regexp_replace(t, 'X', '-', 1, 5)", r"regexp_replace(t, '^', '>', 'g')",
    "similar_to_escape('[#\"]a', '#')", r"similar_to_escape('[a\]b', '#')", r"similar_to_escape('[[:digit:]%]')", r"'aa{' ~ 'a*{'", r"'b1' ~ '^\u00621$'",
    r"'-' ~ '[-a]'", r"'a' ~ '[a-a]'", r"'A' ~ '[a]'", r"'B' ~ '[a-c]'", r"'abc' ~ '***='", r"'abc' ~ '(?q).'", r"'a.c' ~ '(?q).'", r"'ž5' ~ '[[:xdigit:]]'",
    r"'a' ~* '[[:upper:]]'", r"regexp_substr('aab', 'a+b*?')", r"t ~ '{1}a'", r"t ~ '(?i'", r"t ~ 'a{12345678901}'", r"'ž' ~ '\ž'", r"E'a\nb' ~ 'a.b'",
    r"t ~ lower('ABC')", r"t ~ upper(t)", "substring(t similar '%*#\"a#\"' escape '#')",
    "substring('žlutý' similar '%#\"%#\"_' escape '#')", "substring('žýž' similar '_#\"%#\"' escape '#')", r"'x' ~ '[^a-zc]'", r"'a' ~ '(?i.a'", r"t ~ 'a*{2}'", r"t ~ 'a{2x'", r"t ~ 'a{2,3x'",
    # no edge with a raw U+10FFFF in a literal: it is lost between psql and this file (the
    # expression comes back without it while the answer was computed with it); written as
    # an E'' escape the expression stays ASCII, and the raw character is a unit test
    r"'a' ~ 'a{0001}'", r"'aa' ~ '^a{0002}$'", r"t ~ 'a{2550}'", r"'!' ~ '\ca'", r"E'\x01' ~ '\ca'", r"E'a\x07' ~ 'a\007'", r"E'\x018' ~ '^\018$'",
    r"E'\U0010FFFF' ~ '[^\x01-\x10FFFE]'", r"E'\U0010FFFF' ~ '[^\x01-\x10FFFF]'",
    r"regexp_replace(t, '$', '<', 'g')", r"regexp_replace(t, 'b', '\&\&', 'g')", r"regexp_replace(t, '.', '\0', 'g')", r"regexp_replace(t)",
    # E'' escapes as the server's lexer reads them (scan.l, states xe and xeu); a value
    # with a control character is compared, not printed, so that the line stays whole;
    # a bare literal is the server's `unknown`, so a value is concatenated to a text
    r"'' || E'\x41\x4A'", r"'' || E'\x411'", r"E'\x4g' = E'\004g'", r"length(E'\x4g')", r"'' || E'\xg'", r"E'\x7f' = E'\177'", r"'' || E'\101\1012'", r"'' || E'\501'",
    r"E'\777'", r"E'\400'", r"E'a\400b'", r"E'\0'", r"E'\x00'", r"E'a\0b'", r"E'\18' = E'\x018'", r"length(E'\18')", r"'' || E'\xc5\xbe'",
    r"'' || E'\305\276'", r"E'\xc5'", r"E'\xc5a'", r"E'\x80'", r"E'\xed\xa0\x80'", r"E'\xf4\x90\x80\x80'", r"E'\xf4\x8f\xbf\xbf' = E'\U0010FFFF'",
    r"'' || E'\u017e\U0001F600'", r"E'\uD83D\uDE00' = E'\U0001F600'", r"E'\uD83D\U0000DE00' = E'\U0001F600'", r"E'\U0000D83D\uDE00' = E'\U0001F600'",
    r"E'\uD800\uDC00' = E'\U00010000'", r"E'\uD7FF\uE000' = E'\xed\x9f\xbf\xee\x80\x80'", r"E'\u00015' = E'\0015'", r"E'\uD83D'", r"E'\uD83Dx'",
    r"E'\uD83D\x41'", r"E'\uDE00'", r"E'\uD83D\uD83D'", r"E'\U00110000'", r"E'\u0000'", r"E'\UFFFFFFFF'", r"E'\uD83D\U0001F600'",
    r"E'\uDBFF\uE000'", r"E'\uDC00'", r"E'\uDFFF'", r"E'\uD83DxuDE00'", r"E'\u12'", r"E'\u'", r"E'\U0001F60'", r"E'\uD83D\u12'", r"E'\uD83D''x'", r"E'\b\f\r\t\v' = E'\010\014\015\011\013'",
    r"length(E'\b\f\n\r\t\v')", r"'' || E'\q\8\'\\'", r"'' || E'\ž'", r"t || E'\x41\u017e'", r"E'\x41' = 'A' AND t IS NULL", r"E'\v' = 'v'",
    r"E'\x41' || E'\xc5' || E'\xbe'", r"E'\1' = E'\x1'", r"E'\U0001f600' = E'\U0001F600'",
    # string, counting and numeric functions (2026-12-22): concat, lpad … initcap, num_nulls, sign … width_bucket
    "concat(t, i, NULL, p)", "concat(b, d, o, w, m, k)", "concat()", "concat(NULL)", "concat('a', 1.50)", "concat(t) = t", "concat(n, q, l)",
    "concat_ws(',', t, i, NULL, v)", "concat_ws(NULL, t)", "concat_ws(',')", "concat_ws(t, 'x', 'y')", "concat_ws(1, t)", "concat_ws('', b, c)",
    "lpad(t, 5)", "lpad(t, 7, 'žl')", "rpad(v, 6, 'xy')", "lpad(t, -1)", "rpad(t, 0, 'x')", "lpad(t, 2, '')", "rpad(t, 10, '')", "lpad(v, j)",
    "lpad(t, i)", "rpad(t, i, '')", "lpad(t, 5, t)", "rpad(v, 4, t)", "lpad(i, 2)", "lpad(t)", "rpad(t, 3::bigint)", "lpad('kůň', 2, 'x')",
    "repeat(t, 3)", "repeat(t, -1)", "repeat(v, j)", "repeat(t, 0)", "repeat('ab', 2147483647)", "repeat('', 2147483647)", "repeat(t)", "repeat(t, s)",
    "reverse(t)", "reverse(v)", "reverse(i)", "reverse('')",
    "split_part(t, 'X', 2)", "split_part(t, 'X', -1)", "split_part(t, 'X', 0)", "split_part(t, '', 1)", "split_part(t, '', -1)", "split_part(t, '', 2)",
    "split_part('aaaa', 'aa', 2)", "split_part('aaaa', 'aa', 3)", "split_part('aaaa', 'aa', 4)", "split_part('aaa', 'aa', -1)", "split_part('a-b-c', '-', -3)",
    "split_part('a-b-c', '-', -4)", "split_part(t, 'X', j)", "split_part(v, 'ů', 1)", "split_part(v, 'ů', -1)", "split_part(t, ' ', 3)", "split_part(t, 'X')",
    "split_part(t, 'X', -2147483648)", "split_part(t, 'X', 2147483647)",
    "translate(t, 'aX', 'Ay')", "translate(t, 'abc', 'x')", "translate(v, 'ůň', 'un')", "translate(t, '', 'x')", "translate(t, 'aa', 'xy')",
    "translate(t, 'žl', 'Z')", "translate(t, 'a')", "translate(v, '_%', '')",
    "octet_length(t)", "octet_length(v)", "bit_length(t)", "octet_length('kůň')", "octet_length(i)", "bit_length(v)", "octet_length('')",
    "ascii(t)", "ascii(v)", "ascii('')", "ascii('ž')", "ascii(i)", "ascii('😀x')",
    "ascii(chr(i))", "ascii(chr(j))", "chr(65)", "chr(382)", "chr(128512)", "chr(55295)", "chr(55296)", "chr(57343)", "chr(57344)", "chr(1114112)", "chr(0)",
    "chr(-1)", "chr(127) = E'\\x7f'", "chr(128)", "chr(65)::text || chr(66)", "chr(t)", "chr(2147483648)",
    "overlay(t placing 'XY' from 2 for 1)", "overlay(t placing 'XY' from 2)", "overlay(t, 'XY', 2, 0)", "overlay(t, 'X', 0)", "overlay(t placing 'X' from 3 for -1)",
    "overlay(t placing v from j for 2)", "overlay(t placing 'X' from 2 for 2147483647)", "overlay(t placing 'X' from 9)", "OVERLAY(t PLACING 'ž' FROM 1 FOR 1)",
    "overlay(i placing 'x' from 1)", "overlay('abcdef' placing 'Z' from 3 for 2)", "overlay(v placing t from 1 for -2147483647)", "overlay(t placing 'X')",
    "overlay(t, 'X', NULL)", "overlay(t placing 'ab' from -1 for 1)",
    "to_hex(i)", "to_hex(l)", "to_hex(s)", "to_hex(j)", "to_hex(-1)", "to_hex(255::bigint)", "to_hex('10')", "to_hex(p)", "to_hex(-2147483648)",
    "initcap('hELLO o''neil 1ST_x-y')", "initcap(i::text)", "initcap('a b  c')", "initcap(d::text)", "initcap('')", "initcap(p::text || 'aB')", "initcap(i)",
    "num_nulls(t, i, NULL, d)", "num_nonnulls(t, i, NULL, d)", "num_nulls()", "num_nonnulls(b, c, s, i, j, l, p, q, n, t, v, d, e, o, w, m, k)",
    "num_nulls(b, c, s, i, j, l, p, q, n, t, v, d, e, o, w, m, k)", "num_nonnulls(i / j)", "num_nulls(t) = 1", "num_nonnulls(i, j) = 2", "num_nulls(NULL)",
    "sign(p)", "sign(n)", "sign(q)", "sign(-0.0)", "sign(n) * n", "sign(p, q)",
    "div(p, q)", "div(i, j)", "div(n, 3)", "div(-7.5, 2)", "div(l, 7)", "div(n, 0.001)", "div(-1, 3)", "div(t, 1)", "div('9', '4')",
    "gcd(i, j)", "gcd(l, i)", "gcd(s, i)", "lcm(i, j)", "lcm(l, j)", "lcm(s, s)", "gcd(p, q)", "lcm(p, q)", "gcd(n, p)", "lcm(n, q)", "gcd(-2147483648, 0)",
    "gcd(-2147483648, -2147483648)", "gcd(-2147483648, 1073741824)", "lcm(-2147483648, -1)", "lcm(65536, 65537)", "lcm(i, 2)", "gcd('4', '6')", "gcd(i, '6')",
    "gcd(t, 1)", "gcd(l, l)", "lcm(l, 2)", "gcd(-9223372036854775808, 0)", "gcd(0.6, 0.4)", "lcm(1.5, 0.25)", "lcm(1.5, 0.00)", "gcd(-7.25, 0.000)", "gcd(0, 0)",
    "scale(p)", "scale(n)", "min_scale(n)", "min_scale(q)", "trim_scale(q)", "trim_scale(n)", "scale(i)", "trim_scale(p * 1.000)", "min_scale(0.000)",
    "trim_scale(100.00)", "min_scale(-1.250)", "scale(t)",
    "factorial(s)", "factorial(j)", "factorial(i)", "factorial(25)", "factorial(-1)", "factorial(32178)", "factorial(1.5)", "factorial(1000) > 0", "factorial('5')",
    "width_bucket(p, 0, 100, 4)", "width_bucket(q, 0, 10, 3)", "width_bucket(n, 1, 0, 5)", "width_bucket(i, 0, 10, 5)", "width_bucket(i, 10, 0, j)",
    "width_bucket(l, 0, 9223372036854775807, 7)", "width_bucket(1000000000000000000000, 0, 2000000000000000000002, 2)", "width_bucket(0.99999999999999999999, 0, 1, 3)",
    "width_bucket(p, 1, 1, 2)", "width_bucket(i, 0, 10, 2147483647)", "width_bucket(5.0, 0, 1, 2147483647)", "width_bucket(i::numeric, 0, 10, 5)",
    "width_bucket(p::double precision, 0, 100, 4)", "width_bucket(i, 0, 10)", "width_bucket(1.9999999999, 1, 2, 2147483647)", "width_bucket(3, 2, 1, 5)",
    # found by the delta mutation: the clamp of a quotient rounded up to the count, operands no double holds,
    # the integer form of a smallint beside an integer, refusals by type and count
    "width_bucket(10000000000000000000, 0, 10000000000000000001, 1)", "width_bucket(1e400, 0, 1e401, 10)", "min_scale(100)",
    "min_scale(100.10)", "factorial(2)", "factorial(5)", "gcd(s, 1)", "lcm(s, '4')", "gcd(t, t)", "overlay(t, 'X', 1, 1, 1)",
    "width_bucket(3, 3, 2, 3)", "width_bucket(0, -1, (1e-17)::double precision, 5)", "width_bucket(999999999999999999999, 0, 1000000000000000000000, 1)", "split_part('', '', 1)", "split_part('', '-', -1)",
    "lpad('ab', 2, 'x')", "rpad('ab', 1, 'xy')",
    "width_bucket(1, 2, 1, 5)", "width_bucket(5, 0, 10, 3)", "width_bucket(0.9, 0.0, 1, 1)", "width_bucket(s, i, j, 4)", "width_bucket(t, 0, 1, 2)",
    "width_bucket(p, 0, 100, 0)", "width_bucket(j, -5, 5, 3)", "width_bucket(1, 0, 3, 3)", "width_bucket(2, 0, 3, 3)",
    # constructors and parts (2026-12-22): make_*, date_bin, isfinite, date_add, date_subtract
    "make_date(2024, 2, 29)", "make_date(-1, 1, 1)", "make_date(0, 1, 1)", "make_date(2023, 2, 29)", "make_date(5874897, 12, 31)", "make_date(5874898, 1, 1)",
    "make_date(-4713, 11, 24)", "make_date(-4713, 11, 23)", "make_date(-4714, 11, 24)", "make_date(-4714, 11, 23)", "make_date(-4714, 1, 1)", "make_date(2024, 0, 1)",
    "make_date(2024, 13, 1)", "make_date(2024, 1, 0)", "make_date(2024, 1, 32)", "make_date(NULL, 1, 1)", "make_date(NULL, 13, 1)", "make_date(2147483647, 1, 1)",
    "make_date(-2147483648, 1, 1)", "make_date(-1, 2, 29)", "make_date(-3, 2, 29)", "make_date(-5, 2, 29)", "make_date(4, 2, 29)", "make_date(1900, 2, 29)",
    "make_date(2000, 2, 29)", "make_date(-100, 2, 29)", "make_date(-101, 2, 29)", "make_date(s, 2, 1)", "make_date(i, j, i)", "make_date(l, 1, 1)", "make_date(p, 1, 1)",
    "make_date('2024', 1, 1)", "make_date('2024', '1', '1')", "make_date('x', 1, 1)", "make_date(2024, 1)", "make_date(2024, 1, 1, 1)", "make_date()",
    "make_date(year => 2024, month => 1, day => 2)", "make_date(day => 2, month => 1, year => 2024)", "make_date(2024, day => 2, month => 1)",
    "make_date(2024, 1, year => 1)", "make_date(2024, 1, day => 2, day => 3)", "make_date(foo => 2024, month => 1, day => 2)", "make_date(year => 2024, month => 1)",
    "make_date(year => 2024, 1, 2)", "make_date(year => i, month => j, day => 1)", "make_date(year => -1 * i, month => 1, day => 1)", "make_date(-i, 1, 1)",
    "make_date(2147483647, 12, 31)", "make_date(294277, 1, 1) - make_date(294276, 1, 1)", "make_date(2024, 1, 1) + 1", "make_date(2024, 1, 1) = d", "extract(year from make_date(-44, 3, 15))",
    "make_time(10, 20, 30.5)", "make_time(24, 0, 0)", "make_time(24, 0, 0.1)", "make_time(24, 0, 0.0000004)", "make_time(24, 0, 0.0000006)", "make_time(24, 1, 0)",
    "make_time(23, 59, 60)", "make_time(23, 59, 59.9999995)", "make_time(23, 59, 59.9999994)", "make_time(0, 0, -0.1)", "make_time(-1, 0, 0)", "make_time(25, 0, 0)",
    "make_time(0, 60, 0)", "make_time(0, 0, 60.0)", "make_time(0, 0, 60.0000001)", "make_time(0, 0, 60.0000006)", "make_time(0, 0, 1e-7)", "make_time(0, 0, 0.0000005)",
    "make_time(0, 0, 0.0000015)", "make_time(0, 0, 0.0000025)", "make_time(0, 0, 59.9999996)", "make_time(10, 20, 30)", "make_time(10, 20, 30::numeric)",
    "make_time(10::bigint, 20, 30)", "make_time(10, 20.5, 30)", "make_time(NULL, 0, 0)", "make_time(0, 0, NULL)", "make_time(NULL, 0, 1e400)", "make_time(0, 0, 1e400)",
    "make_time(0, 0, 1e-400)", "make_time(0, 0, '1e1')", "make_time(1, 2, 4.35)", "make_time(1, 2, 2.3)", "make_time(1, 2, 1.0000015)", "make_time(1, 2, 1.0000025)",
    "make_time(1, 2, 0.000001)", "make_time(hour => 1, min => 2, sec => 3.5)", "make_time(sec => 1, hour => 2, min => 3)", "make_time(1, 2, 3.5::double precision)",
    "make_time(s, s, s)", "make_time(i, 0, 0)", "make_time(0, 0, p)", "make_time(0, 0, q)", "make_time(0, 0, n)", "make_time(0, 0, l)", "make_time(0, 0, j)", "make_time(0, 0, i)",
    "make_time(1, 2)", "make_time(1, 2, 3, 4)", "make_time('10', 20, 30)", "make_time(1, 2, 'x')", "make_time(1, 2, t)", "make_time(10, 20, '10:00'::time)",
    "make_time(1, 2, 3) + interval '1 hour'", "make_time(1, 2, 3) < m", "make_time(0, 0, 3 * 0.1)", "make_time(0, 0, 1.0000005)",
    "make_time(0, 0, 2.0000005)", "make_time(0, 0, 3.0000005)", "make_time(0, 0, 0.0000035)", "make_time(0, 0, 0.0000045)", "make_time(0, 0, 8.675309)",
    "make_timestamp(2024, 2, 29, 10, 20, 30.123456)", "make_timestamp(-1, 1, 1, 0, 0, 0)", "make_timestamp(0, 1, 1, 0, 0, 0)", "make_timestamp(294276, 12, 31, 23, 59, 59.999999)",
    "make_timestamp(294277, 1, 1, 0, 0, 0)", "make_timestamp(5874897, 12, 31, 0, 0, 0)", "make_timestamp(-4713, 11, 24, 0, 0, 0)", "make_timestamp(-4713, 11, 23, 23, 59, 59)",
    "make_timestamp(-4714, 11, 24, 0, 0, 0)", "make_timestamp(-4714, 11, 23, 23, 59, 59)", "make_timestamp(2024, 1, 1, 24, 0, 0)", "make_timestamp(2024, 1, 1, 24, 0, 0.5)",
    "make_timestamp(2024, 1, 1, 23, 59, 60)", "make_timestamp(2024, 1, 1, 0, 0, 60.5)", "make_timestamp(2024, 13, 1, 0, 0, 0)", "make_timestamp(2024, 2, 30, 0, 0, 0)",
    "make_timestamp(2024, 2, 29, 25, 0, 0)", "make_timestamp(2024, 2, 29, 0, 60, 0)", "make_timestamp(2024, 2, 29, 0, 0, -0.0000001)", "make_timestamp(2024, 2, 29, 0, 0, -0.0000005)",
    "make_timestamp(2024, 2, 29, 0, 0, -0.000001)", "make_timestamp(NULL, 2, 29, 0, 0, 0)", "make_timestamp(2024, 2, 29, 0, 0, NULL)", "make_timestamp(NULL, 13, 29, 0, 0, 1e400)",
    "make_timestamp(2024, 2, 29, 0, 0)", "make_timestamp(2024, 2, 29, 0, 0, 0, 0)", "make_timestamp(1, 1, 1, 1, 1, 1.5::double precision)",
    "make_timestamp(year => 2024, month => 2, mday => 29, hour => 1, min => 2, sec => 3)", "make_timestamp(2024, 1, 1, 1, 1, sec => 1)", "make_timestamp(2024, 2, 29, 0, 0, 0, timezone => 'UTC')",
    "make_timestamp(-4714, 1, 1, 0, 0, 0)", "make_timestamp(294276, 12, 31, 24, 0, 0)", "make_timestamp(2147483647, 12, 31, 24, 0, 0)", "make_timestamp(5874897, 12, 31, 24, 0, 0)",
    "make_timestamp(1::smallint, 1::smallint, 1::smallint, 1::smallint, 1::smallint, 1)", "make_timestamp(2024, 1, 1, 0, 0, '1.5')", "make_timestamp(-4713, 11, 24, 0, 0, -1)",
    "make_timestamp(-4713, 11, 24, 0, 0, 0.000001)", "make_timestamp(2024, 2, 29, 0, 0, 0.0000005)", "make_timestamp(5874898, 1, 1, 0, 0, 0)", "make_timestamp(mday => 1, year => 2024, month => 1, hour => 0, min => 0, sec => 0)",
    "make_timestamp(i, j, s, 0, 0, p)", "make_timestamp(2024, 1, 1, 0, 0, n)", "make_timestamp(2024, 1, 1, i, i, i)", "make_timestamp(2024, 1, 1, 0, 0, 0) - w", "make_timestamp(2024, 1, 1, 0, 0, 0) = make_date(2024, 1, 1)",
    "make_timestamp(294276, 12, 31, 23, 59, 59.9999995)", "make_timestamp(2024, 1, 1, 0, 0, 0)::timestamptz", "make_timestamp(2024, 3, 31, 2, 30, 0)::timestamptz", "make_timestamp(2024, 1, 1, 0, 0, 0)::date",
    "make_timestamptz(2024, 7, 1, 12, 0, 0)", "make_timestamptz(2024, 7, 1, 12, 0, 0, 'UTC')", "make_timestamptz(2024, 7, 1, 12, 0, 0, 'America/New_York')",
    "make_timestamptz(2024, 7, 1, 12, 0, 0, 'Nowhere/City')", "make_timestamptz(2024, 7, 1, 12, 0, 0, '')", "make_timestamptz(2024, 7, 1, 12, 0, 0, NULL)",
    "make_timestamptz(2024, 3, 31, 2, 30, 0)", "make_timestamptz(2024, 10, 27, 2, 30, 0)", "make_timestamptz(2024, 10, 27, 2, 59, 59.999999)", "make_timestamptz(2024, 10, 27, 3, 0, 0)",
    "make_timestamptz(2024, 3, 10, 2, 30, 0, 'America/New_York')", "make_timestamptz(2024, 11, 3, 1, 30, 0, 'America/New_York')", "make_timestamptz(1890, 1, 1, 12, 0, 0)",
    "make_timestamptz(-44, 3, 15, 12, 0, 0)", "make_timestamptz(-4714, 11, 24, 0, 0, 0, 'UTC')", "make_timestamptz(-4714, 11, 24, 0, 0, 0, 'Europe/Prague')",
    "make_timestamptz(294276, 12, 31, 23, 59, 59.999999, 'UTC')", "make_timestamptz(294276, 12, 31, 23, 59, 59.999999, 'Asia/Tokyo')", "make_timestamptz(294276, 12, 31, 23, 59, 59.999999, 'America/New_York')",
    "make_timestamptz(-4714, 11, 24, 0, 0, 0, 'Asia/Tokyo')", "make_timestamptz(-4714, 11, 24, 0, 0, 0, 'America/New_York')", "make_timestamptz(2024, 1, 1, 24, 0, 0, 'UTC')",
    "make_timestamptz(2024, 1, 1, 0, 0, 0, 'Etc/GMT+5')", "make_timestamptz(2024, 1, 1, 0, 0, 0, 'utc')", "make_timestamptz(2024, 1, 1, 0, 0, 0, 'z')", "make_timestamptz(2024, 1, 1, 0, 0, 0, 'Z')",
    "make_timestamptz(2024, 1, 1, 0, 0, 0, 'Asia/Kolkata')", "make_timestamptz(2024, 1, 1, 0, 0, 0, 'Australia/Lord_Howe')", "make_timestamptz(2024, 4, 7, 1, 45, 0, 'Australia/Lord_Howe')",
    "make_timestamptz(2024, 4, 7, 2, 15, 0, 'Australia/Lord_Howe')", "make_timestamptz(2024, 10, 6, 2, 15, 0, 'Australia/Lord_Howe')", "make_timestamptz(2024, 1, 1, 0, 0, 0, 'Europe/Prague', 1)",
    "make_timestamptz(timezone => 'UTC', year => 2024, month => 1, mday => 1, hour => 0, min => 0, sec => 0)", "make_timestamptz(2024, 1, 1, 1, 1, 1, timezone => 'UTC')",
    "make_timestamptz(2024, 1, 1, 1, 1, sec => 1)", "make_timestamptz(2024, 1, 1, 1, 1, sec => 1, timezone => 'UTC', mday => 3)", "make_timestamptz(2024, 13, 1, 0, 0, 0, 'nowhere')",
    "make_timestamptz(2024, 13, 1, 0, 0, 0, NULL)", "make_timestamptz(2024, 1, 1, 0, 0, 0, 'Asia/Tehran')", "make_timestamptz(1900, 1, 1, 0, 0, 0, 'America/St_Johns')",
    "make_timestamptz(2024, 1, 1, 0, 0, 0, 3)", "make_timestamptz(2024, 1, 1, 0, 0, 0, t)", "make_timestamptz(2024, 1, 1, 0, 0, 0, v)", "make_timestamptz(2024, 6, 1, 0, 0, 0, 'Pacific/Auckland')",
    "make_timestamptz(-4714, 11, 24, 3, 6, 0, 'America/Sao_Paulo')", "make_timestamptz(-4714, 11, 24, 0, 0, 0, 'Etc/GMT-1')",
    "make_timestamptz(294276, 12, 31, 23, 59, 59.999999, 'Etc/GMT-14')", "make_timestamptz(2024, 1, 1, 0, 0, 0) = o", "make_timestamptz(2024, 1, 1, 0, 0, 0)::date",
    "make_timestamptz(i, j, s, 0, 0, p, 'UTC')", "make_timestamptz(2024, 1, 1, 0, 0, 0, 'UTC') at time zone 'Asia/Tokyo'",
    "make_interval()", "make_interval(1)", "make_interval(1, 2, 3, 4, 5, 6, 7.5)", "make_interval(years => 1)", "make_interval(days => 1, hours => 2)", "make_interval(secs => 1.5)",
    "make_interval(mins => 90, secs => 0.0000005)", "make_interval(secs => 0.0000015)", "make_interval(secs => -0.0000015)", "make_interval(weeks => 2, days => 3)",
    "make_interval(weeks => 306783378)", "make_interval(weeks => 306783379)", "make_interval(days => 2147483647)", "make_interval(weeks => 1, days => 2147483647)",
    "make_interval(years => 178956970)", "make_interval(years => 178956971)", "make_interval(years => 178956970, months => 7)", "make_interval(years => 178956970, months => 8)",
    "make_interval(years => -178956970, months => -8)", "make_interval(years => -178956970, months => -9)", "make_interval(months => 2147483647)", "make_interval(months => 2147483647, years => 1)",
    "make_interval(hours => 2147483647)", "make_interval(hours => 2147483647, mins => 2147483647)", "make_interval(secs => 1e15)", "make_interval(secs => 1e16)", "make_interval(secs => 9.3e12)",
    "make_interval(NULL)", "make_interval(secs => NULL)", "make_interval(1, NULL)", "make_interval(days => NULL, hours => 1)",
    "make_interval(1::smallint, 2::smallint)", "make_interval(1::bigint)", "make_interval(secs => 1::bigint)", "make_interval(1.5)", "make_interval(1, 2, 3, 4, 5, 6, 7, 8)",
    "make_interval(years := 1)", "make_interval(1, years => 1)", "make_interval(foo => 1)", "make_interval(days => 1, days => 2)", "make_interval(hours => 2562047788)",
    "make_interval(secs => 3600.5)", "make_interval(days => -1, secs => -1)", "make_interval(secs => 1.0000005)", "make_interval(secs => 4.35)", "make_interval(weeks => 1, secs => 2147483647)",
    "make_interval(weeks => 1, secs => 1e300)", "make_interval(hours => 2147483647, mins => 2147483647, secs => 1e9)", "make_interval(secs => 9223372036854)", "make_interval(secs => 9223372036855)",
    "make_interval(secs => -9223372036854)", "make_interval(secs => 9.223372036854775e12)", "make_interval(secs => 9.2233720368547e12)", "make_interval(hours => 2147483647, secs => 9.22e12)",
    "make_interval(hours => 2147483647, secs => 9.2159e12)", "make_interval(secs => 9.2233e12, hours => -2147483647)", "make_interval(secs => -9.2233e12, hours => -2147483647)",
    "make_interval(secs => -9.223372036854775e12)", "make_interval(secs => -9.2233720368547e12, mins => -1)", "make_interval(secs => 9.2233720368547e12, mins => 2)", "make_interval(years => 1 + 1)",
    "make_interval(years => NULL::int)", "make_interval(years => i, months => j, secs => p)", "make_interval(i, j, s, i, j, s, q)", "make_interval(hours => i) + k", "make_interval(secs => n)", "make_interval(secs => l)",
    "make_interval(years => 1, 2)", "make_interval(mins => 1)::text", "make_interval(days => 2147483647) + interval '1 day'", "make_interval(0, 0, 0, 0, 0, 0, 0)", "make_interval(secs => 60)",
    "make_interval(secs => 86400)", "make_interval(hours => 25)", "make_interval(0, 14)", "make_interval(0, -14)", "make_interval(secs => 0.1 * 3)",
    "date_bin('1 day', '2024-01-15 10:00'::timestamp, '2024-01-01'::timestamp)", "date_bin('15 minutes', '2024-01-15 10:20:30'::timestamp, '2024-01-01'::timestamp)",
    "date_bin('15 minutes', '2024-01-15 10:20:30'::timestamp, '2024-01-01 00:07'::timestamp)", "date_bin('15 minutes', '2024-01-01 00:03'::timestamp, '2024-01-15 10:00'::timestamp)",
    "date_bin('15 minutes', '2023-12-31 23:55'::timestamp, '2024-01-01'::timestamp)", "date_bin('0 minutes', '2024-01-15'::timestamp, '2024-01-01'::timestamp)",
    "date_bin('-1 hour', '2024-01-15'::timestamp, '2024-01-01'::timestamp)", "date_bin('1 month', '2024-01-15'::timestamp, '2024-01-01'::timestamp)",
    "date_bin('1 year', '2024-01-15'::timestamp, '2024-01-01'::timestamp)", "date_bin('1 day 1 month', '2024-01-15'::timestamp, '2024-01-01'::timestamp)",
    "date_bin('0 months', '2024-01-15'::timestamp, '2024-01-01'::timestamp)", "date_bin('-1 month', '2024-01-15'::timestamp, '2024-01-01'::timestamp)",
    "date_bin('1 week', '2024-01-15 10:00'::timestamp, '2024-01-01'::timestamp)", "date_bin('1 day 12:00', '2024-01-15 10:00'::timestamp, '2024-01-01'::timestamp)",
    "date_bin('1 microsecond', '2024-01-15 10:00:00.123456'::timestamp, '2024-01-01'::timestamp)", "date_bin('1 day', '2024-01-15 10:00+00'::timestamptz, '2024-01-01 00:00+00'::timestamptz)",
    "date_bin('1 day', '2024-03-31 10:00+00'::timestamptz, '2024-03-01 00:00+00'::timestamptz)", "date_bin('1 day', '2024-03-31 10:00'::timestamptz, '2024-03-01 00:00'::timestamptz)",
    "date_bin('1 hour', '2024-03-31 10:00'::timestamptz, '2024-03-01 00:30'::timestamptz)", "date_bin('1 day', '2024-01-15', '2024-01-01')",
    "date_bin('1 day', date '2024-01-15', '2024-01-01'::timestamp)", "date_bin('1 day', '2024-01-15'::timestamp, date '2024-01-01')", "date_bin('1 day', '2024-01-15'::timestamp, '2024-01-01'::timestamptz)",
    "date_bin('1 day', '2024-01-15'::timestamptz, '2024-01-01'::timestamp)", "date_bin('1 day', '2024-01-15'::timestamp)", "date_bin('1 day', NULL, '2024-01-01'::timestamp)",
    "date_bin(NULL, '2024-01-15'::timestamp, '2024-01-01'::timestamp)", "date_bin('1 day', '2024-01-15'::timestamp, NULL)", "date_bin(NULL, '2024-01-15'::timestamp, NULL::timestamp)",
    "date_bin('1 day', time '10:00', time '00:00')", "date_bin('90 seconds', '294276-12-31 23:59:59'::timestamp, '4713-11-24 BC'::timestamp)",
    "date_bin('1 day', '294276-12-31 23:59:59'::timestamp, '4714-11-24 BC'::timestamp)", "date_bin('1 microsecond', '294276-12-31 23:59:59.999999'::timestamp, '4714-11-24 BC'::timestamp)",
    "date_bin('2562047788 hours', '2000-01-01'::timestamp, '2024-01-01'::timestamp)",
    "date_bin('2147483647 days', '2000-01-01'::timestamp, '2024-01-01'::timestamp)", "date_bin('1 day 00:00:00.000001', '2024-01-15'::timestamp, '2024-01-01'::timestamp)",
    "date_bin('-0 days', '2024-01-15'::timestamp, '2024-01-01'::timestamp)", "date_bin('1 hour', '2024-01-15 10:30'::timestamp, '2024-01-01'::timestamp) = date_trunc('hour', '2024-01-15 10:30'::timestamp)",
    "date_bin('1 day', '2024-01-15'::date, '2024-01-01'::date)", "date_bin('1 day', '2024-01-15'::date, '2024-01-01')", "date_bin('1 day', '0001-01-01'::date, '2024-01-01'::date)",
    "date_bin(1, '2024-01-15'::timestamp, '2024-01-01'::timestamp)", "date_bin(stride => '1 day', '2024-01-15'::timestamp, '2024-01-01'::timestamp)", "date_bin(k, w, w)", "date_bin(k, o, o)",
    "date_bin(k, w, '2000-01-01')", "date_bin(interval '1 hour', w, '2000-01-01 00:20')", "date_bin(interval '1 hour', o, '2000-01-01 00:20+00')", "date_bin(interval '7 days', d, d)", "date_bin(interval '7 days', d, e)",
    "date_bin(interval '1 day', w, w) = w", "date_bin(interval '1 second', w, w) = w", "date_bin(interval '1 day', '4714-11-24 BC'::timestamp, '2024-01-01'::timestamp)",
    "date_bin(interval '1 day', '4714-11-24 00:00:01 BC'::timestamp, '4714-11-24 BC'::timestamp)", "date_bin(interval '1 day', '4714-11-24 00:00:00 BC'::timestamp, '294276-12-31 BC'::timestamp)",
    "date_bin(interval '1 day', '4714-11-24 BC'::timestamp, '4714-11-24 BC'::timestamp)", "date_bin(interval '2 days', '4714-11-25 BC'::timestamp, '4714-11-24 BC'::timestamp)",
    "date_bin(interval '1 microsecond', '4714-11-24 BC'::timestamp, '294276-12-31'::timestamp)", "date_bin(interval '1 day', '294276-12-31 23:59:59'::timestamp, '294276-12-30'::timestamp)",
    "date_bin(interval '1 day', '294276-12-30'::timestamp, '294276-12-31'::timestamp)", "date_bin(interval '5 days', '294276-12-30'::timestamp, '294276-12-31 23:59:59'::timestamp)",
    "date_bin(interval '5 days', '4714-11-25 BC'::timestamp, '4714-11-30 BC'::timestamp)", "date_bin(interval '5 days', '4714-11-24 BC'::timestamp, '4714-11-30 BC'::timestamp)",
    "date_bin(interval '5 days', '4714-11-26 BC'::timestamp, '4714-11-30 BC'::timestamp)", "date_bin(interval '5 days', '4714-11-29 BC'::timestamp, '4714-11-30 BC'::timestamp)",
    "isfinite(date '2024-01-01')", "isfinite(timestamp '2024-01-01')", "isfinite(interval '1 day')", "isfinite(NULL::date)", "isfinite('2024-01-01')", "isfinite(time '10:00')", "isfinite(1)", "isfinite(NULL)",
    "isfinite(d)", "isfinite(w)", "isfinite(o)", "isfinite(k)", "isfinite(m)", "isfinite(i)", "isfinite(t)", "isfinite(d, e)", "isfinite()", "isfinite(d) and b", "isfinite(w) is null", "not isfinite(k)",
    "isfinite('2024-01-01'::timestamptz)", "isfinite(NULL::interval)", "isfinite(NULL::timestamptz)", "isfinite(make_date(2024, 1, 1))", "isfinite(date_bin(k, w, w))",
    "date_add('2024-03-30 12:00+00'::timestamptz, '1 day')", "date_add('2024-03-30 12:00+00'::timestamptz, '1 day', 'UTC')", "date_add('2024-03-30 12:00+00'::timestamptz, '1 day', 'Europe/Prague')",
    "date_add('2024-03-30 12:00+00'::timestamptz, '1 day', 'America/New_York')", "date_subtract('2024-03-31 12:00+00'::timestamptz, '1 day', 'Europe/Prague')",
    "date_subtract('2024-03-31 12:00+00'::timestamptz, '1 day')", "date_add('2024-01-31'::timestamp, '1 month')", "date_add('2024-01-31'::date, '1 month')", "date_add('2024-01-31', '1 month')",
    "date_add('2024-01-31 00:00+00', '1 month', 'UTC')", "date_add(NULL, '1 day')", "date_add(NULL::timestamptz, '1 day')", "date_add('2024-01-31 00:00+00'::timestamptz, NULL)",
    "date_add('2024-01-31 00:00+00'::timestamptz, '1 day', NULL)", "date_add('2024-01-31 00:00+00'::timestamptz, '1 day', 'Nowhere/City')", "date_add('2024-01-31 00:00+00'::timestamptz, '1 day', '')",
    "date_add('2024-01-31 00:00+00'::timestamptz, '1 day', interval '3 hours')", "date_add('2024-01-31 00:00+00'::timestamptz, 1)",
    "date_add('2024-01-31 00:00+00'::timestamptz, interval '1 mon -1 day 1 hour', 'Pacific/Auckland')", "date_add('294276-12-31 23:59:59'::timestamptz, '1 day')",
    "date_add('294276-12-31 23:59:59+00'::timestamptz, '1 day', 'UTC')", "date_add('294276-12-31 00:00:00+00'::timestamptz, '1 day', 'Asia/Tokyo')",
    "date_add('4714-11-24 00:00:00+00 BC'::timestamptz, '-1 microsecond', 'UTC')", "date_add('2026-10-25 00:30:00+00'::timestamptz, '1 day', 'Europe/Prague')",
    "date_add('2026-03-29 00:30:00+00'::timestamptz, '1 day 1 hour', 'Europe/Prague')", "date_subtract('2026-03-30 00:30:00+00'::timestamptz, '1 day 1 hour', 'Europe/Prague')",
    "date_add('2026-03-28 01:30:00+00'::timestamptz, '1 day', 'Europe/Prague')", "date_add('2026-03-28 02:30:00+00'::timestamptz, '1 day', 'Europe/Prague')",
    "date_add('2026-03-28 01:30:00+00'::timestamptz, '1 day', 'America/New_York')", "date_subtract('2026-03-08 12:00:00+00'::timestamptz, '1 day', 'America/New_York')",
    "date_subtract('2026-03-09 05:00:00+00'::timestamptz, '1 day', 'America/New_York')", "date_subtract('2026-03-09 07:00:00+00'::timestamptz, '1 day', 'America/New_York')",
    "date_subtract('2026-03-09 07:00:00+00'::timestamptz, '1 mon', 'America/New_York')", "date_subtract('2026-03-09 07:00:00+00'::timestamptz, '-2147483648 days', 'UTC')",
    "date_subtract('2026-03-09 07:00:00+00'::timestamptz, '-2147483648 mons')", "date_subtract(timestamptz '2026-03-09 07:00:00+00', interval '-178956970 years -8 mons')",
    "date_subtract('2024-01-01 00:00:00+00'::timestamptz, '1 day', 'UTC')::text", "timezone('UTC', date_add('2024-03-30 12:00+00'::timestamptz, '1 day', 'UTC'))",
    "date_subtract(date '2024-01-01', '1 day')", "date_add(timestamp '2024-03-30 12:00', '1 day', 'UTC')", "date_add('2024-03-30 12:00+00'::timestamptz, '1 day', 'utc')",
    "date_add(date '2024-01-31', interval '1 day', 'UTC')", "date_add(o, k)", "date_subtract(o, k)", "date_add(o, k, 'Asia/Tokyo')", "date_subtract(o, k, 'America/New_York')",
    "date_add(w, k)", "date_add(d, k, 'UTC')", "date_add(o, k, t)", "date_add(o, k, v)", "date_add(o, m)", "date_add(o, m, 'UTC')", "date_subtract(o, k, 'Australia/Lord_Howe')",
    "date_add(o, interval '1 mon', 'Etc/GMT+5')", "date_add(o, interval '1 day', 'Etc/GMT+5')", "date_add(o, interval '1 mon 1 day 1 hour', 'UTC')", "date_add(o, interval '-1 mon', 'UTC')",
    "date_add(o, interval '2147483647 days', 'UTC')", "date_add(o, interval '2147483647 mons', 'UTC')", "date_add(o, interval '178956970 years', 'UTC')",
    "date_add('2026-01-31 00:00:00+00'::timestamptz, interval '1 mon', 'Pacific/Kiritimati')", "date_add('2026-01-31 20:00:00+00'::timestamptz, interval '1 mon', 'Pacific/Kiritimati')",
    "date_add('2026-01-31 20:00:00+00'::timestamptz, interval '1 mon', 'Asia/Tokyo')", "date_add('2026-01-31 12:00:00+00'::timestamptz, interval '1 mon', 'Asia/Tokyo')",
    "date_subtract(o, k) = o - k", "date_add(o, k) = o + k", "date_add(o, l)", "date_add(i, k)", "date_add(t, k)",
    # formatting: to_char, to_number, to_date, to_timestamp
    "to_char(i, '999')", "to_char(i, '9999999999')", "to_char(i, '0000000000')", "to_char(j, 'FM9999')", "to_char(j, '9999')", "to_char(j, '0999')",
    "to_char(-j, 'S9999')", "to_char(i, '9G999G999')", "to_char(i, '9,999,999')", "to_char(i, 'FM9,999,999')", "to_char(i, '999D99')",
    "to_char(i, '999.99')", "to_char(i, 'FM999.99')", "to_char(i, '999.00')", "to_char(j, '999PR')", "to_char(i, '999PR')", "to_char(j, 'FM999PR')",
    "to_char(j, '999MI')", "to_char(j, '999PL')", "to_char(j, '999SG')", "to_char(j, 'MI999')", "to_char(j, 'PL999')", "to_char(j, 'SG999')",
    "to_char(j, 'S999')", "to_char(j, '999S')", "to_char(j, 'S999.99')", "to_char(j, '999.99S')", "to_char(j, 'FMS999')", "to_char(j, '999TH')",
    "to_char(j, '999th')", "to_char(i, 'FM999th')", "to_char(i, '999.9th')", "to_char(j, '999V99')", "to_char(j, '999V')", "to_char(j, '99V9.9')",
    "to_char(i, '999V9999999999')", "to_char(l, '999V99')", "to_char(j, 'RN')", "to_char(i, 'RN')", "to_char(j, 'rn')", "to_char(j, 'FMRN')",
    "to_char(i, 'FMrn')", "to_char(l, 'RN')", "to_char(9000000000::bigint, 'RN')", "to_char(s, 'RN')", "to_char(3999, 'RN')", "to_char(4000, 'RN')",
    "to_char(0, 'RN')", "to_char(1994, 'RN')", "to_char(1, '999RN')", "to_char(1, 'RN999')", "to_char(1, 'S999RN')", "to_char(444, 'RNTH')",
    "to_char(i, '9.99EEEE')", "to_char(j, '9.99EEEE')", "to_char(l, '9.99EEEE')", "to_char(s, 'EEEE')", "to_char(i, '9.9EEEE')",
    "to_char(0, '9.99EEEE')", "to_char(25, '9EEEE')", "to_char(35, '9EEEE')", "to_char(12345, '9.999EEEE')", "to_char(9995, '9.99EEEE')",
    "to_char(1234, '99.99EEEE')", "to_char(1234, '9EEEE9')", "to_char(1234, 'EEEE9')", "to_char(1234, '9.99EEEEEEEE')", "to_char(1234, '9.99EEEE')",
    "to_char(1234, 'FM9.99EEEE')", "to_char(1234, 'S9.99EEEE')", "to_char(1234, '9.99eeee')", "to_char(1234, '9.99EEE')", "to_char(p, '9999.99')",
    "to_char(p, '99999.9')", "to_char(p, '99')", "to_char(p, '0000.000')", "to_char(p, 'FM0000.000')", "to_char(p, 'FM9999.99')",
    "to_char(p, 'FM9999.90')", "to_char(q, '9.999')", "to_char(q, 'FM9.999')", "to_char(q, '0.999')", "to_char(q, '.999')", "to_char(q, 'FM.999')",
    "to_char(q, 'FM0.9')", "to_char(q, '9.9')", "to_char(q, 'B9.9')", "to_char(n, '9999999999999999999999999999999.9')", "to_char(n, '999.99')",
    "to_char(n, 'FM999.99')", "to_char(n, '9.99EEEE')", "to_char(n, 'RN')", "to_char(n, '999,999.99')", "to_char(n, '999V99')",
    "to_char(-p, '999.99PR')", "to_char(-p, 'FM999.99PR')", "to_char(p, '999.99PR')", "to_char(-p, '999.99MI')", "to_char(-p, 'MI999.99')",
    "to_char(-p, 'FMMI999.99')", "to_char(0.5, '9')", "to_char(0.5, '0')", "to_char(1.5, '9')", "to_char(-0.5, '9')", "to_char(-0.4, '9')",
    "to_char(-0.004, '9.99')", "to_char(-0.004, 'S9.99')", "to_char(0.004, 'S9.99')", "to_char(0, '9')", "to_char(0, '0')", "to_char(0, 'FM9')",
    "to_char(0, 'FM0')", "to_char(0, '9.9')", "to_char(0, 'FM9.9')", "to_char(0, 'B9')", "to_char(0, 'B0')", "to_char(0, 'B9.9')", "to_char(5, 'B9')",
    "to_char(5, '9B')", "to_char(0, '9B')", "to_char(0, 'bFM9')", "to_char(10, '99999')", "to_char(10, '0099')", "to_char(10, '9099')",
    "to_char(10, '0909')", "to_char(100, '9,9,9')", "to_char(100, '9,99,9')", "to_char(1, '9,999')", "to_char(1, 'FM9,999')", "to_char(1, '0,009')",
    "to_char(1234, ',999')", "to_char(1234, '9,')", "to_char(1234, '9999,')", "to_char(1234, '99999G')", "to_char(1234, 'G9999')",
    "to_char(1234, '9g999')", "to_char(1234.5, '9G999D9')", "to_char(1234.5, '9G999d9')", "to_char(1234, 'C9999')", "to_char(1234, '9999C')",
    'to_char(1234, \'9999 "abc"\')', 'to_char(1234, \'"abc" 9999\')', "to_char(1234, 'abc9999')", "to_char(1234, '9999abc')",
    "to_char(1234, 'a9b9c9d9')", "to_char(1234, '99\\99')", "to_char(1234, '99\\\\99')", 'to_char(1234, \'99"\')', 'to_char(1234, \'"99\')',
    'to_char(1234, \'9""9\')', 'to_char(1234, \'99"9\\"9"9\')', "to_char(-1234, '9999')", "to_char(-1234, '9999PR')", "to_char(-1234, 'FM9999PR')",
    "to_char(-1234, '99999PR')", "to_char(-1234, 'PR9999')", "to_char(-1234, '9PR999')", "to_char(-1, '9PR')", "to_char(1, '9PR')",
    "to_char(1, 'FM9PR')", "to_char(1, '9999.99PR')", "to_char(-1, '9999.99PR')", "to_char(-12.5, '9999.99S')", "to_char(-12.5, 'S9999.99')",
    "to_char(12.5, 'S9999.99')", "to_char(12.5, '9999.99S')", "to_char(12.5, 'S')", "to_char(12.5, 'SS999')", "to_char(12.5, 'S999S')",
    "to_char(12.5, 'S999MI')", "to_char(12.5, 'MI999S')", "to_char(12.5, 'S999PL')", "to_char(12.5, 'S999SG')", "to_char(12.5, 'S999PR')",
    "to_char(12.5, '999PRS')", "to_char(12.5, '999PR9')", "to_char(12.5, '999PR0')", "to_char(12.5, '999PRMI')", "to_char(12.5, '999PRPL')",
    "to_char(12.5, '999.9.9')", "to_char(12.5, '999.9D9')", "to_char(12.5, '999D9D9')", "to_char(12.5, '99V9.9')", "to_char(12.5, '99.9V9')",
    "to_char(12.5, 'V99')", "to_char(12.5, 'VV99')", "to_char(12.5, '9V9V9')", "to_char(12.5, 'EEEE')", "to_char(12.5, '9.9EEEE9')",
    "to_char(12.5, '9.9EEEEEEEE')", "to_char(12.5, 'FM9.9EEEE')", "to_char(12.5, 'B9.9EEEE')", "to_char(12.5, '9.9EEEEMI')",
    "to_char(12.5, 'MI9.9EEEE')", "to_char(12.5, '9.9EEEE.')", "to_char(12.5, '9.9EEEEx')", "to_char(12.5, 'V9.9EEEE')", "to_char(12.5, '9.9EEEEV')",
    "to_char(12.5, '9.9EEEERN')", "to_char(12.5, 'RN9.9EEEE')", "to_char(12.5, '9EEEEEEEEE')", "to_char(12.5, 'FMFM9')", "to_char(12.5, 'FM FM9')",
    "to_char(12.5, 'FMRN')", "to_char(12.5, 'RNRN')", "to_char(12.5, 'RN9')", "to_char(12.5, '9RN')", "to_char(12.5, 'RN.')",
    'to_char(12.5, \'RN"x"\')', "to_char(12.5, 'RNMI')", "to_char(-12.5, 'RNMI')", "to_char(-12.5, 'RNPR')", "to_char(-12.5, 'RNS')",
    "to_char(-12.5, 'RN SG')", "to_char(12.5, 'RNTH')", "to_char(12, 'RNth')", "to_char(12, '99th')", "to_char(12, '99TH')", "to_char(11, '99th')",
    "to_char(1, '9th')", "to_char(-1, '9th')", "to_char(2, 'FM9th')", "to_char(13, '99th')", "to_char(113, '999th')", "to_char(1, '9th9')",
    "to_char(1, 'th')", "to_char(1, 'TH')", "to_char(1, 'thTH')", "to_char(1.5, '9.9th')", "to_char(1.5, '99D9th')", "to_char(12, '99V9th')",
    "to_char(1, '9B9th')", "to_char(1, '9thth')", "to_char(1, 'SP9')", "to_char(1, '9SP')", "to_char(1, 'sp9')", "to_char(1, 'FMSP9')",
    "to_char(1, '9 sp')", "to_char(1, '')", "to_char(1.5, '')", "to_char(i, '')", "to_char(NULL::int, '999')", 'to_char(i, NULL)',
    'to_char(NULL::numeric, NULL)', "to_char(NULL::int, 'EEEE9')", "to_char(1, ' ')", "to_char(1, 'x')", 'to_char(1, \'"\')', 'to_char(1, \'""\')',
    "to_char(1, '\\')", 'to_char(1, \'\\"\')', 'to_char(1, \'a"b\')', 'to_char(1, \'a\\"b\')', "to_char(1, ',')", "to_char(1, '.')", "to_char(1, 'D')",
    "to_char(1, 'G')", "to_char(1, 'S')", "to_char(1, 'FM')", "to_char(1, 'PR')", "to_char(-1, 'PR')", "to_char(1, 'MI')", "to_char(-1, 'MI')",
    "to_char(1, 'PL')", "to_char(1, 'SG')", "to_char(-1, 'SG')", "to_char(1, 'B')", "to_char(1, '9 9')", "to_char(1, '9  9')", "to_char(1, ' 9')",
    "to_char(12, '9 9')", "to_char(123, '9 9 9')", "to_char(123456789, '999 999 999')", "to_char(12345678901234567890, '99999999999999999999')",
    "to_char(12345678901234567890, '9999999999999999999')", "to_char(12345678901234567890, '9.9EEEE')", "to_char(1e30::numeric, '9.9EEEE')",
    "to_char(0.000000000000000000000123, '9.99EEEE')", "to_char(123456789012345678901234567890.123456789, '9.999999999999999999999999999999EEEE')",
    "to_char(123456789012345678901234567890.123456789, 'FM999999999999999999999999999999.999999999')", "to_char(-0.0001, 'FM9.9999')",
    "to_char(0.0001, 'FM9.99')", "to_char(0.000, 'FM9.999')", "to_char(0.100, 'FM0.999')", "to_char(0.100, 'FM9.999')", "to_char(10.100, 'FM99.999')",
    "to_char(10.0, 'FM99.999')", "to_char(10, 'FM99.999')", "to_char(10, 'FM99.000')", "to_char(10, 'FM99.0')", "to_char(10, 'FM99.')",
    "to_char(10, 'FM99D')", "to_char(10, '99.')", "to_char(10, '99D')", "to_char(10.5, 'FM99.')", "to_char(10.5, 'FM00.00000')",
    "to_char(10.5, 'FM00.0000099')", "to_char(10.5, 'FM0.0990')", "to_char(10.5, 'FM099.0990')", "to_char(0.5, 'FM099.0990')",
    "to_char(0.5, 'FM990.0990')", "to_char(0.5, '990.0990')", "to_char(0.5, '.0990')", "to_char(0.5, 'FM.0990')", "to_char(0.5, '.9990')",
    "to_char(0.05, 'FM.9')", "to_char(0.05, '.9')", "to_char(0.05, '0.9')", "to_char(0.05, '9.9')", "to_char(0.05, 'FM9.9')", "to_char(1, '9.')",
    "to_char(1, 'FM9.')", "to_char(1, '.9')", "to_char(1, 'FM.9')", "to_char(1, 'FM.')", "to_char(1, '9.9.')", "to_char(99.99, '99.9')",
    "to_char(99.95, '99.9')", "to_char(99.95, '9.9')", "to_char(999.95, '99.9')", "to_char(-999.95, '99.9')", "to_char(9.95, '9.9')",
    "to_char(9.95, 'FM9.9')", "to_char(0.95, '.9')", "to_char(0.95, '9.9')", "to_char(0.95, '0.9')", "to_char(2147483647, '9999999999')",
    "to_char(-2147483648, '9999999999')", "to_char(-2147483648, '999999999')", "to_char(9223372036854775807, '9999999999999999999')",
    "to_char(-9223372036854775808, '9999999999999999999')", "to_char(9223372036854775807, '9.9EEEE')",
    "to_char(-9223372036854775808, '9.99999999999999999999EEEE')", "to_char(2147483647, '9V99')", "to_char(2147483647, '9V9')",
    "to_char(214748364, '9V9')", "to_char(214748364, '9V99')", "to_char(1, '9V999999999')", "to_char(1, '9V9999999999')",
    "to_char(1::bigint, '9V999999999999999999')", "to_char(1::bigint, '9V9999999999999999999')", "to_char(922337203685477580::bigint, '9V9')",
    "to_char(922337203685477581::bigint, '9V9')", "to_char(1.5, '9V99')", "to_char(1.5, 'FM9V99')", "to_char(1.55, '9V9')", "to_char(0.5, '9V9')",
    "to_char(-1.25, '9V9')", "to_char(-1.25, 'S9V9')", "to_char(5, 'V')", "to_char(5, 'V9')", "to_char(5, 'V0')", "to_char(5, '9V')",
    "to_char(5, '0V')", "to_char(5, 'FM0V0')", "to_char(1234.5678, '9G999G999V99')", "to_char(1234.5678, '9G999D999')",
    "to_char(1234.5678, '9G999D999PR')", "to_char(-1234.5678, '9G999D999PR')", "to_char(-1234.5678, 'FM9G999D999PR')",
    "to_char(-1234.5678, '9G999D999MI')", "to_char(-1234.5678, '9G999D999SG')", "to_char(1234.5678, '9G999D999SG')",
    "to_char(1234.5678, '9G999D999PL')", "to_char(1234.5678, 'FM9G999D999PL')", "to_char(-1234.5678, 'FM9G999D999PL')",
    "to_char(-1234.5678, 'FM9G999D999MI')", "to_char(1234.5678, 'FM9G999D999MI')", "to_char(1234.5678, 'FMMI9G999D999')",
    "to_char(1234.5678, 'FMPL9G999D999')", "to_char(1234.5678, 'FMSG9G999D999')", "to_char(1234.5678, 'FMS9G999D999')",
    "to_char(-1234.5678, 'FMS9G999D999')", "to_char(-1234.5678, 'S9G999D999')", "to_char(-1234.5678, 'S9G999D999S')",
    "to_number('12,345.67', '99G999D99')", "to_number('12,345.67', '99,999.99')", "to_number('12345.67', '99999.99')",
    "to_number('-12345.67', '99999.99')", "to_number('-12345.67', 'S99999.99')", "to_number('12345.67-', '99999.99S')",
    "to_number('12345.67-', '99999.99MI')", "to_number('12345.67+', '99999.99PL')", "to_number('12345.67+', '99999.99SG')",
    "to_number('+12345.67', 'SG99999.99')", "to_number('<12345.67>', '99999.99PR')", "to_number('<12345.67>', '99999.99')",
    "to_number('12345.67', '99999.99PR')", "to_number(' 12345.67', '99999.99')", "to_number('  12345.67', '99999.99')",
    "to_number('12345.67 ', '99999.99')", "to_number('1 2345.67', '99999.99')", "to_number('12345', '99999')", "to_number('123456', '99999')",
    "to_number('1234567', '999999')", "to_number('12', '999')", "to_number('12', '9')", "to_number('12', '09')", "to_number('', '999')",
    "to_number(' ', '999')", "to_number('x', '999')", "to_number('abc', '999')", "to_number('abc', 'XXX')", "to_number('1', 'FM9')",
    "to_number('1.5', '9')", "to_number('1.5', '9.9')", "to_number('1.55', '9.9')", "to_number('1.5', '9.99')", "to_number('1.5', '99.9')",
    "to_number('.5', '9.9')", "to_number('.5', '.9')", "to_number('.5', '0.9')", "to_number('0.5', '.9')", "to_number('5.', '9.')",
    "to_number('5.', '9.9')", "to_number('.', '.')", "to_number('.', '9.9')", "to_number('-', '9')", "to_number('+', '9')", "to_number('-1', '9')",
    "to_number('+1', '9')", "to_number('- 1', '9')", "to_number('-  1', '99')", "to_number('1-', '9')", "to_number('1-', '9S')",
    "to_number('1-', '9MI')", "to_number('1+', '9PL')", "to_number('1+', '9SG')", "to_number('1-', '9SG')", "to_number('-1', 'MI9')",
    "to_number('-1', 'S9')", "to_number('+1', 'S9')", "to_number('1', 'S9')", "to_number('1', '9S')", "to_number('1-', 'S9')", "to_number('-1-', 'S9')",
    "to_number('--1', 'S9')", "to_number('-1', 'PL9')", "to_number('-1', 'SG9')", "to_number('1', 'SG9')", "to_number('1', 'MI9')",
    "to_number('1', 'PL9')", "to_number('1,234', '9,999')", "to_number('1,234', '9G999')", "to_number('1.234', '9G999')", "to_number('1,234', '9999')",
    "to_number('1234', '9,999')", "to_number('12,34', '9,999')", "to_number('1,,234', '9,999')", "to_number(',234', ',999')",
    "to_number('1,234,567', '9,999,999')", "to_number('1,234,567', '9,999')", "to_number('1,234.5', 'FM9,999.9')", "to_number('1234.5', 'FM9,999.9')",
    "to_number('1 234', '9 999')", "to_number('1234', '9 999')", "to_number('1x234', '9x999')", 'to_number(\'1x234\', \'9"x"999\')',
    'to_number(\'1x234\', \'9"y"999\')', 'to_number(\'1234\', \'9"x"999\')', 'to_number(\'1xy234\', \'9"xy"999\')',
    'to_number(\'1xy234\', \'9"x"999\')', 'to_number(\'1234\', \'9999"x"\')', 'to_number(\'1234x\', \'9999"x"\')', 'to_number(\'1234xx\', \'9999"x"\')',
    "to_number('1st', '9th')", "to_number('1st', '9TH')", "to_number('1', '9th')", "to_number('12nd', '99th')", "to_number('12', '99th')",
    "to_number('1.5th', '9.9th')", "to_number('1st5', '9th9')", "to_number('1234', '9V99')", "to_number('1234', '99V99')",
    "to_number('1234', '9999V99')", "to_number('1234', '99999V99')", "to_number('1234', 'V99')", "to_number('1234', '99V')", "to_number('12', '99V')",
    "to_number('12', '99V0')", "to_number('12.5', '99V9')", "to_number('-12', 'S99V9')", "to_number('1', '9V9')", "to_number('1', '9V99999999999')",
    "to_number('1', '9V999999999999999999999999999999')", "to_number('123', 'RN')", "to_number('XII', 'RN')", "to_number('12', '9.9EEEE')",
    "to_number('1.2e+01', '9.9EEEE')", "to_number('12', 'EEEE')", "to_number('1', 'C9')", "to_number('1', '9C')", "to_number('1', 'B9')",
    "to_number('0', 'B9')", "to_number('', 'B9')", "to_number('1', 'FMFM9')", "to_number('1', '99999999999999999999999999')",
    "to_number('12345678901234567890123456789', '99999999999999999999999999999')",
    "to_number('12345678901234567890123456789.5', '99999999999999999999999999999.9')", "to_number('1e5', '99999')", "to_number('1e5', '9e9')",
    "to_number('0x1F', '9999')", "to_number('١٢٣', '999')", "to_number('1٢', '99')", "to_number('é1', 'x9')", "to_number('é1', '9')",
    "to_number('1é', '9x')", "to_number('1', 'é9')", "to_number('éé1', 'é9')", "to_number(t, '999')", "to_number(v, '999')", "to_number(NULL, '999')",
    "to_number('1', NULL)", "to_number('1', '')", "to_number('', '')", "to_number(i, '999')", "to_number(1, '9')", "to_number('1', 1)",
    "to_number('1')", "to_number('1', '9', '9')", "to_number('007', '999')", "to_number('007', '9')", "to_number('0.5', '9.9')", "to_number('-0', '9')",
    "to_number('-0.0', '9.9')", "to_number('00.50', '99.99')", "to_number('12.5', '99.9') + 1", "to_number('12.5', '99.9') = 12.5",
    "to_number('12.5', '99.9')::text", "to_number('12.50', '99.99') * 2", "scale(to_number('12.5', '99.9'))", "scale(to_number('12.5', '99V9'))",
    "scale(to_number('1234', '99V99'))", "scale(to_number('1234', '99V99999999999999999999'))",
    "to_number('1234', '99V9999999999999999999999999999999999999999999999999999999999999999999999999999999999999999999999999999')",
    "to_char(timestamp '2024-03-05 14:07:09.123456', 'YYYY-MM-DD HH24:MI:SS.US')",
    "to_char(timestamp '2024-03-05 14:07:09.123456', 'YYYY-MM-DD HH12:MI:SS AM')", "to_char(w, 'YYYY-MM-DD HH24:MI:SS.MS')",
    "to_char(w, 'Y,YYY YYYY YYY YY Y')", "to_char(w, 'IYYY IYY IY I IW IDDD ID')", "to_char(w, 'MM MON Mon mon MONTH Month month')",
    "to_char(w, 'DD DDD D DAY Day day DY Dy dy')", "to_char(w, 'HH HH12 HH24 MI SS SSSS SSSSS')", "to_char(w, 'AM PM am pm A.M. P.M. a.m. p.m.')",
    "to_char(w, 'AD BC ad bc A.D. B.C. a.d. b.c.')", "to_char(w, 'Q WW W CC J RM rm')", "to_char(w, 'FF1 FF2 FF3 FF4 FF5 FF6 MS US')",
    "to_char(w, 'TZ tz TZH TZM OF')", "to_char(o, 'TZ tz TZH TZM OF')", "to_char(o, 'YYYY-MM-DD HH24:MI:SS TZ')",
    "to_char(o, 'YYYY-MM-DD HH24:MI:SS OF')", "to_char(o, 'FMOF')", "to_char(o, 'OFFM')", "to_char(o, 'TZHTZM')", "to_char(o, 'tzh:tzm')",
    "to_char(d, 'YYYY-MM-DD')", "to_char(d, 'DAY')", "to_char(d, 'TZ')", "to_char(d, 'OF')", "to_char(d, 'HH24:MI:SS')",
    'to_char(d, \'FMDay, FMDDth "of" FMMonth YYYY\')', "to_char(e, 'Day, DDth Month YYYY')", "to_char(m, 'HH24:MI:SS')", "to_char(m, 'HH12:MI:SS AM')",
    "to_char(m, 'YYYY')", "to_char(m, 'DD')", "to_char(m, 'MM')", "to_char(m, 'MON')", "to_char(m, 'TZ')", "to_char(m, 'OF')", "to_char(m, 'D')",
    "to_char(m, 'ID')", "to_char(m, 'DAY')", "to_char(m, 'AD')", "to_char(m, 'Q')", "to_char(m, 'CC')", "to_char(m, 'J')", "to_char(m, 'IW')",
    "to_char(m, 'IDDD')", "to_char(m, 'IYYY')", "to_char(m, 'W')", "to_char(m, 'WW')", "to_char(m, 'DDD')", "to_char(m, 'RM')",
    "to_char(m, 'MS US FF3')", "to_char(m, 'SSSS')", "to_char(m, 'Y,YYY')", "to_char(m, 'MI SS')", "to_char(time '24:00:00', 'HH24 HH12 AM')",
    "to_char(time '12:00', 'HH12 AM')", "to_char(time '00:30', 'HH12 AM')", "to_char(time '23:59:59.999999', 'HH24:MI:SS.US')",
    "to_char(k, 'HH24:MI:SS')", "to_char(k, 'YYYY MM DD HH24:MI:SS')", "to_char(k, 'Y,YYY CC Q')", "to_char(k, 'DD')", "to_char(k, 'DDD')",
    "to_char(k, 'MM')", "to_char(k, 'YYYY')", "to_char(k, 'YYY')", "to_char(k, 'YY')", "to_char(k, 'Y')", "to_char(k, 'RM')", "to_char(k, 'rm')",
    "to_char(k, 'HH')", "to_char(k, 'HH12')", "to_char(k, 'MI')", "to_char(k, 'SS')", "to_char(k, 'SSSS')", "to_char(k, 'MS')", "to_char(k, 'US')",
    "to_char(k, 'FF6')", "to_char(k, 'AM')", "to_char(k, 'TZ')", "to_char(k, 'TZH')", "to_char(k, 'OF')", "to_char(k, 'AD')", "to_char(k, 'MONTH')",
    "to_char(k, 'MON')", "to_char(k, 'DAY')", "to_char(k, 'DY')", "to_char(k, 'D')", "to_char(k, 'ID')", "to_char(k, 'WW')", "to_char(k, 'W')",
    "to_char(k, 'IW')", "to_char(k, 'IDDD')", "to_char(k, 'IYYY')", "to_char(k, 'IYY')", "to_char(k, 'IY')", "to_char(k, 'I')", "to_char(k, 'J')",
    "to_char(k, 'CC')", "to_char(k, 'Q')", "to_char(k, 'FMHH24:FMMI:FMSS')", "to_char(k, 'FMYYYY-FMMM-FMDD')",
    "to_char(interval '1 year 2 mons 3 days 04:05:06.789', 'YYYY-MM-DD HH24:MI:SS.MS')",
    "to_char(interval '-1 year -2 mons -3 days -04:05:06.789', 'YYYY-MM-DD HH24:MI:SS.MS')",
    "to_char(interval '-1 year -2 mons -3 days -04:05:06.789', 'FMYYYY-FMMM-FMDD FMHH24:FMMI:FMSS.FMMS')",
    "to_char(interval '25 hours', 'HH24 HH12 HH')", "to_char(interval '-25 hours', 'HH24 HH12 HH')", "to_char(interval '-13 hours', 'HH12')",
    "to_char(interval '-12 hours', 'HH12')", "to_char(interval '-1 hours', 'HH12 HH24 MI')", "to_char(interval '100 hours', 'HH24 SSSS')",
    "to_char(interval '-100 hours', 'HH24 SSSS')", "to_char(interval '2147483647 hours', 'HH24')", "to_char(interval '2562047788 hours', 'HH24 HH12')",
    "to_char(interval '178956970 years 7 mons', 'YYYY Y,YYY CC RM')", "to_char(interval '-178956970 years -8 mons', 'YYYY Y,YYY CC RM')",
    "to_char(interval '13 mons', 'YYYY MM RM rm')", "to_char(interval '-13 mons', 'YYYY MM RM rm')", "to_char(interval '12 mons', 'RM')",
    "to_char(interval '-12 mons', 'RM')", "to_char(interval '1 mon', 'RM')", "to_char(interval '-1 mon', 'RM')", "to_char(interval '11 mons', 'RM')",
    "to_char(interval '-11 mons', 'RM')", "to_char(interval '5 mons', 'Q')", "to_char(interval '-5 mons', 'Q')", "to_char(interval '1 mon', 'Q')",
    "to_char(interval '3 mons', 'Q')", "to_char(interval '2 mons', 'Q')", "to_char(interval '10 mons', 'Q')", "to_char(interval '150 years', 'CC')",
    "to_char(interval '-150 years', 'CC')", "to_char(interval '5 years', 'CC')", "to_char(interval '99 years', 'CC')",
    "to_char(interval '100 years', 'CC')", "to_char(interval '1000 years', 'CC')", "to_char(interval '12 years', 'YYYY YYY YY Y')",
    "to_char(interval '12345 years', 'YYYY YYY YY Y')", "to_char(interval '-12 years', 'YYYY YYY YY Y')",
    "to_char(interval '-12345 years', 'YYYY YYY YY Y Y,YYY')", "to_char(interval '12345 years', 'Y,YYY')", "to_char(interval '-12345 years', 'Y,YYY')",
    "to_char(interval '5 days', 'DD DDD WW W')", "to_char(interval '-5 days', 'DD DDD WW W')", "to_char(interval '35 days', 'DD DDD WW W')",
    "to_char(interval '1 mon 35 days', 'DD DDD WW W')", "to_char(interval '1 year 35 days', 'DDD')",
    "to_char(interval '1 day 1.5 seconds', 'SS MS US FF1 FF2 FF3 FF4 FF5 FF6')", "to_char(interval '-1.5 seconds', 'SS MS US FF1 FF2 FF3 FF4 FF5 FF6')",
    "to_char(interval '-0.000001 seconds', 'SS MS US FF6')", "to_char(interval '0.5 seconds', 'FMSS FMMS')",
    "to_char(interval '-0.5 seconds', 'FMSS FMMS')", "to_char(interval '-0.5 seconds', 'SSth MSth')",
    "to_char(interval '1 hour', 'HHth HH12th HH24th')", "to_char(interval '-1 hour', 'HHth HH12th HH24th MIth')",
    "to_char(interval '1 hour 2 min 3 sec', 'HHth MIth SSth')", "to_char(interval '11 hours', 'HHth')", "to_char(interval '12 hours', 'HHth')",
    "to_char(interval '13 hours', 'HH12th HH24th')", "to_char(interval '22 hours', 'HH24th')", "to_char(interval '23 hours', 'HH24th')",
    "to_char(interval '21 hours', 'HH24TH')", "to_char(interval '1 day 2 hours', 'DDth DDDth')",
    "to_char(interval '1 year 2 mons', 'MMth YYYYth YYth Yth CCth')", "to_char(interval '1 year 2 mons', 'Qth')",
    "to_char(interval '5 mons', 'Wth WWth')", "to_char(interval '1 day', 'Jth')", "to_char(interval '1 day', 'J')",
    "to_char(interval '1 year 1 day', 'J')", "to_char(interval '1 mon 1 day', 'J')", "to_char(interval '1 day', 'IW IDDD')",
    "to_char(interval '1 mon 40 days', 'IW IDDD IYYY')", "to_char(interval '-1 mon -40 days', 'IW IDDD IYYY')",
    "to_char(interval '1 year', 'IW IDDD IYYY IYY IY I')", "to_char(interval '5 years 7 mons 40 days', 'IW IDDD IYYY IYY IY I J')",
    "to_char(interval '-5 years -7 mons -40 days', 'IW IDDD IYYY IYY IY I J')", "to_char(date '2021-01-03', 'IYYY-IW-ID IDDD')",
    "to_char(date '2021-01-04', 'IYYY-IW-ID IDDD')", "to_char(date '2020-12-31', 'IYYY-IW-ID IDDD')", "to_char(date '2019-12-30', 'IYYY-IW-ID IDDD')",
    "to_char(date '2016-01-03', 'IYYY-IW-ID IDDD')", "to_char(date '0001-01-01', 'IYYY-IW-ID IDDD IYY IY I')",
    "to_char(date '0001-01-01 BC', 'IYYY-IW-ID IDDD IYY IY I YYYY')", "to_char(date '4714-11-24 BC', 'IYYY-IW-ID IDDD J DAY')",
    "to_char(date '5874897-12-31', 'IYYY-IW-ID IDDD J DAY')", "to_char(date '0044-03-15 BC', 'YYYY YYY YY Y AD BC CC J Y,YYY')",
    "to_char(date '0001-12-31 BC', 'YYYY YYY YY Y AD BC CC J Y,YYY')", "to_char(date '0001-01-01 BC', 'YYYY YYY YY Y AD BC CC')",
    "to_char(date '0100-12-31 BC', 'CC')", "to_char(date '0101-01-01 BC', 'CC')", "to_char(date '0100-12-31', 'CC')",
    "to_char(date '0101-01-01', 'CC')", "to_char(date '2000-12-31', 'CC')", "to_char(date '2001-01-01', 'CC')",
    "to_char(date '12345-01-01', 'CC YYYY YYY YY Y Y,YYY')", "to_char(date '12345-01-01', 'FMYYYY FMYYY FMYY FMY')",
    "to_char(date '2024-02-29', 'DDD WW W Q D ID')", "to_char(date '2023-12-31', 'DDD WW W Q D ID')", "to_char(date '2024-12-31', 'DDD WW W Q D ID')",
    "to_char(date '2024-01-01', 'DDD WW W Q D ID')", "to_char(date '2024-01-07', 'DDD WW W Q D ID')", "to_char(date '2024-01-08', 'DDD WW W Q D ID')",
    "to_char(date '2024-01-31', 'DDD WW W Q D ID')", "to_char(date '2024-02-01', 'DDD WW W Q D ID')", "to_char(date '2024-04-01', 'Q RM')",
    "to_char(date '2024-12-01', 'Q RM rm')", "to_char(date '2024-01-01', 'RM')", "to_char(date '2024-03-01', 'RM FMRM')",
    "to_char(date '2024-08-01', 'RM FMRM')", "to_char(date '2024-09-01', 'RM FMRM')", "to_char(date '2024-04-01', 'RM FMRM rm FMrm')",
    "to_char(date '2024-03-05', 'FMDD FMMM FMYYYY FMDDD FMDay FMMonth FMMON')", "to_char(date '2024-03-05', 'FMDD-FMMM-FMYY')",
    "to_char(date '2024-03-05', 'FM DD')", "to_char(date '2024-03-05', 'FMFMDD')", "to_char(date '2024-03-05', 'FMTMDD')",
    "to_char(date '2024-03-05', 'DDTH DDth DDDTH DDDth MMth YYYYth Dth IDth Wth WWth IWth Qth CCth Jth')", "to_char(date '2024-03-01', 'DDth')",
    "to_char(date '2024-03-02', 'DDth')", "to_char(date '2024-03-03', 'DDth')", "to_char(date '2024-03-04', 'DDth')",
    "to_char(date '2024-03-11', 'DDth')", "to_char(date '2024-03-12', 'DDth')", "to_char(date '2024-03-13', 'DDth')",
    "to_char(date '2024-03-21', 'DDTH')", "to_char(date '2024-03-22', 'DDTH')", "to_char(date '2024-03-23', 'DDTH')",
    "to_char(date '2024-03-31', 'DDTH')", "to_char(date '2024-03-05', 'MONTHth')", "to_char(date '2024-03-05', 'DAYth')",
    "to_char(date '2024-03-05', 'Monthth')", "to_char(date '2024-03-05', 'AMth')", "to_char(date '2024-03-05', 'TZth')",
    "to_char(date '2024-03-05', 'OFth')", "to_char(date '2024-03-05', 'RMth')", "to_char(date '2024-03-05', 'SPDD')",
    "to_char(date '2024-03-05', 'DDSP')", "to_char(date '2024-03-05', 'DDspth')", "to_char(date '2024-03-05', 'DDSPTH')",
    "to_char(date '2024-03-05', 'DDTHSP')", "to_char(date '2024-03-05', 'DDTHTH')", "to_char(date '2024-03-05', 'DDthTH')",
    "to_char(date '2024-03-05', 'fmDD')", "to_char(date '2024-03-05', 'fmdd')", "to_char(date '2024-03-05', 'fmddth')",
    "to_char(date '2024-03-05', 'Fmdd')", "to_char(date '2024-03-05', 'dd')", "to_char(date '2024-03-05', 'Dd')", "to_char(date '2024-03-05', 'dD')",
    "to_char(date '2024-03-05', 'YyYy')", "to_char(date '2024-03-05', 'yyyy')", "to_char(date '2024-03-05', 'MoN')",
    "to_char(date '2024-03-05', 'MOn')", "to_char(date '2024-03-05', 'MoNth')", "to_char(date '2024-03-05', 'mONTH')",
    "to_char(date '2024-03-05', 'Mm')", "to_char(date '2024-03-05', 'mM')", "to_char(date '2024-03-05', 'hH')", "to_char(date '2024-03-05', 'Hh24')",
    "to_char(date '2024-03-05', 'a.M.')", "to_char(date '2024-03-05', 'A.m.')", "to_char(date '2024-03-05', 'Am')", "to_char(date '2024-03-05', 'aM')",
    "to_char(date '2024-03-05', 'Pm')", "to_char(date '2024-03-05', 'Ad')", "to_char(date '2024-03-05', 'bC')", "to_char(date '2024-03-05', 'ff1')",
    "to_char(date '2024-03-05', 'Ff1')", "to_char(date '2024-03-05', 'FF0')", "to_char(date '2024-03-05', 'FF7')", "to_char(date '2024-03-05', 'FF')",
    "to_char(date '2024-03-05', 'F')", "to_char(date '2024-03-05', 'fx')", "to_char(date '2024-03-05', 'FX')", "to_char(date '2024-03-05', 'FXDD')",
    "to_char(date '2024-03-05', 'DD FX')", "to_char(date '2024-03-05', 'FXFM')", "to_char(date '2024-03-05', 'FMFX')",
    "to_char(date '2024-03-05', 'FXFXDD')", "to_char(date '2024-03-05', 'FXth')", "to_char(date '2024-03-05', 'ssss sssss SSSS SSSSS')",
    "to_char(date '2024-03-05', 'SSSSSS')", "to_char(date '2024-03-05', 'SSS')", "to_char(date '2024-03-05', 'SSSSSSSSSS')",
    "to_char(date '2024-03-05', 'YYYYY')", "to_char(date '2024-03-05', 'YYYYYYYYY')", "to_char(date '2024-03-05', 'Y,YYY,YYY')",
    "to_char(date '2024-03-05', 'Y,YY')", "to_char(date '2024-03-05', 'y,yyy')", "to_char(date '2024-03-05', 'Y,YYYth')",
    "to_char(date '2024-03-05', 'HH24HH12HH')", "to_char(date '2024-03-05', 'HH2')", "to_char(date '2024-03-05', 'HH1')",
    "to_char(date '2024-03-05', 'HH123')", "to_char(date '2024-03-05', 'IDDDD')", "to_char(date '2024-03-05', 'IDD')",
    "to_char(date '2024-03-05', 'II')", "to_char(date '2024-03-05', 'IYYYY')", "to_char(date '2024-03-05', 'IIYY')",
    "to_char(date '2024-03-05', 'WWW')", "to_char(date '2024-03-05', 'DDDD')", "to_char(date '2024-03-05', 'DDDDD')",
    "to_char(date '2024-03-05', 'MMM')", "to_char(date '2024-03-05', 'MMMM')", "to_char(date '2024-03-05', 'MONTHS')",
    "to_char(date '2024-03-05', 'MONS')", "to_char(date '2024-03-05', 'Days')", "to_char(date '2024-03-05', 'DAYS')",
    "to_char(date '2024-03-05', 'Dys')", "to_char(date '2024-03-05', 'Dyd')", "to_char(date '2024-03-05', 'T')", "to_char(date '2024-03-05', 'TZZ')",
    "to_char(date '2024-03-05', 'TZHH')", "to_char(date '2024-03-05', 'TZMM')", "to_char(date '2024-03-05', 'TZHM')", "to_char(date '2024-03-05', 'O')",
    "to_char(date '2024-03-05', 'OFF')", "to_char(date '2024-03-05', 'E')", "to_char(date '2024-03-05', 'B')", "to_char(date '2024-03-05', 'BCD')",
    "to_char(date '2024-03-05', 'G')", "to_char(date '2024-03-05', 'K')", "to_char(date '2024-03-05', 'L')", "to_char(date '2024-03-05', 'N')",
    "to_char(date '2024-03-05', 'R')", "to_char(date '2024-03-05', 'RMM')", "to_char(date '2024-03-05', 'V')", "to_char(date '2024-03-05', 'X')",
    "to_char(date '2024-03-05', 'Z')", "to_char(date '2024-03-05', 'x')", "to_char(date '2024-03-05', ' ')", "to_char(date '2024-03-05', '  DD  ')",
    'to_char(date \'2024-03-05\', \'DD""DD\')', 'to_char(date \'2024-03-05\', \'"DD"\')', 'to_char(date \'2024-03-05\', \'"DD\')',
    'to_char(date \'2024-03-05\', \'DD"\')', 'to_char(date \'2024-03-05\', \'"""\')', 'to_char(date \'2024-03-05\', \'"a\\"b"\')',
    'to_char(date \'2024-03-05\', \'"a\\\\b"\')', 'to_char(date \'2024-03-05\', \'"a\\b"\')', 'to_char(date \'2024-03-05\', \'"a\\"\')',
    'to_char(date \'2024-03-05\', \'"\\\')', 'to_char(date \'2024-03-05\', \'a\\"b\')', "to_char(date '2024-03-05', 'a\\b')",
    "to_char(date '2024-03-05', 'a\\\\b')", "to_char(date '2024-03-05', 'a\\')", "to_char(date '2024-03-05', '\\DD')",
    'to_char(date \'2024-03-05\', \'\\"DD\')', 'to_char(date \'2024-03-05\', \'"\\DD"\')', 'to_char(date \'2024-03-05\', \'"ž"DD\')',
    "to_char(date '2024-03-05', 'žDD')", "to_char(date '2024-03-05', 'DDž')", 'to_char(date \'2024-03-05\', \'"žlutý kůň" YYYY\')',
    'to_char(date \'2024-03-05\', \'FM"ž"DD\')', 'to_char(date \'2024-03-05\', \'"ž\\""DD\')', "to_char(date '2024-03-05', '😀DD')",
    'to_char(date \'2024-03-05\', \'"😀"\')', "to_char(date '2024-03-05', 'FM😀')",
    "to_char(date '2024-03-05', t)", "to_char(date '2024-03-05', v)", "to_char(NULL::date, 'YYYY')", 'to_char(d, NULL)', "to_char(d, '')",
    "to_char(w, '')", "to_char(o, '')", "to_char(k, '')", "to_char(m, '')", "to_char(d, ' ')", "to_char(w, ' ')", 'to_char(d)',
    "to_char(d, 'YYYY', 'x')", 'to_char(1, 2)', 'to_char(1, true)', "to_char(true, 'x')", "to_char(t, 'x')", "to_char(b, 'x')", "to_char('x', 'x')",
    "to_char('2024-01-01', 'YYYY')", "to_char('1', '9')", "to_char(NULL, '9')", 'to_char(NULL, NULL)', "to_char(NULL::text, '9')",
    "to_char(timestamp '294276-12-31 23:59:59.999999', 'YYYY-MM-DD HH24:MI:SS.US')",
    "to_char(timestamp '4714-11-24 00:00 BC', 'YYYY-MM-DD HH24:MI:SS J')", "to_char(timestamp '0001-01-01 00:00 BC', 'YYYY-MM-DD HH24:MI:SS J AD')",
    "to_char(timestamp '0001-12-31 23:59:59.999999 BC', 'YYYY-MM-DD HH24:MI:SS.US J AD')",
    "to_char(timestamptz '294276-12-31 23:59:59.999999+00', 'YYYY-MM-DD HH24:MI:SS.US TZ OF')",
    "to_char(timestamptz '4714-11-24 00:00:00+00 BC', 'YYYY-MM-DD HH24:MI:SS TZ OF TZH TZM')",
    "to_char(timestamptz '1890-01-01 12:00 Asia/Tokyo', 'YYYY-MM-DD HH24:MI:SS TZ OF TZH TZM tz')",
    "to_char(timestamptz '1900-01-01 12:00 Europe/Prague', 'YYYY-MM-DD HH24:MI:SS TZ OF TZH TZM')",
    "to_char(timestamptz '1850-01-01 12:00 Europe/Prague', 'YYYY-MM-DD HH24:MI:SS TZ OF TZH TZM')",
    "to_char(timestamptz '2026-07-01 12:00 Europe/Prague', 'TZ OF TZH TZM')",
    "to_char(timestamptz '2026-07-01 12:00 America/St_Johns', 'TZ OF TZH TZM FMOF')",
    "to_char(timestamptz '2026-07-01 12:00 Asia/Kolkata', 'TZ OF TZH TZM FMOF')", "to_char(timestamptz '2026-07-01 12:00-03', 'TZ OF TZH TZM')",
    "to_char(timestamptz '2026-07-01 12:00', 'TZ')", "to_char(timestamptz '2026-07-01 12:00', 'TZTZTZ')",
    "to_char(timestamptz '2026-07-01 12:00', 'tztz')", "to_char(timestamptz '2026-01-01 12:00', 'TZ OF')", "to_char(o + interval '6 months', 'TZ OF')",
    "to_char(date_trunc('year', o), 'TZ OF')", "to_char(timestamptz '2026-07-01 12:00:00.5', 'MS US FF1 FF2 FF3 FF4 FF5 FF6 SS')",
    "to_char(timestamptz '2026-07-01 12:00:00.123456', 'MS US FF1 FF2 FF3 FF4 FF5 FF6 SS')",
    "to_char(timestamp '2026-07-01 12:00:00.999999', 'MS US FF1 FF2 FF3 FF4 FF5 FF6 SS')",
    "to_char(timestamp '2026-07-01 00:00:00', 'HH HH12 HH24 AM')", "to_char(timestamp '2026-07-01 12:00:00', 'HH HH12 HH24 AM')",
    "to_char(timestamp '2026-07-01 11:59:59', 'HH HH12 HH24 AM')", "to_char(timestamp '2026-07-01 23:59:59', 'HH HH12 HH24 AM')",
    "to_char(timestamp '2026-07-01 01:00:00', 'HH HH12 HH24 AM')", "to_char(timestamp '2026-07-01 13:00:00', 'HH HH12 HH24 AM')",
    "to_char(timestamp '2026-07-01 13:00:00', 'FMHH FMHH12 FMHH24 FMAM')", "to_char(timestamp '2026-07-01 13:05:07', 'FMHH FMMI FMSS')",
    "to_char(timestamp '2026-07-01 13:05:07', 'HHth MIth SSth')", "to_char(timestamp '2026-07-01 13:05:07.123456', 'MSth USth FF3th')",
    "to_char(timestamp '2026-07-01 13:05:07', 'SSSSth SSSSSth')", "to_char(timestamp '2026-07-01 13:05:07', 'SSSS SSSSS')",
    "to_char(timestamp '2026-07-01 00:00:00', 'SSSS')", "to_char(timestamp '2026-07-01 23:59:59', 'SSSS')",
    "to_char(timestamp '2026-07-01 13:05:07', 'FMSSSS')", "to_char(timestamp '2026-07-01 13:05:07', 'FF')", 'to_char(w, \'YYYY-MM-DD"T"HH24:MI:SS\')',
    'to_char(w, \'YYYY-MM-DD"T"HH24:MI:SS.US\')', "to_char(w, 'DD.MM.YYYY HH24:MI')", "to_char(w, 'FMDD.FMMM.YYYY')", "to_char(w, 'Day, DD Mon YYYY')",
    "to_char(w, 'FMDay, FMDD FMMon FMYYYY')", "to_char(w, 'DAY, DD MON YYYY')", "to_char(w, 'day, dd mon yyyy')", "to_char(w, 'Dy, DD Mon YYYY')",
    "to_char(w, 'W/WW/Q')", 'to_char(w, \'IYYY-"W"IW-ID\')', 'to_char(w, \'YYYY"-W"IW\')', "to_char(w, 'J')", "to_char(w, 'Jth')",
    "to_char(w, 'YYYY') = extract(year from w)::text", "to_char(w, 'YYYY')::int", "to_char(w, 'MM')::int + 1",
    "to_char(coalesce(w, timestamp '2024-01-01'), 'YYYY')", "to_char(w + interval '1 day', 'DD')", "length(to_char(w, 'DAY'))",
    "length(to_char(w, 'FMDAY'))", "to_char(w, 'DAY') = 'SUNDAY   '", "upper(to_char(w, 'Month'))", "to_char(w, 'YYYY') || to_char(w, 'MM')",
    "to_char(date '2024-03-05', 'YYYY') || '!'", "to_char(1, '9') || to_char(2, '9')", "to_char(i, '9') || to_char(j, '9')",
    "to_date('2024-03-05', 'YYYY-MM-DD')", "to_date('20240305', 'YYYYMMDD')", "to_date('2024 03 05', 'YYYY MM DD')",
    "to_date('2024/3/5', 'YYYY/MM/DD')", "to_date('5 March 2024', 'DD Month YYYY')", "to_date('5 Mar 2024', 'DD Mon YYYY')",
    "to_date('5 MARCH 2024', 'DD MONTH YYYY')", "to_date('5 march 2024', 'DD month YYYY')", "to_date('5 Marc 2024', 'DD Month YYYY')",
    "to_date('5 Ma 2024', 'DD Month YYYY')", "to_date('5 May 2024', 'DD Month YYYY')", "to_date('5 Mayo 2024', 'DD Month YYYY')",
    "to_date('5 Mar 2024', 'DD Month YYYY')", "to_date('5 March 2024', 'DD Mon YYYY')", "to_date('5 Marchxx 2024', 'DD Mon YYYY')",
    "to_date('2024-03-05', 'YYYY-MM')", "to_date('2024-03', 'YYYY-MM-DD')", "to_date('2024', 'YYYY-MM-DD')", "to_date('', 'YYYY-MM-DD')",
    "to_date(' ', 'YYYY-MM-DD')", "to_date('2024-03-05', '')", "to_date('', '')", "to_date('x', '')", "to_date('2024-03-05', ' ')",
    "to_date('2024-03-05', 'YYYY-MM-DD HH24')", "to_date('2024-03-05 10', 'YYYY-MM-DD HH24')", "to_date('2024-03-05 25', 'YYYY-MM-DD HH24')",
    "to_date('2024-03-05 24', 'YYYY-MM-DD HH24')", "to_date('2024-03-05 23', 'YYYY-MM-DD HH24')", "to_date('2024-03-05 13', 'YYYY-MM-DD HH12')",
    "to_date('2024-03-05 12', 'YYYY-MM-DD HH12')", "to_date('2024-03-05 0', 'YYYY-MM-DD HH12')", "to_date('2024-03-05 1', 'YYYY-MM-DD HH12')",
    "to_date('2024-03-05 1 PM', 'YYYY-MM-DD HH12 AM')", "to_date('2024-03-05 1 pm', 'YYYY-MM-DD HH12 AM')",
    "to_date('2024-03-05 1 p.m.', 'YYYY-MM-DD HH12 A.M.')", "to_date('2024-03-05 1 x', 'YYYY-MM-DD HH12 AM')",
    "to_date('2024-03-05 1 AM', 'YYYY-MM-DD HH24 AM')", "to_date('2024-03-05 13 AM', 'YYYY-MM-DD HH24 AM')",
    "to_date('2024-03-05 13', 'YYYY-MM-DD HH')", "to_date('2024-03-05 1', 'YYYY-MM-DD HH AM')", "to_date('2024-02-30', 'YYYY-MM-DD')",
    "to_date('2024-02-29', 'YYYY-MM-DD')", "to_date('2023-02-29', 'YYYY-MM-DD')", "to_date('2024-13-01', 'YYYY-MM-DD')",
    "to_date('2024-00-01', 'YYYY-MM-DD')", "to_date('2024-01-00', 'YYYY-MM-DD')", "to_date('2024-01-32', 'YYYY-MM-DD')",
    "to_date('2024-04-31', 'YYYY-MM-DD')", "to_date('2024-02-31', 'YYYY-MM-DD')", "to_date('02-31', 'MM-DD')", "to_date('02-30', 'MM-DD')",
    "to_date('02-29', 'MM-DD')", "to_date('02', 'MM')", "to_date('31', 'DD')", "to_date('13', 'MM')", "to_date('0', 'MM')", "to_date('0', 'DD')",
    "to_date('32', 'DD')", "to_date('2024', 'YYYY')", "to_date('24', 'YY')", "to_date('70', 'YY')", "to_date('69', 'YY')", "to_date('99', 'YY')",
    "to_date('00', 'YY')", "to_date('0', 'YY')", "to_date('1', 'Y')", "to_date('9', 'Y')", "to_date('0', 'Y')", "to_date('024', 'YYY')",
    "to_date('999', 'YYY')", "to_date('520', 'YYY')", "to_date('519', 'YYY')", "to_date('100', 'YYY')", "to_date('099', 'YYY')", "to_date('70', 'YYY')",
    "to_date('2', 'YYY')", "to_date('20', 'YYYY')", "to_date('200', 'YYYY')", "to_date('2000', 'YYYY')", "to_date('02000', 'YYYY')",
    "to_date('12345', 'YYYY')", "to_date('123456', 'YYYY')", "to_date('1234567', 'YYYY')", "to_date('5874897', 'YYYY')", "to_date('5874898', 'YYYY')",
    "to_date('5874897-12-31', 'YYYY-MM-DD')", "to_date('5874897-12-31', 'FMYYYY-MM-DD')", "to_date('5874898-01-01', 'FMYYYY-MM-DD')",
    "to_date('5874897 12 31', 'YYYY MM DD')", "to_date('294277-01-01', 'FMYYYY-MM-DD')", "to_date('-1', 'YYYY')",
    "to_date('-2024-03-05', 'YYYY-MM-DD')", "to_date('2024-03--05', 'YYYY-MM-DD')", "to_date('4714-11-24 BC', 'YYYY-MM-DD BC')",
    "to_date('4714-11-23 BC', 'YYYY-MM-DD BC')", "to_date('4713-11-24 BC', 'YYYY-MM-DD BC')", "to_date('4714-11-24 AD', 'YYYY-MM-DD BC')",
    "to_date('0001-01-01 BC', 'YYYY-MM-DD BC')", "to_date('0001-01-01 AD', 'YYYY-MM-DD AD')", "to_date('0001-01-01 bc', 'YYYY-MM-DD BC')",
    "to_date('0001-01-01 B.C.', 'YYYY-MM-DD B.C.')", "to_date('0001-01-01 BC', 'YYYY-MM-DD B.C.')", "to_date('0001-01-01 B.C.', 'YYYY-MM-DD BC')",
    "to_date('0001-01-01 a.d.', 'YYYY-MM-DD B.C.')", "to_date('0001-01-01 x', 'YYYY-MM-DD BC')", "to_date('1 BC', 'Y BC')", "to_date('0 BC', 'Y BC')",
    "to_date('0', 'YYYY')", "to_date('0000', 'YYYY')", "to_date('0000-01-01', 'YYYY-MM-DD')", "to_date('0000-01-01 BC', 'YYYY-MM-DD BC')",
    "to_date('0 AD', 'YYYY AD')", "to_date('1 AD', 'YYYY AD')", "to_date('21 CC', 'CC AD')", "to_date('21', 'CC')", "to_date('21 24', 'CC YY')",
    "to_date('21 00', 'CC YY')", "to_date('21 0', 'CC Y')", "to_date('21 BC 24', 'CC BC YY')", "to_date('21 BC 00', 'CC BC YY')",
    "to_date('21 BC', 'CC BC')", "to_date('1 BC', 'CC BC')", "to_date('0 BC', 'CC BC')", "to_date('0', 'CC')", "to_date('00', 'CC')",
    "to_date('1', 'CC')", "to_date('100', 'CC')", "to_date('59999', 'CC')", "to_date('21 2024', 'CC YYYY')", "to_date('21 024', 'CC YYY')",
    "to_date('21 24', 'CC YYY')", "to_date('21 4', 'CC YY')", "to_date('21 4', 'CC Y')", "to_date('2024 21', 'YYYY CC')", "to_date('24 21', 'YY CC')",
    "to_date('24 21 BC', 'YY CC BC')", "to_date('24 21', 'YY CC BC')", "to_date('2459000', 'J')", "to_date('0', 'J')", "to_date('1', 'J')",
    "to_date('2451545', 'J')", "to_date('5373484', 'J')", "to_date('5373485', 'J')", "to_date('2147483647', 'J')", "to_date('-1', 'J')",
    "to_date('2459000', 'FMJ')", "to_date('2459000 2024', 'J YYYY')", "to_date('2459000 03', 'J MM')", "to_date('2459000 05', 'J DD')",
    "to_date('2459000 03 05', 'J MM DD')", 'to_date(\'2024-W10\', \'IYYY-"W"IW\')', "to_date('2024-10', 'IYYY-IW')",
    "to_date('2024-10-3', 'IYYY-IW-ID')", "to_date('2024-10-7', 'IYYY-IW-ID')", "to_date('2024-10-0', 'IYYY-IW-ID')",
    "to_date('2024-10-8', 'IYYY-IW-ID')", "to_date('2024-53-1', 'IYYY-IW-ID')", "to_date('2020-53-1', 'IYYY-IW-ID')",
    "to_date('2020-53-7', 'IYYY-IW-ID')", "to_date('2020-54-1', 'IYYY-IW-ID')", "to_date('2020-0-1', 'IYYY-IW-ID')",
    "to_date('2020-00-1', 'IYYY-IW-ID')", "to_date('2020-100-1', 'IYYY-IW-ID')", "to_date('2020-1-1', 'IYYY-IW-ID')", "to_date('2020-1', 'IYYY-IDDD')",
    "to_date('2020-001', 'IYYY-IDDD')", "to_date('2020-365', 'IYYY-IDDD')", "to_date('2020-371', 'IYYY-IDDD')", "to_date('2020-372', 'IYYY-IDDD')",
    "to_date('2020-0', 'IYYY-IDDD')", "to_date('20-1', 'IY-IW')", "to_date('0-1', 'I-IW')", "to_date('0-1', 'IYY-IW')", "to_date('2021-1', 'IYYY-IW')",
    "to_date('2021-1-1', 'IYYY-IW-ID')", "to_date('2021-1-1', 'IYYY-IW-D')", "to_date('2021-1-1', 'IYYY-W-D')", "to_date('2021-1-1', 'IYYY-WW-DD')",
    "to_date('2021-1-1', 'IYYY-WW-ID')", "to_date('2021-1-1', 'YYYY-IW-ID')", "to_date('2021-1-1', 'YYYY-IW-MM')", "to_date('2021-1-1', 'YYYY-IW-DD')",
    "to_date('2021-1', 'IYYY-MM')", "to_date('2021-1', 'IYYY-DD')", "to_date('2021-1', 'IYYY-DDD')", "to_date('2021-1', 'IYYY-WW')",
    "to_date('2021-1', 'YYYY-IDDD')", "to_date('2021-1', 'YYYY-IW')", "to_date('2021-1', 'YYYY-W')", "to_date('2021-1', 'IYYY-W')",
    "to_date('2021-1', 'IYYY-Q')", "to_date('2024-61', 'YYYY-DDD')", "to_date('2024-60', 'YYYY-DDD')", "to_date('2023-60', 'YYYY-DDD')",
    "to_date('2024-366', 'YYYY-DDD')", "to_date('2023-366', 'YYYY-DDD')", "to_date('2024-367', 'YYYY-DDD')", "to_date('2024-0', 'YYYY-DDD')",
    "to_date('2024-1', 'YYYY-DDD')", "to_date('2024-001', 'YYYY-DDD')", "to_date('2024-1', 'YYYY-FMDDD')", "to_date('2024-100', 'YYYY-DDD')",
    "to_date('100', 'DDD')", "to_date('2024', 'DDD')", "to_date('2024-100 03', 'YYYY-DDD MM')", "to_date('2024-100 05', 'YYYY-DDD DD')",
    "to_date('2024-100 03 05', 'YYYY-DDD MM DD')", "to_date('2024-100 01 01', 'YYYY-DDD MM DD')", "to_date('2024-100 1 5', 'YYYY-DDD MM DD')",
    "to_date('2024-100 02 01', 'YYYY-DDD MM DD')", "to_date('2024-100 01 02', 'YYYY-DDD MM DD')", "to_date('2024-100 2', 'YYYY-DDD MM')",
    "to_date('2024-100 1', 'YYYY-DDD MM')", "to_date('2024-100 1', 'YYYY-DDD DD')", "to_date('2024-100 2', 'YYYY-DDD DD')",
    "to_date('2024-100 BC', 'YYYY-DDD BC')", "to_date('1 100 BC', 'YYYY DDD BC')", "to_date('100 BC', 'DDD BC')", "to_date('100', 'DDD AD')",
    "to_date('2024-10', 'YYYY-WW')", "to_date('2024-1', 'YYYY-WW')", "to_date('2024-53', 'YYYY-WW')", "to_date('2024-54', 'YYYY-WW')",
    "to_date('2024-0', 'YYYY-WW')", "to_date('2024-10-3', 'YYYY-WW-D')", "to_date('2024-10 03', 'YYYY-WW MM')", "to_date('2024-1 3', 'YYYY-W MM')",
    "to_date('2024-1', 'YYYY-W')", "to_date('2024-5', 'YYYY-W')", "to_date('2024-0', 'YYYY-W')", "to_date('2024-6', 'YYYY-W')",
    "to_date('2024 03 3', 'YYYY MM W')", "to_date('2024 03 5', 'YYYY MM W')", "to_date('2024 03 5 20', 'YYYY MM W DD')",
    "to_date('2024 03 5 1', 'YYYY MM W DD')", "to_date('2024-3-5', 'YYYY-Q-MM')", "to_date('2024-4 5', 'YYYY-Q MM')", "to_date('2024-4', 'YYYY-Q')",
    "to_date('4', 'Q')", "to_date('Q', 'Q')", "to_date('2024-03-05 Tuesday', 'YYYY-MM-DD Day')", "to_date('2024-03-05 Mon', 'YYYY-MM-DD Dy')",
    "to_date('2024-03-05 monday', 'YYYY-MM-DD day')", "to_date('2024-03-05 MONDAY', 'YYYY-MM-DD DAY')", "to_date('2024-03-05 xxx', 'YYYY-MM-DD DY')",
    "to_date('2024-03-05 3', 'YYYY-MM-DD D')", "to_date('2024-03-05 3', 'YYYY-MM-DD ID')", "to_date('2024-03-05 0', 'YYYY-MM-DD ID')",
    "to_date('2024-03-05 8', 'YYYY-MM-DD ID')", "to_date('2024-03-05 7', 'YYYY-MM-DD ID')", "to_date('2024-03-05 8', 'YYYY-MM-DD D')",
    "to_date('2024-03-05 0', 'YYYY-MM-DD D')", "to_date('2024-03-05 Mon Tue', 'YYYY-MM-DD Dy Dy')", "to_date('2024-03-05 Mon 2', 'YYYY-MM-DD Dy D')",
    "to_date('2024-03-05 Mon 1', 'YYYY-MM-DD Dy D')", "to_date('2024-03-05 Mon 2', 'YYYY-MM-DD Dy ID')",
    "to_date('2024-03-05 Mon 1', 'YYYY-MM-DD Dy ID')", "to_date('2024-Mar-05', 'YYYY-Mon-DD')", "to_date('2024-Mar-05', 'YYYY-MM-DD')",
    "to_date('2024-03-05', 'YYYY-Mon-DD')", "to_date('2024-Mar 03 05', 'YYYY-Mon MM DD')", "to_date('2024-Mar 04 05', 'YYYY-Mon MM DD')",
    "to_date('2024-Mar Apr', 'YYYY-Mon Mon')", "to_date('2024-Mar Mar', 'YYYY-Mon Mon')", "to_date('2024-Mar March', 'YYYY-Mon Month')",
    "to_date('2024-Mar April', 'YYYY-Mon Month')", "to_date('2024-III-05', 'YYYY-RM-DD')", "to_date('2024-iii-05', 'YYYY-RM-DD')",
    "to_date('2024-IV-05', 'YYYY-RM-DD')", "to_date('2024-XII-05', 'YYYY-RM-DD')", "to_date('2024-XI-05', 'YYYY-RM-DD')",
    "to_date('2024-X-05', 'YYYY-RM-DD')", "to_date('2024-IX-05', 'YYYY-RM-DD')", "to_date('2024-VIII-05', 'YYYY-RM-DD')",
    "to_date('2024-VII-05', 'YYYY-RM-DD')", "to_date('2024-VI-05', 'YYYY-RM-DD')", "to_date('2024-V-05', 'YYYY-RM-DD')",
    "to_date('2024-II-05', 'YYYY-RM-DD')", "to_date('2024-I-05', 'YYYY-RM-DD')", "to_date('2024-IIII-05', 'YYYY-RM-DD')",
    "to_date('2024-XIII-05', 'YYYY-RM-DD')", "to_date('2024-0-05', 'YYYY-RM-DD')", "to_date('2024-A-05', 'YYYY-RM-DD')",
    "to_date('2024-III 03', 'YYYY-RM MM')", "to_date('2024-III 04', 'YYYY-RM MM')", "to_date('2024-III Mar', 'YYYY-RM Mon')",
    "to_date('2024-III Apr', 'YYYY-RM Mon')", "to_date('2024-III 05', 'YYYY-rm DD')", "to_date('2024 3 5', 'FMYYYY FMMM FMDD')",
    "to_date('2024  3  5', 'FMYYYY FMMM FMDD')", "to_date('  2024 3 5', 'FMYYYY FMMM FMDD')", "to_date('2024 3 5  ', 'FMYYYY FMMM FMDD')",
    "to_date('2024 03 05', 'FMYYYY FMMM FMDD')", "to_date('2024 003 005', 'FMYYYY FMMM FMDD')", "to_date('2024 3 5', 'YYYY MM DD')",
    "to_date('2024 3 5', 'YYYY MM DD ')", "to_date('2024 3  5', 'YYYY MM DD')", "to_date('2024 35', 'YYYY MMDD')", "to_date('2024 305', 'YYYY MDD')",
    "to_date('2024 3 5', 'YYYYMMDD')", "to_date('2024  03  05', 'YYYY MM DD')", "to_date('2024-03-05', 'YYYY MM DD')",
    "to_date('2024 03 05', 'YYYY-MM-DD')", "to_date('2024x03y05', 'YYYY-MM-DD')", "to_date('2024x03y05', 'YYYYxMMyDD')",
    'to_date(\'2024x03y05\', \'YYYY"x"MM"y"DD\')', 'to_date(\'2024x03y05\', \'YYYY"a"MM"b"DD\')', 'to_date(\'2024ab03cd05\', \'YYYY"ab"MM"cd"DD\')',
    'to_date(\'2024a03b05\', \'YYYY"ab"MM"cd"DD\')', 'to_date(\'2024abc03cd05\', \'YYYY"ab"MM"cd"DD\')',
    'to_date(\'2024ab 03cd05\', \'YYYY"ab"MM"cd"DD\')', 'to_date(\'2024  03  05\', \'YYYY"  "MM"  "DD\')',
    'to_date(\'2024 03 05\', \'YYYY"  "MM"  "DD\')', 'to_date(\'2024-03-05\', \'YYYY"-"MM"-"DD\')', 'to_date(\'2024-03-05\', \'YYYY""MM""DD\')',
    'to_date(\'20240305\', \'YYYY""MM""DD\')', 'to_date(\'2024T03T05\', \'YYYY"T"MM"T"DD\')', "to_date('2024T03T05', 'YYYYTMMTDD')",
    "to_date('2024-03-05', 'YYYYTMMTDD')", 'to_date(\'2024ž03ž05\', \'YYYY"ž"MM"ž"DD\')', "to_date('2024ž03ž05', 'YYYYžMMžDD')",
    "to_date('2024žž03žž05', 'YYYYžMMžDD')", "to_date('2024😀03😀05', 'YYYY😀MM😀DD')", 'to_date(\'2024😀03😀05\', \'YYYY"😀"MM"😀"DD\')',
    "to_date('2024😀03😀05', 'YYYY-MM-DD')", "to_date('2024x03x05', 'YYYY-MM-DD')", "to_date('2024xx03xx05', 'YYYY-MM-DD')",
    "to_date('2024--03--05', 'YYYY-MM-DD')", "to_date('2024 - 03 - 05', 'YYYY-MM-DD')", "to_date('2024 - 03 - 05', 'YYYY - MM - DD')",
    "to_date('2024 -  03 -  05', 'YYYY - MM - DD')", "to_date('2024 03 05', 'YYYY - MM - DD')", "to_date('2024-03-05', 'YYYY - MM - DD')",
    "to_date('2024,03,05', 'YYYY,MM,DD')", "to_date('2024.03.05', 'YYYY.MM.DD')", "to_date('2024/03/05', 'YYYY/MM/DD')",
    "to_date('2024:03:05', 'YYYY:MM:DD')", "to_date('2024;03;05', 'YYYY;MM;DD')", "to_date('2024''03''05', 'YYYY''MM''DD')",
    'to_date(\'2024"03"05\', \'YYYY\\"MM\\"DD\')', "to_date('2024\\03\\05', 'YYYY\\MM\\DD')", 'to_date(\'2024\\03\\05\', \'YYYY"\\\\"MM"\\\\"DD\')',
    'to_date(\'2024\\03\\05\', \'YYYY"\\"MM"\\"DD\')', "to_date('2024_03_05', 'YYYY_MM_DD')", "to_date('2024+03+05', 'YYYY+MM+DD')",
    "to_date('2024=03=05', 'YYYY=MM=DD')", "to_date('2024|03|05', 'YYYY|MM|DD')", "to_date('2024(03)05', 'YYYY(MM)DD')",
    "to_date('2024[03]05', 'YYYY[MM]DD')", "to_date('2024#03#05', 'YYYY#MM#DD')", "to_date('2024@03@05', 'YYYY@MM@DD')",
    "to_date('2024~03~05', 'YYYY~MM~DD')", "to_date('2024^03^05', 'YYYY^MM^DD')", "to_date('2024*03*05', 'YYYY*MM*DD')",
    "to_date('2024%03%05', 'YYYY%MM%DD')", "to_date('2024$03$05', 'YYYY$MM$DD')", "to_date('2024&03&05', 'YYYY&MM&DD')",
    "to_date('2024!03!05', 'YYYY!MM!DD')", "to_date('2024?03?05', 'YYYY?MM?DD')", "to_date('2024<03>05', 'YYYY<MM>DD')",
    "to_date('2024`03`05', 'YYYY`MM`DD')", "to_date('2024\t03\t05', 'YYYY\tMM\tDD')", "to_date(E'2024\\t03\\t05', E'YYYY\\tMM\\tDD')",
    "to_date(E'2024\\n03\\n05', E'YYYY\\nMM\\nDD')", "to_date(E'2024\\n03\\n05', 'YYYY MM DD')", "to_date(E'2024 03\\n05', 'YYYY MM DD')",
    "to_date(E'\\n2024 03 05', 'YYYY MM DD')", "to_date(E'\\t 2024 03 05', 'YYYY MM DD')", "to_date(E'\\v2024 03 05', 'YYYY MM DD')",
    "to_date(E'\\f2024 03 05', 'YYYY MM DD')", "to_date(E'\\r2024 03 05', 'YYYY MM DD')", "to_date(E'\\u00a02024 03 05', 'YYYY MM DD')",
    "to_date(E'\\u20032024 03 05', 'YYYY MM DD')", "to_date(E'2024 03 05\\u00a0', 'YYYY MM DD')", "to_date('2024 03 05', E'YYYY\\tMM\\tDD')",
    "to_date('2024 03 05', E'YYYY\\nMM\\nDD')", "to_date('2024 03 05 ', 'YYYY MM DD')", "to_date(' 2024 03 05', 'YYYY MM DD')",
    "to_date(' 2024 03 05', ' YYYY MM DD')", "to_date('2024 03 05', ' YYYY MM DD')", "to_date('   2024 03 05', 'YYYY MM DD')",
    "to_date('   2024 03 05', 'FXYYYY MM DD')", "to_date('2024 03 05', 'FXYYYY MM DD')", "to_date('2024 03 05', 'FXYYYY-MM-DD')",
    "to_date('2024-03-05', 'FXYYYY MM DD')", "to_date('2024-03-05', 'FXYYYY-MM-DD')", "to_date('2024-3-5', 'FXYYYY-MM-DD')",
    "to_date('2024-3-05', 'FXYYYY-MM-DD')", "to_date('2024-03-5', 'FXYYYY-MM-DD')", "to_date('2024-03-05x', 'FXYYYY-MM-DD')",
    "to_date('2024-03-05', 'FXYYYY-MM-DDx')", "to_date('2024-03-05x', 'FXYYYY-MM-DDx')", "to_date('2024-03-05', 'FXYYYY-MM-DDxx')",
    "to_date('2024-03-05', 'FXYYYY-MM-DD HH')", "to_date('2024-03-05 ', 'FXYYYY-MM-DD ')", "to_date(' 2024-03-05', 'FXYYYY-MM-DD')",
    "to_date(' 2024-03-05', 'FX YYYY-MM-DD')", "to_date(' 2024-03-05', 'FXYYYY-MM-DD ')", "to_date('2024-03-05', 'FX YYYY-MM-DD')",
    "to_date('2024-03-05', 'YYYY-FXMM-DD')", "to_date('2024- 03-05', 'YYYY-FXMM-DD')", "to_date('2024- 3-05', 'YYYY-FXMM-DD')",
    "to_date('2024-03-05', 'YYYY-MM-DDFX')", "to_date('2024-03-05', 'FXFXYYYY-MM-DD')", "to_date('2024-03-05', 'fxYYYY-MM-DD')",
    "to_date('2024-03-05', 'FxYYYY-MM-DD')", "to_date('2024-3-5', 'fxYYYY-MM-DD')", "to_date('2024-3-5', 'FXFMYYYY-FMMM-FMDD')",
    "to_date('2024-3-5', 'FXYYYY-FMMM-FMDD')", "to_date('2024-3-5', 'FXYYYY-FMMM-DD')", "to_date('2024-03-5', 'FXYYYY-FMMM-FMDD')",
    "to_date('2024x03x05', 'FXYYYY-MM-DD')", "to_date('2024xx03xx05', 'FXYYYY-MM-DD')", "to_date('2024x03x05', 'FXYYYYxMMxDD')",
    'to_date(\'2024x03x05\', \'FXYYYY"x"MM"x"DD\')', 'to_date(\'2024y03y05\', \'FXYYYY"x"MM"x"DD\')', 'to_date(\'2024xx03xx05\', \'FXYYYY"x"MM"x"DD\')',
    'to_date(\'2024ž03ž05\', \'FXYYYY"ž"MM"ž"DD\')', "to_date('2024ž03ž05', 'FXYYYY-MM-DD')", "to_date('2024😀03😀05', 'FXYYYY-MM-DD')",
    "to_date('2024😀03😀05', 'FXYYYY😀MM😀DD')", 'to_date(\'2024ab03cd05\', \'FXYYYY"ab"MM"cd"DD\')', 'to_date(\'2024a03b05\', \'FXYYYY"ab"MM"cd"DD\')',
    'to_date(\'2024a03b05\', \'FXYYYY"a"MM"b"DD\')', 'to_date(\'2024ab03cd05\', \'FXYYYY"a"MM"b"DD\')', "to_date('20240305', 'FXYYYYMMDD')",
    "to_date('2024030', 'FXYYYYMMDD')", "to_date('202403055', 'FXYYYYMMDD')", "to_date('2024 305', 'FXYYYY MMDD')", "to_date('2024 35', 'FXYYYY MMDD')",
    "to_date('24 03 05', 'FXYYYY MM DD')", "to_date('24 03 05', 'FXYY MM DD')", "to_date('024 03 05', 'FXYYY MM DD')",
    "to_date('2024 03 05', 'FXYY MM DD')", "to_date('2024 03 05', 'FXY MM DD')", "to_date('4 03 05', 'FXY MM DD')",
    "to_date('4 03 05', 'FXYYYY MM DD')", "to_date('04 03 05', 'FXYYYY MM DD')", "to_date('004 03 05', 'FXYYYY MM DD')",
    "to_date('0004 03 05', 'FXYYYY MM DD')", "to_date('0004 03 05', 'YYYY MM DD')", "to_date('4 03 05', 'YYYY MM DD')",
    "to_date('4 3 5', 'YYYY MM DD')", "to_date('4 3 5', 'YY MM DD')", "to_date('4 3 5', 'Y MM DD')", "to_date('4 3 5', 'YYY MM DD')",
    "to_date('44 3 5', 'YYY MM DD')", "to_date('444 3 5', 'YYY MM DD')", "to_date('4444 3 5', 'YYY MM DD')", "to_date('44444 3 5', 'YYY MM DD')",
    "to_date('44444 3 5', 'YY MM DD')", "to_date('44444 3 5', 'Y MM DD')", "to_date('44444 3 5', 'YYYY MM DD')", "to_date('444444 3 5', 'YYYY MM DD')",
    "to_date('444444 3 5', 'FXYYYY MM DD')", "to_date('44444 3 5', 'FXYYYY MM DD')", "to_date('4444 3 5', 'FXYYYY MM DD')",
    "to_date('4444 3 5', 'FXYYYY FMMM FMDD')", "to_date('4444 03 05', 'FXYYYY MM DD')", "to_date('4444-03-05', 'FXYYYY MM DD')",
    "to_date('4444 03-05', 'FXYYYY MM DD')", "to_date('4444 03 05 ', 'FXYYYY MM DD')", "to_date('4444 03 05x', 'FXYYYY MM DD')",
    "to_date('4444 03 05x', 'YYYY MM DD')", "to_date('4444 03 05 x', 'YYYY MM DD')", "to_date('4444 03 05 x', 'YYYY MM DD HH')",
    'to_date(\'4444 03 05 x\', \'YYYY MM DD "x"\')', 'to_date(\'4444 03 05 y\', \'YYYY MM DD "x"\')', 'to_date(\'4444 03 05 xy\', \'YYYY MM DD "x"\')',
    'to_date(\'4444 03 05 xy\', \'YYYY MM DD "xy"\')', 'to_date(\'4444 03 05 x\', \'YYYY MM DD "xy"\')', 'to_date(\'4444 03 05\', \'YYYY MM DD "xy"\')',
    'to_date(\'4444 03 05 \', \'YYYY MM DD "xy"\')', 'to_date(\'4444 03 05 \', \'YYYY MM DD"xy"\')', 'to_date(\'4444 03 05\', \'YYYY MM DD"xy"\')',
    'to_date(\'4444 03 05\', \'YYYY MM "xy" DD\')', 'to_date(\'4444 03 xy 05\', \'YYYY MM "xy" DD\')', 'to_date(\'4444 03 xy05\', \'YYYY MM "xy" DD\')',
    'to_date(\'4444 03 x 05\', \'YYYY MM "xy" DD\')', 'to_date(\'4444 03  05\', \'YYYY MM "xy" DD\')', 'to_date(\'4444 03 05\', \'YYYY MM "x" DD\')',
    'to_date(\'4444 03  05\', \'YYYY MM "x" DD\')', 'to_date(\'4444 03 x 05\', \'YYYY MM "x" DD\')', 'to_date(\'4444 03 xx 05\', \'YYYY MM "x" DD\')',
    "to_date('2024-03-05', 'YYYY-MM-DD')::text", "to_date('2024-03-05', 'YYYY-MM-DD') + 1", "to_date('2024-03-05', 'YYYY-MM-DD') - d",
    "to_date('2024-03-05', 'YYYY-MM-DD') = d", "to_date(to_char(d, 'YYYY-MM-DD'), 'YYYY-MM-DD')", "to_date(to_char(d, 'YYYY-MM-DD'), 'YYYY-MM-DD') = d",
    "to_date(to_char(d, 'DD Month YYYY'), 'DD Month YYYY') = d", "to_date(to_char(d, 'FMDD FMMonth YYYY AD'), 'DD Month YYYY AD') = d",
    "to_date(to_char(d, 'J'), 'J') = d", "to_date(to_char(d, 'IYYY-IW-ID'), 'IYYY-IW-ID') = d", "to_date(to_char(d, 'YYYY-DDD'), 'YYYY-DDD') = d",
    "to_date(t, 'YYYY')", 'to_date(t, t)', "to_date(v, 'YYYY')", "to_date(NULL, 'YYYY')", "to_date('2024', NULL)", 'to_date(NULL, NULL)',
    "to_date(1, 'YYYY')", "to_date('2024', 1)", "to_date('2024')", "to_date('2024', 'YYYY', 'x')", "to_date(d, 'YYYY')",
    "to_date('2024-03-05'::date, 'YYYY-MM-DD')", "to_date('2024-03-05 10:00 +01', 'YYYY-MM-DD HH24:MI TZH')",
    "to_date('2024-03-05 10:00 +01:30', 'YYYY-MM-DD HH24:MI OF')", "to_date('2024-03-05 10:00 +16', 'YYYY-MM-DD HH24:MI TZH')",
    "to_date('2024-03-05 10:00 +15', 'YYYY-MM-DD HH24:MI TZH')", "to_date('2024-03-05 10:00 +15:59', 'YYYY-MM-DD HH24:MI OF')",
    "to_date('2024-03-05 10:00 +15:60', 'YYYY-MM-DD HH24:MI OF')", "to_date('2024-03-05 10:00 -15', 'YYYY-MM-DD HH24:MI TZH')",
    "to_date('2024-03-05 10:00 -16', 'YYYY-MM-DD HH24:MI TZH')", "to_date('2024-03-05 10:00 30', 'YYYY-MM-DD HH24:MI TZM')",
    "to_date('2024-03-05 10:00 60', 'YYYY-MM-DD HH24:MI TZM')", "to_date('2024-03-05 10:00 +01 30', 'YYYY-MM-DD HH24:MI TZH TZM')",
    "to_date('2024-03-05 10:00 +01 60', 'YYYY-MM-DD HH24:MI TZH TZM')", "to_date('2024-03-05 10:00 01', 'YYYY-MM-DD HH24:MI TZH')",
    "to_date('2024-03-05 10:00-01', 'YYYY-MM-DD HH24:MI TZH')", "to_date('2024-03-05 10:00-01', 'YYYY-MM-DD HH24:MITZH')",
    "to_date('2024-03-05 10:00', 'YYYY-MM-DD HH24:MI TZH')", "to_date('2024-03-05 10:00 ', 'YYYY-MM-DD HH24:MI TZH')",
    "to_date('2024-03-05 10:00 x', 'YYYY-MM-DD HH24:MI TZH')", "to_date('2024-03-05 10:00 +x', 'YYYY-MM-DD HH24:MI TZH')",
    "to_date('2024-03-05 10:00 +', 'YYYY-MM-DD HH24:MI TZH')", "to_date('2024-03-05 10:00 +1', 'YYYY-MM-DD HH24:MI TZH')",
    "to_date('2024-03-05 10:00 +1:30', 'YYYY-MM-DD HH24:MI OF')", "to_date('2024-03-05 10:00 +01:3', 'YYYY-MM-DD HH24:MI OF')",
    "to_date('2024-03-05 10:00 +01:', 'YYYY-MM-DD HH24:MI OF')", "to_date('2024-03-05 10:00 +01:x', 'YYYY-MM-DD HH24:MI OF')",
    "to_date('2024-03-05 10:00 +0130', 'YYYY-MM-DD HH24:MI OF')", "to_date('2024-03-05 10:00 +01 30', 'YYYY-MM-DD HH24:MI OF')",
    "to_date('2024-03-05 10:00 Z', 'YYYY-MM-DD HH24:MI OF')", "to_date('2024-03-05 10:00 -', 'YYYY-MM-DD HH24:MI OF')",
    "to_timestamp('2024-03-05 10:11:12', 'YYYY-MM-DD HH24:MI:SS')", "to_timestamp('2024-03-05 10:11:12.5', 'YYYY-MM-DD HH24:MI:SS.US')",
    "to_timestamp('2024-03-05 10:11:12.5', 'YYYY-MM-DD HH24:MI:SS.MS')", "to_timestamp('2024-03-05 10:11:12.5', 'YYYY-MM-DD HH24:MI:SS.FF1')",
    "to_timestamp('2024-03-05 10:11:12.123456', 'YYYY-MM-DD HH24:MI:SS.FF6')", "to_timestamp('2024-03-05 10:11:12.123456', 'YYYY-MM-DD HH24:MI:SS.US')",
    "to_timestamp('2024-03-05 10:11:12.123456', 'YYYY-MM-DD HH24:MI:SS.MS')", "to_timestamp('2024-03-05 10:11:12.123456', 'YYYY-MM-DD HH24:MI:SS.FF3')",
    "to_timestamp('2024-03-05 10:11:12.123456', 'YYYY-MM-DD HH24:MI:SS.FF2')", "to_timestamp('2024-03-05 10:11:12.123', 'YYYY-MM-DD HH24:MI:SS.FF6')",
    "to_timestamp('2024-03-05 10:11:12.1', 'YYYY-MM-DD HH24:MI:SS.FF6')", "to_timestamp('2024-03-05 10:11:12.1', 'YYYY-MM-DD HH24:MI:SS.US')",
    "to_timestamp('2024-03-05 10:11:12.01', 'YYYY-MM-DD HH24:MI:SS.US')", "to_timestamp('2024-03-05 10:11:12.001', 'YYYY-MM-DD HH24:MI:SS.MS')",
    "to_timestamp('2024-03-05 10:11:12.01', 'YYYY-MM-DD HH24:MI:SS.MS')", "to_timestamp('2024-03-05 10:11:12.1', 'YYYY-MM-DD HH24:MI:SS.MS')",
    "to_timestamp('2024-03-05 10:11:12.0000001', 'YYYY-MM-DD HH24:MI:SS.US')",
    "to_timestamp('2024-03-05 10:11:12.0000001', 'YYYY-MM-DD HH24:MI:SS.FF6')",
    "to_timestamp('2024-03-05 10:11:12.9999999', 'YYYY-MM-DD HH24:MI:SS.US')", "to_timestamp('2024-03-05 10:11:12.5', 'YYYY-MM-DD HH24:MI:SS.FMUS')",
    "to_timestamp('2024-03-05 10:11:12.5', 'YYYY-MM-DD HH24:MI:SS.FF')", "to_timestamp('2024-03-05 10:11:12 123', 'YYYY-MM-DD HH24:MI:SS FF3')",
    "to_timestamp('2024-03-05 10:11:12 123', 'YYYY-MM-DD HH24:MI:SS MS')", "to_timestamp('2024-03-05 10:11:12 123456', 'YYYY-MM-DD HH24:MI:SS US')",
    "to_timestamp('2024-03-05 10:11:12 1234567', 'YYYY-MM-DD HH24:MI:SS US')", "to_timestamp('2024-03-05 10:11:12 12345', 'YYYY-MM-DD HH24:MI:SS FF3')",
    "to_timestamp('2024-03-05 10:11:12 12345', 'YYYY-MM-DD HH24:MI:SS FF5')", "to_timestamp('2024-03-05 10:11:12 12345', 'YYYY-MM-DD HH24:MI:SS FF4')",
    "to_timestamp('2024-03-05 10:11:12 1', 'YYYY-MM-DD HH24:MI:SS FF3')", "to_timestamp('2024-03-05 10:11:12 12', 'YYYY-MM-DD HH24:MI:SS FF3')",
    "to_timestamp('2024-03-05 10:11:12 12', 'FXYYYY-MM-DD HH24:MI:SS FF3')", "to_timestamp('2024-03-05 10:11:12 123', 'FXYYYY-MM-DD HH24:MI:SS FF3')",
    "to_timestamp('2024-03-05 10:11:12 1234', 'FXYYYY-MM-DD HH24:MI:SS FF3')",
    "to_timestamp('2024-03-05 10:11:12 12', 'FXYYYY-MM-DD HH24:MI:SS FMFF3')", "to_timestamp('2024-03-05 10:11:12 123', 'YYYY-MM-DD HH24:MI:SS MS US')",
    "to_timestamp('2024-03-05 10:11:12 123 456', 'YYYY-MM-DD HH24:MI:SS MS US')",
    "to_timestamp('2024-03-05 10:11:12 123 456', 'YYYY-MM-DD HH24:MI:SS FF3 FF6')",
    "to_timestamp('2024-03-05 10:11:12 123 456', 'YYYY-MM-DD HH24:MI:SS FF3 FF3')",
    "to_timestamp('2024-03-05 10:11:12 123 123', 'YYYY-MM-DD HH24:MI:SS FF3 FF3')",
    "to_timestamp('2024-03-05 10:11:12 123 123', 'YYYY-MM-DD HH24:MI:SS MS MS')",
    "to_timestamp('2024-03-05 10:11:12 123 124', 'YYYY-MM-DD HH24:MI:SS MS MS')",
    "to_timestamp('2024-03-05 10:11:12 123 124', 'YYYY-MM-DD HH24:MI:SS US US')",
    "to_timestamp('2024-03-05 10:11:12 123 123', 'YYYY-MM-DD HH24:MI:SS US US')",
    "to_timestamp('2024-03-05 10:11:12 123 0', 'YYYY-MM-DD HH24:MI:SS US US')",
    "to_timestamp('2024-03-05 10:11:12 0 123', 'YYYY-MM-DD HH24:MI:SS US US')", "to_timestamp('2024-03-05 10:11:12 0', 'YYYY-MM-DD HH24:MI:SS US')",
    "to_timestamp('2024-03-05 10:11:12 000000', 'YYYY-MM-DD HH24:MI:SS US')", "to_timestamp('2024-03-05 10:11:12 -1', 'YYYY-MM-DD HH24:MI:SS US')",
    "to_timestamp('2024-03-05 10:11:12 +1', 'YYYY-MM-DD HH24:MI:SS US')", "to_timestamp('2024-03-05 10:11:12 1000000', 'YYYY-MM-DD HH24:MI:SS US')",
    "to_timestamp('2024-03-05 10:11:12 999999', 'YYYY-MM-DD HH24:MI:SS US')", "to_timestamp('2024-03-05 10:11:12 99999', 'YYYY-MM-DD HH24:MI:SS US')",
    "to_timestamp('2024-03-05 10:11:12 99999', 'FXYYYY-MM-DD HH24:MI:SS FMUS')",
    "to_timestamp('2024-03-05 10:11:12 4294967296', 'YYYY-MM-DD HH24:MI:SS US')",
    "to_timestamp('2024-03-05 10:11:12 2147483648', 'YYYY-MM-DD HH24:MI:SS US')",
    "to_timestamp('2024-03-05 10:11:12 2147483647', 'YYYY-MM-DD HH24:MI:SS US')",
    "to_timestamp('2024-03-05 10:11:12 99999999999999999999', 'YYYY-MM-DD HH24:MI:SS US')",
    "to_timestamp('2024-03-05 10:11:12 99999999999999999999', 'YYYY-MM-DD HH24:MI:SS MS')",
    "to_timestamp('2024-03-05 10:11:12 2147483647', 'YYYY-MM-DD HH24:MI:SS MS')",
    "to_timestamp('2024-03-05 10:11:12 4294967', 'YYYY-MM-DD HH24:MI:SS MS')",
    "to_timestamp('2024-03-05 10:11:12 4294968', 'YYYY-MM-DD HH24:MI:SS MS')",
    "to_timestamp('2024-03-05 10:11:12 4294967296', 'YYYY-MM-DD HH24:MI:SS MS')",
    "to_timestamp('2024-03-05 10:11:12 4294967296', 'YYYY-MM-DD HH24:MI:SS FF3')",
    "to_timestamp('2024-03-05 10:11:12 4294967296', 'YYYY-MM-DD HH24:MI:SS FMMS')",
    "to_timestamp('2024-03-05 10:11:12 4294967', 'YYYY-MM-DD HH24:MI:SS FMMS')",
    "to_timestamp('2024-03-05 10:11:12 2147484', 'YYYY-MM-DD HH24:MI:SS FMMS')",
    "to_timestamp('2024-03-05 10:11:12 2147', 'YYYY-MM-DD HH24:MI:SS FMMS')",
    "to_timestamp('2024-03-05 10:11:12 21474836', 'YYYY-MM-DD HH24:MI:SS FMMS')",
    "to_timestamp('2024-03-05 10:11:12 -2147483', 'YYYY-MM-DD HH24:MI:SS FMMS')",
    "to_timestamp('2024-03-05 10:11:12 -999999', 'YYYY-MM-DD HH24:MI:SS FMUS')", "to_timestamp('2024-03-05 10:11:12 -1', 'YYYY-MM-DD HH24:MI:SS FMUS')",
    "to_timestamp('2024-03-05 10:11:12 -1', 'YYYY-MM-DD HH24:MI:SS FMMS')", "to_timestamp('2024-03-05 10:11:12 +01', 'YYYY-MM-DD HH24:MI:SS TZH')",
    "to_timestamp('2024-03-05 10:11:12 +01:30', 'YYYY-MM-DD HH24:MI:SS TZH:TZM')",
    "to_timestamp('2024-03-05 10:11:12 -01:30', 'YYYY-MM-DD HH24:MI:SS TZH:TZM')",
    "to_timestamp('2024-03-05 10:11:12 -00:30', 'YYYY-MM-DD HH24:MI:SS TZH:TZM')",
    "to_timestamp('2024-03-05 10:11:12 +00:30', 'YYYY-MM-DD HH24:MI:SS TZH:TZM')",
    "to_timestamp('2024-03-05 10:11:12 -00:30', 'YYYY-MM-DD HH24:MI:SS OF')", "to_timestamp('2024-03-05 10:11:12 +05:45', 'YYYY-MM-DD HH24:MI:SS OF')",
    "to_timestamp('2024-03-05 10:11:12 -05', 'YYYY-MM-DD HH24:MI:SS OF')", "to_timestamp('2024-03-05 10:11:12 05', 'YYYY-MM-DD HH24:MI:SS OF')",
    "to_timestamp('2024-03-05 10:11:12 +5', 'YYYY-MM-DD HH24:MI:SS OF')", "to_timestamp('2024-03-05 10:11:12 +15:59', 'YYYY-MM-DD HH24:MI:SS OF')",
    "to_timestamp('2024-03-05 10:11:12 +16', 'YYYY-MM-DD HH24:MI:SS OF')", "to_timestamp('2024-03-05 10:11:12 -16', 'YYYY-MM-DD HH24:MI:SS OF')",
    "to_timestamp('2024-03-05 10:11:12 +00', 'YYYY-MM-DD HH24:MI:SS OF')", "to_timestamp('2024-03-05 10:11:12 -00', 'YYYY-MM-DD HH24:MI:SS OF')",
    "to_timestamp('2024-03-05 10:11:12-01', 'YYYY-MM-DD HH24:MI:SSOF')", "to_timestamp('2024-03-05 10:11:12-01', 'YYYY-MM-DD HH24:MI:SS-OF')",
    "to_timestamp('2024-03-05 10:11:12-01', 'YYYY-MM-DD HH24:MI:SS-TZH')", "to_timestamp('2024-03-05 10:11:12 -01', 'YYYY-MM-DD HH24:MI:SS TZH')",
    "to_timestamp('2024-03-05 10:11:12  -01', 'YYYY-MM-DD HH24:MI:SS TZH')", "to_timestamp('2024-03-05 10:11:12 - 01', 'YYYY-MM-DD HH24:MI:SS TZH')",
    "to_timestamp('2024-03-05 10:11:12 - 01', 'YYYY-MM-DD HH24:MI:SS - TZH')", "to_timestamp('2024-03-05 10:11:12 -01', 'YYYY-MM-DD HH24:MI:SS - TZH')",
    "to_timestamp('2024-03-05 10:11:12 01', 'YYYY-MM-DD HH24:MI:SS - TZH')", "to_timestamp('2024-03-05 10:11:12 -01', 'FXYYYY-MM-DD HH24:MI:SS TZH')",
    "to_timestamp('2024-03-05 10:11:12-01', 'FXYYYY-MM-DD HH24:MI:SS-TZH')", "to_timestamp('2024-03-05 10:11:12-01', 'FXYYYY-MM-DD HH24:MI:SSTZH')",
    "to_timestamp('2024-03-05 10:11:12+01', 'FXYYYY-MM-DD HH24:MI:SSTZH')", "to_timestamp('2024-03-05 10:11:12 01', 'FXYYYY-MM-DD HH24:MI:SS TZH')",
    "to_timestamp('2024-03-05 10:11:12  01', 'FXYYYY-MM-DD HH24:MI:SS TZH')", "to_timestamp('2024-03-05 10:11:12   01', 'FXYYYY-MM-DD HH24:MI:SS TZH')",
    "to_timestamp('2024-03-05 10:11:12 01 15', 'YYYY-MM-DD HH24:MI:SS TZH TZM')", "to_timestamp('2024-03-05 10:11:12 15', 'YYYY-MM-DD HH24:MI:SS TZM')",
    "to_timestamp('2024-03-05 10:11:12 45', 'YYYY-MM-DD HH24:MI:SS TZM')", "to_timestamp('2024-03-05 10:11:12 -45', 'YYYY-MM-DD HH24:MI:SS TZM')",
    "to_timestamp('2024-03-05 10:11:12 60', 'YYYY-MM-DD HH24:MI:SS TZM')", "to_timestamp('2024-03-05 10:11:12 0', 'YYYY-MM-DD HH24:MI:SS TZM')",
    "to_timestamp('2024-03-05 10:11:12 +0', 'YYYY-MM-DD HH24:MI:SS TZM')", "to_timestamp('2024-03-05 10:11:12 -0', 'YYYY-MM-DD HH24:MI:SS TZM')",
    "to_timestamp('2024-03-05 10:11:12 +01 -15', 'YYYY-MM-DD HH24:MI:SS TZH TZM')",
    "to_timestamp('2024-03-05 10:11:12 +01 +15', 'YYYY-MM-DD HH24:MI:SS TZH TZM')",
    "to_timestamp('2024-03-05 10:11:12 +01 15', 'YYYY-MM-DD HH24:MI:SS TZH TZM')",
    "to_timestamp('2024-03-05 10:11:12 +01', 'YYYY-MM-DD HH24:MI:SS TZM TZH')",
    "to_timestamp('2024-03-05 10:11:12 15 +01', 'YYYY-MM-DD HH24:MI:SS TZM TZH')",
    "to_timestamp('2024-03-05 10:11:12 15 -01', 'YYYY-MM-DD HH24:MI:SS TZM TZH')",
    "to_timestamp('2024-03-05 10:11:12 +01 +02', 'YYYY-MM-DD HH24:MI:SS TZH TZH')",
    "to_timestamp('2024-03-05 10:11:12 +01 +01', 'YYYY-MM-DD HH24:MI:SS TZH TZH')",
    "to_timestamp('2024-03-05 10:11:12 +01 -01', 'YYYY-MM-DD HH24:MI:SS TZH TZH')",
    "to_timestamp('2024-03-05 10:11:12 +01 +00', 'YYYY-MM-DD HH24:MI:SS TZH TZH')",
    "to_timestamp('2024-03-05 10:11:12 +00 +01', 'YYYY-MM-DD HH24:MI:SS TZH TZH')",
    "to_timestamp('2024-03-05 10:11:12 +01 +01', 'YYYY-MM-DD HH24:MI:SS TZH OF')",
    "to_timestamp('2024-03-05 10:11:12 +01 +01', 'YYYY-MM-DD HH24:MI:SS OF OF')",
    "to_timestamp('2024-03-05 10:11:12 +01 +02', 'YYYY-MM-DD HH24:MI:SS OF OF')",
    "to_timestamp('2024-03-05 10:11:12 +01 +02', 'YYYY-MM-DD HH24:MI:SS OF TZH')",
    "to_timestamp('2024-03-05 10:11:12 +01:15 +02', 'YYYY-MM-DD HH24:MI:SS OF TZH')",
    "to_timestamp('2024-03-05 10:11:12 +01:15 +02:30', 'YYYY-MM-DD HH24:MI:SS OF OF')",
    "to_timestamp('2024-03-05 10:11:12', 'YYYY-MM-DD HH24:MI:SS OF')", "to_timestamp('2024-03-05 10:11:12', 'YYYY-MM-DD HH24:MI:SS TZH')",
    "to_timestamp('2024-03-05 10:11:12', 'YYYY-MM-DD HH24:MI:SS TZM')", "to_timestamp('2024-03-05 10:11:12', 'YYYY-MM-DD HH24:MI')",
    "to_timestamp('2024-03-05 10:11', 'YYYY-MM-DD HH24:MI:SS')", "to_timestamp('2024-03-05 10', 'YYYY-MM-DD HH24:MI:SS')",
    "to_timestamp('2024-03-05', 'YYYY-MM-DD HH24:MI:SS')", "to_timestamp('2024-03-05', 'YYYY-MM-DD')", "to_timestamp('2024-03', 'YYYY-MM-DD')",
    "to_timestamp('2024', 'YYYY')", "to_timestamp('', 'YYYY')", "to_timestamp('2024', '')", "to_timestamp('', '')", "to_timestamp('10:11', 'HH24:MI')",
    "to_timestamp('10:11:12', 'HH24:MI:SS')", "to_timestamp('10', 'HH24')", "to_timestamp('10 PM', 'HH12 PM')", "to_timestamp('10 AM', 'HH12 AM')",
    "to_timestamp('12 AM', 'HH12 AM')", "to_timestamp('12 PM', 'HH12 PM')", "to_timestamp('00 AM', 'HH12 AM')", "to_timestamp('13 PM', 'HH12 PM')",
    "to_timestamp('1 PM', 'HH12 PM')", "to_timestamp('11 PM', 'HH12 PM')", "to_timestamp('11 PM', 'HH PM')", "to_timestamp('11 PM', 'HH24 PM')",
    "to_timestamp('23 PM', 'HH24 PM')", "to_timestamp('23 AM', 'HH24 AM')", "to_timestamp('11 AM', 'HH24 AM')", "to_timestamp('11', 'HH12')",
    "to_timestamp('11', 'HH')", "to_timestamp('24', 'HH24')", "to_timestamp('24:00', 'HH24:MI')", "to_timestamp('23:60', 'HH24:MI')",
    "to_timestamp('23:59:60', 'HH24:MI:SS')", "to_timestamp('23:59:59', 'HH24:MI:SS')", "to_timestamp('-1:00', 'HH24:MI')",
    "to_timestamp('1:-1', 'HH24:MI')", "to_timestamp('1:1:-1', 'HH24:MI:SS')", "to_timestamp('86399', 'SSSS')", "to_timestamp('86400', 'SSSS')",
    "to_timestamp('86399', 'SSSSS')", "to_timestamp('0', 'SSSS')", "to_timestamp('3600', 'SSSS')", "to_timestamp('3661', 'SSSS')",
    "to_timestamp('3661 05', 'SSSS SS')", "to_timestamp('3661 05', 'SSSS MI')", "to_timestamp('3661 05', 'SSSS HH24')",
    "to_timestamp('3661 05 06 07', 'SSSS HH24 MI SS')", "to_timestamp('3661 5', 'SSSS HH12')", "to_timestamp('3661 05', 'SSSS HH12')",
    "to_timestamp('3661 PM', 'SSSS PM')", "to_timestamp('-3661', 'SSSS')", "to_timestamp('86400', 'FMSSSS')", "to_timestamp('2147483647', 'SSSS')",
    "to_timestamp('2147483648', 'SSSS')", "to_timestamp('1234567', 'SSSS')", "to_timestamp('2024-03-05 3661', 'YYYY-MM-DD SSSS')",
    "to_timestamp('2024-03-05 3661', 'YYYY-MM-DD SSSSS')", "to_timestamp('2024-03-05 3661', 'FXYYYY-MM-DD SSSS')",
    "to_timestamp('2024-03-05 01:01:01', 'YYYY-MM-DD HH24:MI:SS')::date", "to_timestamp('2024-03-05 01:01:01', 'YYYY-MM-DD HH24:MI:SS')::time",
    "to_timestamp('2024-03-05 01:01:01', 'YYYY-MM-DD HH24:MI:SS')::timestamp", "to_timestamp('2024-03-05 01:01:01', 'YYYY-MM-DD HH24:MI:SS')::text",
    "to_timestamp('2024-03-05 01:01:01', 'YYYY-MM-DD HH24:MI:SS') + interval '1 day'",
    "to_timestamp('2024-03-05 01:01:01', 'YYYY-MM-DD HH24:MI:SS') - o", "to_timestamp('2024-03-05 01:01:01', 'YYYY-MM-DD HH24:MI:SS') = o",
    "to_timestamp('2024-03-05 01:01:01', 'YYYY-MM-DD HH24:MI:SS') at time zone 'UTC'",
    "to_timestamp('2024-03-05 01:01:01', 'YYYY-MM-DD HH24:MI:SS') at time zone 'Asia/Tokyo'",
    "to_timestamp('2024-03-31 02:30:00', 'YYYY-MM-DD HH24:MI:SS')", "to_timestamp('2024-03-31 02:00:00', 'YYYY-MM-DD HH24:MI:SS')",
    "to_timestamp('2024-03-31 01:59:59', 'YYYY-MM-DD HH24:MI:SS')", "to_timestamp('2024-03-31 03:00:00', 'YYYY-MM-DD HH24:MI:SS')",
    "to_timestamp('2024-10-27 02:30:00', 'YYYY-MM-DD HH24:MI:SS')", "to_timestamp('2024-10-27 02:00:00', 'YYYY-MM-DD HH24:MI:SS')",
    "to_timestamp('2024-10-27 03:00:00', 'YYYY-MM-DD HH24:MI:SS')", "to_timestamp('2024-10-27 01:59:59', 'YYYY-MM-DD HH24:MI:SS')",
    "to_timestamp('2024-10-27 02:30:00 +01', 'YYYY-MM-DD HH24:MI:SS TZH')", "to_timestamp('2024-10-27 02:30:00 +02', 'YYYY-MM-DD HH24:MI:SS TZH')",
    "to_timestamp('1900-01-01 00:00:00', 'YYYY-MM-DD HH24:MI:SS')", "to_timestamp('1890-01-01 00:00:00', 'YYYY-MM-DD HH24:MI:SS')",
    "to_timestamp('1800-01-01 00:00:00', 'YYYY-MM-DD HH24:MI:SS')", "to_timestamp('1000-01-01 00:00:00', 'YYYY-MM-DD HH24:MI:SS')",
    "to_timestamp('0001-01-01 00:00:00', 'YYYY-MM-DD HH24:MI:SS')", "to_timestamp('0001-01-01 00:00:00 BC', 'YYYY-MM-DD HH24:MI:SS BC')",
    "to_timestamp('4714-11-24 00:00:00 BC', 'YYYY-MM-DD HH24:MI:SS BC')", "to_timestamp('4714-11-23 23:59:59 BC', 'YYYY-MM-DD HH24:MI:SS BC')",
    "to_timestamp('4714-11-24 00:00:00 BC +00', 'YYYY-MM-DD HH24:MI:SS BC TZH')",
    "to_timestamp('4714-11-24 00:00:00 BC +01', 'YYYY-MM-DD HH24:MI:SS BC TZH')",
    "to_timestamp('4714-11-24 00:00:00 BC -01', 'YYYY-MM-DD HH24:MI:SS BC TZH')", "to_timestamp('294276-12-31 23:59:59', 'FMYYYY-MM-DD HH24:MI:SS')",
    "to_timestamp('294276-12-31 23:59:59 +00', 'FMYYYY-MM-DD HH24:MI:SS TZH')",
    "to_timestamp('294276-12-31 23:59:59 -01', 'FMYYYY-MM-DD HH24:MI:SS TZH')",
    "to_timestamp('294276-12-31 23:59:59 +01', 'FMYYYY-MM-DD HH24:MI:SS TZH')", "to_timestamp('294277-01-01 00:00:00', 'FMYYYY-MM-DD HH24:MI:SS')",
    "to_timestamp('294277-01-01 00:00:00 +00', 'FMYYYY-MM-DD HH24:MI:SS TZH')",
    "to_timestamp('294276-12-31 23:59:59.999999 +00', 'FMYYYY-MM-DD HH24:MI:SS.US TZH')",
    "to_timestamp('5874897-12-31 23:59:59', 'FMYYYY-MM-DD HH24:MI:SS')", "to_timestamp('5874898-01-01 00:00:00', 'FMYYYY-MM-DD HH24:MI:SS')",
    "to_timestamp('2024-03-05 10:11:12', 'YYYY-MM-DD HH24:MI:SS')::date = to_date('2024-03-05', 'YYYY-MM-DD')",
    "to_timestamp(to_char(o, 'YYYY-MM-DD HH24:MI:SS TZH'), 'YYYY-MM-DD HH24:MI:SS TZH')",
    "to_timestamp(to_char(o, 'YYYY-MM-DD HH24:MI:SS.US OF'), 'YYYY-MM-DD HH24:MI:SS.US OF') = o",
    "to_timestamp(to_char(w, 'YYYY-MM-DD HH24:MI:SS.US'), 'YYYY-MM-DD HH24:MI:SS.US')", "to_timestamp(to_char(w, 'J SSSS'), 'J SSSS')",
    "to_timestamp(t, 'YYYY')", 'to_timestamp(t, t)', "to_timestamp(NULL, 'YYYY')", "to_timestamp('2024', NULL)", "to_timestamp(1, 'YYYY')",
    "to_timestamp('2024', 'YYYY', 'x')", "to_timestamp(o, 'YYYY')", "to_timestamp(d, 'YYYY')",
]


# JSON (jsonb and json): the text in and out, the accessors, existence, containment,
# IS JSON, the order of kinds. One per line; asked over every row like the rest.
JSON_EDGES = [x for x in r"""
'{"b": 1, "a": 2, "aa": 3, "a": 4}'::jsonb
'[1,2,{"x":[]},{}]'::jsonb
' {"c" : {"b":[ ], "a" : { } } } '::jsonb
'{"b":{"z":1,"y":{"y":2,"y":3}}}'::jsonb
'1.0E+2'::jsonb
'-0.0'::jsonb
'-0'::jsonb
'[1e-3, 2E2, 0.10, -1.5e+1, 10e-1]'::jsonb
'123456789012345678901234567890.123456789e-5'::jsonb
'"\u0041\u00e9\ud83d\ude00\/\"\\"'::jsonb
'"\u0001\u001f\b\f\n\r\t"'::jsonb
'"\uD83D\uDE00"'::jsonb
'{"\u0061": 1, "a": 2}'::jsonb
'{"": 0, "a b": [], "é": {}}'::jsonb
'[[[[[[[[[[1]]]]]]]]]]'::jsonb
'null'::jsonb
'true'::jsonb
'{'::jsonb
'[1,]'::jsonb
'01'::jsonb
'1.'::jsonb
'.5'::jsonb
'+1'::jsonb
'TRUE'::jsonb
'nul'::jsonb
'1 2'::jsonb
''::jsonb
'{"a" 1}'::jsonb
'{"a":1,}'::jsonb
'{1:2}'::jsonb
'"\x"'::jsonb
'"\u12"'::jsonb
'"\u0000"'::jsonb
'"\ud800"'::jsonb
'"\ude00"'::jsonb
'"\uD800\u0041"'::jsonb
'"\u0000"'::json
'"\ud800"'::json
'{"a" 1}'::json
'{"a":1,  "a":2}'::json
' [1] '::json::jsonb
'[1, 2]'::jsonb::json
'{"a":1, "a":2}'::jsonb::json
('1e99999999999' || left(t, 0))::jsonb
('[1' || left(t, 0))::jsonb
('{"a":"\u0000"}' || left(t, 0))::jsonb
t::jsonb
t::json
jb
js
jb::text
js::text
jb::json
js::jsonb
jb::text::jsonb
jb::json::jsonb = jb
jb -> 'a'
jb -> 'b'
jb ->> 'b'
jb -> 'b' -> -1
jb -> 'b' ->> 1
jb -> 'b' -> 3
jb -> 'b' -> -4
jb -> 0
jb -> -1
jb ->> 0
jb ->> -1
jb -> j
jb -> s
jb -> t
jb -> NULL
jb -> 'c' -> 'd'
jb -> 'c' ->> 'd'
jb -> 1::smallint
jb -> 1::bigint
jb #> '{b,1}'
jb #>> '{b,2}'
jb #> '{}'
jb #>> '{}'
jb #> '{c,d}'
jb #>> '{c,d}'
jb #> '{b,-1}'
jb #> '{b, " 1"}'
jb #> '{b,x}'
jb #> '{a,NULL}'
jb #> ARRAY['b', '-1']
jb #> ARRAY['b', t]
jb #> '{1}'
jb #> NULL
jb #> t
'5'::jsonb -> 0
'5'::jsonb -> -1
'5'::jsonb -> 1
'"a"'::jsonb ->> 0
'"x"'::jsonb #>> '{}'
'null'::jsonb #>> '{}'
'[1,2]'::jsonb #> '{-2147483648}'
'{"a":1}' -> 'a'
'{"a":{"b":1}}'::jsonb #> '{a,b}' = '1'
js -> 'a'
js ->> 'a'
js -> 'b'
js -> 'b' -> 1
js #> '{b,0}'
js #>> '{b,0}'
js #> '{}'
js #>> '{}'
js -> 0
js -> -1
js ->> -1
js ->> 1
js -> NULL
'[1, "x\u00e9"]'::json ->> -1
'[1, "x\u00e9"]'::json -> -1
' 12.0 '::json #> '{}'
' null '::json #>> '{}'
'"\u0041"'::json -> 0
'{"a":{"b":1}, "a":{"c":2}}'::json #> '{a,b}'
'{"a":{"b":1}, "a":{"c":2}}'::json #> '{a,c}'
'{"a":{"b":1}, "a":5}'::json #> '{a,b}'
'{"a":1, "b":"\u0000"}'::json -> 'a'
'[1, "\ud800"]'::json ->> 0
'[[1,2],[3]]'::json #>> '{0}'
jb ? 'a'
jb ? 'd'
jb ? t
jb ? NULL
jb ?| '{a,zz}'
jb ?| '{}'
jb ?& '{a,b}'
jb ?& '{}'
jb ?& ARRAY['a', NULL]
jb ?| ARRAY[t]
jb ?| NULL
'["a", 1]'::jsonb ? 'a'
'["a", 1]'::jsonb ? '1'
'"a"'::jsonb ? 'a'
'{"a":1}' ? 'a'
t ? 'a'
jb ? 1
jb @> '{"a":1}'
jb @> '{"a":1.0}'
jb @> '{"b":[2]}'
jb @> '{"b":[2,2,1]}'
jb @> '{"c":{}}'
jb @> '{}'
jb @> '[]'
jb @> '"a"'
jb @> '1.5'
jb <@ '{"a":1, "b":[1,2,"x"], "c":{"d":null}, "e":0}'
jb <@ '[1, "a", null, true, {"a": 2, "b": 3}, 4]'
jb @> jb
jb @> NULL
'[1,2,[3]]'::jsonb @> '[3]'
'[1,2,[3]]'::jsonb @> '[[3]]'
'[1,2]'::jsonb @> '1'
'1'::jsonb @> '[1]'
'[{"a":1,"b":2}]'::jsonb @> '[{"a":1}]'
'{"a":1}' @> '{"a":1}'
jb @> t
jsonb_typeof(jb)
jsonb_typeof(jb -> 'a')
jsonb_typeof(jb -> 'b' -> 2)
jsonb_typeof(jb #> '{c,d}')
jsonb_typeof('false')
jsonb_typeof(NULL)
jsonb_typeof(t)
jsonb_typeof(js)
json_typeof(js)
json_typeof(js -> 'b')
json_typeof('  "x" ')
json_typeof(' -1e5 ')
json_typeof('{')
json_typeof(jb)
t IS JSON
t IS NOT JSON
t IS JSON SCALAR
js IS JSON
js IS JSON WITH UNIQUE KEYS
js IS JSON WITHOUT UNIQUE KEYS
js IS JSON ARRAY
js IS NOT JSON OBJECT WITH UNIQUE
jb IS JSON OBJECT
jb IS JSON SCALAR WITH UNIQUE KEYS
jb IS JSON VALUE
jb -> 'a' IS JSON SCALAR
'{"a":1,"a":2}' IS JSON WITH UNIQUE KEYS
'[{"a":1,"a":2}]' IS JSON WITH UNIQUE KEYS
'{"a":1,"\u0061":2}' IS JSON WITH UNIQUE KEYS
'"\ud800"' IS JSON
'"\ud800"' IS JSON WITH UNIQUE KEYS
'' IS JSON
'[1]' IS NOT JSON SCALAR
NULL::text IS JSON
i IS JSON
jb = jb
jb <> js::jsonb
jb = '{"c": {"d": null}, "b": [1, 2, "x"], "a": 1.0}'
jb < '[]'
jb > '{}'
jb >= '1'
jb < 'null'
jb IN ('{}', '[]', '"abc"')
jb IS DISTINCT FROM js::jsonb
nullif(jb, '{}')
coalesce(jb -> 'zz', jb)
'1'::jsonb > '[]'
'1'::jsonb < '[0]'
'[]'::jsonb < '{}'
'[1,2]'::jsonb < '[1,3]'
'[1,2,3]'::jsonb > '[9]'
'{"a":1}'::jsonb < '{"a":1, "b":0}'
'true'::jsonb > '1'
'1'::jsonb > '"a"'
'"a"'::jsonb < '"b"'
'{"a":1}'::jsonb < '{"b":1}'
'"a"'::jsonb = '"b"'
js = js
jb || t
js || t
jb::text || 'x'
""".split("\n") if x]
# Arrays: the literal's syntax, the operators, ANY and ALL, the functions, the casts.
ARRAY_EDGES = [x for x in r"""
ARRAY[1,2,3]
ARRAY[1,2.5,3]
ARRAY[i,l]
ARRAY[s]
ARRAY[i,NULL]
ARRAY['a','b c',NULL,'null','','a"b','a\b','{','a,b','}']
ARRAY[E'\t x']
ARRAY[NULL]
ARRAY[b,c]
ARRAY[p,q,n]
ARRAY[t,'x']
ARRAY[d,e]
ARRAY[d,w]
ARRAY[o]
ARRAY[m]
ARRAY[k,'1 day']
ARRAY[jb]
ARRAY[]
ARRAY[]::int[]
ARRAY[]::varchar[]
(ARRAY[])::text[]
CAST(ARRAY[] AS date[])
ARRAY[1,'a']
ARRAY[1,'2']
ARRAY[1,'a']::text[]
(ARRAY[1,'a'])::text[]
((ARRAY[1,'a']))::text[]
CAST(ARRAY[1,'a'] AS text[])
ARRAY[1,true]
ARRAY[1,true]::text[]
ARRAY[1,true]::int[]
ARRAY[t,i]::text[]
ARRAY[t,i]::varchar(2)[]
ARRAY['1','2']::int[]
ARRAY['1','x']::int[]
ARRAY[1.5,2.5,-0.5]::int[]
ARRAY[1,2]::bool[]
ARRAY[1,0]::int[]::bool[]
ARRAY[b]::int[]
ARRAY[1.234]::numeric(5,1)[]
ARRAY['2026-01-01']::date[]
ARRAY[d]::timestamp[]
ARRAY[i]::int8[]::text[]
ARRAY['abcdef']::varchar(3)[]
ARRAY[ARRAY[1]] = 1
ARRAY[1,2][1]
ARRAY[time '10:00', interval '1 day']
'{1,2,3}'::int[]
'{1,2,3}'::integer[3]
'{1,2,3}'::integer[1][]
'{1,2,3}'::integer ARRAY
'{1,2,3}'::integer ARRAY[3]
'{1,2,3}'::integer ARRAY[]
'{1,2,3}'::integer ARRAY[3][1]
'{1,2,3}'::integer[x]
'{1,2,3}'::integer[1.5]
'{1,2,3}'::integer[-1]
'{1.234,-5}'::numeric(5,1)[]
'{1.234}'::numeric(2,1)[]
'{12.34}'::numeric(2,1)[]
'{abcdef,xy}'::varchar(3)[]
'{a}'::character varying[]
int[] '{1}'
'{10:00}'::time(0)[]
'{1 day}'::interval[]
'{t,f,NULL,yes}'::bool[]
'{2026-03-29 02:30}'::timestamptz[]
'{"2026-01-01 10:00"}'::timestamp without time zone[]
'{"{\"b\":1, \"a\":2}",null,NULL,"null"}'::jsonb[]
'{"{"}'::jsonb[]
''::int[]
'  '::int[]
'{}'::int[]
' { } '::int[]
'{{}}'::int[]
'{{},{}}'::int[]
'{{{}}}'::int[]
'{{1},{}}'::int[]
'{{},{1}}'::int[]
'{{1},{2,3}}'::int[]
'{{1,2},{3}}'::int[]
'{{1,2},{3,4}}'::int[]
'{{1,2},{3,4}'::int[]
'{{1,2},{3,4}}}'::int[]
'{{1,2},3}'::int[]
'{1,{2}}'::int[]
'{1,{2,3}}'::int[]
'{{1},2}'::int[]
'{{1}{2}}'::int[]
'{{1}2}'::int[]
'{1{2}}'::int[]
'{1,}'::int[]
'{,1}'::int[]
'{1,,2}'::int[]
'{,}'::int[]
'{1'::int[]
'{1,'::int[]
'{'::int[]
'{1}x'::int[]
'{1} '::int[]
'1'::int[]
'{1}{2}'::int[]
'x{1}'::int[]
'{ 1 , 2 }'::int[]
'{1 2}'::int[]
'{ a b , c }'::text[]
'{"a" , "b" }'::text[]
'{"a"b}'::text[]
'{a"b"}'::text[]
'{"a""b"}'::text[]
'{"a" {b}}'::text[]
'{"a\"b\\c"}'::text[]
'{a\"b\\c}'::text[]
'{a\ }'::text[]
'{\ a}'::text[]
'{\{\}\,}'::text[]
'{\n}'::text[]
'{"a'::text[]
'{"a\'::text[]
'{a\'::text[]
'{NULL,null,Null,"NULL",nullx, NULL }'::text[]
'{\NULL}'::text[]
'{NU\LL}'::text[]
'{NULL }'::text[]
'{""}'::text[]
'{a{b}'::text[]
'{a}b'::text[]
'{{a,b},{c,d}}'::text[]
'{{{{{{1}}}}}}'::int[]
'{{{{{{{1}}}}}}}'::int[]
'[1:2]={1,2}'::int[]
'[0:1]={1,2}'::int[]
'[-5:-4]={1,2}'::int[]
'[2]={1,2}'::int[]
'[+1:+2]={1,2}'::int[]
' [0:1] = {1,2}'::int[]
'[0:1] ={1,2}'::int[]
'[0:1]= {1,2}'::int[]
'[0 :1]={1,2}'::int[]
'[ 0:1]={1,2}'::int[]
'[0:1] [2:2]={{1},{2}}'::int[]
'[0:1][2:2]={{1},{2}}'::int[]
'[0:1][2:2]={{1,2}}'::int[]
'[0:1]={1}'::int[]
'[0:1]={1,2,3}'::int[]
'[0:1]={{1},{2}}'::int[]
'[0:1][0:0]={1,2}'::int[]
'[1:0]={}'::int[]
'[1:0]={1}'::int[]
'[2:1]={}'::int[]
'[1:1]={}'::int[]
'[0:0]={}'::int[]
'[5:4]={}'::int[]
'[5:3]={}'::int[]
'[]={1}'::int[]
'[a]={1}'::int[]
'[1:]={1}'::int[]
'[1'::int[]
'[1:1'::int[]
'[1:1]'::int[]
'[1:1]{1}'::int[]
'[-]={1}'::int[]
'[2147483647:2147483647]={1}'::int[]
'[2147483646:2147483646]={1}'::int[]
'[2147483648]={1}'::int[]
'[-2147483648:-2147483648]={1}'::int[]
'[-2147483648:0]={1}'::int[]
'[1:1][1:1][1:1][1:1][1:1][1:1]={{{{{{1}}}}}}'::int[]
'[1:1][1:1][1:1][1:1][1:1][1:1][1:1]={1}'::int[]
'[1:2]={1,x}'::int[]
'{99999999999}'::int[]
'{40000}'::int2[]
'{ž,"ů "}'::text[]
ia
la
na
ta
va
da
za
ja
ia::text
ta::text
za::text
va::varchar(4)
na::text
ia::int8[]
ia::numeric(5,1)[]
ia::text[]
ia::bool[]
la::int[]
la::text[]
na::int[]
ta::int[]
ta::varchar(1)[]
va::text[]
da::timestamp[]
da::timestamptz[]
za::date[]
za::timestamp[]
ja::text[]
ia::int
i::int[]
t::int[]
t::text[]
ia::date[]
da::int[]
'{1,2}'::text::int[]
('{1,2' || '}')::int[]
('{2026-01-01 10:00' || '}')::timestamptz[]
ia[1]
ia[0]
ia[-1]
ia[i]
ia[l]
ia[1.6]
ia['1']
ia['x']
ia[t]
ia[b]
ia[NULL]
ia[1][2]
ia[2][1]
la[1][2][1]
la[1][NULL][1]
ia[l][1]
ia[1][1][1][1][1][1][1]
ia[]
ta[3]
va[2]
za[1]
ja[1]
ja[1] -> 'a'
na[1] + 1
-ia[1]
ia[1]::text
i[1]
t[1]
('{1,2}')[1]
('{5,6}'::int[])[2]
(ARRAY[5,6])[2]
(ia)[1]
(ia::text[])[1]
((ia))[i / (j - j)]
(NULL::int[])[1 / (i - i)]
('[0:1]={7,8}'::int[])[0]
('{{1,2},{3,4}}'::int[])[1]
('{{1,2},{3,4}}'::int[])[2][1]
('{{1,2},{3,4}}'::int[])[3][1]
('{{1,2},{3,4}}'::int[])[1][0]
ia = ia
ia = '{1,2,3}'
'{1,2,3}' = ia
ia = ARRAY[1,2,3]
ia = la
ia = na
ta = '{a,b,abc}'
ta = va
ta = va::text[]
va = va
va = '{x}'
va = ARRAY['x']
ia = 1
ia = t
ia <> '{}'
ia < '{1,2,4}'
ia < '{1,2}'
ia >= '{1,2,3}'
ia > NULL
ia < la
da < '{2026-02-01}'
za <= '{2026-01-01}'
ja = ja
ta < ta
'{1,2}'::int[] < '{1,NULL}'
'{NULL}'::int[] > '{5}'
'{NULL}'::int[] = '{NULL}'
'{NULL,1}'::int[] < '{NULL,2}'
'{1,2}'::int[] = '[0:1]={1,2}'
'{1,2}'::int[] < '[0:1]={1,2}'
'{1,2}'::int[] > '[0:1]={1,2}'
'{{1,2}}'::int[] > '{1,2}'
'{{1,2}}'::int[] < '{{1},{2}}'
'{{1,2}}'::int[] = '{1,2}'
'{{1},{2}}'::int[] <> '{{1,2}}'
'{}'::int[] < '{NULL}'
'{}'::int[] = '{}'
'{1}'::int[] < '{0,0}'
'{1.0}'::numeric[] = '{1.00}'
'{1 mon}'::interval[] = '{30 days}'
'{"[1,2]"}'::jsonb[] = '{"[1, 2]"}'
'{1}'::jsonb[] < '{2}'
'{f}'::bool[] < '{t}'
ia IS DISTINCT FROM NULL
ia IS NOT DISTINCT FROM '{}'
ia IS NULL
ta IS NOT NULL
(ia::text)::int[] IS NULL
ARRAY[NULL] IS NULL
ia BETWEEN '{1}' AND '{5}'
ia IN ('{1,2,3}', '{}')
ia NOT IN ('{1,2,3}', NULL)
CASE ia WHEN '{}' THEN 1 WHEN '{1,2,3}' THEN 2 END
nullif(ia, '{}')
nullif(ia, la)
nullif(ta, va)
coalesce(ia, '{0}')
coalesce(ia, 1)
CASE WHEN b THEN ia ELSE '{9}' END
greatest(ia, '{5}', '{1,2}')
least(ia, '{5}')
greatest(ta, ta)
ia @> '{1}'
ia @> '{1,1,1}'
ia @> '{}'
ia @> '{NULL}'
ia @> '{4,1}'
ia @> ARRAY[2]
ia @> ARRAY[i]
ia @> la
ia @> 1
ia <@ '{1,2,3,4}'
'{1}' <@ ia
'{1}' @> ia
ia && '{3,9}'
ia && '{}'
ia && '{NULL}'
ia && NULL
ia @> NULL
ta && '{b}'
ta @> va
va @> '{x}'
va && va
va <@ ARRAY['x']
ta @> ARRAY[lower(t)]
ta @> ARRAY[t]::text[]
va @> ARRAY[t]::varchar[]
'{1}' && '{1}'
1 && 2
t && '{a}'
jb && jb
ja @> ja
ja && '{5}'
na @> '{2.50}'
za @> '{2026-01-01 11:00+01}'
da && '{2024-02-29}'
'{NULL}'::int[] && '{NULL}'
'{NULL}'::int[] @> '{NULL}'
'{}'::int[] && '{}'
'{}'::int[] @> '{}'
'{1,1}'::int[] <@ '{{1}}'
i = ANY (ia)
i <> ALL (ia)
i > ANY (ia)
i < ALL (ia)
s = ANY (ia)
l = ANY (ia)
p = ANY (ia)
i = ANY (la)
i = ANY (na)
p = ANY (na)
i = ANY (ta)
t = ANY (ta)
t = ANY (va)
v = ANY (ta)
v = ANY (va)
t <> ALL (ta)
t < ANY (ta)
d = ANY (da)
d >= ANY (za)
w < ANY (za)
o = ANY (za)
o = ANY (da)
o > ALL (da)
jb = ANY (ja)
js = ANY ('{1}')
m = ANY ('{10:30}')
k = ANY ('{36:00:00}')
m = ANY (ARRAY[k])
b = ANY ('{t}')
i = ANY ('{7,12}')
i = ANY ('{7,x}')
t = ANY ('{abc,"a b"}')
'7' = ANY ('{7}')
'7' = ANY (ia)
NULL = ANY (ia)
i = ANY (NULL)
i = ANY (NULL::int[])
i = ALL (NULL)
i = ANY ('{}')
i = ALL ('{}')
i = ANY (ARRAY[]::int[])
NULL::int = ANY ('{}')
NULL::int = ALL ('{}')
NULL::int = ANY ('{1}')
i = ANY ('{NULL}')
i <> ALL ('{NULL,7}')
i <> ALL ('{NULL,1}')
i = ANY ('{{7,1},{2,3}}')
i = ANY (i)
i = ANY (t)
ia = ANY ('{1}')
ia = ANY (ARRAY['{1}'])
i = ANY (ia::int8[])
i = ANY (CASE WHEN b THEN ia ELSE '{12}' END)
i = ANY (ARRAY[1,'a'])::text
t = ANY ((ARRAY['abc'::character varying, 'x'::character varying])::text[])
t = ANY (ARRAY[('abc'::character varying)::text, 'x'])
i = ANY (ARRAY[7,8]::int[]::int8[])
d = ANY ('{2026-01-31,2024-02-29}')
1 / 0 = ANY ('{}'::int[])
i = SOME (ia)
cardinality(ia)
cardinality(la)
cardinality(ta)
cardinality('{1}')
cardinality(i)
cardinality()
cardinality(ia, 1)
cardinality(ARRAY[1,2])
cardinality(NULL)
array_length(ia, 1)
array_length(ia, 2)
array_length(ia, 0)
array_length(ia, -1)
array_length(ia, NULL)
array_length(ia, '1')
array_length(ia, 1.0)
array_length(ia, l)
array_length(la, 3)
array_length(ia)
array_length('{1}', 1)
array_length(t, 1)
array_lower(ia, 1)
array_lower(la, 1)
array_lower(la, 2)
array_upper(ia, 1)
array_upper(la, 1)
array_upper(ia, 3)
array_upper(da, 1)
array_lower(ia, 0)
array_ndims(ia)
array_ndims(la)
array_dims(ia)
array_dims(la)
array_dims(da)
array_dims(i)
array_position(ia, 2)
array_position(ia, i)
array_position(ia, NULL)
array_position(la, 1)
array_position(la, NULL)
array_position(la, NULL, 2)
array_position(ia, 12, 2)
array_position(ia, 12, 3)
array_position(ia, 12, NULL)
array_position(ia, NULL, NULL)
array_position(la, NULL, NULL)
array_position(ia, 1, -5)
array_position(ia, 1, l)
array_position(ia, 2.0)
array_position(ia, 2.5)
array_position(ia, l)
array_position(ta, 'b')
array_position(ta, t)
array_position(ta, 1)
array_position(va, 'x')
array_position(va, v)
array_position('{1,2}', 2)
array_position('{a,b}', 'b')
array_position('{a,b}', t)
array_position('{1,x}', 2)
array_position(da, '2026-01-31')
array_position(da, w)
array_position(da, o)
array_position(da, i)
array_position(za, d)
array_position(ja, '5')
array_position(ja, 5)
array_position(ia, ia)
array_position(ia)
array_position('[5:7]={a,b,c}'::text[], 'b')
array_position('[5:7]={a,b,c}'::text[], 'b', 7)
array_position('[5:7]={a,b,c}'::text[], 'b', 6)
array_position('{{1}}'::int[], 1)
array_position('{}'::int[], 1, NULL)
array_position('[2147483646:2147483646]={1}'::int[], 1)
array_to_string(ia, ',')
array_to_string(ia, ', ', '*')
array_to_string(ia, '')
array_to_string(ia, NULL)
array_to_string(ia, NULL, 'x')
array_to_string(ia, ',', NULL)
array_to_string(la, '|', '')
array_to_string(ta, ',', 'NULL')
array_to_string(va, t)
array_to_string(za, ';')
array_to_string(ja, ' ')
array_to_string(ARRAY[b, c], ',', '?')
array_to_string(NULL::int[], ',', 'x')
array_to_string('{NULL,NULL}'::int[], ',')
array_to_string('{NULL,1,NULL,2}'::int[], ',')
array_to_string('{1}', ',')
array_to_string(NULL, ',')
array_to_string(ia)
array_to_string(ia, 1)
array_to_string(i, ',')
jb #> ta
jb #>> va
jb #> ia
jb #> ARRAY['b', i::text]
jb #> '{{b,0},{1,2}}'
jb #> '[0:1]={b,0}'
jb #>> '{b,\0}'
jb ?| ta
jb ?& va
jb ?| '{{a,b}}'
jb ?& ARRAY[NULL]::text[]
jb ?& '{NULL}'
jb ?| ia
jb ?| 'x'
jb ?| ARRAY[t, 'a']
js #> ta
js #>> ARRAY['b','1']
jb #> NULL::text[]
jb #> ARRAY[]::text[]
concat(ia, '-', ta)
concat_ws('/', za, da)
num_nulls(ia, ta, la)
ia + 1
-ia
ia LIKE '1'
ia AND b
NOT ia
length(ia)
lower(ta)
ia IS TRUE
ia IS JSON
abs(ia)
a : b
ia[1
ia[1)
date '2026-01-01'[1]
array_dims('{{1,2},{3,4}}'::int[])
array_dims('[-1:0][3:4]={{1,2},{3,4}}'::int[])
('[-1:0][3:4]={{1,2},{3,4}}'::int[])[0][3]
array_upper('[-1:0][3:4]={{1,2},{3,4}}'::int[], 2)
array_lower('[-1:0][3:4]={{1,2},{3,4}}'::int[], 1)
""".split("\n") if x]
EDGES = EDGES + JSON_EDGES + ARRAY_EDGES
FIELDS = ["year", "quarter", "month", "day", "dow", "isodow", "doy", "week", "isoyear", "epoch", "hour", "minute", "second", "milliseconds", "microseconds",
          "century", "decade", "millennium", "julian"]
# only a timestamptz has these
TZFIELDS = ["timezone", "timezone_hour", "timezone_minute"]
UNITS = ["microseconds", "milliseconds", "second", "minute", "hour", "day", "week", "month", "quarter", "year", "decade", "century", "millennium"]
# an interval has no week
IUNITS = [u for u in UNITS if u != "week"]
# zones the module reads: the database's names with a slash, and UTC
ZONES = ["UTC", "Europe/Prague", "America/New_York", "Asia/Kolkata", "Australia/Lord_Howe", "America/St_Johns", "Pacific/Auckland", "Etc/GMT+5", "Asia/Tokyo"]
IZONES = ["interval '3 hours'", "interval '-3 hours 30 minutes'", "interval '00:00:00.5'", "interval '24:00:00'"]
# the arguments of the constructors (2026-12-22): values at and past every edge
MK_YEARS = ["2024", "2026", "1", "-1", "-44", "0", "1900", "2000", "294276", "5874897", "5874898", "-4713", "-4714", "i", "j", "s"]
MK_MONTHS = ["1", "2", "3", "12", "13", "0", "i", "j", "s"]
MK_DAYS = ["1", "28", "29", "30", "31", "32", "0", "i", "j"]
MK_HOURS = ["0", "10", "23", "24", "25", "-1", "s", "i"]
MK_MINS = ["0", "30", "59", "60", "j"]
MK_SECS = ["0", "1", "30.5", "59.999999", "60", "0.0000005", "0.0000015", "-0.5", "p", "q", "n", "'1.5'", "i", "j", "1e3", "4.35", "l"]
STRIDES = ["'1 day'", "'15 minutes'", "'1 hour'", "'2 days 3 hours'", "'1 week'", "'0 seconds'", "'1 mon'", "'1 microsecond'", "'90 seconds'", "'-1 hour'", "'1 day 00:00:00.000001'", "k", "'36 hours'"]
MK_NAMES = ["years", "months", "weeks", "days", "hours", "mins", "secs"]
# Regular expressions: characters the rows hold, classes only over ASCII texts
# (the module refuses a class or a word constraint past ASCII, where the
# collation decides), and the SQL patterns of SIMILAR TO.
RE_CHARS = ["a", "b", "c", "X", "x", "B", "_", "%", " ", "1", "0", "-", "ů", "ž", "ň", r"\.", r"\\", ".", ".", r"\-", "{", r"\x58"]
RE_SETS = ["[abc]", "[^a]", "[a-c]", "[X-b]", "[]a]", "[a-]", "[^ ]", "[ů-ž]", "[^abc]", "[.%]", "[0-9]"]
RE_CLASSES = [r"\d", r"\w", r"\s", r"\D", r"\W", r"\S", "[[:alpha:]]", "[[:digit:]]", "[[:upper:]]", "[[:lower:]]", "[[:punct:]]", "[[:space:]]",
              "[^[:alnum:]]", r"[\d.]", "[[:xdigit:]]", "[[:alnum:]_]"]
RE_WORDS = [r"\m", r"\M", r"\y", r"\Y", "[[:<:]]", "[[:>:]]"]
RE_ASCII = ["i::text", "p::text", "d::text", "s::text", "q::text", "'abc 12_x'", "'A-b c.D'", "'x_9 Y'"]
RE_FLAGS = ["", "i", "c", "ic", "q", "s", "t"]
SIM_ATOMS = ["a", "b", "c", "X", "%", "%", "_", "[abc]", "[^a]", "[a-c]", r"\%", r"\_", ".", "ů", "(a|X)", "(b|%)", "ž"]
SQL = {"int": "int", "num": "numeric", "text": "text", "bool": "bool", "date": "date", "ts": "timestamp", "tz": "timestamptz", "time": "time", "iv": "interval", "json": "jsonb", "arr": "int[]", "tarr": "text[]"}

# Pieces of random JSON texts: keys that repeat (also through an escape), strings with
# escapes, big and exponent numbers. No escape that de-escapes to a line break or a
# tab: a vector is one line of tab-separated fields.
JKEYS = ['"a"', '"b"', '"aa"', '""', r'"\u0061"', '"é"', '"a b"', '"c"']
JSTRS = ['"x"', '""', r'"\u00e9"', r'"\ud83d\ude00"', r'"a\"b"', r'"\\"', r'"\/"', r'"\u0007"', '"é"', '"1"', '"a"']
JNUMS = ["0", "-0", "1", "-1.50", "1e3", "1E-2", "2.5e+1", "12345678901234567890123", "0.000001", "-0.0", "1.0", "7"]
JPATHS = ["'{a}'", "'{b}'", "'{b,0}'", "'{b,-1}'", "'{}'", "'{c,d}'", "'{a,b}'", "'{1}'", "'{-1}'", "'{\" a\"}'", "'{0,a}'", "'{a,NULL}'"]
JKINDS = ["", " VALUE", " OBJECT", " ARRAY", " SCALAR"]
JUNIQUE = ["", "", " WITH UNIQUE KEYS", " WITHOUT UNIQUE KEYS", " WITH UNIQUE"]

# A literal stands between \x01 and \x03, its type after \x02: plain() drops the
# marks, unfolded() hides the literal in a subquery. The planner computes
# constants ahead of time, so it raises an error the expression never reaches
# or skips one it does. Where the two forms differ, the answer is the
# planner's and the vector is left out.
MARK = re.compile("\x01([^\x02]*)\x02([^\x03]*)\x03")


def lit(text, kind=""):
    return f"\x01{text}\x02{kind}\x03"


def plain(s):
    return MARK.sub(lambda m: m[1], s)


def unfolded(s):
    return MARK.sub(lambda m: f"(select {m[1]}{'::' + m[2] if m[2] else ''})", s)


# Array literals the server reads, unmarked: where one stands no error can hide.
INT_ARRAYS = ["'{1,2,3}'", "'{}'", "'{NULL,7}'", "'{{1,2},{7,12}}'", "'[0:2]={0,1,2}'", "'{2147483647,-1}'", "'{12}'", "'{5,NULL,5,1}'"]
TEXT_ARRAYS = ["'{a,b}'", "'{}'", "'{abc,NULL,\"NULL\"}'", "'{\"a b\",\"\",x}'", "'{{a},{abc}}'", "'[3:4]={ABC,abc}'", r"""'{"a\\b","\"q\"",kůň}'"""]


class Gen:
    def __init__(self, seed):
        self.r = random.Random(seed)

    def pick(self, *options):
        return self.r.choice(options)()

    def sub(self, kind, d):
        e = getattr(self, kind)(d - 1)
        return e if self.r.random() < 0.35 else "(" + e + ")"

    def mk(self, v, kind=""):
        """A value of the constructors: a literal is marked, a column stays."""
        return lit(v, kind) if v[0] in "-0123456789'" else v

    def mk_date_args(self):
        r = self.r
        return self.mk(r.choice(MK_YEARS)), self.mk(r.choice(MK_MONTHS)), self.mk(r.choice(MK_DAYS))

    def mk_secs(self):
        v = self.r.choice(MK_SECS)
        return self.mk(v, "double precision" if v[0] == "'" else "")

    def make_ts(self, zone=False):
        r = self.r
        y, m, dd = self.mk_date_args()
        h = self.mk(r.choice(MK_HOURS))
        mi = self.mk(r.choice(MK_MINS))
        fn = "make_timestamptz" if zone else "make_timestamp"
        z = f", '{r.choice(ZONES)}'" if zone and r.random() < 0.6 else ""
        if r.random() < 0.15:
            names = ["year", "month", "mday", "hour", "min", "sec"]
            vals = [y, m, dd, h, mi, self.mk_secs()]
            order = list(range(6))
            r.shuffle(order)
            body = ", ".join(f"{names[i]} => {vals[i]}" for i in order)
            return f"{fn}({body}{(', timezone => ' + z[2:]) if z else ''})"
        return f"{fn}({y}, {m}, {dd}, {h}, {mi}, {self.mk_secs()}{z})"

    def make_iv(self):
        r = self.r
        vals = {"years": r.choice(["0", "1", "-1", "2", "178956970", "-2", "i", "j"]), "months": r.choice(["0", "1", "13", "-1", "11", "2147483647", "s", "j"]),
                "weeks": r.choice(["0", "1", "2", "306783378", "-1", "j"]), "days": r.choice(["0", "1", "30", "-5", "2147483647", "i"]),
                "hours": r.choice(["0", "1", "25", "-3", "2147483647", "j"]), "mins": r.choice(["0", "59", "90", "-1", "s"])}
        vals = {k: self.mk(v) for k, v in vals.items()}
        vals["secs"] = self.mk_secs()
        if r.random() < 0.5:
            n = r.randint(1, 7)
            return f"make_interval({', '.join(vals[x] for x in MK_NAMES[:n])})"
        pickd = r.sample(MK_NAMES, r.randint(0, 4))
        return f"make_interval({', '.join(f'{x} => {vals[x]}' for x in pickd)})"

    def stride(self):
        v = self.r.choice(STRIDES)
        return lit(v, "interval") if v[0] == "'" and self.r.random() < 0.5 else v

    def int(self, d):
        r = self.r
        leaf = [lambda: r.choice(["s", "i", "j", "l"]), lambda: lit(r.choice(INTS)), lambda: r.choice("ij")]
        if d <= 0:
            return self.pick(*leaf)
        return self.pick(
            *leaf,
            lambda: f"{self.sub('int', d)} {r.choice('+-*/%')} {self.sub('int', d)}",
            lambda: f"{self.sub('int', d)} {r.choice('+-*/%')} {self.sub('int', d)}",
            lambda: f"- {self.sub('int', d)}",
            lambda: f"abs({self.int(d - 1)})",
            lambda: f"length({self.text(d - 1)})",
            lambda: f"strpos({self.text(d - 1)}, {lit(r.choice(TEXTS), 'text')})",
            lambda: f"position({lit(r.choice(TEXTS), 'text')} in {self.text(d - 1)})",
            lambda: (lambda k: f"regexp_count({self.subject(d, k)}, {self.pattern(k, span=True)}{r.choice(['', ', ' + lit(r.choice(['1', '2', '4'])), ', ' + lit(r.choice(['1', '3'])) + ', ' + self.flags()])})")(r.random() < 0.3),
            lambda: (lambda k: f"regexp_instr({self.subject(d, k)}, {self.pattern(k, span=True)}, {lit(r.choice(['1', '2']))}, {lit(r.choice(['1', '2']))}, {lit(r.choice(['0', '1']))}, {self.flags()})")(r.random() < 0.3),
            lambda: f"{self.sub('date', d)} - {self.sub('date', d)}",
            lambda: f"({self.num(d - 1)})::{r.choice(['integer', 'bigint', 'smallint', 'int4'])}",
            lambda: f"({self.bool(d - 1)})::int",
            lambda: f"coalesce({self.int(d - 1)}, {self.int(d - 1)})",
            lambda: f"nullif({self.int(d - 1)}, {self.int(d - 1)})",
            lambda: f"mod({self.int(d - 1)}, {self.int(d - 1)})",
            lambda: f"greatest({self.int(d - 1)}, {self.int(d - 1)}, {self.int(d - 1)})",
            lambda: f"{r.choice(['octet_length', 'bit_length', 'ascii'])}({self.text(d - 1)})",
            lambda: f"{r.choice(['num_nulls', 'num_nonnulls'])}({', '.join(self.any(d - 1) for _ in range(r.randint(1, 3)))})",
            lambda: f"{r.choice(['gcd', 'lcm'])}({self.int(d - 1)}, {r.choice([lit(r.choice(INTS)), self.int(d - 1)])})",
            lambda: f"width_bucket({self.int(d - 1)}, {lit(r.choice(['0', '-5', '10', '2147483647']))}, {lit(r.choice(['10', '100', '0', '-9223372036854775807']))}, {r.choice([lit('1'), lit('3'), lit('7'), 'j', lit('2147483647')])})",
            lambda: f"width_bucket({self.num(d - 1)}, {lit(r.choice(NUMS))}, {lit(r.choice(NUMS + ['100', '-1']))}, {r.choice([lit('1'), lit('4'), lit('10'), 'j'])})",
            lambda: f"{r.choice(['scale', 'min_scale'])}({self.num(d - 1)})",
            lambda: self.array_int(d),
            lambda: self.array_int(d),
            lambda: self.case("int", d),
        )

    def num(self, d):
        r = self.r
        leaf = [lambda: r.choice("pqn"), lambda: lit(r.choice(NUMS)), lambda: r.choice("pq")]
        if d <= 0:
            return self.pick(*leaf)
            lambda: f"to_number({lit(chr(39) + self.number_text() + chr(39), 'text')}, {self.tpl_lit(self.num_template(True))})",
            lambda: f"to_number({self.sub('text', d)}, {self.tpl_lit(self.num_template(True))})",
        any_number = lambda: r.choice(["num", "num", "int"])
        return self.pick(
            *leaf,
            lambda: f"{self.sub('num', d)} {r.choice('+-*/%')} {self.sub(any_number(), d)}",
            lambda: f"{self.sub(any_number(), d)} {r.choice('+-*/%')} {self.sub('num', d)}",
            lambda: f"{self.sub('num', d)} / {self.sub('num', d)}",
            lambda: f"-{self.sub('num', d)}",
            lambda: f"{r.choice(['abs', 'round', 'trunc', 'ceil', 'ceiling', 'floor'])}({self.num(d - 1)})",
            lambda: f"{r.choice(['round', 'trunc'])}({self.sub(any_number(), d)}, {r.choice([lit('0'), lit('1'), lit('2'), lit('-1'), lit('-3'), lit('5'), 'j'])})",
            lambda: f"({self.num(d - 1)})::numeric({r.choice(['12,2', '5', '20,6', '3,3'])})",
            lambda: f"({self.int(d - 1)})::numeric",
            lambda: f"coalesce({self.num(d - 1)}, {self.sub(any_number(), d)})",
            lambda: f"nullif({self.num(d - 1)}, {self.sub(any_number(), d)})",
            lambda: f"{r.choice(['greatest', 'least'])}({self.num(d - 1)}, {self.sub(any_number(), d)})",
            lambda: f"{r.choice(['sign', 'trim_scale'])}({self.num(d - 1)})",
            lambda: f"div({self.sub(any_number(), d)}, {self.sub(any_number(), d)})",
            lambda: f"{r.choice(['gcd', 'lcm'])}({self.num(d - 1)}, {self.sub(any_number(), d)})",
            lambda: f"factorial({r.choice([lit(r.choice(['0', '1', '5', '20', '-1', '40000'])), 's', 'j'])})",
            lambda: f"extract({r.choice(['year', 'quarter', 'month', 'day', 'dow', 'isodow', 'doy', 'week', 'isoyear', 'epoch', 'century', 'decade', 'millennium', 'julian'])} from {self.date(d - 1)})",
            lambda: f"extract({r.choice(FIELDS)} from {r.choice([self.ts, self.tz])(d - 1)})",
            lambda: f"extract({r.choice(FIELDS + TZFIELDS)} from {self.tz(d - 1)})",
            lambda: f"extract({r.choice(['hour', 'minute', 'second', 'milliseconds', 'microseconds', 'epoch'])} from {self.time(d - 1)})",
            lambda: f"extract({r.choice(['year', 'quarter', 'month', 'day', 'hour', 'minute', 'second', 'milliseconds', 'microseconds', 'epoch', 'century', 'decade', 'millennium'])} from {self.iv(d - 1)})",
            lambda: self.case("num", d),
        )

    def dch_template(self, out=True, n=None):
        """A date-time template: keys with FM/TH/SP, separators, quoted text, FX."""
        r = self.r
        keys = DCH_KEYS + (DCH_OUT_ONLY if out else [])
        parts = []
        for _ in range(n or r.randint(1, 5)):
            k = r.choice(keys)
            if r.random() < 0.2:
                k = "FM" + k
            if r.random() < 0.12 and k[-1:].isalnum():
                k += r.choice(["TH", "th", "SP"])
            parts.append(k)
            c = r.random()
            parts.append(r.choice(DCH_SEPS) if c < 0.7 else ('"' + r.choice(["x", "ab", "ž", " T ", "\\\\"]) + '"') if c < 0.8 else "")
        t = "".join(parts)
        if r.random() < 0.08:
            t = "FX" + t
        return t

    def tpl_lit(self, t):
        return lit("'" + t.replace("'", "''") + "'", "text")

    def num_template(self, to_number=False):
        r = self.r
        parts = []
        if r.random() < 0.3:
            parts.append(r.choice(["FM", "S", "MI", "PL", "SG", "B"]))
        digits = "".join(r.choice(NUM_DIGITS if r.random() < 0.3 else "9") for _ in range(r.randint(1, 8)))
        if r.random() < 0.4 and len(digits) > 3:
            k = r.randint(1, len(digits) - 1)
            digits = digits[:k] + r.choice([",", "G"]) + digits[k:]
        parts.append(digits)
        if r.random() < 0.55:
            parts.append(r.choice([".", "D"]) + "".join(r.choice(NUM_DIGITS) for _ in range(r.randint(0, 4))))
        if r.random() < 0.1:
            parts.append("V" + "9" * r.randint(0, 3))
        c = r.random()
        if c < 0.15:
            parts.append(r.choice(["S", "MI", "PL", "SG", "PR"]))
        elif c < 0.2 and not to_number:
            parts.append(r.choice(["EEEE", "TH", "th"]))
        elif c < 0.25:
            parts.append(r.choice(["TH", "th"]))
        t = "".join(parts)
        if r.random() < 0.04 and not to_number:
            t = r.choice(["RN", "FMRN", "rn"])
        return t

    def number_text(self):
        """Input of to_number: a number, usually the way a template would print it."""
        r = self.r
        v = r.choice(NUM_NUMBERS)
        c = r.random()
        if c < 0.2:
            return v.replace("-", "") + "-"
        if c < 0.3:
            return "<" + v.replace("-", "") + ">"
        if c < 0.4:
            return v.replace("-", "+") if "-" in v else "+" + v
        if c < 0.5:
            return "".join(("," if (len(v.split(".")[0]) - k) % 3 == 0 and k and v[k - 1].isdigit() and v[k].isdigit() else "") + ch for k, ch in enumerate(v))
        return v

    def dch_pair(self, zone=False):
        """A template for parsing and an input that mostly matches it."""
        r = self.r
        mons = ["January", "February", "March", "April", "May", "June", "July", "August", "September", "October", "November", "December"]
        days = ["Monday", "Tuesday", "Wednesday", "Thursday", "Friday", "Saturday", "Sunday"]
        rm = ["I", "II", "III", "IV", "V", "VI", "VII", "VIII", "IX", "X", "XI", "XII"]
        n = lambda lo, hi, w=0: str(r.randint(lo, hi)).zfill(w if r.random() < 0.7 else 0)
        digits = lambda k: "".join(r.choice("0123456789") for _ in range(k))

        def case(x):
            return r.choice([x, x.upper(), x.lower()])

        gens = {
            "YYYY": lambda: n(1, 9999, 4), "YYY": lambda: digits(3), "YY": lambda: digits(2), "Y": lambda: digits(1), "Y,YYY": lambda: f"{r.randint(1, 9)},{digits(3)}",
            "IYYY": lambda: n(1, 9999, 4), "IYY": lambda: digits(3), "IY": lambda: digits(2), "I": lambda: digits(1),
            "MM": lambda: n(1, 12, 2), "DD": lambda: n(1, 31, 2), "DDD": lambda: n(1, 366, 3), "IDDD": lambda: n(1, 371, 3), "ID": lambda: n(1, 7), "D": lambda: n(1, 7),
            "WW": lambda: n(1, 53, 2), "IW": lambda: n(1, 53, 2), "W": lambda: n(1, 5), "Q": lambda: n(1, 4), "CC": lambda: n(1, 30, 2), "J": lambda: n(2400000, 2500000),
            "HH24": lambda: n(0, 23, 2), "HH12": lambda: n(1, 12, 2), "HH": lambda: n(1, 12, 2), "MI": lambda: n(0, 59, 2), "SS": lambda: n(0, 59, 2),
            "MS": lambda: n(0, 999, 3), "US": lambda: n(0, 999999, 6), "SSSS": lambda: n(0, 86399), "SSSSS": lambda: n(0, 86399),
            "FF1": lambda: digits(1), "FF2": lambda: digits(2), "FF3": lambda: digits(3), "FF4": lambda: digits(4), "FF5": lambda: digits(5), "FF6": lambda: digits(6),
            "AM": lambda: r.choice(["AM", "PM", "am", "pm", "A.M.", "p.m."]), "PM": lambda: r.choice(["AM", "PM", "am", "pm"]),
            "BC": lambda: r.choice(["BC", "AD", "bc", "B.C."]), "AD": lambda: r.choice(["BC", "AD", "ad", "A.D."]),
            "Month": lambda: case(r.choice(mons)), "Mon": lambda: case(r.choice(mons)[:3]), "Day": lambda: case(r.choice(days)), "Dy": lambda: case(r.choice(days)[:3]),
            "RM": lambda: case(r.choice(rm)),
        }
        if zone:
            gens["TZH"] = lambda: r.choice(["+", "-", ""]) + n(0, 15, 2)
            gens["TZM"] = lambda: n(0, 59, 2)
            gens["OF"] = lambda: r.choice(["+", "-"]) + n(0, 15, 2) + r.choice(["", ":" + n(0, 59, 2)])
        tpl, inp = [], []
        for _ in range(r.randint(1, 6)):
            k = r.choice(list(gens))
            v = gens[k]()
            if r.random() < 0.1:
                v = r.choice(["", "x", "99", "0", "-1", "00", " 5", "1234567"])
            fm = r.random() < 0.18
            tpl.append(("FM" if fm else "") + k)
            inp.append(v.lstrip("0") or "0" if fm and v.isdigit() else v)
            sep = r.choice([" ", "-", "/", ":", ", ", ".", "", ""])
            ssep = sep if r.random() < 0.85 else r.choice([" ", "-", "  ", "x", ""])
            tpl.append(sep)
            inp.append(ssep)
        t = "".join(tpl)
        if r.random() < 0.1:
            t = "FX" + t
        i = "".join(inp)
        if r.random() < 0.1:
            i = " " + i
        return t, i

    def parse_args(self, zone=False):
        t, i = self.dch_pair(zone)
        return self.tpl_lit(i), self.tpl_lit(t)


    def text(self, d):
        r = self.r
        leaf = [lambda: r.choice("tv"), lambda: lit(r.choice(TEXTS) + "::text"), lambda: "t"]
        if d <= 0:
            return self.pick(*leaf)
        return self.pick(
            *leaf,
            lambda: f"{self.sub('text', d)} || {self.sub(r.choice(['text', 'int', 'num', 'bool', 'date']), d)}",
            lambda: f"{self.sub('text', d)} || {lit(r.choice(TEXTS), 'text')}",
            lambda: f"({self.any(d - 1)})::text",
            lambda: f"({self.text(d - 1)})::varchar({r.choice(['1', '2', '5'])})",
            lambda: f"{r.choice(['btrim', 'ltrim', 'rtrim'])}({self.text(d - 1)})",
            lambda: f"{r.choice(['lower', 'upper'])}({self.text(d - 1)})",
            lambda: f"{r.choice(['btrim', 'ltrim', 'rtrim'])}({self.text(d - 1)}, {lit(r.choice(TEXTS), 'text')})",
            lambda: f"trim({r.choice(['both ', 'leading ', 'trailing ', ''])}{lit(r.choice(TEXTS), 'text')} from {self.text(d - 1)})",
            lambda: f"{r.choice(['left', 'right'])}({self.text(d - 1)}, {r.choice([lit('0'), lit('1'), lit('3'), lit('-1'), lit('-9'), 'j'])})",
            lambda: f"substr({self.text(d - 1)}, {self.sub('int', d)})",
            lambda: f"substr({self.text(d - 1)}, {r.choice([lit('0'), lit('1'), lit('2'), lit('-1'), 'j'])}, {r.choice([lit('0'), lit('1'), lit('2'), lit('5'), 'j', 'i'])})",
            lambda: f"substring({self.text(d - 1)} from {r.choice([lit('1'), lit('2'), lit('-2'), 'j'])}{r.choice(['', ' for ' + lit('2'), ' for i'])})",
            lambda: f"replace({self.text(d - 1)}, {lit(r.choice(TEXTS), 'text')}, {lit(r.choice(TEXTS), 'text')})",
            lambda: (lambda k: f"substring({self.subject(d, k)} from {self.pattern(k, span=True, groups=False)})")(r.random() < 0.3),
            lambda: (lambda k: f"regexp_substr({self.subject(d, k)}, {self.pattern(k, span=True)}, {lit(r.choice(['1', '2']))}, {lit(r.choice(['1', '2']))}, {self.flags()})")(r.random() < 0.3),
            lambda: (lambda k: f"regexp_replace({self.subject(d, k)}, {self.pattern(k, span=True, groups=False)}, {lit(r.choice([chr(39) + x + chr(39) for x in ['-', '', '<\\&>', '\\\\', '\\1']]), 'text')}{r.choice(['', ', ' + lit(chr(39) + r.choice(['g', 'gi', 'i', '']) + chr(39), 'text'), ', ' + lit(r.choice(['1', '2'])) + ', ' + lit(r.choice(['0', '1', '2'])) + ', ' + self.flags()])})")(r.random() < 0.3),
            lambda: f"substring({self.text(d - 1)} similar {self.similar(r.choice([0, 1, 2, 2]))} escape {lit(chr(39) + '#' + chr(39), 'text')})",
            lambda: f"coalesce({self.text(d - 1)}, {lit(r.choice(TEXTS), 'text')})",
            lambda: f"nullif({self.text(d - 1)}, {lit(r.choice(TEXTS), 'text')})",
            lambda: f"concat({', '.join(self.any(d - 1) for _ in range(r.randint(1, 3)))})",
            lambda: f"concat_ws({lit(r.choice(TEXTS), 'text')}, {', '.join(self.any(d - 1) for _ in range(r.randint(1, 3)))})",
            lambda: f"{r.choice(['lpad', 'rpad'])}({self.text(d - 1)}, {r.choice([lit('0'), lit('3'), lit('8'), lit('-1'), 'j', 'i'])}{r.choice(['', ', ' + lit(r.choice(TEXTS), 'text')])})",
            lambda: f"repeat({self.text(d - 1)}, {r.choice([lit('0'), lit('2'), lit('3'), lit('-1'), 'j'])})",
            lambda: f"reverse({self.text(d - 1)})",
            lambda: f"split_part({self.text(d - 1)}, {lit(r.choice(TEXTS + [chr(39) + 'X' + chr(39), chr(39) + 'b' + chr(39)]), 'text')}, {r.choice([lit('1'), lit('2'), lit('-1'), lit('-2'), lit('0'), 'j'])})",
            lambda: f"translate({self.text(d - 1)}, {lit(r.choice(TEXTS), 'text')}, {lit(r.choice(TEXTS), 'text')})",
            lambda: f"overlay({self.text(d - 1)} placing {lit(r.choice(TEXTS), 'text')} from {r.choice([lit('1'), lit('2'), lit('5'), lit('0'), 'j'])}{r.choice(['', ' for ' + lit(r.choice(['0', '1', '3', '-1']))])})",
            lambda: f"to_hex({self.int(d - 1)})",
            lambda: f"to_char({self.sub(r.choice(['ts', 'tz', 'date', 'time', 'iv']), d)}, {self.tpl_lit(self.dch_template())})",
            lambda: f"to_char({self.sub(r.choice(['num', 'int']), d)}, {self.tpl_lit(self.num_template())})",
            lambda: f"initcap({self.subject(d, True)})",
            lambda: f"chr({lit(r.choice(['65', '382', '128512', '0', '-1', '55296', '1114112']))})",
            lambda: self.json_text(d),
            lambda: self.array_text(d),
            lambda: self.case("text", d),
        )

    def date(self, d):
        r = self.r
        leaf = [lambda: r.choice("de"), lambda: lit(r.choice(DATES)), lambda: "d"]
        if d <= 0:
            return self.pick(*leaf)
        return self.pick(
            *leaf,
            lambda: f"{self.sub('date', d)} {r.choice('+-')} {r.choice([lit('1'), lit('30'), 's', 'j', lit('365')])}",
            lambda: f"j + {self.sub('date', d)}",
            lambda: f"coalesce({self.date(d - 1)}, {lit(r.choice(DATES))})",
            lambda: f"{r.choice(['greatest', 'least'])}({self.date(d - 1)}, {self.date(d - 1)})",
            lambda: f"({self.date(d - 1)})::text::date",
            lambda: "to_date(" + ", ".join(self.parse_args()) + ")",
            lambda: "make_date(" + ", ".join(self.mk_date_args()) + ")",
            lambda: "make_date(day => " + self.mk(r.choice(MK_DAYS)) + ", year => " + self.mk(r.choice(MK_YEARS)) + ", month => " + self.mk(r.choice(MK_MONTHS)) + ")",
            lambda: self.case("date", d),
        )

    def ts(self, d):
        r = self.r
        leaf = [lambda: "w", lambda: lit(r.choice(TSS))]
        if d <= 0:
            return self.pick(*leaf)
        return self.pick(
            *leaf,
            lambda: f"{self.sub('ts', d)} {r.choice('+-')} {self.sub('iv', d)}",
            lambda: f"{self.sub('date', d)} {r.choice('+-')} {self.sub('iv', d)}",
            lambda: f"{self.sub('date', d)} + {self.sub('time', d)}",
            lambda: f"({self.tz(d - 1)})::timestamp",
            lambda: f"({self.date(d - 1)})::timestamp",
            lambda: f"({self.ts(d - 1)})::timestamp({r.choice('0126')})",
            lambda: f"date_trunc('{r.choice(UNITS)}', {self.ts(d - 1)})",
            lambda: f"({self.tz(d - 1)}) at time zone {self.zone()}",
            lambda: f"timezone({self.zone()}, {self.tz(d - 1)})",
            lambda: f"coalesce({self.ts(d - 1)}, {lit(r.choice(TSS))})",
            lambda: f"{r.choice(['greatest', 'least'])}({self.ts(d - 1)}, {self.sub(r.choice(['ts', 'date']), d)})",
            lambda: self.make_ts(),
            lambda: self.make_ts(),
            lambda: f"date_bin({self.stride()}, {self.sub(r.choice(['ts', 'date']), d)}, {self.sub(r.choice(['ts', 'date']), d)})",
            lambda: f"date_bin({self.stride()}, {self.ts(d - 1)}, {lit(r.choice(['2024-01-01', '2000-01-01 00:07', '2030-06-15 12:00']), 'timestamp')})",
            lambda: self.case("ts", d),
        )

    def tz(self, d):
        r = self.r
        leaf = [lambda: "o", lambda: lit(r.choice(TZS))]
        if d <= 0:
            return self.pick(*leaf)
            lambda: "to_timestamp(" + ", ".join(self.parse_args(r.random() < 0.5)) + ")",
        return self.pick(
            *leaf,
            lambda: f"{self.sub('tz', d)} {r.choice('+-')} {self.sub('iv', d)}",
            lambda: f"{self.sub('iv', d)} + {self.sub('tz', d)}",
            lambda: f"({self.ts(d - 1)})::timestamptz",
            lambda: f"({self.date(d - 1)})::timestamptz",
            lambda: f"({self.tz(d - 1)})::timestamptz({r.choice('016')})",
            lambda: f"date_trunc('{r.choice(UNITS)}', {self.tz(d - 1)})",
            lambda: f"date_trunc('{r.choice(UNITS)}', {self.sub(r.choice(['tz', 'ts', 'date']), d)}, '{r.choice(ZONES)}')",
            lambda: f"({self.ts(d - 1)}) at time zone {self.zone()}",
            lambda: f"timezone({self.zone()}, {self.sub('ts', d)})",
            lambda: self.make_ts(zone=True),
            lambda: self.make_ts(zone=True),
            lambda: f"date_bin({self.stride()}, {self.sub('tz', d)}, {self.sub(r.choice(['tz', 'ts', 'date']), d)})",
            lambda: f"{r.choice(['date_add', 'date_subtract'])}({self.sub(r.choice(['tz', 'ts', 'date']), d)}, {self.sub('iv', d)}{(', ' + repr(r.choice(ZONES)).replace(chr(34), chr(39))) if r.random() < 0.6 else ''})",
            lambda: f"coalesce({self.tz(d - 1)}, {lit(r.choice(TZS))})",
            lambda: f"{r.choice(['greatest', 'least'])}({self.tz(d - 1)}, {self.sub(r.choice(['ts', 'date', 'tz']), d)})",
            lambda: self.case("tz", d),
        )

    def time(self, d):
        r = self.r
        leaf = [lambda: "m", lambda: lit(r.choice(TIMES))]
        if d <= 0:
            return self.pick(*leaf)
        return self.pick(
            *leaf,
            lambda: f"{self.sub('time', d)} {r.choice('+-')} {self.sub('iv', d)}",
            lambda: f"({r.choice([self.ts, self.tz])(d - 1)})::time",
            lambda: f"({self.time(d - 1)})::time({r.choice('02')})",
            lambda: f"make_time({self.mk(r.choice(MK_HOURS))}, {self.mk(r.choice(MK_MINS))}, {self.mk_secs()})",
            lambda: f"make_time(sec => {self.mk_secs()}, hour => {self.mk(r.choice(MK_HOURS))}, min => {self.mk(r.choice(MK_MINS))})",
            lambda: self.case("time", d),
        )

    def iv(self, d):
        r = self.r
        leaf = [lambda: "k", lambda: lit(r.choice(IVS))]
        if d <= 0:
            return self.pick(*leaf)
        return self.pick(
            *leaf,
            lambda: f"{self.sub('iv', d)} {r.choice('+-')} {self.sub('iv', d)}",
            lambda: f"-{self.sub('iv', d)}",
            lambda: f"{self.sub('ts', d)} - {self.sub(r.choice(['ts', 'date']), d)}",
            lambda: f"{self.sub('tz', d)} - {self.sub(r.choice(['tz', 'ts', 'date']), d)}",
            lambda: f"{self.sub('time', d)} - {self.sub('time', d)}",
            lambda: f"({self.time(d - 1)})::interval",
            lambda: f"({self.iv(d - 1)})::interval(0)",
            lambda: f"{self.sub('iv', d)} {r.choice(['*', '/'])} {r.choice([lit('2'), lit('3'), lit('0.5'), lit('1.5'), lit('-0.25'), lit('0.333'), 'j', 'q'])}",
            lambda: f"{r.choice([lit('2'), lit('0.1'), 'i', 'p'])} * {self.sub('iv', d)}",
            lambda: f"age({self.ts(d - 1)}, {self.ts(d - 1)})",
            lambda: f"age({self.tz(d - 1)}, {self.tz(d - 1)})",
            lambda: f"age({self.sub(r.choice(['ts', 'tz', 'date']), d)})",
            lambda: f"date_trunc('{r.choice(IUNITS)}', {self.iv(d - 1)})",
            lambda: f"{r.choice(['justify_days', 'justify_hours', 'justify_interval'])}({self.iv(d - 1)})",
            lambda: self.make_iv(),
            lambda: self.make_iv(),
            lambda: f"{self.make_iv()} {r.choice('+-')} {self.sub('iv', d)}",
            lambda: self.case("iv", d),
        )

    def zone(self):
        r = self.r
        return r.choice([f"'{r.choice(ZONES)}'", f"'{r.choice(ZONES)}'", r.choice(IZONES)])

    def any(self, d):
        return getattr(self, self.r.choice(["int", "num", "text", "bool", "date", "ts", "tz", "time", "iv", "arr", "tarr"]))(d)

    def case(self, kind, d):
        r = self.r
        f = getattr(self, kind)
        if r.random() < 0.3:
            k = r.choice(["int", "num", "text"])
            g = getattr(self, k)
            whens = "".join(f" when {g(d - 2)} then {f(d - 1)}" for _ in range(r.randint(1, 2)))
            head = g(d - 1)
        else:
            whens = "".join(f" when {self.bool(d - 1)} then {f(d - 1)}" for _ in range(r.randint(1, 2)))
            head = ""
        tail = f" else {f(d - 1)}" if r.random() < 0.7 else ""
        return f"case {head}{whens}{tail} end"

    def bool(self, d):
        r = self.r
        leaf = [lambda: r.choice("bc"), lambda: r.choice([lit("true"), lit("false"), lit("null::bool"), "b", "c"])]
        if d <= 0:
            return self.pick(*leaf)
        numbers = lambda: r.choice(["int", "num", "int"])
        nots = lambda: r.choice(["", "not "])
        kind = lambda: r.choice(["int", "num", "text", "bool", "date", "ts", "tz", "time", "iv", "json", "arr", "tarr"])

        def same():
            k = kind()
            return self.sub(k, d), self.sub(k, d)

        def distinct():
            a, b = same()
            return f"{a} is {nots()}distinct from {b}"

        def equal():
            a, b = same()
            return f"{a} {r.choice(['=', '<>', '!='])} {b}"

        def in_list():
            k = kind()
            x = self.sub(k, d)
            # x itself and a division by zero: where does the search stop?
            odd = [x, "i / (j - j)"] if k in ("int", "num") else [x]
            items = ", ".join(r.choice([self.sub(k, 1), self.sub(k, 1), lit("null", SQL[k]), r.choice(odd)]) for _ in range(r.randint(1, 4)))
            return f"{x} {nots()}in ({items})"

        def any_array():
            k = r.choice(["int", "num", "date"])
            items = ", ".join(self.sub(k, 1) for _ in range(r.randint(1, 3)))
            return f"{self.sub(k, d)} {r.choice(['=', '<>', '<', '>='])} {r.choice(['any', 'all', 'some'])} (array[{items}])"

        return self.pick(
            *leaf,
            lambda: f"{self.sub(numbers(), d)} {r.choice(['=', '<>', '<', '<=', '>', '>='])} {self.sub(numbers(), d)}",
            lambda: f"{self.sub('date', d)} {r.choice(['=', '<>', '<', '<=', '>', '>='])} {self.sub('date', d)}",
            lambda: f"{self.sub('date', d)} {r.choice(['<', '>='])} " + lit("'2026-01-31'", "date"),
            lambda: f"{self.sub(r.choice(['ts', 'tz', 'date']), d)} {r.choice(['=', '<>', '<', '<=', '>', '>='])} {self.sub(r.choice(['ts', 'tz', 'date']), d)}",
            lambda: f"{self.sub(r.choice(['time', 'iv']), d)} {r.choice(['=', '<>', '<', '>='])} {self.sub(r.choice(['time', 'iv']), d)}",
            lambda: f"{self.sub('tz', d)} {nots()}between {self.sub(r.choice(['ts', 'tz', 'date']), d)} and {self.sub('tz', d)}",
            lambda: f"{self.sub('iv', d)} {nots()}in ({', '.join(lit(r.choice(IVS)) for _ in range(r.randint(1, 3)))})",
            equal,
            lambda: f"{self.sub('bool', d)} and {self.sub('bool', d)}",
            lambda: f"{self.sub('bool', d)} or {self.sub('bool', d)}",
            lambda: f"{self.sub('bool', d)} {r.choice(['and', 'or'])} {self.sub('bool', d)} {r.choice(['and', 'or'])} {self.sub('bool', d)}",
            lambda: f"not {self.sub('bool', d)}",
            lambda: f"{self.sub(kind(), d)} is {nots()}null",
            lambda: f"(o is {nots()}null)",
            lambda: f"{self.sub('bool', d)} is {nots()}{r.choice(['true', 'false', 'unknown'])}",
            distinct,
            lambda: f"{self.sub(numbers(), d)} {nots()}between {self.sub(numbers(), d)} and {self.sub(numbers(), d)}",
            lambda: f"{self.sub('text', d)} {nots()}like {lit(r.choice(PATTERNS), 'text')}",
            lambda: f"{self.sub('text', d)} {nots()}ilike {lit(r.choice(PATTERNS), 'text')}",
            lambda: f"{self.sub('text', d)} {nots()}{r.choice(['like', 'ilike'])} {lit(r.choice(PATTERNS), 'text')} escape {lit(r.choice(ESCAPES), 'text')}",
            in_list,
            any_array,
            lambda: f"starts_with({self.text(d - 1)}, {lit(r.choice(TEXTS), 'text')})",
            lambda: f"{r.choice(['num_nulls', 'num_nonnulls'])}({', '.join(self.any(d - 1) for _ in range(r.randint(1, 3)))}) = {lit(r.choice(['0', '1', '2']))}",
            lambda: f"split_part({self.text(d - 1)}, {lit(r.choice(TEXTS), 'text')}, {lit(r.choice(['1', '-1', '2']))}) {r.choice(['=', '<>'])} {lit(r.choice(TEXTS), 'text')}",
            lambda: f"{r.choice(['concat', 'reverse', 'initcap', 'lower'])}({self.subject(d, True)}) = {lit(r.choice(RE_ASCII[5:]), 'text')}",
            lambda: f"overlay({self.text(d - 1)} placing {lit(r.choice(TEXTS), 'text')} from {lit(r.choice(['1', '2']))} for {lit(r.choice(['0', '1']))}) <> {lit(r.choice(TEXTS), 'text')}",
            lambda: f"{r.choice(['octet_length', 'ascii'])}({self.text(d - 1)}) > {lit(r.choice(['0', '2', '97']))}",
            lambda: f"width_bucket({self.sub(numbers(), d)}, {lit(r.choice(['0', '1.5']))}, {lit(r.choice(['10', '100']))}, {lit('4')}) = {lit(r.choice(['1', '2', '5']))}",
            lambda: (lambda k: f"{self.subject(d, k)} {r.choice(['~', '~*', '!~', '!~*'])} {self.pattern(k)}")(r.random() < 0.4),
            lambda: (lambda k: f"{self.subject(d, k)} {r.choice(['~', '~*', '!~', '!~*'])} {self.pattern(k)}")(r.random() < 0.4),
            lambda: f"{self.sub('text', d)} {nots()}similar to {self.similar()}",
            lambda: f"{self.sub('text', d)} {nots()}similar to {self.similar()} escape {lit(r.choice(['!', '', 'X']).join(chr(39) * 2), 'text')}",
            lambda: (lambda k: f"regexp_like({self.subject(d, k)}, {self.pattern(k)}, {self.flags()})")(r.random() < 0.4),
            lambda: f"coalesce({self.bool(d - 1)}, {self.bool(d - 1)})",
            lambda: f"isfinite({self.sub(r.choice(['date', 'ts', 'tz', 'iv']), d)})",
            lambda: f"isfinite({self.sub(r.choice(['date', 'ts', 'tz', 'iv']), d)})",
            lambda: self.json_bool(d),
            lambda: self.json_bool(d),
            lambda: self.array_bool(d),
            lambda: self.array_bool(d),
            lambda: self.case("bool", d),
        )

    def arr(self, d):
        """An integer[]."""
        r = self.r
        leaf = [lambda: "ia", lambda: r.choice(INT_ARRAYS) + "::int[]", lambda: "ia"]
        if d <= 0:
            return self.pick(*leaf)
        return self.pick(
            *leaf,
            lambda: f"array[{', '.join(self.sub(r.choice(['int', 'int', 'num']), 1) for _ in range(r.randint(1, 4)))}]::int[]",
            lambda: f"array[{', '.join(r.choice('ij') for _ in range(r.randint(1, 3)))}]",
            lambda: f"({r.choice(['la', 'na', self.arr(d - 1)])})::{r.choice(['int[]', 'integer[]', 'numeric(12,1)[]::int[]', 'text::int[]'])}",
            lambda: f"coalesce({self.arr(d - 1)}, {self.arr(d - 1)})",
            lambda: f"nullif({self.arr(d - 1)}, {self.arr(d - 1)})",
            lambda: f"{r.choice(['greatest', 'least'])}({self.arr(d - 1)}, {self.arr(d - 1)})",
            lambda: self.case("arr", d),
        )

    def tarr(self, d):
        """A text[]."""
        r = self.r
        leaf = [lambda: "ta", lambda: r.choice(TEXT_ARRAYS) + "::text[]", lambda: "va::text[]"]
        if d <= 0:
            return self.pick(*leaf)
        return self.pick(
            *leaf,
            lambda: f"array[{', '.join(self.sub(r.choice(['text', 'text', 'int', 'bool']), 1) for _ in range(r.randint(1, 3)))}]::text[]",
            lambda: f"({r.choice(['ia', 'la', 'na', 'da', 'za', 'ja', self.arr(d - 1)])})::text[]",
            lambda: f"({self.tarr(d - 1)})::varchar({r.choice('123')})[]::text[]",
            lambda: f"coalesce({self.tarr(d - 1)}, {self.tarr(d - 1)})",
            lambda: self.case("tarr", d),
        )

    def array_int(self, d):
        r = self.r
        a = lambda: self.arr(d - 1)
        any_of = lambda: r.choice([self.arr(d - 1), self.tarr(d - 1), "la", "na", "da", "za", "ja", "va"])
        dim = lambda: r.choice([lit("1"), lit("2"), lit("3"), lit("0"), "j", "s"])
        return self.pick(
            lambda: f"({a()})[{r.choice([self.int(d - 1), lit('1'), lit('2'), self.num(0)])}]",
            lambda: f"ia[{self.int(d - 1)}]",
            lambda: f"({a()})[{r.choice([lit('1'), lit('2'), 'j'])}][{r.choice([lit('1'), lit('2'), 'i'])}]",
            lambda: f"la[{r.choice([lit('1'), lit('0'), 'j'])}]",
            lambda: f"cardinality({any_of()})",
            lambda: f"array_ndims({any_of()})",
            lambda: f"{r.choice(['array_length', 'array_lower', 'array_upper'])}({any_of()}, {dim()})",
            lambda: f"array_position({a()}, {self.sub(r.choice(['int', 'num']), d)}{r.choice(['', '', ', ' + self.int(0)])})",
            lambda: f"array_position({r.choice(['va', self.tarr(d - 1)])}, {self.text(d - 1)}{r.choice(['', ', ' + lit('2')])})",
            lambda: f"array_position({r.choice(['da', 'za'])}, {self.sub(r.choice(['date', 'ts', 'tz']), d)})",
        )

    def array_text(self, d):
        r = self.r
        any_of = lambda: r.choice([self.arr(d - 1), self.tarr(d - 1), "la", "na", "da", "za", "ja", "va"])
        return self.pick(
            lambda: f"({self.tarr(d - 1)})[{r.choice([lit('1'), lit('2'), lit('3'), 'i', 'j'])}]",
            lambda: f"{r.choice(['ta', 'va'])}[{r.choice([lit('1'), lit('2'), 'j'])}]",
            lambda: f"array_dims({any_of()})",
            lambda: f"array_to_string({any_of()}, {lit(r.choice(TEXTS), 'text')}{r.choice(['', ', ' + lit(r.choice(TEXTS), 'text'), ', v'])})",
            lambda: f"({any_of()})::{r.choice(['text', 'text', 'varchar(5)'])}",
        )

    def array_bool(self, d):
        r = self.r
        within = lambda: r.choice(["@>", "<@", "&&"])
        order = lambda: r.choice(["=", "<>", "<", "<=", ">", ">="])
        some = lambda: r.choice(["any", "all", "some"])
        return self.pick(
            lambda: f"{self.sub('arr', d)} {within()} {r.choice([self.sub('arr', d), r.choice(INT_ARRAYS)])}",
            lambda: f"{self.sub('tarr', d)} {within()} {r.choice([self.sub('tarr', d), r.choice(TEXT_ARRAYS)])}",
            lambda: f"{r.choice(TEXT_ARRAYS)} {within()} {r.choice(['ta', 'va'])}",
            lambda: f"{self.sub('arr', d)} {order()} {r.choice([self.sub('arr', d), r.choice(INT_ARRAYS)])}",
            lambda: f"{r.choice(['na', 'da', 'za'])} {order()} {r.choice(['na', 'da', 'za'])}",
            lambda: f"{self.sub(r.choice(['int', 'num']), d)} {order()} {some()} ({r.choice([self.arr(d - 1), 'ia', 'la', 'na', r.choice(INT_ARRAYS) + '::int[]'])})",
            lambda: f"{self.sub('text', d)} {r.choice(['=', '<>'])} {some()} ({r.choice([self.tarr(d - 1), 'ta', 'va', r.choice(TEXT_ARRAYS)])})",
            lambda: f"{self.sub(r.choice(['date', 'ts', 'tz']), d)} {order()} {some()} ({r.choice(['da', 'za'])})",
            lambda: f"{self.sub('json', d)} {r.choice(['=', '<>'])} {some()} (ja)",
            lambda: f"{self.sub('json', d)} {r.choice(['?|', '?&'])} {self.sub('tarr', d)}",
            lambda: f"{self.sub('json', d)} #> {self.sub('tarr', d)} is null",
        )

    def jtext(self, d):
        """A random JSON text: nested arrays and objects, empty ones, duplicate keys."""
        r = self.r
        k = r.random()
        if d <= 0 or k < 0.35:
            return r.choice([r.choice(JSTRS), r.choice(JNUMS), r.choice(JNUMS), "true", "false", "null"])
        sep = lambda: r.choice([",", ", ", " , "])
        if k < 0.65:
            return "[" + sep().join(self.jtext(d - 1) for _ in range(r.randint(0, 3))) + "]"
        return "{" + sep().join(f"{r.choice(JKEYS)}{r.choice([':', ': ', ' : '])}{self.jtext(d - 1)}" for _ in range(r.randint(0, 3))) + "}"

    def jlit(self, kind="jsonb"):
        return lit("'" + self.jtext(self.r.randint(0, 3)) + "'::" + kind)

    def jkey(self):
        r = self.r
        return r.choice([lit("'a'", "text"), lit("'b'", "text"), lit("'aa'", "text"), lit("'zz'", "text"), lit("''", "text"), lit("'é'", "text"),
                         lit("0"), lit("1"), lit("-1"), lit("2"), "j", "s", "t"])

    def json(self, d):
        """A jsonb."""
        r = self.r
        leaf = [lambda: "jb", lambda: self.jlit(), lambda: "js::jsonb"]
        if d <= 0:
            return self.pick(*leaf)
        return self.pick(
            *leaf,
            lambda: f"{self.sub('json', d)} -> {self.jkey()}",
            lambda: f"{self.sub('json', d)} #> {lit(r.choice(JPATHS), 'text[]')}",
            lambda: f"(js -> {self.jkey()})::jsonb",
            lambda: f"(js #> {lit(r.choice(JPATHS), 'text[]')})::jsonb",
            lambda: f"{self.jlit('json')}::jsonb",
            lambda: f"coalesce({self.json(d - 1)}, {self.jlit()})",
            lambda: f"nullif({self.json(d - 1)}, {self.jlit()})",
            lambda: f"({self.text(d - 1)})::jsonb",
            lambda: self.case("json", d),
        )

    def json_bool(self, d):
        """A condition on a jsonb or a json."""
        r = self.r
        nots = r.choice(["", "NOT "])
        return self.pick(
            lambda: f"{self.sub('json', d)} ? {r.choice([lit(chr(39) + r.choice(['a', 'b', 'x', 'zz', 'é']) + chr(39), 'text'), 't'])}",
            lambda: f"{self.sub('json', d)} {r.choice(['?|', '?&'])} {lit(r.choice(JPATHS), 'text[]')}",
            lambda: f"{self.sub('json', d)} {r.choice(['@>', '<@'])} {r.choice([self.jlit(), self.sub('json', d)])}",
            lambda: f"{self.sub('json', d)} {r.choice(['=', '<>', '<', '<=', '>', '>='])} {r.choice([self.jlit(), self.sub('json', d)])}",
            lambda: f"{r.choice(['t', 'js', 'jb', lit(chr(39) + self.jtext(2) + chr(39), 'text'), self.jlit('json')])} IS {nots}JSON{r.choice(JKINDS)}{r.choice(JUNIQUE)}",
            lambda: f"{self.sub('json', d)} IS {nots}JSON{r.choice(JKINDS)}{r.choice(JUNIQUE)}",
            lambda: f"(js -> {self.jkey()}) IS {nots}NULL",
            lambda: f"{self.sub('json', d)} IS {nots}DISTINCT FROM {self.jlit()}",
        )

    def json_text(self, d):
        """A text out of a jsonb or a json."""
        r = self.r
        return self.pick(
            lambda: f"{self.sub('json', d)} ->> {self.jkey()}",
            lambda: f"{self.sub('json', d)} #>> {lit(r.choice(JPATHS), 'text[]')}",
            lambda: f"js ->> {self.jkey()}",
            lambda: f"{r.choice(['js', self.jlit('json')])} #>> {lit(r.choice(JPATHS), 'text[]')}",
            lambda: f"jsonb_typeof({self.json(d - 1)})",
            lambda: f"json_typeof({r.choice(['js', 'js -> ' + self.jkey(), self.jlit('json')])})",
            lambda: f"({self.json(d - 1)})::text",
            lambda: f"(js -> {self.jkey()})::text",
        )

    def regex(self, d=2, classes=False, lazy=True, groups=True):
        """A pattern of the module's subset."""
        r = self.r

        def atom():
            opts = [lambda: r.choice(RE_CHARS), lambda: r.choice(RE_CHARS), lambda: r.choice(RE_SETS)]
            if classes:
                opts += [lambda: r.choice(RE_CLASSES), lambda: r.choice(RE_CLASSES), lambda: r.choice(RE_WORDS)]
            if d > 0:
                opts.append(lambda: "(" + ("" if groups and r.random() < 0.5 else "?:") + self.regex(d - 1, classes, lazy, groups) + ")")
            return r.choice(opts)()

        def piece():
            a = atom()
            if a in RE_WORDS:
                return a
            return a + r.choice(["", "", "", "*", "+", "?", "{2}", "{1,2}", "{0,}"] + (["*?", "+?", "??", "{1,3}?"] if lazy else []))

        body = "|".join("".join(piece() for _ in range(r.randint(1, 3))) for _ in range(r.choice([1, 1, 1, 2])))
        return r.choice(["", "", "^"]) + body + r.choice(["", "", "$"])

    def pattern(self, classes=False, span=False, groups=True):
        """A regular expression as a literal; `span`: one whose whole match
        is the longest (a non-greedy quantifier only inside, behind two
        branches), as the functions that return matches need."""
        r = self.r
        if span and r.random() < 0.5:
            p = self.regex(classes=classes, lazy=True, groups=groups) + "|QQ"
        else:
            p = self.regex(classes=classes, lazy=not span, groups=groups)
        return lit("'" + p.replace("'", "''") + "'", "text")

    def subject(self, d, classes):
        if not classes:
            return self.text(d - 1)
        x = self.r.choice(RE_ASCII)
        return lit(x, "text") if x.startswith("'") else x

    def similar(self, quotes=0):
        r = self.r
        part = lambda: "".join(r.choice(SIM_ATOMS) + r.choice(["", "", "", "*", "+", "?", "{1,2}"]) for _ in range(r.randint(1, 3)))
        # around the quotes mostly %, so that the middle part is found
        outer = lambda: "%" if r.random() < 0.6 else part()
        p = outer() if quotes else part()
        for k in range(quotes):
            p += '#"' + (part() if k == 0 else outer())
        return lit("'" + p + "'", "text")

    def flags(self):
        return lit("'" + self.r.choice(RE_FLAGS) + "'", "text")

    def wrong(self):
        """Types put together at random: mostly errors, which must be ours too."""
        op = self.r.choice(["+", "-", "*", "/", "%", "=", "<", "||", "and", "or", "is distinct from", "like"])
        # an interval multiplied is not computed here
        kinds = ["int", "num", "text", "bool", "date"] if op in "*/%" else ["int", "num", "text", "bool", "date", "ts", "tz", "time", "iv", "arr"]
        return f"{self.sub(self.r.choice(kinds), 1)} {op} {getattr(self, self.r.choice(kinds))(0)}"


HELPERS = """
CREATE FUNCTION answer(r int, e text) RETURNS text LANGUAGE plpgsql AS $f$
DECLARE v text; k text;
BEGIN
  EXECUTE format('SELECT (%s), pg_typeof(%s) FROM t WHERE rowid = %s', e, e, r) INTO v, k;
  RETURN k || E'\\t' || coalesce('=' || CASE WHEN k = 'boolean' THEN left(v, 1) ELSE v END, 'null');
EXCEPTION WHEN OTHERS THEN RETURN E'-\\t!' || SQLSTATE;
END $f$;
CREATE FUNCTION printed(e text) RETURNS text LANGUAGE plpgsql AS $f$
DECLARE d text;
BEGIN
  EXECUTE format('ALTER TABLE t ADD CONSTRAINT k CHECK (%s) NOT VALID', e);
  SELECT regexp_replace(pg_get_expr(conbin, conrelid), E'\\\\s+', ' ', 'g') INTO d FROM pg_constraint WHERE conname = 'k' AND conrelid = 't'::regclass;
  ALTER TABLE t DROP CONSTRAINT k;
  RETURN d;
EXCEPTION WHEN OTHERS THEN RETURN NULL;
END $f$;
"""


def quote(s):
    return "NULL" if s is None else "'" + s.replace("'", "''") + "'"


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--seed", type=int, default=1)
    ap.add_argument("--count", type=int, default=1200)
    ap.add_argument("--out", default=os.path.join(os.path.dirname(os.path.abspath(__file__)), "../src/testdata/vectors.tsv"))
    a = ap.parse_args()
    g = Gen(a.seed)
    colname = re.compile(r"(?<![\w'\"])(" + "|".join(n for n, _ in COLUMNS) + r")(?![\w'\"(])")
    exprs = [(e, e, False) for e in dict.fromkeys(EDGES)]
    # an edge that names no column is the same on every row: one row answers it
    const = [not colname.search(re.sub(r"'(?:[^']|'')*'", "''", e)) for e, _, _ in exprs]
    for k in range(a.count):
        if k % 26 == 12:
            e, boolean = g.wrong(), False
        else:
            kind = ["bool", "num", "bool", "int", "text", "bool", "date", "ts", "bool", "tz", "time", "json", ["arr", "tarr"][k // 26 % 2]][k % 13]
            e, boolean = getattr(g, kind)(g.r.randint(1, 3)), kind == "bool"
        if len(plain(e)) <= 300:
            exprs.append((plain(e), unfolded(e), boolean))
    sql = ["\\set ON_ERROR_STOP on", "BEGIN;", "SET LOCAL client_min_messages = error;", "SET LOCAL standard_conforming_strings = on;",
           "CREATE SCHEMA pgexpr_vectors;", "SET LOCAL search_path = pgexpr_vectors;", "SET LOCAL datestyle = iso;", "SET LOCAL intervalstyle = postgres;", f"SET LOCAL timezone = '{ZONE}';",
           "CREATE TABLE t (rowid int, " + ", ".join(f"{n} {t}" for n, t in COLUMNS) + ");"]
    for k, r in enumerate(ROWS):
        sql.append(f"INSERT INTO t VALUES ({k}, " + ", ".join(quote(x) for x in r) + ");")
    # the records as the server prints them, which is what a client reads
    sql += ["\\pset format unaligned", "\\pset tuples_only on",
            "SELECT 'row' || E'\\t' || concat_ws(E'\\t', " + ", ".join(f"coalesce({n}::text, '\\N')" for n, _ in COLUMNS) + ") FROM t ORDER BY rowid;"]
    sql += [HELPERS, "CREATE TABLE x (k int, e text, u text, cond boolean, c boolean);"]
    for k, (e, u, boolean) in enumerate(exprs):
        sql.append(f"INSERT INTO x VALUES ({k}, {quote(e)}, {quote(u)}, {str(boolean).lower()}, {str(k < len(const) and const[k]).lower()});")
    sql += ["CREATE TABLE y AS SELECT k, 0 AS o, e, u, c FROM x;",
            "INSERT INTO y SELECT k, 1, printed(e), u, c FROM x WHERE cond;",
            "\\pset format unaligned", "\\pset tuples_only on", "SELECT 'server ' || current_setting('server_version');", "SELECT 'today ' || current_date;",
            "SELECT r || E'\\t' || a || E'\\t' || e FROM y, LATERAL (SELECT (k + o) % 6 AS r UNION SELECT (k + o + 1 + k / 6 % 5) % 6"
            f" UNION SELECT generate_series(0, 5) WHERE k < {len(set(EDGES))}) rr,"
            " LATERAL (SELECT answer(r, e) AS a, answer(r, u) AS b OFFSET 0) z WHERE (r = 0 OR NOT c) AND e IS NOT NULL AND length(e) <= 600 AND length(a) < 300"
            " AND split_part(a, E'\\t', 2) = split_part(b, E'\\t', 2)"
            # a line break or a tab in a value would break the line of its vector
            " AND strpos(a, E'\\n') = 0 AND strpos(a, E'\\r') = 0 AND split_part(a, E'\\t', 3) = '' ORDER BY k, o, r;",
            "ROLLBACK;"]
    out = subprocess.run(shlex.split(os.environ["PSQL"]) + ["-q", "-X"], input="\n".join(sql), text=True, capture_output=True, check=False)
    if out.returncode:
        raise SystemExit(out.stderr[-2000:])
    lines = [x for x in out.stdout.split("\n") if x]
    rows = [x for x in lines if x.startswith("row\t")]
    lines = [x for x in lines if not x.startswith("row\t")]
    with open(a.out, "w", encoding="utf-8") as f:
        f.write(f"# PostgreSQL {lines[0].split()[1]}, tools/gen_vectors.py --seed {a.seed} --count {a.count}\n")
        f.write(f"# zone\t{ZONE}\n")
        # CURRENT_DATE of the transaction the answers came from: what `age(x)` counts from
        f.write("# today\t" + lines[1].split()[1] + "\n")
        f.write("# columns\t" + "\t".join(f"{n} {t}" for n, t in COLUMNS) + "\n")
        for r in rows:
            f.write("# " + r + "\n")
        f.write("\n".join(lines[2:]) + "\n")
    print(len(lines) - 2, "vectors")


main()
