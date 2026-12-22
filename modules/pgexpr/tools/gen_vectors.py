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
    ("w", "timestamp without time zone"), ("m", "time without time zone"), ("k", "interval"),
]
# The session's time zone: summer time and history before 1970 both matter.
ZONE = os.environ.get("PGEXPR_ZONE", "Europe/Prague")
ROWS = [
    ["t", "f", "3", "7", "-2", "9000000000", "19.90", "2.500", "0.335", "abc", "a_b%", "2026-01-31", "2026-02-28", "2026-01-01 10:00:00+00",
     "2026-03-29 02:30:00", "10:30:00", "1 day 02:00:00"],
    [None] * 17,
    ["f", None, "-32768", "-2147483648", "-1", "-9223372036854775808", "-0.01", "0.000", "123456789012345678901234567890.5", "", None, "2024-02-29", None,
     "1900-01-01 00:00:00", "0044-03-15 12:00:00 BC", "24:00:00", "-1 mons +3 days -04:00:00"],
    [None, "t", "0", "0", "5", "1", "9999999999.99", "0.001", "-7.25", " příliš žluťoučký ", "kůň", "0001-01-01", "9999-12-31", "2026-10-25 02:30:00",
     "2024-02-29 23:59:59.999999", "00:00:00", "1 year 2 mons"],
    ["t", "t", "32767", "2147483647", "1", "9223372036854775807", "100.00", "33.333", "0.00000000000000000001", "a\\b", "ABC", "2025-12-29", "2025-12-29",
     "2026-03-29 02:30:00", "1970-01-01 00:00:00", "23:59:59.5", "00:00:00.000001"],
    ["f", "f", None, "12", "0", None, "0.50", "-1.005", "10000", "aXbXc", "x", "1970-01-01", "2000-12-31", "2026-06-15 12:00:00-04",
     "294276-12-31 23:59:59", "12:00:00", "36:00:00"],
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
]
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
SQL = {"int": "int", "num": "numeric", "text": "text", "bool": "bool", "date": "date", "ts": "timestamp", "tz": "timestamptz", "time": "time", "iv": "interval"}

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
            lambda: self.case("int", d),
        )

    def num(self, d):
        r = self.r
        leaf = [lambda: r.choice("pqn"), lambda: lit(r.choice(NUMS)), lambda: r.choice("pq")]
        if d <= 0:
            return self.pick(*leaf)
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
            lambda: f"initcap({self.subject(d, True)})",
            lambda: f"chr({lit(r.choice(['65', '382', '128512', '0', '-1', '55296', '1114112']))})",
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
        return getattr(self, self.r.choice(["int", "num", "text", "bool", "date", "ts", "tz", "time", "iv"]))(d)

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
        kind = lambda: r.choice(["int", "num", "text", "bool", "date", "ts", "tz", "time", "iv"])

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
            lambda: self.case("bool", d),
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
        kinds = ["int", "num", "text", "bool", "date"] if op in "*/%" else ["int", "num", "text", "bool", "date", "ts", "tz", "time", "iv"]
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
    exprs = [(e, e, False) for e in EDGES]
    for k in range(a.count):
        if k % 12 == 11:
            e, boolean = g.wrong(), False
        else:
            kind = ["bool", "num", "bool", "int", "text", "bool", "date", "ts", "bool", "tz", "time", "iv"][k % 12]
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
    sql += [HELPERS, "CREATE TABLE x (k int, e text, u text, cond boolean);"]
    for k, (e, u, boolean) in enumerate(exprs):
        sql.append(f"INSERT INTO x VALUES ({k}, {quote(e)}, {quote(u)}, {str(boolean).lower()});")
    sql += ["CREATE TABLE y AS SELECT k, 0 AS o, e, u FROM x;",
            "INSERT INTO y SELECT k, 1, printed(e), u FROM x WHERE cond;",
            "\\pset format unaligned", "\\pset tuples_only on", "SELECT 'server ' || current_setting('server_version');", "SELECT 'today ' || current_date;",
            "SELECT r || E'\\t' || a || E'\\t' || e FROM y, LATERAL (SELECT (k + o) % 6 AS r UNION SELECT (k + o + 1 + k / 6 % 5) % 6"
            f" UNION SELECT generate_series(0, 5) WHERE k < {len(EDGES)}) rr,"
            " LATERAL (SELECT answer(r, e) AS a, answer(r, u) AS b OFFSET 0) z WHERE e IS NOT NULL AND length(e) <= 600 AND length(a) < 300"
            " AND split_part(a, E'\\t', 2) = split_part(b, E'\\t', 2) ORDER BY k, o, r;",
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
