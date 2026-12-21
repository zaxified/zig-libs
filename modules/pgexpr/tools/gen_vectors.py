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
]
ROWS = [
    ["t", "f", "3", "7", "-2", "9000000000", "19.90", "2.500", "0.335", "abc", "a_b%", "2026-01-31", "2026-02-28", "2026-01-01 10:00:00+00"],
    [None] * 14,
    ["f", None, "-32768", "-2147483648", "-1", "-9223372036854775808", "-0.01", "0.000", "123456789012345678901234567890.5", "", None, "2024-02-29", None, None],
    [None, "t", "0", "0", "5", "1", "9999999999.99", "0.001", "-7.25", " příliš žluťoučký ", "kůň", "0001-01-01", "9999-12-31", "2026-01-01 10:00:00+00"],
    ["t", "t", "32767", "2147483647", "1", "9223372036854775807", "100.00", "33.333", "0.00000000000000000001", "a\\b", "ABC", "2025-12-29", "2025-12-29", None],
    ["f", "f", None, "12", "0", None, "0.50", "-1.005", "10000", "aXbXc", "x", "1970-01-01", "2000-12-31", "2026-01-01 10:00:00+00"],
]
INTS = ["0", "1", "2", "3", "7", "10", "100", "32768", "2147483647", "2147483648", "9223372036854775807"]
NUMS = ["0.5", "1.0", "2.50", "0.335", ".1", "3.", "1e3", "1.5e-3", "12345678901234567890", "0.00", "99.995"]
TEXTS = ["''", "'abc'", "'a'", "'x'", "'1'", "'kůň'", "' a '", "'it''s'", "E'a\\\\b'", "'ABC'", "'12.50'", "'true'", "'ŽLUŤ'", "'ΑΣ'"]
ESCAPES = ["'!'", "''", "'\\'", "'ř'", "'%'", "'_'", "'ab'"]
PATTERNS = ["'a%'", "'%b%'", "'_bc'", "'%'", "''", "'a\\_b%'", "'%X%X_'", "'a__'", "'k_ň'", "'%\\\\b'", "'abc'", "'a%c'", "'b\\'"]
DATES = ["'2026-01-31'::date", "DATE '2024-02-29'", "CAST('2000-01-01' AS date)"]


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
    "p::numeric(1001)", "i::int4(3)", "t::text(3)", "t::varchar(3, 2)", "t::varchar(0)", "i = t", "d = t", "b = i", "case when i then 1 end",
    # functions
    "length(i)", "length(b)", "length()", "length(t, t)", "left(i, 1)", "left(t, 9000000000)", "left(t)", "left(t, '2')", "round(p, '1')", "round(t)",
    "round(p, 1.0)", "round(p, l)", "round()", "round(p, 1, 1)", "floor(p, 1)", "abs()", "abs(i, i)", "abs(t)", "mod(i)", "mod(i, 2, 3)", "btrim(i)",
    "btrim(t, t, t)", "trim(from ' a ')", "trim(from t)", "extract(year from t)", "extract(year from '0001-12-31 BC'::date)",
    "extract(year from '0044-03-15 BC'::date)", "length('1e1000'::numeric::text)", "greatest(b, c)", "coalesce()",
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
]
SQL = {"int": "int", "num": "numeric", "text": "text", "bool": "bool", "date": "date"}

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
            lambda: f"{self.sub('date', d)} - {self.sub('date', d)}",
            lambda: f"({self.num(d - 1)})::{r.choice(['integer', 'bigint', 'smallint', 'int4'])}",
            lambda: f"({self.bool(d - 1)})::int",
            lambda: f"coalesce({self.int(d - 1)}, {self.int(d - 1)})",
            lambda: f"nullif({self.int(d - 1)}, {self.int(d - 1)})",
            lambda: f"mod({self.int(d - 1)}, {self.int(d - 1)})",
            lambda: f"greatest({self.int(d - 1)}, {self.int(d - 1)}, {self.int(d - 1)})",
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
            lambda: f"extract({r.choice(['year', 'quarter', 'month', 'day', 'dow', 'isodow', 'doy'])} from {self.date(d - 1)})",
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
            lambda: f"coalesce({self.text(d - 1)}, {lit(r.choice(TEXTS), 'text')})",
            lambda: f"nullif({self.text(d - 1)}, {lit(r.choice(TEXTS), 'text')})",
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
            lambda: self.case("date", d),
        )

    def any(self, d):
        return getattr(self, self.r.choice(["int", "num", "text", "bool", "date"]))(d)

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
        kind = lambda: r.choice(["int", "num", "text", "bool", "date"])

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
            lambda: f"coalesce({self.bool(d - 1)}, {self.bool(d - 1)})",
            lambda: self.case("bool", d),
        )

    def wrong(self):
        """Types put together at random: mostly errors, which must be ours too."""
        op = self.r.choice(["+", "-", "*", "/", "%", "=", "||", "and", "or", "is distinct from", "like"])
        return f"{self.sub(self.r.choice(['int', 'num', 'text', 'bool', 'date']), 1)} {op} {self.any(0)}"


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
            kind = ["bool", "num", "bool", "int", "text", "bool", "date"][k % 7]
            e, boolean = getattr(g, kind)(g.r.randint(1, 3)), kind == "bool"
        if len(plain(e)) <= 300:
            exprs.append((plain(e), unfolded(e), boolean))
    sql = ["\\set ON_ERROR_STOP on", "BEGIN;", "SET LOCAL client_min_messages = error;", "SET LOCAL standard_conforming_strings = on;",
           "CREATE SCHEMA pgexpr_vectors;", "SET LOCAL search_path = pgexpr_vectors;", "SET LOCAL datestyle = iso;", "SET LOCAL timezone = 'UTC';",
           "CREATE TABLE t (rowid int, " + ", ".join(f"{n} {t}" for n, t in COLUMNS) + ");"]
    for k, r in enumerate(ROWS):
        sql.append(f"INSERT INTO t VALUES ({k}, " + ", ".join(quote(x) for x in r) + ");")
    sql += [HELPERS, "CREATE TABLE x (k int, e text, u text, cond boolean);"]
    for k, (e, u, boolean) in enumerate(exprs):
        sql.append(f"INSERT INTO x VALUES ({k}, {quote(e)}, {quote(u)}, {str(boolean).lower()});")
    sql += ["CREATE TABLE y AS SELECT k, 0 AS o, e, u FROM x;",
            "INSERT INTO y SELECT k, 1, printed(e), u FROM x WHERE cond;",
            "\\pset format unaligned", "\\pset tuples_only on", "SELECT 'server ' || current_setting('server_version');",
            "SELECT r || E'\\t' || a || E'\\t' || e FROM y, LATERAL (SELECT (k + o) % 6 AS r UNION SELECT (k + o + 1 + k / 6 % 5) % 6"
            f" UNION SELECT generate_series(0, 5) WHERE k < {len(EDGES)}) rr,"
            " LATERAL (SELECT answer(r, e) AS a, answer(r, u) AS b OFFSET 0) z WHERE e IS NOT NULL AND length(e) <= 600 AND length(a) < 300"
            " AND split_part(a, E'\\t', 2) = split_part(b, E'\\t', 2) ORDER BY k, o, r;",
            "ROLLBACK;"]
    out = subprocess.run(shlex.split(os.environ["PSQL"]) + ["-q", "-X"], input="\n".join(sql), text=True, capture_output=True, check=False)
    if out.returncode:
        raise SystemExit(out.stderr[-2000:])
    lines = [x for x in out.stdout.split("\n") if x]
    with open(a.out, "w", encoding="utf-8") as f:
        f.write(f"# PostgreSQL {lines[0].split()[1]}, tools/gen_vectors.py --seed {a.seed} --count {a.count}\n")
        f.write("# columns\t" + "\t".join(f"{n} {t}" for n, t in COLUMNS) + "\n")
        for r in ROWS:
            f.write("# row\t" + "\t".join("\\N" if x is None else x for x in r) + "\n")
        f.write("\n".join(lines[1:]) + "\n")
    print(len(lines) - 1, "vectors")


main()
