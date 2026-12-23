# pgexpr

**A subset of PostgreSQL's scalar expressions, compiled against a record's columns and computed
on the client with the server's results**: three-valued logic, `numeric` arithmetic with its
display scales and half-away rounding, integers that overflow where the server's do, dates, timestamps,
`CASE`, `IN`, `BETWEEN`, `LIKE`, `ILIKE`, regular expressions and `SIMILAR TO`, `lower`, `upper`, `COALESCE`, and the text `pg_get_constraintdef` prints. What it
does not know it refuses, so the caller leaves that rule to the server.

- **Model after:** PostgreSQL's parser and executor (type resolution, `numeric`, `LIKE`),
  version 17. **Platform:** any. **Role:** util. **Concurrency:** reentrant (a compiled `Expr`
  may be computed by several threads at once). **Deps:** `decimal` (`numeric`), `datefmt` (the
  calendar), `unitext` (the case of letters), `tz` (the session's time zone), `regex` (regular expressions).
- **Status: in development** (a new module; its first consumer is a business UI's forms).

## Use

```zig
const pgexpr = @import("pgexpr");

const columns = [_]pgexpr.Column{
    .{ .name = "paid", .type = .of("boolean") },
    .{ .name = "paid_at", .type = .of("timestamp with time zone") },
    .{ .name = "qty", .type = .of("integer") },
    .{ .name = "price", .type = .of("numeric(12,2)") },
};

// a CHECK constraint, as the catalog prints it
const def = "CHECK (((NOT paid) OR (paid_at IS NOT NULL)))";
var diag: pgexpr.Diagnostic = .{};
var rule = pgexpr.compile(gpa, pgexpr.checkCondition(def).?, &columns, &diag) catch |err| switch (err) {
    error.OutOfMemory => return err,
    else => return, // diag.offset, diag.reason; the server still enforces the rule
};
defer rule.deinit(gpa);

// an unsaved record: values in PostgreSQL's text form, null for NULL
const row: pgexpr.Row = .{ .values = &.{ "t", null, "3", "0.34" } };
const ok = try rule.holds(arena, row); // false: paid, but no date
// rule.columns is { 0, 1 }: the fields to show the message at

// a computed field
var total = try pgexpr.compile(gpa, "round(qty * price, 1)", &columns, null);
defer total.deinit(gpa);
const shown = try total.text(arena, row); // "1.0"
```

The range a `CHECK` allows a column, for a form's editor:

```zig
const b = (try pgexpr.columnBounds(gpa, pgexpr.checkCondition("CHECK (((price > (0)::numeric) AND (price <= 9999.99)))").?, &columns, "price")).?;
// b.min: "0", .numeric, exclusive; b.max: "9999.99", .numeric, inclusive (texts are gpa's)
```

A `timestamptz` bound is in UTC (`2020-01-01 10:30:00+00`). `columnBoundsIn` takes the session's zone too: the bound
is printed in it, and a constant written without an offset (`'2020-01-01'::date`) is read in it; without a zone such a
condition gives no bounds.

`holds` reads a condition as `CHECK` does (NULL passes), `isTrue` as `WHERE` does (NULL does
not). Errors while computing are the server's (`DivisionByZero`, `OutOfRange`, `InvalidText`,
`InvalidPattern`) or `Unsupported`: a value the module has no form for (`NaN`, `infinity`, a
date typed other than `yyyy-mm-dd`).

**The clock and the time zone are the caller's:** `Row.now` (Unix microseconds, UTC) gives `now()`,
`CURRENT_TIMESTAMP`, `LOCALTIMESTAMP`, `LOCALTIME` and `CURRENT_DATE`; `Row.time_zone` (a `tz.Zone`, the session's
`TimeZone`) reads and prints `timestamptz` and adds days and months to it in the zone's calendar. Without them,
what needs them is `Unsupported`. `tz.find` knows each zone from 1970 on; for older instants the server's answers
need `tz.full.find`.

```zig
const row: pgexpr.Row = .{ .values = …, .now = unix_us, .time_zone = tz.find("Europe/Prague").? };
// CHECK ((changed_at > (CURRENT_DATE - 7)))   CHECK ((changed_at < (now() - '01:00:00'::interval)))
```

## What it reads

| | |
|---|---|
| Types | `boolean`, `smallint`, `integer`, `bigint`, `numeric(p,s)` (a negative scale or a scale above the precision as PostgreSQL 15 and later), `text`, `varchar(n)`, `date`, `timestamp(p)`, `timestamptz(p)`, `time(p)`, `interval`, `jsonb`, `json`, and arrays of them (not `json[]`): `integer[]` or `_int4`; a column of any other type only under `IS [NOT] NULL` |
| Operators | `+ - * / %`, `= <> != < <= > >=`, `\|\|`, `AND OR NOT`, `IS [NOT] NULL/TRUE/FALSE/UNKNOWN`, `IS [NOT] DISTINCT FROM`, `[NOT] BETWEEN`, `[NOT] IN (…)`, `op ANY/ALL (array)`, of two arrays of one type also `@> <@ &&`, `[NOT] LIKE`, `[NOT] ILIKE`, `… ESCAPE e`, `~~`, `!~~`, `~~*`, `!~~*`, `~ ~* !~ !~*`, `[NOT] SIMILAR TO … [ESCAPE e]`, of `jsonb` (and the accessors of `json`) `-> ->> #> #>> ? ?\| ?& @> <@`, `IS [NOT] JSON [VALUE \| OBJECT \| ARRAY \| SCALAR] [WITH \| WITHOUT UNIQUE [KEYS]]` |
| Forms | `CASE` (both), `CAST(x AS t)`, `x::t`, `t 'literal'`, `'…'`, `E'…'` (every backslash escape the server reads), comments; `ARRAY[…]`, `a[i]`, `a[i][j]`; `date ± integer`, `date + time`, `± interval`, the difference of two timestamps |
| Functions | `coalesce nullif greatest least abs round trunc ceil ceiling floor mod length btrim ltrim rtrim trim left right lower upper like_escape extract` (of a date), `substring` (also `FROM pattern`, `SIMILAR … ESCAPE`), `similar_to_escape regexp_like regexp_count regexp_instr regexp_substr regexp_replace`, `concat concat_ws lpad rpad repeat reverse split_part translate octet_length bit_length ascii chr to_hex initcap` (not under ICU), `overlay` (also `PLACING … FROM … FOR`), `num_nulls num_nonnulls`, `sign div gcd lcm scale min_scale trim_scale factorial width_bucket`, `make_date make_time make_timestamp make_timestamptz make_interval` (also with `name => value`), `date_bin isfinite date_add date_subtract`, `to_char to_date to_timestamp to_number` (the patterns that do not read the locale), `jsonb_typeof json_typeof`, `cardinality array_length array_lower array_upper array_ndims array_dims array_position array_to_string`, `now transaction_timestamp`, `CURRENT_DATE CURRENT_TIMESTAMP LOCALTIMESTAMP LOCALTIME` |

**The case of letters** (`lower`, `upper`, `ILIKE`) depends on the provider of the database's collation, which
the text does not say: `compileWith(…, .{ .case_mapping = … }, …)` with `.simple` (a libc locale, the default, and
PostgreSQL 17's builtin `C.UTF-8`: `upper('ß')` is `ß`), `.full` (ICU: `SS`, and `ΑΣ` lowers to `ας`) or `.ascii`
(`C`, `POSIX`). The tables are `unitext`'s (Unicode 18); a server's libc or ICU may be older, and a character cased only
in a newer Unicode keeps its case there.

**A text column whose collation is nondeterministic** (`pg_collation.collisdeterministic` false) must be
given as `.other`: `Type.of` sees only the type's name, and such a collation calls different texts equal.

Refused, not guessed: an order of texts (`t < 'b'`: it depends on the collation; also an order of `jsonb` values that two different strings decide), `jsonb || jsonb`, casts of `jsonb` to a number or a boolean, floats, `time with time
zone`, subqueries, aggregates, other functions, functions that return arrays (`regexp_match`, `regexp_matches`,
`regexp_split_*`, `string_to_array`); of arrays `||` and what else changes one, slices (`a[1:2]`), `ARRAY[[…]]`, `LIKE ANY`, and an
`ARRAY[…]` of a text column beside another array (`tags = ARRAY[name]`: were `name` a `varchar`, the server would refuse it, and
`Type` does not tell the two apart; write `ARRAY[name]::text[]`); of a regular expression what the engine cannot match exactly as Spencer's engine does: lookaround,
back references, the groups of a match, the options for newlines and blanks, collating elements, a class over a
character past ASCII (SPEC, Design decisions).

## Verify

```
scripts/modtest pgexpr
PSQL="psql …" python3 -I modules/pgexpr/tools/gen_vectors.py --seed 2 --count 12000   # new vectors from a live server
```

Provenance: work of the zig-libs authors (MIT), written from PostgreSQL's documentation
and the observed behaviour of a live server, except `jsonb.zig`, `format.zig` and `array.zig`, which port functions of
PostgreSQL's `jsonapi.c`, `jsonb_util.c`, `jsonb.c`, `json.c`, `jsonb_op.c`, `jsonfuncs.c`, `formatting.c` and `arrayfuncs.c` (PostgreSQL
Licence; its terms are in `NOTICE` beside this file). PostgreSQL's `numeric.c` (`select_div_scale`) was
read as a design reference for the scale of a quotient, and its regular expression sources (`regc_lex.c`,
`regcomp.c`, `regexp.c`) for the language of a pattern, without copying their code. The test data
(`src/testdata/vectors.tsv`) is generated by our own tooling, `tools/gen_vectors.py`: random
expressions with the answers of a PostgreSQL server run as a black-box oracle.
