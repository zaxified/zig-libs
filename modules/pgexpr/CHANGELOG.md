# `pgexpr` — changelog

Newest first. See the root [`CHANGELOG.md`](../../CHANGELOG.md) for which
release tag each entry shipped in, and `CONVENTIONS.md` §8 for the policy.

## Unreleased

- **2026-12-23** — No behaviour change: the open remainders of the surveys moved to the Roadmap; the memory bound of one computation is a design decision.
- **2026-12-23** — **ADDITIVE + BEHAVIOURAL (fix):** `columnBounds` answers for a `timestamptz` column: the bound is in UTC (`2020-01-01 10:30:00+00`); it was null for every such column. New `columnBoundsIn(…, time_zone)` reads constants written without an offset in the session's zone and prints the bound in it, as the server does; without a zone such a constant stays null. A `date` or `timestamp` column compared with a `timestamptz` constant stays null. Requested by a consumer deriving field ranges. Other column types unchanged.
- **2026-12-22** — **BEHAVIOURAL (fix):** `max_built_text` (1 MiB) bounds every function that can make a text longer
  than the one it was given, not only `repeat`, `lpad` and `rpad`: `replace`, `regexp_replace`, `overlay` (a count below
  zero), `like_escape`, `similar_to_escape`, what `array_to_string` adds between the elements, and an array written as
  text by a cast or by `concat`. One `replace` inside another doubled the text at each level, so an expression of a few
  hundred bytes asked for any amount of memory. A longer text that the record holds is still read, and rewritten when it
  does not grow (an array of more than 1 MiB as text is `Unsupported`).
- **2026-12-22** — **NEW, BREAKING (`ast.Type`, `ast.Value`, `ast.Func`, `ast.Node.Op`):** arrays in a rule (Backlog G7).
  A column declared `integer[]` or `_int4` (and so for `boolean`, `smallint`, `bigint`, `numeric`, `text`, `character
  varying`, `date`, `timestamp`, `timestamptz`, `time`, `interval`, `jsonb`) was `.other` and is now `.int4_array` …
  `.jsonb_array`; its value is `ast.Value.array` (`*const array.Array`: the elements in storage order, the length and the
  lower bound of each dimension). An exhaustive `switch` over any of these needs the new arms; `ast.Type.elem`, `isArray`
  and `arrayOf` tell them apart. New: `ARRAY[…]` as a value, the types `t[]`, `t[n]` and `t ARRAY`, `a[i][j]`, `op ANY/ALL`
  of any array or literal (it took `ARRAY[…]` only), `=`, `<>`, `<` …, `@>`, `<@`, `&&`, `cardinality`, `array_length`,
  `array_lower`, `array_upper`, `array_ndims`, `array_dims`, `array_position`, `array_to_string`, and the casts between
  arrays and to and from a text. The new file `array.zig` ports `array_in` and `array_out`.
  **BEHAVIOURAL:** the path of `#>`/`#>>` and the keys of `?|`/`?&` are any `text[]` now, a column too, and a literal with
  several dimensions, bounds or a backslash outside quotes is answered as the server does (it was `Unsupported`). In the
  tree these four functions have two arguments, the second a `text[]`; `jsonb.textArray` is gone.
  Refused as `Unsupported`, never answered differently: see SPEC, Backlog G7. 16,385 vectors (PostgreSQL 17.12) with eight
  array columns.
- **2026-12-22** — **Fix (wrong answer):** a minus before a cast of a number was taken into the number before the cast:
  `-9223372036854775808::numeric` became a `bigint` and `-2147483648::bigint` an `integer`. So
  `-9223372036854775808::numeric / 1000000000000` divided as integers (-9223372; the server says -9223372.036854775808)
  and `-2147483648::bigint - 1` was `OutOfRange`. The cast is computed first now, the sign after it, as on the server.
- **2026-12-22** — **Fix (error for an answer):** `x op ANY/ALL (ARRAY[…])` keeps the elements at the type of the array and
  only the operator widens them: `timestamp '2026-01-01' = ANY (ARRAY[date '5874897-01-01'])` is false; it was `OutOfRange`.
  In the tree it is `Node.Op.any_array` over an `array` node, as for every other array; `any` is left to `IN`.
- **2026-12-22** — **Fix (which error):** a `jsonb` text with a number past `numeric` followed by something that is no
  token (`[1e99999999999 x]`) is `InvalidText` (22P02), as on the server, which reads the next token before
  `numeric_in` sees the number; it was `OutOfRange` (or `Unsupported` for an exponent past 1000). Valid texts are
  read as before. Found by the delta mutation of the JSON code, whose survivors became 25 further texts in the tests.
- **2026-12-22** — **NEW, BREAKING (`ast.Func`, value type):** `jsonb` and `json` in a rule (Backlog G6). New arms:
  `ast.Type.jsonb` and `ast.Type.json` (a column declared `jsonb` or `json` was `.other` before and is now one of
  them), `ast.Value.jsonb` (a parsed `*const jsonb.Json`) and `ast.Value.json` (the text as written), and in `ast.Func`
  `json_get`, `json_get_text`, `json_path`, `json_path_text`, `jsonb_exists`, `jsonb_exists_any`, `jsonb_exists_all`,
  `jsonb_contains`, `jsonb_contained`, `jsonb_typeof`, `json_typeof` and `is_json`; the call node has a new field
  `json` (`ast.JsonTest`: the kind and `WITH UNIQUE KEYS` of `IS JSON`). An exhaustive `switch` over any of these
  needs the new arms. The new file `jsonb.zig` ports the server's lexer and parser (`jsonapi.c`), the canonical text
  (keys deduplicated, the last one kept, sorted by length then bytes; numbers as `numeric` prints them; `escape_json`),
  the order (`compareJsonbContainers`, the raw scalar's place included), containment (`JsonbDeepContains`) and the
  accessors of both types (`jsonb_get_element`, `get_worker` of `json`, which returns the text as written and follows
  every one of equal keys). Operators `->`, `->>`, `#>`, `#>>`, `?`, `?|`, `?&`, `@>`, `<@`; `=`, `<>`, `<`… of `jsonb`;
  casts `text`/`json` ↔ `jsonb`; `IS [NOT] JSON [VALUE | OBJECT | ARRAY | SCALAR] [WITH | WITHOUT UNIQUE [KEYS]]`;
  `jsonb_typeof`, `json_typeof`. Errors are the server's (22P02, 22P05 as `InvalidText`). Refused as `Unsupported`:
  an order of `jsonb` that two different strings decide (the database's collation orders them), `jsonb || jsonb`, casts
  of `jsonb` to a number or a boolean, nesting deeper than 1000, a `text[]` path of several dimensions or with bounds or
  with a backslash outside quotes. 14,215 vectors (PostgreSQL 17.12) with two new columns `jb jsonb` and `js json`.
- **2026-12-22** — **Performance:** the scale of a quotient (`select_div_scale`) is estimated from the bit length of the coefficients and one division by a power of ten, no longer from the decimal text of both operands, which was quadratic in the digits: reading two operands of 100 000 and 50 000 digits cost 845 ms (49 ms at 25 000 digits, 209 ms at 50 000; ReleaseFast), the estimate now 6 ms. No answer changes (a test compares the estimate with the text-reading one over random operands). `eval.quotientScale` is `pub` for that test; the module's public API is unchanged.
- **2026-12-22** — **NEW, BREAKING (`ast.Func`):** the formatting functions with the server's types, NULL rules and
  errors (Backlog G3): `to_char` of an integer, a `bigint`, a `numeric`, a `timestamp`, a `timestamptz` (a date is read
  as one, as the server does) and an `interval` (a `time` is one), `to_date(text, text)`, `to_timestamp(text, text)`
  and `to_number(text, text)`. `ast.Func` has a new member for each, so an exhaustive `switch` over it needs the new
  arms. The new file `format.zig` is `formatting.c` ported function by function (`parse_format`, `NUMDesc_prepare`,
  `DCH_to_char`, `DCH_from_char`, `do_to_timestamp`, `NUM_processor`): every pattern, the prefixes `FM` and `TM` and the
  postfixes `TH`, `th` and `SP`, quoted text and the backslash, `FX`, and the quirks of the parsing (`to_date`'s
  leniency, a field that runs into the next one, the year 0 that is 1 BC, `Y,YYY` as `sscanf` reads it, a NUL the
  server's C string stops at). The patterns that read the locale are fixed to the C locale where that is the answer
  (`D`, `G`, `S`, `MI`, `PL`, `SG`, the names of months and days) and refused as `Unsupported` where it is not: `L`, `TM`
  on a name (`TMMonth`, `TMDay` …), `TZ`/`tz` in the input of `to_date` and `to_timestamp`, and `EEEE` or `RN` as input
  of `to_number` (0A000 on the server too). A literal of no type as the value of `to_char` is `Unsupported` (the server
  cannot pick an overload either). An error of a number template the server raises when the call runs (42601) is
  `InvalidText` here, at run time, so that a NULL argument spares it as on the server. New in `datetime.zig`:
  `abbrevAt`. 13,420 vectors (PostgreSQL 17.12); an edge that names no column is answered over one row now, not six.
- **2026-12-22** — **NEW, BREAKING (`ast.Func`):** constructors and parts with the server's types, NULL rules and
  errors (Backlog G4): `make_date`, `make_time`, `make_timestamp`, `make_timestamptz` (with and without the zone
  argument), `make_interval`, `date_bin`, `isfinite`, `date_add` and `date_subtract` (PostgreSQL 16, with the third
  argument naming the zone). `ast.Func` has a new member for each, so an exhaustive `switch` over it needs the new
  arms. The five `make_*` functions take their arguments by name too (`make_interval(days => 3)`, and the old
  `name := value` spelling; the lexer reads `:=` as an operator now); `make_interval` fills what it is not given
  with 0, so that the node always has its seven arguments. `'1.5'::double precision` (a literal) is read as a
  number now, where it was `Unsupported`. `date_bin` of a month stride is `Unsupported` (0A000) and of a stride
  that is not positive `OutOfRange` (22008, as the server). The values `infinity` and `NaN` are not read, so
  `isfinite` is true of every value there is, and a `secs` argument of `NaN` or `infinity` is refused at compile
  time; a zone argument is a zone name `datetime.zoneNamed` reads (no abbreviation, no POSIX string). New in
  `datetime.zig`: `bin`, `makeInterval`, `makeTime`, `makeDay`, `makeTimestamp`, `timestamptzAddIn`, and `rint` is
  public. 15,504 vectors (PostgreSQL 17.12).
- **2026-12-22** — **NEW, BREAKING (`ast.Func`):** string, count and exact-number functions with the server's types,
  NULL rules and errors: `concat`, `concat_ws`, `lpad`, `rpad`, `repeat`, `reverse`, `split_part` (negative fields
  too), `translate`, `octet_length`, `bit_length`, `ascii`, `chr`, `overlay` (`PLACING … FROM … [FOR …]` and the
  comma form), `to_hex`, `initcap`, `num_nulls`, `num_nonnulls`, `sign`, `div`, `gcd`, `lcm`, `scale`, `min_scale`,
  `trim_scale`, `factorial`, `width_bucket` (its `numeric` and `double precision` forms). `ast.Func` has a new member
  for each, so an exhaustive `switch` over it needs the new arms. Client limits, past which the answer is
  `Unsupported`: a text built by `repeat`/`lpad`/`rpad` above `eval.max_built_text` (1 MiB) and `factorial` above
  `eval.max_factorial` (1000). `initcap` is refused under an ICU collation (`case_mapping = .full`) and computed only
  over ASCII text under `.simple`; `sign` of an integer (a `double precision` on the server) and `VARIADIC` are
  refused. The server's errors 22023, 54000 and 2201G are `Unsupported`, as before. 12,821 vectors (PostgreSQL 17.12).
- **2026-12-22** — **BEHAVIOURAL, not breaking:** an `E'…'` string reads every backslash escape PostgreSQL's lexer
  reads (`scan.l`): `\b`, `\f`, `\v`, octal `\o`…`\ooo` (the value cut to a byte, `\501` is `A`), `\xh`/`\xhh`,
  `\uXXXX`, `\UXXXXXXXX` (a high surrogate followed by the escape of a low one is one character), and any other
  character after a backslash is itself (`\q` is `q`). Before, only `\\`, `\'`, `\n`, `\r`, `\t` were read and every
  other escape was `Unsupported`; those literals now evaluate. The server's errors are refusals: a zero byte or bytes
  that are no UTF-8 (22021) and `\u`/`\U` with too few digits (22025) are `InvalidLiteral`, a surrogate without its
  other half, `\u0000` and a code point past U+10FFFF (42601) are `Syntax`. 11,356 vectors (PostgreSQL 17.12).
- **2026-12-22** — **FIX:** in the regular expressions of the entry below (not yet released), a bound with leading zeros
  (`a{0001}`) is read as PostgreSQL's `scannum` reads it (before: taken for the server's error), and a range ending with a
  collating element (`[a-[.z.]]`, valid on the server) is `Unsupported` instead of the server's error. Found by the delta
  mutation; the vectors (10,990) were regenerated from PostgreSQL 17.12.
- **2026-12-22** — **NEW, BREAKING (`ast.Func`, `ast.Node.Op`):** regular expressions, matched by the `regex` module (a new dependency) with PostgreSQL's
  semantics: `~`, `~*`, `!~`, `!~*`, `[NOT] SIMILAR TO … [ESCAPE …]` and `similar_to_escape`, `regexp_like`, `regexp_count`,
  `regexp_instr`, `regexp_substr`, `regexp_replace` (flags, start, count; `\&` and `\\` in the replacement), `substring(x FROM
  pattern)` / `substring(x, pattern)` and `substring(x SIMILAR pattern ESCAPE e)` / `substring(x FROM pattern FOR e)` /
  `substring(x, pattern, e)` (before: `Unsupported`). A pattern is read as the server's ARE parser reads it and written as
  explicit code points; what the engine cannot match exactly is refused (`Unsupported`): back references, lookaround, the
  newline-sensitive and expanded modes, collating elements (also as the end of a range), an escape of a surrogate, the shortest match of a pattern whose first quantifier is
  non-greedy where the match itself is returned, what parentheses capture (`substring` with them, `\1` in a replacement, a
  subexpression), and a class or word constraint over a text past ASCII where the collation decides. A pattern the server
  refuses is refused for each row it would raise its error for (not for a null text). `ast.Func` has the new functions,
  `ast.Node.Op.regex` the operators (an exhaustive `switch` over either needs the new arms), `CaseMapping` also folds a pattern under `~*`. 10,990 vectors (PostgreSQL 17.12) with
  hand-written and seeded random patterns.
- **2026-12-22** — **NO CONSUMER-VISIBLE CHANGE:** tests only: the vectors (9,172, regenerated from PostgreSQL 17.12) hold casts to a negative scale or a scale above the precision, with sums and products of them.
- **2026-12-22** — **NEW (additive):** `numeric(p, s)` with a negative scale or a scale above the precision, as PostgreSQL 15 and later have it
  (`'1234'::numeric(4,-2)` is 1200; `0.00012::numeric(2,5)` is 0.00012, `0.0004::numeric(2,5)` is 0.00040 and a value that needs more than the
  precision's digits is the server's 22003). The scale is -1000 to 1000 as there; before, both were refused (`Unsupported`). `ast.Mod.numeric.scale` is an `i16`
  (it was a `u16`).
- **2026-12-22** — **FIX:** a `timestamptz` cast to `timestamp` whose local time lies beyond the last timestamp (`timestamptz '294276-12-31 23:59:59+00'::timestamp` in a zone east of UTC) is out of range, as on the server; before, the cast returned a value past the range. Found by the seed comparison of the new temporal vectors.
- **2026-12-22** — **NO CONSUMER-VISIBLE CHANGE:** delta mutation of the temporal types (138 mutants, 133 killed, 5 equivalent, 0 open): tests for zone names without a slash, the sign of an ISO year, decades before the era, the offset of a zone west of UTC, malformed ISO intervals; a redundant empty-interval check before `ago` and an unreachable `-` branch of the alternative ISO form were removed.
- **2026-12-22** — **NEW (additive):** the rest of the temporal types. `extract`: `century`, `decade`, `millennium`, `julian` (of a date, a timestamp, a `timestamptz`; the first three of an interval), `timezone`, `timezone_hour`, `timezone_minute` (of a `timestamptz`, in the session's zone) (`ast.Field`). `date_trunc`: `decade`, `century`, `millennium`; an `interval` (field by field, as `interval_trunc`; `week` is `Unsupported`, as the server refuses it); a `time` as an interval; a third argument, the zone to cut in (`'Europe/Prague'`, `'UTC'`, text only). `AT TIME ZONE` and `timezone(zone, v)` (`ast.Func.timezone`) between `timestamp` and `timestamptz`, the zone a text or an interval (a `date` or a bare literal is a `timestamptz`). `age(x)` of one timestamp, from `CURRENT_DATE` (`Row.today`, or `now` in the session's zone). Literals: a zone name after a `timestamptz` (`'2026-07-15 12:00 Europe/Prague'`, also before it only a date; `BC` may stand before the name), intervals with a leading `@`, a trailing `ago`, and ISO 8601 (`P1Y2M3W4DT5H6M7.5S`, `P0001-02-03T04:05:06`, `P1DT02:00:00`). Zone names are the database's own, with a slash, plus `UTC`, `GMT` and `Z`; abbreviations (`CET` is a fixed offset on the server), links, other spellings of the case and POSIX strings are `Unsupported`, as are a fraction of a year in ISO form and a number with no designator. 4,600 more answers of a live PostgreSQL 17.12 in the committed vectors (8,832); `tools/gen_vectors.py` records `CURRENT_DATE` of the server's transaction for `age(x)`, and `PGEXPR_VECTORS=<file>` runs the vectors test over another file.
- **2026-12-21** — **NO CONSUMER-VISIBLE CHANGE:** delta mutation of `BETWEEN SYMMETRIC` (16/18, 2 equivalent); tests for a value equal to a bound
  (the unit test and 84 more answers of the server) were the only addition.
- **2026-12-21** — **NEW (additive):** `BETWEEN SYMMETRIC` and `NOT BETWEEN SYMMETRIC` (before: `Unsupported`), expanded as
  PostgreSQL does (`a >= x AND a <= y OR a >= y AND a <= x`; the negation as the matching `AND` of `OR`s), so a NULL bound
  gives what the server gives; `ASYMMETRIC` stays accepted. 366 answers of a live PostgreSQL 17 server were added to the
  vectors.
- **2026-12-21** — **NO CONSUMER-VISIBLE CHANGE:** delta mutation of the day's additions (63/67, 4 equivalent): four lines with no effect removed (`substr`'s empty-range guard, `textArgs`' type check, `date_trunc`'s day test, a copy in `justify`), tests for `age`'s borrows and the ISO year before the era.
- **2026-12-21** — **NEW (additive):** `interval * number`, `number * interval`, `interval / number` (also of a time, which becomes an interval), with PostgreSQL 17's `double precision` factor and its carrying of fractions; `double precision` is read only as such a factor (`k * (p)::double precision`, the printed form; `ast.Mod.float8`). `age(a, b)` of two timestamps (`ast.Func.age`; `age(x)` stays `Unsupported`), `justify_days`, `justify_hours`, `justify_interval`. The test that held `span * 2` as `Unsupported` now holds `span * '2'` (an interval literal beside an interval).
- **2026-12-21** — **NEW (additive):** `extract` of a `timestamp`, `timestamptz`, `time` or `interval` (before: a date only), with the new fields `week`, `isoyear`, `epoch`, `hour`, `minute`, `second`, `milliseconds`, `microseconds` (`ast.Field`); `date_trunc(unit, timestamp|timestamptz|date)` for `microseconds` … `year` (`ast.Unit`, `ast.Func.date_trunc`). Answers of PostgreSQL 17.12 in four zones. A field the server refuses for the type is `Unsupported` at compile time.
- **2026-12-21** — **NEW (additive):** text functions `strpos(text, sub)`, `position(sub IN text)`, `substr(text, from [, count])`, `substring(text FROM from [FOR count])` / `substring(text FOR count)` / `substring(text, from [, count])`, `replace(text, from, to)`, `starts_with(text, prefix)`, with the server's answers (5,218 committed vectors of PostgreSQL 17.12). New `EvalError.NegativeLength` (22011) for a negative `substr` length. A `substring` with a pattern (regular expression, `SIMILAR`) is `Unsupported`.
- **2026-12-21** — **NO CONSUMER-VISIBLE CHANGE:** a consumer example (`example/main.zig`): CHECK conditions, NULL, ILIKE, dates, `columnBounds`, errors.
- **2026-12-21** — Two answers the server breaks at the edge of 64 bits are `Unsupported` (left to the server):
  a timestamp rounded past its last value (`'294276-12-31 23:59:59.5'::timestamp(0)`, which the server keeps beyond
  its own range) and `time + interval` whose sum wraps round. Tests from the whole-module mutation run.
- **2026-12-21** — `timestamp`, `timestamptz`, `time` and `interval` (with a precision): comparisons, also with
  `date`; `date + time`, `± interval`, the difference of two timestamps; `now()`, `CURRENT_TIMESTAMP`,
  `LOCALTIMESTAMP`, `LOCALTIME`. The clock and the session's time zone are the caller's: new `Row.now` and
  `Row.time_zone`, from which `CURRENT_DATE` follows when `Row.today` is null. New dependency `tz`. The
  server's answers drawn again (4,934), also in two zones with half-hour offsets.

- **2026-12-21** — `columnBounds`: the range a `CHECK` allows a column (`Bounds`, `Bound`: the constant's text,
  the comparison's type, inclusive or not), null when the condition says anything else.

- **2026-12-21** — `ILIKE` (`~~*`, `!~~*`), `lower`, `upper`, `LIKE … ESCAPE` and `like_escape`; the case of
  letters follows the provider of the database's collation, given by the new `compileWith` and its `Options`
  (`case_mapping`: `.simple` for libc and builtin `C.UTF-8`, the default, `.full` for ICU, `.ascii` for `C`).
  New dependency `unitext`. The server's answers drawn again (4,352).

- **2026-12-19** — **NO CONSUMER-VISIBLE CHANGE:** tests only: a whole-module mutation run, and the server's
  answers drawn again (4,246, with cases at the limits of every type).
- **2026-12-19** — Review before the first release: an `IN` list stops at the item that decides, as the
  server's does (`i IN (12, i / j)` was `DivisionByZero` for `i = 12, j = 0`); the operand of `BETWEEN`, `IN`
  and `CASE x WHEN` is computed once (nested ones took exponential time); `t.col` is `Unsupported`, not
  `Syntax`; a `Row` shorter than the columns is `Unsupported`, it was out of bounds.
- **2026-12-18** — New module: a subset of PostgreSQL's scalar expressions compiled against a
  list of columns and computed over one record on the client (three-valued logic, `numeric`
  with display scales, integer overflow, dates, `CASE`, `IN`, `LIKE`, the text of
  `pg_get_constraintdef`); anything else is refused; checked against a live server.
