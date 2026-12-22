# plural

**Which plural form a number takes in a language**, by CLDR's rules: the cardinal category
(1 den, 2 dny, 5 dní, 1.5 dne) and the ordinal one (1st, 2nd, 3rd, 4th), for whole numbers,
decimals as they are shown, and compact numbers ("1.2 million").

- **Model after:** ICU `PluralRules`; Rust `icu_plurals`, Go `x/text/feature/plural`.
  **Platform:** any. **Role:** util. **Concurrency:** reentrant, no allocation. **Deps:** `localeid`.
- **Status:** CLDR 46 data; cardinal, ordinal and range rules complete for it (newer CLDR: see `SPEC.md`, Backlog).

## Use

```zig
const plural = @import("plural");

const cs = plural.rules("cs_CZ") orelse plural.rules("en").?;
const days: plural.Forms = .{ .one = "den", .few = "dny", .many = "dne", .other = "dní" };

days.get(cs.cardinal(.fromInt(3))); // "dny"
days.get(cs.cardinal(plural.Operands.parse("1.5").?)); // "dne"

const en = plural.rules("en").?;
const th: plural.Forms = .{ .one = "st", .two = "nd", .few = "rd", .other = "th" };
th.get(en.ordinal(.fromInt(22))); // "nd"
```

- **Give a decimal as it will be shown.** "1 day" but "1.0 days": the digits after the point
  count, zeros too. `Operands.parse` reads ASCII digits and a point, so pass the number before it
  is written in the language's own digits and separators (`numparse.format`).
- **Ranges** ("1-2 days"): `cs.cardinalRange(.fromInt(1), .fromInt(2))` gives the form of the range from the forms of its
  ends (CLDR `pluralRanges.xml`, as ICU and `Intl.PluralRules.selectRange`); `selectRange(locale, start, end)` takes the
  forms. `other` for a language CLDR has no ranges of.
- `cardinalCategories()` says which forms a translation into the language needs.
- `rules` gives null for a language CLDR has no plural rules of; the caller picks the fallback.

Provenance: clean-room from UTS #35 part 3, "Language Plural Rules"; the table is generated from
CLDR 46 data, whose licence is in [`NOTICE`](NOTICE).
