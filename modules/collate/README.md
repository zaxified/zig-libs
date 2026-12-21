# collate

**Language-sensitive string order:** the Unicode Collation Algorithm (UTS #10) over the CLDR
root collation, with the CLDR tailorings ICU applies — Czech (`ch` after `h`, `č` after `c`),
Slovak, Polish, Hungarian (`cs`, `dzs` …), Spanish (`ñ`), Swedish, Norwegian, Icelandic,
Lithuanian, Latvian, Romanian, Turkish, Vietnamese; Russian, Ukrainian, Serbian, Greek, Hebrew,
Persian, Hindi, Tamil, Georgian, Armenian … with their own script before Latin; Danish and
Maltese uppercase first; French-Canadian accents from the end; 89 locales in all. `compare`, sort
keys, the five strengths (base letters only … code points), punctuation-blind comparison
(`alternate = shifted`), numbers by value (`numeric`), case first and backwards accents for any
locale (`case_first`, `backwards`). The order PostgreSQL gives with `COLLATE "cs-CZ-x-icu"`, computed in the client.

- **Model after:** ICU `Collator` (`ucol_strcoll`, `ucol_getSortKey`, the `-u-ks`/`-u-ka`/`-u-kn`/`-u-kf`/`-u-kb`
  options), ICU4X `icu_collator`, PostgreSQL's ICU collations. **Platform:** any. **Role:**
  util. **Concurrency:** reentrant (a `Collator` is two words, the tables are constant).
  **Deps:** `unitext` (decompositions, combining classes).
- **Status: in development** (a new module; its first consumer is a business UI, whose grids sort
  buffers that never went through the server — subforms, lookup lists, local filters).

## Use

```zig
const collate = @import("collate");

const cs = try collate.Collator.init("cs-CZ", .{}); // or "cs_CZ.UTF-8" from LANG
std.mem.sort([]const u8, names, cs, collate.Collator.lessThan);
_ = cs.compare("chata", "hrad"); // .gt: "ch" is a letter after "h" in Czech

// search that ignores case and accents: "zlin" finds "Zlín"
const blind = cs.withOptions(.{ .strength = .primary });
if (blind.equal(cell, query)) {}

// "de luca" = "deluca" = "de-luca"
const loose = cs.withOptions(.{ .alternate = .shifted });

// numbers by value: "Faktura 2" < "Faktura 10" (also as the name "cs-u-kn")
const numeric = cs.withOptions(.{ .numeric = true });

// uppercase first ("A" < "a"; Danish has it by default), accents from the end (fr-CA's default)
const upper = cs.withOptions(.{ .case_first = .upper });
const fr_ca = try collate.Collator.init("fr-CA", .{}); // "côte" < "coté"

// keys for sorting many rows once: std.mem.order on the keys is compare's order
const key = try cs.sortKeyAlloc(gpa, name);
```

| Strength | Equal | Different |
|---|---|---|
| `.primary` | a = á = A | a < b |
| `.secondary` | a = A | a < á |
| `.tertiary` (default) | | a < A |
| `.quaternary` (+ `.shifted`) | | "de luca" < "deluca" |
| `.identical` | canonically equivalent strings | the rest, by code point |

A language CLDR does not tailor sorts as root, as in ICU (`en`, `de`, `fr`, `it`, `nl`, `pt`:
their order *is* root). Locales whose tailoring needs rules this module does not apply — Chinese,
Japanese and Korean; Arabic (`[before 2]`), Burmese, Thai and Church Slavonic — are refused with
`error.UnsupportedLocale`, not silently sorted as root (`unsupportedLocales()`).

## Verify

```
scripts/modtest collate                 # Czech order, strengths, keys = compare, every 8th line of CLDR's tests
tools/cldr_gen/fetch.sh 46              # the CLDR data, once
zig build interop-collate               # all of CLDR's tests + ICU 76 in PostgreSQL, 594 646 pairs
```

Provenance: original work of the zig-libs authors (MIT); the tables are generated from CLDR and
Unicode data (Unicode License v3, see [`NOTICE`](NOTICE)) by `tools/cldr_gen/gen.py`. ICU and
ICU4X were the behavioural references (their documented behaviour and ICU's answers through
PostgreSQL); no code from either was used.
