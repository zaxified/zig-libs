# collate

**Language-sensitive string order:** the Unicode Collation Algorithm (UTS #10) over the CLDR
root collation, with the CLDR tailorings ICU applies — Czech (`ch` after `h`, `č` after `c`),
Slovak, Polish, Hungarian (`cs`, `dzs` …), Spanish (`ñ`), Swedish, Norwegian, Icelandic,
Lithuanian, Latvian, Romanian, Turkish, Vietnamese; Russian, Ukrainian, Serbian, Greek, Hebrew,
Arabic, Persian, Hindi, Tamil, Burmese, Georgian, Armenian … with their own script before Latin;
Danish and Maltese uppercase first; French-Canadian accents from the end; Thai punctuation-blind;
97 locales in all. `compare`, sort keys, the five strengths (base letters only … code points),
punctuation-blind comparison (`alternate = shifted`, with `max_variable` for spaces only or up to
symbols or currency signs), numbers by value (`numeric`), case first, a case level and backwards
accents for any locale (`case_first`, `case_level`, `backwards`), a script order of your own
(`reorder`), and the collation variants phonebook German, traditional Spanish, Finnish, Swedish
and Vietnamese, compat Arabic, dictionary Sinhala and phonetic Lingala (`de-u-co-phonebk`). The order PostgreSQL gives with `COLLATE "cs-CZ-x-icu"`, computed in the client.

- **Model after:** ICU `Collator` (`ucol_strcoll`, `ucol_getSortKey`, the
  `-u-ks`/`-u-ka`/`-u-kv`/`-u-kc`/`-u-kr`/`-u-kn`/`-u-kf`/`-u-kb` options), ICU4X `icu_collator`, PostgreSQL's ICU collations. **Platform:** any. **Role:**
  util. **Concurrency:** reentrant (a `Collator` is a value of about 250 bytes, the tables are constant).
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

// case without accents: "a" = "á" < "A" (ICU's caseLevel, "cs-u-ks-level1-kc")
const case_only = cs.withOptions(.{ .strength = .primary, .case_level = true });

// Greek before Latin, whatever the locale (ICU's reorder codes, "cs-u-kr-grek-latn")
const greek_first = cs.withOptions(.{ .reorder = try collate.Reorder.init(&.{ "Grek", "Latn" }) });

// phonebook German: "Ä" is "Ae" (PostgreSQL: COLLATE with locale 'de-u-co-phonebk')
const phonebook = try collate.Collator.init("de-u-co-phonebk", .{});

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
Japanese and Korean — are refused with
`error.UnsupportedLocale`, not silently sorted as root (`unsupportedLocales()`); so are the variants
not built here (`search`, `eor`, Bengali and Kannada `trad`: size) and collation types CLDR does not
have, which ICU would answer with the standard order.

## Verify

```
scripts/modtest collate                 # Czech order, strengths, keys = compare, every 8th line of CLDR's tests
tools/cldr_gen/fetch.sh 46              # the CLDR data, once
zig build interop-collate               # all of CLDR's tests + ICU 76 in PostgreSQL, 4 301 147 pairs
```

Provenance: original work of the zig-libs authors (MIT); the tables are generated from CLDR and
Unicode data (Unicode License v3, see [`NOTICE`](NOTICE)) by `tools/cldr_gen/gen.py`. ICU and
ICU4X were the behavioural references (their documented behaviour and ICU's answers through
PostgreSQL); no code from either was used.
