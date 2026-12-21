# localeid

**Locale names, read one way**: BCP 47 (`sr-Latn-RS`) and POSIX (`cs_CZ.UTF-8@euro`) to one
canonical tag, and the CLDR fallback chain to look the locale up in a module's own table
(`es_MX` → `es_419` → `es`).

- **Model after:** ICU4X `icu_locale_core` + `LocaleFallbacker`; Babel `Locale.parse`.
  **Platform:** any. **Role:** util. **Concurrency:** reentrant, no allocation. **Deps:** none.
- **Status: in development** (a new module).

## Use

```zig
const localeid = @import("localeid");

var fb: localeid.Fallback = .init("es-MX-u-nu-latn", '_', &localeid.parents.main);
while (fb.next()) |name| { // "es_MX", "es_419", "es"
    if (lookup(name)) |row| break row;
}
```

- Pick the parent list of the data's CLDR component: `parents.main` (dates, numbers, most data),
  `parents.collations`, or `&.{}` for components with none (plurals: shorter names only).
- Extensions (`-u-`, `-t-`, `-x-`) are cut from the tag; read keywords from the original name.

Provenance: clean-room from UTS #35 part 1 (unicode_locale_id, parentLocales); the table is
generated from CLDR 46 data, whose licence is in [`NOTICE`](NOTICE).
