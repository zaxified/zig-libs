# `x3dh` tools

Recipes for committed data and the second implementation that anchors them (`CONVENTIONS.md`
§9): run by hand or by the `interop` lane, never by a test.

| file | produces | needs |
|---|---|---|
| `pqxdh-kdf-check.py` | the `pqxdh_kdf` block of `src/interop_vectors.zig`; `--check` diffs it against the pin | `python3`, standard library only. **Keep it**: Signal publishes no byte-exact PQXDH vectors, so this independent implementation is the only anchor for the KDF chain |
| `interop.zig` | nothing -- runs `pqxdh-kdf-check.py --check` as `zig build interop-x3dh` (the tag's `interop` lane) | `python3` |
