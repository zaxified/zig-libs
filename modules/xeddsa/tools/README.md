# `xeddsa` tools

Recipes for committed data and the second implementation that anchors them (`CONVENTIONS.md`
§9): run by hand, never by a test.

| file | produces | needs |
|---|---|---|
| `gen_xeddsa_kat.py` | `src/xeddsa_kat_vector.zig` (`python3 modules/xeddsa/tools/gen_xeddsa_kat.py > modules/xeddsa/src/xeddsa_kat_vector.zig`; a rerun reproduces it byte for byte) | `python3`, standard library only. An independent Edwards25519/XEdDSA implementation signing our own sign-1 key in both variants. Replaced libsignal's GPLv3 test vector on 2026-10-26 |
