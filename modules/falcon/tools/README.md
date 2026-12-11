# falcon/tools

`bench.zig` — the comparative benchmark behind the card's `**Performance:**` line:
`zig build bench-falcon` (ReleaseFast, from the repository root; `zig build
install-bench-falcon` puts the binary in `zig-out/bench/` for a run inside the
bench shield). It needs the Falcon Round-3 reference sources at
`.zig-cache/foreign/Falcon-impl-20211101` (or `FALCON_SRC`); the program prints the
fetch recipe and the archive's sha256 if they are missing. The C side
(`c_bench/falcon_bench.c`) is compiled with the reference's `.c` files by `zig cc
-O3` in two lanes: FALCON_FPEMU (integer-emulated FP, as this module: the card's
`ref`) and FPNATIVE + AVX2/FMA (`fastest`). Both sides sign with one key pair
generated here and verify each other's signatures before anything is timed.
