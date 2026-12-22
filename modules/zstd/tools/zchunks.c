/* SPDX-License-Identifier: MIT */
/* zchunks -- differential oracle for modules/zstd: libzstd's buffer-less
 * API over a chosen chunk layout, the way `chunk_test.zig` drives
 * `zstd.Compressor`.
 *
 *   zchunks <arena> <out> <wlog> <clog> <hlog> <slog> <mml> <tlen> <strategy> \
 *           <c|b> <dictoff> <dictlen> <off:len>...
 *
 * The whole arena file is read into one buffer. The dictionary (none when
 * dictlen is 0) and every chunk are slices of it, so which chunk follows the
 * previous one in memory, which one overwrites an older segment and how short
 * an abandoned segment is are all set by the operands. The frame begins with
 * ZSTD_compressBegin_advanced (these parameters, no content size, no
 * checksum, size unknown); each operand is one ZSTD_compressContinue (mode c)
 * or ZSTD_compressBlock (mode b) call. For each call the output holds its
 * return value as 4 little-endian bytes, then that many bytes.
 *
 * Index overflow "corrected whenever safe" comes from building libzstd with
 * -DZSTD_WINDOW_OVERFLOW_CORRECT_FREQUENTLY=1 (tools/gen-chunk-goldens.sh
 * builds both).
 *
 * This file is a foreign-toolchain instrument (CONVENTIONS.md §2, §9): no
 * module build compiles it.
 */
#define ZSTD_STATIC_LINKING_ONLY
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "zstd.h"

static void die(char const* what)
{
    fprintf(stderr, "zchunks: %s\n", what);
    exit(1);
}

int main(int argc, char** argv)
{
    if (argc < 14) die("usage: see the file's comment");
    FILE* f = fopen(argv[1], "rb");
    if (!f) die("cannot open the arena");
    static unsigned char arena[1 << 20];
    size_t const alen = fread(arena, 1, sizeof(arena), f);
    fclose(f);
    FILE* out = fopen(argv[2], "wb");
    if (!out) die("cannot open the output");

    ZSTD_parameters p;
    memset(&p, 0, sizeof(p));
    p.cParams.windowLog = (unsigned)atoi(argv[3]);
    p.cParams.chainLog = (unsigned)atoi(argv[4]);
    p.cParams.hashLog = (unsigned)atoi(argv[5]);
    p.cParams.searchLog = (unsigned)atoi(argv[6]);
    p.cParams.minMatch = (unsigned)atoi(argv[7]);
    p.cParams.targetLength = (unsigned)atoi(argv[8]);
    p.cParams.strategy = (ZSTD_strategy)atoi(argv[9]);
    int const block = argv[10][0] == 'b';
    size_t const doff = strtoul(argv[11], NULL, 10);
    size_t const dlen = strtoul(argv[12], NULL, 10);
    if (doff + dlen > alen) die("dictionary outside the arena");

    ZSTD_CCtx* const cctx = ZSTD_createCCtx();
    size_t r = ZSTD_compressBegin_advanced(cctx, dlen ? arena + doff : NULL, dlen, p, ZSTD_CONTENTSIZE_UNKNOWN);
    if (ZSTD_isError(r)) die(ZSTD_getErrorName(r));

    static unsigned char dst[1 << 18];
    for (int i = 13; i < argc; i++) {
        char* colon = NULL;
        size_t const off = strtoul(argv[i], &colon, 10);
        if (!colon || *colon != ':') die("chunk operand is off:len");
        size_t const len = strtoul(colon + 1, NULL, 10);
        if (off + len > alen) die("chunk outside the arena");
        r = block ? ZSTD_compressBlock(cctx, dst, sizeof(dst), arena + off, len)
                  : ZSTD_compressContinue(cctx, dst, sizeof(dst), arena + off, len);
        if (ZSTD_isError(r)) die(ZSTD_getErrorName(r));
        unsigned char const n[4] = { (unsigned char)r, (unsigned char)(r >> 8), (unsigned char)(r >> 16), (unsigned char)(r >> 24) };
        fwrite(n, 1, 4, out);
        fwrite(dst, 1, r, out);
    }
    ZSTD_freeCCtx(cctx);
    if (fclose(out)) die("write failed");
    return 0;
}
