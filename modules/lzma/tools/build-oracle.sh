#!/usr/bin/env bash
# Builds the liblzma 5.8.5 black-box driver `lzref` (tools/c_oracle/lzref.c) and
# the bench driver from the pinned XZ Utils clone. Needs: git (first run only)
# and cc. Run from the repository root.
#
#   modules/lzma/tools/build-oracle.sh        # -> .zig-cache/lzma-oracle/{lzref,lzbench}
#
# The clone is gitignored scratch under .zig-cache/survey/lzma/xz (override with
# LZMA_SRC=<dir>). The project's own build system is never run: the library
# sources are compiled directly with the macros its CMake would define.
set -euo pipefail
src="${LZMA_SRC:-.zig-cache/survey/lzma/xz}"
tag=v5.8.5
pin=4ff438ec456af147cd881dc2e168c7d555ef5b51
if [ ! -d "$src" ]; then
    mkdir -p "$(dirname "$src")"
    git clone --depth 1 --branch "$tag" https://github.com/tukaani-project/xz.git "$src"
fi
head=$(git -C "$src" rev-parse HEAD)
if [ "$head" != "$pin" ]; then echo "warning: $src is at $head, not the pinned $pin" >&2; fi
out=.zig-cache/lzma-oracle
mkdir -p "$out"
L="$src/src/liblzma"
files=$(ls "$L"/common/*.c | grep -v -e stream_encoder_mt -e stream_decoder_mt -e outqueue \
    -e hardware_cputhreads -e hardware_physmem -e string_conversion -e file_info -e lzip_decoder)
files="$files $L/check/check.c $L/check/crc32_fast.c $L/check/crc64_fast.c $L/check/sha256.c"
files="$files $L/lz/lz_encoder.c $L/lz/lz_encoder_mf.c $L/lz/lz_decoder.c"
files="$files $L/lzma/lzma_encoder.c $L/lzma/lzma_encoder_presets.c $L/lzma/lzma_encoder_optimum_fast.c"
files="$files $L/lzma/lzma_encoder_optimum_normal.c $L/lzma/lzma_decoder.c $L/lzma/lzma2_encoder.c"
files="$files $L/lzma/lzma2_decoder.c $L/lzma/fastpos_table.c $L/rangecoder/price_table.c"
files="$files $L/delta/delta_common.c $L/delta/delta_encoder.c $L/delta/delta_decoder.c"
files="$files $L/simple/simple_coder.c $L/simple/simple_encoder.c $L/simple/simple_decoder.c"
for f in x86 powerpc ia64 arm armthumb arm64 sparc riscv; do files="$files $L/simple/$f.c"; done
defs="-DHAVE_ENCODERS -DHAVE_DECODERS -DHAVE_ENCODER_LZMA1 -DHAVE_ENCODER_LZMA2 -DHAVE_DECODER_LZMA1
 -DHAVE_DECODER_LZMA2 -DHAVE_CHECK_CRC32 -DHAVE_CHECK_CRC64 -DHAVE_CHECK_SHA256 -DHAVE_MF_HC3 -DHAVE_MF_HC4
 -DHAVE_MF_BT2 -DHAVE_MF_BT3 -DHAVE_MF_BT4
 -DHAVE_ENCODER_DELTA -DHAVE_DECODER_DELTA -DHAVE_ENCODER_X86 -DHAVE_DECODER_X86 -DHAVE_ENCODER_POWERPC
 -DHAVE_DECODER_POWERPC -DHAVE_ENCODER_IA64 -DHAVE_DECODER_IA64 -DHAVE_ENCODER_ARM -DHAVE_DECODER_ARM
 -DHAVE_ENCODER_ARMTHUMB -DHAVE_DECODER_ARMTHUMB -DHAVE_ENCODER_ARM64 -DHAVE_DECODER_ARM64
 -DHAVE_ENCODER_SPARC -DHAVE_DECODER_SPARC -DHAVE_ENCODER_RISCV -DHAVE_DECODER_RISCV -DTUKLIB_SYMBOL_PREFIX=lzma_ -DNDEBUG -DHAVE_STDBOOL_H -DHAVE_STDINT_H -DHAVE_INTTYPES_H -DHAVE__BOOL"
inc="-I$L/api -I$L/common -I$L/check -I$L/lz -I$L/lzma -I$L/rangecoder -I$L/simple -I$L/delta -I$src/src/common"
for drv in lzref lzbench; do
    cc -O2 -w $defs $inc -o "$out/$drv" "modules/lzma/tools/c_oracle/$drv.c" $files -lpthread
done
echo "$out/lzref"
