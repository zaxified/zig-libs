// SPDX-License-Identifier: BSD-3-Clause AND MIT (drives libzstd 1.5.7 -- see ../NOTICE)
// Driver of the libzstd 1.5.7 internals behind src/codec_open_test.zig. It #includes
// lib/compress/zstd_compress.c, so the file's static functions are callable, and is
// linked with the other library sources (tools/gen-codec-open-goldens.sh).
//   zcodec params          ZSTD_getCParams_internal / ZSTD_adjustCParams_internal rows and a grid hash
//   zcodec unit            ZSTD_deriveSeqStoreChunk, ZSTD_seqStore_resolveOffCodes, ZSTD_updateRep,
//                          ZSTD_buildBlockEntropyStats_literals, ZSTD_buildDummySequencesStatistics
//   zcodec store FILE      one line of FILE per case (see src/codec_open_test.zig, `Spec`): synthetic
//                          sequence stores through ZSTD_compressSuperBlock (S) or ZSTD_deriveBlockSplits (P);
//                          prints `line store ret hash ub ...` (ub = libzstd wrote past the capacity)
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "compress/zstd_compress.c"
static unsigned long long H = 1469598103934665603ULL;
static void mix(unsigned v){ for(int i=0;i<4;i++){ H ^= (v>>(8*i))&255; H *= 1099511628211ULL; } }
static void pr(const char*n, ZSTD_compressionParameters c){ printf("%s: w%u c%u h%u s%u m%u t%u st%d\n", n, c.windowLog,c.chainLog,c.hashLog,c.searchLog,c.minMatch,c.targetLength,(int)c.strategy); }
static SeqDef S[6] = {{5,2,1},{1,3,0},{9,1,4},{2,0,1},{6,4,2},{3,5,3}};
static BYTE LIT[64], LLC[8], MLC[8], OFC[8];
static void chunk(size_t st, size_t en, ZSTD_longLengthType_e t, U32 pos) {
  SeqStore_t o = { S, S+6, LIT, LIT+19, LLC, MLC, OFC, 8, 64, t, pos }, r;
  ZSTD_deriveSeqStoreChunk(&r, &o, st, en);
  printf("chunk %zu %zu type%d pos%u -> n_seq %zu n_lit %zu type%d pos%u litoff %zu\n", st, en, t, pos,
    (size_t)(r.sequences - r.sequencesStart), (size_t)(r.lit - r.litStart), r.longLengthType, r.longLengthPos, (size_t)(r.litStart - LIT));
}
static void resolve(const char* n, SeqDef* sd, int ns, ZSTD_longLengthType_e t, U32 pos, U32 d0,U32 d1,U32 d2, U32 c0,U32 c1,U32 c2) {
  SeqStore_t o = { sd, sd+ns, LIT, LIT, LLC, MLC, OFC, 8, 64, t, pos };
  Repcodes_t d = {{d0,d1,d2}}, c = {{c0,c1,c2}};
  ZSTD_seqStore_resolveOffCodes(&d, &c, &o, ns);
  printf("resolve %s: offs", n); for (int i=0;i<ns;i++) printf(" %u", sd[i].offBase);
  printf(" | d %u %u %u | c %u %u %u\n", d.rep[0],d.rep[1],d.rep[2],c.rep[0],c.rep[1],c.rep[2]);
}
static void upd(U32 ob, U32 ll0) { U32 r[3] = {10,20,30}; ZSTD_updateRep(r, ob, ll0); printf("updateRep off_base %u ll0 %u -> %u %u %u\n", ob, ll0, r[0],r[1],r[2]); }
static ZSTD_hufCTables_t mk(const unsigned* cnt, unsigned mx, HUF_repeat rep) {
  ZSTD_hufCTables_t h; memset(&h,0,sizeof h); static char w[HUF_WORKSPACE_SIZE]; unsigned c[256]; memset(c,0,sizeof c); memcpy(c,cnt,(mx+1)*4);
  size_t r = HUF_buildCTable_wksp((HUF_CElt*)h.CTable, c, mx, 11, w, sizeof w); (void)r; h.repeatMode = rep; return h; }
static void lits(const char* n, const BYTE* src, size_t len, const ZSTD_hufCTables_t* prev) {
  static char w[ENTROPY_WORKSPACE_SIZE]; ZSTD_hufCTables_t next; memset(&next, 0x5a, sizeof next); ZSTD_hufCTablesMetadata_t m; memset(&m,0,sizeof m);
  size_t r = ZSTD_buildBlockEntropyStats_literals((void*)src, len, prev, &next, &m, 0, w, sizeof w, 0);
  printf("lits %s: ret %zu hType %d repeat %d nb:", n, r, m.hType, next.repeatMode);
  for (int s=0;s<256;s++) { unsigned b = HUF_getNbBitsFromCTable((const HUF_CElt*)next.CTable, s); if (s<12||s==97||s==98||s==99||s==100||s==101||s==199||s==200) printf(" %d=%u", s, b); }
  unsigned nz=0, tot=0; for (int s=0;s<256;s++){ unsigned b = HUF_getNbBitsFromCTable((const HUF_CElt*)next.CTable, s); nz += b!=0; tot += b; } printf(" | nonzero %u sum %u\n", nz, tot);
}

/* ---------------- synthetic stores ---------------- */
typedef struct { unsigned n, ll_lo, ll_max, ml_max, off_lo, off_max, alpha_lo, alpha_n; } Seg;
typedef struct { unsigned seed, tail_n, tail_lo, tail_a; int nseg; Seg seg[512]; } Spec;
static unsigned xs;
static unsigned step(void){ xs ^= xs<<13; xs ^= xs>>17; xs ^= xs<<5; return xs; }
static int parseStore(char* t, Spec* sp) {
  char* c = strchr(t, ':'); /* seed:tail_n:tail_lo:tail_a:segs */
  if (sscanf(t, "%u:%u:%u:%u:", &sp->seed, &sp->tail_n, &sp->tail_lo, &sp->tail_a) != 4) return -1;
  for (int k=0;k<4;k++) c = strchr(c+1, ':') ? strchr(c+1, ':') : c; /* skip */
  /* find the 4th colon */
  c = t; for (int k=0;k<4;k++) c = strchr(c, ':') + 1;
  sp->nseg = 0; char* p = c;
  while (*p) { Seg* g = &sp->seg[sp->nseg++]; int used=0; g->ll_lo = 0; unsigned f8[8]; int r8 = sscanf(p, "%u/%u/%u/%u/%u/%u/%u/%u%n", &f8[0],&f8[1],&f8[2],&f8[3],&f8[4],&f8[5],&f8[6],&f8[7],&used);
      if (r8 == 8) { g->n=f8[0]; g->ll_lo=f8[1]; g->ll_max=f8[2]; g->ml_max=f8[3]; g->off_lo=f8[4]; g->off_max=f8[5]; g->alpha_lo=f8[6]; g->alpha_n=f8[7]; }
      else if (sscanf(p, "%u/%u/%u/%u/%u/%u/%u%n", &g->n,&g->ll_max,&g->ml_max,&g->off_lo,&g->off_max,&g->alpha_lo,&g->alpha_n,&used) != 7) return -1; p += used; if (*p=='+') p++; }
  return 0;
}
static BYTE* LITBUF; static BYTE* SRCBUF; static BYTE* DSTBUF;
static size_t fillStore(ZSTD_CCtx* zc, const Spec* sp) {
  SeqStore_t* ss = &zc->seqStore; ZSTD_resetSeqStore(ss); xs = sp->seed ? sp->seed : 1; size_t total = 0;
  for (int s=0;s<sp->nseg;s++) { const Seg* g = &sp->seg[s];
    for (unsigned i=0;i<g->n;i++) {
      unsigned ll = g->ll_lo + (g->ll_max ? step() % (g->ll_max+1) : 0); unsigned ml = g->ml_max ? step() % (g->ml_max+1) : 0; unsigned off = g->off_max ? g->off_lo + step() % g->off_max : 1; if (ll == 0 && off == 3) off = 2;
      for (unsigned j=0;j<ll;j++) LITBUF[j] = (BYTE)(g->alpha_lo + step() % g->alpha_n);
      ZSTD_storeSeq(ss, ll, LITBUF, LITBUF + ll, off, ml + 3); total += ll + ml + 3; } }
  for (unsigned j=0;j<sp->tail_n;j++) LITBUF[j] = (BYTE)(sp->tail_lo + step() % sp->tail_a);
  ZSTD_storeLastLiterals(ss, LITBUF, sp->tail_n); total += sp->tail_n; return total;
}
static unsigned long long fnv(const BYTE* p, size_t n){ unsigned long long h=1469598103934665603ULL; for(size_t i=0;i<n;i++){ h^=p[i]; h*=1099511628211ULL; } return h; }
static int runLine(int ln, char* line) {
  char kind; int level; unsigned target; char caps[256]; static char stores[16][20000]; int ns = 0;
  char* tok = strtok(line, " \t\n"); if (!tok) return 0; kind = tok[0]; if (kind=='#') return 0;
  level = atoi(strtok(NULL, " ")); target = (unsigned)atoi(strtok(NULL, " "));
  if (kind == 'S') strcpy(caps, strtok(NULL, " ")); else caps[0]=0;
  while ((tok = strtok(NULL, " \t\n"))) strcpy(stores[ns++], tok);
  ZSTD_CCtx* zc = ZSTD_createCCtx(); ZSTD_compressBegin(zc, level); zc->appliedParams.targetCBlockSize = target;
  unsigned strat = zc->appliedParams.cParams.strategy;
  char* cp = caps;
  for (int i=0;i<ns;i++) {
    Spec sp; if (parseStore(stores[i], &sp)) { printf("%d bad store %s\n", ln, stores[i]); return 1; }
    memcpy(zc->blockState.nextCBlock->rep, zc->blockState.prevCBlock->rep, 12);
    size_t total = fillStore(zc, &sp);
    if (kind == 'P') {
      U32 part[1024]; size_t idx = ZSTD_deriveBlockSplits(zc, part, (U32)(zc->seqStore.sequences - zc->seqStore.sequencesStart));
      printf("%d P %zu %llu\n", ln, idx, fnv((BYTE*)part, 4*(idx+1))); continue; }
    size_t cap = strtoul(cp, &cp, 10); if (*cp==',') cp++; size_t cap_eff = cap ? cap : 300000;
    memset(DSTBUF, 0xA5, cap_eff + 4096);
    for (size_t k=0;k<total;k++) SRCBUF[k] = (BYTE)(k*131 + (k>>8));
    size_t r = ZSTD_compressSuperBlock(zc, DSTBUF, cap_eff, SRCBUF, total, i == ns-1);
    int ub = 0; for (size_t k=cap_eff;k<cap_eff+4096;k++) if (DSTBUF[k]!=0xA5) { ub = 1; break; }
    long long rv = ZSTD_isError(r) ? (ZSTD_getErrorCode(r)==ZSTD_error_dstSize_tooSmall ? -1 : -2) : (long long)r;
    printf("%d %d %lld %llu %d total %zu nseq %zu nlit %zu\n", ln, i, rv, rv>0 ? fnv(DSTBUF, (size_t)rv) : 0ULL, ub, total, (size_t)(zc->seqStore.sequences - zc->seqStore.sequencesStart), (size_t)(zc->seqStore.lit - zc->seqStore.litStart));
    if (!ZSTD_isError(r) && r != 0 && r < total - ZSTD_minGain(total, (ZSTD_strategy)strat) + 3) ZSTD_blockState_confirmRepcodesAndEntropyTables(&zc->blockState);
  }
  ZSTD_freeCCtx(zc); return 0;
}
int main(int argc, char** argv) {
  if (argc >= 2 && !strcmp(argv[1], "params")) {
  ZSTD_compressionParameters cp;
  cp = ZSTD_getCParams_internal(19, ZSTD_CONTENTSIZE_UNKNOWN, 0, ZSTD_cpm_unknown);
  pr("lvl19 table", cp);
  pr("A1 create unk dict0", ZSTD_adjustCParams_internal(cp, ZSTD_CONTENTSIZE_UNKNOWN, 0, ZSTD_cpm_createCDict, ZSTD_ps_auto));
  pr("A2 create src1M dict1000", ZSTD_adjustCParams_internal(cp, 1<<20, 1000, ZSTD_cpm_createCDict, ZSTD_ps_auto));
  pr("A2b create unk dict1000", ZSTD_adjustCParams_internal(cp, ZSTD_CONTENTSIZE_UNKNOWN, 1000, ZSTD_cpm_createCDict, ZSTD_ps_auto));
  cp.windowLog = 31;
  pr("A4 noattach w31 src0 dict2^30", ZSTD_adjustCParams_internal(cp, 0, 1ULL<<30, ZSTD_cpm_noAttachDict, ZSTD_ps_auto));
  pr("A4b noattach w31 src0 dict2^30+1", ZSTD_adjustCParams_internal(cp, 0, (1ULL<<30)+1, ZSTD_cpm_noAttachDict, ZSTD_ps_auto));
  pr("A4c noattach w31 src0 dict2^30-1", ZSTD_adjustCParams_internal(cp, 0, (1ULL<<30)-1, ZSTD_cpm_noAttachDict, ZSTD_ps_auto));
  cp.windowLog = 30;
  pr("A3 noattach w30 src1000 dict2^27", ZSTD_adjustCParams_internal(cp, 1000, 1ULL<<27, ZSTD_cpm_noAttachDict, ZSTD_ps_auto));
  pr("A3b noattach w30 src1000 dict2^27+1", ZSTD_adjustCParams_internal(cp, 1000, (1ULL<<27)+1, ZSTD_cpm_noAttachDict, ZSTD_ps_auto));
  pr("A3c noattach w30 src1000 dict2^27-1", ZSTD_adjustCParams_internal(cp, 1000, (1ULL<<27)-1, ZSTD_cpm_noAttachDict, ZSTD_ps_auto));
  cp = ZSTD_getCParams_internal(22, ZSTD_CONTENTSIZE_UNKNOWN, 0, ZSTD_cpm_unknown);
  pr("lvl22 table", cp);
  pr("G1 get22 create unk dict2^28", ZSTD_getCParams_internal(22, ZSTD_CONTENTSIZE_UNKNOWN, 1ULL<<28, ZSTD_cpm_createCDict));
  pr("G1b get22 noattach unk dict2^28", ZSTD_getCParams_internal(22, ZSTD_CONTENTSIZE_UNKNOWN, 1ULL<<28, ZSTD_cpm_noAttachDict));
  cp.strategy = ZSTD_fast; cp.hashLog = 26; cp.chainLog = 26;
  pr("T1 create fast h26 c26 unk dict1000", ZSTD_adjustCParams_internal(cp, ZSTD_CONTENTSIZE_UNKNOWN, 1000, ZSTD_cpm_createCDict, ZSTD_ps_auto));
  cp.strategy = ZSTD_btultra2;
  pr("T2 create btultra2 h26 c26 unk dict1<<30", ZSTD_adjustCParams_internal(cp, ZSTD_CONTENTSIZE_UNKNOWN, 1ULL<<30, ZSTD_cpm_createCDict, ZSTD_ps_auto));
  pr("G2 get19 attach src1000 dict1M", ZSTD_getCParams_internal(19, 1000, 1<<20, ZSTD_cpm_attachDict));
  pr("G2b get19 noattach src1000 dict1M", ZSTD_getCParams_internal(19, 1000, 1<<20, ZSTD_cpm_noAttachDict));
  pr("G2c get19 attach unk dict1M", ZSTD_getCParams_internal(19, ZSTD_CONTENTSIZE_UNKNOWN, 1<<20, ZSTD_cpm_attachDict));
  pr("G3 get0 src1M", ZSTD_getCParams_internal(0, 1<<20, 0, ZSTD_cpm_unknown));
  pr("G3b get3 src1M", ZSTD_getCParams_internal(3, 1<<20, 0, ZSTD_cpm_unknown));
  int lv[] = {-3,-1,0,1,3,5,7,9,12,16,19,22};
  unsigned long long sz[] = {ZSTD_CONTENTSIZE_UNKNOWN,0,1,100,513,1000,16384,16385,131072,131073,262144,262145,1<<20,1ULL<<27,(1ULL<<27)+1,1ULL<<30,1ULL<<33};
  unsigned long long dz[] = {0,1,100,513,16384,100000,1<<20,1ULL<<27,(1ULL<<27)+1,1ULL<<28,1ULL<<31};
  ZSTD_CParamMode_e md[] = {ZSTD_cpm_unknown, ZSTD_cpm_noAttachDict, ZSTD_cpm_attachDict, ZSTD_cpm_createCDict};
  int n=0;
  for (unsigned a=0;a<12;a++) for (unsigned b=0;b<17;b++) for (unsigned c=0;c<11;c++) for (unsigned d=0;d<4;d++){
    ZSTD_compressionParameters r = ZSTD_getCParams_internal(lv[a], sz[b], dz[c], md[d]);
    mix(r.windowLog);mix(r.chainLog);mix(r.hashLog);mix(r.searchLog);mix(r.minMatch);mix(r.targetLength);mix(r.strategy); n++;
  }
  printf("grid n=%d fnv=%llu\n", n, H);
  return 0; }
  if (argc >= 2 && !strcmp(argv[1], "unit")) {
  chunk(0,2,ZSTD_llt_matchLength,5); chunk(1,3,ZSTD_llt_matchLength,3); chunk(2,4,ZSTD_llt_literalLength,1);
  chunk(0,3,ZSTD_llt_matchLength,3); chunk(3,5,ZSTD_llt_matchLength,3); chunk(0,3,ZSTD_llt_matchLength,4); chunk(1,3,ZSTD_llt_none,0); chunk(2,4,ZSTD_llt_matchLength,1);
  SeqDef a[1] = {{1,0,1}}; resolve("R1 longlit ll0", a, 1, ZSTD_llt_literalLength, 0, 5,6,7, 9,6,7);
  SeqDef b[1] = {{3,2,1}}; resolve("R2 rep3", b, 1, ZSTD_llt_none, 0, 1,2,3, 1,2,9);
  SeqDef c[3] = {{2,0,1},{3,0,2},{1,5,1}}; resolve("R3 mix", c, 3, ZSTD_llt_none, 0, 4,8,12, 4,9,12);
  upd(3,0); upd(2,1); upd(3,1); upd(2,0); upd(1,0); upd(1,1); upd(100,0);
  /* L1 rle */
  { unsigned cn[4]={5,5,5,5}; ZSTD_hufCTables_t p = mk(cn,3,HUF_repeat_check); BYTE s[100]; memset(s,'a',100); lits("L1 rle", s, 100, &p); }
  /* L2 repeat valid with partial table (a,b,c only) */
  { unsigned cn[100]={0}; cn[97]=50; cn[98]=30; cn[99]=20; ZSTD_hufCTables_t p = mk(cn,99,HUF_repeat_valid); BYTE s[110]; int k=0; for(int i=0;i<40;i++)s[k++]='a'; for(int i=0;i<25;i++)s[k++]='b'; for(int i=0;i<15;i++)s[k++]='c'; for(int i=0;i<20;i++)s[k++]='d'; for(int i=0;i<10;i++)s[k++]='e'; lits("L2 valid partial", s, k, &p); }
  /* L3 stale entries above max symbol */
  { unsigned cn[200]; for(int i=0;i<200;i++) cn[i]=1+(i%7); ZSTD_hufCTables_t p = mk(cn,199,HUF_repeat_check); BYTE s[200]; for(int i=0;i<200;i++) s[i]=(i*i+i/3)%10; lits("L3 stale", s, 200, &p); }
  /* L4 no gain */
  { unsigned cn[4]={5,5,5,5}; ZSTD_hufCTables_t p = mk(cn,3,HUF_repeat_none); BYTE s[263]; for(int i=0;i<8;i++)s[i]=0; for(int i=0;i<255;i++)s[8+i]=i+1; lits("L4 nogain", s, 263, &p); }
  /* dummy */
  { ZSTD_fseCTables_t f; f.litlength_repeatMode=FSE_repeat_valid; f.offcode_repeatMode=FSE_repeat_check; f.matchlength_repeatMode=FSE_repeat_valid; ZSTD_buildDummySequencesStatistics(&f);
    printf("dummy ll %d of %d ml %d\n", f.litlength_repeatMode, f.offcode_repeatMode, f.matchlength_repeatMode); }
  return 0; }
  LITBUF = malloc(1<<20); SRCBUF = malloc(1<<20); DSTBUF = malloc(1<<20);
  FILE* f = fopen(argv[2], "r"); char* line = malloc(1<<16); int ln = 0;
  while (fgets(line, 1<<16, f)) { ln++; if (runLine(ln, line)) return 1; }
  return 0;
}
