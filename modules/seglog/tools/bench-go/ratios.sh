#!/usr/bin/env bash
# Reads run.sh's TSV (stdin or a file): impl scenario payload records batch
# seconds ops_per_s MB_per_s bytes_per_record. For every (scenario, payload)
# row it takes each implementation's best (minimum) time over the rounds and
# prints seglog's time as a multiple of tidwall's (the reference) and of the
# fastest of the others. The worst reference ratio is the card's `ref` figure
# (P2: at most 1.10); the worst against the fastest is `fastest`.
#
#   modules/seglog/tools/bench-go/ratios.sh < out.tsv
set -euo pipefail
awk -F'\t' '
$1 ~ /^seglog/ { impl = "seglog" } $1 !~ /^seglog/ { impl = $1 }
NF >= 9 {
  key = $2 "\t" $3
  k = key SUBSEP impl
  if (!(k in best) || $6 + 0 < best[k]) best[k] = $6 + 0
  if (!(key in seen)) { seen[key] = 1; order[++n] = key }
  impls[impl] = 1
}
END {
  printf "%-18s %10s %10s %10s %8s %8s\n", "row", "seglog s", "tidwall s", "fastest s", "x ref", "x fast"
  worst_ref = 0; worst_fast = 0
  for (i = 1; i <= n; i++) {
    key = order[i]
    s = best[key SUBSEP "seglog"]; t = best[key SUBSEP "tidwall"]
    f = 0
    for (im in impls) { v = best[key SUBSEP im]; if (v > 0 && (f == 0 || v < f)) f = v }
    if (s == 0) continue
    xr = (t > 0) ? s / t : 0; xf = (f > 0) ? s / f : 0
    split(key, kp, "\t")
    printf "%-18s %10.4f %10.4f %10.4f %8.2f %8.2f\n", kp[1] " " kp[2], s, t, f, xr, xf
    if (xr > worst_ref) worst_ref = xr
    if (xf > worst_fast) worst_fast = xf
  }
  printf "worst: ref %.2fx tidwall/wal, fastest %.2fx\n", worst_ref, worst_fast
}'
