// SPDX-License-Identifier: MIT
//
// Writes src/d3_vectors.txt: ticks and nice ends of D3 itself over random ranges.
// Needs bun (or node) and d3-array 3.2.4, d3-scale 4.0.2 in a scratch directory:
//
//   mkdir -p .zig-cache/d3 && cd .zig-cache/d3
//   bun add d3-array@3.2.4 d3-scale@4.0.2
//   bun ../../modules/chartscale/tools/d3_vectors.mjs "$PWD" > ../../modules/chartscale/src/d3_vectors.txt
//
// A line: `lo hi want;tick tick …;niceLo niceHi`. The numbers are JavaScript's
// shortest text of the double. Ranges are decimals of at most six digits and six
// places, so that each number is the double nearest a decimal.

const dir = process.argv[2];
const { ticks } = await import(`${dir}/node_modules/d3-array/src/index.js`);
const { scaleLinear } = await import(`${dir}/node_modules/d3-scale/src/index.js`);

// A fixed generator (mulberry32), so that the file can be made again.
let state = 1;
const random = () => {
  state = (state + 0x6d2b79f5) | 0;
  let t = Math.imul(state ^ (state >>> 15), 1 | state);
  t = (t + Math.imul(t ^ (t >>> 7), 61 | t)) ^ t;
  return ((t ^ (t >>> 14)) >>> 0) / 4294967296;
};
const int = (n) => Math.floor(random() * n);

const value = (places) => {
  const m = int(10 ** (1 + int(6)));
  return Number(`${random() < 0.4 ? "-" : ""}${m}e-${places}`);
};

const lines = [];
for (let i = 0; i < 600; i++) {
  const places = int(7);
  const lo = value(places);
  const kind = int(10);
  const hi = kind === 0 ? lo : kind === 1 ? Number((-lo).toString()) : value(places);
  const want = int(4) === 0 ? 1 + int(100) : 1 + int(12);
  const t = ticks(lo, hi, want);
  const n = scaleLinear().domain([lo, hi]).nice(want).domain();
  lines.push(`${lo} ${hi} ${want};${t.join(" ")};${n.join(" ")}`);
}
console.log(lines.join("\n"));
