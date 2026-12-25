// SPDX-License-Identifier: MIT
//
// Writes src/d3_vectors.txt: ticks and nice ends of D3 itself over random ranges.
// Needs bun (or node) and d3-array 3.2.4, d3-scale 4.0.2 in a scratch directory:
//
//   mkdir -p .zig-cache/d3 && cd .zig-cache/d3
//   bun add d3-array@3.2.4 d3-scale@4.0.2
//   bun ../../modules/chartscale/tools/d3_vectors.mjs "$PWD" \
//       ../../modules/chartscale/src/d3_more_vectors.txt > ../../modules/chartscale/src/d3_vectors.txt
//
// The second file holds `invert`, `rangeRound`, time ticks (UTC, so that the
// local clock does not enter), log ticks, log `invert` and log `nice`; each line
// starts with its kind.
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

const more = [];
const { scaleBand, scaleLog, scaleUtc } = await import(`${dir}/node_modules/d3-scale/src/index.js`);
const { writeFileSync } = await import("node:fs");

// I lo hi from to clamp x;value
for (let i = 0; i < 200; i++) {
  const places = int(5);
  const lo = value(places);
  const hi = int(12) === 0 ? lo : value(places);
  const from = int(8) === 0 ? 100 : int(200);
  const to = int(8) === 0 ? from : int(2000) - 200;
  const clamp = int(3) === 0 ? 1 : 0;
  const x = int(2400) - 400;
  const s = scaleLinear().domain([lo, hi]).range([from, to]).clamp(clamp === 1);
  more.push(`I ${lo} ${hi} ${from} ${to} ${clamp} ${x};${s.invert(x)}`);
}

// B n from to inner outer align;step bandwidth start of each band
for (let i = 0; i < 300; i++) {
  const n = int(8) === 0 ? 0 : 1 + int(30);
  const from = int(5) === 0 ? 1 + int(1000) : int(50);
  const to = int(5) === 0 ? from : int(1500) + int(2) * 0.5;
  const inner = int(100) / 100;
  const outer = int(4) === 0 ? int(20) / 10 : int(100) / 100;
  const align = int(4) === 0 ? 0.5 : int(101) / 100;
  const b = scaleBand().domain([...Array(n).keys()]).paddingInner(inner).paddingOuter(outer).align(align).rangeRound([from, to]);
  const starts = [...Array(n).keys()].map((k) => b(k));
  more.push(`B ${n} ${from} ${to} ${inner} ${outer} ${align};${b.step()} ${b.bandwidth()};${starts.join(" ")}`);
}

// T from to count;tick ... (seconds since 1970 of a clock without zone)
for (let i = 0; i < 300; i++) {
  const count = 1 + int(12);
  const from = 1_600_000_000 + int(10_000_000);
  const length = count * (1 + int([10, 100, 4000, 90_000][int(4)]));
  const to = int(6) === 0 ? from - length : from + length;
  const ticks = scaleUtc().domain([new Date(from * 1000), new Date(to * 1000)]).ticks(count);
  more.push(`T ${from} ${to} ${count};${ticks.map((d) => d.getTime() / 1000).join(" ")}`);
}

// L lo hi count;tick ...
for (let i = 0; i < 400; i++) {
  const positive = () => Number(`${1 + int(10 ** (1 + int(4)))}e${int(13) - 6}`);
  const lo = positive();
  const hi = int(12) === 0 ? lo : int(3) === 0 ? lo * (1 + int(20) / 10) : positive();
  const to = Number(hi.toPrecision(10));
  const count = int(5) === 0 ? 1 + int(40) : 1 + int(12);
  const t = scaleLog().domain([lo, to]).ticks(count);
  more.push(`L ${lo} ${to} ${count};${t.join(" ")}`);
}
// V lo hi from to clamp x;value (log invert)
for (let i = 0; i < 200; i++) {
  const positive = () => Number(`${1 + int(10 ** (1 + int(4)))}e${int(13) - 6}`);
  const lo = positive();
  const hi = int(12) === 0 ? lo : positive();
  const from = int(8) === 0 ? 100 : int(200);
  const to = int(8) === 0 ? from : int(2000) - 200;
  const clamp = int(3) === 0 ? 1 : 0;
  const x = int(5) === 0 ? (int(2) === 0 ? from : to) : int(2400) - 400;
  const s = scaleLog().domain([lo, hi]).range([from, to]).clamp(clamp === 1);
  more.push(`V ${lo} ${hi} ${from} ${to} ${clamp} ${x};${s.invert(x)}`);
}

// N lo hi;niceLo niceHi (log nice)
for (let i = 0; i < 200; i++) {
  const positive = () =>
    int(4) === 0 ? Number(`1e${int(13) - 6}`) : Number(`${1 + int(10 ** (1 + int(4)))}e${int(13) - 6}`);
  const lo = positive();
  const hi = int(12) === 0 ? lo : positive();
  const n = scaleLog().domain([lo, hi]).nice().domain();
  more.push(`N ${lo} ${hi};${n.join(" ")}`);
}
writeFileSync(process.argv[3], more.join("\n") + "\n");
