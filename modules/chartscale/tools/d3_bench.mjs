// SPDX-License-Identifier: MIT
//
// The D3 side of tools/bench.zig: `bun d3_bench.mjs <dir with node_modules> <workload>`
// prints `<workload>\t<ns per op>\t<count>`; one op is all 256 ranges.

const [dir, name] = process.argv.slice(2);
const { ticks } = await import(`${dir}/node_modules/d3-array/src/index.js`);
const { scaleLinear } = await import(`${dir}/node_modules/d3-scale/src/index.js`);

// The ranges of bench.zig: multiplicative generator, two decimals.
let x = 1;
const next = () => (x = (x * 48271) % 2147483647);
const ranges = [];
for (let i = 0; i < 256; i++) {
  const lo = (next() % 100000) / 100;
  const hi = lo + (next() % 1000000 + 1) / 100;
  ranges.push([lo, Math.round(hi * 100) / 100]);
}

const once = {
  ticks: () => {
    let n = 0;
    for (const [lo, hi] of ranges) for (const v of ticks(lo, hi, 10)) n += v >= lo ? 1 : 0;
    return n;
  },
  nice: () => {
    let n = 0;
    for (const [lo, hi] of ranges) {
      const s = scaleLinear().domain([lo, hi]).nice(10);
      for (const v of s.ticks(10)) n += v >= s.domain()[0] ? 1 : 0;
    }
    return n;
  },
}[name];

const time = (batch) => {
  const t = process.hrtime.bigint();
  let count = 0;
  for (let i = 0; i < batch; i++) count = once();
  return [Number(process.hrtime.bigint() - t), count];
};
let batch = 1;
while (time(batch)[0] < 1e8) batch *= 2;
let best = Infinity;
let count = 0;
for (let i = 0; i < 5; i++) {
  const [ns, c] = time(batch);
  best = Math.min(best, ns / batch);
  count = c;
}
console.log(`${name}\t${best}\t${count}`);
