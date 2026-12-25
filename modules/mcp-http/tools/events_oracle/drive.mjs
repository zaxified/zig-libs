// SPDX-License-Identifier: MIT
// Differential oracle for `mcp.events` over `mcp-http`: the official MCP
// TypeScript SDK's `EventsClientExtension` (@modelcontextprotocol/client 2.6.0,
// where Events is experimental; black box through its public API) over a real
// socket against `app.zig`, served by `tools/interop.zig --events`:
//   the capability, events/list, both types by poll and by push, the mirrored
//   header argument, resuming from a cursor, a cursor of another server, the
//   refusals as the SDK names them, 16 s of silence on a stream (its
//   heartbeats keep it), and the end by `terminate` and by `removeType`.
// This SDK has no `eventsListChanged`; the module's own tests cover it.
// The verdict is the exit code.
//
//   D=~/.local/share/zig-libs/oracle-node/mcp-events
//   (mkdir -p $D && cd $D && npm init -y && npm install --ignore-scripts @modelcontextprotocol/client@2.6.0)
//   zig build interop-mcp-http -- --events      # from the repository root; in a network namespace of its own:
//   unshare -rn sh -c 'ip link set lo up && exec zig build interop-mcp-http -- --events'
import { createRequire } from "node:module";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";

const root = process.env.MCP_EVENTS_NODE_MODULES ?? path.join(os.homedir(), ".local/share/zig-libs/oracle-node/mcp-events");
const require = createRequire(path.join(root, "x.js"));
const { Client, StreamableHTTPClientTransport } = await import(require.resolve("@modelcontextprotocol/client"));
const { EventsClientExtension, EventsError } = await import(require.resolve("@modelcontextprotocol/client/ext/events"));
const sdkVersion = JSON.parse(fs.readFileSync(path.join(root, "node_modules/@modelcontextprotocol/client/package.json"), "utf8")).version;

const port = process.argv[2];
if (!port) {
  console.error("usage: drive.mjs PORT");
  process.exit(2);
}

let failed = 0;
let total = 0;
function check(what, ok, detail = "") {
  total += 1;
  if (!ok) {
    failed += 1;
    console.error(`FAIL ${what}: ${typeof detail === "string" ? detail : JSON.stringify(detail)}`);
  }
}
const same = (what, got, want) => check(what, JSON.stringify(got) === JSON.stringify(want), got);
const sleep = (ms) => new Promise((r) => setTimeout(r, ms));
const within = (p, ms, what) => Promise.race([p, sleep(ms).then(() => Promise.reject(new Error(`timeout: ${what}`)))]);

const events = new EventsClientExtension();
const client = new Client({ name: "events-oracle", version: "0" }, { versionNegotiation: { mode: { pin: "2026-07-28" } }, extensions: [events] });
const errors = [];
client.onerror = (e) => errors.push(String(e));
await client.connect(new StreamableHTTPClientTransport(new URL(`http://127.0.0.1:${port}/mcp`)));
const call = async (name, args = {}) => (await client.callTool({ name, arguments: args })).content[0].text;
const stats = async () => JSON.parse(await call("stats"));

async function take(sub, n, what) {
  const got = [];
  const it = sub[Symbol.asyncIterator]();
  while (got.length < n) {
    const r = await within(it.next(), 15000, `${what} event ${got.length + 1}`);
    if (r.done) break;
    got.push(r.value);
  }
  return { got, it };
}
async function refusal(p) {
  try {
    const sub = await p;
    for await (const _ of sub) break;
    return "accepted";
  } catch (e) {
    return e instanceof EventsError ? e.kind : String(e);
  }
}
// The error that ends a loop.
const endOf = (it) => within(it.next(), 15000, "the end").then((r) => (r.done ? "done" : r.value), (e) => (e instanceof EventsError ? e.kind : String(e)));

check("supported", events.supported === true);
const { events: types } = await events.list();
same("list", types.map((t) => [t.name, t.title ?? null, t.delivery]), [
  ["counter.changed", null, ["poll", "push"]],
  ["ticket.updated", "Ticket updated", ["poll", "push"]],
]);

for (const delivery of ["poll", "push"]) {
  const counter = await events.subscribe({ name: "counter.changed", delivery });
  const ticket = await events.subscribe({ name: "ticket.updated", delivery, arguments: { queue: "billing" } });
  check(`${delivery}: mode`, counter.deliveryMode === delivery && ticket.deliveryMode === delivery);
  await call("increment");
  await call("increment");
  await call("ticket", { queue: "other", id: "no" });
  await call("ticket", { queue: "billing", id: `${delivery}-1` });
  await call("ticket", { queue: "billing", id: `${delivery}-č` });
  const c = await take(counter, 2, `${delivery} counter`);
  check(`${delivery}: counter`, c.got.length === 2 && c.got[1].data.value === c.got[0].data.value + 1 && c.got[0].name === "counter.changed", c.got);
  check(`${delivery}: timestamp`, Math.abs(Date.parse(c.got[0].timestamp) - Date.now()) < 60000, c.got[0]);
  const t = await take(ticket, 2, `${delivery} ticket`);
  same(`${delivery}: ticket`, t.got.map((e) => e.data), [{ ticketId: `${delivery}-1`, queue: "billing" }, { ticketId: `${delivery}-č`, queue: "billing" }]);
  // The cursor covers what the loop has finished with (by poll: whole pages, so
  // the page left in the middle comes again). Resume and get what follows.
  const saved = ticket.cursor;
  check(`${delivery}: cursor`, typeof saved === "string" && saved.length > 0, saved);
  await t.it.return();
  await c.it.return();
  await call("ticket", { queue: "billing", id: `${delivery}-late` });
  const gaps = [];
  const resumed = await events.subscribe({ name: "ticket.updated", delivery, arguments: { queue: "billing" }, cursor: saved, onGap: (x) => gaps.push(x) });
  const after = [];
  for await (const e of resumed) {
    after.push(e.data.ticketId);
    if (e.data.ticketId === `${delivery}-late`) break;
  }
  check(`${delivery}: resumed`, after.at(-1) === `${delivery}-late` && !after.includes("no") && after.length <= (delivery === "poll" ? 3 : 2) && gaps.length === 0, { after, gaps });
  // A cursor this server never gave: a gap is reported, delivery goes on.
  const foreign = await events.subscribe({ name: "ticket.updated", delivery, arguments: { queue: `fresh-${delivery}` }, cursor: "another-server", onGap: (x) => gaps.push(x) });
  await call("ticket", { queue: `fresh-${delivery}`, id: `${delivery}-fresh` });
  const f = await take(foreign, 1, `${delivery} foreign`);
  check(`${delivery}: foreign cursor`, gaps.length >= 1 && f.got[0].data.ticketId === `${delivery}-fresh`, { gaps, got: f.got });
  await f.it.return();

  check(`${delivery}: invalidParams`, (await refusal(events.subscribe({ name: "ticket.updated", delivery, arguments: { queue: 42 } }))) === "invalidParams");
  check(`${delivery}: forbidden`, (await refusal(events.subscribe({ name: "ticket.updated", delivery, arguments: { queue: "secret" } }))) === "forbidden");
  check(`${delivery}: notFound`, (await refusal(events.subscribe({ name: "nope", delivery }))) === "notFound");
}

// Silence: only heartbeats keep the stream (the server grants 5 s here).
const quiet = await events.subscribe({ name: "ticket.updated", delivery: "push" });
const before = (await stats()).opened;
await sleep(16000);
const now = await stats();
check("heartbeats keep a silent stream", now.opened === before && now.open >= 1, { before, now });
const live = quiet[Symbol.asyncIterator]();
await call("ticket", { queue: "any", id: "after silence" });
check("the silent stream still delivers", (await within(live.next(), 5000, "after silence")).value.data.ticketId === "after silence");
await call("revoke");
check("terminate ends the loop", (await endOf(live)) === "forbidden");

// removeType: the client lists again, finds the type gone, and says so.
const doomed = await events.subscribe({ name: "ticket.updated", delivery: "push" });
const it = doomed[Symbol.asyncIterator]();
await call("drop");
check("removeType ends the loop", (await endOf(it)) === "notFound");
same("list without it", (await events.list()).events.map((t) => t.name), ["counter.changed"]);
check("no error reported by the client", errors.length === 0, errors);
await client.close();

console.log(`typescript-sdk ${sdkVersion} events: ${total} checks, ${failed} failed`);
process.exit(failed === 0 ? 0 : 1);
