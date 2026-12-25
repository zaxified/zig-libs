// SPDX-License-Identifier: MIT
// The Node side of `zig build interop-jwt-client`; see tools/interop_client.zig.
// Reads /w/in.json, prints one JSON object. Runs without a network.
import { readFileSync } from 'node:fs';
import * as oauth from '/w/oauth4webapi/package/build/index.js';
import * as dpop from '/w/dpop/package/build/index.js';

const input = JSON.parse(readFileSync('/w/in.json', 'utf8'));
const as = { issuer: input.issuer, jwks_uri: 'https://as.example/jwks' };
const jwks = async () => new Response(JSON.stringify(input.jwks), { headers: { 'content-type': 'application/json' } });

const verdicts = [];
for (const c of input.cases) {
  try {
    const headers = new Headers();
    for (const [name, value] of c.headers) headers.append(name, value);
    const request = new Request(c.url, { method: c.method, headers });
    await oauth.validateJwtAccessToken(as, request, input.audience, {
      [oauth.customFetch]: jwks,
      signingAlgorithms: undefined,
    });
    verdicts.push({ id: c.id, ok: true, error: '' });
  } catch (e) {
    verdicts.push({ id: c.id, ok: false, error: `${e.name}: ${e.message}` });
  }
}

const minted = [];
for (const m of input.mint) {
  try {
    const pair = await dpop.generateKeyPair(m.alg);
    const proof = await dpop.generateProof(pair, m.url, m.method, m.nonce ?? undefined, m.access_token ?? undefined);
    minted.push({ alg: m.alg, jkt: await dpop.calculateThumbprint(pair.publicKey), proof, error: '' });
  } catch (e) {
    minted.push({ alg: m.alg, jkt: '', proof: '', error: `${e.name}: ${e.message}` });
  }
}
console.log(JSON.stringify({ node: process.version, verdicts, minted }));
