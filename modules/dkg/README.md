# dkg

Key maintenance for [`threshold_ecdsa`](../threshold_ecdsa)`.cggmp24` keys over secp256k1:
refresh a committee's shares and aux info, or hand a key to a new committee, keeping the
public key and never assembling the secret.

Dealer-free key **generation** is not here: it is `threshold_ecdsa.cggmp24.keygen` +
`threshold_ecdsa.cggmp24.aux_info`. This module's earlier GJKR DKG and its drivers for the old
GG18/GG20 layer were removed on 2026-12-06 (see `CHANGELOG.md`).

| What | Status |
|---|---|
| `share_refresh` — threshold share refresh | byte-exact against the crate `cggmp24-key-refresh` 0.7.0-alpha.4 at a pinned commit; **upstream work in progress** ("Do not use it in production") |
| `EcdsaRefresh` — new shares **and** new aux info, same committee | **our own composition** of `share_refresh` and `cggmp24.aux_info` (fresh primes), refusing reused moduli |
| `ReshareDealer` / `ReshareReceiver` — `(t, n)` → `(t', n')` | **our own composition**: Desmedt–Jajodia redistribution with Feldman commitments |
| `EcdsaReshare` — resharing with aux info and a confirmation round | **our own composition**, shaped like tss-lib's resharing |

Every driver is caller-driven like the cggmp24 layer: one function per round, received messages
as slices indexed by party, a failed check returns the abort reason with the blamed parties, and
an abort is final.

## Full refresh

```zig
const dkg = @import("dkg");

// Party i: its current key share and aux info, and FRESH primes (cggmp24.aux_info.Primes.generate,
// minutes; make them ahead of time). `random` is a CSPRNG.
var p: dkg.EcdsaRefresh = undefined;
try dkg.EcdsaRefresh.init(allocator, &share, &aux, &fresh_primes, sid, random, &p);
defer p.deinit();
broadcast(p.round1());
const echo = try p.echo(round1_from_all);            // broadcast
const decommit = try p.round2(echoes_from_all);       // broadcast
try p.round3(decommits_from_all, random, &proofs, &unis, &aux_msgs); // proofs: broadcast; unis, aux_msgs: p2p
var new_share: cggmp24.protocol.CoreKeyShare = undefined;
var new_aux: cggmp24.protocol.AuxInfo = undefined;
_ = try p.finish(proofs_from_all, unis_to_me, aux_msgs_to_me, &new_share, &new_aux);
// on error: p.failed_part, p.blame name the part and the parties; keep the old share
```

While it runs nothing else may use the key; afterwards erase the old share and aux info, and
treat presignatures of the old shares as void — with `cggmp24.presignature_store`, bind
presignatures to `keyEpoch(new_share)`.

## Resharing

`EcdsaReshare` runs every process of a resharing: an old dealer, a new party, or both.
`init(allocator, &params, sid, old_share_or_null, seat_or_null, random, &x)`, then `round1`
(dealers deal: a broadcast `Dealing` and one confidential `DealtShare` per new party), the new
committee's aux rounds (`echo`, `round2`, `round3`), `finish` (new parties broadcast a
`Confirmation`), `confirm` (every process) and `takeKeyShare` (new parties). Old parties erase
their shares only when `confirm` reaches `.done` (all `n'` confirmations equal); a confirmation
not yet arrived is `ConfirmationMissing` — call `confirm` again, never treat a timeout as final.
`Dealing` / `DealtShare` carry no session id: the transport authenticates senders and binds
messages to the session. While it runs nothing else may use the key; afterwards bind
presignatures to `presignature_store.keyEpoch(new_share)`. Wipe your `Primes` after `init`. `ReshareDealer` / `ReshareReceiver` are the share layer alone;
`example/main.zig` uses them to turn a 2-of-3 committee into a 3-of-5 one.

Old shares are not revoked by resharing: `t` old shares still interpolate to the key among
themselves, so old holders must erase them. What you get is the proactive guarantee.

## Provenance

`share_refresh` follows the crate `cggmp24-key-refresh` (LFDT-Lockness/cggmp21, MIT OR
Apache-2.0); resharing is written from Desmedt–Jajodia (1997) and Wong–Wang–Wing (2002). The
detail lives in [`NOTICE`](NOTICE) beside this file — a provenance note, carrying no condition.
