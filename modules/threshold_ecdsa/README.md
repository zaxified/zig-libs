# threshold_ecdsa

Pure-Zig threshold ECDSA over secp256k1 (`t`-of-`n`): CGGMP24 exactly as the Rust crate
`cggmp24` 0.7.0 (LFDT-Lockness/cggmp21) builds it — dealer-free key generation, Paillier /
ring-Pedersen aux info, presigning and signing with a one-round online phase, BIP-32 / SLIP-10
non-hardened derivation — byte for byte against that crate in both directions (Zig parties
accept the crate's runs and reproduce their outputs; the crate accepts Zig runs, key shares
and signatures). Plus key maintenance: share refresh and redistribution to a new committee.
The output is a standard secp256k1 ECDSA signature. Consumer: MPC custody (an ECDSA key whose
signing authority is split across `t`-of-`n` parties, none of whom ever holds the whole key).
Not independently audited.

| What | Status |
|---|---|
| `keygen`, `aux_info`, `signing`, `hd` — the protocols | byte-exact against cggmp24 0.7.0 (oracle `tools/cggmp24/`, both directions) |
| `spof` — trusted dealer (key import), `reconstructSecretKey` (key export) | byte-exact against the crate's `spof` feature; a **single point of failure** by design |
| `presignature_store`, `codec`, `interop`, `sim` | persistence, this module's binary wire format, the crate's serde JSON, an in-process driver |
| `refresh.shares` — threshold share refresh | byte-exact against `cggmp24-key-refresh` 0.7.0-alpha.4 at a pinned commit; **upstream work in progress** ("Do not use it in production") |
| `refresh.Party` — new shares **and** new aux info, same committee | **our own composition** of `refresh.shares` and `aux_info` (fresh primes), refusing reused moduli, with a confirmation round |
| `reshare.feldman.Dealer` / `Receiver` — `(t, n)` → `(t', n')` | **our own composition**: Desmedt–Jajodia redistribution with Feldman commitments |
| `reshare.Party` — resharing with aux info and a confirmation round | **our own composition**, shaped like tss-lib's resharing |

Every protocol is caller-driven: one party object per run, one function per round, received
messages as slices indexed by party (by signer position in signing), no I/O, no threads, the
caller's allocator. A failed check returns the abort reason with `blame` naming the failing
parties, and an abort is final: the party wipes its secrets, goes to `Stage.failed` and answers
every further call with `error.WrongStage`. (`InvalidInput`, `WrongStage` and `OutOfMemory` are not
aborts: correct the call and repeat it.)

- **Model after:** LFDT-Lockness `cggmp24` 0.7.0 (CGGMP24, IACR ePrint 2021/060), byte for byte;
  share refresh after the upstream-WIP `cggmp24-key-refresh`; resharing after Desmedt–Jajodia
  (1997) / Wong–Wang–Wing (2002), structured like bnb-chain/tss-lib's resharing.
- **Platform:** any. **Role:** util. **Concurrency:** single owner (one party object per caller).
- **Deps:** `montint` (constant-time Montgomery arithmetic under the 3072-bit Paillier and
  ring-Pedersen moduli), `jsontext` (the member bound on a peer's JSON).

## API

```zig
const tecdsa = @import("threshold_ecdsa");

// Aux info needs four 1536-bit safe primes per party: minutes of CPU, so pregenerate them.
var primes: tecdsa.aux_info.Primes = undefined;
tecdsa.aux_info.Primes.generate(random, &primes); // random: a CSPRNG-backed std.Random

// One process per party (party i of n). Aux info and keygen are separate protocols, as in the
// crate; each round's messages go to every party (or, for unicasts, to one).
var aux: tecdsa.aux_info.Party = undefined;
try tecdsa.aux_info.Party.init(allocator, i, n, "aux sid", &primes, random, &aux);
defer aux.deinit();
primes.wipe();
broadcast(aux.round1());
const echo = try aux.echo(round1_from_all);
const decommitment = try aux.round2(echoes_from_all);       // broadcast
try aux.round3(decommitments_from_all, random, &round3_out); // p2p, one per peer
var my_aux: tecdsa.AuxInfo = undefined;
try aux.finish(round3_to_me, &my_aux);

var kg: tecdsa.keygen.Party = undefined;
try tecdsa.keygen.Party.init(allocator, i, t, n, "keygen sid", random, &kg); // initWith: hd wallet
defer kg.deinit();
// round1 → echo → round2 (broadcast + secret unicasts σ_ij) → round3 → finish
var share: tecdsa.CoreKeyShare = undefined;
try kg.finish(round3_from_all, &share);

// Signing: t signers; `presign` makes a presignature (one per message, ever) and
// `issuePartialSignature` + `combine` sign once the message is known, or round4 + finishSign
// sign in one go. `tecdsa.sim.Sim` runs every party in one process (tests, examples).
const data = tecdsa.DataToSign.digest("message to sign"); // the library hashes the message
const sig: tecdsa.Signature = ...;
const ok = tecdsa.verify(&share.shared_public_key, .{ .data = data }, &sig);
```

### Never use a nonce or a presignature twice

A presignature used for two messages, or two sessions with the same `k`, give away the key share. The
module consumes what it holds; the rest is the caller's:

1. Give every `Signer.init` fresh randomness from a CSPRNG. A generator restored from a snapshot, copied
   into a forked process or seeded with the same value repeats `k` and γ, and nothing can detect it.
2. Use a new `sid` for every session, the same at all its parties. After an abort start again with a new
   `Signer` and a new `sid`; the old one refuses to go on.
3. Never copy a `Signer` or a `Presignature` (they are plain structs): pass pointers. A copy taken before
   use is a second, unused presignature.
4. Sign with a presignature only through `issuePartialSignature`: it wipes the presignature and marks it
   used on every path, errors included, and a second call is `error.PresignatureUsed`. `round4` does the
   same with the one inside the signer.
5. To keep presignatures use `presignature_store.PresignaturePool`, which hands each out once. With
   `dangerousToBytes` / `dangerousFromBytes` alone, delete the record durably BEFORE signing with it, and
   never restore a store from a backup.
6. All `t` signers must use the presignature of the same session, for the same message. If they disagree,
   throw it away; never "try the other message" with it.
7. After a refresh or a resharing discard every older presignature (`presignature_store.keyEpoch`).

`example/main.zig` turns a 2-of-3 committee into a 3-of-5 one with `sim` and `reshare.feldman`.

As in cggmp24 0.7.0, a presignature signs only a `DataToSign` (`DataToSign.digest(message)`),
never a raw or externally computed hash; full signing also takes a `PrehashedDataToSign`
(`AnyDataToSign`). HD wallets work as the crate's `hd-wallet` feature, chosen at run time:
`keygen.KeygenOptions.hd_wallet = .on` adds a jointly generated chain code to the key share,
`signing.SignOptions.derivation_path` signs for the non-hardened child key at that path
(`CoreKeyShare.deriveChildPublicKey` gives the key to verify under). `spof.TrustedDealer` deals
key shares (and aux info, from `Primes`) out of one secret key and `spof.reconstructSecretKey`
recombines it: both put the whole key in one place. `presignature_store` persists
presignatures (`dangerousToBytes` consumes the in-memory one; `dangerousFromBytes` refuses a
record of another key, signer, signer set, path or key epoch, and a damaged one;
`PresignaturePool` over a caller's `PresignatureStore` hands each out once — a store you write
must make `take` atomic and must never be restored from a backup). `codec` is this module's
strict, versioned binary encoding of every message, the presignature public data and the key
material (secrets only through `encodeSecret` / `decodeSecret`), each kind with a documented
maximum length. `interop` writes and reads the crate's own serde JSON, for sessions with Rust
parties and for moving key shares between the two implementations.

## Full refresh

```zig
// Party i: its current key share and aux info, and FRESH primes (Primes.generate; make them
// ahead of time). `random` is a CSPRNG.
var p: tecdsa.refresh.Party = undefined;
try tecdsa.refresh.Party.init(allocator, &share, &aux, &fresh_primes, sid, random, &p);
defer p.deinit();
broadcast(p.round1());
const echo = try p.echo(round1_from_all);            // broadcast
const decommit = try p.round2(echoes_from_all);       // broadcast
try p.round3(decommits_from_all, random, &proofs, &unis, &aux_msgs); // proofs: broadcast; unis, aux_msgs: p2p
var new_share: tecdsa.CoreKeyShare = undefined;
var new_aux: tecdsa.AuxInfo = undefined;
const mine = try p.finish(proofs_from_all, unis_to_me, aux_msgs_to_me, random, &new_share, &new_aux);
// on error: p.failed_part, p.blame name the part and the parties; keep the old share

// 1. write new_share, new_aux and `mine` to durable storage, BESIDE the old share
// 2. only then broadcast `mine`
// 3. until this succeeds neither erase the old share nor sign with the new one
try p.confirm(confirmations_from_all); // []const ?Confirmation, null = not arrived
// 4. .done: erase the old share; keep the confirmations for whoever asks for them
```

`ConfirmationMissing` and `ConfirmationMismatch` are not aborts: call `confirm` again with a fuller
set. A confirmation proves that its sender holds its new share, so a copy passed on by any other
party is as good. After a restart `refresh.checkConfirmations` gives the same verdict from the
persisted records. Until `.done` both shares exist, so set a deadline; when it passes, forward
confirmations, or repeat the refresh once every party has said that it is not `.done` (SPEC § "Full
refresh").

While it runs nothing else may use the key; afterwards treat presignatures of the old shares as
void — with `presignature_store`, bind presignatures to `keyEpoch(new_share)`.
`refresh.shares.Party` is the share part alone (no new aux info, no confirmation).

## Resharing

`reshare.Party` runs every process of a resharing: an old dealer, a new party, or both.
`init(allocator, &params, sid, old_share_or_null, seat_or_null, random, &x)`, then `round1`
(dealers deal: a broadcast `Dealing` and one confidential `DealtShare` per new party), the new
committee's aux rounds (`echo`, `round2`, `round3`), `finish` (new parties get a `Confirmation`),
`confirm` (every process) and `takeKeyShare` (new parties). A new party writes `x.held()` and its
confirmation to durable storage before it sends the confirmation. Old parties erase their shares
only when `confirm` reaches `.done` (all `n'` confirmations verify). `ConfirmationMissing` and
`ConfirmationMismatch` wipe nothing: ask the others for their copy and call `confirm` again (a
malicious member can send a bent one to you alone). Never treat a timeout as final.
`Dealing` / `DealtShare` carry a digest of `sid` and the parameters: one of another run is
`WrongSession`, which names the slot, not a culprit (anyone can replay an old dealing), and can be
retried. `sid` must be unique per run. While it runs nothing else may use the key; afterwards bind
presignatures to `presignature_store.keyEpoch(new_share)`. Wipe your `Primes` after `init`.
`reshare.feldman.Dealer` / `Receiver` are the share layer alone.

Old shares are not revoked by resharing: `t` old shares still interpolate to the key among
themselves, so old holders must erase them. What you get is the proactive guarantee.

## Not provided

Identifiable abort in signing (not in the crate either), hardened derivation (no party holds
the secret key), the n-out-of-n variants of keygen and refresh (`CoreKeyShare` is threshold
only), the crate's opt-out of reliable broadcast, and a transport. No independent
cryptographic audit. See `SPEC.md` "What is deliberately not done" and "Backlog / deferred".

## Provenance

Ported from the crates `cggmp24` 0.7.0, `paillier-zk` 0.7.0, `udigest`, `rand_hash` and the
unpublished `cggmp24-key-refresh` (LFDT-Lockness/cggmp21, MIT OR Apache-2.0); resharing written
from Desmedt–Jajodia (1997) and Wong–Wang–Wing (2002). Test fixtures are written by
`tools/cggmp24/` driving those crates. The detail lives in [`NOTICE`](NOTICE) beside this file.
