# `matrix-crypto` — changelog

Newest first. See the root [`CHANGELOG.md`](../../CHANGELOG.md) for which
release tag each entry shipped in, and `CONVENTIONS.md` §8 for the policy.

## Unreleased

- **2026-12-23** — **SECURITY:** every table of the machine keyed by user, device, room or
  session ids is hashed under a secret key (`keyedhash`). Before, the fixed hash of `std` let a
  homeserver, or members of a room, choose ids that share one probe chain (ids computed in
  advance, valid user ids among them): 10 000 such ids cost about 0.6 s in one table where
  random ones cost 2 ms, and a step holds several. New dependency `keyedhash`; no API change.
- **2026-12-14** — From a review of the room keys for who is invited. **Breaking:**
  `importKeyBundle` takes `now_ms`, and an invitation accepted more than a day ago lets no
  bundle in. **Behaviour:** when too many bundles wait, those of strangers go first; an
  import of many room keys takes time in proportion to their number; a store that says it
  was never written to, but was, is `error.CorruptStore`. `prepareRoom` is measured: 4 to
  5 µs a member.
- **2026-12-14** — Room keys for somebody who is invited (spec v1.19, "Sharing keys between
  users"). **New:** `makeKeyBundle`, `shareKeyBundle`, `expectKeyBundle`, `keyBundles`,
  `importKeyBundle`, `forgetKeyBundle`; `ToDevice.key_bundle`; `Decrypted.given_by` with
  `Source.bundle`, for messages read with a key that the inviter gave. **Behaviour:** a
  room key is shareable only if everybody who gave it as their own key allows that; Olm
  sessions with devices that no list of the server names are limited to 1 000, the
  oldest goes first.
- **2026-12-13** — No change for callers: the mutation audit of the whole module is closed,
  and the private keys that one device gives another are measured with ctgrind too.
- **2026-12-13** — A device that has lost its Olm key while a one-time key of it was asked
  for is no longer asked about again and again.
- **2026-12-13** — A stored verification that lacks what its step needs, and stored
  messages or user lists that do not fit together, are `error.CorruptStore`; calls about
  them made the program panic. `tools/live.sh` runs two machines and one of
  matrix-sdk-crypto against a homeserver.
- **2026-12-13** — Files and sealed stores. **New:** `attachment` (`encrypt`, `decrypt`,
  `Encryptor`, `Decryptor`, `File`), the encryption of files for encrypted rooms;
  `SealedStore`, which encrypts the values of another `Store` with the caller's key.
- **2026-12-13** — From a review of verification with codes and in rooms. **Behaviour:** when
  both sides have scanned the other's code, both are `done` at once (with
  matrix-sdk-crypto neither was); two requests in a room under one event id are kept
  apart; one request of ours stays one verification when the server shows it under one
  event id and answers with another; what others make us refuse leaves 32 messages at most
  for a server that does not take them; ids that are not UTF-8 are refused.
- **2026-12-13** — The backup of room keys and key files. **New:** `createBackup`, `useBackup`,
  `stopBackup`, `backup`, `importBackup`, `exportRoomKeys`, `importRoomKeys`,
  `request.backupPath`; requests of the kinds `backup_version` and `backup_keys`.
  **Behaviour:** a backup key that another device sends is refused when it does not open
  the backup in use; without a backup in use it has to be a key.
- **2026-12-13** — Verification with QR codes and in rooms. **New:** `verificationCode`,
  `scanVerificationCode` (both off until `shows_codes`, `scans_codes` are set);
  `requestRoomVerification`, `receiveRoomVerification`, `Completed.verification`;
  requests of the kind `room_message` with `Request.room` and `Request.encrypted`.
  **Changed:** `confirmSas` is `confirmVerification`; `Verification` has `room`, and its
  state has `confirm_scan` and `scanned`; `ready` and `asked` carry the methods both
  sides know (`VerificationMethods`) instead of `asked.sas`.
- **2026-12-13** — From a review. **Memory:** events of a `/sync` no longer cost a
  multiple of what is stored: 1 000 tiny `m.key.verification.cancel` took 1 GB.
  **API:** `requestRoomKey` and `requestMissingSecrets` take `now_ms`; `requestRoomKey`
  can return `error.TooManyRequests` (64 open questions in a room, 512 in all, the
  oldest gives way after an hour); `Verification.State.done.user` can be
  `.other_identity`: the verified device vouched for another identity than the server
  shows. **Behaviour:** a message from an unknown device does not shorten the wait
  before the next `/keys/query`; 25 Olm sessions at most under one curve25519 key;
  a followed user can ask for a verification when strangers hold all places; calls
  about verifications that are refused still end what took too long.
- **2026-12-13** — A store whose generation is 2^47 or more is `error.CorruptStore` in
  `open`; the next request made the program panic. Two fuzz harnesses, which found it
  (and the memory error in matrix-json's `decodeBase64`). `Store`'s parameter `key` is
  `name`.
- **2026-12-13** — **NO CONSUMER-VISIBLE CHANGE:** constant-time evidence for the
  verification by emoji, with its ephemeral and shared secrets tainted.
- **2026-12-13** — Verification of devices and users by emoji or numbers over to-device
  messages: `requestVerification`, `acceptVerification`, `startSas`, `confirmSas`,
  `cancelVerification`, `verification`, `verifications`, and `ToDevice.verification`. It
  goes on after a restart, and keys that change meanwhile are not verified. `m.key.verification.*`
  events are no longer `ToDevice.plaintext` or `.decrypted`.
- **2026-12-13** — **NO CONSUMER-VISIBLE CHANGE:** `prepareRoom` says which users are its
  `members`: not the invited ones when the history visibility is `joined`. More on what
  `Decrypted` and `Device.verified` do not say.
- **2026-12-13** — What `setLocalTrust` decided holds also when the server leaves the device
  out of an answer and lists it again.
- **2026-12-13** — Olm sessions belong to a device (user and both keys), not to a curve25519
  key: a room member who listed the key of another user's device took over the writing to it,
  and could push its sessions out. Of the one-time keys a server offers for a device at
  most three are verified. The keys of the store changed their form.
- **2026-12-13** — `requestRoomKey`, `requestMissingSecrets`, `secret`, `setSecret`: room
  keys and secrets between the user's devices; those of others are answered
  (`ToDevice.request`, `.secret`, two more `ToDevice.Reason`). A message opened with a key
  that names no sender cannot be shown twice under two senders.
- **2026-12-13** — New cross-signing keys that the server may already have are not replaced by
  others: a second `bootstrapCrossSigning(.reset)` offers the same ones, and refused ones go
  when the server shows that it does not have them. `forgetMasterKey` is
  `error.KeysWaiting` while some wait.
- **2026-12-13** — `bootstrapCrossSigning` draws the keys with `std.Io.randomSecure` and
  fails with `error.EntropyUnavailable` or `error.Canceled` instead of making weak ones.
- **2026-12-13** — Cross-signing keys of our own user: `bootstrapCrossSigning`,
  `importCrossSigning`, `exportCrossSigning`, `crossSigningStatus`, `forgetMasterKey`,
  `verifyUser`, `verifyDevice`. `outgoing` has two more kinds of request,
  `signing_keys_upload` and `signatures_upload`.
- **2026-12-13** — **NO CONSUMER-VISIBLE CHANGE:** constant-time measurement (ctgrind) of the
  account, Olm and room keys; signatures and encrypted messages are marked public for it.
- **2026-12-13** — A room whose message limit was raised goes on with the session it has;
  the settings of the last `prepareRoom` decide, not those the session was made with.
- **2026-12-12** — `prepareRoom`, `encrypt`, `discardRoomKey`: the room's key goes
  to the members' devices, is replaced when it has to be, and nobody is left out
  without a word (`Prepared.left_out`, `Prepared.blocked`).
- **2026-12-12** — `decrypt` for room events, room keys from `m.room_key`
  (`ToDevice.room_key`), `withheld`. The keys of the store changed their form.
- **2026-12-12** — Olm: `receiveSync` returns `SyncResult` with every to-device
  event decrypted and checked; `sendToDevice`, `/keys/claim`, new sessions in
  place of broken ones. `failed` takes the reason and no time.
- **2026-12-12** — `trackUsers`, `/keys/query`, `device`, `devices`,
  `identity`, `setLocalTrust`, `pin`, `withdrawVerification`: whose devices are
  known and how far they are trusted. `completed` returns `Completed`: what
  changed and which keys were refused.
- **2026-12-12** — New module, first part: the store interface with an
  in-memory store, the device account, and the upload of device, one-time and
  fallback keys. Checked against matrix-sdk-crypto 0.20.
