# matrix-crypto

End-to-end encryption for a [Matrix](https://spec.matrix.org/) client, as a
state machine that does no I/O: the equivalent of matrix-rust-sdk's
`OlmMachine`. It takes what `/sync` and the key requests returned, says what to
send, and keeps everything in a store the caller supplies. Works with
`matrix-client` or any other client-server API client.

Status: gap. Model-after: matrix-rust-sdk (`matrix-sdk-crypto` 0.20).

```zig
const matrix_crypto = @import("matrix-crypto");

var machine: matrix_crypto.Machine = undefined;
try machine.open(gpa, io, now_ms, store, .{ .user = "@alice:example.org", .device = device_id });
defer machine.deinit();
```

`io` is used for randomness only. `now_ms` is the Unix time in milliseconds.
Results are allocated in the `arena` of the call; decrypted text and secrets
land there, so put `wipealloc` under it.

## The loop

1. Start `/sync` from `machine.nextBatch()`, not from a token of your own: the
   server deletes to-device events once a sync starts after them.
2. Pass the response to `receiveSync`. After an error nothing of it happened:
   pass it again. Parse responses with a limit on nesting (`matrix_json.parse` has
   one): the machine walks the values it is given. Limit their size too: parsed
   JSON takes many times the memory of its text.
3. `SyncResult.to_device` says what became of each to-device event. Handle your
   own event types at once: nobody has them a second time.
4. Send every request of `outgoing` (`method`, `target`, `body`, with the access
   token) and call `completed` with the answer, or `failed`. Requests repeat,
   with the same id, until one of the two is called.
5. Look at what `completed` returns. `Completed.refused` names what the server
   said that cannot be right, and what it did not take: nothing else tells that it
   lists this device with other keys than its own, or shows a known device with a
   new key. Show at least what concerns your own user. `Completed.changed_users`
   are those whose devices or identity are not what they were: read them again for
   what is on the screen.

## Other people's devices

`trackUsers` names the members of encrypted rooms; from then on `outgoing` asks
for their devices whenever `/sync` says they changed. `device`, `devices` and
`identity` show what is known and how far it is trusted. When
`identity(user).pin_violation` or `.verification_violation` is set, somebody made
a new identity for that user: show it, then `pin` (no verification wanted) or
`withdrawVerification` (the user was verified, and no longer has to be) when your
user accepts it; verifying the user again ends both.

`setLocalTrust` is your user's word about one device, on this device only:
`.blacklisted` gets no keys from us, `.verified` and `.ignored` get them whatever
else is known. `verifyUser` and `verifyDevice` are for keys that were compared in
another way than with the verification below, for example read aloud.

## Reading rooms

`decrypt` takes an `m.room.encrypted` event as the server sent it. Show the text
together with `Decrypted.trust`; `.require = .cross_signed` refuses senders whose
device is not signed by its owner. It does not refuse a sender whose identity
changed: `trust` is `verification_violation` if your user had verified it, and
`identity(user).pin_violation` tells the rest. On `error.MissingRoomKey` keep the event and
try again when `receiveSync` reports a `room_key` for its session; `withheld` may
say why there is none.

## Keys from your user's other devices

When `decrypt` has no key, `requestRoomKey` asks the other devices; the key comes
as a `ToDevice.room_key`. `error.TooManyRequests` means that many questions are open
already: leave the message unread, and ask again when your user looks at it later. After this device was verified, `requestMissingSecrets`
asks for the cross-signing keys and the key of the backup (`ToDevice.secret`, then
`secret` returns it). The other way round the machine answers by itself, but only
devices that your user's verified identity signed. `ToDevice.request` with
`.unverified_device` is a good moment to offer verification: the request is
answered after it.

## Verification

Two people, or one person with two devices, compare seven emoji or three numbers:

```zig
const id = try machine.requestVerification(io, now_ms, user, null); // or one device
// Then, whenever `SyncResult.to_device` has a `.verification`, or after a restart
// for each of `machine.verifications(arena)`:
switch (v.state) {
    .asked => |q| {}, // ask: "verify with v.user?" → acceptVerification or cancelVerification
    .ready => |ways| {}, // ways.sas: startSas; ways.show_code, ways.scan_code: see below
    .compare => |s| {}, // show s.emoji or s.decimals → confirmVerification, or cancelVerification(…, .mismatched_sas)
    .done => |d| {}, // d.device, d.user: what is verified now; warn when d.user is .other_identity
    .cancelled => |c| {}, // c.code; `m.key_mismatch` and `m.mismatched_sas` deserve a warning
    .confirm_scan => {}, // ask: "does the other device say that it worked?" → confirmVerification or cancelVerification
    .scanned => {}, // the code was right: show that, the other user is asked about it
    .requested, .exchanging, .confirmed => {}, // wait
}
```

Send what `outgoing` has after each step, and call it now and then while one is
open: it ends what takes longer than ten minutes. `asked.device_known` is false
for users you do not follow: `trackUsers`, send `outgoing`, then accept.

`.other_identity` is the only sign of a server that shows a false identity: the
device that was just verified says that its user has another one. For your own user
it means that this device was given a false one of yourself.

Show with every question which user and which device it is about (`v.user`,
`v.device`). A request that came unencrypted proves nothing about its sender
until the strings match. A question that timed out leaves `verifications`
without an event: a dialog that is open reads the state again.

**QR codes.** Set `machine.shows_codes` and `machine.scans_codes` to what the client
can do. With `ways.show_code`, draw what `verificationCode` returns as one segment
in byte mode (the module `qr` does); with `ways.scan_code`, give what the camera
saw to `scanVerificationCode`, and look at the state afterwards: a wrong key in the
code is no error but a cancelled verification. Offer all ways at
once; one of the two users picks. The answer to `.confirm_scan` is what verifies
the other side, so let the user look before the button can be pressed.

**In a room.** `requestRoomVerification` asks another user in a room that you share.
Give every event of a room whose type begins with `m.key.verification.` or whose
`msgtype` is `m.key.verification.request` to `receiveRoomVerification`, decrypted if
it was encrypted, your own user's too. Requests of the kind `room_message` have
`Request.room`: in an encrypted room `prepareRoom`, `encrypt` the `body` and send
`Request.encrypted(arena, content)` in its place. `Completed.verification` is the
verification that has just begun.

Verify a new device with an old one of the same user, and it gets the user's
cross-signing keys and the key of the backup by itself.

## Writing to rooms

Before each message call `prepareRoom` with everybody who may read the room,
until it says `.ready`, then `encrypt`. That is the joined members and, unless the
room's history visibility is `joined`, the invited ones; the machine cannot tell
them apart:

```zig
while (true) {
    // members: joined, and invited unless settings.history_visibility is .joined
    const p = try machine.prepareRoom(arena, io, now_ms, room, members, settings);
    switch (p.state) {
        .ready => break,
        .send_outgoing => {}, // send all of machine.outgoing(), report the answers
        .blocked => return askUser(p.blocked),
    }
}
const content = try machine.encrypt(arena, now_ms, room, "m.room.message", message);
```

- `Prepared.left_out` names every device that will not be able to read the
  message, with the reason. A device or server that does not answer holds
  nobody up; it is tried again later.
- `error.RoomNotReady` from `encrypt`: somebody's devices changed, or the key is
  used up. Call `prepareRoom` again.
- By default only devices their owner has signed get the key, and a member whose
  identity changed blocks the room until your user accepts it (`pin`).
  `.recipients = .all_devices, .ignore_pin_violations = true` is what
  matrix-rust-sdk does by default.
- `rotation_period_ms`, `rotation_period_msgs` and the history visibility come
  from the room's state. When somebody leaves, the next `prepareRoom` makes a new
  session. Somebody who was invited and left between two calls is seen only by
  you: call `discardRoomKey`.

- In a room with thousands of members `prepareRoom` takes milliseconds. It is enough
  to call it when the members or the settings change and when `encrypt` says
  `error.RoomNotReady`.

`example/main.zig` is a whole conversation.

## Inviting somebody who may read what was written before

```zig
// Before the invitation, if the history visibility is .shared or .world_readable.
var file: matrix_crypto.attachment.File = undefined;
defer file.wipe();
if (try machine.makeKeyBundle(arena, io, room, user, &file)) |bundle| {
    const url = try upload(bundle.data); // the media repository, application/octet-stream
    while (true) {
        const s = try machine.shareKeyBundle(arena, io, room, user, url, &file, .{});
        // Send all of machine.outgoing(), report the answers.
        if (s.state != .send_outgoing) break; // .blocked: s.blocked says why
    }
}
// Now invite them.

// The other side, when its user accepts an invitation:
try machine.expectKeyBundle(now_ms, room, inviter);
// and then, also after each receiveSync:
for (try machine.keyBundles(arena, now_ms)) |b| if (b.state == .ready) {
    const got = try machine.importKeyBundle(arena, io, now_ms, b.room, try download(b.url));
    // got.keys: these sessions can be read now, try their events again.
};
```

The keys are worth what the inviter's word is worth: show `Decrypted.given_by` with
messages that were read with them. The file can be large, put a limit on the download.


## The backup of room keys

A new device can read old messages only with their keys. The backup on the server
has them, encrypted to a key that only your user has.

```zig
// At the start, and whenever machine.backup(arena) is null: what
// GET /_matrix/client/v3/room_keys/version answers, if it is not 404.
machine.useBackup(io, info, null) catch |err| switch (err) {
    // Not signed by a device of the user that is known to be right. With the private
    // key (from secret storage, `matrix-backup`) it can be used all the same.
    error.UntrustedBackup => return askForRecoveryKey(),
    else => |e| return e,
};
// No backup yet: try machine.createBackup(io). When `outgoing` is empty, put
// machine.secret(arena, "m.megolm_backup.v1") into secret storage.

const b = (try machine.backup(arena)).?; // b.waiting: keys that are not there yet
if (b.readable) {
    const path = try matrix_crypto.request.backupPath(arena, b.version, .{ .room = room });
    const got = try machine.importBackup(arena, io, .{ .room = room }, try get(path));
    // got.keys: these sessions can be read now, try their events again.
}
```

`outgoing` has the requests that keep the backup complete. If `readable` is false, the
private key is missing here: `requestMissingSecrets` asks your user's other devices.
A server can write entries of its own into a backup, so messages read with a restored
key have the trust `unknown_device`.

`exportRoomKeys` and `importRoomKeys` are the same for a file under a passphrase.
Both derive a key from it for a good part of a second: not in the thread that draws.

## Files

In an encrypted room a file goes to the media repository encrypted, and its key into
the event. This needs no machine:

```zig
var file: matrix_crypto.attachment.File = undefined;
defer file.wipe();
try matrix_crypto.attachment.encrypt(&file, io, data); // in its place
const url = try upload(data); // mxc://…
const content = try file.content(arena, url); // the member `file` of the m.room.message

// And back, with the member `file` of a decrypted event:
try file.parse(content);
try matrix_crypto.attachment.decrypt(&file, data); // error.WrongHash: not the file that was sent
```

`Encryptor` and `Decryptor` do the same in pieces. What a `Decryptor` gives is not
checked before its `finish`: write it where nothing reads it until then. Give a
thumbnail a key of its own.

## The store

`Store` is three functions over an ordered key/value store; `commit` has to be
atomic and, when asked for `.durable`, on stable storage when it returns. Values
hold private keys. One machine at a time may use a store: a second one gets
`error.Conflict` instead of using a key twice.

⚠ **Never restore an old copy of a store.** The machine would encrypt with keys
it already used. A lost store means a new device.

`SealedStore` goes around a store and encrypts the values with a key of 32 bytes
that you keep elsewhere, for instance in the keyring of the system. Names (users,
rooms, devices) stay readable.

`MemoryStore` is for tests and for clients that log out when they end.

## Verification

`scripts/modtest matrix-crypto`. Conversations recorded with matrix-sdk-crypto as
the other client (`tools/sdk/`), replayed without it. See [SPEC.md](SPEC.md).

Provenance: clean-room from the Matrix specification; see [NOTICE](NOTICE).
