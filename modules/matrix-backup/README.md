# matrix-backup

How a [Matrix](https://spec.matrix.org/) user's encryption keys survive a lost
device: secret storage (the "recovery key" or passphrase), the server-side
backup of room keys, and the file that "export room keys" writes. Builds on
`matrix-json`.

Status: gap. Model-after: matrix-rust-sdk (`matrix-sdk-crypto`'s secret storage,
backup keys and key export) and [vodozemac](https://github.com/matrix-org/vodozemac)
(`pk_encryption`).

```zig
const matrix_backup = @import("matrix-backup");
```

## Opening what the server stores

```zig
// `description`: account data `m.secret_storage.key.<key ID>`.
var key: matrix_backup.secret_storage.Key = undefined;
const check = try matrix_backup.secret_storage.Key.unlock(description, what_the_user_typed, .{}, &key);
defer key.deinit();

// `encrypted`: account data `m.megolm_backup.v1`, member `encrypted.<key ID>`.
const secret = try key.open(gpa, "m.megolm_backup.v1", encrypted);
```

`unlock` takes the recovery key or the passphrase. `.unconfirmed` means that the
description has nothing to check the input against: open secrets with such a key,
encrypt none. A secret is the base64 of 32 bytes; for the backup:

```zig
var backup_key: matrix_backup.backup.DecryptionKey = undefined;
backup_key.init(&secret_bytes);
defer backup_key.deinit();
if (!backup_key.matches(auth_data)) return error.AnotherBackup;
const room_key = try backup_key.open(gpa, session_data); // JSON text
```

⚠ **A backup entry is not authenticated.** The server can make one or change
one; the format's MAC covers nothing. Mark restored room keys as of unknown
origin, and let the server see no difference between an entry that opens and
one that does not.

## Setting it up

```zig
matrix_backup.secret_storage.Key.generate(io, &key); // or .fromPassphrase
const description = try key.describe(arena, io);
matrix_backup.recovery_key.encode(&key.bytes, &text); // "EsTc LW2K PGiF …"
const encrypted = try key.seal(arena, io, "m.megolm_backup.v1", secret);
const session_data = try matrix_backup.backup.seal(arena, io, &backup_key.public, room_key);
```

## The export file

```zig
const file = try matrix_backup.key_export.seal(gpa, io, passphrase, matrix_backup.key_export.default_rounds, sessions_json);
const sessions = try matrix_backup.key_export.open(gpa, passphrase, file, .{});
```

A passphrase costs a noticeable part of a second of CPU time, in the calling
thread. The iteration count comes from the server or the file and is limited
(`Limits`).

## Not provided

The requests (`/account_data`, `/room_keys`), the JSON of a room key, and
deciding which backup to trust beyond `matches`. See [SPEC.md](SPEC.md).

## Verification

`scripts/modtest matrix-backup`. 358 cases made or refused by matrix-sdk-crypto,
and matrix-sdk-crypto opening everything `example/` makes (`tools/sdk/`).

DATA: `src/testdata/sdk.jsonl` is the output of our own program linked against
matrix-sdk-crypto, over our own inputs.

Provenance: clean-room from the Matrix specification; see [NOTICE](NOTICE).
