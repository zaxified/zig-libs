# `secretstore` — changelog

Newest first. See the root [`CHANGELOG.md`](../../CHANGELOG.md) for which
release tag each entry shipped in, and `CONVENTIONS.md` §8 for the policy.

## Unreleased

- **2026-12-25** — **Fix, BEHAVIOURAL:** a cancel that arrives while `Store.get` / `put` / `delete` talks to the Secret Service (an unlock prompt can keep it waiting for the user) is no longer lost. The call still ends in `Unavailable` (connecting) or `StoreFailed`, and the request now stays pending (`io.recancel`): the next cancelation point gives `error.Canceled`. Since release `2026-12-23`.
- **2026-12-23** — **SECURITY:** the in-memory store `Memory` hashed service and account names with std's unseeded Wyhash. A client that chooses account names could make the store quadratic; it uses `keyedhash` now (the field `Memory.map` changed its type).
- **2026-12-23** — **BEHAVIOURAL:** a label over 1 MiB is `StoreFailed` (it panicked past 4 GiB and the bus dropped a message that large). **Fix:** `Memory.put` wipes its copy when the map cannot grow; `dbus.Cursor` past its end is `BadMessage`; the serial number wraps to 1.
- **2026-12-22** — **BEHAVIOURAL, not breaking:** on Linux `get` and `delete` search only the default collection (`ReadAlias("default")`, else `"session"`, then `Collection.SearchItems`), the one `put` writes into, as go-keyring does; before they searched every collection (`Service.SearchItems`, libsecret's way). The signatures, the errors and the ids are the same. What differs: an item of the same id in another collection, which `get` could return and `delete` could remove, is now neither found nor touched; a desktop with neither alias set answers `get` with null and `delete` with false. Not breaking because the module only ever wrote into the default collection, so an item it wrote is still found; two more bus calls per lookup (`ReadAlias`, and `Unlock` of the found item, which answers at once for an open one).
- **2026-12-22** — **ADDITIVE:** `Memory`, an in-memory store for the caller's own tests (go-keyring `MockInit`,
  keyring-rs's mock credential): `Memory.init`, `deinit`, `store(io)`, `count`, and `fail` to make every call answer
  an error. It has the limits and errors of the real stores and wipes what it drops; it keeps nothing past `deinit`
  and protects nothing, and the docs say so. `Store` gains one field, `memory: ?*Memory = null`; a `Store`
  written with field names compiles as before and takes the same path (no union arm, no required field).

- **2026-12-21** — **NO CONSUMER-VISIBLE CHANGE:** a deterministic fuzz harness (`src/fuzz_test.zig`, `SECRETSTORE_FUZZ`) of the D-Bus receive path, and a consumer example (`example/main.zig`).
- **2026-12-21** — **NO CONSUMER-VISIBLE CHANGE:** tests from the whole-module mutation run; `src/testsock.zig` is a
  test-only fake bus on an abstract socket, imported from test blocks alone.
- **2026-12-21** — Review: `error.BadId` for a service or an account that is empty, longer than `max_id` (513 bytes,
  Windows' limit of a user name) or holds a NUL, on every system before the store is asked (Windows would have cut the
  name at the NUL, and two ids would have met); the `plain` session and the search in every collection documented.
- **2026-12-20** — New module: passwords and tokens in the operating system's own store — `Store.put`,
  `get`, `delete` by service and account; the freedesktop.org Secret Service over a D-Bus client of its
  own (locked collections, prompts, `prompt = false`), the Windows Credential Manager (compiled, not yet
  run on Windows). Verified live by `tools/interop.zig` against GNOME Keyring and libsecret.
