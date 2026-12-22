# secretstore

**Passwords and tokens kept in the operating system's own store.** The Secret Service of a Linux
desktop (GNOME Keyring, KWallet, KeePassXC) over a small D-Bus client of its own, the Credential
Manager of Windows. No libsecret, no libdbus, no libc; and no file to fall back to: without a store the
answer is `error.Unavailable`, and the program asks the user.

- **Model after:** go-keyring (put, get, delete by service and user), python-keyring.
  **Platform:** Linux, Windows; elsewhere every call is `Unavailable`. **Role:** client.
  **Concurrency:** reentrant (a connection per call, no state). **Deps:** none.
- **Status: in development** (a new module; its first consumer is a desktop application that
  remembers the password of a database).

## Use

```zig
const secretstore = @import("secretstore");

const store: secretstore.Store = .{ .gpa = gpa, .io = io, .bus = env.get("DBUS_SESSION_BUS_ADDRESS") };
const id: secretstore.Id = .{ .service = "Billing", .account = "novak@db.example:5432/crm" };

try store.put(id, "Billing: novak@db.example", password); // in place of the old one
if (try store.get(gpa, id)) |secret| { // null: none is kept
    defer secretstore.free(gpa, secret); // wiped
}
_ = try store.delete(id); // false: there was none
```

| Error | What the program does |
|---|---|
| `Unavailable` | no session bus (a server, SSH, a container) or nobody on it who keeps secrets: hide "remember the password" |
| `Locked` | only with `.prompt = false`: the store is locked and may not ask |
| `Dismissed` | the user closed the store's window |
| `BadSecret` | empty, or longer than 2560 bytes (the limit of Windows, kept everywhere) |
| `BadId` | a service or an account empty, over 513 bytes or with a NUL (checked before any store is asked) |
| `StoreFailed` | the store refused in another way |

- **The calls wait**, with a locked store for as long as its window is open: never call from the thread
  that draws. `.prompt = false` looks without a window.
- A secret is bytes. `label` is what the user sees in the store's own window (Linux).
- Any program of the same user can read what is kept: that is what these stores are. They keep a
  secret from other users and from a copied disk. On Linux the secret crosses the user's session bus as it is (the `plain`
  session of the Secret Service), where such a program could watch it too.

## In your own tests

`secretstore.Memory` is a store in memory with the same calls, limits and errors, for a program's tests
that must run without a desktop session (go-keyring's `MockInit`, keyring-rs's mock credential):

```zig
var mem: secretstore.Memory = .init(std.testing.allocator);
defer mem.deinit();                      // wipes and frees every secret
const store = mem.store(std.testing.io); // a `secretstore.Store`: pass it where the program takes one
try store.put(id, "label", "secret");
mem.fail = error.Locked;                 // every call now answers this (Unavailable, Locked, Dismissed…)
```

**It is for tests only: it keeps nothing past `deinit` and protects nothing** (plain bytes on the
program's heap, no lock, no encryption, no file), so it is no fallback for a machine with no store;
that stays `error.Unavailable`. `BadId` and `BadSecret` come before `fail`, as with a real store. Safe to
call from several threads; the `Memory` must not move while its `Store` is in use.

## Verify

```
scripts/modtest secretstore        # the Secret Service from a script, every answer cut and damaged
zig build interop-secretstore      # GNOME Keyring on a private bus, libsecret as the other side
```

Provenance: original work of the zig-libs authors (MIT), written from the D-Bus Specification, the
Secret Service API 0.2 and Microsoft's documentation of `wincred.h`. go-keyring (MIT) and
python-keyring (MIT) were studied for behaviour, no code was ported.
