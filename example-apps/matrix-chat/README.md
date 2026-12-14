# matrix-chat

A [Matrix](https://matrix.org) client for the terminal with end-to-end
encryption: log in, talk in encrypted rooms, verify people and your own devices
by comparing emoji, and keep your keys in an encrypted backup. One static
binary, no libolm, no SQLite, no libc.

## Get it

Take this directory and nothing else — it is a self-contained project, and the
rest of the collection arrives as a pinned dependency, not as a checkout:

```sh
curl -L https://github.com/zaxified/zig-libs/archive/refs/tags/2026-11-11.tar.gz \
  | tar -xz --strip-components=2 'zig-libs-2026-11-11/example-apps/matrix-chat'
cd matrix-chat
```

With git instead, if you would rather have history:

```sh
git clone --depth 1 --filter=blob:none --sparse -b 2026-11-11 \
  https://github.com/zaxified/zig-libs.git
cd zig-libs && git sparse-checkout set example-apps/matrix-chat
cd example-apps/matrix-chat
```

## Build and run

```sh
./init.sh
./zig-out/bin/matrix-chat
```

It asks for your Matrix ID and your password the first time, and never again on
that device. `init.sh` needs Zig 0.17.1 on `PATH` and installs nothing for you.

```
* @alice:example.org, device HQYZKWLNDV. /help shows the commands.
* This device is new to your account. Verify it with /verify and another device of yours, or with /recover and your recovery key.
  [1] bob
  [2] The garden (not encrypted) 3 new
> /room 1
── [1] bob ── encrypted, 2 members ──
14:02 [verified] bob: are you there?
bob> yes
14:03 [me] alice: yes
```

A line that does not begin with `/` is a message to the open room. The commands:

| | |
|---|---|
| `/rooms`, `/room N`, `/more` | the rooms; open one; older messages |
| `/dm @user:server`, `/create NAME` | a new room, encrypted from its first moment |
| `/invite @user:server`, `/join N`, `/leave`, `/members` | who is in it |
| `/verify [@user:server]` | compare emoji with a person in the open room, or with another device of yours; then `/accept` or `/refuse`, `/yes` or `/no`, `/cancel` |
| `/devices [@user:server]` | devices, their keys, and whether their owner has signed them |
| `/trust @user [DEVICE]`, `/block @user DEVICE` | accept keys that changed, or a device that is not signed; send no keys to a device |
| `/backup`, `/recover` | keep the keys on the server under a recovery key; use that key on a new device |
| `/plain` | write to the open room although it is not encrypted |
| `/logout`, `/quit` | end this device and delete its keys; just stop |

`--dir DIR` is another account, `--server URL` a homeserver that its name does
not lead to, and `--strict` sends keys only to devices that their owner has
signed. Plain `http://` is accepted for a server on this machine only.

## What the note before a name means

Every message has one, so that nobody can write one into a message or a name.

| | |
|---|---|
| `[verified]` | sent by a device that its owner signed, and you have verified the owner |
| `[unverified]` | sent by a device that its owner signed; you have not verified the owner |
| `[unverified device]` | the owner has not signed the device. It may be somebody else's |
| `[sender not proven]` | the key came from your backup or from another device of yours, or the sender's device is gone. The text is what was sent; who sent it is the server's word |
| `[KEYS CHANGED]` | this person has other keys than the ones you verified, or than the first ones you saw |
| `[not encrypted]` | somebody wrote in plain text into an encrypted room |
| `[-]` | the room is not encrypted |
| `[?]`, `[me]` | the message cannot be read; you have just written it |

When the keys of somebody you wrote to change, nothing is sent to them until you
say `/trust` or verify them again. That is the moment a server would use to put
itself between you. And nothing is sent to a room that is not encrypted until you
say `/plain`: a server that hides the encryption of a room looks just like that.

**New devices get your messages too**, also those that their owner has not
signed, unless you have verified the owner: most clients do it that way, and a
server could add such a device by itself. `--strict` sends to signed devices only.

## What it keeps on disk

One file, `matrix-chat.kv` in `~/.local/share/matrix-chat` (or `--dir`), open to
your user only: the access token, the private keys of this device, the keys of
the rooms, and the room list with its names and members. **They are not encrypted
on disk**: whoever can read your files can read your messages. The messages
themselves are not stored, they are fetched and decrypted again. `/logout`
deletes the contents.

Your password is used to log in, and once more when the keys of a new account
are published; it is never written down. Passwords and the recovery key are not
shown while you type them, and the buffers they went through are overwritten.

Every change is written as a whole or not at all, and synced, before anything
that depends on it is sent. So it may be killed at any moment; `smoke.sh` does
that.

## What it does not do

Pictures and files (shown as their name), replies and threads as such, reactions,
editing, QR codes, single sign-on (the server has to accept a password), search,
notifications, more than one account at a time. No encrypted database either, as
said above.

## What is worth reading it for

**`src/app.zig` is the glue that an encrypted client needs, and nothing more.**
The modules do not do it for you, on purpose: `matrix-client` knows HTTP and
rooms, `matrix-crypto` never touches the network. What has to happen between the
two, and in which order, is in three functions:

- `synced` — one `/sync` response: the rooms are stored first, then the machine
  takes it, because the next `/sync` starts where the machine stands.
- `flush` and `send` — everything the machine wants sent, with its answer given
  back; a request that failed stays in the machine and goes out again.
- `prepare` — before a message is encrypted: the whole member list (a `/sync`
  brings only those who speak), then their devices, then the room key to each.

**`src/store.zig`** is the store behind the machine, on the `kv` module: three
functions, and a test that holds it against the in-memory one.

**`src/term.zig`** has the part that is easy to forget: text from other people
goes to your terminal, so control characters, text that runs backwards, and line
breaks that would fake another line of the chat are taken out first.

`smoke.sh` runs all of it: two people on a small homeserver written for the test
(`smoke_server.py`) talk and verify each other; one is killed and started again,
gets a second device with the recovery key and a third by verification. At the
end the server must not have seen one word of it.
