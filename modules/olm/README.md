# olm

`olm` — Matrix's Olm (m.olm.v1.curve25519-aes-sha2): 1:1 end-to-end encryption compatible with vodozemac; with `megolm` it covers Matrix's E2E layer. Built on `doubleratchet`.

**Status: complete** for the scope below. Sessions are byte-compatible with
vodozemac 0.12.0 in both directions (differential oracle in `tools/vodozemac`,
frozen fixtures replayed by the default tests). See [SPEC.md](SPEC.md) for
the design, what is not provided and the evidence.

## Scope

In scope: an `Account` (Curve25519 identity key, Ed25519 signing key, one-time
keys with vodozemac's limits, fallback keys, `sign`, a versioned codec); the 3DH
key agreement; `Session` (outbound from a one-time or fallback key, inbound
from a pre-key message, `session_id`, `matches`, `encrypt` / `decrypt`, a
versioned codec); sealed (ChaCha20-Poly1305) forms of both codecs under a
caller key; MSC3814 dehydrated devices byte-compatible with vodozemac; the
version-3 message and pre-key message wire formats with strict, bounded
decoders; unpadded base64 of keys and bodies.

Out of scope: Megolm (the sibling `megolm` module), Matrix event JSON and
to-device framing, key backup, cross-signing, SAS, and writing the pickle
formats of libolm and vodozemac (this module has its own versioned layouts,
plain and sealed; `olm.legacy` only READS theirs). See SPEC "Not provided".

Migration: `olm.legacy.accountFromLibolm` / `sessionFromLibolm` (passphrase),
`accountFromVodozemac` / `sessionFromVodozemac` (32-byte key) and
`accountFromJson` / `sessionFromJson` import accounts (identity, one-time and
fallback keys) and sessions (ratchet, skipped message keys) from those
libraries' pickles. Checked against real libolm 3.2.16 output and vodozemac
0.12.0; SPEC "Pickle import".

## Use

```zig
var bob: olm.Account = undefined;
olm.Account.init(io, &bob);
const keys = try bob.generateOneTimeKeys(gpa, io, 1);   // upload keys.created
// Alice, knowing Bob's identity key and one of his one-time keys:
var alice_session: olm.Session = undefined;
try olm.Session.initOutbound(&alice, &bob.curve25519Key(), &keys.created[0], io, &alice_session);
var msg = try alice_session.encrypt(gpa, "hello");       // a pre-key message until Bob answers
// Bob, from the message that arrived (type 0, base64 body):
var received = try olm.OlmMessage.fromBase64(gpa, 0, body);
var bob_session: olm.Session = undefined;
const r = try olm.Session.createInbound(&bob, gpa, &alice_identity, &received.prekey, io, &bob_session);
```

`example/main.zig` is the whole conversation including a saved and restored
session and a refused tampered message. Secrets cross the API by pointer and
by `out` parameter and every entry point zeroes the stack it used. `toBytes`
is plaintext secret material; store `toSealedBytes(io, &pickle_key, buf)`
instead (open with `fromSealedBytes`). A dehydrated device for the homeserver:
`olm.dehydrated.dehydrate(gpa, io, &account, &key)` gives the `ciphertext` and
`nonce` strings of MSC3814's `device_data`; `rehydrate` turns them back into an
`Account`.

## Import graph

```
olm → doubleratchet (Suite: OLM_RATCHET / OLM_KEYS, 8-byte MAC, 5 chains) → aescbc, chachapoly, entropy
    → b64ct (unpadded base64) / entropy (fail-closed key draws)
    → chachapoly (sealed pickles, MSC3814 dehydrated devices)
    → std.crypto.dh.X25519 / sign.Ed25519 / kdf.hkdf / auth.hmac / hash.sha2
```

## Verify

```
scripts/modtest olm
zig fmt --check modules/olm/
```

Provenance: the Olm specification (public domain) and vodozemac 0.12.0
(Apache-2.0, studied for behaviour; two of its test messages are reproduced as
test data) — see [NOTICE](NOTICE).
