# omemo

`omemo` — XMPP OMEMO 2 (XEP-0384, urn:xmpp:omemo:2): end-to-end encryption for XMPP clients, interoperable with python-omemo/twomemo. Built on `x3dh` and `doubleratchet`.

**Status: complete** for the scope below. Sessions are byte-compatible with python-twomemo
2.1.0 in both directions (differential oracle in `tools/twomemo`, frozen fixtures replayed by
the default tests). See [SPEC.md](SPEC.md) for the design, what is not provided and the evidence.

## Scope

In scope: a `Device` (Ed25519 identity, signed prekey and its rotation, one-time prekeys, the
`bundle` to publish, a versioned codec); `Bundle` / `PeerBundle` (signature check, random
prekey choice); `Session` (active from a bundle, passive from an `OMEMOKeyExchange`, `encrypt` /
`decrypt`, a versioned codec); strict bounded decoders for the three protobuf messages; the
XEP-0384 payload layer (`payload`: bytes in, bytes out); the `omemo_suite` for `doubleratchet`.

The XML layer (`stanza.zig`): `writeDeviceList` / `parseDeviceList`, `writeBundle` / `parseBundle`,
`writeMessage` / `parseMessage` for `<devices>`, `<bundle>` and `<encrypted>` (base64 of the key
material through `b64ct`, output through `xml.Writer`, bounded parsing through `xml.parse`), and
`sce.zig`: XEP-0420 `<envelope>` `write` (random `rpad`) / `parse` / `formatStamp`.

Out of scope: legacy OMEMO 0.3 (`eu.siacs.conversations.axolotl`), PEP publish / fetch, trust
decisions and the network. See SPEC "Not provided".

## Use

```zig
var bob: omemo.Device = undefined;
omemo.Device.init(io, now, &bob);
try bob.generatePreKeys(gpa, io, omemo.device.recommended_bundle_prekeys);
var bundle = try bob.bundle(gpa);                      // stanza.writeBundle(gpa, w, &bundle) makes the XML to publish
// Alice, with Bob's bundle:
const peer = try bundle.pick(io);                      // random prekey; refuses a bad signature
var alice_session: omemo.Session = undefined;
try omemo.Session.initActive(&alice, &peer, io, &alice_session);
var sealed: omemo.payload.Encrypted = undefined;               // holds the payload key: through `out`
try omemo.payload.encryptInto(gpa, io, sce_envelope, &sealed);
const km = sealed.key_material.toBytes();
const first = try alice_session.encrypt(gpa, &km);     // first.key_exchange == true until Bob answers
// Bob, from <key kex='true'>:
const km_bytes = try omemo.Session.initPassive(&bob, gpa, first.bytes, io, &bob_session);
```

Caller duties after `initPassive`: compare `bob_session.exchange.ik` with the trusted identity key of
that sender device before trusting the session (the module binds to whatever identity the key exchange
carries), and check `matchesKeyExchange` on a stored session before replacing it (a replayed key exchange
builds a fresh session while its one-time prekey is stored); call `deleteHiddenPreKeys` after the catch-up.

After every successful decrypt, check `session.heartbeatDue()`: when it is true the XEP requires a
heartbeat, so encrypt `omemo.payload.empty_key_material` and send it as an empty OMEMO message (the
flag clears on the next `encrypt`, and survives `toBytes`/`fromBytes`). A peer's device-list label is
shown only when `omemo.Device.verifyLabel(identity_key, label, labelsig)` holds (XEP-0384 5.3.1).

`example/main.zig` is the whole conversation including an empty answer, a saved and restored
session and a refused tampered message. Secrets cross the API by pointer and `out` parameter
and every entry point zeroes the stack it used; encoded devices and sessions are plaintext
secret material, encrypting them at rest is the caller's job.

## Import graph

```
omemo → x3dh (omemo_profile: "OMEMO X3DH", mandatory one-time prekey, Ed25519 identity)
      → doubleratchet (omemo_suite: "OMEMO Root Chain", AES-256-CBC + HMAC-SHA-256/16, 1000 skipped keys)
      → aescbc, ct25519 (strict Ed25519 for verifyLabel), entropy
```

## Verify

```
scripts/modtest omemo
zig fmt --check modules/omemo/
```

Provenance: the XEP and python-omemo/twomemo (MIT, studied for behaviour, run as the oracle)
— see [NOTICE](NOTICE).
