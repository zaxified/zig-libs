# omemo — changelog

Newest first. See the root [`CHANGELOG.md`](../../CHANGELOG.md) for which
release tag each entry shipped in, and `CONVENTIONS.md` §8 for the policy.

## Unreleased

- **2026-12-06** — New module: XMPP OMEMO 2 (XEP-0384 0.9.1, `urn:xmpp:omemo:2`, the "twomemo" profile), end-to-end encryption interoperable with python-omemo/twomemo 2.1.0, built on `x3dh` (its new `omemo_profile`) and `doubleratchet` (`omemo_suite`): `Device` (Ed25519 identity, signed prekey with rotation, one-time prekeys with the XEP's 25/100 limits, `bundle`, a versioned codec), `Bundle` / `PeerBundle` (verify, random prekey pick), `Session` (`initActive` from a bundle, `initPassive` from an `OMEMOKeyExchange`, `encrypt` wrapping every message in the key exchange until the peer answered, `decrypt`, `matchesKeyExchange`, a versioned codec), strict canonical decoders for `OMEMOMessage` / `OMEMOAuthenticatedMessage` / `OMEMOKeyExchange`, and the XEP payload layer (`payload.encrypt` / `decrypt`, empty OMEMO messages). Verified against python-twomemo 2.1.0 with a differential oracle (`tools/twomemo`, both directions, one-time prekey, out-of-order key exchanges and messages) whose fixtures the default tests replay; XML, device lists, PEP and SCE are the caller's (SPEC).
