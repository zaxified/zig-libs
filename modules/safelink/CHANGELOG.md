# `safelink` — changelog

Newest first. See the root [`CHANGELOG.md`](../../CHANGELOG.md) for which
release tag each entry shipped in, and `CONVENTIONS.md` §8 for the policy.

## Unreleased

- **2026-12-21** — Review: `'` in a web path or query is percent-encoded and `isTarget` refuses it, so no quote of
  either kind reaches a result, as the module promised; `isTarget` checks a number's 3 to 20 digits and both sides of an
  address; more characters that show nothing are refused in an address's local part (U+061C, fillers, variation selectors, tags).
- **2026-12-20** — New module: the URL a program may open for a web address, an e-mail address or a phone number kept as
  text (`target`), and the last look before it is opened (`isTarget`). http, https, mailto and tel only.
