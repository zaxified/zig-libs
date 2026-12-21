# `safelink` — changelog

Newest first. See the root [`CHANGELOG.md`](../../CHANGELOG.md) for which
release tag each entry shipped in, and `CONVENTIONS.md` §8 for the policy.

## Unreleased

- **2026-12-22** — Fix: an IPv6 literal is checked by the WHATWG IPv6 parser's rules (`ipv6Literal`); `[1:2:3:4:5:6::1.2.3.4]`
  (`::` standing for no group) was accepted and written out, and ada refuses it. Found by the new comparison with ada
  (`tools/interop.zig`, replayed by `src/ada_oracle_test.zig`: 2891 results and 6672 IPv6 literals, every verdict the same).
- **2026-12-21** — Review: `'` in a web path or query is percent-encoded and `isTarget` refuses it, so no quote of
  either kind reaches a result, as the module promised; `isTarget` checks a number's 3 to 20 digits and both sides of an
  address; more characters that show nothing are refused in an address's local part (U+061C, fillers, variation selectors, tags).
- **2026-12-20** — New module: the URL a program may open for a web address, an e-mail address or a phone number kept as
  text (`target`), and the last look before it is opened (`isTarget`). http, https, mailto and tel only.
