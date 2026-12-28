# otp — changelog

Newest first. See the root [`CHANGELOG.md`](../../CHANGELOG.md) for which
release tag each entry shipped in, and `CONVENTIONS.md` §8 for the policy.

## Unreleased

- **2026-12-28** — **SECURITY:** `hotp` / `totp` and `fmtCode` no longer divide. The reduction modulo `10^digits` was a
  `div` instruction on a value of the MAC, in every optimize mode when `digits` is not a compile-time constant, and the
  digits of the code in ReleaseSmall. The time of a `div` depends on its operands on many CPUs. The key itself was not
  an operand. No result changes.
- **2026-12-23** — Fix: the doc comments of `hotp`, `timeStep`, `totp` and `totpVerify` say what a broken argument contract or a large `skew_steps` costs.
- **2026-12-22** — **BEHAVIOURAL + BREAKING (no-panic sweep):** (1) `totpVerify` no longer overflows `step + i` near the top of the step range (a panic in Debug / ReleaseSafe, a wrong candidate in ReleaseFast); a step past `maxInt(u64)` is skipped. (2) `totpVerify` returns `false` for `digits` outside 1..9, `period == 0` or `unix_time < t0` instead of asserting. (3) `fmtCode` returns `error.InvalidDigits` for `digits` outside 1..9 and `error.CodeTooLarge` for `code >= 10^digits` (both were asserts; the second silently dropped high digits in ReleaseFast); `hotpFmt` and `totpFmt` return `InvalidDigits`, and `totpFmt` also `InvalidPeriod` and `TimeBeforeT0`. New `FmtCodeError` members: BREAKING for an exhaustive `switch` over it. (4) `KeyUri.totpCode` / `hotpCode` return the new `KeyUri.CodeError` (`WrongKind`, `InvalidDigits`, `InvalidPeriod`) for a hand-built `KeyUri`: BREAKING for a caller that names the old `WrongKind!u32` type. Tests: `root.test.sweep: ...` (three) and `otpauth.test.sweep: ...`. Delta mutation: see SPEC.
- **2026-11-26** — **NO CONSUMER-VISIBLE CHANGE:** dead-stack coverage sweep: a `testkit.stackprobe` probe of the public secret entry points no probe called — `hotpVerify` and `hotpResync` (`src/stackprobe2_test.zig`). Clean. Test only.
- **2026-11-16** — New: `hotpVerify` (HOTP look-ahead window, RFC 4226 §7.4; returns the matched counter, window capped by `max_hotp_window`, `error.WindowTooLarge` beyond, whole window always evaluated, constant-time compares) and `hotpResync` (two consecutive codes, §7.4/7.5). Additive; tests from RFC 4226 Appendix D.
- **2026-11-08** — **NO CONSUMER-VISIBLE CHANGE:** the hand-written hex-digit switch is replaced by `std.fmt.charToDigit(c, 16)` (same digits accepted, both cases, same results).
- **2026-10-18** — Ported to Zig 0.17.0. No source change beyond the repo-wide codemod (all `@bitCast` sites audited; aesgcm's are x86-64-only, so LE memory order is unchanged).
- **2026-10-10** — tests: deterministic fuzz driver `OTP_FUZZ` (`src/fuzz_test.zig`): `otp-uri` (a formatted `KeyUri` round-trips field for field; a damaged copy never panics and whatever parses re-formats and re-parses to the same fields) and `otp-code` (hotp / totp / `totpVerify` against an independent enumeration of the skew window: genuine accepted, one off or outside the window refused; formatted codes are `digits` decimal characters that parse back). ReleaseSafe, clean.
- **2026-10-10** — Constant time: the RFC 4226 dynamic truncation read the four code bytes at `mac[offset]`, where `offset` is the low nibble of the MAC under the secret key — a secret-dependent load address. New private `truncateCt` reads all 16 candidate windows and selects one by mask; identical output (new test over every offset). New `src/ctgrind_harness.zig` (targets `code`, `uri`, ReleaseFast): `code` went from 18 to 0 in-file contexts. `uri` (`otpauth.format` writing the secret through the `base32` module) went from 8 to 0 once `base32` became constant-time the same day. No API change.
- **2026-10-09** — Dead-stack sweep (`CONVENTIONS.md` §2.1.1). `dynamicTruncate` (the one HMAC call
  under `hotp`/`hotpFmt`/`totp`/`totpFmt`/`totpVerify` and the `KeyUri` code methods) and
  `otpauth.format` now run under a 4 KiB burn (`src/burn.zig`, per code, tight). No signature
  changed: every secret already came in as a slice. `stackprobe_test.zig` probes them.
- **2026-10-04** — Tests: first mutation run (57 mutants, 56 killed, 1 equivalent); 5 tests added in
  `otpauth.zig` (truncated `%3` label, `0x1F`/DEL rejection, `u64` multiply overflow, exact-fit
  buffer, `format` of `period = 86400` and `~`). No source change.
- **2026-09-30** — New: `otp.otpauth` — `parse` / `format` for `otpauth://totp/`
  and `otpauth://hotp/` provisioning URIs (Google Key Uri Format; output shape as
  pyotp's `provisioning_uri`), bounded and allocation-free, with `KeyUri.totpCode`
  / `hotpCode`. Secrets are base32 via the new `base32` module: `otp` now
  **depends on `base32`** (`meta.deps`, `build.zig`). The module's former
  `EMIT-ONLY` fuzz exemption is withdrawn; `parse` has a fuzz harness. Additive;
  no existing API changed.
- **2026-08-23** — **Breaking:** `fmtCode`, `hotpFmt`, and `totpFmt` return
  `FmtCodeError![]u8` (`error{OutputTooSmall}`) instead of `[]u8`. `fmtCode`
  used to guard `out.len >= digits` with `std.debug.assert` before writing
  `out[i]` in a loop; ReleaseFast compiles the assert (and the bounds check
  on those writes) out together, so an out buffer undersized for the
  requested digit count was a silent out-of-bounds write in the build that
  ships. Found by an audit sweep for this shape.
- **2026-08-14** — Docs-only: `SPEC.md` gained a `**Fuzz exemption:** EMIT-ONLY`
  entry — every public function's byte-accepting parameter is the long-lived
  shared secret `key`, provisioned out of band, never resubmitted per
  authentication attempt; the per-attempt untrusted input (`code`) is a `u32`,
  not bytes to decode. No production or test code changed; **neither breaking
  nor behavioural**.
- **2026-07-18** — Security audit: one finding fixed (part of the collection-wide audit;
  the root changelog records no further detail than this). Byte-exact against RFC 4226
  Appendix D's published test vectors.
- **2026-07-12** — New module: HOTP + TOTP one-time passwords (RFC 4226 / RFC 6238).
