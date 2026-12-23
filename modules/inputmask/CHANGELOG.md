# `inputmask` — changelog

Newest first. See the root [`CHANGELOG.md`](../../CHANGELOG.md) for which
release tag each entry shipped in, and `CONVENTIONS.md` §8 for the policy.

## Unreleased

- **2026-12-23** — No behaviour change: the doc comment of `Field.caret` states the range the caller must keep.
- **2026-12-18** — Review before the first release: a placeholder section of `""` is
  `BadPlaceholder` (it read past an empty slice and crashed); every literal the caret has just
  passed is taken (`)` after `(206` was refused); `&` and `C` refuse code points UTF-8 cannot
  hold; the SPEC says which parts of the syntax are our reading; example and fuzz harness added; `Field.load` reads a
  typed-form value under `!` into the last positions also for a mask of positions only (unless the
  mask stores its literals, then it stays positional); spaces around the second section are ignored.
- **2026-12-18** — New module: pattern input masks in Microsoft Access `InputMask` syntax and the
  overtype editing state of a one-line field (positions, literals skipped, Backspace/Delete,
  required vs optional, the value with or without literals and read back); anchored to the
  samples of Microsoft's `TextBox.InputMask` page.
