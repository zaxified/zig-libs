# `fontsubset` — changelog

Newest first. See the root [`CHANGELOG.md`](../../CHANGELOG.md) for which
release tag each entry shipped in, and `CONVENTIONS.md` §8 for the policy.

## Unreleased

- **2026-12-19** — New module: reads TrueType (`glyf`) fonts for embedding in documents
  (characters to glyphs, advance widths, metrics, PostScript name, embedding permission,
  collections) and writes a subset of the glyphs used, numbered in their order of use, with the
  components of composite glyphs, with or without hinting.
