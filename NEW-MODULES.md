# Accepted new-module ideas

Ideas for modules that do not exist yet, accepted as belonging in the collection but not
started. An existing module's own gaps go into its `SPEC.md` § "Backlog / deferred"; this file
is only for work that has no module to park it in. Parking such an item in an unrelated
module's Backlog hides it: nobody reading that module is looking for it.

When work starts, the module is created from `modules/_template/` (CONVENTIONS.md §6) and its
entry here is deleted in the same change. An idea that is rejected later is deleted with a
one-line reason in the root `CHANGELOG.md`.

Entry format: `### <name> — <one line>`, then **Origin** (date, who asked, why),
**Scope** (the API or format, and what stays out), **Expected** (equivalents elsewhere that
set the parity bar), **Notes** (dependencies, open decisions, effort).

## Open

### filename — safe names for files that come from outside
**Origin:** consumer request 2026-12-19 (a business forms application stores attachments; it carries its
own version with tests today). **Scope:** `safe(buf, raw)` turns an untrusted name (upload, drop, e-mail
part, archive entry) into one every system takes: path parts, control and bidi characters, Windows' reserved
names (CON, NUL, COM1…) and characters, trailing dots and spaces, a byte limit that keeps the extension;
`canRun(name)` (extensions that run commands on Windows, macOS, Linux desktops); `mediaType(name)`;
`numbered(name, n)` ("report (2).pdf"). Out: file systems, content sniffing. **Expected:** Werkzeug
`secure_filename`, Go `mime.TypeByExtension`, sanitize-filename (npm). **Notes:** check `http`'s multipart
filename handling and `staticfiles`' media types for code to share, not duplicate. Effort S.

### image — what a picture is, from its header
**Origin:** consumer request 2026-12-19 (a limit on pixels must be checked before a decoder runs).
**Scope:** `sniff(bytes)` (JPEG, PNG, GIF, BMP, WebP), `size(bytes)` in pixels without decoding,
`orientation(bytes)` (EXIF), `reduce(rgba, w, h, side)` (box filter for thumbnails). No decoder.
**Expected:** Go `image.DecodeConfig`, Pillow's `MAX_IMAGE_PIXELS` check, Rust `imagesize`. **Notes:** hostile
headers are the whole input: fuzz driver from day one. Effort S–M.
