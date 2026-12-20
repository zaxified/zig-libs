# safelink

**What a program may open when a person clicks a link kept as text.** A web address, an e-mail address or
a phone number in, an `http(s):`, `mailto:` or `tel:` URL out, or nothing. The text may be somebody else's: the
result is written anew from what was understood, never passed on.

- **Model after:** the allow-list practice of OWASP over RFC 3986, RFC 6068 and RFC 3966.
  **Platform:** any. **Role:** util. **Concurrency:** reentrant. **Deps:** `unitext` (IDNA).
- **Status: in development** (a new module; its first consumer is a desktop application with links in its records).

## Use

```zig
const safelink = @import("safelink");

if (try safelink.target(gpa, .web, text)) |url| {
    defer gpa.free(url);
    // start the system's opener with `url` as one argument
} else {
    // not a web address: show it as text
}

try safelink.target(gpa, .web, "www.example.org/p");    // "https://www.example.org/p"
try safelink.target(gpa, .email, "a+tag@example.org");  // "mailto:a+tag@example.org"
try safelink.target(gpa, .phone, "+44 (0)20 7946 0018"); // "tel:+442079460018"
```

| Kind | Opens | Refuses, among others |
|---|---|---|
| `web` | `http`, `https`; without a scheme a host with a dot, as `https` | every other scheme, `user@host`, hosts that only look like a name (`0x7f.1`, `x.cz／evil.cz`), spaces, controls, `\ " < >` and backticks |
| `email` | one `local@domain` | header fields (`?cc=…`), several addresses, quoted names |
| `phone` | 3 to 20 digits, a `+` in front | letters, extensions, service codes (`*21#`) |

- `isTarget(url)` says whether a text has the form `target` writes: the last look in the code that starts the program.
- `target` also answers whether a text is a web address, an e-mail address or a phone number, for a form that checks its fields.
- It does not say that the address is honest: `https://exampie.org` opens. Show the result to the person, its host in `xn--` form included.

## Verify

```
scripts/modtest safelink
SAFELINK_FUZZ=1000000 scripts/modtest safelink
```

Provenance: original work of the zig-libs authors (MIT), written from RFC 3986, RFC 5322, RFC 6068, RFC 3966 and the WHATWG
URL Standard (what browsers make of a host). No code was ported.
