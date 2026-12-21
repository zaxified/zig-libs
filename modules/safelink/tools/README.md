# `safelink` verification instruments

One oracle, run by hand; `zig build test-safelink` needs none of it.

| file | what it does |
|---|---|
| `interop.zig` | `zig build interop-safelink -- --wpt <urltestdata.json>`: runs `target` as `web`, `email` and `phone` on this module's own test string literals, the `input` and `href` fields of WPT `urltestdata.json`, and generated cases (IDNA, IPv4/IPv6 forms, ports, percent escapes, odd schemes, a seeded mix of the fuzz harness's pieces); asks ada about every URL written; writes `src/testdata/ada_verdicts.tsv`. Then the same for ~6700 IPv6 literals (valid and not) into `src/testdata/ada_ipv6.tsv`. Exit 1 on any disagreement. |
| `ada_check.py` | what `interop.zig` starts: `ada_url.parse_url` for each URL (scheme, hostname, port) |

`src/ada_oracle_test.zig` replays both tables in the ordinary test lane: `target` writes the recorded URL, ada
parsed it with the same scheme, host (an IPv6 host by address) and port, and `target` takes an IPv6 literal exactly
when ada does.

## Re-taking the tables (2026-12-22: ada 4.1.1 through `ada-url` 4.1.2, WPT master of that day)

```sh
python3 -m venv .zig-cache/sa-venv
.zig-cache/sa-venv/bin/pip install ada-url==4.1.2        # bundles the ada C++ library (4.1.1)
mkdir -p .zig-cache/sa-wpt
curl -sSf -o .zig-cache/sa-wpt/urltestdata.json \
  https://raw.githubusercontent.com/web-platform-tests/wpt/master/url/resources/urltestdata.json
hw run -- zig build interop-safelink -- --python .zig-cache/sa-venv/bin/python --wpt .zig-cache/sa-wpt/urltestdata.json
```

The tables' first line names the ada version. Without `--wpt` only the own and generated inputs run. The WPT file
is the web-platform-tests suite (BSD-3-Clause); its inputs reach the table only where `target` accepted them.

Disagreements the run printed: none left. The first run (2026-12-22) found one, fixed the same day: `http://[1:2:3:4:5:6::1.2.3.4]`
was written out although ada refuses it (`std.Io.net.Ip6Address.parse` is laxer than the WHATWG IPv6 parser, see
`ipv6Literal` in `src/root.zig`). IPv6 hosts are compared by address: `target` keeps the literal as typed, lower-cased,
ada writes the canonical form (`[2001:db8:0:0:0:0:0:1]` against `[2001:db8::1]`).
