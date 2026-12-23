# `qpack` — specification

## Maturity

**Grade:** *(written by `zig build gen-catalog` — never by hand)*

**Scope:** core — litespeedtech/ls-qpack 2.7.1 (surveyed 2026-12-23; all of RFC 9204 on both sides; gaps: incremental decoding of one section, a per-field no-index mark, flow-control aware instruction output — Backlog)

**Audit:** review none · mutation 2026-12-23 (214/229, 15 eq) · src 53820052e417fdd9

**Hardening:** fuzz 2026-12-23 (encoder stream, sections, decoder stream 200,000 seeds each and the two-end model 50,000, ReleaseSafe, clean; every listed outcome reached) · ct n/a — no key material and no constant-time claim (header values steer table lookups by design, see Security) · panic 2026-12-23 (every public entry point; caller data and peer data are errors)

**Performance:** ref 0.66–1.35× litespeedtech/ls-qpack 2.7.1 · fastest ? (measured 2026-12-23)

**Known defects:** none recorded

**Downstream consumer:** no

**Anchor grade:** class A · oracle EXTERNAL

## Compared with

Surveyed 2026-12-23 per `SURVEY-PLAYBOOK.md`; stars and activity as of that date. Read: READMEs, ls-qpack's public header and, for what a library does with a dynamic table, the named lines of quiche's decoder and of h3's connection.

| Project | Language | Licence | Stars | Last release / push | What a user notices against this module |
|---|---|---|--:|---|---|
| [litespeedtech/ls-qpack](https://github.com/litespeedtech/ls-qpack) — **reference** | C | MIT | 87 | v2.7.1 (2026-11-22) | Full encoder and decoder with the dynamic table. Decodes a section as its octets arrive; per-field encoder flags (never index, no index, no history). |
| [ngtcp2/nghttp3](https://github.com/ngtcp2/nghttp3) | C | MIT | 1.2k | v1.20.0 (2026-12-20) | Full QPACK inside an HTTP/3 library (README); not timed here. |
| [quic-go/qpack](https://github.com/quic-go/qpack) | Go | MIT | 47 | v0.6.0 (2025-11-19) | Static table and literals only; no dynamic table (README). |
| [cloudflare/quiche](https://github.com/cloudflare/quiche) | Rust | BSD-2-Clause | 12.9k | 0.30.2 (2026-12-18) | QPACK inside a QUIC + HTTP/3 stack; its decoder carries a TODO in place of a dynamic table (`h3/qpack/decoder.rs`). |
| [hyperium/h3](https://github.com/hyperium/h3) | Rust | MIT | 911 | pushed 2026-12-10 | HTTP/3; the connection code calls the stateless encode and decode (`connection.rs`), so the dynamic table is not used. |
| [ericsssan/zhttp3](https://github.com/ericsssan/zhttp3) | Zig | MIT | 1 | pushed 2026-12-23 | HTTP/3 and QPACK, pre-release; static-only QPACK in the connection (README). |
| [c4milo/colibri](https://github.com/c4milo/colibri) | Zig | Apache-2.0 | 9 | pushed 2026-12-23 | HTTP/1.1–3 with QPACK and no allocator (README; its dynamic table support not checked). |

**Where we are ahead:** the dynamic table on both sides, which the Go and the two Rust libraries above do not give a user; encoding with a 4 KiB table at 0.66–0.69× ls-qpack's cycles; decoded values are wiped and sensitive fields stay out of the table by default. **Where we are behind:** decoding 1.06–1.35× and static-only encoding 1.16–1.20× ls-qpack's cycles; on response headers with a 4 KiB table 6 % more octets (0.162 against 0.152 of the raw size); no incremental section decoding.

## What this module is, and what it is not

QPACK only. No HTTP/3 frames, stream types, SETTINGS encoding or QUIC: the
caller moves the octets. No message validation (pseudo-header order, forbidden
characters, `content-length`): that is the HTTP layer's job (RFC 9114 4.3).

## Wire format / algorithm

RFC 9204. Huffman code and prefix integers are those of RFC 7541 (4.1). The
RFC text decides; `tools/gen_tables.py --check` holds the two tables to it.

Design points a reader cannot take from the code at once:

- **Eviction safety** (2.1.1): the encoder keeps, per unacknowledged section,
  its Required Insert Count and the lowest index it references. Eviction is
  FIFO, so nothing below min(Known Received Count, lowest referenced index)
  is needed by anyone; no per-entry counters.
- **Blocking** (2.1.2): a stream is at risk while it has a section whose
  Required Insert Count exceeds the Known Received Count. A new risky
  reference is taken only on a stream already at risk or while fewer streams
  than the peer allows are.
- **Draining** (2.1.1.1): an entry whose older bytes plus the free space are
  under an eighth of the capacity is duplicated instead of referenced.
- **Insertion**: a field of at most three quarters of the capacity is inserted
  when first seen while there is free room, afterwards only when its hash is
  among the last 128 fields that were not inserted.
- **Table lookup** by hash of (name, value) and of the name, newest entry only,
  verified against the octets.
- **Initial capacity** is zero (3.2.3): the encoder sends Set Dynamic Table
  Capacity once the peer's SETTINGS are known.

## Security

Compression that reuses earlier fields leaks by length whether a guess matched
(RFC 9204 7.1). Fields marked `sensitive`, and by default `authorization`,
`proxy-authorization` and `cookie` values under 20 octets, are written as
literals with the never-indexed bit, are never inserted and their values are
not Huffman coded. Everything else is compared and hashed in variable time.

## Limits and refusals

| Bound | Default | Source |
|---|---|---|
| table capacity | 4096, at most 1 MiB (`max_table_capacity_limit`) | SETTINGS; the ceiling is ours |
| blocked streams | 16, at most 4096 (`max_blocked_streams_limit`) | SETTINGS; the ceiling is ours |
| decoded field section, name + value + 32 per field | 64 KiB | RFC 9114 4.2.2 |
| octets held for blocked sections | 64 KiB | ours: the peer chooses what blocks |
| decoder stream octets queued | 16 KiB | ours: nothing forces a caller to take them |
| one encoder-stream string | the table capacity (four times it while Huffman coded) | no entry could hold more |
| unacknowledged sections tracked by the encoder | 1024, at most 4096 | ours: past it, sections use no dynamic table |
| integer | 62 bits, 10 octets | RFC 9204 4.1.1 |

`FieldSectionTooLarge`, `BlockedBytesExceeded`, `StreamBlocked` and
`DecoderStreamBacklog` leave the decoder usable; `DecompressionFailed`,
`TooManyBlockedStreams`, `EncoderStreamError` and `DecoderStreamError` are
connection errors.

## Anchoring

- **External anchor:** the exchange of RFC 9204 Appendix B, octet for octet on
  both sides (`src/rfc_test.zig`); the tables generated from the RFC texts.
- **External anchor:** `zig build interop-qpack` (`tools/interop.zig`): 528
  files written by six other encoders decode to their source fields, and
  ls-qpack's decoder reads what our encoder writes.
- **External anchor:** `src/testdata/coder_vectors.txt`, Huffman verdicts of
  golang.org/x/net/http2/hpack and prefix integers at every boundary, made by
  `tools/go_vectors`.
- **Re-derived:** the table-driven Huffman decoder against a bit-by-bit reading
  of RFC 7541 5.2 (every two-octet input, random and damaged ones).

## Verification

`scripts/modtest qpack`. By area: `rfc_test.zig` (RFC vectors, static table),
`limits_test.zig` (refusals, limits, chunking, blocking, reference tracking),
`vectors_test.zig`, unit tests beside the code. Fuzz: `QPACK_FUZZ=<runs>`
drives the encoder stream (whole against chunked), field sections, the decoder
stream and a model of both ends with delayed, reordered and cut streams, in
which equal fields must come out and nothing may stay blocked. No ctgrind rows.
The card's `**Audit:**` line is the current mutation score.

## What is deliberately not done

- **Sharing code with `http`'s HPACK now.** `qpack` does not depend on `http`,
  not even in tests: the HTTP/3 layer may live in or below `http`, which would
  then import `qpack`. See Backlog.
- **Message validation** — the HTTP layer's (above).

## Open

No security review by a second reader yet. nghttp3 is not timed.

## Backlog / deferred

- **One shared Huffman and prefix-integer coder for `http.hpack` and `qpack`**
  (`modules/http/src/hpack.zig`; `modules/qpack/src/huffman.zig` and
  `wire.zig`): two implementations of the same RFC 7541 code. Needs a small
  module both import.
- **Incremental section decoding**: `decodeSection` takes the whole HEADERS
  payload; ls-qpack and nghttp3 decode as octets arrive.
- **A per-field "do not insert" mark** without the never-indexed bit, for
  values the caller knows will not repeat.
- **Flow control** (2.1.3): `encodeSection` appends instructions without
  knowing the encoder stream's credit; a caller with little credit can only
  choose `static_only`. Needs a byte budget argument.
- **Insertion policy**: 0.162 against ls-qpack's 0.152 on response headers.
- **Decode and static encode speed**: 1.06–1.35× and 1.16–1.20×.
