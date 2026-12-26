# qpack

**QPACK** field compression for HTTP/3 (RFC 9204): encoder and decoder,
sans-I/O. std-only, no external dependencies.

- **Decoder:** the static and dynamic table, the encoder stream in chunks of
  any size, a field section as its octets arrive (`sectionReader`), every
  field line representation, blocked streams with resume,
  Section Acknowledgment, Stream Cancellation and Insert Count Increment.
- **Encoder:** three policies (static table only; dynamic table without ever
  blocking a stream; dynamic table with blocking), Huffman coding when it is
  shorter, insertion and duplication, capacity changes, and it never evicts an
  entry the decoder may still need. `encodeSectionWith` keeps to the encoder
  stream's flow-control credit and takes a per-field do-not-insert mark.
- **Limits:** table capacity, blocked streams, decoded field section size
  (RFC 9114 4.2.2), octets held for blocked sections and queued for the decoder
  stream. Hostile input is an error, never a panic; errors map to the RFC's
  three codes with `errorCode`.
- **Secrets:** `authorization`, `proxy-authorization` and short `cookie`
  values are never indexed and never Huffman coded (RFC 9204 7.1); mark other
  fields with `Field.sensitive`. Decoded values are wiped on `deinit`.
- **Platform:** any. **Role:** codec. **Concurrency:** one owner per encoder or
  decoder.

## Use

The caller owns the QUIC streams. Each side of a connection has one `Encoder`
(for what it sends) and one `Decoder` (for what it receives).

| You have | Call | Send |
|---|---|---|
| your own SETTINGS to write | `Decoder.settings` | its two numbers, as SETTINGS |
| the peer's SETTINGS | `Encoder.setPeerSettings` | the instructions, on your encoder stream |
| header fields | `Encoder.encodeSection` (or `encodeSectionWith`) | instructions on the encoder stream, the section in a HEADERS frame |
| octets of the peer's encoder stream | `Decoder.feedEncoderStream`, then `try nextUnblocked` until null | — |
| a HEADERS frame payload | `Decoder.decodeSection` (`.fields` or `.blocked`) | — |
| a HEADERS frame in pieces | `Decoder.sectionReader(id, len)`, `feed` until `done`, `finish` | — |
| after either of the two | `Decoder.writeDecoderStream` | its output, on your decoder stream |
| octets of the peer's decoder stream | `Encoder.feedDecoderStream` | — |
| a stream reset or abandoned | `Decoder.cancelStream` (also cancels an open reader) | (queued for `writeDecoderStream`) |

Advertise what `Decoder.settings` returns, not the values you passed: the
options are clamped, and both ends count in the advertised capacity. With
0-RTT, call `setPeerSettings` with the remembered values and again with the
real ones; see its documentation for what closes the connection.

A whole exchange, built by `zig build check-examples`:
[`example/main.zig`](example/main.zig).

## Measured

Against [ls-qpack](https://github.com/litespeedtech/ls-qpack) 2.7.1 (C) over
the request and response sets of the
[QPACK interop corpus](https://github.com/qpackers/qifs), `zig build
bench-qpack`, user-mode cycles, ours / ls-qpack, three runs (2026-12-23,
i7-7920HQ, before the changes of 2026-12-26):

| | requests | responses |
|---|--:|--:|
| encode, static table only | 1.17× | 1.31× |
| encode, 4 KiB table | 0.69× | 0.69× |
| decode, static table only | 1.34× | 1.19× |
| decode, 4 KiB table | 1.34× | 1.08× |

Octets sent over names plus values, ours / ls-qpack: static 0.647 / 0.646 and
0.616 / 0.616; with a 4 KiB table 0.231 / 0.232 and 0.162 / 0.152.

Provenance: clean-room from RFC 9204 and RFC 7541; `src/static_table.zig` and
`src/huffman_table.zig` are the normative tables of those RFCs, generated from
their text by `tools/gen_tables.py`. No implementation's source was ported.
ls-qpack (MIT) is the reference studied and compared: its README, its public
header and its behaviour.
ls-qpack (MIT) and the interop corpus (MIT) are used as a black-box oracle by
the programs in `tools/`; nothing of them is committed.
