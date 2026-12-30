# `dns` verification instruments

Nine instruments. Two are wired into `zig build`; seven are run by
hand. They live here rather than in `src/` because each needs something
`zig build test-dns` must not require — a foreign toolchain (dnspython), a real
socket and a second schedulable thread, or the live internet
(`CONVENTIONS.md` §9).

Only two kinds of instrument are kept here (`CONVENTIONS.md` §9): recipes for data the
tests pin, and oracles that drive a foreign implementation through the public API or
wire format. The audit's mutation runners and per-finding probes were deleted on
2026-09-17; what they found is pinned by tests in `src/` or filed as open findings.

Figures below were measured on 2026-09-16 against the tree as it stands.

## Already wired into the build (read their own headers first)

| tool | what it is |
|---|---|
| `interop.zig` | `zig build interop-dns` — the `Resolver` against a hostile loopback UDP server over a real socket, plus the `--capture` recorder that turns each exchange into a committed frame in `src/testdata/` which `test-dns` replays with no socket, no thread and no clock. `zig build check-interop` compiles it on every run as a rot guard. |
| `live.zig` | Real-internet checks — recursive UDP and TCP, a reverse PTR, three DoH shapes and DNS over QUIC. A program rather than seven tests, because a slow DNS server is not a defect in this module and must not redden the gate. |

Both carry a long argument in their own headers for why they are programs and
not tests. That argument is the reason the hostile-stub harness the 2026-09-04
audit carried (`run.sh` + `stub.py` + `driver.zig` + its own `build.zig`) is
**not** here: `interop.zig` covers the same ground, is in the gate, and its
frames are committed.

## RFC 2136 update + TSIG (2026-10-16)

`tsig_oracle.py` regenerates `src/tsig_vectors.zig` (dnspython-signed messages and an UPDATE with
every operation, rendered uncompressed so they are byte-comparable):

    python3 -I modules/dns/tools/tsig_oracle.py > modules/dns/src/tsig_vectors.zig

`update_server.py check` is the live peer: a dnspython RFC 2136 server (TSIG keys per algorithm,
BIND-style error replies), BIND's `nsupdate` as a control, then `zig build interop-dns --
--update-server PORT` (`update_interop.zig`), then BIND's `dig +norec` reading back what we left.
It builds, so run it under `hw run`:

    hw run -- python3 -I modules/dns/tools/update_server.py check

It exits non-zero when any check fails (its first run caught the ARCOUNT-not-restored resend bug
in `update.send`).

## DNS over QUIC against quic-go (2026-12-30)

`doq_peer/` is a DNS over QUIC server (RFC 9250) on quic-go v0.60.0, the version `quicio`'s peer pins, for a loopback
address only. It makes its own certificate for `localhost`, answers A and TXT questions, counts its connections (asked
through the name `conns.…`), gives session tickets and takes 0-RTT data (the name `session.…` is answered with how the
query's connection was made: 1 with a ticket, plus 2 its 0-RTT data taken, plus 4 the query read before the handshake
was complete), and closes the connection with DOQ_PROTOCOL_ERROR when a client breaks the framing: a
wrong length, a Message ID other than 0, not exactly one question. A message without the end of its stream gets no
answer. `doq_interop.zig` is our half, reached through
`interop-dns`; the certificate is read from the file the peer wrote, so chain and name are verified. By hand, the Go
modules from the local cache:

    (cd modules/dns/tools/doq_peer && GOPROXY=off go build -o "$OLDPWD/.zig-cache/interop-dns/doq_peer" .)
    sleep 300 | .zig-cache/interop-dns/doq_peer -cert-out .zig-cache/interop-dns/doq.pem &   # prints "port N"
    hw run -- zig build interop-dns -- --doq-server N .zig-cache/interop-dns/doq.pem

Twelve checks, each a line `ok:` or `FAIL:`; non-zero when one fails (four of them since resumption and 0-RTT: a
connection made with the ticket of the one before, a query the peer read from 0-RTT data, a query after it, and an
UPDATE that waits for the handshake). The peer ends when its input does. Its first run
passed; what it adds to `src/doq_test.zig`, whose server is this collection's own `quic`, is a second implementation's
reading of the handshake, the streams and the framing. A public server is in `live.zig` (`--check doq`).

## Go dnsmessage oracle (frozen, replayed by `test-dns`)

`tools/go_oracle/` asks golang.org/x/net/dns/dnsmessage v0.59.0 about this module's own message and
query tables and writes `src/go_oracle_vectors.zig`, which `src/go_oracle.zig` replays with no Go:

    cd modules/dns/tools/go_oracle && GOPROXY=off go run . -out ../../src/go_oracle_vectors.zig

Divergences are listed in `src/go_oracle.zig` with dnspython 2.8.0 as the tiebreaker.

## Speed against Go dnsmessage (`bench.zig`)

`zig build bench-dns` (always ReleaseFast, not part of any lane) times `encodeQuery` and `decode`
against golang.org/x/net/dns/dnsmessage v0.59.0 (`tools/go_bench/`, the pin of `go_oracle`, offline)
on five workloads of 64 fixed-seed inputs each (`enc_query`, `dec_small`, `dec_big`, `dec_ptr`,
`names_deep`); the header of `bench.zig` says exactly what each side does. Counts must agree or the
run fails; the last line is the card's `**Performance:**` text. Run it under `hw run --slots 4`.

## Is the decoder's answer the same as a second implementation's?

    modules/dns/tools/gen_corpus.py 25000 1 > .zig-cache/dns-oracle/corpus.hex
    scripts/lib/capped zig build-exe --cache-dir .zig-cache \
      -femit-bin=.zig-cache/dns-oracle/probe_dump \
      --dep msg -Mroot=modules/dns/tools/probe_dump.zig \
      --dep testkit -Mmsg=modules/dns/src/message.zig \
      -Mtestkit=modules/testkit/src/root.zig
    .zig-cache/dns-oracle/probe_dump .zig-cache/dns-oracle/corpus.hex \
      .zig-cache/dns-oracle/zig.txt
    modules/dns/tools/oracle_dnspython.py .zig-cache/dns-oracle/corpus.hex \
      .zig-cache/dns-oracle/zig.txt

`gen_corpus.py` writes seeded hostile packets (truncations, byte flips,
compression pointers into the middle of the packet, RDLENGTH off by one).
`probe_dump.zig` renders what `decode` made of each — **that format is an
interface**, `oracle_dnspython.py` parses it, so changing a field means changing
the parser in the same commit. The oracle compares the security-relevant
projection: accept/reject plus every owner name, type, class and RDATA name.

Measured, and **pinned** (`gen_corpus.py 25000 1`, dnspython 2.8.0):

| | packets |
|---|---|
| both accept | 6 187 |
| `dns` accepts, dnspython rejects | 2 538 |
| `dns` rejects, dnspython accepts | 130 |
| both reject | 22 322 |
| total | 31 177 |

### Why those 2 538 are not a defect, and why the check is a pin rather than a threshold

The first version of this oracle failed whenever the "we accept, they reject"
count was non-zero. That was wrong in an instructive way: on a hostile random
corpus it is *always* non-zero, so the instrument **could only fail** — the
mirror image of the "cannot fail" defect, built by hand hours after that same
shape was found and fixed in `tc`'s reach probe.

The two implementations differ by design. `dns` decodes the wire for the record
types it knows and keeps the rest as RAW; dnspython parses every type
semantically. Of the 2 538: **1 620 are dnspython `FormError` and 833
`BadEDNS`** — its own strictness about RDATA and EDNS. The remaining 85
(`BadLabelType`, `BadPointer`) were **sampled, not exhausted**: the three
inspected were each a name inside the RDATA of a type this module stores as
RAW, i.e. the same scope difference. The other direction (130) is 121
`BadRecord` — this module being deliberately stricter about RDATA overrunning
RDLENGTH.

So the useful question is not *do they differ* but *did the difference move*.
The counts are pinned against a fingerprinted corpus (SHA-256 in the script);
any movement fails the run and names which count moved. Against any other
corpus it reports and exits 0. If dnspython itself moves, re-pin deliberately —
do not widen the check.

Demonstrated 2026-09-16 that each branch works: pinned corpus → exit 0; a
truncated probe output → exit 2 naming the misalignment; an unpinned corpus →
reported, exit 0.
