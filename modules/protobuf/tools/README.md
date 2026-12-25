# `protobuf` verification instruments

Two things live here, and they answer different questions.

Only two kinds of instrument are kept here (`CONVENTIONS.md` §9): recipes for data the
tests pin, and oracles that drive a foreign implementation through the public API or
wire format. The audit's mutation runners and per-finding probes were deleted on
2026-09-17; what they found is pinned by tests in `src/` or filed as open findings.

**`interop.zig` + `reference.py`** (already present) freeze the reference
implementation's output into `../src/testdata/` so the module's own tests can
replay it without a Python. That is the ANCHOR, taken once.

**Everything else is the differential rig**: it runs this module and Google's
own implementation side by side over the same bytes and compares them
answer-for-answer, live. An anchor catches a regression against what was true
once; the rig catches a disagreement on inputs nobody thought to freeze —
including inputs no correct encoder would ever produce.

None of it is wired into `zig build`. It needs a foreign toolchain (`pip install
protobuf`), which is why it is here and not in `src/` (`CONVENTIONS.md` §9).

## The rig, and how to run it

    zig build-exe --dep protobuf -Mroot=probe.zig \
        -Mprotobuf=../src/root.zig -O ReleaseSafe    # produces ./probe
    python3 camp2.py                                  # the hostile corpus
    python3 camp1.py 5000                             # well-formed round trips
    python3 camp5.py 50000 200000                     # the big anchor run

`gen.py` expects the built `probe` beside it. Both sides speak one line
protocol — `d <schema> <hex>` to decode, `r <schema> <hex>` to decode and
re-encode; each answers `OK <dump>` or `ERR <reason>` — so a comparison is a
string comparison and nothing is interpreted twice.

⚠ The two sides must declare the SAME schemas. `probe.zig`'s `Wide` and
`oracle.py`'s `SCHEMAS["Wide"]` are field-for-field identical (numbers 1–17,
same kinds), and so are the other four. If you add a field to one, the rig
silently stops comparing what you think it compares.

| tool | question it answers | why this tool and not a test |
|---|---|---|
| `probe.zig` | What does THIS module do with these bytes? | The module side of the line protocol. A program, not a test, so the same binary can be fed a corpus of any size. |
| `oracle.py` | What does Google's implementation do with them? | Builds descriptors at run time (`descriptor_pb2` + `descriptor_pool`), so no `.proto` and no `protoc` — only `pip install protobuf`. |
| `gen.py` | — | Generates random well-formed messages and drives both sides, pairing their answers. |
| `classify.py` | Is this an agreement, a value difference, or a policy difference? | Three outcomes that must be counted apart; see the file. |
| `camp1.py` | Do we agree on well-formed messages, decoding and re-encoding? | The baseline: if this diverges, nothing else is worth running. |
| `camp2.py` | Do we agree on ~120 hand-built pathologies? | Non-minimal varints, field 0, wire types 3–7, 4 GiB length claims, packed/unpacked confusion, overlong UTF-8, 200-deep nesting. Hand-written because a random generator does not produce these. |
| `camp4.py` | Do we agree on randomly corrupted messages? | Decision parity under mutation — the shape a hostile input actually has. |
| `camp5.py` | — | The long run: well-formed plus mutated, every divergence bucketed by CAUSE, including the ones known to be artifacts of the oracle. |

## ⚠ Known, and deliberate

- **The campaigns differ in whether a divergence is a failure, and deliberately
  so.** `camp1.py` exits non-zero on any divergence: its inputs are the
  reference's own output, so there is no artifact class and no room for a
  judgement call. `camp5.py` does not, because its own classifier knows
  divergences that are artifacts of the oracle (NaN payload normalisation,
  fields the reference reports as unknown because the tag was non-minimal), and
  failing on those would cry wolf every run. Read its buckets instead. `camp2.py`
  and `camp4.py` sit between the two — see their headers.

## The conformance suite (`interop.zig --testee`, `freeze_suite.py`)

`conformance_testee.zig` is the program the official suite tests: `interop-protobuf --testee`, started by the suite's runner. It
answers for `TestAllTypesProto3` (`../src/suite_proto3.zig`), binary, JSON and text format, and skips everything else. Taken 2026-12-25 with
the runner of protobuf v36.2 (commit `2c74169b34066ceb8ddb6b882fcb3fb32d737a55`):

1. Build `conformance_test_runner` in a checkout of that tag (`cmake -Dprotobuf_BUILD_CONFORMANCE=ON`), or compile
   `conformance/*.cc` against installed libraries of the same version.
2. `zig build install-interop-protobuf`, then
   `conformance_test_runner --enforce_recommended --maximum_edition 2023 --failure_list empty.txt
   --text_format_failure_list text_failures.txt testee.sh`, `testee.sh` being `exec zig-out/interop/interop-protobuf --testee`
   (the runner passes no arguments). Expected: SPEC.md, *Verification*. `text_failures.txt` is the list of named exceptions
   there, one test name a line.
3. To freeze: the runner starts one process for the binary and JSON suite and a second one for the text format suite. Give
   each its own record (`--testee --record record.$$` in `testee.sh`) and make the runner print the name of each test: one
   `fprintf` in `ForkPipeRunner::RunTest`, the protocol does not carry names. Then
   `python3 freeze_suite.py json record.<first> names.txt > ../src/testdata/suite_json.zig`,
   `python3 freeze_suite.py text record.<second> names.txt > ../src/testdata/suite_text.zig` and `zig fmt` both.

Freeze only after a green run: the answers in the files are this module's own, and the suite is what vouches for them.

## `gen_text_goldens.go` (2026-12-25)

Recipe for `../src/testdata/text_goldens.zig`: what protobuf-go's `prototext` (v1.36.12, public API, `dynamicpb`) reads. With
that version in a `go.mod`, and the descriptor set of the next section:

    go run gen_text_goldens.go set.pb v1.36.12 > ../src/testdata/text_goldens.zig && zig fmt ...

A new difference shows in `text_replay_test.zig`, which lists the intended ones.

## `gen_json_goldens.go` (2026-12-25)

Recipe for `../src/testdata/json_goldens.zig`: what protobuf-go's `protojson` (v1.36.12, public API, `dynamicpb`) reads and
writes. With that version in a `go.mod` and `protoc`:

    protoc --proto_path=<protobuf>/src --include_imports --descriptor_set_out=set.pb google/protobuf/test_messages_proto3.proto
    go run gen_json_goldens.go set.pb v1.36.12 > ../src/testdata/json_goldens.zig && zig fmt ...

A new difference shows in `json_replay_test.zig`, which lists the intended ones with their reasons.

## `gen_core_vectors.py` (2026-10-04)

Recipe for `../src/testdata/core_vectors.zig`: the reference (Python `protobuf`, public API
only, descriptors built at run time) on `oneof`, `map` and the well-known types — its bytes for
messages built in the script, and its parse verdict (re-serialized) on hand-made non-canonical
inputs. `python3 gen_core_vectors.py > ../src/testdata/core_vectors.zig && zig fmt ...`. The
script's schema `core.C` must stay field for field identical to `core_test.zig`'s `C`.
