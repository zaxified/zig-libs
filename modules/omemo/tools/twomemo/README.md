# twomemo — differential oracle for `omemo`

A Python harness (`harness.py`) around [python-twomemo](https://github.com/Syndace/python-twomemo)
**2.1.0** (MIT), the OMEMO 2 backend of python-omemo, that plays one side of an OMEMO 2
conversation against this module. Two scenarios, six stages:

    a   twomemo = Alice, Zig = Bob      0_zig 1_voz(a1) 2_zig 3_voz(a3) 4_zig 5_voz(a5)
    b   Zig = Alice, twomemo = Bob      0_voz(b0) 1_zig 2_voz(b2) 3_zig 4_voz(b4)

Content: a key exchange with a one-time prekey (three key exchanges delivered out of order),
an empty OMEMO message as the answer, payload messages (key material through the ratchet and
the XEP-0384 payload layer), plain messages out of order, both directions of the ratchet.
Fixtures go to `../../src/testdata/twomemo/<scenario>/` (throwaway keys; random, so a
regeneration changes every byte, the committed set is self-consistent). The default tests
replay them; nothing here runs by default.

## Pinned versions (`requirements.txt`, sha256 per wheel)

twomemo 2.1.0, omemo 2.1.0, doubleratchet 1.3.0, x3dh 1.3.0, xeddsa 1.2.0 (all MIT, Syndace),
plus cryptography 51.0.1, cffi 2.1.1, pycparser 3.12, protobuf 7.36.2, pydantic 2.14.4,
pydantic-core 2.50.5, annotated-types 0.8.0, typing-extensions 4.16.0, typing-inspection 0.4.5.
All are wheels (cp314, manylinux x86_64 or pure); `top.txt` is the list of top-level requirements.

## Supply-chain review and its limits

* The wheels were downloaded with `pip download --only-binary :all:` (nothing installed, nothing
  executed), every distribution, its licence metadata and its file list reviewed before the
  install; the install was approved by the owner.
* Install is offline and hash-pinned: `setup.sh` runs `pip install --no-index --require-hashes
  --only-binary :all:` with `PIP_CONFIG_FILE=/dev/null` into a droppable venv under `.zig-cache`.
  No sdist is built, so no build script runs.
* **Not source-reviewed:** the prebuilt native code in the wheels (xeddsa/libxeddsa,
  cryptography, protobuf, pydantic-core, cffi). Source of libxeddsa: github.com/Syndace/libxeddsa (MIT).
  The pins and hashes bind these exact binaries, nothing more.
* Containment: the harness runs as `unshare -rn .zig-cache/twomemo-venv/bin/python -I harness.py`
  (no network, isolated mode) and writes only into the fixture directory it is given.

## Reproduce

    # wheels (once; dist/ is git-ignored)
    cd modules/omemo/tools/twomemo && pip download --only-binary :all: --no-deps -d dist -r requirements.txt
    # venv (offline, hash-pinned)
    hw run --slots 1 --name e3-pip -- modules/omemo/tools/twomemo/setup.sh
    # live run, regenerates the fixtures and checks both directions
    OMEMO_INTEROP_LIVE=$PWD/modules/omemo/tools/twomemo hw run --slots 1 --name e3-live -- scripts/modtest omemo --fresh

The live run writes its exchange into `.zig-cache/omemo-live` (or `OMEMO_INTEROP_OUT`, absolute). To refresh the
committed fixtures, add `OMEMO_INTEROP_OUT=$PWD/modules/omemo/src/testdata/twomemo` and review the diff.

`stage.sh <stage> <scenario> <fixtures-dir>` runs one Python stage; the Zig side of the live
test calls it between its own stages.
