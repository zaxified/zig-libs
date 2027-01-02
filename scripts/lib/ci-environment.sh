#!/usr/bin/env bash
# Close the environment gaps `scripts/test.sh` reports, on a hosted runner.
#
# Usage: scripts/lib/ci-environment.sh [tests|interop|ctgrind|all]   (default: tests)
#
# ⭐ TWO ROLES SINCE 2026-09-06, AND THE SPLIT IS THE POINT OF THIS HEADER.
# Until that day one list served every lane, and it was written when every one
# of these peers was reached from inside a module's own test binary. Then six
# modules were separated from their interop programs (`f3dbf38d`, `f42cc67a`):
# `test-dtls` stopped compiling a wolfSSL peer with `cc`, and `test-grpc`,
# `test-protobuf`, `test-brotli`, `test-jinja` and `test-poseidon` stopped
# spawning `python3` — each now replays a committed transcript and passes on a
# host with no compiler, no Python and no packages at all. The peers those six
# need did not become useless; they moved to `zig build interop-<m>`, which is
# what RE-TAKES the transcripts. So:
#
#   tests    — what a lane that RUNS tests or examples needs. Every item here
#              is reached by a test binary or an example: the two sysctls, the
#              yaml conformance corpus, opcua's container and its asyncua venv,
#              imap's pymap venv, and the `websockets` package the websocket
#              EXAMPLE judges itself against.
#   interop  — what `zig build interop-<m>` needs, and NOTHING here is reached
#              by any test: a C compiler and wolfSSL headers (dtls), and
#              jinja2 / sympy / brotli / protobuf / pyarrow, a grpcio venv and an
#              asyncua venv (the Python-driven ones; `signal` needs only
#              python3, `dns` no peer at all). Since 2026-10-07 also the
#              peers of the thirteen formerly local-only programs (netns
#              tools, mosquitto, FastAPI, h2spec, chronyd, rsyslog, bun) and
#              the userns sysctl it shares with `tests`.
#   all      — both, for a machine that will do both.
#
# ⛔ THE `interop` HALF IS NOT DELETABLE, and that is the whole reason it is a
# role rather than a removal. A transcript nobody can RE-TAKE is a frozen
# anchor: it can never be extended, corrected, or re-derived, only trusted.
# This repository has already lost one that way — `modules/dnssec`'s
# independent-oracle vectors credited two scratchpad paths that are not in the
# repo, and `scripts/gen/gen-dnssec-oracle.sh` had to be written from scratch to
# make the anchor re-takeable again. Six transcripts landed on 2026-09-06;
# keeping the recipe installable is what stops all six going the same way.
#
# ⚠ WITH ONE EXCEPTION IN THE `tests` ROLE, AND IT IS THE LOUD KIND:
# `websockets` backs an EXAMPLE, not a test, and an example that cannot reach
# its judge FAILS. See the comment on the pip line below.
#
# ⭐ ONE SCRIPT, EVERY JOB, and that is the point of it existing at all. Until
# 2026-08-15 this lived inline in the `full` job only, so the `scoped` job —
# the one that gates every push — ran with all six gaps open. That mattered
# more from the moment `test.sh changed` learned to escalate to the full gate
# on CI when the harness moves (see cmd_changed): the scoped job now sometimes
# runs EVERY module, and a lane that runs everything with no peers installed
# reports green over a large hole.
#
# ⚠ EVERY LINE IS ALLOWED TO FAIL, and that is not fail-open. test.sh re-probes
# the environment itself and prints what is still missing together with what it
# costs, so a failed install downgrades coverage LOUDLY rather than failing a
# lane over a package mirror. The arm64 lane is the case that needs this: not
# every one of these ships for aarch64. What must never happen is a gap closing
# silently, and that report is what prevents it — read it, do not assume this
# script worked.
#
# ⚠ That reasoning holds only for a package whose absence is a SKIP. When
# `websockets` fails to install, the lane goes red at `run-examples` — the `||
# true` buys nothing there, and the capability report naming it is the only
# thing that turns a traceback 400 steps into a build into an answer. It holds
# differently for the `interop` role: there, a failed install means the lane
# cannot re-take a transcript, and `zig build interop-<m>` says so by failing.
set -u

ROLE="${1:-tests}"
case "$ROLE" in
    tests | interop | ctgrind | all) ;;
    *)
        echo "ci-environment.sh: unknown role '$ROLE' (want tests, interop, ctgrind or all)" >&2
        exit 1
        ;;
esac
want() { [[ "$ROLE" == all || "$ROLE" == "$1" ]]; }
echo "ci-environment: role=$ROLE"

# ⭐ ONLY THE PEERS THE RUN WILL TAKE AGAINST (2026-11-25). The interop lane
# installed every peer on every run -- 15 minutes of a 90-minute lane, 12.5 of
# them the mqttz driver -- while the run re-took two programs (full CI
# 45488535147). CI now asks `scripts/test.sh interop-pending` first and passes
# the list as ZIGLIBS_INTEROP_ONLY; a group whose programs are not on it is
# skipped and says so. UNSET means everything (a developer machine, role
# `all`); set and empty means none. Cheap groups several programs share (the Go
# module caches, which also fetch the pinned go1.26.0 toolchain other oracles
# use, cargo fetch, apt-get update) stay unconditional: guarding them would buy
# seconds and risk a hidden coupling.
if [[ -n "${ZIGLIBS_INTEROP_ONLY+x}" ]]; then
    _INTEROP_ONLY=" $(tr -s '[:space:]' ' ' <<< "$ZIGLIBS_INTEROP_ONLY") "
    echo "interop takes this run:${_INTEROP_ONLY% }"
fi
# needs <module>...: true when any of them will be re-taken (or no list was given).
needs() {
    [[ -z "${ZIGLIBS_INTEROP_ONLY+x}" ]] && return 0
    local m
    for m in "$@"; do [[ "$_INTEROP_ONLY" == *" $m "* ]] && return 0; done
    return 1
}
not_needed() { echo "skipped: no take of $* in this run"; }
# ⭐ A BUILT PEER IS REBUILT ONLY WHEN ITS PIN MOVED (2026-11-25). Each build
# below writes what it was built from into a marker next to its output, and
# skips when the marker matches; CI restores those outputs from the
# `interop-peers` cache (ci.yml), so the mqttz driver (9-12.5 minutes per run)
# is built once per pin, not once per run.
built_from() { [[ -f "$1/.zig-libs-built" && "$(cat "$1/.zig-libs-built" 2>/dev/null)" == "$2" ]]; }
mark_built() { printf '%s\n' "$2" > "$1/.zig-libs-built"; }

# Quiet, but not silent: `apt-get -qq` still lets dpkg print a twenty-four line
# "(Reading database ... 5% ... 100%)" progress bar into a log that gets read by
# hand. The pty is what produces it.
#
# Acquire::Retries=3: apt retries a failed fetch itself (resolver hiccups such as
# "Temporary failure resolving security.ubuntu.com", tag CI 43040077339). Package
# NAMES stay unpinned on purpose: the Ubuntu archive rotates versions, and a pinned
# apt version breaks the install the day the archive drops it.
export DEBIAN_FRONTEND=noninteractive
APT_QUIET=(-y -qq -o Dpkg::Use-Pty=0 -o Acquire::Retries=3)

# ⚠ BOTH ROLES, not only `tests` (2026-10-07). The netns-backed interop
# programs (nftables, rawsock, wireguard, pathmtu, traceroute, sntp, syslog)
# enter `unshare -rn` themselves; on the interop lane this block used to be
# skipped, the capability report said "unshare -rn unavailable", and those seven
# oracles could only ever run on a developer machine.
if want tests || want interop; then
echo "::group::userns"
# Ubuntu restricts unprivileged user namespaces via AppArmor (24.04 and 26.04
# alike), which is what makes `unshare -rn` fail on a stock runner. Without it
# the privileged tests of ten netlink-writing modules skip, and the gate's own
# words for that are "reported green while covering less".
echo 'kernel.apparmor_restrict_unprivileged_userns=0' \
    | sudo tee /etc/sysctl.d/60-zig-libs-userns.conf >/dev/null || true
sudo sysctl --system >/dev/null 2>&1 || true
unshare -rn true && echo "userns: OK" || echo "userns: still unavailable"

# Unprivileged ICMP sockets. The kernel default is the EMPTY range `1 0`, which
# is why icmp's three live tests — the ones that put a real echo request on the
# wire rather than encode one — skipped on every runner since CI existed.
echo 'net.ipv4.ping_group_range=0 2147483647' \
    | sudo tee /etc/sysctl.d/61-zig-libs-ping.conf >/dev/null || true
sudo sysctl --system >/dev/null 2>&1 || true
echo "ping_group_range: $(cat /proc/sys/net/ipv4/ping_group_range 2>/dev/null || echo unknown)"
echo "::endgroup::"
fi

if want tests; then

echo "::group::yaml conformance suite"
# yaml/yaml-test-suite is the LANGUAGE's own conformance corpus, written by
# people who did not write our parser. Without it the whole suite collapses into
# a single skipped test and the module is checked only against itself.
#
# ⚠ A network fetch at gate time, which nothing else here is. It is bounded
# (--depth 1, one branch) and failure is a reported gap rather than a red lane,
# but if this ever becomes flaky the honest fix is to cache the checkout, not to
# retry it.
#
# ⭐ LIVE, BUT KEYED (CI audit A8, 2026-11-14). Not pinned: the suite is a live
# oracle on purpose (modules/yaml/src/suite_test.zig) and its ledger turns any
# upstream change red. But a stamp only re-runs `test-yaml` when yaml's key
# moves, and the corpus was in no key -- so an upstream change waited for an
# unrelated yaml edit. The checkout now lives at a path named by its commit and
# ZIG_LIBS_YAML_SUITE points there; the variable's VALUE is in yaml's key.
YAML_SUITE_TMP="$HOME/.cache/zig-libs-yaml/yaml-test-suite-data"
if git clone -q -b data --depth 1 https://github.com/yaml/yaml-test-suite "$YAML_SUITE_TMP" 2>/dev/null \
    || [[ -d "$YAML_SUITE_TMP/.git" ]]; then
    yaml_rev="$(git -C "$YAML_SUITE_TMP" rev-parse HEAD 2>/dev/null)"
    yaml_dir="$HOME/.cache/zig-libs-yaml/suite-${yaml_rev:0:12}"
    [[ -e "$yaml_dir" ]] || ln -s "$YAML_SUITE_TMP" "$yaml_dir"
    [[ -n "${GITHUB_ENV:-}" ]] && echo "ZIG_LIBS_YAML_SUITE=$yaml_dir" >> "$GITHUB_ENV"
    echo "yaml-test-suite: OK, data@${yaml_rev:0:12}"
else
    echo "yaml-test-suite: clone failed"
fi
echo "::endgroup::"

echo "::group::open62541 container"
# opcua's container-backed live server interop.
#
# ⚠ open62541 publishes no aarch64 image. On the arm64 lane this pulls the
# amd64 one and podman says so in a single warning line; the tests then run
# under emulation, which on tag 2026-08-15 cost 540 s against amd64's 120 s.
# That is left as it is ON PURPOSE — an emulated peer is still a real
# third-party implementation and interop does not depend on the peer's ISA —
# but it is no longer invisible: test.sh compares the image architecture with
# the host's and reports the emulation, its cost, and that no native image
# exists. Whether the minutes are worth the coverage is the owner's call.
podman pull -q docker.io/open62541/open62541@sha256:c8eab97289fd58791824aa1a5a902ccb5548ef0ccb09653f743b1ed3b4eb42a3 >/dev/null 2>&1 \
    && echo "open62541: OK" || echo "open62541: pull failed"
echo "::endgroup::"

echo "::group::example judge + live-test venvs"
# ⭐ `websockets` IS NOT LIKE ANYTHING ELSE HERE, AND THAT IS WHY IT IS PINNED.
# Every other package in this script backs a TEST or an interop program, which
# skip or fail loudly when an import fails; this one backs an EXAMPLE, and
# `modules/websocket/example/main.zig` returns `error.PythonPeerFailed` rather
# than skipping — the whole point of that file is that an external judge
# actually runs. So a missing `websockets` is not reduced coverage, it is a red
# lane, which is exactly what the first push after `run-examples` learned to RUN
# the examples produced: 459/461 steps green and the gate red on
# `ModuleNotFoundError: No module named 'websockets'`, on a runner where nothing
# had ever installed it. The version is the one that example's own header claims
# to have been judged by; keep the two in step.
#
# PEP 668 marks the system interpreter externally-managed, hence
# --break-system-packages.
sudo pip3 install --break-system-packages -q --root-user-action=ignore \
    "websockets==15.0.1" >/dev/null 2>&1 || true
python3 -c 'import websockets; print("websockets:", websockets.__version__)' 2>/dev/null \
    || echo "websockets: MISSING"

# Two venvs, because each of these modules looks for one at a fixed path before
# falling back to a bare `python3` (or, for opcua, is pointed at one by
# OPCUA_PYTHON). Keep the paths in step with the probes in test.sh.
#
# ⚠ BOTH ARE REACHED BY A TEST, which is why they are in this role and grpc's
# venv is not: `opcua`'s asyncua client and `imap`'s pymap server are still
# spawned from inside those modules' own test binaries.
# Pinned (CI audit A8, 2026-11-14: the versions CI installed that day) -- an
# oracle that moves with no commit here moves the anchors it judges.
for spec in "opcua:asyncua==2.1.0 cryptography==50.0.2" "imap:pymap==0.36.7"; do
    name="${spec%%:*}"
    pkgs="${spec#*:}"
    python3 -m venv "$HOME/.cache/zig-libs-$name" >/dev/null 2>&1 || true
    # shellcheck disable=SC2086
    "$HOME/.cache/zig-libs-$name/bin/pip" -q install $pkgs >/dev/null 2>&1 \
        && echo "$name venv: OK" || echo "$name venv: install failed"
done
echo "::endgroup::"
fi

if want interop; then
echo "::group::interop: C toolchain + wolfSSL"
sudo apt-get update "${APT_QUIET[@]}" >/dev/null 2>&1 || true
if needs dtls; then
# dtls's live DTLS 1.3 peer, for `zig build interop-dtls` ONLY. wolfSSL
# specifically, because OpenSSL 3.5 and GnuTLS 3.8 have no DTLS 1.3 at all.
# ⚠ `test-dtls` has NOT needed this since 2026-09-06 -- it replays
# `src/testdata/wolfssl_transcript.txt` and passes 268/268 on a box with no
# compiler and no wolfSSL. This install exists so a lane can RE-TAKE that
# transcript. `build-essential` for the same reason: `tools/interop.zig`
# compiles the peer with `cc -lwolfssl`, and a hosted runner has cc already —
# it is named here so a slimmer image does not silently lose the anchor.
sudo apt-get install "${APT_QUIET[@]}" build-essential libwolfssl-dev >/dev/null 2>&1 \
    && echo "cc + wolfssl: OK" || echo "cc + wolfssl: install failed"
command -v cc >/dev/null 2>&1 && echo "cc: $(cc --version | head -1)" || echo "cc: MISSING"
[[ -e /usr/include/wolfssl/ssl.h ]] && echo "wolfssl headers: OK" || echo "wolfssl headers: MISSING"
else not_needed dtls; fi
# `zig build interop-wireguard` section D checks `conf` against the real `wg`;
# without it the program fails with FileNotFound (run 41622100028).
if needs wireguard; then
sudo apt-get install "${APT_QUIET[@]}" wireguard-tools >/dev/null 2>&1 \
    && echo "wireguard-tools: OK" || echo "wireguard-tools: install failed"
command -v wg >/dev/null 2>&1 && echo "wg: $(wg --version)" || echo "wg: MISSING"
else not_needed wireguard; fi
# The capability report in test.sh probes the websocket example's judge on
# every lane that wants `websocket`, the interop one included; without this it
# printed "1 MISSING PEER(S) THAT FAIL THE RUN" there (run 39169575780). Same
# pin as the `tests` role above — keep the two in step.
sudo pip3 install --break-system-packages -q --root-user-action=ignore \
    "websockets==15.0.1" >/dev/null 2>&1 || true
python3 -c 'import websockets; print("websockets:", websockets.__version__)' 2>/dev/null \
    || echo "websockets: MISSING"
echo "::endgroup::"

echo "::group::interop: python oracles"
# The four transcripts taken by a bare `python3`. PEP 668 marks the system
# interpreter externally-managed and these programs spawn `python3` with no
# venv of their own, so they have to land there.
#
# jinja's oracle is a REAL Python Jinja2 and its VERSION is part of the claim,
# not an implementation detail. The committed golden records `"jinja2": "3.1.6"`;
# a runner shipping a different one turned two of 337 corpus cases red for
# `replace` and `trim` with Markup arguments on 2026-08-15, and our output
# matched the golden byte for byte in both — the ORACLE had moved, which is
# exactly what a golden-vs-live test exists to catch. A gate must go red for our
# reasons, so this is pinned and bumped deliberately. `test.sh`'s capability
# report compares the installed version against the golden's own header.
# protobuf: the version protobuf's fixtures name in their header (4.21.12).
# Pinned to 7.36.2 on 2026-11-14 for one run, the reference turned stricter on
# two edge cases (`nonminimal_tag_stricter`, `field_number_out_of_range_stricter`,
# full CI 43645078985) -- a moved oracle. A bump re-takes the fixtures with it.
if needs jinja poseidon brotli protobuf arrow; then
if needs jinja poseidon brotli protobuf; then
sudo pip3 install --break-system-packages -q --root-user-action=ignore \
    "jinja2==3.1.6" "sympy==1.14.0" "brotli==1.2.1" "protobuf==4.21.12" >/dev/null 2>&1 || true
fi
# `interop-arrow` reads the writer's files back with pyarrow (modules/arrow/tools/check_ours.py), the version the
# arrow card's reference names. Its own install line: a resolver conflict here must not take the four above with it.
if needs arrow; then
sudo pip3 install --break-system-packages -q --root-user-action=ignore "pyarrow==26.0.1" >/dev/null 2>&1 || true
fi
python3 - <<'PY' || true
for mod, label in (("jinja2", "jinja2"), ("sympy", "sympy"),
                   ("brotli", "brotli"), ("google.protobuf", "protobuf"),
                   ("pyarrow", "pyarrow")):
    try:
        import importlib
        m = importlib.import_module(mod)
        print(f"{label}: {getattr(m, '__version__', 'present')}")
    except ImportError:
        print(f"{label}: MISSING")
PY
else not_needed jinja poseidon brotli protobuf arrow; fi

# ⚠ `grpc` takes protobuf TOO, and a venv does not see system site-packages.
# The first run of this script installed protobuf system-wide and grpcio into
# the venv, so the venv's interpreter — the one interop-grpc actually spawns —
# had grpcio and no `google.protobuf`, and the oracle script died on an import.
# List everything a venv's own scripts import; nothing outside it will help.
if needs grpc; then
python3 -m venv "$HOME/.cache/zig-libs-grpc" >/dev/null 2>&1 || true
"$HOME/.cache/zig-libs-grpc/bin/pip" -q install "grpcio==1.85.1" "protobuf==7.36.2" >/dev/null 2>&1 \
    && echo "grpc venv: OK" || echo "grpc venv: install failed"
else not_needed grpc; fi
# `interop-opcua` drives an asyncua peer; `scripts/test.sh interop` hands it
# OPCUA_PYTHON, the same venv the `tests` role builds for the module's live
# test. A venv and not the system pip above: asyncua pulls a newer
# `cryptography` than the apt-installed one, pip cannot replace an apt
# package, and the failed transaction took jinja2/sympy/brotli/protobuf down
# with it (2026-09-18, the lane's first real run: sympy went MISSING).
if needs opcua; then
python3 -m venv "$HOME/.cache/zig-libs-opcua" >/dev/null 2>&1 || true
"$HOME/.cache/zig-libs-opcua/bin/pip" -q install "asyncua==2.1.0" "cryptography==50.0.2" >/dev/null 2>&1 \
    && echo "opcua venv: OK" || echo "opcua venv: install failed"
else not_needed opcua; fi
echo "::endgroup::"

echo "::group::interop: Pebble (acme)"
# acme's anchor is Pebble, Let's Encrypt's test CA, run as a black-box binary
# by modules/acme/tools/pebble.sh from $PEBBLE_BIN (its default below). Pinned:
# the transcript records Pebble's behaviour, and a moved oracle must be a
# deliberate bump. A failed install is not hidden: pebble.sh then fails the
# interop-acme step by name.
if needs acme acmedns; then
PEBBLE_DIR="$HOME/.local/share/zig-libs/oracle-bin/pebble"
# Go 1.27 for this one build: Pebble takes ML-DSA keys only then.
if built_from "$PEBBLE_DIR" "pebble v2.10.3 go1.27.5"; then
    echo "pebble: v2.10.3 (cached)"
else
    GOTOOLCHAIN=go1.27.5 GOBIN="$PEBBLE_DIR" \
        go install github.com/letsencrypt/pebble/v2/cmd/pebble@v2.10.3 \
        github.com/letsencrypt/pebble/v2/cmd/pebble-challtestsrv@v2.10.3 >/dev/null 2>&1 \
        && mark_built "$PEBBLE_DIR" "pebble v2.10.3 go1.27.5" \
        && echo "pebble: v2.10.3" || echo "pebble: install failed"
fi
else not_needed acme acmedns; fi
echo "::endgroup::"

# ⭐ THE FORMERLY LOCAL-ONLY ORACLES (2026-10-07). Until this day thirteen
# interop programs ran on developer machines only (`local_only` in
# scripts/test.sh cmd_interop). Each group below installs one program's peers
# at the path that program looks in; a module leaves `local_only` once its
# program is green on this lane. Versions are the ones the committed vectors
# were taken with — a moved oracle must be a deliberate bump.
echo "::group::interop: netns peers (nftables rawsock wireguard pathmtu traceroute)"
# Every program that enters `unshare -rn` is listed, not only the five named
# above: the others use `ip` from the same install.
if needs nftables rawsock wireguard pathmtu traceroute dns dnssec netaddr sntp syslog; then
sudo apt-get install "${APT_QUIET[@]}" iproute2 nftables iputils-ping iputils-tracepath traceroute >/dev/null 2>&1 \
    && echo "ip/nft/ping/tracepath/traceroute: OK" || echo "netns tools: install failed"
# Loaded here because root inside an unprivileged user namespace cannot
# autoload a module: `ip link add type wireguard` there fails if it is absent.
for km in veth wireguard nf_tables; do
    sudo modprobe "$km" 2>/dev/null && echo "module $km: OK" || echo "module $km: not loadable"
done
else not_needed nftables rawsock wireguard pathmtu traceroute dns dnssec netaddr sntp syslog; fi
echo "::endgroup::"

echo "::group::interop: pg (postgres container)"
if needs pg; then
# Pulled here, not by tools/interop.zig: a first pull from docker.io is the slow
# one. The multi-architecture index of the postgres image whose libpq is pg's
# pin (modules/pg/tools/libpq-bump.sh rewrites the digest).
podman pull -q docker.io/library/postgres@sha256:4ea94de574c17f0372722806c949757050fbb1cd7648410fe45d6bba275cc00e >/dev/null 2>&1 \
    && echo "postgres image: OK" || echo "postgres image: pull failed"
else not_needed pg; fi
echo "::endgroup::"

echo "::group::interop: ldap (OpenLDAP slapd container)"
if needs ldap; then
# Built here, not by tools/interop.zig, for the same reason as pg's pull: the
# apt download is the slow part. Debian's slapd + ldap-utils from the snapshot
# of the pinned base image (modules/ldap/tools/slapd.Containerfile); the
# interop program refuses an image whose `slapd -VV` is another version.
podman build -q -t localhost/zig-libs-ldap-slapd:13.7-20261027 \
    -f modules/ldap/tools/slapd.Containerfile modules/ldap/tools >/dev/null 2>&1 \
    && echo "slapd image: OK" || echo "slapd image: build failed"
else not_needed ldap; fi
echo "::endgroup::"

echo "::group::interop: oauthdevice (libpq-oauth container)"
if needs oauthdevice; then
# libpq 19.0's built-in device flow: PGDG's libpq-oauth at the version of the
# pinned postgres image's libpq5 (modules/oauthdevice/tools/libpq-oauth.Containerfile).
podman build -q -t localhost/zig-libs-libpq-oauth:19.0-2 \
    -f modules/oauthdevice/tools/libpq-oauth.Containerfile modules/oauthdevice/tools >/dev/null 2>&1 \
    && echo "libpq-oauth image: OK" || echo "libpq-oauth image: build failed"
else not_needed oauthdevice; fi
echo "::endgroup::"

echo "::group::interop: mqtt (mosquitto container + paho)"
if needs mqtt; then
# Pulled here, not by `podman run`: tools/interop.zig bounds every podman call,
# and a first pull from docker.io is the slow one. The venv path is the fixed,
# repo-relative one the program uses (this script runs from the checkout).
podman pull -q docker.io/library/eclipse-mosquitto@sha256:38c0da4f2ef84284d47b3b3eeea1cb3bdeabe81ee10caf0cd5c5ff61ee3ea408 >/dev/null 2>&1 \
    && echo "mosquitto image: OK" || echo "mosquitto image: pull failed"
python3 -m venv .zig-cache/mqtt-interop/venv >/dev/null 2>&1 || true
.zig-cache/mqtt-interop/venv/bin/pip -q install "paho-mqtt==2.1.0" >/dev/null 2>&1 \
    && echo "paho venv: OK" || echo "paho venv: install failed"
# The third peer, karlseguin/mqttz driven by tools/mqttz_driver (the default
# run needs it; full CI 45100771036 had none: MqttzDriverMissing). Its own
# toolchain is Zig 0.16.0 (pinned by the index.json shasum), the clone is
# pinned to the commit mqttz.patch was written against.
# Built from: the pinned commit, our patch and driver sources, the toolchain.
# ⚠ `-Dcpu=baseline`: the binary is cached and runs on other runners. Built for
# the CPU it was made on (EPYC 9V74, AVX-512) it died without a word on an EPYC
# 7763 (full CI 52021278486).
MQTTZ_DRIVER=.zig-cache/mqtt-interop/driver
MQTTZ_ID="mqttz cf8acd2 zig-0.16.0 baseline $(cat modules/mqtt/tools/mqttz_driver/{mqttz.patch,main.zig,build.zig,build.zig.zon} 2>/dev/null | sha256sum | cut -c1-16)"
if built_from "$MQTTZ_DRIVER" "$MQTTZ_ID"; then
    echo "mqttz driver: cf8acd2 + mqttz.patch, zig 0.16.0 (cached)"
else
Z16="$HOME/.local/share/zig-libs/oracle-bin/zig-x86_64-linux-0.16.0"
if [[ ! -x "$Z16/zig" ]]; then
    mkdir -p "$(dirname "$Z16")" \
        && curl -fsSL -o "$Z16.tar.xz" https://ziglang.org/download/0.16.0/zig-x86_64-linux-0.16.0.tar.xz \
        && echo "70e49664a74374b48b51e6f3fdfbf437f6395d42509050588bd49abe52ba3d00  $Z16.tar.xz" | sha256sum -c --quiet \
        && tar -xJf "$Z16.tar.xz" -C "$(dirname "$Z16")" && rm -f "$Z16.tar.xz" || true
fi
MQTTZ=.zig-cache/mqtt-interop/mqttz
if [[ "$(git -C "$MQTTZ" rev-parse HEAD 2>/dev/null)" != cf8acd2c1acae7f5c1c67b7df53228e7dd8c8c74 ]]; then
    git clone -q https://github.com/karlseguin/mqttz "$MQTTZ" >/dev/null 2>&1 \
        && git -C "$MQTTZ" checkout -q cf8acd2c1acae7f5c1c67b7df53228e7dd8c8c74 \
        && git -C "$MQTTZ" apply ../../../modules/mqtt/tools/mqttz_driver/mqttz.patch || true
fi
(cd modules/mqtt/tools/mqttz_driver && "$Z16/zig" build -Dcpu=baseline --prefix ../../../../.zig-cache/mqtt-interop/driver >/dev/null 2>&1) \
    && mark_built "$MQTTZ_DRIVER" "$MQTTZ_ID" \
    && echo "mqttz driver: cf8acd2 + mqttz.patch, zig 0.16.0" || echo "mqttz driver: fetch or build failed"
fi
else not_needed mqtt; fi
echo "::endgroup::"

echo "::group::interop: dnssec (ldns-verify-zone, unbound-host), xmlenc (xmlsec1)"
# Peers of two programs added in waves 14-15 that no runner had (full CI
# 45100771036: "ldns-verify-zone not found", "xmlsec1 not found"). dnssec's
# unbound.zig half needs unbound-host; xmlenc needs xmlsec1 >= 1.3 with the
# OpenSSL backend (Ubuntu's xmlsec1 package) and openssl.
if needs dnssec xmlenc; then
sudo apt-get install "${APT_QUIET[@]}" ldnsutils unbound-host xmlsec1 openssl >/dev/null 2>&1 \
    && echo "ldnsutils, unbound-host, xmlsec1: OK" || echo "ldnsutils/unbound-host/xmlsec1: install failed"
command -v xmlsec1 >/dev/null 2>&1 && echo "xmlsec1: $(xmlsec1 --version 2>&1 | head -1)" || echo "xmlsec1: MISSING"
command -v ldns-verify-zone >/dev/null 2>&1 && echo "ldns-verify-zone: OK" || echo "ldns-verify-zone: MISSING"
else not_needed dnssec xmlenc; fi
echo "::endgroup::"

ORACLE_VENVS="$HOME/.local/share/zig-libs/oracle-venvs"
echo "::group::interop: openapi (openapi-spec-validator + FastAPI)"
# The validator is imported by the SYSTEM python3 (tools/spec_oracle.py), so it
# goes there — in a pip call of its own: a failed transaction must not take the
# python-oracle set above down with it (the asyncua lesson, 2026-09-18).
if needs openapi; then
sudo pip3 install --break-system-packages -q --root-user-action=ignore \
    "openapi-spec-validator==0.7.1" >/dev/null 2>&1 \
    && echo "openapi-spec-validator: 0.7.1" || echo "openapi-spec-validator: install failed"
else not_needed openapi; fi
# validate judges pydantic in this venv too (installed further below).
if needs openapi validate; then
python3 -m venv "$ORACLE_VENVS/fastapi" >/dev/null 2>&1 || true
"$ORACLE_VENVS/fastapi/bin/pip" -q install "fastapi==0.142.2" >/dev/null 2>&1 \
    && echo "fastapi venv: 0.142.2" || echo "fastapi venv: install failed"
else not_needed openapi validate; fi
echo "::endgroup::"

echo "::group::interop: http (h2spec, SSE venv, Go 1.26.0)"
if needs http; then
# h2spec is found on PATH only; v2.2.1 is the build the vectors were taken with.
H2SPEC_DIR="$HOME/.local/share/zig-libs/oracle-bin/h2spec"
if built_from "$H2SPEC_DIR" "h2spec v2.2.1"; then
    sudo ln -sf "$H2SPEC_DIR/h2spec" /usr/local/bin/h2spec && echo "h2spec: v2.2.1 (cached)"
else
    GOBIN="$H2SPEC_DIR" \
        go install github.com/summerwind/h2spec/cmd/h2spec@v2.2.1+incompatible >/dev/null 2>&1 \
        && sudo ln -sf "$H2SPEC_DIR/h2spec" /usr/local/bin/h2spec \
        && mark_built "$H2SPEC_DIR" "h2spec v2.2.1" \
        && echo "h2spec: v2.2.1" || echo "h2spec: install failed"
fi
python3 -m venv "$ORACLE_VENVS/http" >/dev/null 2>&1 || true
"$ORACLE_VENVS/http/bin/pip" -q install "sseclient-py==1.9.0" "httpx==0.28.1" "httpx-sse==0.4.3" "httptools==0.9.0" >/dev/null 2>&1 \
    && echo "http venv: OK" || echo "http venv: install failed"
else not_needed http; fi
echo "::endgroup::"

echo "::group::interop: sntp (chronyd copy, ntplib, Go module cache)"
# chronyd runs from a COPY at the path tools/ntp_oracle.py looks in, so a
# distribution AppArmor profile attached by path cannot confine it; the
# package's own service is stopped — it is installed for the binary and its
# libraries, not to discipline the runner's clock.
if needs sntp; then
sudo apt-get install "${APT_QUIET[@]}" chrony >/dev/null 2>&1 \
    && sudo systemctl disable --now chrony >/dev/null 2>&1; true
CHRONY_DIR="$HOME/.local/share/zig-libs/oracle-bin/chrony/usr/sbin"
mkdir -p "$CHRONY_DIR" && cp /usr/sbin/chronyd "$CHRONY_DIR/" 2>/dev/null \
    && echo "chronyd: $("$CHRONY_DIR/chronyd" -v 2>&1 | head -1)" || echo "chronyd: install failed"
python3 -m venv "$ORACLE_VENVS/ntplib" >/dev/null 2>&1 || true
"$ORACLE_VENVS/ntplib/bin/pip" -q install "ntplib==0.4.0" >/dev/null 2>&1 \
    && echo "ntplib venv: 0.4.0" || echo "ntplib venv: install failed"
else not_needed sntp; fi
# The oracle builds with GOPROXY=off (no network at gate time), so the module
# cache — beevik/ntp and the pinned go1.26.0 toolchain itself — is filled here.
(cd modules/sntp/tools/go_oracle && GOTOOLCHAIN=go1.26.0 go mod download >/dev/null 2>&1) \
    && echo "sntp go modules: OK" || echo "sntp go modules: download failed"
echo "::endgroup::"

echo "::group::interop: netaddr (Go module cache)"
# tools/go_netip_oracle runs with GOPROXY=off like sntp's: go4.org/netipx and
# the pinned go1.26.0 toolchain are fetched here. The Python halves need only
# python3, unshare, ip and mount, which the image already has.
(cd modules/netaddr/tools/go_netip_oracle && GOTOOLCHAIN=go1.26.0 go mod download >/dev/null 2>&1) \
    && echo "netaddr go modules: OK" || echo "netaddr go modules: download failed"
echo "::endgroup::"

echo "::group::interop: router (Go module cache)"
# tools/go_chi_oracle runs with GOPROXY=off like netaddr's: go-chi/chi/v5 and
# the pinned go1.26.0 toolchain are fetched here.
(cd modules/router/tools/go_chi_oracle && GOTOOLCHAIN=go1.26.0 go mod download >/dev/null 2>&1) \
    && echo "router go modules: OK" || echo "router go modules: download failed"
echo "::endgroup::"

echo "::group::interop: tlsclient tlsserver (Go 1.26.12 toolchain)"
# Their Go peers run one pinned release (`go_toolchain` in each tools/interop.zig):
# Go's TLS defaults move between patch releases (1.26.12 sends a P-384 share
# where 1.26.11 sent X25519), and the runner image's own Go changes with the
# image (full CI 49962117635 / 49993208781: red on ubuntu26/20261214.36 only).
# tlsclient's oracle builds with GOPROXY=off, so the toolchain is fetched here.
GOTOOLCHAIN=go1.26.12 go version 2>&1 | tail -1
echo "::endgroup::"

echo "::group::interop: syslog (rsyslogd)"
# Installed for /usr/sbin/rsyslogd and its plugins; tools/rsyslog_oracle.py
# runs a copy, unconfined, inside `unshare -rn`. journald comes with systemd.
if needs syslog; then
sudo apt-get install "${APT_QUIET[@]}" rsyslog >/dev/null 2>&1 \
    && echo "rsyslogd: $(/usr/sbin/rsyslogd -v 2>/dev/null | head -1)" || echo "rsyslog: install failed"
else not_needed syslog; fi
echo "::endgroup::"

echo "::group::interop: acmedns, brotli, b64ct peers"
# acmedns: tools/peer.py (system python3 -I) needs dnspython, the Exec
# publisher needs BIND's nsupdate; Pebble comes from the acme group above.
# dns's oracles use both as well; libbrotli-dev is brotli's.
if needs acmedns dns brotli; then
sudo apt-get install "${APT_QUIET[@]}" bind9-dnsutils libbrotli-dev >/dev/null 2>&1 \
    && echo "nsupdate, libbrotli-dev: OK" || echo "nsupdate/libbrotli-dev: install failed"
sudo pip3 install --break-system-packages -q --root-user-action=ignore "dnspython==2.8.0" >/dev/null 2>&1 \
    && echo "dnspython: 2.8.0" || echo "dnspython: install failed"
else not_needed acmedns dns brotli; fi
# b64ct: libsodium's codecs.c at the path tools/interop.zig reads, pinned by
# hash (the program compiles it; the pin is the review).
if needs b64ct; then
SODIUM_DIR=.zig-cache/foreign/libsodium-1.0.22
mkdir -p "$SODIUM_DIR" \
    && curl -fsSL -o "$SODIUM_DIR/codecs.c" \
        https://raw.githubusercontent.com/jedisct1/libsodium/1.0.22-RELEASE/src/libsodium/sodium/codecs.c \
    && echo "77e675be30ecd8776e0924596bbf305cbc44f41d8df3238fd65c03aa99091b3e  $SODIUM_DIR/codecs.c" | sha256sum -c --quiet \
    && echo "libsodium codecs.c: 1.0.22" || { rm -f "$SODIUM_DIR/codecs.c"; echo "libsodium codecs.c: fetch or hash check failed"; }
else not_needed b64ct; fi
echo "::endgroup::"

echo "::group::interop: TA-Lib C (indicators)"
# indicators: tools/interop.zig links libta-lib.a and reads its headers at the
# default paths below. The release tarball is pinned by hash (the pin is the
# review: audited 2026-11-15, no I/O, process or network calls in the compiled
# set); it is compiled with our own cc line, TA-Lib's CMake/configure never runs.
if needs indicators; then
TALIB_VER=0.8.3
TALIB_SRC="$HOME/.local/share/zig-libs/oracles/ta-lib-$TALIB_VER"
TALIB_OUT="$HOME/.local/share/zig-libs/oracle-bin/ta-lib-$TALIB_VER"
# The cc line is part of what the library IS (-ffp-contract=off moved seven
# functions' results when it was missing), so it is in the marker too.
TALIB_ID="ta-lib $TALIB_VER 28b1179b cc -O2 -ffp-contract=off -fno-math-errno -fPIC"
# The program reads the headers from the source tree, so both halves must be there.
if built_from "$TALIB_OUT" "$TALIB_ID" && [[ -e "$TALIB_SRC/src/ta-lib-$TALIB_VER/include/ta_libc.h" ]]; then
    echo "ta-lib: $TALIB_VER (cached)"
else
mkdir -p "$TALIB_SRC/src" "$TALIB_OUT/obj" \
    && curl -fsSL -o "$TALIB_SRC/ta-lib-$TALIB_VER-src.tar.gz" \
        "https://github.com/TA-Lib/ta-lib/releases/download/v$TALIB_VER/ta-lib-$TALIB_VER-src.tar.gz" \
    && echo "28b1179b178a0db15f3dad0d846ef77f18eb06db5dfc5b5a8ca153a9ea5d84e6  $TALIB_SRC/ta-lib-$TALIB_VER-src.tar.gz" | sha256sum -c --quiet \
    && tar -xzf "$TALIB_SRC/ta-lib-$TALIB_VER-src.tar.gz" -C "$TALIB_SRC/src" \
    && T="$TALIB_SRC/src/ta-lib-$TALIB_VER" \
    && ls "$T"/src/ta_common/*.c "$T"/src/ta_func/*.c \
        | xargs -P "$(nproc)" -I{} sh -c 'cc -O2 -ffp-contract=off -fno-math-errno -fPIC -I"$1/include" -I"$1/src/ta_common" -I"$1/src/ta_func" -c "$2" -o "$3/obj/$(basename "$2" .c).o"' _ "$T" {} "$TALIB_OUT" \
    && ar rcs "$TALIB_OUT/libta-lib.a" "$TALIB_OUT"/obj/*.o \
    && mark_built "$TALIB_OUT" "$TALIB_ID" \
    && echo "ta-lib: $TALIB_VER" || echo "ta-lib: fetch, hash check or build failed"
fi
else not_needed indicators; fi
echo "::endgroup::"

echo "::group::interop: browser oracles (cors security-headers: bun + Chrome)"
# bun: cors, security-headers, cookies, json5, poseidon, validate.
if needs cors security-headers cookies json5 poseidon validate; then
# bun lands in ~/.bun/bin, where tools/interop.zig looks after PATH. Chrome is
# found on PATH; the hosted image ships google-chrome.
curl -fsSL https://bun.sh/install 2>/dev/null | bash -s "bun-v1.3.12" >/dev/null 2>&1 \
    && echo "bun: $("$HOME/.bun/bin/bun" --version)" || echo "bun: install failed"
command -v google-chrome >/dev/null 2>&1 && echo "chrome: $(google-chrome --version)" || echo "chrome: MISSING"
# json5's program and validate's oracles spawn a bare `bun` (cors looks in
# ~/.bun/bin itself), so it has to be on PATH. Run 41283579571: json5 "could not
# run bun (FileNotFound)", validate "No such file or directory: 'bun'".
sudo ln -sf "$HOME/.bun/bin/bun" /usr/local/bin/bun 2>/dev/null \
    && echo "bun on PATH: OK" || echo "bun on PATH: failed"
# The two packages the oracles `require` out of bun's install cache (a scratch
# directory: `bun add` writes a package.json there, never into the checkout).
BUN_SCRATCH="$(mktemp -d)"
(cd "$BUN_SCRATCH" && "$HOME/.bun/bin/bun" add json5@2.2.3 ajv@8.20.0 >/dev/null 2>&1) \
    && echo "bun cache: json5 2.2.3, ajv 8.20.0" || echo "bun cache: install failed"
rm -f "$BUN_SCRATCH"/* "$BUN_SCRATCH"/.[!.]* 2>/dev/null; rmdir "$BUN_SCRATCH" 2>/dev/null || true
else not_needed cors security-headers cookies json5 poseidon validate; fi
echo "::endgroup::"

# ⭐ THE PEERS OF THE ELEVEN PROGRAMS THAT RAN ON NO RUNNER BEFORE 2026-11-01.
# Run 41283579571's interop lane failed in eleven programs that were all added
# after the lane's last green run (2026-10-19) and whose peers were never
# installed here: each group below is one program's "Needs" line.
echo "::group::interop: libseccomp (sandbox), zstd reference checkout"
if needs sandbox; then
sudo apt-get install "${APT_QUIET[@]}" libseccomp-dev >/dev/null 2>&1 \
    && echo "libseccomp-dev: OK" || echo "libseccomp-dev: install failed"
else not_needed sandbox; fi
# interop-zstd compiles this checkout's lib/ with `zig cc`; it refuses any
# other commit (tag v1.6.0 = 916e8e70b33317d469a41ee837e47317807815c8).
if needs zstd; then
ZSTD_REF=.zig-cache/zstd-ref
if [[ "$(git -C "$ZSTD_REF" rev-parse HEAD 2>/dev/null)" != 916e8e70b33317d469a41ee837e47317807815c8 ]]; then
    git clone -q --depth 1 --branch v1.6.0 https://github.com/facebook/zstd.git "$ZSTD_REF" >/dev/null 2>&1 || true
fi
[[ "$(git -C "$ZSTD_REF" rev-parse HEAD 2>/dev/null)" == 916e8e70b33317d469a41ee837e47317807815c8 ]] \
    && echo "zstd-ref: v1.6.0" || echo "zstd-ref: clone failed"
else not_needed zstd; fi
echo "::endgroup::"

echo "::group::interop: lz4 CLI + python-lz4 (lz4)"
# interop-lz4 spawns `lz4` and a bare `python3 -I` importing `lz4.frame` /
# `lz4.block` plus liblz4 through ctypes; a missing one is ReferenceFailed, not
# a skip (scheduled run 44076840159: the program was added with no peers here).
# apt, not pip: Debian's python3-lz4 links the system liblz4 that ctypes loads,
# so both halves of the oracle are the same library (the program's own claim).
if needs lz4; then
sudo apt-get install "${APT_QUIET[@]}" lz4 python3-lz4 >/dev/null 2>&1 \
    && echo "lz4, python3-lz4: OK" || echo "lz4/python3-lz4: install failed"
command -v lz4 >/dev/null 2>&1 && echo "lz4: $(lz4 --version 2>&1 | head -1)" || echo "lz4: MISSING"
python3 -I -c 'import lz4.frame, lz4.block; print("python-lz4:", __import__("lz4").__version__)' 2>/dev/null \
    || echo "python-lz4: MISSING"
else not_needed lz4; fi
echo "::endgroup::"

echo "::group::interop: Go module caches (jwt tracecontext websocket validate jwe accesslog)"
# The programs build with GOPROXY=off, like sntp/netaddr/router above, so the
# cache is filled here from each oracle's own go.mod/go.sum.
# jwe (go-jose) and accesslog (go-logfmt) were missing until 2026-11-25: their
# takes stayed stamped green until a change re-took jwe, and full lane
# 45552313195 failed `interop-jwe` with "module lookup disabled by GOPROXY=off".
# Every GOPROXY=off oracle with a `require` must be on this list.
for gomod in modules/jwt/tools/go_oracle modules/tracecontext/tools/go_oracle \
             modules/websocket/tools/go_oracle modules/validate/tools/go_formats \
             modules/jwe/tools/gojose modules/accesslog/tools/go_logfmt \
             modules/grpc/tools/go_peer; do
    (cd "$gomod" && GOTOOLCHAIN=go1.26.0 go mod download >/dev/null 2>&1) \
        && echo "go modules $gomod: OK" || echo "go modules $gomod: download failed"
done
echo "::endgroup::"

echo "::group::interop: cargo registry (diagnostics regex), UCD (regex), pip pins (validate mcp)"
# `cargo build --offline` in the programs; `fetch --locked` stores the crates
# the committed Cargo.lock names. regex's `rust_unicode` reads regex-syntax
# 0.8.11's extracted source from the registry, which the preceding
# `rust_regex_oracle` build produces.
for crate in modules/diagnostics/tools/codespan_bench modules/regex/tools/rust_regex_oracle \
             modules/regex/tools/rust_unicode modules/http/tools/rust_fast_bench \
             modules/ssh/tools/russh_kex; do
    cargo fetch --locked --manifest-path "$crate/Cargo.toml" >/dev/null 2>&1 \
        && echo "cargo fetch $crate: OK" || echo "cargo fetch $crate: failed"
done
# http's h1parsers phase runs hyper's verdicts from `h1_verdicts`; built here,
# so the phase finds the binary. (The program's own `cargo build` died with FileNotFound on
# the 2026-11-24 full lane, ssh's on 2026-12-26: `std.Io.Threaded` without `.environ` looks for
# a program in /usr/local/bin, /bin and /usr/bin only, and the runner's cargo is in ~/.cargo/bin.
# The interop programs hand their environment over since then.)
if needs http; then
cargo build --release --offline --bin h1_verdicts \
    --manifest-path modules/http/tools/rust_fast_bench/Cargo.toml >/dev/null 2>&1 \
    && echo "h1_verdicts (hyper): OK" || echo "h1_verdicts (hyper): build failed"
else not_needed http; fi
# dtls's second DTLS 1.2 peer, Mbed TLS 3.6.7 (pinned tarball + sha256, reviewed;
# black-box peer only): built into the gitignored .interop-peers/dtls-mbedtls/.
if needs dtls; then
bash modules/dtls/tools/mbedtls.sh >/dev/null 2>&1 \
    && echo "mbedtls 3.6.7 (dtls peer): OK" || echo "mbedtls 3.6.7 (dtls peer): build failed"
else not_needed dtls; fi
# enip's live adapter, OpENer 2.3 (pinned commit + sha256, black-box peer only).
if needs enip; then
bash modules/enip/tools/opener.sh >/tmp/enip-opener.log 2>&1 \
    && echo "OpENer 2.3 (enip peer): OK" || { echo "OpENer 2.3 (enip peer): build failed"; tail -20 /tmp/enip-opener.log; }
else not_needed enip; fi
# matrix-crypto's homeserver (tuwunel, release binary + sha256) and matrix-sdk-crypto's
# program (cargo, committed Cargo.lock); kept between runs by its marker, like Pebble.
# matrix-client needs tuwunel too, for its OAuth 2.0 run.
if needs matrix-crypto matrix-client; then
bash modules/matrix-crypto/tools/peers.sh >/tmp/matrix-peers.log 2>&1 \
    && echo "tuwunel, crypto-oracle (matrix-crypto peers): OK" \
    || { echo "tuwunel, crypto-oracle (matrix-crypto peers): failed"; tail -20 /tmp/matrix-peers.log; }
else not_needed matrix-crypto; not_needed matrix-client; fi
# regex's Unicode tables are unitext's (ranges_gen.py): compare the generator against UCD
# 16.0.0 (regex-syntax 0.8.11's version, the rules check) and 18.0.0 (the tables' version)
# text files (gitignored, fetched from unicode.org by unitext's fetch.sh).
if needs regex; then
for ucd in 16.0.0 18.0.0; do
    [[ -e "modules/unitext/tools/ucd_gen/data/$ucd/UnicodeData.txt" ]] \
        || bash modules/unitext/tools/ucd_gen/fetch.sh "$ucd" >/dev/null 2>&1
    [[ -e "modules/unitext/tools/ucd_gen/data/$ucd/UnicodeData.txt" ]] \
        && echo "UCD $ucd: OK" || echo "UCD $ucd: fetch failed"
done
else not_needed regex; fi
# collate's interop reads CLDR 46 (allkeys, the CollationTest files, the tailorings) and
# UCD 16.0.0 text files: gitignored, fetched from unicode.org / the CLDR repository by
# its fetch.sh (the generator reads the same files).
if needs collate; then
cldr=modules/collate/tools/cldr_gen/data/46
# Both CollationTest files by name: full CI 51616169196 lost the second one to a failed
# download, called this OK, and the program failed 40 minutes later.
collate_data() { [[ -s "$cldr/CollationTest_CLDR_NON_IGNORABLE_SHORT.txt" && -s "$cldr/CollationTest_CLDR_SHIFTED_SHORT.txt" ]]; }
collate_data || bash modules/collate/tools/cldr_gen/fetch.sh 46 >/tmp/collate-fetch.log 2>&1
collate_data && echo "CLDR 46 (collate): OK" || { echo "CLDR 46 (collate): fetch failed"; tail -20 /tmp/collate-fetch.log; }
else not_needed collate; fi
# qpack: the QPACK interop corpus and ls-qpack's decoder, both at a fixed commit.
# scripts/test.sh passes them to the program (interop_take_one).
if needs qpack; then
modules/qpack/tools/peers.sh >/tmp/qpack-peers.log 2>&1 \
    && tail -1 /tmp/qpack-peers.log || { echo "qpack peers: failed"; tail -20 /tmp/qpack-peers.log; }
else not_needed qpack; fi
# quic: a quic-go endpoint (tools/quicgo-peer, versions and hashes in its go.sum), at the
# path tools/interop.zig starts it from.
if needs quic; then
mkdir -p .zig-cache/interop-quic
(cd modules/quic/tools/quicgo-peer && GOTOOLCHAIN=go1.26.0 go build -o "$OLDPWD/.zig-cache/interop-quic/quicgo-peer" .) >/tmp/quicgo-peer.log 2>&1 \
    && echo "quic-go peer: OK" || { echo "quic-go peer: build failed"; tail -20 /tmp/quicgo-peer.log; }
else not_needed quic; fi

# quicio: a quic-go endpoint (tools/hqgo, versions and hashes in its go.sum) and ngtcp2's own interop
# image, by digest: its example client and server.
if needs quicio; then
mkdir -p .zig-cache/interop-quicio
(cd modules/quicio/tools/hqgo && GOTOOLCHAIN=go1.26.0 go build -o "$OLDPWD/.zig-cache/interop-quicio/hqgo" .) >/tmp/hqgo.log 2>&1 \
    && echo "quicio's quic-go peer: OK" || { echo "quicio's quic-go peer: build failed"; tail -20 /tmp/hqgo.log; }
podman pull -q ghcr.io/ngtcp2/ngtcp2-interop@sha256:4ffcf6e6f5acaf0dd1c84fd44ff34f33740a48db5c62bfb07f3b6bdaa2f8853a >/dev/null 2>&1 \
    && echo "ngtcp2 image: OK" || echo "ngtcp2 image: pull failed"
else not_needed quicio; fi
# http3: quic-go's HTTP/3 client and server (tools/h3go, versions and hashes in its go.sum) and those of
# the same ngtcp2 image.
if needs http3; then
mkdir -p .zig-cache/interop-http3
(cd modules/http3/tools/h3go && GOTOOLCHAIN=go1.26.0 go build -o "$OLDPWD/.zig-cache/interop-http3/h3go" .) >/tmp/h3go.log 2>&1 \
    && echo "http3's quic-go peer: OK" || { echo "http3's quic-go peer: build failed"; tail -20 /tmp/h3go.log; }
podman pull -q ghcr.io/ngtcp2/ngtcp2-interop@sha256:4ffcf6e6f5acaf0dd1c84fd44ff34f33740a48db5c62bfb07f3b6bdaa2f8853a >/dev/null 2>&1 \
    && echo "ngtcp2 image (http3): OK" || echo "ngtcp2 image (http3): pull failed"
# curl for the server's program, nginx and caddy for the client's: the programs pull nothing.
for image in docker.io/alpine/curl-http3@sha256:49bb1ade77c0ed9eb21e1b59fabc167665b2fb786c262c7e66c69409168255e8 \
             docker.io/library/nginx@sha256:667473807103639a0aca5b49534a216d2b64f0fb868aaa801f023da0cdd781c7 \
             docker.io/library/caddy@sha256:4c6e91c6ed0e2fa03efd5b44747b625fec79bc9cd06ac5235a779726618e530d; do
    podman pull -q "$image" >/dev/null 2>&1 && echo "${image%%@*}: OK" || echo "${image%%@*}: pull failed"
done
else not_needed http3; fi
# connectudp: masque-go's CONNECT-UDP proxy and client on quic-go (tools/masquego, versions and hashes in
# its go.sum), at the path tools/interop.zig starts it from. The program makes its certificate with openssl.
if needs connectudp; then
mkdir -p .zig-cache/interop-connectudp
(cd modules/connectudp/tools/masquego && GOTOOLCHAIN=go1.26.0 go build -o "$OLDPWD/.zig-cache/interop-connectudp/masquego" .) >/tmp/masquego.log 2>&1 \
    && echo "connectudp's masque-go peer: OK" || { echo "connectudp's masque-go peer: build failed"; tail -20 /tmp/masquego.log; }
else not_needed connectudp; fi
# connectip: connect-ip-go's CONNECT-IP proxy and client on quic-go (tools/connectipgo, versions and hashes in
# its go.sum), at the path tools/interop.zig starts it from. The program makes its certificate with openssl.
if needs connectip; then
mkdir -p .zig-cache/interop-connectip
(cd modules/connectip/tools/connectipgo && GOTOOLCHAIN=go1.26.0 go build -o "$OLDPWD/.zig-cache/interop-connectip/connectipgo" .) >/tmp/connectipgo.log 2>&1 \
    && echo "connectip's connect-ip-go peer: OK" || { echo "connectip's connect-ip-go peer: build failed"; tail -20 /tmp/connectipgo.log; }
else not_needed connectip; fi
# jwt: jose under Node, for the client's program (tools/dpop_oracle).
if needs jwt; then
podman pull -q docker.io/library/node@sha256:1e2a191da7ef812346099744c3eabe9206ad21fdde53e9c2f5d2eaa76aeb60e0 >/dev/null 2>&1 \
    && echo "node image (jwt): OK" || echo "node image (jwt): pull failed"
else not_needed jwt; fi
# snmp: net-snmp's trap sender and daemon, built from tools/netsnmp.
if needs snmp; then
podman build -q -t localhost/zig-libs-netsnmp modules/snmp/tools/netsnmp >/tmp/netsnmp.log 2>&1 \
    && echo "net-snmp image: OK" || { echo "net-snmp image: build failed"; tail -20 /tmp/netsnmp.log; }
else not_needed snmp; fi
# fontsubset: tools/oracle.py is run by the SYSTEM python3 and imports fontTools
# (woff2 needs brotli too).
if needs fontsubset; then
sudo pip3 install --break-system-packages -q --root-user-action=ignore "fonttools==4.61.1" "brotli==1.2.1" >/dev/null 2>&1 \
    && echo "fonttools: 4.61.1" || echo "fonttools: install failed"
else not_needed fontsubset; fi
# safelink: ada (the WHATWG URL parser) through ada-url, in a venv; and the WPT URL cases at a
# fixed commit, kept beside it. scripts/test.sh passes both to the program (interop_take_one).
if needs safelink; then
SAFELINK_PEER="$ORACLE_VENVS/safelink"
python3 -m venv "$SAFELINK_PEER" >/dev/null 2>&1 || true
"$SAFELINK_PEER/bin/pip" -q install "ada-url==4.1.2" >/dev/null 2>&1 \
    && echo "ada-url venv: 4.1.2" || echo "ada-url venv: install failed"
curl -sSfL --retry 3 -o "$SAFELINK_PEER/urltestdata.json" \
    https://raw.githubusercontent.com/web-platform-tests/wpt/db49fbe837e09ba20962e232f6cd5c5085e5cde3/url/resources/urltestdata.json \
    && echo "WPT urltestdata.json: OK" || { rm -f "$SAFELINK_PEER/urltestdata.json"; echo "WPT urltestdata.json: fetch failed"; }
else not_needed safelink; fi
# secretstore: a private D-Bus and gnome-keyring, judged by libsecret from /usr/bin/python3.
if needs secretstore; then
sudo apt-get install "${APT_QUIET[@]}" dbus dbus-daemon gnome-keyring python3-gi gir1.2-secret-1 >/dev/null 2>&1 \
    && echo "gnome-keyring, libsecret (secretstore): OK" || echo "gnome-keyring, libsecret (secretstore): install failed"
/usr/bin/python3 -I -c 'import gi; gi.require_version("Secret", "1"); from gi.repository import Secret' 2>/dev/null \
    && echo "libsecret typelib: OK" || echo "libsecret typelib: MISSING"
else not_needed secretstore; fi
# selfupdate: the minisign program signs for ours and checks ours; 2.x (the second signature) is not packaged.
if needs selfupdate; then
sudo apt-get install "${APT_QUIET[@]}" minisign >/dev/null 2>&1 \
    && echo "minisign: OK" || echo "minisign: install failed"
M2=$(mktemp -d)
curl -fsSL --retry 3 -o "$M2/m.tar.gz" https://github.com/jedisct1/minisign/releases/download/2.0.1/minisign-2.0.1-linux.tar.gz \
    && echo "a6e6f0eb5affcd13b730fcd04acc0537c9260ef03eee0b510af2c35255c4273d  $M2/m.tar.gz" | sha256sum -c --quiet \
    && tar -xzf "$M2/m.tar.gz" -C "$M2" --warning=no-unknown-keyword \
    && sudo install -m 755 "$M2/minisign-linux/$(uname -m)/minisign" /usr/local/bin/minisign2 \
    && echo "minisign 2.0.1: OK" || echo "minisign 2.0.1: install failed"
# named also when the install failed: the interop run then fails instead of skipping
[[ -n "${GITHUB_ENV:-}" ]] && echo "MINISIGN2=/usr/local/bin/minisign2" >> "$GITHUB_ENV"
else not_needed selfupdate; fi
# validate: python-jsonschema is imported by the SYSTEM python3 (version is
# part of the committed vectors' header: 4.19.2); pydantic is judged in the
# fastapi venv (2.13.5, ditto). mcp's oracles import jsonschema as well.
if needs validate mcp; then
sudo pip3 install --break-system-packages -q --root-user-action=ignore \
    "jsonschema==4.19.2" >/dev/null 2>&1 \
    && echo "jsonschema: 4.19.2" || echo "jsonschema: install failed"
else not_needed validate mcp; fi
if needs validate; then
"$ORACLE_VENVS/fastapi/bin/pip" -q install "pydantic==2.13.5" >/dev/null 2>&1 \
    && echo "pydantic: 2.13.5" || echo "pydantic: install failed"
else not_needed validate; fi
# mcp: the official Python SDK is the oracle; its version is in the vectors.
if needs mcp mcp-http; then
python3 -m venv "$ORACLE_VENVS/mcp" >/dev/null 2>&1 || true
# Every dependency pinned too (constraints file): with only the SDK pinned, a venv
# built on a cache miss took newer pydantic/starlette and the vectors read as stale
# (full lane 45923991764, 2026-11-27).
"$ORACLE_VENVS/mcp/bin/pip" -q install -c modules/mcp-http/tools/sdk_oracle/constraints.txt "mcp==2.3.0" >/dev/null 2>&1 \
    && echo "mcp venv: 2.3.0" || echo "mcp venv: install failed"
else not_needed mcp mcp-http; fi
echo "::endgroup::"
fi

if want ctgrind; then
echo "::group::valgrind"
# The ONLY thing the ctgrind lane needs, and the lane is red without it rather
# than green-and-empty: `scripts/checks/ctgrind.sh` exits 2 when valgrind is not on
# PATH ("install it or run this on a host that has it — no auto-install"), so a
# failed install here cannot be mistaken for a passing measurement.
#
# ⚠ No `|| true`. For the `tests` role a failed install costs a SKIP and the
# capability report names it; here the lane's entire purpose is the run, so a
# silent partial install would be the "gate that scans nothing" shape again.
#
# Up to three attempts, 30 s apart: a runner whose resolver hiccups (tag CI
# 43040077339, 2026-11-11: "Temporary failure resolving security.ubuntu.com")
# lost both the ctgrind and the count lane to a single failed fetch, and a full
# re-run of the tag matrix costs ~1.5 h. Still red if all three fail.
for attempt in 1 2 3; do
    sudo apt-get update "${APT_QUIET[@]}" || true
    if sudo apt-get install "${APT_QUIET[@]}" valgrind && command -v valgrind >/dev/null; then
        break
    fi
    echo "valgrind install attempt $attempt failed"
    [[ $attempt -lt 3 ]] && sleep 30
done
valgrind --version
echo "::endgroup::"
fi
