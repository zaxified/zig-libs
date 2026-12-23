#!/usr/bin/env bash
# Runs one module's test binary for real, inside a disposable QEMU VM, as
# real root — for the tests that `scripts/test.sh`'s `unshare -rn` wrapping
# cannot reach: tc's RTM_NEWACTION (CAP_NET_ADMIN in the *initial* user
# namespace — no namespace trick grants that) and anything else that would
# otherwise pollute or collide with host netlink/nftables/wireguard state.
#
# Usage:
#   scripts/vm/run.sh <module> [platform] [--test-filter PATTERN]
#
#   <module>      any name from `zig build module-graph`
#   [platform]    openwrt | debian — defaults to this module's entry in the
#                 routing table below, or debian (the verified superset) if
#                 the module isn't listed
#   --test-filter forwarded to `zig test --test-filter` to run one test.
#                 REPEATABLE, and a union: zig skips tests matching no filter,
#                 so two of them run both. Some modules have a DEFAULT filter
#                 list (guest_default_filter below) because running their whole
#                 suite in here would be wrong; passing any explicitly replaces
#                 the whole default list.
#
# What it does, in order:
#   1. resolve <module>'s forward dependency closure from `zig build
#      module-graph` (the same authoritative graph scripts/test.sh reads —
#      this script never parses build.zig either)
#   2. cross-compile ONLY that closure's test binary for the guest's libc
#      with `zig test --test-no-exec`, never running it on the host
#   3. boot the target image with -snapshot (disk changes discarded on
#      exit — see README "Is -snapshot enough?")
#   4. get the binary into the guest (tftp first — qemu's usermode netdev
#      serves it with no host-side server process; falls back to a one-off
#      `python3 -m http.server` when the guest has no tftp client, which is
#      the case for both images here)
#   5. run it as real root, capture stdout+exit code
#   6. propagate that exit code as THIS script's exit code — a VM run that
#      always reports success would be worse than no VM lane at all
#
# See scripts/vm/README.md for the routing table's rationale and the
# one-liner to fetch images on a fresh clone.

set -uo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "$SCRIPT_DIR/../.." && pwd)"
source "$SCRIPT_DIR/manifest.sh"
source "$SCRIPT_DIR/recipe.sh"

cd "$REPO_ROOT" || exit 1

MODULE="${1:-}"
if [[ -z "$MODULE" ]]; then
    echo "usage: scripts/vm/run.sh <module> [openwrt|debian] [--test-filter PATTERN]" >&2
    exit 1
fi
shift

PLATFORM=""
# --kernel-append TOKEN: extra kernel command-line text for this boot (debian
# only). boot-debian.exp edits grub.cfg inside the -snapshot overlay and reboots
# once; the guest then has to prove the token is in /proc/cmdline
# (KERNEL_APPEND_OK below). One token without whitespace, so it stays quote-free
# on its way through expect and the guest shell. First user: sandbox's
# `lsm=apparmor` run, which boots the same kernel with Landlock left out.
KERNEL_APPEND=""
# Repeatable: `zig test --test-filter` is documented as "skip tests that do not
# match ANY filter", so several of them are a union, not an intersection. That
# is what lets one guest boot drive several protocols' live tests in sequence.
TEST_FILTERS=()
while [[ $# -gt 0 ]]; do
    case "$1" in
        openwrt|debian) PLATFORM="$1"; shift ;;
        --test-filter) TEST_FILTERS+=("$2"); shift 2 ;;
        --kernel-append) KERNEL_APPEND="$2"; shift 2 ;;
        *) echo "run.sh: unrecognized argument '$1'" >&2; exit 1 ;;
    esac
done
if [[ -n "$KERNEL_APPEND" && ! "$KERNEL_APPEND" =~ ^[A-Za-z0-9_.,=:/-]+$ ]]; then
    echo "run.sh: --kernel-append takes one token of [A-Za-z0-9_.,=:/-], got '$KERNEL_APPEND'" >&2
    exit 1
fi

# ── routing table ────────────────────────────────────────────────────────
# Verified empirically (2026-07-28), not assumed:
#   tc       -> debian. OpenWRT's *stock* x86-64 build has NO tc qdisc/action
#               kernel modules at all — `modprobe sch_netem`/`act_gact`/
#               `cls_u32`/`cls_flower` all fail "not found", and there is no
#               `tc` userspace binary either. This is a real kernel gap, not
#               a privilege gap: Debian's generic cloud kernel loads every
#               one of those modules cleanly and ships tc/iproute2 6.15.
#               The PROVISIONED OpenWRT image (scripts/vm/provision.sh) does
#               have all of them and runs this suite fine — `scripts/vm/
#               run.sh tc openwrt` is execution-verified. The default stays
#               debian only because it needs no provisioning step; pick
#               openwrt explicitly to test the musl/OpenWRT kernel side.
#   nftables -> openwrt. Execution-verified: `zig build test-nftables`'s live
#               round-trip/atomicity/JSON-consistency suite (73 tests) all
#               pass for real, incl. an actual create/list/delete round-trip
#               and a batch-rollback-on-failure case.
#   conntrack-> openwrt. Execution-verified: 28 tests pass for real.
# Everything else (genetlink/nl80211/ethtool/devlink/wireguard/rawsock/
# ebpf/xdp-classifier and any future netns module): debian by default. Most
# of these don't actually need this VM lane in the first place — per
# scripts/test.sh's own NETNS_MODULES comment, `unshare -rn` already grants
# them what they need; this lane exists for the ones that namespace can't
# (tc's action table) or shouldn't (real writes that would collide with host
# state). wireguard/ebpf kernel support was NOT verified on either image —
# treat a route here as a starting guess, not a claim.
route_platform() {
    case "$1" in
        # tc runs on either now that the provisioned OpenWRT image carries
        # tc-full and the sched kmods; Debian stays the default for it
        # because its stock kernel already had them.
        tc) echo debian ;;
        nftables) echo openwrt ;;
        conntrack) echo openwrt ;;
        # ebpf needs CAP_BPF + CAP_PERFMON and a kernel with full BPF: six
        # live attach tests (kprobe, uprobe, tracepoint, raw tracepoint,
        # cgroup link) skip on any normal host. Debian only — OpenWRT's
        # kernel has no BPF tooling.
        ebpf) echo debian ;;
        # xdp-classifier: execution-verified 2026-09-15, 59/59 with zero
        # skips, on the CPU topology guest_smp gives it (see there).
        xdp-classifier) echo debian ;;
        *) echo debian ;;
    esac
}

[[ -z "$PLATFORM" ]] && PLATFORM="$(route_platform "$MODULE")"

# ── guest-side setup ─────────────────────────────────────────────────────
# A few modules' live tests need a device that only exists once a kernel
# module has been loaded as real root — which is the whole reason this lane
# exists. Kept as a table here, beside the routing table, rather than as an
# env var, so `run.sh <module>` stays reproducible from the module name alone.
#
#   nl80211 -> mac80211_hwsim, the kernel's fully simulated 802.11 radio.
#              Verified present in Debian's stock cloud kernel (see
#              manifest.sh). Two radios, so an AP and a STA can coexist on
#              the one simulated medium. Without this the module's eight live
#              tests skip on a headless guest exactly as they do on a host
#              with no wireless card.
#
#              The interfaces are brought UP as part of the setup, and that
#              is not cosmetic: hwsim registers them down, and TRIGGER_SCAN
#              on a down interface fails with ENETDOWN, so leaving them down
#              buys a skip where the point of this lane is to actually run
#              the privileged path. (That ENETDOWN is how the unmapped-errno
#              defect in client.errnoToError was found in the first place.)
#
# NOT here, deliberately: devlink/netdevsim. netdevsim.ko is shipped by no
# Debian and no OpenWRT package — see manifest.sh's "what this image CANNOT
# provide" note rather than re-deriving it.
#   fleetsim -> seven real third-party SCADA masters. Its live tests are the
#              only external anchor the module has, and every one of them
#              needs a counterpart process that cannot be installed on the dev
#              host (pip-only libraries, and the owner's standing rule is that
#              a venv is one-shot). Inside a disposable guest that constraint
#              does not apply: pymodbus 3.14.0, pycomm3 1.2.16, bacpypes3
#              0.0.106, python-snap7 3.1.0, asyncua 2.0.1 and c104 2.2.1 are
#              baked into the provisioned image by the recipe (manifest.sh's
#              VM_DEBIAN_PIP), and opendnp3 3.1.2 is BUILT into it from a
#              pinned source (VM_DEBIAN_SRC) because DNP3 has no installable
#              master for this interpreter. guests/fleetsim-<protocol>-master.*
#              drives each simulated device through a byte tap so the sessions
#              can also be frozen into the offline suite. Every master retries
#              its connect for the whole run budget, so neither the start race
#              nor the sequential test order matters.
#
#              Each master also GRADES: it writes what it decoded back into
#              the device through that protocol's own write service, and the
#              Zig test asserts on those marks. See the `*_verdict` blocks in
#              modules/fleetsim/src/root.zig, and guest_require below for why
#              the shell gate deliberately does not.
#
# guest_setup runs BEFORE the test binary, so it may only set up and launch;
# anything that has to read a result afterwards belongs in guest_after.
guest_setup() {
    case "$1" in
        nl80211)
            printf '%s' \
                'modprobe mac80211_hwsim radios=2 && ip link set wlan0 up && ' \
                'ip link set wlan1 up && echo SETUP_OK || echo SETUP_FAIL; '
            ;;
        fleetsim)
            # No quotes anywhere in here: the whole command line is passed to
            # expect as one argv element and read back with `lindex`, and
            # keeping it quote-free keeps that round-trip boring.
            #
            # Every master is launched at once, before the test binary starts,
            # and every one of them retries its connect for the whole run
            # budget. That is deliberate: the binary runs its live tests
            # SEQUENTIALLY, each holding its socket for the full 60 s
            # `live_run_ms`, so the last master in the order does not see its
            # device until ~4 minutes in. A short wait here would look exactly
            # like a broken lane.
            local m setup=''
            for m in $(fleetsim_masters); do
                setup+="export $(fleetsim_master_env "$m")=127.0.0.1:$(fleetsim_master_port "$m"); "
            done
            setup+='export FLEETSIM_EXPECT_LIVE=1; '
            for m in $(fleetsim_masters); do
                setup+="curl -fsS http://10.0.2.2:$HTTP_PORT/$(basename "$(fleetsim_master_src "$m")") -o /tmp/$(basename "$(fleetsim_master_src "$m")") && "
            done
            # A master whose driver is not already executable is prepared here,
            # inside the same `&&` chain, so a failed compile lands as
            # SETUP_FAIL rather than as a mysteriously absent counterpart.
            for m in $(fleetsim_masters); do
                setup+="$(fleetsim_master_prep "$m")"
            done
            setup+='python3 -m pip show pymodbus > /dev/null && echo SETUP_OK || echo SETUP_FAIL; '
            for m in $(fleetsim_masters); do
                setup+="nohup $(fleetsim_master_run "$m") 127.0.0.1 $(fleetsim_master_port "$m") $FLEETSIM_MASTER_WAIT > /tmp/fm-$m.log 2>&1 & "
            done
            printf '%s' "$setup"
            ;;
        xdp-classifier)
            # Its F1 anchor only discriminates when possible != online CPUs
            # (see guest_smp). Refuse to call the setup good without that gap:
            # a guest that lost `maxcpus` would leave an online-sized buffer
            # model passing, silently.
            printf '%s' \
                'test $(cat /sys/devices/system/cpu/possible) != $(cat /sys/devices/system/cpu/online) && ' \
                'echo CPUS possible=$(cat /sys/devices/system/cpu/possible) online=$(cat /sys/devices/system/cpu/online) && ' \
                'echo SETUP_OK || echo SETUP_FAIL; '
            ;;
        rawsock)
            # F12 m33 (A1/rawsock.md): does `setsockopt(PACKET_ADD_MEMBERSHIP/
            # DROP_MEMBERSHIP, PACKET_MR_PROMISC)` actually toggle
            # `IFF_PROMISC` under REAL root (not a nested user+net namespace,
            # where it measurably does not — `unshare --user --map-root-user
            # --net` returns success from the setsockopt but the flag never
            # moves, on both `lo` and a real `dummy` device)? `rstest0` gives
            # the module's own m33 test a genuine `dummy` netdevice to
            # measure against, so the answer isn't confounded by `lo`'s
            # loopback special-casing.
            printf '%s' \
                'modprobe dummy 2>/dev/null; ip link add rstest0 type dummy && ' \
                'ip link set rstest0 up && echo SETUP_OK || echo SETUP_FAIL; '
            ;;
        sandbox)
            # Root is the point here (its privilege-drop and bounding-set tests
            # skip everywhere else). The one environment switch: when the active
            # LSM list lacks landlock — a `--kernel-append lsm=...` boot — tell
            # the suite, so its S18 test asserts error.Disabled against the real
            # kernel instead of skipping. Unreadable list = SETUP_FAIL, never a
            # guess.
            printf '%s' \
                'test -r /sys/kernel/security/lsm && echo LSM=$(cat /sys/kernel/security/lsm) && ' \
                '{ grep -qw landlock /sys/kernel/security/lsm || export SANDBOX_EXPECT_LANDLOCK=disabled; } && ' \
                'echo SANDBOX_EXPECT_LANDLOCK=$SANDBOX_EXPECT_LANDLOCK && echo SETUP_OK || echo SETUP_FAIL; '
            ;;
        *) printf '' ;;
    esac
}

# ── fleetsim's master table ──────────────────────────────────────────────
# One row per third-party master the guest image can serve. Adding a master
# means: a pip pin in manifest.sh's VM_DEBIAN_PIP, a driver script in
# scripts/vm/guests/, a verdict channel in the module's live test, and a row
# here. All four together or none — a half-wired lane that fails by default is
# how this audit collected eleven lying stamps.
#
# `FLEETSIM_MASTERS` narrows the set for a single run (e.g. while iterating on
# one driver). It is a development affordance, not a supported mode: the
# default is every master, and that is what the lane is judged on.
fleetsim_masters() {
    printf '%s\n' "${FLEETSIM_MASTERS:-modbus enip bacnet s7 opcua iec104 dnp3}"
}

fleetsim_master_env() {
    case "$1" in
        modbus) echo FLEETSIM_TEST_LISTEN ;;
        enip)   echo FLEETSIM_ENIP_LISTEN ;;
        bacnet) echo FLEETSIM_BACNET_LISTEN ;;
        s7)     echo FLEETSIM_S7_LISTEN ;;
        opcua)  echo FLEETSIM_OPCUA_LISTEN ;;
        iec104) echo FLEETSIM_IEC104_LISTEN ;;
        dnp3)   echo FLEETSIM_DNP3_LISTEN ;;
    esac
}

fleetsim_master_port() {
    case "$1" in
        modbus) echo 15020 ;;
        enip)   echo 15021 ;;
        bacnet) echo 15022 ;;
        s7)     echo 15024 ;;
        opcua)  echo 15025 ;;
        iec104) echo 15023 ;;
        dnp3)   echo 15026 ;;
    esac
}

fleetsim_master_marker() {
    case "$1" in
        modbus) echo MODBUS_MASTER_DONE ;;
        enip)   echo ENIP_MASTER_DONE ;;
        bacnet) echo BACNET_MASTER_DONE ;;
        s7)     echo S7_MASTER_DONE ;;
        opcua)  echo OPCUA_MASTER_DONE ;;
        iec104) echo IEC104_MASTER_DONE ;;
        dnp3)   echo DNP3_MASTER_DONE ;;
    esac
}

# The `--test-filter` that selects exactly this master's live test.
fleetsim_master_filter() {
    case "$1" in
        modbus) echo 'live: a real Modbus master' ;;
        enip)   echo 'live: a real EtherNet/IP master' ;;
        bacnet) echo 'live: a real BACnet client' ;;
        s7)     echo 'live: a real S7 client' ;;
        opcua)  echo 'live: a real OPC UA client' ;;
        iec104) echo 'live: a real IEC 104 master' ;;
        dnp3)   echo 'live: a real DNP3 master' ;;
    esac
}

# The driver's source file, repo-relative. Six of the seven are Python
# libraries; DNP3 is a C++ program against the opendnp3 stack the recipe's
# source slot builds into the guest, because no installable DNP3 master exists
# for this interpreter (see manifest.sh's VM_DEBIAN_SRC). The extension is what
# drives the two functions below, so the difference lives in this table rather
# than in the setup line.
fleetsim_master_src() {
    case "$1" in
        dnp3) echo "scripts/vm/guests/fleetsim-$1-master.cpp" ;;
        *)    echo "scripts/vm/guests/fleetsim-$1-master.py" ;;
    esac
}

# Anything that must happen between fetching the driver and launching it,
# as an `&&`-terminated fragment of the SETUP_OK chain. Empty for a script.
fleetsim_master_prep() {
    case "$1" in
        dnp3) printf '%s' "g++ -std=c++17 -O1 -o /tmp/fm-dnp3 /tmp/fleetsim-dnp3-master.cpp -lopendnp3 -lpthread && " ;;
        *)    printf '' ;;
    esac
}

# How the driver is launched. It is always invoked as `<cmd> <host> <port>
# <wait-seconds>`.
fleetsim_master_run() {
    case "$1" in
        dnp3) echo "/tmp/fm-dnp3" ;;
        *)    echo "python3 /tmp/fleetsim-$1-master.py" ;;
    esac
}

# How long each master waits for its device, in seconds. Sized from the run
# itself: N live tests x `live_run_ms` (60 s each, sequential) plus boot and
# the binary's own startup. Deliberately generous — the cost of overshooting
# is a process sleeping in a VM that is about to be discarded, while the cost
# of undershooting is the LAST master in the order giving up seconds before its
# device binds, which presents as a broken lane rather than as a timeout.
#
# At seven masters the old 420 was exactly 7 x 60 — i.e. zero margin, and only
# green because the last test starts before the full budget has elapsed. Sized
# with slack instead of to the cliff.
FLEETSIM_MASTER_WAIT=600

# Runs AFTER the test binary, before GUEST_EXIT is reported. Its own exit code
# is deliberately discarded — the binary's is what this lane propagates.
guest_after() {
    case "$1" in
        fleetsim)
            # `wait` for every master, then print each transcript in turn. The
            # logs are what gets frozen into src/master_goldens.zig, so they
            # have to reach the host even when the suite already failed.
            local m after='wait; '
            for m in $(fleetsim_masters); do
                after+="echo ===MASTER-$m===; cat /tmp/fm-$m.log; "
            done
            printf '%s' "$after"
            ;;
        hqc)
            # The profile: one record per KEM operation (keypair is the main
            # run, see guest_run_prefix), then a symbol report for each and a
            # source-line report for decaps.
            #  * `perf --no-pager` and stdin from /dev/null: on the serial tty
            #    `perf report --stdio` otherwise starts `less`, which swallowed
            #    the rest of the batch AND the poweroff (first run, 737 s).
            #  * the srcline pass resolves DWARF per sample and is bounded.
            #  * PCLMUL_INSNS_IN_BINARY > 0: the CLMUL path was built, not the
            #    portable one (a baseline -mcpu build has none).
            #  * `evlist`: vPMU `cycles` vs perf's cpu-clock fallback.
            #  * the final marker is split (DO""NE) so the tty's echo of this
            #    very command line cannot satisfy guest_require.
            printf '%s' \
                'echo PCLMUL_INSNS_IN_BINARY=$(objdump -d /tmp/runme | grep -ci pclmul); ' \
                'for op in encaps decaps; do HQC_PROFILE=$op perf record -F 999 -o /tmp/p-$op.data -- /tmp/runme; done; ' \
                'echo ===PERF_EVLIST===; perf --no-pager evlist -i /tmp/p-decaps.data </dev/null; ' \
                'for op in keypair encaps decaps; do echo ===PERF_SYM_$op===; perf --no-pager report -i /tmp/p-$op.data --stdio --no-children --sort sym --percent-limit 0.5 </dev/null; done; ' \
                'echo ===PERF_SRCLINE_decaps===; timeout 180 perf --no-pager report -i /tmp/p-decaps.data --stdio --no-children --sort srcline --percent-limit 1 </dev/null; echo SRCLINE_RC=$?; ' \
                'echo PERF_REPORT_DO""NE; '
            ;;
        *) printf '' ;;
    esac
}

# Extra files to serve alongside the test binary, repo-relative. Fetched by
# guest_setup over the same one-off http server.
guest_files() {
    case "$1" in
        fleetsim)
            local m
            for m in $(fleetsim_masters); do
                fleetsim_master_src "$m"
            done
            ;;
        *) printf '' ;;
    esac
}

# Markers the guest MUST print, beyond the binary's own exit code. This is the
# same defence as the SETUP_OK check: a live test that silently did not run
# leaves an all-green suite behind it, so the counterpart has to say for
# itself that it was there.
#
# PRESENCE ONLY — deliberately. fleetsim's marker used to be
# MODBUS_MASTER_OK, i.e. the master's own *grade*, and that turned out to be
# the only thing carrying the anchor: with the device's register encoder
# byte-swapped the Zig live test still passed (it asserted frame counts and
# nothing else) and the run went red purely because this gate missed the OK.
# A grade enforced by a shell `grep` is not a test suite. The masters now write
# what they decoded back into the device (a "verdict block"), the live tests
# assert on it, and this gate is left with the one job it is actually good at:
# proving the counterpart was there at all. _DONE means "ran to the end",
# never "was satisfied".
guest_require() {
    case "$1" in
        fleetsim)
            local m
            for m in $(fleetsim_masters); do
                fleetsim_master_marker "$m"
            done
            ;;
        hqc) echo PERF_REPORT_DONE ;;
        *) printf '' ;;
    esac
}

# Guest RAM, MB. 512 is enough for a netlink suite; a simulation harness that
# stands up a thousand in-process devices is not that.
guest_mem() {
    case "$1" in
        fleetsim) echo 1536 ;;
        # perf report resolving source lines through DWARF is the big user.
        hqc) echo 1536 ;;
        *) echo 512 ;;
    esac
}

# QEMU `-smp` value (boot-debian.exp's sixth argument). One vCPU unless a
# module's anchor depends on the CPU topology itself.
#
#   xdp-classifier -> 2,maxcpus=4: two CPUs online, four POSSIBLE. A per-CPU
#                     BPF map transfers round_up(value_size,8) x possible CPUs,
#                     and a caller sizing from online CPUs under-allocates by
#                     exactly that difference (audit F1). On a guest where the
#                     two counts agree, that mistake is invisible.
guest_smp() {
    case "$1" in
        xdp-classifier) echo 2,maxcpus=4 ;;
        *) echo 1 ;;
    esac
}

# Build mode of the guest binary. Debug, as `zig test` itself defaults to,
# unless the module's lane exists to measure optimised code.
#
#   hqc -> ReleaseFast. Its lane is a sampling profile (audit M4), and a Debug
#          profile ranks safety checks, not the ring multiply.
guest_optimize() {
    case "$1" in
        hqc) echo ReleaseFast ;;
        *) echo Debug ;;
    esac
}

# `-mcpu` for the cross-compile; empty = the target triple's baseline CPU.
#
#   hqc -> native. Its fast multiply is comptime-gated on `pclmul`, which the
#          x86_64 baseline lacks, so a baseline build would profile the portable
#          schoolbook path instead. The guest runs `-cpu host`, so "native" is
#          the CPU the binary actually executes on.
guest_mcpu() {
    case "$1" in
        hqc) echo native ;;
        *) printf '' ;;
    esac
}

# Prepended to the test binary's command line in the guest. Quote-free, like
# guest_setup.
#
#   hqc -> the opt-in profile workload for keypair, under `perf record`
#          (encaps and decaps get their own records in guest_after). The exit
#          code still reaches GUEST_EXIT: perf returns its child's. -F 999, not
#          more: every sample is a VM exit through the vPMU, and at 2999 Hz the
#          guest kernel throttled itself ten times ("perf: interrupt took too
#          long") and the workload ran ~8x slower than on the host.
guest_run_prefix() {
    case "$1" in
        hqc) printf '%s' 'HQC_PROFILE=keypair perf record -F 999 -o /tmp/p-keypair.data -- ' ;;
        *) printf '' ;;
    esac
}

# Seconds boot-debian.exp will wait for the command batch. The default 90 is
# sized for a suite that runs in seconds; fleetsim's live tests each hold a
# socket open for a 60s budget by design.
guest_cmd_timeout() {
    case "$1" in
        # Seven live tests, each holding its socket for the full 60 s
        # `live_run_ms`, run one after another — plus boot, plus the g++
        # compile of the DNP3 driver, plus the rest of the filtered suite.
        # 1200 leaves headroom over the ~450 s that costs.
        fleetsim) echo 1200 ;;
        # ~4 s of workload, then perf resolving every sample's source line.
        hqc) echo 600 ;;
        *) echo 90 ;;
    esac
}

# A default --test-filter, when running the WHOLE suite in the VM would be
# wrong. fleetsim: the guest carries seven masters, and FLEETSIM_EXPECT_LIVE=1
# turns "did not run" into a failure for every live test — so without a filter
# the one live test with no counterpart in this guest (the two-masters/one-
# thread case) would fail for the wrong reason. Filtering to the tests the
# guest can actually serve keeps the failure signal honest. The master table
# above is the single place all of this is listed, so adding a master widens
# the recipe pin, the driver, the launcher, the marker gate and the filter
# together — never separately.
guest_default_filter() {
    case "$1" in
        fleetsim)
            local m
            for m in $(fleetsim_masters); do
                fleetsim_master_filter "$m"
            done
            ;;
        # hqc's lane is the M4 profile, not the suite: the rest runs on the host.
        hqc) echo 'profile workload for perf' ;;
        *) printf '' ;;
    esac
}

if [[ ${#TEST_FILTERS[@]} -eq 0 ]]; then
    while IFS= read -r _f; do
        [[ -z "$_f" ]] && continue
        TEST_FILTERS+=("$_f")
        echo "vm: default --test-filter for $MODULE: '$_f'"
    done < <(guest_default_filter "$MODULE")
fi

case "$PLATFORM" in
    openwrt) TARGET_TRIPLE="x86_64-linux-musl" ;;
    debian) TARGET_TRIPLE="x86_64-linux-gnu" ;;
    *) echo "run.sh: unknown platform '$PLATFORM' (openwrt|debian)" >&2; exit 1 ;;
esac
if [[ -n "$KERNEL_APPEND" && "$PLATFORM" != debian ]]; then
    echo "run.sh: --kernel-append is implemented for debian only (boot-debian.exp)" >&2
    exit 1
fi

IMAGES_DIR="$SCRIPT_DIR/images"
WORK_DIR="$SCRIPT_DIR/work"
mkdir -p "$WORK_DIR"

# ── image selection: provisioned first, stock as a loud fallback ─────────
# The provisioned image's filename embeds its recipe hash (scripts/vm/
# recipe.sh), so a package-list change makes the current recipe resolve to a
# name that does not exist yet — a guaranteed miss. A stale image built from
# an older list is never reachable, because nothing ever asks for its name.
# That matters: "provisioned image is out of date" and "the package didn't
# install" produce identical test failures, and only one of them is a bug in
# the code under test.
case "$PLATFORM" in
    openwrt) STOCK_IMG="$IMAGES_DIR/$VM_OPENWRT_FILE" ;;
    debian) STOCK_IMG="$IMAGES_DIR/$VM_DEBIAN_FILE" ;;
esac
PROV_IMG="$(provisioned_image "$PLATFORM")"
IMAGE_KIND="provisioned"
IMG="$PROV_IMG"
if ! provisioned_ok "$PLATFORM"; then
    IMAGE_KIND="STOCK (unprovisioned)"
    IMG="$STOCK_IMG"
    echo "run.sh: no provisioned $PLATFORM image for recipe $(recipe_hash "$PLATFORM" | cut -c1-12)" >&2
    stale="$(list_stale_provisioned "$PLATFORM")"
    if [[ -n "$stale" ]]; then
        echo "        (provisioned images DO exist for other recipes — the package list changed:" >&2
        echo "$stale" | sed 's/^/          /' >&2
        echo "         they are NOT used; a stale guest would silently look like a code bug)" >&2
    fi
    echo "        falling back to the STOCK image — run: scripts/vm/provision.sh $PLATFORM" >&2
fi
if [[ ! -f "$IMG" ]]; then
    echo "run.sh: image missing: $IMG" >&2
    echo "        run: scripts/vm/fetch-images.sh $PLATFORM && scripts/vm/provision.sh $PLATFORM" >&2
    exit 1
fi

echo "vm: module=$MODULE platform=$PLATFORM target=$TARGET_TRIPLE image=$(basename "$IMG") [$IMAGE_KIND]"

# ── 1. dependency closure (forward: what MODULE depends on) ────────────
declare -a G_NAMES=() G_DEPS=()
tsv="$(zig build module-graph 2>&1)"
if [[ $? -ne 0 ]]; then
    echo "run.sh: 'zig build module-graph' failed:" >&2
    echo "$tsv" >&2
    exit 1
fi
# `|`, not the tab: consecutive tabs (an empty deps column) collapse under
# IFS whitespace rules and shift the columns -- see graph_load in test.sh.
while IFS='|' read -r name _heavy deps _rest; do
    [[ -z "$name" ]] && continue
    G_NAMES+=("$name")
    G_DEPS+=("$deps")
done <<< "${tsv//$'\t'/|}"

deps_of() {
    local target="$1" i
    for (( i = 0; i < ${#G_NAMES[@]}; i++ )); do
        if [[ "${G_NAMES[$i]}" == "$target" ]]; then
            printf '%s' "${G_DEPS[$i]}"
            return 0
        fi
    done
    return 1
}

if ! deps_of "$MODULE" >/dev/null; then
    echo "run.sh: '$MODULE' is not in the module graph" >&2
    exit 1
fi

# BFS over the "depends on" edge (opposite direction from test.sh's
# reverse-dependency closure, which is "depends on ME").
declare -a CLOSURE=("$MODULE")
declare -a FRONTIER=("$MODULE")
seen=" $MODULE "
while [[ ${#FRONTIER[@]} -gt 0 ]]; do
    declare -a NEXT=()
    for m in "${FRONTIER[@]}"; do
        d="$(deps_of "$m")"
        for dep in ${d//,/ }; do
            [[ -z "$dep" ]] && continue
            case "$seen" in *" $dep "*) continue ;; esac
            seen="$seen$dep "
            CLOSURE+=("$dep")
            NEXT+=("$dep")
        done
    done
    FRONTIER=("${NEXT[@]}")
done
echo "vm: dependency closure: ${CLOSURE[*]}"

# ── 2. cross-compile the test binary, WITHOUT running it on the host ────
# `zig test --test-no-exec -femit-bin=…` compiles and stops — this is the
# mechanism, not `zig build test-<module> -Dtarget=…`, because the build.zig
# per-module step always chains an addRunArtifact and would try to execute
# the cross binary on the host the moment its OS/arch matched (a static
# musl binary runs fine on a glibc host — same kernel, no dynamic linking —
# so that isn't even a hard failure, just the wrong thing to do).
#
# Each module in CLOSURE gets its own `--dep`s (from the SAME graph) before
# its own `-M`; Zig resolves `--dep` names against every `-M` on the command
# line regardless of order, so the closure can be emitted in any order (only
# the FIRST `-M` must be the module under test — that's what "the main
# module" means to `zig test`). Verified on a 2-level chain (wireguard ->
# genetlink -> netlink) before relying on it here.
# `-O` and `-mcpu` are PER-MODULE options: each binds to the `-M` that follows
# it. Appended after the modules, `-O ReleaseFast` bound to nothing and the
# guest ran a 15 MB Debug binary (2026-09-15, caught by its safety-panic
# strings and a 7x slower workload). So they are repeated in front of EVERY
# `-M`, dependencies included.
MODE_ARGS=(-O "$(guest_optimize "$MODULE")")
_mcpu="$(guest_mcpu "$MODULE")"
[[ -n "$_mcpu" ]] && MODE_ARGS+=(-mcpu "$_mcpu")

ZIG_ARGS=()
for m in "${CLOSURE[@]}"; do
    d="$(deps_of "$m")"
    for dep in ${d//,/ }; do
        [[ -z "$dep" ]] && continue
        ZIG_ARGS+=(--dep "$dep")
    done
    ZIG_ARGS+=("${MODE_ARGS[@]}" "-M${m}=modules/${m}/src/root.zig")
done

BIN="$WORK_DIR/${MODULE}-${PLATFORM}-test"
rm -f "$BIN"
# self-hosted backend: `-fllvm`, because Debug on x86_64 otherwise takes it, and it
# miscompiles; ethtool's SOPASS wipe test failed here only for that (2026-12-23).
ZIG_CMD=(zig test "${ZIG_ARGS[@]}" -fllvm -target "$TARGET_TRIPLE" --test-no-exec -femit-bin="$BIN")
# Guarded: `"${arr[@]}"` on an empty array trips `set -u` on bash before 4.4,
# and this script is expected to run on whatever bash the host ships.
if [[ ${#TEST_FILTERS[@]} -gt 0 ]]; then
    for _f in "${TEST_FILTERS[@]}"; do ZIG_CMD+=(--test-filter "$_f"); done
fi

echo "vm: compiling for $TARGET_TRIPLE (host never executes this binary)..."
if ! "${ZIG_CMD[@]}"; then
    echo "run.sh: cross-compile failed" >&2
    exit 1
fi
if [[ ! -x "$BIN" ]]; then
    echo "run.sh: expected binary not produced: $BIN" >&2
    exit 1
fi
echo "vm: built $(du -h "$BIN" | cut -f1) $BIN"

# ── 3. serve it (tftp built into qemu's usermode netdev; http fallback) ──
SERVE_DIR="$WORK_DIR/serve"
mkdir -p "$SERVE_DIR"
BIN_NAME="runme"
cp "$BIN" "$SERVE_DIR/$BIN_NAME"

# Anything guest_setup will curl. Served from the same directory as the test
# binary so there is exactly one transfer mechanism to reason about.
while IFS= read -r f; do
    [[ -z "$f" ]] && continue
    if [[ ! -f "$REPO_ROOT/$f" ]]; then
        echo "run.sh: guest file missing: $f" >&2
        exit 1
    fi
    cp "$REPO_ROOT/$f" "$SERVE_DIR/$(basename "$f")"
    echo "vm: serving guest file $(basename "$f")"
done < <(guest_files "$MODULE")

HTTP_PID=""
cleanup() {
    [[ -n "$HTTP_PID" ]] && kill "$HTTP_PID" >/dev/null 2>&1
}
trap cleanup EXIT

# A random port (not the obvious 8000) so a stale server left over from an
# earlier interrupted run — or a second concurrent `run.sh` — can't silently
# bind-fail and have curl/wget quietly hit the WRONG server's 404 instead of
# ours. Verified locally (not just "port opened") before booting anything.
HTTP_PORT=$(( 20000 + (RANDOM % 20000) ))
( cd "$SERVE_DIR" && exec python3 -m http.server "$HTTP_PORT" ) >"$WORK_DIR/http.log" 2>&1 &
HTTP_PID=$!
for _ in 1 2 3 4 5 6 7 8 9 10; do
    curl -fsS "http://127.0.0.1:$HTTP_PORT/$BIN_NAME" -o /dev/null 2>/dev/null && break
    sleep 0.3
done
if ! curl -fsS "http://127.0.0.1:$HTTP_PORT/$BIN_NAME" -o /dev/null 2>/dev/null; then
    echo "run.sh: local http server on :$HTTP_PORT never served $BIN_NAME — see $WORK_DIR/http.log" >&2
    exit 1
fi

# Now that the port is known, the setup line can reference it.
SETUP="$(guest_setup "$MODULE")"
AFTER="$(guest_after "$MODULE")"
[[ -n "$SETUP" ]] && echo "vm: guest setup: ${SETUP%; }"

VMLOG="$WORK_DIR/${MODULE}-${PLATFORM}-vm.log"

# ── 4/5. boot + fetch + run ──────────────────────────────────────────────
t0=$(date +%s)
case "$PLATFORM" in
    openwrt)
        RUNCMD="$SETUP(tftp -g -r $BIN_NAME -l /tmp/$BIN_NAME 10.0.2.2 && echo TFTP_OK) || echo TFTP_FAIL; if \[ ! -s /tmp/$BIN_NAME \]; then wget http://10.0.2.2:$HTTP_PORT/$BIN_NAME -O /tmp/$BIN_NAME >/dev/null 2>&1 && echo WGET_OK || echo WGET_FAIL; fi; chmod +x /tmp/$BIN_NAME; /tmp/$BIN_NAME; RC=\$?; ${AFTER}echo GUEST_EXIT=\$RC"
        expect "$SCRIPT_DIR/boot-openwrt.exp" "$IMG" 256 "$RUNCMD" >"$VMLOG" 2>&1
        ;;
    debian)
        HASH='$6$ziglibsvm$2WcZuPUB4TEmGwA.07rEyxkoXl.TTGBAGJBnUjWbJhfpEFQiFc08SdtJACCJGetmUIy5MIbNfFN/Zy.euXHIC1'  # throwaway VM-only password "zigvm" — ephemeral -snapshot guest, no host port exposed
        KCHECK=""
        [[ -n "$KERNEL_APPEND" ]] && KCHECK="grep -qwF -- $KERNEL_APPEND /proc/cmdline && echo KERNEL_APPEND_OK || echo KERNEL_APPEND_FAIL; "
        RUNCMD="${KCHECK}${SETUP}curl -fsS http://10.0.2.2:$HTTP_PORT/$BIN_NAME -o /tmp/$BIN_NAME && echo FETCH_OK || echo FETCH_FAIL; chmod +x /tmp/$BIN_NAME; $(guest_run_prefix "$MODULE")/tmp/$BIN_NAME; RC=\$?; ${AFTER}echo GUEST_EXIT=\$RC"
        expect "$SCRIPT_DIR/boot-debian.exp" "$IMG" "$HASH" "$(guest_mem "$MODULE")" "$RUNCMD" "$(guest_cmd_timeout "$MODULE")" "$(guest_smp "$MODULE")" "$KERNEL_APPEND" >"$VMLOG" 2>&1
        ;;
esac
t1=$(date +%s)

# ── 6. slice out the guest's own output, propagate its exit code ────────
GUEST_OUT="$(awk '/===VM_CMD_BEGIN===/{f=1;next}/===VM_CMD_END===/{f=0}f' "$VMLOG")"
echo "$GUEST_OUT"
echo
echo "vm: wall time $((t1 - t0))s (full log: $VMLOG)"

# Herestrings, not `echo … | grep -q`, in every gate below. Under `set -o
# pipefail` — which this script sets — `grep -q` exits the moment it matches,
# `echo` then dies of SIGPIPE (141), and the PIPELINE reports 141 even though
# the pattern WAS found. That is invisible while the guest prints a few lines
# and fires the moment it prints a lot: a seven-master fleetsim run whose every
# marker was present, whose suite passed and whose GUEST_EXIT was 0 came back
# as "binary transfer into the guest never succeeded". A herestring has no
# pipeline and no early-exit hazard.
if ! grep -q "FETCH_OK\|TFTP_OK\|WGET_OK" <<< "$GUEST_OUT"; then
    echo "run.sh: FAIL — binary transfer into the guest never succeeded" >&2
    exit 1
fi

# A requested kernel command line that did not reach the kernel would run the
# suite on the ordinary boot, where the tests that need it skip.
if [[ -n "$KERNEL_APPEND" ]] && ! grep -q "KERNEL_APPEND_OK" <<< "$GUEST_OUT"; then
    echo "run.sh: FAIL — '$KERNEL_APPEND' is not in the guest's /proc/cmdline" >&2
    exit 1
fi

# A failed setup must not be allowed to look like a pass. Without the device
# the module's live tests skip, and a suite that skips everything still exits
# 0 — the exact "silent skip reads as success" failure this lane exists to
# avoid.
if [[ -n "$SETUP" ]] && ! grep -q "SETUP_OK" <<< "$GUEST_OUT"; then
    echo "run.sh: FAIL — guest setup for '$MODULE' did not report SETUP_OK" >&2
    echo "        (the live tests would have skipped and the run would have looked green)" >&2
    exit 1
fi

# Same defence one level up: a counterpart process that never reached the
# device leaves the suite green (the live test just skips), so anything the
# guest was supposed to prove has to be asserted by name.
while IFS= read -r marker; do
    [[ -z "$marker" ]] && continue
    if ! grep -q "$marker" <<< "$GUEST_OUT"; then
        echo "run.sh: FAIL — guest never printed '$marker'" >&2
        echo "        (the live counterpart did not complete; the suite alone would have looked green)" >&2
        exit 1
    fi
done < <(guest_require "$MODULE")

EXIT_LINE="$(grep -o 'GUEST_EXIT=[0-9]*' <<< "$GUEST_OUT" | tail -1)"
if [[ -z "$EXIT_LINE" ]]; then
    echo "run.sh: FAIL — never saw a GUEST_EXIT= marker (VM likely hung or crashed — see $VMLOG)" >&2
    exit 1
fi
GUEST_EXIT="${EXIT_LINE#GUEST_EXIT=}"
exit "$GUEST_EXIT"
