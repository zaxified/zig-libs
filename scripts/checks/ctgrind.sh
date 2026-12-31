#!/usr/bin/env bash
# ctgrind.sh — run every committed constant-time harness under
# valgrind/memcheck and print the full control table, instead of asserting a
# single number.
#
# Usage:
#     scripts/checks/ctgrind.sh                    # every module with a harness
#     scripts/checks/ctgrind.sh ct25519 ed448      # just these
#     scripts/checks/ctgrind.sh --stacks ecvrf     # …and dump each row's memcheck log
#     scripts/checks/ctgrind.sh --pattern 'root[.]zig' ecvrf
#                                           # …re-attribute the in-file column
#     scripts/checks/ctgrind.sh --check            # compare against the expected table
#     scripts/checks/ctgrind.sh --self-test        # test the context classifier alone
#     scripts/checks/ctgrind.sh -j 4 --check       # …at 4 parallel runs instead of nproc
#
# Runs go through a pool one memcheck process wide per job (valgrind serialises
# threads inside a process, so a single run can never use a second core). The
# table prints a `secs` column and a per-module total, so how long this takes is
# recorded rather than rediscovered. Counts do not depend on the job count; the
# times do, which is why the summary names it.
#
# Needs `valgrind` on PATH; builds go through `scripts/lib/capped`. Not part of
# `zig build test` — memcheck's context count is valgrind's own verdict, not
# something a Zig test can observe. What the gate DOES run is `zig build
# check-ctgrind`, which only compiles the harnesses so they cannot rot into
# unbuildable recipes. See `scripts/README.md` § Constant-time harnesses.
#
# ── the trap this script exists to not fall into ───────────────────────────
# `std.valgrind.doClientRequest` opens with
# `if (!builtin.valgrind_support) return default;`, and that flag is off by
# default outside Debug. A ReleaseFast binary built WITHOUT `-fvalgrind` is
# therefore a SILENT NO-OP under valgrind: `MAKE_MEM_UNDEFINED` never fires,
# so every row reads zero regardless of what the code does. Every (mode,
# target) triple below is printed as three rows — the claim, an UNTAINTED
# negative control, and a no-`-fvalgrind` trap — so a zero is only ever read
# next to the two rows that give it meaning.
#
# ── the SECOND trap: a counting rule that drops what it cannot name ─────────
# Until 2026-08-13 this script computed exactly one number per row, "contexts
# whose stack matches PATTERN", and threw the rest away. That rule is
# FAIL-OPEN: a secret-dependent branch that memcheck attributes to a file the
# pattern does not list simply vanishes, and the row it belongs to reads the
# same as if the branch did not exist. Measured on k256: deleting the
# `blackBox` barrier from `Fe.cMov` adds exactly one `Conditional jump …
# depends on uninitialised value(s)` context, memcheck attributes it to the
# inlined-into-`main` frame `ctgrind_harness.zig:0`, `k256/field`'s pattern
# does not match that, and the row stayed at 0 in-file while its total went
# DOWN (6 → 5) — neither column nor the exit code distinguished the leak.
#
# So every context is now classified into exactly one of three buckets, and
# the third one is fatal:
#
#   in-file    — the stack matches PATTERN: a branch in the code the claim is
#                about. Pinned to an exact count in ctgrind-expected.tsv.
#   witness    — the harness printing its own result, recognised by the SHAPE
#                of the stack and not by a file name appearing somewhere in
#                it: formatting/plumbing frames (WITNESS_CHAIN, each with a
#                real source line) down to the harness frame, and nothing but
#                harness and `start.zig` below that. `std.debug.print` is not
#                constant-time by design, and a tainted byte reaching it is
#                the propagation witness that makes an in-file zero mean "no
#                branch found" rather than "the taint never arrived".
#                ⛔ Until 2026-09-16 this bucket was "WITNESS matches anywhere
#                in the paragraph", which silently swallowed any leak whose
#                stack happened to carry a formatter frame — a `format`
#                callback, or module code outside PATTERN that formats a
#                secret. Nothing pins this bucket's COUNT, so a swallowed
#                context cost nothing: A1 ct25519 C10, positive controls in
#                the self-test below.
#   unattr     — everything else. ALWAYS a `--check` failure, for every module,
#                with no per-module opt-out: an unattributed context is either
#                a leak the pattern cannot see or a pattern that has gone
#                stale, and both need a human. The offending stacks are
#                printed by `--check` so it is diagnosable without a re-run.
#
# `--check` additionally requires in-file + witness + unattr to account for
# valgrind's OWN context count, so a block the classifier fails to recognise
# as an error cannot silently reduce the total either. The one documented
# exception is a log where memcheck hit its 1000-context reporting limit and
# stopped printing (chachapoly's ReleaseSafe/Debug positive controls do);
# there the accounting is skipped and the row says so.

set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "$SCRIPT_DIR/../.." && pwd)"
cd "$REPO_ROOT"

EXPECTED_FILE="$SCRIPT_DIR/ctgrind-expected.tsv"

# ── per-module configuration ───────────────────────────────────────────────
#
# TARGETS  — the harness's first argv, one entry per code path it can drive.
# MODES    — optimize modes worth measuring. ReleaseFast only, except
#            `chachapoly`, whose whole claim is that the property holds at
#            ReleaseFast and measurably NOT below it (its lane-parallel MAC
#            uses checked `*`/`+`, which ReleaseSafe lowers to overflow
#            branches on secret-derived values). Everywhere else those same
#            safety checks merely flood the report — `ct25519` measured 89 956
#            errors from 1000 contexts at ReleaseSafe, valgrind's own
#            --error-limit cutoff — so the claim is stated for ReleaseFast.
#
#            ⛔ DEBUG IS NOT MEASURABLE HERE, and the reason is the compiler,
#            not this script. Zig 0.16 builds Debug with the self-hosted
#            x86_64 backend (Debug is the only mode where that backend is the
#            default), and valgrind's DWARF reader cannot parse the
#            `.debug_line` it emits: 35 159 `Badly formed extended line op`
#            warnings on a ten-line program with no inline asm and no
#            `std.valgrind` call at all, and 0 for the same program built
#            `-fllvm`. It is a property of the BACKEND, not of the mode —
#            forced with `-fno-llvm` the release modes break identically
#            (ReleaseSafe 48 395, ReleaseFast 37 369) and are clean only
#            because LLVM is their default.
#
#            What that does to a measurement, per mode, same harness and
#            target, frames carrying `(file:line)`:
#              ReleaseFast 36/36 (100 %) · ReleaseSafe 2054/2054 (100 %) ·
#              Debug 904/2130 (42.4 %)
#            and of the Debug frames that DO resolve, 51 of 60 carry the WRONG
#            line (checked against llvm-symbolizer; the file is right 60/60).
#            A context all of whose pattern-bearing frames lost their line info
#            is unattributable by ANY pattern, so it lands in `unattr` and the
#            row fails — for a reason that has nothing to do with the module.
#            That is why the `aead` Debug row sat in ctgrind-expected.tsv as
#            KNOWN RED from 2026-09-02 and then passed on 2026-09-08 with the
#            same expectation: the verdict moves with the build, not the code.
#
#            ⭐ Removed rather than worked around with `-fllvm`, because the
#            row bought nothing that survives its own removal: the SPEC calls
#            ReleaseSafe and Debug ONE positive control (210 and 281 contexts
#            inside `poly1305.zig`, same checked operators, same reason), and
#            nothing in this collection is consumed in Debug — CONVENTIONS §7.1
#            already narrowed the Debug CI lane to compile-only in 2026-08-15,
#            on the measurement that Debug proves nothing ReleaseSafe does not.
#            This row was the last place anything was RUN in Debug.
# PATTERN  — regex selecting the frames whose file the claim is ABOUT. The
#            `--pattern` flag overrides it, which is how any attribution in a
#            SPEC.md can be re-checked rather than believed.
# WITNESS  — the ONE allowlist, deliberately global and deliberately tiny:
#            std's formatting path, which every harness reaches on purpose
#            (see "the SECOND trap" above). It is not per-module, because a
#            per-module allowlist is how a fail-open rule grows back one
#            pattern at a time. Widen it only with a measured log showing the
#            frame belongs to result formatting and to nothing else.
# DERIVED from the tree via `zig build module-graph` (column 5), whose own
# source is `modules/<m>/src/ctgrind_harness.zig` existing. This was a literal
# list here AND in build.zig AND implicitly in TARGETS below, so a harness added
# without editing all three was never measured and nothing went red.
mapfile -t ALL_MODULES < <(zig build module-graph 2>/dev/null | awk -F'\t' '$5=="ct"{print $1}')
if [[ ${#ALL_MODULES[@]} -eq 0 ]]; then
    echo "ctgrind: module-graph reported no harnesses — refusing to pass vacuously" >&2
    exit 2
fi

declare -A TARGETS=(
    # ⚠ `act1` is deliberately NOT a target. The initiator's Act One never
    # touches the static key -- it draws its ephemeral inside -- so the taint
    # has no path into it and the row would read 0 for a reason that has
    # nothing to do with constant time. A row that cannot fail is not
    # evidence; see modules/bolt8/src/ctgrind_harness.zig.
    [bolt8]="dh keygen act3 transport"
    [chachapoly]="poly1305 aead xaead"
    [hqc]="decaps keygen encaps sampler"
    [oscore]="derive protect unprotect"
    # 2026-10-02: the MODP DH exponent (dhPowModPrime, montint) + `ffpow`, the
    # positive control that runs the replaced std.crypto.ff pow on the same x.
    # 2026-10-18: `pem` = HostKey.fromOpenSSH with the seed's base64 tainted,
    # `pemstd` its positive control (the replaced indexOfPos + std.base64 decoder).
    [ssh]="dh ffpow ecdh gex pem pemstd ecload ecsign"
    [isis]="md5 sha256"
    # `comb` (C3's fixed-base comb via `mulBase`), `ladderbase` (the pre-C3
    # window ladder over the comptime table, still reachable as
    # `mul(basePoint, s)`) and `ladder` (C4: runtime-decoded point, runtime
    # `precompute` table) added 2026-09-16; see modules/ct25519/SPEC.md § C3.
    # `encode` (2026-12-31): the comb with the ristretto255 encoding in the same
    # field state, then the encoding alone of a secret element.
    [ct25519]="ct25519 std comb ladderbase ladder msm x25519 sign encode"
    [mlkem]="keygen512 keygen768 keygen1024 encaps512 encaps768 encaps1024 decaps512 decaps768 decaps1024 fromBytes512 fromBytes768 fromBytes1024"
    [decaf448]="scalarmul invert"
    [bn254]="field scalarmul"
    # `verify` (A1 E15) added 2026-09-16 is DOCUMENTARY: verify has no secret,
    # the target taints the public `alpha` to list its input-dependent
    # branches. It does NOT catch E15's `timing_safe.eql` -> `mem.eql`
    # mutation (measured, same count); see the harness doc comment. The gate
    # that does is `scripts/checks/check-ct-compare.py`, which pins the count of
    # constant-time comparisons per file — measured on that mutation, it is
    # the ONLY one of suite/ctgrind counts/pin that goes red for a reason
    # about the comparison.
    [ecvrf]="prove verify p256_tai p256_sswu"
    [ed448]="full ladder condsub"
    [k256]="field mul comb sign ecdsa combblind signblind ecdsablind"
    [montint]="small portable asmcore kara field ffcontrol dyn safeprime"
    # ── added 2026-09-09, A1 R2's first four ────────────────────────────────
    [p256]="comb sign secpt ecdh"
    [rsa]="crt crtbl crtcache noncrt keygen oaepnf pemenc pemdec"
    [slhdsa]="seed prf shake-seed shake-prf"
    # ⚠ `falcon` is here against its own SPEC.md, which argued it should NOT
    # have a row because the red would only measure the sampler's deliberate
    # reject loop. The measurement says otherwise: 16 of 133 contexts are the
    # sampler and 112 are `fpr.zig`, which the same SPEC calls branchless.
    # See modules/falcon/SPEC.md, rewritten in the same commit.
    [falcon]="sign sign_expanded"
    # ── round 2, 2026-09-09 ────────────────────────────────────────────────
    [bls12_381]="field g1_scalarmul g2_scalarmul"
    [bip340]="sign"
    [blindrsa]="blind sign"
    # 2026-12-07: the GG20 targets went with the old layer; `reshare` is the former dkg
    # target (reshare.feldman Dealer/Receiver over cggmp24 types).
    [threshold_ecdsa]="prims keygen refresh sign aux reshare confirm"
    # ── round 3, 2026-09-09 ────────────────────────────────────────────────
    [bulletproofs]="rangeproof ipa party"
    [paillier]="crt noncrt mul addm keygen"
    [aescbc]="pkcs7 xmlenc x923 iso7816 zero"
    [tlock]="fp12pow decrypt fp12pow_g2 decrypt_g2"
    [ibe]="extract decrypt fp12pow"
    # ── round 4, 2026-09-09: the secp256k1 signing family ──────────────────
    # ⭐ All three of bip340/musig2/adaptor spend ~79% of their contexts in a
    # MANDATORY SELF-VERIFY that re-runs a documented variable-time equation on
    # the signature about to be returned. bip340 63/80, musig2 81/103, adaptor
    # 74/90. That ratio is a property of the family, not of any one module, and
    # it is why these rows are pinned as bounds.
    [frost]="commit sign"
    [musig2]="sign detsign"
    [taproot]="secret"
    [adaptor]="presign adapt extract"
    # ── rounds 5-7, 2026-09-09: the queue completes at 28 ──────────────────
    [spake2plus]="w0w1 computel proverstart verifierstart proverfinish verifierfinish"
    [bbs]="sign proofgen"
    # `zkprove_vt` is the positive control: the default Pippenger MSM, variable-time
    # in the witness by design (groth16 SPEC.md § 5b item 4).
    [groth16]="zkprove_ct zkprove_vt"
    [coconut]="authority_sign user_issue user_show blind_prepare blind_sign unblind"
    [hpke]="x25519_decap x25519_authdecap p256_decap p256_authdecap p384_decap p384_authdecap p521_decap p521_authdecap x448_decap x448_authdecap mlkem768_decap mlkem1024_decap xwing_decap mlkem768_p256_decap mlkem1024_p384_decap onestage open"
    [xeddsa]="sign"
    [doubleratchet]="ratchet"
    [sphinx]="construct process blind_create unblind"
    [bolt3]="derive revocation shachain shachain_index"
    [ctap2pin]="ecdh one two token"
    [fss]="gen eval"
    [bfv]="keygen encrypt decrypt"
    [tfhe]="keygen encrypt decrypt bootstrap noise"
    # ── writeback round, 2026-09-09: the sealedbox contradiction ───────────
    # An early audit said the secret-key codecs light up; the coverage
    # pass filed the module as a thin std wrapper with nothing to measure. Both
    # were right about different functions -- `seal`/`open` ARE pure std and are
    # deliberately not targets. The codecs are the module's own choice.
    [sealedbox]="hexenc hexdec b64enc b64dec seal open"
    [cookies]="derive sign verify verify2 seal open tsign tverify tseal topen"
    [aaa-gate]="bearer api_key basic"
    # rescue (2026-11-21): the field and the permutation take no branch and no
    # index on a value; the harness taints the sponge state, the elements to
    # hash and the two digests of a Merkle node.
    [rescue]="permute hash merge sbox sboxinv"
    # pir: the module's central claim was never machine-checked, and
    # its sibling `fss` exposed a real defect the day IT entered the gate.
    [pir]="query reconstruct"
    # ── 2026-09-16: A1 opaque M5 and bip32 M6, first harnesses ─────────────
    # Each target taints ONE party's secrets; the other party runs untainted
    # first, so nothing public on the wire is counted as secret
    # (see each harness's module doc comment).
    [opaque]="register login serverke2 register_p256 login_p256 serverke2_p256 register_x25519 login_x25519 serverke2_x25519"
    [bip32]="master derive seed mnemonic xprv"
    [btcaddr]="wif"
    # ── 2026-09-28: aesgcm (stitched AES-NI kernel + std-primitive backend) ─
    # Key AND plaintext tainted; see modules/aesgcm/src/ctgrind_harness.zig.
    [aesgcm]="ctx stateless generic"
    # ── 2026-10-09: ripemd160 (unkeyed; the MESSAGE is the secret) ─────────
    [ripemd160]="hash hash160"
    # ── 2026-10-17: b64ct (secret octets in, secret text out, and back) ────
    [b64ct]="encode decode ignore"
    # ── 2026-11-06: keycodec (secret key parts through the DER/PEM codec) ──
    [keycodec]="der write pem pemder"
    # ── 2026-12-13: ECDSA keys held in std's types, signed and loaded through
    # p256 / p384. Programs with no other P-256 / P-384 multiplication: std's
    # branch on the secret point is compiled only into those.
    [dnssec]="sign pair"
    [ocsp]="sign pair"
    # ── 2026-10-09: consumed modules (ct-wave): MESSAGE-INTEGRITY key /
    # long-term password, CSRF key + session id, MQTT password + auth data ──
    [stun]="mi mi256 ltkey"
    [sessions]="csrf newid idhash"
    [mqtt]="encode decode pwverify"
    # ── 2026-10-10: ct-wave: Noise statics, ephemerals, PSK, transport keys ──
    [noise]="hs hfs transport"
    # ── 2026-10-10: ct-wave: TLS 1.3 client ephemerals/key schedule, client-auth key ──
    [tlsclient]="kex cv load quic"
    # ── 2026-11-30: pg (the password: SCRAM-SHA-256 keys and proof, MD5) ──
    [pg]="scram md5"
    # ── 2026-12-03: sasl (SCRAM both sides, SASLprep, the one-message mechanisms) ──
    [sasl]="client server saslprep simple"
    # ── 2026-10-10: ct-wave: DTLS 1.3 PSK, key schedule, record keys ──
    [dtls]="hs app ku hs12 app12"
    # ── 2026-10-21: TLS 1.3 server first flight, record keys, ticket key ──
    [tlsserver]="hs app ticket ech load"
    # ── 2026-10-10: ct-wave: QUIC 1-RTT traffic secret, packet + header protection ──
    [quic-crypto]="aes chacha suite"
    # ── 2026-12-23: quic: the key ring of a connection, and two connections whole; 2026-12-24: an endpoint's
    #    keys for tokens and stateless resets ──
    [quic]="keys path endpoint"
    # ── 2026-10-10: ct-wave: Megolm ratchet + signing key, session export, sealed pickle ──
    [megolm]="msg skey pickle"
    [olm]="session account codec import"
    [omemo]="session device codec"
    # ── 2026-12-12: Matrix verification and key backup ──
    [matrix-sas]="exchange macs"
    [matrix-backup]="recovery storage passphrase backup"
    [matrix-crypto]="upload share receive room signing sas code gossip backup file bundle attachment sealed"
    # ── 2026-10-10: ct-wave: MLS key schedule, secret tree, PrivateMessage ──
    [mls]="ks tree priv group mldsa"
    # ── 2026-10-10: ct-wave: OTP shared secret, codes, otpauth URI ──
    [otp]="code uri"
    # ── 2026-10-10: ct-wave: AES Key Wrap KEK + wrapped key ──
    [aeskw]="wrap"
    # ── 2026-11-21: AES-CCM key + plaintext through seal/open/tampered open ──
    [aesccm]="aead"
    # 2026-11-03: key text codecs, the handshake, the data plane, the cookie layer, Tunnel.
    [wireguard]="keyb64 keyhex handshake transport cookie tunnel"
    # ── 2026-10-10: ct-wave: AEAD framing channel keys + plaintext ──
    [aeadframe]="chacha aes"
    # ── 2026-10-10: ct-wave: per-tenant Noise_IK PE statics + ephemerals ──
    [tenantkex]="ik xx"
    # ── 2026-10-10: ct-wave: CTAP2 client PIN, shared secret, pinUvAuthToken ──
    [ctap2]="pin token"
    # ── 2026-10-10: ct-wave: VOPRF server key, client input/blinds, keygen seed ──
    [voprf]="server client keygen decaf448-server decaf448-client decaf448-keygen p256-server p256-client p256-keygen p384-server p384-client p384-keygen p521-server p521-client p521-keygen"
    # ── 2026-10-10: ct-wave: base32 encode/decode of a secret ──
    [base32]="encode decode"
    # ── 2026-10-10: ct-wave: timelock envelope lock secrets, HQC dk ──
    [timelock_envelope]="kdf env"
    # ── 2026-10-10: ct-wave: SHA-2 message as the secret, HMAC over sha2 ──
    [sha2]="hash hmac"
    # ── 2026-10-10: ct-wave: LMS/HSS seed ──
    [lms]="lms hss shake n24"
    # ── 2026-10-10: ct-wave: XMSS SK_SEED/SK_PRF ──
    [xmss]="sign"
    # ── 2026-10-10: ct-wave: GOOSE/SV MAC keys ──
    [iec62351]="mac"
    # ── 2026-10-10: ct-wave: OPC UA channel nonces + symmetric keys ──
    [opcua]="kdf chunk"
    # ── 2026-10-10: ct-wave: SMTP AUTH password ──
    [smtp]="auth"
    # ── 2026-10-10: ct-wave: MCP session id ──
    [mcp-http]="sid"
    # ── 2026-11-21: hashdigest BLAKE3 keyed / derive and BLAKE2b keyed ──
    [hashdigest]="keyed derive blake2b"
    # ── 2026-10-10: ct-wave: DNP3 SA session/update keys ──
    [dnp3]="mac keys keys5"
    # ── 2026-10-10: ct-wave: SNMPv3 USM password, auth + priv keys ──
    [snmp]="kdf auth aes des"
    [aes192]="enc dec bitsliced"
    [aesct]="schedule enc dec"
    # ── 2026-12-02: des (legacy DES / 3DES-EDE3, masked S-box scan) ──
    [des]="des tdes"
    # ── 2026-10-10: p521 (NIST P-521): mul/keygen/sign/ecdh claims + the vartime positive control ──
    [p521]="mul keygen sign ecdh vartime cmov"
    # ── 2026-10-13: p384 (NIST P-384): mul/keygen/sign/ecdh claims + the vartime positive control ──
    [p384]="mul keygen sign ecdh vartime"
    # ── 2026-10-13: tlsresume: STEK, resumption secret/PSK/binder key, 0-RTT key schedule ──
    [tlsresume]="stek psk early"
    # ── 2026-10-13: acme: the P-256 account / certificate private key ──
    [acme]="jws csr pem pem384 pkcs8 anykey"
    # ── 2026-10-13: jwt: HMAC secrets (sign + verify), ES/EdDSA/RS/PS signing keys ──
    [jwt]="hmac ec rsa"
    # ── 2026-11-13: jwe: decrypt side — dir CEK, AxxxKW / AxxxGCMKW KEK, ECDH-ES static private key, PBES2 password, RSA-OAEP secret key ──
    [jwe]="content kw ecdh pbes2 rsa"
    # ── 2026-11-13: webhooksig: HMAC secrets + signature compare, Standard Webhooks key text, Ed25519 whsk_ ──
    [webhooksig]="verify sign keys ed25519"
    # ── 2026-11-21: mcp: the StateSeal HMAC key (seal / open) + a positive control (early-exit compare of the tainted tag) ──
    [mcp]="seal open control"
    # ── 2026-11-13: xmlenc: RSA private key (OAEP, v1.5), KEK (kw-aes), CEK -> CBC/GCM content ──
    [xmlenc]="oaep cbc rsa15 kw"
    # ── 2026-11-13: saml: the SP RSA key signing a LogoutRequest / redirect query ──
    [saml]="sign"
    # ── 2026-10-20: minisign: Ed25519 seed (sign), password + key (seal), password (open) ──
    [minisign]="sign seal open slh_sign slh_seal slh_open"
    # ── 2026-10-31: tls13: key schedule, kex per group (sharedSecret / serverExchange), CertificateVerify signers ──
    [tls13]="ks256 ks384 x25519_shared x25519_server p256_shared p256_server p384_shared p384_server p521_shared p521_server x25519mlkem768_shared x25519mlkem768_server p256mlkem768_shared p256mlkem768_server p384mlkem1024_shared p384mlkem1024_server mlkem1024_shared mlkem1024_server mlkem512_shared mlkem512_server mlkem768_shared mlkem768_server ffdhe2048_shared ffdhe2048_server ffdhe3072_shared ffdhe3072_server sign_p256 sign_p384 sign_p521 sign_ed25519 sign_rsa"
)
declare -A MODES=(
    [bolt8]="ReleaseFast"
    [chachapoly]="ReleaseFast ReleaseSafe"
    [hqc]="ReleaseFast"
    [oscore]="ReleaseFast"
    [ssh]="ReleaseFast"
    [isis]="ReleaseFast"
    [ct25519]="ReleaseFast"
    [mlkem]="ReleaseFast"
    [decaf448]="ReleaseFast"
    [bn254]="ReleaseFast"
    [ecvrf]="ReleaseFast"
    [ed448]="ReleaseFast ReleaseSafe"
    [k256]="ReleaseFast"
    [montint]="ReleaseFast"
    [p256]="ReleaseFast"
    [rsa]="ReleaseFast"
    [slhdsa]="ReleaseFast"
    [falcon]="ReleaseFast"
    [bls12_381]="ReleaseFast"
    [bip340]="ReleaseFast"
    [blindrsa]="ReleaseFast"
    [threshold_ecdsa]="ReleaseFast"
    [bulletproofs]="ReleaseFast"
    [paillier]="ReleaseFast"
    [aescbc]="ReleaseFast"
    [tlock]="ReleaseFast"
    [ibe]="ReleaseFast"
    [frost]="ReleaseFast"
    [musig2]="ReleaseFast"
    [taproot]="ReleaseFast"
    [adaptor]="ReleaseFast"
    [spake2plus]="ReleaseFast"
    [bbs]="ReleaseFast"
    [groth16]="ReleaseFast"
    [coconut]="ReleaseFast"
    [hpke]="ReleaseFast"
    [xeddsa]="ReleaseFast"
    [doubleratchet]="ReleaseFast"
    [sphinx]="ReleaseFast"
    [bolt3]="ReleaseFast"
    [ctap2pin]="ReleaseFast"
    [fss]="ReleaseFast"
    [bfv]="ReleaseFast"
    [tfhe]="ReleaseFast"
    [sealedbox]="ReleaseFast"
    [cookies]="ReleaseFast"
    [rescue]="ReleaseFast"
    [aaa-gate]="ReleaseFast"
    [pir]="ReleaseFast"
    [opaque]="ReleaseFast"
    [bip32]="ReleaseFast"
    [btcaddr]="ReleaseFast"
    [aesgcm]="ReleaseFast"
    [ripemd160]="ReleaseFast"
    [b64ct]="ReleaseFast"
    [keycodec]="ReleaseFast"
    [dnssec]="ReleaseFast"
    [ocsp]="ReleaseFast"
    [stun]="ReleaseFast"
    [sessions]="ReleaseFast"
    [mqtt]="ReleaseFast"
    [noise]="ReleaseFast"
    [tlsclient]="ReleaseFast"
    [pg]="ReleaseFast"
    [sasl]="ReleaseFast"
    [dtls]="ReleaseFast"
    [tlsserver]="ReleaseFast"
    [quic-crypto]="ReleaseFast"
    [quic]="ReleaseFast"
    [megolm]="ReleaseFast"
    [matrix-sas]="ReleaseFast"
    [matrix-backup]="ReleaseFast"
    [matrix-crypto]="ReleaseFast"
    [olm]="ReleaseFast"
    [omemo]="ReleaseFast"
    [mls]="ReleaseFast"
    [otp]="ReleaseFast"
    [aeskw]="ReleaseFast"
    [aesccm]="ReleaseFast"
    [wireguard]="ReleaseFast"
    [aeadframe]="ReleaseFast"
    [tenantkex]="ReleaseFast"
    [ctap2]="ReleaseFast"
    [voprf]="ReleaseFast"
    [base32]="ReleaseFast"
    [timelock_envelope]="ReleaseFast"
    [sha2]="ReleaseFast"
    [lms]="ReleaseFast"
    [xmss]="ReleaseFast"
    [iec62351]="ReleaseFast"
    [opcua]="ReleaseFast"
    [smtp]="ReleaseFast"
    [mcp-http]="ReleaseFast"
    [hashdigest]="ReleaseFast"
    [dnp3]="ReleaseFast"
    [snmp]="ReleaseFast"
    [aes192]="ReleaseFast"
    [aesct]="ReleaseFast"
    [des]="ReleaseFast"
    [p521]="ReleaseFast"
    [p384]="ReleaseFast"
    [tlsresume]="ReleaseFast"
    [acme]="ReleaseFast"
    [jwt]="ReleaseFast"
    [jwe]="ReleaseFast"
    [webhooksig]="ReleaseFast"
    [mcp]="ReleaseFast"
    [xmlenc]="ReleaseFast"
    [saml]="ReleaseFast"
    [minisign]="ReleaseFast"
    [tls13]="ReleaseFast"
)
# A target measured in fewer modes than its module (keyed "<module>/<target>";
# absent = every mode in MODES[<module>]). MODES decides what is BUILT, this only
# which (mode, target) rows are run. ed448 (2026-12-16): the `condsub` row isolates
# `scalar.add`'s one `condSubBy`, whose `blackBox` barrier on the keep mask shows
# only in ReleaseSafe (mutation campaign: dropping it moves in-file 9 -> 10 there,
# nothing in ReleaseFast); `full`/`ladder` hit the 1000-error limit in ReleaseSafe
# (checked arithmetic on the base), so they stay ReleaseFast-only.
declare -A TARGET_MODES=(
    [ed448/full]="ReleaseFast"
    [ed448/ladder]="ReleaseFast"
)
# Keyed "<module>/<target>".
declare -A PATTERN=(
    # bolt8 delegates its scalar multiplication to `k256` and its AEAD to std's
    # ChaCha20-Poly1305, so those files are named here for the same reason
    # chachapoly/aead names std's: their constant-time property IS this
    # module's property for every byte that flows through them, and attributing
    # the contexts to someone else would be the evasion this gate exists to
    # refuse. Every expected non-zero is itemised in modules/bolt8/SPEC.md.
    [bolt8/dh]='dh[.]zig|group[.]zig|field[.]zig|common[.]zig|fast_core[.]zig'
    [bolt8/keygen]='dh[.]zig|group[.]zig|field[.]zig|common[.]zig|fast_core[.]zig'
    [bolt8/act3]='act[.]zig|handshake[.]zig|dh[.]zig|group[.]zig|field[.]zig|common[.]zig|fast_core[.]zig|chacha20[.]zig|poly1305[.]zig'
    [bolt8/transport]='transport[.]zig|chacha20[.]zig|poly1305[.]zig'
    [chachapoly/poly1305]='poly1305[.]zig'
    # oscore's own code is one file (`root.zig`), and the claim SPEC.md makes is
    # that the key material is routed ONLY through std's constant-time HMAC/
    # AES-CCM. Both sides of that sentence have to be in the pattern, or the
    # half that matters most -- what std does with our key -- lands in `unattr`
    # and the row fails for the wrong reason.
    # ⛔ hqc's rows are a RECORDED DEFECT, not a clean claim -- see the harness.
    # The pattern is the module's own files only: the branches LLVM reintroduces
    # are in hqc's code, so there is nothing to delegate and nothing to blame on
    # std. `prng.zig` carries the fixed-weight sampler and the scatter.
    [mlkem/keygen512]='poly[.]zig|sample[.]zig|kem[.]zig|keccak4[.]zig'
    [mlkem/keygen768]='poly[.]zig|sample[.]zig|kem[.]zig|keccak4[.]zig'
    [mlkem/keygen1024]='poly[.]zig|sample[.]zig|kem[.]zig|keccak4[.]zig'
    [mlkem/encaps512]='poly[.]zig|sample[.]zig|kem[.]zig|keccak4[.]zig'
    [mlkem/encaps768]='poly[.]zig|sample[.]zig|kem[.]zig|keccak4[.]zig'
    [mlkem/encaps1024]='poly[.]zig|sample[.]zig|kem[.]zig|keccak4[.]zig'
    [mlkem/decaps512]='poly[.]zig|sample[.]zig|kem[.]zig|keccak4[.]zig'
    [mlkem/decaps768]='poly[.]zig|sample[.]zig|kem[.]zig|keccak4[.]zig'
    [mlkem/decaps1024]='poly[.]zig|sample[.]zig|kem[.]zig|keccak4[.]zig'
    [mlkem/fromBytes512]='poly[.]zig|sample[.]zig|kem[.]zig|keccak4[.]zig'
    [mlkem/fromBytes768]='poly[.]zig|sample[.]zig|kem[.]zig|keccak4[.]zig'
    [mlkem/fromBytes1024]='poly[.]zig|sample[.]zig|kem[.]zig|keccak4[.]zig'
    [hqc/decaps]='prng[.]zig|gf256[.]zig|gf2x[.]zig|reedsolomon[.]zig|reedmuller[.]zig|pke[.]zig|kem[.]zig|code[.]zig'
    [hqc/keygen]='prng[.]zig|gf256[.]zig|gf2x[.]zig|reedsolomon[.]zig|reedmuller[.]zig|pke[.]zig|kem[.]zig|code[.]zig'
    [hqc/encaps]='prng[.]zig|gf256[.]zig|gf2x[.]zig|reedsolomon[.]zig|reedmuller[.]zig|pke[.]zig|kem[.]zig|code[.]zig'
    [hqc/sampler]='prng[.]zig'
    [oscore/derive]='root[.]zig|hmac[.]zig|hkdf[.]zig|sha2[.]zig'
    # pg: the password goes only through std's PBKDF2/HMAC/SHA-256 (SCRAM)
    # and MD5; their contexts are pg's property for those bytes.
    [pg/scram]='scram[.]zig|pbkdf2[.]zig|hmac[.]zig|sha2[.]zig|timing_safe[.]zig'
    [pg/md5]='startup[.]zig|md5[.]zig'
    # sasl: the password and the stored keys go through sasl's own files and
    # std's PBKDF2/HMAC/SHA; the credentials of the simple mechanisms
    # through simple.zig/oauth.zig (one validity verdict per check).
    [sasl/client]='scram[.]zig|pbkdf2[.]zig|hmac[.]zig|sha1[.]zig|sha2[.]zig|timing_safe[.]zig|b64ct[.]zig|base64[.]zig'
    [sasl/server]='scram[.]zig|hmac[.]zig|sha2[.]zig|timing_safe[.]zig|base64[.]zig'
    [sasl/saslprep]='saslprep[.]zig|unitext'
    [sasl/simple]='simple[.]zig|oauth[.]zig'
    [oscore/protect]='root[.]zig|aes_ccm[.]zig|aes[.]zig|aes_gcm[.]zig|modes[.]zig'
    [oscore/unprotect]='root[.]zig|aes_ccm[.]zig|aes[.]zig|aes_gcm[.]zig|modes[.]zig'
    [ssh/dh]='transport[.]zig|montint[.]zig|limbs[.]zig'
    [ssh/ffpow]='ff[.]zig'
    [ssh/ecdh]='transport[.]zig'
    [ssh/gex]='transport[.]zig|dyn[.]zig|montint[.]zig|limbs[.]zig'
    [ssh/pem]='server[.]zig|burn[.]zig'
    [ssh/pemstd]='mem[.]zig|base64[.]zig'
    [ssh/ecload]='server[.]zig|burn[.]zig'
    [ssh/ecsign]='server[.]zig|burn[.]zig'
    [isis/md5]='auth[.]zig|hmac[.]zig|md5[.]zig|timing_safe[.]zig'
    [isis/sha256]='auth[.]zig|hmac[.]zig|sha2[.]zig|timing_safe[.]zig'
    # The AEAD's own claim: the tag comparison and the cipher/MAC glue in
    # `root.zig`. Added 2026-09-02 -- the module was listed with the poly1305
    # target alone, so `SPEC.md`'s constant-time sentence about the tag
    # compare had no measurement behind it at all.
    # ⚠ The pattern names std's files too, and that is deliberate: this module
    # DELEGATES short AEAD calls to `std.crypto.aead.chacha_poly`, so std's
    # constant-time property is this module's property for every message at or
    # below `aead_delegate_max`. Attributing those contexts to std and calling
    # them someone else's problem would be the same evasion as widening a
    # pattern to make a count go away. The expected non-zero is named in
    # ctgrind-expected.tsv.
    [chachapoly/aead]='root[.]zig|chacha20[.]zig|poly1305[.]zig'
    [chachapoly/xaead]='root[.]zig|chacha20[.]zig|poly1305[.]zig'
    # bn254's own hand-written Montgomery field (commit 1892c814 replaced the
    # `std.crypto.ff` backend with it). `fp.zig` carries montMul/montSqr,
    # condSubP, subLimbs, ctSelect and the `blackBox` barrier; `g1.zig` the
    # ladder the tainted scalar drives. `scalar.zig` is listed for the
    # scalarmul target because `Fr` IS the secret there.
    [bn254/field]='fp[.]zig'
    [bn254/scalarmul]='g1[.]zig|fp[.]zig|scalar[.]zig|field[.]zig|montint[.]zig|limbs[.]zig'
    [ct25519/ct25519]='root[.]zig'
    [ct25519/std]='edwards25519[.]zig|ristretto255[.]zig|curve25519[.]zig'
    [ct25519/comb]='root[.]zig'
    [ct25519/ladderbase]='root[.]zig'
    [ct25519/ladder]='root[.]zig'
    [ct25519/msm]='root[.]zig'
    [ct25519/x25519]='root[.]zig|field[.]zig|s2n_x25519[.]zig'
    [ct25519/sign]='root[.]zig'
    [ct25519/encode]='root[.]zig'
    [decaf448/scalarmul]='element[.]zig|ed448[.]zig|field[.]zig|scalar[.]zig'
    [decaf448/invert]='scalar[.]zig|modinv[.]zig|burn[.]zig'
    [ecvrf/prove]='ecvrf[.]zig'
    [ecvrf/verify]='ecvrf[.]zig'
    [ecvrf/p256_tai]='p256vrf[.]zig'
    [ecvrf/p256_sswu]='p256vrf[.]zig'
    [ed448/full]='ed448[.]zig|field[.]zig|x448[.]zig|scalar[.]zig'
    [ed448/ladder]='ed448[.]zig|field[.]zig|scalar[.]zig'
    [ed448/condsub]='scalar[.]zig'
    # k256's own sources. `fast_core.zig` is in the field/mul/comb/sign
    # patterns because `field_asm_active` routes every `Fe.mul`/`Fe.sq` into
    # its inline asm on amd64 — memcheck sees that block as ordinary machine
    # code, so its "zero branches" contract is measured, not assumed. `sign`
    # deliberately does NOT list `scalar[.]zig`: k256's scalar.zig is a bare
    # re-export of std's, whose file has the same basename, and lumping them
    # together would attribute std's secret-key canonicality check to k256.
    [k256/field]='field[.]zig|fast_core[.]zig'
    [k256/mul]='group[.]zig|field[.]zig|fast_core[.]zig'
    [k256/comb]='group[.]zig|field[.]zig|fast_core[.]zig'
    [k256/sign]='sign[.]zig|group[.]zig|field[.]zig|fast_core[.]zig'
    [k256/ecdsa]='ecdsa_recover[.]zig|group[.]zig|field[.]zig|fast_core[.]zig|modinv[.]zig'
    [k256/combblind]='group[.]zig|field[.]zig|fast_core[.]zig'
    [k256/signblind]='sign[.]zig|group[.]zig|field[.]zig|fast_core[.]zig'
    [k256/ecdsablind]='ecdsa_recover[.]zig|group[.]zig|field[.]zig|fast_core[.]zig|modinv[.]zig'
    # montint: `montint.zig` is the portable CIOS + powMont, `asm_core.zig` the
    # gated amd64 core, `limbs.zig` the add/sub/select primitives underneath
    # both. All three are montint's own files; nothing in std shares a basename
    # with them.
    [montint/small]='montint[.]zig|limbs[.]zig|asm_core[.]zig'
    [montint/portable]='montint[.]zig|limbs[.]zig|asm_core[.]zig'
    [montint/asmcore]='montint[.]zig|limbs[.]zig|asm_core[.]zig'
    [montint/kara]='montint[.]zig|limbs[.]zig|asm_core[.]zig'
    # `field` (2026-10-02): `Field(p)` over the bls12_381 scalar order, the
    # backend of `bls12_381.Fr`/`bn254.Fr`. `ffcontrol` is the positive control:
    # the replaced std.crypto.ff path on the same operands, counted in ff.zig only
    # (like ssh/ffpow) — it must stay non-zero.
    [montint/field]='field[.]zig|montint[.]zig|limbs[.]zig|asm_core[.]zig'
    [montint/ffcontrol]='ff[.]zig'
    [montint/dyn]='dyn[.]zig|nt[.]zig|montint[.]zig|limbs[.]zig|asm_core[.]zig'
    # `safeprime` (2026-12-08): the kept prime's path of `prime.generateSafe` on a
    # tainted safe-prime pair (sieve pass + Miller-Rabin on both halves).
    [montint/safeprime]='prime[.]zig|dyn[.]zig|nt[.]zig|montint[.]zig|limbs[.]zig|asm_core[.]zig'
    # ── added 2026-09-09 ───────────────────────────────────────────────────
    [p256/comb]='group[.]zig|field[.]zig|fast_core[.]zig|point_asm[.]zig'
    # `sign` names std's ecdsa/common/scalar for the same reason chachapoly's
    # pattern names std's AEAD: the shipped ES256 surface is std's generic
    # signer over THIS module's group, so attributing that arithmetic to
    # someone else would be the evasion this gate exists to refuse.
    [p256/secpt]='group[.]zig|field[.]zig|fast_core[.]zig|point_asm[.]zig'
    [p256/ecdh]='ecdh[.]zig|group[.]zig|field[.]zig|modinv[.]zig|fast_core[.]zig|point_asm[.]zig'
    [p256/sign]='ecdsa[.]zig|common[.]zig|scalar[.]zig|group[.]zig|field[.]zig|fast_core[.]zig|point_asm[.]zig'
    [rsa/crt]='root[.]zig|ff[.]zig|dyn[.]zig|nt[.]zig|montint[.]zig|limbs[.]zig|asm_core[.]zig'
    [rsa/crtbl]='root[.]zig|ff[.]zig|dyn[.]zig|nt[.]zig|montint[.]zig|limbs[.]zig|asm_core[.]zig|safegcd[.]zig'
    [rsa/crtcache]='root[.]zig|ff[.]zig|dyn[.]zig|nt[.]zig|montint[.]zig|limbs[.]zig|asm_core[.]zig|safegcd[.]zig'
    [rsa/oaepnf]='root[.]zig|ff[.]zig|dyn[.]zig|nt[.]zig|montint[.]zig|limbs[.]zig|asm_core[.]zig'
    [rsa/noncrt]='root[.]zig|ff[.]zig|dyn[.]zig|nt[.]zig|montint[.]zig|limbs[.]zig|asm_core[.]zig'
    [rsa/keygen]='root[.]zig|ff[.]zig|dyn[.]zig|nt[.]zig|montint[.]zig|limbs[.]zig|asm_core[.]zig'
    [rsa/pemenc]='root[.]zig|marshal[.]zig|burn[.]zig|ff[.]zig|dyn[.]zig|limbs[.]zig'
    [rsa/pemdec]='root[.]zig|asn1[.]zig|Reader[.]zig|burn[.]zig|ff[.]zig|dyn[.]zig|nt[.]zig|montint[.]zig|limbs[.]zig'
    [slhdsa/seed]='engine[.]zig|address[.]zig'
    [slhdsa/prf]='engine[.]zig|address[.]zig'
    [slhdsa/shake-seed]='engine[.]zig|address[.]zig|shake4[.]zig'
    [slhdsa/shake-prf]='engine[.]zig|address[.]zig|shake4[.]zig'
    [falcon/sign]='fpr[.]zig|gaussian[.]zig|sign[.]zig|codec[.]zig'
    [falcon/sign_expanded]='fpr[.]zig|gaussian[.]zig|sign[.]zig|codec[.]zig'
    # ── round 2, 2026-09-09 ────────────────────────────────────────────────
    [bls12_381/field]='fp[.]zig'
    [bls12_381/g1_scalarmul]='g1[.]zig|fp[.]zig|scalar[.]zig|field[.]zig|montint[.]zig|limbs[.]zig'
    [bls12_381/g2_scalarmul]='g2[.]zig|fp2[.]zig|fp[.]zig|scalar[.]zig|field[.]zig|montint[.]zig|limbs[.]zig'
    [bip340/sign]='root[.]zig|hash[.]zig|group[.]zig|field[.]zig|fast_core[.]zig|common[.]zig'
    # ⛔⛔ THIS PATTERN CANNOT TELL TWO FILES APART, and the harness's author
    # found it the hard way. `modules/blindrsa/src/root.zig` and
    # `modules/rsa/src/root.zig` are different files with the same BASENAME,
    # both appear in every stack here, and this classifier matches regex text
    # against the whole paragraph -- so `root[.]zig` buckets rsa's
    # `bigModInverse` as blindrsa's own code. The first pass mis-attributed
    # several lines that way and was corrected by reading valgrind's QUALIFIED
    # SYMBOL names (`root.bigModInverse` vs `blindSign`) instead. The in-file
    # column for these two rows is therefore "this module plus rsa", not "this
    # module" -- stated here rather than papered over, because the same trap
    # waits for every module whose dependency also has a root.zig.
    [blindrsa/blind]='root[.]zig|ff[.]zig'
    [blindrsa/sign]='root[.]zig|ff[.]zig'
    # `root[.]zig` here matches this module's own AND paillier's, deliberately
    # -- every hit was traced individually by the harness's author.
    # ── round 3, 2026-09-09 ────────────────────────────────────────────────
    [bulletproofs/rangeproof]='rangeproof[.]zig|ipa[.]zig|scalarvec[.]zig|generators[.]zig|transcript[.]zig|root[.]zig'
    [bulletproofs/ipa]='ipa[.]zig|scalarvec[.]zig|transcript[.]zig|root[.]zig'
    [bulletproofs/party]='mpc[.]zig|rangeproof[.]zig|scalarvec[.]zig|generators[.]zig|root[.]zig'
    # ⚠ `root[.]zig` alone would have MISSED over half of paillier's crt total:
    # std's schoolbook big-int division under `divFloor` lives in int.zig, and
    # the Montgomery machinery in ff.zig. Naming only the module's own file is
    # the shape of under-measurement this gate exists to refuse.
    [paillier/crt]='root[.]zig|ff[.]zig|dyn[.]zig|nt[.]zig|montint[.]zig|limbs[.]zig|asm_core[.]zig|int[.]zig|math[.]zig|mem[.]zig|memcpy[.]zig|memmove[.]zig|compiler_rt[.]zig'
    [paillier/noncrt]='root[.]zig|ff[.]zig|dyn[.]zig|nt[.]zig|montint[.]zig|limbs[.]zig|asm_core[.]zig|int[.]zig|math[.]zig|mem[.]zig|memcpy[.]zig|memmove[.]zig|compiler_rt[.]zig'
    [paillier/mul]='root[.]zig|ff[.]zig|dyn[.]zig|nt[.]zig|montint[.]zig|limbs[.]zig|asm_core[.]zig'
    [paillier/addm]='root[.]zig|ff[.]zig|dyn[.]zig|nt[.]zig|montint[.]zig|limbs[.]zig|asm_core[.]zig'
    [paillier/keygen]='root[.]zig|ff[.]zig|dyn[.]zig|nt[.]zig|montint[.]zig|limbs[.]zig|asm_core[.]zig'
    # `aescbc` does its own arithmetic over a secret in exactly one file.
    [aescbc/pkcs7]='root[.]zig'
    [aescbc/xmlenc]='root[.]zig'
    [aescbc/x923]='root[.]zig'
    [aescbc/iso7816]='root[.]zig'
    [aescbc/zero]='root[.]zig'
    [tlock/fp12pow]='tlock[.]zig|ciphersuite[.]zig|fp12[.]zig|fp6[.]zig|fp2[.]zig|fp[.]zig|g2[.]zig|scalar[.]zig|field[.]zig|montint[.]zig|limbs[.]zig'
    [tlock/decrypt]='tlock[.]zig|ciphersuite[.]zig|pairing[.]zig|fp12[.]zig|fp6[.]zig|fp2[.]zig|fp[.]zig|g2[.]zig|g1[.]zig|scalar[.]zig|mem[.]zig|field[.]zig|montint[.]zig|limbs[.]zig'
    [tlock/fp12pow_g2]='tlock[.]zig|ciphersuite[.]zig|fp12[.]zig|fp6[.]zig|fp2[.]zig|fp[.]zig|g1[.]zig|scalar[.]zig|field[.]zig|montint[.]zig|limbs[.]zig'
    [tlock/decrypt_g2]='tlock[.]zig|ciphersuite[.]zig|pairing[.]zig|fp12[.]zig|fp6[.]zig|fp2[.]zig|fp[.]zig|g2[.]zig|g1[.]zig|scalar[.]zig|mem[.]zig|field[.]zig|montint[.]zig|limbs[.]zig'
    [ibe/extract]='ibe[.]zig|g1[.]zig|fp[.]zig|scalar[.]zig|field[.]zig|montint[.]zig|limbs[.]zig'
    [ibe/decrypt]='ibe[.]zig|ciphersuite[.]zig|pairing[.]zig|fp[.]zig|fp2[.]zig|fp6[.]zig|fp12[.]zig|g1[.]zig|g2[.]zig|scalar[.]zig|sha2[.]zig|field[.]zig|montint[.]zig|limbs[.]zig'
    [ibe/fp12pow]='ibe[.]zig|fp12[.]zig|fp6[.]zig|fp2[.]zig|fp[.]zig'
    # ── round 4, 2026-09-09 ────────────────────────────────────────────────
    [frost/commit]='root[.]zig|group[.]zig|field[.]zig|fast_core[.]zig'
    [frost/sign]='root[.]zig|group[.]zig|field[.]zig|fast_core[.]zig'
    # `scalar[.]zig`/`mem[.]zig` beyond bip340's pattern are EMPIRICALLY needed
    # (GLV splitScalar, findPubkeyIndex's mem.eql) -- without them those
    # contexts fall into `unattr`, which is always a --check failure.
    [musig2/sign]='root[.]zig|hash[.]zig|group[.]zig|field[.]zig|fast_core[.]zig|common[.]zig|scalar[.]zig|mem[.]zig'
    [musig2/detsign]='root[.]zig|hash[.]zig|group[.]zig|field[.]zig|fast_core[.]zig|common[.]zig|scalar[.]zig|mem[.]zig'
    [taproot/secret]='root[.]zig|hash[.]zig|group[.]zig|field[.]zig|fast_core[.]zig|common[.]zig'
    [adaptor/presign]='root[.]zig|hash[.]zig|group[.]zig|field[.]zig|fast_core[.]zig|common[.]zig'
    [adaptor/adapt]='root[.]zig|common[.]zig'
    # ── rounds 5-7, 2026-09-09 ─────────────────────────────────────────────
    [spake2plus/w0w1]='root[.]zig|common[.]zig'
    [spake2plus/computel]='root[.]zig|group[.]zig|field[.]zig|fast_core[.]zig'
    [spake2plus/proverstart]='root[.]zig|group[.]zig|field[.]zig|fast_core[.]zig'
    [spake2plus/verifierstart]='root[.]zig|group[.]zig|field[.]zig|fast_core[.]zig'
    [spake2plus/proverfinish]='root[.]zig|group[.]zig|field[.]zig|fast_core[.]zig|sha2[.]zig|hmac[.]zig|hkdf[.]zig|timing_safe[.]zig'
    [spake2plus/verifierfinish]='root[.]zig|group[.]zig|field[.]zig|fast_core[.]zig|sha2[.]zig|hmac[.]zig|hkdf[.]zig|timing_safe[.]zig'
    [bbs/sign]='bbs[.]zig|ciphersuite[.]zig|keys[.]zig|fp[.]zig|g1[.]zig|scalar[.]zig|hash_to_curve[.]zig|field[.]zig|montint[.]zig|limbs[.]zig'
    [bbs/proofgen]='bbs[.]zig|ciphersuite[.]zig|keys[.]zig|fp[.]zig|g1[.]zig|scalar[.]zig|hash_to_curve[.]zig|field[.]zig|montint[.]zig|limbs[.]zig'
    [groth16/zkprove_ct]='zkprove[.]zig|msm[.]zig|fft[.]zig|domain[.]zig|field[.]zig|burn[.]zig|fp[.]zig|fp2[.]zig|g1[.]zig|g2[.]zig|scalar[.]zig|montint[.]zig|limbs[.]zig'
    [groth16/zkprove_vt]='zkprove[.]zig|msm[.]zig|fft[.]zig|domain[.]zig|field[.]zig|burn[.]zig|fp[.]zig|fp2[.]zig|g1[.]zig|g2[.]zig|scalar[.]zig|montint[.]zig|limbs[.]zig'
    [coconut/authority_sign]='credential[.]zig|fp[.]zig|g1[.]zig|scalar[.]zig|field[.]zig|montint[.]zig|limbs[.]zig'
    [coconut/user_issue]='params[.]zig|fp[.]zig|g1[.]zig|scalar[.]zig|hash_to_curve[.]zig|field[.]zig|montint[.]zig|limbs[.]zig'
    [coconut/user_show]='credential[.]zig|g1[.]zig|g2[.]zig|fp[.]zig|fp2[.]zig|scalar[.]zig|field[.]zig|montint[.]zig|limbs[.]zig'
    [coconut/blind_prepare]='blind[.]zig|fp[.]zig|g1[.]zig|scalar[.]zig|hash_to_curve[.]zig|field[.]zig|montint[.]zig|limbs[.]zig'
    [coconut/blind_sign]='blind[.]zig|fp[.]zig|g1[.]zig|scalar[.]zig|hash_to_curve[.]zig|field[.]zig|montint[.]zig|limbs[.]zig'
    [coconut/unblind]='blind[.]zig|fp[.]zig|g1[.]zig|scalar[.]zig|field[.]zig|montint[.]zig|limbs[.]zig'
    [hpke/x25519_decap]='dhkem[.]zig|suite[.]zig|x25519[.]zig|curve25519[.]zig|field[.]zig|hkdf[.]zig|hmac[.]zig|sha2[.]zig'
    [hpke/x25519_authdecap]='dhkem[.]zig|suite[.]zig|x25519[.]zig|curve25519[.]zig|field[.]zig|hkdf[.]zig|hmac[.]zig|sha2[.]zig'
    [hpke/p256_decap]='dhkem[.]zig|suite[.]zig|group[.]zig|field[.]zig|fast_core[.]zig|hkdf[.]zig|hmac[.]zig|sha2[.]zig'
    [hpke/p256_authdecap]='dhkem[.]zig|suite[.]zig|group[.]zig|field[.]zig|fast_core[.]zig|hkdf[.]zig|hmac[.]zig|sha2[.]zig'
    [hpke/p384_decap]='dhkem[.]zig|suite[.]zig|p384[.]zig|field[.]zig|common[.]zig|hkdf[.]zig|hmac[.]zig|sha2[.]zig'
    [hpke/p384_authdecap]='dhkem[.]zig|suite[.]zig|p384[.]zig|field[.]zig|common[.]zig|hkdf[.]zig|hmac[.]zig|sha2[.]zig'
    [hpke/p521_decap]='dhkem[.]zig|suite[.]zig|group[.]zig|field[.]zig|scalar[.]zig|ct[.]zig|burn[.]zig|hkdf[.]zig|hmac[.]zig|sha2[.]zig'
    [hpke/p521_authdecap]='dhkem[.]zig|suite[.]zig|group[.]zig|field[.]zig|scalar[.]zig|ct[.]zig|burn[.]zig|hkdf[.]zig|hmac[.]zig|sha2[.]zig'
    [hpke/x448_decap]='dhkem[.]zig|suite[.]zig|x448[.]zig|field[.]zig|burn[.]zig|hkdf[.]zig|hmac[.]zig|sha2[.]zig'
    [hpke/x448_authdecap]='dhkem[.]zig|suite[.]zig|x448[.]zig|field[.]zig|burn[.]zig|hkdf[.]zig|hmac[.]zig|sha2[.]zig'
    [hpke/open]='schedule[.]zig|root[.]zig|chacha20[.]zig|poly1305[.]zig'
    [xeddsa/sign]='root[.]zig|scalar[.]zig'
    [doubleratchet/ratchet]='ratchet[.]zig|x25519[.]zig|curve25519[.]zig|scalar[.]zig|hkdf[.]zig|hmac[.]zig|sha2[.]zig|root[.]zig|chacha20[.]zig|poly1305[.]zig'
    [sphinx/construct]='core[.]zig|keyderive[.]zig|hopframe[.]zig|bigsize[.]zig|group[.]zig|field[.]zig|scalar[.]zig|common[.]zig'
    [sphinx/process]='core[.]zig|keyderive[.]zig|hopframe[.]zig|bigsize[.]zig|group[.]zig|field[.]zig|common[.]zig'
    [sphinx/blind_create]='blinded[.]zig|keyderive[.]zig|group[.]zig|field[.]zig|scalar[.]zig|common[.]zig'
    [sphinx/unblind]='blinded[.]zig|keyderive[.]zig|group[.]zig|field[.]zig|scalar[.]zig|common[.]zig'
    [bolt3/derive]='root[.]zig|group[.]zig|field[.]zig|fast_core[.]zig|common[.]zig'
    [bolt3/revocation]='root[.]zig|group[.]zig|field[.]zig|fast_core[.]zig|common[.]zig'
    # ⛔⛔ `:[1-9]` IS LOad-BEARING, not tidiness. A fully-inlined callee gets
    # its merged frame reported at `root.zig:0` -- never a real source line --
    # and this classifier matches PATTERN anywhere in the paragraph, BEFORE
    # WITNESS. Bare `root[.]zig` therefore filed two genuine propagation
    # witnesses as in-file and reported 2 where the honest count is 0. It lies
    # in the other direction too: it can launder a foreign leak into this
    # module's column. See CTGRIND-OPEN-QUESTIONS.md.
    [bolt3/shachain]='root[.]zig:[1-9]'
    [bolt3/shachain_index]='root[.]zig:[1-9]'
    [ctap2pin/ecdh]='root[.]zig|group[.]zig|field[.]zig|fast_core[.]zig|common[.]zig|scalar[.]zig'
    [ctap2pin/one]='root[.]zig|group[.]zig|field[.]zig|fast_core[.]zig|common[.]zig|scalar[.]zig|sha2[.]zig'
    [ctap2pin/two]='root[.]zig|group[.]zig|field[.]zig|fast_core[.]zig|common[.]zig|scalar[.]zig|hkdf[.]zig|sha2[.]zig'
    [ctap2pin/token]='root[.]zig|hmac[.]zig|sha2[.]zig'
    [fss/gen]='dpf[.]zig|group[.]zig'
    [fss/eval]='dpf[.]zig|group[.]zig'
    [bfv/keygen]='bfv[.]zig|modarith[.]zig|ntt[.]zig|ring[.]zig|Random[.]zig'
    [bfv/encrypt]='bfv[.]zig|modarith[.]zig|ntt[.]zig|ring[.]zig'
    [bfv/decrypt]='bfv[.]zig|modarith[.]zig|ntt[.]zig|ring[.]zig|udivmod[.]zig'
    [tfhe/keygen]='tfhe[.]zig'
    [tfhe/encrypt]='tfhe[.]zig'
    [tfhe/decrypt]='tfhe[.]zig|torus[.]zig|poly[.]zig|ntt[.]zig'
    [tfhe/bootstrap]='tfhe[.]zig|gadget[.]zig|poly[.]zig|torus[.]zig|ntt[.]zig'
    [tfhe/noise]='noise[.]zig|tfhe[.]zig'
    [threshold_ecdsa/prims]='root[.]zig|num[.]zig|common[.]zig|protocol[.]zig|hashrng[.]zig|encode[.]zig|keygen[.]zig|signing[.]zig|aux_info[.]zig|share_refresh[.]zig|pi_[a-z_]+[.]zig|dyn[.]zig|core[.]zig|safegcd[.]zig|group[.]zig|scalar[.]zig'
    [threshold_ecdsa/keygen]='root[.]zig|num[.]zig|common[.]zig|protocol[.]zig|hashrng[.]zig|encode[.]zig|keygen[.]zig|signing[.]zig|aux_info[.]zig|share_refresh[.]zig|pi_[a-z_]+[.]zig|dyn[.]zig|core[.]zig|safegcd[.]zig|group[.]zig|scalar[.]zig'
    [threshold_ecdsa/refresh]='root[.]zig|num[.]zig|common[.]zig|protocol[.]zig|hashrng[.]zig|encode[.]zig|keygen[.]zig|signing[.]zig|aux_info[.]zig|share_refresh[.]zig|pi_[a-z_]+[.]zig|dyn[.]zig|core[.]zig|safegcd[.]zig|group[.]zig|scalar[.]zig'
    [threshold_ecdsa/sign]='root[.]zig|num[.]zig|common[.]zig|protocol[.]zig|hashrng[.]zig|encode[.]zig|keygen[.]zig|signing[.]zig|aux_info[.]zig|share_refresh[.]zig|pi_[a-z_]+[.]zig|dyn[.]zig|core[.]zig|safegcd[.]zig|group[.]zig|scalar[.]zig'
    [threshold_ecdsa/aux]='root[.]zig|num[.]zig|common[.]zig|protocol[.]zig|hashrng[.]zig|encode[.]zig|keygen[.]zig|signing[.]zig|aux_info[.]zig|share_refresh[.]zig|pi_[a-z_]+[.]zig|dyn[.]zig|core[.]zig|safegcd[.]zig|group[.]zig|scalar[.]zig'
    [threshold_ecdsa/confirm]='confirmation[.]zig|common[.]zig|hashrng[.]zig|group[.]zig|scalar[.]zig'
    [threshold_ecdsa/reshare]='reshare_feldman[.]zig|protocol[.]zig|common[.]zig|keygen[.]zig|group[.]zig|scalar[.]zig'
    # ⛔ `fmt[.]zig` is DELIBERATELY ABSENT even though `bytesToHex`/`hexToBytes`
    # live there and ARE the subject of the hex rows. It is also in WITNESS, and
    # PATTERN is tested first against the WHOLE paragraph, so listing it would
    # file this harness's own `std.debug.print` as in-file -- the trap that put
    # 3 witness contexts into sphinx's column. Every genuine paragraph here also
    # carries `encodeSecretKeyHex (root.zig:179)` or its siblings, so the module
    # frame is enough; verified by re-measuring with and without.
    [pir/query]='pir[.]zig|dpf[.]zig|prg[.]zig'
    [pir/reconstruct]='verify[.]zig|pir[.]zig|dpf[.]zig|prg[.]zig'
    [sealedbox/hexenc]='root[.]zig:[1-9]|base64[.]zig'
    [sealedbox/hexdec]='root[.]zig:[1-9]|base64[.]zig'
    [sealedbox/b64enc]='root[.]zig:[1-9]|base64[.]zig'
    [sealedbox/b64dec]='root[.]zig:[1-9]|base64[.]zig'
    [sealedbox/seal]='xsalsa20poly1305[.]zig:[1-9]|/poly1305[.]zig:[1-9]'
    [sealedbox/open]='xsalsa20poly1305[.]zig:[1-9]|/poly1305[.]zig:[1-9]'
    # cookies' secure.zig routes its keys only through std's HMAC-SHA256 and the
    # aesgcm module, so both are named: their constant-time property IS this
    # code's property (2026-10-12). The base64 of the outputs runs after an
    # explicit declassification (the bytes go to the client) and is not here.
    # aaa-gate's own code is `root.zig`; the digest compare is std's
    # `timing_safe` and is named so its property counts as the module's.
    [aaa-gate/bearer]='root[.]zig:[1-9]|timing_safe[.]zig|sha2[.]zig'
    [aaa-gate/api_key]='root[.]zig:[1-9]|timing_safe[.]zig|sha2[.]zig'
    [aaa-gate/basic]='root[.]zig:[1-9]|timing_safe[.]zig|sha2[.]zig'
    [rescue/permute]='goldilocks[.]zig|perm[.]zig|rpo[.]zig'
    [rescue/hash]='goldilocks[.]zig|perm[.]zig|rpo[.]zig'
    [rescue/merge]='goldilocks[.]zig|perm[.]zig|rpo[.]zig'
    [rescue/sbox]='goldilocks[.]zig|perm[.]zig|rpo[.]zig'
    [rescue/sboxinv]='goldilocks[.]zig|perm[.]zig|rpo[.]zig'
    [cookies/derive]='secure[.]zig:[1-9]|root[.]zig:[1-9]|hmac[.]zig|sha2[.]zig|aes[a-z_]*[.]zig|ghash'
    [cookies/sign]='secure[.]zig:[1-9]|root[.]zig:[1-9]|hmac[.]zig|sha2[.]zig|aes[a-z_]*[.]zig|ghash'
    [cookies/verify]='secure[.]zig:[1-9]|root[.]zig:[1-9]|hmac[.]zig|sha2[.]zig|aes[a-z_]*[.]zig|ghash'
    [cookies/verify2]='secure[.]zig:[1-9]|root[.]zig:[1-9]|hmac[.]zig|sha2[.]zig|aes[a-z_]*[.]zig|ghash'
    [cookies/seal]='secure[.]zig:[1-9]|root[.]zig:[1-9]|hmac[.]zig|sha2[.]zig|aes[a-z_]*[.]zig|ghash'
    [cookies/open]='secure[.]zig:[1-9]|root[.]zig:[1-9]|hmac[.]zig|sha2[.]zig|aes[a-z_]*[.]zig|ghash'
    [cookies/tsign]='secure[.]zig:[1-9]|root[.]zig:[1-9]|hmac[.]zig|sha2[.]zig|aes[a-z_]*[.]zig|ghash'
    [cookies/tverify]='secure[.]zig:[1-9]|root[.]zig:[1-9]|hmac[.]zig|sha2[.]zig|aes[a-z_]*[.]zig|ghash'
    [cookies/tseal]='secure[.]zig:[1-9]|root[.]zig:[1-9]|hmac[.]zig|sha2[.]zig|aes[a-z_]*[.]zig|ghash'
    [cookies/topen]='secure[.]zig:[1-9]|root[.]zig:[1-9]|hmac[.]zig|sha2[.]zig|aes[a-z_]*[.]zig|ghash'
    [adaptor/extract]='root[.]zig|common[.]zig|group[.]zig|field[.]zig|fast_core[.]zig'
    # ⚠ `root[.]zig` here is opaque's own file AND voprf's AND ct25519's (same
    # basename, see the blindrsa note above). That is the intended column:
    # opaque delegates its OPRF to voprf and its scalar multiplication to
    # ct25519, so their constant-time property is opaque's for every byte of
    # the password that flows through them. The source pin hashes only
    # modules/opaque/src/root.zig.
    # 2026-11-13: voprf's OPRF code moved from its root.zig into protocol.zig,
    # groups.zig and h2c.zig, so those basenames join the column (none of them
    # exists in opaque's own src, so the source pin still hashes root.zig only).
    [opaque/register]='root[.]zig|protocol[.]zig|groups[.]zig|h2c[.]zig'
    [opaque/login]='root[.]zig|protocol[.]zig|groups[.]zig|h2c[.]zig'
    [opaque/serverke2]='root[.]zig|protocol[.]zig|groups[.]zig|h2c[.]zig'
    [opaque/register_p256]='root[.]zig|protocol[.]zig|groups[.]zig|h2c[.]zig'
    [opaque/login_p256]='root[.]zig|protocol[.]zig|groups[.]zig|h2c[.]zig'
    [opaque/serverke2_p256]='root[.]zig|protocol[.]zig|groups[.]zig|h2c[.]zig'
    [opaque/register_x25519]='root[.]zig|protocol[.]zig|groups[.]zig|h2c[.]zig'
    [opaque/login_x25519]='root[.]zig|protocol[.]zig|groups[.]zig|h2c[.]zig'
    [opaque/serverke2_x25519]='root[.]zig|protocol[.]zig|groups[.]zig|h2c[.]zig'
    # bip32's own files; k256/std frames count through their bip32.zig or
    # bip39.zig callers (the whole paragraph is matched).
    [bip32/master]='bip32[.]zig'
    [bip32/derive]='bip32[.]zig'
    [bip32/seed]='bip39[.]zig'
    [bip32/mnemonic]='bip39[.]zig'
    [bip32/xprv]='base58[.]zig|bip32[.]zig'
    [btcaddr/wif]='base58[.]zig|root[.]zig'
    # aesgcm's kernel is its own root.zig; the `generic` backend is std's
    # AES/CTR/GHASH with the key schedule cached, so std's files are named
    # for it -- their constant-time property IS that backend's.
    [aesgcm/ctx]='root[.]zig'
    [aesgcm/stateless]='root[.]zig'
    [aesgcm/generic]='root[.]zig|aes[.]zig|aesni[.]zig|soft[.]zig|ghash_polyval[.]zig|modes[.]zig|aes_gcm[.]zig|timing_safe[.]zig'
    [ripemd160/hash]='root[.]zig'
    [ripemd160/hash160]='root[.]zig|sha2[.]zig'
    [b64ct/encode]='root[.]zig'
    [b64ct/decode]='root[.]zig'
    [b64ct/ignore]='root[.]zig'
    # `root[.]zig` is keycodec's AND b64ct's (the PEM paths decode/encode
    # through b64ct): both are the claim's code. The source pin hashes only
    # modules/keycodec/src.
    [keycodec/der]='root[.]zig|der[.]zig|pem[.]zig|burn[.]zig'
    [keycodec/write]='root[.]zig|der[.]zig|pem[.]zig|burn[.]zig'
    [keycodec/pem]='root[.]zig|der[.]zig|pem[.]zig|burn[.]zig'
    [keycodec/pemder]='root[.]zig|der[.]zig|pem[.]zig|burn[.]zig'
    [dnssec/sign]='sign[.]zig|burn[.]zig'
    [dnssec/pair]='sign[.]zig|burn[.]zig'
    [ocsp/sign]='root[.]zig'
    [ocsp/pair]='root[.]zig'
    [stun/mi]='root[.]zig|hmac[.]zig|Sha1[.]zig|timing_safe[.]zig'
    [stun/mi256]='root[.]zig|hmac[.]zig|Sha256[.]zig|timing_safe[.]zig'
    [stun/ltkey]='root[.]zig|md5[.]zig'
    [sessions/csrf]='root[.]zig|csrf[.]zig|idhex[.]zig|hmac[.]zig|sha2[.]zig|timing_safe[.]zig'
    [sessions/newid]='root[.]zig|idhex[.]zig'
    [sessions/idhash]='root[.]zig|sha2[.]zig'
    [mqtt/encode]='packet[.]zig'
    [mqtt/decode]='packet[.]zig'
    [mqtt/pwverify]='acl[.]zig'
    [noise/hs]='state[.]zig|root[.]zig|patterns[.]zig|token[.]zig|burn[.]zig'
    [noise/hfs]='state[.]zig|root[.]zig|patterns[.]zig|token[.]zig|burn[.]zig'
    [noise/transport]='state[.]zig|root[.]zig|burn[.]zig'
    [tlsclient/kex]='Client[.]zig|verify[.]zig|burn[.]zig|keygen[.]zig'
    [tlsclient/cv]='Client[.]zig|burn[.]zig'
    [tlsclient/load]='keypair[.]zig|burn[.]zig'
    [tlsclient/quic]='quic[.]zig|Client[.]zig|session[.]zig|burn[.]zig|keygen[.]zig'
    [dtls/hs]='Connection[.]zig|aead[.]zig|keyschedule[.]zig|record[.]zig|engine[.]zig|suitehash[.]zig|handshake[.]zig|flight[.]zig|messages[.]zig|burn[.]zig|root[.]zig'
    [tlsserver/hs]='server[.]zig|record[.]zig|inbound[.]zig|outbound[.]zig|hello[.]zig|messages[.]zig|burn[.]zig|zeroize[.]zig|keys[.]zig|clientauth[.]zig|alert[.]zig|connection[.]zig|root[.]zig|ech[.]zig|delegated[.]zig|fingerprint[.]zig'
    [tlsserver/app]='server[.]zig|record[.]zig|inbound[.]zig|outbound[.]zig|hello[.]zig|messages[.]zig|burn[.]zig|zeroize[.]zig|keys[.]zig|clientauth[.]zig|alert[.]zig|connection[.]zig|root[.]zig|ech[.]zig|delegated[.]zig|fingerprint[.]zig'
    [tlsserver/ticket]='server[.]zig|record[.]zig|inbound[.]zig|outbound[.]zig|hello[.]zig|messages[.]zig|burn[.]zig|zeroize[.]zig|keys[.]zig|clientauth[.]zig|alert[.]zig|connection[.]zig|root[.]zig|ech[.]zig|delegated[.]zig|fingerprint[.]zig'
    [tlsserver/ech]='server[.]zig|record[.]zig|inbound[.]zig|outbound[.]zig|hello[.]zig|messages[.]zig|burn[.]zig|zeroize[.]zig|keys[.]zig|clientauth[.]zig|alert[.]zig|connection[.]zig|root[.]zig|ech[.]zig|delegated[.]zig|fingerprint[.]zig'
    [tlsserver/load]='keys[.]zig|burn[.]zig'
    [dtls/app]='Connection[.]zig|aead[.]zig|keyschedule[.]zig|record[.]zig|engine[.]zig|suitehash[.]zig|handshake[.]zig|flight[.]zig|messages[.]zig|burn[.]zig|root[.]zig'
    [dtls/ku]='Connection[.]zig|aead[.]zig|keyschedule[.]zig|record[.]zig|engine[.]zig|suitehash[.]zig|handshake[.]zig|flight[.]zig|messages[.]zig|burn[.]zig|root[.]zig'
    [dtls/hs12]='Connection[.]zig|Connection12[.]zig|record12[.]zig|prf12[.]zig|sig12[.]zig|messages12[.]zig|suite12[.]zig|messages[.]zig|record[.]zig|handshake[.]zig|suitehash[.]zig|burn[.]zig|root[.]zig'
    [dtls/app12]='Connection[.]zig|Connection12[.]zig|record12[.]zig|prf12[.]zig|sig12[.]zig|messages12[.]zig|suite12[.]zig|messages[.]zig|record[.]zig|handshake[.]zig|suitehash[.]zig|burn[.]zig|root[.]zig'
    [quic-crypto/aes]='keyschedule[.]zig|protection[.]zig|headerprot[.]zig|burn[.]zig|root[.]zig|version[.]zig'
    [quic-crypto/chacha]='keyschedule[.]zig|protection[.]zig|headerprot[.]zig|burn[.]zig|root[.]zig|version[.]zig'
    [quic/keys]='keys[.]zig|burn[.]zig|packet[.]zig|packet_number[.]zig|suite[.]zig|keyschedule[.]zig|protection[.]zig|headerprot[.]zig|version[.]zig'
    [quic/path]='keys[.]zig|burn[.]zig|connection[.]zig|connection_ids[.]zig|connection_receive[.]zig|connection_send[.]zig|packet[.]zig|packet_number[.]zig|frame[.]zig|rules[.]zig|cursor[.]zig|varint[.]zig|types[.]zig|streams[.]zig|recv_buffer[.]zig|send_buffer[.]zig|pool[.]zig|flow[.]zig|range_set[.]zig|recovery[.]zig|recovery_path[.]zig|sent_packets[.]zig|ack_tracker[.]zig|congestion[.]zig|congestion_cubic[.]zig|pacer[.]zig|transport_params[.]zig|duo[.]zig|suite[.]zig|keyschedule[.]zig|protection[.]zig|headerprot[.]zig|version[.]zig'
    [quic/endpoint]='token[.]zig|burn[.]zig|endpoint[.]zig|endpoint_answers[.]zig|endpoint_routes[.]zig|root[.]zig'
    [quic-crypto/suite]='suite[.]zig|keyschedule[.]zig|protection[.]zig|headerprot[.]zig|burn[.]zig|root[.]zig|version[.]zig'
    [megolm/msg]='session[.]zig|session_key[.]zig|ratchet[.]zig|cipher[.]zig|message[.]zig|pickle[.]zig|burn[.]zig|root[.]zig'
    [megolm/skey]='session[.]zig|session_key[.]zig|ratchet[.]zig|cipher[.]zig|message[.]zig|pickle[.]zig|burn[.]zig|root[.]zig'
    [megolm/pickle]='session[.]zig|session_key[.]zig|ratchet[.]zig|cipher[.]zig|message[.]zig|pickle[.]zig|burn[.]zig|root[.]zig'
    [matrix-sas/exchange]='sas[.]zig|burn[.]zig'
    [matrix-sas/macs]='sas[.]zig|burn[.]zig'
    [matrix-backup/recovery]='recovery_key[.]zig|secret_storage[.]zig|key_export[.]zig|backup[.]zig|util[.]zig|base58[.]zig|burn[.]zig'
    [matrix-backup/storage]='recovery_key[.]zig|secret_storage[.]zig|key_export[.]zig|backup[.]zig|util[.]zig|base58[.]zig|burn[.]zig'
    [matrix-backup/passphrase]='recovery_key[.]zig|secret_storage[.]zig|key_export[.]zig|backup[.]zig|util[.]zig|base58[.]zig|burn[.]zig'
    [matrix-backup/backup]='recovery_key[.]zig|secret_storage[.]zig|key_export[.]zig|backup[.]zig|util[.]zig|base58[.]zig|burn[.]zig'
    [matrix-crypto/upload]='account[.]zig|attachment[.]zig|backup[.]zig|cross_signing[.]zig|gossip[.]zig|identity[.]zig|json[.]zig|key_bundle[.]zig|key_file[.]zig|machine[.]zig|olm_channel[.]zig|outbox[.]zig|public[.]zig|record[.]zig|request[.]zig|room_event[.]zig|room_key[.]zig|sealed_store[.]zig|share[.]zig|store[.]zig|todo[.]zig|txn[.]zig|users[.]zig|verification[.]zig|burn[.]zig'
    [matrix-crypto/share]='account[.]zig|attachment[.]zig|backup[.]zig|cross_signing[.]zig|gossip[.]zig|identity[.]zig|json[.]zig|key_bundle[.]zig|key_file[.]zig|machine[.]zig|olm_channel[.]zig|outbox[.]zig|public[.]zig|record[.]zig|request[.]zig|room_event[.]zig|room_key[.]zig|sealed_store[.]zig|share[.]zig|store[.]zig|todo[.]zig|txn[.]zig|users[.]zig|verification[.]zig|burn[.]zig'
    [matrix-crypto/receive]='account[.]zig|attachment[.]zig|backup[.]zig|cross_signing[.]zig|gossip[.]zig|identity[.]zig|json[.]zig|key_bundle[.]zig|key_file[.]zig|machine[.]zig|olm_channel[.]zig|outbox[.]zig|public[.]zig|record[.]zig|request[.]zig|room_event[.]zig|room_key[.]zig|sealed_store[.]zig|share[.]zig|store[.]zig|todo[.]zig|txn[.]zig|users[.]zig|verification[.]zig|burn[.]zig'
    [matrix-crypto/room]='account[.]zig|attachment[.]zig|backup[.]zig|cross_signing[.]zig|gossip[.]zig|identity[.]zig|json[.]zig|key_bundle[.]zig|key_file[.]zig|machine[.]zig|olm_channel[.]zig|outbox[.]zig|public[.]zig|record[.]zig|request[.]zig|room_event[.]zig|room_key[.]zig|sealed_store[.]zig|share[.]zig|store[.]zig|todo[.]zig|txn[.]zig|users[.]zig|verification[.]zig|burn[.]zig'
    [matrix-crypto/signing]='account[.]zig|attachment[.]zig|backup[.]zig|cross_signing[.]zig|gossip[.]zig|identity[.]zig|json[.]zig|key_bundle[.]zig|key_file[.]zig|machine[.]zig|olm_channel[.]zig|outbox[.]zig|public[.]zig|record[.]zig|request[.]zig|room_event[.]zig|room_key[.]zig|sealed_store[.]zig|share[.]zig|store[.]zig|todo[.]zig|txn[.]zig|users[.]zig|verification[.]zig|burn[.]zig'
    [matrix-crypto/sas]='account[.]zig|attachment[.]zig|backup[.]zig|cross_signing[.]zig|gossip[.]zig|identity[.]zig|json[.]zig|key_bundle[.]zig|key_file[.]zig|machine[.]zig|olm_channel[.]zig|outbox[.]zig|public[.]zig|record[.]zig|request[.]zig|room_event[.]zig|room_key[.]zig|sealed_store[.]zig|share[.]zig|store[.]zig|todo[.]zig|txn[.]zig|users[.]zig|verification[.]zig|burn[.]zig'
    [matrix-crypto/code]='account[.]zig|attachment[.]zig|backup[.]zig|cross_signing[.]zig|gossip[.]zig|identity[.]zig|json[.]zig|key_bundle[.]zig|key_file[.]zig|machine[.]zig|olm_channel[.]zig|outbox[.]zig|public[.]zig|record[.]zig|request[.]zig|room_event[.]zig|room_key[.]zig|sealed_store[.]zig|share[.]zig|store[.]zig|todo[.]zig|txn[.]zig|users[.]zig|verification[.]zig|burn[.]zig'
    [matrix-crypto/gossip]='account[.]zig|attachment[.]zig|backup[.]zig|cross_signing[.]zig|gossip[.]zig|identity[.]zig|json[.]zig|key_bundle[.]zig|key_file[.]zig|machine[.]zig|olm_channel[.]zig|outbox[.]zig|public[.]zig|record[.]zig|request[.]zig|room_event[.]zig|room_key[.]zig|sealed_store[.]zig|share[.]zig|store[.]zig|todo[.]zig|txn[.]zig|users[.]zig|verification[.]zig|burn[.]zig'
    [matrix-crypto/backup]='account[.]zig|attachment[.]zig|backup[.]zig|cross_signing[.]zig|gossip[.]zig|identity[.]zig|json[.]zig|key_bundle[.]zig|key_file[.]zig|machine[.]zig|olm_channel[.]zig|outbox[.]zig|public[.]zig|record[.]zig|request[.]zig|room_event[.]zig|room_key[.]zig|sealed_store[.]zig|share[.]zig|store[.]zig|todo[.]zig|txn[.]zig|users[.]zig|verification[.]zig|burn[.]zig'
    [matrix-crypto/file]='account[.]zig|attachment[.]zig|backup[.]zig|cross_signing[.]zig|gossip[.]zig|identity[.]zig|json[.]zig|key_bundle[.]zig|key_file[.]zig|machine[.]zig|olm_channel[.]zig|outbox[.]zig|public[.]zig|record[.]zig|request[.]zig|room_event[.]zig|room_key[.]zig|sealed_store[.]zig|share[.]zig|store[.]zig|todo[.]zig|txn[.]zig|users[.]zig|verification[.]zig|burn[.]zig'
    [matrix-crypto/bundle]='account[.]zig|attachment[.]zig|backup[.]zig|cross_signing[.]zig|gossip[.]zig|identity[.]zig|json[.]zig|key_bundle[.]zig|key_file[.]zig|machine[.]zig|olm_channel[.]zig|outbox[.]zig|public[.]zig|record[.]zig|request[.]zig|room_event[.]zig|room_key[.]zig|sealed_store[.]zig|share[.]zig|store[.]zig|todo[.]zig|txn[.]zig|users[.]zig|verification[.]zig|burn[.]zig'
    [matrix-crypto/attachment]='account[.]zig|attachment[.]zig|backup[.]zig|cross_signing[.]zig|gossip[.]zig|identity[.]zig|json[.]zig|key_bundle[.]zig|key_file[.]zig|machine[.]zig|olm_channel[.]zig|outbox[.]zig|public[.]zig|record[.]zig|request[.]zig|room_event[.]zig|room_key[.]zig|sealed_store[.]zig|share[.]zig|store[.]zig|todo[.]zig|txn[.]zig|users[.]zig|verification[.]zig|burn[.]zig'
    [matrix-crypto/sealed]='account[.]zig|attachment[.]zig|backup[.]zig|cross_signing[.]zig|gossip[.]zig|identity[.]zig|json[.]zig|key_bundle[.]zig|key_file[.]zig|machine[.]zig|olm_channel[.]zig|outbox[.]zig|public[.]zig|record[.]zig|request[.]zig|room_event[.]zig|room_key[.]zig|sealed_store[.]zig|share[.]zig|store[.]zig|todo[.]zig|txn[.]zig|users[.]zig|verification[.]zig|burn[.]zig'
    [olm/session]='account[.]zig|session[.]zig|wire[.]zig|burn[.]zig|root[.]zig'
    [olm/account]='account[.]zig|session[.]zig|wire[.]zig|burn[.]zig|root[.]zig'
    [olm/codec]='account[.]zig|session[.]zig|wire[.]zig|burn[.]zig|root[.]zig'
    [olm/import]='legacy[.]zig|pickle_env[.]zig|account[.]zig|session[.]zig|burn[.]zig|root[.]zig'
    [omemo/session]='device[.]zig|session[.]zig|payload[.]zig|wire[.]zig|burn[.]zig|root[.]zig'
    [omemo/device]='device[.]zig|session[.]zig|payload[.]zig|wire[.]zig|burn[.]zig|root[.]zig'
    [omemo/codec]='device[.]zig|session[.]zig|payload[.]zig|wire[.]zig|burn[.]zig|root[.]zig'
    [mls/ks]='keyschedule[.]zig|secrettree[.]zig|framing[.]zig|crypto[.]zig|codec[.]zig|content[.]zig|suite[.]zig|burn[.]zig|root[.]zig'
    [mls/tree]='keyschedule[.]zig|secrettree[.]zig|framing[.]zig|crypto[.]zig|codec[.]zig|content[.]zig|suite[.]zig|burn[.]zig|root[.]zig'
    [mls/priv]='keyschedule[.]zig|secrettree[.]zig|framing[.]zig|crypto[.]zig|codec[.]zig|content[.]zig|suite[.]zig|burn[.]zig|root[.]zig'
    [mls/group]='group[.]zig|keyschedule[.]zig|secrettree[.]zig|framing[.]zig|crypto[.]zig|codec[.]zig|content[.]zig|suite[.]zig|burn[.]zig|root[.]zig'
    [mls/mldsa]='crypto[.]zig|codec[.]zig|suite[.]zig|burn[.]zig|root[.]zig'
    [otp/code]='root[.]zig|burn[.]zig'
    [otp/uri]='root[.]zig|otpauth[.]zig|burn[.]zig'
    [aeskw/wrap]='root[.]zig|burn[.]zig'
    [aesccm/aead]='root[.]zig'
    [wireguard/keyb64]='root[.]zig|handshake[.]zig|noise[.]zig|transport[.]zig|tunnel[.]zig|uapi[.]zig|burn[.]zig|field[.]zig|fe64[.]zig'
    [wireguard/keyhex]='root[.]zig|handshake[.]zig|noise[.]zig|transport[.]zig|tunnel[.]zig|uapi[.]zig|burn[.]zig|field[.]zig|fe64[.]zig'
    [wireguard/handshake]='root[.]zig|handshake[.]zig|noise[.]zig|transport[.]zig|tunnel[.]zig|uapi[.]zig|burn[.]zig|field[.]zig|fe64[.]zig'
    [wireguard/transport]='root[.]zig|handshake[.]zig|noise[.]zig|transport[.]zig|tunnel[.]zig|uapi[.]zig|burn[.]zig|field[.]zig|fe64[.]zig'
    [wireguard/cookie]='root[.]zig|handshake[.]zig|noise[.]zig|transport[.]zig|tunnel[.]zig|uapi[.]zig|burn[.]zig|field[.]zig|fe64[.]zig'
    [wireguard/tunnel]='root[.]zig|handshake[.]zig|noise[.]zig|transport[.]zig|tunnel[.]zig|uapi[.]zig|burn[.]zig|field[.]zig|fe64[.]zig'
    [aeadframe/chacha]='channel[.]zig|record[.]zig|replay[.]zig|burn[.]zig|root[.]zig'
    [aeadframe/aes]='channel[.]zig|record[.]zig|replay[.]zig|burn[.]zig|root[.]zig'
    [tenantkex/ik]='root[.]zig|burn[.]zig'
    [tenantkex/xx]='root[.]zig|burn[.]zig'
    [ctap2/pin]='clientpin[.]zig|root[.]zig'
    [ctap2/token]='clientpin[.]zig|root[.]zig'
    # voprf's protocol code moved from root.zig into protocol.zig/groups.zig/h2c.zig
    # (2026-11-13, every RFC 9497 suite); root.zig re-exports the ristretto255 instance.
    # A flat alternation, not `(a|b)[.]zig`: src_digest splits the pattern on `|`.
    [voprf/server]='root[.]zig|burn[.]zig|protocol[.]zig|groups[.]zig|h2c[.]zig'
    [voprf/client]='root[.]zig|burn[.]zig|protocol[.]zig|groups[.]zig|h2c[.]zig'
    [voprf/keygen]='root[.]zig|burn[.]zig|protocol[.]zig|groups[.]zig|h2c[.]zig'
    [voprf/decaf448-server]='root[.]zig|burn[.]zig|protocol[.]zig|groups[.]zig|h2c[.]zig'
    [voprf/decaf448-client]='root[.]zig|burn[.]zig|protocol[.]zig|groups[.]zig|h2c[.]zig'
    [voprf/decaf448-keygen]='root[.]zig|burn[.]zig|protocol[.]zig|groups[.]zig|h2c[.]zig'
    [voprf/p256-server]='root[.]zig|burn[.]zig|protocol[.]zig|groups[.]zig|h2c[.]zig'
    [voprf/p256-client]='root[.]zig|burn[.]zig|protocol[.]zig|groups[.]zig|h2c[.]zig'
    [voprf/p256-keygen]='root[.]zig|burn[.]zig|protocol[.]zig|groups[.]zig|h2c[.]zig'
    [voprf/p384-server]='root[.]zig|burn[.]zig|protocol[.]zig|groups[.]zig|h2c[.]zig'
    [voprf/p384-client]='root[.]zig|burn[.]zig|protocol[.]zig|groups[.]zig|h2c[.]zig'
    [voprf/p384-keygen]='root[.]zig|burn[.]zig|protocol[.]zig|groups[.]zig|h2c[.]zig'
    [voprf/p521-server]='root[.]zig|burn[.]zig|protocol[.]zig|groups[.]zig|h2c[.]zig'
    [voprf/p521-client]='root[.]zig|burn[.]zig|protocol[.]zig|groups[.]zig|h2c[.]zig'
    [voprf/p521-keygen]='root[.]zig|burn[.]zig|protocol[.]zig|groups[.]zig|h2c[.]zig'
    [base32/encode]='root[.]zig'
    [base32/decode]='root[.]zig'
    [timelock_envelope/kdf]='envelope[.]zig|stream[.]zig|root[.]zig|burn[.]zig'
    [timelock_envelope/env]='envelope[.]zig|stream[.]zig|root[.]zig|burn[.]zig'
    [sha2/hash]='root[.]zig'
    [sha2/hmac]='root[.]zig'
    [lms/lms]='core[.]zig|sign[.]zig|params[.]zig|root[.]zig|burn[.]zig'
    [lms/hss]='core[.]zig|sign[.]zig|params[.]zig|root[.]zig|burn[.]zig'
    [lms/shake]='core[.]zig|sign[.]zig|params[.]zig|root[.]zig|burn[.]zig'
    [lms/n24]='core[.]zig|sign[.]zig|params[.]zig|root[.]zig|burn[.]zig'
    [xmss/sign]='root[.]zig|burn[.]zig|suite[.]zig|scheme[.]zig'
    [iec62351/mac]='goose[.]zig|root[.]zig|burn[.]zig'
    [opcua/kdf]='security[.]zig|burn[.]zig'
    [opcua/chunk]='security[.]zig|burn[.]zig'
    [smtp/auth]='auth[.]zig|b64ct[.]zig'
    [mcp-http/sid]='sidhex[.]zig|root[.]zig'
    [hashdigest/keyed]='root[.]zig|blake2b[.]zig|blake3[.]zig'
    [hashdigest/derive]='root[.]zig|blake2b[.]zig|blake3[.]zig'
    [hashdigest/blake2b]='root[.]zig|blake2b[.]zig|blake3[.]zig'
    [dnp3/mac]='sa[.]zig|burn[.]zig'
    [dnp3/keys]='sa[.]zig|burn[.]zig'
    [dnp3/keys5]='sa[.]zig|burn[.]zig'
    [snmp/kdf]='usm[.]zig|burn[.]zig'
    [snmp/auth]='usm[.]zig|burn[.]zig'
    [snmp/aes]='priv[.]zig|burn[.]zig'
    [snmp/des]='priv[.]zig|des[.]zig|burn[.]zig|root[.]zig' # root.zig: the des module's (2026-12-03)
    # aes192 (2026-10-10): own key expansion + std's round primitive. std's AES
    # files are named on purpose -- the rounds ARE this module's rounds, on
    # whichever backend the build's CPU selects (skylake here: aesni.zig).
    [aes192/enc]='root[.]zig|burn[.]zig|bitsliced[.]zig|aes[.]zig|aesni[.]zig|soft[.]zig|armcrypto[.]zig|modes[.]zig'
    [aes192/dec]='root[.]zig|burn[.]zig|bitsliced[.]zig|aes[.]zig|aesni[.]zig|soft[.]zig|armcrypto[.]zig'
    [aes192/bitsliced]='root[.]zig|bitsliced[.]zig|aes[.]zig|aesni[.]zig|soft[.]zig'
    # aesct (2026-12-08): `schedule` is the module's own code alone; enc/dec
    # name std's AES files because the contexts' rounds are std's.
    [aesct/schedule]='root[.]zig|burn[.]zig'
    [aesct/enc]='root[.]zig|burn[.]zig|bitsliced[.]zig|aes[.]zig|aesni[.]zig|soft[.]zig|armcrypto[.]zig'
    [aesct/dec]='root[.]zig|burn[.]zig|bitsliced[.]zig|aes[.]zig|aesni[.]zig|soft[.]zig|armcrypto[.]zig'
    # des (2026-12-02): the module's one source file.
    [des/des]='root[.]zig'
    [des/tdes]='root[.]zig'
    # p521 (2026-10-10): the module's own files, plus std's HMAC/SHA-2 for the
    # RFC 6979 DRBG on the sign path -- that HMAC is this module's nonce
    # derivation, so its contexts are this module's.
    [p521/mul]='field[.]zig|scalar[.]zig|group[.]zig|ct[.]zig|burn[.]zig'
    [p384/mul]='field[.]zig|mont[.]zig|fast_core[.]zig|scalar[.]zig|group[.]zig|ct[.]zig|burn[.]zig|modinv[.]zig'
    [p521/keygen]='field[.]zig|scalar[.]zig|group[.]zig|sign[.]zig|ct[.]zig|burn[.]zig'
    [p384/keygen]='field[.]zig|mont[.]zig|fast_core[.]zig|scalar[.]zig|group[.]zig|sign[.]zig|ct[.]zig|burn[.]zig|modinv[.]zig'
    [p521/sign]='field[.]zig|scalar[.]zig|group[.]zig|sign[.]zig|ct[.]zig|burn[.]zig|hmac[.]zig|sha2[.]zig|modinv[.]zig'
    [p384/sign]='field[.]zig|mont[.]zig|fast_core[.]zig|scalar[.]zig|group[.]zig|sign[.]zig|ct[.]zig|burn[.]zig|hmac[.]zig|sha2[.]zig|modinv[.]zig'
    [p521/ecdh]='field[.]zig|scalar[.]zig|group[.]zig|ct[.]zig|burn[.]zig'
    [p384/ecdh]='field[.]zig|mont[.]zig|fast_core[.]zig|scalar[.]zig|group[.]zig|ct[.]zig|burn[.]zig|modinv[.]zig'
    [p521/vartime]='field[.]zig|scalar[.]zig|group[.]zig'
    [p521/cmov]='field[.]zig|scalar[.]zig|group[.]zig|ct[.]zig'
    [p384/vartime]='field[.]zig|mont[.]zig|fast_core[.]zig|scalar[.]zig|group[.]zig'
    # tlsresume (2026-10-13): the module's own files; the AES-GCM tag verdict
    # and the HKDF/HMAC are std's and show up as in-file only through the
    # module frame that consumes them.
    [tlsresume/stek]='stek[.]zig|burn[.]zig'
    [tlsresume/psk]='psk[.]zig|burn[.]zig'
    [tlsresume/early]='earlydata[.]zig|psk[.]zig|burn[.]zig'
    # acme (2026-10-13): the module's own files; the ECDSA signer is p256's.
    [acme/jws]='jws[.]zig|burn[.]zig'
    [acme/csr]='x509[.]zig|burn[.]zig'
    [acme/pem]='x509[.]zig|burn[.]zig'
    [acme/pem384]='x509[.]zig|burn[.]zig'
    [acme/pkcs8]='x509[.]zig|burn[.]zig'
    [acme/anykey]='x509[.]zig|burn[.]zig'
    # jwt (2026-10-13): the module's own files. `root.zig` also matches the
    # delegated rsa/p521/p256 root.zig frames; the tsv comment itemises them.
    [jwt/hmac]='root[.]zig|encode[.]zig|burn[.]zig'
    [jwt/ec]='root[.]zig|encode[.]zig|burn[.]zig'
    [jwt/rsa]='root[.]zig|encode[.]zig|burn[.]zig'
    # jwe (2026-11-13): the module's own files. `root.zig` also matches the
    # delegated rsa/aesgcm/aeskw root.zig frames; the tsv comment itemises them.
    [jwe/content]='root[.]zig|enc[.]zig|burn[.]zig'
    [jwe/kw]='root[.]zig|alg[.]zig|burn[.]zig'
    [jwe/ecdh]='root[.]zig|alg[.]zig|ecdhes[.]zig|burn[.]zig'
    [jwe/pbes2]='root[.]zig|alg[.]zig|burn[.]zig'
    [jwe/rsa]='root[.]zig|alg[.]zig|burn[.]zig'
    # webhooksig (2026-11-13): the module's own files; `root.zig` also matches the
    # delegated std-free sibling roots on a stack (none here); the tsv comment itemises.
    [webhooksig/verify]='root[.]zig|burn[.]zig'
    [webhooksig/sign]='root[.]zig|burn[.]zig'
    [webhooksig/keys]='root[.]zig|burn[.]zig'
    [webhooksig/ed25519]='root[.]zig|burn[.]zig'
    # mcp (2026-11-21): the module's own `root.zig` (StateSeal lives there). `control` is the
    # positive control: std's early-exit `mem.eql` on the tainted tag, no own source.
    [mcp/seal]='root[.]zig'
    [mcp/open]='root[.]zig'
    [mcp/control]='mem[.]zig|ctgrind_harness[.]zig'
    [xmlenc/oaep]='root[.]zig|burn[.]zig'
    [xmlenc/cbc]='root[.]zig|burn[.]zig'
    [xmlenc/rsa15]='root[.]zig|burn[.]zig'
    [xmlenc/kw]='root[.]zig|burn[.]zig'
    [saml/sign]='root[.]zig|burn[.]zig'
    [minisign/sign]='root[.]zig|burn[.]zig|blake2b[.]zig'
    [minisign/seal]='root[.]zig|burn[.]zig|blake2b[.]zig'
    [minisign/open]='root[.]zig|burn[.]zig|blake2b[.]zig'
    [minisign/slh_sign]='root[.]zig|burn[.]zig|blake2b[.]zig|slh[.]zig'
    [minisign/slh_seal]='root[.]zig|burn[.]zig|blake2b[.]zig|slh[.]zig'
    [minisign/slh_open]='root[.]zig|burn[.]zig|blake2b[.]zig|slh[.]zig'
    # ── 2026-10-31: hpke pq decap / one-stage schedule, tls13 ──
    [hpke/mlkem768_decap]='pq[.]zig|ml_kem[.]zig|sha3[.]zig|keccak_p[.]zig|burn[.]zig|group[.]zig|field[.]zig|fast_core[.]zig|p384[.]zig|common[.]zig|x25519[.]zig|curve25519[.]zig|scalar[.]zig'
    [hpke/mlkem1024_decap]='pq[.]zig|ml_kem[.]zig|sha3[.]zig|keccak_p[.]zig|burn[.]zig|group[.]zig|field[.]zig|fast_core[.]zig|p384[.]zig|common[.]zig|x25519[.]zig|curve25519[.]zig|scalar[.]zig'
    [hpke/xwing_decap]='pq[.]zig|ml_kem[.]zig|sha3[.]zig|keccak_p[.]zig|burn[.]zig|group[.]zig|field[.]zig|fast_core[.]zig|p384[.]zig|common[.]zig|x25519[.]zig|curve25519[.]zig|scalar[.]zig'
    [hpke/mlkem768_p256_decap]='pq[.]zig|ml_kem[.]zig|sha3[.]zig|keccak_p[.]zig|burn[.]zig|group[.]zig|field[.]zig|fast_core[.]zig|p384[.]zig|common[.]zig|x25519[.]zig|curve25519[.]zig|scalar[.]zig'
    [hpke/mlkem1024_p384_decap]='pq[.]zig|ml_kem[.]zig|sha3[.]zig|keccak_p[.]zig|burn[.]zig|group[.]zig|field[.]zig|fast_core[.]zig|p384[.]zig|common[.]zig|x25519[.]zig|curve25519[.]zig|scalar[.]zig'
    [hpke/onestage]='schedule[.]zig|kdf[.]zig|suite[.]zig|sha3[.]zig|keccak_p[.]zig|burn[.]zig'
    [tls13/ks256]='keyschedule[.]zig|hkdf[.]zig|hmac[.]zig|sha2[.]zig|burn[.]zig'
    [tls13/ks384]='keyschedule[.]zig|hkdf[.]zig|hmac[.]zig|sha2[.]zig|burn[.]zig'
    [tls13/x25519_shared]='kex[.]zig|burn[.]zig|kem[.]zig|poly[.]zig|sample[.]zig|keccak4[.]zig|sha3[.]zig|keccak_p[.]zig|group[.]zig|field[.]zig|fast_core[.]zig|point_asm[.]zig|p384[.]zig|p256[.]zig|common[.]zig|x25519[.]zig|curve25519[.]zig|scalar[.]zig|ecdsa[.]zig|hkdf[.]zig|hmac[.]zig|sha2[.]zig'
    [tls13/x25519_server]='kex[.]zig|burn[.]zig|kem[.]zig|poly[.]zig|sample[.]zig|keccak4[.]zig|sha3[.]zig|keccak_p[.]zig|group[.]zig|field[.]zig|fast_core[.]zig|point_asm[.]zig|p384[.]zig|p256[.]zig|common[.]zig|x25519[.]zig|curve25519[.]zig|scalar[.]zig|ecdsa[.]zig|hkdf[.]zig|hmac[.]zig|sha2[.]zig'
    [tls13/p256_shared]='kex[.]zig|burn[.]zig|kem[.]zig|poly[.]zig|sample[.]zig|keccak4[.]zig|sha3[.]zig|keccak_p[.]zig|group[.]zig|field[.]zig|fast_core[.]zig|point_asm[.]zig|p384[.]zig|p256[.]zig|common[.]zig|x25519[.]zig|curve25519[.]zig|scalar[.]zig|ecdsa[.]zig|hkdf[.]zig|hmac[.]zig|sha2[.]zig'
    [tls13/p256_server]='kex[.]zig|burn[.]zig|kem[.]zig|poly[.]zig|sample[.]zig|keccak4[.]zig|sha3[.]zig|keccak_p[.]zig|group[.]zig|field[.]zig|fast_core[.]zig|point_asm[.]zig|p384[.]zig|p256[.]zig|common[.]zig|x25519[.]zig|curve25519[.]zig|scalar[.]zig|ecdsa[.]zig|hkdf[.]zig|hmac[.]zig|sha2[.]zig'
    [tls13/p384_shared]='kex[.]zig|burn[.]zig|kem[.]zig|poly[.]zig|sample[.]zig|keccak4[.]zig|sha3[.]zig|keccak_p[.]zig|group[.]zig|field[.]zig|fast_core[.]zig|point_asm[.]zig|p384[.]zig|p256[.]zig|common[.]zig|x25519[.]zig|curve25519[.]zig|scalar[.]zig|ecdsa[.]zig|hkdf[.]zig|hmac[.]zig|sha2[.]zig'
    [tls13/p384_server]='kex[.]zig|burn[.]zig|kem[.]zig|poly[.]zig|sample[.]zig|keccak4[.]zig|sha3[.]zig|keccak_p[.]zig|group[.]zig|field[.]zig|fast_core[.]zig|point_asm[.]zig|p384[.]zig|p256[.]zig|common[.]zig|x25519[.]zig|curve25519[.]zig|scalar[.]zig|ecdsa[.]zig|hkdf[.]zig|hmac[.]zig|sha2[.]zig'
    [tls13/p521_shared]='kex[.]zig|burn[.]zig|kem[.]zig|poly[.]zig|sample[.]zig|keccak4[.]zig|sha3[.]zig|keccak_p[.]zig|group[.]zig|field[.]zig|fast_core[.]zig|point_asm[.]zig|p384[.]zig|p256[.]zig|common[.]zig|x25519[.]zig|curve25519[.]zig|scalar[.]zig|ecdsa[.]zig|hkdf[.]zig|hmac[.]zig|sha2[.]zig'
    [tls13/p521_server]='kex[.]zig|burn[.]zig|kem[.]zig|poly[.]zig|sample[.]zig|keccak4[.]zig|sha3[.]zig|keccak_p[.]zig|group[.]zig|field[.]zig|fast_core[.]zig|point_asm[.]zig|p384[.]zig|p256[.]zig|common[.]zig|x25519[.]zig|curve25519[.]zig|scalar[.]zig|ecdsa[.]zig|hkdf[.]zig|hmac[.]zig|sha2[.]zig'
    [tls13/x25519mlkem768_shared]='kex[.]zig|burn[.]zig|kem[.]zig|poly[.]zig|sample[.]zig|keccak4[.]zig|sha3[.]zig|keccak_p[.]zig|group[.]zig|field[.]zig|fast_core[.]zig|point_asm[.]zig|p384[.]zig|p256[.]zig|common[.]zig|x25519[.]zig|curve25519[.]zig|scalar[.]zig|ecdsa[.]zig|hkdf[.]zig|hmac[.]zig|sha2[.]zig'
    [tls13/x25519mlkem768_server]='kex[.]zig|burn[.]zig|kem[.]zig|poly[.]zig|sample[.]zig|keccak4[.]zig|sha3[.]zig|keccak_p[.]zig|group[.]zig|field[.]zig|fast_core[.]zig|point_asm[.]zig|p384[.]zig|p256[.]zig|common[.]zig|x25519[.]zig|curve25519[.]zig|scalar[.]zig|ecdsa[.]zig|hkdf[.]zig|hmac[.]zig|sha2[.]zig'
    [tls13/p256mlkem768_shared]='kex[.]zig|burn[.]zig|kem[.]zig|poly[.]zig|sample[.]zig|keccak4[.]zig|sha3[.]zig|keccak_p[.]zig|group[.]zig|field[.]zig|fast_core[.]zig|point_asm[.]zig|p384[.]zig|p256[.]zig|common[.]zig|x25519[.]zig|curve25519[.]zig|scalar[.]zig|ecdsa[.]zig|hkdf[.]zig|hmac[.]zig|sha2[.]zig'
    [tls13/p256mlkem768_server]='kex[.]zig|burn[.]zig|kem[.]zig|poly[.]zig|sample[.]zig|keccak4[.]zig|sha3[.]zig|keccak_p[.]zig|group[.]zig|field[.]zig|fast_core[.]zig|point_asm[.]zig|p384[.]zig|p256[.]zig|common[.]zig|x25519[.]zig|curve25519[.]zig|scalar[.]zig|ecdsa[.]zig|hkdf[.]zig|hmac[.]zig|sha2[.]zig'
    [tls13/p384mlkem1024_shared]='kex[.]zig|burn[.]zig|kem[.]zig|poly[.]zig|sample[.]zig|keccak4[.]zig|sha3[.]zig|keccak_p[.]zig|group[.]zig|field[.]zig|fast_core[.]zig|point_asm[.]zig|p384[.]zig|p256[.]zig|common[.]zig|x25519[.]zig|curve25519[.]zig|scalar[.]zig|ecdsa[.]zig|hkdf[.]zig|hmac[.]zig|sha2[.]zig'
    [tls13/p384mlkem1024_server]='kex[.]zig|burn[.]zig|kem[.]zig|poly[.]zig|sample[.]zig|keccak4[.]zig|sha3[.]zig|keccak_p[.]zig|group[.]zig|field[.]zig|fast_core[.]zig|point_asm[.]zig|p384[.]zig|p256[.]zig|common[.]zig|x25519[.]zig|curve25519[.]zig|scalar[.]zig|ecdsa[.]zig|hkdf[.]zig|hmac[.]zig|sha2[.]zig'
    [tls13/mlkem1024_shared]='kex[.]zig|burn[.]zig|kem[.]zig|poly[.]zig|sample[.]zig|keccak4[.]zig|sha3[.]zig|keccak_p[.]zig|group[.]zig|field[.]zig|fast_core[.]zig|point_asm[.]zig|p384[.]zig|p256[.]zig|common[.]zig|x25519[.]zig|curve25519[.]zig|scalar[.]zig|ecdsa[.]zig|hkdf[.]zig|hmac[.]zig|sha2[.]zig'
    [tls13/mlkem1024_server]='kex[.]zig|burn[.]zig|kem[.]zig|poly[.]zig|sample[.]zig|keccak4[.]zig|sha3[.]zig|keccak_p[.]zig|group[.]zig|field[.]zig|fast_core[.]zig|point_asm[.]zig|p384[.]zig|p256[.]zig|common[.]zig|x25519[.]zig|curve25519[.]zig|scalar[.]zig|ecdsa[.]zig|hkdf[.]zig|hmac[.]zig|sha2[.]zig'
    [tls13/mlkem512_shared]='kex[.]zig|burn[.]zig|kem[.]zig|poly[.]zig|sample[.]zig|keccak4[.]zig|sha3[.]zig|keccak_p[.]zig|group[.]zig|field[.]zig|fast_core[.]zig|point_asm[.]zig|p384[.]zig|p256[.]zig|common[.]zig|x25519[.]zig|curve25519[.]zig|scalar[.]zig|ecdsa[.]zig|hkdf[.]zig|hmac[.]zig|sha2[.]zig'
    [tls13/mlkem512_server]='kex[.]zig|burn[.]zig|kem[.]zig|poly[.]zig|sample[.]zig|keccak4[.]zig|sha3[.]zig|keccak_p[.]zig|group[.]zig|field[.]zig|fast_core[.]zig|point_asm[.]zig|p384[.]zig|p256[.]zig|common[.]zig|x25519[.]zig|curve25519[.]zig|scalar[.]zig|ecdsa[.]zig|hkdf[.]zig|hmac[.]zig|sha2[.]zig'
    [tls13/mlkem768_shared]='kex[.]zig|burn[.]zig|kem[.]zig|poly[.]zig|sample[.]zig|keccak4[.]zig|sha3[.]zig|keccak_p[.]zig|group[.]zig|field[.]zig|fast_core[.]zig|point_asm[.]zig|p384[.]zig|p256[.]zig|common[.]zig|x25519[.]zig|curve25519[.]zig|scalar[.]zig|ecdsa[.]zig|hkdf[.]zig|hmac[.]zig|sha2[.]zig'
    [tls13/mlkem768_server]='kex[.]zig|burn[.]zig|ml_kem[.]zig|sha3[.]zig|keccak_p[.]zig|group[.]zig|field[.]zig|fast_core[.]zig|point_asm[.]zig|p384[.]zig|p256[.]zig|common[.]zig|x25519[.]zig|curve25519[.]zig|scalar[.]zig|ecdsa[.]zig|hkdf[.]zig|hmac[.]zig|sha2[.]zig'
    [tls13/ffdhe2048_shared]='ffdhe[.]zig|kex[.]zig|burn[.]zig|dyn[.]zig|montint[.]zig|limbs[.]zig|asm_core[.]zig|nt[.]zig|field[.]zig|hkdf[.]zig|hmac[.]zig|sha2[.]zig'
    [tls13/ffdhe2048_server]='ffdhe[.]zig|kex[.]zig|burn[.]zig|dyn[.]zig|montint[.]zig|limbs[.]zig|asm_core[.]zig|nt[.]zig|field[.]zig|hkdf[.]zig|hmac[.]zig|sha2[.]zig'
    [tls13/ffdhe3072_shared]='ffdhe[.]zig|kex[.]zig|burn[.]zig|dyn[.]zig|montint[.]zig|limbs[.]zig|asm_core[.]zig|nt[.]zig|field[.]zig|hkdf[.]zig|hmac[.]zig|sha2[.]zig'
    [tls13/ffdhe3072_server]='ffdhe[.]zig|kex[.]zig|burn[.]zig|dyn[.]zig|montint[.]zig|limbs[.]zig|asm_core[.]zig|nt[.]zig|field[.]zig|hkdf[.]zig|hmac[.]zig|sha2[.]zig'
    [tls13/sign_p256]='certverify[.]zig|burn[.]zig|group[.]zig|field[.]zig|fast_core[.]zig|point_asm[.]zig|p384[.]zig|common[.]zig|scalar[.]zig|ecdsa[.]zig|sign[.]zig|hmac[.]zig|sha2[.]zig|Sha2[.]zig'
    [tls13/sign_p384]='certverify[.]zig|burn[.]zig|group[.]zig|field[.]zig|fast_core[.]zig|point_asm[.]zig|p384[.]zig|common[.]zig|scalar[.]zig|ecdsa[.]zig|sign[.]zig|hmac[.]zig|sha2[.]zig|Sha2[.]zig'
    [tls13/sign_p521]='certverify[.]zig|burn[.]zig|group[.]zig|field[.]zig|fast_core[.]zig|point_asm[.]zig|p384[.]zig|common[.]zig|scalar[.]zig|ecdsa[.]zig|sign[.]zig|hmac[.]zig|sha2[.]zig|Sha2[.]zig'
    [tls13/sign_ed25519]='certverify[.]zig|burn[.]zig|edwards25519[.]zig|curve25519[.]zig|ed25519[.]zig|scalar[.]zig|field[.]zig|sha2[.]zig'
    [tls13/sign_rsa]='certverify[.]zig|burn[.]zig|ff[.]zig|dyn[.]zig|nt[.]zig|montint[.]zig|limbs[.]zig|asm_core[.]zig|sha2[.]zig'
)
WITNESS='Writer[.]zig|Format[.]zig|fmt[.]zig'
# WITNESS_CHAIN — the files a witness's stack may consist of BETWEEN the
# branch and the harness frame. Measured over the 2026-09-16 full run (378
# rows): std's formatting path, plus the plumbing every `std.debug.print`
# ends in — `memcpy` filling the writer buffer and `Threaded`/`Io`/`File`/
# `linux` flushing it to the write syscall. Widen it only with a measured
# log, the same rule WITNESS carries above.
WITNESS_CHAIN='^(Writer[.]zig|Format[.]zig|fmt[.]zig|debug[.]zig|memcpy[.]zig|Threaded[.]zig|Io[.]zig|File[.]zig|linux[.]zig)$'
declare -A LABEL=(
    [aaa-gate/bearer]='aaa-gate verify (token digests)'
    [aaa-gate/api_key]='aaa-gate verifyApiKey (key digests)'
    [aaa-gate/basic]='aaa-gate verifyBasic (user:password digests)'
    [frost/commit]='frost round1Commit+k256'
    [frost/sign]='frost round2Sign+k256'
    [musig2/sign]='musig2 sign (d,k1,k2)+bip340+k256'
    [musig2/detsign]='musig2 deterministicSign (d,rand)+bip340+k256'
    [taproot/secret]='taproot tweakSecretKey+bip340+k256'
    [adaptor/presign]='adaptor preSign (sk+nonce)+bip340+k256'
    [adaptor/adapt]='adaptor adapt (t)'
    [adaptor/extract]='adaptor extract (t out)+k256'
    [bulletproofs/rangeproof]='bulletproofs prove (v,gamma)+ct25519'
    [bulletproofs/ipa]='bulletproofs ipa witness+ct25519'
    [bulletproofs/party]='bulletproofs mpc.Party (v,gamma)+ct25519'
    [paillier/crt]='paillier decrypt CRT+std bigint'
    [paillier/noncrt]='paillier decrypt non-CRT+std bigint'
    [paillier/mul]='paillier mulPlaintext (k)'
    [paillier/addm]='paillier addPlaintext (m)'
    [paillier/keygen]='paillier fromPrimes, p/q tainted'
    [aescbc/pkcs7]='aescbc unpadPkcs7 (N secret)'
    [aescbc/xmlenc]='aescbc unpadXmlEnc (N secret)'
    [aescbc/x923]='aescbc unpadAnsiX923 (N secret)'
    [aescbc/iso7816]='aescbc unpadIso7816 (marker position secret)'
    [aescbc/zero]='aescbc unpadZero (trailing zeros secret)'
    [tlock/fp12pow]='tlock encrypt r->Fp12.pow (F3)'
    [tlock/decrypt]='tlock decrypt+bls12_381 pairing'
    [tlock/fp12pow_g2]='tlock encryptSigG2 r->Fp12.pow'
    [tlock/decrypt_g2]='tlock decryptSigG2+bls12_381 pairing'
    [ibe/extract]='ibe extract (msk -> G1)'
    [ibe/decrypt]='ibe decrypt (d_id -> pairing+FO)'
    [ibe/fp12pow]='ibe -> bls12_381 Fp12.pow (Gt windowed, F4)'
    [bls12_381/field]='bls12_381 fp.zig'
    [bls12_381/g1_scalarmul]='bls12_381 g1+fp+scalar'
    [bls12_381/g2_scalarmul]='bls12_381 g2+fp2+fp+scalar'
    [bip340/sign]='bip340 sign+k256+std'
    [blindrsa/blind]='blindrsa blind (r, masked inv)+rsa'
    [blindrsa/sign]='blindrsa blindSign (sk)+rsa+std ff'
    [p256/comb]='p256 combMulBase'
    [p256/sign]='p256 sign+std ecdsa'
    [p256/secpt]='p256 mulInto, SECRET POINT (isBasePointRepr)'
    [p256/ecdh]='p256 ecdh, SECRET SCALAR (mulCtWindowed)'
    [rsa/crt]='rsa CRT p/q+std ff'
    [rsa/crtbl]='rsa CRT p/q, .csprng blinding'
    [rsa/crtcache]='rsa CRT p/q, .cached blinding x2'
    [rsa/oaepnf]='rsa decryptOaepHNoFail (CRT + unpad), p/q'
    [rsa/noncrt]='rsa non-CRT d+std ff'
    [rsa/keygen]='rsa fromPrimes, p/q tainted'
    [rsa/pemenc]='rsa SecretKey.toPem (pkcs1), secret members tainted'
    [rsa/pemdec]='rsa SecretKey.fromPem, d/dP/dQ/qInv content chars tainted'
    [slhdsa/seed]='slhdsa SK.seed'
    [slhdsa/prf]='slhdsa SK.prf'
    [slhdsa/shake-seed]='slhdsa SHAKE SK.seed'
    [slhdsa/shake-prf]='slhdsa SHAKE SK.prf'
    [falcon/sign]='falcon sign (fpr+sampler)'
    [falcon/sign_expanded]='falcon ExpandedSigningKey.signRandomized (expanded key tainted)'
    [bolt8/dh]='bolt8 dh+k256'
    [bolt8/keygen]='bolt8 dh+k256'
    [bolt8/act3]='bolt8 hs+k256+std'
    [bolt8/transport]='bolt8 transport+std'
    [hqc/decaps]='hqc decaps (spec rejection loop)'
    [hqc/keygen]='hqc keygen (spec rejection loop)'
    [hqc/encaps]='hqc encaps (clean)'
    [hqc/sampler]='hqc prng (spec rejection loop)'
    [oscore/derive]='oscore+std hkdf'
    [oscore/protect]='oscore+std ccm'
    [oscore/unprotect]='oscore+std ccm'
    [isis/md5]='isis auth sign+verify HMAC-MD5 P2P IIH (key tainted)'
    [isis/sha256]='isis auth sign+verify HMAC-SHA-256, plain and strict RFC 5310 key prep (key tainted)'
    [ssh/dh]='ssh MODP DH x (montint)'
    [ssh/ffpow]='ssh POSITIVE CONTROL: std ff pow on x'
    [ssh/ecdh]='ssh NIST ECDH scalar (P-256, P-384, P-521)'
    [ssh/gex]='ssh DH-GEX x (montint DynModint)'
    [ssh/pem]='ssh HostKey.fromOpenSSH ed25519 (seed base64 tainted)'
    [ssh/pemstd]='ssh POSITIVE CONTROL: old indexOfPos + std.base64 PEM decoder'
    [ssh/ecload]='ssh ECDSA host key load P-256/P-384 (scalar tainted)'
    [ssh/ecsign]='ssh ECDSA host key sign P-256/P-384 (scalar tainted)'
    [bn254/field]='bn254 fp.zig'
    [bn254/scalarmul]='bn254 g1+fp+scalar'
    [chachapoly/poly1305]='poly1305.zig'
    [chachapoly/aead]='aead: root+std'
    [chachapoly/xaead]='xchacha aead + ctr64: root+std'
    [ct25519/ct25519]='ct25519/root.zig'
    [ct25519/std]='std 25519'
    [ct25519/comb]='ct25519 mulBase comb'
    [ct25519/ladderbase]='ct25519 ladder B'
    [ct25519/ladder]='ct25519 ladder var'
    [ct25519/msm]='ct25519 straus msm'
    [ct25519/x25519]='ct25519 X25519 pubkey comb'
    [ct25519/sign]='ct25519 signEd25519 (seed secret)'
    [ct25519/encode]='ct25519 ristretto255 encoding (comb, then a secret element)'
    [mlkem/keygen512]='mlkem KeyGen (d ‖ z secret) 512'
    [mlkem/keygen768]='mlkem KeyGen (d ‖ z secret) 768'
    [mlkem/keygen1024]='mlkem KeyGen (d ‖ z secret) 1024'
    [mlkem/encaps512]='mlkem Encaps (m secret) 512'
    [mlkem/encaps768]='mlkem Encaps (m secret) 768'
    [mlkem/encaps1024]='mlkem Encaps (m secret) 1024'
    [mlkem/decaps512]='mlkem Decaps (dk + ct secret) 512'
    [mlkem/decaps768]='mlkem Decaps (dk + ct secret) 768'
    [mlkem/decaps1024]='mlkem Decaps (dk + ct secret) 1024'
    [mlkem/fromBytes512]='mlkem SecretKey.fromBytes (s + z secret) 512'
    [mlkem/fromBytes768]='mlkem SecretKey.fromBytes (s + z secret) 768'
    [mlkem/fromBytes1024]='mlkem SecretKey.fromBytes (s + z secret) 1024'
    [decaf448/scalarmul]='decaf448+ed448'
    [decaf448/invert]='decaf448 scalar.invert (scalar tainted)'
    [ecvrf/prove]='ecvrf KeyPair (sk; Y declassified)'
    [ecvrf/verify]='ecvrf verify (public alpha; DOCUMENTARY)'
    [ecvrf/p256_tai]='ecvrf P-256 TAI KeyPair.init + prove (sk; Y declassified)'
    [ecvrf/p256_sswu]='ecvrf P-256 SSWU KeyPair.init + prove (sk; Y declassified)'
    [ed448/full]='ed448 src'
    [ed448/ladder]='ed448 src'
    [ed448/condsub]='ed448 scalar.add (condSubBy)'
    [k256/field]='k256 field+asm'
    [k256/mul]='k256 group+field'
    [k256/comb]='k256 group+field'
    [k256/sign]='k256 src'
    [k256/ecdsa]='k256 ecdsa src'
    [k256/combblind]='k256 combMulBaseBlinded (s + Blinding)'
    [k256/signblind]='k256 bip340SignBlinded (sk + Blinding)'
    [k256/ecdsablind]='k256 ecdsa signBlinded (key + Blinding)'
    [montint/small]='montint src'
    [montint/portable]='montint src'
    [montint/asmcore]='montint src'
    [montint/kara]='montint src (Karatsuba block kernels, L=128)'
    [montint/field]='montint Field(r) (Fr backend)'
    [montint/ffcontrol]='montint ffcontrol (std.crypto.ff, positive control)'
    [montint/dyn]='montint DynModint (secret modulus)'
    [montint/safeprime]='montint generateSafe kept path (sieve + MR, safe prime)'
    # ── rounds 5-7, 2026-09-09 ─────────────────────────────────────────────
    [spake2plus/w0w1]='spake2plus computeW0W1+std wide-reduce'
    [spake2plus/computel]='spake2plus computeL (w1*P)+p256 comb'
    [spake2plus/proverstart]='spake2plus proverStart+p256'
    [spake2plus/verifierstart]='spake2plus verifierStart+p256'
    [spake2plus/proverfinish]='spake2plus proverFinish+confirm MAC'
    [spake2plus/verifierfinish]='spake2plus verifierFinish+confirm MAC'
    [bbs/sign]='bbs sign SK+bls12_381'
    [bbs/proofgen]='bbs proofGen undisclosed msgs+bls12_381'
    [groth16/zkprove_ct]='groth16 zkprove constant_time witness+r,s'
    [groth16/zkprove_vt]='groth16 zkprove Pippenger (pos. control)'
    [coconut/authority_sign]='coconut authority key share+bls12_381'
    [coconut/user_issue]='coconut user attributes (local commit)'
    [coconut/user_show]='coconut proveCredential (attrs+blinding)'
    [coconut/blind_prepare]='coconut prepareBlindSign (private attrs+rand)'
    [coconut/blind_sign]='coconut blindSign (authority key share)'
    [coconut/unblind]='coconut unblind (ElGamal secret d)'
    [hpke/x25519_decap]='hpke X25519 decap (skR)+std'
    [hpke/x25519_authdecap]='hpke X25519 authDecap+std'
    [hpke/p256_decap]='hpke P-256 decap (skR)+p256'
    [hpke/p256_authdecap]='hpke P-256 authDecap+p256'
    [hpke/p384_decap]='hpke P-384 decap (skR)+std p384'
    [hpke/p384_authdecap]='hpke P-384 authDecap+std p384'
    [hpke/p521_decap]='hpke P-521 decap (skR)+p521'
    [hpke/p521_authdecap]='hpke P-521 authDecap+p521'
    [hpke/x448_decap]='hpke X448 decap (skR)+ed448.x448'
    [hpke/x448_authdecap]='hpke X448 authDecap+ed448.x448'
    [hpke/open]='hpke Context.open+chachapoly'
    [xeddsa/sign]='xeddsa sign+ct25519'
    [doubleratchet/ratchet]='doubleratchet DH-ratchet root/chain KDF'
    [sphinx/construct]='sphinx construct (session_key)+k256'
    [sphinx/process]='sphinx process (relay privkey)+k256'
    [sphinx/blind_create]='sphinx blinded.createPath (session key)+k256'
    [sphinx/unblind]='sphinx blinded.unblind (node privkey)+k256'
    [bolt3/derive]='bolt3 derivePrivateKey+k256'
    [bolt3/revocation]='bolt3 deriveRevocationPrivateKey+k256'
    [bolt3/shachain]='bolt3 perCommitmentSecret (seed; index public)'
    [bolt3/shachain_index]='bolt3 perCommitmentSecret (index tainted; CONTROL)'
    [ctap2pin/ecdh]='ctap2pin ecdhZ (platform scalar)+p256'
    [ctap2pin/one]='ctap2pin One.encapsulate+p256'
    [ctap2pin/two]='ctap2pin Two.encapsulate+p256+hkdf'
    [ctap2pin/token]='ctap2pin pinUvAuthToken HMAC'
    [fss/gen]='fss genWithSeeds (alpha,seeds)'
    [fss/eval]='fss eval (key; masked descent)'
    [bfv/keygen]='bfv keyGen samplers+ring'
    [bfv/encrypt]='bfv encrypt (plaintext) -- DEFECT bfv.zig:686'
    [bfv/decrypt]='bfv decrypt (sk)+CRT reconstruct'
    [tfhe/keygen]='tfhe lwe/glwe keyGen samplers'
    [tfhe/encrypt]='tfhe encrypt (plaintext)'
    [tfhe/decrypt]='tfhe decrypt (key)'
    [tfhe/bootstrap]='tfhe blindRotate/cmux/keySwitch'
    [tfhe/noise]='tfhe Gaussian sampler (encryption entropy)'
    [threshold_ecdsa/prims]='threshold_ecdsa num/common/PaillierSecret: powSecret, encrypt, decrypt, combineSecret (exponents, nonces, phi secret)'
    [threshold_ecdsa/keygen]='threshold_ecdsa keygen.Party: polynomial, nonce, sigma_ij, x_0 of one party'
    [threshold_ecdsa/refresh]='threshold_ecdsa refresh.shares.Party: x_0, y, coefficients, masks of one party'
    [threshold_ecdsa/sign]='threshold_ecdsa signing.Signer: x_0, primes, k, gamma, MtA values, presignature of one signer'
    [threshold_ecdsa/aux]='threshold_ecdsa aux_info.Party: p, q, p^, q^, lambda of one party'
    [threshold_ecdsa/confirm]='threshold_ecdsa confirmation.make: the new share and the nonce of the closing proof'
    [threshold_ecdsa/reshare]='threshold_ecdsa reshare.feldman Dealer/Receiver: old shares + dealer randomness -> new shares'
    # ⭐ Were 8/7/43/47 with std's tables; now table-free. The parsers keep ONE
    # context each and a pin of 0 would be WRONG there -- see the .tsv rows.
    [pir/query]='pir Pir.query (SECRET index) + fss DPF Gen'
    [pir/reconstruct]='pir Verified.reconstruct (client check)'
    [sealedbox/hexenc]='sealedbox encodeSecretKeyHex (CT, table-free)'
    [sealedbox/hexdec]='sealedbox parseSecretKeyHex (CT; 1 = accept/reject)'
    [sealedbox/b64enc]='sealedbox encodeSecretKeyBase64 (CT, table-free)'
    [sealedbox/b64dec]='sealedbox parseSecretKeyBase64 (CT via b64ct; verdict declassified)'
    [sealedbox/seal]='sealedbox XSalsa20-Poly1305 encrypt (CT, multi-block)'
    [sealedbox/open]='sealedbox XSalsa20-Poly1305 decrypt (CT; 1 = accept/reject)'
    [rescue/permute]='rescue Rpo256.permute on a tainted state (CT)'
    [rescue/hash]='rescue Rpo256.hashElements, tainted elements (CT)'
    [rescue/merge]='rescue Rpo256.merge, tainted digests (CT)'
    [rescue/sbox]='rescue goldilocks.sboxLayer (x^7, CT)'
    [rescue/sboxinv]='rescue goldilocks.sboxInvLayer (x^(1/7), fixed addition chain, CT)'
    [cookies/derive]='cookies Key.deriveInto HKDF-SHA256 (CT)'
    [cookies/sign]='cookies signed.sign HMAC-SHA256 (CT)'
    [cookies/verify]='cookies signed.verify (CT; 1 = accept/reject)'
    [cookies/verify2]='cookies signed.verify, 2 keys, key 0 matches (CT; every key compared)'
    [cookies/seal]='cookies private.seal AES-256-GCM (CT)'
    [cookies/open]='cookies private.open AES-256-GCM (CT; verdict only)'
    [cookies/tsign]='cookies signed.signTimed (CT)'
    [cookies/tverify]='cookies signed.verifyTimed (CT; verdict, then public issue time)'
    [cookies/tseal]='cookies private.sealTimedNonce (CT)'
    [cookies/topen]='cookies private.openTimed (CT; verdict, then public issue time)'
    [opaque/register]='opaque client registration (password, blind)+voprf'
    [opaque/login]='opaque client KE1+KE3 (password, blind, keyshare)+voprf'
    [opaque/serverke2]='opaque server KE2 (sk, oprf_seed, keyshare, masking_key)'
    [opaque/register_p256]='opaque P256-SHA256 client registration (password, blind)+voprf'
    [opaque/login_p256]='opaque P256-SHA256 client KE1+KE3 (password, blind, keyshare)+voprf'
    [opaque/serverke2_p256]='opaque P256-SHA256 server KE2 (sk, oprf_seed, keyshare, masking_key)'
    [opaque/register_x25519]='opaque curve25519-3DH client registration (password, blind)+voprf'
    [opaque/login_x25519]='opaque curve25519-3DH client KE1+KE3 (password, blind, keyshare)+voprf'
    [opaque/serverke2_x25519]='opaque curve25519-3DH server KE2 (sk, oprf_seed, keyshare, masking_key)'
    [bip32/master]='bip32 masterFromSeed (seed)'
    [bip32/derive]='bip32 derivePath (master scalar)+k256'
    [bip32/seed]='bip39 mnemonicToSeed (PBKDF2)'
    [bip32/mnemonic]='bip39 mnemonicToEntropy (wordIndex search)'
    [bip32/xprv]='bip32 serializePriv+parseExtended (privkey) via base58'
    [btcaddr/wif]='btcaddr wifEncode+wifDecode (privkey) via base58'
    [aesgcm/ctx]='aesgcm Context aesni (key+pt)'
    [aesgcm/stateless]='aesgcm stateless aesni (key+pt)'
    [aesgcm/generic]='aesgcm Context generic+std (key+pt)'
    [ripemd160/hash]='ripemd160 hash+stream (message tainted)'
    [ripemd160/hash160]='ripemd160 hash160 = std sha256+ours'
    [b64ct/encode]='b64ct encode, 4 variants + wrapped (octets tainted)'
    [b64ct/decode]='b64ct decode, 4 variants (text tainted)'
    [b64ct/ignore]='b64ct decodeIgnoring + decodePrefix on a PEM body'
    [keycodec/der]='keycodec parsePrivateKeyDer, 7 keys (secret octets tainted)'
    [keycodec/write]='keycodec writePrivateKeyPem, 7 keys (secret parts tainted)'
    [keycodec/pem]='keycodec pem.find + Block.decode, 7 keys (whole base64 body tainted)'
    [keycodec/pemder]='keycodec parsePrivateKeyPem over DER, 7 keys (secret octets tainted)'
    [dnssec/sign]='dnssec signRrset ECDSA P-256/P-384 (scalar tainted)'
    [dnssec/pair]='dnssec ecdsaPairFromScalar P-256/P-384 (scalar tainted)'
    [ocsp/sign]='ocsp createResponse ECDSA P-384 (scalar tainted)'
    [ocsp/pair]='ocsp p384PairFromScalar (scalar tainted)'
    [stun/mi]='stun MESSAGE-INTEGRITY add+verify (key tainted)'
    [stun/mi256]='stun MESSAGE-INTEGRITY-SHA256 add+verify, 32 and 16 byte tags (key tainted)'
    [stun/ltkey]='stun longTermKey MD5 (password tainted)'
    [sessions/csrf]='sessions Csrf.token+verify (key tainted)'
    [sessions/newid]='sessions session-id hex (idhex, id tainted)'
    [sessions/idhash]='sessions store key SHA-256(id) (hash_id_in_store, id tainted)'
    [mqtt/encode]='mqtt encode CONNECT/AUTH (password+auth data)'
    [pg/scram]='pg SCRAM-SHA-256 proof + server signature check (password tainted)'
    [pg/md5]='pg MD5 password response (password tainted)'
    [sasl/client]='sasl SCRAM client, SHA-1/256/512, + stored credentials (password tainted)'
    [sasl/server]='sasl SCRAM server proof check + signature (stored keys tainted)'
    [sasl/saslprep]='sasl SASLprep of an ASCII password, 3 profiles (password tainted)'
    [sasl/simple]='sasl PLAIN/LOGIN/OAUTHBEARER/XOAUTH2 (password/token tainted)'
    [mqtt/decode]='mqtt decode CONNECT/AUTH (credential bytes tainted)'
    [mqtt/pwverify]='mqtt acl.Passwords.verify (password tainted)'
    [noise/hs]='noise XXpsk3 handshake (statics+ephemerals+psk tainted)'
    [noise/hfs]='noise XXhfs (ML-KEM-768) handshake (statics+ephemerals+e1 seed+encaps tainted)'
    [noise/transport]='noise transport encrypt/decrypt+rekey (keys tainted)'
    [tlsclient/kex]='tlsclient ECDHE+key schedule on a ServerHello (ephemeral secrets tainted)'
    [tlsclient/cv]='tlsclient signCertificateVerify P-256/P-384/Ed25519 (key tainted)'
    [tlsclient/load]='tlsclient ClientKeyPair.fromPem P-256/P-384 (scalar tainted)'
    [tlsclient/quic]='tlsclient QuicClient resumed handshake with 0-RTT (ephemeral secrets + PSK tainted)'
    [dtls/hs]='dtls PSK handshake (psk tainted)'
    [dtls/app]='dtls send/recv AES-GCM+ChaCha (record keys tainted)'
    [dtls/ku]='dtls KeyUpdate both ways + exporter (traffic/exporter secrets tainted)'
    [dtls/hs12]='dtls 1.2 PSK/ECDHE_PSK/ECDHE_ECDSA handshakes (psk / server ECDHE key tainted)'
    [dtls/app12]='dtls 1.2 send/recv AES-GCM+ChaCha (record keys tainted)'
    [tlsserver/hs]='tlsserver ClientHello -> first flight (randomness + cert key tainted)'
    [tlsserver/app]='tlsserver record seal/open x3 suites (traffic secret tainted)'
    [tlsserver/ticket]='tlsserver ticket issue + resume (STEK tainted)'
    [tlsserver/ech]='tlsserver ECH hello -> first flight (ECH private key tainted)'
    [tlsserver/load]='tlsserver CertKeyPair.fromPem P-256/P-384 (scalar base64 tainted)'
    [quic-crypto/aes]='quic-crypto keys+seal/open+HP AES (traffic secret tainted)'
    [quic-crypto/chacha]='quic-crypto keys+seal/open+HP ChaCha (traffic secret tainted)'
    [quic/keys]='quic KeyRing: install, seal, open, key update (traffic secrets tainted)'
    [quic/path]='quic two connections: receive, transmit, timers, events (every 1-RTT key tainted)'
    [quic/endpoint]='quic endpoint: tokens and stateless resets (both keys tainted)'
    [quic-crypto/suite]='quic-crypto run-time suite: keys, seal/open, masks, next key (traffic secret tainted)'
    [megolm/msg]='megolm encrypt/decrypt (ratchet+signing key tainted)'
    [megolm/skey]='megolm SessionKey/Exported base64 round trip (ratchet tainted)'
    [megolm/pickle]='megolm sealed pickle round trip (session+pickle key tainted)'
    [matrix-sas/exchange]='matrix-sas ephemeral exchange (X25519 secret tainted)'
    [matrix-sas/macs]='matrix-sas short string, MACs both ways (HKDF key tainted)'
    [matrix-backup/recovery]='matrix-backup recovery key to text and back (key tainted)'
    [matrix-backup/storage]='matrix-backup secret storage both ways (key+secret tainted)'
    [matrix-backup/passphrase]='matrix-backup unlock and export file (passphrase+sessions tainted)'
    [matrix-backup/backup]='matrix-backup room key backup both ways (private key+room key tainted)'
    [matrix-crypto/upload]='matrix-crypto device and one-time keys signed for upload (account secrets tainted)'
    [matrix-crypto/share]='matrix-crypto room key to a new member (account, Olm session, outbound room key tainted)'
    [matrix-crypto/receive]='matrix-crypto room key received by a pre-key message (account secrets tainted)'
    [matrix-crypto/room]='matrix-crypto room message both ways (outbound and inbound room key tainted)'
    [matrix-crypto/signing]='matrix-crypto cross-signing keys made, used, exported, imported (account and cross-signing seeds tainted)'
    [matrix-crypto/sas]='matrix-crypto verification by emoji, both sides (account, ephemeral and shared secrets tainted)'
    [matrix-crypto/code]='matrix-crypto verification by QR code, both sides (account, cross-signing seeds and the secret of the code tainted)'
    [matrix-crypto/gossip]='matrix-crypto cross-signing keys from one device to another (account, verification secrets and the seeds tainted)'
    [matrix-crypto/backup]='matrix-crypto room key into a new backup and out of it (account, room keys and the private key of the backup tainted)'
    [matrix-crypto/file]='matrix-crypto room key into a file and out of it (account, room keys and the passphrase tainted)'
    [matrix-crypto/bundle]='matrix-crypto room key to an invited user in a bundle, and out of it (account, room keys and the key of the file tainted)'
    [matrix-crypto/attachment]='matrix-crypto file encrypted, its key as JSON, and decrypted (file and key tainted)'
    [matrix-crypto/sealed]='matrix-crypto value through a SealedStore (key and value tainted)'
    [olm/session]='olm 3DH + ratchet both ways, pre-key and normal messages (identity, one-time, ratchet secrets tainted)'
    [olm/account]='olm Account sign/verify, key generation, one-time key lookup/removal (secrets tainted)'
    [olm/codec]='olm Account/Session toBytes/fromBytes (every secret tainted)'
    [olm/import]='olm libolm pickle import: envelope under a tainted passphrase, account/session layouts with every secret field tainted'
    [omemo/session]='omemo X3DH + ratchet + payload both ways (identity, prekey, ratchet, payload secrets tainted)'
    [omemo/device]='omemo Device initFromSeed, signed-prekey rotation, prekey generation, bundle sign/verify, prekey lookups (seed and prekey secrets tainted)'
    [omemo/codec]='omemo Device/Session toBytes/fromBytes (every secret tainted)'
    [mls/ks]='mls deriveEpoch (init/commit/psk secrets tainted)'
    [mls/tree]='mls secret tree + ratchets (encryption secret tainted)'
    [mls/priv]='mls protectPrivate + decrypt (keys, sd secret, sig key tainted)'
    [mls/group]='mls Group.protectApplication (epoch secrets, sig key tainted) + untainted open'
    [mls/mldsa]='mls ML-DSA-44 keygen + SignWithLabel (seed tainted), adapter over std'
    [otp/code]='otp hotp/totp/fmt/verify SHA-1/256/512 (secret tainted)'
    [otp/uri]='otp otpauth.format + totpCode (secret tainted)'
    [aeskw/wrap]='aeskw wrap/unwrap/tampered AES-128/192/256 (KEK+key tainted)'
    [aesccm/aead]='aesccm seal/open/tampered AES-128/256 tags 8/16 (key+plaintext tainted)'
    [wireguard/keyb64]='wireguard key <-> base64 (CT; 1 = accept/reject)'
    [wireguard/keyhex]='wireguard key <-> hex for the userspace protocol (CT; 1 = accept/reject)'
    [wireguard/handshake]='wireguard Noise_IKpsk2 both roles (statics, ephemerals, PSK tainted)'
    [wireguard/transport]='wireguard seal + open (session key tainted)'
    [wireguard/cookie]='wireguard cookie layer (Rm tainted)'
    [wireguard/tunnel]='wireguard Tunnel handshake + data (static, PSK tainted)'
    [aeadframe/chacha]='aeadframe ChaCha seal/rekey/open (key+plaintext tainted)'
    [aeadframe/aes]='aeadframe AES-GCM seal/rekey/open (key+plaintext tainted)'
    [tenantkex/ik]='tenantkex Noise_IK both sides (PE statics + ephemerals tainted)'
    [tenantkex/xx]='tenantkex Noise_XX both sides (PE statics + ephemerals tainted)'
    [ctap2/pin]='ctap2 PIN rules/pad/hash + encrypt/MAC (PIN + shared secret tainted)'
    [ctap2/token]='ctap2 decryptToken + Token.authenticate (shared secret tainted)'
    [voprf/server]='voprf blindEvaluate/Verifiable/Poprf + evaluate (skS + proof nonce tainted)'
    [voprf/client]='voprf blind/finalize/Verifiable/Poprf (input + blinds tainted)'
    [voprf/keygen]='voprf deriveKeyPair x3 modes (seed tainted)'
    [voprf/decaf448-server]='voprf decaf448-SHAKE256 server (skS + proof nonce tainted)'
    [voprf/decaf448-client]='voprf decaf448-SHAKE256 client (input + blinds tainted)'
    [voprf/decaf448-keygen]='voprf decaf448-SHAKE256 deriveKeyPair x3 modes (seed tainted)'
    [voprf/p256-server]='voprf P256-SHA256 server (skS + proof nonce tainted)'
    [voprf/p256-client]='voprf P256-SHA256 client (input + blinds tainted)'
    [voprf/p256-keygen]='voprf P256-SHA256 deriveKeyPair x3 modes (seed tainted)'
    [voprf/p384-server]='voprf P384-SHA384 server (skS + proof nonce tainted)'
    [voprf/p384-client]='voprf P384-SHA384 client (input + blinds tainted)'
    [voprf/p384-keygen]='voprf P384-SHA384 deriveKeyPair x3 modes (seed tainted)'
    [voprf/p521-server]='voprf P521-SHA512 server (skS + proof nonce tainted)'
    [voprf/p521-client]='voprf P521-SHA512 client (input + blinds tainted)'
    [voprf/p521-keygen]='voprf P521-SHA512 deriveKeyPair x3 modes (seed tainted)'
    [base32/encode]='base32 encode std/hex, pad/case (secret tainted)'
    [base32/decode]='base32 decode std/hex, pad/case + reject (text tainted)'
    [timelock_envelope/kdf]='timelock_envelope deriveKeys+deriveStreamKey (lock secrets tainted)'
    [timelock_envelope/env]='timelock_envelope seal/open (randomness, plaintext, HQC dk tainted)'
    [sha2/hash]='sha2 224/256/384/512 hash+update+peek (message tainted)'
    [sha2/hmac]='sha2 HMAC-SHA256/512 over sha2 (key+message tainted)'
    [lms/lms]='lms H5/W4 keygen+sign (seed tainted)'
    [lms/hss]='lms HSS 2-level keygen+sign (seed tainted)'
    [lms/shake]='lms SHAKE256/256 H5/W4 keygen+sign (seed tainted)'
    [lms/n24]='lms SHA-256/192 H5/W4 keygen+sign (seed tainted)'
    [xmss/sign]='xmss h4 keyGen+5 signs (SK_SEED+SK_PRF tainted)'
    [iec62351/mac]='iec62351 GOOSE computeMac/verifyMac all algs (key tainted)'
    [opcua/kdf]='opcua deriveKeys P_SHA256 (nonces tainted)'
    [opcua/chunk]='opcua sign/encrypt + decrypt/verify (keys+body tainted)'
    [smtp/auth]='smtp AUTH PLAIN/LOGIN responses (password tainted)'
    [mcp-http/sid]='mcp-http session-id hex (id tainted)'
    [hashdigest/keyed]='hashdigest blake3Keyed (key tainted)'
    [hashdigest/derive]='hashdigest blake3DeriveKey (key material tainted)'
    [hashdigest/blake2b]='hashdigest blake2bVar keyed (key tainted)'
    [dnp3/mac]='dnp3 SA MAC compute/verify + reply MAC (session key tainted)'
    [dnp3/keys]='dnp3 SA session key wrap/unwrap (update+session keys tainted)'
    [dnp3/keys5]='dnp3 SAv5 key wrap/unwrap bound to the key-status message (update+session keys tainted)'
    [snmp/kdf]='snmp passwordToUserKey+localizeKey (password tainted)'
    [snmp/auth]='snmp HMAC digests all protocols (auth key tainted)'
    [snmp/aes]='snmp AES-128-CFB priv round trip (key+PDU tainted)'
    [snmp/des]='snmp DES-CBC priv round trip (key+PDU tainted)'
    [aes192/enc]='aes192 init/encrypt/wide/xor/modes.ctr (key+plaintext tainted)'
    [aes192/dec]='aes192 initDec/initFromEnc/decrypt/wide (key+ciphertext tainted)'
    [aes192/bitsliced]='aes192 bitsliced packKeys/encrypt/decrypt, 12 rounds (key+batch tainted)'
    [aesct/schedule]='aesct subWord/invMixColumn/expandKey nk=4,6,8 (key tainted)'
    [aesct/enc]='aesct Aes128/Aes256 initEnc(Into) + encrypt/wide (key+plaintext tainted)'
    [aesct/dec]='aesct Aes128/Aes256 initDec(Into) + decrypt/wide (key+ciphertext tainted)'
    [des/des]='des Des init/encryptBlock/decryptBlock/decryptCbc (key+blocks tainted)'
    [des/tdes]='des TripleDes init/encryptBlock/decryptBlock/decryptCbc (key+blocks tainted)'
    [p521/mul]='p521 mulInto, non-base point (scalar tainted)'
    [p384/mul]='p384 mulInto, non-base point (scalar tainted)'
    [p521/keygen]='p521 KeyPair.fromSecretKeyInto (d tainted)'
    [p384/keygen]='p384 KeyPair.fromSecretKeyInto (d tainted)'
    [p521/sign]='p521 generateDeterministicInto+signPrehashedInto (seed tainted)'
    [p384/sign]='p384 generateDeterministicInto+signPrehashedInto (seed tainted)'
    [p521/ecdh]='p521 ecdhInto (secret tainted)'
    [p521/cmov]='p521 Fe.cMov (select bit tainted)'
    [p384/ecdh]='p384 ecdhInto (secret tainted)'
    [p521/vartime]='p521 mulPublic POSITIVE CONTROL (scalar tainted, must flag)'
    [p384/vartime]='p384 mulPublic POSITIVE CONTROL (scalar tainted, must flag)'
    [tlsresume/stek]='tlsresume StekRing seal/open/tampered open (STEK + session state tainted)'
    [tlsresume/psk]='tlsresume derivePsk/earlySecret/binderKey/computeBinder/verifyBinder SHA-256+384 (rms tainted)'
    [tlsresume/early]='tlsresume 0-RTT key schedule SHA-256+384 (PSK tainted)'
    [acme/jws]='acme jws.sign jwk+kid headers (account key tainted)'
    [acme/csr]='acme x509.csrDer 1+2 names (certificate key tainted)'
    [acme/pem]='acme ecPrivateKeyToPem + ecPrivateKeyFromPem (key / PEM tainted)'
    [acme/pem384]='acme ecPrivateKeyToPem + ecPrivateKeyFromPem, P-384 (key / PEM tainted)'
    [acme/pkcs8]='acme pkcs8PrivateKeyToPem + pkcs8PrivateKeyFromPem, P-256 + P-384 (key / PEM tainted)'
    [acme/anykey]='acme privateKeyFromPem on PKCS#8 (EC label absent) + pemBlockStart past a key (PEM tainted)'
    [jwt/hmac]='jwt HS256/384/512 sign + verify accept + reject (secret tainted)'
    [jwt/ec]='jwt ES256/ES384/ES512/EdDSA sign (signing key tainted)'
    [jwt/rsa]='jwt RS256 + PS256 sign (rsa secret members tainted)'
    [jwe/content]='jwe decryptCompact, dir + A128/A192/A256GCM + A128/A192/A256CBC-HS* (CEK tainted; accept + tag-flip reject)'
    [jwe/kw]='jwe decryptCompact, A128KW/A256KW/A128GCMKW/A256GCMKW (KEK tainted; accept + Encrypted-Key-flip reject)'
    [jwe/ecdh]='jwe decryptCompact, ECDH-ES and ECDH-ES+A256KW on P-256 and X25519 (static private key tainted)'
    [jwe/pbes2]='jwe decryptCompact, PBES2-HS256+A128KW (password tainted)'
    [jwe/rsa]='jwe decryptCompact, RSA-OAEP + RSA-OAEP-256 (rsa secret members tainted)'
    [webhooksig/verify]='webhooksig verify (sha256/sha1/sha512, hex/base64), Verifier rotation, Stripe, Slack, Standard Webhooks (secret tainted)'
    [webhooksig/sign]='webhooksig sign (every scheme, secret tainted; the public-MAC encoders are the count)'
    [webhooksig/keys]='webhooksig standard.decodeSecret + encodeSecret (whsec_ body tainted)'
    [webhooksig/ed25519]='webhooksig decodeSigningKey (both whsk_ layouts) + signEd25519 (seed tainted)'
    [mcp/seal]='mcp StateSeal.seal (HMAC key tainted; the public-MAC base64url encoder is the count)'
    [mcp/open]='mcp StateSeal.open (HMAC key tainted; genuine, flipped, rebound, expired)'
    [mcp/control]='mcp POSITIVE CONTROL: early-exit mem.eql of the key-derived tag (key tainted, must flag)'
    [xmlenc/oaep]='xmlenc decryptData rsa-oaep-mgf1p + AES-256-GCM (rsa secret members tainted)'
    [xmlenc/cbc]='xmlenc decryptData rsa-oaep-mgf1p + AES-128-CBC + XML-Enc unpad (rsa secret members tainted)'
    [xmlenc/rsa15]='xmlenc decryptData rsa-1_5 + AES-256-GCM (rsa secret members tainted)'
    [xmlenc/kw]='xmlenc decryptData kw-aes256 accept + reject (KEK tainted)'
    [saml/sign]='saml buildLogoutRequest + buildSignedRedirectQuery RSA-SHA256 (SP rsa secret members tainted)'
    [minisign/sign]='minisign signDigest + signTrustedComment (Ed25519 seed tainted)'
    [minisign/seal]='minisign sealSecretKey (seed + password tainted)'
    [minisign/open]='minisign openSecretKey (password tainted)'
    [minisign/slh_sign]='minisign slh.signDigest (SK.seed + SK.prf tainted)'
    [minisign/slh_seal]='minisign slh.sealSecretKey (SK + password tainted)'
    [minisign/slh_open]='minisign slh.openSecretKey (password tainted)'
    [hpke/mlkem768_decap]='hpke ML-KEM-768 decap (seed + expanded sk tainted)+std ml_kem'
    [hpke/mlkem1024_decap]='hpke ML-KEM-1024 decap (seed + expanded sk tainted)+std ml_kem'
    [hpke/xwing_decap]='hpke X-Wing decap (seed, ML-KEM sk, X25519 scalar tainted)'
    [hpke/mlkem768_p256_decap]='hpke MLKEM768-P256 decap (seed, ML-KEM sk, P-256 scalar tainted)'
    [hpke/mlkem1024_p384_decap]='hpke MLKEM1024-P384 decap (seed, ML-KEM sk, P-384 scalar tainted)'
    [hpke/onestage]='hpke one-stage SHAKE256 key schedule (shared secret tainted)'
    [tls13/ks256]='tls13 key schedule SHA-256 (PSK + DHE secret tainted)'
    [tls13/ks384]='tls13 key schedule SHA-384 (PSK + DHE secret tainted)'
    [tls13/x25519_shared]='tls13 kex X25519 sharedSecret (private key tainted)'
    [tls13/x25519_server]='tls13 kex X25519 serverExchange (ephemeral draws tainted)'
    [tls13/p256_shared]='tls13 kex P-256 sharedSecret (private key tainted)'
    [tls13/p256_server]='tls13 kex P-256 serverExchange (ephemeral draws tainted)'
    [tls13/p384_shared]='tls13 kex P-384 sharedSecret (private key tainted)'
    [tls13/p384_server]='tls13 kex P-384 serverExchange (ephemeral draws tainted)'
    [tls13/p521_shared]='tls13 kex P-521 sharedSecret (private key tainted)'
    [tls13/p521_server]='tls13 kex P-521 serverExchange (ephemeral draws tainted)'
    [tls13/x25519mlkem768_shared]='tls13 kex X25519MLKEM768 sharedSecret (private key tainted)'
    [tls13/x25519mlkem768_server]='tls13 kex X25519MLKEM768 serverExchange (ephemeral draws tainted)'
    [tls13/p256mlkem768_shared]='tls13 kex SecP256r1MLKEM768 sharedSecret (private key tainted)'
    [tls13/p256mlkem768_server]='tls13 kex SecP256r1MLKEM768 serverExchange (ephemeral draws tainted)'
    [tls13/p384mlkem1024_shared]='tls13 kex SecP384r1MLKEM1024 sharedSecret (private key tainted)'
    [tls13/p384mlkem1024_server]='tls13 kex SecP384r1MLKEM1024 serverExchange (ephemeral draws tainted)'
    [tls13/mlkem1024_shared]='tls13 kex ML-KEM-1024 sharedSecret (private key tainted)'
    [tls13/mlkem1024_server]='tls13 kex ML-KEM-1024 serverExchange (ephemeral draws tainted)'
    [tls13/mlkem512_shared]='tls13 kex ML-KEM-512 sharedSecret (private key tainted)'
    [tls13/mlkem512_server]='tls13 kex ML-KEM-512 serverExchange (ephemeral draws tainted)'
    [tls13/mlkem768_shared]='tls13 kex ML-KEM-768 sharedSecret (private key tainted)'
    [tls13/mlkem768_server]='tls13 kex ML-KEM-768 serverExchange (ephemeral draws tainted)'
    [tls13/ffdhe2048_shared]='tls13 kex ffdhe2048 sharedSecret (private exponent tainted)'
    [tls13/ffdhe2048_server]='tls13 kex ffdhe2048 serverExchange (ephemeral draws tainted)'
    [tls13/ffdhe3072_shared]='tls13 kex ffdhe3072 sharedSecret (private exponent tainted)'
    [tls13/ffdhe3072_server]='tls13 kex ffdhe3072 serverExchange (ephemeral draws tainted)'
    [tls13/sign_p256]='tls13 CertificateVerify sign p256 (signing key tainted)'
    [tls13/sign_p384]='tls13 CertificateVerify sign p384 (signing key tainted)'
    [tls13/sign_p521]='tls13 CertificateVerify sign p521 (signing key tainted)'
    [tls13/sign_ed25519]='tls13 CertificateVerify sign ed25519 (signing key tainted)'
    [tls13/sign_rsa]='tls13 CertificateVerify sign rsa (signing key tainted)'
)

# ── measurement ────────────────────────────────────────────────────────────
# Count valgrind ERROR blocks whose stack contains $2, treating the blank
# "==pid==" separator lines memcheck prints between errors as paragraph
# breaks. Counting BLOCKS (not lines) matters: a single context's stack often
# names the target file on more than one frame (e.g. std's `pcMul16` AND its
# `mul` wrapper both live in `edwards25519.zig`), so a plain `grep -c` over
# lines double-counts relative to what "N contexts" means.
count_contexts_in() {
    local log="$1" pattern="$2"
    classify_contexts "$log" "$pattern" count-in
}

# The fail-closed half of the same paragraph walk. An ERROR block is any
# paragraph carrying at least one `at 0x…:` stack frame — a property of every
# memcheck error report regardless of its kind, rather than a list of the
# kinds we happen to know about, so a new memcheck error kind is classified
# rather than ignored. Blocks are then bucketed in order: PATTERN wins,
# WITNESS second, and whatever matches neither is UNATTRIBUTED.
#
# `mode` selects the output: count-in / count-witness / count-unattr /
# show-unattr (the offending blocks themselves, for the failure message) /
# count-launder and show-launder (see `guard_pattern` below).
#
# ── the `:0` class, and why this is a CHECK and not 101 pattern edits ───────
#
# A fully inlined callee gets its merged frame reported at `file.zig:0` — never
# a real source line. Because PATTERN is tested against the whole paragraph and
# BEFORE witness, such a frame can pull a paragraph into the in-file column that
# belongs somewhere else: bolt3's `shachain` reported 2 where the honest count
# was 0, and those two patterns carry a `root[.]zig:[1-9]` guard because of it.
#
# CTGRIND-OPEN-QUESTIONS.md left "review every bare-basename pattern" open, i.e.
# the other 101. Measured 2026-09-09 over a full `--stacks` run, that sweep is
# the wrong move: of 3696 in-file contexts, exactly TWO are in-file only by way
# of a line-0 frame — `sphinx/process` (`process` at `core.zig:0`) and
# `fss/eval` (`eval` at `dpf.zig:0`) — and BOTH are genuinely the module's own
# code. Neither also matches witness. So guarding all 101 patterns would fix
# nothing and break two rows, one of them by hiding fss's confirmed defect.
#
# What distinguishes bolt3's bad case from these two good ones is not the line-0
# frame; it is that bolt3's paragraph ALSO matched WITNESS, so the module name
# was not the only explanation on offer. That is checkable, so it is checked
# here on every run instead of being carried as a manual review of 101 patterns
# that today would be 101 unnecessary edits. Count is 0; a future inliner move
# that makes it non-zero names the row and the block.
guard_pattern() {
    local alt out=""
    local IFS='|'
    for alt in $1; do
        # An alternative that already constrains the line stays as written.
        case "$alt" in
            *:*) out="$out|$alt" ;;
            *)   out="$out|$alt:[1-9]" ;;
        esac
    done
    printf '%s' "${out#|}"
}

classify_contexts() {
    local log="$1" pattern="$2" mode="$3"
    local gpat; gpat="$(guard_pattern "$pattern")"
    # Drop the harness's OWN stdout first: it is interleaved with memcheck's
    # report, it lands inside an error paragraph, and a harness that happens
    # to print a matching word would otherwise re-classify a real context.
    # Only `==pid==` lines survive; the `==pid==`-only separators then become
    # the paragraph breaks.
    sed -E -e '/^==[0-9]+==/!d' -e 's/^==[0-9]+==[[:space:]]*$//' "$log" \
        | awk -v RS='' -v pat="$pattern" -v gpat="$gpat" -v wit="$WITNESS" \
              -v chain="$WITNESS_CHAIN" -v mode="$mode" '
            # The witness SHAPE (A1 ct25519 C10), read innermost frame first:
            #
            #     [formatter/plumbing, each with a REAL line]+  [harness]+  [start.zig]*
            #
            # Anything else in that walk — a module frame, a frame with no source
            # location, a formatter frame BELOW the harness (a `format` callback), a
            # truncated stack with no harness frame at all — is not the harness printing
            # its result, so it is not a propagation witness and lands in `unattr`.
            # Zig 0.16 printed a frame file as its basename (`Writer.zig:1812`); 0.17
            # prints it relative to its package root (`std/Io/Writer.zig:1944`,
            # `modules/aescbc/src/ctgrind_harness.zig:144`; compiler_rt frames such as
            # `memcpy.zig` stay bare). frame_path keeps what was printed, frame_file is
            # the basename both rules below are keyed by.
            function frame_path(l,    f) {
                f = l
                if (f ~ /:[0-9]+\)[[:space:]]*$/) { sub(/:[0-9]+\)[[:space:]]*$/, "", f); sub(/.*\(/, "", f); return f }
                return "?"
            }
            function frame_file(l,    f) {
                f = frame_path(l)
                sub(/.*\//, "", f)
                return f
            }
            # A plumbing frame must belong to std (or to compiler_rt, which prints no
            # directory). With 0.17 paths that is checkable, so it is checked: a
            # module file that happens to be called `fmt.zig` or `Writer.zig` is not
            # std formatting, whatever its basename says.
            function is_std_path(l,    p) {
                p = frame_path(l)
                return (p !~ /\// || p ~ /^std\//)
            }
            function frame_line(l,    s) {
                s = l
                if (s ~ /:[0-9]+\)[[:space:]]*$/) { sub(/\)[[:space:]]*$/, "", s); sub(/.*:/, "", s); return s + 0 }
                return -1
            }
            function frame_func(l,    s) {
                s = l
                sub(/^==[0-9]+==[[:space:]]+(at|by) 0x[0-9A-Fa-f]+:[[:space:]]*/, "", s)
                sub(/[[:space:]]+\([^()]*\)[[:space:]]*$/, "", s)
                return s
            }
            # ⛔ By FUNCTION name, not by file. A fully inlined `main` is reported at the
            # merged frame of whatever was inlined into it: measured `main (root.zig:0)`
            # in bolt3 and `ctgrind_harness.main (Threaded.zig:0)` in opaque on the same
            # run. The file of a line-0 frame is not evidence; the name still is.
            function is_harness(l,    fn) {
                # basename: 0.16 `ctgrind_harness.zig:162`, 0.17
                # `modules/<m>/src/ctgrind_harness.zig:162` (helpers too: `run__func_23`).
                if (frame_file(l) == "ctgrind_harness.zig") return 1
                fn = frame_func(l)
                return (fn == "main" || fn ~ /^ctgrind_harness\./)
            }
            function is_witness(p,    nl, L, i, h, k) {
                nl = split(p, L, "\n"); h = -1; k = 0
                for (i = 1; i <= nl; i++) {
                    if (L[i] !~ /==[0-9]+==[[:space:]]+(at|by) 0x[0-9A-Fa-f]+:/) continue
                    if (h < 0) {
                        if (is_harness(L[i])) h = k
                        # A real line number is required of every plumbing frame: that is
                        # what stops a module function that was inlined into the print,
                        # and so reported at `SomeStdFile.zig:0`, from passing as std.
                        else if (frame_file(L[i]) !~ chain || frame_line(L[i]) < 1 || !is_std_path(L[i])) return 0
                    } else if (!is_harness(L[i]) && frame_file(L[i]) != "start.zig") return 0
                    k++
                }
                return h >= 1
            }
            BEGIN { in_c = 0; wit_c = 0; un_c = 0; ln0_c = 0 }
            # not an error report (banner, HEAP SUMMARY, ERROR SUMMARY, …)
            $0 !~ /==[0-9]+==[[:space:]]+at 0x[0-9A-Fa-f]+:/ { next }
            {
                if ($0 ~ pat) {
                    in_c++
                    # In-file ONLY through a frame with no line number, while a
                    # witness frame is also present: the module name is not the
                    # only account of this block, and the one that won is the
                    # one that cannot be checked against a source line.
                    if ($0 !~ gpat && $0 ~ wit) {
                        ln0_c++
                        if (mode == "show-launder") { printf "%s\n\n", $0 }
                    }
                }
                else if (is_witness($0)) { wit_c++ }
                else {
                    un_c++
                    if (mode == "show-unattr") { printf "%s\n\n", $0 }
                }
            }
            END {
                if (mode == "count-in")      print in_c + 0
                if (mode == "count-witness") print wit_c + 0
                if (mode == "count-unattr")  print un_c + 0
                if (mode == "count-launder") print ln0_c + 0
            }'
}

# ── the classifier's own test ──────────────────────────────────────────────
# ⭐ Every number this script prints is computed by the paragraph walk above,
# and that walk is text processing: it can be tested with no valgrind, no
# build and no module, in milliseconds. So it is tested before every
# measurement, and on its own with `--self-test`.
#
# The witness cases are shapes MEASURED on the 2026-09-16 full run (378 rows);
# the unattributed ones are the leaks A1 ct25519 C10 showed the old rule
# swallowed. A case that fails is a bug in classify_contexts, never in the
# case: these paragraphs are copies of real memcheck output.
ST_FAIL=0
ST_CASES=0
ST_VERBOSE=0
st_case() { # st_case NAME BUCKET LAUNDER [PATTERN] <paragraph on stdin>
    local name="$1" want="$2" want_ln="$3" pat="${4:-root[.]zig}" text b got report="" bad=""
    text="$(cat)"
    for b in in witness unattr launder; do
        got="$(classify_contexts /dev/stdin "$pat" "count-$b" <<<"$text")"
        report="$report $b=$got"
        if [[ "$b" == launder ]]; then
            [[ "$got" == "$want_ln" ]] || bad=1
        elif [[ "$b" == "$want" ]]; then
            [[ "$got" == 1 ]] || bad=1
        else
            [[ "$got" == 0 ]] || bad=1
        fi
    done
    ST_CASES=$((ST_CASES + 1))
    if [[ -n "$bad" ]]; then
        ST_FAIL=$((ST_FAIL + 1))
        printf 'ctgrind self-test FAILED: %-44s want %-7s got%s\n' "$name" "$want" "$report" >&2
    elif [[ $ST_VERBOSE -eq 1 ]]; then
        printf '  ok  %-44s %s\n' "$name" "$report"
    fi
}
ctgrind_self_test() {
    ST_FAIL=0; ST_CASES=0
    # ── the shape that IS the propagation witness ──────────────────────────
    st_case "W1 result print" witness 0 <<'EOF'
==1== Use of uninitialised value of size 8
==1==    at 0x1: Io.Writer.printHex (Writer.zig:1812)
==1==    by 0x2: printValue__anon_26230 (Writer.zig:1111)
==1==    by 0x2: print__anon_2403 (debug.zig:311)
==1==    by 0x2: ctgrind_harness.main (ctgrind_harness.zig:162)
==1==    by 0x3: callMain (start.zig:699)
==1==    by 0x4: (below main) (start.zig:190)
EOF
    st_case "W2 print from a harness helper" witness 0 <<'EOF'
==1== Conditional jump or move depends on uninitialised value(s)
==1==    at 0x1: fmt.printInt (fmt.zig:40)
==1==    by 0x2: print__anon_1 (debug.zig:311)
==1==    by 0x2: ctgrind_harness.printElem (ctgrind_harness.zig:90)
==1==    by 0x2: ctgrind_harness.main (ctgrind_harness.zig:160)
==1==    by 0x3: callMain (start.zig:699)
EOF
    st_case "W3 harness stdout glued to the header line" witness 0 <<'EOF'
nonce=3eba30af==1== Use of uninitialised value of size 8
==1==    at 0x1: Io.Writer.printHex (Writer.zig:1813)
==1==    by 0x2: ctgrind_harness.main (ctgrind_harness.zig:162)
EOF
    # ⛔ A fully inlined `main` is reported at the merged frame's file, which is
    # NOT the harness: measured `main (root.zig:0)` on bolt3 and
    # `ctgrind_harness.main (Threaded.zig:0)` on opaque, same run. Keyed by
    # function name both are the harness; keyed by file both would fail a
    # green row. bolt3's pattern carries the `:[1-9]` guard, so root.zig:0
    # does not win the paragraph (see guard_pattern).
    st_case "W4 inlined main reported at root.zig:0" witness 0 'root[.]zig:[1-9]' <<'EOF'
==1== Use of uninitialised value of size 8
==1==    at 0x1: Io.Writer.printHex (Writer.zig:1812)
==1==    by 0x2: printValue__anon_26580 (Writer.zig:1122)
==1==    by 0x2: debug.print__anon_2375 (debug.zig:311)
==1==    by 0x3: main (root.zig:0)
==1==    by 0x3: callMain (start.zig:699)
==1==    by 0x4: (below main) (start.zig:190)
EOF
    st_case "W5 inlined main reported at Threaded.zig:0" witness 0 <<'EOF'
==1== Use of uninitialised value of size 8
==1==    at 0x1: Io.Writer.printHex (Writer.zig:1812)
==1==    by 0x2: debug.print__anon_8297 (debug.zig:311)
==1==    by 0x3: ctgrind_harness.main (Threaded.zig:0)
==1==    by 0x3: callMain (start.zig:699)
EOF
    st_case "W6 stderr flush reaching the write syscall" witness 0 <<'EOF'
==1== Syscall param writev(vector[0]) points to uninitialised byte(s)
==1==    at 0x1: errno (linux.zig:594)
==1==    by 0x1: Io.Threaded.fileWriteStreaming (Threaded.zig:10733)
==1==    by 0x2: operate (Io.zig:453)
==1==    by 0x2: writeStreaming (File.zig:614)
==1==    by 0x2: Io.File.Writer.drain (Writer.zig:93)
==1==    by 0x3: unlockStderr (debug.zig:293)
==1==    by 0x3: print__anon_3431 (debug.zig:310)
==1==    by 0x3: ctgrind_harness.main (ctgrind_harness.zig:395)
==1==    by 0x4: callMain (start.zig:699)
EOF
    st_case "W7 memcpy into the writer buffer" witness 0 <<'EOF'
==1== Conditional jump or move depends on uninitialised value(s)
==1==    at 0x1: copySmallLength (memcpy.zig:55)
==1==    by 0x1: memcpy (memcpy.zig:42)
==1==    by 0x2: write (Writer.zig:535)
==1==    by 0x2: print__anon_1 (debug.zig:311)
==1==    by 0x2: ctgrind_harness.main (ctgrind_harness.zig:162)
EOF
    # ── what the old rule swallowed (A1 ct25519 C10) ───────────────────────
    st_case "U1 format callback, the branch inside it" unattr 0 <<'EOF'
==1== Conditional jump or move depends on uninitialised value(s)
==1==    at 0x1: ctgrind_harness.main.Leaky.format (ctgrind_harness.zig:224)
==1==    by 0x2: printValue__anon_9 (Writer.zig:1111)
==1==    by 0x2: print__anon_2403 (debug.zig:311)
==1==    by 0x2: ctgrind_harness.main (ctgrind_harness.zig:226)
EOF
    st_case "U2 formatter beneath a format callback" unattr 0 <<'EOF'
==1== Conditional jump or move depends on uninitialised value(s)
==1==    at 0x1: Io.Writer.writeByte (Writer.zig:600)
==1==    by 0x2: ctgrind_harness.main.Leaky.format (ctgrind_harness.zig:224)
==1==    by 0x2: printValue__anon_9 (Writer.zig:1111)
==1==    by 0x2: print__anon_2403 (debug.zig:311)
==1==    by 0x2: ctgrind_harness.main (ctgrind_harness.zig:226)
EOF
    st_case "U3 module file outside PATTERN formats a secret" unattr 0 <<'EOF'
==1== Use of uninitialised value of size 8
==1==    at 0x1: Io.Writer.printHex (Writer.zig:1812)
==1==    by 0x2: fmt.bufPrint__anon_7 (fmt.zig:612)
==1==    by 0x2: keylog.debugKey (keylog.zig:6)
==1==    by 0x3: ctgrind_harness.openTarget (ctgrind_harness.zig:302)
==1==    by 0x3: ctgrind_harness.main (ctgrind_harness.zig:380)
EOF
    st_case "U4 truncated stack, no harness frame" unattr 0 <<'EOF'
==1== Use of uninitialised value of size 8
==1==    at 0x1: Io.Writer.printHex (Writer.zig:1812)
==1==    by 0x2: printValue__anon_26230 (Writer.zig:1111)
==1==    by 0x2: print__anon_2403 (debug.zig:311)
EOF
    st_case "U5 frame with no source location" unattr 0 <<'EOF'
==1== Use of uninitialised value of size 8
==1==    at 0x1: Io.Writer.printHex (Writer.zig:1812)
==1==    by 0x2: ??? (in /tmp/ctgrind-hpke)
==1==    by 0x3: ctgrind_harness.main (ctgrind_harness.zig:162)
EOF
    st_case "U6 branch in the harness itself" unattr 0 <<'EOF'
==1== Conditional jump or move depends on uninitialised value(s)
==1==    at 0x1: ctgrind_harness.main (ctgrind_harness.zig:170)
==1==    by 0x3: callMain (start.zig:699)
EOF
    st_case "U7 formatter below the harness frame" unattr 0 <<'EOF'
==1== Use of uninitialised value of size 8
==1==    at 0x1: Io.Writer.printHex (Writer.zig:1812)
==1==    by 0x2: ctgrind_harness.cb (ctgrind_harness.zig:50)
==1==    by 0x2: fmt.format__anon_3 (fmt.zig:100)
==1==    by 0x3: ctgrind_harness.main (ctgrind_harness.zig:162)
EOF
    # The other half of W4/W5: module code inlined into the print and reported
    # at a std file's line 0 must NOT pass as plumbing, or the line-0 hole
    # reopens on the witness side.
    st_case "U8 module fn inlined, reported at Writer.zig:0" unattr 0 <<'EOF'
==1== Conditional jump or move depends on uninitialised value(s)
==1==    at 0x1: Io.Writer.printHex (Writer.zig:1812)
==1==    by 0x2: hexEncodeSecret (Writer.zig:0)
==1==    by 0x3: ctgrind_harness.main (ctgrind_harness.zig:162)
EOF
    # ── PATTERN still wins, and the launder guard still fires ──────────────
    st_case "I1 module frame wins over the formatter" in 0 <<'EOF'
==1== Conditional jump or move depends on uninitialised value(s)
==1==    at 0x1: Io.Writer.printHex (Writer.zig:1812)
==1==    by 0x2: encodeSecretKeyHex (root.zig:179)
==1==    by 0x3: ctgrind_harness.main (ctgrind_harness.zig:162)
EOF
    st_case "L1 in-file only via a line-0 frame, witness present" in 1 <<'EOF'
==1== Conditional jump or move depends on uninitialised value(s)
==1==    at 0x1: Io.Writer.printHex (Writer.zig:1812)
==1==    by 0x2: inlined (root.zig:0)
==1==    by 0x3: ctgrind_harness.main (ctgrind_harness.zig:162)
EOF
    # ── Zig 0.17 frame format (2026-10-18) ─────────────────────────────────
    # 0.17 prints paths relative to the package root (`std/Io/Writer.zig`,
    # `modules/<m>/src/ctgrind_harness.zig`) and names generic instances
    # `print__func_N`. Before the basename rule above, every 0.17 witness fell
    # into `unattr` (CT1 run, 26 modules: 76 of 78 claim rows red, 357
    # contexts). Copies of that run.
    st_case "W8 0.17 result print from a harness helper" witness 0 <<'EOF'
==1== Use of uninitialised value of size 8
==1==    at 0x10543CB: Io.Writer.printHex (std/Io/Writer.zig:1944)
==1==    by 0x107B973: printValue__func_681 (std/Io/Writer.zig:1215)
==1==    by 0x107B973: print__func_679 (std/Io/Writer.zig:805)
==1==    by 0x107B973: debug.print__func_25 (std/debug.zig:330)
==1==    by 0x101BE54: run__func_23 (modules/aeadframe/src/ctgrind_harness.zig:62)
==1==    by 0x101BE54: main (modules/aeadframe/src/ctgrind_harness.zig:80)
==1==    by 0x101BE54: callMain (std/start.zig:789)
==1==    by 0x101BE54: callMainWithArgs (std/start.zig:729)
==1==    by 0x101BE54: start.posixCallMainAndExit (std/start.zig:681)
==1==    by 0x101AA4D: (below main) (std/start.zig:248)
EOF
    st_case "W9 0.17 stderr flush reaching writev" witness 0 <<'EOF'
==1== Syscall param writev(vector) points to uninitialised byte(s)
==1==    at 0x10817AA: errno__func_70 (std/os/linux.zig:1044)
==1==    by 0x10817AA: Io.Threaded.fileWriteStreaming (std/Io/Threaded.zig:11057)
==1==    by 0x1088FDB: Io.Threaded.operate (std/Io/Threaded.zig:2550)
==1==    by 0x10B693A: operate (std/Io.zig:556)
==1==    by 0x10B693A: writeStreaming (std/Io/File.zig:611)
==1==    by 0x10B693A: drainStreaming (std/Io/File/Writer.zig:126)
==1==    by 0x10B693A: Io.File.Writer.drain (std/Io/File/Writer.zig:93)
==1==    by 0x10331D8: writeByte (std/Io/Writer.zig:831)
==1==    by 0x10331D8: Io.Writer.printHex (std/Io/Writer.zig:1945)
==1==    by 0x1032B55: printValue__func_54 (std/Io/Writer.zig:1226)
==1==    by 0x1032B55: print__func_46 (std/Io/Writer.zig:805)
==1==    by 0x1032B55: print__func_32 (std/debug.zig:330)
==1==    by 0x1032B55: main (modules/ctap2pin/src/ctgrind_harness.zig:289)
==1==    by 0x1032B55: callMain (std/start.zig:789)
==1==  Address 0x1ffeffebf8 is on thread 1's stack
==1==  in frame #0, created by Io.Threaded.fileWriteStreaming (std/os/linux.zig:10975)
EOF
    st_case "W10 0.17 helper print above an inlined main at :0" witness 0 <<'EOF'
==1== Use of uninitialised value of size 8
==1==    at 0x10578EB: Io.Writer.printHex (std/Io/Writer.zig:1944)
==1==    by 0x10818A6: printValue__func_676 (std/Io/Writer.zig:1226)
==1==    by 0x10818A6: print__func_675 (std/Io/Writer.zig:805)
==1==    by 0x10818A6: print__func_674 (std/debug.zig:330)
==1==    by 0x10818A6: ctgrind_harness.printFp (modules/bls12_381/src/ctgrind_harness.zig:174)
==1==    by 0x1022ACD: ctgrind_harness.main (modules/bls12_381/src/ctgrind_harness.zig:0)
==1==    by 0x1022FAD: callMain (std/start.zig:789)
==1==    by 0x101A95D: (below main) (std/start.zig:248)
EOF
    # aescbc pkcs7 on 0.17: unpadPkcs7 fully inlined into the harness main, the
    # branch reported at `ctgrind_harness.zig:0`. It is the module's branch with
    # no module frame left, so it must stay unattributed (U6 in 0.17 form).
    st_case "U9 0.17 module branch inlined into main at :0" unattr 0 <<'EOF'
==1== Conditional jump or move depends on uninitialised value(s)
==1==    at 0x101C668: main (modules/aescbc/src/ctgrind_harness.zig:0)
==1==    by 0x101C668: callMain (std/start.zig:789)
==1==    by 0x101C668: callMainWithArgs (std/start.zig:729)
==1==    by 0x101C668: start.posixCallMainAndExit (std/start.zig:681)
==1==    by 0x1019D8D: (below main) (std/start.zig:248)
EOF
    # W8 with one frame swapped for a MODULE file that shares a plumbing
    # basename: with a directory printed, only std (or bare compiler_rt) counts.
    st_case "U10 0.17 module fmt.zig is not std formatting" unattr 0 <<'EOF'
==1== Use of uninitialised value of size 8
==1==    at 0x10543CB: Io.Writer.printHex (std/Io/Writer.zig:1944)
==1==    by 0x107B973: hexSecret (modules/keylog/src/fmt.zig:12)
==1==    by 0x101BE54: run__func_23 (modules/aeadframe/src/ctgrind_harness.zig:62)
==1==    by 0x101BE54: main (modules/aeadframe/src/ctgrind_harness.zig:80)
EOF
    st_case "I2 0.17 module frame with a path wins" in 0 <<'EOF'
==1== Conditional jump or move depends on uninitialised value(s)
==1==    at 0x101C9B0: unpadIso7816 (modules/aescbc/src/root.zig:732)
==1==    by 0x101C9B0: main (modules/aescbc/src/ctgrind_harness.zig:147)
==1==    by 0x101C9B0: callMain (std/start.zig:789)
EOF
    if [[ $ST_FAIL -ne 0 ]]; then
        echo "ctgrind: the context classifier failed its own test ($ST_FAIL of $ST_CASES cases)." >&2
        echo "     Every count below would be produced by a rule that no longer does what the header says." >&2
        echo "     Fix classify_contexts — the cases are copies of real memcheck output, not expectations to edit." >&2
        return 1
    fi
    [[ $ST_VERBOSE -eq 1 ]] && echo "ctgrind classifier self-test: $ST_CASES cases, all as documented"
    return 0
}

# ── arguments ──────────────────────────────────────────────────────────────
SHOW_STACKS=0
DO_CHECK=0
DO_SELF_TEST=0
PATTERN_OVERRIDE=""
DO_UPDATE_DIGESTS=0
DO_VERIFY_DIGESTS=0
DO_UPDATE_OUTPUTS=0
# One memcheck process pins one core and cannot use a second, so the default is
# every core. Lower it with -j when you want the machine back, or when comparing
# the `secs` column against an earlier run made at a different width.
JOBS="$(nproc 2>/dev/null || echo 1)"
MODULES=()
while [[ $# -gt 0 ]]; do
    case "$1" in
        --stacks) SHOW_STACKS=1; shift ;;
        # The classifier's own test, without valgrind and without a build. It
        # also runs before every measurement; this is how to run ONLY it.
        --self-test) DO_SELF_TEST=1; ST_VERBOSE=1; shift ;;
        -j|--jobs) JOBS="${2:?-j needs a job count}"; shift 2 ;;
        --check) DO_CHECK=1; shift ;;
        # Rewrites ctgrind-expected.tsv's source-digest column WITHOUT running
        # anything. Deliberately separate from --check: re-pinning is the act
        # of saying "I re-read these contexts and they are still the documented
        # ones", so it must be typed on purpose and land in a diff, never be a
        # side effect of a green run.
        --update-digests) DO_UPDATE_DIGESTS=1; shift ;;
        # Only the source-pin half of --check, no build and no valgrind (~1 s).
        --verify-digests) DO_VERIFY_DIGESTS=1; shift ;;
        # The output pin's counterpart. Unlike --update-digests this RUNS the
        # measurement, because the value can only come from a run. Same reason
        # for being a separate verb: re-pinning says "I looked at what the
        # harness printed and it is right", and that must be typed on purpose.
        --update-outputs) DO_CHECK=1; DO_UPDATE_OUTPUTS=1; shift ;;
        --pattern) PATTERN_OVERRIDE="${2:?--pattern needs a regex}"; shift 2 ;;
        -h|--help) sed -n '2,18p' "${BASH_SOURCE[0]}"; exit 0 ;;
        -*) echo "ctgrind: unknown flag $1" >&2; exit 2 ;;
        *) MODULES+=("$1"); shift ;;
    esac
done
src_digest() {
    local module="$1" pattern="$2"
    local dir="$REPO_ROOT/modules/$module/src"
    [[ -d "$dir" ]] || { echo "NO-SRC"; return; }
    # `pattern` is a regex over basenames with `[.]` escapes: turn it back into
    # a plain alternation and take each name that exists in the module.
    # ⛔ Strip a trailing line guard (`root[.]zig:[1-9]`) first. Measured
    # 2026-09-09: without it the guard silently turned the SOURCE PIN OFF --
    # bolt3's shachain rows carried NO-OWN-SRC. The trailing line guard must be
    # stripped, or the pin is silently disabled for exactly the rows careful
    # enough to carry one.
    local names; names="$(printf '%s' "$pattern" | sed 's/\[\.\]/./g' | tr '|' '\n' | sed 's/:\[[0-9-]*\][*+]*$//;s/:[0-9]*$//')"
    local files=()
    local n
    while IFS= read -r n; do
        [[ -n "$n" && -f "$dir/$n" ]] && files+=("$dir/$n")
    done <<<"$names"
    if [[ ${#files[@]} -eq 0 ]]; then echo "NO-OWN-SRC"; return; fi
    printf '%s\n' "${files[@]}" | LC_ALL=C sort | xargs cat | sha256sum | cut -c1-16
}

# The source pin is the one part of --check that needs neither a build nor
# valgrind, and it is the part that goes red most often: any edit to a pinned
# file -- a test-only one included -- fails the full CI's ctgrind lane (tag CI
# 43023357233, tlsserver, 2026-11-11; 38 re-pin commits 10-01..11-11). So it
# runs alone in checks-fast, where the miss costs seconds instead of a tag.
# The counts are not checked here: only a measurement can check those.
if [[ "$DO_VERIFY_DIGESTS" == "1" ]]; then
    vfail=0; vrows=0
    while IFS=$'\t' read -r m mo t _ _ esrc _; do
        [[ "$m" =~ ^# || -z "$m" ]] && continue
        vrows=$((vrows + 1))
        actual="$(src_digest "$m" "${PATTERN[$m/$t]:-}")"
        if [[ "$actual" != "${esrc:-}" ]]; then
            echo "FAIL $m/$mo/$t: the sources this row counts changed (digest $actual, pinned ${esrc:-none})." >&2
            vfail=1
        fi
    done <"$EXPECTED_FILE"
    if (( vfail )); then
        echo "ctgrind --verify-digests: stale source pin(s). Re-read the contexts (or re-pin from a full-CI ctgrind run whose counts did not move), then --update-digests <module>." >&2
        exit 1
    fi
    echo "ctgrind --verify-digests: $vrows row(s), every source pin current"
    exit 0
fi
if [[ "$DO_UPDATE_DIGESTS" == "1" ]]; then
    # Modules named on the command line limit the re-pin to their rows; every
    # other row keeps its digest. ⛔ Until 2026-10-02 the names were ignored
    # here: `--update-digests bulletproofs` rewrote the digests of five other
    # modules whose contexts nobody had re-read -- exactly the act this verb
    # exists to make deliberate.
    declare -A UPDATE_ONLY=()
    for m in "${MODULES[@]}"; do UPDATE_ONLY["$m"]=1; done
    tmp="$(mktemp)"
    while IFS= read -r ln; do
        if [[ "$ln" =~ ^# || -z "$ln" ]]; then printf '%s\n' "$ln" >>"$tmp"; continue; fi
        if (( ${#UPDATE_ONLY[@]} )); then
            IFS=$'\t' read -r m _ <<<"$ln"
            if [[ -z "${UPDATE_ONLY[$m]:-}" ]]; then printf '%s\n' "$ln" >>"$tmp"; continue; fi
        fi
        # ⛔ THE SEVENTH COLUMN IS CARRIED THROUGH, and it was not until
        # 2026-09-08. This rewriter was written when the row had six fields;
        # the output pin was added the same day and this loop was not updated,
        # so it printed six and silently TRUNCATED every row's `out_sha`.
        # Measured when it happened: one `--update-digests` blanked the output
        # pin of 20 of the 24 rows, and the only reason it was caught is that
        # `--check` refuses an empty pin instead of treating it as "not pinned
        # yet". A re-pin of one column must not destroy the other.
        # The optional EIGHTH column (per-CPU variant options, 2026-11-18) is
        # carried through the same way.
        IFS=$'\t' read -r m mo t tm inf _ eout eextra <<<"$ln"
        printf '%s\t%s\t%s\t%s\t%s\t%s\t%s%s\n' "$m" "$mo" "$t" "$tm" "$inf" \
            "$(src_digest "$m" "${PATTERN[$m/$t]:-}")" "$eout" "${eextra:+$'\t'$eextra}" >>"$tmp"
    done <"$EXPECTED_FILE"
    mv "$tmp" "$EXPECTED_FILE"
    echo "ctgrind: source digests rewritten in $EXPECTED_FILE"
    exit 0
fi

# Whether a SUBSET was named on the command line. `--check` needs the
# distinction: an expected row with no measurement is legitimate when the caller
# asked for other modules, and is a FAILURE otherwise -- see the accounting loop.
SUBSET_REQUESTED=0
if [[ ${#MODULES[@]} -eq 0 ]]; then MODULES=("${ALL_MODULES[@]}"); else SUBSET_REQUESTED=1; fi
# ALL_MODULES is derived from the tree now, so a harness added without a recipe
# here shows up on its own -- and would otherwise be "measured" with no targets,
# i.e. silently not measured at all. Both the named and the default (= every
# harness) case go through this, and the two messages are different questions:
# a name that has no harness is a typo, a harness that has no recipe is a gap.
for m in "${MODULES[@]}"; do
    if [[ ! -f "$REPO_ROOT/modules/$m/src/ctgrind_harness.zig" ]]; then
        echo "ctgrind: no harness for module '$m' (expected modules/$m/src/ctgrind_harness.zig)" >&2
        exit 2
    fi
    [[ -n "${TARGETS[$m]:-}" ]] || { echo "ctgrind: modules/$m/src/ctgrind_harness.zig exists but ctgrind.sh has no TARGETS entry for it — add one (plus MODES/PATTERN/WITNESS) or the harness is never driven" >&2; exit 2; }
    [[ -n "${MODES[$m]:-}" ]] || { echo "ctgrind: modules/$m/src/ctgrind_harness.zig exists but ctgrind.sh has no MODES entry for it" >&2; exit 2; }
done

# ⛔⛔ The recipe is FOUR arrays and this loop used to check two of them. A key
# present in TARGETS but missing from LABEL does not fail here: it fails at
# `lbl="${LABEL[$key]}"` inside the MEASUREMENT loop, under `set -u`, AFTER the
# builds, and only for the modules the caller happened to name. Measured
# 2026-09-09: commit c2eee166 pasted 41 LABEL entries into the PATTERN literal
# instead of the LABEL one, so 12 of the 28 modules the campaign called closed
# could not be measured AT ALL, and the failure looked like a crash rather than
# a recipe gap. Check every arm of the recipe, before anything is built.
for m in "${MODULES[@]}"; do
    for t in ${TARGETS[$m]}; do
        [[ -n "${PATTERN[$m/$t]:-}" ]] || { echo "ctgrind: TARGETS lists '$t' for module '$m' but there is no PATTERN[$m/$t] — every target needs the file regex its contexts are attributed by" >&2; exit 2; }
        [[ -n "${LABEL[$m/$t]:-}" ]]   || { echo "ctgrind: TARGETS lists '$t' for module '$m' but there is no LABEL[$m/$t] — every target needs the one-line description the table prints" >&2; exit 2; }
    done
done

# The other half of that same accident, and the half that is genuinely invisible:
# PATTERN came out CORRECT only because the real regex for each stray key was
# assigned later in the same literal and overwrote the label. Had the paste
# landed after instead of before, PATTERN would hold a prose description, every
# `in-file` count would be 0, and the run would report a clean module rather than
# fail. A silently wrong measurement is worse than a crash, so the duplicate is
# an error in its own right — the losing assignment is always a mistake.
dupes="$(awk '
    match($0, /^declare -A (TARGETS|MODES|PATTERN|LABEL)=\(/) { arr = $3; sub(/=\(.*/, "", arr); next }
    arr != "" && /^\)/ { arr = ""; next }
    arr != "" && match($0, /^[[:space:]]*\[[^]]+\]=/) {
        k = substr($0, RSTART, RLENGTH)
        sub(/^[[:space:]]*\[/, "", k); sub(/\]=$/, "", k)
        if ((arr, k) in seen)
            printf "  %s[%s]: line %d is overwritten by line %d\n", arr, k, seen[arr, k], NR
        else seen[arr, k] = NR
    }
' "${BASH_SOURCE[0]}")"
if [[ -n "$dupes" ]]; then
    echo "ctgrind: the same key is assigned twice in one recipe array — the LATER assignment wins and the earlier is lost:" >&2
    echo "$dupes" >&2
    echo "     This is what a LABEL pasted into the PATTERN block looks like from the inside. Delete the wrong one," >&2
    echo "     and check whether the array it was MEANT for is now missing that key." >&2
    exit 2
fi

[[ "$JOBS" =~ ^[1-9][0-9]*$ ]] || { echo "ctgrind: -j needs a positive integer, got '$JOBS'" >&2; exit 2; }

# ⛔ Before anything is built or measured: if the classifier no longer does
# what this file says it does, every row below is a number about nothing.
ctgrind_self_test || exit 2
[[ $DO_SELF_TEST -eq 1 ]] && exit 0

if ! command -v valgrind >/dev/null 2>&1; then
    echo "ctgrind: valgrind not found on PATH — install it or run this on a host that has it (no auto-install)." >&2
    exit 2
fi

# Off tmpfs: this is the install prefix for every (mode, -fvalgrind) build combo,
# which is large, and /tmp is RAM here. `.zig-cache` is the repo's scratch.
mkdir -p .zig-cache
WORKDIR="$(mktemp -d "$PWD/.zig-cache/ctgrind.XXXXXX")"
trap 'rm -rf "$WORKDIR"' EXIT

# ── build ──────────────────────────────────────────────────────────────────
# One build per (mode, -fvalgrind) pair, covering the requested modules that
# are MEASURED in that mode -- see modes_modflags.

needed_modes() {
    local out=()
    for m in "${MODULES[@]}"; do
        for mode in ${MODES[$m]}; do
            local seen=0
            for o in ${out[@]+"${out[@]}"}; do [[ "$o" == "$mode" ]] && seen=1; done
            [[ $seen -eq 0 ]] && out+=("$mode")
        done
    done
    printf '%s\n' ${out[@]+"${out[@]}"}
}

# ⚠ A FIXED CPU MODEL, not `native` (2026-09-18). Every pin in
# ctgrind-expected.tsv was measured on a Skylake-class host, and the counts are
# a property of the generated code, so a different `native` is a different
# binary and a different count. Worse: GitHub's amd64 pool has AVX-512
# machines (emeraldrapids, znver4), `native` codegen there emits AVX-512, and
# valgrind cannot execute it -- the first full CI run of this lane died with
# "Illegal instruction" in 497 rows. `skylake` has the aes/pclmul/adx/bmi2
# paths the harnesses measure (k256/montint asm, AES-NI) and runs under
# valgrind on every host in that pool. Override only to re-pin on purpose.
CTGRIND_CPU="${CTGRIND_CPU:-skylake}"

# `-Dctgrind-module=` for each requested module that MODES measures in $1.
# ⚠ Per mode, not every module in every mode (2026-09-18): 44 modules measure
# in ReleaseFast and ONE also in ReleaseSafe, and building the ReleaseSafe
# pair for all 44 was half of the CI lane's ~31 minutes of compiling -- binaries
# the run pool never executes, since it only runs (module, mode) from MODES.
modes_modflags() {
    local mode="$1" m md
    MODFLAGS=()
    for m in "${MODULES[@]}"; do
        for md in ${MODES[$m]}; do
            if [[ "$md" == "$mode" ]]; then MODFLAGS+=("-Dctgrind-module=$m"); fi
        done
    done
    return 0
}

# Extra zig arguments for every harness build -- a consumer build option
# (CONVENTIONS 4.2) measured once, e.g.
#     CTGRIND_ZIG_ARGS="-Dprofile=small" scripts/checks/ctgrind.sh ct25519
# The expected table pins the DEFAULT build; do not combine with --check.
read -ra CTGRIND_EXTRA <<< "${CTGRIND_ZIG_ARGS:-}"
mapfile -t BUILD_MODES < <(needed_modes)
for mode in "${BUILD_MODES[@]}"; do
    modes_modflags "$mode"
    for vg in true false; do
        echo "Building ctgrind harnesses ($mode, -fvalgrind=$vg, ${#MODFLAGS[@]} module(s))..." >&2
        scripts/lib/capped zig build ctgrind \
            "-Doptimize=$mode" "-Dctgrind-valgrind=$vg" "-Dcpu=$CTGRIND_CPU" \
            "${MODFLAGS[@]}" "${CTGRIND_EXTRA[@]}" -p "$WORKDIR/$mode-$vg" >&2
    done
done

# memcheck stops printing new contexts once it hits its limit and says so.
# Past that point the printed blocks no longer account for the reported
# context total, so the accounting assertion is skipped for such a log —
# explicitly, and only here.
#
# The marker is the "I'm not reporting any more" sentence, NOT "More than N
# errors detected": memcheck prints the latter at 100 errors and keeps
# reporting (in less detail), and matching it would switch the accounting
# assertion off for every noisy row — measured on chachapoly's ReleaseSafe and
# Debug positive controls, which say it at 214 and 285 contexts and whose
# buckets in fact account for every one.
log_hit_error_limit() {
    grep -qF "I'm not reporting any more" "$1"
}

# Runs one (module, mode, valgrind-switch, target, taint) combination under
# memcheck and prints
# "total|in_target|witness|unattributed|accounted|exit_code|logpath",
# where `accounted` is 1 when in+witness+unattr equals valgrind's own context
# total (0 = the classifier lost a block, or memcheck hit its report limit).
run_one() {
    local module="$1" mode="$2" vg="$3" target="$4" taint="$5" file_pattern="$6"
    local bin="$WORKDIR/$mode-$vg/ctgrind/ctgrind-$module"
    local log="$WORKDIR/log_${module}_${mode}_${vg}_${target}_${taint}.txt"
    # Wall time per run, so "how long does this take" stops being a guess and
    # becomes a column. `EPOCHREALTIME` is seconds.microseconds, and its decimal
    # separator is the LOCALE'S -- a comma under cs_CZ -- so the class match
    # `[.,]` is required, not defensive: `${EPOCHREALTIME/./}` silently yields a
    # string with a comma in it here, and the subtraction below then errors.
    local t0="${EPOCHREALTIME/[.,]/}"
    set +e
    # ⚠ `--max-stackframe` is NOT decoration. `std.Io.Threaded`'s stack
    # footprint exceeds memcheck's default 2 MB heuristic, and past it memcheck
    # prints "client switching stacks?" and then floods with bogus
    # "Invalid read/write" errors -- ~7000 of them on every `tfhe` row, drowning
    # the real signal. Found 2026-09-09 by tfhe's harness author, who had to
    # diagnose it before any of that module's numbers meant anything. Raising a
    # heuristic threshold cannot hide a real error, so it is set globally.
    valgrind --tool=memcheck --error-exitcode=99 --num-callers=20 \
        --max-stackframe=16777216 \
        "$bin" "$target" "$taint" >"$log" 2>&1
    local rc=$?
    set -e
    local ms=$(( ( ${EPOCHREALTIME/[.,]/} - t0 ) / 1000 ))
    local total
    total=$(grep -oE 'errors from [0-9]+ contexts' "$log" | grep -oE '[0-9]+' | head -1 || true)
    total="${total:-0}"
    local in_target witness unattr accounted
    in_target=$(classify_contexts "$log" "$file_pattern" count-in)
    witness=$(classify_contexts "$log" "$file_pattern" count-witness)
    unattr=$(classify_contexts "$log" "$file_pattern" count-unattr)
    if log_hit_error_limit "$log"; then
        accounted=2 # not assertable: memcheck stopped printing
    elif [[ $((in_target + witness + unattr)) -eq "$total" ]]; then
        accounted=1
    else
        accounted=0
    fi
    echo "${total}|${in_target}|${witness}|${unattr}|${accounted}|${rc}|${log}|${ms}"
}

# Milliseconds as `12.3s`, wide enough to read down a column.
fmt_secs() { printf '%d.%01ds' "$(( $1 / 1000 ))" "$(( ($1 % 1000) / 100 ))"; }

ACTUAL="$WORKDIR/actual.tsv"
: >"$ACTUAL"

# ── the job list ───────────────────────────────────────────────────────────
# Enumerated FIRST, then run by a pool, then replayed in this order. The order
# is what makes the table and `actual.tsv` diffable between runs; a pool that
# printed as results arrived would reorder rows by how fast each one happened to
# be, and every run would differ from the last for no reason anybody could see.
#
# ⭐ Running these concurrently cannot change any NUMBER. memcheck's contexts are
# a property of the instruction stream, not of wall time, and each run is its own
# process with its own log path. What contention does change is the `secs` column
# -- so it is comparable across rows of ONE run, and across runs only at the same
# job count, which is why the count is printed in the summary below.
declare -a J_M=() J_MODE=() J_TARGET=() J_VG=() J_TAINT=() J_NOTE=() J_PAT=() J_LBL=()
for m in "${MODULES[@]}"; do
    for mode in ${MODES[$m]}; do
        for target in ${TARGETS[$m]}; do
            key="$m/$target"
            [[ " ${TARGET_MODES[$key]:-${MODES[$m]}} " == *" $mode "* ]] || continue
            pat="${PATTERN_OVERRIDE:-${PATTERN[$key]}}"
            lbl="${LABEL[$key]}"
            [[ -n "$PATTERN_OVERRIDE" ]] && lbl="(--pattern)"
            for combo in "true yes " "true no control" "false yes trap"; do
                read -r vg taint note <<<"$combo"
                J_M+=("$m");     J_MODE+=("$mode"); J_TARGET+=("$target")
                J_VG+=("$vg");   J_TAINT+=("$taint"); J_NOTE+=("$note")
                J_PAT+=("$pat"); J_LBL+=("$lbl")
            done
        done
    done
done
NJOBS=${#J_M[@]}

# ── the pool ───────────────────────────────────────────────────────────────
# valgrind serialises the threads INSIDE one process, so there is no such thing
# as making a single run use more than one core: the only parallelism available
# is more processes. Peak RSS is ~45 MB per memcheck run here (measured on
# tlock), so the bound is cores, not memory.
echo "Measuring $NJOBS runs across $JOBS parallel valgrind processes..." >&2
wall0="${EPOCHREALTIME/[.,]/}"
running=0
for ((i = 0; i < NJOBS; i++)); do
    while (( running >= JOBS )); do
        wait -n || true
        running=$(( running - 1 ))
    done
    ( run_one "${J_M[i]}" "${J_MODE[i]}" "${J_VG[i]}" "${J_TARGET[i]}" \
              "${J_TAINT[i]}" "${J_PAT[i]}" >"$WORKDIR/res_$i" ) &
    running=$(( running + 1 ))
done
wait
wall_ms=$(( ( ${EPOCHREALTIME/[.,]/} - wall0 ) / 1000 ))

# ── replay, in job order ───────────────────────────────────────────────────
printf '%-11s %-11s %-11s %-8s %-10s %-16s %8s %8s %8s %7s %5s %8s %s\n' \
    "module" "build" "-fvalgrind" "tainted" "target" "in" "total" "in-file" "witness" "unattr" "exit" "secs" "note"
printf '%s\n' "------------------------------------------------------------------------------------------------------------------------"

declare -A MODULE_MS=()
cpu_ms=0
for ((i = 0; i < NJOBS; i++)); do
    # A pool member that died without writing its line is not a row we can
    # invent: say which job, and fail the run.
    if [[ ! -s "$WORKDIR/res_$i" ]]; then
        echo "ctgrind: job $i (${J_M[i]}/${J_MODE[i]}/${J_TARGET[i]} taint=${J_TAINT[i]} -fvalgrind=${J_VG[i]}) produced no result — the worker died before reporting" >&2
        exit 2
    fi
    IFS='|' read -r total in_file witness unattr accounted rc log ms <"$WORKDIR/res_$i"
    rownote="${J_NOTE[i]}"
    [[ "$accounted" == "0" ]] && rownote="$rownote UNACCOUNTED"
    [[ "$accounted" == "2" ]] && rownote="$rownote error-limit"
    printf '%-11s %-11s %-11s %-8s %-10s %-16s %8s %8s %8s %7s %5s %8s %s\n' \
        "${J_M[i]}" "${J_MODE[i]}" "${J_VG[i]}" "${J_TAINT[i]}" "${J_TARGET[i]}" "${J_LBL[i]}" \
        "$total" "$in_file" "$witness" "$unattr" "$rc" "$(fmt_secs "$ms")" "$rownote"
    printf '%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\n' \
        "${J_M[i]}" "${J_MODE[i]}" "${J_VG[i]}" "${J_TAINT[i]}" "${J_TARGET[i]}" \
        "$total" "$in_file" "$witness" "$unattr" "$accounted" "$rc" "$log" "${J_PAT[i]}" "$ms" >>"$ACTUAL"
    MODULE_MS["${J_M[i]}"]=$(( ${MODULE_MS["${J_M[i]}"]:-0} + ms ))
    cpu_ms=$(( cpu_ms + ms ))
    if [[ $SHOW_STACKS -eq 1 ]]; then
        echo "----- ${J_M[i]} ${J_MODE[i]} -fvalgrind=${J_VG[i]} taint=${J_TAINT[i]} target=${J_TARGET[i]} -----"
        cat "$log"
        echo "----- end -----"
    fi
done

# ── time, recorded ─────────────────────────────────────────────────────────
# Per module, most expensive first: this is the number that answers "can I wait
# for this?", and without it the only way to find the slow module is to sit
# through the run once.
echo
echo "Time by module (measurement only; the builds above are not counted):"
# ⚠ Sort on the raw millisecond integer, never on the formatted `12.3s`: under
# cs_CZ the decimal separator is a comma, so `sort -n` reads "12.3s" as 12 and
# ties every row that shares a whole second. Same trap as `du | sort -h` there.
for m in "${!MODULE_MS[@]}"; do printf '%s\t%s\n' "${MODULE_MS[$m]}" "$m"; done \
    | sort -rn | while IFS=$'\t' read -r ms_m name; do printf '%12s %s\n' "$(fmt_secs "$ms_m")" "$name"; done
printf 'TOTAL %s wall across %s job(s), %s of memcheck CPU time, %s runs\n' \
    "$(fmt_secs "$wall_ms")" "$JOBS" "$(fmt_secs "$cpu_ms")" "$NJOBS"
echo

[[ $DO_CHECK -eq 0 ]] && exit 0

# ── --check ────────────────────────────────────────────────────────────────
# Deliberately NOT a diff of exact totals. The `total` column includes the
# harness's own non-constant-time formatter and whatever std internals it
# reaches, so it moves with a zig or valgrind upgrade for reasons that say
# nothing about the module — and a check that goes red for the wrong reason
# gets muted, which is worse than no check. What is asserted is exactly what
# the claims rest on:
#
#   * every UNTAINTED control row is 0            (counts are taint-caused)
#   * every no-`-fvalgrind` trap row is 0         (the switch really is load-bearing)
#   * the claim row's in-file count EQUALS the expected value (0 for a module
#     claiming no secret-dependent branch; a stated small number where the
#     module documents which validations it keeps)
#   * the claim row's total is at least `total_min` (>0 wherever a propagation
#     witness is required, so a zero cannot mean "the taint never arrived")
#   * EVERY row — claim, control and trap alike — reports 0 UNATTRIBUTED
#     contexts, and its buckets account for valgrind's own context total.
#     Unconditional and not expressible in ctgrind-expected.tsv on purpose:
#     this is the rule that makes the in-file numbers mean anything, so it
#     must not be something a module can record its way out of.


# ── output pin ──────────────────────────────────────────────────────────────
#
# ⛔ WHY. The ct25519 audit (C1) mutated the HARNESS, not the module: the
# `.ct25519` branch stopped calling `mulRistrettoBase` and assigned the secret
# straight to the output. The table came out byte-identical to the baseline —
# `total 2 / in-file 0 / witness 2 / unattr 0` — and `--check` was GREEN. Every
# row whose claim is "in-file 0" has that hole, because a harness that never
# reaches the module also produces zero in-file contexts. That is 8 rows across
# 6 modules today.
#
# The counts cannot close it: "the module was not called" and "the module has no
# secret-dependent branch" are the same measurement. What separates them is the
# VALUE the harness prints, which every harness already does (`pk=`, `sig=`,
# `x=`, `create[N]=`, `cmov=`, …) — no harness needed changing, only pinning.
#
# Metadata lines are excluded by requiring a long hex value: `valgrind_support=`
# is not hex, and `L=32` / `lanes=4` are far too short to be a curve point or a
# tag. The threshold is 32 hex digits = 16 bytes, below any output here.
# ⛔⛔ The 32-digit floor is a HEURISTIC, and 9 rows across sphinx, fss, bfv and
# tfhe fall through it: their outputs are genuinely narrow (fss's DPF share is a
# 32-bit group element, printed `share=3b8a3efc`) or not hex at all (bfv prints
# limb arrays with `{any}`, i.e. decimal). Those rows had NO output pin, which is
# exactly the hole this section opens by describing — and two of them, tfhe's
# `keygen` and `encrypt`, claim ZERO in-file contexts, the shape that cannot tell
# "no leak" from "never called" without one.
#
# Lowering the floor is not the fix: at 8 digits a public `payload_len=12345678`
# is indistinguishable from a hex value, so the pin would sometimes bind to a
# number that has nothing to do with the secret. Instead a harness can NAME its
# pinnable value — `ctgrind_result=<hex>` — and that name is then unambiguous at
# any width. The 32-digit heuristic stays as the fallback so the 96 rows already
# pinned by it keep their digests and need no re-measurement.
out_digest() {
    local log="$1"
    [[ -f "$log" ]] || { echo "NO-LOG"; return; }
    local vals clean
    # ⛔ The log is not only the harness's output: memcheck writes its reports
    # to the same stream, and it does so WHILE a print is in flight. Measured
    # 2026-09-16 on tlock/fp12pow: valgrind's block landed INSIDE the `ct=`
    # line (`Writer.printHex` -> `ctgrind_harness.zig:281`), so a 256-digit
    # value arrived as a head, the report, then the tail on its own line. The
    # unanchored fallback below matched the HEAD and hashed that, and the row
    # failed as "the harness's printed result changed" while the value was
    # bit-identical -- the worst failure this pin has, because it accuses the
    # module of a change the module did not make. Deterministic, not flaky:
    # three runs produced the same wrong digest. Reconstruct before matching.
    #
    # The continuation rule is a heuristic: a line of bare hex digits directly
    # after a `name=` line is treated as the rest of that value. A harness that
    # deliberately prints a bare hex line would be glued onto the value above
    # it -- none does today, and such a line cannot be pinned on its own anyway
    # (both patterns require the `name=`), so the trade is a wrong digest for
    # an unpinnable line against a wrong digest for every torn one.
    # ⛔ DELETE valgrind's own lines, do not blank them. Measured 2026-09-16:
    # blanking left an empty line between the value's head and its tail, and an
    # empty line matches neither rule below, so the flush rule fired and the
    # tail arrived with nothing to attach to -- the reconstruction silently did
    # nothing and the row still failed on the truncated head.
    clean="$(sed -E '/^==[0-9]+==/d; s/==[0-9]+==.*$//' "$log" | awk '
        /^[A-Za-z_][A-Za-z0-9_]*(\[[0-9]+\])?=/ { if (buf != "") print buf; buf = $0; next }
        /^[0-9a-f]+$/ && buf != ""               { buf = buf $0; next }
                                                 { if (buf != "") { print buf; buf = "" } print }
        END                                      { if (buf != "") print buf }
    ')"
    # Preferred: the value the harness declared as its result. 8 hex digits = 4
    # bytes, which is the narrowest real output here (fss's share).
    vals="$(printf '%s\n' "$clean" | grep -aoE 'ctgrind_result(\[[0-9]+\])?=[0-9a-f]{8,}' || true)"
    if [[ -z "$vals" ]]; then
        # Fallback, unanchored on purpose: k256's ecdsa target prints three
        # values on ONE line (`r={x} s={x} recid={d}`), and an anchored match
        # silently found nothing there — the pin reported NO-OUTPUT, which is
        # the right failure but the wrong reason. `recid=3` and `L=32` stay
        # excluded by the 32-digit floor, `valgrind_support=true` is not hex.
        vals="$(printf '%s\n' "$clean" | grep -aoE '[A-Za-z_][A-Za-z0-9_]*(\[[0-9]+\])?=[0-9a-f]{32,}' || true)"
    fi
    if [[ -z "$vals" ]]; then echo "NO-OUTPUT"; return; fi
    printf '%s\n' "$vals" | sha256sum | cut -c1-16
}

# ── source pin ──────────────────────────────────────────────────────────────
#
# ⛔ WHY THIS EXISTS, and why the obvious fix does not. The 2026-09-01 k256
# audit (G1) showed the in-file COUNT cannot see a leak that REPLACES an
# expected one: substituting `ecdsa_recover.zig:136`'s `s.isZero()` guard with
# a loop whose trip count is `privkey[31] & 7` leaks 3 key bits per signature
# and reports `total 15 / in-file 10 / witness 5 / unattr 0` — the baseline,
# exactly. The audit proposed pinning the LOCATIONS instead, one `file:line`
# set per row.
#
# Measured 2026-09-08 before building that: it would not work either. The
# substitution edits the line IN PLACE, so the file's numbering is unchanged
# and the stack line set is identical. Nor does the error COUNT help — both
# runs report `139 errors from 15 contexts`. The two memcheck logs are
# byte-identical apart from the pid. Nothing derived from the measurement can
# separate them, because memcheck's taint is binary and both branches are on
# key-derived values.
#
# So the pin has to be on the ARTEFACT instead: the digest of the sources whose
# contexts a row counts. Editing any of them turns the row red until someone
# re-measures and re-justifies. That is coarse — a comment change trips it —
# and coarse is the point: "the code that was analysed is the code that ships"
# is the property the counts silently assumed and never checked.
#
# Only the MODULE'S OWN files are hashed. A pattern may also name std files
# (`ct25519/std`, `chachapoly/aead`), which live outside the tree and move with
# the toolchain; the count bounds already carry those.
# src_digest() is defined once, above the argument handling: --update-digests
# and --verify-digests use it without building or measuring anything.

# ── per-CPU variant rows (2026-11-18) ───────────────────────────────────────
# A row whose optional EIGHTH column carries `cpu=<model>` applies only to a run
# with that CTGRIND_CPU, and on such a run it REPLACES the plain row of the same
# (module, mode, target). A native (skylake) run ignores every `cpu=` row; a
# portable run falls back to the plain row wherever no variant exists. Why it
# exists: `-mcpu=x86_64` changes the generated code (std's soft AES instead of
# AES-NI, std's X25519 instead of the MULX ladder, cmov vs branch everywhere),
# and the table has one count per row. The same column may pin the untainted
# control and the no-`-fvalgrind` trap (`control=N trap=N`) where std code the
# module cannot change reports contexts WITHOUT a taint (std's bitsliced soft
# AES pads a partial batch with `undefined` lanes and memcheck carries that
# into the real ones). Unattributed contexts stay unconditional: no option
# exists for them. Format and every variant's cause: ctgrind-expected.tsv header.
row_opt() {  # row_opt "<8th column>" <key> -> value or empty
    local kv
    for kv in $1; do
        if [[ "$kv" == "$2="* ]]; then printf '%s' "${kv#*=}"; return 0; fi
    done
    return 0
}
declare -A VARIANT=() CTRL_EXP=() TRAP_EXP=()
while IFS=$'\t' read -r vm vmo vt _ _ _ _ vextra; do
    [[ "$vm" =~ ^# || -z "$vm" ]] && continue
    [[ "$(row_opt "${vextra:-}" cpu)" == "$CTGRIND_CPU" ]] || continue
    VARIANT["$vm/$vmo/$vt"]=1
    CTRL_EXP["$vm/$vmo/$vt"]="$(row_opt "$vextra" control)"
    TRAP_EXP["$vm/$vmo/$vt"]="$(row_opt "$vextra" trap)"
done <"$EXPECTED_FILE"

echo
fail=0
declare -A NEW_OUT=()
while IFS=$'\t' read -r em emode etarget etotal_min ein_file esrc eout eextra; do
    [[ "$em" =~ ^# ]] && continue
    [[ -z "$em" ]] && continue
    ecpu="$(row_opt "${eextra:-}" cpu)"
    if [[ -n "$ecpu" ]]; then
        [[ "$ecpu" == "$CTGRIND_CPU" ]] || continue
    elif [[ -n "${VARIANT[$em/$emode/$etarget]:-}" ]]; then
        continue
    fi
    line=$(awk -F'\t' -v m="$em" -v mo="$emode" -v t="$etarget" \
        '$1==m && $2==mo && $3=="true" && $4=="yes" && $5==t { print }' "$ACTUAL")
    if [[ -z "$line" ]]; then
        # ⛔ AN EXPECTED ROW THAT WAS NOT MEASURED IS A FAILURE, unless the
        # caller asked for other modules. Until 2026-09-08 this was an
        # unconditional `continue`, and the hole it left is the one this whole
        # gate exists to close: `ALL_MODULES` is derived from the tree
        # (`module-graph` column 5, whose source is the harness file existing),
        # so DELETING or renaming `modules/<m>/src/ctgrind_harness.zig` drops
        # the module out of the run, every one of its expected rows is skipped,
        # and `--check` prints OK. Measured by hiding `ecvrf`'s harness: 7
        # modules measured instead of 8, `ecvrf` absent from the table, exit 0.
        # A module's constant-time claim stopped being verified and nothing
        # said so — the same shape as a gate that scans nothing and passes.
        local_wanted=0
        for _wm in "${MODULES[@]}"; do [[ "$_wm" == "$em" ]] && local_wanted=1; done
        if [[ $SUBSET_REQUESTED -eq 1 && $local_wanted -eq 0 ]]; then
            continue
        fi
        echo "FAIL $em/$emode/$etarget: this row is pinned in ctgrind-expected.tsv but was NEVER MEASURED. Either modules/$em/src/ctgrind_harness.zig is gone (so module-graph no longer reports the module) or ctgrind.sh has no TARGETS/MODES entry for this row. A pinned claim nobody measures is worse than no claim: remove the row on purpose, or restore the harness." >&2
        fail=1
        continue
    fi
    IFS=$'\t' read -r _ _ _ _ _ total in_file _ _ _ _ rowlog _ <<<"$line"
    # `N` pins an exact count; `>=N` / `<=N` pin only the direction. Exact is
    # for the numbers a SPEC.md states as a fact about the module (ed448's
    # three `Fe.invert` validations, and every claimed zero). A bound is for counts that a
    # compiler or std change legitimately moves — the ReleaseSafe/Debug
    # overflow-check floods, and std's own `rejectIdentity` context that
    # ct25519's negative control depends on merely EXISTING.
    case "$ein_file" in
        ">="*) if [[ "$in_file" -lt "${ein_file#>=}" ]]; then
                   echo "FAIL $em/$emode/$etarget: in-file contexts $in_file, expected $ein_file" >&2; fail=1
               fi ;;
        "<="*) if [[ "$in_file" -gt "${ein_file#<=}" ]]; then
                   echo "FAIL $em/$emode/$etarget: in-file contexts $in_file, expected $ein_file" >&2; fail=1
               fi ;;
        *) if [[ "$in_file" != "$ein_file" ]]; then
               echo "FAIL $em/$emode/$etarget: in-file contexts $in_file, expected $ein_file" >&2; fail=1
           fi ;;
    esac
    if [[ "$total" -lt "$etotal_min" ]]; then
        echo "FAIL $em/$emode/$etarget: total contexts $total < required minimum $etotal_min (propagation witness did not fire)" >&2
        fail=1
    fi
    # Source pin. Absent column = not yet pinned; say so rather than pass.
    if [[ -z "${esrc:-}" ]]; then
        echo "FAIL $em/$emode/$etarget: no source digest in ctgrind-expected.tsv — run --update-digests" >&2
        fail=1
    else
        actual_src="$(src_digest "$em" "${PATTERN[$em/$etarget]:-}")"
        # A row whose pattern names only std files has nothing of the module's
        # own to pin. Say it out loud on every run: a pin that matches because
        # both sides are the same placeholder is a gate that scans nothing, and
        # a gate that scans nothing also exits zero.
        if [[ "$actual_src" == "NO-OWN-SRC" || "$actual_src" == "NO-SRC" ]]; then
            echo "NOTE $em/$emode/$etarget: no source pin — the pattern names no file of this module (its counts are bounds only)."
        fi
        if [[ "$actual_src" != "$esrc" ]]; then
            echo "FAIL $em/$emode/$etarget: the sources this row counts changed (digest $actual_src, pinned $esrc)." >&2
            echo "     The counts above cannot see a leak that REPLACES an expected one — measured, see 'source pin' in this script." >&2
            echo "     Re-read the contexts, satisfy yourself they are still the documented ones, then --update-digests." >&2
            fail=1
        fi
    fi
    # Output pin — see "output pin" above. This is the check that separates
    # "the module has no secret-dependent branch" from "the harness never
    # called the module", which the context counts render identical.
    if [[ "$DO_UPDATE_OUTPUTS" == "1" ]]; then
        # ⛔ `NO-OUTPUT`/`NO-LOG` are the absence of a value, not a value. Storing
        # one pins a string the checker below rejects unconditionally, so the row
        # would carry a digest AND fail forever -- a pin that looks done and
        # measures nothing. Leave it unpinned instead: `PENDING` is the honest
        # record of "this harness printed nothing this pin can read", and it says
        # the work is outstanding rather than broken.
        new_out="$(out_digest "$rowlog")"
        if [[ "$new_out" == "NO-OUTPUT" || "$new_out" == "NO-LOG" ]]; then
            echo "SKIP $em/$emode/$etarget: not pinning an output digest — the harness printed no value this pin can read ($new_out). Print one as \`ctgrind_result={x}\` (8+ hex digits, derived from the secret); see out_digest." >&2
        elif [[ "$eout" == "RANDOMIZED" ]]; then
            # Declared unpinnable on purpose — do not silently replace the
            # declaration with a digest that will not hold on the next run.
            echo "SKIP $em/$emode/$etarget: row is declared RANDOMIZED; leaving it so." >&2
        else
            NEW_OUT["$em/$emode/$etarget/$ecpu"]="$new_out"
        fi
    elif [[ -z "${eout:-}" ]]; then
        echo "FAIL $em/$emode/$etarget: no output digest in ctgrind-expected.tsv — run --update-outputs" >&2
        fail=1
    else
        actual_out="$(out_digest "$rowlog")"
        # ⚠ `RANDOMIZED` is for an output that CANNOT repeat, not for one nobody
        # got round to pinning. bulletproofs' rangeproof is the case: `prove`
        # draws alpha, s_l/s_r, rho and tau1/tau2 from getrandom(2), because a
        # range proof that is not randomised is not a range proof. Its printed
        # fields therefore differ every run by design.
        #
        # The row keeps the HALF of the pin that still works: a value must still
        # be there. That is what separates "the module has no secret-dependent
        # branch" from "the harness never called it" — the equality check was
        # only ever how that was established. Deleting the row instead would
        # give up both halves.
        if [[ "$eout" == "RANDOMIZED" ]]; then
            if [[ "$actual_out" == "NO-OUTPUT" || "$actual_out" == "NO-LOG" ]]; then
                echo "FAIL $em/$emode/$etarget: declared RANDOMIZED, but the harness printed NO value at all ($actual_out) — a randomised output still has to exist, or nothing shows the module was reached." >&2
                fail=1
            else
                echo "NOTE $em/$emode/$etarget: output declared RANDOMIZED — presence checked, value not compared."
            fi
        elif [[ "$actual_out" == "NO-OUTPUT" || "$actual_out" == "NO-LOG" ]]; then
            echo "FAIL $em/$emode/$etarget: the harness printed no value this pin could read ($actual_out)." >&2
            echo "     A harness that prints nothing cannot show it reached the module; see 'output pin'." >&2
            fail=1
        elif [[ "$actual_out" != "$eout" ]]; then
            echo "FAIL $em/$emode/$etarget: the harness's printed result changed (digest $actual_out, pinned $eout)." >&2
            echo "     Either the module now computes something else, or the harness stopped reaching it — the" >&2
            echo "     context counts cannot tell those apart, which is why this pin exists." >&2
            fail=1
        fi
    fi
done <"$EXPECTED_FILE"

if [[ "$DO_UPDATE_OUTPUTS" == "1" ]]; then
    tmp="$(mktemp)"
    while IFS= read -r ln; do
        if [[ "$ln" =~ ^# || -z "$ln" ]]; then printf '%s\n' "$ln" >>"$tmp"; continue; fi
        IFS=$'\t' read -r m mo t tm inf sd od ox <<<"$ln"
        # Keyed by the row's own `cpu=` (empty for a plain row), so a portable
        # run re-pins the variant it measured and never the native row.
        nd="${NEW_OUT[$m/$mo/$t/$(row_opt "${ox:-}" cpu)]:-${od:-}}"
        printf '%s\t%s\t%s\t%s\t%s\t%s\t%s%s\n' "$m" "$mo" "$t" "$tm" "$inf" "$sd" "$nd" "${ox:+$'\t'$ox}" >>"$tmp"
    done <"$EXPECTED_FILE"
    mv "$tmp" "$EXPECTED_FILE"
    echo "ctgrind: output digests rewritten in $EXPECTED_FILE"
    exit 0
fi

# ⚠ `asecs` is not decoration here either: `actual.tsv` grew a 14th column, and
# without a variable to land in, the LAST name in this list absorbs both field 13
# and field 14 joined by a tab -- so `apat` would become the regex plus a number,
# and the classify_contexts call below would search for a pattern that matches
# nothing. A trailing column is only free when every reader is told about it.
while IFS=$'\t' read -r am amode avg ataint atarget atotal _ _ aun aacc _ alog apat asecs; do
    # 0 unless this CPU's variant row pins std's taint-free contexts (see
    # "per-CPU variant rows" above).
    exp_ctrl="${CTRL_EXP[$am/$amode/$atarget]:-}"; exp_ctrl="${exp_ctrl:-0}"
    exp_trap="${TRAP_EXP[$am/$amode/$atarget]:-}"; exp_trap="${exp_trap:-0}"
    if [[ "$ataint" == "no" && "$atotal" != "$exp_ctrl" ]]; then
        echo "FAIL $am/$amode/$atarget: untainted control reported $atotal contexts, expected $exp_ctrl" >&2
        fail=1
    fi
    # memcheck stops at 1000 contexts, and which of them it still counts there
    # is not the same in every run: one source gave 999 and 1000 (matrix-crypto
    # receive, 2026-12-24 and -25). At the cap the number says only "at the
    # cap", so there 990 and more are one value. The claim rows stay exact.
    if [[ "$avg" == "false" && "$atotal" != "$exp_trap" ]] &&
        ! ((exp_trap >= 990 && atotal >= 990)); then
        echo "FAIL $am/$amode/$atarget: no-fvalgrind trap reported $atotal contexts, expected $exp_trap" >&2
        fail=1
    fi
    # ── fail-closed: nothing is allowed to go uncounted ─────────────────────
    if [[ "$aun" != "0" ]]; then
        echo "FAIL $am/$amode/$atarget (tainted=$ataint, -fvalgrind=$avg): $aun UNATTRIBUTED context(s) — matched neither the module pattern '$apat' nor the SHAPE of the harness printing its result (formatting frames, each with a real source line, straight down to the harness frame -- see classify_contexts). A context nobody can name is a leak until proven otherwise; do NOT close this by widening the pattern until you know what it is:" >&2
        classify_contexts "$alog" "$apat" show-unattr >&2
        fail=1
    fi
    if [[ "$aacc" == "0" ]]; then
        echo "FAIL $am/$amode/$atarget (tainted=$ataint, -fvalgrind=$avg): the classifier accounted for fewer contexts than valgrind reported ($atotal) — the paragraph walk in classify_contexts has gone stale against this memcheck's output format. Fix the walk, not the numbers." >&2
        fail=1
    fi
    # ── the `:0` laundering check; see classify_contexts' header ───────────
    launder=$(classify_contexts "$alog" "$apat" count-launder)
    if [[ "$launder" != "0" ]]; then
        echo "FAIL $am/$amode/$atarget (tainted=$ataint, -fvalgrind=$avg): $launder context(s) counted as this module's ONLY because of a frame reported at line 0, while a formatting frame is present too. That is bolt3's shape: an inlined callee's merged frame has no source line, PATTERN is tested before WITNESS, and the module wins an attribution it cannot be checked on. Do NOT accept the number; read the block, decide which it is, and if it is the witness constrain this row's pattern with ':[1-9]' (see bolt3/shachain):" >&2
        classify_contexts "$alog" "$apat" show-launder >&2
        fail=1
    fi
done <"$ACTUAL"

if [[ $fail -eq 0 ]]; then
    echo "ctgrind --check: OK (controls 0, traps 0, unattributed 0, every context accounted for, in-file counts as recorded in scripts/checks/ctgrind-expected.tsv)"
else
    echo "ctgrind --check: FAILED — see above. Re-measure, then update scripts/checks/ctgrind-expected.tsv AND the module's SPEC.md table together." >&2
fi
exit $fail
