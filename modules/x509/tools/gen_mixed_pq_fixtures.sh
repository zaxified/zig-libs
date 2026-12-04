#!/usr/bin/env bash
# SPDX-License-Identifier: MIT
# Generate the mixed fixtures in src/data/mixed/: post-quantum LEAF KEYS under a
# classical (ECDSA) CA, the shape a CA issuing ML-DSA certificate keys from its
# existing hierarchy produces.
#
#     bash modules/x509/tools/gen_mixed_pq_fixtures.sh modules/x509/src/data/mixed
#
# Needs OpenSSL >= 3.5 on PATH; it is also the verdict oracle: every chain is
# first accepted by `openssl verify` (with the host name and purpose the Zig
# tests ask for), and the run aborts otherwise. Generated 2026-12-04 with
# OpenSSL 3.5.5.
#
#   root_p256 (P-256, self-signed, ecdsa-with-SHA256)
#     -> inter_p384 (P-384 CA, signed ecdsa-with-SHA256)
#       -> leaf_mldsa65 (ML-DSA-65 key, signed ecdsa-with-SHA384, SAN mldsa.example, serverAuth)
#       -> leaf_slhdsa (SLH-DSA-SHA2-128s key, signed ecdsa-with-SHA384, SAN slh.example, serverAuth)
# Validity 2026-01-01 .. 2036-01-01. Tamper cases (a flipped signature byte,
# expiry, a wrong host) are derived in the Zig test from these bytes.
set -euo pipefail
out=${1:?output directory}
mkdir -p "$out"
out=$(cd "$out" && pwd)
work=$(mktemp -d)
trap 'rm -f "$work"/*; rmdir "$work"' EXIT
cd "$work"

nb=20260101000000Z
na=20360101000000Z

cat > ca.ext <<'EOF'
basicConstraints = critical, CA:TRUE
keyUsage = critical, keyCertSign, cRLSign
subjectKeyIdentifier = hash
authorityKeyIdentifier = keyid
EOF

leaf_ext() {
  cat <<EOF
basicConstraints = critical, CA:FALSE
keyUsage = critical, digitalSignature
extendedKeyUsage = serverAuth
subjectAltName = DNS:$1
subjectKeyIdentifier = hash
authorityKeyIdentifier = keyid
EOF
}

openssl genpkey -algorithm EC -pkeyopt ec_paramgen_curve:P-256 -out root.key 2>/dev/null
openssl req -new -x509 -key root.key -subj "/CN=mixed root P-256" -sha256 \
  -not_before $nb -not_after $na -addext "basicConstraints=critical,CA:TRUE" \
  -addext "keyUsage=critical,keyCertSign,cRLSign" -addext "subjectKeyIdentifier=hash" -out root.pem

openssl genpkey -algorithm EC -pkeyopt ec_paramgen_curve:P-384 -out inter.key 2>/dev/null
openssl req -new -key inter.key -subj "/CN=mixed intermediate P-384" -out inter.csr
openssl x509 -req -in inter.csr -CA root.pem -CAkey root.key -sha256 -set_serial 2 \
  -not_before $nb -not_after $na -extfile ca.ext -out inter.pem 2>/dev/null

mk_leaf() { # name algorithm host serial
  openssl genpkey -algorithm "$2" -out "$1.key"
  openssl req -new -key "$1.key" -subj "/CN=$3" -out "$1.csr"
  leaf_ext "$3" > "$1.ext"
  openssl x509 -req -in "$1.csr" -CA inter.pem -CAkey inter.key -sha384 -set_serial "$4" \
    -not_before $nb -not_after $na -extfile "$1.ext" -out "$1.pem" 2>/dev/null
  # The oracle: OpenSSL must accept the chain for that host and purpose.
  openssl verify -CAfile root.pem -untrusted inter.pem -verify_hostname "$3" -purpose sslserver \
    -attime 1798761600 "$1.pem" >/dev/null
  openssl x509 -in "$1.pem" -outform DER -out "$out/$1.der"
}

mk_leaf leaf_mldsa65 ML-DSA-65 mldsa.example 10
mk_leaf leaf_slhdsa SLH-DSA-SHA2-128s slh.example 11

openssl x509 -in root.pem -outform DER -out "$out/root_p256.der"
openssl x509 -in inter.pem -outform DER -out "$out/inter_p384.der"
echo "ok: $(ls "$out")"
