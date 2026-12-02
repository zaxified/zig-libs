#!/usr/bin/env bash
# SPDX-License-Identifier: MIT
#
# gen_tls_fixtures.sh — the recipe for modules/pg/src/testdata/tls/: a throwaway
# test CA, leaf certificates with the subjectAltName / commonName combinations
# libpq's host-name check treats differently from RFC 9525 (the CN fallback,
# its wildcard rule, IP entries), the server certificate the TLS interop
# sessions use, and a second CA that must NOT verify it.
#
# Every key here is a test key, generated fresh, committed on purpose, and
# worth nothing. Needs the `openssl` CLI (any 3.x). Run from the repository
# root; it rewrites the directory:
#
#     modules/pg/tools/gen_tls_fixtures.sh
#
#     modules/pg/tools/gen_tls_fixtures.sh --crl   # only the CRLs and the
#                                                  # encrypted client key, from
#                                                  # the committed CA keys
#     modules/pg/tools/gen_tls_fixtures.sh --pss   # only the RSASSA-PSS server
#                                                  # certificate and its CA
#     modules/pg/tools/gen_tls_fixtures.sh --legacy-keys  # only the client key in
#                                                  # OpenSSL's legacy encryption
set -euo pipefail

out=modules/pg/src/testdata/tls
[[ -d modules/pg ]] || { echo "run from the repository root" >&2; exit 2; }
mkdir -p "$out"
tmp="$(mktemp -d)"
trap 'rm -rf "$tmp"' EXIT

# CRLs (PEM, as libpq's sslcrl reads them) and the encrypted client key.
crls() {
    # ca.crl: issued by the test CA, nothing revoked; revoked.crl: the
    # server certificate revoked; expired.crl: nothing revoked, nextUpdate in
    # 2020; otherca.crl: issued by the other CA. crldir/: ca.crl under its
    # `openssl rehash` name.
    gencrl() { # name ca revoke-cert lastupdate nextupdate
        local d="$tmp/$1"
        mkdir -p "$d"
        : >"$d/index.txt"
        printf '[ca]\ndefault_ca=c\n[c]\ndatabase=%s/index.txt\ndefault_md=sha256\ncrl_extensions=ext\n[ext]\nauthorityKeyIdentifier=keyid:always\n' "$d" >"$d/ca.cnf"
        if [[ -n "$3" ]]; then
            openssl ca -config "$d/ca.cnf" -cert "$out/$2.pem" -keyfile "$out/$2.key" -revoke "$out/$3.pem" 2>/dev/null
        fi
        openssl ca -config "$d/ca.cnf" -cert "$out/$2.pem" -keyfile "$out/$2.key" -gencrl \
            -crl_lastupdate "$4" -crl_nextupdate "$5" -out "$out/$1.crl" 2>/dev/null
    }
    gencrl ca ca "" 20260101000000Z 21260101000000Z
    gencrl revoked ca server 20260101000000Z 21260101000000Z
    gencrl expired ca "" 20200101000000Z 20200201000000Z
    gencrl otherca otherca "" 20260101000000Z 21260101000000Z
    rm -rf "$out/crldir"
    mkdir -p "$out/crldir"
    cp "$out/ca.crl" "$out/crldir/$(openssl crl -hash -noout -in "$out/ca.crl").r0"
    # The client key under PKCS#8 PBES2 (AES-256-CBC, PBKDF2), password
    # `pw-zig-libs-key`, as `openssl pkcs8 -topk8` writes it.
    openssl pkcs8 -topk8 -v2 aes-256-cbc -in "$out/client.key" -passout pass:pw-zig-libs-key -out "$out/client.enc.key"
}

# A server certificate signed with RSASSA-PSS (SHA-384, MGF1-SHA-384) by an
# RSA CA of its own: SCRAM-SHA-256-PLUS binds to it with SHA-384, the hash in
# the signature's parameters (RFC 5929 §4.1 after RFC 4055 §3.1).
pss() {
    openssl genpkey -algorithm RSA -pkeyopt rsa_keygen_bits:2048 -out "$out/pssca.key" 2>/dev/null
    openssl req -x509 -new -key "$out/pssca.key" -subj "/CN=pg test PSS CA" -days 36500 -sha384 \
        -sigopt rsa_padding_mode:pss -sigopt rsa_pss_saltlen:-1 \
        -addext "basicConstraints=critical,CA:TRUE" -addext "keyUsage=critical,keyCertSign,cRLSign" \
        -out "$out/pssca.pem"
    openssl genpkey -algorithm EC -pkeyopt ec_paramgen_curve:P-256 -out "$out/server_pss.key" 2>/dev/null
    openssl req -new -key "$out/server_pss.key" -subj "/CN=localhost" -out "$tmp/server_pss.csr"
    printf 'basicConstraints=CA:FALSE\nkeyUsage=critical,digitalSignature\nextendedKeyUsage=serverAuth\nsubjectAltName=DNS:localhost,IP:127.0.0.1\n' >"$tmp/server_pss.ext"
    openssl x509 -req -in "$tmp/server_pss.csr" -CA "$out/pssca.pem" -CAkey "$out/pssca.key" -CAcreateserial \
        -days 36500 -sha384 -sigopt rsa_padding_mode:pss -sigopt rsa_pss_saltlen:-1 \
        -extfile "$tmp/server_pss.ext" -out "$out/server_pss.pem" 2>/dev/null
    openssl x509 -in "$out/server_pss.pem" -outform DER -out "$out/server_pss.der"
    rm -f "$out"/*.srl
}

# The client key in OpenSSL's legacy PEM encryption (`Proc-Type: 4,ENCRYPTED`,
# `openssl ec -aes256` / `-des3`), as libpq reads it with sslpassword.
legacy_keys() {
    openssl ec -in "$out/client.key" -aes256 -passout pass:pw-zig-libs-key -out "$out/client.legacy-aes.key" 2>/dev/null
    openssl ec -in "$out/client.key" -des3 -passout pass:pw-zig-libs-key -out "$out/client.legacy-des3.key" 2>/dev/null
}

if [[ "${1:-}" == "--legacy-keys" ]]; then
    legacy_keys
    echo "wrote the client key in legacy encryption to $out"
    exit 0
fi

if [[ "${1:-}" == "--pss" ]]; then
    pss
    echo "wrote the RSASSA-PSS server certificate and its CA to $out"
    exit 0
fi

if [[ "${1:-}" == "--crl" ]]; then
    crls
    echo "wrote the CRLs and client.enc.key to $out"
    exit 0
fi

days=36500
key() { openssl genpkey -algorithm EC -pkeyopt ec_paramgen_curve:P-256 -out "$1" 2>/dev/null; }

ca() { # name subject
    key "$out/$1.key"
    openssl req -x509 -new -key "$out/$1.key" -subj "$2" -days $days -sha256 \
        -addext "basicConstraints=critical,CA:TRUE" -addext "keyUsage=critical,keyCertSign,cRLSign" \
        -out "$out/$1.pem"
}

leaf() { # name subject [subjectAltName]
    local name=$1 subj=$2 san=${3:-}
    key "$tmp/$name.key"
    openssl req -new -key "$tmp/$name.key" -subj "$subj" -out "$tmp/$name.csr"
    {
        echo "basicConstraints=CA:FALSE"
        echo "keyUsage=critical,digitalSignature"
        echo "extendedKeyUsage=serverAuth,clientAuth"
        [[ -n "$san" ]] && echo "subjectAltName=$san"
    } >"$tmp/$name.ext"
    openssl x509 -req -in "$tmp/$name.csr" -CA "$out/ca.pem" -CAkey "$out/ca.key" -CAcreateserial \
        -days $days -sha256 -extfile "$tmp/$name.ext" -out "$tmp/$name.pem" 2>/dev/null
    openssl x509 -in "$tmp/$name.pem" -outform DER -out "$out/$name.der"
    # The server of the host-name differential presents each leaf in turn.
    cp "$tmp/$name.pem" "$out/$name.pem"
    cp "$tmp/$name.key" "$out/$name.key"
}

ca ca "/CN=pg test CA"
ca otherca "/CN=pg other test CA"

# Host-name check fixtures (DER, leaf only).
leaf san_dns "/CN=ignored.example.com" "DNS:db.example.com,DNS:*.wild.example.com"
leaf san_ip "/CN=cn-ip" "IP:127.0.0.1,IP:::1"
leaf cn_only "/CN=cn.example.com"
leaf cn_wild "/CN=*.cnwild.example.com"
leaf dns_san_ip_cn "/CN=127.0.0.1" "DNS:only.example.com"
leaf ip_san_name_cn "/CN=name.example.com" "IP:10.0.0.1"
leaf cn_two "/CN=first.example.com/CN=second.example.com"

# The server certificate of the TLS sessions (PEM chain + key), and a client certificate.
key "$out/server.key"
openssl req -new -key "$out/server.key" -subj "/CN=localhost" -out "$tmp/server.csr"
printf 'basicConstraints=CA:FALSE\nkeyUsage=critical,digitalSignature\nextendedKeyUsage=serverAuth\nsubjectAltName=DNS:localhost,IP:127.0.0.1\n' >"$tmp/server.ext"
openssl x509 -req -in "$tmp/server.csr" -CA "$out/ca.pem" -CAkey "$out/ca.key" -CAcreateserial \
    -days $days -sha256 -extfile "$tmp/server.ext" -out "$out/server.pem" 2>/dev/null
key "$out/client.key"
openssl req -new -key "$out/client.key" -subj "/CN=postgres" -out "$tmp/client.csr"
printf 'basicConstraints=CA:FALSE\nkeyUsage=critical,digitalSignature\nextendedKeyUsage=clientAuth\n' >"$tmp/client.ext"
openssl x509 -req -in "$tmp/client.csr" -CA "$out/ca.pem" -CAkey "$out/ca.key" -CAcreateserial \
    -days $days -sha256 -extfile "$tmp/client.ext" -out "$out/client.pem" 2>/dev/null

crls
pss
legacy_keys

rm -f "$out"/*.srl
echo "wrote $(ls "$out" | wc -l) files to $out"
