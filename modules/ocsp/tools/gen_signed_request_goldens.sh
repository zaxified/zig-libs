#!/bin/sh
# Recipe for the signed-request goldens in `src/goldens.zig` (the `signed_req_*`
# constants), and for the "openssl accepts what we sign" check.
#
#   sh tools/gen_signed_request_goldens.sh <scratch-dir> [ours.der ...]
#
# Needs the `openssl` command line (made with 3.5.5). Part 1 makes throwaway keys, a P-256 CA,
# one leaf and three requestor certificates (RSA-2048, P-256, P-384), lets
# `openssl ocsp -signer -signkey -reqout` sign one request per requestor
# (SHA-256 CertID, no nonce), and prints the Zig arrays. Keys are random, so a
# rerun gives other bytes; the goldens were made once and frozen.
#
# Part 2, the other direction: for each request file given after the scratch
# directory (a request this module signed with the requestor key of the same
# name: rsa.req.der etc. placed in <scratch-dir> by the test's dump, see
# `reqsig_test.zig`), openssl must parse it (`openssl ocsp -reqin -text` shows
# the requestor name and the algorithm) and the signature must verify under the
# requestor certificate over the tbsRequest bytes (`asn1parse -strparse`, then
# `openssl dgst -verify`). Ours uses SHA-256 for RSA, P-256; SHA-384 for P-384.
set -eu
dir=$1
shift
mkdir -p "$dir"
cd "$dir"

hexarr() { # name file
    printf 'pub const %s = [_]u8{\n' "$1"
    xxd -i <"$2" | sed -e 's/^ /    /' -e '$s/$/,/'
    printf '};\n\n'
}
scalar() { # key.pem -> raw private scalar on stdout
    openssl ec -in "$1" -outform DER 2>/dev/null >"$1.sec1"
    openssl asn1parse -inform DER -in "$1.sec1" | sed -n 's/.*OCTET STRING *\[HEX DUMP\]:\(.*\)/\1/p' | head -1 | xxd -r -p
}

if [ ! -f ca.pem ]; then
    openssl genrsa -out rsa.key 2048 2>/dev/null
    openssl ecparam -name prime256v1 -genkey -noout -out p256.key
    openssl ecparam -name secp384r1 -genkey -noout -out p384.key
    openssl ecparam -name prime256v1 -genkey -noout -out ca.key
    openssl req -x509 -new -key ca.key -sha256 -days 3650 -subj "/CN=Test Request CA" -out ca.pem \
        -addext "basicConstraints=critical,CA:TRUE" -addext "keyUsage=critical,keyCertSign,cRLSign"
    openssl ecparam -name prime256v1 -genkey -noout -out leaf.key
    openssl req -new -key leaf.key -subj "/CN=Test Leaf" -out leaf.csr
    openssl x509 -req -in leaf.csr -CA ca.pem -CAkey ca.key -set_serial 0x4001 -days 3650 -sha256 -out leaf.pem
    n=1
    for k in rsa p256 p384; do
        openssl req -new -key $k.key -subj "/CN=Test Requestor $k/O=Example" -out $k.csr
        openssl x509 -req -in $k.csr -CA ca.pem -CAkey ca.key -set_serial 0x500$n -days 3650 -sha256 -out $k.pem
        openssl ocsp -sha256 -issuer ca.pem -cert leaf.pem -signer $k.pem -signkey $k.key -no_nonce -reqout $k.openssl.req.der
        n=$((n + 1))
    done
fi

if [ $# -eq 0 ]; then
    for f in ca leaf rsa p256 p384; do openssl x509 -in $f.pem -outform DER -out $f.der; done
    : >goldens.inc
    hexarr signed_req_ca_der ca.der >>goldens.inc
    hexarr signed_req_leaf_der leaf.der >>goldens.inc
    for k in rsa p256 p384; do
        hexarr signed_req_${k}_cert_der $k.der >>goldens.inc
        hexarr signed_req_${k}_openssl_der $k.openssl.req.der >>goldens.inc
    done
    openssl rsa -in rsa.key -traditional -outform DER 2>/dev/null >rsa.key.der
    hexarr signed_req_rsa_key_der rsa.key.der >>goldens.inc
    scalar p256.key >p256.scalar
    scalar p384.key >p384.scalar
    hexarr signed_req_p256_scalar p256.scalar >>goldens.inc
    hexarr signed_req_p384_scalar p384.scalar >>goldens.inc
    echo "wrote $dir/goldens.inc"
fi

for ours in "$@"; do
    k=$(basename "$ours" .req.der)
    openssl ocsp -reqin "$ours" -text | sed -n '1,/Signature Value/p'
    off=$(openssl asn1parse -inform DER -in "$ours" | sed -n '2p' | sed 's/^ *\([0-9]*\):.*/\1/')
    openssl asn1parse -inform DER -in "$ours" -strparse "$off" -out tbs.der >/dev/null
    # signature BIT STRING of the Signature inside [0]: the second child of its SEQUENCE
    sigoff=$(openssl asn1parse -inform DER -in "$ours" | awk '/BIT STRING/ {print $1; exit}' | sed 's/:.*//')
    openssl asn1parse -inform DER -in "$ours" -strparse "$sigoff" -out sig.der >/dev/null
    openssl x509 -in $k.pem -pubkey -noout >$k.pub
    case $k in p384) md=-sha384 ;; *) md=-sha256 ;; esac
    openssl dgst $md -verify $k.pub -signature sig.der tbs.der
done
