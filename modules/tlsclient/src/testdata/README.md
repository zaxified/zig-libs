# tlsclient test chains

Certificates only (no keys kept), written by openssl so the verifier cannot
mirror a misreading of its own. All P-256, ten years from 2026-09-24.

| file | issuer | what it is |
|---|---|---|
| `root.pem` | self | the trust anchor (`CA:TRUE`, keyCertSign) |
| `inter.pem` | root | intermediate (`CA:TRUE, pathlen:0`) |
| `leaf.pem` | inter | server leaf, `CA:FALSE`, SAN `DNS:good.example.test`, EKU serverAuth |
| `forged.pem` | **leaf** (signed with leaf's key) | SAN `DNS:victim.example.test` -- the ziglang/zig #35877 attack |
| `leaf-client.pem` | inter | `CA:FALSE`, EKU clientAuth only |
| `selfsigned.pem` | self | self-signed server leaf, SAN `DNS:good.example.test`, `CA:FALSE`, same validity window (2026-11-13, for the `.self_signed` branch of the resumption chain re-check; key discarded) |

`leaf.key.pem` and `forged.key.pem` are kept for `tools/openssl-oracle.sh`,
which serves these chains with `openssl s_server`; they are throwaway keys.

Client certificates (2026-10-04, for the TLS 1.3 client-auth interop): a
separate throwaway CA (`client-ca.pem`, key discarded) and three leaves with
EKU clientAuth -- `client-p256.pem`, `client-p384.pem`, `client-ed25519.pem` --
whose throwaway private keys are kept as DER (`*.key.der`: SEC1 for the EC
ones, PKCS#8 for Ed25519) so the test can cut the raw scalar/seed at a fixed,
prefix-checked offset.

```sh
E="-newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes"
openssl req -x509 $E -keyout cca.key -out client-ca.pem -days 3650 -subj "/CN=tlsclient test client CA" \
  -addext "basicConstraints=critical,CA:TRUE" -addext "keyUsage=critical,keyCertSign,cRLSign"
cl() { # name keyopts serial
  openssl req $2 -keyout $1.key.pem -out $1.csr -subj "/CN=$1"
  printf "basicConstraints=critical,CA:FALSE\nkeyUsage=critical,digitalSignature\nextendedKeyUsage=clientAuth\n" > c.cnf
  openssl x509 -req -in $1.csr -CA client-ca.pem -CAkey cca.key -set_serial $3 -days 3650 -extfile c.cnf -out $1.pem
}
cl client-p256 "-newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes" 10
cl client-p384 "-newkey ec -pkeyopt ec_paramgen_curve:P-384 -nodes" 11
cl client-ed25519 "-newkey ed25519 -nodes" 12
for k in client-p256 client-p384; do openssl ec -in $k.key.pem -outform DER -out $k.key.der; done
openssl pkey -in client-ed25519.key.pem -outform DER -out client-ed25519.key.der
rm cca.key c.cnf client-*.csr client-*.key.pem
```

An RSA client certificate (2026-11-30, for `ClientKeyPair`): self-signed, its
throwaway key kept as PKCS#1 PEM.

```sh
openssl genpkey -algorithm RSA -pkeyopt rsa_keygen_bits:2048 -out k.p8
openssl rsa -in k.p8 -traditional -out client-rsa.key.pem
openssl req -x509 -key client-rsa.key.pem -out client-rsa.pem -days 3650 -subj "/CN=client-rsa" \
  -addext "basicConstraints=critical,CA:FALSE" -addext "extendedKeyUsage=clientAuth"
rm k.p8
openssl genpkey -algorithm RSA -pkeyopt rsa_keygen_bits:2048 | openssl rsa -traditional -out other-rsa.key.pem
```

`other-rsa.key.pem` belongs to no certificate: the key-mismatch case.

Regenerate (from this directory):

```sh
E="-newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes"
openssl req -x509 $E -keyout root.key -out root.pem -days 3650 -subj "/CN=tlsclient test root" \
  -addext "basicConstraints=critical,CA:TRUE" -addext "keyUsage=critical,keyCertSign,cRLSign"
openssl req $E -keyout inter.key -out inter.csr -subj "/CN=tlsclient test intermediate"
printf "basicConstraints=critical,CA:TRUE,pathlen:0\nkeyUsage=critical,keyCertSign,cRLSign\n" > ca.cnf
openssl x509 -req -in inter.csr -CA root.pem -CAkey root.key -set_serial 2 -days 3650 -extfile ca.cnf -out inter.pem
leaf() { # name key-name CA CA-key serial san eku
  openssl req $E -keyout $2 -out $1.csr -subj "/CN=$1"
  printf "basicConstraints=critical,CA:FALSE\nkeyUsage=critical,digitalSignature\nsubjectAltName=$6\nextendedKeyUsage=$7\n" > leaf.cnf
  openssl x509 -req -in $1.csr -CA $3 -CAkey $4 -set_serial $5 -days 3650 -extfile leaf.cnf -out $1.pem
}
leaf leaf leaf.key.pem inter.pem inter.key 3 DNS:good.example.test serverAuth
leaf forged forged.key.pem leaf.pem leaf.key.pem 4 DNS:victim.example.test serverAuth
leaf leaf-client client.key inter.pem inter.key 5 DNS:good.example.test clientAuth
rm root.key inter.key client.key inter.csr leaf.csr forged.csr leaf-client.csr ca.cnf leaf.cnf
```

RSASSA-PSS (2026-12-02): `pss-root.pem` (RSA 2048, self-signed with
PKCS#1 v1.5 SHA-256, key discarded) signs `pss-leaf.pem` (P-256, SAN
`DNS:good.example.test`, EKU serverAuth) with RSASSA-PSS SHA-256; the leaf's
throwaway key is `pss-leaf.key.pem`. std's certificate parser does not know
the PSS signature OID, so the client reads this leaf's key with `x509`.

```sh
openssl genpkey -algorithm RSA -pkeyopt rsa_keygen_bits:2048 -out r.key
openssl req -x509 -new -key r.key -subj "/CN=tlsclient test RSA root" -days 3650 -sha256 \
  -addext "basicConstraints=critical,CA:TRUE" -addext "keyUsage=critical,keyCertSign,cRLSign" -out pss-root.pem
openssl genpkey -algorithm EC -pkeyopt ec_paramgen_curve:P-256 -out pss-leaf.key.pem
openssl req -new -key pss-leaf.key.pem -subj "/CN=good.example.test" -out l.csr
printf 'basicConstraints=CA:FALSE\nkeyUsage=critical,digitalSignature\nextendedKeyUsage=serverAuth\nsubjectAltName=DNS:good.example.test\n' > l.ext
openssl x509 -req -in l.csr -CA pss-root.pem -CAkey r.key -CAcreateserial -days 3650 -sha256 \
  -sigopt rsa_padding_mode:pss -sigopt rsa_pss_saltlen:-1 -extfile l.ext -out pss-leaf.pem
```

`pss-rsa-leaf.pem` (RSA 2048, same root, same PSS signing, key `pss-rsa-leaf.key.pem`):
the same recipe with `openssl genpkey -algorithm RSA -pkeyopt rsa_keygen_bits:2048` for the
leaf key; the client must take the key's algorithm from its SPKI.

ML-DSA self-signed leaves (2026-12-09, OpenSSL 3.5, for `ca = .self_signed`; throwaway keys kept
for `openssl s_server`): `pq-selfsigned.pem` (ML-DSA-65, SAN `DNS:good.example.test`, 100 years),
`pq-selfsigned-expired.pem` (ML-DSA-44, valid 2020-01-01 for one day) and `pq-selfsigned-forged.pem`
(ML-DSA-65 key, signed by another ML-DSA-65 key whose certificate has the same subject `CN=pq-self`).

```sh
X="basicConstraints=critical,CA:FALSE\nkeyUsage=critical,digitalSignature\nextendedKeyUsage=serverAuth\nsubjectAltName=DNS:good.example.test"
printf "$X\n" > leaf.cnf
openssl req -x509 -newkey mldsa65 -nodes -keyout pq-selfsigned.key.pem -out pq-selfsigned.pem -days 36500 \
  -subj "/CN=pq-self" -addext "basicConstraints=critical,CA:FALSE" -addext "keyUsage=critical,digitalSignature" \
  -addext "extendedKeyUsage=serverAuth" -addext "subjectAltName=DNS:good.example.test"
openssl genpkey -algorithm mldsa44 -out pq-selfsigned-expired.key.pem
openssl req -new -key pq-selfsigned-expired.key.pem -subj "/CN=pq-self" -out e.csr
openssl x509 -req -in e.csr -signkey pq-selfsigned-expired.key.pem -not_before 20200101000000Z \
  -not_after 20200102000000Z -extfile leaf.cnf -out pq-selfsigned-expired.pem
openssl req -x509 -newkey mldsa65 -nodes -keyout other.key -out other.pem -days 36500 -subj "/CN=pq-self"
openssl genpkey -algorithm mldsa65 -out pq-selfsigned-forged.key.pem
openssl req -new -key pq-selfsigned-forged.key.pem -subj "/CN=pq-self" -out f.csr
openssl x509 -req -in f.csr -CA other.pem -CAkey other.key -set_serial 7 -days 36500 -extfile leaf.cnf -out pq-selfsigned-forged.pem
rm e.csr f.csr other.pem other.key leaf.cnf
```
