# tls-static-site

A directory of files served over HTTPS, on zig-libs'
[`http`](../../modules/http/), [`tlsserver`](../../modules/tlsserver/),
[`staticfiles`](../../modules/staticfiles/), [`router`](../../modules/router/),
[`security-headers`](../../modules/security-headers/) and
[`entropy`](../../modules/entropy/): TLS 1.3 with HTTP/2 and HTTP/1.1, gzip,
and the headers a browser-facing site should send. No OpenSSL and no other
system library is linked: the TLS stack is the collection's own.

Start here when the task is "serve this over HTTPS": the same `Options.tls`
turns any `http.Server` handler into an HTTPS one.

## Get it

Take this directory and nothing else — it is a self-contained project, and the
rest of the collection arrives as a pinned dependency, not as a checkout:

```sh
curl -L https://github.com/zaxified/zig-libs/archive/refs/tags/2026-11-11.tar.gz \
  | tar -xz --strip-components=2 'zig-libs-2026-11-11/example-apps/tls-static-site'
cd tls-static-site
```

## Build and run

```sh
./init.sh                      # fetch the pinned zig-libs, build zig-out/bin/tls-static-site (ReleaseSafe)

# a certificate to try it with: self-signed, for the loopback address
openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes \
  -keyout key.pem -out cert.pem -days 7 -subj /CN=localhost \
  -addext subjectAltName=DNS:localhost,IP:127.0.0.1

./zig-out/bin/tls-static-site --cert cert.pem --key key.pem --root public --port 8443
curl --cacert cert.pem --compressed -i https://127.0.0.1:8443/

./smoke.sh                     # the checks below, with a certificate of its own
```

With a certificate from a real authority, `--cert` is the full chain file
(the server's certificate first) and `--key` its private key.

## What to read in `src/main.zig`

| Part | Module |
|---|---|
| The chain and key read from PEM; the key wiped from the read buffer once it is loaded | `tlsserver` (`CertKeyPair`) |
| The TLS configuration: one fixed certificate, ALPN `h2` and `http/1.1`, checked once at start | `tlsserver` (`Config`) |
| The configuration's source of randomness | `entropy` (`SecureSource`) |
| TLS and gzip switched on in the server's options | `http` (`Options.tls`, `Options.compression`) |
| Files from a directory, with `Cache-Control`; dotfiles, symlinks and directory listings refused | `staticfiles` |
| A catch-all route with the file handler as its state, the headers as middleware | `router`, `security-headers` |

## What `smoke.sh` checks

With a throwaway certificate and curl: the page arrives over HTTP/2 byte for
byte, and over HTTP/1.1 for a client that does not offer h2; the response
carries `Strict-Transport-Security`, `X-Content-Type-Options` and the
configured `Content-Security-Policy`; a compressible file is sent as gzip
only to a client that accepts it and decompresses to the same bytes; a
missing file is 404, and a dotfile, a symlink to the private key and a path
with `..` are refused; a client that was not given the certificate does not
connect, a TLS 1.2 handshake fails, and the server goes on serving after both.

## Limits

- The certificate is read once: a renewed one needs a restart.
  (`tlsserver.Config.certificate` can also be `.select`, a function that
  picks one per handshake; [`acme`](../../modules/acme/) obtains certificates.)
- TLS 1.3 only. There is no listener on port 80 to redirect from.
- The loopback address only: change `.addr` in `src/main.zig` to publish.
- Compression is gzip, done per request. `staticfiles.Options.precompressed`
  serves ready-made `.br` and `.zst` files instead.
- The `Content-Security-Policy` allows only the site's own resources: no
  inline script and no inline style.
- `Strict-Transport-Security` is sent: on a real host name, browsers will
  then insist on HTTPS for that name for a long time.
