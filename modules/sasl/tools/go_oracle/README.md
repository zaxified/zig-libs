# sasl Go oracle

A line-oriented differential oracle for `modules/sasl`, driven by
`../interop.zig` (`zig build interop-sasl`).

It links **xdg-go/scram v1.4.0** (Apache-2.0, the module's survey reference
for SCRAM) and **xdg-go/stringprep v1.0.4** (Apache-2.0), and uses their
public API only: `SHA1`/`SHA256`/`SHA512`, `NewClient`, `NewClientUnprepped`,
`NewServer`, `WithNonceGenerator`, `WithMinIterations`, the conversations'
`Step`/`Done`/`Valid` (plain, advertising and binding), `ChannelBinding`,
`GetStoredCredentialsWithError` and `stringprep.SASLprep.Prepare`.

It also links **emersion/go-sasl**, pinned to
`v0.0.0-20241020182733-b788ff22d5a6` (MIT), through `NewPlainClient`/`Server`,
`NewLoginClient`, `NewExternalClient`/`Server`, `NewAnonymousClient`/`Server`
and `NewOAuthBearerClient`/`Server` (no LOGIN server, no XOAUTH2 in that
version), and builds SASLprep's query profile from stringprep's exported
`Profile`, `SASLprep` and `TableA1` (the profile minus the unassigned
prohibition, RFC 3454 §7). The go-sasl source was not read for this module;
it was checked for the same access classes before the first build.

Input is in-memory strings only: no file, network, environment or process
access.

The upstream modules are **fetched, not vendored** (their licence stays with
them, and this module stays free of foreign source); `go.sum` pins their
hashes. Their source was not read for this module: a reviewer that returned
verdicts only checked the compiled package closure (xdg-go/scram,
xdg-go/stringprep, golang.org/x/text's `transform` and `unicode/norm`) for
file, network, process and environment access, `unsafe`, cgo, `init` side
effects and linkname before the first build (2026-12-03: none).

xdg-go/scram's client has no iteration ceiling: never hand it a large count.

## Build and run

    (cd modules/sasl/tools/go_oracle && \
     go build -o ../../../../.zig-cache/sasl-oracle/gooracle .)
    zig build interop-sasl -- --cases 100000 --seed 20261203

The Zig program skips cleanly (exit 0, says so) when the binary is absent.

## Protocol

One request per line on stdin, one answer per line on stdout; every string
argument is hex, `-` is the empty string. See the header of `main.go`.
