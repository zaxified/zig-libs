# libolm — real-output fixtures for `olm.legacy`

`gen_fixtures.py` drives the distribution's libolm (Apache-2.0) through Python `ctypes`
as a black-box oracle and records its account and session pickles, the messages around
them, the identity keys, an Ed25519 signature and the session ids into
`../../src/testdata/libolm/fixtures.json` (throwaway random keys; the pickle passphrase is
the fixed `DEFAULT_PICKLE_KEY`). libolm is neither built nor vendored here.

    python3 -I gen_fixtures.py ../../src/testdata/libolm/fixtures.json

(under `hw run`). Reproduce with exactly the package the committed set came from:

    $ dpkg -S /usr/lib/x86_64-linux-gnu/libolm.so.3.2.16
    libolm3:amd64: /usr/lib/x86_64-linux-gnu/libolm.so.3.2.16
    $ apt-cache policy libolm3      # installed 3.2.16+dfsg-5 (Debian/Ubuntu libolm3)

Every run draws new random keys, so a regeneration changes every byte and the Zig tests
(which read all expectations from the file) stay self-consistent. The committed
`fixtures.json` was normalised once by hand: `bob_two_chains.later` (was `next`) and
`bob_account.unpublished_fallback` (a single key string); the script now writes that shape.

What the file holds: two accounts (alice: 2 unpublished one-time keys; bob: 5 generated, 3
published, 1 consumed by the inbound session, a published previous and an unpublished current
fallback key), and five session states: `alice_sent_prekeys` (sending chain, no receiving
chain; libolm's next message is deterministic and recorded), `bob_inbound_only` (receiving
chain, no sending chain), `alice_with_skipped` (messages 1-3 of a chain skipped),
`bob_two_chains`, `alice_two_chains` (two receiving chains).
