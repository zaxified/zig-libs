# matrix-sas

The calculations behind [Matrix](https://spec.matrix.org/) device verification:
two people compare seven emoji or three numbers (`m.sas.v1`), or one scans the
other's QR code, and their devices then know each other's real keys. Builds on
`matrix-json`; the `qr` module draws the QR code.

Status: gap. Model-after: [vodozemac](https://github.com/matrix-org/vodozemac)
(`sas`) and matrix-rust-sdk (`matrix-sdk-crypto`'s verification helpers,
`matrix-sdk-qrcode`).

```zig
const matrix_sas = @import("matrix-sas");
```

## Comparing emoji or numbers

```zig
const flow: matrix_sas.Flow = .{
    .starter = .{ .user_id = "@alice:example.org", .device_id = "ALICEPHONE" },
    .accepter = .{ .user_id = "@bob:example.org", .device_id = "BOBLAPTOP" },
    .transaction_id = transaction_id,
    .we_are = .starter,
};

var ephemeral: matrix_sas.Ephemeral = undefined;
matrix_sas.Ephemeral.generate(io, &ephemeral);
defer ephemeral.deinit();
// … `m.key.verification.key` carries `ephemeral.public` …

var established: matrix_sas.Established = undefined;
// The starter's side; it checks the commitment of the `accept` event.
try ephemeral.establishAsStarter(gpa, &their_public, commitment, start_content, &established);
defer established.deinit();

const shown = established.shortString(&flow);
show(shown.emojis(), shown.decimals());
```

**Then wait for the user.** Everything rests on a person saying that both
screens show the same; the module cannot see that. Only afterwards:

```zig
const ours = try established.macContent(arena, &flow, &.{ our_device_key, our_master_key });
try established.verifyMacContent(gpa, &flow, their_event, &known_keys, &verified);
```

`verified[i]` says whether the other device vouched for `known_keys[i]`. The
accepting device calls `commitment` for its `accept` event and
`establishAsAccepter` for the exchange.

## QR codes

```zig
const bytes = try (matrix_sas.QrPayload{
    .mode = .other_user,
    .flow_id = request_event_id,
    .first_key = our_master_key,
    .second_key = their_master_key_as_we_know_it,
    .secret = &random_bytes,
}).encode(&buf);

const scanned = try matrix_sas.QrPayload.decode(scanned_bytes);
// Compare scanned.first_key, .second_key and .flow_id with what this device holds.
```

## Not provided

The event flow (request, ready, start, accept, cancel, ten-minute timeouts),
picking up keys from the server, and the deprecated methods (`curve25519`,
`hkdf-hmac-sha256` with its broken base64). See [SPEC.md](SPEC.md).

## Verification

`scripts/modtest matrix-sas`. 120 verifications played by vodozemac and 259 QR
payloads read by matrix-sdk-qrcode (`tools/vodozemac/`).

DATA: `src/testdata/vodozemac.jsonl` is the output of our own program linked
against vodozemac and matrix-sdk-qrcode, over our own inputs.

Provenance: clean-room from the Matrix specification; see [NOTICE](NOTICE).
