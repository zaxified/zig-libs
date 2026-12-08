# aesct

**std's `Aes128`/`Aes256` contexts with a key expansion that is constant time on every backend.** Zig 0.17's
std runs the AES rounds in constant time everywhere, but its software key expansion looks the S-box up at
addresses taken from secret key bytes. This module computes the schedule with the Boyar–Peralta S-box circuit
(no table) and builds std's own context types from it, byte-identical to std's. On AES hardware it calls std's
`init` unchanged.

- **Model after:** BearSSL `aes_ct` / RustCrypto `aes` (constant-time software AES), and
  `std.crypto.core.aes` for the API shape.
- **Platform:** any. **Role:** crypto primitive. **Concurrency:** reentrant. **Deps:** none.

## Usage

```zig
const aesct = @import("aesct");

var ctx: aesct.Aes128.EncryptCtx = undefined; // = std.crypto.core.aes.AesEncryptCtx(Aes128)
aesct.Aes128.initEncInto(&ctx, &key);          // or aesct.Aes128.initEnc(key)
ctx.encrypt(&out, &in);                        // std's rounds

// A mode generic over std's types takes it as is:
std.crypto.core.modes.ctr(aesct.Aes128.EncryptCtx, ctx, dst, src, iv, .big);
```

`aesct.subWord`, `aesct.invMixColumn` and `aesct.expandKey` serve a module building its own schedule;
`aesct.bitsliced` is std 0.17's bitsliced core (std does not export it).

See `SPEC.md` for the constant-time contract and its ctgrind rows.

Provenance: original work of the zig-libs authors (MIT), written from FIPS-197, except `src/bitsliced.zig`, a
copy of Zig 0.17's `lib/std/crypto/aes/bitsliced.zig` (MIT, Zig contributors; terms in `NOTICE`). The S-box
circuit's gate list is Boyar and Peralta's published circuit (J. Boyar, R. Peralta, "A depth-16 circuit for the
AES S-box", 2011), in the form BearSSL uses (`br_aes_ct_bitslice_Sbox`, MIT; see `NOTICE`). Test vectors are
NIST's (FIPS-197, SP 800-38A).
