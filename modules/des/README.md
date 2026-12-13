# des

**DES and three-key Triple DES (EDE), for reading old files.** OpenSSL's legacy encrypted
PEM keys (`Proc-Type: 4,ENCRYPTED`, `DEK-Info: DES-EDE3-CBC,<iv>`, as written by
`openssl genrsa -des3`) are encrypted with this cipher; `keycodec` calls this module to
open them.

> **LEGACY.** 64-bit blocks (Sweet32), 112 bits of effective TDEA strength, disallowed by NIST
> for encryption after 2023. Use it to decrypt existing material, never to protect new data.
> The encrypting functions (`encryptCbc`, `Cbc.encrypt`, `encryptEcb`, `Cfb`, `Ofb`, `Ctr`) are for data a legacy reader still
> requires. ECB shows the structure of the data; neither mode authenticates.

- **Model after:** FIPS 46-3, NIST SP 800-67 Rev. 2.
- **Platform:** any. **Role:** codec. **Concurrency:** reentrant. **Deps:** none (std only).
- **Constant time:** S-boxes are scanned in full under a mask, permutations are fixed bit
  moves; the key is never an index or a branch condition. Slow by design (microseconds per block).

## Usage

```zig
const des = @import("des");

// key: 24 bytes from the password KDF, iv: from the DEK-Info header
var cipher = des.TripleDes.init(key);
defer cipher.wipe();
try des.decryptCbc(cipher, iv, ciphertext_in_place); // error.InvalidLength unless len % 8 == 0
const n = try des.unpadPkcs7(ciphertext_in_place); // PKCS#7, error.InvalidPadding
// also: des.encryptCbc / des.Cbc (a stream in whole blocks) / des.encryptEcb / des.decryptEcb,
// des.TripleDes.init2(key16) (EDE2), des.isWeakKey(key8);
// stream modes, any length and any split: des.Cfb (encrypt/decrypt), des.Ofb / des.Ctr (xor; RFC 4344 3des-ctr counter);
// each has init(iv) and wipe() (the keystream block is secret)
// TripleDes.initInto(&out, &key) keeps no copy of the key or the schedule on the stack
```

Provenance: written from the standards (US Government works, public domain); see `NOTICE`.
