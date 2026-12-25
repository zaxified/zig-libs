# minisign

Signing and verification in the **minisign** file format
(github.com/jedisct1/minisign) — a compact GPG alternative for signing
files/releases: Ed25519 signatures over a small `untrusted comment:` /
base64-payload text framing, with an optional password-encrypted (scrypt)
secret key.

**SLH-DSA (minisign 2.0, algorithm "SL")** is in `minisign.slh` (`src/slh.zig`): parse, verify, generate, sign and
the secret-key file. Ed25519 stays the default of the top-level functions.

**Status: complete** — public/secret-key and signature-file parsing +
writing, both signature algorithms (legacy `"Ed"` over the raw file, and
the modern prehashed `"ED"` over a BLAKE2b-512 digest), the trusted-comment
global signature, and scrypt secret-key encryption/decryption. **Byte-exact
KAT-validated against real output from the `minisign` 0.12 reference binary**
(both signing *and* verifying — see `src/kat_vectors.zig` and
`src/kat_test.zig`), not just self round-trips. See `SPEC.md` for the wire
format and design notes.

| File | Contents |
|---|---|
| `src/root.zig` | Raw struct codecs, text-file parse/write, `KeyPair`, sign/verify, scrypt seal/open |
| `src/slh.zig`, `slh_vectors.zig` | SLH-DSA-SHA2-128s keys and signatures of minisign 2.0; vectors from the 2.0.1 binary |
| `src/kat_vectors.zig` | Real `minisign`-generated fixtures (keys + signatures), embedded |
| `src/kat_test.zig` | Byte-exact KAT assertions + negative tests |
| `src/blake2b.zig` | `Blake2b512` for streaming digests: AVX2 row-vectorized on x86-64, std's elsewhere, byte-identical |
| `src/burn.zig` | Stack burn for the secret entry points |
| `src/secret.zig` | Secret-key paths shared by `root.zig` and `slh.zig`; not exported |
| `src/sweep_test.zig`, `fuzz_test.zig`, `stackprobe_test.zig`, `stackprobe2_test.zig`, `ctgrind_harness.zig` | No-panic sweep, fuzz driver plumbing, dead-stack probes, ctgrind program |

## Import

```zig
const minisign = @import("minisign");
```

## API surface

```zig
pub const Algorithm = enum { legacy, prehashed };

pub const RawPublicKey = struct { sig_alg: [2]u8, key_number: [8]u8, key: [32]u8 };
pub const RawSecretKey = struct { /* sig_alg/kdf_alg/chk_alg/salt/ops_limit/mem_limit/key_number/secret_key/checksum */ };
pub const RawSignature = struct { sig_alg: [2]u8, key_number: [8]u8, signature: [64]u8 };

pub const KeyPair = struct {
    key_number: [8]u8,
    ed25519: std.crypto.sign.Ed25519.KeyPair,

    // secrets cross the API by pointer: inputs `*const`, results through `out`
    // (zeroed on error), so no frame of ours or the caller's holds a copy
    pub fn generate(out: *KeyPair, io: std.Io) void;
    pub fn publicKey(self: *const KeyPair) RawPublicKey;
    pub fn toRawSecretKeyPlain(self: *const KeyPair, out: *RawSecretKey) void;
};

// scrypt encryption of the secret key (ops_limit_sensitive/mem_limit_sensitive
// are the CLI's own defaults; ops_limit_interactive/mem_limit_interactive the
// lighter preset)
pub fn sealSecretKey(allocator, out: *RawSecretKey, key_pair: *const KeyPair, password: []const u8, salt: [32]u8, ops_limit: u64, mem_limit: usize) !void;
pub fn openSecretKey(allocator, out: *KeyPair, raw: *const RawSecretKey, password: ?[]const u8) !void; // password null only for an unencrypted key

// text file parse (borrows comment slices from the input) / write (to a std.Io.Writer)
pub fn parsePublicKeyFile(text: []const u8) !ParsedPublicKey;
pub fn parseSecretKeyFile(out: *ParsedSecretKey, text: []const u8) !void;
pub fn parseSignatureFile(text: []const u8) !ParsedSignature;
pub fn writePublicKeyFile(w: *std.Io.Writer, untrusted_comment: []const u8, key: RawPublicKey) !void;
pub fn writeSecretKeyFile(w: *std.Io.Writer, untrusted_comment: []const u8, key: *const RawSecretKey) !void;
pub fn writeSignatureFile(w: *std.Io.Writer, untrusted_comment: []const u8, signature: RawSignature, trusted_comment: []const u8, global_signature: [64]u8) !void;

// Comment length: the writers and parsers take any, but a comment over 1002 bytes
// (untrusted) or 8172 (trusted) gives a file minisign refuses to read. Opt-in check:
pub const reference_max_untrusted_comment_len = 1002;
pub const reference_max_trusted_comment_len = 8172;
pub fn checkReferenceComments(untrusted: []const u8, trusted: ?[]const u8) ReferenceCommentError!void;

// sign / verify (whole message resident in RAM)
pub fn signFile(allocator, key_pair: *const KeyPair, message: []const u8, algorithm: Algorithm, trusted_comment: []const u8) !SignedFile;
pub fn verifyFile(allocator, public_key: RawPublicKey, message: []const u8, parsed: ParsedSignature) !void;

// sign / verify a PRECOMPUTED BLAKE2b-512 digest instead — this is what
// lets a caller stream a multi-gigabyte file (e.g. via
// minisign.Blake2b512.update (AVX2-vectorized; std's is byte-identical) in a chunked read loop) rather
// than holding it resident in RAM. Prehashed ("ED") only — the legacy
// ("Ed") algorithm signs raw file bytes directly and cannot stream.
pub fn signDigest(key_pair: *const KeyPair, digest: [64]u8) !RawSignature;
pub fn verifyDigest(public_key: RawPublicKey, digest: [64]u8, sig: RawSignature) !void;
pub fn signFileDigest(allocator, key_pair: *const KeyPair, digest: [64]u8, trusted_comment: []const u8) !SignedFile;
pub fn verifyFileDigest(allocator, public_key: RawPublicKey, digest: [64]u8, parsed: ParsedSignature) !void;
```

## Example

```zig
const minisign = @import("minisign");
const io = ...; // std.Io instance

// Generate a key pair and sign a message.
var kp: minisign.KeyPair = undefined;
minisign.KeyPair.generate(&kp, io);
defer kp.wipe();
const signed = try minisign.signFile(gpa, &kp, message, .prehashed, "release v1.2.3");

var buf: [1024]u8 = undefined;
var w: std.Io.Writer = .fixed(&buf);
try minisign.writeSignatureFile(&w, "signature from minisign secret key", signed.signature, "release v1.2.3", signed.global_signature);

// Verify a signature file against a public key file.
const pk = try minisign.parsePublicKeyFile(pub_key_text);
const parsed = try minisign.parseSignatureFile(sig_file_text);
try minisign.verifyFile(gpa, pk.key, message, parsed); // error.SignatureVerificationFailed / .KeyIdMismatch on failure
```

`openSecretKey` caps the scrypt cost a key file may ask for (`SecretKeyLimits`, libsodium's `*_SENSITIVE` by default; `openSecretKeyLimited` takes others): a hostile file is refused with `error.OpsLimitTooLarge` / `error.MemLimitTooLarge` before any work.

`example/main.zig` is a full `minisign-demo` command-line tool (`-G`/`-S`/`-V`/`-R`/`-C`,
real file I/O, streaming `-S`/`-V` in the default prehashed mode) built entirely on this
public API — the module itself stays buffer-in/writer-out and does no filesystem I/O
(SPEC.md "Out of scope"). Its output has been cross-checked in both directions against
the real `minisign` binary; see the module CHANGELOG.

`minisign.slh` mirrors this for "SL": `KeyPair.generate`, `sealSecretKey`/`openSecretKey`,
`parsePublicKeyFile`/`parseSecretKeyFile`/`parseSignatureFile`/`writeSignatureFile` (3 lines, no global signature),
`signFile`/`signDigest`, `verifyFile`/`verifyDigest` (SHA-256 digest). Key files are written by the top-level
`writePublicKeyFile`/`writeSecretKeyFile`.

## Verify

```
zig build test-minisign --summary all
zig build test-minisign -Doptimize=ReleaseFast --summary all
```

`meta.deps = .{ "entropy", "b64ct", "wipealloc", "slhdsa" }`.

Provenance: clean-room from the minisign wire-format facts in
jedisct1/minisign's `minisign.h`/`minisign.c` (ISC License), cross-checked
byte-exact against the real `minisign` 0.12 binary. One function —
`isPrintableComment` — is a port of minisign.c's `is_printable`; see this
module's own `NOTICE`, which carries the required ISC attribution, and
`SPEC.md`.
