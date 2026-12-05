// SPDX-License-Identifier: MIT

//! Golden PKCS#10 request over the ML-DSA-44 seed `0x21 * 32` for `a.example`
//! (`x509.csrDer`; ML-DSA is deterministic here, so the bytes are fixed).
//! Cross-check recorded 2026-12-05: `openssl req -in <this PEM> -verify -noout`
//! with OpenSSL 3.5.5 answers "self-signature verify OK" and reads the key as
//! ML-DSA-44 (RFC 9881). The test in `signing_ca_test.zig` pins the bytes.

pub const pem =
    \\-----BEGIN CERTIFICATE REQUEST-----
    \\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
    \\-----END CERTIFICATE REQUEST-----
++ "\n";
