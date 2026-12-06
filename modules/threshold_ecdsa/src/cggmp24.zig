// SPDX-License-Identifier: MIT

//! cggmp24 — the instantiation layer of CGGMP24 as the Dfns crate `cggmp24` 0.7.0
//! (LFDT-Lockness/cggmp21, MIT OR Apache-2.0) builds it: the `udigest` encoding, the
//! `rand_hash` challenge PRG, hash-to-scalar and integer sampling (P1), and the
//! zero-knowledge proofs (P2), each byte-for-byte against the P0 oracle's fixtures
//! (`tools/cggmp24/`). The existing GG18/GG20 layer of this module is untouched; the
//! protocols move onto this layer in P3.

pub const params = @import("cggmp24/params.zig");
pub const num = @import("cggmp24/num.zig");
pub const encode = @import("cggmp24/encode.zig");
pub const hashrng = @import("cggmp24/hashrng.zig");

test {
    _ = params;
    _ = num;
    _ = encode;
    _ = hashrng;
    _ = @import("cggmp24/encoding_test.zig");
}
