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
pub const common = @import("cggmp24/common.zig");
pub const pi_sch = @import("cggmp24/pi_sch.zig");
pub const pi_elog = @import("cggmp24/pi_elog.zig");
pub const pi_enc = @import("cggmp24/pi_enc.zig");
pub const pi_enc_elg = @import("cggmp24/pi_enc_elg.zig");
pub const pi_aff_g = @import("cggmp24/pi_aff_g.zig");
pub const pi_mod = @import("cggmp24/pi_mod.zig");
pub const pi_fac = @import("cggmp24/pi_fac.zig");
pub const pi_prm = @import("cggmp24/pi_prm.zig");
pub const protocol = @import("cggmp24/protocol.zig");
pub const aux_info = @import("cggmp24/aux_info.zig");
pub const keygen = @import("cggmp24/keygen.zig");
pub const signing = @import("cggmp24/signing.zig");
pub const hd = @import("cggmp24/hd.zig");
/// SINGLE POINT OF FAILURE: trusted dealer (key import) and secret-key reconstruction (key
/// export), the crate's `spof` feature. Read `spof.zig`'s doc before calling anything here.
pub const spof = @import("cggmp24/spof.zig");
/// In-process lockstep driver (all parties in one process; tests, examples), the crate's
/// `round_based::sim` analogue.
pub const sim = @import("cggmp24/sim.zig");
/// Presignature persistence: `dangerousToBytes` / `dangerousFromBytes` (the crate's
/// `dangerous_to_wire` / `dangerous_from_wire`) bound to key, signer, path and key epoch,
/// and a take-once `PresignaturePool` over a caller's `PresignatureStore`.
pub const presignature_store = @import("cggmp24/presig_store.zig");
/// The layer's own wire format: strict, versioned binary encodings of every protocol
/// message, the presignature public data and the key material (secrets only through
/// `encodeSecret` / `decodeSecret`), each with a documented maximum length.
pub const codec = @import("cggmp24/codec.zig");
/// The crate's serde JSON, written and read (interoperability with Rust parties and key
/// material moved between the implementations).
pub const interop = @import("cggmp24/interop.zig");

test {
    _ = params;
    _ = num;
    _ = encode;
    _ = hashrng;
    _ = common;
    _ = pi_sch;
    _ = pi_elog;
    _ = pi_enc;
    _ = pi_enc_elg;
    _ = pi_aff_g;
    _ = pi_mod;
    _ = pi_fac;
    _ = pi_prm;
    _ = protocol;
    _ = aux_info;
    _ = keygen;
    _ = signing;
    _ = hd;
    _ = spof;
    _ = sim;
    _ = presignature_store;
    _ = codec;
    _ = interop;
    _ = @import("cggmp24/encoding_test.zig");
    _ = @import("cggmp24/transcript_test.zig");
    _ = @import("cggmp24/protocol_test.zig");
    _ = @import("cggmp24/zig_run_test.zig");
    _ = @import("cggmp24/hd_test.zig");
    _ = @import("cggmp24/data_to_sign_test.zig");
    _ = @import("cggmp24/spof_test.zig");
    _ = @import("cggmp24/sim_test.zig");
    _ = @import("cggmp24/presig_store_test.zig");
    _ = @import("cggmp24/codec_test.zig");
    _ = @import("cggmp24/interop_test.zig");
    _ = @import("cggmp24/shapes_test.zig");
}
