// SPDX-License-Identifier: MIT

//! Test-only by-value adapters over the pointer / out-parameter API. The
//! public secret-handling entry points take secrets by `*const` and return
//! them through `out` (so no copy sits in a returned-by-value temporary, see
//! `burn.zig`); the in-file tests and the constant-time harness are
//! easier to read with values. Never imported outside tests / the harness.

const std = @import("std");
const rat = @import("ratchet.zig");

pub const State = struct {
    pub fn initAlice(sk: [32]u8, ad: [rat.associated_data_length]u8, bob_pub: [32]u8, io: std.Io) rat.AgreementError!rat.State {
        var out: rat.State = undefined;
        try rat.State.initAlice(&sk, ad, bob_pub, io, &out);
        return out;
    }

    pub fn initBob(sk: [32]u8, ad: [rat.associated_data_length]u8, kp: std.crypto.dh.X25519.KeyPair) rat.State {
        var out: rat.State = undefined;
        rat.State.initBob(&sk, ad, &kp, &out);
        return out;
    }
};
