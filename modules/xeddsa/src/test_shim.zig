// SPDX-License-Identifier: MIT

//! Test-only by-value adapters over the pointer / out-parameter API. The
//! public secret-handling entry points take secrets by `*const` (so no copy
//! sits in a returned-by-value temporary, see `burn.zig`); the KAT, the
//! in-file tests and the constant-time harness are easier to read with
//! values. Never imported outside tests / the harness.

const xed = @import("root.zig");

pub const xeddsa = struct {
    pub fn sign(priv: [32]u8, msg: []const u8, z: xed.RandomData) xed.Signature {
        return xed.sign(&priv, msg, z);
    }

    pub const libsignal = struct {
        pub fn sign(priv: [32]u8, msg: []const u8, z: xed.RandomData) xed.Signature {
            return xed.libsignal.sign(&priv, msg, z);
        }
    };
};
