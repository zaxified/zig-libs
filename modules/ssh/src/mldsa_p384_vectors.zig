// SPDX-License-Identifier: MIT

//! The `ssh-mldsa87-p384` example of draft-ietf-sshm-composite-sigs-04
//! (2026-12-23, "Example keys and signatures"): the public key blob, the
//! `string composite_private_key` that follows it in the private encoding,
//! and a signature blob, each from the draft's hex dump, here in base64. The
//! 80-byte secret is SHAKE256 of `seed_text`.

const std = @import("std");

pub const seed_text = "We have time to grow old. The air is full of our cries";
pub const message = "Was I sleeping, while the others suffered?";

pub const public_blob = decode(2717, public_b64);
pub const private_string = decode(89, private_b64);
pub const signature_blob = decode(4755, signature_b64);

fn decode(comptime n: usize, comptime text: []const u8) [n]u8 {
    @setEvalBranchQuota(200_000);
    var out: [n]u8 = undefined;
    std.base64.standard.Decoder.decode(&out, text) catch unreachable;
    return out;
}

const public_b64 =
    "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" ++
    "6Q/vez8XKvAwuPOZoEWyLWk=";
const private_b64 =
    "AAAAVWiS5daAKzGw+OLx/1VBhKoPLFRojadZbBLFVWF+fI5UAAAAMQCVN0ppqtYhpTU01xH8TDlLpDA1KZggkb/SGsRqSJKi402l" ++
    "5DeKDDhR2mROGb5k5tI=";
const signature_b64 =
    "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";
