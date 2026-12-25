// SPDX-License-Identifier: MIT

//! dkim — DomainKeys Identified Mail: sign and verify mail (RFC 6376 with the updates of
//! RFC 8301 and RFC 8463: `rsa-sha256` and `ed25519-sha256`).
//!
//! No DNS, no clock and no key files inside: the caller gives the key record for a name, the
//! time, and the private key as a value. A message goes in in pieces of any size, the header
//! section first; the body is never stored.
//!
//!     var verdicts = try dkim.verify(gpa, message, .{ .lookupFn = myTxtLookup }, now, .{});
//!     defer verdicts.deinit();
//!     for (verdicts.results) |r| if (r.status == .pass) use(r.domain);
//!
//!     var signature = try dkim.sign(gpa, message, .{
//!         .domain = "example.com", .selector = "s2026", .key = .{ .ed25519 = &pair },
//!     }, now);
//!     defer signature.deinit();
//!     // signature.field, then the message

const std = @import("std");

pub const meta = .{
    .doc = "DKIM mail signatures (RFC 6376, 8301, 8463): sign and verify rsa-sha256 and ed25519-sha256, both canonicalizations, body streamed, DNS and time from the caller.",
    .platform_note = "any",
    .targets = .{ .linux64, .linux32, .windows, .wasm32 },
    .platform = .any,
    .role = .both,
    .concurrency = .reentrant,
    .model_after = "go-msgauth dkim, mail-auth, dkimpy",
    .deps = .{ "rsa", "ct25519", "unitext" },
};

const verify_impl = @import("verify.zig");
const sign_impl = @import("sign.zig");
const record = @import("record.zig");
const idna_impl = @import("idna.zig");

pub const ToAscii = idna_impl.ToAscii;
pub const idnaToAscii = idna_impl.idnaToAscii;

pub const Canonicalization = @import("canon.zig").Canonicalization;
pub const Algorithm = verify_impl.Algorithm;

pub const verify = verify_impl.verify;
pub const Verifier = verify_impl.Verifier;
pub const VerifyOptions = verify_impl.VerifyOptions;
pub const Verification = verify_impl.Verification;
pub const Result = verify_impl.Result;
pub const Status = verify_impl.Status;
pub const Reason = verify_impl.Reason;
pub const Lookup = verify_impl.Lookup;
pub const Answer = verify_impl.Answer;

pub const sign = sign_impl.sign;
pub const Signer = sign_impl.Signer;
pub const SignOptions = sign_impl.SignOptions;
pub const Signature = sign_impl.Signature;
pub const Key = sign_impl.Key;
/// What `Signer.init` refuses, and what signing the message can end in.
pub const InitError = sign_impl.InitError;
pub const FinishError = sign_impl.FinishError;
// `Format`, `KeyQuery`, `Checked`, `checkDigest` and `signData` are for modules of this
// repository, like `parts`; they may change between releases.
pub const Format = verify_impl.Format;
pub const KeyQuery = verify_impl.KeyQuery;
pub const Checked = verify_impl.Checked;
pub const checkDigest = verify_impl.checkDigest;
pub const signData = sign_impl.signData;
pub const max_signature_len = sign_impl.max_signature_len;

/// For modules of this repository that write formats of the same construction; may change between
/// releases.
pub const parts = struct {
    pub const tags = @import("tags.zig");
    pub const canon = @import("canon.zig");
    pub const header = @import("header.zig");
    pub const Folder = sign_impl.Folder;
};

/// A header section that cannot be read: an error of the call, not a verdict.
pub const MessageError = @import("header.zig").Error;
pub const default_signed_headers = sign_impl.default_signed_headers;
pub const max_signed_headers = sign_impl.max_signed_headers;
pub const min_signing_bits = sign_impl.min_signing_bits;

pub const KeyRecord = record.KeyRecord;
pub const KeyType = record.KeyType;

test {
    _ = @import("tags.zig");
    _ = @import("canon.zig");
    _ = @import("header.zig");
    _ = @import("record.zig");
    _ = @import("idna.zig");
    _ = @import("verify.zig");
    _ = @import("sign.zig");
    _ = @import("vectors_test.zig");
    _ = @import("roundtrip_test.zig");
    _ = @import("fuzz_test.zig");
}
