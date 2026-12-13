// SPDX-License-Identifier: MIT

//! What a legacy reader does with `des`: open a `DES-EDE3-CBC` message (decrypt, strip PKCS#7), and
//! run the stream modes over a message that arrives in odd-sized pieces.
//!
//! The key, IV and plaintext are invented for this example and were run through the `openssl enc
//! -des-ede3-cbc|-cfb|-ofb -K <key> -iv <iv>` CLI (OpenSSL 3.5.5); the ciphertexts below are its
//! output, not this module's. CTR (RFC 4344 `3des-ctr`) has no OpenSSL mode, so its check is the
//! RFC's own definition: the keystream is the ECB encryption of the counter blocks iv, iv+1, ...
//! Nothing allocates; every buffer is caller-owned. LEGACY cipher: for old data only.

const std = @import("std");
const des = @import("des");

/// A check that survives every optimize mode (a debug-only assert vanishes in ReleaseFast, and the
/// lanes RUN this example): see `scripts/checks/check-example-assert.py`.
fn must(ok: bool, src: std.builtin.SourceLocation) void {
    if (!ok) std.debug.panic("example check failed at {s}:{d}", .{ src.file, src.line });
}

fn hex(comptime n: usize, s: *const [n * 2]u8) [n]u8 {
    var out: [n]u8 = undefined;
    _ = std.fmt.hexToBytes(&out, s) catch unreachable;
    return out;
}

pub fn main() !void {
    const key = hex(24, "a1b2c3d4e5f60718293a4b5c6d7e8f901122334455667788");
    const iv = hex(8, "0f1e2d3c4b5a6978");
    const msg = "attack at dawn: legacy reader"; // 29 bytes
    var cipher = des.TripleDes.init(key);
    defer cipher.wipe();

    // CBC, as in an OpenSSL-encrypted PEM: whole blocks, PKCS#7 padding on the end.
    var cbc = hex(32, "4b5592689228ce44c8b9f4a1236640b595df6c03e49bbcc012cdb90bfb86aced");
    try des.decryptCbc(cipher, iv, &cbc);
    const n = try des.unpadPkcs7(&cbc);
    must(std.mem.eql(u8, msg, cbc[0..n]), @src());
    must(des.decryptCbc(cipher, iv, cbc[0..7]) == error.InvalidLength, @src()); // not a whole block

    // CFB-64 and OFB-64: any length, any split. Feed the ciphertext in 5-byte pieces.
    const cfb_ct = hex(29, "1acd035f4d75ccda4d32b6754a6aab92e3b6b3761a4db2a33bf6de203c");
    const ofb_ct = hex(29, "1acd035f4d75ccda84d84c0552fc412f66529e064abcbf0a4964ea5d81");
    var cfb = des.Cfb.init(iv);
    defer cfb.wipe();
    var ofb = des.Ofb.init(iv);
    defer ofb.wipe();
    var a = cfb_ct;
    var b = ofb_ct;
    var at: usize = 0;
    while (at < a.len) : (at += 5) {
        const end = @min(at + 5, a.len);
        cfb.decrypt(cipher, a[at..end]);
        ofb.xor(cipher, b[at..end]);
    }
    must(std.mem.eql(u8, msg, &a), @src());
    must(std.mem.eql(u8, msg, &b), @src());

    // CTR (RFC 4344): the same bytes as ECB over the counter blocks, XORed in. The first counter
    // block is near the 2^64 wrap on purpose: ffff...fe, ffff...ff, 0000...00, 0000...01.
    const ctr_iv = hex(8, "fffffffffffffffe");
    var ks: [32]u8 = undefined;
    for (0..4) |i| {
        const c = std.mem.readInt(u64, &ctr_iv, .big) +% i;
        std.mem.writeInt(u64, ks[i * 8 ..][0..8], c, .big);
    }
    try des.encryptEcb(cipher, &ks);
    var ctr_ct: [msg.len]u8 = undefined;
    for (&ctr_ct, msg, ks[0..msg.len]) |*o, p, k| o.* = p ^ k;
    var ctr = des.Ctr.init(ctr_iv);
    defer ctr.wipe();
    var c = ctr_ct;
    ctr.xor(cipher, c[0..11]);
    ctr.xor(cipher, c[11..]);
    must(std.mem.eql(u8, msg, &c), @src());

    std.debug.print("des example: CBC, CFB, OFB and CTR round trips ok\n", .{});
}
