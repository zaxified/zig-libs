// SPDX-License-Identifier: MIT

//! Review 2026-12-22: the parameter space and the reference vectors the
//! first KAT table left out. NIST SP 800-38C Appendix C Examples 1, 2 and 4
//! (nonce 7, 8 and 13 bytes, tags 4, 6 and 14 bytes, the 65536-byte additional
//! data of Example 4), every tag length 4..16 against every nonce length 7..13
//! from OpenSSL (`tools/ccm_kats.py profiles`), and in-place operation.

const std = @import("std");
const testing = std.testing;
const crypto = std.crypto;
const hex = @import("testkit").hex.literal;
const root = @import("root.zig");

const Aes128 = crypto.core.aes.Aes128;

/// SHA-256 counter expansion of `label`, the same as `tools/ccm_kats.py`.
fn expand(label: []const u8, out: []u8) void {
    var i: usize = 0;
    var ctr: usize = 0;
    while (i < out.len) : (ctr += 1) {
        var name: [32]u8 = undefined;
        const s = std.mem.print(&name, "{s}-{d}", .{ label, ctr }) catch unreachable;
        var d: [32]u8 = undefined;
        crypto.hash.sha2.Sha256.hash(s, &d, .{});
        const n = @min(32, out.len - i);
        @memcpy(out[i..][0..n], d[0..n]);
        i += n;
    }
}

const key_a = hex("404142434445464748494a4b4c4d4e4f");

test "NIST SP 800-38C Appendix C Example 1: 7-byte nonce, 4-byte tag" {
    const C = root.Ccm(Aes128, 4, 7);
    const nonce = hex("10111213141516");
    const ad = hex("0001020304050607");
    const pt = hex("20212223");
    const want = hex("7162015b4dac255d");
    var c: [4]u8 = undefined;
    var tag: [4]u8 = undefined;
    try C.encrypt(&c, &tag, &pt, &ad, nonce, key_a);
    try testing.expectEqualSlices(u8, want[0..4], &c);
    try testing.expectEqualSlices(u8, want[4..], &tag);
    var back: [4]u8 = undefined;
    try C.decrypt(&back, &c, tag, &ad, nonce, key_a);
    try testing.expectEqualSlices(u8, &pt, &back);
}

test "NIST SP 800-38C Appendix C Example 2: 8-byte nonce, 6-byte tag" {
    const C = root.Ccm(Aes128, 6, 8);
    const nonce = hex("1011121314151617");
    const ad = hex("000102030405060708090a0b0c0d0e0f");
    const pt = hex("202122232425262728292a2b2c2d2e2f");
    const want = hex("d2a1f0e051ea5f62081a7792073d593d1fc64fbfaccd");
    var c: [16]u8 = undefined;
    var tag: [6]u8 = undefined;
    try C.encrypt(&c, &tag, &pt, &ad, nonce, key_a);
    try testing.expectEqualSlices(u8, want[0..16], &c);
    try testing.expectEqualSlices(u8, want[16..], &tag);
    var back: [16]u8 = undefined;
    try C.decrypt(&back, &c, tag, &ad, nonce, key_a);
    try testing.expectEqualSlices(u8, &pt, &back);
}

test "NIST SP 800-38C Appendix C Example 4: 13-byte nonce, 14-byte tag, 65536 bytes of additional data (6-byte length form)" {
    const C = root.Ccm(Aes128, 14, 13);
    const nonce = hex("101112131415161718191a1b1c");
    const pt = hex("202122232425262728292a2b2c2d2e2f303132333435363738393a3b3c3d3e3f");
    const want = hex("69915dad1e84c6376a68c2967e4dab615ae0fd1faec44cc484828529463ccf72b4ac6bec93e8598e7f0dadbcea5b");
    const ad = try testing.allocator.alloc(u8, 65536);
    defer testing.allocator.free(ad);
    for (ad, 0..) |*b, i| b.* = @truncate(i);
    var c: [32]u8 = undefined;
    var tag: [14]u8 = undefined;
    try C.encrypt(&c, &tag, &pt, ad, nonce, key_a);
    try testing.expectEqualSlices(u8, want[0..32], &c);
    try testing.expectEqualSlices(u8, want[32..], &tag);
    var back: [32]u8 = undefined;
    try C.decrypt(&back, &c, tag, ad, nonce, key_a);
    try testing.expectEqualSlices(u8, &pt, &back);
}

const Row = struct { tag_len: usize, nonce_len: usize, out: []const u8 };

/// AES-128, additional data 21 bytes, message 35 bytes, inputs from `expand`.
const profile_kats = [_]Row{
    .{ .tag_len = 4, .nonce_len = 7, .out = "156629d7b934ae8c7290e7259a23a8579d0fa0b78ad88e6265b6009502ab24080cd389a620465a" },
    .{ .tag_len = 4, .nonce_len = 8, .out = "e99caef68d18fa889f7c1d58c28b4472220baafc3003d6e9f43ca8835362668e83ab0d752a7328" },
    .{ .tag_len = 4, .nonce_len = 9, .out = "373e57ecb122db7f0db181bf166c7d54dbf1284e921c363e8003a49417f0ea62c916f0cfd612a7" },
    .{ .tag_len = 4, .nonce_len = 10, .out = "dd4556a21b14c01425a5374c8229d5f85d4aeb37683f43f135e5aef16c0e107530af696aee129d" },
    .{ .tag_len = 4, .nonce_len = 11, .out = "1322ecfe545ca149be1ee9f9ffd53b29130649fce2eb86305702aa996ceca8e33bb2c9abcd2262" },
    .{ .tag_len = 4, .nonce_len = 12, .out = "21ff5372fc6f9ac1e16d7b8dd041340cd2d7c3ae3aec29fff6ede71f18e8f07df6fbe144c7ac55" },
    .{ .tag_len = 4, .nonce_len = 13, .out = "45f38f6b56d0abd920be844fbf23c1ffc2482b9a073d1ed4a8753f0948c6c9d25eb04617737c07" },
    .{ .tag_len = 6, .nonce_len = 7, .out = "156629d7b934ae8c7290e7259a23a8579d0fa0b78ad88e6265b6009502ab24080cd3898bc27c29c6d6" },
    .{ .tag_len = 6, .nonce_len = 8, .out = "e99caef68d18fa889f7c1d58c28b4472220baafc3003d6e9f43ca8835362668e83ab0df361b93b7ae3" },
    .{ .tag_len = 6, .nonce_len = 9, .out = "373e57ecb122db7f0db181bf166c7d54dbf1284e921c363e8003a49417f0ea62c916f0eb8243531243" },
    .{ .tag_len = 6, .nonce_len = 10, .out = "dd4556a21b14c01425a5374c8229d5f85d4aeb37683f43f135e5aef16c0e107530af6948b9a970fbc9" },
    .{ .tag_len = 6, .nonce_len = 11, .out = "1322ecfe545ca149be1ee9f9ffd53b29130649fce2eb86305702aa996ceca8e33bb2c95259203e4706" },
    .{ .tag_len = 6, .nonce_len = 12, .out = "21ff5372fc6f9ac1e16d7b8dd041340cd2d7c3ae3aec29fff6ede71f18e8f07df6fbe15d4ad4a84d7c" },
    .{ .tag_len = 6, .nonce_len = 13, .out = "45f38f6b56d0abd920be844fbf23c1ffc2482b9a073d1ed4a8753f0948c6c9d25eb046b775d4cf8dde" },
    .{ .tag_len = 8, .nonce_len = 7, .out = "156629d7b934ae8c7290e7259a23a8579d0fa0b78ad88e6265b6009502ab24080cd389502be5cf55feabd0" },
    .{ .tag_len = 8, .nonce_len = 8, .out = "e99caef68d18fa889f7c1d58c28b4472220baafc3003d6e9f43ca8835362668e83ab0d734e539d446de0a0" },
    .{ .tag_len = 8, .nonce_len = 9, .out = "373e57ecb122db7f0db181bf166c7d54dbf1284e921c363e8003a49417f0ea62c916f0e0f235b2b5026864" },
    .{ .tag_len = 8, .nonce_len = 10, .out = "dd4556a21b14c01425a5374c8229d5f85d4aeb37683f43f135e5aef16c0e107530af69ed6074f879caf9d2" },
    .{ .tag_len = 8, .nonce_len = 11, .out = "1322ecfe545ca149be1ee9f9ffd53b29130649fce2eb86305702aa996ceca8e33bb2c95de7a2d54eff5b6e" },
    .{ .tag_len = 8, .nonce_len = 12, .out = "21ff5372fc6f9ac1e16d7b8dd041340cd2d7c3ae3aec29fff6ede71f18e8f07df6fbe15eaca3a5aee4a6d1" },
    .{ .tag_len = 8, .nonce_len = 13, .out = "45f38f6b56d0abd920be844fbf23c1ffc2482b9a073d1ed4a8753f0948c6c9d25eb046ed8b8ab2a737a47d" },
    .{ .tag_len = 10, .nonce_len = 7, .out = "156629d7b934ae8c7290e7259a23a8579d0fa0b78ad88e6265b6009502ab24080cd389b39ca5db2f8a3a8dbc18" },
    .{ .tag_len = 10, .nonce_len = 8, .out = "e99caef68d18fa889f7c1d58c28b4472220baafc3003d6e9f43ca8835362668e83ab0d4680979ed5b300fc4734" },
    .{ .tag_len = 10, .nonce_len = 9, .out = "373e57ecb122db7f0db181bf166c7d54dbf1284e921c363e8003a49417f0ea62c916f0e8cdb9488f25eb7c11ff" },
    .{ .tag_len = 10, .nonce_len = 10, .out = "dd4556a21b14c01425a5374c8229d5f85d4aeb37683f43f135e5aef16c0e107530af698fb0ff154c465db4c4fc" },
    .{ .tag_len = 10, .nonce_len = 11, .out = "1322ecfe545ca149be1ee9f9ffd53b29130649fce2eb86305702aa996ceca8e33bb2c9a08b3827de7a26bdc041" },
    .{ .tag_len = 10, .nonce_len = 12, .out = "21ff5372fc6f9ac1e16d7b8dd041340cd2d7c3ae3aec29fff6ede71f18e8f07df6fbe1b84e4d068a12ed24b4dd" },
    .{ .tag_len = 10, .nonce_len = 13, .out = "45f38f6b56d0abd920be844fbf23c1ffc2482b9a073d1ed4a8753f0948c6c9d25eb046ac7315871ebcbe50d5e3" },
    .{ .tag_len = 12, .nonce_len = 7, .out = "156629d7b934ae8c7290e7259a23a8579d0fa0b78ad88e6265b6009502ab24080cd389b699f65e4c7f3469aa22f7c6" },
    .{ .tag_len = 12, .nonce_len = 8, .out = "e99caef68d18fa889f7c1d58c28b4472220baafc3003d6e9f43ca8835362668e83ab0d02a0aab7d495405b7e6a65d8" },
    .{ .tag_len = 12, .nonce_len = 9, .out = "373e57ecb122db7f0db181bf166c7d54dbf1284e921c363e8003a49417f0ea62c916f00fa66da827026bc63ba712a8" },
    .{ .tag_len = 12, .nonce_len = 10, .out = "dd4556a21b14c01425a5374c8229d5f85d4aeb37683f43f135e5aef16c0e107530af69c694a7d4bdcada08453da999" },
    .{ .tag_len = 12, .nonce_len = 11, .out = "1322ecfe545ca149be1ee9f9ffd53b29130649fce2eb86305702aa996ceca8e33bb2c9d67db79c53ed030a57a45be9" },
    .{ .tag_len = 12, .nonce_len = 12, .out = "21ff5372fc6f9ac1e16d7b8dd041340cd2d7c3ae3aec29fff6ede71f18e8f07df6fbe1c67911216d9115c2d7da2c87" },
    .{ .tag_len = 12, .nonce_len = 13, .out = "45f38f6b56d0abd920be844fbf23c1ffc2482b9a073d1ed4a8753f0948c6c9d25eb04690be36db0896bd7bf7f6166e" },
    .{ .tag_len = 14, .nonce_len = 7, .out = "156629d7b934ae8c7290e7259a23a8579d0fa0b78ad88e6265b6009502ab24080cd3896d541e4ced113c2e02888a64b5ee" },
    .{ .tag_len = 14, .nonce_len = 8, .out = "e99caef68d18fa889f7c1d58c28b4472220baafc3003d6e9f43ca8835362668e83ab0dd0a7f56559ecd32f6051666f590b" },
    .{ .tag_len = 14, .nonce_len = 9, .out = "373e57ecb122db7f0db181bf166c7d54dbf1284e921c363e8003a49417f0ea62c916f08842e1c84ddfa3cdea88adaea148" },
    .{ .tag_len = 14, .nonce_len = 10, .out = "dd4556a21b14c01425a5374c8229d5f85d4aeb37683f43f135e5aef16c0e107530af699097d1c441e208e769b4e5a06cf5" },
    .{ .tag_len = 14, .nonce_len = 11, .out = "1322ecfe545ca149be1ee9f9ffd53b29130649fce2eb86305702aa996ceca8e33bb2c93eb1ac629c80023426a9b6d578aa" },
    .{ .tag_len = 14, .nonce_len = 12, .out = "21ff5372fc6f9ac1e16d7b8dd041340cd2d7c3ae3aec29fff6ede71f18e8f07df6fbe1a8cb44c41f5b660bb2d0acf6e1ad" },
    .{ .tag_len = 14, .nonce_len = 13, .out = "45f38f6b56d0abd920be844fbf23c1ffc2482b9a073d1ed4a8753f0948c6c9d25eb04618213adf41db8720b23f75e6bcde" },
    .{ .tag_len = 16, .nonce_len = 7, .out = "156629d7b934ae8c7290e7259a23a8579d0fa0b78ad88e6265b6009502ab24080cd38998d035bc3af6dacc1608c013df62ea25" },
    .{ .tag_len = 16, .nonce_len = 8, .out = "e99caef68d18fa889f7c1d58c28b4472220baafc3003d6e9f43ca8835362668e83ab0dca5618570f37628837e2017c08f97010" },
    .{ .tag_len = 16, .nonce_len = 9, .out = "373e57ecb122db7f0db181bf166c7d54dbf1284e921c363e8003a49417f0ea62c916f06c62fb6fa539b2f637cec1390353a712" },
    .{ .tag_len = 16, .nonce_len = 10, .out = "dd4556a21b14c01425a5374c8229d5f85d4aeb37683f43f135e5aef16c0e107530af69e2ad73b605f71c3b241788206c0c9adf" },
    .{ .tag_len = 16, .nonce_len = 11, .out = "1322ecfe545ca149be1ee9f9ffd53b29130649fce2eb86305702aa996ceca8e33bb2c9b05a1633a4964f5efd52262cf24a82c2" },
    .{ .tag_len = 16, .nonce_len = 12, .out = "21ff5372fc6f9ac1e16d7b8dd041340cd2d7c3ae3aec29fff6ede71f18e8f07df6fbe1b8b6af3dcbcd3153a785dfdc1688bebe" },
    .{ .tag_len = 16, .nonce_len = 13, .out = "45f38f6b56d0abd920be844fbf23c1ffc2482b9a073d1ed4a8753f0948c6c9d25eb046c738a6e80ef3305abe500d0b179b0165" },
};

test "every tag length 4..16 with every nonce length 7..13 against OpenSSL" {
    var ran: usize = 0;
    inline for (.{ 4, 6, 8, 10, 12, 14, 16 }) |t| {
        inline for (.{ 7, 8, 9, 10, 11, 12, 13 }) |n| {
            const C = root.Ccm(Aes128, t, n);
            var key: [16]u8 = undefined;
            expand("key", &key);
            var nonce: [n]u8 = undefined;
            expand("nonce", &nonce);
            var ad: [21]u8 = undefined;
            expand("ad", &ad);
            var pt: [35]u8 = undefined;
            expand("pt", &pt);
            for (profile_kats) |k| {
                if (k.tag_len != t or k.nonce_len != n) continue;
                var want: [35 + t]u8 = undefined;
                _ = try std.fmt.hexToBytes(&want, k.out);
                var c: [35]u8 = undefined;
                var tag: [t]u8 = undefined;
                try C.encrypt(&c, &tag, &pt, &ad, nonce, key);
                try testing.expectEqualSlices(u8, want[0..35], &c);
                try testing.expectEqualSlices(u8, want[35..], &tag);
                var back: [35]u8 = undefined;
                try C.decrypt(&back, &c, tag, &ad, nonce, key);
                try testing.expectEqualSlices(u8, &pt, &back);
                ran += 1;
            }
        }
    }
    try testing.expectEqual(@as(usize, 49), ran);
}

test "in place: seal and open with the output buffer the input buffer" {
    const C = root.Aes128Ccm8;
    const key: [16]u8 = @splat(0x21);
    const nonce: [12]u8 = @splat(0x22);
    var buf: [37]u8 = undefined;
    for (&buf, 0..) |*b, i| b.* = @truncate(i *% 5 +% 1);
    const plain = buf;
    var ref: [37]u8 = undefined;
    var ref_tag: [8]u8 = undefined;
    try C.encrypt(&ref, &ref_tag, &plain, "hdr", nonce, key);
    var tag: [8]u8 = undefined;
    try C.encrypt(&buf, &tag, &buf, "hdr", nonce, key);
    try testing.expectEqualSlices(u8, &ref, &buf);
    try testing.expectEqualSlices(u8, &ref_tag, &tag);
    try C.decrypt(&buf, &buf, tag, "hdr", nonce, key);
    try testing.expectEqualSlices(u8, &plain, &buf);
    // refused in place: nothing of the plaintext is left in the buffer
    try C.encrypt(&buf, &tag, &buf, "hdr", nonce, key);
    tag[0] ^= 1;
    try testing.expectError(error.AuthenticationFailed, C.decrypt(&buf, &buf, tag, "hdr", nonce, key));
    try testing.expect(std.mem.allEqual(u8, &buf, 0));
}

test "the tag is checked before anything is returned: a refused open leaves no byte of the plaintext" {
    const C = root.Aes256Ccm;
    const key: [32]u8 = @splat(0x31);
    const nonce: [12]u8 = @splat(0x32);
    const pt = "a secret that must not leak on a bad tag, 0123456789";
    var c: [pt.len]u8 = undefined;
    var tag: [16]u8 = undefined;
    try C.encrypt(&c, &tag, pt, "", nonce, key);
    var m: [pt.len]u8 = @splat(0xee);
    for (0..16) |i| {
        var bad = tag;
        bad[i] ^= 0x80;
        try testing.expectError(error.AuthenticationFailed, C.decrypt(&m, &c, bad, "", nonce, key));
        try testing.expect(std.mem.allEqual(u8, &m, 0));
        @memset(&m, 0xee);
    }
}
