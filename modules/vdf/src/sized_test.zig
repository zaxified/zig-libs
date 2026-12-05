// SPDX-License-Identifier: MIT

//! Per-width tests for `Vdf(bits)` / `Group(bits)` (moduli other than 2048 bits).
//! The `eval` values are KATs computed with Python big integers from OpenSSL-generated
//! RSA moduli (recipe: `../tools/gen_sized_kats.py`); the rest are round trips and
//! tamper cases through the public prove/verify.

const std = @import("std");
const testing = std.testing;
const root = @import("root.zig");

// 1024 bits, T = 1000
const n1024_hex = "ae98f6b5cbab2146a8941d54a89e998cc900af874f559e30b505734bfef3782391b63463f4e65db45feee12226c34673dbea76f2b9e4bd2e6c8a11e5cbc2f671d9baad84d5386bc249fbdb9f00fe5cbbc42c08448b98ec9da80d9fa48db00e48a2e567faa698e3dc3aa958261f016d3a988c45a889907eeab2975a1be1c83add";
const y1024_hex = "3ea7c0d6875f12276a3cf543b18f73e0ad62b5c60dd2484894d813fce1825993419541f103dcd79d189f751541be00fea93c626ff475c7c977246827e3a2347f8a51c0c705c7df87649a4748d2be9f73efdf8496af295d82c06f4cc8ca4afee16965021092dc2a464970f2fc8ec39b2398943178c112d6ba5664270717815ccb";
// 3072 bits, T = 1000
const n3072_hex = "8a32fdffbf34a9fb46c21b7d25072ac94cf5c8dc11f7468a9285abbca44f6bb948937e8738f77f00681be9da37214b1ab250ade5e32abb5b36e3109d6bb34da87a295d74d7f59fe104b525d99472e9df11dd06f49e431856ff422536ae9821a756986a6857b5526b4acbb77c52398f8577c1f840ef13682f25a1b5dd796dcadfee3564cf8cf37d3ef88af9f09a11c7e652966b87e88bb1a155128903768e97296c41ad9b93abca176f71defe8846c080655bb073f9378ea541c2a0cd49c87af578a397dca0d6e5104feafd61445f556e228d4aad85ea36b303e5394b5419d830e03d7c099f4f88744b4f70bfc857cf1485b5a5c40037c9ec57a3f84c775544f713b10088ae00fdd225e5aa9272e9728d33a9d0c03679f2b7453a9d66ef5385686ebc890727f9828c130b985c43b593366db544f1d84b910495e0161e9101ecf4f090eae3f1fd915c7a54a85f44bf8b02f2c86523895706009b0afd351ba446c246ea76c348e1e3b83c5cf8aa4a6e9351d3d99d0c1531cb38853f801f43c69b99";
const y3072_hex = "17a685b00016eeb87fc6225eea5a072903527b13312349aca7d956ec2f1b6c9e44680e90d578e6703876a94331a72f70e4ea80aa4a30749c8ded9685985ae801eccb001f1036859170fa7b8656ee31567dcb023b35d465bc3b554d3c550b60f3ff0743a27ead74617cf66b50413abccd03910ffb580f787828745f709f639a888ab0678663f0e3ab65af255eaae804d41fae87de82821d2455d3a7e880861e8c9dfad9cca29539fcd253413722a5bf6720716b249efe365c8772ede0667938a2fc9726f29c6332c9acb84cef2e1341480bd2c540ee7570d3f291ad89cad351f819ea0360145106fb6fa1ebea82f619aff9d2dc7542b26be8a8036985a0dcdfe5046f6e6fb87f41648878d4ea9355c15f55558cebeb7882b1dbe621eaa3dd4f45bc4e77affbb5cabd0090b44a7e5d5585e0a9203728bdd41758ae65d82974d34af02fedbfaeb6286c27a32d4c2f96400f858f9eb4f4e0996a3fe7376f23b282caf20a0a7595b762da76d579796f95ea319cea48108dc1bce1acddfb7c5e0a650f";
// 4096 bits, T = 1000
const n4096_hex = "c57f858fcb6f9bc2ba99267d7bd97a6ef4e8ec7ae22bbc62113540357ab037c480520152ce8d5aa82635a9a4984f68bc810f763a438bc961fdcf988265e2b7225da5dc005cbe7a0fcf4cc8650b53a99cb476f9b3fda98770676b4997502b966b686a6e709006a5cf4553d50a9aa4653003d0d0c21359f09b2960856f5cfaf17865d0d082bccad3bc5dd30ea4fd8c5ea23458638a5f886ac164e74072312fca83c559b600a6aa785c71c443d58447af6fa7802a40ea522826803e477c8b1e55e43f5f258823b06729bcc4d4f75c659dc7ca33cb4461f6f70adb6216220c2bfb7daa89010ed98af5559568767a8588f35fcc75c93628fefd620e35a59d58b8d2d9e94e55d8670e4e6aafb80f3b50699488ca074886d340dbb3352a7d13e7112789da2fbfc834b7493d6e710c26ff8713a1e0359d8769dcff191f31e74311d3bb5864149d6b8b66e478ac32990341209158c9a30348d22af93622935a6b4dfb7f7a66611aedeab17a0f0184d803503959456bdf9637e3d31ae2984d572a8817cd9f6741a9b36b9f94f4d0687a4f6531702ee26e2deef5e89b55064372297fe00ccaa294ca95a1ec0253008be55402fca1fb7182c3ee27c970f5286a3b78d72a00b6ad9a9b765fa3ae68fa55b0ce9041643978a3f80b543a6bcdd98e66f21b75f32da81426daa5ad4af307f8db61947739f8f1ae4840e2dce8ff2a034b097e4eaa3b";
const y4096_hex = "2e97f752d35749b507b014f5164a93876eb03e5f81f2e7c6eed755ba7043cbb89a2c03727e241bfe7de30d265cfc21bc69444eab0da4ae97d683f29804b37a33a6cf4469a3c7d0ca8e758961ce39840913908c7004f012874371e97344ccdbead808cd2593c025e74e01c4324d9109a1055042ae716e0b4efb3b89d93b5b3661b9546dcb65f5f41eb9c4e2f29cc9f295207223c284472751a5e9345b5dd75a6a315bd44d323b6a27495ff76fca606c6e165f48e0d52352ca7ee17fb0e5f1c6561cf2d5c613923e774df5832e1f52c535da41fa599e46b19ec15d2294964b8cbc336d8fe70ca98c65967923083af5d24ef5e6fb5da5b5d8e843b214728b560732e24278da7ae8b60eb97cdf65c7c1b39de23b169af9307d09a4779338cacbfb7d70155eb9031087a2220433c54cb3810b11e4eca060201dee3647b143a41278d1c3956e16694b113313c2ac23c33993f397f8551493744941f9dd8e4d02bc6c9723b99dee99e47ced7bcd8753e7e5e84b2c1fd86a35b32aaa5e81b33c594cc00be92b37d76eb5d9c43eb23d2b64a018237103645095271e83834327b2ad11fc193df6910fe0cf85855b4dc4aadf1705093a7e52e3e11caf4a522d8313206af4617fefc3955c7159f6c843950fad4dc2535c11ef031abd29cc9b7c3105949d2239effc2e561553ffdda13d3995ea5f083cf3b32794efc3c21daf44b65f62771cb7";

fn hexAlloc(comptime hex: []const u8) [hex.len / 2]u8 {
    var buf: [hex.len / 2]u8 = undefined;
    _ = std.fmt.hexToBytes(&buf, hex) catch unreachable;
    return buf;
}

fn checkWidth(comptime bits: u16, comptime n_hex: []const u8, comptime y_hex: []const u8) !void {
    const V = root.Vdf(bits);
    const G = root.group.Group(bits);
    try testing.expectEqual(@as(usize, bits / 8), G.modulus_bytes);

    const n_bytes = hexAlloc(n_hex);
    const m = try G.Modulus.fromBytes(&n_bytes, .big);
    try testing.expectEqual(@as(usize, bits), m.bits());

    var x_bytes: [G.modulus_bytes]u8 = @splat(0);
    x_bytes[G.modulus_bytes - 1] = 5;
    const x = try G.elementFromBytes(m, &x_bytes);

    // eval KAT (T = 1000)
    const y = V.eval(m, x, 1000);
    var y_bytes: [G.modulus_bytes]u8 = undefined;
    try G.toBytes(y, &y_bytes);
    const want = hexAlloc(y_hex);
    try testing.expectEqualSlices(u8, &want, &y_bytes);

    // prove/verify round trip (T = 300) + tampering
    const t: u64 = 300;
    const y2 = V.eval(m, x, t);
    var y2_bytes: [G.modulus_bytes]u8 = undefined;
    try G.toBytes(y2, &y2_bytes);
    const proof = try V.prove(m, &x_bytes, &y2_bytes, t);
    try testing.expect(try V.verify(m, &x_bytes, &y2_bytes, proof, t));
    try testing.expect(!(try V.verify(m, &x_bytes, &y2_bytes, proof, t + 1)));
    var bad = proof;
    bad.pi[G.modulus_bytes - 1] ^= 1;
    try testing.expect(!(try V.verify(m, &x_bytes, &y2_bytes, bad, t)));
    var bad_y = y2_bytes;
    bad_y[G.modulus_bytes - 1] ^= 2;
    try testing.expect(!(try V.verify(m, &x_bytes, &bad_y, proof, t)));

    // codec width follows the instance
    var wire: [G.modulus_bytes]u8 = undefined;
    try proof.toBytes(&wire);
    const back = try V.Proof.fromBytes(&wire);
    try testing.expectEqualSlices(u8, &proof.pi, &back.pi);
    try testing.expectError(error.WrongLength, V.Proof.fromBytes(wire[1..]));
}

test "Vdf(1024): eval KAT + prove/verify" {
    try checkWidth(1024, n1024_hex, y1024_hex);
}

test "Vdf(3072): eval KAT + prove/verify" {
    try checkWidth(3072, n3072_hex, y3072_hex);
}

test "Vdf(4096): eval KAT + prove/verify" {
    try checkWidth(4096, n4096_hex, y4096_hex);
}

test "Vdf(2048) is the default instance" {
    try testing.expect(root.Vdf(2048).Proof == root.Proof);
    try testing.expectEqual(@as(usize, 256), root.group.modulus_bytes);
}
