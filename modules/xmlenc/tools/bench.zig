// SPDX-License-Identifier: MIT

//! Benchmark of `xmlenc`'s bulk path (backlog item closed 2026-12-05): content
//! encryption and decryption of an `EncryptedData` whose content key is
//! delivered by an AES key wrap (`aes_kw`), so the numbers are the XML-Enc
//! envelope plus the content cipher, not an RSA private-key operation. Ours
//! only: no foreign side (xmlsec1 is not built here), so no ratio and no card
//! claim beyond the figures in SPEC.md § Performance.
//!
//! THIS IS A PROGRAM, NOT A TEST. `zig build bench-xmlenc` runs it (always
//! ReleaseFast); `zig build check-interop` compiles it. Run from the
//! repository root. Rows (per op; MB/s = plaintext bytes / time):
//!   enc_<alg>_<size>   `encryptData` (random CEK + IV, content cipher, base64, XML text)
//!   dec_<alg>_<size>   `decryptData` on the already parsed document (key unwrap, base64 decode, cipher)
//!   parse+dec_...      the same including `xml.parse` of the whole text
//! Algorithms: aes256_gcm (the default) and aes256_cbc; sizes 1 KiB, 64 KiB, 1 MiB.

const std = @import("std");
const bench = @import("benchkit");
const xmlenc = @import("xmlenc");
const xml = @import("xml");
const rsa = @import("rsa");

const kek: [32]u8 = @splat(0x5a);

const Case = struct { content: xmlenc.ContentEnc, name: []const u8, size: usize };
const cases = [_]Case{
    .{ .content = .aes256_gcm, .name = "aes256_gcm", .size = 1 << 10 },
    .{ .content = .aes256_gcm, .name = "aes256_gcm", .size = 64 << 10 },
    .{ .content = .aes256_gcm, .name = "aes256_gcm", .size = 1 << 20 },
    .{ .content = .aes256_cbc, .name = "aes256_cbc", .size = 1 << 10 },
    .{ .content = .aes256_cbc, .name = "aes256_cbc", .size = 64 << 10 },
    .{ .content = .aes256_cbc, .name = "aes256_cbc", .size = 1 << 20 },
};

const Ctx = struct {
    plain: []const u8,
    content: xmlenc.ContentEnc,
    text: []const u8,
    doc: *const xml.Element,
    sk: *const rsa.SecretKey,
    prng: std.Random.DefaultPrng,
};

fn encOnce(c: *Ctx) u64 {
    const a = std.heap.smp_allocator;
    const out = xmlenc.encryptData(a, c.plain, .{ .aes_kw = &kek }, c.prng.random(), .{ .content = c.content }) catch @panic("bench-xmlenc: encrypt");
    defer a.free(out);
    return out.len;
}

fn decOnce(c: *Ctx) u64 {
    const a = std.heap.smp_allocator;
    const out = xmlenc.decryptData(a, c.doc, c.sk, .{ .kek = &kek }) catch @panic("bench-xmlenc: decrypt");
    defer a.free(out);
    return out.len;
}

fn parseDecOnce(c: *Ctx) u64 {
    const a = std.heap.smp_allocator;
    var doc = xml.parse(a, c.text, .{}) catch @panic("bench-xmlenc: parse");
    defer doc.deinit();
    const out = xmlenc.decryptData(a, doc.root, c.sk, .{ .kek = &kek }) catch @panic("bench-xmlenc: decrypt");
    defer a.free(out);
    return out.len;
}

pub fn main(init: std.process.Init) !u8 {
    const io = init.io;
    const arena = init.arena.allocator();
    var buf: [4096]u8 = undefined;
    var stdout = std.Io.File.stdout().writerStreaming(io, &buf);
    const w = &stdout.interface;
    const cyc: bench.Cycles = .open();
    defer cyc.close();

    var prng = std.Random.DefaultPrng.init(0x786d_6c65);
    var kp: rsa.KeyPair = undefined;
    try rsa.generate(&kp, prng.random(), 1024, 65537); // never used for the key wrap; decryptData's signature takes one

    try w.print("{s: <34} {s: >12} {s: >10}\n", .{ "row", "us/op", "MB/s" });
    for (cases) |cs| {
        const plain = try arena.alloc(u8, cs.size);
        prng.random().bytes(plain);
        var c: Ctx = .{ .plain = plain, .content = cs.content, .text = undefined, .doc = undefined, .sk = &kp.secret_key, .prng = prng };
        c.text = try xmlenc.encryptData(arena, plain, .{ .aes_kw = &kek }, c.prng.random(), .{ .content = cs.content });
        var doc = try xml.parse(arena, c.text, .{});
        defer doc.deinit();
        c.doc = doc.root;
        // Agreement: decryption returns the plaintext.
        const back = try xmlenc.decryptData(arena, c.doc, c.sk, .{ .kek = &kek });
        if (!std.mem.eql(u8, back, plain)) return error.RoundTripMismatch;

        const rows = [_]struct { tag: []const u8, f: *const fn (*Ctx) u64 }{
            .{ .tag = "enc", .f = encOnce },
            .{ .tag = "dec", .f = decOnce },
            .{ .tag = "parse+dec", .f = parseDecOnce },
        };
        inline for (rows) |r| {
            const row = bench.timeIt(io, cyc, r.f, .{&c}, true);
            var name_buf: [64]u8 = undefined;
            const name = try std.fmt.bufPrint(&name_buf, "{s}_{s}_{d}KiB", .{ r.tag, cs.name, cs.size >> 10 });
            const mbs = @as(f64, @floatFromInt(cs.size)) / row.ns * 1000.0;
            try w.print("{s: <34} {d: >12.2} {d: >10.1}\n", .{ name, row.ns / 1000.0, mbs });
            try w.flush();
        }
    }
    return 0;
}
