// SPDX-License-Identifier: MIT

//! Live oracle for `jwt.dpop`, both ways, against two packages of another
//! author: `oauth4webapi` 3.8.9 (`validateJwtAccessToken`, a resource server's
//! check of token and proof) judges requests made here, and proofs made by
//! `dpop` 2.2.0 go through `dpop.Verifier`. The step is called "client" because
//! `build.zig` knows a module's second interop program by that name.
//!
//! THIS IS A PROGRAM, NOT A TEST. `zig build interop-jwt-client` runs it and
//! `zig build check-interop` compiles it. It needs `podman` with
//! the image named below (`node:24-slim`, 24.24.0; 24 for ML-DSA in WebCrypto) already
//! pulled, and the two packages, which the first run fetches with `curl` and
//! checks against the hashes below. The container has no network, and is
//! labelled `zig-libs=interop-jwt-client`. Run from the repository root.
//!
//!   zig build interop-jwt-client              # exit 1 on any surprise
//!   zig build interop-jwt-client -- --write   # also rewrite src/dpop_oracle_vectors.zig
//!
//! Every request goes to this module as bytes through `http.Server`, `router`
//! and `dpop.Guard`, under the other side's window of 300 s. `agree`: both
//! accept or both refuse. `stricter`: only this module refuses, with the reason
//! in `why`. A row that changes either way fails the run.
//!
//! `--write` freezes the foreign proofs; `dpop_oracle_test.zig` replays them in
//! `test-jwt` without a container.

const std = @import("std");
const jwt = @import("jwt");
const http = @import("http");
const router = @import("router");
const dpop = jwt.dpop;

const work_dir = ".zig-cache/interop-jwt-dpop";
const vectors_path = "modules/jwt/src/dpop_oracle_vectors.zig";
const image = "docker.io/library/node@sha256:1e2a191da7ef812346099744c3eabe9206ad21fdde53e9c2f5d2eaa76aeb60e0";
const label = "zig-libs=interop-jwt-client";

const Package = struct { name: []const u8, url: []const u8, sha512: []const u8 };
const packages = [_]Package{
    .{
        .name = "oauth4webapi",
        .url = "https://registry.npmjs.org/oauth4webapi/-/oauth4webapi-3.8.9.tgz",
        .sha512 = "gyn4jpaxyYFm1epl3mwqc1sFShLjT9eq/63JW+Nvk286Lz6FC72pVv/SyhJHxo+sQiHEcjIHs4TtFKX/+Md07A==",
    },
    .{
        .name = "dpop",
        .url = "https://registry.npmjs.org/dpop/-/dpop-2.2.0.tgz",
        .sha512 = "0i5RV9PQWNgXi7siXTjtylWTC0tcCVeko6f+rjPs4ptBybhsWeZ2DXHBeQcoRh4weEBJ1dDnwawB3blA/JzxBA==",
    },
};

const issuer = "https://as.example";
const audience = "https://api.example.com";
const origin = "https://api.example.com";
const target = "/things/7";
const url = origin ++ target;

const Expect = enum { agree, stricter };
const Field = [2][]const u8;
const Case = struct {
    id: []const u8,
    method: []const u8 = "GET",
    /// The request-target; the other side gets it behind `origin`.
    target: []const u8 = target,
    headers: []const Field,
    expect: Expect = .agree,
    /// What both should say, for `agree`.
    ok: bool = false,
    why: []const u8 = "",
};
const Verdict = struct { id: []const u8, ok: bool, @"error": []const u8 };
const Minted = struct { alg: []const u8, jkt: []const u8, proof: []const u8, @"error": []const u8 };
const Answer = struct { node: []const u8, verdicts: []const Verdict, minted: []const Minted };
const Mint = struct { alg: []const u8, method: []const u8, url: []const u8, nonce: ?[]const u8, access_token: ?[]const u8 };

const mint_token = "Kz~8mXK1EalYznwH-LC-1fBAo.4Ljp~zsPE_NeO.gxU";
const mints = [_]Mint{
    .{ .alg = "ES256", .method = "POST", .url = "https://as.example/token", .nonce = null, .access_token = null },
    .{ .alg = "ES256", .method = "GET", .url = url, .nonce = "eyJ7S_zG.eyJH0-Z.HX4w-7v", .access_token = mint_token },
    .{ .alg = "ES384", .method = "GET", .url = url, .nonce = null, .access_token = mint_token },
    .{ .alg = "RS256", .method = "GET", .url = url, .nonce = null, .access_token = mint_token },
    .{ .alg = "PS256", .method = "GET", .url = url, .nonce = null, .access_token = mint_token },
    .{ .alg = "Ed25519", .method = "GET", .url = url, .nonce = null, .access_token = mint_token },
    .{ .alg = "ML-DSA-44", .method = "GET", .url = url, .nonce = null, .access_token = mint_token },
};

const all_algs = [_]jwt.Alg{ .ES256, .ES384, .ES512, .EdDSA, .RS256, .RS384, .RS512, .PS256, .PS384, .PS512, .@"ML-DSA-44", .@"ML-DSA-65", .@"ML-DSA-87" };

pub fn main(init: std.process.Init) !u8 {
    const gpa = init.gpa;
    const io = init.io;
    const arena = init.arena.allocator();
    const args = try init.minimal.args.toSlice(arena);
    var write = false;
    for (args[1..]) |a| {
        if (std.mem.eql(u8, a, "--write")) write = true else {
            std.debug.print("usage: zig build interop-jwt-client [-- --write]\n", .{});
            return 2;
        }
    }

    const cwd = std.Io.Dir.cwd();
    try cwd.createDirPath(io, work_dir);
    var dir = try cwd.openDir(io, work_dir, .{});
    defer dir.close(io);
    const abs = try cwd.realPathFileAlloc(io, work_dir, arena);
    for (packages) |p| try fetch(arena, io, dir, abs, p);
    try dir.writeFile(io, .{ .sub_path = "oracle.mjs", .data = @embedFile("dpop_oracle/oracle.mjs") });

    const now = std.Io.Clock.real.now(io).toSeconds();
    var issuer_kp: jwt.EcdsaP256Sha256.KeyPair = undefined;
    try dpop.generateEs256(&issuer_kp, io);
    const issuer_key: jwt.SigningKey = .{ .es256 = &issuer_kp };
    const cases = try buildCases(arena, io, issuer_key, now);

    var jwk: std.Io.Writer.Allocating = .init(arena);
    try dpop.writePublicJwk(&jwk.writer, issuer_key);
    const jwks = try arena.print("{{\"keys\":[{s}]}}", .{jwk.written()});
    try writeInput(arena, io, dir, jwks, cases);

    const run = try std.process.run(arena, io, .{
        .argv = &.{ "podman", "run", "--rm", "--label", label, "--pull=never", "--network=none", "--security-opt", "label=disable", "-v", try arena.print("{s}:/w:ro", .{abs}), image, "node", "/w/oracle.mjs" },
        .stdout_limit = .limited(1 << 22),
    });
    if (run.term != .exited or run.term.exited != 0) {
        std.debug.print("interop-jwt-client: the Node side failed (is {s} pulled?):\n{s}\n", .{ image, run.stderr });
        return 1;
    }
    const answer = try std.json.parseFromSliceLeaky(Answer, arena, run.stdout, .{});
    if (answer.verdicts.len != cases.len or answer.minted.len != mints.len) return error.OutOfStep;

    var buf: [4096]u8 = undefined;
    var stdout = std.Io.File.stdout().writerStreaming(io, &buf);
    const w = &stdout.interface;
    var surprises: usize = 0;
    var stricter: usize = 0;

    var server: Server = undefined;
    try server.init(gpa, io, jwks, now);
    defer server.deinit();
    try w.print("{s:<26} {s:<9} {s:<7} {s:<22} {s}\n", .{ "our request", "expect", "theirs", "ours", "" });
    for (cases, answer.verdicts) |c, v| {
        if (!std.mem.eql(u8, c.id, v.id)) return error.OutOfStep;
        const us = try server.ask(arena, c);
        const good = switch (c.expect) {
            .agree => v.ok == c.ok and us.ok == c.ok,
            .stricter => v.ok and !us.ok,
        };
        if (!good) surprises += 1;
        if (good and c.expect == .stricter) stricter += 1;
        try w.print("{s:<26} {t:<9} {s:<7} {s:<22} {s}\n", .{ c.id, c.expect, if (v.ok) "ok" else "refuse", us.reason, if (good) "" else "SURPRISE" });
        if (!good or (c.expect == .agree and !c.ok)) try w.print("    theirs: {s}\n", .{v.@"error"});
    }

    try w.print("\n{s:<26} {s:<9} {s}\n", .{ "their proof", "alg", "ours" });
    for (mints, answer.minted) |m, p| {
        const verdict = if (p.@"error".len != 0) p.@"error" else if (checkMinted(gpa, m, p, now)) "ok" else |err| @errorName(err);
        const good = std.mem.eql(u8, verdict, "ok");
        if (!good) surprises += 1;
        try w.print("{s:<26} {s:<9} {s}{s}\n", .{ m.url[0..@min(26, m.url.len)], m.alg, verdict, if (good) "" else "  SURPRISE" });
    }
    try w.print("\n{d} requests and {d} foreign proofs against oauth4webapi 3.8.9 and dpop 2.2.0 on Node {s}; {d} where this module is stricter as expected; {d} surprise(s)\n", .{ cases.len, mints.len, answer.node, stricter, surprises });
    try w.flush();
    if (write and surprises == 0) try writeVectors(io, arena, answer, now);
    return if (surprises == 0) 0 else 1;
}

fn fetch(arena: std.mem.Allocator, io: std.Io, dir: std.Io.Dir, abs: []const u8, p: Package) !void {
    const tgz = try arena.print("{s}/{s}.tgz", .{ abs, p.name });
    dir.access(io, try arena.print("{s}/package/package.json", .{p.name}), .{}) catch {
        try must(arena, io, &.{ "curl", "-fsS", "-o", tgz, p.url });
        const bytes = try dir.readFileAlloc(io, try arena.print("{s}.tgz", .{p.name}), arena, .limited(1 << 24));
        var digest: [64]u8 = undefined;
        std.crypto.hash.sha2.Sha512.hash(bytes, &digest, .{});
        var text: [std.base64.standard.Encoder.calcSize(64)]u8 = undefined;
        if (!std.mem.eql(u8, std.base64.standard.Encoder.encode(&text, &digest), p.sha512)) return error.PackageHashMismatch;
        try dir.createDirPath(io, p.name);
        try must(arena, io, &.{ "tar", "xzf", tgz, "--no-same-owner", "-C", try arena.print("{s}/{s}", .{ abs, p.name }) });
    };
}

fn must(arena: std.mem.Allocator, io: std.Io, argv: []const []const u8) !void {
    const r = try std.process.run(arena, io, .{ .argv = argv });
    if (r.term != .exited or r.term.exited != 0) {
        std.debug.print("interop-jwt-client: {s} failed: {s}\n", .{ argv[0], r.stderr });
        return error.SetupFailed;
    }
}

fn writeInput(arena: std.mem.Allocator, io: std.Io, dir: std.Io.Dir, jwks: []const u8, cases: []const Case) !void {
    const Wire = struct { id: []const u8, method: []const u8, url: []const u8, headers: []const Field };
    const wire = try arena.alloc(Wire, cases.len);
    for (wire, cases) |*o, c| o.* = .{ .id = c.id, .method = c.method, .url = try std.mem.concat(arena, u8, &.{ origin, c.target }), .headers = c.headers };
    const doc = try std.json.Stringify.valueAlloc(arena, .{
        .issuer = @as([]const u8, issuer),
        .audience = @as([]const u8, audience),
        .jwks = try std.json.parseFromSliceLeaky(std.json.Value, arena, jwks, .{}),
        .cases = @as([]const Wire, wire),
        .mint = @as([]const Mint, &mints),
    }, .{});
    try dir.writeFile(io, .{ .sub_path = "in.json", .data = doc });
}

/// An access token as RFC 9068 has it, bound to `key` when there is one.
fn accessToken(arena: std.mem.Allocator, issuer_key: jwt.SigningKey, key: ?jwt.SigningKey, now: i64) ![]const u8 {
    const cnf = if (key) |k| try arena.print(",\"cnf\":{{\"jkt\":\"{s}\"}}", .{try dpop.thumbprint(k)}) else "";
    return jwt.encodeJson(arena, try arena.print("{{\"iss\":\"{s}\",\"aud\":\"{s}\",\"sub\":\"alice\",\"client_id\":\"c1\",\"jti\":\"t1\",\"iat\":{d},\"exp\":{d}{s}}}", .{ issuer, audience, now, now + 600, cnf }), issuer_key, .{ .typ = "at+jwt" });
}

fn buildCases(arena: std.mem.Allocator, io: std.Io, issuer_key: jwt.SigningKey, now: i64) ![]const Case {
    var list: std.ArrayList(Case) = .empty;
    const p256 = try arena.create(jwt.EcdsaP256Sha256.KeyPair);
    const p384 = try arena.create(jwt.EcdsaP384Sha384.KeyPair);
    const p521 = try arena.create(jwt.EcdsaP521Sha512.KeyPair);
    const ed = try arena.create(jwt.Ed25519.KeyPair);
    try dpop.generateEs256(p256, io);
    try dpop.generateEd25519(ed, io);
    try jwt.EcdsaP384Sha384.KeyPair.generateDeterministicInto(p384, &@splat(3));
    try jwt.EcdsaP521Sha512.KeyPair.generateDeterministicInto(p521, &@splat(3));
    const seed: [32]u8 = @splat(4);
    const m44 = try jwt.MlDsa44.KeyPair.generateDeterministic(seed);
    const m65 = try jwt.MlDsa65.KeyPair.generateDeterministic(seed);
    const m87 = try jwt.MlDsa87.KeyPair.generateDeterministic(seed);
    // RSA: generated by the foreign side only; here the round trip in test-jwt covers it.
    const key: jwt.SigningKey = .{ .es256 = p256 };

    const Good = struct { []const u8, jwt.SigningKey };
    for ([_]Good{
        .{ "good ES256", key },                        .{ "good ES384", .{ .es384 = p384 } },         .{ "good ES512", .{ .es512 = p521 } },
        .{ "good EdDSA", .{ .ed25519 = ed } },         .{ "good ML-DSA-44", .{ .ml_dsa_44 = &m44 } }, .{ "good ML-DSA-65", .{ .ml_dsa_65 = &m65 } },
        .{ "good ML-DSA-87", .{ .ml_dsa_87 = &m87 } },
    }) |g| {
        const tok = try accessToken(arena, issuer_key, g[1], now);
        const p = try dpop.createProof(arena, io, g[1], .{ .method = "GET", .url = url, .now_s = now, .access_token = tok });
        try list.append(arena, .{ .id = g[0], .ok = true, .headers = try fields(arena, "DPoP", tok, &.{p}) });
    }

    const tok = try accessToken(arena, issuer_key, key, now);
    const other: jwt.SigningKey = .{ .ed25519 = ed };
    const base: dpop.ProofOptions = .{ .method = "GET", .url = url, .now_s = now, .access_token = tok };
    const Make = struct {
        fn one(a: std.mem.Allocator, i: std.Io, k: jwt.SigningKey, o: dpop.ProofOptions) ![]const u8 {
            return dpop.createProof(a, i, k, o);
        }
    };
    const make = Make.one;
    const good = try make(arena, io, key, base);
    var o = base;

    try list.append(arena, .{ .id = "query in the request", .ok = true, .target = target ++ "?a=1", .headers = try fields(arena, "DPoP", tok, &.{good}) });
    try list.append(arena, .{ .id = "the same proof again", .expect = .stricter, .why = "RFC 9449 §11.1: a proof is good once", .headers = try fields(arena, "DPoP", tok, &.{good}) });
    try list.append(arena, .{ .id = "no proof", .headers = try fields(arena, "DPoP", tok, &.{}) });
    try list.append(arena, .{ .id = "two proofs", .headers = try fields(arena, "DPoP", tok, &.{ good, try make(arena, io, key, base) }) });
    try list.append(arena, .{ .id = "bound token as Bearer", .headers = try fields(arena, "Bearer", tok, &.{try make(arena, io, key, base)}) });
    try list.append(arena, .{ .id = "bound token, bare Bearer", .headers = try fields(arena, "Bearer", tok, &.{}) });
    try list.append(arena, .{ .id = "unbound token as Bearer", .ok = true, .headers = try fields(arena, "Bearer", try accessToken(arena, issuer_key, null, now), &.{}) });
    const loose = try accessToken(arena, issuer_key, null, now);
    o.access_token = loose;
    try list.append(arena, .{ .id = "unbound token as DPoP", .headers = try fields(arena, "DPoP", loose, &.{try make(arena, io, key, o)}) });
    o = base;
    o.method = "POST";
    try list.append(arena, .{ .id = "htm of another method", .headers = try fields(arena, "DPoP", tok, &.{try make(arena, io, key, o)}) });
    o = base;
    o.url = origin ++ "/things/8";
    try list.append(arena, .{ .id = "htu of another path", .headers = try fields(arena, "DPoP", tok, &.{try make(arena, io, key, o)}) });
    o.url = "http://api.example.com" ++ target;
    try list.append(arena, .{ .id = "htu with http", .headers = try fields(arena, "DPoP", tok, &.{try make(arena, io, key, o)}) });
    o.url = origin ++ "/x/../things/7";
    try list.append(arena, .{ .id = "htu with dot segments", .ok = true, .headers = try fields(arena, "DPoP", tok, &.{try make(arena, io, key, o)}) });
    o.url = origin ++ "/x/%2e%2e/things/7";
    try list.append(arena, .{ .id = "htu with %2e%2e", .expect = .stricter, .why = "a dot segment only once decoded: refused, `normalizeUrl`", .headers = try fields(arena, "DPoP", tok, &.{try make(arena, io, key, o)}) });
    o = base;
    o.access_token = null;
    try list.append(arena, .{ .id = "no ath", .headers = try fields(arena, "DPoP", tok, &.{try make(arena, io, key, o)}) });
    o.access_token = "another";
    try list.append(arena, .{ .id = "ath of another token", .headers = try fields(arena, "DPoP", tok, &.{try make(arena, io, key, o)}) });
    try list.append(arena, .{ .id = "another key", .headers = try fields(arena, "DPoP", tok, &.{try make(arena, io, other, base)}) });
    o = base;
    o.now_s = now - 400;
    try list.append(arena, .{ .id = "400 s old", .headers = try fields(arena, "DPoP", tok, &.{try make(arena, io, key, o)}) });
    o.now_s = now + 400;
    try list.append(arena, .{ .id = "400 s ahead", .headers = try fields(arena, "DPoP", tok, &.{try make(arena, io, key, o)}) });
    o.now_s = now - 200;
    try list.append(arena, .{ .id = "200 s old", .ok = true, .headers = try fields(arena, "DPoP", tok, &.{try make(arena, io, key, o)}) });
    const bent = try arena.dupe(u8, try make(arena, io, key, base));
    const sig_at = std.mem.findScalarLast(u8, bent, '.').? + 5;
    bent[sig_at] = if (bent[sig_at] == 'A') 'B' else 'A';
    try list.append(arena, .{ .id = "changed signature", .headers = try fields(arena, "DPoP", tok, &.{bent}) });

    // Shapes `createProof` never makes.
    const ath = dpop.accessTokenHash(tok);
    const claims = try arena.print("{{\"jti\":\"j1\",\"htm\":\"GET\",\"htu\":\"{s}\",\"iat\":{d},\"ath\":\"{s}\"}}", .{ url, now, ath });
    var jwk_w: std.Io.Writer.Allocating = .init(arena);
    try dpop.writePublicJwk(&jwk_w.writer, key);
    const jwk = jwk_w.written();
    try list.append(arena, .{ .id = "hand-made, good", .ok = true, .headers = try fields(arena, "DPoP", tok, &.{try raw(arena, key, "{{\"typ\":\"dpop+jwt\",\"alg\":\"ES256\",\"jwk\":{s}}}", .{jwk}, claims)}) });
    const claims2 = try arena.print("{{\"jti\":\"j2\",\"htm\":\"GET\",\"htu\":\"{s}\",\"iat\":{d},\"ath\":\"{s}\"}}", .{ url, now, ath });
    try list.append(arena, .{ .id = "typ JWT", .headers = try fields(arena, "DPoP", tok, &.{try raw(arena, key, "{{\"typ\":\"JWT\",\"alg\":\"ES256\",\"jwk\":{s}}}", .{jwk}, claims2)}) });
    try list.append(arena, .{ .id = "crit", .headers = try fields(arena, "DPoP", tok, &.{try raw(arena, key, "{{\"typ\":\"dpop+jwt\",\"alg\":\"ES256\",\"jwk\":{s},\"crit\":[\"x\"],\"x\":1}}", .{jwk}, claims2)}) });
    try list.append(arena, .{ .id = "no jwk", .headers = try fields(arena, "DPoP", tok, &.{try raw(arena, key, "{{\"typ\":\"dpop+jwt\",\"alg\":\"ES256\"}}", .{}, claims2)}) });
    var d: [43]u8 = undefined;
    _ = std.base64.url_safe_no_pad.Encoder.encode(&d, &p256.secret_key.toBytes());
    try list.append(arena, .{ .id = "private key in jwk", .headers = try fields(arena, "DPoP", tok, &.{try raw(arena, key, "{{\"typ\":\"dpop+jwt\",\"alg\":\"ES256\",\"jwk\":{s},\"d\":\"{s}\"}}}}", .{ jwk[0 .. jwk.len - 1], d }, claims2)}) });
    const no_jti = try arena.print("{{\"htm\":\"GET\",\"htu\":\"{s}\",\"iat\":{d},\"ath\":\"{s}\"}}", .{ url, now, ath });
    try list.append(arena, .{ .id = "no jti", .headers = try fields(arena, "DPoP", tok, &.{try raw(arena, key, "{{\"typ\":\"dpop+jwt\",\"alg\":\"ES256\",\"jwk\":{s}}}", .{jwk}, no_jti)}) });
    return list.items;
}

fn fields(arena: std.mem.Allocator, scheme: []const u8, token: []const u8, proofs: []const []const u8) ![]const Field {
    const out = try arena.alloc(Field, 1 + proofs.len);
    out[0] = .{ "Authorization", try arena.print("{s} {s}", .{ scheme, token }) };
    for (out[1..], proofs) |*f, p| f.* = .{ "DPoP", p };
    return out;
}

fn raw(arena: std.mem.Allocator, key: jwt.SigningKey, comptime header: []const u8, args: anytype, claims: []const u8) ![]const u8 {
    const b64 = std.base64.url_safe_no_pad.Encoder;
    var out: std.Io.Writer.Allocating = .init(arena);
    try b64.encodeWriter(&out.writer, try arena.print(header, args));
    try out.writer.writeByte('.');
    try b64.encodeWriter(&out.writer, claims);
    var buf: [jwt.SigningKey.max_signature_len]u8 = undefined;
    const sig = try key.sign(out.written(), &buf);
    try out.writer.writeByte('.');
    try b64.encodeWriter(&out.writer, sig);
    return out.written();
}

/// This module's whole stack, asked with the bytes of a request.
const Server = struct {
    jwks: jwt.JwkSet,
    tokens: jwt.Guard,
    store: dpop.MemoryReplayStore,
    verifier: dpop.Verifier,
    guard: dpop.Guard,
    router: router.Router,
    out: [8192]u8,

    fn init(s: *Server, gpa: std.mem.Allocator, io: std.Io, jwks: []const u8, now: i64) !void {
        clock_now = now;
        s.jwks = try jwt.parseJwks(gpa, jwks);
        s.tokens = try .init(gpa, .{
            .jwks = &s.jwks,
            .claim_opts = .{ .issuer = .{ .required = issuer }, .audience = .{ .required = audience } },
            .require_at_jwt_typ = true,
            .clock = .{ .nowFn = clock },
        });
        s.store = try .init(gpa, io, 1000);
        s.verifier = try .init(.{ .replay = .{ .store = s.store.store() }, .algs = &all_algs, .max_age_s = 300, .max_future_s = 300, .max_proof_len = jwt.max_token_len });
        s.guard = try .init(gpa, .{ .tokens = &s.tokens, .verifier = &s.verifier, .origin = origin, .bearer = .unbound_tokens });
        s.router = .init(gpa);
        try s.router.use(s.guard.middleware());
        try s.router.get("/things/:id", handler);
    }
    fn deinit(s: *Server) void {
        s.router.deinit();
        s.guard.deinit();
        s.store.deinit();
        s.tokens.deinit();
        s.jwks.deinit();
    }
    fn handler(ctx: *router.Ctx) anyerror!void {
        try ctx.res.writeAll(if (jwt.identityOf(ctx) != null) "ok" else "no identity");
    }
    var clock_now: i64 = 0;
    fn clock(_: ?*anyopaque) i64 {
        return clock_now;
    }

    fn ask(s: *Server, arena: std.mem.Allocator, c: Case) !struct { ok: bool, reason: []const u8 } {
        var bytes: std.Io.Writer.Allocating = .init(arena);
        try bytes.writer.print("{s} {s} HTTP/1.1\r\nHost: internal\r\n", .{ c.method, c.target });
        for (c.headers) |f| try bytes.writer.print("{s}: {s}\r\n", .{ f[0], f[1] });
        try bytes.writer.writeAll("Connection: close\r\n\r\n");
        var in: std.Io.Reader = .fixed(bytes.written());
        var out: std.Io.Writer = .fixed(&s.out);
        const head = try arena.alloc(u8, 65536);
        const body = try arena.alloc(u8, 4096);
        http.Server.serveStream(.{ .handler = s.router.handler(), .context = &s.router, .server_name = null, .peer = null }, &in, &out, .{ .head = head, .request_body = body[0..1024], .response_body = body[1024..3072], .chunk = body[3072..] });
        const answer = out.buffered();
        if (std.mem.startsWith(u8, answer, "HTTP/1.1 200") and std.mem.endsWith(u8, answer, "ok")) return .{ .ok = true, .reason = "ok" };
        const at = std.mem.find(u8, answer, "error=\"") orelse return .{ .ok = false, .reason = try arena.dupe(u8, answer[0..@min(answer.len, 12)]) };
        const rest = answer[at + 7 ..];
        return .{ .ok = false, .reason = try arena.dupe(u8, rest[0 .. std.mem.findScalar(u8, rest, '"') orelse rest.len]) };
    }
};

fn checkMinted(gpa: std.mem.Allocator, m: Mint, p: Minted, now: i64) !void {
    const v = try dpop.Verifier.init(.{ .replay = .unchecked, .algs = &all_algs, .max_proof_len = jwt.max_token_len });
    const req: dpop.Request = .{
        .fields = &.{p.proof},
        .method = m.method,
        .url = m.url,
        .binding = if (m.access_token) |t| .{ .access_token = .{ .token = t, .jkt = p.jkt } } else .{ .key = p.jkt },
    };
    _ = try v.verify(gpa, req, now);
    var wrong = req;
    wrong.method = "PUT";
    if (v.verify(gpa, wrong, now)) |_| return error.WrongMethodAccepted else |_| {}
}

fn writeVectors(io: std.Io, arena: std.mem.Allocator, answer: Answer, now: i64) !void {
    var out: std.Io.Writer.Allocating = .init(arena);
    const w = &out.writer;
    try w.print(
        \\// SPDX-License-Identifier: MIT
        \\
        \\//! Generated by `zig build interop-jwt-client -- --write`: proofs made by
        \\//! the npm package `dpop` 2.2.0 on Node {s}. Not edited by hand.
        \\
        \\pub const now: i64 = {d};
        \\pub const Proof = struct {{ alg: []const u8, method: []const u8, url: []const u8, nonce: ?[]const u8, access_token: ?[]const u8, jkt: []const u8, proof: []const u8 }};
        \\pub const proofs = [_]Proof{{
        \\
    , .{ answer.node, now });
    for (mints, answer.minted) |m, p| {
        try w.print("    .{{ .alg = \"{s}\", .method = \"{s}\", .url = \"{s}\", ", .{ m.alg, m.method, m.url });
        inline for (.{ "nonce", "access_token" }) |f| {
            if (@field(m, f)) |v| try w.print("." ++ f ++ " = \"{s}\", ", .{v}) else try w.writeAll("." ++ f ++ " = null, ");
        }
        try w.print(".jkt = \"{s}\", .proof = \"{s}\" }},\n", .{ p.jkt, p.proof });
    }
    try w.writeAll("};\n");
    try std.Io.Dir.cwd().writeFile(io, .{ .sub_path = vectors_path, .data = out.written() });
}
