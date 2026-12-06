//! A5: protocol shapes beyond n = 3, t = 2 (README § "Coverage beyond n = 3, t = 2").
//!
//! * `shapes <primes.json> <out_dir>` (default build): for each shape, aux info (n parties,
//!   the primes of parties 0..n−1), threshold keygen (n, t), then presigning AND full signing
//!   with the shape's signer list, the same execution id and the same per-signer seeds.
//!   Rounds 1–3 do not depend on the message (`signing.rs:1465`) and full signing's Round4
//!   σ is `issue_partial_signature(m)` of the same presignature (`signing.rs:1481`), so the
//!   harness asserts that the two transcripts are byte-identical up to Round4 and that Round4
//!   = the issued partial signatures. One transcript then covers presign + issue + combine
//!   and full signing. Every file is self-checked with the `reverse` replicas.
//! * `reverse-shapes <zig_run_dir>` (default build): the Zig runs of `zig_run_test.zig`
//!   ("zig-only shapes") checked with the crate, as `reverse` does for n = 3.
//! * `hd-shape <shapes_dir>` (hd build): hd keygen for the (5, 3) shape on that shape's aux
//!   info, then presigning + full signing with a derivation path and the out-of-order signer
//!   list `HD_SIGNERS` (signer position 0, which carries the shift, is keygen party 4).

use super::*;

pub struct Shape {
    pub label: &'static str,
    pub n: u16,
    pub t: u16,
    /// Keygen indices of the signers, in signing-position order.
    pub signers: &'static [u16],
}

/// t = n; a signer set that neither starts at 0 nor is contiguous; an out-of-order list.
pub const SHAPES: [Shape; 3] = [
    Shape { label: "n2t2", n: 2, t: 2, signers: &[0, 1] },
    Shape { label: "n5t3", n: 5, t: 3, signers: &[1, 3, 4] },
    Shape { label: "n6t4", n: 6, t: 4, signers: &[5, 2, 0, 3] },
];

/// Seeds: `SEED_SHAPES + 0x100·shape + role + i`.
const SEED_SHAPES: u64 = 0x6367_676d_7024_1000;
const ROLE_AUX: u64 = 0x00;
const ROLE_KEYGEN: u64 = 0x20;
const ROLE_SIGN: u64 = 0x40;
const ROLE_REVERSE_SIGN: u64 = 0x60;
#[cfg(feature = "hd")]
const ROLE_HD_KEYGEN: u64 = 0x80;
#[cfg(feature = "hd")]
const ROLE_HD_SIGN: u64 = 0xa0;

#[cfg(feature = "hd")]
const HD_SHAPE: usize = 1;
#[cfg(feature = "hd")]
const HD_SIGNERS: [u16; 3] = [4, 0, 2];
#[cfg(feature = "hd")]
const HD_PATH: [u32; 2] = [3, 0x7fff_fffe];

fn seed(shape: usize, role: u64) -> u64 {
    SEED_SHAPES + 0x100 * shape as u64 + role
}

fn eid(shape: &Shape, what: &str) -> (&'static [u8], ExecutionId<'static>) {
    let b: &'static [u8] = Box::leak(format!("zig-libs threshold_ecdsa cggmp24 oracle: shape {} {what}", shape.label).into_bytes().into_boxed_slice());
    (b, ExecutionId::new(b))
}

fn seeds_json(base: u64, k: usize) -> Value {
    json!((0..k as u64).map(|i| format!("{:#x}", base + i)).collect::<Vec<_>>())
}

fn run_aux(shape: &Shape, idx: usize, primes: &[[Integer; 4]]) -> (Value, Vec<AuxInfo<L>>) {
    let (eid_b, eid) = eid(shape, "aux info");
    let n = shape.n;
    let base = seed(idx, ROLE_AUX);
    let sms: Vec<Box<dyn StateMachine<Output = Result<AuxInfo<L>, cggmp24::KeyRefreshError>, Msg = cggmp24::key_refresh::msg::Msg<L>>>> = (0..n)
        .map(|i| {
            let pre = cggmp24::PregeneratedPrimes::<L>::try_from(primes[usize::from(i)].clone()).ok().expect("prime sizes");
            let mut rng = ChaCha20Rng::seed_from_u64(base + u64::from(i));
            Box::new(round_based::state_machine::wrap_protocol(move |party| async move {
                cggmp24::aux_info_gen::<L>(eid, i, n, pre).start(&mut rng, party).await
            })) as Box<dyn StateMachine<Output = _, Msg = _>>
        })
        .collect();
    let (out, log) = run_protocol(sms);
    let aux: Vec<AuxInfo<L>> = out.into_iter().map(|r| r.expect("aux info")).collect();
    let mut rho = vec![0u8; <L as KeygenSecurityLevel>::KAPPA_BYTES];
    for r in log.iter().filter(|r| variant(r) == "Round2") {
        let b = hex::decode(r.msg["Round2"]["rho_bytes"].as_str().unwrap()).unwrap();
        rho.iter_mut().zip(&b).for_each(|(a, b)| *a ^= b);
    }
    let mut v = header(&format!("A5 shape {}: aux info generation, n = {n} (full transcript)", shape.label));
    v["execution_id"] = json!(String::from_utf8_lossy(eid_b));
    v["party_rng_seeds"] = seeds_json(base, usize::from(n));
    v["primes_file"] = json!(format!("primes.json, parties 0..{}", n - 1));
    v["n"] = json!(n);
    v["rho_xor"] = json!(h(&rho));
    v["transcript"] = transcript_json(&log);
    v["outputs"] = Value::Array(aux.iter().map(to_json).collect());
    (v, aux)
}

fn run_keygen(shape: &Shape, eid_b: &'static [u8], base: u64, hd: bool) -> (Value, Vec<IncompleteKeyShare<E>>) {
    let eid = ExecutionId::new(eid_b);
    let (n, t) = (shape.n, shape.t);
    let sms: Vec<Box<dyn StateMachine<Output = Result<IncompleteKeyShare<E>, cggmp24::KeygenError>, Msg = cggmp24::keygen::ThresholdMsg<S>>>> = (0..n)
        .map(|i| {
            let mut rng = ChaCha20Rng::seed_from_u64(base + u64::from(i));
            Box::new(round_based::state_machine::wrap_protocol(move |party| async move {
                let b = cggmp24::keygen::<S>(eid, i, n).set_threshold(t);
                #[cfg(feature = "hd")]
                let b = b.hd_wallet(hd);
                #[cfg(not(feature = "hd"))]
                assert!(!hd);
                b.start(&mut rng, party).await
            })) as Box<dyn StateMachine<Output = _, Msg = _>>
        })
        .collect();
    let (out, log) = run_protocol(sms);
    let shares: Vec<IncompleteKeyShare<E>> = out.into_iter().map(|r| r.expect("keygen")).collect();
    let mut rid = vec![0u8; <L as KeygenSecurityLevel>::KAPPA_BYTES];
    for r in log.iter().filter(|r| variant(r) == "Round2Broad") {
        let b = hex::decode(r.msg["Round2Broad"]["rid"].as_str().unwrap()).unwrap();
        rid.iter_mut().zip(&b).for_each(|(a, b)| *a ^= b);
    }
    let mut v = header(&format!("A5 shape {}: threshold keygen, n = {n}, t = {t}, hd_wallet {hd} (full transcript)", shape.label));
    v["execution_id"] = json!(String::from_utf8_lossy(eid_b));
    v["party_rng_seeds"] = seeds_json(base, usize::from(n));
    v["n"] = json!(n);
    v["t"] = json!(t);
    v["hd_wallet"] = json!(hd);
    v["rid_xor"] = json!(h(&rid));
    v["shared_public_key"] = json!(hp(&shares[0].shared_public_key));
    v["public_shares"] = json!(shares[0].public_shares.iter().map(|p| hp(p)).collect::<Vec<_>>());
    #[cfg(feature = "hd")]
    if let Some(c) = shares[0].chain_code {
        v["chain_code"] = json!(h(c));
    }
    v["transcript"] = transcript_json(&log);
    v["outputs_secret_test_shares"] = Value::Array(shares.iter().map(to_json).collect());
    (v, shares)
}

type PresigOut = Result<(cggmp24::Presignature<S>, cggmp24::signing::PresignaturePublicData<E>), cggmp24::SigningError>;

/// Presigning and full signing with the same eid, seeds and signers. Returns
/// (presign file, sign file, signature).
#[allow(clippy::too_many_arguments)]
fn run_signing(
    what: &str,
    eid_b: &'static [u8],
    base: u64,
    signers: &'static [u16],
    key_shares: &[KeyShare<S>],
    path: Option<&'static [u32]>,
    pk: &NonZero<Point<E>>,
) -> (Value, Value, cggmp24::Signature<S>) {
    let eid = ExecutionId::new(eid_b);
    let t = signers.len();
    #[cfg(not(feature = "hd"))]
    assert!(path.is_none());
    let data = DataToSign::<S>::digest(MESSAGE);

    let sms: Vec<Box<dyn StateMachine<Output = PresigOut, Msg = SigningMsg<S>>>> = (0..t as u16)
        .map(|k| {
            let mut rng = ChaCha20Rng::seed_from_u64(base + u64::from(k));
            let share = &key_shares[usize::from(signers[usize::from(k)])];
            Box::new(round_based::state_machine::wrap_protocol(move |party| async move {
                let b = cggmp24::signing(eid, k, signers, share);
                #[cfg(feature = "hd")]
                let b = match path {
                    Some(p) => b.set_derivation_path(p.iter().copied()).expect("derivation path"),
                    None => b,
                };
                b.generate_presignature(&mut rng, party).await
            })) as Box<dyn StateMachine<Output = _, Msg = _>>
        })
        .collect();
    let (ps_out, ps_log) = run_protocol(sms);
    let mut partials = Vec::new();
    let mut public_data = None;
    let mut mus = Vec::new();
    for r in ps_out {
        let (presig, pub_data) = r.expect("presignature");
        let mu = NonZero::<Scalar<E>>::from_hash::<Sha256>(&PresigRerand { Gamma: pub_data.Gamma, message_to_sign: data.to_scalar() });
        mus.push(hs(mu.as_ref()));
        partials.push(presig.issue_partial_signature(data));
        if let Some(p) = &public_data {
            assert_eq!(p, &pub_data);
        }
        public_data = Some(pub_data);
    }
    let public_data = public_data.unwrap();
    let sig_ps = PartialSignature::combine(&partials, &public_data, data).expect("combine");
    sig_ps.verify(pk, &data).expect("cggmp24 verify (presig)");

    let data_ref = &data;
    let sms: Vec<Box<dyn StateMachine<Output = Result<cggmp24::Signature<S>, cggmp24::SigningError>, Msg = SigningMsg<S>>>> = (0..t as u16)
        .map(|k| {
            let mut rng = ChaCha20Rng::seed_from_u64(base + u64::from(k));
            let share = &key_shares[usize::from(signers[usize::from(k)])];
            Box::new(round_based::state_machine::wrap_protocol(move |party| async move {
                let b = cggmp24::signing(eid, k, signers, share);
                #[cfg(feature = "hd")]
                let b = match path {
                    Some(p) => b.set_derivation_path(p.iter().copied()).expect("derivation path"),
                    None => b,
                };
                b.sign(&mut rng, party, data_ref).await
            })) as Box<dyn StateMachine<Output = _, Msg = _>>
        })
        .collect();
    let (sg_out, sg_log) = run_protocol(sms);
    let sigs: Vec<_> = sg_out.into_iter().map(|r| r.expect("sign")).collect();
    for s in &sigs {
        assert_eq!(*s, sigs[0]);
    }

    // The claim that lets one transcript cover both paths: full signing's rounds 1–3 are
    // byte-identical to presigning's (same eid, seeds, signers), and its Round4 σ_k are the
    // partial signatures issued from the presignatures.
    let strip = |log: &[Recorded]| -> Vec<(u16, Option<u16>, String)> {
        log.iter().filter(|r| variant(r) != "Round4").map(|r| (r.sender, r.to, serde_json::to_string(&r.msg).unwrap())).collect()
    };
    assert_eq!(strip(&ps_log), strip(&sg_log), "full signing rounds 1–3 = presigning rounds 1–3");
    let mut r4 = vec![None; t];
    for r in sg_log.iter().filter(|r| variant(r) == "Round4") {
        r4[usize::from(r.sender)] = Some(r.msg["Round4"]["partial_sig"]["sigma"]["scalar"].as_str().expect("σ").to_string());
    }
    for (k, p) in partials.iter().enumerate() {
        assert_eq!(r4[k].as_deref(), Some(hs(&p.sigma).as_str()), "Round4 σ_{k} = issued partial signature");
    }
    assert_eq!(sigs[0], sig_ps, "full signing signature = combine of the presignature partials");
    let sig_check = k256_verify(pk, &sigs[0]);

    let common = |v: &mut Value| {
        v["execution_id"] = json!(String::from_utf8_lossy(eid_b));
        v["signers_keygen_indices"] = json!(signers);
        v["party_rng_seeds"] = seeds_json(base, t);
        v["reliable_broadcast_enforced"] = json!(true);
        v["message_ascii"] = json!(String::from_utf8_lossy(MESSAGE));
        v["data_to_sign_scalar"] = json!(hs(&data.to_scalar()));
        v["presignature_public_data_serde"] = to_json(&public_data);
        v["signature"] = sig_check.clone();
    };
    let mut ps = header(&format!("{what}: presigning, then partial signatures + combine (full transcript)"));
    common(&mut ps);
    ps["transcript"] = transcript_json(&ps_log);
    ps["rerandomization_mu"] = json!(mus);
    ps["partial_signatures"] = json!(partials.iter().map(|p| hs(&p.sigma)).collect::<Vec<_>>());
    let mut sg = header(&format!("{what}: full 4-round signing, same eid and seeds as the presigning file (rounds 1–3 asserted identical, Round4 = its partial signatures)"));
    common(&mut sg);
    sg["transcript"] = transcript_json(&sg_log);
    (ps, sg, sigs[0])
}

fn complete(inc: &[IncompleteKeyShare<E>], aux: &[AuxInfo<L>]) -> Vec<KeyShare<S>> {
    inc.iter().cloned().zip(aux.iter().cloned()).map(|(c, a)| KeyShare::<S>::from_parts((c, a)).expect("complete key share")).collect()
}

fn load_primes_n(path: &Path, n: usize) -> Vec<[Integer; 4]> {
    let p = load_primes(path);
    assert!(p.len() >= n, "{}: primes for {n} parties needed (oracle `primes <out> 6`)", path.display());
    p
}

pub fn cmd_shapes(primes_path: &Path, out: &Path) {
    std::fs::create_dir_all(out).expect("mkdir");
    let max_n = SHAPES.iter().map(|s| usize::from(s.n)).max().unwrap();
    let primes = load_primes_n(primes_path, max_n);
    let mut report = header("A5 shapes: the crate's own transcripts, self-checked with the reverse replicas");
    for (idx, shape) in SHAPES.iter().enumerate() {
        let name = |what: &str| format!("{}_{what}.json", shape.label);
        eprintln!("shape {}: aux info ...", shape.label);
        let (aux_json, aux) = run_aux(shape, idx, &primes);
        write_json(out, &name("aux_info"), &aux_json);
        eprintln!("shape {}: keygen ...", shape.label);
        let (kg_eid, _) = eid(shape, "keygen");
        let (kg_json, inc) = run_keygen(shape, kg_eid, seed(idx, ROLE_KEYGEN), false);
        write_json(out, &name("keygen"), &kg_json);
        let key_shares = complete(&inc, &aux);
        eprintln!("shape {}: presign + sign ...", shape.label);
        let (sg_eid, _) = eid(shape, "signing");
        let what = format!("A5 shape {} (n = {}, t = {}), signers {:?}", shape.label, shape.n, shape.t, shape.signers);
        let (ps, sg, _) = run_signing(&what, sg_eid, seed(idx, ROLE_SIGN), shape.signers, &key_shares, None, &inc[0].shared_public_key);
        write_json(out, &name("presign"), &ps);
        write_json(out, &name("sign"), &sg);

        eprintln!("shape {}: self-check ...", shape.label);
        let (_, aux_rep) = reverse_aux_file(out, &name("aux_info"), shape.n);
        let (_, kg_rep) = reverse_keygen_nt(out, &name("keygen"), shape.n, shape.t);
        let ps_rep = reverse_signing(out, &name("presign"), shape.signers, &aux[0], &inc[0].shared_public_key, &inc[0].public_shares, &Scalar::zero());
        let sg_rep = reverse_signing(out, &name("sign"), shape.signers, &aux[0], &inc[0].shared_public_key, &inc[0].public_shares, &Scalar::zero());
        report[shape.label] = json!({ "n": shape.n, "t": shape.t, "signers": shape.signers,
            "aux_info": aux_rep, "keygen": kg_rep, "presign": ps_rep, "sign": sg_rep,
            "presign_equals_sign": "rounds 1–3 byte-identical, Round4 σ = issued partial signatures, same signature" });
    }
    write_json(out, "self_check.json", &report);
    eprintln!("shapes: OK");
}

pub fn cmd_reverse_shapes(dir: &Path) {
    let mut report = header("reverse-shapes: Zig-produced shape runs (zig_run_test.zig) checked with the crate");
    for (idx, shape) in SHAPES.iter().enumerate() {
        let name = |what: &str| format!("zig_{}_{what}.json", shape.label);
        eprintln!("reverse-shapes {}: aux info ...", shape.label);
        let (aux, aux_rep) = reverse_aux_file(dir, &name("aux_info"), shape.n);
        eprintln!("reverse-shapes {}: keygen ...", shape.label);
        let (inc, kg_rep) = reverse_keygen_nt(dir, &name("keygen"), shape.n, shape.t);
        let pk = inc[0].shared_public_key;
        let key_shares = complete(&inc, &aux);
        let mut reps = Vec::new();
        for what in ["presign", "sign"] {
            eprintln!("reverse-shapes {}: {what} ...", shape.label);
            let (v, _, _) = read_run(dir, &name(what));
            let zs: Vec<u16> = v["signers_keygen_indices"].as_array().expect("signers").iter().map(|x| x.as_u64().unwrap() as u16).collect();
            assert_eq!(zs, shape.signers, "{what}: signer list");
            reps.push(reverse_signing(dir, &name(what), shape.signers, &aux[0], &pk, &inc[0].public_shares, &Scalar::zero()));
        }
        eprintln!("reverse-shapes {}: crate signing with the Zig key shares ...", shape.label);
        let (eid_b, _) = eid(shape, "reverse sign");
        let what = format!("reverse-shapes {}", shape.label);
        let (_, _, sig) = run_signing(&what, eid_b, seed(idx, ROLE_REVERSE_SIGN), shape.signers, &key_shares, None, &pk);
        sig.verify(&pk, &DataToSign::<S>::digest(MESSAGE)).expect("verify");
        report[shape.label] = json!({ "n": shape.n, "t": shape.t, "signers": shape.signers,
            "aux_info": aux_rep, "keygen": kg_rep,
            "key_share": format!("KeyShare::from_parts((Zig IncompleteKeyShare, Zig AuxInfo)) accepted for all {} parties", shape.n),
            "presign": reps.remove(0), "sign": reps.remove(0),
            "crate_signing_with_zig_key_shares": { "signers": shape.signers, "presign_and_sign": "both paths, rounds 1–3 identical", "signature": k256_verify(&pk, &sig) } });
    }
    write_json(dir, "shapes_reverse_report.json", &report);
    eprintln!("reverse-shapes: OK — every Zig message of the three shapes deserialised into the crate's types and every check passed");
}

#[cfg(feature = "hd")]
pub fn cmd_hd_shape(dir: &Path) {
    use cggmp24::hd_wallet::{DeriveShift, NonHardenedIndex, Slip10};
    let shape = &SHAPES[HD_SHAPE];
    let aux_name = format!("{}_aux_info.json", shape.label);
    let (aux_v, _, _) = read_run(dir, &aux_name);
    let aux: Vec<AuxInfo<L>> = aux_v["outputs"].as_array().expect("outputs").iter().map(|o| de(o, "AuxInfo")).collect();
    assert_eq!(aux.len(), usize::from(shape.n));
    eprintln!("hd-shape {}: hd keygen ...", shape.label);
    let (kg_eid, _) = eid(shape, "hd keygen");
    let (kg_json, inc) = run_keygen(shape, kg_eid, seed(HD_SHAPE, ROLE_HD_KEYGEN), true);
    let name = |what: &str| format!("{}_hd_{what}.json", shape.label);
    write_json(dir, &name("keygen"), &kg_json);
    let (_, kg_rep) = reverse_keygen_nt(dir, &name("keygen"), shape.n, shape.t);
    for s in &inc {
        assert_eq!(s.chain_code, inc[0].chain_code);
        assert!(s.chain_code.is_some());
    }

    // the additive shift, step by step (hd.rs `derive_checked` is private to that module)
    let epub = inc[0].extended_public_key().expect("hd key");
    let mut cur = epub;
    let mut shift = Scalar::<E>::zero();
    for &i in &HD_PATH {
        let d = <Slip10 as DeriveShift<E>>::derive_public_shift(&cur, NonHardenedIndex::try_from(i).expect("non-hardened"));
        shift = shift + d.shift;
        cur = d.child_public_key;
    }
    let crate_child = inc[0].derive_child_public_key::<Slip10, _>(HD_PATH.iter().copied()).expect("crate derive_child_public_key");
    assert_eq!(crate_child.public_key, cur.public_key);
    let child = NonZero::from_point(cur.public_key).expect("child ≠ 0");

    let key_shares = complete(&inc, &aux);
    eprintln!("hd-shape {}: presign + sign with path {:?}, signers {:?} ...", shape.label, HD_PATH, HD_SIGNERS);
    let (sg_eid, _) = eid(shape, "hd signing");
    let what = format!("A5 hd shape {} (n = {}, t = {}), signers {:?}, path {:?}", shape.label, shape.n, shape.t, HD_SIGNERS, HD_PATH);
    let (mut ps, mut sg, sig) = run_signing(&what, sg_eid, seed(HD_SHAPE, ROLE_HD_SIGN), &HD_SIGNERS, &key_shares, Some(&HD_PATH), &child);
    assert!(sig.verify(&inc[0].shared_public_key, &DataToSign::<S>::digest(MESSAGE)).is_err(), "not valid under the parent key");
    let der = json!({ "path": HD_PATH, "additive_shift": hs(&shift), "child_public_key": hp(&cur.public_key), "child_chain_code": h(cur.chain_code) });
    ps["derivation"] = der.clone();
    sg["derivation"] = der;
    write_json(dir, &name("presign"), &ps);
    write_json(dir, &name("sign"), &sg);
    let ps_rep = reverse_signing(dir, &name("presign"), &HD_SIGNERS, &aux[0], &child, &inc[0].public_shares, &shift);
    let sg_rep = reverse_signing(dir, &name("sign"), &HD_SIGNERS, &aux[0], &child, &inc[0].public_shares, &shift);
    let mut rep = header("hd-shape self-check: the reverse replicas accept the crate's own hd shape transcripts");
    rep["keygen"] = kg_rep;
    rep["presign"] = ps_rep;
    rep["sign"] = sg_rep;
    write_json(dir, &name("self_check"), &rep);
    eprintln!("hd-shape: OK");
}
