//! hd-wallet modes of the oracle, built with `--features hd` (the crate's `hd-wallet`
//! feature; see README.md § "HD wallets").
//!
//! * `hd-fixtures <aux_info.json> <out_dir>`: threshold keygen with `hd_wallet(true)` (the
//!   builder's default once the feature is on) and with `hd_wallet(false)`, SLIP-10
//!   derivations from the key's extended public key, presigning with derivation path
//!   `PATH_PRESIGN` and full signing with `PATH_SIGN`. The aux info is read from the default
//!   build's `fixtures/full/aux_info.json` (the feature does not touch aux info).
//! * `hd-reverse <zig_run_dir> <aux_info.json>`: the Zig hd run of `zig_run_test.zig`
//!   checked with the crate, as `reverse` does for the plain runs.

use super::*;
use cggmp24::hd_wallet::{DeriveShift, ExtendedPublicKey, NonHardenedIndex, Slip10};

const SEED_HD_KEYGEN: u64 = 0x6367_676d_7024_0600; // + i
const SEED_HD_OFF_KEYGEN: u64 = 0x6367_676d_7024_0610; // + i
const SEED_HD_PRESIGN: u64 = 0x6367_676d_7024_0700; // + k
const SEED_HD_SIGN: u64 = 0x6367_676d_7024_0800; // + k
const EID_HD_KEYGEN: &[u8] = b"zig-libs threshold_ecdsa cggmp24 oracle: hd keygen";
const EID_HD_OFF_KEYGEN: &[u8] = b"zig-libs threshold_ecdsa cggmp24 oracle: hd-off keygen";
const EID_HD_PRESIGN: &[u8] = b"zig-libs threshold_ecdsa cggmp24 oracle: hd presign";
const EID_HD_SIGN: &[u8] = b"zig-libs threshold_ecdsa cggmp24 oracle: hd sign";
/// Depth 1 (presigning) and depth 3 ending in the largest non-hardened index (full signing).
/// The Zig run (`zig_run_test.zig`) uses the same paths.
const PATH_PRESIGN: [u32; 1] = [7];
const PATH_SIGN: [u32; 3] = [1, 999, 0x7fff_ffff];
/// Derivation-only cases (no signing).
const PATHS_EXTRA: [&[u32]; 3] = [&[], &[0], &[0x7fff_ffff, 0]];

fn load_aux(path: &Path) -> Vec<AuxInfo<L>> {
    let v: Value = serde_json::from_slice(&std::fs::read(path).unwrap_or_else(|e| panic!("{}: {e}", path.display()))).expect("json");
    let aux: Vec<AuxInfo<L>> = v["outputs"].as_array().expect("outputs").iter().map(|o| de(o, "AuxInfo")).collect();
    assert_eq!(aux.len(), usize::from(N_PARTIES));
    aux
}

fn run_keygen(eid: ExecutionId<'static>, seed: u64, hd: bool) -> (Vec<IncompleteKeyShare<E>>, Vec<Recorded>) {
    let sms: Vec<Box<dyn StateMachine<Output = Result<IncompleteKeyShare<E>, cggmp24::KeygenError>, Msg = cggmp24::keygen::ThresholdMsg<S>>>> = (0..N_PARTIES)
        .map(|i| {
            let mut rng = ChaCha20Rng::seed_from_u64(seed + u64::from(i));
            Box::new(round_based::state_machine::wrap_protocol(move |party| async move {
                cggmp24::keygen::<S>(eid, i, N_PARTIES).set_threshold(THRESHOLD).hd_wallet(hd).start(&mut rng, party).await
            })) as Box<dyn StateMachine<Output = _, Msg = _>>
        })
        .collect();
    let (out, log) = run_protocol(sms);
    (out.into_iter().map(|r| r.expect("keygen")).collect(), log)
}

fn keygen_json(what: &str, eid: &[u8], seed: u64, hd: bool, shares: &[IncompleteKeyShare<E>], log: &[Recorded]) -> Value {
    let mut v = header(what);
    v["execution_id"] = json!(String::from_utf8_lossy(eid));
    v["party_rng_seeds"] = json!((0..N_PARTIES).map(|i| format!("{:#x}", seed + u64::from(i))).collect::<Vec<_>>());
    v["n"] = json!(N_PARTIES);
    v["t"] = json!(THRESHOLD);
    v["reliable_broadcast_enforced"] = json!(true);
    v["hd_wallet_feature"] = json!(true);
    v["hd_wallet"] = json!(hd);
    let mut rid = vec![0u8; <L as KeygenSecurityLevel>::KAPPA_BYTES];
    for r in log.iter().filter(|r| variant(r) == "Round2Broad") {
        let b = hex::decode(r.msg["Round2Broad"]["rid"].as_str().unwrap()).unwrap();
        rid.iter_mut().zip(&b).for_each(|(a, b)| *a ^= b);
    }
    v["rid_xor"] = json!(h(&rid));
    v["shared_public_key"] = json!(hp(&shares[0].shared_public_key));
    v["public_shares"] = json!(shares[0].public_shares.iter().map(|p| hp(p)).collect::<Vec<_>>());
    v["chain_code"] = match shares[0].chain_code {
        Some(c) => json!(h(c)),
        None => Value::Null,
    };
    v["transcript"] = transcript_json(log);
    v["outputs_secret_test_shares"] = Value::Array(shares.iter().map(to_json).collect());
    v
}

/// The chain-code contributions of a keygen transcript (`Round2Broad.chain_code`, hex or
/// null), in party order.
fn chain_code_contributions(log: &[Recorded]) -> Vec<Option<[u8; 32]>> {
    let mut out = vec![None; usize::from(N_PARTIES)];
    let mut seen = vec![false; usize::from(N_PARTIES)];
    for r in log.iter().filter(|r| variant(r) == "Round2Broad") {
        let m = &r.msg["Round2Broad"];
        let c = m.get("chain_code").expect("Round2Broad has the chain_code field in the hd build");
        out[usize::from(r.sender)] = c.as_str().map(|s| hex::decode(s).unwrap().try_into().expect("32-byte chain code"));
        seen[usize::from(r.sender)] = true;
    }
    assert!(seen.iter().all(|x| *x));
    out
}

fn xor_codes(codes: &[Option<[u8; 32]>]) -> [u8; 32] {
    let mut acc = [0u8; 32];
    for c in codes {
        let c = c.expect("chain code of every party");
        acc.iter_mut().zip(&c).for_each(|(a, b)| *a ^= b);
    }
    acc
}

/// The crate's private `derive_additive_shift` (`signing.rs:1580-1599`) with the suite's
/// `Slip10` scheme, step by step.
fn derive(epub: ExtendedPublicKey<E>, path: &[u32]) -> (Scalar<E>, ExtendedPublicKey<E>, Value) {
    let mut cur = epub;
    let mut total = Scalar::<E>::zero();
    let mut steps = Vec::new();
    for &i in path {
        let d = <Slip10 as DeriveShift<E>>::derive_public_shift(&cur, NonHardenedIndex::try_from(i).expect("non-hardened"));
        steps.push(json!({
            "index": i,
            "parent_public_key": hp(&cur.public_key), "parent_chain_code": h(cur.chain_code),
            "shift": hs(&d.shift),
            "child_public_key": hp(&d.child_public_key.public_key), "child_chain_code": h(d.child_public_key.chain_code),
        }));
        total = total + d.shift;
        cur = d.child_public_key;
    }
    let v = json!({
        "path": path,
        "steps": steps,
        "additive_shift": hs(&total),
        "child_public_key": hp(&cur.public_key),
        "child_chain_code": h(cur.chain_code),
    });
    (total, cur, v)
}

/// `derive` plus the crate's own `derive_child_public_key` (key-share) agreeing with it.
fn derive_checked(share: &IncompleteKeyShare<E>, path: &[u32]) -> (Scalar<E>, NonZero<Point<E>>, Value) {
    let epub = share.extended_public_key().expect("hd key");
    let (shift, child, v) = derive(epub, path);
    let crate_child = share.derive_child_public_key::<Slip10, _>(path.iter().copied()).expect("crate derive_child_public_key");
    assert_eq!(crate_child.public_key, child.public_key, "replica = crate child public key");
    assert_eq!(crate_child.chain_code, child.chain_code, "replica = crate child chain code");
    assert_eq!(child.public_key, share.shared_public_key.into_inner() + Point::<E>::generator() * shift, "child = pk + shift·G");
    (shift, NonZero::from_point(child.public_key).expect("child ≠ 0"), v)
}

type PresigOut = Result<(cggmp24::Presignature<S>, cggmp24::signing::PresignaturePublicData<E>), cggmp24::SigningError>;

pub fn cmd_hd_fixtures(aux_path: &Path, out: &Path) {
    std::fs::create_dir_all(out).expect("mkdir");
    let aux = load_aux(aux_path);

    // --- keygen, hd on and hd off (feature on) -------------------------------------------
    eprintln!("hd keygen ...");
    let eid_kg = ExecutionId::new(EID_HD_KEYGEN);
    let (inc, kg_log) = run_keygen(eid_kg, SEED_HD_KEYGEN, true);
    let contrib = chain_code_contributions(&kg_log);
    let cc = xor_codes(&contrib);
    for s in &inc {
        assert_eq!(s.chain_code, Some(cc), "key chain code = ⊕ contributions");
        assert_eq!(s.shared_public_key, inc[0].shared_public_key);
    }
    let kg_json = keygen_json("hd-wallet threshold keygen, n = 3, t = 2, hd_wallet(true) (full transcript)", EID_HD_KEYGEN, SEED_HD_KEYGEN, true, &inc, &kg_log);
    write_json(out, "keygen.json", &kg_json);

    eprintln!("hd-off keygen ...");
    let eid_off = ExecutionId::new(EID_HD_OFF_KEYGEN);
    let (inc_off, off_log) = run_keygen(eid_off, SEED_HD_OFF_KEYGEN, false);
    assert!(chain_code_contributions(&off_log).iter().all(Option::is_none), "hd_wallet(false): every chain_code is None");
    assert!(inc_off.iter().all(|s| s.chain_code.is_none()));
    let off_json = keygen_json("threshold keygen with the hd-wallet feature on but hd_wallet(false): Round2Broad carries chain_code = None (full transcript)",
        EID_HD_OFF_KEYGEN, SEED_HD_OFF_KEYGEN, false, &inc_off, &off_log);
    write_json(out, "keygen_off.json", &off_json);

    // self-check: the replicas of `reverse` (KgHashCom over the feature-on struct, echo,
    // Feldman, Πsch) accept the crate's own transcripts
    let (_, kg_self) = reverse_keygen_file(out, "keygen.json");
    let (_, off_self) = reverse_keygen_file(out, "keygen_off.json");

    // --- derivations --------------------------------------------------------------------
    let (shift_ps, child_ps, der_ps) = derive_checked(&inc[0], &PATH_PRESIGN);
    let (shift_sg, child_sg, der_sg) = derive_checked(&inc[0], &PATH_SIGN);
    let mut derivations = header("hd-wallet: SLIP-10 non-hardened derivation (= BIP-32 CKDpub on secp256k1) from the keygen's extended public key");
    derivations["scheme"] = json!("hd_wallet::Slip10 (the suite::Secp256k1 `Hd` type), derive_public_shift per index; additive shift = Σ step shifts");
    derivations["parent"] = json!({ "public_key": hp(&inc[0].shared_public_key), "chain_code": h(cc) });
    let mut paths = vec![der_ps.clone(), der_sg.clone()];
    for p in PATHS_EXTRA {
        paths.push(derive_checked(&inc[0], p).2);
    }
    derivations["paths"] = Value::Array(paths);

    // refusals: a hardened index, and a key without chain code
    let key_shares: Vec<KeyShare<S>> = inc
        .iter()
        .cloned()
        .zip(aux.iter().cloned())
        .map(|(c, a)| KeyShare::<S>::from_parts((c, a)).expect("complete key share"))
        .collect();
    let off_share = KeyShare::<S>::from_parts((inc_off[0].clone(), aux[0].clone())).expect("complete key share (hd off)");
    let eid_x = ExecutionId::new(b"refusal");
    let hardened = cggmp24::signing(eid_x, 0, &PRESIGN_SIGNERS, &key_shares[0]).set_derivation_path([0x8000_0000u32]).err().map(|e| format!("{e:?}"));
    let disabled = cggmp24::signing(eid_x, 0, &PRESIGN_SIGNERS, &off_share).set_derivation_path([1u32]).err().map(|e| format!("{e:?}"));
    assert!(hardened.is_some() && disabled.is_some());
    derivations["refusals"] = json!({
        "hardened_index_0x80000000": hardened,
        "key_without_chain_code": disabled,
    });
    write_json(out, "derivations.json", &derivations);

    // --- presigning with PATH_PRESIGN ------------------------------------------------------
    eprintln!("hd presign ...");
    let data = DataToSign::<S>::digest(MESSAGE);
    let eid_ps = ExecutionId::new(EID_HD_PRESIGN);
    let sms: Vec<Box<dyn StateMachine<Output = PresigOut, Msg = SigningMsg<S>>>> = (0..PRESIGN_SIGNERS.len() as u16)
        .map(|k| {
            let mut rng = ChaCha20Rng::seed_from_u64(SEED_HD_PRESIGN + u64::from(k));
            let share = &key_shares[usize::from(PRESIGN_SIGNERS[usize::from(k)])];
            Box::new(round_based::state_machine::wrap_protocol(move |party| async move {
                cggmp24::signing(eid_ps, k, &PRESIGN_SIGNERS, share)
                    .set_derivation_path(PATH_PRESIGN)
                    .expect("derivation path")
                    .generate_presignature(&mut rng, party)
                    .await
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
    sig_ps.verify(&child_ps, &data).expect("cggmp24 verify under the derived key (presig)");
    assert!(sig_ps.verify(&inc[0].shared_public_key, &data).is_err(), "not valid under the parent key");
    let ps_check = k256_verify(&child_ps, &sig_ps);
    let mut ps_json = header("hd-wallet presigning with signers [0, 2] and derivation path [7], then partial signatures + combine (full transcript)");
    ps_json["execution_id"] = json!(String::from_utf8_lossy(EID_HD_PRESIGN));
    ps_json["signers_keygen_indices"] = json!(PRESIGN_SIGNERS);
    ps_json["party_rng_seeds"] = json!((0..PRESIGN_SIGNERS.len() as u64).map(|k| format!("{:#x}", SEED_HD_PRESIGN + k)).collect::<Vec<_>>());
    ps_json["reliable_broadcast_enforced"] = json!(true);
    ps_json["derivation"] = der_ps;
    ps_json["transcript"] = transcript_json(&ps_log);
    ps_json["presignature_public_data_serde"] = to_json(&public_data);
    ps_json["message_ascii"] = json!(String::from_utf8_lossy(MESSAGE));
    ps_json["data_to_sign_scalar"] = json!(hs(&data.to_scalar()));
    ps_json["rerandomization_mu"] = json!(mus);
    ps_json["partial_signatures"] = json!(partials.iter().map(|p| hs(&p.sigma)).collect::<Vec<_>>());
    ps_json["signature"] = ps_check;
    write_json(out, "presign.json", &ps_json);

    // --- full signing with PATH_SIGN ------------------------------------------------------
    eprintln!("hd sign ...");
    let eid_sg = ExecutionId::new(EID_HD_SIGN);
    let data_ref = &data;
    let sms: Vec<Box<dyn StateMachine<Output = Result<cggmp24::Signature<S>, cggmp24::SigningError>, Msg = SigningMsg<S>>>> = (0..SIGN_SIGNERS.len() as u16)
        .map(|k| {
            let mut rng = ChaCha20Rng::seed_from_u64(SEED_HD_SIGN + u64::from(k));
            let share = &key_shares[usize::from(SIGN_SIGNERS[usize::from(k)])];
            Box::new(round_based::state_machine::wrap_protocol(move |party| async move {
                cggmp24::signing(eid_sg, k, &SIGN_SIGNERS, share)
                    .set_derivation_path(PATH_SIGN)
                    .expect("derivation path")
                    .sign(&mut rng, party, data_ref)
                    .await
            })) as Box<dyn StateMachine<Output = _, Msg = _>>
        })
        .collect();
    let (sg_out, sg_log) = run_protocol(sms);
    let sigs: Vec<_> = sg_out.into_iter().map(|r| r.expect("sign")).collect();
    assert_eq!(sigs[0], sigs[1]);
    sigs[0].verify(&child_sg, &data).expect("cggmp24 verify under the derived key (sign)");
    let sg_check = k256_verify(&child_sg, &sigs[0]);
    let mut sg_json = header("hd-wallet full 4-round signing with signers [1, 2] and derivation path [1, 999, 2^31-1] (full transcript)");
    sg_json["execution_id"] = json!(String::from_utf8_lossy(EID_HD_SIGN));
    sg_json["signers_keygen_indices"] = json!(SIGN_SIGNERS);
    sg_json["party_rng_seeds"] = json!((0..SIGN_SIGNERS.len() as u64).map(|k| format!("{:#x}", SEED_HD_SIGN + k)).collect::<Vec<_>>());
    sg_json["reliable_broadcast_enforced"] = json!(true);
    sg_json["derivation"] = der_sg;
    sg_json["message_ascii"] = json!(String::from_utf8_lossy(MESSAGE));
    sg_json["data_to_sign_scalar"] = json!(hs(&data.to_scalar()));
    sg_json["transcript"] = transcript_json(&sg_log);
    sg_json["signature"] = sg_check;
    write_json(out, "sign.json", &sg_json);

    // self-check: `reverse_signing` (with the shifted X_0 in ψ̂ and the derived key) accepts
    // the crate's own hd transcripts
    let public_shares = inc[0].public_shares.clone();
    let ps_self = reverse_signing(out, "presign.json", &PRESIGN_SIGNERS, &aux[0], &child_ps, &public_shares, &shift_ps);
    let sg_self = reverse_signing(out, "sign.json", &SIGN_SIGNERS, &aux[0], &child_sg, &public_shares, &shift_sg);
    let mut rep = header("hd-fixtures self-check: the reverse-mode replicas accept the crate's own hd transcripts");
    rep["keygen"] = kg_self;
    rep["keygen_off"] = off_self;
    rep["presign"] = ps_self;
    rep["sign"] = sg_self;
    write_json(out, "self_check.json", &rep);
    eprintln!("hd-fixtures: OK");
}

pub fn cmd_hd_reverse(dir: &Path, aux_path: &Path) {
    let aux = load_aux(aux_path);
    eprintln!("hd-reverse: keygen ...");
    let (inc, kg_rep) = reverse_keygen_file(dir, "zig_hd_keygen.json");
    let (_, _, kg_log) = read_run(dir, "zig_hd_keygen.json");
    let cc = xor_codes(&chain_code_contributions(&kg_log));
    for s in &inc {
        assert_eq!(s.chain_code, Some(cc), "Zig key chain code = ⊕ contributions");
    }
    eprintln!("hd-reverse: keygen with hd off (feature on) ...");
    let (inc_off, off_rep) = reverse_keygen_file(dir, "zig_hd_off_keygen.json");
    let (_, _, off_log) = read_run(dir, "zig_hd_off_keygen.json");
    assert!(chain_code_contributions(&off_log).iter().all(Option::is_none));
    assert!(inc_off.iter().all(|s| s.chain_code.is_none()));

    let key_shares: Vec<KeyShare<S>> = inc
        .iter()
        .cloned()
        .zip(aux.iter().cloned())
        .map(|(c, a)| KeyShare::<S>::from_parts((c, a)).expect("crate KeyShare from the Zig hd keygen + aux"))
        .collect();
    let public_shares = inc[0].public_shares.clone();

    let mut reports = Vec::new();
    for (name, signers, path) in [("zig_hd_presign.json", &PRESIGN_SIGNERS, &PATH_PRESIGN[..]), ("zig_hd_sign.json", &SIGN_SIGNERS, &PATH_SIGN[..])] {
        eprintln!("hd-reverse: {name} ...");
        let (v, _, _) = read_run(dir, name);
        let zpath: Vec<u32> = v["derivation_path"].as_array().expect("derivation_path").iter().map(|x| x.as_u64().unwrap() as u32).collect();
        assert_eq!(zpath, path, "{name}: derivation path");
        let (shift, child, der) = derive_checked(&inc[0], path);
        assert_eq!(v["child_public_key"].as_str().expect("child_public_key"), hp(&child), "{name}: the Zig child key = the crate's");
        assert_eq!(v["additive_shift"].as_str().expect("additive_shift"), hs(&shift), "{name}: the Zig additive shift = the crate's");
        let mut r = reverse_signing(dir, name, signers, &aux[0], &child, &public_shares, &shift);
        r["derivation"] = der;
        reports.push(r);
    }

    eprintln!("hd-reverse: crate signing with the Zig hd key shares and path [1, 999, 2^31-1] ...");
    let (_, child_sg, _) = derive_checked(&inc[0], &PATH_SIGN);
    let eid = ExecutionId::new(b"zig-libs threshold_ecdsa cggmp24 oracle: hd reverse sign");
    let data = DataToSign::<S>::digest(MESSAGE);
    let data_ref = &data;
    let sms: Vec<Box<dyn StateMachine<Output = Result<cggmp24::Signature<S>, cggmp24::SigningError>, Msg = SigningMsg<S>>>> = (0..SIGN_SIGNERS.len() as u16)
        .map(|k| {
            let mut rng = ChaCha20Rng::seed_from_u64(SEED_HD_SIGN + 0x80 + u64::from(k));
            let share = &key_shares[usize::from(SIGN_SIGNERS[usize::from(k)])];
            Box::new(round_based::state_machine::wrap_protocol(move |party| async move {
                cggmp24::signing(eid, k, &SIGN_SIGNERS, share).set_derivation_path(PATH_SIGN).expect("path").sign(&mut rng, party, data_ref).await
            })) as Box<dyn StateMachine<Output = _, Msg = _>>
        })
        .collect();
    let (out, _) = run_protocol(sms);
    let sig = out.into_iter().next().unwrap().expect("crate signing with the Zig hd key shares");
    sig.verify(&child_sg, &data).expect("verify under the derived key");
    let crate_sig = k256_verify(&child_sg, &sig);

    let mut report = header("hd-reverse: Zig-produced hd runs (zig_run_test.zig) checked with the crate (hd-wallet feature on)");
    report["keygen"] = kg_rep;
    report["keygen_chain_code"] = json!({ "chain_code": h(cc), "check": "IncompleteKeyShare.chain_code of every party = ⊕ Round2Broad.chain_code" });
    report["keygen_hd_off"] = off_rep;
    report["key_share"] = json!("KeyShare::from_parts((Zig hd IncompleteKeyShare, crate AuxInfo)) accepted for all 3 parties");
    report["presign"] = reports.remove(0);
    report["sign"] = reports.remove(0);
    report["crate_signing_with_zig_hd_key_shares"] = json!({ "signers": SIGN_SIGNERS, "derivation_path": PATH_SIGN, "signature": crate_sig });
    write_json(dir, "hd_reverse_report.json", &report);
    eprintln!("hd-reverse: OK — every Zig hd message deserialised into the crate's types and every check passed");
}
