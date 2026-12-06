//! Threshold share refresh (`--features refresh`): the upstream WIP crate
//! `cggmp24-key-refresh` 0.7.0-alpha.4 at the pinned commit (README § "P-B: share refresh").
//!
//! * `refresh-fixtures <primes.json> <out.json>` runs the crate's
//!   `threshold::run_threshold_key_refresh` for every shape and writes the Zig test data
//!   (`modules/threshold_ecdsa/src/testdata/share_refresh.json`).
//! * `refresh-reverse <primes.json> <zig_run_dir>` checks a Zig-produced run
//!   (`modules/threshold_ecdsa/src/share_refresh_test.zig`, `CGGMP24_ZIG_TRANSCRIPT=<dir>`) with the crate.
//!
//! Every party draws from `rand_hash::HashRng<Sha256, &str>` seeded with its own string, a
//! plain byte stream. The crate's round 1 draws, in order: y_ij for every peer j
//! (`SecretScalar::random`, 48 bytes each), s_i1..s_i,t-1 (`Scalar::random`), the Schnorr
//! nonces τ_i1..τ_i,t-1 (`SecretScalar::random`), rid_i (32 bytes) and u_i (32 bytes). A Zig
//! party on the same stream draws the same values, so its messages must be the crate's byte
//! for byte — and the crate, replaying party i's stream, must send exactly the Zig party i's
//! messages and accept the Zig peers' ones.

use super::*;
use cggmp24::PregeneratedPrimes;
use cggmp24_key_refresh::{KeyRefreshError, KeyRefreshOutput, ThresholdMsg};
use generic_ec::SecretScalar;
use key_share::Validate;

pub const UPSTREAM: &str = "cggmp24-key-refresh 0.7.0-alpha.4 (upstream WIP: \"Do not use it in production\"), LFDT-Lockness/cggmp21 branch cggmp24/m";
pub const REV: &str = "04e1dd42afe3aad5d72348db730b0937411f7f66";

type RMsg = ThresholdMsg<E, L, Sha256>;
type ROut = Result<KeyRefreshOutput<E, L>, KeyRefreshError>;

struct Shape {
    name: &'static str,
    n: u16,
    t: u16,
    /// Signers (keygen indices) of the crate's signing run with the refreshed shares.
    signers: &'static [u16],
}

const SHAPES: [Shape; 2] = [
    Shape { name: "n3t2", n: 3, t: 2, signers: &[2, 0] },
    Shape { name: "n5t3", n: 5, t: 3, signers: &[1, 3, 4] },
];

fn leak(s: String) -> &'static str {
    Box::leak(s.into_boxed_str())
}

fn dealer_seed(shape: &Shape) -> &'static str {
    leak(format!("zig-libs dkg share_refresh oracle: dealer {}", shape.name))
}

fn party_seed(prefix: &str, shape: &str, i: u16) -> &'static str {
    leak(format!("{prefix} {shape} party {i}"))
}

const CRATE_PREFIX: &str = "zig-libs dkg share_refresh oracle:";

/// The trusted dealer (crate `spof`) with aux info from primes.json, on its own HashRng
/// stream; the Zig dealer reproduces it byte for byte (`threshold_ecdsa.spof`, spof.json).
fn deal(shape_name: &str, n: u16, t: u16, seed: &'static str, primes: &[[Integer; 4]]) -> Vec<KeyShare<S>> {
    assert!(primes.len() >= usize::from(n), "{shape_name}: primes.json has {} parties, need {n}", primes.len());
    let mut rng = hash_rng(seed);
    let pre: Vec<PregeneratedPrimes<L>> = primes[..usize::from(n)].iter().map(|p| PregeneratedPrimes::try_from(p.clone()).expect("primes size")).collect();
    cggmp24::trusted_dealer::builder::<S>(n)
        .set_threshold(Some(t))
        .hd_wallet(false)
        .set_pregenerated_primes(pre)
        .generate_shares(&mut rng)
        .expect("trusted dealer")
}

fn cores_of(ks: &[KeyShare<S>]) -> Vec<IncompleteKeyShare<E>> {
    ks.iter().map(|k| AsRef::<IncompleteKeyShare<E>>::as_ref(k).clone()).collect()
}

fn refresh_sm<'a>(eid: ExecutionId<'a>, core: &'a IncompleteKeyShare<E>, seed: &'static str) -> Box<dyn StateMachine<Output = ROut, Msg = RMsg> + 'a> {
    let mut rng = hash_rng(seed);
    Box::new(round_based::state_machine::wrap_protocol(move |party| async move {
        cggmp24_key_refresh::threshold::run_threshold_key_refresh::<E, _, _, L, Sha256>(&mut rng, party, eid, core, None, true).await
    }))
}

/// What party i drew (replayed from its stream in the crate's order).
struct Drawn {
    y: Vec<Scalar<E>>,
    s: Vec<Scalar<E>>,
    tau: Vec<Scalar<E>>,
    rid: [u8; 32],
    u: [u8; 32],
}

fn draw(seed: &'static str, n: u16, t: u16) -> Drawn {
    let mut r = hash_rng(seed);
    let y = (1..n).map(|_| *SecretScalar::<E>::random(&mut r).as_ref()).collect();
    let s = (1..t).map(|_| Scalar::<E>::random(&mut r)).collect();
    let tau = (1..t).map(|_| *schnorr_pok::prover_commits_ephemeral_secret::<E, _>(&mut r).0.nonce.as_ref()).collect();
    let mut rid = [0u8; 32];
    r.fill_bytes(&mut rid);
    let mut u = [0u8; 32];
    r.fill_bytes(&mut u);
    Drawn { y, s, tau, rid, u }
}

fn parse_msg(r: &Recorded) -> RMsg {
    de(&r.msg, "key refresh message")
}

/// Every message of the transcript as plain hex, the shape the Zig test reads:
/// `round1[i]`, `echo[i]`, `round2[i]`, `round3_broadcast[i]`, `round3_unicast[from][to]`.
fn messages_json(log: &[Recorded], n: u16) -> Value {
    let n_us = usize::from(n);
    let mut r1 = vec![Value::Null; n_us];
    let mut ec = vec![Value::Null; n_us];
    let mut r2 = vec![Value::Null; n_us];
    let mut r3b = vec![Value::Null; n_us];
    let mut r3u = vec![vec![Value::Null; n_us]; n_us];
    for r in log {
        let i = usize::from(r.sender);
        match parse_msg(r) {
            ThresholdMsg::Round1(m) => r1[i] = json!(h(m.commitment)),
            ThresholdMsg::ReliabilityCheck(m) => ec[i] = json!(h(m.hash)),
            ThresholdMsg::Round2(m) => {
                r2[i] = json!({
                    "rid": h(m.rid),
                    "s_points": m.s_points.iter().map(hp).collect::<Vec<_>>(),
                    "y_points": m.y_points.iter().map(hp).collect::<Vec<_>>(),
                    "sch_commits": m.sch_commits.iter().map(|a| hp(&a.0)).collect::<Vec<_>>(),
                    "decommit": h(m.decommit),
                })
            }
            ThresholdMsg::Round3Broadcast(m) => r3b[i] = json!(m.sch_proofs.iter().map(|p| hs(&p.0)).collect::<Vec<_>>()),
            ThresholdMsg::Round3Unicast(m) => r3u[i][usize::from(r.to.expect("p2p"))] = json!(hs(&m.c)),
        }
    }
    json!({ "round1": r1, "echo": ec, "round2": r2, "round3_broadcast": r3b, "round3_unicast": r3u })
}

fn sign_with(eid: ExecutionId, key_shares: &[KeyShare<S>], signers: &[u16], seed: u64) -> cggmp24::Signature<S> {
    let data = DataToSign::<S>::digest(MESSAGE);
    let data_ref = &data;
    let sms: Vec<Box<dyn StateMachine<Output = Result<cggmp24::Signature<S>, cggmp24::SigningError>, Msg = SigningMsg<S>>>> = (0..signers.len() as u16)
        .map(|k| {
            let mut rng = ChaCha20Rng::seed_from_u64(seed + u64::from(k));
            let share = &key_shares[usize::from(signers[usize::from(k)])];
            Box::new(round_based::state_machine::wrap_protocol(move |party| async move {
                cggmp24::signing(eid, k, signers, share).sign(&mut rng, party, data_ref).await
            })) as Box<dyn StateMachine<Output = _, Msg = _>>
        })
        .collect();
    let (out, _) = run_protocol(sms);
    let sigs: Vec<_> = out.into_iter().map(|r| r.expect("crate signing with the refreshed shares")).collect();
    for s in &sigs[1..] {
        assert!(*s == sigs[0]);
    }
    sigs.into_iter().next().unwrap()
}

/// `KeyShare::from_parts((refreshed core, the dealer's unchanged aux info))` for every party.
fn with_aux(cores: &[IncompleteKeyShare<E>], dealt: &[KeyShare<S>]) -> Vec<KeyShare<S>> {
    cores
        .iter()
        .zip(dealt)
        .map(|(c, k)| {
            let aux: AuxInfo<L> = k.aux.clone().validate().unwrap_or_else(|_| panic!("aux info"));
            KeyShare::<S>::from_parts((c.clone(), aux)).expect("refreshed core + unchanged aux")
        })
        .collect()
}

/// The secret share x_i as a plain scalar.
fn x_of(c: &IncompleteKeyShare<E>) -> Scalar<E> {
    let x: &Scalar<E> = c.x.as_ref();
    *x
}

fn reconstruct(cores: &[IncompleteKeyShare<E>]) -> Scalar<E> {
    let sk = cggmp24::key_share::reconstruct_secret_key(cores).expect("reconstruct");
    let x: &Scalar<E> = sk.as_ref();
    *x
}

/// λ_a·x_a + λ_b·x_b at 0 over the share points I(a) = a + 1, I(b) = b + 1.
fn combine2(a: u16, xa: Scalar<E>, b: u16, xb: Scalar<E>) -> Scalar<E> {
    let ia = Scalar::<E>::from(u64::from(a) + 1);
    let ib = Scalar::<E>::from(u64::from(b) + 1);
    let la = ib * (ib - ia).invert().expect("distinct");
    let lb = ia * (ia - ib).invert().expect("distinct");
    la * xa + lb * xb
}

pub fn cmd_refresh_fixtures(primes_path: &Path, out: &Path) {
    let primes = load_primes(primes_path);
    let mut shapes = Vec::new();
    for (si, shape) in SHAPES.iter().enumerate() {
        eprintln!("refresh {} ...", shape.name);
        let (n, t) = (shape.n, shape.t);
        let dseed = dealer_seed(shape);
        let dealt = deal(shape.name, n, t, dseed, &primes);
        let old = cores_of(&dealt);
        let sk = reconstruct(&old);
        let pk = old[0].shared_public_key;
        let eid_bytes: &'static [u8] = leak(format!("{CRATE_PREFIX} {}", shape.name)).as_bytes();
        let eid = ExecutionId::new(eid_bytes);
        let seeds: Vec<&'static str> = (0..n).map(|i| party_seed(CRATE_PREFIX, shape.name, i)).collect();
        let sms: Vec<_> = old.iter().zip(&seeds).map(|(c, s)| refresh_sm(eid, c, s)).collect();
        let (outs, log) = run_protocol(sms);
        let outs: Vec<KeyRefreshOutput<E, L>> = outs.into_iter().map(|r| r.expect("refresh")).collect();
        let new: Vec<IncompleteKeyShare<E>> = outs.iter().map(|o| o.share.clone()).collect();

        // what every party drew = what it sent (the draw order above is the crate's)
        let drawn: Vec<Drawn> = seeds.iter().map(|s| draw(s, n, t)).collect();
        for r in &log {
            if let ThresholdMsg::Round2(m) = parse_msg(r) {
                let d = &drawn[usize::from(r.sender)];
                assert_eq!(m.rid.as_ref(), &d.rid[..]);
                assert_eq!(m.decommit.as_ref(), &d.u[..]);
                assert!(m.y_points.len() == d.y.len() && m.y_points.iter().zip(&d.y).all(|(p, y)| *p == Point::generator() * *y));
                assert!(m.s_points.len() == d.s.len() && m.s_points.iter().zip(&d.s).all(|(p, s)| *p == Point::generator() * *s));
                assert!(m.sch_commits.len() == d.tau.len() && m.sch_commits.iter().zip(&d.tau).all(|(a, x)| a.0 == Point::generator() * *x));
            }
        }
        // the outputs agree; the key is unchanged; every share changed
        for o in &outs {
            assert_eq!(o.rid.as_ref(), outs[0].rid.as_ref());
            assert_eq!(o.share.shared_public_key, pk);
            assert_eq!(o.share.public_shares, new[0].public_shares);
        }
        assert!(reconstruct(&new) == sk, "refresh changed the secret key");
        for (a, b) in old.iter().zip(&new) {
            assert!(x_of(a) != x_of(b));
            assert_ne!(a.public_shares, b.public_shares);
        }
        // an old share and a new one interpolate to a wrong key
        assert!(combine2(0, x_of(&old[0]), 1, x_of(&new[1])) != sk);
        if t == 2 {
            assert!(combine2(0, x_of(&new[0]), 1, x_of(&new[1])) == sk);
        }

        // the crate signs with the refreshed shares (aux info unchanged)
        let ks = with_aux(&new, &dealt);
        let seid: &'static [u8] = leak(format!("{CRATE_PREFIX} sign after refresh {}", shape.name)).as_bytes();
        let sig = sign_with(ExecutionId::new(seid), &ks, shape.signers, SEED_SIGN + 0x900 + 0x10 * si as u64);
        let data = DataToSign::<S>::digest(MESSAGE);
        sig.verify(&pk, &data).expect("signature with refreshed shares verifies under the unchanged key");
        let sig_json = k256_verify(&pk, &sig);

        shapes.push(json!({
            "name": shape.name,
            "n": n,
            "t": t,
            "execution_id": String::from_utf8_lossy(eid_bytes),
            "reliable_broadcast_enforced": true,
            "dealer_seed_str": dseed,
            "party_seed_strs": seeds,
            "input": {
                "shared_public_key": hp(&pk),
                "public_shares": old[0].public_shares.iter().map(|p| hp(p)).collect::<Vec<_>>(),
                "x": old.iter().map(|c| hs(&x_of(c))).collect::<Vec<_>>(),
            },
            "drawn": drawn.iter().map(|d| json!({
                "y": d.y.iter().map(hs).collect::<Vec<_>>(),
                "s": d.s.iter().map(hs).collect::<Vec<_>>(),
                "tau": d.tau.iter().map(hs).collect::<Vec<_>>(),
                "rid": h(d.rid),
                "u": h(d.u),
            })).collect::<Vec<_>>(),
            "messages": messages_json(&log, n),
            "transcript": transcript_json(&log),
            "outputs": outs.iter().map(|o| json!({
                "i": o.share.i,
                "x_star": hs(&x_of(&o.share)),
                "public_shares": o.share.public_shares.iter().map(|p| hp(p)).collect::<Vec<_>>(),
                "rid": h(&o.rid),
            })).collect::<Vec<_>>(),
            "checks": [
                "every Round2 = the replayed draws (y·G, s·G, τ·G, rid, u)",
                "every party's rid and public shares agree; the shared public key is unchanged",
                "reconstruct_secret_key(refreshed shares) = reconstruct_secret_key(dealt shares); every x_i and X_i changed",
                "λ_0·x_0(old) + λ_1·x_1(new) ≠ sk (and = sk with both new, t = 2)",
            ],
            "crate_signing": {
                "signers": shape.signers,
                "execution_id": String::from_utf8_lossy(seid),
                "message_ascii": String::from_utf8_lossy(MESSAGE),
                "data_to_sign_scalar": hs(&data.to_scalar()),
                "signature": sig_json,
            },
        }));
    }
    let mut v = header("threshold share refresh (cggmp24-key-refresh threshold.rs) over trusted-dealer key shares, and the crate signing with the refreshed shares");
    v["upstream"] = json!({ "crate": UPSTREAM, "git": "https://github.com/LFDT-Lockness/cggmp21", "rev": REV });
    v["features"] = json!("cggmp24/spof + cggmp24/hd-wallet (hd_wallet(false): no chain code) + cggmp24-key-refresh/hd-wallet");
    v["rng"] = json!("every dealer and party: rand_hash::HashRng<Sha256, &str> over its seed string");
    v["primes"] = json!(primes[..5].iter().map(|p| json!({ "p": hi(&p[0]), "q": hi(&p[1]), "hat_p": hi(&p[2]), "hat_q": hi(&p[3]) })).collect::<Vec<_>>());
    v["shapes"] = Value::Array(shapes);
    let mut s = serde_json::to_string_pretty(&v).expect("json");
    s.push('\n');
    std::fs::write(out, s).expect("write share_refresh.json");
    eprintln!("wrote {}", out.display());
    eprintln!("refresh-fixtures: OK");
}

// ---------------------------------------------------------------------------------------------
// refresh-reverse

/// Runs crate party `i` alone over the recorded transcript: the messages of every other
/// party addressed to it are fed in transcript order, its own outgoing messages collected.
fn replay(sm: &mut Box<dyn StateMachine<Output = ROut, Msg = RMsg> + '_>, i: u16, log: &[Recorded]) -> (ROut, Vec<(Option<u16>, Value)>) {
    let mut queue: VecDeque<Incoming<RMsg>> = log
        .iter()
        .filter(|r| r.sender != i && (r.to.is_none() || r.to == Some(i)))
        .enumerate()
        .map(|(k, r)| Incoming {
            id: k as u64,
            sender: r.sender,
            msg_type: if r.to.is_none() { MessageType::Broadcast } else { MessageType::P2P },
            msg: parse_msg(r),
        })
        .collect();
    let mut sent = Vec::new();
    loop {
        match sm.proceed() {
            ProceedResult::SendMsg(Outgoing { recipient, msg }) => sent.push((
                match recipient {
                    MessageDestination::AllParties => None,
                    MessageDestination::OneParty(j) => Some(j),
                },
                to_json(&msg),
            )),
            ProceedResult::NeedsOneMoreMessage => {
                let m = queue.pop_front().unwrap_or_else(|| panic!("party {i}: the transcript has no more messages for it"));
                if sm.received_msg(m).is_err() {
                    panic!("party {i}: received_msg refused");
                }
            }
            ProceedResult::Yielded => {}
            ProceedResult::Output(o) => return (o, sent),
            ProceedResult::Error(e) => panic!("party {i}: state machine error: {e:?}"),
        }
    }
}

/// A copy of the transcript with one message changed by `f` (the first that `pick` selects).
fn tampered(log: &[Recorded], pick: impl Fn(&Recorded) -> bool, f: impl Fn(&mut Value)) -> Vec<Recorded> {
    let mut done = false;
    log.iter()
        .map(|r| {
            let mut msg = r.msg.clone();
            if !done && pick(r) {
                f(&mut msg);
                done = true;
            }
            Recorded { seq: r.seq, sender: r.sender, to: r.to, msg }
        })
        .collect()
}

/// Adds 1 to the last hex digit of a hex string (stays valid hex; a scalar stays < q for
/// these values with overwhelming probability, and the oracle asserts the crate's verdict).
fn bump_hex(v: &mut Value) {
    let s = v.as_str().expect("hex string").to_string();
    let mut b = hex::decode(&s).expect("hex");
    let last = b.len() - 1;
    b[last] ^= 1;
    *v = json!(h(b));
}

pub fn cmd_refresh_reverse(primes_path: &Path, dir: &Path) {
    let primes = load_primes(primes_path);
    let mut report = header("refresh-reverse: Zig-produced share refresh runs (modules/threshold_ecdsa share_refresh_test.zig) checked with the crate");
    report["upstream"] = json!({ "crate": UPSTREAM, "rev": REV });
    let mut shape_reps = Vec::new();
    for (si, shape) in SHAPES.iter().enumerate() {
        eprintln!("refresh-reverse {} ...", shape.name);
        let (v, eid, log) = read_run(dir, &format!("zig_refresh_{}.json", shape.name));
        let (n, t) = (shape.n, shape.t);
        assert_eq!(v["n"].as_u64(), Some(u64::from(n)));
        assert_eq!(v["t"].as_u64(), Some(u64::from(t)));
        let dseed = leak(v["dealer_seed_str"].as_str().expect("dealer_seed_str").to_string());
        let dealt = deal(shape.name, n, t, dseed, &primes);
        let old = cores_of(&dealt);
        let sk = reconstruct(&old);
        let pk = old[0].shared_public_key;
        assert_eq!(v["input_shared_public_key"].as_str(), Some(hp(&pk).as_str()), "the Zig dealer dealt another key");
        let seeds: Vec<&'static str> = v["party_seed_strs"].as_array().expect("party_seed_strs").iter().map(|s| leak(s.as_str().unwrap().to_string())).collect();
        assert_eq!(seeds.len(), usize::from(n));
        // every message deserialises into the crate's types
        for r in &log {
            let _ = parse_msg(r);
        }
        // the Zig outputs, as the crate's IncompleteKeyShare (validated on deserialisation)
        let zig_out: Vec<IncompleteKeyShare<E>> = v["outputs"].as_array().expect("outputs").iter().map(|o| de(o, "IncompleteKeyShare")).collect();
        let zig_rid: Vec<String> = v["rids"].as_array().expect("rids").iter().map(|r| r.as_str().unwrap().to_string()).collect();
        assert_eq!(zig_out.len(), usize::from(n));

        // every party's view: the crate replays party i's stream against the Zig peers
        for i in 0..n {
            let mut sm = refresh_sm(eid, &old[usize::from(i)], seeds[usize::from(i)]);
            let (res, sent) = replay(&mut sm, i, &log);
            let o = res.unwrap_or_else(|e| panic!("{} party {i}: the crate refuses the Zig peers: {e:?}", shape.name));
            let mine: Vec<(Option<u16>, Value)> = log.iter().filter(|r| r.sender == i).map(|r| (r.to, r.msg.clone())).collect();
            assert_eq!(sent.len(), mine.len(), "{} party {i}: message count", shape.name);
            for (k, (a, b)) in sent.iter().zip(&mine).enumerate() {
                assert!(a == b, "{} party {i}: message {k} differs from the Zig party's:\n crate {a:?}\n zig   {b:?}", shape.name);
            }
            // the whole IncompleteKeyShare (i, x*, X*, pk, vss setup) as the crate serialises it
            assert_eq!(to_json(&o.share), to_json(&zig_out[usize::from(i)]), "{} party {i}: refreshed key share", shape.name);
            assert_eq!(h(&o.rid), zig_rid[usize::from(i)], "{} party {i}: rid", shape.name);
        }
        assert!(zig_out[0].shared_public_key == pk);
        assert!(reconstruct(&zig_out) == sk, "the Zig refresh changed the secret key");

        // tampered Zig messages: the crate (party 0's view) aborts with the right reason
        let to0 = |kind: &'static str, from: u16| move |r: &Recorded| r.sender == from && (r.to.is_none() || r.to == Some(0)) && variant(r) == kind;
        let mut tamper_reps = Vec::new();
        for (what, log2, want) in [
            ("Round2.decommit of party 1", tampered(&log, to0("Round2", 1), |m| bump_hex(&mut m["Round2"]["decommit"])), "InvalidDecommitment"),
            ("ReliabilityCheck.hash of party 1", tampered(&log, to0("ReliabilityCheck", 1), |m| bump_hex(&mut m["ReliabilityCheck"]["hash"])), "Round1NotReliable"),
            ("Round3Unicast.c from party 1 to 0", tampered(&log, to0("Round3Unicast", 1), |m| bump_hex(&mut m["Round3Unicast"]["c"]["scalar"])), "InvalidMaskedShare"),
            ("Round3Broadcast.sch_proofs[0] of party 1", tampered(&log, to0("Round3Broadcast", 1), |m| bump_hex(&mut m["Round3Broadcast"]["sch_proofs"][0]["scalar"])), "InvalidSchnorrProof"),
        ] {
            let mut sm = refresh_sm(eid, &old[0], seeds[0]);
            let (res, _) = replay(&mut sm, 0, &log2);
            let err = format!("{:?}", res.err().unwrap_or_else(|| panic!("{}: tampered {what} accepted", shape.name)));
            assert!(err.contains(want) && err.contains("faulty_party: 1"), "{}: tampered {what}: {err}", shape.name);
            tamper_reps.push(json!({ "tampered": what, "crate_error": err }));
        }

        // the crate signs with the Zig refreshed shares (aux info unchanged)
        let ks = with_aux(&zig_out, &dealt);
        let seid: &'static [u8] = leak(format!("{CRATE_PREFIX} reverse sign after refresh {}", shape.name)).as_bytes();
        let sig = sign_with(ExecutionId::new(seid), &ks, shape.signers, SEED_SIGN + 0x980 + 0x10 * si as u64);
        sig.verify(&pk, &DataToSign::<S>::digest(MESSAGE)).expect("verify");
        let sig_json = k256_verify(&pk, &sig);
        shape_reps.push(json!({
            "name": shape.name,
            "messages": log.len(),
            "views": format!("crate party i replayed on its HashRng stream against the Zig peers, i = 0..{}: every own message equal to the Zig party's, every Zig message accepted, x*, X*, rid equal", n - 1),
            "secret_key_unchanged": true,
            "tampered": tamper_reps,
            "crate_signing_with_zig_refreshed_shares": { "signers": shape.signers, "signature": sig_json },
        }));
    }
    report["shapes"] = Value::Array(shape_reps);
    write_json(dir, "refresh_reverse_report.json", &report);
    eprintln!("refresh-reverse: OK — every Zig message deserialised into the crate's types, every view replayed by the crate, every check passed");
}
