//! `spof-fixtures <primes.json> <out.json>` (the `--features spof` build, which also turns on
//! `hd`): the crate's `spof` code paths — `trusted_dealer::builder` (key import) and
//! `key_share::reconstruct_secret_key` (key export) — written straight into the Zig test
//! data (`src/cggmp24/testdata/spof.json`, see README.md § "Trusted dealer").
//!
//! Every dealer runs on `rand_hash::HashRng<Sha256, &str>` seeded with the case's string,
//! so the Zig dealer, given the same stream (`hashrng.HashRng` over the same seed), must
//! draw the same values in the same order and produce the same shares and aux info.

use super::*;
use cggmp24::PregeneratedPrimes;
use generic_ec::SecretScalar;

struct Case {
    name: &'static str,
    seed: &'static str,
    n: u16,
    t: u16,
    import_key: bool,
    hd: bool,
    /// `generate_shares` with primes.json (n must be 3) vs `generate_core_shares`.
    with_aux: bool,
}

const CASES: [Case; 4] = [
    Case { name: "import t2 n3 aux", seed: "zig-libs cggmp24 trusted dealer: import t2 n3 aux", n: 3, t: 2, import_key: true, hd: false, with_aux: true },
    Case { name: "random t3 n3 aux hd", seed: "zig-libs cggmp24 trusted dealer: random t3 n3 aux hd", n: 3, t: 3, import_key: false, hd: true, with_aux: true },
    Case { name: "random t3 n5 core", seed: "zig-libs cggmp24 trusted dealer: random t3 n5 core", n: 5, t: 3, import_key: false, hd: false, with_aux: false },
    Case { name: "import t2 n4 core hd", seed: "zig-libs cggmp24 trusted dealer: import t2 n4 core hd", n: 4, t: 2, import_key: true, hd: true, with_aux: false },
];

/// The imported key: SHA-256 of a fixed string, reduced mod q.
fn import_key() -> Scalar<E> {
    Scalar::from_be_bytes_mod_order(Sha256::digest(b"zig-libs threshold_ecdsa cggmp24 oracle: imported secret key"))
}

fn core_json(c: &IncompleteKeyShare<E>) -> Value {
    json!({
        "i": c.i,
        "x": hs(c.x.as_ref()),
        "chain_code": c.chain_code.map(|cc| h(cc)),
    })
}

fn reconstruct<T: AsRef<IncompleteKeyShare<E>>>(shares: &[T]) -> Value {
    match cggmp24::key_share::reconstruct_secret_key(shares) {
        Ok(sk) => json!({ "secret_key": hs(sk.as_ref()) }),
        Err(e) => json!({ "error": format!("{e:?}") }),
    }
}

pub fn cmd_spof_fixtures(primes_path: &Path, out: &Path) {
    // primes.json holds 6 parties since A5; the dealer cases use parties 0..2 (unchanged)
    let primes = load_primes(primes_path);
    assert!(primes.len() >= 3, "primes.json: at least 3 parties");
    let primes = &primes[..3];
    let sk = import_key();
    let mut cases = Vec::new();
    let mut all_cores: Vec<Vec<IncompleteKeyShare<E>>> = Vec::new();
    for c in &CASES {
        let mut rng = hash_rng(c.seed);
        let mut b = cggmp24::trusted_dealer::builder::<S>(c.n).set_threshold(Some(c.t)).hd_wallet(c.hd);
        if c.import_key {
            b = b.set_shared_secret_key(NonZero::from_secret_scalar(SecretScalar::new(&mut sk.clone())).expect("non-zero key"));
        }
        let (cores, aux): (Vec<IncompleteKeyShare<E>>, Option<Vec<KeyShare<S>>>) = if c.with_aux {
            assert_eq!(c.n, 3);
            let pre: Vec<PregeneratedPrimes<L>> = primes.iter().map(|p| PregeneratedPrimes::try_from(p.clone()).expect("primes size")).collect();
            let ks: Vec<KeyShare<S>> = b.set_pregenerated_primes(pre).generate_shares(&mut rng).expect("trusted dealer");
            let cores = ks.iter().map(|k| AsRef::<IncompleteKeyShare<E>>::as_ref(k).clone()).collect();
            (cores, Some(ks))
        } else {
            (b.generate_core_shares(&mut rng).expect("trusted dealer"), None)
        };
        // the dealt key: reconstructed from every share, and equal to the imported one
        let all = cggmp24::key_share::reconstruct_secret_key(&cores).expect("reconstruct from all");
        if c.import_key {
            assert_eq!(all.as_ref(), &sk);
        }
        let pk = cores[0].shared_public_key;
        assert_eq!(Point::generator() * all.as_ref(), *pk);
        let mut v = json!({
            "name": c.name,
            "rng_seed_str": c.seed,
            "n": c.n,
            "t": c.t,
            "hd_wallet": c.hd,
            "shared_secret_key": if c.import_key { json!(hs(&sk)) } else { Value::Null },
            "with_aux": c.with_aux,
            "secret_key": hs(all.as_ref()),
            "shared_public_key": hp(&pk),
            "public_shares": cores[0].public_shares.iter().map(|p| hp(p)).collect::<Vec<_>>(),
            "shares": cores.iter().map(|k| core_json(k)).collect::<Vec<_>>(),
            "bytes_drawn_note": "HashRng stream: sk (48 B, when not imported), t-1 coefficients (48 B each), chain code (32 B, hd), then per party sample_in_mult_group_of(N^) and random_below(phi/4) (with aux)",
        });
        if let Some(ks) = aux {
            let aux: Vec<&cggmp24::key_share::DirtyAuxInfo<L>> = ks.iter().map(|k| &k.aux).collect();
            for a in &aux[1..] {
                assert_eq!(a.N, aux[0].N);
                for (x, y) in a.pedersen_params.iter().zip(&aux[0].pedersen_params) {
                    assert!(x.hat_N == y.hat_N && x.s == y.s && x.t == y.t);
                }
            }
            for (i, a) in aux.iter().enumerate() {
                assert!(a.p.clone() * a.q.clone() == a.N[i]);
            }
            v["aux"] = json!({
                "N": aux[0].N.iter().map(hi).collect::<Vec<_>>(),
                "pedersen": aux[0].pedersen_params.iter().map(|p| json!({ "hat_N": hi(&p.hat_N), "s": hi(&p.s), "t": hi(&p.t) })).collect::<Vec<_>>(),
            });
        }
        cases.push(v);
        all_cores.push(cores);
    }

    // reconstruct_secret_key: subsets, order, too few, duplicates, mixed keys
    let a = &all_cores[0];
    let b = &all_cores[1];
    let c5 = &all_cores[2];
    let rec = |case: usize, idx: &[usize]| -> Value {
        let set: Vec<&IncompleteKeyShare<E>> = idx.iter().map(|&k| &all_cores[case][k]).collect();
        let mut v = reconstruct(&set);
        v["case"] = json!(CASES[case].name);
        v["indices"] = json!(idx);
        v
    };
    let mut recs = vec![rec(0, &[0, 1]), rec(0, &[2, 0]), rec(0, &[1, 2]), rec(0, &[0, 1, 2]), rec(0, &[1]), rec(0, &[]), rec(0, &[0, 0]), rec(2, &[4, 0, 2]), rec(2, &[0, 1, 2, 3, 4]), rec(2, &[3, 1])];
    // shares of two different keys
    let mut mixed = reconstruct(&[&a[0], &b[1]]);
    mixed["case"] = json!("mixed: import t2 n3 aux [0] + random t3 n3 aux hd [1]");
    recs.push(mixed);
    assert!(recs[0].get("secret_key").is_some() && c5.len() == 5);

    let mut v = header("trusted dealer (key import) and reconstruct_secret_key (key export): the crate's `spof` feature, with `hd-wallet`");
    v["features"] = json!("cggmp24/spof + cggmp24/hd-wallet");
    v["rng"] = json!("rand_hash::HashRng<Sha256, &str> seeded with rng_seed_str (fill_bytes = the PRG byte stream)");
    v["primes"] = json!(primes.iter().map(|p| json!({ "p": hi(&p[0]), "q": hi(&p[1]), "hat_p": hi(&p[2]), "hat_q": hi(&p[3]) })).collect::<Vec<_>>());
    v["cases"] = Value::Array(cases);
    v["reconstruct"] = Value::Array(recs);
    let mut s = serde_json::to_string_pretty(&v).expect("json");
    s.push('\n');
    std::fs::write(out, s).expect("write spof.json");
    eprintln!("wrote {}", out.display());
}
