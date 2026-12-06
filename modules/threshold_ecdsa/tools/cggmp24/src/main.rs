//! Differential oracle for `modules/threshold_ecdsa`: runs the Dfns `cggmp24` crate (0.7.0,
//! MIT OR Apache-2.0) with seeded RNGs and writes deterministic JSON fixtures.
//!
//! Subcommands (see README.md):
//!   primes   <out.json> [n]             4 safe primes (1536 bits) per party, n = 3 (A5: 6)
//!   fixtures <primes.json> <out_dir>    encoding / params / proofs / protocol transcripts
//!   reverse  <zig_run_dir>              Zig-produced runs checked with the crate
//!   shapes   <primes.json> <out_dir>    A5: (n, t) = (2, 2), (5, 3), (6, 4) transcripts (`shapes.rs`)
//!   reverse-shapes <zig_run_dir>        A5: Zig-produced shape runs checked with the crate
//!
//! Built with `--features hd` (the crate's `hd-wallet` feature, a separate binary; `hd.rs`):
//!   hd-fixtures <aux_info.json> <out_dir>       hd keygen + signing with derivation paths
//!   hd-reverse  <zig_run_dir> <aux_info.json>   Zig-produced hd runs checked with the crate
//!   hd-shape    <shapes_dir>                    A5: hd keygen + signing for the (5, 3) shape
//!
//! Every RNG is a `ChaCha20Rng::seed_from_u64(seed)`; seeds are constants below and are
//! recorded in every output file. The protocol driver schedules parties round-robin, so
//! the transcripts are byte-identical run to run.

#![cfg_attr(feature = "hd", allow(dead_code))]

use std::collections::VecDeque;
use std::path::{Path, PathBuf};

use cggmp24::key_share::AuxInfo;
use cggmp24::signing::msg::Msg as SigningMsg;
use cggmp24::suite::{KeygenSecurityLevel, SecurityLevel, SecurityLevel128};
use cggmp24::{DataToSign, ExecutionId, IncompleteKeyShare, KeyShare, PartialSignature};
use generic_ec::{curves::Secp256k1 as E, NonZero, Point, Scalar};
use generic_ec_zkp::schnorr_pok;
use paillier_zk::backend::Integer;
use paillier_zk::fast_paillier::{self, utils::CrtExp, DecryptionKey};
use paillier_zk::{
    dlog_with_el_gamal_commitment as pi_elog, no_small_factor as pi_fac,
    paillier_affine_operation_in_range as pi_aff, paillier_blum_modulus as pi_mod,
    paillier_encryption_in_range as pi_enc, paillier_encryption_in_range_with_el_gamal as pi_enc_elg,
    IntegerExt,
};
use rand_chacha::ChaCha20Rng;
use rand_core::{RngCore, SeedableRng};
use round_based::state_machine::{ProceedResult, StateMachine};
use round_based::{Incoming, MessageDestination, MessageType, Outgoing};
use serde::Serialize;
use serde_json::{json, Value};
use sha2::{Digest, Sha256};

type S = cggmp24::suite::Secp256k1;
type L = SecurityLevel128;

const CRATE: &str = "cggmp24 0.7.0 (cggmp24-keygen 0.7.0, paillier-zk 0.7.0, fast-paillier 0.4.0, generic-ec 0.5.2, generic-ec-zkp 0.5.0, udigest 0.2.4, rand_hash 0.1.1, key-share 0.7.1, round-based 0.4.3), default features + suite-secp256k1, backend-num-bigint";

const N_PARTIES: u16 = 3;
const THRESHOLD: u16 = 2;

// Seeds. Party i uses `BASE + i`.
const SEED_PRIMES: u64 = 0x6367_676d_7024_0000; // + 4*i + k (k = p, q, hat_p, hat_q)
const SEED_AUX: u64 = 0x6367_676d_7024_0100;
const SEED_KEYGEN: u64 = 0x6367_676d_7024_0200;
const SEED_PRESIGN: u64 = 0x6367_676d_7024_0300;
const SEED_SIGN: u64 = 0x6367_676d_7024_0400;
const SEED_PROOF: u64 = 0x6367_676d_7024_0500; // + proof number

const EID_AUX: &[u8] = b"zig-libs threshold_ecdsa cggmp24 oracle: aux info";
const EID_KEYGEN: &[u8] = b"zig-libs threshold_ecdsa cggmp24 oracle: keygen";
const EID_PRESIGN: &[u8] = b"zig-libs threshold_ecdsa cggmp24 oracle: presign";
const EID_SIGN: &[u8] = b"zig-libs threshold_ecdsa cggmp24 oracle: sign";
const EID_PROOFS: &[u8] = b"zig-libs threshold_ecdsa cggmp24 oracle: proofs";
const MESSAGE: &[u8] = b"zig-libs threshold_ecdsa / cggmp24 interop v1";

/// Signers (keygen indices) of the presignature run and of the full signing run.
const PRESIGN_SIGNERS: [u16; 2] = [0, 2];
const SIGN_SIGNERS: [u16; 2] = [1, 2];

// ---------------------------------------------------------------------------------------------
// hex helpers

fn h(b: impl AsRef<[u8]>) -> String {
    hex::encode(b)
}

/// Signed big-endian hex of the magnitude, "-" prefix for negatives; zero is "00"
/// (num-bigint `to_bytes_be(0)` is `[0]`).
fn hi(x: &Integer) -> String {
    let mag = h(x.to_bytes_msf());
    if x.cmp0().is_lt() {
        format!("-{mag}")
    } else {
        mag
    }
}

fn hp(p: &Point<E>) -> String {
    h(p.to_bytes(true))
}

fn hs(s: &Scalar<E>) -> String {
    h(s.to_be_bytes())
}

fn int_from_hex(s: &str) -> Integer {
    Integer::from_str_radix(s, 16).expect("hex integer")
}

fn int_u64(x: u64) -> Integer {
    Integer::from_str_radix(&format!("{x:x}"), 16).expect("u64")
}

fn to_json<T: Serialize>(v: &T) -> Value {
    serde_json::to_value(v).expect("serialize")
}

// ---------------------------------------------------------------------------------------------
// udigest helpers

struct Collect(Vec<u8>);
impl udigest::encoding::Buffer for Collect {
    fn write(&mut self, bytes: &[u8]) {
        self.0.extend_from_slice(bytes)
    }
}

/// Raw udigest encoding of `v` (the bytes fed to the hash).
fn enc<T: udigest::Digestable + ?Sized>(v: &T) -> Vec<u8> {
    let mut c = Collect(Vec::new());
    v.unambiguously_encode(udigest::encoding::EncodeValue::new(&mut c));
    c.0
}

fn enc_case<T: udigest::Digestable + ?Sized>(name: &str, desc: &str, v: &T) -> Value {
    let e = enc(v);
    let digest = udigest::hash::<Sha256>(&v);
    assert_eq!(&Sha256::digest(&e)[..], &digest[..], "{name}");
    json!({ "name": name, "value": desc, "encoding": h(&e), "sha256": h(digest) })
}

fn hash_rng<T: udigest::Digestable>(seed: T) -> rand_hash::HashRng<Sha256, T> {
    rand_hash::HashRng::<Sha256, T>::from_seed(seed)
}

fn rng_bytes<T: udigest::Digestable>(seed: T, n: usize) -> Vec<u8> {
    let mut r = hash_rng(seed);
    let mut out = vec![0u8; n];
    r.fill_bytes(&mut out);
    out
}

/// udigest encoding of a fast-paillier Integer as cggmp24/paillier-zk do it
/// (`utils::encoding::Integer`, `paillier_zk::common::encoding::Integer`):
/// leaf = sign byte (1 = non-negative, 0 = negative) ‖ big-endian magnitude.
struct IntEnc;
impl udigest::DigestAs<Integer> for IntEnc {
    fn digest_as<B: udigest::encoding::Buffer>(x: &Integer, e: udigest::encoding::EncodeValue<B>) {
        e.encode_leaf()
            .chain(if x.cmp0().is_lt() { [0u8] } else { [1u8] })
            .chain(x.to_bytes_msf())
            .finish()
    }
}

/// A leaf with a domain-separation tag (LEAF_CTX).
struct TaggedLeaf(&'static [u8], &'static [u8]);
impl udigest::Digestable for TaggedLeaf {
    fn unambiguously_encode<B: udigest::encoding::Buffer>(
        &self,
        e: udigest::encoding::EncodeValue<B>,
    ) {
        e.encode_leaf().with_tag(self.0).chain(self.1).finish()
    }
}

/// The list `udigest::hash_iter` hashes: a list tagged "udigest.list".
struct HashIterList(Vec<u32>);
impl udigest::Digestable for HashIterList {
    fn unambiguously_encode<B: udigest::encoding::Buffer>(
        &self,
        e: udigest::encoding::EncodeValue<B>,
    ) {
        let mut l = e.encode_list().with_tag(b"udigest.list");
        for x in &self.0 {
            x.unambiguously_encode(l.add_item());
        }
        l.finish()
    }
}

#[derive(udigest::Digestable)]
#[udigest(tag = "example.person")]
struct Person<'a> {
    name: &'a str,
    #[udigest(as_bytes)]
    blob: &'a [u8],
    age: u32,
    tags: Vec<&'a str>,
}

#[derive(udigest::Digestable)]
#[allow(dead_code)]
enum Shape {
    Circle { radius: u8 },
    Unit,
}

// Replicas of the crates' private shared-state / seed structs (same tag, same field order).
// Each one is cross-checked below: a proof taken from a real transcript must verify with a
// challenge derived from the replica.

#[derive(udigest::Digestable)]
#[udigest(tag = "dfns.cggmp24.signing.proof_enc")]
struct ProofEnc<'a> {
    sid: ExecutionId<'a>,
    prover: u16,
    num: u8,
}

#[derive(udigest::Digestable)]
#[udigest(tag = "dfns.cggmp24.signing.proof_psi")]
struct ProofPsi<'a> {
    sid: ExecutionId<'a>,
    prover: u16,
    hat: bool,
}

#[derive(udigest::Digestable)]
#[udigest(tag = "dfns.cggmp24.signing.proof_elog")]
struct ProofElog<'a> {
    sid: ExecutionId<'a>,
    prover: u16,
    prime: bool,
}

#[derive(udigest::Digestable)]
#[udigest(tag = "dfns.cggmp24.aux_gen.proof_prm")]
struct AuxProofPrm<'a> {
    sid: ExecutionId<'a>,
    prover: u16,
}

#[derive(udigest::Digestable)]
#[udigest(tag = "dfns.cggmp24.aux_gen.proof_mod")]
struct AuxProofMod<'a> {
    sid: ExecutionId<'a>,
    #[udigest(as_bytes)]
    rho: &'a [u8],
    prover: u16,
}

#[derive(udigest::Digestable)]
#[udigest(tag = "dfns.cggmp24.aux_gen.proof_fac")]
struct AuxProofFac<'a> {
    sid: ExecutionId<'a>,
    #[udigest(as_bytes)]
    rho: &'a [u8],
    prover: u16,
}

#[derive(udigest::Digestable)]
#[udigest(tag = "dfns.cggmp24.keygen.threshold.schnorr_pok")]
struct SchnorrPok<'a> {
    sid: ExecutionId<'a>,
    prover: u16,
    #[udigest(as_bytes)]
    rid: &'a [u8],
    y: NonZero<Point<E>>,
    h: Point<E>,
}

#[derive(udigest::Digestable)]
#[udigest(tag = "dfns.cggmp24.signing.presig-rerandomization")]
#[allow(non_snake_case)]
struct PresigRerand {
    Gamma: NonZero<Point<E>>,
    message_to_sign: Scalar<E>,
}

#[derive(udigest::Digestable)]
struct PrmSecurity {
    m: usize,
}

#[derive(udigest::Digestable)]
#[udigest(tag = "dfns.ring_pedersen_parameters.seed")]
#[allow(non_snake_case)]
struct PrmSeed<'a, T: udigest::Digestable> {
    shared_state: &'a T,
    security_params: &'a PrmSecurity,
    #[udigest(as = &IntEnc)]
    hat_N: &'a Integer,
    #[udigest(as = &IntEnc)]
    s: &'a Integer,
    #[udigest(as = &IntEnc)]
    t: &'a Integer,
    #[udigest(as = &Vec<IntEnc>)]
    commitment: &'a Vec<Integer>,
}

/// Πprm challenge bits: `HashRng::next_u32()` words (little-endian from the stream), each
/// read from the most significant bit down (replica of cggmp24 zk/ring_pedersen_parameters.rs).
fn prm_bits<T: udigest::Digestable>(seed: T, m: usize) -> Vec<bool> {
    let mut r = hash_rng(seed);
    let mut out = Vec::with_capacity(m);
    while out.len() < m {
        let w = r.next_u32();
        for k in (0..32).rev() {
            if out.len() < m {
                out.push((w >> k) & 1 == 1);
            }
        }
    }
    out
}

fn bits_str(b: &[bool]) -> String {
    b.iter().map(|x| if *x { '1' } else { '0' }).collect()
}

/// Replica of cggmp24 `utils::scalar_to_pm_bignumber`: scalar as integer in (-q/2, q/2].
fn scalar_to_pm(s: &Scalar<E>) -> Integer {
    let q = Integer::curve_order::<E>();
    let x = Integer::from_bytes_msf(&s.to_be_bytes());
    let half_q = (q.clone() - 1) / 2;
    if x <= half_q {
        x
    } else {
        x - q
    }
}

// ---------------------------------------------------------------------------------------------
// deterministic protocol driver (same scheduling as round_based::sim, but every sent message
// is recorded)

struct Recorded {
    seq: usize,
    sender: u16,
    to: Option<u16>,
    msg: Value,
}

fn run_protocol<'a, O, M>(
    mut parties: Vec<Box<dyn StateMachine<Output = O, Msg = M> + 'a>>,
) -> (Vec<O>, Vec<Recorded>)
where
    M: Clone + Serialize + 'static,
{
    let n = parties.len();
    let mut queues: Vec<VecDeque<Incoming<M>>> = (0..n).map(|_| VecDeque::new()).collect();
    let mut wants = vec![false; n];
    let mut outputs: Vec<Option<O>> = (0..n).map(|_| None).collect();
    let mut log = Vec::new();
    let mut next_id = 0u64;
    let mut left = n;
    while left > 0 {
        let mut progressed = false;
        for i in 0..n {
            if outputs[i].is_some() {
                continue;
            }
            loop {
                if wants[i] {
                    match queues[i].pop_front() {
                        Some(m) => {
                            if parties[i].received_msg(m).is_err() {
                                panic!("party {i}: received_msg refused");
                            }
                            wants[i] = false;
                            progressed = true;
                        }
                        None => break,
                    }
                }
                match parties[i].proceed() {
                    ProceedResult::SendMsg(Outgoing { recipient, msg }) => {
                        progressed = true;
                        let sender = i as u16;
                        log.push(Recorded {
                            seq: log.len(),
                            sender,
                            to: match recipient {
                                MessageDestination::AllParties => None,
                                MessageDestination::OneParty(j) => Some(j),
                            },
                            msg: to_json(&msg),
                        });
                        match recipient {
                            MessageDestination::AllParties => {
                                for (j, q) in queues.iter_mut().enumerate() {
                                    if j != i {
                                        q.push_back(Incoming {
                                            id: next_id,
                                            sender,
                                            msg_type: MessageType::Broadcast,
                                            msg: msg.clone(),
                                        });
                                        next_id += 1;
                                    }
                                }
                            }
                            MessageDestination::OneParty(j) => {
                                queues[usize::from(j)].push_back(Incoming {
                                    id: next_id,
                                    sender,
                                    msg_type: MessageType::P2P,
                                    msg,
                                });
                                next_id += 1;
                            }
                        }
                    }
                    ProceedResult::NeedsOneMoreMessage => wants[i] = true,
                    ProceedResult::Yielded => {}
                    ProceedResult::Output(o) => {
                        outputs[i] = Some(o);
                        left -= 1;
                        progressed = true;
                        break;
                    }
                    ProceedResult::Error(e) => panic!("party {i}: state machine error: {e:?}"),
                }
            }
        }
        assert!(progressed || left == 0, "protocol deadlocked");
    }
    (outputs.into_iter().map(|o| o.unwrap()).collect(), log)
}

fn transcript_json(log: &[Recorded]) -> Value {
    Value::Array(
        log.iter()
            .map(|r| {
                json!({
                    "seq": r.seq,
                    "from": r.sender,
                    "to": match r.to { None => json!("all"), Some(j) => json!(j) },
                    "msg": r.msg,
                })
            })
            .collect(),
    )
}

// ---------------------------------------------------------------------------------------------
// output

fn write_json(dir: &Path, name: &str, v: &Value) {
    let path = dir.join(name);
    let mut s = serde_json::to_string_pretty(v).expect("json");
    s.push('\n');
    std::fs::write(&path, s).expect("write fixture");
    eprintln!("wrote {}", path.display());
}

fn header(what: &str) -> Value {
    json!({
        "generator": "modules/threshold_ecdsa/tools/cggmp24 (cggmp24-oracle)",
        "what": what,
        "crate": CRATE,
        "integer_hex": "signed big-endian hex of the magnitude, '-' prefix if negative, zero = \"00\"",
        "point_hex": "SEC1 compressed (33 bytes)",
        "scalar_hex": "32-byte big-endian",
        "serde": "fields named *_serde are serde_json of the crate's own types (Integer = {radix:16,value:hex}, Point = uncompressed SEC1)",
    })
}

// ---------------------------------------------------------------------------------------------
// primes

/// `n` parties (default 3; A5 uses 6). Party i's primes depend only on `SEED_PRIMES + 4i + k`,
/// so parties 0..2 are byte-identical whatever `n` is.
fn cmd_primes(out: &Path, n: u16) {
    let bits = L::RSA_PRIME_BITLEN;
    let handles: Vec<_> = (0..(4 * u64::from(n)))
        .map(|k| {
            std::thread::spawn(move || {
                let mut rng = ChaCha20Rng::seed_from_u64(SEED_PRIMES + k);
                let p = Integer::generate_safe_prime(&mut rng, bits).expect("safe prime");
                eprintln!("prime {k} done");
                p
            })
        })
        .collect();
    let primes: Vec<Integer> = handles.into_iter().map(|t| t.join().unwrap()).collect();
    let parties: Vec<Value> = (0..usize::from(n))
        .map(|i| {
            let p = &primes[4 * i..4 * i + 4];
            json!({ "party": i, "seeds": (0..4).map(|k| format!("{:#x}", SEED_PRIMES + 4 * i as u64 + k)).collect::<Vec<_>>(),
                    "p": hi(&p[0]), "q": hi(&p[1]), "hat_p": hi(&p[2]), "hat_q": hi(&p[3]) })
        })
        .collect();
    let mut v = header("pregenerated safe primes for aux info (fast_paillier::Integer::generate_safe_prime, one ChaCha20Rng per prime)");
    v["bits"] = json!(bits);
    v["parties"] = Value::Array(parties);
    let mut s = serde_json::to_string_pretty(&v).unwrap();
    s.push('\n');
    std::fs::write(out, s).expect("write primes");
}

fn load_primes(path: &Path) -> Vec<[Integer; 4]> {
    let v: Value = serde_json::from_str(&std::fs::read_to_string(path).expect("read primes"))
        .expect("primes json");
    v["parties"]
        .as_array()
        .unwrap()
        .iter()
        .map(|p| {
            ["p", "q", "hat_p", "hat_q"].map(|k| int_from_hex(p[k].as_str().unwrap()))
        })
        .collect()
}

// ---------------------------------------------------------------------------------------------
// (a) encoding layer

fn fixture_encoding() -> Value {
    let g = Point::<E>::generator().to_point();
    let two = Scalar::<E>::from(2u64);
    let eid = ExecutionId::new(b"eid");
    let mut cases = vec![
        enc_case("bytes_empty", "udigest::Bytes(b\"\")", &udigest::Bytes(b"")),
        enc_case("bytes_abc", "udigest::Bytes(b\"abc\")", &udigest::Bytes(b"abc")),
        enc_case("str_abc", "\"abc\" (str)", "abc"),
        enc_case("u8_0", "0u8", &0u8),
        enc_case("u16_0102", "0x0102u16", &0x0102u16),
        enc_case("u64_1", "1u64", &1u64),
        enc_case("usize_128", "128usize", &128usize),
        enc_case("i32_0", "0i32", &0i32),
        enc_case("i32_m5", "-5i32", &-5i32),
        enc_case("i32_p5", "5i32", &5i32),
        enc_case("bool_true", "true", &true),
        enc_case("bool_false", "false", &false),
        enc_case("option_none", "Option::<u8>::None", &Option::<u8>::None),
        enc_case("option_some", "Some(7u8)", &Some(7u8)),
        enc_case("tuple", "(1u8, \"x\")", &(1u8, "x")),
        enc_case("vec_u8", "vec![1u8, 2u8] (a LIST of two leaves, not a byte string)", &vec![1u8, 2u8]),
        enc_case("vec_empty", "Vec::<u8>::new()", &Vec::<u8>::new()),
        enc_case("tagged_leaf", "leaf b\"abc\" with tag b\"tag\"", &TaggedLeaf(b"tag", b"abc")),
        enc_case("enum_struct_variant", "Shape::Circle { radius: 5 }", &Shape::Circle { radius: 5 }),
        enc_case("enum_unit_variant", "Shape::Unit", &Shape::Unit),
        enc_case(
            "struct_tagged",
            "#[udigest(tag=\"example.person\")] Person { name: \"Alice\", blob(as_bytes): [0xde,0xad], age: 30u32, tags: vec![\"a\",\"bc\"] }",
            &Person { name: "Alice", blob: &[0xde, 0xad], age: 30, tags: vec!["a", "bc"] },
        ),
        enc_case("execution_id", "cggmp24::ExecutionId::new(b\"eid\")", &eid),
        enc_case("scalar_2", "Scalar<secp256k1>(2)", &two),
        enc_case("scalar_0", "Scalar<secp256k1>(0)", &Scalar::<E>::zero()),
        enc_case("point_G", "Point<secp256k1> generator", &g),
        enc_case("point_identity", "Point<secp256k1> identity (to_bytes(true) of the identity)", &Point::<E>::zero()),
        enc_case("nonzero_point_2G", "NonZero<Point<secp256k1>>(2G) (tuple struct: field \"0\")", &NonZero::from_point(g * two).unwrap()),
        enc_case("nonzero_scalar_2", "NonZero<Scalar<secp256k1>>(2)", &NonZero::from_scalar(two).unwrap()),
        enc_case("schnorr_commit_G", "generic_ec_zkp::schnorr_pok::Commit(G)", &schnorr_pok::Commit::<E>(g)),
        enc_case("integer_pos", "Integer 0x0102 via IntEnc", &udigest::as_::As::<_, &IntEnc>::new(&int_u64(0x0102))),
        enc_case("integer_neg", "Integer -0x0102 via IntEnc", &udigest::as_::As::<_, &IntEnc>::new(&(Integer::zero() - int_u64(0x0102)))),
        enc_case("integer_zero", "Integer 0 via IntEnc (magnitude bytes = [0x00])", &udigest::as_::As::<_, &IntEnc>::new(&Integer::zero())),
        enc_case(
            "proof_enc_shared_state",
            "signing shared state ProofEnc { sid: ExecutionId(b\"eid\"), prover: 1, num: 0 }",
            &ProofEnc { sid: eid, prover: 1, num: 0 },
        ),
        enc_case(
            "proof_psi_shared_state",
            "signing shared state ProofPsi { sid: ExecutionId(b\"eid\"), prover: 1, hat: true }",
            &ProofPsi { sid: eid, prover: 1, hat: true },
        ),
    ];
    // hash_iter: list tagged "udigest.list"
    let list = HashIterList(vec![1, 2, 3]);
    let it = udigest::hash_iter::<Sha256>([1u32, 2, 3]);
    let e = enc(&list);
    assert_eq!(&Sha256::digest(&e)[..], &it[..]);
    cases.push(json!({ "name": "hash_iter_1_2_3", "value": "udigest::hash_iter([1u32,2,3]) = hash of a list tagged \"udigest.list\"", "encoding": h(&e), "sha256": h(it) }));

    // challenge PRG = rand_hash::HashRng
    let prg_seeds: Vec<(&str, Vec<u8>, Vec<u8>, Vec<u8>)> = vec![
        ("str \"foobar\"", enc("foobar"), enc(&udigest::inline_struct!("dfns.rand_hash" { counter: 0u64, seed: "foobar" })), rng_bytes("foobar", 100)),
        ("ExecutionId(b\"eid\")", enc(&eid), enc(&udigest::inline_struct!("dfns.rand_hash" { counter: 1u64, seed: &eid })), rng_bytes(eid, 100)),
        (
            "ProofEnc { sid: ExecutionId(b\"eid\"), prover: 1, num: 0 }",
            enc(&ProofEnc { sid: eid, prover: 1, num: 0 }),
            enc(&udigest::inline_struct!("dfns.rand_hash" { counter: 0u64, seed: ProofEnc { sid: eid, prover: 1, num: 0 } })),
            rng_bytes(ProofEnc { sid: eid, prover: 1, num: 0 }, 100),
        ),
    ];
    // check block structure: block k = SHA-256(enc(struct "dfns.rand_hash" {counter: k, seed}))
    for (_, _, blk, out) in &prg_seeds[..1] {
        assert_eq!(&Sha256::digest(blk)[..], &out[..32]);
    }
    assert_eq!(&Sha256::digest(&prg_seeds[1].2)[..], &prg_seeds[1].3[32..64]);
    let prg: Vec<Value> = prg_seeds
        .iter()
        .enumerate()
        .map(|(k, (d, seed_enc, blk, out))| {
            json!({ "seed": d, "seed_encoding": h(seed_enc),
                    "block_preimage_counter": if k == 1 { 1 } else { 0 },
                    "block_preimage_encoding": h(blk), "output_100_bytes": h(out) })
        })
        .collect();

    // hash to scalar
    let hts: Vec<Value> = [
        ("str \"foobar\"", Scalar::<E>::from_hash::<Sha256>(&"foobar"), rng_bytes("foobar", 48)),
        ("ExecutionId(b\"eid\")", Scalar::<E>::from_hash::<Sha256>(&eid), rng_bytes(eid, 48)),
        (
            "PresignatureRerandomization { Gamma: 2G, message_to_sign: 7 } (NonZero<Scalar>::from_hash)",
            *NonZero::<Scalar<E>>::from_hash::<Sha256>(&PresigRerand {
                Gamma: NonZero::from_point(g * two).unwrap(),
                message_to_sign: Scalar::from(7u64),
            })
            .as_ref(),
            rng_bytes(
                PresigRerand { Gamma: NonZero::from_point(g * two).unwrap(), message_to_sign: Scalar::from(7u64) },
                48,
            ),
        ),
    ]
    .iter()
    .map(|(d, s, b)| {
        assert_eq!(*s, Scalar::<E>::from_be_bytes_mod_order(b));
        json!({ "seed": d, "rng_first_48_bytes": h(b), "scalar": hs(s) })
    })
    .collect();

    // challenge sampling rules
    let q = Integer::curve_order::<E>();
    let mut samples = Vec::new();
    for (d, seed) in [("str \"challenge-0\"", "challenge-0"), ("str \"challenge-1\"", "challenge-1"), ("str \"challenge-2\"", "challenge-2")] {
        let mut r = hash_rng(seed);
        let e = Integer::from_rng_half_pm(&mut r, &q);
        samples.push(json!({ "rule": "from_rng_half_pm(rng, q) (Πenc, Πenc-elg, Πaff-g challenge)", "seed": d,
                              "rng_first_96_bytes": h(rng_bytes(seed, 96)), "result": hi(&e) }));
    }
    let two_l = Integer::one() << L::ELL;
    for (d, seed) in [("str \"fac-0\"", "fac-0"), ("str \"fac-1\"", "fac-1")] {
        let mut r = hash_rng(seed);
        let e = Integer::from_rng_half_pm(&mut r, &two_l);
        samples.push(json!({ "rule": "from_rng_half_pm(rng, 2^ell) (Πfac challenge)", "seed": d,
                              "rng_first_96_bytes": h(rng_bytes(seed, 96)), "result": hi(&e) }));
    }
    let small_n = int_u64(1_000_003u64 * 1_000_033u64);
    {
        let seed = "mult-group";
        let mut r = hash_rng(seed);
        let ys: Vec<String> = (0..4)
            .map(|_| hi(&Integer::sample_in_mult_group_of(&mut r, &small_n).unwrap()))
            .collect();
        samples.push(json!({ "rule": "sample_in_mult_group_of(rng, n) x4 (Πmod challenge y_i)", "seed": "str \"mult-group\"",
                              "n": hi(&small_n), "rng_first_64_bytes": h(rng_bytes(seed, 64)), "result": ys }));
    }
    {
        let seed = "prm-bits";
        samples.push(json!({ "rule": "Πprm challenge bits: next_u32 words, MSB first, m = 128", "seed": "str \"prm-bits\"",
                              "rng_first_16_bytes": h(rng_bytes(seed, 16)), "result": bits_str(&prm_bits(seed, 128)) }));
    }

    let data_to_sign = DataToSign::<S>::digest(MESSAGE).to_scalar();

    let mut v = header("(a) udigest encodings, challenge PRG (rand_hash::HashRng<Sha256>), hash-to-scalar, sampling rules");
    v["udigest_cases"] = Value::Array(cases);
    v["prg"] = Value::Array(prg);
    v["hash_to_scalar"] = Value::Array(hts);
    v["sampling"] = Value::Array(samples);
    v["curve_order_q"] = json!(hi(&q));
    v["data_to_sign"] = json!({ "message_ascii": String::from_utf8_lossy(MESSAGE), "sha256": h(Sha256::digest(MESSAGE)),
                                "scalar": hs(&data_to_sign), "rule": "DataToSign::digest = Scalar::from_be_bytes_mod_order(SHA-256(msg))" });
    v
}

// ---------------------------------------------------------------------------------------------
// (d) parameters

fn fixture_params() -> Value {
    let (x_bits, y_bits) = cggmp24::suite::max_exponents_size::<L>();
    let mut v = header("(d) default security level of suite::Secp256k1");
    v["suite"] = json!({
        "name": "cggmp24::suite::Secp256k1",
        "curve": "secp256k1 (generic_ec::curves::Secp256k1, CURVE_NAME = \"secp256k1\")",
        "digest": "sha2::Sha256 (suite digest = security-level digest; used for udigest::hash, HashRng, DataToSign::digest)",
        "hd": "hd_wallet::Slip10 when the `hd-wallet` feature is on (off in this harness)",
        "security_level": "SecurityLevel128",
    });
    v["security_level_128"] = json!({
        "kappa_bits": <L as KeygenSecurityLevel>::KAPPA_BITS,
        "kappa_bytes": <L as KeygenSecurityLevel>::KAPPA_BYTES,
        "rsa_prime_bitlen": L::RSA_PRIME_BITLEN,
        "rsa_pubkey_bitlen_min": L::RSA_PUBKEY_BITLEN,
        "paillier_N_accepted_bits": format!("{}..={} (validate_public_paillier_in_range; odd, positive)", L::RSA_PUBKEY_BITLEN, L::RSA_PUBKEY_BITLEN + 1),
        "epsilon": L::EPSILON,
        "ell": L::ELL,
        "ell_prime": L::ELL_PRIME,
        "m": L::M,
        "J_beta_range": format!("2^ell_prime = 2^{} (beta, hat_beta sampled by from_rng_half_pm(rng, J))", L::ELL_PRIME),
        "max_exponents_size": { "x_bits": x_bits, "y_bits": y_bits },
    });
    v["proof_security_params"] = json!({
        "pi_aff_g": { "l_x": L::ELL, "l_y": L::ELL_PRIME, "epsilon": L::EPSILON },
        "pi_enc_elg": { "l": L::ELL, "epsilon": L::EPSILON },
        "pi_fac": { "l": L::ELL, "epsilon": L::EPSILON },
        "pi_prm": { "m": L::M },
        "pi_mod": { "m": L::M },
        "pi_elog": "no parameters",
        "pi_sch": "no parameters",
    });
    v
}

// ---------------------------------------------------------------------------------------------
// (b) proofs

fn tamper(x: &Integer) -> Integer {
    x.clone() + 1
}

struct ProofCtx<'a> {
    eid: ExecutionId<'a>,
    dec0: DecryptionKey,
    n0: Integer,
    p0: Integer,
    q0: Integer,
    enc1: fast_paillier::EncryptionKey,
    aux1: paillier_zk::paillier_encryption_in_range::Aux,
    aux1_json: Value,
}

fn proof_enc(c: &ProofCtx) -> Value {
    let mut rng = ChaCha20Rng::seed_from_u64(SEED_PROOF + 1);
    let k = Scalar::<E>::random(&mut rng);
    let k_int = scalar_to_pm(&k);
    let rho = Integer::sample_in_mult_group_of(&mut rng, c.dec0.n()).unwrap();
    let ct = c.dec0.encrypt_with(&k_int, &rho).unwrap();
    let data = pi_enc::Data { key: &c.dec0, ciphertext: &ct };
    let pdata = pi_enc::PrivateData { plaintext: &k_int, nonce: &rho };
    let sec = pi_enc::SecurityParams { l: L::ELL, epsilon: L::EPSILON, q: Integer::curve_order::<E>() };
    let shared = "zig-libs cggmp24 oracle: standalone pi_enc";
    let pseed = SEED_PROOF + 101;
    let (comm, pc) = pi_enc::interactive::commit(&c.aux1, data, pdata, &sec, &mut ChaCha20Rng::seed_from_u64(pseed)).unwrap();
    let ch = pi_enc::non_interactive::challenge::<Sha256>(&shared, &c.aux1, data, &comm, &sec);
    let proof = pi_enc::interactive::prove(data, pdata, &pc, &ch).unwrap();
    let ni = pi_enc::NiProof { commitment: comm, proof };
    let ni2 = pi_enc::non_interactive::prove::<Sha256>(&shared, &c.aux1, data, pdata, &sec, &mut ChaCha20Rng::seed_from_u64(pseed)).unwrap();
    assert_eq!(to_json(&ni), to_json(&ni2));
    pi_enc::non_interactive::verify::<Sha256>(&shared, &c.aux1, data, &sec, &ni).expect("pi_enc verify");
    let mut bad = ni.clone();
    bad.proof.z1 = tamper(&bad.proof.z1);
    assert!(pi_enc::non_interactive::verify::<Sha256>(&shared, &c.aux1, data, &sec, &bad).is_err());
    json!({
        "proof": "Πenc (paillier_zk::paillier_encryption_in_range) -- NOT used by the cggmp24 0.7.0 protocols (signing uses Πenc-elg); kept as a KAT",
        "challenge_tag": "paillier_zk.encryption_in_range.ni_challenge",
        "seed_field_order": ["security", "shared_state", "aux", "data", "commitment"],
        "shared_state": shared, "shared_state_encoding": h(enc(shared)),
        "security": { "l": L::ELL, "epsilon": L::EPSILON, "q": hi(&sec.q) },
        "aux": c.aux1_json,
        "public": { "N0": hi(&c.n0), "K": hi(&ct) },
        "witness": { "k_pm": hi(&k_int), "rho": hi(&rho) },
        "prover_rng_seed": format!("{pseed:#x}"),
        "private_commitment": { "alpha": hi(&pc.alpha), "mu": hi(&pc.mu), "r": hi(&pc.r), "gamma": hi(&pc.gamma) },
        "commitment": { "s": hi(&ni.commitment.s), "a": hi(&ni.commitment.a), "c": hi(&ni.commitment.c) },
        "challenge": hi(&ch),
        "proof_z": { "z1": hi(&ni.proof.z1), "z2": hi(&ni.proof.z2), "z3": hi(&ni.proof.z3) },
        "verify": true,
        "tampered": { "change": "z1 += 1", "verify": false },
    })
}

#[allow(non_snake_case)]
fn proof_enc_elg(c: &ProofCtx) -> Value {
    let g = Point::<E>::generator().to_point();
    let mut rng = ChaCha20Rng::seed_from_u64(SEED_PROOF + 2);
    let k = Scalar::<E>::random(&mut rng);
    let y = Scalar::<E>::random(&mut rng);
    let a = Scalar::<E>::random(&mut rng);
    let k_int = scalar_to_pm(&k);
    let rho = Integer::sample_in_mult_group_of(&mut rng, c.dec0.n()).unwrap();
    let K = c.dec0.encrypt_with(&k_int, &rho).unwrap();
    let Y = g * y;
    let A1 = g * a;
    let A2 = Y * a + g * k;
    let data = pi_enc_elg::Data { key: &c.dec0, ciphertext: &K, a: &Y, b: &A1, x: &A2 };
    let pdata = pi_enc_elg::PrivateData { plaintext: &k_int, nonce: &rho, b: &a };
    let sec = pi_enc_elg::SecurityParams { l: L::ELL, epsilon: L::EPSILON };
    let shared = ProofEnc { sid: c.eid, prover: 0, num: 0 };
    let pseed = SEED_PROOF + 102;
    let (comm, pc) = pi_enc_elg::interactive::commit(&c.aux1, data, pdata, &sec, &mut ChaCha20Rng::seed_from_u64(pseed)).unwrap();
    let ch = pi_enc_elg::non_interactive::challenge::<E, Sha256>(&shared, &c.aux1, data, &comm, &sec);
    let proof = pi_enc_elg::interactive::prove(data, pdata, &pc, &ch).unwrap();
    let ni = pi_enc_elg::NiProof { commitment: comm, proof };
    let ni2 = pi_enc_elg::non_interactive::prove::<E, Sha256>(&shared, &c.aux1, data, pdata, &sec, &mut ChaCha20Rng::seed_from_u64(pseed)).unwrap();
    assert_eq!(to_json(&ni), to_json(&ni2));
    pi_enc_elg::non_interactive::verify::<E, Sha256>(&shared, &c.aux1, data, &ni, &sec).expect("pi_enc_elg verify");
    let mut bad = ni.clone();
    bad.proof.z1 = tamper(&bad.proof.z1);
    assert!(pi_enc_elg::non_interactive::verify::<E, Sha256>(&shared, &c.aux1, data, &bad, &sec).is_err());
    json!({
        "proof": "Πenc-elg (paillier_zk::paillier_encryption_in_range_with_el_gamal), signing round 1 psi0/psi1",
        "challenge_tag": "paillier_zk.encryption_in_range_with_el_gamal.ni_challenge",
        "seed_field_order": ["shared_state", "aux", "security", "data", "commitment"],
        "shared_state": format!("ProofEnc {{ sid: ExecutionId({:?}), prover: 0, num: 0 }}", String::from_utf8_lossy(EID_PROOFS)),
        "shared_state_encoding": h(enc(&shared)),
        "security": { "l": L::ELL, "epsilon": L::EPSILON },
        "aux": c.aux1_json,
        "public": { "N0": hi(&c.n0), "K": hi(&K), "Y": hp(&Y), "A1": hp(&A1), "A2": hp(&A2) },
        "witness": { "k": hs(&k), "k_pm": hi(&k_int), "rho": hi(&rho), "a": hs(&a), "y": hs(&y) },
        "prover_rng_seed": format!("{pseed:#x}"),
        "private_commitment": { "alpha": hi(&pc.alpha), "mu": hi(&pc.mu), "r": hi(&pc.r), "beta": hs(&pc.beta), "gamma": hi(&pc.gamma) },
        "commitment": { "s": hi(&ni.commitment.s), "t": hi(&ni.commitment.t), "d": hi(&ni.commitment.d), "y": hp(&ni.commitment.y), "z": hp(&ni.commitment.z) },
        "challenge": hi(&ch),
        "proof_z": { "z1": hi(&ni.proof.z1), "z2": hi(&ni.proof.z2), "z3": hi(&ni.proof.z3), "w": hs(&ni.proof.w) },
        "verify": true,
        "tampered": { "change": "z1 += 1", "verify": false },
    })
}

#[allow(non_snake_case)]
fn proof_aff_g(c: &ProofCtx) -> Value {
    // Prover i = 0 (key N0), verifier j = 1 (key N1, ring-Pedersen aux of party 1), as psi_{j,i}.
    let g = Point::<E>::generator().to_point();
    let mut rng = ChaCha20Rng::seed_from_u64(SEED_PROOF + 3);
    let k_j = Scalar::<E>::random(&mut rng);
    let gamma = Scalar::<E>::random(&mut rng);
    let rho_j = Integer::sample_in_mult_group_of(&mut rng, c.enc1.n()).unwrap();
    let K_j = c.enc1.encrypt_with(&scalar_to_pm(&k_j), &rho_j).unwrap();
    let J = Integer::one() << L::ELL_PRIME;
    let beta = Integer::from_rng_half_pm(&mut rng, &J);
    let r = c.dec0.n().random_below_ref(&mut rng).unwrap();
    let s = c.enc1.n().random_below_ref(&mut rng).unwrap();
    let x_int = scalar_to_pm(&gamma);
    let neg_beta = Integer::zero() - &beta;
    let D = {
        let t = c.enc1.omul(&x_int, &K_j).unwrap();
        let e = c.enc1.encrypt_with(&neg_beta, &s).unwrap();
        c.enc1.oadd(&t, &e).unwrap()
    };
    let F = c.dec0.encrypt_with(&neg_beta, &r).unwrap();
    let X = g * gamma;
    let data = pi_aff::Data { key_j: &c.enc1, key_i: &c.dec0, c: &K_j, d: &D, y: &F, x: &X };
    let pdata = pi_aff::PrivateData { x: &x_int, y: &neg_beta, nonce: &s, nonce_y: &r };
    let sec = pi_aff::SecurityParams { l_x: L::ELL, l_y: L::ELL_PRIME, epsilon: L::EPSILON };
    let shared = ProofPsi { sid: c.eid, prover: 0, hat: false };
    let pseed = SEED_PROOF + 103;
    let (comm, pc) = pi_aff::interactive::commit(&c.aux1, data, pdata, &sec, &mut ChaCha20Rng::seed_from_u64(pseed)).unwrap();
    let ch = pi_aff::non_interactive::challenge::<E, Sha256>(&shared, &c.aux1, data, &comm, &sec);
    let proof = pi_aff::interactive::prove(data, pdata, &pc, &ch).unwrap();
    let ni = pi_aff::NiProof { commitment: comm, proof };
    let ni2 = pi_aff::non_interactive::prove::<E, Sha256>(&shared, &c.aux1, data, pdata, &sec, &mut ChaCha20Rng::seed_from_u64(pseed)).unwrap();
    assert_eq!(to_json(&ni), to_json(&ni2));
    pi_aff::non_interactive::verify::<E, Sha256>(&shared, &c.aux1, data, &sec, &ni).expect("pi_aff verify");
    let mut bad = ni.clone();
    bad.proof.z1 = tamper(&bad.proof.z1);
    assert!(pi_aff::non_interactive::verify::<E, Sha256>(&shared, &c.aux1, data, &sec, &bad).is_err());
    json!({
        "proof": "Πaff-g (paillier_zk::paillier_affine_operation_in_range), signing round 2 psi / hat_psi",
        "challenge_tag": "paillier_zk.paillier_affine_operation_in_range.ni_challenge",
        "seed_field_order": ["shared_state", "aux", "security", "data", "commitment"],
        "shared_state": format!("ProofPsi {{ sid: ExecutionId({:?}), prover: 0, hat: false }}", String::from_utf8_lossy(EID_PROOFS)),
        "shared_state_encoding": h(enc(&shared)),
        "security": { "l_x": L::ELL, "l_y": L::ELL_PRIME, "epsilon": L::EPSILON },
        "aux": c.aux1_json,
        "public": { "N_j (key_j, verifier)": hi(c.enc1.n()), "N_i (key_i, prover)": hi(&c.n0), "C = K_j": hi(&K_j), "D": hi(&D), "Y = F": hi(&F), "X": hp(&X) },
        "witness": { "x = gamma_pm": hi(&x_int), "y = -beta": hi(&neg_beta), "nonce = s (mod N_j)": hi(&s), "nonce_y = r (mod N_i)": hi(&r) },
        "prover_rng_seed": format!("{pseed:#x}"),
        "private_commitment": { "alpha": hi(&pc.alpha), "beta": hi(&pc.beta), "r": hi(&pc.r), "r_y": hi(&pc.r_y),
                                "gamma": hi(&pc.gamma), "delta": hi(&pc.delta), "m": hi(&pc.m), "mu": hi(&pc.mu) },
        "commitment": { "a": hi(&ni.commitment.a), "b_x": hp(&ni.commitment.b_x), "b_y": hi(&ni.commitment.b_y), "e": hi(&ni.commitment.e),
                        "s": hi(&ni.commitment.s), "f": hi(&ni.commitment.f), "t": hi(&ni.commitment.t) },
        "challenge": hi(&ch),
        "proof_z": { "z1": hi(&ni.proof.z1), "z2": hi(&ni.proof.z2), "z3": hi(&ni.proof.z3), "z4": hi(&ni.proof.z4), "w": hi(&ni.proof.w), "w_y": hi(&ni.proof.w_y) },
        "verify": true,
        "tampered": { "change": "z1 += 1", "verify": false },
    })
}

#[allow(non_snake_case)]
fn proof_elog(c: &ProofCtx) -> Value {
    let g = Point::<E>::generator().to_point();
    let mut rng = ChaCha20Rng::seed_from_u64(SEED_PROOF + 4);
    let y = Scalar::<E>::random(&mut rng);
    let b = Scalar::<E>::random(&mut rng);
    let gamma = Scalar::<E>::random(&mut rng);
    let Y = g * y;
    let B1 = g * b;
    let B2 = Y * b + g * gamma;
    let Gamma = g * gamma;
    let data = pi_elog::Data { l: &B1, m: &B2, x: &Y, y: &Gamma, h: &g };
    let pdata = pi_elog::PrivateData { y: &gamma, lambda: &b };
    let shared = ProofElog { sid: c.eid, prover: 0, prime: false };
    let pseed = SEED_PROOF + 104;
    let (comm, pc) = pi_elog::interactive::commit(data, &mut ChaCha20Rng::seed_from_u64(pseed)).unwrap();
    let ch = pi_elog::non_interactive::challenge::<E, Sha256>(&shared, data, &comm);
    let proof = pi_elog::interactive::prove(pdata, &pc, &ch).unwrap();
    let ni = pi_elog::NiProof { commitment: comm, proof };
    let ni2 = pi_elog::non_interactive::prove::<E, Sha256>(&shared, data, pdata, &mut ChaCha20Rng::seed_from_u64(pseed)).unwrap();
    assert_eq!(to_json(&ni), to_json(&ni2));
    pi_elog::non_interactive::verify::<E, Sha256>(&shared, data, &ni).expect("pi_elog verify");
    let mut bad = ni.clone();
    bad.proof.z = bad.proof.z + Scalar::one();
    assert!(pi_elog::non_interactive::verify::<E, Sha256>(&shared, data, &bad).is_err());
    json!({
        "proof": "Πelog (paillier_zk::dlog_with_el_gamal_commitment), signing round 2 tilde_psi (h = G) and round 3 psi' (h = Gamma, prime = true)",
        "challenge_tag": "paillier_zk.dlog_with_el_gamal.ni_challenge",
        "seed_field_order": ["shared_state", "data", "commitment"],
        "challenge_rule": "Scalar::random(HashRng): 48 bytes, big-endian, mod q, retry on zero",
        "shared_state": format!("ProofElog {{ sid: ExecutionId({:?}), prover: 0, prime: false }}", String::from_utf8_lossy(EID_PROOFS)),
        "shared_state_encoding": h(enc(&shared)),
        "public": { "L = B1 = b*G": hp(&B1), "M = B2 = b*Y + gamma*G": hp(&B2), "X = Y": hp(&Y), "Y = Gamma = gamma*h": hp(&Gamma), "h": hp(&g) },
        "witness": { "y = gamma": hs(&gamma), "lambda = b": hs(&b) },
        "prover_rng_seed": format!("{pseed:#x}"),
        "private_commitment": { "alpha": hs(&pc.alpha), "m": hs(&pc.m) },
        "commitment": { "a": hp(&ni.commitment.a), "n": hp(&ni.commitment.n), "b": hp(&ni.commitment.b) },
        "challenge": hs(&ch),
        "proof_z": { "z": hs(&ni.proof.z), "u": hs(&ni.proof.u) },
        "verify": true,
        "tampered": { "change": "z += 1", "verify": false },
    })
}

fn proof_mod(c: &ProofCtx) -> Value {
    let crt = CrtExp::build_n(&c.p0, &c.q0).unwrap();
    let data = pi_mod::Data { n: &c.n0 };
    let pdata = pi_mod::PrivateData { p: &c.p0, q: &c.q0, crt: &crt };
    let sec = pi_mod::SecurityParams { m: L::M };
    let rho = [0x5au8; 32];
    let shared = AuxProofMod { sid: c.eid, rho: &rho, prover: 0 };
    let pseed = SEED_PROOF + 105;
    let comm = pi_mod::interactive::commit(data, &mut ChaCha20Rng::seed_from_u64(pseed)).unwrap();
    let ch = pi_mod::non_interactive::challenge::<Sha256>(&sec, &shared, data, &comm).unwrap();
    let proof = pi_mod::interactive::prove(&sec, data, pdata, &comm, &ch).unwrap();
    let ni = pi_mod::NiProof { commitment: comm, proof };
    let ni2 = pi_mod::non_interactive::prove::<Sha256>(&sec, &shared, data, pdata, &mut ChaCha20Rng::seed_from_u64(pseed)).unwrap();
    assert_eq!(to_json(&ni), to_json(&ni2));
    pi_mod::non_interactive::verify::<Sha256>(&sec, &shared, data, &ni).expect("pi_mod verify");
    let mut bad = ni.clone();
    bad.proof.points[0].a = !bad.proof.points[0].a;
    assert!(pi_mod::non_interactive::verify::<Sha256>(&sec, &shared, data, &bad).is_err());
    let ys_cat: Vec<u8> = ch.ys.iter().flat_map(|y| y.to_bytes_msf()).collect();
    json!({
        "proof": "Πmod (paillier_zk::paillier_blum_modulus), aux info round 3 psi_i",
        "challenge_tag": "paillier_zk.blum_modulus.ni_challenge",
        "seed_field_order": ["security", "shared_state", "data", "commitment"],
        "challenge_rule": "m times Integer::sample_in_mult_group_of(HashRng, N)",
        "shared_state": format!("AuxProofMod {{ sid: ExecutionId({:?}), rho: [0x5a; 32], prover: 0 }}", String::from_utf8_lossy(EID_PROOFS)),
        "shared_state_encoding": h(enc(&shared)),
        "security": { "m": L::M },
        "public": { "N": hi(&c.n0) },
        "witness": { "p": hi(&c.p0), "q": hi(&c.q0) },
        "prover_rng_seed": format!("{pseed:#x}"),
        "commitment": { "w": hi(&ni.commitment.w) },
        "challenge_first_4_ys": ch.ys.iter().take(4).map(hi).collect::<Vec<_>>(),
        "challenge_ys_sha256_of_concat_magnitudes": h(Sha256::digest(&ys_cat)),
        "proof_points": ni.proof.points.iter().map(|p| json!({ "x": hi(&p.x), "a": p.a, "b": p.b, "z": hi(&p.z) })).collect::<Vec<_>>(),
        "verify": true,
        "tampered": { "change": "points[0].a flipped", "verify": false },
    })
}

fn proof_fac(c: &ProofCtx) -> Value {
    let n_root = c.n0.sqrt_ref().unwrap();
    let data = pi_fac::Data { n: &c.n0, n_root: &n_root };
    let pdata = pi_fac::PrivateData { p: &c.p0, q: &c.q0 };
    let sec = pi_fac::SecurityParams { l: L::ELL, epsilon: L::EPSILON };
    let rho = [0x5au8; 32];
    let shared = AuxProofFac { sid: c.eid, rho: &rho, prover: 0 };
    let pseed = SEED_PROOF + 106;
    let (comm, pc) = pi_fac::interactive::commit(&c.aux1, data, pdata, &sec, &mut ChaCha20Rng::seed_from_u64(pseed)).unwrap();
    let ch = pi_fac::non_interactive::challenge::<Sha256>(&shared, &c.aux1, data, &comm, &sec);
    let proof = pi_fac::interactive::prove(pdata, &pc, &ch).unwrap();
    let ni = pi_fac::NiProof { commitment: comm, proof };
    let ni2 = pi_fac::non_interactive::prove::<Sha256>(&shared, &c.aux1, data, pdata, &sec, &mut ChaCha20Rng::seed_from_u64(pseed)).unwrap();
    assert_eq!(to_json(&ni), to_json(&ni2));
    pi_fac::non_interactive::verify::<Sha256>(&shared, &c.aux1, data, &sec, &ni).expect("pi_fac verify");
    let mut bad = ni.clone();
    bad.proof.z1 = tamper(&bad.proof.z1);
    assert!(pi_fac::non_interactive::verify::<Sha256>(&shared, &c.aux1, data, &sec, &bad).is_err());
    json!({
        "proof": "Πfac (paillier_zk::no_small_factor), aux info round 3 phi_{i,j}",
        "challenge_tag": "paillier_zk.no_small_factor.ni_challenge",
        "seed_field_order": ["shared_state", "security", "aux", "data", "commitment"],
        "challenge_rule": "from_rng_half_pm(HashRng, 2^ell) (even range: random_below(2^ell + 1) - 2^(ell-1))",
        "shared_state": format!("AuxProofFac {{ sid: ExecutionId({:?}), rho: [0x5a; 32], prover: 0 }}", String::from_utf8_lossy(EID_PROOFS)),
        "shared_state_encoding": h(enc(&shared)),
        "security": { "l": L::ELL, "epsilon": L::EPSILON },
        "aux": c.aux1_json,
        "public": { "N": hi(&c.n0), "sqrt_N (floor)": hi(&n_root) },
        "witness": { "p": hi(&c.p0), "q": hi(&c.q0) },
        "prover_rng_seed": format!("{pseed:#x}"),
        "private_commitment": { "alpha": hi(&pc.alpha), "beta": hi(&pc.beta), "mu": hi(&pc.mu), "nu": hi(&pc.nu), "r": hi(&pc.r), "x": hi(&pc.x), "y": hi(&pc.y) },
        "commitment": { "p": hi(&ni.commitment.p), "q": hi(&ni.commitment.q), "a": hi(&ni.commitment.a), "b": hi(&ni.commitment.b), "t": hi(&ni.commitment.t) },
        "challenge": hi(&ch),
        "proof_z": { "z1": hi(&ni.proof.z1), "z2": hi(&ni.proof.z2), "w1": hi(&ni.proof.w1), "w2": hi(&ni.proof.w2), "v": hi(&ni.proof.v) },
        "verify": true,
        "tampered": { "change": "z1 += 1", "verify": false },
    })
}

#[allow(non_snake_case)]
fn proof_sch(c: &ProofCtx) -> Value {
    let g = Point::<E>::generator().to_point();
    let mut rng = ChaCha20Rng::seed_from_u64(SEED_PROOF + 7);
    let x = NonZero::<Scalar<E>>::random(&mut rng);
    let X = NonZero::from_point(g * x.as_ref()).unwrap();
    let rid = [0xa5u8; 32];
    let pseed = SEED_PROOF + 107;
    let (secret, commit) = schnorr_pok::prover_commits_ephemeral_secret::<E, _>(&mut ChaCha20Rng::seed_from_u64(pseed));
    let shared = SchnorrPok { sid: c.eid, prover: 0, rid: &rid, y: X, h: commit.0 };
    let e = Scalar::<E>::from_hash::<Sha256>(&shared);
    let ch = schnorr_pok::Challenge { nonce: e };
    let proof = schnorr_pok::prove(&secret, &ch, x.as_ref());
    proof.verify(&commit, &ch, &X).expect("pi_sch verify");
    let bad = schnorr_pok::Proof::<E>(proof.0 + Scalar::one());
    assert!(bad.verify(&commit, &ch, &X).is_err());
    json!({
        "proof": "Πsch (generic_ec_zkp::schnorr_pok), threshold keygen round 3; challenge = Scalar::from_hash::<Sha256>(SchnorrPok{..}) computed by cggmp24-keygen",
        "challenge_tag": "dfns.cggmp24.keygen.threshold.schnorr_pok (struct tag of the hashed SchnorrPok)",
        "shared_state": format!("SchnorrPok {{ sid: ExecutionId({:?}), prover: 0, rid: [0xa5; 32], y: X, h: A }}", String::from_utf8_lossy(EID_PROOFS)),
        "challenge_preimage_encoding": h(enc(&shared)),
        "public": { "X": hp(&X) },
        "witness": { "x": hs(x.as_ref()) },
        "prover_rng_seed": format!("{pseed:#x}"),
        "private_commitment": { "r": hs(secret.nonce.as_ref()) },
        "commitment": { "A": hp(&commit.0) },
        "challenge": hs(&e),
        "proof_z": { "z": hs(&proof.0) },
        "verify": true,
        "tampered": { "change": "z += 1", "verify": false },
    })
}

/// Πprm comes from the aux-info transcript (the cggmp24 module is private); verified here with a
/// replica of `derive_challenge` + `verify`. A wrong replica fails with probability 1 - 2^-128.
#[allow(non_snake_case)]
fn prm_check(eid: ExecutionId, prover: u16, hat_N: &Integer, s: &Integer, t: &Integer, commitment: &Vec<Integer>, zs: &[Integer]) -> Result<Vec<bool>, String> {
    let sec = PrmSecurity { m: L::M };
    let shared = AuxProofPrm { sid: eid, prover };
    let bits = prm_bits(PrmSeed { shared_state: &shared, security_params: &sec, hat_N, s, t, commitment }, L::M);
    for ((z, a), e) in zs.iter().zip(commitment).zip(&bits) {
        let lhs = t.pow_mod_ref(z, hat_N).ok_or("powmod")?;
        let rhs = if *e { (s.clone() * a).modulo(hat_N) } else { a.clone() };
        if lhs != rhs {
            return Err("prm equation".into());
        }
    }
    Ok(bits)
}

/// Re-verify the signing proofs of a presign/sign transcript with the replica shared states
/// (ProofEnc, ProofPsi with hat = false, ProofElog). hat_psi needs the Lagrange-weighted public
/// share and is not re-checked here. Returns the number of proofs checked.
#[allow(non_snake_case)]
fn check_signing_transcript(log: &[Recorded], eid: ExecutionId, signers: &[u16], aux: &AuxInfo<L>) -> usize {
    let t = signers.len();
    let pt = |v: &Value| -> Point<E> { serde_json::from_value(v.clone()).expect("point") };
    let mut r1a: Vec<Option<Value>> = vec![None; t];
    for r in log {
        if let Some(m) = r.msg.get("Round1a") {
            r1a[usize::from(r.sender)] = Some(m.clone());
        }
    }
    let r1a: Vec<Value> = r1a.into_iter().map(|x| x.expect("round1a")).collect();
    // Gamma = sum of every signer's Gamma_j (each Round2 p2p copy of a sender carries the same Gamma_j)
    let mut gammas: Vec<Option<Point<E>>> = vec![None; t];
    for r in log {
        if let Some(m) = r.msg.get("Round2") {
            gammas[usize::from(r.sender)] = Some(pt(&m["Gamma"]));
        }
    }
    let gamma_sum = gammas.into_iter().map(|g| g.expect("Gamma_j")).fold(Point::<E>::zero(), |acc, g| acc + g);
    let enc_sec = pi_enc_elg::SecurityParams { l: L::ELL, epsilon: L::EPSILON };
    let aff_sec = pi_aff::SecurityParams { l_x: L::ELL, l_y: L::ELL_PRIME, epsilon: L::EPSILON };
    let mut checked = 0;
    for r in log {
        let j = r.sender;
        let kj = usize::from(signers[usize::from(j)]);
        let n_j = fast_paillier::EncryptionKey::from_n(aux.N[kj].clone());
        let c = &r1a[usize::from(j)];
        if let Some(m) = r.msg.get("Round1b") {
            let i = r.to.unwrap();
            let r_i: paillier_zk::paillier_encryption_in_range::Aux = (&aux.pedersen_params[usize::from(signers[usize::from(i)])]).into();
            for (num, ct, b, x, key) in [(0u8, "K", "A1", "A2", "psi0"), (1u8, "G", "B1", "B2", "psi1")] {
                let proof: pi_enc_elg::NiProof<E> = serde_json::from_value(m[key].clone()).unwrap();
                let ctv = int_field(&c[ct]);
                let (y, bp, xp) = (pt(&c["Y"]), pt(&c[b]), pt(&c[x]));
                pi_enc_elg::non_interactive::verify::<E, Sha256>(
                    &ProofEnc { sid: eid, prover: j, num },
                    &r_i,
                    pi_enc_elg::Data { key: &n_j, ciphertext: &ctv, a: &y, b: &bp, x: &xp },
                    &proof,
                    &enc_sec,
                )
                .expect("replica ProofEnc");
                checked += 1;
            }
        }
        if let Some(m) = r.msg.get("Round2") {
            let i = r.to.unwrap();
            let ki = usize::from(signers[usize::from(i)]);
            let r_i: paillier_zk::paillier_encryption_in_range::Aux = (&aux.pedersen_params[ki]).into();
            let n_i = fast_paillier::EncryptionKey::from_n(aux.N[ki].clone());
            let gamma = pt(&m["Gamma"]);
            let g = Point::<E>::generator().to_point();
            let (b1, b2, y) = (pt(&c["B1"]), pt(&c["B2"]), pt(&c["Y"]));
            let tilde: pi_elog::NiProof<E> = serde_json::from_value(m["tilde_psi"].clone()).unwrap();
            pi_elog::non_interactive::verify::<E, Sha256>(
                &ProofElog { sid: eid, prover: j, prime: false },
                pi_elog::Data { l: &b1, m: &b2, x: &y, y: &gamma, h: &g },
                &tilde,
            )
            .expect("replica ProofElog");
            let psi: pi_aff::NiProof<E> = serde_json::from_value(m["psi_j"].clone()).unwrap();
            let k_i = int_field(&r1a[usize::from(i)]["K"]);
            let (d, f) = (int_field(&m["D"]), int_field(&m["F"]));
            pi_aff::non_interactive::verify::<E, Sha256>(
                &ProofPsi { sid: eid, prover: j, hat: false },
                &r_i,
                pi_aff::Data { key_j: &n_i, key_i: &n_j, c: &k_i, d: &d, y: &f, x: &gamma },
                &aff_sec,
                &psi,
            )
            .expect("replica ProofPsi");
            checked += 2;
        }
        if let Some(m) = r.msg.get("Round3") {
            let delta = pt(&m["Delta"]);
            let (a1, a2, y) = (pt(&c["A1"]), pt(&c["A2"]), pt(&c["Y"]));
            let prime: pi_elog::NiProof<E> = serde_json::from_value(m["psi_prime"].clone()).unwrap();
            pi_elog::non_interactive::verify::<E, Sha256>(
                &ProofElog { sid: eid, prover: j, prime: true },
                pi_elog::Data { l: &a1, m: &a2, x: &y, y: &delta, h: &gamma_sum },
                &prime,
            )
            .expect("replica ProofElog prime");
            checked += 1;
        }
    }
    checked
}

// ---------------------------------------------------------------------------------------------
// fixtures

fn int_field(v: &Value) -> Integer {
    // crate serde: {"radix":16,"value":"..."}
    let r = v["radix"].as_u64().unwrap() as u16;
    Integer::from_str_radix(v["value"].as_str().unwrap(), r).unwrap()
}

#[allow(non_snake_case)]
fn cmd_fixtures(primes_path: &Path, out: &Path) {
    let full = out.join("full");
    std::fs::create_dir_all(&full).expect("mkdir");
    let primes = load_primes(primes_path);
    assert!(primes.len() >= usize::from(N_PARTIES));
    let primes = &primes[..usize::from(N_PARTIES)];

    write_json(out, "encoding.json", &fixture_encoding());
    write_json(out, "params.json", &fixture_params());

    // --- aux info -------------------------------------------------------------------------
    eprintln!("aux info ...");
    let eid_aux = ExecutionId::new(EID_AUX);
    let sms: Vec<Box<dyn StateMachine<Output = Result<AuxInfo<L>, cggmp24::KeyRefreshError>, Msg = cggmp24::key_refresh::msg::Msg<L>>>> = (0..N_PARTIES)
        .map(|i| {
            let pre = cggmp24::PregeneratedPrimes::<L>::try_from(primes[usize::from(i)].clone()).ok().expect("prime sizes");
            let mut rng = ChaCha20Rng::seed_from_u64(SEED_AUX + u64::from(i));
            Box::new(round_based::state_machine::wrap_protocol(move |party| async move {
                cggmp24::aux_info_gen::<L>(eid_aux, i, N_PARTIES, pre).start(&mut rng, party).await
            })) as Box<dyn StateMachine<Output = _, Msg = _>>
        })
        .collect();
    let (aux_out, aux_log) = run_protocol(sms);
    let aux: Vec<AuxInfo<L>> = aux_out.into_iter().map(|r| r.expect("aux info")).collect();

    // Πprm / Πmod / Πfac cross-check against the transcript with replica shared states
    let mut prm_extract = Vec::new();
    for r in &aux_log {
        if let Some(m) = r.msg.get("Round2") {
            let hat_N = int_field(&m["hat_N"]);
            let s = int_field(&m["s"]);
            let t = int_field(&m["t"]);
            let comm: Vec<Integer> = m["params_proof"]["commitment"].as_array().unwrap().iter().map(int_field).collect();
            let zs: Vec<Integer> = m["params_proof"]["zs"].as_array().unwrap().iter().map(int_field).collect();
            let bits = prm_check(eid_aux, r.sender, &hat_N, &s, &t, &comm, &zs).expect("replica Πprm accepts the transcript proof");
            let mut zt = zs.clone();
            zt[0] = tamper(&zt[0]);
            assert!(prm_check(eid_aux, r.sender, &hat_N, &s, &t, &comm, &zt).is_err());
            if r.sender == 0 {
                prm_extract.push(json!({
                    "proof": "Πprm (cggmp24 zk::ring_pedersen_parameters, private module) from the aux-info transcript, party 0 round 2",
                    "challenge_tag": "dfns.ring_pedersen_parameters.seed (struct tag of the HashRng seed)",
                    "seed_field_order": ["shared_state", "security_params", "hat_N", "s", "t", "commitment"],
                    "challenge_rule": "m bits: HashRng next_u32 (4 stream bytes little-endian), bits MSB first",
                    "shared_state": format!("AuxProofPrm {{ sid: ExecutionId({:?}), prover: 0 }} (tag dfns.cggmp24.aux_gen.proof_prm)", String::from_utf8_lossy(EID_AUX)),
                    "shared_state_encoding": h(enc(&AuxProofPrm { sid: eid_aux, prover: 0 })),
                    "security": { "m": L::M },
                    "public": { "hat_N": hi(&hat_N), "s": hi(&s), "t": hi(&t) },
                    "challenge_bits": bits_str(&bits),
                    "commitment_A": comm.iter().map(hi).collect::<Vec<_>>(),
                    "proof_z": zs.iter().map(hi).collect::<Vec<_>>(),
                    "verify": true,
                    "verified_by": "replica derive_challenge + verify in this harness (the crate's own verify accepted it inside aux_info_gen)",
                    "tampered": { "change": "z[0] += 1", "verify": false },
                }));
            }
        }
    }
    // rho = xor of all parties' rho_bytes (Round2)
    let mut rho = vec![0u8; <L as KeygenSecurityLevel>::KAPPA_BYTES];
    for r in &aux_log {
        if let Some(m) = r.msg.get("Round2") {
            let b = hex::decode(m["rho_bytes"].as_str().unwrap()).unwrap();
            rho.iter_mut().zip(&b).for_each(|(a, b)| *a ^= b);
        }
    }
    let mut mod_fac_checked = 0;
    for r in &aux_log {
        if let Some(m) = r.msg.get("Round3") {
            let mod_proof: pi_mod::NiProof = serde_json::from_value(m["mod_proof"].clone()).unwrap();
            let fac_proof: pi_fac::NiProof = serde_json::from_value(m["fac_proof"].clone()).unwrap();
            let j = r.sender;
            let to = r.to.unwrap();
            let n_j = aux[0].N[usize::from(j)].clone();
            pi_mod::non_interactive::verify::<Sha256>(&pi_mod::SecurityParams { m: L::M }, &AuxProofMod { sid: eid_aux, rho: &rho, prover: j }, pi_mod::Data { n: &n_j }, &mod_proof)
                .expect("replica Πmod shared state");
            let verifier_aux: paillier_zk::paillier_encryption_in_range::Aux = (&aux[0].pedersen_params[usize::from(to)]).into();
            let root = n_j.sqrt_ref().unwrap();
            pi_fac::non_interactive::verify::<Sha256>(&AuxProofFac { sid: eid_aux, rho: &rho, prover: j }, &verifier_aux, pi_fac::Data { n: &n_j, n_root: &root },
                &pi_fac::SecurityParams { l: L::ELL, epsilon: L::EPSILON }, &fac_proof)
                .expect("replica Πfac shared state");
            mod_fac_checked += 1;
        }
    }
    assert_eq!(mod_fac_checked, 6);

    let mut aux_json = header("(c) aux info generation, n = 3, SecurityLevel128 (full transcript)");
    aux_json["execution_id"] = json!(String::from_utf8_lossy(EID_AUX));
    aux_json["party_rng_seeds"] = json!((0..N_PARTIES).map(|i| format!("{:#x}", SEED_AUX + u64::from(i))).collect::<Vec<_>>());
    aux_json["primes_file"] = json!("primes.json");
    aux_json["reliable_broadcast_enforced"] = json!(true);
    aux_json["rho_xor"] = json!(h(&rho));
    aux_json["transcript"] = transcript_json(&aux_log);
    aux_json["outputs"] = Value::Array(aux.iter().map(to_json).collect());
    write_json(&full, "aux_info.json", &aux_json);

    // --- keygen ---------------------------------------------------------------------------
    eprintln!("keygen ...");
    let eid_kg = ExecutionId::new(EID_KEYGEN);
    let sms: Vec<Box<dyn StateMachine<Output = Result<IncompleteKeyShare<E>, cggmp24::KeygenError>, Msg = cggmp24::keygen::ThresholdMsg<S>>>> = (0..N_PARTIES)
        .map(|i| {
            let mut rng = ChaCha20Rng::seed_from_u64(SEED_KEYGEN + u64::from(i));
            Box::new(round_based::state_machine::wrap_protocol(move |party| async move {
                cggmp24::keygen::<S>(eid_kg, i, N_PARTIES).set_threshold(THRESHOLD).start(&mut rng, party).await
            })) as Box<dyn StateMachine<Output = _, Msg = _>>
        })
        .collect();
    let (kg_out, kg_log) = run_protocol(sms);
    let incomplete: Vec<IncompleteKeyShare<E>> = kg_out.into_iter().map(|r| r.expect("keygen")).collect();
    let pk = incomplete[0].shared_public_key;
    for s in &incomplete {
        assert_eq!(s.shared_public_key, pk);
    }
    // Πsch cross-check with replica SchnorrPok
    let mut kg_rid = vec![0u8; <L as KeygenSecurityLevel>::KAPPA_BYTES];
    let mut sch_commits = vec![None; N_PARTIES as usize];
    for r in &kg_log {
        if let Some(m) = r.msg.get("Round2Broad") {
            let b = hex::decode(m["rid"].as_str().unwrap()).unwrap();
            kg_rid.iter_mut().zip(&b).for_each(|(a, b)| *a ^= b);
            let c: schnorr_pok::Commit<E> = serde_json::from_value(m["sch_commit"].clone()).unwrap();
            sch_commits[usize::from(r.sender)] = Some(c);
        }
    }
    let mut sch_checked = 0;
    for r in &kg_log {
        if let Some(m) = r.msg.get("Round3") {
            let proof: schnorr_pok::Proof<E> = serde_json::from_value(m["sch_proof"].clone()).unwrap();
            let j = r.sender;
            let commit = sch_commits[usize::from(j)].clone().unwrap();
            let y = incomplete[0].public_shares[usize::from(j)];
            let e = Scalar::<E>::from_hash::<Sha256>(&SchnorrPok { sid: eid_kg, prover: j, rid: &kg_rid, y, h: commit.0 });
            proof.verify(&commit, &schnorr_pok::Challenge { nonce: e }, &y).expect("replica SchnorrPok shared state");
            sch_checked += 1;
        }
    }
    assert_eq!(sch_checked, 3);
    let mut kg_json = header("(c) threshold key generation, n = 3, t = 2, secp256k1 (full transcript)");
    kg_json["execution_id"] = json!(String::from_utf8_lossy(EID_KEYGEN));
    kg_json["party_rng_seeds"] = json!((0..N_PARTIES).map(|i| format!("{:#x}", SEED_KEYGEN + u64::from(i))).collect::<Vec<_>>());
    kg_json["n"] = json!(N_PARTIES);
    kg_json["t"] = json!(THRESHOLD);
    kg_json["reliable_broadcast_enforced"] = json!(true);
    kg_json["hd_wallet"] = json!(false);
    kg_json["rid_xor"] = json!(h(&kg_rid));
    kg_json["shared_public_key"] = json!(hp(&pk));
    kg_json["public_shares"] = json!(incomplete[0].public_shares.iter().map(|p| hp(p)).collect::<Vec<_>>());
    kg_json["transcript"] = transcript_json(&kg_log);
    kg_json["outputs_secret_test_shares"] = Value::Array(incomplete.iter().map(to_json).collect());

    let key_shares: Vec<KeyShare<S>> = incomplete
        .iter()
        .cloned()
        .zip(aux.iter().cloned())
        .map(|(c, a)| KeyShare::<S>::from_parts((c, a)).expect("complete key share"))
        .collect();

    // --- standalone proofs (prover = party 0, verifier = party 1, real aux info) -----------
    eprintln!("proofs ...");
    let a0 = &aux[0];
    let pp1 = &a0.pedersen_params[1];
    let ctx = ProofCtx {
        eid: ExecutionId::new(EID_PROOFS),
        dec0: DecryptionKey::from_primes(a0.p.clone(), a0.q.clone()).unwrap(),
        n0: a0.N[0].clone(),
        p0: a0.p.clone(),
        q0: a0.q.clone(),
        enc1: fast_paillier::EncryptionKey::from_n(a0.N[1].clone()),
        aux1: pp1.into(),
        aux1_json: json!({ "hat_N (party 1)": hi(&pp1.hat_N), "s": hi(&pp1.s), "t": hi(&pp1.t) }),
    };
    assert_eq!(ctx.dec0.n(), &ctx.n0);
    let mut proofs = header("(b) every ZK proof of cggmp24 0.7.0, prove with fixed randomness + verify, plus a tampered copy");
    proofs["execution_id"] = json!(String::from_utf8_lossy(EID_PROOFS));
    proofs["keys"] = json!("prover = party 0 of aux_info (N0 = p*q from primes.json), verifier aux = party 1 ring-Pedersen (hat_N, s, t)");
    proofs["proofs"] = json!({
        "pi_enc_elg": proof_enc_elg(&ctx),
        "pi_aff_g": proof_aff_g(&ctx),
        "pi_elog": proof_elog(&ctx),
        "pi_mod": proof_mod(&ctx),
        "pi_fac": proof_fac(&ctx),
        "pi_prm": prm_extract.pop().unwrap(),
        "pi_sch": proof_sch(&ctx),
        "pi_enc": proof_enc(&ctx),
    });
    write_json(out, "proofs.json", &proofs);

    // --- presignature + partial signatures --------------------------------------------------
    eprintln!("presign ...");
    let eid_ps = ExecutionId::new(EID_PRESIGN);
    type PresigOut = Result<(cggmp24::Presignature<S>, cggmp24::signing::PresignaturePublicData<E>), cggmp24::SigningError>;
    let sms: Vec<Box<dyn StateMachine<Output = PresigOut, Msg = SigningMsg<S>>>> = (0..PRESIGN_SIGNERS.len() as u16)
        .map(|k| {
            let mut rng = ChaCha20Rng::seed_from_u64(SEED_PRESIGN + u64::from(k));
            let share = &key_shares[usize::from(PRESIGN_SIGNERS[usize::from(k)])];
            Box::new(round_based::state_machine::wrap_protocol(move |party| async move {
                cggmp24::signing(eid_ps, k, &PRESIGN_SIGNERS, share).generate_presignature(&mut rng, party).await
            })) as Box<dyn StateMachine<Output = _, Msg = _>>
        })
        .collect();
    let (ps_out, ps_log) = run_protocol(sms);
    let data = DataToSign::<S>::digest(MESSAGE);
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
    let ps_checked = check_signing_transcript(&ps_log, eid_ps, &PRESIGN_SIGNERS, &aux[0]);
    assert_eq!(ps_checked, 4 + 4 + 2);
    let sig_ps = PartialSignature::combine(&partials, &public_data, data).expect("combine");
    sig_ps.verify(&pk, &data).expect("cggmp24 verify (presig)");
    let ps_check = k256_verify(&pk, &sig_ps);
    let mut ps_json = header("(c) presignature generation with signers [0, 2], then partial signatures + combine (full transcript)");
    ps_json["execution_id"] = json!(String::from_utf8_lossy(EID_PRESIGN));
    ps_json["signers_keygen_indices"] = json!(PRESIGN_SIGNERS);
    ps_json["party_rng_seeds"] = json!((0..PRESIGN_SIGNERS.len() as u64).map(|k| format!("{:#x}", SEED_PRESIGN + k)).collect::<Vec<_>>());
    ps_json["reliable_broadcast_enforced"] = json!(true);
    ps_json["transcript"] = transcript_json(&ps_log);
    ps_json["presignature_public_data_serde"] = to_json(&public_data);
    ps_json["message_ascii"] = json!(String::from_utf8_lossy(MESSAGE));
    ps_json["data_to_sign_scalar"] = json!(hs(&data.to_scalar()));
    ps_json["rerandomization_mu"] = json!(mus);
    ps_json["partial_signatures"] = json!(partials.iter().map(|p| hs(&p.sigma)).collect::<Vec<_>>());
    ps_json["signature"] = ps_check.clone();

    // --- full signing -----------------------------------------------------------------------
    eprintln!("sign ...");
    let eid_sg = ExecutionId::new(EID_SIGN);
    let data_ref = &data;
    let sms: Vec<Box<dyn StateMachine<Output = Result<cggmp24::Signature<S>, cggmp24::SigningError>, Msg = SigningMsg<S>>>> = (0..SIGN_SIGNERS.len() as u16)
        .map(|k| {
            let mut rng = ChaCha20Rng::seed_from_u64(SEED_SIGN + u64::from(k));
            let share = &key_shares[usize::from(SIGN_SIGNERS[usize::from(k)])];
            Box::new(round_based::state_machine::wrap_protocol(move |party| async move {
                cggmp24::signing(eid_sg, k, &SIGN_SIGNERS, share).sign(&mut rng, party, data_ref).await
            })) as Box<dyn StateMachine<Output = _, Msg = _>>
        })
        .collect();
    let (sg_out, sg_log) = run_protocol(sms);
    let sigs: Vec<_> = sg_out.into_iter().map(|r| r.expect("sign")).collect();
    assert_eq!(sigs[0], sigs[1]);
    sigs[0].verify(&pk, &data).expect("cggmp24 verify (sign)");
    let sg_check = k256_verify(&pk, &sigs[0]);
    let sg_checked = check_signing_transcript(&sg_log, eid_sg, &SIGN_SIGNERS, &aux[0]);
    assert_eq!(sg_checked, 4 + 4 + 2);
    let mut sg_json = header("(c) full 4-round signing with signers [1, 2] (full transcript)");
    sg_json["execution_id"] = json!(String::from_utf8_lossy(EID_SIGN));
    sg_json["signers_keygen_indices"] = json!(SIGN_SIGNERS);
    sg_json["party_rng_seeds"] = json!((0..SIGN_SIGNERS.len() as u64).map(|k| format!("{:#x}", SEED_SIGN + k)).collect::<Vec<_>>());
    sg_json["reliable_broadcast_enforced"] = json!(true);
    sg_json["message_ascii"] = json!(String::from_utf8_lossy(MESSAGE));
    sg_json["data_to_sign_scalar"] = json!(hs(&data.to_scalar()));
    sg_json["transcript"] = transcript_json(&sg_log);
    sg_json["signature"] = sg_check.clone();

    write_json(&full, "keygen.json", &kg_json);
    write_json(&full, "presign.json", &ps_json);
    write_json(&full, "sign.json", &sg_json);

    // --- compact summary (committed) ---------------------------------------------------------
    let mut sum = header("(c) protocol summary: public outputs + per-message sizes; full transcripts in full/*.json");
    sum["n"] = json!(N_PARTIES);
    sum["t"] = json!(THRESHOLD);
    sum["aux_info"] = json!({
        "execution_id": String::from_utf8_lossy(EID_AUX),
        "N": aux[0].N.iter().map(hi).collect::<Vec<_>>(),
        "ring_pedersen": aux[0].pedersen_params.iter().map(|p| json!({ "hat_N": hi(&p.hat_N), "s": hi(&p.s), "t": hi(&p.t) })).collect::<Vec<_>>(),
        "rho_xor": h(&rho),
        "messages": msg_summary(&aux_log),
        "replica_checks": "Πprm x3 (replica challenge), Πmod x6 + Πfac x6 (replica shared state) verified",
    });
    sum["keygen"] = json!({
        "execution_id": String::from_utf8_lossy(EID_KEYGEN),
        "shared_public_key": hp(&pk),
        "public_shares": incomplete[0].public_shares.iter().map(|p| hp(p)).collect::<Vec<_>>(),
        "secret_test_shares": incomplete.iter().map(|s| hs(s.x.as_ref())).collect::<Vec<_>>(),
        "share_x_coordinates": "i + 1 (vss_setup.I in the key share)",
        "rid_xor": h(&kg_rid),
        "messages": msg_summary(&kg_log),
        "replica_checks": "Πsch x3 (replica SchnorrPok challenge) verified",
    });
    sum["presign"] = json!({
        "execution_id": String::from_utf8_lossy(EID_PRESIGN),
        "signers_keygen_indices": PRESIGN_SIGNERS,
        "Gamma": hp(&public_data.Gamma),
        "rerandomization_mu": mus,
        "partial_signatures": partials.iter().map(|p| hs(&p.sigma)).collect::<Vec<_>>(),
        "signature": ps_check,
        "messages": msg_summary(&ps_log),
        "replica_checks": "Πenc-elg x4 (ProofEnc), Πelog x4 (ProofElog prime=false/true), Πaff-g psi x2 (ProofPsi hat=false) verified; hat_psi not re-checked",
    });
    sum["sign"] = json!({
        "execution_id": String::from_utf8_lossy(EID_SIGN),
        "signers_keygen_indices": SIGN_SIGNERS,
        "signature": sg_check,
        "messages": msg_summary(&sg_log),
        "replica_checks": "Πenc-elg x4 (ProofEnc), Πelog x4 (ProofElog prime=false/true), Πaff-g psi x2 (ProofPsi hat=false) verified; hat_psi not re-checked",
    });
    sum["message_ascii"] = json!(String::from_utf8_lossy(MESSAGE));
    sum["data_to_sign_scalar"] = json!(hs(&data.to_scalar()));
    write_json(out, "protocols.json", &sum);
}

fn msg_summary(log: &[Recorded]) -> Vec<Value> {
    log.iter()
        .map(|r| {
            let kind = r.msg.as_object().and_then(|o| o.keys().next().cloned()).unwrap_or_default();
            let bytes = serde_json::to_vec(&r.msg).unwrap();
            json!({ "seq": r.seq, "from": r.sender, "to": match r.to { None => json!("all"), Some(j) => json!(j) },
                    "round": kind, "serde_json_bytes": bytes.len(), "serde_json_sha256": h(Sha256::digest(&bytes)) })
        })
        .collect()
}

fn k256_verify(pk: &NonZero<Point<E>>, sig: &cggmp24::Signature<S>) -> Value {
    use k256::ecdsa::signature::hazmat::PrehashVerifier;
    let mut raw = [0u8; 64];
    sig.write_to_slice(&mut raw);
    let norm = sig.normalize_s();
    let mut nraw = [0u8; 64];
    norm.write_to_slice(&mut nraw);
    let vk = k256::ecdsa::VerifyingKey::from_sec1_bytes(&pk.to_bytes(true)).expect("vk");
    let ksig = k256::ecdsa::Signature::from_slice(&nraw).expect("sig");
    vk.verify_prehash(&Sha256::digest(MESSAGE), &ksig).expect("k256 verify");
    json!({ "r": h(&raw[..32]), "s": h(&raw[32..]), "s_was_high": raw != nraw, "s_normalized": h(&nraw[32..]),
            "k256_verify_prehash_sha256": true })
}

// ---------------------------------------------------------------------------------------------
// reverse: Zig-produced runs (src/cggmp24/zig_run_test.zig, CGGMP24_ZIG_TRANSCRIPT=<dir>)
// checked with the crate

#[derive(udigest::Digestable)]
#[udigest(tag = "dfns.cggmp24.aux_gen.hash_commitment")]
#[udigest(bound = "")]
struct AuxHashCom<'a> {
    sid: ExecutionId<'a>,
    prover: u16,
    decommitment: &'a cggmp24::key_refresh::msg::MsgRound2<L>,
}

#[derive(udigest::Digestable)]
#[udigest(tag = "dfns.cggmp24.aux_gen.echo_round")]
#[udigest(bound = "")]
struct AuxEcho<'a> {
    sid: ExecutionId<'a>,
    commitment: &'a cggmp24::key_refresh::msg::MsgRound1<L>,
}

#[derive(udigest::Digestable)]
#[udigest(tag = "dfns.cggmp24.keygen.threshold.hash_commitment")]
#[udigest(bound = "")]
struct KgHashCom<'a> {
    sid: ExecutionId<'a>,
    party_index: u16,
    decommitment: &'a cggmp24_keygen::msg::threshold::MsgRound2Broad<S>,
}

#[derive(udigest::Digestable)]
#[udigest(tag = "dfns.cggmp24.keygen.threshold.echo_round")]
#[udigest(bound = "")]
struct KgEcho<'a> {
    sid: ExecutionId<'a>,
    commitment: &'a cggmp24_keygen::msg::threshold::MsgRound1<S>,
}

#[derive(udigest::Digestable)]
#[udigest(tag = "dfns.cggmp24.signing.echo_round")]
#[udigest(bound = "")]
struct SignEcho<'a> {
    sid: ExecutionId<'a>,
    ciphertexts: &'a cggmp24::signing::msg::MsgRound1a<S>,
}

/// Deserialises a Zig-written value into the crate's own type (serde = the wire format).
fn de<T: serde::de::DeserializeOwned>(v: &Value, what: &str) -> T {
    serde_json::from_value(v.clone()).unwrap_or_else(|e| panic!("{what}: the crate refuses the Zig-written value: {e}"))
}

fn read_run(dir: &Path, name: &str) -> (Value, ExecutionId<'static>, Vec<Recorded>) {
    let path = dir.join(name);
    let v: Value = serde_json::from_slice(&std::fs::read(&path).unwrap_or_else(|e| panic!("{}: {e}", path.display()))).expect("json");
    let eid_bytes: &'static [u8] = Box::leak(v["execution_id"].as_str().expect("execution_id").as_bytes().to_vec().into_boxed_slice());
    let log = v["transcript"]
        .as_array()
        .expect("transcript")
        .iter()
        .map(|r| Recorded {
            seq: r["seq"].as_u64().unwrap() as usize,
            sender: r["from"].as_u64().unwrap() as u16,
            to: r["to"].as_u64().map(|x| x as u16),
            msg: r["msg"].clone(),
        })
        .collect();
    (v, ExecutionId::new(eid_bytes), log)
}

fn variant(r: &Recorded) -> &str {
    r.msg.as_object().and_then(|o| o.keys().next()).map(String::as_str).unwrap_or("")
}

#[allow(non_snake_case)]
fn reverse_aux(dir: &Path) -> (Vec<AuxInfo<L>>, Value) {
    reverse_aux_file(dir, "zig_aux_info.json", N_PARTIES)
}

/// `reverse_aux` for any file and party count `n` (A5 shapes; the crate's own shape
/// transcripts are self-checked with it too).
#[allow(non_snake_case)]
fn reverse_aux_file(dir: &Path, name: &str, n: u16) -> (Vec<AuxInfo<L>>, Value) {
    use cggmp24::key_refresh::msg::Msg;
    let (v, eid, log) = read_run(dir, name);
    let n = usize::from(n);
    let mut r1 = vec![None; n];
    let mut r2 = vec![None; n];
    let mut r2_json = vec![Value::Null; n];
    let mut echoes = vec![None; n];
    for r in &log {
        let j = usize::from(r.sender);
        match de::<Msg<L>>(&r.msg, "aux info message") {
            Msg::Round1(m) => r1[j] = Some(m),
            Msg::Round2(m) => {
                r2[j] = Some(m);
                r2_json[j] = r.msg["Round2"].clone();
            }
            Msg::Round3(_) => {}
            Msg::ReliabilityCheck(h) => echoes[j] = Some(h),
        }
    }
    let r1: Vec<_> = r1.into_iter().map(|x| x.expect("Round1 of every party")).collect();
    let r2: Vec<_> = r2.into_iter().map(|x| x.expect("Round2 of every party")).collect();
    // reliable broadcast (aux_only.rs:251-286)
    let echo = udigest::hash_iter::<Sha256>(r1.iter().map(|commitment| AuxEcho { sid: eid, commitment }));
    for e in &echoes {
        assert_eq!(e.as_ref().expect("echo of every party").0, echo, "echo hash");
    }
    // hash commitments (aux_only.rs:309-321)
    for j in 0..n {
        let c = udigest::hash::<Sha256>(&AuxHashCom { sid: eid, prover: j as u16, decommitment: &r2[j] });
        assert_eq!(c, r1[j].commitment, "aux HashCom of party {j}");
    }
    // Πprm (replica challenge, as in cmd_fixtures) and a tampered copy
    for (j, m) in r2_json.iter().enumerate() {
        let comm: Vec<Integer> = m["params_proof"]["commitment"].as_array().unwrap().iter().map(int_field).collect();
        let zs: Vec<Integer> = m["params_proof"]["zs"].as_array().unwrap().iter().map(int_field).collect();
        prm_check(eid, j as u16, &r2[j].hat_N, &r2[j].s, &r2[j].t, &comm, &zs).expect("Πprm of a Zig party");
        let mut zt = zs.clone();
        zt[0] = tamper(&zt[0]);
        assert!(prm_check(eid, j as u16, &r2[j].hat_N, &r2[j].s, &r2[j].t, &comm, &zt).is_err());
    }
    let mut rho = vec![0u8; <L as KeygenSecurityLevel>::KAPPA_BYTES];
    for m in &r2_json {
        let b = hex::decode(m["rho_bytes"].as_str().unwrap()).unwrap();
        rho.iter_mut().zip(&b).for_each(|(a, b)| *a ^= b);
    }
    // outputs: AuxInfo deserialisation validates (key-share Valid<DirtyAuxInfo>)
    let aux: Vec<AuxInfo<L>> = v["outputs"].as_array().unwrap().iter().map(|o| de(o, "AuxInfo output")).collect();
    assert_eq!(aux.len(), n, "one AuxInfo per party");
    for (i, a) in aux.iter().enumerate() {
        assert_eq!(a.p.clone() * a.q.clone(), a.N[i], "p·q = N_i");
        for j in 0..n {
            assert_eq!(a.N[j], r2[j].N);
            let pp = &a.pedersen_params[j];
            assert!(pp.hat_N == r2[j].hat_N && pp.s == r2[j].s && pp.t == r2[j].t);
        }
    }
    // Πmod, Πfac under the recipient's ring-Pedersen parameters
    let mut mod_fac = 0;
    for r in log.iter().filter(|r| variant(r) == "Round3") {
        let m = &r.msg["Round3"];
        let (j, to) = (r.sender, r.to.expect("Round3 is p2p"));
        let mod_proof: pi_mod::NiProof = de(&m["mod_proof"], "Πmod");
        let fac_proof: pi_fac::NiProof = de(&m["fac_proof"], "Πfac");
        let n_j = r2[usize::from(j)].N.clone();
        pi_mod::non_interactive::verify::<Sha256>(&pi_mod::SecurityParams { m: L::M }, &AuxProofMod { sid: eid, rho: &rho, prover: j }, pi_mod::Data { n: &n_j }, &mod_proof)
            .expect("Πmod of a Zig party");
        let verifier_aux: paillier_zk::paillier_encryption_in_range::Aux = (&aux[0].pedersen_params[usize::from(to)]).into();
        let root = n_j.sqrt_ref().unwrap();
        pi_fac::non_interactive::verify::<Sha256>(&AuxProofFac { sid: eid, rho: &rho, prover: j }, &verifier_aux, pi_fac::Data { n: &n_j, n_root: &root },
            &pi_fac::SecurityParams { l: L::ELL, epsilon: L::EPSILON }, &fac_proof)
            .expect("Πfac of a Zig party");
        mod_fac += 1;
    }
    assert_eq!(mod_fac, n * (n - 1));
    let report = json!({
        "messages_deserialized": log.len(),
        "echo_hash": "hash_iter(Echo{sid, commitment}) equal in every ReliabilityCheck",
        "hash_commitments": n,
        "pi_prm": n, "pi_prm_tampered_rejected": n,
        "pi_mod": mod_fac, "pi_fac": mod_fac,
        "outputs": "AuxInfo<SecurityLevel128> deserialised + validated, N_j / (hat_N, s, t) equal to the decommitments, p·q = N_i",
    });
    (aux, report)
}

fn horner(coefs: &[Point<E>], x: &Scalar<E>) -> Point<E> {
    coefs.iter().rev().fold(Point::<E>::zero(), |acc, c| acc * x + c)
}

#[allow(non_snake_case)]
fn reverse_keygen(dir: &Path) -> (Vec<IncompleteKeyShare<E>>, Value) {
    reverse_keygen_file(dir, "zig_keygen.json")
}

#[allow(non_snake_case)]
fn reverse_keygen_file(dir: &Path, name: &str) -> (Vec<IncompleteKeyShare<E>>, Value) {
    reverse_keygen_nt(dir, name, N_PARTIES, THRESHOLD)
}

/// `reverse_keygen_file` for any (n, t) (A5 shapes).
#[allow(non_snake_case)]
fn reverse_keygen_nt(dir: &Path, name: &str, n: u16, t: u16) -> (Vec<IncompleteKeyShare<E>>, Value) {
    use cggmp24_keygen::msg::threshold::Msg;
    let (v, eid, log) = read_run(dir, name);
    let n = usize::from(n);
    let mut r1 = vec![None; n];
    let mut bro = vec![None; n];
    let mut echoes = vec![None; n];
    let mut unis = Vec::new();
    let mut r3 = vec![None; n];
    for r in &log {
        let j = usize::from(r.sender);
        match de::<Msg<S>>(&r.msg, "keygen message") {
            Msg::Round1(m) => r1[j] = Some(m),
            Msg::Round2Broad(m) => bro[j] = Some(m),
            Msg::Round2Uni(m) => unis.push((j, usize::from(r.to.expect("p2p")), m)),
            Msg::Round3(m) => r3[j] = Some(m),
            Msg::ReliabilityCheck(h) => echoes[j] = Some(h),
        }
    }
    let r1: Vec<_> = r1.into_iter().map(|x| x.expect("Round1")).collect();
    let bro: Vec<_> = bro.into_iter().map(|x| x.expect("Round2Broad")).collect();
    let r3: Vec<_> = r3.into_iter().map(|x| x.expect("Round3")).collect();
    let echo = udigest::hash_iter::<Sha256>(r1.iter().map(|commitment| KgEcho { sid: eid, commitment }));
    for e in &echoes {
        assert_eq!(e.as_ref().expect("echo").0, echo, "keygen echo hash");
    }
    for j in 0..n {
        let c = udigest::hash::<Sha256>(&KgHashCom { sid: eid, party_index: j as u16, decommitment: &bro[j] });
        assert_eq!(c, r1[j].commitment, "keygen HashCom of party {j}");
    }
    // F_j (from the JSON: Polynomial serialises as its coefficient list), Feldman (threshold.rs:330-350);
    // indexed by sender (the crate's own runs do not send round 2 in party order)
    let mut fs: Vec<Vec<Point<E>>> = vec![Vec::new(); n];
    for r in log.iter().filter(|r| variant(r) == "Round2Broad") {
        fs[usize::from(r.sender)] = de(&r.msg["Round2Broad"]["F"], "F");
    }
    for f in &fs {
        assert_eq!(f.len(), usize::from(t), "deg F = t − 1");
    }
    let x_of = |i: usize| Scalar::<E>::from(i as u64 + 1);
    for (j, i, m) in &unis {
        assert_eq!(Point::<E>::generator() * &m.sigma, horner(&fs[*j], &x_of(*i)), "Feldman σ_{j}{i}");
    }
    assert_eq!(unis.len(), n * (n - 1));
    let pk = fs.iter().fold(Point::<E>::zero(), |acc, f| acc + f[0]);
    let ys: Vec<Point<E>> = (0..n).map(|i| fs.iter().fold(Point::<E>::zero(), |acc, f| acc + horner(f, &x_of(i)))).collect();
    // Πsch with the replica challenge
    let mut rid = vec![0u8; <L as KeygenSecurityLevel>::KAPPA_BYTES];
    for b in &bro {
        rid.iter_mut().zip(b.rid.as_ref()).for_each(|(a, b)| *a ^= b);
    }
    for j in 0..n {
        let y = NonZero::from_point(ys[j]).expect("public share ≠ 0");
        let commit = bro[j].sch_commit.clone();
        let e = Scalar::<E>::from_hash::<Sha256>(&SchnorrPok { sid: eid, prover: j as u16, rid: &rid, y, h: commit.0 });
        r3[j].sch_proof.verify(&commit, &schnorr_pok::Challenge { nonce: e }, &y).expect("Πsch of a Zig party");
    }
    let shares: Vec<IncompleteKeyShare<E>> = v["outputs_secret_test_shares"].as_array().unwrap().iter().map(|o| de(o, "IncompleteKeyShare output")).collect();
    assert_eq!(shares.len(), n, "one key share per party");
    for (i, s) in shares.iter().enumerate() {
        assert_eq!(s.i as usize, i, "key share index");
        assert_eq!(s.vss_setup.as_ref().expect("threshold key").min_signers, t, "min_signers = t");
        assert_eq!(s.shared_public_key.into_inner(), pk, "shared public key = Σ F_j(0)");
        for (a, b) in s.public_shares.iter().zip(&ys) {
            assert_eq!(a.into_inner(), *b, "public shares = Σ_j F_j(i + 1)");
        }
    }
    let report = json!({
        "messages_deserialized": log.len(),
        "echo_hash": "equal in every ReliabilityCheck",
        "hash_commitments": n,
        "feldman_shares": unis.len(),
        "pi_sch": n,
        "shared_public_key": hp(&pk),
        "outputs": "IncompleteKeyShare<Secp256k1> deserialised + validated, public key and shares equal to the transcript's Σ F_j",
    });
    (shares, report)
}

#[allow(non_snake_case)]
/// `pk` is the key the signature must verify under; `shift` the hd-wallet additive shift
/// (zero without a derivation path), added to signer 0's X_0 as `signing_t_out_of_n` does
/// (`signing.rs:746-758`).
fn reverse_signing(dir: &Path, name: &str, signers: &[u16], aux: &AuxInfo<L>, pk: &NonZero<Point<E>>, public_shares: &[NonZero<Point<E>>], shift: &Scalar<E>) -> Value {
    use cggmp24::signing::msg::Msg;
    let (v, eid, log) = read_run(dir, name);
    let t = signers.len();
    let mut r1a = vec![None; t];
    let mut echoes = vec![None; t];
    let mut deltas = vec![Scalar::<E>::zero(); t];
    let mut big_deltas = vec![Point::<E>::zero(); t];
    let mut gammas = vec![Point::<E>::zero(); t];
    let mut sigmas = vec![None; t];
    for r in &log {
        let j = usize::from(r.sender);
        match de::<Msg<S>>(&r.msg, "signing message") {
            Msg::Round1a(m) => r1a[j] = Some(m),
            Msg::Round1b(_) => {}
            Msg::Round2(m) => gammas[j] = m.Gamma,
            Msg::Round3(m) => {
                deltas[j] = m.delta;
                big_deltas[j] = m.Delta;
            }
            Msg::Round4(m) => sigmas[j] = Some(m.partial_sig),
            Msg::ReliabilityCheck(h) => echoes[j] = Some(h),
        }
    }
    let r1a: Vec<_> = r1a.into_iter().map(|x| x.expect("Round1a")).collect();
    let echo = udigest::hash_iter::<Sha256>(r1a.iter().map(|ciphertexts| SignEcho { sid: eid, ciphertexts }));
    for e in &echoes {
        assert_eq!(e.as_ref().expect("echo").0, echo, "signing echo hash");
    }
    // Πenc-elg ×2 per pair, Πelog ψ̃ and Πaff-g ψ per Round2, Πelog ψ′ per Round3
    let checked = check_signing_transcript(&log, eid, signers, aux);
    assert_eq!(checked, 4 * t * (t - 1) + t);
    // Πaff-g ψ̂ with X_j = λ_j · X_{S_j} (signing.rs:723-735, 1295-1313)
    let I: Vec<Scalar<E>> = signers.iter().map(|s| Scalar::from(u64::from(*s) + 1)).collect();
    let aff_sec = pi_aff::SecurityParams { l_x: L::ELL, l_y: L::ELL_PRIME, epsilon: L::EPSILON };
    let mut hat = 0;
    for r in log.iter().filter(|r| variant(r) == "Round2") {
        let m = &r.msg["Round2"];
        let (j, i) = (usize::from(r.sender), usize::from(r.to.expect("p2p")));
        let (kj, ki) = (usize::from(signers[j]), usize::from(signers[i]));
        let lambda = generic_ec_zkp::polynomial::lagrange_coefficient_at_zero(j, &I).expect("λ_j");
        let X_j = public_shares[kj].into_inner() * lambda + if j == 0 { Point::<E>::generator() * shift } else { Point::<E>::zero() };
        let r_i: paillier_zk::paillier_encryption_in_range::Aux = (&aux.pedersen_params[ki]).into();
        let n_i = fast_paillier::EncryptionKey::from_n(aux.N[ki].clone());
        let n_j = fast_paillier::EncryptionKey::from_n(aux.N[kj].clone());
        let proof: pi_aff::NiProof<E> = de(&m["hat_psi_j"], "ψ̂");
        let (hd, hf) = (int_field(&m["hat_D"]), int_field(&m["hat_F"]));
        pi_aff::non_interactive::verify::<E, Sha256>(
            &ProofPsi { sid: eid, prover: j as u16, hat: true },
            &r_i,
            pi_aff::Data { key_j: &n_i, key_i: &n_j, c: &r1a[i].K, d: &hd, y: &hf, x: &X_j },
            &aff_sec,
            &proof,
        )
        .expect("Πaff-g ψ̂ of a Zig signer");
        hat += 1;
    }
    assert_eq!(hat, t * (t - 1));
    // δ·G = Σ Δ_j (signing.rs:1382-1395), Γ = Σ Γ_j
    let delta = deltas.iter().fold(Scalar::<E>::zero(), |a, d| a + d);
    let sum_delta = big_deltas.iter().fold(Point::<E>::zero(), |a, d| a + d);
    assert_eq!(Point::<E>::generator() * delta, sum_delta, "δ·G = Σ Δ_j");
    let gamma = gammas.iter().fold(Point::<E>::zero(), |a, g| a + g);
    let data = DataToSign::<S>::digest(MESSAGE);
    assert_eq!(hs(&data.to_scalar()), v["data_to_sign_scalar"].as_str().unwrap());
    let sc = |h: &Value| json!({ "curve": "secp256k1", "scalar": h });
    let zig_sig: cggmp24::Signature<S> = de(&json!({ "r": sc(&v["signature"]["r"]), "s": sc(&v["signature"]["s"]) }), "signature");
    let mut report = json!({
        "messages_deserialized": log.len(),
        "echo_hash": "equal in every ReliabilityCheck",
        "pi_enc_elg": 2 * t * (t - 1), "pi_elog_tilde": t * (t - 1), "pi_aff_psi": t * (t - 1), "pi_aff_hat_psi": hat, "pi_elog_prime": t,
        "delta_check": "δ·G = Σ Δ_j",
    });
    // the presignature public data: Γ = Σ Γ_j from the transcript; combine (signing.rs:1609-1640)
    // checks every σ_j·μΓ = m·Δ̃_j + r·S̃_j and returns the normalised signature. (The crate's
    // own full-signing fixtures, re-checked by `hd-fixtures`, have no public data: then only
    // the signature is checked.)
    if v.get("presignature_public_data_serde").is_none() {
        zig_sig.verify(pk, &data).expect("cggmp24 verify of the signature");
        report["signature"] = k256_verify(pk, &zig_sig);
        return report;
    }
    let public: cggmp24::signing::PresignaturePublicData<E> = de(&v["presignature_public_data_serde"], "PresignaturePublicData");
    assert_eq!(public.Gamma.into_inner(), gamma, "Γ = Σ Γ_j");
    let partials: Vec<PartialSignature<S>> = match v.get("partial_signatures") {
        // presigning: the partial signatures issued from the Zig presignatures
        Some(ps) => ps.as_array().unwrap().iter().map(|h| de(&json!({ "sigma": sc(h) }), "partial signature")).collect(),
        // full signing: the Round4 messages
        None => sigmas.into_iter().map(|x| x.expect("Round4")).collect(),
    };
    let sig = PartialSignature::combine(&partials, &public, data).expect("crate combine of the Zig partial signatures");
    assert_eq!(sig, zig_sig, "crate combine = the Zig signature");
    report["combine"] = json!(if v.get("partial_signatures").is_some() {
        "PartialSignature::combine(Zig partial signatures, Zig PresignaturePublicData with Γ = Σ Γ_j) = the Zig signature"
    } else {
        "PartialSignature::combine(Round4 partial signatures, Zig PresignaturePublicData with Γ = Σ Γ_j) = the Zig signature"
    });
    zig_sig.verify(pk, &data).expect("cggmp24 verify of the Zig signature");
    report["signature"] = k256_verify(pk, &zig_sig);
    report
}

fn cmd_reverse(dir: &Path) {
    eprintln!("reverse: aux info ...");
    let (aux, aux_rep) = reverse_aux(dir);
    eprintln!("reverse: keygen ...");
    let (incomplete, kg_rep) = reverse_keygen(dir);
    let pk = incomplete[0].shared_public_key;
    let public_shares = incomplete[0].public_shares.clone();
    let key_shares: Vec<KeyShare<S>> = incomplete
        .iter()
        .cloned()
        .zip(aux.iter().cloned())
        .map(|(c, a)| KeyShare::<S>::from_parts((c, a)).expect("crate KeyShare from the Zig keygen + aux outputs"))
        .collect();
    eprintln!("reverse: presign ...");
    let ps_rep = reverse_signing(dir, "zig_presign.json", &PRESIGN_SIGNERS, &aux[0], &pk, &public_shares, &Scalar::zero());
    eprintln!("reverse: sign ...");
    let sg_rep = reverse_signing(dir, "zig_sign.json", &SIGN_SIGNERS, &aux[0], &pk, &public_shares, &Scalar::zero());
    // the crate signs with the Zig-generated key shares
    eprintln!("reverse: crate signing with the Zig key shares ...");
    let eid = ExecutionId::new(b"zig-libs threshold_ecdsa cggmp24 oracle: reverse sign");
    let data = DataToSign::<S>::digest(MESSAGE);
    let data_ref = &data;
    let sms: Vec<Box<dyn StateMachine<Output = Result<cggmp24::Signature<S>, cggmp24::SigningError>, Msg = SigningMsg<S>>>> = (0..SIGN_SIGNERS.len() as u16)
        .map(|k| {
            let mut rng = ChaCha20Rng::seed_from_u64(SEED_SIGN + 0x80 + u64::from(k));
            let share = &key_shares[usize::from(SIGN_SIGNERS[usize::from(k)])];
            Box::new(round_based::state_machine::wrap_protocol(move |party| async move {
                cggmp24::signing(eid, k, &SIGN_SIGNERS, share).sign(&mut rng, party, data_ref).await
            })) as Box<dyn StateMachine<Output = _, Msg = _>>
        })
        .collect();
    let (out, _) = run_protocol(sms);
    let sig = out.into_iter().next().unwrap().expect("crate signing with the Zig key shares");
    sig.verify(&pk, &data).expect("verify");
    let crate_sig = k256_verify(&pk, &sig);
    let mut report = header("reverse: Zig-produced runs (zig_run_test.zig) checked with the crate");
    report["aux_info"] = aux_rep;
    report["keygen"] = kg_rep;
    report["key_share"] = json!("KeyShare::from_parts((Zig IncompleteKeyShare, Zig AuxInfo)) accepted for all 3 parties");
    report["presign"] = ps_rep;
    report["sign"] = sg_rep;
    report["crate_signing_with_zig_key_shares"] = json!({ "signers": SIGN_SIGNERS, "signature": crate_sig });
    write_json(dir, "reverse_report.json", &report);
    eprintln!("reverse: OK — every Zig message deserialised into the crate's types and every check passed");
}

#[cfg(not(feature = "hd"))]
fn main() {
    let args: Vec<String> = std::env::args().collect();
    match args.get(1).map(String::as_str) {
        Some("primes") if args.len() == 3 => cmd_primes(&PathBuf::from(&args[2]), N_PARTIES),
        Some("primes") if args.len() == 4 => cmd_primes(&PathBuf::from(&args[2]), args[3].parse().expect("party count")),
        Some("fixtures") if args.len() == 4 => cmd_fixtures(&PathBuf::from(&args[2]), &PathBuf::from(&args[3])),
        Some("reverse") if args.len() == 3 => cmd_reverse(&PathBuf::from(&args[2])),
        Some("data-to-sign") if args.len() == 3 => data_to_sign::cmd_data_to_sign(&PathBuf::from(&args[2])),
        Some("shapes") if args.len() == 4 => shapes::cmd_shapes(&PathBuf::from(&args[2]), &PathBuf::from(&args[3])),
        Some("reverse-shapes") if args.len() == 3 => shapes::cmd_reverse_shapes(&PathBuf::from(&args[2])),
        _ => {
            eprintln!("usage: cggmp24-oracle primes <out.json> [n] | fixtures <primes.json> <out_dir> | reverse <zig_run_dir>");
            eprintln!("       | shapes <primes.json> <out_dir> | reverse-shapes <zig_run_dir>");
            eprintln!("(the hd-wallet modes need the `--features hd` build, see README.md)");
            std::process::exit(2);
        }
    }
}

// The `hd` build turns on the crate's `hd-wallet` feature, which changes keygen's Round2Broad
// (an extra `chain_code` field in its udigest encoding) even with `hd_wallet(false)`. Its
// binary runs only the hd modes; the P0/P3 modes above stay in the default build.
#[cfg(feature = "hd")]
mod hd;
mod data_to_sign;
// The `spof` build (the crate's `spof` feature; implies `hd`): trusted dealer and key
// reconstruction, src/spof.rs.
#[cfg(feature = "spof")]
mod spof;
// P-B: threshold share refresh with the pinned upstream WIP crate cggmp24-key-refresh
// (`--features refresh`, implies `spof`), src/refresh.rs.
#[cfg(feature = "refresh")]
mod refresh;

// A5: shapes beyond n = 3, t = 2 (both builds; `hd-shape` only in the hd build).
mod shapes;

#[cfg(feature = "hd")]
fn main() {
    let args: Vec<String> = std::env::args().collect();
    match args.get(1).map(String::as_str) {
        Some("hd-fixtures") if args.len() == 4 => hd::cmd_hd_fixtures(&PathBuf::from(&args[2]), &PathBuf::from(&args[3])),
        Some("hd-reverse") if args.len() == 4 => hd::cmd_hd_reverse(&PathBuf::from(&args[2]), &PathBuf::from(&args[3])),
        #[cfg(feature = "spof")]
        Some("spof-fixtures") if args.len() == 4 => spof::cmd_spof_fixtures(&PathBuf::from(&args[2]), &PathBuf::from(&args[3])),
        Some("hd-shape") if args.len() == 3 => shapes::cmd_hd_shape(&PathBuf::from(&args[2])),
        #[cfg(feature = "refresh")]
        Some("refresh-fixtures") if args.len() == 4 => refresh::cmd_refresh_fixtures(&PathBuf::from(&args[2]), &PathBuf::from(&args[3])),
        #[cfg(feature = "refresh")]
        Some("refresh-reverse") if args.len() == 4 => refresh::cmd_refresh_reverse(&PathBuf::from(&args[2]), &PathBuf::from(&args[3])),
        _ => {
            eprintln!("usage (hd build): cggmp24-oracle hd-fixtures <aux_info.json> <out_dir> | hd-reverse <zig_run_dir> <aux_info.json>");
            eprintln!("       | hd-shape <shapes_dir>");
            eprintln!("       | refresh-fixtures <primes.json> <out.json> | refresh-reverse <primes.json> <zig_run_dir>   (--features refresh)");
            eprintln!("(primes / fixtures / reverse need the default build, see README.md)");
            std::process::exit(2);
        }
    }
}
