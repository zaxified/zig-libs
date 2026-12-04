// SPDX-License-Identifier: MIT
//
// The foreign side of `modules/opaque/tools/bench.zig`: facebook/opaque-ke 4.0.1,
// ristretto255-SHA512 / 3DH, Identity KSF. Interface (benchkit): `opaque_bench
// <work dir> <workload>` prints `name \t ns/op \t count` on stdout and a banner
// on stderr; workloads `register`, `login`, `login_server`.
//
// STATUS: DRAFT, NEVER COMPILED (written offline, the crate was not in the registry
// when this was written). opaque-ke's API moves between majors: check every call
// against the 4.0.1 documentation before the first build. The `count` of each
// workload must equal ours (288 / 480 / 320 wire bytes); a mismatch makes the Zig
// driver refuse the run.

use opaque_ke::{
    ksf::Identity, CipherSuite, ClientLogin, ClientLoginFinishParameters, ClientRegistration,
    ClientRegistrationFinishParameters, Ristretto255, ServerLogin, ServerLoginParameters,
    ServerRegistration, ServerSetup, TripleDh,
};
use rand::rngs::OsRng;
use std::time::Instant;

struct Cs;
impl CipherSuite for Cs {
    type OprfCs = Ristretto255;
    type KeyExchange = TripleDh<Ristretto255, sha2::Sha512>;
    type Ksf = Identity;
}

const PASSWORD: &[u8] = b"correct horse b";
const USER: &[u8] = b"bench-user";

fn register(setup: &ServerSetup<Cs>) -> usize {
    let mut rng = OsRng;
    let start = ClientRegistration::<Cs>::start(&mut rng, PASSWORD).unwrap();
    let req = start.message.serialize().len();
    let server = ServerRegistration::<Cs>::start(setup, start.message, USER).unwrap();
    let resp = server.message.serialize().len();
    let fin = start
        .state
        .finish(&mut rng, PASSWORD, server.message, ClientRegistrationFinishParameters::default())
        .unwrap();
    let record = ServerRegistration::<Cs>::finish(fin.message).serialize().len();
    req + resp + record
}

fn login(setup: &ServerSetup<Cs>, record: &ServerRegistration<Cs>) -> usize {
    let mut rng = OsRng;
    let c1 = ClientLogin::<Cs>::start(&mut rng, PASSWORD).unwrap();
    let ke1 = c1.message.serialize().len();
    let s1 = ServerLogin::start(&mut rng, setup, Some(record.clone()), c1.message, USER, ServerLoginParameters::default()).unwrap();
    let ke2 = s1.message.serialize().len();
    let c2 = c1
        .state
        .finish(&mut rng, PASSWORD, s1.message, ClientLoginFinishParameters::default())
        .unwrap();
    let ke3 = c2.message.serialize().len();
    s1.state.finish(c2.message, ServerLoginParameters::default()).unwrap();
    ke1 + ke2 + ke3
}

fn login_server(setup: &ServerSetup<Cs>, record: &ServerRegistration<Cs>, ke1: &opaque_ke::CredentialRequest<Cs>) -> usize {
    let mut rng = OsRng;
    let s1 = ServerLogin::start(&mut rng, setup, Some(record.clone()), ke1.clone(), USER, ServerLoginParameters::default()).unwrap();
    s1.message.serialize().len()
}

fn time_it(mut f: impl FnMut() -> usize) -> (f64, usize) {
    let mut n: u64 = 1;
    loop {
        let t = Instant::now();
        for _ in 0..n {
            std::hint::black_box(f());
        }
        if t.elapsed().as_nanos() > 100_000_000 {
            break;
        }
        n *= 2;
    }
    let mut best = f64::MAX;
    let mut count = 0;
    for _ in 0..5 {
        let t = Instant::now();
        for _ in 0..n {
            count = std::hint::black_box(f());
        }
        best = best.min(t.elapsed().as_nanos() as f64 / n as f64);
    }
    (best, count)
}

fn main() {
    let args: Vec<String> = std::env::args().collect();
    let name = args.get(2).expect("usage: opaque_bench <work dir> <workload>");
    let mut rng = OsRng;
    let setup = ServerSetup::<Cs>::new(&mut rng);
    eprintln!("opaque-ke 4.0.1, ristretto255-SHA512 / 3DH, Identity KSF");

    // A registered record and a real KE1 for the server-side workload.
    let start = ClientRegistration::<Cs>::start(&mut rng, PASSWORD).unwrap();
    let server = ServerRegistration::<Cs>::start(&setup, start.message, USER).unwrap();
    let fin = start
        .state
        .finish(&mut rng, PASSWORD, server.message, ClientRegistrationFinishParameters::default())
        .unwrap();
    let record = ServerRegistration::<Cs>::finish(fin.message);
    let ke1 = ClientLogin::<Cs>::start(&mut rng, PASSWORD).unwrap().message;

    let (ns, count) = match name.as_str() {
        "register" => time_it(|| register(&setup)),
        "login" => time_it(|| login(&setup, &record)),
        "login_server" => time_it(|| login_server(&setup, &record, &ke1)),
        other => panic!("unknown workload {other}"),
    };
    println!("{name}\t{ns:.1}\t{count}");
}
