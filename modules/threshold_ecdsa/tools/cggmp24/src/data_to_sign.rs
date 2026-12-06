//! `data-to-sign <out.json>` (default build): KATs for the crate's `DataToSign` hashing
//! (cggmp24/src/signing.rs:46-79), written straight into the Zig test data
//! (`src/cggmp24/testdata/data_to_sign.json`, see README.md § "DataToSign").
//!
//! For each message: `DataToSign::digest(message)` and `DataToSign::from_digest` of a
//! SHA-256 state fed in chunks of 1, 7 and 64 bytes (asserted equal to `digest` before
//! anything is written), plus the plain SHA-256 so a reader can see the reduction mod q.

use super::*;

fn messages() -> Vec<(&'static str, Vec<u8>)> {
    vec![
        ("empty", Vec::new()),
        ("abc", b"abc".to_vec()),
        ("interop message", MESSAGE.to_vec()),
        ("64 zero bytes", vec![0u8; 64]),
        ("200 bytes 0xff", vec![0xffu8; 200]),
        ("1000 bytes i*7 mod 256", (0..1000u32).map(|i| (i * 7 % 256) as u8).collect()),
    ]
}

pub fn cmd_data_to_sign(out: &Path) {
    let cases: Vec<Value> = messages()
        .into_iter()
        .map(|(name, m)| {
            let d = DataToSign::<S>::digest(&m).to_scalar();
            for chunk in [1usize, 7, 64] {
                let mut st = Sha256::new();
                for c in m.chunks(chunk) {
                    st.update(c);
                }
                assert_eq!(DataToSign::<S>::from_digest(st).to_scalar(), d, "{name}: from_digest in chunks of {chunk}");
            }
            json!({ "name": name, "message_hex": h(&m), "sha256": h(Sha256::digest(&m)), "scalar": hs(&d) })
        })
        .collect();
    let mut v = header("DataToSign::digest / from_digest (SHA-256 of the message, big-endian, reduced mod q)");
    v["from_digest_chunks_checked"] = json!([1, 7, 64]);
    v["cases"] = Value::Array(cases);
    let mut s = serde_json::to_string_pretty(&v).expect("json");
    s.push('\n');
    std::fs::write(out, s).expect("write data_to_sign.json");
    eprintln!("wrote {}", out.display());
}
