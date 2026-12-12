// SPDX-License-Identifier: MIT

//! Reads the cases of `gen_cases.py` (one JSON object a line) and answers each
//! with what vodozemac / matrix-sdk-qrcode make of it.

use std::io::BufRead;

use matrix_sdk_qrcode::QrVerificationData;
use serde_json::{json, Map, Value};
use sha2::{Digest, Sha256};
use vodozemac::{sas::Sas, Curve25519PublicKey};

fn text<'a>(v: &'a Value, name: &str) -> &'a str {
    v[name].as_str().unwrap()
}

/// vodozemac plays the other device against the fixed key `our_public`.
fn sas(case: &Value) -> Value {
    let ours = Curve25519PublicKey::from_base64(text(case, "our_public")).unwrap();
    let sas = Sas::new();
    let their_public = sas.public_key().to_base64();
    let sas = sas.diffie_hellman(ours).unwrap();
    let (s, a) = (&case["starter"], &case["accepter"]);
    let (su, sd, au, ad) = (text(s, "user"), text(s, "device"), text(a, "user"), text(a, "device"));
    let flow = text(case, "flow");
    let we_start = case["we_are"] == "starter";
    let our_public = text(case, "our_public");
    let (sk, ak) =
        if we_start { (our_public, their_public.as_str()) } else { (their_public.as_str(), our_public) };
    let bytes = sas.bytes(&format!("MATRIX_KEY_VERIFICATION_SAS|{su}|{sd}|{sk}|{au}|{ad}|{ak}|{flow}"));
    let (d0, d1, d2) = bytes.decimals();

    // The MAC content each side sends for `keys`, and the list MAC.
    let content = |from_starter: bool| {
        let parties = if from_starter { format!("{su}{sd}{au}{ad}") } else { format!("{au}{ad}{su}{sd}") };
        let info = format!("MATRIX_KEY_VERIFICATION_MAC{parties}{flow}");
        let mut mac = Map::new();
        for key in case["keys"].as_array().unwrap() {
            let id = text(key, "id");
            mac.insert(id.into(), sas.calculate_mac(text(key, "public"), &format!("{info}{id}")).to_base64().into());
        }
        let mut ids: Vec<&str> = mac.keys().map(|k| k.as_str()).collect();
        ids.sort_unstable();
        let keys = sas.calculate_mac(&ids.join(","), &format!("{info}KEY_IDS")).to_base64();
        json!({ "mac": mac, "keys": keys })
    };

    // serde_json's default map is sorted and its text minimal: canonical for these contents
    // (`matrix-json` is checked against ruma's own canonical JSON).
    let start = &case["start"];
    let commitment = Sha256::new().chain_update(&their_public).chain_update(start.to_string()).finalize();
    json!({
        "their_public": their_public,
        "bytes": hex::encode(bytes.as_bytes()),
        "emoji": bytes.emoji_indices(),
        "decimal": [d0, d1, d2],
        "ours": content(we_start),
        "theirs": content(!we_start),
        "commitment": vodozemac::base64_encode(commitment),
    })
}

fn qr(case: &Value) -> Value {
    match QrVerificationData::from_bytes(hex::decode(text(case, "bytes")).unwrap()) {
        Err(_) => json!(null),
        Ok(data) => json!({
            "mode": match data {
                QrVerificationData::Verification(_) => 0,
                QrVerificationData::SelfVerification(_) => 1,
                QrVerificationData::SelfVerificationNoMasterKey(_) => 2,
            },
            "flow": data.flow_id(),
            "first": hex::encode(data.first_key().as_bytes()),
            "second": hex::encode(data.second_key().as_bytes()),
            "secret": data.secret().encode(),
            "again": hex::encode(data.to_bytes().unwrap()),
        }),
    }
}

fn main() {
    for line in std::io::stdin().lock().lines() {
        let mut case: Value = serde_json::from_str(&line.unwrap()).unwrap();
        let want = if case["kind"] == "sas" { sas(&case) } else { qr(&case) };
        case["want"] = want;
        println!("{case}");
    }
}
