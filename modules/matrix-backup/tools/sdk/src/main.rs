// SPDX-License-Identifier: MIT

//! Without an argument: reads the cases of `gen_cases.py` and answers each with
//! what matrix-sdk-crypto makes of it. With `check`: reads the output of this
//! module's example and opens all of it with matrix-sdk-crypto.

use std::io::{stdin, BufRead, Cursor, Read};

use matrix_sdk_crypto::{
    decrypt_room_key_export, encrypt_room_key_export,
    olm::ExportedRoomKey,
    secret_storage::{AesHmacSha2EncryptedData, SecretStorageKey},
    store::types::BackupDecryptionKey,
    vodozemac::{base64_encode, pk_encryption::PkEncryption, Curve25519PublicKey, Curve25519SecretKey},
};
use ruma::events::{secret_storage::key::SecretStorageKeyEventContent, EventContentFromType};
use serde_json::{from_value, json, value::to_raw_value, Value};

const KEY_EVENT: &str = "m.secret_storage.key.id";

fn unlock(input: &str, description: &Value) -> Option<SecretStorageKey> {
    let raw = to_raw_value(description).unwrap();
    let content = SecretStorageKeyEventContent::from_parts(KEY_EVENT, &raw).unwrap();
    SecretStorageKey::from_account_data(input, content).ok()
}

fn storage(case: &Value) -> Value {
    let key = match &case["input"] {
        Value::Null => SecretStorageKey::new(),
        input => match unlock(input.as_str().unwrap(), &case["description"]) {
            Some(key) => key,
            None => return Value::Null,
        },
    };
    let encrypted: Vec<AesHmacSha2EncryptedData> = case["secrets"]
        .as_array()
        .unwrap()
        .iter()
        .map(|s| key.encrypt(s[1].as_str().unwrap().into(), &s[0].as_str().unwrap().into()))
        .collect();
    json!({ "recovery_key": key.to_base58(), "description": key.event_content(), "encrypted": encrypted })
}

fn backup(case: &Value) -> Value {
    let secret: [u8; 32] = hex::decode(case["key"].as_str().unwrap()).unwrap().try_into().unwrap();
    let public = Curve25519PublicKey::from(&Curve25519SecretKey::from_slice(&secret));
    let message = PkEncryption::from_key(public).encrypt(case["plain"].as_str().unwrap().as_bytes()).unwrap();
    json!({
        "auth_data": { "public_key": public.to_base64() },
        "session_data": {
            "ephemeral": message.ephemeral_key.to_base64(),
            "ciphertext": base64_encode(message.ciphertext),
            "mac": base64_encode(message.mac),
        },
    })
}

/// matrix-sdk-crypto's own test session.
fn session() -> ExportedRoomKey {
    from_value(json!({
        "algorithm": "m.megolm.v1.aes-sha2",
        "sender_key": "DeHIg4gwhClxzFYcmNntPNF9YtsdZbmMy8+3kzCMXHA",
        "session_id": "gM8i47Xhu0q52xLfgUXzanCMpLinoyVyH7R58cBuVBU",
        "room_id": "!DovneieKSTkdHKpIXy:morpheus.localhost",
        "session_key": "AQAAAABvWMNZjKFtebYIePKieQguozuoLgzeY6wKcyJjLJcJtQgy1dPqTBD12U+XrYLrRHn\
                        lKmxoozlhFqJl456+9hlHCL+yq+6ScFuBHtJepnY1l2bdLb4T0JMDkNsNErkiLiLnD6yp3J\
                        DSjIhkdHxmup/huygrmroq6/L5TaThEoqvW4DPIuO14btKudsS34FF82pwjKS4p6Mlch+0e\
                        fHAblQV",
        "sender_claimed_keys": {},
        "forwarding_curve25519_key_chain": []
    }))
    .unwrap()
}

fn export(case: &Value) -> Value {
    let sessions: Vec<_> = (0..case["sessions"].as_u64().unwrap()).map(|_| session()).collect();
    let rounds = case["rounds"].as_u64().unwrap() as u32;
    json!({
        "text": encrypt_room_key_export(&sessions, case["word"].as_str().unwrap(), rounds).unwrap(),
        "sessions": serde_json::to_string(&sessions).unwrap(),
    })
}

fn check() {
    let mut text = String::new();
    stdin().read_to_string(&mut text).unwrap();
    let ours: Value = serde_json::from_str(&text).unwrap();
    let get = |name: &str| ours[name].as_str().unwrap();

    for input in ["passphrase", "recovery_key"] {
        let key = unlock(get(input), &ours["description"]).expect(input);
        assert_eq!(key.to_base58(), get("recovery_key"));
        let data: AesHmacSha2EncryptedData = from_value(ours["encrypted"].clone()).unwrap();
        let secret = key.decrypt(&data, &get("secret_name").into()).unwrap();
        assert_eq!(secret, get("secret").as_bytes());
    }
    assert!(unlock("wrong", &ours["description"]).is_none());

    let key = BackupDecryptionKey::from_base64(get("secret")).unwrap();
    assert_eq!(key.megolm_v1_public_key().to_base64(), ours["auth_data"]["public_key"].as_str().unwrap());
    let data = &ours["session_data"];
    let part = |name: &str| data[name].as_str().unwrap();
    assert_eq!(key.decrypt_v1(part("ephemeral"), part("mac"), part("ciphertext")).unwrap(), get("room_key"));

    let sessions = decrypt_room_key_export(Cursor::new(get("export")), get("passphrase")).unwrap();
    assert_eq!(sessions.len(), 1);
    println!("matrix-sdk-crypto opened the key, the secret, the room key and the export");
}

fn main() {
    if std::env::args().nth(1).as_deref() == Some("check") {
        return check();
    }
    for line in stdin().lock().lines() {
        let mut case: Value = serde_json::from_str(&line.unwrap()).unwrap();
        let want = match case["kind"].as_str().unwrap() {
            "storage" => storage(&case),
            "backup" => backup(&case),
            _ => export(&case),
        };
        case["want"] = want;
        println!("{case}");
    }
}
