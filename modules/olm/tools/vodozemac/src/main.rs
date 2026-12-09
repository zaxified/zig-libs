//! Differential oracle for `modules/olm`: plays one side of an Olm conversation with
//! vodozemac 0.12.0 (Apache-2.0) against the Zig module on the other side.
//!
//! Usage: `vodozemac-oracle <stage> <scenario-dir> [otk|fallback]`
//!
//! Direction A (vodozemac = Alice, Zig = Bob); Zig writes `0_zig.json`, `2_zig.json`, `4_zig.json`:
//!   a1 <dir> <otk|fallback>   read 0_zig.json, open a session to Bob's key, write 1_voz.json
//!   a3 <dir>                  read 2_zig.json (Bob's replies), write 3_voz.json
//!   a5 <dir>                  read 4_zig.json, check it
//! Direction B (vodozemac = Bob, Zig = Alice); Zig writes `1_zig.json`, `3_zig.json`:
//!   b0 <dir>                  write 0_voz.json (Bob's public keys)
//!   b2 <dir>                  read 1_zig.json, create the inbound session, write 2_voz.json
//!   b4 <dir>                  read 3_zig.json, write 4_voz.json
//! Dehydrated devices (MSC3814), scenario `dehydr`; Zig writes `1_zig.json`:
//!   d0 <dir>                  dehydrate a vodozemac device, a vodozemac Alice sends it
//!                             three pre-key messages, a second one a message to its
//!                             fallback key; write 0_voz.json
//!   d2 <dir>                  read 1_zig.json, rehydrate Zig's device, compare its keys,
//!                             decrypt Zig Alice's messages; write 2_voz.json
//! Pickle import (scenario `pickles`, one file `fixtures.json`, throwaway keys):
//!   e0 <dir>                  build accounts and sessions in several states, write
//!                             their plaintext JSON pickles AND `encrypt(&key)` pickles,
//!                             the peer's continuation messages and deterministic next messages
//!   e1 <dir>                  read `zig_out.json` (messages the Zig import produced from each
//!                             snapshot), restore the peer and decrypt them
//! vodozemac's own state between stages is `voz_state.json` (its serde pickles, plaintext;
//! fixtures only, throwaway keys). Every JSON string that carries bytes is unpadded base64.

use std::collections::HashMap;
use std::error::Error;
use std::fs;
use std::path::PathBuf;

use serde_json::{json, Value};
use vodozemac::olm::{
    Account, AccountPickle, OlmMessage, Session, SessionConfig, SessionPickle,
};
use vodozemac::{base64_decode, base64_encode, Curve25519PublicKey, Ed25519PublicKey, Ed25519Signature};

type R<T> = Result<T, Box<dyn Error>>;

fn read(dir: &PathBuf, name: &str) -> R<Value> {
    Ok(serde_json::from_slice(&fs::read(dir.join(name))?)?)
}

fn write(dir: &PathBuf, name: &str, v: &Value) -> R<()> {
    fs::write(dir.join(name), serde_json::to_string_pretty(v)? + "\n")?;
    Ok(())
}

fn s<'a>(v: &'a Value, k: &str) -> R<&'a str> {
    Ok(v.get(k).and_then(Value::as_str).ok_or(format!("missing string {k}"))?)
}

fn curve(v: &Value, k: &str) -> R<Curve25519PublicKey> {
    Ok(Curve25519PublicKey::from_base64(s(v, k)?)?)
}

fn state_write(dir: &PathBuf, account: &Account, session: Option<&Session>) -> R<()> {
    let v = json!({
        "account": serde_json::to_value(account.pickle())?,
        "session": match session { Some(x) => serde_json::to_value(x.pickle())?, None => Value::Null },
    });
    write(dir, "voz_state.json", &v)
}

fn state_read(dir: &PathBuf) -> R<(Account, Option<Session>)> {
    let v = read(dir, "voz_state.json")?;
    let ap: AccountPickle = serde_json::from_value(v["account"].clone())?;
    let sp = match &v["session"] {
        Value::Null => None,
        x => Some(Session::from_pickle(serde_json::from_value::<SessionPickle>(x.clone())?)),
    };
    Ok((Account::from_pickle(ap), sp))
}

fn enc_msgs(session: &mut Session, pts: &[&str], want_type: usize) -> R<Value> {
    let mut out = vec![];
    for pt in pts {
        let m = session.encrypt(*pt)?;
        let (t, body) = m.to_parts();
        assert_eq!(t, want_type, "unexpected message type");
        out.push(json!({"type": t, "body": base64_encode(body), "pt": pt}));
    }
    Ok(Value::Array(out))
}

fn msg_of(m: &Value) -> R<OlmMessage> {
    let t = m["type"].as_u64().ok_or("type")? as usize;
    let body = base64_decode(s(m, "body")?)?;
    Ok(OlmMessage::from_parts(t, &body)?)
}

/// Decrypt `msgs` in the given delivery `order`, checking every plaintext.
fn dec_msgs(session: &mut Session, v: &Value) -> R<usize> {
    let msgs = v["msgs"].as_array().ok_or("msgs")?;
    let order = v["order"].as_array().ok_or("order")?;
    for i in order {
        let m = &msgs[i.as_u64().ok_or("idx")? as usize];
        let pt = session.decrypt(&msg_of(m)?)?;
        assert_eq!(String::from_utf8(pt)?, s(m, "pt")?, "plaintext mismatch");
    }
    Ok(order.len())
}

fn verify_sig(v: &Value, ed_key: &str) -> R<()> {
    let key = Ed25519PublicKey::from_base64(s(v, ed_key)?)?;
    let sig = Ed25519Signature::from_base64(s(&v["sign"], "sig")?)?;
    key.verify(s(&v["sign"], "msg")?.as_bytes(), &sig)?;
    Ok(())
}

/// One-time keys (sorted base64) and the unpublished fallback key of `acc`.
fn device_keys(acc: &Account) -> R<(Vec<String>, String)> {
    let mut otks: Vec<String> = acc.one_time_keys().values().map(|k| k.to_base64()).collect();
    otks.sort();
    let fb = acc.fallback_key().values().next().ok_or("fallback")?.to_base64();
    Ok((otks, fb))
}

const SIGN_MSG: &str = "{\"algorithms\":[\"m.olm.v1.curve25519-aes-sha2\"],\"device_id\":\"ORACLE\"}";

fn main() -> R<()> {
    let args: Vec<String> = std::env::args().collect();
    let stage = args.get(1).ok_or("stage")?.as_str();
    let dir = PathBuf::from(args.get(2).ok_or("dir")?);
    fs::create_dir_all(&dir)?;
    let cfg = SessionConfig::version_1();
    match stage {
        "a1" => {
            let kind = args.get(3).ok_or("otk|fallback")?.as_str();
            let z = read(&dir, "0_zig.json")?;
            verify_sig(&z["bob"], "ed25519")?; // Zig's Ed25519 signature checks out in vodozemac
            let account = Account::new();
            let bob_id = curve(&z["bob"], "curve25519")?;
            let key = match kind {
                "otk" => Curve25519PublicKey::from_base64(z["bob"]["otks"][0].as_str().ok_or("otk")?)?,
                "fallback" => curve(&z["bob"], "fallback")?,
                _ => return Err("otk|fallback".into()),
            };
            let mut session = account.create_outbound_session(cfg, bob_id, key)?;
            let msgs = enc_msgs(&mut session, &["alpha: first pre-key message", "beta: second", "gamma: third"], 0)?;
            let sig = account.sign(SIGN_MSG);
            write(&dir, "1_voz.json", &json!({
                "alice": {"curve25519": account.curve25519_key().to_base64(),
                          "ed25519": account.ed25519_key().to_base64(),
                          "sign": {"msg": SIGN_MSG, "sig": sig.to_base64()}},
                "session_id": session.session_id(),
                "key": kind,
                "msgs": msgs,
                "order": [2, 0, 1],
            }))?;
            state_write(&dir, &account, Some(&session))?;
        }
        "a3" => {
            let z = read(&dir, "2_zig.json")?;
            let (account, session) = state_read(&dir)?;
            let mut session = session.ok_or("no session")?;
            let n = dec_msgs(&mut session, &z)?;
            let msgs = enc_msgs(&mut session, &["delta: reply received, now a normal message", "epsilon", "zeta"], 1)?;
            write(&dir, "3_voz.json", &json!({"msgs": msgs, "order": [2, 0, 1]}))?;
            state_write(&dir, &account, Some(&session))?;
            println!("a3: decrypted {n} zig messages");
        }
        "a5" => {
            let z = read(&dir, "4_zig.json")?;
            let (_account, session) = state_read(&dir)?;
            let mut session = session.ok_or("no session")?;
            let n = dec_msgs(&mut session, &z)?;
            println!("a5: decrypted {n} zig messages");
        }
        "b0" => {
            let mut account = Account::new();
            account.generate_one_time_keys(2);
            account.generate_fallback_key();
            let otks: Vec<String> = {
                let m: HashMap<_, _> = account.one_time_keys();
                let mut v: Vec<String> = m.values().map(|k| k.to_base64()).collect();
                v.sort();
                v
            };
            let fb = account.fallback_key().values().next().ok_or("fallback")?.to_base64();
            account.mark_keys_as_published();
            let sig = account.sign(SIGN_MSG);
            write(&dir, "0_voz.json", &json!({"bob": {
                "curve25519": account.curve25519_key().to_base64(),
                "ed25519": account.ed25519_key().to_base64(),
                "otks": otks, "fallback": fb,
                "sign": {"msg": SIGN_MSG, "sig": sig.to_base64()}}}))?;
            state_write(&dir, &account, None)?;
        }
        "b2" => {
            let z = read(&dir, "1_zig.json")?;
            verify_sig(&z["alice"], "ed25519")?;
            let (mut account, _) = state_read(&dir)?;
            let before = account.stored_one_time_key_count();
            let alice_id = curve(&z["alice"], "curve25519")?;
            let msgs = z["msgs"].as_array().ok_or("msgs")?;
            let order = z["order"].as_array().ok_or("order")?;
            let first = &msgs[order[0].as_u64().ok_or("idx")? as usize];
            let OlmMessage::PreKey(pk) = msg_of(first)? else { return Err("first not pre-key".into()) };
            let res = account.create_inbound_session(cfg, alice_id, &pk)?;
            assert_eq!(String::from_utf8(res.plaintext)?, s(first, "pt")?);
            let mut session = res.session;
            assert_eq!(session.session_id(), s(&z, "session_id")?, "session id differs");
            let used_otk = z["key"] == "otk";
            let after = account.stored_one_time_key_count();
            assert_eq!(after, if used_otk { before - 1 } else { before }, "one-time key accounting");
            for i in &order[1..] {
                let m = &msgs[i.as_u64().ok_or("idx")? as usize];
                let pt = session.decrypt(&msg_of(m)?)?;
                assert_eq!(String::from_utf8(pt)?, s(m, "pt")?);
            }
            let replies = enc_msgs(&mut session, &["eta: vodozemac reply one", "theta: reply two"], 1)?;
            write(&dir, "2_voz.json", &json!({"msgs": replies, "order": [1, 0]}))?;
            state_write(&dir, &account, Some(&session))?;
            println!("b2: inbound session ok, {} messages", order.len());
        }
        "b4" => {
            let z = read(&dir, "3_zig.json")?;
            let (account, session) = state_read(&dir)?;
            let mut session = session.ok_or("no session")?;
            let n = dec_msgs(&mut session, &z)?;
            let fin = enc_msgs(&mut session, &["iota: vodozemac final"], 1)?;
            write(&dir, "4_voz.json", &json!({"msgs": fin, "order": [0]}))?;
            state_write(&dir, &account, Some(&session))?;
            println!("b4: decrypted {n} zig messages");
        }
        "d0" => {
            let mut dev = Account::new();
            dev.generate_one_time_keys(3);
            let mut otks: Vec<String> = dev.one_time_keys().values().map(|k| k.to_base64()).collect();
            otks.sort();
            dev.generate_fallback_key(); // becomes the previous one: not part of the format
            dev.mark_keys_as_published();
            dev.generate_fallback_key();
            let (_, fb) = device_keys(&dev)?;
            dev.mark_keys_as_published();
            let key: [u8; 32] = core::array::from_fn(|i| (i as u8) ^ 0xa5);
            let d = dev.to_dehydrated_device(&key)?;
            // Element's view: the device is offline, Alice sends to one of its uploaded keys.
            let alice = Account::new();
            let otk = Curve25519PublicKey::from_base64(&otks[1])?;
            let mut session = alice.create_outbound_session(cfg, dev.curve25519_key(), otk)?;
            let msgs = enc_msgs(&mut session, &["alpha: to the dehydrated device", "beta", "gamma"], 0)?;
            // A second sender to the current fallback key (the rehydrated side must keep it).
            let alice2 = Account::new();
            let mut s2 = alice2.create_outbound_session(cfg, dev.curve25519_key(), Curve25519PublicKey::from_base64(&fb)?)?;
            let fb_msg = enc_msgs(&mut s2, &["to the dehydrated fallback key"], 0)?;
            write(&dir, "0_voz.json", &json!({
                "bob": {"curve25519": dev.curve25519_key().to_base64(),
                        "ed25519": dev.ed25519_key().to_base64(),
                        "otks": otks, "fallback": fb},
                "dehydrated": {"key": base64_encode(key), "ciphertext": d.ciphertext, "nonce": d.nonce},
                "alice": {"curve25519": alice.curve25519_key().to_base64(),
                          "ed25519": alice.ed25519_key().to_base64()},
                "session_id": session.session_id(),
                "key": "otk",
                "msgs": msgs,
                "order": [1, 0, 2],
                "fb_alice": alice2.curve25519_key().to_base64(),
                "fb_msg": fb_msg[0],
            }))?;
            println!("d0: dehydrated a vodozemac device ({} one-time keys)", otks.len());
        }
        "d2" => {
            let z = read(&dir, "1_zig.json")?;
            let dz = &z["dehydrated"];
            let key_v = base64_decode(s(dz, "key")?)?;
            let key: [u8; 32] = key_v.as_slice().try_into().map_err(|_| "key length")?;
            let mut dev = Account::from_dehydrated_device(s(dz, "ciphertext")?, s(dz, "nonce")?, &key)?;
            let bob = &z["bob"];
            assert_eq!(dev.curve25519_key().to_base64(), s(bob, "curve25519")?, "curve25519 differs");
            assert_eq!(dev.ed25519_key().to_base64(), s(bob, "ed25519")?, "ed25519 differs");
            // Rehydrated keys come back published, so they are not listed; the count is compared
            // and the keys are proved by opening sessions with them below.
            let fb = dev.fallback_key();
            assert!(fb.is_empty(), "rehydrated fallback key must be published");
            let alice_id = curve(&z["alice"], "curve25519")?;
            let msgs = z["msgs"].as_array().ok_or("msgs")?;
            let order = z["order"].as_array().ok_or("order")?;
            let first = &msgs[order[0].as_u64().ok_or("idx")? as usize];
            let OlmMessage::PreKey(pk) = msg_of(first)? else { return Err("first not pre-key".into()) };
            let before = dev.stored_one_time_key_count();
            assert_eq!(before, bob["otks"].as_array().ok_or("otks")?.len(), "one-time key count");
            let res = dev.create_inbound_session(cfg, alice_id, &pk)?;
            assert_eq!(String::from_utf8(res.plaintext)?, s(first, "pt")?);
            let mut session = res.session;
            assert_eq!(session.session_id(), s(&z, "session_id")?, "session id differs");
            assert_eq!(dev.stored_one_time_key_count(), before - 1, "one-time key accounting");
            for i in &order[1..] {
                let m = &msgs[i.as_u64().ok_or("idx")? as usize];
                let pt = session.decrypt(&msg_of(m)?)?;
                assert_eq!(String::from_utf8(pt)?, s(m, "pt")?);
            }
            // The fallback key too: a second Alice session to it.
            let fbk = curve(bob, "fallback")?;
            let alice2 = Account::new();
            let mut s2 = alice2.create_outbound_session(cfg, dev.curve25519_key(), fbk)?;
            let m2 = s2.encrypt("to the fallback key")?;
            let OlmMessage::PreKey(pk2) = m2 else { return Err("not pre-key".into()) };
            let r2 = dev.create_inbound_session(cfg, alice2.curve25519_key(), &pk2)?;
            assert_eq!(r2.plaintext, b"to the fallback key");
            write(&dir, "2_voz.json", &json!({"session_id": session.session_id()}))?;
            println!("d2: rehydrated the Zig device, {} messages + fallback key ok", order.len());
        }
        "e0" => e0(&dir)?,
        "e1" => e1(&dir)?,
        _ => return Err(format!("unknown stage {stage}").into()),
    }
    Ok(())
}

// ── pickle import fixtures ──────────────────────────────────────────────

const PICKLE_KEY: [u8; 32] = [
    0x5a, 0x4b, 0x3c, 0x2d, 0x1e, 0x0f, 0xf0, 0xe1, 0xd2, 0xc3, 0xb4, 0xa5, 0x96, 0x87, 0x78, 0x69,
    0x5a, 0x4b, 0x3c, 0x2d, 0x1e, 0x0f, 0xf0, 0xe1, 0xd2, 0xc3, 0xb4, 0xa5, 0x96, 0x87, 0x78, 0x69,
];

fn msg_json(m: &OlmMessage, pt: &str) -> Value {
    let (t, body) = m.to_parts();
    json!({"type": t, "body": base64_encode(body), "pt": pt})
}

fn send(s: &mut Session, pt: &str) -> R<Value> {
    let m = s.encrypt(pt)?;
    Ok(msg_json(&m, pt))
}

fn recv(s: &mut Session, m: &Value) -> R<()> {
    let pt = s.decrypt(&msg_of(m)?)?;
    assert_eq!(String::from_utf8(pt)?, s_of(m)?, "plaintext mismatch");
    Ok(())
}

fn s_of(m: &Value) -> R<&str> {
    s(m, "pt")
}

fn snap(sess: &Session, from_peer: Value, next: Value, peer: Option<&Session>) -> R<Value> {
    Ok(json!({
        "session_id": sess.session_id(),
        "json": serde_json::to_value(sess.pickle())?,
        "enc": sess.pickle().encrypt(&PICKLE_KEY),
        "from_peer": from_peer,
        "next": next,
        "peer_json": match peer { Some(p) => serde_json::to_value(p.pickle())?, None => Value::Null },
    }))
}

fn acct_snap(acc: &Account) -> R<Value> {
    let mut otks: Vec<String> = acc.one_time_keys().values().map(|k| k.to_base64()).collect();
    otks.sort();
    Ok(json!({
        "curve25519": acc.curve25519_key().to_base64(),
        "ed25519": acc.ed25519_key().to_base64(),
        "json": serde_json::to_value(acc.pickle())?,
        "enc": acc.pickle().encrypt(&PICKLE_KEY),
        "unpublished_otks": otks,
        "stored_otks": acc.stored_one_time_key_count(),
        "unpublished_fallback": acc.fallback_key().values().next().map(|k| k.to_base64()),
        "sign": {"msg": SIGN_MSG, "sig": acc.sign(SIGN_MSG).to_base64()},
    }))
}

fn e0(dir: &PathBuf) -> R<()> {
    let cfg = SessionConfig::version_1();
    let mut alice = Account::new();
    alice.generate_one_time_keys(2);
    alice.generate_fallback_key();
    let mut bob = Account::new();
    bob.generate_one_time_keys(3);
    bob.generate_fallback_key();
    bob.mark_keys_as_published();
    bob.generate_one_time_keys(2);
    bob.generate_fallback_key(); // current unpublished, previous published
    let mut bob_unpub: Vec<String> = bob.one_time_keys().values().map(|k| k.to_base64()).collect();
    bob_unpub.sort();
    let accounts = json!({"alice": acct_snap(&alice)?, "bob": acct_snap(&bob)?});
    let mut sa = alice.create_outbound_session(cfg, bob.curve25519_key(), Curve25519PublicKey::from_base64(&bob_unpub[0])?)?;
    let pre = [send(&mut sa, "one: first pre-key")?, send(&mut sa, "two")?];
    // 1. alice: sending chain, no receiving chain; `next` is deterministic from this state.
    let mut sa_copy = Session::from_pickle(sa.pickle());
    let next1 = send(&mut sa_copy, "next: after the pickle")?;
    let mut snaps = serde_json::Map::new();
    snaps.insert("alice_active_nochain".into(), snap(&sa, json!([]), next1, None)?);
    // 2. bob: inbound, inactive until he sends.
    let OlmMessage::PreKey(pk) = msg_of(&pre[0])? else { return Err("not pre-key".into()) };
    let res = bob.create_inbound_session(cfg, alice.curve25519_key(), &pk)?;
    let mut sb = res.session;
    recv(&mut sb, &pre[1])?;
    let three = send(&mut sa, "three: still pre-key")?;
    snaps.insert("bob_inactive".into(), snap(&sb, json!([three.clone()]), Value::Null, Some(&sa))?);
    recv(&mut sb, &three)?;
    // 3. bob replies five times; alice takes #4 then #0: skipped keys 1..=3.
    let mut replies = vec![];
    for i in 0..5 {
        replies.push(send(&mut sb, &format!("r{i}: bob reply"))?);
    }
    recv(&mut sa, &replies[4])?;
    recv(&mut sa, &replies[0])?;
    snaps.insert("alice_skipped".into(), snap(&sa, json!([replies[1], replies[2], replies[3]]), Value::Null, Some(&sb))?);
    for i in 1..4 {
        recv(&mut sa, &replies[i])?;
    }
    // 4. a second round trip: both sides hold two receiving chains.
    let a1 = send(&mut sa, "six: alice, new chain")?;
    recv(&mut sb, &a1)?;
    let b1 = send(&mut sb, "seven: bob, new chain")?;
    // bob is active here: `next` is deterministic.
    let mut sb_copy = Session::from_pickle(sb.pickle());
    let next4 = send(&mut sb_copy, "next: bob after the pickle")?;
    snaps.insert("bob_active_two_chains".into(), snap(&sb, json!([]), next4, Some(&sa))?);
    recv(&mut sa, &b1)?;
    let b2 = send(&mut sb, "eight: bob again")?;
    snaps.insert("alice_inactive_two_chains".into(), snap(&sa, json!([b2.clone()]), Value::Null, Some(&sb))?);
    write(dir, "fixtures.json", &json!({"key": base64_encode(PICKLE_KEY), "accounts": accounts, "sessions": snaps}))?;
    println!("e0: wrote accounts and {} session snapshots", snaps.len());
    Ok(())
}

fn e1(dir: &PathBuf) -> R<()> {
    let fx = read(dir, "fixtures.json")?;
    let z = read(dir, "zig_out.json")?;
    let mut n = 0;
    for (name, msgs) in z.as_object().ok_or("zig_out")? {
        let peer_v = &fx["sessions"][name]["peer_json"];
        let mut peer = Session::from_pickle(serde_json::from_value::<SessionPickle>(peer_v.clone())?);
        for m in msgs.as_array().ok_or("msgs")? {
            recv(&mut peer, m)?;
            n += 1;
        }
    }
    println!("e1: vodozemac decrypted {n} messages made by Zig sessions imported from vodozemac pickles");
    Ok(())
}
