//! stdin: one `["kind","input"]` per line; stdout: `["kind","input",result]`,
//! result = what ruma makes of the input, or null where it refuses it.
use std::io::{self, BufRead, Write};

use ruma_common::{
    canonical_json::{CanonicalJsonObject, CanonicalJsonValue},
    matrix_uri::{MatrixId, MatrixToUri, MatrixUri, UriAction},
    EventId, MxcUri, RoomAliasId, RoomId, ServerName, UserId,
};
use ruma_signatures::{sign_json, to_canonical_json_string_for_signing, Ed25519KeyPair};
use serde_json::Value;

/// The specification's test key ("Cryptographic Test Vectors").
const SEED: [u8; 32] = [
    0x60, 0x90, 0xc1, 0x03, 0xd5, 0xe7, 0xaf, 0x6b, 0x15, 0xa9, 0x70, 0xfd, 0x56, 0x3e, 0xd7, 0x55,
    0x49, 0xe6, 0x15, 0x97, 0x19, 0xae, 0x5c, 0x3c, 0x31, 0xde, 0xe4, 0x31, 0x6f, 0xb7, 0x5c, 0x0d,
];

fn canonical(text: &str) -> Option<CanonicalJsonValue> {
    serde_json::from_str::<Value>(text).ok()?.try_into().ok()
}

fn object(text: &str) -> Option<CanonicalJsonObject> {
    match canonical(text)? {
        CanonicalJsonValue::Object(o) => Some(o),
        _ => None,
    }
}

fn run(kind: &str, input: &str, key: &Ed25519KeyPair) -> Option<String> {
    // "x-…" kinds are the documented departures; ruma treats them like any other.
    match kind.strip_prefix("x-").unwrap_or(kind) {
        "canon" => canonical(input).map(|v| v.to_string()),
        "signed-bytes" => to_canonical_json_string_for_signing(&object(input)?).ok(),
        "sign" => {
            let mut o = object(input)?;
            sign_json("domain", key, &mut o).ok()?;
            Some(CanonicalJsonValue::Object(o).to_string())
        }
        "server" => {
            let s = <&ServerName>::try_from(input).ok()?;
            Some(format!("{}|{}", s.host(), s.port().map(|p| p.to_string()).unwrap_or_default()))
        }
        "user" => {
            let u = <&UserId>::try_from(input).ok()?;
            let conforming = u.validate_strict().is_ok();
            Some(format!("{}|{}|{}", u.localpart(), u.server_name(), conforming))
        }
        "alias" => {
            let a = <&RoomAliasId>::try_from(input).ok()?;
            Some(format!("{}|{}", a.alias(), a.server_name()))
        }
        "room" => <&RoomId>::try_from(input).ok().map(|r| r.to_string()),
        "event" => <&EventId>::try_from(input).ok().map(|e| e.to_string()),
        "mxc" => {
            let (server, media) = <&MxcUri>::from(input).parts().ok()?;
            Some(format!("{server}|{media}"))
        }
        _ => panic!("unknown kind {kind}"),
    }
}

/// `matrix:` URIs and `matrix.to` links: [shape, id, event id or "", [via…], action label or null, what
/// ruma writes back]. A panic inside ruma counts as a refusal and is reported on stderr.
fn uri(kind: &str, input: &str) -> Option<Value> {
    let parsed = std::panic::catch_unwind(|| match kind {
        "muri" => MatrixUri::parse(input).ok().map(|u| (u.id().clone(), u.via().to_vec(), u.action().cloned(), u.to_string())),
        _ => MatrixToUri::parse(input).ok().map(|u| (u.id().clone(), u.via().to_vec(), None, u.to_string())),
    });
    let (id, via, action, written) = match parsed {
        Ok(r) => r?,
        Err(_) => {
            eprintln!("ruma panicked on {kind} {input:?}");
            return None;
        }
    };
    let (shape, a, b) = match &id {
        MatrixId::Room(r) => ("room", r.to_string(), String::new()),
        MatrixId::RoomAlias(r) => ("alias", r.to_string(), String::new()),
        MatrixId::User(u) => ("user", u.to_string(), String::new()),
        MatrixId::Event(r, e) => ("event", r.to_string(), e.to_string()),
        _ => panic!("new MatrixId variant"),
    };
    let action = action.map(|a| match a {
        UriAction::Join => "join",
        UriAction::Chat => "chat",
        _ => "other",
    });
    let via: Vec<String> = via.iter().map(|s| s.to_string()).collect();
    Some(serde_json::json!([shape, a, b, via, action, written]))
}

fn main() {
    std::panic::set_hook(Box::new(|_| {}));
    let mut der = vec![
        0x30, 0x2e, 0x02, 0x01, 0x00, 0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x70, 0x04, 0x22, 0x04, 0x20,
    ];
    der.extend(SEED);
    let key = Ed25519KeyPair::from_der(&der, "1".into()).expect("key");
    let mut out = io::BufWriter::new(io::stdout().lock());
    for line in io::stdin().lock().lines() {
        let line = line.expect("read");
        let case: [String; 2] = serde_json::from_str(&line).expect("case");
        let uri_kind = case[0].strip_prefix("x-").unwrap_or(&case[0]);
        if uri_kind == "muri" || uri_kind == "mto" {
            writeln!(out, "{}", serde_json::json!([case[0], case[1], uri(uri_kind, &case[1])])).expect("write");
            continue;
        }
        let result = run(&case[0], &case[1], &key);
        writeln!(out, "{}", serde_json::json!([case[0], case[1], result])).expect("write");
    }
}
