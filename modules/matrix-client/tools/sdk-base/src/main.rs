// Reads cases from stdin, one JSON object per line:
//   {"id": "...", "own": "@me:e", "syncs": [<a /sync response>, ...]}
// feeds each response to matrix-sdk-base's BaseClient and prints, per case, what the
// SDK knows about every room afterwards.
use std::io::BufRead;

use matrix_sdk_base::{
    cross_process_lock::CrossProcessLockConfig,
    store::{RoomLoadSettings, StoreConfig},
    BaseClient, DmRoomDefinition, RoomDisplayName, RoomMemberships, SessionMeta, ThreadingSupport,
};
use ruma::api::IncomingResponseExt;
use serde_json::{json, Value};

fn display(name: &RoomDisplayName) -> Value {
    let (kind, text) = match name {
        RoomDisplayName::Named(t) => ("named", t.as_str()),
        RoomDisplayName::Aliased(t) => ("aliased", t.as_str()),
        RoomDisplayName::Calculated(t) => ("calculated", t.as_str()),
        RoomDisplayName::EmptyWas(t) => ("empty_was", t.as_str()),
        RoomDisplayName::Empty => ("empty", ""),
    };
    json!({"kind": kind, "text": text})
}

async fn run(case: &Value) -> Value {
    let own = case["own"].as_str().unwrap();
    let client = BaseClient::new(
        StoreConfig::new(CrossProcessLockConfig::multi_process("oracle".to_owned())),
        ThreadingSupport::Disabled,
        DmRoomDefinition::default(),
    );
    client
        .activate(
            SessionMeta { user_id: own.try_into().unwrap(), device_id: "DEV".into() },
            RoomLoadSettings::default(),
        )
        .await
        .unwrap();
    for sync in case["syncs"].as_array().unwrap() {
        let bytes = serde_json::to_vec(sync).unwrap();
        let http = ruma::exports::http::Response::builder().status(200).body(&bytes[..]).unwrap();
        let response =
            ruma::api::client::sync::sync_events::v3::Response::try_from_http_response(http)
                .unwrap();
        client.receive_sync_response(response).await.unwrap();
    }
    let mut rooms = Vec::new();
    for room in client.rooms() {
        let mut members = Vec::new();
        for m in room.members(RoomMemberships::all()).await.unwrap() {
            members.push(json!({
                "user": m.user_id().as_str(),
                "membership": m.membership().to_string(),
                "display_name": m.display_name(),
                "name": m.name(),
                "ambiguous": m.name_ambiguous(),
            }));
        }
        members.sort_by_key(|m| m["user"].as_str().unwrap().to_owned());
        rooms.push(json!({
            "id": room.room_id().as_str(),
            "state": format!("{:?}", room.state()),
            "name": room.name(),
            "alias": room.canonical_alias().map(|a| a.to_string()),
            "encrypted": room.encryption_state().is_encrypted(),
            "joined": room.joined_members_count(),
            "invited": room.invited_members_count(),
            "highlights": room.unread_notification_counts().highlight_count,
            "notifications": room.unread_notification_counts().notification_count,
            "display_name": display(&room.display_name().await.unwrap()),
            "members": members,
        }));
    }
    rooms.sort_by_key(|r| r["id"].as_str().unwrap().to_owned());
    json!({"id": case["id"], "rooms": rooms})
}

#[tokio::main(flavor = "current_thread")]
async fn main() {
    for line in std::io::stdin().lock().lines() {
        let case: Value = serde_json::from_str(&line.unwrap()).unwrap();
        println!("{}", run(&case).await);
    }
}
