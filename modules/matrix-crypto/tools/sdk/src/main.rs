// SPDX-License-Identifier: MIT

//! matrix-sdk-crypto as a peer over JSON lines: one command object per line on
//! stdin, one answer per line on stdout. Every `OlmMachine` is named by `m`.
//! The other side (src/oracle_test.zig) plays the homeserver.

use std::{
    collections::{BTreeMap, HashMap},
    io::{stdin, stdout, BufRead, Read, Write},
    time::Duration,
};

use matrix_sdk_common::deserialized_responses::ProcessedToDeviceEvent::{
    Decrypted, Invalid, PlainText, UnableToDecrypt,
};
use matrix_sdk_crypto::{
    AttachmentDecryptor, AttachmentEncryptor, MediaEncryptionInfo,
    backups::MegolmV1BackupKey,
    decrypt_room_key_export, encrypt_room_key_export,
    olm::ExportedRoomKey,
    store::types::BackupDecryptionKey,
    types::{events::room_key_bundle::RoomKeyBundleContent, requests::{AnyOutgoingRequest, OutgoingVerificationRequest}, RoomKeyBackupInfo}, CollectStrategy, CrossSigningKeyExport, DecryptionSettings,
    EncryptionSettings, EncryptionSyncChanges, LocalTrust, OlmMachine, QrVerificationState, TrustRequirement,
    UserIdentity, Verification, VerificationRequestState,
    matrix_sdk_qrcode::QrVerificationData,
};
use ruma::{
    api::{
        client::{
            backup::{add_backup_keys::v3 as add_backup_keys, KeyBackupData, RoomKeyBackup},
            keys::{
                claim_keys::v3 as claim, get_keys::v3 as query, upload_keys::v3 as upload,
                upload_signatures::v3 as signatures,
            },
            message::send_message_event::v3 as room_message,
            to_device::send_event_to_device::v3 as to_device,
        },
        IncomingResponse, IncomingResponseExt,
    },
    events::{
        key::verification::{cancel::CancelCode, VerificationMethod},
        AnyMessageLikeEvent, MessageLikeEventContent,
    },
    exports::http,
    serde::Base64,
    DeviceId, EventId, OwnedRoomId, OwnedUserId, RoomId, TransactionId, UserId,
};
use serde_json::{from_value, json, to_value, value::to_raw_value, Value};

type Failure = Box<dyn std::error::Error>;
type Answer = Result<Value, Failure>;

fn text<'a>(v: &'a Value, name: &str) -> Result<&'a str, Failure> {
    v[name].as_str().ok_or_else(|| format!("{name} is missing").into())
}

fn users(v: &Value) -> Result<Vec<OwnedUserId>, Failure> {
    Ok(from_value(v["users"].clone())?)
}

fn parsed<R: IncomingResponse>(body: &Value) -> Result<R, Failure> {
    let text = serde_json::to_vec(body)?;
    let http = http::Response::builder().status(200).body(&text[..])?;
    R::try_from_http_response(http).map_err(|_| "the response does not parse".into())
}

fn request(id: &TransactionId, r: &AnyOutgoingRequest) -> Answer {
    let (kind, body) = match r {
        AnyOutgoingRequest::KeysUpload(r) => ("keys_upload", keys_upload(r)?),
        AnyOutgoingRequest::KeysQuery(r) => ("keys_query", json!({ "device_keys": r.device_keys })),
        AnyOutgoingRequest::KeysClaim(r) => ("keys_claim", json!({ "one_time_keys": r.one_time_keys })),
        AnyOutgoingRequest::ToDeviceRequest(r) => ("to_device", to_value(r)?),
        AnyOutgoingRequest::SignatureUpload(r) => ("signatures", to_value(&r.signed_keys)?),
        AnyOutgoingRequest::RoomMessage(r) => ("room_message", 
            json!({ "room_id": r.room_id, "type": r.content.event_type(), "content": r.content })),
    };
    Ok(json!({ "id": id, "kind": kind, "body": body }))
}

/// The methods the client offers; none named: all that the machine itself knows.
fn methods(v: &Value) -> Result<Option<Vec<VerificationMethod>>, Failure> {
    Ok(from_value(v["methods"].clone())?)
}

fn step(r: &OutgoingVerificationRequest) -> Answer {
    request(r.request_id(), &r.clone().into())
}

fn keys_upload(r: &upload::Request) -> Answer {
    Ok(json!({ "device_keys": r.device_keys, "one_time_keys": r.one_time_keys, "fallback_keys": r.fallback_keys }))
}

fn strategy(v: &Value) -> Result<CollectStrategy, Failure> {
    Ok(match v.as_str() {
        None | Some("all") => CollectStrategy::AllDevices,
        Some("identity") => CollectStrategy::IdentityBasedStrategy,
        Some("trusted") => CollectStrategy::OnlyTrustedDevices,
        Some("error_on_problem") => CollectStrategy::ErrorOnVerifiedUserProblem,
        Some(other) => return Err(format!("no strategy {other}").into()),
    })
}

fn settings(v: &Value) -> Result<DecryptionSettings, Failure> {
    Ok(DecryptionSettings {
        sender_device_trust_requirement: match v["require"].as_str() {
            None | Some("untrusted") => TrustRequirement::Untrusted,
            Some("cross_signed_or_legacy") => TrustRequirement::CrossSignedOrLegacy,
            Some("cross_signed") => TrustRequirement::CrossSigned,
            Some(other) => return Err(format!("no requirement {other}").into()),
        },
    })
}

#[derive(Default)]
struct Peer {
    machines: HashMap<String, OlmMachine>,
}

impl Peer {
    async fn answer(&mut self, c: &Value) -> Answer {
        let op = text(c, "op")?;
        if op == "now" {
            let now = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH)?;
            return Ok(json!(now.as_millis() as u64));
        }
        if op == "file_encrypt" {
            let data: Base64 = Base64::parse(text(c, "data")?)?;
            let mut reader = data.as_bytes();
            let mut encryptor = AttachmentEncryptor::new(&mut reader);
            let mut out = Vec::new();
            encryptor.read_to_end(&mut out)?;
            return Ok(json!({ "data": Base64::<ruma::serde::base64::Standard, _>::new(out), "file": encryptor.finish() }));
        }
        if op == "file_decrypt" {
            let data: Base64 = Base64::parse(text(c, "data")?)?;
            let info: MediaEncryptionInfo = from_value(c["file"].clone())?;
            let mut reader = data.as_bytes();
            let mut out = Vec::new();
            AttachmentDecryptor::new(&mut reader, info)?.read_to_end(&mut out)?;
            return Ok(json!(Base64::<ruma::serde::base64::Standard, _>::new(out)));
        }
        let name = text(c, "m")?;
        if op == "new" {
            let machine = OlmMachine::new(<&UserId>::try_from(text(c, "user")?)?, text(c, "device")?.into()).await;
            let gossip = c["gossip"].as_bool().unwrap_or(false);
            machine.set_room_key_requests_enabled(gossip);
            machine.set_room_key_forwarding_enabled(gossip);
            let keys = machine.identity_keys();
            self.machines.insert(name.to_owned(), machine);
            return Ok(json!({ "curve25519": keys.curve25519.to_base64(), "ed25519": keys.ed25519.to_base64() }));
        }
        let m = self.machines.get(name).ok_or("no such machine")?;
        match op {
            "outgoing" => {
                m.outgoing_requests().await?.iter().map(|r| request(r.request_id(), r.request())).collect()
            }
            "sent" => {
                let id: &TransactionId = text(c, "id")?.into();
                let body = &c["response"];
                match text(c, "kind")? {
                    "keys_upload" => m.mark_request_as_sent(id, &parsed::<upload::Response>(body)?).await?,
                    "keys_query" => m.mark_request_as_sent(id, &parsed::<query::Response>(body)?).await?,
                    "keys_claim" => m.mark_request_as_sent(id, &parsed::<claim::Response>(body)?).await?,
                    "to_device" => m.mark_request_as_sent(id, &parsed::<to_device::Response>(body)?).await?,
                    "room_message" => m.mark_request_as_sent(id, &parsed::<room_message::Response>(body)?).await?,
                    "signatures" => m.mark_request_as_sent(id, &parsed::<signatures::Response>(body)?).await?,
                    "backup_keys" => m.mark_request_as_sent(id, &parsed::<add_backup_keys::Response>(body)?).await?,
                    other => return Err(format!("no request kind {other}").into()),
                }
                Ok(Value::Null)
            }
            "sync" => {
                let counts = from_value(c["counts"].clone())?;
                let fallback: Option<Vec<_>> = from_value(c["fallback"].clone())?;
                let changes = EncryptionSyncChanges {
                    to_device_events: from_value(c["to_device"].clone())?,
                    changed_devices: &from_value(c["device_lists"].clone())?,
                    one_time_keys_counts: &counts,
                    unused_fallback_keys: fallback.as_deref(),
                    next_batch_token: None,
                };
                let (events, keys) = m.receive_sync_changes(changes, &settings(c)?).await?;
                let events = events
                    .iter()
                    .map(|e| {
                        Ok(match e {
                            Decrypted { raw, encryption_info } => {
                                json!({ "decrypted": raw, "state": encryption_info.verification_state })
                            }
                            UnableToDecrypt { utd_info, .. } => json!({ "undecryptable": format!("{:?}", utd_info.reason) }),
                            PlainText(e) => json!({ "plain": e }),
                            Invalid(e) => json!({ "invalid": e }),
                        })
                    })
                    .collect::<Result<Vec<_>, Failure>>()?;
                let keys: Vec<_> =
                    keys.iter().map(|k| json!({ "room_id": k.room_id, "session_id": k.session_id })).collect();
                Ok(json!({ "events": events, "room_keys": keys }))
            }
            "track" => {
                let users = users(c)?;
                m.update_tracked_users(users.iter().map(|u| &**u)).await?;
                Ok(Value::Null)
            }
            "missing_sessions" => {
                let users = users(c)?;
                match m.get_missing_sessions(users.iter().map(|u| &**u)).await? {
                    Some((id, r)) => {
                        Ok(json!({ "id": id, "kind": "keys_claim", "body": { "one_time_keys": r.one_time_keys } }))
                    }
                    None => Ok(Value::Null),
                }
            }
            "share" => {
                let users = users(c)?;
                let mut s = EncryptionSettings { sharing_strategy: strategy(&c["strategy"])?, ..Default::default() };
                if let Some(n) = c["rotation_msgs"].as_u64() {
                    s.rotation_period_msgs = n;
                }
                if let Some(n) = c["rotation_ms"].as_u64() {
                    s.rotation_period = Duration::from_millis(n);
                }
                if !c["history_visibility"].is_null() {
                    s.history_visibility = from_value(c["history_visibility"].clone())?;
                }
                let room = <&RoomId>::try_from(text(c, "room")?)?;
                let sent = m.share_room_key(room, users.iter().map(|u| &**u), s).await?;
                sent.iter().map(|r| Ok(json!({ "id": r.txn_id, "kind": "to_device", "body": to_value(&**r)? }))).collect()
            }
            "discard" => Ok(json!(m.discard_room_key(<&RoomId>::try_from(text(c, "room")?)?).await?)),
            "encrypt" => {
                let room = <&RoomId>::try_from(text(c, "room")?)?;
                let content = ruma::serde::Raw::from_json(to_raw_value(&c["content"])?);
                let result = m.encrypt_room_event_raw(room, text(c, "type")?, &content).await?;
                Ok(to_value(&result.content)?)
            }
            "decrypt" => {
                let room = <&RoomId>::try_from(text(c, "room")?)?;
                let event = ruma::serde::Raw::from_json(to_raw_value(&c["event"])?);
                let d = m.decrypt_room_event(&event, room, &settings(c)?).await?;
                let mut out = json!({ "event": d.event, "sender_device": d.encryption_info.sender_device,
                                      "state": d.encryption_info.verification_state });
                if let Some(f) = &d.encryption_info.forwarder {
                    out["forwarder"] = json!(f.user_id);
                }
                Ok(out)
            }
            "device" => {
                let user = <&UserId>::try_from(text(c, "user")?)?;
                let device: &DeviceId = text(c, "device")?.into();
                Ok(match m.get_device(user, device, None).await? {
                    None => Value::Null,
                    Some(d) => json!({
                        "curve25519": d.curve25519_key().map(|k| k.to_base64()),
                        "ed25519": d.ed25519_key().map(|k| k.to_base64()),
                        "cross_signed": d.is_cross_signed_by_owner(),
                        "verified": d.is_verified(),
                        "cross_signing_trusted": d.is_cross_signing_trusted(),
                        "locally_trusted": d.is_locally_trusted(),
                        "blacklisted": d.is_blacklisted(),
                    }),
                })
            }
            "devices" => {
                let user = <&UserId>::try_from(text(c, "user")?)?;
                let mut ids: Vec<_> = m.get_user_devices(user, None).await?.keys().map(|d| d.to_string()).collect();
                ids.sort();
                Ok(json!(ids))
            }
            "identity" => {
                let user = <&UserId>::try_from(text(c, "user")?)?;
                Ok(match m.get_identity(user, None).await? {
                    None => Value::Null,
                    Some(UserIdentity::Own(i)) => json!({
                        "verified": i.is_verified(),
                        "previously_verified": i.was_previously_verified(),
                        "verification_violation": i.has_verification_violation(),
                    }),
                    Some(UserIdentity::Other(i)) => json!({
                        "verified": i.is_verified(),
                        "previously_verified": i.was_previously_verified(),
                        "verification_violation": i.has_verification_violation(),
                        "pin_violation": i.identity_needs_user_approval(),
                    }),
                })
            }
            "pin" | "withdraw" | "verify_user" => {
                let user = <&UserId>::try_from(text(c, "user")?)?;
                match (op, m.get_identity(user, None).await?.ok_or("no identity")?) {
                    ("pin", UserIdentity::Other(i)) => i.pin_current_master_key().await?,
                    ("withdraw", UserIdentity::Other(i)) => i.withdraw_verification().await?,
                    ("verify_user", UserIdentity::Other(i)) => {
                        return Ok(json!({ "kind": "signatures", "body": i.verify().await?.signed_keys }))
                    }
                    ("verify_user", UserIdentity::Own(i)) => {
                        return Ok(json!({ "kind": "signatures", "body": i.verify().await?.signed_keys }))
                    }
                    _ => return Err("not for our own identity".into()),
                }
                Ok(Value::Null)
            }
            "verify_device" | "local_trust" => {
                let user = <&UserId>::try_from(text(c, "user")?)?;
                let d = m.get_device(user, text(c, "device")?.into(), None).await?.ok_or("no device")?;
                if op == "verify_device" {
                    return Ok(json!({ "kind": "signatures", "body": d.verify().await?.signed_keys }));
                }
                d.set_local_trust(match text(c, "trust")? {
                    "verified" => LocalTrust::Verified,
                    "blacklisted" => LocalTrust::BlackListed,
                    "ignored" => LocalTrust::Ignored,
                    _ => LocalTrust::Unset,
                })
                .await?;
                Ok(Value::Null)
            }
            "request_key" => {
                let event = ruma::serde::Raw::from_json(to_raw_value(&c["event"])?);
                let (cancel, r) = m.request_room_key(&event, <&RoomId>::try_from(text(c, "room")?)?).await?;
                let mut out = Vec::new();
                for r in cancel.iter().chain([&r]) {
                    out.push(request(r.request_id(), r.request())?);
                }
                Ok(json!(out))
            }
            "request_secrets" => Ok(json!(m.query_missing_secrets_from_other_sessions().await?)),
            "request_verification" => {
                let user = <&UserId>::try_from(text(c, "user")?)?;
                let (v, r) = match (c["device"].as_str(), methods(c)?) {
                    (Some(d), with) => {
                        let d = m.get_device(user, d.into(), None).await?.ok_or("no device")?;
                        match with {
                            None => d.request_verification(),
                            Some(with) => d.request_verification_with_methods(with),
                        }
                    }
                    (None, with) => match (m.get_identity(user, None).await?.ok_or("no identity")?, with) {
                        (UserIdentity::Own(i), None) => i.request_verification().await?,
                        (UserIdentity::Own(i), Some(with)) => i.request_verification_with_methods(with).await?,
                        (UserIdentity::Other(_), _) => return Err("name the device".into()),
                    },
                };
                Ok(json!({ "id": v.flow_id().as_str(), "request": step(&r)? }))
            }
            // In a room: first the content, then, when the server has given the event an id, the rest.
            "room_request" => {
                let user = <&UserId>::try_from(text(c, "user")?)?;
                let UserIdentity::Other(i) = m.get_identity(user, None).await?.ok_or("no identity")? else {
                    return Err("our own identity".into());
                };
                match c["event_id"].as_str() {
                    None => Ok(to_value(i.verification_request_content(methods(c)?))?),
                    Some(e) => {
                        let room = <&RoomId>::try_from(text(c, "room")?)?;
                        i.request_verification(room, <&EventId>::try_from(e)?, methods(c)?);
                        Ok(Value::Null)
                    }
                }
            }
            "room_event" => {
                let event: AnyMessageLikeEvent = from_value(c["event"].clone())?;
                m.receive_verification_event(&event).await?;
                Ok(Value::Null)
            }
            "verification" => {
                let (user, id) = (<&UserId>::try_from(text(c, "user")?)?, text(c, "id")?);
                let asked = m.get_verification_request(user, id);
                let sas = m.get_verification(user, id).and_then(Verification::sas_v1);
                let qr = m.get_verification(user, id).and_then(Verification::qr_v1);
                let mut out = Vec::new();
                match text(c, "act")? {
                    "accept" => {
                        let asked = asked.ok_or("no request")?;
                        let r = match methods(c)? {
                            None => asked.accept(),
                            Some(with) => asked.accept_with_methods(with),
                        };
                        out.extend(r.iter().map(step));
                    }
                    "code" => {
                        let qr = asked.ok_or("no request")?.generate_qr_code().await?.ok_or("no code")?;
                        return Ok(json!(Base64::<ruma::serde::base64::Standard, _>::new(qr.to_bytes()?).encode()));
                    }
                    "scan" => {
                        let code: Base64 = Base64::parse(text(c, "code")?)?;
                        let data = QrVerificationData::from_bytes(code.as_bytes())?;
                        let qr = asked.ok_or("no request")?.scan_qr_code(data).await?.ok_or("not now")?;
                        out.extend(qr.reciprocate().iter().map(step));
                    }
                    "confirm_scan" => out.extend(qr.ok_or("no code")?.confirm_scanning().iter().map(step)),
                    "cancel_code" => out.extend(qr.ok_or("no code")?.cancel().iter().map(step)),
                    "start" => out.extend(asked.ok_or("no request")?.start_sas().await?.iter().map(|(_, r)| step(r))),
                    "accept_sas" => out.extend(sas.ok_or("no sas")?.accept().iter().map(step)),
                    "cancel" => out.extend(asked.ok_or("no request")?.cancel().iter().map(step)),
                    "mismatch" => {
                        out.extend(sas.ok_or("no sas")?.cancel_with_code(CancelCode::MismatchedSas).iter().map(step))
                    }
                    "confirm" => {
                        let (requests, signatures) = sas.ok_or("no sas")?.confirm().await?;
                        out.extend(requests.iter().map(step));
                        out.extend(signatures.iter().map(|s| {
                            Ok(json!({ "id": null, "kind": "signatures", "body": s.signed_keys }))
                        }));
                    }
                    other => return Err(format!("no act {other}").into()),
                }
                out.into_iter().collect()
            }
            "verification_state" => {
                let (user, id) = (<&UserId>::try_from(text(c, "user")?)?, text(c, "id")?);
                let sas = m.get_verification(user, id).and_then(Verification::sas_v1);
                let qr = m.get_verification(user, id).and_then(Verification::qr_v1);
                let asked = m.get_verification_request(user, id);
                let info = sas
                    .as_ref()
                    .and_then(|s| s.cancel_info())
                    .or(qr.as_ref().and_then(|q| q.cancel_info()))
                    .or(asked.as_ref().and_then(|r| r.cancel_info()));
                Ok(json!({
                    "request": asked.as_ref().map(|r| match r.state() {
                        VerificationRequestState::Created { .. } => "created",
                        VerificationRequestState::Requested { .. } => "requested",
                        VerificationRequestState::Ready { .. } => "ready",
                        VerificationRequestState::Transitioned { .. } => "transitioned",
                        VerificationRequestState::Done => "done",
                        VerificationRequestState::Cancelled(_) => "cancelled",
                    }),
                    "qr": qr.as_ref().map(|q| match q.state() {
                        QrVerificationState::Started => "started",
                        QrVerificationState::Scanned => "scanned",
                        QrVerificationState::Confirmed => "confirmed",
                        QrVerificationState::Reciprocated => "reciprocated",
                        QrVerificationState::Done { .. } => "done",
                        QrVerificationState::Cancelled(_) => "cancelled",
                    }),
                    "we_started": sas.as_ref().map(|s| s.we_started()),
                    "emoji": sas.as_ref().and_then(|s| s.emoji_index()),
                    "decimals": sas.as_ref().and_then(|s| s.decimals()),
                    "done": sas.as_ref().map(|s| s.is_done()),
                    "cancelled": info.map(|i| json!({ "code": i.cancel_code().as_str(), "by_us": i.cancelled_by_us() })),
                }))
            }
            "bootstrap" => {
                let r = m.bootstrap_cross_signing(c["reset"].as_bool().unwrap_or(false)).await?;
                let keys = &r.upload_signing_keys_req;
                Ok(json!({
                    "keys_upload": r.upload_keys_req.as_ref().map(|r| request(r.request_id(), r.request())).transpose()?,
                    "signing_keys": { "master_key": keys.master_key, "self_signing_key": keys.self_signing_key,
                                      "user_signing_key": keys.user_signing_key },
                    "signatures": r.upload_signatures_req.signed_keys,
                }))
            }
            "export_cross_signing" => Ok(match m.export_cross_signing_keys().await? {
                None => Value::Null,
                Some(k) => json!({ "master": k.master_key, "self_signing": k.self_signing_key,
                                   "user_signing": k.user_signing_key }),
            }),
            "import_cross_signing" => {
                let part = |n: &str| c[n].as_str().map(str::to_owned);
                let status = m
                    .import_cross_signing_keys(CrossSigningKeyExport {
                        master_key: part("master"),
                        self_signing_key: part("self_signing"),
                        user_signing_key: part("user_signing"),
                    })
                    .await?;
                Ok(json!([status.has_master, status.has_self_signing, status.has_user_signing]))
            }
            // A new backup, signed, as the body for the server.
            "backup_create" => {
                let key = BackupDecryptionKey::new();
                let mut info = key.to_backup_info();
                m.backup_machine().sign_backup(&mut info).await?;
                Ok(json!({ "info": info, "key": key.to_base64() }))
            }
            "backup_enable" => {
                let version = text(c, "version")?.to_owned();
                let public = match c["key"].as_str() {
                    None => MegolmV1BackupKey::from_base64(text(c, "public_key")?)?,
                    Some(k) => {
                        let key = BackupDecryptionKey::from_base64(k)?;
                        let public = key.megolm_v1_public_key();
                        m.backup_machine().save_decryption_key(Some(key), Some(version.clone())).await?;
                        public
                    }
                };
                public.set_version(version);
                m.backup_machine().enable_backup_v1(public).await?;
                Ok(Value::Null)
            }
            "backup_verify" => {
                let info: RoomKeyBackupInfo = from_value(c["info"].clone())?;
                let v = m.backup_machine().verify_backup(info, false).await?;
                Ok(json!({ "trusted": v.trusted(), "device": v.device_signature.trusted(),
                           "identity": v.user_identity_signature.trusted() }))
            }
            "backup" => Ok(match m.backup_machine().backup().await? {
                None => Value::Null,
                Some((id, r)) => {
                    json!({ "id": id, "kind": "backup_keys", "body": { "version": r.version, "rooms": r.rooms } })
                }
            }),
            "backup_counts" => {
                let n = m.backup_machine().room_key_counts().await?;
                Ok(json!({ "total": n.total, "backed_up": n.backed_up }))
            }
            // What `GET /room_keys/keys` answered, opened and taken in.
            "backup_import" => {
                let key = BackupDecryptionKey::from_base64(text(c, "key")?)?;
                let rooms: BTreeMap<OwnedRoomId, RoomKeyBackup> = from_value(c["rooms"].clone())?;
                let mut keys = Vec::new();
                for (room, sessions) in rooms {
                    for (id, data) in sessions.sessions {
                        let data: KeyBackupData = data.deserialize()?;
                        let opened = key.decrypt_session_data(data.session_data)?;
                        keys.push(ExportedRoomKey::from_backed_up_room_key(room.clone(), id, opened));
                    }
                }
                let r = m.store().import_room_keys(keys, Some(text(c, "version")?), |_, _| {}).await?;
                Ok(json!({ "new": r.imported_count, "all": r.total_count }))
            }
            "export_keys" => {
                let keys = m.store().export_room_keys(|_| true).await?;
                let rounds = c["rounds"].as_u64().unwrap_or(1000) as u32;
                Ok(json!(encrypt_room_key_export(&keys, text(c, "passphrase")?, rounds)?))
            }
            "import_keys" => {
                let keys = decrypt_room_key_export(text(c, "text")?.as_bytes(), text(c, "passphrase")?)?;
                let r = m.store().import_exported_room_keys(keys, |_, _| {}).await?;
                Ok(json!({ "new": r.imported_count, "all": r.total_count }))
            }
            // Room keys for somebody who is invited: the text of the bundle.
            "bundle_build" => {
                let room = <&RoomId>::try_from(text(c, "room")?)?;
                Ok(to_value(m.store().build_room_key_bundle(room).await?)?)
            }
            // `content` is that of `m.room_key_bundle`.
            "bundle_share" => {
                let user = <&UserId>::try_from(text(c, "user")?)?;
                let content: RoomKeyBundleContent = from_value(c["content"].clone())?;
                let sent = m.share_room_key_bundle_data(user, &CollectStrategy::IdentityBasedStrategy, content).await?;
                sent.iter().map(|r| Ok(json!({ "id": r.txn_id, "kind": "to_device", "body": to_value(r)? }))).collect()
            }
            // Where `user`'s bundle for `room` is, and how to open it.
            "bundle_where" => {
                let (room, user) = (<&RoomId>::try_from(text(c, "room")?)?, <&UserId>::try_from(text(c, "user")?)?);
                Ok(match m.store().get_received_room_key_bundle_data(room, user).await? {
                    None => Value::Null,
                    Some(b) => to_value(&b.bundle_data)?,
                })
            }
            "bundle_receive" => {
                let (room, user) = (<&RoomId>::try_from(text(c, "room")?)?, <&UserId>::try_from(text(c, "user")?)?);
                let info = m.store().get_received_room_key_bundle_data(room, user).await?.ok_or("no bundle")?;
                m.store().receive_room_key_bundle(&info, from_value(c["bundle"].clone())?, |_, _| {}).await?;
                Ok(Value::Null)
            }
            // The code with which the key of a session was kept from this device.
            "withheld" => {
                let room = <&RoomId>::try_from(text(c, "room")?)?;
                Ok(match m.store().get_withheld_info(room, text(c, "session_id")?).await? {
                    None => Value::Null,
                    Some(w) => json!(w.content.withheld_code()),
                })
            }
            other => Err(format!("no operation {other}").into()),
        }
    }
}

fn main() {
    let runtime = tokio::runtime::Builder::new_current_thread().enable_time().build().unwrap();
    let mut peer = Peer::default();
    for line in stdin().lock().lines() {
        let command: Value = serde_json::from_str(&line.unwrap()).unwrap();
        let answer = match runtime.block_on(peer.answer(&command)) {
            Ok(v) => json!({ "ok": v }),
            Err(e) => json!({ "error": e.to_string() }),
        };
        let sorted: BTreeMap<String, Value> = from_value(answer).unwrap();
        let mut out = stdout().lock();
        serde_json::to_writer(&mut out, &sorted).unwrap();
        out.write_all(b"\n").unwrap();
        out.flush().unwrap();
    }
}
