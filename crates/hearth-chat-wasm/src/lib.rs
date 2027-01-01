//! hearth-chat-wasm: the core and the encrypted store in the browser (the web client at `chat.<bd>/app` runs it in
//! a dedicated Web Worker, plan 3.4).
//!
//! **JS-friendly and sans-IO**: every method takes and answers JSON in the realm's wire shapes (`docs/format-v1.md`
//! section 10, `docs/relay-contract-m1.md`), bytes as base64 inside the JSON or as `Uint8Array`, errors as a thrown
//! string. The page does the HTTP (fetch), the storage (IndexedDB, written from [`ChatStore::take_changes`]) and the
//! device secret (a non-extractable WebCrypto HMAC key: `crypto.subtle.sign("HMAC", key, challenge)`), so the module
//! needs no TLS stack and no async.
//!
//! - [`ChatClient`]: one device (MLS state, identity key, trust store): create/add/remove/leave, send, ingest a
//!   `chat-changes` page (a Welcome back into a conversation the device was removed from replaces the old state),
//!   check members against signed device lists, safety numbers and the verified mark (`set_verified`, `is_verified`,
//!   `trust_info`: kept in the client's state), requests, names.
//! - [`ChatStore`]: the encrypted store over a journal (IndexedDB bridge): create/unlock/resume in two steps around
//!   the WebCrypto call, `set_policy`, the passcode change in three steps, `lock` and `lock_hard`, put/get/list, the
//!   search index.
//! - [`core_version`], [`self_test`]: what the page checks before it trusts the module.

use base64::engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD};
use base64::Engine;
use hearth_chat_core::format::devicelist::SignedDeviceList;
use hearth_chat_core::format::envelope::{Body, Envelope};
use hearth_chat_core::format::ids::MessageId;
use hearth_chat_core::{ChangeItem, ChangeKind, CoreError, Device, DirectoryEntry, Event, ListUpdate, Outgoing};
use hearth_chat_store::{
    search, Context, JournalBackend, KdfParams, LockPolicy, MemorySessionKeys, Passcode, PasscodeKind, PendingCreate, PendingUnlock, Rules,
    SessionKeyStore, Store, UnlockWindow,
};
use serde_json::{json, Value};

#[cfg(target_arch = "wasm32")]
use wasm_bindgen::prelude::*;

type Res<T> = Result<T, String>;

fn es<E: std::fmt::Display>(e: E) -> String {
    e.to_string()
}
fn b64(b: &[u8]) -> String {
    STANDARD.encode(b)
}
fn unb64(v: &Value, what: &str) -> Res<Vec<u8>> {
    STANDARD.decode(v.as_str().ok_or_else(|| format!("{what} missing"))?).map_err(|e| format!("{what}: {e}"))
}
fn gid_text(g: &[u8]) -> String {
    URL_SAFE_NO_PAD.encode(g)
}
fn gid_bytes(s: &str) -> Res<Vec<u8>> {
    URL_SAFE_NO_PAD.decode(s).map_err(|_| format!("{s} is not a conversation id"))
}
fn parse(s: &str) -> Res<Value> {
    serde_json::from_str(s).map_err(|e| format!("not JSON: {e}"))
}
fn ids(v: &[hearth_chat_core::format::credential::DeviceIdentity]) -> Value {
    Value::Array(v.iter().map(|m| json!({"address": m.address, "device_id": m.device_id})).collect())
}

/// The core's version.
#[cfg_attr(target_arch = "wasm32", wasm_bindgen)]
pub fn core_version() -> String {
    hearth_chat_core::VERSION.to_string()
}

/// Two devices, one conversation, one message each way, inside this module: "ok" or what failed.
#[cfg_attr(target_arch = "wasm32", wasm_bindgen)]
pub fn self_test() -> String {
    match run_self_test() {
        Ok(()) => "ok".into(),
        Err(e) => e,
    }
}

fn run_self_test() -> Result<(), String> {
    let mut a = Device::new("ann@example.com", "selftest-ann-0000000000").map_err(es)?;
    let mut b = Device::new("bob@example.com", "selftest-bob-0000000000").map_err(es)?;
    let la = a.create_account_identity("web", "self-test", 1).map_err(es)?;
    let lb = b.create_account_identity("web", "self-test", 1).map_err(es)?;
    a.trust_mut().update("bob@example.com", &lb, 1).map_err(es)?;
    b.trust_mut().update("ann@example.com", &la, 1).map_err(es)?;
    let kp = b.key_packages(1, false).map_err(es)?.remove(0);
    let o =
        a.create(&[DirectoryEntry { address: "bob@example.com".into(), device_id: b.device_id().into(), key_package: kp }]).map_err(es)?;
    let gid = b.join(o.welcome.as_ref().ok_or("no welcome")?).map_err(es)?;
    let (m, _) = a.encrypt(&gid, &Envelope::text(MessageId::from_random(a.random().map_err(es)?), 0, "ping")).map_err(es)?;
    match b.process(&gid, &m).map_err(es)? {
        Event::Message { envelope: Envelope { body: Body::Text { text }, .. }, .. } if text == "ping" => {}
        other => return Err(format!("unexpected {other:?}")),
    }
    let (m, _) = b.encrypt(&gid, &Envelope::text(MessageId::from_random(b.random().map_err(es)?), 0, "pong")).map_err(es)?;
    match a.process(&gid, &m).map_err(es)? {
        Event::Message { envelope: Envelope { body: Body::Text { text }, .. }, .. } if text == "pong" => Ok(()),
        other => Err(format!("unexpected {other:?}")),
    }
}

// ---- the device ---------------------------------------------------------------------------------------------------------

/// One device of an account in the browser.
#[cfg_attr(target_arch = "wasm32", wasm_bindgen)]
pub struct ChatClient {
    dev: Device,
}

/// The device ids of a `chat-devices` answer (`{"devices": [...]}` from the relay, `{"items": [...]}`, or a plain list of
/// ids or device objects), revoked ones (`revoked_at` set, or `revoked: true`) left out.
fn relay_device_ids(v: Value) -> Option<Vec<String>> {
    let list = v.get("devices").or_else(|| v.get("items")).cloned().unwrap_or(v);
    Some(
        list.as_array()?
            .iter()
            .filter(|d| d.get("revoked_at").is_none_or(|r| r.is_null()) && !d.get("revoked").and_then(|r| r.as_bool()).unwrap_or(false))
            .filter_map(|d| d.as_str().map(String::from).or_else(|| d.get("device_id").and_then(|x| x.as_str()).map(String::from)))
            .collect(),
    )
}

fn outgoing_commit(o: &Outgoing) -> Value {
    json!({
        "epoch": o.epoch,
        "body": b64(&o.commit),
        "added_devices": o.added,
        "removed_devices": o.removed,
        "welcomes": o.added.iter().map(|d| json!({"device_id": d, "body": b64(o.welcome.as_deref().unwrap_or(&[]))})).collect::<Vec<_>>(),
        // informative, for the page (the relay ignores it): claimed devices left out as not on their account's list
        "skipped_devices": o.skipped,
    })
}

fn entries(claim_answer: &str) -> Res<Vec<DirectoryEntry>> {
    let v = parse(claim_answer)?;
    v["key_packages"]
        .as_array()
        .ok_or("no key_packages in the claim answer")?
        .iter()
        .map(|k| {
            Ok(DirectoryEntry {
                address: k["address"].as_str().unwrap_or("").into(),
                device_id: k["device_id"].as_str().unwrap_or("").into(),
                key_package: unb64(&k["key_package"], "key_package")?,
            })
        })
        .collect()
}

fn event_json(e: &Event) -> Value {
    match e {
        Event::Joined { group_id, epoch, members, inviter, request, problems, replaced } => json!({
            "type": "joined", "group_id": gid_text(group_id), "epoch": epoch, "members": ids(members),
            "inviter": inviter.as_ref().map(|i| i.address.clone()), "request": request,
            "problems": problems.iter().map(|p| p.to_string()).collect::<Vec<_>>(),
            // 0.1.2 (fable-1 F4): this device had state of the conversation; `needs_confirmation`: NOTHING was replaced
            // yet (epoch/members describe the offered copy) -- confirm_replace or decline_replace, the person's choice
            "replaced": replaced.as_ref().map(|r| json!({
                "previous_epoch": r.previous_epoch, "previous_members": ids(&r.previous_members),
                "needs_confirmation": r.needs_confirmation,
            })),
        }),
        Event::Message { group_id, sender, envelope, epoch } => {
            let (text, to, emoji, name) = match &envelope.body {
                Body::Text { text } => (Some(text.clone()), None, None, None),
                Body::Reply { to, text } | Body::Edit { to, text } => (Some(text.clone()), Some(to.to_string()), None, None),
                Body::Reaction { to, emoji } => (None, Some(to.to_string()), Some(emoji.clone()), None),
                Body::Delete { to } => (None, Some(to.to_string()), None, None),
                Body::GroupMeta { name } => (None, None, None, Some(name.clone())),
                Body::Unknown { .. } => (None, None, None, None),
            };
            json!({
                "type": "message", "group_id": gid_text(group_id), "epoch": epoch,
                "sender": {"address": sender.address, "device_id": sender.device_id},
                "id": envelope.id.to_string(), "ts": envelope.ts, "kind": envelope.body.kind(),
                "text": text, "to": to, "emoji": emoji, "name": name,
            })
        }
        Event::Commit { group_id, by, epoch, added, removed, removed_me, problems } => json!({
            "type": "commit", "group_id": gid_text(group_id), "epoch": epoch, "by": by.to_string(),
            "added": ids(added), "removed": ids(removed), "removed_me": removed_me,
            "problems": problems.iter().map(|p| p.to_string()).collect::<Vec<_>>(),
        }),
        Event::Proposal { group_id, by, removes, epoch } => json!({
            "type": "proposal", "group_id": gid_text(group_id), "epoch": epoch, "by": by.to_string(), "removes": ids(removes),
        }),
        Event::Ignored { group_id, what } => json!({"type": "ignored", "group_id": gid_text(group_id), "what": what}),
    }
}

#[cfg_attr(target_arch = "wasm32", wasm_bindgen)]
impl ChatClient {
    /// A new device (after `chat-device-add` gave it its id).
    #[cfg_attr(target_arch = "wasm32", wasm_bindgen(constructor))]
    pub fn new(address: &str, device_id: &str) -> Res<ChatClient> {
        Ok(ChatClient { dev: Device::new(address, device_id).map_err(es)? })
    }
    /// The device from its saved bytes (kept in the [`ChatStore`], never anywhere else).
    pub fn restore(state: &[u8]) -> Res<ChatClient> {
        Ok(ChatClient { dev: Device::restore(state).map_err(es)? })
    }
    pub fn save(&self) -> Vec<u8> {
        self.dev.save()
    }
    pub fn device_id(&self) -> String {
        self.dev.device_id().to_string()
    }
    pub fn address(&self) -> String {
        self.dev.identity().address.clone()
    }
    /// This device's MLS signature key, base64 (what a further device shows the first one to be approved).
    pub fn signature_key(&self) -> String {
        b64(&self.dev.signature_key())
    }

    /// The account's first device: a new identity key. Answers the body of `chat-identity-set`.
    pub fn create_identity(&mut self, kind: &str, label: &str, now_ms: f64) -> Res<String> {
        let s = self.dev.create_account_identity(kind, label, now_ms as u64).map_err(es)?;
        Ok(json!({"identity_key": b64(&s.key), "device_list": b64(&s.to_cbor())}).to_string())
    }
    /// Put a further device (its id and signature key, base64) on the signed list: the next `chat-identity-set` body.
    pub fn approve_device(&mut self, device_id: &str, key_b64: &str, kind: &str, label: &str, now_ms: f64) -> Res<String> {
        let key = STANDARD.decode(key_b64).map_err(es)?;
        let e = hearth_chat_core::format::devicelist::DeviceEntry { id: device_id.into(), key, kind: kind.into(), label: label.into() };
        let s = self.dev.approve_device(e, now_ms as u64).map_err(es)?;
        Ok(json!({"identity_key": b64(&s.key), "device_list": b64(&s.to_cbor())}).to_string())
    }
    /// Take in a `chat-identity` answer: "new", "unchanged", "updated"; throws on a stale, forked or forged list
    /// ("identity-changed: ..." when it is signed by a new identity key: [`ChatClient::accept_identity_change`]).
    pub fn trust_identity(&mut self, address: &str, answer: &str, now_ms: f64) -> Res<String> {
        let v = parse(answer)?;
        let signed = SignedDeviceList::from_cbor(&unb64(&v["device_list"], "device_list")?).map_err(es)?;
        match self.dev.trust_mut().update(address, &signed, now_ms as u64) {
            Ok(ListUpdate::New) => Ok("new".into()),
            Ok(ListUpdate::Unchanged) => Ok("unchanged".into()),
            Ok(ListUpdate::Updated { .. }) => Ok("updated".into()),
            Err(CoreError::IdentityChanged(a)) => Err(format!("identity-changed: {a}")),
            Err(e) => Err(e.to_string()),
        }
    }
    pub fn accept_identity_change(&mut self, address: &str, answer: &str, now_ms: f64) -> Res<()> {
        let v = parse(answer)?;
        let signed = SignedDeviceList::from_cbor(&unb64(&v["device_list"], "device_list")?).map_err(es)?;
        self.dev.trust_mut().accept_identity_change(address, &signed, now_ms as u64).map_err(es)
    }
    /// The body of `chat-keypackages-upload`: `n` key packages and a last resort.
    pub fn key_packages_body(&self, n: u32) -> Res<String> {
        let kps: Vec<String> = self.dev.key_packages(n as usize, false).map_err(es)?.iter().map(|k| b64(k)).collect();
        let lr = b64(&self.dev.key_packages(1, true).map_err(es)?[0]);
        Ok(json!({"key_packages": kps, "last_resort": lr}).to_string())
    }
    /// Start a conversation from a `chat-keypackages-claim` answer (this device's own entry is skipped): the body of
    /// `chat-conversation-create`.
    pub fn create_conversation(&mut self, claim_answer: &str) -> Res<String> {
        let me = self.dev.device_id().to_string();
        let es_: Vec<DirectoryEntry> = entries(claim_answer)?.into_iter().filter(|e| e.device_id != me).collect();
        let o = self.dev.create(&es_).map_err(es)?;
        let c = outgoing_commit(&o);
        Ok(json!({"group_id": gid_text(&o.group_id), "epoch": o.epoch, "devices": o.added, "welcomes": c["welcomes"], "skipped_devices": o.skipped})
            .to_string())
    }
    /// Add the claimed devices not yet in the conversation: the body of `chat-commit`.
    pub fn add(&mut self, group_id: &str, claim_answer: &str) -> Res<String> {
        let gid = gid_bytes(group_id)?;
        let have: Vec<String> = self.dev.members(&gid).map_err(es)?.into_iter().map(|m| m.device_id).collect();
        let es_: Vec<DirectoryEntry> = entries(claim_answer)?.into_iter().filter(|e| !have.contains(&e.device_id)).collect();
        Ok(outgoing_commit(&self.dev.add(&gid, &es_).map_err(es)?).to_string())
    }
    pub fn remove_account(&mut self, group_id: &str, address: &str) -> Res<String> {
        Ok(outgoing_commit(&self.dev.remove_account(&gid_bytes(group_id)?, address).map_err(es)?).to_string())
    }
    /// Leave: the bodies for `chat-proposal`, one per device of this account in the conversation.
    pub fn leave(&mut self, group_id: &str) -> Res<String> {
        let ps = self.dev.leave(&gid_bytes(group_id)?).map_err(es)?;
        Ok(Value::Array(ps.iter().map(|p| json!({"epoch": p.epoch, "body": b64(&p.body)})).collect()).to_string())
    }
    /// Commit the members' pending leaves: a `chat-commit` body, or "null".
    pub fn commit_pending(&mut self, group_id: &str) -> Res<String> {
        Ok(match self.dev.commit_pending(&gid_bytes(group_id)?).map_err(es)? {
            Some(o) => outgoing_commit(&o).to_string(),
            None => "null".into(),
        })
    }
    pub fn commit_accepted(&mut self, group_id: &str) -> Res<()> {
        self.dev.commit_accepted(&gid_bytes(group_id)?).map_err(es)
    }
    pub fn commit_refused(&mut self, group_id: &str) -> Res<()> {
        self.dev.commit_refused(&gid_bytes(group_id)?).map_err(es)
    }
    fn send_env(&mut self, gid: &[u8], env: &Envelope) -> Res<String> {
        let (ct, epoch) = self.dev.encrypt(gid, env).map_err(es)?;
        let client_id = URL_SAFE_NO_PAD.encode(self.dev.random::<12>().map_err(es)?);
        Ok(json!({"epoch": epoch, "body": b64(&ct), "client_id": client_id, "id": env.id.to_string()}).to_string())
    }
    /// A text (or with `reply_to`, a reply): the body of `chat-send` (plus `id`, the message id, for the page only).
    pub fn send_text(&mut self, group_id: &str, text: &str, reply_to: Option<String>, now_ms: f64) -> Res<String> {
        let gid = gid_bytes(group_id)?;
        let body = match reply_to {
            Some(r) => Body::Reply { to: MessageId::parse(&r).map_err(es)?, text: text.into() },
            None => Body::Text { text: text.into() },
        };
        let env = Envelope { id: MessageId::from_random(self.dev.random().map_err(es)?), ts: now_ms as u64, body };
        self.send_env(&gid, &env)
    }
    pub fn react(&mut self, group_id: &str, to: &str, emoji: &str, now_ms: f64) -> Res<String> {
        let gid = gid_bytes(group_id)?;
        let env = Envelope {
            id: MessageId::from_random(self.dev.random().map_err(es)?),
            ts: now_ms as u64,
            body: Body::Reaction { to: MessageId::parse(to).map_err(es)?, emoji: emoji.into() },
        };
        self.send_env(&gid, &env)
    }
    pub fn rename(&mut self, group_id: &str, name: &str, now_ms: f64) -> Res<String> {
        let gid = gid_bytes(group_id)?;
        let env = self.dev.rename(&gid, name, now_ms as u64).map_err(es)?;
        self.send_env(&gid, &env)
    }
    /// Take in a `chat-changes` / `chat-wait` page: `{"events": [...], "errors": [...], "lists_needed": [...]}`.
    /// Fetch `chat-identity` for each address of `lists_needed`, [`ChatClient::trust_identity`] it, then
    /// [`ChatClient::check_group`].
    ///
    /// A page whose bodies are over 4 MiB together is refused whole, an item over 1 MiB is an error of its own (0.1.2).
    pub fn ingest(&mut self, page: &str) -> Res<String> {
        if page.len() > hearth_chat_core::MAX_PAGE_BYTES / 3 * 4 + 1024 * 1024 {
            return Err("a chat-changes page over the 4 MiB a client takes".into());
        }
        let page = parse(page)?;
        let total: usize =
            page["items"].as_array().into_iter().flatten().map(|it| it["body"].as_str().map(|b| b.len() / 4 * 3).unwrap_or(0)).sum();
        if total > hearth_chat_core::MAX_PAGE_BYTES {
            return Err("a chat-changes page over the 4 MiB a client takes".into());
        }
        let mut results = vec![];
        let mut errors = vec![];
        for it in page["items"].as_array().cloned().unwrap_or_default() {
            let kind = ChangeKind::parse(it["kind"].as_str().unwrap_or("")).ok_or("an item of an unknown kind")?;
            let strs =
                |k: &str| -> Vec<String> { it[k].as_array().into_iter().flatten().filter_map(|x| x.as_str().map(String::from)).collect() };
            let item = ChangeItem {
                seq: it["seq"].as_str().and_then(|s| s.rsplit('.').next()).and_then(|s| s.parse().ok()).or(it["seq"].as_u64()).unwrap_or(0),
                kind,
                group_id: gid_bytes(it["group_id"].as_str().unwrap_or(""))?,
                body: unb64(&it["body"], "body")?,
                sender_device: it["sender_device"].as_str().map(String::from),
                added_devices: strs("added_devices"),
                removed_devices: strs("removed_devices"),
                request: it["request"].as_bool().unwrap_or(false),
            };
            let r = self.dev.ingest_one(&item);
            if let Err(e) = &r {
                errors.push(json!({"group_id": gid_text(&item.group_id), "seq": item.seq, "error": e.to_string()}));
            }
            results.push(r);
        }
        let need = Device::lists_needed(&results);
        let events: Vec<Value> = results.iter().flatten().map(event_json).collect();
        Ok(json!({"events": events, "errors": errors, "lists_needed": need}).to_string())
    }
    /// The members not vouched for by their account's signed list (empty: all are).
    pub fn check_group(&self, group_id: &str) -> Res<String> {
        let ps = self.dev.check_group(&gid_bytes(group_id)?).map_err(es)?;
        Ok(Value::Array(ps.iter().map(|p| Value::String(p.to_string())).collect()).to_string())
    }
    /// This device's conversations: id, epoch, name, request, members, active.
    pub fn conversations(&self) -> Res<String> {
        let mut out = vec![];
        for g in self.dev.groups() {
            let info = self.dev.info(&g).map_err(es)?;
            out.push(json!({
                "group_id": gid_text(&g), "epoch": self.dev.epoch(&g).map_err(es)?, "name": info.name, "request": info.request,
                "active": self.dev.is_active(&g).map_err(es)?,
                // the local view: members vouched for by their account's list (stale and untrusted ones left out)
                "members": ids(&self.dev.listed_members(&g).map_err(es)?),
                "all_members": ids(&self.dev.members(&g).map_err(es)?),
                "stale_devices": ids(&self.dev.stale_members(&g).map_err(es)?),
            }));
        }
        Ok(Value::Array(out).to_string())
    }
    /// After setting chat up again with a new identity: of this account's devices the relay holds (`chat-devices`
    /// answer, or a JSON list of ids), the ones not on the new signed list -- remove each with `chat-device-remove`.
    /// Answers a JSON list of device ids.
    pub fn stale_own_devices(&self, devices_json: &str) -> Res<String> {
        let ids = relay_device_ids(parse(devices_json)?).ok_or("a list of devices")?;
        // 0.1.2: an error without this account's own signed list (never "every other device")
        Ok(json!(self.dev.stale_own_devices(&ids).map_err(es)?).to_string())
    }
    /// Members of a conversation whose account's current list does not name them (JSON list of {address, device_id}).
    pub fn stale_members(&self, group_id: &str) -> Res<String> {
        Ok(ids(&self.dev.stale_members(&gid_bytes(group_id)?).map_err(es)?).to_string())
    }
    /// Commit the removal of the stale members: a `chat-commit` body, or "null". A person's action, never a timer.
    /// 0.1.2: `now_ms` (required) -- each stale member's account list must have been fetched again
    /// ([`ChatClient::trust_identity`]) within two minutes of it, else an error naming the addresses to fetch first.
    pub fn remove_stale(&mut self, group_id: &str, now_ms: f64) -> Res<String> {
        if !(now_ms.is_finite() && now_ms > 0.0) {
            return Err("remove_stale needs the time (now_ms) since 0.1.2".into());
        }
        Ok(match self.dev.remove_stale(&gid_bytes(group_id)?, now_ms as u64).map_err(es)? {
            Some(o) => outgoing_commit(&o).to_string(),
            None => "null".into(),
        })
    }
    /// The Welcomes kept aside (0.1.2): each would replace this device's live state of a conversation. JSON list of
    /// `{"group_id", "epoch", "members", "inviter", "previous_epoch"}`.
    pub fn pending_replacements(&self) -> String {
        Value::Array(
            self.dev
                .pending_replacements()
                .iter()
                .filter_map(|g| self.dev.pending_replacement(g))
                .map(|p| {
                    json!({"group_id": gid_text(&p.group_id), "epoch": p.epoch, "members": ids(&p.members),
                           "inviter": p.inviter.as_ref().map(|i| i.to_string()), "previous_epoch": p.previous_epoch})
                })
                .collect(),
        )
        .to_string()
    }
    /// The person chose the offered copy: the own state is dropped, the kept Welcome joined; answers the `joined`
    /// event (JSON). Save the client after it.
    pub fn confirm_replace(&mut self, group_id: &str) -> Res<String> {
        Ok(event_json(&self.dev.confirm_replace(&gid_bytes(group_id)?).map_err(es)?).to_string())
    }
    /// The person kept their own copy: the kept Welcome is dropped.
    pub fn decline_replace(&mut self, group_id: &str) -> Res<()> {
        self.dev.decline_replace(&gid_bytes(group_id)?).map_err(es)
    }
    pub fn accept(&mut self, group_id: &str) -> Res<()> {
        self.dev.accept(&gid_bytes(group_id)?).map_err(es)
    }
    pub fn forget(&mut self, group_id: &str) -> Res<()> {
        self.dev.forget(&gid_bytes(group_id)?).map_err(es)
    }
    /// Mark an account verified (the person compared the safety number) or not. Kept in the client's state (the trust
    /// store), so it is saved with [`ChatStore::save_client`]; a change of the account's identity key drops it.
    pub fn set_verified(&mut self, address: &str, verified: bool) -> Res<()> {
        self.dev.trust_mut().set_verified(address, verified).map_err(es)
    }
    pub fn is_verified(&self, address: &str) -> bool {
        self.dev.trust().get(address).map(|k| k.verified).unwrap_or(false)
    }
    /// What this device knows of an account: `{"address", "known", "verified", "key_changed", "version", "devices":
    /// [{"device_id", "label", "kind"}]}` (`known: false` and nothing else when no list was taken in).
    pub fn trust_info(&self, address: &str) -> String {
        match self.dev.trust().get(address) {
            None => json!({"address": address.trim().to_lowercase(), "known": false}).to_string(),
            Some(k) => json!({
                "address": k.address, "known": true, "verified": k.verified, "key_changed": k.key_changed, "version": k.list.version,
                "devices": k.list.devices.iter().map(|d| json!({"device_id": d.id, "label": d.label, "kind": d.kind})).collect::<Vec<_>>(),
            })
            .to_string(),
        }
    }
    /// The 60-digit safety number with an address, as twelve groups of five.
    pub fn safety_number(&self, address: &str) -> Res<String> {
        Ok(hearth_chat_core::format::safety::display(&self.dev.safety_number(address).map_err(es)?))
    }
}

// ---- the encrypted store ----------------------------------------------------------------------------------------------

fn ctx(now_ms: f64, boot: &str) -> Context {
    // the browser has no clock nobody can set: the delays run on the wall clock, from the latest time the store saw
    Context { now_ms: now_ms as u64, boot_session_id: boot.to_string(), mono_ms: None }
}

/// The challenge whose answer by the device key (HMAC, WebCrypto) keys the store's lock counters (0.1.2): one per
/// device, the same every time. Ask the key once per page load and hand the answer to
/// [`ChatStore::set_counter_key`] before creating, unlocking or resuming.
#[cfg_attr(target_arch = "wasm32", wasm_bindgen)]
pub fn counter_challenge() -> Vec<u8> {
    hearth_chat_store::counter_challenge().to_vec()
}

/// The cached unlock's session secret, held by the wrapper so the page can keep it in `sessionStorage` (a closed
/// browser forgets it: the restart rule) -- never in the IndexedDB records.
#[derive(Default, Clone)]
struct PageSessionKeys(std::sync::Arc<MemorySessionKeys>);

impl SessionKeyStore for PageSessionKeys {
    fn put(&self, name: &str, secret: &[u8; 32], ttl_ms: u64) -> hearth_chat_store::Result<()> {
        self.0.put(name, secret, ttl_ms)
    }
    fn get(&self, name: &str) -> hearth_chat_store::Result<Option<zeroize::Zeroizing<[u8; 32]>>> {
        self.0.get(name)
    }
    fn remove(&self, name: &str) -> hearth_chat_store::Result<()> {
        self.0.remove(name)
    }
}
/// The passcode under the STRICT rule (0.2.0): `words` (4 or more words of the list; what Hearth generated), `animals`
/// (exactly 10), or `passphrase` (rated High). `pin` is refused.
fn passcode(kind: &str, text: &str) -> Res<Passcode> {
    let k = PasscodeKind::parse(kind).ok_or("the passcode kind is words, animals or passphrase")?;
    Passcode::parse(k, text, &Rules::strict()).map_err(es)
}

/// Four random words for a new Hearth passcode, as a JSON array of strings: drawn by the core from the browser's
/// CSPRNG (`crypto.getRandomValues`), uniformly, 51.7 bits. The one function every client calls; a page must never
/// make up words or offer a shuffle of its own.
#[cfg_attr(target_arch = "wasm32", wasm_bindgen)]
pub fn generate_passcode_words() -> Res<String> {
    Ok(json!(hearth_chat_store::words::generate_passcode_words().map_err(es)?).to_string())
}

/// What a person typed (or a scanned recovery QR) as the canonical words: lowercase, single spaces; an error sentence
/// (never the word itself) otherwise.
#[cfg_attr(target_arch = "wasm32", wasm_bindgen)]
pub fn normalize_passcode_words(text: &str) -> Res<String> {
    hearth_chat_store::words::normalize_words(text).map_err(es)
}

/// The right shape (4 or more words, every one on the list)? The number of words, or an error sentence.
#[cfg_attr(target_arch = "wasm32", wasm_bindgen)]
pub fn check_passcode_words_shape(text: &str) -> Res<u32> {
    hearth_chat_store::words::check_words_shape(text).map(|n| n as u32).map_err(es)
}

/// The list the words come from, as a JSON array (7,772 words, sorted): for type-ahead.
#[cfg_attr(target_arch = "wasm32", wasm_bindgen)]
pub fn passcode_wordlist() -> String {
    json!(hearth_chat_store::words::wordlist()).to_string()
}

/// The strict rule in numbers, as JSON: `{allow_pin, min_words, generated_words, wordlist_len, kdf_memory_kib}`.
#[cfg_attr(target_arch = "wasm32", wasm_bindgen)]
pub fn passcode_rules() -> String {
    let r = Rules::strict();
    json!({"allow_pin": r.allow_pin, "min_words": r.min_words, "generated_words": hearth_chat_store::words::GENERATED_WORDS,
        "wordlist_len": hearth_chat_store::words::WORDLIST_LEN, "kdf_memory_kib": KdfParams::DEFAULT.m_kib})
    .to_string()
}

/// The recovery sheet's content as JSON: `{title, words, words_line, qr_payload, warning, made_on}`. `words_json` is a
/// JSON array of the words. The QR payload is `hearth-words:v1:` and the words joined by hyphens. Nothing is kept.
#[cfg_attr(target_arch = "wasm32", wasm_bindgen)]
pub fn recovery_sheet(words_json: &str, address: &str, date: &str) -> Res<String> {
    let words: Vec<String> = serde_json::from_str(words_json).map_err(|_| "the words are a JSON array of strings".to_string())?;
    let s = hearth_chat_store::words::recovery_sheet(&words, address, date).map_err(es)?;
    Ok(json!({"title": s.title, "words": s.words, "words_line": s.words_line, "qr_payload": s.qr_payload, "warning": s.warning,
        "made_on": s.made_on})
    .to_string())
}

/// The words of a scanned recovery QR payload as a JSON array; an error when it is not one.
#[cfg_attr(target_arch = "wasm32", wasm_bindgen)]
pub fn parse_recovery_qr(payload: &str) -> Res<String> {
    Ok(json!(hearth_chat_store::words::parse_qr_payload(payload).map_err(es)?).to_string())
}

/// Erase the local chat store without opening it (any format, any parameters): what the page calls when the server
/// says chat was reset. Answers the same JSON as [`ChatStore::take_changes`] (`{"cleared": true, "changes": []}`): the
/// page clears its IndexedDB store of records and starts again from nothing; nothing is migrated.
#[cfg_attr(target_arch = "wasm32", wasm_bindgen)]
pub fn wipe_local_chat_store() -> Res<String> {
    let mut b = JournalBackend::load(vec![]);
    hearth_chat_store::wipe_local_chat_store(&mut b).map_err(es)?;
    let (cleared, changes) = b.take_changes();
    Ok(json!({"cleared": cleared, "changes": changes.iter().map(|(n, v)| json!([n, v.as_ref().map(|x| b64(x))])).collect::<Vec<_>>()})
        .to_string())
}
fn mixed32(b: &[u8]) -> Res<[u8; 32]> {
    b.try_into().map_err(|_| "the device secret's answer is 32 bytes".to_string())
}

/// The encrypted store in the browser, over a journal the page writes to IndexedDB.
#[cfg_attr(target_arch = "wasm32", wasm_bindgen)]
pub struct ChatStore {
    store: Option<Store<JournalBackend>>,
    fresh: Option<JournalBackend>,
    pending_create: Option<PendingCreate>,
    pending_unlock: Option<PendingUnlock>,
    session_salt: Option<[u8; 16]>,
    /// a passcode change in progress: the new passcode (until the old one is checked), then its pending wrap
    change_new: Option<Passcode>,
    pending_rewrap: Option<PendingCreate>,
    /// The device key's answer to [`counter_challenge`] ([`ChatStore::set_counter_key`]).
    counter_key: Option<[u8; 32]>,
    sessions: PageSessionKeys,
}

#[cfg_attr(target_arch = "wasm32", wasm_bindgen)]
impl ChatStore {
    /// Open the records the page kept (`[[name, base64], ...]` from IndexedDB; `[]` for none).
    pub fn load(records: &str) -> Res<ChatStore> {
        let v = parse(records)?;
        let mut recs = vec![];
        for r in v.as_array().ok_or("records are a list")? {
            recs.push((r[0].as_str().ok_or("a record's name")?.to_string(), unb64(&r[1], "a record")?));
        }
        let backend = JournalBackend::load(recs);
        let sessions = PageSessionKeys::default();
        let (store, fresh) = if Store::exists(&backend).map_err(es)? {
            let mut s = Store::open(backend).map_err(es)?;
            s.set_session_keys(Box::new(sessions.clone()));
            (Some(s), None)
        } else {
            (None, Some(backend))
        };
        Ok(ChatStore {
            store,
            fresh,
            pending_create: None,
            pending_unlock: None,
            session_salt: None,
            change_new: None,
            pending_rewrap: None,
            counter_key: None,
            sessions,
        })
    }
    /// The device key's answer to [`counter_challenge`] (0.1.2): call it right after [`ChatStore::load`], before
    /// `finish_create`, `begin_unlock` or `resume_challenge`. Checks the lock counters against their MAC (an edited
    /// counter is "tampered with": the longest delay is armed).
    pub fn set_counter_key(&mut self, mixed: &[u8], now_ms: f64, boot: &str) -> Res<()> {
        let m = mixed32(mixed)?;
        self.counter_key = Some(m);
        match self.store.as_mut() {
            Some(s) => s.set_counter_key(&m, &ctx(now_ms, boot)).map_err(es),
            None => Ok(()),
        }
    }
    /// After `cache_unlock` (daily / weekly): the session secret the page keeps in `sessionStorage` -- never in
    /// IndexedDB -- and hands back with [`ChatStore::set_session_secret`] after a reload, before `resume_challenge`.
    /// Without it, a reload needs the passcode. `undefined` when there is none.
    pub fn session_secret(&mut self) -> Res<Option<Vec<u8>>> {
        let name = self.s()?.session_key_name().map_err(es)?;
        Ok(self.sessions.get(&name).map_err(es)?.map(|k| k.to_vec()))
    }
    pub fn set_session_secret(&mut self, secret: &[u8]) -> Res<()> {
        let a: [u8; 32] = secret.try_into().map_err(|_| "a session secret is 32 bytes".to_string())?;
        let name = self.s()?.session_key_name().map_err(es)?;
        self.sessions.put(&name, &a, 0).map_err(es)
    }
    pub fn exists(&self) -> bool {
        self.store.is_some()
    }
    fn s(&mut self) -> Res<&mut Store<JournalBackend>> {
        self.store.as_mut().ok_or_else(|| "no chat store yet: create one (setting a passcode)".to_string())
    }
    /// Setting the passcode (first use). `window`: every-open | daily | weekly. Answers the challenge for the device
    /// key; then [`ChatStore::finish_create`] with `HMAC(device key, challenge)`.
    pub fn begin_create(&mut self, kind: &str, text: &str, window: &str, wipe_after: u32) -> Res<Vec<u8>> {
        let w = UnlockWindow::parse(window).ok_or("the window is every-open, daily or weekly")?;
        let policy = LockPolicy { window: w, wipe_after: if wipe_after == 0 { None } else { Some(wipe_after) } };
        let p = Store::<JournalBackend>::begin_create(&passcode(kind, text)?, KdfParams::DEFAULT, policy).map_err(es)?;
        let ch = p.challenge().to_vec();
        self.pending_create = Some(p);
        Ok(ch)
    }
    pub fn finish_create(&mut self, mixed: &[u8], now_ms: f64, boot: &str) -> Res<()> {
        let p = self.pending_create.take().ok_or("begin_create first")?;
        let ck = self.counter_key.ok_or("set_counter_key(HMAC(device key, counter_challenge())) first (0.1.2)")?;
        let backend = self.fresh.take().ok_or("a store exists already")?;
        let mut s = Store::finish_create(backend, p, &mixed32(mixed)?, &ck, &ctx(now_ms, boot)).map_err(es)?;
        s.set_session_keys(Box::new(self.sessions.clone()));
        self.store = Some(s);
        Ok(())
    }
    pub fn begin_unlock(&mut self, kind: &str, text: &str, now_ms: f64, boot: &str) -> Res<Vec<u8>> {
        let p = passcode(kind, text)?;
        let pend = self.s()?.begin_unlock(&p, &ctx(now_ms, boot)).map_err(es)?;
        let ch = pend.challenge().to_vec();
        self.pending_unlock = Some(pend);
        Ok(ch)
    }
    pub fn finish_unlock(&mut self, mixed: &[u8], now_ms: f64, boot: &str) -> Res<()> {
        let p = self.pending_unlock.take().ok_or("begin_unlock first")?;
        let m = mixed32(mixed)?;
        self.s()?.finish_unlock(p, &m, None, &ctx(now_ms, boot)).map_err(es)
    }
    /// For a window other than every-open, after an unlock: the challenge to cache this unlock for this boot.
    pub fn session_challenge(&mut self, now_ms: f64, boot: &str) -> Res<Vec<u8>> {
        let (salt, ch) = self.s()?.session_challenge(&ctx(now_ms, boot)).map_err(es)?;
        self.session_salt = Some(salt);
        Ok(ch.to_vec())
    }
    pub fn cache_unlock(&mut self, mixed: &[u8], now_ms: f64, boot: &str) -> Res<()> {
        let salt = self.session_salt.take().ok_or("session_challenge first")?;
        let m = mixed32(mixed)?;
        self.s()?.cache_unlock(salt, &m, &ctx(now_ms, boot)).map_err(es)
    }
    /// Reopen within the window without the passcode (never after a restart): the challenge, then
    /// [`ChatStore::finish_resume`].
    pub fn resume_challenge(&mut self, now_ms: f64, boot: &str) -> Res<Vec<u8>> {
        Ok(self.s()?.resume_challenge(&ctx(now_ms, boot)).map_err(es)?.to_vec())
    }
    pub fn finish_resume(&mut self, mixed: &[u8], now_ms: f64, boot: &str) -> Res<()> {
        let m = mixed32(mixed)?;
        self.s()?.finish_resume(&m, &ctx(now_ms, boot)).map_err(es)
    }
    /// Change the window (every-open | daily | weekly) and the wipe (0 = off, else at least 5). The store must be
    /// unlocked; the cached unlock goes (the next unlock writes one for the new window).
    pub fn set_policy(&mut self, window: &str, wipe_after: u32) -> Res<()> {
        let w = UnlockWindow::parse(window).ok_or("the window is every-open, daily or weekly")?;
        self.s()?.set_policy(LockPolicy { window: w, wipe_after: if wipe_after == 0 { None } else { Some(wipe_after) } }).map_err(es)
    }
    /// Change the passcode, in three calls around the two WebCrypto signatures (the store is not rebuilt; the data
    /// key stays): `ch1 = begin_change_passcode(old_kind, old, new_kind, new, now, boot)`;
    /// `ch2 = continue_change_passcode(HMAC(key, ch1), now, boot)` (checks the old passcode: a wrong one counts like
    /// any wrong unlock); `finish_change_passcode(HMAC(key, ch2))`. The cached unlock goes.
    pub fn begin_change_passcode(&mut self, old_kind: &str, old: &str, new_kind: &str, new: &str, now_ms: f64, boot: &str) -> Res<Vec<u8>> {
        let newp = passcode(new_kind, new)?;
        let ch = self.begin_unlock(old_kind, old, now_ms, boot)?;
        self.change_new = Some(newp);
        self.pending_rewrap = None;
        Ok(ch)
    }
    pub fn continue_change_passcode(&mut self, mixed_old: &[u8], now_ms: f64, boot: &str) -> Res<Vec<u8>> {
        let newp = self.change_new.take().ok_or("begin_change_passcode first")?;
        self.finish_unlock(mixed_old, now_ms, boot)?;
        let p = self.s()?.begin_rewrap(&newp, KdfParams::DEFAULT).map_err(es)?;
        let ch = p.challenge().to_vec();
        self.pending_rewrap = Some(p);
        Ok(ch)
    }
    pub fn finish_change_passcode(&mut self, mixed_new: &[u8]) -> Res<()> {
        let p = self.pending_rewrap.take().ok_or("continue_change_passcode first")?;
        let m = mixed32(mixed_new)?;
        self.s()?.finish_rewrap(p, &m).map_err(es)
    }
    /// Lock AND forget the cached unlock: the next open -- a reload in the same session included -- needs the passcode.
    pub fn lock_hard(&mut self) -> Res<()> {
        match self.store.as_mut() {
            Some(s) => s.lock_hard().map_err(es),
            None => Ok(()),
        }
    }
    /// Zero the keys in memory (the cached unlock, if the window keeps one, stays: see [`ChatStore::lock_hard`]).
    pub fn lock(&mut self) {
        if let Some(s) = self.store.as_mut() {
            s.lock()
        }
    }
    pub fn is_locked(&self) -> bool {
        self.store.as_ref().map(|s| s.is_locked()).unwrap_or(true)
    }
    /// The lock screen's facts: locked, kind, window, failed, retry_in_ms, resumable.
    pub fn status(&mut self, now_ms: f64, boot: &str) -> Res<String> {
        let st = self.s()?.status(&ctx(now_ms, boot)).map_err(es)?;
        Ok(json!({
            "locked": st.locked, "kind": st.kind.as_str(), "window": st.window.as_str(), "wipe_after": st.wipe_after,
            "failed": st.failed, "retry_in_ms": st.retry_in_ms, "resumable": st.resumable,
            "counters_verified": st.counters_verified, "generation": st.generation,
        })
        .to_string())
    }
    pub fn put(&mut self, ns: &str, key: &str, value: &[u8]) -> Res<()> {
        self.s()?.put(ns, key.as_bytes(), value).map_err(es)
    }
    pub fn get(&mut self, ns: &str, key: &str) -> Res<Option<Vec<u8>>> {
        Ok(self.s()?.get(ns, key.as_bytes()).map_err(es)?.map(|v| v.to_vec()))
    }
    pub fn delete(&mut self, ns: &str, key: &str) -> Res<()> {
        self.s()?.delete(ns, key.as_bytes()).map_err(es)
    }
    /// The keys of a namespace, as a JSON list of strings.
    pub fn keys(&mut self, ns: &str) -> Res<String> {
        let l = self.s()?.list(ns).map_err(es)?;
        Ok(Value::Array(l.keys().map(|k| Value::String(String::from_utf8_lossy(k).into())).collect()).to_string())
    }
    pub fn index(&mut self, doc: &str, text: &str) -> Res<()> {
        search::index(self.s()?, doc.as_bytes(), text).map_err(es)
    }
    pub fn search(&mut self, query: &str) -> Res<String> {
        let r = search::search(self.s()?, query).map_err(es)?;
        Ok(Value::Array(r.iter().map(|k| Value::String(String::from_utf8_lossy(k).into())).collect()).to_string())
    }
    /// The changes to write to IndexedDB: `{"cleared": bool, "changes": [[name, base64 | null], ...]}`.
    /// Unlocked, the records written since the last call are flushed first (0.1.2: the header's generation and record
    /// digest go with them, so the records and the header in IndexedDB always describe each other).
    pub fn take_changes(&mut self) -> String {
        if let Some(s) = self.store.as_mut() {
            if !s.is_locked() {
                let _ = s.flush();
            }
        }
        let (cleared, changes) = match (self.store.as_mut(), self.fresh.as_mut()) {
            (Some(s), _) => s.backend_mut().take_changes(),
            (None, Some(f)) => f.take_changes(),
            _ => (false, vec![]),
        };
        json!({"cleared": cleared, "changes": changes.iter().map(|(n, v)| json!([n, v.as_ref().map(|b| b64(b))])).collect::<Vec<_>>()})
            .to_string()
    }
    /// Keep a device's state in the store.
    pub fn save_client(&mut self, client: &ChatClient) -> Res<()> {
        self.put("state", "device", &client.save())
    }
    pub fn load_client(&mut self) -> Res<Option<ChatClient>> {
        match self.get("state", "device")? {
            Some(b) => Ok(Some(ChatClient::restore(&b)?)),
            None => Ok(None),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const WORDS: &str = "abacus zoning hurry mango";
    const NEW_WORDS: &str = "abdomen zoom hurry mango";

    #[test]
    fn the_words_surface() {
        let w: Vec<String> = serde_json::from_str(&generate_passcode_words().unwrap()).unwrap();
        assert_eq!(w.len(), 4);
        assert_eq!(normalize_passcode_words(&w.join(" - ").to_uppercase()).unwrap(), w.join(" "));
        assert_eq!(check_passcode_words_shape(&w.join("-")).unwrap(), 4);
        assert!(check_passcode_words_shape("abacus zoning").is_err());
        let sheet: Value = parse(&recovery_sheet(&json!(w).to_string(), "ann@example.com", "31 December 2026").unwrap()).unwrap();
        assert_eq!(sheet["qr_payload"], format!("hearth-words:v1:{}", w.join("-")));
        let back: Vec<String> = serde_json::from_str(&parse_recovery_qr(sheet["qr_payload"].as_str().unwrap()).unwrap()).unwrap();
        assert_eq!(back, w);
        assert_eq!(parse(&passcode_rules()).unwrap()["kdf_memory_kib"], 262144);
        assert_eq!(parse(&passcode_wordlist()).unwrap().as_array().unwrap().len(), 7772);
        assert_eq!(parse(&wipe_local_chat_store().unwrap()).unwrap()["cleared"], true);
        assert!(passcode("pin", "40291733").is_err());
        assert!(passcode("animals", "dog cat gerbil hamster monkey elephant giraffe penguin badger").is_err(), "9 animals");
    }

    #[test]
    fn self_test_passes_natively() {
        assert_eq!(super::self_test(), "ok");
    }

    #[test]
    fn the_surface_round_trips_natively() {
        // the same calls the Node test makes, natively: two clients, a claim answer, a page
        let mut a = ChatClient::new("ann@example.com", "ann-device-000000000000").unwrap();
        let mut b = ChatClient::new("bob@example.com", "bob-device-000000000000").unwrap();
        let ia = a.create_identity("web", "a", 1.0).unwrap();
        let ib = b.create_identity("web", "b", 1.0).unwrap();
        assert_eq!(a.trust_identity("bob@example.com", &ib, 1.0).unwrap(), "new");
        assert_eq!(b.trust_identity("ann@example.com", &ia, 1.0).unwrap(), "new");
        let kp: Value = parse(&b.key_packages_body(1).unwrap()).unwrap();
        let claim =
            json!({"key_packages": [{"address": "bob@example.com", "device_id": b.device_id(), "key_package": kp["key_packages"][0]}]});
        let create: Value = parse(&a.create_conversation(&claim.to_string()).unwrap()).unwrap();
        let gid = create["group_id"].as_str().unwrap().to_string();
        let page = json!({"items": [{"seq": "c1.1", "kind": "welcome", "group_id": gid, "body": create["welcomes"][0]["body"]}]});
        let r: Value = parse(&b.ingest(&page.to_string()).unwrap()).unwrap();
        assert_eq!(r["events"][0]["type"], "joined");
        let sent: Value = parse(&a.send_text(&gid, "hello", None, 2.0).unwrap()).unwrap();
        let page =
            json!({"items": [{"seq": "c1.2", "kind": "app", "group_id": gid, "body": sent["body"], "sender_device": a.device_id()}]});
        let r: Value = parse(&b.ingest(&page.to_string()).unwrap()).unwrap();
        assert_eq!(r["events"][0]["text"], "hello");
        assert_eq!(a.safety_number("bob@example.com").unwrap(), b.safety_number("ann@example.com").unwrap());

        // the store, two steps around the "WebCrypto" call
        let dev = hearth_chat_store::SecretBytes::new([4; 32]);
        use hearth_chat_store::DeviceSecret;
        let mut s = ChatStore::load("[]").unwrap();
        let ck = dev.mix(&counter_challenge().try_into().unwrap()).unwrap();
        s.set_counter_key(&ck, 10.0, "boot").unwrap();
        let ch = s.begin_create("words", WORDS, "daily", 0).unwrap();
        s.finish_create(&dev.mix(&ch.try_into().unwrap()).unwrap(), 10.0, "boot").unwrap();
        s.save_client(&b).unwrap();
        s.index("m1", "hello").unwrap();
        let changes: Value = parse(&s.take_changes()).unwrap();
        let recs: Vec<Value> = changes["changes"].as_array().unwrap().iter().filter(|c| !c[1].is_null()).cloned().collect();
        let mut s2 = ChatStore::load(&Value::Array(recs).to_string()).unwrap();
        assert!(s2.is_locked());
        assert!(s2.begin_unlock("words", WORDS, 20.0, "boot").is_err(), "no counter key yet");
        s2.set_counter_key(&ck, 20.0, "boot").unwrap();
        assert_eq!(parse(&s2.status(20.0, "boot").unwrap()).unwrap()["counters_verified"], true);
        let ch = s2.begin_unlock("words", WORDS, 20.0, "boot").unwrap();
        s2.finish_unlock(&dev.mix(&ch.try_into().unwrap()).unwrap(), 20.0, "boot").unwrap();
        let b2 = s2.load_client().unwrap().unwrap();
        assert_eq!(b2.device_id(), b.device_id());
        assert_eq!(s2.search("hello").unwrap(), "[\"m1\"]");

        // verified: kept in the client state
        let mut b3 = b2;
        assert!(!b3.is_verified("ann@example.com"));
        b3.set_verified("ann@example.com", true).unwrap();
        s2.save_client(&b3).unwrap();
        assert!(s2.load_client().unwrap().unwrap().is_verified("ann@example.com"));
        assert_eq!(parse(&b3.trust_info("ann@example.com")).unwrap()["verified"], true);
        assert_eq!(parse(&b3.trust_info("zed@example.com")).unwrap()["known"], false);

        // change the passcode in three calls, without rebuilding the store; the window and lock_hard
        let old = WORDS;
        assert!(s2.begin_change_passcode("words", old, "pin", "40291733", 30.0, "boot").is_err(), "no PIN under the strict rule");
        let ch1 = s2.begin_change_passcode("words", old, "words", NEW_WORDS, 30.0, "boot").unwrap();
        let ch2 = s2.continue_change_passcode(&dev.mix(&ch1.try_into().unwrap()).unwrap(), 30.0, "boot").unwrap();
        s2.finish_change_passcode(&dev.mix(&ch2.try_into().unwrap()).unwrap()).unwrap();
        assert_eq!(&s2.get("state", "device").unwrap().unwrap(), &b3.save(), "the data is still there");
        s2.set_policy("daily", 0).unwrap();
        s2.lock();
        assert!(
            s2.begin_unlock("words", old, 40.0, "boot").is_err() || {
                let ch = s2.begin_unlock("words", old, 40.0, "boot").unwrap();
                s2.finish_unlock(&dev.mix(&ch.try_into().unwrap()).unwrap(), 40.0, "boot").is_err()
            }
        );
        let ch = s2.begin_unlock("words", NEW_WORDS, 50.0, "boot").unwrap();
        s2.finish_unlock(&dev.mix(&ch.try_into().unwrap()).unwrap(), 50.0, "boot").unwrap();
        let ch = s2.session_challenge(50.0, "boot").unwrap();
        s2.cache_unlock(&dev.mix(&ch.try_into().unwrap()).unwrap(), 50.0, "boot").unwrap();
        s2.lock();
        assert_eq!(parse(&s2.status(60.0, "boot").unwrap()).unwrap()["resumable"], true);
        // the session secret the page keeps in sessionStorage is in none of the records
        let secret = s2.session_secret().unwrap().unwrap();
        let all: Value = parse(&s2.take_changes()).unwrap();
        assert!(!all.to_string().contains(&b64(&secret)), "the session secret is not in the records");
        s2.lock_hard().unwrap();
        assert_eq!(parse(&s2.status(60.0, "boot").unwrap()).unwrap()["resumable"], false, "lock_hard forgets the cached unlock");
        assert!(s2.resume_challenge(60.0, "boot").is_err());
    }
}
