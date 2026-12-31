//! [`ChatClient`]: one device of an account, the native twin of hearth-chat-wasm's `ChatClient`.

use std::sync::{Arc, Mutex};

use hearth_chat_core::format::credential::DeviceIdentity;
use hearth_chat_core::format::devicelist::{DeviceEntry, SignedDeviceList};
use hearth_chat_core::format::envelope::{Body, Envelope};
use hearth_chat_core::format::ids::MessageId;
use hearth_chat_core::{ChangeItem, ChangeKind, Device, DirectoryEntry, Event, ListUpdate};
use serde_json::json;

use crate::wire::{b64, entries, gid_bytes, gid_text, outgoing_commit, parse, token, unb64, unb64_str};
use crate::{guard, invalid, lock, now_ms, ChatError, Res};

// ---- what an app shows ---------------------------------------------------------------------------------------------

/// A device of an account (from the MLS credential, never from the server).
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct ChatMember {
    pub address: String,
    pub device_id: String,
}

impl From<&DeviceIdentity> for ChatMember {
    fn from(d: &DeviceIdentity) -> Self {
        ChatMember { address: d.address.clone(), device_id: d.device_id.clone() }
    }
}
fn members(v: &[DeviceIdentity]) -> Vec<ChatMember> {
    v.iter().map(ChatMember::from).collect()
}

/// What one item of a `chat-changes` page did. Never log one: `Message` carries the text.
#[derive(Clone, PartialEq, Eq, uniffi::Enum)]
pub enum ChatEvent {
    /// This device joined a conversation (a Welcome). `request`: it waits in Requests until [`ChatClient::accept`].
    /// `replaced` (0.1.2): this device had state of the conversation already -- see [`ReplacedState`]; when its
    /// `needs_confirmation` is true NOTHING was replaced yet (`epoch`/`members` describe the offered copy).
    Joined {
        group_id: String,
        epoch: u64,
        members: Vec<ChatMember>,
        inviter: Option<String>,
        request: bool,
        problems: Vec<String>,
        replaced: Option<ReplacedState>,
    },
    /// A message, decrypted. `kind`: text, reply, reaction, edit, delete, group-meta, or a kind this version does not
    /// know (show "something this version cannot show yet"). `to`: the message a reply/reaction/edit/delete is about;
    /// `emoji`: a reaction's (empty: the reaction was taken back); `name`: a group-meta's new name (empty: removed).
    Message {
        group_id: String,
        epoch: u64,
        sender: ChatMember,
        id: String,
        ts: u64,
        kind: String,
        text: Option<String>,
        to: Option<String>,
        emoji: Option<String>,
        name: Option<String>,
    },
    /// A change of members was applied. `removed_me`: this device is out (keep the history, stop sending).
    Commit {
        group_id: String,
        epoch: u64,
        by: ChatMember,
        added: Vec<ChatMember>,
        removed: Vec<ChatMember>,
        removed_me: bool,
        problems: Vec<String>,
    },
    /// A member asked to be removed (a leave): [`ChatClient::commit_pending`] makes the commit.
    Proposal { group_id: String, epoch: u64, by: ChatMember, removes: Vec<ChatMember> },
    /// Valid, nothing to show.
    Ignored { group_id: String, what: String },
}

impl std::fmt::Debug for ChatEvent {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        // never the text
        match self {
            ChatEvent::Joined { group_id, .. } => write!(f, "Joined({group_id})"),
            ChatEvent::Message { group_id, kind, .. } => write!(f, "Message({group_id}, {kind})"),
            ChatEvent::Commit { group_id, epoch, .. } => write!(f, "Commit({group_id}, {epoch})"),
            ChatEvent::Proposal { group_id, .. } => write!(f, "Proposal({group_id})"),
            ChatEvent::Ignored { group_id, .. } => write!(f, "Ignored({group_id})"),
        }
    }
}

/// A Welcome came for a conversation this device had state of (0.1.2, fable-1 F4).
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct ReplacedState {
    /// The epoch of this device's own state.
    pub previous_epoch: u64,
    /// Its members.
    pub previous_members: Vec<ChatMember>,
    /// true: this device's state was still ACTIVE (it never saw a removal), so nothing was replaced: a device removed
    /// and added back while away looks exactly like a member's fork of the conversation. Show "<inviter> offers
    /// another copy of this conversation (members ...); yours has (members ...)" and let the person choose:
    /// [`ChatClient::confirm_replace`] or [`ChatClient::decline_replace`]. Meanwhile the own state keeps working.
    /// false: the old state was inactive (removed, left) and was replaced at once, as in 0.1.1.
    pub needs_confirmation: bool,
}

/// A Welcome kept aside until the person confirms or declines it ([`ChatClient::pending_replacements`]).
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct PendingReplacementInfo {
    pub group_id: String,
    /// The epoch and members of the offered copy.
    pub epoch: u64,
    pub members: Vec<ChatMember>,
    /// The device whose Welcome it is.
    pub inviter: Option<ChatMember>,
    /// The epoch of this device's live state.
    pub previous_epoch: u64,
}

fn event(e: &Event) -> ChatEvent {
    match e {
        Event::Joined { group_id, epoch, members: m, inviter, request, problems, replaced } => ChatEvent::Joined {
            group_id: gid_text(group_id),
            epoch: *epoch,
            members: members(m),
            inviter: inviter.as_ref().map(|i| i.address.clone()),
            request: *request,
            problems: problems.iter().map(|p| p.to_string()).collect(),
            replaced: replaced.as_ref().map(|r| ReplacedState {
                previous_epoch: r.previous_epoch,
                previous_members: members(&r.previous_members),
                needs_confirmation: r.needs_confirmation,
            }),
        },
        Event::Message { group_id, sender, envelope, epoch } => {
            let (text, to, emoji, name) = match &envelope.body {
                Body::Text { text } => (Some(text.clone()), None, None, None),
                Body::Reply { to, text } | Body::Edit { to, text } => (Some(text.clone()), Some(to.to_string()), None, None),
                Body::Reaction { to, emoji } => (None, Some(to.to_string()), Some(emoji.clone()), None),
                Body::Delete { to } => (None, Some(to.to_string()), None, None),
                Body::GroupMeta { name } => (None, None, None, Some(name.clone())),
                Body::Unknown { .. } => (None, None, None, None),
            };
            ChatEvent::Message {
                group_id: gid_text(group_id),
                epoch: *epoch,
                sender: sender.into(),
                id: envelope.id.to_string(),
                ts: envelope.ts,
                kind: envelope.body.kind().to_string(),
                text,
                to,
                emoji,
                name,
            }
        }
        Event::Commit { group_id, by, epoch, added, removed, removed_me, problems } => ChatEvent::Commit {
            group_id: gid_text(group_id),
            epoch: *epoch,
            by: by.into(),
            added: members(added),
            removed: members(removed),
            removed_me: *removed_me,
            problems: problems.iter().map(|p| p.to_string()).collect(),
        },
        Event::Proposal { group_id, by, removes, epoch } => {
            ChatEvent::Proposal { group_id: gid_text(group_id), epoch: *epoch, by: by.into(), removes: members(removes) }
        }
        Event::Ignored { group_id, what } => ChatEvent::Ignored { group_id: gid_text(group_id), what: what.clone() },
    }
}

/// An item of a page the core refused (a forged commit, a ghost device ...): shown as a warning in its conversation.
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct IngestError {
    pub group_id: String,
    pub seq: u64,
    pub error: String,
}

/// What a `chat-changes` / `chat-wait` page did. Then: for each address of `lists_needed` fetch `chat-identity` and
/// [`ChatClient::trust_identity`] it, then [`ChatClient::check_group`]; save the client into the store, flush, and
/// only then `chat-ack` the `cursor` (the server deletes what every device acked).
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct IngestResult {
    pub events: Vec<ChatEvent>,
    pub errors: Vec<IngestError>,
    pub lists_needed: Vec<String>,
    /// The page's cursor (where the next `chat-changes?since=` starts), when it had one.
    pub cursor: Option<String>,
    /// The page's `more`: fetch the next page at once.
    pub more: bool,
    /// How many items the page held.
    pub items: u32,
}

/// One conversation of this device.
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct Conversation {
    pub group_id: String,
    pub epoch: u64,
    /// The name the members gave it (empty: none; show the others' addresses).
    pub name: String,
    /// Waiting in Requests.
    pub request: bool,
    /// This device is still a member (false after `removed_me`).
    pub active: bool,
    /// The member view: devices vouched for by their account's signed list (stale and untrusted ones left out).
    pub members: Vec<ChatMember>,
    /// Every MLS member, stale ones included.
    pub all_members: Vec<ChatMember>,
    /// Members their account's current list does not name: remove them with [`ChatClient::remove_stale`].
    pub stale_devices: Vec<ChatMember>,
}

/// A new conversation: its id and the body of `chat-conversation-create`.
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct CreatedConversation {
    pub group_id: String,
    pub body_json: String,
    /// Claimed devices left out because their account's signed list does not name them (stale: left over from before
    /// the person set chat up again, or not approved yet). Informative; never added.
    pub skipped_devices: Vec<String>,
}

/// A message (text, reply, reaction, name) ready to post: the body of `chat-send` and the message's own id (keep it
/// with the message on the device; replies and reactions point at it).
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct OutgoingMessage {
    pub message_id: String,
    pub body_json: String,
}

/// What [`ChatClient::trust_identity`] did with an account's signed device list.
#[derive(Debug, Clone, Copy, PartialEq, Eq, uniffi::Enum)]
pub enum ListChange {
    /// The first list seen for this account (trust on first use).
    New,
    Unchanged,
    /// A newer version (devices came or went).
    Updated,
}

/// A device on an account's signed list.
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct TrustedDevice {
    pub device_id: String,
    pub label: String,
    pub kind: String,
}

/// What this device knows of an account (`known: false` and nothing else when no list was taken in).
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct TrustInfo {
    pub address: String,
    pub known: bool,
    /// The person compared the safety number for this identity key.
    pub verified: bool,
    /// The identity key changed since this device first met the account.
    pub key_changed: bool,
    pub version: u64,
    pub devices: Vec<TrustedDevice>,
}

// ---- the device ----------------------------------------------------------------------------------------------------

/// One device of an account. Thread-safe; every call blocks (call from a background thread).
#[derive(uniffi::Object)]
pub struct ChatClient {
    dev: Mutex<Device>,
}

impl ChatClient {
    pub(crate) fn from_device(dev: Device) -> Arc<Self> {
        Arc::new(ChatClient { dev: Mutex::new(dev) })
    }
    fn with<T>(&self, f: impl FnOnce(&mut Device) -> Res<T>) -> Res<T> {
        guard(|| {
            let mut d = lock(&self.dev)?;
            f(&mut d)
        })
    }
    fn send_env(dev: &mut Device, gid: &[u8], env: &Envelope) -> Res<OutgoingMessage> {
        let (ct, epoch) = dev.encrypt(gid, env)?;
        let client_id = token(dev.random::<12>()?);
        Ok(OutgoingMessage {
            message_id: env.id.to_string(),
            body_json: json!({"epoch": epoch, "body": b64(&ct), "client_id": client_id}).to_string(),
        })
    }
}

fn signed_list(answer: &str) -> Res<SignedDeviceList> {
    let v = parse(answer)?;
    Ok(SignedDeviceList::from_cbor(&unb64(&v["device_list"], "device_list")?)?)
}

impl From<hearth_chat_core::format::FormatError> for ChatError {
    fn from(e: hearth_chat_core::format::FormatError) -> Self {
        invalid(e.to_string())
    }
}

#[uniffi::export]
impl ChatClient {
    /// A new device, after `chat-device-add` gave it its id.
    #[uniffi::constructor]
    pub fn new(address: String, device_id: String) -> Res<Arc<Self>> {
        guard(|| Ok(ChatClient::from_device(Device::new(&address, &device_id)?)))
    }
    /// The device from its saved bytes (kept in the [`crate::ChatStore`], never anywhere else).
    #[uniffi::constructor]
    pub fn restore(state: Vec<u8>) -> Res<Arc<Self>> {
        guard(|| Ok(ChatClient::from_device(Device::restore(&state)?)))
    }
    /// The device's state (secret: only ever into the store; [`crate::ChatStore::save_client`] does this).
    pub fn save(&self) -> Res<Vec<u8>> {
        self.with(|d| Ok(d.save()))
    }
    pub fn device_id(&self) -> Res<String> {
        self.with(|d| Ok(d.device_id().to_string()))
    }
    pub fn address(&self) -> Res<String> {
        self.with(|d| Ok(d.identity().address.clone()))
    }
    /// This device's MLS signature key, base64 (what a further device shows the first one to be approved).
    pub fn signature_key(&self) -> Res<String> {
        self.with(|d| Ok(b64(&d.signature_key())))
    }

    // ---- identity ----

    /// The account's first device: a new identity key. Answers the body of `chat-identity-set`.
    pub fn create_identity(&self, kind: String, label: String) -> Res<String> {
        self.with(|d| {
            let s = d.create_account_identity(&kind, &label, now_ms())?;
            Ok(json!({"identity_key": b64(&s.key), "device_list": b64(&s.to_cbor())}).to_string())
        })
    }
    /// Put a further device (its id and signature key, base64) on the signed list: the next `chat-identity-set` body.
    pub fn approve_device(&self, device_id: String, signature_key: String, kind: String, label: String) -> Res<String> {
        self.with(|d| {
            let key = unb64_str(&signature_key, "signature_key")?;
            let s = d.approve_device(DeviceEntry { id: device_id, key, kind, label }, now_ms())?;
            Ok(json!({"identity_key": b64(&s.key), "device_list": b64(&s.to_cbor())}).to_string())
        })
    }
    /// Take a device off the signed list: the next `chat-identity-set` body.
    pub fn revoke_device(&self, device_id: String) -> Res<String> {
        self.with(|d| {
            let s = d.revoke_device(&device_id, now_ms())?;
            Ok(json!({"identity_key": b64(&s.key), "device_list": b64(&s.to_cbor())}).to_string())
        })
    }
    /// Take in a `chat-identity` answer. A stale, forked or forged list is refused ([`ChatError::Core`]); one signed
    /// by a new identity key is [`ChatError::IdentityChanged`] (then [`ChatClient::accept_identity_change`]).
    pub fn trust_identity(&self, address: String, answer_json: String) -> Res<ListChange> {
        self.with(|d| {
            let signed = signed_list(&answer_json)?;
            Ok(match d.trust_mut().update(&address, &signed, now_ms())? {
                ListUpdate::New => ListChange::New,
                ListUpdate::Unchanged => ListChange::Unchanged,
                ListUpdate::Updated { .. } => ListChange::Updated,
            })
        })
    }
    /// The person accepted a new safety number: take the list signed by the new identity key (the verified mark goes).
    pub fn accept_identity_change(&self, address: String, answer_json: String) -> Res<()> {
        self.with(|d| {
            let signed = signed_list(&answer_json)?;
            Ok(d.trust_mut().accept_identity_change(&address, &signed, now_ms())?)
        })
    }
    /// The body of `chat-keypackages-upload`: `count` key packages and a last resort.
    pub fn key_packages_body(&self, count: u32) -> Res<String> {
        self.with(|d| {
            let kps: Vec<String> = d.key_packages(count as usize, false)?.iter().map(|k| b64(k)).collect();
            let lr = b64(&d.key_packages(1, true)?[0]);
            Ok(json!({"key_packages": kps, "last_resort": lr}).to_string())
        })
    }

    // ---- conversations ----

    /// Start a conversation from a `chat-keypackages-claim` answer (this device's own entry is skipped).
    pub fn create_conversation(&self, claim_json: String) -> Res<CreatedConversation> {
        self.with(|d| {
            let me = d.device_id().to_string();
            let es: Vec<DirectoryEntry> = entries(&claim_json)?.into_iter().filter(|e| e.device_id != me).collect();
            let o = d.create(&es)?;
            let c = outgoing_commit(&o);
            let gid = gid_text(&o.group_id);
            Ok(CreatedConversation {
                body_json: json!({"group_id": gid, "epoch": o.epoch, "devices": o.added, "welcomes": c["welcomes"]}).to_string(),
                group_id: gid,
                skipped_devices: o.skipped,
            })
        })
    }
    /// Add the claimed devices not yet in the conversation: the body of `chat-commit`. Then post it and call
    /// [`ChatClient::commit_accepted`], or on a refusal (409: fetch the changes first) [`ChatClient::commit_refused`].
    pub fn add(&self, group_id: String, claim_json: String) -> Res<String> {
        self.with(|d| {
            let gid = gid_bytes(&group_id)?;
            let have: Vec<String> = d.members(&gid)?.into_iter().map(|m| m.device_id).collect();
            let es: Vec<DirectoryEntry> = entries(&claim_json)?.into_iter().filter(|e| !have.contains(&e.device_id)).collect();
            Ok(outgoing_commit(&d.add(&gid, &es)?).to_string())
        })
    }
    /// Remove every device of an account: a `chat-commit` body.
    pub fn remove_account(&self, group_id: String, address: String) -> Res<String> {
        self.with(|d| Ok(outgoing_commit(&d.remove_account(&gid_bytes(&group_id)?, &address)?).to_string()))
    }
    /// Remove devices by id: a `chat-commit` body.
    pub fn remove_devices(&self, group_id: String, device_ids: Vec<String>) -> Res<String> {
        self.with(|d| Ok(outgoing_commit(&d.remove(&gid_bytes(&group_id)?, &device_ids)?).to_string()))
    }
    /// A fresh key for this device in the conversation (post-compromise security): a `chat-commit` body.
    pub fn update(&self, group_id: String) -> Res<String> {
        self.with(|d| Ok(outgoing_commit(&d.update(&gid_bytes(&group_id)?)?).to_string()))
    }
    /// Leave: the bodies for `chat-proposal`, one per device of this account in the conversation.
    pub fn leave(&self, group_id: String) -> Res<Vec<String>> {
        self.with(|d| {
            let ps = d.leave(&gid_bytes(&group_id)?)?;
            Ok(ps.iter().map(|p| json!({"epoch": p.epoch, "body": b64(&p.body)}).to_string()).collect())
        })
    }
    /// Commit the members' pending leaves: a `chat-commit` body, or none.
    pub fn commit_pending(&self, group_id: String) -> Res<Option<String>> {
        self.with(|d| Ok(d.commit_pending(&gid_bytes(&group_id)?)?.map(|o| outgoing_commit(&o).to_string())))
    }
    pub fn commit_accepted(&self, group_id: String) -> Res<()> {
        self.with(|d| Ok(d.commit_accepted(&gid_bytes(&group_id)?)?))
    }
    pub fn commit_refused(&self, group_id: String) -> Res<()> {
        self.with(|d| Ok(d.commit_refused(&gid_bytes(&group_id)?)?))
    }

    // ---- messages ----

    /// A text, or with `reply_to` (a message id) a reply: the body of `chat-send`. Save the client into the store
    /// BEFORE posting (the ratchet moved).
    pub fn send_text(&self, group_id: String, text: String, reply_to: Option<String>) -> Res<OutgoingMessage> {
        self.with(|d| {
            let gid = gid_bytes(&group_id)?;
            let body = match reply_to {
                Some(r) => Body::Reply { to: MessageId::parse(&r)?, text },
                None => Body::Text { text },
            };
            let env = Envelope { id: MessageId::from_random(d.random()?), ts: now_ms(), body };
            Self::send_env(d, &gid, &env)
        })
    }
    /// A reaction to a message (an empty emoji takes the reaction back).
    pub fn react(&self, group_id: String, to: String, emoji: String) -> Res<OutgoingMessage> {
        self.with(|d| {
            let gid = gid_bytes(&group_id)?;
            let env = Envelope {
                id: MessageId::from_random(d.random()?),
                ts: now_ms(),
                body: Body::Reaction { to: MessageId::parse(&to)?, emoji },
            };
            Self::send_env(d, &gid, &env)
        })
    }
    /// An edit of one of this account's messages.
    pub fn edit(&self, group_id: String, to: String, text: String) -> Res<OutgoingMessage> {
        self.with(|d| {
            let gid = gid_bytes(&group_id)?;
            let env =
                Envelope { id: MessageId::from_random(d.random()?), ts: now_ms(), body: Body::Edit { to: MessageId::parse(&to)?, text } };
            Self::send_env(d, &gid, &env)
        })
    }
    /// A deletion of one of this account's messages (for everyone).
    pub fn delete_message(&self, group_id: String, to: String) -> Res<OutgoingMessage> {
        self.with(|d| {
            let gid = gid_bytes(&group_id)?;
            let env = Envelope { id: MessageId::from_random(d.random()?), ts: now_ms(), body: Body::Delete { to: MessageId::parse(&to)? } };
            Self::send_env(d, &gid, &env)
        })
    }
    /// Name the conversation (empty: no name).
    pub fn rename(&self, group_id: String, name: String) -> Res<OutgoingMessage> {
        self.with(|d| {
            let gid = gid_bytes(&group_id)?;
            let env = d.rename(&gid, &name, now_ms())?;
            Self::send_env(d, &gid, &env)
        })
    }

    /// Take in a `chat-changes` / `chat-wait` page (the JSON the realm answered). A page whose bodies are over
    /// `MAX_PAGE_BYTES` (4 MiB) together is refused whole, an item over `MAX_ITEM_BYTES` (1 MiB) is an error of its own,
    /// neither decoded (0.1.2: a hostile relay does not make the app allocate without bound).
    pub fn ingest(&self, page_json: String) -> Res<IngestResult> {
        if page_json.len() > hearth_chat_core::MAX_PAGE_BYTES / 3 * 4 + 1024 * 1024 {
            return Err(invalid("a chat-changes page over the 4 MiB a client takes"));
        }
        self.with(|d| {
            let page = parse(&page_json)?;
            let items = page["items"].as_array().cloned().unwrap_or_default();
            let total: usize = items.iter().map(|it| it["body"].as_str().map(|b| b.len() / 4 * 3).unwrap_or(0)).sum();
            if total > hearth_chat_core::MAX_PAGE_BYTES {
                return Err(invalid("a chat-changes page over the 4 MiB a client takes"));
            }
            let mut results = vec![];
            let mut errors = vec![];
            for it in &items {
                let kind = ChangeKind::parse(it["kind"].as_str().unwrap_or("")).ok_or_else(|| invalid("an item of an unknown kind"))?;
                let strs = |k: &str| -> Vec<String> {
                    it[k].as_array().into_iter().flatten().filter_map(|x| x.as_str().map(String::from)).collect()
                };
                let item = ChangeItem {
                    seq: it["seq"]
                        .as_str()
                        .and_then(|s| s.rsplit('.').next())
                        .and_then(|s| s.parse().ok())
                        .or(it["seq"].as_u64())
                        .unwrap_or(0),
                    kind,
                    group_id: gid_bytes(it["group_id"].as_str().unwrap_or(""))?,
                    body: unb64(&it["body"], "body")?,
                    sender_device: it["sender_device"].as_str().map(String::from),
                    added_devices: strs("added_devices"),
                    removed_devices: strs("removed_devices"),
                    request: it["request"].as_bool().unwrap_or(false),
                };
                let r = d.ingest_one(&item);
                if let Err(e) = &r {
                    errors.push(IngestError { group_id: gid_text(&item.group_id), seq: item.seq, error: e.to_string() });
                }
                results.push(r);
            }
            let lists_needed = Device::lists_needed(&results);
            Ok(IngestResult {
                events: results.iter().flatten().map(event).collect(),
                errors,
                lists_needed,
                cursor: page["cursor"].as_str().map(String::from),
                more: page["more"].as_bool().unwrap_or(false),
                items: items.len() as u32,
            })
        })
    }
    /// The members not vouched for by their account's signed list (empty: all are).
    pub fn check_group(&self, group_id: String) -> Res<Vec<String>> {
        self.with(|d| Ok(d.check_group(&gid_bytes(&group_id)?)?.iter().map(|p| p.to_string()).collect()))
    }
    /// This device's conversations.
    pub fn conversations(&self) -> Res<Vec<Conversation>> {
        self.with(|d| {
            let mut out = vec![];
            for g in d.groups() {
                let info = d.info(&g)?;
                out.push(Conversation {
                    group_id: gid_text(&g),
                    epoch: d.epoch(&g)?,
                    name: info.name,
                    request: info.request,
                    active: d.is_active(&g)?,
                    members: members(&d.listed_members(&g)?),
                    all_members: members(&d.members(&g)?),
                    stale_devices: members(&d.stale_members(&g)?),
                });
            }
            Ok(out)
        })
    }
    /// After setting chat up again with a new identity: of this account's devices the relay holds (the
    /// `chat-devices` answer as JSON, or a JSON list of ids), the ones not on the new signed list. Remove each with
    /// `chat-device-remove` (DELETE `/chat/devices/{id}`). Never this device.
    pub fn stale_own_devices(&self, devices_json: String) -> Res<Vec<String>> {
        let v = parse(&devices_json)?;
        let list = v.get("devices").or_else(|| v.get("items")).cloned().unwrap_or(v);
        // revoked devices (`revoked_at` set, or `revoked: true`) are gone already
        let ids: Vec<String> = list
            .as_array()
            .ok_or(ChatError::Invalid { reason: "a list of devices".into() })?
            .iter()
            .filter(|d| d.get("revoked_at").is_none_or(|r| r.is_null()) && !d.get("revoked").and_then(|r| r.as_bool()).unwrap_or(false))
            .filter_map(|d| d.as_str().map(String::from).or_else(|| d.get("device_id").and_then(|x| x.as_str()).map(String::from)))
            .collect();
        // 0.1.2: an error without this account's own signed list (never "every other device"), and only on the device
        // that holds the identity key
        self.with(|d| Ok(d.stale_own_devices(&ids)?))
    }
    /// Members of a conversation whose account's current signed list does not name them.
    pub fn stale_members(&self, group_id: String) -> Res<Vec<ChatMember>> {
        self.with(|d| Ok(members(&d.stale_members(&gid_bytes(&group_id)?)?)))
    }
    /// Commit the removal of the stale members: a `chat-commit` body, or none when there are none. A person's action,
    /// never a timer (show the list version beside the button). 0.1.2: each stale member's account list must have been
    /// fetched again ([`ChatClient::trust_identity`]) within the last two minutes, else [`ChatError::Core`] names the
    /// addresses to fetch first ("fetch the signed device list of ... again first"): a relay that withholds a newer
    /// list (the one that approved someone's new phone) must not make this device remove that phone.
    pub fn remove_stale(&self, group_id: String) -> Res<Option<String>> {
        self.with(|d| Ok(d.remove_stale(&gid_bytes(&group_id)?, now_ms())?.map(|o| outgoing_commit(&o).to_string())))
    }
    /// The Welcomes kept aside: each would replace this device's live state of a conversation (0.1.2).
    pub fn pending_replacements(&self) -> Res<Vec<PendingReplacementInfo>> {
        self.with(|d| {
            Ok(d.pending_replacements()
                .iter()
                .filter_map(|g| d.pending_replacement(g))
                .map(|p| PendingReplacementInfo {
                    group_id: gid_text(&p.group_id),
                    epoch: p.epoch,
                    members: members(&p.members),
                    inviter: p.inviter.as_ref().map(ChatMember::from),
                    previous_epoch: p.previous_epoch,
                })
                .collect())
        })
    }
    /// The person chose the offered copy: this device's state of the conversation is dropped and the kept Welcome
    /// joined. Answers the `Joined` event (`replaced.needs_confirmation` false). Save the client after it.
    pub fn confirm_replace(&self, group_id: String) -> Res<ChatEvent> {
        self.with(|d| Ok(event(&d.confirm_replace(&gid_bytes(&group_id)?)?)))
    }
    /// The person kept their own copy: the kept Welcome is dropped.
    pub fn decline_replace(&self, group_id: String) -> Res<()> {
        self.with(|d| Ok(d.decline_replace(&gid_bytes(&group_id)?)?))
    }
    /// The conversations waiting in Requests.
    pub fn requests(&self) -> Res<Vec<String>> {
        self.with(|d| Ok(d.requests().iter().map(|g| gid_text(g)).collect()))
    }
    /// Accept a message request.
    pub fn accept(&self, group_id: String) -> Res<()> {
        self.with(|d| Ok(d.accept(&gid_bytes(&group_id)?)?))
    }
    /// Forget a conversation on this device (a declined request, a conversation removed from the list).
    pub fn forget(&self, group_id: String) -> Res<()> {
        self.with(|d| Ok(d.forget(&gid_bytes(&group_id)?)?))
    }

    // ---- verifying people ----

    /// Mark an account verified (the person compared the safety number) or not. Kept in the client's state, so it is
    /// saved with [`crate::ChatStore::save_client`]; a change of the account's identity key drops it.
    pub fn set_verified(&self, address: String, verified: bool) -> Res<()> {
        self.with(|d| Ok(d.trust_mut().set_verified(&address, verified)?))
    }
    pub fn is_verified(&self, address: String) -> Res<bool> {
        self.with(|d| Ok(d.trust().get(&address).map(|k| k.verified).unwrap_or(false)))
    }
    pub fn trust_info(&self, address: String) -> Res<TrustInfo> {
        self.with(|d| {
            Ok(match d.trust().get(&address) {
                None => TrustInfo {
                    address: address.trim().to_lowercase(),
                    known: false,
                    verified: false,
                    key_changed: false,
                    version: 0,
                    devices: vec![],
                },
                Some(k) => TrustInfo {
                    address: k.address.clone(),
                    known: true,
                    verified: k.verified,
                    key_changed: k.key_changed,
                    version: k.list.version,
                    devices: k
                        .list
                        .devices
                        .iter()
                        .map(|x| TrustedDevice { device_id: x.id.clone(), label: x.label.clone(), kind: x.kind.clone() })
                        .collect(),
                },
            })
        })
    }
    /// The 60-digit safety number with an account, as twelve groups of five.
    pub fn safety_number(&self, address: String) -> Res<String> {
        self.with(|d| Ok(hearth_chat_core::format::safety::display(&d.safety_number(&address)?)))
    }
}

/// Two devices, one conversation, one message each way.
pub(crate) fn run_self_test() -> Result<(), String> {
    let es = |e: hearth_chat_core::CoreError| e.to_string();
    let mut a = Device::new("ann@example.com", "selftest-ann-0000000000").map_err(es)?;
    let mut b = Device::new("bob@example.com", "selftest-bob-0000000000").map_err(es)?;
    let la = a.create_account_identity("phone", "self-test", 1).map_err(es)?;
    let lb = b.create_account_identity("phone", "self-test", 1).map_err(es)?;
    a.trust_mut().update("bob@example.com", &lb, 1).map_err(es)?;
    b.trust_mut().update("ann@example.com", &la, 1).map_err(es)?;
    let kp = b.key_packages(1, false).map_err(es)?.remove(0);
    let o =
        a.create(&[DirectoryEntry { address: "bob@example.com".into(), device_id: b.device_id().into(), key_package: kp }]).map_err(es)?;
    let gid = b.join(o.welcome.as_ref().ok_or("no welcome")?).map_err(es)?;
    let (m, _) = a.encrypt(&gid, &Envelope::text(MessageId::from_random(a.random().map_err(es)?), 0, "ping")).map_err(es)?;
    match b.process(&gid, &m).map_err(es)? {
        Event::Message { envelope: Envelope { body: Body::Text { text }, .. }, .. } if text == "ping" => {}
        _ => return Err("the first message did not arrive".into()),
    }
    let (m, _) = b.encrypt(&gid, &Envelope::text(MessageId::from_random(b.random().map_err(es)?), 0, "pong")).map_err(es)?;
    match a.process(&gid, &m).map_err(es)? {
        Event::Message { envelope: Envelope { body: Body::Text { text }, .. }, .. } if text == "pong" => Ok(()),
        _ => Err("the answer did not arrive".into()),
    }
}
