//! The sync engine, sans-IO (plan 2.3): the items of a `chat-changes` (or `chat-wait`) page in, [`Event`]s out.
//!
//! The server keeps one ordered log per realm (`seq`); a device fetches everything after its cursor in every
//! conversation it belongs to, Welcomes included, then acks. The platform does the HTTP; this turns the page into
//! what happened:
//! - a `welcome` item joins the conversation it is for ([`Event::Joined`]);
//! - a `commit` item is processed **after checking the server's clear-text claim** (`added_devices`,
//!   `removed_devices`) against the commit: a server that lies is caught ([`CoreError::ServerLied`]) and the commit
//!   is not merged;
//! - a `proposal` item (a member leaving) is kept for the next commit ([`Event::Proposal`]); any member then commits
//!   it with [`Device::commit_pending`];
//! - an `app` item is decrypted and its envelope read ([`Event::Message`]).
//!
//! Joined and Commit events carry the **device-list problems** of the members they bring in (stage M1): a member not
//! on its account's signed list. `NoList` means "fetch `chat-identity` for this address, then
//! [`Device::check_group`]"; `NotListed` / `KeyMismatch` that remain after a fresh fetch are a ghost device, shown as
//! a warning and removed by commit. [`Device::lists_needed`] names every address to fetch again.
//!
//! An item that cannot be processed comes back as an `Err` in its place; the others go on (one broken message does
//! not stop a conversation).

use hearth_chat_format::credential::DeviceIdentity;
use hearth_chat_format::envelope::Envelope;

use crate::device::{Device, Expected, Replaced};
use crate::identity::DeviceProblem;
use crate::{CoreError, Result, MAX_ITEM_BYTES, MAX_PAGE_BYTES};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ChangeKind {
    Welcome,
    Commit,
    Proposal,
    App,
}

impl ChangeKind {
    pub fn parse(s: &str) -> Option<Self> {
        match s {
            "welcome" => Some(ChangeKind::Welcome),
            "commit" => Some(ChangeKind::Commit),
            "proposal" => Some(ChangeKind::Proposal),
            "app" => Some(ChangeKind::App),
            _ => None,
        }
    }
}

/// One item of a `chat-changes` page, decoded from its JSON by the platform (the bodies from base64).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ChangeItem {
    pub seq: u64,
    pub kind: ChangeKind,
    pub group_id: Vec<u8>,
    pub body: Vec<u8>,
    pub sender_device: Option<String>,
    pub added_devices: Vec<String>,
    pub removed_devices: Vec<String>,
    /// For a Welcome: the server's message-request flag (the person's `chat-settings` say a first message from this
    /// sender waits in Requests). The client also decides by itself (an inviter it shares no conversation with).
    pub request: bool,
}

impl ChangeItem {
    /// An item without the optional fields (tests, and platforms building one field by field).
    pub fn new(seq: u64, kind: ChangeKind, group_id: Vec<u8>, body: Vec<u8>, sender_device: Option<String>) -> Self {
        ChangeItem { seq, kind, group_id, body, sender_device, added_devices: vec![], removed_devices: vec![], request: false }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Event {
    /// This device joined a conversation from a Welcome.
    Joined {
        group_id: Vec<u8>,
        epoch: u64,
        members: Vec<DeviceIdentity>,
        /// The device that added this one (from the Welcome's signature).
        inviter: Option<DeviceIdentity>,
        /// Waiting in Requests until the person accepts ([`Device::accept`]).
        request: bool,
        /// Members not (yet) vouched for by their account's signed list.
        problems: Vec<DeviceProblem>,
        /// This device had state of the conversation already (0.1.2): replaced at once when that state was inactive
        /// (removed or left); kept aside -- `needs_confirmation`, nothing replaced yet, the live state keeps reading
        /// -- when it was active, until [`Device::confirm_replace`] / [`Device::decline_replace`]. The apps show
        /// "<inviter> welcomed this device into another copy of the conversation (epoch A -> B); members now: ...".
        replaced: Option<Replaced>,
    },
    /// A message, decrypted: who sent it (from the MLS credential, not from the server) and what.
    Message { group_id: Vec<u8>, sender: DeviceIdentity, envelope: Envelope, epoch: u64 },
    /// A commit was applied: the conversation is at `epoch` now.
    Commit {
        group_id: Vec<u8>,
        by: DeviceIdentity,
        epoch: u64,
        added: Vec<DeviceIdentity>,
        removed: Vec<DeviceIdentity>,
        removed_me: bool,
        /// Added devices not (yet) vouched for by their account's signed list.
        problems: Vec<DeviceProblem>,
    },
    /// A member proposed a removal (a leave): kept until a commit covers it.
    Proposal { group_id: Vec<u8>, by: DeviceIdentity, removes: Vec<DeviceIdentity>, epoch: u64 },
    /// Something valid but nothing to show.
    Ignored { group_id: Vec<u8>, what: String },
}

impl Device {
    /// Process one item. An item whose body is over [`MAX_ITEM_BYTES`] is refused untouched; the server's label
    /// (`kind`) is checked against what the bytes turn out to be (a commit filed as `app` would skip the
    /// membership-claim check: refused as [`CoreError::ServerLied`]).
    pub fn ingest_one(&mut self, item: &ChangeItem) -> Result<Event> {
        if item.body.len() > MAX_ITEM_BYTES {
            return Err(CoreError::Refused(format!(
                "an item of {} bytes is over the {} bytes a client takes",
                item.body.len(),
                MAX_ITEM_BYTES
            )));
        }
        if item.sender_device.as_deref() == Some(self.device_id()) {
            return Err(CoreError::Refused("the server handed back this device's own message".into()));
        }
        match item.kind {
            ChangeKind::Welcome => {
                let w = self.welcome(&item.body, item.request)?;
                if w.group_id != item.group_id {
                    // the Welcome is for another group than the server said: keep it under its real id, say so
                    return Err(CoreError::ServerLied("a Welcome filed under another conversation".into()));
                }
                self.joined_event(w)
            }
            ChangeKind::Commit => {
                self.process_raw(&item.group_id, &item.body, Expected::Commit(&item.added_devices, &item.removed_devices))
            }
            ChangeKind::App => self.process_raw(&item.group_id, &item.body, Expected::App),
            ChangeKind::Proposal => self.process_raw(&item.group_id, &item.body, Expected::Proposal),
        }
    }

    /// Process a page, in order. A page whose bodies together are over [`MAX_PAGE_BYTES`] is refused whole (one
    /// error, nothing processed): a hostile relay does not make a client allocate without bound.
    pub fn ingest(&mut self, items: &[ChangeItem]) -> Vec<Result<Event>> {
        let total: usize = items.iter().map(|i| i.body.len()).sum();
        if total > MAX_PAGE_BYTES {
            return vec![Err(CoreError::Refused(format!("a page of {total} bytes is over the {MAX_PAGE_BYTES} bytes a client takes")))];
        }
        items.iter().map(|i| self.ingest_one(i)).collect()
    }

    /// The addresses whose signed lists a page of events asks for: no list known yet (`NoList`), or a list that does
    /// not (yet) name a device it brings in (`NotListed`, `KeyMismatch`: this device's copy may be older than the
    /// account's newest). The platform fetches each with `chat-identity`, feeds [`crate::TrustStore::update`] and calls
    /// [`Device::check_group`] again; what is still a problem then is a ghost device, for the app to warn about and
    /// remove.
    pub fn lists_needed(events: &[Result<Event>]) -> Vec<String> {
        let mut out: Vec<String> = vec![];
        for e in events.iter().flatten() {
            let ps = match e {
                Event::Joined { problems, .. } | Event::Commit { problems, .. } => problems,
                _ => continue,
            };
            for p in ps {
                let a = match p {
                    DeviceProblem::NoList(a) => a,
                    DeviceProblem::NotListed { address, .. } | DeviceProblem::KeyMismatch { address, .. } => address,
                };
                if !out.contains(a) {
                    out.push(a.clone());
                }
            }
        }
        out
    }

    /// Decrypt one message without a claim or a label (a test's direct hand-over of bytes).
    pub fn process(&mut self, gid: &[u8], bytes: &[u8]) -> Result<Event> {
        self.process_raw(gid, bytes, Expected::Any)
    }
}
