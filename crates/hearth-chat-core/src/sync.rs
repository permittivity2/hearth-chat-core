//! The sync engine, sans-IO (plan 2.3): the items of a `chat-changes` (or `chat-wait`) page in, [`Event`]s out.
//!
//! The server keeps one ordered log per realm (`seq`); a device fetches everything after its cursor in every
//! conversation it belongs to, Welcomes included, then acks. The platform does the HTTP; this turns the page into
//! what happened:
//! - a `welcome` item joins the conversation it is for ([`Event::Joined`]);
//! - a `commit` item is processed **after checking the server's clear-text claim** (`added_devices`,
//!   `removed_devices`) against the commit: a server that lies is caught ([`CoreError::ServerLied`]) and the commit
//!   is not merged;
//! - an `app` item is decrypted and its envelope read ([`Event::Message`]).
//!
//! An item that cannot be processed comes back as an `Err` in its place; the others go on (one broken message does
//! not stop a conversation).

use hearth_chat_format::credential::DeviceIdentity;
use hearth_chat_format::envelope::Envelope;

use crate::device::Device;
use crate::{CoreError, Result};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ChangeKind {
    Welcome,
    Commit,
    App,
}

impl ChangeKind {
    pub fn parse(s: &str) -> Option<Self> {
        match s {
            "welcome" => Some(ChangeKind::Welcome),
            "commit" => Some(ChangeKind::Commit),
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
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Event {
    /// This device joined a conversation from a Welcome.
    Joined { group_id: Vec<u8>, epoch: u64, members: Vec<DeviceIdentity> },
    /// A message, decrypted: who sent it (from the MLS credential, not from the server) and what.
    Message { group_id: Vec<u8>, sender: DeviceIdentity, envelope: Envelope, epoch: u64 },
    /// A commit was applied: the conversation is at `epoch` now.
    Commit { group_id: Vec<u8>, by: DeviceIdentity, epoch: u64, added: Vec<DeviceIdentity>, removed: Vec<DeviceIdentity>, removed_me: bool },
    /// Something valid but nothing to show (a proposal: M1).
    Ignored { group_id: Vec<u8>, what: String },
}

impl Device {
    /// Process one item.
    pub fn ingest_one(&mut self, item: &ChangeItem) -> Result<Event> {
        if item.sender_device.as_deref() == Some(self.device_id()) {
            return Err(CoreError::Refused("the server handed back this device's own message".into()));
        }
        match item.kind {
            ChangeKind::Welcome => {
                let gid = self.join(&item.body)?;
                if gid != item.group_id {
                    // the Welcome is for another group than the server said: keep it under its real id, say so
                    return Err(CoreError::ServerLied("a Welcome filed under another conversation".into()));
                }
                Ok(Event::Joined { epoch: self.epoch(&gid)?, members: self.members(&gid)?, group_id: gid })
            }
            ChangeKind::Commit => self.process_raw(&item.group_id, &item.body, Some((&item.added_devices, &item.removed_devices))),
            ChangeKind::App => self.process_raw(&item.group_id, &item.body, None),
        }
    }

    /// Process a page, in order.
    pub fn ingest(&mut self, items: &[ChangeItem]) -> Vec<Result<Event>> {
        items.iter().map(|i| self.ingest_one(i)).collect()
    }

    /// Decrypt one message without a claim (a test's direct hand-over of bytes).
    pub fn process(&mut self, gid: &[u8], bytes: &[u8]) -> Result<Event> {
        self.process_raw(gid, bytes, None)
    }
}
