//! One device's MLS state (plan 2.5: every device is a member of each of its account's conversations).
//!
//! A [`Device`] is made once per device, after the realm gave the device its id (`chat-device-add`). It then:
//! - makes **key packages** for the directory (`chat-keypackages-upload`), one of them the "last resort";
//! - checks key packages the directory hands out (`chat-keypackages-claim`) against the address and device the
//!   directory named ([`Device::verify_key_package`]) **and against the account's signed device list** in the
//!   device's [`TrustStore`] (stage M1: a device the account's identity key did not list is refused, so the server
//!   cannot slip a ghost device into a conversation);
//! - **creates** a conversation (up to [`MAX_GROUP_ACCOUNTS`] people) and **adds** or **removes** devices: each change
//!   is an [`Outgoing`] commit (plus a Welcome for new devices) the platform posts (`chat-conversation-create`,
//!   `chat-commit`); it is merged only once the server accepted it ([`Device::commit_accepted`]) and dropped on a 409
//!   ([`Device::commit_refused`]: sync, then make the change again). The clear-text claim (`added`, `removed`) is read
//!   from the commit itself, so it always matches what members will check;
//! - **leaves** with proposals ([`Device::leave`]: this device and the account's other devices in the conversation);
//!   any member commits pending proposals ([`Device::commit_pending`]);
//! - keeps per conversation a **name** (the `group-meta` message) and the **message request** flag: a conversation
//!   started by an account this device has no accepted conversation with -- or that the server flagged -- waits in
//!   Requests until [`Device::accept`];
//! - **encrypts** an envelope for a conversation (`chat-send`) and **reads** what comes back (`crate::sync`);
//! - **saves** its whole state as bytes and is **restored** from them (the platforms keep those bytes in the
//!   encrypted store, `hearth-chat-store`).

use std::collections::{BTreeMap, BTreeSet};

use ciborium::value::Value;
use hearth_chat_format::cbor;
use hearth_chat_format::credential::DeviceIdentity;
use hearth_chat_format::devicelist::DeviceEntry;
use hearth_chat_format::envelope::{Body, Envelope};
use openmls::prelude::{tls_codec::*, *};
use openmls_basic_credential::SignatureKeyPair;
use openmls_rust_crypto::OpenMlsRustCrypto;
use openmls_traits::{random::OpenMlsRand, OpenMlsProvider};

use crate::identity::{AccountIdentity, DeviceProblem, TrustStore};
use crate::sync::Event;
use crate::{mls, CoreError, Result, CIPHERSUITE, DEFAULT_KEY_PACKAGE_LIFETIME_SECS, LIST_FRESH_MS, MAX_GROUP_ACCOUNTS, MAX_PAST_EPOCHS};

/// A key package as the directory hands it out: whose, which device, the bytes.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DirectoryEntry {
    pub address: String,
    pub device_id: String,
    pub key_package: Vec<u8>,
}

/// A change to a conversation, ready to post.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Outgoing {
    pub group_id: Vec<u8>,
    /// The epoch the commit was made at (what `chat-commit` carries; the server refuses it unless that is the
    /// conversation's epoch now). For a new conversation, the epoch after the commit (what `chat-conversation-create`
    /// carries).
    pub epoch: u64,
    /// The commit (empty for a conversation's creation: nobody else is in it yet to read one).
    pub commit: Vec<u8>,
    /// The Welcome for the devices added, the same bytes for each of them.
    pub welcome: Option<Vec<u8>>,
    /// The device ids added and removed, in clear for the server (each member's client checks them against the commit).
    pub added: Vec<String>,
    pub removed: Vec<String>,
    /// Devices the key-package claim handed out that are NOT on their account's current signed list (a device left
    /// over from before the person set chat up again, or one never approved): left out, not an error. Never posted.
    pub skipped: Vec<String>,
}

/// A proposal, ready to post (`chat-proposal`): the epoch it was made at and the bytes.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Proposal {
    pub group_id: Vec<u8>,
    pub epoch: u64,
    pub body: Vec<u8>,
}

/// What a device keeps about a conversation beside MLS's own state (inside the encrypted store, never on the server).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct GroupInfo {
    /// The name the members gave it (`group-meta`), empty for none.
    pub name: String,
    /// Waiting in Requests: started by an account this device had no accepted conversation with (or flagged so by
    /// the server, per the person's settings), until [`Device::accept`].
    pub request: bool,
    /// The device that added this one (from the Welcome's signature, not from the server).
    pub inviter: Option<DeviceIdentity>,
}

/// A Welcome came for a conversation this device had state of already (0.1.2).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Replaced {
    /// The epoch of the state this device held.
    pub previous_epoch: u64,
    /// The members of that state.
    pub previous_members: Vec<DeviceIdentity>,
    /// The old state was still ACTIVE (this device never saw a removal), so nothing was replaced yet: the Welcome
    /// waits until [`Device::confirm_replace`] or [`Device::decline_replace`]. False: the old state was inactive
    /// (removed or left) and was replaced at once, as in 0.1.1.
    pub needs_confirmation: bool,
}

/// What a Welcome did ([`Device::welcome`]).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Welcomed {
    pub group_id: Vec<u8>,
    pub replaced: Option<Replaced>,
}

/// A Welcome kept aside: it would replace a live state of the conversation (0.1.2).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PendingReplacement {
    pub group_id: Vec<u8>,
    /// The epoch the new state would be at.
    pub epoch: u64,
    /// The device whose Welcome it is (from the Welcome's signature).
    pub inviter: Option<DeviceIdentity>,
    /// The members of the new state.
    pub members: Vec<DeviceIdentity>,
    /// The epoch of the live state it would replace.
    pub previous_epoch: u64,
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct PendingWelcome {
    welcome: Vec<u8>,
    request: bool,
    epoch: u64,
    inviter: Option<DeviceIdentity>,
    /// Each new member with its MLS signature key (for the device-list check).
    members: Vec<(DeviceIdentity, Vec<u8>)>,
    previous_epoch: u64,
}

pub struct Device {
    identity: DeviceIdentity,
    provider: OpenMlsRustCrypto,
    signer: SignatureKeyPair,
    groups: BTreeMap<Vec<u8>, MlsGroup>,
    info: BTreeMap<Vec<u8>, GroupInfo>,
    trust: TrustStore,
    account: Option<AccountIdentity>,
    /// Welcomes over a live state, waiting for the person (0.1.2).
    pending: BTreeMap<Vec<u8>, PendingWelcome>,
}

fn group_config() -> MlsGroupCreateConfig {
    MlsGroupCreateConfig::builder()
        .ciphersuite(CIPHERSUITE)
        .use_ratchet_tree_extension(true)
        .wire_format_policy(PURE_CIPHERTEXT_WIRE_FORMAT_POLICY)
        .max_past_epochs(MAX_PAST_EPOCHS)
        // the envelope is padded to its bucket before it gets here (hearth_chat_format::padding)
        .padding_size(0)
        .build()
}

fn join_config() -> MlsGroupJoinConfig {
    MlsGroupJoinConfig::builder()
        .use_ratchet_tree_extension(true)
        .wire_format_policy(PURE_CIPHERTEXT_WIRE_FORMAT_POLICY)
        .max_past_epochs(MAX_PAST_EPOCHS)
        .padding_size(0)
        .build()
}

/// The device identity inside an MLS credential.
pub fn identity_of(credential: &Credential) -> Result<DeviceIdentity> {
    let basic = BasicCredential::try_from(credential.clone()).map_err(|_| CoreError::Refused("not a basic credential".into()))?;
    Ok(DeviceIdentity::from_bytes(basic.identity())?)
}

/// Who a pending (or staged) commit adds and removes, read from the commit itself.
fn commit_claims(g: &MlsGroup, sc: &StagedCommit) -> Result<(Vec<DeviceIdentity>, Vec<DeviceIdentity>)> {
    let added =
        sc.add_proposals().map(|p| identity_of(p.add_proposal().key_package().leaf_node().credential())).collect::<Result<Vec<_>>>()?;
    let removed = sc
        .remove_proposals()
        .map(|p| {
            let idx = p.remove_proposal().removed();
            g.member(idx).ok_or_else(|| CoreError::Refused("a removal of nobody".into())).and_then(identity_of)
        })
        .collect::<Result<Vec<_>>>()?;
    Ok((added, removed))
}

fn ids(v: &[DeviceIdentity]) -> Vec<String> {
    v.iter().map(|i| i.device_id.clone()).collect()
}

impl Device {
    /// A new device: its own signature key and credential (`hc1:<address>/<device_id>`).
    pub fn new(address: &str, device_id: &str) -> Result<Self> {
        let identity = DeviceIdentity::new(address, device_id)?;
        let provider = OpenMlsRustCrypto::default();
        let signer = SignatureKeyPair::new(CIPHERSUITE.signature_algorithm()).map_err(mls)?;
        signer.store(provider.storage()).map_err(mls)?;
        Ok(Device {
            identity,
            provider,
            signer,
            groups: BTreeMap::new(),
            info: BTreeMap::new(),
            trust: TrustStore::default(),
            account: None,
            pending: BTreeMap::new(),
        })
    }

    pub fn identity(&self) -> &DeviceIdentity {
        &self.identity
    }
    pub fn device_id(&self) -> &str {
        &self.identity.device_id
    }
    /// The device's MLS signature public key (what the account's signed device list names).
    pub fn signature_key(&self) -> Vec<u8> {
        self.signer.to_public_vec()
    }
    /// This device as an entry of its account's device list.
    pub fn list_entry(&self, kind: &str, label: &str) -> DeviceEntry {
        DeviceEntry { id: self.device_id().to_string(), key: self.signature_key(), kind: kind.to_string(), label: label.to_string() }
    }

    // ---- identity and trust ---------------------------------------------------------------------------------------

    /// The lists this device knows (other accounts' and its own).
    pub fn trust(&self) -> &TrustStore {
        &self.trust
    }
    pub fn trust_mut(&mut self) -> &mut TrustStore {
        &mut self.trust
    }
    /// Make this the account's first device: a new identity key, a list naming this device (version 1). Answers the
    /// signed list to publish (`chat-identity-set`); the device's own trust store takes it in too.
    pub fn create_account_identity(
        &mut self,
        kind: &str,
        label: &str,
        now_ms: u64,
    ) -> Result<hearth_chat_format::devicelist::SignedDeviceList> {
        if self.account.is_some() {
            return Err(CoreError::Refused("this device holds its account's identity key already".into()));
        }
        let acct = AccountIdentity::create(&self.identity.address, self.list_entry(kind, label), now_ms)?;
        let signed = acct.signed()?;
        self.trust.update(&self.identity.address, &signed, now_ms)?;
        self.account = Some(acct);
        Ok(signed)
    }
    /// The account identity, on the device that holds its key.
    pub fn account(&self) -> Option<&AccountIdentity> {
        self.account.as_ref()
    }
    /// Vouch for another device of this account (its id and MLS signature key, as that device shows them): the next
    /// signed list to publish. Then add it to this account's conversations ([`Device::own_devices_missing`]).
    pub fn approve_device(&mut self, entry: DeviceEntry, now_ms: u64) -> Result<hearth_chat_format::devicelist::SignedDeviceList> {
        let acct = self.account.as_mut().ok_or(CoreError::Refused("only a device holding the identity key approves devices".into()))?;
        let signed = acct.add_device(entry, now_ms)?;
        self.trust.update(&self.identity.address, &signed, now_ms)?;
        Ok(signed)
    }
    /// Take a device off this account's list (lost, sold, stale): the next signed list to publish. Every member's
    /// client then sees it unlisted and commits its removal.
    pub fn revoke_device(&mut self, device_id: &str, now_ms: u64) -> Result<hearth_chat_format::devicelist::SignedDeviceList> {
        if device_id == self.device_id() {
            return Err(CoreError::Refused("a device does not revoke itself from its own list".into()));
        }
        let acct = self.account.as_mut().ok_or(CoreError::Refused("only a device holding the identity key revokes devices".into()))?;
        let signed = acct.remove_device(device_id, now_ms)?;
        self.trust.update(&self.identity.address, &signed, now_ms)?;
        Ok(signed)
    }
    /// The safety number with another account (both lists known; this account's identity key from the trust store).
    pub fn safety_number(&self, their_address: &str) -> Result<String> {
        let me =
            self.trust.get(&self.identity.address).ok_or(CoreError::Untrusted(DeviceProblem::NoList(self.identity.address.clone())))?;
        self.trust.safety_number(&self.identity.address, &me.identity_key, their_address)
    }

    /// Every member of a conversation checked against its account's signed list: the problems (empty: all listed).
    /// `NoList` problems name the addresses whose lists the platform fetches (`chat-identity`) before asking again.
    pub fn check_group(&self, gid: &[u8]) -> Result<Vec<DeviceProblem>> {
        let g = self.group(gid)?;
        let mut out = vec![];
        for m in g.members() {
            let id = identity_of(&m.credential)?;
            if let Err(p) = self.trust.check_device(&id.address, &id.device_id, &m.signature_key) {
                if !out.contains(&p) {
                    out.push(p);
                }
            }
        }
        Ok(out)
    }

    /// The addresses in a conversation (its people).
    pub fn accounts(&self, gid: &[u8]) -> Result<Vec<String>> {
        let set: BTreeSet<String> = self.members(gid)?.into_iter().map(|m| m.address).collect();
        Ok(set.into_iter().collect())
    }

    /// This account's devices that are on its signed list but not yet in the conversation (the device that approved
    /// a new device adds it to every conversation: claim key packages for the own address, keep these).
    pub fn own_devices_missing(&self, gid: &[u8]) -> Result<Vec<String>> {
        let have: Vec<String> =
            self.members(gid)?.into_iter().filter(|m| m.address == self.identity.address).map(|m| m.device_id).collect();
        Ok(self
            .trust
            .get(&self.identity.address)
            .map(|k| k.list.devices.iter().map(|d| d.id.clone()).filter(|d| !have.contains(d)).collect())
            .unwrap_or_default())
    }

    /// Random bytes from the provider (message ids, group ids, client ids).
    pub fn random<const N: usize>(&self) -> Result<[u8; N]> {
        self.provider.rand().random_array().map_err(mls)
    }

    // ---- key packages -----------------------------------------------------------------------------------------------

    /// `n` key packages for `chat-keypackages-upload` (each is used once), or with `last_resort` one that may be used
    /// again when the others run out. Valid for [`DEFAULT_KEY_PACKAGE_LIFETIME_SECS`] (six months) from now.
    pub fn key_packages(&self, n: usize, last_resort: bool) -> Result<Vec<Vec<u8>>> {
        self.key_packages_with_lifetime(n, last_resort, DEFAULT_KEY_PACKAGE_LIFETIME_SECS)
    }

    /// [`Device::key_packages`] with an explicit lifetime in seconds (a client's setting). A key package past its
    /// lifetime is refused by every other client (`KeyPackageIn::validate`), so a device that may be left alone for
    /// long uploads long-lived ones and refills at every start and sync.
    pub fn key_packages_with_lifetime(&self, n: usize, last_resort: bool, lifetime_secs: u64) -> Result<Vec<Vec<u8>>> {
        (0..n)
            .map(|_| {
                let mut b = KeyPackage::builder().key_package_lifetime(Lifetime::new(lifetime_secs));
                if last_resort {
                    b = b.mark_as_last_resort();
                }
                let bundle = b.build(CIPHERSUITE, &self.provider, &self.signer, self.credential()).map_err(mls)?;
                bundle.key_package().tls_serialize_detached().map_err(mls)
            })
            .collect()
    }

    /// Check a key package the directory handed out: its signature, the protocol version, the cipher suite, and that
    /// its credential names exactly the address and device the directory said. Anything else is refused. (Whether
    /// the account's signed list names the device is [`Device::verify_listed_key_package`].)
    pub fn verify_key_package(&self, entry: &DirectoryEntry) -> Result<KeyPackage> {
        let expect = DeviceIdentity::new(&entry.address, &entry.device_id)?;
        let kp_in =
            KeyPackageIn::tls_deserialize_exact(&entry.key_package).map_err(|e| CoreError::Refused(format!("not a key package: {e:?}")))?;
        let kp = kp_in
            .validate(self.provider.crypto(), ProtocolVersion::Mls10)
            .map_err(|e| CoreError::Refused(format!("the key package does not verify: {e:?}")))?;
        if kp.ciphersuite() != CIPHERSUITE {
            return Err(CoreError::Refused("the key package is of another cipher suite".into()));
        }
        let got = identity_of(kp.leaf_node().credential())?;
        if got != expect {
            return Err(CoreError::Refused(format!("the directory said {expect} but the key package is {got}")));
        }
        Ok(kp)
    }

    /// [`Device::verify_key_package`], and the device must be on its account's signed list with the key package's
    /// signature key ([`CoreError::Untrusted`] otherwise; `NoList`: fetch `chat-identity` for the address first).
    pub fn verify_listed_key_package(&self, entry: &DirectoryEntry) -> Result<KeyPackage> {
        let kp = self.verify_key_package(entry)?;
        self.trust
            .check_device(&entry.address, &entry.device_id, kp.leaf_node().signature_key().as_slice())
            .map_err(CoreError::Untrusted)?;
        Ok(kp)
    }

    /// Sort the claim's entries (`chat-keypackages-claim`) before a create or an add:
    /// - a key package that does not verify, or names another device than the directory said: refused (an error);
    /// - a device its account's signed list names with ANOTHER key: refused (a swapped key is an attack);
    /// - no list known for the address: refused with `NoList` (fetch `chat-identity` first);
    /// - a device the list does not name: **skipped** (a device left over from before the person set chat up again,
    ///   or one not approved yet: stale, not an attack -- it is simply never added);
    /// - an account (other than this one) left with no device at all: [`CoreError::NoCurrentDevice`].
    ///
    /// Answers the key packages and entries kept, and the device ids skipped.
    fn screen(&self, entries: &[DirectoryEntry]) -> Result<(Vec<KeyPackage>, Vec<DirectoryEntry>, Vec<String>)> {
        let (mut kps, mut kept, mut skipped) = (vec![], vec![], vec![]);
        for e in entries {
            let kp = self.verify_key_package(e)?;
            match self.trust.check_device(&e.address, &e.device_id, kp.leaf_node().signature_key().as_slice()) {
                Ok(()) => {
                    kps.push(kp);
                    kept.push(e.clone());
                }
                Err(DeviceProblem::NotListed { device_id, .. }) => skipped.push(device_id),
                Err(p) => return Err(CoreError::Untrusted(p)),
            }
        }
        let asked: BTreeSet<String> = entries.iter().map(|e| e.address.trim().to_lowercase()).collect();
        for a in asked {
            if a != self.identity.address && !kept.iter().any(|e| e.address.trim().to_lowercase() == a) {
                return Err(CoreError::NoCurrentDevice(a));
            }
        }
        Ok((kps, kept, skipped))
    }

    /// The devices of THIS account the relay still holds (`chat-devices`) that are not on its current signed list:
    /// after setting chat up again with a new identity, remove each with `chat-device-remove` (docs/format-v1.md
    /// section 8.5). This device itself is never among them. Only the device that holds the account's identity key
    /// answers, and only with the account's list known: with no list, 0.1.1 named EVERY other device (a relay
    /// answering 404 for `chat-identity` could have made a client revoke all of its person's devices); now it is
    /// [`CoreError::Untrusted`] (`NoList`) -- fetch the list first.
    pub fn stale_own_devices(&self, relay_device_ids: &[String]) -> Result<Vec<String>> {
        if self.account.is_none() {
            return Err(CoreError::Refused("only the device that holds the account's identity key retires its old devices".into()));
        }
        let Some(k) = self.trust.get(&self.identity.address) else {
            return Err(CoreError::Untrusted(DeviceProblem::NoList(self.identity.address.clone())));
        };
        let listed: Vec<&str> = k.list.devices.iter().map(|d| d.id.as_str()).collect();
        Ok(relay_device_ids.iter().filter(|d| **d != self.identity.device_id && !listed.contains(&d.as_str())).cloned().collect())
    }

    /// The conversation's members as this device shows them: every member except those its account's signed list
    /// does not name (stale) or names with another key (untrusted). A member whose account's list is not known yet
    /// stays (fetch it, then ask again).
    pub fn listed_members(&self, gid: &[u8]) -> Result<Vec<DeviceIdentity>> {
        let g = self.group(gid)?;
        let mut out = vec![];
        for m in g.members() {
            let id = identity_of(&m.credential)?;
            match self.trust.check_device(&id.address, &id.device_id, &m.signature_key) {
                Ok(()) | Err(DeviceProblem::NoList(_)) => out.push(id),
                Err(_) => {}
            }
        }
        Ok(out)
    }

    /// Members whose account's current signed list does not name them (stale: left over from before the person set
    /// chat up again). Any member may commit their removal ([`Device::remove_stale`]).
    pub fn stale_members(&self, gid: &[u8]) -> Result<Vec<DeviceIdentity>> {
        let g = self.group(gid)?;
        let mut out = vec![];
        for m in g.members() {
            let id = identity_of(&m.credential)?;
            if id.device_id != self.identity.device_id
                && matches!(self.trust.check_device(&id.address, &id.device_id, &m.signature_key), Err(DeviceProblem::NotListed { .. }))
            {
                out.push(id);
            }
        }
        Ok(out)
    }

    /// Commit the removal of the stale members (`None` when there are none). A member is judged stale by THIS
    /// device's copy of its account's list, which a relay can keep old (withhold the version that approved a new
    /// phone): so the copy must have been fetched again within [`LIST_FRESH_MS`] of `now_ms`, in this run
    /// (`TrustStore::update`), else [`CoreError::RefetchRequired`] names the addresses to fetch. Never call it on a
    /// timer: it is a person's action, with the list version shown.
    pub fn remove_stale(&mut self, gid: &[u8], now_ms: u64) -> Result<Option<Outgoing>> {
        let stale = self.stale_members(gid)?;
        if stale.is_empty() {
            return Ok(None);
        }
        let mut old: Vec<String> = vec![];
        for m in &stale {
            if !self.trust.is_fresh(&m.address, now_ms, LIST_FRESH_MS) && !old.contains(&m.address) {
                old.push(m.address.clone());
            }
        }
        if !old.is_empty() {
            return Err(CoreError::RefetchRequired(old));
        }
        let ids: Vec<String> = stale.into_iter().map(|m| m.device_id).collect();
        self.remove(gid, &ids).map(Some)
    }

    fn credential(&self) -> CredentialWithKey {
        CredentialWithKey {
            credential: BasicCredential::new(self.identity.to_bytes()).into(),
            signature_key: self.signer.to_public_vec().into(),
        }
    }

    // ---- conversations ----------------------------------------------------------------------------------------------

    fn group(&self, gid: &[u8]) -> Result<&MlsGroup> {
        self.groups.get(gid).ok_or(CoreError::UnknownGroup)
    }

    pub fn groups(&self) -> Vec<Vec<u8>> {
        self.groups.keys().cloned().collect()
    }
    pub fn has_group(&self, gid: &[u8]) -> bool {
        self.groups.contains_key(gid)
    }
    pub fn epoch(&self, gid: &[u8]) -> Result<u64> {
        Ok(self.group(gid)?.epoch().as_u64())
    }
    pub fn is_active(&self, gid: &[u8]) -> Result<bool> {
        Ok(self.group(gid)?.is_active())
    }
    /// The members as their credentials say (every device of every account in the conversation).
    pub fn members(&self, gid: &[u8]) -> Result<Vec<DeviceIdentity>> {
        self.group(gid)?.members().map(|m| identity_of(&m.credential)).collect()
    }
    /// A value every member at the same epoch shares (members compare it to know they see the same group).
    pub fn epoch_authenticator(&self, gid: &[u8]) -> Result<Vec<u8>> {
        Ok(self.group(gid)?.epoch_authenticator().as_slice().to_vec())
    }
    /// The conversation's name, request flag and inviter.
    pub fn info(&self, gid: &[u8]) -> Result<GroupInfo> {
        self.group(gid)?;
        Ok(self.info.get(gid).cloned().unwrap_or_default())
    }
    /// The conversations waiting in Requests.
    pub fn requests(&self) -> Vec<Vec<u8>> {
        self.info.iter().filter(|(g, i)| i.request && self.groups.contains_key(*g)).map(|(g, _)| g.clone()).collect()
    }
    /// The person accepted a message request: the conversation moves to the list.
    pub fn accept(&mut self, gid: &[u8]) -> Result<()> {
        self.group(gid)?;
        self.info.entry(gid.to_vec()).or_default().request = false;
        Ok(())
    }
    /// The envelope that names a conversation (send it with [`Device::encrypt`]; this device's copy is set at once).
    pub fn rename(&mut self, gid: &[u8], name: &str, ts: u64) -> Result<Envelope> {
        self.group(gid)?;
        let env = Envelope {
            id: hearth_chat_format::ids::MessageId::from_random(self.random()?),
            ts,
            body: Body::GroupMeta { name: name.into() },
        };
        env.to_cbor()?;
        self.info.entry(gid.to_vec()).or_default().name = name.to_string();
        Ok(env)
    }

    /// Accounts this device shares an accepted conversation with (or its own): starting a conversation with one of
    /// them is not a message request.
    fn known_accounts(&self) -> BTreeSet<String> {
        let mut out = BTreeSet::new();
        out.insert(self.identity.address.clone());
        for (gid, g) in &self.groups {
            if self.info.get(gid).map(|i| i.request).unwrap_or(false) {
                continue;
            }
            for m in g.members() {
                if let Ok(id) = identity_of(&m.credential) {
                    out.insert(id.address);
                }
            }
        }
        out
    }

    fn check_size(g: &MlsGroup, more: &[DirectoryEntry]) -> Result<()> {
        let mut accts: BTreeSet<String> = g.members().filter_map(|m| identity_of(&m.credential).ok()).map(|i| i.address).collect();
        accts.extend(more.iter().map(|e| e.address.trim().to_lowercase()));
        if accts.len() > MAX_GROUP_ACCOUNTS {
            return Err(CoreError::TooManyMembers(accts.len()));
        }
        Ok(())
    }

    /// Start a conversation with the devices of the key packages given (every device of every other account, and
    /// this account's other devices), each checked against its account's signed list. Answers what
    /// `chat-conversation-create` posts: the group id (16 random bytes), the epoch after the commit, the Welcome and
    /// the device ids added. The conversation is this device's at once: nobody else can race a commit into a group
    /// nobody else knows yet.
    pub fn create(&mut self, entries: &[DirectoryEntry]) -> Result<Outgoing> {
        let (kps, entries, skipped) = self.screen(entries)?;
        let entries = &entries[..];
        if kps.is_empty() {
            return Err(CoreError::Refused("a conversation needs someone to talk to".into()));
        }
        let mut accts: BTreeSet<String> = entries.iter().map(|e| e.address.clone()).collect();
        accts.insert(self.identity.address.clone());
        if accts.len() > MAX_GROUP_ACCOUNTS {
            return Err(CoreError::TooManyMembers(accts.len()));
        }
        let gid: [u8; 16] = self.random()?;
        let mut g =
            MlsGroup::new_with_group_id(&self.provider, &self.signer, &group_config(), GroupId::from_slice(&gid), self.credential())
                .map_err(mls)?;
        let (_commit, welcome, _gi) = g.add_members(&self.provider, &self.signer, &kps).map_err(mls)?;
        let (added, removed) = commit_claims(&g, g.pending_commit().ok_or(CoreError::Mls("no pending commit".into()))?)?;
        g.merge_pending_commit(&self.provider).map_err(mls)?;
        let out = Outgoing {
            group_id: gid.to_vec(),
            epoch: g.epoch().as_u64(),
            commit: vec![],
            welcome: Some(welcome.to_bytes().map_err(mls)?),
            added: ids(&added),
            removed: ids(&removed),
            skipped,
        };
        self.groups.insert(gid.to_vec(), g);
        self.info.insert(gid.to_vec(), GroupInfo::default());
        Ok(out)
    }

    fn outgoing(g: &MlsGroup, gid: &[u8], epoch: u64, commit: MlsMessageOut, welcome: Option<MlsMessageOut>) -> Result<Outgoing> {
        let (added, removed) = commit_claims(g, g.pending_commit().ok_or(CoreError::Mls("no pending commit".into()))?)?;
        Ok(Outgoing {
            group_id: gid.to_vec(),
            epoch,
            commit: commit.to_bytes().map_err(mls)?,
            welcome: welcome.map(|w| w.to_bytes().map_err(mls)).transpose()?,
            added: ids(&added),
            removed: ids(&removed),
            skipped: vec![],
        })
    }

    /// Add devices to a conversation (each checked against its account's signed list; at most
    /// [`MAX_GROUP_ACCOUNTS`] people after it): a commit made at the current epoch, pending until the server says yes.
    /// Proposals waiting in this epoch (a member's leave) go into the same commit, and into its claim.
    pub fn add(&mut self, gid: &[u8], entries: &[DirectoryEntry]) -> Result<Outgoing> {
        let (kps, entries, skipped) = self.screen(entries)?;
        let entries = &entries[..];
        if kps.is_empty() {
            return Err(CoreError::Refused("nobody to add".into()));
        }
        let (provider, signer) = (&self.provider, &self.signer);
        let g = self.groups.get_mut(gid).ok_or(CoreError::UnknownGroup)?;
        if !g.is_active() {
            return Err(CoreError::NotMember);
        }
        Self::check_size(g, entries)?;
        let epoch = g.epoch().as_u64();
        let (commit, welcome, _gi) = g.add_members(provider, signer, &kps).map_err(mls)?;
        let mut o = Self::outgoing(g, gid, epoch, commit, Some(welcome))?;
        o.skipped = skipped;
        Ok(o)
    }

    /// Remove devices (by device id) from a conversation: a commit, pending until the server says yes.
    pub fn remove(&mut self, gid: &[u8], device_ids: &[String]) -> Result<Outgoing> {
        let (provider, signer) = (&self.provider, &self.signer);
        let me = self.identity.device_id.clone();
        let g = self.groups.get_mut(gid).ok_or(CoreError::UnknownGroup)?;
        if !g.is_active() {
            return Err(CoreError::NotMember);
        }
        let mut idx = vec![];
        for d in device_ids {
            if *d == me {
                return Err(CoreError::Refused("a device leaves with a proposal, not by removing itself".into()));
            }
            let m = g
                .members()
                .find(|m| identity_of(&m.credential).map(|i| i.device_id == *d).unwrap_or(false))
                .ok_or_else(|| CoreError::Refused(format!("{d} is not a member")))?;
            idx.push(m.index);
        }
        let epoch = g.epoch().as_u64();
        let (commit, welcome, _gi) = g.remove_members(provider, signer, &idx).map_err(mls)?;
        Self::outgoing(g, gid, epoch, commit, welcome)
    }

    /// Remove a person: every device of the address (a commit).
    pub fn remove_account(&mut self, gid: &[u8], address: &str) -> Result<Outgoing> {
        let address = address.trim().to_lowercase();
        if address == self.identity.address {
            return Err(CoreError::Refused("to take this account out, leave".into()));
        }
        let devs: Vec<String> = self.members(gid)?.into_iter().filter(|m| m.address == address).map(|m| m.device_id).collect();
        if devs.is_empty() {
            return Err(CoreError::Refused(format!("{address} is not in the conversation")));
        }
        self.remove(gid, &devs)
    }

    /// Refresh this device's keys in a conversation (post-compromise security: after it, a stolen old key reads
    /// nothing new): a commit, pending until the server says yes.
    pub fn update(&mut self, gid: &[u8]) -> Result<Outgoing> {
        let (provider, signer) = (&self.provider, &self.signer);
        let g = self.groups.get_mut(gid).ok_or(CoreError::UnknownGroup)?;
        if !g.is_active() {
            return Err(CoreError::NotMember);
        }
        let epoch = g.epoch().as_u64();
        let bundle = g.self_update(provider, signer, LeafNodeParameters::default()).map_err(mls)?;
        let commit = bundle.into_commit();
        Self::outgoing(g, gid, epoch, commit, None)
    }

    /// Leave a conversation: proposals that remove this device and the account's other devices in it, one per
    /// device, to post with `chat-proposal`. Another member commits them ([`Device::commit_pending`]); this device
    /// learns it is out when that commit arrives (`removed_me`). A proposal belongs to its epoch: if the conversation
    /// moves on first, leave again.
    pub fn leave(&mut self, gid: &[u8]) -> Result<Vec<Proposal>> {
        let (provider, signer) = (&self.provider, &self.signer);
        let me = self.identity.clone();
        let g = self.groups.get_mut(gid).ok_or(CoreError::UnknownGroup)?;
        if !g.is_active() {
            return Err(CoreError::NotMember);
        }
        let epoch = g.epoch().as_u64();
        let mut out = vec![];
        let siblings: Vec<LeafNodeIndex> = g
            .members()
            .filter_map(|m| identity_of(&m.credential).ok().map(|i| (m.index, i)))
            .filter(|(_, i)| i.address == me.address && i.device_id != me.device_id)
            .map(|(idx, _)| idx)
            .collect();
        for idx in siblings {
            let (msg, _r) = g.propose_remove_member(provider, signer, idx).map_err(mls)?;
            out.push(Proposal { group_id: gid.to_vec(), epoch, body: msg.to_bytes().map_err(mls)? });
        }
        let msg = g.leave_group(provider, signer).map_err(mls)?;
        out.push(Proposal { group_id: gid.to_vec(), epoch, body: msg.to_bytes().map_err(mls)? });
        Ok(out)
    }

    /// Are there proposals waiting in this epoch (a member's leave) for a commit?
    pub fn has_pending_proposals(&self, gid: &[u8]) -> Result<bool> {
        Ok(self.group(gid)?.pending_proposals().next().is_some())
    }

    /// Commit the proposals waiting in this epoch (whichever member sees them first does; a 409 means another did).
    /// `None` when there is nothing to commit, or when the only proposals are this device's own leave.
    pub fn commit_pending(&mut self, gid: &[u8]) -> Result<Option<Outgoing>> {
        let (provider, signer) = (&self.provider, &self.signer);
        let me = self.identity.device_id.clone();
        let g = self.groups.get_mut(gid).ok_or(CoreError::UnknownGroup)?;
        if !g.is_active() {
            return Err(CoreError::NotMember);
        }
        if g.pending_proposals().next().is_none() {
            return Ok(None);
        }
        // a leaving device cannot commit its own removal
        let own_leave = g.pending_proposals().any(|p| match p.proposal() {
            Proposal_::Remove(r) => g.member(r.removed()).and_then(|c| identity_of(c).ok()).map(|i| i.device_id == me).unwrap_or(false),
            _ => false,
        });
        if own_leave {
            return Ok(None);
        }
        let epoch = g.epoch().as_u64();
        let (commit, welcome, _gi) = g.commit_to_pending_proposals(provider, signer).map_err(mls)?;
        Self::outgoing(g, gid, epoch, commit, welcome).map(Some)
    }

    /// Is a commit of this device's own pending (made, not yet accepted or refused)? A client recovering from a crash
    /// between saving and posting asks this before it re-posts.
    pub fn has_pending_commit(&self, gid: &[u8]) -> Result<bool> {
        Ok(self.group(gid)?.pending_commit().is_some())
    }

    /// The server accepted the pending commit: merge it (the conversation moves to the next epoch).
    pub fn commit_accepted(&mut self, gid: &[u8]) -> Result<()> {
        let provider = &self.provider;
        self.groups.get_mut(gid).ok_or(CoreError::UnknownGroup)?.merge_pending_commit(provider).map_err(mls)
    }

    /// The server refused the pending commit (409: someone else's commit came first): drop it. The caller syncs,
    /// then makes the change again.
    pub fn commit_refused(&mut self, gid: &[u8]) -> Result<()> {
        let storage = self.provider.storage();
        self.groups.get_mut(gid).ok_or(CoreError::UnknownGroup)?.clear_pending_commit(storage).map_err(mls)
    }

    /// Encrypt an envelope for a conversation: (the bytes for `chat-send`, the epoch it was made at).
    pub fn encrypt(&mut self, gid: &[u8], env: &Envelope) -> Result<(Vec<u8>, u64)> {
        let sealed = env.seal()?;
        let (provider, signer) = (&self.provider, &self.signer);
        let g = self.groups.get_mut(gid).ok_or(CoreError::UnknownGroup)?;
        if !g.is_active() {
            return Err(CoreError::NotMember);
        }
        let epoch = g.epoch().as_u64();
        let m = g.create_message(provider, signer, &sealed).map_err(mls)?;
        Ok((m.to_bytes().map_err(mls)?, epoch))
    }

    /// Join from a Welcome (a `welcome` item of `chat-changes`): answers the group id. The conversation is a message
    /// request when `server_says_request` (the server's flag, from the person's settings) or when the inviting
    /// account shares no accepted conversation with this device. A Welcome over a live state of the conversation is
    /// kept aside ([`CoreError::ReplaceNeedsConfirmation`]; see [`Device::welcome`]).
    pub fn join(&mut self, welcome: &[u8]) -> Result<Vec<u8>> {
        self.join_flagged(welcome, false)
    }

    pub fn join_flagged(&mut self, welcome: &[u8], server_says_request: bool) -> Result<Vec<u8>> {
        let w = self.welcome(welcome, server_says_request)?;
        if matches!(&w.replaced, Some(r) if r.needs_confirmation) {
            return Err(CoreError::ReplaceNeedsConfirmation(w.group_id));
        }
        Ok(w.group_id)
    }

    /// Take in a Welcome. Three cases (0.1.2, format-v1 section 7 "Added back"):
    /// - a conversation this device has no state of: joined;
    /// - a conversation this device holds an INACTIVE state of (removed, or left) at an earlier epoch: the old state is
    ///   replaced at once (`replaced: Some(needs_confirmation: false)`);
    /// - a conversation this device holds an ACTIVE state of, at an earlier epoch: a device removed and added back
    ///   while away sees exactly this -- and so does a member who builds a FORK under the same group id and welcomes
    ///   this device into it. The core cannot tell them apart, so nothing is replaced: the Welcome is kept aside
    ///   (`replaced: Some(needs_confirmation: true)`, [`Device::pending_replacement`]) until the person confirms
    ///   ([`Device::confirm_replace`]) or declines ([`Device::decline_replace`]); the live state stands meanwhile and
    ///   keeps reading the conversation. A Welcome not later than the state held is a replay and is refused.
    ///
    /// Only a Welcome that decrypted with one of this device's own key packages (HPKE: a relay cannot make one) and
    /// whose group info verifies does anything; a failed join changes nothing (OpenMLS deletes the key package before
    /// a join can still fail, so the device's storage is put back as it was on any error).
    pub fn welcome(&mut self, welcome: &[u8], server_says_request: bool) -> Result<Welcomed> {
        self.welcome_with(welcome, server_says_request, false)
    }

    fn welcome_with(&mut self, welcome: &[u8], server_says_request: bool, confirmed: bool) -> Result<Welcomed> {
        let snapshot = self.provider.storage().values.read().expect("storage lock").clone();
        let r = self.welcome_inner(welcome, server_says_request, confirmed);
        if !matches!(&r, Ok((_, true))) {
            // an error, or a preview that must leave the live state as it was
            *self.provider.storage().values.write().expect("storage lock") = snapshot;
        }
        r.map(|(w, _)| w)
    }

    /// Answers the outcome and whether the storage changes are to be kept.
    fn welcome_inner(&mut self, welcome: &[u8], server_says_request: bool, confirmed: bool) -> Result<(Welcomed, bool)> {
        let msg = MlsMessageIn::tls_deserialize_exact(welcome).map_err(|e| CoreError::Refused(format!("not an MLS message: {e:?}")))?;
        let MlsMessageBodyIn::Welcome(w) = msg.extract() else { return Err(CoreError::Refused("not a Welcome".into())) };
        let processed = ProcessedWelcome::new_from_welcome(&self.provider, &join_config(), w).map_err(mls)?;
        let gid = processed.unverified_group_info().group_id().as_slice().to_vec();
        let new_epoch = processed.unverified_group_info().epoch().as_u64();
        let known = self.known_accounts();
        let (replaced, preview) = match self.groups.get_mut(&gid) {
            None => (None, false),
            Some(old) if old.epoch().as_u64() >= new_epoch => {
                return Err(CoreError::Refused("a Welcome not later than this device's state of the conversation (a replay)".into()))
            }
            Some(old) => {
                let previous_epoch = old.epoch().as_u64();
                let previous_members = old.members().map(|m| identity_of(&m.credential)).collect::<Result<Vec<_>>>()?;
                let needs_confirmation = old.is_active() && !confirmed;
                old.delete(self.provider.storage()).map_err(mls)?;
                (Some(Replaced { previous_epoch, previous_members, needs_confirmation }), needs_confirmation)
            }
        };
        let staged = processed.into_staged_welcome(&self.provider, None).map_err(mls)?;
        let inviter = staged.welcome_sender().map_err(mls).and_then(|l| identity_of(l.credential())).ok();
        let g = staged.into_group(&self.provider).map_err(mls)?;
        if g.group_id().as_slice() != gid.as_slice() {
            return Err(CoreError::Refused("the Welcome's group is not the one it named".into()));
        }
        let members: Vec<(DeviceIdentity, Vec<u8>)> =
            g.members().map(|m| identity_of(&m.credential).map(|i| (i, m.signature_key.clone()))).collect::<Result<Vec<_>>>()?;
        if members.iter().map(|(i, _)| i.address.clone()).collect::<BTreeSet<_>>().len() > MAX_GROUP_ACCOUNTS {
            // joined by MLS, but more people than a conversation holds: refused (the storage is put back)
            return Err(CoreError::TooManyMembers(MAX_GROUP_ACCOUNTS + 1));
        }
        let request = server_says_request || inviter.as_ref().map(|i| !known.contains(&i.address)).unwrap_or(true);
        if preview {
            // the live state stands: the Welcome waits for the person (the storage is put back by the caller)
            let previous_epoch = replaced.as_ref().map(|r| r.previous_epoch).unwrap_or(0);
            self.pending.insert(
                gid.clone(),
                PendingWelcome { welcome: welcome.to_vec(), request, epoch: new_epoch, inviter, members, previous_epoch },
            );
            return Ok((Welcomed { group_id: gid, replaced }, false));
        }
        let name = if replaced.is_some() { self.info.get(&gid).map(|i| i.name.clone()).unwrap_or_default() } else { String::new() };
        self.groups.insert(gid.clone(), g);
        self.info.insert(gid.clone(), GroupInfo { name, request, inviter });
        self.pending.remove(&gid);
        Ok((Welcomed { group_id: gid, replaced }, true))
    }

    /// The conversations whose replacement waits for the person.
    pub fn pending_replacements(&self) -> Vec<Vec<u8>> {
        self.pending.keys().cloned().collect()
    }

    /// What the Welcome kept aside for a conversation would make of it.
    pub fn pending_replacement(&self, gid: &[u8]) -> Option<PendingReplacement> {
        self.pending.get(gid).map(|p| PendingReplacement {
            group_id: gid.to_vec(),
            epoch: p.epoch,
            inviter: p.inviter.clone(),
            members: p.members.iter().map(|(i, _)| i.clone()).collect(),
            previous_epoch: p.previous_epoch,
        })
    }

    /// The device-list problems of the members a kept-aside Welcome would bring in.
    fn pending_problems(&self, p: &PendingWelcome) -> Vec<DeviceProblem> {
        let mut out = vec![];
        for (id, key) in &p.members {
            if let Err(pr) = self.trust.check_device(&id.address, &id.device_id, key) {
                if !out.contains(&pr) {
                    out.push(pr);
                }
            }
        }
        out
    }

    /// The person confirmed: the live state of the conversation is dropped and the kept-aside Welcome joined. Answers
    /// the `Joined` event as an ingest would have.
    pub fn confirm_replace(&mut self, gid: &[u8]) -> Result<Event> {
        let p = self.pending.remove(gid).ok_or(CoreError::Refused("no replacement waits for that conversation".into()))?;
        let w = match self.welcome_with(&p.welcome, p.request, true) {
            Ok(w) => w,
            Err(e) => {
                // (the state moved on since: a later Welcome, a replay now) -- the live state stands
                self.pending.insert(gid.to_vec(), p);
                return Err(e);
            }
        };
        let info = self.info(&w.group_id)?;
        Ok(Event::Joined {
            epoch: self.epoch(&w.group_id)?,
            members: self.members(&w.group_id)?,
            inviter: info.inviter,
            request: info.request,
            problems: self.check_group(&w.group_id)?,
            replaced: w.replaced,
            group_id: w.group_id,
        })
    }

    /// The person declined: the kept-aside Welcome is dropped; the live state stands (and the key package it used is
    /// still in this device's storage, since the preview never kept its changes).
    pub fn decline_replace(&mut self, gid: &[u8]) -> Result<()> {
        self.pending.remove(gid).map(|_| ()).ok_or(CoreError::Refused("no replacement waits for that conversation".into()))
    }

    /// The `Joined` event for a Welcome taken in by [`Device::welcome`] (a kept-aside one describes the state it would
    /// make, with `replaced.needs_confirmation`).
    pub(crate) fn joined_event(&self, w: Welcomed) -> Result<Event> {
        if matches!(&w.replaced, Some(r) if r.needs_confirmation) {
            let p = self.pending.get(&w.group_id).ok_or(CoreError::UnknownGroup)?;
            return Ok(Event::Joined {
                epoch: p.epoch,
                members: p.members.iter().map(|(i, _)| i.clone()).collect(),
                inviter: p.inviter.clone(),
                request: p.request,
                problems: self.pending_problems(p),
                replaced: w.replaced,
                group_id: w.group_id,
            });
        }
        let info = self.info(&w.group_id)?;
        Ok(Event::Joined {
            epoch: self.epoch(&w.group_id)?,
            members: self.members(&w.group_id)?,
            inviter: info.inviter,
            request: info.request,
            problems: self.check_group(&w.group_id)?,
            replaced: w.replaced,
            group_id: w.group_id,
        })
    }

    /// Decrypt and process one message of a conversation. `expected`: what the server LABELLED the item, checked
    /// against what the bytes turn out to be (0.1.2): a commit delivered as an `app` or `proposal` item would skip
    /// the membership-claim check, so it is refused as a lie of the server, not merged; an application message or a
    /// proposal under another label likewise.
    pub(crate) fn process_raw(&mut self, gid: &[u8], bytes: &[u8], expected: Expected<'_>) -> Result<Event> {
        let provider = &self.provider;
        let me = self.identity.clone();
        let g = self.groups.get_mut(gid).ok_or(CoreError::UnknownGroup)?;
        if !g.is_active() {
            return Err(CoreError::NotMember);
        }
        let msg = MlsMessageIn::tls_deserialize_exact(bytes).map_err(|e| CoreError::Refused(format!("not an MLS message: {e:?}")))?;
        let pm = msg.try_into_protocol_message().map_err(|e| CoreError::Refused(format!("not a group message: {e:?}")))?;
        if pm.group_id().as_slice() != gid {
            return Err(CoreError::Refused("the message is of another conversation".into()));
        }
        let processed = g.process_message(provider, pm).map_err(mls)?;
        let sender = identity_of(processed.credential())?;
        let epoch = processed.epoch().as_u64();
        let content = processed.into_content();
        let is = match &content {
            ProcessedMessageContent::ApplicationMessage(_) => "an application message",
            ProcessedMessageContent::StagedCommitMessage(_) => "a commit",
            ProcessedMessageContent::ProposalMessage(_) => "a proposal",
            _ => "another message",
        };
        let fits = match (&expected, &content) {
            (Expected::Any, _) => true,
            (Expected::App, ProcessedMessageContent::ApplicationMessage(_)) => true,
            (Expected::Commit(..), ProcessedMessageContent::StagedCommitMessage(_)) => true,
            (Expected::Proposal, ProcessedMessageContent::ProposalMessage(_)) => true,
            _ => false,
        };
        if !fits {
            // refused, not merged (a staged commit dropped here changes nothing)
            return Err(CoreError::ServerLied(format!("the server filed {is} as {} item", expected.label())));
        }
        match content {
            ProcessedMessageContent::ApplicationMessage(a) => {
                let envelope = Envelope::open(&a.into_bytes())?;
                if let Body::GroupMeta { name } = &envelope.body {
                    self.info.entry(gid.to_vec()).or_default().name = name.clone();
                }
                Ok(Event::Message { group_id: gid.to_vec(), sender, envelope, epoch })
            }
            ProcessedMessageContent::StagedCommitMessage(sc) => {
                // who the commit adds and removes, from the commit itself
                let (added, removed) = commit_claims(g, &sc)?;
                if let Expected::Commit(c_add, c_rem) = expected {
                    let (mut a, mut r) = (ids(&added), ids(&removed));
                    let (mut ca, mut cr) = (c_add.to_vec(), c_rem.to_vec());
                    a.sort();
                    r.sort();
                    ca.sort();
                    cr.sort();
                    if a != ca || r != cr {
                        // refused, not merged: the conversation stays where it was and the app warns
                        return Err(CoreError::ServerLied(format!(
                            "the server says added {ca:?} removed {cr:?}; the commit adds {a:?} removes {r:?}"
                        )));
                    }
                }
                // the size cap holds for commits made by others too
                let mut accts: BTreeSet<String> = g.members().filter_map(|m| identity_of(&m.credential).ok()).map(|i| i.address).collect();
                for r in &removed {
                    if !g.members().filter_map(|m| identity_of(&m.credential).ok()).any(|i| i.address == r.address && !removed.contains(&i))
                    {
                        accts.remove(&r.address);
                    }
                }
                accts.extend(added.iter().map(|a| a.address.clone()));
                if accts.len() > MAX_GROUP_ACCOUNTS {
                    return Err(CoreError::TooManyMembers(accts.len()));
                }
                let removed_me = sc.self_removed() || removed.contains(&me);
                g.merge_staged_commit(provider, *sc).map_err(mls)?;
                let problems = added
                    .iter()
                    .filter_map(|a| {
                        let key = g
                            .members()
                            .find(|m| identity_of(&m.credential).map(|i| i == *a).unwrap_or(false))
                            .map(|m| m.signature_key.clone())
                            .unwrap_or_default();
                        self.trust.check_device(&a.address, &a.device_id, &key).err()
                    })
                    .collect();
                Ok(Event::Commit { group_id: gid.to_vec(), by: sender, epoch: g.epoch().as_u64(), added, removed, removed_me, problems })
            }
            ProcessedMessageContent::ProposalMessage(qp) => {
                let removes = match qp.proposal() {
                    Proposal_::Remove(r) => g.member(r.removed()).map(identity_of).transpose()?.into_iter().collect(),
                    _ => vec![],
                };
                let what = format!("{:?}", qp.proposal().proposal_type());
                if removes.is_empty() {
                    // only removals (leaves) are proposed in format v1; anything else is not kept
                    return Ok(Event::Ignored { group_id: gid.to_vec(), what: format!("a {what} proposal") });
                }
                g.store_pending_proposal(provider.storage(), *qp).map_err(mls)?;
                Ok(Event::Proposal { group_id: gid.to_vec(), by: sender, removes, epoch })
            }
            other => Ok(Event::Ignored { group_id: gid.to_vec(), what: format!("{other:?}").chars().take(40).collect() }),
        }
    }

    // ---- saved state ---------------------------------------------------------------------------------------------------

    /// The whole state as bytes (private keys included: the platform keeps them in its encrypted store, never on the
    /// server). Format v1 revision M1 adds `info`, `trust` and `account`; an M0 state (without them) still restores.
    pub fn save(&self) -> Vec<u8> {
        let values = self.provider.storage().values.read().expect("storage lock");
        let mut kv: Vec<(&Vec<u8>, &Vec<u8>)> = values.iter().collect();
        kv.sort();
        let info = self
            .info
            .iter()
            .map(|(g, i)| {
                let mut f =
                    vec![("gid", Value::Bytes(g.clone())), ("name", Value::Text(i.name.clone())), ("request", Value::Bool(i.request))];
                if let Some(inv) = &i.inviter {
                    f.push(("inviter", Value::Bytes(inv.to_bytes())));
                }
                cbor::map(f)
            })
            .collect();
        let pending = self
            .pending
            .iter()
            .map(|(g, p)| {
                let mut f = vec![
                    ("gid", Value::Bytes(g.clone())),
                    ("welcome", Value::Bytes(p.welcome.clone())),
                    ("request", Value::Bool(p.request)),
                    ("epoch", Value::Integer(p.epoch.into())),
                    ("prev", Value::Integer(p.previous_epoch.into())),
                    (
                        "members",
                        Value::Array(
                            p.members
                                .iter()
                                .map(|(i, k)| Value::Array(vec![Value::Bytes(i.to_bytes()), Value::Bytes(k.clone())]))
                                .collect(),
                        ),
                    ),
                ];
                if let Some(inv) = &p.inviter {
                    f.push(("inviter", Value::Bytes(inv.to_bytes())));
                }
                cbor::map(f)
            })
            .collect();
        let mut rec = vec![
            ("v", Value::Integer(1.into())),
            ("identity", Value::Bytes(self.identity.to_bytes())),
            ("sigkey", Value::Bytes(self.signer.to_public_vec())),
            ("groups", Value::Array(self.groups.keys().map(|g| Value::Bytes(g.clone())).collect())),
            (
                "storage",
                Value::Array(kv.into_iter().map(|(k, v)| Value::Array(vec![Value::Bytes(k.clone()), Value::Bytes(v.clone())])).collect()),
            ),
            ("info", Value::Array(info)),
            ("trust", Value::Bytes(self.trust.to_cbor())),
            ("pending", Value::Array(pending)),
        ];
        if let Some(a) = &self.account {
            rec.push(("account", Value::Bytes(a.to_bytes().expect("a list that was valid stays valid"))));
        }
        cbor::to_vec(&cbor::map(rec))
    }

    pub fn restore(b: &[u8]) -> Result<Self> {
        let st = |w: &str| CoreError::State(w.to_string());
        let m = cbor::from_slice(b)?;
        if cbor::get_uint(&m, "v")? != 1 {
            return Err(st("unknown state version"));
        }
        let identity = DeviceIdentity::from_bytes(&cbor::get_bytes(&m, "identity")?)?;
        let sigkey = cbor::get_bytes(&m, "sigkey")?;
        let provider = OpenMlsRustCrypto::default();
        {
            let mut values = provider.storage().values.write().expect("storage lock");
            let Some(Value::Array(kv)) = cbor::get(&m, "storage") else { return Err(st("no storage")) };
            for pair in kv {
                match pair {
                    Value::Array(p) if p.len() == 2 => match (&p[0], &p[1]) {
                        (Value::Bytes(k), Value::Bytes(v)) => {
                            values.insert(k.clone(), v.clone());
                        }
                        _ => return Err(st("a storage entry is two byte strings")),
                    },
                    _ => return Err(st("a storage entry is a pair")),
                }
            }
        }
        let signer = SignatureKeyPair::read(provider.storage(), &sigkey, CIPHERSUITE.signature_algorithm())
            .ok_or_else(|| st("the signature key is not in the state"))?;
        let mut groups = BTreeMap::new();
        if let Some(Value::Array(gs)) = cbor::get(&m, "groups") {
            for g in gs {
                let Value::Bytes(gid) = g else { return Err(st("a group id is bytes")) };
                let group = MlsGroup::load(provider.storage(), &GroupId::from_slice(gid))
                    .map_err(mls)?
                    .ok_or_else(|| st("a group is missing from the state"))?;
                groups.insert(gid.clone(), group);
            }
        }
        let mut info = BTreeMap::new();
        if let Some(Value::Array(is)) = cbor::get(&m, "info") {
            for i in is {
                let inviter = match cbor::get(i, "inviter") {
                    Some(Value::Bytes(b)) => Some(DeviceIdentity::from_bytes(b)?),
                    _ => None,
                };
                info.insert(
                    cbor::get_bytes(i, "gid")?,
                    GroupInfo {
                        name: cbor::get_text(i, "name")?,
                        request: matches!(cbor::get(i, "request"), Some(Value::Bool(true))),
                        inviter,
                    },
                );
            }
        }
        let trust = match cbor::get(&m, "trust") {
            Some(Value::Bytes(t)) => TrustStore::from_cbor(t)?,
            _ => TrustStore::default(),
        };
        let account = match cbor::get(&m, "account") {
            Some(Value::Bytes(a)) => Some(AccountIdentity::from_bytes(a)?),
            _ => None,
        };
        let mut pending = BTreeMap::new();
        if let Some(Value::Array(ps)) = cbor::get(&m, "pending") {
            for p in ps {
                let inviter = match cbor::get(p, "inviter") {
                    Some(Value::Bytes(b)) => Some(DeviceIdentity::from_bytes(b)?),
                    _ => None,
                };
                let mut members = vec![];
                if let Some(Value::Array(ms)) = cbor::get(p, "members") {
                    for e in ms {
                        match e {
                            Value::Array(pair) if pair.len() == 2 => match (&pair[0], &pair[1]) {
                                (Value::Bytes(i), Value::Bytes(k)) => members.push((DeviceIdentity::from_bytes(i)?, k.clone())),
                                _ => return Err(st("a pending member is two byte strings")),
                            },
                            _ => return Err(st("a pending member is a pair")),
                        }
                    }
                }
                pending.insert(
                    cbor::get_bytes(p, "gid")?,
                    PendingWelcome {
                        welcome: cbor::get_bytes(p, "welcome")?,
                        request: matches!(cbor::get(p, "request"), Some(Value::Bool(true))),
                        epoch: cbor::get_uint(p, "epoch")?,
                        inviter,
                        members,
                        previous_epoch: cbor::get_uint(p, "prev")?,
                    },
                );
            }
        }
        Ok(Device { identity, provider, signer, groups, info, trust, account, pending })
    }

    /// Forget a conversation on this device (after it was removed, or left). A Welcome kept aside for it goes too.
    pub fn forget(&mut self, gid: &[u8]) -> Result<()> {
        self.pending.remove(gid);
        let mut g = self.groups.remove(gid).ok_or(CoreError::UnknownGroup)?;
        self.info.remove(gid);
        g.delete(self.provider.storage()).map_err(mls)
    }
}

/// What the server labelled a change item, for [`Device::process_raw`].
#[derive(Debug, Clone, Copy)]
pub(crate) enum Expected<'a> {
    /// A direct hand-over of bytes (tests): anything.
    Any,
    App,
    Proposal,
    /// A commit, with the server's clear-text claim (added, removed).
    Commit(&'a [String], &'a [String]),
}

impl Expected<'_> {
    fn label(&self) -> &'static str {
        match self {
            Expected::Any => "any",
            Expected::App => "an `app`",
            Expected::Proposal => "a `proposal`",
            Expected::Commit(..) => "a `commit`",
        }
    }
}

// OpenMLS's proposal enum, named apart from this crate's `Proposal` (the bytes to post).
use openmls::prelude::Proposal as Proposal_;
