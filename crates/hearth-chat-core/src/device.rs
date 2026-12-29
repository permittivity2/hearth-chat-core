//! One device's MLS state (plan 2.5: every device is a member of each of its account's conversations).
//!
//! A [`Device`] is made once per device, after the realm gave the device its id (`chat-device-add`). It then:
//! - makes **key packages** for the directory (`chat-keypackages-upload`), one of them the "last resort";
//! - checks key packages the directory hands out (`chat-keypackages-claim`) against the address and device the
//!   directory named ([`Device::verify_key_package`]);
//! - **creates** a conversation and **adds** or **removes** devices: each change is an [`Outgoing`] commit (plus a
//!   Welcome for new devices) the platform posts (`chat-conversation-create`, `chat-commit`); it is merged only once
//!   the server accepted it ([`Device::commit_accepted`]) and dropped on a 409 ([`Device::commit_refused`]: sync,
//!   then make the change again);
//! - **encrypts** an envelope for a conversation (`chat-send`) and **reads** what comes back (`crate::sync`);
//! - **saves** its whole state as bytes and is **restored** from them (the platforms keep those bytes encrypted:
//!   SQLCipher natively, a WebCrypto-wrapped snapshot on the web -- M1).

use std::collections::BTreeMap;

use hearth_chat_format::credential::DeviceIdentity;
use hearth_chat_format::envelope::Envelope;
use openmls::prelude::{tls_codec::*, *};
use openmls_basic_credential::SignatureKeyPair;
use openmls_rust_crypto::OpenMlsRustCrypto;
use openmls_traits::{random::OpenMlsRand, OpenMlsProvider};

use crate::{mls, CoreError, Result, CIPHERSUITE, MAX_PAST_EPOCHS};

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
}

pub struct Device {
    identity: DeviceIdentity,
    provider: OpenMlsRustCrypto,
    signer: SignatureKeyPair,
    groups: BTreeMap<Vec<u8>, MlsGroup>,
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

impl Device {
    /// A new device: its own signature key and credential (`hc1:<address>/<device_id>`).
    pub fn new(address: &str, device_id: &str) -> Result<Self> {
        let identity = DeviceIdentity::new(address, device_id)?;
        let provider = OpenMlsRustCrypto::default();
        let signer = SignatureKeyPair::new(CIPHERSUITE.signature_algorithm()).map_err(mls)?;
        signer.store(provider.storage()).map_err(mls)?;
        Ok(Device { identity, provider, signer, groups: BTreeMap::new() })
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

    fn credential(&self) -> CredentialWithKey {
        CredentialWithKey {
            credential: BasicCredential::new(self.identity.to_bytes()).into(),
            signature_key: self.signer.to_public_vec().into(),
        }
    }

    /// Random bytes from the provider (message ids, group ids, client ids).
    pub fn random<const N: usize>(&self) -> Result<[u8; N]> {
        self.provider.rand().random_array().map_err(mls)
    }

    // ---- key packages -----------------------------------------------------------------------------------------------

    /// `n` key packages for `chat-keypackages-upload` (each is used once), or with `last_resort` one that may be used
    /// again when the others run out.
    pub fn key_packages(&self, n: usize, last_resort: bool) -> Result<Vec<Vec<u8>>> {
        (0..n)
            .map(|_| {
                let mut b = KeyPackage::builder();
                if last_resort {
                    b = b.mark_as_last_resort();
                }
                let bundle = b.build(CIPHERSUITE, &self.provider, &self.signer, self.credential()).map_err(mls)?;
                bundle.key_package().tls_serialize_detached().map_err(mls)
            })
            .collect()
    }

    /// Check a key package the directory handed out: its signature, the protocol version, the cipher suite, and that
    /// its credential names exactly the address and device the directory said. Anything else is refused.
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

    /// Start a conversation with the devices of the key packages given (every device of every other account, and
    /// this account's other devices). Answers what `chat-conversation-create` posts: the group id (16 random bytes),
    /// the epoch after the commit, the Welcome and the device ids added. The conversation is this device's at once:
    /// nobody else can race a commit into a group nobody else knows yet.
    pub fn create(&mut self, entries: &[DirectoryEntry]) -> Result<Outgoing> {
        let kps = entries.iter().map(|e| self.verify_key_package(e)).collect::<Result<Vec<_>>>()?;
        if kps.is_empty() {
            return Err(CoreError::Refused("a conversation needs someone to talk to".into()));
        }
        let gid: [u8; 16] = self.random()?;
        let mut g =
            MlsGroup::new_with_group_id(&self.provider, &self.signer, &group_config(), GroupId::from_slice(&gid), self.credential())
                .map_err(mls)?;
        let (_commit, welcome, _gi) = g.add_members(&self.provider, &self.signer, &kps).map_err(mls)?;
        g.merge_pending_commit(&self.provider).map_err(mls)?;
        let out = Outgoing {
            group_id: gid.to_vec(),
            epoch: g.epoch().as_u64(),
            commit: vec![],
            welcome: Some(welcome.to_bytes().map_err(mls)?),
            added: entries.iter().map(|e| e.device_id.clone()).collect(),
            removed: vec![],
        };
        self.groups.insert(gid.to_vec(), g);
        Ok(out)
    }

    /// Add devices to a conversation: a commit made at the current epoch, pending until the server says yes.
    pub fn add(&mut self, gid: &[u8], entries: &[DirectoryEntry]) -> Result<Outgoing> {
        let kps = entries.iter().map(|e| self.verify_key_package(e)).collect::<Result<Vec<_>>>()?;
        let (provider, signer) = (&self.provider, &self.signer);
        let g = self.groups.get_mut(gid).ok_or(CoreError::UnknownGroup)?;
        if !g.is_active() {
            return Err(CoreError::NotMember);
        }
        let epoch = g.epoch().as_u64();
        let (commit, welcome, _gi) = g.add_members(provider, signer, &kps).map_err(mls)?;
        Ok(Outgoing {
            group_id: gid.to_vec(),
            epoch,
            commit: commit.to_bytes().map_err(mls)?,
            welcome: Some(welcome.to_bytes().map_err(mls)?),
            added: entries.iter().map(|e| e.device_id.clone()).collect(),
            removed: vec![],
        })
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
        let (commit, _w, _gi) = g.remove_members(provider, signer, &idx).map_err(mls)?;
        Ok(Outgoing {
            group_id: gid.to_vec(),
            epoch,
            commit: commit.to_bytes().map_err(mls)?,
            welcome: None,
            added: vec![],
            removed: device_ids.to_vec(),
        })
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
        let commit = bundle.into_commit().to_bytes().map_err(mls)?;
        Ok(Outgoing { group_id: gid.to_vec(), epoch, commit, welcome: None, added: vec![], removed: vec![] })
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

    /// Join from a Welcome (a `welcome` item of `chat-changes`): answers the group id.
    pub fn join(&mut self, welcome: &[u8]) -> Result<Vec<u8>> {
        let msg = MlsMessageIn::tls_deserialize_exact(welcome).map_err(|e| CoreError::Refused(format!("not an MLS message: {e:?}")))?;
        let MlsMessageBodyIn::Welcome(w) = msg.extract() else { return Err(CoreError::Refused("not a Welcome".into())) };
        let g = StagedWelcome::new_from_welcome(&self.provider, &join_config(), w, None)
            .map_err(mls)?
            .into_group(&self.provider)
            .map_err(mls)?;
        let gid = g.group_id().as_slice().to_vec();
        self.groups.insert(gid.clone(), g);
        Ok(gid)
    }

    /// Decrypt and process one message of a conversation (crate::sync calls this with the server's claim for a commit).
    pub(crate) fn process_raw(&mut self, gid: &[u8], bytes: &[u8], claimed: Option<(&[String], &[String])>) -> Result<crate::sync::Event> {
        use crate::sync::Event;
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
        match processed.into_content() {
            ProcessedMessageContent::ApplicationMessage(a) => {
                let envelope = Envelope::open(&a.into_bytes())?;
                Ok(Event::Message { group_id: gid.to_vec(), sender, envelope, epoch })
            }
            ProcessedMessageContent::StagedCommitMessage(sc) => {
                // who the commit adds and removes, from the commit itself
                let added = sc
                    .add_proposals()
                    .map(|p| identity_of(p.add_proposal().key_package().leaf_node().credential()))
                    .collect::<Result<Vec<_>>>()?;
                let removed = sc
                    .remove_proposals()
                    .map(|p| {
                        let idx = p.remove_proposal().removed();
                        g.member(idx).ok_or_else(|| CoreError::Refused("a removal of nobody".into())).and_then(identity_of)
                    })
                    .collect::<Result<Vec<_>>>()?;
                if let Some((c_add, c_rem)) = claimed {
                    let mut a: Vec<String> = added.iter().map(|i| i.device_id.clone()).collect();
                    let mut r: Vec<String> = removed.iter().map(|i| i.device_id.clone()).collect();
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
                let removed_me = sc.self_removed() || removed.contains(&me);
                g.merge_staged_commit(provider, *sc).map_err(mls)?;
                Ok(Event::Commit { group_id: gid.to_vec(), by: sender, epoch: g.epoch().as_u64(), added, removed, removed_me })
            }
            other => Ok(Event::Ignored { group_id: gid.to_vec(), what: format!("{other:?}").chars().take(40).collect() }),
        }
    }

    // ---- saved state ---------------------------------------------------------------------------------------------------

    /// The whole state as bytes (private keys included: the platform stores them encrypted, never on the server).
    pub fn save(&self) -> Vec<u8> {
        use ciborium::value::Value;
        let values = self.provider.storage().values.read().expect("storage lock");
        let mut kv: Vec<(&Vec<u8>, &Vec<u8>)> = values.iter().collect();
        kv.sort();
        let rec = hearth_chat_format::cbor::map(vec![
            ("v", Value::Integer(1.into())),
            ("identity", Value::Bytes(self.identity.to_bytes())),
            ("sigkey", Value::Bytes(self.signer.to_public_vec())),
            ("groups", Value::Array(self.groups.keys().map(|g| Value::Bytes(g.clone())).collect())),
            (
                "storage",
                Value::Array(kv.into_iter().map(|(k, v)| Value::Array(vec![Value::Bytes(k.clone()), Value::Bytes(v.clone())])).collect()),
            ),
        ]);
        hearth_chat_format::cbor::to_vec(&rec)
    }

    pub fn restore(b: &[u8]) -> Result<Self> {
        use ciborium::value::Value;
        use hearth_chat_format::cbor;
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
        Ok(Device { identity, provider, signer, groups })
    }

    /// Forget a conversation on this device (after it was removed, or left).
    pub fn forget(&mut self, gid: &[u8]) -> Result<()> {
        let mut g = self.groups.remove(gid).ok_or(CoreError::UnknownGroup)?;
        g.delete(self.provider.storage()).map_err(mls)
    }
}
