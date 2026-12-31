//! An account's identity key, its signed device list, and what a device knows of other accounts' lists
//! (format v1, "Device lists" and "Checking members"; plan 2.5 and 2.8).
//!
//! - [`IdentityKey`]: the Ed25519 key made on an account's first device and never sent to the server. It signs the
//!   list of the account's devices.
//! - [`AccountIdentity`]: this account's own key and current list: add or remove a device, and the signed list to
//!   publish (`chat-identity-set`).
//! - [`TrustStore`]: the lists this device has seen of every account it talks to (its own included), with the rules
//!   that keep the server from slipping a device in: a list must verify; a list signed by another key than the one
//!   known is an **identity change** the person must accept (and it drops the "verified" mark); a list older than
//!   the one known (a lower `version`), or another list under the same version, is refused as stale or forked.
//!   [`TrustStore::check_device`] says whether a device (its id and MLS signature key) is on its account's list.
//! - Safety numbers: [`TrustStore::safety_number`] from this account's key and the other's.

use std::collections::BTreeMap;

use ciborium::value::Value;
use hearth_chat_format::cbor;
use hearth_chat_format::devicelist::{DeviceEntry, DeviceList, SignedDeviceList};
use hearth_chat_format::safety;
use openmls::prelude::{OpenMlsCrypto, SignatureScheme};
use openmls_basic_credential::SignatureKeyPair;
use openmls_rust_crypto::OpenMlsRustCrypto;
use openmls_traits::{signatures::Signer, OpenMlsProvider};

use crate::{CoreError, Result};

/// How far in the future a list's timestamp may be before it is refused (a day: clocks differ, lists do not come
/// from the future).
pub const MAX_CLOCK_SKEW_MS: u64 = 24 * 3600 * 1000;

pub struct IdentityKey {
    key: SignatureKeyPair,
}

impl IdentityKey {
    /// A new identity key (the account's first device makes it).
    pub fn generate() -> Result<Self> {
        Ok(IdentityKey { key: SignatureKeyPair::new(SignatureScheme::ED25519).map_err(crate::mls)? })
    }
    /// The key from its saved bytes (`to_bytes`).
    pub fn from_bytes(b: &[u8]) -> Result<Self> {
        let key: SignatureKeyPair = ciborium::de::from_reader(b).map_err(|e| CoreError::State(format!("identity key: {e}")))?;
        if key.signature_scheme() != SignatureScheme::ED25519 {
            return Err(CoreError::State("an identity key is Ed25519".into()));
        }
        Ok(IdentityKey { key })
    }
    /// The private key's bytes for the device's encrypted store: never for the server.
    pub fn to_bytes(&self) -> Vec<u8> {
        let mut out = Vec::new();
        ciborium::ser::into_writer(&self.key, &mut out).expect("writing into a Vec cannot fail");
        out
    }
    pub fn public(&self) -> Vec<u8> {
        self.key.to_public_vec()
    }
    /// Sign a device list: the signed record the server stores.
    pub fn sign_list(&self, list: &DeviceList) -> Result<SignedDeviceList> {
        let cbor = list.to_cbor()?;
        let sig = self.key.sign(&DeviceList::signing_input(&cbor)).map_err(crate::mls)?;
        Ok(SignedDeviceList { list: cbor, key: self.public(), sig })
    }
}

/// Check a signed device list: the signature by the key it carries, the list's own shape, and -- when the caller
/// knows the account's identity key already (verified before, or from a safety-number check) -- that it is that key.
pub fn verify_list(signed: &SignedDeviceList, address: &str, known_key: Option<&[u8]>) -> Result<DeviceList> {
    if let Some(k) = known_key {
        if k != signed.key.as_slice() {
            return Err(CoreError::Refused("the device list is signed by another identity key than the one known for this account".into()));
        }
    }
    if signed.key.len() != 32 || signed.sig.len() != 64 {
        return Err(CoreError::Refused("an identity key is 32 bytes and its signature 64".into()));
    }
    let provider = OpenMlsRustCrypto::default();
    provider
        .crypto()
        .verify_signature(SignatureScheme::ED25519, &DeviceList::signing_input(&signed.list), &signed.key, &signed.sig)
        .map_err(|_| CoreError::Refused("the device list's signature does not verify".into()))?;
    let list = DeviceList::from_cbor(&signed.list)?;
    if list.address != address.trim().to_lowercase() {
        return Err(CoreError::Refused(format!("the device list is {}'s, not {address}'s", list.address)));
    }
    Ok(list)
}

// ---- this account ----------------------------------------------------------------------------------------------------

/// This account's identity key and the current list of its devices (kept on the device that holds the key).
pub struct AccountIdentity {
    key: IdentityKey,
    list: DeviceList,
}

impl AccountIdentity {
    /// The first device of an account: a new identity key and a list of one device (version 1).
    pub fn create(address: &str, first: DeviceEntry, now_ms: u64) -> Result<Self> {
        let list = DeviceList { address: address.trim().to_lowercase(), version: 1, ts: now_ms, devices: vec![first] };
        list.to_cbor()?; // the shape is checked once here
        Ok(AccountIdentity { key: IdentityKey::generate()?, list })
    }
    pub fn address(&self) -> &str {
        &self.list.address
    }
    pub fn public_key(&self) -> Vec<u8> {
        self.key.public()
    }
    pub fn list(&self) -> &DeviceList {
        &self.list
    }
    /// The signed list as `chat-identity-set` posts it.
    pub fn signed(&self) -> Result<SignedDeviceList> {
        self.key.sign_list(&self.list)
    }
    /// Add (or replace, by id) a device: the next version of the list.
    pub fn add_device(&mut self, d: DeviceEntry, now_ms: u64) -> Result<SignedDeviceList> {
        let mut next = self.list.clone();
        next.devices.retain(|x| x.id != d.id);
        next.devices.push(d);
        self.bump(next, now_ms)
    }
    /// Remove a device by id: the next version of the list.
    pub fn remove_device(&mut self, id: &str, now_ms: u64) -> Result<SignedDeviceList> {
        let mut next = self.list.clone();
        let before = next.devices.len();
        next.devices.retain(|x| x.id != id);
        if next.devices.len() == before {
            return Err(CoreError::Refused(format!("{id} is not on the list")));
        }
        self.bump(next, now_ms)
    }
    fn bump(&mut self, mut next: DeviceList, now_ms: u64) -> Result<SignedDeviceList> {
        next.version = self.list.version + 1;
        next.ts = now_ms.max(self.list.ts);
        let signed = self.key.sign_list(&next)?;
        self.list = next;
        Ok(signed)
    }
    pub fn to_bytes(&self) -> Result<Vec<u8>> {
        Ok(cbor::to_vec(&cbor::map(vec![
            ("v", Value::Integer(1.into())),
            ("key", Value::Bytes(self.key.to_bytes())),
            ("list", Value::Bytes(self.list.to_cbor()?)),
        ])))
    }
    pub fn from_bytes(b: &[u8]) -> Result<Self> {
        let m = cbor::from_slice(b)?;
        if cbor::get_uint(&m, "v")? != 1 {
            return Err(CoreError::State("unknown account identity version".into()));
        }
        Ok(AccountIdentity {
            key: IdentityKey::from_bytes(&cbor::get_bytes(&m, "key")?)?,
            list: DeviceList::from_cbor(&cbor::get_bytes(&m, "list")?)?,
        })
    }
}

// ---- what this device knows of every account ------------------------------------------------------------------------

/// One account as this device knows it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct KnownAccount {
    pub address: String,
    /// The identity key the list is signed by.
    pub identity_key: Vec<u8>,
    /// The newest list seen (verified).
    pub list: DeviceList,
    /// Its signed bytes, kept so a repeat of the same version can be compared byte for byte.
    pub signed: Vec<u8>,
    /// The person compared safety numbers for this key (by digits or QR).
    pub verified: bool,
    /// The identity key changed since this device first met the account (shown until the person looks).
    pub key_changed: bool,
}

/// What a new signed list did to the store.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ListUpdate {
    /// The first list seen for this account (trust on first use).
    New,
    /// The same list as before.
    Unchanged,
    /// A newer version: these device ids came and went.
    Updated { added: Vec<String>, removed: Vec<String> },
}

/// Why a device is not acceptable as a member of a conversation.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DeviceProblem {
    /// No list known for the address: the platform fetches it (`chat-identity`) and asks again.
    NoList(String),
    /// The list of the address does not name this device: a ghost device.
    NotListed { address: String, device_id: String },
    /// The list names the device with another signature key than its credential carries.
    KeyMismatch { address: String, device_id: String },
}

impl std::fmt::Display for DeviceProblem {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            DeviceProblem::NoList(a) => write!(f, "no device list known for {a}"),
            DeviceProblem::NotListed { address, device_id } => write!(f, "{address}'s signed device list does not name {device_id}"),
            DeviceProblem::KeyMismatch { address, device_id } => {
                write!(f, "{address}'s signed device list names {device_id} with another key")
            }
        }
    }
}

#[derive(Debug, Clone, Default)]
pub struct TrustStore {
    accounts: BTreeMap<String, KnownAccount>,
    /// When each account's list was last taken in from the server (`update`, whatever it answered), in this process:
    /// never saved, so "fresh" means fetched in this run ([`crate::LIST_FRESH_MS`]).
    fetched: BTreeMap<String, u64>,
}

impl PartialEq for TrustStore {
    fn eq(&self, other: &Self) -> bool {
        self.accounts == other.accounts
    }
}
impl Eq for TrustStore {}

impl TrustStore {
    pub fn get(&self, address: &str) -> Option<&KnownAccount> {
        self.accounts.get(&address.trim().to_lowercase())
    }
    pub fn addresses(&self) -> Vec<String> {
        self.accounts.keys().cloned().collect()
    }
    /// When this process last fetched the account's list from the server and took it in (`None`: not in this run).
    pub fn fetched_at(&self, address: &str) -> Option<u64> {
        self.fetched.get(&address.trim().to_lowercase()).copied()
    }
    /// Is the account's list fresh: fetched within `within_ms` of `now_ms` in this run?
    pub fn is_fresh(&self, address: &str, now_ms: u64, within_ms: u64) -> bool {
        self.fetched_at(address).map(|t| now_ms.saturating_sub(t) <= within_ms).unwrap_or(false)
    }

    /// Take in a signed list fetched from the server (`chat-identity`). Refused: a list that does not verify, is of
    /// another address, comes from the future, is older than the one known (stale: a server replaying an old list
    /// to bring back a removed device), or differs from the known one under the same version (a fork). A list signed
    /// by another identity key than the known one is [`CoreError::IdentityChanged`]: nothing changes until the person
    /// accepts it ([`TrustStore::accept_identity_change`]).
    pub fn update(&mut self, address: &str, signed: &SignedDeviceList, now_ms: u64) -> Result<ListUpdate> {
        let address = address.trim().to_lowercase();
        let list = verify_list(signed, &address, None)?;
        if list.ts > now_ms.saturating_add(MAX_CLOCK_SKEW_MS) {
            return Err(CoreError::Refused("the device list is dated in the future".into()));
        }
        let bytes = signed.to_cbor();
        self.fetched.insert(address.clone(), now_ms);
        let Some(known) = self.accounts.get_mut(&address) else {
            self.accounts.insert(
                address.clone(),
                KnownAccount { address, identity_key: signed.key.clone(), list, signed: bytes, verified: false, key_changed: false },
            );
            return Ok(ListUpdate::New);
        };
        if known.identity_key != signed.key {
            return Err(CoreError::IdentityChanged(address));
        }
        if list.version < known.list.version {
            return Err(CoreError::Refused(format!(
                "a stale device list for {address}: version {} after version {}",
                list.version, known.list.version
            )));
        }
        if list.version == known.list.version {
            return if signed.list == SignedDeviceList::from_cbor(&known.signed)?.list {
                Ok(ListUpdate::Unchanged)
            } else {
                Err(CoreError::Refused(format!("two different device lists for {address} under version {}", list.version)))
            };
        }
        let ids = |l: &DeviceList| l.devices.iter().map(|d| d.id.clone()).collect::<Vec<_>>();
        let (old, new) = (ids(&known.list), ids(&list));
        let added = new.iter().filter(|d| !old.contains(d)).cloned().collect();
        let removed = old.iter().filter(|d| !new.contains(d)).cloned().collect();
        known.list = list;
        known.signed = bytes;
        Ok(ListUpdate::Updated { added, removed })
    }

    /// The person accepted a new identity key for an account (after the "safety number changed" notice): the new
    /// list replaces the old one whatever its version, the verified mark goes.
    pub fn accept_identity_change(&mut self, address: &str, signed: &SignedDeviceList, now_ms: u64) -> Result<()> {
        let address = address.trim().to_lowercase();
        let list = verify_list(signed, &address, None)?;
        if list.ts > now_ms.saturating_add(MAX_CLOCK_SKEW_MS) {
            return Err(CoreError::Refused("the device list is dated in the future".into()));
        }
        let changed = self.accounts.get(&address).map(|k| k.identity_key != signed.key).unwrap_or(false);
        self.accounts.insert(
            address.clone(),
            KnownAccount {
                address,
                identity_key: signed.key.clone(),
                list,
                signed: signed.to_cbor(),
                verified: false,
                key_changed: changed,
            },
        );
        Ok(())
    }

    /// Mark an account verified (its safety number matched). Only for the key it has now.
    pub fn set_verified(&mut self, address: &str, verified: bool) -> Result<()> {
        let k = self.accounts.get_mut(&address.trim().to_lowercase()).ok_or(CoreError::Refused("no list known for that address".into()))?;
        k.verified = verified;
        if verified {
            k.key_changed = false;
        }
        Ok(())
    }

    /// Is this device (id and MLS signature key) on its account's signed list?
    pub fn check_device(&self, address: &str, device_id: &str, signature_key: &[u8]) -> std::result::Result<(), DeviceProblem> {
        let address = address.trim().to_lowercase();
        let Some(k) = self.accounts.get(&address) else { return Err(DeviceProblem::NoList(address)) };
        match k.list.device(device_id) {
            None => Err(DeviceProblem::NotListed { address, device_id: device_id.to_string() }),
            Some(d) if d.key != signature_key => Err(DeviceProblem::KeyMismatch { address, device_id: device_id.to_string() }),
            Some(_) => Ok(()),
        }
    }

    /// The 60-digit safety number between this account (`my_address`, its identity key) and another known account.
    pub fn safety_number(&self, my_address: &str, my_key: &[u8], their_address: &str) -> Result<String> {
        let k = self.get(their_address).ok_or(CoreError::Refused("no list known for that address".into()))?;
        Ok(safety::safety_number(my_key, my_address, &k.identity_key, &k.address))
    }

    pub fn to_cbor(&self) -> Vec<u8> {
        let accts = self
            .accounts
            .values()
            .map(|k| {
                cbor::map(vec![
                    ("address", Value::Text(k.address.clone())),
                    ("signed", Value::Bytes(k.signed.clone())),
                    ("verified", Value::Bool(k.verified)),
                    ("changed", Value::Bool(k.key_changed)),
                ])
            })
            .collect();
        cbor::to_vec(&cbor::map(vec![("v", Value::Integer(1.into())), ("accounts", Value::Array(accts))]))
    }

    /// Read a saved store; every list is verified again (a damaged or edited store is refused, not half-trusted).
    pub fn from_cbor(b: &[u8]) -> Result<Self> {
        let m = cbor::from_slice(b)?;
        if cbor::get_uint(&m, "v")? != 1 {
            return Err(CoreError::State("unknown trust store version".into()));
        }
        let mut accounts = BTreeMap::new();
        if let Some(Value::Array(a)) = cbor::get(&m, "accounts") {
            for e in a {
                let address = cbor::get_text(e, "address")?;
                let signed_bytes = cbor::get_bytes(e, "signed")?;
                let signed = SignedDeviceList::from_cbor(&signed_bytes)?;
                let list = verify_list(&signed, &address, None)?;
                let flag = |k: &str| matches!(cbor::get(e, k), Some(Value::Bool(true)));
                accounts.insert(
                    address.clone(),
                    KnownAccount {
                        address,
                        identity_key: signed.key.clone(),
                        list,
                        signed: signed_bytes,
                        verified: flag("verified"),
                        key_changed: flag("changed"),
                    },
                );
            }
        }
        Ok(TrustStore { accounts, fetched: BTreeMap::new() })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn entry(id: &str, k: u8) -> DeviceEntry {
        DeviceEntry { id: id.into(), key: vec![k; 32], kind: "cli".into(), label: "t".into() }
    }

    fn list() -> DeviceList {
        DeviceList { address: "ann@example.com".into(), version: 1, ts: 1, devices: vec![entry("AAAAAAAAAAAAAAAAAAAAAA", 5)] }
    }

    #[test]
    fn sign_and_verify() {
        let k = IdentityKey::generate().unwrap();
        let s = k.sign_list(&list()).unwrap();
        assert_eq!(verify_list(&s, "ann@example.com", Some(&k.public())).unwrap(), list());
        let back = IdentityKey::from_bytes(&k.to_bytes()).unwrap();
        assert_eq!(back.public(), k.public());
        let s2 = SignedDeviceList::from_cbor(&s.to_cbor()).unwrap();
        assert!(verify_list(&s2, "ann@example.com", None).is_ok());
    }

    #[test]
    fn signature_failures() {
        let k = IdentityKey::generate().unwrap();
        let other = IdentityKey::generate().unwrap();
        let s = k.sign_list(&list()).unwrap();
        // a byte of the list changed after signing (a ghost device slipped in by the server)
        let mut tampered = s.clone();
        let mut l = list();
        l.devices.push(entry("GGGGGGGGGGGGGGGGGGGGGG", 6));
        tampered.list = l.to_cbor().unwrap();
        assert!(matches!(verify_list(&tampered, "ann@example.com", None), Err(CoreError::Refused(_))));
        // the signature itself damaged
        let mut bad_sig = s.clone();
        bad_sig.sig[0] ^= 1;
        assert!(matches!(verify_list(&bad_sig, "ann@example.com", None), Err(CoreError::Refused(_))));
        // re-signed by another key: refused when the account's key is known
        let resigned = other.sign_list(&list()).unwrap();
        assert!(verify_list(&resigned, "ann@example.com", None).is_ok(), "a valid signature by itself...");
        assert!(
            matches!(verify_list(&resigned, "ann@example.com", Some(&k.public())), Err(CoreError::Refused(_))),
            "...is not the account's known key"
        );
        // the list of another address
        assert!(matches!(verify_list(&s, "bob@example.com", None), Err(CoreError::Refused(_))));
    }

    #[test]
    fn account_identity_versions() {
        let mut me = AccountIdentity::create("ann@example.com", entry("AAAAAAAAAAAAAAAAAAAAAA", 1), 10).unwrap();
        let s1 = me.signed().unwrap();
        let s2 = me.add_device(entry("BBBBBBBBBBBBBBBBBBBBBB", 2), 20).unwrap();
        let s3 = me.remove_device("AAAAAAAAAAAAAAAAAAAAAA", 30).unwrap();
        assert!(me.remove_device("ZZZZZZZZZZZZZZZZZZZZZZ", 40).is_err());
        let l3 = verify_list(&s3, "ann@example.com", Some(&me.public_key())).unwrap();
        assert_eq!(l3.version, 3);
        assert_eq!(l3.devices.len(), 1);
        let back = AccountIdentity::from_bytes(&me.to_bytes().unwrap()).unwrap();
        assert_eq!(back.public_key(), me.public_key());
        assert_eq!(back.list(), me.list());

        let mut t = TrustStore::default();
        assert_eq!(t.update("ann@example.com", &s1, 100).unwrap(), ListUpdate::New);
        assert_eq!(t.update("ann@example.com", &s1, 100).unwrap(), ListUpdate::Unchanged);
        assert_eq!(
            t.update("ann@example.com", &s2, 100).unwrap(),
            ListUpdate::Updated { added: vec!["BBBBBBBBBBBBBBBBBBBBBB".into()], removed: vec![] }
        );
        assert!(t.check_device("ann@example.com", "AAAAAAAAAAAAAAAAAAAAAA", &[1; 32]).is_ok());
        assert_eq!(
            t.check_device("ann@example.com", "AAAAAAAAAAAAAAAAAAAAAA", &[9; 32]),
            Err(DeviceProblem::KeyMismatch { address: "ann@example.com".into(), device_id: "AAAAAAAAAAAAAAAAAAAAAA".into() })
        );
        t.update("ann@example.com", &s3, 100).unwrap();
        // the removed device: refused from now on
        assert!(matches!(t.check_device("ann@example.com", "AAAAAAAAAAAAAAAAAAAAAA", &[1; 32]), Err(DeviceProblem::NotListed { .. })));
        // a stale list (the server replays version 2 to bring the removed device back) is refused
        let e = t.update("ann@example.com", &s2, 100).unwrap_err();
        assert!(matches!(e, CoreError::Refused(ref w) if w.contains("stale")), "{e}");
        assert!(t.check_device("ann@example.com", "AAAAAAAAAAAAAAAAAAAAAA", &[1; 32]).is_err());
        // the store survives saving
        assert_eq!(TrustStore::from_cbor(&t.to_cbor()).unwrap(), t);
    }

    #[test]
    fn forks_forgeries_and_identity_changes() {
        let mut me = AccountIdentity::create("ann@example.com", entry("AAAAAAAAAAAAAAAAAAAAAA", 1), 10).unwrap();
        let mut t = TrustStore::default();
        t.update("ann@example.com", &me.signed().unwrap(), 100).unwrap();
        t.set_verified("ann@example.com", true).unwrap();
        let v2 = me.add_device(entry("BBBBBBBBBBBBBBBBBBBBBB", 2), 20).unwrap();
        // the same version with other devices, signed by the real key (a fork): refused
        let mut forked = me.list().clone();
        forked.devices.push(entry("GGGGGGGGGGGGGGGGGGGGGG", 7));
        let forked = me.key.sign_list(&forked).unwrap();
        t.update("ann@example.com", &v2, 100).unwrap();
        assert!(matches!(t.update("ann@example.com", &forked, 100), Err(CoreError::Refused(ref w)) if w.contains("two different")));
        // a forged list: a newer version with a ghost device, signed by a key the server made: an identity change,
        // not applied
        let server_key = IdentityKey::generate().unwrap();
        let mut ghost = me.list().clone();
        ghost.version = 9;
        ghost.devices.push(entry("GGGGGGGGGGGGGGGGGGGGGG", 7));
        let forged = server_key.sign_list(&ghost).unwrap();
        assert_eq!(t.update("ann@example.com", &forged, 100), Err(CoreError::IdentityChanged("ann@example.com".into())));
        assert!(t.check_device("ann@example.com", "GGGGGGGGGGGGGGGGGGGGGG", &[7; 32]).is_err(), "the ghost is not let in");
        assert!(t.get("ann@example.com").unwrap().verified, "nothing changed");
        // a list dated in the future
        let mut future = me.list().clone();
        future.version = 3;
        future.ts = 100 + MAX_CLOCK_SKEW_MS + 1;
        assert!(t.update("ann@example.com", &me.key.sign_list(&future).unwrap(), 100).is_err());
        // the person accepts a real new identity (she lost every device): the mark goes, the change is shown
        let fresh = AccountIdentity::create("ann@example.com", entry("CCCCCCCCCCCCCCCCCCCCCC", 3), 50).unwrap();
        t.accept_identity_change("ann@example.com", &fresh.signed().unwrap(), 100).unwrap();
        let k = t.get("ann@example.com").unwrap();
        assert!(!k.verified && k.key_changed);
        assert_eq!(k.list.version, 1);
        assert!(t.check_device("ann@example.com", "CCCCCCCCCCCCCCCCCCCCCC", &[3; 32]).is_ok());
    }

    #[test]
    fn safety_numbers_from_the_store() {
        let ann = AccountIdentity::create("ann@example.com", entry("AAAAAAAAAAAAAAAAAAAAAA", 1), 1).unwrap();
        let bob = AccountIdentity::create("bob@example.com", entry("BBBBBBBBBBBBBBBBBBBBBB", 2), 1).unwrap();
        let mut ta = TrustStore::default();
        let mut tb = TrustStore::default();
        ta.update("bob@example.com", &bob.signed().unwrap(), 1).unwrap();
        tb.update("ann@example.com", &ann.signed().unwrap(), 1).unwrap();
        let na = ta.safety_number("ann@example.com", &ann.public_key(), "bob@example.com").unwrap();
        let nb = tb.safety_number("bob@example.com", &bob.public_key(), "ann@example.com").unwrap();
        assert_eq!(na, nb, "both sides show the same 60 digits");
        assert_eq!(na.len(), 60);
    }
}
