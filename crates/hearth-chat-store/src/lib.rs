//! hearth-chat-store: Hearth Chat's encrypted store on the device, **format v3** (hearth-chat 0.3.0, the Vault model).
//!
//! **What it does.** Every value (messages, conversation state, keys, the search index, caches: whatever the client
//! keeps) is encrypted with XChaCha20-Poly1305 under a random 256-bit **data key**, under a name blinded by
//! HMAC-SHA-256, so the bytes on the device say neither what nor whose. The data key is kept only **wrapped**, in a
//! **wrap slot** of the store's header.
//!
//! **The device key (this step, V1a).** The slot that exists today is the **device slot**: the data key wrapped by a key
//! made from a 32-byte **device key** that the platform keeps in its secure hardware (Android Keystore, iOS Keychain, a
//! non-extractable WebCrypto key in the browser, the terminal's keyring -- or, on a machine without one, a file of
//! mode 0600). Nobody types anything, there is no passcode, no unlock window, no wrong-try counter and no "locked"
//! state: **whoever holds the device key opens the store**; without it the bytes are useless. The phone app's Entry
//! Code is the app's own gate and is not part of this crate.
//!
//! **What that protects, and what it does not.** A copy of the store's bytes without the device key (a cloud backup of
//! the files, a copied disk image, the operator's servers) opens nothing. It does not protect against someone who holds
//! both the store and the device key (root on the running device, a forensic tool on an unlocked phone, any script of
//! the page's origin in the browser, a backup of a home directory when the key is in a file beside the store), and it
//! says nothing about a memory dump of a running process. **Records** carry a freshness: the header's `generation` and a
//! digest of the whole record set are under the data-key MAC, so a record changed, removed or put back outside the app
//! is detected at open ([`StoreError::Tampered`]); a consistent older copy of the WHOLE file is not.
//!
//! **The reserved second slot (the Vault, step V2b; NOT implemented here).** The header lists its wrap slots as an
//! array; a later step adds a slot of type `root` (the data key wrapped by the root key the person's four words make) so
//! a re-installed device can be given its chats back from the Vault. Adding it changes the header only, never the
//! records or the data key, and every reader of this version keeps unknown slots and their MAC intact. See
//! `docs/format-v3.md`.
//!
//! **Formats.** v3 only. A store of format v1 or v2 (0.1.x and 0.2.0: locked by four words and a device secret) is **not
//! migrated**: [`Store::open_with_device_key`] answers [`StoreError::OldFormat`], [`store_format_in_dir`] reports it, and
//! the client erases it ([`wipe_local_chat_store`]) and sets up again, as the server's reset epoch 2 tells it.
//!
//! **Sans-IO**: the platform supplies the device key and the storage ([`backend`]).

pub mod backend;
pub mod passcode;
pub mod search;
pub mod strength;
pub mod words;

use std::collections::BTreeMap;
use std::path::Path;

use chacha20poly1305::aead::{Aead, Payload};
use chacha20poly1305::{KeyInit, XChaCha20Poly1305, XNonce};
use ciborium::value::Value;
use hkdf::Hkdf;
use hmac::{Hmac, Mac};
use sha2::{Digest, Sha256};
use zeroize::{Zeroize, Zeroizing};

pub use backend::{Backend, FileBackend, JournalBackend, MemoryBackend};
pub use passcode::{from_animals, AnimalId, Passcode, PasscodeKind, Rules, ANIMALS};

/// The store format's version (the header's `v`).
pub const STORE_VERSION: u64 = 3;
/// The file name of the store inside a profile directory ([`create_store_with_device_key`]).
pub const STORE_FILE: &str = "store";
const HEADER: &str = "header";
const RECORDS: &str = "r/";
/// The wrap slot type of the device key.
pub const SLOT_DEVICE: &str = "device";
/// The wrap slot type reserved for the Vault's root key (step V2b): never written by this version.
pub const SLOT_ROOT: &str = "root";

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum StoreError {
    /// The device key does not open this store (another device's key, or the key was lost): nothing is readable.
    WrongDeviceKey,
    /// The store was erased (on request). Nothing is left.
    Wiped,
    /// The store is of an older format (0.1.x / 0.2.0: locked by four words): wipe it and set up again.
    OldFormat {
        version: u64,
    },
    /// The header or a record was changed outside the store.
    Tampered(String),
    /// A passcode that does not meet the rules (the words module, used by the Vault's enrolment).
    Passcode(String),
    /// Key derivation parameters outside what the store accepts.
    Params(String),
    /// A store already exists here / none exists here.
    Exists,
    Missing,
    /// Bytes the store cannot read.
    Corrupt(String),
    /// The backend failed (I/O).
    Backend(String),
    /// The platform's device key is not usable (not 32 bytes, or the keyring/keystore could not give it).
    DeviceSecret(String),
}

impl std::fmt::Display for StoreError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            StoreError::WrongDeviceKey => write!(f, "this device's key does not open the chat store (the store belongs to another key)"),
            StoreError::Wiped => write!(f, "the chats on this device were erased"),
            StoreError::OldFormat { version } => {
                write!(f, "the chat store on this device is of an older format (v{version}, the alpha): wipe it and set chat up again")
            }
            StoreError::Tampered(w) => write!(f, "the chat store was changed outside the app: {w}"),
            StoreError::Passcode(w) => write!(f, "{w}"),
            StoreError::Params(w) => write!(f, "key derivation parameters: {w}"),
            StoreError::Exists => write!(f, "a chat store exists here already"),
            StoreError::Missing => write!(f, "no chat store here"),
            StoreError::Corrupt(w) => write!(f, "the chat store cannot be read: {w}"),
            StoreError::Backend(w) => write!(f, "storage: {w}"),
            StoreError::DeviceSecret(w) => write!(f, "the device key: {w}"),
        }
    }
}
impl std::error::Error for StoreError {}

pub type Result<T> = std::result::Result<T, StoreError>;

// ---- the device key ----------------------------------------------------------------------------------------------------

/// A device key: 32 random bytes the platform keeps in its secure hardware. Zeroed when dropped.
pub struct DeviceKey(Zeroizing<[u8; 32]>);

impl std::fmt::Debug for DeviceKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "DeviceKey(..)")
    }
}

impl DeviceKey {
    pub fn from_bytes(b: [u8; 32]) -> Self {
        DeviceKey(Zeroizing::new(b))
    }
    /// From a slice that must be exactly 32 bytes (what FFI and WASM callers pass).
    pub fn from_slice(b: &[u8]) -> Result<Self> {
        let a: [u8; 32] = b.try_into().map_err(|_| StoreError::DeviceSecret(format!("a device key is 32 bytes, not {}", b.len())))?;
        Ok(Self::from_bytes(a))
    }
    pub fn as_bytes(&self) -> &[u8; 32] {
        &self.0
    }
}

/// A fresh device key from the operating system's CSPRNG. The platform then keeps it in its secure hardware and hands it
/// back at every open.
pub fn generate_device_key() -> Result<DeviceKey> {
    Ok(DeviceKey::from_bytes(random_array()?))
}

// ---- Argon2id (kept for the Vault's root key, step V2b; not used by the device-key path) ------------------------------

/// Argon2id's costs, for stretching the four words into the Vault's root key (step V2b). **Not used by the device-key
/// path.** The default is 256 MiB, 3 passes, 1 lane; the minimums (19 MiB, 2 passes: OWASP's floor) are enforced, and the
/// maximum (256 MiB) keeps a hostile header from making a phone allocate a gigabyte.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct KdfParams {
    pub m_kib: u32,
    pub t: u32,
    pub p: u32,
}

impl KdfParams {
    pub const DEFAULT: KdfParams = KdfParams { m_kib: 262144, t: 3, p: 1 };
    pub const MIN: KdfParams = KdfParams { m_kib: 19456, t: 2, p: 1 };
    /// 256 MiB: the most memory a header may ask for.
    pub const MAX_M_KIB: u32 = 1 << 18;

    pub fn check(&self) -> Result<()> {
        if self.m_kib < Self::MIN.m_kib || self.t < Self::MIN.t || self.p < Self::MIN.p {
            return Err(StoreError::Params(format!("at least {} KiB, {} passes, {} lane", Self::MIN.m_kib, Self::MIN.t, Self::MIN.p)));
        }
        if self.m_kib > Self::MAX_M_KIB || self.t > 16 || self.p > 8 {
            return Err(StoreError::Params("at most 256 MiB, 16 passes, 8 lanes".into()));
        }
        Ok(())
    }
}

impl Default for KdfParams {
    fn default() -> Self {
        Self::DEFAULT
    }
}

/// Stretch a secret (the canonical four words) with Argon2id: the first step of making the Vault's root key (V2b).
pub fn stretch(secret: &[u8], salt: &[u8], p: &KdfParams) -> Result<Zeroizing<[u8; 32]>> {
    argon2id(secret, salt, p)
}

/// Erase a local chat store **without opening it**: every record and the header, whatever format or state the store is
/// in (an alpha store of 0.1.x / 0.2.0, a corrupt one). What a client calls when the server says chat was reset ("Chat
/// has been reset. Set it up again."): no migration, the device starts again from nothing. Afterwards
/// [`Store::open_with_device_key`] answers [`StoreError::Missing`]. The client also deletes its device-key entry.
pub fn wipe_local_chat_store<B: Backend>(backend: &mut B) -> Result<()> {
    backend.clear()?;
    backend.flush()
}

/// What a backend or directory holds.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum StoreFormat {
    /// No store.
    Absent,
    /// A store of this version (v3): opens with the device key.
    Current,
    /// A store of an older format (1 or 2: locked by four words): wipe and set up again.
    Old { version: u64 },
}

/// The format of the store in a backend (reads the header's version only; nothing is decrypted).
pub fn store_format<B: Backend>(backend: &B) -> Result<StoreFormat> {
    let Some(h) = backend.get(HEADER)? else { return Ok(StoreFormat::Absent) };
    let v = peek_version(&h)?;
    Ok(match v {
        STORE_VERSION => StoreFormat::Current,
        0..=2 => StoreFormat::Old { version: v },
        _ => return Err(StoreError::Corrupt(format!("store version {v} is newer than this app's"))),
    })
}

/// The format of the store in a profile directory (`<dir>/store`).
pub fn store_format_in_dir(dir: &Path) -> Result<StoreFormat> {
    store_format(&FileBackend::open(&dir.join(STORE_FILE))?)
}

/// Does this directory hold an old (v1/v2, words-locked alpha) store?
pub fn holds_old_store(dir: &Path) -> Result<bool> {
    Ok(matches!(store_format_in_dir(dir)?, StoreFormat::Old { .. }))
}

/// Make a store in `<dir>/store` (the directory must exist), locked by `device_key`.
pub fn create_store_with_device_key(dir: &Path, device_key: &[u8; 32]) -> Result<Store<FileBackend>> {
    Store::create_with_device_key(FileBackend::open(&dir.join(STORE_FILE))?, device_key)
}

/// Open the store in `<dir>/store` with `device_key`. [`StoreError::Missing`] when there is none,
/// [`StoreError::OldFormat`] for a words-locked alpha store, [`StoreError::WrongDeviceKey`] for another key.
pub fn open_store_with_device_key(dir: &Path, device_key: &[u8; 32]) -> Result<Store<FileBackend>> {
    Store::open_with_device_key(FileBackend::open(&dir.join(STORE_FILE))?, device_key)
}

// ---- crypto helpers ----------------------------------------------------------------------------------------------------

fn random_array<const N: usize>() -> Result<[u8; N]> {
    let mut b = [0u8; N];
    getrandom::fill(&mut b).map_err(|e| StoreError::Backend(format!("no randomness: {e}")))?;
    Ok(b)
}

fn hmac32(key: &[u8], parts: &[&[u8]]) -> [u8; 32] {
    let mut m = <Hmac<Sha256> as KeyInit>::new_from_slice(key).expect("HMAC takes any key length");
    for p in parts {
        m.update(p);
    }
    m.finalize().into_bytes().into()
}

fn hkdf32(salt: &[u8], ikm: &[u8], info: &[u8]) -> Zeroizing<[u8; 32]> {
    let mut out = Zeroizing::new([0u8; 32]);
    Hkdf::<Sha256>::new(Some(salt), ikm).expand(info, &mut out[..]).expect("32 bytes is a valid HKDF length");
    out
}

fn seal(key: &[u8; 32], aad: &[u8], plain: &[u8]) -> Result<Vec<u8>> {
    let nonce: [u8; 24] = random_array()?;
    let c = XChaCha20Poly1305::new(key.into());
    let ct = c.encrypt(&XNonce::from(nonce), Payload { msg: plain, aad }).map_err(|_| StoreError::Corrupt("encryption failed".into()))?;
    let mut out = nonce.to_vec();
    out.extend_from_slice(&ct);
    Ok(out)
}

fn open(key: &[u8; 32], aad: &[u8], sealed: &[u8]) -> Option<Zeroizing<Vec<u8>>> {
    if sealed.len() < 24 + 16 {
        return None;
    }
    let nonce: [u8; 24] = sealed[..24].try_into().ok()?;
    let c = XChaCha20Poly1305::new(key.into());
    c.decrypt(&XNonce::from(nonce), Payload { msg: &sealed[24..], aad }).ok().map(Zeroizing::new)
}

fn argon2id(secret: &[u8], salt: &[u8], p: &KdfParams) -> Result<Zeroizing<[u8; 32]>> {
    p.check()?;
    let params = argon2::Params::new(p.m_kib, p.t, p.p, Some(32)).map_err(|e| StoreError::Params(e.to_string()))?;
    let a = argon2::Argon2::new(argon2::Algorithm::Argon2id, argon2::Version::V0x13, params);
    let mut out = Zeroizing::new([0u8; 32]);
    a.hash_password_into(secret, salt, &mut out[..]).map_err(|e| StoreError::Params(e.to_string()))?;
    Ok(out)
}

/// SHA-256 over the whole record set, in name order: `u64be(count)`, then per record `u64be(len name) || name ||
/// u64be(len value) || value`. Under the data-key MAC with the generation, so a record rolled back or put back is seen
/// at the next open.
fn records_digest<B: Backend>(backend: &B) -> Result<[u8; 32]> {
    let names = backend.names(RECORDS)?;
    let mut h = Sha256::new();
    h.update((names.len() as u64).to_be_bytes());
    for n in names {
        let v = backend.get(&n)?.unwrap_or_default();
        h.update((n.len() as u64).to_be_bytes());
        h.update(n.as_bytes());
        h.update((v.len() as u64).to_be_bytes());
        h.update(&v);
    }
    Ok(h.finalize().into())
}

// ---- the header ----------------------------------------------------------------------------------------------------------

/// The header (format v3, `docs/format-v3.md`): the version, the wrap slots (each a CBOR map with at least `t`: its type;
/// kept as read, so a slot of a type this version does not know survives a rewrite and stays under the MAC), the
/// generation, the records' digest, and the MAC over all of it under the data key.
#[derive(Debug, Clone, PartialEq)]
struct Header {
    slots: Vec<Value>,
    generation: u64,
    records_digest: [u8; 32],
    mac: [u8; 32],
}

fn t(s: &str) -> Value {
    Value::Text(s.into())
}
fn u(n: u64) -> Value {
    Value::Integer(n.into())
}
fn map(mut e: Vec<(&str, Value)>) -> Value {
    e.sort_by(|a, b| (a.0.len(), a.0.as_bytes()).cmp(&(b.0.len(), b.0.as_bytes())));
    Value::Map(e.into_iter().map(|(k, v)| (t(k), v)).collect())
}
fn enc(v: &Value) -> Vec<u8> {
    let mut out = vec![];
    ciborium::ser::into_writer(v, &mut out).expect("writing into a Vec cannot fail");
    out
}
fn get<'a>(m: &'a Value, k: &str) -> Option<&'a Value> {
    match m {
        Value::Map(e) => e.iter().find(|(x, _)| matches!(x, Value::Text(s) if s == k)).map(|(_, v)| v),
        _ => None,
    }
}
fn get_u(m: &Value, k: &str) -> Result<u64> {
    match get(m, k) {
        Some(Value::Integer(i)) => u64::try_from(*i).map_err(|_| StoreError::Corrupt(format!("`{k}`"))),
        _ => Err(StoreError::Corrupt(format!("`{k}` must be a number"))),
    }
}
fn get_b(m: &Value, k: &str) -> Result<Vec<u8>> {
    match get(m, k) {
        Some(Value::Bytes(b)) => Ok(b.clone()),
        _ => Err(StoreError::Corrupt(format!("`{k}` must be bytes"))),
    }
}
fn arr<const N: usize>(b: Vec<u8>, k: &str) -> Result<[u8; N]> {
    b.try_into().map_err(|_| StoreError::Corrupt(format!("`{k}` has the wrong length")))
}

/// The header's version, from the bytes alone (any format).
fn peek_version(b: &[u8]) -> Result<u64> {
    let m: Value = ciborium::de::from_reader(b).map_err(|e| StoreError::Corrupt(format!("header: {e}")))?;
    get_u(&m, "v")
}

fn slot_type(s: &Value) -> Option<&str> {
    match get(s, "t") {
        Some(Value::Text(x)) => Some(x),
        _ => None,
    }
}

impl Header {
    /// What the data-key MAC covers: the version, every slot exactly as kept, the generation and the records' digest.
    fn settings_bytes(&self) -> Vec<u8> {
        enc(&map(vec![
            ("v", u(STORE_VERSION)),
            ("slots", Value::Array(self.slots.clone())),
            ("gen", u(self.generation)),
            ("rdig", Value::Bytes(self.records_digest.to_vec())),
        ]))
    }
    fn to_bytes(&self) -> Vec<u8> {
        enc(&map(vec![
            ("v", u(STORE_VERSION)),
            ("slots", Value::Array(self.slots.clone())),
            ("gen", u(self.generation)),
            ("rdig", Value::Bytes(self.records_digest.to_vec())),
            ("mac", Value::Bytes(self.mac.to_vec())),
        ]))
    }
    fn from_bytes(b: &[u8]) -> Result<Self> {
        let m: Value = ciborium::de::from_reader(b).map_err(|e| StoreError::Corrupt(format!("header: {e}")))?;
        let v = get_u(&m, "v")?;
        if v < STORE_VERSION {
            return Err(StoreError::OldFormat { version: v });
        }
        if v > STORE_VERSION {
            return Err(StoreError::Corrupt(format!("store version {v} is newer than this app's")));
        }
        let slots = match get(&m, "slots") {
            Some(Value::Array(a)) if a.iter().all(|s| matches!(s, Value::Map(_)) && slot_type(s).is_some()) => a.clone(),
            _ => return Err(StoreError::Corrupt("`slots` must be a list of typed maps".into())),
        };
        Ok(Header {
            slots,
            generation: get_u(&m, "gen")?,
            records_digest: arr(get_b(&m, "rdig")?, "rdig")?,
            mac: arr(get_b(&m, "mac")?, "mac")?,
        })
    }
}

fn device_aad() -> &'static [u8] {
    b"hearth-chat-store v3 data key device"
}

fn device_wrap_key(salt: &[u8], device_key: &[u8; 32]) -> Zeroizing<[u8; 32]> {
    hkdf32(salt, device_key, b"hearth-chat-store v3 wrap device")
}

fn device_slot(device_key: &[u8; 32], data_key: &[u8; 32]) -> Result<Value> {
    let salt: [u8; 16] = random_array()?;
    let wrap = device_wrap_key(&salt, device_key);
    let wrapped = seal(&wrap, device_aad(), data_key)?;
    Ok(map(vec![("t", t(SLOT_DEVICE)), ("salt", Value::Bytes(salt.to_vec())), ("w", Value::Bytes(wrapped))]))
}

// ---- the keys in memory --------------------------------------------------------------------------------------------------

/// The data key and the keys made from it, in one heap block overwritten with zeros when the store is dropped or wiped.
struct Keys {
    block: Box<[u8; 128]>, // data key | value key | name key | MAC key
    live: bool,
}

impl Keys {
    fn empty() -> Self {
        Keys { block: Box::new([0u8; 128]), live: false }
    }
    fn set(&mut self, data_key: &[u8; 32]) {
        self.block[..32].copy_from_slice(data_key);
        for (i, info) in
            [b"hearth-chat-store v1 values".as_slice(), b"hearth-chat-store v1 names", b"hearth-chat-store v1 mac"].iter().enumerate()
        {
            let k = hkdf32(b"hearth-chat-store v1", data_key, info);
            self.block[32 * (i + 1)..32 * (i + 2)].copy_from_slice(&k[..]);
        }
        self.live = true;
    }
    fn part(&self, i: usize) -> Result<&[u8; 32]> {
        if !self.live {
            return Err(StoreError::Wiped);
        }
        Ok(self.block[32 * i..32 * (i + 1)].try_into().expect("32 bytes"))
    }
    fn values(&self) -> Result<&[u8; 32]> {
        self.part(1)
    }
    fn names(&self) -> Result<&[u8; 32]> {
        self.part(2)
    }
    fn mac(&self) -> Result<&[u8; 32]> {
        self.part(3)
    }
    fn zero(&mut self) {
        self.block.zeroize();
        self.live = false;
    }
}

impl Drop for Keys {
    fn drop(&mut self) {
        self.zero()
    }
}

// ---- the store -----------------------------------------------------------------------------------------------------------

/// An open store. There is no locked state: a store is either open (its device key was given) or not a `Store` at all.
pub struct Store<B: Backend> {
    backend: B,
    header: Option<Header>,
    keys: Keys,
    /// Records were written or deleted since the header's digest.
    dirty: bool,
}

impl<B: Backend> Store<B> {
    /// Is there a store in this backend (of any format)?
    pub fn exists(backend: &B) -> Result<bool> {
        Ok(backend.get(HEADER)?.is_some())
    }

    /// Make a new store locked by `device_key`. [`StoreError::Exists`] if the backend holds one (erase an old one with
    /// [`wipe_local_chat_store`] first).
    pub fn create_with_device_key(mut backend: B, device_key: &[u8; 32]) -> Result<Self> {
        if backend.get(HEADER)?.is_some() {
            return Err(StoreError::Exists);
        }
        let data_key = Zeroizing::new(random_array::<32>()?);
        backend.clear()?;
        let mut header = Header {
            slots: vec![device_slot(device_key, &data_key)?],
            generation: 1,
            records_digest: records_digest(&backend)?,
            mac: [0; 32],
        };
        let mut keys = Keys::empty();
        keys.set(&data_key);
        header.mac = hmac32(keys.mac()?, &[&header.settings_bytes()]);
        let mut s = Store { backend, header: Some(header), keys, dirty: false };
        s.write_header()?;
        Ok(s)
    }

    /// Open the store with `device_key`. A wrong key is [`StoreError::WrongDeviceKey`]; a header or record changed
    /// outside the store is [`StoreError::Tampered`]; an alpha store is [`StoreError::OldFormat`]; none is
    /// [`StoreError::Missing`].
    pub fn open_with_device_key(backend: B, device_key: &[u8; 32]) -> Result<Self> {
        let h = backend.get(HEADER)?.ok_or(StoreError::Missing)?;
        let header = Header::from_bytes(&h)?;
        let mut keys = Keys::empty();
        let data_key = Self::unwrap_data_key(&header, device_key)?;
        keys.set(&data_key);
        Self::verify(&keys, &header, &backend)?;
        Ok(Store { backend, header: Some(header), keys, dirty: false })
    }

    fn unwrap_data_key(h: &Header, device_key: &[u8; 32]) -> Result<Zeroizing<[u8; 32]>> {
        for s in h.slots.iter().filter(|s| slot_type(s) == Some(SLOT_DEVICE)) {
            let salt = get_b(s, "salt")?;
            let wrapped = get_b(s, "w")?;
            let wrap = device_wrap_key(&salt, device_key);
            if let Some(dk) = open(&wrap, device_aad(), &wrapped) {
                return Ok(Zeroizing::new(dk[..].try_into().map_err(|_| StoreError::Corrupt("data key".into()))?));
            }
        }
        Err(StoreError::WrongDeviceKey)
    }

    /// The header against its MAC and the records against their digest (the data key is live).
    fn verify(keys: &Keys, h: &Header, backend: &B) -> Result<()> {
        if hmac32(keys.mac()?, &[&h.settings_bytes()]) != h.mac {
            return Err(StoreError::Tampered("the header does not match its MAC".into()));
        }
        if records_digest(backend)? != h.records_digest {
            return Err(StoreError::Tampered("a record was changed, removed or put back outside the app".into()));
        }
        Ok(())
    }

    /// Read the store again from a fresh backend (another process of the same device wrote it), keeping the keys in
    /// memory: a long-running client (hearth-chat's `serve`) takes up what a one-shot command wrote. The header and the
    /// records are checked as at open; a generation below the one known is a rolled-back file. A wiped store answers
    /// [`StoreError::Wiped`] and the keys are zeroed.
    pub fn reload(&mut self, backend: B) -> Result<()> {
        let Some(h) = backend.get(HEADER)? else {
            self.keys.zero();
            self.header = None;
            self.backend = backend;
            return Err(StoreError::Wiped);
        };
        let header = Header::from_bytes(&h)?;
        if let Err(e) = Self::verify(&self.keys, &header, &backend) {
            self.keys.zero();
            return Err(e);
        }
        let known = self.header.as_ref().map(|x| x.generation).unwrap_or(0);
        if header.generation < known {
            self.keys.zero();
            return Err(StoreError::Tampered(format!(
                "the store file is older than the one this process wrote (generation {} after {known})",
                header.generation
            )));
        }
        self.backend = backend;
        self.header = Some(header);
        self.dirty = false;
        Ok(())
    }

    fn header(&self) -> Result<&Header> {
        self.header.as_ref().ok_or(StoreError::Wiped)
    }
    /// Write the header (and make the backend durable). Records changed since the last write go under a new generation
    /// and digest first, so no header on disk ever describes another record set than the one beside it.
    fn write_header(&mut self) -> Result<()> {
        if self.dirty {
            let digest = records_digest(&self.backend)?;
            let mac_key = Zeroizing::new(*self.keys.mac()?);
            let h = self.header.as_mut().ok_or(StoreError::Wiped)?;
            h.generation = h.generation.saturating_add(1);
            h.records_digest = digest;
            h.mac = hmac32(&mac_key[..], &[&h.settings_bytes()]);
            self.dirty = false;
        }
        let b = self.header()?.to_bytes();
        self.backend.put(HEADER, &b)?;
        self.backend.flush()
    }

    /// The store's generation (grows with every flush of changed records).
    pub fn generation(&self) -> Result<u64> {
        Ok(self.header()?.generation)
    }

    /// The types of the header's wrap slots, in order (today `["device"]`).
    pub fn slot_types(&self) -> Result<Vec<String>> {
        Ok(self.header()?.slots.iter().filter_map(|s| slot_type(s).map(str::to_string)).collect())
    }

    /// Erase everything: every record and the header, the keys zeroed. The store answers [`StoreError::Wiped`] from now on.
    pub fn wipe(&mut self) -> Result<()> {
        self.keys.zero();
        self.backend.clear()?;
        self.backend.flush()?;
        self.header = None;
        self.dirty = false;
        Ok(())
    }

    // ---- records -------------------------------------------------------------------------------------------------------

    fn name_of(&self, ns: &str, key: &[u8]) -> Result<String> {
        let nk = self.keys.names()?;
        let tag = hmac32(nk, &[b"ns", ns.as_bytes()]);
        let id = hmac32(nk, &[b"key", &(ns.len() as u64).to_be_bytes(), ns.as_bytes(), key]);
        Ok(format!("{RECORDS}{}/{}", hex(&tag[..8]), hex(&id[..16])))
    }
    fn prefix_of(&self, ns: &str) -> Result<String> {
        let tag = hmac32(self.keys.names()?, &[b"ns", ns.as_bytes()]);
        Ok(format!("{RECORDS}{}/", hex(&tag[..8])))
    }

    /// Keep a value under `ns` / `key` (both private: neither appears on the device in clear). Durable, and under
    /// the record set's digest, at the next [`Store::flush`].
    pub fn put(&mut self, ns: &str, key: &[u8], value: &[u8]) -> Result<()> {
        self.header()?;
        let name = self.name_of(ns, key)?;
        let plain = record_plain(key, value);
        let sealed = seal(self.keys.values()?, name.as_bytes(), &plain)?;
        self.dirty = true;
        self.backend.put(&name, &sealed)
    }

    pub fn get(&self, ns: &str, key: &[u8]) -> Result<Option<Zeroizing<Vec<u8>>>> {
        self.header()?;
        let name = self.name_of(ns, key)?;
        match self.backend.get(&name)? {
            None => Ok(None),
            Some(sealed) => Ok(Some(self.read_record(&name, &sealed)?.1)),
        }
    }

    pub fn delete(&mut self, ns: &str, key: &[u8]) -> Result<()> {
        self.header()?;
        let name = self.name_of(ns, key)?;
        self.dirty = true;
        self.backend.delete(&name)
    }

    /// Every key and value of a namespace (order: by blinded name, i.e. none; sort by key if it matters).
    pub fn list(&self, ns: &str) -> Result<BTreeMap<Vec<u8>, Zeroizing<Vec<u8>>>> {
        self.header()?;
        let prefix = self.prefix_of(ns)?;
        let mut out = BTreeMap::new();
        for name in self.backend.names(&prefix)? {
            if let Some(sealed) = self.backend.get(&name)? {
                let (k, v) = self.read_record(&name, &sealed)?;
                out.insert(k, v);
            }
        }
        Ok(out)
    }

    fn read_record(&self, name: &str, sealed: &[u8]) -> Result<(Vec<u8>, Zeroizing<Vec<u8>>)> {
        // the name is the AAD: a record moved under another name does not open
        let plain = open(self.keys.values()?, name.as_bytes(), sealed).ok_or_else(|| StoreError::Corrupt(format!("record {name}")))?;
        record_parse(&plain)
    }

    /// Make the records written so far durable: the generation grows by one, the record set's digest and the MAC are
    /// written into the header, and the backend writes (the file backend writes its file).
    pub fn flush(&mut self) -> Result<()> {
        if self.dirty {
            return self.write_header();
        }
        self.backend.flush()
    }

    pub fn backend(&self) -> &B {
        &self.backend
    }
    pub fn backend_mut(&mut self) -> &mut B {
        &mut self.backend
    }
    /// The backend back (the keys are zeroed as the store goes).
    pub fn into_backend(self) -> B {
        let Store { backend, .. } = self;
        backend
    }

    #[cfg(test)]
    fn key_block(&self) -> &[u8; 128] {
        &self.keys.block
    }
}

// ---- a record's plaintext, without a CBOR value tree ------------------------------------------------------------------
//
// `{"k": bytes, "v": bytes}` as canonical CBOR (what 0.1.1 wrote through ciborium), encoded and decoded by hand so
// the plaintext passes through zeroed buffers only.

fn cbor_bytes_header(len: usize, out: &mut Vec<u8>) {
    match len {
        0..=23 => out.push(0x40 | len as u8),
        24..=0xff => out.extend_from_slice(&[0x58, len as u8]),
        0x100..=0xffff => {
            out.push(0x59);
            out.extend_from_slice(&(len as u16).to_be_bytes());
        }
        0x10000..=0xffff_ffff => {
            out.push(0x5a);
            out.extend_from_slice(&(len as u32).to_be_bytes());
        }
        _ => {
            out.push(0x5b);
            out.extend_from_slice(&(len as u64).to_be_bytes());
        }
    }
}

fn record_plain(key: &[u8], value: &[u8]) -> Zeroizing<Vec<u8>> {
    let mut out = Zeroizing::new(Vec::with_capacity(key.len() + value.len() + 16));
    out.push(0xa2);
    out.extend_from_slice(&[0x61, b'k']);
    cbor_bytes_header(key.len(), &mut out);
    out.extend_from_slice(key);
    out.extend_from_slice(&[0x61, b'v']);
    cbor_bytes_header(value.len(), &mut out);
    out.extend_from_slice(value);
    out
}

fn cbor_bytes_take<'a>(b: &'a [u8], what: &str) -> Result<(&'a [u8], &'a [u8])> {
    let bad = || StoreError::Corrupt(format!("record {what}"));
    let (&first, rest) = b.split_first().ok_or_else(bad)?;
    if first & 0xe0 != 0x40 {
        return Err(bad());
    }
    let (len, rest) = match first & 0x1f {
        n @ 0..=23 => (n as usize, rest),
        24 => (*rest.first().ok_or_else(bad)? as usize, &rest[1..]),
        25 => (u16::from_be_bytes(rest.get(..2).ok_or_else(bad)?.try_into().expect("2")) as usize, &rest[2..]),
        26 => (u32::from_be_bytes(rest.get(..4).ok_or_else(bad)?.try_into().expect("4")) as usize, &rest[4..]),
        27 => (u64::from_be_bytes(rest.get(..8).ok_or_else(bad)?.try_into().expect("8")) as usize, &rest[8..]),
        _ => return Err(bad()),
    };
    if rest.len() < len {
        return Err(bad());
    }
    Ok(rest.split_at(len))
}

fn record_parse(plain: &[u8]) -> Result<(Vec<u8>, Zeroizing<Vec<u8>>)> {
    let bad = || StoreError::Corrupt("record".into());
    let rest = plain.strip_prefix(&[0xa2, 0x61, b'k']).ok_or_else(bad)?;
    let (k, rest) = cbor_bytes_take(rest, "key")?;
    let rest = rest.strip_prefix(&[0x61, b'v']).ok_or_else(bad)?;
    let (v, rest) = cbor_bytes_take(rest, "value")?;
    if !rest.is_empty() {
        return Err(bad());
    }
    Ok((k.to_vec(), Zeroizing::new(v.to_vec())))
}

fn hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    const KEY: [u8; 32] = [7; 32];

    #[test]
    fn wipe_and_drop_zero_the_keys() {
        let mut s = Store::create_with_device_key(MemoryBackend::new(), &KEY).unwrap();
        assert!(s.key_block().iter().any(|b| *b != 0));
        s.put("m", b"k", b"v").unwrap();
        s.wipe().unwrap();
        assert!(s.key_block().iter().all(|b| *b == 0));
        assert_eq!(s.get("m", b"k").unwrap_err(), StoreError::Wiped);
    }

    #[test]
    fn reload_takes_up_another_writers_records_and_keeps_the_keys() {
        let mut a = Store::create_with_device_key(MemoryBackend::new(), &KEY).unwrap();
        a.put("m", b"k", b"one").unwrap();
        a.flush().unwrap();
        let mut b = Store::open_with_device_key(a.backend().clone(), &KEY).unwrap();
        b.put("m", b"k", b"two").unwrap();
        b.flush().unwrap();
        a.reload(b.backend().clone()).unwrap();
        assert_eq!(&a.get("m", b"k").unwrap().unwrap()[..], b"two");
        b.wipe().unwrap();
        assert_eq!(a.reload(b.backend().clone()).unwrap_err(), StoreError::Wiped);
        assert_eq!(a.get("m", b"k").unwrap_err(), StoreError::Wiped);
    }

    /// What step V2b relies on: a slot of another type (the reserved `root`), added by someone who holds the data key,
    /// sits beside the device slot; this version opens, keeps it across rewrites, and the records do not change.
    #[test]
    fn a_reserved_root_slot_is_kept_across_rewrites_and_leaves_the_data_alone() {
        let mut s = Store::create_with_device_key(MemoryBackend::new(), &KEY).unwrap();
        s.put("a", b"k", b"v").unwrap();
        s.flush().unwrap();
        let records_before: Vec<(String, Vec<u8>)> =
            s.backend().records().iter().filter(|(k, _)| k.starts_with("r/")).map(|(k, v)| (k.clone(), v.clone())).collect();
        // V2b's step, done by hand: add the slot and re-MAC under the data key
        let root = map(vec![("t", t(SLOT_ROOT)), ("salt", Value::Bytes(vec![3; 16])), ("w", Value::Bytes(vec![9; 70]))]);
        s.header.as_mut().unwrap().slots.push(root.clone());
        s.dirty = true;
        s.write_header().unwrap();
        let mut s = Store::open_with_device_key(s.into_backend(), &KEY).unwrap();
        assert_eq!(s.slot_types().unwrap(), vec!["device".to_string(), "root".to_string()]);
        s.put("a", b"k2", b"v2").unwrap();
        s.flush().unwrap();
        let s = Store::open_with_device_key(s.into_backend(), &KEY).unwrap();
        assert_eq!(s.slot_types().unwrap(), vec!["device".to_string(), "root".to_string()], "kept across a rewrite");
        assert_eq!(&s.get("a", b"k").unwrap().unwrap()[..], b"v");
        for (k, v) in records_before {
            assert_eq!(s.backend().get(&k).unwrap().unwrap(), v, "the existing records are untouched");
        }
    }

    #[test]
    fn record_encoding_matches_canonical_cbor() {
        for (k, v) in [(&b"k"[..], &b"v"[..]), (&[0u8; 30][..], &[1u8; 300][..]), (&[2u8; 70000][..], &[][..])] {
            let hand = record_plain(k, v);
            let cib = enc(&map(vec![("k", Value::Bytes(k.to_vec())), ("v", Value::Bytes(v.to_vec()))]));
            assert_eq!(&hand[..], &cib[..]);
            let (k2, v2) = record_parse(&hand).unwrap();
            assert_eq!((&k2[..], &v2[..]), (k, v));
        }
        assert!(record_parse(b"\xa2\x61k\x41x\x61v\x41y\x00").is_err(), "trailing bytes");
        assert!(record_parse(b"\xa1\x61k\x41x").is_err());
    }
}
