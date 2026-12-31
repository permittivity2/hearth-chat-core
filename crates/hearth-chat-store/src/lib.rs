//! hearth-chat-store: Hearth Chat's encrypted store on the device (plan 3.1; Gardner's hard requirements of
//! 2026-12-30: messages encrypted at rest on each device by the app's own encryption, separate from and in addition to
//! the device's; an app lock with its own unlock window; the restart rule; delays and an optional wipe).
//!
//! **What it does.** Every value (messages, conversation state, keys, the search index, caches: whatever the client
//! keeps) is encrypted with XChaCha20-Poly1305 under a random 256-bit **data key**, under a name blinded by
//! HMAC-SHA-256, so the bytes on the device say neither what nor whose. The data key is kept only **wrapped**, by a key
//! made from two things together:
//! 1. the person's **passcode** ([`passcode`]: a PIN, a passphrase or the animal grid), stretched by **Argon2id**
//!    ([`KdfParams`]: 64 MiB, 3 passes by default; at least 19 MiB and 2 passes), and
//! 2. a **device-bound secret** the platform holds ([`DeviceSecret`]): the Keychain / Secure Enclave on iOS, the
//!    Android Keystore, a non-extractable WebCrypto key in the browser, a 0600 file for hearth-cli. The store never
//!    sees that secret: it asks the platform for a keyed function of a challenge ([`DeviceSecret::mix`]).
//!
//! `wrap = HKDF-SHA-256(salt, Argon2id(passcode, salt) || mix(SHA-256("hearth-chat-store v1 challenge" || Argon2id(..))))`.
//! A copy of the store's bytes is useless without both: the passcode alone is not enough off the device, and the
//! device alone (a thief with the phone) still needs the passcode, against delays.
//!
//! **The app lock.** [`Store::lock`] zeroes the data key and every key made from it in memory. [`Store::unlock`]
//! takes the passcode. The person's unlock window ([`UnlockWindow`]: every open, once a day, once a week) lets the app
//! reopen within the window without the passcode ([`Store::resume`]) -- **never after a restart**: the platform
//! supplies a boot-session id ([`Context::boot_session_id`]: changes at every boot), the cached unlock is bound to it
//! (in the key derivation, not only in a comparison) and refused, and deleted, when it differs. Wrong passcodes count
//! in the header; from the fifth, each next attempt waits longer ([`retry_delay_ms`]); an optional wipe after N
//! wrong passcodes (off by default, at least 5) erases the store.
//!
//! **Sans-IO and sans-clock**: the platform supplies the time and the boot id ([`Context`]) and the storage
//! ([`backend`]).

pub mod backend;
pub mod passcode;
pub mod search;

use std::collections::BTreeMap;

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
pub const STORE_VERSION: u64 = 1;
const HEADER: &str = "header";
const RECORDS: &str = "r/";

/// Wrong passcodes allowed before the delays start.
pub const FREE_ATTEMPTS: u32 = 4;
/// The smallest "wipe after N wrong passcodes" the store accepts (fewer would wipe by accident).
pub const MIN_WIPE_AFTER: u32 = 5;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum StoreError {
    /// The store is locked: unlock first.
    Locked,
    /// The passcode (or the device secret) did not open the store. `failed` wrong attempts in a row now; the next
    /// attempt is possible in `retry_in_ms`; `wipe_in`: how many more wrong attempts erase the store (when on).
    WrongPasscode {
        failed: u32,
        retry_in_ms: u64,
        wipe_in: Option<u32>,
    },
    /// Too soon after the last wrong passcode: nothing was tried, nothing counted.
    TooSoon {
        retry_in_ms: u64,
    },
    /// The store was erased (too many wrong passcodes, or on request). Nothing is left.
    Wiped,
    /// The device restarted since the cached unlock: the passcode is required (the cached unlock is deleted).
    RestartNeedsPasscode,
    /// The unlock window passed: the passcode is required.
    WindowExpired,
    /// No cached unlock (the window is "every open", or the app was locked by hand).
    NoSession,
    /// The header's settings were changed outside the store.
    Tampered(String),
    /// A passcode that does not meet the rules.
    Passcode(String),
    /// Argon2id parameters outside what the store accepts.
    Params(String),
    /// A store already exists here / none exists here.
    Exists,
    Missing,
    /// Bytes the store cannot read.
    Corrupt(String),
    /// The backend failed (I/O).
    Backend(String),
    /// The platform's device secret failed (Keychain/Keystore/WebCrypto unavailable).
    DeviceSecret(String),
}

impl std::fmt::Display for StoreError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            StoreError::Locked => write!(f, "the chat store is locked"),
            StoreError::WrongPasscode { failed, retry_in_ms, wipe_in } => {
                write!(f, "wrong passcode ({failed} in a row)")?;
                if *retry_in_ms > 0 {
                    write!(f, "; try again in {} s", retry_in_ms.div_ceil(1000))?;
                }
                if let Some(n) = wipe_in {
                    write!(f, "; {n} more wrong and the chats on this device are erased")?;
                }
                Ok(())
            }
            StoreError::TooSoon { retry_in_ms } => write!(f, "too many wrong passcodes: try again in {} s", retry_in_ms.div_ceil(1000)),
            StoreError::Wiped => write!(f, "the chats on this device were erased"),
            StoreError::RestartNeedsPasscode => write!(f, "the device restarted: enter the passcode"),
            StoreError::WindowExpired => write!(f, "the unlock window passed: enter the passcode"),
            StoreError::NoSession => write!(f, "enter the passcode"),
            StoreError::Tampered(w) => write!(f, "the chat store's settings were changed outside the app: {w}"),
            StoreError::Passcode(w) => write!(f, "{w}"),
            StoreError::Params(w) => write!(f, "key derivation parameters: {w}"),
            StoreError::Exists => write!(f, "a chat store exists here already"),
            StoreError::Missing => write!(f, "no chat store here"),
            StoreError::Corrupt(w) => write!(f, "the chat store cannot be read: {w}"),
            StoreError::Backend(w) => write!(f, "storage: {w}"),
            StoreError::DeviceSecret(w) => write!(f, "the device's secret: {w}"),
        }
    }
}
impl std::error::Error for StoreError {}

pub type Result<T> = std::result::Result<T, StoreError>;

// ---- what the platform supplies ----------------------------------------------------------------------------------------

/// The platform's device-bound secret, used as a keyed function so the secret itself never leaves its keeper:
/// HMAC-SHA-256 with a Keystore/Keychain/WebCrypto key, or with the bytes of a 0600 file (hearth-cli). The same
/// challenge MUST give the same 32 bytes on the same device, and nothing useful anywhere else.
pub trait DeviceSecret {
    fn mix(&self, challenge: &[u8; 32]) -> Result<[u8; 32]>;
}

/// A device secret of 32 bytes held in memory: HMAC-SHA-256 keyed with them. hearth-cli's file secret
/// ([`FileDeviceSecret`]) and the tests use it; the apps implement [`DeviceSecret`] over their hardware keystores.
pub struct SecretBytes(Zeroizing<[u8; 32]>);

impl SecretBytes {
    pub fn new(b: [u8; 32]) -> Self {
        SecretBytes(Zeroizing::new(b))
    }
    pub fn random() -> Result<Self> {
        Ok(SecretBytes(Zeroizing::new(random_array()?)))
    }
}

impl DeviceSecret for SecretBytes {
    fn mix(&self, challenge: &[u8; 32]) -> Result<[u8; 32]> {
        Ok(hmac32(&self.0[..], &[b"hearth-chat-store v1 device", &challenge[..]]))
    }
}

/// hearth-cli's device secret: 32 random bytes in a file of mode 0600 (made on first use), kept apart from the store
/// file (`~/.local/share/hearth-cli/chat/<realm>/device.secret` beside `store`; a backup of the home directory takes
/// both, which is why the passcode is still needed).
pub struct FileDeviceSecret(SecretBytes);

impl FileDeviceSecret {
    pub fn open_or_create(path: &std::path::Path) -> Result<Self> {
        match std::fs::read(path) {
            Ok(b) => {
                let a: [u8; 32] =
                    b.as_slice().try_into().map_err(|_| StoreError::DeviceSecret(format!("{} is not 32 bytes", path.display())))?;
                Ok(FileDeviceSecret(SecretBytes::new(a)))
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                let s: [u8; 32] = random_array()?;
                let mut o = std::fs::OpenOptions::new();
                o.write(true).create_new(true);
                #[cfg(unix)]
                {
                    use std::os::unix::fs::OpenOptionsExt;
                    o.mode(0o600);
                }
                use std::io::Write;
                let mut f = o.open(path).map_err(|e| StoreError::DeviceSecret(format!("{}: {e}", path.display())))?;
                f.write_all(&s).and_then(|_| f.sync_all()).map_err(|e| StoreError::DeviceSecret(format!("{}: {e}", path.display())))?;
                Ok(FileDeviceSecret(SecretBytes::new(s)))
            }
            Err(e) => Err(StoreError::DeviceSecret(format!("{}: {e}", path.display()))),
        }
    }
}

impl DeviceSecret for FileDeviceSecret {
    fn mix(&self, challenge: &[u8; 32]) -> Result<[u8; 32]> {
        self.0.mix(challenge)
    }
}

/// The time and the boot session, from the platform.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Context {
    /// Milliseconds since 1970.
    pub now_ms: u64,
    /// An id that changes at every restart of the device: Linux `/proc/sys/kernel/random/boot_id`, Android's
    /// `Settings.Global.BOOT_COUNT`, iOS the kernel boot time (`sysctl kern.boottime`); the browser: an id kept in
    /// `sessionStorage` of the leading tab (a closed browser is a restart).
    pub boot_session_id: String,
}

/// How long an unlock lasts (the person's chat-lock setting).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum UnlockWindow {
    EveryOpen,
    Daily,
    Weekly,
}

impl UnlockWindow {
    pub fn as_str(&self) -> &'static str {
        match self {
            UnlockWindow::EveryOpen => "every-open",
            UnlockWindow::Daily => "daily",
            UnlockWindow::Weekly => "weekly",
        }
    }
    pub fn parse(s: &str) -> Option<Self> {
        match s {
            "every-open" => Some(UnlockWindow::EveryOpen),
            "daily" => Some(UnlockWindow::Daily),
            "weekly" => Some(UnlockWindow::Weekly),
            _ => None,
        }
    }
    pub fn length_ms(&self) -> u64 {
        match self {
            UnlockWindow::EveryOpen => 0,
            UnlockWindow::Daily => 24 * 3600 * 1000,
            UnlockWindow::Weekly => 7 * 24 * 3600 * 1000,
        }
    }
}

/// The lock settings.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct LockPolicy {
    pub window: UnlockWindow,
    /// Erase the store after this many wrong passcodes in a row (off by default; at least [`MIN_WIPE_AFTER`]).
    pub wipe_after: Option<u32>,
}

impl Default for LockPolicy {
    fn default() -> Self {
        LockPolicy { window: UnlockWindow::EveryOpen, wipe_after: None }
    }
}

/// Argon2id's costs. The defaults (64 MiB, 3 passes, 1 lane) take about a quarter of a second on a phone of 2024;
/// the minimums (19 MiB, 2 passes: OWASP's floor for Argon2id) are enforced on every store made and every store opened.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct KdfParams {
    pub m_kib: u32,
    pub t: u32,
    pub p: u32,
}

impl KdfParams {
    pub const DEFAULT: KdfParams = KdfParams { m_kib: 65536, t: 3, p: 1 };
    pub const MIN: KdfParams = KdfParams { m_kib: 19456, t: 2, p: 1 };
    pub const MAX_M_KIB: u32 = 1 << 20;

    pub fn check(&self) -> Result<()> {
        if self.m_kib < Self::MIN.m_kib || self.t < Self::MIN.t || self.p < Self::MIN.p {
            return Err(StoreError::Params(format!("at least {} KiB, {} passes, {} lane", Self::MIN.m_kib, Self::MIN.t, Self::MIN.p)));
        }
        if self.m_kib > Self::MAX_M_KIB || self.t > 16 || self.p > 8 {
            return Err(StoreError::Params("at most 1 GiB, 16 passes, 8 lanes".into()));
        }
        Ok(())
    }
}

impl Default for KdfParams {
    fn default() -> Self {
        Self::DEFAULT
    }
}

/// The delay before the next attempt after `failed` wrong passcodes in a row: none for the first four, then
/// 30 s, 1 min, 5 min, 15 min, 1 h, and 3 h from the tenth on.
pub fn retry_delay_ms(failed: u32) -> u64 {
    const S: u64 = 1000;
    match failed {
        0..=FREE_ATTEMPTS => 0,
        5 => 30 * S,
        6 => 60 * S,
        7 => 300 * S,
        8 => 900 * S,
        9 => 3600 * S,
        _ => 3 * 3600 * S,
    }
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

fn argon2id(passcode: &[u8], salt: &[u8], p: &KdfParams) -> Result<Zeroizing<[u8; 32]>> {
    p.check()?;
    let params = argon2::Params::new(p.m_kib, p.t, p.p, Some(32)).map_err(|e| StoreError::Params(e.to_string()))?;
    let a = argon2::Argon2::new(argon2::Algorithm::Argon2id, argon2::Version::V0x13, params);
    let mut out = Zeroizing::new([0u8; 32]);
    a.hash_password_into(passcode, salt, &mut out[..]).map_err(|e| StoreError::Params(e.to_string()))?;
    Ok(out)
}

fn challenge_of(stretched: &[u8; 32]) -> [u8; 32] {
    let mut h = Sha256::new();
    h.update(b"hearth-chat-store v1 challenge");
    h.update(stretched);
    h.finalize().into()
}

fn session_challenge_of(salt: &[u8], boot: &str) -> [u8; 32] {
    let mut h = Sha256::new();
    h.update(b"hearth-chat-store v1 session");
    h.update(salt);
    h.update((boot.len() as u64).to_be_bytes());
    h.update(boot.as_bytes());
    h.finalize().into()
}

// ---- the header ----------------------------------------------------------------------------------------------------------

#[derive(Debug, Clone, PartialEq, Eq)]
struct Session {
    boot: String,
    at: u64,
    until: u64,
    salt: [u8; 16],
    wrapped: Vec<u8>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct Header {
    kind: PasscodeKind,
    kdf: KdfParams,
    salt: [u8; 16],
    wrapped: Vec<u8>,
    policy: LockPolicy,
    failed: u32,
    last_failed_ms: u64,
    session: Option<Session>,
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
fn get_t(m: &Value, k: &str) -> Result<String> {
    match get(m, k) {
        Some(Value::Text(s)) => Ok(s.clone()),
        _ => Err(StoreError::Corrupt(format!("`{k}` must be text"))),
    }
}
fn arr<const N: usize>(b: Vec<u8>, k: &str) -> Result<[u8; N]> {
    b.try_into().map_err(|_| StoreError::Corrupt(format!("`{k}` has the wrong length")))
}

impl Header {
    /// The settings the data key's MAC covers (everything an attacker could want to change: the kind, the KDF, the
    /// wrapped key, the window, the wipe), not the counters or the cached unlock (that one is bound by its own AEAD).
    fn settings_bytes(&self) -> Vec<u8> {
        enc(&map(vec![
            ("v", u(STORE_VERSION)),
            ("kind", t(self.kind.as_str())),
            ("m", u(self.kdf.m_kib as u64)),
            ("t", u(self.kdf.t as u64)),
            ("p", u(self.kdf.p as u64)),
            ("salt", Value::Bytes(self.salt.to_vec())),
            ("wrapped", Value::Bytes(self.wrapped.clone())),
            ("window", t(self.policy.window.as_str())),
            ("wipe", u(self.policy.wipe_after.unwrap_or(0) as u64)),
        ]))
    }
    fn to_bytes(&self) -> Vec<u8> {
        let mut f = vec![
            ("v", u(STORE_VERSION)),
            ("kind", t(self.kind.as_str())),
            ("m", u(self.kdf.m_kib as u64)),
            ("t", u(self.kdf.t as u64)),
            ("p", u(self.kdf.p as u64)),
            ("salt", Value::Bytes(self.salt.to_vec())),
            ("wrapped", Value::Bytes(self.wrapped.clone())),
            ("window", t(self.policy.window.as_str())),
            ("wipe", u(self.policy.wipe_after.unwrap_or(0) as u64)),
            ("failed", u(self.failed as u64)),
            ("last_failed", u(self.last_failed_ms)),
            ("mac", Value::Bytes(self.mac.to_vec())),
        ];
        if let Some(s) = &self.session {
            f.push((
                "session",
                map(vec![
                    ("boot", t(&s.boot)),
                    ("at", u(s.at)),
                    ("until", u(s.until)),
                    ("salt", Value::Bytes(s.salt.to_vec())),
                    ("wrapped", Value::Bytes(s.wrapped.clone())),
                ]),
            ));
        }
        enc(&map(f))
    }
    fn from_bytes(b: &[u8]) -> Result<Self> {
        let m: Value = ciborium::de::from_reader(b).map_err(|e| StoreError::Corrupt(format!("header: {e}")))?;
        let v = get_u(&m, "v")?;
        if v != STORE_VERSION {
            return Err(StoreError::Corrupt(format!("store version {v} is not this app's")));
        }
        let kind = PasscodeKind::parse(&get_t(&m, "kind")?).ok_or(StoreError::Corrupt("passcode kind".into()))?;
        let small = |k: &str| -> Result<u32> { u32::try_from(get_u(&m, k)?).map_err(|_| StoreError::Corrupt(format!("`{k}`"))) };
        let wipe = small("wipe")?;
        let session = match get(&m, "session") {
            Some(s @ Value::Map(_)) => Some(Session {
                boot: get_t(s, "boot")?,
                at: get_u(s, "at")?,
                until: get_u(s, "until")?,
                salt: arr(get_b(s, "salt")?, "session salt")?,
                wrapped: get_b(s, "wrapped")?,
            }),
            _ => None,
        };
        Ok(Header {
            kind,
            kdf: KdfParams { m_kib: small("m")?, t: small("t")?, p: small("p")? },
            salt: arr(get_b(&m, "salt")?, "salt")?,
            wrapped: get_b(&m, "wrapped")?,
            policy: LockPolicy {
                window: UnlockWindow::parse(&get_t(&m, "window")?).ok_or(StoreError::Corrupt("window".into()))?,
                wipe_after: if wipe == 0 { None } else { Some(wipe) },
            },
            failed: small("failed")?,
            last_failed_ms: get_u(&m, "last_failed")?,
            session,
            mac: arr(get_b(&m, "mac")?, "mac")?,
        })
    }
}

// ---- the keys in memory --------------------------------------------------------------------------------------------------

/// The data key and the keys made from it, in one heap block that [`Store::lock`] overwrites with zeros in place.
struct Keys {
    block: Box<[u8; 128]>, // data key | value key | name key | MAC key
    live: bool,
}

impl Keys {
    fn locked() -> Self {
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
            return Err(StoreError::Locked);
        }
        Ok(self.block[32 * i..32 * (i + 1)].try_into().expect("32 bytes"))
    }
    fn data(&self) -> Result<&[u8; 32]> {
        self.part(0)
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

/// The first half of an unlock, for platforms whose device secret answers asynchronously (the browser's WebCrypto):
/// [`Store::begin_unlock`] stretches the passcode and answers the challenge for the device secret;
/// [`Store::finish_unlock`] takes the device's answer. Zeroed when dropped.
pub struct PendingUnlock {
    stretched: Zeroizing<[u8; 32]>,
    challenge: [u8; 32],
}

impl PendingUnlock {
    /// What the platform's device secret is asked (HMAC it with the device key, give the 32 bytes back).
    pub fn challenge(&self) -> [u8; 32] {
        self.challenge
    }
}

/// The first half of a store's creation (see [`Store::begin_create`]). Zeroed when dropped.
pub struct PendingCreate {
    kind: PasscodeKind,
    kdf: KdfParams,
    policy: LockPolicy,
    salt: [u8; 16],
    stretched: Zeroizing<[u8; 32]>,
    challenge: [u8; 32],
}

impl PendingCreate {
    pub fn challenge(&self) -> [u8; 32] {
        self.challenge
    }
}

/// What the app shows on the lock screen.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Status {
    pub locked: bool,
    pub kind: PasscodeKind,
    pub window: UnlockWindow,
    pub wipe_after: Option<u32>,
    pub failed: u32,
    /// Milliseconds until the next attempt is allowed (0: now).
    pub retry_in_ms: u64,
    /// A cached unlock exists for this boot and window (the app may call [`Store::resume`]).
    pub resumable: bool,
}

// ---- the store -----------------------------------------------------------------------------------------------------------

pub struct Store<B: Backend> {
    backend: B,
    header: Option<Header>,
    keys: Keys,
}

impl<B: Backend> Store<B> {
    /// Is there a store in this backend?
    pub fn exists(backend: &B) -> Result<bool> {
        Ok(backend.get(HEADER)?.is_some())
    }

    /// Make a new store (first use: setting the passcode is part of it). Unlocked when it returns.
    pub fn create(
        backend: B,
        passcode: &Passcode,
        secret: &dyn DeviceSecret,
        kdf: KdfParams,
        policy: LockPolicy,
        ctx: &Context,
    ) -> Result<Self> {
        let p = Self::begin_create(passcode, kdf, policy)?;
        let mixed = Zeroizing::new(secret.mix(&p.challenge)?);
        let mut s = Self::finish_create(backend, p, &mixed, ctx)?;
        s.start_session(secret, ctx)?;
        Ok(s)
    }

    /// The first half of [`Store::create`] for a device secret that answers asynchronously (the browser): stretch the
    /// passcode, answer the challenge for the device secret.
    pub fn begin_create(passcode: &Passcode, kdf: KdfParams, policy: LockPolicy) -> Result<PendingCreate> {
        check_policy(&policy)?;
        kdf.check()?;
        let salt: [u8; 16] = random_array()?;
        let stretched = argon2id(passcode.bytes(), &salt, &kdf)?;
        let challenge = challenge_of(&stretched);
        Ok(PendingCreate { kind: passcode.kind(), kdf, policy, salt, stretched, challenge })
    }

    /// The second half: the device secret's answer to [`PendingCreate::challenge`]. A window other than "every open"
    /// gets its cached unlock from [`Store::cache_unlock`] (or inside [`Store::create`]).
    pub fn finish_create(mut backend: B, p: PendingCreate, mixed: &[u8; 32], _ctx: &Context) -> Result<Self> {
        if backend.get(HEADER)?.is_some() {
            return Err(StoreError::Exists);
        }
        let data_key = Zeroizing::new(random_array::<32>()?);
        let wrap = wrap_key(&p.salt, &p.stretched, mixed);
        let wrapped = seal(&wrap, &wrap_aad(p.kind), &data_key[..])?;
        let mut header = Header {
            kind: p.kind,
            kdf: p.kdf,
            salt: p.salt,
            wrapped,
            policy: p.policy,
            failed: 0,
            last_failed_ms: 0,
            session: None,
            mac: [0; 32],
        };
        let mut keys = Keys::locked();
        keys.set(&data_key);
        header.mac = hmac32(keys.mac()?, &[&header.settings_bytes()]);
        backend.clear()?;
        let mut s = Store { backend, header: Some(header), keys };
        s.write_header()?;
        Ok(s)
    }

    /// Open an existing store, locked.
    pub fn open(backend: B) -> Result<Self> {
        let h = backend.get(HEADER)?.ok_or(StoreError::Missing)?;
        let header = Header::from_bytes(&h)?;
        header.kdf.check()?;
        Ok(Store { backend, header: Some(header), keys: Keys::locked() })
    }

    /// Read the store again from a fresh backend (another process of the same device wrote it), keeping the keys in
    /// memory: a long-running client (hearth-chat's `serve`) takes up what a one-shot command wrote without asking for
    /// the passcode again. The data key never changes (a passcode change re-wraps it), so the keys stay valid; the
    /// header's settings are checked against their MAC as at an unlock. A wiped store answers [`StoreError::Wiped`]
    /// and locks.
    pub fn reload(&mut self, backend: B) -> Result<()> {
        let Some(h) = backend.get(HEADER)? else {
            self.keys.zero();
            self.header = None;
            self.backend = backend;
            return Err(StoreError::Wiped);
        };
        let header = Header::from_bytes(&h)?;
        header.kdf.check()?;
        if self.keys.live && hmac32(self.keys.mac()?, &[&header.settings_bytes()]) != header.mac {
            self.keys.zero();
            return Err(StoreError::Tampered("the settings do not match their MAC".into()));
        }
        self.backend = backend;
        self.header = Some(header);
        Ok(())
    }

    fn header(&self) -> Result<&Header> {
        self.header.as_ref().ok_or(StoreError::Wiped)
    }
    fn header_mut(&mut self) -> Result<&mut Header> {
        self.header.as_mut().ok_or(StoreError::Wiped)
    }
    fn write_header(&mut self) -> Result<()> {
        let b = self.header()?.to_bytes();
        self.backend.put(HEADER, &b)?;
        self.backend.flush()
    }

    pub fn status(&self, ctx: &Context) -> Result<Status> {
        let h = self.header()?;
        Ok(Status {
            locked: !self.keys.live,
            kind: h.kind,
            window: h.policy.window,
            wipe_after: h.policy.wipe_after,
            failed: h.failed,
            retry_in_ms: retry_in(h, ctx.now_ms),
            resumable: h.session.as_ref().map(|s| s.boot == ctx.boot_session_id && ctx.now_ms <= s.until).unwrap_or(false),
        })
    }
    pub fn is_locked(&self) -> bool {
        !self.keys.live
    }

    /// Lock: the data key and every key made from it are overwritten with zeros in memory. The cached unlock (if the
    /// window allows one) stays for [`Store::resume`]; [`Store::lock_hard`] removes it too.
    pub fn lock(&mut self) {
        self.keys.zero();
    }

    /// Lock and forget the cached unlock: the passcode is needed next time whatever the window.
    pub fn lock_hard(&mut self) -> Result<()> {
        self.keys.zero();
        if self.header()?.session.is_some() {
            self.header_mut()?.session = None;
            self.write_header()?;
        }
        Ok(())
    }

    /// Unlock with the passcode (the device secret answering at once).
    pub fn unlock(&mut self, passcode: &Passcode, secret: &dyn DeviceSecret, ctx: &Context) -> Result<()> {
        let p = self.begin_unlock(passcode, ctx)?;
        let mixed = secret.mix(&p.challenge)?;
        self.finish_unlock(p, &mixed, secret_for_session(secret), ctx)
    }

    /// The first half of [`Store::unlock`]: refuses at once while a delay runs (nothing counted).
    pub fn begin_unlock(&mut self, passcode: &Passcode, ctx: &Context) -> Result<PendingUnlock> {
        let h = self.header()?;
        let wait = retry_in(h, ctx.now_ms);
        if wait > 0 {
            return Err(StoreError::TooSoon { retry_in_ms: wait });
        }
        if passcode.kind() != h.kind {
            // the kind is part of the bytes: a PIN typed where a passphrase was set would only count as wrong
            return self.wrong(ctx);
        }
        let stretched = argon2id(passcode.bytes(), &h.salt, &h.kdf)?;
        let challenge = challenge_of(&stretched);
        Ok(PendingUnlock { stretched, challenge })
    }

    /// The second half: the device secret's answer to [`PendingUnlock::challenge`]. `session_secret`: the device
    /// secret again for a cached unlock (`None` where it answers only asynchronously: then a window other than
    /// "every open" is written by [`Store::cache_unlock`] after this, with the answer to [`Store::session_challenge`]).
    pub fn finish_unlock(
        &mut self,
        p: PendingUnlock,
        mixed: &[u8; 32],
        session_secret: Option<&dyn DeviceSecret>,
        ctx: &Context,
    ) -> Result<()> {
        let h = self.header()?.clone();
        let wrap = wrap_key(&h.salt, &p.stretched, mixed);
        let Some(data_key) = open(&wrap, &wrap_aad(h.kind), &h.wrapped) else { return self.wrong(ctx) };
        let data_key: Zeroizing<[u8; 32]> = Zeroizing::new(data_key[..].try_into().map_err(|_| StoreError::Corrupt("data key".into()))?);
        self.keys.set(&data_key);
        if hmac32(self.keys.mac()?, &[&h.settings_bytes()]) != h.mac {
            self.keys.zero();
            return Err(StoreError::Tampered("the settings do not match their MAC".into()));
        }
        let hm = self.header_mut()?;
        hm.failed = 0;
        hm.last_failed_ms = 0;
        hm.session = None;
        if let Some(s) = session_secret {
            self.start_session(s, ctx)?;
        }
        self.write_header()
    }

    fn wrong<T>(&mut self, ctx: &Context) -> Result<T> {
        let h = self.header_mut()?;
        h.failed = h.failed.saturating_add(1);
        h.last_failed_ms = ctx.now_ms;
        let (failed, wipe_after) = (h.failed, h.policy.wipe_after);
        if let Some(n) = wipe_after {
            if failed >= n {
                self.wipe()?;
                return Err(StoreError::Wiped);
            }
        }
        self.write_header()?;
        Err(StoreError::WrongPasscode { failed, retry_in_ms: retry_delay_ms(failed), wipe_in: wipe_after.map(|n| n - failed) })
    }

    /// The challenge for the device secret to cache an unlock for this boot (asynchronous platforms; the synchronous
    /// path does this inside [`Store::unlock`]). Answers the salt to hand back to [`Store::cache_unlock`].
    pub fn session_challenge(&self, ctx: &Context) -> Result<([u8; 16], [u8; 32])> {
        let salt: [u8; 16] = random_array()?;
        Ok((salt, session_challenge_of(&salt, &ctx.boot_session_id)))
    }

    /// Write the cached unlock for this boot and window (unlocked; nothing for "every open").
    pub fn cache_unlock(&mut self, salt: [u8; 16], mixed: &[u8; 32], ctx: &Context) -> Result<()> {
        let window = self.header()?.policy.window;
        if window == UnlockWindow::EveryOpen {
            return Ok(());
        }
        let data = *self.keys.data()?;
        let until = ctx.now_ms.saturating_add(window.length_ms());
        let key = session_key(&salt, &ctx.boot_session_id, mixed);
        let wrapped = seal(&key, &session_aad(&ctx.boot_session_id, ctx.now_ms, until), &data)?;
        self.header_mut()?.session = Some(Session { boot: ctx.boot_session_id.clone(), at: ctx.now_ms, until, salt, wrapped });
        self.write_header()
    }

    fn start_session(&mut self, secret: &dyn DeviceSecret, ctx: &Context) -> Result<()> {
        if self.header()?.policy.window == UnlockWindow::EveryOpen {
            return Ok(());
        }
        let (salt, ch) = self.session_challenge(ctx)?;
        let mixed = secret.mix(&ch)?;
        self.cache_unlock(salt, &mixed, ctx)
    }

    /// Reopen without the passcode within the unlock window -- never after a restart of the device: a cached unlock
    /// of another boot session is refused and deleted ([`StoreError::RestartNeedsPasscode`]).
    pub fn resume(&mut self, secret: &dyn DeviceSecret, ctx: &Context) -> Result<()> {
        let ch = self.resume_challenge(ctx)?;
        let mixed = secret.mix(&ch)?;
        self.finish_resume(&mixed, ctx)
    }

    /// The device secret's challenge for [`Store::finish_resume`] (asynchronous platforms), after the boot and window
    /// checks.
    pub fn resume_challenge(&mut self, ctx: &Context) -> Result<[u8; 32]> {
        let h = self.header()?;
        let Some(s) = h.session.clone() else { return Err(StoreError::NoSession) };
        if h.policy.window == UnlockWindow::EveryOpen {
            self.header_mut()?.session = None;
            self.write_header()?;
            return Err(StoreError::NoSession);
        }
        if s.boot != ctx.boot_session_id {
            self.header_mut()?.session = None;
            self.write_header()?;
            return Err(StoreError::RestartNeedsPasscode);
        }
        if ctx.now_ms > s.until || ctx.now_ms + 60_000 < s.at {
            self.header_mut()?.session = None;
            self.write_header()?;
            return Err(StoreError::WindowExpired);
        }
        Ok(session_challenge_of(&s.salt, &ctx.boot_session_id))
    }

    pub fn finish_resume(&mut self, mixed: &[u8; 32], ctx: &Context) -> Result<()> {
        let h = self.header()?.clone();
        let s = h.session.clone().ok_or(StoreError::NoSession)?;
        // the boot id the platform gives NOW goes into the key: a header edited to another boot id opens nothing
        let key = session_key(&s.salt, &ctx.boot_session_id, mixed);
        let Some(data) = open(&key, &session_aad(&ctx.boot_session_id, s.at, s.until), &s.wrapped) else {
            self.header_mut()?.session = None;
            self.write_header()?;
            return Err(StoreError::NoSession);
        };
        let data: [u8; 32] = data[..].try_into().map_err(|_| StoreError::Corrupt("data key".into()))?;
        self.keys.set(&data);
        if hmac32(self.keys.mac()?, &[&h.settings_bytes()]) != h.mac {
            self.keys.zero();
            return Err(StoreError::Tampered("the settings do not match their MAC".into()));
        }
        Ok(())
    }

    /// Change the passcode (and its kind): the old one is checked; the data key stays (nothing is re-encrypted); a new
    /// salt; the cached unlock is dropped.
    pub fn change_passcode(
        &mut self,
        old: &Passcode,
        new: &Passcode,
        secret: &dyn DeviceSecret,
        kdf: KdfParams,
        ctx: &Context,
    ) -> Result<()> {
        kdf.check()?;
        self.unlock(old, secret, ctx)?;
        let p = self.begin_rewrap(new, kdf)?;
        let mixed = Zeroizing::new(secret.mix(&p.challenge)?);
        self.finish_rewrap(p, &mixed)
    }

    /// The new-passcode half of a passcode change for a device secret that answers asynchronously (the browser): the
    /// store must be unlocked -- by the OLD passcode, just now ([`Store::begin_unlock`] / [`Store::finish_unlock`]) --
    /// then this stretches the new one and answers the challenge for the device secret; [`Store::finish_rewrap`]
    /// takes the answer. The data key stays (nothing is re-encrypted).
    pub fn begin_rewrap(&self, new: &Passcode, kdf: KdfParams) -> Result<PendingCreate> {
        self.keys.data()?;
        kdf.check()?;
        let policy = self.header()?.policy;
        let salt: [u8; 16] = random_array()?;
        let stretched = argon2id(new.bytes(), &salt, &kdf)?;
        let challenge = challenge_of(&stretched);
        Ok(PendingCreate { kind: new.kind(), kdf, policy, salt, stretched, challenge })
    }

    /// The second half of a passcode change: a new salt, the data key wrapped anew, the cached unlock dropped.
    pub fn finish_rewrap(&mut self, p: PendingCreate, mixed: &[u8; 32]) -> Result<()> {
        let data = Zeroizing::new(*self.keys.data()?);
        let wrap = wrap_key(&p.salt, &p.stretched, mixed);
        let wrapped = seal(&wrap, &wrap_aad(p.kind), &data[..])?;
        let mac_key = *self.keys.mac()?;
        let h = self.header_mut()?;
        h.kind = p.kind;
        h.kdf = p.kdf;
        h.salt = p.salt;
        h.wrapped = wrapped;
        h.session = None;
        h.mac = hmac32(&mac_key, &[&h.settings_bytes()]);
        self.write_header()
    }

    /// Change the window and the wipe setting (unlocked). The cached unlock goes; the next unlock writes a new one.
    pub fn set_policy(&mut self, policy: LockPolicy) -> Result<()> {
        check_policy(&policy)?;
        let mac_key = *self.keys.mac()?;
        let h = self.header_mut()?;
        h.policy = policy;
        h.session = None;
        h.mac = hmac32(&mac_key, &[&h.settings_bytes()]);
        self.write_header()
    }

    /// Erase everything: every record and the header. The store answers [`StoreError::Wiped`] from now on.
    pub fn wipe(&mut self) -> Result<()> {
        self.keys.zero();
        self.backend.clear()?;
        self.backend.flush()?;
        self.header = None;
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

    /// Keep a value under `ns` / `key` (both private: neither appears on the device in clear).
    pub fn put(&mut self, ns: &str, key: &[u8], value: &[u8]) -> Result<()> {
        self.header()?;
        let name = self.name_of(ns, key)?;
        let plain = Zeroizing::new(enc(&map(vec![("k", Value::Bytes(key.to_vec())), ("v", Value::Bytes(value.to_vec()))])));
        let sealed = seal(self.keys.values()?, name.as_bytes(), &plain)?;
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
        let m: Value = ciborium::de::from_reader(&plain[..]).map_err(|e| StoreError::Corrupt(e.to_string()))?;
        let out = (get_b(&m, "k")?, Zeroizing::new(get_b(&m, "v")?));
        drop(m);
        Ok(out)
    }

    /// Make the records written so far durable (the file backend writes its file).
    pub fn flush(&mut self) -> Result<()> {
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

fn hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

fn check_policy(p: &LockPolicy) -> Result<()> {
    if let Some(n) = p.wipe_after {
        if n < MIN_WIPE_AFTER {
            return Err(StoreError::Params(format!(
                "a wipe after fewer than {MIN_WIPE_AFTER} wrong passcodes is too easy to hit by accident"
            )));
        }
    }
    Ok(())
}

fn retry_in(h: &Header, now: u64) -> u64 {
    let earliest = h.last_failed_ms.saturating_add(retry_delay_ms(h.failed));
    earliest.saturating_sub(now)
}

fn wrap_aad(kind: PasscodeKind) -> Vec<u8> {
    let mut a = b"hearth-chat-store v1 data key ".to_vec();
    a.extend_from_slice(kind.as_str().as_bytes());
    a
}

fn wrap_key(salt: &[u8; 16], stretched: &[u8; 32], mixed: &[u8; 32]) -> Zeroizing<[u8; 32]> {
    let mut ikm = Zeroizing::new([0u8; 64]);
    ikm[..32].copy_from_slice(stretched);
    ikm[32..].copy_from_slice(mixed);
    hkdf32(salt, &ikm[..], b"hearth-chat-store v1 wrap")
}

fn session_key(salt: &[u8; 16], boot: &str, mixed: &[u8; 32]) -> Zeroizing<[u8; 32]> {
    let mut info = b"hearth-chat-store v1 session ".to_vec();
    info.extend_from_slice(boot.as_bytes());
    hkdf32(salt, mixed, &info)
}

fn session_aad(boot: &str, at: u64, until: u64) -> Vec<u8> {
    let mut a = b"hearth-chat-store v1 session".to_vec();
    a.extend_from_slice(&(boot.len() as u64).to_be_bytes());
    a.extend_from_slice(boot.as_bytes());
    a.extend_from_slice(&at.to_be_bytes());
    a.extend_from_slice(&until.to_be_bytes());
    a
}

fn secret_for_session(s: &dyn DeviceSecret) -> Option<&dyn DeviceSecret> {
    Some(s)
}

#[cfg(test)]
mod tests {
    use super::*;

    const KDF: KdfParams = KdfParams::MIN;

    fn ctx(now: u64, boot: &str) -> Context {
        Context { now_ms: now, boot_session_id: boot.into() }
    }
    fn pin(p: &str) -> Passcode {
        Passcode::pin(p, &Rules::apps()).unwrap()
    }

    #[test]
    fn lock_zeroes_every_key_in_place() {
        let secret = SecretBytes::new([7; 32]);
        let mut s = Store::create(MemoryBackend::new(), &pin("402917"), &secret, KDF, LockPolicy::default(), &ctx(1, "b")).unwrap();
        assert!(s.key_block().iter().any(|b| *b != 0), "unlocked: the keys are there");
        s.put("m", b"k", b"v").unwrap();
        s.lock();
        assert!(s.key_block().iter().all(|b| *b == 0), "locked: the same memory holds zeros");
        assert_eq!(s.get("m", b"k").unwrap_err(), StoreError::Locked);
        assert_eq!(s.put("m", b"k", b"v").unwrap_err(), StoreError::Locked);
        s.unlock(&pin("402917"), &secret, &ctx(2, "b")).unwrap();
        assert_eq!(&s.get("m", b"k").unwrap().unwrap()[..], b"v");
    }

    #[test]
    fn reload_takes_up_another_writers_records_and_keeps_the_keys() {
        let secret = SecretBytes::new([7; 32]);
        let mut a = Store::create(MemoryBackend::new(), &pin("402917"), &secret, KDF, LockPolicy::default(), &ctx(1, "b")).unwrap();
        a.put("m", b"k", b"one").unwrap();
        // another process opens the same bytes, unlocks, writes
        let mut b = Store::open(a.backend().clone()).unwrap();
        b.unlock(&pin("402917"), &secret, &ctx(2, "b")).unwrap();
        b.put("m", b"k", b"two").unwrap();
        a.reload(b.backend().clone()).unwrap();
        assert!(!a.is_locked(), "the keys stayed");
        assert_eq!(&a.get("m", b"k").unwrap().unwrap()[..], b"two");
        // a wiped store locks the reader
        b.wipe().unwrap();
        assert_eq!(a.reload(b.backend().clone()).unwrap_err(), StoreError::Wiped);
        assert!(a.is_locked());
    }

    #[test]
    fn delays() {
        assert_eq!(retry_delay_ms(4), 0);
        assert_eq!(retry_delay_ms(5), 30_000);
        assert_eq!(retry_delay_ms(9), 3_600_000);
        assert_eq!(retry_delay_ms(40), 10_800_000);
    }
}
