//! hearth-chat-store: Hearth Chat's encrypted store on the device (plan 3.1; the project's hard requirements of
//! 2026-12-30: messages encrypted at rest on each device by the app's own encryption, separate from and in addition to
//! the device's; an app lock with its own unlock window; the restart rule; delays and an optional wipe).
//!
//! **What it does.** Every value (messages, conversation state, keys, the search index, caches: whatever the client
//! keeps) is encrypted with XChaCha20-Poly1305 under a random 256-bit **data key**, under a name blinded by
//! HMAC-SHA-256, so the bytes on the device say neither what nor whose. The data key is kept only **wrapped**, by a key
//! made from two things together:
//! 1. the person's **passcode** ([`passcode`]: four generated words ([`words`]), 10 animals or a strong passphrase; a
//!    PIN only in the weaker modes), stretched by **Argon2id** ([`KdfParams`]: **256 MiB, 3 passes, 1 lane** for every
//!    NEW store, 0.2.0; a store made by 0.1.x keeps the 64 MiB it recorded; at least 19 MiB and 2 passes are accepted),
//!    and
//! 2. a **device-bound secret** the platform holds ([`DeviceSecret`]): the Keychain / Secure Enclave on iOS, the
//!    Android Keystore, a non-extractable WebCrypto key in the browser, a 0600 file for hearth-cli. The store never
//!    sees that secret: it asks the platform for a keyed function of a challenge ([`DeviceSecret::mix`]).
//!
//! `wrap = HKDF-SHA-256(salt, Argon2id(passcode, salt) || mix(SHA-256("hearth-chat-store v1 challenge" || Argon2id(..))))`.
//!
//! **What that protects, and what it does not (format v2, 0.1.2 -- the honest version).**
//! - A copy of the store's bytes **without** the device secret is useless: the passcode alone opens nothing off the
//!   device, however weak it is.
//! - Someone who holds **both** the store file and the device secret (hearth-cli: the two files in one directory, so
//!   any backup of the home directory; a phone: root, or a forensic tool on an unlocked device that can call the
//!   Keystore/Keychain key; the browser: any script of the origin) is stopped **only by the passcode**, and can guess
//!   it **offline at Argon2id speed**, with none of the delays below: a 6-digit PIN is a million guesses, hours on a
//!   laptop. Use a passphrase on hearth-cli and in the browser; on a phone, bind the device key to the person's
//!   presence (`setUserAuthenticationRequired`, a Secure Enclave key with user presence) for the unlock path.
//! - The **cached unlock** (the daily / weekly window) is a convenience against a casual user of the same device
//!   within the window: it needs the device secret AND a **session secret** the platform keeps in a per-boot volatile
//!   place ([`SessionKeyStore`]: hearth-cli the Linux kernel keyring, which dies with the boot; the phone apps supply
//!   one; the default is this process's memory). The store file alone, with the device secret, no longer opens
//!   within the window (0.1.1 kept everything needed in the file: fixed). It still does not protect against a
//!   root / forensic user of the running device, who can read the volatile place too.
//! - **Wrong-passcode counters, delays and the wipe** are guards against guessing **through the app's own screen**.
//!   They are kept in the header under a MAC keyed by the device secret (`cmac`), so someone who edits the file
//!   without the device secret is **detected** (the store answers "tampered with", arms the longest delay and, with
//!   the wipe on, leaves one attempt before it). Someone who holds the device secret can rewrite them, and someone
//!   who can move the device's clock forward shortens a delay unless the platform gives a monotonic clock
//!   ([`Context::mono_ms`]; hearth-cli: the time since boot; the apps: `elapsedRealtime` / `mach_continuous_time`;
//!   the browser has none). Against such a person the counters are advisory, and offline guessing is open anyway.
//! - **Records** carry a freshness: the header's `generation` and a digest of the whole record set are under the
//!   data-key MAC, so a single record rolled back, removed or put back (a restored backup, a thief's edit) is detected
//!   at the next unlock as "tampered with", and a platform that keeps a `generation_floor` in its secure store
//!   ([`DeviceSecret::floor`] / [`DeviceSecret::set_floor`]) refuses a whole store file older than the one it last
//!   wrote. Without a floor (hearth-cli: a floor file beside the store would be pointless), a consistent older copy of
//!   the WHOLE file is not detected.
//! - A memory dump of a running, unlocked process is out of scope: the keys and the plaintext are in memory then.
//!
//! **The app lock.** [`Store::lock`] zeroes the data key and every key made from it in memory. [`Store::unlock`]
//! takes the passcode. The person's unlock window ([`UnlockWindow`]: every open, once a day, once a week) lets the app
//! reopen within the window without the passcode ([`Store::resume`]) -- **never after a restart**: the platform
//! supplies a boot-session id ([`Context::boot_session_id`]: changes at every boot), the cached unlock is bound to it
//! (in the key derivation, not only in a comparison) and refused, and deleted, when it differs. Wrong passcodes count
//! in the header; from the fifth, each next attempt waits longer ([`retry_delay_ms`]), measured on the monotonic clock
//! when there is one and on a "not before" time that only moves forward otherwise; an optional wipe after N wrong
//! passcodes (off by default, at least 5) erases the store.
//!
//! **Sans-IO and sans-clock**: the platform supplies the time and the boot id ([`Context`], or a [`Clock`]) and the
//! storage ([`backend`]).
//!
//! **Formats.** A store of format v1 (0.1.0 / 0.1.1) opens and is upgraded to v2 at its first unlock (the counters get
//! their MAC, the records their digest); v2 is `docs/format-v1.md` section 12.

pub mod backend;
pub mod passcode;
pub mod search;
pub mod strength;
pub mod words;

use std::collections::BTreeMap;
use std::sync::Mutex;

use chacha20poly1305::aead::{Aead, Payload};
use chacha20poly1305::{KeyInit, XChaCha20Poly1305, XNonce};
use ciborium::value::Value;
use hkdf::Hkdf;
use hmac::{Hmac, Mac};
use sha2::{Digest, Sha256};
use zeroize::{Zeroize, Zeroizing};

pub use backend::{Backend, FileBackend, JournalBackend, MemoryBackend};
pub use passcode::{from_animals, AnimalId, Passcode, PasscodeKind, Rules, ANIMALS};

/// The store format's version (the header's `v`). Version 1 stores open and are upgraded at their first unlock.
pub const STORE_VERSION: u64 = 2;
const HEADER: &str = "header";
const RECORDS: &str = "r/";

/// Wrong passcodes allowed before the delays start.
pub const FREE_ATTEMPTS: u32 = 4;
/// The smallest "wipe after N wrong passcodes" the store accepts (fewer would wipe by accident).
pub const MIN_WIPE_AFTER: u32 = 5;
/// The delay armed when the lock counters were changed outside the store (the longest of the ladder).
pub const HOSTILE_DELAY_MS: u64 = 3 * 3600 * 1000;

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
    /// No cached unlock (the window is "every open", the app was locked by hand, or the session secret is gone).
    NoSession,
    /// The header's settings, the lock counters or a record were changed outside the store.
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
    /// The platform's device secret failed (Keychain/Keystore/WebCrypto unavailable), or was not asked yet where the
    /// store needs its answer ([`Store::prime`] / [`Store::set_counter_key`] before a two-step unlock).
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
            StoreError::Tampered(w) => write!(f, "the chat store was changed outside the app: {w}"),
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
///
/// `floor` / `set_floor` (optional, default: no floor): the platform keeps the highest store `generation` it has
/// written in its own secure store (a Keystore-bound preference, a Keychain item), so a store file older than that is
/// refused as rolled back. hearth-cli keeps none (a file beside the store would be as rewritable as the store).
pub trait DeviceSecret {
    fn mix(&self, challenge: &[u8; 32]) -> Result<[u8; 32]>;
    /// The lowest store generation this device accepts, or `None` for no floor.
    fn floor(&self) -> Result<Option<u64>> {
        Ok(None)
    }
    /// The store was written at this generation: raise the floor to it (never lower it).
    fn set_floor(&self, _generation: u64) -> Result<()> {
        Ok(())
    }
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
/// file (`~/.local/share/hearth-chat/<realm>/<account>/device.secret` beside `store`). A backup of the home directory
/// takes both: then only the passcode stands, and it can be guessed offline -- use a passphrase on a terminal.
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

/// The time, from the platform. `mono_ms`: a reading of a clock that only moves forward while the device is up and
/// that nobody can set (Linux the time since boot, Android `SystemClock.elapsedRealtime()`, iOS
/// `mach_continuous_time`); the delays between passcode attempts are measured on it when it is given. The browser has
/// none (`None`): there the wall clock stands alone, and moving it forward ends a delay.
pub trait Clock {
    /// Milliseconds since 1970.
    fn now_ms(&self) -> u64;
    /// Milliseconds on the monotonic clock, or `None` where the platform has none.
    fn mono_ms(&self) -> Option<u64> {
        None
    }
}

/// The system's wall clock and no monotonic clock (hearth-cli and the apps give their own).
#[cfg(not(target_arch = "wasm32"))]
pub struct WallClock;

#[cfg(not(target_arch = "wasm32"))]
impl Clock for WallClock {
    fn now_ms(&self) -> u64 {
        std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map(|d| d.as_millis() as u64).unwrap_or(0)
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
    /// The monotonic clock ([`Clock::mono_ms`]), or `None` where the platform has none.
    pub mono_ms: Option<u64>,
}

impl Context {
    /// A context without a monotonic clock.
    pub fn new(now_ms: u64, boot_session_id: &str) -> Self {
        Context { now_ms, boot_session_id: boot_session_id.to_string(), mono_ms: None }
    }
    pub fn from_clock(clock: &dyn Clock, boot_session_id: &str) -> Self {
        Context { now_ms: clock.now_ms(), boot_session_id: boot_session_id.to_string(), mono_ms: clock.mono_ms() }
    }
}

/// Where the platform keeps the **session secret** of a cached unlock (the daily / weekly window): a place that is
/// volatile and per boot, outside the store file, readable by this user's processes on this device only --
/// hearth-cli: the Linux kernel keyring (a `user` key in the user keyring with a timeout; it dies with the boot); the
/// phone apps: a Keystore/Keychain item made per boot (Android `setUnlockedDeviceRequired` + a boot-count check, iOS
/// `kSecAttrAccessibleWhenUnlockedThisDeviceOnly` with the boot session in the item); the browser: the page keeps it
/// in `sessionStorage`. The default, [`MemorySessionKeys`], is this process's memory: the window then lasts only
/// while the process runs. A store file with the device secret and without the session secret needs the passcode.
pub trait SessionKeyStore: Send {
    /// Keep `secret` under `name` for `ttl_ms` from now, replacing an older one.
    fn put(&self, name: &str, secret: &[u8; 32], ttl_ms: u64) -> Result<()>;
    /// The secret kept under `name`, if it is still there.
    fn get(&self, name: &str) -> Result<Option<Zeroizing<[u8; 32]>>>;
    fn remove(&self, name: &str) -> Result<()>;
}

/// Session secrets in this process's memory: the window works until the process ends (hearth-chat's `serve`, an app
/// that is not killed). The default where the platform supplies no [`SessionKeyStore`].
#[derive(Default)]
pub struct MemorySessionKeys(Mutex<BTreeMap<String, Zeroizing<[u8; 32]>>>);

impl MemorySessionKeys {
    pub fn new() -> Self {
        Self::default()
    }
}

impl SessionKeyStore for MemorySessionKeys {
    fn put(&self, name: &str, secret: &[u8; 32], _ttl_ms: u64) -> Result<()> {
        self.0.lock().map_err(|_| StoreError::Backend("session keys".into()))?.insert(name.to_string(), Zeroizing::new(*secret));
        Ok(())
    }
    fn get(&self, name: &str) -> Result<Option<Zeroizing<[u8; 32]>>> {
        Ok(self.0.lock().map_err(|_| StoreError::Backend("session keys".into()))?.get(name).cloned())
    }
    fn remove(&self, name: &str) -> Result<()> {
        self.0.lock().map_err(|_| StoreError::Backend("session keys".into()))?.remove(name);
        Ok(())
    }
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

/// Argon2id's costs. The defaults for a NEW store (0.2.0: 256 MiB, 3 passes, 1 lane) take 0.37 s on a desktop and
/// 0.42 s on a 2025 flagship phone (measured 2026-12-31: Galaxy Z Fold7), one run per unlock; 0.1.x made stores with
/// 64 MiB and they keep working at the parameters they recorded. The minimums (19 MiB, 2 passes: OWASP's floor for
/// Argon2id) are enforced on every store made and every store opened; the maximum (256 MiB) keeps a hostile header
/// from making a phone allocate a gigabyte.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct KdfParams {
    pub m_kib: u32,
    pub t: u32,
    pub p: u32,
}

impl KdfParams {
    pub const DEFAULT: KdfParams = KdfParams { m_kib: 262144, t: 3, p: 1 };
    /// What the alpha (0.1.x) stores were made with. Still opens; no new store uses it.
    pub const ALPHA: KdfParams = KdfParams { m_kib: 65536, t: 3, p: 1 };
    pub const MIN: KdfParams = KdfParams { m_kib: 19456, t: 2, p: 1 };
    /// 256 MiB: the most memory a header may ask for (0.1.1 accepted 1 GiB).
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

/// Erase a local chat store **without opening it**: every record and the header, whatever format, parameters or state
/// the store is in (an alpha store of 0.1.x, a corrupt one, a locked one, one whose passcode nobody has). What a client
/// calls when the server says chat was reset ("Chat has been reset. Set it up again."): no upgrade, no migration, the
/// device starts again from nothing. Afterwards [`Store::open`] answers [`StoreError::Missing`]. The client also
/// deletes its device-secret entry and forgets the account's chat setup.
pub fn wipe_local_chat_store<B: Backend>(backend: &mut B) -> Result<()> {
    backend.clear()?;
    backend.flush()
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

/// The challenge whose answer by the device secret keys the lock counters' MAC (format v2). One per device, not per
/// store: a platform whose device secret answers asynchronously (the browser) asks it once at start and hands the
/// answer to [`Store::set_counter_key`] before any two-step call.
pub fn counter_challenge() -> [u8; 32] {
    let mut h = Sha256::new();
    h.update(b"hearth-chat-store v2 counters");
    h.finalize().into()
}

/// SHA-256 over the whole record set, in name order: `u64be(count)`, then per record `u64be(len name) || name ||
/// u64be(len value) || value`. Under the data-key MAC with the generation (format v2), so a record rolled back or put
/// back is seen at the next unlock.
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
    /// 1 (as read from a 0.1.1 store, until its first unlock) or 2.
    version: u64,
    kind: PasscodeKind,
    kdf: KdfParams,
    salt: [u8; 16],
    wrapped: Vec<u8>,
    policy: LockPolicy,
    // the lock counters (v2: under `cmac`, keyed by the device secret)
    failed: u32,
    last_failed_ms: u64,
    /// The next attempt is allowed from here (wall clock). Set from max(now, last_seen) + the delay: a clock set back
    /// before a wrong attempt does not shorten it.
    not_before_ms: u64,
    /// The same on the monotonic clock, with the boot it was read in.
    not_before_mono: Option<(String, u64)>,
    /// The latest wall-clock time this header was written at.
    last_seen_ms: u64,
    cmac: Option<[u8; 32]>,
    // the record set's freshness (v2: under `mac`, keyed by the data key)
    generation: u64,
    records_digest: [u8; 32],
    mac: [u8; 32],
    session: Option<Session>,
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
    fn settings_fields(&self) -> Vec<(&'static str, Value)> {
        vec![
            ("v", u(self.version)),
            ("kind", t(self.kind.as_str())),
            ("m", u(self.kdf.m_kib as u64)),
            ("t", u(self.kdf.t as u64)),
            ("p", u(self.kdf.p as u64)),
            ("salt", Value::Bytes(self.salt.to_vec())),
            ("wrapped", Value::Bytes(self.wrapped.clone())),
            ("window", t(self.policy.window.as_str())),
            ("wipe", u(self.policy.wipe_after.unwrap_or(0) as u64)),
        ]
    }
    /// What the data-key MAC covers: the settings (kind, KDF, salt, wrapped key, window, wipe) and, in v2, the
    /// generation and the record set's digest. Not the counters (the device-secret MAC's) nor the cached unlock (its
    /// own AEAD).
    fn settings_bytes(&self) -> Vec<u8> {
        let mut f = self.settings_fields();
        if self.version >= 2 {
            f.push(("gen", u(self.generation)));
            f.push(("rdig", Value::Bytes(self.records_digest.to_vec())));
        }
        enc(&map(f))
    }
    /// What the device-secret MAC covers (v2): the counters, the "not before" times, the salt (so a header of
    /// another store is not swapped in), the window and the wipe (so a locked store's wipe cannot be turned off).
    fn counters_bytes(&self) -> Vec<u8> {
        let mut f = vec![
            ("v", u(2)),
            ("salt", Value::Bytes(self.salt.to_vec())),
            ("failed", u(self.failed as u64)),
            ("last_failed", u(self.last_failed_ms)),
            ("not_before", u(self.not_before_ms)),
            ("last_seen", u(self.last_seen_ms)),
            ("window", t(self.policy.window.as_str())),
            ("wipe", u(self.policy.wipe_after.unwrap_or(0) as u64)),
        ];
        if let Some((b, m)) = &self.not_before_mono {
            f.push(("nb_boot", t(b)));
            f.push(("nb_mono", u(*m)));
        }
        enc(&map(f))
    }
    fn to_bytes(&self) -> Vec<u8> {
        let mut f = self.settings_fields();
        f.push(("failed", u(self.failed as u64)));
        f.push(("last_failed", u(self.last_failed_ms)));
        f.push(("mac", Value::Bytes(self.mac.to_vec())));
        if self.version >= 2 {
            f.push(("not_before", u(self.not_before_ms)));
            f.push(("last_seen", u(self.last_seen_ms)));
            if let Some((b, m)) = &self.not_before_mono {
                f.push(("nb_boot", t(b)));
                f.push(("nb_mono", u(*m)));
            }
            if let Some(c) = &self.cmac {
                f.push(("cmac", Value::Bytes(c.to_vec())));
            }
            f.push(("gen", u(self.generation)));
            f.push(("rdig", Value::Bytes(self.records_digest.to_vec())));
        }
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
        if v != 1 && v != STORE_VERSION {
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
        let failed = small("failed")?;
        let last_failed_ms = get_u(&m, "last_failed")?;
        let (not_before_ms, not_before_mono, last_seen_ms, cmac, generation, records_digest) = if v >= 2 {
            let nb_mono = match (get(&m, "nb_boot"), get(&m, "nb_mono")) {
                (Some(Value::Text(b)), Some(Value::Integer(_))) => Some((b.clone(), get_u(&m, "nb_mono")?)),
                _ => None,
            };
            let cmac = match get(&m, "cmac") {
                Some(Value::Bytes(_)) => Some(arr(get_b(&m, "cmac")?, "cmac")?),
                _ => None,
            };
            (get_u(&m, "not_before")?, nb_mono, get_u(&m, "last_seen")?, cmac, get_u(&m, "gen")?, arr(get_b(&m, "rdig")?, "rdig")?)
        } else {
            // a 0.1.1 header: the delay as it was computed then; everything else comes with the upgrade
            (last_failed_ms.saturating_add(retry_delay_ms(failed)), None, last_failed_ms, None, 0, [0; 32])
        };
        Ok(Header {
            version: v,
            kind,
            kdf: KdfParams { m_kib: small("m")?, t: small("t")?, p: small("p")? },
            salt: arr(get_b(&m, "salt")?, "salt")?,
            wrapped: get_b(&m, "wrapped")?,
            policy: LockPolicy {
                window: UnlockWindow::parse(&get_t(&m, "window")?).ok_or(StoreError::Corrupt("window".into()))?,
                wipe_after: if wipe == 0 { None } else { Some(wipe) },
            },
            failed,
            last_failed_ms,
            not_before_ms,
            not_before_mono,
            last_seen_ms,
            cmac,
            generation,
            records_digest,
            mac: arr(get_b(&m, "mac")?, "mac")?,
            session,
        })
    }
    fn session_name(&self) -> String {
        format!("hearth-chat-store/{}", hex(&self.salt))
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
    /// A cached unlock exists for this boot and window, and its session secret is still here (the app may call
    /// [`Store::resume`]).
    pub resumable: bool,
    /// The lock counters were checked against their device-secret MAC (false: the device secret was not asked yet
    /// -- [`Store::prime`] / [`Store::set_counter_key`] -- or the store is still format v1).
    pub counters_verified: bool,
    /// The store's generation (grows with every flush of changed records; 0 for a v1 store not yet upgraded).
    pub generation: u64,
}

// ---- the store -----------------------------------------------------------------------------------------------------------

pub struct Store<B: Backend> {
    backend: B,
    header: Option<Header>,
    keys: Keys,
    /// The device secret's answer to [`counter_challenge`]: keys the counters' MAC. Kept across lock/unlock (it is
    /// the device's, not the data's).
    counter_key: Option<Zeroizing<[u8; 32]>>,
    sessions: Box<dyn SessionKeyStore>,
    /// Records were written or deleted since the header's digest.
    dirty: bool,
}

impl<B: Backend> Store<B> {
    /// Is there a store in this backend?
    pub fn exists(backend: &B) -> Result<bool> {
        Ok(backend.get(HEADER)?.is_some())
    }

    /// Make a new store (first use: setting the passcode is part of it). Unlocked when it returns; the cached unlock
    /// (daily/weekly) goes to this process's memory ([`Store::create_with`] takes the platform's place).
    pub fn create(
        backend: B,
        passcode: &Passcode,
        secret: &dyn DeviceSecret,
        kdf: KdfParams,
        policy: LockPolicy,
        ctx: &Context,
    ) -> Result<Self> {
        Self::create_with(backend, passcode, secret, kdf, policy, ctx, Box::new(MemorySessionKeys::new()))
    }

    /// [`Store::create`] with the platform's [`SessionKeyStore`] for the cached unlock.
    #[allow(clippy::too_many_arguments)]
    pub fn create_with(
        backend: B,
        passcode: &Passcode,
        secret: &dyn DeviceSecret,
        kdf: KdfParams,
        policy: LockPolicy,
        ctx: &Context,
        sessions: Box<dyn SessionKeyStore>,
    ) -> Result<Self> {
        let p = Self::begin_create(passcode, kdf, policy)?;
        let mixed = Zeroizing::new(secret.mix(&p.challenge)?);
        let counter_key = Zeroizing::new(secret.mix(&counter_challenge())?);
        let mut s = Self::finish_create(backend, p, &mixed, &counter_key, ctx)?;
        s.sessions = sessions;
        s.start_session(secret, ctx)?;
        secret.set_floor(s.generation()?)?;
        Ok(s)
    }

    /// The first half of [`Store::create`] for a device secret that answers asynchronously (the browser): stretch the
    /// passcode, answer the challenge for the device secret. The device secret is also asked [`counter_challenge`]
    /// (once per device) for [`Store::finish_create`].
    pub fn begin_create(passcode: &Passcode, kdf: KdfParams, policy: LockPolicy) -> Result<PendingCreate> {
        check_policy(&policy)?;
        kdf.check()?;
        let salt: [u8; 16] = random_array()?;
        let stretched = argon2id(passcode.bytes(), &salt, &kdf)?;
        let challenge = challenge_of(&stretched);
        Ok(PendingCreate { kind: passcode.kind(), kdf, policy, salt, stretched, challenge })
    }

    /// The second half: the device secret's answers to [`PendingCreate::challenge`] and to [`counter_challenge`]. A
    /// window other than "every open" gets its cached unlock from [`Store::cache_unlock`] (or inside
    /// [`Store::create`]).
    pub fn finish_create(mut backend: B, p: PendingCreate, mixed: &[u8; 32], counter_key: &[u8; 32], ctx: &Context) -> Result<Self> {
        if backend.get(HEADER)?.is_some() {
            return Err(StoreError::Exists);
        }
        let data_key = Zeroizing::new(random_array::<32>()?);
        let wrap = wrap_key(&p.salt, &p.stretched, mixed);
        let wrapped = seal(&wrap, &wrap_aad(p.kind), &data_key[..])?;
        backend.clear()?;
        let mut header = Header {
            version: STORE_VERSION,
            kind: p.kind,
            kdf: p.kdf,
            salt: p.salt,
            wrapped,
            policy: p.policy,
            failed: 0,
            last_failed_ms: 0,
            not_before_ms: 0,
            not_before_mono: None,
            last_seen_ms: ctx.now_ms,
            cmac: None,
            generation: 1,
            records_digest: records_digest(&backend)?,
            mac: [0; 32],
            session: None,
        };
        let mut keys = Keys::locked();
        keys.set(&data_key);
        header.mac = hmac32(keys.mac()?, &[&header.settings_bytes()]);
        header.cmac = Some(hmac32(counter_key, &[&header.counters_bytes()]));
        let mut s = Store {
            backend,
            header: Some(header),
            keys,
            counter_key: Some(Zeroizing::new(*counter_key)),
            sessions: Box::new(MemorySessionKeys::new()),
            dirty: false,
        };
        s.write_header()?;
        Ok(s)
    }

    /// Open an existing store, locked. A header that asks for more Argon2id memory than the store accepts is refused
    /// as tampered with (it would make the device allocate it).
    pub fn open(backend: B) -> Result<Self> {
        let h = backend.get(HEADER)?.ok_or(StoreError::Missing)?;
        let header = Header::from_bytes(&h)?;
        if header.kdf.m_kib > KdfParams::MAX_M_KIB {
            return Err(StoreError::Tampered(format!(
                "the header asks for {} KiB of Argon2id memory, more than the 256 MiB the store accepts",
                header.kdf.m_kib
            )));
        }
        header.kdf.check()?;
        Ok(Store {
            backend,
            header: Some(header),
            keys: Keys::locked(),
            counter_key: None,
            sessions: Box::new(MemorySessionKeys::new()),
            dirty: false,
        })
    }

    /// Where this store keeps the session secret of a cached unlock (default: this process's memory). Set it right
    /// after [`Store::open`] / [`Store::create`], before any unlock.
    pub fn set_session_keys(&mut self, sessions: Box<dyn SessionKeyStore>) {
        self.sessions = sessions;
    }

    /// Read the store again from a fresh backend (another process of the same device wrote it), keeping the keys in
    /// memory: a long-running client (hearth-chat's `serve`) takes up what a one-shot command wrote without asking for
    /// the passcode again. The data key never changes (a passcode change re-wraps it), so the keys stay valid; the
    /// header's settings are checked against their MAC as at an unlock, and the records against their digest; a
    /// generation below the one known is a rolled-back file. A wiped store answers [`StoreError::Wiped`] and locks.
    pub fn reload(&mut self, backend: B) -> Result<()> {
        let Some(h) = backend.get(HEADER)? else {
            self.keys.zero();
            self.header = None;
            self.backend = backend;
            return Err(StoreError::Wiped);
        };
        let header = Header::from_bytes(&h)?;
        header.kdf.check()?;
        if self.keys.live {
            if hmac32(self.keys.mac()?, &[&header.settings_bytes()]) != header.mac {
                self.keys.zero();
                return Err(StoreError::Tampered("the settings do not match their MAC".into()));
            }
            if header.version >= 2 {
                let known = self.header.as_ref().map(|x| x.generation).unwrap_or(0);
                if header.generation < known {
                    self.keys.zero();
                    return Err(StoreError::Tampered(format!(
                        "the store file is older than the one this process wrote (generation {} after {known})",
                        header.generation
                    )));
                }
                if records_digest(&backend)? != header.records_digest {
                    self.keys.zero();
                    return Err(StoreError::Tampered("a record was changed, removed or put back outside the app".into()));
                }
            }
        }
        self.backend = backend;
        self.header = Some(header);
        self.dirty = false;
        Ok(())
    }

    fn header(&self) -> Result<&Header> {
        self.header.as_ref().ok_or(StoreError::Wiped)
    }
    fn header_mut(&mut self) -> Result<&mut Header> {
        self.header.as_mut().ok_or(StoreError::Wiped)
    }
    /// Write the header (and make the backend durable). Records changed since the last write go under a new
    /// generation and digest first, so no header on disk ever describes another record set than the one beside it.
    fn write_header(&mut self) -> Result<()> {
        if self.dirty && self.keys.live {
            let digest = records_digest(&self.backend)?;
            let mac_key = Zeroizing::new(*self.keys.mac()?);
            let h = self.header_mut()?;
            h.generation = h.generation.saturating_add(1);
            h.records_digest = digest;
            h.mac = hmac32(&mac_key[..], &[&h.settings_bytes()]);
            self.dirty = false;
        }
        let b = self.header()?.to_bytes();
        self.backend.put(HEADER, &b)?;
        self.backend.flush()
    }

    /// The name the cached unlock's session secret is kept under in the [`SessionKeyStore`] (one per store; the
    /// browser's page keeps the secret itself under it in `sessionStorage`).
    pub fn session_key_name(&self) -> Result<String> {
        Ok(self.header()?.session_name())
    }

    /// The store's generation.
    pub fn generation(&self) -> Result<u64> {
        Ok(self.header()?.generation)
    }

    /// The Argon2id costs this store recorded when it was made (a 0.2.0 store: [`KdfParams::DEFAULT`]; a 0.1.x store:
    /// [`KdfParams::ALPHA`]).
    pub fn kdf_params(&self) -> Result<KdfParams> {
        Ok(self.header()?.kdf)
    }

    pub fn status(&self, ctx: &Context) -> Result<Status> {
        let h = self.header()?;
        let session_ok = h.session.as_ref().map(|s| s.boot == ctx.boot_session_id && ctx.now_ms <= s.until).unwrap_or(false)
            && self.sessions.get(&h.session_name()).ok().flatten().is_some();
        let counters_verified = h.version >= 2
            && match (&self.counter_key, &h.cmac) {
                (Some(k), Some(c)) => hmac32(&k[..], &[&h.counters_bytes()]) == *c,
                _ => false,
            };
        Ok(Status {
            locked: !self.keys.live,
            kind: h.kind,
            window: h.policy.window,
            wipe_after: h.policy.wipe_after,
            failed: h.failed,
            retry_in_ms: retry_in(h, ctx),
            resumable: session_ok,
            counters_verified,
            generation: h.generation,
        })
    }
    pub fn is_locked(&self) -> bool {
        !self.keys.live
    }

    // ---- the counters' MAC (the device secret) ----------------------------------------------------------------------

    /// Ask the device secret what the store needs besides the passcode -- the key of the lock counters' MAC -- and
    /// check the counters and the generation floor. [`Store::unlock`], [`Store::resume`] and [`Store::create`] do it
    /// themselves; a platform that drives the two-step calls with a device secret that answers at once (the phone
    /// apps' native layer) calls this once after [`Store::open`]. Tampered counters are answered
    /// [`StoreError::Tampered`] and the store arms the longest delay (with the wipe on: one attempt before it).
    pub fn prime(&mut self, secret: &dyn DeviceSecret, ctx: &Context) -> Result<()> {
        if self.counter_key.is_none() {
            self.counter_key = Some(Zeroizing::new(secret.mix(&counter_challenge())?));
        }
        if let Some(floor) = secret.floor()? {
            let gen = self.header()?.generation;
            if self.header()?.version >= 2 && gen < floor {
                return Err(StoreError::Tampered(format!(
                    "the store file is older than the one this device last wrote (generation {gen}, the device's floor is {floor}): a rolled-back copy"
                )));
            }
        }
        self.check_counters(ctx)
    }

    /// The device secret's answer to [`counter_challenge`], for a platform whose device secret answers
    /// asynchronously (the browser): call it once after [`Store::open`] (or before [`Store::finish_create`] through
    /// the platform's own hand), before any two-step unlock or resume.
    pub fn set_counter_key(&mut self, mixed: &[u8; 32], ctx: &Context) -> Result<()> {
        self.counter_key = Some(Zeroizing::new(*mixed));
        self.check_counters(ctx)
    }

    fn counter_key(&self) -> Result<Zeroizing<[u8; 32]>> {
        self.counter_key
            .clone()
            .ok_or_else(|| StoreError::DeviceSecret("not asked yet: Store::prime (or set_counter_key) before unlocking".into()))
    }

    fn sign_counters(&mut self) -> Result<()> {
        let k = self.counter_key()?;
        let h = self.header_mut()?;
        h.cmac = Some(hmac32(&k[..], &[&h.counters_bytes()]));
        Ok(())
    }

    /// The counters against their MAC (format v2). A v1 header has none yet: its counters stand as they are until the
    /// first unlock upgrades the store.
    fn check_counters(&mut self, ctx: &Context) -> Result<()> {
        let k = self.counter_key()?;
        let h = self.header()?;
        if h.version < 2 {
            return Ok(());
        }
        if matches!(&h.cmac, Some(c) if hmac32(&k[..], &[&h.counters_bytes()]) == *c) {
            return Ok(());
        }
        // hostile: whoever wrote the file did not hold the device secret. Lock for the longest delay; with the wipe
        // on, leave one attempt before it; never erase by itself.
        let hm = self.header_mut()?;
        hm.failed = match hm.policy.wipe_after {
            Some(n) => n.saturating_sub(1),
            None => FREE_ATTEMPTS + 1,
        };
        let base = ctx.now_ms.max(hm.last_seen_ms);
        hm.last_failed_ms = ctx.now_ms;
        hm.last_seen_ms = base;
        hm.not_before_ms = base.saturating_add(HOSTILE_DELAY_MS);
        hm.not_before_mono = ctx.mono_ms.map(|m| (ctx.boot_session_id.clone(), m.saturating_add(HOSTILE_DELAY_MS)));
        self.sign_counters()?;
        self.write_header()?;
        Err(StoreError::Tampered(format!(
            "the lock counters were changed outside the app: the next attempt is allowed in {} h",
            HOSTILE_DELAY_MS / 3_600_000
        )))
    }

    // ---- the lock ------------------------------------------------------------------------------------------------------

    /// Lock: the data key and every key made from it are overwritten with zeros in memory (records changed since the
    /// last flush are flushed first, so the header's digest matches them). The cached unlock (if the window allows
    /// one) stays for [`Store::resume`]; [`Store::lock_hard`] removes it too.
    pub fn lock(&mut self) {
        if self.dirty && self.keys.live {
            let _ = self.flush();
        }
        self.keys.zero();
    }

    /// Lock and forget the cached unlock (its session secret too): the passcode is needed next time whatever the window.
    pub fn lock_hard(&mut self) -> Result<()> {
        self.lock();
        let name = self.header()?.session_name();
        self.sessions.remove(&name)?;
        if self.header()?.session.is_some() {
            self.header_mut()?.session = None;
            self.write_header()?;
        }
        Ok(())
    }

    /// Unlock with the passcode (the device secret answering at once).
    pub fn unlock(&mut self, passcode: &Passcode, secret: &dyn DeviceSecret, ctx: &Context) -> Result<()> {
        self.prime(secret, ctx)?;
        let p = self.begin_unlock(passcode, ctx)?;
        let mixed = secret.mix(&p.challenge)?;
        self.finish_unlock(p, &mixed, Some(secret), ctx)
    }

    /// The first half of [`Store::unlock`]: refuses at once while a delay runs (nothing counted). Needs the counter
    /// key ([`Store::prime`] / [`Store::set_counter_key`]): a wrong passcode is counted under the device-secret MAC.
    pub fn begin_unlock(&mut self, passcode: &Passcode, ctx: &Context) -> Result<PendingUnlock> {
        if self.keys.live && self.dirty {
            // unlocked already (a passcode change checks the old one): the header must describe the records as they are
            self.write_header()?;
        }
        self.check_counters(ctx)?;
        self.rearm_after_reboot(ctx)?;
        let h = self.header()?;
        let wait = retry_in(h, ctx);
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

    /// A delay was pending on the monotonic clock of an earlier boot, and the wall clock says it is over: the wall
    /// clock may have been moved. The full delay is armed again on this boot's monotonic clock, once.
    fn rearm_after_reboot(&mut self, ctx: &Context) -> Result<()> {
        let h = self.header()?;
        let Some((boot, _)) = &h.not_before_mono else { return Ok(()) };
        if *boot == ctx.boot_session_id || h.failed <= FREE_ATTEMPTS || ctx.mono_ms.is_none() {
            return Ok(());
        }
        if h.not_before_ms <= ctx.now_ms.max(h.last_seen_ms) {
            let delay = retry_delay_ms(h.failed);
            let hm = self.header_mut()?;
            let base = ctx.now_ms.max(hm.last_seen_ms);
            hm.last_seen_ms = base;
            hm.not_before_ms = base.saturating_add(delay);
            hm.not_before_mono = ctx.mono_ms.map(|m| (ctx.boot_session_id.clone(), m.saturating_add(delay)));
            self.sign_counters()?;
            self.write_header()?;
        } else {
            // the delay still runs on the wall clock: measure the rest on this boot's monotonic clock from now
            let hm = self.header_mut()?;
            let rest = hm.not_before_ms.saturating_sub(ctx.now_ms.max(hm.last_seen_ms));
            hm.not_before_mono = ctx.mono_ms.map(|m| (ctx.boot_session_id.clone(), m.saturating_add(rest)));
            self.sign_counters()?;
            self.write_header()?;
        }
        Ok(())
    }

    /// The second half: the device secret's answer to [`PendingUnlock::challenge`]. `session_secret`: the device
    /// secret again for a cached unlock and the generation floor (`None` where it answers only asynchronously: then a
    /// window other than "every open" is written by [`Store::cache_unlock`] after this, with the answer to
    /// [`Store::session_challenge`]). A v1 store is upgraded to v2 here.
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
        self.verify_integrity(&h)?;
        let digest = records_digest(&self.backend)?;
        let mac_key = Zeroizing::new(*self.keys.mac()?);
        let name = h.session_name();
        let hm = self.header_mut()?;
        if hm.version < 2 {
            // the upgrade: the record set gets its digest and a first generation, the counters their MAC
            hm.version = STORE_VERSION;
            hm.generation = 1;
            hm.records_digest = digest;
        }
        hm.failed = 0;
        hm.last_failed_ms = 0;
        hm.not_before_ms = 0;
        hm.not_before_mono = None;
        hm.last_seen_ms = hm.last_seen_ms.max(ctx.now_ms);
        hm.session = None;
        hm.mac = hmac32(&mac_key[..], &[&hm.settings_bytes()]);
        self.sign_counters()?;
        self.sessions.remove(&name)?;
        self.dirty = false;
        if let Some(s) = session_secret {
            self.start_session(s, ctx)?;
            s.set_floor(self.header()?.generation)?;
        }
        self.write_header()
    }

    /// With the keys live: the settings against the data-key MAC, and (v2) the records against their digest.
    fn verify_integrity(&mut self, h: &Header) -> Result<()> {
        if hmac32(self.keys.mac()?, &[&h.settings_bytes()]) != h.mac {
            self.keys.zero();
            return Err(StoreError::Tampered("the settings do not match their MAC".into()));
        }
        if h.version >= 2 && records_digest(&self.backend)? != h.records_digest {
            self.keys.zero();
            return Err(StoreError::Tampered("a record was changed, removed or put back outside the app".into()));
        }
        Ok(())
    }

    fn wrong<T>(&mut self, ctx: &Context) -> Result<T> {
        let h = self.header_mut()?;
        h.failed = h.failed.saturating_add(1);
        let delay = retry_delay_ms(h.failed);
        let base = ctx.now_ms.max(h.last_seen_ms);
        h.last_failed_ms = ctx.now_ms;
        h.last_seen_ms = base;
        h.not_before_ms = base.saturating_add(delay);
        h.not_before_mono = ctx.mono_ms.map(|m| (ctx.boot_session_id.clone(), m.saturating_add(delay)));
        let (failed, wipe_after) = (h.failed, h.policy.wipe_after);
        if let Some(n) = wipe_after {
            if failed >= n {
                self.wipe()?;
                return Err(StoreError::Wiped);
            }
        }
        self.sign_counters()?;
        self.write_header()?;
        Err(StoreError::WrongPasscode { failed, retry_in_ms: delay, wipe_in: wipe_after.map(|n| n - failed) })
    }

    /// The challenge for the device secret to cache an unlock for this boot (asynchronous platforms; the synchronous
    /// path does this inside [`Store::unlock`]). Answers the salt to hand back to [`Store::cache_unlock`].
    pub fn session_challenge(&self, ctx: &Context) -> Result<([u8; 16], [u8; 32])> {
        let salt: [u8; 16] = random_array()?;
        Ok((salt, session_challenge_of(&salt, &ctx.boot_session_id)))
    }

    /// Write the cached unlock for this boot and window (unlocked; nothing for "every open"): the data key sealed
    /// under the device secret's answer AND a fresh random session secret, which goes to the [`SessionKeyStore`] --
    /// never into the store file.
    pub fn cache_unlock(&mut self, salt: [u8; 16], mixed: &[u8; 32], ctx: &Context) -> Result<()> {
        let window = self.header()?.policy.window;
        if window == UnlockWindow::EveryOpen {
            return Ok(());
        }
        let data = Zeroizing::new(*self.keys.data()?);
        let until = ctx.now_ms.saturating_add(window.length_ms());
        let session_secret = Zeroizing::new(random_array::<32>()?);
        let name = self.header()?.session_name();
        self.sessions.put(&name, &session_secret, window.length_ms())?;
        let key = session_key(&salt, &ctx.boot_session_id, mixed, &session_secret);
        let wrapped = seal(&key, &session_aad(&ctx.boot_session_id, ctx.now_ms, until), &data[..])?;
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
    /// of another boot session is refused and deleted ([`StoreError::RestartNeedsPasscode`]); without the session
    /// secret (another machine, a hard lock, a session store that forgot) it is [`StoreError::NoSession`].
    pub fn resume(&mut self, secret: &dyn DeviceSecret, ctx: &Context) -> Result<()> {
        self.prime(secret, ctx)?;
        let ch = self.resume_challenge(ctx)?;
        let mixed = secret.mix(&ch)?;
        self.finish_resume(&mixed, ctx)
    }

    /// The device secret's challenge for [`Store::finish_resume`] (asynchronous platforms), after the counter, boot
    /// and window checks.
    pub fn resume_challenge(&mut self, ctx: &Context) -> Result<[u8; 32]> {
        if self.keys.live && self.dirty {
            self.write_header()?;
        }
        self.check_counters(ctx)?;
        let h = self.header()?;
        let Some(s) = h.session.clone() else { return Err(StoreError::NoSession) };
        if h.policy.window == UnlockWindow::EveryOpen {
            self.drop_session()?;
            return Err(StoreError::NoSession);
        }
        if s.boot != ctx.boot_session_id {
            self.drop_session()?;
            return Err(StoreError::RestartNeedsPasscode);
        }
        if ctx.now_ms > s.until || ctx.now_ms + 60_000 < s.at {
            self.drop_session()?;
            return Err(StoreError::WindowExpired);
        }
        Ok(session_challenge_of(&s.salt, &ctx.boot_session_id))
    }

    fn drop_session(&mut self) -> Result<()> {
        let name = self.header()?.session_name();
        let _ = self.sessions.remove(&name);
        self.header_mut()?.session = None;
        self.write_header()
    }

    pub fn finish_resume(&mut self, mixed: &[u8; 32], ctx: &Context) -> Result<()> {
        let h = self.header()?.clone();
        let s = h.session.clone().ok_or(StoreError::NoSession)?;
        let Some(session_secret) = self.sessions.get(&h.session_name())? else {
            self.drop_session()?;
            return Err(StoreError::NoSession);
        };
        // the boot id the platform gives NOW goes into the key: a header edited to another boot id opens nothing
        let key = session_key(&s.salt, &ctx.boot_session_id, mixed, &session_secret);
        let Some(data) = open(&key, &session_aad(&ctx.boot_session_id, s.at, s.until), &s.wrapped) else {
            self.drop_session()?;
            return Err(StoreError::NoSession);
        };
        let data: Zeroizing<[u8; 32]> = Zeroizing::new(data[..].try_into().map_err(|_| StoreError::Corrupt("data key".into()))?);
        self.keys.set(&data);
        self.verify_integrity(&h)?;
        self.dirty = false;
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
        self.flush()?;
        let data = Zeroizing::new(*self.keys.data()?);
        let wrap = wrap_key(&p.salt, &p.stretched, mixed);
        let wrapped = seal(&wrap, &wrap_aad(p.kind), &data[..])?;
        let mac_key = Zeroizing::new(*self.keys.mac()?);
        let old_name = self.header()?.session_name();
        let _ = self.sessions.remove(&old_name);
        let h = self.header_mut()?;
        h.kind = p.kind;
        h.kdf = p.kdf;
        h.salt = p.salt;
        h.wrapped = wrapped;
        h.session = None;
        h.mac = hmac32(&mac_key[..], &[&h.settings_bytes()]);
        self.sign_counters()?;
        self.write_header()
    }

    /// Change the window and the wipe setting (unlocked). The cached unlock goes; the next unlock writes a new one.
    pub fn set_policy(&mut self, policy: LockPolicy) -> Result<()> {
        check_policy(&policy)?;
        self.flush()?;
        let mac_key = Zeroizing::new(*self.keys.mac()?);
        let name = self.header()?.session_name();
        let _ = self.sessions.remove(&name);
        let h = self.header_mut()?;
        h.policy = policy;
        h.session = None;
        h.mac = hmac32(&mac_key[..], &[&h.settings_bytes()]);
        self.sign_counters()?;
        self.write_header()
    }

    /// Erase everything: every record and the header. The store answers [`StoreError::Wiped`] from now on.
    pub fn wipe(&mut self) -> Result<()> {
        self.keys.zero();
        if let Ok(h) = self.header() {
            let _ = self.sessions.remove(&h.session_name());
        }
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
            if !self.keys.live {
                return Err(StoreError::Locked);
            }
            return self.write_header();
        }
        self.backend.flush()
    }

    /// [`Store::flush`], then the device's generation floor raised to the generation written
    /// ([`DeviceSecret::set_floor`]).
    pub fn flush_with(&mut self, secret: &dyn DeviceSecret) -> Result<()> {
        self.flush()?;
        secret.set_floor(self.header()?.generation)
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

/// The wait before the next attempt: on the monotonic clock when the delay was armed on this boot's and the platform
/// gives a reading (nobody can set that clock); otherwise on the wall clock, from max(now, the latest time seen).
fn retry_in(h: &Header, ctx: &Context) -> u64 {
    match (&h.not_before_mono, ctx.mono_ms) {
        (Some((boot, nb)), Some(m)) if *boot == ctx.boot_session_id => nb.saturating_sub(m),
        _ => h.not_before_ms.saturating_sub(ctx.now_ms.max(h.last_seen_ms)),
    }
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

/// The cached unlock's key: the device secret's answer AND the session secret from the platform's volatile place.
fn session_key(salt: &[u8; 16], boot: &str, mixed: &[u8; 32], session_secret: &[u8; 32]) -> Zeroizing<[u8; 32]> {
    let mut info = b"hearth-chat-store v2 session ".to_vec();
    info.extend_from_slice(boot.as_bytes());
    let mut ikm = Zeroizing::new([0u8; 64]);
    ikm[..32].copy_from_slice(mixed);
    ikm[32..].copy_from_slice(session_secret);
    hkdf32(salt, &ikm[..], &info)
}

fn session_aad(boot: &str, at: u64, until: u64) -> Vec<u8> {
    let mut a = b"hearth-chat-store v1 session".to_vec();
    a.extend_from_slice(&(boot.len() as u64).to_be_bytes());
    a.extend_from_slice(boot.as_bytes());
    a.extend_from_slice(&at.to_be_bytes());
    a.extend_from_slice(&until.to_be_bytes());
    a
}

#[cfg(test)]
mod tests {
    use super::*;

    const KDF: KdfParams = KdfParams::MIN;

    fn ctx(now: u64, boot: &str) -> Context {
        Context::new(now, boot)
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
        a.flush().unwrap();
        // another process opens the same bytes, unlocks, writes
        let mut b = Store::open(a.backend().clone()).unwrap();
        b.unlock(&pin("402917"), &secret, &ctx(2, "b")).unwrap();
        b.put("m", b"k", b"two").unwrap();
        b.flush().unwrap();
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
