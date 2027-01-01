//! The device's state on disk, per profile:
//!
//! ```text
//! ${XDG_DATA_HOME:-~/.local/share}/hearth-chat/<base_domain>/<account>/     0700
//!     store          hearth-chat-store: every record encrypted (MLS state, identity key, trust store, messages, cursor)  0600
//!     device.secret  the device-bound secret (32 random bytes) mixed into the store's key                                0600
//!     lock           the advisory lock one process at a time holds while it changes the store                             0600
//!     lock.stamp     written by `hearth-chat lock`: a running `serve` locks itself when it sees a newer one               0600
//! ```
//!
//! The cached unlock of a daily / weekly window needs a session secret that is in none of these files: it lives in the
//! kernel's user keyring (`keyring.rs`) and dies with the boot. `device.secret` is only as private as the home
//! directory: a copy of the directory is stopped by the passcode alone, guessed offline -- use a passphrase here.
//!
//! **One writer at a time.** Every change runs under `flock(lock)`; a long-running process (`serve`, `read --follow`)
//! holds it only while it works, and reads the store again first when another process wrote it since
//! (`Store::reload`, the keys kept). A long poll only wakes it: it then fetches from its cursor under the lock, so two
//! processes never take the same post twice.
//!
//! **What is kept, inside the store:** `state/device` (the core's Device), `state/meta` (address, device id, cursor),
//! `conv/<group id>` (count, read up to, last activity), `msg:<group id>/<n>` (one record per message or notice:
//! who, when, the text), so `ls`, `read` and the unread counts need no server.

use std::fs::File;
use std::os::fd::AsRawFd;
use std::path::{Path, PathBuf};

use crate::keyring::KernelKeyring;
use hearth_chat_core::Device;
use hearth_chat_store::{Context, FileBackend, FileDeviceSecret, KdfParams, LockPolicy, Passcode, Store, StoreError};
use serde_json::{json, Value};

pub type Res<T> = Result<T, String>;

pub fn now_ms() -> u64 {
    std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map(|d| d.as_millis() as u64).unwrap_or(0)
}

/// This boot's id: the kernel's (changes at every restart: the restart rule binds a cached unlock to it).
pub fn boot_id() -> String {
    #[cfg(feature = "test-hooks")]
    if let Ok(p) = std::env::var("HEARTH_CHAT_TEST_BOOT_ID_FILE") {
        if let Ok(s) = std::fs::read_to_string(p) {
            return s.trim().to_string();
        }
    }
    std::fs::read_to_string("/proc/sys/kernel/random/boot_id").map(|s| s.trim().to_string()).unwrap_or_else(|_| "unknown".into())
}

/// The time since boot (CLOCK_BOOTTIME: counts suspended time too, and nobody can set it): the store measures the delays
/// between passcode attempts on it, so a wall clock moved forward does not end one.
pub fn mono_ms() -> Option<u64> {
    let mut ts = libc::timespec { tv_sec: 0, tv_nsec: 0 };
    // SAFETY: clock_gettime writes the timespec we own
    if unsafe { libc::clock_gettime(libc::CLOCK_BOOTTIME, &mut ts) } != 0 {
        return None;
    }
    Some(ts.tv_sec as u64 * 1000 + ts.tv_nsec as u64 / 1_000_000)
}

pub fn context() -> Context {
    Context { now_ms: now_ms(), boot_session_id: boot_id(), mono_ms: mono_ms() }
}

/// The profile's directory, made 0700 (each level hearth-chat makes).
pub fn profile_dir(data_dir: Option<&Path>, realm: &str, account: &str) -> Res<PathBuf> {
    for (what, v) in [("realm", realm), ("account", account)] {
        if v.is_empty() || v.contains('/') || v.starts_with('.') || v.chars().any(|c| c.is_control() || c.is_whitespace()) {
            return Err(format!("{what} {v:?} cannot name a directory"));
        }
    }
    if let Some(d) = data_dir {
        return Ok(d.to_path_buf());
    }
    let base = match std::env::var_os("XDG_DATA_HOME").filter(|v| !v.is_empty()) {
        Some(x) => PathBuf::from(x),
        None => PathBuf::from(std::env::var_os("HOME").ok_or("HOME is not set")?).join(".local/share"),
    };
    Ok(base.join("hearth-chat").join(realm).join(account))
}

pub fn make_private_dir(dir: &Path) -> Res<()> {
    use std::os::unix::fs::PermissionsExt;
    std::fs::create_dir_all(dir).map_err(|e| format!("{}: {e}", dir.display()))?;
    // the profile directory and the two levels above it that are hearth-chat's own
    let mut d = dir.to_path_buf();
    for _ in 0..3 {
        if d.file_name().is_none() {
            break;
        }
        let _ = std::fs::set_permissions(&d, std::fs::Permissions::from_mode(0o700));
        if d.file_name().map(|n| n == "hearth-chat").unwrap_or(false) || !d.pop() {
            break;
        }
    }
    Ok(())
}

pub fn write_private(p: &Path, data: &[u8]) -> Res<()> {
    use std::io::Write;
    use std::os::unix::fs::OpenOptionsExt;
    let mut f = std::fs::OpenOptions::new()
        .write(true)
        .create(true)
        .truncate(true)
        .mode(0o600)
        .open(p)
        .map_err(|e| format!("{}: {e}", p.display()))?;
    f.write_all(data).map_err(|e| e.to_string())
}

/// The advisory lock of one profile.
pub struct DirLock {
    f: File,
}

impl DirLock {
    pub fn open(dir: &Path) -> Res<Self> {
        use std::os::unix::fs::OpenOptionsExt;
        let p = dir.join("lock");
        let f = std::fs::OpenOptions::new()
            .read(true)
            .write(true)
            .create(true)
            .truncate(false)
            .mode(0o600)
            .open(&p)
            .map_err(|e| format!("{}: {e}", p.display()))?;
        Ok(DirLock { f })
    }
    /// Wait up to two minutes for the lock (another hearth-chat of this profile is busy).
    pub fn acquire(&self) -> Res<LockGuard<'_>> {
        let fd = self.f.as_raw_fd();
        for i in 0..1200 {
            // SAFETY: flock on our own descriptor
            if unsafe { libc::flock(fd, libc::LOCK_EX | libc::LOCK_NB) } == 0 {
                return Ok(LockGuard { lock: self });
            }
            if i == 20 {
                eprintln!("hearth-chat: waiting for another hearth-chat of this profile to finish");
            }
            std::thread::sleep(std::time::Duration::from_millis(100));
        }
        Err("another hearth-chat of this profile kept the store busy for two minutes".into())
    }
}

pub struct LockGuard<'a> {
    lock: &'a DirLock,
}
impl Drop for LockGuard<'_> {
    fn drop(&mut self) {
        // SAFETY: as above
        unsafe { libc::flock(self.lock.f.as_raw_fd(), libc::LOCK_UN) };
    }
}

const NS: &str = "state";

/// The store's identity on disk (another writer changes it).
fn stamp(p: &Path) -> Option<(i64, i64, u64)> {
    use std::os::unix::fs::MetadataExt;
    std::fs::metadata(p).ok().map(|m| (m.mtime(), m.mtime_nsec(), m.ino()))
}

pub struct State {
    pub dir: PathBuf,
    pub store: Store<FileBackend>,
    pub device: Option<Device>,
    pub address: String,
    pub cursor: String,
    pub kp_checked_ms: u64,
    seen: Option<(i64, i64, u64)>,
    unlocked_at: u64,
}

pub fn store_path(dir: &Path) -> PathBuf {
    dir.join("store")
}

/// The file beside the store that records the realm's reset epoch at setup (plain text, readable while locked).
pub const EPOCH_FILE: &str = "reset_epoch";

pub fn write_epoch(dir: &Path, epoch: u64) -> Res<()> {
    write_private(&dir.join(EPOCH_FILE), format!("{epoch}\n").as_bytes())
}

/// The recorded epoch; None when there is none (a store of the alpha).
pub fn read_epoch(dir: &Path) -> Option<u64> {
    std::fs::read_to_string(dir.join(EPOCH_FILE)).ok()?.trim().parse().ok()
}

pub fn exists(dir: &Path) -> Res<bool> {
    let b = FileBackend::open(&store_path(dir)).map_err(|e| e.to_string())?;
    Store::exists(&b).map_err(|e| e.to_string())
}

pub fn secret(dir: &Path) -> Res<FileDeviceSecret> {
    let p = dir.join("device.secret");
    if p.exists() {
        crate::tty::private_file(&p)?;
    }
    FileDeviceSecret::open_or_create(&p).map_err(|e| e.to_string())
}

impl State {
    /// A new store for a new device (first use: the passcode is set here).
    pub fn create(dir: &Path, passcode: &Passcode, kdf: KdfParams, policy: LockPolicy, device: Device, address: String) -> Res<Self> {
        let sec = secret(dir)?;
        let store = Store::create_with(
            FileBackend::open(&store_path(dir)).map_err(|e| e.to_string())?,
            passcode,
            &sec,
            kdf,
            policy,
            &context(),
            Box::new(KernelKeyring::new()),
        )
        .map_err(|e| e.to_string())?;
        let mut st = State {
            dir: dir.to_path_buf(),
            store,
            device: Some(device),
            address,
            cursor: String::new(),
            kp_checked_ms: now_ms(),
            seen: None,
            unlocked_at: now_ms(),
        };
        st.save()?;
        Ok(st)
    }

    /// The store, opened locked.
    pub fn open_locked(dir: &Path) -> Res<Self> {
        let backend = FileBackend::open(&store_path(dir)).map_err(|e| e.to_string())?;
        if !Store::exists(&backend).map_err(|e| e.to_string())? {
            return Err("this terminal is no chat device yet: hearth-cli chat setup".into());
        }
        let mut store = Store::open(backend).map_err(|e| e.to_string())?;
        // the cached unlock's session secret lives in the kernel's user keyring, never in a file
        store.set_session_keys(Box::new(KernelKeyring::new()));
        Ok(State {
            dir: dir.to_path_buf(),
            store,
            device: None,
            address: String::new(),
            cursor: String::new(),
            kp_checked_ms: 0,
            seen: stamp(&store_path(dir)),
            unlocked_at: 0,
        })
    }

    /// Unlock with the passcode (the store's own delays and wipe apply).
    pub fn unlock(&mut self, passcode: &Passcode) -> Result<(), StoreError> {
        let sec = secret(&self.dir).map_err(StoreError::DeviceSecret)?;
        self.store.unlock(passcode, &sec, &context())?;
        self.unlocked_at = now_ms();
        Ok(())
    }

    /// Reopen within the unlock window without the passcode (never after a restart).
    pub fn resume(&mut self) -> Result<(), StoreError> {
        let sec = secret(&self.dir).map_err(StoreError::DeviceSecret)?;
        self.store.resume(&sec, &context())?;
        self.unlocked_at = now_ms();
        Ok(())
    }

    /// After an unlock: the device and the meta out of the store.
    pub fn load(&mut self) -> Res<()> {
        let e = |e: StoreError| e.to_string();
        let dev = self.store.get(NS, b"device").map_err(e)?.ok_or("the store has no device")?;
        self.device = Some(Device::restore(&dev).map_err(|e| e.to_string())?);
        let meta: Value =
            serde_json::from_slice(&self.store.get(NS, b"meta").map_err(e)?.ok_or("the store has no meta")?).map_err(|e| e.to_string())?;
        self.address = meta["address"].as_str().unwrap_or("").into();
        self.cursor = meta["cursor"].as_str().unwrap_or("").into();
        self.kp_checked_ms = meta["kp_checked_ms"].as_u64().unwrap_or(0);
        Ok(())
    }

    pub fn is_locked(&self) -> bool {
        self.store.is_locked() || self.device.is_none()
    }

    /// Lock in memory: the store's keys zeroed and the MLS state dropped.
    pub fn lock_memory(&mut self) {
        self.store.lock();
        self.device = None;
    }

    /// `hearth-chat lock` ran since this process unlocked (it writes lock.stamp).
    pub fn lock_requested(&self) -> bool {
        std::fs::read_to_string(self.dir.join("lock.stamp"))
            .ok()
            .and_then(|s| s.trim().parse::<u64>().ok())
            .map(|t| t > self.unlocked_at)
            .unwrap_or(false)
    }

    /// Under the profile's lock: read the store again if another process wrote it since.
    pub fn refresh(&mut self) -> Res<()> {
        let now = stamp(&store_path(&self.dir));
        if now == self.seen || self.store.is_locked() {
            return Ok(());
        }
        let backend = FileBackend::open(&store_path(&self.dir)).map_err(|e| e.to_string())?;
        self.store.reload(backend).map_err(|e| e.to_string())?;
        self.load()?;
        self.seen = now;
        Ok(())
    }

    pub fn dev(&self) -> Res<&Device> {
        self.device.as_ref().ok_or_else(|| "the chat store is locked".to_string())
    }
    pub fn dev_mut(&mut self) -> Res<&mut Device> {
        self.device.as_mut().ok_or_else(|| "the chat store is locked".to_string())
    }
    pub fn device_id(&self) -> Res<String> {
        Ok(self.dev()?.device_id().to_string())
    }

    pub fn save(&mut self) -> Res<()> {
        let e = |e: StoreError| e.to_string();
        let dev = self.dev()?.save();
        let id = self.device_id()?;
        self.store.put(NS, b"device", &dev).map_err(e)?;
        let meta =
            json!({"address": self.address, "device_id": id, "cursor": self.cursor, "kp_checked_ms": self.kp_checked_ms}).to_string();
        self.store.put(NS, b"meta", meta.as_bytes()).map_err(e)?;
        self.store.flush().map_err(e)?;
        self.seen = stamp(&store_path(&self.dir));
        Ok(())
    }

    /// Flush the header-only changes (a lock-settings change, a hard lock) and note the file's new stamp.
    pub fn flushed(&mut self) {
        self.seen = stamp(&store_path(&self.dir));
    }

    // ---- the conversations' records ---------------------------------------------------------------------------------

    pub fn conv(&self, gid: &str) -> Res<Value> {
        Ok(match self.store.get("conv", gid.as_bytes()).map_err(|e| e.to_string())? {
            Some(b) => serde_json::from_slice(&b).unwrap_or(json!({})),
            None => json!({"n": 0, "read": 0, "last_ms": 0}),
        })
    }
    pub fn put_conv(&mut self, gid: &str, v: &Value) -> Res<()> {
        self.store.put("conv", gid.as_bytes(), v.to_string().as_bytes()).map_err(|e| e.to_string())
    }

    /// Keep one record of a conversation (a message or a notice); answers its number there (1, 2, ...).
    pub fn record(&mut self, gid: &str, mut rec: Value, unread: bool) -> Res<u64> {
        let mut c = self.conv(gid)?;
        let n = c["n"].as_u64().unwrap_or(0) + 1;
        rec["n"] = json!(n);
        self.store.put(&format!("msg:{gid}"), &n.to_be_bytes(), rec.to_string().as_bytes()).map_err(|e| e.to_string())?;
        c["n"] = json!(n);
        c["last_ms"] = json!(now_ms());
        if !unread {
            c["read"] = json!(n);
        }
        self.put_conv(gid, &c)?;
        Ok(n)
    }

    /// The records of a conversation numbered after `since`, oldest first.
    pub fn records(&self, gid: &str, since: u64) -> Res<Vec<Value>> {
        let mut out: Vec<(u64, Value)> = self
            .store
            .list(&format!("msg:{gid}"))
            .map_err(|e| e.to_string())?
            .into_iter()
            .filter_map(|(k, v)| {
                let n = u64::from_be_bytes(k.as_slice().try_into().ok()?);
                (n > since).then(|| (n, serde_json::from_slice(&v).unwrap_or(Value::Null)))
            })
            .collect();
        out.sort_by_key(|(n, _)| *n);
        Ok(out.into_iter().map(|(_, v)| v).collect())
    }

    pub fn mark_read(&mut self, gid: &str, upto: u64) -> Res<()> {
        let mut c = self.conv(gid)?;
        if c["read"].as_u64().unwrap_or(0) < upto {
            c["read"] = json!(upto);
            self.put_conv(gid, &c)?;
        }
        Ok(())
    }

    /// Forget a conversation's records (declined, blocked).
    pub fn forget_records(&mut self, gid: &str) -> Res<()> {
        let ns = format!("msg:{gid}");
        let keys: Vec<Vec<u8>> = self.store.list(&ns).map_err(|e| e.to_string())?.into_keys().collect();
        for k in keys {
            self.store.delete(&ns, &k).map_err(|e| e.to_string())?;
        }
        self.store.delete("conv", gid.as_bytes()).map_err(|e| e.to_string())
    }
}
