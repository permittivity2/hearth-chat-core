//! The device's state on disk, per profile:
//!
//! ```text
//! ${XDG_DATA_HOME:-~/.local/share}/hearth-chat/<base_domain>/<account>/     0700
//!     store          hearth-chat-store v3: every record encrypted (MLS state, identity key, trust store, messages, cursor)  0600
//!     device.key     the device key, ONLY on a machine without a keyring (else it is in the OS keyring)                    0600
//!     reset_epoch    the realm's reset epoch at setup (plain text)                                                          0600
//!     lock           the advisory lock one process at a time holds while it changes the store                               0600
//! ```
//!
//! The store is locked by the **device key** (`keyring.rs`): nothing is typed, there is no lock state, no unlock window
//! and no wrong-try counter. Holding the key opens the store. With the key in a file, a copy of the directory is not
//! stopped by anything (the key sits beside the store): the file fallback protects against little beyond permissions.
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

use hearth_chat_core::Device;
use hearth_chat_store::{DeviceKey, FileBackend, Store, StoreError, StoreFormat};
use serde_json::{json, Value};

pub type Res<T> = Result<T, String>;

pub fn now_ms() -> u64 {
    std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map(|d| d.as_millis() as u64).unwrap_or(0)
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
}

pub fn store_path(dir: &Path) -> PathBuf {
    dir.join(hearth_chat_store::STORE_FILE)
}

/// The file beside the store that records the realm's reset epoch at setup (plain text).
pub const EPOCH_FILE: &str = "reset_epoch";

pub fn write_epoch(dir: &Path, epoch: u64) -> Res<()> {
    write_private(&dir.join(EPOCH_FILE), format!("{epoch}\n").as_bytes())
}

/// The recorded epoch; None when there is none (a store of the alpha).
pub fn read_epoch(dir: &Path) -> Option<u64> {
    std::fs::read_to_string(dir.join(EPOCH_FILE)).ok()?.trim().parse().ok()
}

/// What the profile directory holds (the header's version only; nothing is decrypted).
pub fn format(dir: &Path) -> Res<StoreFormat> {
    hearth_chat_store::store_format_in_dir(dir).map_err(|e| e.to_string())
}

/// A store of any format is here.
pub fn exists(dir: &Path) -> Res<bool> {
    Ok(format(dir)? != StoreFormat::Absent)
}

impl State {
    /// A new store for a new device, locked by `key`.
    pub fn create(dir: &Path, key: &DeviceKey, device: Device, address: String) -> Res<Self> {
        let store = hearth_chat_store::create_store_with_device_key(dir, key.as_bytes()).map_err(|e| e.to_string())?;
        let mut st = State {
            dir: dir.to_path_buf(),
            store,
            device: Some(device),
            address,
            cursor: String::new(),
            kp_checked_ms: now_ms(),
            seen: None,
        };
        st.save()?;
        Ok(st)
    }

    /// Open the store with the device key and read the device and the meta out of it.
    pub fn open(dir: &Path, key: &DeviceKey) -> Result<Self, StoreError> {
        let store = hearth_chat_store::open_store_with_device_key(dir, key.as_bytes())?;
        let mut st = State {
            dir: dir.to_path_buf(),
            store,
            device: None,
            address: String::new(),
            cursor: String::new(),
            kp_checked_ms: 0,
            seen: stamp(&store_path(dir)),
        };
        st.load().map_err(StoreError::Corrupt)?;
        Ok(st)
    }

    /// The device and the meta out of the store.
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

    /// Under the profile's lock: read the store again if another process wrote it since.
    pub fn refresh(&mut self) -> Res<()> {
        let now = stamp(&store_path(&self.dir));
        if now == self.seen {
            return Ok(());
        }
        let backend = FileBackend::open(&store_path(&self.dir)).map_err(|e| e.to_string())?;
        self.store.reload(backend).map_err(|e| e.to_string())?;
        self.load()?;
        self.seen = now;
        Ok(())
    }

    pub fn dev(&self) -> Res<&Device> {
        self.device.as_ref().ok_or_else(|| "the chat store is not open".to_string())
    }
    pub fn dev_mut(&mut self) -> Res<&mut Device> {
        self.device.as_mut().ok_or_else(|| "the chat store is not open".to_string())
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
