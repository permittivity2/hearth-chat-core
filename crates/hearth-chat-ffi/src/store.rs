//! [`ChatStore`]: the encrypted store in one file in the app's private directory (`hearth_chat_store::FileBackend`:
//! written whole to a temporary file of mode 0600, synced, renamed over the old one, the directory synced), the native
//! twin of hearth-chat-wasm's `ChatStore`.
//!
//! **Format v3 (0.3.0): a device key, nothing typed.** The store is locked by a 32-byte **device key** the app keeps in
//! its secure hardware (Android Keystore wrapping, iOS Keychain): [`generate_device_key`] makes a fresh one, the app
//! stores it, and hands it back at every open ([`ChatStore::create_with_device_key`] the first time,
//! [`ChatStore::open_with_device_key`] afterwards). Holding the key opens the store: there is no passcode, no unlock
//! window, no wrong-try counter and no lock state. The phone app's Entry Code is the app's own gate.

use std::path::PathBuf;
use std::sync::{Arc, Mutex};

use hearth_chat_store::{search, FileBackend, Store, StoreFormat};
use zeroize::Zeroize;

use crate::{guard, lock, ChatClient, ChatError, Res};

/// What a path holds (see [`ChatStore::format`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq, uniffi::Enum)]
pub enum StoreKind {
    /// No store: first use.
    Absent,
    /// A store of this version: open it with the device key.
    Current,
    /// A store of the words-locked alpha (0.1.x / 0.2.0): [`wipe_local_chat_store`] it and set chat up again.
    Old,
}

#[derive(Default)]
struct State {
    store: Option<Store<FileBackend>>,
}

/// The encrypted store of one account's chat on this device. Thread-safe; every call blocks.
#[derive(uniffi::Object)]
pub struct ChatStore {
    path: PathBuf,
    kind: Mutex<StoreKind>,
    state: Mutex<State>,
}

impl ChatStore {
    fn with<T>(&self, f: impl FnOnce(&mut State) -> Res<T>) -> Res<T> {
        guard(|| {
            let mut st = lock(&self.state)?;
            let r = f(&mut st);
            if matches!(r, Err(ChatError::Wiped)) {
                // the store erased itself: start again from nothing, as a new install
                st.store = None;
                *lock(&self.kind)? = StoreKind::Absent;
            }
            r
        })
    }
    fn s(st: &mut State) -> Res<&mut Store<FileBackend>> {
        st.store.as_mut().ok_or(ChatError::StoreMissing)
    }
}

/// A fresh random device key (32 bytes from the operating system's CSPRNG). The app keeps it in its secure hardware
/// (Android: a Keystore key wraps it; iOS: a Keychain item `...ThisDeviceOnly`) and passes it to
/// [`ChatStore::create_with_device_key`] / [`ChatStore::open_with_device_key`]. Never logged, never sent anywhere.
#[uniffi::export]
pub fn generate_device_key() -> Res<Vec<u8>> {
    guard(|| Ok(hearth_chat_store::generate_device_key()?.as_bytes().to_vec()))
}

#[uniffi::export]
impl ChatStore {
    /// Point at the store file at `path` (a file in the app's private directory: Android `context.noBackupFilesDir`,
    /// iOS Application Support with `isExcludedFromBackup`; the directory must exist). Nothing is decrypted yet:
    /// [`ChatStore::format`] says what is there; then `create_with_device_key` or `open_with_device_key`.
    #[uniffi::constructor]
    pub fn open(path: String) -> Res<Arc<Self>> {
        guard(|| {
            let path = PathBuf::from(path);
            let kind = kind_of(&FileBackend::open(&path)?)?;
            Ok(Arc::new(ChatStore { path, kind: Mutex::new(kind), state: Mutex::new(State::default()) }))
        })
    }

    /// What the file holds: nothing, a store of this version, or an old (alpha, words-locked) one to wipe.
    pub fn format(&self) -> Res<StoreKind> {
        guard(|| {
            if lock(&self.state)?.store.is_some() {
                return Ok(StoreKind::Current);
            }
            let k = kind_of(&FileBackend::open(&self.path)?)?;
            *lock(&self.kind)? = k;
            Ok(k)
        })
    }
    /// A store of any format exists at the path (false: first use).
    pub fn exists(&self) -> Res<bool> {
        Ok(self.format()? != StoreKind::Absent)
    }
    /// The words-locked alpha store of 0.1.x / 0.2.0 is here: it is not migrated; wipe it and set chat up again.
    pub fn is_old_format(&self) -> Res<bool> {
        Ok(self.format()? == StoreKind::Old)
    }
    /// The store is open in this object (the device key was given).
    pub fn is_open(&self) -> Res<bool> {
        self.with(|st| Ok(st.store.is_some()))
    }

    /// First use: make the store, locked by `device_key` (32 bytes from [`generate_device_key`], already kept by the
    /// app). Open when it returns.
    pub fn create_with_device_key(&self, device_key: Vec<u8>) -> Res<()> {
        let mut device_key = device_key;
        let r = (|| {
            let k = hearth_chat_store::DeviceKey::from_slice(&device_key)?;
            self.with(|st| {
                if st.store.is_some() {
                    return Err(ChatError::StoreExists);
                }
                let backend = FileBackend::open(&self.path)?;
                let s = Store::create_with_device_key(backend, k.as_bytes())?;
                st.store = Some(s);
                Ok(())
            })
        })();
        device_key.zeroize();
        r
    }

    /// Open the existing store with `device_key`. [`ChatError::WrongDeviceKey`] for another key (nothing is counted,
    /// nothing is erased), [`ChatError::OldFormat`] for an alpha store (wipe it), [`ChatError::StoreMissing`] when
    /// there is none.
    pub fn open_with_device_key(&self, device_key: Vec<u8>) -> Res<()> {
        let mut device_key = device_key;
        let r = (|| {
            let k = hearth_chat_store::DeviceKey::from_slice(&device_key)?;
            self.with(|st| {
                if st.store.is_some() {
                    return Ok(());
                }
                let backend = FileBackend::open(&self.path)?;
                st.store = Some(Store::open_with_device_key(backend, k.as_bytes())?);
                Ok(())
            })
        })();
        device_key.zeroize();
        r
    }

    /// Close the store in memory (the keys are zeroed); the file stays. Open it again with the device key. (Not named
    /// `close`: UniFFI's Kotlin objects already have a `close()` that frees the object.)
    pub fn close_store(&self) -> Res<()> {
        self.with(|st| {
            if let Some(s) = st.store.as_mut() {
                s.flush()?;
            }
            st.store = None;
            Ok(())
        })
    }

    /// The store's generation (grows with every flush of changed records).
    pub fn generation(&self) -> Res<u64> {
        self.with(|st| Ok(Self::s(st)?.generation()?))
    }

    /// Erase the chats on this device: every record and the file. The store answers as a new install afterwards
    /// (`exists` false). The app also removes the device from the account (`chat-device-remove`) and deletes its
    /// device key from the keystore.
    pub fn erase(&self) -> Res<()> {
        self.with(|st| {
            if let Some(s) = st.store.as_mut() {
                s.wipe()?;
            }
            st.store = None;
            match std::fs::remove_file(&self.path) {
                Ok(()) => {}
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
                Err(e) => return Err(ChatError::Storage { reason: format!("storage: {e}") }),
            }
            *lock(&self.kind)? = StoreKind::Absent;
            Ok(())
        })
    }

    // ---- records ----

    /// Keep a value under a namespace and key (neither appears on the device in clear). Call [`ChatStore::flush`]
    /// after a batch of changes.
    pub fn put(&self, ns: String, key: String, value: Vec<u8>) -> Res<()> {
        let mut value = value;
        let r = self.with(|st| Ok(Self::s(st)?.put(&ns, key.as_bytes(), &value)?));
        value.zeroize();
        r
    }
    pub fn get(&self, ns: String, key: String) -> Res<Option<Vec<u8>>> {
        self.with(|st| Ok(Self::s(st)?.get(&ns, key.as_bytes())?.map(|v| v.to_vec())))
    }
    pub fn delete(&self, ns: String, key: String) -> Res<()> {
        self.with(|st| Ok(Self::s(st)?.delete(&ns, key.as_bytes())?))
    }
    /// The keys of a namespace (in no order).
    pub fn keys(&self, ns: String) -> Res<Vec<String>> {
        self.with(|st| Ok(Self::s(st)?.list(&ns)?.keys().map(|k| String::from_utf8_lossy(k).into_owned()).collect()))
    }
    /// Add a document (a message id) and its text to the encrypted search index.
    pub fn index(&self, doc: String, text: String) -> Res<()> {
        self.with(|st| Ok(search::index(Self::s(st)?, doc.as_bytes(), &text)?))
    }
    /// The documents whose text holds every word of the query.
    pub fn search(&self, query: String) -> Res<Vec<String>> {
        self.with(|st| Ok(search::search(Self::s(st)?, &query)?.iter().map(|k| String::from_utf8_lossy(k).into_owned()).collect()))
    }
    /// Make the changes so far durable (the file is written whole and renamed into place).
    pub fn flush(&self) -> Res<()> {
        self.with(|st| match st.store.as_mut() {
            Some(s) => Ok(s.flush()?),
            None => Ok(()),
        })
    }
    /// Keep a device's state in the store, and flush (do this before anything leaves after a change: a send, a
    /// commit, an ingest before its ack).
    pub fn save_client(&self, client: Arc<ChatClient>) -> Res<()> {
        let mut state = client.save()?;
        let r = self.with(|st| {
            let s = Self::s(st)?;
            s.put("state", b"device", &state)?;
            Ok(s.flush()?)
        });
        state.zeroize();
        r
    }
    /// The device kept in the store (none before the first `save_client`).
    pub fn load_client(&self) -> Res<Option<Arc<ChatClient>>> {
        let b = self.with(|st| Ok(Self::s(st)?.get("state", b"device")?))?;
        match b {
            Some(b) => Ok(Some(ChatClient::restore(b.to_vec())?)),
            None => Ok(None),
        }
    }
}

fn kind_of(b: &FileBackend) -> Res<StoreKind> {
    Ok(match hearth_chat_store::store_format(b)? {
        StoreFormat::Absent => StoreKind::Absent,
        StoreFormat::Current => StoreKind::Current,
        StoreFormat::Old { .. } => StoreKind::Old,
    })
}
