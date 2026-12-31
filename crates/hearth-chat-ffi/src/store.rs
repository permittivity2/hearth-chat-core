//! [`ChatStore`]: the encrypted store in one file in the app's private directory (`hearth_chat_store::FileBackend`:
//! written whole to a temporary file of mode 0600, synced, renamed over the old one, the directory synced), the native
//! twin of hearth-chat-wasm's `ChatStore`.
//!
//! The device secret is a callback ([`DeviceSecret`]): the one-step calls (`create`, `unlock`, `resume`,
//! `change_passcode`) ask it themselves; the two-step calls (`begin_*` answer the challenge, `finish_*` take the
//! platform's 32 bytes) are for a key that needs the person first (a biometric prompt around the keystore).

use std::path::PathBuf;
use std::sync::{Arc, Mutex};

use hearth_chat_store::{
    search, Context, FileBackend, KdfParams, LockPolicy, PendingCreate, PendingUnlock, Store, UnlockWindow as SWindow,
};
use zeroize::Zeroize;

use crate::platform::{mono_ms, BootIdProvider, DeviceSecret, ForeignSecret, ForeignSessionKeys, RollbackFloor, SessionKeys};
use crate::{guard, lock, now_ms, ChatClient, ChatError, Passcode, PasscodeKind, Res};

/// How long an unlock lasts (the person's chat-lock setting). Whatever the window, a restart of the device asks for
/// the passcode.
#[derive(Debug, Clone, Copy, PartialEq, Eq, uniffi::Enum)]
pub enum UnlockWindow {
    EveryOpen,
    Daily,
    Weekly,
}

impl From<UnlockWindow> for SWindow {
    fn from(w: UnlockWindow) -> Self {
        match w {
            UnlockWindow::EveryOpen => SWindow::EveryOpen,
            UnlockWindow::Daily => SWindow::Daily,
            UnlockWindow::Weekly => SWindow::Weekly,
        }
    }
}
impl From<SWindow> for UnlockWindow {
    fn from(w: SWindow) -> Self {
        match w {
            SWindow::EveryOpen => UnlockWindow::EveryOpen,
            SWindow::Daily => UnlockWindow::Daily,
            SWindow::Weekly => UnlockWindow::Weekly,
        }
    }
}

/// What the lock screen shows.
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct LockStatus {
    /// A store exists on this device (false: first use, set a passcode).
    pub exists: bool,
    pub locked: bool,
    pub kind: Option<PasscodeKind>,
    pub window: Option<UnlockWindow>,
    /// Erase after this many wrong passcodes in a row (0: off).
    pub wipe_after: u32,
    pub failed: u32,
    /// Milliseconds until the next attempt is allowed (0: now).
    pub retry_in_ms: u64,
    /// Reopening without the passcode is possible now ([`ChatStore::resume`]): same boot, inside the window, and the
    /// session secret still where the platform keeps it ([`ChatStore::set_session_keys`]).
    pub resumable: bool,
    /// The lock counters were checked against their MAC (0.1.2; false before the device secret was asked).
    pub counters_verified: bool,
    /// The store's generation (grows with every flush; [`RollbackFloor`] keeps the highest).
    pub generation: u64,
}

#[derive(Default)]
struct State {
    store: Option<Store<FileBackend>>,
    fresh: Option<FileBackend>,
    pending_create: Option<PendingCreate>,
    pending_unlock: Option<PendingUnlock>,
    session_salt: Option<[u8; 16]>,
    /// The device secret's answer to the counter challenge, given by the app ([`ChatStore::set_counter_key`]) when its
    /// device secret cannot answer without the person.
    counter_key: Option<zeroize::Zeroizing<[u8; 32]>>,
    change_new: Option<hearth_chat_store::Passcode>,
    pending_rewrap: Option<PendingCreate>,
}

impl State {
    fn s(&mut self) -> Res<&mut Store<FileBackend>> {
        self.store.as_mut().ok_or(ChatError::StoreMissing)
    }
    fn clear_pending(&mut self) {
        self.pending_create = None;
        self.pending_unlock = None;
        self.session_salt = None;
        self.change_new = None;
        self.pending_rewrap = None;
    }
}

/// The encrypted store of one account's chat on this device. Thread-safe; every call blocks.
#[derive(uniffi::Object)]
pub struct ChatStore {
    path: PathBuf,
    secret: Arc<dyn DeviceSecret>,
    boot: Arc<dyn BootIdProvider>,
    sessions: Mutex<Option<Arc<dyn SessionKeys>>>,
    floor: Mutex<Option<Arc<dyn RollbackFloor>>>,
    state: Mutex<State>,
}

fn policy(window: UnlockWindow, wipe_after: u32) -> LockPolicy {
    LockPolicy { window: window.into(), wipe_after: if wipe_after == 0 { None } else { Some(wipe_after) } }
}

fn mixed32(b: &[u8]) -> Res<[u8; 32]> {
    b.try_into().map_err(|_| ChatError::Platform { reason: "the device secret's answer is 32 bytes".into() })
}

fn challenge(c: [u8; 32]) -> Vec<u8> {
    c.to_vec()
}

impl ChatStore {
    fn ctx(&self) -> Res<Context> {
        let boot = self.boot.boot_id().map_err(|e| ChatError::Platform { reason: format!("the boot id: {e}") })?;
        if boot.is_empty() {
            return Err(ChatError::Platform { reason: "the boot id is empty".into() });
        }
        Ok(Context { now_ms: now_ms(), boot_session_id: boot, mono_ms: mono_ms() })
    }
    fn secret(&self) -> Res<ForeignSecret> {
        Ok(ForeignSecret(self.secret.clone(), lock(&self.floor)?.clone()))
    }
    fn session_keys(&self) -> Res<Box<dyn hearth_chat_store::SessionKeyStore>> {
        Ok(match lock(&self.sessions)?.clone() {
            Some(k) => Box::new(ForeignSessionKeys(k)),
            None => Box::new(hearth_chat_store::MemorySessionKeys::new()),
        })
    }
    /// Before a two-step call: the counters' key -- the app's (set_counter_key) or the device secret's answer now.
    fn prime(&self, st: &mut State, ctx: &Context) -> Res<()> {
        let secret = self.secret()?;
        let given = st.counter_key.clone();
        let s = st.s()?;
        match given {
            Some(k) => {
                s.set_counter_key(&k, ctx)?;
                if let Some(f) = hearth_chat_store::DeviceSecret::floor(&secret)? {
                    if s.generation()? < f {
                        return Err(hearth_chat_store::StoreError::Tampered(
                            "the store file is older than the one this device last wrote".into(),
                        )
                        .into());
                    }
                }
                Ok(())
            }
            None => Ok(s.prime(&secret, ctx)?),
        }
    }
    fn with<T>(&self, f: impl FnOnce(&mut State) -> Res<T>) -> Res<T> {
        guard(|| {
            let mut st = lock(&self.state)?;
            let r = f(&mut st);
            if matches!(r, Err(ChatError::Wiped)) {
                // the store erased itself (too many wrong passcodes): start again from nothing, as a new install
                st.clear_pending();
                st.store = None;
                st.fresh = Some(FileBackend::open(&self.path)?);
            }
            r
        })
    }
}

#[uniffi::export]
impl ChatStore {
    /// Open the store at `path` (a file in the app's private directory: Android `context.noBackupFilesDir`, iOS
    /// Application Support with `isExcludedFromBackup`; the directory must exist). No file yet: [`ChatStore::exists`]
    /// is false and the app sets a passcode ([`ChatStore::create`]). An existing store opens locked.
    #[uniffi::constructor]
    pub fn open(path: String, secret: Arc<dyn DeviceSecret>, boot: Arc<dyn BootIdProvider>) -> Res<Arc<Self>> {
        guard(|| {
            let path = PathBuf::from(path);
            let backend = FileBackend::open(&path)?;
            let mut st = State::default();
            if Store::exists(&backend)? {
                st.store = Some(Store::open(backend)?);
            } else {
                st.fresh = Some(backend);
            }
            Ok(Arc::new(ChatStore { path, secret, boot, sessions: Mutex::new(None), floor: Mutex::new(None), state: Mutex::new(st) }))
        })
    }

    /// Where the session secret of a cached unlock (daily / weekly) is kept (0.1.2): call right after
    /// [`ChatStore::open`]. Without it the window lasts as long as the app's process (the store file alone, with the
    /// device secret, no longer opens within the window).
    pub fn set_session_keys(&self, keys: Arc<dyn SessionKeys>) -> Res<()> {
        guard(|| {
            *lock(&self.sessions)? = Some(keys.clone());
            let mut st = lock(&self.state)?;
            if let Some(s) = st.store.as_mut() {
                s.set_session_keys(Box::new(ForeignSessionKeys(keys)));
            }
            Ok(())
        })
    }
    /// The platform's rollback floor (0.1.2, optional): a store file older than the highest generation the platform
    /// kept is refused as tampered with. Call right after [`ChatStore::open`].
    pub fn set_rollback_floor(&self, floor: Arc<dyn RollbackFloor>) -> Res<()> {
        guard(|| {
            *lock(&self.floor)? = Some(floor);
            Ok(())
        })
    }
    /// The challenge whose device-secret answer keys the lock counters' MAC (0.1.2): one per device, the same every
    /// time. Only for an app whose device secret cannot answer without the person: ask it once, hand the answer to
    /// [`ChatStore::set_counter_key`] before any two-step call. Otherwise the store asks the device secret itself.
    pub fn counter_challenge(&self) -> Vec<u8> {
        hearth_chat_store::counter_challenge().to_vec()
    }
    pub fn set_counter_key(&self, mixed: Vec<u8>) -> Res<()> {
        let m = mixed32(&mixed)?;
        self.with(|st| {
            st.counter_key = Some(zeroize::Zeroizing::new(m));
            Ok(())
        })
    }

    pub fn exists(&self) -> Res<bool> {
        self.with(|st| Ok(st.store.is_some()))
    }
    pub fn is_locked(&self) -> Res<bool> {
        self.with(|st| Ok(st.store.as_ref().map(|s| s.is_locked()).unwrap_or(true)))
    }
    /// The lock screen's facts.
    pub fn status(&self) -> Res<LockStatus> {
        let ctx = self.ctx()?;
        self.with(|st| {
            Ok(match st.store.as_ref() {
                None => LockStatus {
                    exists: false,
                    locked: true,
                    kind: None,
                    window: None,
                    wipe_after: 0,
                    failed: 0,
                    retry_in_ms: 0,
                    resumable: false,
                    counters_verified: false,
                    generation: 0,
                },
                Some(s) => {
                    let x = s.status(&ctx)?;
                    LockStatus {
                        exists: true,
                        locked: x.locked,
                        kind: Some(x.kind.into()),
                        window: Some(x.window.into()),
                        wipe_after: x.wipe_after.unwrap_or(0),
                        failed: x.failed,
                        retry_in_ms: x.retry_in_ms,
                        resumable: x.resumable,
                        counters_verified: x.counters_verified,
                        generation: x.generation,
                    }
                }
            })
        })
    }

    // ---- first use ----

    /// First use: set the passcode, the window and the wipe (0 = off, else at least 5). Unlocked when it returns (and,
    /// for daily/weekly, the unlock cached for this boot).
    pub fn create(&self, passcode: Passcode, window: UnlockWindow, wipe_after: u32) -> Res<()> {
        let ctx = self.ctx()?;
        let p = passcode.into_store()?;
        self.with(|st| {
            let backend = st.fresh.take().ok_or(ChatError::StoreExists)?;
            let r = Store::create_with(
                backend,
                &p,
                &self.secret()?,
                KdfParams::DEFAULT,
                policy(window, wipe_after),
                &ctx,
                self.session_keys()?,
            );
            match r {
                Ok(s) => {
                    st.store = Some(s);
                    Ok(())
                }
                Err(e) => {
                    st.fresh = Some(FileBackend::open(&self.path)?);
                    Err(e.into())
                }
            }
        })
    }
    /// The two-step [`ChatStore::create`]: answers the challenge for the device secret; then
    /// [`ChatStore::finish_create`] with its 32 bytes (then, for daily/weekly, `session_challenge` + `cache_unlock`).
    pub fn begin_create(&self, passcode: Passcode, window: UnlockWindow, wipe_after: u32) -> Res<Vec<u8>> {
        let p = passcode.into_store()?;
        self.with(|st| {
            if st.store.is_some() {
                return Err(ChatError::StoreExists);
            }
            let pend = Store::<FileBackend>::begin_create(&p, KdfParams::DEFAULT, policy(window, wipe_after))?;
            let ch = challenge(pend.challenge());
            st.pending_create = Some(pend);
            Ok(ch)
        })
    }
    pub fn finish_create(&self, mixed: Vec<u8>) -> Res<()> {
        let ctx = self.ctx()?;
        self.with(|st| {
            let p = st.pending_create.take().ok_or_else(|| ChatError::Sequence { reason: "begin_create first".into() })?;
            let backend = st.fresh.take().ok_or(ChatError::StoreExists)?;
            let ck = match st.counter_key.clone() {
                Some(k) => k,
                None => {
                    zeroize::Zeroizing::new(hearth_chat_store::DeviceSecret::mix(&self.secret()?, &hearth_chat_store::counter_challenge())?)
                }
            };
            match Store::finish_create(backend, p, &mixed32(&mixed)?, &ck, &ctx) {
                Ok(mut s) => {
                    s.set_session_keys(self.session_keys()?);
                    let _ = hearth_chat_store::DeviceSecret::set_floor(&self.secret()?, s.generation()?);
                    st.store = Some(s);
                    Ok(())
                }
                Err(e) => {
                    st.fresh = Some(FileBackend::open(&self.path)?);
                    Err(e.into())
                }
            }
        })
    }

    // ---- the lock ----

    /// Unlock with the passcode (the device secret asked at once). A wrong one counts (and is written at once); from
    /// the fifth the delays start; the wipe, when on, erases the store ([`ChatError::Wiped`]).
    pub fn unlock(&self, passcode: Passcode) -> Res<()> {
        let ctx = self.ctx()?;
        // a passcode the rules refuse cannot be the right one: refused as such, not counted (as in the browser)
        let p = passcode.into_store()?;
        self.with(|st| {
            st.clear_pending();
            Ok(st.s()?.unlock(&p, &self.secret()?, &ctx)?)
        })
    }
    /// The two-step unlock: the challenge for the device secret, then [`ChatStore::finish_unlock`]; for daily/weekly
    /// then `session_challenge` + `cache_unlock` to cache it for this boot.
    pub fn begin_unlock(&self, passcode: Passcode) -> Res<Vec<u8>> {
        let ctx = self.ctx()?;
        let p = passcode.into_store()?;
        self.with(|st| {
            st.clear_pending();
            self.prime(st, &ctx)?;
            let pend = st.s()?.begin_unlock(&p, &ctx)?;
            let ch = challenge(pend.challenge());
            st.pending_unlock = Some(pend);
            Ok(ch)
        })
    }
    pub fn finish_unlock(&self, mixed: Vec<u8>) -> Res<()> {
        let ctx = self.ctx()?;
        self.with(|st| {
            let p = st.pending_unlock.take().ok_or_else(|| ChatError::Sequence { reason: "begin_unlock first".into() })?;
            let m = mixed32(&mixed)?;
            let s = st.s()?;
            s.finish_unlock(p, &m, None, &ctx)?;
            let g = s.generation()?;
            let _ = hearth_chat_store::DeviceSecret::set_floor(&self.secret()?, g);
            Ok(())
        })
    }
    /// For daily/weekly after a two-step unlock: the challenge to cache this unlock for this boot.
    pub fn session_challenge(&self) -> Res<Vec<u8>> {
        let ctx = self.ctx()?;
        self.with(|st| {
            let (salt, ch) = st.s()?.session_challenge(&ctx)?;
            st.session_salt = Some(salt);
            Ok(challenge(ch))
        })
    }
    pub fn cache_unlock(&self, mixed: Vec<u8>) -> Res<()> {
        let ctx = self.ctx()?;
        self.with(|st| {
            let salt = st.session_salt.take().ok_or_else(|| ChatError::Sequence { reason: "session_challenge first".into() })?;
            let m = mixed32(&mixed)?;
            Ok(st.s()?.cache_unlock(salt, &m, &ctx)?)
        })
    }
    /// Reopen within the window without the passcode -- never after a restart of the device
    /// ([`ChatError::RestartNeedsPasscode`]), never after [`ChatStore::lock_hard`] ([`ChatError::NoSession`]).
    pub fn resume(&self) -> Res<()> {
        let ctx = self.ctx()?;
        self.with(|st| Ok(st.s()?.resume(&self.secret()?, &ctx)?))
    }
    pub fn resume_challenge(&self) -> Res<Vec<u8>> {
        let ctx = self.ctx()?;
        self.with(|st| {
            self.prime(st, &ctx)?;
            Ok(challenge(st.s()?.resume_challenge(&ctx)?))
        })
    }
    pub fn finish_resume(&self, mixed: Vec<u8>) -> Res<()> {
        let ctx = self.ctx()?;
        self.with(|st| {
            let m = mixed32(&mixed)?;
            Ok(st.s()?.finish_resume(&m, &ctx)?)
        })
    }
    /// Lock: the keys in memory are overwritten with zeros. The cached unlock (daily/weekly) stays for
    /// [`ChatStore::resume`] -- what the app does when it goes to the background.
    pub fn lock(&self) -> Res<()> {
        self.with(|st| {
            st.clear_pending();
            if let Some(s) = st.store.as_mut() {
                s.lock();
            }
            Ok(())
        })
    }
    /// Lock AND forget the cached unlock: the next open needs the passcode whatever the window ("Lock now").
    pub fn lock_hard(&self) -> Res<()> {
        self.with(|st| {
            st.clear_pending();
            match st.store.as_mut() {
                Some(s) => Ok(s.lock_hard()?),
                None => Ok(()),
            }
        })
    }
    /// Change the window and the wipe (unlocked). The cached unlock goes; one for the new window is written at once.
    pub fn set_policy(&self, window: UnlockWindow, wipe_after: u32) -> Res<()> {
        let ctx = self.ctx()?;
        self.with(|st| {
            let s = st.s()?;
            s.set_policy(policy(window, wipe_after))?;
            if window != UnlockWindow::EveryOpen {
                let (salt, ch) = s.session_challenge(&ctx)?;
                let m = self.secret()?;
                let mixed = hearth_chat_store::DeviceSecret::mix(&m, &ch)?;
                s.cache_unlock(salt, &mixed, &ctx)?;
            }
            Ok(())
        })
    }
    /// Change the passcode (and its kind): the old one is checked (a wrong one counts like any wrong unlock); the
    /// data key stays, nothing is re-encrypted; the cached unlock is written again for the window.
    pub fn change_passcode(&self, old: Passcode, new: Passcode) -> Res<()> {
        let ctx = self.ctx()?;
        let newp = new.into_store()?;
        let oldp = old.into_store()?;
        self.with(|st| {
            st.clear_pending();
            let secret = self.secret()?;
            let s = st.s()?;
            s.change_passcode(&oldp, &newp, &secret, KdfParams::DEFAULT, &ctx)?;
            if s.status(&ctx)?.window != SWindow::EveryOpen {
                let (salt, ch) = s.session_challenge(&ctx)?;
                let mixed = hearth_chat_store::DeviceSecret::mix(&secret, &ch)?;
                s.cache_unlock(salt, &mixed, &ctx)?;
            }
            Ok(())
        })
    }
    /// The three-step passcode change around two device-secret answers: `ch1 = begin_change_passcode(old, new)`;
    /// `ch2 = continue_change_passcode(mix(ch1))` (checks the old passcode); `finish_change_passcode(mix(ch2))`.
    pub fn begin_change_passcode(&self, old: Passcode, new: Passcode) -> Res<Vec<u8>> {
        let ctx = self.ctx()?;
        let newp = new.into_store()?;
        let oldp = old.into_store()?;
        self.with(|st| {
            st.clear_pending();
            self.prime(st, &ctx)?;
            let pend = st.s()?.begin_unlock(&oldp, &ctx)?;
            let ch = challenge(pend.challenge());
            st.pending_unlock = Some(pend);
            st.change_new = Some(newp);
            Ok(ch)
        })
    }
    pub fn continue_change_passcode(&self, mixed_old: Vec<u8>) -> Res<Vec<u8>> {
        let ctx = self.ctx()?;
        self.with(|st| {
            let newp = st.change_new.take().ok_or_else(|| ChatError::Sequence { reason: "begin_change_passcode first".into() })?;
            let p = st.pending_unlock.take().ok_or_else(|| ChatError::Sequence { reason: "begin_change_passcode first".into() })?;
            let m = mixed32(&mixed_old)?;
            let s = st.s()?;
            s.finish_unlock(p, &m, None, &ctx)?;
            let pend = s.begin_rewrap(&newp, KdfParams::DEFAULT)?;
            let ch = challenge(pend.challenge());
            st.pending_rewrap = Some(pend);
            Ok(ch)
        })
    }
    pub fn finish_change_passcode(&self, mixed_new: Vec<u8>) -> Res<()> {
        self.with(|st| {
            let p = st.pending_rewrap.take().ok_or_else(|| ChatError::Sequence { reason: "continue_change_passcode first".into() })?;
            let m = mixed32(&mixed_new)?;
            Ok(st.s()?.finish_rewrap(p, &m)?)
        })
    }

    /// Erase the chats on this device: every record and the file. The store answers as a new install afterwards
    /// (`exists` false). The app also removes the device from the account (`chat-device-remove`) and deletes its
    /// keystore entry.
    pub fn erase(&self) -> Res<()> {
        self.with(|st| {
            st.clear_pending();
            if let Some(s) = st.store.as_mut() {
                s.wipe()?;
            }
            st.store = None;
            match std::fs::remove_file(&self.path) {
                Ok(()) => {}
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
                Err(e) => return Err(ChatError::Storage { reason: format!("storage: {e}") }),
            }
            st.fresh = Some(FileBackend::open(&self.path)?);
            Ok(())
        })
    }

    // ---- records ----

    /// Keep a value under a namespace and key (neither appears on the device in clear). Call [`ChatStore::flush`]
    /// after a batch of changes.
    pub fn put(&self, ns: String, key: String, value: Vec<u8>) -> Res<()> {
        let mut value = value;
        let r = self.with(|st| Ok(st.s()?.put(&ns, key.as_bytes(), &value)?));
        value.zeroize();
        r
    }
    pub fn get(&self, ns: String, key: String) -> Res<Option<Vec<u8>>> {
        self.with(|st| Ok(st.s()?.get(&ns, key.as_bytes())?.map(|v| v.to_vec())))
    }
    pub fn delete(&self, ns: String, key: String) -> Res<()> {
        self.with(|st| Ok(st.s()?.delete(&ns, key.as_bytes())?))
    }
    /// The keys of a namespace (in no order).
    pub fn keys(&self, ns: String) -> Res<Vec<String>> {
        self.with(|st| Ok(st.s()?.list(&ns)?.keys().map(|k| String::from_utf8_lossy(k).into_owned()).collect()))
    }
    /// Add a document (a message id) and its text to the encrypted search index.
    pub fn index(&self, doc: String, text: String) -> Res<()> {
        self.with(|st| Ok(search::index(st.s()?, doc.as_bytes(), &text)?))
    }
    /// The documents whose text holds every word of the query.
    pub fn search(&self, query: String) -> Res<Vec<String>> {
        self.with(|st| Ok(search::search(st.s()?, &query)?.iter().map(|k| String::from_utf8_lossy(k).into_owned()).collect()))
    }
    /// Make the changes so far durable (the file is written whole and renamed into place).
    pub fn flush(&self) -> Res<()> {
        let secret = self.secret()?;
        self.with(|st| match st.store.as_mut() {
            Some(s) => Ok(s.flush_with(&secret)?),
            None => Ok(()),
        })
    }
    /// Keep a device's state in the store, and flush (do this before anything leaves after a change: a send, a
    /// commit, an ingest before its ack).
    pub fn save_client(&self, client: Arc<ChatClient>) -> Res<()> {
        let mut state = client.save()?;
        let secret = self.secret()?;
        let r = self.with(|st| {
            let s = st.s()?;
            s.put("state", b"device", &state)?;
            Ok(s.flush_with(&secret)?)
        });
        state.zeroize();
        r
    }
    /// The device kept in the store (none before the first `save_client`).
    pub fn load_client(&self) -> Res<Option<Arc<ChatClient>>> {
        let b = self.with(|st| Ok(st.s()?.get("state", b"device")?))?;
        match b {
            Some(b) => Ok(Some(ChatClient::restore(b.to_vec())?)),
            None => Ok(None),
        }
    }
}
