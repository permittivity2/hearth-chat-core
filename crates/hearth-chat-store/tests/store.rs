//! The store's promises, each a test (the project's hard requirements of 2026-12-30): a copied store is unreadable without
//! the passcode AND the device; wrong passcodes count, wait, and (when asked) wipe; a cached unlock never survives a
//! restart and never outlives its window; nothing of a message, a conversation or a word appears in the store's bytes.

use std::path::PathBuf;

use hearth_chat_store::search;
use hearth_chat_store::*;

const KDF: KdfParams = KdfParams::MIN; // the floor, so the tests run quickly; still a real Argon2id
const CANARY: &str = "HEARTH-PLAINTEXT-CANARY-store-test";

fn ctx(now: u64, boot: &str) -> Context {
    Context::new(now, boot)
}
fn pin(p: &str) -> Passcode {
    Passcode::pin(p, &Rules::apps()).unwrap()
}
fn phrase(p: &str) -> Passcode {
    Passcode::passphrase(p, &Rules::apps()).unwrap()
}
fn tmpdir(name: &str) -> PathBuf {
    let d = std::env::temp_dir().join(format!("hcs-{name}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&d);
    std::fs::create_dir_all(&d).unwrap();
    d
}
fn contains(hay: &[u8], needle: &[u8]) -> bool {
    hay.windows(needle.len()).any(|w| w == needle)
}

#[test]
fn a_copied_store_file_is_unreadable_without_the_passcode_and_the_device() {
    let dir = tmpdir("copy");
    let device = FileDeviceSecret::open_or_create(&dir.join("device.secret")).unwrap();
    let mut s =
        Store::create(FileBackend::open(&dir.join("store")).unwrap(), &pin("402917"), &device, KDF, LockPolicy::default(), &ctx(1, "b1"))
            .unwrap();
    let gid = b"group-0123456789".to_vec();
    s.put("messages", &gid, format!("hello {CANARY}").as_bytes()).unwrap();
    s.flush().unwrap();
    drop(s);

    // the thief copies the store file elsewhere
    let stolen = dir.join("stolen");
    std::fs::copy(dir.join("store"), &stolen).unwrap();
    let mut t = Store::open(FileBackend::open(&stolen).unwrap()).unwrap();
    // ...and has not the device: even the right passcode opens nothing (format v2: the lock counters' MAC is keyed by
    // the device secret, so another device's answer is "tampered with", and the copy arms its longest delay)
    let other_device = SecretBytes::random().unwrap();
    assert!(matches!(t.unlock(&pin("402917"), &other_device, &ctx(2, "x")), Err(StoreError::Tampered(_))));
    assert!(t.is_locked());
    // ...guessing passcodes with the device's secret too (a full backup of the home directory) still needs the passcode
    // (a fresh copy: the wrong-device attempt above left its own counter MAC in the first one)
    let stolen2 = dir.join("stolen2");
    std::fs::copy(dir.join("store"), &stolen2).unwrap();
    let mut t = Store::open(FileBackend::open(&stolen2).unwrap()).unwrap();
    let copied_secret = FileDeviceSecret::open_or_create(&dir.join("device.secret")).unwrap();
    assert!(matches!(t.unlock(&pin("111111"), &copied_secret, &ctx(3, "x")), Err(StoreError::WrongPasscode { failed: 1, .. })));
    assert!(t.is_locked());
    assert_eq!(t.list("messages").unwrap_err(), StoreError::Locked);
    // both: open (the passcode and the device together are the key)
    t.unlock(&pin("402917"), &copied_secret, &ctx(4, "x")).unwrap();
    assert_eq!(&t.get("messages", &gid).unwrap().unwrap()[..], format!("hello {CANARY}").as_bytes());
    std::fs::remove_dir_all(&dir).unwrap();
}

#[test]
fn no_plaintext_canary_in_the_store_bytes() {
    let dir = tmpdir("canary");
    let device = SecretBytes::new([3; 32]);
    let mut s = Store::create(
        FileBackend::open(&dir.join("store")).unwrap(),
        &phrase("correct horse battery"),
        &device,
        KDF,
        LockPolicy { window: UnlockWindow::Daily, wipe_after: None },
        &ctx(1, "b1"),
    )
    .unwrap();
    let gid = format!("conversation-{CANARY}");
    for i in 0..50 {
        let text = format!("message {i} {CANARY} lunch at noon");
        s.put("messages", format!("{gid}/{i}").as_bytes(), text.as_bytes()).unwrap();
        search::index(&mut s, format!("{gid}/{i}").as_bytes(), &text).unwrap();
    }
    s.put("groups", gid.as_bytes(), format!("name: Lunch crew {CANARY}").as_bytes()).unwrap();
    s.put("keys", b"identity", &[0x42; 64]).unwrap();
    s.flush().unwrap();
    // found through the index (the canary is a word)
    assert_eq!(search::search(&s, "lunch noon").unwrap().len(), 50);
    assert_eq!(search::search(&s, &CANARY.to_lowercase()).unwrap().len(), 50);
    assert!(search::search(&s, "dinner").unwrap().is_empty());
    let bytes = std::fs::read(dir.join("store")).unwrap();
    for needle in
        [CANARY.as_bytes(), b"lunch", b"Lunch crew", b"messages", b"groups", b"identity", b"conversation", b"fts", &[0x42; 64][..]]
    {
        assert!(!contains(&bytes, needle), "{} found in the store file", String::from_utf8_lossy(needle));
    }
    // the passcode is nowhere either
    assert!(!contains(&bytes, b"correct horse"));
    // a record moved under another name does not open (the name is the AAD)
    let mut mem = MemoryBackend::new();
    let mut m = Store::create(mem.clone(), &pin("402917"), &device, KDF, LockPolicy::default(), &ctx(1, "b")).unwrap();
    m.put("a", b"1", b"one").unwrap();
    m.put("a", b"2", b"two").unwrap();
    m.flush().unwrap();
    mem = m.into_backend();
    let names: Vec<String> = mem.records().keys().filter(|k| k.starts_with("r/")).cloned().collect();
    let (one, two) = (mem.get(&names[0]).unwrap().unwrap(), mem.get(&names[1]).unwrap().unwrap());
    mem.put(&names[0], &two).unwrap();
    mem.put(&names[1], &one).unwrap();
    let mut m = Store::open(mem).unwrap();
    // format v2: the swapped records change the record set's digest, so the unlock itself says the store was changed
    assert!(matches!(m.unlock(&pin("402917"), &device, &ctx(2, "b")), Err(StoreError::Tampered(_))));
    assert!(m.is_locked());
    std::fs::remove_dir_all(&dir).unwrap();
}

#[test]
fn wrong_passcodes_count_wait_and_reset() {
    let device = SecretBytes::new([1; 32]);
    let mut s = Store::create(MemoryBackend::new(), &pin("402917"), &device, KDF, LockPolicy::default(), &ctx(0, "b")).unwrap();
    s.lock();
    let mut now = 1_000;
    for n in 1..=4 {
        let e = s.unlock(&pin("000000"), &device, &ctx(now, "b")).unwrap_err();
        assert_eq!(e, StoreError::WrongPasscode { failed: n, retry_in_ms: 0, wipe_in: None });
        now += 1;
    }
    // the fifth wrong one starts the delays
    assert_eq!(
        s.unlock(&pin("000000"), &device, &ctx(now, "b")).unwrap_err(),
        StoreError::WrongPasscode { failed: 5, retry_in_ms: 30_000, wipe_in: None }
    );
    // trying again at once: refused without trying (even the right passcode), not counted
    assert_eq!(s.unlock(&pin("402917"), &device, &ctx(now + 1_000, "b")).unwrap_err(), StoreError::TooSoon { retry_in_ms: 29_000 });
    assert_eq!(s.status(&ctx(now + 1_000, "b")).unwrap().failed, 5);
    // the counter is in the header: a reopened store (an app restarted to dodge the delay) still waits
    let backend = s.into_backend();
    let mut s = Store::open(backend).unwrap();
    assert!(matches!(s.unlock(&pin("402917"), &device, &ctx(now + 2_000, "b")), Err(StoreError::TooSoon { .. })));
    // a clock set back does not shorten it
    assert!(matches!(s.unlock(&pin("402917"), &device, &ctx(10, "b")), Err(StoreError::TooSoon { .. })));
    now += 30_000;
    assert_eq!(
        s.unlock(&pin("999999"), &device, &ctx(now, "b")).unwrap_err(),
        StoreError::WrongPasscode { failed: 6, retry_in_ms: 60_000, wipe_in: None }
    );
    now += 60_000;
    s.unlock(&pin("402917"), &device, &ctx(now, "b")).unwrap();
    assert_eq!(s.status(&ctx(now, "b")).unwrap().failed, 0, "the right passcode resets the count");
    // a passcode of another kind counts as wrong too
    s.lock();
    assert!(matches!(s.unlock(&phrase("402917402917"), &device, &ctx(now, "b")), Err(StoreError::WrongPasscode { failed: 1, .. })));
}

#[test]
fn wipe_after_n_is_off_by_default_and_erases_when_on() {
    let device = SecretBytes::new([1; 32]);
    assert_eq!(LockPolicy::default().wipe_after, None);
    assert!(matches!(
        Store::create(
            MemoryBackend::new(),
            &pin("402917"),
            &device,
            KDF,
            LockPolicy { window: UnlockWindow::EveryOpen, wipe_after: Some(3) },
            &ctx(0, "b")
        ),
        Err(StoreError::Params(_))
    ));
    let mut s = Store::create(
        MemoryBackend::new(),
        &pin("402917"),
        &device,
        KDF,
        LockPolicy { window: UnlockWindow::EveryOpen, wipe_after: Some(5) },
        &ctx(0, "b"),
    )
    .unwrap();
    s.put("messages", b"1", CANARY.as_bytes()).unwrap();
    s.lock();
    let mut now = 0;
    for n in 1..=4u32 {
        let e = s.unlock(&pin("000000"), &device, &ctx(now, "b")).unwrap_err();
        assert!(matches!(e, StoreError::WrongPasscode { failed, wipe_in: Some(w), .. } if failed == n && w == 5 - n), "{e:?}");
        now += 1;
    }
    assert_eq!(s.unlock(&pin("000000"), &device, &ctx(now, "b")).unwrap_err(), StoreError::Wiped);
    assert_eq!(s.unlock(&pin("402917"), &device, &ctx(now + 10_000_000, "b")).unwrap_err(), StoreError::Wiped);
    let b = s.into_backend();
    assert!(b.records().is_empty(), "nothing is left");
    assert!(!contains(&b.raw_bytes(), CANARY.as_bytes()));
    assert_eq!(Store::open(b).err(), Some(StoreError::Missing));
}

#[test]
fn a_cached_unlock_never_survives_a_restart() {
    let device = SecretBytes::new([9; 32]);
    let daily = LockPolicy { window: UnlockWindow::Daily, wipe_after: None };
    let mut s = Store::create(MemoryBackend::new(), &pin("402917"), &device, KDF, daily, &ctx(1_000, "boot-1")).unwrap();
    s.put("m", b"k", b"v").unwrap();
    s.lock();
    // the app is reopened an hour later, same boot: no passcode needed
    assert!(s.status(&ctx(3_600_000, "boot-1")).unwrap().resumable);
    s.resume(&device, &ctx(3_600_000, "boot-1")).unwrap();
    assert_eq!(&s.get("m", b"k").unwrap().unwrap()[..], b"v");
    s.lock();
    // the device restarted: the cached unlock is refused AND deleted
    assert!(!s.status(&ctx(3_700_000, "boot-2")).unwrap().resumable);
    assert_eq!(s.resume(&device, &ctx(3_700_000, "boot-2")).unwrap_err(), StoreError::RestartNeedsPasscode);
    assert_eq!(s.resume(&device, &ctx(3_700_001, "boot-1")).unwrap_err(), StoreError::NoSession, "gone, even for the old boot id");
    // the passcode opens it, and caches an unlock for the new boot
    s.unlock(&pin("402917"), &device, &ctx(3_800_000, "boot-2")).unwrap();
    s.lock();
    s.resume(&device, &ctx(3_900_000, "boot-2")).unwrap();
    // a header edited to name the new boot does not help: the boot id is inside the key and the AEAD
    let mut s2 = Store::create(MemoryBackend::new(), &pin("402917"), &device, KDF, daily, &ctx(1_000, "boot-A")).unwrap();
    s2.lock();
    let mut b = s2.into_backend();
    let h = b.get("header").unwrap().unwrap();
    let edited = replace(&h, b"boot-A", b"boot-B");
    b.put("header", &edited).unwrap();
    let mut s2 = Store::open(b).unwrap();
    assert_eq!(s2.resume(&device, &ctx(2_000, "boot-B")).unwrap_err(), StoreError::NoSession);
    assert!(s2.is_locked());
}

fn replace(h: &[u8], from: &[u8], to: &[u8]) -> Vec<u8> {
    let i = h.windows(from.len()).position(|w| w == from).expect("found");
    let mut out = h[..i].to_vec();
    out.extend_from_slice(to);
    out.extend_from_slice(&h[i + from.len()..]);
    out
}

#[test]
fn the_unlock_window() {
    let device = SecretBytes::new([9; 32]);
    let day = 24 * 3600 * 1000;
    // every open: nothing cached, ever
    let mut s = Store::create(MemoryBackend::new(), &pin("402917"), &device, KDF, LockPolicy::default(), &ctx(0, "b")).unwrap();
    s.lock();
    assert_eq!(s.resume(&device, &ctx(1, "b")).unwrap_err(), StoreError::NoSession);
    // daily: a day, then the passcode
    let mut s = Store::create(
        MemoryBackend::new(),
        &pin("402917"),
        &device,
        KDF,
        LockPolicy { window: UnlockWindow::Daily, wipe_after: None },
        &ctx(0, "b"),
    )
    .unwrap();
    s.lock();
    s.resume(&device, &ctx(day - 1, "b")).unwrap();
    s.lock();
    assert_eq!(s.resume(&device, &ctx(day + 1, "b")).unwrap_err(), StoreError::WindowExpired);
    // weekly: six days later still open; the window counts from the passcode, not from the last resume
    s.unlock(&pin("402917"), &device, &ctx(2 * day, "b")).unwrap();
    s.set_policy(LockPolicy { window: UnlockWindow::Weekly, wipe_after: None }).unwrap();
    s.lock();
    assert_eq!(s.resume(&device, &ctx(2 * day + 1, "b")).unwrap_err(), StoreError::NoSession, "a new policy wants the passcode once");
    s.unlock(&pin("402917"), &device, &ctx(2 * day, "b")).unwrap();
    s.lock();
    s.resume(&device, &ctx(8 * day, "b")).unwrap();
    s.lock();
    assert_eq!(s.resume(&device, &ctx(9 * day + 1, "b")).unwrap_err(), StoreError::WindowExpired);
    // the device secret matters for a resume too
    s.unlock(&pin("402917"), &device, &ctx(10 * day, "b")).unwrap();
    s.lock();
    assert_eq!(s.resume(&SecretBytes::new([1; 32]), &ctx(10 * day + 1, "b")).unwrap_err(), StoreError::NoSession);
    // lock_hard forgets the cached unlock
    s.unlock(&pin("402917"), &device, &ctx(11 * day, "b")).unwrap();
    s.lock_hard().unwrap();
    assert_eq!(s.resume(&device, &ctx(11 * day + 1, "b")).unwrap_err(), StoreError::NoSession);
}

#[test]
fn change_the_passcode_and_its_kind() {
    let device = SecretBytes::new([5; 32]);
    let mut s = Store::create(MemoryBackend::new(), &pin("402917"), &device, KDF, LockPolicy::default(), &ctx(0, "b")).unwrap();
    s.put("m", b"k", b"kept").unwrap();
    let animals = Passcode::animals(
        &[AnimalId(0), AnimalId(10), AnimalId(19), AnimalId(20), AnimalId(21), AnimalId(22), AnimalId(23)],
        &Rules::apps(),
    )
    .unwrap();
    assert!(s.change_passcode(&pin("111111"), &animals, &device, KDF, &ctx(1, "b")).is_err(), "the old one is checked");
    s.change_passcode(&pin("402917"), &animals, &device, KDF, &ctx(2, "b")).unwrap();
    s.lock();
    assert!(matches!(s.unlock(&pin("402917"), &device, &ctx(3, "b")), Err(StoreError::WrongPasscode { .. })));
    s.unlock(&animals, &device, &ctx(4, "b")).unwrap();
    assert_eq!(&s.get("m", b"k").unwrap().unwrap()[..], b"kept", "the data key stayed: nothing re-encrypted");
    assert_eq!(s.status(&ctx(4, "b")).unwrap().kind, PasscodeKind::Animals);
}

#[test]
fn settings_changed_outside_the_store_are_refused() {
    let device = SecretBytes::new([5; 32]);
    let mut s = Store::create(
        MemoryBackend::new(),
        &pin("402917"),
        &device,
        KDF,
        LockPolicy { window: UnlockWindow::EveryOpen, wipe_after: Some(10) },
        &ctx(0, "b"),
    )
    .unwrap();
    s.lock();
    let mut b = s.into_backend();
    // switch the window to weekly in the header (to get a cached unlock the person did not choose)
    let h = b.get("header").unwrap().unwrap();
    b.put("header", &replace(&h, b"\x6aevery-open", b"\x66weekly")).unwrap(); // CBOR text: length byte, then the bytes
    let mut s = Store::open(b).unwrap();
    assert!(matches!(s.unlock(&pin("402917"), &device, &ctx(1, "b")), Err(StoreError::Tampered(_))));
    assert!(s.is_locked());
    // KDF parameters below the floor are refused on open
    assert!(KdfParams { m_kib: 1024, t: 1, p: 1 }.check().is_err());
}

#[test]
fn the_browser_bridge_two_steps_and_a_journal() {
    // the browser: the device secret is a non-extractable WebCrypto key that answers asynchronously, so the unlock is
    // two calls around it; the storage is IndexedDB, written from the journal
    let webcrypto = SecretBytes::new([8; 32]); // stands for HMAC(non-extractable key, challenge)
    let daily = LockPolicy { window: UnlockWindow::Daily, wipe_after: None };
    let rules = Rules::web();
    let p = Passcode::animals(&(0..9).map(AnimalId).collect::<Vec<_>>(), &rules).unwrap();
    let mut s = Store::create(JournalBackend::new(), &p, &webcrypto, KDF, daily, &ctx(0, "tab-1")).unwrap();
    s.put("m", b"k", CANARY.as_bytes()).unwrap();
    s.flush().unwrap(); // the header's digest covers the record before the page writes the batch
    let (cleared, changes) = s.backend_mut().take_changes();
    assert!(cleared, "a new store starts from nothing");
    assert!(changes.iter().any(|(n, _)| n == "header"));
    let idb: Vec<(String, Vec<u8>)> = changes.into_iter().filter_map(|(n, v)| v.map(|v| (n, v))).collect();
    assert!(!idb.iter().any(|(_, v)| contains(v, CANARY.as_bytes())));
    // a new page load: the records come back from IndexedDB
    let mut s = Store::open(JournalBackend::load(idb)).unwrap();
    // format v2: the page asks the device key once for the counters' MAC key before any two-step call
    assert!(matches!(s.begin_unlock(&p, &ctx(10, "tab-2")), Err(StoreError::DeviceSecret(_))), "the counter key first");
    s.set_counter_key(&webcrypto.mix(&counter_challenge()).unwrap(), &ctx(10, "tab-2")).unwrap();
    let pending = s.begin_unlock(&p, &ctx(10, "tab-2")).unwrap();
    let answer = webcrypto.mix(&pending.challenge()).unwrap();
    s.finish_unlock(pending, &answer, None, &ctx(10, "tab-2")).unwrap();
    assert_eq!(&s.get("m", b"k").unwrap().unwrap()[..], CANARY.as_bytes());
    // the cached unlock, asynchronously too
    let (salt, ch) = s.session_challenge(&ctx(11, "tab-2")).unwrap();
    s.cache_unlock(salt, &webcrypto.mix(&ch).unwrap(), &ctx(11, "tab-2")).unwrap();
    s.lock();
    let ch = s.resume_challenge(&ctx(12, "tab-2")).unwrap();
    s.finish_resume(&webcrypto.mix(&ch).unwrap(), &ctx(12, "tab-2")).unwrap();
    assert!(!s.is_locked());
}
