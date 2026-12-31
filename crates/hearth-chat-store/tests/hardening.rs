//! Format v2 (0.1.2, after the fable-1 review of 2026-12-31): each of the review's store findings as a regression test
//! -- the PoC that passed against 0.1.1 turned around, so it FAILS on 0.1.1's behaviour and passes now.
//! F1 the cached unlock is not in the file alone; F2 the counters, delay and wipe are under the device-secret MAC and
//! the delay runs on a monotonic clock / a "not before" that only moves forward; F10 a rolled-back record is seen;
//! F13 the Argon2id memory a header may ask for is capped; the v1 -> v2 upgrade of a 0.1.1 store.

use ciborium::value::Value;
use hearth_chat_store::*;

const KDF: KdfParams = KdfParams::MIN;

fn ctx(now: u64, boot: &str) -> Context {
    Context::new(now, boot)
}
fn ctx_mono(now: u64, boot: &str, mono: u64) -> Context {
    Context { now_ms: now, boot_session_id: boot.into(), mono_ms: Some(mono) }
}
fn pin(p: &str) -> Passcode {
    Passcode::pin(p, &Rules::apps()).unwrap()
}
fn header_map(b: &MemoryBackend) -> Vec<(Value, Value)> {
    let h = b.get("header").unwrap().unwrap();
    match ciborium::de::from_reader(&h[..]).unwrap() {
        Value::Map(m) => m,
        _ => panic!(),
    }
}
fn set_header(b: &mut MemoryBackend, m: Vec<(Value, Value)>) {
    let mut out = vec![];
    ciborium::ser::into_writer(&Value::Map(m), &mut out).unwrap();
    b.put("header", &out).unwrap();
}
fn edit(m: &mut [(Value, Value)], key: &str, v: Value) {
    for (k, val) in m.iter_mut() {
        if matches!(k, Value::Text(t) if t == key) {
            *val = v;
            return;
        }
    }
    panic!("no {key}");
}
fn field<'a>(m: &'a [(Value, Value)], key: &str) -> Option<&'a Value> {
    m.iter().find(|(k, _)| matches!(k, Value::Text(t) if t == key)).map(|(_, v)| v)
}

/// F2: `failed`, `last_failed` and `not_before` edited in the header by someone WITHOUT the device secret: the store
/// sees it (the counters' MAC is keyed by the device secret), answers "tampered with", arms the longest delay and --
/// the wipe being on -- leaves one attempt before it. 0.1.1 accepted the edit and reset the counter forty times over.
#[test]
fn counters_and_delay_edited_in_the_header_are_detected() {
    let secret = SecretBytes::new([7; 32]);
    let policy = LockPolicy { window: UnlockWindow::EveryOpen, wipe_after: Some(5) };
    let mut s = Store::create(MemoryBackend::new(), &pin("402917"), &secret, KDF, policy, &ctx(1_000, "b")).unwrap();
    s.put("m", b"k", b"v").unwrap();
    s.lock();
    for _ in 0..4 {
        assert!(matches!(s.unlock(&pin("000000"), &secret, &ctx(2_000, "b")), Err(StoreError::WrongPasscode { .. })));
    }
    let st = s.status(&ctx(2_000, "b")).unwrap();
    assert_eq!((st.failed, st.counters_verified), (4, true));
    // the thief edits the header: failed=0, last_failed=0, not_before=0
    let mut backend = s.into_backend();
    let mut m = header_map(&backend);
    edit(&mut m, "failed", Value::Integer(0.into()));
    edit(&mut m, "last_failed", Value::Integer(0.into()));
    edit(&mut m, "not_before", Value::Integer(0.into()));
    set_header(&mut backend, m);
    let mut s2 = Store::open(backend).unwrap();
    // before the device secret is asked, the status shows the file's numbers, unverified
    let st = s2.status(&ctx(3_000, "b")).unwrap();
    assert_eq!((st.failed, st.counters_verified), (0, false));
    // the first attempt with the device secret: tampered with -- not a wrong passcode, not an open door
    let e = s2.unlock(&pin("402917"), &secret, &ctx(3_000, "b")).unwrap_err();
    assert!(matches!(e, StoreError::Tampered(_)), "{e:?}");
    assert!(s2.is_locked());
    let st = s2.status(&ctx(3_000, "b")).unwrap();
    assert_eq!(st.retry_in_ms, HOSTILE_DELAY_MS, "the longest delay is armed");
    assert!(st.counters_verified, "the counters are signed again, by the device secret");
    assert_eq!(st.failed, 4, "the wipe is on at 5: one attempt left before it");
    // a second edit: the same answer, never an open door
    let mut backend = s2.into_backend();
    let mut m = header_map(&backend);
    edit(&mut m, "failed", Value::Integer(0.into()));
    edit(&mut m, "not_before", Value::Integer(0.into()));
    set_header(&mut backend, m);
    let mut s3 = Store::open(backend).unwrap();
    assert!(matches!(s3.unlock(&pin("402917"), &secret, &ctx(4_000, "b")), Err(StoreError::Tampered(_))));
    // within the delay nothing is tried; after it the right passcode opens, the wipe setting intact
    assert!(matches!(s3.unlock(&pin("402917"), &secret, &ctx(4_000 + HOSTILE_DELAY_MS - 1, "b")), Err(StoreError::TooSoon { .. })));
    s3.unlock(&pin("402917"), &secret, &ctx(4_000 + HOSTILE_DELAY_MS, "b")).unwrap();
    assert_eq!(s3.status(&ctx(5_000, "b")).unwrap().wipe_after, Some(5));
    assert_eq!(&s3.get("m", b"k").unwrap().unwrap()[..], b"v");
    // a third edit (failed set to 2 on a clean header), then a WRONG passcode after the delay: at 4 with the wipe at 5,
    // it erases
    s3.lock();
    let mut backend = s3.into_backend();
    let mut m = header_map(&backend);
    edit(&mut m, "failed", Value::Integer(2.into()));
    set_header(&mut backend, m);
    let mut s4 = Store::open(backend).unwrap();
    let t = 5_000 + HOSTILE_DELAY_MS; // after the unlock above (the "not before" counts from the latest time seen)
    assert!(matches!(s4.unlock(&pin("402917"), &secret, &ctx(t, "b")), Err(StoreError::Tampered(_))));
    assert_eq!(s4.unlock(&pin("000000"), &secret, &ctx(t + HOSTILE_DELAY_MS, "b")).unwrap_err(), StoreError::Wiped);
}

/// F2: the wipe turned off in the header (it is under the device-secret MAC too): the first attempt says tampered
/// with and arms the delay; and because the setting is also under the data-key MAC, even the right passcode opens
/// nothing afterwards (as in 0.1.1): whoever can write the file can only lose the person the store, never open it.
#[test]
fn the_wipe_turned_off_in_the_header_is_detected_while_locked() {
    let secret = SecretBytes::new([7; 32]);
    let policy = LockPolicy { window: UnlockWindow::EveryOpen, wipe_after: Some(5) };
    let s = Store::create(MemoryBackend::new(), &pin("402917"), &secret, KDF, policy, &ctx(1_000, "b")).unwrap();
    let mut backend = s.into_backend();
    let mut m = header_map(&backend);
    edit(&mut m, "wipe", Value::Integer(0.into()));
    set_header(&mut backend, m);
    let mut s2 = Store::open(backend).unwrap();
    assert!(matches!(s2.unlock(&pin("000000"), &secret, &ctx(2_000, "b")), Err(StoreError::Tampered(_))), "seen at once, while locked");
    assert_eq!(s2.status(&ctx(2_000, "b")).unwrap().retry_in_ms, HOSTILE_DELAY_MS);
    // forty guesses are not possible: every attempt within the delay is refused untried
    for i in 0..40 {
        assert!(matches!(s2.unlock(&pin("111111"), &secret, &ctx(2_000 + i, "b")), Err(StoreError::TooSoon { .. })));
    }
    // after the delay the right passcode meets the settings MAC: the store stays shut
    assert!(matches!(s2.unlock(&pin("402917"), &secret, &ctx(2_000 + HOSTILE_DELAY_MS, "b")), Err(StoreError::Tampered(_))));
    assert!(s2.is_locked());
}

/// F2 (b): with a monotonic clock, a wall clock moved forward by an hour does not end a delay; a wall clock set back
/// before the wrong attempt does not shorten it either (the "not before" counts from the latest time seen).
#[test]
fn a_clock_moved_forward_or_back_does_not_shorten_a_delay() {
    let secret = SecretBytes::new([7; 32]);
    let day = 86_400_000u64;
    let t0 = 10 * day; // the wall clock at the start
    let mut s = Store::create(MemoryBackend::new(), &pin("402917"), &secret, KDF, LockPolicy::default(), &ctx(t0, "b")).unwrap();
    s.lock();
    for i in 0..5 {
        let _ = s.unlock(&pin("000000"), &secret, &ctx_mono(t0 + 1_000 + i, "b", 50_000 + i));
    }
    assert!(matches!(s.unlock(&pin("000001"), &secret, &ctx_mono(t0 + 1_010, "b", 50_010)), Err(StoreError::TooSoon { .. })));
    // Settings -> Date & time: +1 h; the monotonic clock says 10 ms passed
    let e = s.unlock(&pin("000001"), &secret, &ctx_mono(t0 + 1_010 + 3_600_000, "b", 50_020)).unwrap_err();
    assert!(matches!(e, StoreError::TooSoon { retry_in_ms } if retry_in_ms > 29_000), "{e:?}");
    // the monotonic clock says 30 s passed: the delay is over (whatever the wall clock says: here it was set back)
    assert!(matches!(
        s.unlock(&pin("000001"), &secret, &ctx_mono(t0 + 1_000, "b", 80_010)),
        Err(StoreError::WrongPasscode { failed: 6, .. })
    ));
    // (6 wrong: 60 s) over on both clocks: the 7th wrong is counted, with a 5-minute delay
    let e = s.unlock(&pin("000001"), &secret, &ctx_mono(t0 + 200_000, "b", 200_000)).unwrap_err();
    assert!(matches!(e, StoreError::WrongPasscode { failed: 7, retry_in_ms: 300_000, .. }), "{e:?}");
    // the wall clock set BACK by a day, no monotonic clock given (a platform without one): the "not before" counts
    // from the latest time seen, so a clock set back and then forward again to the real time still waits
    assert!(matches!(s.unlock(&pin("000001"), &secret, &ctx(t0 + 200_000 - day, "b")), Err(StoreError::TooSoon { .. })));
    assert!(matches!(s.unlock(&pin("000001"), &secret, &ctx(t0 + 200_000 + 60_000, "b")), Err(StoreError::TooSoon { .. })));
    // a reboot with a pending delay (the monotonic clock starts over, the wall clock says the delay is over): the full
    // delay is armed again, once, on the new boot's monotonic clock
    let e = s.unlock(&pin("000001"), &secret, &ctx_mono(t0 + day, "b2", 1_000)).unwrap_err();
    assert!(matches!(e, StoreError::TooSoon { retry_in_ms: 300_000 }), "{e:?}");
    assert!(matches!(s.unlock(&pin("000001"), &secret, &ctx_mono(t0 + day + 299_000, "b2", 300_000)), Err(StoreError::TooSoon { .. })));
    s.unlock(&pin("402917"), &secret, &ctx_mono(t0 + day + 300_000, "b2", 301_000)).unwrap();
    assert_eq!(s.status(&ctx(t0 + day + 300_000, "b2")).unwrap().failed, 0);
}

/// F1: within a daily/weekly window, a copy of the store file plus the device secret does NOT open on another machine:
/// the cached unlock needs the session secret, which lives in the platform's volatile place (the kernel keyring, a
/// per-boot keystore item, this process's memory), never in the file. 0.1.1 kept everything needed in the header.
#[test]
fn a_copy_of_store_and_device_secret_does_not_open_without_the_passcode_inside_the_window() {
    let secret = SecretBytes::new([9; 32]);
    let policy = LockPolicy { window: UnlockWindow::Daily, wipe_after: None };
    let mut s = Store::create(MemoryBackend::new(), &pin("402917"), &secret, KDF, policy, &ctx(1_000, "real-boot-id")).unwrap();
    s.put("msg", b"1", b"the secret text").unwrap();
    s.lock();
    assert!(s.status(&ctx(5_000, "real-boot-id")).unwrap().resumable, "the owner's process may resume");
    s.resume(&secret, &ctx(5_000, "real-boot-id")).unwrap();
    s.lock();
    // the thief copies both files and reads the boot id out of the header
    let copy = s.backend().clone();
    let m = header_map(&copy);
    let Some(Value::Map(session)) = field(&m, "session") else { panic!("a cached unlock is in the header") };
    let boot =
        session.iter().find(|(k, _)| matches!(k, Value::Text(t) if t == "boot")).map(|(_, v)| v.as_text().unwrap().to_string()).unwrap();
    assert_eq!(boot, "real-boot-id");
    // on the thief's machine (another process: its own, empty, session store), within 24 h, with the boot id
    let mut t = Store::open(copy).unwrap();
    assert!(!t.status(&ctx(5_000, &boot)).unwrap().resumable);
    assert_eq!(t.resume(&secret, &ctx(5_000, &boot)).unwrap_err(), StoreError::NoSession, "the session secret is not in the file");
    assert!(t.is_locked());
    assert_eq!(t.get("msg", b"1").unwrap_err(), StoreError::Locked);
    // the passcode still opens it there (file + device secret + passcode)
    t.unlock(&pin("402917"), &secret, &ctx(6_000, &boot)).unwrap();
    assert_eq!(&t.get("msg", b"1").unwrap().unwrap()[..], b"the secret text");
    // a session store the platform supplies is used (a second store object over the same bytes, sharing it)
    struct Shared(std::sync::Arc<MemorySessionKeys>);
    impl SessionKeyStore for Shared {
        fn put(&self, n: &str, s: &[u8; 32], ttl: u64) -> Result<()> {
            self.0.put(n, s, ttl)
        }
        fn get(&self, n: &str) -> Result<Option<zeroize::Zeroizing<[u8; 32]>>> {
            self.0.get(n)
        }
        fn remove(&self, n: &str) -> Result<()> {
            self.0.remove(n)
        }
    }
    let keyring = std::sync::Arc::new(MemorySessionKeys::new());
    let mut a = Store::open(s.into_backend()).unwrap();
    a.set_session_keys(Box::new(Shared(keyring.clone())));
    a.unlock(&pin("402917"), &secret, &ctx(7_000, "real-boot-id")).unwrap();
    a.lock();
    let mut b = Store::open(a.backend().clone()).unwrap();
    b.set_session_keys(Box::new(Shared(keyring.clone())));
    b.resume(&secret, &ctx(8_000, "real-boot-id")).unwrap();
    assert_eq!(&b.get("msg", b"1").unwrap().unwrap()[..], b"the secret text", "another process of the same device, same boot");
    // lock_hard removes the session secret from the shared place too
    b.lock_hard().unwrap();
    let mut c = Store::open(b.backend().clone()).unwrap();
    c.set_session_keys(Box::new(Shared(keyring)));
    assert_eq!(c.resume(&secret, &ctx(9_000, "real-boot-id")).unwrap_err(), StoreError::NoSession);
}

/// F10: a record rolled back to an older ciphertext (a restored backup, a thief's edit), or a deleted one put back, is
/// seen at the next unlock: the header's generation and record-set digest are under the data-key MAC.
#[test]
fn a_rolled_back_record_is_detected() {
    let secret = SecretBytes::new([7; 32]);
    let mut s = Store::create(MemoryBackend::new(), &pin("402917"), &secret, KDF, LockPolicy::default(), &ctx(1, "b")).unwrap();
    s.put("state", b"device", b"epoch-1").unwrap();
    s.flush().unwrap();
    let before = s.backend().clone();
    let g1 = s.generation().unwrap();
    s.put("state", b"device", b"epoch-2").unwrap();
    s.flush().unwrap();
    assert!(s.generation().unwrap() > g1, "every flush of changed records is a new generation");
    assert_eq!(&s.get("state", b"device").unwrap().unwrap()[..], b"epoch-2");
    s.lock();
    // the old record bytes put back under the same name
    let mut rolled = s.backend().clone();
    let (name, old) = before.records().iter().find(|(k, _)| k.starts_with("r/")).map(|(k, v)| (k.clone(), v.clone())).unwrap();
    rolled.put(&name, &old).unwrap();
    let mut t = Store::open(rolled).unwrap();
    let e = t.unlock(&pin("402917"), &secret, &ctx(2, "b")).unwrap_err();
    assert!(matches!(e, StoreError::Tampered(ref w) if w.contains("record")), "{e:?}");
    assert!(t.is_locked());
    // the whole older file (header and records of generation g1, consistent) opens: without a floor that is not seen...
    let mut t = Store::open(before.clone()).unwrap();
    t.unlock(&pin("402917"), &secret, &ctx(3, "b")).unwrap();
    assert_eq!(&t.get("state", b"device").unwrap().unwrap()[..], b"epoch-1");
    // ...but a device that keeps a generation floor refuses it (the apps bind it to the Keystore / Keychain)
    struct Floored(SecretBytes, std::cell::Cell<Option<u64>>);
    impl DeviceSecret for Floored {
        fn mix(&self, c: &[u8; 32]) -> Result<[u8; 32]> {
            self.0.mix(c)
        }
        fn floor(&self) -> Result<Option<u64>> {
            Ok(self.1.get())
        }
        fn set_floor(&self, g: u64) -> Result<()> {
            self.1.set(Some(self.1.get().unwrap_or(0).max(g)));
            Ok(())
        }
    }
    let floored = Floored(SecretBytes::new([7; 32]), std::cell::Cell::new(None));
    let mut live = Store::open(s.into_backend()).unwrap();
    live.unlock(&pin("402917"), &floored, &ctx(4, "b")).unwrap();
    live.put("state", b"device", b"epoch-3").unwrap();
    live.flush_with(&floored).unwrap();
    let floor = floored.1.get().unwrap();
    assert_eq!(floor, live.generation().unwrap());
    let mut old = Store::open(before).unwrap();
    let e = old.unlock(&pin("402917"), &floored, &ctx(5, "b")).unwrap_err();
    assert!(matches!(e, StoreError::Tampered(ref w) if w.contains("older")), "{e:?}");
    // a long-running process (serve) that reloads a file rolled back under it: refused, locked
    let mut r = Store::open(live.backend().clone()).unwrap();
    r.unlock(&pin("402917"), &secret, &ctx(6, "b")).unwrap();
    let mut rolled = live.backend().clone();
    let (name, _) = rolled.records().iter().find(|(k, _)| k.starts_with("r/")).map(|(k, v)| (k.clone(), v.clone())).unwrap();
    rolled.delete(&name).unwrap();
    assert!(matches!(r.reload(rolled), Err(StoreError::Tampered(_))));
    assert!(r.is_locked());
}

/// F13: a header that asks for more than 256 MiB of Argon2id memory is refused at open as tampered with (0.1.1 would
/// have allocated up to a gigabyte).
#[test]
fn argon2_memory_above_256_mib_in_a_header_is_refused_at_open() {
    let secret = SecretBytes::new([7; 32]);
    let s = Store::create(MemoryBackend::new(), &pin("402917"), &secret, KDF, LockPolicy::default(), &ctx(1, "b")).unwrap();
    let mut backend = s.into_backend();
    let mut m = header_map(&backend);
    edit(&mut m, "m", Value::Integer((1u64 << 20).into()));
    set_header(&mut backend, m);
    assert!(matches!(Store::<MemoryBackend>::open(backend), Err(StoreError::Tampered(_))));
    assert!(KdfParams { m_kib: 1 << 20, t: 3, p: 1 }.check().is_err());
    assert!(KdfParams { m_kib: 1 << 18, t: 3, p: 1 }.check().is_ok());
}

/// A store written by 0.1.1 (format v1; the records of `tests/fixtures/v1-store.txt` were dumped from the unmodified
/// 0.1.1 code: pin 402917, device secret [7; 32], Argon2id at the floor, daily window, wipe after 8) opens, reads, and
/// is upgraded to v2 at its first unlock: the counters get their MAC, the records their digest, generation 1.
#[test]
fn a_v1_store_of_0_1_1_opens_and_is_upgraded() {
    let mut backend = MemoryBackend::new();
    for line in include_str!("fixtures/v1-store.txt").lines() {
        let (name, hex) = line.split_once(' ').unwrap();
        let bytes: Vec<u8> = (0..hex.len()).step_by(2).map(|i| u8::from_str_radix(&hex[i..i + 2], 16).unwrap()).collect();
        backend.put(name, &bytes).unwrap();
    }
    let m = header_map(&backend);
    assert_eq!(field(&m, "v"), Some(&Value::Integer(1.into())));
    assert!(field(&m, "cmac").is_none() && field(&m, "gen").is_none());
    let secret = SecretBytes::new([7; 32]);
    let mut s = Store::open(backend).unwrap();
    let st = s.status(&ctx(1_700_000_000_000, "fixture-boot")).unwrap();
    assert_eq!((st.generation, st.counters_verified, st.window, st.wipe_after), (0, false, UnlockWindow::Daily, Some(8)));
    // the v1 cached unlock (in the header alone) is not honoured: its session secret was never in a volatile place
    assert_eq!(s.resume(&secret, &ctx(1_700_000_000_000, "fixture-boot")).unwrap_err(), StoreError::NoSession);
    // a wrong passcode counts under the v1 rules until the upgrade; the right one opens and upgrades
    assert!(matches!(
        s.unlock(&pin("000000"), &secret, &ctx(1_700_000_000_001, "fixture-boot")),
        Err(StoreError::WrongPasscode { failed: 1, .. })
    ));
    s.unlock(&pin("402917"), &secret, &ctx(1_700_000_000_002, "fixture-boot")).unwrap();
    assert_eq!(&s.get("state", b"device").unwrap().unwrap()[..], b"the device state of 0.1.1");
    assert_eq!(&s.get("msg:g1", &1u64.to_be_bytes()).unwrap().unwrap()[..], b"{\"text\":\"hello from 0.1.1\"}");
    assert_eq!(search::search(&s, "hello").unwrap(), vec![b"m1".to_vec()]);
    let st = s.status(&ctx(1_700_000_000_003, "fixture-boot")).unwrap();
    assert_eq!((st.generation, st.counters_verified, st.failed), (1, true, 0));
    let m = header_map(s.backend());
    assert_eq!(field(&m, "v"), Some(&Value::Integer(2.into())));
    assert!(field(&m, "cmac").is_some() && field(&m, "gen").is_some() && field(&m, "rdig").is_some());
    // from now on it is a v2 store: an edit of the counters is detected, a rolled-back record too
    s.put("msg:g1", &2u64.to_be_bytes(), b"written after the upgrade").unwrap();
    s.lock();
    let mut b = s.into_backend();
    let mut m = header_map(&b);
    edit(&mut m, "failed", Value::Integer(3.into()));
    set_header(&mut b, m);
    let mut s = Store::open(b).unwrap();
    assert!(matches!(s.unlock(&pin("402917"), &secret, &ctx(1_700_000_000_004, "fixture-boot")), Err(StoreError::Tampered(_))));
}

/// The pieces the platforms see: the counter challenge is one per device, the status says whether the counters were
/// checked, and a two-step unlock without the counter key is refused with a clear error.
#[test]
fn the_two_step_path_needs_the_counter_key_first() {
    let secret = SecretBytes::new([7; 32]);
    let s = Store::create(MemoryBackend::new(), &pin("402917"), &secret, KDF, LockPolicy::default(), &ctx(1, "b")).unwrap();
    let mut t = Store::open(s.into_backend()).unwrap();
    let e = t.begin_unlock(&pin("402917"), &ctx(2, "b")).err().unwrap();
    assert!(matches!(e, StoreError::DeviceSecret(ref w) if w.contains("prime")), "{e:?}");
    assert_eq!(t.resume_challenge(&ctx(2, "b")).unwrap_err(), e);
    t.set_counter_key(&secret.mix(&counter_challenge()).unwrap(), &ctx(2, "b")).unwrap();
    assert!(t.status(&ctx(2, "b")).unwrap().counters_verified);
    let p = t.begin_unlock(&pin("402917"), &ctx(2, "b")).unwrap();
    let mixed = secret.mix(&p.challenge()).unwrap();
    t.finish_unlock(p, &mixed, None, &ctx(2, "b")).unwrap();
    assert!(!t.is_locked());
    // another device's answer to the counter challenge: tampered with
    let mut u = Store::open(t.into_backend()).unwrap();
    assert!(matches!(
        u.set_counter_key(&SecretBytes::new([1; 32]).mix(&counter_challenge()).unwrap(), &ctx(3, "b")),
        Err(StoreError::Tampered(_))
    ));
}
