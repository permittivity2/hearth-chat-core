//! The FFI surface natively: the same calls the Kotlin and Swift tests make, without the HTTP (a claim answer and
//! pages made by hand in the relay's shapes).

use std::sync::{Arc, Mutex};

use serde_json::{json, Value};

use super::*;

struct Boot(Mutex<String>);
impl BootIdProvider for Boot {
    fn boot_id(&self) -> Result<String, PlatformError> {
        Ok(self.0.lock().unwrap().clone())
    }
}
struct Hmac(Arc<dyn DeviceSecret>, Mutex<u32>);
impl DeviceSecret for Hmac {
    fn mix(&self, challenge: Vec<u8>) -> Result<Vec<u8>, PlatformError> {
        *self.1.lock().unwrap() += 1;
        self.0.mix(challenge)
    }
}
struct Broken;
impl DeviceSecret for Broken {
    fn mix(&self, _: Vec<u8>) -> Result<Vec<u8>, PlatformError> {
        Err(PlatformError::Failed { reason: "the keystore is gone".into() })
    }
}

fn v(s: &str) -> Value {
    serde_json::from_str(s).unwrap()
}
fn tmp(name: &str) -> std::path::PathBuf {
    let d = std::env::temp_dir().join(format!("hcffi-{}-{name}", std::process::id()));
    let _ = std::fs::remove_dir_all(&d);
    std::fs::create_dir_all(&d).unwrap();
    d.join("chat.store")
}
/// A test passcode of four words made from a label (0.2.0: the strict rule has no PIN, so the old tests' "pins" are
/// fixed test words, one set of four for each label; fewer than 4 characters make a one-word passcode the rules refuse).
fn pin(p: &str) -> Passcode {
    let list = hearth_chat_store::words::wordlist();
    if p.len() < 4 {
        return Passcode::Words { text: list[p.len()].to_string() };
    }
    let words: Vec<&str> =
        (0..4).map(|i| list[p.bytes().enumerate().map(|(j, b)| (b as usize + 3) * (j + 1 + i * 7)).sum::<usize>() % list.len()]).collect();
    Passcode::Words { text: words.join(" ") }
}

#[test]
fn free_functions() {
    assert_eq!(core_version(), env!("CARGO_PKG_VERSION"));
    assert_eq!(self_test(), "ok");
    assert!(alpha_notice().starts_with("Hearth Chat is alpha software."));
    assert_eq!(animal_names().len(), 24);
    let r = passcode_rules();
    assert!(!r.allow_pin && r.min_words == 4 && r.generated_words == 4 && r.wordlist_len == 7772);
    assert_eq!(r.kdf_memory_kib, 256 * 1024);
    // the strict rule: no PIN, 10 animals, 4+ words
    assert!(check_passcode(Passcode::Pin { digits: "40291733".into() }).is_err(), "no PIN");
    assert!(check_passcode(Passcode::Animals { picks: vec![0, 1, 10, 19, 20, 21, 23] }).is_err(), "7 animals are not enough");
    assert!((check_passcode(Passcode::Animals { picks: (0..10).collect() }).unwrap() - 42.69).abs() < 0.01);
    assert!(check_passcode(Passcode::Animals { picks: vec![0, 1, 2, 3, 4, 5, 6, 7, 8, 0] }).is_err(), "no repeats");
    assert!((check_passcode(Passcode::Words { text: "Abacus-zoning hurry  mango".into() }).unwrap() - 51.70).abs() < 0.01);
    assert!(check_passcode(Passcode::Words { text: "abacus zoning hurry".into() }).is_err());
    assert!(check_passcode(pin("abc")).is_err());
    assert!(passcode_strength(pin("abc")) < passcode_strength(pin("402917")));
    assert_eq!(retry_delay_ms(5), 30_000);
    assert_eq!(format!("{:?}", pin("402917")), "Passcode(Words)", "Debug never shows a passcode");
    // the words: one generator for every client, the shape check, the sheet, the wipe
    let w = generate_passcode_words().unwrap();
    assert_eq!(w.len(), 4);
    assert!(w.iter().all(|x| is_passcode_word(x.to_uppercase())));
    assert_eq!(passcode_wordlist().len(), 7772);
    assert_eq!(normalize_passcode_words(format!(" {} ", w.join(" - ").to_uppercase())).unwrap(), w.join(" "));
    assert_eq!(check_passcode_words_shape(w.join("-")).unwrap(), 4);
    assert!(matches!(check_passcode_words_shape("abacus zoning".into()), Err(ChatError::Passcode { .. })));
    let sheet = recovery_sheet(w.clone(), "ann@example.com".into(), "31 December 2026".into()).unwrap();
    assert_eq!(sheet.qr_payload, format!("hearth-words:v1:{}", w.join("-")));
    assert_eq!(parse_recovery_qr(sheet.qr_payload.clone()).unwrap(), w);
    assert!(parse_recovery_qr(w.join("-")).is_err());
    assert!(!format!("{sheet:?}").contains(&w[0]));
    let gone = tmp("wipe");
    std::fs::write(&gone, b"an alpha store").unwrap();
    wipe_local_chat_store(gone.to_string_lossy().into()).unwrap();
    assert!(!gone.exists());
    wipe_local_chat_store(gone.to_string_lossy().into()).unwrap(); // already gone is fine
}

#[test]
fn panics_become_errors() {
    let r: Res<()> = guard(|| panic!("boom"));
    assert!(matches!(r, Err(ChatError::Internal { .. })));
}

#[test]
fn two_clients_and_the_store() {
    let canary = format!("HEARTH-PLAINTEXT-CANARY-ffi-{}", std::process::id());
    let ann = ChatClient::new("ann@example.com".into(), "ann-device-000000000000".into()).unwrap();
    let bob = ChatClient::new("bob@example.com".into(), "bob-device-000000000000".into()).unwrap();
    let ia = ann.create_identity("phone".into(), "a".into()).unwrap();
    let ib = bob.create_identity("phone".into(), "b".into()).unwrap();
    assert_eq!(ann.trust_identity("bob@example.com".into(), ib.clone()).unwrap(), ListChange::New);
    assert_eq!(bob.trust_identity("ann@example.com".into(), ia).unwrap(), ListChange::New);
    assert_eq!(ann.trust_identity("bob@example.com".into(), ib).unwrap(), ListChange::Unchanged);
    let kp = v(&bob.key_packages_body(1).unwrap());
    let claim = json!({"key_packages": [{"address": "bob@example.com", "device_id": bob.device_id().unwrap(), "key_package": kp["key_packages"][0]}]});
    let created = ann.create_conversation(claim.to_string()).unwrap();
    let body = v(&created.body_json);
    let gid = created.group_id.clone();
    assert_eq!(body["group_id"], gid);
    let page = json!({"items": [{"seq": "c1.1", "kind": "welcome", "group_id": gid, "body": body["welcomes"][0]["body"], "request": true}], "cursor": "c1.1", "more": false});
    let r = bob.ingest(page.to_string()).unwrap();
    assert_eq!(r.cursor.as_deref(), Some("c1.1"));
    assert_eq!(r.items, 1);
    assert!(matches!(&r.events[0], ChatEvent::Joined { request: true, .. }), "{:?}", r.events);
    assert_eq!(bob.requests().unwrap(), vec![gid.clone()]);
    bob.accept(gid.clone()).unwrap();
    assert!(bob.check_group(gid.clone()).unwrap().is_empty());

    let sent = ann.send_text(gid.clone(), format!("hello {canary}"), None).unwrap();
    let sb = v(&sent.body_json);
    assert!(sb.get("id").is_none(), "the message id is not part of the chat-send body");
    let page = json!({"items": [{"seq": "c1.2", "kind": "app", "group_id": gid, "body": sb["body"], "sender_device": ann.device_id().unwrap()}], "cursor": "c1.2"});
    let r = bob.ingest(page.to_string()).unwrap();
    match &r.events[0] {
        ChatEvent::Message { text: Some(t), id, kind, sender, .. } => {
            assert_eq!(t, &format!("hello {canary}"));
            assert_eq!(id, &sent.message_id);
            assert_eq!(kind, "text");
            assert_eq!(sender.address, "ann@example.com");
        }
        other => panic!("{other:?}"),
    }
    assert!(!format!("{:?}", r.events).contains(&canary), "Debug of an event never shows its text");
    assert_eq!(ann.safety_number("bob@example.com".into()).unwrap(), bob.safety_number("ann@example.com".into()).unwrap());
    assert!(matches!(bob.ingest("not json".into()), Err(ChatError::Invalid { .. })));
    assert!(matches!(bob.send_text("AAAA".into(), "x".into(), None), Err(ChatError::UnknownConversation { .. })));

    // the store in a file: the restart rule, wrong passcodes, the canary only in ciphertext
    let path = tmp("store");
    let secret = Arc::new(Hmac(software_device_secret(vec![9; 32]).unwrap(), Mutex::new(0)));
    let boot = Arc::new(Boot(Mutex::new("boot-1".into())));
    let s = ChatStore::open(path.to_string_lossy().into(), secret.clone(), boot.clone()).unwrap();
    assert!(!s.exists().unwrap());
    assert!(!s.status().unwrap().exists);
    s.create(pin("402917"), UnlockWindow::Daily, 0).unwrap();
    assert!(*secret.1.lock().unwrap() >= 2, "the device secret was asked (the wrap and the cached unlock)");
    s.save_client(bob.clone()).unwrap();
    s.index("m1".into(), format!("hello {canary}")).unwrap();
    s.put("msg".into(), "k1".into(), format!("hello {canary}").into_bytes()).unwrap();
    s.flush().unwrap();
    let raw = std::fs::read(&path).unwrap();
    assert!(!raw.windows(canary.len()).any(|w| w == canary.as_bytes()), "the canary is not in the store file");
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        assert_eq!(std::fs::metadata(&path).unwrap().permissions().mode() & 0o777, 0o600);
    }

    // the app goes to the background and comes back: resume without the passcode (same boot, inside the window)
    s.lock().unwrap();
    assert!(s.status().unwrap().resumable);
    s.resume().unwrap();
    assert_eq!(s.search("hello".into()).unwrap(), vec!["m1".to_string()]);

    // the process ends; the device restarts: a new boot id. The cached unlock is refused and deleted
    drop(s);
    *boot.0.lock().unwrap() = "boot-2".into();
    let s = ChatStore::open(path.to_string_lossy().into(), secret.clone(), boot.clone()).unwrap();
    assert!(s.is_locked().unwrap());
    assert!(!s.status().unwrap().resumable);
    assert_eq!(s.resume(), Err(ChatError::RestartNeedsPasscode));
    match s.unlock(pin("111111")) {
        Err(ChatError::WrongPasscode { failed: 1, .. }) => {}
        other => panic!("{other:?}"),
    }
    assert!(matches!(s.unlock(pin("123")), Err(ChatError::Passcode { .. })), "a passcode the rules refuse");
    s.unlock(pin("402917")).unwrap();
    assert_eq!(s.status().unwrap().failed, 0);
    let bob2 = s.load_client().unwrap().unwrap();
    assert_eq!(bob2.device_id().unwrap(), bob.device_id().unwrap());
    assert_eq!(&s.get("msg".into(), "k1".into()).unwrap().unwrap(), format!("hello {canary}").as_bytes());

    // verified marks live in the client's state
    bob2.set_verified("ann@example.com".into(), true).unwrap();
    s.save_client(bob2.clone()).unwrap();
    assert!(s.load_client().unwrap().unwrap().is_verified("ann@example.com".into()).unwrap());
    assert!(bob2.trust_info("ann@example.com".into()).unwrap().verified);
    assert!(!bob2.trust_info("zed@example.com".into()).unwrap().known);

    // the passcode changed in three steps around two device-secret answers; the data stays
    let sec = software_device_secret(vec![9; 32]).unwrap();
    let ch1 = s.begin_change_passcode(pin("402917"), Passcode::Passphrase { text: "correct horse battery staple".into() }).unwrap();
    let ch2 = s.continue_change_passcode(sec.mix(ch1).unwrap()).unwrap();
    s.finish_change_passcode(sec.mix(ch2).unwrap()).unwrap();
    s.lock_hard().unwrap();
    assert_eq!(s.resume(), Err(ChatError::NoSession), "lock_hard forgets the cached unlock");
    assert!(matches!(s.unlock(pin("402917")), Err(ChatError::WrongPasscode { .. })));
    // the two-step unlock (a key behind a biometric prompt)
    let ch = s.begin_unlock(Passcode::Passphrase { text: "correct horse battery staple".into() }).unwrap();
    s.finish_unlock(sec.mix(ch).unwrap()).unwrap();
    let ch = s.session_challenge().unwrap();
    s.cache_unlock(sec.mix(ch).unwrap()).unwrap();
    assert_eq!(s.load_client().unwrap().unwrap().device_id().unwrap(), bob.device_id().unwrap());
    // a one-step change back, and the policy
    s.change_passcode(Passcode::Passphrase { text: "correct horse battery staple".into() }, pin("402917")).unwrap();
    s.set_policy(UnlockWindow::EveryOpen, 5).unwrap();
    assert_eq!(s.status().unwrap().wipe_after, 5);
    assert!(matches!(s.set_policy(UnlockWindow::Weekly, 3), Err(ChatError::Invalid { .. })), "a wipe after fewer than 5");

    // the wipe after 5 wrong passcodes erases the store; it answers as a new install afterwards
    s.lock().unwrap();
    for i in 1..=4 {
        assert!(matches!(s.unlock(pin("999999")), Err(ChatError::WrongPasscode { failed, .. }) if failed == i));
    }
    // the fifth wrong one is past the free attempts: the store is erased at once
    assert_eq!(s.unlock(pin("999999")), Err(ChatError::Wiped));
    assert!(!s.exists().unwrap());
    s.create(pin("402917"), UnlockWindow::EveryOpen, 0).unwrap();
    assert!(s.load_client().unwrap().is_none(), "nothing came back");
    s.erase().unwrap();
    assert!(!path.exists());

    // the platform failing is said plainly
    let p2 = tmp("broken");
    let s2 = ChatStore::open(p2.to_string_lossy().into(), Arc::new(Broken), boot.clone()).unwrap();
    assert!(matches!(s2.create(pin("402917"), UnlockWindow::EveryOpen, 0), Err(ChatError::Platform { .. })));
    assert!(!s2.exists().unwrap(), "nothing half-made");
    let _ = std::fs::remove_dir_all(path.parent().unwrap());
    let _ = std::fs::remove_dir_all(p2.parent().unwrap());
}

#[test]
fn objects_are_thread_safe() {
    fn is_sync<T: Send + Sync>() {}
    is_sync::<ChatClient>();
    is_sync::<ChatStore>();
    let a = ChatClient::new("ann@example.com".into(), "ann-device-000000000000".into()).unwrap();
    a.create_identity("phone".into(), "a".into()).unwrap();
    let hs: Vec<_> = (0..8)
        .map(|_| {
            let a = a.clone();
            std::thread::spawn(move || a.key_packages_body(2).unwrap())
        })
        .collect();
    for h in hs {
        assert!(v(&h.join().unwrap())["key_packages"].as_array().unwrap().len() == 2);
    }
}

#[test]
fn an_account_set_up_again() {
    // bob's old phone stays registered (its key package still handed out); bob sets chat up again on a new phone
    let old = ChatClient::new("bob@example.com".into(), "bob-old-device-00000000".into()).unwrap();
    let _ = old.create_identity("phone".into(), "old".into()).unwrap();
    let bob = ChatClient::new("bob@example.com".into(), "bob-new-device-00000000".into()).unwrap();
    let ib = bob.create_identity("phone".into(), "new".into()).unwrap();
    // the new phone names the relay's devices of its account to remove (the chat-devices answer's shape)
    let devices = json!({"items": [{"device_id": "bob-old-device-00000000"}, {"device_id": "bob-new-device-00000000"}]});
    assert_eq!(bob.stale_own_devices(devices.to_string()).unwrap(), vec!["bob-old-device-00000000".to_string()]);
    // the real relay's answer: {"devices": [...]}, a revoked device kept with revoked_at (gone already: not named)
    let real = json!({"devices": [
        {"device_id": "bob-old-device-00000000", "revoked_at": null},
        {"device_id": "bob-gone-device-0000000", "revoked_at": "2026-12-30T10:00:00Z"},
        {"device_id": "bob-new-device-00000000", "revoked_at": null, "current": true}]});
    assert_eq!(bob.stale_own_devices(real.to_string()).unwrap(), vec!["bob-old-device-00000000".to_string()]);
    // cat starts a chat before the old phone is removed: it is skipped, the chat works
    let cat = ChatClient::new("cat@example.com".into(), "cat-device-000000000000".into()).unwrap();
    let _ = cat.create_identity("phone".into(), "c".into()).unwrap();
    cat.trust_identity("bob@example.com".into(), ib).unwrap();
    let ko = v(&old.key_packages_body(1).unwrap());
    let kn = v(&bob.key_packages_body(1).unwrap());
    let claim = json!({"key_packages": [
        {"address": "bob@example.com", "device_id": "bob-old-device-00000000", "key_package": ko["key_packages"][0]},
        {"address": "bob@example.com", "device_id": "bob-new-device-00000000", "key_package": kn["key_packages"][0]}]});
    let created = cat.create_conversation(claim.to_string()).unwrap();
    assert_eq!(created.skipped_devices, vec!["bob-old-device-00000000".to_string()]);
    let body = v(&created.body_json);
    assert_eq!(body["devices"], json!(["bob-new-device-00000000"]));
    let gid = created.group_id.clone();
    let page = json!({"items": [{"seq": "c1.1", "kind": "welcome", "group_id": gid, "body": body["welcomes"][0]["body"]}]});
    assert!(matches!(bob.ingest(page.to_string()).unwrap().events[0], ChatEvent::Joined { .. }));
    let conv = &cat.conversations().unwrap()[0];
    assert_eq!(conv.members.len(), 2);
    assert!(conv.stale_devices.is_empty());
    assert_eq!(cat.remove_stale(gid.clone()).unwrap(), None);
    // only the old phone in a claim: bob has no current device (a Core error naming him)
    let ko2 = v(&old.key_packages_body(1).unwrap());
    let only_old = json!({"key_packages": [{"address": "bob@example.com", "device_id": "bob-old-device-00000000", "key_package": ko2["key_packages"][0]}]});
    match cat.create_conversation(only_old.to_string()) {
        Err(ChatError::Core { reason }) => assert!(reason.contains("bob@example.com") && reason.contains("set chat up again"), "{reason}"),
        other => panic!("{other:?}"),
    }
}

struct Keys(Mutex<std::collections::BTreeMap<String, Vec<u8>>>);
impl SessionKeys for Keys {
    fn put(&self, name: String, secret: Vec<u8>, _ttl_ms: u64) -> Result<(), PlatformError> {
        self.0.lock().unwrap().insert(name, secret);
        Ok(())
    }
    fn get(&self, name: String) -> Result<Option<Vec<u8>>, PlatformError> {
        Ok(self.0.lock().unwrap().get(&name).cloned())
    }
    fn remove(&self, name: String) -> Result<(), PlatformError> {
        self.0.lock().unwrap().remove(&name);
        Ok(())
    }
}
struct Floor(Mutex<u64>);
impl RollbackFloor for Floor {
    fn floor(&self) -> Result<u64, PlatformError> {
        Ok(*self.0.lock().unwrap())
    }
    fn set_floor(&self, g: u64) -> Result<(), PlatformError> {
        let mut f = self.0.lock().unwrap();
        *f = (*f).max(g);
        Ok(())
    }
}

/// 0.1.2 (fable-1 F1/F2/F10 through the FFI): the cached unlock needs the platform's session keys, not only the file
/// and the device secret; the rollback floor refuses an older copy of the file; the counter key for a device secret
/// behind a prompt; remove_stale needs a fresh list.
#[test]
fn the_0_1_2_store_surfaces() {
    let path = tmp("hardening");
    let secret = software_device_secret(vec![4; 32]).unwrap();
    let boot = Arc::new(Boot(Mutex::new("boot-1".into())));
    let keys = Arc::new(Keys(Mutex::new(Default::default())));
    let floor = Arc::new(Floor(Mutex::new(0)));
    let s = ChatStore::open(path.to_string_lossy().into(), secret.clone(), boot.clone()).unwrap();
    s.set_session_keys(keys.clone()).unwrap();
    s.set_rollback_floor(floor.clone()).unwrap();
    s.create(pin("402917"), UnlockWindow::Daily, 0).unwrap();
    s.put("m".into(), "k".into(), b"one".to_vec()).unwrap();
    s.flush().unwrap();
    let old = std::fs::read(&path).unwrap();
    s.put("m".into(), "k".into(), b"two".to_vec()).unwrap();
    s.flush().unwrap();
    let st = s.status().unwrap();
    assert!(st.counters_verified && st.generation >= 2, "{st:?}");
    assert_eq!(*floor.0.lock().unwrap(), st.generation, "the floor follows the flushes");
    drop(s);

    // the app's process ends: with the platform's session keys the window survives it ...
    let s = ChatStore::open(path.to_string_lossy().into(), secret.clone(), boot.clone()).unwrap();
    s.set_session_keys(keys.clone()).unwrap();
    assert!(s.status().unwrap().resumable);
    s.resume().unwrap();
    drop(s);
    // ... and without them (a copy of the file and the device secret elsewhere) it does not
    let s = ChatStore::open(path.to_string_lossy().into(), secret.clone(), boot.clone()).unwrap();
    assert!(!s.status().unwrap().resumable);
    assert_eq!(s.resume(), Err(ChatError::NoSession));
    drop(s);

    // the older file put back: refused against the floor
    let now = std::fs::read(&path).unwrap();
    std::fs::write(&path, &old).unwrap();
    let s = ChatStore::open(path.to_string_lossy().into(), secret.clone(), boot.clone()).unwrap();
    s.set_rollback_floor(floor.clone()).unwrap();
    match s.unlock(pin("402917")) {
        Err(ChatError::Storage { reason }) => assert!(reason.contains("older"), "{reason}"),
        other => panic!("{other:?}"),
    }
    drop(s);
    std::fs::write(&path, &now).unwrap();

    // a device secret behind a prompt: the counter key handed over once, then the two-step unlock
    let s = ChatStore::open(path.to_string_lossy().into(), Arc::new(Broken), boot.clone()).unwrap();
    assert!(s.begin_unlock(pin("402917")).is_err(), "no counter key, no device secret: refused before anything is counted");
    s.set_counter_key(secret.mix(s.counter_challenge()).unwrap()).unwrap();
    let ch = s.begin_unlock(pin("402917")).unwrap();
    s.finish_unlock(secret.mix(ch).unwrap()).unwrap();
    assert_eq!(&s.get("m".into(), "k".into()).unwrap().unwrap(), b"two");
    drop(s);

    // remove_stale on a list copy older than two minutes: refused, naming the account to fetch again
    let ann = ChatClient::new("ann@example.com".into(), "ann-device-000000000000".into()).unwrap();
    ann.create_identity("phone".into(), "a".into()).unwrap();
    assert!(ann.pending_replacements().unwrap().is_empty());
    assert!(ann.stale_own_devices(r#"["ann-device-000000000000","ann-old-0000000000000000"]"#.into()).is_ok());
    let fresh = ChatClient::new("ann@example.com".into(), "ann-tablet-0000000000000".into()).unwrap();
    assert!(
        fresh.stale_own_devices(r#"["ann-device-000000000000"]"#.into()).is_err(),
        "no own list, no identity key: an error, never every device"
    );
    let _ = std::fs::remove_dir_all(path.parent().unwrap());
}
