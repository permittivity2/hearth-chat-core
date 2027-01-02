//! The FFI surface natively: the same calls the Kotlin and Swift tests make, without the HTTP (a claim answer and
//! pages made by hand in the relay's shapes).

use serde_json::{json, Value};

use super::*;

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
    assert_eq!(retry_delay_ms(5), 0, "deprecated and inert since 0.3.0");
    assert_eq!((r.free_attempts, r.min_wipe_after), (0, 0));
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

    // the store in a file, locked by a device key: nothing typed, the canary only in ciphertext
    let path = tmp("store");
    let key = generate_device_key().unwrap();
    assert_eq!(key.len(), 32);
    assert_ne!(key, generate_device_key().unwrap());
    let s = ChatStore::open(path.to_string_lossy().into()).unwrap();
    assert!(!s.exists().unwrap());
    assert_eq!(s.format().unwrap(), StoreKind::Absent);
    assert_eq!(s.open_with_device_key(key.clone()), Err(ChatError::StoreMissing));
    assert!(matches!(s.create_with_device_key(vec![1; 31]), Err(ChatError::Platform { .. })), "a key is 32 bytes");
    s.create_with_device_key(key.clone()).unwrap();
    assert!(s.is_open().unwrap());
    assert_eq!(s.create_with_device_key(key.clone()), Err(ChatError::StoreExists));
    s.save_client(bob.clone()).unwrap();
    s.index("m1".into(), format!("hello {canary}")).unwrap();
    s.put("msg".into(), "k1".into(), format!("hello {canary}").into_bytes()).unwrap();
    s.flush().unwrap();
    let raw = std::fs::read(&path).unwrap();
    assert!(!raw.windows(canary.len()).any(|w| w == canary.as_bytes()), "the canary is not in the store file");
    assert!(!raw.windows(32).any(|w| w == &key[..]), "the device key is not in the store file");
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        assert_eq!(std::fs::metadata(&path).unwrap().permissions().mode() & 0o777, 0o600);
    }
    assert_eq!(s.search("hello".into()).unwrap(), vec!["m1".to_string()]);

    // the process ends and the app starts again: the same key opens it at once; another key does not, and counts nothing
    drop(s);
    let s = ChatStore::open(path.to_string_lossy().into()).unwrap();
    assert_eq!(s.format().unwrap(), StoreKind::Current);
    assert!(!s.is_open().unwrap());
    assert_eq!(s.get("msg".into(), "k1".into()), Err(ChatError::StoreMissing), "nothing is readable before the key");
    for _ in 0..10 {
        assert_eq!(s.open_with_device_key(generate_device_key().unwrap()), Err(ChatError::WrongDeviceKey));
    }
    s.open_with_device_key(key.clone()).unwrap();
    let bob2 = s.load_client().unwrap().unwrap();
    assert_eq!(bob2.device_id().unwrap(), bob.device_id().unwrap());
    assert_eq!(&s.get("msg".into(), "k1".into()).unwrap().unwrap(), format!("hello {canary}").as_bytes());

    // verified marks live in the client's state
    bob2.set_verified("ann@example.com".into(), true).unwrap();
    s.save_client(bob2.clone()).unwrap();
    assert!(s.load_client().unwrap().unwrap().is_verified("ann@example.com".into()).unwrap());
    assert!(bob2.trust_info("ann@example.com".into()).unwrap().verified);
    assert!(!bob2.trust_info("zed@example.com".into()).unwrap().known);

    // close and open again, then erase: it answers as a new install
    s.close_store().unwrap();
    assert!(!s.is_open().unwrap());
    s.open_with_device_key(key.clone()).unwrap();
    assert_eq!(s.load_client().unwrap().unwrap().device_id().unwrap(), bob.device_id().unwrap());
    s.erase().unwrap();
    assert!(!path.exists());
    assert!(!s.exists().unwrap());
    s.create_with_device_key(generate_device_key().unwrap()).unwrap();
    assert!(s.load_client().unwrap().is_none(), "nothing came back");
    let _ = std::fs::remove_dir_all(path.parent().unwrap());
}

/// An alpha store (format v2, words-locked) is recognised, refused with a plain error, and only wiped.
#[test]
fn an_old_store_is_reported_and_wiped_not_migrated() {
    let path = tmp("old");
    // a store whose header says version 2: what 0.2.0 wrote (the records of a real 0.1.1 store are in the store crate's
    // tests; here the header's version is what counts)
    {
        use hearth_chat_store::Backend;
        let mut b = hearth_chat_store::FileBackend::open(&path).unwrap();
        let mut h = vec![];
        ciborium_header(&mut h);
        b.put("header", &h).unwrap();
        b.flush().unwrap();
    }
    let s = ChatStore::open(path.to_string_lossy().into()).unwrap();
    assert_eq!(s.format().unwrap(), StoreKind::Old);
    assert!(s.is_old_format().unwrap());
    assert_eq!(s.open_with_device_key(vec![5; 32]), Err(ChatError::OldFormat { version: 2 }));
    assert!(s.open_with_device_key(vec![5; 32]).unwrap_err().to_string().contains("wipe it and set chat up again"));
    assert_eq!(s.create_with_device_key(vec![5; 32]), Err(ChatError::StoreExists), "never on top of an old one");
    wipe_local_chat_store(path.to_string_lossy().into()).unwrap();
    assert!(!s.is_old_format().unwrap());
    s.create_with_device_key(vec![5; 32]).unwrap();
    let _ = std::fs::remove_dir_all(path.parent().unwrap());
}

/// A CBOR map {"v": 2} (a v2 header's first field is all the version check reads).
fn ciborium_header(out: &mut Vec<u8>) {
    out.extend_from_slice(&[0xa1, 0x61, b'v', 0x02]);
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

/// remove_stale needs a fresh list (0.1.2, fable-1 F10).
#[test]
fn remove_stale_needs_a_fresh_list() {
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
}
