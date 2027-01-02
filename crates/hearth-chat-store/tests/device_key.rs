//! Format v3: a store locked by a 32-byte device key. Nothing is typed; holding the key opens the store.

use std::os::unix::fs::PermissionsExt;
use std::path::PathBuf;

use ciborium::value::Value;
use hearth_chat_store::search;
use hearth_chat_store::*;

const KEY: [u8; 32] = [7; 32];
const OTHER: [u8; 32] = [8; 32];
const CANARY: &str = "HEARTH-PLAINTEXT-CANARY-store-test";

fn tmpdir(name: &str) -> PathBuf {
    let d = std::env::temp_dir().join(format!("hcs-v3-{name}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&d);
    std::fs::create_dir_all(&d).unwrap();
    d
}
fn contains(hay: &[u8], needle: &[u8]) -> bool {
    hay.windows(needle.len()).any(|w| w == needle)
}
fn header_map(b: &MemoryBackend) -> Vec<(Value, Value)> {
    let raw = b.get("header").unwrap().unwrap();
    match ciborium::de::from_reader::<Value, _>(&raw[..]).unwrap() {
        Value::Map(m) => m,
        _ => panic!("header is a map"),
    }
}
fn set_header(b: &mut MemoryBackend, m: Vec<(Value, Value)>) {
    let mut out = vec![];
    ciborium::ser::into_writer(&Value::Map(m), &mut out).unwrap();
    b.put("header", &out).unwrap();
}

#[test]
fn create_and_open_round_trip_in_a_directory() {
    let dir = tmpdir("rt");
    assert_eq!(store_format_in_dir(&dir).unwrap(), StoreFormat::Absent);
    assert_eq!(open_store_with_device_key(&dir, &KEY).err(), Some(StoreError::Missing));
    let mut s = create_store_with_device_key(&dir, &KEY).unwrap();
    assert_eq!(s.slot_types().unwrap(), vec!["device".to_string()]);
    s.put("messages", b"g/1", b"hello").unwrap();
    s.flush().unwrap();
    let g = s.generation().unwrap();
    drop(s);
    assert_eq!(store_format_in_dir(&dir).unwrap(), StoreFormat::Current);
    assert!(!holds_old_store(&dir).unwrap());
    let s = open_store_with_device_key(&dir, &KEY).unwrap();
    assert_eq!(&s.get("messages", b"g/1").unwrap().unwrap()[..], b"hello");
    assert_eq!(s.generation().unwrap(), g);
    // a second create on top is refused
    assert_eq!(create_store_with_device_key(&dir, &KEY).err(), Some(StoreError::Exists));
    std::fs::remove_dir_all(&dir).unwrap();
}

#[test]
fn a_wrong_key_opens_nothing_and_counts_nothing() {
    let mut s = Store::create_with_device_key(MemoryBackend::new(), &KEY).unwrap();
    s.put("a", b"k", b"v").unwrap();
    s.flush().unwrap();
    let b = s.into_backend();
    let before = b.raw_bytes();
    for _ in 0..20 {
        assert_eq!(Store::open_with_device_key(b.clone(), &OTHER).err(), Some(StoreError::WrongDeviceKey));
    }
    assert_eq!(b.raw_bytes(), before, "a wrong key changes nothing: no counter, no delay, no wipe");
    assert!(Store::open_with_device_key(b, &KEY).is_ok(), "and the right key still opens at once");
    assert!(matches!(DeviceKey::from_slice(&[1; 31]), Err(StoreError::DeviceSecret(_))), "an absent/short key is refused");
    assert!(DeviceKey::from_slice(&[1; 32]).is_ok());
}

#[test]
fn a_generated_device_key_is_random_and_works() {
    let a = generate_device_key().unwrap();
    let b = generate_device_key().unwrap();
    assert_ne!(a.as_bytes(), b.as_bytes());
    assert_ne!(a.as_bytes(), &[0u8; 32]);
    let s = Store::create_with_device_key(MemoryBackend::new(), a.as_bytes()).unwrap();
    assert!(Store::open_with_device_key(s.into_backend(), a.as_bytes()).is_ok());
}

#[test]
fn a_truncated_or_corrupt_header_is_refused_in_plain_words() {
    let s = Store::create_with_device_key(MemoryBackend::new(), &KEY).unwrap();
    let good = s.into_backend();
    let raw = good.get("header").unwrap().unwrap();
    // truncated
    let mut b = good.clone();
    b.put("header", &raw[..raw.len() / 2]).unwrap();
    assert!(matches!(Store::open_with_device_key(b.clone(), &KEY), Err(StoreError::Corrupt(_))));
    assert!(store_format(&b).is_err());
    // empty and garbage
    for junk in [&b""[..], &b"\xff\xff\xff"[..], &b"\xa0"[..]] {
        let mut b = good.clone();
        b.put("header", junk).unwrap();
        assert!(matches!(Store::open_with_device_key(b, &KEY), Err(StoreError::Corrupt(_))), "{junk:?}");
    }
    // the slots list removed or mistyped
    for bad in [None, Some(Value::Text("x".into())), Some(Value::Array(vec![Value::Integer(1.into())]))] {
        let mut b = good.clone();
        let mut m = header_map(&b);
        m.retain(|(k, _)| !matches!(k, Value::Text(s) if s == "slots"));
        if let Some(v) = bad {
            m.push((Value::Text("slots".into()), v));
        }
        set_header(&mut b, m);
        assert!(matches!(Store::open_with_device_key(b, &KEY), Err(StoreError::Corrupt(_))));
    }
    // a newer version than this app's
    let mut b = good.clone();
    let mut m = header_map(&b);
    for (k, v) in m.iter_mut() {
        if matches!(k, Value::Text(s) if s == "v") {
            *v = Value::Integer(9.into());
        }
    }
    set_header(&mut b, m);
    assert!(matches!(Store::open_with_device_key(b, &KEY), Err(StoreError::Corrupt(_))));
}

#[test]
fn edits_outside_the_store_are_detected() {
    let mut s = Store::create_with_device_key(MemoryBackend::new(), &KEY).unwrap();
    s.put("a", b"1", b"one").unwrap();
    s.put("a", b"2", b"two").unwrap();
    s.flush().unwrap();
    let mem = s.into_backend();
    // the generation edited
    let mut b = mem.clone();
    let mut m = header_map(&b);
    for (k, v) in m.iter_mut() {
        if matches!(k, Value::Text(s) if s == "gen") {
            *v = Value::Integer(99.into());
        }
    }
    set_header(&mut b, m);
    assert!(matches!(Store::open_with_device_key(b, &KEY), Err(StoreError::Tampered(_))));
    // two records swapped (the name is the AAD and the digest changes)
    let mut b = mem.clone();
    let names: Vec<String> = b.records().keys().filter(|k| k.starts_with("r/")).cloned().collect();
    let (one, two) = (b.get(&names[0]).unwrap().unwrap(), b.get(&names[1]).unwrap().unwrap());
    b.put(&names[0], &two).unwrap();
    b.put(&names[1], &one).unwrap();
    assert!(matches!(Store::open_with_device_key(b, &KEY), Err(StoreError::Tampered(_))));
    // a record removed
    let mut b = mem.clone();
    b.delete(&names[0]).unwrap();
    assert!(matches!(Store::open_with_device_key(b, &KEY), Err(StoreError::Tampered(_))));
    // a rolled-back file seen by a running process
    let mut s = Store::open_with_device_key(mem.clone(), &KEY).unwrap();
    s.put("a", b"3", b"three").unwrap();
    s.flush().unwrap();
    assert!(matches!(s.reload(mem), Err(StoreError::Tampered(_))));
}

#[test]
fn a_slot_added_without_the_data_key_is_tampered() {
    // the MAC covers the slot list, so a slot written by someone without the data key is not ignored
    let mut s = Store::create_with_device_key(MemoryBackend::new(), &KEY).unwrap();
    s.put("a", b"k", b"v").unwrap();
    s.flush().unwrap();
    let mem = s.into_backend();
    // adding a slot needs the data key (the MAC covers the slots): emulate V2b from a second store built by hand is not
    // possible from outside, so check the reading side: an unknown slot with a wrong MAC is Tampered, never ignored
    let mut b = mem.clone();
    let mut m = header_map(&b);
    for (k, v) in m.iter_mut() {
        if matches!(k, Value::Text(s) if s == "slots") {
            if let Value::Array(a) = v {
                a.push(Value::Map(vec![
                    (Value::Text("t".into()), Value::Text("root".into())),
                    (Value::Text("w".into()), Value::Bytes(vec![1; 70])),
                ]));
            }
        }
    }
    set_header(&mut b, m);
    assert!(matches!(Store::open_with_device_key(b, &KEY), Err(StoreError::Tampered(_))));
    assert_eq!(SLOT_ROOT, "root");
}

#[test]
fn an_old_v2_store_is_detected_and_only_wiped() {
    // the words-locked alpha store of 0.1.x / 0.2.0: a header with v = 1 or 2 (a real 0.1.1 dump is in the fixture)
    let mut backend = MemoryBackend::new();
    for line in include_str!("fixtures/v1-store.txt").lines() {
        let (name, hex) = line.split_once(' ').unwrap();
        let bytes: Vec<u8> = (0..hex.len()).step_by(2).map(|i| u8::from_str_radix(&hex[i..i + 2], 16).unwrap()).collect();
        backend.put(name, &bytes).unwrap();
    }
    assert_eq!(store_format(&backend).unwrap(), StoreFormat::Old { version: 1 });
    let r = Store::open_with_device_key(backend.clone(), &KEY);
    assert_eq!(r.err(), Some(StoreError::OldFormat { version: 1 }));
    assert!(StoreError::OldFormat { version: 2 }.to_string().contains("wipe it and set chat up again"));
    // a v2 header (0.2.0): the same answer
    let mut b2 = backend.clone();
    let mut m = header_map(&b2);
    for (k, v) in m.iter_mut() {
        if matches!(k, Value::Text(s) if s == "v") {
            *v = Value::Integer(2.into());
        }
    }
    set_header(&mut b2, m);
    assert_eq!(store_format(&b2).unwrap(), StoreFormat::Old { version: 2 });
    // creating over it is refused; wiping makes room, with no migration
    assert_eq!(Store::create_with_device_key(b2.clone(), &KEY).err(), Some(StoreError::Exists));
    wipe_local_chat_store(&mut b2).unwrap();
    assert_eq!(store_format(&b2).unwrap(), StoreFormat::Absent);
    assert!(Store::create_with_device_key(b2, &KEY).is_ok());
    // and in a directory
    let dir = tmpdir("old");
    std::fs::write(dir.join("store"), {
        let mut f = FileBackend::open(&dir.join("store")).unwrap();
        for (k, v) in backend.records() {
            f.put(k, v).unwrap();
        }
        f.flush().unwrap();
        std::fs::read(dir.join("store")).unwrap()
    })
    .unwrap();
    assert!(holds_old_store(&dir).unwrap());
    assert_eq!(open_store_with_device_key(&dir, &KEY).err(), Some(StoreError::OldFormat { version: 1 }));
    std::fs::remove_dir_all(&dir).unwrap();
}

#[test]
fn no_plaintext_canary_in_the_store_bytes_and_the_key_is_nowhere() {
    let dir = tmpdir("canary");
    let mut s = create_store_with_device_key(&dir, &KEY).unwrap();
    let gid = format!("conversation-{CANARY}");
    for i in 0..50 {
        let text = format!("message {i} {CANARY} lunch at noon");
        s.put("messages", format!("{gid}/{i}").as_bytes(), text.as_bytes()).unwrap();
        search::index(&mut s, format!("{gid}/{i}").as_bytes(), &text).unwrap();
    }
    s.put("groups", gid.as_bytes(), format!("name: Lunch crew {CANARY}").as_bytes()).unwrap();
    s.put("keys", b"identity", &[0x42; 64]).unwrap();
    s.flush().unwrap();
    assert_eq!(search::search(&s, "lunch noon").unwrap().len(), 50);
    let bytes = std::fs::read(dir.join("store")).unwrap();
    for needle in [
        CANARY.as_bytes(),
        b"lunch",
        b"Lunch crew",
        b"messages",
        b"groups",
        b"identity",
        b"conversation",
        b"fts",
        &[0x42; 64][..],
        &KEY[..],
    ] {
        assert!(!contains(&bytes, needle), "{} found in the store file", String::from_utf8_lossy(needle));
    }
    std::fs::remove_dir_all(&dir).unwrap();
}

#[test]
fn a_copied_store_is_useless_without_the_key() {
    let dir = tmpdir("copy");
    let mut s = create_store_with_device_key(&dir, &KEY).unwrap();
    s.put("messages", b"g", format!("hello {CANARY}").as_bytes()).unwrap();
    s.flush().unwrap();
    drop(s);
    let stolen = dir.join("stolen");
    std::fs::copy(dir.join("store"), &stolen).unwrap();
    let t = Store::open_with_device_key(FileBackend::open(&stolen).unwrap(), &OTHER);
    assert_eq!(t.err(), Some(StoreError::WrongDeviceKey));
    let t = Store::open_with_device_key(FileBackend::open(&stolen).unwrap(), &KEY).unwrap();
    assert!(t.get("messages", b"g").unwrap().is_some());
    // the file itself is 0600
    let mode = std::fs::metadata(dir.join("store")).unwrap().permissions().mode() & 0o777;
    assert_eq!(mode, 0o600);
    std::fs::remove_dir_all(&dir).unwrap();
}

#[test]
fn the_journal_backend_and_flush_make_generations_grow() {
    let mut s = Store::create_with_device_key(JournalBackend::new(), &KEY).unwrap();
    let g0 = s.generation().unwrap();
    s.put("a", b"k", b"v").unwrap();
    s.flush().unwrap();
    assert_eq!(s.generation().unwrap(), g0 + 1);
    s.flush().unwrap();
    assert_eq!(s.generation().unwrap(), g0 + 1, "a flush with nothing changed does not advance it");
    s.delete("a", b"k").unwrap();
    s.flush().unwrap();
    assert_eq!(s.generation().unwrap(), g0 + 2);
    assert!(s.get("a", b"k").unwrap().is_none());
}
