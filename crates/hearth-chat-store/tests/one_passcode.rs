//! The one-passcode release 1 (0.2.0): generated words, the strict rule, Argon2id 256 MiB for new stores, the alpha
//! stores that only wipe.

use hearth_chat_store::words::{generate_passcode_words, normalize_words, recovery_sheet};
use hearth_chat_store::*;

const SMALL: KdfParams = KdfParams::MIN;

fn ctx(now: u64, boot: &str) -> Context {
    Context::new(now, boot)
}

#[test]
fn the_new_default_is_256_mib_3_passes_1_lane() {
    assert_eq!(KdfParams::DEFAULT, KdfParams { m_kib: 256 * 1024, t: 3, p: 1 });
    assert_eq!(KdfParams::default(), KdfParams::DEFAULT);
    assert!(KdfParams::DEFAULT.check().is_ok(), "and it is within what a header may ask for");
    assert_eq!(KdfParams::DEFAULT.m_kib, KdfParams::MAX_M_KIB);
    // the alpha's parameters and the floor still pass the check, so an old store still opens (to be wiped)
    assert!(KdfParams::ALPHA.check().is_ok());
    assert!(KdfParams::MIN.check().is_ok());
    assert!(KdfParams { m_kib: 262145, t: 3, p: 1 }.check().is_err(), "a hostile header is still refused");
}

#[test]
fn the_rule_table() {
    let strict = Rules::strict();
    assert_eq!(Rules::default(), strict);
    let w4 = "abacus zoning hurry mango";
    let ok = |r: std::result::Result<Passcode, StoreError>| r.is_ok();
    // strict: words, 10 animals, a High passphrase
    assert!(ok(Passcode::words(w4, &strict)));
    assert!(ok(Passcode::words("abacus-zoning-hurry-mango-abdomen", &strict)), "five words");
    assert!(ok(Passcode::from_typed("Abacus ZONING hurry, mango", &strict)));
    assert!(ok(Passcode::from_typed("correct horse battery staple", &strict)), "a High phrase of your own");
    let ten: Vec<AnimalId> = (0..10).map(AnimalId).collect();
    assert!(ok(Passcode::animals(&ten, &strict)));
    assert!(ok(from_animals(&ten)));
    // strict: refused
    assert!(!ok(Passcode::words("abacus zoning hurry", &strict)), "3 words");
    assert!(!ok(Passcode::words("abacus zoning hurry mangoo", &strict)), "a word off the list");
    assert!(!ok(Passcode::pin("40291733", &strict)), "no PIN at all");
    assert!(!ok(Passcode::pin("402917", &strict)));
    assert!(!ok(Passcode::animals(&ten[..9], &strict)), "9 animals");
    assert!(!ok(Passcode::animals(&ten[..7], &strict)), "7 animals");
    assert!(!ok(Passcode::passphrase("correct horse", &strict)), "two words");
    assert!(!ok(Passcode::passphrase("password1234", &strict)));
    assert!(!ok(Passcode::passphrase("eleven chars!!", &strict)), "long is not strong");
    assert!(!ok(Passcode::from_typed("402917", &strict)));
    assert!(!ok(Passcode::from_typed("abacus zoning hurry", &strict)));
    assert!(!ok(Passcode::from_typed("", &strict)));
    // the weaker modes exist behind their explicit names, and the default is not one of them
    assert!(ok(Passcode::pin("402917", &Rules::apps())));
    assert!(ok(Passcode::animals(&ten[..7], &Rules::apps())));
    assert!(!ok(Passcode::animals(&ten[..8], &Rules::web())));
    assert_ne!(Rules::default(), Rules::apps());
    assert!(Rules::apps().allow_pin && !Rules::strict().allow_pin);
    // bits: what each rule guarantees
    assert!((Passcode::words(w4, &strict).unwrap().bits() - 51.70).abs() < 0.01);
    assert!((Passcode::animals(&ten, &strict).unwrap().bits() - 42.69).abs() < 0.01);
    assert!(Passcode::from_typed("correct horse battery staple", &strict).unwrap().bits() >= 40.0);
    // canonical bytes: the kind is part of them, and the typed shape does not matter
    assert_eq!(Passcode::words(w4, &strict).unwrap().bytes(), b"hc-words-v1:abacus zoning hurry mango");
    assert_eq!(
        Passcode::words("HEARTH-WORDS:V1:Abacus-Zoning-Hurry-Mango", &strict).unwrap().bytes(),
        Passcode::words(w4, &strict).unwrap().bytes()
    );
    assert_eq!(Passcode::words(w4, &strict).unwrap().kind(), PasscodeKind::Words);
    assert_eq!(PasscodeKind::parse("words"), Some(PasscodeKind::Words));
    assert_eq!(estimate_bits_words(), words::words_bits(4));
}

fn estimate_bits_words() -> f64 {
    passcode::estimate_bits(PasscodeKind::Words, "abacus zoning hurry mango")
}

#[test]
fn a_store_made_from_generated_words_reopens_and_refuses_wrong_words() {
    let words = generate_passcode_words().unwrap();
    let typed = words.join("  ").to_uppercase(); // however the person types them
    let canon = normalize_words(&typed).unwrap();
    assert_eq!(canon, words.join(" "));
    let p = Passcode::words(&canon, &Rules::strict()).unwrap();
    let device = SecretBytes::new([9; 32]);
    let mut s = Store::create(MemoryBackend::new(), &p, &device, SMALL, LockPolicy::default(), &ctx(1, "b1")).unwrap();
    s.put("notes", b"k", b"value").unwrap();
    s.flush().unwrap();
    assert_eq!(s.kdf_params().unwrap(), SMALL, "the parameters are recorded in the store");
    assert_eq!(s.status(&ctx(1, "b1")).unwrap().kind, PasscodeKind::Words);
    s.lock();
    // the words typed differently open it
    let again = Passcode::from_typed(&words.join("-"), &Rules::strict()).unwrap();
    s.unlock(&again, &device, &ctx(2, "b1")).unwrap();
    assert_eq!(&s.get("notes", b"k").unwrap().unwrap()[..], b"value");
    s.lock();
    // other words of the list: refused, counted
    let wrong = Passcode::words("abacus zoning hurry mango", &Rules::strict()).unwrap();
    let r = s.unlock(&wrong, &device, &ctx(3, "b1"));
    assert!(matches!(r, Err(StoreError::WrongPasscode { failed: 1, .. })), "{r:?}");
    // the right words after a wrong one still open
    s.unlock(&p, &device, &ctx(4, "b1")).unwrap();
}

#[test]
fn a_new_store_at_the_default_costs_256_mib_and_records_it() {
    // the one test at the full parameters (about 260 MB of memory for a moment)
    let p = Passcode::words("abacus zoning hurry mango", &Rules::strict()).unwrap();
    let device = SecretBytes::new([5; 32]);
    let mut s = Store::create(MemoryBackend::new(), &p, &device, KdfParams::default(), LockPolicy::default(), &ctx(1, "b1")).unwrap();
    assert_eq!(s.kdf_params().unwrap().m_kib, 262144);
    s.put("a", b"b", b"c").unwrap();
    s.flush().unwrap();
    s.lock();
    s.unlock(&p, &device, &ctx(2, "b1")).unwrap();
    assert_eq!(&s.get("a", b"b").unwrap().unwrap()[..], b"c");
}

#[test]
fn an_alpha_store_opens_at_its_recorded_parameters_and_is_wiped_without_opening() {
    // a 0.1.x store: a PIN under the alpha's rule at 64 MiB
    let pin = Passcode::pin("402917", &Rules::apps()).unwrap();
    let device = SecretBytes::new([4; 32]);
    let mut s = Store::create(MemoryBackend::new(), &pin, &device, KdfParams::ALPHA, LockPolicy::default(), &ctx(1, "b1")).unwrap();
    s.put("messages", b"m", b"old chat").unwrap();
    s.flush().unwrap();
    assert_eq!(s.kdf_params().unwrap(), KdfParams::ALPHA);
    let mut backend = s.into_backend();
    // it still opens (locked) at the parameters it recorded...
    let mut o = Store::open(backend.clone()).unwrap();
    assert_eq!(o.kdf_params().unwrap().m_kib, 65536);
    assert_eq!(o.status(&ctx(2, "b1")).unwrap().kind, PasscodeKind::Pin);
    // ...and no migration exists: the client erases it without opening it
    wipe_local_chat_store(&mut backend).unwrap();
    assert!(matches!(Store::open(backend.clone()), Err(StoreError::Missing)));
    assert_eq!(o.wipe(), Ok(()));
}

#[test]
fn the_recovery_sheet_carries_the_words_and_the_qr_payload() {
    let words = generate_passcode_words().unwrap();
    let sheet = recovery_sheet(&words, "ann@mailmasker.org", "31 December 2026").unwrap();
    assert_eq!(sheet.words, words);
    assert_eq!(sheet.qr_payload, format!("hearth-words:v1:{}", words.join("-")));
    assert_eq!(normalize_words(&sheet.qr_payload).unwrap(), words.join(" "));
    assert_eq!(sheet.made_on, "Made on 31 December 2026 for ann@mailmasker.org");
}
