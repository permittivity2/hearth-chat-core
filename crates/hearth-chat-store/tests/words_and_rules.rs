//! The words, the strict rule and the recovery sheet (release 1, 0.2.0), kept exactly for the Vault's enrolment (step
//! V2b). They have nothing to do with the device-key store any more.

use hearth_chat_store::words::{generate_passcode_words, normalize_words, recovery_sheet};
use hearth_chat_store::*;

#[test]
fn the_kdf_parameters_for_the_root_key() {
    assert_eq!(KdfParams::DEFAULT, KdfParams { m_kib: 256 * 1024, t: 3, p: 1 });
    assert_eq!(KdfParams::default(), KdfParams::DEFAULT);
    assert!(KdfParams::DEFAULT.check().is_ok());
    assert_eq!(KdfParams::DEFAULT.m_kib, KdfParams::MAX_M_KIB);
    assert!(KdfParams::MIN.check().is_ok());
    assert!(KdfParams { m_kib: 262145, t: 3, p: 1 }.check().is_err());
    assert!(KdfParams { m_kib: 1024, t: 1, p: 1 }.check().is_err());
    // the stretch is deterministic and depends on the secret and the salt
    let a = stretch(b"abacus zoning hurry mango", b"salt-salt-salt-1", &KdfParams::MIN).unwrap();
    let b = stretch(b"abacus zoning hurry mango", b"salt-salt-salt-1", &KdfParams::MIN).unwrap();
    let c = stretch(b"abacus zoning hurry mangos", b"salt-salt-salt-1", &KdfParams::MIN).unwrap();
    assert_eq!(a[..], b[..]);
    assert_ne!(a[..], c[..]);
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
fn generated_words_normalise_however_they_are_typed() {
    let words = generate_passcode_words().unwrap();
    let typed = words.join("  ").to_uppercase();
    assert_eq!(normalize_words(&typed).unwrap(), words.join(" "));
    let p = Passcode::words(&normalize_words(&typed).unwrap(), &Rules::strict()).unwrap();
    let again = Passcode::from_typed(&words.join("-"), &Rules::strict()).unwrap();
    assert_eq!(p.bytes(), again.bytes());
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
