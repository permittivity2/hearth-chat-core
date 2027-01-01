//! The Hearth passcode (format v1 revision M1, "The store on the device"; the project's requirements of 2026-12-30).
//!
//! Three kinds, all just strings to the store once made canonical:
//! - a **PIN**: digits only, at least [`Rules::min_pin_digits`] (6);
//! - a **passphrase**: any text, at least [`Rules::min_passphrase_chars`] (12) characters; the platform passes it in
//!   Unicode NFC (the same keyboard on the same device gives the same bytes);
//! - the **animal grid**: 7 to 10 picks, in order, no repeats, from the 24 animals of [`ANIMALS`]
//!   ([`from_animals`]); the grid itself (shuffled every time, icons, spoken names) is the app's.
//!
//! The canonical bytes carry the kind (`hc-pin-v1:`, `hc-pass-v1:`, `hc-animals-v1:`), so a PIN and a passphrase of
//! the same characters are different passcodes. [`estimate_bits`] is a strength estimate for the app to show; the
//! minimums of [`Rules`] are what the store enforces.

use zeroize::Zeroizing;

use crate::StoreError;

/// The 24 animals of the grid, in their fixed order: an [`AnimalId`] is an index into this list, the canonical
/// encoding uses the names. Never reorder or rename: a passcode made from them is a key.
pub const ANIMALS: [&str; 24] = [
    "dog",
    "cat",
    "gerbil",
    "hamster",
    "monkey",
    "elephant",
    "giraffe",
    "penguin",
    "badger",
    "lion",
    "water-buffalo",
    "snake",
    "butterfly",
    "ant",
    "grasshopper",
    "scorpion",
    "raccoon",
    "marmot",
    "turkey",
    "black-bear",
    "camel-spider",
    "octopus",
    "owl",
    "frog",
];

/// One animal of the grid: an index into [`ANIMALS`] (0..24).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct AnimalId(pub u8);

impl AnimalId {
    pub fn name(&self) -> Option<&'static str> {
        ANIMALS.get(self.0 as usize).copied()
    }
    pub fn from_name(name: &str) -> Option<AnimalId> {
        ANIMALS.iter().position(|a| *a == name.trim().to_lowercase()).map(|i| AnimalId(i as u8))
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum PasscodeKind {
    Pin,
    Passphrase,
    Animals,
}

impl PasscodeKind {
    pub fn as_str(&self) -> &'static str {
        match self {
            PasscodeKind::Pin => "pin",
            PasscodeKind::Passphrase => "passphrase",
            PasscodeKind::Animals => "animals",
        }
    }
    pub fn parse(s: &str) -> Option<Self> {
        match s {
            "pin" => Some(PasscodeKind::Pin),
            "passphrase" => Some(PasscodeKind::Passphrase),
            "animals" => Some(PasscodeKind::Animals),
            _ => None,
        }
    }
}

/// The minimums the store enforces when a passcode is set. [`Rules::apps`] for the phone apps and hearth-cli,
/// [`Rules::web`] for the browser (weaker device binding: more animals asked).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Rules {
    pub min_pin_digits: usize,
    pub min_passphrase_chars: usize,
    pub min_animals: usize,
    pub max_animals: usize,
}

impl Rules {
    pub const fn apps() -> Self {
        Rules { min_pin_digits: 6, min_passphrase_chars: 12, min_animals: 7, max_animals: 10 }
    }
    /// The browser: its device secret is a non-extractable WebCrypto key, weaker than a phone's hardware, so the
    /// animal grid asks for at least 9 picks there (the project's rule: a higher minimum on the web).
    pub const fn web() -> Self {
        Rules { min_pin_digits: 6, min_passphrase_chars: 12, min_animals: 9, max_animals: 10 }
    }
}

impl Default for Rules {
    fn default() -> Self {
        Rules::apps()
    }
}

/// A passcode in its canonical form (zeroed when dropped).
pub struct Passcode {
    kind: PasscodeKind,
    canonical: Zeroizing<Vec<u8>>,
    bits: f64,
}

impl std::fmt::Debug for Passcode {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "Passcode({}, {:.1} bits)", self.kind.as_str(), self.bits)
    }
}

impl Passcode {
    pub fn kind(&self) -> PasscodeKind {
        self.kind
    }
    /// The bytes the key derivation takes.
    pub fn bytes(&self) -> &[u8] {
        &self.canonical
    }
    /// The strength estimate, in bits.
    pub fn bits(&self) -> f64 {
        self.bits
    }

    /// A PIN: digits only, at least `rules.min_pin_digits`.
    pub fn pin(digits: &str, rules: &Rules) -> Result<Self, StoreError> {
        if digits.is_empty() || !digits.chars().all(|c| c.is_ascii_digit()) {
            return Err(StoreError::Passcode("a PIN is digits only".into()));
        }
        if digits.len() < rules.min_pin_digits {
            return Err(StoreError::Passcode(format!("a PIN has at least {} digits", rules.min_pin_digits)));
        }
        let mut c = Zeroizing::new(b"hc-pin-v1:".to_vec());
        c.extend_from_slice(digits.as_bytes());
        Ok(Passcode { kind: PasscodeKind::Pin, bits: estimate_bits(PasscodeKind::Pin, digits), canonical: c })
    }

    /// A passphrase: at least `rules.min_passphrase_chars` characters (Unicode scalar values), taken as given.
    pub fn passphrase(text: &str, rules: &Rules) -> Result<Self, StoreError> {
        if text.chars().count() < rules.min_passphrase_chars {
            return Err(StoreError::Passcode(format!("a passphrase has at least {} characters", rules.min_passphrase_chars)));
        }
        let mut c = Zeroizing::new(b"hc-pass-v1:".to_vec());
        c.extend_from_slice(text.as_bytes());
        Ok(Passcode { kind: PasscodeKind::Passphrase, bits: estimate_bits(PasscodeKind::Passphrase, text), canonical: c })
    }

    /// The animal grid (see [`from_animals`]) with explicit rules (the browser's minimum is higher).
    pub fn animals(picks: &[AnimalId], rules: &Rules) -> Result<Self, StoreError> {
        if picks.len() < rules.min_animals || picks.len() > rules.max_animals {
            return Err(StoreError::Passcode(format!("pick {} to {} animals", rules.min_animals, rules.max_animals)));
        }
        let mut names = Vec::with_capacity(picks.len());
        for (i, p) in picks.iter().enumerate() {
            let n = p.name().ok_or_else(|| StoreError::Passcode(format!("{} is not one of the 24 animals", p.0)))?;
            if picks[..i].contains(p) {
                return Err(StoreError::Passcode("each animal at most once".into()));
            }
            names.push(n);
        }
        let joined = Zeroizing::new(names.join(","));
        let mut c = Zeroizing::new(b"hc-animals-v1:".to_vec());
        c.extend_from_slice(joined.as_bytes());
        Ok(Passcode { kind: PasscodeKind::Animals, bits: animal_bits(picks.len()), canonical: c })
    }

    /// The same passcode from what a person typed or picked, by kind (`animals`: names separated by commas or
    /// spaces): what hearth-cli and the test client take.
    pub fn parse(kind: PasscodeKind, text: &str, rules: &Rules) -> Result<Self, StoreError> {
        match kind {
            PasscodeKind::Pin => Passcode::pin(text.trim(), rules),
            PasscodeKind::Passphrase => Passcode::passphrase(text, rules),
            PasscodeKind::Animals => {
                let picks = text
                    .split(|c: char| c == ',' || c.is_whitespace())
                    .filter(|s| !s.is_empty())
                    .map(|s| AnimalId::from_name(s).ok_or_else(|| StoreError::Passcode(format!("`{s}` is not one of the 24 animals"))))
                    .collect::<Result<Vec<_>, _>>()?;
                Passcode::animals(&picks, rules)
            }
        }
    }
}

/// The canonical encoder for the animal grid: 7 to 10 picks in order, no repeats (the apps' rules).
pub fn from_animals(picks: &[AnimalId]) -> Result<Passcode, StoreError> {
    Passcode::animals(picks, &Rules::apps())
}

fn log2_perm(n: usize, k: usize) -> f64 {
    (0..k).map(|i| ((n - i) as f64).log2()).sum()
}

pub(crate) fn animal_bits(k: usize) -> f64 {
    log2_perm(ANIMALS.len(), k.min(ANIMALS.len()))
}

/// A strength estimate in bits, for the app to show beside the minimums (it never lets a passcode through that the
/// rules refuse; it only tells weak from strong among the allowed ones).
///
/// - animals: exactly log2(24! / (24-k)!) (7 picks 30.7 bits, 10 picks 42.7);
/// - PIN: log2(10) a digit, but a PIN of one repeated digit counts as one digit, a straight run up or down
///   (123456, 987654) as two, a repeated block (121212) as its block;
/// - passphrase: three or more words count each word at most 12.9 bits (a word of a 7,776-word list); otherwise each
///   character counts log2 of the character classes it uses, a character equal to or next to the previous one 1 bit.
pub fn estimate_bits(kind: PasscodeKind, text: &str) -> f64 {
    match kind {
        PasscodeKind::Animals => {
            let n = text.split(|c: char| c == ',' || c.is_whitespace()).filter(|s| !s.is_empty()).count();
            animal_bits(n)
        }
        PasscodeKind::Pin => pin_bits(text),
        PasscodeKind::Passphrase => passphrase_bits(text),
    }
}

fn pin_bits(d: &str) -> f64 {
    let b: Vec<u8> = d.bytes().collect();
    let n = b.len();
    if n == 0 {
        return 0.0;
    }
    let digit = 10f64.log2();
    let len_bits = (n as f64).log2();
    if b.iter().all(|x| *x == b[0]) {
        return digit + len_bits;
    }
    let up = b.windows(2).all(|w| (w[1] + 10 - w[0]) % 10 == 1);
    let down = b.windows(2).all(|w| (w[0] + 10 - w[1]) % 10 == 1);
    if up || down {
        return 2.0 * digit + len_bits;
    }
    for p in 1..n {
        if n.is_multiple_of(p) && (p..n).all(|i| b[i] == b[i % p]) {
            return p as f64 * digit + len_bits;
        }
    }
    n as f64 * digit
}

fn char_bits(s: &str) -> f64 {
    let (mut lower, mut upper, mut digit, mut symbol, mut other) = (false, false, false, false, false);
    for c in s.chars() {
        if c.is_ascii_lowercase() {
            lower = true
        } else if c.is_ascii_uppercase() {
            upper = true
        } else if c.is_ascii_digit() {
            digit = true
        } else if c.is_ascii() {
            symbol = true
        } else {
            other = true
        }
    }
    let pool = 26 * lower as u32 + 26 * upper as u32 + 10 * digit as u32 + 33 * symbol as u32 + 100 * other as u32;
    if pool == 0 {
        return 0.0;
    }
    let per = (pool as f64).log2();
    let mut bits = 0.0;
    let mut prev: Option<char> = None;
    for c in s.chars() {
        bits += match prev {
            Some(p) if p == c || (p as u32).abs_diff(c as u32) == 1 => 1.0,
            _ => per,
        };
        prev = Some(c);
    }
    bits
}

fn passphrase_bits(s: &str) -> f64 {
    let words: Vec<&str> = s.split_whitespace().collect();
    if words.len() >= 3 {
        words.iter().map(|w| char_bits(w).min(12.9)).sum()
    } else {
        char_bits(s)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ids(v: &[u8]) -> Vec<AnimalId> {
        v.iter().map(|i| AnimalId(*i)).collect()
    }

    #[test]
    fn the_animal_list_is_fixed() {
        assert_eq!(ANIMALS.len(), 24);
        let mut s = ANIMALS.to_vec();
        s.sort();
        s.dedup();
        assert_eq!(s.len(), 24, "24 different names");
        assert_eq!(AnimalId::from_name("Water-Buffalo"), Some(AnimalId(10)));
        assert_eq!(AnimalId(23).name(), Some("frog"));
        assert_eq!(AnimalId(24).name(), None);
    }

    #[test]
    fn animals_canonical_and_rules() {
        let p = from_animals(&ids(&[0, 1, 10, 19, 20, 21, 23])).unwrap();
        assert_eq!(p.bytes(), b"hc-animals-v1:dog,cat,water-buffalo,black-bear,camel-spider,octopus,frog");
        assert_eq!(p.kind(), PasscodeKind::Animals);
        assert!((p.bits() - 30.70).abs() < 0.01, "{}", p.bits());
        assert!((from_animals(&ids(&[0, 1, 2, 3, 4, 5, 6, 7, 8, 9])).unwrap().bits() - 42.69).abs() < 0.01);
        // 1,744,364,160 and 7,117,005,772,800 possibilities (the requirement's numbers)
        assert_eq!((18..=24u64).product::<u64>(), 1_744_364_160);
        assert_eq!((15..=24u64).product::<u64>(), 7_117_005_772_800);
        assert!(from_animals(&ids(&[0, 1, 2, 3, 4, 5])).is_err(), "6 is too few");
        assert!(from_animals(&ids(&[0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10])).is_err(), "11 is too many");
        assert!(from_animals(&ids(&[0, 1, 2, 3, 4, 5, 0])).is_err(), "no repeats");
        assert!(from_animals(&ids(&[0, 1, 2, 3, 4, 5, 24])).is_err(), "24 is out of the list");
        assert!(Passcode::animals(&ids(&[0, 1, 2, 3, 4, 5, 6, 7]), &Rules::web()).is_err(), "the web asks for 9");
        assert!(Passcode::animals(&ids(&[0, 1, 2, 3, 4, 5, 6, 7, 8]), &Rules::web()).is_ok());
        // the order matters
        assert_ne!(
            from_animals(&ids(&[1, 0, 2, 3, 4, 5, 6])).unwrap().bytes(),
            from_animals(&ids(&[0, 1, 2, 3, 4, 5, 6])).unwrap().bytes()
        );
        let parsed =
            Passcode::parse(PasscodeKind::Animals, "dog cat water-buffalo,black-bear camel-spider octopus frog", &Rules::apps()).unwrap();
        assert_eq!(parsed.bytes(), p.bytes());
    }

    #[test]
    fn pins_and_passphrases() {
        let r = Rules::apps();
        assert!(Passcode::pin("12345", &r).is_err());
        assert!(Passcode::pin("12345a", &r).is_err());
        let p = Passcode::pin("402917", &r).unwrap();
        assert_eq!(p.bytes(), b"hc-pin-v1:402917");
        assert!((p.bits() - 19.93).abs() < 0.01);
        assert!(Passcode::pin("000000", &r).unwrap().bits() < 6.0);
        assert!(Passcode::pin("123456", &r).unwrap().bits() < 10.0);
        assert!(Passcode::pin("987654", &r).unwrap().bits() < 10.0);
        assert!(Passcode::pin("121212", &r).unwrap().bits() < 10.0);
        assert!(Passcode::passphrase("short", &r).is_err());
        assert!(Passcode::passphrase("eleven char", &r).is_err());
        let a = Passcode::passphrase("402917402917", &r).unwrap();
        assert_ne!(a.bytes(), Passcode::pin("402917402917", &r).unwrap().bytes(), "the kind is part of the bytes");
        assert!(estimate_bits(PasscodeKind::Passphrase, "aaaaaaaaaaaa") < 20.0);
        let words = estimate_bits(PasscodeKind::Passphrase, "correct horse battery staple");
        assert!(words > 45.0 && words < 52.0, "{words}");
        assert!(estimate_bits(PasscodeKind::Passphrase, "Tr0ub4dor&3-xQ!") > 70.0);
        assert!(!format!("{a:?}").contains("402917"), "Debug never shows the passcode");
    }
}
