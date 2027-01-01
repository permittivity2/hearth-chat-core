//! The Hearth passcode's words (0.2.0, the one-passcode design's release 1: "STRICT is the default").
//!
//! **Hearth makes the passcode.** The person never invents one: the core draws **four random words** from a list of
//! [`WORDLIST_LEN`] (7,772) words with the operating system's CSPRNG, uniformly (rejection sampling: no word is more
//! likely than another), which is **4 x log2(7772) = 51.7 bits** ([`words_bits`]). Every client (Android, iOS, the
//! browser, hearth-cli) calls [`generate_words`]; no client invents its own words or its own list.
//!
//! **The list** is the EFF's large wordlist for dice (`eff_large_wordlist.txt`, 7,776 words, Electronic Frontier
//! Foundation, 2016, licensed CC-BY 3.0 US: <https://www.eff.org/deeplinks/2016/07/new-wordlists-random-passphrases>,
//! attribution in NOTICE) **without its four hyphenated entries** (`drop-down`, `felt-tip`, `t-shirt`, `yo-yo`): a
//! hyphen is a separator of the words in what a person types and in the QR payload, so a word with a hyphen inside
//! would be ambiguous. Order and spelling are the EFF's (alphabetical, lowercase a-z); `src/wordlist/eff-large.txt`.
//! The list is part of the key derivation: **never change, reorder or re-spell it** (a passcode made from it is a key;
//! only the words themselves, not their index, are hashed, so a changed list would still open old stores, but it would
//! change what the generator and the checker accept).
//!
//! **What a typed passcode of words means.** [`normalize_words`] turns what a person typed (any case, extra spaces,
//! hyphens, commas or any other non-letters between the words, or a scanned QR payload) into the **canonical form**:
//! the words in lowercase, separated by single spaces. The key derivation takes `hc-words-v1:` followed by that
//! canonical form ([`crate::Passcode::words`]). [`check_words_shape`] says whether a typed text is the right shape:
//! at least [`MIN_WORDS`] (4) words, every one from the list. A typed passcode of MORE than four list words is
//! accepted (each word adds 12.9 bits; at most [`MAX_WORDS`]).
//!
//! **The QR payload** of the recovery sheet ([`qr_payload`]): `hearth-words:v1:` followed by the words, lowercase,
//! separated by single hyphens, e.g. `hearth-words:v1:abacus-zoning-hurry-mango`. Nothing else is in it: no address,
//! no date, no device. [`parse_qr_payload`] / [`normalize_words`] read it back.
//!
//! **The recovery sheet** ([`recovery_sheet`]): the structured content the clients render or print. The core does not
//! draw it and does not keep the words anywhere.

use zeroize::Zeroize;

use crate::{Result, StoreError};

/// The words of the list, one per line, in the EFF's order (alphabetical).
const LIST: &str = include_str!("wordlist/eff-large.txt");

/// How many words the list has (the EFF's 7,776 without the four that hold a hyphen).
pub const WORDLIST_LEN: usize = 7772;
/// The words of a generated passcode.
pub const GENERATED_WORDS: usize = 4;
/// The fewest words a typed passcode of words has.
pub const MIN_WORDS: usize = 4;
/// The most words a typed passcode of words has (a bound on the work, not a wish).
pub const MAX_WORDS: usize = 16;
/// The start of the recovery sheet's QR payload.
pub const QR_PREFIX: &str = "hearth-words:v1:";

/// The list, sorted, 7,772 words (parsed once).
pub fn wordlist() -> &'static [&'static str] {
    use std::sync::OnceLock;
    static W: OnceLock<Vec<&'static str>> = OnceLock::new();
    W.get_or_init(|| LIST.lines().collect())
}

/// The strength of `n` words drawn uniformly from the list: `n x log2(7772)` bits (51.7 for four).
pub fn words_bits(n: usize) -> f64 {
    n as f64 * (WORDLIST_LEN as f64).log2()
}

/// Is `word` (already lowercase) on the list?
pub fn is_word(word: &str) -> bool {
    wordlist().binary_search(&word).is_ok()
}

/// One uniform index of the list from a source of uniform 16-bit numbers: rejection sampling. 7,772 x 8 = 62,176 is
/// the largest multiple of 7,772 below 65,536; a number at or above it is thrown away and another is drawn, so every
/// index has exactly eight numbers and no index is likelier than another (`x % 7772` alone would favour the first
/// 3,360 words).
pub fn draw_index(mut next_u16: impl FnMut() -> u16) -> usize {
    const LIMIT: u32 = (65536 / WORDLIST_LEN as u32) * WORDLIST_LEN as u32;
    loop {
        let x = next_u16() as u32;
        if x < LIMIT {
            return (x % WORDLIST_LEN as u32) as usize;
        }
    }
}

fn os_u16() -> Result<u16> {
    let mut b = [0u8; 2];
    getrandom::fill(&mut b).map_err(|e| StoreError::Backend(format!("no randomness: {e}")))?;
    Ok(u16::from_le_bytes(b))
}

/// `n` random words from the list (uniform, the OS CSPRNG, repeats possible as in any dice-made passphrase: the
/// chance is 1 in 7,772 per pair and it costs no more than 0.0002 bit of the 51.7). `n` is 1..=[`MAX_WORDS`].
///
/// **The one function every client calls** to make a passcode of words. The words are returned in lowercase, one
/// `String` each; zero them when done.
pub fn generate_words(n: usize) -> Result<Vec<String>> {
    if n == 0 || n > MAX_WORDS {
        return Err(StoreError::Passcode(format!("1 to {MAX_WORDS} words")));
    }
    let list = wordlist();
    let mut out = Vec::with_capacity(n);
    for _ in 0..n {
        let mut failed = None;
        let i = draw_index(|| match os_u16() {
            Ok(x) => x,
            Err(e) => {
                failed = Some(e);
                0
            }
        });
        if let Some(e) = failed {
            return Err(e);
        }
        out.push(list[i].to_string());
    }
    Ok(out)
}

/// The four words of a new Hearth passcode: [`generate_words`]`(`[`GENERATED_WORDS`]`)`.
pub fn generate_passcode_words() -> Result<Vec<String>> {
    generate_words(GENERATED_WORDS)
}

/// Why a typed text is not a passcode of words (never carries the text or a word of it).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum WordsProblem {
    /// Nothing typed.
    Empty,
    /// Fewer than [`MIN_WORDS`] words: `have` of them.
    TooFew { have: usize },
    /// More than [`MAX_WORDS`] words.
    TooMany,
    /// The word at `position` (1 = the first) is not on the list: a typing mistake.
    NotInList { position: usize },
}

impl WordsProblem {
    /// A stable code for the clients' copy decks.
    pub fn code(&self) -> &'static str {
        match self {
            WordsProblem::Empty => "empty",
            WordsProblem::TooFew { .. } => "too-few",
            WordsProblem::TooMany => "too-many",
            WordsProblem::NotInList { .. } => "not-in-list",
        }
    }
    /// One short sentence (English).
    pub fn sentence(&self) -> String {
        match self {
            WordsProblem::Empty => "Type your four words.".into(),
            WordsProblem::TooFew { have } => format!("You have {have} of your {MIN_WORDS} words."),
            WordsProblem::TooMany => "That is too many words.".into(),
            WordsProblem::NotInList { position } => format!("Word {position} is not one of the words. Look again."),
        }
    }
}

impl std::fmt::Display for WordsProblem {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}", self.sentence())
    }
}

impl From<WordsProblem> for StoreError {
    fn from(p: WordsProblem) -> Self {
        StoreError::Passcode(p.sentence())
    }
}

/// The words of what a person typed (or a scanned payload): lowercase, split at anything that is not a letter.
fn tokens(text: &str) -> Vec<String> {
    let t = text.trim();
    let lower = t.to_lowercase();
    let body = lower.strip_prefix(QR_PREFIX).unwrap_or(&lower);
    body.split(|c: char| !c.is_alphabetic()).filter(|w| !w.is_empty()).map(str::to_string).collect()
}

/// Are at least half of the words of `text` (and at least two) on the list? Used to tell a mistyped passcode of words
/// from a passphrase of the person's own.
pub fn mostly_words(text: &str) -> bool {
    let mut t = tokens(text);
    let n = t.len();
    let k = t.iter().filter(|w| is_word(w)).count();
    t.iter_mut().for_each(|w| w.zeroize());
    n >= 2 && k * 2 >= n
}

/// Normalise a typed passcode of words and check its shape: the words in lowercase, separated by single spaces (the
/// canonical form the key derivation takes), or why it is not one. Accepts any case, extra spaces, hyphens, commas or
/// other separators between the words, and a whole QR payload ([`QR_PREFIX`]).
pub fn normalize_words(text: &str) -> std::result::Result<String, WordsProblem> {
    let mut t = tokens(text);
    let r = check_tokens(&t).map(|_| t.join(" "));
    t.iter_mut().for_each(|w| w.zeroize());
    r
}

fn check_tokens(t: &[String]) -> std::result::Result<usize, WordsProblem> {
    if t.is_empty() {
        return Err(WordsProblem::Empty);
    }
    if t.len() > MAX_WORDS {
        return Err(WordsProblem::TooMany);
    }
    // a mistyped word is reported before a short count: the person is still typing, or has a typo; either way the
    // first wrong word is the useful thing to say
    if let Some(i) = t.iter().position(|w| !is_word(w)) {
        return Err(WordsProblem::NotInList { position: i + 1 });
    }
    if t.len() < MIN_WORDS {
        return Err(WordsProblem::TooFew { have: t.len() });
    }
    Ok(t.len())
}

/// Is what the person typed the right shape: at least [`MIN_WORDS`] words, every one on the list? Answers the number
/// of words, or why not. (Says nothing of the words being the RIGHT ones: only the store's key can.)
pub fn check_words_shape(text: &str) -> std::result::Result<usize, WordsProblem> {
    let mut t = tokens(text);
    let r = check_tokens(&t);
    t.iter_mut().for_each(|w| w.zeroize());
    r
}

/// The recovery sheet's QR payload for `words` (already words of the list, any case): [`QR_PREFIX`] and the words
/// joined by single hyphens.
pub fn qr_payload(words: &[String]) -> Result<String> {
    let joined = words.join(" ");
    let canon = normalize_words(&joined)?;
    Ok(format!("{QR_PREFIX}{}", canon.replace(' ', "-")))
}

/// The words of a scanned QR payload, or why it is not one. Requires the [`QR_PREFIX`] (a bare text of words is not
/// a payload: use [`normalize_words`] for typed text).
pub fn parse_qr_payload(payload: &str) -> Result<Vec<String>> {
    let p = payload.trim();
    if !p.to_lowercase().starts_with(QR_PREFIX) {
        return Err(StoreError::Passcode("that is not a Hearth recovery code".into()));
    }
    let canon = normalize_words(p)?;
    Ok(canon.split(' ').map(str::to_string).collect())
}

/// The title of the recovery sheet (copy deck `sheet.title`).
pub const SHEET_TITLE: &str = "Hearth chat recovery sheet";
/// The one line of warning (copy deck `sheet.line`).
pub const SHEET_WARNING: &str = "Keep it somewhere safe. Anyone with this sheet and your Hearth password can read your chats.";

/// What the clients draw on the recovery sheet (printed, or saved as a PDF). The core makes this content and keeps
/// none of it; the clients must not store it either (copy deck 9.1: not in Hearth Notes, not on the server, not in a
/// backup). Zeroed when dropped.
#[derive(Clone, PartialEq, Eq)]
pub struct RecoverySheet {
    /// [`SHEET_TITLE`].
    pub title: String,
    /// The words, in order (shown large, numbered 1 to 4).
    pub words: Vec<String>,
    /// The same words on one line, separated by spaces (for a "copy" or a password manager's password field).
    pub words_line: String,
    /// What to encode in the QR code: [`QR_PREFIX`] and the words separated by hyphens.
    pub qr_payload: String,
    /// [`SHEET_WARNING`].
    pub warning: String,
    /// "Made on `<date>` for `<account address>`" (copy deck `sheet.date`).
    pub made_on: String,
}

impl std::fmt::Debug for RecoverySheet {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "RecoverySheet({} words)", self.words.len())
    }
}

impl Drop for RecoverySheet {
    fn drop(&mut self) {
        self.words.iter_mut().for_each(|w| w.zeroize());
        self.words_line.zeroize();
        self.qr_payload.zeroize();
    }
}

/// The recovery sheet for `words` (the generated or typed words of the passcode), made for `address` on `date`.
/// `date` is text the client formats in the person's own way (the core has no clock); both are put in the sheet as
/// given. Fails when the words are not a passcode of words.
pub fn recovery_sheet(words: &[String], address: &str, date: &str) -> Result<RecoverySheet> {
    let mut canon = normalize_words(&words.join(" "))?;
    let list: Vec<String> = canon.split(' ').map(str::to_string).collect();
    let sheet = RecoverySheet {
        title: SHEET_TITLE.to_string(),
        words_line: canon.clone(),
        qr_payload: format!("{QR_PREFIX}{}", canon.replace(' ', "-")),
        words: list,
        warning: SHEET_WARNING.to_string(),
        made_on: format!("Made on {date} for {address}"),
    };
    canon.zeroize();
    Ok(sheet)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_list_is_the_eff_large_list_without_hyphens() {
        let l = wordlist();
        assert_eq!(l.len(), WORDLIST_LEN);
        assert!(l.windows(2).all(|w| w[0] < w[1]), "sorted and unique (the lookup is a binary search)");
        assert!(l.iter().all(|w| w.len() >= 3 && w.len() <= 9 && w.bytes().all(|b| b.is_ascii_lowercase())));
        assert_eq!((l[0], l[l.len() - 1]), ("abacus", "zoom"));
        for hyph in ["drop", "felt", "yo"] {
            // the four hyphenated entries are out; their halves may still be words on their own
            assert!(!is_word(&format!("{hyph}-x")));
        }
        assert!(!l.iter().any(|w| w.contains('-')));
        assert!((words_bits(4) - 51.70).abs() < 0.01, "{}", words_bits(4));
    }

    #[test]
    fn the_list_never_changes() {
        use sha2::{Digest, Sha256};
        let h = Sha256::digest(LIST.as_bytes());
        let hex: String = h.iter().map(|b| format!("{b:02x}")).collect();
        assert_eq!(hex, "18586c092f641ecd1a471dd6ab35618ab69f0aa7483486424f7caf0996d06259", "the word list is a key: never edit it");
    }

    #[test]
    fn rejection_sampling_has_no_bias() {
        // every index has exactly eight 16-bit numbers that map to it; the tail is refused
        let mut count = vec![0u32; WORDLIST_LEN];
        let mut refused = 0u32;
        for x in 0..=u16::MAX {
            let mut given = false;
            let i = draw_index(|| {
                if given {
                    refused += 1;
                    0
                } else {
                    given = true;
                    x
                }
            });
            count[i] += 1;
        }
        // numbers >= 62,176 are thrown away and the retry (the 0 above) lands on index 0 once each
        assert_eq!(refused, 65536 - 62176);
        assert!(count[1..].iter().all(|c| *c == 8), "all but index 0 are hit eight times");
        assert_eq!(count[0], 8 + refused, "index 0 only gets the test harness's own retries");
        // the plain modulo would have been biased: 65536 % 7772 = 3360 indexes would have had nine
        assert_eq!(65536 % WORDLIST_LEN, 3360);
    }

    #[test]
    fn generated_words_are_in_the_list_and_differ() {
        let a = generate_passcode_words().unwrap();
        let b = generate_passcode_words().unwrap();
        assert_eq!(a.len(), 4);
        assert!(a.iter().all(|w| is_word(w)));
        assert_ne!(a, b, "two draws of 51.7 bits are equal with chance 2^-51");
        assert!(generate_words(0).is_err() && generate_words(MAX_WORDS + 1).is_err());
        // a thousand draws: all words, and spread over the list (a sanity check, not a statistical proof)
        let mut seen = std::collections::HashSet::new();
        for _ in 0..500 {
            for w in generate_words(4).unwrap() {
                assert!(is_word(&w));
                seen.insert(w);
            }
        }
        assert!(seen.len() > 1500, "{} different words in 2000 draws", seen.len());
    }

    #[test]
    fn normalising_what_a_person_types() {
        let want = "abacus zoning hurry mango";
        for typed in [
            "abacus zoning hurry mango",
            "  Abacus   ZONING\thurry\nmango  ",
            "abacus-zoning-hurry-mango",
            "Abacus, Zoning, Hurry, Mango.",
            "abacus - zoning - hurry - mango",
            "hearth-words:v1:abacus-zoning-hurry-mango",
            "HEARTH-WORDS:V1:Abacus-Zoning-Hurry-Mango",
        ] {
            assert_eq!(normalize_words(typed).as_deref(), Ok(want), "{typed:?}");
        }
        assert_eq!(normalize_words("abacus zoning hurry"), Err(WordsProblem::TooFew { have: 3 }));
        assert_eq!(normalize_words(""), Err(WordsProblem::Empty));
        assert_eq!(normalize_words(" - , "), Err(WordsProblem::Empty));
        assert_eq!(normalize_words("abacus zoning hurry mangoo"), Err(WordsProblem::NotInList { position: 4 }));
        assert_eq!(normalize_words("abacus xyzzy hurry"), Err(WordsProblem::NotInList { position: 2 }));
        assert_eq!(normalize_words("abacus zoning hurry mango 1"), Ok(want.into()), "a lone digit is a separator");
        assert_eq!(normalize_words("abacus zoning hurry mango caf\u{e9}"), Err(WordsProblem::NotInList { position: 5 }));
        let five = "abacus zoning hurry mango abdomen";
        assert_eq!(check_words_shape(five), Ok(5), "more than four words is allowed");
        let many = vec!["abacus"; MAX_WORDS + 1].join(" ");
        assert_eq!(check_words_shape(&many), Err(WordsProblem::TooMany));
        assert_eq!(check_words_shape("abacus zoning hurry mango"), Ok(4));
        assert!(!WordsProblem::NotInList { position: 2 }.sentence().contains("xyzzy"));
    }

    #[test]
    fn the_qr_payload_round_trips() {
        let w: Vec<String> = ["abacus", "zoning", "hurry", "mango"].iter().map(|s| s.to_string()).collect();
        let p = qr_payload(&w).unwrap();
        assert_eq!(p, "hearth-words:v1:abacus-zoning-hurry-mango");
        assert_eq!(parse_qr_payload(&p).unwrap(), w);
        assert_eq!(parse_qr_payload(&format!("  {p}\n")).unwrap(), w);
        assert!(parse_qr_payload("abacus-zoning-hurry-mango").is_err(), "no prefix, no payload");
        assert!(parse_qr_payload("hearth-words:v2:abacus-zoning-hurry-mango").is_err());
        assert!(parse_qr_payload("hearth-words:v1:abacus-zoning-hurry").is_err());
        assert!(qr_payload(&["abacus".to_string(), "nonword".to_string()]).is_err());
    }

    #[test]
    fn the_recovery_sheet() {
        let w: Vec<String> = ["Abacus", "zoning", "hurry", "mango"].iter().map(|s| s.to_string()).collect();
        let s = recovery_sheet(&w, "ann@example.org", "31 December 2026").unwrap();
        assert_eq!(s.title, "Hearth chat recovery sheet");
        assert_eq!(s.words, ["abacus", "zoning", "hurry", "mango"]);
        assert_eq!(s.words_line, "abacus zoning hurry mango");
        assert_eq!(s.qr_payload, "hearth-words:v1:abacus-zoning-hurry-mango");
        assert_eq!(s.made_on, "Made on 31 December 2026 for ann@example.org");
        assert_eq!(s.warning, "Keep it somewhere safe. Anyone with this sheet and your Hearth password can read your chats.");
        assert!(!format!("{s:?}").contains("abacus"), "Debug never shows the words");
        assert!(recovery_sheet(&w[..3], "a@b.c", "today").is_err());
    }
}
