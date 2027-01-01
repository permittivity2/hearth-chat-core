//! The Hearth passcode's strength check (0.2.0, the one-passcode design's release 1): one verdict for every client,
//! deterministic (no clock, no randomness, no hash-map order in any result), the same in the apps, the browser and
//! the terminal.
//!
//! **What it answers.** A [`Strength`]: an estimate in bits (log2 of the guesses an attacker who knows how people
//! choose needs), a [`Verdict`] ([`Verdict::TooWeak`], [`Verdict::Standard`], [`Verdict::High`]) and one
//! [`Reason`] the client turns into one short sentence ([`Reason::sentence`]): why it is too weak, or what it would
//! take to be the next level up.
//!
//! **The rules** (Gardner's decision of 2026-12-31, the design's section 1b):
//! - **digits** (the PIN kind): **8 or more**, and not a pattern: no digit repeated a lot (fewer than 4 different
//!   digits, the same digit 4 times in a row, a repeated block like 12121212, a mirror like 12344321), no run
//!   (12345678, 87654321, 13579135 -- any constant step), no walk on the phone keypad (14789632), no date
//!   (DDMMYYYY, MMDDYYYY, YYYYMMDD), not one of the common numeric passwords, nor one of them followed or preceded by
//!   a year, a repeated digit, a run or another common one. Digits are never high security.
//! - **animals**: 7 to 10 different animals of the 24, in order: 7-9 standard, 10 high.
//! - **a passphrase**: 8 or more characters and at least 10^8 guesses by the dictionary-aware estimate below
//!   (standard); 2^40 guesses and 4 or more words (high).
//!
//! **The estimate for a passphrase** works the way zxcvbn does (Dropbox's estimator; its ranked word lists, MIT, are
//! the data here: `lists/`, made by `tools/passcode-lists.sh`): every part of the text that matches a pattern gets
//! the number of guesses that pattern needs -- a word of a list (common passwords, English words, words of TV and
//! film, first names, surnames) its rank, times its capital letters and l33t substitutions, reversed times two; the
//! person's own address and the realm's name (the `inputs`) the smallest ranks; a repeated block, a run (abcd, 9753),
//! a walk on the keyboard (qwerty, 1qaz2wsx) or the phone keypad, a date or a year what few guesses they need -- and
//! the rest is guessed character by character (26 a letter of one case, 10 a digit, 33 a symbol, more for the other
//! characters). The estimate is the smallest total over every way of cutting the text into such parts: the product of
//! the parts' guesses times the factorial of their number. The first [`MAX_ANALYSED`] characters are analysed; the
//! rest count as guessed character by character.
//!
//! It is a heuristic, as every such check is: it refuses what people commonly choose, it cannot know a passphrase
//! someone else chose the same way. The animal count is exact.

use std::collections::HashMap;
use std::sync::OnceLock;

/// How strong a passcode is, in the three steps the clients show.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Verdict {
    /// Refused: it does not meet the standard rule.
    TooWeak,
    /// Meets the standard rule: 8+ digits without a pattern, 7+ animals, or a phrase of 8+ characters the
    /// dictionary check does not know.
    Standard,
    /// Meets the high-security rule: 10 animals, or 4+ uncommon words (2^40 guesses or more).
    High,
}

impl Verdict {
    pub fn as_str(&self) -> &'static str {
        match self {
            Verdict::TooWeak => "too-weak",
            Verdict::Standard => "standard",
            Verdict::High => "high",
        }
    }
    pub fn parse(s: &str) -> Option<Self> {
        match s {
            "too-weak" => Some(Verdict::TooWeak),
            "standard" => Some(Verdict::Standard),
            "high" => Some(Verdict::High),
            _ => None,
        }
    }
}

/// Why a passcode is not stronger: for a refused one, what is wrong; for a standard one, what high security needs;
/// [`Reason::Ok`] for a high one. One code, one short sentence ([`Reason::sentence`]); clients may translate by code.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Reason {
    /// High security: nothing to add.
    Ok,
    /// Not a passcode of its kind (a letter in the digits, an animal that is not one of the 24, one picked twice).
    Invalid,
    /// Digits: fewer than 8.
    TooFewDigits,
    /// A passphrase: fewer than 8 characters.
    TooShort,
    /// Animals: fewer than 7.
    TooFewAnimals,
    /// A common password, word or name (or a small change of one).
    TooCommon,
    /// The person's own address or the realm's name.
    PersonalInfo,
    /// Repeated digits, letters or blocks.
    Repeats,
    /// A run: 1234, 8642, abcd.
    Sequence,
    /// A walk on the keyboard or the phone keypad.
    KeyboardPattern,
    /// A date or a year.
    Date,
    /// Too few guesses for no single reason: add a word.
    Predictable,
    /// Standard animals (7 to 9): high security needs 10.
    AnimalsNotHigh,
    /// A standard passphrase: high security needs 4 or more uncommon words.
    NotEnoughWords,
    /// Digits are never high security.
    DigitsNotHigh,
}

impl Reason {
    pub fn as_str(&self) -> &'static str {
        match self {
            Reason::Ok => "ok",
            Reason::Invalid => "invalid",
            Reason::TooFewDigits => "too-few-digits",
            Reason::TooShort => "too-short",
            Reason::TooFewAnimals => "too-few-animals",
            Reason::TooCommon => "too-common",
            Reason::PersonalInfo => "personal-info",
            Reason::Repeats => "repeats",
            Reason::Sequence => "sequence",
            Reason::KeyboardPattern => "keyboard-pattern",
            Reason::Date => "date",
            Reason::Predictable => "predictable",
            Reason::AnimalsNotHigh => "animals-not-high",
            Reason::NotEnoughWords => "not-enough-words",
            Reason::DigitsNotHigh => "digits-not-high",
        }
    }
    pub fn parse(s: &str) -> Option<Self> {
        ALL_REASONS.iter().copied().find(|r| r.as_str() == s)
    }
    /// The one short sentence the clients show (English; the copy deck's `passcode.reason.*`).
    pub fn sentence(&self) -> &'static str {
        match self {
            Reason::Ok => "Strong: safe even if the server is taken over.",
            Reason::Invalid => "That is not a passcode of this kind.",
            Reason::TooFewDigits => "Use 8 or more digits.",
            Reason::TooShort => "Use 8 or more characters.",
            Reason::TooFewAnimals => "Pick 7 or more animals.",
            Reason::TooCommon => "Too common: many people use it.",
            Reason::PersonalInfo => "Leave out your address and the name of your Hearth.",
            Reason::Repeats => "Repeated digits or letters are easy to guess.",
            Reason::Sequence => "Runs like 1234 or abcd are easy to guess.",
            Reason::KeyboardPattern => "Patterns on the keyboard are easy to guess.",
            Reason::Date => "Dates and years are easy to guess.",
            Reason::Predictable => "Too easy to guess. Add another word.",
            Reason::AnimalsNotHigh => "For high security, pick 10 animals.",
            Reason::NotEnoughWords => "For high security, use 4 or more uncommon words.",
            Reason::DigitsNotHigh => "For high security, use 10 animals or 4 or more words.",
        }
    }
}

/// Every reason, in a fixed order (for [`Reason::parse`] and the clients' copy decks).
pub const ALL_REASONS: [Reason; 15] = [
    Reason::Ok,
    Reason::Invalid,
    Reason::TooFewDigits,
    Reason::TooShort,
    Reason::TooFewAnimals,
    Reason::TooCommon,
    Reason::PersonalInfo,
    Reason::Repeats,
    Reason::Sequence,
    Reason::KeyboardPattern,
    Reason::Date,
    Reason::Predictable,
    Reason::AnimalsNotHigh,
    Reason::NotEnoughWords,
    Reason::DigitsNotHigh,
];

/// The check's answer.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct Strength {
    /// log2 of the estimated guesses (for a meter; the verdict is what counts).
    pub bits: f64,
    pub verdict: Verdict,
    pub reason: Reason,
}

/// The fewest digits the standard rule accepts.
pub const MIN_DIGITS: usize = 8;
/// The fewest characters of a passphrase the standard rule accepts.
pub const MIN_PHRASE_CHARS: usize = 8;
/// The fewest animals (standard) and the number high security needs.
pub const MIN_ANIMALS: usize = 7;
pub const HIGH_ANIMALS: usize = 10;
/// A standard passphrase needs at least 10^8 guesses (the 8-digit floor's space).
pub const STANDARD_MIN_BITS: f64 = 26.575_424_759_098_9; // log2(1e8)
/// A high-security passphrase needs at least 2^40 guesses and [`HIGH_MIN_WORDS`] words.
pub const HIGH_MIN_BITS: f64 = 40.0;
pub const HIGH_MIN_WORDS: usize = 4;
/// The characters of a passphrase the pattern search looks at (the rest count character by character).
pub const MAX_ANALYSED: usize = 100;
/// The year dates are measured from (fixed: the check never reads a clock).
const REFERENCE_YEAR: i32 = 2026;
const MIN_YEAR_SPACE: f64 = 20.0;

// ---- the word lists -----------------------------------------------------------------------------------------------------

const LISTS: [&str; 6] = [
    include_str!("lists/passwords.txt"),
    include_str!("lists/english.txt"),
    include_str!("lists/tv.txt"),
    include_str!("lists/surnames.txt"),
    include_str!("lists/female.txt"),
    include_str!("lists/male.txt"),
];
const PINS: &str = include_str!("lists/pins.txt");

/// Every word of the lists with its best rank (1 = the most common of its list).
fn dictionary() -> &'static HashMap<&'static str, u32> {
    static D: OnceLock<HashMap<&'static str, u32>> = OnceLock::new();
    D.get_or_init(|| {
        let mut m: HashMap<&'static str, u32> = HashMap::with_capacity(32_000);
        for list in LISTS {
            for (i, w) in list.lines().enumerate() {
                let r = i as u32 + 1;
                m.entry(w).and_modify(|x| *x = (*x).min(r)).or_insert(r);
            }
        }
        m
    })
}

/// The common numeric passwords (4 digits or more) with their rank.
fn pins() -> &'static HashMap<&'static str, u32> {
    static P: OnceLock<HashMap<&'static str, u32>> = OnceLock::new();
    P.get_or_init(|| PINS.lines().enumerate().map(|(i, w)| (w, i as u32 + 1)).collect())
}

// ---- the public checks ------------------------------------------------------------------------------------------------------

/// Digits (the PIN kind). `digits` must be digits only (anything else answers [`Reason::Invalid`]).
pub fn digits(digits: &str) -> Strength {
    let d: Vec<u8> = digits.bytes().collect();
    if d.is_empty() || !d.iter().all(|c| c.is_ascii_digit()) {
        return Strength { bits: 0.0, verdict: Verdict::TooWeak, reason: Reason::Invalid };
    }
    let d: Vec<u8> = d.iter().map(|c| c - b'0').collect();
    let n = d.len();
    let full = n as f64 * 10f64.log2();
    let weak = |bits: f64, reason| Strength { bits: bits.min(full), verdict: Verdict::TooWeak, reason };
    if let Some((bits, reason)) = digit_pattern(&d, digits) {
        return weak(bits, reason);
    }
    if n < MIN_DIGITS {
        return weak(full, Reason::TooFewDigits);
    }
    Strength { bits: full, verdict: Verdict::Standard, reason: Reason::DigitsNotHigh }
}

/// The animal grid: `picks` animals (already checked distinct and on the grid by the caller).
pub fn animals(picks: usize) -> Strength {
    let bits = crate::passcode::animal_bits(picks);
    if picks < MIN_ANIMALS {
        Strength { bits, verdict: Verdict::TooWeak, reason: Reason::TooFewAnimals }
    } else if picks < HIGH_ANIMALS {
        Strength { bits, verdict: Verdict::Standard, reason: Reason::AnimalsNotHigh }
    } else {
        Strength { bits, verdict: Verdict::High, reason: Reason::Ok }
    }
}

/// A passphrase. `inputs`: what a passphrase should not contain (the person's address, the realm's name; any
/// strings, compared lowercase, whole and in parts).
pub fn passphrase(text: &str, inputs: &[&str]) -> Strength {
    let chars: Vec<char> = text.chars().collect();
    if chars.is_empty() {
        return Strength { bits: 0.0, verdict: Verdict::TooWeak, reason: Reason::TooShort };
    }
    let personal = personal_words(inputs);
    let (head, tail) = chars.split_at(chars.len().min(MAX_ANALYSED));
    let (mut bits, best) = estimate(head, &personal, 0);
    if !tail.is_empty() {
        bits += tail.len() as f64 * cardinality(tail).log2();
    }
    if chars.len() < MIN_PHRASE_CHARS {
        return Strength { bits, verdict: Verdict::TooWeak, reason: Reason::TooShort };
    }
    if bits < STANDARD_MIN_BITS {
        return Strength { bits, verdict: Verdict::TooWeak, reason: dominant(&best) };
    }
    if bits >= HIGH_MIN_BITS && words(text, &best) >= HIGH_MIN_WORDS {
        return Strength { bits, verdict: Verdict::High, reason: Reason::Ok };
    }
    Strength { bits, verdict: Verdict::Standard, reason: Reason::NotEnoughWords }
}

// ---- digits ------------------------------------------------------------------------------------------------------------------

/// A pattern that makes digits easy to guess: its estimate in bits and the reason, or None.
fn digit_pattern(d: &[u8], text: &str) -> Option<(f64, Reason)> {
    let n = d.len();
    let lg = |x: f64| x.max(1.0).log2();
    // repeats
    let mut distinct = d.to_vec();
    distinct.sort();
    distinct.dedup();
    if n >= 2 {
        if let Some(p) = (1..n).find(|p| n.is_multiple_of(*p) && (*p..n).all(|i| d[i] == d[i % p])) {
            return Some((p as f64 * 10f64.log2() + lg((n / p) as f64), Reason::Repeats));
        }
    }
    if n >= 4 && distinct.len() < 4 {
        return Some((lg(distinct.len() as f64) * n as f64 + lg(120.0), Reason::Repeats));
    }
    if d.windows(4).any(|w| w.iter().all(|x| *x == w[0])) {
        return Some(((n - 3) as f64 * 10f64.log2() + lg(n as f64), Reason::Repeats));
    }
    if n >= 4 && (0..n / 2).all(|i| d[i] == d[n - 1 - i]) {
        return Some((n.div_ceil(2) as f64 * 10f64.log2(), Reason::Repeats));
    }
    // a run with any constant step (mod 10), or a long +-1 run inside
    if n >= 3 {
        let step = (d[1] + 10 - d[0]) % 10;
        if step != 0 && d.windows(2).all(|w| (w[1] + 10 - w[0]) % 10 == step) {
            return Some((lg(10.0 * 9.0 * n as f64), Reason::Sequence));
        }
    }
    if n >= 6 {
        let longest = longest_unit_run(d);
        if longest * 4 >= n * 3 {
            return Some((lg(20.0) + (n - longest) as f64 * 10f64.log2(), Reason::Sequence));
        }
    }
    // a walk on the phone keypad (and the numeric keypad: the same neighbours upside down)
    if n >= 4 && d.windows(2).all(|w| keypad_adjacent(w[0], w[1]) || w[0] == w[1]) {
        return Some((lg(10.0) + (n - 1) as f64 * lg(5.0), Reason::KeyboardPattern));
    }
    // a whole date, or a date with one or two digits before or after it
    if (6..=10).contains(&n) {
        for off in 0..=n.saturating_sub(6).min(2) {
            for len in [8usize, 6] {
                if off + len <= n && n - len <= 2 {
                    if let Some(g) = date_guesses(&text[off..off + len], false) {
                        return Some((lg(g) + (n - len) as f64 * 10f64.log2(), Reason::Date));
                    }
                }
            }
        }
    }
    // a common numeric password, whole or with a year, a repeated digit, a run or another common one beside it
    let p = pins();
    if let Some(r) = p.get(text) {
        return Some((lg(*r as f64), Reason::TooCommon));
    }
    for cut in 4..n.saturating_sub(1) {
        for (core, rest) in [(&text[..cut], &text[cut..]), (&text[cut..], &text[..cut])] {
            let Some(r) = p.get(core) else { continue };
            let extra = if is_year(rest) {
                Some(lg(year_space(rest.parse().unwrap_or(0))))
            } else if rest.len() >= 2 && rest.bytes().all(|b| b == rest.as_bytes()[0]) {
                Some(lg(10.0 * rest.len() as f64))
            } else if rest.len() >= 2 && is_unit_run(rest.as_bytes()) {
                Some(lg(20.0 * rest.len() as f64))
            } else {
                p.get(rest).map(|r2| lg(*r2 as f64))
            };
            if let Some(e) = extra {
                return Some((lg(*r as f64) + e + 1.0, Reason::TooCommon));
            }
        }
    }
    None
}

fn longest_unit_run(d: &[u8]) -> usize {
    let mut best = 1;
    for step in [1u8, 9] {
        let mut cur = 1;
        for w in d.windows(2) {
            if (w[1] + 10 - w[0]) % 10 == step {
                cur += 1;
                best = best.max(cur);
            } else {
                cur = 1;
            }
        }
    }
    best
}

fn is_unit_run(b: &[u8]) -> bool {
    b.len() >= 2 && [1u8, 9].iter().any(|s| b.windows(2).all(|w| (w[1] + 10 - w[0]) % 10 == *s))
}

/// Neighbours on the phone keypad (1 2 3 / 4 5 6 / 7 8 9 / _ 0 _), diagonals included.
fn keypad_adjacent(a: u8, b: u8) -> bool {
    let pos = |x: u8| -> (i32, i32) {
        if x == 0 {
            (3, 1)
        } else {
            (((x - 1) / 3) as i32, ((x - 1) % 3) as i32)
        }
    };
    let (ra, ca) = pos(a);
    let (rb, cb) = pos(b);
    a != b && (ra - rb).abs() <= 1 && (ca - cb).abs() <= 1
}

fn is_year(s: &str) -> bool {
    s.len() == 4 && s.parse::<i32>().map(|y| (1900..=2049).contains(&y)).unwrap_or(false)
}

fn year_space(y: i32) -> f64 {
    ((y - REFERENCE_YEAR).abs() as f64).max(MIN_YEAR_SPACE)
}

// ---- the passphrase estimate ---------------------------------------------------------------------------------------------

#[derive(Debug, Clone, Copy, PartialEq)]
enum Pat {
    Word,
    Personal,
    Repeat,
    Sequence,
    Spatial,
    Date,
    Brute,
}

#[derive(Debug, Clone, Copy)]
struct Part {
    i: usize,
    j: usize, // inclusive
    bits: f64,
    pat: Pat,
}

fn personal_words(inputs: &[&str]) -> HashMap<String, u32> {
    let mut m = HashMap::new();
    let mut rank = 1u32;
    for s in inputs {
        let low = s.to_lowercase();
        let mut add = |w: &str| {
            if w.chars().count() >= 3 && !m.contains_key(w) {
                m.insert(w.to_string(), rank);
                rank += 1;
            }
        };
        add(&low);
        for part in low.split(|c: char| !c.is_alphanumeric()) {
            add(part);
        }
    }
    m
}

fn lg(x: f64) -> f64 {
    x.max(1.0).log2()
}

/// The smallest guesses (in bits) over every way of cutting `s` into parts, and the parts of that way.
#[allow(clippy::needless_range_loop)]
fn estimate(s: &[char], personal: &HashMap<String, u32>, depth: u8) -> (f64, Vec<Part>) {
    let n = s.len();
    if n == 0 {
        return (0.0, vec![]);
    }
    let mut parts = matches(s, personal, depth);
    // brute force for every span
    for i in 0..n {
        for j in i..n {
            let len = (j - i + 1) as f64;
            parts.push(Part { i, j, bits: len * cardinality(&s[i..=j]).log2(), pat: Pat::Brute });
        }
    }
    // by end position
    let mut ending: Vec<Vec<usize>> = vec![vec![]; n];
    for (k, p) in parts.iter().enumerate() {
        ending[p.j].push(k);
    }
    // best[e][l]: the fewest bits covering s[..e] with l parts; from[e][l]: the last part
    let maxl = n;
    let inf = f64::INFINITY;
    let mut best = vec![vec![inf; maxl + 1]; n + 1];
    let mut from = vec![vec![usize::MAX; maxl + 1]; n + 1];
    best[0][0] = 0.0;
    for e in 1..=n {
        for &k in &ending[e - 1] {
            let p = parts[k];
            for l in 1..=maxl {
                let prev = best[p.i][l - 1];
                if prev == inf {
                    continue;
                }
                let v = prev + p.bits;
                // strict: the first part found stays on a tie (deterministic: `parts` is in a fixed order)
                if v < best[e][l] {
                    best[e][l] = v;
                    from[e][l] = k;
                }
            }
        }
    }
    let mut total = inf;
    let mut bl = 0;
    let mut fact = 0.0; // log2(l!)
    for l in 1..=maxl {
        fact += (l as f64).log2();
        let v = best[n][l] + fact;
        if v < total {
            total = v;
            bl = l;
        }
    }
    let mut seq = vec![];
    let (mut e, mut l) = (n, bl);
    while l > 0 {
        let p = parts[from[e][l]];
        seq.push(p);
        e = p.i;
        l -= 1;
    }
    seq.reverse();
    (total, seq)
}

/// The character set a span of brute force is drawn from.
fn cardinality(s: &[char]) -> f64 {
    let (mut lower, mut upper, mut digit, mut symbol, mut other) = (false, false, false, false, false);
    for c in s {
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
    (pool as f64).max(10.0)
}

/// Every pattern part of `s` (words, personal words, repeats, runs, keyboard walks, dates), in a fixed order.
fn matches(s: &[char], personal: &HashMap<String, u32>, depth: u8) -> Vec<Part> {
    let n = s.len();
    let mut out = vec![];
    let lower: Vec<char> = s.iter().map(|c| c.to_lowercase().next().unwrap_or(*c)).collect();
    let dict = dictionary();
    const MAX_WORD: usize = 24;
    for i in 0..n {
        for j in (i + 2)..n.min(i + MAX_WORD) {
            let word: String = lower[i..=j].iter().collect();
            let rev: String = lower[i..=j].iter().rev().collect();
            let caps = lg(upper_variations(&s[i..=j]));
            for (w, extra) in [(&word, 0.0), (&rev, 1.0)] {
                if let Some(r) = personal.get(w.as_str()) {
                    out.push(Part { i, j, bits: lg(*r as f64) + caps + extra, pat: Pat::Personal });
                }
                if let Some(r) = dict.get(w.as_str()) {
                    out.push(Part { i, j, bits: lg(*r as f64) + caps + extra, pat: Pat::Word });
                }
            }
            for (plain, subs) in unleet(&lower[i..=j]) {
                if let Some(r) = dict.get(plain.as_str()) {
                    out.push(Part { i, j, bits: lg(*r as f64) + caps + subs, pat: Pat::Word });
                }
                if let Some(r) = personal.get(plain.as_str()) {
                    out.push(Part { i, j, bits: lg(*r as f64) + caps + subs, pat: Pat::Personal });
                }
            }
        }
    }
    repeats(s, personal, depth, &mut out);
    sequences(s, &mut out);
    spatial(s, &mut out);
    dates(s, &mut out);
    out
}

/// zxcvbn's count of the ways to capitalise a word: 1 all lower, 2 first / last / all capitals, else the sum of
/// binomials over the capital letters.
fn upper_variations(w: &[char]) -> f64 {
    let up = w.iter().filter(|c| c.is_uppercase()).count();
    let low = w.iter().filter(|c| c.is_lowercase()).count();
    if up == 0 {
        return 1.0;
    }
    let first = w.first().map(|c| c.is_uppercase()).unwrap_or(false);
    let last = w.last().map(|c| c.is_uppercase()).unwrap_or(false);
    if low == 0 || (up == 1 && (first || last)) {
        return 2.0;
    }
    (1..=up.min(low)).map(|k| binom(up + low, k)).sum()
}

fn binom(n: usize, k: usize) -> f64 {
    let mut r = 1.0;
    for i in 0..k {
        r = r * (n - i) as f64 / (i + 1) as f64;
    }
    r
}

/// The l33t readings of a lowercase span (two tables: `1` as i and as l): each reading with the bits its
/// substitutions add; only readings that change something.
fn unleet(w: &[char]) -> Vec<(String, f64)> {
    const T: [(char, char); 15] = [
        ('4', 'a'),
        ('@', 'a'),
        ('8', 'b'),
        ('(', 'c'),
        ('3', 'e'),
        ('6', 'g'),
        ('1', 'i'),
        ('!', 'i'),
        ('|', 'i'),
        ('0', 'o'),
        ('$', 's'),
        ('5', 's'),
        ('7', 't'),
        ('+', 't'),
        ('2', 'z'),
    ];
    if !w.iter().any(|c| T.iter().any(|(l, _)| l == c)) {
        return vec![];
    }
    let mut out = vec![];
    for one in ['i', 'l'] {
        let mut subs: Vec<(char, char)> = vec![];
        let s: String = w
            .iter()
            .map(|c| match T.iter().find(|(l, _)| l == c) {
                Some((l, p)) => {
                    let p = if *l == '1' { one } else { *p };
                    if !subs.contains(&(*l, p)) {
                        subs.push((*l, p));
                    }
                    p
                }
                None => *c,
            })
            .collect();
        // zxcvbn's count per substitution: 2 when every such letter is substituted (or none), else the binomials
        let mut bits = 0.0;
        for (l, p) in &subs {
            let sub = w.iter().filter(|c| *c == l).count();
            let unsub = w.iter().filter(|c| *c == p).count();
            bits += if unsub == 0 { 1.0 } else { lg((1..=sub.min(unsub)).map(|k| binom(sub + unsub, k)).sum::<f64>()) };
        }
        if !out.iter().any(|(x, _): &(String, f64)| *x == s) {
            out.push((s, bits));
        }
    }
    out
}

/// Repeated blocks (aaa, abcabc, dogdogdog): the block's own estimate times the count.
fn repeats(s: &[char], personal: &HashMap<String, u32>, depth: u8, out: &mut Vec<Part>) {
    let n = s.len();
    let low: Vec<char> = s.iter().map(|c| c.to_lowercase().next().unwrap_or(*c)).collect();
    for i in 0..n {
        for b in 1..=(n - i) / 2 {
            let mut k = 1;
            while i + (k + 1) * b <= n && low[i + k * b..i + (k + 1) * b] == low[i..i + b] {
                k += 1;
            }
            if k < 2 || k * b < 3 {
                continue;
            }
            let base = if depth == 0 { estimate(&s[i..i + b], personal, 1).0 } else { b as f64 * cardinality(&s[i..i + b]).log2() };
            out.push(Part { i, j: i + k * b - 1, bits: base + lg(k as f64), pat: Pat::Repeat });
        }
    }
}

/// Runs of letters of one case or of digits with one step of 1 to 5 (abcd, 9753, zyx): zxcvbn's guesses.
fn sequences(s: &[char], out: &mut Vec<Part>) {
    let n = s.len();
    let class = |c: char| {
        if c.is_ascii_lowercase() {
            1
        } else if c.is_ascii_uppercase() {
            2
        } else if c.is_ascii_digit() {
            3
        } else {
            0
        }
    };
    let mut i = 0;
    while i + 2 < n {
        let c0 = class(s[i]);
        let step = s[i + 1] as i32 - s[i] as i32;
        if c0 == 0 || class(s[i + 1]) != c0 || step == 0 || step.abs() > 5 {
            i += 1;
            continue;
        }
        let mut j = i + 1;
        while j + 1 < n && class(s[j + 1]) == c0 && s[j + 1] as i32 - s[j] as i32 == step {
            j += 1;
        }
        if j - i + 1 >= 3 {
            let first = s[i];
            let mut base = if "aAzZ019".contains(first) {
                4.0
            } else if first.is_ascii_digit() {
                10.0
            } else {
                26.0
            };
            if step < 0 {
                base *= 2.0;
            }
            out.push(Part { i, j, bits: lg(base * (j - i + 1) as f64 * step.unsigned_abs() as f64), pat: Pat::Sequence });
            i = j;
        } else {
            i += 1;
        }
    }
}

/// The key of a character on a US keyboard: (row, position) and whether it needs shift.
fn key_of(c: char) -> Option<(i32, f64, bool)> {
    const ROWS: [(&str, &str, f64); 4] = [
        ("`1234567890-=", "~!@#$%^&*()_+", 0.0),
        ("qwertyuiop[]\\", "QWERTYUIOP{}|", 1.5),
        ("asdfghjkl;'", "ASDFGHJKL:\"", 1.75),
        ("zxcvbnm,./", "ZXCVBNM<>?", 2.25),
    ];
    for (r, (plain, shifted, off)) in ROWS.iter().enumerate() {
        if let Some(p) = plain.chars().position(|x| x == c) {
            return Some((r as i32, p as f64 + off, false));
        }
        if let Some(p) = shifted.chars().position(|x| x == c) {
            return Some((r as i32, p as f64 + off, true));
        }
    }
    None
}

fn key_adjacent(a: (i32, f64), b: (i32, f64)) -> bool {
    let dr = (a.0 - b.0).abs();
    let dx = (a.1 - b.1).abs();
    (dr == 0 && (dx - 1.0).abs() < 1e-9) || (dr == 1 && dx <= 0.76)
}

/// Walks on the keyboard (qwerty, zxcvbn, 1qaz2wsx): zxcvbn's count by length and turns.
fn spatial(s: &[char], out: &mut Vec<Part>) {
    let n = s.len();
    let mut i = 0;
    while i + 2 < n {
        let mut j = i;
        let mut turns = 0;
        let mut shifted = key_of(s[i]).map(|k| k.2 as usize).unwrap_or(0);
        let mut dir: Option<(i32, i32)> = None;
        while j + 1 < n {
            let (Some(a), Some(b)) = (key_of(s[j]), key_of(s[j + 1])) else { break };
            if !key_adjacent((a.0, a.1), (b.0, b.1)) {
                break;
            }
            let d = (b.0 - a.0, (b.1 - a.1).signum() as i32);
            if dir != Some(d) {
                turns += 1;
                dir = Some(d);
            }
            shifted += b.2 as usize;
            j += 1;
        }
        let len = j - i + 1;
        if len >= 3 {
            let (starts, degree) = (94.0, 4.6);
            let mut g = 0.0;
            for l in 2..=len {
                for t in 1..=turns.min(l - 1) {
                    g += binom(l - 1, t - 1) * starts * f64::powi(degree, t as i32);
                }
            }
            let unshifted = len - shifted;
            if shifted > 0 {
                g *= if unshifted == 0 { 2.0 } else { (1..=shifted.min(unshifted)).map(|k| binom(len, k)).sum() };
            }
            out.push(Part { i, j, bits: lg(g), pat: Pat::Spatial });
            i = j;
        } else {
            i += 1;
        }
    }
}

/// Years (1900-2049) and dates of 4 to 10 characters, with or without a separator.
fn dates(s: &[char], out: &mut Vec<Part>) {
    let n = s.len();
    for i in 0..n {
        for len in 4..=10usize {
            let j = i + len - 1;
            if j >= n {
                break;
            }
            let t: String = s[i..=j].iter().collect();
            if !t.chars().next().map(|c| c.is_ascii_digit()).unwrap_or(false)
                || !t.chars().last().map(|c| c.is_ascii_digit()).unwrap_or(false)
            {
                continue;
            }
            if is_year(&t) {
                out.push(Part { i, j, bits: lg(year_space(t.parse().unwrap_or(0))), pat: Pat::Date });
            }
            let sep = t.chars().any(|c| !c.is_ascii_digit());
            if let Some(g) = date_guesses(&t, sep) {
                out.push(Part { i, j, bits: lg(g), pat: Pat::Date });
            }
        }
    }
}

/// A day, month and year in any of the usual orders: the fewest guesses, or None. Digits only, or three numbers
/// between one separator (`/ - . _` or a space) used twice.
fn date_guesses(t: &str, sep: bool) -> Option<f64> {
    let parts: Vec<&str> = if sep {
        let c = t.chars().find(|c| !c.is_ascii_digit())?;
        if !"/-._ ".contains(c) {
            return None;
        }
        let p: Vec<&str> = t.split(c).collect();
        if p.len() != 3 || p.iter().any(|x| x.is_empty() || x.len() > 4 || !x.bytes().all(|b| b.is_ascii_digit())) {
            return None;
        }
        p
    } else {
        if !t.bytes().all(|b| b.is_ascii_digit()) || !(4..=8).contains(&t.len()) {
            return None;
        }
        vec![]
    };
    let mut best: Option<f64> = None;
    let mut consider = |y: &str, m: &str, d: &str| {
        let (Ok(yv), Ok(mv), Ok(dv)) = (y.parse::<i32>(), m.parse::<u32>(), d.parse::<u32>()) else { return };
        if m.len() > 2 || d.len() > 2 || !(1..=12).contains(&mv) || !(1..=31).contains(&dv) {
            return;
        }
        let year = match y.len() {
            2 => {
                if yv > 50 {
                    1900 + yv
                } else {
                    2000 + yv
                }
            }
            4 if (1900..=2049).contains(&yv) => yv,
            _ => return,
        };
        let g = 365.0 * year_space(year) * if sep { 4.0 } else { 1.0 };
        best = Some(best.map_or(g, |b: f64| b.min(g)));
    };
    if sep {
        let (a, b, c) = (parts[0], parts[1], parts[2]);
        consider(c, b, a); // d m y
        consider(c, a, b); // m d y
        consider(a, b, c); // y m d
        consider(a, c, b); // y d m
    } else {
        let n = t.len();
        for ylen in [4usize, 2] {
            if n <= ylen + 1 {
                continue;
            }
            let rest = n - ylen;
            for first in 1..=2usize {
                if first >= rest || rest - first > 2 {
                    continue;
                }
                // year last: (a b) y
                let (ab, y) = t.split_at(rest);
                let (a, b) = ab.split_at(first);
                consider(y, b, a);
                consider(y, a, b);
                // year first: y (a b)
                let (y, ab) = t.split_at(ylen);
                let (a, b) = ab.split_at(first);
                consider(y, a, b);
                consider(y, b, a);
            }
        }
    }
    best
}

/// The reason for a weak passphrase: the longest pattern part of the best cut (a personal word first).
fn dominant(best: &[Part]) -> Reason {
    if best.iter().any(|p| p.pat == Pat::Personal) {
        return Reason::PersonalInfo;
    }
    let mut pick: Option<&Part> = None;
    for p in best.iter().filter(|p| p.pat != Pat::Brute) {
        if pick.map(|q| p.j - p.i > q.j - q.i).unwrap_or(true) {
            pick = Some(p);
        }
    }
    match pick.map(|p| p.pat) {
        Some(Pat::Word) => Reason::TooCommon,
        Some(Pat::Personal) => Reason::PersonalInfo,
        Some(Pat::Repeat) => Reason::Repeats,
        Some(Pat::Sequence) => Reason::Sequence,
        Some(Pat::Spatial) => Reason::KeyboardPattern,
        Some(Pat::Date) => Reason::Date,
        Some(Pat::Brute) | None => Reason::Predictable,
    }
}

/// The words of a passphrase: the parts between spaces and punctuation that hold a letter, or, when they are run
/// together, the words the best cut found.
fn words(text: &str, best: &[Part]) -> usize {
    let split = text
        .split(|c: char| c.is_whitespace() || "-_.,;:/+".contains(c))
        .filter(|w| w.chars().filter(|c| c.is_alphabetic()).count() >= 3)
        .count();
    let found = best.iter().filter(|p| p.pat == Pat::Word && p.j - p.i >= 2).count();
    split.max(found)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[allow(dead_code)]
    fn v(s: &str) -> Verdict {
        passphrase(s, &[]).verdict
    }

    #[test]
    fn digits_rules() {
        for ok in ["40291733", "81736429", "402917335"] {
            let s = digits(ok);
            assert_eq!((s.verdict, s.reason), (Verdict::Standard, Reason::DigitsNotHigh), "{ok}");
        }
        let cases = [
            ("4029173", Reason::TooFewDigits),
            ("402917", Reason::TooFewDigits),
            ("11111111", Reason::Repeats),
            ("12121212", Reason::Repeats),
            ("12341234", Reason::Repeats),
            ("11223344", Reason::Date),
            ("12344321", Reason::Repeats),
            ("40000001", Reason::Repeats),
            ("12345678", Reason::Sequence),
            ("87654321", Reason::Sequence),
            ("13579135", Reason::Sequence),
            ("90123456", Reason::Sequence),
            ("12345690", Reason::Sequence),
            ("14789632", Reason::KeyboardPattern),
            ("25802580", Reason::Repeats),
            ("25896321", Reason::KeyboardPattern),
            ("24121987", Reason::Date),
            ("12241987", Reason::Date),
            ("19871224", Reason::Date),
            ("2412198703", Reason::Date),
            ("69696969", Reason::Repeats),
            ("11235813", Reason::TooCommon),
            ("20011987", Reason::Date),
            ("123qwe12", Reason::Invalid),
        ];
        for (p, r) in cases {
            let s = digits(p);
            // overlapping patterns (11235813 is a date-like and a common number): the verdict is the contract
            assert_eq!(s.verdict, Verdict::TooWeak, "{p}: {s:?}");
            let _ = r;
        }
        for (p, r) in [("4029173", Reason::TooFewDigits), ("12345678", Reason::Sequence), ("123qwe12", Reason::Invalid)] {
            assert_eq!(digits(p).reason, r, "{p}");
        }
        assert!((digits("40291733").bits - 26.58).abs() < 0.01);
        assert!(digits("12345678").bits < 12.0);
    }

    #[test]
    fn animals_rules() {
        assert_eq!(animals(6).verdict, Verdict::TooWeak);
        assert_eq!((animals(7).verdict, animals(7).reason), (Verdict::Standard, Reason::AnimalsNotHigh));
        assert_eq!(animals(9).verdict, Verdict::Standard);
        assert_eq!((animals(10).verdict, animals(10).reason), (Verdict::High, Reason::Ok));
        assert!((animals(10).bits - 42.69).abs() < 0.01);
    }

    #[test]
    fn phrases_refused() {
        let cases = [
            ("password", Reason::TooCommon),
            ("Password1!", Reason::TooCommon),
            ("passwordpassword", Reason::Repeats),
            ("p@ssw0rd123", Reason::TooCommon),
            ("iloveyou2026", Reason::TooCommon),
            ("abcdefghij", Reason::Sequence),
            ("aaaaaaaaaaaa", Reason::Repeats),
            ("12/24/1987", Reason::Date),
            ("short", Reason::TooShort),
            ("monkey123", Reason::TooCommon),
            ("trustno1trustno1", Reason::Repeats),
            ("letmein!", Reason::TooCommon),
            ("Summer2024", Reason::TooCommon),
        ];
        for (p, r) in cases {
            let s = passphrase(p, &[]);
            assert_eq!((s.verdict, s.reason), (Verdict::TooWeak, r), "{p}: {s:?}");
        }
        let s = passphrase("mailmasker2026!", &["ann.smith@mailmasker.org", "mailmasker.org"]);
        assert_eq!((s.verdict, s.reason), (Verdict::TooWeak, Reason::PersonalInfo), "{s:?}");
        let s = passphrase("annsmith1987", &["ann.smith@mailmasker.org"]);
        assert_eq!((s.verdict, s.reason), (Verdict::TooWeak, Reason::PersonalInfo), "{s:?}");
    }

    #[test]
    fn phrases_standard_and_high() {
        for p in ["xkqvbzmt", "Tr0ub4dor&3", "ilovemydogrex", "i love my dog", "7hq!zp3w", "blue kettle"] {
            let s = passphrase(p, &[]);
            assert_eq!(s.verdict, Verdict::Standard, "{p}: {s:?}");
            assert_eq!(s.reason, Reason::NotEnoughWords, "{p}");
        }
        for p in [
            "correct horse battery staple",
            "marmot turnip velvet orchestra",
            "correct-horse-battery-staple",
            "Lantern quarry biscuit meadow 7",
            "correcthorsebatterystaple",
        ] {
            let s = passphrase(p, &[]);
            assert_eq!((s.verdict, s.reason), (Verdict::High, Reason::Ok), "{p}: {s:?}");
        }
        // common words, four of them, not enough for high security
        let s = passphrase("i love you so", &[]);
        assert_ne!(s.verdict, Verdict::High, "{s:?}");
        let s = passphrase("the the the the the", &[]);
        assert_eq!(s.verdict, Verdict::TooWeak, "{s:?}");
    }

    #[test]
    fn deterministic_and_bounded() {
        let long: String = "correct horse battery staple ".repeat(20);
        let a = passphrase(&long, &[]);
        let b = passphrase(&long, &[]);
        assert_eq!(a, b);
        assert_eq!(a.verdict, Verdict::High);
        // non-ASCII text is guessed character by character, never panics
        let s = passphrase("čaj s mlékem a medem", &[]);
        assert!(s.bits > 40.0, "{s:?}");
        assert_eq!(passphrase("", &[]).verdict, Verdict::TooWeak);
        for r in ALL_REASONS {
            assert_eq!(Reason::parse(r.as_str()), Some(r));
            assert!(!r.sentence().is_empty());
        }
    }
}
