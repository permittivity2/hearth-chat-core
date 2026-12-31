//! Safety numbers (format v1, section "Safety numbers"): the 60 digits two people compare to know nobody sits in
//! the middle. Each side's half is 30 digits made from that person's identity key and address; the two halves are
//! put in ascending order, so both phones show the same 60 digits. Signal's numeric fingerprint, version 0:
//!
//! ```text
//! h_0 = SHA-512( 0x0000 || identity_key || address )
//! h_i = SHA-512( h_(i-1) || identity_key )            for i = 1 .. 5200
//! half = the first 30 bytes of h_5200, six chunks of 5 bytes, each a big-endian number mod 100000, 5 digits each
//! ```

use sha2::{Digest, Sha512};

pub const ITERATIONS: usize = 5200;

/// One person's 30 digits.
pub fn half(identity_key: &[u8], address: &str) -> String {
    let mut h = Sha512::new();
    h.update([0u8, 0u8]);
    h.update(identity_key);
    h.update(address.trim().to_lowercase().as_bytes());
    let mut d = h.finalize();
    for _ in 0..ITERATIONS {
        let mut h = Sha512::new();
        h.update(d);
        h.update(identity_key);
        d = h.finalize();
    }
    let mut out = String::with_capacity(30);
    for c in 0..6 {
        let chunk = &d[c * 5..c * 5 + 5];
        let n = chunk.iter().fold(0u64, |acc, b| (acc << 8) | *b as u64) % 100_000;
        out.push_str(&format!("{n:05}"));
    }
    out
}

/// The 60 digits for two people (the order the arguments come in does not matter).
pub fn safety_number(key_a: &[u8], address_a: &str, key_b: &[u8], address_b: &str) -> String {
    let (a, b) = (half(key_a, address_a), half(key_b, address_b));
    if a <= b {
        a + &b
    } else {
        b + &a
    }
}

/// The prefix of the safety number's QR code (format v1 revision M1, section "Safety numbers").
pub const QR_PREFIX: &str = "hcsn1:";

/// What the QR code carries: `hcsn1:` and the 60 digits. The scanning side computes its own number and compares the
/// two in full; any difference is "not verified".
pub fn qr_payload(number: &str) -> String {
    format!("{QR_PREFIX}{number}")
}

/// Compare a scanned QR payload with the number this side computed: true only for an exact match.
pub fn qr_matches(scanned: &str, number: &str) -> bool {
    scanned.strip_prefix(QR_PREFIX).map(|d| d.len() == 60 && d == number).unwrap_or(false)
}

/// The digits in twelve groups of five, as the apps show them.
pub fn display(number: &str) -> String {
    number.as_bytes().chunks(5).map(|c| std::str::from_utf8(c).unwrap_or("")).collect::<Vec<_>>().join(" ")
}

#[cfg(test)]
mod tests {
    use super::*;

    // Vectors computed by an independent implementation (Python hashlib, docs/format-v1.md shows it), so a change to
    // the algorithm is caught; format v1 publishes them.
    const KEY_A: [u8; 32] = [1; 32];
    const KEY_B: [u8; 32] = [2; 32];

    #[test]
    fn symmetric_and_sized() {
        let n1 = safety_number(&KEY_A, "ann@example.com", &KEY_B, "bob@example.com");
        let n2 = safety_number(&KEY_B, "bob@example.com", &KEY_A, "ann@example.com");
        assert_eq!(n1, n2);
        assert_eq!(n1.len(), 60);
        assert!(n1.chars().all(|c| c.is_ascii_digit()));
        assert_eq!(display(&n1).split(' ').count(), 12);
    }

    #[test]
    fn a_changed_key_changes_the_number() {
        let n1 = safety_number(&KEY_A, "ann@example.com", &KEY_B, "bob@example.com");
        let mut k = KEY_B;
        k[31] ^= 1;
        assert_ne!(n1, safety_number(&KEY_A, "ann@example.com", &k, "bob@example.com"));
        assert_ne!(half(&KEY_A, "ann@example.com"), half(&KEY_A, "ann@example.org"));
        assert_eq!(half(&KEY_A, "Ann@Example.com"), half(&KEY_A, "ann@example.com"), "addresses are compared lowercase");
    }

    #[test]
    fn qr() {
        let n = safety_number(&KEY_A, "ann@example.com", &KEY_B, "bob@example.com");
        assert!(qr_matches(&qr_payload(&n), &n));
        let mut k = KEY_B;
        k[0] ^= 1;
        let other = safety_number(&KEY_A, "ann@example.com", &k, "bob@example.com");
        assert!(!qr_matches(&qr_payload(&other), &n));
        assert!(!qr_matches(&n, &n), "the prefix is required");
    }

    #[test]
    fn vectors() {
        assert_eq!(half(&KEY_A, "ann@example.com"), VECTOR_A);
        assert_eq!(half(&KEY_B, "bob@example.com"), VECTOR_B);
    }

    const VECTOR_A: &str = "286313899227364622741462312772";
    const VECTOR_B: &str = "824570400841722835555454534536";
}
