//! Padding to size buckets (format v1, section "Padding").
//!
//! A plaintext is padded *before* it is encrypted so the ciphertext's size tells the server only the bucket:
//! 256 B, 1 KiB, 4 KiB, 16 KiB, then whole multiples of 16 KiB. The padding is ISO/IEC 7816-4: one 0x80 byte, then
//! zero bytes up to the bucket. A plaintext of exactly a bucket's size goes to the next one (the 0x80 always fits).

use crate::FormatError;

/// The buckets below 16 KiB; above it, multiples of [`STEP`].
pub const BUCKETS: [usize; 4] = [256, 1024, 4096, 16384];
/// The step above the last bucket.
pub const STEP: usize = 16384;
/// The largest padded plaintext the format allows (1 MiB): a bigger thing is an attachment.
pub const MAX_PADDED: usize = 1 << 20;

/// The padded size for a plaintext of `len` bytes.
pub fn bucket(len: usize) -> usize {
    let need = len + 1;
    for b in BUCKETS {
        if need <= b {
            return b;
        }
    }
    need.div_ceil(STEP) * STEP
}

/// Pad `data` to its bucket.
pub fn pad(data: &[u8]) -> Result<Vec<u8>, FormatError> {
    let size = bucket(data.len());
    if size > MAX_PADDED {
        return Err(FormatError::TooBig(data.len()));
    }
    let mut out = Vec::with_capacity(size);
    out.extend_from_slice(data);
    out.push(0x80);
    out.resize(size, 0);
    Ok(out)
}

/// Take the padding off again; a padded buffer whose length is not a bucket, or whose tail is not 0x80 then zeros,
/// is refused.
pub fn unpad(padded: &[u8]) -> Result<&[u8], FormatError> {
    if padded.is_empty() || !is_bucket(padded.len()) {
        return Err(FormatError::BadPadding);
    }
    let end = padded.iter().rposition(|&b| b != 0).ok_or(FormatError::BadPadding)?;
    if padded[end] != 0x80 {
        return Err(FormatError::BadPadding);
    }
    Ok(&padded[..end])
}

fn is_bucket(n: usize) -> bool {
    BUCKETS.contains(&n) || (n > STEP && n.is_multiple_of(STEP))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn buckets() {
        assert_eq!(bucket(0), 256);
        assert_eq!(bucket(255), 256);
        assert_eq!(bucket(256), 1024, "exactly a bucket goes up one: the 0x80 must fit");
        assert_eq!(bucket(1023), 1024);
        assert_eq!(bucket(4000), 4096);
        assert_eq!(bucket(16383), 16384);
        assert_eq!(bucket(16384), 32768);
        assert_eq!(bucket(40000), 49152);
    }

    #[test]
    fn round_trip() {
        for n in [0usize, 1, 100, 255, 256, 1000, 5000, 20000] {
            let data: Vec<u8> = (0..n).map(|i| (i % 251) as u8).collect();
            let p = pad(&data).unwrap();
            assert_eq!(p.len(), bucket(n));
            assert_eq!(unpad(&p).unwrap(), &data[..]);
        }
        // a plaintext ending in zero bytes keeps them
        let p = pad(&[1, 0, 0]).unwrap();
        assert_eq!(unpad(&p).unwrap(), &[1, 0, 0]);
    }

    #[test]
    fn refusals() {
        assert_eq!(unpad(&[]), Err(FormatError::BadPadding));
        assert_eq!(unpad(&[0u8; 256]), Err(FormatError::BadPadding), "all zeros: no marker");
        let mut p = pad(b"hello").unwrap();
        p[5] = 0x81;
        assert_eq!(unpad(&p), Err(FormatError::BadPadding), "the marker must be 0x80");
        assert_eq!(unpad(&[1, 2, 3, 0x80]), Err(FormatError::BadPadding), "not a bucket's length");
        assert!(matches!(pad(&vec![7u8; MAX_PADDED]), Err(FormatError::TooBig(_))));
    }
}
