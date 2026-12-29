//! Message ids (format v1, section "Message ids"): 16 random bytes made into a UUIDv4 (the version and variant bits
//! set), written as lowercase 8-4-4-4-12 hex. The id lives inside the encryption; replies, reactions, edits and
//! deletes name the message they are about by it. The server's idempotency key (`client_id`) is a *different*
//! random value, so nothing links what the server sees to what the members see.

use crate::FormatError;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct MessageId(pub [u8; 16]);

impl MessageId {
    /// A UUIDv4 from 16 random bytes (the caller's random source: the core uses the MLS provider's).
    pub fn from_random(mut b: [u8; 16]) -> Self {
        b[6] = (b[6] & 0x0f) | 0x40;
        b[8] = (b[8] & 0x3f) | 0x80;
        MessageId(b)
    }
    pub fn from_slice(b: &[u8]) -> Result<Self, FormatError> {
        let a: [u8; 16] = b.try_into().map_err(|_| FormatError::Malformed("a message id is 16 bytes".into()))?;
        Ok(MessageId(a))
    }
    pub fn as_bytes(&self) -> &[u8; 16] {
        &self.0
    }
    pub fn parse(s: &str) -> Result<Self, FormatError> {
        let hex: String = s.chars().filter(|c| *c != '-').collect();
        if hex.len() != 32 || s.len() != 36 {
            return Err(FormatError::Malformed("a message id is 8-4-4-4-12 hex".into()));
        }
        let mut b = [0u8; 16];
        for (i, byte) in b.iter_mut().enumerate() {
            *byte = u8::from_str_radix(&hex[2 * i..2 * i + 2], 16).map_err(|_| FormatError::Malformed("a message id is hex".into()))?;
        }
        Ok(MessageId(b))
    }
}

impl std::fmt::Display for MessageId {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let b = &self.0;
        for (i, x) in b.iter().enumerate() {
            if matches!(i, 4 | 6 | 8 | 10) {
                write!(f, "-")?;
            }
            write!(f, "{x:02x}")?;
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn uuid_v4_text() {
        let id = MessageId::from_random([0xff; 16]);
        assert_eq!(id.to_string(), "ffffffff-ffff-4fff-bfff-ffffffffffff");
        assert_eq!(MessageId::parse(&id.to_string()).unwrap(), id);
        let z = MessageId::from_random([0; 16]);
        assert_eq!(z.to_string(), "00000000-0000-4000-8000-000000000000");
        assert!(MessageId::parse("not-an-id").is_err());
    }
}
