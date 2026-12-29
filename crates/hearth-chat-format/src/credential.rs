//! The identity inside a device's MLS credential (format v1, section "Credentials"): a BasicCredential whose
//! identity is the UTF-8 text `hc1:<address>/<device_id>`. The address is the account's (lowercase); the device id
//! is the one the realm gave the device when it registered (22 characters of base64url). A client that takes a key
//! package from the directory checks that the credential names exactly the address and device the directory said,
//! and a member reads who sent a message from it.

use crate::FormatError;

pub const PREFIX: &str = "hc1:";

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct DeviceIdentity {
    pub address: String,
    pub device_id: String,
}

impl DeviceIdentity {
    pub fn new(address: &str, device_id: &str) -> Result<Self, FormatError> {
        let address = address.trim().to_lowercase();
        if !valid_address(&address) {
            return Err(FormatError::Malformed(format!("`{address}` is not an address")));
        }
        if !valid_device_id(device_id) {
            return Err(FormatError::Malformed(format!("`{device_id}` is not a device id")));
        }
        Ok(DeviceIdentity { address, device_id: device_id.to_string() })
    }
    /// The bytes of the BasicCredential's identity.
    pub fn to_bytes(&self) -> Vec<u8> {
        format!("{PREFIX}{}/{}", self.address, self.device_id).into_bytes()
    }
    pub fn from_bytes(b: &[u8]) -> Result<Self, FormatError> {
        let s = std::str::from_utf8(b).map_err(|_| FormatError::Malformed("a credential identity is UTF-8".into()))?;
        let rest = s.strip_prefix(PREFIX).ok_or_else(|| FormatError::Malformed("a credential identity starts with hc1:".into()))?;
        let (address, device) =
            rest.rsplit_once('/').ok_or_else(|| FormatError::Malformed("a credential identity is hc1:<address>/<device>".into()))?;
        if address != address.to_lowercase() {
            return Err(FormatError::Malformed("the address in a credential is lowercase".into()));
        }
        Self::new(address, device)
    }
}

impl std::fmt::Display for DeviceIdentity {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}/{}", self.address, self.device_id)
    }
}

/// An address as the realm writes them: local@domain, no spaces, no slash.
pub fn valid_address(a: &str) -> bool {
    let Some((local, domain)) = a.rsplit_once('@') else { return false };
    !local.is_empty()
        && local.len() <= 64
        && domain.contains('.')
        && domain.len() <= 253
        && a.chars().all(|c| c.is_ascii_graphic() && c != '/')
}

/// A device id: 16 to 64 characters of base64url.
pub fn valid_device_id(d: &str) -> bool {
    (16..=64).contains(&d.len()) && d.chars().all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_')
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn round_trip() {
        let d = DeviceIdentity::new("Ann@Example.com", "AAAAAAAAAAAAAAAAAAAAAA").unwrap();
        assert_eq!(d.to_bytes(), b"hc1:ann@example.com/AAAAAAAAAAAAAAAAAAAAAA");
        assert_eq!(DeviceIdentity::from_bytes(&d.to_bytes()).unwrap(), d);
    }

    #[test]
    fn refusals() {
        assert!(DeviceIdentity::from_bytes(b"ann@example.com/AAAAAAAAAAAAAAAAAAAAAA").is_err(), "no prefix");
        assert!(DeviceIdentity::from_bytes(b"hc1:Ann@example.com/AAAAAAAAAAAAAAAAAAAAAA").is_err(), "not lowercase");
        assert!(DeviceIdentity::from_bytes(b"hc1:ann@example.com/short").is_err(), "device id too short");
        assert!(DeviceIdentity::new("no-at-sign", "AAAAAAAAAAAAAAAAAAAAAA").is_err());
        assert!(DeviceIdentity::from_bytes(&[0xff, 0xfe]).is_err());
    }
}
