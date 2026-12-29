//! An account's device list (format v1, section "Device lists"): the devices the account's **identity key** vouches
//! for. The list is canonical CBOR; the identity key (Ed25519, made on the account's first device, never on the
//! server) signs `"hearth-chat device-list v1\0" || list` and the server stores the signed list for others to fetch.
//! A client checks every member device it meets against the list of the device's account, so the server alone
//! cannot slip a device into someone's account. (The signing is `hearth-chat-core`'s; the bytes are here.)
//!
//! ```text
//! list   = { "v": 1, "address": text, "version": uint (grows by one with every change), "ts": uint (ms),
//!            "devices": [ { "id": text, "key": bytes (the device's MLS signature public key), "kind": text, "label": text } ... ] }
//! signed = { "list": bytes (list's canonical CBOR), "key": bytes (the identity public key, 32), "sig": bytes (64) }
//! ```

use ciborium::value::Value;

use crate::cbor;
use crate::credential::{valid_address, valid_device_id};
use crate::FormatError;

/// The context string the identity key signs in front of the list's bytes.
pub const SIGNING_CONTEXT: &[u8] = b"hearth-chat device-list v1\0";

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DeviceEntry {
    pub id: String,
    pub key: Vec<u8>,
    pub kind: String,
    pub label: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DeviceList {
    pub address: String,
    pub version: u64,
    pub ts: u64,
    pub devices: Vec<DeviceEntry>,
}

impl DeviceList {
    pub fn to_cbor(&self) -> Result<Vec<u8>, FormatError> {
        if !valid_address(&self.address) {
            return Err(FormatError::Malformed("the list's address".into()));
        }
        let mut devices = self.devices.clone();
        devices.sort_by(|a, b| a.id.cmp(&b.id));
        for w in devices.windows(2) {
            if w[0].id == w[1].id {
                return Err(FormatError::Malformed(format!("device {} twice", w[0].id)));
            }
        }
        let devs = devices
            .iter()
            .map(|d| {
                if !valid_device_id(&d.id) {
                    return Err(FormatError::Malformed(format!("`{}` is not a device id", d.id)));
                }
                Ok(cbor::map(vec![
                    ("id", Value::Text(d.id.clone())),
                    ("key", Value::Bytes(d.key.clone())),
                    ("kind", Value::Text(d.kind.clone())),
                    ("label", Value::Text(d.label.clone())),
                ]))
            })
            .collect::<Result<Vec<_>, _>>()?;
        Ok(cbor::to_vec(&cbor::map(vec![
            ("v", Value::Integer(crate::FORMAT_VERSION.into())),
            ("address", Value::Text(self.address.clone())),
            ("version", Value::Integer(self.version.into())),
            ("ts", Value::Integer(self.ts.into())),
            ("devices", Value::Array(devs)),
        ])))
    }

    /// Read a list's bytes; non-canonical bytes are refused (a signature covers exactly one encoding).
    pub fn from_cbor(b: &[u8]) -> Result<Self, FormatError> {
        if !cbor::is_canonical(b) {
            return Err(FormatError::Malformed("a device list is canonical CBOR".into()));
        }
        let m = cbor::from_slice(b)?;
        let v = cbor::get_uint(&m, "v")?;
        if v > crate::FORMAT_VERSION {
            return Err(FormatError::UnknownVersion(v));
        }
        let devices = match cbor::get(&m, "devices") {
            Some(Value::Array(a)) => a
                .iter()
                .map(|d| {
                    Ok(DeviceEntry {
                        id: cbor::get_text(d, "id")?,
                        key: cbor::get_bytes(d, "key")?,
                        kind: cbor::get_text(d, "kind")?,
                        label: cbor::get_text(d, "label")?,
                    })
                })
                .collect::<Result<Vec<_>, FormatError>>()?,
            _ => return Err(FormatError::Malformed("`devices` must be a list".into())),
        };
        Ok(DeviceList {
            address: cbor::get_text(&m, "address")?,
            version: cbor::get_uint(&m, "version")?,
            ts: cbor::get_uint(&m, "ts")?,
            devices,
        })
    }

    /// The bytes the identity key signs.
    pub fn signing_input(list_cbor: &[u8]) -> Vec<u8> {
        let mut v = SIGNING_CONTEXT.to_vec();
        v.extend_from_slice(list_cbor);
        v
    }

    pub fn device(&self, id: &str) -> Option<&DeviceEntry> {
        self.devices.iter().find(|d| d.id == id)
    }
}

/// The signed list as it is stored and fetched.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SignedDeviceList {
    pub list: Vec<u8>,
    pub key: Vec<u8>,
    pub sig: Vec<u8>,
}

impl SignedDeviceList {
    pub fn to_cbor(&self) -> Vec<u8> {
        cbor::to_vec(&cbor::map(vec![
            ("list", Value::Bytes(self.list.clone())),
            ("key", Value::Bytes(self.key.clone())),
            ("sig", Value::Bytes(self.sig.clone())),
        ]))
    }
    pub fn from_cbor(b: &[u8]) -> Result<Self, FormatError> {
        let m = cbor::from_slice(b)?;
        Ok(SignedDeviceList { list: cbor::get_bytes(&m, "list")?, key: cbor::get_bytes(&m, "key")?, sig: cbor::get_bytes(&m, "sig")? })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn entry(id: &str) -> DeviceEntry {
        DeviceEntry { id: id.into(), key: vec![1; 32], kind: "cli".into(), label: "terminal".into() }
    }

    #[test]
    fn canonical_and_sorted() {
        let a = DeviceList {
            address: "ann@example.com".into(),
            version: 3,
            ts: 9,
            devices: vec![entry("BBBBBBBBBBBBBBBBBBBBBB"), entry("AAAAAAAAAAAAAAAAAAAAAA")],
        };
        let b = DeviceList { devices: vec![entry("AAAAAAAAAAAAAAAAAAAAAA"), entry("BBBBBBBBBBBBBBBBBBBBBB")], ..a.clone() };
        assert_eq!(a.to_cbor().unwrap(), b.to_cbor().unwrap(), "the order the devices come in does not change the bytes");
        let back = DeviceList::from_cbor(&a.to_cbor().unwrap()).unwrap();
        assert_eq!(back.devices[0].id, "AAAAAAAAAAAAAAAAAAAAAA");
        assert_eq!(back.version, 3);
    }

    #[test]
    fn refusals() {
        let dup = DeviceList {
            address: "ann@example.com".into(),
            version: 1,
            ts: 1,
            devices: vec![entry("AAAAAAAAAAAAAAAAAAAAAA"), entry("AAAAAAAAAAAAAAAAAAAAAA")],
        };
        assert!(dup.to_cbor().is_err());
        // a non-canonical encoding of the same list is refused
        let ok = DeviceList { address: "ann@example.com".into(), version: 1, ts: 1, devices: vec![] }.to_cbor().unwrap();
        let m = cbor::from_slice(&ok).unwrap();
        let Value::Map(mut e) = m else { panic!() };
        e.reverse();
        assert!(DeviceList::from_cbor(&cbor::to_vec(&Value::Map(e))).is_err());
    }
}
