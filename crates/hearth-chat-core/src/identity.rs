//! An account's identity key and its signed device list (format v1, "Device lists"; plan 2.5).
//!
//! The identity key is an Ed25519 key made on the account's first device and never sent to the server. It signs the
//! list of the account's devices (`hearth_chat_format::devicelist`); every client checks a member's device against
//! the signed list of its account, so the server alone cannot add a "ghost device". In M0 the key and the signing
//! exist and are tested; storing the signed list on the server (`chat-identity-set`) and checking it on every
//! commit is M1.

use hearth_chat_format::devicelist::{DeviceList, SignedDeviceList};
use openmls::prelude::{OpenMlsCrypto, SignatureScheme};
use openmls_basic_credential::SignatureKeyPair;
use openmls_rust_crypto::OpenMlsRustCrypto;
use openmls_traits::{signatures::Signer, OpenMlsProvider};

use crate::{CoreError, Result};

pub struct IdentityKey {
    key: SignatureKeyPair,
}

impl IdentityKey {
    /// A new identity key (the account's first device makes it).
    pub fn generate() -> Result<Self> {
        Ok(IdentityKey { key: SignatureKeyPair::new(SignatureScheme::ED25519).map_err(crate::mls)? })
    }
    /// The key from its saved bytes (`to_bytes`).
    pub fn from_bytes(b: &[u8]) -> Result<Self> {
        let key: SignatureKeyPair = ciborium::de::from_reader(b).map_err(|e| CoreError::State(format!("identity key: {e}")))?;
        if key.signature_scheme() != SignatureScheme::ED25519 {
            return Err(CoreError::State("an identity key is Ed25519".into()));
        }
        Ok(IdentityKey { key })
    }
    /// The private key's bytes for the device's encrypted store: never for the server.
    pub fn to_bytes(&self) -> Vec<u8> {
        let mut out = Vec::new();
        ciborium::ser::into_writer(&self.key, &mut out).expect("writing into a Vec cannot fail");
        out
    }
    pub fn public(&self) -> Vec<u8> {
        self.key.to_public_vec()
    }
    /// Sign a device list: the signed record the server stores.
    pub fn sign_list(&self, list: &DeviceList) -> Result<SignedDeviceList> {
        let cbor = list.to_cbor()?;
        let sig = self.key.sign(&DeviceList::signing_input(&cbor)).map_err(crate::mls)?;
        Ok(SignedDeviceList { list: cbor, key: self.public(), sig })
    }
}

/// Check a signed device list: the signature by the key it carries, the list's own shape, and -- when the caller
/// knows the account's identity key already (verified before, or from a safety-number check) -- that it is that key.
pub fn verify_list(signed: &SignedDeviceList, address: &str, known_key: Option<&[u8]>) -> Result<DeviceList> {
    if let Some(k) = known_key {
        if k != signed.key.as_slice() {
            return Err(CoreError::Refused("the device list is signed by another identity key than the one known for this account".into()));
        }
    }
    let provider = OpenMlsRustCrypto::default();
    provider
        .crypto()
        .verify_signature(SignatureScheme::ED25519, &DeviceList::signing_input(&signed.list), &signed.key, &signed.sig)
        .map_err(|_| CoreError::Refused("the device list's signature does not verify".into()))?;
    let list = DeviceList::from_cbor(&signed.list)?;
    if list.address != address.trim().to_lowercase() {
        return Err(CoreError::Refused(format!("the device list is {}'s, not {address}'s", list.address)));
    }
    Ok(list)
}

#[cfg(test)]
mod tests {
    use super::*;
    use hearth_chat_format::devicelist::DeviceEntry;

    fn list() -> DeviceList {
        DeviceList {
            address: "ann@example.com".into(),
            version: 1,
            ts: 1,
            devices: vec![DeviceEntry { id: "AAAAAAAAAAAAAAAAAAAAAA".into(), key: vec![5; 32], kind: "cli".into(), label: "t".into() }],
        }
    }

    #[test]
    fn sign_and_verify() {
        let k = IdentityKey::generate().unwrap();
        let s = k.sign_list(&list()).unwrap();
        assert_eq!(verify_list(&s, "ann@example.com", Some(&k.public())).unwrap(), list());
        let back = IdentityKey::from_bytes(&k.to_bytes()).unwrap();
        assert_eq!(back.public(), k.public());
        let s2 = SignedDeviceList::from_cbor(&s.to_cbor()).unwrap();
        assert!(verify_list(&s2, "ann@example.com", None).is_ok());
    }

    #[test]
    fn signature_failures() {
        let k = IdentityKey::generate().unwrap();
        let other = IdentityKey::generate().unwrap();
        let s = k.sign_list(&list()).unwrap();
        // a byte of the list changed after signing (a ghost device slipped in by the server)
        let mut tampered = s.clone();
        let mut l = list();
        l.devices.push(DeviceEntry { id: "GGGGGGGGGGGGGGGGGGGGGG".into(), key: vec![6; 32], kind: "web".into(), label: "ghost".into() });
        tampered.list = l.to_cbor().unwrap();
        assert!(matches!(verify_list(&tampered, "ann@example.com", None), Err(CoreError::Refused(_))));
        // the signature itself damaged
        let mut bad_sig = s.clone();
        bad_sig.sig[0] ^= 1;
        assert!(matches!(verify_list(&bad_sig, "ann@example.com", None), Err(CoreError::Refused(_))));
        // re-signed by another key: refused when the account's key is known
        let resigned = other.sign_list(&list()).unwrap();
        assert!(verify_list(&resigned, "ann@example.com", None).is_ok(), "a valid signature by itself...");
        assert!(
            matches!(verify_list(&resigned, "ann@example.com", Some(&k.public())), Err(CoreError::Refused(_))),
            "...is not the account's known key"
        );
        // the list of another address
        assert!(matches!(verify_list(&s, "bob@example.com", None), Err(CoreError::Refused(_))));
    }
}
