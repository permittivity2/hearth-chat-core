//! What the platform supplies: the device-bound secret and the boot session id (both callback interfaces the apps
//! implement in Kotlin and Swift; `docs/mobile-bindings.md` gives the reference implementations and the contracts).

use std::sync::Arc;

/// The platform's answer when its keystore or its boot id cannot be had.
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Error)]
pub enum PlatformError {
    /// The keystore / keychain / system call failed; `reason` is for people (never a key, never a passcode).
    Failed { reason: String },
}

impl std::fmt::Display for PlatformError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            PlatformError::Failed { reason } => write!(f, "{reason}"),
        }
    }
}
impl std::error::Error for PlatformError {}

impl From<uniffi::UnexpectedUniFFICallbackError> for PlatformError {
    fn from(e: uniffi::UnexpectedUniFFICallbackError) -> Self {
        PlatformError::Failed { reason: format!("the platform's callback failed: {}", e.reason) }
    }
}

/// The device-bound secret, as a keyed function: `mix(challenge)` = HMAC-SHA-256 of the 32-byte challenge under a key
/// that never leaves the device's keystore (Android Keystore, StrongBox where present; iOS Keychain + Secure Enclave).
///
/// The contract: the same challenge gives the same 32 bytes on the same device install, every time, for as long as
/// the store lives; nothing useful anywhere else; it answers without asking the person (no biometric prompt) unless
/// the app uses the two-step calls (`begin_*` / `finish_*`) around its own prompt. Losing the key (an app reinstall,
/// a keystore reset) makes the store unreadable: that is the point.
#[uniffi::export(with_foreign)]
pub trait DeviceSecret: Send + Sync {
    fn mix(&self, challenge: Vec<u8>) -> Result<Vec<u8>, PlatformError>;
}

/// The boot session id: a string that is the same for the whole time the device is up and different after every
/// restart (Android: `Settings.Global.BOOT_COUNT`, else the boot time from `elapsedRealtime`; iOS: `kern.bootsessionuuid`,
/// else `kern.boottime`). A cached unlock is bound to it, so a restart always asks for the passcode.
#[uniffi::export(with_foreign)]
pub trait BootIdProvider: Send + Sync {
    fn boot_id(&self) -> Result<String, PlatformError>;
}

/// The store's view of the platform's secret.
pub(crate) struct ForeignSecret(pub Arc<dyn DeviceSecret>);

impl hearth_chat_store::DeviceSecret for ForeignSecret {
    fn mix(&self, challenge: &[u8; 32]) -> hearth_chat_store::Result<[u8; 32]> {
        let out = self.0.mix(challenge.to_vec()).map_err(|e| hearth_chat_store::StoreError::DeviceSecret(e.to_string()))?;
        out.as_slice().try_into().map_err(|_| hearth_chat_store::StoreError::DeviceSecret("the answer is not 32 bytes".into()))
    }
}

/// A device secret held in memory, for tests and for platforms without a keystore (it is as strong as the place its
/// 32 bytes are kept): HMAC-SHA-256 under them, as hearth-cli's file secret. The apps implement [`DeviceSecret`] over
/// their hardware keystores instead.
#[uniffi::export]
pub fn software_device_secret(secret: Vec<u8>) -> Result<Arc<dyn DeviceSecret>, crate::ChatError> {
    let a: [u8; 32] = secret.as_slice().try_into().map_err(|_| crate::invalid("a device secret is 32 bytes"))?;
    Ok(Arc::new(SoftwareDeviceSecret(hearth_chat_store::SecretBytes::new(a))))
}

struct SoftwareDeviceSecret(hearth_chat_store::SecretBytes);

impl DeviceSecret for SoftwareDeviceSecret {
    fn mix(&self, challenge: Vec<u8>) -> Result<Vec<u8>, PlatformError> {
        let c: [u8; 32] =
            challenge.as_slice().try_into().map_err(|_| PlatformError::Failed { reason: "a challenge is 32 bytes".into() })?;
        use hearth_chat_store::DeviceSecret as _;
        self.0.mix(&c).map(|m| m.to_vec()).map_err(|e| PlatformError::Failed { reason: e.to_string() })
    }
}
