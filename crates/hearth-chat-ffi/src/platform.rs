//! What the platform supplies. Since 0.3.0 (format v3) the platform supplies only the **device key**: 32 bytes it keeps
//! in its secure hardware and passes to [`crate::ChatStore::create_with_device_key`] /
//! [`crate::ChatStore::open_with_device_key`] as bytes. The callback interfaces of 0.2.0 (`DeviceSecret`,
//! `BootIdProvider`, `SessionKeys`, `RollbackFloor`) are gone with the lock they served. `docs/mobile-bindings.md`
//! gives the reference implementations.

/// The platform's answer when its keystore cannot be had (kept for an app's own error type to convert; the core
/// itself no longer calls the platform back).
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Error)]
pub enum PlatformError {
    /// The keystore / keychain / system call failed; `reason` is for people (never a key).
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
