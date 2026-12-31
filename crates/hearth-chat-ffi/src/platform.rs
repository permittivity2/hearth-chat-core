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

/// Where the platform keeps the **session secret** of a cached unlock (the daily / weekly window), 0.1.2: a place that
/// is per boot and outside the store file -- Android: a Keystore-wrapped value in memory of the app process or an
/// encrypted preference whose Keystore key has `setUnlockedDeviceRequired(true)`, written with the boot count;
/// iOS: a Keychain item `kSecAttrAccessibleWhenUnlockedThisDeviceOnly` holding the boot session id beside it. `get`
/// answers nothing after a restart or past `ttl_ms`. Without one ([`crate::ChatStore::set_session_keys`] never
/// called) the secret lives in this process's memory: the window lasts as long as the app's process.
#[uniffi::export(with_foreign)]
pub trait SessionKeys: Send + Sync {
    fn put(&self, name: String, secret: Vec<u8>, ttl_ms: u64) -> Result<(), PlatformError>;
    fn get(&self, name: String) -> Result<Option<Vec<u8>>, PlatformError>;
    fn remove(&self, name: String) -> Result<(), PlatformError>;
}

/// An optional **rollback floor** (0.1.2): the platform keeps the highest store generation it was told
/// ([`RollbackFloor::set_floor`]) in its secure store (a Keychain item, a Keystore-encrypted preference), so a store
/// file older than that -- a restored backup, a copy put back -- is refused as tampered with. `floor` answers 0 when
/// none was kept.
#[uniffi::export(with_foreign)]
pub trait RollbackFloor: Send + Sync {
    fn floor(&self) -> Result<u64, PlatformError>;
    fn set_floor(&self, generation: u64) -> Result<(), PlatformError>;
}

/// The store's view of the platform's secret (and of its rollback floor, when the app gave one).
pub(crate) struct ForeignSecret(pub Arc<dyn DeviceSecret>, pub Option<Arc<dyn RollbackFloor>>);

impl hearth_chat_store::DeviceSecret for ForeignSecret {
    fn mix(&self, challenge: &[u8; 32]) -> hearth_chat_store::Result<[u8; 32]> {
        let out = self.0.mix(challenge.to_vec()).map_err(|e| hearth_chat_store::StoreError::DeviceSecret(e.to_string()))?;
        out.as_slice().try_into().map_err(|_| hearth_chat_store::StoreError::DeviceSecret("the answer is not 32 bytes".into()))
    }
    fn floor(&self) -> hearth_chat_store::Result<Option<u64>> {
        match &self.1 {
            None => Ok(None),
            Some(f) => {
                let v = f.floor().map_err(|e| hearth_chat_store::StoreError::DeviceSecret(format!("the rollback floor: {e}")))?;
                Ok((v > 0).then_some(v))
            }
        }
    }
    fn set_floor(&self, generation: u64) -> hearth_chat_store::Result<()> {
        match &self.1 {
            None => Ok(()),
            Some(f) => f.set_floor(generation).map_err(|e| hearth_chat_store::StoreError::DeviceSecret(format!("the rollback floor: {e}"))),
        }
    }
}

/// The store's view of the platform's session keys.
pub(crate) struct ForeignSessionKeys(pub Arc<dyn SessionKeys>);

impl hearth_chat_store::SessionKeyStore for ForeignSessionKeys {
    fn put(&self, name: &str, secret: &[u8; 32], ttl_ms: u64) -> hearth_chat_store::Result<()> {
        self.0
            .put(name.into(), secret.to_vec(), ttl_ms)
            .map_err(|e| hearth_chat_store::StoreError::DeviceSecret(format!("the session keys: {e}")))
    }
    fn get(&self, name: &str) -> hearth_chat_store::Result<Option<zeroize::Zeroizing<[u8; 32]>>> {
        let v = self.0.get(name.into()).map_err(|e| hearth_chat_store::StoreError::DeviceSecret(format!("the session keys: {e}")))?;
        Ok(v.and_then(|mut b| {
            let a: Option<[u8; 32]> = b.as_slice().try_into().ok();
            zeroize::Zeroize::zeroize(&mut b);
            a.map(zeroize::Zeroizing::new)
        }))
    }
    fn remove(&self, name: &str) -> hearth_chat_store::Result<()> {
        self.0.remove(name.into()).map_err(|e| hearth_chat_store::StoreError::DeviceSecret(format!("the session keys: {e}")))
    }
}

/// The time since boot on a clock nobody can set (Android/Linux `CLOCK_BOOTTIME`, Apple `CLOCK_MONOTONIC`, which
/// counts sleep there): the store measures the delays between passcode attempts on it, so moving the device's clock
/// forward does not end one (0.1.2).
pub(crate) fn mono_ms() -> Option<u64> {
    #[cfg(any(target_os = "linux", target_os = "android"))]
    const CLOCK: libc::clockid_t = libc::CLOCK_BOOTTIME;
    #[cfg(any(target_os = "ios", target_os = "macos"))]
    const CLOCK: libc::clockid_t = libc::CLOCK_MONOTONIC;
    #[cfg(any(target_os = "linux", target_os = "android", target_os = "ios", target_os = "macos"))]
    {
        let mut ts = libc::timespec { tv_sec: 0, tv_nsec: 0 };
        // SAFETY: clock_gettime writes the timespec we own
        if unsafe { libc::clock_gettime(CLOCK, &mut ts) } != 0 {
            return None;
        }
        Some(ts.tv_sec as u64 * 1000 + ts.tv_nsec as u64 / 1_000_000)
    }
    #[cfg(not(any(target_os = "linux", target_os = "android", target_os = "ios", target_os = "macos")))]
    None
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
