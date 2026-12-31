//! hearth-chat-ffi: the core for the apps and hearth-cli.
//!
//! The bindings themselves (UniFFI: Kotlin for the Android .aar, Swift for the iOS XCFramework, Python for the
//! `python3-hearth-chat` package hearth-cli uses) come in stages M1 (Python) and M2 (Kotlin, Swift) of the plan.
//! The crate fixes the surface they will wrap: the same calls the test client makes through `hearth_chat_core::Device`,
//! the sans-IO sync engine, the identity/trust types (stage M1) and the encrypted store (`hearth_chat_store`, M1).

pub use hearth_chat_core::{
    format, AccountIdentity, ChangeItem, ChangeKind, CoreError, Device, DeviceProblem, DirectoryEntry, Event, GroupInfo, ListUpdate,
    Outgoing, Proposal, TrustStore, VERSION,
};
/// The encrypted store on the device (stage M1): the apps wrap it over their Keychain/Keystore device secret.
pub use hearth_chat_store as store;

/// The core's version (what an app's "about" shows next to the release's signed hashes).
pub fn core_version() -> String {
    VERSION.to_string()
}

#[cfg(test)]
mod tests {
    #[test]
    fn version() {
        assert_eq!(super::core_version(), env!("CARGO_PKG_VERSION"));
    }
}
