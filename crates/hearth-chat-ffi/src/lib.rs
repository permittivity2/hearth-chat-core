//! hearth-chat-ffi: the core for the apps and hearth-cli.
//!
//! The bindings themselves (UniFFI: Kotlin for the Android .aar, Swift for the iOS XCFramework, Python for the
//! `python3-hearth-chat` package hearth-cli uses) come in stages M1 (Python) and M2 (Kotlin, Swift) of the plan.
//! M0 fixes the crate and the surface they will wrap: the same calls the test client makes through
//! `hearth_chat_core::Device` and the sans-IO sync engine.

pub use hearth_chat_core::{format, ChangeItem, ChangeKind, CoreError, Device, DirectoryEntry, Event, Outgoing, VERSION};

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
