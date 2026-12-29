//! hearth-chat-core: the one library every Hearth Chat client uses (web through WebAssembly, Android and iOS through
//! UniFFI, hearth-cli through Python bindings, the test client directly).
//!
//! **All the crypto is here; the realm's server has none.** A [`Device`] holds one device's MLS state (OpenMLS with
//! the pure-Rust crypto provider, the same on every platform): its signature key, its key packages, every group it is
//! in. It makes the bytes a client sends (key packages, commits, Welcomes, application messages) and takes in the
//! bytes the server hands back ([`sync::ChangeItem`]) as [`sync::Event`]s. **Sans-IO**: nothing here opens a
//! connection; the platform sends the bytes to the ability the method's documentation names and brings the answers.
//!
//! - [`device`]: one device's MLS state: key packages, groups, add/remove commits, messages, persistence
//! - [`sync`]: the change items of `chat-changes` in, events out (the membership the server claims is checked)
//! - [`identity`]: an account's identity key (Ed25519) and the device list it signs
//!
//! The format inside the encryption is `hearth-chat-format`'s (`docs/format-v1.md`).

pub mod device;
pub mod identity;
pub mod sync;

pub use device::{Device, DirectoryEntry, Outgoing};
pub use hearth_chat_format as format;
pub use sync::{ChangeItem, ChangeKind, Event};

use openmls::prelude::Ciphersuite;

/// The one cipher suite of format v1: X25519 + AES-128-GCM + SHA-256 + Ed25519 (MLS's mandatory-to-implement suite).
pub const CIPHERSUITE: Ciphersuite = Ciphersuite::MLS_128_DHKEMX25519_AES128GCM_SHA256_Ed25519;
/// How many earlier epochs a member keeps the keys of, so a message made just before a commit still reads
/// (the server accepts messages up to `features.chat.epoch_lag`, 5, epochs back).
pub const MAX_PAST_EPOCHS: usize = 5;
/// The library's version, shown in the apps' footers and compared against the signed release hashes.
pub const VERSION: &str = env!("CARGO_PKG_VERSION");

/// What can go wrong in the core.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CoreError {
    /// The format layer refused the bytes (padding, CBOR, version).
    Format(hearth_chat_format::FormatError),
    /// OpenMLS refused (a bad signature, a message it cannot decrypt, a stale epoch ...); the words are OpenMLS's.
    Mls(String),
    /// A key package, credential or signature that is not what the directory or the list says.
    Refused(String),
    /// The server's clear-text claim about a commit (who was added or removed) differs from the commit itself.
    ServerLied(String),
    /// No such group on this device.
    UnknownGroup,
    /// This device is not (or no longer) a member of the group.
    NotMember,
    /// The saved state could not be read.
    State(String),
}

impl std::fmt::Display for CoreError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            CoreError::Format(e) => write!(f, "{e}"),
            CoreError::Mls(e) => write!(f, "mls: {e}"),
            CoreError::Refused(e) => write!(f, "refused: {e}"),
            CoreError::ServerLied(e) => write!(f, "the server's membership claim does not match the commit: {e}"),
            CoreError::UnknownGroup => write!(f, "no such conversation on this device"),
            CoreError::NotMember => write!(f, "this device is not a member of the conversation"),
            CoreError::State(e) => write!(f, "saved state: {e}"),
        }
    }
}
impl std::error::Error for CoreError {}

impl From<hearth_chat_format::FormatError> for CoreError {
    fn from(e: hearth_chat_format::FormatError) -> Self {
        CoreError::Format(e)
    }
}

pub(crate) fn mls<E: std::fmt::Debug>(e: E) -> CoreError {
    CoreError::Mls(format!("{e:?}"))
}

pub type Result<T> = std::result::Result<T, CoreError>;
