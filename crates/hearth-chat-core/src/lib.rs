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
//! - [`identity`]: an account's identity key (Ed25519), the device list it signs, and the lists this device knows of
//!   every account it talks to (the [`identity::TrustStore`]: stale, forked and forged lists refused); safety numbers
//!
//! The format inside the encryption is `hearth-chat-format`'s (`docs/format-v1.md`).

pub mod device;
pub mod identity;
pub mod sync;

pub use device::{Device, DirectoryEntry, GroupInfo, Outgoing, Proposal};
pub use hearth_chat_format as format;
pub use identity::{AccountIdentity, DeviceProblem, KnownAccount, ListUpdate, TrustStore};
pub use sync::{ChangeItem, ChangeKind, Event};

use openmls::prelude::Ciphersuite;

/// The one cipher suite of format v1: X25519 + AES-128-GCM + SHA-256 + Ed25519 (MLS's mandatory-to-implement suite).
pub const CIPHERSUITE: Ciphersuite = Ciphersuite::MLS_128_DHKEMX25519_AES128GCM_SHA256_Ed25519;
/// How many earlier epochs a member keeps the keys of, so a message made just before a commit still reads
/// (the server accepts messages up to `features.chat.epoch_lag`, 5, epochs back).
pub const MAX_PAST_EPOCHS: usize = 5;
/// The most accounts a conversation holds (plan DECIDE 2: groups up to 50 members in v1). Each account may bring
/// several devices; the cap counts people.
pub const MAX_GROUP_ACCOUNTS: usize = 50;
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
    /// A device is not on its account's signed device list (or no list is known yet: fetch it with `chat-identity`).
    Untrusted(identity::DeviceProblem),
    /// An account's device list is signed by another identity key than the one this device knows: the "safety number
    /// changed" notice; nothing changes until the person accepts it.
    IdentityChanged(String),
    /// None of the devices the relay holds for this account is on its current signed list: the person has no current
    /// chat device (they must set chat up again, or approve a device).
    NoCurrentDevice(String),
    /// More than [`MAX_GROUP_ACCOUNTS`] accounts in one conversation.
    TooManyMembers(usize),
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
            CoreError::Untrusted(p) => write!(f, "untrusted device: {p}"),
            CoreError::IdentityChanged(a) => write!(f, "the safety number with {a} changed: their identity key is new"),
            CoreError::NoCurrentDevice(a) => write!(
                f,
                "{a} has no current chat device: none of the devices the relay holds for them is on their signed device list (they must set chat up again)"
            ),
            CoreError::TooManyMembers(n) => write!(f, "{n} people is more than a conversation holds ({MAX_GROUP_ACCOUNTS})"),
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
