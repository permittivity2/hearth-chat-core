//! Hearth Chat's format, version 1 (`docs/format-v1.md` is the specification; this crate is its reference code).
//!
//! Everything here is what travels *inside* the MLS encryption, or what a client checks about what the server hands
//! it: the server never parses any of it. No crypto beyond hashing (the safety number): signing and encrypting are
//! `hearth-chat-core`'s.
//!
//! - [`padding`]: the size buckets a plaintext is padded to before it is encrypted
//! - [`envelope`]: the one versioned CBOR record per application message (text, reply, reaction, edit, delete, ...)
//! - [`ids`]: message ids (random UUIDv4) and their text form
//! - [`credential`]: the identity bytes of a device's MLS credential (`hc1:<address>/<device_id>`)
//! - [`devicelist`]: an account's device list, the bytes its identity key signs
//! - [`safety`]: the 60-digit safety number two people compare
//! - [`cbor`]: canonical CBOR helpers shared by the above

pub mod cbor;
pub mod credential;
pub mod devicelist;
pub mod envelope;
pub mod ids;
pub mod padding;
pub mod safety;

/// The format version this crate writes and reads.
pub const FORMAT_VERSION: u64 = 1;

/// Errors of the format layer: what a client shows as "this message could not be read" or "update the app".
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum FormatError {
    /// The bytes are not padded the way [`padding::pad`] pads.
    BadPadding,
    /// Not CBOR, or not the shape the specification gives.
    Malformed(String),
    /// A version newer than this code knows: the client says "update the app to see this".
    UnknownVersion(u64),
    /// Too big for the format's limits.
    TooBig(usize),
}

impl std::fmt::Display for FormatError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            FormatError::BadPadding => write!(f, "the padding is not the format's"),
            FormatError::Malformed(w) => write!(f, "malformed: {w}"),
            FormatError::UnknownVersion(v) => write!(f, "format version {v} is newer than this app: update the app to see this"),
            FormatError::TooBig(n) => write!(f, "{n} bytes is more than the format allows"),
        }
    }
}
impl std::error::Error for FormatError {}
