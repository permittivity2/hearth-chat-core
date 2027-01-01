//! hearth-chat-ffi: Hearth Chat's core and its encrypted store for the phone apps, through UniFFI (proc-macro style):
//! Kotlin for the Android `.aar`, Swift for the iOS XCFramework. `docs/mobile-bindings.md` is the tour.
//!
//! The surface mirrors the browser's (`hearth-chat-wasm`), so an app drives the core the way the web client's engine
//! does (`contrib/chat-web/src/engine.js` in the hearth repo):
//! - [`ChatClient`]: one device (MLS state, identity key, trust store). Bodies for the realm's chat abilities go out as
//!   JSON strings in the realm's wire shapes (post them as they are); answers and `chat-changes` pages come in as the
//!   JSON the realm sent. What an app shows comes back typed ([`ChatEvent`], [`Conversation`], [`TrustInfo`] ...).
//! - [`ChatStore`]: the encrypted store in one file in the app's private directory, under a data key wrapped by
//!   Argon2id(passcode) and the platform's [`DeviceSecret`] (Android Keystore / iOS Keychain + Secure Enclave), with
//!   the app lock: the unlock window, the restart rule (the platform's [`BootIdProvider`]), delays, the optional wipe.
//! - free functions: [`core_version`], [`self_test`], the passcode helpers ([`passcode_strength`], [`check_passcode`],
//!   [`passcode_rules`], [`animal_names`]) and the alpha notice ([`alpha_notice`]).
//!
//! **Threading**: every object is thread-safe (a mutex inside) and every call is blocking: the apps call from a
//! background thread (Kotlin `Dispatchers.IO` / `Dispatchers.Default`, Swift a detached task or an actor), never the
//! main thread (an unlock runs Argon2id: about a quarter of a second on a phone). Calls on one object are serialised.
//!
//! **Errors and panics**: every call answers [`ChatError`]; a panic inside the core is caught at the boundary
//! ([`guard`]) and answered as [`ChatError::Internal`] (an object whose lock was poisoned by it answers the same until
//! the app makes it anew). **Nothing is logged**: no message text, no address, no key leaves through a log.

mod client;
mod platform;
mod store;
mod wire;

use std::panic::{catch_unwind, AssertUnwindSafe};

pub use client::*;
pub use platform::*;
pub use store::*;

use hearth_chat_core::CoreError;
use hearth_chat_store::{PasscodeKind as SPasscodeKind, StoreError};

uniffi::setup_scaffolding!("hearth_chat");

// ---- errors ----------------------------------------------------------------------------------------------------------

/// What a call can answer instead of its result. The sentences are for people (no message text in any of them).
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Error)]
pub enum ChatError {
    /// Bytes or JSON the core cannot take (a malformed page, an unknown conversation id ...).
    Invalid {
        reason: String,
    },
    /// The core refused (MLS, a forged or stale device list, a server whose claim does not match a commit ...).
    Core {
        reason: String,
    },
    /// An account's device list is signed by a new identity key: the "safety number changed" notice. Nothing
    /// changes until the person accepts it ([`ChatClient::accept_identity_change`]).
    IdentityChanged {
        address: String,
    },
    /// No such conversation on this device, or this device is no longer in it.
    UnknownConversation {
        reason: String,
    },
    /// The store is locked: unlock first.
    Locked,
    /// The passcode (or the device secret) did not open the store. `retry_in_ms`: when the next attempt is allowed;
    /// `wipe_in`: how many more wrong ones erase the chats on this device (0 when the wipe is off).
    WrongPasscode {
        failed: u32,
        retry_in_ms: u64,
        wipe_in: u32,
    },
    /// Too soon after the last wrong passcode: nothing was tried, nothing counted.
    TooSoon {
        retry_in_ms: u64,
    },
    /// The chats on this device were erased (too many wrong passcodes, or [`ChatStore::erase`]).
    Wiped,
    /// The device restarted since the cached unlock: the passcode is required.
    RestartNeedsPasscode,
    /// The unlock window passed: the passcode is required.
    WindowExpired,
    /// No cached unlock (the window is every open, or the app was locked by hand): the passcode is required.
    NoSession,
    /// A passcode the rules refuse (too short, a PIN with a letter, a repeated animal ...).
    Passcode {
        reason: String,
    },
    /// A store exists here already / none exists here yet.
    StoreExists,
    StoreMissing,
    /// The store's file cannot be read or written, or was changed outside the app.
    Storage {
        reason: String,
    },
    /// The platform's device secret or boot id failed (Keystore / Keychain unavailable).
    Platform {
        reason: String,
    },
    /// A step called out of order (`finish_unlock` before `begin_unlock` ...).
    Sequence {
        reason: String,
    },
    /// An internal error of the core (a caught panic): the operation did not finish.
    Internal {
        reason: String,
    },
}

impl std::fmt::Display for ChatError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            ChatError::Invalid { reason }
            | ChatError::Core { reason }
            | ChatError::UnknownConversation { reason }
            | ChatError::Passcode { reason }
            | ChatError::Storage { reason }
            | ChatError::Platform { reason }
            | ChatError::Sequence { reason }
            | ChatError::Internal { reason } => write!(f, "{reason}"),
            ChatError::IdentityChanged { address } => {
                write!(f, "the safety number with {address} changed: their identity key is new")
            }
            other => write!(f, "{}", store_words(other)),
        }
    }
}
impl std::error::Error for ChatError {}

fn store_words(e: &ChatError) -> String {
    let s = match e {
        ChatError::Locked => StoreError::Locked,
        ChatError::WrongPasscode { failed, retry_in_ms, wipe_in } => StoreError::WrongPasscode {
            failed: *failed,
            retry_in_ms: *retry_in_ms,
            wipe_in: if *wipe_in == 0 { None } else { Some(*wipe_in) },
        },
        ChatError::TooSoon { retry_in_ms } => StoreError::TooSoon { retry_in_ms: *retry_in_ms },
        ChatError::Wiped => StoreError::Wiped,
        ChatError::RestartNeedsPasscode => StoreError::RestartNeedsPasscode,
        ChatError::WindowExpired => StoreError::WindowExpired,
        ChatError::NoSession => StoreError::NoSession,
        ChatError::StoreExists => StoreError::Exists,
        ChatError::StoreMissing => StoreError::Missing,
        _ => return String::new(),
    };
    s.to_string()
}

impl From<CoreError> for ChatError {
    fn from(e: CoreError) -> Self {
        match e {
            CoreError::IdentityChanged(address) => ChatError::IdentityChanged { address },
            CoreError::UnknownGroup | CoreError::NotMember => ChatError::UnknownConversation { reason: e.to_string() },
            CoreError::Format(_) | CoreError::State(_) => ChatError::Invalid { reason: e.to_string() },
            other => ChatError::Core { reason: other.to_string() },
        }
    }
}

impl From<StoreError> for ChatError {
    fn from(e: StoreError) -> Self {
        match e {
            StoreError::Locked => ChatError::Locked,
            StoreError::WrongPasscode { failed, retry_in_ms, wipe_in } => {
                ChatError::WrongPasscode { failed, retry_in_ms, wipe_in: wipe_in.unwrap_or(0) }
            }
            StoreError::TooSoon { retry_in_ms } => ChatError::TooSoon { retry_in_ms },
            StoreError::Wiped => ChatError::Wiped,
            StoreError::RestartNeedsPasscode => ChatError::RestartNeedsPasscode,
            StoreError::WindowExpired => ChatError::WindowExpired,
            StoreError::NoSession => ChatError::NoSession,
            StoreError::Passcode(reason) => ChatError::Passcode { reason },
            StoreError::Params(reason) => ChatError::Invalid { reason },
            StoreError::Exists => ChatError::StoreExists,
            StoreError::Missing => ChatError::StoreMissing,
            e @ (StoreError::Tampered(_) | StoreError::Corrupt(_) | StoreError::Backend(_)) => ChatError::Storage { reason: e.to_string() },
            StoreError::DeviceSecret(reason) => ChatError::Platform { reason: format!("the device's secret: {reason}") },
        }
    }
}

pub(crate) type Res<T> = Result<T, ChatError>;

pub(crate) fn invalid(reason: impl Into<String>) -> ChatError {
    ChatError::Invalid { reason: reason.into() }
}

/// Run one call of the surface with panics caught: a panic never unwinds into Kotlin or Swift (the release profile
/// keeps `panic = "unwind"` for this), it becomes [`ChatError::Internal`].
pub(crate) fn guard<T>(f: impl FnOnce() -> Res<T>) -> Res<T> {
    match catch_unwind(AssertUnwindSafe(f)) {
        Ok(r) => r,
        Err(_) => Err(ChatError::Internal { reason: "an internal error in the chat core: the operation did not finish".into() }),
    }
}

/// A mutex taken for a call: a lock poisoned by an earlier caught panic answers [`ChatError::Internal`] (the state
/// behind it may be half-changed; the app makes the object anew from the store).
pub(crate) fn lock<T>(m: &std::sync::Mutex<T>) -> Res<std::sync::MutexGuard<'_, T>> {
    m.lock().map_err(|_| ChatError::Internal { reason: "the chat core stopped after an internal error: open the chat store again".into() })
}

pub(crate) fn now_ms() -> u64 {
    std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map(|d| d.as_millis() as u64).unwrap_or(0)
}

// ---- free functions --------------------------------------------------------------------------------------------------

/// The core's version (what an app's "about" shows next to the release's signed hashes).
#[uniffi::export]
pub fn core_version() -> String {
    hearth_chat_core::VERSION.to_string()
}

/// Two devices, one conversation, one message each way, inside the library: "ok" or what failed. An app may run it
/// once after an update before it trusts the library.
#[uniffi::export]
pub fn self_test() -> String {
    match guard(|| client::run_self_test().map_err(|reason| ChatError::Core { reason })) {
        Ok(()) => "ok".into(),
        Err(e) => e.to_string(),
    }
}

/// The alpha banner's words, verbatim (the same constant as the web client's `ALPHA_NOTICE`).
#[uniffi::export]
pub fn alpha_notice() -> String {
    ALPHA_NOTICE.to_string()
}

/// The link under the banner (the same as the web client's `ALPHA_LINK`).
#[uniffi::export]
pub fn alpha_link() -> String {
    ALPHA_LINK.to_string()
}

/// The alpha notice (2026-12-31): one constant, reused verbatim by the web client and both apps.
pub const ALPHA_NOTICE: &str =
    "Hearth Chat is alpha software. Use it at your own risk: messages can be lost, and it can change or break without notice.";
pub const ALPHA_LINK: &str = "What does alpha mean?";

// ---- passcodes --------------------------------------------------------------------------------------------------------

/// The kinds of Hearth passcode. Since 0.2.0 the default (and the only one the apps offer) is [`PasscodeKind::Words`]:
/// four words Hearth generates ([`generate_passcode_words`]). `Pin` stays only so an alpha store can be described.
#[derive(Debug, Clone, Copy, PartialEq, Eq, uniffi::Enum)]
pub enum PasscodeKind {
    Pin,
    Passphrase,
    Animals,
    Words,
}

impl From<SPasscodeKind> for PasscodeKind {
    fn from(k: SPasscodeKind) -> Self {
        match k {
            SPasscodeKind::Pin => PasscodeKind::Pin,
            SPasscodeKind::Passphrase => PasscodeKind::Passphrase,
            SPasscodeKind::Animals => PasscodeKind::Animals,
            SPasscodeKind::Words => PasscodeKind::Words,
        }
    }
}

/// A passcode as the person entered it. `Words.text`: the four (or more) words as typed or as generated: any case,
/// spaces, hyphens or commas between them, or a scanned recovery QR payload; the core makes them canonical
/// ([`normalize_passcode_words`]). `Animals.picks`: indexes into [`animal_names`] in the order picked (the grid
/// on screen is shuffled; the indexes are not). A passphrase is passed in Unicode NFC (both platforms' keyboards
/// give NFC; `java.text.Normalizer` / `precomposedStringWithCanonicalMapping` make sure).
///
/// Kotlin and Swift strings cannot be zeroed: keep a passcode in a local for the call only, never in a field.
#[derive(Clone, PartialEq, Eq, uniffi::Enum)]
pub enum Passcode {
    Pin { digits: String },
    Passphrase { text: String },
    Animals { picks: Vec<u8> },
    Words { text: String },
}

impl std::fmt::Debug for Passcode {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "Passcode({:?})", self.kind())
    }
}

impl Passcode {
    pub fn kind(&self) -> PasscodeKind {
        match self {
            Passcode::Pin { .. } => PasscodeKind::Pin,
            Passcode::Passphrase { .. } => PasscodeKind::Passphrase,
            Passcode::Animals { .. } => PasscodeKind::Animals,
            Passcode::Words { .. } => PasscodeKind::Words,
        }
    }
    /// [`Passcode::to_store`], and the Rust copy of what the person typed zeroed (0.1.2, fable-1 F11; the Kotlin and
    /// Swift strings it came from cannot be).
    pub(crate) fn into_store(mut self) -> Res<hearth_chat_store::Passcode> {
        let r = self.to_store();
        use zeroize::Zeroize;
        match &mut self {
            Passcode::Pin { digits } => digits.zeroize(),
            Passcode::Passphrase { text } => text.zeroize(),
            Passcode::Animals { picks } => picks.zeroize(),
            Passcode::Words { text } => text.zeroize(),
        }
        r
    }
    /// The store's canonical passcode under the strict rule (the default: no PIN, 4+ words, 10 animals, or a High
    /// passphrase).
    pub(crate) fn to_store(&self) -> Res<hearth_chat_store::Passcode> {
        let rules = hearth_chat_store::Rules::strict();
        let p = match self {
            Passcode::Pin { digits } => hearth_chat_store::Passcode::pin(digits.trim(), &rules),
            Passcode::Passphrase { text } => hearth_chat_store::Passcode::passphrase(text, &rules),
            Passcode::Words { text } => hearth_chat_store::Passcode::words(text, &rules),
            Passcode::Animals { picks } => {
                let ids: Vec<hearth_chat_store::AnimalId> = picks.iter().map(|i| hearth_chat_store::AnimalId(*i)).collect();
                hearth_chat_store::Passcode::animals(&ids, &rules)
            }
        };
        Ok(p?)
    }
}

/// The strict rule the store enforces (0.2.0): four or more words, or 10 animals, or a strong passphrase; no PIN.
#[derive(Debug, Clone, Copy, PartialEq, Eq, uniffi::Record)]
pub struct PasscodeRules {
    /// Always false in the default rule.
    pub allow_pin: bool,
    /// The fewest words of a passcode of words (4), and how many Hearth generates (4).
    pub min_words: u32,
    pub generated_words: u32,
    /// Size of the list the words come from (7,772).
    pub wordlist_len: u32,
    /// Argon2id memory of a NEW store, in KiB (262144 = 256 MiB).
    pub kdf_memory_kib: u32,
    pub min_pin_digits: u32,
    pub min_passphrase_chars: u32,
    pub min_animals: u32,
    pub max_animals: u32,
    /// Wrong passcodes allowed before the delays start.
    pub free_attempts: u32,
    /// The smallest "erase after N wrong passcodes" the store accepts (0 = the wipe is off).
    pub min_wipe_after: u32,
}

#[uniffi::export]
pub fn passcode_rules() -> PasscodeRules {
    let r = hearth_chat_store::Rules::strict();
    PasscodeRules {
        allow_pin: r.allow_pin,
        min_words: r.min_words as u32,
        generated_words: hearth_chat_store::words::GENERATED_WORDS as u32,
        wordlist_len: hearth_chat_store::words::WORDLIST_LEN as u32,
        kdf_memory_kib: hearth_chat_store::KdfParams::DEFAULT.m_kib,
        min_pin_digits: r.min_pin_digits as u32,
        min_passphrase_chars: r.min_passphrase_chars as u32,
        min_animals: r.min_animals as u32,
        max_animals: r.max_animals as u32,
        free_attempts: hearth_chat_store::FREE_ATTEMPTS,
        min_wipe_after: hearth_chat_store::MIN_WIPE_AFTER,
    }
}

/// The 24 animals of the grid in their fixed order (an index of [`Passcode::Animals`] points into this list). The
/// app shows its own icons and spoken names; these are the canonical names.
#[uniffi::export]
pub fn animal_names() -> Vec<String> {
    hearth_chat_store::ANIMALS.iter().map(|a| a.to_string()).collect()
}

/// A strength estimate in bits for the meter beside the passcode field (it never fails: a passcode the rules refuse
/// still gets a number; [`check_passcode`] says whether it is allowed).
#[uniffi::export]
pub fn passcode_strength(passcode: Passcode) -> f64 {
    match &passcode {
        Passcode::Pin { digits } => hearth_chat_store::passcode::estimate_bits(SPasscodeKind::Pin, digits.trim()),
        Passcode::Passphrase { text } => hearth_chat_store::passcode::estimate_bits(SPasscodeKind::Passphrase, text),
        Passcode::Animals { picks } => {
            let names: Vec<&str> = picks.iter().map(|_| "x").collect();
            hearth_chat_store::passcode::estimate_bits(SPasscodeKind::Animals, &names.join(","))
        }
        Passcode::Words { text } => hearth_chat_store::passcode::estimate_bits(SPasscodeKind::Words, text),
    }
}

// ---- the words of the passcode (0.2.0) -----------------------------------------------------------------------------------

/// Four random words for a new Hearth passcode: drawn by the core from the OS's CSPRNG, uniformly, from a list of
/// [`PasscodeRules::wordlist_len`] words (51.7 bits). **The one function every client calls**: a client must never
/// invent words, pick them itself or offer a "shuffle" from its own list. Show them large; Hearth keeps them nowhere.
#[uniffi::export]
pub fn generate_passcode_words() -> Result<Vec<String>, ChatError> {
    guard(|| Ok(hearth_chat_store::words::generate_passcode_words()?))
}

/// What a person typed (or a scanned recovery QR) as the canonical words: lowercase, single spaces. Fails with
/// [`ChatError::Passcode`] and a short sentence (which word position is wrong, or how many words are missing; never
/// the word itself).
#[uniffi::export]
pub fn normalize_passcode_words(text: String) -> Result<String, ChatError> {
    guard(|| Ok(hearth_chat_store::words::normalize_words(&text).map_err(hearth_chat_store::StoreError::from)?))
}

/// The right shape? 4 or more words, every one from the list. Answers the number of words, or
/// [`ChatError::Passcode`] with the sentence. For the field's "Next" button while the person types.
#[uniffi::export]
pub fn check_passcode_words_shape(text: String) -> Result<u32, ChatError> {
    guard(|| Ok(hearth_chat_store::words::check_words_shape(&text).map_err(hearth_chat_store::StoreError::from)? as u32))
}

/// A word of the list? (lowercase). For completion while typing; the list itself is [`passcode_wordlist`].
#[uniffi::export]
pub fn is_passcode_word(word: String) -> bool {
    hearth_chat_store::words::is_word(&word.to_lowercase())
}

/// The whole list (7,772 words, sorted), e.g. for the browser's and the apps' type-ahead. Read only.
#[uniffi::export]
pub fn passcode_wordlist() -> Vec<String> {
    hearth_chat_store::words::wordlist().iter().map(|w| w.to_string()).collect()
}

/// The content of the recovery sheet the client draws, prints or saves as a PDF (copy deck 9.2).
#[derive(Clone, PartialEq, Eq, uniffi::Record)]
pub struct RecoverySheet {
    pub title: String,
    /// The words in order.
    pub words: Vec<String>,
    /// The same words on one line, for "save to password manager".
    pub words_line: String,
    /// Encode exactly this in the QR code: `hearth-words:v1:` and the words separated by hyphens.
    pub qr_payload: String,
    pub warning: String,
    /// "Made on <date> for <address>".
    pub made_on: String,
}

impl std::fmt::Debug for RecoverySheet {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "RecoverySheet({} words)", self.words.len())
    }
}

/// The recovery sheet for `words` made for `address` on `date` (text the client formats). The core keeps none of it;
/// the client must not store the words either (not in Hearth Notes, not on the server, not in a backup).
#[uniffi::export]
pub fn recovery_sheet(words: Vec<String>, address: String, date: String) -> Result<RecoverySheet, ChatError> {
    guard(|| {
        let s = hearth_chat_store::words::recovery_sheet(&words, &address, &date)?;
        Ok(RecoverySheet {
            title: s.title.clone(),
            words: s.words.clone(),
            words_line: s.words_line.clone(),
            qr_payload: s.qr_payload.clone(),
            warning: s.warning.clone(),
            made_on: s.made_on.clone(),
        })
    })
}

/// The words of a scanned recovery QR payload (`hearth-words:v1:...`); [`ChatError::Passcode`] when it is not one.
#[uniffi::export]
pub fn parse_recovery_qr(payload: String) -> Result<Vec<String>, ChatError> {
    guard(|| Ok(hearth_chat_store::words::parse_qr_payload(&payload)?))
}

/// Erase the local chat store at `path` without opening it (any format, any parameters, any state): what the client
/// calls when the server says chat was reset. Nothing is kept or migrated; afterwards the device sets chat up from
/// nothing. The client also deletes its device-secret entry. A path that does not exist is fine.
#[uniffi::export]
pub fn wipe_local_chat_store(path: String) -> Result<(), ChatError> {
    guard(|| match std::fs::remove_file(&path) {
        Ok(()) => Ok(()),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Err(e) => Err(ChatError::Storage { reason: format!("storage: {e}") }),
    })
}

/// Does the passcode meet the apps' rules? Answers its strength in bits, or [`ChatError::Passcode`] with the reason.
#[uniffi::export]
pub fn check_passcode(passcode: Passcode) -> Result<f64, ChatError> {
    guard(|| Ok(passcode.to_store()?.bits()))
}

/// The wait before the next attempt after `failed` wrong passcodes in a row (none for the first four, then 30 s,
/// 1 min, 5 min, 15 min, 1 h, 3 h).
#[uniffi::export]
pub fn retry_delay_ms(failed: u32) -> u64 {
    hearth_chat_store::retry_delay_ms(failed)
}

#[cfg(test)]
mod tests;
