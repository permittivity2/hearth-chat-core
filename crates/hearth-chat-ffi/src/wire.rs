//! The realm's wire shapes (docs/relay-contract-m1.md): base64 bodies inside JSON, conversation ids as base64url.
//! The same conversions as hearth-chat-wasm's, so the apps and the web client post the same bytes.

use base64::engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD};
use base64::Engine;
use hearth_chat_core::{DirectoryEntry, Outgoing};
use serde_json::{json, Value};

use crate::{invalid, Res};

pub(crate) fn b64(b: &[u8]) -> String {
    STANDARD.encode(b)
}
pub(crate) fn unb64(v: &Value, what: &str) -> Res<Vec<u8>> {
    STANDARD.decode(v.as_str().ok_or_else(|| invalid(format!("{what} missing")))?).map_err(|e| invalid(format!("{what}: {e}")))
}
pub(crate) fn unb64_str(s: &str, what: &str) -> Res<Vec<u8>> {
    STANDARD.decode(s).map_err(|e| invalid(format!("{what}: {e}")))
}
pub(crate) fn gid_text(g: &[u8]) -> String {
    URL_SAFE_NO_PAD.encode(g)
}
pub(crate) fn gid_bytes(s: &str) -> Res<Vec<u8>> {
    URL_SAFE_NO_PAD.decode(s).map_err(|_| invalid(format!("{s} is not a conversation id")))
}
pub(crate) fn parse(s: &str) -> Res<Value> {
    serde_json::from_str(s).map_err(|e| invalid(format!("not JSON: {e}")))
}
pub(crate) fn token<const N: usize>(b: [u8; N]) -> String {
    URL_SAFE_NO_PAD.encode(b)
}

/// The body of `chat-commit` (and the welcomes of `chat-conversation-create`).
pub(crate) fn outgoing_commit(o: &Outgoing) -> Value {
    json!({
        "epoch": o.epoch,
        "body": b64(&o.commit),
        "added_devices": o.added,
        "removed_devices": o.removed,
        "welcomes": o.added.iter().map(|d| json!({"device_id": d, "body": b64(o.welcome.as_deref().unwrap_or(&[]))})).collect::<Vec<_>>(),
        // informative (the relay ignores it): claimed devices left out as not on their account's signed list
        "skipped_devices": o.skipped,
    })
}

/// The entries of a `chat-keypackages-claim` answer.
pub(crate) fn entries(claim_answer: &str) -> Res<Vec<DirectoryEntry>> {
    let v = parse(claim_answer)?;
    v["key_packages"]
        .as_array()
        .ok_or_else(|| invalid("no key_packages in the claim answer"))?
        .iter()
        .map(|k| {
            Ok(DirectoryEntry {
                address: k["address"].as_str().unwrap_or("").into(),
                device_id: k["device_id"].as_str().unwrap_or("").into(),
                key_package: unb64(&k["key_package"], "key_package")?,
            })
        })
        .collect()
}
