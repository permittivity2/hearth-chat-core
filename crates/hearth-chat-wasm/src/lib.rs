//! hearth-chat-wasm: the core in the browser (the web client at `chat.<bd>/app` runs it in a Web Worker: M1).
//!
//! M0 builds the crate for `wasm32-unknown-unknown` in CI (twice, the hashes compared) with a small surface: the
//! version, and a self-test that runs a whole two-device conversation inside the module -- what the web client's
//! first load can check before it trusts the module with anything.

use hearth_chat_core::format::envelope::{Body, Envelope};
use hearth_chat_core::format::ids::MessageId;
use hearth_chat_core::{Device, DirectoryEntry, Event};

#[cfg(target_arch = "wasm32")]
use wasm_bindgen::prelude::*;

/// The core's version.
#[cfg_attr(target_arch = "wasm32", wasm_bindgen)]
pub fn core_version() -> String {
    hearth_chat_core::VERSION.to_string()
}

/// Two devices, one conversation, one message each way, inside this module: "ok" or what failed.
#[cfg_attr(target_arch = "wasm32", wasm_bindgen)]
pub fn self_test() -> String {
    match run() {
        Ok(()) => "ok".into(),
        Err(e) => e,
    }
}

fn run() -> Result<(), String> {
    let e = |x: hearth_chat_core::CoreError| x.to_string();
    let mut a = Device::new("ann@example.com", "selftest-ann-0000000000").map_err(e)?;
    let mut b = Device::new("bob@example.com", "selftest-bob-0000000000").map_err(e)?;
    let la = a.create_account_identity("web", "self-test", 1).map_err(e)?;
    let lb = b.create_account_identity("web", "self-test", 1).map_err(e)?;
    a.trust_mut().update("bob@example.com", &lb, 1).map_err(e)?;
    b.trust_mut().update("ann@example.com", &la, 1).map_err(e)?;
    let kp = b.key_packages(1, false).map_err(e)?.remove(0);
    let o =
        a.create(&[DirectoryEntry { address: "bob@example.com".into(), device_id: b.device_id().into(), key_package: kp }]).map_err(e)?;
    let gid = b.join(o.welcome.as_ref().ok_or("no welcome")?).map_err(e)?;
    let (m, _) = a.encrypt(&gid, &Envelope::text(MessageId::from_random(a.random().map_err(e)?), 0, "ping")).map_err(e)?;
    match b.process(&gid, &m).map_err(e)? {
        Event::Message { envelope: Envelope { body: Body::Text { text }, .. }, .. } if text == "ping" => {}
        other => return Err(format!("unexpected {other:?}")),
    }
    let (m, _) = b.encrypt(&gid, &Envelope::text(MessageId::from_random(b.random().map_err(e)?), 0, "pong")).map_err(e)?;
    match a.process(&gid, &m).map_err(e)? {
        Event::Message { envelope: Envelope { body: Body::Text { text }, .. }, .. } if text == "pong" => Ok(()),
        other => Err(format!("unexpected {other:?}")),
    }
}

#[cfg(test)]
mod tests {
    #[test]
    fn self_test_passes_natively() {
        assert_eq!(super::self_test(), "ok");
    }
}
