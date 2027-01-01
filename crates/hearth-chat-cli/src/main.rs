//! hearth-chat: the Hearth Chat client for the terminal. Every byte of crypto is hearth-chat-core's (the same library
//! the web client and the phone apps use); the realm's server is handed ciphertext only. hearth-cli's `chat` commands
//! (package python3-hearth-chat) drive this program; it also runs on its own. See hearth-chat(1).
//!
//! ```text
//! hearth-chat [--json] --realm BD --account ADDR [--api URL] [--token-fd N] [--passcode-fd N | --passcode-file F] COMMAND ...
//!   setup [--label L] [--join] [--window every-open|daily|weekly] [--wipe-after N]   make this terminal a device
//!   status | unlock | lock | lock-settings [--window W] [--wipe-after N|off] | passcode-change | words | wipe-local
//!   ls | requests | accept C | decline C | block C
//!   new ADDRESS... [--name N]          send C|ADDRESS [--reply ID]  (the text on standard input)
//!   read C [--since N] [--limit N] [--follow] [--offline]       sync | wait [--timeout N]
//!   members C | add C ADDRESS... | remove C ADDRESS... | remove-stale C | leave C | name C  (the name on standard input)
//!   replace C [--confirm|--decline]    a Welcome into another copy of a conversation this device is in
//!   verify ADDRESS [--mark] | devices | approve DEVICE KEY [--label L] | revoke DEVICE
//!   serve                              JSON lines on standard input and output (hearth-cli's interactive and watch)
//! ```

mod api;
mod keyring;
mod out;
mod state;
mod tty;

use std::io::{BufRead, Read};
use std::path::{Path, PathBuf};

use api::{Answer, Api, Res};
use base64::engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD};
use base64::Engine;
use hearth_chat_core::format::devicelist::{DeviceEntry, SignedDeviceList};
use hearth_chat_core::format::envelope::{Body, Envelope};
use hearth_chat_core::format::ids::MessageId;
use hearth_chat_core::format::safety;
use hearth_chat_core::{ChangeItem, ChangeKind, CoreError, Device, DeviceProblem, DirectoryEntry, Event, Outgoing};
use hearth_chat_store::{KdfParams, LockPolicy, Passcode, Rules, StoreError, UnlockWindow};
use out::Out;
use serde_json::{json, Value};
use state::{now_ms, DirLock, State};

const VERSION: &str = env!("CARGO_PKG_VERSION");

/// The alpha notice (2026-12-31): the same sentence as the web client's and hearth-cli's, word for word.
pub const ALPHA_NOTICE: &str =
    "Hearth Chat is alpha software. Use it at your own risk: messages can be lost, and it can change or break without notice.";

/// What `setup` says before anything else (never silenced).
pub const ALPHA_SETUP: &str = "What alpha means here, before you set it up:
  - Messages are end-to-end encrypted: the realm's server only ever holds ciphertext it cannot read.
  - On this device they are encrypted again under your chat passcode. If you forget the passcode, the messages on this
    device are lost: the server cannot recover them, and there is no recovery key yet.
  - No external security review has been done yet.
  - It can change or break without notice, and messages can be lost.";

/// The commands a person starts that get the one-line notice (not --json, not serve; HEARTH_CHAT_NO_ALPHA_NOTICE=1 silences it).
fn alpha_notice(cmd: &str, json: bool) -> bool {
    matches!(cmd, "setup" | "new" | "send") && !json && std::env::var("HEARTH_CHAT_NO_ALPHA_NOTICE").map(|v| v != "1").unwrap_or(true)
}

// exit codes
const OK: i32 = 0;
const FAIL: i32 = 1;
const USAGE: i32 = 2;
const LOCKED: i32 = 3;
const REFUSED: i32 = 4;
/// chat was reset by the realm (or this client is too old for it): the caller wipes and sets up again
const RESET: i32 = 5;

struct Fail(i32, String);

/// The exit code and machine-readable reason of an error line.
fn classify(code: i32, e: &str) -> (i32, &'static str) {
    if api::is_reset(e) {
        (RESET, "chat_reset_required")
    } else if e == api::UNAUTHORIZED {
        (code, "unauthorized")
    } else if code == LOCKED {
        (code, "locked")
    } else {
        (code, "error")
    }
}
impl From<String> for Fail {
    fn from(s: String) -> Self {
        Fail(FAIL, s)
    }
}
impl From<&str> for Fail {
    fn from(s: &str) -> Self {
        Fail(FAIL, s.to_string())
    }
}
type R<T> = Result<T, Fail>;
fn usage<T>(s: &str) -> R<T> {
    Err(Fail(USAGE, format!("usage: hearth-chat {s}")))
}

/// What a run knows besides the store.
struct Cx {
    api: Api,
    out: Out,
    dir: PathBuf,
    address: String,
    kdf: KdfParams,
    passcode_fd: Option<i32>,
    passcode_file: Option<PathBuf>,
    new_passcode_fd: Option<i32>,
    new_passcode_file: Option<PathBuf>,
    /// standard input already read for a text (one-shot) or the text of a serve request
    text: Option<zeroize::Zeroizing<String>>,
}

// ---- small helpers ---------------------------------------------------------------------------------------------------------

fn gid_text(g: &[u8]) -> String {
    URL_SAFE_NO_PAD.encode(g)
}
fn gid_bytes(s: &str) -> Res<Vec<u8>> {
    URL_SAFE_NO_PAD.decode(s).map_err(|_| format!("{s} is not a conversation id"))
}
fn b64(b: &[u8]) -> String {
    STANDARD.encode(b)
}
fn unb64(v: &Value, what: &str) -> Res<Vec<u8>> {
    STANDARD.decode(v.as_str().ok_or_else(|| format!("{what} missing"))?).map_err(|e| format!("{what}: {e}"))
}
fn s(e: impl std::fmt::Display) -> String {
    e.to_string()
}

/// A short label of a conversation for a person: its name, or the first characters of its id.
fn label(st: &State, gid: &str) -> String {
    let c = st.conv(gid).unwrap_or(Value::Null);
    match c["name"].as_str() {
        Some(n) if !n.is_empty() => n.to_string(),
        _ => gid.chars().take(8).collect(),
    }
}

struct Args {
    pos: Vec<String>,
    opts: Vec<(String, String)>,
    flags: Vec<String>,
}
impl Args {
    fn parse(v: &[String]) -> R<Args> {
        const FLAGS: [&str; 9] =
            ["--join", "--mark", "--follow", "--offline", "--accept-new-identity", "--no-commit", "--all", "--confirm", "--decline"];
        let mut a = Args { pos: vec![], opts: vec![], flags: vec![] };
        let mut it = v.iter();
        while let Some(x) = it.next() {
            if x == "--" {
                a.pos.extend(it.by_ref().cloned());
                break;
            }
            if let Some(name) = x.strip_prefix("--") {
                if FLAGS.contains(&x.as_str()) {
                    a.flags.push(name.to_string());
                } else if let Some((k, val)) = name.split_once('=') {
                    a.opts.push((k.to_string(), val.to_string()));
                } else {
                    let val = it.next().ok_or_else(|| Fail(USAGE, format!("{x} needs a value")))?;
                    a.opts.push((name.to_string(), val.clone()));
                }
            } else {
                a.pos.push(x.clone());
            }
        }
        Ok(a)
    }
    fn opt(&self, k: &str) -> Option<String> {
        self.opts.iter().rev().find(|(n, _)| n == k).map(|(_, v)| v.clone())
    }
    fn has(&self, k: &str) -> bool {
        self.flags.iter().any(|f| f == k)
    }
    fn num(&self, k: &str) -> R<Option<u64>> {
        self.opt(k).map(|v| v.parse::<u64>().map_err(|_| Fail(USAGE, format!("--{k} takes a number")))).transpose()
    }
}

// ---- the passcode and the lock -------------------------------------------------------------------------------------------

/// The passcode from what the caller named, else the person at the terminal.
fn passcode(cx: &mut Cx, kind: hearth_chat_store::PasscodeKind) -> R<Passcode> {
    if let Some(fd) = cx.passcode_fd.take() {
        return tty::from_fd(fd, &Rules::open_existing()).map_err(|e| Fail(LOCKED, e));
    }
    if let Some(f) = &cx.passcode_file {
        return tty::from_file(f, &Rules::open_existing()).map_err(|e| Fail(LOCKED, e));
    }
    match tty::Tty::open() {
        Some(mut t) => t.passcode(kind).map_err(|e| Fail(LOCKED, e)),
        None => Err(Fail(
            LOCKED,
            "the chat store is locked and there is no terminal to ask: give --passcode-fd N or --passcode-file FILE".into(),
        )),
    }
}

fn store_words(e: &StoreError) -> Fail {
    Fail(LOCKED, e.to_string())
}

/// Open the store if it is not, and unlock it: the cached unlock first (within the window, this boot), else the passcode.
fn unlocked<'a>(cx: &mut Cx, st: &'a mut Option<State>) -> R<&'a mut State> {
    if st.is_none() {
        *st = Some(State::open_locked(&cx.dir)?);
    }
    let s = st.as_mut().unwrap();
    if !s.is_locked() {
        return Ok(s);
    }
    let status = s.store.status(&state::context()).map_err(|e| store_words(&e))?;
    let named = cx.passcode_fd.is_some() || cx.passcode_file.is_some();
    if status.resumable && !named {
        match s.resume() {
            Ok(()) => {
                s.load()?;
                return Ok(s);
            }
            Err(StoreError::RestartNeedsPasscode) => cx.out.note("the computer restarted since the last unlock: the passcode is needed"),
            Err(StoreError::WindowExpired) => cx.out.note("the unlock window passed: the passcode is needed"),
            Err(_) => {}
        }
    } else if !named && s.store.status(&state::context()).map(|x| x.window != UnlockWindow::EveryOpen).unwrap_or(false) {
        // a cached unlock of another boot is refused (and deleted) by the store: say why the passcode is asked
        if let Err(StoreError::RestartNeedsPasscode) = s.resume() {
            cx.out.note("the computer restarted since the last unlock: the passcode is needed");
        }
    }
    let tries = if named { 1 } else { 3 };
    for i in 0..tries {
        let p = passcode(cx, status.kind)?;
        match s.unlock(&p) {
            Ok(()) => {
                s.load()?;
                return Ok(s);
            }
            Err(e @ StoreError::WrongPasscode { retry_in_ms: 0, .. }) if i + 1 < tries => cx.out.note(&e.to_string()),
            Err(e) => return Err(store_words(&e)),
        }
    }
    Err(Fail(LOCKED, "the chat store stays locked".into()))
}

// ---- identities ---------------------------------------------------------------------------------------------------------

fn publish_identity(cx: &Cx, st: &State, signed: &SignedDeviceList) -> R<()> {
    cx.api.ok(
        "PUT",
        "/chat/identity",
        Some(&st.device_id()?),
        Some(&json!({"identity_key": b64(&signed.key), "device_list": b64(&signed.to_cbor())})),
    )?;
    let list = hearth_chat_core::format::devicelist::DeviceList::from_cbor(&signed.list).map_err(s)?;
    let ids: Vec<String> = list.devices.iter().map(|d| d.id.clone()).collect();
    cx.out.emit(
        json!({"type": "identity", "address": st.address, "version": list.version, "devices": ids}),
        Some(format!("{}'s signed device list, version {}: {}", st.address, list.version, ids.join(", "))),
    );
    Ok(())
}

/// Fetch and check each address's signed device list; answers the addresses whose identity changed and was NOT accepted.
fn fetch_identities(cx: &Cx, st: &mut State, addresses: &[String], accept_new: bool) -> R<Vec<String>> {
    let mut changed = vec![];
    for a in addresses {
        let id = st.device_id()?;
        let v = match cx.api.call("GET", &format!("/chat/identity/{a}"), Some(&id), None)? {
            Answer::Ok(v) => v,
            // the realm has no identity for the account this store thinks is set up: chat was reset
            Answer::Refused(404, _) if *a == st.address => {
                return Err(Fail(RESET, format!("{}: {}", api::RESET_REQUIRED, api::RESET_SENTENCE)))
            }
            Answer::Refused(c, _) => {
                cx.out.emit(
                    json!({"type": "no-identity", "address": a, "status": c}),
                    Some(format!("{a} has no chat identity on this realm")),
                );
                continue;
            }
        };
        let signed = SignedDeviceList::from_cbor(&unb64(&v["device_list"], "device_list")?).map_err(s)?;
        match st.dev_mut()?.trust_mut().update(a, &signed, now_ms()) {
            Ok(_) => {}
            Err(CoreError::IdentityChanged(addr)) if accept_new => {
                st.dev_mut()?.trust_mut().accept_identity_change(&addr, &signed, now_ms()).map_err(s)?;
                cx.out.emit(
                    json!({"type": "identity-changed", "address": addr, "accepted": true}),
                    Some(format!("the safety number with {addr} changed: accepted (verify it again)")),
                );
            }
            Err(CoreError::IdentityChanged(addr)) => {
                cx.out.emit(
                    json!({"type": "identity-changed", "address": addr, "accepted": false}),
                    Some(format!("the safety number with {addr} changed: nothing is sent to them until you accept it (hearth-cli chat verify {addr} --accept-new-identity)")),
                );
                changed.push(addr);
            }
            Err(e) => cx.out.emit(
                json!({"type": "identity-refused", "address": a, "error": e.to_string()}),
                Some(format!("{a}'s device list refused: {e}")),
            ),
        }
    }
    Ok(changed)
}

/// After a NEW identity is published (setting chat up again): this account's devices the relay still holds that the new
/// signed list does not name are removed (`chat-devices`, then `chat-device-remove` for each; docs/format-v1.md 8.5).
fn retire_stale_own_devices(cx: &Cx, st: &State) -> R<()> {
    let id = st.device_id()?;
    let v = cx.api.ok("GET", "/chat/devices", Some(&id), None)?;
    let ids: Vec<String> = v["devices"]
        .as_array()
        .or(v["items"].as_array())
        .into_iter()
        .flatten()
        .filter(|d| d["revoked_at"].is_null() && !d["revoked"].as_bool().unwrap_or(false))
        .filter_map(|d| d["device_id"].as_str().map(String::from))
        .collect();
    for old in st.dev()?.stale_own_devices(&ids).map_err(s)? {
        match cx.api.call("DELETE", &format!("/chat/devices/{old}"), Some(&id), None)? {
            Answer::Ok(_) | Answer::Refused(404, _) => {}
            Answer::Refused(c, v) => {
                return Err(Fail(REFUSED, format!("removing old device {old}: refused ({c}): {}", v["error"].as_str().unwrap_or("?"))))
            }
        }
        cx.out.emit(
            json!({"type": "removed-device", "device": old}),
            Some(format!("removed device {old}: yours from an earlier setup, not on your new signed device list")),
        );
    }
    Ok(())
}

/// The words for a create or an add the core refused (exit 4 for the other side's or a trust problem). A person whose
/// new identity is not accepted here looks the same to the core (their new device is not on the list it knows).
fn refused_words(e: CoreError, changed: &[String]) -> Fail {
    match e {
        CoreError::NoCurrentDevice(a) if changed.contains(&a) => Fail(
            REFUSED,
            format!("the safety number with {a} changed (they may have set chat up again): accept it first, hearth-cli chat verify {a} --accept-new-identity"),
        ),
        CoreError::NoCurrentDevice(a) => Fail(REFUSED, format!("{a} has not set chat up again on any current device")),
        CoreError::Untrusted(_) | CoreError::TooManyMembers(_) | CoreError::IdentityChanged(_) => Fail(REFUSED, e.to_string()),
        e => Fail(FAIL, e.to_string()),
    }
}

/// Claimed devices the core left out (not on their account's signed list): one information line per account.
fn say_skipped(cx: &Cx, g: &str, entries: &[DirectoryEntry], skipped: &[String]) {
    let mut by: std::collections::BTreeMap<String, Vec<String>> = Default::default();
    for d in skipped {
        let a = entries.iter().find(|e| e.device_id == *d).map(|e| e.address.clone()).unwrap_or_else(|| "?".into());
        by.entry(a).or_default().push(d.clone());
    }
    for (a, ds) in by {
        cx.out.emit(
            json!({"type": "skipped", "conversation": g, "address": a, "devices": ds}),
            Some(format!("{a} has an old device that was left out")),
        );
    }
}

// ---- what the commands share ----------------------------------------------------------------------------------------

fn claim(cx: &Cx, st: &State, addresses: &[String]) -> R<Vec<DirectoryEntry>> {
    let v = cx.api.ok("POST", "/chat/keypackages/claim", Some(&st.device_id()?), Some(&json!({"addresses": addresses})))?;
    let mut refused = vec![];
    for m in v["missing"].as_array().into_iter().flatten().chain(v["refused"].as_array().into_iter().flatten()) {
        let a = m.as_str().unwrap_or("?").to_string();
        if a != st.address {
            refused.push(a);
        }
    }
    if !refused.is_empty() {
        return Err(Fail(
            REFUSED,
            format!("cannot start a chat with {}: no chat account there, or it does not take chats from you", refused.join(", ")),
        ));
    }
    v["key_packages"]
        .as_array()
        .ok_or("no key_packages in the answer")?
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

fn welcomes(o: &Outgoing) -> Value {
    Value::Array(o.added.iter().map(|d| json!({"device_id": d, "body": b64(o.welcome.as_deref().unwrap_or(&[]))})).collect())
}

fn accounts_of(ids: &[hearth_chat_core::format::credential::DeviceIdentity]) -> Vec<String> {
    let mut v: Vec<String> = ids.iter().map(|m| m.address.clone()).collect();
    v.sort();
    v.dedup();
    v
}

/// One event in: kept in the store and printed.
fn take_event(cx: &Cx, st: &mut State, e: &Event) -> R<()> {
    match e {
        Event::Joined { group_id, members, inviter, replaced: Some(r), .. } if r.needs_confirmation => {
            // a Welcome over this device's LIVE state: kept aside, nothing replaced (fable-1 F4)
            let g = gid_text(group_id);
            let from = inviter.as_ref().map(|i| i.to_string()).unwrap_or_default();
            st.record(&g, json!({"kind": "notice", "what": "replace-pending", "from": from, "ts": now_ms()}), true)?;
            cx.out.emit(
                json!({"type": "replace-pending", "conversation": g, "from": from, "previous_epoch": r.previous_epoch,
                       "previous_with": accounts_of(&r.previous_members), "with": accounts_of(members)}),
                Some(format!(
                    "[{}] {from} welcomed this device into ANOTHER copy of this conversation (with {}; yours is with {}). \
                     Legitimate when you were removed and added back while away; a member's fork otherwise. Nothing changed: \
                     hearth-cli chat replace {g} --confirm (switch) or --decline (keep yours)",
                    label(st, &g),
                    accounts_of(members).join(", "),
                    accounts_of(&r.previous_members).join(", "),
                )),
            );
        }
        Event::Joined { group_id, members, inviter, request, replaced, .. } => {
            let g = gid_text(group_id);
            let from = inviter.as_ref().map(|i| i.address.clone()).unwrap_or_default();
            if let Some(r) = replaced {
                cx.out.emit(
                    json!({"type": "replaced", "conversation": g, "from": from, "previous_epoch": r.previous_epoch,
                           "previous_with": accounts_of(&r.previous_members), "with": accounts_of(members)}),
                    Some(format!("[{}] {from} added this device back: the conversation's state was replaced", label(st, &g))),
                );
            }
            st.record(&g, json!({"kind": "notice", "what": "joined", "from": from, "ts": now_ms()}), false)?;
            let mut c = st.conv(&g)?;
            c["request"] = json!(*request);
            st.put_conv(&g, &c)?;
            let human = if *request {
                format!("{from} started a conversation with you ({g}): a message request -- hearth-cli chat accept {g}, or decline / block")
            } else {
                format!("you are in a new conversation {g}, started by {from}")
            };
            cx.out.emit(
                json!({"type": "joined", "conversation": g, "from": from, "request": request, "with": accounts_of(members)}),
                Some(human),
            );
        }
        Event::Message { group_id, sender, envelope, .. } => {
            let g = gid_text(group_id);
            let base = json!({"conversation": g, "id": envelope.id.to_string(), "from": sender.address, "device": sender.device_id, "ts": envelope.ts});
            let mut rec = base.clone();
            let (kind, unread, human) = match &envelope.body {
                Body::Text { text } => {
                    rec["text"] = json!(text);
                    ("text", true, format!("[{}] {}: {text}", label(st, &g), sender.address))
                }
                Body::Reply { to, text } => {
                    rec["text"] = json!(text);
                    rec["reply_to"] = json!(to.to_string());
                    ("text", true, format!("[{}] {} (a reply): {text}", label(st, &g), sender.address))
                }
                Body::Reaction { to, emoji } => {
                    rec["to"] = json!(to.to_string());
                    rec["emoji"] = json!(emoji);
                    ("reaction", false, format!("[{}] {} reacted {emoji}", label(st, &g), sender.address))
                }
                Body::Edit { to, text } => {
                    rec["to"] = json!(to.to_string());
                    rec["text"] = json!(text);
                    ("edit", true, format!("[{}] {} edited a message: {text}", label(st, &g), sender.address))
                }
                Body::Delete { to } => {
                    rec["to"] = json!(to.to_string());
                    ("delete", false, format!("[{}] {} deleted a message", label(st, &g), sender.address))
                }
                Body::GroupMeta { name } => {
                    let mut c = st.conv(&g)?;
                    c["name"] = json!(name);
                    st.put_conv(&g, &c)?;
                    rec["name"] = json!(name);
                    ("named", false, format!("[{g}] {} named the conversation: {name}", sender.address))
                }
                Body::Unknown { kind } => (
                    "unknown",
                    false,
                    format!("[{}] {} sent a {kind} message: update hearth-chat to see it", label(st, &g), sender.address),
                ),
            };
            rec["kind"] = json!(kind);
            let n = st.record(&g, rec.clone(), unread)?;
            rec["n"] = json!(n);
            rec["type"] = json!(if kind == "text" { "message" } else { kind });
            cx.out.emit(rec, Some(human));
        }
        Event::Commit { group_id, by, epoch, added, removed, removed_me, .. } => {
            let g = gid_text(group_id);
            let a: Vec<String> = added.iter().map(|m| m.to_string()).collect();
            let r: Vec<String> = removed.iter().map(|m| m.to_string()).collect();
            st.record(&g, json!({"kind": "notice", "what": "members", "by": by.address, "added": a, "removed": r, "ts": now_ms()}), false)?;
            let mut words = vec![];
            if !a.is_empty() {
                words.push(format!("added {}", a.join(", ")));
            }
            if !r.is_empty() {
                words.push(format!("removed {}", r.join(", ")));
            }
            if words.is_empty() {
                words.push("refreshed its keys".into());
            }
            cx.out.emit(
                json!({"type": "members", "conversation": g, "by": by.address, "epoch": epoch, "added": a, "removed": r, "removed_me": removed_me}),
                Some(format!("[{}] {} {}", label(st, &g), by.address, words.join("; "))),
            );
            if *removed_me {
                cx.out.emit(
                    json!({"type": "removed", "conversation": g}),
                    Some(format!("[{}] this device is no longer in the conversation", label(st, &g))),
                );
            }
        }
        Event::Proposal { group_id, by, removes, .. } => {
            let g = gid_text(group_id);
            cx.out.emit(
                json!({"type": "leaving", "conversation": g, "by": by.address, "removes": accounts_of(removes)}),
                Some(format!("[{}] {} is leaving", label(st, &g), by.address)),
            );
        }
        Event::Ignored { .. } => {}
    }
    Ok(())
}

/// Fetch and take everything after the cursor (under the profile's lock), ack, commit members' leaves, refill key packages.
fn sync_now(cx: &Cx, st: &mut State, no_commit: bool) -> R<usize> {
    flush_outbox(cx, st)?;
    let mut n = 0;
    loop {
        let id = st.device_id()?;
        let page = cx.api.ok("GET", &format!("/chat/changes?since={}", st.cursor), Some(&id), None)?;
        let items = page["items"].as_array().cloned().unwrap_or_default();
        // a hostile relay must not make this client decode without bound (the core caps each item too)
        let total: usize = items.iter().map(|it| it["body"].as_str().map(|b| b.len() / 4 * 3).unwrap_or(0)).sum();
        if total > hearth_chat_core::MAX_PAGE_BYTES {
            return Err(Fail(
                FAIL,
                format!("the relay answered a page of about {total} bytes, over the {} a client takes", hearth_chat_core::MAX_PAGE_BYTES),
            ));
        }
        let mut touched: Vec<Vec<u8>> = vec![];
        let mut results = vec![];
        for it in &items {
            let kind = ChangeKind::parse(it["kind"].as_str().unwrap_or("")).ok_or("an item of an unknown kind")?;
            let strs =
                |k: &str| -> Vec<String> { it[k].as_array().into_iter().flatten().filter_map(|x| x.as_str().map(String::from)).collect() };
            let item = ChangeItem {
                seq: it["seq"].as_str().and_then(|s| s.strip_prefix("c1.")).and_then(|s| s.parse().ok()).unwrap_or(0),
                kind,
                group_id: gid_bytes(it["group_id"].as_str().unwrap_or(""))?,
                body: unb64(&it["body"], "body")?,
                sender_device: it["sender_device"].as_str().map(String::from),
                added_devices: strs("added_devices"),
                removed_devices: strs("removed_devices"),
                request: it["request"].as_bool().unwrap_or(false),
            };
            let r = st.dev_mut()?.ingest_one(&item);
            match &r {
                Ok(e) => take_event(cx, st, e)?,
                Err(e) => cx.out.emit(
                    json!({"type": "unreadable", "conversation": gid_text(&item.group_id), "seq": item.seq, "error": e.to_string()}),
                    Some(format!("[{}] a post could not be read: {e}", gid_text(&item.group_id).chars().take(8).collect::<String>())),
                ),
            }
            if !touched.contains(&item.group_id) {
                touched.push(item.group_id.clone());
            }
            results.push(r);
            n += 1;
        }
        let need = Device::lists_needed(&results);
        if !need.is_empty() {
            fetch_identities(cx, st, &need, false)?;
        }
        for g in &touched {
            let d = st.dev()?;
            if d.has_group(g) && d.is_active(g).unwrap_or(false) {
                for p in d.check_group(g).map_err(s)? {
                    match &p {
                        // a device from before its owner set chat up again: shown apart, removed with remove-stale
                        DeviceProblem::NotListed { address, device_id } => cx.out.emit(
                            json!({"type": "stale-device", "conversation": gid_text(g), "address": address, "device": device_id}),
                            Some(format!(
                                "[{}] {address} has an old device in this conversation: hearth-cli chat remove-stale {}",
                                gid_text(g),
                                gid_text(g)
                            )),
                        ),
                        _ => cx.out.emit(
                            json!({"type": "untrusted", "conversation": gid_text(g), "problem": p.to_string()}),
                            Some(format!("[{}] warning: {p}", gid_text(g))),
                        ),
                    }
                }
            }
        }
        if let Some(c) = page["cursor"].as_str() {
            st.cursor = c.to_string();
        }
        // saved before the ack: the server may delete what every device acked, so a device acks only what it kept
        st.save()?;
        if !items.is_empty() {
            cx.api.ok("POST", "/chat/ack", Some(&id), Some(&json!({"cursor": st.cursor})))?;
        }
        if !no_commit {
            for g in &touched {
                let d = st.dev()?;
                if d.has_group(g) && d.is_active(g).unwrap_or(false) && d.has_pending_proposals(g).unwrap_or(false) {
                    let gc = g.clone();
                    let make = move |st: &mut State| -> R<Option<Outgoing>> { Ok(st.dev_mut()?.commit_pending(&gc).map_err(s)?) };
                    if let Some(o) = make(st)? {
                        post_commit(cx, st, g, o, &|st| make(st)?.ok_or_else(|| "nothing to commit any more".into()))?;
                    }
                }
            }
        }
        if !page["more"].as_bool().unwrap_or(false) {
            break;
        }
    }
    refill_key_packages(cx, st)?;
    Ok(n)
}

/// Keep at least 20 key packages in the directory (looked at every ten minutes at most).
fn refill_key_packages(cx: &Cx, st: &mut State) -> R<()> {
    if now_ms().saturating_sub(st.kp_checked_ms) < 600_000 {
        return Ok(());
    }
    let id = st.device_id()?;
    let v = cx.api.ok("GET", "/chat/keypackages", Some(&id), None)?;
    let have = v["count"].as_u64().unwrap_or(100);
    if have < 20 {
        let kps: Vec<String> = st.dev()?.key_packages(50, false).map_err(s)?.iter().map(|k| b64(k)).collect();
        cx.api.ok("POST", "/chat/keypackages", Some(&id), Some(&json!({"key_packages": kps})))?;
        cx.out.emit(json!({"type": "key-packages", "had": have, "uploaded": 50}), None);
    }
    st.kp_checked_ms = now_ms();
    st.save()?;
    Ok(())
}

type Remake<'a> = &'a dyn Fn(&mut State) -> R<Outgoing>;

// ---- the outbox: what is saved BEFORE it is posted ---------------------------------------------------------------------
//
// Every post that moves this device's MLS state (a message: the sender ratchet; a commit: the pending commit; a new
// conversation) is written into the store's `outbox` namespace together with the moved state, and only then posted
// (0.1.2, fable-1 F6: 0.1.1 saved after the post, so a crash in between reused a ratchet generation and lost the next
// message for everyone). A process killed between the save and the post leaves the entry: the next run posts the SAME
// bytes again, a message with the same `client_id` (the relay answers the first post's number and stores nothing
// twice), before it fetches anything.

const OUTBOX: &str = "outbox";

fn outbox_put(st: &mut State, key: &str, entry: &Value) -> R<()> {
    st.store.put(OUTBOX, key.as_bytes(), entry.to_string().as_bytes()).map_err(s)?;
    Ok(())
}

fn outbox_done(st: &mut State, key: &str) -> R<()> {
    st.store.delete(OUTBOX, key.as_bytes()).map_err(s)?;
    Ok(())
}

/// Tests only (a `test-hooks` build): `HEARTH_CHAT_TEST_KILL_BEFORE_POST=message|commit|create` kills this process with
/// SIGKILL right after the save, before the post -- the crash the outbox is for.
fn test_kill_point(_what: &str) {
    #[cfg(feature = "test-hooks")]
    if std::env::var("HEARTH_CHAT_TEST_KILL_BEFORE_POST").map(|v| v == _what).unwrap_or(false) {
        // SAFETY: a signal to ourselves
        unsafe { libc::kill(libc::getpid(), libc::SIGKILL) };
    }
}

/// Post again what a run before this one saved and did not see answered (called before every fetch).
fn flush_outbox(cx: &Cx, st: &mut State) -> R<()> {
    let entries = st.store.list(OUTBOX).map_err(s)?;
    if entries.is_empty() {
        return Ok(());
    }
    let id = st.device_id()?;
    for (k, v) in entries {
        let key = String::from_utf8_lossy(&k).to_string();
        let e: Value = serde_json::from_slice(&v).unwrap_or(Value::Null);
        let (path, body, kind, g) =
            (e["path"].as_str().unwrap_or(""), &e["body"], e["kind"].as_str().unwrap_or(""), e["conversation"].as_str().unwrap_or(""));
        if path.is_empty() {
            outbox_done(st, &key)?;
            continue;
        }
        let answer = cx.api.call("POST", path, Some(&id), Some(body))?;
        match (kind, answer) {
            ("message", Answer::Ok(v)) => {
                let n = keep_sent(st, g, e["record"].clone())?;
                cx.out.emit(
                    json!({"type": "sent", "conversation": g, "n": n, "id": e["record"]["id"], "seq": v["seq"], "recovered": true}),
                    Some(format!("sent to {} (a message an interrupted run had not posted)", label(st, g))),
                );
            }
            ("commit", Answer::Ok(v)) => {
                let gid = gid_bytes(g)?;
                if st.dev()?.has_group(&gid) && st.dev()?.has_pending_commit(&gid).unwrap_or(false) {
                    st.dev_mut()?.commit_accepted(&gid).map_err(s)?;
                }
                cx.out.emit(
                    json!({"type": "committed", "conversation": g, "epoch": v["epoch"], "recovered": true}),
                    Some(format!("[{}] done (a change an interrupted run had not posted): epoch {}", label(st, g), v["epoch"])),
                );
            }
            ("create", Answer::Ok(_)) => cx.out.emit(
                json!({"type": "conversation", "conversation": g, "recovered": true}),
                Some(format!("conversation {g} posted (an interrupted run had not)")),
            ),
            (_, Answer::Ok(_)) => {}
            (_, Answer::Refused(c, v)) => {
                if kind == "commit" {
                    let gid = gid_bytes(g)?;
                    if st.dev()?.has_group(&gid) && st.dev()?.has_pending_commit(&gid).unwrap_or(false) {
                        st.dev_mut()?.commit_refused(&gid).map_err(s)?;
                    }
                }
                cx.out.emit(
                    json!({"type": "not-sent", "conversation": g, "what": kind, "status": c, "error": v["error"]}),
                    Some(format!(
                        "[{}] what an interrupted run had saved was refused ({c}): {}",
                        label(st, g),
                        v["error"].as_str().unwrap_or("?")
                    )),
                );
            }
        }
        outbox_done(st, &key)?;
        st.save()?;
    }
    Ok(())
}

/// Post a commit; on 409 (the conversation moved on) drop it, sync, make it again, retry. The pending commit is saved
/// (with an outbox entry) before the post.
fn post_commit(cx: &Cx, st: &mut State, gid: &[u8], mut o: Outgoing, remake: Remake) -> R<()> {
    let key = format!("commit:{}", gid_text(gid));
    let path = format!("/chat/conversations/{}/commits", gid_text(gid));
    for _ in 0..5 {
        let body = json!({"epoch": o.epoch, "body": b64(&o.commit), "added_devices": o.added, "removed_devices": o.removed, "welcomes": welcomes(&o)});
        outbox_put(st, &key, &json!({"kind": "commit", "path": path, "body": body, "conversation": gid_text(gid)}))?;
        st.save()?;
        test_kill_point("commit");
        let id = st.device_id()?;
        match cx.api.call("POST", &path, Some(&id), Some(&body))? {
            Answer::Ok(v) => {
                st.dev_mut()?.commit_accepted(gid).map_err(s)?;
                outbox_done(st, &key)?;
                st.save()?;
                cx.out.emit(
                    json!({"type": "committed", "conversation": gid_text(gid), "epoch": v["epoch"], "added": o.added, "removed": o.removed}),
                    Some(format!("[{}] done: the conversation is at epoch {}", label(st, &gid_text(gid)), v["epoch"])),
                );
                return Ok(());
            }
            Answer::Refused(409, v) if v.get("epoch").is_some() => {
                st.dev_mut()?.commit_refused(gid).map_err(s)?;
                outbox_done(st, &key)?;
                st.save()?;
                sync_now(cx, st, true)?;
                o = remake(st)?;
            }
            Answer::Refused(c, v) => {
                st.dev_mut()?.commit_refused(gid).map_err(s)?;
                outbox_done(st, &key)?;
                st.save()?;
                return Err(Fail(REFUSED, format!("refused ({c}): {}", v["error"].as_str().unwrap_or("?"))));
            }
        }
    }
    Err("the conversation kept moving on: gave up after 5 tries".into())
}

/// The record this device keeps of a message it sends (the text in the store only).
fn sent_record(g: &str, address: &str, env: &Envelope) -> Value {
    let mut rec = json!({"conversation": g, "id": env.id.to_string(), "from": address, "mine": true, "ts": env.ts});
    let kind = match &env.body {
        Body::Text { text } => {
            rec["text"] = json!(text);
            "text"
        }
        Body::Reply { to, text } => {
            rec["text"] = json!(text);
            rec["reply_to"] = json!(to.to_string());
            "text"
        }
        Body::GroupMeta { name } => {
            rec["name"] = json!(name);
            "named"
        }
        other => other.kind(),
    };
    rec["kind"] = json!(kind);
    rec
}

/// Keep a sent message's record (and a new name) once the relay took it; answers its number.
fn keep_sent(st: &mut State, g: &str, rec: Value) -> R<u64> {
    if rec["kind"] == "named" {
        let mut c = st.conv(g)?;
        c["name"] = rec["name"].clone();
        st.put_conv(g, &c)?;
    }
    let n = st.record(g, rec, false)?;
    st.save()?;
    Ok(n)
}

/// Encrypt an envelope and post it (`chat-send`), syncing on a 409; the text kept in this device's store. The moved
/// ratchet is saved (with an outbox entry holding the exact post) before the post.
fn send_envelope(cx: &Cx, st: &mut State, gid: &[u8], make: &dyn Fn(&State) -> R<Envelope>) -> R<Value> {
    let client_id = URL_SAFE_NO_PAD.encode(st.dev()?.random::<12>().map_err(s)?);
    let g = gid_text(gid);
    let path = format!("/chat/conversations/{g}/messages");
    let key = format!("message:{client_id}");
    for _ in 0..3 {
        let env = make(st)?;
        let (ct, epoch) = st.dev_mut()?.encrypt(gid, &env).map_err(s)?;
        let body = json!({"epoch": epoch, "body": b64(&ct), "client_id": client_id});
        let rec = sent_record(&g, &st.address, &env);
        outbox_put(st, &key, &json!({"kind": "message", "path": path, "body": body, "conversation": g, "record": rec}))?;
        st.save()?;
        test_kill_point("message");
        let id = st.device_id()?;
        match cx.api.call("POST", &path, Some(&id), Some(&body))? {
            Answer::Ok(v) => {
                outbox_done(st, &key)?;
                let n = keep_sent(st, &g, rec)?;
                let out = json!({"type": "sent", "conversation": g, "n": n, "id": env.id.to_string(), "seq": v["seq"], "bytes": ct.len()});
                cx.out.emit(out.clone(), Some(format!("sent to {} ({} bytes encrypted)", label(st, &g), ct.len())));
                return Ok(out);
            }
            Answer::Refused(409, _) => {
                outbox_done(st, &key)?;
                st.save()?;
                sync_now(cx, st, false)?;
            }
            Answer::Refused(c, v) => {
                outbox_done(st, &key)?;
                st.save()?;
                return Err(Fail(REFUSED, format!("refused ({c}): {}", v["error"].as_str().unwrap_or("?"))));
            }
        }
    }
    Err("the message kept being refused".into())
}

fn new_id(st: &State) -> R<MessageId> {
    Ok(MessageId::from_random(st.dev()?.random().map_err(s)?))
}

/// Add the devices of `addrs` not yet in the conversation (each checked against its signed list).
fn add_addresses(cx: &Cx, st: &mut State, gid: &[u8], addrs: &[String], only: Option<Vec<String>>) -> R<()> {
    let changed = fetch_identities(cx, st, addrs, false)?;
    let gid2 = gid.to_vec();
    let addrs2 = addrs.to_vec();
    let make = move |st: &mut State| -> R<Outgoing> {
        let have: Vec<String> = st.dev()?.members(&gid2).map_err(s)?.into_iter().map(|m| m.device_id).collect();
        let me = st.device_id()?;
        let entries: Vec<DirectoryEntry> = claim(cx, st, &addrs2)?
            .into_iter()
            .filter(|e| !have.contains(&e.device_id) && e.device_id != me)
            .filter(|e| only.as_ref().map(|o| o.contains(&e.device_id)).unwrap_or(true))
            .collect();
        if entries.is_empty() {
            return Err("every listed device of those addresses is in the conversation already".into());
        }
        let o = st.dev_mut()?.add(&gid2, &entries).map_err(|e| refused_words(e, &changed))?;
        say_skipped(cx, &gid_text(&gid2), &entries, &o.skipped);
        Ok(o)
    };
    let o = make(st)?;
    post_commit(cx, st, gid, o, &make)
}

/// The conversation a word names: its id, a unique prefix of it (4 or more characters), its name, or the one other
/// account of a one-to-one conversation (the newest).
fn resolve(st: &State, word: &str) -> R<Vec<u8>> {
    let d = st.dev()?;
    let groups: Vec<(String, Vec<u8>)> = d.groups().into_iter().map(|g| (gid_text(&g), g)).collect();
    if let Some((_, g)) = groups.iter().find(|(t, _)| t == word) {
        return Ok(g.clone());
    }
    let by_name: Vec<&Vec<u8>> = groups
        .iter()
        .filter(|(t, _)| {
            st.conv(t).ok().and_then(|c| c["name"].as_str().map(|n| !n.is_empty() && n.eq_ignore_ascii_case(word))).unwrap_or(false)
        })
        .map(|(_, g)| g)
        .collect();
    if by_name.len() == 1 {
        return Ok(by_name[0].clone());
    }
    if word.len() >= 4 {
        let by_prefix: Vec<&Vec<u8>> = groups.iter().filter(|(t, _)| t.starts_with(word)).map(|(_, g)| g).collect();
        if by_prefix.len() == 1 {
            return Ok(by_prefix[0].clone());
        }
    }
    if word.contains('@') {
        let w = word.to_lowercase();
        let mut best: Option<(u64, Vec<u8>)> = None;
        for (t, g) in &groups {
            if !d.is_active(g).unwrap_or(false) {
                continue;
            }
            let others: Vec<String> = d.accounts(g).unwrap_or_default().into_iter().filter(|a| *a != st.address).collect();
            if others == [w.clone()] {
                let last = st.conv(t).ok().and_then(|c| c["last_ms"].as_u64()).unwrap_or(0);
                if best.as_ref().map(|(b, _)| last >= *b).unwrap_or(true) {
                    best = Some((last, g.clone()));
                }
            }
        }
        if let Some((_, g)) = best {
            return Ok(g);
        }
    }
    Err(Fail(USAGE, format!("no conversation matches {word:?}: hearth-cli chat ls")))
}

/// chat-lookup for each address, in plain words when one cannot be chatted with.
fn lookup_all(cx: &Cx, st: &State, addrs: &[String]) -> R<()> {
    let id = st.device_id()?;
    let mut bad = vec![];
    for a in addrs {
        if *a == st.address {
            bad.push(format!("{a} is you"));
            continue;
        }
        let v = cx.api.ok("GET", &format!("/chat/lookup?address={a}"), Some(&id), None)?;
        let f = |k: &str| v[k].as_bool().unwrap_or(false);
        let why = if !f("exists") {
            Some(format!("{a}: no such account on this realm"))
        } else if !f("accepts") {
            Some(format!("{a} takes chats only from people they know"))
        } else if !f("has_identity") {
            Some(format!("{a} has not set up chat yet"))
        } else if v.get("available").is_some() && !f("available") {
            Some(format!("{a} has no chat device that can be reached right now: try again later"))
        } else {
            None
        };
        if let Some(w) = why {
            bad.push(w);
        }
    }
    if !bad.is_empty() {
        return Err(Fail(REFUSED, bad.join("; ")));
    }
    Ok(())
}

fn create(cx: &Cx, st: &mut State, addrs: &[String], name: Option<String>) -> R<Vec<u8>> {
    lookup_all(cx, st, addrs)?;
    let mut all = addrs.to_vec();
    all.push(st.address.clone());
    let changed = fetch_identities(cx, st, &all, false)?;
    let me = st.device_id()?;
    let entries: Vec<DirectoryEntry> = claim(cx, st, &all)?.into_iter().filter(|e| e.device_id != me).collect();
    let o = st.dev_mut()?.create(&entries).map_err(|e| refused_words(e, &changed))?;
    let body = json!({"group_id": gid_text(&o.group_id), "epoch": o.epoch, "devices": o.added, "welcomes": welcomes(&o)});
    let g = gid_text(&o.group_id);
    let key = format!("create:{g}");
    st.record(&g, json!({"kind": "notice", "what": "created", "with": addrs, "ts": now_ms()}), false)?;
    outbox_put(st, &key, &json!({"kind": "create", "path": "/chat/conversations", "body": body, "conversation": g}))?;
    st.save()?;
    test_kill_point("create");
    cx.api.ok("POST", "/chat/conversations", Some(&me), Some(&body))?;
    outbox_done(st, &key)?;
    st.save()?;
    cx.out.emit(
        json!({"type": "conversation", "conversation": g, "with": addrs, "devices": o.added.len()}),
        Some(format!("conversation {g} with {}", addrs.join(", "))),
    );
    say_skipped(cx, &g, &entries, &o.skipped);
    if let Some(n) = name {
        let gid = o.group_id.clone();
        let env = st.dev_mut()?.rename(&gid, &n, now_ms()).map_err(s)?;
        send_envelope(cx, st, &gid, &|_| Ok(env.clone()))?;
    }
    Ok(o.group_id)
}

/// The text of a send: standard input (one-shot) or the request's (serve). Never the command line.
fn take_text(cx: &mut Cx, what: &str) -> R<zeroize::Zeroizing<String>> {
    if let Some(t) = cx.text.take() {
        return Ok(t);
    }
    let mut t = zeroize::Zeroizing::new(String::new());
    std::io::stdin().read_to_string(&mut t).map_err(|e| format!("standard input: {e}"))?;
    while t.ends_with('\n') || t.ends_with('\r') {
        t.pop();
    }
    if t.trim().is_empty() {
        return Err(Fail(USAGE, format!("no {what} on standard input")));
    }
    Ok(t)
}

fn print_records(cx: &Cx, g: &str, recs: &[Value]) {
    for r in recs {
        let who = if r["mine"].as_bool().unwrap_or(false) { "you".to_string() } else { r["from"].as_str().unwrap_or("?").to_string() };
        let human = match r["kind"].as_str().unwrap_or("") {
            "text" => format!("{:>4}  {}: {}", r["n"], who, r["text"].as_str().unwrap_or("")),
            "named" => format!("{:>4}  {} named the conversation: {}", r["n"], who, r["name"].as_str().unwrap_or("")),
            "reaction" => format!("{:>4}  {} reacted {}", r["n"], who, r["emoji"].as_str().unwrap_or("")),
            "edit" => format!("{:>4}  {} edited a message: {}", r["n"], who, r["text"].as_str().unwrap_or("")),
            "notice" => match r["what"].as_str().unwrap_or("") {
                "members" => format!(
                    "{:>4}  -- {} changed the members (added {}; removed {})",
                    r["n"],
                    r["by"].as_str().unwrap_or("?"),
                    join(&r["added"]),
                    join(&r["removed"])
                ),
                "joined" => format!("{:>4}  -- {} added this device", r["n"], r["from"].as_str().unwrap_or("?")),
                "created" => format!("{:>4}  -- you started the conversation", r["n"]),
                w => format!("{:>4}  -- {w}", r["n"]),
            },
            k => format!("{:>4}  ({k})", r["n"]),
        };
        let mut v = r.clone();
        v["type"] = json!("record");
        v["conversation"] = json!(g);
        cx.out.emit(v, Some(human));
    }
}

fn join(v: &Value) -> String {
    let l: Vec<&str> = v.as_array().into_iter().flatten().filter_map(|x| x.as_str()).collect();
    if l.is_empty() {
        "nobody".into()
    } else {
        l.join(", ")
    }
}

fn parse_window(w: &str) -> R<UnlockWindow> {
    UnlockWindow::parse(w).ok_or_else(|| Fail(USAGE, "--window is every-open, daily or weekly".into()))
}
fn parse_wipe(w: &str) -> R<Option<u32>> {
    if w == "off" || w == "0" {
        return Ok(None);
    }
    let n: u32 = w.parse().map_err(|_| Fail(USAGE, "--wipe-after is a number (5 or more) or off".into()))?;
    if n < hearth_chat_store::MIN_WIPE_AFTER {
        return Err(Fail(USAGE, format!("--wipe-after: at least {} (fewer would erase by accident)", hearth_chat_store::MIN_WIPE_AFTER)));
    }
    Ok(Some(n))
}

fn status_json(st: &State) -> R<Value> {
    let x = st.store.status(&state::context()).map_err(|e| store_words(&e))?;
    Ok(json!({"type": "status", "set_up": true, "locked": st.is_locked(), "passcode": x.kind.as_str(), "window": x.window.as_str(),
              "wipe_after": x.wipe_after, "failed": x.failed, "retry_in_ms": x.retry_in_ms, "resumable": x.resumable,
              "address": if st.is_locked() { Value::Null } else { json!(st.address) },
              "device": if st.is_locked() { Value::Null } else { json!(st.device_id().unwrap_or_default()) },
              "cursor": if st.is_locked() { Value::Null } else { json!(st.cursor) }}))
}

// ---- the commands ---------------------------------------------------------------------------------------------------------

/// `YYYY-MM-DD` (UTC) of a time in milliseconds since the epoch.
fn utc_date(ms: u64) -> String {
    let z = (ms / 86_400_000) as i64 + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z.rem_euclid(146_097);
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let y = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    format!("{:04}-{:02}-{:02}", if m <= 2 { y + 1 } else { y }, m, d)
}

fn run_cmd(cx: &mut Cx, slot: &mut Option<State>, cmd: &str, raw: &[String]) -> R<i32> {
    let a = Args::parse(raw)?;
    let pos = |i: usize, u: &str| -> R<String> { a.pos.get(i).cloned().ok_or_else(|| Fail(USAGE, format!("usage: hearth-chat {u}"))) };
    let lockfile = DirLock::open(&cx.dir)?;
    let _g = lockfile.acquire()?;
    if let Some(st) = slot.as_mut() {
        st.refresh()?;
    }

    // the epoch recorded with the store: none on a store of the alpha (made before the reset), which is a reset
    if !matches!(cmd, "setup" | "words" | "wipe-local" | "status" | "lock") && state::exists(&cx.dir)? {
        match state::read_epoch(&cx.dir) {
            Some(e) => cx.api.set_recorded_epoch(Some(e)),
            None => return Err(Fail(RESET, format!("{}: {}", api::RESET_REQUIRED, api::RESET_SENTENCE))),
        }
    }

    match cmd {
        "setup" => {
            if state::exists(&cx.dir)? {
                return Err(Fail(USAGE, format!("this terminal is a chat device of {} already (hearth-cli chat status)", cx.address)));
            }
            let label = a.opt("label").unwrap_or_else(|| format!("{} (terminal)", hostname()));
            let window = parse_window(&a.opt("window").unwrap_or_else(|| "every-open".into()))?;
            let wipe_after = parse_wipe(&a.opt("wipe-after").unwrap_or_else(|| "off".into()))?;
            let n: usize = a.num("key-packages")?.unwrap_or(50) as usize;
            // the passcode first: nothing is registered if none is set
            let pass = if let Some(fd) = cx.passcode_fd.take() {
                tty::from_fd(fd, &Rules::strict()).map_err(|e| Fail(USAGE, e))?
            } else if let Some(f) = &cx.passcode_file {
                tty::from_file(f, &Rules::strict()).map_err(|e| Fail(USAGE, e))?
            } else {
                tty::Tty::open()
                    .ok_or("setting up needs a passcode: run it in a terminal, or give --passcode-fd N / --passcode-file FILE")?
                    .new_passcode()
                    .map_err(|e| Fail(USAGE, e))?
            };
            state::make_private_dir(&cx.dir)?;
            // the realm's reset epoch first (a GET needs no device), sent back as setup_epoch: a client that does not is
            // refused 409 chat_reset_required
            let epoch = api::epoch_of(&cx.api.ok("GET", "/chat/devices", None, None)?);
            let mut reg = json!({"label": label, "kind": "cli"});
            if epoch > 0 {
                reg["setup_epoch"] = json!(epoch);
            }
            let d = cx.api.ok("POST", "/chat/devices", None, Some(&reg))?;
            let id = d["device_id"].as_str().ok_or("no device_id")?.to_string();
            let device = Device::new(&cx.address, &id).map_err(s)?;
            let kps: Vec<String> = device.key_packages(n, false).map_err(s)?.iter().map(|k| b64(k)).collect();
            let lr = b64(&device.key_packages(1, true).map_err(s)?[0]);
            let mut st = State::create(&cx.dir, &pass, cx.kdf, LockPolicy { window, wipe_after }, device, cx.address.clone())?;
            state::write_epoch(&cx.dir, epoch)?;
            cx.api.set_recorded_epoch(Some(epoch));
            if a.has("join") {
                let me = vec![st.address.clone()];
                fetch_identities(cx, &mut st, &me, false)?;
                let key = b64(&st.dev()?.signature_key());
                cx.out.emit(
                    json!({"type": "pending", "device": id, "key": key, "label": label}),
                    Some(format!("this terminal is device {id}, waiting for approval. On one of your devices that is set up already:\n  hearth-cli chat devices approve {id} {key} --label '{label}'")),
                );
            } else {
                let signed = st.dev_mut()?.create_account_identity("cli", &label, now_ms()).map_err(s)?;
                publish_identity(cx, &st, &signed)?;
                st.save()?;
                // set up again (a new identity): the account's devices of an earlier setup go (format-v1 8.5)
                retire_stale_own_devices(cx, &st)?;
            }
            st.save()?;
            let up = cx.api.ok("POST", "/chat/keypackages", Some(&id), Some(&json!({"key_packages": kps, "last_resort": lr})))?;
            cx.out.emit(
                json!({"type": "device", "device": id, "address": st.address, "key_packages": up["count"], "window": window.as_str(), "wipe_after": wipe_after}),
                Some(format!("this terminal is chat device {id} of {} (unlock: {}; wipe after wrong passcodes: {})", st.address, window.as_str(), wipe_after.map(|n| n.to_string()).unwrap_or("off".into()))),
            );
            *slot = Some(st);
        }

        "status" => {
            if !state::exists(&cx.dir)? {
                cx.out.emit(
                    json!({"type": "status", "set_up": false}),
                    Some("this terminal is no chat device yet: hearth-cli chat setup".into()),
                );
                return Ok(OK);
            }
            if slot.is_none() {
                *slot = Some(State::open_locked(&cx.dir)?);
            }
            let st = slot.as_ref().unwrap();
            let v = status_json(st)?;
            let h = format!(
                "chat store: {}; passcode: {}; unlock lasts: {}; wipe after: {}; wrong passcodes in a row: {}{}",
                if st.is_locked() { "locked" } else { "unlocked" },
                v["passcode"].as_str().unwrap_or("?"),
                v["window"].as_str().unwrap_or("?"),
                v["wipe_after"].as_u64().map(|n| n.to_string()).unwrap_or("off".into()),
                v["failed"],
                if v["resumable"].as_bool().unwrap_or(false) { "; a cached unlock is valid for this boot" } else { "" }
            );
            cx.out.emit(v, Some(h));
        }

        "unlock" => {
            let st = unlocked(cx, slot)?;
            let x = st.store.status(&state::context()).map_err(|e| store_words(&e))?;
            cx.out.emit(
                json!({"type": "unlocked", "window": x.window.as_str()}),
                Some(match x.window {
                    UnlockWindow::EveryOpen => "unlocked (for this command only: the unlock setting is every open)".into(),
                    w => format!(
                        "unlocked: no passcode needed for {} on this computer until it restarts or `hearth-cli chat lock`",
                        if w == UnlockWindow::Daily { "a day" } else { "a week" }
                    ),
                }),
            );
        }

        // four new words for a passcode (the core's generator: the same function the apps and the browser call), with
        // the recovery sheet's content for this account. Prints the words: run it where nobody watches.
        "words" => {
            let words = hearth_chat_store::words::generate_passcode_words().map_err(|e| Fail(USAGE, e.to_string()))?;
            let sheet = hearth_chat_store::words::recovery_sheet(&words, &cx.address, &utc_date(state::now_ms()))
                .map_err(|e| Fail(USAGE, e.to_string()))?;
            cx.out.emit(
                json!({"type": "words", "words": sheet.words, "qr_payload": sheet.qr_payload, "title": sheet.title, "warning": sheet.warning, "made_on": sheet.made_on}),
                Some(format!(
                    "{}\n\n    {}\n\n{}\n{}\nQR code text: {}",
                    sheet.title,
                    sheet.words.join("  "),
                    sheet.warning,
                    sheet.made_on,
                    sheet.qr_payload
                )),
            );
        }

        // the server said chat was reset: erase the chats on this terminal without opening them (no migration)
        "wipe-local" => {
            let path = state::store_path(&cx.dir);
            let mut b = hearth_chat_store::FileBackend::open(&path).map_err(|e| Fail(USAGE, e.to_string()))?;
            hearth_chat_store::wipe_local_chat_store(&mut b).map_err(|e| Fail(USAGE, e.to_string()))?;
            for p in [path, cx.dir.join("device.secret"), cx.dir.join(state::EPOCH_FILE)] {
                match std::fs::remove_file(&p) {
                    Ok(()) => {}
                    Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
                    Err(e) => return Err(Fail(USAGE, format!("{}: {e}", p.display()))),
                }
            }
            *slot = None;
            cx.out.emit(json!({"type": "wiped"}), Some("the chats on this terminal are erased. Run `setup` to set chat up again.".into()));
        }

        "lock" => {
            if slot.is_none() {
                *slot = Some(State::open_locked(&cx.dir)?);
            }
            let st = slot.as_mut().unwrap();
            st.store.lock_hard().map_err(|e| store_words(&e))?;
            st.device = None;
            st.flushed();
            state::write_private(&cx.dir.join("lock.stamp"), now_ms().to_string().as_bytes())?;
            cx.out.emit(
                json!({"type": "locked"}),
                Some("locked: the passcode is needed next time (and a running hearth-cli chat interactive or watch locks itself)".into()),
            );
        }

        "lock-settings" => {
            if a.opt("window").is_none() && a.opt("wipe-after").is_none() {
                return run_cmd_unlocked_status(cx, slot);
            }
            let st = unlocked(cx, slot)?;
            let cur = st.store.status(&state::context()).map_err(|e| store_words(&e))?;
            let window = match a.opt("window") {
                Some(w) => parse_window(&w)?,
                None => cur.window,
            };
            let wipe_after = match a.opt("wipe-after") {
                Some(w) => parse_wipe(&w)?,
                None => cur.wipe_after,
            };
            st.store.set_policy(LockPolicy { window, wipe_after }).map_err(|e| store_words(&e))?;
            st.flushed();
            cx.out.emit(
                json!({"type": "lock-settings", "window": window.as_str(), "wipe_after": wipe_after}),
                Some(format!(
                    "unlock lasts: {}; wipe after wrong passcodes: {} (the next unlock starts the new window)",
                    window.as_str(),
                    wipe_after.map(|n| n.to_string()).unwrap_or("off".into())
                )),
            );
        }

        "passcode-change" => {
            if slot.is_none() {
                *slot = Some(State::open_locked(&cx.dir)?);
            }
            let kind = slot.as_ref().unwrap().store.status(&state::context()).map_err(|e| store_words(&e))?.kind;
            let old = passcode(cx, kind)?;
            let new = if let Some(fd) = cx.new_passcode_fd.take() {
                tty::from_fd(fd, &Rules::strict()).map_err(|e| Fail(USAGE, e))?
            } else if let Some(f) = &cx.new_passcode_file {
                tty::from_file(f, &Rules::strict()).map_err(|e| Fail(USAGE, e))?
            } else {
                tty::Tty::open()
                    .ok_or("the new passcode: --new-passcode-fd N, --new-passcode-file FILE, or a terminal")?
                    .new_passcode()
                    .map_err(|e| Fail(USAGE, e))?
            };
            let st = slot.as_mut().unwrap();
            let sec = state::secret(&cx.dir)?;
            st.store.change_passcode(&old, &new, &sec, cx.kdf, &state::context()).map_err(|e| store_words(&e))?;
            st.load()?;
            st.flushed();
            cx.out.emit(
                json!({"type": "passcode-changed", "passcode": new.kind().as_str()}),
                Some(format!("the chat passcode is changed (now a {})", new.kind().as_str())),
            );
        }

        "ls" => {
            let st = unlocked(cx, slot)?;
            if !a.has("offline") {
                sync_quiet(cx, st)?;
            }
            let mut rows = vec![];
            for g in st.dev()?.groups() {
                let t = gid_text(&g);
                let d = st.dev()?;
                let info = d.info(&g).unwrap_or_default();
                let c = st.conv(&t)?;
                let with: Vec<String> = d.accounts(&g).unwrap_or_default().into_iter().filter(|x| *x != st.address).collect();
                let verified = !with.is_empty() && with.iter().all(|x| d.trust().get(x).map(|k| k.verified).unwrap_or(false));
                let unread = c["n"].as_u64().unwrap_or(0).saturating_sub(c["read"].as_u64().unwrap_or(0));
                let stale = d.stale_members(&g).map(|v| v.len()).unwrap_or(0);
                rows.push(json!({"type": "conversation", "conversation": t, "name": c["name"].as_str().unwrap_or(&info.name), "with": with,
                                 "unread": unread, "request": info.request, "active": d.is_active(&g).unwrap_or(false), "verified": verified,
                                 "last_ms": c["last_ms"], "epoch": d.epoch(&g).unwrap_or(0), "stale_devices": stale}));
            }
            rows.sort_by_key(|r| std::cmp::Reverse(r["last_ms"].as_u64().unwrap_or(0)));
            if rows.is_empty() {
                cx.out.note("no conversations yet: hearth-cli chat new <address>");
            }
            for r in rows {
                let name = r["name"].as_str().unwrap_or("").to_string();
                let h = format!(
                    "{}  {:<20} {}{}{}{}",
                    r["conversation"].as_str().unwrap_or(""),
                    if name.is_empty() { "-".to_string() } else { name },
                    join(&r["with"]),
                    match r["unread"].as_u64().unwrap_or(0) {
                        0 => String::new(),
                        n => format!("  ({n} new)"),
                    },
                    if r["request"].as_bool().unwrap_or(false) { "  [request]" } else { "" },
                    if !r["active"].as_bool().unwrap_or(true) {
                        "  [left]"
                    } else if r["verified"].as_bool().unwrap_or(false) {
                        "  [verified]"
                    } else {
                        ""
                    },
                ) + if r["active"].as_bool().unwrap_or(false) && r["stale_devices"].as_u64().unwrap_or(0) > 0 {
                    "  [old devices: remove-stale]"
                } else {
                    ""
                };
                cx.out.emit(r, Some(h));
            }
        }

        "requests" => {
            let st = unlocked(cx, slot)?;
            if !a.has("offline") {
                sync_quiet(cx, st)?;
            }
            let reqs = st.dev()?.requests();
            if reqs.is_empty() {
                cx.out.note("no message requests");
            }
            for g in reqs {
                let t = gid_text(&g);
                let i = st.dev()?.info(&g).unwrap_or_default();
                let from = i.inviter.map(|x| x.address).unwrap_or_default();
                let c = st.conv(&t)?;
                cx.out.emit(
                    json!({"type": "request", "conversation": t, "from": from, "messages": c["n"]}),
                    Some(format!("{t}  from {from}  (hearth-cli chat accept|decline|block {t})")),
                );
            }
        }

        "accept" | "decline" | "block" => {
            let st = unlocked(cx, slot)?;
            let word = pos(0, &format!("{cmd} CONVERSATION"))?;
            if !a.has("offline") {
                sync_quiet(cx, st)?;
            }
            let gid = resolve(st, &word)?;
            let t = gid_text(&gid);
            // the server's side first (its Requests list; a decline ends the delivery; a block blocks the starter)
            match cx.api.call("POST", &format!("/chat/requests/{t}/{cmd}"), None, None)? {
                Answer::Ok(_) => {}
                Answer::Refused(404, _) if cmd == "accept" => {}
                Answer::Refused(c, v) => return Err(Fail(REFUSED, format!("refused ({c}): {}", v["error"].as_str().unwrap_or("?")))),
            }
            if cmd == "accept" {
                st.dev_mut()?.accept(&gid).map_err(s)?;
                let mut c = st.conv(&t)?;
                c["request"] = json!(false);
                st.put_conv(&t, &c)?;
            } else {
                st.dev_mut()?.forget(&gid).map_err(s)?;
                st.forget_records(&t)?;
            }
            st.save()?;
            let h = match cmd {
                "accept" => format!("accepted: {t} is in your conversations"),
                "decline" => format!("declined: {t} is gone from this device (the sender is not told)"),
                _ => format!("blocked: {t} is gone and its starter cannot reach you (they are not told)"),
            };
            cx.out.emit(json!({"type": cmd, "conversation": t}), Some(h));
        }

        "new" => {
            let st = unlocked(cx, slot)?;
            let addrs: Vec<String> = a.pos.iter().map(|x| x.to_lowercase()).collect();
            if addrs.is_empty() {
                return usage("new ADDRESS... [--name NAME]");
            }
            create(cx, st, &addrs, a.opt("name"))?;
        }

        "send" => {
            let word = pos(0, "send CONVERSATION|ADDRESS [--reply ID]   (the text on standard input)")?;
            let text = take_text(cx, "message")?;
            let st = unlocked(cx, slot)?;
            sync_quiet(cx, st)?;
            let gid = match resolve(st, &word) {
                Ok(g) => g,
                Err(_) if word.contains('@') => create(cx, st, &[word.to_lowercase()], None)?,
                Err(e) => return Err(e),
            };
            let reply =
                a.opt("reply").map(|r| MessageId::parse(&r)).transpose().map_err(|_| Fail(USAGE, "--reply takes a message id".into()))?;
            let t = gid_text(&gid);
            // replying accepts a request (the server does the same on its side)
            if st.dev()?.info(&gid).map(|i| i.request).unwrap_or(false) {
                st.dev_mut()?.accept(&gid).map_err(s)?;
                let mut c = st.conv(&t)?;
                c["request"] = json!(false);
                st.put_conv(&t, &c)?;
            }
            let make = |st: &State| -> R<Envelope> {
                let body = match reply {
                    Some(to) => Body::Reply { to, text: text.to_string() },
                    None => Body::Text { text: text.to_string() },
                };
                Ok(Envelope { id: new_id(st)?, ts: now_ms(), body })
            };
            send_envelope(cx, st, &gid, &make)?;
        }

        "react" => {
            let st = unlocked(cx, slot)?;
            let gid = resolve(st, &pos(0, "react CONVERSATION MESSAGE_ID EMOJI")?)?;
            let to =
                MessageId::parse(&pos(1, "react CONVERSATION MESSAGE_ID EMOJI")?).map_err(|_| Fail(USAGE, "not a message id".into()))?;
            let emoji = a.pos.get(2).cloned().unwrap_or_default();
            send_envelope(cx, st, &gid, &|st| {
                Ok(Envelope { id: new_id(st)?, ts: now_ms(), body: Body::Reaction { to, emoji: emoji.clone() } })
            })?;
        }

        "name" => {
            let word = pos(0, "name CONVERSATION   (the name on standard input)")?;
            let name = take_text(cx, "name")?;
            let st = unlocked(cx, slot)?;
            let gid = resolve(st, &word)?;
            let env = st.dev_mut()?.rename(&gid, name.trim(), now_ms()).map_err(s)?;
            send_envelope(cx, st, &gid, &|_| Ok(env.clone()))?;
        }

        "read" => {
            let word = pos(0, "read CONVERSATION [--since N] [--limit N] [--follow] [--offline]")?;
            let follow = a.has("follow");
            {
                let st = unlocked(cx, slot)?;
                if !a.has("offline") {
                    sync_quiet(cx, st)?;
                }
            }
            let st = slot.as_mut().unwrap();
            let gid = resolve(st, &word)?;
            let g = gid_text(&gid);
            let all = st.records(&g, a.num("since")?.unwrap_or(0))?;
            let limit = a.num("limit")?.unwrap_or(if a.num("since")?.is_some() { u64::MAX } else { 30 }) as usize;
            let recs = &all[all.len().saturating_sub(limit)..];
            print_records(cx, &g, recs);
            let mut last = all.last().and_then(|r| r["n"].as_u64()).unwrap_or(a.num("since")?.unwrap_or(0));
            st.mark_read(&g, last)?;
            st.save()?;
            if follow {
                drop(_g);
                loop {
                    long_poll(cx, slot.as_ref().unwrap(), 25)?;
                    let _g2 = lockfile.acquire()?;
                    let st = slot.as_mut().unwrap();
                    st.refresh()?;
                    if st.lock_requested() {
                        return Err(Fail(LOCKED, "locked (hearth-cli chat lock)".into()));
                    }
                    sync_quiet(cx, st)?;
                    let recs = st.records(&g, last)?;
                    print_records(cx, &g, &recs);
                    if let Some(n) = recs.last().and_then(|r| r["n"].as_u64()) {
                        last = n;
                        st.mark_read(&g, last)?;
                        st.save()?;
                    }
                }
            }
        }

        "sync" => {
            let st = unlocked(cx, slot)?;
            let n = sync_now(cx, st, a.has("no-commit"))?;
            cx.out.emit(json!({"type": "synced", "items": n, "cursor": st.cursor}), Some(format!("{n} new item(s)")));
        }

        "wait" => {
            let t = a.num("timeout")?.unwrap_or(25).min(25);
            unlocked(cx, slot)?;
            drop(_g);
            long_poll(cx, slot.as_ref().unwrap(), t)?;
            let _g2 = lockfile.acquire()?;
            let st = slot.as_mut().unwrap();
            st.refresh()?;
            let n = sync_now(cx, st, false)?;
            cx.out.emit(json!({"type": "synced", "items": n, "cursor": st.cursor}), Some(format!("{n} new item(s)")));
        }

        "members" => {
            let st = unlocked(cx, slot)?;
            if !a.has("offline") {
                sync_quiet(cx, st)?;
            }
            let gid = resolve(st, &pos(0, "members CONVERSATION")?)?;
            let d = st.dev()?;
            let mut by: std::collections::BTreeMap<String, Vec<String>> = Default::default();
            // the member view: devices vouched for by their account's signed list (old and untrusted ones apart)
            for m in d.listed_members(&gid).map_err(s)? {
                by.entry(m.address).or_default().push(m.device_id);
            }
            for (addr, devs) in by {
                let k = d.trust().get(&addr);
                let verified = k.map(|k| k.verified).unwrap_or(false);
                let you = addr == st.address;
                cx.out.emit(
                    json!({"type": "member", "conversation": gid_text(&gid), "address": addr, "devices": devs, "verified": verified, "you": you}),
                    Some(format!("{addr}{}  {} device(s){}", if you { " (you)" } else { "" }, devs.len(), if verified { "  [verified]" } else { "" })),
                );
            }
            for m in d.stale_members(&gid).map_err(s)? {
                cx.out.emit(
                    json!({"type": "stale-device", "conversation": gid_text(&gid), "address": m.address, "device": m.device_id}),
                    Some(format!(
                        "{}  an old device ({}), not on their signed list: hearth-cli chat remove-stale {}",
                        m.address,
                        m.device_id,
                        gid_text(&gid)
                    )),
                );
            }
        }

        "remove-stale" => {
            let st = unlocked(cx, slot)?;
            sync_quiet(cx, st)?;
            let gid = resolve(st, &pos(0, "remove-stale CONVERSATION")?)?;
            // judged by this device's copy of each account's list, which a relay can keep old: fetched again first, in
            // this run (the core refuses a copy older than two minutes: fable-1 F5)
            let mut accounts: Vec<String> = st.dev()?.stale_members(&gid).map_err(s)?.into_iter().map(|m| m.address).collect();
            accounts.sort();
            accounts.dedup();
            fetch_identities(cx, st, &accounts, false)?;
            for a in &accounts {
                if let Some(k) = st.dev()?.trust().get(a) {
                    let v = k.list.version;
                    cx.out.emit(
                        json!({"type": "list-checked", "address": a, "version": v}),
                        Some(format!("{a}'s signed device list fetched again: version {v}")),
                    );
                }
            }
            let g2 = gid.clone();
            let make = move |st: &mut State| -> R<Option<Outgoing>> { Ok(st.dev_mut()?.remove_stale(&g2, now_ms()).map_err(s)?) };
            match make(st)? {
                None => cx.out.emit(
                    json!({"type": "stale-none", "conversation": gid_text(&gid)}),
                    Some(format!("[{}] no old devices to remove", label(st, &gid_text(&gid)))),
                ),
                Some(o) => post_commit(cx, st, &gid, o, &|st| make(st)?.ok_or_else(|| "no old devices to remove any more".into()))?,
            }
        }

        "replace" => {
            let st = unlocked(cx, slot)?;
            let word = pos(0, "replace CONVERSATION [--confirm|--decline]")?;
            let pending = st.dev()?.pending_replacements();
            let gid = match pending.iter().find(|g| gid_text(g) == word || (word.len() >= 4 && gid_text(g).starts_with(&word))) {
                Some(g) => g.clone(),
                None => resolve(st, &word)?,
            };
            let Some(p) = st.dev()?.pending_replacement(&gid) else {
                return Err(Fail(USAGE, format!("[{}] no replacement waits for this conversation", gid_text(&gid))));
            };
            let g = gid_text(&gid);
            if a.has("confirm") {
                let e = st.dev_mut()?.confirm_replace(&gid).map_err(s)?;
                st.save()?;
                take_event(cx, st, &e)?;
                st.save()?;
            } else if a.has("decline") {
                st.dev_mut()?.decline_replace(&gid).map_err(s)?;
                st.save()?;
                cx.out.emit(
                    json!({"type": "replace-declined", "conversation": g}),
                    Some(format!("[{}] kept this device's own copy", label(st, &g))),
                );
            } else {
                let inviter = p.inviter.as_ref().map(|i| i.to_string()).unwrap_or_default();
                let with = accounts_of(&p.members);
                cx.out.emit(
                    json!({"type": "replace-pending", "conversation": g, "from": inviter, "epoch": p.epoch, "previous_epoch": p.previous_epoch, "with": with}),
                    Some(format!(
                        "[{}] {inviter} offers another copy (epoch {} after this device's {}), with {}: --confirm or --decline",
                        label(st, &g),
                        p.epoch,
                        p.previous_epoch,
                        with.join(", ")
                    )),
                );
            }
        }

        "add" => {
            let st = unlocked(cx, slot)?;
            sync_quiet(cx, st)?;
            let gid = resolve(st, &pos(0, "add CONVERSATION ADDRESS...")?)?;
            let addrs: Vec<String> = a.pos[1..].iter().map(|x| x.to_lowercase()).collect();
            if addrs.is_empty() {
                return usage("add CONVERSATION ADDRESS...");
            }
            lookup_all(cx, st, &addrs)?;
            add_addresses(cx, st, &gid, &addrs, None)?;
        }

        "remove" => {
            let st = unlocked(cx, slot)?;
            sync_quiet(cx, st)?;
            let gid = resolve(st, &pos(0, "remove CONVERSATION ADDRESS...")?)?;
            for addr in a.pos[1..].iter().map(|x| x.to_lowercase()) {
                let (g2, a2) = (gid.clone(), addr.clone());
                let make = move |st: &mut State| -> R<Outgoing> { Ok(st.dev_mut()?.remove_account(&g2, &a2).map_err(s)?) };
                let o = make(st)?;
                post_commit(cx, st, &gid, o, &make)?;
            }
        }

        "leave" => {
            let st = unlocked(cx, slot)?;
            sync_quiet(cx, st)?;
            let gid = resolve(st, &pos(0, "leave CONVERSATION")?)?;
            let mut done = false;
            'tries: for _ in 0..5 {
                let ps = st.dev_mut()?.leave(&gid).map_err(s)?;
                st.save()?;
                for p in &ps {
                    let id = st.device_id()?;
                    match cx.api.call(
                        "POST",
                        &format!("/chat/conversations/{}/proposals", gid_text(&gid)),
                        Some(&id),
                        Some(&json!({"epoch": p.epoch, "body": b64(&p.body)})),
                    )? {
                        Answer::Ok(_) => {}
                        Answer::Refused(409, _) => {
                            sync_now(cx, st, true)?;
                            continue 'tries;
                        }
                        Answer::Refused(c, v) => {
                            return Err(Fail(REFUSED, format!("refused ({c}): {}", v["error"].as_str().unwrap_or("?"))))
                        }
                    }
                }
                done = true;
                break;
            }
            if !done {
                return Err("the conversation kept moving on".into());
            }
            cx.out.emit(
                json!({"type": "left", "conversation": gid_text(&gid)}),
                Some(format!("leaving {}: the next member's app takes you out", label(st, &gid_text(&gid)))),
            );
        }

        "verify" => {
            let st = unlocked(cx, slot)?;
            let addr = pos(0, "verify ADDRESS [--mark] [--accept-new-identity]")?.to_lowercase();
            let me = st.address.clone();
            fetch_identities(cx, st, &[addr.clone(), me], a.has("accept-new-identity"))?;
            let n = st.dev()?.safety_number(&addr).map_err(s)?;
            if a.has("mark") {
                st.dev_mut()?.trust_mut().set_verified(&addr, true).map_err(s)?;
            }
            let verified = st.dev()?.trust().get(&addr).map(|k| k.verified).unwrap_or(false);
            st.save()?;
            cx.out.emit(
                json!({"type": "safety", "address": addr, "number": n, "display": safety::display(&n), "qr": safety::qr_payload(&n), "verified": verified}),
                Some(format!(
                    "safety number with {addr}:\n  {}\nCompare it with theirs (in person, or on a call you trust).{}",
                    safety::display(&n),
                    if verified { " Marked verified." } else { " When they match: hearth-cli chat verify ADDRESS --mark" }
                )),
            );
        }

        "devices" => {
            let st = unlocked(cx, slot)?;
            let id = st.device_id()?;
            let v = cx.api.ok("GET", "/chat/devices", Some(&id), None)?;
            let me = st.address.clone();
            fetch_identities(cx, st, std::slice::from_ref(&me), false)?;
            let listed: Vec<String> =
                st.dev()?.trust().get(&me).map(|k| k.list.devices.iter().map(|d| d.id.clone()).collect()).unwrap_or_default();
            for d in v["devices"]
                .as_array()
                .or(v["items"].as_array())
                .into_iter()
                .flatten()
                .filter(|d| d["revoked_at"].is_null() && !d["revoked"].as_bool().unwrap_or(false))
            {
                let did = d["device_id"].as_str().or(d["id"].as_str()).unwrap_or("").to_string();
                let on = listed.contains(&did);
                let cur = did == id;
                cx.out.emit(
                    json!({"type": "chat-device", "device": did, "label": d["label"], "kind": d["kind"], "last_seen": d["last_seen_at"], "current": cur, "approved": on}),
                    Some(format!("{did}  {:<24} {:<8} {}{}", d["label"].as_str().unwrap_or(""), d["kind"].as_str().unwrap_or(""), if on { "approved" } else { "WAITING: approve it on an approved device" }, if cur { "  (this one)" } else { "" })),
                );
            }
            st.save()?;
        }

        "approve" => {
            let st = unlocked(cx, slot)?;
            sync_quiet(cx, st)?;
            let id = pos(0, "approve DEVICE_ID KEY [--label L]")?;
            let key = STANDARD
                .decode(pos(1, "approve DEVICE_ID KEY [--label L]")?)
                .map_err(|_| Fail(USAGE, "KEY is the base64 the new device printed".into()))?;
            let entry = DeviceEntry {
                id: id.clone(),
                key,
                kind: a.opt("kind").unwrap_or_else(|| "cli".into()),
                label: a.opt("label").unwrap_or_else(|| "device".into()),
            };
            let signed = st.dev_mut()?.approve_device(entry, now_ms()).map_err(|e| Fail(REFUSED, e.to_string()))?;
            st.save()?;
            publish_identity(cx, st, &signed)?;
            let me = st.address.clone();
            for g in st.dev()?.groups() {
                if st.dev()?.is_active(&g).unwrap_or(false) && st.dev()?.own_devices_missing(&g).map_err(s)?.contains(&id) {
                    add_addresses(cx, st, &g, std::slice::from_ref(&me), Some(vec![id.clone()]))?;
                }
            }
            cx.out.emit(json!({"type": "approved", "device": id}), Some(format!("device {id} approved and added to your conversations")));
        }

        "revoke" => {
            let st = unlocked(cx, slot)?;
            sync_quiet(cx, st)?;
            let id = pos(0, "revoke DEVICE_ID")?;
            if id == st.device_id()? {
                return Err(Fail(USAGE, "that is this device: revoke it from another one".into()));
            }
            let signed = st.dev_mut()?.revoke_device(&id, now_ms()).map_err(|e| Fail(REFUSED, e.to_string()))?;
            st.save()?;
            publish_identity(cx, st, &signed)?;
            for g in st.dev()?.groups() {
                if st.dev()?.is_active(&g).unwrap_or(false) && st.dev()?.members(&g).map_err(s)?.iter().any(|m| m.device_id == id) {
                    let (gid, idc) = (g.clone(), id.clone());
                    let make =
                        move |st: &mut State| -> R<Outgoing> { Ok(st.dev_mut()?.remove(&gid, std::slice::from_ref(&idc)).map_err(s)?) };
                    let o = make(st)?;
                    post_commit(cx, st, &g, o, &make)?;
                }
            }
            let me = st.device_id()?;
            match cx.api.call("DELETE", &format!("/chat/devices/{id}"), Some(&me), None)? {
                Answer::Ok(_) | Answer::Refused(404, _) => {}
                Answer::Refused(c, v) => return Err(Fail(REFUSED, format!("refused ({c}): {}", v["error"].as_str().unwrap_or("?")))),
            }
            cx.out.emit(
                json!({"type": "revoked", "device": id}),
                Some(format!("device {id} is off your list and out of every conversation")),
            );
        }

        "identity" => {
            let st = unlocked(cx, slot)?;
            let d = st.dev()?;
            match d.trust().get(&st.address) {
                Some(k) => cx.out.emit(
                    json!({"type": "identity", "address": k.address, "version": k.list.version, "devices": k.list.devices.iter().map(|d| json!({"id": d.id, "label": d.label, "kind": d.kind})).collect::<Vec<_>>()}),
                    Some(format!("{}: list version {}, {} device(s)", k.address, k.list.version, k.list.devices.len())),
                ),
                None => cx.out.emit(json!({"type": "identity", "address": st.address, "version": Value::Null}), Some("no signed list known yet (approve this device on your first one)".into())),
            }
        }

        other => return Err(Fail(USAGE, format!("unknown command {other}: hearth-chat --help"))),
    }
    Ok(OK)
}

fn run_cmd_unlocked_status(cx: &mut Cx, slot: &mut Option<State>) -> R<i32> {
    if slot.is_none() {
        *slot = Some(State::open_locked(&cx.dir)?);
    }
    let v = status_json(slot.as_ref().unwrap())?;
    cx.out.emit(
        json!({"type": "lock-settings", "window": v["window"], "wipe_after": v["wipe_after"]}),
        Some(format!(
            "unlock lasts: {}; wipe after wrong passcodes: {}",
            v["window"].as_str().unwrap_or("?"),
            v["wipe_after"].as_u64().map(|n| n.to_string()).unwrap_or("off".into())
        )),
    );
    Ok(OK)
}

/// A sync before a command that shows its own view: its events are not printed (they are in the store).
fn sync_quiet(cx: &Cx, st: &mut State) -> R<usize> {
    cx.out.quiet.set(true);
    let r = sync_now(cx, st, false);
    cx.out.quiet.set(false);
    r
}

/// One long poll as a wake-up only (outside the profile's lock); what it brings is fetched again under the lock.
fn long_poll(cx: &Cx, st: &State, t: u64) -> R<()> {
    let id = st.device_id()?;
    cx.api.ok("GET", &format!("/chat/wait?since={}&timeout={t}", st.cursor), Some(&id), None)?;
    Ok(())
}

fn hostname() -> String {
    std::fs::read_to_string("/proc/sys/kernel/hostname").map(|s| s.trim().to_string()).unwrap_or_else(|_| "terminal".into())
}

// ---- serve: JSON lines on standard input and output ------------------------------------------------------------------------
//
// Requests, one per line: {"id": ..., "op": "cmd", "args": ["send", "<conv>"], "text": "..."} runs a command as above
// (its events carry the id, then {"id", "type": "done", "code": N} or {"id", "type": "error", "error", "code": N,
// "reason"}); {"op": "token", "token": "..."} replaces the API token (no answer); {"op": "status"}; {"op": "lock"} locks in
// memory; {"op": "unlock"} asks the passcode at the terminal (/dev/tty); {"op": "quit"}. The store stays unlocked in this
// process between requests (the person's "every open" is this program's run); `hearth-chat lock` elsewhere, or the end of
// the unlock window, locks it ({"type": "locked"} is said before the next answer).

fn serve(cx: &mut Cx, slot: &mut Option<State>) -> i32 {
    cx.out.json = true;
    // unlock now if the caller handed a passcode in, or a cached unlock is valid; otherwise the first command asks
    if state::exists(&cx.dir).unwrap_or(false) {
        let lf = DirLock::open(&cx.dir);
        if let Ok(lf) = lf {
            if let Ok(_g) = lf.acquire() {
                if cx.passcode_fd.is_some() || cx.passcode_file.is_some() || resumable(&cx.dir) {
                    if let Err(Fail(c, e)) = unlocked(cx, slot) {
                        cx.out.emit(json!({"type": "error", "error": e, "code": c, "reason": "locked"}), None);
                    }
                }
            }
        }
    }
    // a passcode handed in is for the start only: after a lock, the person is asked at the terminal
    cx.passcode_fd = None;
    cx.passcode_file = None;
    cx.out.emit(json!({"type": "ready", "version": VERSION, "locked": slot.as_ref().map(|s| s.is_locked()).unwrap_or(true)}), None);
    let stdin = std::io::stdin();
    let mut line = zeroize::Zeroizing::new(String::new());
    loop {
        line.clear();
        match stdin.lock().read_line(&mut line) {
            Ok(0) | Err(_) => return OK,
            Ok(_) => {}
        }
        let req: Value = match serde_json::from_str(line.trim()) {
            Ok(v) => v,
            Err(_) => {
                cx.out.id = None;
                cx.out.emit(json!({"type": "error", "error": "a request is one JSON object per line", "code": USAGE}), None);
                continue;
            }
        };
        cx.out.id = req.get("id").cloned();
        // the lock asked elsewhere, or the window over: lock before answering
        if let Some(st) = slot.as_mut() {
            if !st.is_locked() && (st.lock_requested() || window_over(st)) {
                st.lock_memory();
                cx.out.emit(json!({"type": "locked"}), None);
            }
        }
        let op = req["op"].as_str().unwrap_or("");
        let res: R<i32> = match op {
            "token" => {
                cx.api.set_token(req["token"].as_str().unwrap_or(""));
                continue;
            }
            "quit" => return OK,
            "status" => (|| {
                if !state::exists(&cx.dir)? {
                    cx.out.emit(json!({"type": "status", "set_up": false}), None);
                    return Ok(OK);
                }
                if slot.is_none() {
                    *slot = Some(State::open_locked(&cx.dir)?);
                }
                cx.out.emit(status_json(slot.as_ref().unwrap())?, None);
                Ok(OK)
            })(),
            "lock" => (|| {
                // lock now (Ctrl-L): the keys out of memory and the cached unlock gone, so the passcode is needed
                let lf = DirLock::open(&cx.dir)?;
                let _g = lf.acquire()?;
                if let Some(st) = slot.as_mut() {
                    st.lock_memory();
                    st.store.lock_hard().map_err(|e| store_words(&e))?;
                    st.flushed();
                }
                cx.out.emit(json!({"type": "locked"}), None);
                Ok(OK)
            })(),
            "unlock" => (|| {
                let lf = DirLock::open(&cx.dir)?;
                let _g = lf.acquire()?;
                if let Some(st) = slot.as_mut() {
                    st.refresh().ok();
                }
                unlocked(cx, slot)?;
                cx.out.emit(json!({"type": "unlocked"}), None);
                Ok(OK)
            })(),
            "cmd" => {
                let args: Vec<String> = req["args"].as_array().into_iter().flatten().filter_map(|x| x.as_str().map(String::from)).collect();
                cx.text = req["text"].as_str().map(|t| zeroize::Zeroizing::new(t.to_string()));
                match args.split_first() {
                    Some((c, rest)) if c != "serve" && c != "setup" && c != "passcode-change" => run_cmd(cx, slot, c, rest),
                    _ => Err(Fail(USAGE, "serve runs: ls, read, send, sync, members, add, remove, leave, name, verify, requests, accept, decline, block, devices, approve, revoke, status".into())),
                }
            }
            _ => Err(Fail(USAGE, format!("unknown op {op:?}"))),
        };
        cx.text = None;
        match res {
            Ok(code) => cx.out.emit(json!({"type": "done", "code": code}), None),
            Err(Fail(code, e)) => {
                let (code, reason) = classify(code, &e);
                cx.out.emit(json!({"type": "error", "error": e, "code": code, "reason": reason}), None);
            }
        }
    }
}

fn resumable(dir: &Path) -> bool {
    State::open_locked(dir).ok().and_then(|s| s.store.status(&state::context()).ok()).map(|x| x.resumable).unwrap_or(false)
}

fn window_over(st: &State) -> bool {
    // the cached unlock gone (a hard lock, the window ended, a restart) while the store is not "every open"
    match st.store.status(&state::context()) {
        Ok(x) => x.window != UnlockWindow::EveryOpen && !x.resumable,
        Err(_) => true,
    }
}

// ---- main -------------------------------------------------------------------------------------------------------------------

const HELP: &str = "hearth-chat: the Hearth Chat client for the terminal (end-to-end encrypted; see hearth-chat(1))

usage: hearth-chat [--json] --realm BASE_DOMAIN --account ADDRESS [--api URL] [--token-fd N]
                   [--passcode-fd N | --passcode-file FILE] COMMAND [ARGS]

The usual way is through hearth-cli: `hearth-cli chat ...` runs this program with the profile's realm, account and
token. Run alone, it needs the token on a descriptor (--token-fd); the passcode is asked at the terminal or read from a
descriptor or a 0600 file, never taken from the command line. Message text is read from standard input.

commands:
  setup [--label L] [--join] [--window every-open|daily|weekly] [--wipe-after N|off]
  status | unlock | lock | lock-settings [--window W] [--wipe-after N|off] | passcode-change | words | wipe-local
  ls | requests | accept C | decline C | block C
  new ADDRESS... [--name N] | send C|ADDRESS [--reply ID] | react C MSG_ID EMOJI | name C
  read C [--since N] [--limit N] [--follow] [--offline] | sync | wait [--timeout N]
  members C | add C ADDRESS... | remove C ADDRESS... | remove-stale C | leave C
  replace C [--confirm|--decline]   another copy of a conversation offered by a Welcome: switch to it or keep yours
  verify ADDRESS [--mark] [--accept-new-identity] | identity
  devices | approve DEVICE_ID KEY [--label L] | revoke DEVICE_ID
  serve                     JSON lines on standard input/output (hearth-cli's interactive and watch)

options:
  --json                    one JSON object per line on standard output
  --realm BASE_DOMAIN       the realm (default: the --api host without its first label)
  --account ADDRESS         the account this device belongs to
  --api URL                 https://api.BASE_DOMAIN/api/v1 by default
  --data-dir DIR            the device's directory (default ${XDG_DATA_HOME:-~/.local/share}/hearth-chat/REALM/ACCOUNT)
  --token-fd N              read the API token from descriptor N
  --passcode-fd N           read the passcode (words:FOUR WORDS, animals:NAME,... or passphrase:TEXT) from descriptor N
  --passcode-file FILE      the same from a file of mode 0600
  --new-passcode-fd N / --new-passcode-file FILE   for passcode-change
  --ca FILE                 trust this CA too (a realm with its own CA)
  --version                 the version
exit: 0 done, 1 failed, 2 usage, 3 locked or a wrong passcode, 4 refused (the other side, a trust check)
";

fn main() {
    // no core dumps: an unlocked process holds keys
    // SAFETY: setrlimit with a valid struct
    unsafe {
        let r = libc::rlimit { rlim_cur: 0, rlim_max: 0 };
        libc::setrlimit(libc::RLIMIT_CORE, &r);
        libc::prctl(libc::PR_SET_DUMPABLE, 0, 0, 0, 0);
    }
    let argv: Vec<String> = std::env::args().skip(1).collect();
    let json_mode = argv.iter().any(|a| a == "--json");
    let code = match main2(argv) {
        Ok(c) => c,
        Err(Fail(c, e)) => {
            let (c, reason) = classify(c, &e);
            if json_mode {
                println!("{}", json!({"type": "error", "error": e, "code": c, "reason": reason}));
            } else if reason == "chat_reset_required" {
                eprintln!("hearth-chat: {e} (reason: chat_reset_required)");
            } else {
                eprintln!("hearth-chat: {e}");
            }
            c
        }
    };
    std::process::exit(code);
}

fn main2(argv: Vec<String>) -> R<i32> {
    let mut g: std::collections::HashMap<&str, String> = Default::default();
    let mut json_mode = false;
    let mut kdf = KdfParams::DEFAULT;
    let mut rest = vec![];
    let takes = [
        "--api",
        "--realm",
        "--account",
        "--data-dir",
        "--state",
        "--token-fd",
        "--passcode-fd",
        "--passcode-file",
        "--new-passcode-fd",
        "--new-passcode-file",
        "--connect",
        "--ca",
    ];
    let mut it = argv.into_iter();
    let mut cmd: Option<String> = None;
    while let Some(a) = it.next() {
        if cmd.is_none() {
            match a.as_str() {
                "--version" | "-V" => {
                    let hooks = if cfg!(feature = "test-hooks") { " (test hooks: not for use)" } else { "" };
                    println!("hearth-chat {VERSION} (hearth-chat-core {}, format v1){hooks}", hearth_chat_core::VERSION);
                    return Ok(OK);
                }
                "--help" | "-h" | "help" => {
                    print!("{HELP}");
                    return Ok(OK);
                }
                "--json" => json_mode = true,
                "--kdf-min" => kdf = KdfParams::MIN,
                x if takes.contains(&x) => {
                    let v = it.next().ok_or_else(|| Fail(USAGE, format!("{x} needs a value")))?;
                    let k = takes.iter().find(|t| **t == x).unwrap();
                    g.insert(k, v);
                }
                x if x.starts_with("--") => return Err(Fail(USAGE, format!("unknown option {x} (hearth-chat --help)"))),
                x => cmd = Some(x.to_string()),
            }
        } else if a == "--json" {
            json_mode = true;
        } else {
            rest.push(a);
        }
    }
    let Some(cmd) = cmd else {
        print!("{HELP}");
        return Ok(USAGE);
    };
    let fd = |k: &str| -> R<Option<i32>> {
        g.get(k).map(|v| v.parse::<i32>().map_err(|_| Fail(USAGE, format!("{k} takes a descriptor number")))).transpose()
    };
    let account = g
        .get("--account")
        .cloned()
        .ok_or_else(|| Fail(USAGE, "--account ADDRESS is required (hearth-cli passes it)".into()))?
        .to_lowercase();
    let api_url = match (g.get("--api"), g.get("--realm")) {
        (Some(u), _) => u.clone(),
        (None, Some(r)) => format!("https://api.{r}/api/v1"),
        _ => return Err(Fail(USAGE, "--realm BASE_DOMAIN or --api URL is required".into())),
    };
    let realm = match g.get("--realm") {
        Some(r) => r.to_lowercase(),
        None => {
            let host = api_url.split("://").nth(1).unwrap_or("").split(['/', ':']).next().unwrap_or("");
            host.split_once('.').map(|(_, r)| r.to_string()).ok_or_else(|| Fail(USAGE, "--realm BASE_DOMAIN is required".into()))?
        }
    };
    let data_dir = g.get("--data-dir").or(g.get("--state")).map(PathBuf::from);
    let dir = state::profile_dir(data_dir.as_deref(), &realm, &account)?;
    state::make_private_dir(&dir)?;
    let mut api = Api::new(&api_url, g.get("--connect").cloned(), g.get("--ca").map(Path::new))?;
    if let Some(n) = fd("--token-fd")? {
        use std::os::fd::FromRawFd;
        // SAFETY: the caller hands the descriptor to this program (a pipe from hearth-cli)
        let mut f = unsafe { std::fs::File::from_raw_fd(n) };
        let mut t = zeroize::Zeroizing::new(String::new());
        f.read_to_string(&mut t).map_err(|e| format!("--token-fd {n}: {e}"))?;
        api.set_token(t.lines().next().unwrap_or(""));
    }
    let mut cx = Cx {
        api,
        out: Out::new(json_mode),
        dir,
        address: account,
        kdf,
        passcode_fd: fd("--passcode-fd")?,
        passcode_file: g.get("--passcode-file").map(PathBuf::from),
        new_passcode_fd: fd("--new-passcode-fd")?,
        new_passcode_file: g.get("--new-passcode-file").map(PathBuf::from),
        text: None,
    };
    if alpha_notice(&cmd, json_mode) {
        eprintln!("{ALPHA_NOTICE}");
    }
    if cmd == "setup" {
        eprintln!("{ALPHA_SETUP}");
    }
    let mut slot: Option<State> = None;
    if cmd == "serve" {
        return Ok(serve(&mut cx, &mut slot));
    }
    let r = run_cmd(&mut cx, &mut slot, &cmd, &rest);
    if let Some(st) = slot.as_mut() {
        st.lock_memory();
    }
    r
}

#[cfg(test)]
mod tests {
    use super::utc_date;

    #[test]
    fn a_date_from_milliseconds() {
        assert_eq!(utc_date(0), "1970-01-01");
        assert_eq!(utc_date(1_798_675_200_000), "2026-12-31");
        assert_eq!(utc_date(1_709_164_800_000), "2024-02-29");
    }
}
