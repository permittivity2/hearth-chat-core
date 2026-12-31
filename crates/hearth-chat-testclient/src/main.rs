//! hearth-chat-testclient: one Hearth Chat device on the command line, for tests, CI and the sandbox proofs.
//!
//! Everything a real client does, through the realm's API (`https://api.<bd>/api/v1/chat/...`, the abilities of
//! docs/chat.md and, for stage M1, docs/relay-contract-m1.md of this repository): it registers a device, publishes its
//! account's signed device list, uploads key packages, starts and changes conversations, sends and reads messages --
//! all the crypto in hearth-chat-core, the server only ever handed ciphertext.
//!
//! **The device's state is encrypted at rest** (stage M1): `--state DIR` holds `store` (hearth-chat-store: the MLS
//! state, the identity key, the trust store, the cursor, the transcript of what it read -- all encrypted) and
//! `device.secret` (the device-bound secret, mode 0600). The passcode comes from `--passcode-file FILE` (one line:
//! `pin:DIGITS`, `passphrase:TEXT` or `animals:NAME,NAME,...`), never from the command line.
//!
//! ```text
//! hearth-chat-testclient --api https://api.example.com/api/v1 --token-file T --state DIR --passcode-file P [--connect ADDR] [--ca FILE] [--kdf-min] <command>
//!   init --address A [--label L] [--key-packages N] [--join]   register this device; the first device of an account makes its
//!                                                       identity key and publishes the signed list; --join: a further device
//!                                                       (prints the `approve` line to run on the first device)
//!   approve DEVICE_ID KEY [--label L] [--kind K]        (first device) put a further device on the signed list, add it to every conversation
//!   revoke DEVICE_ID                                    (first device) take a device off the list, remove it from every conversation
//!   create ADDRESS... [--name N]                        start a conversation with every listed device of each address
//!   add GROUP ADDRESS...                                add their listed devices not yet in it (a 409 is synced and retried)
//!   remove GROUP DEVICE_ID...                           remove devices
//!   remove-account GROUP ADDRESS                        remove every device of a person
//!   leave GROUP                                         propose this account's removal (a member commits it)
//!   update GROUP                                        refresh this device's keys (a commit)
//!   send GROUP TEXT [--reply MSG_ID] [--save-ciphertext FILE]
//!   react GROUP MSG_ID EMOJI                            a reaction (empty EMOJI: taken back)
//!   name GROUP NAME                                     name the conversation (seen by every member)
//!   sync [--no-commit]                                  fetch everything new, process it, ack; commit members' leaves
//!   wait [--timeout N]                                  one long poll, then as sync
//!   requests | accept GROUP                             message requests waiting; accept one
//!   verify ADDRESS [--mark]                             the safety number (and its QR payload); --mark: compared, mark verified
//!   identity                                            this account's signed device list as this device knows it
//!   settings [--who anyone|known] [--requests on|off]   chat-settings (with an option: chat-settings-set)
//!   lookup ADDRESS                                      chat-lookup
//!   show | transcript                                   conversations; what this device read (from the encrypted store)
//!   decrypt GROUP FILE                                  try to read ciphertext handed over directly (exit 3 when it cannot)
//! ```
//! Output lines start with a word a script can match: `device`, `pending`, `identity`, `group`, `joined`, `request`,
//! `message`, `commit`, `proposal`, `removed`, `untrusted`, `identity-changed`, `sent`, `refused`, `retry`, `safety`,
//! `error`.

use std::io::Read;
use std::path::{Path, PathBuf};
use std::sync::Arc;

use base64::engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD};
use base64::Engine;
use hearth_chat_core::format::devicelist::{DeviceEntry, SignedDeviceList};
use hearth_chat_core::format::envelope::{Body, Envelope};
use hearth_chat_core::format::ids::MessageId;
use hearth_chat_core::format::safety;
use hearth_chat_core::{ChangeItem, ChangeKind, CoreError, Device, DirectoryEntry, Event, Outgoing};
use hearth_chat_store::{Context, FileBackend, FileDeviceSecret, KdfParams, LockPolicy, Passcode, PasscodeKind, Rules, Store};
use serde_json::{json, Value};

type Res<T> = Result<T, String>;

struct Api {
    base: String,
    token: String,
    agent: ureq::Agent,
}

enum Answer {
    Ok(Value),
    Refused(u16, Value),
}

impl Api {
    fn new(base: &str, token: String, connect: Option<String>, ca: Option<PathBuf>) -> Res<Self> {
        let mut roots = rustls::RootCertStore::empty();
        roots.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
        if let Some(ca) = ca {
            use rustls_pki_types::pem::PemObject;
            for c in rustls_pki_types::CertificateDer::pem_file_iter(&ca).map_err(|e| format!("{}: {e}", ca.display()))? {
                roots.add(c.map_err(|e| format!("{}: {e}", ca.display()))?).map_err(|e| format!("{}: {e}", ca.display()))?;
            }
        }
        // ring: pure Rust and C without a build-time cmake (aws-lc-rs needs one); the test client speaks TLS 1.2/1.3 to
        // the realm's own sites only, so the missing post-quantum key exchange that rustls flags here does not matter
        #[allow(deprecated)]
        let provider = Arc::new(rustls::crypto::ring::default_provider());
        let tls = rustls::ClientConfig::builder_with_provider(provider)
            .with_safe_default_protocol_versions()
            .map_err(|e| e.to_string())?
            .with_root_certificates(roots)
            .with_no_client_auth();
        let mut b = ureq::AgentBuilder::new().tls_config(Arc::new(tls)).timeout(std::time::Duration::from_secs(60));
        if let Some(addr) = connect {
            // the connection goes to this address whatever the URL's host says (curl --resolve); TLS still checks the name
            b = b.resolver(move |netloc: &str| -> std::io::Result<Vec<std::net::SocketAddr>> {
                let port = netloc.rsplit(':').next().and_then(|p| p.parse().ok()).unwrap_or(443u16);
                let ip: std::net::IpAddr =
                    addr.parse().map_err(|e| std::io::Error::new(std::io::ErrorKind::InvalidInput, format!("{e}")))?;
                Ok(vec![std::net::SocketAddr::new(ip, port)])
            });
        }
        Ok(Api { base: base.trim_end_matches('/').to_string(), token, agent: b.build() })
    }

    fn call(&self, method: &str, path: &str, device: Option<&str>, body: Option<&Value>) -> Res<Answer> {
        let url = format!("{}{}", self.base, path);
        let mut req =
            self.agent.request(method, &url).set("Authorization", &format!("Bearer {}", self.token)).set("Accept", "application/json");
        if let Some(d) = device {
            req = req.set("X-Hearth-Device", d);
        }
        let res = match body {
            Some(b) => req.set("Content-Type", "application/json").send_string(&b.to_string()),
            None => req.call(),
        };
        let parse = |r: ureq::Response| -> Res<(u16, Value)> {
            let code = r.status();
            let text = r.into_string().map_err(|e| e.to_string())?;
            Ok((code, serde_json::from_str(&text).unwrap_or(Value::Null)))
        };
        match res {
            Ok(r) => parse(r).map(|(_, v)| Answer::Ok(v)),
            Err(ureq::Error::Status(_, r)) => parse(r).map(|(c, v)| Answer::Refused(c, v)),
            Err(e) => Err(format!("{method} {url}: {e}")),
        }
    }
    fn ok(&self, method: &str, path: &str, device: Option<&str>, body: Option<&Value>) -> Res<Value> {
        match self.call(method, path, device, body)? {
            Answer::Ok(v) => Ok(v),
            Answer::Refused(c, v) => Err(format!("{method} {path}: {c} {}", v.get("error").and_then(|e| e.as_str()).unwrap_or("?"))),
        }
    }
}

// ---- the device's state, encrypted ---------------------------------------------------------------------------------

struct State {
    store: Store<FileBackend>,
    device: Device,
    address: String,
    cursor: String,
}

fn now_ms() -> u64 {
    std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map(|d| d.as_millis() as u64).unwrap_or(0)
}

/// The platform's context: the time and this boot's id (Linux: the kernel's boot_id).
fn context() -> Context {
    let boot =
        std::fs::read_to_string("/proc/sys/kernel/random/boot_id").map(|s| s.trim().to_string()).unwrap_or_else(|_| "unknown".into());
    Context { now_ms: now_ms(), boot_session_id: boot, mono_ms: None }
}

fn read_passcode(path: &Path) -> Res<Passcode> {
    let text = zeroize::Zeroizing::new(std::fs::read_to_string(path).map_err(|e| format!("passcode file {}: {e}", path.display()))?);
    let line = text.lines().next().unwrap_or("");
    let (kind, value) = line.split_once(':').ok_or("the passcode file holds one line: pin:DIGITS, passphrase:TEXT or animals:NAME,...")?;
    let kind = PasscodeKind::parse(kind).ok_or("the passcode kind is pin, passphrase or animals")?;
    Passcode::parse(kind, value, &Rules::apps()).map_err(|e| e.to_string())
}

const NS: &str = "state";

impl State {
    fn create(dir: &Path, passcode: &Passcode, kdf: KdfParams, device: Device, address: String) -> Res<Self> {
        let secret = FileDeviceSecret::open_or_create(&dir.join("device.secret")).map_err(|e| e.to_string())?;
        let store = Store::create(
            FileBackend::open(&dir.join("store")).map_err(|e| e.to_string())?,
            passcode,
            &secret,
            kdf,
            LockPolicy::default(),
            &context(),
        )
        .map_err(|e| e.to_string())?;
        let st = State { store, device, address, cursor: String::new() };
        st.save_into()
    }
    fn save_into(mut self) -> Res<Self> {
        self.save()?;
        Ok(self)
    }
    fn load(dir: &Path, passcode: &Passcode) -> Res<Self> {
        let backend = FileBackend::open(&dir.join("store")).map_err(|e| e.to_string())?;
        if !Store::exists(&backend).map_err(|e| e.to_string())? {
            return Err(format!("{}: no store (run init first)", dir.display()));
        }
        let secret = FileDeviceSecret::open_or_create(&dir.join("device.secret")).map_err(|e| e.to_string())?;
        let mut store = Store::open(backend).map_err(|e| e.to_string())?;
        store.unlock(passcode, &secret, &context()).map_err(|e| e.to_string())?;
        let dev = store.get(NS, b"device").map_err(|e| e.to_string())?.ok_or("the store has no device")?;
        let device = Device::restore(&dev).map_err(|e| e.to_string())?;
        let meta: Value = serde_json::from_slice(&store.get(NS, b"meta").map_err(|e| e.to_string())?.ok_or("the store has no meta")?)
            .map_err(|e| e.to_string())?;
        Ok(State {
            store,
            device,
            address: meta["address"].as_str().unwrap_or("").into(),
            cursor: meta["cursor"].as_str().unwrap_or("").into(),
        })
    }
    fn save(&mut self) -> Res<()> {
        let e = |e: hearth_chat_store::StoreError| e.to_string();
        self.store.put(NS, b"device", &self.device.save()).map_err(e)?;
        let meta = json!({"address": self.address, "device_id": self.device.device_id(), "cursor": self.cursor}).to_string();
        self.store.put(NS, b"meta", meta.as_bytes()).map_err(e)?;
        self.store.flush().map_err(e)
    }
    /// What this device read, kept in the encrypted store (the proof's evidence that the canary reached the clients:
    /// `transcript` prints it after an unlock).
    fn note(&mut self, line: &str) -> Res<()> {
        let n = self.store.list("transcript").map_err(|e| e.to_string())?.len() as u64;
        self.store.put("transcript", &n.to_be_bytes(), line.as_bytes()).map_err(|e| e.to_string())?;
        hearth_chat_store::search::index(&mut self.store, &n.to_be_bytes(), line).map_err(|e| e.to_string())
    }
}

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
fn ids(v: &[hearth_chat_core::format::credential::DeviceIdentity]) -> String {
    v.iter().map(|m| m.to_string()).collect::<Vec<_>>().join(",")
}

// ---- identities ---------------------------------------------------------------------------------------------------------

/// chat-identity-set: publish this account's signed list.
fn publish_identity(api: &Api, st: &State, signed: &SignedDeviceList) -> Res<()> {
    api.ok(
        "PUT",
        "/chat/identity",
        Some(st.device.device_id()),
        Some(&json!({"identity_key": b64(&signed.key), "device_list": b64(&signed.to_cbor())})),
    )?;
    let list = hearth_chat_core::format::devicelist::DeviceList::from_cbor(&signed.list).map_err(|e| e.to_string())?;
    println!(
        "identity {} version={} devices={}",
        st.address,
        list.version,
        list.devices.iter().map(|d| d.id.clone()).collect::<Vec<_>>().join(",")
    );
    Ok(())
}

/// chat-identity for each address, into the device's trust store (refused lists said and skipped).
fn fetch_identities(api: &Api, st: &mut State, addresses: &[String], accept_new: bool) -> Res<()> {
    for a in addresses {
        let v = match api.call("GET", &format!("/chat/identity/{a}"), Some(st.device.device_id()), None)? {
            Answer::Ok(v) => v,
            Answer::Refused(c, v) => {
                println!("refused identity {a}: {c} {}", v["error"].as_str().unwrap_or("?"));
                continue;
            }
        };
        let signed = SignedDeviceList::from_cbor(&unb64(&v["device_list"], "device_list")?).map_err(|e| e.to_string())?;
        match st.device.trust_mut().update(a, &signed, now_ms()) {
            Ok(_) => {}
            Err(CoreError::IdentityChanged(addr)) if accept_new => {
                st.device.trust_mut().accept_identity_change(&addr, &signed, now_ms()).map_err(|e| e.to_string())?;
                println!("identity-changed {addr}: accepted (the verified mark is gone)");
            }
            Err(CoreError::IdentityChanged(addr)) => println!("identity-changed {addr}: refused until accepted (--accept-new-identity)"),
            Err(e) => println!("refused identity {a}: {e}"),
        }
    }
    Ok(())
}

// ---- what the commands share ----------------------------------------------------------------------------------------

fn claim(api: &Api, st: &State, addresses: &[String]) -> Res<Vec<DirectoryEntry>> {
    let v = api.ok("POST", "/chat/keypackages/claim", Some(st.device.device_id()), Some(&json!({"addresses": addresses})))?;
    for m in v["missing"].as_array().into_iter().flatten() {
        println!("missing {}", m.as_str().unwrap_or("?"));
    }
    for m in v["refused"].as_array().into_iter().flatten() {
        println!("refused {}: their chat settings do not let this account start a chat", m.as_str().unwrap_or("?"));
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

fn print_event(st: &mut State, e: &Event) -> Res<()> {
    match e {
        Event::Joined { group_id, epoch, members, inviter, request, replaced, .. } => {
            let g = gid_text(group_id);
            if let Some(r) = replaced {
                if r.needs_confirmation {
                    // 0.1.2: a Welcome over this device's live state is kept aside, never applied silently
                    println!("replace-pending {g} epoch={epoch} previous_epoch={} members={}", r.previous_epoch, ids(members));
                    return Ok(());
                }
                println!("replaced {g} previous_epoch={}", r.previous_epoch);
            }
            println!("joined {g} epoch={epoch} members={}", ids(members));
            if *request {
                println!(
                    "request {g} from={}: waits in Requests until accepted",
                    inviter.as_ref().map(|i| i.address.clone()).unwrap_or_default()
                );
            }
        }
        Event::Message { group_id, sender, envelope, epoch } => {
            let g = gid_text(group_id);
            let text = match &envelope.body {
                Body::Text { text } => text.clone(),
                Body::Reply { to, text } => format!("(reply to {to}) {text}"),
                Body::Reaction { to, emoji } => format!("(reaction to {to}) {emoji}"),
                Body::GroupMeta { name } => format!("(named the conversation) {name}"),
                Body::Unknown { kind } => format!("(a {kind} message: update the app to see this)"),
                other => format!("({})", other.kind()),
            };
            println!("message {g} from={sender} epoch={epoch} id={} text={text}", envelope.id);
            st.note(&format!("{g} {sender} {text}"))?;
        }
        Event::Commit { group_id, by, epoch, added, removed, removed_me, .. } => {
            let g = gid_text(group_id);
            println!("commit {g} by={by} epoch={epoch} added={} removed={}", ids(added), ids(removed));
            if *removed_me {
                println!("removed {g}: this device was removed from the conversation");
            }
        }
        Event::Proposal { group_id, by, removes, epoch } => {
            println!("proposal {} by={by} epoch={epoch} removes={}", gid_text(group_id), ids(removes))
        }
        Event::Ignored { group_id, what } => println!("ignored {} {what}", gid_text(group_id)),
    }
    Ok(())
}

/// Fetch and process everything after the cursor (one call, or one long poll), then ack; fetch the device lists the
/// new members need and say which members stay unvouched; commit members' leaves (unless `no_commit`).
fn sync(api: &Api, st: &mut State, wait: Option<u64>, no_commit: bool) -> Res<usize> {
    let mut n = 0;
    loop {
        let path = match wait {
            Some(t) => format!("/chat/wait?since={}&timeout={t}", st.cursor),
            None => format!("/chat/changes?since={}", st.cursor),
        };
        let page = api.ok("GET", &path, Some(st.device.device_id()), None)?;
        let items = page["items"].as_array().cloned().unwrap_or_default();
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
            let r = st.device.ingest_one(&item);
            match &r {
                Ok(e) => print_event(st, e)?,
                Err(e) => println!("error {} seq={}: {e}", gid_text(&item.group_id), item.seq),
            }
            if !touched.contains(&item.group_id) {
                touched.push(item.group_id.clone());
            }
            results.push(r);
            n += 1;
        }
        // the lists the new members need, then every touched conversation checked against them
        let need = Device::lists_needed(&results);
        if !need.is_empty() {
            fetch_identities(api, st, &need, false)?;
        }
        for g in &touched {
            if st.device.has_group(g) && st.device.is_active(g).unwrap_or(false) {
                for p in st.device.check_group(g).map_err(|e| e.to_string())? {
                    println!("untrusted {}: {p}", gid_text(g));
                }
            }
        }
        if let Some(c) = page["cursor"].as_str() {
            st.cursor = c.to_string();
        }
        if !items.is_empty() {
            api.ok("POST", "/chat/ack", Some(st.device.device_id()), Some(&json!({"cursor": st.cursor})))?;
        }
        st.save()?;
        if !no_commit {
            for g in &touched {
                if st.device.has_group(g) && st.device.is_active(g).unwrap_or(false) && st.device.has_pending_proposals(g).unwrap_or(false)
                {
                    let gc = g.clone();
                    let make = move |st: &mut State| -> Res<Option<Outgoing>> { st.device.commit_pending(&gc).map_err(|e| e.to_string()) };
                    if let Some(o) = make(st)? {
                        println!("commit {}: the members' leaves", gid_text(g));
                        post_commit(api, st, g, o, &|st| make(st)?.ok_or_else(|| "nothing to commit any more".into()))?;
                    }
                }
            }
        }
        if !page["more"].as_bool().unwrap_or(false) {
            return Ok(n);
        }
    }
}

/// Post a commit; on 409 (the conversation moved on) drop it, sync, make it again with `remake`, and retry.
fn post_commit(api: &Api, st: &mut State, gid: &[u8], mut o: Outgoing, remake: &dyn Fn(&mut State) -> Res<Outgoing>) -> Res<()> {
    for _ in 0..5 {
        let body = json!({"epoch": o.epoch, "body": b64(&o.commit), "added_devices": o.added, "removed_devices": o.removed, "welcomes": welcomes(&o)});
        match api.call("POST", &format!("/chat/conversations/{}/commits", gid_text(gid)), Some(st.device.device_id()), Some(&body))? {
            Answer::Ok(v) => {
                st.device.commit_accepted(gid).map_err(|e| e.to_string())?;
                println!("group {} epoch={} seq={}", gid_text(gid), v["epoch"], v["seq"].as_str().unwrap_or("?"));
                return st.save();
            }
            Answer::Refused(409, v) if v.get("epoch").is_some() => {
                println!(
                    "retry {}: 409 {} (made at epoch {}, the conversation is at {}) -- syncing and making it again",
                    gid_text(gid),
                    v["error"].as_str().unwrap_or(""),
                    o.epoch,
                    v["epoch"]
                );
                st.device.commit_refused(gid).map_err(|e| e.to_string())?;
                sync(api, st, None, true)?;
                o = remake(st)?;
            }
            Answer::Refused(c, v) => {
                st.device.commit_refused(gid).map_err(|e| e.to_string())?;
                return Err(format!("refused {c}: {}", v["error"].as_str().unwrap_or("?")));
            }
        }
    }
    Err("the conversation kept moving on: gave up after 5 tries".into())
}

/// Encrypt an envelope and post it (`chat-send`), syncing on a 409.
fn send_envelope(api: &Api, st: &mut State, gid: &[u8], make: &dyn Fn(&State) -> Res<Envelope>, save_ct: Option<&str>) -> Res<i32> {
    let client_id = URL_SAFE_NO_PAD.encode(st.device.random::<12>().map_err(|e| e.to_string())?);
    for _ in 0..3 {
        let env = make(st)?;
        let (ct, epoch) = st.device.encrypt(gid, &env).map_err(|e: CoreError| e.to_string())?;
        if let Some(f) = save_ct {
            write_private(Path::new(f), &ct)?
        }
        match api.call(
            "POST",
            &format!("/chat/conversations/{}/messages", gid_text(gid)),
            Some(st.device.device_id()),
            Some(&json!({"epoch": epoch, "body": b64(&ct), "client_id": client_id})),
        )? {
            Answer::Ok(v) => {
                st.save()?;
                if let Body::Text { text } | Body::Reply { text, .. } = &env.body {
                    st.note(&format!("{} (me) {text}", gid_text(gid)))?;
                    st.save()?;
                }
                println!("sent {} seq={} epoch={epoch} bytes={} id={}", gid_text(gid), v["seq"].as_str().unwrap_or("?"), ct.len(), env.id);
                return Ok(0);
            }
            Answer::Refused(409, v) => {
                println!("retry {}: 409 {}: syncing first", gid_text(gid), v["error"].as_str().unwrap_or(""));
                sync(api, st, None, false)?;
            }
            Answer::Refused(c, v) => {
                st.save()?;
                println!("refused {c} {}", v["error"].as_str().unwrap_or("?"));
                return Ok(2);
            }
        }
    }
    Err("the message kept being refused".into())
}

fn write_private(p: &Path, data: &[u8]) -> Res<()> {
    use std::io::Write;
    use std::os::unix::fs::OpenOptionsExt;
    let mut f = std::fs::OpenOptions::new()
        .write(true)
        .create(true)
        .truncate(true)
        .mode(0o600)
        .open(p)
        .map_err(|e| format!("{}: {e}", p.display()))?;
    f.write_all(data).map_err(|e| e.to_string())
}

fn new_id(st: &State) -> Res<MessageId> {
    Ok(MessageId::from_random(st.device.random().map_err(|e| e.to_string())?))
}

/// Add the devices of `addrs` not yet in the conversation (each checked against its signed list).
fn add_addresses(api: &Api, st: &mut State, gid: &[u8], addrs: &[String], only: Option<Vec<String>>) -> Res<()> {
    fetch_identities(api, st, addrs, false)?;
    let gid2 = gid.to_vec();
    let addrs2 = addrs.to_vec();
    let make = move |st: &mut State| -> Res<Outgoing> {
        let have: Vec<String> = st.device.members(&gid2).map_err(|e| e.to_string())?.into_iter().map(|m| m.device_id).collect();
        let entries: Vec<DirectoryEntry> = claim(api, st, &addrs2)?
            .into_iter()
            .filter(|e| !have.contains(&e.device_id) && e.device_id != st.device.device_id())
            .filter(|e| only.as_ref().map(|o| o.contains(&e.device_id)).unwrap_or(true))
            .collect();
        if entries.is_empty() {
            return Err("every listed device of those addresses is in the conversation already".into());
        }
        let o = st.device.add(&gid2, &entries).map_err(|e| e.to_string())?;
        if !o.skipped.is_empty() {
            println!("skipped {}: not on their account's signed device list", o.skipped.join(","));
        }
        Ok(o)
    };
    let o = make(st)?;
    post_commit(api, st, gid, o, &make)
}

// ---- the commands --------------------------------------------------------------------------------------------------------

fn run(args: Vec<String>) -> Res<i32> {
    let mut api_base = None;
    let mut token_file = None;
    let mut state = None;
    let mut passcode_file = None;
    let mut connect = None;
    let mut ca = None;
    let mut kdf = KdfParams::DEFAULT;
    let mut rest = vec![];
    let mut it = args.into_iter();
    while let Some(a) = it.next() {
        match a.as_str() {
            "--api" => api_base = it.next(),
            "--token-file" => token_file = it.next(),
            "--state" => state = it.next().map(PathBuf::from),
            "--passcode-file" => passcode_file = it.next().map(PathBuf::from),
            "--connect" => connect = it.next(),
            "--ca" => ca = it.next().map(PathBuf::from),
            "--kdf-min" => kdf = KdfParams::MIN,
            _ => rest.push(a),
        }
    }
    let Some(cmd) = rest.first().cloned() else {
        return Err("usage: hearth-chat-testclient --api URL --token-file FILE --state DIR --passcode-file FILE [--connect ADDR] [--ca FILE] [--kdf-min] <command> ... (see the source's header)".into());
    };
    let args = &rest[1..];
    let dir = state.ok_or("--state DIR is required")?;
    let passcode = read_passcode(&passcode_file.ok_or("--passcode-file FILE is required (the device's state is encrypted)")?)?;
    let flags = ["--no-commit", "--join", "--mark", "--accept-new-identity"];
    let has = |name: &str| args.iter().any(|a| a == name);
    let opt = |name: &str| -> Option<String> { args.iter().position(|a| a == name).and_then(|i| args.get(i + 1).cloned()) };
    let positional: Vec<String> = {
        let mut v = vec![];
        let mut skip = false;
        for a in args {
            if skip {
                skip = false;
                continue;
            }
            if a.starts_with("--") {
                skip = !flags.contains(&a.as_str());
                continue;
            }
            v.push(a.clone());
        }
        v
    };
    let pos = |i: usize, usage: &str| -> Res<String> { positional.get(i).cloned().ok_or_else(|| usage.to_string()) };

    // commands without the network
    match cmd.as_str() {
        "decrypt" => {
            let mut st = State::load(&dir, &passcode)?;
            let gid = gid_bytes(&pos(0, "decrypt GROUP FILE")?)?;
            let ct = std::fs::read(pos(1, "decrypt GROUP FILE")?).map_err(|e| e.to_string())?;
            return match st.device.process(&gid, &ct) {
                Ok(Event::Message { envelope, .. }) => {
                    println!("message read: {:?}", envelope.body.kind());
                    Ok(0)
                }
                Ok(_) => {
                    println!("not a message");
                    Ok(1)
                }
                Err(e) => {
                    println!("refused cannot decrypt: {e}");
                    Ok(3)
                }
            };
        }
        "transcript" => {
            let st = State::load(&dir, &passcode)?;
            for (_, line) in st.store.list("transcript").map_err(|e| e.to_string())? {
                println!("{}", String::from_utf8_lossy(&line));
            }
            return Ok(0);
        }
        "show" => {
            let st = State::load(&dir, &passcode)?;
            println!("device {} address={} cursor={}", st.device.device_id(), st.address, st.cursor);
            for g in st.device.groups() {
                let info = st.device.info(&g).unwrap_or_default();
                println!(
                    "group {} epoch={} active={} request={} name={:?} members={}",
                    gid_text(&g),
                    st.device.epoch(&g).unwrap_or(0),
                    st.device.is_active(&g).unwrap_or(false),
                    info.request,
                    info.name,
                    st.device.members(&g).map(|m| ids(&m)).unwrap_or_default()
                );
            }
            return Ok(0);
        }
        "requests" => {
            let st = State::load(&dir, &passcode)?;
            for g in st.device.requests() {
                let i = st.device.info(&g).unwrap_or_default();
                println!("request {} from={}", gid_text(&g), i.inviter.map(|x| x.address).unwrap_or_default());
            }
            return Ok(0);
        }
        "accept" => {
            let mut st = State::load(&dir, &passcode)?;
            let gid = gid_bytes(&pos(0, "accept GROUP")?)?;
            st.device.accept(&gid).map_err(|e| e.to_string())?;
            st.save()?;
            println!("group {} accepted", gid_text(&gid));
            return Ok(0);
        }
        "identity" => {
            let st = State::load(&dir, &passcode)?;
            match st.device.trust().get(&st.address) {
                Some(k) => println!(
                    "identity {} key={} version={} devices={}",
                    k.address,
                    b64(&k.identity_key),
                    k.list.version,
                    k.list.devices.iter().map(|d| format!("{}({})", d.id, d.label)).collect::<Vec<_>>().join(",")
                ),
                None => println!("identity {}: none known yet (approve this device on the account's first device)", st.address),
            }
            return Ok(0);
        }
        _ => {}
    }

    let mut token = zeroize::Zeroizing::new(String::new());
    std::fs::File::open(token_file.ok_or("--token-file FILE is required")?)
        .and_then(|mut f| f.read_to_string(&mut token))
        .map_err(|e| format!("token file: {e}"))?;
    let api = Api::new(&api_base.ok_or("--api URL is required")?, token.trim().to_string(), connect, ca)?;

    match cmd.as_str() {
        "init" => {
            let address = opt("--address").ok_or("init --address A")?.to_lowercase();
            let label = opt("--label").unwrap_or_else(|| "hearth-chat-testclient".into());
            let n: usize = opt("--key-packages").and_then(|n| n.parse().ok()).unwrap_or(10);
            std::fs::create_dir_all(&dir).map_err(|e| e.to_string())?;
            std::fs::set_permissions(&dir, std::os::unix::fs::PermissionsExt::from_mode(0o700)).map_err(|e| e.to_string())?;
            let d = api.ok("POST", "/chat/devices", None, Some(&json!({"label": label, "kind": "cli"})))?;
            let id = d["device_id"].as_str().ok_or("no device_id")?.to_string();
            let device = Device::new(&address, &id).map_err(|e| e.to_string())?;
            let kps: Vec<String> = device.key_packages(n, false).map_err(|e| e.to_string())?.iter().map(|k| b64(k)).collect();
            let lr = b64(&device.key_packages(1, true).map_err(|e| e.to_string())?[0]);
            let mut st = State::create(&dir, &passcode, kdf, device, address)?;
            if has("--join") {
                // a further device: the account's first device puts it on the signed list
                let me = vec![st.address.clone()];
                fetch_identities(&api, &mut st, &me, false)?;
                let key = b64(&st.device.signature_key());
                println!("pending {id} key={key} -- on the account's first device: approve {id} {key} --label {label}");
            } else {
                let signed = st.device.create_account_identity("cli", &label, now_ms()).map_err(|e| e.to_string())?;
                publish_identity(&api, &st, &signed)?;
                // set up again with a new identity: the account's devices the relay still holds that the new list does
                // not name are removed (docs/format-v1.md section 8.5)
                let devs = api.ok("GET", "/chat/devices", Some(&id), None)?;
                // the relay answers {"devices": [...]} (revoked ones with revoked_at); the stub of old {"items": [...]}
                let ids: Vec<String> = devs["devices"]
                    .as_array()
                    .or(devs["items"].as_array())
                    .into_iter()
                    .flatten()
                    .filter(|d| d["revoked_at"].is_null() && !d["revoked"].as_bool().unwrap_or(false))
                    .filter_map(|d| d["device_id"].as_str().map(String::from))
                    .collect();
                for old in st.device.stale_own_devices(&ids).map_err(|e| e.to_string())? {
                    api.ok("DELETE", &format!("/chat/devices/{old}"), Some(&id), None)?;
                    println!("removed-device {old}: this account's device from before, not on the new signed list");
                }
            }
            st.save()?;
            let up = api.ok("POST", "/chat/keypackages", Some(&id), Some(&json!({"key_packages": kps, "last_resort": lr})))?;
            println!("device {id} address={} key_packages={} last_resort={}", st.address, up["count"], up["last_resort"]);
        }
        "approve" => {
            let mut st = State::load(&dir, &passcode)?;
            let id = pos(0, "approve DEVICE_ID KEY")?;
            let key = STANDARD.decode(pos(1, "approve DEVICE_ID KEY")?).map_err(|e| format!("KEY: {e}"))?;
            let entry = DeviceEntry {
                id: id.clone(),
                key,
                kind: opt("--kind").unwrap_or_else(|| "cli".into()),
                label: opt("--label").unwrap_or_else(|| "device".into()),
            };
            let signed = st.device.approve_device(entry, now_ms()).map_err(|e| e.to_string())?;
            st.save()?;
            publish_identity(&api, &st, &signed)?;
            let me = st.address.clone();
            for g in st.device.groups() {
                if st.device.is_active(&g).unwrap_or(false) && st.device.own_devices_missing(&g).map_err(|e| e.to_string())?.contains(&id) {
                    add_addresses(&api, &mut st, &g, std::slice::from_ref(&me), Some(vec![id.clone()]))?;
                }
            }
        }
        "revoke" => {
            let mut st = State::load(&dir, &passcode)?;
            let id = pos(0, "revoke DEVICE_ID")?;
            let signed = st.device.revoke_device(&id, now_ms()).map_err(|e| e.to_string())?;
            st.save()?;
            publish_identity(&api, &st, &signed)?;
            for g in st.device.groups() {
                if st.device.is_active(&g).unwrap_or(false)
                    && st.device.members(&g).map_err(|e| e.to_string())?.iter().any(|m| m.device_id == id)
                {
                    let (gid, idc) = (g.clone(), id.clone());
                    let make = move |st: &mut State| -> Res<Outgoing> {
                        st.device.remove(&gid, std::slice::from_ref(&idc)).map_err(|e| e.to_string())
                    };
                    let o = make(&mut st)?;
                    post_commit(&api, &mut st, &g, o, &make)?;
                }
            }
        }
        "create" => {
            let mut st = State::load(&dir, &passcode)?;
            let mut addrs: Vec<String> = positional.iter().map(|a| a.to_lowercase()).collect();
            if addrs.is_empty() {
                return Err("create ADDRESS...".into());
            }
            // this account's other devices come along
            let me = st.address.clone();
            addrs.push(me.clone());
            fetch_identities(&api, &mut st, &addrs, has("--accept-new-identity"))?;
            let entries: Vec<DirectoryEntry> =
                claim(&api, &st, &addrs)?.into_iter().filter(|e| e.device_id != st.device.device_id()).collect();
            let o = match st.device.create(&entries) {
                Ok(o) if !o.skipped.is_empty() => {
                    println!("skipped {}: not on their account's signed device list", o.skipped.join(","));
                    o
                }
                Ok(o) => o,
                Err(e @ (CoreError::Untrusted(_) | CoreError::NoCurrentDevice(_))) => {
                    println!("refused {e}");
                    return Ok(4);
                }
                Err(e) => return Err(e.to_string()),
            };
            let body = json!({"group_id": gid_text(&o.group_id), "epoch": o.epoch, "devices": o.added, "welcomes": welcomes(&o)});
            let v = api.ok("POST", "/chat/conversations", Some(st.device.device_id()), Some(&body))?;
            st.save()?;
            println!(
                "group {} epoch={} seq={} devices={}",
                v["group_id"].as_str().unwrap_or("?"),
                v["epoch"],
                v["seq"].as_str().unwrap_or("?"),
                o.added.join(",")
            );
            if let Some(name) = opt("--name") {
                let gid = o.group_id.clone();
                let env = st.device.rename(&gid, &name, now_ms()).map_err(|e| e.to_string())?;
                send_envelope(&api, &mut st, &gid, &|_| Ok(env.clone()), None)?;
            }
        }
        "add" => {
            let mut st = State::load(&dir, &passcode)?;
            let gid = gid_bytes(&pos(0, "add GROUP ADDRESS...")?)?;
            let addrs: Vec<String> = positional[1..].iter().map(|a| a.to_lowercase()).collect();
            match add_addresses(&api, &mut st, &gid, &addrs, None) {
                Err(e) if e.contains("untrusted") => {
                    println!("refused {e}");
                    return Ok(4);
                }
                r => r?,
            }
        }
        "remove" | "remove-account" => {
            let mut st = State::load(&dir, &passcode)?;
            let gid = gid_bytes(&pos(0, "remove GROUP DEVICE_ID... | remove-account GROUP ADDRESS")?)?;
            let what: Vec<String> = positional[1..].to_vec();
            let account = cmd == "remove-account";
            let g2 = gid.clone();
            let make = move |st: &mut State| -> Res<Outgoing> {
                if account {
                    st.device.remove_account(&g2, &what[0]).map_err(|e| e.to_string())
                } else {
                    st.device.remove(&g2, &what).map_err(|e| e.to_string())
                }
            };
            let o = make(&mut st)?;
            post_commit(&api, &mut st, &gid, o, &make)?;
        }
        "leave" => {
            let mut st = State::load(&dir, &passcode)?;
            let gid = gid_bytes(&pos(0, "leave GROUP")?)?;
            'tries: for _ in 0..5 {
                let ps = st.device.leave(&gid).map_err(|e| e.to_string())?;
                st.save()?;
                for p in &ps {
                    match api.call(
                        "POST",
                        &format!("/chat/conversations/{}/proposals", gid_text(&gid)),
                        Some(st.device.device_id()),
                        Some(&json!({"epoch": p.epoch, "body": b64(&p.body)})),
                    )? {
                        Answer::Ok(v) => {
                            println!("proposal {} seq={} epoch={}: leaving", gid_text(&gid), v["seq"].as_str().unwrap_or("?"), p.epoch)
                        }
                        Answer::Refused(409, _) => {
                            println!("retry {}: the conversation moved on; syncing and proposing again", gid_text(&gid));
                            sync(&api, &mut st, None, true)?;
                            continue 'tries;
                        }
                        Answer::Refused(c, v) => return Err(format!("refused {c}: {}", v["error"].as_str().unwrap_or("?"))),
                    }
                }
                println!("left {}: a member's next sync commits it", gid_text(&gid));
                return Ok(0);
            }
            return Err("the conversation kept moving on".into());
        }
        "update" => {
            let mut st = State::load(&dir, &passcode)?;
            let gid = gid_bytes(&pos(0, "update GROUP")?)?;
            let g2 = gid.clone();
            let make = move |st: &mut State| -> Res<Outgoing> { st.device.update(&g2).map_err(|e| e.to_string()) };
            let o = make(&mut st)?;
            post_commit(&api, &mut st, &gid, o, &make)?;
        }
        "send" => {
            let mut st = State::load(&dir, &passcode)?;
            let gid = gid_bytes(&pos(0, "send GROUP TEXT")?)?;
            let text = pos(1, "send GROUP TEXT")?;
            let reply = opt("--reply").map(|r| MessageId::parse(&r)).transpose().map_err(|e| e.to_string())?;
            let make = |st: &State| -> Res<Envelope> {
                let body = match reply {
                    Some(to) => Body::Reply { to, text: text.clone() },
                    None => Body::Text { text: text.clone() },
                };
                Ok(Envelope { id: new_id(st)?, ts: now_ms(), body })
            };
            return send_envelope(&api, &mut st, &gid, &make, opt("--save-ciphertext").as_deref());
        }
        "react" => {
            let mut st = State::load(&dir, &passcode)?;
            let gid = gid_bytes(&pos(0, "react GROUP MSG_ID EMOJI")?)?;
            let to = MessageId::parse(&pos(1, "react GROUP MSG_ID EMOJI")?).map_err(|e| e.to_string())?;
            let emoji = positional.get(2).cloned().unwrap_or_default();
            return send_envelope(
                &api,
                &mut st,
                &gid,
                &|st| Ok(Envelope { id: new_id(st)?, ts: now_ms(), body: Body::Reaction { to, emoji: emoji.clone() } }),
                None,
            );
        }
        "name" => {
            let mut st = State::load(&dir, &passcode)?;
            let gid = gid_bytes(&pos(0, "name GROUP NAME")?)?;
            let env = st.device.rename(&gid, &pos(1, "name GROUP NAME")?, now_ms()).map_err(|e| e.to_string())?;
            return send_envelope(&api, &mut st, &gid, &|_| Ok(env.clone()), None);
        }
        "sync" => {
            let mut st = State::load(&dir, &passcode)?;
            let n = sync(&api, &mut st, None, has("--no-commit"))?;
            println!("synced {n} item(s) cursor={}", st.cursor)
        }
        "wait" => {
            let mut st = State::load(&dir, &passcode)?;
            let t = opt("--timeout").and_then(|t| t.parse().ok()).unwrap_or(25);
            let n = sync(&api, &mut st, Some(t), has("--no-commit"))?;
            println!("synced {n} item(s) cursor={}", st.cursor)
        }
        "verify" => {
            let mut st = State::load(&dir, &passcode)?;
            let addr = pos(0, "verify ADDRESS")?.to_lowercase();
            let me = st.address.clone();
            fetch_identities(&api, &mut st, &[addr.clone(), me], has("--accept-new-identity"))?;
            let n = st.device.safety_number(&addr).map_err(|e| e.to_string())?;
            println!("safety {addr} {}", safety::display(&n));
            println!("safety-qr {}", safety::qr_payload(&n));
            if has("--mark") {
                st.device.trust_mut().set_verified(&addr, true).map_err(|e| e.to_string())?;
                println!("safety {addr} marked verified");
            }
            st.save()?;
        }
        "settings" => {
            let st = State::load(&dir, &passcode)?;
            let who = opt("--who");
            let req = opt("--requests");
            let v = if who.is_some() || req.is_some() {
                let mut b = serde_json::Map::new();
                if let Some(w) = who {
                    b.insert("who_may_start".into(), json!(w));
                }
                if let Some(r) = req {
                    b.insert("message_requests".into(), json!(r == "on"));
                }
                api.ok("PUT", "/chat/settings", Some(st.device.device_id()), Some(&Value::Object(b)))?
            } else {
                api.ok("GET", "/chat/settings", Some(st.device.device_id()), None)?
            };
            println!("settings who_may_start={} message_requests={}", v["who_may_start"], v["message_requests"]);
        }
        "lookup" => {
            let st = State::load(&dir, &passcode)?;
            let addr = pos(0, "lookup ADDRESS")?.to_lowercase();
            let v = api.ok("GET", &format!("/chat/lookup?address={addr}"), Some(st.device.device_id()), None)?;
            println!("lookup {addr} exists={} accepts={} has_identity={}", v["exists"], v["accepts"], v["has_identity"]);
        }
        other => return Err(format!("unknown command {other}")),
    }
    Ok(0)
}

fn main() {
    match run(std::env::args().skip(1).collect()) {
        Ok(code) => std::process::exit(code),
        Err(e) => {
            eprintln!("error: {e}");
            std::process::exit(1);
        }
    }
}
