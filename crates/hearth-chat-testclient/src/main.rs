//! hearth-chat-testclient: one Hearth Chat device on the command line, for tests, CI and the sandbox proofs.
//!
//! Everything a real client does, through the realm's API (`https://api.<bd>/api/v1/chat/...`, the abilities of
//! docs/chat.md): it registers a device, uploads key packages, starts and changes conversations, sends and reads
//! messages -- all the crypto in hearth-chat-core, the server only ever handed ciphertext. The device's state (its MLS
//! keys and groups, which a real app keeps encrypted) and what it has read live in `--state DIR` (mode 0700/0600).
//!
//! ```text
//! hearth-chat-testclient --api https://api.example.com/api/v1 --token-file T --state DIR [--connect 127.0.0.1] [--ca ca.crt] <command>
//!   init --address A [--label L] [--key-packages N]   register this device, upload N key packages and a last resort
//!   create ADDRESS...                                 start a conversation with every device of each address
//!   add GROUP ADDRESS...                              add their devices not yet in it (a 409 is synced and retried)
//!   remove GROUP DEVICE_ID...                         remove devices (a 409 is synced and retried)
//!   update GROUP                                      refresh this device's keys (a commit)
//!   send GROUP TEXT [--save-ciphertext FILE]          send a text message (the ciphertext kept in FILE: for the "cannot read" check)
//!   sync                                              fetch everything new, process it, ack; print what happened
//!   wait [--timeout N]                                one long poll, then as sync
//!   decrypt GROUP FILE                                try to read ciphertext handed over directly (exit 3 when it cannot)
//!   show                                              this device's conversations: epoch, members
//! ```
//! Output lines start with a word a script can match: `device`, `group`, `joined`, `message`, `commit`, `removed`,
//! `sent`, `refused`, `retry`, `error`.

use std::io::{Read, Write};
use std::path::{Path, PathBuf};
use std::sync::Arc;

use base64::engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD};
use base64::Engine;
use hearth_chat_core::format::envelope::{Body, Envelope};
use hearth_chat_core::format::ids::MessageId;
use hearth_chat_core::{ChangeItem, ChangeKind, CoreError, Device, DirectoryEntry, Event, Outgoing};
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

// ---- the device's saved state ------------------------------------------------------------------------------------

struct State {
    dir: PathBuf,
    device: Device,
    address: String,
    cursor: String,
}

fn write_private(p: &Path, data: &[u8]) -> Res<()> {
    use std::os::unix::fs::OpenOptionsExt;
    let tmp = p.with_extension("tmp");
    let mut f = std::fs::OpenOptions::new()
        .write(true)
        .create(true)
        .truncate(true)
        .mode(0o600)
        .open(&tmp)
        .map_err(|e| format!("{}: {e}", tmp.display()))?;
    f.write_all(data).map_err(|e| e.to_string())?;
    f.sync_all().map_err(|e| e.to_string())?;
    std::fs::rename(&tmp, p).map_err(|e| e.to_string())
}

impl State {
    fn load(dir: &Path) -> Res<Self> {
        let meta: Value =
            serde_json::from_slice(&std::fs::read(dir.join("meta.json")).map_err(|e| format!("{}: {e} (run init first)", dir.display()))?)
                .map_err(|e| e.to_string())?;
        let device = Device::restore(&std::fs::read(dir.join("device.cbor")).map_err(|e| e.to_string())?).map_err(|e| e.to_string())?;
        Ok(State {
            dir: dir.to_path_buf(),
            device,
            address: meta["address"].as_str().unwrap_or("").into(),
            cursor: meta["cursor"].as_str().unwrap_or("").into(),
        })
    }
    fn save(&self) -> Res<()> {
        write_private(&self.dir.join("device.cbor"), &self.device.save())?;
        write_private(
            &self.dir.join("meta.json"),
            json!({"address": self.address, "device_id": self.device.device_id(), "cursor": self.cursor}).to_string().as_bytes(),
        )
    }
    fn note(&self, line: &str) -> Res<()> {
        // what this device read, kept on the device (the test's evidence that the canary reached the clients)
        let mut f =
            std::fs::OpenOptions::new().append(true).create(true).open(self.dir.join("transcript.txt")).map_err(|e| e.to_string())?;
        writeln!(f, "{line}").map_err(|e| e.to_string())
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
fn now_ms() -> u64 {
    std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map(|d| d.as_millis() as u64).unwrap_or(0)
}

// ---- what the commands share ----------------------------------------------------------------------------------------

fn claim(api: &Api, st: &State, addresses: &[String]) -> Res<Vec<DirectoryEntry>> {
    let v = api.ok("POST", "/chat/keypackages/claim", Some(st.device.device_id()), Some(&json!({"addresses": addresses})))?;
    for m in v["missing"].as_array().into_iter().flatten() {
        println!("missing {}", m.as_str().unwrap_or("?"));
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

/// Fetch and process everything after the cursor (one call, or one long poll), then ack.
fn sync(api: &Api, st: &mut State, wait: Option<u64>) -> Res<usize> {
    let mut n = 0;
    loop {
        let path = match wait {
            Some(t) => format!("/chat/wait?since={}&timeout={t}", st.cursor),
            None => format!("/chat/changes?since={}", st.cursor),
        };
        let page = api.ok("GET", &path, Some(st.device.device_id()), None)?;
        let items = page["items"].as_array().cloned().unwrap_or_default();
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
            };
            let g = gid_text(&item.group_id);
            match st.device.ingest_one(&item) {
                Ok(Event::Joined { epoch, members, .. }) => {
                    println!("joined {g} epoch={epoch} members={}", members.iter().map(|m| m.to_string()).collect::<Vec<_>>().join(","))
                }
                Ok(Event::Message { sender, envelope, epoch, .. }) => {
                    let text = match &envelope.body {
                        Body::Text { text } => text.clone(),
                        Body::Unknown { kind } => format!("(a {kind} message: update the app to see this)"),
                        other => format!("({})", other.kind()),
                    };
                    println!("message {g} from={} epoch={epoch} id={} text={text}", sender, envelope.id);
                    st.note(&format!("{g} {sender} {text}"))?;
                }
                Ok(Event::Commit { by, epoch, added, removed, removed_me, .. }) => {
                    println!(
                        "commit {g} by={by} epoch={epoch} added={} removed={}",
                        added.iter().map(|m| m.to_string()).collect::<Vec<_>>().join(","),
                        removed.iter().map(|m| m.to_string()).collect::<Vec<_>>().join(",")
                    );
                    if removed_me {
                        println!("removed {g}: this device was removed from the conversation");
                    }
                }
                Ok(Event::Ignored { what, .. }) => println!("ignored {g} {what}"),
                Err(e) => println!("error {g} seq={}: {e}", item.seq),
            }
            n += 1;
        }
        if let Some(c) = page["cursor"].as_str() {
            st.cursor = c.to_string();
        }
        if !items.is_empty() {
            api.ok("POST", "/chat/ack", Some(st.device.device_id()), Some(&json!({"cursor": st.cursor})))?;
        }
        st.save()?;
        if !page["more"].as_bool().unwrap_or(false) {
            return Ok(n);
        }
    }
}

/// Post a commit; on 409 (the conversation moved on) drop it, sync, make it again with `remake`, and retry.
fn post_commit(api: &Api, st: &mut State, gid: &[u8], mut o: Outgoing, remake: &dyn Fn(&mut State) -> Res<Outgoing>) -> Res<()> {
    for attempt in 0..5 {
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
                sync(api, st, None)?;
                o = remake(st)?;
                let _ = attempt;
            }
            Answer::Refused(c, v) => {
                st.device.commit_refused(gid).map_err(|e| e.to_string())?;
                return Err(format!("refused {c}: {}", v["error"].as_str().unwrap_or("?")));
            }
        }
    }
    Err("the conversation kept moving on: gave up after 5 tries".into())
}

// ---- the commands --------------------------------------------------------------------------------------------------------

fn run(args: Vec<String>) -> Res<i32> {
    let mut api_base = None;
    let mut token_file = None;
    let mut state = None;
    let mut connect = None;
    let mut ca = None;
    let mut rest = vec![];
    let mut it = args.into_iter();
    while let Some(a) = it.next() {
        match a.as_str() {
            "--api" => api_base = it.next(),
            "--token-file" => token_file = it.next(),
            "--state" => state = it.next().map(PathBuf::from),
            "--connect" => connect = it.next(),
            "--ca" => ca = it.next().map(PathBuf::from),
            _ => rest.push(a),
        }
    }
    let Some(cmd) = rest.first().cloned() else {
        return Err("usage: hearth-chat-testclient --api URL --token-file FILE --state DIR [--connect ADDR] [--ca FILE] <init|create|add|remove|update|send|sync|wait|decrypt|show> ...".into());
    };
    let args = &rest[1..];
    let dir = state.ok_or("--state DIR is required")?;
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
                skip = true;
                continue;
            }
            v.push(a.clone());
        }
        v
    };

    if cmd == "decrypt" {
        // no network: the bytes handed over directly
        let mut st = State::load(&dir)?;
        let gid = gid_bytes(positional.first().ok_or("decrypt GROUP FILE")?)?;
        let ct = std::fs::read(positional.get(1).ok_or("decrypt GROUP FILE")?).map_err(|e| e.to_string())?;
        return match st.device.process(&gid, &ct) {
            Ok(Event::Message { envelope, .. }) => {
                println!("message read: {:?}", envelope.body);
                Ok(0)
            }
            Ok(other) => {
                println!("not a message: {other:?}");
                Ok(1)
            }
            Err(e) => {
                println!("refused cannot decrypt: {e}");
                Ok(3)
            }
        };
    }

    let mut token = String::new();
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
            let st = State { dir: dir.clone(), device, address, cursor: String::new() };
            st.save()?;
            let up = api.ok("POST", "/chat/keypackages", Some(&id), Some(&json!({"key_packages": kps, "last_resort": lr})))?;
            println!("device {id} address={} key_packages={} last_resort={}", st.address, up["count"], up["last_resort"]);
        }
        "create" => {
            let mut st = State::load(&dir)?;
            let entries = claim(&api, &st, &positional)?;
            let o = st.device.create(&entries).map_err(|e| e.to_string())?;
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
        }
        "add" => {
            let mut st = State::load(&dir)?;
            let gid = gid_bytes(positional.first().ok_or("add GROUP ADDRESS...")?)?;
            let addrs: Vec<String> = positional[1..].to_vec();
            let make = |st: &mut State| -> Res<Outgoing> {
                let have: Vec<String> = st.device.members(&gid).map_err(|e| e.to_string())?.into_iter().map(|m| m.device_id).collect();
                let entries: Vec<DirectoryEntry> = claim(&api, st, &addrs)?.into_iter().filter(|e| !have.contains(&e.device_id)).collect();
                if entries.is_empty() {
                    return Err("every device of those addresses is in the conversation already".into());
                }
                st.device.add(&gid, &entries).map_err(|e| e.to_string())
            };
            let o = make(&mut st)?;
            post_commit(&api, &mut st, &gid, o, &make)?;
        }
        "remove" => {
            let mut st = State::load(&dir)?;
            let gid = gid_bytes(positional.first().ok_or("remove GROUP DEVICE_ID...")?)?;
            let devs: Vec<String> = positional[1..].to_vec();
            let make = |st: &mut State| -> Res<Outgoing> { st.device.remove(&gid, &devs).map_err(|e| e.to_string()) };
            let o = make(&mut st)?;
            post_commit(&api, &mut st, &gid, o, &make)?;
        }
        "update" => {
            let mut st = State::load(&dir)?;
            let gid = gid_bytes(positional.first().ok_or("update GROUP")?)?;
            let make = |st: &mut State| -> Res<Outgoing> { st.device.update(&gid).map_err(|e| e.to_string()) };
            let o = make(&mut st)?;
            post_commit(&api, &mut st, &gid, o, &make)?;
        }
        "send" => {
            let mut st = State::load(&dir)?;
            let gid = gid_bytes(positional.first().ok_or("send GROUP TEXT")?)?;
            let text = positional.get(1).ok_or("send GROUP TEXT")?.clone();
            let client_id = URL_SAFE_NO_PAD.encode(st.device.random::<12>().map_err(|e| e.to_string())?);
            for _ in 0..3 {
                let env = Envelope {
                    id: MessageId::from_random(st.device.random().map_err(|e| e.to_string())?),
                    ts: now_ms(),
                    body: Body::Text { text: text.clone() },
                };
                let (ct, epoch) = st.device.encrypt(&gid, &env).map_err(|e: CoreError| e.to_string())?;
                if let Some(f) = opt("--save-ciphertext") {
                    write_private(Path::new(&f), &ct)?
                }
                match api.call(
                    "POST",
                    &format!("/chat/conversations/{}/messages", gid_text(&gid)),
                    Some(st.device.device_id()),
                    Some(&json!({"epoch": epoch, "body": b64(&ct), "client_id": client_id})),
                )? {
                    Answer::Ok(v) => {
                        st.save()?;
                        st.note(&format!("{} (me) {text}", gid_text(&gid)))?;
                        println!(
                            "sent {} seq={} epoch={epoch} bytes={} id={}",
                            gid_text(&gid),
                            v["seq"].as_str().unwrap_or("?"),
                            ct.len(),
                            env.id
                        );
                        return Ok(0);
                    }
                    Answer::Refused(409, v) => {
                        println!("retry {}: 409 {}: syncing first", gid_text(&gid), v["error"].as_str().unwrap_or(""));
                        sync(&api, &mut st, None)?;
                    }
                    Answer::Refused(c, v) => {
                        st.save()?;
                        println!("refused {c} {}", v["error"].as_str().unwrap_or("?"));
                        return Ok(2);
                    }
                }
            }
            return Err("the message kept being refused".into());
        }
        "sync" => {
            let mut st = State::load(&dir)?;
            let n = sync(&api, &mut st, None)?;
            println!("synced {n} item(s) cursor={}", st.cursor)
        }
        "wait" => {
            let mut st = State::load(&dir)?;
            let t = opt("--timeout").and_then(|t| t.parse().ok()).unwrap_or(25);
            let n = sync(&api, &mut st, Some(t))?;
            println!("synced {n} item(s) cursor={}", st.cursor)
        }
        "show" => {
            let st = State::load(&dir)?;
            println!("device {} address={} cursor={}", st.device.device_id(), st.address, st.cursor);
            for g in st.device.groups() {
                let members =
                    st.device.members(&g).map(|m| m.iter().map(|x| x.to_string()).collect::<Vec<_>>().join(",")).unwrap_or_default();
                println!(
                    "group {} epoch={} active={} members={members}",
                    gid_text(&g),
                    st.device.epoch(&g).unwrap_or(0),
                    st.device.is_active(&g).unwrap_or(false)
                );
            }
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
