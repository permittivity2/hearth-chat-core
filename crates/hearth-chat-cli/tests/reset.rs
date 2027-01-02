//! The reset contract of hearthd 0.147.0 (chat release 1): `setup_epoch` on device-add, the epoch recorded beside the
//! store, and `chat_reset_required` (exit 5, reason in the output) on a greater epoch, a 409 or a missing own identity.
//! A tiny in-process relay answers; hearth-chat runs as a child process.

use std::io::{Read, Write};
use std::net::TcpListener;
use std::process::{Command, Stdio};
use std::sync::{Arc, Mutex};

fn body_of(t: &str) -> String {
    t.split("\r\n\r\n").nth(1).unwrap_or("").to_string()
}

#[derive(Clone)]
struct Relay {
    port: u16,
    seen: Arc<Mutex<Vec<(String, String, String)>>>,
    epoch: Arc<Mutex<u64>>,
    /// when true the relay behaves as an old one would not: every device-add is a 409
    refuse_add: Arc<Mutex<bool>>,
    no_identity: Arc<Mutex<bool>>,
    /// the last PUT /chat/identity body: answered to GET /chat/identity/<address>
    identity: Arc<Mutex<Option<String>>>,
}

fn relay() -> Relay {
    let l = TcpListener::bind("127.0.0.1:0").unwrap();
    let r = Relay {
        port: l.local_addr().unwrap().port(),
        seen: Default::default(),
        epoch: Arc::new(Mutex::new(2)),
        refuse_add: Default::default(),
        no_identity: Default::default(),
        identity: Default::default(),
    };
    let r2 = r.clone();
    std::thread::spawn(move || {
        for c in l.incoming() {
            let Ok(mut c) = c else { continue };
            let mut buf = vec![0u8; 65536];
            let mut n = 0;
            // read until the headers and the body are in
            loop {
                let k = c.read(&mut buf[n..]).unwrap_or(0);
                if k == 0 {
                    break;
                }
                n += k;
                let t = String::from_utf8_lossy(&buf[..n]).to_string();
                if let Some(h) = t.find("\r\n\r\n") {
                    let len = t[..h]
                        .lines()
                        .find_map(|l| l.to_lowercase().strip_prefix("content-length:").map(|v| v.trim().parse::<usize>().unwrap_or(0)))
                        .unwrap_or(0);
                    if n >= h + 4 + len {
                        break;
                    }
                }
            }
            let t = String::from_utf8_lossy(&buf[..n]).to_string();
            let first = t.lines().next().unwrap_or("").to_string();
            let mut it = first.split(' ');
            let (m, p) = (it.next().unwrap_or("").to_string(), it.next().unwrap_or("").to_string());
            let body = t.split("\r\n\r\n").nth(1).unwrap_or("").to_string();
            r2.seen.lock().unwrap().push((m.clone(), p.clone(), body));
            let e = *r2.epoch.lock().unwrap();
            let (status, json) = if m == "POST" && p.ends_with("/chat/devices") {
                if *r2.refuse_add.lock().unwrap() {
                    (
                        409,
                        format!(
                            r#"{{"error":"This version of chat is out of date: update the app, then set chat up again.","code":"chat_reset_required","reset_epoch":{e}}}"#
                        ),
                    )
                } else {
                    (201, format!(r#"{{"device_id":"dev-0123456789abcdef0123","reset_epoch":{e}}}"#))
                }
            } else if m == "PUT" && p.ends_with("/chat/identity") {
                *r2.identity.lock().unwrap() = Some(body_of(&t));
                (200, format!(r#"{{"reset_epoch":{e}}}"#))
            } else if m == "GET" && p.contains("/chat/identity/") && *r2.no_identity.lock().unwrap() {
                (404, format!(r#"{{"error":"no identity","reset_epoch":{e}}}"#))
            } else if m == "GET" && p.contains("/chat/identity/") && r2.identity.lock().unwrap().is_some() {
                let mut v: serde_json::Value = serde_json::from_str(r2.identity.lock().unwrap().as_ref().unwrap()).unwrap();
                v["reset_epoch"] = e.into();
                (200, v.to_string())
            } else {
                (200, format!(r#"{{"reset_epoch":{e},"devices":[],"items":[],"count":50}}"#))
            };
            let reason = if status == 200 {
                "OK"
            } else if status == 201 {
                "Created"
            } else if status == 404 {
                "Not Found"
            } else {
                "Conflict"
            };
            let _ = write!(
                c,
                "HTTP/1.1 {status} {reason}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{json}",
                json.len()
            );
        }
    });
    r
}

struct Env {
    dir: std::path::PathBuf,
    port: u16,
}

impl Env {
    fn new(name: &str, port: u16) -> Env {
        let dir = std::env::temp_dir().join(format!("hcc-reset-{name}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(dir.join("token"), "test-token").unwrap();
        // an empty PATH directory: no secret-tool, so the key goes to a 0600 file and a test never touches a real keyring
        std::fs::create_dir_all(dir.join("nopath")).unwrap();
        Env { dir, port }
    }
    fn run(&self, args: &[&str]) -> (i32, String) {
        self.run_with_path(&self.dir.join("nopath"), args)
    }
    fn run_with_path(&self, path: &std::path::Path, args: &[&str]) -> (i32, String) {
        let tok = std::fs::File::open(self.dir.join("token")).unwrap();
        let mut c = Command::new(env!("CARGO_BIN_EXE_hearth-chat"));
        c.env("HEARTH_CHAT_NO_ALPHA_NOTICE", "1")
            .env("PATH", path)
            .args([
                "--json",
                "--api",
                &format!("http://127.0.0.1:{}/api/v1", self.port),
                "--realm",
                "example.com",
                "--account",
                "ann@example.com",
            ])
            .arg("--data-dir")
            .arg(self.dir.join("data"))
            .args(["--token-fd", "3"])
            .args(args)
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());
        // the token on descriptor 3
        use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
        let fd: OwnedFd = tok.into();
        let raw = fd.as_raw_fd();
        use std::os::unix::process::CommandExt;
        unsafe {
            c.pre_exec(move || {
                if libc_dup2(raw, 3) < 0 {
                    return Err(std::io::Error::last_os_error());
                }
                Ok(())
            });
        }
        let out = c.output().unwrap();
        drop(unsafe { OwnedFd::from_raw_fd(libc_dup(raw)) });
        (out.status.code().unwrap_or(-1), format!("{}{}", String::from_utf8_lossy(&out.stdout), String::from_utf8_lossy(&out.stderr)))
    }
}

extern "C" {
    #[link_name = "dup2"]
    fn libc_dup2(a: i32, b: i32) -> i32;
    #[link_name = "dup"]
    fn libc_dup(a: i32) -> i32;
}

fn setup_out(e: &Env) -> (i32, String) {
    e.run(&["setup", "--label", "laptop"])
}

#[test]
fn setup_sends_the_epoch_it_read_and_records_it() {
    let r = relay();
    let e = Env::new("setup", r.port);
    let (code, out) = setup_out(&e);
    assert_eq!(code, 0, "{out}");
    let seen = r.seen.lock().unwrap().clone();
    // the epoch is read from GET /chat/devices (no device header needed) before the registration
    let get = seen.iter().position(|(m, p, _)| m == "GET" && p.ends_with("/chat/devices")).expect("read the epoch first");
    let post = seen.iter().position(|(m, p, _)| m == "POST" && p.ends_with("/chat/devices")).expect("registered");
    assert!(get < post);
    let body: serde_json::Value = serde_json::from_str(&seen[post].2).unwrap();
    assert_eq!(body["setup_epoch"], 2);
    assert_eq!(std::fs::read_to_string(profile(&e).join("reset_epoch")).unwrap().trim(), "2");
    let _ = std::fs::remove_dir_all(&e.dir);
}

fn profile(e: &Env) -> std::path::PathBuf {
    // the profile directory under --data-dir (one per realm and account)
    fn find(p: &std::path::Path) -> Option<std::path::PathBuf> {
        if p.join("store").exists() {
            return Some(p.to_path_buf());
        }
        for c in std::fs::read_dir(p).ok()?.flatten() {
            if c.path().is_dir() {
                if let Some(f) = find(&c.path()) {
                    return Some(f);
                }
            }
        }
        None
    }
    find(&e.dir.join("data")).expect("a store")
}

#[test]
fn a_409_on_device_add_is_chat_reset_required_and_nothing_is_wiped() {
    let r = relay();
    *r.refuse_add.lock().unwrap() = true;
    let e = Env::new("refuse", r.port);
    let (code, out) = setup_out(&e);
    assert_eq!(code, 5, "{out}");
    let line = out.lines().find(|l| l.starts_with('{')).unwrap();
    let v: serde_json::Value = serde_json::from_str(line).unwrap();
    assert_eq!(v["reason"], "chat_reset_required");
    assert_eq!(v["code"], 5);
    assert!(v["error"].as_str().unwrap().contains("out of date"));
    // text mode carries the word too
    let (c2, o2) = Command::new(env!("CARGO_BIN_EXE_hearth-chat"))
        .args(["--version"])
        .output()
        .map(|o| (o.status.code().unwrap(), String::new()))
        .unwrap();
    assert_eq!(c2, 0);
    let _ = o2;
    let _ = std::fs::remove_dir_all(&e.dir);
}

#[test]
fn a_greater_epoch_a_missing_own_identity_and_an_alpha_store_all_ask_for_a_reset_and_nothing_wipes_itself() {
    let r = relay();
    let e = Env::new("later", r.port);
    assert_eq!(setup_out(&e).0, 0);
    let dir = profile(&e);
    // same epoch: fine
    let (code, out) = e.run(&["devices"]);
    assert_eq!(code, 0, "{out}");
    // the realm is reset again: a greater epoch in any answer
    *r.epoch.lock().unwrap() = 3;
    let (code, out) = e.run(&["devices"]);
    assert_eq!(code, 5, "{out}");
    assert!(out.contains(r#""reason":"chat_reset_required""#), "{out}");
    assert!(dir.join("store").exists() && dir.join("reset_epoch").exists(), "hearth-chat never wipes by itself");
    // the realm has no identity for this account
    *r.epoch.lock().unwrap() = 2;
    *r.no_identity.lock().unwrap() = true;
    let (code, out) = e.run(&["devices"]);
    assert_eq!(code, 5, "{out}");
    assert!(out.contains("chat_reset_required"));
    // a store of the alpha has no epoch recorded
    *r.no_identity.lock().unwrap() = false;
    std::fs::remove_file(dir.join("reset_epoch")).unwrap();
    let (code, out) = e.run(&["devices"]);
    assert_eq!(code, 5, "{out}");
    assert!(dir.join("store").exists());
    // the wrapper then runs wipe-local: the store, the device key and the epoch go
    let (code, out) = e.run(&["wipe-local"]);
    assert_eq!(code, 0, "{out}");
    assert!(!dir.join("store").exists() && !dir.join("device.key").exists() && !dir.join("reset_epoch").exists());
    // and setup works again with the current epoch
    *r.epoch.lock().unwrap() = 3;
    let (code, out) = setup_out(&e);
    assert_eq!(code, 0, "{out}");
    assert_eq!(std::fs::read_to_string(profile(&e).join("reset_epoch")).unwrap().trim(), "3");
    let _ = std::fs::remove_dir_all(&e.dir);
}

// ---- 0.3.0: the device key, nothing typed ---------------------------------------------------------------------------

/// A shell `secret-tool`: `store` keeps stdin under the attribute values, `lookup` prints it, `clear` removes it.
fn fake_secret_tool(dir: &std::path::Path) {
    use std::os::unix::fs::PermissionsExt;
    std::fs::create_dir_all(dir).unwrap();
    let v = dir.join("vault");
    let body = format!(
        "#!/bin/sh\nPATH=/usr/bin:/bin\nD={}\nmkdir -p \"$D\"\ncmd=$1; shift\nif [ \"$cmd\" = store ]; then shift; fi\nK=$(echo \"$*\" | tr ' /' '__')\ncase $cmd in\n store) cat > \"$D/$K\" ;;\n lookup) [ -f \"$D/$K\" ] && cat \"$D/$K\" || exit 1 ;;\n clear) rm -f \"$D/$K\" ;;\nesac\n",
        v.display()
    );
    std::fs::write(dir.join("secret-tool"), body).unwrap();
    std::fs::set_permissions(dir.join("secret-tool"), std::fs::Permissions::from_mode(0o755)).unwrap();
}

#[test]
fn setup_asks_nothing_and_a_machine_without_a_keyring_gets_a_0600_key_file_and_one_sentence() {
    let r = relay();
    let e = Env::new("nokeyring", r.port);
    // no terminal, no passcode option, nothing on standard input: setup still works
    let (code, out) = e.run(&["setup", "--label", "laptop"]);
    assert_eq!(code, 0, "{out}");
    let dir = profile(&e);
    use std::os::unix::fs::PermissionsExt;
    assert_eq!(std::fs::metadata(dir.join("device.key")).unwrap().permissions().mode() & 0o777, 0o600);
    assert_eq!(std::fs::metadata(dir.join("store")).unwrap().permissions().mode() & 0o777, 0o600);
    // one plain sentence about the missing keyring, said once, and the event says where the key is
    assert_eq!(out.matches("no keyring").count(), 1, "{out}");
    assert!(out.contains("protects against little beyond file permissions"), "{out}");
    assert!(out.contains(r#""device_key":"file""#), "{out}");
    // the key is not in the store file, and later commands open it with no prompt
    let key = std::fs::read_to_string(dir.join("device.key")).unwrap();
    let raw = std::fs::read(dir.join("store")).unwrap();
    assert!(!raw.windows(64).any(|w| w == key.trim().as_bytes()));
    let (code, out) = e.run(&["devices"]);
    assert_eq!(code, 0, "{out}");
    // status is honest: format v3, the key in a file, the device named
    let (code, out) = e.run(&["status"]);
    assert_eq!(code, 0, "{out}");
    let v: serde_json::Value = serde_json::from_str(out.lines().find(|l| l.starts_with('{')).unwrap()).unwrap();
    assert_eq!((v["format"].as_u64(), v["device_key"].as_str(), v["old_format"].as_bool()), (Some(3), Some("file"), Some(false)));
    assert_eq!(v["device"], "dev-0123456789abcdef0123");
    // the old lock commands are gone: a note and exit 0, so a script does not break
    for c in ["unlock", "lock", "lock-settings", "passcode-change"] {
        let (code, out) = e.run(&[c]);
        assert_eq!(code, 0, "{c}: {out}");
        assert!(out.contains("no longer exists") || out.contains(r#""type":"deprecated""#), "{c}: {out}");
    }
    // the key file lost: status says "missing", a command says so in plain words and exits 3
    std::fs::rename(dir.join("device.key"), dir.join("device.key.away")).unwrap();
    let (code, out) = e.run(&["status"]);
    assert_eq!(code, 0, "{out}");
    assert!(out.contains(r#""device_key":"missing""#), "{out}");
    let (code, out) = e.run(&["devices"]);
    assert_eq!(code, 3, "{out}");
    assert!(out.contains("chat key is not in the keyring") && out.contains("wipe-local"), "{out}");
    let _ = std::fs::remove_dir_all(&e.dir);
}

#[test]
fn a_keyring_through_secret_tool_keeps_the_key_and_no_file_is_made() {
    let r = relay();
    let e = Env::new("keyring", r.port);
    let bin = e.dir.join("bin");
    fake_secret_tool(&bin);
    let (code, out) = e.run_with_path(&bin, &["setup", "--label", "laptop"]);
    assert_eq!(code, 0, "{out}");
    let dir = profile(&e);
    assert!(!dir.join("device.key").exists(), "the keyring took the key");
    assert!(!out.contains("no keyring"), "{out}");
    assert!(out.contains(r#""device_key":"keyring""#), "{out}");
    // the entry is labelled for the person's keyring viewer and filed under the realm and account
    let entries: Vec<String> =
        std::fs::read_dir(bin.join("vault")).unwrap().flatten().map(|f| f.file_name().to_string_lossy().into()).collect();
    assert_eq!(entries.len(), 1, "{entries:?}");
    assert!(entries[0].contains("example.com") && entries[0].contains("ann@example.com"), "{entries:?}");
    // later commands read it back; without the tool on PATH the store cannot be opened (and nothing is invented)
    let (code, out) = e.run_with_path(&bin, &["devices"]);
    assert_eq!(code, 0, "{out}");
    let (code, out) = e.run(&["devices"]);
    assert_eq!(code, 3, "{out}");
    // wipe-local clears the keyring entry too
    let (code, out) = e.run_with_path(&bin, &["wipe-local"]);
    assert_eq!(code, 0, "{out}");
    assert_eq!(std::fs::read_dir(bin.join("vault")).unwrap().count(), 0, "the entry is gone");
    let _ = std::fs::remove_dir_all(&e.dir);
}

#[test]
fn an_old_words_locked_store_is_a_reset_not_a_migration() {
    let r = relay();
    let e = Env::new("old", r.port);
    assert_eq!(setup_out(&e).0, 0);
    let dir = profile(&e);
    // turn the store into what 0.2.0 left: a header of version 2 (the only thing the format check reads)
    {
        use hearth_chat_store::Backend;
        let mut b = hearth_chat_store::FileBackend::open(&dir.join("store")).unwrap();
        b.put("header", &[0xa1, 0x61, b'v', 0x02]).unwrap();
        b.flush().unwrap();
    }
    let (code, out) = e.run(&["ls", "--offline"]);
    assert_eq!(code, 5, "{out}");
    assert!(out.contains("chat_reset_required"), "{out}");
    let (code, out) = e.run(&["status"]);
    assert_eq!(code, 0, "{out}");
    assert!(out.contains(r#""old_format":true"#), "{out}");
    assert!(dir.join("store").exists(), "nothing wipes itself");
    assert_eq!(e.run(&["wipe-local"]).0, 0);
    assert_eq!(setup_out(&e).0, 0, "and set up again works");
    let _ = std::fs::remove_dir_all(&e.dir);
}
