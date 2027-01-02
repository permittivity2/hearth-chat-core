//! Where this terminal keeps its **device key** (the 32 bytes that lock the chat store, format v3).
//!
//! 1. **The OS keyring**, through the `secret-tool` program (libsecret) when it is installed and a secret service is
//!    running: a subprocess, no library, no new crate. The key is stored as 64 hex characters under the attributes
//!    `service hearth-chat`, `realm <base domain>`, `account <address>` and the label `hearth-chat <realm> <account>`
//!    (so the keyring's own viewer shows what it is).
//! 2. **A file**, `<profile>/device.key`, mode 0600, when there is no keyring. `setup` says so once, in one sentence:
//!    a key in a file beside the store protects against little beyond file permissions (a backup of the home directory
//!    takes both).
//!
//! Which one a profile uses is found by looking: the file first (it exists only when the keyring was not usable at
//! setup), then the keyring. Nothing here is ever printed or logged.

use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::time::Duration;

use hearth_chat_store::DeviceKey;

pub type Res<T> = Result<T, String>;

/// The file of the fallback, beside the store.
pub const KEY_FILE: &str = "device.key";
/// `secret-tool` may wait for a person to unlock the keyring: give up after this.
const TOOL_TIMEOUT: Duration = Duration::from_secs(30);

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Where {
    Keyring,
    File,
}

impl Where {
    pub fn as_str(&self) -> &'static str {
        match self {
            Where::Keyring => "keyring",
            Where::File => "file",
        }
    }
}

/// The one sentence `setup` says when the key goes into a file.
pub const FILE_NOTICE: &str = "this machine has no keyring (no secret-tool, or no secret service running), so this terminal's chat key sits in a file: that protects against little beyond file permissions";

pub struct KeyStore {
    dir: PathBuf,
    realm: String,
    account: String,
    tool: Option<PathBuf>,
}

/// The `secret-tool` on PATH, if any.
pub fn find_secret_tool() -> Option<PathBuf> {
    let path = std::env::var_os("PATH")?;
    std::env::split_paths(&path).map(|d| d.join("secret-tool")).find(|p| {
        use std::os::unix::fs::PermissionsExt;
        p.is_file() && std::fs::metadata(p).map(|m| m.permissions().mode() & 0o111 != 0).unwrap_or(false)
    })
}

fn hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

fn unhex(s: &str) -> Option<[u8; 32]> {
    let s = s.trim();
    if s.len() != 64 || !s.is_ascii() {
        return None;
    }
    let mut out = [0u8; 32];
    for (i, o) in out.iter_mut().enumerate() {
        *o = u8::from_str_radix(&s[2 * i..2 * i + 2], 16).ok()?;
    }
    Some(out)
}

struct ToolOut {
    ok: bool,
    stdout: Vec<u8>,
}

impl KeyStore {
    pub fn new(dir: &Path, realm: &str, account: &str) -> Self {
        KeyStore { dir: dir.to_path_buf(), realm: realm.into(), account: account.into(), tool: find_secret_tool() }
    }
    /// With an explicit `secret-tool` (or none): for the tests.
    #[cfg(test)]
    pub fn with_tool(dir: &Path, realm: &str, account: &str, tool: Option<PathBuf>) -> Self {
        KeyStore { dir: dir.to_path_buf(), realm: realm.into(), account: account.into(), tool }
    }

    pub fn file(&self) -> PathBuf {
        self.dir.join(KEY_FILE)
    }

    fn attrs(&self) -> Vec<String> {
        ["service", "hearth-chat", "realm", &self.realm, "account", &self.account].iter().map(|s| s.to_string()).collect()
    }

    fn run_tool(&self, args: &[String], stdin: Option<&[u8]>) -> Option<ToolOut> {
        let tool = self.tool.as_ref()?;
        let mut child = Command::new(tool)
            .args(args)
            .stdin(if stdin.is_some() { Stdio::piped() } else { Stdio::null() })
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .spawn()
            .ok()?;
        let pid = child.id();
        if let (Some(data), Some(mut si)) = (stdin, child.stdin.take()) {
            let _ = si.write_all(data);
            // dropped: end of input
        }
        let (tx, rx) = std::sync::mpsc::channel();
        std::thread::spawn(move || {
            let _ = tx.send(child.wait_with_output());
        });
        match rx.recv_timeout(TOOL_TIMEOUT) {
            Ok(Ok(o)) => Some(ToolOut { ok: o.status.success(), stdout: o.stdout }),
            Ok(Err(_)) => None,
            Err(_) => {
                // SAFETY: kill(2) on the child we started
                unsafe { libc::kill(pid as libc::pid_t, libc::SIGKILL) };
                None
            }
        }
    }

    fn keyring_get(&self) -> Option<[u8; 32]> {
        let mut args = vec!["lookup".to_string()];
        args.extend(self.attrs());
        let o = self.run_tool(&args, None)?;
        if !o.ok {
            return None;
        }
        unhex(std::str::from_utf8(&o.stdout).ok()?)
    }

    fn keyring_put(&self, key: &[u8; 32]) -> bool {
        let mut args = vec!["store".to_string(), format!("--label=hearth-chat {} {}", self.realm, self.account)];
        args.extend(self.attrs());
        let h = hex(key);
        matches!(self.run_tool(&args, Some(h.as_bytes())), Some(o) if o.ok) && self.keyring_get().as_ref() == Some(key)
    }

    fn keyring_clear(&self) {
        let mut args = vec!["clear".to_string()];
        args.extend(self.attrs());
        let _ = self.run_tool(&args, None);
    }

    fn file_get(&self) -> Res<Option<[u8; 32]>> {
        let p = self.file();
        if !p.exists() {
            return Ok(None);
        }
        crate::tty::private_file(&p)?;
        let t = std::fs::read_to_string(&p).map_err(|e| format!("{}: {e}", p.display()))?;
        unhex(&t).map(Some).ok_or_else(|| format!("{} is not a device key (64 hex characters)", p.display()))
    }

    fn file_put(&self, key: &[u8; 32]) -> Res<()> {
        use std::os::unix::fs::OpenOptionsExt;
        let p = self.file();
        let mut f =
            std::fs::OpenOptions::new().write(true).create_new(true).mode(0o600).open(&p).map_err(|e| format!("{}: {e}", p.display()))?;
        f.write_all(format!("{}\n", hex(key)).as_bytes()).and_then(|_| f.sync_all()).map_err(|e| format!("{}: {e}", p.display()))
    }

    /// The device key of this profile, and where it is kept; `None` when there is none (no file, nothing in the keyring).
    pub fn fetch(&self) -> Res<Option<(DeviceKey, Where)>> {
        if let Some(k) = self.file_get()? {
            return Ok(Some((DeviceKey::from_bytes(k), Where::File)));
        }
        Ok(self.keyring_get().map(|k| (DeviceKey::from_bytes(k), Where::Keyring)))
    }

    /// Make a key and keep it: in the keyring when that works (stored and read back), else in the 0600 file. Answers
    /// where it went.
    pub fn create(&self) -> Res<(DeviceKey, Where)> {
        let key = hearth_chat_store::generate_device_key().map_err(|e| e.to_string())?;
        if self.tool.is_some() && self.keyring_put(key.as_bytes()) {
            return Ok((key, Where::Keyring));
        }
        self.file_put(key.as_bytes())?;
        Ok((key, Where::File))
    }

    /// Delete the key wherever it is (a wipe).
    pub fn forget(&self) -> Res<()> {
        match std::fs::remove_file(self.file()) {
            Ok(()) => {}
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
            Err(e) => return Err(format!("{}: {e}", self.file().display())),
        }
        self.keyring_clear();
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::PermissionsExt;

    fn tmp(name: &str) -> PathBuf {
        let d = std::env::temp_dir().join(format!("hcc-kr-{name}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        std::fs::create_dir_all(&d).unwrap();
        d
    }

    /// A `secret-tool` of shell: `store` keeps stdin in a file named after the attributes, `lookup` prints it, `clear` removes it.
    fn fake_tool(dir: &Path, broken: bool) -> PathBuf {
        let p = dir.join("secret-tool");
        let body = if broken {
            "#!/bin/sh\necho 'Cannot autolaunch D-Bus without X11 $DISPLAY' >&2\nexit 1\n".to_string()
        } else {
            format!(
                "#!/bin/sh\nD={d}/vault\nmkdir -p \"$D\"\ncmd=$1; shift\nif [ \"$cmd\" = store ]; then shift; fi\n# the attribute values, joined\nK=$(echo \"$*\" | tr ' /' '__')\ncase $cmd in\n store) cat > \"$D/$K\" ;;\n lookup) [ -f \"$D/$K\" ] && cat \"$D/$K\" || exit 1 ;;\n clear) rm -f \"$D/$K\" ;;\nesac\n",
                d = dir.display()
            )
        };
        std::fs::write(&p, body).unwrap();
        std::fs::set_permissions(&p, std::fs::Permissions::from_mode(0o755)).unwrap();
        p
    }

    #[test]
    fn a_keyring_is_used_when_secret_tool_works_and_no_file_is_made() {
        let d = tmp("ring");
        let tool = fake_tool(&d, false);
        let ks = KeyStore::with_tool(&d, "example.com", "ann@example.com", Some(tool));
        assert!(ks.fetch().unwrap().is_none());
        let (k, w) = ks.create().unwrap();
        assert_eq!(w, Where::Keyring);
        assert!(!ks.file().exists(), "no file when the keyring took it");
        let (k2, w2) = ks.fetch().unwrap().unwrap();
        assert_eq!((w2, k2.as_bytes()), (Where::Keyring, k.as_bytes()));
        // another account has its own entry
        let other = KeyStore::with_tool(&d, "example.com", "bob@example.com", ks.tool.clone());
        assert!(other.fetch().unwrap().is_none());
        ks.forget().unwrap();
        assert!(ks.fetch().unwrap().is_none());
        let _ = std::fs::remove_dir_all(&d);
    }

    #[test]
    fn no_secret_tool_means_a_0600_file() {
        let d = tmp("nofile");
        let ks = KeyStore::with_tool(&d, "example.com", "ann@example.com", None);
        let (k, w) = ks.create().unwrap();
        assert_eq!(w, Where::File);
        let mode = std::fs::metadata(ks.file()).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o600);
        let (k2, w2) = ks.fetch().unwrap().unwrap();
        assert_eq!((w2, k2.as_bytes()), (Where::File, k.as_bytes()));
        // a file that others can read is refused, not used
        std::fs::set_permissions(ks.file(), std::fs::Permissions::from_mode(0o644)).unwrap();
        assert!(ks.fetch().unwrap_err().contains("can be read by others"));
        ks.forget().unwrap();
        assert!(!ks.file().exists());
        let _ = std::fs::remove_dir_all(&d);
    }

    #[test]
    fn a_secret_tool_with_no_service_falls_back_to_the_file() {
        let d = tmp("broken");
        let tool = fake_tool(&d, true);
        let ks = KeyStore::with_tool(&d, "example.com", "ann@example.com", Some(tool));
        assert!(ks.fetch().unwrap().is_none(), "a failing lookup is 'nothing there'");
        let (_, w) = ks.create().unwrap();
        assert_eq!(w, Where::File);
        assert!(ks.file().exists());
        let _ = std::fs::remove_dir_all(&d);
    }

    #[test]
    fn a_garbled_key_file_is_an_error_not_a_new_key() {
        let d = tmp("garbled");
        let ks = KeyStore::with_tool(&d, "example.com", "ann@example.com", None);
        std::fs::write(ks.file(), "not a key\n").unwrap();
        std::fs::set_permissions(ks.file(), std::fs::Permissions::from_mode(0o600)).unwrap();
        assert!(ks.fetch().unwrap_err().contains("not a device key"));
        let _ = std::fs::remove_dir_all(&d);
    }

    #[test]
    fn hex_round_trip() {
        let k = [0xab; 32];
        assert_eq!(unhex(&hex(&k)), Some(k));
        assert_eq!(unhex("zz"), None);
        assert_eq!(unhex(&"0".repeat(63)), None);
    }
}
