//! The realm's API (`https://api.<bd>/api/v1/chat/...`): JSON over HTTPS with the account's bearer token.
//!
//! The token is handed in by the caller (`--token-fd N`, or a `token` line of `serve`), kept in memory only, never
//! written anywhere and never in an error: an error names the method, the path and the server's own sentence.

use std::sync::Arc;

use serde_json::Value;

pub type Res<T> = Result<T, String>;

/// What the server answered.
pub enum Answer {
    Ok(Value),
    Refused(u16, Value),
}

/// The marker an error carries when the server refused the token (401): `serve` turns it into `"code":
/// "unauthorized"` so hearth-cli refreshes the token and asks again.
pub const UNAUTHORIZED: &str = "unauthorized: the API refused the token";

/// The marker of an error that says the realm reset chat (or this client is out of date for it): a 409 with
/// `"code": "chat_reset_required"`, a `reset_epoch` greater than the one recorded with the store, or the realm having no
/// identity for an account this store thinks is set up. `main` turns it into exit code 5 and `"reason":
/// "chat_reset_required"`; the caller (hearth-cli) runs `hearth-chat wipe-local`. hearth-chat never wipes by itself.
pub const RESET_REQUIRED: &str = "chat_reset_required";
/// The sentence of the copy deck (9.5).
pub const RESET_SENTENCE: &str = "Chat has been reset. Set it up again.";

/// An error line that carries [`RESET_REQUIRED`].
pub fn is_reset(e: &str) -> bool {
    e.starts_with(RESET_REQUIRED)
}

/// The reset epoch an answer carries (absent on a realm without the reset migration: 0).
pub fn epoch_of(v: &Value) -> u64 {
    v.get("reset_epoch").and_then(|e| e.as_u64()).unwrap_or(0)
}

pub struct Api {
    /// The epoch recorded beside the local store: a greater one in any answer means the realm was reset.
    recorded: std::cell::Cell<Option<u64>>,
    base: String,
    token: zeroize::Zeroizing<String>,
    agent: ureq::Agent,
}

impl Api {
    pub fn new(base: &str, connect: Option<String>, ca: Option<&std::path::Path>) -> Res<Self> {
        let mut roots = rustls::RootCertStore::empty();
        roots.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
        if let Some(ca) = ca {
            use rustls_pki_types::pem::PemObject;
            for c in rustls_pki_types::CertificateDer::pem_file_iter(ca).map_err(|e| format!("{}: {e}", ca.display()))? {
                roots.add(c.map_err(|e| format!("{}: {e}", ca.display()))?).map_err(|e| format!("{}: {e}", ca.display()))?;
            }
        }
        // ring: pure Rust and C without a build-time cmake; TLS 1.2/1.3 to the realm's own sites only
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
        Ok(Api {
            recorded: std::cell::Cell::new(None),
            base: base.trim_end_matches('/').to_string(),
            token: zeroize::Zeroizing::new(String::new()),
            agent: b.build(),
        })
    }

    /// The epoch recorded with the store this run works on (`None`: setting up, nothing to compare).
    pub fn set_recorded_epoch(&self, e: Option<u64>) {
        self.recorded.set(e);
    }

    /// The reset rules, applied to every answer.
    fn check(&self, status: u16, v: &Value) -> Res<()> {
        if status == 409 && v.get("code").and_then(|c| c.as_str()) == Some(RESET_REQUIRED) {
            let what = v.get("error").and_then(|e| e.as_str()).unwrap_or(RESET_SENTENCE);
            return Err(format!("{RESET_REQUIRED}: {what}"));
        }
        if let Some(r) = self.recorded.get() {
            if epoch_of(v) > r {
                return Err(format!("{RESET_REQUIRED}: {RESET_SENTENCE}"));
            }
        }
        Ok(())
    }

    pub fn set_token(&mut self, t: &str) {
        self.token = zeroize::Zeroizing::new(t.trim().to_string());
    }

    pub fn call(&self, method: &str, path: &str, device: Option<&str>, body: Option<&Value>) -> Res<Answer> {
        if self.token.is_empty() {
            return Err("no API token: run this through hearth-cli (hearth-cli chat ...), or hand one in with --token-fd N".into());
        }
        let url = format!("{}{}", self.base, path);
        let mut req = self
            .agent
            .request(method, &url)
            .set("Authorization", &format!("Bearer {}", self.token.as_str()))
            .set("Accept", "application/json")
            .set("User-Agent", concat!("hearth-chat/", env!("CARGO_PKG_VERSION")));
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
            Ok(r) => {
                let (c, v) = parse(r)?;
                self.check(c, &v)?;
                Ok(Answer::Ok(v))
            }
            Err(ureq::Error::Status(401, _)) => Err(UNAUTHORIZED.into()),
            Err(ureq::Error::Status(_, r)) => {
                let (c, v) = parse(r)?;
                self.check(c, &v)?;
                Ok(Answer::Refused(c, v))
            }
            // the URL has no secret in it (the token is a header); the transport's words only
            Err(e) => Err(format!("{method} {path}: {}", transport_words(&e))),
        }
    }

    pub fn ok(&self, method: &str, path: &str, device: Option<&str>, body: Option<&Value>) -> Res<Value> {
        match self.call(method, path, device, body)? {
            Answer::Ok(v) => Ok(v),
            Answer::Refused(c, v) => {
                Err(format!("{method} {}: {c} {}", short_path(path), v.get("error").and_then(|e| e.as_str()).unwrap_or("?")))
            }
        }
    }
}

fn transport_words(e: &ureq::Error) -> String {
    match e {
        ureq::Error::Transport(t) => t.to_string(),
        other => other.to_string(),
    }
}

/// A path without its query (a cursor or an address is no secret, but an error line stays short).
fn short_path(p: &str) -> &str {
    p.split('?').next().unwrap_or(p)
}
