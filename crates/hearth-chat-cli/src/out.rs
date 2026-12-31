//! What hearth-chat prints: one line per event. With `--json` (and always under `serve`) each line is one JSON object
//! with a `type` (JSON lines, for hearth-cli and scripts); without it, a sentence for a person.
//!
//! Message text goes to standard output only, as the answer to the person's own command. Standard error carries
//! sentences about the program (a wrong passcode, a refused call) and never a message's text or a conversation's
//! name: the errors are built from ids, counts and the server's own words.

use std::io::Write;

use serde_json::{json, Value};

pub struct Out {
    pub json: bool,
    /// The request id under `serve`: every line of an answer carries it.
    pub id: Option<Value>,
    /// Set while a command syncs before showing its own view: nothing is printed.
    pub quiet: std::cell::Cell<bool>,
}

impl Out {
    pub fn new(json: bool) -> Self {
        Out { json, id: None, quiet: std::cell::Cell::new(false) }
    }

    /// One event: `v` must hold `"type"`; `human` is the line a person reads (none: nothing printed without --json).
    pub fn emit(&self, mut v: Value, human: Option<String>) {
        if self.quiet.get() {
            return;
        }
        let stdout = std::io::stdout();
        let mut o = stdout.lock();
        if self.json {
            if let (Some(id), Some(m)) = (&self.id, v.as_object_mut()) {
                m.insert("id".into(), id.clone());
            }
            let _ = writeln!(o, "{v}");
        } else if let Some(h) = human {
            let _ = writeln!(o, "{h}");
        }
        let _ = o.flush();
    }

    /// A sentence about the program for a person (standard error), or a `note` event under --json.
    pub fn note(&self, text: &str) {
        if self.json {
            self.emit(json!({"type": "note", "note": text}), None);
        } else {
            eprintln!("hearth-chat: {text}");
        }
    }
}
