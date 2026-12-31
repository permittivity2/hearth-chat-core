//! The envelope (format v1, section "The envelope"): one CBOR map per application message, padded
//! ([`crate::padding`]) and then encrypted as an MLS application message. The server sees none of it.
//!
//! ```text
//! { "v": 1, "id": bytes(16), "ts": uint (milliseconds since 1970, the sender's clock), "type": text, ...fields of the type }
//! ```
//!
//! Types of v1 and their fields:
//! - `text`      `text`
//! - `reply`     `to` (the id replied to), `text`
//! - `reaction`  `to`, `emoji` (empty: the reaction taken back)
//! - `edit`      `to`, `text` (the new text of the sender's own message)
//! - `delete`    `to` (delete for everyone: the sender's own message)
//! - `group-meta` `name` (the conversation's name as its members see it; since format v1 revision M1 -- an M0 reader
//!   shows it as "update the app to see this", which the unknown-type rule allows)
//!
//! Reserved for later stages, read as [`Body::Unknown`] by this version: `attachment`, `timer`, `receipt`,
//! `typing`, `device-list`. **The unknown-type rule**: a type this code does not know is kept and
//! shown as "update the app to see this" -- never dropped silently, never an error. Fields a known type does not
//! name are ignored (a later version may add some). A `v` above [`crate::FORMAT_VERSION`] is
//! [`FormatError::UnknownVersion`], shown the same way.

use ciborium::value::Value;

use crate::cbor;
use crate::ids::MessageId;
use crate::padding;
use crate::FormatError;

/// The longest text a message carries (64 KiB of UTF-8); longer is an attachment.
pub const MAX_TEXT: usize = 65536;
/// The longest conversation name (UTF-8 bytes).
pub const MAX_NAME: usize = 256;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Body {
    Text {
        text: String,
    },
    Reply {
        to: MessageId,
        text: String,
    },
    Reaction {
        to: MessageId,
        emoji: String,
    },
    Edit {
        to: MessageId,
        text: String,
    },
    Delete {
        to: MessageId,
    },
    /// The conversation's name (empty: no name), set by any member; the latest by the MLS order wins.
    GroupMeta {
        name: String,
    },
    /// A type this version does not know: shown as "update the app to see this".
    Unknown {
        kind: String,
    },
}

impl Body {
    pub fn kind(&self) -> &str {
        match self {
            Body::Text { .. } => "text",
            Body::Reply { .. } => "reply",
            Body::Reaction { .. } => "reaction",
            Body::Edit { .. } => "edit",
            Body::Delete { .. } => "delete",
            Body::GroupMeta { .. } => "group-meta",
            Body::Unknown { kind } => kind,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Envelope {
    pub id: MessageId,
    pub ts: u64,
    pub body: Body,
}

impl Envelope {
    pub fn text(id: MessageId, ts: u64, text: &str) -> Self {
        Envelope { id, ts, body: Body::Text { text: text.to_string() } }
    }

    /// The CBOR record, unpadded.
    pub fn to_cbor(&self) -> Result<Vec<u8>, FormatError> {
        let mut f: Vec<(&str, Value)> = vec![
            ("v", Value::Integer(crate::FORMAT_VERSION.into())),
            ("id", Value::Bytes(self.id.0.to_vec())),
            ("ts", Value::Integer(self.ts.into())),
            ("type", Value::Text(self.body.kind().to_string())),
        ];
        let check = |t: &str| if t.len() > MAX_TEXT { Err(FormatError::TooBig(t.len())) } else { Ok(()) };
        match &self.body {
            Body::Text { text } => {
                check(text)?;
                f.push(("text", Value::Text(text.clone())))
            }
            Body::Reply { to, text } | Body::Edit { to, text } => {
                check(text)?;
                f.push(("to", Value::Bytes(to.0.to_vec())));
                f.push(("text", Value::Text(text.clone())));
            }
            Body::Reaction { to, emoji } => {
                f.push(("to", Value::Bytes(to.0.to_vec())));
                f.push(("emoji", Value::Text(emoji.clone())));
            }
            Body::Delete { to } => f.push(("to", Value::Bytes(to.0.to_vec()))),
            Body::GroupMeta { name } => {
                if name.len() > MAX_NAME {
                    return Err(FormatError::TooBig(name.len()));
                }
                f.push(("name", Value::Text(name.clone())))
            }
            Body::Unknown { kind } => return Err(FormatError::Malformed(format!("cannot write a message of the unknown type {kind}"))),
        }
        Ok(cbor::to_vec(&cbor::map(f)))
    }

    /// The bytes that are encrypted: the CBOR record, padded to its bucket.
    pub fn seal(&self) -> Result<Vec<u8>, FormatError> {
        padding::pad(&self.to_cbor()?)
    }

    /// What a member reads after decrypting: unpad, then the record.
    pub fn open(padded: &[u8]) -> Result<Self, FormatError> {
        Self::from_cbor(padding::unpad(padded)?)
    }

    pub fn from_cbor(b: &[u8]) -> Result<Self, FormatError> {
        let m = cbor::from_slice(b)?;
        if !matches!(m, Value::Map(_)) {
            return Err(FormatError::Malformed("an envelope is a map".into()));
        }
        let v = cbor::get_uint(&m, "v")?;
        if v > crate::FORMAT_VERSION {
            return Err(FormatError::UnknownVersion(v));
        }
        if v == 0 {
            return Err(FormatError::Malformed("version 0 does not exist".into()));
        }
        let id = MessageId::from_slice(&cbor::get_bytes(&m, "id")?)?;
        let ts = cbor::get_uint(&m, "ts")?;
        let kind = cbor::get_text(&m, "type")?;
        let to = || -> Result<MessageId, FormatError> { MessageId::from_slice(&cbor::get_bytes(&m, "to")?) };
        let body = match kind.as_str() {
            "text" => Body::Text { text: cbor::get_text(&m, "text")? },
            "reply" => Body::Reply { to: to()?, text: cbor::get_text(&m, "text")? },
            "reaction" => Body::Reaction { to: to()?, emoji: cbor::get_text(&m, "emoji")? },
            "edit" => Body::Edit { to: to()?, text: cbor::get_text(&m, "text")? },
            "delete" => Body::Delete { to: to()? },
            "group-meta" => {
                let name = cbor::get_text(&m, "name")?;
                if name.len() > MAX_NAME {
                    return Err(FormatError::TooBig(name.len()));
                }
                Body::GroupMeta { name }
            }
            _ => Body::Unknown { kind },
        };
        Ok(Envelope { id, ts, body })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn id(n: u8) -> MessageId {
        MessageId::from_random([n; 16])
    }

    #[test]
    fn round_trips() {
        for body in [
            Body::Text { text: "hello".into() },
            Body::Reply { to: id(1), text: "yes".into() },
            Body::Reaction { to: id(2), emoji: "\u{1f44d}".into() },
            Body::Reaction { to: id(2), emoji: "".into() },
            Body::Edit { to: id(3), text: "fixed".into() },
            Body::Delete { to: id(4) },
            Body::GroupMeta { name: "Lunch crew".into() },
            Body::GroupMeta { name: "".into() },
        ] {
            let e = Envelope { id: id(9), ts: 1_767_000_000_000, body };
            let sealed = e.seal().unwrap();
            assert!(padding::BUCKETS.contains(&sealed.len()));
            assert_eq!(Envelope::open(&sealed).unwrap(), e);
            assert!(cbor::is_canonical(&e.to_cbor().unwrap()), "deterministic bytes");
        }
    }

    #[test]
    fn unknown_type_is_kept_not_an_error() {
        let rec = cbor::map(vec![
            ("v", Value::Integer(1.into())),
            ("id", Value::Bytes(vec![7; 16])),
            ("ts", Value::Integer(5.into())),
            ("type", Value::Text("poll".into())),
            ("question", Value::Text("lunch?".into())),
        ]);
        let e = Envelope::from_cbor(&cbor::to_vec(&rec)).unwrap();
        assert_eq!(e.body, Body::Unknown { kind: "poll".into() });
    }

    #[test]
    fn extra_fields_ignored_newer_version_refused() {
        let rec = cbor::map(vec![
            ("v", Value::Integer(1.into())),
            ("id", Value::Bytes(vec![7; 16])),
            ("ts", Value::Integer(5.into())),
            ("type", Value::Text("text".into())),
            ("text", Value::Text("hi".into())),
            ("future", Value::Bool(true)),
        ]);
        assert_eq!(Envelope::from_cbor(&cbor::to_vec(&rec)).unwrap().body, Body::Text { text: "hi".into() });
        let v2 = cbor::map(vec![
            ("v", Value::Integer(2.into())),
            ("id", Value::Bytes(vec![7; 16])),
            ("ts", Value::Integer(5.into())),
            ("type", Value::Text("text".into())),
        ]);
        assert_eq!(Envelope::from_cbor(&cbor::to_vec(&v2)), Err(FormatError::UnknownVersion(2)));
    }

    #[test]
    fn malformed() {
        assert!(Envelope::from_cbor(&[0x01]).is_err(), "not a map");
        let no_text = cbor::map(vec![
            ("v", Value::Integer(1.into())),
            ("id", Value::Bytes(vec![7; 16])),
            ("ts", Value::Integer(5.into())),
            ("type", Value::Text("text".into())),
        ]);
        assert!(Envelope::from_cbor(&cbor::to_vec(&no_text)).is_err());
        let short_id = cbor::map(vec![
            ("v", Value::Integer(1.into())),
            ("id", Value::Bytes(vec![7; 3])),
            ("ts", Value::Integer(5.into())),
            ("type", Value::Text("delete".into())),
        ]);
        assert!(Envelope::from_cbor(&cbor::to_vec(&short_id)).is_err());
        let too_long = Envelope::text(id(1), 1, &"x".repeat(MAX_TEXT + 1));
        assert!(matches!(too_long.seal(), Err(FormatError::TooBig(_))));
        let long_name = Envelope { id: id(1), ts: 1, body: Body::GroupMeta { name: "n".repeat(MAX_NAME + 1) } };
        assert!(matches!(long_name.seal(), Err(FormatError::TooBig(_))));
    }
}
