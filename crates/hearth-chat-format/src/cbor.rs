//! Canonical CBOR helpers (RFC 8949 section 4.2.1, "core deterministic encoding"): map keys are text, sorted by
//! their encoded form (shorter first, then bytewise), integers and lengths in their shortest form (ciborium writes
//! those). Deterministic bytes matter where a signature or a hash covers them (device lists); everywhere else they
//! keep two clients' outputs comparable.

use ciborium::value::Value;

use crate::FormatError;

/// A map with text keys in canonical order.
pub fn map(mut entries: Vec<(&str, Value)>) -> Value {
    entries.sort_by(|a, b| (a.0.len(), a.0.as_bytes()).cmp(&(b.0.len(), b.0.as_bytes())));
    Value::Map(entries.into_iter().map(|(k, v)| (Value::Text(k.to_string()), v)).collect())
}

/// Encode a value.
pub fn to_vec(v: &Value) -> Vec<u8> {
    let mut out = Vec::new();
    ciborium::ser::into_writer(v, &mut out).expect("writing CBOR into a Vec cannot fail");
    out
}

/// Decode a value; trailing bytes are refused.
pub fn from_slice(b: &[u8]) -> Result<Value, FormatError> {
    let mut r = b;
    let v: Value = ciborium::de::from_reader(&mut r).map_err(|e| FormatError::Malformed(format!("not CBOR: {e}")))?;
    if !r.is_empty() {
        return Err(FormatError::Malformed("trailing bytes after the CBOR item".into()));
    }
    Ok(v)
}

/// A decoded map's field by its text key.
pub fn get<'a>(m: &'a Value, key: &str) -> Option<&'a Value> {
    match m {
        Value::Map(entries) => entries.iter().find(|(k, _)| matches!(k, Value::Text(t) if t == key)).map(|(_, v)| v),
        _ => None,
    }
}

pub fn get_text(m: &Value, key: &str) -> Result<String, FormatError> {
    match get(m, key) {
        Some(Value::Text(t)) => Ok(t.clone()),
        _ => Err(FormatError::Malformed(format!("`{key}` must be text"))),
    }
}

pub fn get_bytes(m: &Value, key: &str) -> Result<Vec<u8>, FormatError> {
    match get(m, key) {
        Some(Value::Bytes(b)) => Ok(b.clone()),
        _ => Err(FormatError::Malformed(format!("`{key}` must be bytes"))),
    }
}

pub fn get_uint(m: &Value, key: &str) -> Result<u64, FormatError> {
    match get(m, key) {
        Some(Value::Integer(i)) => u64::try_from(*i).map_err(|_| FormatError::Malformed(format!("`{key}` must be an unsigned integer"))),
        _ => Err(FormatError::Malformed(format!("`{key}` must be an unsigned integer"))),
    }
}

/// Is the encoding of `b` canonical (the same bytes come back after decoding and re-encoding with sorted keys)?
pub fn is_canonical(b: &[u8]) -> bool {
    match from_slice(b) {
        Ok(v) => to_vec(&sorted(v)) == b,
        Err(_) => false,
    }
}

fn sorted(v: Value) -> Value {
    match v {
        Value::Map(entries) => {
            let mut e: Vec<(Value, Value)> = entries.into_iter().map(|(k, v)| (k, sorted(v))).collect();
            e.sort_by(|a, b| {
                let ka = to_vec(&a.0);
                let kb = to_vec(&b.0);
                (ka.len(), ka).cmp(&(kb.len(), kb))
            });
            Value::Map(e)
        }
        Value::Array(a) => Value::Array(a.into_iter().map(sorted).collect()),
        other => other,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn canonical_order() {
        let v = map(vec![("type", Value::Text("text".into())), ("v", Value::Integer(1.into())), ("id", Value::Bytes(vec![1]))]);
        let b = to_vec(&v);
        // keys by length then bytes: v, id, type
        assert_eq!(
            b,
            vec![0xa3, 0x61, b'v', 0x01, 0x62, b'i', b'd', 0x41, 0x01, 0x64, b't', b'y', b'p', b'e', 0x64, b't', b'e', b'x', b't']
        );
        assert!(is_canonical(&b));
        assert!(from_slice(&[0xa0, 0x00]).is_err(), "trailing bytes refused");
    }
}
