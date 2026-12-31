//! A small full-text index kept in the store itself (plan 2.12: chat search is on the device only), so the words of
//! a message are as encrypted as the message: each word's postings are one record of the namespace `fts`, under the
//! word's blinded name. Words: runs of letters and digits, lowercased, two characters or more.

use std::collections::BTreeSet;

use ciborium::value::Value;

use crate::{Backend, Result, Store, StoreError};

const NS: &str = "fts";

/// The words of a text, as the index keeps them.
pub fn words(text: &str) -> BTreeSet<String> {
    text.split(|c: char| !c.is_alphanumeric()).filter(|w| w.chars().count() >= 2).map(|w| w.to_lowercase()).collect()
}

fn read_ids<B: Backend>(s: &Store<B>, word: &str) -> Result<BTreeSet<Vec<u8>>> {
    let Some(b) = s.get(NS, word.as_bytes())? else { return Ok(BTreeSet::new()) };
    let v: Value = ciborium::de::from_reader(&b[..]).map_err(|e| StoreError::Corrupt(e.to_string()))?;
    let Value::Array(a) = v else { return Err(StoreError::Corrupt("postings".into())) };
    Ok(a.into_iter().filter_map(|x| if let Value::Bytes(b) = x { Some(b) } else { None }).collect())
}

fn write_ids<B: Backend>(s: &mut Store<B>, word: &str, ids: &BTreeSet<Vec<u8>>) -> Result<()> {
    if ids.is_empty() {
        return s.delete(NS, word.as_bytes());
    }
    let mut out = vec![];
    ciborium::ser::into_writer(&Value::Array(ids.iter().map(|i| Value::Bytes(i.clone())).collect()), &mut out)
        .map_err(|e| StoreError::Corrupt(e.to_string()))?;
    s.put(NS, word.as_bytes(), &out)
}

/// Index a document (a message id) under the words of its text.
pub fn index<B: Backend>(s: &mut Store<B>, doc: &[u8], text: &str) -> Result<()> {
    for w in words(text) {
        let mut ids = read_ids(s, &w)?;
        if ids.insert(doc.to_vec()) {
            write_ids(s, &w, &ids)?;
        }
    }
    Ok(())
}

/// Take a document out (an edit or a delete: unindex the old text, index the new).
pub fn unindex<B: Backend>(s: &mut Store<B>, doc: &[u8], text: &str) -> Result<()> {
    for w in words(text) {
        let mut ids = read_ids(s, &w)?;
        if ids.remove(doc) {
            write_ids(s, &w, &ids)?;
        }
    }
    Ok(())
}

/// The documents holding every word of the query.
pub fn search<B: Backend>(s: &Store<B>, query: &str) -> Result<Vec<Vec<u8>>> {
    let mut out: Option<BTreeSet<Vec<u8>>> = None;
    for w in words(query) {
        let ids = read_ids(s, &w)?;
        out = Some(match out {
            None => ids,
            Some(o) => o.intersection(&ids).cloned().collect(),
        });
    }
    Ok(out.unwrap_or_default().into_iter().collect())
}
