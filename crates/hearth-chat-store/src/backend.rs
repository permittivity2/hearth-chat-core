//! Where the store's bytes live: a [`Backend`] holds opaque records by name. The store hands it only ciphertext under
//! blinded names (and the header, which holds no secret in clear), so a backend never needs to be trusted.
//!
//! - [`MemoryBackend`]: in memory (tests; the base of the others).
//! - [`FileBackend`]: one file (hearth-cli, the test client): read whole at open, written whole by [`Backend::flush`]
//!   to a temporary file (mode 0600 on Unix) and renamed over the old one.
//! - [`JournalBackend`]: the bridge for platforms whose storage is asynchronous (the browser's IndexedDB): the
//!   platform loads every record at start ([`JournalBackend::load`]), the store works in memory, and the platform
//!   takes the changes ([`JournalBackend::take_changes`]) and writes them where it keeps them. The apps' SQLite or
//!   file storage later is either this or a backend of their own.

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

use ciborium::value::Value;

use crate::StoreError;

/// A place for records. Names are short ASCII strings; values are bytes.
pub trait Backend {
    fn get(&self, name: &str) -> Result<Option<Vec<u8>>, StoreError>;
    fn put(&mut self, name: &str, value: &[u8]) -> Result<(), StoreError>;
    fn delete(&mut self, name: &str) -> Result<(), StoreError>;
    /// Every name that starts with `prefix`, in order.
    fn names(&self, prefix: &str) -> Result<Vec<String>, StoreError>;
    /// Remove every record (a wipe).
    fn clear(&mut self) -> Result<(), StoreError>;
    /// Make the changes so far durable. The store calls it after every change of its header (a failed attempt must
    /// survive a crash) and when the platform asks ([`crate::Store::flush`]).
    fn flush(&mut self) -> Result<(), StoreError> {
        Ok(())
    }
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct MemoryBackend {
    records: BTreeMap<String, Vec<u8>>,
}

impl MemoryBackend {
    pub fn new() -> Self {
        Self::default()
    }
    /// Every record (what a copy of the device's storage would hold).
    pub fn records(&self) -> &BTreeMap<String, Vec<u8>> {
        &self.records
    }
    /// All the bytes, names and values, one after another (for "nothing in clear" checks).
    pub fn raw_bytes(&self) -> Vec<u8> {
        let mut out = vec![];
        for (k, v) in &self.records {
            out.extend_from_slice(k.as_bytes());
            out.extend_from_slice(v);
        }
        out
    }
}

impl Backend for MemoryBackend {
    fn get(&self, name: &str) -> Result<Option<Vec<u8>>, StoreError> {
        Ok(self.records.get(name).cloned())
    }
    fn put(&mut self, name: &str, value: &[u8]) -> Result<(), StoreError> {
        self.records.insert(name.to_string(), value.to_vec());
        Ok(())
    }
    fn delete(&mut self, name: &str) -> Result<(), StoreError> {
        self.records.remove(name);
        Ok(())
    }
    fn names(&self, prefix: &str) -> Result<Vec<String>, StoreError> {
        Ok(self.records.range(prefix.to_string()..).take_while(|(k, _)| k.starts_with(prefix)).map(|(k, _)| k.clone()).collect())
    }
    fn clear(&mut self) -> Result<(), StoreError> {
        self.records.clear();
        Ok(())
    }
}

/// One file: a CBOR map of name -> bytes.
#[derive(Debug)]
pub struct FileBackend {
    path: PathBuf,
    mem: MemoryBackend,
    dirty: bool,
}

impl FileBackend {
    /// Open the file (an absent file is an empty store).
    pub fn open(path: &Path) -> Result<Self, StoreError> {
        let mut mem = MemoryBackend::new();
        match std::fs::read(path) {
            Ok(b) => {
                let v: Value = ciborium::de::from_reader(&b[..]).map_err(|e| StoreError::Corrupt(format!("{}: {e}", path.display())))?;
                let Value::Map(m) = v else { return Err(StoreError::Corrupt(format!("{}: not a store file", path.display()))) };
                for (k, v) in m {
                    match (k, v) {
                        (Value::Text(k), Value::Bytes(v)) => {
                            mem.records.insert(k, v);
                        }
                        _ => return Err(StoreError::Corrupt(format!("{}: a record is a name and bytes", path.display()))),
                    }
                }
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
            Err(e) => return Err(StoreError::Backend(format!("{}: {e}", path.display()))),
        }
        Ok(FileBackend { path: path.to_path_buf(), mem, dirty: false })
    }
    pub fn path(&self) -> &Path {
        &self.path
    }
}

impl Backend for FileBackend {
    fn get(&self, name: &str) -> Result<Option<Vec<u8>>, StoreError> {
        self.mem.get(name)
    }
    fn put(&mut self, name: &str, value: &[u8]) -> Result<(), StoreError> {
        self.dirty = true;
        self.mem.put(name, value)
    }
    fn delete(&mut self, name: &str) -> Result<(), StoreError> {
        self.dirty = true;
        self.mem.delete(name)
    }
    fn names(&self, prefix: &str) -> Result<Vec<String>, StoreError> {
        self.mem.names(prefix)
    }
    fn clear(&mut self) -> Result<(), StoreError> {
        self.dirty = true;
        self.mem.clear()
    }
    fn flush(&mut self) -> Result<(), StoreError> {
        if !self.dirty {
            return Ok(());
        }
        let map = Value::Map(self.mem.records.iter().map(|(k, v)| (Value::Text(k.clone()), Value::Bytes(v.clone()))).collect());
        let mut bytes = vec![];
        ciborium::ser::into_writer(&map, &mut bytes).map_err(|e| StoreError::Backend(e.to_string()))?;
        let tmp = self.path.with_extension("tmp");
        write_private(&tmp, &bytes).map_err(|e| StoreError::Backend(format!("{}: {e}", tmp.display())))?;
        std::fs::rename(&tmp, &self.path).map_err(|e| StoreError::Backend(format!("{}: {e}", self.path.display())))?;
        // the rename itself made durable too (a phone that loses power right after keeps the new file)
        #[cfg(unix)]
        if let Some(dir) = self.path.parent().filter(|d| !d.as_os_str().is_empty()) {
            if let Ok(d) = std::fs::File::open(dir) {
                let _ = d.sync_all();
            }
        }
        self.dirty = false;
        Ok(())
    }
}

fn write_private(p: &Path, data: &[u8]) -> std::io::Result<()> {
    use std::io::Write;
    let mut o = std::fs::OpenOptions::new();
    o.write(true).create(true).truncate(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        o.mode(0o600);
    }
    let mut f = o.open(p)?;
    f.write_all(data)?;
    f.sync_all()
}

/// A change for the platform to write: the record's new bytes, or `None` for a deletion.
pub type Change = (String, Option<Vec<u8>>);

/// The bridge to an asynchronous store (IndexedDB): records in memory, every change journalled for the platform.
#[derive(Debug, Default)]
pub struct JournalBackend {
    mem: MemoryBackend,
    changes: Vec<Change>,
    cleared: bool,
}

impl JournalBackend {
    pub fn new() -> Self {
        Self::default()
    }
    /// The records the platform kept (at start, before the store opens).
    pub fn load(records: impl IntoIterator<Item = (String, Vec<u8>)>) -> Self {
        let mut mem = MemoryBackend::new();
        for (k, v) in records {
            mem.records.insert(k, v);
        }
        JournalBackend { mem, changes: vec![], cleared: false }
    }
    /// The changes since the last call, in order: `(true, ..)` first when the store was wiped (the platform clears
    /// everything before writing the rest).
    pub fn take_changes(&mut self) -> (bool, Vec<Change>) {
        let c = std::mem::take(&mut self.changes);
        let cleared = std::mem::replace(&mut self.cleared, false);
        (cleared, c)
    }
    pub fn records(&self) -> &BTreeMap<String, Vec<u8>> {
        self.mem.records()
    }
}

impl Backend for JournalBackend {
    fn get(&self, name: &str) -> Result<Option<Vec<u8>>, StoreError> {
        self.mem.get(name)
    }
    fn put(&mut self, name: &str, value: &[u8]) -> Result<(), StoreError> {
        self.changes.push((name.to_string(), Some(value.to_vec())));
        self.mem.put(name, value)
    }
    fn delete(&mut self, name: &str) -> Result<(), StoreError> {
        self.changes.push((name.to_string(), None));
        self.mem.delete(name)
    }
    fn names(&self, prefix: &str) -> Result<Vec<String>, StoreError> {
        self.mem.names(prefix)
    }
    fn clear(&mut self) -> Result<(), StoreError> {
        self.changes.clear();
        self.cleared = true;
        self.mem.clear()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn memory_prefixes() {
        let mut m = MemoryBackend::new();
        m.put("r/aa/1", b"x").unwrap();
        m.put("r/aa/2", b"y").unwrap();
        m.put("r/ab/1", b"z").unwrap();
        m.put("header", b"h").unwrap();
        assert_eq!(m.names("r/aa/").unwrap(), vec!["r/aa/1", "r/aa/2"]);
        m.delete("r/aa/1").unwrap();
        assert_eq!(m.names("r/").unwrap().len(), 2);
    }

    #[test]
    fn file_round_trip_and_mode() {
        let dir = std::env::temp_dir().join(format!("hcs-backend-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let p = dir.join("store");
        let mut f = FileBackend::open(&p).unwrap();
        f.put("a", b"1").unwrap();
        f.flush().unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            assert_eq!(std::fs::metadata(&p).unwrap().permissions().mode() & 0o777, 0o600);
        }
        let g = FileBackend::open(&p).unwrap();
        assert_eq!(g.get("a").unwrap(), Some(b"1".to_vec()));
        std::fs::write(&p, b"garbage").unwrap();
        assert!(FileBackend::open(&p).is_err());
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn journal() {
        let mut j = JournalBackend::load(vec![("a".to_string(), b"1".to_vec())]);
        j.put("b", b"2").unwrap();
        j.delete("a").unwrap();
        let (cleared, c) = j.take_changes();
        assert!(!cleared);
        assert_eq!(c, vec![("b".to_string(), Some(b"2".to_vec())), ("a".to_string(), None)]);
        j.clear().unwrap();
        assert_eq!(j.take_changes(), (true, vec![]));
    }
}
