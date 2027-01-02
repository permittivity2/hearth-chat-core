# The chat store on a device, format v3 (hearth-chat 0.3.0)

This is the format of the encrypted store every Hearth Chat client keeps on a device (the terminal's file, the phone's
file, the browser's IndexedDB records). It replaces section 12 of `format-v1.md` (the store of 0.1.x / 0.2.0, locked by
the person's passcode and a device secret), which stays there for history only. Words are as in the realm's glossary
("Signing in, the Entry Code and the Vault"): **device key**, **Vault**, **four words**, **root key**.

## 1. The idea in plain words

Chat is private for every account. On each device its data is locked with a **device key**: 32 random bytes the device
keeps in its secure hardware (Android Keystore, iOS Keychain, a non-extractable WebCrypto key in the browser, the
terminal's keyring or, on a machine without one, a file of mode 0600). Nobody types anything to make it or to use it:
**holding the device key opens the store**. A copy of the store without the key (a cloud backup of the files, a copied
disk, the operator's servers) opens nothing.

There is no passcode in this path, no unlock window, no wrong-try counter, no delay, no "wipe after N tries" and no lock
state in the core. The phone app's **Entry Code** is the app's own gate and is not part of this format.

What it does **not** protect against: someone who holds both the store and the device key (root on a running device, a
forensic tool on an unlocked phone, any script of the page's origin in the browser, a backup of a home directory when the
key sits in a file beside the store) and a memory dump of a running process.

## 2. Layout

A store is a set of named byte records in a *backend* (one file written whole, an in-memory map, or a journal the browser
writes to IndexedDB):

| Name | Content |
|---|---|
| `header` | the header (section 3), CBOR, not encrypted, authenticated by the MAC in it |
| `r/<tag>/<id>` | one record each (section 5): XChaCha20-Poly1305 under the value key, the record's own name as AAD |

The file backend is `store` in the profile's directory, mode 0600, written to a temporary file, synced, renamed over the
old one, the directory synced.

## 3. The header

A CBOR map (keys sorted by length then bytes, definite lengths; nothing else is written):

```
{
  "v":     3,
  "gen":   <uint>          the generation: grows by one with every flush of changed records
  "mac":   <bytes 32>      HMAC-SHA-256 under the MAC key (section 4) over the settings bytes below
  "rdig":  <bytes 32>      the records' digest (section 5)
  "slots": [ <slot>, ... ] the wrap slots, in order
}
```

The **settings bytes** the MAC covers are the canonical CBOR map `{"v": 3, "gen": .., "rdig": .., "slots": [..]}` (same
sorting), with every slot exactly as kept. So a slot added, removed or edited by anyone without the data key is detected.

### 3.1 Wrap slots

Every slot is a CBOR map with at least `"t"` (text: its type). A reader uses the slots whose type it knows and **keeps
every other slot exactly as it read it** when it rewrites the header; unknown slots stay under the MAC.

**`device`** (written by this version; exactly one):

```
{ "t": "device", "salt": <bytes 16>, "w": <bytes> }
```

`wrap = HKDF-SHA-256(salt = salt, ikm = device_key, info = "hearth-chat-store v3 wrap device")` (32 bytes);
`w = nonce(24) || XChaCha20-Poly1305(wrap, aad = "hearth-chat-store v3 data key device", data_key)`.

**`root`** (RESERVED for the Vault, step V2b; **never written or read by 0.3.0**): the same data key wrapped by the root
key that the person's four words make:

```
{ "t": "root", "salt": <bytes 16>, "kdf": {"m": <KiB>, "t": <passes>, "p": <lanes>}, "w": <bytes> }
```

with `wrap = HKDF-SHA-256(salt, ikm = root_key, info = "hearth-chat-store v3 wrap root")` and the AAD
`"hearth-chat-store v3 data key root"`; `root_key` is Argon2id (memory at most 256 MiB, at least 19 MiB and 2 passes;
`KdfParams` in the crate) of the canonical four words under a salt of the Vault's own. Adding it is a header change
made by a device that holds the data key (it re-MACs the header): **the records and the data key do not change**, and a
0.3.0 reader that meets it opens the store through the device slot and keeps the `root` slot untouched. A device that
holds only the words (a re-installed phone) would open the store through the `root` slot once the Vault exists; the
OpenMLS finding still applies: a re-installed device joins as a **new** device.

## 4. Keys

- **data key**: 32 random bytes made when the store is created; never leaves the store in clear. Every other key is
  derived from it: `values`, `names` and `mac` = HKDF-SHA-256(salt = "hearth-chat-store v1", ikm = data key, info =
  "hearth-chat-store v1 values" | "… names" | "… mac"). They are zeroed in memory when the store is dropped or wiped.
- **device key**: supplied by the platform, 32 bytes. The store never writes it anywhere. A key of another length is
  refused (`StoreError::DeviceSecret`). `generate_device_key()` makes one from the operating system's CSPRNG.

## 5. Records and freshness

Unchanged from format v2: a record is named `r/<hex 8 bytes of HMAC(names, "ns" || ns)>/<hex 16 bytes of
HMAC(names, "key" || len(ns) || ns || key)>`, so the bytes on the device say neither what nor whose; its plaintext is the
canonical CBOR `{"k": key, "v": value}`; it is sealed with a fresh 24-byte nonce under the values key with the record's
name as AAD (a record moved under another name does not open).

`rdig` = SHA-256 over the record set in name order (`u64be(count)`, then per record `u64be(len name) || name ||
u64be(len value) || value`). At open the header's MAC and the digest are checked: a record changed, removed or put back
outside the app is `StoreError::Tampered`. A running process that reloads the file (`Store::reload`) also refuses a
generation below the one it knows. A consistent older copy of the WHOLE file, put back while no process runs, is not
detected (there is no floor kept in a secure store any more; the platform may keep one itself).

## 6. Opening, and what goes wrong

| Situation | Answer |
|---|---|
| no `header` | `Missing` |
| header is not CBOR, truncated, a slot list of the wrong shape, no `v` | `Corrupt` (a sentence, never a panic) |
| `v` = 1 or 2 (the words-locked alpha of 0.1.x / 0.2.0) | `OldFormat { version }`: **not migrated**; wipe it (`wipe_local_chat_store`) and set chat up again. The server's reset epoch 2 says the same |
| `v` greater than 3 | `Corrupt` ("newer than this app's") |
| no `device` slot opens with the key | `WrongDeviceKey`: nothing is counted, nothing is wiped, the right key still opens at once |
| header MAC or records' digest wrong after the key opened | `Tampered` |

## 7. API (hearth-chat-store 0.3.0)

```rust
pub const STORE_VERSION: u64 = 3;
pub fn generate_device_key() -> Result<DeviceKey>;
pub struct DeviceKey;   // from_bytes([u8;32]), from_slice(&[u8]) -> Result, as_bytes(); Debug prints nothing secret
impl<B: Backend> Store<B> {
    pub fn create_with_device_key(backend: B, device_key: &[u8; 32]) -> Result<Self>;   // Exists if a header is there
    pub fn open_with_device_key(backend: B, device_key: &[u8; 32]) -> Result<Self>;
    pub fn reload(&mut self, backend: B) -> Result<()>;
    pub fn slot_types(&self) -> Result<Vec<String>>;    // ["device"] today
    // put / get / delete / list / flush / generation / wipe / backend / into_backend: as before
}
pub fn create_store_with_device_key(dir: &Path, device_key: &[u8; 32]) -> Result<Store<FileBackend>>; // dir/store
pub fn open_store_with_device_key(dir: &Path, device_key: &[u8; 32]) -> Result<Store<FileBackend>>;
pub enum StoreFormat { Absent, Current, Old { version: u64 } }
pub fn store_format<B: Backend>(b: &B) -> Result<StoreFormat>;
pub fn store_format_in_dir(dir: &Path) -> Result<StoreFormat>;
pub fn holds_old_store(dir: &Path) -> Result<bool>;
pub fn wipe_local_chat_store<B: Backend>(b: &mut B) -> Result<()>;   // any format, without opening
```

FFI (`ChatStore`): `open(path)`, `format()`, `exists()`, `isOldFormat()`, `createWithDeviceKey(bytes)`,
`openWithDeviceKey(bytes)`, `closeStore()`, `erase()`, and the record calls; `generateDeviceKey()`. WASM (`ChatStore`):
`load(records)`, `format()`, `createWithDeviceKey(bytes)`, `openWithDeviceKey(bytes)`, `wipeOld()`, `erase()`,
`close()`, `takeChanges()`; `generateDeviceKey()`.

The four-word generator and normaliser, the strict rule, the recovery sheet and `KdfParams`/`stretch` are unchanged and
stay for the Vault's enrolment (V2b); no code of the device-key path calls them.
