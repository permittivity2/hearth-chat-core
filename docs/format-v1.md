# Hearth Chat format, version 1

Status: **v1, revision M1** (2026-12-30; revision M0 of 2026-12-29). The reference code is `hearth-chat-format` (the
bytes), `hearth-chat-core` (the MLS use and the checks) and `hearth-chat-store` (the store on the device). A change that
an older client could misread is a new version, never an edit of this one; revision M1 only adds (section 13 says what
and why an M0 client is not misled).

Words: **realm** = one Hearth installation (its base domain names it); **device** = one phone, browser or terminal of an
account; **conversation** = one MLS group; **the server** = the realm's `chat` feature, which only stores and forwards.
"MUST", "MUST NOT" and "SHOULD" mean what RFC 2119 says.

## 1. What the server sees, and what it never sees

Everything in sections 4-6 and 8-9 travels **inside** MLS encryption or is public by design (a key package, a signed
device list). The server sees: device ids, which devices are in which conversation, the conversation's epoch, who posted
each item and when, the size bucket of each item, and the membership change a commit's poster declares (section 7). It
never sees a message's text, a conversation's name, a reaction, a reply, a receipt, a file name, or any private key.

## 2. The MLS profile

| | |
|---|---|
| Protocol | MLS 1.0, RFC 9420 |
| Library | OpenMLS 0.10.0 (exact), `openmls_rust_crypto` 0.7.0 provider: the same pure-Rust code on every platform |
| Cipher suite | `MLS_128_DHKEMX25519_AES128GCM_SHA256_Ed25519` (0x0001), the only one in v1 |
| Wire format policy | pure ciphertext: commits, proposals and application messages are all `PrivateMessage` |
| Welcome | carries the ratchet tree (the `ratchet_tree` extension): the server never stores a tree |
| Past epochs | a member keeps the keys of 5 past epochs, so a message made just before a commit still reads (the server accepts messages up to `features.chat.epoch_lag`, 5, epochs back) |
| MLS padding | 0: the plaintext is padded by this format (section 5) before MLS sees it |

A conversation's **group id** is 16 random bytes chosen by the creating device. In the API it is written base64url
without padding (22 characters), in paths too.

## 3. Credentials

Every device's MLS leaf carries a `BasicCredential` whose identity is the UTF-8 text

```
hc1:<address>/<device_id>
```

- `<address>` is the account's address, lowercase (`ann@example.com`); no `/`, no spaces.
- `<device_id>` is the id the realm gave the device when it registered (`chat-device-add`): 16 to 64 characters of
  base64url (the realm makes 22).
- A client MUST refuse a credential that does not parse, whose address is not lowercase, or (section 4) that names
  another address or device than the directory said.
- The sender of a message is read from the MLS credential of the leaf that signed it, **never** from anything the server
  says (`sender_device` in a change item is routing only).

**Revision M1:** every device's signature key is also listed in its account's signed device list (section 8), and a
client MUST check every member device against that list (section 8.4).

## 4. The key package directory

A device uploads key packages ahead of time (`chat-keypackages-upload`): each is an MLS `KeyPackage`, TLS-serialised,
base64 in the JSON body, about 280 bytes; up to 100 a call plus one **last resort** (a key package with the MLS
last-resort extension), which the server hands out again whenever the others are used up. A device SHOULD keep 20 or
more in the directory (`chat-keypackages-count`).

`chat-keypackages-claim` answers one **directory entry** per device of each address asked for:

```json
{"address": "ann@example.com", "device_id": "Kd9fH2sLq0Pz6Vb3Nm8Xa1", "key_package": "<base64>", "last_resort": false}
```

Before using a key package a client MUST check, and refuse the entry otherwise:
1. it deserialises as exactly one `KeyPackage`;
2. its signature verifies and its protocol version is MLS 1.0 (OpenMLS `KeyPackageIn::validate`);
3. its cipher suite is the one of section 2;
4. its credential (section 3) names exactly `address` and `device_id` of the entry;
5. **(revision M1)** the account's signed device list (section 8) names `device_id` with the key package's signature key
   (the leaf node's `signature_key`). A client that has no list for the address fetches it (`chat-identity`) first.
   - A device the list names with **another key** is refused, and so is the whole change: a swapped key is an attack.
   - A device the list **does not name** is **skipped** (2026-12-31): it is never added, and the change goes ahead
     with the account's listed devices. Such a device is stale (left over from before the person set chat up again,
     section 8.5) or not approved yet -- or a device the relay made up, which is then simply never added. The reference
     core reports the skipped ids (`skipped`; `skipped_devices` in the WASM and mobile answers; informative, never
     posted as a member).
   - An account (other than the client's own) left with **no listed device** in the claim makes the change fail with
     "<address> has no current chat device ... (they must set chat up again)".

`chat-keypackages-claim` also answers `refused` (revision M1): addresses whose chat settings do not let the caller
start a conversation (`docs/relay-contract-m1.md`).

## 5. Padding

Before encryption the envelope's bytes are padded to a size bucket: **256 B, 1 KiB, 4 KiB, 16 KiB, then whole multiples
of 16 KiB**, up to 1 MiB (bigger things are attachments). The padding is ISO/IEC 7816-4: one `0x80` byte, then `0x00`
bytes up to the bucket. A plaintext of exactly a bucket's size goes to the next bucket. A reader MUST refuse a padded
buffer whose length is not a bucket, or whose last non-zero byte is not `0x80`.

## 6. The envelope

One CBOR map per application message, **canonical** (RFC 8949 section 4.2.1: text keys sorted shorter first, then
bytewise; shortest integer and length forms):

| Key | Type | |
|---|---|---|
| `v` | uint | 1 |
| `id` | bytes(16) | the message id (section 6.2) |
| `ts` | uint | milliseconds since 1970 by the sender's clock |
| `type` | text | the kind, below |
| ... | | the kind's fields |

### 6.1 Types of v1

| `type` | Fields | Meaning |
|---|---|---|
| `text` | `text` (text, at most 64 KiB) | a message |
| `reply` | `to` (bytes 16), `text` | a reply to message `to` |
| `reaction` | `to`, `emoji` (text; empty = taken back) | a reaction |
| `edit` | `to`, `text` | the sender's new text of its own message `to` |
| `delete` | `to` | delete for everyone: the sender's own message `to` |
| `group-meta` | `name` (text, at most 256 bytes; empty: no name) | **revision M1**: the conversation's name, set by any member; the last one in the conversation's order wins |

Reserved for later stages: `attachment` (M3: id, key, sha256, size, type, name, thumbnail), `timer`, `receipt`,
`typing`, a picture in `group-meta`, `device-list` (the notice "Ann added a device").

`reply`, `reaction`, `edit` and `delete` are defined since revision M0 and the core reads and writes them; the apps'
handling of them (showing a reaction under its message, an edit in place) is stage M4's.

**The unknown-type rule.** A reader that meets a `type` it does not know MUST keep the message and show it as "update
the app to see this"; never drop it silently, never treat it as an error. Fields a known type does not name MUST be
ignored (a later version may add some). A `v` above the reader's version is shown the same way.

### 6.2 Message ids and client ids

A message id is 16 random bytes made into a UUIDv4 (version nibble 4, variant `10`), written as lowercase 8-4-4-4-12 hex
(`9f1c2a7e-3b4d-4e5f-8a6b-7c8d9e0f1a2b`). It exists only inside the encryption; `reply`, `reaction`, `edit` and
`delete` name messages by it.

The server's idempotency key `client_id` (sent beside the ciphertext to `chat-send`) is a **separate** random value (12
bytes as base64url in the reference client), so nothing the server sees links to an id the members see. The same
`client_id` from the same device again answers the first post's number and stores nothing.

## 7. Commits and the membership claim

A device changes a conversation with a commit (add devices, remove devices, refresh its own keys). With the commit it
posts, in clear for the server, `added_devices` and `removed_devices` (device ids) and one Welcome per added device.

- The server accepts a commit only at the conversation's current epoch; the first one wins, every other one made at
  that epoch gets 409 with the epoch now. The losing client drops its pending commit, fetches and applies what it missed,
  makes its change again and retries.
- **Every receiving client MUST compare the server's `added_devices` / `removed_devices` of a commit with the adds and
  removes inside the commit itself**, and MUST refuse (not merge) a commit where they differ, and show the conversation
  as tampered with. A lying server can delay or drop; it cannot add a member unnoticed.
- The claim is **read from the commit itself** by the committer (the adds and removes of its staged commit, proposals
  it covers included), so an honest client's claim always matches what members check.
- A device never removes itself by commit. **Leaving (revision M1)** is by proposal: the leaving device posts MLS Remove
  proposals (`chat-proposal`) for itself and for its own account's other devices in the conversation, one proposal
  each, made at the current epoch. Any other member that sees them commits them (`chat-commit`, the removed devices in
  `removed_devices`); if the conversation moves on first, the proposals are void (the server refuses a proposal of an
  old epoch with 409) and the leaver proposes again. Only removals are proposed in format v1: a proposal of another
  kind is ignored, not kept.
- A removed device receives the commit that removed it (so it learns it), and nothing after it.
- **Added back (revision M1, 2026-12-31):** a device that was removed from (or left) a conversation keeps its old
  state until it forgets it. A later Welcome into the **same group id** replaces that state when the Welcome's epoch is
  later than the device's state -- also when that state still looks **active**: a device removed and added back while
  it was away receives only the new Welcome, never the removal. A Welcome whose epoch is not later is a replay and is
  refused. Only a Welcome that opens with one of this device's own key packages (HPKE) and whose group info verifies
  can replace anything; a relay cannot make one, and a damaged one changes nothing (below).
- **A failed join changes nothing:** OpenMLS deletes the key package it used before a join can still fail (a refused
  Welcome, a replaced state, too many people). The reference core puts the device's storage back as it was on any
  failed join, so the key package stays usable and a correct Welcome (for example the same one, after the removal it
  was reordered before) still joins.
- **Size (revision M1):** a conversation holds at most **50 accounts** (every device of each is a member). A client
  MUST NOT make a conversation or a commit that exceeds it, and MUST refuse (not merge) another member's commit that
  does.

### 7.1 Message requests (revision M1)

A device that joins a conversation from a Welcome decides whether it is a **message request** (shown in Requests until
the person accepts, never in the list): yes when the server's Welcome item says `request: true` (the person's
settings), or when the inviting account -- the Welcome's signer, read from the Welcome, not from the server -- shares
no accepted conversation with this device's account. The account's own other devices are never a request. Accepting
is local to the device.

## 8. Device lists (the account identity key)

Each account has an **identity key** (Ed25519) made on its first device and never sent to the server. It signs the list
of the account's devices:

```
list   = canonical CBOR { "v": 1, "address": text, "version": uint, "ts": uint,
                          "devices": [ { "id": text, "key": bytes, "kind": text, "label": text } ... sorted by id ] }
signed = canonical CBOR { "list": bytes(list), "key": bytes(identity public key, 32), "sig": bytes(64) }
sig    = Ed25519( identity private key, "hearth-chat device-list v1" || 0x00 || list )
```

`key` of a device is its MLS signature public key. `version` grows by one with every change. A reader MUST refuse a list
whose bytes are not canonical, whose signature does not verify, whose address is not the account's, or -- when it knows
the account's identity key already (it verified it before, or by safety number) -- that is signed by another key. The
signed list is stored with `chat-identity-set` and fetched with `chat-identity` (revision M1; shapes in
`docs/relay-contract-m1.md`).

### 8.1 Who signs (revision M1)

The identity key is made on the account's **first** device and stays on the devices that hold it. A further device
registers (`chat-device-add`), shows its device id and MLS signature key, and a device holding the identity key
**approves** it: the next version of the list names it, is published, and that device adds the new one to each of the
account's conversations (a commit per conversation). Taking a device off the list (lost, sold) is the same in
reverse; every member then sees it unlisted and commits its removal. (Moving the identity key itself to a new device,
by QR, is stage M3.)

### 8.2 What a reader keeps

Per account: the identity key, the newest verified list (its signed bytes), whether the person verified the safety
number for that key, and whether the key changed since the device first met the account. The first list seen is
trusted on first use.

### 8.3 Freshness: stale, forked, forged, changed (revision M1)

A reader that knows a list for the account MUST refuse a new one that:
- has a **lower `version`** (stale: a server replaying an old list to bring back a removed device);
- has the **same `version` but other bytes** (a fork);
- is dated more than **24 hours in the future** (`ts`, by the reader's clock).

A list signed by **another identity key** than the known one is an **identity change**: nothing changes until the
person accepts it (the apps show "Ann's safety number changed"); accepting replaces the list whatever its version,
drops the verified mark and shows the change. A server can therefore neither forge a list (it has no identity key),
nor roll one back, nor fork one, without every client that knew the account noticing.

### 8.4 Checking members (revision M1)

A client checks every member of a conversation against its account's list -- the leaf's device id **and** MLS
signature key -- when it starts or changes a conversation (section 4 rule 5), when it joins one, and when a commit adds
someone. A member whose account's list is unknown, or does not name it, or names it with another key, makes the
client fetch that account's list again (its copy may be older than the account's newest); what is still unlisted
after the fetch is a ghost device: the client warns and removes it by commit.

### 8.5 Setting chat up again (revision M1, 2026-12-31)

A person who sets chat up again on an account -- a reinstall, chat forgotten on a phone, a cleared browser -- with no
device left that holds the identity key makes a **new identity** (a new key and a list of version 1 naming the new
device). The relay still holds the account's old devices and hands out their key packages until they are removed. The
new device, right after setting up:
1. registers (`chat-device-add`), makes its identity and publishes it (`chat-identity-set`);
2. asks the relay for the account's devices (`chat-devices`);
3. passes their ids to `Device::stale_own_devices` (WASM `stale_own_devices(devices_json)`, mobile
   `staleOwnDevices`): the ones not on the new list, never itself. The WASM and mobile calls take the relay's answer
   as it comes (`{"devices": [...]}`; `{"items": [...]}` or a plain list of ids too) and leave out devices revoked
   already (`revoked_at` set) -- core 0.1.1;
4. removes each (`chat-device-remove`, DELETE `/chat/devices/{id}`).
Until step 4 (or when it fails), other clients skip those devices (section 4 rule 5), so chats with the person work.
People who knew the old identity see "<address>'s safety number changed" and accept it (section 8.3). In existing
conversations the old devices are **stale members**: left out of the conversation's member view
(`Device::listed_members`; `members` in the WASM conversation answer, with `all_members` and `stale_devices` beside
it), and any member removes them by commit (`Device::remove_stale`). A Welcome or commit that names stale devices is
not refused for that; they are simply not shown as members.

The terminal client `hearth-chat` (0.1.1) runs steps 1-4 in `setup` (without `--join`), prints a `skipped` line per
account whose devices a new chat or an add left out, refuses a person with no listed device ("<address> has not set
chat up again on any current device", exit 4), shows stale members apart in `members` (`stale-device` lines) and
`ls` (`stale_devices`), and takes them out with `remove-stale C`.

## 9. Safety numbers

Two people compare 60 digits to know nobody sits between them. Each person's half is 30 digits from their identity key
and address (Signal's numeric fingerprint, version 0):

```
h0   = SHA-512( 0x00 0x00 || identity_key || lowercase(address) )
hi   = SHA-512( h(i-1) || identity_key )             for i = 1 .. 5200
half = the first 30 bytes of h5200 as six 5-byte big-endian numbers, each mod 100000, written as 5 digits
```

The number is the two halves in ascending order (so both sides show the same), shown as twelve groups of five.

**The QR code (revision M1)** carries the text `hcsn1:` followed by the 60 digits. The scanning side computes its own
number and compares the whole of it; anything else is "not verified". One verification covers every device of the
person, because their devices are vouched for by the identity key the number is made from (section 8).

Vectors (checked by the Rust tests and by this independent Python):

| identity key | address | half |
|---|---|---|
| 32 bytes `0x01` | `ann@example.com` | `286313899227364622741462312772` |
| 32 bytes `0x02` | `bob@example.com` | `824570400841722835555454534536` |

```python
import hashlib
def half(key, addr):
    d = hashlib.sha512(b'\x00\x00' + key + addr.lower().encode()).digest()
    for _ in range(5200): d = hashlib.sha512(d + key).digest()
    return ''.join('%05d' % (int.from_bytes(d[i*5:i*5+5], 'big') % 100000) for i in range(6))
```

## 10. On the wire (the realm's API)

The abilities are hearthd's (`docs/chat.md`, `docs/api.md` in the hearth repo); the conventions they share:
- JSON bodies; ciphertext, key packages and Welcomes as **standard base64 with padding**; conversation ids as
  base64url without padding.
- Every call that acts as a device carries `X-Hearth-Device: <device_id>`.
- `chat-changes` / `chat-wait` answer `{"items": [...], "cursor": "...", "more": bool}`; an item is
  `{seq, kind: welcome|commit|proposal|app, group_id, body, created_at}` plus, for commits, proposals and messages,
  `sender_device` and `epoch`, for commits `added_devices`, `removed_devices`, and for Welcomes `request` (revision M1:
  `proposal` and `request`). The **cursor is opaque**: a client sends back what it got. A device never receives its own
  posts. After processing a page the device acks its cursor (`chat-ack`).
- Revision M1 adds `chat-identity`, `chat-identity-set`, `chat-proposal`, `chat-lookup`, `chat-settings`,
  `chat-settings-set` and the claim's `refused`: `docs/relay-contract-m1.md`.

## 11. A device's saved state (informative)

The reference core saves a device as one CBOR record (`Device::save`): its credential identity, its signature public
key, its conversations' ids and OpenMLS's storage entries, private keys included, and (revision M1, optional fields an
M0 state lacks) `info` (per conversation: name, request flag, inviter), `trust` (section 8.2) and `account` (the
identity key and list, on a device that holds it). The "verified" mark of each account (section 8.2) lives in
`trust`, so it is saved with the device and needs no store of its own. A platform MUST keep it in the encrypted store of section 12 and
MUST NOT send it to the server.

## 12. The store on the device (revision M1)

Gardner's requirement of 2026-12-30: everything a client keeps -- messages, conversation state, keys, the search index,
caches -- is encrypted **by the app itself**, in addition to whatever the device's system does. The reference is
`hearth-chat-store`; any implementation MUST produce stores it can open.

### 12.1 Keys

- **Data key**: 32 random bytes, made once per store. Every value is encrypted under keys derived from it with
  HKDF-SHA-256 (salt `hearth-chat-store v1`): info `hearth-chat-store v1 values` (the value key), `... names` (the
  name key), `... mac` (the settings MAC key).
- **Wrapping**: `s = Argon2id(passcode bytes, salt16, m, t, p, 32)` (version 0x13);
  `c = SHA-256("hearth-chat-store v1 challenge" || s)`; `d = DeviceSecret(c)` (32 bytes: the platform's keyed function
  of a device-bound secret -- an HMAC-SHA-256 key in the Android Keystore or the iOS Keychain/Secure Enclave, a
  **non-extractable** WebCrypto HMAC key in the browser, HMAC-SHA-256 keyed by a 0600 file of 32 random bytes for
  hearth-cli, with `hearth-chat-store v1 device` prepended to the challenge in that file form);
  `wrap = HKDF-SHA-256(salt = salt16, ikm = s || d, info = "hearth-chat-store v1 wrap")`;
  the header keeps `XChaCha20-Poly1305(wrap, nonce24, data key, aad = "hearth-chat-store v1 data key " || kind)`.
- **Argon2id parameters**: default m = 65536 KiB, t = 3, p = 1; minimum (refused below, on creation and on opening)
  m = 19456 KiB, t = 2, p = 1; maximum m = 1 GiB, t = 16, p = 8. Kept in the header, so a store keeps working when the
  defaults move.

### 12.2 Records

A value under namespace `ns` and key `k` is stored under the name
`r/` + hex(first 8 bytes of HMAC(name key, "ns" || ns)) + `/` + hex(first 16 bytes of HMAC(name key, "key" ||
u64be(len ns) || ns || k)), as `nonce24 || XChaCha20-Poly1305(value key, nonce24, CBOR {"k": k, "v": value},
aad = the name)`. Names reveal neither the namespace nor the key; the AAD keeps a record from being moved under
another name. The search index is records of namespace `fts` (a word -> its documents), as encrypted as the rest.

### 12.3 The header

The record `header`, CBOR, not encrypted (it holds no secret in clear): `v` (1), `kind` (pin | passphrase | animals:
which entry screen to show), `m`, `t`, `p`, `salt`, `wrapped`, `window` (every-open | daily | weekly), `wipe` (0 = off,
else at least 5), `failed`, `last_failed` (ms), `mac`, and an optional `session`. `mac` = HMAC(MAC key, canonical CBOR
of v, kind, m, t, p, salt, wrapped, window, wipe), checked after every unlock: settings changed outside the store are
refused.

### 12.4 The lock

- **Unlock** with the passcode and the device secret. **Lock** overwrites the data key and its derived keys with zeros
  in memory.
- **Wrong passcodes** count in the header (`failed`, `last_failed`). The first four are free; then each next attempt
  waits 30 s, 1 min, 5 min, 15 min, 1 h, then 3 h; an attempt during the wait is refused without trying. The right
  passcode resets the count. **Wipe after N** (off by default, N >= 5) erases every record and the header at the Nth.
- **The unlock window** (every open | once a day | once a week): after an unlock with a window other than every open,
  the header keeps `session` = {`boot`, `at`, `until` = at + 24 h or 7 days, `salt`, `wrapped`}, where `wrapped` is the
  data key under `HKDF-SHA-256(salt, DeviceSecret(SHA-256("hearth-chat-store v1 session" || salt || u64be(len boot) ||
  boot)), "hearth-chat-store v1 session " || boot)` with aad `"hearth-chat-store v1 session" || u64be(len boot) || boot
  || u64be(at) || u64be(until)`. A **resume** without the passcode is allowed only when the platform's current boot
  session id equals `boot` and the time is within [at - 1 min, until]; otherwise the session is deleted and the passcode is
  required. **The first open after a restart of the device always asks for the passcode** (the boot id is inside the
  key derivation, not only compared). The platform's boot session id: Linux `/proc/sys/kernel/random/boot_id`, Android
  `Settings.Global.BOOT_COUNT`, iOS the kernel boot time, the browser an id in the leading tab's `sessionStorage`.

- **Changing the passcode** keeps the data key (nothing is re-encrypted): the old passcode unlocks, then a new salt
  and the new passcode wrap the same data key; the cached unlock goes. The browser does it in three calls around its
  two WebCrypto signatures (`begin_change_passcode`, `continue_change_passcode`, `finish_change_passcode`).
- **Lock hard** = lock and delete the cached unlock: the next open, a reload in the same boot session included, needs
  the passcode. A change of the window (`set_policy`) also drops the cached unlock.

### 12.5 Passcodes

The canonical bytes carry the kind: `hc-pin-v1:` + digits (at least 6), `hc-pass-v1:` + the text as given (at least 12
characters; the platform passes Unicode NFC), `hc-animals-v1:` + the picked names joined by `,` (7 to 10 picks, in
order, no repeats; the browser asks for at least 9). The 24 animals, in their fixed order (an animal id is the index):
dog, cat, gerbil, hamster, monkey, elephant, giraffe, penguin, badger, lion, water-buffalo, snake, butterfly, ant,
grasshopper, scorpion, raccoon, marmot, turkey, black-bear, camel-spider, octopus, owl, frog. Never reordered or
renamed: a passcode made from them is a key. 7 picks are 24!/17! = 1,744,364,160 orders (30.7 bits), 10 picks
7,117,005,772,800 (42.7 bits).

## 13. Compatibility of revision M1 with M0

Revision M1 only adds; nothing an M0 client wrote changes meaning:
- `group-meta` is a type an M0 reader does not know: by the unknown-type rule it shows "update the app to see this";
  it never fails or drops it.
- A `proposal` item in `chat-changes` and the `request` field of a Welcome item are new: an M0 reader fails on the
  first and ignores the second, so **M0 clients cannot stay in conversations where someone leaves**; there are no M0
  clients outside the sandboxes (M0 was never released to a realm's people).
- The device-list checks (sections 4.5, 8.3, 8.4) make an M1 client refuse members an M0 client would have accepted:
  M0 accounts must publish an identity (`chat-identity-set`) before M1 clients will talk to them.
- A saved device state of M0 restores in M1 (the new fields are optional); M1 states are not for M0 code.
- The encrypted store (section 12) is new: M0's test client kept its state in clear files; M1's keeps it in the store.
