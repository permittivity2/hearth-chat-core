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

**Lifetime (0.1.2):** a key package carries an MLS lifetime; the reference core gives the ones it makes **six months**
(`DEFAULT_KEY_PACKAGE_LIFETIME_SECS`; OpenMLS's own default of three months left a terminal unused for a season
unreachable), `key_packages_with_lifetime` lets a client choose, and a client SHOULD refill (or replace) its key
packages at every start and sync. Other clients refuse an expired one (rule 2).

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

**Saved before it is posted (0.1.2).** Encrypting moves the sender's ratchet; a client MUST make the moved state durable
**before** it posts the ciphertext, together with the exact post (body and `client_id`), and after a crash post the
SAME bytes again before anything else (the relay answers the first post's number, so nothing is stored twice). A
client that saved only after posting reused the ratchet generation after a crash in between: the next message was lost
for every member (the AEAD nonce stayed distinct by MLS's reuse guard, so nothing leaked). The same holds for a pending
commit and a new conversation. The terminal client keeps these posts in an `outbox` namespace of its store.

## 7. Commits and the membership claim

A device changes a conversation with a commit (add devices, remove devices, refresh its own keys). With the commit it
posts, in clear for the server, `added_devices` and `removed_devices` (device ids) and one Welcome per added device.

- The server accepts a commit only at the conversation's current epoch; the first one wins, every other one made at
  that epoch gets 409 with the epoch now. The losing client drops its pending commit, fetches and applies what it missed,
  makes its change again and retries.
- **Every receiving client MUST compare the server's `added_devices` / `removed_devices` of a commit with the adds and
  removes inside the commit itself**, and MUST refuse (not merge) a commit where they differ, and show the conversation
  as tampered with. A lying server can delay or drop; it cannot add a member unnoticed.
- **The item's `kind` is checked against its bytes (0.1.2).** The server labels each item (`app`, `proposal`, `commit`);
  a client MUST refuse, not merge, an item whose MLS content is not what the label says: a commit delivered as `app` or
  `proposal` would otherwise skip the claim check above (0.1.1 merged it), an application message or a proposal under
  `commit` likewise. The reference core answers `ServerLied`.
- The claim is **read from the commit itself** by the committer (the adds and removes of its staged commit, proposals
  it covers included), so an honest client's claim always matches what members check.
- A device never removes itself by commit. **Leaving (revision M1)** is by proposal: the leaving device posts MLS Remove
  proposals (`chat-proposal`) for itself and for its own account's other devices in the conversation, one proposal
  each, made at the current epoch. Any other member that sees them commits them (`chat-commit`, the removed devices in
  `removed_devices`); if the conversation moves on first, the proposals are void (the server refuses a proposal of an
  old epoch with 409) and the leaver proposes again. Only removals are proposed in format v1: a proposal of another
  kind is ignored, not kept.
- A removed device receives the commit that removed it (so it learns it), and nothing after it.
- **Added back (revision M1, 2026-12-31; 0.1.2):** a device that was removed from (or left) a conversation keeps its
  old state until it forgets it. A later Welcome into the **same group id** replaces that state when the Welcome's
  epoch is later than the device's state and that state is **inactive** (the device saw its removal, or left): at once,
  and the `joined` event says `replaced` (with the old epoch and members). When the state still looks **active** -- a
  device removed and added back while it was away receives only the new Welcome, never the removal -- the client
  cannot tell that from a **fork**: any member can build a group of its own under the same group id, raise its epoch
  and welcome another member into it. So since 0.1.2 such a Welcome **replaces nothing**: it is kept aside (saved with
  the device), the event says `replaced.needs_confirmation`, the live state keeps reading the conversation, and the
  person chooses (`confirm_replace` / `decline_replace`; the apps show "<inviter> offers another copy of this
  conversation, with ...; yours is with ..."). A Welcome whose epoch is not later is a replay and is refused. Only a
  Welcome that opens with one of this device's own key packages (HPKE) and whose group info verifies can do anything;
  a relay cannot make one, and a damaged one changes nothing (below).
- **A failed join changes nothing:** OpenMLS deletes the key package it used before a join can still fail (a refused
  Welcome, a replaced state, too many people). The reference core puts the device's storage back as it was on any
  failed join, so the key package stays usable and a correct Welcome (for example the same one, after the removal it
  was reordered before) still joins.
- **Size (revision M1):** a conversation holds at most **50 accounts** (every device of each is a member). A client
  MUST NOT make a conversation or a commit that exceeds it, and MUST refuse (not merge) another member's commit that
  does.
- **Sizes a client takes (0.1.2):** one item's body at most **1 MiB** (the relay's own bucket), one `chat-changes` page's
  bodies at most **4 MiB** together; bigger is refused before anything is decrypted, so a hostile relay cannot make a
  client allocate without bound.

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

**What trust on first use leaves open (fable-1 F7, not fixed in format v1).** The identity key does not change when a
device is revoked, so the safety number stays the same, and a relay that kept an old signed list (version 1, still
naming a stolen phone) can hand it, with that phone's leftover key packages, to someone who meets the person for the
FIRST time after the revocation. Everyone who already knows a newer list refuses it (stale), and a member who knows it
flags the phone as stale; so this concerns a new one-to-one conversation with a new contact. Revoking a device
protects the existing conversations; new contacts rely on the relay to serve the newest list until they verify the
person. A later revision puts the list version into what people verify (the QR) and/or a transparency log.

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

**Removing stale members needs a fresh list (0.1.2).** "Stale" is judged by THIS device's copy of the account's list,
which a relay can keep old -- withhold the version that approved someone's new phone -- and so make an honest member
remove a legitimate device. `Device::remove_stale` therefore commits only when every stale member's account list was
fetched again (`chat-identity`, `TrustStore::update`) **in this run, within two minutes** (`LIST_FRESH_MS`); otherwise
it answers `RefetchRequired` naming the addresses. It is a person's action (a button, the list version shown), never
done on a timer.

### 8.5 Setting chat up again (revision M1, 2026-12-31)

A person who sets chat up again on an account -- a reinstall, chat forgotten on a phone, a cleared browser -- with no
device left that holds the identity key makes a **new identity** (a new key and a list of version 1 naming the new
device). The relay still holds the account's old devices and hands out their key packages until they are removed. The
new device, right after setting up:
1. registers (`chat-device-add`), makes its identity and publishes it (`chat-identity-set`);
2. asks the relay for the account's devices (`chat-devices`);
3. passes their ids to `Device::stale_own_devices` (WASM `stale_own_devices(devices_json)`, mobile
   `staleOwnDevices`): the ones not on the new list, never itself. Since 0.1.2 only the device that holds the identity
   key answers, and only with the account's own list known: with no list it is an error (`NoList`) -- 0.1.1 named every
   other device then, so a relay answering 404 for the own `chat-identity` could have made a client remove them all. The WASM and mobile calls take the relay's answer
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

## 12. The store on the device (revision M1) -- SUPERSEDED by format v3 (`format-v3.md`, hearth-chat 0.3.0)

> **Historical.** Since 0.3.0 the store is locked by a device key and nothing is typed; a store described below (formats
> v1 and v2, locked by the person's passcode and a device secret, with the unlock window, delays and wipe) is not
> migrated: the client erases it and sets chat up again (the realm's reset epoch 2). Read `format-v3.md` for the format in
> use; what follows explains the alpha stores and why the passcode path was removed.

The project's requirement (2026-12-30): everything a client keeps -- messages, conversation state, keys, the search index,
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
- **Argon2id parameters**: default (a NEW store, 0.2.0) m = 262144 KiB (**256 MiB**), t = 3, p = 1 -- 0.37 s on a desktop,
  0.42 s on a 2025 flagship phone (Galaxy Z Fold7), about 260 MB of memory for that moment; 0.1.x made stores with
  m = 65536 KiB, and they open at the parameters they recorded; minimum (refused below, on creation and on opening)
  m = 19456 KiB, t = 2, p = 1; maximum m = **256 MiB** (0.1.2; 0.1.1 took 1 GiB: a header that asks for more is refused
  at open as tampered with, so it cannot make a phone allocate a gigabyte), t = 16, p = 8. Kept in the header, so a
  store keeps working when the defaults move.
- **Counter key (store v2, 0.1.2)**: `ck = DeviceSecret(SHA-256("hearth-chat-store v2 counters"))` -- one per device, the
  same for every store; keys the counters' MAC (12.3). A platform whose device secret answers only asynchronously
  asks it once at start (`counter_challenge`, `set_counter_key`).

### 12.2 Records

A value under namespace `ns` and key `k` is stored under the name
`r/` + hex(first 8 bytes of HMAC(name key, "ns" || ns)) + `/` + hex(first 16 bytes of HMAC(name key, "key" ||
u64be(len ns) || ns || k)), as `nonce24 || XChaCha20-Poly1305(value key, nonce24, CBOR {"k": k, "v": value},
aad = the name)`. (0.1.2 writes the same canonical CBOR by hand, through zeroed buffers only.) Names reveal neither the namespace nor the key; the AAD keeps a record from being moved under
another name. The search index is records of namespace `fts` (a word -> its documents), as encrypted as the rest.

### 12.3 The header

The record `header`, CBOR, not encrypted (it holds no secret in clear): `v` (**2** since 0.1.2; 1 before), `kind` (words | pin |
passphrase | animals: which entry screen to show; `words` since 0.2.0), `m`, `t`, `p`, `salt`, `wrapped`, `window` (every-open | daily |
weekly), `wipe` (0 = off, else at least 5), `failed`, `last_failed` (ms), `mac`, an optional `session`, and in v2:
`not_before` (ms, wall clock), `last_seen` (ms: the latest wall-clock time the store was written at), optionally
`nb_boot` + `nb_mono` (the "not before" on the monotonic clock of that boot), `cmac`, `gen` (the generation) and `rdig`
(the record-set digest).

- `mac` = HMAC(MAC key, canonical CBOR of v, kind, m, t, p, salt, wrapped, window, wipe and, in v2, `gen` and `rdig`),
  checked after every unlock: settings changed outside the store are refused. `rdig` = SHA-256 of `u64be(count)` then,
  per record in name order, `u64be(len name) || name || u64be(len value) || value`; `gen` grows by one at every write of
  changed records. So a record rolled back, removed or put back (a thief's edit, a restored backup) is seen at the next
  unlock as "tampered with" (fable-1 F10).
- `cmac` (v2) = HMAC(counter key, canonical CBOR of v (2), salt, failed, last_failed, not_before, last_seen, window,
  wipe [, nb_boot, nb_mono]), checked BEFORE any attempt: counters, delays and the wipe edited by someone who does not
  hold the device secret are detected (12.4).
- A **v1 header** (0.1.0 / 0.1.1) opens: its counters stand as they are until the first correct unlock, which upgrades
  the store to v2 (generation 1, the digest of the records as they are, the counters' MAC). v2 is not for 0.1.1 code.

### 12.4 The lock

- **Unlock** with the passcode and the device secret. **Lock** overwrites the data key and its derived keys with zeros
  in memory.
- **Wrong passcodes** count in the header (`failed`, `last_failed`). The first four are free; then each next attempt
  waits 30 s, 1 min, 5 min, 15 min, 1 h, then 3 h; an attempt during the wait is refused without trying. The right
  passcode resets the count. **Wipe after N** (off by default, N >= 5) erases every record and the header at the Nth.
- **The delay's clock (0.1.2).** The wait runs from `max(now, last_seen)` (`not_before`), so a clock set BACK before a
  wrong attempt does not shorten it; where the platform gives a monotonic clock (`Context::mono_ms`: Linux/Android
  `CLOCK_BOOTTIME`, Apple `CLOCK_MONOTONIC`; the browser has none) the wait is measured on it, so a clock moved FORWARD
  does not end it either. After a restart a delay that the wall clock says is over is armed again in full on the new
  boot's monotonic clock (once).
- **Counters edited outside the store (0.1.2):** a `cmac` that does not verify means the file was written by someone
  without the device secret: the store answers "tampered with", arms the longest delay (3 h) and, with the wipe on,
  leaves one attempt before it. It never erases by itself.
- **The unlock window** (every open | once a day | once a week): after an unlock with a window other than every open,
  the header keeps `session` = {`boot`, `at`, `until` = at + 24 h or 7 days, `salt`, `wrapped`}, where `wrapped` is the
  data key under `HKDF-SHA-256(salt, DeviceSecret(SHA-256("hearth-chat-store v1 session" || salt || u64be(len boot) ||
  boot)) || S, "hearth-chat-store v2 session " || boot)` with aad `"hearth-chat-store v1 session" || u64be(len boot) ||
  boot || u64be(at) || u64be(until)`. **`S` (0.1.2) is a random 32-byte session secret that is in no file**: the
  platform keeps it in a volatile, per-boot place (`SessionKeyStore`, named `hearth-chat-store/<hex salt>`):
  hearth-chat the Linux kernel's user keyring with the window as its timeout, the phone apps a per-boot
  Keystore/Keychain item they supply, the browser's page its `sessionStorage`, by default the process's memory. 0.1.1
  derived the key from the device secret and the boot id alone, and wrote the boot id into the header: a copy of the
  store file plus the device secret opened without the passcode anywhere within the window (fable-1 F1). A v1
  `session` is dropped at the upgrade. A **resume** without the passcode is allowed only when the platform's current boot
  session id equals `boot` and the time is within [at - 1 min, until]; otherwise the session is deleted and the passcode is
  required. **The first open after a restart of the device always asks for the passcode** (the boot id is inside the
  key derivation, not only compared). The platform's boot session id: Linux `/proc/sys/kernel/random/boot_id`, Android
  `Settings.Global.BOOT_COUNT`, iOS the kernel boot time, the browser an id in the leading tab's `sessionStorage`.

- **Changing the passcode** keeps the data key (nothing is re-encrypted): the old passcode unlocks, then a new salt
  and the new passcode wrap the same data key; the cached unlock goes. The browser does it in three calls around its
  two WebCrypto signatures (`begin_change_passcode`, `continue_change_passcode`, `finish_change_passcode`).
- **Lock hard** = lock and delete the cached unlock: the next open, a reload in the same boot session included, needs
  the passcode. A change of the window (`set_policy`) also drops the cached unlock.
- **Rollback floor (optional, 0.1.2):** a platform that can keep a number in its secure store keeps the highest `gen` it
  wrote (`DeviceSecret::floor` / `set_floor`; mobile `RollbackFloor`); a whole store file older than that is refused.
  Without a floor (hearth-chat, the browser) a consistent older copy of the WHOLE file is not detected.

**What the lock protects, and what it does not (0.1.2: the honest version).**
- A copy of the store **without** the device secret is useless, however weak the passcode.
- Whoever holds **both** the store and the device secret -- on hearth-chat the two files of one directory (any backup
  of the home directory), in the browser any script of the origin, on a phone root or a forensic tool that can call the
  app's Keystore/Keychain key -- is stopped **only by the passcode**, guessed **offline at Argon2id speed** with none of
  the delays: a 6-digit PIN is 10^6 guesses, hours. Use a **passphrase** on hearth-chat and in the browser; on a phone,
  bind the unlock path to the person's presence (a Keystore key with `setUserAuthenticationRequired`, a Secure Enclave
  key with user presence) through the two-step calls.
- The **cached unlock** is a convenience against a casual user of the same device inside the window, not against
  someone holding the store and the device secret on a running device (root reads the kernel keyring / the per-boot
  item too), nor a forensic tool.
- The **failed-attempt counters, the delays and the wipe** are guards against guessing through the app's own screen.
  Someone who holds the device secret can rewrite them (and guesses offline anyway); someone who can move the clock
  forward ends a delay where there is no monotonic clock (the browser).
- A memory dump of a running, unlocked process is out of scope.

### 12.5 Passcodes

**The default, since 0.2.0 ("strict"): four words Hearth generates.** The core draws them (`words::generate_words`, the
OS CSPRNG, rejection sampling: uniform) from a list of **7,772 words**: the EFF large wordlist (7,776 words, EFF 2016,
CC BY 3.0 US) without its four entries that contain a hyphen (`drop-down`, `felt-tip`, `t-shirt`, `yo-yo`), so a hyphen
can separate words; order and spelling the EFF's (`crates/hearth-chat-store/src/wordlist/eff-large.txt`, never changed).
Four words are 4 x log2(7772) = **51.7 bits**, 12.9 more for each word added. What a person types is made canonical by
`words::normalize_words`: split at every non-letter, lowercase, joined by single spaces; at least 4 and at most 16
words, every one on the list; a scanned QR payload (below) is accepted. Canonical bytes: `hc-words-v1:` + the words
separated by single spaces.

**The recovery sheet's QR payload:** `hearth-words:v1:` + the words, lowercase, separated by single hyphens
(`hearth-words:v1:abacus-zoning-hurry-mango`), nothing else. The core makes the sheet's content
(`words::recovery_sheet`: title, words, the words on one line, the payload, the one-line warning, "Made on <date> for
<address>") and keeps none of it.

**The strict rule** (`Rules::strict()`, the default): 4 or more list words; or exactly 10 animals (42.7 bits); or a
passphrase the dictionary-aware estimate (`strength`) rates High (2^40 guesses or more and four or more uncommon
words). **No PIN.** The weaker rules (`Rules::apps()`, `Rules::web()`: a 6-digit PIN, a 12-character passphrase, 7 to
10 animals, the browser 9) stay in the code behind those names for a later opt-in mode and are offered by no client.

The other canonical bytes carry the kind: `hc-pin-v1:` + digits, `hc-pass-v1:` + the text as given (the platform passes
Unicode NFC), `hc-animals-v1:` + the picked names joined by `,` (in order, no repeats). The 24 animals, in their fixed
order (an animal id is the index):
dog, cat, gerbil, hamster, monkey, elephant, giraffe, penguin, badger, lion, water-buffalo, snake, butterfly, ant,
grasshopper, scorpion, raccoon, marmot, turkey, black-bear, camel-spider, octopus, owl, frog. Never reordered or
renamed: a passcode made from them is a key. 7 picks are 24!/17! = 1,744,364,160 orders (30.7 bits), 10 picks
7,117,005,772,800 (42.7 bits).

**No migration from the alpha.** A store of 0.1.x (a PIN, 7 animals, 64 MiB) still opens at the parameters it
recorded, but no client upgrades it: when the server says chat was reset, the client calls `wipe_local_chat_store`
(records and header erased without opening the store) and sets chat up again with four new words.

## 13. Compatibility of 0.1.2 with 0.1.1

- **Store v2:** a 0.1.1 store opens and is upgraded at its first unlock (12.3); its cached unlock is dropped (one
  passcode entry after the update). A v2 store does not open in 0.1.1.
- **Wire and MLS:** unchanged. A 0.1.2 client refuses items whose `kind` does not match their bytes (7); an honest
  relay never sends one.
- **API (reference core):** `Event::Joined` gains `replaced`; `Device::welcome`, `confirm_replace`, `decline_replace`,
  `pending_replacement(s)`; `remove_stale(gid, now_ms)`; `stale_own_devices` answers a `Result`; `CoreError` gains
  `RefetchRequired` and `ReplaceNeedsConfirmation`; the store's `Context` gains `mono_ms`, `finish_create` takes the
  counter key, `get`/`list` answer zeroed buffers; `SessionKeyStore`, `DeviceSecret::floor`/`set_floor`, `Clock`.

## 13b. Compatibility of 0.2.0 with 0.1.2

- **Store:** format v2 unchanged. A new store has `kind` `words` and Argon2id 256 MiB; a 0.1.2 store opens in 0.2.0 at
  its recorded parameters (and is to be wiped, 12.5). A `words` store does not open in 0.1.2 (an unknown kind).
- **API:** `Rules::strict()` is the default and refuses a PIN; `PasscodeKind::Words`, `Passcode::words`,
  `Passcode::from_typed`, the `words` module, `wipe_local_chat_store`, `KdfParams::ALPHA`, `Store::kdf_params`,
  `Rules::open_existing`; the FFI `Passcode.Words`, `PasscodeRules` gains fields, new free functions
  (`generatePasscodeWords`, `normalizePasscodeWords`, `checkPasscodeWordsShape`, `isPasscodeWord`, `passcodeWordlist`,
  `recoverySheet`, `parseRecoveryQr`, `wipeLocalChatStore`); the WASM free functions of the same names; `hearth-chat
  words` and `wipe-local`. `from_animals` now takes exactly 10.

## 13c. Compatibility of 0.3.0 with 0.2.0

None, on purpose: a v2 store is detected (`StoreError::OldFormat`) and erased, never opened or upgraded. Nothing on the
wire changes (the MLS profile, the envelope, the device lists, the realm's API are as in 0.2.0); only the store on the
device and the client's setup do.

## 14. Compatibility of revision M1 with M0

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
