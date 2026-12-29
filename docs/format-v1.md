# Hearth Chat format, version 1

Status: **v1, stage M0** (2026-12-29). The reference code is `hearth-chat-format` (the bytes) and `hearth-chat-core`
(the MLS use and the checks). A change that an older client could misread is a new version, never an edit of this one.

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

From stage M1 every device's signature key is also listed in its account's signed device list (section 8), and a client
MUST check a member's device against that list.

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
4. its credential (section 3) names exactly `address` and `device_id` of the entry.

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

Reserved for later stages: `attachment` (M3: id, key, sha256, size, type, name, thumbnail), `timer`, `receipt`,
`typing`, `group-meta` (name, picture), `device-list` (the notice "Ann added a device").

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
- A device never removes itself by commit (it leaves with a proposal: a later stage).
- A removed device receives the commit that removed it (so it learns it), and nothing after it.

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
signed list is stored with `chat-identity-set` and fetched with `chat-identity` (stage M1).

## 9. Safety numbers

Two people compare 60 digits to know nobody sits between them. Each person's half is 30 digits from their identity key
and address (Signal's numeric fingerprint, version 0):

```
h0   = SHA-512( 0x00 0x00 || identity_key || lowercase(address) )
hi   = SHA-512( h(i-1) || identity_key )             for i = 1 .. 5200
half = the first 30 bytes of h5200 as six 5-byte big-endian numbers, each mod 100000, written as 5 digits
```

The number is the two halves in ascending order (so both sides show the same), shown as twelve groups of five.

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
  `{seq, kind: welcome|commit|app, group_id, body, created_at}` plus, for commits and messages, `sender_device` and
  `epoch`, and for commits `added_devices`, `removed_devices`. The **cursor is opaque**: a client sends back what it got.
  A device never receives its own posts. After processing a page the device acks its cursor (`chat-ack`).

## 11. A device's saved state (informative)

The reference core saves a device as one CBOR record (`Device::save`): its credential identity, its signature public
key, its conversations' ids and OpenMLS's storage entries, private keys included. A platform MUST store it encrypted
(SQLCipher natively, a WebCrypto-wrapped snapshot in the browser: stage M1) and MUST NOT send it to the server.
