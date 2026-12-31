# The relay contract, stage M1

What the core's clients (the web client's WASM, hearth-cli through the core, `hearth-chat-testclient`) send to and
expect from the realm's chat relay (hearthd's `chat` feature) at stage M1. It extends M0's fourteen abilities
(`docs/chat.md` in the hearth repo) and follows the plan's section 4 API table; nothing here is outside that table.
The reference implementation of the client side is `crates/hearth-chat-testclient`; an executable model of the
server side is `tests/relay-stub/relay.mjs` (Node, in memory -- the Perl relay is the real one).

Conventions as in `docs/format-v1.md` section 10: JSON; bytes as standard base64 with padding; conversation ids
base64url without padding; `X-Hearth-Device: <device_id>` on every call that acts as a device (400 without it, 403
for a device that is not the caller's or is revoked); errors `{"error": "<sentence>"}`.

## New in M1

### `chat-identity-set` -- PUT `/chat/identity`
Publish the caller's account identity key and signed device list. Needs `X-Hearth-Device`.

```json
{"identity_key": "<base64, 32 bytes>", "device_list": "<base64: the SignedDeviceList CBOR of format-v1 section 8>"}
```
Answer `{"updated_at": "<ISO 8601>"}`. The server checks only shapes: `identity_key` decodes to exactly 32 bytes,
`device_list` decodes to 1..65536 bytes; 400 otherwise. It stores both in `chat.identities` (one row per account,
replaced). It does **not** parse or judge the list (clients do: format-v1 section 8.3); a list signed by a new key
(the person lost every device) is stored like any other. Audit the change (the identity key changed or not) without
the bytes.

### `chat-identity` -- GET `/chat/identity/{address}`
Any signed-in account of the realm. Answer:
```json
{"address": "ann@example.com", "identity_key": "<base64>", "device_list": "<base64>", "updated_at": "..."}
```
404 `{"error": "no chat identity for that address"}` when the account has none (or does not exist: the same answer,
so the ability does not tell accounts apart from non-accounts any more than `chat-lookup` does).

### `chat-proposal` -- POST `/chat/conversations/{id}/proposals`
A member device posts an MLS proposal (in M1 only a leave: a removal of itself or of its own account's other devices).
```json
{"epoch": 7, "body": "<base64>"}
```
- Only a current member device (403 otherwise).
- Accepted only at the conversation's **current** epoch: a proposal belongs to its epoch (409
  `{"error": "the conversation moved on", "epoch": N}` otherwise; the client syncs and proposes again).
- Stored in `chat.messages` with `kind = 'proposal'` (the schema already allows it), delivered by `chat-changes` like
  an app message: `{"seq", "kind": "proposal", "group_id", "body", "sender_device", "epoch", "created_at"}`, never back
  to its poster.
- The removal itself happens with the commit a member then posts (`chat-commit` with the leaver's devices in
  `removed_devices`, posted by a device that is **not** among them -- the existing rule "a commit never removes its
  poster" stays). Answer `{"seq": "c1.N"}`.

### `chat-lookup` -- GET `/chat/lookup?address=`
Exact address only (DECIDE 4). Answer:
```json
{"address": "cat@example.com", "exists": true, "accepts": false, "has_identity": true}
```
`accepts`: whether the caller may start a conversation with that account (its `chat-settings`, below).

### `chat-settings` / `chat-settings-set` -- GET / PUT `/chat/settings`
```json
{"who_may_start": "anyone" | "known", "message_requests": true}
```
PUT takes either field or both (400 on another value) and answers the whole record. Defaults: `anyone`, `true`.
**Known** (server side): the two accounts have, or had, a conversation together (devices of both in one group in
`chat.group_members`); a realm may widen it later (contacts), the clients do not depend on the exact rule.

### Message requests and refusals (changes to M0 abilities)
- `chat-keypackages-claim` answers a third list, `"refused": [address, ...]`: addresses whose `who_may_start` is
  `known` while the caller's account is not known to them. No key package of theirs is handed out (and none is
  consumed). The caller's own address is never refused.
- A **Welcome item** in `chat-changes` / `chat-wait` carries `"request": true|false`: `true` when the receiving
  account's `message_requests` is on and the account that posted the conversation or commit was **not known** to it
  before this conversation (decide before inserting the new membership, or every creation makes everyone known).
  `false` for the account's own devices. Clients also decide by themselves (an inviter they share no accepted
  conversation with) and show the conversation in Requests until the person accepts; the server's flag can only add
  a request, never take one away.

## Unchanged from M0, and relied on

- `chat-changes` items keep `seq` as an opaque `"c1.N"` string, `cursor` opaque, `more` a boolean; a device never
  receives its own posts; a removed device receives up to (and including) the commit that removed it.
- `chat-commit` / `chat-conversation-create` carry `added_devices` / `removed_devices` **as the client computed them
  from the commit itself** (core 0.1.0 on branch m1-core reads them from the staged commit, pending proposals
  included); the server stores and forwards them verbatim -- every member checks them against the commit.
- `chat-conversation-create` body `{group_id, epoch, devices, welcomes: [{device_id, body}]}`; answer
  `{group_id, epoch, seq}`.
- 409 `{"error": "the conversation moved on", "epoch": N}` for a stale commit; messages up to `epoch_lag` (5) epochs
  back are accepted.

## Sizes

- A conversation holds up to **50 accounts** (DECIDE 2); every device of each is a member. The core refuses to make or
  apply more. The server may refuse a `chat-conversation-create` / `chat-commit` that would put more than 50 accounts
  in one conversation (400 `{"error": "a conversation holds 50 people"}`) as a second line; the client never sends one.
- A Welcome for 50 people with one device each is about 19 KB (the core's test: 18.6 KB), a commit adding one is about
  5 KB: the M0 body cap (`max_body_kb` 1024, `max_request_size` 4 MB) is ample.

## What the server never gets

Anything of the device's local store (`hearth-chat-store`): the passcode, the device secret, the data key, the search
index. The identity key's private half. A message's text, a conversation's name (`group-meta` travels inside MLS).
