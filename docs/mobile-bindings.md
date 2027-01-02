# The core in the phone apps (stage M2): Kotlin and Swift

`crates/hearth-chat-ffi` is the core and its encrypted store for Hearth for Android and Hearth for iOS, through
[UniFFI](https://github.com/mozilla/uniffi-rs) 0.33.0 (proc-macro style, pinned exactly). It mirrors the browser's
surface (`crates/hearth-chat-wasm`), so an app drives it the way the web client's engine does
(`contrib/chat-web/src/engine.js` in the hearth repo: the sync loop, ingest, requests, groups, verified marks) -- with typed answers where the browser has JSON.

| | Android | iOS |
|---|---|---|
| Artefact | `hearth-chat-core-<v>.aar` (Kotlin classes + `jni/{arm64-v8a,x86_64,armeabi-v7a}/libhearth_chat_ffi.so`), `-sources.jar`, `.pom` | `HearthChatFFI.xcframework.zip` (static library: `ios-arm64`, `ios-arm64_x86_64-simulator`) + the Swift package `HearthChat` |
| Package / module | `com.silverliningsllc.hearth.chat.core` | `import HearthChat` |
| Needs | `net.java.dev.jna:jna:5.19.1@aar`, minSdk 26 | iOS 17 |
| Built by | `tools/build-android.sh` (Linux, NDK r28c) | `tools/build-ios.sh` (macOS, Xcode) |
| Tested by | `tests/kotlin/run.sh` (JVM, host library) | `tests/swift/run-simulator.sh` (iOS simulator) |

The wire stays the realm's: request bodies come out of the core as JSON strings to post **as they are**, and the
realm's JSON answers (a claim, a `chat-changes` page, a `chat-identity` answer) go in as they came. The app keeps its
own HTTP stack, sign-in and token refresh; the core never opens a connection (`docs/relay-contract-m1.md`).

## The API

Free functions: `coreVersion()`, `selfTest()` ("ok"), `alphaNotice()` / `alphaLink()` (the banner's words, verbatim,
the same constant as the web client's), **`generateDeviceKey()`** (32 random bytes from the operating system's CSPRNG: the app keeps them in its secure hardware and hands them back at every open), `passcodeRules()` (the strict rule: no PIN, 4 words, 256 MiB; kept for the Vault's enrolment), `generatePasscodeWords()` (**the one function that makes a passcode's words; a client never invents its own**), `normalizePasscodeWords(text)`, `checkPasscodeWordsShape(text)`, `isPasscodeWord(w)`, `passcodeWordlist()`, `recoverySheet(words, address, date)` (title, words, wordsLine, qrPayload = `hearth-words:v1:` + words joined by hyphens, warning, madeOn: draw and print it, never store it), `parseRecoveryQr(payload)`, `wipeLocalChatStore(path)` (erase an old store without opening it when the server says chat was reset or the store is `StoreKind.Old`), `animalNames()` (the 24, fixed order), `checkPasscode(p)`
(bits, or `Passcode` error), `passcodeStrength(p)` (bits, never fails), `retryDelayMs(failed)` (**deprecated, always 0**).

**`ChatStore`** -- the encrypted store of one account's chat on this device, one file, locked by a **device key**
(format v3, 0.3.0: `docs/format-v3.md`): `open(path)` (nothing is decrypted yet), `format()` -> `StoreKind` (`Absent` |
`Current` | `Old`), `exists()`, `isOldFormat()`, `isOpen()`; first use `createWithDeviceKey(key)`; every later open
`openWithDeviceKey(key)` (`WrongDeviceKey` for another key: nothing is counted or erased; `OldFormat(version)` for a
words-locked alpha store: `wipeLocalChatStore(path)` and set up again); `closeStore()` (zero the keys in memory), `generation()`, `erase()`; records
`put/get/delete/keys(ns, ...)`, `index(doc, text)`, `search(query)`, `flush()`, `saveClient(client)` (puts and
flushes), `loadClient()`. **Nothing is typed, and there is no lock in the core.**

**`ChatClient`** -- one device: `ChatClient(address, deviceId)` / `ChatClient.restore(state)`, `save`, `deviceId`,
`address`, `signatureKey`; identity `createIdentity(kind, label)` -> `chat-identity-set` body, `approveDevice`,
`revokeDevice`, `trustIdentity(address, answerJson)` -> `ListChange` (throws `IdentityChanged`),
`acceptIdentityChange`, `keyPackagesBody(count)`; conversations `createConversation(claimJson)` ->
`CreatedConversation(groupId, bodyJson)`, `add(groupId, claimJson)`, `removeAccount`, `removeDevices`, `update`,
`leave` -> proposal bodies, `commitPending` -> body or null, `commitAccepted`, `commitRefused`; messages
`sendText(groupId, text, replyTo?)`, `react`, `edit`, `deleteMessage`, `rename` -> `OutgoingMessage(messageId,
bodyJson)`; `ingest(pageJson)` -> `IngestResult(events, errors, listsNeeded, cursor, more, items)`;
`checkGroup`, `conversations` -> `[Conversation]`, `requests`, `accept`, `forget`; trust `setVerified`,
`isVerified`, `trustInfo` -> `TrustInfo`, `safetyNumber`.

**0.1.2 (after the fable-1 review), additive except one shape** (its store items `setSessionKeys`, `setRollbackFloor`,
`counterChallenge`/`setCounterKey`, `LockStatus` are gone in 0.3.0): `ChatClient.pendingReplacements()` -> `[PendingReplacementInfo]`, `confirmReplace(groupId)` ->
`ChatEvent`, `declineReplace(groupId)`; `ChatEvent.Joined.replaced: ReplacedState?` (`previousEpoch`,
`previousMembers`, `needsConfirmation`) -- **Swift: a positional pattern on `.joined` needs a seventh element**
(`case let .joined(g, _, _, _, _, _, replaced)`); Kotlin's `is ChatEvent.Joined` code is unchanged. Behaviour:
`removeStale` throws `Core` ("fetch the signed device list of ... again first") unless each stale member's account list
was taken in by `trustIdentity` within the last two minutes -- fetch them, then call it, from a button, never a timer;
`staleOwnDevices` throws without this account's own list (and on a device without the identity key); `ingest` refuses
a page whose bodies exceed 4 MiB; a daily/weekly window lasts only as long as the app's process unless the app gives
`setSessionKeys`. (Both of those store facts are history: see 0.3.0 below.)

**What the app must do with `Joined.replaced`:** `needsConfirmation == false`: this device had left or been removed and
is back (show "added back"). `needsConfirmation == true`: NOTHING changed yet -- a device removed and re-added while
away looks exactly like another member's **fork** of the conversation. Show "<inviter> offers another copy of this
conversation, with <members>; yours is with <previousMembers>" with two buttons: `confirmReplace` (switch; save the
client after) or `declineReplace` (keep yours). Until then the conversation keeps working on the device's own copy;
`pendingReplacements()` lists what waits (it survives a restart: it is saved with the client).

`ChatEvent`: `Joined`, `Message` (id, ts, kind text|reply|reaction|edit|delete|group-meta|unknown, text, to, emoji,
name, sender), `Commit` (added, removed, removedMe, problems), `Proposal`, `Ignored`. Errors: `ChatException` (Kotlin)
/ `ChatError` (Swift): `Invalid`, `Core`, `IdentityChanged`, `UnknownConversation`, `Wiped`, **`WrongDeviceKey`**,
**`OldFormat(version)`**, `Passcode` (the words' rule, for the Vault), `StoreExists`, `StoreMissing`, `Storage`,
`Platform` (a device key that is not 32 bytes), `Sequence`, `Internal`; and, **deprecated and never produced since 0.3.0**
(kept so an exhaustive `when`/`switch` still compiles; drop the arms): `Locked`, `WrongPasscode(failed, retryInMs,
wipeIn)`, `TooSoon(retryInMs)`, `RestartNeedsPasscode`, `WindowExpired`, `NoSession`.

**0.3.0 (the Vault model, store format v3) -- what an app changes:** `ChatStore.open(path)` takes no secret and no boot
id; `DeviceSecret`, `BootIdProvider`, `SessionKeys`, `RollbackFloor`, `softwareDeviceSecret`, `UnlockWindow`,
`LockStatus` and every lock call (`create`, `unlock`, `begin*/finish*`, `resume*`, `lock`, `lockHard`, `setPolicy`,
`changePasscode`, `status`, `setSessionKeys`, `setRollbackFloor`, `counterChallenge`, `setCounterKey`) are **removed**;
`PasscodeRules.freeAttempts` and `.minWipeAfter` are kept and always 0; `retryDelayMs` is kept and always 0. An app
generates a device key once (`generateDeviceKey()`), keeps it in the Keystore/Keychain and passes it to
`createWithDeviceKey` / `openWithDeviceKey`. The app's own Entry Code gates the app; the core has no lock.

### Kotlin

```kotlin
import com.silverliningsllc.hearth.chat.core.*

// first use: a device key the app keeps in the Keystore (wrapped by a hardware key), nothing typed
val store = ChatStore.open(File(context.noBackupFilesDir, "chat-$realm.store").path)
when (store.format()) {
    StoreKind.OLD -> { wipeLocalChatStore(path); /* and keep going as a first use: the server's reset epoch says the same */ }
    else -> {}
}
if (!store.exists()) {
    val key = generateDeviceKey()                     // 32 random bytes: wrap them with a Keystore key and keep them
    keystore.keep(alias, key)
    store.createWithDeviceKey(key)
} else {
    store.openWithDeviceKey(keystore.load(alias))     // WrongDeviceKey: the key was lost; wipe and set up again
}
val deviceId = api.addDevice(label = "Pixel 9", kind = "phone")            // chat-device-add: your HTTP
var client = ChatClient(address, deviceId)
api.put("/chat/identity", client.createIdentity("phone", "Pixel 9"))      // bodies go as they are
api.post("/chat/keypackages", client.keyPackagesBody(30u))
store.saveClient(client)

// every open: the same openWithDeviceKey (above), then
client = store.loadClient()!!

// the sync loop (chat-changes, or a WebSocket frame's items)
val r = client.ingest(api.get("/chat/changes?since=$cursor&limit=200"))
for (a in r.listsNeeded) client.trustIdentity(a, api.get("/chat/identity/$a"))
for (e in r.events) when (e) {
    is ChatEvent.Message -> { keepMessage(e); store.index(e.id, e.text ?: "") }
    is ChatEvent.Proposal -> client.commitPending(e.groupId)?.let { post commit, commitAccepted / commitRefused }
    is ChatEvent.Commit -> if (e.removedMe) markInactive(e.groupId)
    else -> {}
}
store.saveClient(client)                       // BEFORE the ack: the relay deletes what every device acked
r.cursor?.let { cursor = it; api.post("/chat/ack", """{"cursor":"$it"}""") }

// sending
val m = client.sendText(gid, text, null)
store.saveClient(client)                       // the ratchet moved: written before anything leaves
api.post("/chat/conversations/$gid/messages", m.bodyJson)   // 409: sync, then sendText again
```

### Swift

```swift
import HearthChat

let store = try ChatStore.open(path: storeURL.path)
if try !store.exists() {
    let key = try generateDeviceKey()             // 32 random bytes: keep them in the Keychain (ThisDeviceOnly)
    try keychain.keep(service: "hearth-chat", key)
    try store.createWithDeviceKey(deviceKey: key)
} else {
    try store.openWithDeviceKey(deviceKey: try keychain.load(service: "hearth-chat"))
}
var client = try ChatClient(address: address, deviceId: deviceId)
try await api.put("/chat/identity", client.createIdentity(kind: "phone", label: "iPhone"))
try store.saveClient(client: client)

let r = try client.ingest(pageJson: page)
for e in r.events { if case let .message(groupId, _, sender, id, ts, kind, text, to, emoji, name) = e { ... } }
try store.saveClient(client: client)
```

## Setting chat up again (stale devices, 2026-12-31)

When a person sets chat up again on an account (a reinstall, chat forgotten on the phone) the new device makes a new
identity, and the relay still holds the account's old devices. Right after `createIdentity` and publishing it
(`chat-identity-set`):

1. `GET /chat/devices` (the account's devices on the relay; pass the answer as it comes: `{"devices": [...]}` --
   devices revoked already (`revoked_at` set) are left out by the core, 0.1.1);
2. `staleOwnDevices(devicesJson)` (Kotlin) / `staleOwnDevices(devicesJson:)` (Swift) -- the ids of this account's
   devices that the new signed list does not name, never this device;
3. `DELETE /chat/devices/{id}` for each.

Until that is done (or if it fails), other clients **skip** those devices instead of refusing the chat:
`CreatedConversation.skippedDevices` lists the ones left out of a new conversation (the `add` commit body carries
`skipped_devices` too; informative, the relay ignores it). Only when an account has no listed device left does
`createConversation` / `add` fail, with `ChatError.Core` whose reason names the address and says they must set chat
up again. A device the list names with another key is still refused (an attack). In existing conversations
`Conversation.members` is the member view (stale and untrusted devices left out), `Conversation.allMembers` every MLS
member, `Conversation.staleDevices` the stale ones; `staleMembers(groupId)` and `removeStale(groupId)` (a
`chat-commit` body, or null) take them out -- since 0.1.2 only after `trustIdentity` took in each stale member's
account list within the last two minutes (a relay must not make the device remove someone's newly approved phone by
withholding the list that approved it): fetch, then remove, from a button that shows the list version. The sequence is also docs/format-v1.md section 8.5.

## Threading

Every object is thread-safe (a mutex inside) and **every call blocks**. Call from a background thread: Kotlin
`withContext(Dispatchers.Default)` or `Dispatchers.IO` (opening a store reads and checks the whole file); Swift a detached task or an actor of the app's own. Calls on one object are serialised by
its lock; two objects (store and client) may be used from two threads. UniFFI's async mode was not used: every call is
CPU-bound or short, the store's lock already serialises, and a blocking API keeps the binding free of an async runtime
(tested: twelve calls from six threads on one client and one store, in both the JVM and the simulator tests).

## Errors, panics, logs

Every call answers its result or a typed error. A panic inside the core is caught at the boundary (`catch_unwind`,
the release profile keeps `panic = "unwind"`) and answered as `Internal`; an object whose lock a panic poisoned answers
`Internal` from then on (open the store again, `loadClient`). Nothing is logged by the library: no message text, no
address, no key. Rust's default panic hook writes the panic's location to stderr (no data of ours). The generated
Kotlin `data class`es print their fields in `toString()` (a `ChatEvent.Message` prints its text): **never log an
event or a record**; the Rust `Debug` of events and passcodes prints no text.

## The device key: what it protects, and what the apps must do (0.3.0)

Said plainly (docs/format-v3.md section 1): a copy of the store **without** the device key (a cloud backup of the files,
a copied disk) is useless; whoever can call the app's Keystore/Keychain key **and** read the file (root, a forensic tool on
an unlocked phone) can read the chats. There is nothing to guess and no counter to keep: the key is the lock.

What the apps should do:
- **Make the key once** with `generateDeviceKey()` and keep it where the platform keeps secrets: Android, 32 bytes wrapped
  by a Keystore AES-GCM key (StrongBox where present, `setUnlockedDeviceRequired(true)` if the Entry Code gate is not
  enough), stored in `noBackupFilesDir` or an encrypted preference; iOS, a Keychain item
  `kSecAttrAccessibleWhenUnlockedThisDeviceOnly` (not synced, not in a backup). Keep it out of cloud backup: a restored
  phone then has a store it cannot open, and sets chat up again as a NEW device (a re-installed device always joins as a
  new device).
- **Where the file goes:** Android `noBackupFilesDir`; iOS Application Support with `isExcludedFromBackup` and
  `FileProtectionType.complete`.
- **Pass it as bytes** to `createWithDeviceKey` / `openWithDeviceKey`; zero your copy after. The library never stores or
  logs it.
- **`WrongDeviceKey`** means the keystore lost or replaced the key: offer "set chat up again" (wipe the store, remove the
  device from the account, make a new key). **`OldFormat`** means the words-locked alpha store: wipe and set up again.
- **The Entry Code is yours, not the core's.** The core has no lock, no unlock window and no wrong-try ladder; the app's
  own gate (step V1b) sits in front of opening the store.

## How the apps pin a version

A release is a tag `hearth-chat-v<version>` of this repository; CI builds it twice (Linux) and once (macOS), and
attaches to the GitHub release: `hearth-chat-core-<v>.aar`, `-sources.jar`, `.pom`, `HearthChatFFI.xcframework.zip`,
`HearthChat-swiftpm-<v>.zip` and `SHA256SUMS-mobile` (with the SwiftPM checksum). The repository is public, so the
apps download the files of a pinned release at build time from
`https://github.com/permittivity2/hearth-chat-core/releases/download/hearth-chat-v<v>/` over https and refuse any file
whose sha256 differs from the pin they keep (a local directory may stand in for the download on a build machine):

- **Android**: copy the `.aar` (and its POM) into the app repo (`app/libs/` or a local Maven directory
  `third_party/maven/com/silverliningsllc/hearth/hearth-chat-core/<v>/`), depend on
  `com.silverliningsllc.hearth:hearth-chat-core:<v>` plus `net.java.dev.jna:jna:5.19.1@aar`, and pin both in
  `gradle/verification-metadata.xml` (sha256 from `SHA256SUMS-mobile`; JNA's aar is
  `b57125cb7d16253f0d65a80f7d3a4c3664effa711b8bdbb7f87fb572ce1624ed`). When the plan's static Maven at
  `projects.silverliningsllc.com/maven/` exists, the same coordinates resolve there.
- **iOS**: unzip `HearthChat-swiftpm-<v>.zip` into the app repo as a local package (`.package(path:
  "Packages/HearthChat")`), or point a `binaryTarget(name: "HearthChatFFI", url: <asset URL>, checksum: <CHECKSUM>)` at
  the XCFramework zip once it is served from a URL the build can reach. Either way record the version and the sha256.

Bump the core: a new tag; the app updates the files and the two hashes in one commit; nothing floats.

## Building locally

```
tools/mobile-env.sh rust ndk kotlin node     # Linux: the pinned toolchains under ~/.local/share/hearth-mobile-tools
tools/mobile-env.sh rust node                # macOS
. ~/.local/share/hearth-mobile-tools/env.sh
cargo test -p hearth-chat-ffi                # the surface in Rust (no HTTP)
tests/kotlin/run.sh                          # the JVM scenario through the relay stub
tools/build-android.sh dist-android          # the .aar, jniLibs/, SHA256SUMS, SIZES
tools/build-ios.sh dist-ios                  # macOS: the XCFramework zip, the Swift package, CHECKSUM
tests/swift/run-simulator.sh dist-ios 27.3   # macOS: the Swift scenario on a throwaway simulator
```

`tools/mobile-env.sh` downloads rustup-init (1.29.4) from `static.rust-lang.org/rustup/archive/` and checks it against
the sha256 pinned in the script (the same value the Rust project publishes beside it), installs the toolchain of
`rust-toolchain.toml` and the targets, turns rustup's self-update off; the NDK comes through the SDK's own
`sdkmanager` (`ndk;28.2.13676358`, r28c, checked by sdkmanager); kotlinc 2.3.20 (= hearth-android's Kotlin), JNA
5.19.1 and Node 22.24.0 are checked against pinned sha256s. Nothing runs as root; nothing is installed system-wide.
A Mac's pure cargo/xcodebuild-test builds need no login keychain (no signing).

The bindings are generated by `tools/build-bindings.sh` with `tools/uniffi-bindgen` (UniFFI 0.33.0, its own workspace
and lock: the generator's dependencies never enter the library's graph that `cargo deny`/`audit`/`vet` gate). The
metadata comes from an unstripped host build; the shipped libraries are stripped and check the bindings' checksums at
load.

## Reproducibility

- **Android**: `tools/build-android.sh` remaps every build-machine path (`--remap-path-prefix` for the source, cargo,
  rustup and the NDK), builds with one codegen unit, LTO, symbols stripped (Cargo.toml's release profile), and writes
  the jars and the `.aar` as zips of sorted entries with one timestamp (`SOURCE_DATE_EPOCH`, the commit's time), UTC,
  mode 0644, no extra fields (`tools/rzip.sh`). Proven: two builds from two paths on one machine gave the same sha256
  for every file; CI builds twice on two runners and compares (`android-compare`). The `.so` are 16 KB page-aligned.
- **iOS**: the same remapping, `ZERO_AR_DATE=1`, the static library built alone (`--crate-type staticlib`: one LTO
  object, no embedded bitcode -- with the other crate types beside it the archive was 51 MB of per-crate objects and
  bitcode); `xcodebuild -create-xcframework` lists the two slices in either order from run to run, so the build writes
  the `Info.plist` itself in one order. Proven on a Mac: two builds from two paths, every sha256 equal (both static
  libraries, the XCFramework zip, the package zip).

## What is proven, what is not

Proven: the Rust surface (`cargo test -p hearth-chat-ffi`); the Kotlin bindings on the JVM over the host library and
the Swift bindings on iOS simulators 18.6, 26.5 and 27.3, each through the relay stub: identities, a message request
and its acceptance, messages both ways, a reply, a name, safety numbers, a group of three, a leave committed by a member
and the re-add, the store opened with its device key (a wrong key refused without a count), verified marks kept, calls
from several threads, typed errors, the canary on the clients and in none of the store files, and
`erase`. Not proven: a real phone (the Keystore/StrongBox and Secure Enclave implementations above are references, not
run), a real relay (only the stub), the `.aar` inside a Gradle build of the app (the app agent's step).
