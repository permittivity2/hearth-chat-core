# The core in the phone apps (stage M2): Kotlin and Swift

`crates/hearth-chat-ffi` is the core and its encrypted store for Hearth for Android and Hearth for iOS, through
[UniFFI](https://github.com/mozilla/uniffi-rs) 0.33.0 (proc-macro style, pinned exactly). It mirrors the browser's
surface (`crates/hearth-chat-wasm`), so an app drives it the way the web client's engine does
(`contrib/chat-web/src/engine.js` in the hearth repo: the sync loop, ingest, requests, groups, verified marks, the
passcode flows) -- with typed answers where the browser has JSON.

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
the same constant as the web client's), `passcodeRules()` (the strict rule: no PIN, 4 words, 256 MiB), `generatePasscodeWords()` (**the one function that makes a passcode's words; a client never invents its own**), `normalizePasscodeWords(text)`, `checkPasscodeWordsShape(text)`, `isPasscodeWord(w)`, `passcodeWordlist()`, `recoverySheet(words, address, date)` (title, words, wordsLine, qrPayload = `hearth-words:v1:` + words joined by hyphens, warning, madeOn: draw and print it, never store it), `parseRecoveryQr(payload)`, `wipeLocalChatStore(path)` (erase an old store without opening it when the server says chat was reset), `animalNames()` (the 24, fixed order), `checkPasscode(p)`
(bits, or `Passcode` error), `passcodeStrength(p)` (bits, never fails), `retryDelayMs(failed)`,
`softwareDeviceSecret(bytes)` (tests only).

**`ChatStore`** -- the encrypted store of one account's chat on this device, one file:
`open(path, secret: DeviceSecret, boot: BootIdProvider)`, `exists`, `isLocked`, `status` (`LockStatus`: exists, locked,
kind, window, wipeAfter, failed, retryInMs, resumable); first use `create(passcode, window, wipeAfter)` or
`beginCreate`/`finishCreate`; the lock `unlock(passcode)` or `beginUnlock`/`finishUnlock` (+ `sessionChallenge`/
`cacheUnlock` for daily/weekly), `resume()` or `resumeChallenge`/`finishResume`, `lock()`, `lockHard()`,
`setPolicy(window, wipeAfter)`, `changePasscode(old, new)` or `beginChangePasscode`/`continueChangePasscode`/
`finishChangePasscode`, `erase()`; records `put/get/delete/keys(ns, ...)`, `index(doc, text)`, `search(query)`,
`flush()`, `saveClient(client)` (puts and flushes), `loadClient()`.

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

**0.1.2 (after the fable-1 review), additive except one shape:** `ChatStore.setSessionKeys(SessionKeys)`,
`setRollbackFloor(RollbackFloor)`, `counterChallenge()` / `setCounterKey(mixed)`, `LockStatus.countersVerified` and
`.generation`; `ChatClient.pendingReplacements()` -> `[PendingReplacementInfo]`, `confirmReplace(groupId)` ->
`ChatEvent`, `declineReplace(groupId)`; `ChatEvent.Joined.replaced: ReplacedState?` (`previousEpoch`,
`previousMembers`, `needsConfirmation`) -- **Swift: a positional pattern on `.joined` needs a seventh element**
(`case let .joined(g, _, _, _, _, _, replaced)`); Kotlin's `is ChatEvent.Joined` code is unchanged. Behaviour:
`removeStale` throws `Core` ("fetch the signed device list of ... again first") unless each stale member's account list
was taken in by `trustIdentity` within the last two minutes -- fetch them, then call it, from a button, never a timer;
`staleOwnDevices` throws without this account's own list (and on a device without the identity key); `ingest` refuses
a page whose bodies exceed 4 MiB; a daily/weekly window lasts only as long as the app's process unless the app gives
`setSessionKeys` (below); the store file is format v2 (a 0.1.1 store is upgraded at its first unlock, asking the
passcode once).

**What the app must do with `Joined.replaced`:** `needsConfirmation == false`: this device had left or been removed and
is back (show "added back"). `needsConfirmation == true`: NOTHING changed yet -- a device removed and re-added while
away looks exactly like another member's **fork** of the conversation. Show "<inviter> offers another copy of this
conversation, with <members>; yours is with <previousMembers>" with two buttons: `confirmReplace` (switch; save the
client after) or `declineReplace` (keep yours). Until then the conversation keeps working on the device's own copy;
`pendingReplacements()` lists what waits (it survives a restart: it is saved with the client).

`ChatEvent`: `Joined`, `Message` (id, ts, kind text|reply|reaction|edit|delete|group-meta|unknown, text, to, emoji,
name, sender), `Commit` (added, removed, removedMe, problems), `Proposal`, `Ignored`. Errors: `ChatException` (Kotlin)
/ `ChatError` (Swift): `Invalid`, `Core`, `IdentityChanged`, `UnknownConversation`, `Locked`, `WrongPasscode(failed,
retryInMs, wipeIn)`, `TooSoon(retryInMs)`, `Wiped`, `RestartNeedsPasscode`, `WindowExpired`, `NoSession`, `Passcode`,
`StoreExists`, `StoreMissing`, `Storage`, `Platform`, `Sequence`, `Internal`.

### Kotlin

```kotlin
import com.silverliningsllc.hearth.chat.core.*

// first use (on Dispatchers.Default: Argon2id runs here)
val store = ChatStore.open(File(context.noBackupFilesDir, "chat-$realm.store").path, KeystoreSecret(alias), AndroidBootId(context))
if (!store.exists()) store.create(Passcode.Pin(digits), UnlockWindow.EVERY_OPEN, 0u)
val deviceId = api.addDevice(label = "Pixel 9", kind = "phone")            // chat-device-add: your HTTP
var client = ChatClient(address, deviceId)
api.put("/chat/identity", client.createIdentity("phone", "Pixel 9"))      // bodies go as they are
api.post("/chat/keypackages", client.keyPackagesBody(30u))
store.saveClient(client)

// every open
try { store.resume() } catch (e: ChatException) { /* RestartNeedsPasscode, WindowExpired, NoSession: show the lock */ }
try { store.unlock(Passcode.Animals(picks)) } catch (e: ChatException.WrongPasscode) { showDelay(e.retryInMs) }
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

let store = try ChatStore.open(path: storeURL.path, secret: EnclaveSecret(service: "hearth-chat"), boot: AppleBootId())
if try !store.exists() { try store.create(passcode: .words(text: words), window: .daily, wipeAfter: 0) // words from generatePasscodeWords() }
var client = try ChatClient(address: address, deviceId: deviceId)
try await api.put("/chat/identity", client.createIdentity(kind: "phone", label: "iPhone"))
try store.saveClient(client: client)

do { try store.resume() } catch ChatError.RestartNeedsPasscode { showLock() }
do { try store.unlock(passcode: .words(text: typedWords)) } catch ChatError.WrongPasscode(let failed, let retryInMs, _) { ... }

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
`withContext(Dispatchers.Default)` (unlock, create, change passcode: Argon2id, about 0.4 s at the 0.2.0 default of 256 MiB on a 2025
phone) or `Dispatchers.IO`; Swift a detached task or an actor of the app's own. Calls on one object are serialised by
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

## The DeviceSecret contract

`interface DeviceSecret { fun mix(challenge: ByteArray): ByteArray }` -- `mix` answers HMAC-SHA-256 of the 32-byte
challenge under a key that never leaves the device's keystore: the same challenge gives the same 32 bytes on the same
install for as long as the store lives, nothing useful anywhere else. It answers without asking the person (no
biometric prompt) -- an app that wants the key behind a prompt uses the two-step calls (`beginUnlock` -> prompt ->
`mix` -> `finishUnlock`, and `sessionChallenge`/`cacheUnlock` for a daily/weekly window). Losing the key (the app
reinstalled, the keystore reset, a backup restored onto another phone) makes the store unreadable: that is the point.
Throw `PlatformException.Failed(reason)` / `PlatformError.Failed(reason:)` when the keystore fails; the store answers
`Platform` and changes nothing.

**Android** (reference; not yet run on a phone): an HMAC-SHA-256 key in the Android Keystore, StrongBox when the phone
has it, no user authentication by default.

```kotlin
class KeystoreSecret(private val alias: String) : DeviceSecret {
    private fun key(): SecretKey {
        val ks = KeyStore.getInstance("AndroidKeyStore").apply { load(null) }
        (ks.getKey(alias, null) as? SecretKey)?.let { return it }
        fun spec(strongBox: Boolean) = KeyGenParameterSpec.Builder(alias, KeyProperties.PURPOSE_SIGN)
            .setIsStrongBoxBacked(strongBox).setUserAuthenticationRequired(false).build()
        val g = KeyGenerator.getInstance(KeyProperties.KEY_ALGORITHM_HMAC_SHA256, "AndroidKeyStore")
        return try { g.init(spec(true)); g.generateKey() }
               catch (e: StrongBoxUnavailableException) { g.init(spec(false)); g.generateKey() }
    }
    override fun mix(challenge: ByteArray): ByteArray = try {
        Mac.getInstance("HmacSHA256").run { init(key()); doFinal(challenge) }
    } catch (e: Exception) { throw PlatformException.Failed("the Android Keystore: ${e.javaClass.simpleName}") }
}
```
The store file goes in `context.noBackupFilesDir` (never in Auto Backup: a restored copy without the key is useless
anyway, but the ciphertext stays on the phone). `erase()` deletes the file; the app deletes the Keystore alias too.

**iOS** (reference; not yet run on a phone): the choice is **an encrypted random secret protected by a Secure Enclave
key** -- the Secure Enclave does P-256 only, never HMAC, so: 32 random bytes, encrypted to a Secure Enclave P-256 key
(`SecKeyCreateEncryptedData`, `.eciesEncryptionCofactorVariableIVX963SHA256AESGCM`), kept as a Keychain item with
`kSecAttrAccessibleWhenUnlockedThisDeviceOnly`; `mix` decrypts it with the enclave key (which never leaves the
enclave), computes `HMAC<SHA256>` with CryptoKit, and overwrites the plain bytes. The enclave key is made with
`kSecAttrTokenIDSecureEnclave`, `kSecAttrAccessibleWhenUnlockedThisDeviceOnly`, `.privateKeyUsage` and no user-presence
flag by default. Where there is no enclave (the simulator) the same item holds the 32 bytes unencrypted, still
`WhenUnlockedThisDeviceOnly`, and the app says so in its security facts. A plain Keychain-stored HMAC key would also
work; the enclave wrapping means a copy of the Keychain (an unlocked-device forensic image) still cannot answer.

```swift
final class EnclaveSecret: DeviceSecret, @unchecked Sendable {
    func mix(challenge: Data) throws -> Data {
        var secret = try loadOrCreateSecret()           // SecKeyCreateDecryptedData with the enclave key
        defer { secret.withUnsafeMutableBytes { _ = memset_s($0.baseAddress, $0.count, 0, $0.count) } }
        return Data(HMAC<SHA256>.authenticationCode(for: challenge, using: SymmetricKey(data: secret)))
    }
}
```
The store file goes in Application Support with `isExcludedFromBackup` and `FileProtectionType.complete`.

## The lock: what it protects, and what the apps must add (0.1.2)

Said plainly (docs/format-v1.md 12.4): a copy of the store **without** the device secret is useless; whoever can call
the app's Keystore/Keychain key **and** read the file (root, a forensic tool on an unlocked phone) is stopped by the
passcode alone, guessed offline at Argon2id speed -- a 6-digit PIN in hours. The wrong-passcode counters, delays and
the wipe guard the app's own screen only; since 0.1.2 they are under a MAC keyed by the device secret (an edit by
someone without the key is detected and arms a 3-hour delay) and the delays run on the monotonic clock
(`CLOCK_BOOTTIME` / `CLOCK_MONOTONIC`, read by the library itself), so a clock moved forward does not end one.

What the apps should do:
- **Presence for the unlock path (recommended):** a second Keystore key with `setUserAuthenticationRequired(true)` /
  a Secure Enclave key with `.userPresence`, used through the two-step calls (`beginUnlock` -> biometric prompt ->
  `mix` -> `finishUnlock`). The counter challenge is asked without a prompt: give the store a `DeviceSecret` that
  answers it, or call `setCounterKey(mix(counterChallenge()))` once after `open` if every `mix` needs the person.
- **`SessionKeys`** for the daily/weekly window: `put(name, secret, ttlMs)`, `get(name)`, `remove(name)` -- keep the
  32 bytes in a per-boot place outside the store file: Android an entry encrypted under a Keystore key with
  `setUnlockedDeviceRequired(true)`, stored with the current boot id and answered only while it matches and within
  `ttlMs`; iOS a Keychain item `kSecAttrAccessibleWhenUnlockedThisDeviceOnly` holding the boot session id beside the
  secret. Without it the window lasts as long as the app's process (the safe default).
- **`RollbackFloor`** (optional): `floor()` / `setFloor(generation)` kept in the Keychain / a Keystore-encrypted
  preference; a store file older than the floor (a restored backup) is refused as tampered with (`Storage`).
- Offer the four generated words (the default); 10 animals or a strong passphrase only by choice; never a PIN (the strict rule refuses it).

## The BootIdProvider contract

`bootId()` answers a string that stays the same while the device is up and changes at every restart. A cached unlock
(daily/weekly) is bound to it in the key derivation, so **the first open after a restart always asks for the
passcode** (the project's rule). An answer that changes when it should not only asks for the passcode once more (the safe
direction); one that stays across a restart would break the rule, so prefer a counter.

- Android: `"bc:" + Settings.Global.getInt(resolver, Settings.Global.BOOT_COUNT)` (API 24+); where that fails,
  `"bt:" + (System.currentTimeMillis() - SystemClock.elapsedRealtime()) / 60_000` (the boot time to the minute: a clock
  change moves it, which only asks for the passcode again).
- iOS: `"bs:" + sysctlbyname("kern.bootsessionuuid")`; where that fails, `"bt:" + kern.boottime.tv_sec`.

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
and the re-add, the lock (resume on the same boot, a wrong passcode counted, the right one), the restart rule (a new
boot id refuses the cached unlock), verified marks kept, the three-step passcode change and the two-step unlock,
`lockHard`, calls from several threads, typed errors, the canary on the clients and in none of the store files, and
`erase`. Not proven: a real phone (the Keystore/StrongBox and Secure Enclave implementations above are references, not
run), a real relay (only the stub), the `.aar` inside a Gradle build of the app (the app agent's step).
