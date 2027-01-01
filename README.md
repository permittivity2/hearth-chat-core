# hearth-chat-core

> **Alpha software. Use it at your own risk:** messages can be lost, and the format and the API can change or break
> without notice. The crypto has had one independent review (its fixes are in 0.1.2), not a formal audit.

The shared client core of **Hearth Chat**, the end-to-end encrypted chat of [Hearth](https://github.com/permittivity2/hearth):
one Rust library that every client uses -- the web client (WebAssembly), the phone apps
([Hearth for Android](https://github.com/permittivity2/hearth-android) and
[Hearth for iOS](https://github.com/permittivity2/hearth-ios), through UniFFI), the terminal client `hearth-chat`
(which hearth-cli's `chat` commands drive) and the test client. **All the crypto lives here; the realm's server has
none.** It stores and forwards ciphertext it has no key for (the server's side is the `chat` feature of hearthd,
`docs/chat.md` in the hearth repository).

- **MLS** (Messaging Layer Security, [RFC 9420](https://www.rfc-editor.org/rfc/rfc9420)) through
  [OpenMLS](https://github.com/openmls/openmls) 0.10.0 (pinned exactly), its pure-Rust crypto provider (the same code
  natively and in the browser), cipher suite `MLS_128_DHKEMX25519_AES128GCM_SHA256_Ed25519`. A conversation is an MLS
  group; every device is a member.
- **Sans-IO**: the core never opens a connection. It makes the bytes a client posts and takes in the bytes the server
  hands back; each platform keeps its own HTTP stack, sign-in and token refresh.
- **The format inside the encryption** is specified in [`docs/format-v1.md`](docs/format-v1.md) (revision M1): the
  envelope, padding, message ids, credentials, the key package directory entries, signed device lists and how members
  are checked against them, leaving, message requests, safety numbers, and the encrypted store on the device.
- **What the clients expect of the realm's relay**: [`docs/relay-contract-m1.md`](docs/relay-contract-m1.md).
- **Encrypted at rest on the device**, by the app itself: `hearth-chat-store` keeps everything under a data key wrapped
  by the person's passcode (Argon2id) and a device-bound secret, with the app lock (unlock windows, the restart rule,
  delays, an optional wipe).

## The security promise, and its limits

What it promises (`docs/format-v1.md` sections 1, 7, 8 and 12):

- **The server never sees** a message's text, a conversation's name, a reaction, a reply, a receipt, a file name, or
  any private key. It does see metadata: device ids, which devices are in which conversation, each conversation's
  epoch, who posted each item and when, the size bucket of each item (messages are padded to buckets), and the
  membership change a commit's poster declares.
- **A lying server can delay or drop messages; it cannot add a member unnoticed.** Every commit's membership claim is
  checked against the commit itself, and every member's device against its account's signed device list (ghost,
  stale, forked and forged lists are refused). Safety numbers let two people compare what they see.
- **On the device**, a copy of the store **without** the device-bound secret is useless, however weak the passcode.

What it does not promise (`docs/format-v1.md` 12.4, `docs/mobile-bindings.md` "The lock"):

- Whoever holds **both** the store file and the device secret -- on the terminal client the two files of one
  directory (any backup of the home directory), in the browser any script of the origin, on a phone root or a forensic
  tool that can call the app's Keystore/Keychain key -- is stopped **only by the passcode**, guessed **offline at
  Argon2id speed**: a 6-digit PIN would be 10^6 guesses, hours, which is why since 0.2.0 there is no PIN: the passcode is four random words Hearth generates (51.7 bits, Argon2id 256 MiB). On the terminal and in the browser; on a
  phone, bind the unlock to the person's presence (the two-step calls with a biometric-bound key).
- The **failed-attempt counters, the delays and the wipe are advisory**: guards against guessing through the app's own
  screen. Since 0.1.2 they sit under a MAC keyed by the device secret (an edit without it is detected), but whoever
  holds the device secret can rewrite them, and in the browser (no monotonic clock) moving the clock ends a delay.
- Without a platform rollback floor (the terminal client, the browser), a consistent older copy of the whole store
  file is not detected.
- The cached unlock (daily/weekly windows) is a convenience against a casual user of the same device, not against
  root on a running device; a memory dump of a running, unlocked process is out of scope.
- Metadata (above) is visible to the realm's server by design.

## Crates

| Crate | What |
|---|---|
| `hearth-chat-format` | the CBOR envelope, padding to size buckets, message ids, credential identities, device lists, safety numbers; no crypto beyond hashing |
| `hearth-chat-core` | a device's MLS state (key packages, groups up to 50 people, add/remove/update commits, leaving by proposal, Welcomes, messages, names, message requests, saved state), the sync engine (a `chat-changes` page in, events out; the server's membership claims checked against each commit), the account identity key, its signed device list and the trust store every member is checked against, safety numbers |
| `hearth-chat-store` | the encrypted store on the device: a `Backend` trait (file, memory, a journal for IndexedDB), XChaCha20-Poly1305 values under blinded names, the data key wrapped by Argon2id(passcode) + a `DeviceSecret`, the lock (windows, boot session, delays, wipe), passcodes (four generated words from the EFF list, 10 animals, a strong passphrase; no PIN by default) with a strength estimate, the recovery sheet's content, an encrypted search index |
| `hearth-chat-ffi` | the phone apps' core (UniFFI 0.33.0): `ChatClient`, `ChatStore` over a file, the `DeviceSecret` and `BootIdProvider` callbacks the apps implement; Kotlin in an `.aar` (arm64-v8a, x86_64, armeabi-v7a), Swift in an XCFramework + Swift package ([`docs/mobile-bindings.md`](docs/mobile-bindings.md)) |
| `hearth-chat-wasm` | the browser build (wasm-bindgen): `ChatClient` and `ChatStore`, JSON in the realm's wire shapes in and out; tested in Node and headless Firefox (`tests/wasm/`) |
| `hearth-chat-cli` | `hearth-chat`, the terminal client (a Debian package; hearth-cli's `chat` commands drive it; `hearth-chat(1)`) |
| `hearth-chat-testclient` | one device on the command line, over the realm's API, its state in the encrypted store: tests and CI |

## Building and testing

The toolchain is pinned in `rust-toolchain.toml` (rustup installs it); `Cargo.lock` is committed.
`tools/mobile-env.sh` installs the pinned toolchains for the phone builds (rustup, the Android NDK, kotlinc, JNA,
Node) under your home directory, each download checked against a sha256 pinned in the script.

```
cargo test --workspace                     # format and core: two and more clients through an in-memory relay with the server's rules
cargo fmt --all --check && cargo clippy --locked --workspace --all-targets -- -D warnings
cargo deny check && cargo audit && cargo vet --locked
cargo build --release -p hearth-chat-cli -p hearth-chat-testclient
tests/e2e/hearth-chat.sh target/release/hearth-chat            # the terminal client against the relay stub
tests/e2e/testclient.sh target/release/hearth-chat-testclient  # the test client against the relay stub
cargo build --target wasm32-unknown-unknown -p hearth-chat-wasm --profile release-wasm
wasm-bindgen --target nodejs --out-dir target/wasm-pkg/node target/wasm32-unknown-unknown/release-wasm/hearth_chat_wasm.wasm
node tests/wasm/node.mjs target/wasm-pkg/node          # the WASM module end to end through the relay stub
tests/wasm/browser.sh target/wasm-pkg/web              # the same in headless Firefox (wasm-bindgen --target web)
tools/mobile-env.sh rust ndk kotlin node && . ~/.local/share/hearth-mobile-tools/env.sh
tests/kotlin/run.sh                                    # the Kotlin bindings on the JVM through the relay stub
tools/build-android.sh dist-android                    # the .aar
tools/build-ios.sh dist-ios && tests/swift/run-simulator.sh dist-ios   # macOS: the XCFramework, the simulator test
```

The relay stub (`tests/relay-stub/relay.mjs`, Node, in memory, loopback only) is an executable model of the server's
rules; the real relay is hearthd's `chat` feature.

## Releases and reproducible builds

A release is a tag `hearth-chat-v<version>`. CI builds every artefact **twice, on two runners**, and compares their
sha256 (the build fails if they differ); release builds use one codegen unit, no incremental state and
`--remap-path-prefix`, so nothing of the build machine enters them. Each
[GitHub release](https://github.com/permittivity2/hearth-chat-core/releases) carries:

| File | For |
|---|---|
| `hearth-chat_<v>_amd64.deb` + `SHA256SUMS` | the terminal client |
| `hearth-chat-core-<v>.aar`, `-sources.jar`, `.pom` | Android (Maven coordinates `com.silverliningsllc.hearth:hearth-chat-core:<v>`, plus `net.java.dev.jna:jna:5.19.1@aar`) |
| `HearthChatFFI.xcframework.zip`, `HearthChat-swiftpm-<v>.zip` | iOS (the static XCFramework and the Swift package `HearthChat`) |
| `SHA256SUMS-mobile` | the sha256 of every mobile file, and the SwiftPM checksum of the XCFramework zip |

Check a download with `sha256sum -c SHA256SUMS` (or against the lines of `SHA256SUMS-mobile`).

## How clients consume it

- **Web**: hearthd's chat page loads the WASM build (`hearth-chat-wasm`).
- **Android / iOS**: the apps download the `.aar`, or the XCFramework and the Swift package, of one pinned release over
  https and refuse any file whose sha256 differs from the pin committed in the app repository
  (`docs/mobile-bindings.md`, "How the apps pin a version"). Bumping the core is one commit in the app: the version and
  the hashes.
- **Terminal**: the `hearth-chat` Debian package; hearth-cli's `chat` commands drive it.

## Reporting a vulnerability

Privately, never in a public issue: see [`SECURITY.md`](SECURITY.md).

## Licence

Apache-2.0 OR MIT, at your option (`LICENSE-APACHE`, `LICENSE-MIT`). Third-party licences, and the MPL-2.0 libraries
used unmodified (OpenMLS's HPKE crates, UniFFI), are listed in [`NOTICE`](NOTICE). Contributing:
[`CONTRIBUTING.md`](CONTRIBUTING.md).
