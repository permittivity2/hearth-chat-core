# hearth-chat-core

The shared client core of **Hearth Chat**, the end-to-end encrypted chat of [Hearth](https://github.com/permittivity2/hearth):
one Rust library that every client uses -- the web client (WebAssembly), the Android and iOS apps (UniFFI), hearth-cli
(a Python module) and the test client. **All the crypto lives here; the realm's server has none.** It stores and forwards
ciphertext it has no key for (the server's side is the `chat` feature of hearthd, `docs/chat.md` there).

- **MLS** (Messaging Layer Security, RFC 9420) through [OpenMLS](https://github.com/openmls/openmls) 0.10.0 (pinned
  exactly), its pure-Rust crypto provider (the same code natively and in the browser), cipher suite
  `MLS_128_DHKEMX25519_AES128GCM_SHA256_Ed25519`. A conversation is an MLS group; every device is a member.
- **Sans-IO**: the core never opens a connection. It makes the bytes a client posts and takes in the bytes the server
  hands back; each platform keeps its own HTTP stack, sign-in and token refresh.
- **The format inside the encryption** is specified in [`docs/format-v1.md`](docs/format-v1.md) (revision M1): the
  envelope, padding, message ids, credentials, the key package directory entries, signed device lists and how members
  are checked against them, leaving, message requests, safety numbers, and the encrypted store on the device.
- **What the clients expect of the realm's relay** at stage M1: [`docs/relay-contract-m1.md`](docs/relay-contract-m1.md).
- **Encrypted at rest on the device**, by the app itself: `hearth-chat-store` keeps everything under a data key wrapped
  by the person's passcode (Argon2id) and a device-bound secret, with the app lock (unlock windows, the restart rule,
  delays, an optional wipe).

## Crates

| Crate | What |
|---|---|
| `hearth-chat-format` | the CBOR envelope, padding to size buckets, message ids, credential identities, device lists, safety numbers; no crypto beyond hashing |
| `hearth-chat-core` | a device's MLS state (key packages, groups up to 50 people, add/remove/update commits, leaving by proposal, Welcomes, messages, names, message requests, saved state), the sync engine (a `chat-changes` page in, events out; the server's membership claims checked against each commit), the account identity key, its signed device list and the trust store every member is checked against (ghost, stale, forked and forged lists refused), safety numbers |
| `hearth-chat-store` | the encrypted store on the device: a `Backend` trait (file, memory, a journal for IndexedDB), XChaCha20-Poly1305 values under blinded names, the data key wrapped by Argon2id(passcode) + a `DeviceSecret`, the lock (windows, boot session, delays, wipe), passcodes (PIN, passphrase, the 24-animal grid) with a strength estimate, an encrypted search index |
| `hearth-chat-ffi` | the phone apps' core (UniFFI 0.33.0): `ChatClient`, `ChatStore` over a file, the `DeviceSecret` and `BootIdProvider` callbacks the apps implement; Kotlin in an `.aar` (arm64-v8a, x86_64, armeabi-v7a), Swift in an XCFramework + Swift package; tested on the JVM and the iOS simulator through the relay stub ([`docs/mobile-bindings.md`](docs/mobile-bindings.md)) |
| `hearth-chat-wasm` | the browser build (wasm-bindgen): `ChatClient` and `ChatStore`, JSON in the realm's wire shapes in and out; tested in Node and headless Firefox (`tests/wasm/`) |
| `hearth-chat-testclient` | one device on the command line, over the realm's API, its state in the encrypted store: tests, CI, the sandbox proofs (`tests/e2e/testclient.sh` runs it against the relay stub) |

## Building and testing

The toolchain is pinned in `rust-toolchain.toml` (rustup installs it); `Cargo.lock` is committed.

```
cargo test --workspace                     # format and core: two and more clients through an in-memory relay with the server's rules
cargo build --release -p hearth-chat-testclient
cargo build --target wasm32-unknown-unknown -p hearth-chat-wasm --profile release-wasm
cargo deny check && cargo audit && cargo vet --locked
wasm-bindgen --target nodejs --out-dir target/wasm-pkg/node target/wasm32-unknown-unknown/release-wasm/hearth_chat_wasm.wasm
node tests/wasm/node.mjs target/wasm-pkg/node          # the WASM module end to end through the relay stub
tests/wasm/browser.sh target/wasm-pkg/web              # the same in headless Firefox (wasm-bindgen --target web)
tests/e2e/testclient.sh target/release/hearth-chat-testclient   # the test client against the relay stub
tests/kotlin/run.sh                                    # the Kotlin bindings on the JVM through the relay stub
tools/build-android.sh dist-android                    # the .aar (docs/mobile-bindings.md; tools/mobile-env.sh first)
tools/build-ios.sh dist-ios && tests/swift/run-simulator.sh dist-ios   # macOS: the XCFramework, the simulator test
```

CI runs all of that, and builds every artefact twice on two runners and compares their sha256 (reproducible builds).

## The test client

```
hearth-chat-testclient --api https://api.example.com/api/v1 --token-file token --state ann --passcode-file pass init --address ann@example.com
hearth-chat-testclient --api ... --token-file token --state ann --passcode-file pass create bob@example.com   # prints: group <id> ...
hearth-chat-testclient --api ... --token-file token --state ann --passcode-file pass send <id> 'hello'
hearth-chat-testclient --api ... --token-file token-bob --state bob --passcode-file pass-bob sync           # prints: joined ..., message ... text=hello
```

`--connect ADDR` sends the connection to an address whatever the name resolves to (curl's `--resolve`), `--ca FILE`
trusts a realm's own CA beside the public ones. The passcode file holds one line (`pin:DIGITS`, `passphrase:TEXT` or
`animals:NAME,...`): the device's state is encrypted at rest. The other commands: `add`, `remove`, `remove-account`,
`leave`, `update`, `react`, `name`, `wait`, `requests`, `accept`, `approve`, `revoke`, `verify`, `identity`,
`settings`, `lookup`, `transcript`, `decrypt`, `show` (the source's header lists them).

## Licence

Apache-2.0 OR MIT, at your option (`LICENSE-APACHE`, `LICENSE-MIT`). Dependencies are checked by `cargo deny`
(`deny.toml`): permissive licences only, with one named exception -- Cryspen's `hpke-rs` crates under OpenMLS's crypto
provider are MPL-2.0 (file-level copyleft).
