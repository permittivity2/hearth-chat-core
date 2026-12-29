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
- **The format inside the encryption** is specified in [`docs/format-v1.md`](docs/format-v1.md): the envelope, padding,
  message ids, credentials, the key package directory entries, device lists and safety numbers.

## Crates

| Crate | What |
|---|---|
| `hearth-chat-format` | the CBOR envelope, padding to size buckets, message ids, credential identities, device lists, safety numbers; no crypto beyond hashing |
| `hearth-chat-core` | a device's MLS state (key packages, groups, add/remove/update commits, Welcomes, messages, saved state), the sync engine (a `chat-changes` page in, events out; the server's membership claims checked against each commit), the account identity key and its signed device list |
| `hearth-chat-ffi` | the surface the UniFFI bindings wrap (Kotlin, Swift, Python: stages M1/M2) |
| `hearth-chat-wasm` | the browser build (wasm-bindgen; the web client is stage M1); M0 exports the version and a self-test |
| `hearth-chat-testclient` | one device on the command line, over the realm's API: tests, CI, the sandbox proofs |

## Building and testing

The toolchain is pinned in `rust-toolchain.toml` (rustup installs it); `Cargo.lock` is committed.

```
cargo test --workspace                     # format and core: two and more clients through an in-memory relay with the server's rules
cargo build --release -p hearth-chat-testclient
cargo build --target wasm32-unknown-unknown -p hearth-chat-wasm --profile release-wasm
cargo deny check && cargo audit && cargo vet --locked
```

CI runs all of that, and builds every artefact twice on two runners and compares their sha256 (reproducible builds).

## The test client

```
hearth-chat-testclient --api https://api.example.com/api/v1 --token-file token --state ann init --address ann@example.com
hearth-chat-testclient --api ... --token-file token --state ann create bob@example.com      # prints: group <id> ...
hearth-chat-testclient --api ... --token-file token --state ann send <id> 'hello'
hearth-chat-testclient --api ... --token-file token-bob --state bob sync                    # prints: joined ..., message ... text=hello
```

`--connect ADDR` sends the connection to an address whatever the name resolves to (curl's `--resolve`), `--ca FILE`
trusts a realm's own CA beside the public ones. The other commands: `add`, `remove`, `update`, `wait`, `decrypt`, `show`.

## Licence

Apache-2.0 OR MIT, at your option (`LICENSE-APACHE`, `LICENSE-MIT`). Dependencies are checked by `cargo deny`
(`deny.toml`): permissive licences only, with one named exception -- Cryspen's `hpke-rs` crates under OpenMLS's crypto
provider are MPL-2.0 (file-level copyleft).
