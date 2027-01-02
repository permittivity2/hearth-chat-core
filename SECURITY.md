# Security policy

hearth-chat-core is the end-to-end encryption of Hearth Chat: every client's crypto lives here. Reports are welcome
and taken seriously. It is **alpha software** (see the README); treat it accordingly.

## Reporting a vulnerability

**Privately, never in a public issue, discussion or pull request.** Use GitHub's private vulnerability reporting:

**https://github.com/permittivity2/hearth-chat-core/security/advisories/new**

Please include:

- the version (the release tag, e.g. `hearth-chat-v0.1.2`, or the commit) and the platform or binding (Rust, the
  WebAssembly build in a browser, the Android `.aar`, the iOS XCFramework/Swift package, the `hearth-chat` terminal
  client);
- what an attacker can do, and from where (the realm's server, another member of a conversation, someone holding the
  device or a copy of its store, a script in the browser's origin, ...);
- steps to reproduce, ideally a failing test against the relay stub (`tests/relay-stub/relay.mjs`) or a Rust test.

We acknowledge a report **within 7 days**, keep you informed while it is fixed, and credit you in the advisory unless
you prefer otherwise. Please give us a reasonable time to ship a fix before disclosing it.

## Supported versions

Only the **newest release** receives fixes. There are no backports while the project is alpha.

## Scope

In scope: the crates of this repository (`hearth-chat-format`, `hearth-chat-core`, `hearth-chat-store`,
`hearth-chat-ffi`, `hearth-chat-wasm`, `hearth-chat-cli`, `hearth-chat-testclient`), the generated Kotlin and Swift
bindings, the release artefacts and their build (reproducibility, the checksums), and the formats in `docs/format-v1.md` and `docs/format-v3.md`.

The promise to measure a report against (README, "The security promise, and its limits"): the realm's server never
sees a message's text, a conversation's name, reactions, replies, receipts, file names or any private key; a lying
server can delay or drop messages but cannot add a member unnoticed; a copy of a device's store without its
device key is useless. Anything that breaks one of these is in scope. The limits stated there (a reader
who holds both the store and the device key, for instance a key file beside the store on a machine without a keyring;
metadata the server sees by design; memory of a running process) are known and documented; a way
to make them worse than documented is in scope.

Out of scope here: the Hearth server itself (hearthd, its `chat` relay, sign-in, the web pages) -- report those to the
Hearth repository: https://github.com/permittivity2/hearth/blob/main/SECURITY.md -- and the Android and iOS apps'
own code (report those privately in their repositories, https://github.com/permittivity2/hearth-android and
https://github.com/permittivity2/hearth-ios). Vulnerabilities in upstream crates (OpenMLS, RustCrypto, UniFFI, ...)
belong to their projects; tell us too if hearth-chat-core is affected.
