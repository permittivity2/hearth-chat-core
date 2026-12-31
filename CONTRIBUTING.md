# Contributing

Thank you for helping. A few rules keep the core safe to ship:

- **Security issues**: never in a public issue or pull request -- see [`SECURITY.md`](SECURITY.md).
- **Tests**: every change comes with a test; `cargo test --workspace` passes. Changes to the bindings or the wire shapes
  also pass the relay-stub scenarios (`tests/e2e/`, `tests/wasm/`, `tests/kotlin/run.sh`; see the README).
- **Style**: `cargo fmt --all --check` and `cargo clippy --locked --workspace --all-targets -- -D warnings` are clean.
- **Dependencies**: `cargo deny check`, `cargo audit` and `cargo vet --locked` pass. A new dependency needs a reason,
  a permissive licence (deny.toml) and a vet audit or exemption; OpenMLS stays pinned to exact versions.
- **The format**: a change to anything that travels or is stored is a change to `docs/format-v1.md` first, with what
  it means for older clients.
- **Sign-off**: optional (`git commit -s` is welcome, not required).

## Licence of contributions

Unless you state otherwise, any contribution you intentionally submit for inclusion in this project is dual licensed
under the Apache License 2.0 or the MIT license, at the recipient's option, without any additional terms or conditions.
