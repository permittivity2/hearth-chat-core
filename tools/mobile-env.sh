#!/bin/bash
# The toolchains that build hearth-chat-ffi for the phone apps, installed under the user's home (never as root, never
# system-wide), every download checked against a sha256 pinned HERE (not only the one served beside it):
#   rust     rustup-init (pinned version) -> the toolchain of rust-toolchain.toml + the Android/iOS targets
#   ndk      the Android NDK through the SDK's own sdkmanager (pinned version; Linux/macOS with an Android SDK)
#   kotlin   the Kotlin compiler (the version hearth-android uses) and JNA, for the .aar's classes and the JVM test
#   node     Node.js 22 for the relay stub (tests/relay-stub/relay.mjs), where the box has none
#
#   tools/mobile-env.sh rust kotlin          # what to install (default: rust)
#   . "${HEARTH_TOOLS:-$HOME/.local/share/hearth-mobile-tools}/env.sh"   # then: cargo, kotlinc, node on PATH
#
# docs/mobile-bindings.md "Building locally" is the walk-through. Re-running is safe: what is there is checked, kept.
set -euo pipefail

HT=${HEARTH_TOOLS:-$HOME/.local/share/hearth-mobile-tools}
HERE=$(cd "$(dirname "$0")/.." && pwd)

RUSTUP_VERSION=1.29.4
# (no associative arrays: macOS's /bin/bash is 3.2)
rustup_sha256() {
  case "$1" in
    x86_64-unknown-linux-gnu) echo dd881cd289f588cae10e098b675fe77e2dc66cba7246a2ef2381f33a0f363c13 ;;
    aarch64-apple-darwin) echo 217d1f3386b158fa54c14e234bf59b060abfb955d511e2603e94ace0467796f8 ;;
  esac
}
RUST_TARGETS_ANDROID="aarch64-linux-android x86_64-linux-android armv7-linux-androideabi"
RUST_TARGETS_IOS="aarch64-apple-ios aarch64-apple-ios-sim x86_64-apple-ios"
NDK_VERSION=28.2.13676358        # r28c
KOTLIN_VERSION=2.3.20            # = hearth-android's gradle/libs.versions.toml
KOTLIN_SHA256=222ba516cdc4052ce0be9d2ec6adf3c5c64fc53156d7dd91d1f5317809431b98
JNA_VERSION=5.19.1
JNA_SHA256=4fb141dd8ef6b0585ffceea4bc49602fbc6312fa977e2c488794ea3e6aafecae
JNA_AAR_SHA256=b57125cb7d16253f0d65a80f7d3a4c3664effa711b8bdbb7f87fb572ce1624ed   # what the apps pin (net.java.dev.jna:jna:5.19.1@aar)
NODE_VERSION=22.24.0
node_sha256() {
  case "$1" in
    linux-x64) echo 041b90ba23e6cdf953295aa9eb437e4eba1e161eb492d52b63c1860ae428a463 ;;
    darwin-arm64) echo 3c50870c74752340f1413be9b5005f1b1d71dbbe8e1a890a9425568614a75b5b ;;
  esac
}

say() { printf '%s\n' "$*" >&2; }
die() { say "mobile-env: $*"; exit 1; }
[ "$(id -u)" != 0 ] || die "run as yourself, not root: the toolchains live under your home"

sha256() { if command -v sha256sum >/dev/null; then sha256sum "$1" | cut -d' ' -f1; else shasum -a 256 "$1" | cut -d' ' -f1; fi; }

# fetch URL FILE SHA256: download into FILE (atomically) and check it; an empty pinned value refuses
fetch() {
  local url=$1 out=$2 want=$3
  [ -n "$want" ] || die "no sha256 pinned for $url: add it to tools/mobile-env.sh first"
  if [ -f "$out" ] && [ "$(sha256 "$out")" = "$want" ]; then return 0; fi
  mkdir -p "$(dirname "$out")"
  curl -fsSL --proto '=https' --tlsv1.2 -o "$out.part" "$url"
  local got; got=$(sha256 "$out.part")
  [ "$got" = "$want" ] || { rm -f "$out.part"; die "sha256 mismatch for $url: got $got, pinned $want"; }
  mv "$out.part" "$out"
}

host_triple() {
  case "$(uname -s)-$(uname -m)" in
    Linux-x86_64) echo x86_64-unknown-linux-gnu ;;
    Darwin-arm64) echo aarch64-apple-darwin ;;
    *) die "no pinned rustup-init for $(uname -s)-$(uname -m)" ;;
  esac
}

write_env() {
  mkdir -p "$HT"
  cat >"$HT/env.sh" <<EOF
# written by hearth-chat-core tools/mobile-env.sh
# the Rust of this script only where it installed one (a CI runner keeps its own rustup)
if [ -x "$HT/cargo/bin/cargo" ]; then export RUSTUP_HOME="$HT/rustup" CARGO_HOME="$HT/cargo" PATH="$HT/cargo/bin:\$PATH"; fi
export PATH="$HT/kotlinc/bin:$HT/node/bin:\$PATH"
export HEARTH_JNA_JAR="$HT/jna/jna-$JNA_VERSION.jar"
[ -d "\${ANDROID_HOME:-\$HOME/Android/Sdk}/ndk/$NDK_VERSION" ] && export ANDROID_NDK_HOME="\${ANDROID_HOME:-\$HOME/Android/Sdk}/ndk/$NDK_VERSION"
true
EOF
}

do_rust() {
  local t; t=$(host_triple)
  local init="$HT/downloads/rustup-$RUSTUP_VERSION-$t/rustup-init"
  fetch "https://static.rust-lang.org/rustup/archive/$RUSTUP_VERSION/$t/rustup-init" "$init" "$(rustup_sha256 "$t")"
  chmod 0755 "$init"
  export RUSTUP_HOME="$HT/rustup" CARGO_HOME="$HT/cargo"
  local chan; chan=$(sed -n 's/^channel *= *"\(.*\)"/\1/p' "$HERE/rust-toolchain.toml")
  [ -x "$CARGO_HOME/bin/rustup" ] || "$init" -y --no-modify-path --profile minimal --default-toolchain none
  # the pinned rustup stays the pinned rustup
  "$CARGO_HOME/bin/rustup" set auto-self-update disable
  "$CARGO_HOME/bin/rustup" toolchain install "$chan" --profile minimal --component rustfmt,clippy
  local targets=""
  case "$t" in
    *linux*) targets="$RUST_TARGETS_ANDROID" ;;
    *darwin*) targets="$RUST_TARGETS_ANDROID $RUST_TARGETS_IOS" ;;
  esac
  # shellcheck disable=SC2086
  "$CARGO_HOME/bin/rustup" target add --toolchain "$chan" $targets
  say "rust $chan with targets: $targets"
}

do_ndk() {
  local sdk=${ANDROID_HOME:-$HOME/Android/Sdk}
  local sm
  sm=$(ls "$sdk"/cmdline-tools/*/bin/sdkmanager 2>/dev/null | head -1) || true
  [ -n "$sm" ] || die "no sdkmanager under $sdk/cmdline-tools (install the Android SDK command-line tools first)"
  # sdkmanager checks the package's own checksum from Google's repository
  "$sm" --install "ndk;$NDK_VERSION" >/dev/null
  [ -f "$sdk/ndk/$NDK_VERSION/source.properties" ] || die "the NDK did not land in $sdk/ndk/$NDK_VERSION"
  say "ndk $NDK_VERSION at $sdk/ndk/$NDK_VERSION"
}

do_kotlin() {
  local z="$HT/downloads/kotlin-compiler-$KOTLIN_VERSION.zip"
  fetch "https://github.com/JetBrains/kotlin/releases/download/v$KOTLIN_VERSION/kotlin-compiler-$KOTLIN_VERSION.zip" "$z" "$KOTLIN_SHA256"
  if [ ! -x "$HT/kotlinc/bin/kotlinc" ] || ! grep -q "$KOTLIN_VERSION" "$HT/kotlinc/build.txt" 2>/dev/null; then
    rm -rf "$HT/kotlinc" "$HT/kotlinc.tmp"; mkdir -p "$HT/kotlinc.tmp"
    (cd "$HT/kotlinc.tmp" && unzip -q "$z") && mv "$HT/kotlinc.tmp/kotlinc" "$HT/kotlinc" && rmdir "$HT/kotlinc.tmp"
  fi
  fetch "https://repo1.maven.org/maven2/net/java/dev/jna/jna/$JNA_VERSION/jna-$JNA_VERSION.jar" "$HT/jna/jna-$JNA_VERSION.jar" "$JNA_SHA256"
  say "kotlinc $KOTLIN_VERSION, jna $JNA_VERSION"
}

do_node() {
  local os; case "$(uname -s)-$(uname -m)" in Linux-x86_64) os=linux-x64 ;; Darwin-arm64) os=darwin-arm64 ;; *) die "no node pinned here" ;; esac
  local tgz="$HT/downloads/node-v$NODE_VERSION-$os.tar.gz"
  fetch "https://nodejs.org/dist/v$NODE_VERSION/node-v$NODE_VERSION-$os.tar.gz" "$tgz" "$(node_sha256 "$os")"
  if [ ! -x "$HT/node/bin/node" ] || [ "$("$HT/node/bin/node" --version)" != "v$NODE_VERSION" ]; then
    rm -rf "$HT/node" "$HT/node.tmp"; mkdir -p "$HT/node.tmp"
    tar -xzf "$tgz" -C "$HT/node.tmp" && mv "$HT/node.tmp/node-v$NODE_VERSION-$os" "$HT/node" && rmdir "$HT/node.tmp"
  fi
  say "node $("$HT/node/bin/node" --version)"
}

[ $# -gt 0 ] || set -- rust
for what in "$@"; do
  case "$what" in
    rust) do_rust ;; ndk) do_ndk ;; kotlin) do_kotlin ;; node) do_node ;;
    *) die "unknown: $what (rust ndk kotlin node)" ;;
  esac
done
write_env
say "now: . $HT/env.sh"
