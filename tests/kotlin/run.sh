#!/bin/bash
# The Kotlin bindings on the JVM against the relay stub: the host library (release, as shipped), the generated
# bindings, tests/kotlin/Scenario.kt compiled with kotlinc against JNA, Node's relay stub on a random loopback port.
#   tests/kotlin/run.sh [bindings-dir] [host-lib-dir]
# Needs: cargo (rust-toolchain.toml's), kotlinc, java 17+, node 22, HEARTH_JNA_JAR (tools/mobile-env.sh kotlin node).
set -euo pipefail
HERE=$(cd "$(dirname "$0")/../.." && pwd)
cd "$HERE"
BIND=${1:-}
LIBDIR=${2:-}
W=$(mktemp -d)
cleanup() { [ -n "${RELAY:-}" ] && kill "$RELAY" 2>/dev/null || true; rm -rf "$W"; }
trap cleanup EXIT
: "${HEARTH_JNA_JAR:?set HEARTH_JNA_JAR (tools/mobile-env.sh kotlin, then . its env.sh)}"

if [ -z "$LIBDIR" ]; then
  cargo build --locked --release -p hearth-chat-ffi
  LIBDIR=target/release
fi
if [ -z "$BIND" ]; then
  tools/build-bindings.sh target/bindings >/dev/null
  BIND=target/bindings
fi

kotlinc -nowarn -language-version 2.3 -jvm-target 17 -cp "$HEARTH_JNA_JAR" \
  "$BIND"/kotlin/com/silverliningsllc/hearth/chat/core/hearth_chat.kt tests/kotlin/Scenario.kt -d "$W/scenario.jar" 2>&1 | grep -v '^warning' || true
[ -f "$W/scenario.jar" ] || { echo "NOT OK - the Kotlin did not compile"; exit 1; }

PORT=$((20000 + RANDOM % 20000))
node tests/relay-stub/relay.mjs "$PORT" >"$W/relay.log" 2>&1 &
RELAY=$!
for _ in $(seq 1 50); do grep -q 'relay stub' "$W/relay.log" 2>/dev/null && break; sleep 0.1; done

KSTD=$(dirname "$(command -v kotlinc)")/../lib/kotlin-stdlib.jar
java -Djna.library.path="$LIBDIR" -cp "$W/scenario.jar:$HEARTH_JNA_JAR:$KSTD" ScenarioKt "http://127.0.0.1:$PORT/api/v1" "$W/stores"
