#!/bin/bash
# The Swift bindings on the iOS simulator against the relay stub: tools/build-ios.sh, Node's relay stub on loopback
# (the simulator shares the Mac's network), xcodebuild test of the HearthChat package on one simulator.
#   tests/swift/run-simulator.sh [OUT_DIR] [SIMULATOR_OS]     e.g. tests/swift/run-simulator.sh /tmp/hc-ios 27.3
# Needs macOS + Xcode, tools/mobile-env.sh rust node. No signing, no login keychain (simulator tests of a package).
set -euo pipefail
HERE=$(cd "$(dirname "$0")/../.." && pwd)
OUT=${1:-$HERE/target/ios}
OS=${2:-}
cd "$HERE"
tools/build-ios.sh "$OUT" >&2
W=$(mktemp -d)
cleanup() { [ -n "${RELAY:-}" ] && kill "$RELAY" 2>/dev/null || true; [ -n "${SIM:-}" ] && xcrun simctl delete "$SIM" 2>/dev/null || true; rm -rf "$W"; }
trap cleanup EXIT

PORT=$((20000 + RANDOM % 20000))
node tests/relay-stub/relay.mjs "$PORT" >"$W/relay.log" 2>&1 &
RELAY=$!
for _ in $(seq 1 50); do grep -q 'relay stub' "$W/relay.log" 2>/dev/null && break; sleep 0.1; done

# a throwaway simulator of the newest (or the asked) iOS runtime, an iPhone type that runtime has
read -r RT DT < <(xcrun simctl list runtimes -j | /usr/bin/python3 -c "
import json,sys
want=sys.argv[1]
rs=[r for r in json.load(sys.stdin)['runtimes'] if r['platform']=='iOS' and r['isAvailable'] and (not want or r['version']==want)]
r=sorted(rs,key=lambda r:[int(x) for x in r['version'].split('.')])[-1]
ts=[t['identifier'] for t in r.get('supportedDeviceTypes',[]) if t['name'].startswith('iPhone')]
print(r['identifier'], ts[-1])" "$OS")
SIM=$(xcrun simctl create "hearth-chat-ffi-test" "$DT" "$RT")
echo "# simulator $SIM ($DT, $RT)" >&2

cd "$OUT/HearthChat"
TEST_RUNNER_RELAY_URL="http://127.0.0.1:$PORT/api/v1" xcodebuild test -scheme HearthChat -destination "id=$SIM" \
  -derivedDataPath "$W/dd" CODE_SIGNING_ALLOWED=NO 2>&1 | tee "$W/xcodebuild.log" | grep -E "^(Test Case|Test Suite|Executed|\*\* TEST)|error:|XCTAssert|# swift" || true
grep -q '\*\* TEST SUCCEEDED \*\*' "$W/xcodebuild.log" || { echo "NOT OK - the simulator test failed" >&2; tail -40 "$W/xcodebuild.log" >&2; exit 1; }
grep -q "Executed 1 test, with 0 failures" "$W/xcodebuild.log" || { echo "NOT OK - the scenario did not run (RELAY_URL?)" >&2; exit 1; }
echo "# all ok on $RT"
